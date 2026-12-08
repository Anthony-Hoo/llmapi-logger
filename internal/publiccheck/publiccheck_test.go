// Package publiccheck guards the rule that everything under version control is
// public: tracked text may name only placeholder hosts (example.com, loopback,
// RFC 5737/3849 documentation addresses and compose service names), must not
// contain local absolute paths, private key headers or credential-shaped
// strings, and private configuration file names must stay covered by
// .gitignore. Organization names and customer data cannot be detected here;
// AGENTS.md still covers those.
//
// Failures print only the file, the line and the rule, never the matched text.
package publiccheck

import (
	"bufio"
	"bytes"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

type rule struct {
	name    string
	pattern *regexp.Regexp
	// allowed reports whether a match is acceptable. Nil means every match
	// is a violation.
	allowed func(match []string) bool
	fix     string
	// inTests marks rules that also apply to test files.
	inTests bool
}

var rules = []rule{
	{
		name:    "windows-user-dir",
		pattern: regexp.MustCompile(`(?i)\b[a-z]:\\+users\\+`),
		fix:     "Replace the local Windows user directory with a relative path or a placeholder such as <workdir>; if it is already a placeholder, add a reasoned allowlist entry in internal/publiccheck/publiccheck_test.go.",
		inTests: true,
	},
	{
		name:    "unix-home-dir",
		pattern: regexp.MustCompile(`(?:^|[^\w.~/-])/(?:home|Users)/[A-Za-z0-9._-]+/`),
		fix:     "Replace the local home directory with a relative path or a placeholder such as <workdir>; if it is already a placeholder, add a reasoned allowlist entry in internal/publiccheck/publiccheck_test.go.",
	},
	{
		name:    "private-key-header",
		pattern: regexp.MustCompile(`BEGIN [A-Z0-9 ]*PRIVATE KEY`),
		fix:     "Remove the private key; keys live outside the repository and tests generate their own at run time.",
		inTests: true,
	},
	{
		name:    "credential-shape",
		pattern: regexp.MustCompile(`\b(?:sk-|lla_)[A-Za-z0-9_-]{16,}`),
		fix:     "Replace the key or token with an obvious placeholder such as <api-key> and rotate it if it was ever real.",
	},
	{
		name:    "url-host",
		pattern: regexp.MustCompile(`(?i)\b(?:https?|wss?)://(?:[^\s/@]+@)?(\[[0-9a-f:.]+\]|[a-z0-9.-]+)`),
		allowed: func(m []string) bool { return placeholderHost(m[1]) },
		fix:     "Use example.com, loopback, a compose service name or an RFC 5737/3849 documentation address in URLs; a public documentation host cited as a reference goes into namedHosts in internal/publiccheck/publiccheck_test.go.",
	},
	{
		name:    "ip-address",
		pattern: regexp.MustCompile(`(?:^|[^\w.])((?:\d{1,3}\.){3}\d{1,3})(?:[^\w.]|\.(?:\W|$)|$)`),
		allowed: func(m []string) bool { return placeholderIP(m[1]) },
		fix:     "Use loopback, 0.0.0.0 or an RFC 5737 documentation address (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) instead of a real IP; a deliberate network prefix needs a reasoned allowlist entry in internal/publiccheck/publiccheck_test.go.",
	},
}

// namedHosts are the non-example hosts a URL may name: the compose service
// names that only resolve inside the deployment network, the literal "host"
// placeholder of URL syntax descriptions, and public vendor documentation
// cited as references. Add a host here only if it is public and says nothing
// about a real deployment.
var namedHosts = map[string]bool{
	"localhost": true,
	"newapi":    true,
	"audit":     true,
	"host":      true,

	"github.com":            true,
	"docs.github.com":       true,
	"developers.openai.com": true,
	"docs.anthropic.com":    true,
	"ai.google.dev":         true,
}

func placeholderHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if strings.HasPrefix(host, "[") {
		return placeholderIP(strings.Trim(host, "[]"))
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return placeholderIP(host)
	}
	for _, domain := range []string{"example.com", "example.org", "example.net"} {
		if host == domain || strings.HasSuffix(host, "."+domain) {
			return true
		}
	}
	return namedHosts[host]
}

var documentationPrefixes = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("2001:db8::/32"),
}

func placeholderIP(s string) bool {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		// Not an address, e.g. a version string with an octet above 255.
		return true
	}
	if addr.IsLoopback() || addr.IsUnspecified() {
		return true
	}
	for _, prefix := range documentationPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// allowlist names files where a rule may hit on purpose, with the reason.
// Entries for files that no longer exist are ignored.
var allowlist = map[string]map[string]string{
	"internal/agentdist/prompt.go": {
		"windows-user-dir": "error message shows the expected shape of skills_dir with a placeholder user name",
		"unix-home-dir":    "error message shows the expected shape of skills_dir with a placeholder user name",
	},
	"internal/web/frontend/src/components/agent-access/agent-access-view.tsx": {
		"unix-home-dir": "input placeholder shows the expected shape of skills_dir",
	},
	"internal/config/session_analysis.go": {
		"ip-address": "names the CGNAT prefix that local model hosts may use, not a host",
	},
	"internal/agentdist/skill_test.go": {
		"windows-user-dir": "the Skill content scan lists the Windows user directory as a forbidden string",
	},
	"internal/insights/project_test.go": {
		"windows-user-dir": "project identity fixtures parse Windows working directories of a placeholder user",
	},
	"internal/orgreport/identity_test.go": {
		"windows-user-dir": "path normalization fixtures use a Windows user directory of a placeholder user",
	},
}

// requiredIgnores are .gitignore lines that keep private configuration and
// keys out of the repository.
var requiredIgnores = []string{
	"*.key",
	"/.env.*",
	"/configs/*.local.yaml",
	"/configs/*.private.yaml",
	"/configs/*.runtime.yaml",
	"/secrets/",
}

// skipDirs are generated, vendored or local-only directories the fallback
// walk skips when there is no git checkout to say what is tracked.
var skipDirs = map[string]bool{
	".git": true, ".tools": true, "node_modules": true, ".pnpm-store": true, "dist": true, "bin": true, "testdata": true,
}

var textExtensions = map[string]bool{
	".md": true, ".go": true, ".yaml": true, ".yml": true, ".sh": true, ".ps1": true,
	".conf": true, ".inc": true, ".ts": true, ".tsx": true, ".sql": true,
}

func TestTrackedTextIsPublic(t *testing.T) {
	root := repoRoot(t)
	for _, name := range candidateFiles(t, root) {
		if !scanned(name) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
		if errors.Is(err, fs.ErrNotExist) {
			continue // deleted in the work tree but still in the index
		}
		if err != nil {
			t.Fatal(err)
		}
		test := isTestFile(name)
		scanner := bufio.NewScanner(bytes.NewReader(data))
		scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
		for lineNo := 1; scanner.Scan(); lineNo++ {
			line := scanner.Text()
			for _, r := range rules {
				if test && !r.inTests {
					continue
				}
				if _, ok := allowlist[name][r.name]; ok {
					continue
				}
				for _, m := range r.pattern.FindAllStringSubmatch(line, -1) {
					if r.allowed != nil && r.allowed(m) {
						continue
					}
					t.Errorf("%s:%d: rule %s: tracked files are public. %s", name, lineNo, r.name, r.fix)
					break
				}
			}
		}
		if err := scanner.Err(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestGitignoreCoversPrivateFiles(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot(t), ".gitignore"))
	if err != nil {
		t.Fatal(err)
	}
	lines := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		lines[strings.TrimSpace(line)] = true
	}
	for _, want := range requiredIgnores {
		if !lines[want] {
			t.Errorf(".gitignore lacks %q: rule gitignore-private-files. Restore the line so private configuration and keys cannot be committed.", want)
		}
	}
}

func TestAllowlistNamesKnownRules(t *testing.T) {
	known := map[string]bool{}
	for _, r := range rules {
		known[r.name] = true
	}
	for file, entries := range allowlist {
		for name, reason := range entries {
			if !known[name] {
				t.Errorf("allowlist entry %s names unknown rule %q; use one of the rule names in publiccheck_test.go.", file, name)
			}
			if strings.TrimSpace(reason) == "" {
				t.Errorf("allowlist entry %s/%s has no reason; say why the file may break the rule.", file, name)
			}
		}
	}
}

func scanned(name string) bool {
	base := path.Base(name)
	return textExtensions[path.Ext(name)] || base == "Dockerfile" || base == ".env.example"
}

func isTestFile(name string) bool {
	base := path.Base(name)
	return strings.HasSuffix(base, "_test.go") ||
		strings.Contains(base, ".test.") || strings.Contains(base, ".spec.")
}

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found above the test directory")
		}
		dir = parent
	}
}

// candidateFiles lists tracked files when root is the top of a git work tree
// and falls back to walking the directory otherwise. Paths use forward slashes.
func candidateFiles(t *testing.T, root string) []string {
	t.Helper()
	if files, ok := gitFiles(root); ok {
		return files
	}
	return walkFiles(t, root)
}

// walkFiles lists the files under root that are not private by .gitignore.
// Without git, .gitignore still says which files are private and local: a
// directory copy may hold a private configuration that git would never have
// listed.
func walkFiles(t *testing.T, root string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, ".gitignore"))
	if err != nil {
		t.Fatal(err)
	}
	ignore := parseIgnoreRules(string(data))
	var files []string
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != root && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		if rel = filepath.ToSlash(rel); !ignored(ignore, rel) {
			files = append(files, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// ignoreRule is one .gitignore line in the forms this repository uses: an
// optional leading "!" (re-include), a trailing "/" (directories only), and a
// glob that is matched against the whole path when it contains a slash and
// against a single path element otherwise.
type ignoreRule struct {
	pattern                   string
	negate, dirOnly, anchored bool
}

func parseIgnoreRules(text string) []ignoreRule {
	var rules []ignoreRule
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var r ignoreRule
		if r.negate = strings.HasPrefix(line, "!"); r.negate {
			line = line[1:]
		}
		if r.dirOnly = strings.HasSuffix(line, "/"); r.dirOnly {
			line = strings.TrimSuffix(line, "/")
		}
		r.anchored = strings.Contains(line, "/")
		r.pattern = strings.TrimPrefix(line, "/")
		rules = append(rules, r)
	}
	return rules
}

// ignored reports whether the file rel, or a directory above it, is matched
// by the rules; as in git, the last matching rule decides.
func ignored(rules []ignoreRule, rel string) bool {
	parts := strings.Split(rel, "/")
	result := false
	for _, r := range rules {
		for end := len(parts); end >= 1; end-- {
			if end == len(parts) && r.dirOnly {
				continue
			}
			target := parts[end-1]
			if r.anchored {
				target = strings.Join(parts[:end], "/")
			}
			if ok, _ := path.Match(r.pattern, target); ok {
				result = !r.negate
				break
			}
		}
	}
	return result
}

// TestNoGitFallbackHonoursGitignore pins that the fallback leaves out what
// the shipped .gitignore keeps private, and nothing else.
func TestNoGitFallbackHonoursGitignore(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot(t), ".gitignore"))
	if err != nil {
		t.Fatal(err)
	}
	rules := parseIgnoreRules(string(data))
	for rel, want := range map[string]bool{
		"configs/site.private.yaml":                  true,
		"configs/site.local.yml":                     true,
		"secrets/upstream.yaml":                      true,
		"deploy/server.key":                          true,
		".env.production":                            true,
		"internal/web/frontend/node_modules/a/b.ts":  true,
		".env.example":                               false,
		"configs/audit-proxy.example.yaml":           false,
		"internal/configs/site.private.yaml":         false,
		"internal/publiccheck/publiccheck_test.go":   false,
		"internal/storage/postgres/migrations/a.sql": false,
		"internal/web/frontend/src/lib/theme.ts":     false,
	} {
		if got := ignored(rules, rel); got != want {
			t.Errorf("ignored(%q) = %v, want %v", rel, got, want)
		}
	}
}

func gitFiles(root string) ([]string, bool) {
	top, err := exec.Command("git", "-C", root, "rev-parse", "--show-toplevel").Output()
	if err != nil {
		return nil, false
	}
	if !sameDir(strings.TrimSpace(string(top)), root) {
		return nil, false
	}
	out, err := exec.Command("git", "-C", root, "ls-files", "-z").Output()
	if err != nil {
		return nil, false
	}
	var files []string
	for _, name := range strings.Split(string(out), "\x00") {
		if name != "" {
			files = append(files, name)
		}
	}
	return files, true
}

func sameDir(a, b string) bool {
	ia, errA := os.Stat(a)
	ib, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(ia, ib)
}
