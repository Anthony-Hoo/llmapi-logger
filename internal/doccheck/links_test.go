// Package doccheck holds repository-hygiene tests that keep documentation
// references from rotting.
//
// links_test.go checks two things:
//
//  1. Every relative link target in every markdown file (inline links
//     [text](target), images and reference-style definitions [label]: target)
//     exists on disk. Absolute URLs (anything with a scheme or starting with
//     //), mailto: links, pure #fragment links, inline code spans and fenced
//     code blocks are skipped; #fragment and ?query suffixes are stripped.
//     Targets resolve relative to the markdown file's directory (a leading /
//     resolves from the repository root). Paths are compared case-sensitively
//     by reading directory entries, so a link that only works on a
//     case-insensitive file system still fails.
//  2. Every doc/<...>.md path mentioned in configs/ (*.yaml, *.yml, *.conf,
//     *.inc), compose.yaml, Dockerfile and .env.example exists.
//
// Go and SQL comments are deliberately out of scope: they may cite design
// documents that now live only in git history.
//
// The walk starts at the repository root (the nearest directory holding
// go.mod, so no .git is needed) and skips .git, .tools, .claude,
// node_modules, dist, bin and testdata. No particular documentation
// directory is required to exist.
package doccheck

import (
	"bufio"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// linkSkipDirs are directory names never descended into.
var linkSkipDirs = map[string]bool{
	".git":         true,
	".tools":       true,
	".claude":      true,
	"node_modules": true,
	"dist":         true,
	"bin":          true,
	"testdata":     true,
}

var (
	// linkInlineRe matches the destination part of an inline link or image:
	// ](target) or ](<target> "title").
	linkInlineRe = regexp.MustCompile(`\]\(\s*(<[^>]*>|[^)\s]+)(?:\s+(?:"[^"]*"|'[^']*'|\([^)]*\)))?\s*\)`)
	// linkRefDefRe matches a reference-style definition: [label]: target.
	linkRefDefRe = regexp.MustCompile(`^ {0,3}\[([^\]]+)\]:\s*(<[^>]*>|\S+)`)
	// linkSchemeRe matches a URL scheme such as https: or mailto:.
	linkSchemeRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)
	// linkCodeSpanRe matches inline code spans (single or double backticks).
	linkCodeSpanRe = regexp.MustCompile("``.*?``|`[^`]*`")
	// linkFenceRe matches the opening or closing line of a fenced code block.
	linkFenceRe = regexp.MustCompile("^ {0,3}(`{3,}|~{3,})")
	// linkConfigDocRe matches doc/<...>.md paths in config files.
	linkConfigDocRe = regexp.MustCompile(`(?:^|[^A-Za-z0-9_./-])(doc/[A-Za-z0-9_./-]*?\.md)\b`)
)

// linkRepoRoot finds the repository root: the nearest ancestor of the test's
// working directory that holds go.mod.
func linkRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("no go.mod found above the test working directory")
		}
		dir = parent
	}
}

// linkWalk calls fn for every regular file under root, skipping linkSkipDirs.
// rel is slash-separated and relative to root.
func linkWalk(root string, fn func(rel string) error) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != root && linkSkipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		return fn(filepath.ToSlash(rel))
	})
}

// linkExists reports whether the slash-separated path rel (relative to root,
// already cleaned, not escaping root) exists with exactly this spelling. Each
// component is matched against the parent's directory entries, so case
// differences are reported as missing even on case-insensitive file systems.
func linkExists(root, rel string) bool {
	if rel == "." || rel == "" {
		return true
	}
	dir := root
	parts := strings.Split(rel, "/")
	for i, part := range parts {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return false
		}
		var found fs.DirEntry
		for _, e := range entries {
			if e.Name() == part {
				found = e
				break
			}
		}
		if found == nil {
			return false
		}
		next := filepath.Join(dir, part)
		if i < len(parts)-1 {
			info, err := os.Stat(next)
			if err != nil || !info.IsDir() {
				return false
			}
		}
		dir = next
	}
	return true
}

// linkTarget normalises a raw link destination. It returns ok=false for
// destinations that are out of scope (absolute URLs, mailto:, pure fragments,
// empty targets).
func linkTarget(raw string) (target string, ok bool) {
	t := strings.TrimSpace(raw)
	if strings.HasPrefix(t, "<") && strings.HasSuffix(t, ">") {
		t = strings.TrimSpace(t[1 : len(t)-1])
	}
	if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") || linkSchemeRe.MatchString(t) {
		return "", false
	}
	if i := strings.IndexAny(t, "#?"); i >= 0 {
		t = t[:i]
	}
	if t == "" {
		return "", false
	}
	if dec, err := url.PathUnescape(t); err == nil {
		t = dec
	}
	return t, true
}

// linkResolve resolves target against the slash-separated directory baseDir
// (relative to the root). A leading / resolves from the root. It returns
// ok=false when the result escapes the root.
func linkResolve(baseDir, target string) (string, bool) {
	var p string
	if strings.HasPrefix(target, "/") {
		p = path.Clean(strings.TrimLeft(target, "/"))
	} else {
		p = path.Clean(path.Join(baseDir, target))
	}
	if p == ".." || strings.HasPrefix(p, "../") {
		return p, false
	}
	return p, true
}

// linkCheckMarkdown checks every markdown file under root and returns one
// problem string per broken relative link.
func linkCheckMarkdown(root string) ([]string, error) {
	var problems []string
	err := linkWalk(root, func(rel string) error {
		if !strings.EqualFold(path.Ext(rel), ".md") {
			return nil
		}
		f, err := os.Open(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			return err
		}
		defer f.Close()

		baseDir := path.Dir(rel)
		var fenceChar byte
		fenceLen := 0
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
		lineNo := 0
		for sc.Scan() {
			lineNo++
			line := sc.Text()
			if m := linkFenceRe.FindStringSubmatch(line); m != nil {
				marker := m[1]
				if fenceLen == 0 {
					fenceChar, fenceLen = marker[0], len(marker)
					continue
				}
				if marker[0] == fenceChar && len(marker) >= fenceLen &&
					strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(line), string(fenceChar))) == "" {
					fenceChar, fenceLen = 0, 0
				}
				continue
			}
			if fenceLen > 0 {
				continue
			}
			text := linkCodeSpanRe.ReplaceAllString(line, "")

			var raws []string
			if m := linkRefDefRe.FindStringSubmatch(text); m != nil && !strings.HasPrefix(m[1], "^") {
				raws = append(raws, m[2])
			}
			for _, m := range linkInlineRe.FindAllStringSubmatch(text, -1) {
				raws = append(raws, m[1])
			}
			for _, raw := range raws {
				target, ok := linkTarget(raw)
				if !ok {
					continue
				}
				resolved, inside := linkResolve(baseDir, target)
				if inside && linkExists(root, resolved) {
					continue
				}
				problems = append(problems, fmt.Sprintf(
					"%s:%d: link target %q does not exist (resolved to %q); fix or remove the link",
					rel, lineNo, raw, resolved))
			}
		}
		return sc.Err()
	})
	return problems, err
}

// linkIsConfigFile reports whether rel is one of the config files whose
// doc/<...>.md mentions must resolve.
func linkIsConfigFile(rel string) bool {
	switch rel {
	case "compose.yaml", "Dockerfile", ".env.example":
		return true
	}
	if !strings.HasPrefix(rel, "configs/") {
		return false
	}
	switch path.Ext(rel) {
	case ".yaml", ".yml", ".conf", ".inc":
		return true
	}
	return false
}

// linkCheckConfigDocs checks doc/<...>.md mentions in config files under root.
func linkCheckConfigDocs(root string) ([]string, error) {
	var problems []string
	err := linkWalk(root, func(rel string) error {
		if !linkIsConfigFile(rel) {
			return nil
		}
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			return err
		}
		for i, line := range strings.Split(string(data), "\n") {
			for _, m := range linkConfigDocRe.FindAllStringSubmatch(line, -1) {
				p := path.Clean(m[1])
				if linkExists(root, p) {
					continue
				}
				problems = append(problems, fmt.Sprintf(
					"%s:%d: document path %q does not exist; fix or remove the reference",
					rel, i+1, m[1]))
			}
		}
		return nil
	})
	return problems, err
}

func linkReport(t *testing.T, problems []string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	sort.Strings(problems)
	for _, p := range problems {
		t.Error(p)
	}
}

func TestMarkdownRelativeLinksResolve(t *testing.T) {
	root := linkRepoRoot(t)
	problems, err := linkCheckMarkdown(root)
	linkReport(t, problems, err)
}

func TestConfigDocPathsResolve(t *testing.T) {
	root := linkRepoRoot(t)
	problems, err := linkCheckConfigDocs(root)
	linkReport(t, problems, err)
}

// TestLinkCheckerDetectsBrokenLinks runs the checkers on a synthetic tree so
// the detection logic itself is covered independently of the real docs.
func TestLinkCheckerDetectsBrokenLinks(t *testing.T) {
	root := t.TempDir()
	write := func(rel, content string) {
		t.Helper()
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("guide/Target.md", "# target\n")
	write("guide/index.md", strings.Join([]string{
		"[ok](Target.md#section)",               // 1 fine
		"[ok-root](/guide/Target.md?x=1)",       // 2 fine
		"[web](https://example.com/missing.md)", // 3 skipped
		"[mail](mailto:someone@example.com)",    // 4 skipped
		"[frag](#local)",                        // 5 skipped
		"`[code](missing-in-span.md)`",          // 6 skipped
		"```",                                   // 7
		"[fenced](missing-in-fence.md)",         // 8 skipped
		"```",                                   // 9
		"[case](target.md)",                     // 10 broken: wrong case
		"![img](missing.png \"title\")",         // 11 broken
		"[ref]: ../nope/gone.md#x",              // 12 broken
		"[escape](../../outside.md)",            // 13 broken: escapes root
		"[dir](../guide/)",                      // 14 fine
	}, "\n")+"\n")
	write("node_modules/pkg/README.md", "[x](missing.md)\n")
	write("configs/app.yaml", "# see doc/features/gone.md and doc/ok.md\n")
	write("doc/ok.md", "# ok\n")
	write("compose.yaml", "# doc/deployment/README.md 3.2\n")

	got, err := linkCheckMarkdown(root)
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(got)
	wantLines := []string{"guide/index.md:10:", "guide/index.md:11:", "guide/index.md:12:", "guide/index.md:13:"}
	if len(got) != len(wantLines) {
		t.Fatalf("markdown problems = %d, want %d:\n%s", len(got), len(wantLines), strings.Join(got, "\n"))
	}
	for i, w := range wantLines {
		if !strings.HasPrefix(got[i], w) || !strings.Contains(got[i], "fix or remove the link") {
			t.Errorf("problem %d = %q, want prefix %q", i, got[i], w)
		}
	}

	got, err = linkCheckConfigDocs(root)
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(got)
	if len(got) != 2 ||
		!strings.HasPrefix(got[0], "compose.yaml:1:") || !strings.Contains(got[0], "doc/deployment/README.md") ||
		!strings.HasPrefix(got[1], "configs/app.yaml:1:") || !strings.Contains(got[1], "doc/features/gone.md") {
		t.Fatalf("config problems:\n%s", strings.Join(got, "\n"))
	}
}
