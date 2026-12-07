package agentdist

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"llmapi-logger/internal/agentapi"
	"llmapi-logger/internal/agentcli"
)

// skillFiles reads every file of the repository's Skill, by slash path.
func skillFiles(t *testing.T) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(realSkillDir, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		relative, _ := filepath.Rel(realSkillDir, path)
		files[filepath.ToSlash(relative)] = strings.ReplaceAll(string(data), "\r\n", "\n")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestSkillFrontmatter(t *testing.T) {
	content := skillFiles(t)["SKILL.md"]
	if !strings.HasPrefix(content, "---\n") {
		t.Fatal("SKILL.md does not start with YAML frontmatter")
	}
	end := strings.Index(content[4:], "\n---\n")
	if end < 0 {
		t.Fatal("SKILL.md frontmatter is not closed")
	}
	fields := map[string]string{}
	for _, line := range strings.Split(content[4:4+end], "\n") {
		key, value, ok := strings.Cut(line, ": ")
		if !ok || strings.HasPrefix(line, " ") {
			t.Fatalf("frontmatter line is not a simple key: value pair: %q", line)
		}
		if _, dup := fields[key]; dup {
			t.Fatalf("frontmatter key %s repeated", key)
		}
		fields[key] = value
	}
	if len(fields) != 2 {
		t.Fatalf("frontmatter keys %v, want name and description", fields)
	}
	name := fields["name"]
	if !regexp.MustCompile(`^[a-z0-9-]{1,64}$`).MatchString(name) || name != SkillName || strings.Contains(name, "claude") || strings.Contains(name, "anthropic") {
		t.Fatalf("name %q", name)
	}
	description := fields["description"]
	if description == "" || len(description) > 1024 || strings.ContainsAny(description, "<>") {
		t.Fatalf("description is empty, longer than 1024 characters or contains angle brackets (%d characters)", len(description))
	}
	if strings.HasPrefix(description, "I ") || strings.HasPrefix(description, "You ") || strings.HasPrefix(description, "Use this") {
		t.Fatal("description is not written in the third person")
	}
	if !strings.Contains(description, "Use when") {
		t.Fatal("description does not say when to use the Skill")
	}
	// A YAML plain scalar must not contain ": " or start with a special character.
	if strings.Contains(description, ": ") || strings.ContainsAny(description[:1], "&*!|>'\"%@`{[") {
		t.Fatal("description is not a safe YAML plain scalar")
	}
	if lines := strings.Count(content, "\n"); lines >= 500 {
		t.Fatalf("SKILL.md has %d lines; keep it under 500", lines)
	}
}

func TestSkillVersionMatchesClient(t *testing.T) {
	if version := strings.TrimSpace(skillFiles(t)["VERSION"]); version != agentapi.LatestVersion || version != agentcli.Version {
		t.Fatalf("VERSION %q, client %q, latest %q", version, agentcli.Version, agentapi.LatestVersion)
	}
}

func TestSkillLayoutAndLinks(t *testing.T) {
	files := skillFiles(t)
	want := []string{"SKILL.md", "VERSION", "references/analysis.md", "references/config.md", "references/requests.md",
		"references/troubleshooting.md", "references/usage.md", "references/weekly.md"}
	if len(files) != len(want) {
		t.Fatalf("Skill files %d, want %v", len(files), want)
	}
	for _, name := range want {
		if _, ok := files[name]; !ok {
			t.Fatalf("missing %s", name)
		}
	}
	for _, link := range regexp.MustCompile(`\]\((references/[a-z-]+\.md)\)`).FindAllStringSubmatch(files["SKILL.md"], -1) {
		if _, ok := files[link[1]]; !ok {
			t.Errorf("SKILL.md links to missing %s", link[1])
		}
	}
	for _, reference := range want[2:] {
		if !strings.Contains(files["SKILL.md"], "("+reference+")") {
			t.Errorf("SKILL.md does not link %s", reference)
		}
	}
}

// TestSkillPublicContent keeps the Skill free of real environment data: the
// only hosts are example.com names.
func TestSkillPublicContent(t *testing.T) {
	hostPattern := regexp.MustCompile(`https?://([^/\s"'` + "`" + `)]+)`)
	for name, content := range skillFiles(t) {
		for _, match := range hostPattern.FindAllStringSubmatch(content, -1) {
			if host := match[1]; host != "example.com" && !strings.HasSuffix(host, ".example.com") {
				t.Errorf("%s names host %q", name, host)
			}
		}
		for _, forbidden := range []string{`C:\Users\`, "/home/", "/Users/", "BEGIN "} {
			if strings.Contains(content, forbidden) {
				t.Errorf("%s contains %q", name, forbidden)
			}
		}
		if secret := regexp.MustCompile(`(lla_|sk-)[A-Za-z0-9_-]{8,}`).FindString(content); secret != "" {
			t.Errorf("%s contains something shaped like a credential: %q", name, secret)
		}
	}
}

// Section headings of troubleshooting.md: server codes and client-local codes
// (agentapi.CodeSpec.Local) are listed apart.
const (
	troubleshootingServerSection = "## Errors from the server"
	troubleshootingClientSection = "## Errors from the client itself"
)

// TestTroubleshootingCoversEveryCode: troubleshooting.md has exactly one row
// per code of agentapi's error table, with the table's exit code, under the
// section that says who produces it; and every code it lists still exists.
// An agent decides what to do by error.code alone, so a missing row leaves it
// without a recovery, a row for a removed code teaches it a code it will never
// see, and a code in the wrong section sends it to look for the cause on the
// wrong side (a client-local code never reaches the server's logs).
func TestTroubleshootingCoversEveryCode(t *testing.T) {
	content := skillFiles(t)["references/troubleshooting.md"]
	rowPattern := regexp.MustCompile("^\\| `([A-Z_]+)` \\| ([0-9]) \\|")
	section := ""
	rows := map[agentapi.Code]struct {
		exit    string
		section string
	}{}
	for _, line := range strings.Split(content, "\n") {
		if strings.HasPrefix(line, "## ") {
			section = line
			continue
		}
		match := rowPattern.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		code := agentapi.Code(match[1])
		if _, dup := rows[code]; dup {
			t.Errorf("troubleshooting.md has two rows for %s; keep one row per error code.", code)
		}
		rows[code] = struct {
			exit    string
			section string
		}{match[2], section}
		spec, ok := agentapi.Lookup(code)
		if !ok {
			t.Errorf("troubleshooting.md has a row for %s, which is not in agentapi's error table; remove the row or rename it to the real code, because an agent will never see this code.", code)
			continue
		}
		want := troubleshootingServerSection
		if spec.Local {
			want = troubleshootingClientSection
		}
		if section != want {
			t.Errorf("troubleshooting.md lists %s under %q, but agentapi says it is a %s code; move the row to %q so the agent looks for the cause on the right side.",
				code, section, map[bool]string{true: "client-local", false: "server"}[spec.Local], want)
		}
	}
	for _, spec := range agentapi.Codes() {
		row, ok := rows[spec.Code]
		if !ok {
			t.Errorf("troubleshooting.md has no row for %s; add one with its exit code and what the agent should do, because agents decide by error.code alone.", spec.Code)
			continue
		}
		if row.exit != strconv.Itoa(spec.ExitCode) {
			t.Errorf("troubleshooting.md gives %s exit %s, agentapi's error table says %d; correct the row.", spec.Code, row.exit, spec.ExitCode)
		}
	}
}

// skillSection returns the body of the "## title" section of a Markdown file.
func skillSection(t *testing.T, content, title string) string {
	t.Helper()
	start := strings.Index(content, "\n## "+title+"\n")
	if start < 0 {
		t.Fatalf("SKILL.md has no %q section; the checks of the Skill against the client read it, so keep the heading.", "## "+title)
	}
	body := content[start+len("\n## "+title+"\n"):]
	if end := strings.Index(body, "\n## "); end >= 0 {
		body = body[:end]
	}
	return body
}

// TestSkillCommandGroupsMatchCLI: the "Command groups" list of SKILL.md names
// every llmaudit command, and only real ones, written as `group a|b|c` or as
// a single `command`. It is the agent's map of what exists; a command missing
// from it is one the agent does not know to use, and a command that no longer
// exists fails with INVALID_ARGUMENT unknown_command.
func TestSkillCommandGroupsMatchCLI(t *testing.T) {
	section := skillSection(t, skillFiles(t)["SKILL.md"], "Command groups")
	documented := map[string]bool{}
	for _, line := range strings.Split(section, "\n") {
		if !strings.HasPrefix(line, "- ") {
			continue
		}
		for _, span := range regexp.MustCompile("`([^`]+)`").FindAllStringSubmatch(line, -1) {
			words := strings.Fields(span[1])
			switch len(words) {
			case 1:
				documented[words[0]] = true
			case 2:
				for _, command := range strings.Split(words[1], "|") {
					documented[words[0]+" "+command] = true
				}
			default:
				t.Errorf("SKILL.md Command groups lists %q; write a group as `group a|b|c` or a command on its own.", span[1])
			}
		}
	}
	existing := map[string]bool{}
	for _, route := range agentcli.Routes() {
		existing[route.Command] = true
	}
	if len(existing) < 30 {
		t.Fatalf("agentcli.Routes() names only %d commands; the extraction is broken", len(existing))
	}
	for command := range existing {
		if !documented[command] {
			t.Errorf("SKILL.md Command groups does not list `%s`; add it to its group's line so agents know the command exists.", command)
		}
	}
	for command := range documented {
		if !existing[command] {
			t.Errorf("SKILL.md Command groups lists `%s`, which is not an llmaudit command; remove it or use the real name.", command)
		}
	}
}

// TestSkillExitCodeTable: the exit code table of SKILL.md has one row for each
// exit code the client uses and no other, and every error code a row names in
// backticks exits with that row's code. Agents branch on the exit code before
// they read error.code (exit 4: stop and ask the user to log in; exit 5: stop),
// so a wrong row makes them retry what they must not or stop where they could
// recover.
func TestSkillExitCodeTable(t *testing.T) {
	section := skillSection(t, skillFiles(t)["SKILL.md"], "Exit codes")
	used := map[int]bool{agentapi.ExitOK: true, agentapi.ExitOperationFails: true}
	for _, spec := range agentapi.Codes() {
		used[spec.ExitCode] = true
	}
	documented := map[int]bool{}
	rowPattern := regexp.MustCompile(`^\| ([0-9]+) \|(.*)$`)
	codePattern := regexp.MustCompile("`([A-Z][A-Z_]+)`")
	for _, line := range strings.Split(section, "\n") {
		match := rowPattern.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		exit, _ := strconv.Atoi(match[1])
		if documented[exit] {
			t.Errorf("SKILL.md exit code table has two rows for exit %d; keep one.", exit)
		}
		documented[exit] = true
		if !used[exit] {
			t.Errorf("SKILL.md exit code table has a row for exit %d, which llmaudit never returns; remove it.", exit)
		}
		for _, code := range codePattern.FindAllStringSubmatch(match[2], -1) {
			spec, ok := agentapi.Lookup(agentapi.Code(code[1]))
			if !ok {
				t.Errorf("SKILL.md exit code table names %s under exit %d, but that is not an error code; use the real code from agentapi.", code[1], exit)
			} else if spec.ExitCode != exit {
				t.Errorf("SKILL.md exit code table names %s under exit %d, but it exits with %d; move it to the right row.", code[1], exit, spec.ExitCode)
			}
		}
	}
	for exit := range used {
		if !documented[exit] {
			t.Errorf("SKILL.md exit code table has no row for exit %d, which llmaudit returns; add a row saying what the agent does.", exit)
		}
	}
}

// placeholders stand in for the <name> placeholders of command lines in the
// Skill. An unknown placeholder fails the test, so a new one is added here on
// purpose.
var placeholders = map[string]string{
	"id":              "12345",
	"audit-id":        "apx_k5qwy3dfmzxw4ztsnb2xa4dqm4",
	"session-id":      "agt_5d0c9b8a7f6e5d4c3b2a1f0e",
	"tree-id":         "5d0c9b8a7f6e5d4c3b2a1f0e",
	"analysis-id":     "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	"conversation-id": "conv_3f9a3f9a3f9a3f9a3f9a3f9a3f9a3f9a3f9a3f9a3f9a3f9a3f9a3f9a3f9a3f9a",
	"plan-id":         "pln_0123456789abcdef",
	"kind":            "content-rule",
	"server":          "https://audit.example.com",
	"suggestion-id":   "42",
	"pattern":         "example",
	"session":         "ses_123",
	"version":         "1763500000000000000",
}

var placeholderPattern = regexp.MustCompile(`<([a-z-]+)>`)

// skillCommands extracts every llmaudit command line from the Skill: lines in
// fenced code blocks and inline code spans that start with "llmaudit ".
func skillCommands(t *testing.T) map[string][]string {
	t.Helper()
	commands := map[string][]string{}
	spanPattern := regexp.MustCompile("`([^`]+)`")
	for name, content := range skillFiles(t) {
		if !strings.HasSuffix(name, ".md") {
			continue
		}
		fenced := false
		scanner := bufio.NewScanner(strings.NewReader(content))
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(strings.TrimSpace(line), "```") {
				fenced = !fenced
				continue
			}
			if fenced {
				if strings.HasPrefix(strings.TrimSpace(line), "llmaudit ") {
					commands[name] = append(commands[name], strings.TrimSpace(line))
				}
				continue
			}
			for _, span := range spanPattern.FindAllStringSubmatch(line, -1) {
				if strings.HasPrefix(span[1], "llmaudit ") {
					commands[name] = append(commands[name], span[1])
				}
			}
		}
	}
	return commands
}

// shellWords splits a command line like a POSIX shell for the subset the
// Skill uses: blanks, single and double quotes.
func shellWords(line string) ([]string, error) {
	var words []string
	var current strings.Builder
	inWord, quote := false, rune(0)
	for _, char := range line {
		switch {
		case quote != 0:
			if char == quote {
				quote = 0
			} else {
				current.WriteRune(char)
			}
		case char == '\'' || char == '"':
			quote, inWord = char, true
		case char == ' ' || char == '\t':
			if inWord {
				words = append(words, current.String())
				current.Reset()
				inWord = false
			}
		case strings.ContainsRune("|&;<>()$`\\*?[]#~", char):
			return nil, errors.New("unquoted shell metacharacter " + string(char))
		default:
			current.WriteRune(char)
			inWord = true
		}
	}
	if quote != 0 {
		return nil, errors.New("unterminated quote")
	}
	if inWord {
		words = append(words, current.String())
	}
	return words, nil
}

// commandRunner runs command lines through the real client against a fake
// server that answers everything successfully.
type commandRunner struct {
	t           *testing.T
	home        string
	credentials string
}

func newCommandRunner(t *testing.T) *commandRunner {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(fakeFacade))
	t.Cleanup(server.Close)
	work := t.TempDir()
	t.Chdir(work)
	writeTestFile(t, filepath.Join(work, "settings.json"), `{}`)
	writeTestFile(t, filepath.Join(work, "labels.json"), `{"labels":[]}`)
	return &commandRunner{
		t:    t,
		home: filepath.Join(t.TempDir(), "state"),
		credentials: `{"server":"` + server.URL + `","token":"` + agentapi.TokenPrefix + strings.Repeat("A", agentapi.TokenEncodedChars) +
			`","expires_at":"2030-01-01T00:00:00Z","role":"admin","tier":"write"}`,
	}
}

// check reports why line is not accepted by llmaudit, or nil. A command the
// parser or the local validation rejects fails with INVALID_ARGUMENT before
// any request; every other outcome (success, NO_TTY for the key prompt,
// LOGIN_TIMEOUT for a login nobody approves) means the line was accepted.
func (runner *commandRunner) check(line string) error {
	for _, match := range placeholderPattern.FindAllStringSubmatch(line, -1) {
		if _, ok := placeholders[match[1]]; !ok {
			return errors.New("unknown placeholder <" + match[1] + ">")
		}
	}
	expanded := placeholderPattern.ReplaceAllStringFunc(line, func(match string) string {
		return placeholders[match[1:len(match)-1]]
	})
	words, err := shellWords(expanded)
	if err != nil {
		return err
	}
	if len(words) == 0 || words[0] != "llmaudit" {
		return errors.New("does not start with llmaudit")
	}
	// Fresh credentials every time: a logout line removes them.
	writeTestFile(runner.t, filepath.Join(runner.home, "credentials.json"), runner.credentials)
	var stdout, stderr bytes.Buffer
	env := &agentcli.Env{
		Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr,
		Getenv: func(name string) string {
			if name == "LLMAUDIT_HOME" {
				return runner.home
			}
			return ""
		},
		HomeDir:          func() (string, error) { return "", errors.New("no home directory in tests") },
		Hostname:         func() (string, error) { return "test-host", nil },
		OpenBrowser:      func(string) error { return nil },
		LoginTimeout:     50 * time.Millisecond,
		UTCOffsetMinutes: func() int { return 0 },
	}
	exit := agentcli.Run(words[1:], env)
	if exit == agentapi.ExitOK {
		return nil
	}
	last := strings.TrimSpace(stderr.String())
	if index := strings.LastIndex(last, "\n"); index >= 0 {
		last = last[index+1:]
	}
	var failure agentapi.ErrorEnvelope
	if err := json.Unmarshal([]byte(last), &failure); err != nil {
		return errors.New("exit " + strconv.Itoa(exit) + " without a failure envelope")
	}
	if failure.Error.Code == agentapi.CodeInvalidArgument {
		return errors.New("rejected by llmaudit: " + failure.Error.Message)
	}
	return nil
}

// TestSkillCommandsParse checks that every command line of the Skill is
// accepted by the client's parser and local validation.
func TestSkillCommandsParse(t *testing.T) {
	commands := skillCommands(t)
	total := 0
	for _, lines := range commands {
		total += len(lines)
	}
	if total < 60 {
		t.Fatalf("found only %d command lines in the Skill; the extraction is broken", total)
	}
	runner := newCommandRunner(t)
	for file, lines := range commands {
		for _, line := range lines {
			if err := runner.check(line); err != nil {
				t.Errorf("%s: %q: %v", file, line, err)
			}
		}
	}
}

// TestCommandRunnerDetectsBadLines makes sure the check above can fail.
func TestCommandRunnerDetectsBadLines(t *testing.T) {
	runner := newCommandRunner(t)
	for _, line := range []string{
		"llmaudit requests list --bogus",
		"llmaudit requests lists",
		"llmaudit config show --kind nope",
		"llmaudit requests export 12345 --what everything --out x.json",
		"llmaudit requests get",
		"llmaudit analysis session 0123 --pack",
		"llmaudit config set --kind content-rule --set api_key=x",
		"llmaudit apply <unknown>",
	} {
		if runner.check(line) == nil {
			t.Errorf("%q passed the check", line)
		}
	}
	if err := runner.check("llmaudit requests list --since 2h"); err != nil {
		t.Fatalf("a valid line failed: %v", err)
	}
}

// fakeFacade answers every facade request successfully: reads with a
// read envelope, exports with content, everything else with a plain success.
func fakeFacade(writer http.ResponseWriter, request *http.Request) {
	_, _ = io.Copy(io.Discard, request.Body)
	writer.Header().Set(agentapi.HeaderLatest, agentapi.LatestVersion)
	writer.Header().Set(agentapi.HeaderMin, agentapi.MinVersion)
	switch {
	case strings.Contains(request.URL.Path, "/export/"):
		writer.Header().Set("Content-Type", "application/octet-stream")
		_, _ = io.WriteString(writer, "exported content")
	case request.Method == http.MethodGet:
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"ok":true,"data":{"items":[],"next_cursor":""},"meta":{"state":"ok","complete":true,"incomplete_reason":""}}`)
	case strings.HasSuffix(request.URL.Path, "/test-model"):
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"ok":true,"data":{"ok":true}}`)
	default:
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"ok":true,"data":{"plan_id":"pln_1","applied":true}}`)
	}
}

func TestShellWords(t *testing.T) {
	words, err := shellWords(`llmaudit config set --set-json keywords='["a b"]' --set "x=y z"`)
	if err != nil || strings.Join(words, "|") != `llmaudit|config|set|--set-json|keywords=["a b"]|--set|x=y z` {
		t.Fatalf("%q, %v", words, err)
	}
	for _, line := range []string{"llmaudit a; rm", "llmaudit $(x)", "llmaudit 'open", "llmaudit *.json"} {
		if _, err := shellWords(line); err == nil {
			t.Errorf("%q accepted", line)
		}
	}
}

// The Skill's examples use ids of the real shapes (placeholders such as
// <audit-id>), never made-up ones like 12345 or ses_123, and it explains the
// notice field every _untrusted response carries.
func TestSkillUsesRealIDShapesAndExplainsNotice(t *testing.T) {
	files := skillFiles(t)
	for name, content := range files {
		for _, fake := range []*regexp.Regexp{regexp.MustCompile(`\b12345\b`), regexp.MustCompile(`\bses_123\b`), regexp.MustCompile(`\bconv_123\b`),
			regexp.MustCompile(`\b0123456789abcdef0123456789abcdef`)} {
			if fake.MatchString(content) {
				t.Errorf("%s uses a made-up id (%s)", name, fake)
			}
		}
	}
	if skill := files["SKILL.md"]; !strings.Contains(skill, "`notice`") || !strings.Contains(skill, "PowerShell") {
		t.Error("SKILL.md does not explain notice or PowerShell quoting")
	}
}
