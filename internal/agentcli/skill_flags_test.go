package agentcli

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// skillDir is the Skill shipped with this client.
var skillDir = filepath.Join("..", "..", "skill", "llmapi-audit")

var (
	skillCodeSpan  = regexp.MustCompile("`([^`\n]+)`")
	skillFlagToken = regexp.MustCompile(`(?:^|[\s'"(\[=])--([a-z][a-z0-9-]*)`)
)

// skillFlagMentions returns, per flag name, where the Skill's Markdown files
// write it inside code: an inline code span or a fenced code block.
func skillFlagMentions(t *testing.T) map[string][]string {
	t.Helper()
	mentions := map[string][]string{}
	err := filepath.WalkDir(skillDir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".md") {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		relative, _ := filepath.Rel(skillDir, path)
		name := filepath.ToSlash(relative)
		fenced := false
		for number, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
			var code []string
			switch {
			case strings.HasPrefix(strings.TrimSpace(line), "```"):
				fenced = !fenced
				continue
			case fenced:
				code = []string{line}
			default:
				for _, span := range skillCodeSpan.FindAllStringSubmatch(line, -1) {
					code = append(code, span[1])
				}
			}
			for _, text := range code {
				for _, match := range skillFlagToken.FindAllStringSubmatch(text, -1) {
					mentions[match[1]] = append(mentions[match[1]], name+":"+strconv.Itoa(number+1))
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return mentions
}

// TestSkillFlagsExist: every --flag the Skill writes in code is a flag of some
// llmaudit command, or one of the global flags --pretty and --help. An agent
// copies flags from the Skill as they are; a renamed or removed flag left in
// the Skill makes every such command fail with INVALID_ARGUMENT, and the
// agent has no other source to learn the right name from. Whole command lines
// are checked against their own command by TestSkillCommandsParse in
// internal/agentdist; this check also covers flags named on their own.
func TestSkillFlagsExist(t *testing.T) {
	known := map[string]bool{"pretty": true, "help": true}
	for _, spec := range allCommands() {
		for _, flag := range spec.Flags {
			known[flag.Name] = true
		}
	}
	mentions := skillFlagMentions(t)
	if len(mentions) < 20 {
		t.Fatalf("found only %d distinct flags in the Skill; the extraction is broken", len(mentions))
	}
	for flag, places := range mentions {
		if !known[flag] {
			t.Errorf("the Skill writes --%s (%s), but no llmaudit command has that flag; rename it to the real flag in skill/llmapi-audit or remove it.", flag, strings.Join(places, ", "))
		}
	}
}
