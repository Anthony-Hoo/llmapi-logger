package sessionanalysis

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// skillAnalysisReference is the Skill's session analysis page, shipped to
// agents with the llmaudit client.
var skillAnalysisReference = filepath.Join("..", "..", "skill", "llmapi-audit", "references", "analysis.md")

// skillEnumValue is one value of a closed set as the Skill writes it.
var skillEnumValue = regexp.MustCompile("`([a-z][a-z_]*)`")

func readSkillAnalysisReference(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(skillAnalysisReference)
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(data), "\r\n", "\n")
}

// compareSkillValues reports where the values the Skill lists for what differ
// from the values the server accepts.
func compareSkillValues(t *testing.T, what string, documented, accepted []string) {
	t.Helper()
	seen := map[string]bool{}
	for _, value := range documented {
		if seen[value] {
			t.Errorf("skill/llmapi-audit/references/analysis.md lists %s value %q twice; list every value the server accepts exactly once.", what, value)
		}
		seen[value] = true
	}
	allowed := map[string]bool{}
	for _, value := range accepted {
		allowed[value] = true
		if !seen[value] {
			t.Errorf("skill/llmapi-audit/references/analysis.md does not list %s value %q, which the server accepts; add it, or an agent will never use it.", what, value)
		}
	}
	for _, value := range documented {
		if !allowed[value] {
			t.Errorf("skill/llmapi-audit/references/analysis.md lists %s value %q, which the server refuses with INVALID_ARGUMENT not_allowed_value; remove it or use the real value.", what, value)
		}
	}
}

// TestSkillCalibrationEnumsMatchFacet: the Skill's calibration label table and
// its --flags list name exactly the values the server accepts. An agent writes
// labels and filters from the Skill alone; a value the server does not know is
// refused (the user's stated judgement is lost), and a value the Skill leaves
// out can never be recorded. When TaskTypes, Outcomes, Collaborations,
// WorkRelevances, FrictionKinds or validFlags change, change the Skill with
// them (and bump its VERSION as a release does).
func TestSkillCalibrationEnumsMatchFacet(t *testing.T) {
	content := readSkillAnalysisReference(t)
	fields := map[string][]string{
		"task_type":      TaskTypes,
		"outcome":        Outcomes,
		"collaboration":  Collaborations,
		"work_relevance": WorkRelevances,
		"friction":       FrictionKinds,
	}
	for field, accepted := range fields {
		row := regexp.MustCompile("(?m)^\\| `" + field + "` \\| [^|]+ \\| ([^\\n]+) \\|$").FindStringSubmatch(content)
		if row == nil {
			t.Errorf("skill/llmapi-audit/references/analysis.md has no calibration label table row for %s; keep a row `| `%s` | type | values |` listing every accepted value.", field, field)
			continue
		}
		var documented []string
		for _, match := range skillEnumValue.FindAllStringSubmatch(row[1], -1) {
			documented = append(documented, match[1])
		}
		compareSkillValues(t, field, documented, accepted)
	}

	line := regexp.MustCompile("(?m)^- `--flags` filters by session flags[^\\n]*$").FindString(content)
	if line == "" {
		t.Fatal("skill/llmapi-audit/references/analysis.md has no \"- `--flags` filters by session flags (…)\" line; keep it and list every accepted flag there.")
	}
	var documented []string
	for _, match := range skillEnumValue.FindAllStringSubmatch(line, -1) {
		documented = append(documented, match[1])
	}
	accepted := make([]string, 0, len(validFlags))
	for flag := range validFlags {
		accepted = append(accepted, flag)
	}
	sort.Strings(accepted)
	compareSkillValues(t, "--flags", documented, accepted)
}
