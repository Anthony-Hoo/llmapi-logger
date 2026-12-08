package insights

import (
	"os"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// customAgentHeaders is the published custom-client contract (user-facing
// description in doc/deployment/insights-and-agent-headers.md): the default
// vocabulary's custom client must read every one of these headers and the
// header allowlist must keep them.
var customAgentHeaders = []string{"X-Agent-Session-Id", "X-Agent-Id", "X-Agent-Parent-Id", "X-Agent-Role", "X-Agent-Name"}

func TestCustomAgentHeadersAreReadAndAllowlisted(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("vocabulary_default.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Clients map[string]struct {
			RootHeaders   []string `yaml:"root_headers"`
			NodeHeaders   []string `yaml:"node_headers"`
			ParentHeaders []string `yaml:"parent_headers"`
			NameHeaders   []string `yaml:"name_headers"`
			RoleHeaders   []struct {
				Header string `yaml:"header"`
			} `yaml:"role_headers"`
		} `yaml:"clients"`
	}
	if err := yaml.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	custom, found := document.Clients["custom"]
	if !found {
		t.Fatal("default vocabulary has no custom client")
	}
	var declared []string
	declared = append(declared, custom.RootHeaders...)
	declared = append(declared, custom.NodeHeaders...)
	declared = append(declared, custom.ParentHeaders...)
	declared = append(declared, custom.NameHeaders...)
	for _, role := range custom.RoleHeaders {
		declared = append(declared, role.Header)
	}
	for _, header := range customAgentHeaders {
		if !slices.Contains(declared, strings.ToLower(header)) {
			t.Errorf("custom client does not read %s; declared %v", header, declared)
		}
		if !slices.Contains(DefaultVocabulary().HeaderAllowlist(), strings.ToLower(header)) {
			t.Errorf("%s is not in the header allowlist", header)
		}
	}
}
