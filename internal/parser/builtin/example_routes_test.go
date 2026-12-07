package builtin_test

// This file guards the link between the example configs and the built-in
// parser registry: every parser an example route names must be registered,
// and every registered parser must be reachable through an example route.
// config.Validate only requires a non-empty parser name, so without this
// check a mismatch would surface only when a request is parsed.

import (
	"os"
	"path/filepath"
	"testing"

	"go.yaml.in/yaml/v3"

	"llmapi-logger/internal/parser/builtin"
)

func TestExampleRoutesMatchParserRegistry(t *testing.T) {
	t.Parallel()
	registry := builtin.Registry()
	used := map[string]bool{}
	for _, name := range []string{"audit-proxy.example.yaml", "audit-proxy.docker.yaml"} {
		content, err := os.ReadFile(filepath.Join("..", "..", "..", "configs", name))
		if err != nil {
			t.Fatal(err)
		}
		var document struct {
			Routes []struct {
				ID     string `yaml:"id"`
				Parser string `yaml:"parser"`
			} `yaml:"routes"`
		}
		if err := yaml.Unmarshal(content, &document); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(document.Routes) == 0 {
			t.Fatalf("%s has no routes", name)
		}
		for _, route := range document.Routes {
			if _, ok := registry.Lookup(route.Parser); !ok {
				t.Errorf("%s route %q names parser %q, which is not a built-in parser. Every example route must name a parser registered in internal/parser/builtin; fix the name or add the adapter there.", name, route.ID, route.Parser)
			}
			used[route.Parser] = true
		}
	}
	for _, parserName := range registry.Names() {
		if !used[parserName] {
			t.Errorf("built-in parser %q is used by no route in the example configs. A new parser must ship with an example route in both configs/audit-proxy.example.yaml and configs/audit-proxy.docker.yaml.", parserName)
		}
	}
}
