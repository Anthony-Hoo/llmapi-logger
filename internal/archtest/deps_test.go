// Package archtest holds repository-wide architecture checks that do not
// belong to any single production package.
package archtest

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// depsModuleRoot is the module root relative to this package directory, where
// go test runs.
const depsModuleRoot = "../.."

// depsAllowedDirect is the complete set of direct requirements in go.mod.
// The proxy is a single-node binary: every extra module widens the supply
// chain, the license review and the deployment surface, so a new direct
// dependency is a deliberate decision recorded here, together with its
// license, in the same change that adds it.
var depsAllowedDirect = []string{
	"github.com/jackc/pgx/v5",       // MIT
	"github.com/klauspost/compress", // BSD-3-Clause
	"go.yaml.in/yaml/v3",            // MIT and Apache-2.0
	"modernc.org/sqlite",            // BSD-3-Clause
}

// depsForbidden lists packages (exact path) or module prefixes (ending in
// "/") that no command may link. They stand for runtime extension and
// infrastructure the project rejected on purpose: dynamic plugins, script
// interpreters, WASM runtimes, policy engines, message queues and separate
// analytical stores. Inspection modules are compiled in through a static
// registry and audit data lives in PostgreSQL plus the local spool; loading
// code at run time or adding another data plane would bring isolation,
// supply-chain and deployment problems a single-node audit proxy must not
// carry, and would let unreviewed logic sit in front of NewAPI.
var depsForbidden = []string{
	"plugin",
	"github.com/hashicorp/go-plugin/",
	"github.com/traefik/yaegi/",
	"github.com/dop251/goja/",
	"github.com/robertkrimen/otto/",
	"github.com/yuin/gopher-lua/",
	"github.com/tetratelabs/wazero/",
	"github.com/wasmerio/",
	"github.com/bytecodealliance/",
	"github.com/open-policy-agent/",
	"github.com/google/cel-go/",
	"github.com/marcboeker/go-duckdb/",
	"github.com/duckdb/",
	"github.com/apache/arrow/",
	"github.com/parquet-go/",
	"github.com/segmentio/kafka-go/",
	"github.com/IBM/sarama/",
	"github.com/Shopify/sarama/",
	"github.com/confluentinc/",
	"github.com/nats-io/",
	"github.com/rabbitmq/",
}

// TestDirectDependenciesArePinned keeps the direct requirements of go.mod
// equal to depsAllowedDirect, so a new module cannot slip in unnoticed.
func TestDirectDependenciesArePinned(t *testing.T) {
	got := depsDirectRequires(t, filepath.Join(depsModuleRoot, "go.mod"))
	if len(got) == 0 {
		t.Fatal("go.mod parsed to no direct requirements; the guard would assert nothing")
	}
	for _, path := range got {
		if !slices.Contains(depsAllowedDirect, path) {
			t.Errorf("go.mod adds direct dependency %s that is not registered: direct dependencies are pinned because each one widens the supply chain and license surface of a single-node binary; drop it, or add it to depsAllowedDirect in internal/archtest/deps_test.go with its license noted in the same change", path)
		}
	}
	for _, path := range depsAllowedDirect {
		if !slices.Contains(got, path) {
			t.Errorf("depsAllowedDirect registers %s but go.mod no longer requires it directly: remove it from internal/archtest/deps_test.go so the pinned list matches go.mod", path)
		}
	}
}

// TestNoForbiddenRuntimePackages fails when any command links a package from
// depsForbidden. It only catches the named packages; a home-grown equivalent
// (an embedded interpreter, a queue, a second store) is still out of scope
// and is left to review.
func TestNoForbiddenRuntimePackages(t *testing.T) {
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go tool not available")
	}
	cmd := exec.Command(goTool, "list", "-deps", "./cmd/...")
	cmd.Dir = depsModuleRoot
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, output)
	}
	sawProxy := false
	for _, line := range strings.Split(string(output), "\n") {
		pkg := strings.TrimSpace(line)
		if pkg == "llmapi-logger/cmd/audit-proxy" {
			sawProxy = true
		}
		for _, banned := range depsForbidden {
			if pkg == banned || pkg == strings.TrimSuffix(banned, "/") || (strings.HasSuffix(banned, "/") && strings.HasPrefix(pkg, banned)) {
				t.Errorf("a command links %s: the proxy does not load plugins, run scripts or WASM, call a policy engine, or ship to a message queue or extra analytical store; implement the check as a compiled-in module behind the static registry and keep audit data in PostgreSQL, instead of adding this package", pkg)
			}
		}
	}
	if !sawProxy {
		t.Fatal("go list -deps ./cmd/... did not list llmapi-logger/cmd/audit-proxy; the guard would assert nothing")
	}
}

// depsDirectRequires returns the module paths go.mod requires without an
// "// indirect" marker, from both block and single-line require directives.
func depsDirectRequires(t *testing.T, path string) []string {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	var direct []string
	inBlock := false
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		var entry string
		switch {
		case inBlock && line == ")":
			inBlock = false
			continue
		case inBlock:
			entry = line
		case line == "require (":
			inBlock = true
			continue
		case strings.HasPrefix(line, "require "):
			entry = strings.TrimSpace(strings.TrimPrefix(line, "require "))
		default:
			continue
		}
		if entry == "" || strings.HasPrefix(entry, "//") || strings.Contains(entry, "// indirect") {
			continue
		}
		direct = append(direct, strings.Fields(entry)[0])
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return direct
}
