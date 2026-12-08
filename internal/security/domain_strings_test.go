package security

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// domainStringPattern matches the versioned domain-separation prefixes used
// for hashes, MACs and derived subkeys, e.g. "llmapi-logger/integrity-key/v1\x00".
var domainStringPattern = regexp.MustCompile(`^llmapi-logger/.+/v\d+\x00$`)

// sharedDomainStrings lists the only domain strings allowed to appear in more
// than one place, with the exact set of package directories that may declare
// them. The PostgreSQL and SQLite stores compute the same integrity payloads,
// so each declares the same three domains for the same purpose.
var sharedDomainStrings = map[string][]string{
	"llmapi-logger/capture-payload/v1\x00":        {"internal/storage/postgres", "internal/storage/sqlite"},
	"llmapi-logger/semantic-payload/v1\x00":       {"internal/storage/postgres", "internal/storage/sqlite"},
	"llmapi-logger/reconstruction-failure/v1\x00": {"internal/storage/postgres", "internal/storage/sqlite"},
}

// TestDomainStringsAreDistinct scans every non-test Go file in the module for
// string literals of the form "llmapi-logger/<purpose>/v<N>\x00" and requires
// each one to be used for exactly one purpose. These prefixes separate the
// inputs of different hashes, MACs and key derivations that share one master
// key or one hash function; if two purposes share a prefix, a digest, MAC or
// subkey computed for one can be replayed or collide with the other, and
// content-addressed objects or integrity events of different kinds can alias.
func TestDomainStringsAreDistinct(t *testing.T) {
	t.Parallel()
	root := moduleRoot(t)
	uses := map[string][]string{} // domain -> "dir/file.go:line"
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := entry.Name()
		if entry.IsDir() {
			if path != root && (strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") ||
				name == "testdata" || name == "vendor" || name == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(node ast.Node) bool {
			literal, ok := node.(*ast.BasicLit)
			if !ok || literal.Kind != token.STRING {
				return true
			}
			value, err := strconv.Unquote(literal.Value)
			if err != nil || !domainStringPattern.MatchString(value) {
				return true
			}
			position := fset.Position(literal.Pos())
			relative, _ := filepath.Rel(root, position.Filename)
			uses[value] = append(uses[value], filepath.ToSlash(relative)+":"+strconv.Itoa(position.Line))
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// Guard against a vacuous pass if the scan stops finding the code.
	const minimumDomains = 20
	if len(uses) < minimumDomains {
		t.Fatalf("domain string scan under %s found only %d distinct domains (want at least %d); fix the scan in this test before trusting its result", root, len(uses), minimumDomains)
	}

	for domain, locations := range uses {
		if len(locations) < 2 {
			continue
		}
		slices.Sort(locations)
		if allowed, ok := sharedDomainStrings[domain]; ok {
			var dirs []string
			for _, location := range locations {
				dirs = append(dirs, filepath.ToSlash(filepath.Dir(strings.SplitN(location, ":", 2)[0])))
			}
			if slices.Equal(dirs, allowed) {
				continue
			}
		}
		t.Errorf("domain string %q is used in more than one place: %s. Each hash, MAC or key derivation must have its own llmapi-logger/<purpose>/v<N> domain so their outputs can never collide or be replayed across purposes; give the new use a distinct purpose name, or declare it once and reference that constant", domain, strings.Join(locations, ", "))
	}
}

// moduleRoot walks up from the working directory to the directory that holds go.mod.
func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		} else if !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found above the test's working directory")
		}
		dir = parent
	}
}
