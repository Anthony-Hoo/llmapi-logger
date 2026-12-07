// Package archtest guards the layering of the audit proxy. It holds only
// tests: they parse the non-test sources of the module and fail when the
// forwarding and capture path starts depending on protocol parsers, query,
// retention, archive or storage implementations, when the parser handover
// packages grow beyond plain data types, when the interceptor touches files,
// subprocesses or databases, or when data-plane code dumps requests, reads
// bodies without a bound or picks up proxies from the environment.
//
// The allowlists below record today's direct imports. Only direct imports are
// checked: transitive closures (audit -> auditmodel -> conversation) are
// expected and allowed.
package archtest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const modulePath = "llmapi-logger"

// sourceFile is one parsed non-test Go file of the module.
type sourceFile struct {
	path string // slash-separated, relative to the module root
	pkg  string // import path of the containing package
	file *ast.File
	fset *token.FileSet
}

var parsedFiles []sourceFile

// moduleFiles parses every non-test .go file under the module root (all
// build tags included) once per test binary.
func moduleFiles(t *testing.T) []sourceFile {
	t.Helper()
	if parsedFiles != nil {
		return parsedFiles
	}
	root := moduleRoot(t)
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := entry.Name()
		if entry.IsDir() {
			if path != root && (name == "testdata" || name == "node_modules" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		file, parseErr := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if parseErr != nil {
			return parseErr
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return relErr
		}
		rel = filepath.ToSlash(rel)
		pkg := modulePath
		if dir := filepath.ToSlash(filepath.Dir(rel)); dir != "." {
			pkg += "/" + dir
		}
		parsedFiles = append(parsedFiles, sourceFile{path: rel, pkg: pkg, file: file, fset: fset})
		return nil
	})
	if err != nil {
		t.Fatalf("parse module sources: %v", err)
	}
	if len(parsedFiles) == 0 {
		t.Fatalf("no Go sources found under %s", root)
	}
	return parsedFiles
}

func moduleRoot(t *testing.T) string {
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

func importPaths(file *ast.File) []string {
	paths := make([]string, 0, len(file.Imports))
	for _, spec := range file.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err == nil {
			paths = append(paths, path)
		}
	}
	return paths
}

// inPackage reports whether pkg is the internal package rel or one of its
// subpackages.
func inPackage(pkg, rel string) bool {
	full := modulePath + "/internal/" + rel
	return pkg == full || strings.HasPrefix(pkg, full+"/")
}

// importBoundary is the exact set of in-repo packages (relative to
// internal/) that one package may import directly.
type importBoundary struct {
	pkg     string
	allowed []string
	why     string
}

var importBoundaries = []importBoundary{
	{"proxy", []string{"audit", "interceptor", "observability", "routing", "storage"},
		"the forwarding path must not depend on protocol parsers, query, retention, archive or storage implementations"},
	{"audit", []string{"audit/staging", "auditmodel", "bodycodec", "captureblock", "headerblock", "parser/handover", "parser/streamterminal", "routing", "security", "storage", "streamtimeline"},
		"the capture path must not depend on protocol parsers, query, retention, archive or storage implementations"},
	{"audit/staging", []string{"bodycodec", "security", "storage"},
		"capture staging only spools encrypted bodies and must stay below the audit pipeline"},
	{"parser/handover", []string{"headerblock", "storage"},
		"parser/handover carries data types between capture and parsing and must not pull in parser logic"},
	{"parser/streamterminal", nil,
		"parser/streamterminal is a leaf data package shared with the capture path"},
	{"interceptor", []string{"config", "routing", "security"},
		"interceptors run inline on the data plane and must stay independent of capture, storage and parsing"},
	{"routing", []string{"config"},
		"routing is consulted on every request and must stay a leaf over config"},
}

func TestImportBoundaries(t *testing.T) {
	files := moduleFiles(t)
	internalPrefix := modulePath + "/internal/"
	for _, boundary := range importBoundaries {
		pkg := internalPrefix + boundary.pkg
		allowed := make(map[string]bool, len(boundary.allowed))
		for _, rel := range boundary.allowed {
			allowed[internalPrefix+rel] = true
		}
		seen := false
		for _, src := range files {
			if src.pkg != pkg {
				continue
			}
			seen = true
			for _, imp := range importPaths(src.file) {
				if imp != modulePath && !strings.HasPrefix(imp, modulePath+"/") {
					continue
				}
				if !allowed[imp] {
					t.Errorf("%s imports %s: import boundary for internal/%s (%s). Move the dependency behind an allowed package, or if the layering really changed, update importBoundaries in internal/archtest/imports_test.go together with the architecture docs.",
						src.path, imp, boundary.pkg, boundary.why)
				}
			}
		}
		if !seen {
			t.Errorf("import boundary names internal/%s but no such package exists; update importBoundaries in internal/archtest/imports_test.go after a rename or removal.", boundary.pkg)
		}
	}
}

// forbiddenImport bans imports by exact path or path prefix within a package
// tree (the package and its subpackages).
type forbiddenImport struct {
	pkg       string
	forbidden []string // exact import paths, or prefixes ending in "/"
	why       string
}

var forbiddenImports = []forbiddenImport{
	{"interceptor", []string{"os", "os/exec", "database/sql", "net"},
		"interceptors must not touch files, subprocesses, databases or raw sockets (net/http and net/url are fine)"},
	{"auditmodel", []string{modulePath + "/internal/parser", modulePath + "/internal/parser/"},
		"auditmodel is the shared record model and must not depend on protocol parsers"},
	{"query", []string{modulePath + "/internal/parser/openai", modulePath + "/internal/parser/anthropic", modulePath + "/internal/parser/gemini"},
		"query must reach protocol parsers only through internal/parser and internal/parser/builtin"},
}

func TestForbiddenImports(t *testing.T) {
	files := moduleFiles(t)
	for _, rule := range forbiddenImports {
		seen := false
		for _, src := range files {
			if !inPackage(src.pkg, rule.pkg) {
				continue
			}
			seen = true
			for _, imp := range importPaths(src.file) {
				if matchesAny(imp, rule.forbidden) {
					t.Errorf("%s imports %s: forbidden in internal/%s because %s. Remove the import and route the work through an allowed package.",
						src.path, imp, rule.pkg, rule.why)
				}
			}
		}
		if !seen {
			t.Errorf("forbidden-import rule names internal/%s but no such package exists; update forbiddenImports in internal/archtest/imports_test.go.", rule.pkg)
		}
	}
}

func matchesAny(imp string, patterns []string) bool {
	for _, pattern := range patterns {
		if strings.HasSuffix(pattern, "/") {
			if strings.HasPrefix(imp, pattern) {
				return true
			}
		} else if imp == pattern {
			return true
		}
	}
	return false
}
