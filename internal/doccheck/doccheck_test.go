// Package doccheck guards the boundary between design documents and tests:
// no test may read or quote a Markdown file under doc/, so editing or deleting
// a design document can never turn a test red. Tests assert behaviour against
// code, fixtures and testdata; doc paths may still appear in comments.
package doccheck

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// docMarkdownPath matches a path to a Markdown file under the repository's
// top-level doc/ directory, optionally reached through ./ or ../ segments or
// a leading slash (as in root + "/doc/x.md"). Paths such as skill/doc/x.md or
// configs/doc/x.md are not matched because doc/ must start the path or follow
// those segments only.
var docMarkdownPath = regexp.MustCompile(`(?:^|[\s"'(=:,])/?(?:\.\.?/)*doc/[A-Za-z0-9_./-]*\.md\b`)

// allowlist holds "relative/path_test.go: literal" entries that may keep
// pointing at a design document. Prefer moving the asserted text into testdata
// over adding an entry.
var allowlist = map[string]bool{}

// skippedDirs are not part of the Go build or hold no hand-written tests.
var skippedDirs = map[string]bool{".git": true, ".tools": true, ".claude": true, "node_modules": true, "dist": true, "bin": true, "testdata": true}

func TestTestsDoNotDependOnDesignDocuments(t *testing.T) {
	root := repoRoot(t)
	fset := token.NewFileSet()
	scanned := 0
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if path != root && skippedDirs[entry.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(entry.Name(), "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		scanned++
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if strings.HasPrefix(rel, "internal/doccheck/") {
			return nil // this package names documents by design: an allowlist and link-check samples
		}
		for _, hit := range docReferences(file) {
			if allowlist[rel+": "+hit.literal] {
				continue
			}
			t.Errorf("%s:%d: test refers to design document %q. Tests must not depend on the text of doc/*.md; assert against code, fixtures or testdata instead (comments may still cite the doc).",
				rel, fset.Position(hit.pos).Line, hit.literal)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if scanned == 0 {
		t.Fatalf("no *_test.go files found under %s; the doc-dependency check scanned nothing", root)
	}
}

// TestDocReferencesDetector pins what counts as a reference so the walk above
// cannot silently stop matching. The doc directory name is spliced in through
// a constant so this file does not itself contain a forbidden literal.
func TestDocReferencesDetector(t *testing.T) {
	const d = "doc"
	cases := []struct {
		expr string
		want bool
	}{
		{`"../../` + d + `/features/24-session-analysis.md"`, true},
		{`"` + d + `/deployment/x.md"`, true},
		{`"../../" + "` + d + `/features/x.md"`, true},
		{`filepath.Join("..", "..", "` + d + `", "features", "20-context-insights.md")`, true},
		{`"see ` + d + `/features/x.md section 3"`, true},
		{`"../../skill/` + d + `/x.md"`, false},
		{`"configs/x.md"`, false},
		{`"` + d + `/features/x.txt"`, false},
		{`filepath.Join(base, "` + d + `")`, false},
		{`filepath.Join(repoRoot(t), "` + d + `", "features", "x.md")`, true},
		{`os.ReadFile(filepath.Join(root, "..", "` + d + `", "deployment", "README.md"))`, true},
		{`root + "/` + d + `/features/x.md"`, true},
		{`filepath.Join(root, "skill", "` + d + `", "x.md")`, false},
		{`filepath.Join(root, "` + d + `", name)`, false},
		{`root + "/skill/` + d + `/x.md"`, false},
	}
	for _, c := range cases {
		src := "package p\n\nvar _ = " + c.expr + "\n"
		file, err := parser.ParseFile(token.NewFileSet(), "case_test.go", src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("%s: %v", c.expr, err)
		}
		if got := len(docReferences(file)) > 0; got != c.want {
			t.Errorf("docReferences(%s) found=%v, want %v", c.expr, got, c.want)
		}
	}
}

type docReference struct {
	pos     token.Pos
	literal string
}

// docReferences returns every constant string expression in file (comments
// are ignored) that names a Markdown file under doc/. Literal concatenation
// and Join calls with only literal arguments are folded so that
// filepath.Join("..", "doc", "x.md") is caught like "../doc/x.md".
func docReferences(file *ast.File) []docReference {
	var hits []docReference
	ast.Inspect(file, func(node ast.Node) bool {
		expr, ok := node.(ast.Expr)
		if !ok {
			return true
		}
		value, ok := constantString(expr)
		if !ok {
			return true
		}
		if docMarkdownPath.MatchString(strings.ReplaceAll(value, `\`, "/")) {
			hits = append(hits, docReference{pos: expr.Pos(), literal: value})
		}
		return false
	})
	return hits
}

func constantString(expr ast.Expr) (string, bool) {
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return "", false
		}
		value, err := strconv.Unquote(e.Value)
		return value, err == nil
	case *ast.ParenExpr:
		return constantString(e.X)
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", false
		}
		left, ok := constantString(e.X)
		if !ok {
			return "", false
		}
		right, ok := constantString(e.Y)
		return left + right, ok
	case *ast.CallExpr:
		if !isJoinCall(e.Fun) {
			return "", false
		}
		// Fold the constant arguments at the end of the call, so that
		// filepath.Join(repoRoot(t), "doc", "features", "x.md") is read as
		// doc/features/x.md whatever the leading expression is.
		var parts []string
		for index := len(e.Args) - 1; index >= 0; index-- {
			part, ok := constantString(e.Args[index])
			if !ok {
				break
			}
			parts = append([]string{part}, parts...)
		}
		if len(parts) == 0 {
			return "", false
		}
		return strings.Join(parts, "/"), true
	}
	return "", false
}

// isJoinCall reports whether fun is filepath.Join or path.Join.
func isJoinCall(fun ast.Expr) bool {
	selector, ok := fun.(*ast.SelectorExpr)
	if !ok || selector.Sel.Name != "Join" {
		return false
	}
	pkg, ok := selector.X.(*ast.Ident)
	return ok && (pkg.Name == "filepath" || pkg.Name == "path")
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
		} else if !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found above the test directory")
		}
		dir = parent
	}
}
