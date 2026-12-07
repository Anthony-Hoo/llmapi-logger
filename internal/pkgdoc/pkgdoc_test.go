// Package pkgdoc guards the rule that every Go package under cmd/ and
// internal/ explains its responsibility in a package comment. The package
// comments replace a hand-maintained directory listing; read them with
// "go doc <package>" or "go list -f '{{.ImportPath}}: {{.Doc}}' ./...".
package pkgdoc

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// minSynopsisLen is the shortest first sentence accepted as a description of
// a package's responsibility.
const minSynopsisLen = 20

// skippedDirs are directories that never hold Go packages of this module.
var skippedDirs = map[string]bool{
	"testdata":     true,
	"frontend":     true,
	"node_modules": true,
	"dist":         true,
}

func TestEveryPackageHasPackageComment(t *testing.T) {
	root := moduleRoot(t)
	checked := 0
	for _, top := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !entry.IsDir() {
				return nil
			}
			name := entry.Name()
			if skippedDirs[name] || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
				return filepath.SkipDir
			}
			files := nonTestGoFiles(t, path)
			if len(files) == 0 {
				return nil
			}
			checked++
			rel, _ := filepath.Rel(root, path)
			rel = filepath.ToSlash(rel)
			best := ""
			for _, file := range files {
				if synopsis := packageSynopsis(t, file); len(synopsis) > len(best) {
					best = synopsis
				}
			}
			switch {
			case best == "":
				t.Errorf("%s has no package comment. Every Go package must state its responsibility: add a doc.go with a comment directly above the package clause, such as \"// Package name does ...\" (\"// Command name ...\" for main).", rel)
			case len(best) < minSynopsisLen:
				t.Errorf("%s: package comment first sentence %q is too short. Every Go package must state its responsibility: write a first sentence of at least %d characters saying what the package does.", rel, best, minSynopsisLen)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", top, err)
		}
	}
	if checked == 0 {
		t.Fatal("found no Go packages under cmd/ or internal/; the module root lookup is broken")
	}
}

// moduleRoot walks up from the test's working directory to the go.mod.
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

func nonTestGoFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		files = append(files, filepath.Join(dir, name))
	}
	sort.Strings(files)
	return files
}

// packageSynopsis returns the first sentence of the comment directly above
// the file's package clause, with whitespace collapsed, or "" if there is none.
func packageSynopsis(t *testing.T, path string) string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.PackageClauseOnly|parser.ParseComments)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	if file.Doc == nil {
		return ""
	}
	text := file.Doc.Text()
	if paragraph, _, found := strings.Cut(text, "\n\n"); found {
		text = paragraph
	}
	text = strings.Join(strings.Fields(text), " ")
	if sentence, _, found := strings.Cut(text, ". "); found {
		return sentence + "."
	}
	return text
}
