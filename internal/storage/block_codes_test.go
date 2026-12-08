// Package storage: this test file guards the rule that developer visibility of
// locally rejected requests is a fail-closed allow list. Every block code a
// built-in interceptor or policy package can write must be classified, either
// as developer-visible in DeveloperVisibleBlockCodes or as hidden in
// hiddenBlockCodes below, so a new code is never exposed or hidden by accident.
package storage

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// hiddenBlockCodes are the block codes a developer session must never see:
// they describe the site's protection policy or the interceptor chain itself.
// Every block code is listed here or in DeveloperVisibleBlockCodes, never both.
var hiddenBlockCodes = []string{
	"credential_required",
	"interceptor_invalid_chain",
	"interceptor_error",
	"interceptor_panic",
	"interceptor_invalid_decision",
	"interceptor_body_read_error",
	"user_agent_not_allowed",
	"content_policy_blocked",
}

// blockCodeSourceRoots are the directories, relative to this package, where
// built-in interceptors and policies define block codes.
var blockCodeSourceRoots = []string{"../interceptor", "../uaguard", "../contentpolicy"}

func TestEveryBlockCodeIsClassifiedForDeveloperVisibility(t *testing.T) {
	discovered := discoverBlockCodes(t)
	if len(discovered) == 0 {
		t.Fatalf("found no block codes under %v; the scanner in this test no longer matches how block codes are written, so fix discoverBlockCodes", blockCodeSourceRoots)
	}

	for _, code := range sortedKeys(discovered) {
		visible := slices.Contains(DeveloperVisibleBlockCodes, code)
		hidden := slices.Contains(hiddenBlockCodes, code)
		switch {
		case visible && hidden:
			t.Errorf("block code %q (%s) is in both storage.DeveloperVisibleBlockCodes and hiddenBlockCodes; developer visibility is a fail-closed allow list, so keep it in exactly one of the two tables", code, discovered[code])
		case !visible && !hidden:
			t.Errorf("block code %q (%s) is not classified; developer visibility is a fail-closed allow list, so add it to exactly one of storage.DeveloperVisibleBlockCodes (internal/storage/scope.go, if a developer may see it) or hiddenBlockCodes (internal/storage/block_codes_test.go, if it reveals protection policy)", code, discovered[code])
		}
	}
	for _, code := range append(slices.Clone(DeveloperVisibleBlockCodes), hiddenBlockCodes...) {
		if _, ok := discovered[code]; !ok {
			t.Errorf("block code %q is classified but no longer defined under %v; remove it from its table, or extend discoverBlockCodes if it is now written in a way this test does not recognize", code, blockCodeSourceRoots)
		}
	}
}

// discoverBlockCodes returns every block code string defined in non-test Go
// files under blockCodeSourceRoots, mapped to the position that defines it. A
// block code is the string literal or constant given as a BlockCode field of a
// composite literal, or passed as a parameter named blockCode to a function
// declared in the same package.
func discoverBlockCodes(t *testing.T) map[string]string {
	t.Helper()
	fileSet := token.NewFileSet()
	// Files grouped by package directory; constants resolve per package.
	packages := map[string][]*ast.File{}
	for _, root := range blockCodeSourceRoots {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() {
				if entry.Name() == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			file, err := parser.ParseFile(fileSet, path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			packages[filepath.Dir(path)] = append(packages[filepath.Dir(path)], file)
			return nil
		})
		if err != nil {
			t.Fatalf("scan %s: %v", root, err)
		}
	}
	return blockCodesIn(fileSet, packages)
}

// TestDiscoverBlockCodesDetector pins the ways of writing a block code that
// the scan recognizes, so a new rejection cannot skip classification by being
// written through a constant.
func TestDiscoverBlockCodesDetector(t *testing.T) {
	const source = `package sample

type Decision struct {
	StatusCode int
	BlockCode  string
}

const packageCode = "package_code"

func literal() Decision { return Decision{StatusCode: 400, BlockCode: "literal_code"} }

func packageConstant() Decision { return Decision{BlockCode: packageCode} }

func localConstant() Decision {
	const localCode = "local_code"
	return Decision{StatusCode: 400, BlockCode: localCode}
}

func throughHelper() Decision { return reject(403, "helper_code") }

func reject(status int, blockCode string) Decision {
	return Decision{StatusCode: status, BlockCode: blockCode}
}
`
	fileSet := token.NewFileSet()
	file, err := parser.ParseFile(fileSet, "sample.go", source, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	got := sortedKeys(blockCodesIn(fileSet, map[string][]*ast.File{"sample": {file}}))
	want := []string{"helper_code", "literal_code", "local_code", "package_code"}
	if !slices.Equal(got, want) {
		t.Errorf("blockCodesIn found %v, want %v", got, want)
	}
}

// blockCodesIn does the work of discoverBlockCodes on parsed files grouped by
// package directory.
func blockCodesIn(fileSet *token.FileSet, packages map[string][]*ast.File) map[string]string {
	// String constants per package name, for identifiers and pkg.Name
	// selectors. Constants declared inside functions are included, and scopes
	// are ignored: a name with several values yields every one of them, which
	// can only add codes to classify, never hide one.
	constants := map[string]map[string][]string{}
	for _, files := range packages {
		for _, file := range files {
			name := file.Name.Name
			if constants[name] == nil {
				constants[name] = map[string][]string{}
			}
			ast.Inspect(file, func(node ast.Node) bool {
				gen, ok := node.(*ast.GenDecl)
				if !ok || gen.Tok != token.CONST {
					return true
				}
				for _, spec := range gen.Specs {
					value := spec.(*ast.ValueSpec)
					for index, ident := range value.Names {
						if index < len(value.Values) {
							if text, ok := stringLiteral(value.Values[index]); ok {
								constants[name][ident.Name] = append(constants[name][ident.Name], text)
							}
						}
					}
				}
				return false
			})
		}
	}

	codes := map[string]string{}
	for _, files := range packages {
		packageName := files[0].Name.Name
		resolve := func(expr ast.Expr) []string {
			switch expr := expr.(type) {
			case *ast.Ident:
				return constants[packageName][expr.Name]
			case *ast.SelectorExpr:
				if qualifier, ok := expr.X.(*ast.Ident); ok {
					return constants[qualifier.Name][expr.Sel.Name]
				}
				return nil
			default:
				if text, ok := stringLiteral(expr); ok {
					return []string{text}
				}
				return nil
			}
		}
		record := func(expr ast.Expr) {
			for _, text := range resolve(expr) {
				if _, seen := codes[text]; !seen {
					codes[text] = fileSet.Position(expr.Pos()).String()
				}
			}
		}

		// Parameter positions named blockCode, per function declared here.
		blockCodeParams := map[string]int{}
		for _, file := range files {
			for _, decl := range file.Decls {
				function, ok := decl.(*ast.FuncDecl)
				if !ok {
					continue
				}
				position := 0
				for _, field := range function.Type.Params.List {
					for _, name := range field.Names {
						if name.Name == "blockCode" {
							blockCodeParams[function.Name.Name] = position
						}
						position++
					}
					if len(field.Names) == 0 {
						position++
					}
				}
			}
		}

		for _, file := range files {
			ast.Inspect(file, func(node ast.Node) bool {
				switch node := node.(type) {
				case *ast.KeyValueExpr:
					if key, ok := node.Key.(*ast.Ident); ok && key.Name == "BlockCode" {
						record(node.Value)
					}
				case *ast.CallExpr:
					if function, ok := node.Fun.(*ast.Ident); ok {
						if position, ok := blockCodeParams[function.Name]; ok && position < len(node.Args) {
							record(node.Args[position])
						}
					}
				}
				return true
			})
		}
	}
	return codes
}

func stringLiteral(expr ast.Expr) (string, bool) {
	literal, ok := expr.(*ast.BasicLit)
	if !ok || literal.Kind != token.STRING {
		return "", false
	}
	text, err := strconv.Unquote(literal.Value)
	return text, err == nil
}

func sortedKeys(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
