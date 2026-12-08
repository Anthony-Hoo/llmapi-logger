package archtest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"strconv"
	"strings"
	"testing"
)

// dataPlanePackages read request and response bodies inline on the
// forwarding path.
var dataPlanePackages = []string{"proxy", "audit", "interceptor", "contentpolicy", "uaguard"}

// importNames maps each local package name in file to its import path.
func importNames(file *ast.File) map[string]string {
	names := make(map[string]string, len(file.Imports))
	for _, spec := range file.Imports {
		imp, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		name := path.Base(imp)
		if strings.HasPrefix(name, "v") && strings.Count(imp, "/") > 0 {
			if _, err := strconv.Atoi(name[1:]); err == nil {
				name = path.Base(path.Dir(imp))
			}
		}
		if spec.Name != nil {
			name = spec.Name.Name
		}
		names[name] = imp
	}
	return names
}

// qualifiedRef returns the import path and selected name when expr is a
// package-qualified identifier such as io.ReadAll.
func qualifiedRef(expr ast.Expr, names map[string]string) (string, string, bool) {
	selector, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return "", "", false
	}
	ident, ok := selector.X.(*ast.Ident)
	if !ok {
		return "", "", false
	}
	imp, ok := names[ident.Name]
	if !ok {
		return "", "", false
	}
	return imp, selector.Sel.Name, true
}

func inAnyPackage(pkg string, rels []string) bool {
	for _, rel := range rels {
		if inPackage(pkg, rel) {
			return true
		}
	}
	return false
}

func TestNoHTTPDumps(t *testing.T) {
	for _, src := range moduleFiles(t) {
		names := importNames(src.file)
		ast.Inspect(src.file, func(node ast.Node) bool {
			expr, ok := node.(ast.Expr)
			if !ok {
				return true
			}
			imp, name, ok := qualifiedRef(expr, names)
			if ok && imp == "net/http/httputil" && (strings.HasPrefix(name, "DumpRequest") || name == "DumpResponse") {
				t.Errorf("%s: uses httputil.%s; dumping requests or responses can leak credentials and unbounded bodies into logs, so log selected fields through the audit pipeline instead.",
					src.fset.Position(expr.Pos()), name)
			}
			return true
		})
	}
}

func TestDataPlaneReadAllIsBounded(t *testing.T) {
	for _, src := range moduleFiles(t) {
		if !inAnyPackage(src.pkg, dataPlanePackages) {
			continue
		}
		for _, pos := range unboundedReadAll(src.file) {
			t.Errorf("%s: io.ReadAll on the data plane (%s) must be called directly, with io.LimitReader or http.MaxBytesReader as its argument; wrap the reader with an explicit byte limit, and do not assign io.ReadAll to a variable or pass it to a helper.",
				src.fset.Position(pos), strings.Join(dataPlanePackages, ", "))
		}
	}
}

// unboundedReadAll returns every reference to io.ReadAll in file other than a
// direct call whose argument is io.LimitReader(...) or
// http.MaxBytesReader(...). A reference that is not called on the spot (an
// alias, a function argument) counts, since the later call cannot be checked.
func unboundedReadAll(file *ast.File) []token.Pos {
	names := importNames(file)
	isReadAll := func(expr ast.Expr) bool {
		imp, name, ok := qualifiedRef(expr, names)
		return ok && imp == "io" && name == "ReadAll"
	}
	bounded := map[ast.Expr]bool{}
	var found []token.Pos
	ast.Inspect(file, func(node ast.Node) bool {
		switch typed := node.(type) {
		case *ast.CallExpr:
			if !isReadAll(typed.Fun) || len(typed.Args) != 1 {
				return true
			}
			if inner, ok := typed.Args[0].(*ast.CallExpr); ok {
				imp, name, ok := qualifiedRef(inner.Fun, names)
				if ok && ((imp == "io" && name == "LimitReader") || (imp == "net/http" && name == "MaxBytesReader")) {
					bounded[typed.Fun] = true
				}
			}
		case *ast.SelectorExpr:
			if isReadAll(typed) && !bounded[typed] {
				found = append(found, typed.Pos())
			}
		}
		return true
	})
	return found
}

func TestUnboundedReadAllDetector(t *testing.T) {
	const source = `package sample

import (
	"io"
	"net/http"
)

func bounded(r io.Reader, w http.ResponseWriter, request *http.Request) {
	_, _ = io.ReadAll(io.LimitReader(r, 1<<20))
	_, _ = io.ReadAll(http.MaxBytesReader(w, request.Body, 1<<20))
}

func direct(r io.Reader) ([]byte, error) { return io.ReadAll(r) }

func alias(r io.Reader) ([]byte, error) {
	readAll := io.ReadAll
	return readAll(r)
}

func passed(r io.Reader) ([]byte, error) { return apply(io.ReadAll, r) }

func apply(read func(io.Reader) ([]byte, error), r io.Reader) ([]byte, error) { return read(r) }
`
	file, err := parser.ParseFile(token.NewFileSet(), "sample.go", source, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	if found := unboundedReadAll(file); len(found) != 3 {
		t.Errorf("unboundedReadAll found %d references, want 3 (direct, alias, passed)", len(found))
	}
}

func TestNoMathRandInAuditOrSecurity(t *testing.T) {
	for _, src := range moduleFiles(t) {
		if !inAnyPackage(src.pkg, []string{"audit", "security"}) {
			continue
		}
		for _, imp := range importPaths(src.file) {
			if imp == "math/rand" || strings.HasPrefix(imp, "math/rand/") {
				t.Errorf("%s imports %s: audit and security code must use crypto/rand for identifiers, nonces and keys; replace the import.", src.path, imp)
			}
		}
	}
}

func TestProxyFromEnvironmentOnlyInAgentCLI(t *testing.T) {
	for _, src := range moduleFiles(t) {
		if inPackage(src.pkg, "agentcli") {
			continue
		}
		names := importNames(src.file)
		ast.Inspect(src.file, func(node ast.Node) bool {
			expr, ok := node.(ast.Expr)
			if !ok {
				return true
			}
			if imp, name, ok := qualifiedRef(expr, names); ok && imp == "net/http" && name == "ProxyFromEnvironment" {
				t.Errorf("%s: http.ProxyFromEnvironment is only allowed in internal/agentcli; the proxy's upstream traffic must not be rerouted by HTTP_PROXY-style environment variables, so configure the transport explicitly.",
					src.fset.Position(expr.Pos()))
			}
			return true
		})
	}
}

func TestNoInitFunctionsInInternal(t *testing.T) {
	for _, src := range moduleFiles(t) {
		if !strings.HasPrefix(src.pkg, modulePath+"/internal/") {
			continue
		}
		for _, decl := range src.file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if ok && fn.Recv == nil && fn.Name.Name == "init" {
				t.Errorf("%s: func init() is not allowed under internal/; hidden start-up side effects bypass explicit wiring, so move the setup into a constructor called from main or the app package.",
					src.fset.Position(fn.Pos()))
			}
		}
	}
}
