package archtest

import (
	"go/ast"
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
		names := importNames(src.file)
		ast.Inspect(src.file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			if imp, name, ok := qualifiedRef(call.Fun, names); !ok || imp != "io" || name != "ReadAll" {
				return true
			}
			if len(call.Args) == 1 {
				if inner, ok := call.Args[0].(*ast.CallExpr); ok {
					imp, name, ok := qualifiedRef(inner.Fun, names)
					if ok && ((imp == "io" && name == "LimitReader") || (imp == "net/http" && name == "MaxBytesReader")) {
						return true
					}
				}
			}
			t.Errorf("%s: io.ReadAll on the data plane (%s) must read through io.LimitReader or http.MaxBytesReader directly in its argument; wrap the reader with an explicit byte limit.",
				src.fset.Position(call.Pos()), strings.Join(dataPlanePackages, ", "))
			return true
		})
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
