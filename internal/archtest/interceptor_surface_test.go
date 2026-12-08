package archtest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strings"
	"testing"
)

// interceptorInterfaces is every named interface type the interceptor
// framework declares. An interceptor is configured per instance and judged
// through Requirements and Check alone.
var interceptorInterfaces = []string{"Interceptor"}

// TestInterceptorFrameworkHasNoOptionalHooks keeps one built-in from growing
// the shared engine. Adding an interface the engine probes for (per-route
// requirements, per-route binding and the like) changes every interceptor's
// contract for the sake of one.
//
// An anonymous interface with methods, as in
// instance.(interface{ BindRoute(string) }), is the same hook without a name
// and is not allowed at all. The scan has no type information, so it cannot
// see a probe for an interface declared in another package.
func TestInterceptorFrameworkHasNoOptionalHooks(t *testing.T) {
	var found, anonymous []string
	files := 0
	for _, src := range moduleFiles(t) {
		if src.pkg != modulePath+"/internal/interceptor" {
			continue
		}
		files++
		named, unnamed := interfaceSurface(src.file)
		found = append(found, named...)
		for _, pos := range unnamed {
			anonymous = append(anonymous, src.fset.Position(pos).String())
		}
	}
	if files == 0 {
		t.Fatal("no sources found for internal/interceptor; the interface scan checked nothing")
	}
	sort.Strings(found)
	want := append([]string(nil), interceptorInterfaces...)
	sort.Strings(want)
	if strings.Join(found, ",") != strings.Join(want, ",") {
		t.Errorf("internal/interceptor declares interfaces %v, want %v. The framework has one contract, Interceptor: implement new behaviour inside Requirements and Check. If the engine really must change for every interceptor, agree that with the maintainer first and then update interceptorInterfaces.", found, want)
	}
	for _, position := range anonymous {
		t.Errorf("%s: internal/interceptor uses an anonymous interface with methods. Probing an interceptor for an optional method is a second contract: implement the behaviour inside Requirements and Check instead.", position)
	}
}

// interfaceSurface returns the names of the interface types file declares and
// the positions of its anonymous interfaces that have methods or embedded
// types (a plain interface{} is just any).
func interfaceSurface(file *ast.File) (named []string, anonymous []token.Pos) {
	declared := map[*ast.InterfaceType]bool{}
	ast.Inspect(file, func(node ast.Node) bool {
		switch typed := node.(type) {
		case *ast.TypeSpec:
			if iface, ok := typed.Type.(*ast.InterfaceType); ok {
				declared[iface] = true
				named = append(named, typed.Name.Name)
			}
		case *ast.InterfaceType:
			if !declared[typed] && typed.Methods != nil && len(typed.Methods.List) > 0 {
				anonymous = append(anonymous, typed.Pos())
			}
		}
		return true
	})
	return named, anonymous
}

func TestInterfaceSurfaceDetector(t *testing.T) {
	const source = `package sample

type Interceptor interface{ Check() }

type holder struct{ value interface{} }

func bind(instance Interceptor, config any) {
	if hook, ok := instance.(interface{ BindRoute(string) }); ok {
		hook.BindRoute("chat")
	}
	switch instance.(type) {
	case interface{ Requirements() []string }:
	}
	_ = config.(interface{})
}
`
	file, err := parser.ParseFile(token.NewFileSet(), "sample.go", source, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	named, anonymous := interfaceSurface(file)
	if strings.Join(named, ",") != "Interceptor" || len(anonymous) != 2 {
		t.Errorf("interfaceSurface found named %v and %d anonymous interfaces, want [Interceptor] and 2", named, len(anonymous))
	}
}
