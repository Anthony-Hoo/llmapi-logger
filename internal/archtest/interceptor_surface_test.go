package archtest

import (
	"go/ast"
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
func TestInterceptorFrameworkHasNoOptionalHooks(t *testing.T) {
	var found []string
	for _, src := range moduleFiles(t) {
		if src.pkg != modulePath+"/internal/interceptor" {
			continue
		}
		ast.Inspect(src.file, func(node ast.Node) bool {
			spec, ok := node.(*ast.TypeSpec)
			if !ok {
				return true
			}
			if _, isInterface := spec.Type.(*ast.InterfaceType); isInterface {
				found = append(found, spec.Name.Name)
			}
			return true
		})
	}
	sort.Strings(found)
	want := append([]string(nil), interceptorInterfaces...)
	sort.Strings(want)
	if strings.Join(found, ",") != strings.Join(want, ",") {
		t.Errorf("internal/interceptor declares interfaces %v, want %v. The framework has one contract, Interceptor: implement new behaviour inside Requirements and Check. If the engine really must change for every interceptor, agree that with the maintainer first and then update interceptorInterfaces.", found, want)
	}
}
