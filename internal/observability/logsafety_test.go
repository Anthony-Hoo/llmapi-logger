// Package observability writes the service's structured logs; its tests
// guard that ordinary logs across the module carry no error text, request
// content or unlisted attribute keys.
package observability

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The log safety lint. Ordinary JSON logs carry stable codes, counts,
// identifiers and durations only: never an error value or its text, and
// never a request's Header, URL or Body (AGENTS.md, doc/features/13 §2).
// This test parses every non-test Go file under internal/ and cmd/, except
// the terminal CLIs, which talk to a user rather than to the service log,
// and checks every call of Debug, Info, Warn, Error, their Context
// variants, Log, LogAttrs and With on a receiver named slog or ending in
// logger:
//
//  1. every attribute key is a string literal listed in allowedLogKeys;
//  2. no attribute value, and no message, is an error variable (err, or a
//     name ending in Err or Error), an .Error() call or a request field
//     (Header, URL, Body, ...). An error is logged through a classifier
//     function that returns a stable code, such as storage.ErrorClass(err);
//     only the functions listed in errorClassifiers may take the error.
//
// An attribute list spread with args... is checked through the []any
// literals and appends that build it in the same function.
//
// It does not see a logger whose name does not end in logger, nor error
// text that reaches a log call through a variable of another name.

// allowedLogKeys are the attribute keys ordinary logs may use. Add a key
// only when its value is a stable code, count, duration, identifier or
// setting name, never request content, a file path or error text.
var allowedLogKeys = map[string]bool{
	"address": true, "agent_token_id": true, "already_gone_audits": true, "analyzed": true,
	"attempts": true, "audit_id": true, "batches": true, "block_code": true, "blocked_by": true,
	"bundle_check_failed_segments": true, "bundle_kind": true, "candidates": true,
	"capture_status": true, "commit_retries": true, "config_key": true, "corrupt": true,
	"count": true, "deadline_reached": true, "deferred_audits": true, "deleted_audits": true,
	"deleted_gaps": true, "disk_bytes": true, "duration_ms": true, "error_category": true,
	"error_class": true, "error_code": true, "event": true, "excluded_audits": true,
	"exported_audits": true, "exported_gaps": true, "failed_audit_batch": true, "files": true,
	"format_version": true, "forward_status": true, "held_back_gaps": true,
	"held_back_members": true, "ignored_entries": true, "inserted_chunks": true,
	"integrity_failed_audits": true, "kept_as": true, "kept_reason": true, "llm_enabled": true,
	"manifests": true, "members": true, "method": true, "mode": true, "orphaned": true,
	"outcome": true, "parse_status": true, "pending_recoveries": true, "policy_rule_id": true,
	"present_chunks": true, "protocol": true, "reason": true, "recommended_min_bytes": true,
	"reconciled_segments": true, "recovered_audits": true, "recovered_entries": true,
	"refused_audits": true, "removed": true, "removed_audits": true, "removed_gaps": true,
	"removed_segments": true, "request_count": true, "retention_days": true, "retry": true,
	"route_id": true, "sample_mismatch_audits": true, "segments": true, "side": true,
	"skipped": true, "skipped_audits": true, "stage": true, "stale_audits": true, "status": true,
	"status_code": true, "storage_error": true, "torn_tail": true, "ttft_ms": true,
	"unreadable": true, "unsupported_format_version": true, "user_count": true, "week": true,
	"write_count": true,
}

// logSafetyExceptions are reviewed attributes that break the rule, keyed
// "file | message | key = value" as the failure prints it.
var logSafetyExceptions = map[string]string{
	`cmd/audit-proxy/main.go | "application setup failed" | "error" = err`:                              "process exit on a startup failure, before any request is served; the operator needs the cause",
	`cmd/audit-proxy/main.go | "application stopped with error" | "error" = err`:                        "process exit; the operator needs the cause",
	`internal/proxy/proxy.go | "NewAPI passthrough unavailable" | "error" = h.initializationError`:      "initializationError is only the fixed errors.New text of a nil target",
	`internal/proxy/proxy.go | "proxy unavailable" | "error" = h.initializationError`:                   "initializationError is only the fixed errors.New text of a nil target",
	`internal/app/agent_access.go | "agent packages unavailable" | "reason" = loadErr.Error()`:          "agentdist builds LoadError itself from fixed text, file names and versions of the operator's own manifest (and its JSON decode message); no OS error text, path or secret",
	`internal/archive/runner/runner.go | "archive run failed" | "deferred_" + reason = count`:           "reason ranges over the fixed deferralReasons list",
	`internal/archive/runner/runner.go | "archive run completed" | "deferred_" + reason = count`:        "reason ranges over the fixed deferralReasons list",
	`internal/observability/request_log.go | RequestCompletedMessage | "path" = completion.EscapedPath`: "the escaped path without query is a documented field of the request completion log (doc/features/13 §2)",
}

// errorClassifiers are the functions a log call may hand an error to, named
// as the call is written. Each returns a stable code, never the error or its
// text.
var errorClassifiers = map[string]bool{
	"ErrorClass":         true,
	"storage.ErrorClass": true,
	"bundle.ReasonOf":    true,
	"staging.Reason":     true,
	"fileErrorReason":    true,
	"insights.ErrorCode": true,
}

// logLintExcludedDirs print to a terminal user, not to the service log.
var logLintExcludedDirs = map[string]bool{
	"internal/agentcli":     true,
	"internal/archivecli":   true,
	"internal/auditbench":   true,
	"internal/web/frontend": true,
	"cmd/llmaudit":          true,
	"cmd/audit-archive":     true,
	"cmd/audit-bench":       true,
}

// logMethods maps each checked method to the index of its message
// argument; attributes follow the message. With has no message (-1).
var logMethods = map[string]int{
	"Debug": 0, "Info": 0, "Warn": 0, "Error": 0,
	"DebugContext": 1, "InfoContext": 1, "WarnContext": 1, "ErrorContext": 1,
	"Log": 2, "LogAttrs": 2, "With": -1,
}

// requestFields are fields of http.Request, http.Response and url.URL that
// carry client-controlled content.
var requestFields = map[string]bool{
	"Header": true, "URL": true, "Body": true, "RequestURI": true, "Form": true,
	"PostForm": true, "MultipartForm": true, "Trailer": true, "RawQuery": true,
}

const (
	fixErrorValue = "ordinary logs never carry error text: log a stable error_code, or pass the error through a classifier such as storage.ErrorClass(err)"
	fixRequest    = "ordinary logs never carry a request's Header, URL, Query or Body: log a stable code or a count instead"
	fixKey        = "attribute keys must be string literals listed in allowedLogKeys in internal/observability/logsafety_test.go; add the key there only if its value is a stable code, count, duration or identifier"
	fixSpread     = "build the attribute list with a []any literal and appends in the function that logs it, so the log safety lint can check its keys and values"
	fixClassifier = "a function that receives an error inside a log call must return a stable code, never the error or its text; if this one does, add it to errorClassifiers in internal/observability/logsafety_test.go"
)

type logFinding struct {
	position  string
	exception string // key into logSafetyExceptions
	problems  []string
}

type logScan struct {
	calls       int
	keys        map[string]bool
	classifiers map[string]bool // functions handed a bare error inside a log call
	findings    []logFinding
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
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found above the test directory")
		}
		dir = parent
	}
}

// lastName is the final identifier of a receiver expression:
// current.options().Logger yields Logger.
func lastName(expr ast.Expr) string {
	switch typed := expr.(type) {
	case *ast.Ident:
		return typed.Name
	case *ast.SelectorExpr:
		return typed.Sel.Name
	case *ast.CallExpr:
		return lastName(typed.Fun)
	case *ast.ParenExpr:
		return lastName(typed.X)
	}
	return ""
}

func isLoggerReceiver(expr ast.Expr) bool {
	name := lastName(expr)
	return name == "slog" || strings.HasSuffix(strings.ToLower(name), "logger")
}

func isErrorName(name string) bool {
	return name == "err" || strings.HasSuffix(name, "Err") || strings.HasSuffix(name, "Error")
}

// isErrorOperand reports a bare error variable or field, the argument a
// classifier function takes.
func isErrorOperand(expr ast.Expr) bool {
	switch typed := ast.Unparen(expr).(type) {
	case *ast.Ident:
		return isErrorName(typed.Name)
	case *ast.SelectorExpr:
		return isErrorName(typed.Sel.Name)
	}
	return false
}

// attrConstructor matches slog.String("key", value) and its siblings.
func attrConstructor(expr ast.Expr) (*ast.CallExpr, bool) {
	call, ok := expr.(*ast.CallExpr)
	if !ok || len(call.Args) < 2 {
		return nil, false
	}
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return nil, false
	}
	pkg, ok := selector.X.(*ast.Ident)
	return call, ok && pkg.Name == "slog"
}

// transparentCall reports calls whose result still carries the text of
// their arguments: fmt helpers and conversions.
func transparentCall(call *ast.CallExpr) bool {
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		return fun.Name == "string" || fun.Name == "any" || fun.Name == "error"
	case *ast.SelectorExpr:
		pkg, ok := fun.X.(*ast.Ident)
		return ok && pkg.Name == "fmt"
	}
	return false
}

type logFile struct {
	path string
	set  *token.FileSet
	scan *logScan
}

func (file *logFile) text(node ast.Node) string {
	var buffer bytes.Buffer
	if err := printer.Fprint(&buffer, file.set, node); err != nil {
		return "?"
	}
	return buffer.String()
}

// valueProblems lists error values, error text and request fields inside
// expr, without looking into the arguments of a classifier function.
func (file *logFile) valueProblems(expr ast.Expr) []string {
	var problems []string
	var visit func(ast.Node) bool
	visit = func(node ast.Node) bool {
		switch typed := node.(type) {
		case *ast.CallExpr:
			if selector, ok := typed.Fun.(*ast.SelectorExpr); ok && selector.Sel.Name == "Error" && len(typed.Args) == 0 {
				problems = append(problems, "logs error text "+file.text(typed)+"; "+fixErrorValue)
				return false
			}
			if transparentCall(typed) {
				return true
			}
			// A listed classifier such as storage.ErrorClass(err) may take
			// the error itself. Any other function may hand the error or its
			// text back (errors.Unwrap, errors.Join), so it may not. The
			// receiver and other arguments are still checked, so
			// request.Header.Get(...) and f(err.Error()) fail.
			if selector, ok := typed.Fun.(*ast.SelectorExpr); ok {
				ast.Inspect(selector.X, visit)
			}
			for _, argument := range typed.Args {
				if !isErrorOperand(argument) {
					ast.Inspect(argument, visit)
					continue
				}
				name := file.text(typed.Fun)
				file.scan.classifiers[name] = true
				if !errorClassifiers[name] {
					problems = append(problems, "passes the error value "+file.text(argument)+" to "+name+", which is not a listed classifier; "+fixClassifier)
				}
			}
			return false
		case *ast.SelectorExpr:
			switch {
			case isErrorName(typed.Sel.Name):
				problems = append(problems, "logs the error value "+file.text(typed)+"; "+fixErrorValue)
			case requestFields[typed.Sel.Name]:
				problems = append(problems, "logs request content "+file.text(typed)+"; "+fixRequest)
			default:
				ast.Inspect(typed.X, visit)
			}
			return false
		case *ast.Ident:
			if isErrorName(typed.Name) {
				problems = append(problems, "logs the error value "+typed.Name+"; "+fixErrorValue)
			}
		}
		return true
	}
	ast.Inspect(expr, visit)
	return problems
}

// keyProblem reports a key that is not a listed string literal.
func (file *logFile) keyProblem(key ast.Expr) string {
	literal, ok := key.(*ast.BasicLit)
	if !ok || literal.Kind != token.STRING {
		return "uses the computed attribute key " + file.text(key) + "; " + fixKey
	}
	name, err := strconv.Unquote(literal.Value)
	if err != nil {
		return "uses the unreadable attribute key " + literal.Value + "; " + fixKey
	}
	file.scan.keys[name] = true
	if !allowedLogKeys[name] {
		return "uses the unlisted attribute key " + literal.Value + "; " + fixKey
	}
	return ""
}

func (file *logFile) report(node ast.Node, message, attribute string, problems []string) {
	if len(problems) == 0 {
		return
	}
	file.scan.findings = append(file.scan.findings, logFinding{
		position:  file.set.Position(node.Pos()).String(),
		exception: file.path + " | " + message + " | " + attribute,
		problems:  problems,
	})
}

func (file *logFile) checkPair(message string, key ast.Expr, values []ast.Expr) {
	var problems []string
	if problem := file.keyProblem(key); problem != "" {
		problems = append(problems, problem)
	}
	attribute := file.text(key)
	for _, value := range values {
		problems = append(problems, file.valueProblems(value)...)
		attribute += " = " + file.text(value)
	}
	file.report(key, message, attribute, problems)
}

// checkPairs checks alternating keys and values; a slog attribute
// constructor counts as one pair.
func (file *logFile) checkPairs(message string, args []ast.Expr) {
	for index := 0; index < len(args); {
		if call, ok := attrConstructor(args[index]); ok {
			file.checkPair(message, call.Args[0], call.Args[1:])
			index++
			continue
		}
		end := min(index+2, len(args))
		file.checkPair(message, args[index], args[index+1:end])
		index = end
	}
}

// checkSpread checks the []any literals and appends that build the spread
// list in body, the function holding the log call.
func (file *logFile) checkSpread(message string, body *ast.BlockStmt, spread ast.Expr) {
	ident, ok := spread.(*ast.Ident)
	if !ok || body == nil {
		file.report(spread, message, file.text(spread), []string{"spreads an attribute list the lint cannot follow; " + fixSpread})
		return
	}
	built := false
	ast.Inspect(body, func(node ast.Node) bool {
		assign, ok := node.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for index, left := range assign.Lhs {
			target, ok := left.(*ast.Ident)
			if !ok || target.Name != ident.Name || index >= len(assign.Rhs) {
				continue
			}
			right := assign.Rhs[index]
			if literal, ok := right.(*ast.CompositeLit); ok {
				built = true
				file.checkPairs(message, literal.Elts)
				continue
			}
			if call, ok := right.(*ast.CallExpr); ok {
				fun, _ := call.Fun.(*ast.Ident)
				if fun != nil && fun.Name == "make" {
					built = true
					continue
				}
				if fun != nil && fun.Name == "append" && len(call.Args) > 0 && call.Ellipsis == token.NoPos {
					if first, ok := call.Args[0].(*ast.Ident); ok && first.Name == ident.Name {
						built = true
						file.checkPairs(message, call.Args[1:])
						continue
					}
				}
			}
			file.report(right, message, ident.Name, []string{"builds its attribute list in a way the lint cannot follow; " + fixSpread})
		}
		return true
	})
	if !built {
		file.report(spread, message, ident.Name, []string{"spreads an attribute list that is not built in the same function; " + fixSpread})
	}
}

func (file *logFile) checkCall(body *ast.BlockStmt, call *ast.CallExpr) {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return
	}
	messageIndex, ok := logMethods[selector.Sel.Name]
	if !ok || !isLoggerReceiver(selector.X) || messageIndex >= len(call.Args) {
		return
	}
	file.scan.calls++
	message := "-"
	if messageIndex >= 0 {
		message = file.text(call.Args[messageIndex])
		file.report(call.Args[messageIndex], message, "message", file.valueProblems(call.Args[messageIndex]))
	}
	args := call.Args[messageIndex+1:]
	if call.Ellipsis != token.NoPos && len(args) > 0 {
		file.checkPairs(message, args[:len(args)-1])
		file.checkSpread(message, body, args[len(args)-1])
		return
	}
	file.checkPairs(message, args)
}

func scanLogCalls(t *testing.T) *logScan {
	t.Helper()
	root := repoRoot(t)
	scan := &logScan{keys: map[string]bool{}, classifiers: map[string]bool{}}
	for _, top := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			relative, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			relative = filepath.ToSlash(relative)
			if entry.IsDir() {
				if logLintExcludedDirs[relative] || entry.Name() == "testdata" || entry.Name() == "node_modules" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(relative, ".go") || strings.HasSuffix(relative, "_test.go") {
				return nil
			}
			source, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			set := token.NewFileSet()
			parsed, err := parser.ParseFile(set, relative, source, 0)
			if err != nil {
				return err
			}
			file := &logFile{path: relative, set: set, scan: scan}
			for _, decl := range parsed.Decls {
				var body *ast.BlockStmt
				if function, ok := decl.(*ast.FuncDecl); ok {
					body = function.Body
				}
				ast.Inspect(decl, func(node ast.Node) bool {
					if call, ok := node.(*ast.CallExpr); ok {
						file.checkCall(body, call)
					}
					return true
				})
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return scan
}

// TestLogValueProblemsDetector pins which attribute values the lint rejects,
// so that the module scan below cannot quietly stop matching.
func TestLogValueProblemsDetector(t *testing.T) {
	for _, test := range []struct {
		expr string
		want int
	}{
		{`storage.ErrorClass(err)`, 0},
		{`fileErrorReason(writeErr)`, 0},
		{`len(items)`, 0},
		{`err`, 1},
		{`err.Error()`, 1},
		{`fmt.Sprint(err)`, 1},
		{`errors.Unwrap(err)`, 1},
		{`errors.Join(err, closeErr)`, 2},
		{`describe(err)`, 1},
		{`storage.ErrorClass(errors.Unwrap(err))`, 1},
		{`storage.ErrorClass(request.Header.Get("X"))`, 1},
	} {
		expr, err := parser.ParseExpr(test.expr)
		if err != nil {
			t.Fatalf("%s: %v", test.expr, err)
		}
		file := &logFile{set: token.NewFileSet(), scan: &logScan{keys: map[string]bool{}, classifiers: map[string]bool{}}}
		if got := file.valueProblems(expr); len(got) != test.want {
			t.Errorf("valueProblems(%s) reported %d problems, want %d: %v", test.expr, len(got), test.want, got)
		}
	}
}

func TestLogCallsCarryNoErrorTextOrUnlistedKeys(t *testing.T) {
	scan := scanLogCalls(t)
	if scan.calls < 100 || !scan.keys["audit_id"] || !scan.keys["storage_error"] {
		t.Fatalf("the scan found only %d log calls; it is probably broken", scan.calls)
	}
	sort.Slice(scan.findings, func(i, j int) bool { return scan.findings[i].position < scan.findings[j].position })
	used := map[string]bool{}
	for _, finding := range scan.findings {
		if _, ok := logSafetyExceptions[finding.exception]; ok {
			used[finding.exception] = true
			continue
		}
		for _, problem := range finding.problems {
			t.Errorf("%s: log safety rule: this log call %s [%s]", finding.position, problem, finding.exception)
		}
	}
	var stale []string
	for key := range logSafetyExceptions {
		if !used[key] {
			stale = append(stale, "logSafetyExceptions "+strconv.Quote(key))
		}
	}
	for key := range allowedLogKeys {
		if !scan.keys[key] {
			stale = append(stale, "allowedLogKeys "+strconv.Quote(key))
		}
	}
	for name := range errorClassifiers {
		if !scan.classifiers[name] {
			stale = append(stale, "errorClassifiers "+strconv.Quote(name))
		}
	}
	sort.Strings(stale)
	for _, entry := range stale {
		t.Errorf("log safety lint: %s matches no log call any more; remove it from logsafety_test.go", entry)
	}
}
