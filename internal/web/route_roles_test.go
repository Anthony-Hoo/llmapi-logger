package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The role, cache and feature-gate rules of the management API, checked for
// every route of the canonical table (agentapi.WebRoutes plus
// WebRouteExceptions). TestWebRouteTableCoversTheDispatchCode forces every
// dispatched path into that table; this test forces every row of the table
// into routeRoles below, so a new route fails here until it is classified.
//
//   - Administrator only by default. Management routes expose site-wide
//     state (health, the caller directory, policies, other people's records).
//     A developer session is scoped to the records of its own API key, so a
//     route a developer reaches must scope its data to that key; every other
//     route answers a developer 403. A route marked developer must not answer
//     403, and no route may answer an administrator 401 or 403.
//   - Signed in. Every route except the sign-in endpoints and the static UI
//     answers 401 without a session or token.
//   - no-store. Management responses carry decrypted audit evidence, scoped
//     records and settings; a browser or proxy cache must never keep them, so
//     every response but the static UI's carries Cache-Control: no-store,
//     including errors.
//   - 404 when off. Optional modules are off by default and a deployment
//     that does not enable one must see no trace of it, so every route of an
//     optional module answers an administrator 404 while the module is not
//     configured. Routes that do not belong to an optional module must keep
//     answering.

type routeRole int

const (
	// roleStatic is the static UI: no session, no cache rule.
	roleStatic routeRole = iota
	// roleSignIn needs no session (signing in and out) but is still no-store.
	roleSignIn
	// roleDeveloperToo is open to developer sessions, scoped to their key.
	roleDeveloperToo
	// roleAdminOnly answers a developer session 403.
	roleAdminOnly
)

type routeRule struct {
	role routeRole
	// module is the Options field of the optional module that serves the
	// route; empty when the route is always served.
	module string
}

// routeRoles classifies every route of the canonical table, keyed by
// "METHOD path". Add a row for a new route: roleAdminOnly unless a developer
// must reach it and its handler scopes the data to the developer's key, and
// module set when the route belongs to an optional feature.
var routeRoles = map[string]routeRule{
	"GET /api/v1/audits":                           {roleDeveloperToo, ""},
	"GET /api/v1/audits/{id}":                      {roleDeveloperToo, ""},
	"GET /api/v1/audits/{id}/raw/{side}":           {roleDeveloperToo, ""},
	"GET /api/v1/audits/{id}/reconstructed/{side}": {roleDeveloperToo, ""},
	"GET /api/v1/audits/{id}/timeline/{side}":      {roleDeveloperToo, ""},
	"GET /api/v1/audits/{id}/composition":          {roleDeveloperToo, "Insights"},

	"GET /api/v1/insights/overview":            {roleDeveloperToo, "Insights"},
	"GET /api/v1/insights/sessions":            {roleDeveloperToo, "Insights"},
	"GET /api/v1/insights/sessions/{id}/trend": {roleDeveloperToo, "Insights"},
	"GET /api/v1/insights/agent-trees/{id}":    {roleDeveloperToo, "Insights"},

	"GET /api/v1/org/me/weekly":                 {roleDeveloperToo, "Org"},
	"GET /api/v1/org/weekly":                    {roleAdminOnly, "Org"},
	"GET /api/v1/org/weekly/trend":              {roleAdminOnly, "Org"},
	"GET /api/v1/org/projects/{id}/weekly":      {roleAdminOnly, "Org"},
	"GET /api/v1/org/unattributed":              {roleAdminOnly, "Org"},
	"POST /api/v1/org/weekly/regenerate":        {roleAdminOnly, "Org"},
	"GET /api/v1/org/settings":                  {roleAdminOnly, "Org"},
	"GET /api/v1/org/catalog":                   {roleAdminOnly, "Org"},
	"POST /api/v1/org/groups":                   {roleAdminOnly, "Org"},
	"PUT /api/v1/org/groups/{id}":               {roleAdminOnly, "Org"},
	"DELETE /api/v1/org/groups/{id}":            {roleAdminOnly, "Org"},
	"POST /api/v1/org/projects":                 {roleAdminOnly, "Org"},
	"PUT /api/v1/org/projects/{id}":             {roleAdminOnly, "Org"},
	"DELETE /api/v1/org/projects/{id}":          {roleAdminOnly, "Org"},
	"POST /api/v1/org/projects/preview":         {roleAdminOnly, "Org"},
	"PUT /api/v1/org/members/{user_id}":         {roleAdminOnly, "Org"},
	"DELETE /api/v1/org/members/{user_id}":      {roleAdminOnly, "Org"},
	"PUT /api/v1/org/principals/{kind}/{id}":    {roleAdminOnly, "Org"},
	"DELETE /api/v1/org/principals/{kind}/{id}": {roleAdminOnly, "Org"},

	"GET /api/v1/session-analysis/overview":                  {roleDeveloperToo, "SessionAnalysis"},
	"GET /api/v1/session-analysis/users":                     {roleAdminOnly, "SessionAnalysis"},
	"GET /api/v1/session-analysis/sessions":                  {roleDeveloperToo, "SessionAnalysis"},
	"GET /api/v1/session-analysis/sessions/{id}/pack":        {roleDeveloperToo, "SessionAnalysis"},
	"GET /api/v1/session-analysis/sessions/{id}/facet":       {roleDeveloperToo, "SessionAnalysis"},
	"GET /api/v1/session-analysis/report":                    {roleDeveloperToo, "SessionAnalysis"},
	"POST /api/v1/session-analysis/run":                      {roleAdminOnly, "SessionAnalysis"},
	"POST /api/v1/session-analysis/calibration":              {roleAdminOnly, "SessionAnalysis"},
	"POST /api/v1/session-analysis/suggestions/{id}/dismiss": {roleAdminOnly, "SessionAnalysis"},

	"GET /api/v1/user-agent-rules":             {roleAdminOnly, ""},
	"POST /api/v1/user-agent-rules":            {roleAdminOnly, ""},
	"PUT /api/v1/user-agent-rules/{id}":        {roleAdminOnly, ""},
	"DELETE /api/v1/user-agent-rules/{id}":     {roleAdminOnly, ""},
	"GET /api/v1/content-policy-rules":         {roleAdminOnly, ""},
	"POST /api/v1/content-policy-rules":        {roleAdminOnly, ""},
	"PUT /api/v1/content-policy-rules/{id}":    {roleAdminOnly, ""},
	"DELETE /api/v1/content-policy-rules/{id}": {roleAdminOnly, ""},

	"GET /api/v1/settings/org-reports":            {roleAdminOnly, "Org"},
	"PUT /api/v1/settings/org-reports":            {roleAdminOnly, "Org"},
	"DELETE /api/v1/settings/org-reports":         {roleAdminOnly, "Org"},
	"GET /api/v1/settings/session-analysis":       {roleAdminOnly, "SessionAnalysisSettings"},
	"PUT /api/v1/settings/session-analysis":       {roleAdminOnly, "SessionAnalysisSettings"},
	"DELETE /api/v1/settings/session-analysis":    {roleAdminOnly, "SessionAnalysisSettings"},
	"POST /api/v1/settings/session-analysis/test": {roleAdminOnly, "SessionAnalysisSettings"},
	"GET /api/v1/settings/audit-capture":          {roleAdminOnly, "CaptureSettings"},
	"PUT /api/v1/settings/audit-capture":          {roleAdminOnly, "CaptureSettings"},
	"DELETE /api/v1/settings/audit-capture":       {roleAdminOnly, "CaptureSettings"},

	"GET /api/v1/newapi/callers": {roleAdminOnly, ""},
	"GET /healthz":               {roleAdminOnly, ""},
	"GET /readyz":                {roleAdminOnly, ""},

	"GET /api/v1/session":    {roleDeveloperToo, ""},
	"POST /api/v1/session":   {roleSignIn, ""},
	"DELETE /api/v1/session": {roleSignIn, ""},
	"GET /":                  {roleStatic, ""},
	"GET /ui":                {roleStatic, ""},
	"GET /ui/{path}":         {roleStatic, ""},

	"POST /api/v1/agent-access/authorizations": {roleDeveloperToo, "AgentAccess"},
	"GET /api/v1/agent-access/tokens":          {roleDeveloperToo, "AgentAccess"},
	"DELETE /api/v1/agent-access/tokens/{id}":  {roleDeveloperToo, "AgentAccess"},
	"GET /api/v1/agent-access/changes":         {roleAdminOnly, "AgentAccess"},
	"POST /api/v1/agent-access/install-links":  {roleDeveloperToo, "AgentAccess"},
}

// optionalModulePrefixes are path families that exist only while their
// module is configured; a route under one must name its module.
var optionalModulePrefixes = []string{"/api/v1/org/", "/api/v1/session-analysis/", "/api/v1/settings/", "/api/v1/insights/", "/api/v1/agent-access/"}

func TestEveryManagementRouteIsClassifiedByRole(t *testing.T) {
	routes := canonicalRoutes()
	listed := map[string]bool{}
	for _, route := range routes {
		key := route.method + " " + route.path
		listed[key] = true
		rule, ok := routeRoles[key]
		if !ok {
			t.Errorf("%s has no row in routeRoles: classify it (roleAdminOnly unless a developer must reach it and the handler scopes the data to the developer's key; set module when an optional feature serves it)", key)
			continue
		}
		for _, prefix := range optionalModulePrefixes {
			if strings.HasPrefix(route.path, prefix) && rule.module == "" {
				t.Errorf("%s is under %s, which only exists while its optional module is configured: name that Options field as the row's module", key, prefix)
			}
		}
	}
	for key := range routeRoles {
		if !listed[key] {
			t.Errorf("routeRoles row %q matches no route of agentapi.WebRoutes or WebRouteExceptions: remove or rename it", key)
		}
	}
}

func TestManagementRoutesAnswerByRoleWithNoStore(t *testing.T) {
	enabled := newReadFixture(t)
	disabled := newDeveloperHandler(t, Options{Developer: developerOptions(t, agentTestIdentity, nil)})
	disabledEnv := agentEnv{handler: disabled}
	disabledDeveloper := developerSignIn(t, disabled)

	// Anonymous and developer calls go first and the session routes last, so
	// an administrator's writes and sign-outs cannot change an earlier answer.
	var ordered []canonicalRoute
	var sessionRoutes []canonicalRoute
	for _, route := range canonicalRoutes() {
		if route.path == "/api/v1/session" {
			sessionRoutes = append(sessionRoutes, route)
		} else {
			ordered = append(ordered, route)
		}
	}
	ordered = append(ordered, sessionRoutes...)

	type answer struct {
		caller   string
		route    canonicalRoute
		rule     routeRule
		response *httptest.ResponseRecorder
	}
	var answers []answer
	callers := []struct {
		name   string
		env    agentEnv
		caller agentCaller
	}{
		{"anonymous", enabled.agentEnv, agentCaller{}},
		{"developer", enabled.agentEnv, agentCaller{cookie: enabled.developerWeb}},
		{"administrator", enabled.agentEnv, agentCaller{cookie: enabled.adminWeb}},
		{"developer with optional modules off", disabledEnv, agentCaller{cookie: disabledDeveloper}},
		{"administrator with optional modules off", disabledEnv, agentCaller{bearer: testAdminToken}},
	}
	for _, caller := range callers {
		for _, route := range ordered {
			rule, ok := routeRoles[route.method+" "+route.path]
			if !ok {
				continue // reported by TestEveryManagementRouteIsClassifiedByRole
			}
			response := caller.env.do(route.method, samplePath(route.path), "{}", caller.caller)
			answers = append(answers, answer{caller.name, route, rule, response})
		}
	}

	for _, answer := range answers {
		key := answer.route.method + " " + answer.route.path
		code := answer.response.Code
		if answer.rule.role != roleStatic {
			if got := answer.response.Header().Get("Cache-Control"); got != "no-store" {
				t.Errorf("%s to %s answered %d with Cache-Control %q: every management response must set Cache-Control: no-store (serveProtected does it for /api/v1), because it may carry decrypted evidence that no cache may keep", answer.caller, key, code, got)
			}
		}
		switch answer.caller {
		case "anonymous":
			if answer.rule.role >= roleDeveloperToo && code != http.StatusUnauthorized {
				t.Errorf("anonymous %s answered %d, want 401: every management route needs a session or admin token; only sign-in and the static UI are public", key, code)
			}
		case "developer":
			if answer.rule.role == roleAdminOnly && code != http.StatusForbidden {
				t.Errorf("developer %s answered %d, want 403: the route is administrator-only, so dispatch it after requireAdmin (or call requireAdmin first); a developer may only see data scoped to their own key", key, code)
			}
			if answer.rule.role == roleDeveloperToo && (code == http.StatusForbidden || code == http.StatusUnauthorized) {
				t.Errorf("developer %s answered %d but routeRoles marks it open to developers: dispatch it before requireAdmin with the caller's scope applied, or mark it roleAdminOnly", key, code)
			}
		case "administrator":
			if answer.rule.role >= roleDeveloperToo && (code == http.StatusForbidden || code == http.StatusUnauthorized) {
				t.Errorf("administrator %s answered %d: an administrator session must reach every management route", key, code)
			}
		case "developer with optional modules off":
			if answer.rule.module != "" && code != http.StatusNotFound && code != http.StatusForbidden {
				t.Errorf("developer %s answered %d while %s is not configured, want 404 or 403: a disabled module must serve nothing", key, code, answer.rule.module)
			}
		case "administrator with optional modules off":
			if answer.rule.module != "" && code != http.StatusNotFound {
				t.Errorf("administrator %s answered %d while Options.%s is nil, want 404: a route of an optional module must answer 404 when the module is off, so a deployment that never enabled it sees no trace of it", key, code, answer.rule.module)
			}
			if answer.rule.module == "" && answer.rule.role >= roleDeveloperToo && code == http.StatusNotFound {
				t.Errorf("administrator %s answered 404 with the optional modules off but routeRoles names no module for it: set the row's module to the Options field that turns it on", key)
			}
		}
	}

	// An /api/v1 path that no route serves gets the administrator-only
	// default: 403 for a developer, 404 for an administrator.
	const unknown = "/api/v1/unclassified-route-probe"
	if response := enabled.do(http.MethodGet, unknown, "", agentCaller{cookie: enabled.developerWeb}); response.Code != http.StatusForbidden || response.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("developer GET %s answered %d (Cache-Control %q), want 403 no-store: an unknown /api/v1 path must default to administrator-only", unknown, response.Code, response.Header().Get("Cache-Control"))
	}
	if response := enabled.do(http.MethodGet, unknown, "", agentCaller{cookie: enabled.adminWeb}); response.Code != http.StatusNotFound || response.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("administrator GET %s answered %d (Cache-Control %q), want 404 no-store", unknown, response.Code, response.Header().Get("Cache-Control"))
	}
}
