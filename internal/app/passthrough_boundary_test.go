// This file guards the passthrough boundary of the data plane: a request that
// matches no audited route and is forwarded to NewAPI as passthrough must not
// run any interceptor, must not write the per-LLM-request completion log, and
// must not create an audit record. Only audited routes get those.

package app

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	"llmapi-logger/internal/config"
	"llmapi-logger/internal/observability"
)

const passthroughRule = "passthrough rule: requests that match no audited route are forwarded as-is, without interceptors, completion log or audit record"

// completionRecords decodes the JSON log lines in logs (a lockedBuffer, so
// background audit goroutines may keep logging) and returns the completion
// log records.
func completionRecords(t *testing.T, logs *lockedBuffer) []map[string]any {
	t.Helper()
	var records []map[string]any
	for _, line := range bytes.Split([]byte(logs.String()), []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var record map[string]any
		if err := json.Unmarshal(line, &record); err != nil {
			t.Fatalf("decode log line %q: %v", line, err)
		}
		if record["msg"] == observability.RequestCompletedMessage {
			records = append(records, record)
		}
	}
	return records
}

func TestPassthroughRunsNoInterceptorAndWritesNoCompletionLog(t *testing.T) {
	var upstreamCalls atomic.Int32
	upstreamProxy := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		upstreamCalls.Add(1)
		response.WriteHeader(http.StatusOK)
		_, _ = response.Write([]byte(`{"data":[{"id":"model"}]}`))
	}))
	defer upstreamProxy.Close()

	configuration := testConfig(t)
	configuration.NewAPI.URL = "http://newapi.invalid"
	configuration.NewAPI.ProxyURL = upstreamProxy.URL
	configuration.DBPath = filepath.Join(t.TempDir(), "audit.db")
	configuration.KeyPath = filepath.Join(t.TempDir(), "audit.key")
	configuration.AdminToken = "app-test-admin-token"
	configuration.Interceptors = map[string]config.InterceptorConfig{
		"credential": {Type: "require_credential"},
	}
	configuration.Routes = []config.RouteConfig{{
		ID:           "chat",
		Method:       http.MethodPost,
		Path:         "/v1/chat/completions",
		Match:        "exact",
		Parser:       "openai.chat_completions",
		Interceptors: []string{"credential"},
	}}
	logs := &lockedBuffer{}
	application, err := newSQLiteTest(configuration, slog.New(slog.NewJSONHandler(logs, nil)))
	if err != nil {
		t.Fatalf("new application: %v", err)
	}
	t.Cleanup(func() {
		if err := application.Close(); err != nil {
			t.Errorf("close application: %v", err)
		}
	})

	// No credential: if any interceptor ran, require_credential would answer
	// 401 without contacting NewAPI.
	response := httptest.NewRecorder()
	application.server.Handler.ServeHTTP(
		response,
		httptest.NewRequest(http.MethodGet, "http://audit-proxy/v1/models", http.NoBody),
	)
	if response.Code != http.StatusOK || upstreamCalls.Load() != 1 {
		t.Fatalf("GET /v1/models = %d with %d upstream calls, want 200 and 1: %s. An interceptor must not run on passthrough; keep interceptors inside the audited handler for matched routes only.",
			response.Code, upstreamCalls.Load(), passthroughRule)
	}
	if records := completionRecords(t, logs); len(records) != 0 {
		t.Fatalf("passthrough wrote %d %q records, want 0: %s. Emit the completion log only from the audited handler, never from the passthrough handler.",
			len(records), observability.RequestCompletedMessage, passthroughRule)
	}
	hasAudits, err := application.auditStore.HasAudits(context.Background())
	if err != nil {
		t.Fatalf("check audit rows: %v", err)
	}
	if hasAudits {
		t.Fatalf("passthrough created an audit record: %s. Do not begin an audit session for passthrough requests.", passthroughRule)
	}

	// Control: the same setup does run the interceptor and write the
	// completion log for an audited route, so the checks above are live.
	response = httptest.NewRecorder()
	application.server.Handler.ServeHTTP(
		response,
		httptest.NewRequest(http.MethodPost, "http://audit-proxy/v1/chat/completions", bytes.NewReader([]byte(`{"model":"m"}`))),
	)
	_, _ = io.Copy(io.Discard, response.Result().Body)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("audited route without credential = %d, want 401; the test setup no longer exercises require_credential", response.Code)
	}
	if records := completionRecords(t, logs); len(records) != 1 {
		t.Fatalf("audited route wrote %d completion records, want 1; the test no longer observes %q", len(records), observability.RequestCompletedMessage)
	}
	if upstreamCalls.Load() != 1 {
		t.Fatalf("upstream calls = %d after a rejected audited request, want 1", upstreamCalls.Load())
	}
}
