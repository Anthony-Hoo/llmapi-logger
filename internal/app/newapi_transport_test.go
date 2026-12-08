package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"

	"llmapi-logger/internal/config"
)

// newAPITransportChildEnv marks the child process that runs the environment
// proxy check with a fresh net/http proxy cache.
const newAPITransportChildEnv = "LLMAPI_NEWAPI_TRANSPORT_CHILD"

// TestNewAPITransportsIgnoreProxyEnvironment pins the egress rule of the two
// NewAPI management transports built in app.go (the user directory and log
// lookup client of assembleNewAPIClient, and developerLoginTransport): they
// reach NewAPI directly or through newapi.proxy_url only, never through
// HTTP_PROXY/HTTPS_PROXY. An environment proxy would receive the NewAPI
// management access token and developer API keys.
//
// net/http reads the proxy environment once per process, so the check runs in
// a child process where it is guaranteed to see the variables set here.
func TestNewAPITransportsIgnoreProxyEnvironment(t *testing.T) {
	if os.Getenv(newAPITransportChildEnv) == "" {
		child := exec.Command(os.Args[0], "-test.run=^TestNewAPITransportsIgnoreProxyEnvironment$", "-test.count=1", "-test.v")
		child.Env = append(os.Environ(), newAPITransportChildEnv+"=1")
		if output, err := child.CombinedOutput(); err != nil {
			t.Fatalf("child process failed: %v\n%s", err, output)
		}
		return
	}

	var proxyHits atomic.Int64
	proxy := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		proxyHits.Add(1)
		response.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("HTTPS_PROXY", proxy.URL)
	// Go falls back to the lower-case spelling when the upper-case one is
	// empty, and ignores HTTP_PROXY altogether when REQUEST_METHOD says the
	// process is a CGI script; an inherited value of either would switch the
	// environment proxy off and leave nothing to check.
	for _, name := range []string{"NO_PROXY", "no_proxy", "REQUEST_METHOD"} {
		t.Setenv(name, "")
	}

	// A reserved name that never resolves: a direct request fails at DNS,
	// a proxied one reaches the recording proxy. Loopback targets would not
	// do, because Go never proxies them.
	const target = "http://newapi.invalid"
	probe := httptest.NewRequest(http.MethodGet, target+"/api/status", http.NoBody)
	if got, err := http.ProxyFromEnvironment(probe); err != nil || got == nil || got.String() != proxy.URL {
		t.Fatalf("proxy environment not live in the child (got %v, %v); the check would prove nothing", got, err)
	}

	const fix = "NewAPI management transports in app.go must not use proxy environment variables: set transport.Proxy = nil and honour only newapi.proxy_url, because an environment proxy would receive the management token and developer API keys"
	newAPIConfig := config.NewAPIConfig{URL: target, AccessToken: "management-token", UserID: 1}
	// A violation reaches the loopback proxy within milliseconds; the deadline
	// only cuts the direct path short while it waits for DNS to give up.
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	management, err := assembleNewAPIClient(newAPIConfig, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = management.RefreshStatus(ctx)
	if hits := proxyHits.Swap(0); hits != 0 {
		t.Fatalf("management client (assembleNewAPIClient) sent %d requests to the environment proxy; %s", hits, fix)
	}

	ctx, cancel = context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target+"/api/user/self", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	if response, err := developerLoginTransport(newAPIConfig).RoundTrip(request); err == nil {
		response.Body.Close()
	}
	if hits := proxyHits.Load(); hits != 0 {
		t.Fatalf("developer login transport (developerLoginTransport) sent %d requests to the environment proxy; %s", hits, fix)
	}
}
