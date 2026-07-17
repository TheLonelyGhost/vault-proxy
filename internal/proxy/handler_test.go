package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/thelonelyghost/vault-proxy/internal/cache"
	"github.com/thelonelyghost/vault-proxy/internal/config"
	"github.com/thelonelyghost/vault-proxy/internal/metrics"
	"github.com/thelonelyghost/vault-proxy/internal/vaultclient"
)

type fakeClient struct {
	header     http.Header
	headers    []http.Header
	body       string
	calls      int
	err        error
	status     int
	statuses   []int
	respHeader http.Header
}

func (f *fakeClient) Forward(_ context.Context, method, requestPath, rawQuery string, header http.Header, body []byte) (*vaultclient.Response, error) {
	f.calls++
	f.header = header.Clone()
	f.headers = append(f.headers, header.Clone())
	f.body = method + " " + requestPath + "?" + rawQuery + " " + string(body)
	if f.err != nil {
		return nil, f.err
	}
	status := f.status
	if status == 0 {
		status = http.StatusCreated
	}
	if len(f.statuses) > 0 {
		status = f.statuses[0]
		f.statuses = f.statuses[1:]
	}
	respHeader := http.Header{"X-Upstream": []string{"ok"}}
	for name, values := range f.respHeader {
		respHeader[name] = append([]string(nil), values...)
	}
	return &vaultclient.Response{StatusCode: status, Header: respHeader, Body: []byte("vault")}, nil
}

type tokenSource string

func (t tokenSource) Token() string { return string(t) }

type staticAuthClient struct{}

func (c staticAuthClient) TokenRenewSelf(context.Context, string, string) (*vaultclient.Response, error) {
	return nil, nil
}

func (c staticAuthClient) LeaseRenew(context.Context, string, string, string) (*vaultclient.Response, error) {
	return nil, nil
}

func (c staticAuthClient) CapabilitiesSelf(context.Context, string, string, []string) (*vaultclient.Response, error) {
	return &vaultclient.Response{StatusCode: http.StatusOK, Body: []byte(`{"capabilities":["read"]}`)}, nil
}

func (c staticAuthClient) Mounts(context.Context, string, string) (*vaultclient.Response, error) {
	return &vaultclient.Response{StatusCode: http.StatusOK, Body: []byte(`{"data":{"kv/":{"type":"kv","options":{"version":"2"}}}}`)}, nil
}

func TestForwardEnforcesHeaderAndForwards(t *testing.T) {
	t.Parallel()

	client := &fakeClient{}
	handler := New(Options{Client: client, RequireRequestHeader: true, Metrics: &metrics.Counters{}})
	req := httptest.NewRequest(http.MethodGet, "/v1/sys/health", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("status = %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/v1/secret?x=1", strings.NewReader("body"))
	req.Header.Set("X-Vault-Request", "true")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d", rec.Code)
	}
	if got := rec.Header().Get("X-Upstream"); got != "ok" {
		t.Fatalf("header = %q", got)
	}
	if client.body != "POST /v1/secret?x=1 body" {
		t.Fatalf("forward = %q", client.body)
	}
}

func TestTokenAndNamespaceSemantics(t *testing.T) {
	t.Parallel()

	client := &fakeClient{}
	handler := New(Options{Client: client, AutoAuthToken: tokenSource("auto"), UseAutoAuthToken: "true", Namespace: "admin", PrependConfiguredNamespace: true})
	req := httptest.NewRequest(http.MethodGet, "/v1/sys/health", nil)
	req.Header.Set("X-Vault-Namespace", "child")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if got := client.header.Get("X-Vault-Token"); got != "auto" {
		t.Fatalf("token = %q", got)
	}
	if got := client.header.Get("X-Vault-Namespace"); got != "admin/child" {
		t.Fatalf("namespace = %q", got)
	}

	req = httptest.NewRequest(http.MethodGet, "/v1/sys/health", nil)
	req.Header.Set("X-Vault-Token", "client")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if got := client.header.Get("X-Vault-Token"); got != "client" {
		t.Fatalf("client token not preserved: %q", got)
	}

	handler = New(Options{Client: client, AutoAuthToken: tokenSource("auto"), UseAutoAuthToken: "force"})
	req = httptest.NewRequest(http.MethodGet, "/v1/sys/health", nil)
	req.Header.Set("X-Vault-Token", "client")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if got := client.header.Get("X-Vault-Token"); got != "auto" {
		t.Fatalf("forced token = %q", got)
	}
}

func TestProxyEndpoints(t *testing.T) {
	t.Parallel()

	var shutdown atomic.Bool
	handler := New(Options{Client: &fakeClient{}, Metrics: &metrics.Counters{}, Cache: cache.New(false), QuitEnabled: true, Shutdown: func() { shutdown.Store(true) }})

	req := httptest.NewRequest(http.MethodGet, "/proxy/v1/metrics", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "vault_proxy_proxy_success") {
		t.Fatalf("metrics response: %d %q", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/proxy/v1/cache-clear", strings.NewReader(`{"type":"all"}`))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("cache-clear response: %d %q", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/proxy/v1/cache-clear", strings.NewReader(`{"type":"token","value":"tok"}`))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("cache-clear value response: %d %q", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/proxy/v1/quit", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("quit status = %d", rec.Code)
	}
}

func TestMetricsOnlyRestrictsRoutes(t *testing.T) {
	t.Parallel()

	handler := New(Options{Client: &fakeClient{}, MetricsOnly: true})
	req := httptest.NewRequest(http.MethodGet, "/v1/sys/health", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/proxy/v1/cache-clear", strings.NewReader(`{"type":"all"}`))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("cache clear status = %d", rec.Code)
	}
}

func TestDynamicCacheHit(t *testing.T) {
	t.Parallel()

	client := &fakeClient{}
	counters := &metrics.Counters{}
	store := cache.New(true)
	key := cache.RequestKey(http.MethodPost, "/v1/auth/token/create", "", http.Header{}, nil)
	store.PutTokenResponse(key, "/v1/auth/token/create", vaultclient.Response{StatusCode: http.StatusOK, Body: []byte(`{"auth":{"client_token":"tok","lease_duration":60}}`)})
	handler := New(Options{Client: client, Cache: store, Metrics: counters})
	req := httptest.NewRequest(http.MethodPost, "/v1/auth/token/create", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if client.calls != 0 {
		t.Fatalf("forward calls = %d", client.calls)
	}
	if counters.CacheHit.Load() != 1 {
		t.Fatalf("cache hits = %d", counters.CacheHit.Load())
	}
}

func TestStaticCacheHeaders(t *testing.T) {
	t.Parallel()

	enabled := true
	store := cache.NewFromConfig(&config.CacheConfig{CacheStaticSecrets: &enabled}, staticAuthClient{})
	handler := New(Options{Client: &fakeClient{}, Cache: store})
	req := httptest.NewRequest(http.MethodGet, "/v1/kv/data/app", nil)
	req.Header.Set("X-Vault-Token", "tok")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Header().Get("X-Cache") != "MISS" {
		t.Fatalf("miss header = %q", rec.Header().Get("X-Cache"))
	}
	req = httptest.NewRequest(http.MethodGet, "/v1/kv/data/app", nil)
	req.Header.Set("X-Vault-Token", "tok")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Header().Get("X-Cache") != "HIT" {
		t.Fatalf("hit header = %q", rec.Header().Get("X-Cache"))
	}
	if rec.Header().Get("Age") == "" {
		t.Fatal("missing Age header")
	}
}

func TestStaticCacheSkipsVersionedQuery(t *testing.T) {
	t.Parallel()

	enabled := true
	client := &fakeClient{}
	store := cache.NewFromConfig(&config.CacheConfig{CacheStaticSecrets: &enabled}, staticAuthClient{})
	handler := New(Options{Client: client, Cache: store})
	for range 2 {
		req := httptest.NewRequest(http.MethodGet, "/v1/kv/data/app?version=1", nil)
		req.Header.Set("X-Vault-Token", "tok")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Header().Get("X-Cache") != "" {
			t.Fatalf("unexpected static cache header = %q", rec.Header().Get("X-Cache"))
		}
	}
	if client.calls != 2 {
		t.Fatalf("calls = %d", client.calls)
	}
}

func TestProxyErrorAndMethodBranches(t *testing.T) {
	t.Parallel()

	counters := &metrics.Counters{}
	handler := New(Options{Client: &fakeClient{err: context.Canceled}, Metrics: counters, QuitEnabled: true})
	req := httptest.NewRequest(http.MethodGet, "/v1/sys/health", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway || counters.ProxyError.Load() != 1 {
		t.Fatalf("proxy error status=%d counters=%#v", rec.Code, counters.Snapshot())
	}

	for _, tc := range []struct {
		method string
		path   string
		body   string
		want   int
	}{
		{http.MethodPost, "/proxy/v1/metrics", "", http.StatusMethodNotAllowed},
		{http.MethodGet, "/proxy/v1/cache-clear", "", http.StatusMethodNotAllowed},
		{http.MethodPost, "/proxy/v1/cache-clear", `{`, http.StatusBadRequest},
		{http.MethodPost, "/proxy/v1/cache-clear", `{"type":"bad"}`, http.StatusBadRequest},
		{http.MethodGet, "/proxy/v1/quit", "", http.StatusMethodNotAllowed},
	} {
		req = httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("%s %s status=%d want=%d", tc.method, tc.path, rec.Code, tc.want)
		}
	}

	handler = New(Options{Client: &fakeClient{status: http.StatusNotFound}, Metrics: counters})
	req = httptest.NewRequest(http.MethodGet, "/v1/missing", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if counters.ProxyClientError.Load() == 0 {
		t.Fatal("client error counter not incremented")
	}
}

func TestNamespaceDefaultAndTokenFalse(t *testing.T) {
	t.Parallel()

	client := &fakeClient{}
	handler := New(Options{Client: client, AutoAuthToken: tokenSource("auto"), UseAutoAuthToken: "false", Namespace: "admin"})
	req := httptest.NewRequest(http.MethodGet, "/v1/sys/health", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if got := client.header.Get("X-Vault-Token"); got != "" {
		t.Fatalf("token = %q", got)
	}
	if got := client.header.Get("X-Vault-Namespace"); got != "admin" {
		t.Fatalf("namespace = %q", got)
	}
}

func TestConsistencyIndexTrackingAndForwardHeader(t *testing.T) {
	t.Parallel()

	client := &fakeClient{respHeader: http.Header{"X-Vault-Index": []string{"idx-1"}}}
	handler := New(Options{Client: client, EnforceConsistency: "always", WhenInconsistent: "forward"})
	req := httptest.NewRequest(http.MethodGet, "/v1/secret/data/app", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("first status = %d", rec.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "/v1/secret/data/app", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if got := client.headers[1].Get("X-Vault-Index"); got != "idx-1" {
		t.Fatalf("index header = %q", got)
	}
	if got := client.headers[1].Get("X-Vault-Inconsistent"); got != "forward-active-node" {
		t.Fatalf("inconsistent header = %q", got)
	}
}

func TestConsistencyRetryAndFailModes(t *testing.T) {
	t.Parallel()

	client := &fakeClient{statuses: []int{http.StatusPreconditionFailed, http.StatusPreconditionFailed, http.StatusOK}}
	handler := New(Options{Client: client, WhenInconsistent: "retry"})
	req := httptest.NewRequest(http.MethodGet, "/v1/secret/data/app", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("retry status = %d", rec.Code)
	}
	if client.calls != 3 {
		t.Fatalf("retry calls = %d", client.calls)
	}

	client = &fakeClient{status: http.StatusPreconditionFailed}
	handler = New(Options{Client: client, WhenInconsistent: "fail"})
	req = httptest.NewRequest(http.MethodGet, "/v1/secret/data/app", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("fail status = %d", rec.Code)
	}
	if client.calls != 1 {
		t.Fatalf("fail calls = %d", client.calls)
	}
}
