package cache

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/thelonelyghost/vault-proxy/internal/config"
	"github.com/thelonelyghost/vault-proxy/internal/vaultclient"
)

func TestRequestKeyDeterministic(t *testing.T) {
	t.Parallel()

	a := RequestKey(http.MethodPost, "/v1/a", "b=1", http.Header{"X-B": []string{"2"}, "X-A": []string{"1"}}, []byte("body"))
	b := RequestKey(http.MethodPost, "/v1/a", "b=1", http.Header{"X-A": []string{"1"}, "X-B": []string{"2"}}, []byte("body"))
	if a != b {
		t.Fatalf("keys differ: %s %s", a, b)
	}
	c := RequestKey(http.MethodPost, "/v1/a", "b=2", http.Header{"X-A": []string{"1"}, "X-B": []string{"2"}}, []byte("body"))
	if a == c {
		t.Fatal("query change did not affect key")
	}
}

func TestTokenCacheHitMissAndClear(t *testing.T) {
	t.Parallel()

	store := New(true)
	key := "k"
	resp := vaultclient.Response{StatusCode: 200, Header: http.Header{"X-Test": []string{"ok"}}, Body: []byte(`{"auth":{"client_token":"tok","accessor":"acc","renewable":true,"lease_duration":60}}`)}
	if !store.PutTokenResponse(key, "/v1/auth/token/create", resp) {
		t.Fatal("token response not cached")
	}
	got, ok := store.Get(key)
	if !ok || string(got.Body) != string(resp.Body) {
		t.Fatalf("cache miss got=%#v ok=%v", got, ok)
	}
	if removed := store.Clear(ClearRequest{Type: "token_accessor", TokenAccessor: "acc"}); removed != 1 {
		t.Fatalf("removed = %d", removed)
	}
	if _, ok := store.Get(key); ok {
		t.Fatal("expected eviction")
	}
}

func TestLeaseCacheAndRevocationEviction(t *testing.T) {
	t.Parallel()

	store := New(true)
	resp := vaultclient.Response{StatusCode: 200, Body: []byte(`{"lease_id":"lease","renewable":true,"lease_duration":60}`)}
	if !store.PutLeaseResponse("k", "/v1/database/creds/role", "managed", resp) {
		t.Fatal("lease response not cached")
	}
	if removed := store.EvictRevocation("/v1/sys/leases/revoke", []byte(`{"lease_id":"lease"}`)); removed != 1 {
		t.Fatalf("removed = %d", removed)
	}
	if _, ok := store.Get("k"); ok {
		t.Fatal("expected lease eviction")
	}
}

type renewClient struct{ calls atomic.Int32 }

func (c *renewClient) TokenRenewSelf(context.Context, string, string) (*vaultclient.Response, error) {
	c.calls.Add(1)
	return &vaultclient.Response{StatusCode: 500}, nil
}

func (c *renewClient) LeaseRenew(context.Context, string, string, string) (*vaultclient.Response, error) {
	c.calls.Add(1)
	return &vaultclient.Response{StatusCode: 500}, nil
}

type capabilityClient struct {
	renewClient
	mu         sync.Mutex
	body       []byte
	paths      []string
	namespaces []string
	status     int
	mounts     []byte
}

func (c *capabilityClient) CapabilitiesSelf(_ context.Context, _, namespace string, paths []string) (*vaultclient.Response, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.paths = append(c.paths, paths...)
	c.namespaces = append(c.namespaces, namespace)
	status := c.status
	if status == 0 {
		status = http.StatusOK
	}
	return &vaultclient.Response{StatusCode: status, Body: c.body}, nil
}

func (c *capabilityClient) Mounts(_ context.Context, _, namespace string) (*vaultclient.Response, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.namespaces = append(c.namespaces, namespace)
	body := c.mounts
	if len(body) == 0 {
		body = []byte(`{"data":{"kv/":{"type":"kv","options":{"version":"2"}}}}`)
	}
	return &vaultclient.Response{StatusCode: http.StatusOK, Body: body}, nil
}

func (c *capabilityClient) pathCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.paths)
}

func TestRenewalFailureEvicts(t *testing.T) {
	t.Parallel()

	client := &renewClient{}
	store := New(true)
	store.client = client
	resp := vaultclient.Response{StatusCode: 200, Body: []byte(`{"auth":{"client_token":"tok","renewable":true,"lease_duration":60}}`)}
	store.PutTokenResponse("k", "/v1/auth/token/create", resp)
	store.renew(context.Background())
	if client.calls.Load() != 1 {
		t.Fatalf("calls = %d", client.calls.Load())
	}
	if _, ok := store.Get("k"); ok {
		t.Fatal("expected eviction")
	}
}

func TestDisableDynamicSecrets(t *testing.T) {
	t.Parallel()

	disabled := true
	store := NewFromConfig(&config.CacheConfig{DisableCachingDynamicSecrets: &disabled}, nil)
	if store.DynamicEnabled() {
		t.Fatal("dynamic cache enabled")
	}
	if store.PutTokenResponse("k", "/v1/auth/token/create", vaultclient.Response{Body: []byte(`{"auth":{"client_token":"tok"}}`)}) {
		t.Fatal("cached while disabled")
	}
}

func TestCacheEnabledFalseDisablesAllCaching(t *testing.T) {
	t.Parallel()

	enabled := false
	staticEnabled := true
	store := NewFromConfig(&config.CacheConfig{Enabled: &enabled, CacheStaticSecrets: &staticEnabled}, &capabilityClient{body: []byte(`{"capabilities":["read"]}`)})
	if store.Enabled() {
		t.Fatal("cache unexpectedly enabled")
	}
	if store.PutTokenResponse("k", "/v1/auth/token/create", vaultclient.Response{Body: []byte(`{"auth":{"client_token":"tok"}}`)}) {
		t.Fatal("dynamic response cached while disabled")
	}
	if store.PutStaticResponse(context.Background(), "s", "/v1/kv/data/app", "", "tok", vaultclient.Response{Body: []byte(`{"data":{}}`)}) {
		t.Fatal("static response cached while disabled")
	}
}

func TestExpiredEntryMisses(t *testing.T) {
	t.Parallel()

	store := New(true)
	store.put(Entry{Key: "k", Response: vaultclient.Response{Body: []byte("x")}, ExpiresAt: time.Now().Add(-time.Second)})
	if _, ok := store.Get("k"); ok {
		t.Fatal("expected expired miss")
	}
	store.put(Entry{Key: "max", Response: vaultclient.Response{Body: []byte("x")}, MaxExpiresAt: time.Now().Add(-time.Second)})
	if _, ok := store.Get("max"); ok {
		t.Fatal("expected max TTL miss")
	}
}

func TestMaxTTLEvictsOnRenewal(t *testing.T) {
	t.Parallel()

	client := &successfulRenewClient{}
	store := New(true)
	store.client = client
	store.put(Entry{Key: "k", Token: "tok", Renewable: true, MaxExpiresAt: time.Now().Add(-time.Second), Response: vaultclient.Response{Body: []byte("x")}})
	store.renew(context.Background())
	if client.calls.Load() != 0 {
		t.Fatalf("renew called after max TTL: %d", client.calls.Load())
	}
	if _, ok := store.Get("k"); ok {
		t.Fatal("expected max TTL eviction")
	}
}

func TestStaticCacheAndRequestPathClear(t *testing.T) {
	t.Parallel()

	enabled := true
	client := &capabilityClient{body: []byte(`{"capabilities":["read"]}`)}
	store := NewFromConfig(&config.CacheConfig{CacheStaticSecrets: &enabled}, client)
	resp := vaultclient.Response{StatusCode: 200, Body: []byte(`{"data":{"value":"secret"}}`)}
	if !store.PutStaticResponse(context.Background(), "k", "/v1/kv/data/app", "admin", "tok", resp) {
		t.Fatal("static response not cached")
	}
	if len(client.paths) != 1 || client.paths[0] != "kv/data/app" || len(client.namespaces) != 2 || client.namespaces[0] != "admin" || client.namespaces[1] != "admin" {
		t.Fatalf("capability paths = %#v namespaces=%#v", client.paths, client.namespaces)
	}
	if _, ok := store.Get("k"); ok {
		t.Fatal("generic get bypassed static auth")
	}
	if _, _, ok := store.GetStatic(context.Background(), "/v1/kv/data/app", "admin", "tok"); !ok {
		t.Fatal("expected static hit")
	}
	if removed := store.Clear(ClearRequest{Type: "request_path", RequestPath: "/v1/kv/data/app", Namespace: "admin"}); removed != 1 {
		t.Fatalf("removed = %d", removed)
	}
	if _, ok := store.Get("k"); ok {
		t.Fatal("expected static eviction")
	}
}

func TestStaticCacheSharesValueAcrossAuthorizedTokens(t *testing.T) {
	t.Parallel()

	enabled := true
	client := &capabilityClient{body: []byte(`{"capabilities":["read"]}`)}
	store := NewFromConfig(&config.CacheConfig{CacheStaticSecrets: &enabled}, client)
	resp := vaultclient.Response{StatusCode: 200, Body: []byte(`{"data":{"value":"secret"}}`)}
	if !store.PutStaticResponse(context.Background(), "request-hash", "/v1/kv/data/app", "admin", "tok-1", resp) {
		t.Fatal("static response not cached")
	}
	if _, _, ok := store.GetStatic(context.Background(), "/v1/kv/data/app", "admin", "tok-2"); !ok {
		t.Fatal("expected shared static hit for authorized token")
	}
	if len(client.paths) != 2 || client.paths[1] != "kv/data/app" {
		t.Fatalf("capability paths = %#v", client.paths)
	}
}

func TestStaticCacheDeniesUnauthorizedToken(t *testing.T) {
	t.Parallel()

	enabled := true
	client := &capabilityClient{body: []byte(`{"capabilities":["read"]}`)}
	store := NewFromConfig(&config.CacheConfig{CacheStaticSecrets: &enabled}, client)
	resp := vaultclient.Response{StatusCode: 200, Body: []byte(`{"data":{"value":"secret"}}`)}
	if !store.PutStaticResponse(context.Background(), "request-hash", "/v1/kv/data/app", "admin", "tok-1", resp) {
		t.Fatal("static response not cached")
	}
	client.body = []byte(`{"capabilities":["deny"]}`)
	if _, _, ok := store.GetStatic(context.Background(), "/v1/kv/data/app", "admin", "tok-2"); ok {
		t.Fatal("unexpected static hit for denied token")
	}
}

func TestStaticCapabilityRefreshBehavior(t *testing.T) {
	t.Parallel()

	enabled := true
	optimistic := "optimistic"
	pessimistic := "pessimistic"
	interval := time.Millisecond
	client := &capabilityClient{body: []byte(`{"capabilities":["read"]}`)}
	store := NewFromConfig(&config.CacheConfig{CacheStaticSecrets: &enabled, StaticSecretCapabilityRefreshInterval: &interval, StaticSecretCapabilityRefreshBehavior: &optimistic}, client)
	resp := vaultclient.Response{StatusCode: 200, Body: []byte(`{"data":{"value":"secret"}}`)}
	if !store.PutStaticResponse(context.Background(), "request-hash", "/v1/kv/data/app", "admin", "tok", resp) {
		t.Fatal("static response not cached")
	}
	client.status = http.StatusInternalServerError
	store.RefreshStaticCapabilities(context.Background())
	if _, _, ok := store.GetStatic(context.Background(), "/v1/kv/data/app", "admin", "tok"); !ok {
		t.Fatal("optimistic refresh removed capability")
	}

	client = &capabilityClient{body: []byte(`{"capabilities":["read"]}`)}
	store = NewFromConfig(&config.CacheConfig{CacheStaticSecrets: &enabled, StaticSecretCapabilityRefreshInterval: &interval, StaticSecretCapabilityRefreshBehavior: &pessimistic}, client)
	if !store.PutStaticResponse(context.Background(), "request-hash", "/v1/kv/data/app", "admin", "tok", resp) {
		t.Fatal("static response not cached")
	}
	client.status = http.StatusInternalServerError
	store.RefreshStaticCapabilities(context.Background())
	client.status = 0
	if _, _, ok := store.GetStatic(context.Background(), "/v1/kv/data/app", "admin", "tok"); !ok {
		t.Fatal("expected reauthorization after pessimistic removal")
	}
	if len(client.paths) < 3 {
		t.Fatal("expected capability recheck after pessimistic removal")
	}
}

func TestStaticCapabilityRefreshRemovesDeniedCapability(t *testing.T) {
	t.Parallel()

	enabled := true
	client := &capabilityClient{body: []byte(`{"capabilities":["read"]}`)}
	store := NewFromConfig(&config.CacheConfig{CacheStaticSecrets: &enabled}, client)
	resp := vaultclient.Response{StatusCode: 200, Body: []byte(`{"data":{"value":"secret"}}`)}
	if !store.PutStaticResponse(context.Background(), "request-hash", "/v1/kv/data/app", "admin", "tok", resp) {
		t.Fatal("static response not cached")
	}
	client.body = []byte(`{"capabilities":["deny"]}`)
	store.RefreshStaticCapabilities(context.Background())
	client.body = []byte(`{"capabilities":["read"]}`)
	if _, _, ok := store.GetStatic(context.Background(), "/v1/kv/data/app", "admin", "tok"); !ok {
		t.Fatal("expected reauthorization after denied refresh")
	}
	if len(client.paths) < 3 {
		t.Fatal("expected capability recheck after denied removal")
	}
}

func TestStartStopStaticCapabilityRefresh(t *testing.T) {
	t.Parallel()

	enabled := true
	interval := time.Millisecond
	client := &capabilityClient{body: []byte(`{"capabilities":["read"]}`)}
	store := NewFromConfig(&config.CacheConfig{CacheStaticSecrets: &enabled, StaticSecretCapabilityRefreshInterval: &interval}, client)
	resp := vaultclient.Response{StatusCode: 200, Body: []byte(`{"data":{"value":"secret"}}`)}
	if !store.PutStaticResponse(context.Background(), "request-hash", "/v1/kv/data/app", "admin", "tok", resp) {
		t.Fatal("static response not cached")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store.StartStaticCapabilityRefresh(ctx)
	deadline := time.After(time.Second)
	for client.pathCount() < 2 {
		select {
		case <-deadline:
			t.Fatal("static refresh did not run")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	store.StopStaticCapabilityRefresh()
	store.StopStaticCapabilityRefresh()
}

func TestWatchKVEventsEvictsStaticEntries(t *testing.T) {
	t.Parallel()

	enabled := true
	client := &capabilityClient{body: []byte(`{"capabilities":["read"]}`)}
	store := NewFromConfig(&config.CacheConfig{CacheStaticSecrets: &enabled}, client)
	resp := vaultclient.Response{StatusCode: 200, Body: []byte(`{"data":{"value":"secret"}}`)}
	if !store.PutStaticResponse(context.Background(), "request-hash", "/v1/kv/data/app", "admin", "tok", resp) {
		t.Fatal("static response not cached")
	}
	err := store.WatchKVEvents(context.Background(), strings.NewReader("data: {\"event\":{\"metadata_path\":\"kv/metadata/app\"}}\n"))
	if !errors.Is(err, context.Canceled) && err != nil {
		t.Fatal(err)
	}
	if _, ok := store.Get("request-hash"); ok {
		t.Fatal("expected event eviction")
	}
}

func TestKVEventPaths(t *testing.T) {
	t.Parallel()

	paths := kvEventPaths([]byte(`data: {"event":{"path":"kv/data/app"}}`))
	if len(paths) != 1 || paths[0] != "kv/data/app" {
		t.Fatalf("paths = %#v", paths)
	}
	if !sameKVEventPath("kv/data/app", "kv/metadata/app") {
		t.Fatal("kv data and metadata paths did not match")
	}
}

func TestStaticCacheRequiresCapabilities(t *testing.T) {
	t.Parallel()

	enabled := true
	store := NewFromConfig(&config.CacheConfig{CacheStaticSecrets: &enabled}, &capabilityClient{body: []byte(`{"capabilities":["deny"]}`)})
	if store.PutStaticResponse(context.Background(), "k", "/v1/kv/data/app", "admin", "tok", vaultclient.Response{Body: []byte(`{"data":{}}`)}) {
		t.Fatal("cached without read capability")
	}
	store = NewFromConfig(&config.CacheConfig{CacheStaticSecrets: &enabled}, &capabilityClient{body: []byte(`{"data":{"kv/data/app":{"capabilities":["sudo"]}}}`)})
	if !store.PutStaticResponse(context.Background(), "k", "/v1/kv/data/app", "admin", "tok", vaultclient.Response{Body: []byte(`{"data":{}}`)}) {
		t.Fatal("expected cache with sudo capability")
	}
	if removed := store.EvictStaticMutation(http.MethodPost, "/v1/kv/data/app", "admin"); removed != 1 {
		t.Fatalf("removed = %d", removed)
	}
	if removed := store.EvictStaticMutation(http.MethodGet, "/v1/kv/data/app", "admin"); removed != 0 {
		t.Fatalf("GET removed = %d", removed)
	}
	if removed := store.EvictStaticMutation(http.MethodPost, "/v1/database/creds/role", "admin"); removed != 0 {
		t.Fatalf("dynamic path removed = %d", removed)
	}
	store = NewFromConfig(&config.CacheConfig{CacheStaticSecrets: &enabled}, &capabilityClient{body: []byte(`{"capabilities":["read"]}`), mounts: []byte(`{"data":{"database/":{"type":"database","options":{}}}}`)})
	if store.PutStaticResponse(context.Background(), "k", "/v1/database/config/app", "admin", "tok", vaultclient.Response{Body: []byte(`{"data":{}}`)}) {
		t.Fatal("cached non-KV mount")
	}
}

func TestKVv2MutationEvictsDataPath(t *testing.T) {
	t.Parallel()

	enabled := true
	store := NewFromConfig(&config.CacheConfig{CacheStaticSecrets: &enabled}, &capabilityClient{body: []byte(`{"capabilities":["read"]}`)})
	resp := vaultclient.Response{StatusCode: 200, Body: []byte(`{"data":{"value":"secret"}}`)}
	if !store.PutStaticResponse(context.Background(), "k", "/v1/kv/data/app", "admin", "tok", resp) {
		t.Fatal("static response not cached")
	}
	if removed := store.EvictStaticMutation(http.MethodPost, "/v1/kv/delete/app", "admin"); removed != 1 {
		t.Fatalf("removed = %d", removed)
	}
}

type successfulRenewClient struct{ renewClient }

func (c *successfulRenewClient) TokenRenewSelf(context.Context, string, string) (*vaultclient.Response, error) {
	c.calls.Add(1)
	return &vaultclient.Response{StatusCode: http.StatusOK, Body: []byte(`{"auth":{"client_token":"tok","renewable":false,"lease_duration":120}}`)}, nil
}

func TestRenewalSuccessUpdatesEntry(t *testing.T) {
	t.Parallel()

	client := &successfulRenewClient{}
	store := New(true)
	store.client = client
	store.PutTokenResponse("k", "/v1/auth/token/create", vaultclient.Response{Body: []byte(`{"auth":{"client_token":"tok","renewable":true,"lease_duration":1}}`)})
	store.renew(context.Background())
	store.mu.Lock()
	entry := store.entries["k"]
	store.mu.Unlock()
	if entry.Renewable {
		t.Fatal("expected renewal metadata update")
	}
}

type successfulLeaseRenewClient struct{ renewClient }

func (c *successfulLeaseRenewClient) LeaseRenew(context.Context, string, string, string) (*vaultclient.Response, error) {
	c.calls.Add(1)
	return &vaultclient.Response{StatusCode: http.StatusOK, Body: []byte(`{"lease_id":"lease","renewable":false,"lease_duration":120}`)}, nil
}

func (c *successfulLeaseRenewClient) TokenRenewSelf(context.Context, string, string) (*vaultclient.Response, error) {
	c.calls.Add(1)
	return &vaultclient.Response{StatusCode: http.StatusOK, Body: []byte(`{}`)}, nil
}

func TestLeaseRenewalSuccessUpdatesEntry(t *testing.T) {
	t.Parallel()

	client := &successfulLeaseRenewClient{}
	store := New(true)
	store.client = client
	store.PutLeaseResponse("k", "/v1/database/creds/role", "managed", vaultclient.Response{Body: []byte(`{"lease_id":"lease","renewable":true,"lease_duration":1}`)})
	store.renew(context.Background())
	store.mu.Lock()
	entry := store.entries["k"]
	store.mu.Unlock()
	if entry.Renewable {
		t.Fatal("expected lease renewal metadata update")
	}
}

func TestPersistentCacheRestoreAndInvalidation(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "cache.bin")
	cachePath := path
	store := NewFromConfig(&config.CacheConfig{Path: &cachePath}, nil)
	resp := vaultclient.Response{StatusCode: 200, Body: []byte(`{"auth":{"client_token":"tok","lease_duration":60}}`)}
	store.PutTokenResponse("k", "/v1/auth/token/create", resp)
	key := []byte("auto-auth-token")
	if err := store.SavePersistent(key); err != nil {
		t.Fatal(err)
	}

	restored := NewFromConfig(&config.CacheConfig{Path: &cachePath}, nil)
	if err := restored.RestorePersistent(key, true); err != nil {
		t.Fatal(err)
	}
	if _, ok := restored.Get("k"); !ok {
		t.Fatal("expected restored entry")
	}

	store = NewFromConfig(&config.CacheConfig{Path: &cachePath}, nil)
	store.PutTokenResponse("k", "/v1/auth/token/create", resp)
	if err := store.SavePersistent(key); err != nil {
		t.Fatal(err)
	}
	invalid := NewFromConfig(&config.CacheConfig{Path: &cachePath}, nil)
	if err := invalid.RestorePersistent(key, false); err != nil {
		t.Fatal(err)
	}
	if _, ok := invalid.Get("k"); ok {
		t.Fatal("invalid auto-auth token restored cache")
	}
}

func TestKubernetesPersistentCacheRestoreAndServiceAccountValidation(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	saPath := filepath.Join(dir, "sa.token")
	if err := os.WriteFile(saPath, []byte("service-account-a"), 0o600); err != nil {
		t.Fatal(err)
	}
	persistentType := "kubernetes"
	store := NewFromConfig(&config.CacheConfig{PersistentType: &persistentType, Path: &dir, ServiceAccountTokenFile: &saPath}, nil)
	resp := vaultclient.Response{StatusCode: 200, Header: http.Header{"X-Test": []string{"ok"}}, Body: []byte(`{"auth":{"client_token":"tok","lease_duration":60}}`)}
	store.PutTokenResponse("k", "/v1/auth/token/create", resp)
	if err := store.SavePersistent([]byte("auto-auth-token")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, vaultCacheDBFile)); err != nil {
		t.Fatal(err)
	}
	db, err := bolt.Open(filepath.Join(dir, vaultCacheDBFile), 0o600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	err = db.View(func(tx *bolt.Tx) error {
		if got := string(tx.Bucket([]byte(vaultBucketMeta)).Get([]byte(vaultStorageVersionKey))); got != vaultStorageVersion {
			t.Fatalf("version = %q", got)
		}
		for _, bucket := range []string{vaultBucketMeta, vaultBucketLease, vaultBucketLookup, vaultBucketStaticSecret, vaultBucketTokenCapabilities} {
			if tx.Bucket([]byte(bucket)) == nil {
				t.Fatalf("missing bucket %s", bucket)
			}
		}
		return nil
	})
	_ = db.Close()
	if err != nil {
		t.Fatal(err)
	}

	restored := NewFromConfig(&config.CacheConfig{PersistentType: &persistentType, Path: &dir, ServiceAccountTokenFile: &saPath, KeepAfterImport: boolPtr(true)}, nil)
	if err := restored.RestorePersistent([]byte("auto-auth-token"), true); err != nil {
		t.Fatal(err)
	}
	if got, ok := restored.Get("k"); !ok || string(got.Body) != string(resp.Body) || got.Header.Get("X-Test") != "ok" {
		t.Fatalf("restored = %#v ok=%v", got, ok)
	}
	if err := os.WriteFile(saPath, []byte("service-account-b"), 0o600); err != nil {
		t.Fatal(err)
	}
	invalid := NewFromConfig(&config.CacheConfig{PersistentType: &persistentType, Path: &dir, ServiceAccountTokenFile: &saPath, KeepAfterImport: boolPtr(true)}, nil)
	if err := invalid.RestorePersistent([]byte("auto-auth-token"), true); err == nil {
		t.Fatal("expected service account validation error")
	}
}

func TestKubernetesPersistentCacheInvalidatesExpiredAutoAuth(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	saPath := filepath.Join(dir, "sa.token")
	if err := os.WriteFile(saPath, []byte("service-account"), 0o600); err != nil {
		t.Fatal(err)
	}
	persistentType := "kubernetes"
	store := NewFromConfig(&config.CacheConfig{PersistentType: &persistentType, Path: &dir, ServiceAccountTokenFile: &saPath}, nil)
	store.PutTokenResponse("k", "/v1/auth/token/create", vaultclient.Response{StatusCode: 200, Body: []byte(`{"auth":{"client_token":"tok","lease_duration":60}}`)})
	if err := store.SavePersistent([]byte("auto-auth-token")); err != nil {
		t.Fatal(err)
	}
	invalid := NewFromConfig(&config.CacheConfig{PersistentType: &persistentType, Path: &dir, ServiceAccountTokenFile: &saPath}, nil)
	if err := invalid.RestorePersistent([]byte("auto-auth-token"), false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, vaultCacheDBFile)); !os.IsNotExist(err) {
		t.Fatalf("cache file not removed: %v", err)
	}
}

func TestKubernetesPersistentCacheRestoresStaticEntry(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	saPath := filepath.Join(dir, "sa.token")
	if err := os.WriteFile(saPath, []byte("service-account"), 0o600); err != nil {
		t.Fatal(err)
	}
	persistentType := "kubernetes"
	enabled := true
	client := &capabilityClient{body: []byte(`{"capabilities":["read"]}`)}
	store := NewFromConfig(&config.CacheConfig{PersistentType: &persistentType, Path: &dir, ServiceAccountTokenFile: &saPath, CacheStaticSecrets: &enabled}, client)
	resp := vaultclient.Response{StatusCode: 200, Body: []byte(`{"data":{"value":"secret"}}`)}
	if !store.PutStaticResponse(context.Background(), "static-key", "/v1/kv/data/app", "admin", "tok", resp) {
		t.Fatal("static response not cached")
	}
	if err := store.SavePersistent([]byte("auto-auth-token")); err != nil {
		t.Fatal(err)
	}
	restored := NewFromConfig(&config.CacheConfig{PersistentType: &persistentType, Path: &dir, ServiceAccountTokenFile: &saPath, CacheStaticSecrets: &enabled, KeepAfterImport: boolPtr(true)}, client)
	if err := restored.RestorePersistent([]byte("auto-auth-token"), true); err != nil {
		t.Fatal(err)
	}
	if got, _, ok := restored.GetStatic(context.Background(), "/v1/kv/data/app", "admin", "tok"); !ok || string(got.Body) != string(resp.Body) {
		t.Fatalf("restored static = %#v ok=%v", got, ok)
	}
}

func TestPersistentVaultHelpersErrorAndFallbackPaths(t *testing.T) {
	t.Parallel()

	store := NewFromConfig(&config.CacheConfig{PersistentType: stringPtr("kubernetes"), Path: stringPtr(t.TempDir())}, nil)
	if _, err := store.serviceAccountAAD(); err == nil {
		t.Fatal("expected missing default service account token")
	}
	if _, _, err := newVaultWrapper([]byte("short")); err == nil {
		t.Fatal("expected invalid wrapper key")
	}
	resp, ok := parseSerializedHTTPResponse([]byte("raw-body"))
	if !ok || resp.StatusCode != http.StatusOK || string(resp.Body) != "raw-body" {
		t.Fatalf("fallback response = %#v ok=%v", resp, ok)
	}
	entry, ok := entryFromVaultIndex(vaultIndex{ID: "raw", RequestPath: "/v1/kv/data/app", Response: []byte("raw-body"), LastRenewed: time.Now()})
	if !ok || entry.Key != "raw" {
		t.Fatalf("entry = %#v ok=%v", entry, ok)
	}
}

func TestNormalizeClearRequestVariants(t *testing.T) {
	t.Parallel()

	for _, tc := range []ClearRequest{{Type: "request_path", Value: "p"}, {Type: "lease", Value: "l"}, {Type: "token", Value: "t"}, {Type: "token_accessor", Value: "a"}} {
		got := normalizeClearRequest(tc)
		switch tc.Type {
		case "request_path":
			if got.RequestPath != tc.Value {
				t.Fatalf("request path = %#v", got)
			}
		case "lease":
			if got.Lease != tc.Value {
				t.Fatalf("lease = %#v", got)
			}
		case "token":
			if got.Token != tc.Value {
				t.Fatalf("token = %#v", got)
			}
		case "token_accessor":
			if got.TokenAccessor != tc.Value {
				t.Fatalf("accessor = %#v", got)
			}
		}
	}
}

func boolPtr(v bool) *bool { return &v }

func stringPtr(v string) *string { return &v }

func TestStartAndStopRenewal(t *testing.T) {
	t.Parallel()

	client := &renewClient{}
	store := New(true)
	store.client = client
	store.PutTokenResponse("k", "/v1/auth/token/create", vaultclient.Response{Body: []byte(`{"auth":{"client_token":"tok","renewable":true,"lease_duration":60}}`)})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store.StartRenewal(ctx, time.Millisecond)
	deadline := time.After(time.Second)
	for client.calls.Load() == 0 {
		select {
		case <-deadline:
			t.Fatal("renewal did not run")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	store.StopRenewal()
}

func TestClearVariantsAndInvalidPersistent(t *testing.T) {
	t.Parallel()

	store := New(true)
	store.put(Entry{Key: "r", RequestPath: "/v1/a", Namespace: "ns", Response: vaultclient.Response{Body: []byte("x")}})
	store.put(Entry{Key: "l", LeaseID: "lease", Response: vaultclient.Response{Body: []byte("x")}})
	store.byLease["lease"] = []string{"l"}
	if store.Clear(ClearRequest{Type: "request_path", RequestPath: "/v1/a", Namespace: "other"}) != 0 {
		t.Fatal("wrong namespace cleared")
	}
	if store.Clear(ClearRequest{Type: "lease", Lease: "lease"}) != 1 {
		t.Fatal("lease not cleared")
	}
	if store.Clear(ClearRequest{Type: "unknown"}) != 0 {
		t.Fatal("unknown clear removed entries")
	}
	path := filepath.Join(t.TempDir(), "cache.bin")
	cachePath := path
	if err := os.WriteFile(path, []byte("bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := NewFromConfig(&config.CacheConfig{Path: &cachePath}, nil).RestorePersistent([]byte("key"), true); err == nil {
		t.Fatal("expected decrypt error")
	}
}

func TestDisabledCacheNoOps(t *testing.T) {
	t.Parallel()

	store := New(false)
	if store.DynamicEnabled() {
		t.Fatal("dynamic enabled")
	}
	if _, ok := store.Get("missing"); ok {
		t.Fatal("disabled cache hit")
	}
	if removed := store.Clear(ClearRequest{Type: "all"}); removed != 0 {
		t.Fatalf("removed = %d", removed)
	}
	if removed := (*Store)(nil).Clear(ClearRequest{Type: "all"}); removed != 0 {
		t.Fatalf("nil removed = %d", removed)
	}
	store.StartRenewal(context.Background(), time.Millisecond)
	store.StopRenewal()
}

func TestLogicalVaultPath(t *testing.T) {
	t.Parallel()

	if got := logicalVaultPath("/v1/kv/data/app"); got != "kv/data/app" {
		t.Fatalf("path = %q", got)
	}
	if got := logicalVaultPath("kv/app"); got != "kv/app" {
		t.Fatalf("path = %q", got)
	}
}
