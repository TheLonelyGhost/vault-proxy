package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/thelonelyghost/vault-proxy/internal/cache"
	"github.com/thelonelyghost/vault-proxy/internal/metrics"
	"github.com/thelonelyghost/vault-proxy/internal/vaultclient"
)

type VaultClient interface {
	Forward(ctx context.Context, method, requestPath, rawQuery string, header http.Header, body []byte) (*vaultclient.Response, error)
}

type TokenSource interface {
	Token() string
}

type Options struct {
	Client                     VaultClient
	Metrics                    *metrics.Counters
	Cache                      *cache.Store
	AutoAuthToken              TokenSource
	UseAutoAuthToken           string
	Namespace                  string
	PrependConfiguredNamespace bool
	RequireRequestHeader       bool
	EnforceConsistency         string
	WhenInconsistent           string
	QuitEnabled                bool
	MetricsOnly                bool
	Shutdown                   func()
}

type Handler struct {
	options       Options
	consistencyMu sync.RWMutex
	latestIndex   string
}

func New(options Options) *Handler {
	if options.UseAutoAuthToken == "" {
		options.UseAutoAuthToken = "false"
	}
	if options.EnforceConsistency == "" {
		options.EnforceConsistency = "never"
	}
	if options.WhenInconsistent == "" {
		options.WhenInconsistent = "fail"
	}
	return &Handler{options: options}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/proxy/v1/metrics":
		h.handleMetrics(w, r)
		return
	case "/proxy/v1/cache-clear":
		h.handleCacheClear(w, r)
		return
	case "/proxy/v1/quit":
		h.handleQuit(w, r)
		return
	}
	if h.options.MetricsOnly {
		http.NotFound(w, r)
		return
	}
	h.handleForward(w, r)
}

func (h *Handler) handleForward(w http.ResponseWriter, r *http.Request) {
	if h.options.RequireRequestHeader && !strings.EqualFold(r.Header.Get("X-Vault-Request"), "true") {
		http.Error(w, "missing required X-Vault-Request header", http.StatusPreconditionFailed)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		if h.options.Metrics != nil {
			h.options.Metrics.ProxyClientError.Add(1)
		}
		return
	}
	headers := r.Header.Clone()
	h.applyToken(headers)
	h.applyNamespace(headers)
	h.applyConsistency(headers)
	cacheKey := cache.RequestKey(r.Method, r.URL.Path, r.URL.RawQuery, headers, body)
	if h.options.Cache != nil {
		if r.Method == http.MethodGet && r.URL.RawQuery == "" {
			if cached, age, ok := h.options.Cache.GetStatic(r.Context(), r.URL.Path, headers.Get("X-Vault-Namespace"), headers.Get("X-Vault-Token")); ok {
				if h.options.Metrics != nil {
					h.options.Metrics.CacheHit.Add(1)
				}
				copyHeader(w.Header(), cached.Header)
				w.Header().Set("X-Cache", "HIT")
				w.Header().Set("Age", fmt.Sprint(int(age.Seconds())))
				w.WriteHeader(cached.StatusCode)
				_, _ = w.Write(cached.Body) // #nosec G705 - proxy intentionally writes upstream/cache bytes.
				return
			}
		}
		if cached, ok := h.options.Cache.Get(cacheKey); ok {
			if h.options.Metrics != nil {
				h.options.Metrics.CacheHit.Add(1)
			}
			copyHeader(w.Header(), cached.Header)
			w.WriteHeader(cached.StatusCode)
			_, _ = w.Write(cached.Body) // #nosec G705 - proxy intentionally writes upstream/cache bytes.
			return
		}
		if h.options.Metrics != nil {
			h.options.Metrics.CacheMiss.Add(1)
		}
	}

	resp, err := h.forwardWithConsistency(r.Context(), r.Method, r.URL.Path, r.URL.RawQuery, headers, body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		if h.options.Metrics != nil {
			h.options.Metrics.ProxyError.Add(1)
		}
		return
	}
	if resp == nil {
		http.Error(w, "vault returned nil response", http.StatusBadGateway)
		if h.options.Metrics != nil {
			h.options.Metrics.ProxyError.Add(1)
		}
		return
	}
	if h.options.Cache != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		responseCopy := *resp
		if !h.options.Cache.PutTokenResponse(cacheKey, r.URL.Path, responseCopy) {
			if !h.options.Cache.PutLeaseResponse(cacheKey, r.URL.Path, headers.Get("X-Vault-Token"), responseCopy) {
				if r.Method == http.MethodGet && r.URL.RawQuery == "" && h.options.Cache.PutStaticResponse(r.Context(), cacheKey, r.URL.Path, headers.Get("X-Vault-Namespace"), headers.Get("X-Vault-Token"), responseCopy) {
					w.Header().Set("X-Cache", "MISS")
				}
			}
		}
		h.options.Cache.EvictRevocation(r.URL.Path, body)
		h.options.Cache.EvictStaticMutation(r.Method, r.URL.Path, headers.Get("X-Vault-Namespace"))
	}
	copyHeader(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(resp.Body) // #nosec G705 - proxy intentionally writes upstream response bytes.
	if h.options.Metrics != nil {
		switch {
		case resp.StatusCode >= 400 && resp.StatusCode < 500:
			h.options.Metrics.ProxyClientError.Add(1)
		case resp.StatusCode >= 500:
			h.options.Metrics.ProxyError.Add(1)
		default:
			h.options.Metrics.ProxySuccess.Add(1)
		}
	}
}

func (h *Handler) forwardWithConsistency(ctx context.Context, method, path, rawQuery string, headers http.Header, body []byte) (*vaultclient.Response, error) {
	const maxConsistencyRetries = 2
	attempts := 1
	if h.options.WhenInconsistent == "retry" {
		attempts += maxConsistencyRetries
	}
	var resp *vaultclient.Response
	var err error
	for attempt := 0; attempt < attempts; attempt++ {
		resp, err = h.options.Client.Forward(ctx, method, path, rawQuery, headers, body)
		if resp != nil {
			h.recordConsistency(resp.Header)
		}
		if err != nil || resp == nil || resp.StatusCode != http.StatusPreconditionFailed || h.options.WhenInconsistent != "retry" {
			return resp, err
		}
		h.applyConsistency(headers)
	}
	return resp, err
}

func (h *Handler) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	if h.options.Metrics == nil {
		_, _ = w.Write([]byte(""))
		return
	}
	if err := h.options.Metrics.WritePrometheus(w); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (h *Handler) handleCacheClear(w http.ResponseWriter, r *http.Request) {
	if h.options.MetricsOnly {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req cache.ClearRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !validClearType(req.Type) {
		http.Error(w, "invalid cache clear type", http.StatusBadRequest)
		return
	}
	removed := 0
	if h.options.Cache != nil {
		removed = h.options.Cache.Clear(req)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "removed": removed})
}

func (h *Handler) handleQuit(w http.ResponseWriter, r *http.Request) {
	if h.options.MetricsOnly || !h.options.QuitEnabled {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("shutdown requested\n"))
	if h.options.Shutdown != nil {
		go h.options.Shutdown()
	}
}

func (h *Handler) applyToken(headers http.Header) {
	token := ""
	if h.options.AutoAuthToken != nil {
		token = h.options.AutoAuthToken.Token()
	}
	if token == "" {
		return
	}
	switch h.options.UseAutoAuthToken {
	case "force":
		headers.Set("X-Vault-Token", token)
	case "true":
		if headers.Get("X-Vault-Token") == "" {
			headers.Set("X-Vault-Token", token)
		}
	case "false":
	default:
		panic(fmt.Sprintf("invalid auto-auth token mode %q", h.options.UseAutoAuthToken))
	}
}

func (h *Handler) applyNamespace(headers http.Header) {
	configured := strings.Trim(h.options.Namespace, "/")
	if configured == "" {
		return
	}
	if !h.options.PrependConfiguredNamespace {
		if headers.Get("X-Vault-Namespace") == "" {
			headers.Set("X-Vault-Namespace", configured)
		}
		return
	}
	incoming := strings.Trim(headers.Get("X-Vault-Namespace"), "/")
	if incoming == "" {
		headers.Set("X-Vault-Namespace", configured)
		return
	}
	headers.Set("X-Vault-Namespace", configured+"/"+incoming)
}

func (h *Handler) applyConsistency(headers http.Header) {
	if h.options.EnforceConsistency != "always" {
		return
	}
	index := h.consistencyIndex()
	if index == "" {
		return
	}
	headers.Set("X-Vault-Index", index)
	if h.options.WhenInconsistent == "forward" {
		headers.Set("X-Vault-Inconsistent", "forward-active-node")
	}
}

func (h *Handler) recordConsistency(headers http.Header) {
	index := headers.Get("X-Vault-Index")
	if index == "" {
		return
	}
	h.consistencyMu.Lock()
	h.latestIndex = index
	h.consistencyMu.Unlock()
}

func (h *Handler) consistencyIndex() string {
	h.consistencyMu.RLock()
	defer h.consistencyMu.RUnlock()
	return h.latestIndex
}

func validClearType(value string) bool {
	switch value {
	case "request_path", "lease", "token", "token_accessor", "all":
		return true
	default:
		return false
	}
}

func copyHeader(dst, src http.Header) {
	for name, values := range src {
		for _, value := range values {
			dst.Add(name, value)
		}
	}
}
