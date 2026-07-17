package metrics

import (
	"encoding/json"
	"fmt"
	"io"
	"sync/atomic"
)

type Counters struct {
	AuthSuccess      atomic.Uint64
	AuthFailure      atomic.Uint64
	ProxySuccess     atomic.Uint64
	ProxyClientError atomic.Uint64
	ProxyError       atomic.Uint64
	CacheHit         atomic.Uint64
	CacheMiss        atomic.Uint64
}

type Snapshot struct {
	AuthSuccess      uint64 `json:"auth_success"`
	AuthFailure      uint64 `json:"auth_failure"`
	ProxySuccess     uint64 `json:"proxy_success"`
	ProxyClientError uint64 `json:"proxy_client_error"`
	ProxyError       uint64 `json:"proxy_error"`
	CacheHit         uint64 `json:"cache_hit"`
	CacheMiss        uint64 `json:"cache_miss"`
}

func (c *Counters) Snapshot() Snapshot {
	if c == nil {
		return Snapshot{}
	}
	return Snapshot{
		AuthSuccess:      c.AuthSuccess.Load(),
		AuthFailure:      c.AuthFailure.Load(),
		ProxySuccess:     c.ProxySuccess.Load(),
		ProxyClientError: c.ProxyClientError.Load(),
		ProxyError:       c.ProxyError.Load(),
		CacheHit:         c.CacheHit.Load(),
		CacheMiss:        c.CacheMiss.Load(),
	}
}

func (c *Counters) WriteJSON(w io.Writer) error {
	return json.NewEncoder(w).Encode(c.Snapshot())
}

func (c *Counters) WritePrometheus(w io.Writer) error {
	s := c.Snapshot()
	_, err := fmt.Fprintf(w, "vault_proxy_auth_success %d\nvault_proxy_auth_failure %d\nvault_proxy_proxy_success %d\nvault_proxy_proxy_client_error %d\nvault_proxy_proxy_error %d\nvault_proxy_cache_hit %d\nvault_proxy_cache_miss %d\n",
		s.AuthSuccess,
		s.AuthFailure,
		s.ProxySuccess,
		s.ProxyClientError,
		s.ProxyError,
		s.CacheHit,
		s.CacheMiss,
	)
	return err
}
