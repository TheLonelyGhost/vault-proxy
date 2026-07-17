package metrics

import (
	"strings"
	"testing"
)

func TestMetricsFormats(t *testing.T) {
	t.Parallel()

	c := &Counters{}
	c.ProxySuccess.Add(2)
	var out strings.Builder
	if err := c.WritePrometheus(&out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "vault_proxy_proxy_success 2") {
		t.Fatalf("prometheus = %q", out.String())
	}
	out.Reset()
	if err := c.WriteJSON(&out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"proxy_success":2`) {
		t.Fatalf("json = %q", out.String())
	}
}

func TestNilCountersSnapshot(t *testing.T) {
	t.Parallel()

	var counters *Counters
	if counters.Snapshot() != (Snapshot{}) {
		t.Fatal("nil snapshot not zero")
	}
}
