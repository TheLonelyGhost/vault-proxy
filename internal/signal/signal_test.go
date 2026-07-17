//go:build !windows

package signal

import (
	"context"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestNotifyHandlesSignals(t *testing.T) {
	var reload atomic.Bool
	ctx, cancel := context.WithCancel(context.Background())
	stop := Notify(ctx, Handlers{Reload: func() { reload.Store(true) }})
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(time.Second)
	for !reload.Load() {
		select {
		case <-deadline:
			t.Fatal("reload not called")
		default:
			time.Sleep(10 * time.Millisecond)
		}
	}
	cancel()
	stop()
}
