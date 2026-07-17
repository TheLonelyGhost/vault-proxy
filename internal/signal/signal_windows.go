//go:build windows

package signal

import (
	"os"
	"syscall"
)

func notifySignals() []os.Signal {
	return []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP}
}

func handleSignal(sig os.Signal, handlers Handlers) {
	switch sig {
	case syscall.SIGINT, syscall.SIGTERM:
		if handlers.Shutdown != nil {
			handlers.Shutdown()
		}
	case syscall.SIGHUP:
		if handlers.Reload != nil {
			handlers.Reload()
		}
	}
}
