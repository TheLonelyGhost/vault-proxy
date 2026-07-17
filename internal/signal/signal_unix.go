//go:build !windows

package signal

import (
	"os"
	"syscall"
)

func notifySignals() []os.Signal {
	return []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGUSR2}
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
	case syscall.SIGUSR2:
		if handlers.Profile != nil {
			handlers.Profile()
		}
	}
}
