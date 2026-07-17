package signal

import (
	"context"
	"os"
	osignal "os/signal"
)

type Handlers struct {
	Shutdown func()
	Reload   func()
	Profile  func()
}

func Notify(ctx context.Context, handlers Handlers) func() {
	signals := make(chan os.Signal, 4)
	osignal.Notify(signals, notifySignals()...)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			case sig, ok := <-signals:
				if !ok {
					return
				}
				handleSignal(sig, handlers)
			}
		}
	}()
	return func() {
		osignal.Stop(signals)
		close(signals)
		<-done
	}
}
