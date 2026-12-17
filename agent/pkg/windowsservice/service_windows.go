// Package windowsservice hosts the agent in the Windows Service Control Manager.
package windowsservice

import (
	"context"
	"errors"
	"golang.org/x/sys/windows/svc"
	"sync"
	"time"
)

// Runner calls ready only after local configuration and identity validation.
// Network enrollment is deliberately allowed to retry while the service runs.
type Runner func(context.Context, func()) error

// Handler reports agent lifecycle changes to the Windows Service Control Manager.
type Handler struct{ Run Runner }

// Execute runs the agent and handles service stop, shutdown and status requests.
func (h *Handler) Execute(_ []string, requests <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	current := svc.Status{State: svc.StartPending, WaitHint: 30000, CheckPoint: 1}
	changes <- current
	ready := make(chan struct{})
	done := make(chan error, 1)
	var once sync.Once
	go func() { done <- h.Run(ctx, func() { once.Do(func() { close(ready) }) }) }()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	stopping := false
	for {
		select {
		case <-ready:
			ready = nil
			if !stopping {
				current = svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
				changes <- current
			}
		case err := <-done:
			if stopping && (err == nil || errors.Is(err, context.Canceled)) {
				return false, 0
			}
			return true, 1
		case request, ok := <-requests:
			if !ok {
				cancel()
				return true, 1
			}
			switch request.Cmd {
			case svc.Interrogate:
				changes <- current
			case svc.Stop, svc.Shutdown:
				if !stopping {
					stopping = true
					current = svc.Status{State: svc.StopPending, WaitHint: 30000, CheckPoint: 1}
					cancel()
					changes <- current
				}
			}
		case <-ticker.C:
			if current.State == svc.StartPending || current.State == svc.StopPending {
				current.CheckPoint++
				changes <- current
			}
		}
	}
}
