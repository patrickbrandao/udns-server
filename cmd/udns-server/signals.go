package main

import (
	"context"
	"errors"
	"os"
	"sync"
	"syscall"
)

// signals is the subscription of serve to SIGTERM, SIGINT and SIGHUP (specs/016).
// The shutdown and the reload have channels of their own, so that SIGHUP waiting to
// be handled never takes the place of a shutdown request (task 035).
type signals struct {
	// stop receives SIGTERM and SIGINT. Its capacity is 1: one request is enough, and
	// SIGHUP never fills it.
	stop chan os.Signal
	// reload receives SIGHUP. Its capacity is 1: SIGHUP that arrive while one is
	// already waiting merge into it, so a burst of SIGHUP makes one more reading of
	// the configuration, not one per signal.
	reload chan os.Signal
	// ctx ends with the first SIGTERM or SIGINT received during the start, until
	// endStart: every wait of the start and of a failed start ends with it, and
	// stopSignal tells which signal it was.
	ctx context.Context
	// release ends the subscription; it may be called more than once. It is called as
	// the process ends: from then on, SIGTERM, SIGINT and SIGHUP go to the parked
	// channel of the system, which nobody reads, never back to their default effect,
	// which would end the process by the signal instead of with its exit code (task
	// 043).
	release func()

	cancel  context.CancelCauseFunc
	quit    chan struct{} // closed by endStart
	watched chan struct{} // closed when the watch of the start has ended
	once    sync.Once
}

// subscribe subscribes to SIGTERM, SIGINT and SIGHUP, and watches for a shutdown
// request during the start. A shutdown request is never lost: it ends ctx during the
// start, or else waits in stop.
func (s *system) subscribe() *signals {
	sg := &signals{
		stop:    make(chan os.Signal, 1),
		reload:  make(chan os.Signal, 1),
		quit:    make(chan struct{}),
		watched: make(chan struct{}),
	}
	s.notify(sg.stop, syscall.SIGTERM, syscall.SIGINT)
	s.notify(sg.reload, syscall.SIGHUP)
	sg.ctx, sg.cancel = context.WithCancelCause(context.Background())
	go func() {
		defer close(sg.watched)
		select {
		case sig := <-sg.stop:
			sg.cancel(&stopRequest{sig: sig})
		case <-sg.quit:
		}
	}()
	var released sync.Once
	sg.release = func() {
		released.Do(func() {
			// Parked first, then unsubscribed: the signals keep a subscription all along,
			// so the runtime never hands them back to their default effect, not even for
			// an instant. signal.Ignore would: it drops the handler of the runtime before
			// the signal is ignored, and a signal in between ended the process (task 043).
			s.notify(s.parked(), syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
			s.stopNotify(sg.stop)
			s.stopNotify(sg.reload)
			sg.endStart()
			sg.cancel(nil)
		})
	}
	return sg
}

// parked returns the channel that keeps SIGTERM, SIGINT and SIGHUP subscribed after a
// subscription ends, until the process ends. Nobody reads it; a signal that finds it
// full is dropped, as signal.Notify does.
func (s *system) parked() chan os.Signal {
	s.parkOnce.Do(func() { s.park = make(chan os.Signal, 1) })
	return s.park
}

// endStart ends the watch of the start: from then on, a shutdown request waits in
// stop, where the running server reads it before any SIGHUP. It returns the signal
// that ended ctx, or nil when none did.
func (sg *signals) endStart() os.Signal {
	sg.once.Do(func() { close(sg.quit) })
	<-sg.watched
	return stopSignal(sg.ctx)
}

// stopRequest is the cause of the end of signals.ctx: the signal that asked for the
// shutdown.
type stopRequest struct {
	sig os.Signal
}

func (r *stopRequest) Error() string { return "shutdown requested by " + signalName(r.sig) }

// stopSignal returns the signal that ended ctx, or nil when no signal ended it.
func stopSignal(ctx context.Context) os.Signal {
	var r *stopRequest
	if errors.As(context.Cause(ctx), &r) {
		return r.sig
	}
	return nil
}
