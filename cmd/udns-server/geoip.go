package main

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/geoip"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
)

// geoipHolder wraps a live *geoip.Watcher behind an atomic pointer so DNS lookups
// (Country) and status checks (Status) stay lock-free while SIGHUP can either reload
// the same MMDB file in place or atomically swap in a new watcher when geoip.file
// changes, stopping the previous watcher goroutine cleanly (specs/017, D-0053).
type geoipHolder struct {
	current atomic.Pointer[geoip.Watcher]

	mu           sync.Mutex
	file         string
	pollInterval time.Duration
	logger       *ulog.Logger
	cancel       context.CancelFunc
	done         chan struct{}
	closed       bool
}

// newGeoIPHolder initializes the GeoIP watcher (never failing startup on a missing or
// corrupt MMDB file) and starts background file watching when file is non-empty.
func newGeoIPHolder(ctx context.Context, file string, pollInterval time.Duration, logger *ulog.Logger) *geoipHolder {
	h := &geoipHolder{
		file:         file,
		pollInterval: pollInterval,
		logger:       logger,
	}
	w := geoip.NewWatcher(geoip.WatcherOptions{
		File:         file,
		PollInterval: pollInterval,
		Logger:       logger,
	})
	h.current.Store(w)
	if file != "" {
		h.startWatchLocked(context.WithoutCancel(ctx), w)
	}
	return h
}

func (h *geoipHolder) startWatchLocked(parent context.Context, w *geoip.Watcher) {
	watchCtx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	h.cancel = cancel
	h.done = done
	go func() {
		defer close(done)
		w.Watch(watchCtx)
	}()
}

// Country resolves ip to an uppercase ISO 3166-1 alpha-2 country code. Lock-free and nil-safe.
func (h *geoipHolder) Country(ip netip.Addr) (string, bool) {
	if h == nil {
		return "", false
	}
	return h.current.Load().Country(ip)
}

// Status returns the current GeoIP watcher state. Lock-free and nil-safe.
func (h *geoipHolder) Status() geoip.Status {
	if h == nil {
		return geoip.Status{}
	}
	return h.current.Load().Status()
}

// Reload reloads the active MMDB file on SIGHUP. When newFile equals the current path,
// the existing watcher reloads in place (preserving the last valid database on error).
// When newFile differs, a new watcher is swapped in atomically and the old watcher loop
// is stopped.
func (h *geoipHolder) Reload(ctx context.Context, newFile string) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	if newFile == h.file {
		if newFile != "" {
			if w := h.current.Load(); w != nil {
				_ = w.Reload()
			}
		}
		return
	}
	next := geoip.NewWatcher(geoip.WatcherOptions{
		File:         newFile,
		PollInterval: h.pollInterval,
		Logger:       h.logger,
	})
	h.current.Store(next)
	if h.cancel != nil {
		h.cancel()
		<-h.done
		h.cancel = nil
		h.done = nil
	}
	h.file = newFile
	if newFile != "" {
		h.startWatchLocked(context.WithoutCancel(ctx), next)
	}
}

// Stop stops the active background watcher goroutine within ctx.
func (h *geoipHolder) Stop(ctx context.Context) error {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	h.closed = true
	cancel, done := h.cancel, h.done
	h.cancel = nil
	h.done = nil
	h.mu.Unlock()
	if cancel == nil {
		return nil
	}
	cancel()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// startGeoIP initializes the GeoIP watcher holder and registers it for graceful shutdown.
func (s *server) startGeoIP(ctx context.Context) error {
	s.geoip = newGeoIPHolder(ctx, s.cfg.GeoIP.File, s.sys.geoipPollInterval, s.logger)
	s.listeners = append(s.listeners, listener{"GeoIP watcher", s.geoip.Stop})
	return nil
}

// reloadGeoIP applies geoip.file changes on SIGHUP.
func (s *server) reloadGeoIP(ctx context.Context, cfg *config.Config) {
	if s.geoip != nil {
		s.geoip.Reload(ctx, cfg.GeoIP.File)
	}
}
