package geoip

import (
	"context"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	ulog "github.com/patrickbrandao/udns-server/internal/log"
)

const defaultPollInterval = 30 * time.Second

// Status describes the current observable state of a Watcher (specs/017, D-0053).
type Status struct {
	Configured bool
	Loaded     bool
	UpdatedAt  time.Time
	Err        error
}

// WatcherOptions configures a GeoIP database file watcher.
type WatcherOptions struct {
	// File is the path to the operator-provided MMDB v2 database file.
	// Empty means GeoIP is not configured.
	File string
	// PollInterval controls how often Watch checks the file for changes.
	// Values <= 0 default to 30 seconds.
	PollInterval time.Duration
	// Logger optionally receives structured warnings and reload notifications.
	Logger *ulog.Logger
}

type fileSignature struct {
	modTime time.Time
	size    int64
	dev     any
	ino     uint64
}

// Watcher manages an MMDB database loaded from disk, serving lock-free Country
// lookups and reloading atomically whenever the file changes or Reload is called.
// A missing or corrupt file never blocks startup; on reload failure, the last
// valid database remains in use (specs/017).
type Watcher struct {
	db     atomic.Pointer[DB]
	status atomic.Pointer[Status]

	mu           sync.Mutex
	file         string
	pollInterval time.Duration
	logger       *ulog.Logger
	nowFn        func() time.Time
	lastSig      fileSignature
	hasSig       bool
	lastUpdated  time.Time
	lastErrText  string
	trigger      chan struct{}
}

// NewWatcher creates a Watcher and performs an initial load attempt if opts.File
// is non-empty. Missing or corrupt files are logged as warnings and leave Loaded
// false rather than failing startup (specs/017).
func NewWatcher(opts WatcherOptions) *Watcher {
	interval := opts.PollInterval
	if interval <= 0 {
		interval = defaultPollInterval
	}
	w := &Watcher{
		file:         opts.File,
		pollInterval: interval,
		logger:       opts.Logger,
		trigger:      make(chan struct{}, 1),
	}
	if opts.File == "" {
		w.setStatus(Status{Configured: false, Loaded: false})
		return w
	}
	_ = w.Reload()
	return w
}

func (w *Watcher) now() time.Time {
	if w.nowFn != nil {
		return w.nowFn()
	}
	return time.Now()
}

func (w *Watcher) setStatus(st Status) {
	w.status.Store(&st)
}

// Country looks up the ISO 3166-1 alpha-2 uppercase country code for ip using
// the currently loaded database. It is lock-free, nil-safe, and allocates zero
// bytes on the heap.
func (w *Watcher) Country(ip netip.Addr) (string, bool) {
	if w == nil {
		return "", false
	}
	return w.db.Load().Country(ip)
}

// CountryPrefix looks up the country code and MMDB network prefix length for ip
// using the currently loaded database (specs/017, D-0060). Zero heap allocations.
func (w *Watcher) CountryPrefix(ip netip.Addr) (string, int, bool) {
	if w == nil {
		return "", 0, false
	}
	return w.db.Load().CountryPrefix(ip)
}

// Status returns a snapshot of the watcher's current state. It is lock-free.
func (w *Watcher) Status() Status {
	if w == nil {
		return Status{}
	}
	if st := w.status.Load(); st != nil {
		return *st
	}
	return Status{}
}

// SetFile updates the configured database path (for example on SIGHUP) and
// immediately reloads. Setting an empty path unloads the database and marks
// Configured as false.
func (w *Watcher) SetFile(path string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.file = path
	w.hasSig = false
	if path == "" {
		w.db.Store(nil)
		w.lastUpdated = time.Time{}
		w.lastErrText = ""
		w.setStatus(Status{Configured: false, Loaded: false})
		return nil
	}
	return w.reloadLocked(true)
}

// Reload forces an immediate reload of the configured MMDB file (for example on
// SIGHUP). If the new file cannot be loaded, the previously loaded valid
// database is preserved and the error is returned.
func (w *Watcher) Reload() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == "" {
		w.db.Store(nil)
		w.hasSig = false
		w.lastUpdated = time.Time{}
		w.lastErrText = ""
		w.setStatus(Status{Configured: false, Loaded: false})
		return nil
	}
	return w.reloadLocked(true)
}

// Check inspects the configured file metadata and reloads only if mtime, size,
// or inode changed, or if no valid database is currently loaded. It returns true
// when a new database was successfully loaded.
func (w *Watcher) Check() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == "" {
		return false
	}
	sig, err := statSignature(w.file)
	if err != nil {
		// Record the failure without dropping the last valid database.
		w.handleErrorLocked(err, false)
		return false
	}
	if w.hasSig && w.db.Load() != nil && w.lastErrText == "" && sig == w.lastSig {
		return false
	}
	return w.reloadLocked(false) == nil
}

// TriggerReload wakes a running Watch loop so it checks the file immediately.
func (w *Watcher) TriggerReload() {
	if w == nil || w.trigger == nil {
		return
	}
	select {
	case w.trigger <- struct{}{}:
	default:
	}
}

// Watch polls the configured MMDB file for changes and reloads atomically until
// ctx is canceled.
func (w *Watcher) Watch(ctx context.Context) {
	if w == nil {
		return
	}
	ticker := time.NewTicker(w.pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-w.trigger:
			_ = w.Reload()
		case <-ticker.C:
			w.Check()
		}
	}
}

func (w *Watcher) reloadLocked(forceLog bool) error {
	sig, statErr := statSignature(w.file)
	newDB, err := Open(w.file)
	if err != nil {
		w.handleErrorLocked(err, forceLog)
		return err
	}
	wasLoaded := w.db.Load() != nil
	hadErr := w.lastErrText != ""
	now := w.now().UTC()
	w.db.Store(newDB)
	if statErr == nil {
		w.lastSig = sig
		w.hasSig = true
	} else {
		w.hasSig = false
	}
	w.lastUpdated = now
	w.lastErrText = ""
	w.setStatus(Status{
		Configured: true,
		Loaded:     true,
		UpdatedAt:  now,
		Err:        nil,
	})
	if w.logger != nil {
		switch {
		case !wasLoaded:
			w.logger.Info("geoip database loaded",
				ulog.String("type", newDB.meta.DatabaseType),
				ulog.Int("ip_version", int(newDB.meta.IPVersion)))
		case hadErr:
			w.logger.Info("geoip database reload recovered",
				ulog.String("type", newDB.meta.DatabaseType),
				ulog.Int("ip_version", int(newDB.meta.IPVersion)))
		default:
			w.logger.Info("geoip database reloaded",
				ulog.String("type", newDB.meta.DatabaseType),
				ulog.Int("ip_version", int(newDB.meta.IPVersion)))
		}
	}
	return nil
}

func (w *Watcher) handleErrorLocked(err error, forceLog bool) {
	prevLoaded := w.db.Load() != nil
	w.setStatus(Status{
		Configured: true,
		Loaded:     prevLoaded,
		UpdatedAt:  w.lastUpdated,
		Err:        err,
	})
	errText := err.Error()
	shouldLog := forceLog || errText != w.lastErrText
	w.lastErrText = errText
	if shouldLog && w.logger != nil {
		if prevLoaded {
			w.logger.Warn("geoip database reload failed; keeping previous database",
				ulog.String("error", errText))
		} else {
			w.logger.Warn("geoip database unavailable; country view conditions will not match",
				ulog.String("error", errText))
		}
	}
}

func statSignature(path string) (fileSignature, error) {
	info, err := os.Stat(path)
	if err != nil {
		return fileSignature{}, err
	}
	sig := fileSignature{
		modTime: info.ModTime(),
		size:    info.Size(),
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
		sig.dev = st.Dev
		sig.ino = st.Ino
	}
	return sig, nil
}
