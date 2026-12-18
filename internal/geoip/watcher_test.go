package geoip

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	ulog "github.com/patrickbrandao/udns-server/internal/log"
)

func buildTestCountryFile(t *testing.T, path, cidr, iso string) {
	t.Helper()
	b := newMMDBBuilder(6, 28)
	b.addPrefix(cidr, encCountryRecord(iso))
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b.build(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

func TestWatcherUnconfiguredAndMissing(t *testing.T) {
	// Unconfigured watcher.
	w := NewWatcher(WatcherOptions{})
	st := w.Status()
	if st.Configured || st.Loaded || st.Err != nil || !st.UpdatedAt.IsZero() {
		t.Fatalf("unconfigured status = %+v", st)
	}
	if code, ok := w.Country(netip.MustParseAddr("198.51.100.1")); ok || code != "" {
		t.Fatalf("unconfigured Country = (%q, %v)", code, ok)
	}
	if err := w.Reload(); err != nil {
		t.Fatalf("unconfigured Reload = %v", err)
	}
	if w.Check() {
		t.Fatal("unconfigured Check should return false")
	}

	// Nil watcher safety.
	var nilW *Watcher
	if _, ok := nilW.Country(netip.MustParseAddr("1.2.3.4")); ok {
		t.Fatal("nil watcher Country should return false")
	}
	if st := nilW.Status(); st != (Status{}) {
		t.Fatalf("nil watcher Status = %+v", st)
	}
	nilW.TriggerReload()

	// Missing file on startup must not block; Loaded is false and Err is recorded.
	missing := filepath.Join(t.TempDir(), "absent.mmdb")
	w2 := NewWatcher(WatcherOptions{File: missing})
	st2 := w2.Status()
	if !st2.Configured || st2.Loaded || st2.Err == nil {
		t.Fatalf("missing startup status = %+v", st2)
	}
	if _, ok := w2.Country(netip.MustParseAddr("198.51.100.1")); ok {
		t.Fatal("missing DB should not match")
	}

	// Once the file appears, Check loads it automatically.
	buildTestCountryFile(t, missing, "198.51.100.0/24", "BR")
	if !w2.Check() {
		t.Fatal("Check should load newly created file")
	}
	st2 = w2.Status()
	if !st2.Configured || !st2.Loaded || st2.Err != nil || st2.UpdatedAt.IsZero() {
		t.Fatalf("recovered status = %+v", st2)
	}
	if code, ok := w2.Country(netip.MustParseAddr("198.51.100.5")); !ok || code != "BR" {
		t.Fatalf("after recovery: got (%q, %v), want (BR, true)", code, ok)
	}
}

func TestWatcherReloadPreservesPreviousOnCorruption(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "country.mmdb")
	buildTestCountryFile(t, path, "198.51.100.0/24", "BR")

	w := NewWatcher(WatcherOptions{File: path})
	if st := w.Status(); !st.Configured || !st.Loaded || st.Err != nil {
		t.Fatalf("initial status = %+v", st)
	}
	firstUpdated := w.Status().UpdatedAt
	if code, ok := w.Country(netip.MustParseAddr("198.51.100.10")); !ok || code != "BR" {
		t.Fatalf("initial lookup = (%q, %v)", code, ok)
	}

	// Unchanged file: Check is a fast no-op.
	if w.Check() {
		t.Fatal("Check should return false when file has not changed")
	}

	// Overwrite with corrupt bytes: Reload fails but preserves BR database!
	if err := os.WriteFile(path, []byte("corrupt mmdb content"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := w.Reload(); err == nil {
		t.Fatal("Reload on corrupt file should fail")
	}
	st := w.Status()
	if !st.Configured || !st.Loaded || st.Err == nil || !st.UpdatedAt.Equal(firstUpdated) {
		t.Fatalf("corrupt reload status = %+v (want Loaded=true, Err!=nil, preserved UpdatedAt)", st)
	}
	if code, ok := w.Country(netip.MustParseAddr("198.51.100.10")); !ok || code != "BR" {
		t.Fatalf("previous DB not preserved: got (%q, %v), want (BR, true)", code, ok)
	}

	// Atomically replace with a new valid database mapping the same prefix to DE.
	buildTestCountryFile(t, path, "198.51.100.0/24", "DE")
	if !w.Check() {
		t.Fatal("Check should reload after recovery")
	}
	st = w.Status()
	if !st.Configured || !st.Loaded || st.Err != nil {
		t.Fatalf("recovered status = %+v", st)
	}
	if code, ok := w.Country(netip.MustParseAddr("198.51.100.10")); !ok || code != "DE" {
		t.Fatalf("reloaded lookup = (%q, %v), want (DE, true)", code, ok)
	}

	// Remove file: Check detects error while preserving DE.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if w.Check() {
		t.Fatal("Check on deleted file should return false")
	}
	if st := w.Status(); !st.Loaded || st.Err == nil {
		t.Fatalf("deleted file status = %+v, want Loaded=true and Err!=nil", st)
	}
	if code, ok := w.Country(netip.MustParseAddr("198.51.100.10")); !ok || code != "DE" {
		t.Fatalf("deleted file should preserve DE: got (%q, %v)", code, ok)
	}

	// SetFile("") disables GeoIP cleanly.
	if err := w.SetFile(""); err != nil {
		t.Fatalf("SetFile empty: %v", err)
	}
	if st := w.Status(); st.Configured || st.Loaded || st.Err != nil {
		t.Fatalf("after SetFile empty: %+v", st)
	}
	if _, ok := w.Country(netip.MustParseAddr("198.51.100.10")); ok {
		t.Fatal("after SetFile empty Country should return false")
	}

	// SetFile to a new valid file loads it immediately.
	path2 := filepath.Join(dir, "other.mmdb")
	buildTestCountryFile(t, path2, "198.51.100.0/24", "JP")
	if err := w.SetFile(path2); err != nil {
		t.Fatalf("SetFile(path2): %v", err)
	}
	if code, ok := w.Country(netip.MustParseAddr("198.51.100.10")); !ok || code != "JP" {
		t.Fatalf("SetFile(path2) lookup = (%q, %v), want (JP, true)", code, ok)
	}
}

func TestWatcherWatchLoopAndConcurrency(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "live.mmdb")
	buildTestCountryFile(t, path, "198.51.100.0/24", "BR")

	w := NewWatcher(WatcherOptions{
		File:         path,
		PollInterval: 20 * time.Millisecond,
	})

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.Watch(ctx)
	}()

	// Concurrent readers while the watcher reloads.
	var wg sync.WaitGroup
	stopReaders := make(chan struct{})
	ip := netip.MustParseAddr("198.51.100.1")
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stopReaders:
					return
				default:
					code, ok := w.Country(ip)
					if !ok || (code != "BR" && code != "US") {
						t.Errorf("unexpected lookup during reload: (%q, %v)", code, ok)
						return
					}
					_ = w.Status()
				}
			}
		}()
	}

	// Swap the file atomically and wait for Watch to detect the inode/mtime change.
	buildTestCountryFile(t, path, "198.51.100.0/24", "US")
	w.TriggerReload()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if code, ok := w.Country(ip); ok && code == "US" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	close(stopReaders)
	wg.Wait()
	cancel()
	<-done

	if code, ok := w.Country(ip); !ok || code != "US" {
		t.Fatalf("after Watch reload: got (%q, %v), want (US, true)", code, ok)
	}
}

func TestWatcherZeroAllocs(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "alloc.mmdb")
	buildTestCountryFile(t, path, "198.51.100.0/24", "BR")
	w := NewWatcher(WatcherOptions{File: path})
	ip := netip.MustParseAddr("198.51.100.1")
	allocs := testing.AllocsPerRun(1000, func() {
		_, _ = w.Country(ip)
	})
	if allocs != 0 {
		t.Errorf("Watcher.Country allocated %.2f allocs/op, want 0", allocs)
	}
}

func TestWatcherLoggingAndPolling(t *testing.T) {
	var logBuf bytes.Buffer
	logger, err := ulog.New(ulog.Options{
		Server:  "ns1.example.test",
		Level:   ulog.LevelInfo,
		Service: []ulog.Destination{ulog.DestStdout},
		Stdout:  &logBuf,
	})
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "polled.mmdb")

	// Start with missing file: emits unavailable warning.
	w := NewWatcher(WatcherOptions{
		File:         path,
		PollInterval: 15 * time.Millisecond,
		Logger:       logger,
	})
	fixedTime := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	w.nowFn = func() time.Time { return fixedTime }

	// Nil Watch returns immediately.
	var nilW *Watcher
	nilW.Watch(t.Context())

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.Watch(ctx)
	}()

	// Create valid file; ticker picks it up automatically.
	buildTestCountryFile(t, path, "198.51.100.0/24", "BR")
	ip := netip.MustParseAddr("198.51.100.1")
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if code, ok := w.Country(ip); ok && code == "BR" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if code, ok := w.Country(ip); !ok || code != "BR" {
		cancel()
		<-done
		t.Fatalf("polling failed to load initial DB: (%q, %v)", code, ok)
	}

	// Reload cleanly with new data -> "geoip database reloaded".
	buildTestCountryFile(t, path, "198.51.100.0/24", "US")
	if err := w.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	// Corrupt file -> "geoip database reload failed; keeping previous database".
	if err := os.WriteFile(path, []byte("bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := w.Reload(); err == nil {
		t.Fatal("Reload on corrupt file should fail")
	}
	// Recover -> "geoip database reload recovered".
	buildTestCountryFile(t, path, "198.51.100.0/24", "DE")
	if err := w.Reload(); err != nil {
		t.Fatalf("Reload recovery: %v", err)
	}

	cancel()
	<-done
	if err := logger.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}

	logs := logBuf.String()
	for _, want := range []string{
		"geoip database unavailable",
		"geoip database loaded",
		"geoip database reloaded",
		"geoip database reload failed",
		"geoip database reload recovered",
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("expected log substring %q in:\n%s", want, logs)
		}
	}
}
