package log

import (
	"bytes"
	"encoding/json"
	"os"
	"sync"
	"testing"
	"time"
)

// waitTimeout bounds the waits of the tests. Waits end as soon as the condition holds;
// the bound only turns a hang into a failure, and is far above the time taken even on
// a loaded machine under the race detector, so that no test fails by the clock.
const waitTimeout = 2 * time.Minute

// fakeClock is a simulated clock, safe for concurrent use.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func (c *fakeClock) Set(t time.Time) {
	c.mu.Lock()
	c.t = t
	c.mu.Unlock()
}

// collector is an io.Writer that keeps complete lines and lets tests wait for them.
type collector struct {
	mu      sync.Mutex
	partial []byte
	lines   []string
	changed chan struct{}
}

func newCollector() *collector { return &collector{changed: make(chan struct{})} }

func (c *collector) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.partial = append(c.partial, p...)
	for {
		i := bytes.IndexByte(c.partial, '\n')
		if i < 0 {
			break
		}
		c.lines = append(c.lines, string(c.partial[:i]))
		c.partial = c.partial[i+1:]
	}
	close(c.changed)
	c.changed = make(chan struct{})
	return len(p), nil
}

func (c *collector) Lines() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.lines...)
}

// wait blocks until the collector has at least n lines.
func (c *collector) wait(t *testing.T, n int) []string {
	t.Helper()
	deadline := time.After(waitTimeout)
	for {
		c.mu.Lock()
		if len(c.lines) >= n {
			lines := append([]string(nil), c.lines...)
			c.mu.Unlock()
			return lines
		}
		ch := c.changed
		c.mu.Unlock()
		select {
		case <-ch:
		case <-deadline:
			t.Fatalf("got %d lines, want %d", len(c.Lines()), n)
		}
	}
}

// blockingWriter blocks every write until release is closed, then writes to w. It
// stands for a stuck destination.
type blockingWriter struct {
	release chan struct{}
	entered chan struct{}
	once    sync.Once
	w       *collector
}

func newBlockingWriter() *blockingWriter {
	return &blockingWriter{release: make(chan struct{}), entered: make(chan struct{}), w: newCollector()}
}

func (b *blockingWriter) Write(p []byte) (int, error) {
	b.once.Do(func() { close(b.entered) })
	<-b.release
	return b.w.Write(p)
}

// decode parses a JSON line into a map.
func decode(t *testing.T, line string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(line), &m); err != nil {
		t.Fatalf("invalid JSON %q: %v", line, err)
	}
	return m
}

// shortTempDir returns a temporary folder with a short path, for Unix sockets, whose
// paths are limited to about 100 bytes.
func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "ulog")
	if err != nil {
		dir, err = os.MkdirTemp("", "ulog")
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// mustNew creates a logger and shuts it down at the end of the test.
func mustNew(t *testing.T, opts Options) *Logger {
	t.Helper()
	l, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { shutdown(t, l, waitTimeout) })
	return l
}

func shutdown(t *testing.T, l *Logger, d time.Duration) {
	t.Helper()
	ctx, cancel := contextWithTimeout(d)
	defer cancel()
	if err := l.Shutdown(ctx); err != nil {
		t.Errorf("Shutdown: %v", err)
	}
}

// newEvent builds a record as queued by Log.
func newEvent(typ Type, level Level, at time.Time, msg string, fields ...Field) *event {
	return &event{time: at, level: level, typ: typ, msg: msg, fields: fields}
}

// newRecord builds an encoded record, as the dispatcher does.
func newRecord(typ Type, level Level, at time.Time, msg string, fields ...Field) *record {
	r := &record{time: at, level: level, typ: typ}
	r.setLine(appendJSON(nil, newEvent(typ, level, at, msg, fields...), "ns1"))
	return r
}

// textSize returns the bytes of text that a record of msg and fields keeps (fitTexts),
// with no verdict stored: fitTexts decides the keys itself, as for the first record with
// these keys.
func textSize(msg string, fields []Field) int {
	_, n := fitTexts(msg, append([]Field(nil), fields...), nil)
	return n
}

// eventSize is the memory charged for a record of msg and fields in an entry queue, the
// fields held in fields (eventCharge), with no verdict stored.
func eventSize(msg string, fields []Field) int64 {
	return eventCharge(fields, textSize(msg, fields))
}
