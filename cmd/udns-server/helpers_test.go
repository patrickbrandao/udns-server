package main

import (
	"bytes"
	"net"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"
)

// syncBuffer is a bytes.Buffer safe for the concurrent writes of the logger and the
// reads of a test.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// testEnv is a fake process environment for the commands.
type testEnv struct {
	t      *testing.T
	sys    *system
	stdout *syncBuffer
	stderr *syncBuffer
	vars   map[string]string

	mu      sync.Mutex
	sigs    chan<- os.Signal
	stopped bool
	ignored []os.Signal
	exits   []int
}

// newTestEnv returns a system with only the given UDNS_* variables, a data folder in a
// temporary directory and the metrics endpoint on a free loopback port.
func newTestEnv(t *testing.T, vars map[string]string) *testEnv {
	t.Helper()
	e := &testEnv{t: t, stdout: &syncBuffer{}, stderr: &syncBuffer{}, vars: map[string]string{
		"UDNS_DATA_DIR":       t.TempDir(),
		"UDNS_METRICS_LISTEN": "127.0.0.1:" + strconv.Itoa(freePort(t)),
	}}
	for k, v := range vars {
		e.vars[k] = v
	}
	sys := newSystem(e.stdout, e.stderr)
	sys.lookupEnv = func(k string) (string, bool) {
		v, ok := e.vars[k]
		return v, ok
	}
	sys.environ = func() []string {
		var list []string
		for k, v := range e.vars {
			list = append(list, k+"="+v)
		}
		return list
	}
	sys.hostname = func() (string, error) { return "ns1.test", nil }
	sys.notify = func(c chan<- os.Signal, _ ...os.Signal) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.sigs = c
	}
	sys.stopNotify = func(chan<- os.Signal) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.stopped = true
	}
	sys.ignore = func(sig ...os.Signal) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.ignored = append(e.ignored, sig...)
	}
	sys.exit = func(code int) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.exits = append(e.exits, code)
	}
	e.sys = sys
	return e
}

// signal delivers sig to the running serve command.
func (e *testEnv) signal(sig os.Signal) {
	e.t.Helper()
	e.mu.Lock()
	c := e.sigs
	e.mu.Unlock()
	if c == nil {
		e.t.Fatal("serve did not subscribe to signals")
	}
	c <- sig
}

func (e *testEnv) run(args ...string) int {
	return runWith(e.sys, args)
}

// freePort returns a TCP port that was free on 127.0.0.1 a moment ago.
func freePort(t *testing.T) int {
	t.Helper()
	lc := net.ListenConfig{}
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr, ok := ln.Addr().(*net.TCPAddr)
	if err := ln.Close(); err != nil || !ok {
		t.Fatalf("free port: %v, %v", ln.Addr(), err)
	}
	return addr.Port
}

// waitFor polls cond every few milliseconds until it holds or timeout passes.
func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %v waiting for %s", timeout, what)
		}
		<-tick.C
	}
}
