package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	dnsserver "github.com/patrickbrandao/udns-server/internal/server"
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

	mu sync.Mutex
	// subs maps each channel subscribed to signals, and not released yet, to its
	// signals; notified lists every signal ever subscribed.
	subs     map[chan<- os.Signal][]os.Signal
	notified []os.Signal
	ignored  []os.Signal
	// events lists the calls to notify, stopNotify and ignore, in order, as
	// "notify SIGTERM,SIGINT", "stop SIGTERM,SIGINT" or "ignore SIGPIPE".
	events []string
	exits  []int
	// dnsAddress is the address of the DNS service, "" for the one of the configuration, and
	// dnsAddrs the ones that it got in the last start.
	dnsAddress string
	dnsAddrs   []netip.AddrPort
	// freeListen is set when UDNS_METRICS_LISTEN comes from freePort.
	freeListen bool
}

// anyPort is, in the configuration of a test, a free port that the system chooses: the port 0 is not valid there.
// The two services cannot have the same one.
const (
	anyPort      = "127.0.0.1:1"
	anyOtherPort = "127.0.0.1:2"
	anySyncPort  = "127.0.0.1:3"
)

// newTestEnv returns a system with only the given UDNS_* variables, a data folder in a
// temporary directory and the metrics endpoint on a free loopback port. The DNS service is
// on a free port of 127.0.0.1 too, whatever the configuration says, unless vars has
// UDNS_DNS_LISTEN.
func newTestEnv(t *testing.T, vars map[string]string) *testEnv {
	t.Helper()
	e := &testEnv{t: t, stdout: &syncBuffer{}, stderr: &syncBuffer{}, subs: map[chan<- os.Signal][]os.Signal{}, vars: map[string]string{
		"UDNS_DATA_DIR":       t.TempDir(),
		"UDNS_METRICS_LISTEN": "127.0.0.1:" + strconv.Itoa(freePort(t)),
		// A data folder without data starts only like this, and the default port may be in use.
		"UDNS_SYNC_NEW_GROUP": "true", "UDNS_HTTP_LISTEN": "",
	}}
	for k, v := range vars {
		e.vars[k] = v
	}
	_, given := vars["UDNS_METRICS_LISTEN"]
	e.freeListen = !given
	sys := newSystem(e.stdout, e.stderr)
	sys.imageMarker = filepath.Join(t.TempDir(), "no-marker")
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
	sys.notify = func(c chan<- os.Signal, sig ...os.Signal) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.subs[c] = append(e.subs[c], sig...)
		e.notified = append(e.notified, sig...)
		e.events = append(e.events, "notify "+signalNames(sig))
	}
	sys.stopNotify = func(c chan<- os.Signal) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.events = append(e.events, "stop "+signalNames(e.subs[c]))
		delete(e.subs, c)
	}
	sys.ignore = func(sig ...os.Signal) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.ignored = append(e.ignored, sig...)
		e.events = append(e.events, "ignore "+signalNames(sig))
	}
	if _, given := vars["UDNS_DNS_LISTEN"]; !given {
		e.dnsAddress = "127.0.0.1:0"
	}
	sys.listenDNS = func(ctx context.Context, o dnsserver.Options) (*dnsserver.Listener, error) {
		if e.dnsAddress != "" {
			o.Address = e.dnsAddress
		}
		for attempt := 1; ; attempt++ {
			l, err := dnsserver.Listen(ctx, o)
			if err == nil {
				e.mu.Lock()
				defer e.mu.Unlock()
				e.dnsAddrs = l.Addrs()
				return l, nil
			}
			// The system chose a free UDP port, and the TCP one of that number may be taken.
			if e.dnsAddress == "" || attempt == portAttempts || !errors.Is(err, syscall.EADDRINUSE) {
				return nil, err
			}
		}
	}
	_, syncGiven := vars["UDNS_SYNC_LISTEN"]
	listen := sys.listen
	sys.listen = func(ctx context.Context, network, address string) (net.Listener, error) {
		if address == anyPort || address == anyOtherPort || address == anySyncPort || (!syncGiven && address == ":2054") {
			address = "127.0.0.1:0"
		}
		return listen(ctx, network, address)
	}
	sys.exit = func(code int) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.exits = append(e.exits, code)
	}
	e.sys = sys
	return e
}

// signal delivers sig to the running serve command, as the system does: see
// trySignal.
func (e *testEnv) signal(sig os.Signal) {
	e.t.Helper()
	e.trySignal(sig)
}

// trySignal delivers sig to every channel subscribed to it, as signal.Notify does: a
// channel that is full does not get it. It reports whether some channel got it, and
// fails the test when no channel is subscribed to sig.
func (e *testEnv) trySignal(sig os.Signal) bool {
	e.t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	subscribed, delivered := false, false
	for c, list := range e.subs {
		if !slices.Contains(list, sig) {
			continue
		}
		subscribed = true
		select {
		case c <- sig:
			delivered = true
		default:
		}
	}
	if !subscribed {
		e.t.Fatalf("serve did not subscribe to %v", sig)
	}
	return delivered
}

// subscribed reports whether SIGTERM, SIGINT and SIGHUP all have a subscription.
func (e *testEnv) subscribed() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, want := range []os.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP} {
		found := false
		for _, list := range e.subs {
			found = found || slices.Contains(list, want)
		}
		if !found {
			return false
		}
	}
	return true
}

// released reports whether every subscription to signals has ended, after at least
// one, and SIGTERM, SIGINT and SIGHUP stay parked until the process ends (task 043).
func (e *testEnv) released() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	park := (chan<- os.Signal)(e.sys.park)
	for c := range e.subs {
		if c != park {
			return false
		}
	}
	// signal.Notify needs a channel with room for a signal (task 047).
	return len(e.notified) > 0 && signalNames(e.subs[park]) == "SIGTERM,SIGINT,SIGHUP" && cap(e.sys.park) > 0
}

// endLimit bounds the wait for a command or a write that a test expects to end at
// once, in a few milliseconds: when a defect keeps it waiting for a fact that never
// comes, or for a limit of an hour, the test fails with a message within seconds,
// instead of holding the package until the timeout of go test (task 047). It is
// short: the tests that a defect of a wait holds run in parallel, but only as many at
// a time as there are processors, so their limits add up.
const endLimit = 5 * time.Second

// waitEnd waits for the exit code of a command that a test expects to end at once,
// such as after SIGTERM or SIGINT, and fails the test when it has not ended within
// endLimit.
func waitEnd(t *testing.T, done <-chan int) int {
	t.Helper()
	select {
	case code := <-done:
		return code
	case <-time.After(endLimit):
		t.Fatalf("serve did not end within %v", endLimit)
	}
	return -1
}

// runWithin runs a command, as run does, and fails the test when it has not ended
// within endLimit.
func (e *testEnv) runWithin(args ...string) int {
	e.t.Helper()
	return e.within(endLimit, args, func() int { return e.run(args...) })
}

// runFor runs a command, as run does, and fails the test when it has not ended within
// limit: for a command that a test expects to wait for a while, such as for a reader
// that comes back after a second.
func (e *testEnv) runFor(limit time.Duration, args ...string) int {
	e.t.Helper()
	return e.within(limit, args, func() int { return e.run(args...) })
}

// within calls f, which runs the command line args, and fails the test when f has not
// returned within limit (task 051). A server that is up then gets SIGTERM, so that it
// does not outlive the test.
func (e *testEnv) within(limit time.Duration, args []string, f func() int) int {
	e.t.Helper()
	done := make(chan int, 1)
	go func() { done <- f() }()
	select {
	case code := <-done:
		return code
	case <-time.After(limit):
	}
	if e.subscribed() {
		e.trySignal(syscall.SIGTERM)
	}
	e.t.Fatalf("%q did not end within %v; stderr %q", args, limit, e.stderr.String())
	return -1
}

// waitWithin calls s.wait, and fails the test when it has not returned within
// endLimit (task 051): a defect that loses or never takes a shutdown request holds wait
// for ever. SIGTERM is then put in the channel of the shutdown, if there is room, so
// that the wait does not outlive the test.
func waitWithin(t *testing.T, s *server) os.Signal {
	t.Helper()
	done := make(chan os.Signal, 1)
	go func() { done <- s.wait(t.Context()) }()
	select {
	case sig := <-done:
		return sig
	case <-time.After(endLimit):
	}
	select {
	case s.sigs.stop <- syscall.SIGTERM:
	default:
	}
	t.Fatalf("wait did not return within %v: the shutdown request was lost or never taken", endLimit)
	return nil
}

// signalNames joins the names of signals with commas.
func signalNames(list []os.Signal) string {
	names := make([]string, 0, len(list))
	for _, sig := range list {
		names = append(names, signalName(sig))
	}
	return strings.Join(names, ",")
}

// signalEvents returns a copy of events.
func (e *testEnv) signalEvents() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.events)
}

func (e *testEnv) run(args ...string) int {
	return runWith(e.sys, args)
}

// freePort returns a TCP port that was free on 127.0.0.1 a moment ago. Another process
// may take it before the test uses it: startServe and startChild then try again with
// another port (portAttempts).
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

// flushLimit is how long the server writes the log queues as it ends, as specs/014 says: up
// to 5 seconds. It is written here, not taken from ulog.FlushTimeout, so that a change of
// that constant fails the tests of the shutdown (task 062).
const flushLimit = 5 * time.Second

// listenAnywhere makes serve listen on a free port of its own instead of the one of
// freePort, which another process may take: for a test that does not use the address, and
// cannot start serve again on another port.
func (e *testEnv) listenAnywhere() {
	listen := e.sys.listen
	e.sys.listen = func(ctx context.Context, network, _ string) (net.Listener, error) {
		return listen(ctx, network, "127.0.0.1:0")
	}
}

// portAttempts bounds the starts of serve that fail because the port chosen by freePort
// was taken in the meantime.
const portAttempts = 5

// received waits for a value of c, which a test expects at once, and fails the test
// with what when it has not come within endLimit (task 051).
func received[T any](t *testing.T, c <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(endLimit):
		t.Fatalf("%s did not happen within %v", what, endLimit)
	}
	var zero T
	return zero
}

// portTaken reports whether out says that serve could not listen on a port in use.
func portTaken(out string) bool {
	return strings.Contains(out, "cannot start the metrics endpoint") && strings.Contains(out, "address already in use")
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

// retry forgets the signals of a start that has ended, so that the test sees only those of
// the next one, and replaces the collected outputs with empty ones, keeping any output that
// the test set in their place.
func (e *testEnv) retry() {
	e.mu.Lock()
	e.subs, e.notified, e.ignored, e.events = map[chan<- os.Signal][]os.Signal{}, nil, nil, nil
	e.sys.park, e.sys.parkOnce = nil, sync.Once{}
	e.mu.Unlock()
	stdout, stderr := &syncBuffer{}, &syncBuffer{}
	if e.sys.stdout == e.stdout {
		e.sys.stdout = stdout
	}
	if e.sys.stderr == e.stderr {
		e.sys.stderr = stderr
	}
	e.stdout, e.stderr = stdout, stderr
}
