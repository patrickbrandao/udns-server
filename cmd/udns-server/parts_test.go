package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	dnsserver "github.com/patrickbrandao/udns-server/internal/server"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// The zone of these tests, with the address of www that the tests change.
const (
	testZone = "example.com"
	testHost = "www.example.com"
)

// must fails the test on an error.
func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func dnsName(t *testing.T, s string) dns.Name {
	t.Helper()
	n, err := dns.ParseName(s)
	must(t, err)
	return n
}

// recordSet returns the edit of a set of records of testZone.
func recordSet(t *testing.T, name string, typ dns.Type, data ...string) store.EditItem {
	t.Helper()
	zone := dnsName(t, testZone)
	set, err := dns.ParseRRset(dnsName(t, name), typ, 300, data, zone)
	must(t, err)
	return store.EditItem{Key: store.RRsetKey(zone, set.Name, typ), Value: store.Value{RRset: &set}}
}

// commitEdit makes an edit, and returns its version.
func commitEdit(t *testing.T, db *store.Store, items ...store.EditItem) store.Version {
	t.Helper()
	res, err := db.Commit(t.Context(), store.Edit{Author: "test", Source: store.SourceCLI, Items: items})
	must(t, err)
	return res.Version
}

// zoneItems returns testZone, where www has the address 192.0.2.1 and big, which is the last item, has an
// answer of about 28 KB.
func zoneItems(t *testing.T) []store.EditItem {
	t.Helper()
	var big []string
	for i := range 110 {
		big = append(big, fmt.Sprintf(`"%03d%s"`, i, strings.Repeat("x", 250)))
	}
	return []store.EditItem{
		{Key: store.ZoneKey(dnsName(t, testZone)), Value: store.Value{Data: json.RawMessage(`{}`)}},
		recordSet(t, testZone, dns.TypeSOA, "ns1.example.net. admin.example.net. 1 7200 600 3600000 60"),
		recordSet(t, testZone, dns.TypeNS, "ns1.example.net."),
		recordSet(t, testHost, dns.TypeA, "192.0.2.1"),
		recordSet(t, "big."+testZone, dns.TypeTXT, big...),
	}
}

// seedZone puts testZone, as zoneItems has it, in the database of a data folder, which no server may be using.
func seedZone(t *testing.T, dir string) {
	t.Helper()
	db, err := store.Open(t.Context(), dir)
	must(t, err)
	commitEdit(t, db, zoneItems(t)...)
	must(t, db.Close())
}

// query returns a question for name, with EDNS.
func query(t *testing.T, id uint16, name string, typ dns.Type) []byte {
	t.Helper()
	var b dns.Builder
	b.Reset(make([]byte, dns.MinUDPSize), dns.Header{ID: id})
	must(t, b.AddQuestion(dns.Question{Name: dnsName(t, name), Type: typ, Class: dns.ClassIN}))
	must(t, b.SetEDNS(dns.EDNS{UDPSize: dnsserver.MaxUDPSize}))
	msg, err := b.Finish()
	must(t, err)
	return msg
}

// dnsClient is a client of the DNS service, over "udp" or "tcp".
type dnsClient struct {
	net.Conn
	network string
}

func dialDNS(t *testing.T, network string, addr netip.AddrPort) dnsClient {
	t.Helper()
	var d net.Dialer
	c, err := d.DialContext(t.Context(), network, addr.String())
	must(t, err)
	t.Cleanup(func() { _ = c.Close() })
	must(t, c.SetDeadline(time.Now().Add(startTimeout))) // only a defect gets there
	return dnsClient{c, network}
}

func (c dnsClient) send(msg []byte) error {
	if c.network == "tcp" {
		msg = append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...) //nolint:gosec // a short query
	}
	_, err := c.Write(msg)
	return err
}

// errCut means that an answer over TCP began and did not come whole.
var errCut = errors.New("the answer was cut")

// receive reads one answer. Over TCP, an error other than errCut means that not even a byte of
// it came.
func (c dnsClient) receive() ([]byte, error) {
	buf := make([]byte, dns.MaxMessageLen)
	if c.network != "tcp" {
		n, err := c.Read(buf)
		return buf[:n], err
	}
	if n, err := io.ReadFull(c, buf[:2]); err != nil {
		if n > 0 {
			err = fmt.Errorf("%w: %w", errCut, err)
		}
		return nil, err
	}
	buf = buf[:binary.BigEndian.Uint16(buf)]
	if n, err := io.ReadFull(c, buf); err != nil {
		return nil, fmt.Errorf("%w after %d of %d bytes: %w", errCut, n, len(buf), err)
	}
	return buf, nil
}

// describe returns the response code of an answer and the data of its records, such as
// "NOERROR 192.0.2.1".
func describe(t *testing.T, msg []byte) string {
	t.Helper()
	var m dns.Message
	must(t, m.Unpack(msg))
	text := m.Header.RCode.String()
	if m.Header.Truncated {
		text += " TC"
	}
	for r := range m.Records(dns.SectionAnswer) {
		text += " " + string(dns.AppendData(nil, r.Type, r.Data))
	}
	return text
}

// ask sends a question for the address of a name and describes the answer.
func ask(t *testing.T, network string, addr netip.AddrPort, name string) string {
	t.Helper()
	c := dialDNS(t, network, addr)
	must(t, c.send(query(t, 7, name, dns.TypeA)))
	msg, err := c.receive()
	must(t, err)
	return describe(t, msg)
}

// loopbacks returns the addresses to reach a DNS service that listens on every address.
func loopbacks(port uint16) map[string]netip.AddrPort {
	return map[string]netip.AddrPort{
		"IPv4": netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port),
		"IPv6": netip.AddrPortFrom(netip.IPv6Loopback(), port),
	}
}

// wantAnswers checks the answers over UDP and TCP, in IPv4 and IPv6.
func wantAnswers(t *testing.T, port uint16, answers map[string]string) {
	t.Helper()
	for family, addr := range loopbacks(port) {
		for _, network := range []string{"udp", "tcp"} {
			for name, want := range answers {
				if got := ask(t, network, addr, name); got != want {
					t.Errorf("%s over %s, %s: %s, want %s", name, network, family, got, want)
				}
			}
		}
	}
}

// keepStore makes serve leave its open database in the returned variable.
func keepStore(e *testEnv) **store.Store {
	var db *store.Store
	open := e.sys.openStore
	e.sys.openStore = func(ctx context.Context, dir string) (database, error) {
		d, err := open(ctx, dir)
		db, _ = d.(*store.Store)
		return d, err
	}
	return &db
}

func stopServe(t *testing.T, e *testEnv, done <-chan int) {
	t.Helper()
	e.signal(syscall.SIGTERM)
	if code := waitExit(t, done); code != exitOK {
		t.Errorf("exit code %d, stderr %q", code, e.stderr.String())
	}
}

// TestServeAnswers checks that serve answers from the database, over both transports and both
// IP versions, and that each edit is in the next answer, without a restart.
func TestServeAnswers(t *testing.T) {
	e := newTestEnv(t, map[string]string{"UDNS_LOG_SERVICE": "stdout", "UDNS_DNS_RATE_LIMIT": "0"})
	e.dnsAddress = ":0"
	seedZone(t, e.vars["UDNS_DATA_DIR"])
	db := keepStore(e)
	metricsAddr, done := startServe(t, e)
	port := e.dnsAddrs[0].Port()

	answers := map[string]string{testHost: "NOERROR 192.0.2.1", "missing." + testZone: "NXDOMAIN", "www.example.org": "REFUSED"}
	wantAnswers(t, port, answers)

	item := recordSet(t, testHost, dns.TypeA, "192.0.2.1")
	found, err := (*db).Items(t.Context(), store.Query{Kind: item.Key.Kind, Zone: &item.Key.Zone, Name: &item.Key.Name})
	if err != nil || len(found) != 1 {
		t.Fatalf("items %v, %v", found, err)
	}
	version := found[0].Version
	addr := loopbacks(port)["IPv4"]
	for i := range 20 {
		address := fmt.Sprintf("192.0.2.%d", 100+i)
		edit := recordSet(t, testHost, dns.TypeA, address)
		edit.Base = version
		version = commitEdit(t, *db, edit)
		if got := ask(t, "udp", addr, testHost); got != "NOERROR "+address {
			t.Fatalf("after edit %d: %s, want %s", i, got, address)
		}
	}

	started := waitRecord(t, e.stdout.String, "started")
	if want := fmt.Sprintf("0.0.0.0:%d,[::]:%d", port, port); started["dns"] != want || started["defaults"] != "host" {
		t.Errorf("started record %v, want dns %s and defaults host", started, want)
	}
	if _, body, err := httpGet(t, "http://"+metricsAddr+"/metrics"); err != nil ||
		!strings.Contains(body, "\nudns_dns_tcp_connections ") || !strings.Contains(body, "\nudns_database_writes_stopped 0\n") {
		t.Errorf("metrics: %v\n%s", err, body)
	}
	stopServe(t, e, done)
	if _, err := (*db).Items(t.Context(), store.Query{Kind: store.KindZone}); !errors.Is(err, store.ErrClosed) {
		t.Errorf("the database after the shutdown: %v, want it closed", err)
	}
}

// TestServeDNSOff checks that an empty dns.listen leaves the DNS service off, and the server
// still gets ready.
func TestServeDNSOff(t *testing.T) {
	e := newTestEnv(t, map[string]string{"UDNS_LOG_SERVICE": "stdout", "UDNS_DNS_LISTEN": ""})
	addr, done := startServe(t, e)
	code, _, err := httpGet(t, "http://"+addr+"/readyz")
	if started := waitRecord(t, e.stdout.String, "started"); err != nil || code != 200 || started["dns"] != "" || e.dnsAddrs != nil {
		t.Errorf("readyz %d, %v; addresses %v; started record %v", code, err, e.dnsAddrs, started)
	}
	if _, body, err := httpGet(t, "http://"+addr+"/metrics"); err != nil || strings.Contains(body, "udns_dns_") {
		t.Errorf("metrics of the DNS service that is off: %v\n%s", err, body)
	}
	stopServe(t, e, done)
}

// TestServeRateLimits checks that the limits of answers come from the configuration, and that
// what they hold back is in the metrics.
func TestServeRateLimits(t *testing.T) {
	for _, tt := range []struct {
		name    string
		vars    map[string]string
		limited bool
	}{
		{"equal answers", map[string]string{"UDNS_DNS_RATE_LIMIT": "1", "UDNS_DNS_RATE_LIMIT_NETWORK": "0"}, true},
		{"all answers", map[string]string{"UDNS_DNS_RATE_LIMIT": "0", "UDNS_DNS_RATE_LIMIT_NETWORK": "1"}, true},
		{"exempt network", map[string]string{"UDNS_DNS_RATE_LIMIT": "1", "UDNS_DNS_RATE_LIMIT_NETWORK": "1",
			"UDNS_DNS_RATE_LIMIT_EXEMPT": "192.0.2.0/24,127.0.0.0/8"}, false},
		{"off", map[string]string{"UDNS_DNS_RATE_LIMIT": "0", "UDNS_DNS_RATE_LIMIT_NETWORK": "0"}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := newTestEnv(t, tt.vars)
			addr, done := startServe(t, e)
			c := dialDNS(t, "udp", e.dnsAddrs[0])
			limited := regexp.MustCompile(`(?m)^udns_dns_limited_answers_total\{action="(truncated|dropped)"\} [1-9]`)
			if tt.limited {
				// However slow the machine is, some second gets more than one query.
				waitFor(t, startTimeout, "a limited answer in the metrics", func() bool {
					for range 50 {
						must(t, c.send(query(t, 1, testHost, dns.TypeA)))
					}
					_, body, err := httpGet(t, "http://"+addr+"/metrics")
					return err == nil && limited.MatchString(body)
				})
			} else {
				for range 50 {
					must(t, c.send(query(t, 1, testHost, dns.TypeA)))
					msg, err := c.receive()
					must(t, err)
					if got := describe(t, msg); got != "REFUSED" {
						t.Fatalf("answer %s", got)
					}
				}
				if _, body, err := httpGet(t, "http://"+addr+"/metrics"); err != nil || limited.MatchString(body) {
					t.Errorf("metrics, %v:\n%s", err, body)
				}
			}
			stopServe(t, e, done)
		})
	}
}

// fakeDatabase is a database with what a test replaces.
type fakeDatabase struct {
	database
	// zones is called before each query gets the zones, from when answering is true: the start, which signs
	// them, gets them too.
	zones     func()
	answering atomic.Bool
	stopped   func() error
	closing   func() error
	// Errors of the methods, when not nil.
	received, items, commit error
}

func (d *fakeDatabase) unwrap() database { return d.database }

func (d *fakeDatabase) Received(ctx context.Context) (map[store.ServerID]uint64, error) {
	if d.received != nil {
		return nil, d.received
	}
	return d.database.Received(ctx)
}

func (d *fakeDatabase) Items(ctx context.Context, q store.Query) ([]store.Item, error) {
	if d.items != nil {
		return nil, d.items
	}
	return d.database.Items(ctx, q)
}

func (d *fakeDatabase) Commit(ctx context.Context, e store.Edit) (store.Result, error) {
	if d.commit != nil {
		return store.Result{}, d.commit
	}
	return d.database.Commit(ctx, e)
}

func (d *fakeDatabase) CommitRRsets(ctx context.Context, author string, source store.Source, dry bool, edits []store.RRsetEdit, allowed func(context.Context) error, checkPTR func(ctx context.Context, revZone, ptrName dns.Name) error, opts ...store.RRsetCommitOptions) (store.Result, error) {
	if !dry && d.commit != nil {
		return store.Result{}, d.commit
	}
	return d.database.CommitRRsets(ctx, author, source, dry, edits, allowed, checkPTR, opts...)
}

func (d *fakeDatabase) Zones() *dns.Zones {
	if d.zones != nil && d.answering.Load() {
		d.zones()
	}
	return d.database.Zones()
}

func (d *fakeDatabase) ServedSnapshot() store.ServedSnapshot {
	if d.zones != nil && d.answering.Load() {
		d.zones()
	}
	return d.database.ServedSnapshot()
}

func (d *fakeDatabase) WritesStopped() error {
	if d.stopped != nil {
		return d.stopped()
	}
	return d.database.WritesStopped()
}

func (d *fakeDatabase) Close() error {
	err := d.database.Close()
	if d.closing != nil {
		err = errors.Join(err, d.closing())
	}
	return err
}

// use makes serve use d over its real database.
func (d *fakeDatabase) use(e *testEnv) {
	open := e.sys.openStore
	e.sys.openStore = func(ctx context.Context, dir string) (database, error) {
		db, err := open(ctx, dir)
		if err != nil {
			return nil, err
		}
		d.database = db
		return d, nil
	}
}

// TestServeStopFinishesAnswers asks for something over UDP and TCP, and stops the server while
// the answers are being made: the clients still get them whole, no new connection is accepted
// meanwhile, and the database closes only after that.
func TestServeStopFinishesAnswers(t *testing.T) {
	e := newTestEnv(t, map[string]string{"UDNS_LOG_SERVICE": "stdout"})
	seedZone(t, e.vars["UDNS_DATA_DIR"])
	entered, release := make(chan struct{}, 2), make(chan struct{})
	var mu sync.Mutex
	var events []string
	event := func(what string) {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, what)
	}
	db := &fakeDatabase{
		zones:   func() { entered <- struct{}{}; <-release; event("answer") },
		closing: func() error { event("close"); return nil },
	}
	db.use(e)
	_, done := startServe(t, e)
	db.answering.Store(true)
	addr := e.dnsAddrs[0]
	udp, tcp := dialDNS(t, "udp", addr), dialDNS(t, "tcp", addr)
	must(t, udp.send(query(t, 1, testHost, dns.TypeA)))
	must(t, tcp.send(query(t, 2, "big."+testZone, dns.TypeTXT)))
	for range 2 {
		received(t, entered, "a query")
	}

	e.signal(syscall.SIGTERM)
	waitFor(t, startTimeout, "the TCP port to be closed", func() bool {
		var d net.Dialer
		c, err := d.DialContext(t.Context(), "tcp", addr.String())
		if err == nil {
			_ = c.Close()
		}
		return err != nil
	})
	close(release)
	msg, err := udp.receive()
	must(t, err)
	if got := describe(t, msg); got != "NOERROR 192.0.2.1" {
		t.Errorf("answer over UDP: %s", got)
	}
	msg, err = tcp.receive()
	must(t, err)
	if got := describe(t, msg); !strings.HasPrefix(got, "NOERROR \"000") || len(got) < 28000 {
		t.Errorf("answer over TCP of %d bytes: %.100s", len(got), got)
	}
	if code := waitExit(t, done); code != exitOK {
		t.Errorf("exit code %d, stderr %q", code, e.stderr.String())
	}
	if want := []string{"answer", "answer", "close"}; !slices.Equal(events, want) {
		t.Errorf("events %q, want %q", events, want)
	}
	if hasRecord(t, e.stdout.String(), "a service did not finish its answers in time, and was closed") {
		t.Errorf("stdout:\n%s", e.stdout.String())
	}
}

// TestStopNotReadyFirst checks that the server says that it is not ready before it stops
// receiving.
func TestStopNotReadyFirst(t *testing.T) {
	s := &server{}
	s.health.SetReady(true)
	ready := true
	s.listeners = []listener{{"test", func(context.Context) error {
		ready = s.health.Ready()
		return nil
	}}}
	s.stop(t.Context())
	if ready {
		t.Error("the server was still ready when the services stopped")
	}
}

// TestServeStopLimits stops the server with an answer that never ends and a database that never
// closes: each one has its own limit, and the process ends in time, with the logs.
func TestServeStopLimits(t *testing.T) {
	e := newTestEnv(t, map[string]string{"UDNS_LOG_SERVICE": "stdout"})
	entered, release := make(chan struct{}, 1), make(chan struct{})
	defer close(release)
	db := &fakeDatabase{
		zones:   func() { entered <- struct{}{}; <-release },
		closing: func() error { <-release; return nil },
	}
	db.use(e)
	_, done := startServe(t, e)
	db.answering.Store(true)
	must(t, dialDNS(t, "udp", e.dnsAddrs[0]).send(query(t, 1, testHost, dns.TypeA)))
	received(t, entered, "a query")
	begin := time.Now()
	stopServe(t, e, done)
	elapsed := time.Since(begin)
	t.Logf("shutdown took %v", elapsed)
	if least := listenersTimeout + databaseTimeout; elapsed < least {
		t.Errorf("shutdown took %v, less than %v", elapsed, least)
	}
	out := e.stdout.String()
	if r := record(t, out, "a service did not finish its answers in time, and was closed"); r == nil || r["service"] != "DNS service" {
		t.Errorf("record of the DNS service: %v", r)
	}
	for _, msg := range []string{"the database did not close in time; the next start recovers it", "stopped"} {
		if !hasRecord(t, out, msg) {
			t.Errorf("no record %q:\n%s", msg, out)
		}
	}
}

// TestShutdownLimitsFit checks that all the limits of a shutdown, one after the other, end
// before the watchdog, and the watchdog before the 10 seconds of specs/016.
func TestShutdownLimitsFit(t *testing.T) {
	const destinations = 200 * time.Millisecond // for the stuck destinations of the logs to give up
	if sum := listenersTimeout + databaseTimeout + flushLimit + destinations + stderrWait; sum >= shutdownLimit {
		t.Errorf("the limits add up to %v, and the watchdog ends the process after %v", sum, shutdownLimit)
	}
	if shutdownLimit+watchdogWait >= 10*time.Second {
		t.Errorf("the watchdog ends the process after %v", shutdownLimit+watchdogWait)
	}
}

// TestServeCloseError checks that a database that does not close well is in the log.
func TestServeCloseError(t *testing.T) {
	e := newTestEnv(t, map[string]string{"UDNS_LOG_SERVICE": "stdout"})
	(&fakeDatabase{closing: func() error { return errors.New("disk I/O error") }}).use(e)
	_, done := startServe(t, e)
	stopServe(t, e, done)
	if r := record(t, e.stdout.String(), "the database was not closed well; the next start recovers it"); r == nil ||
		r["error"] != "disk I/O error" {
		t.Errorf("record %v in\n%s", r, e.stdout.String())
	}
}

// TestServeWritesStopped checks that a database that stops taking changes is in the log, once,
// in /readyz and in the metrics, and that the queries go on.
func TestServeWritesStopped(t *testing.T) {
	e := newTestEnv(t, map[string]string{"UDNS_LOG_SERVICE": "stdout"})
	seedZone(t, e.vars["UDNS_DATA_DIR"])
	var mu sync.Mutex
	var stopped error
	asked := 0
	(&fakeDatabase{stopped: func() error {
		mu.Lock()
		defer mu.Unlock()
		asked++
		return stopped
	}}).use(e)
	addr, done := startServe(t, e)
	waitFor(t, startTimeout, "the first look at the database", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return asked > 0
	})
	if code, body, err := httpGet(t, "http://"+addr+"/readyz"); err != nil || code != 200 || body != "ready\n" {
		t.Errorf("/readyz before: %d %q %v", code, body, err)
	}

	mu.Lock()
	stopped = fmt.Errorf("%w; the cause was: disk I/O error", store.ErrWritesStopped)
	mu.Unlock()
	const msg = "the database stopped taking changes; DNS queries are still answered; check the disk and restart the server"
	if r := waitRecord(t, e.stdout.String, msg); r["level"] != "error" ||
		r["error"] != "the database accepts no writes until the server restarts; the cause was: disk I/O error" {
		t.Errorf("record %v", r)
	}
	if code, body, err := httpGet(t, "http://"+addr+"/readyz"); err != nil || code != 200 ||
		!strings.HasPrefix(body, "ready\nwrites stopped: ") {
		t.Errorf("/readyz: %d %q %v", code, body, err)
	}
	if _, body, err := httpGet(t, "http://"+addr+"/metrics"); err != nil ||
		!strings.Contains(body, "\nudns_database_writes_stopped 1\n") || !strings.Contains(body, "\nudns_ready 1\n") {
		t.Errorf("metrics: %v\n%s", err, body)
	}
	if code := e.run("healthcheck"); code != exitOK {
		t.Errorf("healthcheck: exit code %d", code)
	}
	if got := ask(t, "udp", e.dnsAddrs[0], testHost); got != "NOERROR 192.0.2.1" {
		t.Errorf("answer %s", got)
	}
	time.Sleep(2 * writesCheckInterval) // a window for a second record, which must not come
	stopServe(t, e, done)
	if n := strings.Count(e.stdout.String(), `"msg":"`+msg+`"`); n != 1 {
		t.Errorf("%d records, want 1", n)
	}
}

// failingListener is a listener whose Accept fails for good once fail is closed.
type failingListener struct {
	net.Listener
	fail chan struct{}
}

func (l failingListener) Accept() (net.Conn, error) {
	<-l.fail
	return nil, &net.OpError{Op: "accept", Net: "tcp", Addr: l.Addr(), Err: syscall.ENOMEM}
}

// TestServeMetricsFailure checks that the DNS service goes on when the metrics endpoint stops by
// itself (specs/001, RF-02).
func TestServeMetricsFailure(t *testing.T) {
	e := newTestEnv(t, map[string]string{"UDNS_LOG_SERVICE": "stdout"})
	e.listenAnywhere()
	listen, fail := e.sys.listen, make(chan struct{})
	e.sys.listen = func(ctx context.Context, network, address string) (net.Listener, error) {
		ln, err := listen(ctx, network, address)
		return failingListener{ln, fail}, err
	}
	_, done := startServe(t, e)
	close(fail)
	if r := waitRecord(t, e.stdout.String, "the metrics endpoint stopped; restart the server to have it back"); r["level"] != "error" ||
		r["error"] != "accept tcp: "+syscall.ENOMEM.Error() {
		t.Errorf("record %v", r)
	}
	if got := ask(t, "tcp", e.dnsAddrs[0], testHost); got != "REFUSED" {
		t.Errorf("answer %s", got)
	}
	stopServe(t, e, done)
}

// TestServeNotReadyBeforeZones checks that /readyz answers while the zones are read, and says
// that the server is not ready until they are there and the DNS port is open.
func TestServeNotReadyBeforeZones(t *testing.T) {
	e := newTestEnv(t, nil)
	e.listenAnywhere()
	listen, address := e.sys.listen, make(chan string, 1)
	e.sys.listen = func(ctx context.Context, network, addr string) (net.Listener, error) {
		ln, err := listen(ctx, network, addr)
		if err == nil {
			address <- ln.Addr().String()
		}
		return ln, err
	}
	wantNotReady := func(url, when string) {
		if code, body, err := httpGet(t, url+"/readyz"); err != nil || code != 503 || body != "not ready\n" {
			t.Errorf("/readyz %s: %d %q %v", when, code, body, err)
		}
		if code, _, err := httpGet(t, url+"/healthz"); err != nil || code != 200 {
			t.Errorf("/healthz %s: %d %v", when, code, err)
		}
	}
	url := ""
	open, listenDNS := e.sys.openStore, e.sys.listenDNS
	e.sys.openStore = func(ctx context.Context, dir string) (database, error) {
		url = "http://" + <-address
		wantNotReady(url, "before the zones are read")
		return open(ctx, dir)
	}
	e.sys.listenDNS = func(ctx context.Context, o dnsserver.Options) (*dnsserver.Listener, error) {
		wantNotReady(url, "before the DNS port is open")
		return listenDNS(ctx, o)
	}
	_, done := startServe(t, e)
	if code, _, err := httpGet(t, url+"/readyz"); err != nil || code != 200 {
		t.Errorf("/readyz after the start: %d %v", code, err)
	}
	stopServe(t, e, done)
}

// TestServeStopWhileOpening requests the shutdown before the database opens, and again before the
// DNS service does: the start was only interrupted, so the exit code is 0, nothing stays open, and the
// next start finds the database good.
func TestServeStopWhileOpening(t *testing.T) {
	for _, at := range []string{"database", "DNS service"} {
		t.Run(at, func(t *testing.T) {
			e := newTestEnv(t, map[string]string{"UDNS_LOG_SERVICE": "stdout"})
			open, listenDNS := e.sys.openStore, e.sys.listenDNS
			stop := func(ctx context.Context) {
				e.signal(syscall.SIGTERM)
				<-ctx.Done()
			}
			e.sys.openStore = func(ctx context.Context, dir string) (database, error) {
				if at == "database" {
					stop(ctx)
				}
				return open(ctx, dir)
			}
			e.sys.listenDNS = func(ctx context.Context, o dnsserver.Options) (*dnsserver.Listener, error) {
				stop(ctx)
				return listenDNS(ctx, o)
			}
			if code := e.runWithin("serve"); code != exitOK || e.stderr.String() != "" {
				t.Errorf("exit code %d, stderr %q", code, e.stderr.String())
			}
			out := e.stdout.String()
			if hasRecord(t, out, "started") || !hasRecord(t, out, "stopped") {
				t.Errorf("stdout:\n%s", out)
			}
			if (e.dnsAddrs == nil) != (at == "database") {
				t.Errorf("DNS addresses %v", e.dnsAddrs)
			}

			e.sys.openStore, e.sys.listenDNS = open, listenDNS
			e.retry()
			_, done := startServe(t, e)
			stopServe(t, e, done)
		})
	}
}

// TestServeStopStuckOpening requests the shutdown while the database is opening on a disk that
// does not answer: the watchdog still ends the process.
func TestServeStopStuckOpening(t *testing.T) {
	e := newTestEnv(t, nil)
	e.sys.shutdownLimit = time.Millisecond
	release := make(chan struct{})
	open := e.sys.openStore
	e.sys.openStore = func(ctx context.Context, dir string) (database, error) {
		e.signal(syscall.SIGTERM)
		<-release
		return open(ctx, dir)
	}
	done := make(chan int, 1)
	go func() { done <- e.run("serve") }()
	waitFor(t, startTimeout, "the watchdog", func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		return len(e.exits) > 0 && e.exits[0] == exitFailure
	})
	close(release)
	waitExit(t, done)
	if !strings.Contains(e.stderr.String(), "shutdown took longer than 1ms; exiting now\n") {
		t.Errorf("stderr %q", e.stderr.String())
	}
}

// stuckListener is a listener whose Close does not return until release is closed, whatever limit the server has.
type stuckListener struct {
	net.Listener
	release <-chan struct{}
}

func (l stuckListener) Close() error {
	<-l.release
	return l.Listener.Close()
}

// TestServeStopStuckListener stops a server that is up with a service that takes no notice of its limit to stop: the watchdog
// ends the process.
func TestServeStopStuckListener(t *testing.T) {
	e := newTestEnv(t, nil)
	e.listenAnywhere()
	e.sys.shutdownLimit = time.Millisecond
	release := make(chan struct{})
	var releaseOnce sync.Once
	closeRelease := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(closeRelease)
	listen := e.sys.listen
	e.sys.listen = func(ctx context.Context, network, address string) (net.Listener, error) {
		ln, err := listen(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return stuckListener{ln, release}, nil
	}
	_, done := startServe(t, e)
	e.signal(syscall.SIGTERM)
	waitFor(t, startTimeout, "the watchdog", func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		return len(e.exits) > 0 && e.exits[0] == exitFailure
	})
	closeRelease()
	waitExit(t, done) // here, the exit of the watchdog does not end the process
	if want := "udns-server serve: shutdown took longer than 1ms; exiting now\n"; !strings.Contains(e.stderr.String(), want) {
		t.Errorf("stderr %q, want it with %q", e.stderr.String(), want)
	}
}

// TestServeOpenFailures checks the starts that fail in the database or in the DNS service: the
// exit code is 1, the standard error and the log say the reason and the key to look at, never
// the value of the key (D-0053), and everything that had started is closed.
func TestServeOpenFailures(t *testing.T) {
	// take occupies a port of 127.0.0.1 over one transport and returns the address,
	// avoiding the port used by avoid (such as UDNS_METRICS_LISTEN) so config validation
	// does not reject the test setup as a service port collision.
	// For "tcp", it also probes udp4 so the chosen port is free on UDP and the DNS
	// listener fails specifically on TCP bind rather than an unrelated UDP port clash.
	take := func(t *testing.T, network, avoid string) string {
		t.Helper()
		var avoidPort string
		if avoid != "" {
			var err error
			_, avoidPort, err = net.SplitHostPort(avoid)
			must(t, err)
		}
		samePort := func(addr string) bool {
			if avoidPort == "" {
				return false
			}
			_, port, err := net.SplitHostPort(addr)
			must(t, err)
			return port == avoidPort
		}
		var lc net.ListenConfig
		var rejected []io.Closer
		defer func() {
			for _, c := range rejected {
				_ = c.Close()
			}
		}()
		const maxAttempts = 32
		if network == "udp" {
			for range maxAttempts {
				c, err := lc.ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
				must(t, err)
				if samePort(c.LocalAddr().String()) {
					rejected = append(rejected, c)
					continue
				}
				t.Cleanup(func() { _ = c.Close() })
				return c.LocalAddr().String()
			}
			t.Fatalf("no udp4 port distinct from %q after %d attempts", avoid, maxAttempts)
			return ""
		}
		for range maxAttempts {
			ln, err := lc.Listen(t.Context(), "tcp4", "127.0.0.1:0")
			must(t, err)
			if samePort(ln.Addr().String()) {
				rejected = append(rejected, ln)
				continue
			}
			pc, err := lc.ListenPacket(t.Context(), "udp4", ln.Addr().String())
			if err == nil {
				t.Cleanup(func() { _ = ln.Close() })
				must(t, pc.Close())
				return ln.Addr().String()
			}
			rejected = append(rejected, ln)
			if !errors.Is(err, syscall.EADDRINUSE) {
				must(t, err)
			}
		}
		t.Fatalf("no port busy on tcp4, free on udp4 and distinct from %q after %d attempts", avoid, maxAttempts)
		return ""
	}
	const database, service = "cannot open the database: data_dir: ", "cannot start the DNS service: dns.listen: "
	for _, tt := range []struct {
		name  string
		setup func(t *testing.T, e *testEnv)
		want  string
	}{
		{"UDP port in use", func(t *testing.T, e *testEnv) {
			e.vars["UDNS_DNS_LISTEN"] = take(t, "udp", e.vars["UDNS_METRICS_LISTEN"])
		},
			service + "listen udp4: bind: address already in use"},
		{"TCP port in use", func(t *testing.T, e *testEnv) {
			e.vars["UDNS_DNS_LISTEN"] = take(t, "tcp", e.vars["UDNS_METRICS_LISTEN"])
		},
			service + "listen tcp4: bind: address already in use"},
		{"address of another machine", func(_ *testing.T, e *testEnv) { e.vars["UDNS_DNS_LISTEN"] = "192.0.2.77:5353" },
			service + "listen udp4: bind: "},
		{"damaged database", func(t *testing.T, e *testEnv) {
			seedZone(t, e.vars["UDNS_DATA_DIR"])
			path := filepath.Join(e.vars["UDNS_DATA_DIR"], "udns.db")
			info, err := os.Stat(path)
			must(t, err)
			writeFile(t, path, "SQLite format 3\x00"+strings.Repeat("\xff", int(info.Size())-16))
		}, "the database is damaged"},
		{"not a database", func(t *testing.T, e *testEnv) {
			writeFile(t, filepath.Join(e.vars["UDNS_DATA_DIR"], "udns.db"), strings.Repeat("some other file\n", 1000))
		}, "the database is damaged"},
		{"wrong master key", func(t *testing.T, e *testEnv) {
			seedZone(t, e.vars["UDNS_DATA_DIR"])
			writeFile(t, filepath.Join(e.vars["UDNS_DATA_DIR"], "master.key"), strings.Repeat("ab", 32)+"\n")
		}, database + "the master key is not the one of this database: "},
		{"missing master key", func(t *testing.T, e *testEnv) {
			seedZone(t, e.vars["UDNS_DATA_DIR"])
			must(t, os.Remove(filepath.Join(e.vars["UDNS_DATA_DIR"], "master.key")))
		}, database + "the master key is missing: "},
		{"another server", func(t *testing.T, e *testEnv) {
			db, err := store.Open(t.Context(), e.vars["UDNS_DATA_DIR"])
			must(t, err)
			t.Cleanup(func() { _ = db.Close() })
		}, database + "the data folder is in use by another udns-server process"},
		{"data folder is a file", func(t *testing.T, e *testEnv) {
			e.vars["UDNS_LOG_FILE_DIR"] = t.TempDir()
			e.vars["UDNS_DATA_DIR"] = filepath.Join(t.TempDir(), "file")
			writeFile(t, e.vars["UDNS_DATA_DIR"], "")
		}, database + "create the folder: "},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEnv(t, map[string]string{"UDNS_LOG_SERVICE": "stdout"})
			tt.setup(t, e)
			if e.vars["UDNS_DNS_LISTEN"] != "" {
				e.dnsAddress = ""
			}
			if code := e.runWithin("serve"); code != exitFailure {
				t.Errorf("exit code %d", code)
			}
			stderr, out := e.stderr.String(), e.stdout.String()
			if !strings.HasPrefix(stderr, "udns-server serve: cannot ") || !strings.Contains(stderr, tt.want) ||
				strings.Count(stderr, "\n") != 1 {
				t.Errorf("stderr %q, want it with %q", stderr, tt.want)
			}
			for _, key := range []string{"UDNS_DATA_DIR", "UDNS_DNS_LISTEN", "UDNS_METRICS_LISTEN"} {
				if v := e.vars[key]; v != "" && strings.Contains(stderr+out, v) {
					t.Errorf("the value of %s is in the output:\n%s%s", key, stderr, out)
				}
			}
			failure, reason, _ := strings.Cut(strings.TrimPrefix(strings.TrimSpace(stderr), "udns-server serve: "), ": ")
			if r := record(t, out, failure); r == nil || r["level"] != "error" || r["error"] != reason {
				t.Errorf("record of %q: %v, want the error %q", failure, r, reason)
			}
			for _, msg := range []string{"started", "stopping", "stopped"} {
				if hasRecord(t, out, msg) {
					t.Errorf("record %q in\n%s", msg, out)
				}
			}
			if _, _, err := httpGet(t, "http://"+e.vars["UDNS_METRICS_LISTEN"]+"/healthz"); err == nil {
				t.Error("the metrics endpoint is still open")
			}
			if strings.HasPrefix(tt.want, service) { // the database was open, and the folder is free again
				db, err := store.Open(t.Context(), e.vars["UDNS_DATA_DIR"])
				must(t, err)
				must(t, db.Close())
			}
		})
	}
}

// TestServeDatabaseWarnings checks that what the database found at the start is in the log.
func TestServeDatabaseWarnings(t *testing.T) {
	e := newTestEnv(t, map[string]string{"UDNS_LOG_SERVICE": "stdout"})
	seedZone(t, e.vars["UDNS_DATA_DIR"])
	must(t, os.Chmod(filepath.Join(e.vars["UDNS_DATA_DIR"], "udns.db"), 0o644))
	_, done := startServe(t, e)
	if r := waitRecord(t, e.stdout.String, "database warning"); r["level"] != "warn" ||
		r["warning"] != "udns.db could be read by other users; its mode is now 0600" {
		t.Errorf("record %v", r)
	}
	stopServe(t, e, done)
}

// TestReason checks that the values of the configuration are not in the reason of a failure.
func TestReason(t *testing.T) {
	dir := t.TempDir()
	s := &server{cfg: &config.Config{DataDir: dir}}
	address := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 7), Port: 53}
	for _, tt := range []struct {
		err  error
		want string
	}{
		{errors.New("no value"), "no value"},
		{&net.OpError{Op: "listen", Net: "tcp4", Addr: address, Err: os.NewSyscallError("bind", syscall.EACCES)},
			"listen tcp4: bind: permission denied"},
		{&net.OpError{Op: "listen", Net: "tcp", Err: &net.DNSError{Err: "no such host", Name: "ns1.test", Server: "192.0.2.1:53"}},
			"listen tcp: lookup: no such host"},
		{fmt.Errorf("listening address: %w", &net.DNSError{Err: "no such host", Name: "ns1.test"}),
			"listening address: lookup: no such host"},
		{&net.OpError{Op: "listen", Net: "tcp", Err: &net.AddrError{Err: "no suitable address", Addr: "ns1.test"}},
			"listen tcp: no suitable address"},
		{fmt.Errorf("data folder %s: open the folder: %w", dir, &fs.PathError{Op: "open", Path: dir, Err: syscall.EACCES}),
			"open the folder: open: permission denied"},
		{fmt.Errorf("data folder %s: open a file: %w", dir, &fs.PathError{Op: "openat", Path: "udns.db", Err: syscall.EACCES}),
			"open a file: openat udns.db: permission denied"},
		{&os.LinkError{Op: "rename", Old: filepath.Join(dir, ".udns-http-1", "s"), New: filepath.Join(dir, "http.sock"), Err: syscall.EACCES},
			"rename: permission denied"},
	} {
		if got := s.reason(tt.err); got != tt.want {
			t.Errorf("reason of %q: %q, want %q", tt.err, got, tt.want)
		}
	}
}

// TestServeSigns checks that a zone with DNSSEC has its signatures from the first answer, and that the
// metrics count it.
func TestServeSigns(t *testing.T) {
	e := newTestEnv(t, nil)
	seedZone(t, e.vars["UDNS_DATA_DIR"])
	db, err := store.Open(t.Context(), e.vars["UDNS_DATA_DIR"])
	must(t, err)
	zone := store.ZoneKey(dnsName(t, testZone))
	state, err := db.DNSSEC(zone)
	must(t, err)
	key, err := dnssec.GenerateKey()
	must(t, err)
	_, err = db.ChangeDNSSEC(t.Context(), store.DNSSECChange{Author: "test", Source: store.SourceCLI, Zone: zone, Base: state.Version,
		Action: store.EnableDNSSEC, NewKey: store.NewDNSSECKey{Algorithm: dnssec.Algorithm, PublicKey: key.Public().AppendData(nil), Private: key.Secret()}})
	must(t, err)
	must(t, db.Close())

	addr, done := startServe(t, e)
	if msg := ask(t, "udp", e.dnsAddrs[0], testHost); msg != "NOERROR 192.0.2.1" {
		t.Errorf("without DO: %s", msg)
	}
	c := dialDNS(t, "udp", e.dnsAddrs[0])
	msg := query(t, 1, testHost, dns.TypeA)
	msg[len(msg)-4] |= 0x80 // DO, in the OPT record, which is the last one and has no options
	must(t, c.send(msg))
	msg, err = c.receive()
	must(t, err)
	var m dns.Message
	must(t, m.Unpack(msg))
	var types []string
	for r := range m.Records(dns.SectionAnswer) {
		types = append(types, r.Type.String())
	}
	if !slices.Equal(types, []string{"A", "RRSIG"}) {
		t.Errorf("with DO: %q", types)
	}
	_, body, err := httpGet(t, "http://"+addr+"/metrics")
	must(t, err)
	if !strings.Contains(body, "\nudns_dnssec_zones{state=\"signed\"} 1\n") {
		t.Errorf("metrics:\n%s", body)
	}
	stopServe(t, e, done)
}
