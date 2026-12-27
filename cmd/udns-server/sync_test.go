package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/api"
	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/metrics"
	dnsserver "github.com/patrickbrandao/udns-server/internal/server"
	"github.com/patrickbrandao/udns-server/internal/store"
)

var (
	testSyncSecret1 = strings.Repeat("a", 64)
	testSyncSecret2 = strings.Repeat("b", 64)
)

const adminNewPass = "second correct horse battery"

func signInAndChangePassword(t *testing.T, c *apiClient) {
	t.Helper()
	if st := c.signIn("admin", adminPassword, nil); st != http.StatusOK {
		t.Fatalf("signIn status = %d", st)
	}
	if st, body := c.do(http.MethodPut, "/me/password", map[string]string{
		"current_password": adminPassword,
		"new_password":     adminNewPass,
	}, nil); st != http.StatusOK {
		t.Fatalf("change temporary password = %d %v", st, body)
	}
}

func createTestZone(t *testing.T, c *apiClient, name string) {
	t.Helper()
	st, body := c.do(http.MethodPost, "/zones", map[string]any{
		"names":       []string{name},
		"nameservers": []string{"ns1." + name + "."},
		"contact":     "hostmaster." + name + ".",
	}, nil)
	if st != http.StatusCreated {
		t.Fatalf("create zone %s: %d %v", name, st, body)
	}
}

func putTestRRset(t *testing.T, c *apiClient, zone, name, typ string, ttl int, records []string) {
	t.Helper()
	st, body := c.do(http.MethodPut, "/zones/"+zone+"/rrsets/"+name+"/"+typ, map[string]any{
		"ttl":     ttl,
		"records": records,
	}, map[string]string{"If-None-Match": "*"})
	if st != http.StatusOK && st != http.StatusCreated {
		t.Fatalf("put %s %s in %s: %d %v", name, typ, zone, st, body)
	}
}

type runningNode struct {
	env         *testEnv
	done        <-chan int
	metricsAddr string
	httpAddr    string
	syncAddr    string
	dnsAddr     netip.AddrPort
}

func startSyncNode(t *testing.T, vars map[string]string, args ...string) *runningNode {
	t.Helper()
	e := newTestEnv(t, vars)
	metricsAddr, done := startServe(t, e, args...)
	started := waitRecord(t, e.stdout.String, "started")
	n := &runningNode{
		env:         e,
		done:        done,
		metricsAddr: metricsAddr,
		httpAddr:    fmt.Sprint(started["http"]),
		syncAddr:    fmt.Sprint(started["sync"]),
		dnsAddr:     e.dnsAddrs[0],
	}
	t.Cleanup(func() {
		stopServe(t, e, done)
	})
	return n
}

func (n *runningNode) api(t *testing.T) *apiClient {
	t.Helper()
	return &apiClient{t: t, base: "http://" + n.httpAddr, client: &http.Client{Timeout: 5 * time.Second}}
}

func (n *runningNode) metricsText(t *testing.T) string {
	t.Helper()
	code, body, err := httpGet(t, "http://"+n.metricsAddr+"/metrics")
	must(t, err)
	if code != http.StatusOK {
		t.Fatalf("/metrics status = %d", code)
	}
	return body
}

type tsigClient struct {
	name      dns.Name
	algorithm dns.TSIGAlgorithm
	secret    []byte
}

func (c tsigClient) sign(t *testing.T, msg []byte, at time.Time) []byte {
	t.Helper()
	hashFn := func() hash.Hash {
		if c.algorithm == dns.TSIGHMACSHA512 {
			return sha512.New()
		}
		return sha256.New()
	}
	algName, err := dns.ParseName(c.algorithm.String())
	must(t, err)
	sec := uint64(max(at.Unix(), 0))
	id := binary.BigEndian.Uint16(msg[:2])
	fudge := uint16(300)

	h := hmac.New(hashFn, c.secret)
	h.Write(msg)
	var vars []byte
	vars = c.name.Lower().AppendWire(vars)
	vars = binary.BigEndian.AppendUint16(vars, uint16(dns.ClassANY))
	vars = binary.BigEndian.AppendUint32(vars, 0)
	vars = algName.Lower().AppendWire(vars)
	vars = binary.BigEndian.AppendUint16(vars, uint16((sec>>32)&0xffff))
	vars = binary.BigEndian.AppendUint32(vars, uint32(sec&0xffffffff))
	vars = binary.BigEndian.AppendUint16(vars, fudge)
	vars = binary.BigEndian.AppendUint16(vars, 0) // error
	vars = binary.BigEndian.AppendUint16(vars, 0) // other len
	h.Write(vars)
	mac := h.Sum(nil)

	var data []byte
	data = algName.AppendWire(data)
	data = binary.BigEndian.AppendUint16(data, uint16((sec>>32)&0xffff))
	data = binary.BigEndian.AppendUint32(data, uint32(sec&0xffffffff))
	data = binary.BigEndian.AppendUint16(data, fudge)
	data = binary.BigEndian.AppendUint16(data, uint16(len(mac)&0xffff))
	data = append(data, mac...)
	data = binary.BigEndian.AppendUint16(data, id)
	data = binary.BigEndian.AppendUint16(data, 0)
	data = binary.BigEndian.AppendUint16(data, 0)

	out, err := dns.AppendRecord(bytes.Clone(msg), dns.Record{
		Name: c.name, Type: dns.TypeTSIG, Class: dns.ClassANY, TTL: 0, Data: data,
	})
	must(t, err)
	return out
}

// askRecord sends a DNS query for name and type qtype (optionally signed with key) over UDP or TCP
// and returns the unpacked response message.
func askRecord(t *testing.T, network string, addr netip.AddrPort, qname string, qtype dns.Type, key *tsigClient, do bool) dns.Message {
	t.Helper()
	name, err := dns.ParseName(qname)
	must(t, err)
	var b dns.Builder
	b.Reset(make([]byte, dns.MaxMessageLen), dns.Header{ID: 0x1234})
	must(t, b.AddQuestion(dns.Question{Name: name, Type: qtype, Class: dns.ClassIN}))
	if do {
		must(t, b.SetEDNS(dns.EDNS{UDPSize: 1232, DO: true}))
	}
	wire, err := b.Finish()
	must(t, err)
	if key != nil {
		wire = key.sign(t, wire, time.Now())
	}
	raw := exchangeDNS(t, network, addr, wire)
	var resp dns.Message
	must(t, resp.Unpack(raw))
	return resp
}

// askA sends a DNS A query and formats the response as "RCODE [ip...]", closing the connection immediately.
func askA(t *testing.T, network string, addr netip.AddrPort, qname string) string {
	t.Helper()
	resp := askRecord(t, network, addr, qname, dns.TypeA, nil, false)
	text := resp.Header.RCode.String()
	for r := range resp.Records(dns.SectionAnswer) {
		text += " " + string(dns.AppendData(nil, r.Type, r.Data))
	}
	return text
}

// sendUpdate builds and sends a DNS UPDATE message (RFC 2136) over UDP or TCP and returns the
// unpacked response message.
func sendUpdate(t *testing.T, network string, addr netip.AddrPort, id uint16, zoneName string, updates []dns.Record, key *tsigClient) dns.Message {
	t.Helper()
	zone, err := dns.ParseName(zoneName)
	must(t, err)
	var b dns.Builder
	b.Reset(make([]byte, dns.MaxMessageLen), dns.Header{ID: id, Opcode: dns.OpcodeUpdate})
	must(t, b.AddQuestion(dns.Question{Name: zone, Type: dns.TypeSOA, Class: dns.ClassIN}))
	for _, rec := range updates {
		must(t, b.AddRecord(dns.SectionAuthority, rec))
	}
	wire, err := b.Finish()
	must(t, err)
	if key != nil {
		wire = key.sign(t, wire, time.Now())
	}
	raw := exchangeDNS(t, network, addr, wire)
	var resp dns.Message
	must(t, resp.Unpack(raw))
	return resp
}

func exchangeDNS(t *testing.T, network string, addr netip.AddrPort, wire []byte) []byte {
	t.Helper()
	var d net.Dialer
	c, err := d.DialContext(t.Context(), network, addr.String())
	must(t, err)
	defer func() { _ = c.Close() }()
	must(t, c.SetDeadline(time.Now().Add(5*time.Second)))
	if network == "tcp" {
		frame := append(binary.BigEndian.AppendUint16(nil, uint16(len(wire)&0xffff)), wire...)
		_, err = c.Write(frame)
		must(t, err)
		var hdr [2]byte
		_, err = c.Read(hdr[:])
		must(t, err)
		n := int(hdr[0])<<8 | int(hdr[1])
		out := make([]byte, n)
		for got := 0; got < n; {
			k, rerr := c.Read(out[got:])
			must(t, rerr)
			got += k
		}
		return out
	}
	_, err = c.Write(wire)
	must(t, err)
	out := make([]byte, 4096)
	n, err := c.Read(out)
	must(t, err)
	return out[:n]
}

// TestServeSyncRealCluster verifies two real udns-server instances forming a group:
// ns1 creates a new group, ns2 joins via initial snapshot copy (exiting waiting state),
// API edits propagate in both directions, DNSSEC zones are served signed on both nodes,
// and /metrics, /status and /servers reflect live synchronization state.
func TestServeSyncRealCluster(t *testing.T) {
	ns1 := startSyncNode(t, map[string]string{
		"UDNS_SERVER_NAME":       "ns1.sync.test",
		"UDNS_LOG_SERVICE":       "stdout",
		"UDNS_HTTP_LISTEN":       anyPort,
		"UDNS_SYNC_NEW_GROUP":    "true",
		"UDNS_SYNC_GROUP_SECRET": testSyncSecret1,
		"UDNS_ADMIN_USERNAME":    "admin",
		"UDNS_ADMIN_PASSWORD":    adminPassword,
	})
	if ns1.syncAddr == "" {
		t.Fatal("ns1 did not report sync address in started log")
	}

	c1 := ns1.api(t)
	signInAndChangePassword(t, c1)
	createTestZone(t, c1, "sync.example")
	putTestRRset(t, c1, "sync.example", "www", "A", 60, []string{"192.0.2.10"})

	ns2 := startSyncNode(t, map[string]string{
		"UDNS_SERVER_NAME":       "ns2.sync.test",
		"UDNS_LOG_SERVICE":       "stdout",
		"UDNS_HTTP_LISTEN":       anyOtherPort,
		"UDNS_SYNC_NEW_GROUP":    "false",
		"UDNS_SYNC_PEERS":        ns1.syncAddr,
		"UDNS_SYNC_GROUP_SECRET": testSyncSecret1,
	})

	// ns2 must complete the first copy and become ready.
	waitRecord(t, ns2.env.stdout.String, "the first copy of the data of the group is complete")
	waitFor(t, startTimeout, "ns2 ready and answering synced record", func() bool {
		code, _, err := httpGet(t, "http://"+ns2.metricsAddr+"/readyz")
		if err != nil || code != http.StatusOK {
			return false
		}
		return askA(t, "tcp", ns2.dnsAddr, "www.sync.example") == "NOERROR 192.0.2.10"
	})
	if got := askA(t, "udp", ns2.dnsAddr, "www.sync.example"); got != "NOERROR 192.0.2.10" {
		t.Fatalf("ns2 UDP answer = %q, want NOERROR 192.0.2.10", got)
	}

	// Both nodes must report synchronized state in /metrics and /api/v1/status & /api/v1/servers.
	for name, node := range map[string]*runningNode{"ns1": ns1, "ns2": ns2} {
		waitFor(t, startTimeout, name+" synchronized metrics", func() bool {
			m := node.metricsText(t)
			return strings.Contains(m, "\nudns_sync_state{state=\"synchronized\"} 1\n") &&
				strings.Contains(m, "\nudns_sync_peers 1\n") &&
				strings.Contains(m, "\nudns_sync_peers_connected 1\n")
		})
	}

	// Verify GET /status and GET /servers on ns1.
	st, statusBody := c1.do(http.MethodGet, "/status", nil, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /status = %d %v", st, statusBody)
	}
	if statusBody["state"] != "synchronized" || statusBody["peers_connected"] != float64(1) || statusBody["peers_total"] != float64(1) {
		t.Fatalf("unexpected /status = %v", statusBody)
	}
	st, serversBody := c1.do(http.MethodGet, "/servers", nil, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /servers = %d %v", st, serversBody)
	}
	items, _ := serversBody["items"].([]any)
	if len(items) != 2 {
		t.Fatalf("GET /servers returned %d servers, want 2: %v", len(items), serversBody)
	}

	// Sign in to ns2 with the administrator account synced from ns1, edit a record on ns2,
	// and verify propagation back to ns1.
	c2 := ns2.api(t)
	if st := c2.signIn("admin", adminNewPass, nil); st != http.StatusOK {
		t.Fatalf("ns2 signIn status = %d", st)
	}
	putTestRRset(t, c2, "sync.example", "api", "A", 60, []string{"192.0.2.20"})
	waitFor(t, startTimeout, "ns1 answering record created on ns2", func() bool {
		return askA(t, "tcp", ns1.dnsAddr, "api.sync.example") == "NOERROR 192.0.2.20"
	})
	if got := askA(t, "udp", ns1.dnsAddr, "api.sync.example"); got != "NOERROR 192.0.2.20" {
		t.Fatalf("ns1 UDP answer = %q, want NOERROR 192.0.2.20", got)
	}

	// Enable DNSSEC on ns1 and verify ns2 serves signed answers (verifying Signer + Group wiring).
	st, dnssecState := c1.do(http.MethodGet, "/zones/sync.example/dnssec", nil, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /zones/sync.example/dnssec: %d %v", st, dnssecState)
	}
	dnssecVer, _ := dnssecState["version"].(string)
	if st, body := c1.do(http.MethodPost, "/zones/sync.example/dnssec/enable", map[string]any{"denial": "nsec3"}, map[string]string{
		"If-Match": `"` + dnssecVer + `"`,
	}); st != http.StatusOK {
		t.Fatalf("enable DNSSEC on ns1: %d %v", st, body)
	}
	waitFor(t, startTimeout, "ns2 serving DNSSEC RRSIG", func() bool {
		resp := askRecord(t, "tcp", ns2.dnsAddr, "www.sync.example", dns.TypeA, nil, true)
		if resp.Header.RCode != dns.RCodeNoError {
			return false
		}
		for rr := range resp.Records(dns.SectionAnswer) {
			if rr.Type == dns.TypeRRSIG {
				return true
			}
		}
		return false
	})
}

// TestServeWaitingPartialDataRestart verifies that a server with sync.peers which restarted after
// receiving partial data (FirstCopyDone() == false) stays in the waiting state until the first
// copy finishes, and that firstCopyDone is idempotent (sync.Once).
func TestServeWaitingPartialDataRestart(t *testing.T) {
	dir := t.TempDir()
	// Populate the store with partial data without calling MarkFirstCopyDone.
	db, err := store.Open(t.Context(), dir)
	must(t, err)
	commitEdit(t, db, zoneItems(t)...)
	if db.FirstCopyDone() {
		t.Fatal("fresh store with partial commit unexpectedly has FirstCopyDone == true")
	}
	must(t, db.Close())

	e := newTestEnv(t, map[string]string{
		"UDNS_DATA_DIR":          dir,
		"UDNS_LOG_SERVICE":       "stdout",
		"UDNS_HTTP_LISTEN":       anyPort,
		"UDNS_SYNC_NEW_GROUP":    "false",
		"UDNS_SYNC_PEERS":        "192.0.2.1:2054",
		"UDNS_SYNC_GROUP_SECRET": testSyncSecret1,
	})
	var doneFn func()
	e.sys.waiting = func(fn func()) { doneFn = fn }

	metricsAddr, done := startServe(t, e)
	defer stopServe(t, e, done)
	started := waitRecord(t, e.stdout.String, "started")
	if doneFn == nil {
		t.Fatal("server with partial data and FirstCopyDone==false did not enter waiting state")
	}

	if got := ask(t, "udp", e.dnsAddrs[0], testHost); got != "SERVFAIL" {
		t.Fatalf("DNS answer while waiting with partial data = %q, want SERVFAIL", got)
	}
	if code, _, err := httpGet(t, "http://"+metricsAddr+"/readyz"); err != nil || code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz = %d (%v), want 503", code, err)
	}
	ac := &apiClient{t: t, base: "http://" + fmt.Sprint(started["http"]), client: &http.Client{Timeout: 5 * time.Second}}
	if st, body := ac.do(http.MethodPost, "/session", map[string]string{"username": "nobody", "password": adminPassword}, nil); st != http.StatusServiceUnavailable || body["code"] != "not_ready" {
		t.Fatalf("API while waiting = %d %v, want 503 not_ready", st, body)
	}

	// Call firstCopyDone twice: sync.Once must log completion once and end the waiting state.
	doneFn()
	doneFn()
	waitRecord(t, e.stdout.String, "the first copy of the data of the group is complete")
	if n := strings.Count(e.stdout.String(), "the first copy of the data of the group is complete"); n != 1 {
		t.Fatalf("firstCopyDone logged %d times, want 1", n)
	}
	if got := ask(t, "udp", e.dnsAddrs[0], testHost); got != "NOERROR 192.0.2.1" {
		t.Fatalf("DNS answer after firstCopyDone = %q, want NOERROR 192.0.2.1", got)
	}
	if code, _, err := httpGet(t, "http://"+metricsAddr+"/readyz"); err != nil || code != http.StatusOK {
		t.Fatalf("/readyz after firstCopyDone = %d (%v), want 200", code, err)
	}
}

// TestServeReloadSyncSecrets verifies zero-downtime secret rotation via SIGHUP across two live
// nodes (specs/008:44-50, 153) without leaking secrets or requiring a restart.
func TestServeReloadSyncSecrets(t *testing.T) {
	newFileEnv := func(t *testing.T, cfgPath string) (*testEnv, string, <-chan int, map[string]any) {
		t.Helper()
		e := newTestEnv(t, nil)
		// Keep only metrics listen in env; everything else comes from cfgPath so SIGHUP reloads it.
		e.vars = map[string]string{
			"UDNS_METRICS_LISTEN": e.vars["UDNS_METRICS_LISTEN"],
		}
		metricsAddr, done := startServe(t, e, "--config", cfgPath)
		started := waitRecord(t, e.stdout.String, "started")
		t.Cleanup(func() { stopServe(t, e, done) })
		return e, metricsAddr, done, started
	}

	cfgDir := t.TempDir()
	cfg1 := filepath.Join(cfgDir, "ns1.yaml")
	cfg2 := filepath.Join(cfgDir, "ns2.yaml")
	data1, data2 := t.TempDir(), t.TempDir()

	writeCfg := func(path, name, dataDir, peer string, newGroup bool, secret, prev string) {
		var b strings.Builder
		fmt.Fprintf(&b, "server:\n  name: %s\ndata_dir: %s\nhttp:\n  listen: %q\n", name, dataDir, anyPort)
		fmt.Fprintf(&b, "sync:\n  listen: %q\n  new_group: %v\n  group_secret: %q\n", anySyncPort, newGroup, secret)
		if prev != "" {
			fmt.Fprintf(&b, "  group_secret_previous: %q\n", prev)
		}
		if peer != "" {
			fmt.Fprintf(&b, "  peers:\n    - %q\n", peer)
		}
		if newGroup {
			fmt.Fprintf(&b, "admin:\n  username: admin\n  password: %q\n", adminPassword)
		}
		b.WriteString("log:\n  service: [stdout]\n")
		writeFile(t, path, b.String())
	}

	writeCfg(cfg1, "ns1.rot.test", data1, "", true, testSyncSecret1, "")
	e1, m1, _, s1 := newFileEnv(t, cfg1)
	sync1 := fmt.Sprint(s1["sync"])
	if sync1 == "" || sync1 == "<nil>" {
		t.Fatal("ns1 did not report sync address in started log")
	}

	writeCfg(cfg2, "ns2.rot.test", data2, sync1, false, testSyncSecret1, "")
	e2, m2, _, _ := newFileEnv(t, cfg2)
	waitRecord(t, e2.stdout.String, "the first copy of the data of the group is complete")

	c1 := &apiClient{t: t, base: "http://" + fmt.Sprint(s1["http"]), client: &http.Client{Timeout: 5 * time.Second}}
	signInAndChangePassword(t, c1)
	createTestZone(t, c1, "rot.example")

	// Step 1: set new secret + previous secret on both nodes via SIGHUP.
	writeCfg(cfg1, "ns1.rot.test", data1, "", true, testSyncSecret2, testSyncSecret1)
	e1.signal(syscall.SIGHUP)
	waitRecord(t, e1.stdout.String, "sync group secrets reloaded")

	writeCfg(cfg2, "ns2.rot.test", data2, sync1, false, testSyncSecret2, testSyncSecret1)
	e2.signal(syscall.SIGHUP)
	waitRecord(t, e2.stdout.String, "sync group secrets reloaded")

	// Step 2: remove previous secret on both nodes via SIGHUP.
	writeCfg(cfg1, "ns1.rot.test", data1, "", true, testSyncSecret2, "")
	e1.signal(syscall.SIGHUP)
	waitFor(t, startTimeout, "ns1 second secret reload", func() bool {
		return strings.Count(e1.stdout.String(), "sync group secrets reloaded") >= 2
	})

	writeCfg(cfg2, "ns2.rot.test", data2, sync1, false, testSyncSecret2, "")
	e2.signal(syscall.SIGHUP)
	waitFor(t, startTimeout, "ns2 second secret reload", func() bool {
		return strings.Count(e2.stdout.String(), "sync group secrets reloaded") >= 2
	})

	// Neither secret value may appear in the logs, and no restart warning should be emitted for sync secrets.
	for name, out := range map[string]string{"ns1": e1.stdout.String(), "ns2": e2.stdout.String()} {
		if strings.Contains(out, testSyncSecret1) || strings.Contains(out, testSyncSecret2) {
			t.Fatalf("%s leaked a group secret in logs", name)
		}
		if strings.Contains(out, "configuration changes need a restart") {
			t.Fatalf("%s unexpectedly reported restart needed:\n%s", name, out)
		}
	}

	// Verify both nodes remain synchronized within 5s and propagate a new record under secret2.
	waitFor(t, 5*time.Second, "synchronized after rotation", func() bool {
		_, b1, err1 := httpGet(t, "http://"+m1+"/metrics")
		_, b2, err2 := httpGet(t, "http://"+m2+"/metrics")
		return err1 == nil && err2 == nil &&
			strings.Contains(b1, "\nudns_sync_state{state=\"synchronized\"} 1\n") &&
			strings.Contains(b2, "\nudns_sync_state{state=\"synchronized\"} 1\n")
	})

	putTestRRset(t, c1, "rot.example", "after", "A", 60, []string{"192.0.2.99"})
	waitFor(t, 5*time.Second, "ns2 answering record after secret rotation", func() bool {
		return askA(t, "tcp", e2.dnsAddrs[0], "after.rot.example") == "NOERROR 192.0.2.99"
	})
	if got := askA(t, "udp", e2.dnsAddrs[0], "after.rot.example"); got != "NOERROR 192.0.2.99" {
		t.Fatalf("ns2 UDP answer after rotation = %q, want NOERROR 192.0.2.99", got)
	}

	// Prove secret2 is truly active on ns1 by joining a new node ns3 configured only with testSyncSecret2.
	cfg3 := filepath.Join(cfgDir, "ns3.yaml")
	writeCfg(cfg3, "ns3.rot.test", t.TempDir(), sync1, false, testSyncSecret2, "")
	e3, _, _, _ := newFileEnv(t, cfg3)
	waitFor(t, 5*time.Second, "ns3 completing first copy using rotated secret2", func() bool {
		return strings.Contains(e3.stdout.String(), "the first copy of the data of the group is complete") &&
			askA(t, "tcp", e3.dnsAddrs[0], "after.rot.example") == "NOERROR 192.0.2.99"
	})
}

// TestServeDNSUpdateAndTSIG verifies DNS UPDATE with TSIG, TSIG-signed QUERY, ACME key restriction,
// key deletion enforcement and propagation of updates across synced servers.
func TestServeDNSUpdateAndTSIG(t *testing.T) {
	ns1 := startSyncNode(t, map[string]string{
		"UDNS_SERVER_NAME":       "ns1.tsig.test",
		"UDNS_LOG_SERVICE":       "stdout",
		"UDNS_HTTP_LISTEN":       anyPort,
		"UDNS_SYNC_NEW_GROUP":    "true",
		"UDNS_SYNC_GROUP_SECRET": testSyncSecret1,
		"UDNS_ADMIN_USERNAME":    "admin",
		"UDNS_ADMIN_PASSWORD":    adminPassword,
	})
	ns2 := startSyncNode(t, map[string]string{
		"UDNS_SERVER_NAME":       "ns2.tsig.test",
		"UDNS_LOG_SERVICE":       "stdout",
		"UDNS_HTTP_LISTEN":       anyOtherPort,
		"UDNS_SYNC_NEW_GROUP":    "false",
		"UDNS_SYNC_PEERS":        ns1.syncAddr,
		"UDNS_SYNC_GROUP_SECRET": testSyncSecret1,
	})
	waitRecord(t, ns2.env.stdout.String, "the first copy of the data of the group is complete")

	c1 := ns1.api(t)
	signInAndChangePassword(t, c1)
	createTestZone(t, c1, "acme.example")

	// Create ACME-restricted HMAC-SHA256 TSIG key and general HMAC-SHA512 TSIG key.
	createKey := func(payload map[string]any) (id, version string, key *tsigClient) {
		t.Helper()
		st, body := c1.do(http.MethodPost, "/zones/acme.example/tsig-keys", payload, nil)
		if st != http.StatusCreated {
			t.Fatalf("create TSIG key: %d %v", st, body)
		}
		meta, ok := body["tsig_key"].(map[string]any)
		if !ok {
			t.Fatalf("missing tsig_key in response: %v", body)
		}
		secretStr, _ := body["secret"].(string)
		rawSecret, err := base64.StdEncoding.DecodeString(secretStr)
		must(t, err)
		algStr, _ := meta["algorithm"].(string)
		alg, err := dns.ParseTSIGAlgorithm(algStr)
		must(t, err)
		keyNameStr, _ := meta["key_name"].(string)
		kname, err := dns.ParseName(keyNameStr)
		must(t, err)
		idStr, _ := meta["id"].(string)
		verStr, _ := meta["version"].(string)
		return idStr, verStr, &tsigClient{name: kname, algorithm: alg, secret: rawSecret}
	}

	acmeID, acmeVer, acmeKey := createKey(map[string]any{
		"name":       "certbot",
		"algorithm":  "hmac-sha256",
		"acme_only":  true,
		"acme_name":  "app.acme.example",
		"expires_at": nil,
	})
	_, _, opsKey := createKey(map[string]any{
		"name":       "ops",
		"algorithm":  "hmac-sha512",
		"acme_only":  false,
		"acme_name":  nil,
		"expires_at": nil,
	})

	challengeName, err := dns.ParseName("_acme-challenge.app.acme.example.")
	must(t, err)
	otherName, err := dns.ParseName("www.acme.example.")
	must(t, err)
	opsName, err := dns.ParseName("ops.acme.example.")
	must(t, err)

	txtRec := dns.Record{Name: challengeName, Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: []byte("\x09token-123")}
	aOther := dns.Record{Name: otherName, Type: dns.TypeA, Class: dns.ClassIN, TTL: 60, Data: []byte{192, 0, 2, 55}}
	aOps := dns.Record{Name: opsName, Type: dns.TypeA, Class: dns.ClassIN, TTL: 60, Data: []byte{192, 0, 2, 77}}

	// 1. UPDATE without TSIG -> REFUSED.
	if resp := sendUpdate(t, "udp", ns1.dnsAddr, 1, "acme.example.", []dns.Record{txtRec}, nil); resp.Header.RCode != dns.RCodeRefused {
		t.Fatalf("unsigned UPDATE rcode = %v, want REFUSED", resp.Header.RCode)
	}

	// 2. UPDATE with unknown TSIG key -> NOTAUTH.
	unknownName, _ := dns.ParseName("unknown.acme.example.")
	unknownKey := &tsigClient{name: unknownName, algorithm: dns.TSIGHMACSHA256, secret: make([]byte, 32)}
	if resp := sendUpdate(t, "udp", ns1.dnsAddr, 2, "acme.example.", []dns.Record{txtRec}, unknownKey); resp.Header.RCode != dns.RCodeNotAuth {
		t.Fatalf("unknown TSIG UPDATE rcode = %v, want NOTAUTH", resp.Header.RCode)
	}

	// 3. TSIG-signed QUERY -> NOERROR with TSIG on response.
	qresp := askRecord(t, "udp", ns1.dnsAddr, "acme.example.", dns.TypeSOA, acmeKey, false)
	if qresp.Header.RCode != dns.RCodeNoError || !qresp.HasTSIG() {
		t.Fatalf("TSIG-signed QUERY rcode=%v hasTSIG=%v, want NOERROR + TSIG", qresp.Header.RCode, qresp.HasTSIG())
	}

	// 4. ACME-restricted key cannot modify records outside _acme-challenge.app.acme.example.
	if resp := sendUpdate(t, "tcp", ns1.dnsAddr, 3, "acme.example.", []dns.Record{aOther}, acmeKey); resp.Header.RCode != dns.RCodeRefused {
		t.Fatalf("ACME key out-of-scope UPDATE rcode = %v, want REFUSED", resp.Header.RCode)
	}

	// 5. ACME-restricted key adds TXT at _acme-challenge.app.acme.example -> NOERROR and syncs to ns2.
	if resp := sendUpdate(t, "tcp", ns1.dnsAddr, 4, "acme.example.", []dns.Record{txtRec}, acmeKey); resp.Header.RCode != dns.RCodeNoError || !resp.HasTSIG() {
		t.Fatalf("ACME TXT UPDATE rcode=%v hasTSIG=%v, want NOERROR + TSIG", resp.Header.RCode, resp.HasTSIG())
	}
	waitFor(t, startTimeout, "ns2 answering ACME TXT from DNS UPDATE", func() bool {
		resp := askRecord(t, "tcp", ns2.dnsAddr, "_acme-challenge.app.acme.example.", dns.TypeTXT, nil, false)
		if resp.Header.RCode != dns.RCodeNoError {
			return false
		}
		for rr := range resp.Records(dns.SectionAnswer) {
			if rr.Type == dns.TypeTXT && string(rr.Data) == "\x09token-123" {
				return true
			}
		}
		return false
	})

	// 6. General HMAC-SHA512 key adds A record on ns2 directly (multi-master UPDATE) and syncs to ns1.
	var seqID uint16 = 10
	waitFor(t, startTimeout, "ns2 accepting ops TSIG UPDATE", func() bool {
		seqID++
		resp := sendUpdate(t, "tcp", ns2.dnsAddr, seqID, "acme.example.", []dns.Record{aOps}, opsKey)
		return resp.Header.RCode == dns.RCodeNoError
	})
	waitFor(t, startTimeout, "ns1 answering A record added via UPDATE on ns2", func() bool {
		return askA(t, "tcp", ns1.dnsAddr, "ops.acme.example") == "NOERROR 192.0.2.77"
	})

	// 7. Delete ACME key via API -> subsequent UPDATE with that key is rejected with NOTAUTH.
	if st, body := c1.do(http.MethodDelete, "/zones/acme.example/tsig-keys/"+acmeID, nil, map[string]string{"If-Match": `"` + acmeVer + `"`}); st != http.StatusNoContent {
		t.Fatalf("delete TSIG key = %d %v", st, body)
	}
	if resp := sendUpdate(t, "udp", ns1.dnsAddr, 50, "acme.example.", []dns.Record{txtRec}, acmeKey); resp.Header.RCode != dns.RCodeNotAuth {
		t.Fatalf("deleted TSIG key UPDATE rcode = %v, want NOTAUTH", resp.Header.RCode)
	}
}

// TestReloadSyncAndTSIGLookupEdgeCases covers unit edge cases of reloadSync, sync listen errors,
// unwrapStore and tsigKeyLookup.
func TestReloadSyncAndTSIGLookupEdgeCases(t *testing.T) {
	logger, err := ulog.New(ulog.Options{})
	must(t, err)
	defer func() { must(t, logger.Shutdown(context.Background())) }()

	// reloadSync when sync is off (standalone): adding secrets requires restart.
	standalone := &server{logger: logger}
	next := &config.Config{}
	if got := standalone.reloadSync(next); len(got) != 0 {
		t.Fatalf("standalone no secret: %v", got)
	}
	next.Sync.GroupSecret = config.NewSecret(testSyncSecret1)
	next.Sync.GroupSecretPrevious = config.NewSecret(testSyncSecret2)
	if got := strings.Join(standalone.reloadSync(next), ","); got != "sync.group_secret,sync.group_secret_previous" {
		t.Fatalf("standalone adding secrets: %q", got)
	}

	// Sync listen port already in use fails cleanly with sync.listen error.
	var lc net.ListenConfig
	busy, err := lc.Listen(t.Context(), "tcp4", "127.0.0.1:0")
	must(t, err)
	defer func() { _ = busy.Close() }()
	eBusy := newTestEnv(t, map[string]string{
		"UDNS_SYNC_NEW_GROUP":    "true",
		"UDNS_SYNC_LISTEN":       busy.Addr().String(),
		"UDNS_SYNC_GROUP_SECRET": testSyncSecret1,
	})
	if code := eBusy.run("serve"); code != exitFailure {
		t.Fatalf("busy sync.listen exit code = %d, want %d", code, exitFailure)
	}
	if !strings.Contains(eBusy.stderr.String(), "cannot start the sync service: sync.listen:") {
		t.Fatalf("stderr = %q, want sync.listen error", eBusy.stderr.String())
	}

	// unwrapStore on nil and nested wrapper.
	if unwrapStore(nil) != nil {
		t.Fatal("unwrapStore(nil) != nil")
	}
	st, err := store.Open(t.Context(), t.TempDir())
	must(t, err)
	defer func() { must(t, st.Close()) }()
	if got := unwrapStore(&fakeDatabase{database: st}); got != st {
		t.Fatal("unwrapStore did not unwrap fakeDatabase")
	}

	// Seed zone + account + valid/malformed/expired/missing-private TSIG keys in store.
	zone, _ := dns.ParseName(testZone)
	past := time.Now().Add(-time.Hour).UTC()
	validData, err := json.Marshal(api.TSIGKeyData{Name: "valid", Algorithm: "hmac-sha256"})
	must(t, err)
	expiredData, err := json.Marshal(api.TSIGKeyData{Name: "expired", Algorithm: "hmac-sha256", ExpiresAt: &past})
	must(t, err)
	badAlgData, err := json.Marshal(api.TSIGKeyData{Name: "badalg", Algorithm: "hmac-md5"})
	must(t, err)
	badACMEData, err := json.Marshal(api.TSIGKeyData{Name: "badacme", Algorithm: "hmac-sha256", ACMEOnly: true, ACMEName: "outside.other."})
	must(t, err)
	noPrivData, err := json.Marshal(api.TSIGKeyData{Name: "nopriv", Algorithm: "hmac-sha256"})
	must(t, err)
	dupData, err := json.Marshal(api.TSIGKeyData{Name: "dup", Algorithm: "hmac-sha256"})
	must(t, err)
	dupExpExpiredData, err := json.Marshal(api.TSIGKeyData{Name: "dupexp", Algorithm: "hmac-sha256", ExpiresAt: &past})
	must(t, err)
	dupExpValidData, err := json.Marshal(api.TSIGKeyData{Name: "dupexp", Algorithm: "hmac-sha256"})
	must(t, err)

	secret32 := make([]byte, 32)
	items := append(zoneItems(t),
		store.EditItem{Key: store.Key{Kind: store.KindAccount, Account: "alice"}, Value: store.Value{Data: []byte(`{"active":true,"administrator":true}`)}},
		store.EditItem{Key: store.Key{Kind: store.KindTSIGKey, Zone: zone, Account: "alice", ID: "v1"}, Value: store.Value{Data: validData}, Private: secret32},
		store.EditItem{Key: store.Key{Kind: store.KindTSIGKey, Zone: zone, Account: "alice", ID: "e1"}, Value: store.Value{Data: expiredData}, Private: secret32},
		store.EditItem{Key: store.Key{Kind: store.KindTSIGKey, Zone: zone, Account: "alice", ID: "b1"}, Value: store.Value{Data: badAlgData}, Private: secret32},
		store.EditItem{Key: store.Key{Kind: store.KindTSIGKey, Zone: zone, Account: "alice", ID: "a1"}, Value: store.Value{Data: badACMEData}, Private: secret32},
		// Partition-duplicate names where an invalid/expired item sorts before a valid item.
		store.EditItem{Key: store.Key{Kind: store.KindTSIGKey, Zone: zone, Account: "alice", ID: "d2"}, Value: store.Value{Data: dupData}, Private: secret32},
		store.EditItem{Key: store.Key{Kind: store.KindTSIGKey, Zone: zone, Account: "alice", ID: "x1"}, Value: store.Value{Data: dupExpExpiredData}, Private: secret32},
		store.EditItem{Key: store.Key{Kind: store.KindTSIGKey, Zone: zone, Account: "alice", ID: "x2"}, Value: store.Value{Data: dupExpValidData}, Private: secret32},
	)
	seedVer := commitEdit(t, st, items...)

	// Apply a remote batch containing TSIG keys with PrivateOmitted=true so PrivateMissing==true
	// is exercised both standalone ("nopriv") and ahead of a valid duplicate ("dup").
	remoteID := st.ServerID() + 1
	if remoteID == 0 {
		remoteID = 1
	}
	_, err = st.Apply(t.Context(), store.Batch{
		BatchInfo: store.BatchInfo{
			Origin:  remoteID,
			Seq:     1,
			Version: store.Version{Time: seedVer.Time + 1, Server: remoteID},
			Author:  "remote",
			Source:  store.SourceAPI,
			Time:    time.Now().UTC().Truncate(time.Millisecond),
		},
		Changes: []store.Change{
			{
				Key:            store.Key{Kind: store.KindTSIGKey, Zone: zone, Account: "alice", ID: "p1"},
				Op:             store.OpPut,
				Value:          store.Value{Data: noPrivData},
				Created:        store.Creations{Zone: seedVer, Account: seedVer},
				PrivateOmitted: true,
			},
			{
				Key:            store.Key{Kind: store.KindTSIGKey, Zone: zone, Account: "alice", ID: "d1"},
				Op:             store.OpPut,
				Value:          store.Value{Data: dupData},
				Created:        store.Creations{Zone: seedVer, Account: seedVer},
				PrivateOmitted: true,
			},
		},
	})
	must(t, err)

	// Confirm the stored ordering so the duplicate-name tests genuinely exercise continuing past
	// the invalid entry rather than hitting the valid entry first.
	storedKeys, err := st.Items(t.Context(), store.Query{Kind: store.KindTSIGKey, Zone: &zone})
	must(t, err)
	pos := make(map[string]int, len(storedKeys))
	missingByID := make(map[string]bool, len(storedKeys))
	for i, it := range storedKeys {
		pos[it.Key.ID] = i
		missingByID[it.Key.ID] = it.PrivateMissing
	}
	if !missingByID["p1"] || !missingByID["d1"] {
		t.Fatalf("expected p1 and d1 to have PrivateMissing==true: %v", missingByID)
	}
	if pos["d1"] >= pos["d2"] || pos["x1"] >= pos["x2"] {
		t.Fatalf("expected invalid duplicates to precede valid ones in store.Items order: %v", pos)
	}

	// Waiting guard must reject even a valid persisted TSIG key, and accept it once waiting ends.
	var h metrics.Health
	h.SetWaiting(true)
	lookup := newTSIGKeyLookup(st, nil, &h, time.Now, logger)
	must(t, lookup.Start(t.Context()))
	defer func() { must(t, lookup.Stop(context.Background())) }()
	validName, _ := dns.ParseName("valid." + testZone)
	if _, ok := lookup.LookupTSIGKey(validName); ok {
		t.Fatal("LookupTSIGKey succeeded for valid key while waiting")
	}
	h.SetWaiting(false)
	if got, ok := lookup.LookupTSIGKey(validName); !ok || got.ID != "v1" {
		t.Fatalf("LookupTSIGKey(valid) after waiting ended = (%+v, %v), want ID v1, true", got, ok)
	}

	short, _ := dns.ParseName("com.")
	if _, ok := lookup.LookupTSIGKey(short); ok {
		t.Fatal("LookupTSIGKey succeeded on single-label name")
	}

	for _, name := range []string{"expired." + testZone, "badalg." + testZone, "badacme." + testZone, "nopriv." + testZone, "missing." + testZone} {
		n, _ := dns.ParseName(name)
		if _, ok := lookup.LookupTSIGKey(n); ok {
			t.Errorf("LookupTSIGKey(%s) = true, want false", name)
		}
	}

	// Duplicate names after a partition: LookupTSIGKey must continue past PrivateMissing or expired
	// items and return the valid key.
	dupName, _ := dns.ParseName("dup." + testZone)
	if got, ok := lookup.LookupTSIGKey(dupName); !ok || got.ID != "d2" {
		t.Fatalf("LookupTSIGKey(dup) = (%+v, %v), want ID d2, true", got, ok)
	}
	dupExpName, _ := dns.ParseName("dupexp." + testZone)
	if got, ok := lookup.LookupTSIGKey(dupExpName); !ok || got.ID != "x2" {
		t.Fatalf("LookupTSIGKey(dupexp) = (%+v, %v), want ID x2, true", got, ok)
	}
}

// TestServeDNSSECSignerGroupWiring proves that serve passes the live sync engine as
// SignerOptions.Group to the DNSSEC Signer (parts.go). With a registered peer disconnected,
// wait_zone_ttl stays blocked beyond the local 1s zone TTL because Group.Served returns 0;
// once the peer reconnects, signs the zone and confirms it, the transition advances to publish_ds.
func TestServeDNSSECSignerGroupWiring(t *testing.T) {
	const groupZone = "group.example."
	dir1 := t.TempDir()
	dir2 := t.TempDir()

	// Seed a zone with 1-second TTLs so the local wait_zone_ttl expires quickly and the only
	// thing holding back publish_ds is Group.Served from the peer.
	st1, err := store.Open(t.Context(), dir1)
	must(t, err)
	zoneName := dnsName(t, groupZone)
	soaSet, err := dns.ParseRRset(zoneName, dns.TypeSOA, 1, []string{"ns1.group.example. hostmaster.group.example. 1 7200 600 3600000 1"}, zoneName)
	must(t, err)
	nsSet, err := dns.ParseRRset(zoneName, dns.TypeNS, 1, []string{"ns1.group.example."}, zoneName)
	must(t, err)
	aSet, err := dns.ParseRRset(dnsName(t, "www."+groupZone), dns.TypeA, 1, []string{"192.0.2.42"}, zoneName)
	must(t, err)
	commitEdit(t, st1,
		store.EditItem{Key: store.ZoneKey(zoneName), Value: store.Value{Data: json.RawMessage(`{}`)}},
		store.EditItem{Key: store.RRsetKey(zoneName, soaSet.Name, dns.TypeSOA), Value: store.Value{RRset: &soaSet}},
		store.EditItem{Key: store.RRsetKey(zoneName, nsSet.Name, dns.TypeNS), Value: store.Value{RRset: &nsSet}},
		store.EditItem{Key: store.RRsetKey(zoneName, aSet.Name, dns.TypeA), Value: store.Value{RRset: &aSet}},
	)
	must(t, st1.MarkFirstCopyDone(t.Context()))
	must(t, st1.Close())

	ns1 := startSyncNode(t, map[string]string{
		"UDNS_DATA_DIR":          dir1,
		"UDNS_SERVER_NAME":       "ns1.group.test",
		"UDNS_LOG_SERVICE":       "stdout",
		"UDNS_HTTP_LISTEN":       anyPort,
		"UDNS_SYNC_NEW_GROUP":    "true",
		"UDNS_SYNC_GROUP_SECRET": testSyncSecret1,
		"UDNS_ADMIN_USERNAME":    "admin",
		"UDNS_ADMIN_PASSWORD":    adminPassword,
	})

	startNode2 := func() (*testEnv, <-chan int) {
		t.Helper()
		e := newTestEnv(t, map[string]string{
			"UDNS_DATA_DIR":          dir2,
			"UDNS_SERVER_NAME":       "ns2.group.test",
			"UDNS_LOG_SERVICE":       "stdout",
			"UDNS_HTTP_LISTEN":       anyOtherPort,
			"UDNS_SYNC_NEW_GROUP":    "false",
			"UDNS_SYNC_PEERS":        ns1.syncAddr,
			"UDNS_SYNC_GROUP_SECRET": testSyncSecret1,
		})
		_, done := startServe(t, e)
		waitRecord(t, e.stdout.String, "started")
		return e, done
	}

	c1 := ns1.api(t)
	signInAndChangePassword(t, c1)

	// Join ns2 and wait until ns1 has persisted ns2's server registration (GET /servers has 2
	// entries) so ns2 remains a registered peer in ns1 after disconnecting, then stop ns2.
	e2, done2 := startNode2()
	waitRecord(t, e2.stdout.String, "the first copy of the data of the group is complete")
	waitFor(t, startTimeout, "ns1 registers ns2 and sees it synchronized", func() bool {
		m := ns1.metricsText(t)
		if !strings.Contains(m, "\nudns_sync_peers 1\n") ||
			!strings.Contains(m, "\nudns_sync_peers_connected 1\n") ||
			!strings.Contains(m, "\nudns_sync_state{state=\"synchronized\"} 1\n") {
			return false
		}
		code, body := c1.do(http.MethodGet, "/servers", nil, nil)
		if code != http.StatusOK {
			return false
		}
		items, _ := body["items"].([]any)
		return len(items) == 2
	})
	stopServe(t, e2, done2)
	waitFor(t, startTimeout, "ns1 sees ns2 disconnected", func() bool {
		m := ns1.metricsText(t)
		return strings.Contains(m, "\nudns_sync_peers 1\n") &&
			strings.Contains(m, "\nudns_sync_peers_connected 0\n")
	})

	// Enable DNSSEC on ns1 while ns2 is offline.
	st, state := c1.do(http.MethodGet, "/zones/group.example/dnssec", nil, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /zones/group.example/dnssec: %d %v", st, state)
	}
	ver, _ := state["version"].(string)
	st, enabled := c1.do(http.MethodPost, "/zones/group.example/dnssec/enable", map[string]any{"denial": "nsec3"}, map[string]string{
		"If-Match": `"` + ver + `"`,
	})
	if st != http.StatusOK {
		t.Fatalf("enable DNSSEC on ns1: %d %v", st, enabled)
	}

	// Wait past the 1-second local zone TTL while ns2 remains offline: with SignerOptions.Group
	// wired to s.sync, Group.Served returns 0 and the zone MUST remain in wait_zone_ttl (and
	// refuse confirm-ds with 409 dnssec_waiting).
	time.Sleep(1500 * time.Millisecond)
	st, blocked := c1.do(http.MethodGet, "/zones/group.example/dnssec", nil, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /zones/group.example/dnssec while peer offline: %d %v", st, blocked)
	}
	if blocked["next_step"] != "wait_zone_ttl" {
		t.Fatalf("next_step while peer offline after local TTL = %v, want wait_zone_ttl (full body: %v)", blocked["next_step"], blocked)
	}
	if ds, _ := blocked["ds"].([]any); len(ds) != 0 {
		t.Fatalf("DS exposed while peer offline = %v, want empty", ds)
	}
	blockedVer, _ := blocked["version"].(string)
	if st, body := c1.do(http.MethodPost, "/zones/group.example/dnssec/confirm-ds", map[string]any{}, map[string]string{
		"If-Match": `"` + blockedVer + `"`,
	}); st != http.StatusConflict || body["code"] != "dnssec_waiting" {
		t.Fatalf("confirm-ds while peer offline = %d %v, want 409 dnssec_waiting", st, body)
	}

	// Restart ns2 so it reconnects, receives and signs the zone, and confirms via sync have.Served.
	// Once ns2 has served the key for the 1s zone TTL, ns1 must advance to publish_ds and expose DS.
	e2Again, done2Again := startNode2()
	defer stopServe(t, e2Again, done2Again)
	waitFor(t, startTimeout, "ns1 advances to publish_ds after peer confirms", func() bool {
		code, body := c1.do(http.MethodGet, "/zones/group.example/dnssec", nil, nil)
		if code != http.StatusOK {
			return false
		}
		ds, _ := body["ds"].([]any)
		return body["next_step"] == "publish_ds" && len(ds) > 0
	})
}

type countingTSIGDatabase struct {
	database
	itemsCalls   atomic.Int64
	privateCalls atomic.Int64
}

func (c *countingTSIGDatabase) unwrap() database { return c.database }

func (c *countingTSIGDatabase) Items(ctx context.Context, q store.Query) ([]store.Item, error) {
	c.itemsCalls.Add(1)
	return c.database.Items(ctx, q)
}

func (c *countingTSIGDatabase) Private(ctx context.Context, k store.Key) (store.Private, error) {
	c.privateCalls.Add(1)
	return c.database.Private(ctx, k)
}

// TestTSIGKeyCacheZeroDBReadsAndDynamicUpdates proves that LookupTSIGKey performs zero SQLite
// reads (specs/001 RF-03), reflects dynamic creation/update/expiration/deletion/restore/firstCopy,
// and keeps UpdateHandler authorization enforced inside the write transaction.
func TestTSIGKeyCacheZeroDBReadsAndDynamicUpdates(t *testing.T) {
	logger, err := ulog.New(ulog.Options{})
	must(t, err)
	defer func() { must(t, logger.Shutdown(context.Background())) }()

	st, err := store.Open(t.Context(), t.TempDir())
	must(t, err)

	zone, _ := dns.ParseName(testZone)
	var clockMu sync.Mutex
	now := time.Now().UTC().Truncate(time.Second)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	setNow := func(v time.Time) {
		clockMu.Lock()
		now = v
		clockMu.Unlock()
	}

	expSoon := now.Add(10 * time.Second)
	k1Data, err := json.Marshal(api.TSIGKeyData{Name: "alpha", Algorithm: "hmac-sha256"})
	must(t, err)
	dupExp1Data, err := json.Marshal(api.TSIGKeyData{Name: "dupexp", Algorithm: "hmac-sha256", ExpiresAt: &expSoon})
	must(t, err)
	dupExp2Data, err := json.Marshal(api.TSIGKeyData{Name: "dupexp", Algorithm: "hmac-sha256"})
	must(t, err)

	secretA := bytes.Repeat([]byte{0x11}, 32)
	secretB := bytes.Repeat([]byte{0x22}, 32)

	commitEdit(t, st, append(zoneItems(t),
		store.EditItem{Key: store.Key{Kind: store.KindAccount, Account: "alice"}, Value: store.Value{Data: []byte(`{"active":true,"administrator":true}`)}},
		store.EditItem{Key: store.Key{Kind: store.KindTSIGKey, Zone: zone, Account: "alice", ID: "a1"}, Value: store.Value{Data: k1Data}, Private: secretA},
		store.EditItem{Key: store.Key{Kind: store.KindTSIGKey, Zone: zone, Account: "alice", ID: "x1"}, Value: store.Value{Data: dupExp1Data}, Private: secretA},
		store.EditItem{Key: store.Key{Kind: store.KindTSIGKey, Zone: zone, Account: "alice", ID: "x2"}, Value: store.Value{Data: dupExp2Data}, Private: secretB},
	)...)

	counted := &countingTSIGDatabase{database: st}
	var h metrics.Health
	srv := &server{db: &trackedDatabase{database: counted, onChange: nil}, logger: logger}
	srv.db = &trackedDatabase{database: counted, edits: &srv.edits, onChange: srv.onStoreChange}

	var watchRefreshes atomic.Int64
	lookup := newTSIGKeyLookup(srv.db, nil, &h, nowFn, logger)
	lookup.onWatchRefresh = func() { watchRefreshes.Add(1) }
	must(t, lookup.Start(t.Context()))
	defer func() { must(t, lookup.Stop(context.Background())) }()
	srv.tsigKeys.Store(lookup)

	// 1. Reset counters after Start and prove LookupTSIGKey performs ZERO DB calls.
	counted.itemsCalls.Store(0)
	counted.privateCalls.Store(0)

	alphaName, _ := dns.ParseName("ALPHA." + testZone)
	dupExpName, _ := dns.ParseName("dupexp." + testZone)
	missingName, _ := dns.ParseName("missing." + testZone)

	for range 20 {
		if got, ok := lookup.LookupTSIGKey(alphaName); !ok || got.ID != "a1" {
			t.Fatalf("LookupTSIGKey(alpha) = (%+v, %v), want a1", got, ok)
		}
		if got, ok := lookup.LookupTSIGKey(dupExpName); !ok || got.ID != "x1" {
			t.Fatalf("LookupTSIGKey(dupexp before expiry) = (%+v, %v), want x1", got, ok)
		}
		if _, ok := lookup.LookupTSIGKey(missingName); ok {
			t.Fatal("LookupTSIGKey(missing) = true, want false")
		}
	}
	if counted.itemsCalls.Load() != 0 || counted.privateCalls.Load() != 0 {
		t.Fatalf("LookupTSIGKey touched SQLite: items=%d private=%d, want 0/0",
			counted.itemsCalls.Load(), counted.privateCalls.Load())
	}

	// 2. Dynamic clock expiration without any DB write: x1 expires and lookup falls through to x2 with 0 DB calls.
	setNow(expSoon.Add(time.Second))
	if got, ok := lookup.LookupTSIGKey(dupExpName); !ok || got.ID != "x2" {
		t.Fatalf("LookupTSIGKey(dupexp after expiry) = (%+v, %v), want x2", got, ok)
	}
	if counted.itemsCalls.Load() != 0 || counted.privateCalls.Load() != 0 {
		t.Fatalf("expired-key fallthrough touched SQLite: items=%d private=%d, want 0/0",
			counted.itemsCalls.Load(), counted.privateCalls.Load())
	}

	// 3. Dynamic creation, update and deletion through the store refresh the cache automatically.
	betaData, err := json.Marshal(api.TSIGKeyData{Name: "beta", Algorithm: "hmac-sha256"})
	must(t, err)
	betaKey := store.Key{Kind: store.KindTSIGKey, Zone: zone, Account: "alice", ID: "b1"}
	beforeWatch := watchRefreshes.Load()
	createRes, err := srv.db.Commit(t.Context(), store.Edit{
		Author: "alice",
		Source: store.SourceAPI,
		Items:  []store.EditItem{{Key: betaKey, Value: store.Value{Data: betaData}, Private: secretB}},
	})
	must(t, err)
	betaName, _ := dns.ParseName("beta." + testZone)
	// Immediate synchronous visibility via trackedDatabase.Commit -> onStoreChange (before waiting
	// for the asynchronous Store.Subscribe watcher).
	if got, ok := lookup.LookupTSIGKey(betaName); !ok || got.ID != "b1" {
		t.Fatalf("LookupTSIGKey(beta after local Commit) = (%+v, %v), want b1", got, ok)
	}
	// Drain the asynchronous subscription refresh triggered by the same Commit before resetting
	// the DB call counters so the zero-read check observes only LookupTSIGKey.
	waitFor(t, 2*time.Second, "watch completes refresh for local beta commit", func() bool {
		return watchRefreshes.Load() > beforeWatch
	})
	counted.itemsCalls.Store(0)
	counted.privateCalls.Store(0)
	if got, ok := lookup.LookupTSIGKey(betaName); !ok || got.ID != "b1" {
		t.Fatalf("LookupTSIGKey(beta after watch settle) = (%+v, %v), want b1", got, ok)
	}
	if counted.itemsCalls.Load() != 0 || counted.privateCalls.Load() != 0 {
		t.Fatalf("LookupTSIGKey after Commit touched SQLite: items=%d private=%d",
			counted.itemsCalls.Load(), counted.privateCalls.Load())
	}

	// Direct store.Commit (simulating sync Apply/external write) refreshes via Subscription.
	gammaData, err := json.Marshal(api.TSIGKeyData{Name: "gamma", Algorithm: "hmac-sha512"})
	must(t, err)
	gammaKey := store.Key{Kind: store.KindTSIGKey, Zone: zone, Account: "alice", ID: "g1"}
	commitEdit(t, st, store.EditItem{Key: gammaKey, Value: store.Value{Data: gammaData}, Private: bytes.Repeat([]byte{0x33}, 64)})
	gammaName, _ := dns.ParseName("gamma." + testZone)
	waitFor(t, 2*time.Second, "subscription refreshes TSIG cache for gamma", func() bool {
		got, ok := lookup.LookupTSIGKey(gammaName)
		return ok && got.ID == "g1" && got.Key.Algorithm() == dns.TSIGHMACSHA512
	})

	// Delete beta via trackedDatabase.Commit -> immediately removed from in-memory snapshot.
	_, err = srv.db.Commit(t.Context(), store.Edit{
		Author: "alice",
		Source: store.SourceAPI,
		Items:  []store.EditItem{{Key: betaKey, Base: createRes.Version}},
	})
	must(t, err)
	if _, ok := lookup.LookupTSIGKey(betaName); ok {
		t.Fatal("LookupTSIGKey(beta after delete) = true, want false")
	}

	// UpdateHandler still enforces account/key authorization inside the write transaction even when
	// the TSIG key was just looked up from memory.
	authMgr := auth.New(srv.db, auth.Options{})
	defer authMgr.Close()
	updHandler := dnsserver.NewUpdateHandler(srv.db, authMgr, logger)
	alphaKey, ok := lookup.LookupTSIGKey(alphaName)
	if !ok {
		t.Fatal("expected alpha key before auth check")
	}
	// Deactivate alice directly in store so write-transaction authorization must refuse the update.
	accItem, err := st.Item(t.Context(), store.Key{Kind: store.KindAccount, Account: "alice"})
	must(t, err)
	commitEdit(t, st, store.EditItem{
		Key:   store.Key{Kind: store.KindAccount, Account: "alice"},
		Base:  accItem.Version,
		Value: store.Value{Data: []byte(`{"active":false,"administrator":true}`)},
	})
	recName, _ := dns.ParseName("upd." + testZone)
	upd := &dns.Update{
		Zone: zone,
		Updates: []dns.UpdateOp{{
			Kind: dns.UpdateAdd, Name: recName, Type: dns.TypeA, TTL: 60, Data: []byte{192, 0, 2, 99},
		}},
	}
	if rcode := updHandler.ApplyUpdate(t.Context(), alphaKey, upd); rcode != dns.RCodeRefused {
		t.Fatalf("UpdateHandler.ApplyUpdate for inactive account = %v, want REFUSED", rcode)
	}

	// 4. FirstCopyDone refreshes the cache before clearing Waiting.
	srv.health.SetWaiting(true)
	srv.firstCopyDone()
	if srv.health.Waiting() {
		t.Fatal("firstCopyDone did not clear Waiting")
	}

	// 5. Stop watcher and close SQLite store completely: LookupTSIGKey MUST still succeed from
	// memory with zero database access!
	must(t, lookup.Stop(context.Background()))
	must(t, st.Close())
	counted.itemsCalls.Store(0)
	counted.privateCalls.Store(0)
	if got, ok := lookup.LookupTSIGKey(alphaName); !ok || got.ID != "a1" {
		t.Fatalf("LookupTSIGKey(alpha) after store.Close() = (%+v, %v), want a1, true", got, ok)
	}
	if counted.itemsCalls.Load() != 0 || counted.privateCalls.Load() != 0 {
		t.Fatalf("LookupTSIGKey after store.Close() called DB: items=%d private=%d",
			counted.itemsCalls.Load(), counted.privateCalls.Load())
	}
}

type flakyPrivateDatabase struct {
	database
	mu           sync.Mutex
	failErr      error
	failKeyID    string // empty matches any key
	failCount    int    // <0 fails always, >0 decrements on each match, 0 disabled
	returnSecret []byte
	returnEmpty  bool
	attempts     atomic.Int64
}

func (f *flakyPrivateDatabase) unwrap() database { return f.database }

func (f *flakyPrivateDatabase) Private(ctx context.Context, k store.Key) (store.Private, error) {
	f.attempts.Add(1)
	f.mu.Lock()
	matched := f.failKeyID == "" || f.failKeyID == k.ID
	if matched && f.failCount != 0 {
		if f.failCount > 0 {
			f.failCount--
		}
		err := f.failErr
		sec := f.returnSecret
		empty := f.returnEmpty
		f.mu.Unlock()
		if empty {
			return nil, nil
		}
		return sec, err
	}
	f.mu.Unlock()
	return f.database.Private(ctx, k)
}

func (f *flakyPrivateDatabase) setFailure(keyID string, count int, err error, secret []byte, empty bool) {
	f.mu.Lock()
	f.failKeyID = keyID
	f.failCount = count
	f.failErr = err
	f.returnSecret = secret
	f.returnEmpty = empty
	f.mu.Unlock()
}

// TestTSIGKeyLookupTransientPrivateErrorAndWatchRetry verifies that transient errors from
// l.db.Private abort Refresh without wiping the previous snapshot (preserving active keys and
// clearing any returned secret buffer), per-key missing/damaged/empty secrets are skipped without
// aborting valid keys, and the background watcher retries automatically until the cache reconciles.
func TestTSIGKeyLookupTransientPrivateErrorAndWatchRetry(t *testing.T) {
	logger, err := ulog.New(ulog.Options{})
	must(t, err)
	defer func() { must(t, logger.Shutdown(context.Background())) }()

	st, err := store.Open(t.Context(), t.TempDir())
	must(t, err)
	defer func() { _ = st.Close() }()

	zone, _ := dns.ParseName(testZone)
	alphaData, err := json.Marshal(api.TSIGKeyData{Name: "alpha", Algorithm: "hmac-sha256"})
	must(t, err)
	secondData, err := json.Marshal(api.TSIGKeyData{Name: "second", Algorithm: "hmac-sha256"})
	must(t, err)
	commitEdit(t, st, append(zoneItems(t),
		store.EditItem{Key: store.Key{Kind: store.KindAccount, Account: "alice"}, Value: store.Value{Data: []byte(`{"active":true,"administrator":true}`)}},
		store.EditItem{Key: store.Key{Kind: store.KindTSIGKey, Zone: zone, Account: "alice", ID: "a1"}, Value: store.Value{Data: alphaData}, Private: bytes.Repeat([]byte{0x11}, 32)},
		store.EditItem{Key: store.Key{Kind: store.KindTSIGKey, Zone: zone, Account: "alice", ID: "s1"}, Value: store.Value{Data: secondData}, Private: bytes.Repeat([]byte{0x22}, 32)},
	)...)

	flaky := &flakyPrivateDatabase{database: st}
	var h metrics.Health
	lookup := newTSIGKeyLookup(flaky, nil, &h, time.Now, logger)
	lookup.retryInterval = 15 * time.Millisecond
	must(t, lookup.Start(t.Context()))
	defer func() { must(t, lookup.Stop(context.Background())) }()

	alphaName, _ := dns.ParseName("alpha." + testZone)
	secondName, _ := dns.ParseName("second." + testZone)
	if got, ok := lookup.LookupTSIGKey(alphaName); !ok || got.ID != "a1" {
		t.Fatalf("initial LookupTSIGKey(alpha) = (%+v, %v), want a1, true", got, ok)
	}

	// 1. Transient errors from Private MUST return err, clear any secret slice, and preserve the previous snapshot.
	for _, transientErr := range []error{
		context.DeadlineExceeded,
		context.Canceled,
		store.ErrClosed,
		store.ErrIO,
	} {
		buf := bytes.Repeat([]byte{0xAA}, 32)
		flaky.setFailure("a1", 1, transientErr, buf, false)
		err := lookup.Refresh(t.Context())
		if !errors.Is(err, transientErr) {
			t.Fatalf("Refresh with %v returned %v, want %v", transientErr, err, transientErr)
		}
		for i, b := range buf {
			if b != 0 {
				t.Fatalf("secret buffer byte %d not cleared on %v: got 0x%x", i, transientErr, b)
			}
		}
		if got, ok := lookup.LookupTSIGKey(alphaName); !ok || got.ID != "a1" {
			t.Fatalf("LookupTSIGKey(alpha) wiped after transient %v: (%+v, %v)", transientErr, got, ok)
		}
		if got, ok := lookup.LookupTSIGKey(secondName); !ok || got.ID != "s1" {
			t.Fatalf("LookupTSIGKey(second) wiped after transient %v: (%+v, %v)", transientErr, got, ok)
		}
	}

	// 2. Per-key expected errors (ErrNotFound, ErrPrivateMissing, ErrSecretDamaged) and empty secret
	// skip only the affected key while keeping other valid keys in the rebuilt snapshot.
	for _, tc := range []struct {
		name  string
		err   error
		empty bool
	}{
		{name: "ErrNotFound", err: store.ErrNotFound},
		{name: "ErrPrivateMissing", err: store.ErrPrivateMissing},
		{name: "ErrSecretDamaged", err: store.ErrSecretDamaged},
		{name: "empty secret", err: nil, empty: true},
	} {
		buf := bytes.Repeat([]byte{0xBB}, 32)
		flaky.setFailure("s1", 1, tc.err, buf, tc.empty)
		if err := lookup.Refresh(t.Context()); err != nil {
			t.Fatalf("Refresh with per-key %s returned error: %v", tc.name, err)
		}
		if !tc.empty {
			for i, b := range buf {
				if b != 0 {
					t.Fatalf("secret buffer byte %d not cleared on %s: got 0x%x", i, tc.name, b)
				}
			}
		}
		if got, ok := lookup.LookupTSIGKey(alphaName); !ok || got.ID != "a1" {
			t.Fatalf("alpha lost during per-key %s skip: (%+v, %v)", tc.name, got, ok)
		}
		if _, ok := lookup.LookupTSIGKey(secondName); ok {
			t.Fatalf("second unexpectedly present after per-key %s", tc.name)
		}
	}
	// Restore full snapshot before testing watcher retry.
	flaky.setFailure("", 0, nil, nil, false)
	must(t, lookup.Refresh(t.Context()))

	// 3. Background watcher retries automatically after transient Refresh failure without any
	// further store mutation, keeping the previous snapshot intact throughout the failure window.
	flaky.attempts.Store(0)
	flaky.setFailure("b1", 2, store.ErrIO, nil, false)
	betaData, err := json.Marshal(api.TSIGKeyData{Name: "beta", Algorithm: "hmac-sha256"})
	must(t, err)
	commitEdit(t, st, store.EditItem{
		Key:     store.Key{Kind: store.KindTSIGKey, Zone: zone, Account: "alice", ID: "b1"},
		Value:   store.Value{Data: betaData},
		Private: bytes.Repeat([]byte{0x33}, 32),
	})

	// Previous snapshot must remain active while beta is reconciled via automatic retry.
	if got, ok := lookup.LookupTSIGKey(alphaName); !ok || got.ID != "a1" {
		t.Fatalf("alpha unavailable during watcher retry: (%+v, %v)", got, ok)
	}
	betaName, _ := dns.ParseName("beta." + testZone)
	waitFor(t, 2*time.Second, "watcher retry reconciles beta without another store write", func() bool {
		got, ok := lookup.LookupTSIGKey(betaName)
		return ok && got.ID == "b1"
	})
	if got, ok := lookup.LookupTSIGKey(alphaName); !ok || got.ID != "a1" {
		t.Fatalf("alpha unavailable after watcher retry succeeded: (%+v, %v)", got, ok)
	}

	// 4. Stopping the watcher while a retry timer is armed exits promptly without leaking.
	flaky.attempts.Store(0)
	flaky.setFailure("g1", -1, store.ErrIO, nil, false)
	gammaData, err := json.Marshal(api.TSIGKeyData{Name: "gamma", Algorithm: "hmac-sha256"})
	must(t, err)
	commitEdit(t, st, store.EditItem{
		Key:     store.Key{Kind: store.KindTSIGKey, Zone: zone, Account: "alice", ID: "g1"},
		Value:   store.Value{Data: gammaData},
		Private: bytes.Repeat([]byte{0x44}, 32),
	})
	waitFor(t, 2*time.Second, "watcher attempts refresh with persistent error", func() bool {
		return flaky.attempts.Load() >= 2
	})
	stopCtx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if err := lookup.Stop(stopCtx); err != nil {
		t.Fatalf("Stop with active retry timer failed: %v", err)
	}
}

// TestTSIGKeyLookupWatchBackoffAndWarnSuppression verifies that repeated background Refresh failures
// apply capped exponential backoff, suppress identical consecutive Warn logs until either the error
// changes or the summary window elapses, reset backoff on new store changes, and emit an Info
// recovery log once Refresh succeeds.
func TestTSIGKeyLookupWatchBackoffAndWarnSuppression(t *testing.T) {
	var logBuf syncBuffer
	logger, err := ulog.New(ulog.Options{
		Server:  "ns1",
		Level:   ulog.LevelInfo,
		Service: []ulog.Destination{ulog.DestStdout},
		Stdout:  &logBuf,
	})
	must(t, err)
	defer func() { _ = logger.Shutdown(context.Background()) }()

	st, err := store.Open(t.Context(), t.TempDir())
	must(t, err)
	defer func() { _ = st.Close() }()

	zone, _ := dns.ParseName(testZone)
	alphaData, err := json.Marshal(api.TSIGKeyData{Name: "alpha", Algorithm: "hmac-sha256"})
	must(t, err)
	commitEdit(t, st, append(zoneItems(t),
		store.EditItem{Key: store.Key{Kind: store.KindAccount, Account: "alice"}, Value: store.Value{Data: []byte(`{"active":true,"administrator":true}`)}},
		store.EditItem{Key: store.Key{Kind: store.KindTSIGKey, Zone: zone, Account: "alice", ID: "a1"}, Value: store.Value{Data: alphaData}, Private: bytes.Repeat([]byte{0x11}, 32)},
	)...)

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advanceClock := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	var delaysMu sync.Mutex
	var delays []time.Duration
	delayCount := func() int {
		delaysMu.Lock()
		defer delaysMu.Unlock()
		return len(delays)
	}
	snapshotDelays := func() []time.Duration {
		delaysMu.Lock()
		defer delaysMu.Unlock()
		return append([]time.Duration(nil), delays...)
	}

	flaky := &flakyPrivateDatabase{database: st}
	var h metrics.Health
	lookup := newTSIGKeyLookup(flaky, nil, &h, nowFn, logger)
	lookup.retryInterval = 15 * time.Millisecond
	lookup.retryMaxInterval = 60 * time.Millisecond
	lookup.warnRepeat = 5 * time.Minute
	lookup.onRetry = func(d time.Duration) {
		delaysMu.Lock()
		delays = append(delays, d)
		delaysMu.Unlock()
	}
	must(t, lookup.Start(t.Context()))
	defer func() { _ = lookup.Stop(context.Background()) }()

	// 1. Trigger persistent identical failures (store.ErrIO) and wait for 5 retries:
	// backoff must grow 15ms -> 30ms -> 60ms -> 60ms -> 60ms.
	flaky.setFailure("b1", -1, store.ErrIO, nil, false)
	betaData, err := json.Marshal(api.TSIGKeyData{Name: "beta", Algorithm: "hmac-sha256"})
	must(t, err)
	commitEdit(t, st, store.EditItem{
		Key:     store.Key{Kind: store.KindTSIGKey, Zone: zone, Account: "alice", ID: "b1"},
		Value:   store.Value{Data: betaData},
		Private: bytes.Repeat([]byte{0x22}, 32),
	})

	waitFor(t, 3*time.Second, "5 exponential backoff retries scheduled", func() bool {
		return delayCount() >= 5
	})
	gotDelays := snapshotDelays()
	wantPrefix := []time.Duration{
		15 * time.Millisecond,
		30 * time.Millisecond,
		60 * time.Millisecond,
		60 * time.Millisecond,
		60 * time.Millisecond,
	}
	for i, want := range wantPrefix {
		if gotDelays[i] != want {
			t.Fatalf("retry delay[%d] = %v, want %v (all: %v)", i, gotDelays[i], want, gotDelays)
		}
	}

	// 2. Change the failure error message -> should emit a new Warn on the next retry.
	beforeChange := delayCount()
	flaky.setFailure("b1", -1, context.DeadlineExceeded, nil, false)
	waitFor(t, 2*time.Second, "retry observes new error message", func() bool {
		return delayCount() >= beforeChange+2
	})

	// 3. Advance simulated clock past warnRepeat (5m) while failing with the same error ->
	// next retry emits a periodic summary Warn.
	beforeSummary := delayCount()
	advanceClock(6 * time.Minute)
	waitFor(t, 2*time.Second, "retry emits periodic summary warn", func() bool {
		return delayCount() >= beforeSummary+2
	})

	// 4. A new relevant store change resets the backoff delay back to 15ms.
	beforeReset := delayCount()
	gammaData, err := json.Marshal(api.TSIGKeyData{Name: "gamma", Algorithm: "hmac-sha256"})
	must(t, err)
	commitEdit(t, st, store.EditItem{
		Key:     store.Key{Kind: store.KindTSIGKey, Zone: zone, Account: "alice", ID: "g1"},
		Value:   store.Value{Data: gammaData},
		Private: bytes.Repeat([]byte{0x33}, 32),
	})
	waitFor(t, 2*time.Second, "store change resets backoff delay to base", func() bool {
		cur := snapshotDelays()
		for _, d := range cur[beforeReset:] {
			if d == 15*time.Millisecond {
				return true
			}
		}
		return false
	})

	// 5. Clear failure -> next retry succeeds, reconciles beta and gamma, and logs recovery at Info.
	flaky.setFailure("", 0, nil, nil, false)
	gammaName, _ := dns.ParseName("gamma." + testZone)
	waitFor(t, 2*time.Second, "watcher recovers and loads gamma", func() bool {
		got, ok := lookup.LookupTSIGKey(gammaName)
		return ok && got.ID == "g1"
	})

	must(t, lookup.Stop(context.Background()))
	must(t, logger.Shutdown(context.Background()))

	var (
		warnCount     int
		warnErrIO     int
		warnDeadline  int
		sawSuppressed bool
		recoveredInfo int
		totalRetries  = delayCount()
	)
	for line := range strings.Lines(logBuf.String()) {
		var rec map[string]any
		if json.Unmarshal([]byte(line), &rec) != nil {
			continue
		}
		msg, _ := rec["msg"].(string)
		lvl, _ := rec["level"].(string)
		if msg == "failed to refresh TSIG key cache" && lvl == "warn" {
			warnCount++
			errText, _ := rec["error"].(string)
			if strings.Contains(errText, store.ErrIO.Error()) {
				warnErrIO++
			}
			if strings.Contains(errText, context.DeadlineExceeded.Error()) {
				warnDeadline++
			}
			if n, ok := rec["suppressed_failures"].(float64); ok && n >= 1 {
				sawSuppressed = true
			}
		}
		if msg == "TSIG key cache refresh recovered" && lvl == "info" {
			recoveredInfo++
		}
	}
	if warnErrIO != 1 {
		t.Errorf("ErrIO warn count = %d, want exactly 1 (suppressing duplicates across %d retries)\nlogs:\n%s",
			warnErrIO, totalRetries, logBuf.String())
	}
	if warnDeadline < 2 {
		t.Errorf("DeadlineExceeded warn count = %d, want >= 2 (error change + periodic summary)\nlogs:\n%s",
			warnDeadline, logBuf.String())
	}
	if warnCount >= totalRetries {
		t.Errorf("warnCount=%d was not suppressed relative to totalRetries=%d\nlogs:\n%s",
			warnCount, totalRetries, logBuf.String())
	}
	if !sawSuppressed {
		t.Errorf("expected suppressed_failures field on subsequent warn\nlogs:\n%s", logBuf.String())
	}
	if recoveredInfo != 1 {
		t.Errorf("recovery info log count = %d, want 1\nlogs:\n%s", recoveredInfo, logBuf.String())
	}
}

type flakyAuthItemsDatabase struct {
	database
	mu        sync.Mutex
	failKind  store.Kind
	failErr   error
	failCount int
}

func (f *flakyAuthItemsDatabase) unwrap() database { return f.database }

func (f *flakyAuthItemsDatabase) Items(ctx context.Context, q store.Query) ([]store.Item, error) {
	f.mu.Lock()
	if f.failCount != 0 && q.Kind == f.failKind {
		if f.failCount > 0 {
			f.failCount--
		}
		err := f.failErr
		f.mu.Unlock()
		return nil, err
	}
	f.mu.Unlock()
	return f.database.Items(ctx, q)
}

func (f *flakyAuthItemsDatabase) setFailure(kind store.Kind, count int, err error) {
	f.mu.Lock()
	f.failKind = kind
	f.failCount = count
	f.failErr = err
	f.mu.Unlock()
}

// TestAudit027TSIGRevocationOnAccountAndPermissionChange verifies that deactivating an account,
// demoting an administrator, or revoking/downgrading a zone Editor permission immediately removes
// the account's TSIG keys from tsigKeyLookup (both via local Commit/onStoreChange and via P2P
// Store.Subscribe), causing signed DNS queries, AXFR/IXFR, and NOTIFY to return NOTAUTH while
// keeping LookupTSIGKey strictly lock-free with zero SQLite reads and preserving the previous
// snapshot on transient auth-read DB errors.
func TestAudit027TSIGRevocationOnAccountAndPermissionChange(t *testing.T) {
	ctx := t.Context()
	logger, err := ulog.New(ulog.Options{})
	must(t, err)
	defer func() { must(t, logger.Shutdown(context.Background())) }()

	st, err := store.Open(ctx, t.TempDir())
	must(t, err)
	defer func() { _ = st.Close() }()

	counted := &countingTSIGDatabase{database: st}
	flaky := &flakyAuthItemsDatabase{database: counted}
	var h metrics.Health
	srv := &server{logger: logger}
	srv.db = &trackedDatabase{database: flaky, edits: &srv.edits, onChange: srv.onStoreChange}

	authMgr := auth.New(srv.db, auth.Options{
		Hash: func(password, salt []byte) []byte {
			sum := sha256.Sum256(append(append([]byte(nil), password...), salt...))
			return sum[:]
		},
	})
	defer authMgr.Close()
	op := authMgr.Operator()

	// Create root admin, second admin (adm2), and zone editor (ed).
	_, err = authMgr.CreateFirstAdministrator(ctx, "rootadmin", config.NewSecret("correct horse battery one"))
	must(t, err)
	adm2Acc, err := authMgr.CreateAccount(ctx, op, auth.NewAccount{
		Name: "adm2", Administrator: true, Password: config.NewSecret("correct horse battery two"),
	})
	must(t, err)
	edAcc, err := authMgr.CreateAccount(ctx, op, auth.NewAccount{
		Name: "ed", Administrator: false, Password: config.NewSecret("correct horse battery three"),
	})
	must(t, err)

	revZone, _ := dns.ParseName("rev.example.")
	secZone, _ := dns.ParseName("sec.example.")
	soa, _ := dns.ParseRRset(revZone, dns.TypeSOA, 3600, []string{"ns1.rev.example. hostmaster.rev.example. 1 3600 600 86400 300"}, revZone)
	ns, _ := dns.ParseRRset(revZone, dns.TypeNS, 3600, []string{"ns1.rev.example."}, revZone)
	www, _ := dns.ParseRRset(mustParseName(t, "www.rev.example."), dns.TypeA, 300, []string{"192.0.2.10"}, revZone)

	_, err = srv.db.Commit(ctx, op.Edit(
		store.EditItem{
			Key: store.ZoneKey(revZone),
			Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{
				Kind: store.ZoneKindPrimary,
				Transfer: &store.ZoneTransferConfig{
					AllowTransfer: []store.TransferACLRule{{
						CIDRs:        []string{"127.0.0.0/8"},
						TSIGKeyNames: []string{"edkey.rev.example.", "adm2key.rev.example."},
						Transports:   []string{"tcp"},
					}},
				},
			})},
		},
		store.EditItem{Key: store.RRsetKey(revZone, revZone, dns.TypeSOA), Value: store.Value{RRset: &soa}},
		store.EditItem{Key: store.RRsetKey(revZone, revZone, dns.TypeNS), Value: store.Value{RRset: &ns}},
		store.EditItem{Key: store.RRsetKey(revZone, mustParseName(t, "www.rev.example."), dns.TypeA), Value: store.Value{RRset: &www}},
		store.EditItem{
			Key: store.ZoneKey(secZone),
			Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{
				Kind: store.ZoneKindSecondary,
				Transfer: &store.ZoneTransferConfig{
					Primaries: []store.PrimaryEndpoint{{Address: "192.0.2.10", Port: 53, Transport: "tcp"}},
					AllowNotify: []store.NotifyACLRule{{
						CIDRs:        []string{"127.0.0.0/8"},
						TSIGKeyNames: []string{"edkey.sec.example."},
					}},
				},
			})},
		},
	))
	must(t, err)

	edPermRev, err := authMgr.SetPermission(ctx, op, "ed", revZone, auth.Editor, store.Version{})
	must(t, err)
	_, err = authMgr.SetPermission(ctx, op, "ed", secZone, auth.Editor, store.Version{})
	must(t, err)

	edRevSecret := bytes.Repeat([]byte{0x41}, 32)
	edSecSecret := bytes.Repeat([]byte{0x42}, 32)
	adm2Secret := bytes.Repeat([]byte{0x43}, 32)
	edKeyData, err := json.Marshal(api.TSIGKeyData{Name: "edkey", Algorithm: "hmac-sha256"})
	must(t, err)
	adm2KeyData, err := json.Marshal(api.TSIGKeyData{Name: "adm2key", Algorithm: "hmac-sha256"})
	must(t, err)

	_, err = srv.db.Commit(ctx, op.Edit(
		store.EditItem{Key: store.Key{Kind: store.KindTSIGKey, Zone: revZone, Account: "ed", ID: "k-ed-rev"}, Value: store.Value{Data: edKeyData}, Private: edRevSecret},
		store.EditItem{Key: store.Key{Kind: store.KindTSIGKey, Zone: secZone, Account: "ed", ID: "k-ed-sec"}, Value: store.Value{Data: edKeyData}, Private: edSecSecret},
		store.EditItem{Key: store.Key{Kind: store.KindTSIGKey, Zone: revZone, Account: "adm2", ID: "k-adm2-rev"}, Value: store.Value{Data: adm2KeyData}, Private: adm2Secret},
	))
	must(t, err)

	var watchRefreshes atomic.Int64
	lookup := newTSIGKeyLookup(srv.db, authMgr, &h, time.Now, logger)
	lookup.onWatchRefresh = func() { watchRefreshes.Add(1) }
	must(t, lookup.Start(ctx))
	defer func() { must(t, lookup.Stop(context.Background())) }()
	srv.tsigKeys.Store(lookup)

	edRevName := mustParseName(t, "edkey.rev.example.")
	edSecName := mustParseName(t, "edkey.sec.example.")
	adm2RevName := mustParseName(t, "adm2key.rev.example.")

	// Wire real TransferManager and Responder backed by lookup to test DNS QUERY, AXFR, and NOTIFY.
	tm := dnsserver.NewTransferManager(dnsserver.TransferOptions{Store: st, Keys: lookup, Timeout: 5 * time.Second})
	defer tm.Close()
	resp := dnsserver.NewResponderWithOptions(dnsserver.ResponderOptions{Source: st, Keys: lookup, Transfers: tm})

	edRevDNSKey, err := dns.NewTSIGKey(edRevName, dns.TSIGHMACSHA256, edRevSecret)
	must(t, err)
	edSecDNSKey, err := dns.NewTSIGKey(edSecName, dns.TSIGHMACSHA256, edSecSecret)
	must(t, err)

	var nextQueryID uint16 = 0x1234
	sendSignedQuery := func(qname dns.Name, qtype dns.Type, opcode dns.Opcode, key *dns.TSIGKey) dns.RCode {
		nextQueryID++
		var buf [4096]byte
		var b dns.Builder
		b.Reset(buf[:], dns.Header{ID: nextQueryID, Opcode: opcode, Authoritative: opcode == dns.OpcodeNotify})
		must(t, b.Reserve(key.ReserveLen()))
		must(t, b.AddQuestion(dns.Question{Name: qname, Type: qtype, Class: dns.ClassIN}))
		wire, werr := b.Finish()
		must(t, werr)
		signed, _, serr := key.SignRequest(wire, time.Now())
		must(t, serr)
		rep := resp.Respond(make([]byte, 4096), dnsserver.Query{
			Message: signed, Source: netip.MustParseAddr("127.0.0.1"), Transport: dnsserver.UDP,
		})
		return rep.RCode
	}

	sendSignedAXFR := func(zone dns.Name, key *dns.TSIGKey) dns.RCode {
		var buf [4096]byte
		var b dns.Builder
		b.Reset(buf[:], dns.Header{ID: 0x5678, Opcode: dns.OpcodeQuery})
		must(t, b.Reserve(key.ReserveLen()))
		must(t, b.AddQuestion(dns.Question{Name: zone, Type: dns.TypeAXFR, Class: dns.ClassIN}))
		wire, werr := b.Finish()
		must(t, werr)
		signed, _, serr := key.SignRequest(wire, time.Now())
		must(t, serr)
		var out bytes.Buffer
		tm.HandleStreamTransfer(ctx, &out, signed, netip.MustParseAddr("127.0.0.1"), dnsserver.TCP)
		raw := out.Bytes()
		if len(raw) < 14 {
			t.Fatalf("short AXFR reply (%d bytes)", len(raw))
		}
		frameLen := int(binary.BigEndian.Uint16(raw[:2]))
		var msg dns.Message
		must(t, msg.Unpack(raw[2:2+frameLen]))
		return msg.Header.RCode
	}

	// 1. Baseline: active Editor and Admin keys are cached with ZERO SQLite reads on LookupTSIGKey.
	counted.itemsCalls.Store(0)
	counted.privateCalls.Store(0)
	if _, ok := lookup.LookupTSIGKey(edRevName); !ok {
		t.Fatal("expected edkey.rev.example. to be active initially")
	}
	if _, ok := lookup.LookupTSIGKey(edSecName); !ok {
		t.Fatal("expected edkey.sec.example. to be active initially")
	}
	if _, ok := lookup.LookupTSIGKey(adm2RevName); !ok {
		t.Fatal("expected adm2key.rev.example. to be active initially")
	}
	if counted.itemsCalls.Load() != 0 || counted.privateCalls.Load() != 0 {
		t.Fatalf("LookupTSIGKey touched SQLite: items=%d private=%d, want 0/0",
			counted.itemsCalls.Load(), counted.privateCalls.Load())
	}
	if rc := sendSignedQuery(mustParseName(t, "www.rev.example."), dns.TypeA, dns.OpcodeQuery, edRevDNSKey); rc != dns.RCodeNoError {
		t.Fatalf("signed QUERY before revocation = %s, want NOERROR", rc)
	}
	if rc := sendSignedAXFR(revZone, edRevDNSKey); rc != dns.RCodeNoError {
		t.Fatalf("signed AXFR before revocation = %s, want NOERROR", rc)
	}
	if rc := sendSignedQuery(secZone, dns.TypeSOA, dns.OpcodeNotify, edSecDNSKey); rc != dns.RCodeNoError {
		t.Fatalf("signed NOTIFY before revocation = %s, want NOERROR", rc)
	}

	// 2. Downgrade ed from Editor to Viewer on rev.example. -> IMMEDIATELY revoked via onStoreChange!
	edPermRev, err = authMgr.SetPermission(ctx, op, "ed", revZone, auth.Viewer, edPermRev.Version)
	must(t, err)
	if _, ok := lookup.LookupTSIGKey(edRevName); ok {
		t.Fatal("LookupTSIGKey(edkey.rev.example.) = true after downgrade to Viewer, want false")
	}
	if _, ok := lookup.LookupTSIGKey(edSecName); !ok {
		t.Fatal("LookupTSIGKey(edkey.sec.example.) unexpectedly revoked when only rev.example. permission changed")
	}
	if rc := sendSignedQuery(mustParseName(t, "www.rev.example."), dns.TypeA, dns.OpcodeQuery, edRevDNSKey); rc != dns.RCodeNotAuth {
		t.Fatalf("signed QUERY after downgrade to Viewer = %s, want NOTAUTH", rc)
	}
	if rc := sendSignedAXFR(revZone, edRevDNSKey); rc != dns.RCodeNotAuth {
		t.Fatalf("signed AXFR after downgrade to Viewer = %s, want NOTAUTH", rc)
	}

	// 3. Re-promote ed to Editor -> key becomes valid again; then delete permission directly on st
	// (simulating P2P sync arrival via Store.Subscribe rather than local trackedDatabase.Commit).
	edPermRev, err = authMgr.SetPermission(ctx, op, "ed", revZone, auth.Editor, edPermRev.Version)
	must(t, err)
	if _, ok := lookup.LookupTSIGKey(edRevName); !ok {
		t.Fatal("LookupTSIGKey(edkey.rev.example.) = false after re-granting Editor")
	}
	beforeWatch := watchRefreshes.Load()
	_, err = st.Commit(ctx, store.Edit{
		Author: "sync",
		Source: store.SourceCLI,
		Items:  []store.EditItem{{Key: store.Key{Kind: store.KindPermission, Zone: revZone, Account: "ed"}, Base: edPermRev.Version}},
	})
	must(t, err)
	waitFor(t, 2*time.Second, "watch refreshes TSIG cache on KindPermission delete", func() bool {
		if watchRefreshes.Load() <= beforeWatch {
			return false
		}
		_, ok := lookup.LookupTSIGKey(edRevName)
		return !ok
	})

	// 4. Re-grant Editor on rev.example., then deactivate ed (active: false) -> revokes ALL of ed's keys immediately!
	_, err = authMgr.SetPermission(ctx, op, "ed", revZone, auth.Editor, store.Version{})
	must(t, err)
	if _, ok := lookup.LookupTSIGKey(edRevName); !ok {
		t.Fatal("expected edkey.rev.example. valid after re-granting Editor")
	}
	inactive := false
	edAcc, err = authMgr.UpdateAccount(ctx, op, "ed", edAcc.Version, auth.AccountChange{Active: &inactive})
	must(t, err)
	_ = edAcc
	if _, ok := lookup.LookupTSIGKey(edRevName); ok {
		t.Fatal("LookupTSIGKey(edkey.rev.example.) = true after account deactivated, want false")
	}
	if _, ok := lookup.LookupTSIGKey(edSecName); ok {
		t.Fatal("LookupTSIGKey(edkey.sec.example.) = true after account deactivated, want false")
	}
	if rc := sendSignedQuery(mustParseName(t, "www.rev.example."), dns.TypeA, dns.OpcodeQuery, edRevDNSKey); rc != dns.RCodeNotAuth {
		t.Fatalf("signed QUERY after account deactivation = %s, want NOTAUTH", rc)
	}
	if rc := sendSignedAXFR(revZone, edRevDNSKey); rc != dns.RCodeNotAuth {
		t.Fatalf("signed AXFR after account deactivation = %s, want NOTAUTH", rc)
	}
	if rc := sendSignedQuery(secZone, dns.TypeSOA, dns.OpcodeNotify, edSecDNSKey); rc != dns.RCodeNotAuth {
		t.Fatalf("signed NOTIFY after account deactivation = %s, want NOTAUTH", rc)
	}

	// 5. Demote adm2 (administrator: false) without zone permission -> revokes adm2key immediately!
	nonAdmin := false
	adm2Acc, err = authMgr.UpdateAccount(ctx, op, "adm2", adm2Acc.Version, auth.AccountChange{Administrator: &nonAdmin})
	must(t, err)
	if _, ok := lookup.LookupTSIGKey(adm2RevName); ok {
		t.Fatal("LookupTSIGKey(adm2key.rev.example.) = true after administrator demotion, want false")
	}

	// Re-promote adm2 so there is an active key to test transient auth-read error preservation.
	isAdmin := true
	_, err = authMgr.UpdateAccount(ctx, op, "adm2", adm2Acc.Version, auth.AccountChange{Administrator: &isAdmin})
	must(t, err)
	if _, ok := lookup.LookupTSIGKey(adm2RevName); !ok {
		t.Fatal("expected adm2key.rev.example. active after re-promoting adm2")
	}

	// 6. Stop watcher so background refreshes don't race, then verify that a transient DB error
	// during auth.Manager directory read aborts Refresh and preserves the previous snapshot!
	must(t, lookup.Stop(context.Background()))
	dummyZone, _ := dns.ParseName("dummy.example.")
	dummySOA, _ := dns.ParseRRset(dummyZone, dns.TypeSOA, 3600, []string{"ns1.dummy.example. hostmaster.dummy.example. 1 3600 600 86400 300"}, dummyZone)
	dummyNS, _ := dns.ParseRRset(dummyZone, dns.TypeNS, 3600, []string{"ns1.dummy.example."}, dummyZone)
	_, err = st.Commit(ctx, store.Edit{
		Author: "sync", Source: store.SourceCLI,
		Items: []store.EditItem{
			{Key: store.ZoneKey(dummyZone), Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{Kind: store.ZoneKindPrimary})}},
			{Key: store.RRsetKey(dummyZone, dummyZone, dns.TypeSOA), Value: store.Value{RRset: &dummySOA}},
			{Key: store.RRsetKey(dummyZone, dummyZone, dns.TypeNS), Value: store.Value{RRset: &dummyNS}},
		},
	})
	must(t, err)
	flaky.setFailure(store.KindAccount, 1, store.ErrIO)
	if rerr := lookup.Refresh(ctx); !errors.Is(rerr, store.ErrIO) {
		t.Fatalf("Refresh with transient auth DB error = %v, want store.ErrIO", rerr)
	}
	if _, ok := lookup.LookupTSIGKey(adm2RevName); !ok {
		t.Fatal("previous TSIG snapshot was wiped on transient auth DB error")
	}

	// 7. Zero SQLite reads on LookupTSIGKey after all revocations and transient error recovery.
	counted.itemsCalls.Store(0)
	counted.privateCalls.Store(0)
	for range 10 {
		if _, ok := lookup.LookupTSIGKey(adm2RevName); !ok {
			t.Fatal("expected adm2key.rev.example. in memory")
		}
		if _, ok := lookup.LookupTSIGKey(edRevName); ok {
			t.Fatal("expected revoked edkey.rev.example. absent in memory")
		}
	}
	if counted.itemsCalls.Load() != 0 || counted.privateCalls.Load() != 0 {
		t.Fatalf("LookupTSIGKey after revocations touched SQLite: items=%d private=%d, want 0/0",
			counted.itemsCalls.Load(), counted.privateCalls.Load())
	}
}

// TestAudit028TSIGKeyLookupForwardUpdateExpiredRevokedAndWaiting verifies end-to-end with the
// real production tsigKeyLookup, store.Store, auth.Manager, TransferManager, and Responder that:
// (1) HasLocalTSIGKey performs zero SQLite reads;
// (2) already-expired, newly-expired, and account/permission-revoked local TSIG keys are rejected
// with NOTAUTH by ForwardUpdate even when allow_cidrs matches (no passthrough to Primary);
// (3) unknown external keys pass through only when allow_cidrs is non-empty and fail with NOTAUTH
// when allow_cidrs is empty;
// (4) Waiting state causes ForwardUpdate to return SERVFAIL + EDE NotReady without forwarding;
// (5) local acme_only keys loaded from SQLite have their scope enforced before forwarding.
func TestAudit028TSIGKeyLookupForwardUpdateExpiredRevokedAndWaiting(t *testing.T) {
	ctx := t.Context()
	logger, err := ulog.New(ulog.Options{})
	must(t, err)
	defer func() { must(t, logger.Shutdown(context.Background())) }()

	st, err := store.Open(ctx, t.TempDir())
	must(t, err)
	defer func() { _ = st.Close() }()

	counted := &countingTSIGDatabase{database: st}
	var h metrics.Health
	srv := &server{logger: logger}
	srv.db = &trackedDatabase{database: counted, edits: &srv.edits, onChange: srv.onStoreChange}

	authMgr := auth.New(srv.db, auth.Options{
		Hash: func(password, salt []byte) []byte {
			sum := sha256.Sum256(append(append([]byte(nil), password...), salt...))
			return sum[:]
		},
	})
	defer authMgr.Close()
	op := authMgr.Operator()

	_, err = authMgr.CreateFirstAdministrator(ctx, "rootadmin", config.NewSecret("correct horse battery one"))
	must(t, err)
	edAcc, err := authMgr.CreateAccount(ctx, op, auth.NewAccount{
		Name: "ed", Administrator: false, Password: config.NewSecret("correct horse battery two"),
	})
	must(t, err)

	// Counting mock Primary that returns NOERROR to every DNS UPDATE.
	var primaryConns atomic.Int64
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	must(t, err)
	var srvWG sync.WaitGroup
	srvWG.Go(func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			primaryConns.Add(1)
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			var reqLen [2]byte
			if _, rerr := io.ReadFull(c, reqLen[:]); rerr == nil {
				reqBody := make([]byte, binary.BigEndian.Uint16(reqLen[:]))
				if _, rerr = io.ReadFull(c, reqBody); rerr == nil {
					id := binary.BigEndian.Uint16(reqBody[:2])
					var rb dns.Builder
					rb.Reset(make([]byte, 512), dns.Header{
						ID: id, Response: true, Opcode: dns.OpcodeUpdate, RCode: dns.RCodeNoError,
					})
					if out, ferr := rb.Finish(); ferr == nil {
						var outLen [2]byte
						binary.BigEndian.PutUint16(outLen[:], uint16(len(out)&0xffff))
						_, _ = c.Write(outLen[:])
						_, _ = c.Write(out)
					}
				}
			}
			_ = c.Close()
		}
	})
	defer func() {
		_ = ln.Close()
		srvWG.Wait()
	}()
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("unexpected addr %T", ln.Addr())
	}

	secCIDRZ := mustParseName(t, "sec028.example.")
	secTSIGOnlyZ := mustParseName(t, "tsig028.example.")
	_, err = srv.db.Commit(ctx, op.Edit(
		store.EditItem{
			Key: store.ZoneKey(secCIDRZ),
			Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{
				Kind: store.ZoneKindSecondary,
				Transfer: &store.ZoneTransferConfig{
					Primaries: []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: tcpAddr.Port, Transport: "tcp"}},
					UpdateForwarding: &store.UpdateForwardingPolicy{
						Enabled: true, AllowCIDRs: []string{"127.0.0.0/8"}, RequireTSIG: true, Transport: "tcp", TimeoutSeconds: 2,
					},
				},
			})},
		},
		store.EditItem{
			Key: store.ZoneKey(secTSIGOnlyZ),
			Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{
				Kind: store.ZoneKindSecondary,
				Transfer: &store.ZoneTransferConfig{
					Primaries: []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: tcpAddr.Port, Transport: "tcp"}},
					UpdateForwarding: &store.UpdateForwardingPolicy{
						Enabled: true, RequireTSIG: true, Transport: "tcp", TimeoutSeconds: 2,
					},
				},
			})},
		},
	))
	must(t, err)
	edPerm, err := authMgr.SetPermission(ctx, op, "ed", secCIDRZ, auth.Editor, store.Version{})
	must(t, err)

	var clockMu sync.Mutex
	curNow := time.Now().UTC().Truncate(time.Second)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}
	advanceClock := func(d time.Duration) {
		clockMu.Lock()
		curNow = curNow.Add(d)
		clockMu.Unlock()
	}

	past := curNow.Add(-time.Minute)
	soon := curNow.Add(2 * time.Minute)
	activeData, err := json.Marshal(api.TSIGKeyData{Name: "active", Algorithm: "hmac-sha256"})
	must(t, err)
	alreadyExpData, err := json.Marshal(api.TSIGKeyData{Name: "alreadyexp", Algorithm: "hmac-sha256", ExpiresAt: &past})
	must(t, err)
	expLaterData, err := json.Marshal(api.TSIGKeyData{Name: "explater", Algorithm: "hmac-sha256", ExpiresAt: &soon})
	must(t, err)
	edData, err := json.Marshal(api.TSIGKeyData{Name: "edkey", Algorithm: "hmac-sha256"})
	must(t, err)
	acmeData, err := json.Marshal(api.TSIGKeyData{Name: "acme", Algorithm: "hmac-sha256", ACMEOnly: true, ACMEName: "sub.sec028.example."})
	must(t, err)

	activeSec := bytes.Repeat([]byte{0x51}, 32)
	alreadyExpSec := bytes.Repeat([]byte{0x52}, 32)
	expLaterSec := bytes.Repeat([]byte{0x53}, 32)
	edSec := bytes.Repeat([]byte{0x54}, 32)
	acmeSec := bytes.Repeat([]byte{0x55}, 32)
	extSec := bytes.Repeat([]byte{0x56}, 32)

	_, err = srv.db.Commit(ctx, op.Edit(
		store.EditItem{Key: store.Key{Kind: store.KindTSIGKey, Zone: secCIDRZ, Account: "rootadmin", ID: "k1"}, Value: store.Value{Data: activeData}, Private: activeSec},
		store.EditItem{Key: store.Key{Kind: store.KindTSIGKey, Zone: secCIDRZ, Account: "rootadmin", ID: "k2"}, Value: store.Value{Data: alreadyExpData}, Private: alreadyExpSec},
		store.EditItem{Key: store.Key{Kind: store.KindTSIGKey, Zone: secCIDRZ, Account: "rootadmin", ID: "k3"}, Value: store.Value{Data: expLaterData}, Private: expLaterSec},
		store.EditItem{Key: store.Key{Kind: store.KindTSIGKey, Zone: secCIDRZ, Account: "ed", ID: "k4"}, Value: store.Value{Data: edData}, Private: edSec},
		store.EditItem{Key: store.Key{Kind: store.KindTSIGKey, Zone: secCIDRZ, Account: "rootadmin", ID: "k5"}, Value: store.Value{Data: acmeData}, Private: acmeSec},
	))
	must(t, err)

	lookup := newTSIGKeyLookup(srv.db, authMgr, &h, nowFn, logger)
	must(t, lookup.Start(ctx))
	defer func() { must(t, lookup.Stop(context.Background())) }()
	srv.tsigKeys.Store(lookup)

	tm := dnsserver.NewTransferManager(dnsserver.TransferOptions{
		Store: st, Keys: lookup, Auth: authMgr, Timeout: 5 * time.Second, Now: nowFn,
	})
	defer tm.Close()
	resp := dnsserver.NewResponderWithOptions(dnsserver.ResponderOptions{
		Source: answeredZones{srv.db, &h}, Keys: lookup, Auth: authMgr, Transfers: tm, Now: nowFn,
	})

	activeDK, _ := dns.NewTSIGKey(mustParseName(t, "active.sec028.example."), dns.TSIGHMACSHA256, activeSec)
	alreadyExpDK, _ := dns.NewTSIGKey(mustParseName(t, "alreadyexp.sec028.example."), dns.TSIGHMACSHA256, alreadyExpSec)
	expLaterDK, _ := dns.NewTSIGKey(mustParseName(t, "explater.sec028.example."), dns.TSIGHMACSHA256, expLaterSec)
	edDK, _ := dns.NewTSIGKey(mustParseName(t, "edkey.sec028.example."), dns.TSIGHMACSHA256, edSec)
	acmeDK, _ := dns.NewTSIGKey(mustParseName(t, "acme.sec028.example."), dns.TSIGHMACSHA256, acmeSec)
	extDK, _ := dns.NewTSIGKey(mustParseName(t, "external.primary.example."), dns.TSIGHMACSHA256, extSec)

	var nextID uint16 = 0x6000
	sendUpd := func(z dns.Name, rec dns.Record, dk *dns.TSIGKey) dnsserver.Reply {
		t.Helper()
		nextID++
		var b dns.Builder
		b.Reset(make([]byte, 2048), dns.Header{ID: nextID, Opcode: dns.OpcodeUpdate})
		_ = b.SetEDNS(dns.EDNS{UDPSize: dnsserver.MaxUDPSize})
		must(t, b.Reserve(dk.ReserveLen()))
		must(t, b.AddQuestion(dns.Question{Name: z, Type: dns.TypeSOA, Class: dns.ClassIN}))
		must(t, b.AddRecord(dns.SectionAuthority, rec))
		wire, werr := b.Finish()
		must(t, werr)
		signed, _, serr := dk.SignRequest(wire, nowFn())
		must(t, serr)
		return resp.Respond(make([]byte, 4096), dnsserver.Query{
			Message: signed, Source: netip.MustParseAddr("127.0.0.1"), Transport: dnsserver.TCP,
		})
	}
	aRec := func(fqdn string) dns.Record {
		return dns.Record{Name: mustParseName(t, fqdn), Type: dns.TypeA, Class: dns.ClassIN, TTL: 60, Data: []byte{192, 0, 2, 1}}
	}
	txtRec := func(fqdn, val string) dns.Record {
		return dns.Record{Name: mustParseName(t, fqdn), Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: append([]byte{byte(len(val) & 0xff)}, []byte(val)...)}
	}

	// 1. Zero SQLite reads on HasLocalTSIGKey and LookupTSIGKey.
	counted.itemsCalls.Store(0)
	counted.privateCalls.Store(0)
	if known, waiting := lookup.HasLocalTSIGKey(alreadyExpDK.Name()); !known || waiting {
		t.Fatalf("HasLocalTSIGKey(alreadyexp) = (%v, %v), want (true, false)", known, waiting)
	}
	if _, ok := lookup.LookupTSIGKey(alreadyExpDK.Name()); ok {
		t.Fatal("LookupTSIGKey(alreadyexp) = true, want false")
	}
	if known, waiting := lookup.HasLocalTSIGKey(extDK.Name()); known || waiting {
		t.Fatalf("HasLocalTSIGKey(external) = (%v, %v), want (false, false)", known, waiting)
	}
	if counted.itemsCalls.Load() != 0 || counted.privateCalls.Load() != 0 {
		t.Fatalf("TSIG lookup touched SQLite: items=%d private=%d, want 0/0",
			counted.itemsCalls.Load(), counted.privateCalls.Load())
	}

	// 2. Active local key forwards; already-expired local key returns NOTAUTH without dialing Primary.
	if rep := sendUpd(secCIDRZ, aRec("www.sec028.example."), activeDK); rep.RCode != dns.RCodeNoError {
		t.Fatalf("active local key ForwardUpdate = %s, want NOERROR", rep.RCode)
	}
	if primaryConns.Load() != 1 {
		t.Fatalf("primaryConns = %d, want 1", primaryConns.Load())
	}
	if rep := sendUpd(secCIDRZ, aRec("www.sec028.example."), alreadyExpDK); rep.RCode != dns.RCodeNotAuth {
		t.Fatalf("already-expired local key ForwardUpdate = %s, want NOTAUTH", rep.RCode)
	}
	if primaryConns.Load() != 1 {
		t.Fatalf("already-expired local key dialed Primary: conns=%d", primaryConns.Load())
	}

	// 3. Key expiring AFTER Refresh (without re-running Refresh) returns NOTAUTH without passthrough!
	if rep := sendUpd(secCIDRZ, aRec("www.sec028.example."), expLaterDK); rep.RCode != dns.RCodeNoError {
		t.Fatalf("expLater before expiry = %s, want NOERROR", rep.RCode)
	}
	if primaryConns.Load() != 2 {
		t.Fatalf("primaryConns = %d, want 2", primaryConns.Load())
	}
	advanceClock(3 * time.Minute)
	if rep := sendUpd(secCIDRZ, aRec("www.sec028.example."), expLaterDK); rep.RCode != dns.RCodeNotAuth {
		t.Fatalf("expLater after expiry = %s, want NOTAUTH", rep.RCode)
	}
	if primaryConns.Load() != 2 {
		t.Fatalf("newly-expired local key dialed Primary: conns=%d", primaryConns.Load())
	}

	// 4. Revoked local key (downgrade to Viewer, and account deactivated) returns NOTAUTH without passthrough!
	if rep := sendUpd(secCIDRZ, aRec("www.sec028.example."), edDK); rep.RCode != dns.RCodeNoError {
		t.Fatalf("edkey while Editor = %s, want NOERROR", rep.RCode)
	}
	if primaryConns.Load() != 3 {
		t.Fatalf("primaryConns = %d, want 3", primaryConns.Load())
	}
	edPerm, err = authMgr.SetPermission(ctx, op, "ed", secCIDRZ, auth.Viewer, edPerm.Version)
	must(t, err)
	if known, waiting := lookup.HasLocalTSIGKey(edDK.Name()); !known || waiting {
		t.Fatalf("HasLocalTSIGKey(revoked edkey) = (%v, %v), want (true, false)", known, waiting)
	}
	if rep := sendUpd(secCIDRZ, aRec("www.sec028.example."), edDK); rep.RCode != dns.RCodeNotAuth {
		t.Fatalf("edkey after downgrade to Viewer = %s, want NOTAUTH", rep.RCode)
	}
	if primaryConns.Load() != 3 {
		t.Fatalf("downgraded edkey dialed Primary: conns=%d", primaryConns.Load())
	}
	_, err = authMgr.SetPermission(ctx, op, "ed", secCIDRZ, auth.Editor, edPerm.Version)
	must(t, err)
	inactive := false
	_, err = authMgr.UpdateAccount(ctx, op, "ed", edAcc.Version, auth.AccountChange{Active: &inactive})
	must(t, err)
	if rep := sendUpd(secCIDRZ, aRec("www.sec028.example."), edDK); rep.RCode != dns.RCodeNotAuth {
		t.Fatalf("edkey after account deactivation = %s, want NOTAUTH", rep.RCode)
	}
	if primaryConns.Load() != 3 {
		t.Fatalf("deactivated account edkey dialed Primary: conns=%d", primaryConns.Load())
	}

	// 5. External key passes through with allow_cidrs, fails with NOTAUTH when allow_cidrs is empty!
	if rep := sendUpd(secCIDRZ, aRec("www.sec028.example."), extDK); rep.RCode != dns.RCodeNoError {
		t.Fatalf("external key passthrough with allow_cidrs = %s, want NOERROR", rep.RCode)
	}
	if primaryConns.Load() != 4 {
		t.Fatalf("primaryConns = %d, want 4", primaryConns.Load())
	}
	if rep := sendUpd(secTSIGOnlyZ, aRec("www.tsig028.example."), extDK); rep.RCode != dns.RCodeNotAuth {
		t.Fatalf("external key with empty allow_cidrs = %s, want NOTAUTH", rep.RCode)
	}
	if primaryConns.Load() != 4 {
		t.Fatalf("external key with empty allow_cidrs dialed Primary: conns=%d", primaryConns.Load())
	}

	// 6. Local acme_only key from SQLite refuses A record and forwards _acme-challenge.sub TXT!
	if rep := sendUpd(secCIDRZ, aRec("www.sec028.example."), acmeDK); rep.RCode != dns.RCodeRefused {
		t.Fatalf("acme_only A update = %s, want REFUSED", rep.RCode)
	}
	if primaryConns.Load() != 4 {
		t.Fatalf("acme_only A update dialed Primary: conns=%d", primaryConns.Load())
	}
	if rep := sendUpd(secCIDRZ, txtRec("_acme-challenge.sub.sec028.example.", "challenge"), acmeDK); rep.RCode != dns.RCodeNoError {
		t.Fatalf("acme_only valid TXT update = %s, want NOERROR", rep.RCode)
	}
	if primaryConns.Load() != 5 {
		t.Fatalf("primaryConns = %d, want 5", primaryConns.Load())
	}

	// 7. Deleting (tombstoning) a local TSIG key removes it from knownNames so HasLocalTSIGKey
	// returns false again and allow_cidrs passthrough works (while empty allow_cidrs still rejects).
	activeStoreKey := store.Key{Kind: store.KindTSIGKey, Zone: secCIDRZ, Account: "rootadmin", ID: "k1"}
	activeItem, err := st.Item(ctx, activeStoreKey)
	must(t, err)
	_, err = srv.db.Commit(ctx, op.Edit(store.EditItem{Key: activeStoreKey, Base: activeItem.Version}))
	must(t, err)
	if known, waiting := lookup.HasLocalTSIGKey(activeDK.Name()); known || waiting {
		t.Fatalf("HasLocalTSIGKey(deleted active) = (%v, %v), want (false, false)", known, waiting)
	}
	if _, ok := lookup.LookupTSIGKey(activeDK.Name()); ok {
		t.Fatal("LookupTSIGKey(deleted active) = true, want false")
	}
	if rep := sendUpd(secCIDRZ, aRec("www.sec028.example."), activeDK); rep.RCode != dns.RCodeNoError {
		t.Fatalf("deleted local key passthrough with allow_cidrs = %s, want NOERROR", rep.RCode)
	}
	if primaryConns.Load() != 6 {
		t.Fatalf("primaryConns after deleted-key passthrough = %d, want 6", primaryConns.Load())
	}
	if rep := sendUpd(secTSIGOnlyZ, aRec("www.tsig028.example."), activeDK); rep.RCode != dns.RCodeNotAuth {
		t.Fatalf("deleted local key with empty allow_cidrs = %s, want NOTAUTH", rep.RCode)
	}
	if primaryConns.Load() != 6 {
		t.Fatalf("deleted local key with empty allow_cidrs dialed Primary: conns=%d", primaryConns.Load())
	}

	// 8. Waiting state refuses with SERVFAIL + EDE NotReady without forwarding!
	h.SetWaiting(true)
	if known, waiting := lookup.HasLocalTSIGKey(extDK.Name()); known || !waiting {
		t.Fatalf("HasLocalTSIGKey while Waiting = (%v, %v), want (false, true)", known, waiting)
	}
	for _, tc := range []struct {
		name string
		dk   *dns.TSIGKey
	}{
		{"external key while waiting", extDK},
		{"active key while waiting", activeDK},
	} {
		rep := sendUpd(secCIDRZ, aRec("www.sec028.example."), tc.dk)
		if rep.RCode != dns.RCodeServFail {
			t.Fatalf("%s = %s, want SERVFAIL", tc.name, rep.RCode)
		}
		var m dns.Message
		must(t, m.Unpack(rep.Message))
		if code, _, ok := m.EDNS.Options.FirstEDE(); !m.HasEDNS || !ok || code != dns.EDENotReady {
			t.Fatalf("%s EDE = (%d, %v), want EDENotReady (%d)", tc.name, code, ok, dns.EDENotReady)
		}
	}
	if primaryConns.Load() != 6 {
		t.Fatalf("Waiting state dialed Primary: conns=%d", primaryConns.Load())
	}
}

func mustParseName(t *testing.T, s string) dns.Name {
	t.Helper()
	n, err := dns.ParseName(s)
	if err != nil {
		t.Fatalf("ParseName(%q): %v", s, err)
	}
	return n.Lower()
}
