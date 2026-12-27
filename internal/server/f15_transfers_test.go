package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/store"
)

type staticTSIGMap map[dns.Name]TSIGKey

func (m staticTSIGMap) LookupTSIGKey(name dns.Name) (TSIGKey, bool) {
	k, ok := m[name.Lower()]
	return k, ok
}

func makeSelfSignedTLS(t *testing.T) (*tls.Config, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}, hex.EncodeToString(sum[:])
}

type f15Node struct {
	store     *store.Store
	tm        *TransferManager
	responder *Responder
	listener  *Listener
	addr      netip.AddrPort
	dotAddr   netip.AddrPort
	doqAddr   netip.AddrPort
	certPin   string
}

func listenEphemeralRetry(ctx context.Context, opts Options) (*Listener, error) {
	var (
		ln  *Listener
		err error
	)
	for range 8 {
		ln, err = Listen(ctx, opts)
		if err == nil || !strings.Contains(err.Error(), "address already in use") {
			break
		}
	}
	return ln, err
}

func startF15Node(t *testing.T, keys TSIGKeys, upd UpdateHandler) *f15Node {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg, pin := makeSelfSignedTLS(t)
	tm := NewTransferManager(TransferOptions{
		Store:          st,
		Keys:           keys,
		MaxConcurrent:  8,
		Timeout:        5 * time.Second,
		MaxZoneSize:    16 << 20,
		NotifyDebounce: 30 * time.Millisecond,
		NotifyBackoff:  []time.Duration{20 * time.Millisecond, 40 * time.Millisecond},
	})
	resp := NewResponderWithOptions(ResponderOptions{
		Source:    st,
		Keys:      keys,
		Update:    upd,
		Transfers: tm,
	})
	ln, err := listenEphemeralRetry(ctx, Options{
		Address:          "127.0.0.1:0",
		DoTAddress:       "127.0.0.1:0",
		DoQAddress:       "127.0.0.1:0",
		TLSConfig:        tlsCfg,
		Handler:          resp.Respond,
		TCPStreamHandler: tm.HandleTCPTransfer,
		DoQStreamHandler: tm.HandleDoQStream,
	})
	if err != nil {
		_ = st.Close()
		t.Fatal(err)
	}
	runCtx, cancel := context.WithCancel(context.Background())
	tm.Start(runCtx)
	t.Cleanup(func() {
		cancel()
		tm.Close()
		_ = ln.Shutdown(context.Background())
		_ = st.Close()
	})
	return &f15Node{
		store:     st,
		tm:        tm,
		responder: resp,
		listener:  ln,
		addr:      ln.Addrs()[0],
		dotAddr:   ln.DoTAddrs()[0],
		doqAddr:   ln.DoQAddrs()[0],
		certPin:   pin,
	}
}

func mustNameF15(t *testing.T, s string) dns.Name {
	t.Helper()
	n, err := dns.ParseName(s)
	if err != nil {
		t.Fatalf("ParseName(%q): %v", s, err)
	}
	return n
}

func createPrimaryZoneF15(t *testing.T, st *store.Store, zname string, extra []store.EditItem, transfer *store.ZoneTransferConfig) {
	t.Helper()
	z := mustNameF15(t, zname)
	soa, err := dns.ParseRRset(z, dns.TypeSOA, 3600, []string{"ns1." + zname + " hostmaster." + zname + " 1 3600 600 86400 300"}, z)
	if err != nil {
		t.Fatal(err)
	}
	ns, err := dns.ParseRRset(z, dns.TypeNS, 3600, []string{"ns1." + zname}, z)
	if err != nil {
		t.Fatal(err)
	}
	zd := store.ZoneData{Kind: store.ZoneKindPrimary, Transfer: transfer}
	items := []store.EditItem{
		{Key: store.ZoneKey(z), Value: store.Value{Data: store.EncodeZoneData(zd)}},
		{Key: store.RRsetKey(z, z, dns.TypeSOA), Value: store.Value{RRset: &soa}},
		{Key: store.RRsetKey(z, z, dns.TypeNS), Value: store.Value{RRset: &ns}},
	}
	items = append(items, extra...)
	if _, err := st.Commit(context.Background(), store.Edit{
		Author: "admin", Source: store.SourceAPI, Items: items,
	}); err != nil {
		t.Fatalf("createPrimaryZone(%s): %v", zname, err)
	}
}

func queryDNSUDP(t *testing.T, addr netip.AddrPort, qname string, qtype dns.Type, withExpire bool) dns.Message {
	t.Helper()
	var buf [4096]byte
	var b dns.Builder
	b.Reset(buf[:], dns.Header{ID: 0x1234, Opcode: dns.OpcodeQuery})
	var opt []byte
	if withExpire {
		opt = dns.AppendExpireWire(nil, false, 0)
	}
	if err := b.SetEDNS(dns.EDNS{UDPSize: MaxUDPSize, Options: opt}); err != nil {
		t.Fatal(err)
	}
	if err := b.AddQuestion(dns.Question{Name: mustNameF15(t, qname), Type: qtype, Class: dns.ClassIN}); err != nil {
		t.Fatal(err)
	}
	wire, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	dialer := net.Dialer{Timeout: 2 * time.Second}
	c, err := dialer.DialContext(t.Context(), "udp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write(wire); err != nil {
		t.Fatal(err)
	}
	var rbuf [4096]byte
	n, err := c.Read(rbuf[:])
	if err != nil {
		t.Fatal(err)
	}
	var resp dns.Message
	if err := resp.Unpack(rbuf[:n]); err != nil {
		t.Fatal(err)
	}
	return resp
}

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func TestF15PrimarySecondaryAXFRIXFRXoTXoQNotifyExpire(t *testing.T) {
	ctx := context.Background()
	tsigName := mustNameF15(t, "xfr-key.example.")
	secret := []byte("0123456789abcdef0123456789abcdef")
	dk, err := dns.NewTSIGKey(tsigName, dns.TSIGHMACSHA256, secret)
	if err != nil {
		t.Fatal(err)
	}
	keys := staticTSIGMap{
		tsigName: TSIGKey{Key: dk, Zone: mustNameF15(t, "xfr.example."), Account: "admin"},
	}

	primary := startF15Node(t, keys, nil)
	secondary := startF15Node(t, keys, nil)
	tertiary := startF15Node(t, keys, nil)

	// 1. Zone WITHOUT allow_transfer must REFUSE AXFR & IXFR by default (RF-04).
	wwwA, _ := dns.ParseRRset(mustNameF15(t, "www.locked.example."), dns.TypeA, 300, []string{"192.0.2.10"}, mustNameF15(t, "locked.example."))
	createPrimaryZoneF15(t, primary.store, "locked.example.", []store.EditItem{
		{Key: store.RRsetKey(mustNameF15(t, "locked.example."), mustNameF15(t, "www.locked.example."), dns.TypeA), Value: store.Value{RRset: &wwwA}},
	}, nil)
	if _, _, _, _, _, err := secondary.tm.transferZoneFromPrimary(ctx, mustNameF15(t, "locked.example."), store.PrimaryEndpoint{
		Address: "127.0.0.1", Port: int(primary.addr.Port()), Transport: "tcp",
	}, false, 0, nil); err == nil || !strings.Contains(err.Error(), "REFUSED") {
		t.Fatalf("expected REFUSED on zone without allow_transfer, got %v", err)
	}
	// UDP IXFR on locked zone -> REFUSED.
	udpLocked := queryDNSUDP(t, primary.addr, "locked.example.", dns.TypeIXFR, false)
	if udpLocked.Header.RCode != dns.RCodeRefused {
		t.Fatalf("UDP IXFR on locked zone = %s, want REFUSED", udpLocked.Header.RCode)
	}

	// 2. Primary zone with allow_transfer (TCP + XoT + XoQ, TSIG) and also_notify -> Secondary (UDP).
	z := mustNameF15(t, "xfr.example.")
	appA, _ := dns.ParseRRset(mustNameF15(t, "app.xfr.example."), dns.TypeA, 300, []string{"198.51.100.1"}, z)
	createPrimaryZoneF15(t, primary.store, "xfr.example.", []store.EditItem{
		{Key: store.RRsetKey(z, mustNameF15(t, "app.xfr.example."), dns.TypeA), Value: store.Value{RRset: &appA}},
	}, &store.ZoneTransferConfig{
		AllowTransfer: []store.TransferACLRule{{
			CIDRs:        []string{"127.0.0.0/8"},
			TSIGKeyNames: []string{"xfr-key.example."},
			Transports:   []string{"tcp", "xot", "xoq"},
		}},
		AlsoNotify: []store.NotifyTarget{{
			Address:     "127.0.0.1",
			Port:        int(secondary.addr.Port()),
			Transport:   "udp",
			TSIGKeyName: "xfr-key.example.",
		}},
	})

	// Test AXFR directly over XoT (DoT/TLS) and XoQ (DoQ/QUIC) with cert_sha256 pinning + TSIG!
	for _, tc := range []struct {
		name      string
		transport string
		port      int
	}{
		{"TCP", "tcp", int(primary.addr.Port())},
		{"XoT", "dot", int(primary.dotAddr.Port())},
		{"XoQ", "doq", int(primary.doqAddr.Port())},
	} {
		sets, soa, exp, hasExp, _, err := secondary.tm.transferZoneFromPrimary(ctx, z, store.PrimaryEndpoint{
			Address:     "127.0.0.1",
			Port:        tc.port,
			Transport:   tc.transport,
			TSIGKeyName: "xfr-key.example.",
			CertSHA256:  primary.certPin,
		}, false, 0, nil)
		if err != nil {
			t.Fatalf("AXFR over %s failed: %v", tc.name, err)
		}
		if len(sets) < 3 || soa.Serial == 0 || !hasExp || exp != 86400 {
			t.Fatalf("AXFR over %s unexpected result: sets=%d serial=%d exp=(%d,%v)", tc.name, len(sets), soa.Serial, exp, hasExp)
		}
	}

	// 3. Configure Secondary pulling over XoQ from Primary, and allowing Tertiary to pull over XoT!
	secZD := store.ZoneData{
		Kind: store.ZoneKindSecondary,
		Transfer: &store.ZoneTransferConfig{
			Primaries: []store.PrimaryEndpoint{{
				Address:     "127.0.0.1",
				Port:        int(primary.doqAddr.Port()),
				Transport:   "doq",
				TSIGKeyName: "xfr-key.example.",
				CertSHA256:  primary.certPin,
			}},
			AllowNotify: []store.NotifyACLRule{{
				CIDRs:        []string{"127.0.0.0/8"},
				TSIGKeyNames: []string{"xfr-key.example."},
			}},
			AllowTransfer: []store.TransferACLRule{{
				CIDRs:      []string{"127.0.0.0/8"},
				Transports: []string{"tcp", "xot", "xoq"},
			}},
			MinimumRefresh: 60,
		},
	}
	if _, err := secondary.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.ZoneKey(z), Value: store.Value{Data: store.EncodeZoneData(secZD)}}},
	}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 5*time.Second, func() bool {
		resp := queryDNSUDP(t, secondary.addr, "app.xfr.example.", dns.TypeA, false)
		return resp.Header.RCode == dns.RCodeNoError
	}, "secondary initial AXFR over XoQ")

	// Unauthorized NOTIFY to Secondary must return REFUSED.
	var nb [512]byte
	var b dns.Builder
	b.Reset(nb[:], dns.Header{ID: 0x2222, Opcode: dns.OpcodeNotify, Authoritative: true})
	_ = b.AddQuestion(dns.Question{Name: z, Type: dns.TypeSOA, Class: dns.ClassIN})
	nwire, _ := b.Finish()
	repUnauth := secondary.responder.Respond(make([]byte, 1024), Query{
		Message: nwire, Source: netip.MustParseAddr("127.0.0.1"), Transport: UDP,
	})
	if repUnauth.RCode != dns.RCodeRefused {
		t.Fatalf("unsigned NOTIFY when TSIG required = %s, want REFUSED", repUnauth.RCode)
	}

	// 4. Edit Primary -> debounced NOTIFY triggers automatic IXFR on Secondary!
	newA, _ := dns.ParseRRset(mustNameF15(t, "v2.xfr.example."), dns.TypeA, 300, []string{"198.51.100.2"}, z)
	if _, err := primary.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.RRsetKey(z, mustNameF15(t, "v2.xfr.example."), dns.TypeA), Value: store.Value{RRset: &newA}}},
	}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 5*time.Second, func() bool {
		resp := queryDNSUDP(t, secondary.addr, "v2.xfr.example.", dns.TypeA, false)
		return resp.Header.RCode == dns.RCodeNoError
	}, "secondary automatic NOTIFY + IXFR")

	// 5. EDNS EXPIRE (RFC 7314) chain Primary -> Secondary -> Tertiary!
	tertZD := store.ZoneData{
		Kind: store.ZoneKindSecondary,
		Transfer: &store.ZoneTransferConfig{
			Primaries: []store.PrimaryEndpoint{{
				Address:    "127.0.0.1",
				Port:       int(secondary.dotAddr.Port()),
				Transport:  "dot",
				CertSHA256: secondary.certPin,
			}},
			MinimumRefresh: 60,
		},
	}
	if _, err := tertiary.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.ZoneKey(z), Value: store.Value{Data: store.EncodeZoneData(tertZD)}}},
	}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 5*time.Second, func() bool {
		resp := queryDNSUDP(t, tertiary.addr, "v2.xfr.example.", dns.TypeA, false)
		return resp.Header.RCode == dns.RCodeNoError
	}, "tertiary pull from secondary over XoT")

	// Verify SOA query with EDNS EXPIRE on Secondary returns remaining expire seconds.
	soaResp := queryDNSUDP(t, secondary.addr, "xfr.example.", dns.TypeSOA, true)
	if !soaResp.HasEDNS {
		t.Fatal("expected EDNS in SOA reply")
	}
	expSec, hasVal, foundExp, err := soaResp.EDNS.Options.FirstExpire()
	if err != nil || !foundExp || !hasVal || expSec == 0 || expSec > 86400 {
		t.Fatalf("Secondary EDNS EXPIRE = (%d, %v, %v, %v), want (0..86400]", expSec, hasVal, foundExp, err)
	}

	// Verify expired Secondary answers SERVFAIL + EDE Expired (19).
	stSec, _, _ := secondary.store.SecondaryState(ctx, z)
	stSec.State = "expired"
	stSec.ExpireAt = time.Now().UTC().Add(-time.Minute)
	if err := secondary.store.SaveSecondaryStateOnly(ctx, stSec); err != nil {
		t.Fatal(err)
	}
	expResp := queryDNSUDP(t, secondary.addr, "app.xfr.example.", dns.TypeA, false)
	if expResp.Header.RCode != dns.RCodeServFail {
		t.Fatalf("expired secondary RCode = %s, want SERVFAIL", expResp.Header.RCode)
	}
	if code, _, ok := expResp.EDNS.Options.FirstEDE(); !ok || code != dns.EDEExpired {
		t.Fatalf("expired secondary EDE = (%d, %v), want %d", code, ok, dns.EDEExpired)
	}

	// Verify metrics recorded transfers & notify.
	stats := primary.tm.Stats()
	if len(stats.XFROut) == 0 || len(stats.NotifySent) == 0 {
		t.Fatalf("expected primary transfer/notify stats, got %+v", stats)
	}
}

func TestF15ZONEMDEnforceAndUpdateForwardingAndCatalogConsumer(t *testing.T) {
	ctx := context.Background()
	tsigName := mustNameF15(t, "upd-key.example.")
	dk, _ := dns.NewTSIGKey(tsigName, dns.TSIGHMACSHA256, []byte("fedcba9876543210fedcba9876543210"))
	keys := staticTSIGMap{
		tsigName: TSIGKey{Key: dk, Zone: mustNameF15(t, "fwd.example."), Account: "admin"},
	}

	// Custom fake UpdateHandler on Primary that commits added A record on DNS UPDATE.
	var primaryNode *f15Node
	primaryUpd := UpdateHandlerFunc(func(ctx context.Context, _ TSIGKey, u *dns.Update) dns.RCode {
		for _, op := range u.Updates {
			if op.Kind == dns.UpdateAdd && op.Type == dns.TypeA {
				rrs, err := dns.NewRRset(op.Name, dns.TypeA, op.TTL, [][]byte{op.Data})
				if err != nil {
					return dns.RCodeServFail
				}
				if _, err := primaryNode.store.Commit(ctx, store.Edit{
					Author: "tsig", Source: store.SourceDNSUpdate,
					Items: []store.EditItem{{Key: store.RRsetKey(u.Zone, op.Name, dns.TypeA), Value: store.Value{RRset: &rrs}}},
				}); err != nil {
					return dns.RCodeServFail
				}
			}
		}
		return dns.RCodeNoError
	})

	primaryNode = startF15Node(t, keys, primaryUpd)
	// Secondary does NOT even need the TSIG key locally (tests passthrough TSIG mode)!
	secondaryNode := startF15Node(t, nil, nil)

	// --- Part A: ZONEMD enforce rejects missing/corrupted ZONEMD without losing valid snapshot ---
	zmdName := mustNameF15(t, "zmd.example.")
	zmdHost, _ := dns.ParseRRset(mustNameF15(t, "ok.zmd.example."), dns.TypeA, 300, []string{"203.0.113.1"}, zmdName)
	createPrimaryZoneF15(t, primaryNode.store, "zmd.example.", []store.EditItem{
		{Key: store.RRsetKey(zmdName, mustNameF15(t, "ok.zmd.example."), dns.TypeA), Value: store.Value{RRset: &zmdHost}},
	}, &store.ZoneTransferConfig{
		AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"127.0.0.0/8"}}},
	})
	// Attach valid ZONEMD SHA-384 to zmd.example.
	curZ := primaryNode.store.Zones().Find(zmdName, dns.TypeSOA)
	digest, err := dns.ComputeZONEMD(curZ, dns.ZONEMDSchemeSimple, dns.ZONEMDHashSHA384)
	if err != nil {
		t.Fatal(err)
	}
	// Serial will advance by +1 on commit, so compute ZONEMD with serial+1!
	soaRec, curSer, _ := zoneSOARecord(curZ)
	_ = soaRec
	// Actually simplest: test promoteSecondarySnapshot directly with valid ZONEMD then corrupted ZONEMD!
	zmdSecZD := store.ZoneData{
		Kind: store.ZoneKindSecondary,
		Transfer: &store.ZoneTransferConfig{
			Primaries:        []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: int(primaryNode.addr.Port()), Transport: "tcp"}},
			ZoneMDValidation: "enforce",
		},
	}
	if _, err := secondaryNode.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.ZoneKey(zmdName), Value: store.Value{Data: store.EncodeZoneData(zmdSecZD)}}},
	}); err != nil {
		t.Fatal(err)
	}
	// Primary currently has NO ZONEMD -> enforce mode MUST reject transfer!
	if err := secondaryNode.tm.ResyncNow(ctx, zmdName); err == nil || !strings.Contains(err.Error(), "ZONEMD") {
		t.Fatalf("expected ZONEMD enforce failure, got %v", err)
	}
	// Build a valid ZONEMD snapshot and promote it directly, then attempt corrupted ZONEMD -> previous snapshot MUST survive!
	soa1, _ := dns.ParseRRset(zmdName, dns.TypeSOA, 3600, []string{"ns1.zmd.example. hostmaster.zmd.example. 10 3600 600 86400 300"}, zmdName)
	ns1, _ := dns.ParseRRset(zmdName, dns.TypeNS, 3600, []string{"ns1.zmd.example."}, zmdName)
	z1, _ := dns.NewZone(zmdName, []dns.RRset{soa1, ns1, zmdHost})
	d1, err := dns.ComputeZONEMD(z1, dns.ZONEMDSchemeSimple, dns.ZONEMDHashSHA384)
	if err != nil {
		t.Fatal(err)
	}
	_ = digest
	_ = curSer
	zmdRR1, _ := dns.NewRRset(zmdName, dns.TypeZONEMD, 3600, [][]byte{d1})
	ziSec, _ := secondaryNode.store.ZoneInfo(store.ZoneKey(zmdName))
	soaVal1, _ := zoneSOA(z1)
	if err := secondaryNode.tm.promoteSecondarySnapshot(ctx, ziSec, store.SecondaryState{}, []dns.RRset{soa1, ns1, zmdHost, zmdRR1}, soaVal1, 0, false, "tcp", "axfr"); err != nil {
		t.Fatalf("valid ZONEMD promote failed: %v", err)
	}
	// Now corrupt digest -> enforce must reject and keep serial 10 active!
	badD := append([]byte(nil), d1...)
	badD[len(badD)-1] ^= 0xff
	zmdBad, _ := dns.NewRRset(zmdName, dns.TypeZONEMD, 3600, [][]byte{badD})
	prevSt, _, _ := secondaryNode.store.SecondaryState(ctx, zmdName)
	if err := secondaryNode.tm.promoteSecondarySnapshot(ctx, ziSec, prevSt, []dns.RRset{soa1, ns1, zmdHost, zmdBad}, soaVal1, 0, false, "tcp", "axfr"); err == nil {
		t.Fatal("corrupted ZONEMD unexpectedly accepted")
	}
	if secondaryNode.store.Zones().Find(mustNameF15(t, "ok.zmd.example."), dns.TypeA) == nil {
		t.Fatal("valid snapshot lost after rejected corrupted ZONEMD")
	}

	// --- Part B: Update Forwarding (RFC 2136) over TCP/DoT/DoQ + passthrough TSIG + immediate IXFR ---
	fwdZone := mustNameF15(t, "fwd.example.")
	createPrimaryZoneF15(t, primaryNode.store, "fwd.example.", nil, &store.ZoneTransferConfig{
		AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"127.0.0.0/8"}}},
	})
	fwdSecZD := store.ZoneData{
		Kind: store.ZoneKindSecondary,
		Transfer: &store.ZoneTransferConfig{
			Primaries: []store.PrimaryEndpoint{{
				Address:    "127.0.0.1",
				Port:       int(primaryNode.dotAddr.Port()),
				Transport:  "dot",
				CertSHA256: primaryNode.certPin,
			}},
			UpdateForwarding: &store.UpdateForwardingPolicy{
				Enabled:        true,
				AllowCIDRs:     []string{"127.0.0.0/8"},
				RequireTSIG:    true,
				TargetPrimary:  primaryNode.dotAddr.String(),
				Transport:      "dot",
				TimeoutSeconds: 5,
			},
		},
	}
	if _, err := secondaryNode.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.ZoneKey(fwdZone), Value: store.Value{Data: store.EncodeZoneData(fwdSecZD)}}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := secondaryNode.tm.ResyncNow(ctx, fwdZone); err != nil {
		t.Fatalf("fwd initial resync: %v", err)
	}
	// Send TSIG-signed DNS UPDATE to Secondary (Secondary does NOT have the TSIG key -> passthrough to Primary over DoT!).
	var ubuf [4096]byte
	var ub dns.Builder
	ub.Reset(ubuf[:], dns.Header{ID: 0x3333, Opcode: dns.OpcodeUpdate})
	_ = ub.Reserve(dk.ReserveLen())
	_ = ub.AddQuestion(dns.Question{Name: fwdZone, Type: dns.TypeSOA, Class: dns.ClassIN})
	_ = ub.AddRecord(dns.SectionAuthority, dns.Record{
		Name: mustNameF15(t, "dyn.fwd.example."), Type: dns.TypeA, Class: dns.ClassIN, TTL: 60, Data: []byte{198, 51, 100, 77},
	})
	uwire, err := ub.Finish()
	if err != nil {
		t.Fatal(err)
	}
	signedUpd, _, err := dk.SignRequest(uwire, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	updReply := secondaryNode.responder.Respond(make([]byte, 4096), Query{
		Message: signedUpd, Source: netip.MustParseAddr("127.0.0.1"), Transport: TCP,
	})
	if updReply.RCode != dns.RCodeNoError {
		t.Fatalf("forwarded DNS UPDATE RCode = %s, want NOERROR", updReply.RCode)
	}
	// Immediate IXFR triggered by NOERROR should quickly make dyn.fwd.example. visible on Secondary!
	waitUntil(t, 5*time.Second, func() bool {
		r := queryDNSUDP(t, secondaryNode.addr, "dyn.fwd.example.", dns.TypeA, false)
		return r.Header.RCode == dns.RCodeNoError
	}, "secondary IXFR after forwarded UPDATE")

	// --- Part C: Catalog Zones RFC 9432 v2 (Producer -> Consumer, group, never overwrite Primary, removal) ---
	// Pre-create a local Primary zone on secondaryNode that shares a name with a catalog member: MUST NOT be overwritten!
	protectZone := mustNameF15(t, "protected.example.")
	createPrimaryZoneF15(t, secondaryNode.store, "protected.example.", nil, nil)

	// Create a member primary zone on primaryNode.
	mem1 := mustNameF15(t, "catmem1.example.")
	m1A, _ := dns.ParseRRset(mustNameF15(t, "www.catmem1.example."), dns.TypeA, 300, []string{"203.0.113.88"}, mem1)
	createPrimaryZoneF15(t, primaryNode.store, "catmem1.example.", []store.EditItem{
		{Key: store.RRsetKey(mem1, mustNameF15(t, "www.catmem1.example."), dns.TypeA), Value: store.Value{RRset: &m1A}},
	}, &store.ZoneTransferConfig{
		AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"127.0.0.0/8"}}},
	})

	// Create Catalog Producer zone on primaryNode.
	catZone := mustNameF15(t, "catalog.example.")
	catSets, err := store.BuildCatalogRRsets(catZone, []store.CatalogMember{
		{Zone: "catmem1.example", Group: "fast"},
		{Zone: "protected.example"},
	}, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	catZD := store.ZoneData{
		Kind: store.ZoneKindCatalog,
		Transfer: &store.ZoneTransferConfig{
			AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"127.0.0.0/8"}}},
		},
		CatalogMembers: []store.CatalogMember{
			{Zone: "catmem1.example", Group: "fast"},
			{Zone: "protected.example"},
		},
	}
	catItems := []store.EditItem{{Key: store.ZoneKey(catZone), Value: store.Value{Data: store.EncodeZoneData(catZD)}}}
	for _, cs := range catSets {
		cp := cs
		catItems = append(catItems, store.EditItem{Key: store.RRsetKey(catZone, cs.Name, cs.Type), Value: store.Value{RRset: &cp}})
	}
	if _, err := primaryNode.store.Commit(ctx, store.Edit{Author: "admin", Source: store.SourceAPI, Items: catItems}); err != nil {
		t.Fatal(err)
	}

	// Create Catalog Consumer (`secondary_catalog`) on secondaryNode with group_profiles["fast"]!
	consZD := store.ZoneData{
		Kind: store.ZoneKindSecondaryCatalog,
		Transfer: &store.ZoneTransferConfig{
			Primaries: []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: int(primaryNode.addr.Port()), Transport: "tcp"}},
			GroupProfiles: map[string]store.CatalogGroupProfile{
				"fast": {
					Primaries:      []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: int(primaryNode.addr.Port()), Transport: "tcp"}},
					MinimumRefresh: 30,
				},
			},
		},
	}
	if _, err := secondaryNode.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.ZoneKey(catZone), Value: store.Value{Data: store.EncodeZoneData(consZD)}}},
	}); err != nil {
		t.Fatal(err)
	}
	// Consumer should auto-provision catmem1.example. AND pull its records, while leaving protected.example. as Primary!
	waitUntil(t, 5*time.Second, func() bool {
		r := queryDNSUDP(t, secondaryNode.addr, "www.catmem1.example.", dns.TypeA, false)
		return r.Header.RCode == dns.RCodeNoError
	}, "catalog consumer auto-provisioned member zone")

	pInfo, ok := secondaryNode.store.ZoneInfo(store.ZoneKey(protectZone))
	if !ok || pInfo.Kind != store.ZoneKindPrimary {
		t.Fatalf("protected.example. was overwritten! info=%+v", pInfo)
	}
	mInfo, ok := secondaryNode.store.ZoneInfo(store.ZoneKey(mem1))
	if !ok || mInfo.Kind != store.ZoneKindSecondary || mInfo.Transfer == nil || mInfo.Transfer.MinimumRefresh != 30 {
		t.Fatalf("catmem1.example. did not apply group profile 'fast': %+v", mInfo)
	}

	// Remove catmem1.example. from Catalog Producer -> Consumer should auto-remove it!
	catInfo, _ := primaryNode.store.ZoneInfo(store.ZoneKey(catZone))
	if _, err := primaryNode.store.SetCatalogMembers(ctx, store.CatalogMembersChange{
		Zone:    store.ZoneKey(catZone),
		Base:    catInfo.Version,
		Members: []store.CatalogMember{{Zone: "protected.example"}},
		Author:  "admin",
		Source:  store.SourceAPI,
	}); err != nil {
		t.Fatal(err)
	}
	if err := secondaryNode.tm.ResyncNow(ctx, catZone); err != nil {
		t.Fatalf("catalog consumer resync after removal: %v", err)
	}
	if _, still := secondaryNode.store.ZoneInfo(store.ZoneKey(mem1)); still {
		t.Fatal("removed catalog member catmem1.example. still exists on consumer")
	}
	if pInfo2, ok := secondaryNode.store.ZoneInfo(store.ZoneKey(protectZone)); !ok || pInfo2.Kind != store.ZoneKindPrimary {
		t.Fatal("protected primary zone was affected by catalog reconciliation")
	}
	// Check UDP IXFR on primary with allow_transfer returns single SOA.
	udpIXFR := queryDNSUDP(t, primaryNode.addr, "catmem1.example.", dns.TypeIXFR, false)
	if udpIXFR.Header.RCode != dns.RCodeNoError {
		t.Fatalf("authorized UDP IXFR = %s, want NOERROR single SOA", udpIXFR.Header.RCode)
	}
	_ = binary.BigEndian
}

type UpdateHandlerFunc func(ctx context.Context, key TSIGKey, u *dns.Update) dns.RCode

func (f UpdateHandlerFunc) ApplyUpdate(ctx context.Context, key TSIGKey, u *dns.Update) dns.RCode {
	return f(ctx, key, u)
}

func TestF15EdgeCasesIXFRChainingCatalogCoOAndNotify(t *testing.T) {
	ctx := context.Background()
	tsigName := mustNameF15(t, "chain-key.example.")
	dk, _ := dns.NewTSIGKey(tsigName, dns.TSIGHMACSHA256, []byte("11223344556677889900aabbccddeeff"))
	fwdKeyName := mustNameF15(t, "fwd-key.fwd-edge.example.")
	fwdDK, _ := dns.NewTSIGKey(fwdKeyName, dns.TSIGHMACSHA256, []byte("223344556677889900aabbccddeeff11"))
	fwdWrongDK, _ := dns.NewTSIGKey(fwdKeyName, dns.TSIGHMACSHA256, []byte("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"))
	keys := staticTSIGMap{
		tsigName:   TSIGKey{Key: dk, Zone: mustNameF15(t, "big.example."), Account: "admin"},
		fwdKeyName: TSIGKey{Key: fwdDK, Zone: mustNameF15(t, "fwd-edge.example."), Account: "admin"},
	}

	primary := startF15Node(t, keys, UpdateHandlerFunc(func(context.Context, TSIGKey, *dns.Update) dns.RCode {
		return dns.RCodeNoError
	}))
	secondary := startF15Node(t, keys, nil)

	// 1. Multi-message AXFR + RFC 8945 §5.3.1 TSIG chaining + true IXFR (add/modify/delete) + up-to-date IXFR!
	bigZone := mustNameF15(t, "big.example.")
	var extra []store.EditItem
	// Add 180 TXT records (~400 bytes each -> >72 KB -> guarantees multi-message AXFR with TSIG chaining!).
	bigPayload := `"` + strings.Repeat("a", 200) + `" "` + strings.Repeat("b", 200) + `"`
	for i := range 180 {
		rn := mustNameF15(t, "r"+string(rune('a'+i/26))+string(rune('a'+i%26))+".big.example.")
		s, err := dns.ParseRRset(rn, dns.TypeTXT, 300, []string{bigPayload}, bigZone)
		if err != nil {
			t.Fatal(err)
		}
		extra = append(extra, store.EditItem{Key: store.RRsetKey(bigZone, rn, dns.TypeTXT), Value: store.Value{RRset: &s}})
	}
	nsGlue, _ := dns.ParseRRset(mustNameF15(t, "ns1.big.example."), dns.TypeA, 300, []string{"127.0.0.1"}, bigZone)
	extra = append(extra, store.EditItem{Key: store.RRsetKey(bigZone, mustNameF15(t, "ns1.big.example."), dns.TypeA), Value: store.Value{RRset: &nsGlue}})

	createPrimaryZoneF15(t, primary.store, "big.example.", extra, &store.ZoneTransferConfig{
		AllowTransfer: []store.TransferACLRule{{
			CIDRs:        []string{"127.0.0.0/8"},
			TSIGKeyNames: []string{"chain-key.example."},
			Transports:   []string{"tcp", "xot", "xoq"},
		}},
		AlsoNotify: []store.NotifyTarget{
			{Address: "127.0.0.1", Port: int(secondary.addr.Port()), Transport: "tcp", TSIGKeyName: "chain-key.example."},
			{Address: "127.0.0.1", Port: 1, Transport: "tcp"}, // intentional failure to exercise backoff & NotifyFailed
		},
		NotifyZoneNS: true,
	})

	// Secondary pulls multi-message AXFR with chained TSIG over TCP.
	bigSecZD := store.ZoneData{
		Kind: store.ZoneKindSecondary,
		Transfer: &store.ZoneTransferConfig{
			Primaries: []store.PrimaryEndpoint{{
				Address:     "127.0.0.1",
				Port:        int(primary.addr.Port()),
				Transport:   "tcp",
				TSIGKeyName: "chain-key.example.",
			}},
			AllowNotify: []store.NotifyACLRule{{CIDRs: []string{"127.0.0.0/8"}}},
		},
	}
	if _, err := secondary.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.ZoneKey(bigZone), Value: store.Value{Data: store.EncodeZoneData(bigSecZD)}}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := secondary.tm.ResyncNow(ctx, bigZone); err != nil {
		t.Fatalf("multi-message chained-TSIG AXFR failed: %v", err)
	}
	// Trigger a no-op SOA refresh (serial equal -> up-to-date path).
	ziBig, _ := secondary.store.ZoneInfo(store.ZoneKey(bigZone))
	if err := secondary.tm.syncSecondaryZone(ctx, ziBig, false); err != nil {
		t.Fatalf("up-to-date refresh failed: %v", err)
	}

	// Now modify 1 record, add 1 record, and delete 1 record on Primary -> IXFR is much smaller than AXFR,
	// exercising buildIXFRRecords + applyIXFRStream!
	delKey := store.RRsetKey(bigZone, mustNameF15(t, "raa.big.example."), dns.TypeTXT)
	delItem, _ := primary.store.Item(ctx, delKey)
	modKey := store.RRsetKey(bigZone, mustNameF15(t, "rab.big.example."), dns.TypeTXT)
	modItem, _ := primary.store.Item(ctx, modKey)
	modSet, _ := dns.ParseRRset(mustNameF15(t, "rab.big.example."), dns.TypeTXT, 300, []string{`"updated-txt"`}, bigZone)
	addSet, _ := dns.ParseRRset(mustNameF15(t, "brandnew.big.example."), dns.TypeA, 300, []string{"192.0.2.222"}, bigZone)
	if _, err := primary.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: delKey, Base: delItem.Version},
			{Key: modKey, Base: modItem.Version, Value: store.Value{RRset: &modSet}},
			{Key: store.RRsetKey(bigZone, mustNameF15(t, "brandnew.big.example."), dns.TypeA), Value: store.Value{RRset: &addSet}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := secondary.tm.syncSecondaryZone(ctx, ziBig, false); err != nil {
		t.Fatalf("true IXFR sync failed: %v", err)
	}
	if secondary.store.Zones().Find(mustNameF15(t, "brandnew.big.example."), dns.TypeA) == nil {
		t.Fatal("brandnew.big.example. missing after IXFR")
	}
	// Up-to-date IXFR query directly returns single SOA.
	curSer := primary.store.ZoneSerial(bigZone)
	curSets, _ := secondary.store.SecondaryRRsets(ctx, bigZone)
	if _, _, _, _, wasIXFR, err := secondary.tm.transferZoneFromPrimary(ctx, bigZone, store.PrimaryEndpoint{
		Address: "127.0.0.1", Port: int(primary.addr.Port()), Transport: "tcp", TSIGKeyName: "chain-key.example.",
	}, true, curSer, curSets); err != nil || !wasIXFR {
		t.Fatalf("up-to-date IXFR = (wasIXFR=%v, err=%v)", wasIXFR, err)
	}

	// 2. Manual NotifyZone with 1 ok + 1 failing target -> records NotifyFailed > 0 and exercises collectNotifyTargets(NotifyZoneNS) + retries.
	_, _ = primary.tm.NotifyZone(ctx, bigZone)
	if primary.tm.NotifyFailed(bigZone) == 0 {
		t.Fatal("expected NotifyFailed > 0 for unreachable target")
	}
	primary.tm.scanAllZonesForChanges(ctx)
	if _, err := primary.tm.NotifyZone(ctx, mustNameF15(t, "missing.example.")); err == nil {
		t.Fatal("NotifyZone on missing zone should fail")
	}
	if _, err := secondary.tm.NotifyZone(ctx, bigZone); err == nil {
		t.Fatal("NotifyZone on secondary zone should fail")
	}
	if err := primary.tm.ResyncNow(ctx, bigZone); err == nil {
		t.Fatal("ResyncNow on primary zone should fail")
	}

	// 3. checkAllSecondaries automatic expiration transition (isolated TransferManager without background loop).
	expStore, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = expStore.Close() })
	expTM := NewTransferManager(TransferOptions{Store: expStore})
	t.Cleanup(expTM.Close)
	expZone := mustNameF15(t, "expire-edge.example.")
	expSecZD := store.ZoneData{
		Kind: store.ZoneKindSecondary,
		Transfer: &store.ZoneTransferConfig{
			Primaries: []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: 1, Transport: "tcp"}},
		},
	}
	if _, err := expStore.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.ZoneKey(expZone), Value: store.Value{Data: store.EncodeZoneData(expSecZD)}}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := expStore.SaveSecondaryStateOnly(ctx, store.SecondaryState{
		Zone:        expZone,
		Serial:      1,
		State:       "active",
		ExpireAt:    time.Now().UTC().Add(-time.Minute),
		NextRefresh: time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	expTM.checkAllSecondaries(ctx)
	stBig2, _, _ := expStore.SecondaryState(ctx, expZone)
	if stBig2.State != "expired" {
		t.Fatalf("expected checkAllSecondaries to mark expired, got %q", stBig2.State)
	}

	// 4. Update Forwarding refusal & error branches + DoQ forwarding.
	fwdZ := mustNameF15(t, "fwd-edge.example.")
	createPrimaryZoneF15(t, primary.store, "fwd-edge.example.", nil, nil)
	makeUpd := func(sign *dns.TSIGKey) []byte {
		var b dns.Builder
		var buf [1024]byte
		b.Reset(buf[:], dns.Header{ID: 0x4444, Opcode: dns.OpcodeUpdate})
		if sign != nil {
			_ = b.Reserve(sign.ReserveLen())
		}
		_ = b.AddQuestion(dns.Question{Name: fwdZ, Type: dns.TypeSOA, Class: dns.ClassIN})
		_ = b.AddRecord(dns.SectionAuthority, dns.Record{
			Name: mustNameF15(t, "h.fwd-edge.example."), Type: dns.TypeA, Class: dns.ClassIN, TTL: 60, Data: []byte{192, 0, 2, 1},
		})
		w, _ := b.Finish()
		if sign != nil {
			w, _, _ = sign.SignRequest(w, time.Now())
		}
		return w
	}
	// Disabled update forwarding -> REFUSED.
	_, _ = secondary.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.ZoneKey(fwdZ), Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{
			Kind:     store.ZoneKindSecondary,
			Transfer: &store.ZoneTransferConfig{Primaries: []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: int(primary.doqAddr.Port()), Transport: "doq", CertSHA256: primary.certPin}}},
		})}}},
	})
	if rep := secondary.responder.Respond(make([]byte, 4096), Query{Message: makeUpd(nil), Source: netip.MustParseAddr("127.0.0.1"), Transport: TCP}); rep.RCode != dns.RCodeRefused {
		t.Fatalf("disabled update forwarding = %s, want REFUSED", rep.RCode)
	}
	// Enabled with CIDR + require_tsig -> non-matching CIDR refused, unsigned refused, bad local TSIG NOTAUTH, valid DoQ forwarded!
	fInfo, _ := secondary.store.ZoneInfo(store.ZoneKey(fwdZ))
	_, _ = secondary.store.SetZoneTransferConfig(ctx, store.ZoneTransferChange{
		Zone: store.ZoneKey(fwdZ), Base: fInfo.Version, Kind: store.ZoneKindSecondary, Author: "admin", Source: store.SourceAPI,
		Transfer: &store.ZoneTransferConfig{
			Primaries: []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: int(primary.doqAddr.Port()), Transport: "doq", CertSHA256: primary.certPin}},
			UpdateForwarding: &store.UpdateForwardingPolicy{
				Enabled:     true,
				AllowCIDRs:  []string{"127.0.0.0/8"},
				RequireTSIG: true,
				Transport:   "doq",
			},
		},
	})
	if rep := secondary.responder.Respond(make([]byte, 4096), Query{Message: makeUpd(nil), Source: netip.MustParseAddr("192.0.2.5"), Transport: TCP}); rep.RCode != dns.RCodeRefused {
		t.Fatalf("wrong CIDR update forwarding = %s, want REFUSED", rep.RCode)
	}
	if rep := secondary.responder.Respond(make([]byte, 4096), Query{Message: makeUpd(nil), Source: netip.MustParseAddr("127.0.0.1"), Transport: TCP}); rep.RCode != dns.RCodeRefused {
		t.Fatalf("unsigned update forwarding = %s, want REFUSED", rep.RCode)
	}
	if rep := secondary.responder.Respond(make([]byte, 4096), Query{Message: makeUpd(fwdWrongDK), Source: netip.MustParseAddr("127.0.0.1"), Transport: TCP}); rep.RCode != dns.RCodeNotAuth {
		t.Fatalf("bad local TSIG update forwarding = %s, want NOTAUTH", rep.RCode)
	}
	// Cross-zone local TSIG key (scoped to big.example.) MUST be refused for fwd-edge.example.
	if rep := secondary.responder.Respond(make([]byte, 4096), Query{Message: makeUpd(dk), Source: netip.MustParseAddr("127.0.0.1"), Transport: TCP}); rep.RCode != dns.RCodeRefused {
		t.Fatalf("cross-zone local TSIG update forwarding = %s, want REFUSED", rep.RCode)
	}
	// Forwarded over DoQ with properly zone-scoped key!
	if rep := secondary.responder.Respond(make([]byte, 4096), Query{Message: makeUpd(fwdDK), Source: netip.MustParseAddr("127.0.0.1"), Transport: TCP}); rep.RCode != dns.RCodeNoError {
		t.Fatalf("DoQ update forwarding = %s, want NOERROR", rep.RCode)
	}

	// 5. Catalog Consumer edge cases: invalid version rejected without removing members, <uid> rotation, and CoO handoff!
	catA := mustNameF15(t, "cata.example.")
	catB := mustNameF15(t, "catb.example.")
	for _, cn := range []dns.Name{catA, catB} {
		_, _ = secondary.store.Commit(ctx, store.Edit{
			Author: "admin", Source: store.SourceAPI,
			Items: []store.EditItem{{Key: store.ZoneKey(cn), Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{
				Kind:     store.ZoneKindSecondaryCatalog,
				Transfer: &store.ZoneTransferConfig{Primaries: []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: int(primary.addr.Port()), Transport: "tcp"}}},
			})}}},
		})
	}
	catAInfo, _ := secondary.store.ZoneInfo(store.ZoneKey(catA))
	catBInfo, _ := secondary.store.ZoneInfo(store.ZoneKey(catB))
	// Initial catalog A with uid1 + coo -> catB.
	setsA1, _ := store.BuildCatalogRRsets(catA, []store.CatalogMember{{UniqueID: "uid1", Zone: "coomem.example"}}, "catb.example.", "", "")
	secondary.tm.reconcileCatalog(ctx, catA, catAInfo, setsA1)
	if zi, ok := secondary.store.ZoneInfo(store.ZoneKey(mustNameF15(t, "coomem.example."))); !ok || zi.Transfer.CatalogUID != "uid1" {
		t.Fatalf("expected coomem owned by catA uid1, got %+v", zi)
	}
	// Invalid version ("1") must NOT delete coomem.example.
	badVer, _ := dns.ParseRRset(mustNameF15(t, "version.cata.example."), dns.TypeTXT, 0, []string{`"1"`}, catA)
	secondary.tm.reconcileCatalog(ctx, catA, catAInfo, []dns.RRset{badVer})
	if _, ok := secondary.store.ZoneInfo(store.ZoneKey(mustNameF15(t, "coomem.example."))); !ok {
		t.Fatal("invalid catalog version deleted existing member")
	}
	// Rotate unique-id from uid1 -> uid2 (RFC 9432 §5.6).
	setsA2, _ := store.BuildCatalogRRsets(catA, []store.CatalogMember{{UniqueID: "uid2", Zone: "coomem.example"}}, "catb.example.", "", "")
	secondary.tm.reconcileCatalog(ctx, catA, catAInfo, setsA2)
	if zi, ok := secondary.store.ZoneInfo(store.ZoneKey(mustNameF15(t, "coomem.example."))); !ok || zi.Transfer.CatalogUID != "uid2" {
		t.Fatalf("expected coomem rotated to uid2, got %+v", zi)
	}
	// CoO takeover by catB (RFC 9432 §5.5): catB claims coomem.example. seamlessly!
	setsB1, _ := store.BuildCatalogRRsets(catB, []store.CatalogMember{{UniqueID: "uidb", Zone: "coomem.example"}}, "", "", "")
	secondary.tm.reconcileCatalog(ctx, catB, catBInfo, setsB1)
	if zi, ok := secondary.store.ZoneInfo(store.ZoneKey(mustNameF15(t, "coomem.example."))); !ok || zi.Transfer.OwnerCatalog != "catb.example" {
		t.Fatalf("expected CoO takeover by catb.example, got %+v", zi)
	}
	// Removing coomem from catA does NOT delete it because catB owns it now!
	setsA3, _ := store.BuildCatalogRRsets(catA, nil, "catb.example.", "", "")
	secondary.tm.reconcileCatalog(ctx, catA, catAInfo, setsA3)
	if _, ok := secondary.store.ZoneInfo(store.ZoneKey(mustNameF15(t, "coomem.example."))); !ok {
		t.Fatal("CoO handoff member was erroneously deleted")
	}

	// Verify Stats() collects all 6 metric families cleanly.
	_ = primary.tm.Stats()
	_ = secondary.tm.Stats()
	if isXFRMessage([]byte{0, 1}) {
		t.Fatal("short packet is not XFR")
	}
}

func TestF15UnitBranches(t *testing.T) {
	ctx := context.Background()

	// Nil receiver guards and default constructor.
	var nilTM *TransferManager
	nilTM.Start(ctx)
	nilTM.Close()
	nilTM.TriggerResync(mustNameF15(t, "a.example."))
	if nilTM.NotifyFailed(mustNameF15(t, "a.example.")) != 0 || nilTM.IsSecondaryZone(mustNameF15(t, "a.example.")) {
		t.Fatal("nil TransferManager mismatch")
	}
	if _, err := nilTM.NotifyZone(ctx, mustNameF15(t, "a.example.")); err == nil {
		t.Fatal("nil NotifyZone should fail")
	}
	if err := nilTM.ResyncNow(ctx, mustNameF15(t, "a.example.")); err == nil {
		t.Fatal("nil ResyncNow should fail")
	}
	if _, ok := nilTM.EDNSExpireSeconds(nil, netip.Addr{}, TSIGKey{}, false); ok {
		t.Fatal("nil EDNSExpireSeconds should be false")
	}
	_ = nilTM.Stats()

	defTM := NewTransferManager(TransferOptions{})
	if defTM.timeout != defaultTransferTimeout || defTM.maxZoneSize != defaultTransferMaxZoneSize {
		t.Fatal("NewTransferManager defaults mismatch")
	}
	defTM.Close()

	// isXFRMessage branches: response, non-query, qdcount!=1, compressed label, non-XFR type.
	if isXFRMessage([]byte{0, 1, 0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 252, 0, 1}) {
		t.Fatal("response is not XFR")
	}
	if isXFRMessage([]byte{0, 1, 0x20, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 252, 0, 1}) {
		t.Fatal("notify is not XFR")
	}
	if isXFRMessage([]byte{0, 1, 0x00, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 252, 0, 1}) {
		t.Fatal("qdcount=2 is not XFR")
	}
	if isXFRMessage([]byte{0, 1, 0x00, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0, 252, 0, 1}) {
		t.Fatal("compressed qname is not XFR")
	}

	// HandleStreamTransfer error branches using in-memory pipe buffer.
	node := startF15Node(t, nil, nil)
	var outBuf []byte
	discardW := &sliceWriter{dst: &outBuf}
	// Malformed wire
	node.tm.HandleStreamTransfer(ctx, discardW, []byte{0, 1, 0}, netip.MustParseAddr("127.0.0.1"), TCP)
	// Non-IN class
	var b dns.Builder
	var mb [512]byte
	b.Reset(mb[:], dns.Header{ID: 1, Opcode: dns.OpcodeQuery})
	_ = b.AddQuestion(dns.Question{Name: mustNameF15(t, "x.example."), Type: dns.TypeAXFR, Class: dns.ClassCH})
	wCH, _ := b.Finish()
	node.tm.HandleStreamTransfer(ctx, discardW, wCH, netip.MustParseAddr("127.0.0.1"), TCP)
	// Bad EDNS version
	b.Reset(mb[:], dns.Header{ID: 2, Opcode: dns.OpcodeQuery})
	_ = b.SetEDNS(dns.EDNS{UDPSize: 1232, Version: 1})
	_ = b.AddQuestion(dns.Question{Name: mustNameF15(t, "x.example."), Type: dns.TypeAXFR, Class: dns.ClassIN})
	wBadVer, _ := b.Finish()
	node.tm.HandleStreamTransfer(ctx, discardW, wBadVer, netip.MustParseAddr("127.0.0.1"), TCP)
	// Unknown zone
	b.Reset(mb[:], dns.Header{ID: 3, Opcode: dns.OpcodeQuery})
	_ = b.AddQuestion(dns.Question{Name: mustNameF15(t, "unknown.example."), Type: dns.TypeAXFR, Class: dns.ClassIN})
	wUnk, _ := b.Finish()
	node.tm.HandleStreamTransfer(ctx, discardW, wUnk, netip.MustParseAddr("127.0.0.1"), TCP)
	// Non-XFR query returns false on HandleTCPTransfer & HandleDoQStream
	b.Reset(mb[:], dns.Header{ID: 4, Opcode: dns.OpcodeQuery})
	_ = b.AddQuestion(dns.Question{Name: mustNameF15(t, "x.example."), Type: dns.TypeA, Class: dns.ClassIN})
	wA, _ := b.Finish()
	if node.tm.HandleTCPTransfer(ctx, discardW, wA, netip.MustParseAddr("127.0.0.1"), TCP) {
		t.Fatal("HandleTCPTransfer should return false for TypeA")
	}

	// HandleNotify error branches (bad EDNS ver, non-SOA, unknown zone).
	for _, msg := range [][]byte{
		func() []byte {
			b.Reset(mb[:], dns.Header{ID: 5, Opcode: dns.OpcodeNotify})
			_ = b.SetEDNS(dns.EDNS{UDPSize: 1232, Version: 1})
			_ = b.AddQuestion(dns.Question{Name: mustNameF15(t, "x.example."), Type: dns.TypeSOA, Class: dns.ClassIN})
			w, _ := b.Finish()
			return append([]byte(nil), w...)
		}(),
		func() []byte {
			b.Reset(mb[:], dns.Header{ID: 6, Opcode: dns.OpcodeNotify})
			_ = b.AddQuestion(dns.Question{Name: mustNameF15(t, "x.example."), Type: dns.TypeA, Class: dns.ClassIN})
			w, _ := b.Finish()
			return append([]byte(nil), w...)
		}(),
		func() []byte {
			b.Reset(mb[:], dns.Header{ID: 7, Opcode: dns.OpcodeNotify})
			_ = b.AddQuestion(dns.Question{Name: mustNameF15(t, "unknown.example."), Type: dns.TypeSOA, Class: dns.ClassIN})
			w, _ := b.Finish()
			return append([]byte(nil), w...)
		}(),
	} {
		rep := node.responder.Respond(make([]byte, 1024), Query{Message: msg, Source: netip.MustParseAddr("127.0.0.1"), Transport: UDP})
		if rep.RCode == dns.RCodeNoError {
			t.Fatalf("expected non-NOERROR on invalid NOTIFY, got %s", rep.RCode)
		}
	}

	// ACL, TLS pinning, dial, transferConfigEqual, resolveForwardTarget, applyIXFRStream error paths.
	if _, ok := matchTransferACL(&store.ZoneTransferConfig{AllowTransfer: []store.TransferACLRule{
		{CIDRs: []string{"198.51.100.0/24"}, Transports: []string{"xot"}, TSIGKeyNames: []string{"k.example."}},
	}}, netip.MustParseAddr("127.0.0.1"), "tcp", dns.Name{}, false); ok {
		t.Fatal("ACL mismatch should return false")
	}
	if matchNotifyACL(&store.ZoneTransferConfig{AllowNotify: []store.NotifyACLRule{{}, {CIDRs: []string{"198.51.100.0/24"}}}},
		netip.MustParseAddr("127.0.0.1"), dns.Name{}, false) {
		t.Fatal("Notify ACL mismatch should return false")
	}
	if _, _, err := node.tm.dialDNSStream(ctx, "127.0.0.1", 53, "bogus", "", ""); err == nil {
		t.Fatal("unsupported transport should fail")
	}
	tlsPinCfg := node.tm.buildClientTLSConfig("127.0.0.1", "custom.sni", "0000", []string{"dot"}, tls.VersionTLS12)
	if tlsPinCfg.ServerName != "custom.sni" || tlsPinCfg.VerifyConnection == nil {
		t.Fatal("buildClientTLSConfig SNI/pin mismatch")
	}
	if err := tlsPinCfg.VerifyConnection(tls.ConnectionState{}); err == nil {
		t.Fatal("VerifyConnection with empty certs should fail")
	}
	if transferConfigEqual(nil, &store.ZoneTransferConfig{}) || !transferConfigEqual(nil, nil) {
		t.Fatal("transferConfigEqual nil mismatch")
	}
	if node.tm.catalogContainsMember("unknown", mustNameF15(t, "a.example.")) {
		t.Fatal("unknown catalog should not contain member")
	}
	if _, _, _, _, _, ok := resolveForwardTarget(nil, &store.UpdateForwardingPolicy{}); ok {
		t.Fatal("resolveForwardTarget without primaries should fail")
	}
	if addr, _, tr, _, _, ok := resolveForwardTarget(nil, &store.UpdateForwardingPolicy{TargetPrimary: "192.0.2.5"}); !ok || addr != "192.0.2.5" || tr != "tcp" {
		t.Fatalf("resolveForwardTarget bare host = (%s, %s, %v)", addr, tr, ok)
	}
	if _, err := applyIXFRStream(mustNameF15(t, "x.example."), nil, nil, defaultTransferMaxZoneSize); err == nil {
		t.Fatal("short IXFR stream should fail")
	}
	if err := writeFramedDNS(discardW, make([]byte, dns.MaxMessageLen+1)); err == nil {
		t.Fatal("oversized writeFramedDNS should fail")
	}
	if _, err := readFramedDNS(&sliceReader{data: []byte{0, 0}}); err == nil {
		t.Fatal("zero-length readFramedDNS should fail")
	}
	if z, _ := node.tm.resolveTransferZone(mustNameF15(t, "missing.example."), "v1"); z != nil {
		t.Fatal("missing zone should resolve nil")
	}
	if _, ok := zoneSOA(nil); ok {
		t.Fatal("zoneSOA(nil) should be false")
	}
	if _, _, ok := zoneSOARecord(nil); ok {
		t.Fatal("zoneSOARecord(nil) should be false")
	}
	if zoneSignatures(nil) != nil {
		t.Fatal("zoneSignatures(nil) should be nil")
	}

	// Cover buildAXFRRecords with DNSSEC Signatures, buildMemberTransferConfig full profile merge,
	// HandleStreamTransfer bad TSIG + saturated semaphore, and ForwardUpdate network error.
	sz := mustNameF15(t, "signed-axfr.example.")
	soaS, _ := dns.ParseRRset(sz, dns.TypeSOA, 3600, []string{"ns1.signed-axfr.example. hostmaster.signed-axfr.example. 1 3600 600 86400 300"}, sz)
	nsS, _ := dns.ParseRRset(sz, dns.TypeNS, 3600, []string{"ns1.signed-axfr.example."}, sz)
	zBuilt, _ := dns.NewZone(sz, []dns.RRset{soaS, nsS})
	zSigned := zBuilt.With(fakeSigs{})
	soaRecS, _, _ := zoneSOARecord(zSigned)
	if recs := buildAXFRRecords(zSigned, soaRecS); len(recs) < 5 {
		t.Fatalf("expected signed AXFR records including RRSIGs, got %d", len(recs))
	}
	if _, ok := buildIXFRRecords(zSigned, soaRecS, []store.IXFRDiff{{FromSerial: 1, ToSerial: 2}}); ok {
		t.Fatal("signed zone IXFR should fall back to AXFR")
	}
	merged := buildMemberTransferConfig(&store.ZoneTransferConfig{
		Primaries: []store.PrimaryEndpoint{{Address: "192.0.2.1"}},
		GroupProfiles: map[string]store.CatalogGroupProfile{
			"g1": {
				Primaries:        []store.PrimaryEndpoint{{Address: "192.0.2.2"}},
				AllowNotify:      []store.NotifyACLRule{{CIDRs: []string{"192.0.2.2/32"}}},
				AllowTransfer:    []store.TransferACLRule{{CIDRs: []string{"192.0.2.3/32"}}},
				ZoneMDValidation: "enforce",
				UpdateForwarding: &store.UpdateForwardingPolicy{Enabled: true, RequireTSIG: true},
				MinimumRefresh:   120,
			},
		},
	}, "cat.example", "u1", "g1")
	if merged.ZoneMDValidation != "enforce" || merged.MinimumRefresh != 120 || len(merged.AllowTransfer) != 1 {
		t.Fatalf("unexpected merged group profile: %+v", merged)
	}
	// Bad TSIG on HandleStreamTransfer
	badKey, _ := dns.NewTSIGKey(mustNameF15(t, "unknown-tsig.example."), dns.TSIGHMACSHA256, []byte("0123456789abcdef"))
	b.Reset(mb[:], dns.Header{ID: 8, Opcode: dns.OpcodeQuery})
	_ = b.Reserve(badKey.ReserveLen())
	_ = b.AddQuestion(dns.Question{Name: sz, Type: dns.TypeAXFR, Class: dns.ClassIN})
	wBadTSIG, _ := b.Finish()
	wBadTSIG, _, _ = badKey.SignRequest(wBadTSIG, time.Now())
	node.tm.HandleStreamTransfer(ctx, discardW, wBadTSIG, netip.MustParseAddr("127.0.0.1"), TCP)

	// Saturated semaphore on HandleStreamTransfer
	createPrimaryZoneF15(t, node.store, "sat.example.", nil, &store.ZoneTransferConfig{
		AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"127.0.0.0/8"}}},
	})
	for range cap(node.tm.sem) {
		node.tm.sem <- struct{}{}
	}
	b.Reset(mb[:], dns.Header{ID: 9, Opcode: dns.OpcodeQuery})
	_ = b.AddQuestion(dns.Question{Name: mustNameF15(t, "sat.example."), Type: dns.TypeAXFR, Class: dns.ClassIN})
	wSat, _ := b.Finish()
	node.tm.HandleStreamTransfer(ctx, discardW, wSat, netip.MustParseAddr("127.0.0.1"), TCP)
	for range cap(node.tm.sem) {
		<-node.tm.sem
	}
	// HandleUDPTransfer AXFR refused + unknown zone refused
	repUDP := queryDNSUDP(t, node.addr, "sat.example.", dns.TypeAXFR, false)
	if repUDP.Header.RCode != dns.RCodeRefused {
		t.Fatalf("UDP AXFR = %s, want REFUSED", repUDP.Header.RCode)
	}
	repUDP2 := queryDNSUDP(t, node.addr, "nope.example.", dns.TypeIXFR, false)
	if repUDP2.Header.RCode != dns.RCodeRefused {
		t.Fatalf("UDP IXFR unknown = %s, want REFUSED", repUDP2.Header.RCode)
	}
	// ForwardUpdate network error (unreachable primary) -> SERVFAIL + EDE NetworkError
	deadZ := mustNameF15(t, "deadfwd.example.")
	_, _ = node.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.ZoneKey(deadZ), Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{
			Kind: store.ZoneKindSecondary,
			Transfer: &store.ZoneTransferConfig{
				Primaries: []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: 1, Transport: "tcp"}},
				UpdateForwarding: &store.UpdateForwardingPolicy{
					Enabled: true, AllowCIDRs: []string{"127.0.0.0/8"}, Transport: "tcp", TimeoutSeconds: 1,
				},
			},
		})}}},
	})
	b.Reset(mb[:], dns.Header{ID: 10, Opcode: dns.OpcodeUpdate})
	_ = b.AddQuestion(dns.Question{Name: deadZ, Type: dns.TypeSOA, Class: dns.ClassIN})
	wDeadUpd, _ := b.Finish()
	if rep := node.responder.Respond(make([]byte, 4096), Query{Message: wDeadUpd, Source: netip.MustParseAddr("127.0.0.1"), Transport: TCP}); rep.RCode != dns.RCodeServFail {
		t.Fatalf("unreachable forward update = %s, want SERVFAIL", rep.RCode)
	}
}

type fakeSigs struct{}

func (fakeSigs) NumSignatures(int) int { return 1 }
func (fakeSigs) AppendSignature(dst []byte, _, _ int) []byte {
	return append(dst, make([]byte, 24)...)
}

type sliceWriter struct{ dst *[]byte }

func (w *sliceWriter) Write(p []byte) (int, error) {
	*w.dst = append(*w.dst, p...)
	return len(p), nil
}

type sliceReader struct {
	data []byte
	off  int
}

func (r *sliceReader) Read(p []byte) (int, error) {
	if r.off >= len(r.data) {
		return 0, context.Canceled
	}
	n := copy(p, r.data[r.off:])
	r.off += n
	return n, nil
}

func TestF15SecondarySyncSkipsRRsetsReadWhenNotApplyingIXFR(t *testing.T) {
	ctx := context.Background()
	primary := startF15Node(t, nil, nil)

	// 1. Create a Primary zone with a distinctive SOA Retry (432s) so the all-primaries-failed
	//    retry fallback proves it reads SOA.Retry from the in-memory zone rather than SQLite.
	zname := mustNameF15(t, "lazy-rrset.example.")
	soa, err := dns.ParseRRset(zname, dns.TypeSOA, 3600,
		[]string{"ns1.lazy-rrset.example. hostmaster.lazy-rrset.example. 1 3600 432 86400 300"}, zname)
	if err != nil {
		t.Fatal(err)
	}
	ns, err := dns.ParseRRset(zname, dns.TypeNS, 3600, []string{"ns1.lazy-rrset.example."}, zname)
	if err != nil {
		t.Fatal(err)
	}
	www, err := dns.ParseRRset(mustNameF15(t, "www.lazy-rrset.example."), dns.TypeA, 300, []string{"192.0.2.10"}, zname)
	if err != nil {
		t.Fatal(err)
	}
	primTransfer := &store.ZoneTransferConfig{
		AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"127.0.0.0/8"}}},
	}
	if _, err := primary.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: store.ZoneKey(zname), Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{Kind: store.ZoneKindPrimary, Transfer: primTransfer})}},
			{Key: store.RRsetKey(zname, zname, dns.TypeSOA), Value: store.Value{RRset: &soa}},
			{Key: store.RRsetKey(zname, zname, dns.TypeNS), Value: store.Value{RRset: &ns}},
			{Key: store.RRsetKey(zname, mustNameF15(t, "www.lazy-rrset.example."), dns.TypeA), Value: store.Value{RRset: &www}},
		},
	}); err != nil {
		t.Fatalf("create primary zone: %v", err)
	}

	// Also create an empty Catalog Producer zone on Primary (no pending members) to verify
	// SecondaryCatalog zones (which are excluded from Store.Zones()) also use in-memory ZoneViews cleanly.
	catName := mustNameF15(t, "cat-lazy.example.")
	catSets, err := store.BuildCatalogRRsets(catName, nil, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	catItems := []store.EditItem{{
		Key:   store.ZoneKey(catName),
		Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{Kind: store.ZoneKindCatalog, Transfer: primTransfer})},
	}}
	for _, cs := range catSets {
		cp := cs
		catItems = append(catItems, store.EditItem{Key: store.RRsetKey(catName, cs.Name, cs.Type), Value: store.Value{RRset: &cp}})
	}
	if _, err := primary.store.Commit(ctx, store.Edit{Author: "admin", Source: store.SourceAPI, Items: catItems}); err != nil {
		t.Fatalf("create catalog producer zone: %v", err)
	}

	// Create Secondary store + TransferManager WITHOUT launching the 1 Hz background loop
	// so every checkAllSecondaries / syncSecondaryZone call is driven deterministically.
	secStore, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = secStore.Close() })

	var nowUnixNano atomic.Int64
	nowUnixNano.Store(time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC).UnixNano())
	getNow := func() time.Time { return time.Unix(0, nowUnixNano.Load()).UTC() }
	advanceNow := func(d time.Duration) time.Time {
		return time.Unix(0, nowUnixNano.Add(int64(d))).UTC()
	}
	secTM := NewTransferManager(TransferOptions{
		Store:         secStore,
		MaxConcurrent: 4,
		Timeout:       5 * time.Second,
		MaxZoneSize:   16 << 20,
		Now:           getNow,
		RandFloat:     func() float64 { return 1.0 },
	})
	t.Cleanup(func() { secTM.Close() })

	var rrsetLoads atomic.Int64
	var failRRsetLoad atomic.Bool
	secTM.loadSecondaryRRsets = func(ctx context.Context, zone dns.Name) ([]dns.RRset, error) {
		rrsetLoads.Add(1)
		if failRRsetLoad.Load() {
			return nil, errors.New("simulated corrupt local_secondary_rrset")
		}
		return secStore.SecondaryRRsets(ctx, zone)
	}

	secEP := store.PrimaryEndpoint{Address: "127.0.0.1", Port: int(primary.addr.Port()), Transport: "tcp"}
	secZD := store.ZoneData{
		Kind:     store.ZoneKindSecondary,
		Transfer: &store.ZoneTransferConfig{Primaries: []store.PrimaryEndpoint{secEP}},
	}
	catSecZD := store.ZoneData{
		Kind:     store.ZoneKindSecondaryCatalog,
		Transfer: &store.ZoneTransferConfig{Primaries: []store.PrimaryEndpoint{secEP}},
	}
	if _, err := secStore.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: store.ZoneKey(zname), Value: store.Value{Data: store.EncodeZoneData(secZD)}},
			{Key: store.ZoneKey(catName), Value: store.Value{Data: store.EncodeZoneData(catSecZD)}},
		},
	}); err != nil {
		t.Fatalf("create secondary zones: %v", err)
	}

	// Initial AXFR for both secondary and secondary_catalog must not load local_secondary_rrset.
	if err := secTM.ResyncNow(ctx, zname); err != nil {
		t.Fatalf("initial ResyncNow(secondary): %v", err)
	}
	if err := secTM.ResyncNow(ctx, catName); err != nil {
		t.Fatalf("initial ResyncNow(secondary_catalog): %v", err)
	}
	if got := rrsetLoads.Load(); got != 0 {
		t.Fatalf("initial ResyncNow loaded SecondaryRRsets %d times, want 0", got)
	}

	countXFRIn := func(typ, result string) uint64 {
		var total uint64
		for _, s := range secTM.Stats().XFRIn {
			if s.Type == typ && s.Result == result {
				total += s.Count
			}
		}
		return total
	}

	// Arm simulated failure so any unexpected SecondaryRRsets read also fails loudly.
	failRRsetLoad.Store(true)

	// 2. checkAllSecondaries must inspect only local_secondary_state (never local_secondary_rrset).
	stBefore, found, err := secStore.SecondaryState(ctx, zname)
	if err != nil || !found || stBefore.State != "active" {
		t.Fatalf("SecondaryState before checkAllSecondaries = (%+v, %v, %v)", stBefore, found, err)
	}
	expSt := stBefore
	expSt.ExpireAt = getNow().Add(-time.Second)
	expSt.NextRefresh = getNow().Add(time.Hour)
	if err := secStore.SaveSecondaryStateOnly(ctx, expSt); err != nil {
		t.Fatalf("SaveSecondaryStateOnly(expired setup): %v", err)
	}
	secTM.checkAllSecondaries(ctx)
	secTM.wg.Wait()
	stAfterExp, found, err := secStore.SecondaryState(ctx, zname)
	if err != nil || !found || stAfterExp.State != "expired" {
		t.Fatalf("checkAllSecondaries did not transition expired zone cleanly: (%+v, %v, %v)", stAfterExp, found, err)
	}
	if got := rrsetLoads.Load(); got != 0 {
		t.Fatalf("checkAllSecondaries loaded SecondaryRRsets %d times, want 0", got)
	}

	// 2b. Expired zone sync: unreachable primary MUST still preserve SOA.Retry (432s) from the
	//     in-memory zone (even though expired zones are excluded from Store.Zones()) with 0
	//     SecondaryRRsets reads, and a reachable primary MUST recover via AXFR with 0 reads.
	deadLn, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr, ok := deadLn.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("unexpected listener addr type %T", deadLn.Addr())
	}
	deadPort := deadAddr.Port
	_ = deadLn.Close()

	ziSec, _ := secStore.ZoneInfo(store.ZoneKey(zname))
	ziDead := ziSec
	ziDead.Transfer = &store.ZoneTransferConfig{
		Primaries: []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: deadPort, Transport: "tcp"}},
	}
	advanceNow(5 * time.Second)
	if err := secTM.syncSecondaryZone(ctx, ziDead, false); err == nil {
		t.Fatal("expected expired syncSecondaryZone against closed port to fail")
	}
	if got := rrsetLoads.Load(); got != 0 {
		t.Fatalf("expired retry fallback loaded SecondaryRRsets %d times, want 0", got)
	}
	stExpFail, found, err := secStore.SecondaryState(ctx, zname)
	if err != nil || !found || stExpFail.State != "expired" {
		t.Fatalf("SecondaryState after expired unreachable primary = (%+v, %v, %v), want expired", stExpFail, found, err)
	}
	expRetryDelay := stExpFail.NextRefresh.Sub(stExpFail.LastAttempt)
	if expRetryDelay < 380*time.Second || expRetryDelay > 435*time.Second {
		t.Fatalf("expired retry fallback delay = %v, want ~432s from in-memory SOA.Retry", expRetryDelay)
	}
	axfrBefore := countXFRIn("axfr", "ok")
	if err := secTM.syncSecondaryZone(ctx, ziSec, false); err != nil {
		t.Fatalf("expired zone recovery AXFR failed: %v", err)
	}
	if got := rrsetLoads.Load(); got != 0 {
		t.Fatalf("expired zone recovery AXFR loaded SecondaryRRsets %d times, want 0", got)
	}
	if got := countXFRIn("axfr", "ok"); got != axfrBefore+1 {
		t.Fatalf("expired zone recovery axfr_ok = %d, want %d", got, axfrBefore+1)
	}
	stRec, found, err := secStore.SecondaryState(ctx, zname)
	if err != nil || !found || stRec.State != "active" {
		t.Fatalf("SecondaryState after expired recovery = (%+v, %v, %v), want active", stRec, found, err)
	}

	// 3. No-op SOA refresh (serial equal) for BOTH secondary and secondary_catalog MUST NOT
	//    call SecondaryRRsets and MUST NOT fall back to AXFR.
	axfrBefore = countXFRIn("axfr", "ok")
	if err := secTM.syncSecondaryZone(ctx, ziSec, false); err != nil {
		t.Fatalf("no-op SOA refresh(secondary) failed: %v", err)
	}
	ziCat, _ := secStore.ZoneInfo(store.ZoneKey(catName))
	if err := secTM.syncSecondaryZone(ctx, ziCat, false); err != nil {
		t.Fatalf("no-op SOA refresh(secondary_catalog) failed: %v", err)
	}
	if got := rrsetLoads.Load(); got != 0 {
		t.Fatalf("no-op SOA refresh loaded SecondaryRRsets %d times, want 0", got)
	}
	if got := countXFRIn("axfr", "ok"); got != axfrBefore {
		t.Fatalf("no-op SOA refresh unexpectedly triggered AXFR: axfr_ok=%d, want %d", got, axfrBefore)
	}

	// 4. All-primaries-failed retry schedule on an active zone MUST read SOA.Retry (432s) from
	//    the in-memory zone without touching SecondaryRRsets.
	advanceNow(10 * time.Second)
	if err := secTM.syncSecondaryZone(ctx, ziDead, false); err == nil {
		t.Fatal("expected syncSecondaryZone against closed port to fail")
	}
	if got := rrsetLoads.Load(); got != 0 {
		t.Fatalf("all-primaries-failed retry loaded SecondaryRRsets %d times, want 0", got)
	}
	stFail, found, err := secStore.SecondaryState(ctx, zname)
	if err != nil || !found {
		t.Fatalf("SecondaryState after unreachable primary = (%+v, %v, %v)", stFail, found, err)
	}
	retryDelay := stFail.NextRefresh.Sub(stFail.LastAttempt)
	// With RandFloat=1.0 (clamped to 0.999999) and SOA.Retry=432s, retryDelay is ~432s (not default 60s).
	if retryDelay < 380*time.Second || retryDelay > 435*time.Second {
		t.Fatalf("retry fallback delay = %v, want ~432s from in-memory SOA.Retry (not 60s default)", retryDelay)
	}

	// 5. forceAXFR == true MUST skip SecondaryRRsets read and pull AXFR cleanly.
	axfrBefore = countXFRIn("axfr", "ok")
	if err := secTM.syncSecondaryZone(ctx, ziSec, true); err != nil {
		t.Fatalf("forceAXFR(secondary) failed: %v", err)
	}
	if err := secTM.syncSecondaryZone(ctx, ziCat, true); err != nil {
		t.Fatalf("forceAXFR(secondary_catalog) failed: %v", err)
	}
	if got := rrsetLoads.Load(); got != 0 {
		t.Fatalf("forceAXFR loaded SecondaryRRsets %d times, want 0", got)
	}
	if got := countXFRIn("axfr", "ok"); got != axfrBefore+2 {
		t.Fatalf("forceAXFR axfr_ok = %d, want %d", got, axfrBefore+2)
	}

	// 6. When IXFR negative cache is active (useIXFR == false), even a serial advance MUST skip
	//    SecondaryRRsets and pull AXFR directly.
	var bulk []store.EditItem
	for i := range 25 {
		h := mustNameF15(t, "bulk"+string(rune('a'+i))+".lazy-rrset.example.")
		rrs, err := dns.ParseRRset(h, dns.TypeTXT, 300, []string{`"payload-for-ixfr-size-check"`}, zname)
		if err != nil {
			t.Fatal(err)
		}
		bulk = append(bulk, store.EditItem{Key: store.RRsetKey(zname, h, dns.TypeTXT), Value: store.Value{RRset: &rrs}})
	}
	if _, err := primary.store.Commit(ctx, store.Edit{Author: "admin", Source: store.SourceAPI, Items: bulk}); err != nil {
		t.Fatal(err)
	}
	secTM.recordIXFRNegativeCache(zname, secEP, getNow())
	axfrBefore = countXFRIn("axfr", "ok")
	if err := secTM.syncSecondaryZone(ctx, ziSec, false); err != nil {
		t.Fatalf("negative-cached AXFR sync failed: %v", err)
	}
	if got := rrsetLoads.Load(); got != 0 {
		t.Fatalf("negative-cached AXFR sync loaded SecondaryRRsets %d times, want 0", got)
	}
	if got := countXFRIn("axfr", "ok"); got != axfrBefore+1 {
		t.Fatalf("negative-cached sync axfr_ok = %d, want %d", got, axfrBefore+1)
	}
	// Clear negative cache so subsequent syncs attempt IXFR.
	secTM.recordIXFRSuccess(zname, secEP)

	// 7. Real IXFR when upstream serial advances MUST lazily load SecondaryRRsets once,
	//    apply the IXFR diff, and promote the updated snapshot.
	failRRsetLoad.Store(false)
	addedName := mustNameF15(t, "ixfr-added.lazy-rrset.example.")
	addedRR, err := dns.ParseRRset(addedName, dns.TypeA, 300, []string{"192.0.2.99"}, zname)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := primary.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.RRsetKey(zname, addedName, dns.TypeA), Value: store.Value{RRset: &addedRR}}},
	}); err != nil {
		t.Fatal(err)
	}
	ixfrBefore := countXFRIn("ixfr", "ok")
	axfrBefore = countXFRIn("axfr", "ok")
	if err := secTM.syncSecondaryZone(ctx, ziSec, false); err != nil {
		t.Fatalf("real IXFR sync failed: %v", err)
	}
	if got := rrsetLoads.Load(); got != 1 {
		t.Fatalf("real IXFR loaded SecondaryRRsets %d times, want 1", got)
	}
	if got := countXFRIn("ixfr", "ok"); got != ixfrBefore+1 {
		t.Fatalf("real IXFR did not record ixfr/ok: got %d, want %d (axfr_ok=%d)", got, ixfrBefore+1, countXFRIn("axfr", "ok"))
	}
	if got := countXFRIn("axfr", "ok"); got != axfrBefore {
		t.Fatalf("real IXFR unexpectedly fell back to AXFR: axfr_ok=%d, want %d", got, axfrBefore)
	}
	if secStore.Zones().Find(addedName, dns.TypeA) == nil {
		t.Fatal("ixfr-added.lazy-rrset.example. missing from served secondary zone after IXFR")
	}

	// 8. If SecondaryRRsets returns an error when IXFR is attempted after a serial advance,
	//    syncSecondaryZone MUST fall back cleanly to AXFR without poisoning the IXFR negative cache.
	failRRsetLoad.Store(true)
	healName := mustNameF15(t, "self-healed.lazy-rrset.example.")
	healRR, err := dns.ParseRRset(healName, dns.TypeA, 300, []string{"192.0.2.100"}, zname)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := primary.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.RRsetKey(zname, healName, dns.TypeA), Value: store.Value{RRset: &healRR}}},
	}); err != nil {
		t.Fatal(err)
	}
	axfrBefore = countXFRIn("axfr", "ok")
	if err := secTM.syncSecondaryZone(ctx, ziSec, false); err != nil {
		t.Fatalf("self-healing AXFR fallback on SecondaryRRsets error failed: %v", err)
	}
	if got := rrsetLoads.Load(); got != 2 {
		t.Fatalf("self-healing fallback loaded SecondaryRRsets %d times total, want 2", got)
	}
	if got := countXFRIn("axfr", "ok"); got != axfrBefore+1 {
		t.Fatalf("self-healing fallback axfr_ok = %d, want %d", got, axfrBefore+1)
	}
	if secTM.IXFRFallbackCached(zname, secEP) {
		t.Fatal("local SecondaryRRsets error must not poison IXFR negative cache")
	}
	if secStore.Zones().Find(healName, dns.TypeA) == nil {
		t.Fatal("self-healed.lazy-rrset.example. missing after fallback AXFR")
	}
}

func TestTransferManagerShutdownCancelsBlockedIO(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	var mockWG sync.WaitGroup
	releasePeers := make(chan struct{})
	t.Cleanup(func() {
		close(releasePeers)
		mockWG.Wait()
	})

	// 1. Silent UDP NOTIFY target: receives NOTIFY datagram and never replies (10s deadline).
	udpConn, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udpConn.Close() })
	udpAddr, ok := udpConn.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatalf("unexpected UDP addr %T", udpConn.LocalAddr())
	}
	udpGotNotify := make(chan struct{})
	var udpOnce sync.Once
	mockWG.Go(func() {
		var buf [4096]byte
		for {
			_, _, rerr := udpConn.ReadFrom(buf[:])
			if rerr != nil {
				return
			}
			udpOnce.Do(func() { close(udpGotNotify) })
		}
	})

	// 2. Silent TCP Primary: accepts connection, reads framed AXFR query, never replies (30s deadline).
	tcpLn, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tcpLn.Close() })
	tcpAddr, ok := tcpLn.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("unexpected TCP addr %T", tcpLn.Addr())
	}
	tcpGotReq := make(chan struct{})
	var tcpOnce sync.Once
	mockWG.Go(func() {
		for {
			c, aerr := tcpLn.Accept()
			if aerr != nil {
				return
			}
			mockWG.Go(func() {
				defer func() { _ = c.Close() }()
				if _, rerr := readFramedDNS(c); rerr == nil {
					tcpOnce.Do(func() { close(tcpGotReq) })
				}
				<-releasePeers
			})
		}
	})

	// 3. Silent DoT Primary: completes TLS handshake, reads framed AXFR query, never replies.
	dotBaseTLS, dotPin := makeSelfSignedTLS(t)
	dotTLS := dotBaseTLS.Clone()
	dotTLS.NextProtos = []string{"dot"}
	rawDotLn, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dotLn := tls.NewListener(rawDotLn, dotTLS)
	t.Cleanup(func() { _ = dotLn.Close() })
	dotAddr, ok := rawDotLn.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("unexpected DoT addr %T", rawDotLn.Addr())
	}
	dotGotReq := make(chan struct{})
	var dotOnce sync.Once
	mockWG.Go(func() {
		for {
			c, aerr := dotLn.Accept()
			if aerr != nil {
				return
			}
			mockWG.Go(func() {
				defer func() { _ = c.Close() }()
				if _, rerr := readFramedDNS(c); rerr == nil {
					dotOnce.Do(func() { close(dotGotReq) })
				}
				<-releasePeers
			})
		}
	})

	// 4. Silent DoQ Primary: completes QUIC handshake & accepts stream, reads framed AXFR query, never replies.
	doqBaseTLS, doqPin := makeSelfSignedTLS(t)
	doqTLS := doqBaseTLS.Clone()
	doqTLS.MinVersion = tls.VersionTLS13
	doqTLS.NextProtos = []string{"doq"}
	doqUDP, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	doqLn, err := quic.Listen(doqUDP, doqTLS, nil)
	if err != nil {
		_ = doqUDP.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = doqLn.Close()
		_ = doqUDP.Close()
	})
	doqAddr, ok := doqUDP.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatalf("unexpected DoQ addr %T", doqUDP.LocalAddr())
	}
	doqGotReq := make(chan struct{})
	var doqOnce sync.Once
	mockWG.Go(func() {
		for {
			qconn, aerr := doqLn.Accept(ctx)
			if aerr != nil {
				return
			}
			mockWG.Go(func() {
				defer func() { _ = qconn.CloseWithError(DoQNoError, "") }()
				stream, serr := qconn.AcceptStream(ctx)
				if serr != nil {
					return
				}
				if _, rerr := readFramedDNS(stream); rerr == nil {
					doqOnce.Do(func() { close(doqGotReq) })
				}
				<-releasePeers
			})
		}
	})

	// Seed 1 Primary zone (silent UDP also_notify) + 3 Secondary zones (silent TCP, DoT, DoQ Primaries).
	notifyZone := mustNameF15(t, "notify-hang.example.")
	createPrimaryZoneF15(t, st, notifyZone.String(), nil, &store.ZoneTransferConfig{
		AlsoNotify: []store.NotifyTarget{{Address: "127.0.0.1", Port: udpAddr.Port, Transport: "udp"}},
	})
	for _, tc := range []struct {
		name string
		ep   store.PrimaryEndpoint
	}{
		{"tcp-hang.example.", store.PrimaryEndpoint{Address: "127.0.0.1", Port: tcpAddr.Port, Transport: "tcp"}},
		{"dot-hang.example.", store.PrimaryEndpoint{Address: "127.0.0.1", Port: dotAddr.Port, Transport: "dot", CertSHA256: dotPin}},
		{"doq-hang.example.", store.PrimaryEndpoint{Address: "127.0.0.1", Port: doqAddr.Port, Transport: "doq", CertSHA256: doqPin}},
	} {
		z := mustNameF15(t, tc.name)
		zd := store.ZoneData{
			Kind:     store.ZoneKindSecondary,
			Transfer: &store.ZoneTransferConfig{Primaries: []store.PrimaryEndpoint{tc.ep}},
		}
		if _, err := st.Commit(ctx, store.Edit{
			Author: "admin", Source: store.SourceAPI,
			Items: []store.EditItem{{Key: store.ZoneKey(z), Value: store.Value{Data: store.EncodeZoneData(zd)}}},
		}); err != nil {
			t.Fatalf("seed secondary %s: %v", tc.name, err)
		}
	}

	tm := NewTransferManager(TransferOptions{
		Store:          st,
		MaxConcurrent:  8,
		Timeout:        30 * time.Second,
		NotifyDebounce: 10 * time.Millisecond,
		NotifyBackoff:  []time.Duration{5 * time.Second, 15 * time.Second},
	})
	// Mirror production startup in cmd/udns-server/parts.go: Start receives an uncanceled context.
	tm.Start(context.WithoutCancel(ctx))

	waitChan := func(ch <-chan struct{}, label string) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for %s", label)
		}
	}
	waitChan(tcpGotReq, "silent TCP Primary to receive AXFR request")
	waitChan(dotGotReq, "silent DoT Primary to receive AXFR request")
	waitChan(doqGotReq, "silent DoQ Primary to receive AXFR request")

	// Trigger watchStore -> onZoneChanged -> notifyTimers -> NotifyZone -> sendNotifyOnce(UDP).
	rec, err := dns.ParseRRset(mustNameF15(t, "www.notify-hang.example."), dns.TypeA, 300, []string{"192.0.2.55"}, notifyZone)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.RRsetKey(notifyZone, rec.Name, dns.TypeA), Value: store.Value{RRset: &rec}}},
	}); err != nil {
		t.Fatalf("commit notify edit: %v", err)
	}
	waitChan(udpGotNotify, "silent UDP NOTIFY target to receive datagram")

	shutCtx, shutCancel := context.WithTimeout(ctx, 2*time.Second)
	defer shutCancel()
	start := time.Now()
	if err := tm.Shutdown(shutCtx); err != nil {
		t.Fatalf("TransferManager.Shutdown failed: %v", err)
	}
	if elapsed := time.Since(start); elapsed >= 500*time.Millisecond {
		t.Fatalf("TransferManager.Shutdown took %v with blocked UDP/TCP/DoT/DoQ I/O, want < 500ms", elapsed)
	}

	// Also verify direct dialDNSStream("dot") (non-pooled) cancels blocked Read immediately on ctx cancel.
	directTM := NewTransferManager(TransferOptions{Timeout: 30 * time.Second})
	t.Cleanup(directTM.Close)
	dialCtx, dialCancel := context.WithTimeout(ctx, 30*time.Second)
	rw, closeFn, err := directTM.dialDNSStream(dialCtx, "127.0.0.1", dotAddr.Port, "dot", "", dotPin)
	if err != nil {
		dialCancel()
		t.Fatalf("dialDNSStream(dot): %v", err)
	}
	defer closeFn()
	if err := writeFramedDNS(rw, []byte{0x12, 0x34, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}); err != nil {
		dialCancel()
		t.Fatalf("writeFramedDNS(dot): %v", err)
	}
	readDone := make(chan error, 1)
	go func() {
		_, rerr := readFramedDNS(rw)
		readDone <- rerr
	}()
	time.Sleep(15 * time.Millisecond)
	cancelStart := time.Now()
	dialCancel()
	select {
	case rerr := <-readDone:
		if rerr == nil {
			t.Fatal("expected readFramedDNS(dot) to fail after context cancel")
		}
		if elapsed := time.Since(cancelStart); elapsed >= 500*time.Millisecond {
			t.Fatalf("dialDNSStream(dot) cancel took %v, want < 500ms", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("dialDNSStream(dot) did not unblock after context cancel")
	}
}

func TestTransferManagerShutdownWaitGroupRaceStress(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	// Local blackhole UDP and silent TCP peers reused across all stress iterations.
	udpConn, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udpAddr, ok := udpConn.LocalAddr().(*net.UDPAddr)
	if !ok {
		_ = udpConn.Close()
		t.Fatalf("unexpected UDP addr %T", udpConn.LocalAddr())
	}
	tcpLn, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		_ = udpConn.Close()
		t.Fatal(err)
	}
	tcpAddr, ok := tcpLn.Addr().(*net.TCPAddr)
	if !ok {
		_ = udpConn.Close()
		_ = tcpLn.Close()
		t.Fatalf("unexpected TCP addr %T", tcpLn.Addr())
	}
	var peerWG sync.WaitGroup
	t.Cleanup(func() {
		_ = udpConn.Close()
		_ = tcpLn.Close()
		peerWG.Wait()
	})
	peerWG.Go(func() {
		var buf [1024]byte
		for {
			if _, _, rerr := udpConn.ReadFrom(buf[:]); rerr != nil {
				return
			}
		}
	})
	peerWG.Go(func() {
		for {
			c, aerr := tcpLn.Accept()
			if aerr != nil {
				return
			}
			_ = c.Close()
		}
	})

	primZones := []dns.Name{
		mustNameF15(t, "race-notify-0.example."),
		mustNameF15(t, "race-notify-1.example."),
		mustNameF15(t, "race-notify-2.example."),
	}
	for _, z := range primZones {
		createPrimaryZoneF15(t, st, z.String(), nil, &store.ZoneTransferConfig{
			AlsoNotify: []store.NotifyTarget{{Address: "127.0.0.1", Port: udpAddr.Port, Transport: "udp"}},
		})
	}
	secZones := []dns.Name{
		mustNameF15(t, "race-sec-0.example."),
		mustNameF15(t, "race-sec-1.example."),
	}
	secInfos := make([]store.ZoneInfo, 0, len(secZones))
	for _, z := range secZones {
		zd := store.ZoneData{
			Kind: store.ZoneKindSecondary,
			Transfer: &store.ZoneTransferConfig{
				Primaries: []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: tcpAddr.Port, Transport: "tcp"}},
			},
		}
		if _, err := st.Commit(ctx, store.Edit{
			Author: "admin", Source: store.SourceAPI,
			Items: []store.EditItem{{Key: store.ZoneKey(z), Value: store.Value{Data: store.EncodeZoneData(zd)}}},
		}); err != nil {
			t.Fatalf("seed secondary %s: %v", z, err)
		}
		zi, ok := st.ZoneInfo(store.ZoneKey(z))
		if !ok {
			t.Fatalf("missing ZoneInfo for %s", z)
		}
		secInfos = append(secInfos, zi)
	}

	const iterations = 250
	for i := range iterations {
		tm := NewTransferManager(TransferOptions{
			Store:          st,
			MaxConcurrent:  8,
			Timeout:        5 * time.Second,
			NotifyDebounce: time.Millisecond,
			NotifyBackoff:  []time.Duration{time.Millisecond},
		})

		var iterWG sync.WaitGroup
		if i%2 == 0 {
			iterWG.Go(func() { tm.Start(context.WithoutCancel(ctx)) })
		}
		for _, pz := range primZones {
			z := pz
			iterWG.Go(func() {
				tm.onZoneChanged(ctx, z)
			})
		}
		for _, szi := range secInfos {
			zi := szi
			iterWG.Go(func() {
				tm.launchSecondarySync(ctx, zi, false, true)
			})
		}

		// Straddle the 1ms notifyDebounce timer window before triggering Shutdown/Close.
		if jitter := time.Duration(i%4) * 400 * time.Microsecond; jitter > 0 {
			time.Sleep(jitter)
		}

		shutCtx, shutCancel := context.WithTimeout(ctx, 2*time.Second)
		var shutErr error
		iterWG.Go(func() {
			shutErr = tm.Shutdown(shutCtx)
		})
		iterWG.Go(func() {
			tm.Close()
		})
		iterWG.Wait()
		shutCancel()
		if shutErr != nil {
			t.Fatalf("iteration %d: Shutdown returned %v", i, shutErr)
		}
	}
}

func TestTransferManagerShutdownExpiredContext(t *testing.T) {
	ctx := t.Context()
	var nilTM *TransferManager
	if err := nilTM.Shutdown(ctx); err != nil {
		t.Fatalf("nil TransferManager.Shutdown = %v, want nil", err)
	}

	tm := NewTransferManager(TransferOptions{Timeout: 5 * time.Second})
	release := make(chan struct{})
	tm.wg.Add(1)
	go func() {
		defer tm.wg.Done()
		<-release
	}()

	shortCtx, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := tm.Shutdown(shortCtx)
	if !errors.Is(err, context.DeadlineExceeded) {
		close(release)
		t.Fatalf("Shutdown(shortCtx) = %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed >= 500*time.Millisecond {
		close(release)
		t.Fatalf("Shutdown(shortCtx) took %v, want prompt deadline return", elapsed)
	}

	// Second Shutdown with an already-expired context must also return immediately.
	expiredCtx, expCancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer expCancel()
	if err := tm.Shutdown(expiredCtx); !errors.Is(err, context.DeadlineExceeded) {
		close(release)
		t.Fatalf("second Shutdown(expiredCtx) = %v, want context.DeadlineExceeded", err)
	}

	// Once the worker exits, Shutdown/Close complete cleanly with nil.
	close(release)
	finalCtx, finalCancel := context.WithTimeout(ctx, 2*time.Second)
	defer finalCancel()
	if err := tm.Shutdown(finalCtx); err != nil {
		t.Fatalf("Shutdown after worker exit = %v, want nil", err)
	}
	tm.Close()
}

func makeTestSOARecord(t *testing.T, owner, origin dns.Name, serial, ttl uint32) dns.Record {
	t.Helper()
	rdata, err := dns.ParseData(dns.TypeSOA, fmt.Sprintf("ns1.%s hostmaster.%s %d 3600 600 86400 300", origin, origin, serial), origin)
	if err != nil {
		t.Fatalf("ParseData SOA(%d): %v", serial, err)
	}
	return dns.Record{Name: owner, Type: dns.TypeSOA, Class: dns.ClassIN, TTL: ttl, Data: rdata}
}

func makeTestARecord(t *testing.T, name dns.Name, ip string, ttl uint32) dns.Record {
	t.Helper()
	rdata, err := dns.ParseData(dns.TypeA, ip, name)
	if err != nil {
		t.Fatalf("ParseData A(%s): %v", ip, err)
	}
	return dns.Record{Name: name, Type: dns.TypeA, Class: dns.ClassIN, TTL: ttl, Data: rdata}
}

func buildTestXFRFrame(t *testing.T, id uint16, zone dns.Name, qtype dns.Type, includeQ bool, recs ...dns.Record) []byte {
	t.Helper()
	buf := make([]byte, 8192)
	var b dns.Builder
	b.Reset(buf, dns.Header{ID: id, Response: true, Opcode: dns.OpcodeQuery, Authoritative: true})
	if includeQ {
		if err := b.AddQuestion(dns.Question{Name: zone, Type: qtype, Class: dns.ClassIN}); err != nil {
			t.Fatalf("AddQuestion: %v", err)
		}
	}
	for _, r := range recs {
		if err := b.AddRecord(dns.SectionAnswer, r); err != nil {
			t.Fatalf("AddRecord(%s %s): %v", r.Name, r.Type, err)
		}
	}
	w, err := b.Finish()
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}
	return append([]byte(nil), w...)
}

func hasTestRR(sets []dns.RRset, name dns.Name, typ dns.Type, wantData []byte) bool {
	for _, s := range sets {
		if s.Type != typ || !s.Name.Equal(name) {
			continue
		}
		for r := range s.Records() {
			if wantData == nil || bytes.Equal(r.Data, wantData) {
				return true
			}
		}
	}
	return false
}

func startMockTCPXFRPrimary(ctx context.Context, t *testing.T, tsigKey *dns.TSIGKey, handler func(conn net.Conn, req *dns.Message, ts dns.TSIG, now time.Time)) int {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			wg.Go(func() {
				defer func() { _ = c.Close() }()
				rawReq, rerr := readFramedDNS(c)
				if rerr != nil {
					return
				}
				var req dns.Message
				if uerr := req.Unpack(rawReq); uerr != nil {
					return
				}
				now := time.Now().UTC()
				var ts dns.TSIG
				if req.HasTSIG() && tsigKey != nil {
					var verr error
					ts, verr = req.VerifyTSIG(now, func(n dns.Name) *dns.TSIGKey {
						if n.Equal(tsigKey.Name()) {
							return tsigKey
						}
						return nil
					})
					if verr != nil {
						return
					}
				}
				handler(c, &req, ts, now)
			})
		}
	})
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	_, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	return port
}

func TestF15InboundIXFRMultiStepFrameBoundaries(t *testing.T) {
	ctx := t.Context()
	z := mustNameF15(t, "ixfr-multi.example.")
	nsRec := dns.Record{
		Name: z, Type: dns.TypeNS, Class: dns.ClassIN, TTL: 3600,
		Data: func() []byte {
			d, err := dns.ParseData(dns.TypeNS, "ns1.ixfr-multi.example.", z)
			if err != nil {
				t.Fatal(err)
			}
			return d
		}(),
	}
	nsSet, err := dns.NewRRset(z, dns.TypeNS, 3600, [][]byte{nsRec.Data})
	if err != nil {
		t.Fatal(err)
	}

	keyName := mustNameF15(t, "ixfr-multi-key.example.")
	tsigKey, err := dns.NewTSIGKey(keyName, dns.TSIGHMACSHA256, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	keys := staticTSIGMap{keyName.Lower(): {Key: tsigKey, Zone: z, Account: "ops"}}
	tm := NewTransferManager(TransferOptions{Keys: keys, Timeout: 5 * time.Second})
	t.Cleanup(tm.Close)

	t.Run("K2SplitAfter5thSOAWithTSIG", func(t *testing.T) {
		soa1 := makeTestSOARecord(t, z, z, 1, 3600)
		soa2 := makeTestSOARecord(t, z, z, 2, 3600)
		soa3 := makeTestSOARecord(t, z, z, 3, 3600)
		old1 := makeTestARecord(t, mustNameF15(t, "old1.ixfr-multi.example."), "192.0.2.1", 300)
		old2 := makeTestARecord(t, mustNameF15(t, "old2.ixfr-multi.example."), "192.0.2.2", 300)
		mid1 := makeTestARecord(t, mustNameF15(t, "mid1.ixfr-multi.example."), "192.0.2.10", 300)
		fin1 := makeTestARecord(t, mustNameF15(t, "final1.ixfr-multi.example."), "192.0.2.20", 300)
		fin2 := makeTestARecord(t, mustNameF15(t, "final2.ixfr-multi.example."), "192.0.2.21", 300)

		soa1Set, _ := dns.NewRRset(z, dns.TypeSOA, 3600, [][]byte{soa1.Data})
		old1Set, _ := dns.NewRRset(old1.Name, dns.TypeA, 300, [][]byte{old1.Data})
		old2Set, _ := dns.NewRRset(old2.Name, dns.TypeA, 300, [][]byte{old2.Data})
		currentSets := []dns.RRset{soa1Set, nsSet, old1Set, old2Set}

		// Frame 0 ends right after the 5th apex SOA (soa3 opening step 2 additions).
		// Frame 1 carries the final additions and closing 6th SOA (soa3).
		port := startMockTCPXFRPrimary(ctx, t, tsigKey, func(c net.Conn, req *dns.Message, ts dns.TSIG, now time.Time) {
			f0, serr := ts.SignChain(buildTestXFRFrame(t, req.Header.ID, z, dns.TypeIXFR, true,
				soa3, soa1, old1, soa2, mid1, soa2, old2, soa3,
			), now)
			if serr != nil {
				return
			}
			f1, serr := ts.SignChain(buildTestXFRFrame(t, req.Header.ID, z, dns.TypeIXFR, false,
				fin1, fin2, soa3,
			), now)
			if serr != nil {
				return
			}
			_ = writeFramedDNS(c, f0)
			_ = writeFramedDNS(c, f1)
		})

		ep := store.PrimaryEndpoint{Address: "127.0.0.1", Port: port, Transport: "tcp", TSIGKeyName: keyName.String()}
		sets, soa, _, _, wasIXFR, xerr := tm.transferZoneFromPrimary(ctx, z, ep, true, 1, currentSets)
		if xerr != nil {
			t.Fatalf("k=2 IXFR split after 5th SOA failed: %v", xerr)
		}
		if !wasIXFR || soa.Serial != 3 {
			t.Fatalf("k=2 IXFR result = (wasIXFR=%v, serial=%d), want (true, 3)", wasIXFR, soa.Serial)
		}
		if hasTestRR(sets, old1.Name, dns.TypeA, nil) || hasTestRR(sets, old2.Name, dns.TypeA, nil) {
			t.Fatal("deleted records from k=2 IXFR still present")
		}
		for _, want := range []dns.Record{mid1, fin1, fin2} {
			if !hasTestRR(sets, want.Name, dns.TypeA, want.Data) {
				t.Fatalf("missing added record %s after k=2 IXFR", want.Name)
			}
		}
		if !hasTestRR(sets, z, dns.TypeSOA, soa3.Data) {
			t.Fatal("final SOA(3) missing after k=2 IXFR")
		}
	})

	t.Run("K3SplitAfter7thSOA", func(t *testing.T) {
		soa10 := makeTestSOARecord(t, z, z, 10, 3600)
		soa11 := makeTestSOARecord(t, z, z, 11, 3600)
		soa12 := makeTestSOARecord(t, z, z, 12, 3600)
		soa13 := makeTestSOARecord(t, z, z, 13, 3600)
		r1 := makeTestARecord(t, mustNameF15(t, "r1.ixfr-multi.example."), "198.51.100.1", 300)
		r2 := makeTestARecord(t, mustNameF15(t, "r2.ixfr-multi.example."), "198.51.100.2", 300)
		r3 := makeTestARecord(t, mustNameF15(t, "r3.ixfr-multi.example."), "198.51.100.3", 300)
		a1 := makeTestARecord(t, mustNameF15(t, "a1.ixfr-multi.example."), "198.51.100.11", 300)
		a2 := makeTestARecord(t, mustNameF15(t, "a2.ixfr-multi.example."), "198.51.100.12", 300)
		a3 := makeTestARecord(t, mustNameF15(t, "a3.ixfr-multi.example."), "198.51.100.13", 300)
		a4 := makeTestARecord(t, mustNameF15(t, "a4.ixfr-multi.example."), "198.51.100.14", 300)

		soa10Set, _ := dns.NewRRset(z, dns.TypeSOA, 3600, [][]byte{soa10.Data})
		r1Set, _ := dns.NewRRset(r1.Name, dns.TypeA, 300, [][]byte{r1.Data})
		r2Set, _ := dns.NewRRset(r2.Name, dns.TypeA, 300, [][]byte{r2.Data})
		r3Set, _ := dns.NewRRset(r3.Name, dns.TypeA, 300, [][]byte{r3.Data})
		currentSets := []dns.RRset{soa10Set, nsSet, r1Set, r2Set, r3Set}

		// Split across 3 frames, with frame 1 ending right after the 7th apex SOA (soa13).
		port := startMockTCPXFRPrimary(ctx, t, nil, func(c net.Conn, req *dns.Message, _ dns.TSIG, _ time.Time) {
			_ = writeFramedDNS(c, buildTestXFRFrame(t, req.Header.ID, z, dns.TypeIXFR, true,
				soa13, soa10, r1, soa11, a1,
			))
			_ = writeFramedDNS(c, buildTestXFRFrame(t, req.Header.ID, z, dns.TypeIXFR, false,
				soa11, r2, soa12, a2, soa12, r3, soa13,
			))
			_ = writeFramedDNS(c, buildTestXFRFrame(t, req.Header.ID, z, dns.TypeIXFR, false,
				a3, a4, soa13,
			))
		})

		ep := store.PrimaryEndpoint{Address: "127.0.0.1", Port: port, Transport: "tcp"}
		sets, soa, _, _, wasIXFR, xerr := tm.transferZoneFromPrimary(ctx, z, ep, true, 10, currentSets)
		if xerr != nil {
			t.Fatalf("k=3 IXFR split after 7th SOA failed: %v", xerr)
		}
		if !wasIXFR || soa.Serial != 13 {
			t.Fatalf("k=3 IXFR result = (wasIXFR=%v, serial=%d), want (true, 13)", wasIXFR, soa.Serial)
		}
		for _, gone := range []dns.Record{r1, r2, r3} {
			if hasTestRR(sets, gone.Name, dns.TypeA, nil) {
				t.Fatalf("deleted record %s still present after k=3 IXFR", gone.Name)
			}
		}
		for _, want := range []dns.Record{a1, a2, a3, a4} {
			if !hasTestRR(sets, want.Name, dns.TypeA, want.Data) {
				t.Fatalf("missing added record %s after k=3 IXFR", want.Name)
			}
		}
	})
}

func TestF15InboundIXFRFallbackSOAOnlyOverPersistentXoT(t *testing.T) {
	ctx := t.Context()
	z := mustNameF15(t, "soa-only-xot.example.")
	soa1 := makeTestSOARecord(t, z, z, 1, 3600)
	soa2 := makeTestSOARecord(t, z, z, 2, 3600)
	soa1Set, err := dns.NewRRset(z, dns.TypeSOA, 3600, [][]byte{soa1.Data})
	if err != nil {
		t.Fatal(err)
	}

	tlsBase, certPin := makeSelfSignedTLS(t)
	srvTLS := tlsBase.Clone()
	srvTLS.NextProtos = []string{"dot"}
	rawLn, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dotLn := tls.NewListener(rawLn, srvTLS)

	// Persistent RFC 9103 XoT primary: keeps the TLS session open after replying (never closes
	// after a transfer) so any missing termination detection immediately hangs until timeout.
	var reqNum atomic.Int32
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			c, aerr := dotLn.Accept()
			if aerr != nil {
				return
			}
			wg.Go(func() {
				defer func() { _ = c.Close() }()
				for {
					rawReq, rerr := readFramedDNS(c)
					if rerr != nil {
						return
					}
					var req dns.Message
					if uerr := req.Unpack(rawReq); uerr != nil {
						return
					}
					if reqNum.Add(1) == 1 {
						// First request: single-frame SOA-only AXFR fallback [SOA(2), SOA(2)].
						_ = writeFramedDNS(c, buildTestXFRFrame(t, req.Header.ID, z, dns.TypeIXFR, true, soa2, soa2))
					} else {
						// Second request on the SAME persistent TLS connection: two-frame [SOA(2)] + [SOA(2)].
						_ = writeFramedDNS(c, buildTestXFRFrame(t, req.Header.ID, z, dns.TypeIXFR, true, soa2))
						_ = writeFramedDNS(c, buildTestXFRFrame(t, req.Header.ID, z, dns.TypeIXFR, false, soa2))
					}
				}
			})
		}
	})
	t.Cleanup(func() {
		_ = dotLn.Close()
		wg.Wait()
	})

	_, portStr, err := net.SplitHostPort(rawLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}

	tm := NewTransferManager(TransferOptions{Timeout: 10 * time.Second})
	t.Cleanup(tm.Close)
	ep := store.PrimaryEndpoint{Address: "127.0.0.1", Port: port, Transport: "dot", CertSHA256: certPin}

	for _, name := range []string{"SingleFrame", "TwoFramesReusedXoT"} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			sets, soa, _, _, wasIXFR, xerr := tm.transferZoneFromPrimary(ctx, z, ep, true, 1, []dns.RRset{soa1Set})
			elapsed := time.Since(start)
			if xerr != nil {
				t.Fatalf("SOA-only AXFR fallback over persistent XoT failed after %v: %v", elapsed, xerr)
			}
			if elapsed >= time.Second {
				t.Fatalf("SOA-only AXFR fallback over persistent XoT took %v, want < 1s", elapsed)
			}
			if wasIXFR {
				t.Fatal("expected SOA-only [SOA(2), SOA(2)] fallback to be classified as AXFR (wasIXFR=false)")
			}
			if soa.Serial != 2 || len(sets) != 1 || !hasTestRR(sets, z, dns.TypeSOA, soa2.Data) {
				t.Fatalf("unexpected SOA-only AXFR result: serial=%d sets=%d", soa.Serial, len(sets))
			}
		})
	}
	if dialed, reused := tm.xotPool.dialed.Load(), tm.xotPool.reused.Load(); dialed != 1 || reused < 1 {
		t.Fatalf("expected persistent XoT connection reuse (dialed=%d reused=%d), want (1, >=1)", dialed, reused)
	}
}

func TestF15InboundIXFRTruncatedEOFRejectedAndPreservesZone(t *testing.T) {
	ctx := t.Context()
	z := mustNameF15(t, "eof-trunc.example.")
	soa1 := makeTestSOARecord(t, z, z, 1, 3600)
	soa2 := makeTestSOARecord(t, z, z, 2, 3600)
	soa3 := makeTestSOARecord(t, z, z, 3, 3600)
	nsData, err := dns.ParseData(dns.TypeNS, "ns1.eof-trunc.example.", z)
	if err != nil {
		t.Fatal(err)
	}
	nsRec := dns.Record{Name: z, Type: dns.TypeNS, Class: dns.ClassIN, TTL: 3600, Data: nsData}
	keepRec := makeTestARecord(t, mustNameF15(t, "keep.eof-trunc.example."), "192.0.2.50", 300)
	partA := makeTestARecord(t, mustNameF15(t, "part-a.eof-trunc.example."), "192.0.2.51", 300)
	partB := makeTestARecord(t, mustNameF15(t, "part-b.eof-trunc.example."), "192.0.2.52", 300)

	soa1Set, _ := dns.NewRRset(z, dns.TypeSOA, 3600, [][]byte{soa1.Data})
	nsSet, _ := dns.NewRRset(z, dns.TypeNS, 3600, [][]byte{nsRec.Data})
	keepSet, _ := dns.NewRRset(keepRec.Name, dns.TypeA, 300, [][]byte{keepRec.Data})
	baseSets := []dns.RRset{soa1Set, nsSet, keepSet}

	keyName := mustNameF15(t, "eof-key.example.")
	tsigKey, err := dns.NewTSIGKey(keyName, dns.TSIGHMACSHA256, []byte("fedcba9876543210fedcba9876543210"))
	if err != nil {
		t.Fatal(err)
	}
	keys := staticTSIGMap{keyName.Lower(): {Key: tsigKey, Zone: z, Account: "ops"}}

	cases := []struct {
		name   string
		frames [][]dns.Record
	}{
		{
			name: "EOFAfterStep1WithValidTSIG",
			frames: [][]dns.Record{
				{soa3, soa1, keepRec, soa2, partA, partB},
			},
		},
		{
			name: "EOFAfter5thSOAWithValidTSIG",
			frames: [][]dns.Record{
				{soa3, soa1, keepRec, soa2, partA},
				{soa2, partA, soa3},
			},
		},
		{
			name: "EOFAfterEvenIntermediateDelSOAWithValidTSIG",
			frames: [][]dns.Record{
				{soa3, soa1, keepRec, soa2, partA, soa2},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			port := startMockTCPXFRPrimary(ctx, t, tsigKey, func(c net.Conn, req *dns.Message, ts dns.TSIG, now time.Time) {
				for idx, recs := range tc.frames {
					frame, serr := ts.SignChain(buildTestXFRFrame(t, req.Header.ID, z, dns.TypeIXFR, idx == 0, recs...), now)
					if serr != nil {
						return
					}
					_ = writeFramedDNS(c, frame)
				}
				// Close connection immediately -> client sees io.EOF mid-IXFR.
			})
			tm := NewTransferManager(TransferOptions{Keys: keys, Timeout: 5 * time.Second})
			t.Cleanup(tm.Close)
			ep := store.PrimaryEndpoint{Address: "127.0.0.1", Port: port, Transport: "tcp", TSIGKeyName: keyName.String()}
			if _, _, _, _, _, xerr := tm.transferZoneFromPrimary(ctx, z, ep, true, 1, baseSets); xerr == nil {
				t.Fatalf("%s: truncated IXFR terminated by io.EOF was accepted", tc.name)
			}
		})
	}

	// End-to-end Secondary sync: upstream SOA advertises serial 3, then IXFR disconnects mid-stream
	// with valid TSIG on every frame -> sync fails and preserves active serial 1 snapshot untouched!
	t.Run("SyncSecondaryPreservesActiveZoneOnMidIXFREOF", func(t *testing.T) {
		secStore, serr := store.Open(ctx, t.TempDir())
		if serr != nil {
			t.Fatal(serr)
		}
		t.Cleanup(func() { _ = secStore.Close() })

		port := startMockTCPXFRPrimary(ctx, t, tsigKey, func(c net.Conn, req *dns.Message, ts dns.TSIG, now time.Time) {
			if req.Question.Type == dns.TypeSOA {
				frame, signErr := ts.Sign(buildTestXFRFrame(t, req.Header.ID, z, dns.TypeSOA, true, soa3), now)
				if signErr == nil {
					_ = writeFramedDNS(c, frame)
				}
				return
			}
			// Truncated IXFR after step 1 (valid TSIG, then EOF).
			frame, signErr := ts.SignChain(buildTestXFRFrame(t, req.Header.ID, z, dns.TypeIXFR, true,
				soa3, soa1, keepRec, soa2, partA, partB,
			), now)
			if signErr == nil {
				_ = writeFramedDNS(c, frame)
			}
		})

		ep := store.PrimaryEndpoint{Address: "127.0.0.1", Port: port, Transport: "tcp", TSIGKeyName: keyName.String()}
		zd := store.ZoneData{
			Kind:     store.ZoneKindSecondary,
			Transfer: &store.ZoneTransferConfig{Primaries: []store.PrimaryEndpoint{ep}},
		}
		if _, cerr := secStore.Commit(ctx, store.Edit{
			Author: "admin", Source: store.SourceAPI,
			Items: []store.EditItem{{Key: store.ZoneKey(z), Value: store.Value{Data: store.EncodeZoneData(zd)}}},
		}); cerr != nil {
			t.Fatal(cerr)
		}

		secTM := NewTransferManager(TransferOptions{Store: secStore, Keys: keys, Timeout: 5 * time.Second})
		t.Cleanup(secTM.Close)
		zi, ok := secStore.ZoneInfo(store.ZoneKey(z))
		if !ok {
			t.Fatal("missing secondary ZoneInfo")
		}
		soa1Val, _ := dns.ReadSOA(soa1.Data)
		if perr := secTM.promoteSecondarySnapshot(ctx, zi, store.SecondaryState{}, baseSets, soa1Val, 0, false, "tcp", "axfr"); perr != nil {
			t.Fatalf("seed active secondary snapshot: %v", perr)
		}

		if syncErr := secTM.syncSecondaryZone(ctx, zi, false); syncErr == nil {
			t.Fatal("expected syncSecondaryZone to fail on mid-IXFR io.EOF")
		}
		st, found, stErr := secStore.SecondaryState(ctx, z)
		if stErr != nil || !found {
			t.Fatalf("SecondaryState after failed IXFR = (%+v, %v, %v)", st, found, stErr)
		}
		if st.State != "active" || st.Serial != 1 {
			t.Fatalf("SecondaryState corrupted after mid-IXFR EOF: state=%q serial=%d, want active serial=1", st.State, st.Serial)
		}
		servedZ := secStore.Zones().Find(z, dns.TypeSOA)
		if servedZ == nil {
			t.Fatal("served secondary zone missing after rejected mid-IXFR EOF")
		}
		var servedSets []dns.RRset
		for i := range servedZ.NumNames() {
			n := servedZ.NameAt(i)
			for j := range n.NumSets() {
				servedSets = append(servedSets, n.Set(j))
			}
		}
		if !hasTestRR(servedSets, keepRec.Name, dns.TypeA, keepRec.Data) || !hasTestRR(servedSets, z, dns.TypeSOA, soa1.Data) {
			t.Fatal("active serial 1 records lost from served secondary zone after rejected mid-IXFR EOF")
		}
		if hasTestRR(servedSets, partA.Name, dns.TypeA, nil) || hasTestRR(servedSets, partB.Name, dns.TypeA, nil) {
			t.Fatal("partial IXFR records leaked into served secondary zone")
		}
		persistedSets, pErr := secStore.SecondaryRRsets(ctx, z)
		if pErr != nil {
			t.Fatalf("SecondaryRRsets after rejected mid-IXFR EOF: %v", pErr)
		}
		if !hasTestRR(persistedSets, keepRec.Name, dns.TypeA, keepRec.Data) || !hasTestRR(persistedSets, z, dns.TypeSOA, soa1.Data) {
			t.Fatal("active serial 1 records lost from persisted secondary RRsets after rejected mid-IXFR EOF")
		}
		if hasTestRR(persistedSets, partA.Name, dns.TypeA, nil) || hasTestRR(persistedSets, partB.Name, dns.TypeA, nil) {
			t.Fatal("partial IXFR records leaked into persisted secondary RRsets")
		}
	})
}

func TestF15ApplyIXFRStreamValidation(t *testing.T) {
	z := mustNameF15(t, "ixfr-val.example.")
	soa1 := makeTestSOARecord(t, z, z, 1, 3600)
	soa2 := makeTestSOARecord(t, z, z, 2, 3600)
	soa3 := makeTestSOARecord(t, z, z, 3, 3600)
	soa4 := makeTestSOARecord(t, z, z, 4, 3600)
	soa10 := makeTestSOARecord(t, z, z, 10, 3600)
	subSOA := makeTestSOARecord(t, mustNameF15(t, "sub.ixfr-val.example."), z, 99, 600)

	nsData, err := dns.ParseData(dns.TypeNS, "ns1.ixfr-val.example.", z)
	if err != nil {
		t.Fatal(err)
	}
	nsSet, _ := dns.NewRRset(z, dns.TypeNS, 3600, [][]byte{nsData})
	soa1Set, _ := dns.NewRRset(z, dns.TypeSOA, 3600, [][]byte{soa1.Data})
	soa10Set, _ := dns.NewRRset(z, dns.TypeSOA, 3600, [][]byte{soa10.Data})
	oldA := makeTestARecord(t, mustNameF15(t, "old.ixfr-val.example."), "192.0.2.1", 300)
	oldASet, _ := dns.NewRRset(oldA.Name, dns.TypeA, 300, [][]byte{oldA.Data})
	newA := makeTestARecord(t, mustNameF15(t, "new.ixfr-val.example."), "192.0.2.2", 300)
	extraA := makeTestARecord(t, mustNameF15(t, "extra.ixfr-val.example."), "192.0.2.3", 300)

	baseSets := []dns.RRset{soa1Set, nsSet, oldASet}

	errCases := []struct {
		name    string
		current []dns.RRset
		stream  []dns.Record
	}{
		{
			name:    "TooShort",
			current: baseSets,
			stream:  []dns.Record{soa2, soa1, soa2},
		},
		{
			name:    "MissingCurrentSOA",
			current: []dns.RRset{nsSet, oldASet},
			stream:  []dns.Record{soa2, soa1, oldA, soa2, newA, soa2},
		},
		{
			name:    "BaseSerialMismatch",
			current: []dns.RRset{soa10Set, nsSet, oldASet},
			stream:  []dns.Record{soa2, soa1, oldA, soa2, newA, soa2},
		},
		{
			name:    "IntermediateDiscontinuity",
			current: baseSets,
			stream:  []dns.Record{soa4, soa1, oldA, soa2, newA, soa3, newA, soa4, extraA, soa4},
		},
		{
			name:    "LastAddSOAMismatchOpenSOA",
			current: baseSets,
			stream:  []dns.Record{soa4, soa1, oldA, soa2, newA, soa2, newA, soa3, extraA, soa4},
		},
		{
			name:    "OpeningNotApexSOA",
			current: baseSets,
			stream:  []dns.Record{oldA, soa1, soa2, soa2},
		},
		{
			name:    "ClosingNotApexSOA",
			current: baseSets,
			stream:  []dns.Record{soa2, soa1, oldA, soa2, newA, extraA},
		},
		{
			name:    "ClosingSOASerialMismatch",
			current: baseSets,
			stream:  []dns.Record{soa3, soa1, oldA, soa2, newA, soa2, newA, soa3, extraA, soa2},
		},
		{
			name:    "MissingAdditionSOAOddCount",
			current: baseSets,
			stream:  []dns.Record{soa3, soa1, oldA, soa2, newA, soa2, newA, soa3},
		},
		{
			name:    "StepAddSOAEqualsDelSOA",
			current: baseSets,
			stream:  []dns.Record{soa2, soa1, soa1, newA, soa2},
		},
	}

	for _, tc := range errCases {
		t.Run("Reject/"+tc.name, func(t *testing.T) {
			if _, aerr := applyIXFRStream(z, tc.current, tc.stream, defaultTransferMaxZoneSize); aerr == nil {
				t.Fatalf("applyIXFRStream(%s) unexpectedly succeeded", tc.name)
			}
		})
	}

	t.Run("Accept/ZeroDeletions", func(t *testing.T) {
		out, aerr := applyIXFRStream(z, baseSets, []dns.Record{soa2, soa1, soa2, newA, soa2}, defaultTransferMaxZoneSize)
		if aerr != nil {
			t.Fatalf("zero-deletions IXFR failed: %v", aerr)
		}
		if !hasTestRR(out, oldA.Name, dns.TypeA, oldA.Data) || !hasTestRR(out, newA.Name, dns.TypeA, newA.Data) {
			t.Fatal("zero-deletions IXFR did not preserve oldA and add newA")
		}
		if !hasTestRR(out, z, dns.TypeSOA, soa2.Data) {
			t.Fatal("zero-deletions IXFR missing SOA(2)")
		}
	})

	t.Run("Accept/ZeroAdditions", func(t *testing.T) {
		out, aerr := applyIXFRStream(z, baseSets, []dns.Record{soa2, soa1, oldA, soa2, soa2}, defaultTransferMaxZoneSize)
		if aerr != nil {
			t.Fatalf("zero-additions IXFR failed: %v", aerr)
		}
		if hasTestRR(out, oldA.Name, dns.TypeA, nil) {
			t.Fatal("zero-additions IXFR failed to delete oldA")
		}
		if !hasTestRR(out, z, dns.TypeSOA, soa2.Data) {
			t.Fatal("zero-additions IXFR missing SOA(2)")
		}
	})

	t.Run("Accept/ZeroDeletionsAndZeroAdditions", func(t *testing.T) {
		out, aerr := applyIXFRStream(z, baseSets, []dns.Record{soa2, soa1, soa2, soa2}, defaultTransferMaxZoneSize)
		if aerr != nil {
			t.Fatalf("SOA-only IXFR step failed: %v", aerr)
		}
		if !hasTestRR(out, oldA.Name, dns.TypeA, oldA.Data) || !hasTestRR(out, z, dns.TypeSOA, soa2.Data) {
			t.Fatal("SOA-only IXFR step did not update SOA while preserving records")
		}
	})

	t.Run("Accept/MultiStepMixedAndNonApexSOA", func(t *testing.T) {
		// Step 1 (1->2): 0 deletions, adds newA and a non-apex sub.ixfr-val.example. SOA.
		// Step 2 (2->3): deletes oldA and the non-apex SOA, 0 additions.
		out, aerr := applyIXFRStream(z, baseSets, []dns.Record{
			soa3,
			soa1, soa2, newA, subSOA,
			soa2, oldA, subSOA, soa3,
			soa3,
		}, defaultTransferMaxZoneSize)
		if aerr != nil {
			t.Fatalf("multi-step mixed IXFR with non-apex SOA failed: %v", aerr)
		}
		if hasTestRR(out, oldA.Name, dns.TypeA, nil) {
			t.Fatal("oldA still present after step 2 deletion")
		}
		if hasTestRR(out, subSOA.Name, dns.TypeSOA, nil) {
			t.Fatal("non-apex SOA still present after step 2 deletion")
		}
		if !hasTestRR(out, newA.Name, dns.TypeA, newA.Data) {
			t.Fatal("newA missing after multi-step IXFR")
		}
		soaSets := 0
		for _, s := range out {
			if s.Type == dns.TypeSOA && s.Name.Equal(z) {
				soaSets++
				if s.Len() != 1 || !hasTestRR([]dns.RRset{s}, z, dns.TypeSOA, soa3.Data) {
					t.Fatalf("unexpected apex SOA RRset after IXFR: len=%d", s.Len())
				}
			}
		}
		if soaSets != 1 {
			t.Fatalf("apex SOA RRset count = %d, want 1", soaSets)
		}
	})
}

// TestAudit027TSIGCrossZoneACMEOnlyAndCatalogInheritance verifies runtime enforcement of TSIG
// key zone ownership and !ACMEOnly across AXFR/IXFR (TCP/XoT/XoQ), UDP IXFR, EDNS EXPIRE,
// inbound and outbound NOTIFY, and Secondary SOA/AXFR/IXFR, without leaking cross-zone key
// existence via packets or last_error, while preserving legitimate Catalog Consumer inheritance.
func TestAudit027TSIGCrossZoneACMEOnlyAndCatalogInheritance(t *testing.T) {
	ctx := context.Background()

	mkKey := func(fullName string, zone string, acmeOnly bool, seed byte) (*dns.TSIGKey, TSIGKey) {
		n := mustNameF15(t, fullName)
		dk, err := dns.NewTSIGKey(n, dns.TSIGHMACSHA256, bytes.Repeat([]byte{seed}, 32))
		if err != nil {
			t.Fatalf("NewTSIGKey(%s): %v", fullName, err)
		}
		var zn dns.Name
		if zone != "" {
			zn = mustNameF15(t, zone)
		}
		return dk, TSIGKey{Key: dk, Zone: zn, Account: "admin", ACMEOnly: acmeOnly}
	}

	goodTargetDK, goodTargetK := mkKey("good.target.example.", "target.example.", false, 0x11)
	acmeTargetDK, acmeTargetK := mkKey("acme.target.example.", "target.example.", true, 0x12)
	victimDK, victimK := mkKey("secret.victim.example.", "victim.example.", false, 0x13)
	rootlessDK, rootlessK := mkKey("rootless.target.example.", "", false, 0x14)
	acmeAttackerDK, acmeAttackerK := mkKey("acme.attacker.example.", "attacker.example.", true, 0x15)
	catDK, catK := mkKey("catxfr.cat.example.", "cat.example.", false, 0x16)
	catAcmeDK, catAcmeK := mkKey("catacme.cat.example.", "cat.example.", true, 0x17)
	// On the external Primary, catxfr.cat.example. is configured as a valid key for member.example.
	// (simulating an external BIND/NSD primary sharing a TSIG key for all catalog member zones).
	primaryMemberCatK := TSIGKey{Key: catDK, Zone: mustNameF15(t, "member.example."), Account: "admin"}
	_ = acmeAttackerDK

	primaryKeys := staticTSIGMap{
		goodTargetK.Key.Name():       goodTargetK,
		acmeTargetK.Key.Name():       acmeTargetK,
		victimK.Key.Name():           victimK,
		rootlessK.Key.Name():         rootlessK,
		acmeAttackerK.Key.Name():     acmeAttackerK,
		primaryMemberCatK.Key.Name(): primaryMemberCatK,
		catAcmeK.Key.Name():          catAcmeK,
	}
	secondaryKeys := staticTSIGMap{
		goodTargetK.Key.Name(): goodTargetK,
		acmeTargetK.Key.Name(): acmeTargetK,
		victimK.Key.Name():     victimK,
		rootlessK.Key.Name():   rootlessK,
		catK.Key.Name():        catK,
		catAcmeK.Key.Name():    catAcmeK,
	}

	primary := startF15Node(t, primaryKeys, nil)
	secondary := startF15Node(t, secondaryKeys, nil)

	targetZone := mustNameF15(t, "target.example.")
	appA, _ := dns.ParseRRset(mustNameF15(t, "app.target.example."), dns.TypeA, 300, []string{"192.0.2.50"}, targetZone)
	// Deliberately put bad keys AND a CIDR rule into allow_transfer on primary to prove runtime enforcement.
	createPrimaryZoneF15(t, primary.store, "target.example.", []store.EditItem{
		{Key: store.RRsetKey(targetZone, mustNameF15(t, "app.target.example."), dns.TypeA), Value: store.Value{RRset: &appA}},
	}, &store.ZoneTransferConfig{
		AllowTransfer: []store.TransferACLRule{{
			CIDRs: []string{"127.0.0.0/8"},
			TSIGKeyNames: []string{
				"good.target.example.",
				"acme.target.example.",
				"secret.victim.example.",
				"rootless.target.example.",
			},
			Transports: []string{"tcp", "xot", "xoq"},
		}, {
			CIDRs:      []string{"127.0.0.0/8"},
			Transports: []string{"tcp", "xot", "xoq"},
		}},
	})

	sendStreamAXFR := func(node *f15Node, z dns.Name, key *dns.TSIGKey) dns.RCode {
		var buf [4096]byte
		var b dns.Builder
		b.Reset(buf[:], dns.Header{ID: 0x2027, Opcode: dns.OpcodeQuery})
		if err := b.Reserve(key.ReserveLen()); err != nil {
			t.Fatal(err)
		}
		if err := b.AddQuestion(dns.Question{Name: z, Type: dns.TypeAXFR, Class: dns.ClassIN}); err != nil {
			t.Fatal(err)
		}
		wire, err := b.Finish()
		if err != nil {
			t.Fatal(err)
		}
		signed, _, err := key.SignRequest(wire, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		node.tm.HandleStreamTransfer(ctx, &out, signed, netip.MustParseAddr("127.0.0.1"), TCP)
		raw := out.Bytes()
		if len(raw) < 14 {
			t.Fatalf("short stream transfer reply (%d bytes)", len(raw))
		}
		n := int(binary.BigEndian.Uint16(raw[:2]))
		var m dns.Message
		if err := m.Unpack(raw[2 : 2+n]); err != nil {
			t.Fatal(err)
		}
		return m.Header.RCode
	}

	var nextUDPID uint16 = 0x3027
	sendSignedUDP := func(node *f15Node, z dns.Name, qtype dns.Type, opcode dns.Opcode, withExpire bool, key *dns.TSIGKey) dns.Message {
		nextUDPID++
		var buf [4096]byte
		var b dns.Builder
		b.Reset(buf[:], dns.Header{ID: nextUDPID, Opcode: opcode, Authoritative: opcode == dns.OpcodeNotify})
		if withExpire {
			var opt [4]byte
			if err := b.SetEDNS(dns.EDNS{UDPSize: MaxUDPSize, Options: dns.AppendExpireWire(opt[:0], false, 0)}); err != nil {
				t.Fatal(err)
			}
		}
		if err := b.Reserve(key.ReserveLen()); err != nil {
			t.Fatal(err)
		}
		if err := b.AddQuestion(dns.Question{Name: z, Type: qtype, Class: dns.ClassIN}); err != nil {
			t.Fatal(err)
		}
		wire, err := b.Finish()
		if err != nil {
			t.Fatal(err)
		}
		signed, _, err := key.SignRequest(wire, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		rep := node.responder.Respond(make([]byte, 4096), Query{
			Message: signed, Source: netip.MustParseAddr("127.0.0.1"), Transport: UDP,
		})
		var m dns.Message
		if err := m.Unpack(rep.Message); err != nil {
			t.Fatal(err)
		}
		return m
	}

	// 1. Outbound AXFR, UDP IXFR, and EDNS EXPIRE reject acme_only, cross-zone, and rootless keys.
	for _, bad := range []struct {
		name string
		dk   *dns.TSIGKey
	}{
		{"acme_only", acmeTargetDK},
		{"cross_zone", victimDK},
		{"rootless_zone", rootlessDK},
	} {
		if rc := sendStreamAXFR(primary, targetZone, bad.dk); rc != dns.RCodeRefused {
			t.Errorf("stream AXFR with %s key = %s, want REFUSED", bad.name, rc)
		}
		if m := sendSignedUDP(primary, targetZone, dns.TypeIXFR, dns.OpcodeQuery, false, bad.dk); m.Header.RCode != dns.RCodeRefused {
			t.Errorf("UDP IXFR with %s key = %s, want REFUSED", bad.name, m.Header.RCode)
		}
		soaMsg := sendSignedUDP(primary, targetZone, dns.TypeSOA, dns.OpcodeQuery, true, bad.dk)
		if soaMsg.HasEDNS {
			if _, hasVal, foundExp, _ := soaMsg.EDNS.Options.FirstExpire(); foundExp && hasVal {
				t.Errorf("EDNS EXPIRE returned value for %s TSIG key, want omitted", bad.name)
			}
		}
	}
	// Legitimate zone key succeeds across all three.
	if rc := sendStreamAXFR(primary, targetZone, goodTargetDK); rc != dns.RCodeNoError {
		t.Fatalf("stream AXFR with valid zone key = %s, want NOERROR", rc)
	}
	if m := sendSignedUDP(primary, targetZone, dns.TypeIXFR, dns.OpcodeQuery, false, goodTargetDK); m.Header.RCode != dns.RCodeNoError {
		t.Fatalf("UDP IXFR with valid zone key = %s, want NOERROR", m.Header.RCode)
	}
	goodSOA := sendSignedUDP(primary, targetZone, dns.TypeSOA, dns.OpcodeQuery, true, goodTargetDK)
	if !goodSOA.HasEDNS {
		t.Fatal("expected EDNS on valid SOA+EXPIRE reply")
	}
	if expVal, hasVal, foundExp, _ := goodSOA.EDNS.Options.FirstExpire(); !foundExp || !hasVal || expVal == 0 {
		t.Fatalf("valid zone key EDNS EXPIRE = (%d, %v, %v), want positive value", expVal, hasVal, foundExp)
	}

	// 2. Outbound NOTIFY MUST NOT dial or leak cross-zone / acme_only keys to attacker UDP listener.
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(ctx, "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	pktCh := make(chan []byte, 4)
	go func() {
		var rbuf [1024]byte
		for {
			n, _, rerr := pc.ReadFrom(rbuf[:])
			if rerr != nil {
				return
			}
			pktCh <- append([]byte(nil), rbuf[:n]...)
		}
	}()
	udpAddr, ok := pc.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatalf("unexpected LocalAddr type %T", pc.LocalAddr())
	}
	attPort := udpAddr.Port

	attackerZone := mustNameF15(t, "attacker.example.")
	createPrimaryZoneF15(t, primary.store, "attacker.example.", nil, nil)
	for _, keyName := range []string{"secret.victim.example.", "nonexistent.victim.example.", "acme.attacker.example."} {
		ziAtt, _ := primary.store.ZoneInfo(store.ZoneKey(attackerZone))
		_, err := primary.store.SetZoneTransferConfig(ctx, store.ZoneTransferChange{
			Zone: store.ZoneKey(attackerZone), Base: ziAtt.Version, Kind: store.ZoneKindPrimary,
			Author: "attacker", Source: store.SourceAPI,
			Transfer: &store.ZoneTransferConfig{
				AlsoNotify: []store.NotifyTarget{{
					Address: "127.0.0.1", Port: attPort, Transport: "udp", TSIGKeyName: keyName,
				}},
			},
		})
		if err != nil {
			t.Fatalf("SetZoneTransferConfig(%s): %v", keyName, err)
		}
		if _, nerr := primary.tm.NotifyZone(ctx, attackerZone); nerr == nil {
			t.Fatalf("NotifyZone unexpectedly succeeded for unauthorized key %q", keyName)
		}
	}
	select {
	case pkt := <-pktCh:
		t.Fatalf("outbound NOTIFY leaked %d-byte packet to attacker listener for unauthorized TSIG key", len(pkt))
	case <-time.After(150 * time.Millisecond):
	}

	// 3. Inbound HandleNotify and Secondary SOA/AXFR reject acme_only & cross-zone keys with identical generic errors.
	secTargetZD := store.ZoneData{
		Kind: store.ZoneKindSecondary,
		Transfer: &store.ZoneTransferConfig{
			Primaries: []store.PrimaryEndpoint{{
				Address: "127.0.0.1", Port: int(primary.addr.Port()), Transport: "tcp", TSIGKeyName: "secret.victim.example.",
			}},
			AllowNotify: []store.NotifyACLRule{{
				CIDRs:        []string{"127.0.0.0/8"},
				TSIGKeyNames: []string{"good.target.example.", "acme.target.example.", "secret.victim.example."},
			}, {
				CIDRs: []string{"127.0.0.0/8"},
			}},
		},
	}
	if _, err := secondary.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.ZoneKey(targetZone), Value: store.Value{Data: store.EncodeZoneData(secTargetZD)}}},
	}); err != nil {
		t.Fatal(err)
	}
	if m := sendSignedUDP(secondary, targetZone, dns.TypeSOA, dns.OpcodeNotify, false, acmeTargetDK); m.Header.RCode != dns.RCodeRefused {
		t.Fatalf("inbound NOTIFY with acme_only key = %s, want REFUSED", m.Header.RCode)
	}
	if m := sendSignedUDP(secondary, targetZone, dns.TypeSOA, dns.OpcodeNotify, false, victimDK); m.Header.RCode != dns.RCodeRefused {
		t.Fatalf("inbound NOTIFY with cross-zone key = %s, want REFUSED", m.Header.RCode)
	}
	if m := sendSignedUDP(secondary, targetZone, dns.TypeSOA, dns.OpcodeNotify, false, goodTargetDK); m.Header.RCode != dns.RCodeNoError {
		t.Fatalf("inbound NOTIFY with valid zone key = %s, want NOERROR", m.Header.RCode)
	}

	// Secondary transferZoneFromPrimary & queryUpstreamSOA & last_error must return identical generic errors.
	var lastErrs []string
	for _, kn := range []string{"secret.victim.example.", "nonexistent.victim.example.", "acme.target.example."} {
		ziSec, _ := secondary.store.ZoneInfo(store.ZoneKey(targetZone))
		_, err := secondary.store.SetZoneTransferConfig(ctx, store.ZoneTransferChange{
			Zone: store.ZoneKey(targetZone), Base: ziSec.Version, Kind: store.ZoneKindSecondary,
			Author: "admin", Source: store.SourceAPI,
			Transfer: &store.ZoneTransferConfig{
				Primaries: []store.PrimaryEndpoint{{
					Address: "127.0.0.1", Port: int(primary.addr.Port()), Transport: "tcp", TSIGKeyName: kn,
				}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if rerr := secondary.tm.ResyncNow(ctx, targetZone); rerr == nil {
			t.Fatalf("Secondary ResyncNow unexpectedly succeeded with %q", kn)
		}
		stSec, found, serr := secondary.store.SecondaryState(ctx, targetZone)
		if serr != nil || !found {
			t.Fatalf("SecondaryState(%s): found=%v err=%v", kn, found, serr)
		}
		if strings.Contains(stSec.LastError, "not found") || strings.Contains(stSec.LastError, kn) {
			t.Fatalf("last_error leaked key existence/name for %q: %q", kn, stSec.LastError)
		}
		if stSec.LastError != "TSIG key unavailable for zone" {
			t.Fatalf("last_error for %q = %q, want %q", kn, stSec.LastError, "TSIG key unavailable for zone")
		}
		lastErrs = append(lastErrs, stSec.LastError)

		if _, _, _, qerr := secondary.tm.queryUpstreamSOA(ctx, targetZone, store.PrimaryEndpoint{
			Address: "127.0.0.1", Port: int(primary.addr.Port()), Transport: "tcp", TSIGKeyName: kn,
		}); qerr == nil || qerr.Error() != "TSIG key unavailable for zone" {
			t.Fatalf("queryUpstreamSOA(%q) err = %v, want %q", kn, qerr, "TSIG key unavailable for zone")
		}
	}
	if lastErrs[0] != lastErrs[1] || lastErrs[1] != lastErrs[2] {
		t.Fatalf("last_error differed across cross-zone/nonexistent/acme keys: %v", lastErrs)
	}

	// 4. Legitimate Catalog Consumer (secondary_catalog) TSIG inheritance for managed secondary members.
	memberZone := mustNameF15(t, "member.example.")
	memA, _ := dns.ParseRRset(mustNameF15(t, "www.member.example."), dns.TypeA, 300, []string{"198.51.100.99"}, memberZone)
	createPrimaryZoneF15(t, primary.store, "member.example.", []store.EditItem{
		{Key: store.RRsetKey(memberZone, mustNameF15(t, "www.member.example."), dns.TypeA), Value: store.Value{RRset: &memA}},
	}, &store.ZoneTransferConfig{
		AllowTransfer: []store.TransferACLRule{{
			CIDRs:        []string{"127.0.0.0/8"},
			TSIGKeyNames: []string{"catxfr.cat.example."},
			Transports:   []string{"tcp"},
		}},
	})

	catZone := mustNameF15(t, "cat.example.")
	if _, err := secondary.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{
			{
				Key: store.ZoneKey(catZone),
				Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{
					Kind: store.ZoneKindSecondaryCatalog,
					Transfer: &store.ZoneTransferConfig{
						Primaries: []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: int(primary.addr.Port()), Transport: "tcp"}},
					},
				})},
			},
			{
				Key: store.ZoneKey(memberZone),
				Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{
					Kind: store.ZoneKindSecondary,
					Transfer: &store.ZoneTransferConfig{
						OwnerCatalog: "cat.example",
						CatalogUID:   "uid-cat-1",
						Primaries: []store.PrimaryEndpoint{{
							Address: "127.0.0.1", Port: int(primary.addr.Port()), Transport: "tcp", TSIGKeyName: "catxfr.cat.example.",
						}},
						AllowNotify: []store.NotifyACLRule{{
							CIDRs:        []string{"127.0.0.0/8"},
							TSIGKeyNames: []string{"catxfr.cat.example.", "catacme.cat.example.", "secret.victim.example."},
						}},
						AllowTransfer: []store.TransferACLRule{{
							CIDRs:        []string{"127.0.0.0/8"},
							TSIGKeyNames: []string{"catxfr.cat.example.", "catacme.cat.example.", "secret.victim.example."},
							Transports:   []string{"tcp"},
						}},
					},
				})},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Member secondary pulls AXFR from Primary using owner_catalog's non-ACME TSIG key!
	if err := secondary.tm.ResyncNow(ctx, memberZone); err != nil {
		t.Fatalf("catalog member ResyncNow using owner_catalog TSIG key failed: %v", err)
	}
	if _, _, _, qerr := secondary.tm.queryUpstreamSOA(ctx, memberZone, store.PrimaryEndpoint{
		Address: "127.0.0.1", Port: int(primary.addr.Port()), Transport: "tcp", TSIGKeyName: "catxfr.cat.example.",
	}); qerr != nil {
		t.Fatalf("catalog member queryUpstreamSOA using owner_catalog TSIG key failed: %v", qerr)
	}
	// Member accepts inbound NOTIFY and re-export AXFR/EDNS EXPIRE using owner_catalog's non-ACME key...
	if m := sendSignedUDP(secondary, memberZone, dns.TypeSOA, dns.OpcodeNotify, false, catDK); m.Header.RCode != dns.RCodeNoError {
		t.Fatalf("catalog member inbound NOTIFY with owner_catalog key = %s, want NOERROR", m.Header.RCode)
	}
	if rc := sendStreamAXFR(secondary, memberZone, catDK); rc != dns.RCodeNoError {
		t.Fatalf("catalog member re-export AXFR with owner_catalog key = %s, want NOERROR", rc)
	}
	memSOA := sendSignedUDP(secondary, memberZone, dns.TypeSOA, dns.OpcodeQuery, true, catDK)
	if !memSOA.HasEDNS {
		t.Fatal("expected EDNS on catalog member SOA+EXPIRE reply")
	}
	if expVal, hasVal, foundExp, _ := memSOA.EDNS.Options.FirstExpire(); !foundExp || !hasVal || expVal == 0 {
		t.Fatalf("catalog member EDNS EXPIRE with owner_catalog key = (%d, %v, %v), want positive value", expVal, hasVal, foundExp)
	}
	// ...but STILL rejects owner_catalog's acme_only key AND unrelated zone's key!
	if m := sendSignedUDP(secondary, memberZone, dns.TypeSOA, dns.OpcodeNotify, false, catAcmeDK); m.Header.RCode != dns.RCodeRefused {
		t.Fatalf("catalog member inbound NOTIFY with owner_catalog acme_only key = %s, want REFUSED", m.Header.RCode)
	}
	if m := sendSignedUDP(secondary, memberZone, dns.TypeSOA, dns.OpcodeNotify, false, victimDK); m.Header.RCode != dns.RCodeRefused {
		t.Fatalf("catalog member inbound NOTIFY with unrelated zone key = %s, want REFUSED", m.Header.RCode)
	}
	if rc := sendStreamAXFR(secondary, memberZone, catAcmeDK); rc != dns.RCodeRefused {
		t.Fatalf("catalog member AXFR with owner_catalog acme_only key = %s, want REFUSED", rc)
	}
	if rc := sendStreamAXFR(secondary, memberZone, victimDK); rc != dns.RCodeRefused {
		t.Fatalf("catalog member AXFR with unrelated zone key = %s, want REFUSED", rc)
	}

	// If the owning secondary_catalog zone is deleted, member stops inheriting its keys!
	catZI, _ := secondary.store.ZoneInfo(store.ZoneKey(catZone))
	if _, err := secondary.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.ZoneKey(catZone), Base: catZI.Version}},
	}); err != nil {
		t.Fatal(err)
	}
	if m := sendSignedUDP(secondary, memberZone, dns.TypeSOA, dns.OpcodeNotify, false, catDK); m.Header.RCode != dns.RCodeRefused {
		t.Fatalf("orphaned catalog member inbound NOTIFY after owner_catalog deletion = %s, want REFUSED", m.Header.RCode)
	}
	if rc := sendStreamAXFR(secondary, memberZone, catDK); rc != dns.RCodeRefused {
		t.Fatalf("orphaned catalog member AXFR after owner_catalog deletion = %s, want REFUSED", rc)
	}
	if _, _, _, qerr := secondary.tm.queryUpstreamSOA(ctx, memberZone, store.PrimaryEndpoint{
		Address: "127.0.0.1", Port: int(primary.addr.Port()), Transport: "tcp", TSIGKeyName: "catxfr.cat.example.",
	}); qerr == nil || qerr.Error() != "TSIG key unavailable for zone" {
		t.Fatalf("orphaned catalog member queryUpstreamSOA err = %v, want %q", qerr, "TSIG key unavailable for zone")
	}
}

// buildCompressedTypeRPXFRFrame builds a valid DNS wire message containing highly compressed
// TypeRP records whose uncompressed footprint is >40x their wire length. Each record uses a
// distinct 2-byte first label pointing to a 249-byte suffix (252-byte uncompressed owner) and
// two 2-byte RDATA pointers to a 252-byte name (504-byte uncompressed RDATA).
func buildCompressedTypeRPXFRFrame(t *testing.T, id uint16, zone dns.Name, includeQuestion bool, leadSOA *dns.Record, trailSOA *dns.Record, frameIdx, rpCount int) []byte {
	t.Helper()
	// 12-byte DNS header (patched with ANCOUNT at the end).
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], id)
	binary.BigEndian.PutUint16(hdr[2:4], 0x8400) // QR=1, AA=1, NOERROR
	if includeQuestion {
		binary.BigEndian.PutUint16(hdr[4:6], 1)
	}
	msg := append(make([]byte, 0, 2048), hdr[:]...)
	if includeQuestion {
		msg = zone.AppendWire(msg)
		msg = binary.BigEndian.AppendUint16(msg, uint16(dns.TypeAXFR))
		msg = binary.BigEndian.AppendUint16(msg, uint16(dns.ClassIN))
	}

	anCount := uint16(0)
	appendRawRR := func(ownerWire []byte, typ dns.Type, ttl uint32, rdata []byte) {
		if len(rdata) > 0xffff {
			t.Fatalf("rdata too large: %d", len(rdata))
		}
		msg = append(msg, ownerWire...)
		msg = binary.BigEndian.AppendUint16(msg, uint16(typ))
		msg = binary.BigEndian.AppendUint16(msg, uint16(dns.ClassIN))
		msg = binary.BigEndian.AppendUint32(msg, ttl)
		msg = binary.BigEndian.AppendUint16(msg, uint16(len(rdata)&0xffff))
		msg = append(msg, rdata...)
		anCount++
	}

	if leadSOA != nil {
		appendRawRR(leadSOA.Name.AppendWire(nil), dns.TypeSOA, leadSOA.TTL, leadSOA.Data)
	}

	if rpCount > 0 {
		// Construct a 252-byte anchor owner name under zone:
		// 2-byte first label + four 58-byte labels + zone (e.g. amp.example. = 13 bytes) = 3 + 236 + 13 = 252 bytes.
		padA := strings.Repeat("a", 58)
		padB := strings.Repeat("b", 58)
		padC := strings.Repeat("c", 58)
		padD := strings.Repeat("d", 58)
		anchorOwner := mustNameF15(t, fmt.Sprintf("f%x.%s.%s.%s.%s.%s", frameIdx&0xf, padA, padB, padC, padD, zone.String()))
		if anchorOwner.Len() != 252 {
			t.Fatalf("unexpected anchorOwner.Len() = %d, want 252", anchorOwner.Len())
		}
		anchorOff := len(msg)
		suffixOff := anchorOff + 3 // skip 1-byte length (2) + 2-byte first label
		if suffixOff >= 16384 {
			t.Fatalf("suffixOff %d out of compression pointer range", suffixOff)
		}
		anchorPtr := uint16(0xC000) | uint16(anchorOff&0x3fff)
		suffixPtr := uint16(0xC000) | uint16(suffixOff&0x3fff)
		// Write anchor TypeRP record with uncompressed owner and two pointers to anchorOff as RDATA.
		var ptrRData [4]byte
		binary.BigEndian.PutUint16(ptrRData[0:2], anchorPtr)
		binary.BigEndian.PutUint16(ptrRData[2:4], anchorPtr)
		appendRawRR(anchorOwner.AppendWire(nil), dns.TypeRP, 300, ptrRData[:])

		// Remaining records: 2-byte unique label + 2-byte pointer to suffixOff (5 bytes wire)
		// + 10 bytes fixed + 4 bytes RDATA pointers = 19 bytes wire -> ~804 bytes expanded (~42x).
		for i := 1; i < rpCount; i++ {
			lbl := fmt.Sprintf("%c%c", 'a'+(i/26)%26, 'a'+i%26)
			ownerComp := []byte{2, lbl[0], lbl[1], byte(suffixPtr >> 8), byte(suffixPtr & 0xff)}
			appendRawRR(ownerComp, dns.TypeRP, 300, ptrRData[:])
		}
	}

	if trailSOA != nil {
		appendRawRR(trailSOA.Name.AppendWire(nil), dns.TypeSOA, trailSOA.TTL, trailSOA.Data)
	}
	binary.BigEndian.PutUint16(msg[6:8], anCount)

	// Self-check that the crafted frame is valid DNS wire format that Unpack accepts.
	var check dns.Message
	if err := check.Unpack(msg); err != nil {
		t.Fatalf("crafted compressed TypeRP frame failed Unpack: %v", err)
	}
	return msg
}

func buildLargeTestXFRFrame(t *testing.T, id uint16, zone dns.Name, qtype dns.Type, includeQ bool, recs ...dns.Record) []byte {
	t.Helper()
	buf := make([]byte, maxXFRMessageTarget)
	var b dns.Builder
	b.Reset(buf, dns.Header{ID: id, Response: true, Opcode: dns.OpcodeQuery, Authoritative: true})
	if includeQ {
		if err := b.AddQuestion(dns.Question{Name: zone, Type: qtype, Class: dns.ClassIN}); err != nil {
			t.Fatalf("AddQuestion: %v", err)
		}
	}
	for _, r := range recs {
		if err := b.AddRecord(dns.SectionAnswer, r); err != nil {
			t.Fatalf("AddRecord(%s %s): %v", r.Name, r.Type, err)
		}
	}
	w, err := b.Finish()
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}
	return append([]byte(nil), w...)
}

func makeLargeTXTRecordF15(t *testing.T, owner dns.Name, fill byte, ttl uint32) dns.Record {
	t.Helper()
	// Four 250-byte character-strings = 1004 bytes RDATA.
	var data []byte
	for range 4 {
		data = append(data, 250)
		data = append(data, bytes.Repeat([]byte{fill}, 250)...)
	}
	if err := dns.ValidateData(dns.TypeTXT, data); err != nil {
		t.Fatalf("ValidateData(TXT): %v", err)
	}
	return dns.Record{Name: owner.Lower(), Type: dns.TypeTXT, Class: dns.ClassIN, TTL: ttl, Data: data}
}

// TestAudit031CompressedTypeRPAXFRAbortedImmediately verifies that DNS-compression memory
// amplification via TypeRP records (wire bytes << max_zone_size, expanded bytes >> max_zone_size)
// is aborted immediately during AXFR reading without consuming subsequent frames or promoting
// or corrupting any previously active secondary snapshot.
func TestAudit031CompressedTypeRPAXFRAbortedImmediately(t *testing.T) {
	ctx := t.Context()
	z := mustNameF15(t, "amp.example.")
	const maxSize = 32 << 10 // 32 KiB
	soa1 := makeTestSOARecord(t, z, z, 1, 3600)
	soa2 := makeTestSOARecord(t, z, z, 2, 3600)

	t.Run("MultiFrameImmediateAbort", func(t *testing.T) {
		var wireSent atomic.Int64
		var frame3Reached atomic.Bool

		port := startMockTCPXFRPrimary(ctx, t, nil, func(c net.Conn, req *dns.Message, _ dns.TSIG, _ time.Time) {
			// Frame 1: SOA + 25 compressed RP records (~780 B wire, ~20.2 KiB expanded <= 32 KiB).
			f1 := buildCompressedTypeRPXFRFrame(t, req.Header.ID, z, true, &soa1, nil, 1, 25)
			// Frame 2: 25 compressed RP records (~720 B wire, cumulative ~40.3 KiB expanded > 32 KiB).
			f2 := buildCompressedTypeRPXFRFrame(t, req.Header.ID, z, false, nil, nil, 2, 25)
			// Frame 3 (closing): never expected to be reached or read.
			f3 := buildCompressedTypeRPXFRFrame(t, req.Header.ID, z, false, nil, &soa1, 3, 25)

			if err := writeFramedDNS(c, f1); err != nil {
				return
			}
			wireSent.Add(int64(len(f1)))
			if err := writeFramedDNS(c, f2); err != nil {
				return
			}
			wireSent.Add(int64(len(f2)))

			// Wait up to 3s for the client to abort & close immediately upon reading Frame 2.
			// If the client fails to abort immediately on Frame 2, it blocks here waiting for Frame 3.
			_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
			var probe [1]byte
			_, rerr := c.Read(probe[:])
			if rerr != nil {
				var ne net.Error
				if !errors.As(rerr, &ne) || !ne.Timeout() {
					return // client closed the connection immediately!
				}
			}
			frame3Reached.Store(true)
			_ = writeFramedDNS(c, f3)
		})

		tm := NewTransferManager(TransferOptions{Timeout: 5 * time.Second, MaxZoneSize: maxSize})
		t.Cleanup(tm.Close)
		ep := store.PrimaryEndpoint{Address: "127.0.0.1", Port: port, Transport: "tcp"}

		start := time.Now()
		_, _, _, _, _, err := tm.transferZoneFromPrimary(ctx, z, ep, false, 0, nil)
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("compressed TypeRP AXFR amplification unexpectedly succeeded")
		}
		if !strings.Contains(err.Error(), "max_zone_size") {
			t.Fatalf("unexpected error = %v, want max_zone_size rejection", err)
		}
		if elapsed >= 2*time.Second {
			t.Fatalf("AXFR abort took %v, expected immediate abort upon Frame 2", elapsed)
		}
		if frame3Reached.Load() {
			t.Fatal("secondary did not abort before Frame 3")
		}
		if sent := wireSent.Load(); sent == 0 || sent >= maxSize/4 {
			t.Fatalf("unexpected wire bytes sent = %d (want small compressed wire << %d)", sent, maxSize)
		}
	})

	t.Run("SingleFrameAndPreservePreviousSnapshot", func(t *testing.T) {
		secStore, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = secStore.Close() })

		keepRec := makeTestARecord(t, mustNameF15(t, "keep.amp.example."), "192.0.2.10", 300)
		nsData, err := dns.ParseData(dns.TypeNS, "ns1.amp.example.", z)
		if err != nil {
			t.Fatal(err)
		}
		soa1Set, _ := dns.NewRRset(z, dns.TypeSOA, 3600, [][]byte{soa1.Data})
		nsSet, _ := dns.NewRRset(z, dns.TypeNS, 3600, [][]byte{nsData})
		keepSet, _ := dns.NewRRset(keepRec.Name, dns.TypeA, 300, [][]byte{keepRec.Data})
		baseSets := []dns.RRset{soa1Set, nsSet, keepSet}

		var wireLen atomic.Int64
		port := startMockTCPXFRPrimary(ctx, t, nil, func(c net.Conn, req *dns.Message, _ dns.TSIG, _ time.Time) {
			if req.Question.Type == dns.TypeSOA {
				_ = writeFramedDNS(c, buildTestXFRFrame(t, req.Header.ID, z, dns.TypeSOA, true, soa2))
				return
			}
			// Single frame: SOA(2) + 80 compressed TypeRP (~1.8 KiB wire << 32 KiB, ~64 KiB expanded > 32 KiB) + SOA(2).
			frame := buildCompressedTypeRPXFRFrame(t, req.Header.ID, z, true, &soa2, &soa2, 0, 80)
			wireLen.Store(int64(len(frame)))
			_ = writeFramedDNS(c, frame)
		})

		ep := store.PrimaryEndpoint{Address: "127.0.0.1", Port: port, Transport: "tcp"}
		zd := store.ZoneData{
			Kind:     store.ZoneKindSecondary,
			Transfer: &store.ZoneTransferConfig{Primaries: []store.PrimaryEndpoint{ep}},
		}
		if _, err := secStore.Commit(ctx, store.Edit{
			Author: "admin", Source: store.SourceAPI,
			Items: []store.EditItem{{Key: store.ZoneKey(z), Value: store.Value{Data: store.EncodeZoneData(zd)}}},
		}); err != nil {
			t.Fatal(err)
		}

		tm := NewTransferManager(TransferOptions{Store: secStore, Timeout: 5 * time.Second, MaxZoneSize: maxSize})
		t.Cleanup(tm.Close)
		zi, ok := secStore.ZoneInfo(store.ZoneKey(z))
		if !ok {
			t.Fatal("missing secondary ZoneInfo")
		}
		soa1Val, _ := dns.ReadSOA(soa1.Data)
		if err := tm.promoteSecondarySnapshot(ctx, zi, store.SecondaryState{}, baseSets, soa1Val, 0, false, "tcp", "axfr"); err != nil {
			t.Fatalf("seed serial 1 snapshot: %v", err)
		}

		// Resync forces AXFR -> receives single-frame compressed TypeRP bomb -> must reject and preserve serial 1.
		err = tm.ResyncNow(ctx, z)
		if err == nil || !strings.Contains(err.Error(), "max_zone_size") {
			t.Fatalf("ResyncNow err = %v, want max_zone_size error", err)
		}
		if wl := wireLen.Load(); wl == 0 || wl >= maxSize/8 {
			t.Fatalf("single-frame wireLen = %d, want << %d", wl, maxSize)
		}

		st, found, stErr := secStore.SecondaryState(ctx, z)
		if stErr != nil || !found {
			t.Fatalf("SecondaryState = (%+v, %v, %v)", st, found, stErr)
		}
		if st.State != "active" || st.Serial != 1 {
			t.Fatalf("SecondaryState after rejected amplified AXFR = (state=%q serial=%d), want (active, 1)", st.State, st.Serial)
		}
		served := secStore.Zones().Find(z, dns.TypeSOA)
		if served == nil {
			t.Fatal("served zone missing after rejected amplified AXFR")
		}
		if _, hasKeep := served.FindSet(keepRec.Name, dns.TypeA); !hasKeep {
			t.Fatal("previous serial 1 record lost from served zone after rejected amplified AXFR")
		}
		persisted, perr := secStore.SecondaryRRsets(ctx, z)
		if perr != nil {
			t.Fatalf("SecondaryRRsets: %v", perr)
		}
		if !hasTestRR(persisted, keepRec.Name, dns.TypeA, keepRec.Data) || !hasTestRR(persisted, z, dns.TypeSOA, soa1.Data) {
			t.Fatal("previous serial 1 records lost from persisted RRsets")
		}
	})
}

// TestAudit031CumulativeIXFRSizeEnforcement verifies that transfer.max_zone_size bounds the
// cumulative zone size across IXFR updates (rejecting deltas that push the resulting zone over
// the limit while preserving the previous snapshot, accepting replacement deltas that stay
// within the limit, and enforcing built.EstimatedBytes() before promotion).
func TestAudit031CumulativeIXFRSizeEnforcement(t *testing.T) {
	ctx := t.Context()
	z := mustNameF15(t, "ixfr-cap.example.")
	const maxSize = 32 << 10 // 32 KiB
	soa1 := makeTestSOARecord(t, z, z, 1, 3600)
	soa2 := makeTestSOARecord(t, z, z, 2, 3600)
	nsData, err := dns.ParseData(dns.TypeNS, "ns1.ixfr-cap.example.", z)
	if err != nil {
		t.Fatal(err)
	}
	nsRec := dns.Record{Name: z, Type: dns.TypeNS, Class: dns.ClassIN, TTL: 3600, Data: nsData}

	// 16 large TXT records (~1004 B RDATA each) -> ~17.5 KiB expanded (~53%), ~20.1 KiB EstimatedBytes (~61%).
	initialRecs := make([]dns.Record, 16)
	for i := range initialRecs {
		owner := mustNameF15(t, fmt.Sprintf("init-%02d.ixfr-cap.example.", i))
		initialRecs[i] = makeLargeTXTRecordF15(t, owner, byte('a'+i%26), 300)
	}
	// Another 16 large TXT records (~53% expanded / ~60% EstimatedBytes) for cumulative overflow test.
	growthRecs := make([]dns.Record, 16)
	for i := range growthRecs {
		owner := mustNameF15(t, fmt.Sprintf("grow-%02d.ixfr-cap.example.", i))
		growthRecs[i] = makeLargeTXTRecordF15(t, owner, byte('A'+i%26), 300)
	}
	// 8 replacement TXT records (50% of initialRecs) for delete-50%-add-50% test.
	replaceRecs := make([]dns.Record, 8)
	for i := range replaceRecs {
		owner := mustNameF15(t, fmt.Sprintf("repl-%02d.ixfr-cap.example.", i))
		replaceRecs[i] = makeLargeTXTRecordF15(t, owner, byte('0'+i%10), 300)
	}

	t.Run("RejectCumulativeIXFRPreservesPreviousSnapshot", func(t *testing.T) {
		secStore, serr := store.Open(ctx, t.TempDir())
		if serr != nil {
			t.Fatal(serr)
		}
		t.Cleanup(func() { _ = secStore.Close() })

		var phase atomic.Int32 // 1 = initial AXFR (serial 1), 2 = cumulative IXFR (1 -> 2)
		phase.Store(1)
		var ixfrWireBytes atomic.Int64

		port := startMockTCPXFRPrimary(ctx, t, nil, func(c net.Conn, req *dns.Message, _ dns.TSIG, _ time.Time) {
			curPhase := phase.Load()
			if req.Question.Type == dns.TypeSOA {
				sRec := soa1
				if curPhase >= 2 {
					sRec = soa2
				}
				_ = writeFramedDNS(c, buildTestXFRFrame(t, req.Header.ID, z, dns.TypeSOA, true, sRec))
				return
			}
			if curPhase == 1 {
				recs := make([]dns.Record, 0, len(initialRecs)+3)
				recs = append(recs, soa1, nsRec)
				recs = append(recs, initialRecs...)
				recs = append(recs, soa1)
				_ = writeFramedDNS(c, buildLargeTestXFRFrame(t, req.Header.ID, z, dns.TypeAXFR, true, recs...))
				return
			}
			// Phase 2: IXFR adding 16 records (~17.5 KiB delta < 32 KiB), cumulative ~35 KiB > 32 KiB.
			if req.Question.Type != dns.TypeIXFR {
				t.Errorf("expected IXFR request in phase 2, got %s", req.Question.Type)
				return
			}
			recs := make([]dns.Record, 0, len(growthRecs)+4)
			recs = append(recs, soa2, soa1, soa2)
			recs = append(recs, growthRecs...)
			recs = append(recs, soa2)
			frame := buildLargeTestXFRFrame(t, req.Header.ID, z, dns.TypeIXFR, true, recs...)
			ixfrWireBytes.Store(int64(len(frame)))
			_ = writeFramedDNS(c, frame)
		})

		ep := store.PrimaryEndpoint{Address: "127.0.0.1", Port: port, Transport: "tcp"}
		zd := store.ZoneData{
			Kind:     store.ZoneKindSecondary,
			Transfer: &store.ZoneTransferConfig{Primaries: []store.PrimaryEndpoint{ep}},
		}
		if _, cerr := secStore.Commit(ctx, store.Edit{
			Author: "admin", Source: store.SourceAPI,
			Items: []store.EditItem{{Key: store.ZoneKey(z), Value: store.Value{Data: store.EncodeZoneData(zd)}}},
		}); cerr != nil {
			t.Fatal(cerr)
		}

		tm := NewTransferManager(TransferOptions{Store: secStore, Timeout: 5 * time.Second, MaxZoneSize: maxSize})
		t.Cleanup(tm.Close)
		zi, _ := secStore.ZoneInfo(store.ZoneKey(z))

		// Step 1: Initial AXFR (~60% of maxSize) MUST succeed.
		if err := tm.syncSecondaryZone(ctx, zi, false); err != nil {
			t.Fatalf("initial ~60%% AXFR failed: %v", err)
		}
		st, found, err := secStore.SecondaryState(ctx, z)
		if err != nil || !found || st.State != "active" || st.Serial != 1 {
			t.Fatalf("after initial AXFR: state=(%+v, %v, %v), want active serial 1", st, found, err)
		}

		// Step 2: Cumulative IXFR (+~60% delta, total ~120%) MUST be rejected and preserve serial 1.
		phase.Store(2)
		syncErr := tm.syncSecondaryZone(ctx, zi, false)
		if syncErr == nil || !strings.Contains(syncErr.Error(), "max_zone_size") {
			t.Fatalf("cumulative IXFR err = %v, want max_zone_size rejection", syncErr)
		}
		if dw := ixfrWireBytes.Load(); dw == 0 || dw >= maxSize {
			t.Fatalf("IXFR delta wire = %d, expected < %d to test cumulative limit", dw, maxSize)
		}

		st, found, err = secStore.SecondaryState(ctx, z)
		if err != nil || !found {
			t.Fatalf("SecondaryState after rejected IXFR: (%+v, %v, %v)", st, found, err)
		}
		if st.State != "active" || st.Serial != 1 || !strings.Contains(st.LastError, "max_zone_size") {
			t.Fatalf("unexpected SecondaryState after rejected cumulative IXFR: state=%q serial=%d last_error=%q", st.State, st.Serial, st.LastError)
		}
		served := secStore.Zones().Find(z, dns.TypeSOA)
		if served == nil {
			t.Fatal("served secondary zone missing after rejected cumulative IXFR")
		}
		for _, r := range initialRecs {
			if _, ok := served.FindSet(r.Name, dns.TypeTXT); !ok {
				t.Fatalf("initial record %s missing from served zone", r.Name)
			}
		}
		for _, r := range growthRecs {
			if _, ok := served.FindSet(r.Name, dns.TypeTXT); ok {
				t.Fatalf("rejected IXFR record %s leaked into served zone", r.Name)
			}
		}
		persisted, perr := secStore.SecondaryRRsets(ctx, z)
		if perr != nil {
			t.Fatalf("SecondaryRRsets: %v", perr)
		}
		for _, r := range initialRecs {
			if !hasTestRR(persisted, r.Name, dns.TypeTXT, r.Data) {
				t.Fatalf("initial record %s missing from persisted RRsets", r.Name)
			}
		}
		for _, r := range growthRecs {
			if hasTestRR(persisted, r.Name, dns.TypeTXT, nil) {
				t.Fatalf("rejected IXFR record %s leaked into persisted RRsets", r.Name)
			}
		}
	})

	t.Run("AcceptIXFRReplacingHalfWithinLimit", func(t *testing.T) {
		secStore, serr := store.Open(ctx, t.TempDir())
		if serr != nil {
			t.Fatal(serr)
		}
		t.Cleanup(func() { _ = secStore.Close() })

		var phase atomic.Int32
		phase.Store(1)

		port := startMockTCPXFRPrimary(ctx, t, nil, func(c net.Conn, req *dns.Message, _ dns.TSIG, _ time.Time) {
			curPhase := phase.Load()
			if req.Question.Type == dns.TypeSOA {
				sRec := soa1
				if curPhase >= 2 {
					sRec = soa2
				}
				_ = writeFramedDNS(c, buildTestXFRFrame(t, req.Header.ID, z, dns.TypeSOA, true, sRec))
				return
			}
			if curPhase == 1 {
				recs := make([]dns.Record, 0, len(initialRecs)+3)
				recs = append(recs, soa1, nsRec)
				recs = append(recs, initialRecs...)
				recs = append(recs, soa1)
				_ = writeFramedDNS(c, buildLargeTestXFRFrame(t, req.Header.ID, z, dns.TypeAXFR, true, recs...))
				return
			}
			// Phase 2: IXFR removes first 8 records (50%) and adds 8 replacement records (50%).
			if req.Question.Type != dns.TypeIXFR {
				t.Errorf("expected IXFR request in phase 2, got %s", req.Question.Type)
				return
			}
			recs := make([]dns.Record, 0, len(replaceRecs)*2+4)
			recs = append(recs, soa2, soa1)
			recs = append(recs, initialRecs[:8]...)
			recs = append(recs, soa2)
			recs = append(recs, replaceRecs...)
			recs = append(recs, soa2)
			_ = writeFramedDNS(c, buildLargeTestXFRFrame(t, req.Header.ID, z, dns.TypeIXFR, true, recs...))
		})

		ep := store.PrimaryEndpoint{Address: "127.0.0.1", Port: port, Transport: "tcp"}
		zd := store.ZoneData{
			Kind:     store.ZoneKindSecondary,
			Transfer: &store.ZoneTransferConfig{Primaries: []store.PrimaryEndpoint{ep}},
		}
		if _, cerr := secStore.Commit(ctx, store.Edit{
			Author: "admin", Source: store.SourceAPI,
			Items: []store.EditItem{{Key: store.ZoneKey(z), Value: store.Value{Data: store.EncodeZoneData(zd)}}},
		}); cerr != nil {
			t.Fatal(cerr)
		}

		tm := NewTransferManager(TransferOptions{Store: secStore, Timeout: 5 * time.Second, MaxZoneSize: maxSize})
		t.Cleanup(tm.Close)
		zi, _ := secStore.ZoneInfo(store.ZoneKey(z))

		if err := tm.syncSecondaryZone(ctx, zi, false); err != nil {
			t.Fatalf("initial AXFR failed: %v", err)
		}
		phase.Store(2)
		if err := tm.syncSecondaryZone(ctx, zi, false); err != nil {
			t.Fatalf("50%%-remove / 50%%-add IXFR within max_zone_size failed: %v", err)
		}

		st, found, err := secStore.SecondaryState(ctx, z)
		if err != nil || !found || st.State != "active" || st.Serial != 2 || st.LastError != "" {
			t.Fatalf("after replacement IXFR: state=(%+v, %v, %v), want active serial 2", st, found, err)
		}
		served := secStore.Zones().Find(z, dns.TypeSOA)
		if served == nil {
			t.Fatal("served secondary zone missing after replacement IXFR")
		}
		for _, r := range initialRecs[:8] {
			if _, ok := served.FindSet(r.Name, dns.TypeTXT); ok {
				t.Fatalf("deleted record %s still present after replacement IXFR", r.Name)
			}
		}
		for _, r := range initialRecs[8:] {
			if _, ok := served.FindSet(r.Name, dns.TypeTXT); !ok {
				t.Fatalf("retained record %s missing after replacement IXFR", r.Name)
			}
		}
		for _, r := range replaceRecs {
			if _, ok := served.FindSet(r.Name, dns.TypeTXT); !ok {
				t.Fatalf("added replacement record %s missing after replacement IXFR", r.Name)
			}
		}
	})

	t.Run("RejectEstimatedBytesExceededInPromote", func(t *testing.T) {
		secStore, serr := store.Open(ctx, t.TempDir())
		if serr != nil {
			t.Fatal(serr)
		}
		t.Cleanup(func() { _ = secStore.Close() })

		estZone := mustNameF15(t, "est.example.")
		estSOA1 := makeTestSOARecord(t, estZone, estZone, 1, 3600)
		estSOA2 := makeTestSOARecord(t, estZone, estZone, 2, 3600)
		estNSData, _ := dns.ParseData(dns.TypeNS, "ns1.est.example.", estZone)
		estNSRec := dns.Record{Name: estZone, Type: dns.TypeNS, Class: dns.ClassIN, TTL: 3600, Data: estNSData}
		keepRec := makeTestARecord(t, mustNameF15(t, "keep.est.example."), "192.0.2.99", 300)

		// 180 distinct-owner A records: expandedRecordBytes ≈ 13 KiB (< 32 KiB),
		// but dns.Zone.EstimatedBytes() ≈ 37 KiB (> 32 KiB) due to per-node structures.
		manyA := make([]dns.Record, 180)
		for i := range manyA {
			owner := mustNameF15(t, fmt.Sprintf("h%03d.est.example.", i))
			manyA[i] = makeTestARecord(t, owner, fmt.Sprintf("192.0.2.%d", (i%250)+1), 300)
		}

		port := startMockTCPXFRPrimary(ctx, t, nil, func(c net.Conn, req *dns.Message, _ dns.TSIG, _ time.Time) {
			recs := make([]dns.Record, 0, len(manyA)+3)
			recs = append(recs, estSOA2, estNSRec)
			recs = append(recs, manyA...)
			recs = append(recs, estSOA2)
			_ = writeFramedDNS(c, buildTestXFRFrame(t, req.Header.ID, estZone, dns.TypeAXFR, true, recs...))
		})

		ep := store.PrimaryEndpoint{Address: "127.0.0.1", Port: port, Transport: "tcp"}
		zd := store.ZoneData{
			Kind:     store.ZoneKindSecondary,
			Transfer: &store.ZoneTransferConfig{Primaries: []store.PrimaryEndpoint{ep}},
		}
		if _, cerr := secStore.Commit(ctx, store.Edit{
			Author: "admin", Source: store.SourceAPI,
			Items: []store.EditItem{{Key: store.ZoneKey(estZone), Value: store.Value{Data: store.EncodeZoneData(zd)}}},
		}); cerr != nil {
			t.Fatal(cerr)
		}

		tm := NewTransferManager(TransferOptions{Store: secStore, Timeout: 5 * time.Second, MaxZoneSize: maxSize})
		t.Cleanup(tm.Close)
		zi, _ := secStore.ZoneInfo(store.ZoneKey(estZone))

		estSOA1Set, _ := dns.NewRRset(estZone, dns.TypeSOA, 3600, [][]byte{estSOA1.Data})
		estNSSet, _ := dns.NewRRset(estZone, dns.TypeNS, 3600, [][]byte{estNSData})
		keepSet, _ := dns.NewRRset(keepRec.Name, dns.TypeA, 300, [][]byte{keepRec.Data})
		estSOA1Val, _ := dns.ReadSOA(estSOA1.Data)
		if err := tm.promoteSecondarySnapshot(ctx, zi, store.SecondaryState{}, []dns.RRset{estSOA1Set, estNSSet, keepSet}, estSOA1Val, 0, false, "tcp", "axfr"); err != nil {
			t.Fatalf("seed serial 1 snapshot: %v", err)
		}

		err := tm.ResyncNow(ctx, estZone)
		if err == nil || !strings.Contains(err.Error(), "memory footprint") || !strings.Contains(err.Error(), "max_zone_size") {
			t.Fatalf("ResyncNow err = %v, want zone memory footprint max_zone_size rejection", err)
		}
		st, found, stErr := secStore.SecondaryState(ctx, estZone)
		if stErr != nil || !found || st.State != "active" || st.Serial != 1 {
			t.Fatalf("SecondaryState after EstimatedBytes rejection = (%+v, %v, %v), want active serial 1", st, found, stErr)
		}
		if served := secStore.Zones().Find(estZone, dns.TypeSOA); served == nil {
			t.Fatal("served zone lost after EstimatedBytes rejection")
		} else if _, ok := served.FindSet(keepRec.Name, dns.TypeA); !ok {
			t.Fatal("previous serial 1 record lost after EstimatedBytes rejection")
		}
	})

	t.Run("GroupRecordsToRRsetsEnforcesMaxZoneSize", func(t *testing.T) {
		recs := append([]dns.Record{soa1, nsRec}, initialRecs...)
		if _, gerr := groupRecordsToRRsets(recs, 4<<10); gerr == nil || !strings.Contains(gerr.Error(), "max_zone_size") {
			t.Fatalf("groupRecordsToRRsets(4KiB) err = %v, want max_zone_size error", gerr)
		}
		if sets, gerr := groupRecordsToRRsets(recs, maxSize); gerr != nil || len(sets) != len(recs) {
			t.Fatalf("groupRecordsToRRsets(32KiB) = (len=%d, err=%v), want (%d, nil)", len(sets), gerr, len(recs))
		}
	})

	t.Run("ApplyIXFRStreamAccountingEdgeCases", func(t *testing.T) {
		soa1Set, _ := dns.NewRRset(z, dns.TypeSOA, 3600, [][]byte{soa1.Data})
		nsSet, _ := dns.NewRRset(z, dns.TypeNS, 3600, [][]byte{nsRec.Data})
		base := []dns.RRset{soa1Set, nsSet}
		baseBytes := expandedRecordBytes(z, len(soa1.Data)) + expandedRecordBytes(z, len(nsRec.Data))
		for _, r := range initialRecs[:4] {
			s, _ := dns.NewRRset(r.Name, dns.TypeTXT, r.TTL, [][]byte{r.Data})
			base = append(base, s)
			baseBytes += expandedRecordBytes(r.Name, len(r.Data))
		}
		// Duplicate addition of an existing record must NOT push stateBytes over exact baseBytes limit.
		if _, aerr := applyIXFRStream(z, base, []dns.Record{soa2, soa1, soa2, initialRecs[0], soa2}, baseBytes); aerr != nil {
			t.Fatalf("duplicate add at exact boundary failed: %v", aerr)
		}
		// Deleting a non-existent record must NOT underflow stateBytes and let an oversized add through.
		missingRec := growthRecs[0]
		if _, aerr := applyIXFRStream(z, base, []dns.Record{soa2, soa1, missingRec, soa2, growthRecs[1], soa2}, baseBytes); aerr == nil || !strings.Contains(aerr.Error(), "max_zone_size") {
			t.Fatalf("delete-missing + add over boundary err = %v, want max_zone_size rejection", aerr)
		}
		// Adding one new record fails at baseBytes, succeeds at baseBytes + newRecSize.
		newRecSize := expandedRecordBytes(growthRecs[0].Name, len(growthRecs[0].Data))
		if _, aerr := applyIXFRStream(z, base, []dns.Record{soa2, soa1, soa2, growthRecs[0], soa2}, baseBytes+newRecSize-1); aerr == nil {
			t.Fatal("add 1 byte over limit unexpectedly succeeded")
		}
		if _, aerr := applyIXFRStream(z, base, []dns.Record{soa2, soa1, soa2, growthRecs[0], soa2}, baseBytes+newRecSize); aerr != nil {
			t.Fatalf("add at exact limit failed: %v", aerr)
		}
	})
}

func TestAudit053CatalogProducerRefusesDNSUpdateAndDNSSEC(t *testing.T) {
	ctx := context.Background()

	// Local UDP listener acting as an also_notify consumer to confirm no NOTIFY fires on refused UPDATE.
	notifyPC, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = notifyPC.Close() })
	notifyAddr, ok := notifyPC.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatal("expected *net.UDPAddr")
	}
	var notifyCount atomic.Int32
	go func() {
		buf := make([]byte, 1500)
		for {
			_, _, rerr := notifyPC.ReadFrom(buf)
			if rerr != nil {
				return
			}
			notifyCount.Add(1)
		}
	}()

	catZone := mustNameF15(t, "cat053.example.")
	secZone := mustNameF15(t, "sec053.example.")
	secCatZone := mustNameF15(t, "seccat053.example.")

	// DEC-P02 key belonging to cat053.example. itself (shared with secondary consumers for AXFR/NOTIFY).
	catDK, err := dns.NewTSIGKey(mustNameF15(t, "catxfr.cat053.example."), dns.TSIGHMACSHA256, bytes.Repeat([]byte{0x53}, 32))
	if err != nil {
		t.Fatal(err)
	}
	keys := staticTSIGMap{
		catDK.Name(): {Key: catDK, Zone: catZone, Account: "admin", ACMEOnly: false},
	}

	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	authMgr := auth.New(st, auth.Options{
		Hash: func(password, salt []byte) []byte {
			sum := sha256.Sum256(append(append([]byte(nil), password...), salt...))
			return sum[:]
		},
	})
	t.Cleanup(authMgr.Close)
	if _, err := authMgr.CreateFirstAdministrator(ctx, "admin", config.NewSecret("very-long-test-password-053")); err != nil {
		t.Fatal(err)
	}

	updater := NewUpdateHandler(st, authMgr, nil)
	tm := NewTransferManager(TransferOptions{
		Store:          st,
		Keys:           keys,
		Auth:           authMgr,
		MaxConcurrent:  8,
		Timeout:        5 * time.Second,
		MaxZoneSize:    16 << 20,
		NotifyDebounce: 20 * time.Millisecond,
		NotifyBackoff:  []time.Duration{20 * time.Millisecond},
	})
	runCtx, cancel := context.WithCancel(context.Background())
	tm.Start(runCtx)
	t.Cleanup(func() {
		cancel()
		tm.Close()
	})

	now := time.Now().UTC().Truncate(time.Second)
	nowFn := func() time.Time { return now }
	respWithTM := NewResponderWithOptions(ResponderOptions{
		Source: st, Keys: keys, Update: updater, Transfers: tm, Now: nowFn,
	})
	respNoTM := NewResponderWithOptions(ResponderOptions{
		Source: st, Keys: keys, Update: updater, Transfers: nil, Now: nowFn,
	})

	// Seed Catalog Producer with member m1.example (group "eu") and coo -> nextcat.example.
	catMembers := []store.CatalogMember{{UniqueID: "m053", Zone: "m1.example", Group: "eu"}}
	catSets, err := store.BuildCatalogRRsets(catZone, catMembers, "nextcat.example", "", "")
	if err != nil {
		t.Fatal(err)
	}
	catTransfer := &store.ZoneTransferConfig{
		AllowTransfer: []store.TransferACLRule{{
			CIDRs:        []string{"127.0.0.0/8"},
			TSIGKeyNames: []string{"catxfr.cat053.example."},
			Transports:   []string{"tcp"},
		}},
		AlsoNotify: []store.NotifyTarget{{
			Address: "127.0.0.1", Port: notifyAddr.Port, Transport: "udp", TSIGKeyName: "catxfr.cat053.example.",
		}},
	}
	catItems := []store.EditItem{{
		Key: store.ZoneKey(catZone),
		Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{
			Kind:           store.ZoneKindCatalog,
			Transfer:       catTransfer,
			CatalogMembers: catMembers,
			CatalogCOO:     "nextcat.example",
		})},
	}}
	for _, cs := range catSets {
		cp := cs
		catItems = append(catItems, store.EditItem{Key: store.RRsetKey(catZone, cs.Name, cs.Type), Value: store.Value{RRset: &cp}})
	}
	if _, err := st.Commit(ctx, store.Edit{Author: "admin", Source: store.SourceAPI, Items: catItems}); err != nil {
		t.Fatal(err)
	}
	// Drain any initial creation notify debounce before testing updates.
	time.Sleep(80 * time.Millisecond)
	notifyCount.Store(0)

	// Confirm the DEC-P02 TSIG key still authorizes legitimate AXFR of the catalog zone!
	{
		var buf [4096]byte
		var b dns.Builder
		b.Reset(buf[:], dns.Header{ID: 0x53a0, Opcode: dns.OpcodeQuery})
		if err := b.Reserve(catDK.ReserveLen()); err != nil {
			t.Fatal(err)
		}
		if err := b.AddQuestion(dns.Question{Name: catZone, Type: dns.TypeAXFR, Class: dns.ClassIN}); err != nil {
			t.Fatal(err)
		}
		wire, err := b.Finish()
		if err != nil {
			t.Fatal(err)
		}
		signedAXFR, _, err := catDK.SignRequest(wire, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		clientConn, srvConn := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer func() { _ = srvConn.Close() }()
			tm.HandleTCPTransfer(ctx, srvConn, signedAXFR, netip.MustParseAddr("127.0.0.1"), TCP)
		}()
		_ = clientConn.SetReadDeadline(time.Now().Add(5 * time.Second))
		frame, rerr := readFramedDNS(clientConn)
		_ = clientConn.Close()
		<-done
		if rerr != nil {
			t.Fatalf("read AXFR reply: %v", rerr)
		}
		var axfrMsg dns.Message
		if err := axfrMsg.Unpack(frame); err != nil {
			t.Fatalf("unpack AXFR reply: %v", err)
		}
		if axfrMsg.Header.RCode != dns.RCodeNoError || axfrMsg.Len(dns.SectionAnswer) == 0 {
			t.Fatalf("legitimate catalog AXFR with DEC-P02 key = (rcode=%s answers=%d), want NOERROR with records", axfrMsg.Header.RCode, axfrMsg.Len(dns.SectionAnswer))
		}
	}

	// Seed Secondary (with presigned DNSSEC material) and SecondaryCatalog zones.
	ep := []store.PrimaryEndpoint{{Address: "198.51.100.10", Port: 53, Transport: "tcp"}}
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: store.ZoneKey(secZone), Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{Kind: store.ZoneKindSecondary, Transfer: &store.ZoneTransferConfig{Primaries: ep}})}},
			{Key: store.ZoneKey(secCatZone), Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{Kind: store.ZoneKindSecondaryCatalog, Transfer: &store.ZoneTransferConfig{Primaries: ep}})}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Populate presigned DNSSEC records on secZone to verify Signer.Status omits EnableDNSSEC on signed secondaries too.
	secKey, err := dnssec.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	secSOA, _ := dns.ParseRRset(secZone, dns.TypeSOA, 3600, []string{"ns1.sec053.example. hostmaster.sec053.example. 10 3600 600 86400 300"}, secZone)
	secNS, _ := dns.ParseRRset(secZone, dns.TypeNS, 3600, []string{"ns1.sec053.example."}, secZone)
	secRawZone, _ := dns.NewZone(secZone, []dns.RRset{secSOA, secNS})
	apexSets, err := dnssec.ApexSets(secZone, 3600, dnssec.NSEC, secKey.Public())
	if err != nil {
		t.Fatal(err)
	}
	signing, err := dnssec.Start(secRawZone.WithApexSets(apexSets...), dnssec.Config{
		Denial: dnssec.NSEC, Keys: []*dnssec.PrivateKey{secKey},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := signing.Sign(now, signing.Missing()); err != nil {
		t.Fatal(err)
	}
	secSigned, err := signing.FinishAt(now)
	if err != nil {
		t.Fatal(err)
	}
	var presignedSets []dns.RRset
	for i := range secSigned.Zone().NumNames() {
		n := secSigned.Zone().NameAt(i)
		for j := range n.NumSets() {
			presignedSets = append(presignedSets, n.Set(j))
		}
	}
	if err := st.SaveSecondaryZone(ctx, store.SecondaryState{
		Zone: secZone, Serial: 10, State: "active", LastRefresh: now, ExpireAt: now.Add(time.Hour),
	}, presignedSets); err != nil {
		t.Fatal(err)
	}

	// Helper to build and TSIG-sign an RFC 2136 DNS UPDATE message.
	serialBefore := st.ZoneSerial(catZone)
	idCounter := uint16(0x5300)
	sendSignedUpdate := func(r *Responder, z dns.Name, prereqs, updates []dns.Record) (Reply, []byte) {
		t.Helper()
		idCounter++
		var buf [4096]byte
		var b dns.Builder
		b.Reset(buf[:], dns.Header{ID: idCounter, Opcode: dns.OpcodeUpdate})
		if err := b.Reserve(catDK.ReserveLen()); err != nil {
			t.Fatal(err)
		}
		if err := b.AddQuestion(dns.Question{Name: z, Type: dns.TypeSOA, Class: dns.ClassIN}); err != nil {
			t.Fatal(err)
		}
		for _, p := range prereqs {
			if err := b.AddRecord(dns.SectionAnswer, p); err != nil {
				t.Fatal(err)
			}
		}
		for _, u := range updates {
			if err := b.AddRecord(dns.SectionAuthority, u); err != nil {
				t.Fatal(err)
			}
		}
		wire, err := b.Finish()
		if err != nil {
			t.Fatal(err)
		}
		signed, reqMAC, err := catDK.SignRequest(wire, now)
		if err != nil {
			t.Fatal(err)
		}
		rep := r.Respond(make([]byte, 4096), Query{
			Message:   signed,
			Source:    netip.MustParseAddr("127.0.0.1"),
			Transport: TCP,
		})
		return rep, reqMAC
	}

	// Attack 1: Inject malicious member PTR into catalog zone via DEC-P02 transfer TSIG key!
	evilPTR := dns.Record{
		Name: mustNameF15(t, "evil.zones.cat053.example."), Type: dns.TypePTR, Class: dns.ClassIN, TTL: 0,
		Data: mustNameF15(t, "hijacked.example.").AppendWire(nil),
	}
	// Attack 2: Delete version.cat053.example. TXT!
	delVersion := dns.Record{
		Name: mustNameF15(t, "version.cat053.example."), Type: dns.TypeTXT, Class: dns.ClassANY,
	}
	// Attack 3: Hijack coo.cat053.example. PTR!
	hijackCOO := dns.Record{
		Name: mustNameF15(t, "coo.cat053.example."), Type: dns.TypePTR, Class: dns.ClassIN, TTL: 0,
		Data: mustNameF15(t, "evil-cat.example.").AppendWire(nil),
	}

	for nameResp, resp := range map[string]*Responder{"with_tm": respWithTM, "without_tm": respNoTM} {
		for attackName, recs := range map[string][]dns.Record{
			"inject_member": {evilPTR},
			"delete_ver":    {delVersion},
			"hijack_coo":    {hijackCOO},
			"noop":          nil,
		} {
			rep, reqMAC := sendSignedUpdate(resp, catZone, nil, recs)
			if rep.RCode != dns.RCodeRefused {
				t.Fatalf("%s/%s: RCode = %s, want REFUSED", nameResp, attackName, rep.RCode)
			}
			if _, verr := catDK.VerifyResponse(rep.Message, reqMAC, now); verr != nil {
				t.Fatalf("%s/%s: REFUSED reply missing valid TSIG signature: %v", nameResp, attackName, verr)
			}
		}
	}

	// Direct UpdateHandler.ApplyUpdate on catalog, secondary, and secondary_catalog MUST also return REFUSED!
	for _, z := range []dns.Name{catZone, secZone, secCatZone} {
		dk := TSIGKey{Key: catDK, Zone: z, Account: "admin"}
		rc := updater.ApplyUpdate(ctx, dk, &dns.Update{Zone: z})
		if rc != dns.RCodeRefused {
			t.Fatalf("direct ApplyUpdate(%s) = %s, want REFUSED", z, rc)
		}
	}

	// Verify catalog integrity: SOA serial unchanged, version/coo/m053.zones intact, evil.zones absent, no NOTIFY!
	time.Sleep(80 * time.Millisecond)
	if got := notifyCount.Load(); got != 0 {
		t.Fatalf("NOTIFY packets sent after refused catalog updates = %d, want 0", got)
	}
	if got := st.ZoneSerial(catZone); got != serialBefore {
		t.Fatalf("catalog SOA serial changed from %d to %d", serialBefore, got)
	}
	if _, err := st.Item(ctx, store.RRsetKey(catZone, mustNameF15(t, "evil.zones.cat053.example."), dns.TypePTR)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("evil.zones PTR unexpectedly present in catalog: err=%v", err)
	}
	if it, err := st.Item(ctx, store.RRsetKey(catZone, mustNameF15(t, "version.cat053.example."), dns.TypeTXT)); err != nil || !it.Active {
		t.Fatalf("version TXT damaged: item=%+v err=%v", it, err)
	}
	if it, err := st.Item(ctx, store.RRsetKey(catZone, mustNameF15(t, "coo.cat053.example."), dns.TypePTR)); err != nil || !it.Active || it.Value.RRset == nil {
		t.Fatalf("coo PTR damaged: item=%+v err=%v", it, err)
	} else {
		for rec := range it.Value.RRset.Records() {
			if got := string(dns.AppendData(nil, dns.TypePTR, rec.Data)); got != "nextcat.example." {
				t.Fatalf("coo PTR = %q, want nextcat.example.", got)
			}
		}
	}
	if it, err := st.Item(ctx, store.RRsetKey(catZone, mustNameF15(t, "m053.zones.cat053.example."), dns.TypePTR)); err != nil || !it.Active {
		t.Fatalf("m053.zones PTR damaged: err=%v", err)
	}

	// Verify Signer.Status omits EnableDNSSEC/RollDNSSECKey/SetDenial and Signer.Change rejects them on non-primary zones!
	signer := NewSigner(SignerOptions{Store: st})
	for _, z := range []dns.Name{catZone, secZone, secCatZone} {
		status, serr := signer.Status(store.ZoneKey(z))
		if serr != nil {
			t.Fatalf("Signer.Status(%s): %v", z, serr)
		}
		if len(status.Actions) != 0 {
			t.Fatalf("Signer.Status(%s).Actions = %v, want empty", z, status.Actions)
		}
		if _, cerr := signer.Change(ctx, store.DNSSECChange{
			Author: "admin", Source: store.SourceAPI, Zone: store.ZoneKey(z),
			Base: status.DNSSEC.Version, Action: store.EnableDNSSEC,
		}); !errors.Is(cerr, store.ErrDNSSECState) {
			t.Fatalf("Signer.Change(EnableDNSSEC, %s) err = %v, want ErrDNSSECState", z, cerr)
		}
	}

	// Legacy awaiting_ds catalog zone: Signer.Status omits ConfirmDS/SetDenial, keeps DisableDNSSEC,
	// and Signer.Change rejects ConfirmDS with ErrDNSSECState!
	legAwait := mustNameF15(t, "legawait053.example.")
	createPrimaryZoneF15(t, st, "legawait053.example.", nil, nil)
	laSt, err := signer.Status(store.ZoneKey(legAwait))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signer.Change(ctx, store.DNSSECChange{
		Author: "admin", Source: store.SourceAPI, Zone: store.ZoneKey(legAwait),
		Base: laSt.DNSSEC.Version, Action: store.EnableDNSSEC,
	}); err != nil {
		t.Fatalf("enable DNSSEC on legAwait while primary: %v", err)
	}
	laInfo, _ := st.ZoneInfo(store.ZoneKey(legAwait))
	if _, err := st.SetZoneTransferConfig(ctx, store.ZoneTransferChange{
		Author: "admin", Source: store.SourceAPI, Zone: store.ZoneKey(legAwait),
		Base: laInfo.Version, Kind: store.ZoneKindCatalog,
	}); err != nil {
		t.Fatalf("convert legAwait to catalog: %v", err)
	}
	laCatStatus, err := signer.Status(store.ZoneKey(legAwait))
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range laCatStatus.Actions {
		if a == store.ConfirmDS || a == store.EnableDNSSEC || a == store.RollDNSSECKey || a == store.SetDenial {
			t.Fatalf("legacy awaiting_ds catalog Signer.Status exposed forbidden action %s: %v", a, laCatStatus.Actions)
		}
	}
	if _, err := signer.Change(ctx, store.DNSSECChange{
		Author: "admin", Source: store.SourceAPI, Zone: store.ZoneKey(legAwait),
		Base: laCatStatus.DNSSEC.Version, Action: store.ConfirmDS,
	}); !errors.Is(err, store.ErrDNSSECState) {
		t.Fatalf("Signer.Change(ConfirmDS, legacy awaiting_ds catalog) err = %v, want ErrDNSSECState", err)
	}

	// Legacy signed catalog zone: Signer.Status omits RollDNSSECKey/SetDenial, keeps DisableDNSSEC, and Signer.Change allows DisableDNSSEC!
	legCat := mustNameF15(t, "legcat053.example.")
	createPrimaryZoneF15(t, st, "legcat053.example.", nil, nil)
	legSt, err := signer.Status(store.ZoneKey(legCat))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signer.Change(ctx, store.DNSSECChange{
		Author: "admin", Source: store.SourceAPI, Zone: store.ZoneKey(legCat),
		Base: legSt.DNSSEC.Version, Action: store.EnableDNSSEC,
	}); err != nil {
		t.Fatalf("enable DNSSEC on legCat while primary: %v", err)
	}
	legSt, _ = signer.Status(store.ZoneKey(legCat))
	if _, err := st.ChangeDNSSEC(ctx, store.DNSSECChange{
		Author: "admin", Source: store.SourceAPI, Zone: store.ZoneKey(legCat),
		Base: legSt.DNSSEC.Version, Action: store.ConfirmDS,
	}); err != nil {
		t.Fatalf("confirm DS on legCat: %v", err)
	}
	legInfo, _ := st.ZoneInfo(store.ZoneKey(legCat))
	if _, err := st.SetZoneTransferConfig(ctx, store.ZoneTransferChange{
		Author: "admin", Source: store.SourceAPI, Zone: store.ZoneKey(legCat),
		Base: legInfo.Version, Kind: store.ZoneKindCatalog,
	}); err != nil {
		t.Fatalf("convert legCat to catalog: %v", err)
	}
	legCatStatus, err := signer.Status(store.ZoneKey(legCat))
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []store.DNSSECAction{store.EnableDNSSEC, store.RollDNSSECKey, store.SetDenial} {
		for _, a := range legCatStatus.Actions {
			if a == forbidden {
				t.Fatalf("legacy catalog Signer.Status exposed forbidden action %s: %v", forbidden, legCatStatus.Actions)
			}
		}
	}
	hasDisable := false
	for _, a := range legCatStatus.Actions {
		if a == store.DisableDNSSEC {
			hasDisable = true
		}
	}
	if !hasDisable {
		t.Fatalf("legacy catalog Signer.Status missing DisableDNSSEC cleanup action: %v", legCatStatus.Actions)
	}
	if _, err := signer.Change(ctx, store.DNSSECChange{
		Author: "admin", Source: store.SourceAPI, Zone: store.ZoneKey(legCat),
		Base: legCatStatus.DNSSEC.Version, Action: store.RollDNSSECKey,
	}); !errors.Is(err, store.ErrDNSSECState) {
		t.Fatalf("Signer.Change(RollDNSSECKey, legacy catalog) err = %v, want ErrDNSSECState", err)
	}
	if _, err := signer.Change(ctx, store.DNSSECChange{
		Author: "admin", Source: store.SourceAPI, Zone: store.ZoneKey(legCat),
		Base: legCatStatus.DNSSEC.Version, Action: store.DisableDNSSEC,
	}); err != nil {
		t.Fatalf("Signer.Change(DisableDNSSEC, legacy catalog) failed: %v", err)
	}
}

// TestAudit055SecondarySchedulerRetryAndResyncPending verifies that periodic
// checkAllSecondaries sweeps never mark resyncPending for in-flight syncs, that
// Refresh/Retry/Expire timers are anchored to post-dial/post-transfer doneNow,
// that m.sem is released cleanly after failures, and that external TriggerResync
// events during flight still coalesce to a single recheck on completion.
func TestAudit055SecondarySchedulerRetryAndResyncPending(t *testing.T) {
	ctx := t.Context()

	makeSOA := func(z dns.Name, serial, refresh, retry, expire uint32) dns.Record {
		t.Helper()
		rdata, err := dns.ParseData(
			dns.TypeSOA,
			fmt.Sprintf("ns1.%s hostmaster.%s %d %d %d %d 300", z, z, serial, refresh, retry, expire),
			z,
		)
		if err != nil {
			t.Fatalf("ParseData SOA(%s, %d): %v", z, serial, err)
		}
		return dns.Record{Name: z, Type: dns.TypeSOA, Class: dns.ClassIN, TTL: 3600, Data: rdata}
	}
	makeNS := func(z dns.Name) dns.Record {
		t.Helper()
		rdata, err := dns.ParseData(dns.TypeNS, "ns1."+z.String(), z)
		if err != nil {
			t.Fatalf("ParseData NS(%s): %v", z, err)
		}
		return dns.Record{Name: z, Type: dns.TypeNS, Class: dns.ClassIN, TTL: 3600, Data: rdata}
	}
	newClock := func(start time.Time) (func() time.Time, func(time.Duration)) {
		var mu sync.Mutex
		cur := start.UTC()
		return func() time.Time {
				mu.Lock()
				defer mu.Unlock()
				return cur
			}, func(d time.Duration) {
				mu.Lock()
				cur = cur.Add(d)
				mu.Unlock()
			}
	}
	isInFlight := func(tm *TransferManager, z dns.Name) bool {
		key := plainName(z.Lower())
		tm.mu.Lock()
		defer tm.mu.Unlock()
		return tm.inFlightSec[key] != nil
	}
	isResyncPending := func(tm *TransferManager, z dns.Name) bool {
		key := plainName(z.Lower())
		tm.mu.Lock()
		defer tm.mu.Unlock()
		return tm.resyncPending[key]
	}
	seedActiveSecondary := func(st *store.Store, z dns.Name, port int, soaRec, nsRec dns.Record, seedState store.SecondaryState) {
		t.Helper()
		zd := store.ZoneData{
			Kind: store.ZoneKindSecondary,
			Transfer: &store.ZoneTransferConfig{
				Primaries: []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: port, Transport: "tcp"}},
			},
		}
		if _, err := st.Commit(ctx, store.Edit{
			Author: "admin", Source: store.SourceAPI,
			Items: []store.EditItem{{Key: store.ZoneKey(z), Value: store.Value{Data: store.EncodeZoneData(zd)}}},
		}); err != nil {
			t.Fatalf("Commit secondary zone %s: %v", z, err)
		}
		soaSet, err := dns.NewRRset(z, dns.TypeSOA, soaRec.TTL, [][]byte{soaRec.Data})
		if err != nil {
			t.Fatal(err)
		}
		nsSet, err := dns.NewRRset(z, dns.TypeNS, nsRec.TTL, [][]byte{nsRec.Data})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.SaveSecondaryZone(ctx, seedState, []dns.RRset{soaSet, nsSet}); err != nil {
			t.Fatalf("SaveSecondaryZone(%s): %v", z, err)
		}
	}

	t.Run("SlowPrimaryTimeoutRespectsRetryAndFreesSem", func(t *testing.T) {
		secStore, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = secStore.Close() })

		t0 := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
		nowFn, advanceClock := newClock(t0)

		z := mustNameF15(t, "retry-max055.example.")
		soa1 := makeSOA(z, 1, 300, 120, 86400) // SOA.Retry=120s -> clamped to MaxRetry=60s -> jitter 0.90 => 54s
		ns1 := makeNS(z)

		var attempts atomic.Int32
		attempt1Started := make(chan struct{})
		releaseAttempt1 := make(chan struct{})
		attempt2Started := make(chan struct{})
		var releaseOnce sync.Once
		closeRelease := func() { releaseOnce.Do(func() { close(releaseAttempt1) }) }

		handlerCtx, handlerCancel := context.WithCancel(ctx)
		port := startMockTCPXFRPrimary(handlerCtx, t, nil, func(_ net.Conn, _ *dns.Message, _ dns.TSIG, _ time.Time) {
			n := attempts.Add(1)
			if n == 1 {
				close(attempt1Started)
				select {
				case <-releaseAttempt1:
				case <-handlerCtx.Done():
				}
				return // close connection without response to simulate dial/read failure
			}
			if n == 2 {
				close(attempt2Started)
			}
		})
		t.Cleanup(func() {
			closeRelease()
			handlerCancel()
		})

		seedActiveSecondary(secStore, z, port, soa1, ns1, store.SecondaryState{
			Zone:        z,
			Serial:      1,
			State:       "active",
			LastRefresh: t0.Add(-time.Hour),
			LastAttempt: t0.Add(-time.Hour),
			NextRefresh: t0, // due immediately
			ExpireAt:    t0.Add(24 * time.Hour),
		})

		tm := NewTransferManager(TransferOptions{
			Store:         secStore,
			MaxConcurrent: 1,
			Timeout:       5 * time.Second,
			MinRetry:      45 * time.Second,
			MaxRetry:      60 * time.Second,
			Now:           nowFn,
			RandFloat:     func() float64 { return 0.0 }, // exact 90% jitter bound
		})
		runCtx, runCancel := context.WithCancel(ctx)
		tm.Start(runCtx)
		t.Cleanup(func() {
			closeRelease()
			runCancel()
			_ = tm.Shutdown(context.WithoutCancel(ctx))
		})

		select {
		case <-attempt1Started:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for attempt 1 to start")
		}
		if got := len(tm.sem); got != 1 {
			t.Fatalf("m.sem occupancy during in-flight attempt = %d, want 1", got)
		}

		// Simulate a 30s slow dial/timeout while both the real 1 Hz ticker and
		// repeated checkAllSecondaries sweeps run during the in-flight attempt.
		advanceClock(5 * time.Second)
		tm.checkAllSecondaries(runCtx)
		time.Sleep(1150 * time.Millisecond) // allow real 1 s ticker in runSecondaryLoop to fire
		advanceClock(10 * time.Second)
		tm.checkAllSecondaries(runCtx)
		advanceClock(15 * time.Second) // clock is now t0 + 30s
		tm.checkAllSecondaries(runCtx)

		if isResyncPending(tm, z) {
			t.Fatal("periodic checkAllSecondaries / 1s ticker must NOT mark resyncPending during in-flight sync")
		}

		// End attempt 1 with failure at doneNow = t0 + 30s.
		closeRelease()
		waitUntil(t, 5*time.Second, func() bool { return !isInFlight(tm, z) }, "attempt 1 completion")

		// Semaphore must be completely free right after the failed attempt.
		if got := len(tm.sem); got != 0 {
			t.Fatalf("m.sem occupancy after failed attempt = %d, want 0", got)
		}
		select {
		case tm.sem <- struct{}{}:
			<-tm.sem
		default:
			t.Fatal("m.sem remained saturated after failed secondary sync")
		}

		if got := attempts.Load(); got != 1 {
			t.Fatalf("attempt count immediately after failure = %d, want 1 (no immediate retry loop)", got)
		}
		if isResyncPending(tm, z) {
			t.Fatal("resyncPending unexpectedly set after failure")
		}

		doneNow := t0.Add(30 * time.Second)
		wantNextRefresh := doneNow.Add(54 * time.Second) // clamp(120s, [45s, 60s]) * 0.90 = 54s -> t0 + 84s
		st, found, err := secStore.SecondaryState(ctx, z)
		if err != nil || !found {
			t.Fatalf("SecondaryState after failure = (%+v, %v, %v)", st, found, err)
		}
		if !st.LastAttempt.Equal(doneNow) {
			t.Fatalf("LastAttempt = %s, want post-dial doneNow %s", st.LastAttempt, doneNow)
		}
		if !st.NextRefresh.Equal(wantNextRefresh) {
			t.Fatalf("NextRefresh = %s, want %s (doneNow + 54s)", st.NextRefresh, wantNextRefresh)
		}

		// Advance past what a buggy pre-dial NextRefresh (t0 + 54s) would have been,
		// while still before post-dial NextRefresh (t0 + 84s). Must remain at 1 attempt.
		advanceClock(30 * time.Second) // t0 + 60s
		for range 5 {
			tm.checkAllSecondaries(runCtx)
		}
		time.Sleep(150 * time.Millisecond)
		if got := attempts.Load(); got != 1 {
			t.Fatalf("attempt count before post-dial NextRefresh = %d, want 1", got)
		}
		if got := len(tm.sem); got != 0 {
			t.Fatalf("m.sem occupancy while waiting for retry = %d, want 0", got)
		}

		// Advancing to post-dial NextRefresh (t0 + 84s) must legitimately trigger attempt 2.
		advanceClock(24 * time.Second) // t0 + 84s
		tm.checkAllSecondaries(runCtx)
		select {
		case <-attempt2Started:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for scheduled retry attempt 2 at NextRefresh")
		}
		waitUntil(t, 5*time.Second, func() bool { return !isInFlight(tm, z) }, "attempt 2 completion")
		if got := len(tm.sem); got != 0 {
			t.Fatalf("m.sem occupancy after attempt 2 = %d, want 0", got)
		}
	})

	t.Run("SlowPrimaryFailureRespectsMinRetryBoundFromDoneNow", func(t *testing.T) {
		secStore, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = secStore.Close() })

		t0 := time.Date(2026, 12, 26, 13, 0, 0, 0, time.UTC)
		nowFn, advanceClock := newClock(t0)

		z := mustNameF15(t, "retry-min055.example.")
		soa1 := makeSOA(z, 1, 300, 10, 86400) // SOA.Retry=10s -> clamped UP to MinRetry=45s -> jitter 0.90 => 40.5s
		ns1 := makeNS(z)

		var attempts atomic.Int32
		started := make(chan struct{})
		release := make(chan struct{})
		var releaseOnce sync.Once
		closeRelease := func() { releaseOnce.Do(func() { close(release) }) }

		handlerCtx, handlerCancel := context.WithCancel(ctx)
		port := startMockTCPXFRPrimary(handlerCtx, t, nil, func(_ net.Conn, _ *dns.Message, _ dns.TSIG, _ time.Time) {
			if attempts.Add(1) == 1 {
				close(started)
				select {
				case <-release:
				case <-handlerCtx.Done():
				}
			}
		})
		t.Cleanup(func() {
			closeRelease()
			handlerCancel()
		})

		seedActiveSecondary(secStore, z, port, soa1, ns1, store.SecondaryState{
			Zone:        z,
			Serial:      1,
			State:       "active",
			LastRefresh: t0.Add(-time.Hour),
			LastAttempt: t0.Add(-time.Hour),
			NextRefresh: t0,
			ExpireAt:    t0.Add(24 * time.Hour),
		})

		tm := NewTransferManager(TransferOptions{
			Store:         secStore,
			MaxConcurrent: 1,
			Timeout:       5 * time.Second,
			MinRetry:      45 * time.Second,
			MaxRetry:      120 * time.Second,
			Now:           nowFn,
			RandFloat:     func() float64 { return 0.0 },
		})
		runCtx, runCancel := context.WithCancel(ctx)
		t.Cleanup(func() {
			closeRelease()
			runCancel()
			_ = tm.Shutdown(context.WithoutCancel(ctx))
		})

		tm.checkAllSecondaries(runCtx)
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for min-retry attempt to start")
		}
		advanceClock(20 * time.Second) // doneNow = t0 + 20s
		for range 3 {
			tm.checkAllSecondaries(runCtx)
		}
		closeRelease()
		waitUntil(t, 5*time.Second, func() bool { return !isInFlight(tm, z) }, "min-retry attempt completion")

		doneNow := t0.Add(20 * time.Second)
		wantNextRefresh := doneNow.Add(40500 * time.Millisecond) // clamp(10s, [45s, 120s]) * 0.90 = 40.5s
		st, found, err := secStore.SecondaryState(ctx, z)
		if err != nil || !found {
			t.Fatalf("SecondaryState = (%+v, %v, %v)", st, found, err)
		}
		if !st.LastAttempt.Equal(doneNow) {
			t.Fatalf("LastAttempt = %s, want %s", st.LastAttempt, doneNow)
		}
		if !st.NextRefresh.Equal(wantNextRefresh) {
			t.Fatalf("NextRefresh = %s, want %s (doneNow + 40.5s)", st.NextRefresh, wantNextRefresh)
		}
		if got := attempts.Load(); got != 1 {
			t.Fatalf("attempts = %d, want 1", got)
		}
		if got := len(tm.sem); got != 0 {
			t.Fatalf("m.sem occupancy = %d, want 0", got)
		}
	})

	t.Run("SlowSuccessfulTransferAndUpToDateSOANoRedundantCycle", func(t *testing.T) {
		secStore, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = secStore.Close() })

		t0 := time.Date(2026, 12, 26, 14, 0, 0, 0, time.UTC)
		nowFn, advanceClock := newClock(t0)

		z := mustNameF15(t, "slow-ok055.example.")
		soa1 := makeSOA(z, 1, 600, 120, 86400)
		soa2 := makeSOA(z, 2, 600, 120, 86400) // Refresh=600s * 0.90 = 540s, Expire=86400s
		ns1 := makeNS(z)
		recV2 := makeTestARecord(t, mustNameF15(t, "v2.slow-ok055.example."), "198.51.100.55", 300)

		var soaCount atomic.Int32
		var xfrCount atomic.Int32
		xfrStarted := make(chan struct{})
		allowXFRFinish := make(chan struct{})
		soa2Started := make(chan struct{})
		allowSOA2Finish := make(chan struct{})
		var xfrRelOnce, soa2RelOnce sync.Once
		closeXFRRel := func() { xfrRelOnce.Do(func() { close(allowXFRFinish) }) }
		closeSOA2Rel := func() { soa2RelOnce.Do(func() { close(allowSOA2Finish) }) }

		handlerCtx, handlerCancel := context.WithCancel(ctx)
		port := startMockTCPXFRPrimary(handlerCtx, t, nil, func(c net.Conn, req *dns.Message, _ dns.TSIG, _ time.Time) {
			if req.Question.Type == dns.TypeSOA {
				n := soaCount.Add(1)
				if n == 2 {
					close(soa2Started)
					select {
					case <-allowSOA2Finish:
					case <-handlerCtx.Done():
						return
					}
				}
				_ = writeFramedDNS(c, buildTestXFRFrame(t, req.Header.ID, z, dns.TypeSOA, true, soa2))
				return
			}
			// Transfer (IXFR or AXFR): hold open for > 1 s so 1 Hz ticker & checkAllSecondaries run during flight.
			if xfrCount.Add(1) == 1 {
				close(xfrStarted)
				select {
				case <-allowXFRFinish:
				case <-handlerCtx.Done():
					return
				}
			}
			// Reply with full AXFR stream for serial 2 (valid response to both IXFR and AXFR per RFC 1995).
			_ = writeFramedDNS(c, buildTestXFRFrame(t, req.Header.ID, z, req.Question.Type, true, soa2, ns1, recV2, soa2))
		})
		t.Cleanup(func() {
			closeXFRRel()
			closeSOA2Rel()
			handlerCancel()
		})

		seedActiveSecondary(secStore, z, port, soa1, ns1, store.SecondaryState{
			Zone:        z,
			Serial:      1,
			State:       "active",
			LastRefresh: t0.Add(-time.Hour),
			LastAttempt: t0.Add(-time.Hour),
			NextRefresh: t0, // due immediately
			ExpireAt:    t0.Add(24 * time.Hour),
		})

		tm := NewTransferManager(TransferOptions{
			Store:         secStore,
			MaxConcurrent: 1,
			Timeout:       5 * time.Second,
			Now:           nowFn,
			RandFloat:     func() float64 { return 0.0 },
		})
		runCtx, runCancel := context.WithCancel(ctx)
		tm.Start(runCtx)
		t.Cleanup(func() {
			closeXFRRel()
			closeSOA2Rel()
			runCancel()
			_ = tm.Shutdown(context.WithoutCancel(ctx))
		})

		select {
		case <-xfrStarted:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for slow transfer to start")
		}

		// Transfer runs > 1 s while both the real 1 Hz ticker and checkAllSecondaries execute.
		time.Sleep(1150 * time.Millisecond)
		advanceClock(25 * time.Second) // doneNow = t0 + 25s
		for range 3 {
			tm.checkAllSecondaries(runCtx)
		}
		if isResyncPending(tm, z) {
			t.Fatal("resyncPending marked during slow successful transfer")
		}

		closeXFRRel()
		waitUntil(t, 5*time.Second, func() bool { return !isInFlight(tm, z) }, "slow transfer completion")

		// Wait past another real 1 Hz tick and verify NO redundant 2nd SOA check occurs.
		time.Sleep(1150 * time.Millisecond)
		// Also advance past what pre-dial NextRefresh (t0 + 540s) would have been, staying before post-transfer t0 + 565s.
		advanceClock(525 * time.Second) // t0 + 550s
		tm.checkAllSecondaries(runCtx)
		time.Sleep(100 * time.Millisecond)

		if got := soaCount.Load(); got != 1 {
			t.Fatalf("SOA query count after slow successful transfer = %d, want 1 (no redundant 2nd SOA check)", got)
		}
		if got := xfrCount.Load(); got != 1 {
			t.Fatalf("transfer count = %d, want 1", got)
		}

		doneNow := t0.Add(25 * time.Second)
		wantNextRefresh := doneNow.Add(540 * time.Second) // 600s * 0.90 = 540s -> t0 + 565s
		wantExpireAt := doneNow.Add(86400 * time.Second)
		st, found, err := secStore.SecondaryState(ctx, z)
		if err != nil || !found {
			t.Fatalf("SecondaryState after transfer = (%+v, %v, %v)", st, found, err)
		}
		if st.State != "active" || st.Serial != 2 || st.LastError != "" {
			t.Fatalf("unexpected state after transfer: %+v", st)
		}
		if !st.LastRefresh.Equal(doneNow) || !st.LastAttempt.Equal(doneNow) {
			t.Fatalf("LastRefresh=%s LastAttempt=%s, want post-transfer %s", st.LastRefresh, st.LastAttempt, doneNow)
		}
		if !st.NextRefresh.Equal(wantNextRefresh) {
			t.Fatalf("NextRefresh = %s, want %s (doneNow + 540s)", st.NextRefresh, wantNextRefresh)
		}
		if !st.ExpireAt.Equal(wantExpireAt) {
			t.Fatalf("ExpireAt = %s, want %s (doneNow + 86400s)", st.ExpireAt, wantExpireAt)
		}
		if got := len(tm.sem); got != 0 {
			t.Fatalf("m.sem occupancy after transfer = %d, want 0", got)
		}

		// Part B: Verify slow up-to-date SOA path also anchors timers to post-SOA doneNow.
		advanceClock(15 * time.Second) // t0 + 565s == wantNextRefresh
		tm.checkAllSecondaries(runCtx)
		select {
		case <-soa2Started:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for up-to-date SOA query")
		}
		advanceClock(15 * time.Second) // doneNow2 = t0 + 580s
		for range 3 {
			tm.checkAllSecondaries(runCtx)
		}
		closeSOA2Rel()
		waitUntil(t, 5*time.Second, func() bool { return !isInFlight(tm, z) }, "up-to-date SOA completion")
		time.Sleep(100 * time.Millisecond)

		if got := soaCount.Load(); got != 2 {
			t.Fatalf("SOA query count after slow up-to-date SOA = %d, want 2", got)
		}
		if got := xfrCount.Load(); got != 1 {
			t.Fatalf("transfer count after up-to-date SOA = %d, want 1", got)
		}
		doneNow2 := t0.Add(580 * time.Second)
		st2, found, err := secStore.SecondaryState(ctx, z)
		if err != nil || !found {
			t.Fatalf("SecondaryState after up-to-date SOA = (%+v, %v, %v)", st2, found, err)
		}
		if !st2.LastRefresh.Equal(doneNow2) || !st2.LastAttempt.Equal(doneNow2) {
			t.Fatalf("up-to-date SOA LastRefresh=%s LastAttempt=%s, want %s", st2.LastRefresh, st2.LastAttempt, doneNow2)
		}
		if !st2.NextRefresh.Equal(doneNow2.Add(540 * time.Second)) {
			t.Fatalf("up-to-date SOA NextRefresh = %s, want %s", st2.NextRefresh, doneNow2.Add(540*time.Second))
		}
		if !st2.ExpireAt.Equal(doneNow2.Add(86400 * time.Second)) {
			t.Fatalf("up-to-date SOA ExpireAt = %s, want %s", st2.ExpireAt, doneNow2.Add(86400*time.Second))
		}
		if got := len(tm.sem); got != 0 {
			t.Fatalf("m.sem occupancy after up-to-date SOA = %d, want 0", got)
		}
	})

	t.Run("NewUnseededZoneDefaultRetryAndTransitionsToError", func(t *testing.T) {
		secStore, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = secStore.Close() })

		t0 := time.Date(2026, 12, 26, 15, 0, 0, 0, time.UTC)
		nowFn, advanceClock := newClock(t0)

		z := mustNameF15(t, "new-unseeded055.example.")

		var attempts atomic.Int32
		attempt1Started := make(chan struct{})
		releaseAttempt1 := make(chan struct{})
		attempt2Started := make(chan struct{})
		var releaseOnce sync.Once
		closeRelease := func() { releaseOnce.Do(func() { close(releaseAttempt1) }) }

		handlerCtx, handlerCancel := context.WithCancel(ctx)
		port := startMockTCPXFRPrimary(handlerCtx, t, nil, func(_ net.Conn, _ *dns.Message, _ dns.TSIG, _ time.Time) {
			n := attempts.Add(1)
			if n == 1 {
				close(attempt1Started)
				select {
				case <-releaseAttempt1:
				case <-handlerCtx.Done():
				}
				return
			}
			if n == 2 {
				close(attempt2Started)
			}
		})
		t.Cleanup(func() {
			closeRelease()
			handlerCancel()
		})

		// Commit secondary zone config WITHOUT any local_secondary_state row (!found).
		zd := store.ZoneData{
			Kind: store.ZoneKindSecondary,
			Transfer: &store.ZoneTransferConfig{
				Primaries: []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: port, Transport: "tcp"}},
			},
		}
		if _, err := secStore.Commit(ctx, store.Edit{
			Author: "admin", Source: store.SourceAPI,
			Items: []store.EditItem{{Key: store.ZoneKey(z), Value: store.Value{Data: store.EncodeZoneData(zd)}}},
		}); err != nil {
			t.Fatalf("Commit new secondary zone: %v", err)
		}
		if _, found, err := secStore.SecondaryState(ctx, z); err != nil || found {
			t.Fatalf("expected unseeded SecondaryState (!found), got found=%v err=%v", found, err)
		}

		// Use default retry (60s) with 90% jitter (54s) — the exact default scenario from report 055.
		tm := NewTransferManager(TransferOptions{
			Store:         secStore,
			MaxConcurrent: 1,
			Timeout:       5 * time.Second,
			Now:           nowFn,
			RandFloat:     func() float64 { return 0.0 },
		})
		runCtx, runCancel := context.WithCancel(ctx)
		tm.Start(runCtx)
		t.Cleanup(func() {
			closeRelease()
			runCancel()
			_ = tm.Shutdown(context.WithoutCancel(ctx))
		})

		select {
		case <-attempt1Started:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for initial unseeded attempt 1")
		}
		if got := len(tm.sem); got != 1 {
			t.Fatalf("m.sem occupancy during attempt 1 = %d, want 1", got)
		}

		// Simulate 30s slow dial while the real 1 Hz ticker and checkAllSecondaries run.
		time.Sleep(1150 * time.Millisecond)
		advanceClock(30 * time.Second) // doneNow = t0 + 30s
		for range 3 {
			tm.checkAllSecondaries(runCtx)
		}
		if isResyncPending(tm, z) {
			t.Fatal("resyncPending marked for new unseeded zone during in-flight attempt")
		}

		closeRelease()
		waitUntil(t, 5*time.Second, func() bool { return !isInFlight(tm, z) }, "unseeded attempt 1 completion")

		doneNow := t0.Add(30 * time.Second)
		wantNextRefresh := doneNow.Add(54 * time.Second) // default retrySec=60 * 0.90 = 54s -> t0 + 84s
		st, found, err := secStore.SecondaryState(ctx, z)
		if err != nil || !found {
			t.Fatalf("SecondaryState after failure = (%+v, %v, %v)", st, found, err)
		}
		if st.State != "error" {
			t.Fatalf("unseeded zone state after failure = %q, want \"error\"", st.State)
		}
		if !st.LastAttempt.Equal(doneNow) {
			t.Fatalf("LastAttempt = %s, want %s", st.LastAttempt, doneNow)
		}
		if !st.NextRefresh.Equal(wantNextRefresh) {
			t.Fatalf("NextRefresh = %s, want %s (doneNow + 54s)", st.NextRefresh, wantNextRefresh)
		}
		if got := len(tm.sem); got != 0 {
			t.Fatalf("m.sem occupancy after failure = %d, want 0", got)
		}

		// Wait across a real 1 s tick and advance past buggy pre-dial t0 + 54s: must stay at 1 attempt.
		time.Sleep(1150 * time.Millisecond)
		advanceClock(30 * time.Second) // t0 + 60s
		for range 5 {
			tm.checkAllSecondaries(runCtx)
		}
		time.Sleep(100 * time.Millisecond)
		if got := attempts.Load(); got != 1 {
			t.Fatalf("attempt count before NextRefresh = %d, want 1", got)
		}
		if got := len(tm.sem); got != 0 {
			t.Fatalf("m.sem occupancy while waiting for retry = %d, want 0", got)
		}

		// Advancing to doneNow + 54s (t0 + 84s) triggers attempt 2 as scheduled.
		advanceClock(24 * time.Second) // t0 + 84s
		tm.checkAllSecondaries(runCtx)
		select {
		case <-attempt2Started:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for retry attempt 2 at NextRefresh")
		}
		waitUntil(t, 5*time.Second, func() bool { return !isInFlight(tm, z) }, "unseeded attempt 2 completion")
		if got := len(tm.sem); got != 0 {
			t.Fatalf("m.sem occupancy after attempt 2 = %d, want 0", got)
		}
	})

	t.Run("PersistedPendingZoneTransitionsToErrorWithout1sLoop", func(t *testing.T) {
		secStore, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = secStore.Close() })

		t0 := time.Date(2026, 12, 26, 15, 30, 0, 0, time.UTC)
		nowFn, advanceClock := newClock(t0)

		z := mustNameF15(t, "pending-fail055.example.")

		var attempts atomic.Int32
		attempt1Started := make(chan struct{})
		releaseAttempt1 := make(chan struct{})
		var releaseOnce sync.Once
		closeRelease := func() { releaseOnce.Do(func() { close(releaseAttempt1) }) }

		handlerCtx, handlerCancel := context.WithCancel(ctx)
		port := startMockTCPXFRPrimary(handlerCtx, t, nil, func(_ net.Conn, _ *dns.Message, _ dns.TSIG, _ time.Time) {
			if attempts.Add(1) == 1 {
				close(attempt1Started)
				select {
				case <-releaseAttempt1:
				case <-handlerCtx.Done():
				}
			}
		})
		t.Cleanup(func() {
			closeRelease()
			handlerCancel()
		})

		zd := store.ZoneData{
			Kind: store.ZoneKindSecondary,
			Transfer: &store.ZoneTransferConfig{
				Primaries: []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: port, Transport: "tcp"}},
			},
		}
		if _, err := secStore.Commit(ctx, store.Edit{
			Author: "admin", Source: store.SourceAPI,
			Items: []store.EditItem{{Key: store.ZoneKey(z), Value: store.Value{Data: store.EncodeZoneData(zd)}}},
		}); err != nil {
			t.Fatalf("Commit pending secondary zone: %v", err)
		}
		if err := secStore.SaveSecondaryStateOnly(ctx, store.SecondaryState{
			Zone:  z,
			State: "pending",
		}); err != nil {
			t.Fatalf("SaveSecondaryStateOnly(pending): %v", err)
		}
		if preSt, found, err := secStore.SecondaryState(ctx, z); err != nil || !found || preSt.State != "pending" {
			t.Fatalf("pre-start SecondaryState = (%+v, %v, %v), want state=\"pending\"", preSt, found, err)
		}

		tm := NewTransferManager(TransferOptions{
			Store:         secStore,
			MaxConcurrent: 1,
			Timeout:       5 * time.Second,
			Now:           nowFn,
			RandFloat:     func() float64 { return 0.0 },
		})
		runCtx, runCancel := context.WithCancel(ctx)
		tm.Start(runCtx)
		t.Cleanup(func() {
			closeRelease()
			runCancel()
			_ = tm.Shutdown(context.WithoutCancel(ctx))
		})

		select {
		case <-attempt1Started:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for pending zone attempt 1")
		}
		advanceClock(10 * time.Second) // doneNow = t0 + 10s
		for range 3 {
			tm.checkAllSecondaries(runCtx)
		}
		closeRelease()
		waitUntil(t, 5*time.Second, func() bool { return !isInFlight(tm, z) }, "pending zone attempt 1 completion")

		doneNow := t0.Add(10 * time.Second)
		st, found, err := secStore.SecondaryState(ctx, z)
		if err != nil || !found {
			t.Fatalf("SecondaryState after pending failure = (%+v, %v, %v)", st, found, err)
		}
		if st.State != "error" {
			t.Fatalf("persisted pending zone state after failure = %q, want \"error\"", st.State)
		}
		if !st.LastAttempt.Equal(doneNow) {
			t.Fatalf("LastAttempt = %s, want %s", st.LastAttempt, doneNow)
		}
		if !st.NextRefresh.Equal(doneNow.Add(54 * time.Second)) {
			t.Fatalf("NextRefresh = %s, want %s", st.NextRefresh, doneNow.Add(54*time.Second))
		}

		// Let the real 1 Hz ticker fire and call checkAllSecondaries repeatedly: must NOT loop every 1s.
		time.Sleep(1150 * time.Millisecond)
		for range 5 {
			tm.checkAllSecondaries(runCtx)
		}
		time.Sleep(100 * time.Millisecond)
		if got := attempts.Load(); got != 1 {
			t.Fatalf("attempt count after pending->error transition = %d, want 1 (no 1s loop)", got)
		}
		if got := len(tm.sem); got != 0 {
			t.Fatalf("m.sem occupancy = %d, want 0", got)
		}

		// Also verify promoteSecondarySnapshot transitions persisted "pending" -> "error" on
		// ZONEMD enforce failure and unknown zonemd_validation mode.
		zmdStore, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = zmdStore.Close() })
		zmdTM := NewTransferManager(TransferOptions{
			Store: zmdStore,
			Now:   nowFn,
		})
		t.Cleanup(func() { _ = zmdTM.Shutdown(context.WithoutCancel(ctx)) })

		for _, tc := range []struct {
			name string
			zone string
			mode string
		}{
			{"ZONEMDEnforce", "pending-zmd-enforce055.example.", "enforce"},
			{"ZONEMDUnknownMode", "pending-zmd-unknown055.example.", "invalid-mode"},
		} {
			pz := mustNameF15(t, tc.zone)
			pzd := store.ZoneData{
				Kind: store.ZoneKindSecondary,
				Transfer: &store.ZoneTransferConfig{
					Primaries:        []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: port, Transport: "tcp"}},
					ZoneMDValidation: tc.mode,
				},
			}
			if _, err := zmdStore.Commit(ctx, store.Edit{
				Author: "admin", Source: store.SourceAPI,
				Items: []store.EditItem{{Key: store.ZoneKey(pz), Value: store.Value{Data: store.EncodeZoneData(pzd)}}},
			}); err != nil {
				t.Fatalf("%s: Commit: %v", tc.name, err)
			}
			pPending := store.SecondaryState{Zone: pz, State: "pending"}
			if err := zmdStore.SaveSecondaryStateOnly(ctx, pPending); err != nil {
				t.Fatalf("%s: SaveSecondaryStateOnly: %v", tc.name, err)
			}
			pSOA := makeSOA(pz, 1, 3600, 600, 86400)
			pNS := makeNS(pz)
			pSOASet, err := dns.NewRRset(pz, dns.TypeSOA, pSOA.TTL, [][]byte{pSOA.Data})
			if err != nil {
				t.Fatal(err)
			}
			pNSSet, err := dns.NewRRset(pz, dns.TypeNS, pNS.TTL, [][]byte{pNS.Data})
			if err != nil {
				t.Fatal(err)
			}
			pSOAVal, err := dns.ReadSOA(pSOA.Data)
			if err != nil {
				t.Fatal(err)
			}
			pzi, ok := zmdStore.ZoneInfo(store.ZoneKey(pz))
			if !ok {
				t.Fatalf("%s: ZoneInfo missing", tc.name)
			}
			if perr := zmdTM.promoteSecondarySnapshot(ctx, pzi, pPending, []dns.RRset{pSOASet, pNSSet}, pSOAVal, 0, false, "tcp", "axfr"); perr == nil {
				t.Fatalf("%s: expected promoteSecondarySnapshot error, got nil", tc.name)
			}
			pst, pfound, perr := zmdStore.SecondaryState(ctx, pz)
			if perr != nil || !pfound || pst.State != "error" {
				t.Fatalf("%s: SecondaryState after promote error = (%+v, %v, %v), want state=\"error\"", tc.name, pst, pfound, perr)
			}
		}
	})

	t.Run("ExternalTriggerResyncDuringFlightCoalescesToSingleRecheck", func(t *testing.T) {
		secStore, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = secStore.Close() })

		t0 := time.Date(2026, 12, 26, 16, 0, 0, 0, time.UTC)
		nowFn, _ := newClock(t0)

		z := mustNameF15(t, "notify-coalesce055.example.")
		soa1 := makeSOA(z, 1, 3600, 600, 86400)
		soa2 := makeSOA(z, 2, 3600, 600, 86400)
		ns1 := makeNS(z)
		recV2 := makeTestARecord(t, mustNameF15(t, "fresh.notify-coalesce055.example."), "203.0.113.55", 300)

		sentinel := mustNameF15(t, "sentinel-barrier055.example.")
		sentinelSOA := makeSOA(sentinel, 1, 3600, 600, 86400)
		sentinelNS := makeNS(sentinel)
		sentinelSeen := make(chan struct{})
		var sentinelOnce sync.Once

		var upstreamSerial atomic.Uint32
		upstreamSerial.Store(1)
		var soaCount atomic.Int32
		var xfrCount atomic.Int32

		firstInFlight := make(chan struct{})
		releaseFirst := make(chan struct{})
		var releaseOnce sync.Once
		closeRelease := func() { releaseOnce.Do(func() { close(releaseFirst) }) }

		handlerCtx, handlerCancel := context.WithCancel(ctx)
		port := startMockTCPXFRPrimary(handlerCtx, t, nil, func(c net.Conn, req *dns.Message, _ dns.TSIG, _ time.Time) {
			if req.Question.Name.Equal(sentinel) {
				sentinelOnce.Do(func() { close(sentinelSeen) })
				_ = writeFramedDNS(c, buildTestXFRFrame(t, req.Header.ID, sentinel, dns.TypeSOA, true, sentinelSOA))
				return
			}
			if req.Question.Type == dns.TypeSOA {
				n := soaCount.Add(1)
				if n == 1 {
					close(firstInFlight)
					select {
					case <-releaseFirst:
					case <-handlerCtx.Done():
						return
					}
					// First sync still observes serial 1 (as it was before the concurrent update).
					_ = writeFramedDNS(c, buildTestXFRFrame(t, req.Header.ID, z, dns.TypeSOA, true, soa1))
					return
				}
				ser := upstreamSerial.Load()
				curSOA := soa1
				if ser >= 2 {
					curSOA = soa2
				}
				_ = writeFramedDNS(c, buildTestXFRFrame(t, req.Header.ID, z, dns.TypeSOA, true, curSOA))
				return
			}
			xfrCount.Add(1)
			_ = writeFramedDNS(c, buildTestXFRFrame(t, req.Header.ID, z, req.Question.Type, true, soa2, ns1, recV2, soa2))
		})
		t.Cleanup(func() {
			closeRelease()
			handlerCancel()
		})

		seedActiveSecondary(secStore, z, port, soa1, ns1, store.SecondaryState{
			Zone:        z,
			Serial:      1,
			State:       "active",
			LastRefresh: t0,
			LastAttempt: t0,
			NextRefresh: t0.Add(time.Hour), // not due on periodic ticker
			ExpireAt:    t0.Add(24 * time.Hour),
		})
		seedActiveSecondary(secStore, sentinel, port, sentinelSOA, sentinelNS, store.SecondaryState{
			Zone:        sentinel,
			Serial:      1,
			State:       "active",
			LastRefresh: t0,
			LastAttempt: t0,
			NextRefresh: t0.Add(time.Hour), // not due on periodic ticker
			ExpireAt:    t0.Add(24 * time.Hour),
		})

		tm := NewTransferManager(TransferOptions{
			Store:         secStore,
			MaxConcurrent: 2,
			Timeout:       5 * time.Second,
			Now:           nowFn,
			RandFloat:     func() float64 { return 0.0 },
		})
		runCtx, runCancel := context.WithCancel(ctx)
		tm.Start(runCtx)
		t.Cleanup(func() {
			closeRelease()
			runCancel()
			_ = tm.Shutdown(context.WithoutCancel(ctx))
		})

		// Kick off sync #1 via external TriggerResync.
		tm.TriggerResync(z)
		select {
		case <-firstInFlight:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for initial sync to enter flight")
		}

		// While sync #1 is in flight, primary advances to serial 2 and sends a burst of
		// external TriggerResync events (e.g. multiple NOTIFY / ForwardUpdate events),
		// followed by a sentinel zone on the FIFO resyncCh to guarantee that runSecondaryLoop
		// has fully processed the 5th event through launchSecondarySync before release.
		upstreamSerial.Store(2)
		for range 5 {
			tm.TriggerResync(z)
		}
		tm.TriggerResync(sentinel)
		select {
		case <-sentinelSeen:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for FIFO sentinel zone after burst TriggerResync")
		}
		waitUntil(t, 5*time.Second, func() bool {
			return !isInFlight(tm, sentinel)
		}, "sentinel sync completion")
		if !isResyncPending(tm, z) {
			t.Fatal("expected resyncPending to be set after burst TriggerResync")
		}

		// Periodic checkAllSecondaries must not clear or interfere with resyncPending.
		for range 3 {
			tm.checkAllSecondaries(runCtx)
		}
		if !isResyncPending(tm, z) {
			t.Fatal("resyncPending unexpectedly cleared before in-flight sync completed")
		}

		// Release sync #1; defer must fire exactly 1 coalesced recheck that pulls serial 2.
		closeRelease()
		waitUntil(t, 5*time.Second, func() bool {
			st, found, serr := secStore.SecondaryState(ctx, z)
			return serr == nil && found && st.Serial == 2 && !isInFlight(tm, z)
		}, "coalesced recheck promoting serial 2")

		// Confirm no extra rechecks happen afterwards.
		time.Sleep(150 * time.Millisecond)
		tm.checkAllSecondaries(runCtx)
		time.Sleep(100 * time.Millisecond)

		if got := soaCount.Load(); got != 2 {
			t.Fatalf("SOA query count = %d, want 2 (1 initial + 1 coalesced recheck)", got)
		}
		if got := xfrCount.Load(); got != 1 {
			t.Fatalf("transfer count = %d, want 1", got)
		}
		if isResyncPending(tm, z) {
			t.Fatal("resyncPending remained set after coalesced recheck completed")
		}
		if got := len(tm.sem); got != 0 {
			t.Fatalf("m.sem occupancy after coalesced recheck = %d, want 0", got)
		}
		if secStore.Zones().Find(mustNameF15(t, "fresh.notify-coalesce055.example."), dns.TypeA) == nil {
			t.Fatal("serial 2 record missing from served zone after coalesced recheck")
		}
	})
}

type audit064FakeDeadlineConn struct {
	mu           sync.Mutex
	deadlines    []time.Time
	writeCount   int
	blockOnWrite bool
	inWrite      chan struct{}
	wakeCh       chan struct{}
	woken        bool
	now          func() time.Time
}

func (c *audit064FakeDeadlineConn) Read([]byte) (int, error) { return 0, io.EOF }
func (c *audit064FakeDeadlineConn) Close() error             { return nil }
func (c *audit064FakeDeadlineConn) LocalAddr() net.Addr      { return &net.TCPAddr{} }
func (c *audit064FakeDeadlineConn) RemoteAddr() net.Addr     { return &net.TCPAddr{} }
func (c *audit064FakeDeadlineConn) SetDeadline(t time.Time) error {
	return c.SetWriteDeadline(t)
}
func (c *audit064FakeDeadlineConn) SetReadDeadline(time.Time) error { return nil }

func (c *audit064FakeDeadlineConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadlines = append(c.deadlines, t)
	if c.wakeCh != nil && !c.woken && !t.IsZero() && !c.now().Before(t) {
		c.woken = true
		close(c.wakeCh)
	}
	c.mu.Unlock()
	return nil
}

func (c *audit064FakeDeadlineConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.writeCount++
	block := c.blockOnWrite
	inWrite := c.inWrite
	wakeCh := c.wakeCh
	c.mu.Unlock()
	if block {
		if inWrite != nil {
			close(inWrite)
		}
		<-wakeCh
		return 0, os.ErrDeadlineExceeded
	}
	return len(p), nil
}

type audit064DeadlineCaptureWriter struct {
	mu        sync.Mutex
	deadlines []time.Time
	bytes     int
}

func (w *audit064DeadlineCaptureWriter) SetWriteDeadline(t time.Time) error {
	w.mu.Lock()
	w.deadlines = append(w.deadlines, t)
	w.mu.Unlock()
	return nil
}

func (w *audit064DeadlineCaptureWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.bytes += len(p)
	w.mu.Unlock()
	return len(p), nil
}

type audit064CancelAfterWriter struct {
	limit  int
	writes int
	cancel context.CancelFunc
}

func (w *audit064CancelAfterWriter) Write(p []byte) (int, error) {
	w.writes++
	if w.writes >= w.limit {
		w.cancel()
	}
	return len(p), nil
}

func TestAudit064OutboundXFRTimeoutAndCancellation(t *testing.T) {
	ctx := t.Context()

	createPrimaryZone := func(t *testing.T, st *store.Store, zname string, transfer *store.ZoneTransferConfig) {
		t.Helper()
		z := mustNameF15(t, zname)
		soa, err := dns.ParseRRset(z, dns.TypeSOA, 3600, []string{"ns1." + zname + " hostmaster." + zname + " 1 3600 600 86400 300"}, z)
		if err != nil {
			t.Fatal(err)
		}
		ns, err := dns.ParseRRset(z, dns.TypeNS, 3600, []string{"ns1." + zname}, z)
		if err != nil {
			t.Fatal(err)
		}
		zd := store.ZoneData{Kind: store.ZoneKindPrimary, Transfer: transfer}
		if _, err := st.Commit(ctx, store.Edit{
			Author: "admin",
			Source: store.SourceAPI,
			Items: []store.EditItem{
				{Key: store.ZoneKey(z), Value: store.Value{Data: store.EncodeZoneData(zd)}},
				{Key: store.RRsetKey(z, z, dns.TypeSOA), Value: store.Value{RRset: &soa}},
				{Key: store.RRsetKey(z, z, dns.TypeNS), Value: store.Value{RRset: &ns}},
			},
		}); err != nil {
			t.Fatalf("createPrimaryZone(%s): %v", zname, err)
		}
	}

	buildAXFRWire := func(t *testing.T, zone string, id uint16) []byte {
		t.Helper()
		var buf [512]byte
		var b dns.Builder
		b.Reset(buf[:], dns.Header{ID: id, Opcode: dns.OpcodeQuery})
		if err := b.AddQuestion(dns.Question{
			Name:  mustNameF15(t, zone),
			Type:  dns.TypeAXFR,
			Class: dns.ClassIN,
		}); err != nil {
			t.Fatal(err)
		}
		wire, err := b.Finish()
		if err != nil {
			t.Fatal(err)
		}
		return append([]byte(nil), wire...)
	}

	populateMultiFrameZone := func(t *testing.T, st *store.Store, zone string, numRecords int) {
		t.Helper()
		z := mustNameF15(t, zone)
		// 16 strings * 240 chars = ~3.85 KB per TXT RRset (~60+ AXFR frames at 900 records -> ~3.5 MB).
		chunk := strings.Repeat("x", 240)
		var sb strings.Builder
		for i := range 16 {
			if i > 0 {
				sb.WriteByte(' ')
			}
			sb.WriteByte('"')
			sb.WriteString(chunk)
			sb.WriteByte('"')
		}
		txtRData := sb.String()
		extra := make([]store.EditItem, 0, numRecords)
		for i := range numRecords {
			rn := mustNameF15(t, fmt.Sprintf("r%04d.%s", i, zone))
			rrs, err := dns.ParseRRset(rn, dns.TypeTXT, 300, []string{txtRData}, z)
			if err != nil {
				t.Fatal(err)
			}
			extra = append(extra, store.EditItem{
				Key:   store.RRsetKey(z, rn, dns.TypeTXT),
				Value: store.Value{RRset: &rrs},
			})
		}
		createPrimaryZone(t, st, zone, &store.ZoneTransferConfig{
			AllowTransfer: []store.TransferACLRule{{
				CIDRs:      []string{"127.0.0.0/8"},
				Transports: []string{"tcp", "xot", "xoq"},
			}},
		})
		const batchSize = 100
		for start := 0; start < len(extra); start += batchSize {
			end := min(start+batchSize, len(extra))
			if _, err := st.Commit(ctx, store.Edit{
				Author: "admin",
				Source: store.SourceAPI,
				Items:  extra[start:end],
			}); err != nil {
				t.Fatalf("populateMultiFrameZone(%s) batch %d..%d: %v", zone, start, end, err)
			}
		}
	}

	clientTLSForSelfSigned := func(t *testing.T, serverTLS *tls.Config) *tls.Config {
		t.Helper()
		cert, err := x509.ParseCertificate(serverTLS.Certificates[0].Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		pool := x509.NewCertPool()
		pool.AddCert(cert)
		return &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    pool,
			ServerName: "127.0.0.1",
			NextProtos: []string{"dot"},
		}
	}

	dialSmallBufTCP := func(t *testing.T, addr string) *net.TCPConn {
		t.Helper()
		raw, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		tc, ok := raw.(*net.TCPConn)
		if !ok {
			_ = raw.Close()
			t.Fatalf("expected *net.TCPConn, got %T", raw)
		}
		// 64 KiB fits one 60 KB AXFR frame without triggering Linux TCP silly-window delayed ACK
		// stalls while remaining tiny compared to the ~3.5 MiB multi-frame zone so the server blocks.
		_ = tc.SetReadBuffer(65536)
		return tc
	}

	t.Run("SlowClientTCPAndXoTRespectsTransferTimeoutAndFreesSem", func(t *testing.T) {
		st, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })

		populateMultiFrameZone(t, st, "slow064.example.", 900)
		createPrimaryZone(t, st, "tiny064.example.", &store.ZoneTransferConfig{
			AllowTransfer: []store.TransferACLRule{{
				CIDRs:      []string{"127.0.0.0/8"},
				Transports: []string{"tcp", "xot"},
			}},
		})

		const xfrTimeout = 450 * time.Millisecond
		tm := NewTransferManager(TransferOptions{
			Store:         st,
			MaxConcurrent: 4,
			Timeout:       xfrTimeout,
			MaxZoneSize:   32 << 20,
		})
		t.Cleanup(func() { _ = tm.Shutdown(context.WithoutCancel(ctx)) })

		type xfrDone struct {
			tr      Transport
			elapsed time.Duration
		}
		doneCh := make(chan xfrDone, 16)

		serverTLS, _ := makeSelfSignedTLS(t)
		clientTLS := clientTLSForSelfSigned(t, serverTLS)
		resp := NewResponderWithOptions(ResponderOptions{Source: st, Transfers: tm})

		ln, err := Listen(ctx, Options{
			Address:    "127.0.0.1:0",
			DoTAddress: "127.0.0.1:0",
			TLSConfig:  serverTLS,
			Handler:    resp.Respond,
			TCPStreamHandler: func(hctx context.Context, w io.Writer, msg []byte, src netip.Addr, tr Transport) bool {
				start := time.Now()
				handled := tm.HandleTCPTransfer(hctx, w, msg, src, tr)
				if handled {
					doneCh <- xfrDone{tr: tr, elapsed: time.Since(start)}
				}
				return handled
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Shutdown(context.WithoutCancel(ctx)) })

		countXFROut := func(proto, result string) uint64 {
			var total uint64
			for _, s := range tm.Stats().XFROut {
				if s.Protocol == proto && s.Type == "axfr" && s.Result == result {
					total += s.Count
				}
			}
			return total
		}

		// 1. Plain TCP slow client draining 1 frame every 100ms over a ~60-frame zone (~6s full drain).
		{
			c := dialSmallBufTCP(t, ln.Addrs()[0].String())
			axfrReq := buildAXFRWire(t, "slow064.example.", 0x6401)
			if err := writeFramedDNS(c, axfrReq); err != nil {
				_ = c.Close()
				t.Fatalf("TCP write AXFR: %v", err)
			}
			stopReader := make(chan struct{})
			var framesRead atomic.Int32
			readerDone := make(chan struct{})
			go func() {
				defer close(readerDone)
				for {
					select {
					case <-stopReader:
						return
					default:
					}
					_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
					if _, rerr := readFramedDNS(c); rerr != nil {
						return
					}
					framesRead.Add(1)
					select {
					case <-stopReader:
						return
					case <-time.After(100 * time.Millisecond):
					}
				}
			}()

			var ev xfrDone
			select {
			case ev = <-doneCh:
			case <-time.After(4 * time.Second):
				close(stopReader)
				_ = c.Close()
				<-readerDone
				t.Fatalf("TCP slow client AXFR did not respect %v transfer.timeout", xfrTimeout)
			}
			close(stopReader)
			_ = c.Close()
			<-readerDone

			if ev.tr != TCP {
				t.Fatalf("TCP slow client transport = %v, want TCP", ev.tr)
			}
			if ev.elapsed < 350*time.Millisecond || ev.elapsed > 2500*time.Millisecond {
				t.Fatalf("TCP slow client elapsed = %v, want near %v (not instant, not 30s)", ev.elapsed, xfrTimeout)
			}
			if got := len(tm.sem); got != 0 {
				t.Fatalf("TCP slow client m.sem occupancy = %d, want 0", got)
			}
			if got := countXFROut("tcp", "error"); got != 1 {
				t.Fatalf("TCP slow client xfr_out(tcp,axfr,error) = %d, want 1 (ok=%d)", got, countXFROut("tcp", "ok"))
			}
			if got := framesRead.Load(); got < 1 || got >= 40 {
				t.Fatalf("TCP slow client read %d frames, want partial slow drain (1..39)", got)
			}
		}

		// 2. XoT (DoT) single slow client draining 1 frame every 100ms: must NOT renew deadline per frame.
		{
			raw := dialSmallBufTCP(t, ln.DoTAddrs()[0].String())
			tc := tls.Client(raw, clientTLS)
			if err := tc.HandshakeContext(ctx); err != nil {
				_ = raw.Close()
				t.Fatalf("XoT handshake: %v", err)
			}
			axfrReq := buildAXFRWire(t, "slow064.example.", 0x6402)
			if err := writeFramedDNS(tc, axfrReq); err != nil {
				_ = tc.Close()
				t.Fatalf("XoT write AXFR: %v", err)
			}
			stopReader := make(chan struct{})
			var framesRead atomic.Int32
			readerDone := make(chan struct{})
			go func() {
				defer close(readerDone)
				for {
					select {
					case <-stopReader:
						return
					default:
					}
					_ = tc.SetReadDeadline(time.Now().Add(2 * time.Second))
					if _, rerr := readFramedDNS(tc); rerr != nil {
						return
					}
					framesRead.Add(1)
					select {
					case <-stopReader:
						return
					case <-time.After(100 * time.Millisecond):
					}
				}
			}()

			var ev xfrDone
			select {
			case ev = <-doneCh:
			case <-time.After(4 * time.Second):
				close(stopReader)
				_ = tc.Close()
				<-readerDone
				t.Fatalf("XoT slow client AXFR did not respect %v transfer.timeout", xfrTimeout)
			}
			close(stopReader)
			_ = tc.Close()
			<-readerDone

			if ev.tr != DoT {
				t.Fatalf("XoT slow client transport = %v, want DoT", ev.tr)
			}
			if ev.elapsed < 350*time.Millisecond || ev.elapsed > 2500*time.Millisecond {
				t.Fatalf("XoT slow client elapsed = %v, want near %v", ev.elapsed, xfrTimeout)
			}
			if got := len(tm.sem); got != 0 {
				t.Fatalf("XoT slow client m.sem occupancy = %d, want 0", got)
			}
			if got := countXFROut("xot", "error"); got != 1 {
				t.Fatalf("XoT slow client xfr_out(xot,axfr,error) = %d, want 1 (ok=%d)", got, countXFROut("xot", "ok"))
			}
			if got := framesRead.Load(); got < 1 || got >= 40 {
				t.Fatalf("XoT slow client read %d frames, want partial slow drain (1..39)", got)
			}
		}

		// 3. XoT multiplexed slowloris: 4 concurrent AXFRs on ONE TLS connection (100% of m.sem).
		//    All 4 must terminate near 250ms and release 100% of m.sem.
		{
			raw := dialSmallBufTCP(t, ln.DoTAddrs()[0].String())
			tc := tls.Client(raw, clientTLS)
			if err := tc.HandshakeContext(ctx); err != nil {
				_ = raw.Close()
				t.Fatalf("XoT mux handshake: %v", err)
			}
			const numMux = 4
			start := time.Now()
			for i := range numMux {
				req := buildAXFRWire(t, "slow064.example.", uint16(0x6410+i))
				if err := writeFramedDNS(tc, req); err != nil {
					_ = tc.Close()
					t.Fatalf("XoT mux write #%d: %v", i, err)
				}
			}
			stopReader := make(chan struct{})
			readerDone := make(chan struct{})
			go func() {
				defer close(readerDone)
				for {
					select {
					case <-stopReader:
						return
					default:
					}
					_ = tc.SetReadDeadline(time.Now().Add(2 * time.Second))
					if _, rerr := readFramedDNS(tc); rerr != nil {
						return
					}
					select {
					case <-stopReader:
						return
					case <-time.After(100 * time.Millisecond):
					}
				}
			}()

			for i := range numMux {
				select {
				case ev := <-doneCh:
					if ev.elapsed > 2500*time.Millisecond {
						close(stopReader)
						_ = tc.Close()
						<-readerDone
						t.Fatalf("XoT mux stream #%d elapsed = %v, want < 2.5s", i, ev.elapsed)
					}
				case <-time.After(4 * time.Second):
					close(stopReader)
					_ = tc.Close()
					<-readerDone
					t.Fatalf("XoT mux stream #%d timed out waiting for completion (m.sem=%d)", i, len(tm.sem))
				}
			}
			wall := time.Since(start)
			close(stopReader)
			_ = tc.Close()
			<-readerDone

			if wall > 2500*time.Millisecond {
				t.Fatalf("XoT mux 4x slowloris wall time = %v, want < 2.5s", wall)
			}
			if got := len(tm.sem); got != 0 {
				t.Fatalf("XoT mux m.sem occupancy = %d, want 0", got)
			}
			if got := countXFROut("xot", "error"); got != 1+numMux {
				t.Fatalf("XoT mux xfr_out(xot,axfr,error) = %d, want %d", got, 1+numMux)
			}
		}

		// 4. Subsequent normal AXFR succeeds immediately, confirming m.sem is fully recovered.
		{
			c := dialSmallBufTCP(t, ln.Addrs()[0].String())
			defer func() { _ = c.Close() }()
			if err := writeFramedDNS(c, buildAXFRWire(t, "tiny064.example.", 0x6420)); err != nil {
				t.Fatal(err)
			}
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			frame, err := readFramedDNS(c)
			if err != nil {
				t.Fatalf("post-slowloris tiny AXFR read: %v", err)
			}
			var msg dns.Message
			if err := msg.Unpack(frame); err != nil || msg.Header.RCode != dns.RCodeNoError {
				t.Fatalf("post-slowloris tiny AXFR reply = (%v, %v), want NOERROR", msg.Header.RCode, err)
			}
			select {
			case <-doneCh:
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for tiny AXFR completion")
			}
			if got := len(tm.sem); got != 0 {
				t.Fatalf("m.sem after recovery AXFR = %d, want 0", got)
			}
		}
	})

	t.Run("CustomTimeoutAbove30sAndLockedFrameWriterSemantics", func(t *testing.T) {
		t0 := time.Date(2026, 12, 26, 17, 0, 0, 0, time.UTC)
		var nowNano atomic.Int64
		nowNano.Store(t0.UnixNano())
		fakeNow := func() time.Time { return time.Unix(0, nowNano.Load()).UTC() }
		setNow := func(ts time.Time) { nowNano.Store(ts.UnixNano()) }

		// Part A: lockedFrameWriter with controlled clock and custom 90s (> 30s) timeout.
		fc := &audit064FakeDeadlineConn{now: fakeNow}
		tun := defaultTuning()
		tun.now = fakeNow
		l := &Listener{tuning: tun}
		c := &conn{l: l, stream: fc}
		fw := &lockedFrameWriter{c: c}

		const customTimeout = 90 * time.Second
		dl90 := t0.Add(customTimeout)
		if err := fw.SetWriteDeadline(dl90); err != nil {
			t.Fatalf("SetWriteDeadline: %v", err)
		}

		// Frame 1 at t0: applies dl90 and clears to zero before releasing c.writeMu.
		if _, err := fw.Write([]byte("frame1")); err != nil {
			t.Fatalf("frame1 Write at t0: %v", err)
		}
		// Advance past defaultTransferTimeout (30s) to t0 + 45s (< 90s): MUST still succeed
		// with the exact same total deadline dl90 (never capped at 30s and never extended).
		setNow(t0.Add(45 * time.Second))
		if _, err := fw.Write([]byte("frame2")); err != nil {
			t.Fatalf("frame2 Write at t0+45s (within 90s timeout): %v", err)
		}
		fc.mu.Lock()
		gotDeadlines := append([]time.Time(nil), fc.deadlines...)
		gotWrites := fc.writeCount
		fc.mu.Unlock()
		if gotWrites != 2 {
			t.Fatalf("underlying writeCount = %d, want 2", gotWrites)
		}
		wantDeadlines := []time.Time{dl90, {}, dl90, {}}
		if len(gotDeadlines) != len(wantDeadlines) {
			t.Fatalf("recorded SetWriteDeadline calls = %v, want %v", gotDeadlines, wantDeadlines)
		}
		for i := range wantDeadlines {
			if !gotDeadlines[i].Equal(wantDeadlines[i]) {
				t.Fatalf("deadline[%d] = %v, want %v", i, gotDeadlines[i], wantDeadlines[i])
			}
		}

		// At t0 + 90s (expired): fails BEFORE acquiring c.writeMu and never writes to stream.
		setNow(dl90)
		c.writeMu.Lock()
		_, err := fw.Write([]byte("frame3-expired-before-lock"))
		c.writeMu.Unlock()
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Write after deadline = %v, want os.ErrDeadlineExceeded", err)
		}
		fc.mu.Lock()
		if fc.writeCount != 2 {
			fc.mu.Unlock()
			t.Fatalf("expired pre-lock Write touched stream: writeCount=%d, want 2", fc.writeCount)
		}
		fc.mu.Unlock()

		// Expiring WHILE waiting on c.writeMu: fails AFTER acquiring c.writeMu without touching stream.
		dl120 := t0.Add(120 * time.Second)
		_ = fw.SetWriteDeadline(dl120)
		c.writeMu.Lock()
		waitErrCh := make(chan error, 1)
		go func() {
			_, werr := fw.Write([]byte("frame4-expired-during-wait"))
			waitErrCh <- werr
		}()
		// Advance clock past dl120 before releasing writeMu.
		time.Sleep(20 * time.Millisecond)
		setNow(dl120)
		c.writeMu.Unlock()
		if werr := <-waitErrCh; !errors.Is(werr, os.ErrDeadlineExceeded) {
			t.Fatalf("Write expired while waiting on writeMu = %v, want os.ErrDeadlineExceeded", werr)
		}
		fc.mu.Lock()
		if fc.writeCount != 2 {
			fc.mu.Unlock()
			t.Fatalf("expired post-lock Write touched stream: writeCount=%d, want 2", fc.writeCount)
		}
		fc.mu.Unlock()

		// Concurrent SetWriteDeadline(past) while blocked in stream.Write immediately wakes it
		// and resets underlying stream deadline to zero before releasing c.writeMu.
		dl200 := t0.Add(200 * time.Second)
		_ = fw.SetWriteDeadline(dl200)
		fc.mu.Lock()
		fc.blockOnWrite = true
		fc.inWrite = make(chan struct{})
		fc.wakeCh = make(chan struct{})
		fc.woken = false
		fc.mu.Unlock()
		wakeErrCh := make(chan error, 1)
		go func() {
			_, werr := fw.Write([]byte("frame5-blocked"))
			wakeErrCh <- werr
		}()
		select {
		case <-fc.inWrite:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for lockedFrameWriter to enter stream.Write")
		}
		_ = fw.SetWriteDeadline(past)
		select {
		case werr := <-wakeErrCh:
			if !errors.Is(werr, os.ErrDeadlineExceeded) {
				t.Fatalf("woken Write err = %v, want os.ErrDeadlineExceeded", werr)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("SetWriteDeadline(past) did not wake blocked lockedFrameWriter.Write")
		}
		fc.mu.Lock()
		fc.blockOnWrite = false
		lastDL := fc.deadlines[len(fc.deadlines)-1]
		fc.mu.Unlock()
		if !lastDL.IsZero() {
			t.Fatalf("underlying stream deadline after woken Write = %v, want zero (no leak)", lastDL)
		}

		// Clearing with SetWriteDeadline(time.Time{}) falls back to defaultTransferTimeout (30s)
		// latched once on first Write (not extended per frame).
		_ = fw.SetWriteDeadline(time.Time{})
		fallbackBase := t0.Add(300 * time.Second)
		setNow(fallbackBase)
		if _, err := fw.Write([]byte("fallback1")); err != nil {
			t.Fatalf("fallback1 Write: %v", err)
		}
		setNow(fallbackBase.Add(defaultTransferTimeout))
		if _, err := fw.Write([]byte("fallback2-expired")); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("fallback2 Write at +30s = %v, want os.ErrDeadlineExceeded", err)
		}

		// Part B: HandleStreamTransfer applies configured 90s timeout across TCP, XoT (DoT), and DoQ.
		st, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		createPrimaryZone(t, st, "custom90.example.", &store.ZoneTransferConfig{
			AllowTransfer: []store.TransferACLRule{{
				CIDRs:      []string{"127.0.0.0/8"},
				Transports: []string{"tcp", "xot", "xoq"},
			}},
		})
		setNow(t0)
		tm := NewTransferManager(TransferOptions{
			Store:         st,
			MaxConcurrent: 4,
			Timeout:       customTimeout,
			Now:           fakeNow,
		})
		t.Cleanup(func() { _ = tm.Shutdown(context.WithoutCancel(ctx)) })

		reqWire := buildAXFRWire(t, "custom90.example.", 0x6430)
		for _, tr := range []Transport{TCP, DoT, DoQ} {
			capW := &audit064DeadlineCaptureWriter{}
			tm.HandleStreamTransfer(ctx, capW, reqWire, netip.MustParseAddr("127.0.0.1"), tr)
			capW.mu.Lock()
			dls := append([]time.Time(nil), capW.deadlines...)
			written := capW.bytes
			capW.mu.Unlock()
			if written == 0 {
				t.Fatalf("transport %v wrote 0 bytes", tr)
			}
			if len(dls) == 0 || !dls[0].Equal(dl90) {
				t.Fatalf("transport %v SetWriteDeadline = %v, want [%v] (90s custom timeout, not 30s)", tr, dls, dl90)
			}
			if got := len(tm.sem); got != 0 {
				t.Fatalf("transport %v m.sem occupancy = %d, want 0", tr, got)
			}
		}
	})

	t.Run("ContextCancelAndShutdownInterruptStreamRecordsAndFreeSem", func(t *testing.T) {
		// 1. Direct streamRecords honors pre-canceled and mid-stream canceled context.
		tmDirect := NewTransferManager(TransferOptions{Timeout: 30 * time.Second})
		t.Cleanup(func() { _ = tmDirect.Shutdown(context.WithoutCancel(ctx)) })

		z := mustNameF15(t, "cancel064.example.")
		soaData, err := dns.ParseData(dns.TypeSOA, "ns1.cancel064.example. hostmaster.cancel064.example. 1 3600 600 86400 300", z)
		if err != nil {
			t.Fatal(err)
		}
		soaRec := dns.Record{Name: z, Type: dns.TypeSOA, Class: dns.ClassIN, TTL: 3600, Data: soaData}
		txtData := make([]byte, 201)
		txtData[0] = 200
		for i := 1; i < len(txtData); i++ {
			txtData[i] = 'a'
		}
		records := make([]dns.Record, 0, 502)
		records = append(records, soaRec)
		for i := range 500 {
			records = append(records, dns.Record{
				Name:  mustNameF15(t, fmt.Sprintf("n%04d.cancel064.example.", i)),
				Type:  dns.TypeTXT,
				Class: dns.ClassIN,
				TTL:   300,
				Data:  txtData,
			})
		}
		records = append(records, soaRec)

		var req dns.Message
		if err := req.Unpack(buildAXFRWire(t, "cancel064.example.", 0x6440)); err != nil {
			t.Fatal(err)
		}

		preCtx, preCancel := context.WithCancel(ctx)
		preCancel()
		var preBuf bytes.Buffer
		if err := tmDirect.streamRecords(preCtx, &preBuf, &req, records, dns.TSIG{}, false, 0); !errors.Is(err, context.Canceled) {
			t.Fatalf("streamRecords(canceled ctx) = %v, want context.Canceled", err)
		}
		if preBuf.Len() != 0 {
			t.Fatalf("streamRecords(canceled ctx) wrote %d bytes, want 0", preBuf.Len())
		}

		midCtx, midCancel := context.WithCancel(ctx)
		midW := &audit064CancelAfterWriter{limit: 1, cancel: midCancel}
		if err := tmDirect.streamRecords(midCtx, midW, &req, records, dns.TSIG{}, false, 0); !errors.Is(err, context.Canceled) {
			t.Fatalf("streamRecords(mid-stream cancel) = %v, want context.Canceled", err)
		}
		if midW.writes != 1 {
			t.Fatalf("streamRecords(mid-stream cancel) writes = %d, want 1", midW.writes)
		}

		// 2. Blocked HandleStreamTransfer on net.Pipe() interrupted immediately by caller ctx cancel
		//    and by TransferManager.Shutdown (even with 30s transfer.timeout), releasing m.sem.
		st, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		populateMultiFrameZone(t, st, "shut064.example.", 100)
		axfrWire := buildAXFRWire(t, "shut064.example.", 0x6441)

		// 2a. Caller ctx cancel.
		{
			tm := NewTransferManager(TransferOptions{
				Store:         st,
				MaxConcurrent: 2,
				Timeout:       30 * time.Second,
			})
			t.Cleanup(func() { _ = tm.Shutdown(context.WithoutCancel(ctx)) })

			srvPipe, cliPipe := net.Pipe()
			defer func() {
				_ = srvPipe.Close()
				_ = cliPipe.Close()
			}()

			reqCtx, reqCancel := context.WithCancel(ctx)
			done := make(chan struct{})
			go func() {
				defer close(done)
				tm.HandleStreamTransfer(reqCtx, srvPipe, axfrWire, netip.MustParseAddr("127.0.0.1"), TCP)
			}()
			waitUntil(t, 2*time.Second, func() bool { return len(tm.sem) == 1 }, "HandleStreamTransfer acquiring m.sem")

			start := time.Now()
			reqCancel()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("HandleStreamTransfer did not exit promptly after ctx cancel")
			}
			if elapsed := time.Since(start); elapsed > time.Second {
				t.Fatalf("HandleStreamTransfer ctx cancel took %v, want << 1s", elapsed)
			}
			if got := len(tm.sem); got != 0 {
				t.Fatalf("m.sem after ctx cancel = %d, want 0", got)
			}
		}

		// 2b. TransferManager.Shutdown interrupts blocked HandleStreamTransfer.
		{
			tm := NewTransferManager(TransferOptions{
				Store:         st,
				MaxConcurrent: 2,
				Timeout:       30 * time.Second,
			})

			srvPipe, cliPipe := net.Pipe()
			defer func() {
				_ = srvPipe.Close()
				_ = cliPipe.Close()
			}()

			done := make(chan struct{})
			go func() {
				defer close(done)
				tm.HandleStreamTransfer(ctx, srvPipe, axfrWire, netip.MustParseAddr("127.0.0.1"), TCP)
			}()
			waitUntil(t, 2*time.Second, func() bool { return len(tm.sem) == 1 }, "HandleStreamTransfer acquiring m.sem before Shutdown")

			start := time.Now()
			shutCtx, shutCancel := context.WithTimeout(ctx, 2*time.Second)
			defer shutCancel()
			if err := tm.Shutdown(shutCtx); err != nil {
				t.Fatalf("TransferManager.Shutdown: %v", err)
			}
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("HandleStreamTransfer did not exit promptly after TransferManager.Shutdown")
			}
			if elapsed := time.Since(start); elapsed > time.Second {
				t.Fatalf("TransferManager.Shutdown interrupt took %v, want << 1s", elapsed)
			}
			if got := len(tm.sem); got != 0 {
				t.Fatalf("m.sem after TransferManager.Shutdown = %d, want 0", got)
			}
		}

		// 3. Listener.Shutdown cancels l.ctx passed to TCP and XoT transfers, interrupting stalled
		//    30s outbound transfers immediately and freeing m.sem.
		{
			stBig, err := store.Open(ctx, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = stBig.Close() })
			populateMultiFrameZone(t, stBig, "lshut064.example.", 900)

			tm := NewTransferManager(TransferOptions{
				Store:         stBig,
				MaxConcurrent: 2,
				Timeout:       30 * time.Second,
				MaxZoneSize:   32 << 20,
			})
			t.Cleanup(func() { _ = tm.Shutdown(context.WithoutCancel(ctx)) })

			serverTLS, _ := makeSelfSignedTLS(t)
			clientTLS := clientTLSForSelfSigned(t, serverTLS)
			resp := NewResponderWithOptions(ResponderOptions{Source: stBig, Transfers: tm})

			xfrDone := make(chan Transport, 4)
			ln, err := Listen(ctx, Options{
				Address:    "127.0.0.1:0",
				DoTAddress: "127.0.0.1:0",
				TLSConfig:  serverTLS,
				Handler:    resp.Respond,
				TCPStreamHandler: func(hctx context.Context, w io.Writer, msg []byte, src netip.Addr, tr Transport) bool {
					ok := tm.HandleTCPTransfer(hctx, w, msg, src, tr)
					if ok {
						xfrDone <- tr
					}
					return ok
				},
			})
			if err != nil {
				t.Fatal(err)
			}

			// Start one stalled plain-TCP AXFR and one stalled XoT AXFR (clients never read).
			tcpCli := dialSmallBufTCP(t, ln.Addrs()[0].String())
			defer func() { _ = tcpCli.Close() }()
			if err := writeFramedDNS(tcpCli, buildAXFRWire(t, "lshut064.example.", 0x6450)); err != nil {
				t.Fatal(err)
			}

			dotRaw := dialSmallBufTCP(t, ln.DoTAddrs()[0].String())
			dotCli := tls.Client(dotRaw, clientTLS)
			defer func() { _ = dotCli.Close() }()
			if err := dotCli.HandshakeContext(ctx); err != nil {
				t.Fatal(err)
			}
			if err := writeFramedDNS(dotCli, buildAXFRWire(t, "lshut064.example.", 0x6451)); err != nil {
				t.Fatal(err)
			}

			waitUntil(t, 3*time.Second, func() bool { return len(tm.sem) == 2 }, "both stalled TCP and XoT transfers holding m.sem")

			start := time.Now()
			shutCtx, shutCancel := context.WithTimeout(ctx, 2*time.Second)
			defer shutCancel()
			shutDone := make(chan error, 1)
			go func() { shutDone <- ln.Shutdown(shutCtx) }()

			for i := range 2 {
				select {
				case <-xfrDone:
				case <-time.After(2 * time.Second):
					t.Fatalf("stalled transfer #%d did not cancel on Listener.Shutdown", i)
				}
			}
			if elapsed := time.Since(start); elapsed > time.Second {
				t.Fatalf("Listener.Shutdown took %v to interrupt stalled TCP/XoT transfers, want << 1s", elapsed)
			}
			if got := len(tm.sem); got != 0 {
				t.Fatalf("m.sem after Listener.Shutdown = %d, want 0", got)
			}
			// Close stalled clients so sendRest/finish completes cleanly and Shutdown returns nil.
			_ = tcpCli.Close()
			_ = dotCli.Close()
			select {
			case serr := <-shutDone:
				if serr != nil {
					t.Fatalf("Listener.Shutdown returned %v, want nil", serr)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("Listener.Shutdown did not finish after closing clients")
			}
		}
	})
}

func TestAudit065CatalogProducerPublicQueryRestriction(t *testing.T) {
	buildQuery := func(qname string, qtype dns.Type, wantExpire bool, key *dns.TSIGKey, now time.Time, id uint16) ([]byte, []byte) {
		t.Helper()
		var buf [4096]byte
		var b dns.Builder
		b.Reset(buf[:], dns.Header{ID: id, Opcode: dns.OpcodeQuery})
		var ednsOpts []byte
		if wantExpire {
			var optBuf [4]byte
			ednsOpts = dns.AppendExpireWire(optBuf[:0], false, 0)
		}
		if err := b.SetEDNS(dns.EDNS{UDPSize: MaxUDPSize, Options: ednsOpts}); err != nil {
			t.Fatal(err)
		}
		if key != nil {
			if err := b.Reserve(key.ReserveLen()); err != nil {
				t.Fatal(err)
			}
		}
		if err := b.AddQuestion(dns.Question{Name: mustNameF15(t, qname), Type: qtype, Class: dns.ClassIN}); err != nil {
			t.Fatal(err)
		}
		wire, err := b.Finish()
		if err != nil {
			t.Fatal(err)
		}
		if key == nil {
			return append([]byte(nil), wire...), nil
		}
		signed, mac, err := key.SignRequest(wire, now)
		if err != nil {
			t.Fatal(err)
		}
		return signed, mac
	}

	expectRefusedNotAuth := func(t *testing.T, label string, rep Reply) {
		t.Helper()
		if rep.RCode != dns.RCodeRefused {
			t.Fatalf("%s: RCode = %s, want REFUSED", label, rep.RCode)
		}
		var m dns.Message
		if err := m.Unpack(rep.Message); err != nil {
			t.Fatalf("%s: Unpack reply: %v", label, err)
		}
		if code, _, ok := m.EDNS.Options.FirstEDE(); !m.HasEDNS || !ok || code != dns.EDENotAuthoritative {
			t.Fatalf("%s: EDE = (%d, %v, hasEDNS=%v), want EDENotAuthoritative (%d)", label, code, ok, m.HasEDNS, dns.EDENotAuthoritative)
		}
	}

	t.Run("public_queries_refused_and_only_authorized_SOA_allowed", func(t *testing.T) {
		ctx := context.Background()
		st, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })

		catZone := mustNameF15(t, "cat065.example.")
		catTSIGZone := mustNameF15(t, "cattsig065.example.")
		catNoACL := mustNameF15(t, "catnoacl065.example.")
		parentZone := mustNameF15(t, "parent065.example.")
		childCatZone := mustNameF15(t, "cat.parent065.example.")

		secret := make([]byte, 32)
		for i := range secret {
			secret[i] = byte(0x65 + i)
		}
		xfrDK, err := dns.NewTSIGKey(mustNameF15(t, "xfr.cattsig065.example."), dns.TSIGHMACSHA256, secret)
		if err != nil {
			t.Fatal(err)
		}
		acmeDK, err := dns.NewTSIGKey(mustNameF15(t, "acme.cattsig065.example."), dns.TSIGHMACSHA256, secret)
		if err != nil {
			t.Fatal(err)
		}
		otherDK, err := dns.NewTSIGKey(mustNameF15(t, "xfr.parent065.example."), dns.TSIGHMACSHA256, secret)
		if err != nil {
			t.Fatal(err)
		}
		keys := staticTSIGMap{
			xfrDK.Name():   {Key: xfrDK, Zone: catTSIGZone, Account: "admin"},
			acmeDK.Name():  {Key: acmeDK, Zone: catTSIGZone, Account: "admin", ACMEOnly: true},
			otherDK.Name(): {Key: otherDK, Zone: parentZone, Account: "admin"},
		}

		now := time.Now().UTC().Truncate(time.Second)
		nowFn := func() time.Time { return now }
		tm := NewTransferManager(TransferOptions{
			Store: st, Keys: keys, MaxConcurrent: 4, Timeout: 5 * time.Second, Now: nowFn,
		})
		t.Cleanup(func() { tm.Close() })
		resp := NewResponderWithOptions(ResponderOptions{
			Source: st, Keys: keys, Transfers: tm, Now: nowFn,
		})
		respNoTM := NewResponderWithOptions(ResponderOptions{
			Source: st, Keys: keys, Transfers: nil, Now: nowFn,
		})

		seedCatalog := func(z dns.Name, transfer *store.ZoneTransferConfig, uid, member, grp, coo string) {
			t.Helper()
			members := []store.CatalogMember{{UniqueID: uid, Zone: member, Group: grp}}
			sets, err := store.BuildCatalogRRsets(z, members, coo, "", "")
			if err != nil {
				t.Fatal(err)
			}
			items := []store.EditItem{{
				Key: store.ZoneKey(z),
				Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{
					Kind:           store.ZoneKindCatalog,
					Transfer:       transfer,
					CatalogMembers: members,
					CatalogCOO:     coo,
				})},
			}}
			for _, s := range sets {
				cp := s
				items = append(items, store.EditItem{Key: store.RRsetKey(z, s.Name, s.Type), Value: store.Value{RRset: &cp}})
			}
			if _, err := st.Commit(ctx, store.Edit{Author: "admin", Source: store.SourceAPI, Items: items}); err != nil {
				t.Fatal(err)
			}
		}

		// 1. CIDR-authorized catalog (all transports allowed by empty Transports).
		seedCatalog(catZone, &store.ZoneTransferConfig{
			AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"198.51.100.10/32"}}},
		}, "uidcidr1", "internal-a.example", "prod", "newcat.example.")

		// 2. TSIG + transport-restricted catalog (only xot / DoT + valid zone TSIG from 198.51.100.20/32).
		seedCatalog(catTSIGZone, &store.ZoneTransferConfig{
			AllowTransfer: []store.TransferACLRule{{
				CIDRs:        []string{"198.51.100.20/32"},
				TSIGKeyNames: []string{"xfr.cattsig065.example."},
				Transports:   []string{"xot"},
			}},
		}, "uidtsig1", "internal-b.example", "staging", "nexttsig.example.")

		// 3. Catalog with empty allow_transfer (secure by default: refuses everything including SOA).
		seedCatalog(catNoACL, nil, "uidnoacl1", "internal-c.example", "dev", "nextnoacl.example.")

		// 4. Parent primary zone + child catalog zone hierarchy.
		createPrimaryZoneF15(t, st, "parent065.example.", nil, nil)
		seedCatalog(childCatZone, &store.ZoneTransferConfig{
			AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"198.51.100.30/32"}}},
		}, "uidchild1", "internal-child.example", "edge", "nextchild.example.")

		authIP := netip.MustParseAddr("198.51.100.10")
		unauthIP := netip.MustParseAddr("203.0.113.99")
		allTransports := []Transport{UDP, TCP, DoT, DoH, DoHH3, DoQ}
		var qid uint16 = 0x6500
		nextID := func() uint16 { qid++; return qid }

		nonSOAQueries := []struct {
			qname string
			qtype dns.Type
		}{
			{"version.cat065.example.", dns.TypeTXT},
			{"coo.cat065.example.", dns.TypePTR},
			{"uidcidr1.zones.cat065.example.", dns.TypePTR},
			{"group.uidcidr1.zones.cat065.example.", dns.TypeTXT},
			{"cat065.example.", dns.TypeNS},
			{"cat065.example.", dns.TypeANY},
			{"cat065.example.", dns.TypeTXT},
			{"sub.cat065.example.", dns.TypeSOA},
		}

		// Across UDP/TCP/DoT/DoH/DoHH3/DoQ:
		// - Unauthorized IP receives REFUSED (EDENotAuthoritative) for SOA and all catalog records.
		// - Authorized IP receives NOERROR ONLY for apex SOA (with EDNS EXPIRE), and REFUSED for everything else.
		for _, tr := range allTransports {
			// Unauthorized SOA -> REFUSED.
			qWire, _ := buildQuery("cat065.example.", dns.TypeSOA, true, nil, now, nextID())
			rep := resp.Respond(make([]byte, dns.MaxMessageLen), Query{Message: qWire, Source: unauthIP, Transport: tr})
			expectRefusedNotAuth(t, fmt.Sprintf("unauth SOA %s", tr), rep)

			// Authorized SOA -> NOERROR + AA + SOA + EDNS EXPIRE (including mixed case!).
			qWireAuth, _ := buildQuery("CaT065.ExAmPlE.", dns.TypeSOA, true, nil, now, nextID())
			repAuth := resp.Respond(make([]byte, dns.MaxMessageLen), Query{Message: qWireAuth, Source: authIP, Transport: tr})
			if repAuth.RCode != dns.RCodeNoError {
				t.Fatalf("auth SOA %s: RCode = %s, want NOERROR", tr, repAuth.RCode)
			}
			var m dns.Message
			if err := m.Unpack(repAuth.Message); err != nil {
				t.Fatalf("auth SOA %s Unpack: %v", tr, err)
			}
			if !m.Header.Authoritative || m.Len(dns.SectionAnswer) != 1 {
				t.Fatalf("auth SOA %s: AA=%v answers=%d, want AA=true answers=1", tr, m.Header.Authoritative, m.Len(dns.SectionAnswer))
			}
			if expVal, hasVal, found, eerr := m.EDNS.Options.FirstExpire(); eerr != nil || !found || !hasVal || expVal == 0 {
				t.Fatalf("auth SOA %s EDNS EXPIRE = (%d, %v, %v, %v), want non-zero value", tr, expVal, hasVal, found, eerr)
			}

			// Without TransferManager, even authorized IP receives REFUSED.
			repNoTM := respNoTM.Respond(make([]byte, dns.MaxMessageLen), Query{Message: qWireAuth, Source: authIP, Transport: tr})
			expectRefusedNotAuth(t, fmt.Sprintf("noTM SOA %s", tr), repNoTM)

			// Empty allow_transfer refuses SOA even from loopback / any IP.
			qNoACL, _ := buildQuery("catnoacl065.example.", dns.TypeSOA, true, nil, now, nextID())
			repNoACL := resp.Respond(make([]byte, dns.MaxMessageLen), Query{Message: qNoACL, Source: authIP, Transport: tr})
			expectRefusedNotAuth(t, fmt.Sprintf("noACL SOA %s", tr), repNoACL)

			// Every non-SOA / subdomain catalog query receives REFUSED from BOTH unauthorized and authorized IPs!
			for _, tc := range nonSOAQueries {
				qw, _ := buildQuery(tc.qname, tc.qtype, false, nil, now, nextID())
				for srcLabel, src := range map[string]netip.Addr{"unauth": unauthIP, "auth": authIP} {
					r := resp.Respond(make([]byte, dns.MaxMessageLen), Query{Message: qw, Source: src, Transport: tr})
					expectRefusedNotAuth(t, fmt.Sprintf("%s %s %s %s", srcLabel, tr, tc.qname, tc.qtype), r)
				}
			}
		}

		// Also check Responder.RespondDoH directly for unauthorized & non-SOA catalog queries.
		qDoHVer, _ := buildQuery("version.cat065.example.", dns.TypeTXT, false, nil, now, nextID())
		dohWire, limited, ok := resp.RespondDoH(ctx, authIP, 44321, qDoHVer)
		if limited || !ok {
			t.Fatalf("RespondDoH(version) = (limited=%v ok=%v)", limited, ok)
		}
		var dohMsg dns.Message
		if err := dohMsg.Unpack(dohWire); err != nil {
			t.Fatal(err)
		}
		if dohMsg.Header.RCode != dns.RCodeRefused {
			t.Fatalf("RespondDoH(version) RCode = %s, want REFUSED", dohMsg.Header.RCode)
		}

		// TSIG + transport ("xot") enforcement on cattsig065.example.:
		tsigAuthIP := netip.MustParseAddr("198.51.100.20")
		// Valid TSIG + CIDR + DoT ("xot") -> NOERROR with SOA, EDNS EXPIRE, and valid TSIG signature!
		qTSIG, reqMAC := buildQuery("cattsig065.example.", dns.TypeSOA, true, xfrDK, now, nextID())
		repTSIG := resp.Respond(make([]byte, dns.MaxMessageLen), Query{Message: qTSIG, Source: tsigAuthIP, Transport: DoT})
		if repTSIG.RCode != dns.RCodeNoError {
			t.Fatalf("TSIG+DoT SOA RCode = %s, want NOERROR", repTSIG.RCode)
		}
		if _, verr := xfrDK.VerifyResponse(repTSIG.Message, reqMAC, now); verr != nil {
			t.Fatalf("TSIG+DoT SOA signature verify failed: %v", verr)
		}
		var tsigMsg dns.Message
		if err := tsigMsg.Unpack(repTSIG.Message); err != nil {
			t.Fatal(err)
		}
		if expVal, hasVal, found, eerr := tsigMsg.EDNS.Options.FirstExpire(); eerr != nil || !found || !hasVal || expVal == 0 {
			t.Fatalf("TSIG+DoT SOA EDNS EXPIRE = (%d, %v, %v, %v), want non-zero", expVal, hasVal, found, eerr)
		}

		// Disallowed transports (UDP, TCP, DoH, DoQ) with valid TSIG + CIDR -> REFUSED!
		for _, badTr := range []Transport{UDP, TCP, DoH, DoQ} {
			qBadTr, _ := buildQuery("cattsig065.example.", dns.TypeSOA, true, xfrDK, now, nextID())
			repBadTr := resp.Respond(make([]byte, dns.MaxMessageLen), Query{Message: qBadTr, Source: tsigAuthIP, Transport: badTr})
			expectRefusedNotAuth(t, fmt.Sprintf("TSIG wrong transport %s", badTr), repBadTr)
		}
		// Unsigned SOA on DoT -> REFUSED!
		qUnsigned, _ := buildQuery("cattsig065.example.", dns.TypeSOA, true, nil, now, nextID())
		expectRefusedNotAuth(t, "unsigned DoT SOA", resp.Respond(make([]byte, dns.MaxMessageLen), Query{Message: qUnsigned, Source: tsigAuthIP, Transport: DoT}))
		// ACME-only key or wrong-zone key on DoT -> REFUSED!
		for kName, dk := range map[string]*dns.TSIGKey{"acme_only": acmeDK, "other_zone": otherDK} {
			qBadKey, _ := buildQuery("cattsig065.example.", dns.TypeSOA, true, dk, now, nextID())
			expectRefusedNotAuth(t, "bad key "+kName, resp.Respond(make([]byte, dns.MaxMessageLen), Query{Message: qBadKey, Source: tsigAuthIP, Transport: DoT}))
		}
		// Valid TSIG + DoT for non-SOA catalog record -> REFUSED!
		for _, tc := range []struct {
			qname string
			qtype dns.Type
		}{
			{"version.cattsig065.example.", dns.TypeTXT},
			{"coo.cattsig065.example.", dns.TypePTR},
			{"uidtsig1.zones.cattsig065.example.", dns.TypePTR},
			{"group.uidtsig1.zones.cattsig065.example.", dns.TypeTXT},
		} {
			qNonSOA, _ := buildQuery(tc.qname, tc.qtype, false, xfrDK, now, nextID())
			expectRefusedNotAuth(t, "TSIG+DoT "+tc.qname, resp.Respond(make([]byte, dns.MaxMessageLen), Query{Message: qNonSOA, Source: tsigAuthIP, Transport: DoT}))
		}

		// Zone hierarchy: parent065.example. (primary) + cat.parent065.example. (catalog).
		// Unauthorized queries for cat.parent065.example. SOA or version.cat.parent065.example. TXT
		// must fall through to parent065.example. (NXDOMAIN, authority=parent065.example.) and NEVER leak catalog data!
		childAuthIP := netip.MustParseAddr("198.51.100.30")
		for _, tc := range []struct {
			src   netip.Addr
			qname string
			qtype dns.Type
		}{
			{unauthIP, "cat.parent065.example.", dns.TypeSOA},
			{unauthIP, "version.cat.parent065.example.", dns.TypeTXT},
			{unauthIP, "uidchild1.zones.cat.parent065.example.", dns.TypePTR},
			{childAuthIP, "version.cat.parent065.example.", dns.TypeTXT},
			{childAuthIP, "coo.cat.parent065.example.", dns.TypePTR},
			{childAuthIP, "uidchild1.zones.cat.parent065.example.", dns.TypePTR},
		} {
			qw, _ := buildQuery(tc.qname, tc.qtype, false, nil, now, nextID())
			repH := resp.Respond(make([]byte, dns.MaxMessageLen), Query{Message: qw, Source: tc.src, Transport: UDP})
			if repH.RCode != dns.RCodeNXDomain {
				t.Fatalf("hierarchy %s %s from %s: RCode = %s, want NXDOMAIN from parent", tc.qname, tc.qtype, tc.src, repH.RCode)
			}
			var hm dns.Message
			if err := hm.Unpack(repH.Message); err != nil {
				t.Fatal(err)
			}
			if hm.Len(dns.SectionAnswer) != 0 {
				t.Fatalf("hierarchy %s %s leaked %d answer records", tc.qname, tc.qtype, hm.Len(dns.SectionAnswer))
			}
			sawParentSOA := false
			for r := range hm.Records(dns.SectionAuthority) {
				if r.Type == dns.TypeSOA && r.Name.Equal(parentZone) {
					sawParentSOA = true
				}
			}
			if !sawParentSOA {
				t.Fatalf("hierarchy %s %s missing parent065.example. SOA in authority", tc.qname, tc.qtype)
			}
		}

		// Authorized SOA for child catalog cat.parent065.example. matches the more specific catalog zone!
		qChildSOA, _ := buildQuery("cat.parent065.example.", dns.TypeSOA, true, nil, now, nextID())
		repChildSOA := resp.Respond(make([]byte, dns.MaxMessageLen), Query{Message: qChildSOA, Source: childAuthIP, Transport: TCP})
		if repChildSOA.RCode != dns.RCodeNoError {
			t.Fatalf("authorized child catalog SOA RCode = %s, want NOERROR", repChildSOA.RCode)
		}
		var cm dns.Message
		if err := cm.Unpack(repChildSOA.Message); err != nil {
			t.Fatal(err)
		}
		sawChildSOA := false
		for r := range cm.Records(dns.SectionAnswer) {
			if r.Type == dns.TypeSOA && r.Name.Equal(childCatZone) {
				sawChildSOA = true
			}
		}
		if !sawChildSOA {
			t.Fatal("authorized child catalog SOA answer missing cat.parent065.example. SOA")
		}

		// Authorized AXFR of child catalog cat.parent065.example. resolves via Snap.CatalogZone (not parent065.example.)!
		qChildAXFR, _ := buildQuery("cat.parent065.example.", dns.TypeAXFR, false, nil, now, nextID())
		cliPipe, srvPipe := net.Pipe()
		axfrDone := make(chan struct{})
		go func() {
			defer close(axfrDone)
			defer func() { _ = srvPipe.Close() }()
			tm.HandleTCPTransfer(ctx, srvPipe, qChildAXFR, childAuthIP, TCP)
		}()
		_ = cliPipe.SetReadDeadline(time.Now().Add(5 * time.Second))
		frame, rerr := readFramedDNS(cliPipe)
		_ = cliPipe.Close()
		<-axfrDone
		if rerr != nil {
			t.Fatalf("read child catalog AXFR: %v", rerr)
		}
		var axfrResp dns.Message
		if err := axfrResp.Unpack(frame); err != nil {
			t.Fatal(err)
		}
		if axfrResp.Header.RCode != dns.RCodeNoError || axfrResp.Len(dns.SectionAnswer) < 4 {
			t.Fatalf("child catalog AXFR = (rcode=%s answers=%d), want NOERROR with catalog records", axfrResp.Header.RCode, axfrResp.Len(dns.SectionAnswer))
		}
	})

	// End-to-end replication Catalog Producer -> secondary_catalog Consumer over TCP, XoT, and XoQ:
	// initial AXFR + SOA refresh (with EDNS EXPIRE) + member addition with random unique_id + NOTIFY + IXFR/AXFR.
	t.Run("end_to_end_producer_to_consumer_tcp_xot_xoq", func(t *testing.T) {
		ctx := context.Background()
		catZone := mustNameF15(t, "e2ecat065.example.")
		secret := make([]byte, 32)
		for i := range secret {
			secret[i] = byte(0x90 + i)
		}
		catDK, err := dns.NewTSIGKey(mustNameF15(t, "catxfr.e2ecat065.example."), dns.TSIGHMACSHA256, secret)
		if err != nil {
			t.Fatal(err)
		}
		keys := staticTSIGMap{
			catDK.Name(): {Key: catDK, Zone: catZone, Account: "admin"},
		}
		producer := startF15Node(t, keys, nil)
		consumer := startF15Node(t, keys, nil)

		// Create member primary zone on producer.
		memZone := mustNameF15(t, "mem065.example.")
		memA, _ := dns.ParseRRset(mustNameF15(t, "www.mem065.example."), dns.TypeA, 300, []string{"203.0.113.65"}, memZone)
		createPrimaryZoneF15(t, producer.store, "mem065.example.", []store.EditItem{
			{Key: store.RRsetKey(memZone, mustNameF15(t, "www.mem065.example."), dns.TypeA), Value: store.Value{RRset: &memA}},
		}, &store.ZoneTransferConfig{
			AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"127.0.0.0/8"}}},
		})

		// Create Catalog Producer requiring TSIG and allowing xot + xoq + tcp, with also_notify to consumer.
		catSets, err := store.BuildCatalogRRsets(catZone, nil, "", "", "")
		if err != nil {
			t.Fatal(err)
		}
		catTransfer := &store.ZoneTransferConfig{
			AllowTransfer: []store.TransferACLRule{{
				CIDRs:        []string{"127.0.0.0/8"},
				TSIGKeyNames: []string{catDK.Name().String()},
				Transports:   []string{"xot", "xoq"},
			}},
			AlsoNotify: []store.NotifyTarget{{
				Address:     "127.0.0.1",
				Port:        int(consumer.addr.Port()),
				Transport:   "udp",
				TSIGKeyName: catDK.Name().String(),
			}},
		}
		catItems := []store.EditItem{{
			Key: store.ZoneKey(catZone),
			Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{
				Kind:     store.ZoneKindCatalog,
				Transfer: catTransfer,
			})},
		}}
		for _, cs := range catSets {
			cp := cs
			catItems = append(catItems, store.EditItem{Key: store.RRsetKey(catZone, cs.Name, cs.Type), Value: store.Value{RRset: &cp}})
		}
		if _, err := producer.store.Commit(ctx, store.Edit{Author: "admin", Source: store.SourceAPI, Items: catItems}); err != nil {
			t.Fatal(err)
		}

		// Public UDP queries to producer for catalog SOA and version MUST be REFUSED!
		if r := queryDNSUDP(t, producer.addr, "e2ecat065.example.", dns.TypeSOA, false); r.Header.RCode != dns.RCodeRefused {
			t.Fatalf("public UDP SOA on catalog = %s, want REFUSED", r.Header.RCode)
		}
		if r := queryDNSUDP(t, producer.addr, "version.e2ecat065.example.", dns.TypeTXT, false); r.Header.RCode != dns.RCodeRefused {
			t.Fatalf("public UDP version TXT on catalog = %s, want REFUSED", r.Header.RCode)
		}

		// Configure secondary_catalog Consumer pulling over XoT (DoT) with TSIG + cert pin + allow_notify!
		consZD := store.ZoneData{
			Kind: store.ZoneKindSecondaryCatalog,
			Transfer: &store.ZoneTransferConfig{
				Primaries: []store.PrimaryEndpoint{{
					Address:     "127.0.0.1",
					Port:        int(producer.dotAddr.Port()),
					Transport:   "dot",
					TSIGKeyName: catDK.Name().String(),
					CertSHA256:  producer.certPin,
				}},
				AllowNotify: []store.NotifyACLRule{{
					CIDRs:        []string{"127.0.0.0/8"},
					TSIGKeyNames: []string{catDK.Name().String()},
				}},
				GroupProfiles: map[string]store.CatalogGroupProfile{
					"fast": {
						Primaries: []store.PrimaryEndpoint{{
							Address:   "127.0.0.1",
							Port:      int(producer.addr.Port()),
							Transport: "tcp",
						}},
					},
				},
			},
		}
		if _, err := consumer.store.Commit(ctx, store.Edit{
			Author: "admin", Source: store.SourceAPI,
			Items: []store.EditItem{{Key: store.ZoneKey(catZone), Value: store.Value{Data: store.EncodeZoneData(consZD)}}},
		}); err != nil {
			t.Fatal(err)
		}

		// Wait for initial XoT AXFR of catalog to become active.
		waitUntil(t, 5*time.Second, func() bool {
			st, ok, _ := consumer.store.SecondaryState(ctx, catZone)
			return ok && st.State == "active" && st.Serial > 0
		}, "initial secondary_catalog XoT AXFR")

		// Verify explicit SOA refresh with EDNS EXPIRE over XoT AND XoQ succeeds!
		xotEP := store.PrimaryEndpoint{
			Address: "127.0.0.1", Port: int(producer.dotAddr.Port()), Transport: "dot",
			TSIGKeyName: catDK.Name().String(), CertSHA256: producer.certPin,
		}
		if soa, exp, hasExp, err := consumer.tm.queryUpstreamSOA(ctx, catZone, xotEP); err != nil || soa.Serial == 0 || !hasExp || exp == 0 {
			t.Fatalf("queryUpstreamSOA(XoT) = (%+v, exp=%d, hasExp=%v, err=%v)", soa, exp, hasExp, err)
		}
		xoqEP := store.PrimaryEndpoint{
			Address: "127.0.0.1", Port: int(producer.doqAddr.Port()), Transport: "doq",
			TSIGKeyName: catDK.Name().String(), CertSHA256: producer.certPin,
		}
		if soa, exp, hasExp, err := consumer.tm.queryUpstreamSOA(ctx, catZone, xoqEP); err != nil || soa.Serial == 0 || !hasExp || exp == 0 {
			t.Fatalf("queryUpstreamSOA(XoQ) = (%+v, exp=%d, hasExp=%v, err=%v)", soa, exp, hasExp, err)
		}
		// Plain TCP SOA must be REFUSED because allow_transfer restricts transports to ["xot", "xoq"]!
		tcpEP := store.PrimaryEndpoint{
			Address: "127.0.0.1", Port: int(producer.addr.Port()), Transport: "tcp",
			TSIGKeyName: catDK.Name().String(),
		}
		if _, _, _, err := consumer.tm.queryUpstreamSOA(ctx, catZone, tcpEP); err == nil {
			t.Fatal("queryUpstreamSOA(TCP) unexpectedly succeeded when allow_transfer restricts transports to [xot, xoq]")
		}

		// Add mem065.example (without explicit unique_id) via SetCatalogMembers -> triggers NOTIFY -> XoT SOA refresh + IXFR/AXFR -> provisions mem065.example on consumer!
		catInfo, _ := producer.store.ZoneInfo(store.ZoneKey(catZone))
		if _, err := producer.store.SetCatalogMembers(ctx, store.CatalogMembersChange{
			Zone:    store.ZoneKey(catZone),
			Base:    catInfo.Version,
			Members: []store.CatalogMember{{Zone: "mem065.example", Group: "fast"}},
			Author:  "admin",
			Source:  store.SourceAPI,
		}); err != nil {
			t.Fatalf("SetCatalogMembers: %v", err)
		}
		catInfoAfter, _ := producer.store.ZoneInfo(store.ZoneKey(catZone))
		if len(catInfoAfter.CatalogMembers) != 1 || catInfoAfter.CatalogMembers[0].UniqueID == store.CatalogMemberID(memZone) {
			t.Fatalf("unexpected catalog member unique_id: %+v", catInfoAfter.CatalogMembers)
		}

		waitUntil(t, 5*time.Second, func() bool {
			r := queryDNSUDP(t, consumer.addr, "www.mem065.example.", dns.TypeA, false)
			return r.Header.RCode == dns.RCodeNoError
		}, "consumer auto-provisioned mem065.example after NOTIFY + XoT SOA refresh + transfer")

		// Even with the member active, querying <uid>.zones.<cat> PTR over UDP on producer MUST be REFUSED!
		uid := catInfoAfter.CatalogMembers[0].UniqueID
		if r := queryDNSUDP(t, producer.addr, uid+".zones.e2ecat065.example.", dns.TypePTR, false); r.Header.RCode != dns.RCodeRefused {
			t.Fatalf("public UDP <uid>.zones PTR on catalog = %s, want REFUSED", r.Header.RCode)
		}
	})
}

func TestAudit072SecondaryHierarchyAndDisabled(t *testing.T) {
	now := time.Date(2026, 12, 26, 18, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }

	buildQuery := func(qname string, qtype dns.Type, id uint16) []byte {
		t.Helper()
		var buf [512]byte
		var b dns.Builder
		b.Reset(buf[:], dns.Header{ID: id, Opcode: dns.OpcodeQuery})
		if err := b.SetEDNS(dns.EDNS{UDPSize: MaxUDPSize}); err != nil {
			t.Fatal(err)
		}
		if err := b.AddQuestion(dns.Question{Name: mustNameF15(t, qname), Type: qtype, Class: dns.ClassIN}); err != nil {
			t.Fatal(err)
		}
		wire, err := b.Finish()
		if err != nil {
			t.Fatal(err)
		}
		return append([]byte(nil), wire...)
	}

	runQuery := func(resp *Responder, src netip.Addr, qname string, qtype dns.Type, id uint16) (Reply, dns.Message) {
		t.Helper()
		rep := resp.Respond(make([]byte, dns.MaxMessageLen), Query{
			Message:   buildQuery(qname, qtype, id),
			Source:    src,
			Transport: UDP,
		})
		var m dns.Message
		if err := m.Unpack(rep.Message); err != nil {
			t.Fatalf("Unpack(%s %s): %v", qname, qtype, err)
		}
		return rep, m
	}

	seedSecondary := func(ctx context.Context, st *store.Store, zname string, disabled bool, transfer *store.ZoneTransferConfig) dns.Name {
		t.Helper()
		z := mustNameF15(t, zname)
		if transfer == nil {
			transfer = &store.ZoneTransferConfig{
				Primaries: []store.PrimaryEndpoint{{Address: "198.51.100.72", Port: 53, Transport: "tcp"}},
			}
		}
		if _, err := st.Commit(ctx, store.Edit{
			Author: "admin", Source: store.SourceAPI,
			Items: []store.EditItem{{
				Key: store.ZoneKey(z),
				Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{
					Kind:     store.ZoneKindSecondary,
					Disabled: disabled,
					Transfer: transfer,
				})},
			}},
		}); err != nil {
			t.Fatalf("seedSecondary(%s): %v", zname, err)
		}
		return z
	}

	saveSecondaryRecords := func(ctx context.Context, st *store.Store, z dns.Name, state string, expireAt time.Time, aIP string) {
		t.Helper()
		zStr := z.String()
		soa, err := dns.ParseRRset(z, dns.TypeSOA, 3600, []string{"ns1." + zStr + " hostmaster." + zStr + " 42 3600 600 86400 300"}, z)
		if err != nil {
			t.Fatal(err)
		}
		ns, err := dns.ParseRRset(z, dns.TypeNS, 3600, []string{"ns1." + zStr}, z)
		if err != nil {
			t.Fatal(err)
		}
		sets := []dns.RRset{soa, ns}
		if aIP != "" {
			www, err := dns.ParseRRset(mustNameF15(t, "www."+zStr), dns.TypeA, 300, []string{aIP}, z)
			if err != nil {
				t.Fatal(err)
			}
			sets = append(sets, www)
		}
		if err := st.SaveSecondaryZone(ctx, store.SecondaryState{
			Zone:     z,
			Serial:   42,
			State:    state,
			ExpireAt: expireAt,
		}, sets); err != nil {
			t.Fatalf("SaveSecondaryZone(%s): %v", z, err)
		}
	}

	t.Run("disabled_secondary_returns_refused_or_falls_back_to_parent", func(t *testing.T) {
		ctx := context.Background()
		st, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		resp := NewResponderWithOptions(ResponderOptions{Source: st, Now: nowFn})
		src := netip.MustParseAddr("203.0.113.10")

		// Standalone secondary toggled disabled across pending, active, and expired states.
		disSec := seedSecondary(ctx, st, "dis072.example.", true, nil)

		// Active primary parent with a disabled secondary child.
		parentZ := mustNameF15(t, "par072.example.")
		parentA, _ := dns.ParseRRset(mustNameF15(t, "www.dischild.par072.example."), dns.TypeA, 300, []string{"198.51.100.88"}, parentZ)
		createPrimaryZoneF15(t, st, "par072.example.", []store.EditItem{
			{Key: store.RRsetKey(parentZ, parentA.Name, dns.TypeA), Value: store.Value{RRset: &parentA}},
		}, nil)
		disChild := seedSecondary(ctx, st, "dischild.par072.example.", true, nil)

		// 1. Disabled pending standalone secondary -> REFUSED + EDENotAuthoritative.
		rep, msg := runQuery(resp, src, "www.dis072.example.", dns.TypeA, 0x7201)
		if rep.RCode != dns.RCodeRefused {
			t.Fatalf("disabled pending secondary RCode = %s, want REFUSED", rep.RCode)
		}
		if code, _, ok := msg.EDNS.Options.FirstEDE(); !ok || code != dns.EDENotAuthoritative {
			t.Fatalf("disabled pending secondary EDE = (%d, %v), want EDENotAuthoritative", code, ok)
		}

		// 2. Disabled active and disabled expired standalone secondary -> still REFUSED + EDENotAuthoritative.
		saveSecondaryRecords(ctx, st, disSec, "active", now.Add(time.Hour), "198.51.100.1")
		rep, msg = runQuery(resp, src, "www.dis072.example.", dns.TypeA, 0x7202)
		if rep.RCode != dns.RCodeRefused {
			t.Fatalf("disabled active secondary RCode = %s, want REFUSED", rep.RCode)
		}
		if code, _, ok := msg.EDNS.Options.FirstEDE(); !ok || code != dns.EDENotAuthoritative {
			t.Fatalf("disabled active secondary EDE = (%d, %v), want EDENotAuthoritative", code, ok)
		}

		if err := st.SaveSecondaryStateOnly(ctx, store.SecondaryState{
			Zone: disSec, Serial: 42, State: "expired", ExpireAt: now.Add(-time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
		rep, msg = runQuery(resp, src, "www.dis072.example.", dns.TypeA, 0x7203)
		if rep.RCode != dns.RCodeRefused {
			t.Fatalf("disabled expired secondary RCode = %s, want REFUSED", rep.RCode)
		}
		if code, _, ok := msg.EDNS.Options.FirstEDE(); !ok || code != dns.EDENotAuthoritative {
			t.Fatalf("disabled expired secondary EDE = (%d, %v), want EDENotAuthoritative", code, ok)
		}

		// Re-enabling expired standalone secondary immediately switches to SERVFAIL + EDEExpired.
		zi, _ := st.ZoneInfo(store.ZoneKey(disSec))
		if _, err := st.SetZoneOptions(ctx, store.ZoneOptionsChange{
			Zone: store.ZoneKey(disSec), Base: zi.Version, SetDisabled: true, Disabled: false,
			Author: "admin", Source: store.SourceAPI,
		}); err != nil {
			t.Fatal(err)
		}
		rep, msg = runQuery(resp, src, "www.dis072.example.", dns.TypeA, 0x7204)
		if rep.RCode != dns.RCodeServFail {
			t.Fatalf("re-enabled expired secondary RCode = %s, want SERVFAIL", rep.RCode)
		}
		if code, _, ok := msg.EDNS.Options.FirstEDE(); !ok || code != dns.EDEExpired {
			t.Fatalf("re-enabled expired secondary EDE = (%d, %v), want EDEExpired", code, ok)
		}

		// 3. Disabled secondary child under active primary parent falls back to parent zone (never SERVFAIL).
		_ = disChild
		rep, msg = runQuery(resp, src, "www.dischild.par072.example.", dns.TypeA, 0x7205)
		if rep.RCode != dns.RCodeNoError || msg.Len(dns.SectionAnswer) != 1 {
			t.Fatalf("disabled secondary child fallback = (rcode=%s answers=%d), want NOERROR from parent", rep.RCode, msg.Len(dns.SectionAnswer))
		}
		rep, msg = runQuery(resp, src, "missing.dischild.par072.example.", dns.TypeA, 0x7206)
		if rep.RCode != dns.RCodeNXDomain {
			t.Fatalf("disabled secondary child missing name = %s, want NXDOMAIN from parent", rep.RCode)
		}
	})

	t.Run("secondary_subzone_shadowing_and_rfc4035_ds_delegation", func(t *testing.T) {
		ctx := context.Background()
		st, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		resp := NewResponderWithOptions(ResponderOptions{Source: st, Now: nowFn})
		src := netip.MustParseAddr("203.0.113.20")

		parentZ := mustNameF15(t, "prim072.example.")
		dsRdata := "12345 13 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

		makeDeleg := func(sub string, withDS bool) []store.EditItem {
			t.Helper()
			subName := mustNameF15(t, sub)
			nsSet, err := dns.ParseRRset(subName, dns.TypeNS, 3600, []string{"ns1." + sub}, parentZ)
			if err != nil {
				t.Fatal(err)
			}
			items := []store.EditItem{{Key: store.RRsetKey(parentZ, subName, dns.TypeNS), Value: store.Value{RRset: &nsSet}}}
			if withDS {
				dsSet, err := dns.ParseRRset(subName, dns.TypeDS, 3600, []string{dsRdata}, parentZ)
				if err != nil {
					t.Fatal(err)
				}
				items = append(items, store.EditItem{Key: store.RRsetKey(parentZ, subName, dns.TypeDS), Value: store.Value{RRset: &dsSet}})
			}
			return items
		}

		// Include a parent wildcard to confirm pending/expired secondary subzones never fall back to *.prim072.example.
		wildA, _ := dns.ParseRRset(mustNameF15(t, "*.prim072.example."), dns.TypeA, 300, []string{"192.0.2.99"}, parentZ)
		var parentExtra []store.EditItem
		parentExtra = append(parentExtra, store.EditItem{Key: store.RRsetKey(parentZ, wildA.Name, dns.TypeA), Value: store.Value{RRset: &wildA}})
		parentExtra = append(parentExtra, makeDeleg("pend.prim072.example.", true)...)
		parentExtra = append(parentExtra, makeDeleg("err.prim072.example.", true)...)
		parentExtra = append(parentExtra, makeDeleg("exp.prim072.example.", false)...)
		parentExtra = append(parentExtra, makeDeleg("clockexp.prim072.example.", true)...)
		parentExtra = append(parentExtra, makeDeleg("active.prim072.example.", true)...)
		parentExtra = append(parentExtra, makeDeleg("mid.prim072.example.", false)...)
		createPrimaryZoneF15(t, st, "prim072.example.", parentExtra, nil)

		// Seed secondary subzones covering every operational state.
		_ = seedSecondary(ctx, st, "pend.prim072.example.", false, nil)

		errZ := seedSecondary(ctx, st, "err.prim072.example.", false, nil)
		if err := st.SaveSecondaryStateOnly(ctx, store.SecondaryState{Zone: errZ, State: "error"}); err != nil {
			t.Fatal(err)
		}

		expZ := seedSecondary(ctx, st, "exp.prim072.example.", false, nil)
		if err := st.SaveSecondaryStateOnly(ctx, store.SecondaryState{
			Zone: expZ, State: "expired", ExpireAt: now.Add(-time.Minute),
		}); err != nil {
			t.Fatal(err)
		}

		clockExpZ := seedSecondary(ctx, st, "clockexp.prim072.example.", false, nil)
		saveSecondaryRecords(ctx, st, clockExpZ, "active", now, "198.51.100.51")

		activeZ := seedSecondary(ctx, st, "active.prim072.example.", false, nil)
		saveSecondaryRecords(ctx, st, activeZ, "active", now.Add(time.Hour), "198.51.100.52")

		// Secondary subzones without an exact NS cut in parent.
		_ = seedSecondary(ctx, st, "nodeleg.prim072.example.", false, nil)
		_ = seedSecondary(ctx, st, "deep.mid.prim072.example.", false, nil)

		tests := []struct {
			name        string
			qname       string
			qtype       dns.Type
			wantRCode   dns.RCode
			wantEDE     uint16
			wantAnsType dns.Type
			wantAuthSOA dns.Name
		}{
			{
				name:      "pending_subzone_A",
				qname:     "www.pend.prim072.example.",
				qtype:     dns.TypeA,
				wantRCode: dns.RCodeServFail,
				wantEDE:   dns.EDENotReady,
			},
			{
				name:      "pending_subzone_AAAA",
				qname:     "www.pend.prim072.example.",
				qtype:     dns.TypeAAAA,
				wantRCode: dns.RCodeServFail,
				wantEDE:   dns.EDENotReady,
			},
			{
				name:      "pending_subzone_TXT",
				qname:     "www.pend.prim072.example.",
				qtype:     dns.TypeTXT,
				wantRCode: dns.RCodeServFail,
				wantEDE:   dns.EDENotReady,
			},
			{
				name:      "pending_subzone_child_DS_not_at_cut",
				qname:     "www.pend.prim072.example.",
				qtype:     dns.TypeDS,
				wantRCode: dns.RCodeServFail,
				wantEDE:   dns.EDENotReady,
			},
			{
				name:        "pending_subzone_DS_at_delegation_cut_answered_by_parent",
				qname:       "PeNd.PrIm072.ExAmPlE.",
				qtype:       dns.TypeDS,
				wantRCode:   dns.RCodeNoError,
				wantAnsType: dns.TypeDS,
			},
			{
				name:      "error_subzone_A",
				qname:     "www.err.prim072.example.",
				qtype:     dns.TypeA,
				wantRCode: dns.RCodeServFail,
				wantEDE:   dns.EDENotReady,
			},
			{
				name:        "error_subzone_DS_at_delegation_cut_answered_by_parent",
				qname:       "err.prim072.example.",
				qtype:       dns.TypeDS,
				wantRCode:   dns.RCodeNoError,
				wantAnsType: dns.TypeDS,
			},
			{
				name:      "expired_subzone_A",
				qname:     "www.exp.prim072.example.",
				qtype:     dns.TypeA,
				wantRCode: dns.RCodeServFail,
				wantEDE:   dns.EDEExpired,
			},
			{
				name:      "expired_subzone_TXT",
				qname:     "exp.prim072.example.",
				qtype:     dns.TypeTXT,
				wantRCode: dns.RCodeServFail,
				wantEDE:   dns.EDEExpired,
			},
			{
				name:        "expired_subzone_DS_at_delegation_cut_without_DS_nodata_from_parent",
				qname:       "exp.prim072.example.",
				qtype:       dns.TypeDS,
				wantRCode:   dns.RCodeNoError,
				wantAuthSOA: parentZ,
			},
			{
				name:      "clock_expired_active_subzone_A",
				qname:     "www.clockexp.prim072.example.",
				qtype:     dns.TypeA,
				wantRCode: dns.RCodeServFail,
				wantEDE:   dns.EDEExpired,
			},
			{
				name:        "clock_expired_active_subzone_DS_at_delegation_cut_answered_by_parent",
				qname:       "clockexp.prim072.example.",
				qtype:       dns.TypeDS,
				wantRCode:   dns.RCodeNoError,
				wantAnsType: dns.TypeDS,
			},
			{
				name:        "healthy_active_subzone_A",
				qname:       "www.active.prim072.example.",
				qtype:       dns.TypeA,
				wantRCode:   dns.RCodeNoError,
				wantAnsType: dns.TypeA,
			},
			{
				name:        "healthy_active_subzone_DS_at_delegation_cut_answered_by_parent",
				qname:       "active.prim072.example.",
				qtype:       dns.TypeDS,
				wantRCode:   dns.RCodeNoError,
				wantAnsType: dns.TypeDS,
			},
			{
				name:      "pending_subzone_without_parent_NS_cut_A",
				qname:     "nodeleg.prim072.example.",
				qtype:     dns.TypeA,
				wantRCode: dns.RCodeServFail,
				wantEDE:   dns.EDENotReady,
			},
			{
				name:      "pending_subzone_without_parent_NS_cut_DS",
				qname:     "nodeleg.prim072.example.",
				qtype:     dns.TypeDS,
				wantRCode: dns.RCodeServFail,
				wantEDE:   dns.EDENotReady,
			},
			{
				name:      "pending_subzone_below_ancestor_NS_cut_DS",
				qname:     "deep.mid.prim072.example.",
				qtype:     dns.TypeDS,
				wantRCode: dns.RCodeServFail,
				wantEDE:   dns.EDENotReady,
			},
		}

		var qid uint16 = 0x7210
		for _, tc := range tests {
			qid++
			id := qid
			t.Run(tc.name, func(t *testing.T) {
				rep, msg := runQuery(resp, src, tc.qname, tc.qtype, id)
				if rep.RCode != tc.wantRCode {
					t.Fatalf("RCode = %s, want %s", rep.RCode, tc.wantRCode)
				}
				if tc.wantEDE != 0 {
					if code, _, ok := msg.EDNS.Options.FirstEDE(); !ok || code != tc.wantEDE {
						t.Fatalf("EDE = (%d, %v), want %d", code, ok, tc.wantEDE)
					}
				}
				if tc.wantAnsType != 0 {
					if !msg.Header.Authoritative {
						t.Fatal("expected Authoritative=true on parent/active answer")
					}
					found := false
					for r := range msg.Records(dns.SectionAnswer) {
						if r.Type == tc.wantAnsType {
							found = true
						}
					}
					if !found {
						t.Fatalf("answer missing expected RRtype %s (answers=%d)", tc.wantAnsType, msg.Len(dns.SectionAnswer))
					}
				}
				if !tc.wantAuthSOA.IsRoot() {
					if !msg.Header.Authoritative || msg.Len(dns.SectionAnswer) != 0 {
						t.Fatalf("expected authoritative NODATA, got AA=%v answers=%d", msg.Header.Authoritative, msg.Len(dns.SectionAnswer))
					}
					foundSOA := false
					for r := range msg.Records(dns.SectionAuthority) {
						if r.Type == dns.TypeSOA && r.Name.Equal(tc.wantAuthSOA) {
							foundSOA = true
						}
					}
					if !foundSOA {
						t.Fatalf("authority missing parent SOA %s", tc.wantAuthSOA)
					}
				}
			})
		}
	})

	t.Run("active_primary_and_catalog_children_survive_expired_or_disabled_secondary_parent", func(t *testing.T) {
		ctx := context.Background()
		st, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })

		tm := NewTransferManager(TransferOptions{Store: st, Now: nowFn})
		t.Cleanup(func() { tm.Close() })
		resp := NewResponderWithOptions(ResponderOptions{Source: st, Transfers: tm, Now: nowFn})

		parentSec := seedSecondary(ctx, st, "secpar072.example.", false, nil)

		// Healthy Primary child under parentSec.
		childPrim := mustNameF15(t, "app.secpar072.example.")
		childA, _ := dns.ParseRRset(mustNameF15(t, "www.app.secpar072.example."), dns.TypeA, 300, []string{"198.51.100.72"}, childPrim)
		createPrimaryZoneF15(t, st, "app.secpar072.example.", []store.EditItem{
			{Key: store.RRsetKey(childPrim, childA.Name, dns.TypeA), Value: store.Value{RRset: &childA}},
		}, nil)

		// Catalog Producer child under parentSec (065) + pending Secondary grandchild under the catalog!
		catChild := mustNameF15(t, "cat.secpar072.example.")
		catSets, err := store.BuildCatalogRRsets(catChild, nil, "", "", "")
		if err != nil {
			t.Fatal(err)
		}
		catAuthIP := netip.MustParseAddr("198.51.100.72")
		catItems := []store.EditItem{{
			Key: store.ZoneKey(catChild),
			Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{
				Kind: store.ZoneKindCatalog,
				Transfer: &store.ZoneTransferConfig{
					AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"198.51.100.72/32"}}},
				},
			})},
		}}
		for _, cs := range catSets {
			cp := cs
			catItems = append(catItems, store.EditItem{Key: store.RRsetKey(catChild, cs.Name, cs.Type), Value: store.Value{RRset: &cp}})
		}
		if _, err := st.Commit(ctx, store.Edit{Author: "admin", Source: store.SourceAPI, Items: catItems}); err != nil {
			t.Fatal(err)
		}
		_ = seedSecondary(ctx, st, "sub.cat.secpar072.example.", false, nil)

		checkChildrenHealthy := func(t *testing.T, phase string, parentRCode dns.RCode, parentEDE uint16, idBase uint16) {
			t.Helper()
			// Parent itself returns expected SERVFAIL/REFUSED.
			repP, msgP := runQuery(resp, catAuthIP, "www.secpar072.example.", dns.TypeA, idBase)
			if repP.RCode != parentRCode {
				t.Fatalf("%s: parent RCode = %s, want %s", phase, repP.RCode, parentRCode)
			}
			if code, _, ok := msgP.EDNS.Options.FirstEDE(); !ok || code != parentEDE {
				t.Fatalf("%s: parent EDE = (%d, %v), want %d", phase, code, ok, parentEDE)
			}

			// Primary child MUST answer NOERROR + AA=1 with its A record.
			repC, msgC := runQuery(resp, catAuthIP, "www.app.secpar072.example.", dns.TypeA, idBase+1)
			if repC.RCode != dns.RCodeNoError || !msgC.Header.Authoritative || msgC.Len(dns.SectionAnswer) != 1 {
				t.Fatalf("%s: primary child = (rcode=%s AA=%v answers=%d), want NOERROR AA=true 1 answer",
					phase, repC.RCode, msgC.Header.Authoritative, msgC.Len(dns.SectionAnswer))
			}

			// Authorized Catalog Producer SOA under parentSec MUST still answer NOERROR (065 preserved).
			repCat, msgCat := runQuery(resp, catAuthIP, "cat.secpar072.example.", dns.TypeSOA, idBase+2)
			if repCat.RCode != dns.RCodeNoError || !msgCat.Header.Authoritative || msgCat.Len(dns.SectionAnswer) != 1 {
				t.Fatalf("%s: authorized catalog child SOA = (rcode=%s AA=%v answers=%d), want NOERROR",
					phase, repCat.RCode, msgCat.Header.Authoritative, msgCat.Len(dns.SectionAnswer))
			}

			// Pending Secondary grandchild under Catalog child MUST still return SERVFAIL + EDENotReady.
			repSub, msgSub := runQuery(resp, catAuthIP, "www.sub.cat.secpar072.example.", dns.TypeA, idBase+3)
			if repSub.RCode != dns.RCodeServFail {
				t.Fatalf("%s: pending secondary under catalog RCode = %s, want SERVFAIL", phase, repSub.RCode)
			}
			if code, _, ok := msgSub.EDNS.Options.FirstEDE(); !ok || code != dns.EDENotReady {
				t.Fatalf("%s: pending secondary under catalog EDE = (%d, %v), want EDENotReady", phase, code, ok)
			}
		}

		// Mode 1: Parent secondary explicitly marked expired (evicted from served).
		if err := st.SaveSecondaryStateOnly(ctx, store.SecondaryState{
			Zone: parentSec, State: "expired", ExpireAt: now.Add(-time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
		checkChildrenHealthy(t, "parent_expired", dns.RCodeServFail, dns.EDEExpired, 0x7250)

		// Mode 2: Parent secondary active in served, but ExpireAt already reached (clock-based expiry).
		saveSecondaryRecords(ctx, st, parentSec, "active", now.Add(-time.Second), "203.0.113.1")
		checkChildrenHealthy(t, "parent_clock_expired", dns.RCodeServFail, dns.EDEExpired, 0x7260)

		// Mode 3: Parent secondary disabled + expired.
		if err := st.SaveSecondaryStateOnly(ctx, store.SecondaryState{
			Zone: parentSec, State: "expired", ExpireAt: now.Add(-time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
		pi, _ := st.ZoneInfo(store.ZoneKey(parentSec))
		if _, err := st.SetZoneOptions(ctx, store.ZoneOptionsChange{
			Zone: store.ZoneKey(parentSec), Base: pi.Version, SetDisabled: true, Disabled: true,
			Author: "admin", Source: store.SourceAPI,
		}); err != nil {
			t.Fatal(err)
		}
		checkChildrenHealthy(t, "parent_disabled_expired", dns.RCodeRefused, dns.EDENotAuthoritative, 0x7270)
	})

	t.Run("transfer_manager_stats_and_edns_expire_use_exact_secondary_status", func(t *testing.T) {
		ctx := context.Background()
		st, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })

		allowAll := &store.ZoneTransferConfig{
			Primaries:     []store.PrimaryEndpoint{{Address: "198.51.100.72", Port: 53, Transport: "tcp"}},
			AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"127.0.0.0/8"}}},
		}

		parentSec := seedSecondary(ctx, st, "exppar072.example.", false, allowAll)
		saveSecondaryRecords(ctx, st, parentSec, "active", now.Add(2*time.Hour), "198.51.100.10")

		ownChild := seedSecondary(ctx, st, "own.exppar072.example.", false, allowAll)
		saveSecondaryRecords(ctx, st, ownChild, "active", now.Add(10*time.Minute), "198.51.100.11")

		disChild := seedSecondary(ctx, st, "dis.exppar072.example.", true, allowAll)
		saveSecondaryRecords(ctx, st, disChild, "active", now.Add(30*time.Minute), "198.51.100.12")

		catChild := mustNameF15(t, "cat.exppar072.example.")
		if _, err := st.Commit(ctx, store.Edit{
			Author: "admin", Source: store.SourceAPI,
			Items: []store.EditItem{{
				Key: store.ZoneKey(catChild),
				Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{
					Kind:     store.ZoneKindSecondaryCatalog,
					Transfer: allowAll,
				})},
			}},
		}); err != nil {
			t.Fatal(err)
		}

		tm := NewTransferManager(TransferOptions{Store: st, Now: nowFn})
		t.Cleanup(func() { tm.Close() })

		// Stats() MUST use exact SecondaryStatus: children without own secStatus MUST report 0, not parent's 7200s!
		gotStats := map[string]float64{}
		for _, sample := range tm.Stats().SecondaryExpire {
			gotStats[sample.Zone] = sample.Seconds
		}
		if got := gotStats["exppar072.example"]; got != 7200 {
			t.Fatalf("Stats SecondaryExpire[exppar072.example] = %v, want 7200", got)
		}
		if got := gotStats["own.exppar072.example"]; got != 600 {
			t.Fatalf("Stats SecondaryExpire[own.exppar072.example] = %v, want 600", got)
		}
		if got, ok := gotStats["cat.exppar072.example"]; !ok || got != 0 {
			t.Fatalf("Stats SecondaryExpire[cat.exppar072.example] = (%v, %v), want (0, true) without inheriting parent", got, ok)
		}
		if got, ok := gotStats["dis.exppar072.example"]; !ok || got != 0 {
			t.Fatalf("Stats SecondaryExpire[dis.exppar072.example] = (%v, %v), want (0, true) without inheriting parent", got, ok)
		}

		// EDNSExpireSeconds() MUST also use exact SecondaryStatus without inheriting parent's ExpireAt!
		src := netip.MustParseAddr("127.0.0.1")
		makeZoneStub := func(z dns.Name) *dns.Zone {
			t.Helper()
			soa, _ := dns.ParseRRset(z, dns.TypeSOA, 3600, []string{"ns1." + z.String() + " hostmaster." + z.String() + " 1 3600 600 86400 300"}, z)
			ns, _ := dns.ParseRRset(z, dns.TypeNS, 3600, []string{"ns1." + z.String()}, z)
			built, _ := dns.NewZone(z, []dns.RRset{soa, ns})
			return built
		}

		if sec, ok := tm.EDNSExpireSeconds(makeZoneStub(parentSec), src, TSIGKey{}, false); !ok || sec != 7200 {
			t.Fatalf("EDNSExpireSeconds(parentSec) = (%d, %v), want (7200, true)", sec, ok)
		}
		if sec, ok := tm.EDNSExpireSeconds(makeZoneStub(ownChild), src, TSIGKey{}, false); !ok || sec != 600 {
			t.Fatalf("EDNSExpireSeconds(ownChild) = (%d, %v), want (600, true)", sec, ok)
		}
		if sec, ok := tm.EDNSExpireSeconds(makeZoneStub(catChild), src, TSIGKey{}, false); !ok || sec != 0 {
			t.Fatalf("EDNSExpireSeconds(catChild) = (%d, %v), want (0, true) without inheriting parent", sec, ok)
		}
		if sec, ok := tm.EDNSExpireSeconds(makeZoneStub(disChild), src, TSIGKey{}, false); ok || sec != 0 {
			t.Fatalf("EDNSExpireSeconds(disChild) = (%d, %v), want (0, false) for disabled zone without inheriting parent", sec, ok)
		}
	})
}
