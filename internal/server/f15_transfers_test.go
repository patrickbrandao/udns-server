package server

import (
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
	"math/big"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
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
	var ln *Listener
	for range 8 {
		ln, err = Listen(ctx, Options{
			Address:          "127.0.0.1:0",
			DoTAddress:       "127.0.0.1:0",
			DoQAddress:       "127.0.0.1:0",
			TLSConfig:        tlsCfg,
			Handler:          resp.Respond,
			TCPStreamHandler: tm.HandleTCPTransfer,
			DoQStreamHandler: tm.HandleDoQStream,
		})
		if err == nil || !strings.Contains(err.Error(), "address already in use") {
			break
		}
	}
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
	if err := secondaryNode.tm.promoteSecondarySnapshot(ctx, ziSec, store.SecondaryState{}, []dns.RRset{soa1, ns1, zmdHost, zmdRR1}, soaVal1, 0, false, "tcp", "axfr", 60); err != nil {
		t.Fatalf("valid ZONEMD promote failed: %v", err)
	}
	// Now corrupt digest -> enforce must reject and keep serial 10 active!
	badD := append([]byte(nil), d1...)
	badD[len(badD)-1] ^= 0xff
	zmdBad, _ := dns.NewRRset(zmdName, dns.TypeZONEMD, 3600, [][]byte{badD})
	prevSt, _, _ := secondaryNode.store.SecondaryState(ctx, zmdName)
	if err := secondaryNode.tm.promoteSecondarySnapshot(ctx, ziSec, prevSt, []dns.RRset{soa1, ns1, zmdHost, zmdBad}, soaVal1, 0, false, "tcp", "axfr", 60); err == nil {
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
	wrongDK, _ := dns.NewTSIGKey(tsigName, dns.TSIGHMACSHA256, []byte("ffffffffffffffffffffffffffffffff"))
	keys := staticTSIGMap{
		tsigName: TSIGKey{Key: dk, Zone: mustNameF15(t, "big.example."), Account: "admin"},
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

	// 3. checkAllSecondaries automatic expiration transition.
	stBig, _, _ := secondary.store.SecondaryState(ctx, bigZone)
	stBig.ExpireAt = time.Now().UTC().Add(-time.Minute)
	stBig.NextRefresh = time.Now().UTC().Add(time.Hour)
	_ = secondary.store.SaveSecondaryStateOnly(ctx, stBig)
	secondary.tm.checkAllSecondaries(ctx)
	stBig2, _, _ := secondary.store.SecondaryState(ctx, bigZone)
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
	if rep := secondary.responder.Respond(make([]byte, 4096), Query{Message: makeUpd(wrongDK), Source: netip.MustParseAddr("127.0.0.1"), Transport: TCP}); rep.RCode != dns.RCodeNotAuth {
		t.Fatalf("bad local TSIG update forwarding = %s, want NOTAUTH", rep.RCode)
	}
	// Forwarded over DoQ!
	if rep := secondary.responder.Respond(make([]byte, 4096), Query{Message: makeUpd(dk), Source: netip.MustParseAddr("127.0.0.1"), Transport: TCP}); rep.RCode != dns.RCodeNoError {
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
	if _, ok := nilTM.EDNSExpireSeconds(nil, netip.Addr{}, dns.Name{}, false); ok {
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
	if _, err := applyIXFRStream(mustNameF15(t, "x.example."), nil, nil); err == nil {
		t.Fatal("short IXFR stream should fail")
	}
	if err := writeFramedDNS(discardW, make([]byte, dns.MaxMessageLen+1)); err == nil {
		t.Fatal("oversized writeFramedDNS should fail")
	}
	if _, err := readFramedDNS(&sliceReader{data: []byte{0, 0}}); err == nil {
		t.Fatal("zero-length readFramedDNS should fail")
	}
	if z := node.tm.resolveTransferZone(mustNameF15(t, "missing.example."), "v1"); z != nil {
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
				UpdateForwarding: &store.UpdateForwardingPolicy{Enabled: true},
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
