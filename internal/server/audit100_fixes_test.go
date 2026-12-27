package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func audit100BuildQuery(t *testing.T, id uint16, qname string, qtype dns.Type, withExpire bool, signKey *dns.TSIGKey, now time.Time) []byte {
	t.Helper()
	var buf [4096]byte
	var b dns.Builder
	b.Reset(buf[:], dns.Header{ID: id, Opcode: dns.OpcodeQuery})
	if signKey != nil {
		if err := b.Reserve(signKey.ReserveLen()); err != nil {
			t.Fatal(err)
		}
	}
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
	if signKey != nil {
		wire, _, err = signKey.SignRequest(wire, now)
		if err != nil {
			t.Fatal(err)
		}
	}
	return bytes.Clone(wire)
}

func audit100BuildNotify(t *testing.T, id uint16, zone string, signKey *dns.TSIGKey, now time.Time) []byte {
	t.Helper()
	var buf [4096]byte
	var b dns.Builder
	b.Reset(buf[:], dns.Header{ID: id, Opcode: dns.OpcodeNotify, Authoritative: true})
	if signKey != nil {
		if err := b.Reserve(signKey.ReserveLen()); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.SetEDNS(dns.EDNS{UDPSize: MaxUDPSize}); err != nil {
		t.Fatal(err)
	}
	if err := b.AddQuestion(dns.Question{Name: mustNameF15(t, zone), Type: dns.TypeSOA, Class: dns.ClassIN}); err != nil {
		t.Fatal(err)
	}
	wire, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if signKey != nil {
		wire, _, err = signKey.SignRequest(wire, now)
		if err != nil {
			t.Fatal(err)
		}
	}
	return bytes.Clone(wire)
}

func audit100BuildSignedUpdate(t *testing.T, id uint16, zone, owner string, ip string, signKey *dns.TSIGKey, now time.Time) []byte {
	t.Helper()
	rdata, err := dns.ParseData(dns.TypeA, ip, mustNameF15(t, zone))
	if err != nil {
		t.Fatal(err)
	}
	raw := buildUpdate(t, id, zone, dns.TypeSOA, dns.ClassIN, &dns.EDNS{UDPSize: MaxUDPSize}, nil, []dns.Record{{
		Name:  mustNameF15(t, owner),
		Type:  dns.TypeA,
		Class: dns.ClassIN,
		TTL:   300,
		Data:  rdata,
	}})
	if signKey == nil {
		return raw
	}
	var msg dns.Message
	if err := msg.Unpack(raw); err != nil {
		t.Fatal(err)
	}
	// Re-pack with TSIG reservation via Builder using raw records.
	var buf [4096]byte
	var b dns.Builder
	b.Reset(buf[:], dns.Header{ID: id, Opcode: dns.OpcodeUpdate})
	if err := b.Reserve(signKey.ReserveLen()); err != nil {
		t.Fatal(err)
	}
	if err := b.SetEDNS(dns.EDNS{UDPSize: MaxUDPSize}); err != nil {
		t.Fatal(err)
	}
	if err := b.AddQuestion(dns.Question{Name: mustNameF15(t, zone), Type: dns.TypeSOA, Class: dns.ClassIN}); err != nil {
		t.Fatal(err)
	}
	if err := b.AddRecord(dns.SectionAuthority, dns.Record{
		Name:  mustNameF15(t, owner),
		Type:  dns.TypeA,
		Class: dns.ClassIN,
		TTL:   300,
		Data:  rdata,
	}); err != nil {
		t.Fatal(err)
	}
	wire, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	signed, _, err := signKey.SignRequest(wire, now)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Clone(signed)
}

func audit100MakeZoneRRsets(t *testing.T, zname string, serial uint32) []dns.RRset {
	t.Helper()
	z := mustNameF15(t, zname)
	soa, err := dns.ParseRRset(z, dns.TypeSOA, 3600, []string{
		"ns1." + zname + " hostmaster." + zname + " " + strconv.FormatUint(uint64(serial), 10) + " 3600 600 86400 300",
	}, z)
	if err != nil {
		t.Fatal(err)
	}
	ns, err := dns.ParseRRset(z, dns.TypeNS, 3600, []string{"ns1." + zname}, z)
	if err != nil {
		t.Fatal(err)
	}
	a, err := dns.ParseRRset(mustNameF15(t, "ns1."+zname), dns.TypeA, 3600, []string{"192.0.2.1"}, z)
	if err != nil {
		t.Fatal(err)
	}
	return []dns.RRset{soa, ns, a}
}

// TestAudit100_A01_CheckAllSecondariesAtomicExpire verifies that checkAllSecondaries uses
// Store.ExpireSecondaryIfDue atomically so a concurrent refresh (ResyncNow / SaveSecondaryZoneBuilt)
// never regresses state to "expired" or overwrites the refreshed serial, while a truly expired
// zone without a refresh transitions to "expired" and stale targets are skipped.
func TestAudit100_A01_CheckAllSecondariesAtomicExpire(t *testing.T) {
	t.Run("ConcurrentResyncNowNeverRegressesToExpired", func(t *testing.T) {
		primary := startF15Node(t, nil, nil)
		zname := "race-a01.example."
		z := mustNameF15(t, zname)
		createPrimaryZoneF15(t, primary.store, zname, nil, &store.ZoneTransferConfig{
			AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"127.0.0.0/8"}}},
		})
		ctx := t.Context()
		// Bump primary serial so refreshed serial is strictly higher than stale serial 100.
		wwwA, err := dns.ParseRRset(mustNameF15(t, "www."+zname), dns.TypeA, 300, []string{"192.0.2.50"}, z)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := primary.store.Commit(ctx, store.Edit{
			Author: "admin", Source: store.SourceAPI,
			Items: []store.EditItem{{Key: store.RRsetKey(z, mustNameF15(t, "www."+zname), dns.TypeA), Value: store.Value{RRset: &wwwA}}},
		}); err != nil {
			t.Fatal(err)
		}
		wantSerial := primary.store.ZoneSerial(z)
		staleSerial := uint32(100)
		if wantSerial == staleSerial {
			staleSerial = wantSerial - 1
		}

		st, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })

		secZD := store.ZoneData{
			Kind: store.ZoneKindSecondary,
			Transfer: &store.ZoneTransferConfig{
				Primaries: []store.PrimaryEndpoint{{
					Address: "127.0.0.1", Port: int(primary.addr.Port()), Transport: "tcp",
				}},
			},
		}
		if _, err := st.Commit(ctx, store.Edit{
			Author: "admin", Source: store.SourceAPI,
			Items: []store.EditItem{{Key: store.ZoneKey(z), Value: store.Value{Data: store.EncodeZoneData(secZD)}}},
		}); err != nil {
			t.Fatal(err)
		}

		now := time.Now().UTC().Truncate(time.Second)
		staleSets := audit100MakeZoneRRsets(t, zname, staleSerial)
		if err := st.SaveSecondaryZone(ctx, store.SecondaryState{
			Zone:        z,
			Serial:      staleSerial,
			State:       "active",
			LastRefresh: now.Add(-2 * time.Hour),
			LastAttempt: now.Add(-2 * time.Hour),
			NextRefresh: now.Add(10 * time.Minute), // prevent async launch after check
			ExpireAt:    now.Add(-5 * time.Second), // due for expiration when read initially
		}, staleSets); err != nil {
			t.Fatal(err)
		}

		tm := NewTransferManager(TransferOptions{
			Store:   st,
			Timeout: 5 * time.Second,
			Now:     func() time.Time { return now },
		})
		t.Cleanup(tm.Close)

		// Interleave a full ResyncNow right after checkAllSecondaries reads the stale expired state,
		// then invoke the real Store.ExpireSecondaryIfDue.
		hookCalled := false
		tm.expireSecondaryIfDueFn = func(c context.Context, target store.SecondaryState, ts time.Time, lastErr string) (bool, error) {
			hookCalled = true
			if rerr := tm.ResyncNow(c, z); rerr != nil {
				t.Fatalf("concurrent ResyncNow failed: %v", rerr)
			}
			return st.ExpireSecondaryIfDue(c, target, ts, lastErr)
		}

		tm.checkAllSecondaries(ctx)
		if !hookCalled {
			t.Fatal("expected checkAllSecondaries to invoke expireSecondaryIfDue")
		}

		got, found, err := st.SecondaryState(ctx, z)
		if err != nil || !found {
			t.Fatalf("SecondaryState: found=%v err=%v", found, err)
		}
		if got.State != "active" {
			t.Fatalf("state regressed to %q after concurrent ResyncNow, want active", got.State)
		}
		if got.Serial != wantSerial {
			t.Fatalf("serial = %d, want refreshed serial %d (stale %d overwrote refresh)", got.Serial, wantSerial, staleSerial)
		}
		if !got.ExpireAt.After(now) {
			t.Fatalf("ExpireAt = %v, want > %v", got.ExpireAt, now)
		}
		if got.LastError != "" {
			t.Fatalf("LastError = %q, want empty", got.LastError)
		}
		snapSt, ok := st.ServedSnapshot().SecondaryStatus(z)
		if !ok || snapSt.State != "active" {
			t.Fatalf("ServedSnapshot SecondaryStatus = (%+v, %v), want active", snapSt, ok)
		}
	})

	t.Run("ParallelHammerCheckAndSaveSecondaryZoneBuilt", func(t *testing.T) {
		ctx := t.Context()
		st, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })

		zname := "hammer-a01.example."
		z := mustNameF15(t, zname)
		secZD := store.ZoneData{
			Kind: store.ZoneKindSecondary,
			Transfer: &store.ZoneTransferConfig{
				Primaries: []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: 1, Transport: "tcp"}},
			},
		}
		if _, err := st.Commit(ctx, store.Edit{
			Author: "admin", Source: store.SourceAPI,
			Items: []store.EditItem{{Key: store.ZoneKey(z), Value: store.Value{Data: store.EncodeZoneData(secZD)}}},
		}); err != nil {
			t.Fatal(err)
		}

		now := time.Now().UTC().Truncate(time.Second)
		if err := st.SaveSecondaryZone(ctx, store.SecondaryState{
			Zone:        z,
			Serial:      1,
			State:       "active",
			NextRefresh: now.Add(time.Hour),
			ExpireAt:    now.Add(-time.Second),
		}, audit100MakeZoneRRsets(t, zname, 1)); err != nil {
			t.Fatal(err)
		}

		tm := NewTransferManager(TransferOptions{
			Store: st,
			Now:   func() time.Time { return now },
		})
		t.Cleanup(tm.Close)

		// Run checkAllSecondaries concurrently with SaveSecondaryZoneBuilt advancing the zone
		// to a future ExpireAt and higher serials.
		var wg sync.WaitGroup
		const finalSerial uint32 = 25
		wg.Add(2)
		go func() {
			defer wg.Done()
			for range 15 {
				tm.checkAllSecondaries(ctx)
			}
		}()
		go func() {
			defer wg.Done()
			for ser := uint32(2); ser <= finalSerial; ser++ {
				sets := audit100MakeZoneRRsets(t, zname, ser)
				_ = st.SaveSecondaryZoneBuilt(ctx, store.SecondaryState{
					Zone:        z,
					Serial:      ser,
					State:       "active",
					LastRefresh: now,
					LastAttempt: now,
					NextRefresh: now.Add(time.Hour),
					ExpireAt:    now.Add(24 * time.Hour),
				}, sets, nil)
			}
		}()
		wg.Wait()

		// Once finalSerial with future ExpireAt is committed, a subsequent checkAllSecondaries
		// must leave it active with finalSerial.
		tm.checkAllSecondaries(ctx)
		got, found, err := st.SecondaryState(ctx, z)
		if err != nil || !found {
			t.Fatalf("SecondaryState: found=%v err=%v", found, err)
		}
		if got.State != "active" || got.Serial != finalSerial {
			t.Fatalf("final SecondaryState = (state=%q, serial=%d), want (active, %d)", got.State, got.Serial, finalSerial)
		}
	})

	t.Run("TrulyExpiredZoneTransitionsToExpiredAndStaleSkips", func(t *testing.T) {
		ctx := t.Context()
		st, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })

		zname := "expired-a01.example."
		z := mustNameF15(t, zname)
		secZD := store.ZoneData{
			Kind: store.ZoneKindSecondary,
			Transfer: &store.ZoneTransferConfig{
				Primaries: []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: 1, Transport: "tcp"}},
			},
		}
		if _, err := st.Commit(ctx, store.Edit{
			Author: "admin", Source: store.SourceAPI,
			Items: []store.EditItem{{Key: store.ZoneKey(z), Value: store.Value{Data: store.EncodeZoneData(secZD)}}},
		}); err != nil {
			t.Fatal(err)
		}

		now := time.Now().UTC().Truncate(time.Second)
		if err := st.SaveSecondaryZone(ctx, store.SecondaryState{
			Zone:        z,
			Serial:      77,
			State:       "active",
			NextRefresh: now.Add(time.Hour), // do not launch async sync
			ExpireAt:    now.Add(-10 * time.Second),
		}, audit100MakeZoneRRsets(t, zname, 77)); err != nil {
			t.Fatal(err)
		}

		tm := NewTransferManager(TransferOptions{
			Store: st,
			Now:   func() time.Time { return now },
		})
		t.Cleanup(tm.Close)

		// Default path (no hook): calls m.store.ExpireSecondaryIfDue directly.
		tm.checkAllSecondaries(ctx)
		got, found, err := st.SecondaryState(ctx, z)
		if err != nil || !found {
			t.Fatalf("SecondaryState: found=%v err=%v", found, err)
		}
		if got.State != "expired" {
			t.Fatalf("expired zone State = %q, want expired", got.State)
		}
		if got.Serial != 77 {
			t.Fatalf("expired zone Serial = %d, want 77 preserved", got.Serial)
		}
		if got.LastError != "zone expired before refresh succeeded" {
			t.Fatalf("expired zone LastError = %q", got.LastError)
		}
		if snapSt, ok := st.ServedSnapshot().SecondaryStatus(z); !ok || snapSt.State != "expired" {
			t.Fatalf("ServedSnapshot SecondaryStatus = (%+v, %v), want expired", snapSt, ok)
		}

		// ErrStaleSecondary path: skips launching sync even when NextRefresh is due.
		if err := st.SaveSecondaryStateOnly(ctx, store.SecondaryState{
			Zone:        z,
			Serial:      77,
			State:       "active",
			NextRefresh: now.Add(-time.Second),
			ExpireAt:    now.Add(-time.Second),
		}); err != nil {
			t.Fatal(err)
		}
		tm.expireSecondaryIfDueFn = func(context.Context, store.SecondaryState, time.Time, string) (bool, error) {
			return false, store.ErrStaleSecondary
		}
		tm.checkAllSecondaries(ctx)
		tm.mu.Lock()
		inFlight := len(tm.inFlightSec)
		tm.mu.Unlock()
		if inFlight != 0 {
			t.Fatalf("inFlightSec = %d after ErrStaleSecondary, want 0", inFlight)
		}
	})
}

// TestAudit100_A02_ForwardUpdateCommittedAndQueryLogZone verifies that ForwardUpdate:
// (a) sets committedUpdate=true on NOERROR so a burst of committed forwarded UPDATEs is never
// dropped, truncated, or HTTP-429 limited by RRL (RespondDoH / postAllow / checkPreCharged),
// and (b) populates Reply.Zone so per-zone and global query logs record the secondary zone name.
func TestAudit100_A02_ForwardUpdateCommittedAndQueryLogZone(t *testing.T) {
	ctx := t.Context()
	zname := "fwd-a02.example."
	z := mustNameF15(t, zname)

	tsigName := mustNameF15(t, "fwd-key.fwd-a02.example.")
	secret := bytes.Repeat([]byte{0x42}, 32)
	dk, err := dns.NewTSIGKey(tsigName, dns.TSIGHMACSHA256, secret)
	if err != nil {
		t.Fatal(err)
	}
	keys := staticTSIGMap{
		tsigName: TSIGKey{Key: dk, Zone: z, Account: "admin"},
	}

	var primaryFail atomic.Bool
	primaryUpd := UpdateHandlerFunc(func(ctx context.Context, key TSIGKey, u *dns.Update) dns.RCode {
		if primaryFail.Load() {
			return dns.RCodeRefused
		}
		return dns.RCodeNoError
	})
	primary := startF15Node(t, keys, primaryUpd)
	createPrimaryZoneF15(t, primary.store, zname, nil, &store.ZoneTransferConfig{
		AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"127.0.0.0/8"}}},
	})

	secStore, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = secStore.Close() })

	secZD := store.ZoneData{
		Kind: store.ZoneKindSecondary,
		Transfer: &store.ZoneTransferConfig{
			Primaries: []store.PrimaryEndpoint{{
				Address: "127.0.0.1", Port: int(primary.addr.Port()), Transport: "tcp",
			}},
			UpdateForwarding: &store.UpdateForwardingPolicy{
				Enabled:        true,
				AllowCIDRs:     []string{"127.0.0.0/8", "198.51.100.0/24"},
				RequireTSIG:    true,
				TimeoutSeconds: 5,
			},
		},
	}
	if _, err := secStore.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.ZoneKey(z), Value: store.Value{Data: store.EncodeZoneData(secZD)}}},
	}); err != nil {
		t.Fatal(err)
	}

	tm := NewTransferManager(TransferOptions{
		Store:   secStore,
		Keys:    keys,
		Timeout: 5 * time.Second,
	})
	t.Cleanup(tm.Close)

	var qlogMu sync.Mutex
	var qlogs []QueryLogEvent

	fixedNow := time.Now().UTC()
	resp := NewResponderWithOptions(ResponderOptions{
		Source:           secStore,
		Keys:             keys,
		Transfers:        tm,
		Now:              func() time.Time { return fixedNow },
		RateLimit:        1, // tight equal-answer limit (1/s) to expose missing committedUpdate
		RateLimitNetwork: 100,
		QueryLogEnabled:  false, // global OFF: only per-zone query log active!
		ZoneQueryLog: func(zone dns.Name) bool {
			return zone.Equal(z)
		},
		OnQueryLog: func(ev QueryLogEvent) {
			qlogMu.Lock()
			qlogs = append(qlogs, ev)
			qlogMu.Unlock()
		},
	})

	clientIP := netip.MustParseAddr("198.51.100.42")

	// 0. Even BEFORE first AXFR (pending secondary with nil ZoneViews served copy), ForwardUpdate
	//    populates Reply.Zone and records per-zone query log.
	{
		pendingReq := audit100BuildSignedUpdate(t, 0x1999, zname, "pre."+zname, "192.0.2.5", dk, fixedNow)
		var pbuf [dns.MaxMessageLen]byte
		pRep := resp.Respond(pbuf[:], Query{Message: pendingReq, Source: clientIP, Port: 49999, Transport: TCP})
		if pRep.RCode != dns.RCodeNoError || !pRep.committedUpdate {
			t.Fatalf("pending secondary ForwardUpdate: RCode=%s committedUpdate=%v", pRep.RCode, pRep.committedUpdate)
		}
		if pRep.Zone == nil || !pRep.Zone.Name().Equal(z) {
			t.Fatalf("pending secondary ForwardUpdate Reply.Zone = %v, want %s", pRep.Zone, z)
		}
		qlogMu.Lock()
		if len(qlogs) != 1 || qlogs[0].Zone != "fwd-a02.example" {
			t.Fatalf("pending secondary per-zone query log = %+v", qlogs)
		}
		qlogs = nil
		qlogMu.Unlock()
	}

	// Transfer once so the secondary zone is active and served in ZoneViews.
	if err := tm.ResyncNow(ctx, z); err != nil {
		t.Fatalf("ResyncNow: %v", err)
	}

	// 1. Burst of 5 forwarded NOERROR UPDATEs over DoH with RateLimit=1/s:
	//    NONE may return limited=true (HTTP 429) because committedUpdate=true.
	for i := range 5 {
		req := audit100BuildSignedUpdate(t, uint16(0x2000+i), zname, "h"+strconv.Itoa(i)+"."+zname, "192.0.2."+strconv.Itoa(10+i), dk, fixedNow)
		wire, limited, ok := resp.RespondDoH(ctx, clientIP, 50000+uint16(i), req)
		if limited || !ok {
			t.Fatalf("DoH forwarded UPDATE #%d: limited=%v ok=%v, want limited=false ok=true", i, limited, ok)
		}
		var parsed dns.Message
		if err := parsed.Unpack(wire); err != nil {
			t.Fatalf("unpack DoH forwarded reply #%d: %v", i, err)
		}
		if parsed.Header.RCode != dns.RCodeNoError {
			t.Fatalf("DoH forwarded UPDATE #%d RCode = %s, want NOERROR", i, parsed.Header.RCode)
		}
	}

	// Verify per-zone query log captured all 5 forwarded UPDATEs with Zone="fwd-a02.example"!
	qlogMu.Lock()
	perZoneCount := len(qlogs)
	for i, ev := range qlogs {
		if ev.Zone != "fwd-a02.example" {
			qlogMu.Unlock()
			t.Fatalf("per-zone query log[%d].Zone = %q, want fwd-a02.example", i, ev.Zone)
		}
		if ev.RCode != dns.RCodeNoError {
			qlogMu.Unlock()
			t.Fatalf("per-zone query log[%d].RCode = %s, want NOERROR", i, ev.RCode)
		}
	}
	qlogs = nil
	qlogMu.Unlock()
	if perZoneCount != 5 {
		t.Fatalf("per-zone query log captured %d forwarded UPDATEs, want 5", perZoneCount)
	}

	// 2. Global query log ON + refused forwarded UPDATE (disallowed CIDR) still records Zone.
	resp.SetLogging(true, false)
	refusedReq := audit100BuildSignedUpdate(t, 0x2099, zname, "blocked."+zname, "192.0.2.99", dk, fixedNow)
	var rbuf [dns.MaxMessageLen]byte
	refusedRep := resp.Respond(rbuf[:], Query{
		Message:   refusedReq,
		Source:    netip.MustParseAddr("203.0.113.9"), // outside AllowCIDRs
		Port:      51000,
		Transport: TCP,
	})
	if refusedRep.RCode != dns.RCodeRefused {
		t.Fatalf("disallowed CIDR forwarded UPDATE RCode = %s, want REFUSED", refusedRep.RCode)
	}
	if refusedRep.Zone == nil || !refusedRep.Zone.Name().Equal(z) {
		t.Fatalf("refused forwarded UPDATE Reply.Zone = %v, want %s", refusedRep.Zone, z)
	}
	qlogMu.Lock()
	if len(qlogs) != 1 || qlogs[0].Zone != "fwd-a02.example" || qlogs[0].RCode != dns.RCodeRefused {
		t.Fatalf("global query log for refused ForwardUpdate = %+v", qlogs)
	}
	qlogMu.Unlock()

	// 3. Direct UDP RRL (checkPreCharged) and DoT/TCP RRL (postAllow) burst of 5 NOERROR replies:
	//    NEVER dropped or truncated!
	udpLim := newLimiter(1, 100, nil, func() time.Time { return fixedNow })
	tcpLim := newLimiter(1, 100, nil, func() time.Time { return fixedNow })
	for i := range 5 {
		req := audit100BuildSignedUpdate(t, uint16(0x2100+i), zname, "u"+strconv.Itoa(i)+"."+zname, "192.0.2."+strconv.Itoa(20+i), dk, fixedNow)
		preUDP, allowUDP := udpLim.preAllow(clientIP)
		if !allowUDP {
			t.Fatalf("udpLim.preAllow #%d unexpectedly rejected", i)
		}
		var ubuf [MaxUDPSize]byte
		rep := resp.Respond(ubuf[:], Query{Message: req, Source: clientIP, Port: 52000, Transport: UDP})
		if rep.RCode != dns.RCodeNoError || !rep.committedUpdate {
			t.Fatalf("UDP ForwardUpdate #%d: RCode=%s committedUpdate=%v, want NOERROR/true", i, rep.RCode, rep.committedUpdate)
		}
		if v := udpLim.checkPreCharged(clientIP, &rep, preUDP); v != pass {
			t.Fatalf("udpLim.checkPreCharged #%d = %v, want pass (never drop/truncate committed forwarded UPDATE)", i, v)
		}

		preTCP, allowTCP := tcpLim.preAllow(clientIP)
		if !allowTCP {
			t.Fatalf("tcpLim.preAllow #%d unexpectedly rejected", i)
		}
		if !tcpLim.postAllow(clientIP, &rep, preTCP) {
			t.Fatalf("tcpLim.postAllow #%d returned false for committed forwarded UPDATE", i)
		}
	}

	// 4. Primary returning REFUSED sets committedUpdate=false and IS rate-limited on burst.
	primaryFail.Store(true)
	failLim := newLimiter(1, 100, nil, func() time.Time { return fixedNow })
	limitedSeen := false
	for i := range 5 {
		req := audit100BuildSignedUpdate(t, uint16(0x2200+i), zname, "f"+strconv.Itoa(i)+"."+zname, "192.0.2.30", dk, fixedNow)
		pre, allowed := failLim.preAllow(clientIP)
		if !allowed {
			limitedSeen = true
			break
		}
		var fbuf [dns.MaxMessageLen]byte
		rep := resp.Respond(fbuf[:], Query{Message: req, Source: clientIP, Port: 53000, Transport: TCP})
		if rep.RCode != dns.RCodeRefused || rep.committedUpdate {
			t.Fatalf("Primary-refused ForwardUpdate #%d: RCode=%s committedUpdate=%v", i, rep.RCode, rep.committedUpdate)
		}
		if !failLim.postAllow(clientIP, &rep, pre) {
			limitedSeen = true
			break
		}
	}
	if !limitedSeen {
		t.Fatal("expected burst of Primary-REFUSED forwarded UPDATEs to be rate-limited")
	}
}

// TestAudit100_C01_TSIGGranularRulesRefusedForTransferNotifyExpireCatalog verifies that a TSIG
// key carrying F11 granular Rules is rejected for AXFR/IXFR, UDP IXFR, inbound NOTIFY, EDNS EXPIRE,
// outbound lookupTransferTSIG, and Catalog SOA, while continuing to work for DNS UPDATE within
// its permitted rules.
func TestAudit100_C01_TSIGGranularRulesRefusedForTransferNotifyExpireCatalog(t *testing.T) {
	ctx := t.Context()
	now := time.Now().UTC()

	priName := "c01.example."
	secName := "c01-sec.example."
	catName := "c01-cat.example."
	priZ := mustNameF15(t, priName)
	secZ := mustNameF15(t, secName)
	catZ := mustNameF15(t, catName)

	secret := bytes.Repeat([]byte{0x42}, 32)
	mkKey := func(kname string) *dns.TSIGKey {
		dk, err := dns.NewTSIGKey(mustNameF15(t, kname), dns.TSIGHMACSHA256, secret)
		if err != nil {
			t.Fatal(err)
		}
		return dk
	}
	rulesPriDK := mkKey("rules-pri.c01.example.")
	plainPriDK := mkKey("plain-pri.c01.example.")
	rulesSecDK := mkKey("rules-sec.c01-sec.example.")
	plainSecDK := mkKey("plain-sec.c01-sec.example.")
	rulesCatDK := mkKey("rules-cat.c01-cat.example.")
	plainCatDK := mkKey("plain-cat.c01-cat.example.")

	keys := staticTSIGMap{
		rulesPriDK.Name(): {
			Key:     rulesPriDK,
			Zone:    priZ,
			Account: "admin",
			Rules:   []UpdateRule{{Pattern: "dyn.c01.example.", Types: []dns.Type{dns.TypeA}}},
		},
		plainPriDK.Name(): {
			Key:     plainPriDK,
			Zone:    priZ,
			Account: "admin",
		},
		rulesSecDK.Name(): {
			Key:     rulesSecDK,
			Zone:    secZ,
			Account: "admin",
			Rules:   []UpdateRule{{Pattern: "dyn.c01-sec.example.", Types: []dns.Type{dns.TypeA}}},
		},
		plainSecDK.Name(): {
			Key:     plainSecDK,
			Zone:    secZ,
			Account: "admin",
		},
		rulesCatDK.Name(): {
			Key:     rulesCatDK,
			Zone:    catZ,
			Account: "admin",
			Rules:   []UpdateRule{{Pattern: "dyn.c01-cat.example.", Types: []dns.Type{dns.TypeA}}},
		},
		plainCatDK.Name(): {
			Key:     plainCatDK,
			Zone:    catZ,
			Account: "admin",
		},
	}

	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	// 1. Primary zone with TSIG-only allow_transfer naming BOTH rulesPriDK and plainPriDK.
	createPrimaryZoneF15(t, st, priName, nil, &store.ZoneTransferConfig{
		AllowTransfer: []store.TransferACLRule{{
			TSIGKeyNames: []string{plainName(rulesPriDK.Name()), plainName(plainPriDK.Name())},
		}},
	})

	// 2. Secondary zone with TSIG-only allow_notify naming BOTH rulesSecDK and plainSecDK.
	secZD := store.ZoneData{
		Kind: store.ZoneKindSecondary,
		Transfer: &store.ZoneTransferConfig{
			Primaries: []store.PrimaryEndpoint{{Address: "192.0.2.1", Port: 53, Transport: "tcp"}},
			AllowNotify: []store.NotifyACLRule{{
				TSIGKeyNames: []string{plainName(rulesSecDK.Name()), plainName(plainSecDK.Name())},
			}},
		},
	}
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.ZoneKey(secZ), Value: store.Value{Data: store.EncodeZoneData(secZD)}}},
	}); err != nil {
		t.Fatal(err)
	}

	// 3. Catalog Producer zone with TSIG-only allow_transfer naming BOTH rulesCatDK and plainCatDK.
	catSets, err := store.BuildCatalogRRsets(catZ, nil, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	catZD := store.ZoneData{
		Kind: store.ZoneKindCatalog,
		Transfer: &store.ZoneTransferConfig{
			AllowTransfer: []store.TransferACLRule{{
				TSIGKeyNames: []string{plainName(rulesCatDK.Name()), plainName(plainCatDK.Name())},
			}},
		},
	}
	catItems := []store.EditItem{{Key: store.ZoneKey(catZ), Value: store.Value{Data: store.EncodeZoneData(catZD)}}}
	for _, s := range catSets {
		rr := s
		catItems = append(catItems, store.EditItem{Key: store.RRsetKey(catZ, rr.Name, rr.Type), Value: store.Value{RRset: &rr}})
	}
	if _, err := st.Commit(ctx, store.Edit{Author: "admin", Source: store.SourceAPI, Items: catItems}); err != nil {
		t.Fatal(err)
	}

	am := auth.New(st, auth.Options{
		Hash: func(password, salt []byte) []byte {
			sum := sha256.Sum256(append(append([]byte(nil), password...), salt...))
			return sum[:]
		},
	})
	t.Cleanup(am.Close)
	if _, err := am.CreateAccount(ctx, am.Operator(), auth.NewAccount{
		Name:          "admin",
		Password:      config.NewSecret("SecretPass123!"),
		Administrator: true,
	}); err != nil {
		t.Fatal(err)
	}

	tm := NewTransferManager(TransferOptions{
		Store: st,
		Keys:  keys,
		Auth:  am,
		Now:   func() time.Time { return now },
	})
	t.Cleanup(tm.Close)

	upd := NewUpdateHandler(st, am, nil)
	if su, ok := upd.(*storeUpdater); ok {
		su.now = func() time.Time { return now }
	}
	resp := NewResponderWithOptions(ResponderOptions{
		Source:    st,
		Keys:      keys,
		Auth:      am,
		Update:    upd,
		Transfers: tm,
		Now:       func() time.Time { return now },
	})
	src := netip.MustParseAddr("127.0.0.1")

	// A. Outbound lookupTransferTSIG refuses rulesPriDK and accepts plainPriDK.
	if k, ok := tm.lookupTransferTSIG(priZ, dns.Name{}, plainName(rulesPriDK.Name())); ok || k != nil {
		t.Fatal("lookupTransferTSIG accepted granular Rules TSIG key")
	}
	if k, ok := tm.lookupTransferTSIG(priZ, dns.Name{}, plainName(plainPriDK.Name())); !ok || k == nil {
		t.Fatal("lookupTransferTSIG rejected plain TSIG key")
	}

	// B. Stream AXFR and IXFR refuse rulesPriDK and accept plainPriDK.
	for _, qt := range []dns.Type{dns.TypeAXFR, dns.TypeIXFR} {
		var out bytes.Buffer
		req := audit100BuildQuery(t, 0x3001, priName, qt, false, rulesPriDK, now)
		tm.HandleStreamTransfer(ctx, &out, req, src, TCP)
		frame, err := readFramedDNS(&out)
		if err != nil {
			t.Fatalf("readFramedDNS(%s rulesKey): %v", qt, err)
		}
		var reply dns.Message
		if err := reply.Unpack(frame); err != nil {
			t.Fatal(err)
		}
		if reply.Header.RCode != dns.RCodeRefused {
			t.Fatalf("%s with Rules TSIG key RCode = %s, want REFUSED", qt, reply.Header.RCode)
		}

		out.Reset()
		reqPlain := audit100BuildQuery(t, 0x3002, priName, qt, false, plainPriDK, now)
		tm.HandleStreamTransfer(ctx, &out, reqPlain, src, TCP)
		framePlain, err := readFramedDNS(&out)
		if err != nil {
			t.Fatalf("readFramedDNS(%s plainKey): %v", qt, err)
		}
		var replyPlain dns.Message
		if err := replyPlain.Unpack(framePlain); err != nil {
			t.Fatal(err)
		}
		if replyPlain.Header.RCode != dns.RCodeNoError {
			t.Fatalf("%s with plain TSIG key RCode = %s, want NOERROR", qt, replyPlain.Header.RCode)
		}
	}

	// C. UDP IXFR refuses rulesPriDK.
	{
		var buf [MaxUDPSize]byte
		req := audit100BuildQuery(t, 0x3003, priName, dns.TypeIXFR, false, rulesPriDK, now)
		rep := resp.Respond(buf[:], Query{Message: req, Source: src, Transport: UDP})
		if rep.RCode != dns.RCodeRefused {
			t.Fatalf("UDP IXFR with Rules TSIG key RCode = %s, want REFUSED", rep.RCode)
		}
	}

	// D. Inbound NOTIFY refuses rulesSecDK and accepts plainSecDK.
	{
		var buf [MaxUDPSize]byte
		reqRules := audit100BuildNotify(t, 0x3004, secName, rulesSecDK, now)
		repRules := resp.Respond(buf[:], Query{Message: reqRules, Source: src, Transport: UDP})
		if repRules.RCode != dns.RCodeRefused {
			t.Fatalf("inbound NOTIFY with Rules TSIG key RCode = %s, want REFUSED", repRules.RCode)
		}

		reqPlain := audit100BuildNotify(t, 0x3005, secName, plainSecDK, now)
		repPlain := resp.Respond(buf[:], Query{Message: reqPlain, Source: src, Transport: UDP})
		if repPlain.RCode != dns.RCodeNoError {
			t.Fatalf("inbound NOTIFY with plain TSIG key RCode = %s, want NOERROR", repPlain.RCode)
		}
	}

	// E. EDNS EXPIRE omits EXPIRE option for rulesPriDK, includes it for plainPriDK.
	{
		var buf [MaxUDPSize]byte
		reqRules := audit100BuildQuery(t, 0x3006, priName, dns.TypeSOA, true, rulesPriDK, now)
		repRules := resp.Respond(buf[:], Query{Message: reqRules, Source: src, Transport: UDP})
		var msgRules dns.Message
		if err := msgRules.Unpack(repRules.Message); err != nil {
			t.Fatal(err)
		}
		if _, _, hasExp, _ := msgRules.EDNS.Options.FirstExpire(); hasExp {
			t.Fatal("EDNS EXPIRE was unexpectedly included for granular Rules TSIG key")
		}

		reqPlain := audit100BuildQuery(t, 0x3007, priName, dns.TypeSOA, true, plainPriDK, now)
		repPlain := resp.Respond(buf[:], Query{Message: reqPlain, Source: src, Transport: UDP})
		var msgPlain dns.Message
		if err := msgPlain.Unpack(repPlain.Message); err != nil {
			t.Fatal(err)
		}
		if val, hasVal, hasExp, err := msgPlain.EDNS.Options.FirstExpire(); err != nil || !hasExp || !hasVal || val != 86400 {
			t.Fatalf("EDNS EXPIRE for plain TSIG key = (%d, %v, %v, %v), want (86400, true, true, nil)", val, hasVal, hasExp, err)
		}
	}

	// F. Catalog SOA refuses rulesCatDK and accepts plainCatDK.
	{
		var buf [dns.MaxMessageLen]byte
		reqRules := audit100BuildQuery(t, 0x3008, catName, dns.TypeSOA, false, rulesCatDK, now)
		repRules := resp.Respond(buf[:], Query{Message: reqRules, Source: src, Transport: TCP})
		if repRules.RCode != dns.RCodeRefused {
			t.Fatalf("Catalog SOA with Rules TSIG key RCode = %s, want REFUSED", repRules.RCode)
		}

		reqPlain := audit100BuildQuery(t, 0x3009, catName, dns.TypeSOA, false, plainCatDK, now)
		repPlain := resp.Respond(buf[:], Query{Message: reqPlain, Source: src, Transport: TCP})
		if repPlain.RCode != dns.RCodeNoError {
			t.Fatalf("Catalog SOA with plain TSIG key RCode = %s, want NOERROR", repPlain.RCode)
		}
	}

	// G. DNS UPDATE with rulesPriDK STILL succeeds within its Rules and refuses outside Rules.
	{
		var buf [dns.MaxMessageLen]byte
		okUpd := audit100BuildSignedUpdate(t, 0x3010, priName, "dyn."+priName, "192.0.2.55", rulesPriDK, now)
		okRep := resp.Respond(buf[:], Query{Message: okUpd, Source: src, Transport: TCP})
		if okRep.RCode != dns.RCodeNoError {
			t.Fatalf("DNS UPDATE within Rules RCode = %s, want NOERROR", okRep.RCode)
		}

		badUpd := audit100BuildSignedUpdate(t, 0x3011, priName, "other."+priName, "192.0.2.56", rulesPriDK, now)
		badRep := resp.Respond(buf[:], Query{Message: badUpd, Source: src, Transport: TCP})
		if badRep.RCode != dns.RCodeRefused {
			t.Fatalf("DNS UPDATE outside Rules RCode = %s, want REFUSED", badRep.RCode)
		}
	}
}

// TestAudit100_A03_XoTPreACLRejectionRespectsEffectiveIdleAndShutdown verifies that pre-ACL
// XoT/DoT rejections respect effectiveIdle (instead of falling back to 30s), tighten when
// m.timeout < effectiveIdle, unblock immediately on Shutdown/cancel, and never leak a write
// deadline on the shared XoT socket.
func TestAudit100_A03_XoTPreACLRejectionRespectsEffectiveIdleAndShutdown(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	createPrimaryZoneF15(t, st, "locked-a03.example.", nil, nil) // empty allow_transfer -> pre-ACL REFUSED
	axfrReq := audit100BuildQuery(t, 0x4001, "locked-a03.example.", dns.TypeAXFR, false, nil, time.Now())

	t.Run("PreACLRejectionHonorsEffectiveIdleInsteadOf30s", func(t *testing.T) {
		tm := NewTransferManager(TransferOptions{Store: st, Timeout: 30 * time.Second})
		t.Cleanup(tm.Close)

		srvPipe, cliPipe := net.Pipe() // client never reads -> write blocks until deadline
		defer func() {
			_ = srvPipe.Close()
			_ = cliPipe.Close()
		}()
		tun := defaultTuning()
		tun.idle = 120 * time.Millisecond
		l := &Listener{tuning: tun, conns: newConnTable(tun)}
		c := &conn{l: l, stream: srvPipe}
		fw := &lockedFrameWriter{c: c, deadline: l.tuning.now().Add(l.conns.effectiveIdle())}

		start := time.Now()
		tm.HandleStreamTransfer(ctx, fw, axfrReq, netip.MustParseAddr("127.0.0.1"), DoT)
		elapsed := time.Since(start)
		if elapsed > time.Second {
			t.Fatalf("pre-ACL XoT rejection took %v, want ~120ms (effectiveIdle), not 30s", elapsed)
		}
	})

	t.Run("PreACLRejectionTightenedWhenTransferTimeoutShorter", func(t *testing.T) {
		tm := NewTransferManager(TransferOptions{Store: st, Timeout: 100 * time.Millisecond})
		t.Cleanup(tm.Close)

		srvPipe, cliPipe := net.Pipe()
		defer func() {
			_ = srvPipe.Close()
			_ = cliPipe.Close()
		}()
		tun := defaultTuning()
		tun.idle = 10 * time.Second
		l := &Listener{tuning: tun, conns: newConnTable(tun)}
		c := &conn{l: l, stream: srvPipe}
		fw := &lockedFrameWriter{c: c, deadline: l.tuning.now().Add(l.conns.effectiveIdle())}

		start := time.Now()
		tm.HandleStreamTransfer(ctx, fw, axfrReq, netip.MustParseAddr("127.0.0.1"), DoT)
		elapsed := time.Since(start)
		if elapsed > time.Second {
			t.Fatalf("pre-ACL XoT rejection with short m.timeout took %v, want ~100ms, not 10s", elapsed)
		}
	})

	t.Run("ShutdownInterruptsBlockedPreACLRejectionWithoutDirtyDeadline", func(t *testing.T) {
		tm := NewTransferManager(TransferOptions{Store: st, Timeout: 30 * time.Second})
		fc := &audit064FakeDeadlineConn{
			now:          time.Now,
			blockOnWrite: true,
			inWrite:      make(chan struct{}),
			wakeCh:       make(chan struct{}),
		}
		tun := defaultTuning()
		tun.idle = 10 * time.Second
		l := &Listener{tuning: tun, conns: newConnTable(tun)}
		c := &conn{l: l, stream: fc}
		fw := &lockedFrameWriter{c: c, deadline: l.tuning.now().Add(l.conns.effectiveIdle())}

		done := make(chan struct{})
		go func() {
			defer close(done)
			tm.HandleStreamTransfer(ctx, fw, axfrReq, netip.MustParseAddr("127.0.0.1"), DoT)
		}()

		select {
		case <-fc.inWrite:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for pre-ACL writeSimpleXFRReply to block in stream.Write")
		}

		start := time.Now()
		shutCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if err := tm.Shutdown(shutCtx); err != nil {
			t.Fatalf("tm.Shutdown: %v", err)
		}
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("HandleStreamTransfer did not exit promptly on Shutdown during pre-ACL rejection")
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("Shutdown interrupt took %v, want << 1s", elapsed)
		}

		fc.mu.Lock()
		lastDL := fc.deadlines[len(fc.deadlines)-1]
		fc.mu.Unlock()
		if !lastDL.IsZero() {
			t.Fatalf("shared XoT stream left with dirty write deadline %v, want zero", lastDL)
		}
	})

	t.Run("LiveDoTListenerInitializesLockedFrameWriterWithEffectiveIdle", func(t *testing.T) {
		tlsCfg, _ := makeSelfSignedTLS(t)
		tm := NewTransferManager(TransferOptions{Store: st, Timeout: 30 * time.Second})
		t.Cleanup(tm.Close)

		tun := defaultTuning()
		tun.idle = 150 * time.Millisecond
		tun.overloadIdle = 100 * time.Millisecond

		var gotDeadline atomic.Int64
		var captured atomic.Bool
		ln, err := listen(ctx, Options{
			DoTAddress: "127.0.0.1:0",
			TLSConfig:  tlsCfg,
			Handler:    func([]byte, Query) Reply { return Reply{} },
			TCPStreamHandler: func(hctx context.Context, w io.Writer, msg []byte, src netip.Addr, tr Transport) bool {
				if fw, ok := w.(*lockedFrameWriter); ok {
					fw.mu.Lock()
					gotDeadline.Store(fw.deadline.UnixNano())
					fw.mu.Unlock()
					captured.Store(true)
				}
				return tm.HandleTCPTransfer(hctx, w, msg, src, tr)
			},
		}, tun)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Shutdown(context.WithoutCancel(ctx)) })

		before := time.Now()
		dialer := &tls.Dialer{Config: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // test self-signed cert
			NextProtos:         []string{"dot"},
		}}
		conn, err := dialer.DialContext(ctx, "tcp", ln.DoTAddrs()[0].String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		if err := writeFramedDNS(conn, axfrReq); err != nil {
			t.Fatal(err)
		}
		respFrame, err := readFramedDNS(conn)
		if err != nil {
			t.Fatal(err)
		}
		var reply dns.Message
		if err := reply.Unpack(respFrame); err != nil || reply.Header.RCode != dns.RCodeRefused {
			t.Fatalf("XoT pre-ACL reply: err=%v rcode=%s", err, reply.Header.RCode)
		}
		if !captured.Load() {
			t.Fatal("lockedFrameWriter not passed to TCPStreamHandler for DoT/XoT")
		}
		dl := time.Unix(0, gotDeadline.Load())
		remaining := dl.Sub(before)
		if remaining <= 0 || remaining > 2*time.Second {
			t.Fatalf("lockedFrameWriter initial deadline offset = %v, want ~150ms (effectiveIdle), not 30s", remaining)
		}
	})
}

// TestAudit100_A04_XoTPoolCloseAllWaitsReadLoopAndOwnConn verifies that xotConnPool.closeAll
// shuts down and waits for readLoop termination on both pooled connections and idBusy ownConn
// connections, and that dialOne refuses new connections once the pool is closed.
func TestAudit100_A04_XoTPoolCloseAllWaitsReadLoopAndOwnConn(t *testing.T) {
	ctx := t.Context()
	tlsCfg, pin := makeSelfSignedTLS(t)
	tlsCfg.NextProtos = []string{"dot"}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	// Accept TLS connections, read requests, and hold connections open until closed by peer.
	var srvWG sync.WaitGroup
	srvWG.Go(func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			srvWG.Go(func() {
				defer func() { _ = c.Close() }()
				for {
					if _, rerr := readFramedDNS(c); rerr != nil {
						return
					}
				}
			})
		}
	})
	defer func() {
		_ = ln.Close()
		srvWG.Wait()
	}()

	tm := NewTransferManager(TransferOptions{Timeout: 10 * time.Second})
	pool := tm.xotPool
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("unexpected listener address type %T", ln.Addr())
	}
	port := tcpAddr.Port

	// Send two concurrent requests with the EXACT same DNS ID so the second hits idBusy -> ownConn.
	req := audit100BuildQuery(t, 0x4242, "a04.example.", dns.TypeSOA, false, nil, time.Now())
	ex1, err := pool.startExchange(ctx, "127.0.0.1", port, "127.0.0.1", pin, req)
	if err != nil {
		t.Fatalf("startExchange #1: %v", err)
	}
	ex2, err := pool.startExchange(ctx, "127.0.0.1", port, "127.0.0.1", pin, req)
	if err != nil {
		t.Fatalf("startExchange #2 (idBusy ownConn): %v", err)
	}
	if !ex2.ownConn || ex2.mc == ex1.mc {
		t.Fatalf("expected second exchange with colliding ID to use independent ownConn: ownConn=%v sameMC=%v", ex2.ownConn, ex2.mc == ex1.mc)
	}
	mc1, mc2 := ex1.mc, ex2.mc
	if mc1.readDone == nil || mc2.readDone == nil {
		t.Fatal("expected non-nil readDone channels on dialed xotMuxConn")
	}

	// Neither readLoop should have exited while connections are open.
	select {
	case <-mc1.readDone:
		t.Fatal("mc1.readDone closed prematurely")
	case <-mc2.readDone:
		t.Fatal("mc2.readDone closed prematurely")
	default:
	}

	// closeAll MUST shut down both pooled mc1 and ownConn mc2 AND wait until both readLoops exit!
	pool.closeAll()

	select {
	case <-mc1.readDone:
	default:
		t.Fatal("mc1.readLoop still running after pool.closeAll() returned")
	}
	select {
	case <-mc2.readDone:
	default:
		t.Fatal("ownConn mc2.readLoop still running after pool.closeAll() returned")
	}

	// Closing exchanges after closeAll is safe and idempotent.
	ex1.close()
	ex2.close()

	// dialOne after closeAll fails immediately without starting a readLoop.
	if _, derr := pool.dialOne(ctx, xotPoolKey{address: "127.0.0.1", port: port, sni: "127.0.0.1", certSHA256: pin}, false); derr == nil {
		t.Fatal("dialOne(installInPool=false) after closeAll succeeded, want error")
	}
}

// TestAudit100_A05_EDNSExpireApexAuthoritativeNoErrorOnly verifies RFC 7314 §7.3.1:
// EDNS EXPIRE is attached ONLY on authoritative NOERROR answers to apex QTYPE=SOA queries,
// and never on NXDOMAIN, NODATA, Referral (AA=0), non-SOA, or SERVFAIL (withheld zone/view).
func TestAudit100_A05_EDNSExpireApexAuthoritativeNoErrorOnly(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	zname := "a05.example."
	z := mustNameF15(t, zname)
	subA, err := dns.ParseRRset(mustNameF15(t, "sub."+zname), dns.TypeA, 300, []string{"192.0.2.1"}, z)
	if err != nil {
		t.Fatal(err)
	}
	delNS, err := dns.ParseRRset(mustNameF15(t, "delegated."+zname), dns.TypeNS, 300, []string{"ns1.other.invalid."}, z)
	if err != nil {
		t.Fatal(err)
	}
	createPrimaryZoneF15(t, st, zname, []store.EditItem{
		{Key: store.RRsetKey(z, mustNameF15(t, "sub."+zname), dns.TypeA), Value: store.Value{RRset: &subA}},
		{Key: store.RRsetKey(z, mustNameF15(t, "delegated."+zname), dns.TypeNS), Value: store.Value{RRset: &delNS}},
	}, &store.ZoneTransferConfig{
		AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"127.0.0.0/8"}}},
	})

	tm := NewTransferManager(TransferOptions{Store: st})
	t.Cleanup(tm.Close)
	resp := NewResponderWithOptions(ResponderOptions{
		Source:    st,
		Transfers: tm,
	})
	src := netip.MustParseAddr("127.0.0.1")

	ask := func(qname string, qtype dns.Type) dns.Message {
		t.Helper()
		var buf [MaxUDPSize]byte
		req := audit100BuildQuery(t, 0x5001, qname, qtype, true, nil, time.Now())
		rep := resp.Respond(buf[:], Query{Message: req, Source: src, Transport: UDP})
		var m dns.Message
		if err := m.Unpack(rep.Message); err != nil {
			t.Fatalf("unpack reply for %s %s: %v", qname, qtype, err)
		}
		return m
	}

	// 1. Authorized apex SOA +expire (exact and mixed case) -> NOERROR, AA=1, HAS EXPIRE=86400.
	for _, apexQ := range []string{zname, "A05.EXAMPLE."} {
		m := ask(apexQ, dns.TypeSOA)
		if m.Header.RCode != dns.RCodeNoError || !m.Header.Authoritative {
			t.Fatalf("%s SOA: RCode=%s AA=%v, want NOERROR AA=true", apexQ, m.Header.RCode, m.Header.Authoritative)
		}
		val, hasVal, hasExp, err := m.EDNS.Options.FirstExpire()
		if err != nil || !hasExp || !hasVal || val != 86400 {
			t.Fatalf("%s SOA +expire = (%d, %v, %v, %v), want (86400, true, true, nil)", apexQ, val, hasVal, hasExp, err)
		}
	}

	// 2. NODATA: sub.a05.example. SOA +expire -> NOERROR, AA=1, NO EXPIRE.
	mNoData := ask("sub."+zname, dns.TypeSOA)
	if mNoData.Header.RCode != dns.RCodeNoError || !mNoData.Header.Authoritative {
		t.Fatalf("sub SOA: RCode=%s AA=%v", mNoData.Header.RCode, mNoData.Header.Authoritative)
	}
	if _, _, hasExp, _ := mNoData.EDNS.Options.FirstExpire(); hasExp {
		t.Fatal("NODATA sub.a05.example. SOA unexpectedly returned EDNS EXPIRE")
	}

	// 3. NXDOMAIN: missing.a05.example. SOA +expire -> NXDOMAIN, AA=1, NO EXPIRE.
	mNX := ask("missing."+zname, dns.TypeSOA)
	if mNX.Header.RCode != dns.RCodeNXDomain {
		t.Fatalf("missing SOA: RCode=%s, want NXDOMAIN", mNX.Header.RCode)
	}
	if _, _, hasExp, _ := mNX.EDNS.Options.FirstExpire(); hasExp {
		t.Fatal("NXDOMAIN missing.a05.example. SOA unexpectedly returned EDNS EXPIRE")
	}

	// 4. Referral: delegated.a05.example. SOA +expire -> NOERROR, AA=0, NO EXPIRE.
	mRef := ask("delegated."+zname, dns.TypeSOA)
	if mRef.Header.RCode != dns.RCodeNoError || mRef.Header.Authoritative {
		t.Fatalf("delegated SOA: RCode=%s AA=%v, want NOERROR AA=false", mRef.Header.RCode, mRef.Header.Authoritative)
	}
	if _, _, hasExp, _ := mRef.EDNS.Options.FirstExpire(); hasExp {
		t.Fatal("Referral delegated.a05.example. SOA unexpectedly returned EDNS EXPIRE")
	}

	// 5. Non-SOA at apex: a05.example. A +expire -> NO EXPIRE.
	mNonSOA := ask(zname, dns.TypeA)
	if _, _, hasExp, _ := mNonSOA.EDNS.Options.FirstExpire(); hasExp {
		t.Fatal("apex A query unexpectedly returned EDNS EXPIRE")
	}

	// 6. Withheld zone -> SERVFAIL, NO EXPIRE.
	defZ, _ := st.ZoneViews(z)
	withheldZ := defZ.With(withheld{})
	staticResp := NewResponderWithOptions(ResponderOptions{
		Source:    f17StaticSource{z: dns.NewZones([]*dns.Zone{withheldZ})},
		Transfers: tm,
	})
	var wbuf [MaxUDPSize]byte
	wReq := audit100BuildQuery(t, 0x5002, zname, dns.TypeSOA, true, nil, time.Now())
	wRep := staticResp.Respond(wbuf[:], Query{Message: wReq, Source: src, Transport: UDP})
	var wMsg dns.Message
	if err := wMsg.Unpack(wRep.Message); err != nil {
		t.Fatal(err)
	}
	if wMsg.Header.RCode != dns.RCodeServFail {
		t.Fatalf("withheld apex SOA RCode = %s, want SERVFAIL", wMsg.Header.RCode)
	}
	if _, _, hasExp, _ := wMsg.EDNS.Options.FirstExpire(); hasExp {
		t.Fatal("withheld SERVFAIL apex SOA unexpectedly returned EDNS EXPIRE")
	}

	// 7. View with nil served zone -> SERVFAIL, NO EXPIRE.
	viewData, err := json.Marshal(store.ViewData{Priority: 10, Networks: []string{"127.0.0.0/8"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.ZoneViewKey(z, "broken"), Value: store.Value{Data: viewData}}},
	}); err != nil {
		t.Fatal(err)
	}
	brokenResp := NewResponderWithOptions(ResponderOptions{
		Source:    brokenNilZoneViewSource{Store: st, zone: z},
		Transfers: tm,
	})
	vRep := brokenResp.Respond(wbuf[:], Query{Message: wReq, Source: src, Transport: UDP})
	var vMsg dns.Message
	if err := vMsg.Unpack(vRep.Message); err != nil {
		t.Fatal(err)
	}
	if vMsg.Header.RCode != dns.RCodeServFail {
		t.Fatalf("broken view apex SOA RCode = %s, want SERVFAIL", vMsg.Header.RCode)
	}
	if _, _, hasExp, _ := vMsg.EDNS.Options.FirstExpire(); hasExp {
		t.Fatal("broken view SERVFAIL apex SOA unexpectedly returned EDNS EXPIRE")
	}
}

type audit100CaptureDatagrams struct {
	mu      sync.Mutex
	written []netip.AddrPort
	done    chan struct{}
	once    sync.Once
}

func (c *audit100CaptureDatagrams) ReadMsgUDPAddrPort(_, _ []byte) (int, int, int, netip.AddrPort, error) {
	return 0, 0, 0, netip.AddrPort{}, io.EOF
}

func (c *audit100CaptureDatagrams) WriteMsgUDPAddrPort(_, _ []byte, addr netip.AddrPort) (int, int, error) {
	c.mu.Lock()
	c.written = append(c.written, addr)
	c.mu.Unlock()
	c.once.Do(func() { close(c.done) })
	return 12, 0, nil
}

// TestAudit100_A07_UDPUpdateProxyProtocolPreservesClientPort verifies that UDP DNS UPDATE
// messages behind PROXY Protocol v2 preserve the real client port (not the proxy peer port)
// in QueryLogEvent and DebugEvent across both readUDP and runUDPBatchLoop, while still sending
// the UDP reply back to the proxy peer address/port.
func TestAudit100_A07_UDPUpdateProxyProtocolPreservesClientPort(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	createPrimaryZoneF15(t, st, "proxy-a07.example.", nil, nil)

	var logMu sync.Mutex
	var qlogs []QueryLogEvent
	var dlogs []DebugEvent
	qlogCh := make(chan QueryLogEvent, 8)
	dlogCh := make(chan DebugEvent, 8)

	resp := NewResponderWithOptions(ResponderOptions{
		Source:          st,
		QueryLogEnabled: true,
		DebugEnabled:    true,
		OnQueryLog: func(ev QueryLogEvent) {
			logMu.Lock()
			qlogs = append(qlogs, ev)
			logMu.Unlock()
			qlogCh <- ev
		},
		OnDebug: func(ev DebugEvent) {
			logMu.Lock()
			dlogs = append(dlogs, ev)
			logMu.Unlock()
			dlogCh <- ev
		},
	})

	// 1. Live UDP Listener (readUDP) behind trusted PROXY Protocol v2.
	ln, err := listenEphemeralRetry(ctx, Options{
		Address:       "127.0.0.1:0",
		Handler:       resp.Respond,
		ProxyProtocol: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Shutdown(context.Background()) })

	const wantClientPort uint16 = 44556
	wantClientIP := netip.MustParseAddr("198.51.100.77")
	updPayload := audit100BuildSignedUpdate(t, 0x7001, "proxy-a07.example.", "host.proxy-a07.example.", "192.0.2.10", nil, time.Now())
	v2Hdr := buildProxyV2IPv4([4]byte{198, 51, 100, 77}, wantClientPort, [4]byte{127, 0, 0, 1}, ln.Addrs()[0].Port(), true)
	pkt := make([]byte, 0, len(v2Hdr)+len(updPayload))
	pkt = append(pkt, v2Hdr...)
	pkt = append(pkt, updPayload...)

	proxyConn, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}, net.UDPAddrFromAddrPort(ln.Addrs()[0]))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proxyConn.Close() }()
	proxyAddr, ok := proxyConn.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatalf("unexpected proxy local addr type %T", proxyConn.LocalAddr())
	}
	proxyPort := proxyAddr.AddrPort().Port()
	if proxyPort == wantClientPort {
		t.Fatalf("unexpected collision between ephemeral proxyPort and wantClientPort (%d)", proxyPort)
	}

	_ = proxyConn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := proxyConn.Write(pkt); err != nil {
		t.Fatal(err)
	}
	var replyBuf [MaxUDPSize]byte
	n, err := proxyConn.Read(replyBuf[:])
	if err != nil {
		t.Fatalf("expected UDP UPDATE reply back at proxy peer: %v", err)
	}
	var parsed dns.Message
	if err := parsed.Unpack(replyBuf[:n]); err != nil || parsed.Header.RCode != dns.RCodeRefused {
		t.Fatalf("UDP UPDATE reply: err=%v rcode=%s, want REFUSED (unsigned)", err, parsed.Header.RCode)
	}

	select {
	case ev := <-qlogCh:
		if ev.Source != wantClientIP || ev.Port != wantClientPort {
			t.Fatalf("readUDP QueryLogEvent = (%s:%d), want (%s:%d) [proxyPort=%d]", ev.Source, ev.Port, wantClientIP, wantClientPort, proxyPort)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for readUDP QueryLogEvent")
	}
	select {
	case ev := <-dlogCh:
		if ev.Source != wantClientIP || ev.Port != wantClientPort {
			t.Fatalf("readUDP DebugEvent = (%s:%d), want (%s:%d) [proxyPort=%d]", ev.Source, ev.Port, wantClientIP, wantClientPort, proxyPort)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for readUDP DebugEvent")
	}

	// 2. Batch UDP loop (runUDPBatchLoop, Linux recvmmsg/sendmmsg path) behind PROXY Protocol v2.
	const wantBatchPort uint16 = 44777
	wantBatchIP := netip.MustParseAddr("198.51.100.88")
	proxyPeer := netip.MustParseAddrPort("127.0.0.1:55555")
	batchPkt := append(buildProxyV2IPv4([4]byte{198, 51, 100, 88}, wantBatchPort, [4]byte{127, 0, 0, 1}, 53, true), updPayload...)

	capUDP := &audit100CaptureDatagrams{done: make(chan struct{})}
	mc := &mockBatchConn{
		batches: [][]mockBatchPkt{{{addr: proxyPeer, payload: batchPkt}}},
		done:    make(chan struct{}),
	}
	tun := defaultTuning()
	batchL := &Listener{
		handler:    resp.Respond,
		tuning:     tun,
		limiter:    newLimiter(0, 0, nil, tun.now),
		updateGate: newUpdateQueueGate(tun.updateQueuePerSource),
		updates:    make(chan updateJob, 4),
		closing:    make(chan struct{}),
	}
	batchL.SetProxyProtocol([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})
	wTCP := batchL.newTally(TCP)
	wDoT := batchL.newTally(DoT)
	wUDP := batchL.newTally(UDP)
	wDoQ := batchL.newTally(DoQ)
	rUDP := batchL.newTally(UDP)
	batchL.workers.Go(func() {
		batchL.workUpdates(wTCP, wDoT, wUDP, wDoQ)
	})

	batchDone := make(chan struct{})
	go func() {
		defer close(batchDone)
		batchL.runUDPBatchLoop(capUDP, mc, rUDP, 4)
	}()

	select {
	case <-capUDP.done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for batch UDP UPDATE reply")
	}
	close(batchL.closing)
	close(mc.done)
	<-batchDone
	close(batchL.updates)
	batchL.workers.Wait()

	capUDP.mu.Lock()
	if len(capUDP.written) != 1 || capUDP.written[0] != proxyPeer {
		t.Fatalf("batch UDP reply destinations = %v, want [%v]", capUDP.written, proxyPeer)
	}
	capUDP.mu.Unlock()

	select {
	case ev := <-qlogCh:
		if ev.Source != wantBatchIP || ev.Port != wantBatchPort {
			t.Fatalf("batch QueryLogEvent = (%s:%d), want (%s:%d)", ev.Source, ev.Port, wantBatchIP, wantBatchPort)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for batch QueryLogEvent")
	}
	select {
	case ev := <-dlogCh:
		if ev.Source != wantBatchIP || ev.Port != wantBatchPort {
			t.Fatalf("batch DebugEvent = (%s:%d), want (%s:%d)", ev.Source, ev.Port, wantBatchIP, wantBatchPort)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for batch DebugEvent")
	}
}

// TestAudit100_A08_NamedViewEditTriggersAutoNotify verifies that editing exclusively a named
// view referenced in allow_transfer triggers automatic debounced DNS NOTIFY to also_notify
// (both via live watchStore and scanAllZonesForChanges), while startup and edits to unexposed
// views do not emit spurious NOTIFY messages.
func TestAudit100_A08_NamedViewEditTriggersAutoNotify(t *testing.T) {
	ctx := t.Context()

	// Start a mock UDP NOTIFY receiver that echoes NOERROR and reports notified zones.
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	notifyAddr, ok := pc.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatalf("unexpected notify local addr type %T", pc.LocalAddr())
	}
	notifyPort := notifyAddr.Port

	notifiedCh := make(chan string, 16)
	go func() {
		var buf [4096]byte
		var rbuf [4096]byte
		for {
			n, raddr, rerr := pc.ReadFromUDP(buf[:])
			if rerr != nil {
				return
			}
			var req dns.Message
			if req.Unpack(buf[:n]) != nil || req.Header.Opcode != dns.OpcodeNotify || !req.HasQuestion {
				continue
			}
			var b dns.Builder
			b.Reset(rbuf[:], dns.Header{
				ID:            req.Header.ID,
				Response:      true,
				Opcode:        dns.OpcodeNotify,
				Authoritative: true,
				RCode:         dns.RCodeNoError,
			})
			_ = b.AddQuestion(req.Question)
			if wire, werr := b.Finish(); werr == nil {
				_, _ = pc.WriteToUDP(wire, raddr)
			}
			notifiedCh <- plainName(req.Question.Name.Lower())
		}
	}()

	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	zname := "views-a08.example."
	z := mustNameF15(t, zname)
	createPrimaryZoneF15(t, st, zname, nil, &store.ZoneTransferConfig{
		AllowTransfer: []store.TransferACLRule{{
			CIDRs: []string{"127.0.0.0/8"},
			View:  "internal",
		}},
		AlsoNotify: []store.NotifyTarget{{
			Address:   "127.0.0.1",
			Port:      notifyPort,
			Transport: "udp",
		}},
	})

	encView := func(v store.ViewData) json.RawMessage {
		raw, merr := json.Marshal(v)
		if merr != nil {
			t.Fatal(merr)
		}
		return raw
	}
	appName := mustNameF15(t, "app."+zname)
	intA1, err := dns.ParseRRset(appName, dns.TypeA, 300, []string{"10.0.0.1"}, z)
	if err != nil {
		t.Fatal(err)
	}
	unexpA1, err := dns.ParseRRset(appName, dns.TypeA, 300, []string{"10.0.1.1"}, z)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: store.ZoneViewKey(z, "internal"), Value: store.Value{Data: encView(store.ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}})}},
			{Key: store.RRsetViewKey(z, "internal", appName, dns.TypeA), Value: store.Value{RRset: &intA1}},
			{Key: store.ZoneViewKey(z, "unexposed"), Value: store.Value{Data: encView(store.ViewData{Priority: 20, Networks: []string{"10.1.0.0/16"}})}},
			{Key: store.RRsetViewKey(z, "unexposed", appName, dns.TypeA), Value: store.Value{RRset: &unexpA1}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	tm := NewTransferManager(TransferOptions{
		Store:          st,
		Timeout:        2 * time.Second,
		NotifyDebounce: 25 * time.Millisecond,
		NotifyBackoff:  []time.Duration{20 * time.Millisecond},
	})
	runCtx, cancel := context.WithCancel(ctx)
	tm.Start(runCtx)
	t.Cleanup(func() {
		cancel()
		tm.Close()
	})

	// 1. Startup must not spam NOTIFY for unchanged views.
	select {
	case got := <-notifiedCh:
		t.Fatalf("unexpected startup NOTIFY for %q", got)
	case <-time.After(100 * time.Millisecond):
	}

	// 2. Editing an unexposed named view (not referenced in allow_transfer) must NOT trigger NOTIFY.
	unexpItem, err := st.Item(ctx, store.RRsetViewKey(z, "unexposed", appName, dns.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	unexpA2, err := dns.ParseRRset(appName, dns.TypeA, 300, []string{"10.0.1.2"}, z)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{
			Key:   store.RRsetViewKey(z, "unexposed", appName, dns.TypeA),
			Base:  unexpItem.Version,
			Value: store.Value{RRset: &unexpA2},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-notifiedCh:
		t.Fatalf("unexpected NOTIFY for edit in unexposed view: %q", got)
	case <-time.After(100 * time.Millisecond):
	}

	// 3. Editing ONLY the exposed "internal" named view MUST trigger automatic NOTIFY even though
	//    the default view serial did not change.
	defSerialBefore := st.ZoneSerial(z)
	intItem, err := st.Item(ctx, store.RRsetViewKey(z, "internal", appName, dns.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	intA2, err := dns.ParseRRset(appName, dns.TypeA, 300, []string{"10.0.0.2"}, z)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{
			Key:   store.RRsetViewKey(z, "internal", appName, dns.TypeA),
			Base:  intItem.Version,
			Value: store.Value{RRset: &intA2},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	if got := st.ZoneSerial(z); got != defSerialBefore {
		t.Fatalf("default view serial unexpectedly changed from %d to %d on view-only edit", defSerialBefore, got)
	}
	select {
	case got := <-notifiedCh:
		if got != "views-a08.example" {
			t.Fatalf("NOTIFY zone = %q, want views-a08.example", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for automatic NOTIFY after exclusive named-view edit")
	}

	// 4. scanAllZonesForChanges (missed subscription fallback) also triggers NOTIFY on view edit.
	intItem2, err := st.Item(ctx, store.RRsetViewKey(z, "internal", appName, dns.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	intA3, err := dns.ParseRRset(appName, dns.TypeA, 300, []string{"10.0.0.3"}, z)
	if err != nil {
		t.Fatal(err)
	}
	tm2 := NewTransferManager(TransferOptions{
		Store:          st,
		Timeout:        2 * time.Second,
		NotifyDebounce: 25 * time.Millisecond,
		NotifyBackoff:  []time.Duration{20 * time.Millisecond},
	})
	t.Cleanup(tm2.Close)
	// Seed tm2 with current state before the edit.
	tm2.mu.Lock()
	zKey := plainName(z)
	tm2.lastNotified[zKey] = st.ZoneSerial(z)
	for vName, vSt := range tm2.transferViewStates(z, &store.ZoneTransferConfig{
		AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"127.0.0.0/8"}, View: "internal"}},
	}) {
		tm2.lastNotifiedViews[notifyViewKey{zone: zKey, view: vName}] = vSt
	}
	tm2.mu.Unlock()

	// Drain any pending notifications from tm1 after editing view again (stop tm1 first).
	cancel()
	tm.Close()
	for len(notifiedCh) > 0 {
		<-notifiedCh
	}

	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{
			Key:   store.RRsetViewKey(z, "internal", appName, dns.TypeA),
			Base:  intItem2.Version,
			Value: store.Value{RRset: &intA3},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	tm2.scanAllZonesForChanges(ctx)
	select {
	case got := <-notifiedCh:
		if got != "views-a08.example" {
			t.Fatalf("scanAllZonesForChanges NOTIFY zone = %q, want views-a08.example", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for NOTIFY via scanAllZonesForChanges after named-view edit")
	}
}

// TestAudit103_A2L1_SecondaryExpectedKindGuards verifies that all 5 state/snapshot writes in
// syncSecondaryZone and promoteSecondarySnapshot set ExpectedKind = zi.Kind so concurrent swaps
// between standalone secondary, catalog-owned secondary, and secondary_catalog fail closed with
// store.ErrStaleSecondary.
func TestAudit103_A2L1_SecondaryExpectedKindGuards(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	z := mustNameF15(t, "swap-a2l1.example.")
	// Current zone in store is catalog-owned secondary ("cat.example" / "uid1").
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{
			Key: store.ZoneKey(z),
			Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{
				Kind: store.ZoneKindSecondary,
				Transfer: &store.ZoneTransferConfig{
					Primaries:    []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: 1, Transport: "tcp"}},
					OwnerCatalog: "cat.example",
					CatalogUID:   "uid1",
				},
			})},
		}},
	}); err != nil {
		t.Fatal(err)
	}

	soaRec, err := dns.ParseRRset(z, dns.TypeSOA, 3600, []string{"ns1.swap-a2l1.example. admin.swap-a2l1.example. 10 3600 600 86400 300"}, z)
	if err != nil {
		t.Fatal(err)
	}
	nsRec, err := dns.ParseRRset(z, dns.TypeNS, 3600, []string{"ns1.swap-a2l1.example."}, z)
	if err != nil {
		t.Fatal(err)
	}
	sets := []dns.RRset{soaRec, nsRec}
	soaVal := dns.SOA{Serial: 10, Refresh: 3600, Retry: 600, Expire: 86400, Minimum: 300}
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

	// Seed valid catalog-owned active state so we can confirm stale writes never mutate it.
	seedSt := store.SecondaryState{
		Zone:         z,
		Serial:       10,
		State:        "active",
		LastRefresh:  now,
		LastAttempt:  now,
		NextRefresh:  now.Add(time.Hour),
		ExpireAt:     now.Add(24 * time.Hour),
		OwnerCatalog: "cat.example",
		CatalogUID:   "uid1",
		ExpectedKind: store.ZoneKindSecondary,
	}
	if err := st.SaveSecondaryZone(ctx, seedSt, sets); err != nil {
		t.Fatalf("seed SaveSecondaryZone: %v", err)
	}

	tm := NewTransferManager(TransferOptions{Store: st, Timeout: 200 * time.Millisecond, Now: func() time.Time { return now }})
	t.Cleanup(tm.Close)

	// Stale standalone ZoneInfo (empty OwnerCatalog/CatalogUID) racing against catalog-owned secondary.
	staleStandalone := store.ZoneInfo{
		Zone: z,
		Kind: store.ZoneKindSecondary,
		Transfer: &store.ZoneTransferConfig{
			Primaries: []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: 1, Transport: "tcp"}},
		},
	}

	// 1. promoteSecondarySnapshot success path (nextSt) -> ErrStaleSecondary.
	if err := tm.promoteSecondarySnapshot(ctx, staleStandalone, seedSt, sets, soaVal, 0, false, "tcp", "axfr"); !errors.Is(err, store.ErrStaleSecondary) {
		t.Fatalf("promoteSecondarySnapshot(nextSt stale standalone) = %v, want ErrStaleSecondary", err)
	}

	// 2. promoteSecondarySnapshot ZONEMD enforce error path (errSt) -> ErrStaleSecondary.
	staleEnforce := staleStandalone
	staleEnforce.Transfer = &store.ZoneTransferConfig{ZoneMDValidation: "enforce"}
	if err := tm.promoteSecondarySnapshot(ctx, staleEnforce, seedSt, sets, soaVal, 0, false, "tcp", "axfr"); !errors.Is(err, store.ErrStaleSecondary) {
		t.Fatalf("promoteSecondarySnapshot(errSt enforce) = %v, want ErrStaleSecondary", err)
	}

	// 3. promoteSecondarySnapshot unknown ZONEMD mode error path (errSt) -> ErrStaleSecondary.
	staleUnknownMode := staleStandalone
	staleUnknownMode.Transfer = &store.ZoneTransferConfig{ZoneMDValidation: "future_mode"}
	if err := tm.promoteSecondarySnapshot(ctx, staleUnknownMode, seedSt, sets, soaVal, 0, false, "tcp", "axfr"); !errors.Is(err, store.ErrStaleSecondary) {
		t.Fatalf("promoteSecondarySnapshot(errSt unknown mode) = %v, want ErrStaleSecondary", err)
	}

	// 4. syncSecondaryZone failSt path (unreachable primary) must NOT overwrite catalog-owned state!
	var capturedFail store.SecondaryState
	origSaveOnly := tm.saveSecondaryStateOnlyFn
	tm.saveSecondaryStateOnlyFn = func(c context.Context, stArg store.SecondaryState) error {
		capturedFail = stArg
		return st.SaveSecondaryStateOnly(c, stArg)
	}
	_ = tm.syncSecondaryZone(ctx, staleStandalone, true)
	tm.saveSecondaryStateOnlyFn = origSaveOnly
	if capturedFail.ExpectedKind != store.ZoneKindSecondary {
		t.Fatalf("syncSecondaryZone failSt.ExpectedKind = %q, want %q", capturedFail.ExpectedKind, store.ZoneKindSecondary)
	}
	curAfterFail, ok, err := st.SecondaryState(ctx, z)
	if err != nil || !ok || curAfterFail.LastError != "" || curAfterFail.OwnerCatalog != "cat.example" {
		t.Fatalf("stale failSt corrupted catalog-owned state: ok=%v err=%v st=%+v", ok, err, curAfterFail)
	}

	// 5. syncSecondaryZone up-to-date refresh path (next) with mismatched kind (secondary_catalog vs secondary)
	//    returns ErrStaleSecondary. Spin up a tiny TCP SOA responder returning serial 10.
	var lc net.ListenConfig
	soaLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = soaLn.Close() }()
	go func() {
		for {
			c, aerr := soaLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				reqWire, rerr := readFramedDNS(conn)
				if rerr != nil {
					return
				}
				var req dns.Message
				if uerr := req.Unpack(reqWire); uerr != nil {
					return
				}
				var buf [1024]byte
				var b dns.Builder
				b.Reset(buf[:], dns.Header{ID: req.Header.ID, Response: true, Authoritative: true})
				_ = b.AddQuestion(req.Question)
				_ = soaRec.AddTo(&b, dns.SectionAnswer)
				if respWire, ferr := b.Finish(); ferr == nil {
					_ = writeFramedDNS(conn, respWire)
				}
			}(c)
		}
	}()
	soaAddr, ok := soaLn.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("unexpected listener address type %T", soaLn.Addr())
	}
	tcpPort := soaAddr.Port
	staleWrongKind := store.ZoneInfo{
		Zone: z,
		Kind: store.ZoneKindSecondaryCatalog,
		Transfer: &store.ZoneTransferConfig{
			Primaries:    []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: tcpPort, Transport: "tcp"}},
			OwnerCatalog: "cat.example",
			CatalogUID:   "uid1",
		},
	}
	if err := tm.syncSecondaryZone(ctx, staleWrongKind, false); !errors.Is(err, store.ErrStaleSecondary) {
		t.Fatalf("syncSecondaryZone(next wrong ExpectedKind) = %v, want ErrStaleSecondary", err)
	}
}

// TestAudit103_A2L2_ExpiredSecondaryTransferRefused verifies that resolveTransferZone,
// HandleUDPTransfer (UDP IXFR), and HandleStreamTransfer (TCP AXFR/IXFR) refuse transfers for
// expired secondary zones with SERVFAIL + EDEExpired, both when State == "expired" and when
// State == "active" past ExpireAt (before the periodic expiration tick runs).
func TestAudit103_A2L2_ExpiredSecondaryTransferRefused(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	zname := "sec-exp-a2l2.example."
	z := mustNameF15(t, zname)
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{
			Key: store.ZoneKey(z),
			Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{
				Kind: store.ZoneKindSecondary,
				Transfer: &store.ZoneTransferConfig{
					Primaries:     []store.PrimaryEndpoint{{Address: "192.0.2.1", Port: 53, Transport: "tcp"}},
					AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"127.0.0.0/8"}}},
				},
			})},
		}},
	}); err != nil {
		t.Fatal(err)
	}

	soaRec, err := dns.ParseRRset(z, dns.TypeSOA, 3600, []string{"ns1.sec-exp-a2l2.example. admin.sec-exp-a2l2.example. 42 3600 600 86400 300"}, z)
	if err != nil {
		t.Fatal(err)
	}
	nsRec, err := dns.ParseRRset(z, dns.TypeNS, 3600, []string{"ns1.sec-exp-a2l2.example."}, z)
	if err != nil {
		t.Fatal(err)
	}

	baseTime := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	curNow := baseTime
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}

	if err := st.SaveSecondaryZone(ctx, store.SecondaryState{
		Zone:         z,
		Serial:       42,
		State:        "active",
		LastRefresh:  baseTime,
		LastAttempt:  baseTime,
		NextRefresh:  baseTime.Add(time.Hour),
		ExpireAt:     baseTime.Add(2 * time.Hour),
		ExpectedKind: store.ZoneKindSecondary,
	}, []dns.RRset{soaRec, nsRec}); err != nil {
		t.Fatal(err)
	}

	tm := NewTransferManager(TransferOptions{Store: st, Timeout: 2 * time.Second, Now: nowFn})
	t.Cleanup(tm.Close)
	resp := NewResponderWithOptions(ResponderOptions{
		Source:    st,
		Transfers: tm,
		Now:       nowFn,
	})
	src := netip.MustParseAddr("127.0.0.1")

	assertExpiredRefused := func(label string) {
		t.Helper()
		if gotZ, ede := tm.resolveTransferZone(z, ""); gotZ != nil || ede != dns.EDEExpired {
			t.Fatalf("%s: resolveTransferZone = (%v, %d), want (nil, EDEExpired=%d)", label, gotZ, ede, dns.EDEExpired)
		}
		// Stream AXFR and IXFR return SERVFAIL + EDEExpired.
		for _, qt := range []dns.Type{dns.TypeAXFR, dns.TypeIXFR} {
			var out bytes.Buffer
			req := audit100BuildQuery(t, 0x5101, zname, qt, false, nil, nowFn())
			tm.HandleStreamTransfer(ctx, &out, req, src, TCP)
			frame, rerr := readFramedDNS(&out)
			if rerr != nil {
				t.Fatalf("%s stream %s readFramedDNS: %v", label, qt, rerr)
			}
			var msg dns.Message
			if uerr := msg.Unpack(frame); uerr != nil {
				t.Fatal(uerr)
			}
			edeCode, hasEDE := firstEDECode(msg)
			if msg.Header.RCode != dns.RCodeServFail || !hasEDE || edeCode != dns.EDEExpired {
				t.Fatalf("%s stream %s: rcode=%s hasEDE=%v ede=%d, want SERVFAIL + EDEExpired(%d)",
					label, qt, msg.Header.RCode, hasEDE, edeCode, dns.EDEExpired)
			}
		}
		// UDP IXFR returns SERVFAIL + EDEExpired.
		var buf [MaxUDPSize]byte
		udpReq := audit100BuildQuery(t, 0x5102, zname, dns.TypeIXFR, false, nil, nowFn())
		rep := resp.respondContext(ctx, buf[:], Query{Message: udpReq, Source: src, Transport: UDP})
		var udpMsg dns.Message
		if uerr := udpMsg.Unpack(rep.Message); uerr != nil {
			t.Fatal(uerr)
		}
		edeCode, hasEDE := firstEDECode(udpMsg)
		if rep.RCode != dns.RCodeServFail || !hasEDE || edeCode != dns.EDEExpired {
			t.Fatalf("%s UDP IXFR: rcode=%s hasEDE=%v ede=%d, want SERVFAIL + EDEExpired(%d)",
				label, rep.RCode, hasEDE, edeCode, dns.EDEExpired)
		}
	}

	// 0. While active and before ExpireAt, AXFR succeeds.
	{
		var out bytes.Buffer
		req := audit100BuildQuery(t, 0x5100, zname, dns.TypeAXFR, false, nil, nowFn())
		tm.HandleStreamTransfer(ctx, &out, req, src, TCP)
		frame, err := readFramedDNS(&out)
		if err != nil {
			t.Fatalf("active AXFR readFramedDNS: %v", err)
		}
		var msg dns.Message
		if err := msg.Unpack(frame); err != nil {
			t.Fatal(err)
		}
		if msg.Header.RCode != dns.RCodeNoError {
			t.Fatalf("active AXFR rcode = %s, want NOERROR", msg.Header.RCode)
		}
	}

	// 1. Advance clock past ExpireAt while State is still "active" (before periodic tick).
	clockMu.Lock()
	curNow = baseTime.Add(3 * time.Hour)
	clockMu.Unlock()
	assertExpiredRefused("clock-expired-active")

	// 2. Persist explicit State == "expired".
	if err := st.SaveSecondaryStateOnly(ctx, store.SecondaryState{
		Zone:         z,
		Serial:       42,
		State:        "expired",
		ExpireAt:     baseTime.Add(2 * time.Hour),
		ExpectedKind: store.ZoneKindSecondary,
	}); err != nil {
		t.Fatal(err)
	}
	assertExpiredRefused("persisted-expired")
}

func firstEDECode(msg dns.Message) (uint16, bool) {
	if !msg.HasEDNS {
		return 0, false
	}
	for opt, ok := msg.EDNS.Options, true; ok && len(opt) >= 4; {
		code := uint16(opt[0])<<8 | uint16(opt[1])
		l := int(uint16(opt[2])<<8 | uint16(opt[3]))
		if 4+l > len(opt) {
			break
		}
		if code == 15 && l >= 2 {
			return uint16(opt[4])<<8 | uint16(opt[5]), true
		}
		opt = opt[4+l:]
	}
	return 0, false
}

// TestAudit103_A2L3_DNAMEYXDomainEmitsPendingWildcardProof verifies that when a wildcard CNAME
// chains into a DNAME whose synthesized CNAME exceeds 255 bytes (YXDOMAIN), a DO=1 response
// emits the pending NSEC/NSEC3 wildcard-expansion proof via finishAliases().
func TestAudit103_A2L3_DNAMEYXDomainEmitsPendingWildcardProof(t *testing.T) {
	for _, tc := range []struct {
		name      string
		denial    store.Denial
		proofType dns.Type
	}{
		{"NSEC", store.DenialNSEC, dns.TypeNSEC},
		{"NSEC3", store.DenialNSEC3, dns.TypeNSEC3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			st, err := store.Open(ctx, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			signer := NewSigner(SignerOptions{Store: st})
			if err := signer.Start(ctx); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = signer.Shutdown(context.WithoutCancel(ctx)) })

			z := mustNameF15(t, "yx.example.")
			soaRR, err := dns.ParseRRset(z, dns.TypeSOA, 3600, []string{"ns1.yx.example. admin.yx.example. 1 3600 600 86400 300"}, z)
			if err != nil {
				t.Fatal(err)
			}
			nsRR, err := dns.ParseRRset(z, dns.TypeNS, 3600, []string{"ns1.yx.example."}, z)
			if err != nil {
				t.Fatal(err)
			}
			// Wildcard CNAME targets a long name under dname.yx.example. (~106 bytes) whose
			// substitution by the ~190-byte DNAME target exceeds 255 bytes -> YXDOMAIN!
			wildName := mustNameF15(t, "*.wild.yx.example.")
			longPrefix := strings.Repeat("p", 50) + "." + strings.Repeat("q", 50) + ".dname.yx.example."
			wildCNAME, err := dns.ParseRRset(wildName, dns.TypeCNAME, 300, []string{longPrefix}, z)
			if err != nil {
				t.Fatal(err)
			}
			dnameOwner := mustNameF15(t, "dname.yx.example.")
			longTarget := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + ".yx.example."
			dnameRR, err := dns.ParseRRset(dnameOwner, dns.TypeDNAME, 300, []string{longTarget}, z)
			if err != nil {
				t.Fatal(err)
			}

			if _, err := st.Commit(ctx, store.Edit{
				Author: "admin", Source: store.SourceAPI,
				Items: []store.EditItem{
					{Key: store.ZoneKey(z), Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{})}},
					{Key: store.RRsetKey(z, z, dns.TypeSOA), Value: store.Value{RRset: &soaRR}},
					{Key: store.RRsetKey(z, z, dns.TypeNS), Value: store.Value{RRset: &nsRR}},
					{Key: store.RRsetKey(z, wildName, dns.TypeCNAME), Value: store.Value{RRset: &wildCNAME}},
					{Key: store.RRsetKey(z, dnameOwner, dns.TypeDNAME), Value: store.Value{RRset: &dnameRR}},
				},
			}); err != nil {
				t.Fatal(err)
			}

			key, err := dnssec.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			dState, err := st.DNSSEC(store.ZoneKey(z))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := signer.Change(ctx, store.DNSSECChange{
				Author: "admin", Source: store.SourceAPI, Zone: store.ZoneKey(z), Base: dState.Version,
				Action: store.EnableDNSSEC, Denial: tc.denial,
				NewKey: store.NewDNSSECKey{Algorithm: 13, PublicKey: key.Public().AppendData(nil), Private: store.Private(key.Secret())},
			}); err != nil {
				t.Fatalf("enable DNSSEC (%s): %v", tc.name, err)
			}

			resp := NewResponderWithOptions(ResponderOptions{Source: st})
			var qbuf [512]byte
			var qb dns.Builder
			qb.Reset(qbuf[:], dns.Header{ID: 0x6101, Opcode: dns.OpcodeQuery})
			if err := qb.SetEDNS(dns.EDNS{UDPSize: 4096, DO: true}); err != nil {
				t.Fatal(err)
			}
			if err := qb.AddQuestion(dns.Question{Name: mustNameF15(t, "hit.wild.yx.example."), Type: dns.TypeA, Class: dns.ClassIN}); err != nil {
				t.Fatal(err)
			}
			qwire, err := qb.Finish()
			if err != nil {
				t.Fatal(err)
			}

			var rbuf [4096]byte
			rep := resp.Respond(rbuf[:], Query{Message: qwire, Source: netip.MustParseAddr("192.0.2.1"), Transport: TCP})
			if rep.RCode != dns.RCodeYXDomain {
				t.Fatalf("%s: RCode = %s, want YXDOMAIN", tc.name, rep.RCode)
			}
			var msg dns.Message
			if err := msg.Unpack(rep.Message); err != nil {
				t.Fatal(err)
			}
			hasCNAME, hasDNAME := false, false
			for rec := range msg.Records(dns.SectionAnswer) {
				if rec.Type == dns.TypeCNAME {
					hasCNAME = true
				}
				if rec.Type == dns.TypeDNAME {
					hasDNAME = true
				}
			}
			if !hasCNAME || !hasDNAME {
				t.Fatalf("%s: answer missing expected CNAME/DNAME (cname=%v dname=%v)", tc.name, hasCNAME, hasDNAME)
			}
			hasProof, hasProofSig := false, false
			for rec := range msg.Records(dns.SectionAuthority) {
				if rec.Type == tc.proofType {
					hasProof = true
				}
				if rec.Type == dns.TypeRRSIG {
					hasProofSig = true
				}
			}
			if !hasProof || !hasProofSig {
				t.Fatalf("%s: YXDOMAIN DO=1 response missing pending wildcard expansion proof in authority (proof=%v sig=%v)",
					tc.name, hasProof, hasProofSig)
			}
		})
	}
}

func TestAudit105A3L3StreamTransferMalformedEDNSExpireFormErr(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 27, 14, 0, 0, 0, time.UTC)

	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	zname := "xfr-expire-formerr.example."
	z := mustNameF15(t, zname)
	items := []store.EditItem{{
		Key: store.ZoneKey(z),
		Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{
			Kind: store.ZoneKindPrimary,
			Transfer: &store.ZoneTransferConfig{
				AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"127.0.0.1/32"}}},
			},
		})},
	}}
	for _, set := range audit100MakeZoneRRsets(t, zname, 10) {
		rr := set
		items = append(items, store.EditItem{
			Key:   store.RRsetKey(z, rr.Name, rr.Type),
			Value: store.Value{RRset: &rr},
		})
	}
	if _, err := st.Commit(ctx, store.Edit{Author: "admin", Source: store.SourceAPI, Items: items}); err != nil {
		t.Fatal(err)
	}

	tm := NewTransferManager(TransferOptions{
		Store: st,
		Now:   func() time.Time { return now },
	})
	t.Cleanup(tm.Close)

	src := netip.MustParseAddr("127.0.0.1")

	// Malformed EDNS EXPIRE option: option code 9 (RFC 7314), length 2 (valid lengths are 0 or 4).
	malformedExpire := []byte{0x00, 0x09, 0x00, 0x02, 0x01, 0x02}
	for _, qt := range []dns.Type{dns.TypeAXFR, dns.TypeIXFR} {
		var buf [512]byte
		var b dns.Builder
		b.Reset(buf[:], dns.Header{ID: 0x7101, Opcode: dns.OpcodeQuery})
		if err := b.SetEDNS(dns.EDNS{UDPSize: MaxUDPSize, Options: malformedExpire}); err != nil {
			t.Fatal(err)
		}
		if err := b.AddQuestion(dns.Question{Name: z, Type: qt, Class: dns.ClassIN}); err != nil {
			t.Fatal(err)
		}
		rawReq, err := b.Finish()
		if err != nil {
			t.Fatal(err)
		}

		var out bytes.Buffer
		tm.HandleStreamTransfer(ctx, &out, rawReq, src, TCP)
		frame, err := readFramedDNS(&out)
		if err != nil {
			t.Fatalf("%s malformed EXPIRE readFramedDNS: %v", qt, err)
		}
		var reply dns.Message
		if err := reply.Unpack(frame); err != nil {
			t.Fatalf("%s malformed EXPIRE unpack: %v", qt, err)
		}
		if reply.Header.RCode != dns.RCodeFormErr {
			t.Fatalf("%s with malformed EDNS EXPIRE RCode = %s, want FORMERR", qt, reply.Header.RCode)
		}
		answerCount := 0
		for range reply.Records(dns.SectionAnswer) {
			answerCount++
		}
		if answerCount != 0 {
			t.Fatalf("%s FORMERR reply unexpectedly included %d answers", qt, answerCount)
		}
		if out.Len() != 0 {
			t.Fatalf("%s FORMERR reply left %d unexpected trailing bytes", qt, out.Len())
		}
	}

	// Control: well-formed 0-length EDNS EXPIRE request succeeds with NOERROR and returns EXPIRE value.
	{
		rawReq := audit100BuildQuery(t, 0x7102, zname, dns.TypeAXFR, true, nil, now)
		var out bytes.Buffer
		tm.HandleStreamTransfer(ctx, &out, rawReq, src, TCP)
		frame, err := readFramedDNS(&out)
		if err != nil {
			t.Fatalf("AXFR valid EXPIRE readFramedDNS: %v", err)
		}
		var reply dns.Message
		if err := reply.Unpack(frame); err != nil {
			t.Fatal(err)
		}
		if reply.Header.RCode != dns.RCodeNoError {
			t.Fatalf("AXFR valid EXPIRE RCode = %s, want NOERROR", reply.Header.RCode)
		}
		if val, hasVal, found, err := reply.EDNS.Options.FirstExpire(); err != nil || !found || !hasVal || val != 86400 {
			t.Fatalf("AXFR valid EXPIRE option = (%d, %v, %v, %v), want (86400, true, true, nil)", val, hasVal, found, err)
		}
	}
}
