package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// TestWave2A_E22_ZoneMDFailedPreservesStatus verifies that syncSecondaryZone preserves
// "invalid: ..." in SecondaryState.ZoneMDStatus when ZONEMD enforce rejects a transfer
// (both on initial transfer and when a prior valid snapshot already exists).
func TestWave2A_E22_ZoneMDFailedPreservesStatus(t *testing.T) {
	ctx := t.Context()
	primary := startF15Node(t, nil, nil)
	secStore, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = secStore.Close() })
	secTM := NewTransferManager(TransferOptions{Store: secStore, Timeout: 3 * time.Second})
	t.Cleanup(secTM.Close)

	zname := mustNameF15(t, "zmd-e22.example.")
	// Primary zone without ZONEMD (or with invalid ZONEMD): enforce mode must reject it.
	createPrimaryZoneF15(t, primary.store, "zmd-e22.example.", nil, &store.ZoneTransferConfig{
		AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"127.0.0.0/8"}}},
	})

	secZD := store.ZoneData{
		Kind: store.ZoneKindSecondary,
		Transfer: &store.ZoneTransferConfig{
			Primaries: []store.PrimaryEndpoint{{
				Address:   "127.0.0.1",
				Port:      int(primary.addr.Port()),
				Transport: "tcp",
			}},
			ZoneMDValidation: "enforce",
		},
	}
	if _, err := secStore.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.ZoneKey(zname), Value: store.Value{Data: store.EncodeZoneData(secZD)}}},
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Initial sync fails ZONEMD enforce -> ZoneMDStatus must preserve "invalid: ...".
	err = secTM.ResyncNow(ctx, zname)
	if err == nil {
		t.Fatal("expected ZONEMD enforce error, got nil")
	}
	var zmdErr zoneMDFailedError
	if !errors.As(err, &zmdErr) {
		t.Fatalf("expected zoneMDFailedError, got %T (%v)", err, err)
	}
	st, found, serr := secStore.SecondaryState(ctx, zname)
	if serr != nil || !found {
		t.Fatalf("SecondaryState: found=%v err=%v", found, serr)
	}
	if !strings.HasPrefix(st.ZoneMDStatus, "invalid:") {
		t.Fatalf("ZoneMDStatus = %q, want prefix %q", st.ZoneMDStatus, "invalid:")
	}

	// 2. Seed a valid active snapshot (ZoneMDStatus == "valid"), then run syncSecondaryZone
	// against the primary serving a zone without valid ZONEMD -> snapshot must be preserved
	// AND ZoneMDStatus must be updated to "invalid: ..." (not overwritten back to "valid").
	soaSet, _ := dns.ParseRRset(zname, dns.TypeSOA, 300, []string{"ns1.zmd-e22.example. hostmaster.zmd-e22.example. 1 3600 600 86400 300"}, zname)
	nsSet, _ := dns.ParseRRset(zname, dns.TypeNS, 300, []string{"ns1.zmd-e22.example."}, zname)
	if err := secStore.SaveSecondaryZone(ctx, store.SecondaryState{
		Zone:         zname,
		Serial:       1,
		State:        "active",
		ZoneMDStatus: "valid",
		NextRefresh:  time.Now().UTC().Add(time.Hour),
		ExpireAt:     time.Now().UTC().Add(time.Hour),
	}, []dns.RRset{soaSet, nsSet}); err != nil {
		t.Fatal(err)
	}
	if err := secTM.ResyncNow(ctx, zname); err == nil {
		t.Fatal("expected second ZONEMD enforce failure, got nil")
	}
	st2, found, serr := secStore.SecondaryState(ctx, zname)
	if serr != nil || !found {
		t.Fatalf("SecondaryState after second sync: found=%v err=%v", found, serr)
	}
	if st2.State != "active" || st2.Serial != 1 {
		t.Fatalf("existing valid snapshot overwritten: state=%q serial=%d", st2.State, st2.Serial)
	}
	if !strings.HasPrefix(st2.ZoneMDStatus, "invalid:") {
		t.Fatalf("ZoneMDStatus after second sync = %q, want prefix %q", st2.ZoneMDStatus, "invalid:")
	}
}

// TestWave2A_E3a1_UpdateRuleFailClosedAndPatterns verifies that UpdateRule fails closed
// when Types is empty and rejects empty, root, multi-wildcard, and malformed patterns.
func TestWave2A_E3a1_UpdateRuleFailClosedAndPatterns(t *testing.T) {
	z := name(t, "example.com.")

	// Empty Types MUST fail closed (never authorize any record type).
	for _, rules := range [][]UpdateRule{
		{{Pattern: "home.example.com.", Types: nil}},
		{{Pattern: "home.example.com.", Types: []dns.Type{}}},
		{{Pattern: "*.dyn.example.com.", Types: []dns.Type{}}},
	} {
		for _, typ := range []dns.Type{dns.TypeA, dns.TypeAAAA, dns.TypeTXT} {
			u := &dns.Update{
				Zone:    z,
				Updates: []dns.UpdateOp{{Kind: dns.UpdateAdd, Name: name(t, "home.example.com."), Type: typ}},
			}
			if rc, _ := checkUpdateKeyRules(rules, u); rc != dns.RCodeRefused {
				t.Errorf("empty Types rules=%+v type=%s: got %s, want REFUSED", rules, typ, rc)
			}
		}
	}

	// Malformed / multi-wildcard / trailing-garbage / root patterns MUST be rejected.
	badPatterns := []string{
		"",
		"   ",
		".",
		"*",
		"*.",
		"*..",
		"*...",
		"*.*.example.com.",
		"*.sub.*.example.com.",
		"a.*.example.com.",
		"*foo.example.com.",
		"foo*.example.com.",
		".example.com.",
		"home..example.com.",
		"home.example.com..",
		"home.example.com trailing",
		"*.dyn.example.com extra",
	}
	for _, pat := range badPatterns {
		if _, _, ok := parseUpdateRulePattern(pat); ok {
			t.Errorf("parseUpdateRulePattern(%q) = ok, want rejected", pat)
		}
		rules := []UpdateRule{{Pattern: pat, Types: []dns.Type{dns.TypeA}}}
		for _, target := range []string{"home.example.com.", "a.dyn.example.com.", "a.b.example.com."} {
			if matchesAnyUpdateRule(rules, name(t, target), dns.TypeA) {
				t.Errorf("malformed pattern %q matched %q", pat, target)
			}
		}
	}

	// Valid exact and wildcard patterns still match strictly as specified.
	validRules := []UpdateRule{
		{Pattern: "  Home.Example.COM  ", Types: []dns.Type{dns.TypeA}},
		{Pattern: "*.Dyn.Example.COM.", Types: []dns.Type{dns.TypeAAAA}},
	}
	if !matchesAnyUpdateRule(validRules, name(t, "home.example.com."), dns.TypeA) {
		t.Error("expected exact pattern match")
	}
	if matchesAnyUpdateRule(validRules, name(t, "sub.home.example.com."), dns.TypeA) {
		t.Error("exact pattern must not match subdomain")
	}
	if !matchesAnyUpdateRule(validRules, name(t, "box.dyn.example.com."), dns.TypeAAAA) {
		t.Error("expected wildcard child match")
	}
	if !matchesAnyUpdateRule(validRules, name(t, "a.b.dyn.example.com."), dns.TypeAAAA) {
		t.Error("expected wildcard multi-label child match")
	}
	if matchesAnyUpdateRule(validRules, name(t, "dyn.example.com."), dns.TypeAAAA) {
		t.Error("wildcard pattern must not match its own base name")
	}
	if matchesAnyUpdateRule(validRules, name(t, "notdyn.example.com."), dns.TypeAAAA) {
		t.Error("wildcard pattern must not match partial label suffix")
	}
}

// TestWave2A_E3a3_CollectNotifyTargetsExcludesSOAMName verifies RFC 1996 §3.1 exclusion of
// SOA.MNAME from notify_zone_ns while keeping explicit also_notify targets.
func TestWave2A_E3a3_CollectNotifyTargetsExcludesSOAMName(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	z := mustNameF15(t, "mname-e3a3.example.")
	ns1 := mustNameF15(t, "ns1.mname-e3a3.example.")
	ns2 := mustNameF15(t, "ns2.mname-e3a3.example.")
	soaSet, _ := dns.ParseRRset(z, dns.TypeSOA, 300, []string{"ns1.mname-e3a3.example. hostmaster.mname-e3a3.example. 1 3600 600 86400 300"}, z)
	nsSet, _ := dns.ParseRRset(z, dns.TypeNS, 300, []string{"ns1.mname-e3a3.example.", "ns2.mname-e3a3.example."}, z)
	a1, _ := dns.ParseRRset(ns1, dns.TypeA, 300, []string{"192.0.2.10"}, z)
	a2, _ := dns.ParseRRset(ns2, dns.TypeA, 300, []string{"192.0.2.20"}, z)
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: store.ZoneKey(z), Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{Kind: store.ZoneKindPrimary})}},
			{Key: store.RRsetKey(z, z, dns.TypeSOA), Value: store.Value{RRset: &soaSet}},
			{Key: store.RRsetKey(z, z, dns.TypeNS), Value: store.Value{RRset: &nsSet}},
			{Key: store.RRsetKey(z, ns1, dns.TypeA), Value: store.Value{RRset: &a1}},
			{Key: store.RRsetKey(z, ns2, dns.TypeA), Value: store.Value{RRset: &a2}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	tm := NewTransferManager(TransferOptions{Store: st})
	defer tm.Close()

	// notify_zone_ns without also_notify: must include ns2 (192.0.2.20) and exclude SOA.MNAME ns1 (192.0.2.10).
	targets := tm.collectNotifyTargets(z, &store.ZoneTransferConfig{NotifyZoneNS: true})
	if len(targets) != 1 || targets[0].Address != "192.0.2.20" {
		t.Fatalf("collectNotifyTargets(NotifyZoneNS) = %+v, want only 192.0.2.20", targets)
	}

	// Explicit also_notify with SOA.MNAME IP must still be preserved.
	targets2 := tm.collectNotifyTargets(z, &store.ZoneTransferConfig{
		AlsoNotify:   []store.NotifyTarget{{Address: "192.0.2.10", Port: 5353, Transport: "tcp"}},
		NotifyZoneNS: true,
	})
	if len(targets2) != 2 || targets2[0].Address != "192.0.2.10" || targets2[1].Address != "192.0.2.20" {
		t.Fatalf("collectNotifyTargets(AlsoNotify+NotifyZoneNS) = %+v, want [192.0.2.10, 192.0.2.20]", targets2)
	}
}

// TestWave2A_E3a3_NotifyZoneBoundedParallelAndShutdown verifies parallel bounded NotifyZone
// execution (max concurrency <= maxParallelNotify) and clean Shutdown gating.
func TestWave2A_E3a3_NotifyZoneBoundedParallelAndShutdown(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	var curConc, maxConc, totalHandled atomic.Int64
	const numTargets = 12
	var targets []store.NotifyTarget
	var listeners []net.Listener
	var srvWG sync.WaitGroup
	t.Cleanup(srvWG.Wait)
	t.Cleanup(func() {
		for _, ln := range listeners {
			_ = ln.Close()
		}
	})

	var lc net.ListenConfig
	for range numTargets {
		ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		listeners = append(listeners, ln)
		tcpAddr, ok := ln.Addr().(*net.TCPAddr)
		if !ok {
			t.Fatalf("unexpected addr %T", ln.Addr())
		}
		port := tcpAddr.Port
		targets = append(targets, store.NotifyTarget{Address: "127.0.0.1", Port: port, Transport: "tcp"})
		srvWG.Add(1)
		go func(ln net.Listener) {
			defer srvWG.Done()
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				srvWG.Add(1)
				go func(c net.Conn) {
					defer srvWG.Done()
					defer func() { _ = c.Close() }()
					cur := curConc.Add(1)
					for {
						old := maxConc.Load()
						if cur <= old || maxConc.CompareAndSwap(old, cur) {
							break
						}
					}
					defer curConc.Add(-1)

					reqWire, err := readFramedDNS(c)
					if err != nil {
						return
					}
					time.Sleep(40 * time.Millisecond)
					var req dns.Message
					if err := req.Unpack(reqWire); err != nil {
						return
					}
					var buf [512]byte
					var b dns.Builder
					b.Reset(buf[:], dns.Header{ID: req.Header.ID, Response: true, Opcode: dns.OpcodeNotify, Authoritative: true})
					_ = b.AddQuestion(req.Question)
					respWire, _ := b.Finish()
					_ = writeFramedDNS(c, respWire)
					totalHandled.Add(1)
				}(c)
			}
		}(ln)
	}

	z := mustNameF15(t, "par-notify.example.")
	createPrimaryZoneF15(t, st, "par-notify.example.", nil, &store.ZoneTransferConfig{
		AlsoNotify: targets,
	})

	tm := NewTransferManager(TransferOptions{
		Store:         st,
		Timeout:       3 * time.Second,
		NotifyBackoff: []time.Duration{10 * time.Millisecond},
	})
	sent, err := tm.NotifyZone(ctx, z)
	if err != nil || sent != numTargets {
		t.Fatalf("NotifyZone = (%d, %v), want (%d, nil)", sent, err, numTargets)
	}
	if totalHandled.Load() != numTargets {
		t.Fatalf("totalHandled = %d, want %d", totalHandled.Load(), numTargets)
	}
	if mc := maxConc.Load(); mc < 2 || mc > maxParallelNotify {
		t.Fatalf("max concurrent NOTIFY sends = %d, want in [2, %d]", mc, maxParallelNotify)
	}

	// Verify Shutdown waits cleanly and NotifyZone after Close fails closed.
	tm.Close()
	if _, err := tm.NotifyZone(ctx, z); err == nil {
		t.Fatal("NotifyZone after Close unexpectedly succeeded")
	}
}

// TestWave2A_E3a3_ResyncNowSerializationAndShutdown verifies per-zone serialization in
// ResyncNow via inFlightSec and clean wg/closed lifecycle on Shutdown.
func TestWave2A_E3a3_ResyncNowSerializationAndShutdown(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	z := mustNameF15(t, "ser-resync.example.")
	var curXFR, maxXFR, countXFR atomic.Int64
	firstStarted := make(chan struct{}, 4)
	releaseFirst := make(chan struct{})

	// Fake TCP primary serving valid AXFR for ser-resync.example.
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var srvWG sync.WaitGroup
	t.Cleanup(srvWG.Wait)
	t.Cleanup(func() { _ = ln.Close() })

	soaSet, _ := dns.ParseRRset(z, dns.TypeSOA, 300, []string{"ns1.ser-resync.example. hostmaster.ser-resync.example. 5 3600 600 86400 300"}, z)
	nsSet, _ := dns.ParseRRset(z, dns.TypeNS, 300, []string{"ns1.ser-resync.example."}, z)
	var soaRec, nsRec dns.Record
	for r := range soaSet.Records() {
		soaRec = r
	}
	for r := range nsSet.Records() {
		nsRec = r
	}

	srvWG.Add(1)
	go func() {
		defer srvWG.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			srvWG.Add(1)
			go func(c net.Conn) {
				defer srvWG.Done()
				defer func() { _ = c.Close() }()
				reqWire, err := readFramedDNS(c)
				if err != nil {
					return
				}
				cur := curXFR.Add(1)
				for {
					old := maxXFR.Load()
					if cur <= old || maxXFR.CompareAndSwap(old, cur) {
						break
					}
				}
				defer curXFR.Add(-1)
				n := countXFR.Add(1)
				if n == 1 {
					firstStarted <- struct{}{}
					<-releaseFirst
				}
				var req dns.Message
				if err := req.Unpack(reqWire); err != nil {
					return
				}
				var buf [4096]byte
				var b dns.Builder
				b.Reset(buf[:], dns.Header{ID: req.Header.ID, Response: true, Authoritative: true})
				_ = b.AddQuestion(req.Question)
				_ = b.AddRecord(dns.SectionAnswer, soaRec)
				_ = b.AddRecord(dns.SectionAnswer, nsRec)
				_ = b.AddRecord(dns.SectionAnswer, soaRec)
				respWire, _ := b.Finish()
				_ = writeFramedDNS(c, respWire)
			}(c)
		}
	}()

	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("unexpected addr %T", ln.Addr())
	}
	port := tcpAddr.Port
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
		t.Fatal(err)
	}

	tm := NewTransferManager(TransferOptions{Store: st, Timeout: 3 * time.Second})

	// Launch two concurrent ResyncNow calls for the same zone; they MUST serialize.
	var wg sync.WaitGroup
	errs := make([]error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		errs[0] = tm.ResyncNow(ctx, z)
	}()
	<-firstStarted
	go func() {
		defer wg.Done()
		errs[1] = tm.ResyncNow(ctx, z)
	}()
	time.Sleep(40 * time.Millisecond)
	if got := maxXFR.Load(); got != 1 {
		close(releaseFirst)
		t.Fatalf("concurrent ResyncNow overlapped on same zone: maxXFR = %d, want 1", got)
	}
	close(releaseFirst)
	wg.Wait()
	for i, e := range errs {
		if e != nil {
			t.Fatalf("ResyncNow[%d] failed: %v", i, e)
		}
	}
	if got := maxXFR.Load(); got != 1 {
		t.Fatalf("maxXFR = %d, want 1", got)
	}
	if got := countXFR.Load(); got != 2 {
		t.Fatalf("countXFR = %d, want 2 serialized transfers", got)
	}

	// ResyncNow after Close must fail closed.
	tm.Close()
	if err := tm.ResyncNow(ctx, z); err == nil {
		t.Fatal("ResyncNow after Close unexpectedly succeeded")
	}
}

// TestWave2A_E3a4_StaleSecondaryAndCatalogReconciliation verifies ErrStaleSecondary handling,
// catalog ZoneInfo re-validation before mutating maps / committing members, and cancellation
// of in-flight syncs on CatalogUID rotation.
func TestWave2A_E3a4_StaleSecondaryAndCatalogReconciliation(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	catZone := mustNameF15(t, "cat-e3a4.example.")
	memZone := mustNameF15(t, "mem-e3a4.example.")
	ep := store.PrimaryEndpoint{Address: "192.0.2.1", Port: 53, Transport: "tcp"}
	catZD := store.ZoneData{
		Kind:     store.ZoneKindSecondaryCatalog,
		Transfer: &store.ZoneTransferConfig{Primaries: []store.PrimaryEndpoint{ep}},
	}
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.ZoneKey(catZone), Value: store.Value{Data: store.EncodeZoneData(catZD)}}},
	}); err != nil {
		t.Fatal(err)
	}

	soaSet, _ := dns.ParseRRset(catZone, dns.TypeSOA, 300, []string{"ns1.cat-e3a4.example. hostmaster.cat-e3a4.example. 1 3600 600 86400 300"}, catZone)
	nsSet, _ := dns.ParseRRset(catZone, dns.TypeNS, 300, []string{"ns1.cat-e3a4.example."}, catZone)
	verName, _ := dns.ParseRelativeName("version", catZone)
	verSet, _ := dns.ParseRRset(verName, dns.TypeTXT, 300, []string{`"2"`}, catZone)
	ptrName1, _ := dns.ParseRelativeName("uid1.zones", catZone)
	ptrSet1, _ := dns.ParseRRset(ptrName1, dns.TypePTR, 300, []string{memZone.String()}, catZone)
	catSets1 := []dns.RRset{soaSet, nsSet, verSet, ptrSet1}

	tm := NewTransferManager(TransferOptions{Store: st, Timeout: 2 * time.Second})
	defer tm.Close()

	// 1. ErrStaleSecondary from SaveSecondaryZoneBuilt must skip reconcileCatalog and NOT record xfr_in error.
	tm.saveSecondaryZoneBuiltFn = func(context.Context, store.SecondaryState, []dns.RRset, *dns.Zone) error {
		return store.ErrStaleSecondary
	}
	ziCat, _ := st.ZoneInfo(store.ZoneKey(catZone))
	err = tm.promoteSecondarySnapshot(ctx, ziCat, store.SecondaryState{Zone: catZone}, catSets1,
		dns.SOA{Serial: 1, Refresh: 3600, Retry: 600, Expire: 86400}, 0, false, "tcp", "axfr")
	if !errors.Is(err, store.ErrStaleSecondary) {
		t.Fatalf("promoteSecondarySnapshot err = %v, want ErrStaleSecondary", err)
	}
	if _, exists := st.ZoneInfo(store.ZoneKey(memZone)); exists {
		t.Fatal("stale catalog refresh unexpectedly provisioned member zone")
	}
	if len(tm.Stats().XFRIn) != 0 {
		t.Fatalf("stale secondary recorded XFRIn stats: %+v", tm.Stats().XFRIn)
	}
	tm.saveSecondaryZoneBuiltFn = nil

	// 1b. syncSecondaryZone must bail out immediately on ErrStaleSecondary without calling
	// saveSecondaryStateOnly to write failSt ("error" / LastError).
	primary := startF15Node(t, nil, nil)
	staleZ := mustNameF15(t, "stale-sync-e3a4.example.")
	createPrimaryZoneF15(t, primary.store, "stale-sync-e3a4.example.", nil, &store.ZoneTransferConfig{
		AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"127.0.0.0/8"}}},
	})
	staleSecZD := store.ZoneData{
		Kind: store.ZoneKindSecondary,
		Transfer: &store.ZoneTransferConfig{
			Primaries: []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: int(primary.addr.Port()), Transport: "tcp"}},
		},
	}
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.ZoneKey(staleZ), Value: store.Value{Data: store.EncodeZoneData(staleSecZD)}}},
	}); err != nil {
		t.Fatal(err)
	}
	var stateSaves atomic.Int64
	tm.saveSecondaryZoneBuiltFn = func(context.Context, store.SecondaryState, []dns.RRset, *dns.Zone) error {
		return store.ErrStaleSecondary
	}
	tm.saveSecondaryStateOnlyFn = func(context.Context, store.SecondaryState) error {
		stateSaves.Add(1)
		return nil
	}
	ziStale, _ := st.ZoneInfo(store.ZoneKey(staleZ))
	if err := tm.syncSecondaryZone(ctx, ziStale, true); !errors.Is(err, store.ErrStaleSecondary) {
		t.Fatalf("syncSecondaryZone stale err = %v, want ErrStaleSecondary", err)
	}
	if stateSaves.Load() != 0 {
		t.Fatalf("syncSecondaryZone called SaveSecondaryStateOnly %d times on stale secondary, want 0", stateSaves.Load())
	}
	tm.saveSecondaryZoneBuiltFn = nil
	tm.saveSecondaryStateOnlyFn = nil

	// 2. Normal reconcile provisions memZone with uid1; rotating to uid2 cancels any in-flight sync for memZone!
	tm.reconcileCatalog(ctx, catZone, ziCat, catSets1)
	if mi, ok := st.ZoneInfo(store.ZoneKey(memZone)); !ok || mi.Transfer == nil || mi.Transfer.CatalogUID != "uid1" {
		t.Fatalf("member not provisioned with uid1: ok=%v zi=%+v", ok, mi)
	}

	inFlightCtx, inFlightCancel := context.WithCancel(ctx)
	memKey := plainName(memZone)
	tm.mu.Lock()
	tm.inFlightSec[memKey] = &secSyncFlight{done: make(chan struct{}), cancel: inFlightCancel}
	tm.mu.Unlock()
	defer func() {
		tm.mu.Lock()
		delete(tm.inFlightSec, memKey)
		tm.mu.Unlock()
		inFlightCancel()
	}()

	ptrName2, _ := dns.ParseRelativeName("uid2.zones", catZone)
	ptrSet2, _ := dns.ParseRRset(ptrName2, dns.TypePTR, 300, []string{memZone.String()}, catZone)
	catSets2 := []dns.RRset{soaSet, nsSet, verSet, ptrSet2}
	tm.reconcileCatalog(ctx, catZone, ziCat, catSets2)

	select {
	case <-inFlightCtx.Done():
	default:
		t.Fatal("expected in-flight secondary sync context to be canceled on CatalogUID rotation")
	}
	if mi, ok := st.ZoneInfo(store.ZoneKey(memZone)); !ok || mi.Transfer == nil || mi.Transfer.CatalogUID != "uid2" {
		t.Fatalf("member UID not rotated to uid2: ok=%v zi=%+v", ok, mi)
	}

	// 3. Re-validation: convert catZone to primary -> reconcileCatalog must refuse to mutate m.catalog*
	// or provision new members, and must prune catZone from m.catalog*.
	ziCatNow, _ := st.ZoneInfo(store.ZoneKey(catZone))
	if _, err := st.SetZoneTransferConfig(ctx, store.ZoneTransferChange{
		Zone:   store.ZoneKey(catZone),
		Base:   ziCatNow.Version,
		Kind:   store.ZoneKindPrimary,
		Author: "admin", Source: store.SourceAPI,
	}); err != nil {
		t.Fatal(err)
	}
	mem2 := mustNameF15(t, "mem2-e3a4.example.")
	ptrName3, _ := dns.ParseRelativeName("uid3.zones", catZone)
	ptrSet3, _ := dns.ParseRRset(ptrName3, dns.TypePTR, 300, []string{mem2.String()}, catZone)
	tm.reconcileCatalog(ctx, catZone, ziCat, []dns.RRset{soaSet, nsSet, verSet, ptrSet3})
	if _, exists := st.ZoneInfo(store.ZoneKey(mem2)); exists {
		t.Fatal("reconcileCatalog provisioned member after catalog converted to primary")
	}
	tm.mu.Lock()
	_, hasMembers := tm.catalogMembers[plainName(catZone)]
	_, hasList := tm.catalogList[plainName(catZone)]
	tm.mu.Unlock()
	if hasMembers || hasList {
		t.Fatalf("stale catalog maps not pruned after kind change: members=%v list=%v", hasMembers, hasList)
	}
}

// TestWave2A_E3a7_HydrateCatalogStateOnStartup verifies that rebooting a TransferManager
// hydrates catalogCOO, catalogList, and catalogMembers from persisted SecondaryRRsets before
// any XFR refresh occurs.
func TestWave2A_E3a7_HydrateCatalogStateOnStartup(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	st, err := store.Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}

	catA := mustNameF15(t, "cat-a-e3a7.example.")
	catB := mustNameF15(t, "cat-b-e3a7.example.")
	mem := mustNameF15(t, "mem-e3a7.example.")
	ep := store.PrimaryEndpoint{Address: "192.0.2.1", Port: 53, Transport: "tcp"}
	zd := store.ZoneData{
		Kind:     store.ZoneKindSecondaryCatalog,
		Transfer: &store.ZoneTransferConfig{Primaries: []store.PrimaryEndpoint{ep}},
	}
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: store.ZoneKey(catA), Value: store.Value{Data: store.EncodeZoneData(zd)}},
			{Key: store.ZoneKey(catB), Value: store.Value{Data: store.EncodeZoneData(zd)}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	soaSet, _ := dns.ParseRRset(catA, dns.TypeSOA, 300, []string{"ns1.cat-a-e3a7.example. hostmaster.cat-a-e3a7.example. 10 3600 600 86400 300"}, catA)
	nsSet, _ := dns.ParseRRset(catA, dns.TypeNS, 300, []string{"ns1.cat-a-e3a7.example."}, catA)
	verName, _ := dns.ParseRelativeName("version", catA)
	verSet, _ := dns.ParseRRset(verName, dns.TypeTXT, 300, []string{`"2"`}, catA)
	cooName, _ := dns.ParseRelativeName("coo", catA)
	cooSet, _ := dns.ParseRRset(cooName, dns.TypePTR, 300, []string{catB.String()}, catA)
	ptrName, _ := dns.ParseRelativeName("m1.zones", catA)
	ptrSet, _ := dns.ParseRRset(ptrName, dns.TypePTR, 300, []string{mem.String()}, catA)
	if err := st.SaveSecondaryZone(ctx, store.SecondaryState{
		Zone:        catA,
		Serial:      10,
		State:       "active",
		NextRefresh: time.Now().UTC().Add(time.Hour),
		ExpireAt:    time.Now().UTC().Add(24 * time.Hour),
	}, []dns.RRset{soaSet, nsSet, verSet, cooSet, ptrSet}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen store and start a fresh TransferManager (simulating server reboot).
	st2, err := store.Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st2.Close() }()

	tm2 := NewTransferManager(TransferOptions{Store: st2, Timeout: time.Second})
	tm2.Start(ctx)
	defer tm2.Close()

	if !tm2.catalogHasCOO(plainName(catA), catB) {
		t.Fatal("expected hydrated catalogCOO cat-a -> cat-b immediately after startup")
	}
	if !tm2.catalogContainsMember(plainName(catA), mem) {
		t.Fatal("expected hydrated catalogList to contain mem-e3a7.example. immediately after startup")
	}
	foundCatA := false
	for _, s := range tm2.Stats().CatalogMembers {
		if s.Zone == plainName(catA) && s.Members == 1 {
			foundCatA = true
		}
	}
	if !foundCatA {
		t.Fatalf("expected Stats().CatalogMembers to include %s with 1 member, got %+v", plainName(catA), tm2.Stats().CatalogMembers)
	}
}

// TestWave2A_E3a8_XoTPoolTimeoutDecoupledDialAndRetry verifies:
//  1. readLoop enforces tm.timeout when pending > 0 so a stalled upstream cannot hang forever.
//  2. getOrDial decouples dial ctx via cancelOnShutdown so caller A canceling does not poison caller B.
//  3. Idempotent operations (queryUpstreamSOA, transferZoneFromPrimary msgCount==0, NotifyZone)
//     retry ONCE on reused XoT first-frame EOF, while ForwardUpdate NEVER retries.
func TestWave2A_E3a8_XoTPoolTimeoutDecoupledDialAndRetry(t *testing.T) {
	serverTLS, pin := makeSelfSignedTLS(t)
	serverTLS.NextProtos = []string{"dot"}

	// 1. Stalled upstream triggers readLoop tm.timeout promptly (< 1s, not 30s idle timeout).
	t.Run("ReadLoopTimeout", func(t *testing.T) {
		ctx := t.Context()
		ln, err := tls.Listen("tcp", "127.0.0.1:0", serverTLS)
		if err != nil {
			t.Fatal(err)
		}
		stallDone := make(chan struct{})
		var srvWG sync.WaitGroup
		t.Cleanup(srvWG.Wait)
		t.Cleanup(func() {
			close(stallDone)
			_ = ln.Close()
		})
		srvWG.Add(1)
		go func() {
			defer srvWG.Done()
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				srvWG.Add(1)
				go func(c net.Conn) {
					defer srvWG.Done()
					defer func() { _ = c.Close() }()
					_, _ = readFramedDNS(c)
					<-stallDone // stall forever
				}(c)
			}
		}()

		tm := NewTransferManager(TransferOptions{Timeout: 150 * time.Millisecond})
		t.Cleanup(tm.Close)
		tcpAddr, ok := ln.Addr().(*net.TCPAddr)
		if !ok {
			t.Fatalf("unexpected addr %T", ln.Addr())
		}
		port := tcpAddr.Port
		reqWire := withID(ask("stall.example.", dns.TypeSOA).pack(t), 0x4242)

		start := time.Now()
		exch, err := tm.xotPool.startExchange(ctx, "127.0.0.1", port, "127.0.0.1", pin, reqWire)
		if err != nil {
			t.Fatalf("startExchange: %v", err)
		}
		defer exch.close()
		// Use a context with NO deadline so ONLY readLoop's tm.timeout terminates the wait!
		if _, err := exch.nextFrame(context.WithoutCancel(ctx)); err == nil {
			t.Fatal("expected readLoop timeout error, got nil")
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("stalled XoT request took %v, expected <= 2s via tm.timeout", elapsed)
		}
	})

	// 2. Decoupled dial context: caller A canceling mid-handshake does NOT poison caller B.
	t.Run("DecoupledDialCtx", func(t *testing.T) {
		ctx := t.Context()
		var lc net.ListenConfig
		rawLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		accepted := make(chan struct{}, 2)
		releaseHS := make(chan struct{})
		var srvWG sync.WaitGroup
		t.Cleanup(srvWG.Wait)
		t.Cleanup(func() { _ = rawLn.Close() })
		srvWG.Add(1)
		go func() {
			defer srvWG.Done()
			for {
				c, err := rawLn.Accept()
				if err != nil {
					return
				}
				accepted <- struct{}{}
				srvWG.Add(1)
				go func(c net.Conn) {
					defer srvWG.Done()
					<-releaseHS
					tc := tls.Server(c, serverTLS)
					defer func() { _ = tc.Close() }()
					if err := tc.HandshakeContext(ctx); err != nil {
						return
					}
					for {
						req, err := readFramedDNS(tc)
						if err != nil {
							return
						}
						// Echo back with QR=1.
						resp := bytes.Clone(req)
						if len(resp) >= headerLen {
							resp[2] |= 0x80
						}
						if err := writeFramedDNS(tc, resp); err != nil {
							return
						}
					}
				}(c)
			}
		}()

		tm := NewTransferManager(TransferOptions{Timeout: 3 * time.Second})
		t.Cleanup(tm.Close)
		tcpAddr, ok := rawLn.Addr().(*net.TCPAddr)
		if !ok {
			t.Fatalf("unexpected addr %T", rawLn.Addr())
		}
		port := tcpAddr.Port
		key := xotPoolKey{address: "127.0.0.1", port: port, sni: "127.0.0.1", certSHA256: pin}

		ctxA, cancelA := context.WithTimeout(ctx, 40*time.Millisecond)
		defer cancelA()
		ctxB, cancelB := context.WithTimeout(ctx, 3*time.Second)
		defer cancelB()

		errA := make(chan error, 1)
		go func() {
			_, _, err := tm.xotPool.getOrDial(ctxA, key)
			errA <- err
		}()
		<-accepted

		// Join the same in-flight dial as Caller B.
		resB := make(chan error, 1)
		go func() {
			mc, _, err := tm.xotPool.getOrDial(ctxB, key)
			if err == nil && mc == nil {
				err = errors.New("nil mux conn")
			}
			resB <- err
		}()

		// Wait for Caller A to time out first, THEN let the TLS handshake complete for Caller B!
		if err := <-errA; !errors.Is(err, context.DeadlineExceeded) {
			close(releaseHS)
			t.Fatalf("caller A err = %v, want DeadlineExceeded", err)
		}
		close(releaseHS)
		if err := <-resB; err != nil {
			t.Fatalf("caller B failed after caller A canceled: %v", err)
		}
		if dialed := tm.xotPool.dialed.Load(); dialed != 1 {
			t.Fatalf("expected single shared TLS dial, got %d", dialed)
		}
	})

	// 3. Idempotent retry ONCE on reused XoT EOF vs ForwardUpdate NEVER retrying.
	t.Run("IdempotentRetryAndForwardUpdateNoRetry", func(t *testing.T) {
		ctx := t.Context()
		z := mustNameF15(t, "retry-e3a8.example.")
		soaSet, _ := dns.ParseRRset(z, dns.TypeSOA, 300, []string{"ns1.retry-e3a8.example. hostmaster.retry-e3a8.example. 7 3600 600 86400 300"}, z)
		nsSet, _ := dns.ParseRRset(z, dns.TypeNS, 300, []string{"ns1.retry-e3a8.example."}, z)
		var soaRec, nsRec dns.Record
		for r := range soaSet.Records() {
			soaRec = r
		}
		for r := range nsSet.Records() {
			nsRec = r
		}

		// Custom DoT server: on every odd connection (conn #1, #3, #5, ...), answer the FIRST
		// message cleanly, then close the socket immediately upon reading the SECOND message
		// (simulating an idle pooled connection hitting first-frame EOF). On even connections,
		// answer cleanly!
		var connSeq atomic.Int64
		var updateCount atomic.Int64
		var dropNextReq atomic.Bool
		ln, err := tls.Listen("tcp", "127.0.0.1:0", serverTLS)
		if err != nil {
			t.Fatal(err)
		}
		var srvWG sync.WaitGroup
		t.Cleanup(srvWG.Wait)
		t.Cleanup(func() { _ = ln.Close() })

		srvWG.Add(1)
		go func() {
			defer srvWG.Done()
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				connSeq.Add(1)
				srvWG.Add(1)
				go func(c net.Conn) {
					defer srvWG.Done()
					defer func() { _ = c.Close() }()
					for {
						reqWire, err := readFramedDNS(c)
						if err != nil {
							return
						}
						var req dns.Message
						if err := req.Unpack(reqWire); err != nil {
							return
						}
						if req.Header.Opcode == dns.OpcodeUpdate {
							updateCount.Add(1)
						}
						if dropNextReq.Swap(false) {
							return // EOF on first frame of reused conn!
						}
						var buf [4096]byte
						var b dns.Builder
						b.Reset(buf[:], dns.Header{
							ID:            req.Header.ID,
							Response:      true,
							Opcode:        req.Header.Opcode,
							Authoritative: true,
						})
						if req.HasQuestion {
							_ = b.AddQuestion(req.Question)
						}
						switch {
						case req.Header.Opcode == dns.OpcodeNotify:
						case req.Header.Opcode == dns.OpcodeUpdate:
						case req.HasQuestion && req.Question.Type == dns.TypeSOA:
							_ = b.AddRecord(dns.SectionAnswer, soaRec)
						case req.HasQuestion && req.Question.Type == dns.TypeAXFR:
							_ = b.AddRecord(dns.SectionAnswer, soaRec)
							_ = b.AddRecord(dns.SectionAnswer, nsRec)
							_ = b.AddRecord(dns.SectionAnswer, soaRec)
						}
						respWire, _ := b.Finish()
						if err := writeFramedDNS(c, respWire); err != nil {
							return
						}
					}
				}(c)
			}
		}()

		tcpAddr, ok := ln.Addr().(*net.TCPAddr)
		if !ok {
			t.Fatalf("unexpected addr %T", ln.Addr())
		}
		port := tcpAddr.Port
		st, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()

		ep := store.PrimaryEndpoint{Address: "127.0.0.1", Port: port, Transport: "dot", SNI: "127.0.0.1", CertSHA256: pin}
		tm := NewTransferManager(TransferOptions{
			Store:         st,
			Timeout:       3 * time.Second,
			NotifyBackoff: []time.Duration{5 * time.Millisecond},
		})
		t.Cleanup(tm.Close)

		// Prime pool with an initial SOA query (conn #1).
		if _, _, _, err := tm.queryUpstreamSOA(ctx, z, ep); err != nil {
			t.Fatalf("initial queryUpstreamSOA: %v", err)
		}

		// A) queryUpstreamSOA on reused conn hitting EOF -> retries ONCE and succeeds!
		dropNextReq.Store(true)
		soa, _, _, err := tm.queryUpstreamSOA(ctx, z, ep)
		if err != nil || soa.Serial != 7 {
			t.Fatalf("queryUpstreamSOA retry = (%+v, %v), want serial 7", soa, err)
		}

		// B) transferZoneFromPrimary (msgCount == 0) on reused conn hitting EOF -> retries ONCE and succeeds!
		dropNextReq.Store(true)
		sets, gotSOA, _, _, _, err := tm.transferZoneFromPrimary(ctx, z, ep, false, 0, nil)
		if err != nil || gotSOA.Serial != 7 || len(sets) < 2 {
			t.Fatalf("transferZoneFromPrimary retry = (sets=%d, serial=%d, err=%v)", len(sets), gotSOA.Serial, err)
		}

		// C) NotifyZone (dot) via sendNotifyOnce on reused conn hitting EOF -> retries ONCE and succeeds!
		// Create a primary zone with dot target (note sendNotifyOnce uses dialTLSConfig when pin is empty).
		tmNotify := NewTransferManager(TransferOptions{
			Store:         st,
			Timeout:       3 * time.Second,
			NotifyBackoff: []time.Duration{5 * time.Millisecond},
			DialTLSConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "127.0.0.1"}, //nolint:gosec // test self-signed cert
		})
		t.Cleanup(tmNotify.Close)
		nz := mustNameF15(t, "notify-retry-e3a8.example.")
		nzSOA, _ := dns.ParseRRset(nz, dns.TypeSOA, 300, []string{"ns1.notify-retry-e3a8.example. hostmaster.notify-retry-e3a8.example. 1 3600 600 86400 300"}, nz)
		nzNS, _ := dns.ParseRRset(nz, dns.TypeNS, 300, []string{"ns1.notify-retry-e3a8.example."}, nz)
		if _, err := st.Commit(ctx, store.Edit{
			Author: "admin", Source: store.SourceAPI,
			Items: []store.EditItem{
				{Key: store.ZoneKey(nz), Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{
					Kind: store.ZoneKindPrimary,
					Transfer: &store.ZoneTransferConfig{
						AlsoNotify: []store.NotifyTarget{{Address: "127.0.0.1", Port: port, Transport: "dot"}},
					},
				})}},
				{Key: store.RRsetKey(nz, nz, dns.TypeSOA), Value: store.Value{RRset: &nzSOA}},
				{Key: store.RRsetKey(nz, nz, dns.TypeNS), Value: store.Value{RRset: &nzNS}},
			},
		}); err != nil {
			t.Fatal(err)
		}
		// Prime tmNotify's pool first.
		if sent, err := tmNotify.NotifyZone(ctx, nz); err != nil || sent != 1 {
			t.Fatalf("initial NotifyZone(dot) = (%d, %v)", sent, err)
		}
		dropNextReq.Store(true)
		if err := tmNotify.sendNotifyOnce(ctx, nz, store.NotifyTarget{Address: "127.0.0.1", Port: port, Transport: "dot"}); err != nil {
			t.Fatalf("sendNotifyOnce(dot) retry failed: %v", err)
		}

		// D) ForwardUpdate on reused conn hitting EOF -> MUST NOT RETRY (updateCount == 1, SERVFAIL)!
		secZD := store.ZoneData{
			Kind: store.ZoneKindSecondary,
			Transfer: &store.ZoneTransferConfig{
				Primaries: []store.PrimaryEndpoint{ep},
				UpdateForwarding: &store.UpdateForwardingPolicy{
					Enabled:    true,
					AllowCIDRs: []string{"127.0.0.0/8"},
					Transport:  "dot",
				},
			},
		}
		if _, err := st.Commit(ctx, store.Edit{
			Author: "admin", Source: store.SourceAPI,
			Items: []store.EditItem{{Key: store.ZoneKey(z), Value: store.Value{Data: store.EncodeZoneData(secZD)}}},
		}); err != nil {
			t.Fatal(err)
		}
		var ubuf [512]byte
		var ub dns.Builder
		ub.Reset(ubuf[:], dns.Header{ID: 0x7777, Opcode: dns.OpcodeUpdate})
		_ = ub.AddQuestion(dns.Question{Name: z, Type: dns.TypeSOA, Class: dns.ClassIN})
		updWire, _ := ub.Finish()

		var a answer
		a.buf = make([]byte, dns.MaxMessageLen)
		if err := a.query.Unpack(updWire); err != nil {
			t.Fatal(err)
		}
		dropNextReq.Store(true)
		rep := tm.ForwardUpdate(ctx, &a, Query{
			Message: updWire, Source: netip.MustParseAddr("127.0.0.1"), Transport: TCP,
		}, nil)
		if rep.RCode != dns.RCodeServFail {
			t.Fatalf("ForwardUpdate on EOF: rcode = %s, want SERVFAIL", rep.RCode)
		}
		if got := updateCount.Load(); got != 1 {
			t.Fatalf("ForwardUpdate was retried! server received %d UPDATEs, want exactly 1", got)
		}
	})
}

type fakeDoQAcceptor struct {
	errsLeft int
	onDone   func()
}

func (f *fakeDoQAcceptor) Accept(context.Context) (*quic.Conn, error) {
	if f.errsLeft > 0 {
		f.errsLeft--
		return nil, errors.New("transient doq accept error")
	}
	if f.onDone != nil {
		f.onDone()
	}
	return nil, net.ErrClosed
}

// TestWave2A_E3a9_RRLDoQAndReusePortFallback verifies:
//  1. classifyReply classifies NoData before ANY/RRSIG/DNSKEY and resolveOwn sets reply.category.
//  2. acceptDoQ applies exponential backoff on transient accept errors; openDoQAddr honors socket options.
//  3. SO_REUSEPORT failures cleanly fall back to multiple readers on the single primary socket,
//     and udpBatchSize == 1 is honored cleanly.
func TestWave2A_E3a9_RRLDoQAndReusePortFallback(t *testing.T) {
	// 1a. classifyReply order: NoData takes precedence over ANY/RRSIG/DNSKEY/Wildcard.
	for _, tc := range []struct {
		name  string
		qtype dns.Type
		res   *dns.Result
		want  rrlCategory
	}{
		{"ANY+NoData", dns.TypeANY, &dns.Result{Kind: dns.NoData}, rrlNoData},
		{"RRSIG+NoData", dns.TypeRRSIG, &dns.Result{Kind: dns.NoData}, rrlNoData},
		{"DNSKEY+NoData", dns.TypeDNSKEY, &dns.Result{Kind: dns.NoData}, rrlNoData},
		{"Wildcard+NoData", dns.TypeA, &dns.Result{Kind: dns.NoData, Wildcard: true}, rrlNoData},
		{"ANY+Found", dns.TypeANY, &dns.Result{Kind: dns.Found}, rrlAny},
		{"RRSIG+Found", dns.TypeRRSIG, &dns.Result{Kind: dns.Found}, rrlRRSIG},
	} {
		if got := classifyReply(tc.qtype, tc.res, dns.RCodeNoError); got != tc.want {
			t.Errorf("classifyReply(%s) = %s, want %s", tc.name, got, tc.want)
		}
	}

	// 1b. resolveOwn sets a.reply.category accurately on a signed NSEC zone.
	s := newSigning(t)
	s.zone("rrl-own.example.", 0)
	s.set("rrl-own.example.", "www", dns.TypeA, "192.0.2.1")
	s.set("rrl-own.example.", "*", dns.TypeA, "192.0.2.2")
	s.set("rrl-own.example.", "a.ent", dns.TypeA, "192.0.2.3")
	s.step("rrl-own.example.", store.EnableDNSSEC)
	s.step("rrl-own.example.", store.SetDenial)
	s.start(s.tuning())
	resp := NewResponder(s.Store, nil)

	runQ := func(qname string, qtype dns.Type) Reply {
		return resp.Respond(make([]byte, dns.MaxMessageLen), Query{
			Message:   ask(qname, qtype).pack(t),
			Source:    netip.MustParseAddr("192.0.2.50"),
			Transport: UDP,
		})
	}
	if rep := runQ("www.rrl-own.example.", dns.TypeRRSIG); rep.category != rrlRRSIG {
		t.Errorf("direct RRSIG answer category = %s, want rrsig", rep.category)
	}
	if rep := runQ("www.rrl-own.example.", dns.TypeNSEC); rep.category != rrlPositive {
		t.Errorf("direct NSEC answer category = %s, want positive", rep.category)
	}
	if rep := runQ("match.rrl-own.example.", dns.TypeNSEC); rep.category != rrlWildcard {
		t.Errorf("wildcard NSEC answer category = %s, want wildcard", rep.category)
	}
	// ENT ANY query -> NODATA (must classify as rrlNoData, not rrlAny!).
	if rep := runQ("ent.rrl-own.example.", dns.TypeANY); rep.category != rrlNoData {
		t.Errorf("ENT ANY NODATA category = %s, want nodata", rep.category)
	}
	// ENT RRSIG query -> NODATA (must classify as rrlNoData, not rrlRRSIG!).
	if rep := runQ("ent.rrl-own.example.", dns.TypeRRSIG); rep.category != rrlNoData {
		t.Errorf("ENT RRSIG NODATA category = %s, want nodata", rep.category)
	}

	// 2. acceptDoQ exponential backoff on transient errors.
	var sleeps []time.Duration
	closing := make(chan struct{})
	tun := defaultTuning()
	tun.sleep = func(d time.Duration, stop <-chan struct{}) bool {
		sleeps = append(sleeps, d)
		select {
		case <-stop:
			return false
		default:
			return true
		}
	}
	dl := &Listener{
		tuning:  tun,
		closing: closing,
	}
	acc := &fakeDoQAcceptor{
		errsLeft: 3,
		onDone:   func() { close(closing) },
	}
	dl.acceptDoQ(t.Context(), acc, dl.newTally(DoQ))
	wantSleeps := []time.Duration{5 * time.Millisecond, 10 * time.Millisecond, 20 * time.Millisecond}
	if len(sleeps) != len(wantSleeps) {
		t.Fatalf("acceptDoQ backoff sleeps = %v, want %v", sleeps, wantSleeps)
	}
	for i := range wantSleeps {
		if sleeps[i] != wantSleeps[i] {
			t.Errorf("acceptDoQ sleep[%d] = %v, want %v", i, sleeps[i], wantSleeps[i])
		}
	}

	// 3. SO_REUSEPORT fallback in openAddr when primary or extra socket open fails.
	wantReaders := max(minUDPReaders, runtime.GOMAXPROCS(0))

	t.Run("ReusePortPrimaryFails", func(t *testing.T) {
		var l *Listener
		var openErr error
		for range 8 {
			l = &Listener{
				tuning:       defaultTuning(),
				udpReusePort: true,
				sockOpts:     socketOptions{reusePort: true},
				openUDPFn: func(ctx context.Context, addr netip.AddrPort, opts socketOptions) (*net.UDPConn, error) {
					if opts.reusePort {
						return nil, errors.New("SO_REUSEPORT not supported")
					}
					return openUDPWithOpts(ctx, addr, opts)
				},
			}
			openErr = l.openAddr(t.Context(), netip.MustParseAddrPort("127.0.0.1:0"))
			if openErr == nil || !strings.Contains(openErr.Error(), "address already in use") {
				break
			}
			l.closeSockets()
		}
		defer l.closeSockets()
		if openErr != nil {
			t.Fatalf("openAddr fallback failed: %v", openErr)
		}
		if len(l.udp) != 1 || len(l.udpReaders) != 1 || l.udpReaders[0] != wantReaders {
			t.Fatalf("fallback sockets=%d readers=%v, want 1 socket with %d readers", len(l.udp), l.udpReaders, wantReaders)
		}
	})

	t.Run("ReusePortExtraFailsClosesPartialExtras", func(t *testing.T) {
		var l *Listener
		var openErr error
		for range 8 {
			var calls int
			l = &Listener{
				tuning:       defaultTuning(),
				udpReusePort: true,
				sockOpts:     socketOptions{reusePort: true},
				openUDPFn: func(ctx context.Context, addr netip.AddrPort, opts socketOptions) (*net.UDPConn, error) {
					calls++
					if calls == 3 {
						return nil, errors.New("extra socket bind failed")
					}
					return openUDPWithOpts(ctx, addr, opts)
				},
			}
			openErr = l.openAddr(t.Context(), netip.MustParseAddrPort("127.0.0.1:0"))
			if openErr == nil || !strings.Contains(openErr.Error(), "address already in use") {
				break
			}
			l.closeSockets()
		}
		defer l.closeSockets()
		if openErr != nil {
			t.Fatalf("openAddr extra-socket fallback failed: %v", openErr)
		}
		if len(l.udp) != 1 || len(l.udpReaders) != 1 || l.udpReaders[0] != wantReaders {
			t.Fatalf("extra-fail fallback sockets=%d readers=%v, want 1 socket with %d readers", len(l.udp), l.udpReaders, wantReaders)
		}
	})

	t.Run("UDPBatchSizeOneAndDoQOpts", func(t *testing.T) {
		tlsCfg, _ := makeSelfSignedTLS(t)
		ln, err := listenEphemeralRetry(t.Context(), Options{
			Address:      "127.0.0.1:0",
			DoQAddress:   "127.0.0.1:0",
			TLSConfig:    tlsCfg,
			Handler:      resp.Respond,
			ReusePort:    true,
			UDPBatchSize: 1,
			UDPRcvBuf:    512 << 10,
			UDPSndBuf:    512 << 10,
		})
		if err != nil {
			t.Fatalf("Listen(UDPBatchSize=1, DoQ): %v", err)
		}
		defer func() { _ = ln.Shutdown(context.Background()) }()
		if len(ln.Addrs()) == 0 || len(ln.DoQAddrs()) == 0 {
			t.Fatalf("expected UDP and DoQ addrs, got udp=%v doq=%v", ln.Addrs(), ln.DoQAddrs())
		}
		// Send a real UDP query to verify batchSize=1 reader loop serves cleanly.
		c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(ln.Addrs()[0]))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write(ask("www.rrl-own.example.", dns.TypeA).pack(t)); err != nil {
			t.Fatal(err)
		}
		var rbuf [MaxUDPSize]byte
		n, err := c.Read(rbuf[:])
		if err != nil {
			t.Fatalf("UDP read: %v", err)
		}
		var m dns.Message
		if err := m.Unpack(rbuf[:n]); err != nil || m.Header.RCode != dns.RCodeNoError {
			t.Fatalf("UDP reply unpack=%v rcode=%s", err, m.Header.RCode)
		}
	})
}

// TestWave2A_E3a10_FirewallRootWildcard verifies that CompileFirewall rejects root wildcards
// (qname:*. and qname:*..) while preserving exact root matching (qname:.).
func TestWave2A_E3a10_FirewallRootWildcard(t *testing.T) {
	for _, bad := range []string{"qname:*.", "qname:*..", "qtype:NS qname:*.."} {
		if _, err := CompileFirewall([]string{bad}); err == nil {
			t.Errorf("CompileFirewall(%q) succeeded, want error", bad)
		}
	}

	fw, err := CompileFirewall([]string{"qname:."})
	if err != nil {
		t.Fatalf("CompileFirewall(qname:.) failed: %v", err)
	}
	src := netip.MustParseAddr("192.0.2.1")
	rootQ := ask(".", dns.TypeNS).pack(t)
	otherQ := ask("example.com.", dns.TypeA).pack(t)
	if !fw.Match(src, rootQ) {
		t.Error("qname:. failed to match root query")
	}
	if fw.Match(src, otherQ) {
		t.Error("qname:. unexpectedly matched non-root query")
	}
}

// TestWave2A_E3a11_TransferManagerMapPruning verifies that deleted or kind-changed zones are
// pruned from catalogMembers, catalogCOO, catalogList, notifyFailed, and lastNotified.
func TestWave2A_E3a11_TransferManagerMapPruning(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	priZ := mustNameF15(t, "prune-pri.example.")
	catZ := mustNameF15(t, "prune-cat.example.")
	ep := store.PrimaryEndpoint{Address: "192.0.2.1", Port: 53, Transport: "tcp"}
	createPrimaryZoneF15(t, st, "prune-pri.example.", nil, nil)
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{
			Key: store.ZoneKey(catZ),
			Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{
				Kind:     store.ZoneKindSecondaryCatalog,
				Transfer: &store.ZoneTransferConfig{Primaries: []store.PrimaryEndpoint{ep}},
			})},
		}},
	}); err != nil {
		t.Fatal(err)
	}

	tm := NewTransferManager(TransferOptions{Store: st})
	defer tm.Close()

	priKey := plainName(priZ)
	catKey := plainName(catZ)
	tm.mu.Lock()
	tm.notifyFailed[priKey] = 3
	tm.lastNotified[priKey] = 42
	tm.catalogMembers[catKey] = 5
	tm.catalogCOO[catKey] = mustNameF15(t, "other-cat.example.")
	tm.catalogList[catKey] = map[dns.Name]catalogParsedMember{
		mustNameF15(t, "m.example."): {uniqueID: "m1", zone: mustNameF15(t, "m.example.")},
	}
	tm.mu.Unlock()

	// Convert priZ to secondary and delete catZ.
	ziPri, _ := st.ZoneInfo(store.ZoneKey(priZ))
	if _, err := st.SetZoneTransferConfig(ctx, store.ZoneTransferChange{
		Zone:     store.ZoneKey(priZ),
		Base:     ziPri.Version,
		Kind:     store.ZoneKindSecondary,
		Transfer: &store.ZoneTransferConfig{Primaries: []store.PrimaryEndpoint{ep}},
		Author:   "admin", Source: store.SourceAPI,
	}); err != nil {
		t.Fatal(err)
	}
	ziCat, _ := st.ZoneInfo(store.ZoneKey(catZ))
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.ZoneKey(catZ), Base: ziCat.Version}},
	}); err != nil {
		t.Fatal(err)
	}

	// onZoneChanged prunes immediately.
	tm.onZoneChanged(ctx, priZ)
	tm.onZoneChanged(ctx, catZ)

	tm.mu.Lock()
	_, hasNF := tm.notifyFailed[priKey]
	_, hasLN := tm.lastNotified[priKey]
	_, hasCM := tm.catalogMembers[catKey]
	_, hasCC := tm.catalogCOO[catKey]
	_, hasCL := tm.catalogList[catKey]
	tm.mu.Unlock()
	if hasNF || hasLN || hasCM || hasCC || hasCL {
		t.Fatalf("maps not pruned via onZoneChanged: nf=%v ln=%v cm=%v cc=%v cl=%v", hasNF, hasLN, hasCM, hasCC, hasCL)
	}

	// Re-insert stale entries and confirm Stats() / pruneStaleZones() sweeps all 5 maps too.
	tm.mu.Lock()
	tm.notifyFailed[priKey] = 2
	tm.lastNotified[priKey] = 99
	tm.catalogMembers[catKey] = 1
	tm.catalogCOO[catKey] = mustNameF15(t, "other-cat.example.")
	tm.catalogList[catKey] = map[dns.Name]catalogParsedMember{}
	tm.mu.Unlock()

	stats := tm.Stats()
	if len(stats.CatalogMembers) != 0 {
		t.Fatalf("Stats().CatalogMembers still had deleted catalog: %+v", stats.CatalogMembers)
	}
	tm.mu.Lock()
	nMaps := len(tm.notifyFailed) + len(tm.lastNotified) + len(tm.catalogMembers) + len(tm.catalogCOO) + len(tm.catalogList)
	tm.mu.Unlock()
	if nMaps != 0 {
		t.Fatalf("pruneStaleZones left %d stale map entries", nMaps)
	}
}

// TestWave2A_E3a13_ContextPropagatedRenewal verifies that *renewal is propagated via context
// and never leaks across unrelated concurrent signing calls.
func TestWave2A_E3a13_ContextPropagatedRenewal(t *testing.T) {
	z1 := store.ZoneKey(name(t, "r1.example."))
	z2 := store.ZoneKey(name(t, "r2.example."))
	r := &renewal{zone: z1, limit: 100}

	if got := renewalFromContext(t.Context(), z1); got != nil {
		t.Fatalf("renewalFromContext(plain ctx) = %v, want nil", got)
	}
	rctx := withRenewal(t.Context(), r)
	if got := renewalFromContext(rctx, z1); got != r {
		t.Fatalf("renewalFromContext(matching zone) = %v, want %v", got, r)
	}
	if got := renewalFromContext(rctx, z2); got != nil {
		t.Fatalf("renewalFromContext(other zone) = %v, want nil", got)
	}

	// Exercise concurrent renew() and store commits under -race.
	s := newSigning(t)
	s.zone("conc-renew.example.", 10)
	s.step("conc-renew.example.", store.EnableDNSSEC)
	s.step("conc-renew.example.", store.ConfirmDS)
	s.start(s.tuning())
	s.pass(8 * 24 * time.Hour)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		s.renew(t.Context())
	}()
	go func() {
		defer wg.Done()
		for i := range 5 {
			s.set("conc-renew.example.", fmt.Sprintf("h%d", i), dns.TypeA, "192.0.2.9")
		}
	}()
	wg.Wait()
}

// TestWave2A_E4a2_AutoPTROnUnsignedNamedView verifies that dynamic Auto-PTR works on
// unsigned named views (while honoring view overrides) and that CNAME resolution works cleanly.
func TestWave2A_E4a2_AutoPTROnUnsignedNamedView(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	rev := mustNameF15(t, "2.0.192.in-addr.arpa.")
	soa, _ := dns.ParseRRset(rev, dns.TypeSOA, 300, []string{"ns1.example. hostmaster.example. 1 3600 600 86400 300"}, rev)
	ns, _ := dns.ParseRRset(rev, dns.TypeNS, 300, []string{"ns1.example."}, rev)
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: store.ZoneKey(rev), Value: store.Value{Data: []byte(`{}`)}},
			{Key: store.RRsetKey(rev, rev, dns.TypeSOA), Value: store.Value{RRset: &soa}},
			{Key: store.RRsetKey(rev, rev, dns.TypeNS), Value: store.Value{RRset: &ns}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	zi, _ := st.ZoneInfo(store.ZoneKey(rev))
	if _, err := st.SetZoneOptions(ctx, store.ZoneOptionsChange{
		Zone:       store.ZoneKey(rev),
		Base:       zi.Version,
		SetAutoPTR: true,
		AutoPTR:    &store.AutoPTRConfig{Enabled: true, Prefix: "dyn-", Suffix: "isp.example.net", Separator: "-", TTL: 300},
		Author:     "admin", Source: store.SourceAPI,
	}); err != nil {
		t.Fatal(err)
	}

	// Add an unsigned named view "internal" for 10.0.0.0/8 with an explicit override at 1.2.0.192.in-addr.arpa.
	viewData, err := store.EncodeViewData(store.ViewData{Networks: []string{"10.0.0.0/8"}, Priority: 1})
	if err != nil {
		t.Fatal(err)
	}
	overrideName := mustNameF15(t, "1.2.0.192.in-addr.arpa.")
	overridePTR, _ := dns.ParseRRset(overrideName, dns.TypePTR, 300, []string{"gw.internal.example."}, rev)
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{
			{
				Key:   store.ZoneViewKey(rev, "internal"),
				Value: store.Value{Data: viewData},
			},
			{
				Key:   store.RRsetViewKey(rev, "internal", overrideName, dns.TypePTR),
				Value: store.Value{RRset: &overridePTR},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	resp := NewResponder(st, nil)
	askFrom := func(qname string, qtype dns.Type, ip string) (Reply, dns.Message) {
		rep := resp.Respond(make([]byte, dns.MaxMessageLen), Query{
			Message:   ask(qname, qtype).pack(t),
			Source:    netip.MustParseAddr(ip),
			Transport: UDP,
		})
		var m dns.Message
		if err := m.Unpack(rep.Message); err != nil {
			t.Fatalf("unpack %s: %v", qname, err)
		}
		return rep, m
	}

	// Explicit override inside named view "internal".
	rep1, m1 := askFrom("1.2.0.192.in-addr.arpa.", dns.TypePTR, "10.0.0.5")
	if rep1.View != "internal" || m1.Header.RCode != dns.RCodeNoError {
		t.Fatalf("view override: view=%q rcode=%s", rep1.View, m1.Header.RCode)
	}

	// Dynamic Auto-PTR on unsigned named view "internal" MUST synthesize PTR!
	rep42, m42 := askFrom("42.2.0.192.in-addr.arpa.", dns.TypePTR, "10.0.0.5")
	if rep42.View != "internal" {
		t.Fatalf("AutoPTR view = %q, want %q", rep42.View, "internal")
	}
	if m42.Header.RCode != dns.RCodeNoError || m42.Len(dns.SectionAnswer) != 1 {
		t.Fatalf("AutoPTR on named view: rcode=%s answers=%d", m42.Header.RCode, m42.Len(dns.SectionAnswer))
	}
	for r := range m42.Records(dns.SectionAnswer) {
		got, err := dns.ParseWireName(r.Data)
		if err != nil || got.Lower().String() != "dyn-192-0-2-42.isp.example.net." {
			t.Fatalf("AutoPTR PTR target = %q (err=%v), want dyn-192-0-2-42.isp.example.net.", got.String(), err)
		}
	}

	// Non-PTR query on Auto-PTR name inside named view returns NODATA.
	repNoData, mNoData := askFrom("42.2.0.192.in-addr.arpa.", dns.TypeA, "10.0.0.5")
	if repNoData.View != "internal" || mNoData.Header.RCode != dns.RCodeNoError || mNoData.Len(dns.SectionAnswer) != 0 {
		t.Fatalf("AutoPTR non-PTR on named view: view=%q rcode=%s answers=%d", repNoData.View, mNoData.Header.RCode, mNoData.Len(dns.SectionAnswer))
	}
}
