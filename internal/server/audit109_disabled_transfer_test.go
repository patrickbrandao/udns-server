package server

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func setZoneDisabledForAudit109(t *testing.T, st *store.Store, zone dns.Name, disabled bool) {
	t.Helper()
	zi, ok := st.ZoneInfo(store.ZoneKey(zone))
	if !ok {
		t.Fatalf("ZoneInfo(%s) missing", zone)
	}
	if _, err := st.SetZoneOptions(t.Context(), store.ZoneOptionsChange{
		Author:      "admin",
		Source:      store.SourceAPI,
		Zone:        store.ZoneKey(zone),
		Base:        zi.Version,
		SetDisabled: true,
		Disabled:    disabled,
	}); err != nil {
		t.Fatalf("SetZoneOptions(%s, disabled=%v): %v", zone, disabled, err)
	}
}

func readSingleFramedDNSReply(t *testing.T, buf *bytes.Buffer) dns.Message {
	t.Helper()
	raw := buf.Bytes()
	if len(raw) < 2 {
		t.Fatalf("framed DNS reply too short: %d bytes", len(raw))
	}
	n := int(binary.BigEndian.Uint16(raw[:2]))
	if len(raw) < 2+n {
		t.Fatalf("framed DNS reply truncated: len=%d want=%d", len(raw), 2+n)
	}
	var m dns.Message
	if err := m.Unpack(raw[2 : 2+n]); err != nil {
		t.Fatalf("Unpack framed DNS reply: %v", err)
	}
	return m
}

func TestAudit109A01TransferManagerRespectsDisabledZones(t *testing.T) {
	loopback := netip.MustParseAddr("127.0.0.1")

	t.Run("ForwardUpdatePausedWhenSecondaryDisabled", func(t *testing.T) {
		ctx := t.Context()
		zname := mustNameF15(t, "fwd-dis109.example.")

		var upstreamCalls atomic.Int32
		var lc net.ListenConfig
		primaryTCP, err := lc.Listen(ctx, "tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = primaryTCP.Close() })
		go func() {
			for {
				conn, err := primaryTCP.Accept()
				if err != nil {
					return
				}
				go func() {
					defer func() { _ = conn.Close() }()
					_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
					msg, err := readFramedDNS(conn)
					if err != nil {
						return
					}
					upstreamCalls.Add(1)
					var req dns.Message
					if err := req.Unpack(msg); err != nil {
						return
					}
					var out [512]byte
					var b dns.Builder
					b.Reset(out[:], dns.Header{
						ID:       req.Header.ID,
						Response: true,
						Opcode:   dns.OpcodeUpdate,
						RCode:    dns.RCodeNoError,
					})
					if req.HasQuestion {
						_ = b.AddQuestion(req.Question)
					}
					wire, err := b.Finish()
					if err != nil {
						return
					}
					_ = writeFramedDNS(conn, wire)
				}()
			}
		}()

		st, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })

		pAddr := primaryTCP.Addr().String()
		_, err = st.Commit(ctx, store.Edit{
			Author: "admin",
			Source: store.SourceAPI,
			Items: []store.EditItem{{
				Key: store.ZoneKey(zname),
				Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{
					Kind: store.ZoneKindSecondary,
					Transfer: &store.ZoneTransferConfig{
						Primaries: []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: 53, Transport: "tcp"}},
						UpdateForwarding: &store.UpdateForwardingPolicy{
							Enabled:       true,
							AllowCIDRs:    []string{"127.0.0.1/32"},
							TargetPrimary: pAddr,
							Transport:     "tcp",
						},
					},
				})},
			}},
		})
		if err != nil {
			t.Fatal(err)
		}

		tm := NewTransferManager(TransferOptions{Store: st, Timeout: 3 * time.Second})
		t.Cleanup(func() { tm.Close() })

		resp := NewResponderWithOptions(ResponderOptions{
			Source:    st,
			Transfers: tm,
		})

		sendUpdate := func(id uint16) dns.Message {
			wire := audit100BuildSignedUpdate(t, id, zname.String(), "host."+zname.String(), "192.0.2.10", nil, time.Now())
			var dst [4096]byte
			rep := resp.Respond(dst[:], Query{
				Transport: UDP,
				Source:    loopback,
				Message:   wire,
			})
			var m dns.Message
			if err := m.Unpack(rep.Message); err != nil {
				t.Fatalf("Unpack update reply: %v", err)
			}
			return m
		}

		// 1. Enabled secondary forwards DNS UPDATE to upstream primary.
		if !tm.IsSecondaryZone(zname) {
			t.Fatal("IsSecondaryZone = false while enabled, want true")
		}
		if got := sendUpdate(1001); got.Header.RCode != dns.RCodeNoError {
			t.Fatalf("enabled secondary UPDATE RCode = %v, want NOERROR", got.Header.RCode)
		}
		if upstreamCalls.Load() != 1 {
			t.Fatalf("upstreamCalls = %d, want 1", upstreamCalls.Load())
		}

		// 2. Disabled secondary MUST NOT forward DNS UPDATE (neither via Responder nor direct ForwardUpdate).
		setZoneDisabledForAudit109(t, st, zname, true)
		if tm.IsSecondaryZone(zname) {
			t.Fatal("IsSecondaryZone = true while disabled, want false")
		}
		if got := sendUpdate(1002); got.Header.RCode == dns.RCodeNoError {
			t.Fatalf("disabled secondary UPDATE unexpectedly succeeded with NOERROR")
		}
		if upstreamCalls.Load() != 1 {
			t.Fatalf("disabled secondary forwarded UPDATE to upstream: calls=%d, want 1", upstreamCalls.Load())
		}

		// Direct ForwardUpdate call also refuses with NOTAUTH without touching upstream.
		var reqMsg dns.Message
		wireDirect := audit100BuildSignedUpdate(t, 1003, zname.String(), "host2."+zname.String(), "192.0.2.11", nil, time.Now())
		if err := reqMsg.Unpack(wireDirect); err != nil {
			t.Fatal(err)
		}
		var outBuf [4096]byte
		ans := answer{query: reqMsg, buf: outBuf[:]}
		repDirect := tm.ForwardUpdate(ctx, &ans, Query{Transport: TCP, Source: loopback, Message: wireDirect}, resp)
		var directMsg dns.Message
		if err := directMsg.Unpack(repDirect.Message); err != nil {
			t.Fatal(err)
		}
		if directMsg.Header.RCode != dns.RCodeNotAuth {
			t.Fatalf("direct ForwardUpdate on disabled secondary = %v, want NOTAUTH", directMsg.Header.RCode)
		}
		if upstreamCalls.Load() != 1 {
			t.Fatalf("direct ForwardUpdate on disabled secondary called upstream: calls=%d, want 1", upstreamCalls.Load())
		}

		// 3. Re-enabling restores Update Forwarding.
		setZoneDisabledForAudit109(t, st, zname, false)
		if !tm.IsSecondaryZone(zname) {
			t.Fatal("IsSecondaryZone = false after re-enable, want true")
		}
		if got := sendUpdate(1004); got.Header.RCode != dns.RCodeNoError {
			t.Fatalf("re-enabled secondary UPDATE RCode = %v, want NOERROR", got.Header.RCode)
		}
		if upstreamCalls.Load() != 2 {
			t.Fatalf("upstreamCalls after re-enable = %d, want 2", upstreamCalls.Load())
		}
	})

	t.Run("SecondaryCatalogPausedWhenDisabled", func(t *testing.T) {
		ctx := t.Context()
		catName := mustNameF15(t, "cat-dis109.example.")
		keepMember := mustNameF15(t, "keep109.example.")
		newMember := mustNameF15(t, "new109.example.")

		// Producer node serving catalog zone.
		prod := startF15Node(t, nil, nil)
		catSets, err := store.BuildCatalogRRsets(catName, []store.CatalogMember{
			{UniqueID: "m1", Zone: keepMember.String()},
		}, "", "ns1.cat-dis109.example.", "hostmaster.cat-dis109.example.")
		if err != nil {
			t.Fatal(err)
		}
		prodItems := []store.EditItem{{
			Key: store.ZoneKey(catName),
			Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{
				Kind: store.ZoneKindCatalog,
				Transfer: &store.ZoneTransferConfig{
					AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"127.0.0.1/32"}, Transports: []string{"tcp"}}},
				},
			})},
		}}
		for _, cs := range catSets {
			cp := cs
			prodItems = append(prodItems, store.EditItem{Key: store.RRsetKey(catName, cs.Name, cs.Type), Value: store.Value{RRset: &cp}})
		}
		if _, err := prod.store.Commit(ctx, store.Edit{Author: "admin", Source: store.SourceAPI, Items: prodItems}); err != nil {
			t.Fatal(err)
		}

		// Consumer node with secondary_catalog pointing at producer.
		consSt, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = consSt.Close() })
		if _, err := consSt.Commit(ctx, store.Edit{
			Author: "admin",
			Source: store.SourceAPI,
			Items: []store.EditItem{{
				Key: store.ZoneKey(catName),
				Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{
					Kind: store.ZoneKindSecondaryCatalog,
					Transfer: &store.ZoneTransferConfig{
						Primaries:   []store.PrimaryEndpoint{{Address: prod.addr.Addr().String(), Port: int(prod.addr.Port()), Transport: "tcp"}},
						AllowNotify: []store.NotifyACLRule{{CIDRs: []string{"127.0.0.1/32"}}},
					},
				})},
			}},
		}); err != nil {
			t.Fatal(err)
		}
		consTM := NewTransferManager(TransferOptions{Store: consSt, Timeout: 5 * time.Second})
		t.Cleanup(func() { consTM.Close() })

		// 1. Initial sync provisions keepMember.
		if err := consTM.ResyncNow(ctx, catName); err != nil {
			t.Fatalf("initial ResyncNow(catalog): %v", err)
		}
		if _, ok := consSt.ZoneInfo(store.ZoneKey(keepMember)); !ok {
			t.Fatal("expected keep109.example. provisioned by catalog")
		}

		// 2. Disable secondary_catalog; producer changes catalog destructively (removes keepMember, adds newMember).
		setZoneDisabledForAudit109(t, consSt, catName, true)
		prodZI, _ := prod.store.ZoneInfo(store.ZoneKey(catName))
		if _, err := prod.store.SetCatalogMembers(ctx, store.CatalogMembersChange{
			Zone:    store.ZoneKey(catName),
			Base:    prodZI.Version,
			Members: []store.CatalogMember{{UniqueID: "m2", Zone: newMember.String()}},
			Author:  "admin",
			Source:  store.SourceAPI,
		}); err != nil {
			t.Fatalf("SetCatalogMembers: %v", err)
		}

		// ResyncNow refuses while disabled.
		if err := consTM.ResyncNow(ctx, catName); err == nil || !strings.Contains(err.Error(), "disabled") {
			t.Fatalf("ResyncNow on disabled catalog = %v, want disabled error", err)
		}

		// HandleNotify returns NOTAUTH + EDENotAuthoritative while disabled.
		notifyWire := audit100BuildNotify(t, 2001, catName.String(), nil, time.Now())
		var nMsg dns.Message
		if err := nMsg.Unpack(notifyWire); err != nil {
			t.Fatal(err)
		}
		var nBuf [4096]byte
		nAns := answer{query: nMsg, buf: nBuf[:]}
		nRep := consTM.HandleNotify(ctx, &nAns, Query{Transport: UDP, Source: loopback, Message: notifyWire}, TSIGKey{}, false)
		var nReply dns.Message
		if err := nReply.Unpack(nRep.Message); err != nil {
			t.Fatal(err)
		}
		if nReply.Header.RCode != dns.RCodeNotAuth {
			t.Fatalf("HandleNotify on disabled secondary_catalog RCode = %v, want NOTAUTH", nReply.Header.RCode)
		}

		// checkAllSecondaries and direct reconcileCatalog MUST NOT mutate member zones while disabled.
		consTM.checkAllSecondaries(ctx)
		newCatSets, err := store.BuildCatalogRRsets(catName, []store.CatalogMember{
			{UniqueID: "m2", Zone: newMember.String()},
		}, "", "ns1.cat-dis109.example.", "hostmaster.cat-dis109.example.")
		if err != nil {
			t.Fatal(err)
		}
		catZI, _ := consSt.ZoneInfo(store.ZoneKey(catName))
		consTM.reconcileCatalog(ctx, catName, catZI, newCatSets)

		if _, ok := consSt.ZoneInfo(store.ZoneKey(keepMember)); !ok {
			t.Fatal("disabled secondary_catalog deleted keep109.example.!")
		}
		if _, ok := consSt.ZoneInfo(store.ZoneKey(newMember)); ok {
			t.Fatal("disabled secondary_catalog provisioned new109.example.!")
		}

		// 3. Re-enable secondary_catalog: ResyncNow reconciles to new upstream state.
		setZoneDisabledForAudit109(t, consSt, catName, false)
		if err := consTM.ResyncNow(ctx, catName); err != nil {
			t.Fatalf("re-enabled ResyncNow(catalog): %v", err)
		}
		if _, ok := consSt.ZoneInfo(store.ZoneKey(keepMember)); ok {
			t.Fatal("expected keep109.example. removed after re-enabled catalog sync")
		}
		if _, ok := consSt.ZoneInfo(store.ZoneKey(newMember)); !ok {
			t.Fatal("expected new109.example. provisioned after re-enabled catalog sync")
		}
	})

	t.Run("OutboundXFRAndNotifyPausedWhenDisabled", func(t *testing.T) {
		ctx := t.Context()
		zname := mustNameF15(t, "xfr-dis109.example.")

		var notifyHits atomic.Int32
		var lc net.ListenConfig
		notifyPC, err := lc.ListenPacket(ctx, "udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = notifyPC.Close() })
		notifyUDPAddr, ok := notifyPC.LocalAddr().(*net.UDPAddr)
		if !ok {
			t.Fatalf("unexpected notify LocalAddr %T", notifyPC.LocalAddr())
		}
		go func() {
			buf := make([]byte, 4096)
			for {
				n, raddr, err := notifyPC.ReadFrom(buf)
				if err != nil {
					return
				}
				var req dns.Message
				if err := req.Unpack(buf[:n]); err != nil {
					continue
				}
				notifyHits.Add(1)
				var out [512]byte
				var b dns.Builder
				b.Reset(out[:], dns.Header{
					ID:            req.Header.ID,
					Response:      true,
					Opcode:        dns.OpcodeNotify,
					Authoritative: true,
					RCode:         dns.RCodeNoError,
				})
				if req.HasQuestion {
					_ = b.AddQuestion(req.Question)
				}
				if wire, err := b.Finish(); err == nil {
					_, _ = notifyPC.WriteTo(wire, raddr)
				}
			}
		}()

		st, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })

		soa := mustParseRRTest(t, zname, dns.TypeSOA, 3600, []string{"ns1.xfr-dis109.example. hostmaster.xfr-dis109.example. 1 3600 600 86400 300"}, zname)
		ns := mustParseRRTest(t, zname, dns.TypeNS, 3600, []string{"ns1.xfr-dis109.example."}, zname)
		if _, err := st.Commit(ctx, store.Edit{
			Author: "admin",
			Source: store.SourceAPI,
			Items: []store.EditItem{
				{
					Key: store.ZoneKey(zname),
					Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{
						Kind: store.ZoneKindPrimary,
						Transfer: &store.ZoneTransferConfig{
							AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"127.0.0.1/32"}, Transports: []string{"tcp"}}},
							AlsoNotify:    []store.NotifyTarget{{Address: "127.0.0.1", Port: notifyUDPAddr.Port, Transport: "udp"}},
						},
					})},
				},
				{Key: store.RRsetKey(zname, zname, dns.TypeSOA), Value: store.Value{RRset: &soa}},
				{Key: store.RRsetKey(zname, zname, dns.TypeNS), Value: store.Value{RRset: &ns}},
			},
		}); err != nil {
			t.Fatal(err)
		}

		tm := NewTransferManager(TransferOptions{
			Store:          st,
			Timeout:        3 * time.Second,
			NotifyDebounce: 20 * time.Millisecond,
		})
		t.Cleanup(func() { tm.Close() })

		// Capture active *dns.Zone before disabling to test EDNSExpireSeconds defense-in-depth.
		activeZone, _ := st.ZoneViews(zname)
		if activeZone == nil {
			t.Fatal("expected active zone")
		}
		if _, ok := tm.EDNSExpireSeconds(activeZone, loopback, TSIGKey{}, false); !ok {
			t.Fatal("expected EDNSExpireSeconds true while enabled")
		}

		// Disable the zone.
		setZoneDisabledForAudit109(t, st, zname, true)

		// 1. HandleStreamTransfer (AXFR) returns REFUSED + EDE NotAuthoritative, NOT SERVFAIL.
		axfrReq := audit100BuildQuery(t, 3001, zname.String(), dns.TypeAXFR, false, nil, time.Now())
		var streamBuf bytes.Buffer
		tm.HandleStreamTransfer(ctx, &streamBuf, axfrReq, loopback, TCP)
		axfrRep := readSingleFramedDNSReply(t, &streamBuf)
		if axfrRep.Header.RCode != dns.RCodeRefused {
			t.Fatalf("disabled HandleStreamTransfer(AXFR) RCode = %v, want REFUSED", axfrRep.Header.RCode)
		}
		if edeCode, _, ok := axfrRep.EDNS.Options.FirstEDE(); !ok || edeCode != dns.EDENotAuthoritative {
			t.Fatalf("disabled HandleStreamTransfer(AXFR) EDE = (%d, %v), want NotAuthoritative", edeCode, ok)
		}

		// 2. HandleUDPTransfer (IXFR) returns REFUSED + EDE NotAuthoritative.
		ixfrWire := audit100BuildQuery(t, 3002, zname.String(), dns.TypeIXFR, false, nil, time.Now())
		var ixfrReq dns.Message
		if err := ixfrReq.Unpack(ixfrWire); err != nil {
			t.Fatal(err)
		}
		var udpBuf [4096]byte
		udpAns := answer{query: ixfrReq, buf: udpBuf[:]}
		udpRep := tm.HandleUDPTransfer(&udpAns, loopback, TSIGKey{}, false)
		var udpMsg dns.Message
		if err := udpMsg.Unpack(udpRep.Message); err != nil {
			t.Fatal(err)
		}
		if udpMsg.Header.RCode != dns.RCodeRefused {
			t.Fatalf("disabled HandleUDPTransfer(IXFR) RCode = %v, want REFUSED", udpMsg.Header.RCode)
		}
		if edeCode, _, ok := udpMsg.EDNS.Options.FirstEDE(); !ok || edeCode != dns.EDENotAuthoritative {
			t.Fatalf("disabled HandleUDPTransfer(IXFR) EDE = (%d, %v), want NotAuthoritative", edeCode, ok)
		}

		// 3. EDNSExpireSeconds returns (0, false) for disabled zone.
		if _, ok := tm.EDNSExpireSeconds(activeZone, loopback, TSIGKey{}, false); ok {
			t.Fatal("EDNSExpireSeconds returned true for disabled zone, want false")
		}

		// 4. NotifyZone fails and onZoneChanged does NOT send NOTIFY while disabled.
		if sent, err := tm.NotifyZone(ctx, zname); err == nil || sent != 0 || !strings.Contains(err.Error(), "disabled") {
			t.Fatalf("disabled NotifyZone = (%d, %v), want (0, disabled error)", sent, err)
		}
		tm.onZoneChanged(ctx, zname)
		time.Sleep(60 * time.Millisecond)
		if notifyHits.Load() != 0 {
			t.Fatalf("NOTIFY sent while zone disabled: hits=%d, want 0", notifyHits.Load())
		}

		// 5. Re-enable: AXFR and NotifyZone succeed again.
		setZoneDisabledForAudit109(t, st, zname, false)
		streamBuf.Reset()
		tm.HandleStreamTransfer(ctx, &streamBuf, axfrReq, loopback, TCP)
		axfrRep2 := readSingleFramedDNSReply(t, &streamBuf)
		if axfrRep2.Header.RCode != dns.RCodeNoError {
			t.Fatalf("re-enabled HandleStreamTransfer(AXFR) RCode = %v, want NOERROR", axfrRep2.Header.RCode)
		}
		sent, err := tm.NotifyZone(ctx, zname)
		if err != nil || sent != 1 {
			t.Fatalf("re-enabled NotifyZone = (%d, %v), want (1, nil)", sent, err)
		}
		if notifyHits.Load() != 1 {
			t.Fatalf("re-enabled notifyHits = %d, want 1", notifyHits.Load())
		}
	})
}

func mustParseRRTest(t *testing.T, owner dns.Name, typ dns.Type, ttl uint32, records []string, origin dns.Name) dns.RRset {
	t.Helper()
	set, err := dns.ParseRRset(owner, typ, ttl, records, origin)
	if err != nil {
		t.Fatalf("ParseRRset(%s, %s): %v", owner, typ, err)
	}
	return set
}
