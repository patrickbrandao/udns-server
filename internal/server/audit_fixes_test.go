package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/dnssec/validate"
	"github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestAudit013ReconcileCatalogErrorHandlingAndUIDRotation(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	cat := mustNameF15(t, "cat13.example.")
	mem := mustNameF15(t, "mem13.example.")
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: store.ZoneKey(cat), Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{Kind: store.ZoneKindSecondaryCatalog})}},
			{Key: store.ZoneKey(mem), Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{
				Kind:     store.ZoneKindSecondary,
				Transfer: &store.ZoneTransferConfig{OwnerCatalog: "cat13.example", CatalogUID: "uid1"},
			})}},
		},
	}); err != nil {
		t.Fatalf("seed catalog/member: %v", err)
	}
	soa, _ := dns.ParseRRset(mem, dns.TypeSOA, 3600,
		[]string{"ns1.mem13.example. hostmaster.mem13.example. 10 3600 600 86400 300"}, mem)
	ns, _ := dns.ParseRRset(mem, dns.TypeNS, 3600, []string{"ns1.mem13.example."}, mem)
	if err := st.SaveSecondaryZone(ctx, store.SecondaryState{
		Zone: mem, Serial: 10, State: "active", ExpireAt: time.Now().Add(time.Hour),
	}, []dns.RRset{soa, ns}); err != nil {
		t.Fatalf("SaveSecondaryZone: %v", err)
	}

	var logBuf syncBuffer
	logger, err := log.New(log.Options{
		Server:  "ns-audit-013",
		Service: []log.Destination{log.DestStdout},
		Stdout:  &logBuf,
	})
	if err != nil {
		t.Fatalf("log.New: %v", err)
	}
	defer func() { _ = logger.Shutdown(ctx) }()

	tm := NewTransferManager(TransferOptions{Store: st, Logger: logger})
	defer tm.Close()
	catInfo, _ := st.ZoneInfo(store.ZoneKey(cat))

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()

	// 1. If SetZoneTransferConfig fails during unique-id rotation, log warning and keep local secondary intact.
	setsRot, err := store.BuildCatalogRRsets(cat, []store.CatalogMember{{UniqueID: "uid2", Zone: "mem13.example"}}, "", "", "")
	if err != nil {
		t.Fatalf("BuildCatalogRRsets rot: %v", err)
	}
	tm.reconcileCatalog(canceledCtx, cat, catInfo, setsRot)
	if st.ServedSnapshot().Zones.Find(mem, dns.TypeSOA) == nil {
		t.Fatal("member zone lost from memory after failed SetZoneTransferConfig")
	}

	// 2. If Commit fails while removing a member, log warning and keep local secondary intact.
	setsEmpty, err := store.BuildCatalogRRsets(cat, nil, "", "", "")
	if err != nil {
		t.Fatalf("BuildCatalogRRsets empty: %v", err)
	}
	tm.reconcileCatalog(canceledCtx, cat, catInfo, setsEmpty)
	if st.ServedSnapshot().Zones.Find(mem, dns.TypeSOA) == nil {
		t.Fatal("member zone lost from memory after failed Commit")
	}
	_ = logger.Shutdown(ctx)
	logged := logBuf.String()
	if !strings.Contains(logged, "failed to update catalog member zone config") {
		t.Fatalf("expected SetZoneTransferConfig failure warning in log, got:\n%s", logged)
	}
	if !strings.Contains(logged, "failed to remove catalog member zone") {
		t.Fatalf("expected Commit removal failure warning in log, got:\n%s", logged)
	}

	// 3. When SetZoneTransferConfig succeeds on unique-id rotation, local secondary data and memory are cleared atomically.
	tm.log = nil
	tm.reconcileCatalog(ctx, cat, catInfo, setsRot)
	if st.ServedSnapshot().Zones.Find(mem, dns.TypeSOA) != nil {
		t.Fatal("member zone still served after successful unique-id rotation")
	}
	if _, found, err := st.SecondaryState(ctx, mem); err != nil || found {
		t.Fatalf("local_secondary_state still present after unique-id rotation: found=%v err=%v", found, err)
	}
}

func TestAudit010MultiMessageAXFRCompressionIntegrity(t *testing.T) {
	tm := NewTransferManager(TransferOptions{})
	defer tm.Close()

	zname := mustNameF15(t, "big10.example.")
	soaData, err := dns.ParseData(dns.TypeSOA, "ns1.big10.example. hostmaster.big10.example. 1 3600 600 86400 300", zname)
	if err != nil {
		t.Fatal(err)
	}
	soaRec := dns.Record{Name: zname, Type: dns.TypeSOA, Class: dns.ClassIN, TTL: 3600, Data: soaData}
	// Build > 200 KB of records with hundreds of distinct names so streamRecords emits >= 4 messages
	// overflowing Builder.hashUndoCap on every message.
	txtPayload := make([]byte, 201)
	txtPayload[0] = 200
	for i := 1; i < len(txtPayload); i++ {
		txtPayload[i] = 'a' + byte(i%26)
	}
	records := make([]dns.Record, 0, 900)
	records = append(records, soaRec)
	for i := range 850 {
		nm := mustNameF15(t, fmt.Sprintf("node-%04d.grp-%03d.big10.example.", i, i%90))
		records = append(records, dns.Record{
			Name:  nm,
			Type:  dns.TypeTXT,
			Class: dns.ClassIN,
			TTL:   300,
			Data:  txtPayload,
		})
	}
	records = append(records, soaRec)

	var reqBuf [128]byte
	var rb dns.Builder
	rb.Reset(reqBuf[:], dns.Header{ID: 0x4242, Opcode: dns.OpcodeQuery})
	_ = rb.AddQuestion(dns.Question{Name: zname, Type: dns.TypeAXFR, Class: dns.ClassIN})
	reqWire, err := rb.Finish()
	if err != nil {
		t.Fatal(err)
	}
	var req dns.Message
	if err := req.Unpack(reqWire); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := tm.streamRecords(t.Context(), &out, &req, records, dns.TSIG{}, false, 0); err != nil {
		t.Fatalf("streamRecords: %v", err)
	}

	raw := out.Bytes()
	msgCount := 0
	recCount := 0
	for len(raw) > 0 {
		if len(raw) < 2 {
			t.Fatal("truncated frame length")
		}
		n := int(binary.BigEndian.Uint16(raw[:2]))
		raw = raw[2:]
		if len(raw) < n {
			t.Fatalf("truncated frame body: need %d, have %d", n, len(raw))
		}
		var msg dns.Message
		if err := msg.Unpack(raw[:n]); err != nil {
			t.Fatalf("message %d failed Unpack: %v", msgCount, err)
		}
		for r := range msg.Records(dns.SectionAnswer) {
			if recCount >= len(records) {
				t.Fatalf("received extra record %d: %s", recCount, r.Name)
			}
			if !r.Name.Equal(records[recCount].Name) || r.Type != records[recCount].Type {
				t.Fatalf("record %d mismatch: got %s %s, want %s %s",
					recCount, r.Name, r.Type, records[recCount].Name, records[recCount].Type)
			}
			recCount++
		}
		raw = raw[n:]
		msgCount++
	}
	if msgCount < 3 {
		t.Fatalf("expected >= 3 AXFR messages, got %d", msgCount)
	}
	if recCount != len(records) {
		t.Fatalf("unpacked %d records across %d messages, want %d", recCount, msgCount, len(records))
	}
}

func TestAudit011XoTMuxNoPanicOnShutdownAndNoPoolDeadlock(t *testing.T) {
	tm := NewTransferManager(TransferOptions{Timeout: 5 * time.Second})
	defer tm.Close()

	makeFrame := func(id uint16, seq byte) []byte {
		var b [16]byte
		binary.BigEndian.PutUint16(b[0:2], id)
		b[2] = 0x84 // QR=1, AA=1
		b[15] = seq
		return b[:]
	}

	// 1. Early close of exchange 1 after >64 frames queued must NOT deadlock readLoop on pooled conn.
	c1, c2 := net.Pipe()
	pool := newXoTConnPool(tm)
	mc := newXoTMuxConnForTest(pool, c1)
	var rl1WG sync.WaitGroup
	rl1WG.Go(mc.readLoop)
	defer func() {
		mc.shutdown(io.EOF)
		rl1WG.Wait()
	}()

	exch1Done := make(chan struct{})
	serverErr := make(chan error, 1)
	go func() {
		defer func() { _ = c2.Close() }()
		req1, err := readFramedDNS(c2)
		if err != nil {
			serverErr <- err
			return
		}
		id1 := binary.BigEndian.Uint16(req1[0:2])
		for i := range 100 {
			if err := writeFramedDNS(c2, makeFrame(id1, byte(i))); err != nil {
				serverErr <- err
				return
			}
		}
		close(exch1Done)
		req2, err := readFramedDNS(c2)
		if err != nil {
			serverErr <- err
			return
		}
		id2 := binary.BigEndian.Uint16(req2[0:2])
		if err := writeFramedDNS(c2, makeFrame(id2, 0xaa)); err != nil {
			serverErr <- err
			return
		}
		serverErr <- nil
	}()

	exch1, _, err := mc.send(0x1001, makeFrame(0x1001, 0))
	if err != nil {
		t.Fatalf("mc.send exch1: %v", err)
	}
	ctx1, cancel1 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel1()
	if _, err := exch1.nextFrame(ctx1); err != nil {
		t.Fatalf("exch1 first frame: %v", err)
	}
	for len(exch1.entry.ch) < cap(exch1.entry.ch) {
		select {
		case <-ctx1.Done():
			t.Fatal("timed out waiting for exch1 channel to fill")
		case <-time.After(time.Millisecond):
		}
	}
	time.Sleep(5 * time.Millisecond)
	exch1.close()

	select {
	case <-exch1Done:
	case <-ctx1.Done():
		t.Fatal("deadlock: readLoop stalled after early close of exch1 with >64 frames")
	}

	exch2, _, err := mc.send(0x1002, makeFrame(0x1002, 0))
	if err != nil {
		t.Fatalf("mc.send exch2: %v", err)
	}
	defer exch2.close()
	f2, err := exch2.nextFrame(ctx1)
	if err != nil {
		t.Fatalf("exch2 nextFrame failed after exch1 abort: %v", err)
	}
	if binary.BigEndian.Uint16(f2[0:2]) != 0x1002 || f2[15] != 0xaa {
		t.Fatalf("unexpected frame on exch2: %x", f2)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server error: %v", err)
	}

	// 2. Concurrent shutdown() while readLoop is parked on full entry.ch OR actively delivering frames
	// must NEVER panic or trigger a data race.
	for iter := range 40 {
		p1, p2 := net.Pipe()
		m := newXoTMuxConnForTest(pool, p1)
		var wg sync.WaitGroup
		wg.Go(m.readLoop)
		wg.Go(func() {
			defer func() { _ = p2.Close() }()
			req, err := readFramedDNS(p2)
			if err != nil {
				return
			}
			id := binary.BigEndian.Uint16(req[0:2])
			for seq := byte(0); ; seq++ {
				if writeFramedDNS(p2, makeFrame(id, seq)) != nil {
					return
				}
			}
		})
		ex, _, err := m.send(0x2001, makeFrame(0x2001, 0))
		if err != nil {
			m.shutdown(io.EOF)
			wg.Wait()
			t.Fatalf("iter %d send failed: %v", iter, err)
		}
		iterCtx, iterCancel := context.WithTimeout(context.Background(), 5*time.Second)
		if iter%2 == 0 {
			// Deterministic parked-send window: let readLoop fill entry.ch (64) and block sending #65,
			// then call external shutdown().
			for len(ex.entry.ch) < cap(ex.entry.ch) {
				select {
				case <-iterCtx.Done():
					iterCancel()
					m.shutdown(io.EOF)
					wg.Wait()
					t.Fatalf("iter %d timed out filling entry.ch", iter)
				case <-time.After(time.Millisecond):
				}
			}
			m.shutdown(io.EOF)
		} else {
			// Active streaming window: trigger shutdown concurrently after consuming initial frames.
			for range 4 {
				if _, err := ex.nextFrame(iterCtx); err != nil {
					break
				}
			}
			wg.Go(func() {
				m.shutdown(io.EOF)
			})
			for {
				if _, err := ex.nextFrame(iterCtx); err != nil {
					if errors.Is(err, context.DeadlineExceeded) {
						iterCancel()
						m.shutdown(io.EOF)
						wg.Wait()
						t.Fatalf("iter %d nextFrame timed out", iter)
					}
					break
				}
			}
		}
		iterCancel()
		ex.close()
		wg.Wait()
	}

	// 3. Trailing frames buffered before peer EOF must all be delivered in strict FIFO order
	// even when mc.done is already closed before the first nextFrame() call.
	e1, e2 := net.Pipe()
	mcEOF := newXoTMuxConnForTest(pool, e1)
	var eofWG sync.WaitGroup
	eofWG.Go(mcEOF.readLoop)
	const wantFrames = 5
	eofWG.Go(func() {
		defer func() { _ = e2.Close() }()
		req, err := readFramedDNS(e2)
		if err != nil {
			return
		}
		id := binary.BigEndian.Uint16(req[0:2])
		for i := range wantFrames {
			if writeFramedDNS(e2, makeFrame(id, byte(i+1))) != nil {
				return
			}
		}
	})
	exEOF, _, err := mcEOF.send(0x3001, makeFrame(0x3001, 0))
	if err != nil {
		mcEOF.shutdown(io.EOF)
		eofWG.Wait()
		t.Fatalf("send exEOF: %v", err)
	}
	defer exEOF.close()
	eofCtx, eofCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer eofCancel()
	select {
	case <-mcEOF.done:
	case <-eofCtx.Done():
		t.Fatal("timed out waiting for peer EOF shutdown")
	}
	for i := range wantFrames {
		msg, err := exEOF.nextFrame(eofCtx)
		if err != nil {
			t.Fatalf("frame %d after EOF failed: %v", i, err)
		}
		if got := msg[15]; got != byte(i+1) {
			t.Fatalf("frame %d seq = %d, want %d", i, got, i+1)
		}
	}
	if _, err := exEOF.nextFrame(eofCtx); !errors.Is(err, io.EOF) {
		t.Fatalf("expected io.EOF after draining %d frames, got %v", wantFrames, err)
	}
	eofWG.Wait()
}

func newXoTMuxConnForTest(pool *xotConnPool, conn net.Conn) *xotMuxConn {
	return &xotMuxConn{
		pool:    pool,
		conn:    conn,
		pending: make(map[uint16]*xotPending),
		done:    make(chan struct{}),
	}
}

func TestAudit002TransferTSIGMitmAndEOFAttack(t *testing.T) {
	ctx := context.Background()
	secret := []byte("fedcba9876543210fedcba9876543210")
	keyName := mustNameF15(t, "xfr002.example.")
	tsigKey, err := dns.NewTSIGKey(keyName, dns.TSIGHMACSHA256, secret)
	if err != nil {
		t.Fatal(err)
	}
	zname := mustNameF15(t, "sec002.example.")
	soaData, err := dns.ParseData(dns.TypeSOA, "ns1.sec002.example. hostmaster.sec002.example. 10 3600 600 86400 300", zname)
	if err != nil {
		t.Fatal(err)
	}
	soaRec := dns.Record{Name: zname, Type: dns.TypeSOA, Class: dns.ClassIN, TTL: 3600, Data: soaData}
	nsData, err := dns.ParseData(dns.TypeNS, "ns1.sec002.example.", zname)
	if err != nil {
		t.Fatal(err)
	}
	nsRec := dns.Record{Name: zname, Type: dns.TypeNS, Class: dns.ClassIN, TTL: 3600, Data: nsData}
	evilRec := dns.Record{Name: mustNameF15(t, "evil.sec002.example."), Type: dns.TypeA, Class: dns.ClassIN, TTL: 60, Data: []byte{198, 51, 100, 66}}
	goodRec := dns.Record{Name: mustNameF15(t, "good.sec002.example."), Type: dns.TypeA, Class: dns.ClassIN, TTL: 60, Data: []byte{198, 51, 100, 77}}

	buildFrame := func(id uint16, includeQ bool, recs ...dns.Record) []byte {
		buf := make([]byte, 4096)
		var b dns.Builder
		b.Reset(buf, dns.Header{ID: id, Response: true, Authoritative: true})
		if includeQ {
			_ = b.AddQuestion(dns.Question{Name: zname, Type: dns.TypeAXFR, Class: dns.ClassIN})
		}
		for _, rec := range recs {
			if err := b.AddRecord(dns.SectionAnswer, rec); err != nil {
				t.Fatal(err)
			}
		}
		w, err := b.Finish()
		if err != nil {
			t.Fatal(err)
		}
		return append([]byte(nil), w...)
	}

	runMockPrimary := func(t *testing.T, handler func(conn net.Conn, req *dns.Message, ts dns.TSIG, now time.Time)) (int, func()) {
		t.Helper()
		var lc net.ListenConfig
		ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer func() { _ = c.Close() }()
			rawReq, err := readFramedDNS(c)
			if err != nil {
				return
			}
			var req dns.Message
			if err := req.Unpack(rawReq); err != nil {
				return
			}
			now := time.Now().UTC()
			ts, err := req.VerifyTSIG(now, func(n dns.Name) *dns.TSIGKey {
				if n.Equal(keyName) {
					return tsigKey
				}
				return nil
			})
			if err != nil {
				return
			}
			handler(c, &req, ts, now)
		}()
		_, portStr, _ := net.SplitHostPort(ln.Addr().String())
		port, _ := strconv.Atoi(portStr)
		return port, func() {
			_ = ln.Close()
			<-done
		}
	}

	keys := staticTSIGMap{keyName.Lower(): {Key: tsigKey, Zone: zname, Account: "ops"}}
	tm := NewTransferManager(TransferOptions{Keys: keys, Timeout: 5 * time.Second})
	defer tm.Close()

	// 1. MITM attack: [signed msg0, injected unsigned frame, signed msg1 (without injected frame)] MUST fail!
	port1, stop1 := runMockPrimary(t, func(c net.Conn, req *dns.Message, ts dns.TSIG, now time.Time) {
		f0, _ := ts.SignChain(buildFrame(req.Header.ID, true, soaRec, nsRec), now)
		fInj := buildFrame(req.Header.ID, false, evilRec)
		f1, _ := ts.SignChain(buildFrame(req.Header.ID, false, soaRec), now)
		_ = writeFramedDNS(c, f0)
		_ = writeFramedDNS(c, fInj)
		_ = writeFramedDNS(c, f1)
	})
	defer stop1()
	ep1 := store.PrimaryEndpoint{Address: "127.0.0.1", Port: port1, Transport: "tcp", TSIGKeyName: keyName.String()}
	if _, _, _, _, _, err := tm.transferZoneFromPrimary(ctx, zname, ep1, false, 0, nil); err == nil {
		t.Fatal("MITM injected unsigned intermediate frame was accepted!")
	}

	// 2a. Closing SOA without TSIG (exits at SOA-match check) MUST fail!
	port2, stop2 := runMockPrimary(t, func(c net.Conn, req *dns.Message, ts dns.TSIG, now time.Time) {
		f0, _ := ts.SignChain(buildFrame(req.Header.ID, true, soaRec, nsRec), now)
		fLastUnsigned := buildFrame(req.Header.ID, false, soaRec)
		_ = writeFramedDNS(c, f0)
		_ = writeFramedDNS(c, fLastUnsigned)
	})
	defer stop2()
	ep2 := store.PrimaryEndpoint{Address: "127.0.0.1", Port: port2, Transport: "tcp", TSIGKeyName: keyName.String()}
	if _, _, _, _, _, err := tm.transferZoneFromPrimary(ctx, zname, ep2, false, 0, nil); err == nil {
		t.Fatal("closing SOA frame without TSIG was accepted!")
	}

	// 2b. Trailing unsigned frame where last record is NOT SOA so the loop actually hits io.EOF
	// with hasFirstSOA && soaCount >= 2 MUST fail on verifier.Finish()!
	port2b, stop2b := runMockPrimary(t, func(c net.Conn, req *dns.Message, ts dns.TSIG, now time.Time) {
		f0, _ := ts.SignChain(buildFrame(req.Header.ID, true, soaRec, nsRec), now)
		// Second SOA followed by evilRec so last.Type != TypeSOA -> loop reads again and hits io.EOF!
		fLastEOF := buildFrame(req.Header.ID, false, soaRec, evilRec)
		_ = writeFramedDNS(c, f0)
		_ = writeFramedDNS(c, fLastEOF)
	})
	defer stop2b()
	ep2b := store.PrimaryEndpoint{Address: "127.0.0.1", Port: port2b, Transport: "tcp", TSIGKeyName: keyName.String()}
	if _, _, _, _, _, err := tm.transferZoneFromPrimary(ctx, zname, ep2b, false, 0, nil); err == nil {
		t.Fatal("trailing unsigned frame terminated by io.EOF was accepted!")
	}

	// 2c. MITM injecting an unsigned intermediate frame with RCode=REFUSED MUST fail with TSIG error
	// and MUST NOT return xfrRCodeError (which would poison ixfrNegCache for 24h)!
	port2c, stop2c := runMockPrimary(t, func(c net.Conn, req *dns.Message, ts dns.TSIG, now time.Time) {
		f0, _ := ts.SignChain(buildFrame(req.Header.ID, true, soaRec, nsRec), now)
		var b dns.Builder
		var rbuf [128]byte
		b.Reset(rbuf[:], dns.Header{ID: req.Header.ID, Response: true, RCode: dns.RCodeRefused})
		fRefused, _ := b.Finish()
		_ = writeFramedDNS(c, f0)
		_ = writeFramedDNS(c, fRefused)
	})
	defer stop2c()
	ep2c := store.PrimaryEndpoint{Address: "127.0.0.1", Port: port2c, Transport: "tcp", TSIGKeyName: keyName.String()}
	_, _, _, _, _, err2c := tm.transferZoneFromPrimary(ctx, zname, ep2c, false, 0, nil)
	if err2c == nil {
		t.Fatal("unsigned REFUSED intermediate frame was accepted!")
	}
	if _, isRCode := errors.AsType[xfrRCodeError](err2c); isRCode {
		t.Fatalf("unsigned REFUSED returned xfrRCodeError (%v), risking ixfrNegCache poisoning", err2c)
	}

	// 3. RFC 8945 §5.3.1 compliant Primary sending [signed msg0, unsigned msg1, signed msg2 covering msg1] MUST succeed!
	port3, stop3 := runMockPrimary(t, func(c net.Conn, req *dns.Message, ts dns.TSIG, now time.Time) {
		f0, _ := ts.SignChain(buildFrame(req.Header.ID, true, soaRec, nsRec), now)
		var m0 dns.Message
		_ = m0.Unpack(f0)
		tsigRec0, _, _ := m0.TSIG()
		// Extract MAC from msg0's TSIG RR wire data.
		mac0 := extractTSIGMACFromRData(t, tsigRec0.Data)

		rawMid := buildFrame(req.Header.ID, false, goodRec)
		rawEnd := buildFrame(req.Header.ID, false, soaRec)

		// Sign rawEnd covering mac0 || rawMid || rawEnd || TimeSigned(6B) || Fudge(2B).
		tSec := uint64(max(now.UTC().Unix(), 0))
		h := hmac.New(sha256.New, secret)
		var lbuf [2]byte
		binary.BigEndian.PutUint16(lbuf[:], uint16(len(mac0)&0xffff))
		h.Write(lbuf[:])
		h.Write(mac0)
		h.Write(rawMid)
		h.Write(rawEnd)
		var timers [8]byte
		binary.BigEndian.PutUint16(timers[0:2], uint16((tSec>>32)&0xffff))
		binary.BigEndian.PutUint32(timers[2:6], uint32(tSec&0xffffffff))
		binary.BigEndian.PutUint16(timers[6:8], 300)
		h.Write(timers[:])
		macEnd := h.Sum(nil)

		algWire := mustNameF15(t, "hmac-sha256.").AppendWire(nil)
		var rdata []byte
		rdata = append(rdata, algWire...)
		rdata = append(rdata, timers[:]...)
		rdata = binary.BigEndian.AppendUint16(rdata, uint16(len(macEnd)&0xffff))
		rdata = append(rdata, macEnd...)
		rdata = binary.BigEndian.AppendUint16(rdata, req.Header.ID)
		rdata = binary.BigEndian.AppendUint16(rdata, 0) // error
		rdata = binary.BigEndian.AppendUint16(rdata, 0) // other len
		f2, err := dns.AppendRecord(rawEnd, dns.Record{Name: keyName, Type: dns.TypeTSIG, Class: dns.ClassANY, Data: rdata})
		if err != nil {
			return
		}
		_ = writeFramedDNS(c, f0)
		_ = writeFramedDNS(c, rawMid)
		_ = writeFramedDNS(c, f2)
	})
	defer stop3()
	ep3 := store.PrimaryEndpoint{Address: "127.0.0.1", Port: port3, Transport: "tcp", TSIGKeyName: keyName.String()}
	sets, soa, _, _, _, err := tm.transferZoneFromPrimary(ctx, zname, ep3, false, 0, nil)
	if err != nil {
		t.Fatalf("RFC 8945 §5.3.1 compliant stream with unsigned intermediate rejected: %v", err)
	}
	if soa.Serial != 10 {
		t.Fatalf("SOA serial = %d, want 10", soa.Serial)
	}
	foundGood := false
	for _, s := range sets {
		if s.Name.Equal(goodRec.Name) && s.Type == dns.TypeA {
			foundGood = true
		}
	}
	if !foundGood {
		t.Fatal("missing good.sec002.example A record from RFC 8945 §5.3.1 transfer")
	}
}

func extractTSIGMACFromRData(t *testing.T, data []byte) []byte {
	t.Helper()
	// Skip algorithm domain name (uncompressed wire labels ending in 0).
	i := 0
	for i < len(data) && data[i] != 0 {
		i += 1 + int(data[i])
	}
	i++ // trailing root byte
	// Skip TimeSigned (6B) + Fudge (2B).
	i += 8
	macLen := int(binary.BigEndian.Uint16(data[i : i+2]))
	i += 2
	return append([]byte(nil), data[i:i+macLen]...)
}

func TestAudit012AXFRSignedZoneIncludesNSECAndNSEC3WithRRSIG(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	zname := mustNameF15(t, "signed12.example.")
	soa, err := dns.ParseRRset(zname, dns.TypeSOA, 3600,
		[]string{"ns1.signed12.example. hostmaster.signed12.example. 42 3600 600 86400 300"}, zname)
	if err != nil {
		t.Fatal(err)
	}
	ns, err := dns.ParseRRset(zname, dns.TypeNS, 3600, []string{"ns1.signed12.example."}, zname)
	if err != nil {
		t.Fatal(err)
	}
	www, err := dns.ParseRRset(mustNameF15(t, "www.signed12.example."), dns.TypeA, 300, []string{"198.51.100.12"}, zname)
	if err != nil {
		t.Fatal(err)
	}
	wild, err := dns.ParseRRset(mustNameF15(t, "*.wild.signed12.example."), dns.TypeTXT, 300, []string{`"hello"`}, zname)
	if err != nil {
		t.Fatal(err)
	}
	subNS, err := dns.ParseRRset(mustNameF15(t, "deleg.signed12.example."), dns.TypeNS, 300, []string{"ns1.other.example."}, zname)
	if err != nil {
		t.Fatal(err)
	}

	key, err := dnssec.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name      string
		denial    dnssec.Denial
		wantType  dns.Type
		wantParam bool
	}{
		{"NSEC", dnssec.NSEC, dns.TypeNSEC, false},
		{"NSEC3", dnssec.NSEC3, dns.TypeNSEC3, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			apex, err := dnssec.ApexSets(zname, soa.TTL, tc.denial, key.Public())
			if err != nil {
				t.Fatalf("ApexSets: %v", err)
			}
			baseSets := append([]dns.RRset{soa, ns, www, wild, subNS}, apex...)
			rawZone, _ := dns.NewZone(zname, baseSets)
			signing, err := dnssec.Start(rawZone, dnssec.Config{Keys: []*dnssec.PrivateKey{key}, Denial: tc.denial}, nil)
			if err != nil {
				t.Fatalf("dnssec.Start: %v", err)
			}
			if err := signing.Sign(now, signing.Missing()); err != nil {
				t.Fatalf("signing.Sign: %v", err)
			}
			sz, err := signing.Finish()
			if err != nil {
				t.Fatalf("signing.Finish: %v", err)
			}
			signed := rawZone.With(sz)
			soaRec, _, ok := zoneSOARecord(signed)
			if !ok {
				t.Fatal("missing SOA")
			}

			axfr := buildAXFRRecords(signed, soaRec)
			if len(axfr) < 2 || axfr[0].Type != dns.TypeSOA || axfr[len(axfr)-1].Type != dns.TypeSOA {
				t.Fatalf("invalid AXFR framing: len=%d", len(axfr))
			}

			var denialCount, denialSigCount, paramCount int
			for _, rec := range axfr {
				switch rec.Type {
				case tc.wantType:
					denialCount++
				case dns.TypeNSEC3PARAM:
					paramCount++
				case dns.TypeRRSIG:
					if len(rec.Data) >= 2 && dns.Type(binary.BigEndian.Uint16(rec.Data[0:2])) == tc.wantType {
						denialSigCount++
					}
				}
			}
			if denialCount != sz.NumLinks() || denialCount == 0 {
				t.Fatalf("AXFR emitted %d %s records, want %d", denialCount, tc.wantType, sz.NumLinks())
			}
			if denialSigCount != sz.NumLinks() {
				t.Fatalf("AXFR emitted %d RRSIG(%s) records, want %d", denialSigCount, tc.wantType, sz.NumLinks())
			}
			if tc.wantParam && paramCount != 1 {
				t.Fatalf("AXFR emitted %d NSEC3PARAM records, want 1", paramCount)
			}

			// Validate the entire AXFR zone (excluding duplicate closing SOA) with independent DNSSEC validator.
			v := validate.Validator{
				Zone: zname,
				Now:  now,
				Keys: [][]byte{key.Public().AppendData(nil)},
			}
			if err := v.Records(axfr[:len(axfr)-1]); err != nil {
				t.Fatalf("validate.Validator.Records failed on AXFR output: %v", err)
			}
		})
	}
}

func TestAudit022WithheldZoneRefusedByAXFRIXFRAndUDPIXFR(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	zname := mustNameF15(t, "withheld22.example.")
	soa, _ := dns.ParseRRset(zname, dns.TypeSOA, 3600,
		[]string{"ns1.withheld22.example. hostmaster.withheld22.example. 1 3600 600 86400 300"}, zname)
	ns, _ := dns.ParseRRset(zname, dns.TypeNS, 3600, []string{"ns1.withheld22.example."}, zname)
	aRec, _ := dns.ParseRRset(mustNameF15(t, "www.withheld22.example."), dns.TypeA, 300, []string{"198.51.100.22"}, zname)
	zd := store.ZoneData{
		Kind: store.ZoneKindPrimary,
		Transfer: &store.ZoneTransferConfig{
			AllowTransfer: []store.TransferACLRule{{
				CIDRs:      []string{"127.0.0.1/32"},
				Transports: []string{"tcp", "xot", "xoq"},
			}},
		},
	}
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: store.ZoneKey(zname), Value: store.Value{Data: store.EncodeZoneData(zd)}},
			{Key: store.RRsetKey(zname, zname, dns.TypeSOA), Value: store.Value{RRset: &soa}},
			{Key: store.RRsetKey(zname, zname, dns.TypeNS), Value: store.Value{RRset: &ns}},
			{Key: store.RRsetKey(zname, mustNameF15(t, "www.withheld22.example."), dns.TypeA), Value: store.Value{RRset: &aRec}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	// Enable DNSSEC state with a key and attach a Signer that returns withheld{} to simulate
	// a zone whose DS is published while signing is unavailable/pending (specs/006:79).
	key, err := dnssec.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	d, err := st.DNSSEC(store.ZoneKey(zname))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ChangeDNSSEC(ctx, store.DNSSECChange{
		Zone: store.ZoneKey(zname), Base: d.Version, Action: store.EnableDNSSEC,
		NewKey: store.NewDNSSECKey{Algorithm: dnssec.Algorithm, PublicKey: key.Public().AppendData(nil), Private: store.Private(key.Secret())},
		Author: "admin", Source: store.SourceAPI,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SetSigner(ctx, func(_ context.Context, z store.ZoneToSign) (*dns.Zone, error) {
		return z.Zone.With(withheld{}), errors.New("simulated signing failure")
	}); err != nil {
		t.Fatal(err)
	}
	served := st.ServedSnapshot().Zones.Find(zname, dns.TypeSOA)
	if served == nil || !isWithheld(served) {
		t.Fatalf("expected zone to be withheld, got %v", served)
	}

	tm := NewTransferManager(TransferOptions{Store: st})
	defer tm.Close()
	resp := NewResponderWithOptions(ResponderOptions{Source: st, Transfers: tm})

	makeXFRReq := func(qtype dns.Type) []byte {
		var buf [512]byte
		var b dns.Builder
		b.Reset(buf[:], dns.Header{ID: 0x2222, Opcode: dns.OpcodeQuery})
		_ = b.SetEDNS(dns.EDNS{UDPSize: 1232, DO: true})
		_ = b.AddQuestion(dns.Question{Name: zname, Type: qtype, Class: dns.ClassIN})
		if qtype == dns.TypeIXFR {
			for r := range soa.Records() {
				_ = b.AddRecord(dns.SectionAuthority, r)
			}
		}
		w, err := b.Finish()
		if err != nil {
			t.Fatal(err)
		}
		return append([]byte(nil), w...)
	}

	src := netip.MustParseAddr("127.0.0.1")
	checkServFailNotReady := func(t *testing.T, label string, wire []byte) {
		t.Helper()
		var m dns.Message
		if err := m.Unpack(wire); err != nil {
			t.Fatalf("%s: Unpack: %v", label, err)
		}
		if m.Header.RCode != dns.RCodeServFail {
			t.Fatalf("%s: RCode = %s, want SERVFAIL (unsigned withheld zone leaked!)", label, m.Header.RCode)
		}
		for r := range m.Records(dns.SectionAnswer) {
			t.Fatalf("%s: leaked Answer record %s %s from withheld zone", label, r.Name, r.Type)
		}
		if !m.HasEDNS {
			t.Fatalf("%s: expected EDNS with EDE NotReady", label)
		}
		if ede, _, ok := m.EDNS.Options.FirstEDE(); !ok || ede != dns.EDENotReady {
			t.Fatalf("%s: FirstEDE() = (%d, %v), want EDE NotReady (%d)", label, ede, ok, dns.EDENotReady)
		}
	}

	// 1. Stream AXFR over TCP, DoT (XoT), DoQ (XoQ), plus Stream IXFR over TCP.
	for _, tc := range []struct {
		label string
		qtype dns.Type
		tr    Transport
	}{
		{"AXFR-TCP", dns.TypeAXFR, TCP},
		{"AXFR-XoT", dns.TypeAXFR, DoT},
		{"AXFR-XoQ", dns.TypeAXFR, DoQ},
		{"IXFR-TCP", dns.TypeIXFR, TCP},
	} {
		var out bytes.Buffer
		tm.HandleStreamTransfer(ctx, &out, makeXFRReq(tc.qtype), src, tc.tr)
		raw := out.Bytes()
		if len(raw) < 2 {
			t.Fatalf("%s: empty stream response", tc.label)
		}
		n := int(binary.BigEndian.Uint16(raw[:2]))
		if len(raw) != 2+n {
			t.Fatalf("%s: expected single framed SERVFAIL reply, got %d bytes (first frame %d)", tc.label, len(raw), n)
		}
		checkServFailNotReady(t, tc.label, raw[2:])
	}

	// 2. UDP IXFR via Responder -> HandleUDPTransfer.
	rep := resp.Respond(make([]byte, 4096), Query{
		Message:   makeXFRReq(dns.TypeIXFR),
		Source:    src,
		Transport: UDP,
	})
	checkServFailNotReady(t, "IXFR-UDP", rep.Message)
}

func listenAuditRetry(t testing.TB, ctx context.Context, o Options, tun tuning) *Listener {
	t.Helper()
	for try := 0; ; try++ {
		l, err := listen(ctx, o, tun)
		if errors.Is(err, syscall.EADDRINUSE) && try < 100 {
			continue
		}
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		return l
	}
}

func TestAudit025ProxyProtocolTCPShutdownNoDataRaceAndFastExit(t *testing.T) {
	r, _ := newResponder(testZones(t))
	qWire := ask("www.example", dns.TypeA).pack(t)
	var framed [2 + 512]byte
	binary.BigEndian.PutUint16(framed[:2], uint16(len(qWire)&0xffff))
	copy(framed[2:], qWire)
	frameBytes := framed[:2+len(qWire)]

	for range 20 {
		tuning := testTuning()
		tuning.idle = 5 * time.Second
		l := listenAuditRetry(t, t.Context(), Options{
			Address: "127.0.0.1:0",
			Handler: r.Respond,
			Logger:  &logs{},
		}, tuning)
		l.SetProxyProtocol([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})
		addr := l.Addrs()[0].String()

		var wg sync.WaitGroup
		var d net.Dialer
		// Open connections that immediately send plain DNS (triggers c.stream = *prefixConn)
		// AND idle connections blocked in readProxyStream, concurrently with Shutdown().
		conns := make([]net.Conn, 0, 12)
		var mu sync.Mutex
		ready := make(chan struct{}, 12)
		for i := range 12 {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				c, err := d.DialContext(t.Context(), "tcp", addr)
				if err != nil {
					ready <- struct{}{}
					return
				}
				mu.Lock()
				conns = append(conns, c)
				mu.Unlock()
				ready <- struct{}{}
				if idx%2 == 0 {
					_, _ = c.Write(frameBytes)
				}
			}(i)
		}
		for range 12 {
			<-ready
		}
		start := time.Now()
		shutCtx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		_ = l.Shutdown(shutCtx)
		cancel()
		elapsed := time.Since(start)
		wg.Wait()
		for _, c := range conns {
			_ = c.Close()
		}
		if elapsed > time.Second {
			t.Fatalf("Shutdown stalled for %v on PROXY Protocol TCP connections", elapsed)
		}
	}
}

func TestAudit023IPv4MappedIPv6PrefixesFirewallAndProxyProtocol(t *testing.T) {
	qWire := ask("www.example", dns.TypeA).pack(t)

	// 1. Firewall: ::ffff:192.0.2.0/120 must block the whole 192.0.2.0/24 range, not collapse to /32.
	fw, err := CompileFirewall([]string{"cidr:::ffff:192.0.2.0/120"})
	if err != nil {
		t.Fatalf("CompileFirewall /120: %v", err)
	}
	if !fw.Match(netip.MustParseAddr("192.0.2.42"), qWire) {
		t.Fatal("firewall ::ffff:192.0.2.0/120 failed to block 192.0.2.42 (collapsed to /32)")
	}
	if !fw.Match(netip.MustParseAddr("::ffff:192.0.2.99"), qWire) {
		t.Fatal("firewall ::ffff:192.0.2.0/120 failed to block ::ffff:192.0.2.99")
	}
	if fw.Match(netip.MustParseAddr("192.0.3.1"), qWire) {
		t.Fatal("firewall ::ffff:192.0.2.0/120 unexpectedly blocked 192.0.3.1")
	}

	// ::ffff:0.0.0.0/96 must match all IPv4 (0.0.0.0/0), not 0.0.0.0/32.
	fwAll4, err := CompileFirewall([]string{"cidr:::ffff:0.0.0.0/96"})
	if err != nil {
		t.Fatalf("CompileFirewall /96: %v", err)
	}
	if !fwAll4.Match(netip.MustParseAddr("198.51.100.7"), qWire) {
		t.Fatal("firewall ::ffff:0.0.0.0/96 failed to block 198.51.100.7")
	}

	// ::ffff:192.0.2.1/64 has mask < 96 -> pure IPv6 ::/64 after Masked(), NOT IPv4 192.0.2.1/32!
	fw64, err := CompileFirewall([]string{"cidr:::ffff:192.0.2.1/64"})
	if err != nil {
		t.Fatalf("CompileFirewall /64: %v", err)
	}
	if fw64.Match(netip.MustParseAddr("192.0.2.1"), qWire) {
		t.Fatal("firewall ::ffff:192.0.2.1/64 wrongly collapsed to IPv4 192.0.2.1/32")
	}
	if !fw64.Match(netip.MustParseAddr("::1"), qWire) {
		t.Fatal("firewall ::ffff:192.0.2.1/64 failed to match IPv6 ::1")
	}

	// 2. Listener.SetProxyProtocol / isProxyTrusted.
	var l Listener
	l.SetProxyProtocol([]netip.Prefix{
		netip.MustParsePrefix("::ffff:10.0.0.0/104"),
		netip.MustParsePrefix("::ffff:192.0.2.1/64"),
	})
	if !l.isProxyTrusted(netip.MustParseAddr("10.1.2.3")) {
		t.Fatal("proxy_protocol ::ffff:10.0.0.0/104 failed to trust 10.1.2.3")
	}
	if l.isProxyTrusted(netip.MustParseAddr("11.0.0.1")) {
		t.Fatal("proxy_protocol ::ffff:10.0.0.0/104 unexpectedly trusted 11.0.0.1")
	}
	if l.isProxyTrusted(netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("proxy_protocol ::ffff:192.0.2.1/64 wrongly collapsed to IPv4 192.0.2.1/32")
	}
	if !l.isProxyTrusted(netip.MustParseAddr("::1")) {
		t.Fatal("proxy_protocol ::ffff:192.0.2.1/64 failed to trust IPv6 ::1")
	}

	// 3. matchCIDRs for transfer/notify/update-forwarding ACLs.
	if !matchCIDRs([]string{"::ffff:192.0.2.0/120"}, netip.MustParseAddr("192.0.2.42")) {
		t.Fatal("matchCIDRs ::ffff:192.0.2.0/120 failed to match 192.0.2.42")
	}
}

func TestAudit003DoQLRUEvictionAndPartialReadClose(t *testing.T) {
	cert, pool := generateTestTLSCert(t, "audit003.example.net")
	clientTLS := &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"doq"},
		RootCAs:    pool,
		ServerName: "audit003.example.net",
	}

	// 1. LRU eviction when global DoQ connection limit is reached.
	t.Run("LRUEviction", func(t *testing.T) {
		tun := defaultTuning()
		tun.conns = 2
		tun.perSource = 5
		l, err := listen(context.Background(), Options{
			DoQAddress: "127.0.0.1:0",
			TLSConfig:  &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
			Handler: func(buf []byte, q Query) Reply {
				return bare(buf, q.Message, dns.RCodeNoError)
			},
			Logger: &logs{},
		}, tun)
		if err != nil {
			t.Fatalf("listen DoQ: %v", err)
		}
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = l.Shutdown(ctx)
		}()

		addr := l.DoQAddrs()[0].String()
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		q := buildECSQuery(t, "www.example.com.", dns.TypeA, false, nil)

		c1, err := quic.DialAddr(ctx, addr, clientTLS, nil)
		if err != nil {
			t.Fatalf("dial c1: %v", err)
		}
		defer func() { _ = c1.CloseWithError(DoQNoError, "") }()
		_ = doqRoundTrip(t, c1, q)

		c2, err := quic.DialAddr(ctx, addr, clientTLS, nil)
		if err != nil {
			t.Fatalf("dial c2: %v", err)
		}
		defer func() { _ = c2.CloseWithError(DoQNoError, "") }()
		_ = doqRoundTrip(t, c2, q)

		// Refresh c1 so c2 becomes the least-recently-used connection.
		_ = doqRoundTrip(t, c1, q)

		// Dialing c3 at conns=2 must evict c2 (LRU) rather than locking out c3.
		c3, err := quic.DialAddr(ctx, addr, clientTLS, nil)
		if err != nil {
			t.Fatalf("dial c3: %v", err)
		}
		defer func() { _ = c3.CloseWithError(DoQNoError, "") }()
		_ = doqRoundTrip(t, c3, q)

		if got := l.Stats().ConnectionsEvicted; got < 1 {
			t.Fatalf("ConnectionsEvicted = %d, want >= 1", got)
		}

		// c2 must be closed by eviction.
		select {
		case <-c2.Context().Done():
		case <-time.After(2 * time.Second):
			t.Fatal("LRU connection c2 was not evicted")
		}

		// c1 (refreshed) must still answer queries.
		m1 := unpackReply(t, doqRoundTrip(t, c1, q))
		if m1.Header.RCode != dns.RCodeNoError {
			t.Fatalf("c1 rcode = %v, want NOERROR", m1.Header.RCode)
		}
	})

	// 2. Partial read timeout on 2-byte length prefix closes abusive QUIC connection.
	t.Run("PartialReadTimeoutClosesConn", func(t *testing.T) {
		tun := defaultTuning()
		tun.idle = 150 * time.Millisecond
		tun.held = 8 << 10
		l, err := listen(context.Background(), Options{
			DoQAddress: "127.0.0.1:0",
			TLSConfig:  &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
			Handler: func(buf []byte, q Query) Reply {
				return bare(buf, q.Message, dns.RCodeNoError)
			},
			Logger: &logs{},
		}, tun)
		if err != nil {
			t.Fatalf("listen DoQ: %v", err)
		}
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = l.Shutdown(ctx)
		}()

		addr := l.DoQAddrs()[0].String()
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()

		bad, err := quic.DialAddr(ctx, addr, clientTLS, nil)
		if err != nil {
			t.Fatalf("dial bad: %v", err)
		}
		defer func() { _ = bad.CloseWithError(DoQNoError, "") }()

		st, err := bad.OpenStreamSync(ctx)
		if err != nil {
			t.Fatalf("open stream: %v", err)
		}
		// Send only the 2-byte 65535 length prefix and stall (do not send header or FIN).
		if _, err := st.Write([]byte{0xff, 0xff}); err != nil {
			t.Fatalf("write length: %v", err)
		}
		// Must not reserve any memory from the held budget before receiving the 12-byte header.
		time.Sleep(30 * time.Millisecond)
		if got := l.doqTable.heldBytes(); got != 0 {
			t.Fatalf("doqTable.heldBytes() = %d, want 0 before header arrival", got)
		}
		select {
		case <-bad.Context().Done():
		case <-time.After(2 * time.Second):
			t.Fatal("abusive DoQ connection stayed open after stalled partial-read timeout")
		}
	})

	// 3. Held memory budget enforcement: single oversized message (> held) and cumulative
	// multi-connection memory pressure never exceed l.tuning.held and keep legitimate queries working.
	t.Run("HeldMemoryBudgetAndEviction", func(t *testing.T) {
		tun := defaultTuning()
		tun.held = 8 << 10 // 8 KiB budget
		tun.idle = 2 * time.Second
		l, err := listen(context.Background(), Options{
			DoQAddress: "127.0.0.1:0",
			TLSConfig:  &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
			Handler: func(buf []byte, q Query) Reply {
				return bare(buf, q.Message, dns.RCodeNoError)
			},
			Logger: &logs{},
		}, tun)
		if err != nil {
			t.Fatalf("listen DoQ: %v", err)
		}
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = l.Shutdown(ctx)
		}()

		addr := l.DoQAddrs()[0].String()
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		q := buildECSQuery(t, "www.example.com.", dns.TypeA, false, nil)

		// Legitimate idle connection must survive when an abusive connection asks for 64 KiB (> 8 KiB budget).
		good, err := quic.DialAddr(ctx, addr, clientTLS, nil)
		if err != nil {
			t.Fatalf("dial good: %v", err)
		}
		defer func() { _ = good.CloseWithError(DoQNoError, "") }()
		_ = doqRoundTrip(t, good, q)

		// Abusive connection sends 65535 length + valid 12-byte DNS query header and stalls.
		big, err := quic.DialAddr(ctx, addr, clientTLS, nil)
		if err != nil {
			t.Fatalf("dial big: %v", err)
		}
		defer func() { _ = big.CloseWithError(DoQNoError, "") }()
		stBig, err := big.OpenStreamSync(ctx)
		if err != nil {
			t.Fatalf("open big stream: %v", err)
		}
		var bigHdr [14]byte
		binary.BigEndian.PutUint16(bigHdr[0:2], 65535)
		copy(bigHdr[2:], q[:12])
		if _, err := stBig.Write(bigHdr[:]); err != nil {
			t.Fatalf("write bigHdr: %v", err)
		}
		select {
		case <-big.Context().Done():
		case <-time.After(2 * time.Second):
			t.Fatal("oversized DoQ connection (> held budget) was not closed")
		}
		if got := l.doqTable.heldBytes(); got > tun.held {
			t.Fatalf("doqTable.heldBytes() = %d, exceeds budget %d", got, tun.held)
		}

		// Now test cumulative budget eviction: two connections each hold a 4 KiB buffer (4+4=8 KiB);
		// a third connection requesting 4 KiB (12 > 8 KiB) must evict the largest/oldest holder.
		stall4K := func() *quic.Conn {
			c, err := quic.DialAddr(ctx, addr, clientTLS, nil)
			if err != nil {
				t.Fatalf("dial stall4K: %v", err)
			}
			st, err := c.OpenStreamSync(ctx)
			if err != nil {
				t.Fatalf("open stall4K stream: %v", err)
			}
			var h [14]byte
			binary.BigEndian.PutUint16(h[0:2], 3000) // maps to 4 KiB buffer class
			copy(h[2:], q[:12])
			if _, err := st.Write(h[:]); err != nil {
				t.Fatalf("write stall4K hdr: %v", err)
			}
			return c
		}
		s1 := stall4K()
		defer func() { _ = s1.CloseWithError(DoQNoError, "") }()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && l.doqTable.heldBytes() < 4096 {
			time.Sleep(5 * time.Millisecond)
		}
		s2 := stall4K()
		defer func() { _ = s2.CloseWithError(DoQNoError, "") }()
		for time.Now().Before(deadline) && l.doqTable.heldBytes() < 8192 {
			time.Sleep(5 * time.Millisecond)
		}
		s3 := stall4K()
		defer func() { _ = s3.CloseWithError(DoQNoError, "") }()

		// s1 (oldest 4 KiB holder) must be evicted so held stays <= 8 KiB.
		select {
		case <-s1.Context().Done():
		case <-time.After(2 * time.Second):
			t.Fatal("largest/oldest DoQ memory holder s1 was not evicted when held budget exceeded")
		}
		if got := l.Stats().ConnectionsEvicted; got < 1 {
			t.Fatalf("ConnectionsEvicted = %d, want >= 1 after memory eviction", got)
		}
		if got := l.doqTable.heldBytes(); got > tun.held {
			t.Fatalf("doqTable.heldBytes() = %d, exceeds budget %d", got, tun.held)
		}

		// Legitimate connection remains healthy.
		mGood := unpackReply(t, doqRoundTrip(t, good, q))
		if mGood.Header.RCode != dns.RCodeNoError {
			t.Fatalf("good conn rcode = %v, want NOERROR", mGood.Header.RCode)
		}
	})

	// 4. Global and per-source DoQ stream concurrency caps bound active handler goroutines.
	t.Run("StreamConcurrencyCap", func(t *testing.T) {
		runCap := func(t *testing.T, globalCap, perSourceCap, wantPeak int32) {
			t.Helper()
			tun := defaultTuning()
			tun.doqStreams = int(globalCap)
			tun.doqStreamsPerSource = int(perSourceCap)

			var active atomic.Int32
			var peak atomic.Int32
			l, err := listen(context.Background(), Options{
				DoQAddress: "127.0.0.1:0",
				TLSConfig:  &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
				Handler: func(buf []byte, q Query) Reply {
					cur := active.Add(1)
					for {
						prev := peak.Load()
						if cur <= prev || peak.CompareAndSwap(prev, cur) {
							break
						}
					}
					time.Sleep(15 * time.Millisecond)
					active.Add(-1)
					return bare(buf, q.Message, dns.RCodeNoError)
				},
				Logger: &logs{},
			}, tun)
			if err != nil {
				t.Fatalf("listen DoQ: %v", err)
			}
			defer func() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = l.Shutdown(ctx)
			}()

			addr := l.DoQAddrs()[0].String()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			c, err := quic.DialAddr(ctx, addr, clientTLS, nil)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer func() { _ = c.CloseWithError(DoQNoError, "") }()

			q := buildECSQuery(t, "www.example.com.", dns.TypeA, false, nil)
			var wg sync.WaitGroup
			for range 12 {
				wg.Go(func() {
					m := unpackReply(t, doqRoundTrip(t, c, q))
					if m.Header.RCode != dns.RCodeNoError {
						t.Errorf("rcode = %v, want NOERROR", m.Header.RCode)
					}
				})
			}
			wg.Wait()

			if got := peak.Load(); got != wantPeak {
				t.Fatalf("peak concurrent DoQ streams = %d, want %d (global=%d perSource=%d)", got, wantPeak, globalCap, perSourceCap)
			}
		}
		t.Run("PerSource", func(t *testing.T) { runCap(t, 4, 2, 2) })
		t.Run("Global", func(t *testing.T) { runCap(t, 3, 5, 3) })
	})

	// 5. Pre-allocation CheckHeader (QR=1 and ErrFormat) and RFC 9250 remote RESET_STREAM preservation.
	t.Run("PreAllocHeaderCheckAndRemoteReset", func(t *testing.T) {
		tun := defaultTuning()
		tun.held = 1024 // smaller than 2048 so ErrFormat discard proves zero held allocation
		tun.idle = 2 * time.Second
		l, err := listen(context.Background(), Options{
			DoQAddress: "127.0.0.1:0",
			TLSConfig:  &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
			Handler: func(buf []byte, q Query) Reply {
				if _, herr := dns.CheckHeader(q.Message); errors.Is(herr, dns.ErrFormat) {
					return bare(buf, q.Message, dns.RCodeFormErr)
				}
				return bare(buf, q.Message, dns.RCodeNoError)
			},
			Logger: &logs{},
		}, tun)
		if err != nil {
			t.Fatalf("listen DoQ: %v", err)
		}
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = l.Shutdown(ctx)
		}()

		addr := l.DoQAddrs()[0].String()
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		q := buildECSQuery(t, "www.example.com.", dns.TypeA, false, nil)

		// (a) QR=1 with 65535 length must close connection before taking any held memory.
		qrConn, err := quic.DialAddr(ctx, addr, clientTLS, nil)
		if err != nil {
			t.Fatalf("dial qrConn: %v", err)
		}
		defer func() { _ = qrConn.CloseWithError(DoQNoError, "") }()
		stQR, err := qrConn.OpenStreamSync(ctx)
		if err != nil {
			t.Fatalf("open qr stream: %v", err)
		}
		var qrHdr [14]byte
		binary.BigEndian.PutUint16(qrHdr[0:2], 65535)
		qrHdr[4] = 0x80 // QR=1 (response packet)
		if _, err := stQR.Write(qrHdr[:]); err != nil {
			t.Fatalf("write qrHdr: %v", err)
		}
		select {
		case <-qrConn.Context().Done():
		case <-time.After(2 * time.Second):
			t.Fatal("QR=1 DoQ connection was not closed")
		}
		if got := l.doqTable.heldBytes(); got != 0 {
			t.Fatalf("heldBytes after QR=1 = %d, want 0", got)
		}

		// (b) ErrFormat (ANCOUNT=1) with msgLen=2048 (> held=1024) discards body without held allocation and answers FORMERR.
		c, err := quic.DialAddr(ctx, addr, clientTLS, nil)
		if err != nil {
			t.Fatalf("dial c: %v", err)
		}
		defer func() { _ = c.CloseWithError(DoQNoError, "") }()
		badFmt := make([]byte, 2048)
		binary.BigEndian.PutUint16(badFmt[0:2], 0x2222) // ID
		binary.BigEndian.PutUint16(badFmt[6:8], 1)      // ANCOUNT=1 -> dns.ErrFormat
		mFmt := unpackReply(t, doqRoundTrip(t, c, badFmt))
		if mFmt.Header.RCode != dns.RCodeFormErr {
			t.Fatalf("ErrFormat reply rcode = %v, want FORMERR", mFmt.Header.RCode)
		}

		// (c) RFC 9250 §4.3 remote RESET_STREAM (error code 0x3) must cancel only the stream, not kill the conn.
		stCancel, err := c.OpenStreamSync(ctx)
		if err != nil {
			t.Fatalf("open cancel stream: %v", err)
		}
		if _, err := stCancel.Write([]byte{0x00, 0x20}); err != nil {
			t.Fatalf("write partial len: %v", err)
		}
		stCancel.CancelWrite(0x3) // RFC 9250 request canceled
		stCancel.CancelRead(0x3)
		time.Sleep(30 * time.Millisecond)

		mAfter := unpackReply(t, doqRoundTrip(t, c, q))
		if mAfter.Header.RCode != dns.RCodeNoError {
			t.Fatalf("query after remote RESET_STREAM rcode = %v, want NOERROR", mAfter.Header.RCode)
		}
	})

	// 6. Reply buffer accounting in held budget and adaptive timeout clamping (overloadIdle < idle).
	t.Run("ReplyBufferHeldBudgetAndTimeoutClamp", func(t *testing.T) {
		tun := defaultTuning()
		tun.held = 1024 // allows 1 KiB query, rejects 4 KiB reply
		tun.idle = 100 * time.Millisecond
		tun.overloadIdle = 500 * time.Millisecond // larger than idle -> must NOT increase timeout under overload
		l, err := listen(context.Background(), Options{
			DoQAddress: "127.0.0.1:0",
			TLSConfig:  &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
			Handler: func(buf []byte, q Query) Reply {
				// Return a 2048-byte reply (> 1 KiB held budget).
				rep := bare(buf, q.Message, dns.RCodeNoError)
				rep.Message = buf[:2048]
				return rep
			},
			Logger: &logs{},
		}, tun)
		if err != nil {
			t.Fatalf("listen DoQ: %v", err)
		}
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = l.Shutdown(ctx)
		}()

		// Verify overloadIdle > idle never extends timeout.
		l.doqTable.overloaded.Store(true)
		if got := l.doqEffectiveTimeout(); got != 100*time.Millisecond {
			t.Fatalf("doqEffectiveTimeout() = %v, want 100ms (must not exceed idle)", got)
		}
		l.doqTable.overloaded.Store(false)

		addr := l.DoQAddrs()[0].String()
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		c, err := quic.DialAddr(ctx, addr, clientTLS, nil)
		if err != nil {
			t.Fatalf("dial c: %v", err)
		}
		defer func() { _ = c.CloseWithError(DoQNoError, "") }()

		st, err := c.OpenStreamSync(ctx)
		if err != nil {
			t.Fatalf("open stream: %v", err)
		}
		q := buildECSQuery(t, "www.example.com.", dns.TypeA, false, nil)
		var hdr [2]byte
		binary.BigEndian.PutUint16(hdr[:], uint16(len(q)&0xffff))
		_, _ = st.Write(hdr[:])
		_, _ = st.Write(q)
		_ = st.Close()

		select {
		case <-c.Context().Done():
		case <-time.After(2 * time.Second):
			t.Fatal("DoQ connection was not closed when reply exceeded held memory budget")
		}
		if got := l.doqTable.heldBytes(); got != 0 {
			t.Fatalf("heldBytes after reply budget rejection = %d, want 0", got)
		}
	})
}

func TestAudit004FirewallAndRateLimitXFRAndUpdate(t *testing.T) {
	// 1. DoH firewall-blocked DNS UPDATE must drop silently before dohUpdateSlots / SERVFAIL.
	t.Run("DoHUpdateBlockedBeforeQueue", func(t *testing.T) {
		fw, err := CompileFirewall([]string{"cidr:198.51.100.0/24"})
		if err != nil {
			t.Fatalf("CompileFirewall: %v", err)
		}
		r := NewResponderWithOptions(ResponderOptions{
			Source:           emptySource{},
			Firewall:         fw,
			RateLimit:        1,
			RateLimitNetwork: 1,
		})

		// Build a minimal DNS UPDATE wire message (QR=0, Opcode=UPDATE=5, QDCOUNT=1).
		var b dns.Builder
		b.Reset(make([]byte, 512), dns.Header{ID: 0x4444, Opcode: dns.OpcodeUpdate})
		_ = b.AddQuestion(dns.Question{Name: mustNameF15(t, "example.com."), Type: dns.TypeSOA, Class: dns.ClassIN})
		updWire, err := b.Finish()
		if err != nil {
			t.Fatalf("build update: %v", err)
		}

		// Saturate both DoH update slots AND waiting queue so any request reaching
		// acquireDoHUpdateSlot immediately hits queueFull -> SERVFAIL.
		for range cap(r.dohUpdateSlots) {
			r.dohUpdateSlots <- struct{}{}
		}
		r.dohUpdateWaiting.Store(r.dohUpdateQueueLimit)
		defer func() {
			r.dohUpdateWaiting.Store(0)
			for range cap(r.dohUpdateSlots) {
				<-r.dohUpdateSlots
			}
		}()

		// Blocked source must be dropped silently (ok=false, limited=false) — NEVER SERVFAIL (ok=true) or 429 (limited=true).
		for i := range 3 {
			reqCtx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			rep, limited, ok := r.RespondDoH(reqCtx, netip.MustParseAddr("198.51.100.42"), 443, updWire)
			cancel()
			if ok || limited || rep != nil {
				t.Fatalf("attempt %d: blocked DoH UPDATE got rep=%d bytes limited=%v ok=%v, want silent drop (nil, false, false)", i+1, len(rep), limited, ok)
			}
		}
		if got := r.FirewallDropped(); got != 3 {
			t.Fatalf("FirewallDropped = %d, want 3", got)
		}
		if got := r.dohLimiter.dropped.Load(); got != 0 {
			t.Fatalf("dohLimiter.dropped = %d, want 0 (firewall must drop before dohLimiter)", got)
		}
	})

	// 2. Firewall rules (cidr:, qtype:AXFR, qtype:IXFR, qname:) silently drop XFR over TCP, DoT, and DoQ
	// even when allow_transfer explicitly permits 127.0.0.0/8.
	t.Run("XFRBlockedByFirewallTCPDoTDoQ", func(t *testing.T) {
		ctx := context.Background()
		st, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatalf("store.Open: %v", err)
		}
		defer func() { _ = st.Close() }()

		createPrimaryZoneF15(t, st, "axfr04.example.", nil, &store.ZoneTransferConfig{
			AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"127.0.0.0/8"}}},
		})
		cert, pool := generateTestTLSCert(t, "axfr04.example")
		serverTLS := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
		tm := NewTransferManager(TransferOptions{
			Store:         st,
			MaxConcurrent: 4,
			Timeout:       2 * time.Second,
			MaxZoneSize:   4 << 20,
		})
		fw, err := CompileFirewall([]string{
			"qtype:AXFR qname:axfr04.example",
			"qtype:IXFR cidr:127.0.0.0/8",
		})
		if err != nil {
			t.Fatalf("CompileFirewall: %v", err)
		}
		resp := NewResponderWithOptions(ResponderOptions{
			Source:    st,
			Transfers: tm,
			Firewall:  fw,
		})
		ln := listenAuditRetry(t, ctx, Options{
			Address:          "127.0.0.1:0",
			DoTAddress:       "127.0.0.1:0",
			DoQAddress:       "127.0.0.1:0",
			TLSConfig:        serverTLS,
			Handler:          resp.Respond,
			TCPStreamHandler: tm.HandleTCPTransfer,
			DoQStreamHandler: tm.HandleDoQStream,
			Firewall:         fw,
		}, defaultTuning())
		defer func() { _ = ln.Shutdown(context.Background()) }()

		buildXFR := func(qtype dns.Type, id uint16) []byte {
			var b dns.Builder
			b.Reset(make([]byte, 512), dns.Header{ID: id})
			_ = b.AddQuestion(dns.Question{Name: mustNameF15(t, "axfr04.example."), Type: qtype, Class: dns.ClassIN})
			w, berr := b.Finish()
			if berr != nil {
				t.Fatalf("build xfr: %v", berr)
			}
			return w
		}
		axfrWire := buildXFR(dns.TypeAXFR, 0x1111)
		ixfrWire := buildXFR(dns.TypeIXFR, 0x2222)

		writeFramed := func(c net.Conn, msg []byte) {
			t.Helper()
			var hdr [2]byte
			binary.BigEndian.PutUint16(hdr[:], uint16(len(msg)&0xffff))
			if _, werr := c.Write(hdr[:]); werr != nil {
				t.Fatalf("write len: %v", werr)
			}
			if _, werr := c.Write(msg); werr != nil {
				t.Fatalf("write msg: %v", werr)
			}
		}
		expectSilentDropConn := func(label string, c net.Conn, msg []byte) {
			t.Helper()
			writeFramed(c, msg)
			_ = c.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
			var b [4]byte
			n, rerr := c.Read(b[:])
			if n > 0 {
				t.Fatalf("%s: expected silent drop, got %d bytes", label, n)
			}
			var ne net.Error
			if !errors.As(rerr, &ne) || !ne.Timeout() {
				t.Fatalf("%s: expected read timeout on silent drop, got err=%v", label, rerr)
			}
		}

		// Plain TCP: AXFR and IXFR silently dropped.
		tcpConn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", ln.Addrs()[0].String())
		if err != nil {
			t.Fatalf("dial tcp: %v", err)
		}
		defer func() { _ = tcpConn.Close() }()
		expectSilentDropConn("TCP AXFR", tcpConn, axfrWire)
		expectSilentDropConn("TCP IXFR", tcpConn, ixfrWire)

		// DoT (XoT): AXFR and IXFR silently dropped.
		dotDialer := &tls.Dialer{
			NetDialer: &net.Dialer{Timeout: 2 * time.Second},
			Config:    &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"dot"}, RootCAs: pool, ServerName: "axfr04.example"},
		}
		dotConn, err := dotDialer.DialContext(ctx, "tcp", ln.DoTAddrs()[0].String())
		if err != nil {
			t.Fatalf("dial dot: %v", err)
		}
		defer func() { _ = dotConn.Close() }()
		expectSilentDropConn("DoT AXFR", dotConn, axfrWire)
		expectSilentDropConn("DoT IXFR", dotConn, ixfrWire)

		// DoQ (XoQ): AXFR and IXFR stream canceled with zero DNS bytes.
		doqCtx, doqCancel := context.WithTimeout(ctx, 5*time.Second)
		defer doqCancel()
		doqConn, err := quic.DialAddr(doqCtx, ln.DoQAddrs()[0].String(), &tls.Config{
			MinVersion: tls.VersionTLS13,
			NextProtos: []string{"doq"},
			RootCAs:    pool,
			ServerName: "axfr04.example",
		}, nil)
		if err != nil {
			t.Fatalf("dial doq: %v", err)
		}
		defer func() { _ = doqConn.CloseWithError(DoQNoError, "") }()
		for _, tc := range []struct {
			name string
			wire []byte
		}{{"DoQ AXFR", axfrWire}, {"DoQ IXFR", ixfrWire}} {
			st, serr := doqConn.OpenStreamSync(doqCtx)
			if serr != nil {
				t.Fatalf("%s open stream: %v", tc.name, serr)
			}
			var hdr [2]byte
			binary.BigEndian.PutUint16(hdr[:], uint16(len(tc.wire)&0xffff))
			_, _ = st.Write(hdr[:])
			_, _ = st.Write(tc.wire)
			_ = st.Close()
			var buf [16]byte
			n, rerr := st.Read(buf[:])
			if n > 0 || rerr == nil {
				t.Fatalf("%s: expected silent drop (stream canceled), got n=%d err=%v", tc.name, n, rerr)
			}
		}

		if got := fw.Dropped(); got != 6 {
			t.Fatalf("fw.Dropped() = %d, want 6", got)
		}

		// Oversized QNAME (> 255 bytes) with QTYPE=AXFR must NOT match isXFRMessage (cannot bypass peekWireQuestion).
		var overQName []byte
		overQName = append(overQName, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
		for range 5 {
			overQName = append(overQName, 60)
			overQName = append(overQName, bytes.Repeat([]byte{'a'}, 60)...)
		}
		overQName = append(overQName, 0x00, 0x00, byte(dns.TypeAXFR), 0x00, 0x01)
		if isXFRMessage(overQName) {
			t.Fatal("isXFRMessage accepted oversized >255B QNAME that peekWireQuestion rejects")
		}

		// Hot-reload firewall to nil -> AXFR over TCP, DoT, and DoQ succeeds immediately.
		ln.SetFirewall(nil)
		resp.SetFirewall(nil)

		_ = tcpConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		writeFramed(tcpConn, axfrWire)
		var respLen [2]byte
		if _, err := io.ReadFull(tcpConn, respLen[:]); err != nil {
			t.Fatalf("TCP AXFR after SetFirewall(nil) read len: %v", err)
		}
		respWire := make([]byte, binary.BigEndian.Uint16(respLen[:]))
		if _, err := io.ReadFull(tcpConn, respWire); err != nil {
			t.Fatalf("TCP AXFR after SetFirewall(nil) read body: %v", err)
		}
		if m := unpackReply(t, respWire); m.Header.RCode != dns.RCodeNoError {
			t.Fatalf("TCP AXFR after SetFirewall(nil) rcode = %v, want NOERROR", m.Header.RCode)
		}

		_ = dotConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		writeFramed(dotConn, axfrWire)
		if _, err := io.ReadFull(dotConn, respLen[:]); err != nil {
			t.Fatalf("DoT AXFR after SetFirewall(nil) read len: %v", err)
		}
		dotRespWire := make([]byte, binary.BigEndian.Uint16(respLen[:]))
		if _, err := io.ReadFull(dotConn, dotRespWire); err != nil {
			t.Fatalf("DoT AXFR after SetFirewall(nil) read body: %v", err)
		}
		if m := unpackReply(t, dotRespWire); m.Header.RCode != dns.RCodeNoError {
			t.Fatalf("DoT AXFR after SetFirewall(nil) rcode = %v, want NOERROR", m.Header.RCode)
		}

		mDoQ := unpackReply(t, doqRoundTrip(t, doqConn, axfrWire))
		if mDoQ.Header.RCode != dns.RCodeNoError {
			t.Fatalf("DoQ AXFR after SetFirewall(nil) rcode = %v, want NOERROR", mDoQ.Header.RCode)
		}
	})

	// 3. AXFR/IXFR bursts over DoT and DoQ obey dotLimiter and doqLimiter (both equal and network buckets,
	// with exact TSIG detection and no network-bucket poisoning on rejected equal-limit XFRs).
	t.Run("XFRRateLimitDoTAndDoQ", func(t *testing.T) {
		ctx := context.Background()
		st, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatalf("store.Open: %v", err)
		}
		defer func() { _ = st.Close() }()
		createPrimaryZoneF15(t, st, "rl04.example.", nil, &store.ZoneTransferConfig{
			AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"127.0.0.0/8"}}},
		})
		createPrimaryZoneF15(t, st, "rl04b.example.", nil, &store.ZoneTransferConfig{
			AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"127.0.0.0/8"}}},
		})
		cert, pool := generateTestTLSCert(t, "rl04.example")
		tm := NewTransferManager(TransferOptions{
			Store:         st,
			MaxConcurrent: 4,
			Timeout:       2 * time.Second,
			MaxZoneSize:   4 << 20,
		})
		resp := NewResponderWithOptions(ResponderOptions{Source: st, Transfers: tm})

		fixedNow := time.Now()
		tun := defaultTuning()
		tun.now = func() time.Time { return fixedNow }
		// RateLimit (2) < RateLimitNetwork (10) explicitly exercises allowXFRPost's equal bucket + all.refund.
		ln, err := listen(ctx, Options{
			DoTAddress:       "127.0.0.1:0",
			DoQAddress:       "127.0.0.1:0",
			TLSConfig:        &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
			Handler:          resp.Respond,
			TCPStreamHandler: tm.HandleTCPTransfer,
			DoQStreamHandler: tm.HandleDoQStream,
			RateLimit:        2,
			RateLimitNetwork: 10,
		}, tun)
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer func() { _ = ln.Shutdown(context.Background()) }()

		buildReq := func(zone string, qtype dns.Type, id uint16) []byte {
			var b dns.Builder
			b.Reset(make([]byte, 512), dns.Header{ID: id})
			_ = b.AddQuestion(dns.Question{Name: mustNameF15(t, zone), Type: qtype, Class: dns.ClassIN})
			w, berr := b.Finish()
			if berr != nil {
				t.Fatalf("build xfr: %v", berr)
			}
			return w
		}
		axfrWire := buildReq("rl04.example.", dns.TypeAXFR, 0x3300)
		ixfrWire := buildReq("rl04b.example.", dns.TypeIXFR, 0x3400)

		// Verify exact hasWireTSIG detection and no network-bucket poisoning on rejected TSIG XFRs.
		tsigKey, err := dns.NewTSIGKey(mustNameF15(t, "k.example."), dns.TSIGHMACSHA256, bytes.Repeat([]byte{0x42}, 32))
		if err != nil {
			t.Fatalf("NewTSIGKey: %v", err)
		}
		pad600, err := dns.Options(nil).Append(dns.OptionPadding, make([]byte, 600))
		if err != nil {
			t.Fatalf("Append padding 600: %v", err)
		}
		var paddedB dns.Builder
		paddedB.Reset(make([]byte, 1024), dns.Header{ID: 0x3500})
		_ = paddedB.AddQuestion(dns.Question{Name: mustNameF15(t, "rl04.example."), Type: dns.TypeAXFR, Class: dns.ClassIN})
		_ = paddedB.SetEDNS(dns.EDNS{UDPSize: 4096, Options: pad600})
		paddedUnsigned, err := paddedB.Finish()
		if err != nil {
			t.Fatalf("build padded unsigned: %v", err)
		}
		if hasWireTSIG(paddedUnsigned) {
			t.Fatal("hasWireTSIG misclassified EDNS(0)-padded unsigned AXFR (>512 B) as TSIG")
		}
		var signedB dns.Builder
		signedB.Reset(make([]byte, 512), dns.Header{ID: 0x3501})
		_ = signedB.AddQuestion(dns.Question{Name: mustNameF15(t, "rl04.example."), Type: dns.TypeAXFR, Class: dns.ClassIN})
		rawSigned, err := signedB.Finish()
		if err != nil {
			t.Fatalf("build small signed: %v", err)
		}
		smallSigned, _, err := tsigKey.SignRequest(rawSigned, fixedNow)
		if err != nil {
			t.Fatalf("sign small AXFR: %v", err)
		}
		if !hasWireTSIG(smallSigned) {
			t.Fatal("hasWireTSIG missed real ~150B TSIG-signed AXFR")
		}
		// Large signed AXFR (~60 KiB) rejected by equal limit must refund preAllow and NOT poison l.all.
		pad60k, err := dns.Options(nil).Append(dns.OptionPadding, make([]byte, 60000))
		if err != nil {
			t.Fatalf("Append padding 60k: %v", err)
		}
		var bigSignedB dns.Builder
		bigSignedB.Reset(make([]byte, 64<<10), dns.Header{ID: 0x3502})
		_ = bigSignedB.AddQuestion(dns.Question{Name: mustNameF15(t, "poison.example."), Type: dns.TypeAXFR, Class: dns.ClassIN})
		_ = bigSignedB.SetEDNS(dns.EDNS{UDPSize: 4096, Options: pad60k})
		bigRaw, err := bigSignedB.Finish()
		if err != nil {
			t.Fatalf("build big signed: %v", err)
		}
		bigSigned, _, err := tsigKey.SignRequest(bigRaw, fixedNow)
		if err != nil {
			t.Fatalf("sign big AXFR: %v", err)
		}
		if !hasWireTSIG(bigSigned) {
			t.Fatal("hasWireTSIG missed large TSIG-signed AXFR with EDNS+TSIG")
		}
		unitLim := newLimiter(1, 5, nil, func() time.Time { return fixedNow })
		srcPoison := netip.MustParseAddr("198.51.100.10")
		// Exhaust equal bucket for poison.example. with an unsigned request (cost=1).
		poisonSmall := buildReq("poison.example.", dns.TypeAXFR, 0x3503)
		pc, ok := unitLim.preAllow(srcPoison)
		if !ok || !unitLim.allowXFRPost(srcPoison, poisonSmall, pc) {
			t.Fatal("first poison.example AXFR should pass")
		}
		// Subsequent large TSIG-signed AXFRs to poison.example. are rejected by equal limit and MUST NOT exhaust l.all (5).
		for range 3 {
			pc, ok = unitLim.preAllow(srcPoison)
			if !ok {
				t.Fatal("rejected equal-limit large TSIG XFRs poisoned per-network bucket")
			}
			if unitLim.allowXFRPost(srcPoison, bigSigned, pc) {
				t.Fatal("expected large TSIG AXFR to be rejected by equal bucket")
			}
		}
		// Another client in the same /24 querying a different zone still passes preAllow + allowXFRPost.
		otherZone := buildReq("other.example.", dns.TypeAXFR, 0x3504)
		pc, ok = unitLim.preAllow(netip.MustParseAddr("198.51.100.20"))
		if !ok || !unitLim.allowXFRPost(netip.MustParseAddr("198.51.100.20"), otherZone, pc) {
			t.Fatal("sibling client in same /24 was blocked after rejected large TSIG XFRs (network bucket poisoned)")
		}

		// DoT: 2 AXFRs for rl04.example. allowed, 3rd dropped by allowXFRPost (equal=2),
		// while IXFR for rl04b.example. still succeeds (network=10 not exhausted).
		dotDialer := &tls.Dialer{
			NetDialer: &net.Dialer{Timeout: 2 * time.Second},
			Config:    &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"dot"}, RootCAs: pool, ServerName: "rl04.example"},
		}
		dotConn, err := dotDialer.DialContext(ctx, "tcp", ln.DoTAddrs()[0].String())
		if err != nil {
			t.Fatalf("dial dot: %v", err)
		}
		defer func() { _ = dotConn.Close() }()
		readDotFrame := func(label string) {
			t.Helper()
			_ = dotConn.SetReadDeadline(time.Now().Add(2 * time.Second))
			var rl [2]byte
			if _, rerr := io.ReadFull(dotConn, rl[:]); rerr != nil {
				t.Fatalf("%s read len: %v", label, rerr)
			}
			body := make([]byte, binary.BigEndian.Uint16(rl[:]))
			if _, rerr := io.ReadFull(dotConn, body); rerr != nil {
				t.Fatalf("%s read body: %v", label, rerr)
			}
		}
		sendDotFrame := func(w []byte) {
			var lhdr [2]byte
			binary.BigEndian.PutUint16(lhdr[:], uint16(len(w)&0xffff))
			_, _ = dotConn.Write(lhdr[:])
			_, _ = dotConn.Write(w)
		}
		for i := range 2 {
			binary.BigEndian.PutUint16(axfrWire[:2], uint16(0x3300+i))
			sendDotFrame(axfrWire)
			readDotFrame(fmt.Sprintf("DoT AXFR #%d", i+1))
		}
		// 3rd DoT AXFR for rl04.example. must be dropped by allowXFRPost (equal=2).
		binary.BigEndian.PutUint16(axfrWire[:2], 0x3399)
		sendDotFrame(axfrWire)
		_ = dotConn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		var probe [4]byte
		if n, _ := dotConn.Read(probe[:]); n > 0 {
			t.Fatalf("3rd DoT AXFR bypassed dotLimiter equal cap and wrote %d bytes", n)
		}
		dotDrops := ln.Stats().AnswersDropped
		if dotDrops < 1 {
			t.Fatalf("DoT AXFR AnswersDropped = %d, want >= 1", dotDrops)
		}
		// IXFR for second zone rl04b.example. passes twice, then 3rd drops.
		for i := range 2 {
			binary.BigEndian.PutUint16(ixfrWire[:2], uint16(0x3400+i))
			sendDotFrame(ixfrWire)
			readDotFrame(fmt.Sprintf("DoT IXFR #%d", i+1))
		}
		binary.BigEndian.PutUint16(ixfrWire[:2], 0x3499)
		sendDotFrame(ixfrWire)
		_ = dotConn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		if n, _ := dotConn.Read(probe[:]); n > 0 {
			t.Fatalf("3rd DoT IXFR bypassed dotLimiter equal cap and wrote %d bytes", n)
		}
		dotDrops = ln.Stats().AnswersDropped
		if dotDrops < 2 {
			t.Fatalf("DoT IXFR AnswersDropped = %d, want >= 2", dotDrops)
		}

		// DoQ: 2 AXFRs for rl04.example. allowed, 3rd dropped by allowXFRPost (equal=2),
		// while IXFR for rl04b.example. still succeeds (network=10 not exhausted).
		doqCtx, doqCancel := context.WithTimeout(ctx, 5*time.Second)
		defer doqCancel()
		doqConn, err := quic.DialAddr(doqCtx, ln.DoQAddrs()[0].String(), &tls.Config{
			MinVersion: tls.VersionTLS13,
			NextProtos: []string{"doq"},
			RootCAs:    pool,
			ServerName: "rl04.example",
		}, nil)
		if err != nil {
			t.Fatalf("dial doq: %v", err)
		}
		defer func() { _ = doqConn.CloseWithError(DoQNoError, "") }()
		for i := range 2 {
			binary.BigEndian.PutUint16(axfrWire[:2], uint16(0x4400+i))
			m := unpackReply(t, doqRoundTrip(t, doqConn, axfrWire))
			if m.Header.RCode != dns.RCodeNoError {
				t.Fatalf("DoQ AXFR #%d rcode = %v, want NOERROR", i+1, m.Header.RCode)
			}
		}
		var lhdr [2]byte
		binary.BigEndian.PutUint16(lhdr[:], uint16(len(axfrWire)&0xffff))
		st3, err := doqConn.OpenStreamSync(doqCtx)
		if err != nil {
			t.Fatalf("open DoQ stream #3: %v", err)
		}
		binary.BigEndian.PutUint16(axfrWire[:2], 0x4499)
		_, _ = st3.Write(lhdr[:])
		_, _ = st3.Write(axfrWire)
		_ = st3.Close()
		var qbuf [16]byte
		if n, rerr := st3.Read(qbuf[:]); n > 0 || rerr == nil {
			t.Fatalf("3rd DoQ AXFR bypassed doqLimiter equal cap: n=%d err=%v", n, rerr)
		}
		// IXFR for rl04b.example. over DoQ still succeeds at the same timestamp.
		binary.BigEndian.PutUint16(ixfrWire[:2], 0x4500)
		mIXFR := unpackReply(t, doqRoundTrip(t, doqConn, ixfrWire))
		if mIXFR.Header.RCode != dns.RCodeNoError {
			t.Fatalf("DoQ IXFR on second zone rcode = %v, want NOERROR", mIXFR.Header.RCode)
		}
		if got := ln.Stats().AnswersDropped; got <= dotDrops {
			t.Fatalf("DoQ AXFR AnswersDropped did not increment (got %d, before %d)", got, dotDrops)
		}
	})

	// 4. Firewall-blocked UDP/TCP/DoT DNS UPDATE and oversized UDP drop silently before update queues/FORMERR.
	t.Run("UpdateBlockedBeforeQueuesUDPAndTCP", func(t *testing.T) {
		fw, err := CompileFirewall([]string{"cidr:127.0.0.1/32"})
		if err != nil {
			t.Fatalf("CompileFirewall: %v", err)
		}
		cert, pool := generateTestTLSCert(t, "upd04.example")
		tun := defaultTuning()
		tun.updateWorkers = 1
		tun.updateQueue = 1
		tun.updateQueuePerSource = 1
		ln := listenAuditRetry(t, context.Background(), Options{
			Address:    "127.0.0.1:0",
			DoTAddress: "127.0.0.1:0",
			TLSConfig:  &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
			Handler: func(buf []byte, q Query) Reply {
				return bare(buf, q.Message, dns.RCodeRefused)
			},
			Firewall: fw,
			Logger:   &logs{},
		}, tun)
		defer func() { _ = ln.Shutdown(context.Background()) }()

		// Saturate updateGate for 127.0.0.1 so any UPDATE reaching enqueue*Update would fail with SERVFAIL.
		rel, ok := ln.updateGate.acquire(netip.MustParseAddr("127.0.0.1"))
		if !ok {
			t.Fatal("failed to acquire test updateGate slot")
		}
		defer rel()

		var b dns.Builder
		b.Reset(make([]byte, 512), dns.Header{ID: 0x5555, Opcode: dns.OpcodeUpdate})
		_ = b.AddQuestion(dns.Question{Name: mustNameF15(t, "example.com."), Type: dns.TypeSOA, Class: dns.ClassIN})
		updWire, err := b.Finish()
		if err != nil {
			t.Fatalf("build update: %v", err)
		}

		// UDP UPDATE and oversized (> MaxUDPSize) UDP must both drop silently (no SERVFAIL, no FORMERR).
		uc, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(context.Background(), "udp", ln.Addrs()[0].String())
		if err != nil {
			t.Fatalf("dial udp: %v", err)
		}
		defer func() { _ = uc.Close() }()
		if _, err := uc.Write(updWire); err != nil {
			t.Fatalf("write udp update: %v", err)
		}
		oversized := make([]byte, MaxUDPSize+10)
		copy(oversized, updWire)
		if _, err := uc.Write(oversized); err != nil {
			t.Fatalf("write udp oversized: %v", err)
		}
		_ = uc.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		var ubuf [64]byte
		if n, _ := uc.Read(ubuf[:]); n > 0 {
			t.Fatalf("blocked UDP UPDATE/oversized got %d-byte reply (expected silent drop)", n)
		}

		// TCP and DoT UPDATE must drop silently (no SERVFAIL).
		for _, tc := range []struct {
			name string
			dial func() (net.Conn, error)
		}{
			{"TCP", func() (net.Conn, error) {
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(context.Background(), "tcp", ln.Addrs()[0].String())
			}},
			{"DoT", func() (net.Conn, error) {
				return (&tls.Dialer{
					NetDialer: &net.Dialer{Timeout: 2 * time.Second},
					Config:    &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"dot"}, RootCAs: pool, ServerName: "upd04.example"},
				}).DialContext(context.Background(), "tcp", ln.DoTAddrs()[0].String())
			}},
		} {
			c, cerr := tc.dial()
			if cerr != nil {
				t.Fatalf("dial %s: %v", tc.name, cerr)
			}
			var lhdr [2]byte
			binary.BigEndian.PutUint16(lhdr[:], uint16(len(updWire)&0xffff))
			_, _ = c.Write(lhdr[:])
			_, _ = c.Write(updWire)
			_ = c.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
			var buf [64]byte
			if n, _ := c.Read(buf[:]); n > 0 {
				_ = c.Close()
				t.Fatalf("blocked %s UPDATE got %d-byte reply (expected silent drop)", tc.name, n)
			}
			_ = c.Close()
		}

		if got := fw.Dropped(); got < 4 {
			t.Fatalf("fw.Dropped() = %d, want >= 4", got)
		}

		// Also verify runUDPBatchLoop (Linux recvmmsg/sendmmsg path) drops blocked UPDATE & oversized
		// packets before enqueueUDPUpdate/FORMERR while still answering unblocked clients.
		batchFW, err := CompileFirewall([]string{"cidr:198.51.100.0/24"})
		if err != nil {
			t.Fatalf("CompileFirewall batch: %v", err)
		}
		batchL := &Listener{
			handler: func(buf []byte, q Query) Reply {
				return bare(buf, q.Message, dns.RCodeNoError)
			},
			log:          &logs{},
			limiter:      newLimiter(0, 0, nil, tun.now),
			updateGate:   newUpdateQueueGate(1),
			updates:      make(chan updateJob, 1),
			closing:      make(chan struct{}),
			tuning:       tun,
			udpBatchSize: 8,
		}
		batchL.SetFirewall(batchFW)
		// Saturate updateGate for blocked IP so reaching enqueueUDPUpdate would emit SERVFAIL.
		brel, _ := batchL.updateGate.acquire(netip.MustParseAddr("198.51.100.5"))
		defer brel()

		allowedQ := buildECSQuery(t, "ok.example.", dns.TypeA, false, nil)
		mc := &mockBatchConn{
			batches: [][]mockBatchPkt{{
				{addr: netip.MustParseAddrPort("198.51.100.5:53000"), payload: updWire},   // blocked UPDATE -> silent drop
				{addr: netip.MustParseAddrPort("198.51.100.5:53001"), payload: oversized}, // blocked oversized -> silent drop
				{addr: netip.MustParseAddrPort("203.0.113.9:53002"), payload: allowedQ},   // allowed query -> answered
			}},
			done: make(chan struct{}),
		}
		doneBatch := make(chan struct{})
		go func() {
			defer close(doneBatch)
			batchL.runUDPBatchLoop(nil, mc, batchL.newTally(UDP), 4)
		}()
		eventually(t, "allowed batch reply sent", func() bool {
			mc.mu.Lock()
			defer mc.mu.Unlock()
			return len(mc.sent) >= 1
		})
		close(batchL.closing)
		close(mc.done)
		<-doneBatch
		if len(mc.sent) != 1 {
			t.Fatalf("runUDPBatchLoop sent %d replies, want 1 (blocked UPDATE/oversized must not reply)", len(mc.sent))
		}
		if got := batchFW.Dropped(); got != 2 {
			t.Fatalf("batchFW.Dropped() = %d, want 2", got)
		}
	})
}

func TestAudit007MatchTransferACLFailClosed(t *testing.T) {
	// 1. An allow_transfer rule with empty CIDRs and empty TSIGKeyNames MUST NEVER authorize any client.
	cfg := &store.ZoneTransferConfig{
		AllowTransfer: []store.TransferACLRule{
			{Transports: []string{"tcp", "xot", "xoq"}},
			{},
		},
	}
	if _, ok := matchTransferACL(cfg, netip.MustParseAddr("198.51.100.77"), "tcp", dns.Name{}, false); ok {
		t.Fatal("matchTransferACL failed open on rule with empty CIDRs and TSIGKeyNames")
	}

	// 2. reconcileCatalog validates memberCfg before provisioning/updating member secondary zones.
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	catName := mustNameF15(t, "badcat007.example.")
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{
			Key: store.ZoneKey(catName),
			Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{
				Kind: store.ZoneKindSecondaryCatalog,
				Transfer: &store.ZoneTransferConfig{
					GroupProfiles: map[string]store.CatalogGroupProfile{
						"badgroup": {
							AllowTransfer:    []store.TransferACLRule{{Transports: []string{"tcp"}}},
							ZoneMDValidation: "bogus",
						},
					},
				},
			})},
		}},
	}); err != nil {
		t.Fatalf("seed catalog: %v", err)
	}
	catSets, err := store.BuildCatalogRRsets(catName, []store.CatalogMember{
		{UniqueID: "m1", Zone: "member007.example", Group: "badgroup"},
	}, "", "invalid.", "invalid.")
	if err != nil {
		t.Fatalf("BuildCatalogRRsets: %v", err)
	}
	catInfo, ok := st.ZoneInfo(store.ZoneKey(catName))
	if !ok {
		t.Fatal("missing seeded catalog zone info")
	}
	tm := NewTransferManager(TransferOptions{Store: st, Logger: &logs{}})
	tm.reconcileCatalog(ctx, catName, catInfo, catSets)
	if _, exists := st.ZoneInfo(store.ZoneKey(mustNameF15(t, "member007.example."))); exists {
		t.Fatal("reconcileCatalog provisioned a secondary zone with invalid member transfer config")
	}

	// 3. promoteSecondarySnapshot fails closed on unknown non-empty zonemd_validation modes
	//    (e.g. "strict" or "Enforce") without overwriting the previous valid snapshot.
	for _, badMode := range []string{"strict", "Enforce"} {
		zname := mustNameF15(t, "zmd-"+strings.ToLower(badMode)+".example.")
		if _, err := st.Commit(ctx, store.Edit{
			Author: "admin", Source: store.SourceAPI,
			Items: []store.EditItem{{
				Key: store.ZoneKey(zname),
				Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{
					Kind:     store.ZoneKindSecondary,
					Transfer: &store.ZoneTransferConfig{ZoneMDValidation: badMode},
				})},
			}},
		}); err != nil {
			t.Fatalf("seed secondary %s: %v", badMode, err)
		}
		prevSOA, err := dns.ParseRRset(zname, dns.TypeSOA, 3600, []string{"ns1.example. hostmaster.example. 10 3600 600 86400 300"}, zname)
		if err != nil {
			t.Fatal(err)
		}
		prevA, err := dns.ParseRRset(mustNameF15(t, "www."+zname.String()), dns.TypeA, 300, []string{"198.51.100.10"}, zname)
		if err != nil {
			t.Fatal(err)
		}
		prevSt := store.SecondaryState{
			Zone:     zname,
			Serial:   10,
			State:    "active",
			ExpireAt: time.Now().Add(time.Hour),
		}
		if err := st.SaveSecondaryZone(ctx, prevSt, []dns.RRset{prevSOA, prevA}); err != nil {
			t.Fatalf("SaveSecondaryZone prev: %v", err)
		}

		nextSOA, err := dns.ParseRRset(zname, dns.TypeSOA, 3600, []string{"ns1.example. hostmaster.example. 20 3600 600 86400 300"}, zname)
		if err != nil {
			t.Fatal(err)
		}
		nextA, err := dns.ParseRRset(mustNameF15(t, "www."+zname.String()), dns.TypeA, 300, []string{"198.51.100.20"}, zname)
		if err != nil {
			t.Fatal(err)
		}
		zi, ok := st.ZoneInfo(store.ZoneKey(zname))
		if !ok {
			t.Fatal("missing secondary ZoneInfo")
		}
		if err := tm.promoteSecondarySnapshot(ctx, zi, prevSt, []dns.RRset{nextSOA, nextA}, dns.SOA{Serial: 20, Refresh: 3600, Retry: 600, Expire: 86400}, 0, false, "tcp", "axfr"); err == nil {
			t.Fatalf("promoteSecondarySnapshot(%q) succeeded, want fail-closed error", badMode)
		}
		// Previous valid snapshot (serial 10) must remain served!
		if gotSerial := st.ZoneSerial(zname); gotSerial != 10 {
			t.Fatalf("mode %q overwrote previous valid serial: got %d, want 10", badMode, gotSerial)
		}
		secSt, found, err := st.SecondaryState(ctx, zname)
		if err != nil || !found || !strings.Contains(secSt.LastError, "zonemd_validation") {
			t.Fatalf("mode %q SecondaryState = (%+v, %v, %v), want LastError mentioning zonemd_validation", badMode, secSt, found, err)
		}
	}
	foundZmdMetric := false
	for _, s := range tm.Stats().XFRIn {
		if s.Result == "zonemd_error" && s.Count >= 2 {
			foundZmdMetric = true
		}
	}
	if !foundZmdMetric {
		t.Fatalf("XFRIn metrics missing zonemd_error >= 2: %+v", tm.Stats().XFRIn)
	}
}

func TestAudit008ForwardUpdateOpenPolicyAndCorruptedUpstream(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	// 1. Defense in depth: ForwardUpdate refuses an open policy (empty AllowCIDRs + RequireTSIG=false)
	//    even if pre-existing in the store, without dialing the Primary.
	openZ := mustNameF15(t, "openfwd008.example.")
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{
			Key: store.ZoneKey(openZ),
			Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{
				Kind: store.ZoneKindSecondary,
				Transfer: &store.ZoneTransferConfig{
					Primaries:        []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: 1, Transport: "tcp"}},
					UpdateForwarding: &store.UpdateForwardingPolicy{Enabled: true},
				},
			})},
		}},
	}); err != nil {
		t.Fatalf("seed openfwd: %v", err)
	}
	tm := NewTransferManager(TransferOptions{Store: st, Logger: &logs{}})
	resp := NewResponderWithOptions(ResponderOptions{Source: st, Transfers: tm})

	buildUpdate := func(zone dns.Name, id uint16) []byte {
		var b dns.Builder
		b.Reset(make([]byte, 512), dns.Header{ID: id, Opcode: dns.OpcodeUpdate})
		_ = b.AddQuestion(dns.Question{Name: zone, Type: dns.TypeSOA, Class: dns.ClassIN})
		_ = b.SetEDNS(dns.EDNS{UDPSize: MaxUDPSize})
		w, berr := b.Finish()
		if berr != nil {
			t.Fatalf("build update: %v", berr)
		}
		return w
	}

	openRep := resp.Respond(make([]byte, 4096), Query{
		Message:   buildUpdate(openZ, 0x1111),
		Source:    netip.MustParseAddr("198.51.100.9"),
		Transport: TCP,
	})
	if openRep.RCode != dns.RCodeRefused {
		t.Fatalf("open policy ForwardUpdate RCode = %v, want REFUSED", openRep.RCode)
	}
	var openMsg dns.Message
	if err := openMsg.Unpack(openRep.Message); err != nil {
		t.Fatalf("unpack open policy reply: %v", err)
	}
	if !openMsg.Header.Response || openMsg.Header.ID != 0x1111 || openMsg.Header.RCode != dns.RCodeRefused {
		t.Fatalf("open policy reply header = %+v, want QR=1 ID=0x1111 REFUSED", openMsg.Header)
	}
	if code, _, ok := openMsg.EDNS.Options.FirstEDE(); !openMsg.HasEDNS || !ok || code != dns.EDEProhibited {
		t.Fatalf("open policy EDE = (%d, %v, hasEDNS=%v), want EDEProhibited (%d)", code, ok, openMsg.HasEDNS, dns.EDEProhibited)
	}

	// 2. Upstream Primary returning corrupted/truncated, QR=0, mismatched-ID, or mismatched-Opcode bytes
	//    MUST produce SERVFAIL + EDE NetworkError, metric "error", and MUST NOT trigger resync.
	var replyMu sync.Mutex
	var scriptedReply []byte
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock primary: %v", err)
	}
	var srvWG sync.WaitGroup
	srvWG.Go(func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			var reqLen [2]byte
			if _, rerr := io.ReadFull(c, reqLen[:]); rerr == nil {
				reqBody := make([]byte, binary.BigEndian.Uint16(reqLen[:]))
				_, _ = io.ReadFull(c, reqBody)
				replyMu.Lock()
				out := append([]byte(nil), scriptedReply...)
				replyMu.Unlock()
				var outLen [2]byte
				binary.BigEndian.PutUint16(outLen[:], uint16(len(out)&0xffff))
				_, _ = c.Write(outLen[:])
				_, _ = c.Write(out)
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
	corruptZ := mustNameF15(t, "corruptfwd008.example.")
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{
			Key: store.ZoneKey(corruptZ),
			Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{
				Kind: store.ZoneKindSecondary,
				Transfer: &store.ZoneTransferConfig{
					Primaries: []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: tcpAddr.Port, Transport: "tcp"}},
					UpdateForwarding: &store.UpdateForwardingPolicy{
						Enabled:        true,
						AllowCIDRs:     []string{"127.0.0.0/8"},
						Transport:      "tcp",
						TimeoutSeconds: 2,
					},
				},
			})},
		}},
	}); err != nil {
		t.Fatalf("seed corruptfwd: %v", err)
	}

	makeSimpleMsg := func(id uint16, response bool, opcode dns.Opcode, rcode dns.RCode) []byte {
		var b dns.Builder
		b.Reset(make([]byte, 512), dns.Header{ID: id, Response: response, Opcode: opcode, RCode: rcode})
		w, berr := b.Finish()
		if berr != nil {
			t.Fatal(berr)
		}
		return w
	}

	badReplies := []struct {
		name string
		wire []byte
	}{
		{"truncated", []byte{0x12, 0x34, 0x80}},
		{"not-response-QR0", makeSimpleMsg(0x1234, false, dns.OpcodeUpdate, dns.RCodeNoError)},
		{"mismatched-ID", makeSimpleMsg(0x9999, true, dns.OpcodeUpdate, dns.RCodeNoError)},
		{"mismatched-Opcode", makeSimpleMsg(0x1234, true, dns.OpcodeQuery, dns.RCodeNoError)},
	}
	for _, tc := range badReplies {
		replyMu.Lock()
		scriptedReply = tc.wire
		replyMu.Unlock()

		// Drain any prior resync signal.
		select {
		case <-tm.resyncCh:
		default:
		}

		rep := resp.Respond(make([]byte, 4096), Query{
			Message:   buildUpdate(corruptZ, 0x1234),
			Source:    netip.MustParseAddr("127.0.0.1"),
			Transport: TCP,
		})
		if rep.RCode != dns.RCodeServFail {
			t.Fatalf("%s: ForwardUpdate RCode = %v, want SERVFAIL", tc.name, rep.RCode)
		}
		var repMsg dns.Message
		if err := repMsg.Unpack(rep.Message); err != nil {
			t.Fatalf("%s: unpack SERVFAIL reply failed (leaked corrupt bytes?): %v", tc.name, err)
		}
		if !repMsg.Header.Response || repMsg.Header.ID != 0x1234 || repMsg.Header.RCode != dns.RCodeServFail {
			t.Fatalf("%s: reply header = %+v, want QR=1 ID=0x1234 SERVFAIL", tc.name, repMsg.Header)
		}
		if code, _, ok := repMsg.EDNS.Options.FirstEDE(); !repMsg.HasEDNS || !ok || code != dns.EDENetworkError {
			t.Fatalf("%s: EDE = (%d, %v, hasEDNS=%v), want EDENetworkError (%d)", tc.name, code, ok, repMsg.HasEDNS, dns.EDENetworkError)
		}
		// Must not schedule TriggerResync on invalid upstream response.
		select {
		case z := <-tm.resyncCh:
			t.Fatalf("%s: unexpected TriggerResync(%s) on invalid upstream reply", tc.name, z)
		default:
		}
	}

	// Valid non-NOERROR upstream response (e.g. REFUSED) preserves RCode, records "refused", and does NOT trigger resync.
	replyMu.Lock()
	scriptedReply = makeSimpleMsg(0x1234, true, dns.OpcodeUpdate, dns.RCodeRefused)
	replyMu.Unlock()
	refRep := resp.Respond(make([]byte, 4096), Query{
		Message:   buildUpdate(corruptZ, 0x1234),
		Source:    netip.MustParseAddr("127.0.0.1"),
		Transport: TCP,
	})
	if refRep.RCode != dns.RCodeRefused {
		t.Fatalf("valid upstream REFUSED RCode = %v, want REFUSED", refRep.RCode)
	}
	var refMsg dns.Message
	if err := refMsg.Unpack(refRep.Message); err != nil || refMsg.Header.RCode != dns.RCodeRefused {
		t.Fatalf("valid upstream REFUSED unpack err=%v rcode=%v", err, refMsg.Header.RCode)
	}
	select {
	case z := <-tm.resyncCh:
		t.Fatalf("unexpected TriggerResync(%s) on upstream REFUSED reply", z)
	default:
	}

	var errCount, okCount, refusedCount uint64
	for _, s := range tm.Stats().UpdateForwarded {
		switch s.Result {
		case "error":
			errCount = s.Count
		case "ok":
			okCount = s.Count
		case "refused":
			refusedCount = s.Count
		}
	}
	// refusedCount = 1 (open policy) + 1 (upstream REFUSED) = 2; errCount = 4 badReplies; okCount = 0.
	if errCount != 4 || refusedCount != 2 || okCount != 0 {
		t.Fatalf("UpdateForwarded metrics: error=%d refused=%d ok=%d, want 4/2/0", errCount, refusedCount, okCount)
	}

	// Valid response with QR=1, Opcode=UPDATE, matching ID succeeds with NOERROR and schedules resync.
	replyMu.Lock()
	scriptedReply = makeSimpleMsg(0x1234, true, dns.OpcodeUpdate, dns.RCodeNoError)
	replyMu.Unlock()
	goodRep := resp.Respond(make([]byte, 4096), Query{
		Message:   buildUpdate(corruptZ, 0x1234),
		Source:    netip.MustParseAddr("127.0.0.1"),
		Transport: TCP,
	})
	if goodRep.RCode != dns.RCodeNoError {
		t.Fatalf("valid upstream response RCode = %v, want NOERROR", goodRep.RCode)
	}
	select {
	case <-tm.resyncCh:
	default:
		t.Fatal("expected TriggerResync after valid NOERROR ForwardUpdate")
	}
}

type statusTSIGKeys struct {
	inner   staticTSIGMap
	known   map[dns.Name]bool
	waiting atomic.Bool
}

func (s *statusTSIGKeys) LookupTSIGKey(name dns.Name) (TSIGKey, bool) {
	if s.waiting.Load() {
		return TSIGKey{}, false
	}
	return s.inner.LookupTSIGKey(name)
}

func (s *statusTSIGKeys) HasLocalTSIGKey(name dns.Name) (bool, bool) {
	if s.waiting.Load() {
		return false, true
	}
	n := name.Lower()
	if s.known[n] {
		return true, false
	}
	_, ok := s.inner[n]
	return ok, false
}

type waitingSource struct {
	inner   Source
	waiting atomic.Bool
}

func (w *waitingSource) Zones() *dns.Zones {
	if w.waiting.Load() {
		return nil
	}
	return w.inner.Zones()
}

// TestAudit028ForwardUpdateTSIGSecurityScopeAndCatalog verifies all task 028 security fixes:
// (1) require_tsig:true without allow_cidrs mandates local TSIG verification (no unauthenticated
// passthrough of unknown keys or malformed TSIG RRs, zero Primary dials, m.sem untouched);
// (2) RFC 8945 §4.2 TSIG syntax validation rejects malformed TSIG RRs with FORMERR even when
// allow_cidrs permits passthrough, while preserving valid external-key passthrough;
// (3) expired/revoked local keys and Waiting state are refused without passthrough;
// (4) locally verified keys enforce zone ownership, active Editor account authorization,
// acme_only/acme_name, and granular rules with TSIG-signed REFUSED replies and proper a.now/tsigBytes;
// (5) secondary_catalog zones refuse DNS UPDATE while member secondary zones inherit update_forwarding.
func TestAudit028ForwardUpdateTSIGSecurityScopeAndCatalog(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	authMgr := auth.New(st, auth.Options{
		Hash: func(password, salt []byte) []byte {
			sum := sha256.Sum256(append(append([]byte(nil), password...), salt...))
			return sum[:]
		},
	})
	defer authMgr.Close()
	op := authMgr.Operator()
	if _, err := authMgr.CreateFirstAdministrator(ctx, "admin", config.NewSecret("correct horse battery one")); err != nil {
		t.Fatalf("CreateFirstAdministrator: %v", err)
	}
	edAcc, err := authMgr.CreateAccount(ctx, op, auth.NewAccount{
		Name: "editor", Administrator: false, Password: config.NewSecret("correct horse battery two"),
	})
	if err != nil {
		t.Fatalf("CreateAccount(editor): %v", err)
	}

	// Counting mock Primary that answers every UPDATE with NOERROR and tracks total dials.
	var primaryConns atomic.Int64
	var lastForwardedMu sync.Mutex
	var lastForwardedWire []byte
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock primary: %v", err)
	}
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
					lastForwardedMu.Lock()
					lastForwardedWire = append([]byte(nil), reqBody...)
					lastForwardedMu.Unlock()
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

	now := time.Now().UTC().Truncate(time.Second)
	clock := &now
	nowFn := func() time.Time { return *clock }

	secOnlyZ := mustNameF15(t, "tsigonly028.example.")
	secCIDRZ := mustNameF15(t, "cidrfwd028.example.")
	otherZ := mustNameF15(t, "other028.example.")
	catZ := mustNameF15(t, "cat028.example.")
	memZ := mustNameF15(t, "mem028.example.")

	seedSec := func(z dns.Name, kind store.ZoneKind, pol *store.UpdateForwardingPolicy) {
		t.Helper()
		if _, cerr := st.Commit(ctx, store.Edit{
			Author: "admin", Source: store.SourceAPI,
			Items: []store.EditItem{{
				Key: store.ZoneKey(z),
				Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{
					Kind: kind,
					Transfer: &store.ZoneTransferConfig{
						Primaries:        []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: tcpAddr.Port, Transport: "tcp"}},
						UpdateForwarding: pol,
					},
				})},
			}},
		}); cerr != nil {
			t.Fatalf("seed %s: %v", z, cerr)
		}
	}

	seedSec(secOnlyZ, store.ZoneKindSecondary, &store.UpdateForwardingPolicy{
		Enabled: true, RequireTSIG: true, Transport: "tcp", TimeoutSeconds: 2,
	})
	seedSec(secCIDRZ, store.ZoneKindSecondary, &store.UpdateForwardingPolicy{
		Enabled: true, AllowCIDRs: []string{"127.0.0.0/8"}, RequireTSIG: true, Transport: "tcp", TimeoutSeconds: 2,
	})
	seedSec(otherZ, store.ZoneKindSecondary, &store.UpdateForwardingPolicy{
		Enabled: true, RequireTSIG: true, Transport: "tcp", TimeoutSeconds: 2,
	})
	seedSec(catZ, store.ZoneKindSecondaryCatalog, &store.UpdateForwardingPolicy{
		Enabled: true, AllowCIDRs: []string{"127.0.0.0/8"}, RequireTSIG: false, Transport: "tcp", TimeoutSeconds: 2,
	})

	edPerm, err := authMgr.SetPermission(ctx, op, "editor", secOnlyZ, auth.Editor, store.Version{})
	if err != nil {
		t.Fatalf("SetPermission: %v", err)
	}

	mkDK := func(keyName string, seed byte) *dns.TSIGKey {
		t.Helper()
		dk, kerr := dns.NewTSIGKey(mustNameF15(t, keyName), dns.TSIGHMACSHA256, bytes.Repeat([]byte{seed}, 32))
		if kerr != nil {
			t.Fatalf("NewTSIGKey(%s): %v", keyName, kerr)
		}
		return dk
	}

	validDK := mkDK("valid.tsigonly028.example.", 0x11)
	wrongSecretDK := mkDK("valid.tsigonly028.example.", 0x99)
	otherZoneDK := mkDK("other.other028.example.", 0x12)
	rootlessDK := mkDK("rootless.tsigonly028.example.", 0x13)
	acmeDK := mkDK("acme.tsigonly028.example.", 0x14)
	rulesDK := mkDK("rules.tsigonly028.example.", 0x15)
	editorDK := mkDK("ed.tsigonly028.example.", 0x16)
	expiredDK := mkDK("expired.cidrfwd028.example.", 0x17)
	revokedStatusDK := mkDK("revoked.cidrfwd028.example.", 0x18)
	externalDK := mkDK("external.primary.example.", 0x19)
	catDK := mkDK("catkey.cat028.example.", 0x1a)

	keyStore := &statusTSIGKeys{
		inner: staticTSIGMap{
			validDK.Name():     {Key: validDK, Zone: secOnlyZ, Account: "admin"},
			otherZoneDK.Name(): {Key: otherZoneDK, Zone: otherZ, Account: "admin"},
			rootlessDK.Name():  {Key: rootlessDK, Account: "admin"},
			acmeDK.Name(): {
				Key: acmeDK, Zone: secOnlyZ, Account: "admin",
				ACMEOnly: true, ACMEName: mustNameF15(t, "app.tsigonly028.example."),
			},
			rulesDK.Name(): {
				Key: rulesDK, Zone: secOnlyZ, Account: "admin",
				Rules: []UpdateRule{{Pattern: "www.tsigonly028.example.", Types: []dns.Type{dns.TypeA}}},
			},
			editorDK.Name():  {Key: editorDK, Zone: secOnlyZ, Account: "editor"},
			expiredDK.Name(): {Key: expiredDK, Zone: secCIDRZ, Account: "admin", Expires: now.Add(-time.Minute)},
			catDK.Name():     {Key: catDK, Zone: catZ, Account: "admin"},
		},
		known: map[dns.Name]bool{
			revokedStatusDK.Name(): true, // local key known to store, absent from active map
		},
	}

	ws := &waitingSource{inner: st}
	tm := NewTransferManager(TransferOptions{Store: st, Keys: keyStore, Auth: authMgr, Logger: &logs{}, Now: nowFn})
	defer tm.Close()
	resp := NewResponderWithOptions(ResponderOptions{
		Source: ws, Keys: keyStore, Auth: authMgr, Transfers: tm, Logger: &logs{}, Now: nowFn,
	})

	var nextID uint16 = 0x5000
	buildUpd := func(z dns.Name, prereqs, updates []dns.Record) []byte {
		t.Helper()
		nextID++
		var b dns.Builder
		b.Reset(make([]byte, 2048), dns.Header{ID: nextID, Opcode: dns.OpcodeUpdate})
		_ = b.SetEDNS(dns.EDNS{UDPSize: MaxUDPSize})
		_ = b.Reserve(256)
		if berr := b.AddQuestion(dns.Question{Name: z, Type: dns.TypeSOA, Class: dns.ClassIN}); berr != nil {
			t.Fatal(berr)
		}
		for _, p := range prereqs {
			if berr := b.AddRecord(dns.SectionAnswer, p); berr != nil {
				t.Fatal(berr)
			}
		}
		for _, u := range updates {
			if berr := b.AddRecord(dns.SectionAuthority, u); berr != nil {
				t.Fatal(berr)
			}
		}
		w, ferr := b.Finish()
		if ferr != nil {
			t.Fatal(ferr)
		}
		return w
	}
	signAt := func(wire []byte, dk *dns.TSIGKey, at time.Time) ([]byte, []byte) {
		t.Helper()
		signed, mac, serr := dk.SignRequest(wire, at)
		if serr != nil {
			t.Fatalf("SignRequest: %v", serr)
		}
		return signed, mac
	}
	appendRawTSIG := func(wire []byte, keyName string, class dns.Class, ttl uint32, rdata []byte) []byte {
		t.Helper()
		n := mustNameF15(t, keyName)
		out, aerr := dns.AppendRecord(bytes.Clone(wire), dns.Record{
			Name: n, Type: dns.TypeTSIG, Class: class, TTL: ttl, Data: rdata,
		})
		if aerr != nil {
			t.Fatalf("AppendRecord: %v", aerr)
		}
		return out
	}
	makeValidTSIGRData := func(alg string, mac []byte, origID, errCode uint16) []byte {
		var rd []byte
		rd = mustNameF15(t, alg).AppendWire(rd)
		ts := uint64(max(now.Unix(), 0))
		rd = binary.BigEndian.AppendUint16(rd, uint16((ts>>32)&0xffff))
		rd = binary.BigEndian.AppendUint32(rd, uint32(ts&0xffffffff))
		rd = binary.BigEndian.AppendUint16(rd, 300) // fudge
		rd = binary.BigEndian.AppendUint16(rd, uint16(len(mac)&0xffff))
		rd = append(rd, mac...)
		rd = binary.BigEndian.AppendUint16(rd, origID)
		rd = binary.BigEndian.AppendUint16(rd, errCode)
		rd = binary.BigEndian.AppendUint16(rd, 0) // other len
		return rd
	}
	send := func(msg []byte, src string) Reply {
		return resp.Respond(make([]byte, 4096), Query{
			Message: msg, Source: netip.MustParseAddr(src), Transport: TCP,
		})
	}
	wwwARec := func(z string) dns.Record {
		return dns.Record{
			Name: mustNameF15(t, "www."+z), Type: dns.TypeA, Class: dns.ClassIN, TTL: 60, Data: []byte{192, 0, 2, 10},
		}
	}
	txtRec := func(fqdn, val string) dns.Record {
		return dns.Record{
			Name: mustNameF15(t, fqdn), Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: append([]byte{byte(len(val) & 0xff)}, []byte(val)...),
		}
	}

	// --- 1. require_tsig:true + allow_cidrs:[] blocks unknown & malformed TSIG without dialing Primary ---
	unsignedOnly := buildUpd(secOnlyZ, nil, []dns.Record{wwwARec("tsigonly028.example.")})
	if rep := send(unsignedOnly, "198.51.100.5"); rep.RCode != dns.RCodeRefused {
		t.Fatalf("unsigned with require_tsig:true = %s, want REFUSED", rep.RCode)
	}

	unknownSigned, _ := signAt(buildUpd(secOnlyZ, nil, []dns.Record{wwwARec("tsigonly028.example.")}), externalDK, now)
	if rep := send(unknownSigned, "198.51.100.5"); rep.RCode != dns.RCodeNotAuth || rep.tsigBytes != len(unknownSigned) {
		t.Fatalf("unknown TSIG with empty allow_cidrs = (rcode=%s, tsigBytes=%d), want (NOTAUTH, %d)", rep.RCode, rep.tsigBytes, len(unknownSigned))
	}

	// Malformed TSIG variants -> FORMERR without dialing Primary.
	baseOnly := buildUpd(secOnlyZ, nil, []dns.Record{wwwARec("tsigonly028.example.")})
	origID := binary.BigEndian.Uint16(baseOnly[:2])
	malformedCases := []struct {
		name string
		msg  []byte
	}{
		{"rdlen_zero", appendRawTSIG(baseOnly, "fake.tsigonly028.example.", dns.ClassANY, 0, nil)},
		{"class_in", appendRawTSIG(baseOnly, "fake.tsigonly028.example.", dns.ClassIN, 0, makeValidTSIGRData("hmac-sha256.", bytes.Repeat([]byte{1}, 32), origID, 0))},
		{"ttl_nonzero", appendRawTSIG(baseOnly, "fake.tsigonly028.example.", dns.ClassANY, 60, makeValidTSIGRData("hmac-sha256.", bytes.Repeat([]byte{1}, 32), origID, 0))},
		{"error_nonzero", appendRawTSIG(baseOnly, "fake.tsigonly028.example.", dns.ClassANY, 0, makeValidTSIGRData("hmac-sha256.", bytes.Repeat([]byte{1}, 32), origID, 18))},
		{"empty_mac", appendRawTSIG(baseOnly, "fake.tsigonly028.example.", dns.ClassANY, 0, makeValidTSIGRData("hmac-sha256.", nil, origID, 0))},
	}
	for _, tc := range malformedCases {
		if rep := send(tc.msg, "198.51.100.5"); rep.RCode != dns.RCodeFormErr {
			t.Errorf("malformed TSIG (%s) with empty allow_cidrs = %s, want FORMERR", tc.name, rep.RCode)
		}
	}

	// Wrong secret -> NOTAUTH (BADSIG).
	badSigMsg, _ := signAt(buildUpd(secOnlyZ, nil, []dns.Record{wwwARec("tsigonly028.example.")}), wrongSecretDK, now)
	if rep := send(badSigMsg, "198.51.100.5"); rep.RCode != dns.RCodeNotAuth {
		t.Fatalf("wrong secret TSIG = %s, want NOTAUTH", rep.RCode)
	}

	// Skewed time -> NOTAUTH (BADTIME) signed with real a.now (not 1970 epoch!).
	skewMsg, _ := signAt(buildUpd(secOnlyZ, nil, []dns.Record{wwwARec("tsigonly028.example.")}), validDK, now.Add(-10*time.Minute))
	skewRep := send(skewMsg, "198.51.100.5")
	if skewRep.RCode != dns.RCodeNotAuth || skewRep.tsigBytes != len(skewMsg) {
		t.Fatalf("skewed TSIG = (rcode=%s, tsigBytes=%d), want (NOTAUTH, %d)", skewRep.RCode, skewRep.tsigBytes, len(skewMsg))
	}
	var skewRespMsg dns.Message
	if err := skewRespMsg.Unpack(skewRep.Message); err != nil || !skewRespMsg.HasTSIG() {
		t.Fatalf("skewed TSIG reply unpack=%v hasTSIG=%v", err, skewRespMsg.HasTSIG())
	}
	tsigRR, _, _ := skewRespMsg.TSIG()
	// Other Data at end of BADTIME TSIG RDATA contains the 6-byte server timestamp; verify it matches now!
	if len(tsigRR.Data) < 6 {
		t.Fatalf("BADTIME TSIG RDATA too short: %d", len(tsigRR.Data))
	}
	srvTimeBytes := tsigRR.Data[len(tsigRR.Data)-6:]
	srvUnix := uint64(binary.BigEndian.Uint16(srvTimeBytes[:2]))<<32 | uint64(binary.BigEndian.Uint32(srvTimeBytes[2:]))
	if srvUnix != uint64(max(now.Unix(), 0)) {
		t.Fatalf("BADTIME server time = %d, want %d (a.now was zero?)", srvUnix, now.Unix())
	}

	// Responder with nil keys + require_tsig:true, allow_cidrs:[] still rejects with NOTAUTH (no bypass).
	nilKeysResp := NewResponderWithOptions(ResponderOptions{Source: st, Transfers: tm, Logger: &logs{}, Now: nowFn})
	if rep := nilKeysResp.Respond(make([]byte, 4096), Query{
		Message: unknownSigned, Source: netip.MustParseAddr("198.51.100.5"), Transport: TCP,
	}); rep.RCode != dns.RCodeNotAuth {
		t.Fatalf("nil-keys responder with unknown TSIG = %s, want NOTAUTH", rep.RCode)
	}

	if primaryConns.Load() != 0 || len(tm.sem) != 0 {
		t.Fatalf("unexpected upstream activity after section 1 refusals: conns=%d sem=%d", primaryConns.Load(), len(tm.sem))
	}

	// --- 2. allow_cidrs + require_tsig preserves external-key passthrough & rejects malformed TSIG ---
	extPassMsg, _ := signAt(buildUpd(secCIDRZ, nil, []dns.Record{wwwARec("cidrfwd028.example.")}), externalDK, now)
	if rep := send(extPassMsg, "127.0.0.1"); rep.RCode != dns.RCodeNoError {
		t.Fatalf("external TSIG passthrough with allow_cidrs = %s, want NOERROR", rep.RCode)
	}
	if primaryConns.Load() != 1 {
		t.Fatalf("expected 1 upstream dial for external TSIG passthrough, got %d", primaryConns.Load())
	}
	lastForwardedMu.Lock()
	forwardedMatch := bytes.Equal(lastForwardedWire, extPassMsg)
	lastForwardedMu.Unlock()
	if !forwardedMatch {
		t.Fatal("passthrough forwarded wire message did not match original signed request")
	}

	// External key with non-local algorithm (hmac-sha1) also passes through when syntactically valid RFC 8945.
	baseCIDR := buildUpd(secCIDRZ, nil, []dns.Record{wwwARec("cidrfwd028.example.")})
	sha1Pass := appendRawTSIG(baseCIDR, "bind-sha1.cidrfwd028.example.", dns.ClassANY, 0,
		makeValidTSIGRData("hmac-sha1.", bytes.Repeat([]byte{0xab}, 20), binary.BigEndian.Uint16(baseCIDR[:2]), 0))
	if rep := send(sha1Pass, "127.0.0.1"); rep.RCode != dns.RCodeNoError {
		t.Fatalf("external hmac-sha1 passthrough = %s, want NOERROR", rep.RCode)
	}
	if primaryConns.Load() != 2 {
		t.Fatalf("expected 2 upstream dials after sha1 passthrough, got %d", primaryConns.Load())
	}

	// Malformed TSIG from allowed CIDR MUST return FORMERR without forwarding!
	badCIDR := appendRawTSIG(baseCIDR, "fake.cidrfwd028.example.", dns.ClassANY, 0, nil)
	if rep := send(badCIDR, "127.0.0.1"); rep.RCode != dns.RCodeFormErr {
		t.Fatalf("malformed TSIG from allowed CIDR = %s, want FORMERR", rep.RCode)
	}
	badCIDREmptyMAC := appendRawTSIG(baseCIDR, "fake.cidrfwd028.example.", dns.ClassANY, 0,
		makeValidTSIGRData("hmac-sha256.", nil, binary.BigEndian.Uint16(baseCIDR[:2]), 0))
	if rep := send(badCIDREmptyMAC, "127.0.0.1"); rep.RCode != dns.RCodeFormErr {
		t.Fatalf("empty-MAC TSIG from allowed CIDR = %s, want FORMERR", rep.RCode)
	}
	if primaryConns.Load() != 2 {
		t.Fatalf("malformed TSIG from allowed CIDR dialed Primary: conns=%d", primaryConns.Load())
	}

	// --- 3. Expired and revoked local keys are rejected with NOTAUTH (no passthrough even with allow_cidrs) ---
	expMsg, _ := signAt(buildUpd(secCIDRZ, nil, []dns.Record{wwwARec("cidrfwd028.example.")}), expiredDK, now)
	if rep := send(expMsg, "127.0.0.1"); rep.RCode != dns.RCodeNotAuth {
		t.Fatalf("expired local TSIG with allow_cidrs = %s, want NOTAUTH", rep.RCode)
	}
	revMsg, _ := signAt(buildUpd(secCIDRZ, nil, []dns.Record{wwwARec("cidrfwd028.example.")}), revokedStatusDK, now)
	if rep := send(revMsg, "127.0.0.1"); rep.RCode != dns.RCodeNotAuth {
		t.Fatalf("revoked local TSIG with allow_cidrs = %s, want NOTAUTH", rep.RCode)
	}
	if primaryConns.Load() != 2 {
		t.Fatalf("expired/revoked local TSIG dialed Primary: conns=%d", primaryConns.Load())
	}

	// --- 4. Waiting state refuses with SERVFAIL + EDE NotReady without forwarding ---
	keyStore.waiting.Store(true)
	waitRep := send(extPassMsg, "127.0.0.1")
	if waitRep.RCode != dns.RCodeServFail {
		t.Fatalf("ForwardUpdate while TSIGKeyStatus waiting = %s, want SERVFAIL", waitRep.RCode)
	}
	var waitMsg dns.Message
	if err := waitMsg.Unpack(waitRep.Message); err != nil {
		t.Fatalf("unpack waiting reply: %v", err)
	}
	if code, _, ok := waitMsg.EDNS.Options.FirstEDE(); !waitMsg.HasEDNS || !ok || code != dns.EDENotReady {
		t.Fatalf("waiting reply EDE = (%d, %v), want EDENotReady (%d)", code, ok, dns.EDENotReady)
	}
	keyStore.waiting.Store(false)

	ws.waiting.Store(true)
	if rep := send(extPassMsg, "127.0.0.1"); rep.RCode != dns.RCodeServFail {
		t.Fatalf("ForwardUpdate while Source.Zones()==nil = %s, want SERVFAIL", rep.RCode)
	}
	ws.waiting.Store(false)
	if primaryConns.Load() != 2 {
		t.Fatalf("Waiting state dialed Primary: conns=%d", primaryConns.Load())
	}

	// --- 5. Scope validation on locally verified keys (zone, rootless, acme_only, rules, account, NOTZONE) ---
	assertSignedRefused := func(label string, wire []byte, dk *dns.TSIGKey, reqMAC []byte, wantRCode dns.RCode) {
		t.Helper()
		before := primaryConns.Load()
		rep := send(wire, "198.51.100.5")
		if rep.RCode != wantRCode {
			t.Fatalf("%s: RCode = %s, want %s", label, rep.RCode, wantRCode)
		}
		if primaryConns.Load() != before {
			t.Fatalf("%s: unexpectedly dialed Primary", label)
		}
		if _, verr := dk.VerifyResponse(rep.Message, reqMAC, now); verr != nil {
			t.Fatalf("%s: refusal reply missing valid TSIG signature: %v", label, verr)
		}
		if wantRCode == dns.RCodeRefused {
			var m dns.Message
			if err := m.Unpack(rep.Message); err != nil {
				t.Fatalf("%s: unpack reply: %v", label, err)
			}
			if code, _, ok := m.EDNS.Options.FirstEDE(); !m.HasEDNS || !ok || code != dns.EDEProhibited {
				t.Fatalf("%s: EDE = (%d, %v), want EDEProhibited (%d)", label, code, ok, dns.EDEProhibited)
			}
		}
	}

	// 5a. Wrong-zone key & rootless key -> TSIG-signed REFUSED.
	mOther, macOther := signAt(buildUpd(secOnlyZ, nil, []dns.Record{wwwARec("tsigonly028.example.")}), otherZoneDK, now)
	assertSignedRefused("other-zone key", mOther, otherZoneDK, macOther, dns.RCodeRefused)
	mRootless, macRootless := signAt(buildUpd(secOnlyZ, nil, []dns.Record{wwwARec("tsigonly028.example.")}), rootlessDK, now)
	assertSignedRefused("rootless key", mRootless, rootlessDK, macRootless, dns.RCodeRefused)

	// 5b. acme_only key (narrowed to app.tsigonly028.example.) refuses A, non-_acme TXT, wrong sub, bad prereq; allows _acme-challenge.app TXT.
	mAcmeA, macAcmeA := signAt(buildUpd(secOnlyZ, nil, []dns.Record{wwwARec("tsigonly028.example.")}), acmeDK, now)
	assertSignedRefused("acme_only A record", mAcmeA, acmeDK, macAcmeA, dns.RCodeRefused)
	mAcmeNonLabel, macAcmeNonLabel := signAt(buildUpd(secOnlyZ, nil, []dns.Record{txtRec("app.tsigonly028.example.", "v")}), acmeDK, now)
	assertSignedRefused("acme_only non-challenge TXT", mAcmeNonLabel, acmeDK, macAcmeNonLabel, dns.RCodeRefused)
	mAcmeWrongSub, macAcmeWrongSub := signAt(buildUpd(secOnlyZ, nil, []dns.Record{txtRec("_acme-challenge.other.tsigonly028.example.", "tok")}), acmeDK, now)
	assertSignedRefused("acme_only outside acme_name", mAcmeWrongSub, acmeDK, macAcmeWrongSub, dns.RCodeRefused)
	mAcmeBadPrereq, macAcmeBadPrereq := signAt(buildUpd(secOnlyZ,
		[]dns.Record{{Name: mustNameF15(t, "www.tsigonly028.example."), Type: dns.TypeA, Class: dns.ClassANY}},
		[]dns.Record{txtRec("_acme-challenge.app.tsigonly028.example.", "tok")}), acmeDK, now)
	assertSignedRefused("acme_only bad prerequisite", mAcmeBadPrereq, acmeDK, macAcmeBadPrereq, dns.RCodeRefused)

	mAcmeOK, _ := signAt(buildUpd(secOnlyZ, nil, []dns.Record{txtRec("_acme-challenge.app.tsigonly028.example.", "tok")}), acmeDK, now)
	if rep := send(mAcmeOK, "198.51.100.5"); rep.RCode != dns.RCodeNoError || rep.tsigBytes != len(mAcmeOK) {
		t.Fatalf("acme_only valid _acme-challenge TXT = (rcode=%s, tsigBytes=%d), want NOERROR", rep.RCode, rep.tsigBytes)
	}
	if primaryConns.Load() != 3 {
		t.Fatalf("expected 3 upstream dials after valid acme_only forward, got %d", primaryConns.Load())
	}

	// 5c. Granular rules key (only www.tsigonly028.example. A) refuses api A, www TXT, DeleteAll,
	// and forbidden prerequisites (wrong name, wrong type, ANY ANY, NONE ANY); allows www A + matching prereq.
	apiARec := dns.Record{Name: mustNameF15(t, "api.tsigonly028.example."), Type: dns.TypeA, Class: dns.ClassIN, TTL: 60, Data: []byte{192, 0, 2, 11}}
	mRuleName, macRuleName := signAt(buildUpd(secOnlyZ, nil, []dns.Record{apiARec}), rulesDK, now)
	assertSignedRefused("rules wrong name", mRuleName, rulesDK, macRuleName, dns.RCodeRefused)
	mRuleType, macRuleType := signAt(buildUpd(secOnlyZ, nil, []dns.Record{txtRec("www.tsigonly028.example.", "x")}), rulesDK, now)
	assertSignedRefused("rules wrong type", mRuleType, rulesDK, macRuleType, dns.RCodeRefused)
	delAllRec := dns.Record{Name: mustNameF15(t, "www.tsigonly028.example."), Type: dns.TypeANY, Class: dns.ClassANY}
	mRuleDelAll, macRuleDelAll := signAt(buildUpd(secOnlyZ, nil, []dns.Record{delAllRec}), rulesDK, now)
	assertSignedRefused("rules DeleteAll", mRuleDelAll, rulesDK, macRuleDelAll, dns.RCodeRefused)

	ruleForbiddenPrereqs := []struct {
		label string
		rec   dns.Record
	}{
		{"prereq wrong name (ANY A)", dns.Record{Name: mustNameF15(t, "secret.tsigonly028.example."), Type: dns.TypeA, Class: dns.ClassANY}},
		{"prereq wrong name (ANY TXT)", dns.Record{Name: mustNameF15(t, "secret.tsigonly028.example."), Type: dns.TypeTXT, Class: dns.ClassANY}},
		{"prereq wrong name (IN TXT)", dns.Record{Name: mustNameF15(t, "secret.tsigonly028.example."), Type: dns.TypeTXT, Class: dns.ClassIN, Data: []byte{5, 'g', 'u', 'e', 's', 's'}}},
		{"prereq wrong type on allowed name (ANY TXT)", dns.Record{Name: mustNameF15(t, "www.tsigonly028.example."), Type: dns.TypeTXT, Class: dns.ClassANY}},
		{"prereq ANY ANY on forbidden name", dns.Record{Name: mustNameF15(t, "secret.tsigonly028.example."), Type: dns.TypeANY, Class: dns.ClassANY}},
		{"prereq NONE ANY on forbidden name", dns.Record{Name: mustNameF15(t, "secret.tsigonly028.example."), Type: dns.TypeANY, Class: dns.ClassNONE}},
		{"prereq ANY ANY on allowed name", dns.Record{Name: mustNameF15(t, "www.tsigonly028.example."), Type: dns.TypeANY, Class: dns.ClassANY}},
		{"prereq NONE ANY on allowed name", dns.Record{Name: mustNameF15(t, "www.tsigonly028.example."), Type: dns.TypeANY, Class: dns.ClassNONE}},
	}
	for _, tc := range ruleForbiddenPrereqs {
		mBadPrereq, macBadPrereq := signAt(buildUpd(secOnlyZ, []dns.Record{tc.rec}, []dns.Record{wwwARec("tsigonly028.example.")}), rulesDK, now)
		assertSignedRefused("rules "+tc.label, mBadPrereq, rulesDK, macBadPrereq, dns.RCodeRefused)
	}

	allowedRulePrereq := dns.Record{Name: mustNameF15(t, "www.tsigonly028.example."), Type: dns.TypeA, Class: dns.ClassANY}
	mRuleOK, _ := signAt(buildUpd(secOnlyZ, []dns.Record{allowedRulePrereq}, []dns.Record{wwwARec("tsigonly028.example.")}), rulesDK, now)
	if rep := send(mRuleOK, "198.51.100.5"); rep.RCode != dns.RCodeNoError {
		t.Fatalf("rules valid www A with allowed prereq = %s, want NOERROR", rep.RCode)
	}
	if primaryConns.Load() != 4 {
		t.Fatalf("expected 4 upstream dials after valid rules forward, got %d", primaryConns.Load())
	}

	// 5d. Out-of-zone record -> TSIG-signed NOTZONE without dialing Primary.
	outOfZoneRec := dns.Record{Name: mustNameF15(t, "evil.other028.example."), Type: dns.TypeA, Class: dns.ClassIN, TTL: 60, Data: []byte{192, 0, 2, 99}}
	mNotZone, macNotZone := signAt(buildUpd(secOnlyZ, nil, []dns.Record{outOfZoneRec}), validDK, now)
	assertSignedRefused("out-of-zone record", mNotZone, validDK, macNotZone, dns.RCodeNotZone)

	// 5e. Replay protection on locally verified forwarded key -> NOTAUTH (BADTIME), no second dial.
	mReplay, _ := signAt(buildUpd(secOnlyZ, nil, []dns.Record{wwwARec("tsigonly028.example.")}), validDK, now)
	if rep := send(mReplay, "198.51.100.5"); rep.RCode != dns.RCodeNoError {
		t.Fatalf("valid key first send = %s, want NOERROR", rep.RCode)
	}
	if rep := send(mReplay, "198.51.100.5"); rep.RCode != dns.RCodeNotAuth {
		t.Fatalf("valid key replay = %s, want NOTAUTH", rep.RCode)
	}
	if primaryConns.Load() != 5 {
		t.Fatalf("expected 5 upstream dials after replay rejection, got %d", primaryConns.Load())
	}

	// 5f. Defense-in-depth account authorization (Auth: authMgr): Editor works, Viewer/inactive refused!
	mEdOK, _ := signAt(buildUpd(secOnlyZ, nil, []dns.Record{wwwARec("tsigonly028.example.")}), editorDK, now)
	if rep := send(mEdOK, "198.51.100.5"); rep.RCode != dns.RCodeNoError {
		t.Fatalf("editor key while Editor = %s, want NOERROR", rep.RCode)
	}
	if primaryConns.Load() != 6 {
		t.Fatalf("expected 6 upstream dials after editor forward, got %d", primaryConns.Load())
	}
	edPerm, err = authMgr.SetPermission(ctx, op, "editor", secOnlyZ, auth.Viewer, edPerm.Version)
	if err != nil {
		t.Fatalf("downgrade editor: %v", err)
	}
	mEdViewer, macEdViewer := signAt(buildUpd(secOnlyZ, nil, []dns.Record{wwwARec("tsigonly028.example.")}), editorDK, now)
	assertSignedRefused("editor downgraded to Viewer", mEdViewer, editorDK, macEdViewer, dns.RCodeRefused)

	if _, err := authMgr.SetPermission(ctx, op, "editor", secOnlyZ, auth.Editor, edPerm.Version); err != nil {
		t.Fatalf("re-grant editor: %v", err)
	}
	inactive := false
	if _, err := authMgr.UpdateAccount(ctx, op, "editor", edAcc.Version, auth.AccountChange{Active: &inactive}); err != nil {
		t.Fatalf("deactivate editor: %v", err)
	}
	mEdInactive, macEdInactive := signAt(buildUpd(secOnlyZ, nil, []dns.Record{wwwARec("tsigonly028.example.")}), editorDK, now)
	assertSignedRefused("deactivated editor account", mEdInactive, editorDK, macEdInactive, dns.RCodeRefused)

	// 5g. Deleted live key ID (still in cache before refresh) -> TSIG-signed REFUSED without dialing Primary.
	deletedIDDK := mkDK("delid.tsigonly028.example.", 0x1b)
	keyStore.inner[deletedIDDK.Name()] = TSIGKey{Key: deletedIDDK, Zone: secOnlyZ, Account: "admin", ID: "missing-in-store"}
	mDelID, macDelID := signAt(buildUpd(secOnlyZ, nil, []dns.Record{wwwARec("tsigonly028.example.")}), deletedIDDK, now)
	assertSignedRefused("deleted key ID in store", mDelID, deletedIDDK, macDelID, dns.RCodeRefused)

	// --- 6. secondary_catalog refuses DNS UPDATE while catalog members inherit update_forwarding ---
	catInfo, ok := st.ZoneInfo(store.ZoneKey(catZ))
	if !ok {
		t.Fatal("missing secondary_catalog ZoneInfo")
	}
	catSets, err := store.BuildCatalogRRsets(catZ, []store.CatalogMember{{UniqueID: "m1", Zone: "mem028.example"}}, "", "", "")
	if err != nil {
		t.Fatalf("BuildCatalogRRsets: %v", err)
	}
	tm.reconcileCatalog(ctx, catZ, catInfo, catSets)

	if tm.IsSecondaryZone(catZ) {
		t.Fatal("IsSecondaryZone(secondary_catalog) = true, want false")
	}
	if !tm.IsSecondaryZone(memZ) {
		t.Fatal("IsSecondaryZone(catalog member secondary) = false, want true")
	}

	connsBeforeCat := primaryConns.Load()
	// Unsigned UPDATE against secondary_catalog -> REFUSED (handled by Responder, never forwarded).
	catUnsigned := buildUpd(catZ, nil, []dns.Record{txtRec("v.cat028.example.", "x")})
	if rep := send(catUnsigned, "127.0.0.1"); rep.RCode != dns.RCodeRefused {
		t.Fatalf("unsigned UPDATE to secondary_catalog = %s, want REFUSED", rep.RCode)
	}
	// Signed UPDATE with valid local TSIG against secondary_catalog -> NOTAUTH (not hosted for UPDATE, never forwarded).
	catSigned, _ := signAt(buildUpd(catZ, nil, []dns.Record{txtRec("v.cat028.example.", "x")}), catDK, now)
	if rep := send(catSigned, "127.0.0.1"); rep.RCode != dns.RCodeNotAuth {
		t.Fatalf("signed UPDATE to secondary_catalog = %s, want NOTAUTH", rep.RCode)
	}
	// Direct ForwardUpdate call against secondary_catalog -> NOTAUTH.
	var directAns answer
	directAns.buf = make([]byte, 4096)
	if err := directAns.query.Unpack(catUnsigned); err != nil {
		t.Fatal(err)
	}
	if rep := tm.ForwardUpdate(ctx, &directAns, Query{Message: catUnsigned, Source: netip.MustParseAddr("127.0.0.1"), Transport: TCP}, resp); rep.RCode != dns.RCodeNotAuth {
		t.Fatalf("direct ForwardUpdate on secondary_catalog = %s, want NOTAUTH", rep.RCode)
	}
	if primaryConns.Load() != connsBeforeCat {
		t.Fatalf("secondary_catalog UPDATE unexpectedly dialed Primary: before=%d after=%d", connsBeforeCat, primaryConns.Load())
	}

	// Catalog-provisioned secondary member inherits update_forwarding and forwards normally!
	memUpd := buildUpd(memZ, nil, []dns.Record{wwwARec("mem028.example.")})
	if rep := send(memUpd, "127.0.0.1"); rep.RCode != dns.RCodeNoError {
		t.Fatalf("catalog member secondary forwarded UPDATE = %s, want NOERROR", rep.RCode)
	}
	if primaryConns.Load() != connsBeforeCat+1 {
		t.Fatalf("expected catalog member UPDATE to dial Primary once: before=%d after=%d", connsBeforeCat, primaryConns.Load())
	}
}
