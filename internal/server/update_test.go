package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// testTSIGClient signs DNS requests and verifies server TSIG answers per RFC 8945.
type testTSIGClient struct {
	name      dns.Name
	algorithm dns.TSIGAlgorithm
	secret    []byte
	fudge     uint16
	cut       int // bytes truncated from the MAC
}

func newTSIGClient(t testing.TB, keyName string, alg dns.TSIGAlgorithm) (testTSIGClient, *dns.TSIGKey) {
	t.Helper()
	secret := make([]byte, alg.Size())
	_, err := rand.Read(secret)
	must(t, err)
	kn := name(t, keyName)
	k, err := dns.NewTSIGKey(kn, alg, secret)
	must(t, err)
	return testTSIGClient{name: kn, algorithm: alg, secret: secret, fudge: 300}, k
}

func (c testTSIGClient) hashFunc() func() hash.Hash {
	if c.algorithm == dns.TSIGHMACSHA512 {
		return sha512.New
	}
	return sha256.New
}

func (c testTSIGClient) algName() dns.Name {
	n, err := dns.ParseName(c.algorithm.String())
	if err != nil {
		panic(err)
	}
	return n
}

func (c testTSIGClient) computeMAC(reqMAC, msg []byte, id uint16, at uint64, fudge, errCode uint16, other []byte) []byte {
	h := hmac.New(c.hashFunc(), c.secret)
	if len(reqMAC) > 0 {
		h.Write(binary.BigEndian.AppendUint16(nil, uint16(len(reqMAC)&0xffff)))
		h.Write(reqMAC)
	}
	// Message header with original ID and additional count already excluding TSIG.
	var hdr [12]byte
	copy(hdr[:], msg[:12])
	binary.BigEndian.PutUint16(hdr[:2], id)
	h.Write(hdr[:])
	h.Write(msg[12:])

	// TSIG variables (RFC 8945, section 4.3.3).
	var vars []byte
	vars = c.name.Lower().AppendWire(vars)
	vars = binary.BigEndian.AppendUint16(vars, uint16(dns.ClassANY))
	vars = binary.BigEndian.AppendUint32(vars, 0)
	vars = c.algName().Lower().AppendWire(vars)
	vars = binary.BigEndian.AppendUint16(vars, uint16((at>>32)&0xffff))
	vars = binary.BigEndian.AppendUint32(vars, uint32(at&0xffffffff))
	vars = binary.BigEndian.AppendUint16(vars, fudge)
	vars = binary.BigEndian.AppendUint16(vars, errCode)
	vars = binary.BigEndian.AppendUint16(vars, uint16(len(other)&0xffff))
	vars = append(vars, other...)
	h.Write(vars)
	sum := h.Sum(nil)
	return sum[:len(sum)-c.cut]
}

// sign appends a client TSIG record to msg signed at at. Returns the signed message and request MAC.
func (c testTSIGClient) sign(t testing.TB, msg []byte, at time.Time) (signed, reqMAC []byte) {
	t.Helper()
	sec := uint64(max(at.Unix(), 0))
	id := binary.BigEndian.Uint16(msg[:2])
	mac := c.computeMAC(nil, msg, id, sec, c.fudge, 0, nil)
	var data []byte
	data = c.algName().AppendWire(data)
	data = binary.BigEndian.AppendUint16(data, uint16((sec>>32)&0xffff))
	data = binary.BigEndian.AppendUint32(data, uint32(sec&0xffffffff))
	data = binary.BigEndian.AppendUint16(data, c.fudge)
	data = binary.BigEndian.AppendUint16(data, uint16(len(mac)&0xffff))
	data = append(data, mac...)
	data = binary.BigEndian.AppendUint16(data, id)
	data = binary.BigEndian.AppendUint16(data, 0) // error
	data = binary.BigEndian.AppendUint16(data, 0) // other len
	out, err := dns.AppendRecord(bytes.Clone(msg), dns.Record{
		Name: c.name, Type: dns.TypeTSIG, Class: dns.ClassANY, TTL: 0, Data: data,
	})
	must(t, err)
	return out, mac
}

type parsedAnswerTSIG struct {
	name      dns.Name
	algorithm dns.Name
	time      uint64
	fudge     uint16
	mac       []byte
	origID    uint16
	err       dns.TSIGError
	other     []byte
}

// verifyAnswer parses and verifies the TSIG record on a server response.
func (c testTSIGClient) verifyAnswer(t testing.TB, answer, reqMAC []byte, wantErr dns.TSIGError) parsedAnswerTSIG {
	t.Helper()
	var m dns.Message
	must(t, m.Unpack(answer))
	rec, off, ok := m.TSIG()
	if !ok {
		t.Fatalf("answer has no TSIG record (rcode=%s)", m.Header.RCode)
	}
	if rec.Class != dns.ClassANY || rec.TTL != 0 {
		t.Fatalf("answer TSIG class=%s ttl=%d", rec.Class, rec.TTL)
	}
	// Parse TSIG RDATA.
	data := rec.Data
	alg, ok := dns.DataTarget(dns.TypePTR, data)
	if !ok {
		t.Fatalf("bad TSIG algorithm name in answer")
	}
	data = data[alg.Len():]
	if len(data) < 16 {
		t.Fatalf("short TSIG answer RDATA: %d", len(data))
	}
	pt := parsedAnswerTSIG{
		name:      rec.Name,
		algorithm: alg,
		time:      uint64(binary.BigEndian.Uint16(data))<<32 | uint64(binary.BigEndian.Uint32(data[2:])),
		fudge:     binary.BigEndian.Uint16(data[6:]),
	}
	macLen := int(binary.BigEndian.Uint16(data[8:]))
	pt.mac = data[10 : 10+macLen]
	rest := data[10+macLen:]
	pt.origID = binary.BigEndian.Uint16(rest)
	pt.err = dns.TSIGError(binary.BigEndian.Uint16(rest[2:]))
	otherLen := int(binary.BigEndian.Uint16(rest[4:]))
	pt.other = rest[6 : 6+otherLen]

	if pt.err != wantErr {
		t.Fatalf("answer TSIG error = %d, want %d (rcode=%s)", pt.err, wantErr, m.Header.RCode)
	}
	if wantErr == dns.TSIGBadKey || wantErr == dns.TSIGBadSig {
		if len(pt.mac) != 0 {
			t.Fatalf("unsigned TSIG error %d unexpectedly has MAC of %d bytes", wantErr, len(pt.mac))
		}
		return pt
	}
	if len(pt.mac) != len(reqMAC) {
		t.Fatalf("answer MAC length = %d, want %d", len(pt.mac), len(reqMAC))
	}
	unsigned := bytes.Clone(answer[:off])
	binary.BigEndian.PutUint16(unsigned[10:], binary.BigEndian.Uint16(unsigned[10:])-1)
	wantMAC := c.computeMAC(reqMAC, unsigned, pt.origID, pt.time, pt.fudge, uint16(pt.err), pt.other)
	if !hmac.Equal(pt.mac, wantMAC) {
		t.Fatalf("answer TSIG MAC verification failed")
	}
	return pt
}

// staticKeys is an in-memory TSIGKeys implementation for tests.
type staticKeys struct {
	mu   sync.RWMutex
	keys map[dns.Name]TSIGKey
}

func newStaticKeys(keys ...TSIGKey) *staticKeys {
	sk := &staticKeys{keys: make(map[dns.Name]TSIGKey)}
	for _, k := range keys {
		sk.add(k)
	}
	return sk
}

func (s *staticKeys) add(k TSIGKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys[k.Key.Name()] = k
}

func (s *staticKeys) LookupTSIGKey(n dns.Name) (TSIGKey, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	k, ok := s.keys[n]
	return k, ok
}

// buildUpdate builds a raw DNS UPDATE wire message.
func buildUpdate(t testing.TB, id uint16, zone string, ztype dns.Type, zclass dns.Class, edns *dns.EDNS, prereqs, updates []dns.Record) []byte {
	t.Helper()
	var b dns.Builder
	b.Reset(make([]byte, dns.MaxMessageLen), dns.Header{ID: id, Opcode: dns.OpcodeUpdate})
	if zone != "" {
		must(t, b.AddQuestion(dns.Question{Name: name(t, zone), Type: ztype, Class: zclass}))
	}
	if edns != nil {
		must(t, b.SetEDNS(*edns))
	}
	for _, r := range prereqs {
		must(t, b.AddRecord(dns.SectionAnswer, r))
	}
	for _, r := range updates {
		must(t, b.AddRecord(dns.SectionAuthority, r))
	}
	msg, err := b.Finish()
	must(t, err)
	return msg
}

func mustParseData(t testing.TB, typ dns.Type, text, origin string) []byte {
	t.Helper()
	d, err := dns.ParseData(typ, text, name(t, origin))
	must(t, err)
	return d
}

// TestQueryWithTSIG verifies RFC 8945 verification, signing, truncation and error handling on QUERY.
func TestQueryWithTSIG(t *testing.T) {
	baseTime := time.Unix(1_800_000_000, 0).UTC()
	now := baseTime

	c256, k256 := newTSIGClient(t, "k256.example", dns.TSIGHMACSHA256)
	c512, k512 := newTSIGClient(t, "k512.example", dns.TSIGHMACSHA512)
	c512Trunc := c512
	c512Trunc.cut = 32 // 256-bit truncated MAC
	cExp, kExp := newTSIGClient(t, "expired.example", dns.TSIGHMACSHA256)

	keys := newStaticKeys(
		TSIGKey{Key: k256, Zone: name(t, "example"), Account: "admin"},
		TSIGKey{Key: k512, Zone: name(t, "example"), Account: "admin"},
		TSIGKey{Key: kExp, Zone: name(t, "example"), Account: "admin", Expires: baseTime}, // already expired
	)
	r := NewResponderWithOptions(ResponderOptions{
		Source: testZones(t),
		Logger: &logs{},
		Keys:   keys,
		Now:    func() time.Time { return now },
	})

	// 1. Valid signed queries with SHA-256, SHA-512, and truncated SHA-512 over UDP and TCP.
	for _, tt := range []struct {
		label     string
		client    testTSIGClient
		qname     string
		qtype     dns.Type
		edns      *dns.EDNS
		transport Transport
		wantCode  dns.RCode
		wantTC    bool
	}{
		{"sha256 NOERROR UDP", c256, "www.example", dns.TypeA, &dns.EDNS{UDPSize: 1232}, UDP, dns.RCodeNoError, false},
		{"sha512 NOERROR TCP", c512, "www.example", dns.TypeA, nil, TCP, dns.RCodeNoError, false},
		{"sha512-256 truncated MAC NXDOMAIN", c512Trunc, "missing.www.example", dns.TypeA, nil, UDP, dns.RCodeNXDomain, false},
		{"signed REFUSED other zone", c256, "www.other.test", dns.TypeA, nil, UDP, dns.RCodeRefused, false},
		{"signed BADVERS", c256, "www.example", dns.TypeA, &dns.EDNS{Version: 1}, UDP, dns.RCodeBadVers, false},
		{"signed TC when records overflow UDP 512", c256, "many.example", dns.TypeA, nil, UDP, dns.RCodeNoError, true},
	} {
		t.Run(tt.label, func(t *testing.T) {
			now = now.Add(time.Second)
			q := ask(tt.qname, tt.qtype)
			q.edns = tt.edns
			signed, reqMAC := tt.client.sign(t, q.pack(t), now)
			reply := respond(t, r, signed, tt.transport)
			if reply.RCode != tt.wantCode {
				t.Fatalf("RCode = %s, want %s", reply.RCode, tt.wantCode)
			}
			var got dns.Message
			must(t, got.Unpack(reply.Message))
			if got.Header.Truncated != tt.wantTC {
				t.Fatalf("TC = %v, want %v", got.Header.Truncated, tt.wantTC)
			}
			tt.client.verifyAnswer(t, reply.Message, reqMAC, 0)
			if reply.tsigBytes != len(signed) {
				t.Errorf("tsigBytes = %d, want %d", reply.tsigBytes, len(signed))
			}
		})
	}

	// 2. TSIG errors: unknown key, wrong secret (BADSIG), expired key (BADKEY), clock skew (BADTIME), malformed TSIG (FORMERR).
	t.Run("TSIG errors on QUERY", func(t *testing.T) {
		now = now.Add(time.Second)
		plain := ask("www.example", dns.TypeA).pack(t)

		// Unknown key -> NOTAUTH + BADKEY.
		cUnknown, _ := newTSIGClient(t, "unknown.example", dns.TSIGHMACSHA256)
		req, reqMAC := cUnknown.sign(t, plain, now)
		reply := respond(t, r, req, UDP)
		if reply.RCode != dns.RCodeNotAuth {
			t.Fatalf("unknown key: %s, want NOTAUTH", reply.RCode)
		}
		cUnknown.verifyAnswer(t, reply.Message, reqMAC, dns.TSIGBadKey)

		// Expired key -> NOTAUTH + BADKEY.
		req, reqMAC = cExp.sign(t, plain, now)
		reply = respond(t, r, req, UDP)
		if reply.RCode != dns.RCodeNotAuth {
			t.Fatalf("expired key: %s, want NOTAUTH", reply.RCode)
		}
		cExp.verifyAnswer(t, reply.Message, reqMAC, dns.TSIGBadKey)

		// Wrong secret -> NOTAUTH + BADSIG.
		cBadSig := c256
		cBadSig.secret = bytes.Repeat([]byte{0x99}, 32)
		req, reqMAC = cBadSig.sign(t, plain, now)
		reply = respond(t, r, req, UDP)
		if reply.RCode != dns.RCodeNotAuth {
			t.Fatalf("wrong secret: %s, want NOTAUTH", reply.RCode)
		}
		cBadSig.verifyAnswer(t, reply.Message, reqMAC, dns.TSIGBadSig)

		// Clock skew > 300 s -> NOTAUTH + BADTIME (signed, carrying server time).
		req, reqMAC = c256.sign(t, plain, now.Add(301*time.Second))
		reply = respond(t, r, req, UDP)
		if reply.RCode != dns.RCodeNotAuth {
			t.Fatalf("clock skew: %s, want NOTAUTH", reply.RCode)
		}
		pt := c256.verifyAnswer(t, reply.Message, reqMAC, dns.TSIGBadTime)
		if len(pt.other) != 6 {
			t.Fatalf("BADTIME other length = %d, want 6", len(pt.other))
		}

		// Malformed TSIG (illegal truncated MAC with known key) -> FORMERR without TSIG.
		cTooShort := c256
		cTooShort.cut = 28 // only 4 bytes left < 16 minimum
		req, _ = cTooShort.sign(t, plain, now)
		reply = respond(t, r, req, UDP)
		if reply.RCode != dns.RCodeFormErr {
			t.Fatalf("short MAC: %s, want FORMERR", reply.RCode)
		}
		var got dns.Message
		must(t, got.Unpack(reply.Message))
		if got.HasTSIG() {
			t.Error("FORMERR unexpectedly has TSIG")
		}
	})

	// 3. Near-255-byte names on a 512-byte UDP limit: Question is omitted so signed TC answer fits.
	t.Run("near-255B names on 512B UDP", func(t *testing.T) {
		now = now.Add(time.Second)
		lbl := strings.Repeat("a", 63)
		longKeyName := lbl + "." + lbl + "." + lbl + "." + strings.Repeat("b", 53) + ".example"
		cLong, kLong := newTSIGClient(t, longKeyName, dns.TSIGHMACSHA512)
		keys.add(TSIGKey{Key: kLong, Zone: name(t, "example"), Account: "admin"})

		longQName := strings.Repeat("q", 63) + "." + strings.Repeat("r", 63) + "." + strings.Repeat("s", 63) + "." + strings.Repeat("t", 50) + ".example"
		req, reqMAC := cLong.sign(t, ask(longQName, dns.TypeA).pack(t), now)
		reply := respond(t, r, req, UDP)
		if len(reply.Message) > dns.MinUDPSize {
			t.Fatalf("UDP response %d bytes > %d", len(reply.Message), dns.MinUDPSize)
		}
		var got dns.Message
		must(t, got.Unpack(reply.Message))
		if !got.Header.Truncated || got.HasQuestion || !got.HasTSIG() {
			t.Fatalf("unexpected response: TC=%v HasQuestion=%v HasTSIG=%v", got.Header.Truncated, got.HasQuestion, got.HasTSIG())
		}
		cLong.verifyAnswer(t, reply.Message, reqMAC, 0)

		// Also verify UDP rate-limiter truncateReply preserves TSIG on a signed answer.
		normalReq, normalMAC := c256.sign(t, ask("www.example", dns.TypeA).pack(t), now.Add(time.Second))
		now = now.Add(time.Second)
		normalReply := respond(t, r, normalReq, UDP)
		trunc := truncateReply(make([]byte, MaxUDPSize), &normalReply)
		if trunc == nil {
			t.Fatal("truncateReply returned nil")
		}
		var tm dns.Message
		must(t, tm.Unpack(trunc))
		if !tm.Header.Truncated || tm.Len(dns.SectionAnswer) != 0 || !tm.HasTSIG() {
			t.Fatalf("truncateReply: TC=%v answers=%d HasTSIG=%v", tm.Header.Truncated, tm.Len(dns.SectionAnswer), tm.HasTSIG())
		}
		c256.verifyAnswer(t, trunc, normalMAC, 0)

		// TruncateReply with near-255B names on 512B buffer omits Question and keeps signed TSIG.
		truncLong := truncateReply(make([]byte, dns.MinUDPSize), &reply)
		if truncLong == nil || len(truncLong) > dns.MinUDPSize {
			t.Fatalf("truncateReply long: len=%d", len(truncLong))
		}
		cLong.verifyAnswer(t, truncLong, reqMAC, 0)

		// Extreme case: BADKEY with ~255B key name + ~255B unknown algorithm name on 512B UDP.
		// Even Header + TSIG exceeds 512 B: responder must drop TSIG and set TC without panicking.
		var bigAlg []byte
		bigAlg = name(t, longKeyName).AppendWire(bigAlg)
		sec := uint64(max(now.Unix(), 0))
		bigAlg = binary.BigEndian.AppendUint16(bigAlg, uint16((sec>>32)&0xffff))
		bigAlg = binary.BigEndian.AppendUint32(bigAlg, uint32(sec&0xffffffff))
		bigAlg = binary.BigEndian.AppendUint16(bigAlg, 300)
		bigAlg = binary.BigEndian.AppendUint16(bigAlg, 0) // mac len
		bigAlg = binary.BigEndian.AppendUint16(bigAlg, 0x1234)
		bigAlg = binary.BigEndian.AppendUint16(bigAlg, 0)
		bigAlg = binary.BigEndian.AppendUint16(bigAlg, 0)
		bigReq, err := dns.AppendRecord(ask("www.example", dns.TypeA).pack(t), dns.Record{
			Name: name(t, longKeyName), Type: dns.TypeTSIG, Class: dns.ClassANY, Data: bigAlg,
		})
		must(t, err)
		bigReply := respond(t, r, bigReq, UDP)
		if bigReply.RCode != dns.RCodeNotAuth || len(bigReply.Message) > dns.MinUDPSize {
			t.Fatalf("extreme BADKEY: rcode=%s len=%d", bigReply.RCode, len(bigReply.Message))
		}
		var bg dns.Message
		must(t, bg.Unpack(bigReply.Message))
		if !bg.Header.Truncated || bg.HasTSIG() {
			t.Fatalf("extreme BADKEY: TC=%v HasTSIG=%v", bg.Header.Truncated, bg.HasTSIG())
		}
	})
}

// TestReplayProtection tests exact duplicates, post-restart rejection, out-of-order legitimate requests,
// per-second/per-key/global eviction bounds, and concurrent races.
func TestReplayProtection(t *testing.T) {
	started := time.Unix(1_800_000_000, 0).UTC()
	now := started.Add(10 * time.Second)
	c, k := newTSIGClient(t, "k.example", dns.TSIGHMACSHA256)
	keys := newStaticKeys(TSIGKey{Key: k, Zone: name(t, "example"), Account: "admin"})
	r := NewResponderWithOptions(ResponderOptions{
		Source: testZones(t),
		Logger: &logs{},
		Keys:   keys,
		Now:    func() time.Time { return now },
	})
	r.replay.reset(started)

	// 1. Pre-restart timestamp (even within 300 s of now) is refused with BADTIME.
	preRestart, preMAC := c.sign(t, ask("www.example", dns.TypeA).pack(t), started.Add(-time.Second))
	reply := respond(t, r, preRestart, UDP)
	if reply.RCode != dns.RCodeNotAuth {
		t.Fatalf("pre-restart: %s, want NOTAUTH", reply.RCode)
	}
	c.verifyAnswer(t, reply.Message, preMAC, dns.TSIGBadTime)

	// 2. Out-of-order legitimate requests with same key within 300 s: T+10 then T+8 -> both accepted!
	msgNewer, macNewer := c.sign(t, ask("www.example", dns.TypeA).pack(t), started.Add(10*time.Second))
	msgOlder, macOlder := c.sign(t, ask("mail.example", dns.TypeMX).pack(t), started.Add(8*time.Second))

	rep1 := respond(t, r, msgNewer, UDP)
	if rep1.RCode != dns.RCodeNoError {
		t.Fatalf("newer: %s", rep1.RCode)
	}
	c.verifyAnswer(t, rep1.Message, macNewer, 0)

	rep2 := respond(t, r, msgOlder, UDP)
	if rep2.RCode != dns.RCodeNoError {
		t.Fatalf("out-of-order older: %s", rep2.RCode)
	}
	c.verifyAnswer(t, rep2.Message, macOlder, 0)

	// 3. Replaying either one is refused with BADTIME (even with a mutated DNS ID!).
	for _, dup := range [][]byte{msgNewer, msgOlder} {
		replayed := bytes.Clone(dup)
		replayed[0] ^= 0xff // forwarder changed ID; digest stays the same
		rep := respond(t, r, replayed, UDP)
		if rep.RCode != dns.RCodeNotAuth {
			t.Fatalf("replay: %s, want NOTAUTH", rep.RCode)
		}
		var rm dns.Message
		must(t, rm.Unpack(rep.Message))
		if !rm.HasTSIG() {
			t.Fatal("replay response missing TSIG")
		}
	}

	// 4. Unit tests for replayTracker bounds: per-second cap, per-key cap (floor advance), global key eviction.
	t.Run("tracker bounds and eviction", func(t *testing.T) {
		tr := newReplayTracker(started)
		tr.maxPerSecond = 2
		tr.maxPerKey = 3
		tr.maxKeys = 2
		k1 := name(t, "k1.example")
		k2 := name(t, "k2.example")
		k3 := name(t, "k3.example")
		mk := func(kn dns.Name, sec int64, b byte) dns.TSIGStamp {
			var d [sha512.Size]byte
			d[0] = b
			return dns.TSIGStamp{Key: kn, Time: time.Unix(sec, 0).UTC(), Digest: d}
		}
		t0 := started.Unix()
		cur := started.Add(10 * time.Second)

		// Per-second cap = 2.
		if !tr.accept(mk(k1, t0+1, 1), cur) || !tr.accept(mk(k1, t0+1, 2), cur) {
			t.Fatal("first two digests in second should pass")
		}
		if tr.accept(mk(k1, t0+1, 3), cur) {
			t.Fatal("3rd digest in same second should be rejected")
		}
		// Next second succeeds (total = 3 == maxPerKey).
		if !tr.accept(mk(k1, t0+2, 4), cur) {
			t.Fatal("digest in t0+2 should pass")
		}
		// Another digest at t0+1 (<= oldest) while full is rejected.
		if tr.accept(mk(k1, t0+1, 5), cur) {
			t.Fatal("digest at oldest second when full should be rejected")
		}
		// Digest at t0+3 evicts t0+1 and sets floor = t0+1.
		if !tr.accept(mk(k1, t0+3, 6), cur) {
			t.Fatal("digest at t0+3 should evict t0+1 and pass")
		}
		// Replay of evicted t0+1 is still rejected via floor!
		if tr.accept(mk(k1, t0+1, 1), cur) {
			t.Fatal("replayed evicted digest must be rejected")
		}

		// Global key cap = 2: add k2 at t0+5, then k3 at t0+6 evicts k1 (latest t0+3) and sets globalFloor = t0+3.
		if !tr.accept(mk(k2, t0+5, 7), cur) {
			t.Fatal("k2 should pass")
		}
		if !tr.accept(mk(k3, t0+6, 8), cur) {
			t.Fatal("k3 should evict k1 and pass")
		}
		// k1 at t0+3 (<= globalFloor) is rejected!
		if tr.accept(mk(k1, t0+3, 9), cur) {
			t.Fatal("evicted key <= globalFloor must be rejected")
		}
		// k1 at t0+7 (> globalFloor) is accepted again.
		if !tr.accept(mk(k1, t0+7, 10), cur) {
			t.Fatal("key > globalFloor should be accepted")
		}

		// After > 300 s, expired keys are purged cleanly without advancing globalFloor.
		later := cur.Add(dns.TSIGTolerance + 10*time.Second)
		if !tr.accept(mk(name(t, "k4.example"), later.Unix(), 11), later) {
			t.Fatal("new key after expiry purge should pass")
		}
	})

	// 5. Concurrent replay race: N goroutines submit identical stamp -> exactly 1 accepted.
	t.Run("concurrent identical stamps", func(t *testing.T) {
		tr := newReplayTracker(started)
		stamp := dns.TSIGStamp{Key: name(t, "race.example"), Time: started.Add(5 * time.Second)}
		stamp.Digest[0] = 0xab
		var accepted atomic.Int32
		var wg sync.WaitGroup
		for range 32 {
			wg.Go(func() {
				if tr.accept(stamp, started.Add(5*time.Second)) {
					accepted.Add(1)
				}
			})
		}
		wg.Wait()
		if got := accepted.Load(); got != 1 {
			t.Fatalf("accepted = %d, want exactly 1", got)
		}
	})
}

// updateEnv sets up a real store.Store, real auth.Manager, Responder and helper accounts/keys.
type updateEnv struct {
	t      *testing.T
	store  *store.Store
	auth   *auth.Manager
	keys   *staticKeys
	resp   *Responder
	nowSec atomic.Int64
	source atomic.Pointer[dns.Zones]
	useSrc atomic.Bool // when true, Responder reads e.source (allows simulating waiting/nil Zones)
}

func (e *updateEnv) now() time.Time { return time.Unix(e.nowSec.Load(), 0).UTC() }

func (e *updateEnv) tick() time.Time { return time.Unix(e.nowSec.Add(1), 0).UTC() }

func newUpdateEnv(t *testing.T) *updateEnv {
	t.Helper()
	st, err := store.Open(t.Context(), t.TempDir())
	must(t, err)
	t.Cleanup(func() { _ = st.Close() })

	am := auth.New(st, auth.Options{
		Hash: func(password, salt []byte) []byte {
			sum := sha256.Sum256(append(append([]byte(nil), password...), salt...))
			return sum[:]
		},
	})
	t.Cleanup(am.Close)

	op := am.Operator()
	// Create admin, editor, viewer, and inactive accounts.
	_, err = am.CreateAccount(t.Context(), op, auth.NewAccount{Name: "admin", Password: config.NewSecret("SecretPass123!"), Administrator: true})
	must(t, err)
	_, err = am.CreateAccount(t.Context(), op, auth.NewAccount{Name: "editor", Password: config.NewSecret("SecretPass456!")})
	must(t, err)
	_, err = am.CreateAccount(t.Context(), op, auth.NewAccount{Name: "viewer", Password: config.NewSecret("SecretPass789!")})
	must(t, err)
	_, err = am.CreateAccount(t.Context(), op, auth.NewAccount{Name: "disabled", Password: config.NewSecret("SecretPass000!")})
	must(t, err)

	env := &updateEnv{
		t:     t,
		store: st,
		auth:  am,
		keys:  newStaticKeys(),
	}
	env.nowSec.Store(1_800_000_000)
	env.createZone("example", `
@ SOA ns1.example.net. admin.example.net. 1 7200 600 3600000 60
@ NS ns1.example.net.
www A 192.0.2.1
www A 192.0.2.2
www TXT "hello"
alias CNAME www
mail MX 10 www
`)
	env.createZone("other", `
@ SOA ns1.example.net. admin.example.net. 1 7200 600 3600000 60
@ NS ns1.example.net.
www A 198.51.100.1
`)

	// Grant roles.
	_, err = am.SetPermission(t.Context(), op, "editor", name(t, "example"), auth.Editor, store.Version{})
	must(t, err)
	_, err = am.SetPermission(t.Context(), op, "viewer", name(t, "example"), auth.Viewer, store.Version{})
	must(t, err)
	_, err = am.SetPermission(t.Context(), op, "disabled", name(t, "example"), auth.Editor, store.Version{})
	must(t, err)
	// Deactivate "disabled".
	acc, err := am.Account(t.Context(), op, "disabled")
	must(t, err)
	inactive := false
	_, err = am.UpdateAccount(t.Context(), op, "disabled", acc.Version, auth.AccountChange{Active: &inactive})
	must(t, err)

	src := source(func() *dns.Zones {
		if env.useSrc.Load() {
			return env.source.Load()
		}
		return st.Zones()
	})
	uh := NewUpdateHandler(st, am, &logs{})
	if su, ok := uh.(*storeUpdater); ok {
		su.now = env.now
	}
	env.resp = NewResponderWithOptions(ResponderOptions{
		Source: src,
		Logger: &logs{},
		Keys:   env.keys,
		Update: uh,
		Now:    env.now,
	})
	return env
}

func (e *updateEnv) createZone(origin, lines string) {
	e.t.Helper()
	z := name(e.t, origin)
	items := []store.EditItem{{Key: store.ZoneKey(z), Value: store.Value{Data: []byte(`{}`)}}}
	texts := map[string][]string{}
	var order []string
	for line := range strings.Lines(lines) {
		if f := strings.Fields(line); len(f) > 0 {
			k := f[0] + " " + f[1]
			if texts[k] == nil {
				order = append(order, k)
			}
			texts[k] = append(texts[k], strings.Join(f[2:], " "))
		}
	}
	for _, k := range order {
		owner, typ, _ := strings.Cut(k, " ")
		n, err := dns.ParseRelativeName(owner, z)
		must(e.t, err)
		kind, err := dns.ParseType(typ)
		must(e.t, err)
		set, err := dns.ParseRRset(n, kind, 300, texts[k], z)
		must(e.t, err)
		items = append(items, store.EditItem{
			Key:   store.RRsetKey(z, n, kind),
			Value: store.Value{RRset: &set},
		})
	}
	_, err := e.store.Commit(e.t.Context(), store.Edit{
		Author: "test", Source: store.SourceCLI, Items: items,
	})
	must(e.t, err)
}

func (e *updateEnv) addKey(keyName, zone, account string, alg dns.TSIGAlgorithm, acmeOnly bool, acmeName string) testTSIGClient {
	e.t.Helper()
	cli, k := newTSIGClient(e.t, keyName, alg)
	var an dns.Name
	if acmeName != "" {
		an = name(e.t, acmeName)
	}
	e.keys.add(TSIGKey{
		Key:      k,
		Zone:     name(e.t, zone),
		Account:  account,
		ACMEOnly: acmeOnly,
		ACMEName: an,
	})
	return cli
}

func (e *updateEnv) sendUpdate(cli testTSIGClient, transport Transport, zone string, prereqs, updates []dns.Record) (Reply, []byte) {
	e.t.Helper()
	at := e.tick()
	raw := buildUpdate(e.t, 0x5555, zone, dns.TypeSOA, dns.ClassIN, &dns.EDNS{UDPSize: 1232}, prereqs, updates)
	signed, reqMAC := cli.sign(e.t, raw, at)
	reply := respond(e.t, e.resp, signed, transport)
	return reply, reqMAC
}

// TestDNSUpdateSpecs013Table covers every row of the specs/013 table over UDP and TCP.
func TestDNSUpdateSpecs013Table(t *testing.T) {
	env := newUpdateEnv(t)
	edKey := env.addKey("ed.example", "example", "editor", dns.TSIGHMACSHA256, false, "")
	viewKey := env.addKey("vw.example", "example", "viewer", dns.TSIGHMACSHA256, false, "")
	disKey := env.addKey("dis.example", "example", "disabled", dns.TSIGHMACSHA256, false, "")
	ghostKey := env.addKey("ghost.example", "example", "nonexistent", dns.TSIGHMACSHA256, false, "")
	otherKey := env.addKey("oth.other", "other", "admin", dns.TSIGHMACSHA512, false, "")

	txt := mustParseData(t, dns.TypeTXT, `"v1"`, "example")
	ip := mustParseData(t, dns.TypeA, "192.0.2.55", "example")

	// 1. Without TSIG -> REFUSED (unsigned).
	for _, tr := range []Transport{UDP, TCP} {
		raw := buildUpdate(t, 0x1111, "example", dns.TypeSOA, dns.ClassIN, nil, nil, []dns.Record{
			{Name: name(t, "u.example"), Type: dns.TypeA, Class: dns.ClassIN, TTL: 60, Data: ip},
		})
		reply := respond(t, env.resp, raw, tr)
		if reply.RCode != dns.RCodeRefused {
			t.Fatalf("no TSIG (%s): %s, want REFUSED", tr, reply.RCode)
		}
		var m dns.Message
		must(t, m.Unpack(reply.Message))
		if m.HasTSIG() {
			t.Error("unsigned UPDATE response unexpectedly has TSIG")
		}
	}

	// 2. Invalid TSIG (unknown key, wrong secret, clock skew) -> NOTAUTH + TSIG error.
	t.Run("invalid TSIG", func(t *testing.T) {
		raw := buildUpdate(t, 0x1112, "example", dns.TypeSOA, dns.ClassIN, nil, nil, nil)
		unknown, _ := newTSIGClient(t, "nope.example", dns.TSIGHMACSHA256)
		req, mac := unknown.sign(t, raw, env.now())
		rep := respond(t, env.resp, req, UDP)
		if rep.RCode != dns.RCodeNotAuth {
			t.Fatalf("unknown: %s", rep.RCode)
		}
		unknown.verifyAnswer(t, rep.Message, mac, dns.TSIGBadKey)

		badSig := edKey
		badSig.secret = bytes.Repeat([]byte{0x11}, 32)
		req, mac = badSig.sign(t, raw, env.now())
		rep = respond(t, env.resp, req, TCP)
		if rep.RCode != dns.RCodeNotAuth {
			t.Fatalf("bad sig: %s", rep.RCode)
		}
		badSig.verifyAnswer(t, rep.Message, mac, dns.TSIGBadSig)

		req, mac = edKey.sign(t, raw, env.now().Add(-400*time.Second))
		rep = respond(t, env.resp, req, UDP)
		if rep.RCode != dns.RCodeNotAuth {
			t.Fatalf("bad time: %s", rep.RCode)
		}
		edKey.verifyAnswer(t, rep.Message, mac, dns.TSIGBadTime)
	})

	// 3. Zone not hosted (missing zone, subdomain of hosted zone, non-IN class) -> NOTAUTH.
	t.Run("zone not hosted", func(t *testing.T) {
		for _, z := range []string{"missing.test", "sub.example"} {
			rep, mac := env.sendUpdate(edKey, UDP, z, nil, nil)
			if rep.RCode != dns.RCodeNotAuth {
				t.Fatalf("zone %s: %s, want NOTAUTH", z, rep.RCode)
			}
			edKey.verifyAnswer(t, rep.Message, mac, 0)
		}
		at := env.tick()
		rawCH := buildUpdate(t, 0x1113, "example", dns.TypeSOA, dns.ClassCH, nil, nil, nil)
		signed, mac := edKey.sign(t, rawCH, at)
		rep := respond(t, env.resp, signed, UDP)
		if rep.RCode != dns.RCodeNotAuth {
			t.Fatalf("class CH: %s, want NOTAUTH", rep.RCode)
		}
		edKey.verifyAnswer(t, rep.Message, mac, 0)
	})

	// 4. Waiting for first copy (Zones() == nil) -> SERVFAIL.
	t.Run("waiting for first copy", func(t *testing.T) {
		env.source.Store(nil)
		env.useSrc.Store(true)
		defer env.useSrc.Store(false)
		rep, mac := env.sendUpdate(edKey, UDP, "example", nil, nil)
		if rep.RCode != dns.RCodeServFail {
			t.Fatalf("waiting: %s, want SERVFAIL", rep.RCode)
		}
		edKey.verifyAnswer(t, rep.Message, mac, 0)
	})

	// 5. Prescan errors: BADVERS, Zone FORMERR, NOTZONE, Update FORMERR.
	t.Run("prescan errors", func(t *testing.T) {
		at := env.tick()
		rawBV := buildUpdate(t, 0x1114, "example", dns.TypeSOA, dns.ClassIN, &dns.EDNS{Version: 1}, nil, nil)
		signed, mac := edKey.sign(t, rawBV, at)
		rep := respond(t, env.resp, signed, UDP)
		if rep.RCode != dns.RCodeBadVers {
			t.Fatalf("BADVERS: %s", rep.RCode)
		}
		edKey.verifyAnswer(t, rep.Message, mac, 0)

		at = env.tick()
		rawBadZ := buildUpdate(t, 0x1115, "example", dns.TypeA, dns.ClassIN, nil, nil, nil)
		signed, mac = edKey.sign(t, rawBadZ, at)
		rep = respond(t, env.resp, signed, UDP)
		if rep.RCode != dns.RCodeFormErr {
			t.Fatalf("bad zone type: %s", rep.RCode)
		}
		edKey.verifyAnswer(t, rep.Message, mac, 0)

		rep, mac = env.sendUpdate(edKey, UDP, "example", nil, []dns.Record{
			{Name: name(t, "www.other"), Type: dns.TypeA, Class: dns.ClassIN, TTL: 60, Data: ip},
		})
		if rep.RCode != dns.RCodeNotZone {
			t.Fatalf("NOTZONE: %s", rep.RCode)
		}
		edKey.verifyAnswer(t, rep.Message, mac, 0)

		rep, mac = env.sendUpdate(edKey, UDP, "example", []dns.Record{
			{Name: name(t, "www.example"), Type: dns.TypeA, Class: dns.ClassANY, TTL: 10},
		}, nil)
		if rep.RCode != dns.RCodeFormErr {
			t.Fatalf("prereq non-zero TTL: %s", rep.RCode)
		}
		edKey.verifyAnswer(t, rep.Message, mac, 0)
	})

	// 6. Out of key scope / lost account permissions -> REFUSED.
	t.Run("authorization and scope", func(t *testing.T) {
		addRec := []dns.Record{{Name: name(t, "new.example"), Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: txt}}
		for label, cli := range map[string]testTSIGClient{
			"other zone key":   otherKey,
			"viewer account":   viewKey,
			"disabled account": disKey,
			"deleted account":  ghostKey,
		} {
			rep, mac := env.sendUpdate(cli, UDP, "example", nil, addRec)
			if rep.RCode != dns.RCodeRefused {
				t.Fatalf("%s: %s, want REFUSED", label, rep.RCode)
			}
			cli.verifyAnswer(t, rep.Message, mac, 0)
		}
	})

	// 7. Apex SOA/NS and all 7 DNSSEC-generated types and non-editable types -> REFUSED.
	t.Run("protected apex and DNSSEC types", func(t *testing.T) {
		soaData := mustParseData(t, dns.TypeSOA, "ns1.example.net. admin.example.net. 9 7200 600 3600000 60", "example")
		nsData := mustParseData(t, dns.TypeNS, "ns2.example.net.", "example")
		cases := []struct {
			name string
			op   dns.Record
		}{
			{"add apex SOA", dns.Record{Name: name(t, "example"), Type: dns.TypeSOA, Class: dns.ClassIN, TTL: 300, Data: soaData}},
			{"delete apex SOA", dns.Record{Name: name(t, "example"), Type: dns.TypeSOA, Class: dns.ClassANY}},
			{"add sub SOA", dns.Record{Name: name(t, "sub.example"), Type: dns.TypeSOA, Class: dns.ClassIN, TTL: 300, Data: soaData}},
			{"add apex NS", dns.Record{Name: name(t, "example"), Type: dns.TypeNS, Class: dns.ClassIN, TTL: 300, Data: nsData}},
			{"delete apex NS rrset", dns.Record{Name: name(t, "example"), Type: dns.TypeNS, Class: dns.ClassANY}},
			{"delete apex NS rr", dns.Record{Name: name(t, "example"), Type: dns.TypeNS, Class: dns.ClassNONE, Data: nsData}},
			{"delete RRSIG", dns.Record{Name: name(t, "www.example"), Type: dns.TypeRRSIG, Class: dns.ClassANY}},
			{"delete NSEC", dns.Record{Name: name(t, "www.example"), Type: dns.TypeNSEC, Class: dns.ClassANY}},
			{"delete NSEC3", dns.Record{Name: name(t, "www.example"), Type: dns.TypeNSEC3, Class: dns.ClassANY}},
			{"delete DNSKEY", dns.Record{Name: name(t, "example"), Type: dns.TypeDNSKEY, Class: dns.ClassANY}},
			{"delete NSEC3PARAM", dns.Record{Name: name(t, "example"), Type: dns.TypeNSEC3PARAM, Class: dns.ClassANY}},
			{"add CDS", dns.Record{Name: name(t, "example"), Type: dns.TypeCDS, Class: dns.ClassIN, TTL: 60, Data: []byte{1, 2, 3, 4}}},
			{"delete CDS", dns.Record{Name: name(t, "example"), Type: dns.TypeCDS, Class: dns.ClassANY}},
			{"add CDNSKEY", dns.Record{Name: name(t, "example"), Type: dns.TypeCDNSKEY, Class: dns.ClassIN, TTL: 60, Data: []byte{1, 2, 3, 4}}},
			{"delete CDNSKEY", dns.Record{Name: name(t, "example"), Type: dns.TypeCDNSKEY, Class: dns.ClassANY}},
			{"add non-editable TYPE999", dns.Record{Name: name(t, "www.example"), Type: 999, Class: dns.ClassIN, TTL: 60, Data: []byte{1}}},
		}
		for _, tc := range cases {
			rep, mac := env.sendUpdate(edKey, TCP, "example", nil, []dns.Record{tc.op})
			if rep.RCode != dns.RCodeRefused {
				t.Errorf("%s: %s, want REFUSED", tc.name, rep.RCode)
			}
			edKey.verifyAnswer(t, rep.Message, mac, 0)
		}
	})

	// 8. RFC 2136 Prerequisites -> exact RCode on failure, applied on success.
	t.Run("prerequisites", func(t *testing.T) {
		addRec := []dns.Record{{Name: name(t, "p.example"), Type: dns.TypeA, Class: dns.ClassIN, TTL: 60, Data: ip}}
		for _, tc := range []struct {
			name   string
			prereq []dns.Record
			want   dns.RCode
		}{
			{"NXDOMAIN", []dns.Record{{Name: name(t, "missing.example"), Type: dns.TypeANY, Class: dns.ClassANY}}, dns.RCodeNXDomain},
			{"YXDOMAIN", []dns.Record{{Name: name(t, "www.example"), Type: dns.TypeANY, Class: dns.ClassNONE}}, dns.RCodeYXDomain},
			{"NXRRSET value-indep", []dns.Record{{Name: name(t, "www.example"), Type: dns.TypeAAAA, Class: dns.ClassANY}}, dns.RCodeNXRRSet},
			{"YXRRSET", []dns.Record{{Name: name(t, "www.example"), Type: dns.TypeA, Class: dns.ClassNONE}}, dns.RCodeYXRRSet},
			{"NXRRSET value-dep partial", []dns.Record{
				{Name: name(t, "www.example"), Type: dns.TypeA, Class: dns.ClassIN, Data: []byte{192, 0, 2, 1}},
			}, dns.RCodeNXRRSet},
		} {
			rep, mac := env.sendUpdate(edKey, UDP, "example", tc.prereq, addRec)
			if rep.RCode != tc.want {
				t.Errorf("%s: %s, want %s", tc.name, rep.RCode, tc.want)
			}
			edKey.verifyAnswer(t, rep.Message, mac, 0)
		}
		// Confirm none of the failed prerequisites wrote p.example.
		if got := show(t, respond(t, env.resp, ask("p.example", dns.TypeA).pack(t), UDP).Message); !strings.HasPrefix(got, "NXDOMAIN") {
			t.Fatalf("failed prereqs unexpectedly modified zone: %s", got)
		}

		// Passing multi-RR value-dependent + independent prerequisites -> NOERROR and visible immediately!
		rep, mac := env.sendUpdate(edKey, TCP, "example", []dns.Record{
			{Name: name(t, "www.example"), Type: dns.TypeA, Class: dns.ClassIN, Data: []byte{192, 0, 2, 2}},
			{Name: name(t, "www.example"), Type: dns.TypeA, Class: dns.ClassIN, Data: []byte{192, 0, 2, 1}},
			{Name: name(t, "p.example"), Type: dns.TypeANY, Class: dns.ClassNONE},
		}, addRec)
		if rep.RCode != dns.RCodeNoError {
			t.Fatalf("passing prereqs: %s, want NOERROR", rep.RCode)
		}
		edKey.verifyAnswer(t, rep.Message, mac, 0)
		if got := show(t, respond(t, env.resp, ask("p.example", dns.TypeA).pack(t), UDP).Message); got != "NOERROR AA | p.example. A 192.0.2.55;" {
			t.Fatalf("after commit: %s", got)
		}
	})

	// 9. Update operations: add, replace, delete RR, delete RRset, delete all (including apex preserving SOA/NS), CNAME replacement, atomic failure.
	t.Run("update operations and atomicity", func(t *testing.T) {
		// Add TXT at apex, then DeleteAll at apex -> removes TXT but preserves SOA and NS!
		rep, mac := env.sendUpdate(edKey, UDP, "example", nil, []dns.Record{
			{Name: name(t, "example"), Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: txt},
		})
		if rep.RCode != dns.RCodeNoError {
			t.Fatalf("add apex TXT: %s", rep.RCode)
		}
		edKey.verifyAnswer(t, rep.Message, mac, 0)

		rep, mac = env.sendUpdate(edKey, UDP, "example", nil, []dns.Record{
			{Name: name(t, "example"), Type: dns.TypeANY, Class: dns.ClassANY},
		})
		if rep.RCode != dns.RCodeNoError {
			t.Fatalf("delete all apex: %s", rep.RCode)
		}
		edKey.verifyAnswer(t, rep.Message, mac, 0)
		if got := show(t, respond(t, env.resp, ask("example", dns.TypeTXT).pack(t), UDP).Message); !strings.HasPrefix(got, "NOERROR AA | auth:") {
			t.Fatalf("apex TXT was not removed: %s", got)
		}
		if got := show(t, respond(t, env.resp, ask("example", dns.TypeNS).pack(t), UDP).Message); !strings.Contains(got, "NS ns1.example.net.") {
			t.Fatalf("apex NS was lost: %s", got)
		}
		if got := show(t, respond(t, env.resp, ask("example", dns.TypeSOA).pack(t), UDP).Message); !strings.Contains(got, "SOA ns1.example.net.") {
			t.Fatalf("apex SOA was lost: %s", got)
		}

		// Delete one RR from www A (leaves 192.0.2.2), then add 192.0.2.3, then replace CNAME alias.
		rep, mac = env.sendUpdate(edKey, TCP, "example", nil, []dns.Record{
			{Name: name(t, "www.example"), Type: dns.TypeA, Class: dns.ClassNONE, Data: []byte{192, 0, 2, 1}},
			{Name: name(t, "www.example"), Type: dns.TypeA, Class: dns.ClassIN, TTL: 120, Data: []byte{192, 0, 2, 3}},
			{Name: name(t, "alias.example"), Type: dns.TypeCNAME, Class: dns.ClassIN, TTL: 120, Data: mustParseData(t, dns.TypeCNAME, "p.example.", "example")},
		})
		if rep.RCode != dns.RCodeNoError {
			t.Fatalf("multi-op update: %s", rep.RCode)
		}
		edKey.verifyAnswer(t, rep.Message, mac, 0)
		gotA := show(t, respond(t, env.resp, ask("www.example", dns.TypeA).pack(t), UDP).Message)
		if gotA != "NOERROR AA | www.example. A 192.0.2.2; www.example. A 192.0.2.3;" {
			t.Fatalf("www A after update: %s", gotA)
		}

		// Atomic transition: Delete A and Add CNAME at p.example in one message -> succeeds!
		rep, mac = env.sendUpdate(edKey, TCP, "example", nil, []dns.Record{
			{Name: name(t, "p.example"), Type: dns.TypeA, Class: dns.ClassANY},
			{Name: name(t, "p.example"), Type: dns.TypeCNAME, Class: dns.ClassIN, TTL: 60, Data: mustParseData(t, dns.TypeCNAME, "www.example.", "example")},
		})
		if rep.RCode != dns.RCodeNoError {
			t.Fatalf("atomic A->CNAME: %s", rep.RCode)
		}
		edKey.verifyAnswer(t, rep.Message, mac, 0)

		// Atomic rollback: 1 valid Add + 1 invalid Add (CNAME alongside A at www) -> REFUSED, neither applied!
		rep, mac = env.sendUpdate(edKey, TCP, "example", nil, []dns.Record{
			{Name: name(t, "atomic-check.example"), Type: dns.TypeA, Class: dns.ClassIN, TTL: 60, Data: ip},
			{Name: name(t, "www.example"), Type: dns.TypeCNAME, Class: dns.ClassIN, TTL: 60, Data: mustParseData(t, dns.TypeCNAME, "p.example.", "example")},
		})
		if rep.RCode != dns.RCodeRefused {
			t.Fatalf("invalid batch: %s, want REFUSED", rep.RCode)
		}
		edKey.verifyAnswer(t, rep.Message, mac, 0)
		if got := show(t, respond(t, env.resp, ask("atomic-check.example", dns.TypeA).pack(t), UDP).Message); !strings.HasPrefix(got, "NXDOMAIN") {
			t.Fatalf("atomic rollback failed: %s", got)
		}

		// No-op update (delete non-existent RRset, or add+delete same record) -> NOERROR.
		rep, mac = env.sendUpdate(edKey, UDP, "example", nil, []dns.Record{
			{Name: name(t, "nonexistent.example"), Type: dns.TypeTXT, Class: dns.ClassANY},
			{Name: name(t, "temp.example"), Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: txt},
			{Name: name(t, "temp.example"), Type: dns.TypeTXT, Class: dns.ClassNONE, Data: txt},
		})
		if rep.RCode != dns.RCodeNoError {
			t.Fatalf("no-op update: %s", rep.RCode)
		}
		edKey.verifyAnswer(t, rep.Message, mac, 0)

		// Delete single remaining RR removes the RRset completely.
		rep, mac = env.sendUpdate(edKey, UDP, "example", nil, []dns.Record{
			{Name: name(t, "www.example"), Type: dns.TypeTXT, Class: dns.ClassNONE, Data: mustParseData(t, dns.TypeTXT, `"hello"`, "example")},
		})
		if rep.RCode != dns.RCodeNoError {
			t.Fatalf("delete last RR: %s", rep.RCode)
		}
		edKey.verifyAnswer(t, rep.Message, mac, 0)
		if got := show(t, respond(t, env.resp, ask("www.example", dns.TypeTXT).pack(t), UDP).Message); !strings.HasPrefix(got, "NOERROR AA | auth:") {
			t.Fatalf("www TXT still exists: %s", got)
		}
	})
}

// TestDNSUpdateACMERestriction enforces specs/013 ACME-only key restrictions (with and without acme_name).
func TestDNSUpdateACMERestriction(t *testing.T) {
	env := newUpdateEnv(t)
	acmeZoneKey := env.addKey("acme-zone.example", "example", "editor", dns.TSIGHMACSHA256, true, "")
	acmeSubKey := env.addKey("acme-sub.example", "example", "editor", dns.TSIGHMACSHA256, true, "app.example")

	tok1 := mustParseData(t, dns.TypeTXT, `"challenge-token-1"`, "example")
	tok2 := mustParseData(t, dns.TypeTXT, `"challenge-token-2"`, "example")
	ip := mustParseData(t, dns.TypeA, "192.0.2.10", "example")

	// Zone-wide ACME key: accepts _acme-challenge TXT anywhere in zone (case-insensitive).
	for _, n := range []string{"_acme-challenge.example", "_ACME-CHALLENGE.sub.example"} {
		rep, mac := env.sendUpdate(acmeZoneKey, UDP, "example", nil, []dns.Record{
			{Name: name(t, n), Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: tok1},
		})
		if rep.RCode != dns.RCodeNoError {
			t.Fatalf("ACME zone add %s: %s, want NOERROR", n, rep.RCode)
		}
		acmeZoneKey.verifyAnswer(t, rep.Message, mac, 0)
	}

	// Multiple TXT records at the same _acme-challenge name (domain + wildcard) coexist and delete individually.
	rep, mac := env.sendUpdate(acmeZoneKey, TCP, "example", nil, []dns.Record{
		{Name: name(t, "_acme-challenge.example"), Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: tok2},
	})
	if rep.RCode != dns.RCodeNoError {
		t.Fatalf("add second TXT: %s", rep.RCode)
	}
	acmeZoneKey.verifyAnswer(t, rep.Message, mac, 0)
	got := show(t, respond(t, env.resp, ask("_acme-challenge.example", dns.TypeTXT).pack(t), UDP).Message)
	if !strings.Contains(got, `"challenge-token-1"`) || !strings.Contains(got, `"challenge-token-2"`) {
		t.Fatalf("both ACME TXT values not present: %s", got)
	}
	// Remove only tok1, leaving tok2.
	rep, mac = env.sendUpdate(acmeZoneKey, TCP, "example", nil, []dns.Record{
		{Name: name(t, "_acme-challenge.example"), Type: dns.TypeTXT, Class: dns.ClassNONE, Data: tok1},
	})
	if rep.RCode != dns.RCodeNoError {
		t.Fatalf("delete first TXT: %s", rep.RCode)
	}
	acmeZoneKey.verifyAnswer(t, rep.Message, mac, 0)
	got = show(t, respond(t, env.resp, ask("_acme-challenge.example", dns.TypeTXT).pack(t), UDP).Message)
	if strings.Contains(got, `"challenge-token-1"`) || !strings.Contains(got, `"challenge-token-2"`) {
		t.Fatalf("after deleting tok1: %s", got)
	}

	// Zone-wide ACME key refuses any non-TXT type, DeleteAll, non-_acme-challenge name, or out-of-scope prereq.
	for _, tc := range []struct {
		label   string
		prereqs []dns.Record
		updates []dns.Record
	}{
		{"wrong label", nil, []dns.Record{{Name: name(t, "www.example"), Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: tok1}}},
		{"nested under _acme-challenge", nil, []dns.Record{{Name: name(t, "x._acme-challenge.example"), Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: tok1}}},
		{"wrong type A at _acme-challenge", nil, []dns.Record{{Name: name(t, "_acme-challenge.example"), Type: dns.TypeA, Class: dns.ClassIN, TTL: 60, Data: ip}}},
		{"delete A at _acme-challenge", nil, []dns.Record{{Name: name(t, "_acme-challenge.example"), Type: dns.TypeA, Class: dns.ClassANY}}},
		{"delete all at _acme-challenge", nil, []dns.Record{{Name: name(t, "_acme-challenge.example"), Type: dns.TypeANY, Class: dns.ClassANY}}},
		{"probe other name via prereq", []dns.Record{{Name: name(t, "www.example"), Type: dns.TypeA, Class: dns.ClassANY}}, nil},
		{"probe other type via prereq", []dns.Record{{Name: name(t, "_acme-challenge.example"), Type: dns.TypeA, Class: dns.ClassNONE}}, nil},
	} {
		rep, mac := env.sendUpdate(acmeZoneKey, UDP, "example", tc.prereqs, tc.updates)
		if rep.RCode != dns.RCodeRefused {
			t.Errorf("acmeZoneKey %s: %s, want REFUSED", tc.label, rep.RCode)
		}
		acmeZoneKey.verifyAnswer(t, rep.Message, mac, 0)
	}

	// Subdomain-restricted ACME key (acme_name = app.example): allows _acme-challenge.app.example and
	// _acme-challenge.v2.app.example, refuses _acme-challenge.example and _acme-challenge.other.example.
	for _, okName := range []string{"_acme-challenge.app.example", "_acme-challenge.v2.app.example"} {
		rep, mac := env.sendUpdate(acmeSubKey, UDP, "example", nil, []dns.Record{
			{Name: name(t, okName), Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: tok1},
		})
		if rep.RCode != dns.RCodeNoError {
			t.Errorf("acmeSubKey %s: %s, want NOERROR", okName, rep.RCode)
		}
		acmeSubKey.verifyAnswer(t, rep.Message, mac, 0)
	}
	for _, badName := range []string{"_acme-challenge.example", "_acme-challenge.other.example", "_acme-challenge.notapp.example"} {
		rep, mac := env.sendUpdate(acmeSubKey, UDP, "example", nil, []dns.Record{
			{Name: name(t, badName), Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: tok1},
		})
		if rep.RCode != dns.RCodeRefused {
			t.Errorf("acmeSubKey %s: %s, want REFUSED", badName, rep.RCode)
		}
		acmeSubKey.verifyAnswer(t, rep.Message, mac, 0)
	}
}

// hookStore wraps *store.Store to inject write-turn hooks, conflicts, and storage failures.
type hookStore struct {
	*store.Store
	beforeCommit func(ctx context.Context, e store.Edit) (store.Result, error, bool)
	writesErr    error
}

func (h *hookStore) WritesStopped() error {
	if h.writesErr != nil {
		return h.writesErr
	}
	return h.Store.WritesStopped()
}

func (h *hookStore) Commit(ctx context.Context, e store.Edit) (store.Result, error) {
	if h.beforeCommit != nil {
		if res, err, stop := h.beforeCommit(ctx, e); stop {
			return res, err
		}
	}
	return h.Store.Commit(ctx, e)
}

// TestDNSUpdateWriteTimeChecksAndFailures verifies write-turn permission/key/prereq re-checks,
// OCC retry on concurrent updates, and SERVFAIL on storage errors or stopped writes.
func TestDNSUpdateWriteTimeChecksAndFailures(t *testing.T) {
	env := newUpdateEnv(t)
	hs := &hookStore{Store: env.store}
	uh := NewUpdateHandler(hs, env.auth, &logs{})
	if su, ok := uh.(*storeUpdater); ok {
		su.now = env.now
	}

	// Persist a real KindTSIGKey item so checkKeyLive exercises its store lookup.
	tsigItemKey := store.Key{Kind: store.KindTSIGKey, Zone: name(t, "example"), Account: "editor", ID: "k1"}
	_, err := env.store.Commit(t.Context(), store.Edit{
		Author: "editor", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: tsigItemKey, Value: store.Value{Data: []byte(`{"name":"ed"}`)}}},
	})
	must(t, err)

	edCli, edDNSKey := newTSIGClient(t, "ed.example", dns.TSIGHMACSHA256)
	edKey := TSIGKey{Key: edDNSKey, Zone: name(t, "example"), Account: "editor", ID: "k1"}
	env.keys.add(edKey)
	env.resp.update = uh

	txt1 := mustParseData(t, dns.TypeTXT, `"one"`, "example")
	txt2 := mustParseData(t, dns.TypeTXT, `"two"`, "example")

	// 1. Concurrent updates to the same _acme-challenge name via OCC retry: both TXT records survive.
	var injected atomic.Bool
	hs.beforeCommit = func(ctx context.Context, e store.Edit) (store.Result, error, bool) {
		if injected.CompareAndSwap(false, true) {
			// Concurrent writer creates _acme-challenge.example with txt2 before our Commit runs.
			set2, err := dns.NewRRset(name(t, "_acme-challenge.example"), dns.TypeTXT, 60, [][]byte{txt2})
			must(t, err)
			_, err = env.store.Commit(ctx, store.Edit{
				Author: "other", Source: store.SourceAPI,
				Items: []store.EditItem{{Key: store.RRsetKey(name(t, "example"), name(t, "_acme-challenge.example"), dns.TypeTXT), Value: store.Value{RRset: &set2}}},
			})
			must(t, err)
		}
		return store.Result{}, nil, false
	}
	rep, mac := env.sendUpdate(edCli, TCP, "example", nil, []dns.Record{
		{Name: name(t, "_acme-challenge.example"), Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: txt1},
	})
	hs.beforeCommit = nil
	if rep.RCode != dns.RCodeNoError {
		t.Fatalf("OCC retry: %s, want NOERROR", rep.RCode)
	}
	edCli.verifyAnswer(t, rep.Message, mac, 0)
	got := show(t, respond(t, env.resp, ask("_acme-challenge.example", dns.TypeTXT).pack(t), UDP).Message)
	if !strings.Contains(got, `"one"`) || !strings.Contains(got, `"two"`) {
		t.Fatalf("both concurrent TXT values should be present: %s", got)
	}

	// 2. Write-turn prerequisite failure (another writer creates the name right before Commit's Allowed runs).
	var prereqRace atomic.Bool
	hs.beforeCommit = func(ctx context.Context, e store.Edit) (store.Result, error, bool) {
		if prereqRace.CompareAndSwap(false, true) {
			set, err := dns.NewRRset(name(t, "raced.example"), dns.TypeTXT, 60, [][]byte{txt2})
			must(t, err)
			_, err = env.store.Commit(ctx, store.Edit{
				Author: "other", Source: store.SourceAPI,
				Items: []store.EditItem{{Key: store.RRsetKey(name(t, "example"), name(t, "raced.example"), dns.TypeTXT), Value: store.Value{RRset: &set}}},
			})
			must(t, err)
		}
		return store.Result{}, nil, false
	}
	rep, mac = env.sendUpdate(edCli, TCP, "example",
		[]dns.Record{{Name: name(t, "raced.example"), Type: dns.TypeANY, Class: dns.ClassNONE}},
		[]dns.Record{{Name: name(t, "raced2.example"), Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: txt1}},
	)
	hs.beforeCommit = nil
	if rep.RCode != dns.RCodeYXDomain {
		t.Fatalf("write-turn prereq race: %s, want YXDOMAIN", rep.RCode)
	}
	edCli.verifyAnswer(t, rep.Message, mac, 0)

	// 3. WritesStopped -> SERVFAIL.
	hs.writesErr = store.ErrWritesStopped
	rep, mac = env.sendUpdate(edCli, UDP, "example", nil, []dns.Record{
		{Name: name(t, "stopped.example"), Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: txt1},
	})
	hs.writesErr = nil
	if rep.RCode != dns.RCodeServFail {
		t.Fatalf("writes stopped: %s, want SERVFAIL", rep.RCode)
	}
	edCli.verifyAnswer(t, rep.Message, mac, 0)

	// 4. Storage I/O failure on Commit -> SERVFAIL.
	hs.beforeCommit = func(context.Context, store.Edit) (store.Result, error, bool) {
		return store.Result{}, store.ErrFull, true
	}
	rep, mac = env.sendUpdate(edCli, UDP, "example", nil, []dns.Record{
		{Name: name(t, "full.example"), Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: txt1},
	})
	hs.beforeCommit = nil
	if rep.RCode != dns.RCodeServFail {
		t.Fatalf("store full: %s, want SERVFAIL", rep.RCode)
	}
	edCli.verifyAnswer(t, rep.Message, mac, 0)

	// 5. Continuous ConflictError exhausts retries -> SERVFAIL.
	hs.beforeCommit = func(context.Context, store.Edit) (store.Result, error, bool) {
		return store.Result{}, &store.ConflictError{Items: []store.Conflict{{Index: 0}}}, true
	}
	rep, mac = env.sendUpdate(edCli, UDP, "example", nil, []dns.Record{
		{Name: name(t, "conflict.example"), Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: txt1},
	})
	hs.beforeCommit = nil
	if rep.RCode != dns.RCodeServFail {
		t.Fatalf("conflict exhaustion: %s, want SERVFAIL", rep.RCode)
	}
	edCli.verifyAnswer(t, rep.Message, mac, 0)

	// 6. Write-turn key deletion: TSIG key deleted in store right before Commit -> REFUSED!
	hs.beforeCommit = func(ctx context.Context, e store.Edit) (store.Result, error, bool) {
		item, err := env.store.Item(ctx, tsigItemKey)
		if err == nil {
			_, _ = env.store.Commit(ctx, store.Edit{
				Author: "admin", Source: store.SourceAPI,
				Items: []store.EditItem{{Key: tsigItemKey, Base: item.Version}},
			})
		}
		return store.Result{}, nil, false
	}
	rep, mac = env.sendUpdate(edCli, TCP, "example", nil, []dns.Record{
		{Name: name(t, "after-del.example"), Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: txt1},
	})
	hs.beforeCommit = nil
	if rep.RCode != dns.RCodeRefused {
		t.Fatalf("deleted key at write time: %s, want REFUSED", rep.RCode)
	}
	edCli.verifyAnswer(t, rep.Message, mac, 0)

	// 7. Write-turn permission revocation: editor role removed right before Commit -> REFUSED!
	edKeyNoID := TSIGKey{Key: edDNSKey, Zone: name(t, "example"), Account: "editor"}
	env.keys.add(edKeyNoID)
	hs.beforeCommit = func(ctx context.Context, e store.Edit) (store.Result, error, bool) {
		op := env.auth.Operator()
		perms, err := env.auth.Permissions(ctx, op, "editor")
		if err == nil {
			for _, p := range perms {
				if p.Zone.Equal(name(t, "example")) {
					_ = env.auth.DeletePermission(ctx, op, "editor", name(t, "example"), p.Version)
				}
			}
		}
		return store.Result{}, nil, false
	}
	rep, mac = env.sendUpdate(edCli, TCP, "example", nil, []dns.Record{
		{Name: name(t, "after-revoke.example"), Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: txt1},
	})
	hs.beforeCommit = nil
	if rep.RCode != dns.RCodeRefused {
		t.Fatalf("revoked role at write time: %s, want REFUSED", rep.RCode)
	}
	edCli.verifyAnswer(t, rep.Message, mac, 0)
}

// blockingUpdater stalls ApplyUpdate on a channel to prove TCP/UDP queries are never blocked by DNS UPDATE.
type blockingUpdater struct {
	started chan struct{}
	release chan struct{}
}

func (b *blockingUpdater) ApplyUpdate(ctx context.Context, _ TSIGKey, _ *dns.Update) dns.RCode {
	select {
	case b.started <- struct{}{}:
	default:
	}
	select {
	case <-b.release:
		return dns.RCodeNoError
	case <-ctx.Done():
		return dns.RCodeServFail
	}
}

// TestListenerAsyncUpdateDoesNotBlockQueries verifies that slow DNS UPDATE writes execute off
// the TCP and UDP reader/query goroutines, never stalling concurrent queries on the same or
// other TCP connections, and shed excess load with SERVFAIL when the bounded queue is full.
func TestListenerAsyncUpdateDoesNotBlockQueries(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	cli, k := newTSIGClient(t, "async.example", dns.TSIGHMACSHA256)
	keys := newStaticKeys(TSIGKey{Key: k, Zone: name(t, "example"), Account: "admin"})
	blocker := &blockingUpdater{
		started: make(chan struct{}, 16),
		release: make(chan struct{}),
	}
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(blocker.release) }) }
	t.Cleanup(release)
	r := NewResponderWithOptions(ResponderOptions{
		Source: testZones(t),
		Logger: &logs{},
		Keys:   keys,
		Update: blocker,
		Now:    func() time.Time { return now },
	})

	tun := testTuning()
	tun.updateWorkers = 2
	tun.updateQueue = 1
	l := startAt(t, Options{Address: "127.0.0.1:0", Handler: r.Respond}, tun)

	makeUpd := func(id uint16) ([]byte, []byte) {
		raw := buildUpdate(t, id, "example", dns.TypeSOA, dns.ClassIN, nil, nil, []dns.Record{
			{Name: name(t, fmt.Sprintf("u%d.example", id)), Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: mustParseData(t, dns.TypeTXT, `"x"`, "example")},
		})
		return cli.sign(t, raw, now.Add(time.Duration(id)*time.Second))
	}

	// Open TCP connection 1 and saturate both update workers deterministically, one at a time,
	// so the 1-slot queue is empty before each worker picks up its blocked UPDATE.
	c1 := dial(t, l, "tcp")
	u1, m1 := makeUpd(1)
	u2, m2 := makeUpd(2)
	c1.send(u1)
	<-blocker.started
	c1.send(u2)
	<-blocker.started

	// Fill the single queue slot with u3, then pipeline a normal QUERY on the SAME TCP connection.
	// Receiving ansSame guarantees c1.serve() has already queued u3 into the 1-slot channel.
	u3, m3 := makeUpd(3)
	u4, _ := makeUpd(4)
	c1.send(u3)
	qSame := ask("www.example", dns.TypeA)
	qSame.header.ID = 0xaaaa
	c1.send(qSame.pack(t))

	c2 := dial(t, l, "tcp")
	qOther := ask("www.example", dns.TypeA)
	qOther.header.ID = 0xbbbb
	c2.send(qOther.pack(t))

	// c2's query must answer immediately while all update workers are blocked!
	ans2 := c2.receive()
	if got := show(t, ans2); got != "NOERROR AA | www.example. A 192.0.2.1;" {
		t.Fatalf("concurrent TCP query on c2: %s", got)
	}

	// c1's pipelined query must ALSO answer before u1/u2/u3 finish!
	ansSame := c1.receive()
	var mSame dns.Message
	must(t, mSame.Unpack(ansSame))
	if mSame.Header.ID != 0xaaaa || mSame.Header.RCode != dns.RCodeNoError {
		t.Fatalf("pipelined TCP query on c1: id=%x rcode=%s", mSame.Header.ID, mSame.Header.RCode)
	}

	// Over UDP, normal query answers immediately while update workers are blocked.
	udpCli := dial(t, l, "udp")
	udpCli.send(ask("www.example", dns.TypeA).pack(t))
	if got := show(t, udpCli.receive()); got != "NOERROR AA | www.example. A 192.0.2.1;" {
		t.Fatalf("concurrent UDP query: %s", got)
	}

	// Overflow update queue over TCP (u4) and over UDP (u5): both receive SERVFAIL immediately.
	c1.send(u4)
	ans4 := c1.receive()
	var m4 dns.Message
	must(t, m4.Unpack(ans4))
	if m4.Header.ID != 4 || m4.Header.RCode != dns.RCodeServFail {
		t.Fatalf("TCP queue overflow: id=%x rcode=%s, want id=4 SERVFAIL", m4.Header.ID, m4.Header.RCode)
	}

	u5, _ := makeUpd(5)
	udpCli.send(u5)
	ans5 := udpCli.receive()
	var m5 dns.Message
	must(t, m5.Unpack(ans5))
	if m5.Header.ID != 5 || m5.Header.RCode != dns.RCodeServFail {
		t.Fatalf("UDP queue overflow: id=%x rcode=%s, want id=5 SERVFAIL", m5.Header.ID, m5.Header.RCode)
	}

	// Release blocked updates -> u1, u2, u3 complete with signed NOERROR!
	release()
	gotMACs := map[uint16][]byte{1: m1, 2: m2, 3: m3}
	for range 3 {
		ans := c1.receive()
		var um dns.Message
		must(t, um.Unpack(ans))
		if um.Header.RCode != dns.RCodeNoError {
			t.Fatalf("released update id=%d: %s, want NOERROR", um.Header.ID, um.Header.RCode)
		}
		reqMAC, ok := gotMACs[um.Header.ID]
		if !ok {
			t.Fatalf("unexpected update answer id=%d", um.Header.ID)
		}
		cli.verifyAnswer(t, ans, reqMAC, 0)
		delete(gotMACs, um.Header.ID)
	}

	// Also verify a successful UDP DNS UPDATE end-to-end through Listener's async UDP worker.
	u6, m6 := makeUpd(6)
	udpCli.send(u6)
	ans6 := udpCli.receive()
	var m6Resp dns.Message
	must(t, m6Resp.Unpack(ans6))
	if m6Resp.Header.RCode != dns.RCodeNoError {
		t.Fatalf("UDP update: %s, want NOERROR", m6Resp.Header.RCode)
	}
	cli.verifyAnswer(t, ans6, m6, 0)
}

// TestListenerEndToEndDNSUpdate runs real store-backed DNS UPDATEs over both UDP and TCP sockets.
func TestListenerEndToEndDNSUpdate(t *testing.T) {
	env := newUpdateEnv(t)
	acmeCli := env.addKey("acme.example", "example", "editor", dns.TSIGHMACSHA256, true, "")
	l := startAt(t, Options{Address: "127.0.0.1:0", Handler: env.resp.Respond}, testTuning())

	for _, netw := range []string{"udp", "tcp"} {
		t.Run(netw, func(t *testing.T) {
			c := dial(t, l, netw)
			val := fmt.Sprintf(`"tok-%s"`, netw)
			at := env.tick()
			raw := buildUpdate(t, 0x7777, "example", dns.TypeSOA, dns.ClassIN, &dns.EDNS{UDPSize: 1232}, nil, []dns.Record{
				{Name: name(t, "_acme-challenge.example"), Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: mustParseData(t, dns.TypeTXT, val, "example")},
			})
			signed, reqMAC := acmeCli.sign(t, raw, at)
			c.send(signed)
			ans := c.receive()
			var rm dns.Message
			must(t, rm.Unpack(ans))
			if rm.Header.RCode != dns.RCodeNoError {
				t.Fatalf("%s update: %s", netw, rm.Header.RCode)
			}
			acmeCli.verifyAnswer(t, ans, reqMAC, 0)

			// Immediately query via the same socket -> updated TXT is already served!
			c.send(ask("_acme-challenge.example", dns.TypeTXT).pack(t))
			qAns := c.receive()
			if got := show(t, qAns); !strings.Contains(got, val) {
				t.Fatalf("query after %s update: %s (want %s)", netw, got, val)
			}
		})
	}
}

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

// TestTSIGAndUpdateSecurityLogging verifies that TSIG verification failures, security/permission
// DNS UPDATE refusals, and successful DNS UPDATE applications are emitted to log.TypeSecurity
// with exact metadata and zero leakage of TSIG secrets, MACs, or record values (specs/014).
func TestTSIGAndUpdateSecurityLogging(t *testing.T) {
	env := newUpdateEnv(t)

	var rawOut syncBuffer
	secLogger, err := log.New(log.Options{
		Server:   "ns-sec-test",
		Security: []log.Destination{log.DestStdout},
		Stdout:   &rawOut,
		Now:      env.now,
	})
	must(t, err)
	env.resp.log = secLogger

	edKey := env.addKey("ed.example", "example", "editor", dns.TSIGHMACSHA256, false, "")
	acmeKey := env.addKey("acme-zone.example", "example", "editor", dns.TSIGHMACSHA256, true, "")
	otherKey := env.addKey("oth.other", "other", "admin", dns.TSIGHMACSHA512, false, "")
	viewKey := env.addKey("vw.example", "example", "viewer", dns.TSIGHMACSHA256, false, "")
	disKey := env.addKey("dis.example", "example", "disabled", dns.TSIGHMACSHA256, false, "")
	unknownKey, _ := newTSIGClient(t, "unknown.example", dns.TSIGHMACSHA256)

	expCli, expDNSKey := newTSIGClient(t, "expired.example", dns.TSIGHMACSHA256)
	env.keys.add(TSIGKey{
		Key:     expDNSKey,
		Zone:    name(t, "example"),
		Account: "editor",
		Expires: env.now(), // expired at current time
	})

	badSigCli := edKey
	badSigCli.secret = bytes.Repeat([]byte{0x42}, 32)

	var sensitive [][]byte
	sensitive = append(sensitive,
		edKey.secret, acmeKey.secret, otherKey.secret, viewKey.secret, disKey.secret,
		unknownKey.secret, expCli.secret, badSigCli.secret,
	)

	send := func(src string, tr Transport, msg []byte) Reply {
		t.Helper()
		buf := make([]byte, dns.MaxMessageLen)
		if tr == UDP {
			buf = make([]byte, MaxUDPSize)
		}
		rep := env.resp.Respond(buf, Query{
			Message:   msg,
			Source:    netip.MustParseAddr(src),
			Transport: tr,
		})
		var rm dns.Message
		if len(rep.Message) >= headerLen && rm.Unpack(rep.Message) == nil {
			if rec, _, ok := rm.TSIG(); ok {
				// Extract any server response MAC bytes to guarantee they never leak either.
				if alg, ok := dns.DataTarget(dns.TypePTR, rec.Data); ok {
					rest := rec.Data[alg.Len():]
					if len(rest) >= 16 {
						ml := int(binary.BigEndian.Uint16(rest[8:10]))
						if ml > 0 && 10+ml <= len(rest) {
							sensitive = append(sensitive, bytes.Clone(rest[10:10+ml]))
						}
					}
				}
			}
		}
		return rep
	}

	signMsg := func(cli testTSIGClient, raw []byte, at time.Time) []byte {
		t.Helper()
		signed, mac := cli.sign(t, raw, at)
		sensitive = append(sensitive, bytes.Clone(mac))
		return signed
	}

	plainQ := ask("www.example", dns.TypeA).pack(t)
	challengeVal := "acme-challenge-payload-987654"
	sensitive = append(sensitive, []byte(challengeVal))
	challengeTXT := mustParseData(t, dns.TypeTXT, `"`+challengeVal+`"`, "example")
	ip := mustParseData(t, dns.TypeA, "192.0.2.77", "example")

	// 1. BADKEY (unknown key) on UDP QUERY.
	if rep := send("198.51.100.1", UDP, signMsg(unknownKey, plainQ, env.tick())); rep.RCode != dns.RCodeNotAuth {
		t.Fatalf("unknown key: %s", rep.RCode)
	}

	// 2. BADKEY (unknown algorithm) on TCP QUERY (exercises TSIG name fallback without find()).
	var badAlgData []byte
	badAlgData = name(t, "hmac-md5.sig-alg.reg.int").AppendWire(badAlgData)
	secNow := uint64(max(env.tick().Unix(), 0))
	badAlgData = binary.BigEndian.AppendUint16(badAlgData, uint16((secNow>>32)&0xffff))
	badAlgData = binary.BigEndian.AppendUint32(badAlgData, uint32(secNow&0xffffffff))
	badAlgData = binary.BigEndian.AppendUint16(badAlgData, 300)
	badAlgData = binary.BigEndian.AppendUint16(badAlgData, 0)
	badAlgData = binary.BigEndian.AppendUint16(badAlgData, 0x1234)
	badAlgData = binary.BigEndian.AppendUint16(badAlgData, 0)
	badAlgData = binary.BigEndian.AppendUint16(badAlgData, 0)
	badAlgMsg, err := dns.AppendRecord(bytes.Clone(plainQ), dns.Record{
		Name: name(t, "algbad.example"), Type: dns.TypeTSIG, Class: dns.ClassANY, Data: badAlgData,
	})
	must(t, err)
	if rep := send("198.51.100.2", TCP, badAlgMsg); rep.RCode != dns.RCodeNotAuth {
		t.Fatalf("unknown alg: %s", rep.RCode)
	}

	// 3. BADKEY (expired key) on TCP UPDATE.
	updRaw := buildUpdate(t, 0x2001, "example", dns.TypeSOA, dns.ClassIN, nil, nil, []dns.Record{
		{Name: name(t, "_acme-challenge.example"), Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: challengeTXT},
	})
	if rep := send("198.51.100.3", TCP, signMsg(expCli, updRaw, env.tick())); rep.RCode != dns.RCodeNotAuth {
		t.Fatalf("expired key: %s", rep.RCode)
	}

	// 4. BADSIG (wrong secret) on UDP UPDATE.
	if rep := send("198.51.100.4", UDP, signMsg(badSigCli, updRaw, env.tick())); rep.RCode != dns.RCodeNotAuth {
		t.Fatalf("bad sig: %s", rep.RCode)
	}

	// 5. BADTIME (clock skew > 300 s) on TCP UPDATE.
	if rep := send("198.51.100.5", TCP, signMsg(edKey, updRaw, env.tick().Add(360*time.Second))); rep.RCode != dns.RCodeNotAuth {
		t.Fatalf("bad time: %s", rep.RCode)
	}

	// 6. Replay detected on UDP QUERY (valid query accepted once, replayed once).
	replayMsg := signMsg(edKey, plainQ, env.tick())
	if rep := send("198.51.100.6", UDP, replayMsg); rep.RCode != dns.RCodeNoError {
		t.Fatalf("first signed query: %s", rep.RCode)
	}
	if rep := send("198.51.100.6", UDP, replayMsg); rep.RCode != dns.RCodeNotAuth {
		t.Fatalf("replayed query: %s", rep.RCode)
	}

	// 7. DNS UPDATE without TSIG -> REFUSED (UDP), including one with no Zone section.
	if rep := send("198.51.100.7", UDP, updRaw); rep.RCode != dns.RCodeRefused {
		t.Fatalf("unsigned update: %s", rep.RCode)
	}
	noZoneRaw := buildUpdate(t, 0x2008, "", dns.TypeSOA, dns.ClassIN, nil, nil, nil)
	if rep := send("198.51.100.7", TCP, noZoneRaw); rep.RCode != dns.RCodeRefused {
		t.Fatalf("unsigned update without zone: %s", rep.RCode)
	}

	// 8. DNS UPDATE zone not hosted and non-IN class -> NOTAUTH.
	notHostedRaw := buildUpdate(t, 0x2002, "missing.test", dns.TypeSOA, dns.ClassIN, nil, nil, nil)
	if rep := send("198.51.100.8", UDP, signMsg(edKey, notHostedRaw, env.tick())); rep.RCode != dns.RCodeNotAuth {
		t.Fatalf("zone not hosted: %s", rep.RCode)
	}
	chRaw := buildUpdate(t, 0x2003, "example", dns.TypeSOA, dns.ClassCH, nil, nil, nil)
	if rep := send("198.51.100.8", TCP, signMsg(edKey, chRaw, env.tick())); rep.RCode != dns.RCodeNotAuth {
		t.Fatalf("non-IN class: %s", rep.RCode)
	}

	// 9. DNS UPDATE out of zone scope, insufficient permission (viewer), disabled account -> REFUSED.
	if rep := send("198.51.100.9", UDP, signMsg(otherKey, updRaw, env.tick())); rep.RCode != dns.RCodeRefused {
		t.Fatalf("other zone key: %s", rep.RCode)
	}
	if rep := send("198.51.100.10", UDP, signMsg(viewKey, updRaw, env.tick())); rep.RCode != dns.RCodeRefused {
		t.Fatalf("viewer key: %s", rep.RCode)
	}
	if rep := send("198.51.100.11", UDP, signMsg(disKey, updRaw, env.tick())); rep.RCode != dns.RCodeRefused {
		t.Fatalf("disabled account key: %s", rep.RCode)
	}

	// 10. DNS UPDATE acme_only scope violation (non-_acme-challenge name and non-TXT type) -> REFUSED.
	acmeBadName := buildUpdate(t, 0x2004, "example", dns.TypeSOA, dns.ClassIN, nil, nil, []dns.Record{
		{Name: name(t, "www.example"), Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: challengeTXT},
	})
	if rep := send("198.51.100.12", TCP, signMsg(acmeKey, acmeBadName, env.tick())); rep.RCode != dns.RCodeRefused {
		t.Fatalf("acme_only wrong name: %s", rep.RCode)
	}
	acmeBadType := buildUpdate(t, 0x2005, "example", dns.TypeSOA, dns.ClassIN, nil, nil, []dns.Record{
		{Name: name(t, "_acme-challenge.example"), Type: dns.TypeA, Class: dns.ClassIN, TTL: 60, Data: ip},
	})
	if rep := send("198.51.100.12", UDP, signMsg(acmeKey, acmeBadType, env.tick())); rep.RCode != dns.RCodeRefused {
		t.Fatalf("acme_only wrong type: %s", rep.RCode)
	}

	// 11. DNS UPDATE applied successfully: 1-change ACME TXT, 2-change multi-RRset, and 0-change no-op.
	if rep := send("198.51.100.13", TCP, signMsg(acmeKey, updRaw, env.tick())); rep.RCode != dns.RCodeNoError {
		t.Fatalf("acme update apply: %s", rep.RCode)
	}
	multiRaw := buildUpdate(t, 0x2006, "example", dns.TypeSOA, dns.ClassIN, nil, nil, []dns.Record{
		{Name: name(t, "h1.example"), Type: dns.TypeA, Class: dns.ClassIN, TTL: 60, Data: ip},
		{Name: name(t, "h2.example"), Type: dns.TypeA, Class: dns.ClassIN, TTL: 60, Data: ip},
	})
	if rep := send("198.51.100.14", UDP, signMsg(edKey, multiRaw, env.tick())); rep.RCode != dns.RCodeNoError {
		t.Fatalf("multi update apply: %s", rep.RCode)
	}
	noopRaw := buildUpdate(t, 0x2007, "example", dns.TypeSOA, dns.ClassIN, nil, nil, []dns.Record{
		{Name: name(t, "absent.example"), Type: dns.TypeTXT, Class: dns.ClassANY},
	})
	if rep := send("198.51.100.15", UDP, signMsg(edKey, noopRaw, env.tick())); rep.RCode != dns.RCodeNoError {
		t.Fatalf("noop update apply: %s", rep.RCode)
	}

	// 12. Handler-level key expiration (key passes verifyTSIG, expires before storeUpdater runs),
	// direct ApplyUpdate interface call, and nil/stub updater.
	aboutToExpireCli, aboutToExpireDNSKey := newTSIGClient(t, "soon-exp.example", dns.TSIGHMACSHA256)
	sensitive = append(sensitive, aboutToExpireCli.secret)
	expAt := env.now().Add(5 * time.Second)
	expKey := TSIGKey{
		Key:     aboutToExpireDNSKey,
		Zone:    name(t, "example"),
		Account: "editor",
		Expires: expAt,
	}
	env.keys.add(expKey)
	su, ok := env.resp.update.(*storeUpdater)
	if !ok {
		t.Fatalf("expected *storeUpdater, got %T", env.resp.update)
	}
	su.now = func() time.Time { return expAt } // already expired in update handler
	if rc := env.resp.update.ApplyUpdate(t.Context(), expKey, &dns.Update{Zone: name(t, "example")}); rc != dns.RCodeRefused {
		t.Fatalf("direct ApplyUpdate expired key: %s, want REFUSED", rc)
	}
	if rep := send("198.51.100.16", TCP, signMsg(aboutToExpireCli, updRaw, env.tick())); rep.RCode != dns.RCodeRefused {
		t.Fatalf("handler expired key: %s", rep.RCode)
	}
	su.now = env.now

	savedUpdate := env.resp.update
	env.resp.update = nil
	if rep := send("198.51.100.17", UDP, signMsg(edKey, updRaw, env.tick())); rep.RCode != dns.RCodeRefused {
		t.Fatalf("nil update handler: %s", rep.RCode)
	}
	env.resp.update = stubUpdateHandler{rcode: dns.RCodeRefused}
	if rep := send("198.51.100.18", UDP, signMsg(edKey, updRaw, env.tick())); rep.RCode != dns.RCodeRefused {
		t.Fatalf("stub update refused: %s", rep.RCode)
	}
	env.resp.update = stubUpdateHandler{rcode: dns.RCodeNoError}
	if rep := send("198.51.100.18", TCP, signMsg(edKey, updRaw, env.tick())); rep.RCode != dns.RCodeNoError {
		t.Fatalf("stub update applied: %s", rep.RCode)
	}
	env.resp.update = savedUpdate

	// 13. Nil logger safety: must never panic on TSIG failure, unsigned UPDATE, refused UPDATE, or applied UPDATE.
	env.resp.log = nil
	if rep := send("198.51.100.19", UDP, signMsg(unknownKey, plainQ, env.tick())); rep.RCode != dns.RCodeNotAuth {
		t.Fatalf("nil log badkey: %s", rep.RCode)
	}
	if rep := send("198.51.100.19", UDP, updRaw); rep.RCode != dns.RCodeRefused {
		t.Fatalf("nil log unsigned update: %s", rep.RCode)
	}
	if rep := send("198.51.100.19", TCP, signMsg(acmeKey, updRaw, env.tick())); rep.RCode != dns.RCodeNoError {
		t.Fatalf("nil log applied update: %s", rep.RCode)
	}

	must(t, secLogger.Shutdown(t.Context()))

	fullLog := rawOut.String()
	// Zero secret, MAC, or TXT value leakage anywhere in the raw JSON output.
	assertNoSecretLeak(t, "security log", fullLog, sensitive...)
	if strings.Contains(fullLog, "[redacted]") {
		t.Fatalf("security log unexpectedly redacted a legitimate field name:\n%s", fullLog)
	}

	var entries []map[string]any
	for line := range strings.Lines(fullLog) {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var m map[string]any
		must(t, json.Unmarshal([]byte(line), &m))
		if m["type"] != "security" {
			t.Fatalf("expected type=security, got %v in %s", m["type"], line)
		}
		entries = append(entries, m)
	}

	findEntry := func(want map[string]any) bool {
		for _, e := range entries {
			matched := true
			for k, wv := range want {
				gv, ok := e[k]
				if !ok || fmt.Sprint(gv) != fmt.Sprint(wv) {
					matched = false
					break
				}
			}
			if matched {
				return true
			}
		}
		return false
	}

	expected := []struct {
		label string
		want  map[string]any
	}{
		{"TSIG BADKEY unknown key", map[string]any{
			"type": "security", "level": "warn", "msg": "TSIG verification failed",
			"source": "198.51.100.1", "transport": "udp", "opcode": "QUERY",
			"tsig_key_name": "unknown.example", "error": "BADKEY", "rcode": "NOTAUTH",
		}},
		{"TSIG BADKEY unknown algorithm", map[string]any{
			"type": "security", "level": "warn", "msg": "TSIG verification failed",
			"source": "198.51.100.2", "transport": "tcp", "opcode": "QUERY",
			"tsig_key_name": "algbad.example", "error": "BADKEY", "rcode": "NOTAUTH",
		}},
		{"TSIG BADKEY expired key on UPDATE", map[string]any{
			"type": "security", "level": "warn", "msg": "TSIG verification failed",
			"source": "198.51.100.3", "transport": "tcp", "opcode": "UPDATE",
			"tsig_key_name": "expired.example", "zone": "example", "error": "BADKEY", "rcode": "NOTAUTH", "reason": "key expired",
		}},
		{"TSIG BADSIG on UPDATE", map[string]any{
			"type": "security", "level": "warn", "msg": "TSIG verification failed",
			"source": "198.51.100.4", "transport": "udp", "opcode": "UPDATE",
			"tsig_key_name": "ed.example", "zone": "example", "error": "BADSIG", "rcode": "NOTAUTH",
		}},
		{"TSIG BADTIME on UPDATE", map[string]any{
			"type": "security", "level": "warn", "msg": "TSIG verification failed",
			"source": "198.51.100.5", "transport": "tcp", "opcode": "UPDATE",
			"tsig_key_name": "ed.example", "zone": "example", "error": "BADTIME", "rcode": "NOTAUTH",
		}},
		{"TSIG replay detected", map[string]any{
			"type": "security", "level": "warn", "msg": "TSIG verification failed",
			"source": "198.51.100.6", "transport": "udp", "opcode": "QUERY",
			"tsig_key_name": "ed.example", "error": "replay", "rcode": "NOTAUTH",
		}},
		{"UPDATE without TSIG", map[string]any{
			"type": "security", "level": "warn", "msg": "DNS UPDATE refused",
			"source": "198.51.100.7", "transport": "udp", "zone": "example",
			"rcode": "REFUSED", "reason": "missing TSIG",
		}},
		{"UPDATE without TSIG and without zone", map[string]any{
			"type": "security", "level": "warn", "msg": "DNS UPDATE refused",
			"source": "198.51.100.7", "transport": "tcp",
			"rcode": "REFUSED", "reason": "missing TSIG",
		}},
		{"UPDATE zone not hosted", map[string]any{
			"type": "security", "level": "warn", "msg": "DNS UPDATE refused",
			"source": "198.51.100.8", "transport": "udp", "zone": "missing.test",
			"tsig_key_name": "ed.example", "rcode": "NOTAUTH", "reason": "zone not hosted",
		}},
		{"UPDATE non-IN class", map[string]any{
			"type": "security", "level": "warn", "msg": "DNS UPDATE refused",
			"source": "198.51.100.8", "transport": "tcp", "zone": "example",
			"tsig_key_name": "ed.example", "rcode": "NOTAUTH", "reason": "non-IN zone class",
		}},
		{"UPDATE outside key zone scope", map[string]any{
			"type": "security", "level": "warn", "msg": "DNS UPDATE refused",
			"source": "198.51.100.9", "transport": "udp", "zone": "example",
			"tsig_key_name": "oth.other", "rcode": "REFUSED", "reason": "zone outside key scope",
		}},
		{"UPDATE viewer insufficient permission", map[string]any{
			"type": "security", "level": "warn", "msg": "DNS UPDATE refused",
			"source": "198.51.100.10", "transport": "udp", "zone": "example",
			"tsig_key_name": "vw.example", "rcode": "REFUSED", "reason": "insufficient permission",
		}},
		{"UPDATE disabled account", map[string]any{
			"type": "security", "level": "warn", "msg": "DNS UPDATE refused",
			"source": "198.51.100.11", "transport": "udp", "zone": "example",
			"tsig_key_name": "dis.example", "rcode": "REFUSED", "reason": "account unauthorized",
		}},
		{"UPDATE acme_only wrong name", map[string]any{
			"type": "security", "level": "warn", "msg": "DNS UPDATE refused",
			"source": "198.51.100.12", "transport": "tcp", "zone": "example",
			"tsig_key_name": "acme-zone.example", "rcode": "REFUSED", "reason": "acme_only scope violation",
		}},
		{"UPDATE acme_only wrong type", map[string]any{
			"type": "security", "level": "warn", "msg": "DNS UPDATE refused",
			"source": "198.51.100.12", "transport": "udp", "zone": "example",
			"tsig_key_name": "acme-zone.example", "rcode": "REFUSED", "reason": "acme_only scope violation",
		}},
		{"UPDATE applied single change", map[string]any{
			"type": "security", "level": "info", "msg": "DNS UPDATE applied",
			"source": "198.51.100.13", "transport": "tcp", "zone": "example",
			"tsig_key_name": "acme-zone.example", "changes": float64(1),
		}},
		{"UPDATE applied multi change", map[string]any{
			"type": "security", "level": "info", "msg": "DNS UPDATE applied",
			"source": "198.51.100.14", "transport": "udp", "zone": "example",
			"tsig_key_name": "ed.example", "changes": float64(2),
		}},
		{"UPDATE applied noop", map[string]any{
			"type": "security", "level": "info", "msg": "DNS UPDATE applied",
			"source": "198.51.100.15", "transport": "udp", "zone": "example",
			"tsig_key_name": "ed.example", "changes": float64(0),
		}},
		{"UPDATE expired at handler", map[string]any{
			"type": "security", "level": "warn", "msg": "DNS UPDATE refused",
			"source": "198.51.100.16", "transport": "tcp", "zone": "example",
			"tsig_key_name": "soon-exp.example", "rcode": "REFUSED", "reason": "key expired",
		}},
		{"UPDATE nil handler", map[string]any{
			"type": "security", "level": "warn", "msg": "DNS UPDATE refused",
			"source": "198.51.100.17", "transport": "udp", "zone": "example",
			"tsig_key_name": "ed.example", "rcode": "REFUSED", "reason": "updates unavailable",
		}},
		{"UPDATE stub refused", map[string]any{
			"type": "security", "level": "warn", "msg": "DNS UPDATE refused",
			"source": "198.51.100.18", "transport": "udp", "zone": "example",
			"tsig_key_name": "ed.example", "rcode": "REFUSED", "reason": "REFUSED",
		}},
		{"UPDATE stub applied", map[string]any{
			"type": "security", "level": "info", "msg": "DNS UPDATE applied",
			"source": "198.51.100.18", "transport": "tcp", "zone": "example",
			"tsig_key_name": "ed.example", "changes": float64(1),
		}},
	}

	for _, tc := range expected {
		if !findEntry(tc.want) {
			t.Errorf("missing expected security log event %q (%v)\nall entries:\n%s", tc.label, tc.want, fullLog)
		}
	}
	if len(entries) != len(expected) {
		t.Errorf("got %d security log entries, want %d:\n%s", len(entries), len(expected), fullLog)
	}
}

type countingSecurityLogger struct {
	wantMsg    string
	count      atomic.Int64
	mu         sync.Mutex
	firstLevel log.Level
	firstMsg   string
	firstFlds  []log.Field
	lastLevel  log.Level
	lastMsg    string
	lastFlds   []log.Field
}

func (l *countingSecurityLogger) Log(t log.Type, level log.Level, msg string, fields ...log.Field) {
	if t != log.TypeSecurity {
		return
	}
	want := l.wantMsg
	if want == "" {
		want = "TSIG verification failed"
	}
	if msg == want {
		flds := append([]log.Field(nil), fields...)
		l.mu.Lock()
		if l.count.Add(1) == 1 {
			l.firstLevel = level
			l.firstMsg = msg
			l.firstFlds = flds
		}
		l.lastLevel = level
		l.lastMsg = msg
		l.lastFlds = flds
		l.mu.Unlock()
	}
}

func (l *countingSecurityLogger) first() (log.Level, string, []log.Field) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.firstLevel, l.firstMsg, append([]log.Field(nil), l.firstFlds...)
}

func (l *countingSecurityLogger) last() (log.Level, string, []log.Field) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lastLevel, l.lastMsg, append([]log.Field(nil), l.lastFlds...)
}

func assertHasLogFields(t *testing.T, label string, got []log.Field, want ...log.Field) {
	t.Helper()
	for _, w := range want {
		if !slices.Contains(got, w) {
			t.Fatalf("%s: missing expected field %v in %v", label, w, got)
		}
	}
}

// TestTSIGFailureSecurityLogRateLimit verifies that unauthenticated bursts of invalid TSIG packets
// are bounded by the per-Responder token bucket (burst 64, refill 16/s) without dropping DNS
// NOTAUTH responses, and that logging resumes as the Responder clock advances.
func TestTSIGFailureSecurityLogRateLimit(t *testing.T) {
	clock := &sharedClock{t: time.Unix(1_800_000_000, 0).UTC()}
	secLog := &countingSecurityLogger{}
	r := NewResponderWithOptions(ResponderOptions{
		Source: testZones(t),
		Logger: secLog,
		Keys:   newStaticKeys(),
		Now:    clock.now,
	})

	unknownCli, _ := newTSIGClient(t, "flood.example", dns.TSIGHMACSHA256)
	plainQ := ask("www.example", dns.TypeA).pack(t)
	badMsg, _ := unknownCli.sign(t, plainQ, clock.now())
	src := netip.MustParseAddr("198.51.100.55")
	buf := make([]byte, MaxUDPSize)

	sendInvalid := func(n int) {
		t.Helper()
		for range n {
			rep := r.Respond(buf, Query{Message: badMsg, Source: src, Transport: UDP})
			if rep.RCode != dns.RCodeNotAuth {
				t.Fatalf("invalid TSIG reply rcode = %s, want NOTAUTH", rep.RCode)
			}
		}
	}

	// 1. Burst of 200 invalid TSIG packets at the same instant is capped at burst=64.
	sendInvalid(200)
	if got := secLog.count.Load(); got != 64 {
		t.Fatalf("after 200-packet burst: logged = %d, want 64", got)
	}

	// 2. Advancing clock by 1 s refills exactly 16 events (rate=16/s -> 64+16=80).
	clock.add(time.Second)
	sendInvalid(40)
	if got := secLog.count.Load(); got != 80 {
		t.Fatalf("after +1s refill and 40 failures: logged = %d, want 80", got)
	}

	// 3. Backward clock step does not grant extra tokens or stall future refills.
	clock.add(-5 * time.Second)
	sendInvalid(10)
	if got := secLog.count.Load(); got != 80 {
		t.Fatalf("after backward clock jump: logged = %d, want 80", got)
	}

	// 4. Advancing clock well past full refill window caps credit at burst=64 (80+64=144).
	clock.add(10 * time.Second)
	sendInvalid(80)
	if got := secLog.count.Load(); got != 144 {
		t.Fatalf("after full refill and 80 failures: logged = %d, want 144", got)
	}

	// 5. Concurrent burst from multiple goroutines is race-free and never exceeds burst=64.
	t.Run("concurrent burst", func(t *testing.T) {
		cClock := &sharedClock{t: time.Unix(1_800_000_000, 0).UTC()}
		cLog := &countingSecurityLogger{}
		cr := NewResponderWithOptions(ResponderOptions{
			Source: testZones(t),
			Logger: cLog,
			Keys:   newStaticKeys(),
			Now:    cClock.now,
		})
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				localBuf := make([]byte, MaxUDPSize)
				for range 25 {
					rep := cr.Respond(localBuf, Query{Message: badMsg, Source: src, Transport: UDP})
					if rep.RCode != dns.RCodeNotAuth {
						t.Errorf("concurrent invalid TSIG rcode = %s, want NOTAUTH", rep.RCode)
					}
				}
			})
		}
		wg.Wait()
		if got := cLog.count.Load(); got != 64 {
			t.Fatalf("concurrent 200-packet burst: logged = %d, want 64", got)
		}
	})
}

// TestUpdateRefusedSecurityLogRateLimit verifies that bursts of DNS UPDATE refusals are bounded
// by isolated per-Responder token buckets (burst 64, refill 16/s) without dropping DNS REFUSED
// responses, and that an unauthenticated flood cannot starve authenticated refusal security logs.
func TestUpdateRefusedSecurityLogRateLimit(t *testing.T) {
	env := newUpdateEnv(t)
	clock := &sharedClock{t: time.Unix(1_800_000_000, 0).UTC()}
	secLog := &countingSecurityLogger{wantMsg: "DNS UPDATE refused"}
	if su, ok := env.resp.update.(*storeUpdater); ok {
		su.now = clock.now
	}
	r := NewResponderWithOptions(ResponderOptions{
		Source: env.store,
		Logger: secLog,
		Keys:   env.keys,
		Update: env.resp.update,
		Now:    clock.now,
	})

	otherKey := env.addKey("oth.other", "other", "admin", dns.TSIGHMACSHA256, false, "")
	viewKey := env.addKey("vw.example", "example", "viewer", dns.TSIGHMACSHA256, false, "")

	ip := mustParseData(t, dns.TypeA, "192.0.2.88", "example")
	unsignedUpdate := buildUpdate(t, 0x3333, "example", dns.TypeSOA, dns.ClassIN, nil, nil, []dns.Record{
		{Name: name(t, "flood.example"), Type: dns.TypeA, Class: dns.ClassIN, TTL: 60, Data: ip},
	})
	src := netip.MustParseAddr("198.51.100.77")
	udpBuf := make([]byte, MaxUDPSize)
	tcpBuf := make([]byte, dns.MaxMessageLen)

	sendUnsigned := func(tr Transport, n int) {
		t.Helper()
		buf := udpBuf
		if tr != UDP {
			buf = tcpBuf
		}
		for range n {
			rep := r.Respond(buf, Query{Message: unsignedUpdate, Source: src, Transport: tr})
			if rep.RCode != dns.RCodeRefused {
				t.Fatalf("unsigned UPDATE (%s) reply rcode = %s, want REFUSED", tr, rep.RCode)
			}
		}
	}

	// 1. Burst of 240 unsigned DNS UPDATE packets (140 UDP + 100 TCP) at the same instant is
	// capped at burst=64 while preserving the first security event and its fields.
	sendUnsigned(UDP, 140)
	sendUnsigned(TCP, 100)
	if got := secLog.count.Load(); got != 64 {
		t.Fatalf("after 240-packet unsigned UPDATE burst: logged = %d, want 64", got)
	}
	firstLevel, firstMsg, firstFields := secLog.first()
	if firstLevel != log.LevelWarn || firstMsg != "DNS UPDATE refused" {
		t.Fatalf("first event = (%s, %q), want (warn, %q)", firstLevel, firstMsg, "DNS UPDATE refused")
	}
	assertHasLogFields(t, "first unsigned refusal", firstFields,
		log.IP("source", src),
		log.String("transport", "udp"),
		log.String("rcode", "REFUSED"),
		log.String("zone", "example"),
		log.String("reason", "missing TSIG"),
	)

	// 2. Advancing clock by 1 s refills exactly 16 events (rate=16/s -> 64+16=80).
	clock.add(time.Second)
	sendUnsigned(TCP, 40)
	if got := secLog.count.Load(); got != 80 {
		t.Fatalf("after +1s refill and 40 refused updates: logged = %d, want 80", got)
	}

	// 3. Backward clock step does not grant extra tokens or stall future refills.
	clock.add(-5 * time.Second)
	sendUnsigned(UDP, 10)
	if got := secLog.count.Load(); got != 80 {
		t.Fatalf("after backward clock jump: logged = %d, want 80", got)
	}

	// 4. Advancing clock well past full refill window caps credit at burst=64 (80+64=144).
	clock.add(10 * time.Second)
	sendUnsigned(UDP, 80)
	if got := secLog.count.Load(); got != 144 {
		t.Fatalf("after full refill and 80 refused updates: logged = %d, want 144", got)
	}

	// 5. Isolation: with the unauthenticated bucket exhausted (0 tokens remaining), authenticated
	// TSIG-signed refusals still emit security log events via their independent bucket.
	sendUnsigned(UDP, 1)
	if got := secLog.count.Load(); got != 144 {
		t.Fatalf("unsigned bucket should remain exhausted: logged = %d, want 144", got)
	}

	signedScopeRaw := buildUpdate(t, 0x3334, "example", dns.TypeSOA, dns.ClassIN, &dns.EDNS{UDPSize: 1232}, nil, []dns.Record{
		{Name: name(t, "auth1.example"), Type: dns.TypeA, Class: dns.ClassIN, TTL: 60, Data: ip},
	})
	signedScope, scopeMAC := otherKey.sign(t, signedScopeRaw, clock.now())
	repScope := r.Respond(udpBuf, Query{Message: signedScope, Source: src, Transport: UDP})
	if repScope.RCode != dns.RCodeRefused {
		t.Fatalf("authenticated out-of-scope UPDATE rcode = %s, want REFUSED", repScope.RCode)
	}
	otherKey.verifyAnswer(t, repScope.Message, scopeMAC, 0)
	if got := secLog.count.Load(); got != 145 {
		t.Fatalf("after authenticated out-of-scope refusal while unsigned bucket exhausted: logged = %d, want 145", got)
	}
	lastLevel, lastMsg, lastFields := secLog.last()
	if lastLevel != log.LevelWarn || lastMsg != "DNS UPDATE refused" {
		t.Fatalf("authenticated event = (%s, %q), want (warn, %q)", lastLevel, lastMsg, "DNS UPDATE refused")
	}
	assertHasLogFields(t, "authenticated out-of-scope refusal", lastFields,
		log.IP("source", src),
		log.String("transport", "udp"),
		log.String("rcode", "REFUSED"),
		log.String("zone", "example"),
		log.String("tsig_key_name", "oth.other"),
		log.String("reason", "zone outside key scope"),
	)

	signedPermRaw := buildUpdate(t, 0x3335, "example", dns.TypeSOA, dns.ClassIN, &dns.EDNS{UDPSize: 1232}, nil, []dns.Record{
		{Name: name(t, "auth2.example"), Type: dns.TypeA, Class: dns.ClassIN, TTL: 60, Data: ip},
	})
	signedPerm, permMAC := viewKey.sign(t, signedPermRaw, clock.now())
	repPerm := r.Respond(tcpBuf, Query{Message: signedPerm, Source: src, Transport: TCP})
	if repPerm.RCode != dns.RCodeRefused {
		t.Fatalf("authenticated viewer UPDATE rcode = %s, want REFUSED", repPerm.RCode)
	}
	viewKey.verifyAnswer(t, repPerm.Message, permMAC, 0)
	if got := secLog.count.Load(); got != 146 {
		t.Fatalf("after authenticated permission refusal while unsigned bucket exhausted: logged = %d, want 146", got)
	}
	_, _, permFields := secLog.last()
	assertHasLogFields(t, "authenticated viewer refusal", permFields,
		log.String("tsig_key_name", "vw.example"),
		log.String("reason", "insufficient permission"),
	)

	sendUnsigned(TCP, 1)
	if got := secLog.count.Load(); got != 146 {
		t.Fatalf("unsigned bucket should still be exhausted after authenticated refusals: logged = %d, want 146", got)
	}

	// 6. Authenticated refusal bucket is also rate-limited at burst=64 and rate=16/s, and
	// exhausting it does not suppress unauthenticated refusal logs.
	t.Run("authenticated bucket rate limit", func(t *testing.T) {
		aClock := &sharedClock{t: time.Unix(1_800_000_000, 0).UTC()}
		aLog := &countingSecurityLogger{wantMsg: "DNS UPDATE refused"}
		aKeys := newStaticKeys()
		var clients [4]testTSIGClient
		for i := range clients {
			cli, k := newTSIGClient(t, fmt.Sprintf("auth-%d.other", i), dns.TSIGHMACSHA256)
			aKeys.add(TSIGKey{Key: k, Zone: name(t, "other"), Account: "admin"})
			clients[i] = cli
		}
		ar := NewResponderWithOptions(ResponderOptions{
			Source: testZones(t),
			Logger: aLog,
			Keys:   aKeys,
			Update: stubUpdateHandler{rcode: dns.RCodeRefused},
			Now:    aClock.now,
		})
		aBuf := make([]byte, dns.MaxMessageLen)
		var nextID uint16 = 1
		sendSignedBatch := func(perKey int) {
			t.Helper()
			for _, cli := range clients {
				for range perKey {
					raw := buildUpdate(t, nextID, "example", dns.TypeSOA, dns.ClassIN, nil, nil, nil)
					nextID++
					signed, _ := cli.sign(t, raw, aClock.now())
					rep := ar.Respond(aBuf, Query{Message: signed, Source: src, Transport: TCP})
					if rep.RCode != dns.RCodeRefused {
						t.Fatalf("signed refused UPDATE rcode = %s, want REFUSED", rep.RCode)
					}
				}
			}
		}

		// 4 keys * 50 = 200 distinct signed refusals (< 64/s replay cap per key) -> burst=64.
		sendSignedBatch(50)
		if got := aLog.count.Load(); got != 64 {
			t.Fatalf("authenticated 200-packet burst: logged = %d, want 64", got)
		}

		// +1s and 4 * 10 = 40 signed refusals -> refills exactly 16 (64+16=80).
		aClock.add(time.Second)
		sendSignedBatch(10)
		if got := aLog.count.Load(); got != 80 {
			t.Fatalf("authenticated +1s refill and 40 refusals: logged = %d, want 80", got)
		}

		// With authenticated bucket at 0 tokens, an unsigned refusal still logs via its own bucket.
		rep := ar.Respond(aBuf, Query{Message: unsignedUpdate, Source: src, Transport: UDP})
		if rep.RCode != dns.RCodeRefused {
			t.Fatalf("unsigned UPDATE while auth bucket exhausted: rcode = %s, want REFUSED", rep.RCode)
		}
		if got := aLog.count.Load(); got != 81 {
			t.Fatalf("unsigned refusal while auth bucket exhausted: logged = %d, want 81", got)
		}
	})

	// 7. Concurrent UDP+TCP burst from multiple goroutines is race-free and never exceeds burst=64.
	t.Run("concurrent burst", func(t *testing.T) {
		cClock := &sharedClock{t: time.Unix(1_800_000_000, 0).UTC()}
		cLog := &countingSecurityLogger{wantMsg: "DNS UPDATE refused"}
		cr := NewResponderWithOptions(ResponderOptions{
			Source: testZones(t),
			Logger: cLog,
			Keys:   newStaticKeys(),
			Now:    cClock.now,
		})
		var wg sync.WaitGroup
		for i := range 8 {
			tr := UDP
			if i%2 == 1 {
				tr = TCP
			}
			wg.Go(func() {
				bufSize := MaxUDPSize
				if tr != UDP {
					bufSize = dns.MaxMessageLen
				}
				localBuf := make([]byte, bufSize)
				for range 30 {
					rep := cr.Respond(localBuf, Query{Message: unsignedUpdate, Source: src, Transport: tr})
					if rep.RCode != dns.RCodeRefused {
						t.Errorf("concurrent unsigned UPDATE (%s) rcode = %s, want REFUSED", tr, rep.RCode)
					}
				}
			})
		}
		wg.Wait()
		if got := cLog.count.Load(); got != 64 {
			t.Fatalf("concurrent 240-packet burst: logged = %d, want 64", got)
		}
	})

	// 8. Zero-value Responder constructed without NewResponderWithOptions falls back safely
	// to the default token bucket (burst=64, rate=16/s), isolated buckets, and time.Now without panicking.
	t.Run("zero-value responder fallback", func(t *testing.T) {
		zClock := &sharedClock{t: time.Unix(1_800_000_000, 0).UTC()}
		zLog := &countingSecurityLogger{wantMsg: "DNS UPDATE refused"}
		zr := &Responder{log: zLog, now: zClock.now}
		for range 200 {
			zr.logUpdateRefused(Query{Source: src, Transport: UDP}, "example", "", dns.RCodeRefused, "missing TSIG", false)
		}
		if got := zLog.count.Load(); got != 64 {
			t.Fatalf("zero-value Responder burst: logged = %d, want 64", got)
		}
		zClock.add(time.Second)
		for range 40 {
			zr.logUpdateRefused(Query{Source: src, Transport: UDP}, "example", "", dns.RCodeRefused, "missing TSIG", false)
		}
		if got := zLog.count.Load(); got != 80 {
			t.Fatalf("zero-value Responder +1s refill: logged = %d, want 80", got)
		}
		zr.logUpdateRefused(Query{Source: src, Transport: TCP}, "example", "oth.other", dns.RCodeRefused, "zone outside key scope", true)
		if got := zLog.count.Load(); got != 81 {
			t.Fatalf("zero-value Responder authenticated isolation: logged = %d, want 81", got)
		}

		nilNowLog := &countingSecurityLogger{wantMsg: "DNS UPDATE refused"}
		zrNilNow := &Responder{log: nilNowLog}
		zrNilNow.logUpdateRefused(Query{Source: src, Transport: TCP}, "example", "", dns.RCodeRefused, "missing TSIG", false)
		if got := nilNowLog.count.Load(); got != 1 {
			t.Fatalf("zero-value Responder with nil now: logged = %d, want 1", got)
		}
	})
}
