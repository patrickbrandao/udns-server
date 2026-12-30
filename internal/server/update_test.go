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
			{"add CDS", dns.Record{Name: name(t, "example"), Type: dns.TypeCDS, Class: dns.ClassIN, TTL: 60, Data: mustParseData(t, dns.TypeCDS, "60485 13 2 "+strings.Repeat("cd", 32), "example")}},
			{"delete CDS", dns.Record{Name: name(t, "example"), Type: dns.TypeCDS, Class: dns.ClassANY}},
			{"add CDNSKEY", dns.Record{Name: name(t, "example"), Type: dns.TypeCDNSKEY, Class: dns.ClassIN, TTL: 60, Data: mustParseData(t, dns.TypeCDNSKEY, "257 3 13 AQID", "example")}},
			{"delete CDNSKEY", dns.Record{Name: name(t, "example"), Type: dns.TypeCDNSKEY, Class: dns.ClassANY}},
			{"add obsolete SPF", dns.Record{Name: name(t, "www.example"), Type: dns.TypeSPF, Class: dns.ClassIN, TTL: 60, Data: []byte{1, 'x'}}},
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
		if gotA != "NOERROR AA | www.example. A 192.0.2.2; www.example. A 192.0.2.3;" &&
			gotA != "NOERROR AA | www.example. A 192.0.2.3; www.example. A 192.0.2.2;" {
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

func updateGateCounts(g *updateQueueGate) (total, sources int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.total, len(g.perSource)
}

func splitV4V6Addrs(t *testing.T, addrs []netip.AddrPort) (v4Addr, v6Addr netip.AddrPort) {
	t.Helper()
	for _, a := range addrs {
		if a.Addr().Is4() {
			v4Addr = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), a.Port())
		} else {
			v6Addr = netip.AddrPortFrom(netip.MustParseAddr("::1"), a.Port())
		}
	}
	if !v4Addr.IsValid() || !v6Addr.IsValid() {
		t.Fatalf("expected both IPv4 and IPv6 addresses on :0, got %v", addrs)
	}
	return v4Addr, v6Addr
}

type fakeUDPUpdatePacket struct {
	msg  []byte
	from netip.AddrPort
}

type fakeUDPUpdateReply struct {
	msg  []byte
	addr netip.AddrPort
}

type fakeUDPUpdateConn struct {
	in  chan fakeUDPUpdatePacket
	out chan fakeUDPUpdateReply
}

func (f *fakeUDPUpdateConn) ReadMsgUDPAddrPort(b, _ []byte) (n, oobn, flags int, addr netip.AddrPort, err error) {
	pkt, ok := <-f.in
	if !ok {
		return 0, 0, 0, netip.AddrPort{}, context.Canceled
	}
	return copy(b, pkt.msg), 0, 0, pkt.from, nil
}

func (f *fakeUDPUpdateConn) WriteMsgUDPAddrPort(b, _ []byte, addr netip.AddrPort) (n, oobn int, err error) {
	f.out <- fakeUDPUpdateReply{msg: bytes.Clone(b), addr: addr}
	return len(b), 0, nil
}

func TestUpdateQueuePerSourceLimitAndZeroLeak(t *testing.T) {
	if updateQueuePerSource != 8 {
		t.Fatalf("updateQueuePerSource = %d, want 8", updateQueuePerSource)
	}
	if updateQueue != 64 {
		t.Fatalf("updateQueue = %d, want 64", updateQueue)
	}
	if got := defaultTuning().updateQueuePerSource; got != 8 {
		t.Fatalf("defaultTuning().updateQueuePerSource = %d, want 8", got)
	}
	if got := defaultTuning().updateQueue; got != 64 {
		t.Fatalf("defaultTuning().updateQueue = %d, want 64", got)
	}
	if g := newUpdateQueueGate(0); g.maxPerSource != 8 {
		t.Fatalf("newUpdateQueueGate(0).maxPerSource = %d, want 8", g.maxPerSource)
	}

	t.Run("zero tuning configures queue 64 global and 8 per source", func(t *testing.T) {
		tunZero := testTuning()
		tunZero.updateQueue = 0
		tunZero.updateQueuePerSource = 0
		l := startAt(t, Options{Address: "127.0.0.1:0"}, tunZero)
		if cap(l.updates) != 64 || l.updateGate.maxPerSource != 8 {
			t.Fatalf("zero-tuning queue limits = (global=%d, perSource=%d), want (64, 8)", cap(l.updates), l.updateGate.maxPerSource)
		}
	})

	t.Run("gate enforces per-source 8 across IPv4 unmapped and IPv6 /56, idempotent release, and zero leak", func(t *testing.T) {
		g := newUpdateQueueGate(0)

		// 1. Single IPv4 source (including IPv4-mapped IPv6) saturates at 8; 9th is rejected while a 2nd source succeeds.
		src1 := netip.MustParseAddr("192.0.2.1")
		src1Mapped := netip.MustParseAddr("::ffff:192.0.2.1")
		src2 := netip.MustParseAddr("192.0.2.2")
		rels := make([]func(), 0, 8)
		for i := range 8 {
			addr := src1
			if i >= 4 {
				addr = src1Mapped
			}
			rel, ok := g.acquire(addr)
			if !ok || rel == nil {
				t.Fatalf("src1 acquire #%d failed, want ok", i+1)
			}
			rels = append(rels, rel)
		}
		if rel, ok := g.acquire(src1); ok || rel != nil {
			t.Fatal("expected 9th acquire from src1 IPv4 to be rejected")
		}
		if rel, ok := g.acquire(src1Mapped); ok || rel != nil {
			t.Fatal("expected 9th acquire from src1 IPv4-mapped IPv6 to be rejected")
		}
		relOther, ok := g.acquire(src2)
		if !ok || relOther == nil {
			t.Fatal("expected distinct source src2 to succeed while src1 is saturated at 8")
		}
		if total, sources := updateGateCounts(g); total != 9 || sources != 2 {
			t.Fatalf("gate counts = (total=%d, sources=%d), want (9, 2)", total, sources)
		}
		// Double-release must be idempotent: calling rels[0] twice decrements total from 9 to 8, not 7.
		rels[0]()
		rels[0]()
		if total, sources := updateGateCounts(g); total != 8 || sources != 2 {
			t.Fatalf("after idempotent double-release: counts = (total=%d, sources=%d), want (8, 2)", total, sources)
		}
		relOther()
		for _, rel := range rels[1:] {
			rel()
		}
		if total, sources := updateGateCounts(g); total != 0 || sources != 0 {
			t.Fatalf("after IPv4 release: counts = (total=%d, sources=%d), want (0, 0)", total, sources)
		}

		// 2. Two distinct IPv6 addresses in the same /56 share the 8-slot limit; a different /56 succeeds.
		v6a := netip.MustParseAddr("2001:db8:1:aa01::1")
		v6b := netip.MustParseAddr("2001:db8:1:aaff::2%eth0")
		v6cSame56 := netip.MustParseAddr("2001:db8:1:aa55::9")
		v6Other56 := netip.MustParseAddr("2001:db8:1:ab00::1")
		rels = rels[:0]
		for i := range 8 {
			addr := v6a
			if i >= 4 {
				addr = v6b
			}
			rel, ok := g.acquire(addr)
			if !ok || rel == nil {
				t.Fatalf("IPv6 /56 acquire #%d failed, want ok", i+1)
			}
			rels = append(rels, rel)
		}
		if total, sources := updateGateCounts(g); total != 8 || sources != 1 {
			t.Fatalf("same IPv6 /56 counts = (total=%d, sources=%d), want (8, 1)", total, sources)
		}
		if rel, ok := g.acquire(v6cSame56); ok || rel != nil {
			t.Fatal("expected 9th acquire in same IPv6 /56 to be rejected")
		}
		relV6Other, ok := g.acquire(v6Other56)
		if !ok || relV6Other == nil {
			t.Fatal("expected distinct IPv6 /56 to succeed while first /56 is saturated at 8")
		}
		relV6Other()
		for _, rel := range rels {
			rel()
		}
		if total, sources := updateGateCounts(g); total != 0 || sources != 0 {
			t.Fatalf("after IPv6 release: counts = (total=%d, sources=%d), want (0, 0)", total, sources)
		}

		// 3. Nil gate is safe and concurrent acquire/release with double-release leaks nothing.
		var nilGate *updateQueueGate
		if rel, ok := nilGate.acquire(src1); !ok || rel == nil {
			t.Fatal("nil updateQueueGate should allow and return non-nil release")
		} else {
			rel()
		}
		var wg sync.WaitGroup
		for worker := range 16 {
			wg.Go(func() {
				addr := netip.MustParseAddr(fmt.Sprintf("203.0.113.%d", (worker%4)+1))
				for range 50 {
					if rel, ok := g.acquire(addr); ok {
						rel()
						rel()
					}
				}
			})
		}
		wg.Wait()
		if total, sources := updateGateCounts(g); total != 0 || sources != 0 {
			t.Fatalf("after concurrent stress: counts = (total=%d, sources=%d), want (0, 0)", total, sources)
		}
	})

	t.Run("single source saturating 8 slots rejects 9th while distinct source completes NOERROR", func(t *testing.T) {
		now := time.Unix(1_800_000_000, 0).UTC()
		cli, k := newTSIGClient(t, "cap.example", dns.TSIGHMACSHA256)
		keys := &countingTSIGKeys{inner: newStaticKeys(TSIGKey{Key: k, Zone: name(t, "example"), Account: "admin"})}

		blockSrc := netip.MustParseAddr("127.0.0.1")
		started := make(chan struct{}, 16)
		release := make(chan struct{})
		var releaseOnce sync.Once
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		t.Cleanup(unblock)

		var handlerCalls atomic.Int32
		r := NewResponderWithOptions(ResponderOptions{
			Source: testZones(t),
			Logger: &logs{},
			Keys:   keys,
			Update: updateFunc(func(ctx context.Context, _ TSIGKey, _ *dns.Update) dns.RCode {
				return dns.RCodeNoError
			}),
			Now: func() time.Time { return now },
		})

		tun := testTuning()
		tun.updateWorkers = 9 // 8 workers hold src1's 8 slots while the 9th serves src2 concurrently
		l := startAt(t, Options{
			Address: ":0",
			Handler: func(buf []byte, q Query) Reply {
				handlerCalls.Add(1)
				if isUpdateMessage(q.Message) && q.Source == blockSrc {
					started <- struct{}{}
					<-release
				}
				return r.Respond(buf, q)
			},
		}, tun)
		if cap(l.updates) != 64 || l.updateGate.maxPerSource != 8 {
			t.Fatalf("queue limits = (global=%d, perSource=%d), want (64, 8)", cap(l.updates), l.updateGate.maxPerSource)
		}
		v4Addr, v6Addr := splitV4V6Addrs(t, l.Addrs())

		makeUpd := func(id uint16) ([]byte, []byte) {
			raw := buildUpdate(t, id, "example", dns.TypeSOA, dns.ClassIN, nil, nil, []dns.Record{
				{Name: name(t, fmt.Sprintf("u%d.example", id)), Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: mustParseData(t, dns.TypeTXT, `"v"`, "example")},
			})
			return cli.sign(t, raw, now.Add(time.Duration(id)*time.Second))
		}

		// Saturate all 8 per-source slots from 127.0.0.1 over TCP.
		cV4 := dialAddr(t, v4Addr, "tcp")
		wantMACs := make(map[uint16][]byte, 8)
		for i := range 8 {
			id := uint16(i + 1)
			msg, mac := makeUpd(id)
			wantMACs[id] = mac
			cV4.send(msg)
			<-started
		}
		eventually(t, "127.0.0.1 holds 8/8 per-source update slots", func() bool {
			total, sources := updateGateCounts(l.updateGate)
			return total == 8 && sources == 1
		})
		callsAt8 := handlerCalls.Load()
		lookupsAt8 := keys.lookups.Load()

		// 9th UPDATE from 127.0.0.1 over TCP and over UDP must receive immediate SERVFAIL without running Handler/TSIG.
		u9TCP, _ := makeUpd(9)
		cV4.send(u9TCP)
		var m9 dns.Message
		must(t, m9.Unpack(cV4.receive()))
		if m9.Header.ID != 9 || m9.Header.RCode != dns.RCodeServFail {
			t.Fatalf("9th TCP UPDATE from saturated source: id=%d rcode=%s, want id=9 SERVFAIL", m9.Header.ID, m9.Header.RCode)
		}

		u10UDP, _ := makeUpd(10)
		udpV4 := dialAddr(t, v4Addr, "udp")
		var m10 dns.Message
		must(t, m10.Unpack(udpV4.ask(u10UDP)))
		if m10.Header.ID != 10 || m10.Header.RCode != dns.RCodeServFail {
			t.Fatalf("9th UDP UPDATE from saturated source: id=%d rcode=%s, want id=10 SERVFAIL", m10.Header.ID, m10.Header.RCode)
		}
		if handlerCalls.Load() != callsAt8 || keys.lookups.Load() != lookupsAt8 {
			t.Fatalf("rejected 9th UPDATEs executed work: handler=%d (want %d), lookups=%d (want %d)",
				handlerCalls.Load(), callsAt8, keys.lookups.Load(), lookupsAt8)
		}

		// While 127.0.0.1 STILL holds 8/8 slots, distinct source ::1 completes signed UPDATEs with NOERROR over TCP and UDP.
		uOtherTCP, macOtherTCP := makeUpd(101)
		cV6 := dialAddr(t, v6Addr, "tcp")
		ansOtherTCP := cV6.ask(uOtherTCP)
		var mOtherTCP dns.Message
		must(t, mOtherTCP.Unpack(ansOtherTCP))
		if mOtherTCP.Header.RCode != dns.RCodeNoError {
			t.Fatalf("second source TCP UPDATE while src1 saturated: rcode=%s, want NOERROR", mOtherTCP.Header.RCode)
		}
		cli.verifyAnswer(t, ansOtherTCP, macOtherTCP, 0)

		uOtherUDP, macOtherUDP := makeUpd(102)
		udpV6 := dialAddr(t, v6Addr, "udp")
		ansOtherUDP := udpV6.ask(uOtherUDP)
		var mOtherUDP dns.Message
		must(t, mOtherUDP.Unpack(ansOtherUDP))
		if mOtherUDP.Header.RCode != dns.RCodeNoError {
			t.Fatalf("second source UDP UPDATE while src1 saturated: rcode=%s, want NOERROR", mOtherUDP.Header.RCode)
		}
		cli.verifyAnswer(t, ansOtherUDP, macOtherUDP, 0)

		// Unblock all 8 src1 updates; all 8 complete with NOERROR and gate drains to (0, 0) with zero map leak.
		unblock()
		for range 8 {
			ans := cV4.receive()
			var m dns.Message
			must(t, m.Unpack(ans))
			if m.Header.RCode != dns.RCodeNoError {
				t.Fatalf("src1 drained UPDATE id=%d rcode=%s, want NOERROR", m.Header.ID, m.Header.RCode)
			}
			cli.verifyAnswer(t, ans, wantMACs[m.Header.ID], 0)
		}
		eventually(t, "updateGate drained to 0/0 without leak", func() bool {
			total, sources := updateGateCounts(l.updateGate)
			return total == 0 && sources == 0
		})
	})

	t.Run("two distinct IPv6 addresses in same /56 share 8-slot cap in readUDP while distinct /56 completes NOERROR", func(t *testing.T) {
		now := time.Unix(1_800_000_000, 0).UTC()
		cli, k := newTSIGClient(t, "v6cap.example", dns.TSIGHMACSHA256)
		keys := &countingTSIGKeys{inner: newStaticKeys(TSIGKey{Key: k, Zone: name(t, "example"), Account: "admin"})}

		samePrefix := netip.MustParsePrefix("2001:db8:1:aa00::/56")
		started := make(chan struct{}, 16)
		release := make(chan struct{})
		var releaseOnce sync.Once
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		t.Cleanup(unblock)

		var handlerCalls atomic.Int32
		r := NewResponderWithOptions(ResponderOptions{
			Source: testZones(t),
			Logger: &logs{},
			Keys:   keys,
			Update: updateFunc(func(context.Context, TSIGKey, *dns.Update) dns.RCode { return dns.RCodeNoError }),
			Now:    func() time.Time { return now },
		})

		tun := testTuning()
		tun.updateWorkers = 9
		l := &Listener{
			handler: func(buf []byte, q Query) Reply {
				handlerCalls.Add(1)
				if isUpdateMessage(q.Message) && samePrefix.Contains(q.Source) {
					started <- struct{}{}
					<-release
				}
				return r.Respond(buf, q)
			},
			log:        &logs{},
			tuning:     tun,
			limiter:    newLimiter(0, 0, nil, tun.now),
			updateGate: newUpdateQueueGate(tun.updateQueuePerSource),
			updates:    make(chan updateJob, tun.updateQueue),
			closing:    make(chan struct{}),
		}
		if cap(l.updates) != 64 || l.updateGate.maxPerSource != 8 {
			t.Fatalf("queue limits = (global=%d, perSource=%d), want (64, 8)", cap(l.updates), l.updateGate.maxPerSource)
		}
		var workerWG sync.WaitGroup
		for range tun.updateWorkers {
			udpTally := l.newTally(UDP)
			workerWG.Go(func() { l.workUpdates(nil, nil, udpTally, nil) })
		}
		fakeConn := &fakeUDPUpdateConn{
			in:  make(chan fakeUDPUpdatePacket, 32),
			out: make(chan fakeUDPUpdateReply, 32),
		}
		var readerWG sync.WaitGroup
		readerTally := l.newTally(UDP)
		readerWG.Go(func() { l.readUDP(fakeConn, readerTally) })
		t.Cleanup(func() {
			unblock()
			close(l.closing)
			close(fakeConn.in)
			readerWG.Wait()
			close(l.updates)
			workerWG.Wait()
		})

		makeUpd := func(id uint16) ([]byte, []byte) {
			raw := buildUpdate(t, id, "example", dns.TypeSOA, dns.ClassIN, nil, nil, []dns.Record{
				{Name: name(t, fmt.Sprintf("v6-%d.example", id)), Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: mustParseData(t, dns.TypeTXT, `"v"`, "example")},
			})
			return cli.sign(t, raw, now.Add(time.Duration(id)*time.Second))
		}

		// 4 UPDATEs from 2001:db8:1:aa01::1 + 4 UPDATEs from 2001:db8:1:aaff::2 saturate the shared /56 cap (8).
		srcA := netip.MustParseAddrPort("[2001:db8:1:aa01::1]:53001")
		srcB := netip.MustParseAddrPort("[2001:db8:1:aaff::2]:53002")
		srcCSame56 := netip.MustParseAddrPort("[2001:db8:1:aa55::9]:53003")
		srcOther56 := netip.MustParseAddrPort("[2001:db8:1:ab00::1]:53004")
		for i := range 8 {
			from := srcA
			if i >= 4 {
				from = srcB
			}
			msg, _ := makeUpd(uint16(i + 1))
			fakeConn.in <- fakeUDPUpdatePacket{msg: msg, from: from}
			<-started
		}
		eventually(t, "same IPv6 /56 holds 8/8 slots as 1 source", func() bool {
			total, sources := updateGateCounts(l.updateGate)
			return total == 8 && sources == 1
		})
		callsAt8 := handlerCalls.Load()

		// 9th UPDATE from a 3rd IP in the same /56 gets immediate SERVFAIL without calling Handler.
		u9, _ := makeUpd(9)
		fakeConn.in <- fakeUDPUpdatePacket{msg: u9, from: srcCSame56}
		rep9 := <-fakeConn.out
		var m9 dns.Message
		must(t, m9.Unpack(rep9.msg))
		if m9.Header.ID != 9 || m9.Header.RCode != dns.RCodeServFail {
			t.Fatalf("9th IPv6 same-/56 UPDATE: id=%d rcode=%s, want id=9 SERVFAIL", m9.Header.ID, m9.Header.RCode)
		}
		if handlerCalls.Load() != callsAt8 {
			t.Fatalf("9th IPv6 same-/56 UPDATE invoked Handler: got %d, want %d", handlerCalls.Load(), callsAt8)
		}

		// A distinct /56 completes signed UPDATE with NOERROR while the first /56 is still saturated at 8/8.
		uOther, macOther := makeUpd(20)
		fakeConn.in <- fakeUDPUpdatePacket{msg: uOther, from: srcOther56}
		repOther := <-fakeConn.out
		var mOther dns.Message
		must(t, mOther.Unpack(repOther.msg))
		if mOther.Header.ID != 20 || mOther.Header.RCode != dns.RCodeNoError {
			t.Fatalf("distinct IPv6 /56 UPDATE: id=%d rcode=%s, want id=20 NOERROR", mOther.Header.ID, mOther.Header.RCode)
		}
		cli.verifyAnswer(t, repOther.msg, macOther, 0)

		unblock()
		for range 8 {
			rep := <-fakeConn.out
			var m dns.Message
			must(t, m.Unpack(rep.msg))
			if m.Header.RCode != dns.RCodeNoError {
				t.Fatalf("drained IPv6 UPDATE id=%d rcode=%s, want NOERROR", m.Header.ID, m.Header.RCode)
			}
		}
		eventually(t, "IPv6 /56 gate drained to 0/0", func() bool {
			total, sources := updateGateCounts(l.updateGate)
			return total == 0 && sources == 0
		})
	})
}

type updateFunc func(ctx context.Context, key TSIGKey, u *dns.Update) dns.RCode

func (f updateFunc) ApplyUpdate(ctx context.Context, key TSIGKey, u *dns.Update) dns.RCode {
	return f(ctx, key, u)
}

func TestUpdatePreEnqueueRateLimitUDPAndTCP(t *testing.T) {
	t.Run("UDP rate-limited source is dropped before l.updates without blocking another source", func(t *testing.T) {
		clock := &sharedClock{t: time.Unix(1_800_000_000, 0).UTC()}
		cli, k := newTSIGClient(t, "udp-rl.example", dns.TSIGHMACSHA256)
		keys := &countingTSIGKeys{inner: newStaticKeys(TSIGKey{Key: k, Zone: name(t, "example"), Account: "admin"})}

		var handlerCalls atomic.Int32
		var dropNext atomic.Bool
		r := NewResponderWithOptions(ResponderOptions{
			Source: testZones(t),
			Logger: &logs{},
			Keys:   keys,
			Update: updateFunc(func(context.Context, TSIGKey, *dns.Update) dns.RCode { return dns.RCodeNoError }),
			Now:    clock.now,
		})

		tun := testTuning()
		tun.now = clock.now
		l := startAt(t, Options{
			Address:          ":0",
			RateLimit:        20,
			RateLimitNetwork: 2,
			Handler: func(buf []byte, q Query) Reply {
				handlerCalls.Add(1)
				if dropNext.Swap(false) {
					return Reply{} // exercises preCharged refund on empty UDP UPDATE reply
				}
				return r.Respond(buf, q)
			},
		}, tun)
		v4Addr, v6Addr := splitV4V6Addrs(t, l.Addrs())

		makeUpd := func(id uint16, extraRecs int) ([]byte, []byte) {
			recs := []dns.Record{{
				Name: name(t, fmt.Sprintf("r%d.example", id)), Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60,
				Data: mustParseData(t, dns.TypeTXT, `"ok"`, "example"),
			}}
			if extraRecs > 0 {
				big := mustParseData(t, dns.TypeTXT, `"`+strings.Repeat("z", 120)+`"`, "example")
				for i := range extraRecs {
					recs = append(recs, dns.Record{
						Name: name(t, fmt.Sprintf("big%d-%d.example", id, i)), Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: big,
					})
				}
			}
			raw := buildUpdate(t, id, "example", dns.TypeSOA, dns.ClassIN, &dns.EDNS{UDPSize: 1232}, nil, recs)
			return cli.sign(t, raw, clock.now())
		}

		udpV4 := dialAddr(t, v4Addr, "udp")
		// 1. Empty reply refunds preCharged unit so both RateLimitNetwork=2 units remain available.
		dropNext.Store(true)
		uDrop, _ := makeUpd(1, 0)
		udpV4.send(uDrop)
		eventually(t, "no-reply UDP UPDATE processed", func() bool { return handlerCalls.Load() == 1 })
		if l.Stats().AnswersDropped != 0 {
			t.Fatalf("no-reply UDP UPDATE incremented AnswersDropped: %d", l.Stats().AnswersDropped)
		}

		// 2. Two unsigned UDP UPDATEs (cost=1 each) consume RateLimitNetwork=2 cleanly (no double debit).
		u1 := buildUpdate(t, 2, "example", dns.TypeSOA, dns.ClassIN, nil, nil, nil)
		u2 := buildUpdate(t, 3, "example", dns.TypeSOA, dns.ClassIN, nil, nil, nil)
		if dns.RCode(udpV4.ask(u1)[3]&0xf) != dns.RCodeRefused {
			t.Fatal("1st UDP UPDATE did not return REFUSED")
		}
		if dns.RCode(udpV4.ask(u2)[3]&0xf) != dns.RCodeRefused {
			t.Fatal("2nd UDP UPDATE did not return REFUSED")
		}
		callsAfter2 := handlerCalls.Load()
		lookupsAfter2 := keys.lookups.Load()

		// 3. Burst of 10 TSIG-signed UDP UPDATEs while saturated must be dropped BEFORE l.updates:
		// zero Handler calls, zero TSIG lookups, zero updateGate slots, AnswersDropped == 10.
		for i := range 10 {
			signed, _ := makeUpd(uint16(10+i), 0)
			udpV4.send(signed)
		}
		eventually(t, "10 pre-limited UDP UPDATEs dropped", func() bool { return l.Stats().AnswersDropped == 10 })
		if handlerCalls.Load() != callsAfter2 || keys.lookups.Load() != lookupsAfter2 {
			t.Fatalf("pre-limited UDP UPDATEs ran work: handler=%d (want %d), lookups=%d (want %d)",
				handlerCalls.Load(), callsAfter2, keys.lookups.Load(), lookupsAfter2)
		}
		if total, sources := updateGateCounts(l.updateGate); total != 0 || sources != 0 {
			t.Fatalf("pre-limited UDP UPDATEs occupied updateGate: total=%d sources=%d", total, sources)
		}

		// 4. Distinct source ::1 still enqueues and completes signed UDP UPDATE with NOERROR.
		uV6, macV6 := makeUpd(50, 0)
		udpV6 := dialAddr(t, v6Addr, "udp")
		ansV6 := udpV6.ask(uV6)
		var mV6 dns.Message
		must(t, mV6.Unpack(ansV6))
		if mV6.Header.RCode != dns.RCodeNoError {
			t.Fatalf("distinct source UDP UPDATE while v4 rate-limited: rcode=%s, want NOERROR", mV6.Header.RCode)
		}
		cli.verifyAnswer(t, ansV6, macV6, 0)

		// 5. After window reset, a heavy TSIG UDP UPDATE (tsigCost > 2) exhausts budget via checkPreCharged
		// so the immediately following UDP UPDATE is pre-dropped before Handler/TSIG.
		clock.add(2 * time.Second)
		heavy, macHeavy := makeUpd(60, 4)
		if tsigCost(len(heavy)) <= 2 {
			t.Fatalf("expected heavy UDP UPDATE tsigCost > 2, got %d", tsigCost(len(heavy)))
		}
		ansHeavy := udpV4.ask(heavy)
		cli.verifyAnswer(t, ansHeavy, macHeavy, 0)
		callsAfterHeavy := handlerCalls.Load()
		lookupsAfterHeavy := keys.lookups.Load()
		dropsBefore := l.Stats().AnswersDropped

		followUp, _ := makeUpd(61, 0)
		udpV4.send(followUp)
		eventually(t, "post-heavy UDP UPDATE pre-dropped", func() bool { return l.Stats().AnswersDropped == dropsBefore+1 })
		if handlerCalls.Load() != callsAfterHeavy || keys.lookups.Load() != lookupsAfterHeavy {
			t.Fatalf("post-heavy UDP UPDATE ran work: handler=%d (want %d), lookups=%d (want %d)",
				handlerCalls.Load(), callsAfterHeavy, keys.lookups.Load(), lookupsAfterHeavy)
		}
	})

	t.Run("checkPreCharged handles nil limiter and equal-answer truncate/drop with cost=1 refund and cost>1 extra charge", func(t *testing.T) {
		var nilLim *limiter
		src := netip.MustParseAddr("192.0.2.10")
		rep := Reply{Name: name(t, "www.example"), RCode: dns.RCodeRefused}
		if got := nilLim.checkPreCharged(src, &rep, true); got != pass {
			t.Fatalf("nil limiter checkPreCharged = %v, want pass", got)
		}

		// Equal=1, All=3: 2nd unsigned equal answer triggers truncate and refunds its 1 network unit.
		lim, _ := newTestLimits(1, 3)
		pc1, ok1 := lim.preAllow(src)
		if !pc1 || !ok1 || lim.checkPreCharged(src, &rep, pc1) != pass {
			t.Fatal("1st equal answer should pass")
		}
		pc2, ok2 := lim.preAllow(src)
		if !pc2 || !ok2 || lim.checkPreCharged(src, &rep, pc2) != truncate {
			t.Fatal("2nd equal answer should truncate")
		}
		pc3, ok3 := lim.preAllow(src)
		if !pc3 || !ok3 || lim.checkPreCharged(src, &rep, pc3) != drop {
			t.Fatal("3rd equal answer should drop")
		}
		if lim.truncated.Load() != 1 || lim.dropped.Load() != 1 {
			t.Fatalf("truncated=%d dropped=%d, want 1/1", lim.truncated.Load(), lim.dropped.Load())
		}
		// Because both unsigned equal rejections refunded their network unit, 2 network units remain for other names!
		other1 := Reply{Name: name(t, "a.example"), RCode: dns.RCodeNoError}
		other2 := Reply{Name: name(t, "b.example"), RCode: dns.RCodeNoError}
		for i, r := range []Reply{other1, other2} {
			pc, ok := lim.preAllow(src)
			if !pc || !ok || lim.checkPreCharged(src, &r, pc) != pass {
				t.Fatalf("other name %d should still have network budget after equal refunds", i+1)
			}
		}

		// Heavy TSIG equal rejection (cost > 1) charges extra cost to all-network bucket so preAllow trips.
		limHeavy, _ := newTestLimits(1, 3)
		heavyRep := Reply{Name: name(t, "t.example"), RCode: dns.RCodeNotAuth, tsigBytes: 1232} // cost=4
		pc, ok := limHeavy.preAllow(src)
		if !pc || !ok {
			t.Fatal("1st heavy preAllow should succeed")
		}
		if got := limHeavy.checkPreCharged(src, &heavyRep, pc); got != pass {
			t.Fatalf("1st heavy checkPreCharged = %v, want pass", got)
		}
		// 4 units already charged to network limit 3 -> next preAllow must fail immediately.
		if _, allowed := limHeavy.preAllow(src); allowed {
			t.Fatal("expected preAllow to fail after heavy TSIG cost exhausted network bucket")
		}

		// Equal rejection on a heavy TSIG packet also charges extra cost to network bucket.
		limEqHeavy, _ := newTestLimits(1, 4)
		pc, ok = limEqHeavy.preAllow(src)
		if !pc || !ok || limEqHeavy.checkPreCharged(src, &rep, pc) != pass {
			t.Fatal("warmup equal answer should pass")
		}
		pc, ok = limEqHeavy.preAllow(src)
		if !pc || !ok || limEqHeavy.checkPreCharged(src, &heavyRep, pc) != pass {
			t.Fatal("different name heavy answer should pass")
		}
		// Now exhaust equal on rep with a heavy signed reply of the same name/rcode.
		limEqHeavy2, _ := newTestLimits(1, 4)
		pc, ok = limEqHeavy2.preAllow(src)
		if !pc || !ok || limEqHeavy2.checkPreCharged(src, &rep, pc) != pass {
			t.Fatal("warmup equal answer 2 should pass")
		}
		heavySame := Reply{Name: rep.Name, RCode: rep.RCode, tsigBytes: 1232} // cost=4, hits equal!
		pc, ok = limEqHeavy2.preAllow(src)
		if !pc || !ok || limEqHeavy2.checkPreCharged(src, &heavySame, pc) != truncate {
			t.Fatal("2nd same-key heavy answer should hit equal truncate")
		}
		if _, allowed := limEqHeavy2.preAllow(src); allowed {
			t.Fatal("expected heavy equal rejection to charge remaining TSIG cost and trip preAllow")
		}
	})

	t.Run("TCP rate-limited UPDATE is rejected before l.updates while TCP QUERY and other sources stay unaffected", func(t *testing.T) {
		clock := &sharedClock{t: time.Unix(1_800_000_000, 0).UTC()}
		cli, k := newTSIGClient(t, "tcp-rl.example", dns.TSIGHMACSHA512)
		keys := &countingTSIGKeys{inner: newStaticKeys(TSIGKey{Key: k, Zone: name(t, "example"), Account: "admin"})}

		var handlerCalls atomic.Int32
		var dropNext atomic.Bool
		r := NewResponderWithOptions(ResponderOptions{
			Source: testZones(t),
			Logger: &logs{},
			Keys:   keys,
			Update: updateFunc(func(context.Context, TSIGKey, *dns.Update) dns.RCode { return dns.RCodeNoError }),
			Now:    clock.now,
		})

		tun := testTuning()
		tun.now = clock.now
		l := startAt(t, Options{
			Address:          ":0",
			RateLimit:        20,
			RateLimitNetwork: 2,
			Handler: func(buf []byte, q Query) Reply {
				handlerCalls.Add(1)
				if isUpdateMessage(q.Message) && dropNext.Swap(false) {
					return Reply{} // exercises preCharged refund on empty TCP UPDATE reply
				}
				return r.Respond(buf, q)
			},
		}, tun)
		v4Addr, v6Addr := splitV4V6Addrs(t, l.Addrs())

		makeUpd := func(id uint16, extraRecs int) ([]byte, []byte) {
			recs := []dns.Record{{
				Name: name(t, fmt.Sprintf("t%d.example", id)), Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60,
				Data: mustParseData(t, dns.TypeTXT, `"ok"`, "example"),
			}}
			if extraRecs > 0 {
				big := mustParseData(t, dns.TypeTXT, `"`+strings.Repeat("y", 200)+`"`, "example")
				for i := range extraRecs {
					recs = append(recs, dns.Record{
						Name: name(t, fmt.Sprintf("tbig%d-%d.example", id, i)), Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: big,
					})
				}
			}
			raw := buildUpdate(t, id, "example", dns.TypeSOA, dns.ClassIN, nil, nil, recs)
			return cli.sign(t, raw, clock.now())
		}

		// 1. Empty reply on TCP UPDATE refunds preCharged unit so both RateLimitNetwork=2 units remain usable.
		dropNext.Store(true)
		cDrop := dialAddr(t, v4Addr, "tcp")
		cDrop.send(buildUpdate(t, 1, "example", dns.TypeSOA, dns.ClassIN, nil, nil, nil))
		if _, err := cDrop.Read(make([]byte, 64)); err == nil {
			t.Fatal("expected empty-reply TCP UPDATE connection to close")
		}
		eventually(t, "empty TCP UPDATE handled", func() bool { return handlerCalls.Load() == 1 })
		if l.tcpUpdateLimiter.dropped.Load() != 0 || l.Stats().AnswersDropped != 0 {
			t.Fatalf("empty TCP UPDATE incremented drops: tcpUpdateLimiter=%d Stats().AnswersDropped=%d",
				l.tcpUpdateLimiter.dropped.Load(), l.Stats().AnswersDropped)
		}

		// 2. Two unsigned TCP UPDATEs consume RateLimitNetwork=2 without double debit.
		cV4 := dialAddr(t, v4Addr, "tcp")
		for i := range 2 {
			rep := cV4.ask(buildUpdate(t, uint16(10+i), "example", dns.TypeSOA, dns.ClassIN, nil, nil, nil))
			if dns.RCode(rep[3]&0xf) != dns.RCodeRefused {
				t.Fatalf("TCP UPDATE %d rcode=%s, want REFUSED", i+1, dns.RCode(rep[3]&0xf))
			}
		}
		callsAfter2 := handlerCalls.Load()
		lookupsAfter2 := keys.lookups.Load()

		// 3. 3rd signed TCP UPDATE from 127.0.0.1 is rejected BEFORE l.updates (zero Handler/TSIG/gate work).
		u3, _ := makeUpd(12, 0)
		cV4.send(u3)
		if _, err := cV4.Read(make([]byte, 64)); err == nil {
			t.Fatal("expected rate-limited 3rd TCP UPDATE to be dropped and close connection")
		}
		eventually(t, "tcpUpdateLimiter drop counted in Stats", func() bool {
			return l.tcpUpdateLimiter.dropped.Load() == 1 && l.Stats().AnswersDropped == 1
		})
		if handlerCalls.Load() != callsAfter2 || keys.lookups.Load() != lookupsAfter2 {
			t.Fatalf("pre-limited TCP UPDATE ran work: handler=%d (want %d), lookups=%d (want %d)",
				handlerCalls.Load(), callsAfter2, keys.lookups.Load(), lookupsAfter2)
		}
		if total, sources := updateGateCounts(l.updateGate); total != 0 || sources != 0 {
			t.Fatalf("pre-limited TCP UPDATE occupied updateGate: total=%d sources=%d", total, sources)
		}

		// 4. Plain TCP QUERY from the SAME rate-limited 127.0.0.1 is NEVER limited (make load / make dot-doh contract).
		cQuery := dialAddr(t, v4Addr, "tcp")
		for i := range 10 {
			got := show(t, cQuery.ask(withID(ask("www.example", dns.TypeA).pack(t), i+1)))
			if got != "NOERROR AA | www.example. A 192.0.2.1;" {
				t.Fatalf("plain TCP QUERY %d while TCP UPDATE limited: %s", i+1, got)
			}
		}

		// 5. Distinct source ::1 still completes signed TCP UPDATE with NOERROR.
		uV6, macV6 := makeUpd(50, 0)
		cV6 := dialAddr(t, v6Addr, "tcp")
		ansV6 := cV6.ask(uV6)
		var mV6 dns.Message
		must(t, mV6.Unpack(ansV6))
		if mV6.Header.RCode != dns.RCodeNoError {
			t.Fatalf("distinct source TCP UPDATE while v4 rate-limited: rcode=%s, want NOERROR", mV6.Header.RCode)
		}
		cli.verifyAnswer(t, ansV6, macV6, 0)

		// 6. After window reset, a heavy TSIG TCP UPDATE (tsigCost > 2) charges extra cost in postAllow
		// so the immediately following TCP UPDATE trips preAllow before Handler/TSIG.
		clock.add(2 * time.Second)
		heavy, macHeavy := makeUpd(60, 6)
		if tsigCost(len(heavy)) <= 2 {
			t.Fatalf("expected heavy TCP UPDATE tsigCost > 2, got %d", tsigCost(len(heavy)))
		}
		cHeavy := dialAddr(t, v4Addr, "tcp")
		ansHeavy := cHeavy.ask(heavy)
		cli.verifyAnswer(t, ansHeavy, macHeavy, 0)
		callsAfterHeavy := handlerCalls.Load()
		lookupsAfterHeavy := keys.lookups.Load()
		dropsBefore := l.tcpUpdateLimiter.dropped.Load()
		statsDropsBefore := l.Stats().AnswersDropped
		if statsDropsBefore != dropsBefore {
			t.Fatalf("Stats().AnswersDropped = %d, want %d (tcpUpdateLimiter.dropped)", statsDropsBefore, dropsBefore)
		}

		followUp, _ := makeUpd(61, 0)
		cHeavy.send(followUp)
		if _, err := cHeavy.Read(make([]byte, 64)); err == nil {
			t.Fatal("expected post-heavy TCP UPDATE to be pre-limited")
		}
		eventually(t, "post-heavy TCP UPDATE pre-dropped in Stats", func() bool {
			return l.tcpUpdateLimiter.dropped.Load() == dropsBefore+1 && l.Stats().AnswersDropped == statsDropsBefore+1
		})
		if handlerCalls.Load() != callsAfterHeavy || keys.lookups.Load() != lookupsAfterHeavy {
			t.Fatalf("post-heavy TCP UPDATE ran work: handler=%d (want %d), lookups=%d (want %d)",
				handlerCalls.Load(), callsAfterHeavy, keys.lookups.Load(), lookupsAfterHeavy)
		}
	})
}

type finishedZonesSpyStore struct {
	*store.Store
	mu       sync.Mutex
	finished []store.Key
	resigned []store.Key
}

func (f *finishedZonesSpyStore) SecureZones() []store.SecureZone {
	all := f.Store.SecureZones()
	// Place all default zones before all named views so two default zones finish before any
	// named view of the first zone is evaluated in tend().
	defaults := make([]store.SecureZone, 0, len(all))
	views := make([]store.SecureZone, 0, len(all))
	for _, z := range all {
		if z.Key.View == "" {
			defaults = append(defaults, z)
		} else {
			views = append(views, z)
		}
	}
	return append(defaults, views...)
}

func (f *finishedZonesSpyStore) ChangeDNSSEC(ctx context.Context, c store.DNSSECChange) (store.Result, error) {
	if c.Action == store.FinishDNSSEC {
		f.mu.Lock()
		f.finished = append(f.finished, c.Zone)
		f.mu.Unlock()
	}
	return f.Store.ChangeDNSSEC(ctx, c)
}

func (f *finishedZonesSpyStore) Resign(ctx context.Context, zones ...store.Key) ([]store.NotSigned, error) {
	f.mu.Lock()
	f.resigned = append(f.resigned, zones...)
	f.mu.Unlock()
	return f.Store.Resign(ctx, zones...)
}

func (f *finishedZonesSpyStore) reset() {
	f.mu.Lock()
	f.finished = nil
	f.resigned = nil
	f.mu.Unlock()
}

func TestTendFinishedZonesSkipsRedundantViewResign(t *testing.T) {
	s := newSigning(t)
	for _, z := range []string{"alpha", "beta", "gamma"} {
		s.zone(z, 2)
		s.set(z, "www", dns.TypeA, "192.0.2.1")
		s.addView(z, "internal", store.ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}})
		s.setView(z, "internal", "www", dns.TypeA, "10.0.0.1")
	}
	spy := &finishedZonesSpyStore{Store: s.Store}
	tun := s.tuning()
	tun.check = time.Hour
	signer := newSigner(SignerOptions{Store: spy, Logger: s.log, Memory: s.limit}, tun)
	s.Signer = signer
	must(t, s.Start(t.Context()))
	t.Cleanup(func() {
		s.slices.Store(unlimited)
		must(t, signer.Shutdown(context.Background()))
	})

	// Enable and confirm DNSSEC on all three zones.
	for _, z := range []string{"alpha", "beta", "gamma"} {
		s.step(z, store.EnableDNSSEC)
	}
	s.pass(time.Hour)
	for _, z := range []string{"alpha", "beta", "gamma"} {
		s.step(z, store.ConfirmDS)
	}
	s.pass(0)

	// Roll+Cancel alpha and beta so both have a spare key still signing both default and "internal" views.
	for _, z := range []string{"alpha", "beta"} {
		s.step(z, store.RollDNSSECKey)
		s.step(z, store.CancelDNSSEC)
	}
	s.pass(0)

	// Roll+Cancel gamma as well; then jump clock past spareKept (30d) for alpha & beta while keeping
	// gamma's spare key above 24h (needs resign) but below 30d (not yet finishable).
	s.ran.Add(int64(29 * 24 * time.Hour))
	s.clock.add(29 * 24 * time.Hour)
	// Update alpha/beta wait elapsed to 29d without resigning yet by running count once, then add gamma's spare.
	s.count(s.SecureZones())
	s.step("gamma", store.RollDNSSECKey)
	s.step("gamma", store.CancelDNSSEC)
	s.count(s.SecureZones())

	// Advance 25h: alpha & beta reach 30d+1h (finishable AND !spareSigns), gamma reaches 25h (!spareSigns, NOT finishable).
	// Critically, alpha & beta named views are STILL signed with their spare key in this snapshot!
	s.ran.Add(int64(25 * time.Hour))
	s.clock.add(25 * time.Hour)

	spy.reset()
	s.tend(t.Context())

	spy.mu.Lock()
	finished := slices.Clone(spy.finished)
	resigned := slices.Clone(spy.resigned)
	spy.mu.Unlock()

	alphaDef := store.ZoneKey(name(t, "alpha"))
	betaDef := store.ZoneKey(name(t, "beta"))
	alphaView := store.ZoneViewKey(name(t, "alpha"), "internal")
	betaView := store.ZoneViewKey(name(t, "beta"), "internal")
	gammaDef := store.ZoneKey(name(t, "gamma"))
	gammaView := store.ZoneViewKey(name(t, "gamma"), "internal")

	if !slices.Contains(finished, alphaDef) || !slices.Contains(finished, betaDef) {
		t.Fatalf("expected both alpha and beta default zones to finish in one tend pass, got finished=%v", finished)
	}
	if slices.Contains(resigned, alphaView) || slices.Contains(resigned, betaView) {
		t.Fatalf("redundant Resign called for finished zone view(s): resigned=%v (must exclude %s and %s)",
			resigned, alphaView, betaView)
	}
	if !slices.Contains(resigned, gammaDef) || !slices.Contains(resigned, gammaView) {
		t.Fatalf("expected unfinished gamma default and view to resign after 25h spare wait, got resigned=%v", resigned)
	}
}

// buildLargeSignedUpdate constructs a valid TSIG-signed DNS UPDATE adding one TXT record for owner
// padded to >= 1024 bytes (and <= MaxUDPSize) so tsigCost >= 4 across UDP, TCP, DoT, and DoH.
func buildLargeSignedUpdate(t testing.TB, cli testTSIGClient, at time.Time, id uint16, owner, val string) (msg, reqMAC []byte) {
	t.Helper()
	pad := strings.Repeat("p", 230)
	txtText := fmt.Sprintf("%q %q %q %q %q", val, pad, pad, pad, pad)
	raw := buildUpdate(t, id, "example", dns.TypeSOA, dns.ClassIN, &dns.EDNS{UDPSize: MaxUDPSize}, nil, []dns.Record{
		{
			Name:  name(t, owner),
			Type:  dns.TypeTXT,
			Class: dns.ClassIN,
			TTL:   60,
			Data:  mustParseData(t, dns.TypeTXT, txtText, "example"),
		},
	})
	msg, reqMAC = cli.sign(t, raw, at)
	if len(msg) < 1024 || len(msg) > MaxUDPSize {
		t.Fatalf("expected large signed UPDATE in [1024, %d], got %d bytes", MaxUDPSize, len(msg))
	}
	if got := tsigCost(len(msg)); got < 4 {
		t.Fatalf("expected large signed UPDATE tsigCost >= 4, got %d (len=%d)", got, len(msg))
	}
	return msg, reqMAC
}

func TestCommittedUpdateFlagAndLimiterSemantics(t *testing.T) {
	t.Run("committedUpdate flag is set only on accepted NOERROR DNS UPDATE", func(t *testing.T) {
		env := newUpdateEnv(t)
		hs := &hookStore{Store: env.store}
		uh := NewUpdateHandler(hs, env.auth, &logs{})
		if su, ok := uh.(*storeUpdater); ok {
			su.now = env.now
		}
		env.resp.update = uh

		edKey := env.addKey("ed-flag.example", "example", "editor", dns.TSIGHMACSHA256, false, "")
		otherKey := env.addKey("oth-flag.other", "other", "admin", dns.TSIGHMACSHA256, false, "")
		unknownKey, _ := newTSIGClient(t, "unk-flag.example", dns.TSIGHMACSHA256)
		txt := mustParseData(t, dns.TypeTXT, `"v1"`, "example")

		// 1. Committed UPDATE -> NOERROR with committedUpdate == true.
		rep, _ := env.sendUpdate(edKey, TCP, "example", nil, []dns.Record{
			{Name: name(t, "flag-ok.example"), Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: txt},
		})
		if rep.RCode != dns.RCodeNoError || !rep.committedUpdate {
			t.Fatalf("committed UPDATE: rcode=%s committedUpdate=%v, want NOERROR/true", rep.RCode, rep.committedUpdate)
		}

		// 2. Accepted no-op UPDATE -> NOERROR with committedUpdate == true.
		rep, _ = env.sendUpdate(edKey, UDP, "example", nil, []dns.Record{
			{Name: name(t, "flag-absent.example"), Type: dns.TypeTXT, Class: dns.ClassANY},
		})
		if rep.RCode != dns.RCodeNoError || !rep.committedUpdate {
			t.Fatalf("no-op UPDATE: rcode=%s committedUpdate=%v, want NOERROR/true", rep.RCode, rep.committedUpdate)
		}

		// 3. Normal QUERY (NOERROR) -> committedUpdate == false.
		qRep := respond(t, env.resp, ask("www.example", dns.TypeA).pack(t), UDP)
		if qRep.RCode != dns.RCodeNoError || qRep.committedUpdate {
			t.Fatalf("normal QUERY: rcode=%s committedUpdate=%v, want NOERROR/false", qRep.RCode, qRep.committedUpdate)
		}

		// 4. Unsigned UPDATE -> REFUSED with committedUpdate == false.
		rawUnsigned := buildUpdate(t, 0x6001, "example", dns.TypeSOA, dns.ClassIN, nil, nil, nil)
		if r := respond(t, env.resp, rawUnsigned, UDP); r.RCode != dns.RCodeRefused || r.committedUpdate {
			t.Fatalf("unsigned UPDATE: rcode=%s committedUpdate=%v, want REFUSED/false", r.RCode, r.committedUpdate)
		}

		// 5. Invalid TSIG UPDATE -> NOTAUTH with committedUpdate == false.
		badSigned, _ := unknownKey.sign(t, rawUnsigned, env.tick())
		if r := respond(t, env.resp, badSigned, TCP); r.RCode != dns.RCodeNotAuth || r.committedUpdate {
			t.Fatalf("invalid TSIG UPDATE: rcode=%s committedUpdate=%v, want NOTAUTH/false", r.RCode, r.committedUpdate)
		}

		// 6. Out-of-scope UPDATE -> REFUSED with committedUpdate == false.
		if r, _ := env.sendUpdate(otherKey, TCP, "example", nil, []dns.Record{
			{Name: name(t, "flag-refused.example"), Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: txt},
		}); r.RCode != dns.RCodeRefused || r.committedUpdate {
			t.Fatalf("out-of-scope UPDATE: rcode=%s committedUpdate=%v, want REFUSED/false", r.RCode, r.committedUpdate)
		}

		// 7. Unhosted zone UPDATE -> NOTAUTH with committedUpdate == false.
		if r, _ := env.sendUpdate(edKey, UDP, "missing.test", nil, nil); r.RCode != dns.RCodeNotAuth || r.committedUpdate {
			t.Fatalf("unhosted zone UPDATE: rcode=%s committedUpdate=%v, want NOTAUTH/false", r.RCode, r.committedUpdate)
		}

		// 8. Failed prerequisite UPDATE -> NXDOMAIN with committedUpdate == false.
		if r, _ := env.sendUpdate(edKey, UDP, "example", []dns.Record{
			{Name: name(t, "missing-prereq.example"), Type: dns.TypeANY, Class: dns.ClassANY},
		}, nil); r.RCode != dns.RCodeNXDomain || r.committedUpdate {
			t.Fatalf("failed prereq UPDATE: rcode=%s committedUpdate=%v, want NXDOMAIN/false", r.RCode, r.committedUpdate)
		}

		// 9. Malformed UPDATE -> FORMERR with committedUpdate == false.
		rawBadZone := buildUpdate(t, 0x6002, "example", dns.TypeA, dns.ClassIN, nil, nil, nil)
		signedBadZone, _ := edKey.sign(t, rawBadZone, env.tick())
		if r := respond(t, env.resp, signedBadZone, UDP); r.RCode != dns.RCodeFormErr || r.committedUpdate {
			t.Fatalf("malformed UPDATE: rcode=%s committedUpdate=%v, want FORMERR/false", r.RCode, r.committedUpdate)
		}

		// 10. Storage failure UPDATE -> SERVFAIL with committedUpdate == false.
		hs.writesErr = store.ErrWritesStopped
		rFail, _ := env.sendUpdate(edKey, TCP, "example", nil, []dns.Record{
			{Name: name(t, "flag-servfail.example"), Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: txt},
		})
		hs.writesErr = nil
		if rFail.RCode != dns.RCodeServFail || rFail.committedUpdate {
			t.Fatalf("writes-stopped UPDATE: rcode=%s committedUpdate=%v, want SERVFAIL/false", rFail.RCode, rFail.committedUpdate)
		}
	})

	t.Run("postAllow, checkPreCharged, and check never drop committedUpdate while still charging TSIG cost to network bucket", func(t *testing.T) {
		src := netip.MustParseAddr("192.0.2.50")
		exemptIP := netip.MustParseAddr("198.51.100.50")
		exemptPrefix := netip.MustParsePrefix("198.51.100.0/24")
		committed := Reply{RCode: dns.RCodeNoError, tsigBytes: 1100, committedUpdate: true} // cost = 4

		// 1. postAllow with preCharged=true: bypasses equal=2, charges cost-1=3 to all=10 -> 3 pass (total 12 > 10), 4th preAllow blocked.
		lim, _ := newTestLimits(2, 10, exemptPrefix)
		for i := range 3 {
			pc, ok := lim.preAllow(src)
			if !pc || !ok {
				t.Fatalf("postAllow preCharged #%d: preAllow=(%v, %v), want (true, true)", i+1, pc, ok)
			}
			if !lim.postAllow(src, &committed, pc) {
				t.Fatalf("postAllow preCharged #%d dropped committed UPDATE", i+1)
			}
		}
		if lim.dropped.Load() != 0 {
			t.Fatalf("postAllow preCharged dropped=%d, want 0", lim.dropped.Load())
		}
		if _, allowed := lim.preAllow(src); allowed {
			t.Fatal("postAllow did not charge extra TSIG cost to network bucket: 4th preAllow unexpectedly allowed")
		}
		// Exempt source is never charged or limited.
		for range 10 {
			if !lim.postAllow(exemptIP, &committed, false) {
				t.Fatal("postAllow dropped exempt committed UPDATE")
			}
			if pc, ok := lim.preAllow(exemptIP); pc || !ok {
				t.Fatalf("exempt preAllow=(%v, %v), want (false, true)", pc, ok)
			}
		}

		// 2. postAllow with preCharged=false: charges full cost=4 to all=10 -> after 3 calls (12 > 10), preAllow blocks.
		limNoPC, _ := newTestLimits(2, 10)
		for i := range 3 {
			if !limNoPC.postAllow(src, &committed, false) {
				t.Fatalf("postAllow !preCharged #%d dropped committed UPDATE", i+1)
			}
		}
		if limNoPC.dropped.Load() != 0 {
			t.Fatalf("postAllow !preCharged dropped=%d, want 0", limNoPC.dropped.Load())
		}
		if _, allowed := limNoPC.preAllow(src); allowed {
			t.Fatal("postAllow !preCharged did not charge full TSIG cost to network bucket")
		}

		// 3. postAllow equal-only (all=0): never drops committedUpdate even well past equal=2.
		limEqOnly, _ := newTestLimits(2, 0)
		for i := range 15 {
			if !limEqOnly.postAllow(src, &committed, false) {
				t.Fatalf("postAllow equal-only #%d dropped committed UPDATE", i+1)
			}
		}
		if limEqOnly.dropped.Load() != 0 {
			t.Fatalf("postAllow equal-only dropped=%d, want 0", limEqOnly.dropped.Load())
		}

		// 4. checkPreCharged with preCharged=true: bypasses equal=2, charges cost-1=3 to all=10 -> 3 pass, 4th preAllow blocked.
		limUDP, _ := newTestLimits(2, 10, exemptPrefix)
		for i := range 3 {
			pc, ok := limUDP.preAllow(src)
			if !pc || !ok {
				t.Fatalf("checkPreCharged #%d: preAllow=(%v, %v), want (true, true)", i+1, pc, ok)
			}
			if v := limUDP.checkPreCharged(src, &committed, pc); v != pass {
				t.Fatalf("checkPreCharged #%d = %v, want pass", i+1, v)
			}
		}
		if limUDP.truncated.Load() != 0 || limUDP.dropped.Load() != 0 {
			t.Fatalf("checkPreCharged truncated=%d dropped=%d, want 0/0", limUDP.truncated.Load(), limUDP.dropped.Load())
		}
		if _, allowed := limUDP.preAllow(src); allowed {
			t.Fatal("checkPreCharged did not charge extra TSIG cost to network bucket: 4th preAllow unexpectedly allowed")
		}
		for range 10 {
			if v := limUDP.checkPreCharged(exemptIP, &committed, true); v != pass {
				t.Fatalf("checkPreCharged exempt = %v, want pass", v)
			}
			if v := limUDP.checkPreCharged(exemptIP, &committed, false); v != pass {
				t.Fatalf("check exempt = %v, want pass", v)
			}
		}

		// 5. checkPreCharged with preCharged=false (delegates to check): charges full cost=4 to all=10 -> 3 pass, next preAllow blocked.
		limUDPNoPC, _ := newTestLimits(2, 10)
		for i := range 3 {
			if v := limUDPNoPC.checkPreCharged(src, &committed, false); v != pass {
				t.Fatalf("checkPreCharged !preCharged #%d = %v, want pass", i+1, v)
			}
		}
		if limUDPNoPC.truncated.Load() != 0 || limUDPNoPC.dropped.Load() != 0 {
			t.Fatalf("checkPreCharged !preCharged truncated=%d dropped=%d, want 0/0", limUDPNoPC.truncated.Load(), limUDPNoPC.dropped.Load())
		}
		if _, allowed := limUDPNoPC.preAllow(src); allowed {
			t.Fatal("check did not charge full TSIG cost to network bucket")
		}

		// 6. checkPreCharged equal-only (all=0): never truncates or drops committedUpdate.
		limUDPEqOnly, _ := newTestLimits(2, 0)
		for i := range 15 {
			if v := limUDPEqOnly.checkPreCharged(src, &committed, false); v != pass {
				t.Fatalf("checkPreCharged equal-only #%d = %v, want pass", i+1, v)
			}
		}
		if limUDPEqOnly.truncated.Load() != 0 || limUDPEqOnly.dropped.Load() != 0 {
			t.Fatalf("checkPreCharged equal-only truncated=%d dropped=%d, want 0/0", limUDPEqOnly.truncated.Load(), limUDPEqOnly.dropped.Load())
		}
	})
}

func TestCommittedUpdateNeverDroppedTCPAndUDP(t *testing.T) {
	// 1. Burst of 15 valid large (>= 1024 B, tsigCost >= 4) TSIG-signed UPDATEs over TCP and UDP
	// under RateLimit=4, RateLimit=20 (RateLimitNetwork=200), and equal-only (RateLimit=4, RateLimitNetwork=0):
	// every single committed UPDATE (15/15) must receive NOERROR without connection drop, TC=1, or silent drop.
	for _, cfg := range []struct {
		label      string
		rateLimit  int
		networkLim int
	}{
		{"equal=4 network=200", 4, 200},
		{"equal=20 network=200", 20, 200},
		{"equal=4 network=0", 4, 0},
	} {
		t.Run("burst 15 over TCP and UDP "+cfg.label, func(t *testing.T) {
			env := newUpdateEnv(t)
			clock := &sharedClock{t: time.Unix(1_800_000_000, 0).UTC()}
			env.nowSec.Store(clock.now().Unix())
			env.resp.now = clock.now
			if su, ok := env.resp.update.(*storeUpdater); ok {
				su.now = clock.now
			}
			env.resp.replay.reset(clock.now().Add(-time.Second))
			edCli := env.addKey("burst-ed.example", "example", "editor", dns.TSIGHMACSHA256, false, "")

			tun := testTuning()
			tun.now = clock.now
			l := startAt(t, Options{
				Address:          "127.0.0.1:0",
				Handler:          env.resp.Respond,
				RateLimit:        cfg.rateLimit,
				RateLimitNetwork: cfg.networkLim,
			}, tun)

			// TCP: 15/15 on a single persistent connection without closing it.
			tcpConn := dial(t, l, "tcp")
			for i := range 15 {
				owner := fmt.Sprintf("tcp-burst-%d.example", i)
				val := fmt.Sprintf("tcp-val-%d", i)
				msg, mac := buildLargeSignedUpdate(t, edCli, clock.now(), uint16(100+i), owner, val)
				ans := tcpConn.ask(msg)
				var rm dns.Message
				must(t, rm.Unpack(ans))
				if rm.Header.RCode != dns.RCodeNoError || rm.Header.Truncated {
					t.Fatalf("TCP burst #%d: rcode=%s tc=%v, want NOERROR/false", i+1, rm.Header.RCode, rm.Header.Truncated)
				}
				edCli.verifyAnswer(t, ans, mac, 0)
			}
			// Connection must still be open and serving normal queries after all 15 committed UPDATEs.
			if got := show(t, tcpConn.ask(ask("tcp-burst-14.example", dns.TypeTXT).pack(t))); !strings.Contains(got, `"tcp-val-14"`) {
				t.Fatalf("TCP post-burst query on same connection: %s", got)
			}

			// UDP: 15/15 without TC=1 or silent drop.
			udpConn := dial(t, l, "udp")
			for i := range 15 {
				owner := fmt.Sprintf("udp-burst-%d.example", i)
				val := fmt.Sprintf("udp-val-%d", i)
				msg, mac := buildLargeSignedUpdate(t, edCli, clock.now(), uint16(200+i), owner, val)
				ans := udpConn.ask(msg)
				var rm dns.Message
				must(t, rm.Unpack(ans))
				if rm.Header.RCode != dns.RCodeNoError || rm.Header.Truncated {
					t.Fatalf("UDP burst #%d: rcode=%s tc=%v, want NOERROR/false", i+1, rm.Header.RCode, rm.Header.Truncated)
				}
				edCli.verifyAnswer(t, ans, mac, 0)
			}

			if s := l.Stats(); s.AnswersDropped != 0 || s.AnswersTruncated != 0 {
				t.Fatalf("burst stats: dropped=%d truncated=%d, want 0/0", s.AnswersDropped, s.AnswersTruncated)
			}
			// Verify all 30 committed records exist in SQLite-backed zones.
			for i := range 15 {
				for _, prefix := range []string{"tcp", "udp"} {
					owner := fmt.Sprintf("%s-burst-%d.example", prefix, i)
					want := fmt.Sprintf(`"%s-val-%d"`, prefix, i)
					got := show(t, respond(t, env.resp, ask(owner, dns.TypeTXT).pack(t), TCP).Message)
					if !strings.Contains(got, want) {
						t.Fatalf("committed record %s missing in store: %s", owner, got)
					}
				}
			}
		})
	}

	// 2. Extra TSIG cost of committed UPDATEs is still debited against l.all so exceeding
	// RateLimitNetwork blocks the next UPDATE in preAllow BEFORE writing to SQLite.
	t.Run("TSIG extra cost blocks subsequent UPDATE in preAllow before SQLite commit over TCP and UDP", func(t *testing.T) {
		env := newUpdateEnv(t)
		clock := &sharedClock{t: time.Unix(1_800_000_000, 0).UTC()}
		env.nowSec.Store(clock.now().Unix())
		env.resp.now = clock.now
		if su, ok := env.resp.update.(*storeUpdater); ok {
			su.now = clock.now
		}
		env.resp.replay.reset(clock.now().Add(-time.Second))
		edCli := env.addKey("netcap-ed.example", "example", "editor", dns.TSIGHMACSHA256, false, "")

		tun := testTuning()
		tun.now = clock.now
		l := startAt(t, Options{
			Address:          "127.0.0.1:0",
			Handler:          env.resp.Respond,
			RateLimit:        4,
			RateLimitNetwork: 10, // 3 large UPDATEs at tsigCost=4 debit 12 > 10 -> 4th must trip preAllow!
		}, tun)

		// TCP: 3 large UPDATEs commit and receive NOERROR; 4th trips preAllow with ZERO SQLite write.
		tcpConn := dial(t, l, "tcp")
		for i := range 3 {
			owner := fmt.Sprintf("tcp-ok-%d.example", i)
			msg, mac := buildLargeSignedUpdate(t, edCli, clock.now(), uint16(300+i), owner, "ok")
			ans := tcpConn.ask(msg)
			var rm dns.Message
			must(t, rm.Unpack(ans))
			if rm.Header.RCode != dns.RCodeNoError {
				t.Fatalf("TCP committed #%d: rcode=%s, want NOERROR", i+1, rm.Header.RCode)
			}
			edCli.verifyAnswer(t, ans, mac, 0)
		}
		blockedTCP, _ := buildLargeSignedUpdate(t, edCli, clock.now(), 399, "blocked-tcp.example", "must-not-write")
		tcpConn.send(blockedTCP)
		if _, err := tcpConn.Read(make([]byte, 64)); err == nil {
			t.Fatal("expected 4th TCP UPDATE exceeding RateLimitNetwork via TSIG cost to be dropped in preAllow")
		}
		eventually(t, "4th TCP UPDATE pre-dropped", func() bool {
			return l.tcpUpdateLimiter.dropped.Load() == 1
		})
		if got := show(t, respond(t, env.resp, ask("blocked-tcp.example", dns.TypeTXT).pack(t), UDP).Message); !strings.HasPrefix(got, "NXDOMAIN") {
			t.Fatalf("preAllow-blocked TCP UPDATE unexpectedly wrote to SQLite: %s", got)
		}

		// UDP: 3 large UPDATEs commit and receive NOERROR; 4th trips preAllow with ZERO SQLite write.
		udpConn := dial(t, l, "udp")
		for i := range 3 {
			owner := fmt.Sprintf("udp-ok-%d.example", i)
			msg, mac := buildLargeSignedUpdate(t, edCli, clock.now(), uint16(400+i), owner, "ok")
			ans := udpConn.ask(msg)
			var rm dns.Message
			must(t, rm.Unpack(ans))
			if rm.Header.RCode != dns.RCodeNoError || rm.Header.Truncated {
				t.Fatalf("UDP committed #%d: rcode=%s tc=%v, want NOERROR/false", i+1, rm.Header.RCode, rm.Header.Truncated)
			}
			edCli.verifyAnswer(t, ans, mac, 0)
		}
		blockedUDP, _ := buildLargeSignedUpdate(t, edCli, clock.now(), 499, "blocked-udp.example", "must-not-write")
		udpConn.send(blockedUDP)
		eventually(t, "4th UDP UPDATE pre-dropped", func() bool {
			return l.limiter.dropped.Load() == 1
		})
		if got := show(t, respond(t, env.resp, ask("blocked-udp.example", dns.TypeTXT).pack(t), UDP).Message); !strings.HasPrefix(got, "NXDOMAIN") {
			t.Fatalf("preAllow-blocked UDP UPDATE unexpectedly wrote to SQLite: %s", got)
		}
	})

	// 3. Refused/invalid UPDATEs (REFUSED and NOTAUTH) remain rate-limited by equal + all over TCP and UDP.
	t.Run("refused and NOTAUTH UPDATEs remain rate-limited by equal bucket over TCP and UDP", func(t *testing.T) {
		env := newUpdateEnv(t)
		clock := &sharedClock{t: time.Unix(1_800_000_000, 0).UTC()}
		env.nowSec.Store(clock.now().Unix())
		env.resp.now = clock.now
		if su, ok := env.resp.update.(*storeUpdater); ok {
			su.now = clock.now
		}
		env.resp.replay.reset(clock.now().Add(-time.Second))
		otherCli := env.addKey("ref-oth.other", "other", "admin", dns.TSIGHMACSHA256, false, "")
		unknownCli, _ := newTSIGClient(t, "ref-unk.example", dns.TSIGHMACSHA256)

		tun := testTuning()
		tun.now = clock.now
		l := startAt(t, Options{
			Address:          "127.0.0.1:0",
			Handler:          env.resp.Respond,
			RateLimit:        4, // small signed UPDATE has tsigCost=2 -> 2 pass per equal key, 3rd limited
			RateLimitNetwork: 200,
		}, tun)

		makeSmall := func(cli testTSIGClient, id uint16) []byte {
			raw := buildUpdate(t, id, "example", dns.TypeSOA, dns.ClassIN, nil, nil, nil)
			signed, _ := cli.sign(t, raw, clock.now())
			return signed
		}

		// TCP REFUSED: 2 pass, 3rd dropped by equal.
		cRef := dial(t, l, "tcp")
		for i := range 2 {
			rep := cRef.ask(makeSmall(otherCli, uint16(500+i)))
			if dns.RCode(rep[3]&0xf) != dns.RCodeRefused {
				t.Fatalf("TCP REFUSED #%d: rcode=%s, want REFUSED", i+1, dns.RCode(rep[3]&0xf))
			}
		}
		cRef.send(makeSmall(otherCli, 502))
		if _, err := cRef.Read(make([]byte, 64)); err == nil {
			t.Fatal("expected 3rd TCP REFUSED UPDATE to be dropped by equal limit")
		}
		eventually(t, "TCP REFUSED equal drop", func() bool { return l.tcpUpdateLimiter.dropped.Load() == 1 })

		// TCP NOTAUTH: 2 pass, 3rd dropped by equal.
		cNotAuth := dial(t, l, "tcp")
		for i := range 2 {
			rep := cNotAuth.ask(makeSmall(unknownCli, uint16(510+i)))
			if dns.RCode(rep[3]&0xf) != dns.RCodeNotAuth {
				t.Fatalf("TCP NOTAUTH #%d: rcode=%s, want NOTAUTH", i+1, dns.RCode(rep[3]&0xf))
			}
		}
		cNotAuth.send(makeSmall(unknownCli, 512))
		if _, err := cNotAuth.Read(make([]byte, 64)); err == nil {
			t.Fatal("expected 3rd TCP NOTAUTH UPDATE to be dropped by equal limit")
		}
		eventually(t, "TCP NOTAUTH equal drop", func() bool { return l.tcpUpdateLimiter.dropped.Load() == 2 })

		// UDP REFUSED: 2 pass, 3rd TC=1, 4th dropped by equal.
		udp := dial(t, l, "udp")
		for i := range 2 {
			rep := udp.ask(makeSmall(otherCli, uint16(520+i)))
			if dns.RCode(rep[3]&0xf) != dns.RCodeRefused || rep[2]&0x02 != 0 {
				t.Fatalf("UDP REFUSED #%d: rcode=%s tc=%v", i+1, dns.RCode(rep[3]&0xf), rep[2]&0x02 != 0)
			}
		}
		repTC := udp.ask(makeSmall(otherCli, 522))
		if dns.RCode(repTC[3]&0xf) != dns.RCodeRefused || repTC[2]&0x02 == 0 {
			t.Fatalf("3rd UDP REFUSED: rcode=%s tc=%v, want REFUSED/true", dns.RCode(repTC[3]&0xf), repTC[2]&0x02 != 0)
		}
		udp.send(makeSmall(otherCli, 523))
		eventually(t, "UDP REFUSED equal drop", func() bool {
			return l.limiter.truncated.Load() == 1 && l.limiter.dropped.Load() == 1
		})

		// UDP NOTAUTH: 2 pass, 3rd TC=1, 4th dropped by equal.
		for i := range 2 {
			rep := udp.ask(makeSmall(unknownCli, uint16(530+i)))
			if dns.RCode(rep[3]&0xf) != dns.RCodeNotAuth || rep[2]&0x02 != 0 {
				t.Fatalf("UDP NOTAUTH #%d: rcode=%s tc=%v", i+1, dns.RCode(rep[3]&0xf), rep[2]&0x02 != 0)
			}
		}
		repNotAuthTC := udp.ask(makeSmall(unknownCli, 532))
		if dns.RCode(repNotAuthTC[3]&0xf) != dns.RCodeNotAuth || repNotAuthTC[2]&0x02 == 0 {
			t.Fatalf("3rd UDP NOTAUTH: rcode=%s tc=%v, want NOTAUTH/true", dns.RCode(repNotAuthTC[3]&0xf), repNotAuthTC[2]&0x02 != 0)
		}
		udp.send(makeSmall(unknownCli, 533))
		eventually(t, "UDP NOTAUTH equal drop", func() bool {
			return l.limiter.truncated.Load() == 2 && l.limiter.dropped.Load() == 2
		})
	})
}

// TestAudit035UpdateRespectsDisabledAndNoPhantomMeta verifies that RFC 2136 DNS UPDATE treats
// disabled RRsets as absent in prerequisites (YXDOMAIN/YXRRSET/NXDOMAIN/NXRRSET) and never leaves
// or inherits phantom disabled/weights/expires_at/comment metadata across deletes and updates.
func TestAudit035UpdateRespectsDisabledAndNoPhantomMeta(t *testing.T) {
	ctx := t.Context()
	env := newUpdateEnv(t)
	cli := env.addKey("admin.example", "example", "admin", dns.TSIGHMACSHA256, false, "")
	zone := name(t, "example.")

	disName := name(t, "dis.example.")
	disRR, err := dns.ParseRRset(disName, dns.TypeA, 300, []string{"192.0.2.10"}, zone)
	must(t, err)
	wName := name(t, "weighted.example.")
	wRR, err := dns.ParseRRset(wName, dns.TypeA, 300, []string{"192.0.2.20", "192.0.2.21"}, zone)
	must(t, err)
	sameName := name(t, "same.example.")
	sameRR, err := dns.ParseRRset(sameName, dns.TypeA, 300, []string{"192.0.2.30"}, zone)
	must(t, err)
	delAllName := name(t, "delall.example.")
	delAllRR, err := dns.ParseRRset(delAllName, dns.TypeA, 300, []string{"192.0.2.40"}, zone)
	must(t, err)
	mixedName := name(t, "www.example.")
	mixedDisA, err := dns.ParseRRset(mixedName, dns.TypeA, 300, []string{"192.0.2.50"}, zone)
	must(t, err)
	mixedTXT, err := dns.ParseRRset(mixedName, dns.TypeTXT, 300, []string{`"alive"`}, zone)
	must(t, err)
	var mixedABase, mixedTXTBase store.Version
	if it, ierr := env.store.Item(ctx, store.RRsetKey(zone, mixedName, dns.TypeA)); ierr == nil {
		mixedABase = it.Version
	}
	if it, ierr := env.store.Item(ctx, store.RRsetKey(zone, mixedName, dns.TypeTXT)); ierr == nil {
		mixedTXTBase = it.Version
	}

	future := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	_, err = env.store.CommitRRsets(ctx, "admin", store.SourceAPI, false, []store.RRsetEdit{
		{
			EditItem: store.EditItem{Key: store.RRsetKey(zone, disName, dns.TypeA), Value: store.Value{RRset: &disRR}},
			Meta:     &store.RRsetMetaPatch{SetDisabled: true, Disabled: true, SetComment: true, Comment: "off", SetExpiresAt: true, ExpiresAt: &future},
		},
		{
			EditItem: store.EditItem{Key: store.RRsetKey(zone, wName, dns.TypeA), Value: store.Value{RRset: &wRR}},
			Meta:     &store.RRsetMetaPatch{SetWeights: true, Weights: []uint32{1, 9}, SetComment: true, Comment: "lb", SetExpiresAt: true, ExpiresAt: &future},
		},
		{
			EditItem: store.EditItem{Key: store.RRsetKey(zone, sameName, dns.TypeA), Value: store.Value{RRset: &sameRR}},
			Meta:     &store.RRsetMetaPatch{SetComment: true, Comment: "old", SetExpiresAt: true, ExpiresAt: &future},
		},
		{
			EditItem: store.EditItem{Key: store.RRsetKey(zone, delAllName, dns.TypeA), Value: store.Value{RRset: &delAllRR}},
			Meta:     &store.RRsetMetaPatch{SetDisabled: true, Disabled: true},
		},
		{
			EditItem: store.EditItem{Key: store.RRsetKey(zone, mixedName, dns.TypeA), Base: mixedABase, Value: store.Value{RRset: &mixedDisA}},
			Meta:     &store.RRsetMetaPatch{SetDisabled: true, Disabled: true},
		},
		{
			EditItem: store.EditItem{Key: store.RRsetKey(zone, mixedName, dns.TypeTXT), Base: mixedTXTBase, Value: store.Value{RRset: &mixedTXT}},
		},
	}, nil, nil)
	must(t, err)

	send := func(id uint16, prereqs, updates []dns.Record) dns.RCode {
		t.Helper()
		raw := buildUpdate(t, id, "example", dns.TypeSOA, dns.ClassIN, nil, prereqs, updates)
		signed, reqMAC := cli.sign(t, raw, env.tick())
		rep := respond(t, env.resp, signed, TCP)
		cli.verifyAnswer(t, rep.Message, reqMAC, 0)
		return rep.RCode
	}

	// 1. Disabled RRset is invisible to RFC 2136 prerequisites.
	if rc := send(1, []dns.Record{{Name: disName, Type: dns.TypeANY, Class: dns.ClassANY}}, nil); rc != dns.RCodeNXDomain {
		t.Fatalf("YXDOMAIN on disabled name = %s, want NXDOMAIN", rc)
	}
	if rc := send(2, []dns.Record{{Name: disName, Type: dns.TypeA, Class: dns.ClassANY}}, nil); rc != dns.RCodeNXRRSet {
		t.Fatalf("YXRRSET on disabled RRset = %s, want NXRRSET", rc)
	}
	if rc := send(3, []dns.Record{{Name: disName, Type: dns.TypeANY, Class: dns.ClassNONE}}, nil); rc != dns.RCodeNoError {
		t.Fatalf("NXDOMAIN on disabled name = %s, want NOERROR", rc)
	}
	if rc := send(4, []dns.Record{{Name: disName, Type: dns.TypeA, Class: dns.ClassNONE}}, nil); rc != dns.RCodeNoError {
		t.Fatalf("NXRRSET on disabled RRset = %s, want NOERROR", rc)
	}

	// 1b. Mixed owner name (www.example. A disabled + www.example. TXT active):
	// YXDOMAIN succeeds (TXT is active), YXRRSET A returns NXRRSET, YXRRSET TXT & NXRRSET A succeed.
	if rc := send(10, []dns.Record{{Name: mixedName, Type: dns.TypeANY, Class: dns.ClassANY}}, nil); rc != dns.RCodeNoError {
		t.Fatalf("YXDOMAIN on mixed name (active TXT + disabled A) = %s, want NOERROR", rc)
	}
	if rc := send(11, []dns.Record{{Name: mixedName, Type: dns.TypeA, Class: dns.ClassANY}}, nil); rc != dns.RCodeNXRRSet {
		t.Fatalf("YXRRSET A on mixed name with disabled A = %s, want NXRRSET", rc)
	}
	if rc := send(12, []dns.Record{{Name: mixedName, Type: dns.TypeTXT, Class: dns.ClassANY}}, nil); rc != dns.RCodeNoError {
		t.Fatalf("YXRRSET TXT on mixed name with active TXT = %s, want NOERROR", rc)
	}
	if rc := send(13, []dns.Record{{Name: mixedName, Type: dns.TypeA, Class: dns.ClassNONE}}, nil); rc != dns.RCodeNoError {
		t.Fatalf("NXRRSET A on mixed name with disabled A = %s, want NOERROR", rc)
	}

	// 2. Adding an A record over a disabled RRset replaces it cleanly (no merge of disabled IP, no phantom disabled/comment/expires_at).
	if rc := send(5,
		[]dns.Record{{Name: disName, Type: dns.TypeA, Class: dns.ClassNONE}},
		[]dns.Record{{Name: disName, Type: dns.TypeA, Class: dns.ClassIN, TTL: 120, Data: mustParseData(t, dns.TypeA, "192.0.2.99", "example")}},
	); rc != dns.RCodeNoError {
		t.Fatalf("UpdateAdd over disabled RRset = %s, want NOERROR", rc)
	}
	disItem, err := env.store.Item(ctx, store.RRsetKey(zone, disName, dns.TypeA))
	must(t, err)
	if disItem.Value.Meta != nil && !disItem.Value.Meta.IsZero() {
		t.Fatalf("phantom metadata inherited after UpdateAdd over disabled RRset: %+v", disItem.Value.Meta)
	}
	if disItem.Value.RRset.Len() != 1 {
		t.Fatalf("expected 1 record (not merged with disabled IP), got %d", disItem.Value.RRset.Len())
	}
	if r := env.store.Zones().Find(zone, dns.TypeA).Lookup(disName, dns.TypeA); r.Kind != dns.Found {
		t.Fatalf("recreated RRset not visible in DNS answers: %v", r.Kind)
	}

	// 3. Delete + recreate weighted RRset via RFC 2136 leaves zero phantom weights/comment/expires_at.
	if rc := send(6, nil, []dns.Record{{Name: wName, Type: dns.TypeA, Class: dns.ClassANY}}); rc != dns.RCodeNoError {
		t.Fatalf("UpdateDeleteRRset weighted = %s, want NOERROR", rc)
	}
	if rc := send(7, nil, []dns.Record{
		{Name: wName, Type: dns.TypeA, Class: dns.ClassIN, TTL: 300, Data: mustParseData(t, dns.TypeA, "192.0.2.20", "example")},
		{Name: wName, Type: dns.TypeA, Class: dns.ClassIN, TTL: 300, Data: mustParseData(t, dns.TypeA, "192.0.2.21", "example")},
	}); rc != dns.RCodeNoError {
		t.Fatalf("UpdateAdd recreated weighted = %s, want NOERROR", rc)
	}
	wItem, err := env.store.Item(ctx, store.RRsetKey(zone, wName, dns.TypeA))
	must(t, err)
	if wItem.Value.Meta != nil && !wItem.Value.Meta.IsZero() {
		t.Fatalf("phantom metadata inherited after delete+recreate: %+v", wItem.Value.Meta)
	}
	snap := env.store.ServedSnapshot()
	if pool := snap.WeightedPool(snap.Zones.Find(zone, dns.TypeA), wName, dns.TypeA); pool != nil {
		t.Fatalf("phantom WeightedPool remained after delete+recreate: %v", pool)
	}

	// 4. Single-packet DeleteRRset + Add with identical RDATA clears old metadata cleanly.
	if rc := send(8, nil, []dns.Record{
		{Name: sameName, Type: dns.TypeA, Class: dns.ClassANY},
		{Name: sameName, Type: dns.TypeA, Class: dns.ClassIN, TTL: 300, Data: mustParseData(t, dns.TypeA, "192.0.2.30", "example")},
	}); rc != dns.RCodeNoError {
		t.Fatalf("same-packet delete+add = %s, want NOERROR", rc)
	}
	sameItem, err := env.store.Item(ctx, store.RRsetKey(zone, sameName, dns.TypeA))
	must(t, err)
	if sameItem.Value.Meta != nil && !sameItem.Value.Meta.IsZero() {
		t.Fatalf("phantom metadata survived same-packet delete+add: %+v", sameItem.Value.Meta)
	}

	// 5. DeleteAll clears disabled RRsets at a name so adding a CNAME succeeds.
	if rc := send(9, nil, []dns.Record{
		{Name: delAllName, Type: dns.TypeANY, Class: dns.ClassANY},
		{Name: delAllName, Type: dns.TypeCNAME, Class: dns.ClassIN, TTL: 300, Data: mustParseData(t, dns.TypeCNAME, "target.example.", "example")},
	}); rc != dns.RCodeNoError {
		t.Fatalf("DeleteAll + Add CNAME over disabled A = %s, want NOERROR", rc)
	}
	if r := env.store.Zones().Find(zone, dns.TypeCNAME).Lookup(delAllName, dns.TypeCNAME); r.Kind != dns.Found {
		t.Fatalf("CNAME not active after DeleteAll over disabled A: %v", r.Kind)
	}
}
