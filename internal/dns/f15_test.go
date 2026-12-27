package dns

import (
	"testing"
	"time"
)

func TestF15EDNSExpire(t *testing.T) {
	// Request form (0-length).
	reqWire := AppendExpireWire(nil, false, 0)
	if len(reqWire) != 4 {
		t.Fatalf("reqWire len = %d, want 4", len(reqWire))
	}
	sec, hv, found, err := Options(reqWire).FirstExpire()
	if err != nil || !found || hv || sec != 0 {
		t.Fatalf("FirstExpire(req) = (%d, %v, %v, %v), want (0, false, true, nil)", sec, hv, found, err)
	}

	// Response form (4-byte uint32).
	respWire := AppendExpireWire(nil, true, 86400)
	if len(respWire) != 8 {
		t.Fatalf("respWire len = %d, want 8", len(respWire))
	}
	sec, hv, found, err = Options(respWire).FirstExpire()
	if err != nil || !found || !hv || sec != 86400 {
		t.Fatalf("FirstExpire(resp) = (%d, %v, %v, %v), want (86400, true, true, nil)", sec, hv, found, err)
	}

	// Malformed length (2 bytes).
	bad := Options{0, 9, 0, 2, 0, 1}
	if _, _, found, err := bad.FirstExpire(); !found || err == nil {
		t.Fatalf("FirstExpire(bad) = found=%v err=%v, want error", found, err)
	}

	// Absent.
	if _, _, found, err := Options(nil).FirstExpire(); found || err != nil {
		t.Fatalf("FirstExpire(nil) = found=%v err=%v", found, err)
	}

	// Zero-alloc check.
	opts := Options(respWire)
	if allocs := testing.AllocsPerRun(50, func() {
		s, hasV, ok, e := opts.FirstExpire()
		if e != nil || !ok || !hasV || s != 86400 {
			t.Fatal("unexpected")
		}
	}); allocs != 0 {
		t.Errorf("FirstExpire allocs = %v, want 0", allocs)
	}
}

func TestF15SerialArithmetic(t *testing.T) {
	if SerialCompare(10, 10) != 0 || SerialCompare(11, 10) != 1 || SerialCompare(10, 11) != -1 {
		t.Fatal("basic SerialCompare failed")
	}
	// RFC 1982 wraparound: 0 > 0xffffffff.
	if !SerialGreater(0, 0xffffffff) || SerialGreater(0xffffffff, 0) {
		t.Fatal("RFC 1982 wraparound failed")
	}
	if SerialCompare(0, 1<<31) != 0 {
		t.Fatal("distance 2^31 should compare 0")
	}
	// Monotonic serial within same second advances by +1.
	s1 := NextMonotonicSerial(0, 1769860800)
	if s1 != 1769860800 {
		t.Fatalf("s1 = %d", s1)
	}
	s2 := NextMonotonicSerial(s1, 1769860800)
	if s2 != s1+1 {
		t.Fatalf("s2 = %d, want %d", s2, s1+1)
	}
	// Clock backward still advances by +1.
	s3 := NextMonotonicSerial(s2, 1769860000)
	if s3 != s2+1 {
		t.Fatalf("s3 = %d, want %d", s3, s2+1)
	}
	// Clock jumps forward: jumps to unixSec.
	s4 := NextMonotonicSerial(s3, 1769860900)
	if s4 != 1769860900 {
		t.Fatalf("s4 = %d, want 1769860900", s4)
	}
	// Zero unixSec with prev==0 -> 1.
	if got := NextMonotonicSerial(0, 0); got != 1 {
		t.Fatalf("NextMonotonicSerial(0,0) = %d, want 1", got)
	}
}

func TestF15TSIGRequestAndChain(t *testing.T) {
	keyName, err := ParseName("xfr.example.com.")
	if err != nil {
		t.Fatal(err)
	}
	key, err := NewTSIGKey(keyName, TSIGHMACSHA256, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1769860800, 0).UTC()

	// Build and sign AXFR request.
	var b Builder
	buf := make([]byte, MaxMessageLen)
	b.Reset(buf, Header{ID: 0x1234})
	qname, _ := ParseName("example.com.")
	_ = b.AddQuestion(Question{Name: qname, Type: TypeAXFR, Class: ClassIN})
	rawReq, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	signedReq, reqMAC, err := key.SignRequest(append([]byte(nil), rawReq...), now)
	if err != nil || len(reqMAC) == 0 {
		t.Fatalf("SignRequest: err=%v mac=%d", err, len(reqMAC))
	}

	// Server verifies request.
	var reqMsg Message
	if err := reqMsg.Unpack(signedReq); err != nil {
		t.Fatal(err)
	}
	ts, err := reqMsg.VerifyTSIG(now, func(n Name) *TSIGKey {
		if n.Equal(keyName) {
			return key
		}
		return nil
	})
	if err != nil {
		t.Fatalf("VerifyTSIG: %v", err)
	}
	if !ts.KeyName().Equal(keyName) {
		t.Fatalf("KeyName = %s, want %s", ts.KeyName(), keyName)
	}

	// Server signs three chained response messages; client verifies RFC 8945 §5.3.1 chain.
	verifier := key.NewResponseVerifier(reqMAC)
	for i := range 3 {
		b.Reset(buf, Header{ID: 0x1234, Response: true, Authoritative: true})
		_ = b.AddQuestion(Question{Name: qname, Type: TypeAXFR, Class: ClassIN})
		rawResp, err := b.Finish()
		if err != nil {
			t.Fatal(err)
		}
		signedResp, err := ts.SignChain(append([]byte(nil), rawResp...), now)
		if err != nil {
			t.Fatalf("SignChain[%d]: %v", i, err)
		}
		if err := verifier.Verify(signedResp, now); err != nil {
			t.Fatalf("verifier.Verify[%d]: %v", i, err)
		}
	}
	if err := verifier.Finish(); err != nil {
		t.Fatalf("verifier.Finish: %v", err)
	}
}

func TestZoneFindSet(t *testing.T) {
	origin, _ := ParseName("example.test.")
	apexSOA, _ := ParseRRset(origin, TypeSOA, 300, []string{"ns1.example.test. hostmaster.example.test. 1 3600 600 86400 300"}, origin)
	apexNS, _ := ParseRRset(origin, TypeNS, 300, []string{"ns1.example.test."}, origin)
	wwwName, _ := ParseName("www.example.test.")
	wwwA, _ := ParseRRset(wwwName, TypeA, 60, []string{"192.0.2.1"}, origin)
	z, _ := NewZone(origin, []RRset{apexSOA, apexNS, wwwA})

	if got, ok := z.FindSet(wwwName, TypeA); !ok || !got.Equal(&wwwA) {
		t.Fatalf("FindSet(www, A) = (%v, %v), want match", got, ok)
	}
	if _, ok := z.FindSet(wwwName, TypeAAAA); ok {
		t.Fatal("FindSet(www, AAAA) should not match")
	}
	missing, _ := ParseName("missing.example.test.")
	if _, ok := z.FindSet(missing, TypeA); ok {
		t.Fatal("FindSet(missing, A) should not match")
	}
	outside, _ := ParseName("other.org.")
	if _, ok := z.FindSet(outside, TypeA); ok {
		t.Fatal("FindSet(outside, A) should not match")
	}
}
