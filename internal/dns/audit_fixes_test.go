package dns

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestAudit010BuilderDenseToggleAndHashUndoRollback(t *testing.T) {
	name1 := mustName(t, "a.ex10.test.")
	name2 := mustName(t, "b.ex10.test.")
	rec1 := Record{Name: name1, Type: TypeA, Class: ClassIN, TTL: 300, Data: []byte{198, 51, 100, 1}}
	rec2 := Record{Name: name2, Type: TypeA, Class: ClassIN, TTL: 300, Data: []byte{198, 51, 100, 2}}

	// 1. Toggle SetCompressTable(ct) -> write -> Reset -> write (prevOff != 0) -> SetCompressTable(nil) -> Reset:
	// stale ct.offs must NEVER poison b.inlineDense!
	var b Builder
	ct := NewCompressTable(64)
	buf := make([]byte, 4096)

	b.SetCompressTable(ct)
	b.Reset(buf, Header{ID: 1, Response: true})
	if err := b.AddRecordWithID(SectionAnswer, rec1, 5); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Finish(); err != nil {
		t.Fatal(err)
	}

	// Run 2 with ct: ct.Reset() bumped gen while leaving ct.offs[5] non-zero; recordDense saves prevOff != 0.
	b.Reset(buf, Header{ID: 2, Response: true})
	if err := b.AddRecordWithID(SectionAnswer, rec1, 5); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Finish(); err != nil {
		t.Fatal(err)
	}

	// Switch to nil CompressTable and Reset: previously copied ct's prevOff into b.inlineDense[5]!
	b.SetCompressTable(nil)
	b.Reset(buf, Header{ID: 3, Response: true})
	for i, off := range b.inlineDense {
		if off != 0 {
			t.Fatalf("inlineDense[%d] poisoned with stale offset %d after SetCompressTable(nil)+Reset", i, off)
		}
	}

	// 2. Reverse direction: nil -> write (populates inlineDense) -> SetCompressTable(ct) -> Reset -> SetCompressTable(nil) -> Reset:
	// inlineDense must be cleared when switching to ct so stale offsets don't leak back later!
	if err := b.AddRecordWithID(SectionAnswer, rec2, 7); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Finish(); err != nil {
		t.Fatal(err)
	}
	b.SetCompressTable(ct)
	b.Reset(buf, Header{ID: 4, Response: true})
	b.SetCompressTable(nil)
	b.Reset(buf, Header{ID: 5, Response: true})
	for i, off := range b.inlineDense {
		if off != 0 {
			t.Fatalf("inlineDense[%d] leaked offset %d across nil->ct->nil transitions", i, off)
		}
	}
	small := make([]byte, 512)
	b.Reset(small, Header{ID: 6, Response: true})
	if err := b.AddRecordWithID(SectionAnswer, rec2, 7); err != nil {
		t.Fatal(err)
	}
	wire, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	var unpacked Message
	if err := unpacked.Unpack(wire); err != nil {
		t.Fatalf("Unpack message after compress toggle failed: %v", err)
	}

	// 2b. denseUndoFull (> denseUndoCap=16 distinct dense IDs) + cut/Reset + SetCompressTable toggle.
	b.SetCompressTable(nil)
	b.Reset(buf, Header{ID: 7, Response: true})
	mDense := b.Mark()
	for id := uint32(1); id <= 25; id++ {
		nm := mustName(t, fmt.Sprintf("d%02d.ex10.test.", id))
		if err := b.AddRecordWithID(SectionAnswer, Record{
			Name: nm, Type: TypeA, Class: ClassIN, TTL: 300, Data: []byte{198, 51, 100, byte(id)},
		}, id); err != nil {
			t.Fatal(err)
		}
	}
	if !b.denseUndoFull {
		t.Fatal("expected denseUndoFull after >16 distinct dense IDs")
	}
	b.Rollback(mDense)
	for i, off := range b.inlineDense {
		if off != 0 {
			t.Fatalf("inlineDense[%d] = %d after denseUndoFull Rollback, want 0", i, off)
		}
	}

	// 3. hashUndoFull + intermediate Rollback(mMid) + Rollback(mStart) before Finish(),
	// plus Reset reusing the same dirty buffer (AXFR multi-message pattern).
	var b2 Builder
	xfrBuf := make([]byte, 1400)
	b2.Reset(xfrBuf, Header{ID: 10, Response: true, Authoritative: true})
	firstRec := Record{Name: mustName(t, "keep.ex10.test."), Type: TypeA, Class: ClassIN, TTL: 300, Data: []byte{198, 51, 100, 1}}
	if err := b2.AddRecord(SectionAnswer, firstRec); err != nil {
		t.Fatal(err)
	}
	mMid := b2.Mark()
	var added1 int
	for i := range 200 {
		nm := mustName(t, fmt.Sprintf("host-%03d.sub-%02d.ex10.test.", i, i%40))
		mark := b2.Mark()
		err := b2.AddRecord(SectionAnswer, Record{
			Name:  nm,
			Type:  TypeA,
			Class: ClassIN,
			TTL:   300,
			Data:  []byte{198, 51, 100, byte(i & 0xff)},
		})
		if err != nil {
			b2.Rollback(mark)
			b2.Header.Truncated = false
			break
		}
		added1++
	}
	if added1 < 35 || !b2.hashUndoFull {
		t.Fatalf("expected >35 records and hashUndoFull=true, added=%d hashUndoFull=%v", added1, b2.hashUndoFull)
	}

	// Criterion 2: Rollback to intermediate mark mMid (headerLen < mMid.pos < pos2) after hashUndoFull + cut(pos2).
	b2.Rollback(mMid)
	b2.Header.Truncated = false
	if !b2.hashUndoFull {
		t.Fatal("expected hashUndoFull to stay true after intermediate Rollback(mMid)")
	}
	for i, e := range b2.names {
		if int(e.off) >= mMid.pos {
			t.Fatalf("b2.names[%d].off=%d >= mMid.pos=%d survived Rollback(mMid)", i, e.off, mMid.pos)
		}
	}
	// Re-add a record reusing a suffix from the cut region (would corrupt pointers if stale entry remained).
	reusedName := mustName(t, "after-cut.sub-05.ex10.test.")
	if err := b2.AddRecord(SectionAnswer, Record{
		Name: reusedName, Type: TypeA, Class: ClassIN, TTL: 300, Data: []byte{198, 51, 100, 99},
	}); err != nil {
		t.Fatal(err)
	}
	wireMid, err := b2.Finish()
	if err != nil {
		t.Fatalf("Finish after Rollback(mMid): %v", err)
	}
	var mUnpackMid Message
	if err := mUnpackMid.Unpack(wireMid); err != nil {
		t.Fatalf("Unpack after Rollback(mMid): %v", err)
	}
	var gotNames []Name
	for r := range mUnpackMid.Records(SectionAnswer) {
		gotNames = append(gotNames, r.Name)
	}
	if len(gotNames) != 2 || !gotNames[0].Equal(firstRec.Name) || !gotNames[1].Equal(reusedName) {
		t.Fatalf("decoded names after Rollback(mMid) = %v, want [%s %s]", gotNames, firstRec.Name, reusedName)
	}

	// Rollback all the way back to headerLen (before Finish) must zero every slot in b2.names and clear hashUndoFull.
	b2.Reset(xfrBuf, Header{ID: 11, Response: true, Authoritative: true})
	mStart := b2.Mark()
	for i := range 200 {
		nm := mustName(t, fmt.Sprintf("h2-%03d.s2-%02d.ex10.test.", i, i%45))
		mark := b2.Mark()
		if err := b2.AddRecord(SectionAnswer, Record{
			Name: nm, Type: TypeA, Class: ClassIN, TTL: 300, Data: []byte{198, 51, 100, byte(i & 0xff)},
		}); err != nil {
			b2.Rollback(mark)
			b2.Header.Truncated = false
			break
		}
	}
	b2.Rollback(mStart)
	if b2.hashUndoFull {
		t.Fatal("expected hashUndoFull cleared when cutting back to headerLen")
	}
	for i, e := range b2.names {
		if e.off != 0 {
			t.Fatalf("b2.names[%d].off=%d remained after Rollback(mStart)", i, e.off)
		}
	}

	// Rebuild msg 1 to overflow hashUndo, then Reset onto same dirty xfrBuf (simulating AXFR msg 2).
	b2.Reset(xfrBuf, Header{ID: 12, Response: true, Authoritative: true})
	for i := range 200 {
		nm := mustName(t, fmt.Sprintf("h3-%03d.s3-%02d.ex10.test.", i, i%45))
		mark := b2.Mark()
		if err := b2.AddRecord(SectionAnswer, Record{
			Name: nm, Type: TypeA, Class: ClassIN, TTL: 300, Data: []byte{198, 51, 100, byte(i & 0xff)},
		}); err != nil {
			b2.Rollback(mark)
			b2.Header.Truncated = false
			break
		}
	}
	if _, err := b2.Finish(); err != nil {
		t.Fatal(err)
	}
	b2.Reset(xfrBuf, Header{ID: 13, Response: true, Authoritative: true})
	for i := range 50 {
		nm := mustName(t, fmt.Sprintf("msg2-%03d.ex10.test.", i))
		if err := b2.AddRecord(SectionAnswer, Record{
			Name: nm, Type: TypeA, Class: ClassIN, TTL: 300, Data: []byte{198, 51, 101, byte(i & 0xff)},
		}); err != nil {
			t.Fatalf("msg 2 AddRecord %d: %v", i, err)
		}
	}
	wire2, err := b2.Finish()
	if err != nil {
		t.Fatal(err)
	}
	var mUnpack2 Message
	if err := mUnpack2.Unpack(wire2); err != nil {
		t.Fatalf("Unpack msg 2 after hashUndoFull+cut+Reset failed: %v", err)
	}

	// 4. sameName defensive guards: cyclic compression pointer and out-of-bounds offset must not loop or panic.
	cyclic := []byte{0xc0, 0x00}
	if sameName(cyclic, 0, "\x01a") {
		t.Fatal("sameName returned true on self-referential pointer")
	}
	forward := []byte{0xc0, 0x02, 0xc0, 0x00}
	if sameName(forward, 0, "\x01a") {
		t.Fatal("sameName returned true on forward pointer loop")
	}
	if sameName([]byte{0x01}, 5, "\x01a") {
		t.Fatal("sameName returned true on out-of-bounds offset")
	}
}

func TestAudit002SignChainMatchesRFC8945Section531(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	keyName := mustName(t, "xfr-key.example.")
	key, err := NewTSIGKey(keyName, TSIGHMACSHA256, secret)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	var b Builder
	buf := make([]byte, 4096)
	qname := mustName(t, "example.")
	b.Reset(buf, Header{ID: 0x1234, Opcode: OpcodeQuery})
	if err := b.AddQuestion(Question{Name: qname, Type: TypeAXFR, Class: ClassIN}); err != nil {
		t.Fatal(err)
	}
	reqWireRaw, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	reqWire := append([]byte(nil), reqWireRaw...)
	signedReq, reqMAC, err := key.SignRequest(append([]byte(nil), reqWire...), now)
	if err != nil {
		t.Fatal(err)
	}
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
		t.Fatal(err)
	}

	buildResp := func(recIP byte) []byte {
		b.Reset(buf, Header{ID: 0x1234, Response: true, Authoritative: true})
		_ = b.AddRecord(SectionAnswer, Record{
			Name: qname, Type: TypeA, Class: ClassIN, TTL: 60, Data: []byte{198, 51, 100, recIP},
		})
		w, err := b.Finish()
		if err != nil {
			t.Fatal(err)
		}
		return append([]byte(nil), w...)
	}

	// Message 0: full TSIG variables (RFC 8945 §5.3.1).
	raw0 := buildResp(1)
	signed0, err := ts.SignChain(append([]byte(nil), raw0...), now)
	if err != nil {
		t.Fatal(err)
	}
	mac0, err := key.VerifyResponse(signed0, reqMAC, now)
	if err != nil {
		t.Fatalf("message 0 VerifyResponse failed: %v", err)
	}

	// Message 1: MUST use Timers-Only HMAC per RFC 8945 §5.3.1:
	//   uint16(len(mac0)) || mac0 || raw1 || TimeSigned(6B) || Fudge(2B).
	raw1 := buildResp(2)
	signed1, err := ts.SignChain(append([]byte(nil), raw1...), now)
	if err != nil {
		t.Fatal(err)
	}
	var m1 Message
	if err := m1.Unpack(signed1); err != nil {
		t.Fatal(err)
	}
	r1, ok := m1.readTSIGResponse()
	if !ok {
		t.Fatal("failed to read TSIG RR from message 1")
	}

	// Independent RFC 8945 §5.3.1 Timers-Only HMAC calculation:
	h := hmac.New(sha256.New, secret)
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(mac0)&0xffff))
	h.Write(lenBuf[:])
	h.Write(mac0)
	h.Write(raw1)
	var timers [8]byte
	binary.BigEndian.PutUint16(timers[0:2], uint16((r1.time>>32)&0xffff))
	binary.BigEndian.PutUint32(timers[2:6], uint32(r1.time&0xffffffff))
	binary.BigEndian.PutUint16(timers[6:8], r1.fudge)
	h.Write(timers[:])
	wantMAC1 := h.Sum(nil)

	if !hmac.Equal(r1.mac, wantMAC1) {
		t.Fatalf("message 1 SignChain MAC does not match RFC 8945 §5.3.1 Timers-Only:\ngot  %x\nwant %x", r1.mac, wantMAC1)
	}

	// Message 2 also matches RFC 8945 §5.3.1 chaining over r1.mac.
	raw2 := buildResp(3)
	signed2, err := ts.SignChain(append([]byte(nil), raw2...), now)
	if err != nil {
		t.Fatal(err)
	}
	v := key.NewResponseVerifier(reqMAC)
	for idx, frame := range [][]byte{signed0, signed1, signed2} {
		if err := v.Verify(frame, now); err != nil {
			t.Fatalf("verifier.Verify(%d) failed: %v", idx, err)
		}
	}
	if err := v.Finish(); err != nil {
		t.Fatalf("verifier.Finish failed: %v", err)
	}

	// Legitimate unsigned intermediate message (RFC 8945 §5.3.1): msg0 signed, msgMid unsigned,
	// msgEnd signed over uint16(len(mac0)) || mac0 || rawMid || rawEnd || Timers ONLY.
	rawMid := buildResp(40)
	rawEnd := buildResp(41)
	hMid := hmac.New(sha256.New, secret)
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(mac0)&0xffff))
	hMid.Write(lenBuf[:])
	hMid.Write(mac0)
	hMid.Write(rawMid)
	hMid.Write(rawEnd)
	endRec := tsigRecord{
		name:      keyName,
		algorithm: tsigAlgorithmName(TSIGHMACSHA256),
		time:      tsigTime(now),
		fudge:     tsigFudge,
		id:        0x1234,
	}
	binary.BigEndian.PutUint16(timers[0:2], uint16((endRec.time>>32)&0xffff))
	binary.BigEndian.PutUint32(timers[2:6], uint32(endRec.time&0xffffffff))
	binary.BigEndian.PutUint16(timers[6:8], endRec.fudge)
	hMid.Write(timers[:])
	endRec.mac = hMid.Sum(nil)
	signedEnd, err := AppendRecord(append([]byte(nil), rawEnd...), Record{
		Name: endRec.name, Type: TypeTSIG, Class: ClassANY, Data: endRec.data(),
	})
	if err != nil {
		t.Fatal(err)
	}

	vMid := key.NewResponseVerifier(reqMAC)
	if err := vMid.Verify(signed0, now); err != nil {
		t.Fatalf("vMid msg0: %v", err)
	}
	if err := vMid.Verify(rawMid, now); err != nil {
		t.Fatalf("vMid unsigned intermediate: %v", err)
	}
	if vMid.UnsignedRun() != 1 {
		t.Fatalf("vMid.UnsignedRun() = %d, want 1", vMid.UnsignedRun())
	}
	if err := vMid.Finish(); !errors.Is(err, ErrNoTSIG) {
		t.Fatalf("vMid.Finish() with trailing unsigned = %v, want ErrNoTSIG", err)
	}
	if err := vMid.Verify(signedEnd, now); err != nil {
		t.Fatalf("vMid signedEnd covering unsigned intermediate failed: %v", err)
	}
	if err := vMid.Finish(); err != nil {
		t.Fatalf("vMid.Finish after signedEnd failed: %v", err)
	}

	// MITM injection attack: [signed0, injected unsigned frame, signed1 (computed without injected frame)]
	// MUST fail with TSIGBadSig!
	vMitm := key.NewResponseVerifier(reqMAC)
	if err := vMitm.Verify(signed0, now); err != nil {
		t.Fatalf("vMitm msg0: %v", err)
	}
	if err := vMitm.Verify(buildResp(99), now); err != nil {
		t.Fatalf("vMitm injected unsigned msg: %v", err)
	}
	if err := vMitm.Verify(signed1, now); !errors.Is(err, TSIGBadSig) {
		t.Fatalf("MITM injection was NOT rejected with TSIGBadSig: got %v", err)
	}

	// First message unsigned MUST fail with ErrNoTSIG.
	vFirst := key.NewResponseVerifier(reqMAC)
	if err := vFirst.Verify(raw0, now); !errors.Is(err, ErrNoTSIG) {
		t.Fatalf("unsigned first message = %v, want ErrNoTSIG", err)
	}

	// 100 consecutive unsigned messages MUST fail with ErrNoTSIG on the 100th.
	vRun := key.NewResponseVerifier(reqMAC)
	if err := vRun.Verify(signed0, now); err != nil {
		t.Fatal(err)
	}
	for i := range 99 {
		if err := vRun.Verify(rawMid, now); err != nil {
			t.Fatalf("unsigned msg %d/99 failed unexpectedly: %v", i+1, err)
		}
	}
	if err := vRun.Verify(rawMid, now); !errors.Is(err, ErrNoTSIG) {
		t.Fatalf("100th consecutive unsigned message = %v, want ErrNoTSIG", err)
	}
	// Permanent failure state: once failed, verifier refuses subsequent Verify, VerifyMessage, and Finish.
	if err := vRun.Verify(signed1, now); !errors.Is(err, TSIGBadSig) {
		t.Fatalf("failed verifier reuse Verify = %v, want TSIGBadSig", err)
	}
	if err := vRun.Finish(); !errors.Is(err, TSIGBadSig) {
		t.Fatalf("failed verifier Finish = %v, want TSIGBadSig", err)
	}

	// TSIGBadTime on clock skew > fudge.
	vSkew := key.NewResponseVerifier(reqMAC)
	if err := vSkew.Verify(signed0, now.Add(TSIGTolerance+2*time.Second)); !errors.Is(err, TSIGBadTime) {
		t.Fatalf("clock skew Verify = %v, want TSIGBadTime", err)
	}

	// r.err != 0 (signed TSIGBadTime response on 1st msg) MUST fail in both VerifyResponse and VerifyMessage.
	lateTime := now.Add(TSIGTolerance + 10*time.Second)
	tsLate, err := reqMsg.VerifyTSIG(lateTime, func(n Name) *TSIGKey {
		if n.Equal(keyName) {
			return key
		}
		return nil
	})
	if !errors.Is(err, TSIGBadTime) {
		t.Fatalf("expected TSIGBadTime from VerifyTSIG, got %v", err)
	}
	badTimeResp, err := tsLate.SignChain(append([]byte(nil), raw0...), lateTime)
	if err != nil {
		t.Fatalf("SignChain on TSIGBadTime: %v", err)
	}
	if _, err := key.VerifyResponse(badTimeResp, reqMAC, now); !errors.Is(err, TSIGBadTime) {
		t.Fatalf("VerifyResponse on signed TSIGBadTime = %v, want TSIGBadTime", err)
	}
	if err := key.NewResponseVerifier(reqMAC).Verify(badTimeResp, now); !errors.Is(err, TSIGBadTime) {
		t.Fatalf("VerifyMessage on signed TSIGBadTime = %v, want TSIGBadTime", err)
	}

	// Tampering with r.err or r.other on 2nd+ message (not covered by Timers-Only HMAC) MUST fail!
	tamperErrRec := r1
	tamperErrRec.err = uint16(TSIGBadTime)
	tamperErrMsg, err := AppendRecord(append([]byte(nil), raw1...), Record{Name: tamperErrRec.name, Type: TypeTSIG, Class: ClassANY, Data: tamperErrRec.data()})
	if err != nil {
		t.Fatal(err)
	}
	vTamperErr := key.NewResponseVerifier(reqMAC)
	if err := vTamperErr.Verify(signed0, now); err != nil {
		t.Fatal(err)
	}
	if err := vTamperErr.Verify(tamperErrMsg, now); !errors.Is(err, TSIGBadTime) {
		t.Fatalf("tampered r.err on msg1 = %v, want TSIGBadTime", err)
	}

	tamperOtherRec := r1
	tamperOtherRec.other = []byte{1, 2, 3, 4, 5, 6}
	tamperOtherMsg, err := AppendRecord(append([]byte(nil), raw1...), Record{Name: tamperOtherRec.name, Type: TypeTSIG, Class: ClassANY, Data: tamperOtherRec.data()})
	if err != nil {
		t.Fatal(err)
	}
	vTamperOther := key.NewResponseVerifier(reqMAC)
	if err := vTamperOther.Verify(signed0, now); err != nil {
		t.Fatal(err)
	}
	if err := vTamperOther.Verify(tamperOtherMsg, now); !errors.Is(err, ErrFormat) {
		t.Fatalf("tampered r.other on msg1 = %v, want ErrFormat", err)
	}

	// Wrong key / wrong algorithm -> TSIGBadKey; too-short MAC -> TSIGBadSig.
	otherKey, err := NewTSIGKey(mustName(t, "other.example."), TSIGHMACSHA256, secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := otherKey.NewResponseVerifier(reqMAC).Verify(signed0, now); !errors.Is(err, TSIGBadKey) {
		t.Fatalf("wrong key = %v, want TSIGBadKey", err)
	}
	shortRec := r1
	shortRec.mac = r1.mac[:8]
	shortMsg, err := AppendRecord(append([]byte(nil), raw1...), Record{Name: shortRec.name, Type: TypeTSIG, Class: ClassANY, Data: shortRec.data()})
	if err != nil {
		t.Fatal(err)
	}
	vShort := key.NewResponseVerifier(reqMAC)
	_ = vShort.Verify(signed0, now)
	if err := vShort.Verify(shortMsg, now); !errors.Is(err, TSIGBadSig) {
		t.Fatalf("short MAC = %v, want TSIGBadSig", err)
	}

	// Truncated valid MAC (16 bytes for HMAC-SHA256) through SignChain + TSIGResponseVerifier.
	truncReqRec := tsigRecord{
		name:      keyName,
		algorithm: tsigAlgorithmName(TSIGHMACSHA256),
		time:      tsigTime(now),
		fudge:     tsigFudge,
		id:        0x1234,
	}
	truncReqRec.mac = reqMAC[:16]
	truncSignedReq, err := AppendRecord(append([]byte(nil), reqWire...), Record{Name: truncReqRec.name, Type: TypeTSIG, Class: ClassANY, Data: truncReqRec.data()})
	if err != nil {
		t.Fatal(err)
	}
	var truncReqMsg Message
	if err := truncReqMsg.Unpack(truncSignedReq); err != nil {
		t.Fatal(err)
	}
	tsTrunc, err := truncReqMsg.VerifyTSIG(now, func(n Name) *TSIGKey {
		if n.Equal(keyName) {
			return key
		}
		return nil
	})
	if err != nil {
		t.Fatalf("VerifyTSIG truncated: %v", err)
	}
	ts0, err := tsTrunc.SignChain(append([]byte(nil), raw0...), now)
	if err != nil {
		t.Fatal(err)
	}
	ts1, err := tsTrunc.SignChain(append([]byte(nil), raw1...), now)
	if err != nil {
		t.Fatal(err)
	}
	vTrunc := key.NewResponseVerifier(truncReqRec.mac)
	if err := vTrunc.Verify(ts0, now); err != nil {
		t.Fatalf("truncated msg0: %v", err)
	}
	if err := vTrunc.Verify(ts1, now); err != nil {
		t.Fatalf("truncated msg1: %v", err)
	}
	if err := vTrunc.Finish(); err != nil {
		t.Fatalf("truncated Finish: %v", err)
	}

	// SignChain failure on AppendRecord (ARCOUNT == 0xffff) must NOT corrupt ts state (chained/digest).
	tsFresh, err := reqMsg.VerifyTSIG(now, func(n Name) *TSIGKey {
		if n.Equal(keyName) {
			return key
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	overflowMsg := append([]byte(nil), raw0...)
	binary.BigEndian.PutUint16(overflowMsg[10:12], 0xffff)
	if _, err := tsFresh.SignChain(overflowMsg, now); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("SignChain with ARCOUNT=0xffff = %v, want ErrNoSpace", err)
	}
	if tsFresh.chained {
		t.Fatal("SignChain mutated ts.chained on AppendRecord failure")
	}
	okAfterFail, err := tsFresh.SignChain(append([]byte(nil), raw0...), now)
	if err != nil {
		t.Fatalf("SignChain after failed AppendRecord: %v", err)
	}
	if err := key.NewResponseVerifier(reqMAC).Verify(okAfterFail, now); err != nil {
		t.Fatalf("Verify after failed AppendRecord: %v", err)
	}
}
