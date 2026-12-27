package dnssec

import (
	"bytes"
	"encoding/binary"
	"slices"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func mustParseName(t *testing.T, s string) dns.Name {
	t.Helper()
	n, err := dns.ParseName(s)
	if err != nil {
		t.Fatalf("ParseName(%q): %v", s, err)
	}
	return n
}

func makeSignedRRSIG(t *testing.T, key *PrivateKey, zone dns.Name, set dns.RRset, now time.Time) []byte {
	t.Helper()
	var head [signerAt]byte
	writeSignatureHeader(head[:], set.Type, key.public.algorithm, set.TTL, signedLabels(set.Name), now, key.public.tag)
	buf := zone.Lower().AppendWire(append([]byte(nil), head[:]...))
	buf = set.AppendCanonical(buf)
	sig, err := key.sign(buf)
	if err != nil {
		t.Fatalf("sign %s %s: %v", set.Name, set.Type, err)
	}
	out := make([]byte, 0, len(head)+zone.Len()+len(sig))
	out = append(out, head[:]...)
	out = zone.Lower().AppendWire(out)
	out = append(out, sig...)
	return out
}

func collectSignedZoneRRsets(t *testing.T, sz *Zone, customTTL map[dns.Type]uint32) []dns.RRset {
	t.Helper()
	base := sz.Zone()
	var sets []dns.RRset
	pos := 0
	for i := range base.NumNames() {
		n := base.NameAt(i)
		for j := range n.NumSets() {
			s := n.Set(j)
			sets = append(sets, s)
			if cnt := sz.NumSignatures(pos); cnt > 0 {
				sigs := make([][]byte, 0, cnt)
				for k := range cnt {
					sigs = append(sigs, sz.AppendSignature(nil, pos, k))
				}
				ttl := s.TTL
				if custom, ok := customTTL[s.Type]; ok && s.Name.Equal(base.Name()) {
					ttl = custom
				}
				rrs, err := dns.NewRRset(s.Name, dns.TypeRRSIG, ttl, sigs)
				if err != nil {
					t.Fatalf("NewRRset RRSIG: %v", err)
				}
				sets = append(sets, rrs)
			}
			pos++
		}
	}
	for i := range sz.NumLinks() {
		link := sz.Link(i)
		lrr, err := dns.NewRRset(link.Name(), link.Type(), link.TTL(), [][]byte{link.AppendData(nil)})
		if err != nil {
			t.Fatalf("NewRRset link: %v", err)
		}
		sets = append(sets, lrr)
		lpos := link.Position()
		if cnt := sz.NumSignatures(lpos); cnt > 0 {
			sigs := make([][]byte, 0, cnt)
			for k := range cnt {
				sigs = append(sigs, sz.AppendSignature(nil, lpos, k))
			}
			rrs, err := dns.NewRRset(link.Name(), dns.TypeRRSIG, link.TTL(), sigs)
			if err != nil {
				t.Fatalf("NewRRset link RRSIG: %v", err)
			}
			sets = append(sets, rrs)
		}
	}
	return sets
}

func TestBuildPresignedUnsignedHasNoAttachment(t *testing.T) {
	zname := mustParseName(t, "unsigned.example.")
	soa, _ := dns.ParseRRset(zname, dns.TypeSOA, 3600, []string{"ns1 admin 1 3600 600 86400 300"}, zname)
	ns, _ := dns.ParseRRset(zname, dns.TypeNS, 3600, []string{"ns1.unsigned.example."}, zname)
	a, _ := dns.ParseRRset(mustParseName(t, "www.unsigned.example."), dns.TypeA, 300, []string{"192.0.2.1"}, zname)

	built := BuildPresigned(zname, []dns.RRset{soa, ns, a})
	if built.Attached() != nil {
		t.Fatalf("unsigned secondary unexpectedly attached %T", built.Attached())
	}
	if got, want := ZoneMemoryBytes(built), built.EstimatedBytes(); got != want {
		t.Fatalf("ZoneMemoryBytes(unsigned) = %d, want %d", got, want)
	}
	if got := (*PresignedZone)(nil).EstimatedBytes(); got != 0 {
		t.Fatalf("nil PresignedZone EstimatedBytes = %d, want 0", got)
	}
}

func TestBuildPresignedNSECAndZoneProofMethods(t *testing.T) {
	key := testKey(t, 1)
	lines := soaLine +
		"@ A 192.0.2.1\n" +
		"www A 192.0.2.2\n" +
		"sub NS ns.sub.example.\n" +
		"ns.sub A 192.0.2.9\n" +
		"sub DS 12345 13 2 " + string(bytes.Repeat([]byte("ab"), 32)) + "\n"
	sz := signedZone(t, "example.", lines, Config{Denial: NSEC, Keys: []*PrivateKey{key}})

	// Verify *dnssec.Zone proofZone methods directly.
	if !sz.HasChain() {
		t.Fatal("signed Zone HasChain() = false")
	}
	if sz.HasOptOut() {
		t.Fatal("signed Zone HasOptOut() = true, want false")
	}
	if pos, match, ok := sz.FindProof(mustParseName(t, "www.example.")); !ok || !match {
		t.Fatalf("Zone.FindProof(www) = (%d, %v, %v)", pos, match, ok)
	} else if !sz.LinkName(pos).Equal(mustParseName(t, "www.example.")) || sz.LinkType(pos) != dns.TypeNSEC || sz.LinkTTL(pos) == 0 || len(sz.AppendLinkData(nil, pos)) == 0 {
		t.Fatalf("Zone link metadata invalid at pos=%d", pos)
	}
	emptyZone := &Zone{}
	if emptyZone.HasChain() {
		t.Fatal("empty Zone HasChain() = true")
	}
	if emptyZone.HasOptOut() {
		t.Fatal("empty Zone HasOptOut() = true, want false")
	}
	if _, _, ok := emptyZone.FindProof(mustParseName(t, "example.")); ok {
		t.Fatal("empty Zone FindProof() ok = true")
	}

	sets := collectSignedZoneRRsets(t, sz, map[dns.Type]uint32{dns.TypeA: 300, dns.TypeSOA: 3600})
	// Add out-of-zone DNSSEC records, duplicate NSEC, and an unattached RRSIG to exercise defensive paths.
	ooz := mustParseName(t, "other.invalid.")
	oozNSEC, _ := dns.ParseRRset(ooz, dns.TypeNSEC, 300, []string{"other.invalid. SOA"}, ooz)
	oozNSEC3, _ := dns.NewRRset(mustParseName(t, "0123456789abcdefghijklmnopqrstuv.other.invalid."), dns.TypeNSEC3, 300,
		[][]byte{append(append([]byte{1, 0, 0, 0, 0, 20}, bytes.Repeat([]byte{1}, 20)...), 0, 1, 0x40)})
	oozSig := makeSignedRRSIG(t, key, ooz, oozNSEC, testNow)
	oozRRSIG, _ := dns.NewRRset(ooz, dns.TypeRRSIG, 300, [][]byte{oozSig})
	// Duplicate NSEC at apex and unattached RRSIG for delegation NS (RFC 4035 §2.2: must NOT attach to delegation NS).
	apexNSEC, _ := dns.NewRRset(mustParseName(t, "example."), dns.TypeNSEC, 300, [][]byte{sz.Link(0).AppendData(nil)})
	delNS, _ := dns.ParseRRset(mustParseName(t, "sub.example."), dns.TypeNS, 300, []string{"ns.sub.example."}, mustParseName(t, "example."))
	delNSSig := makeSignedRRSIG(t, key, mustParseName(t, "example."), delNS, testNow)
	delNSRRSIG, _ := dns.NewRRset(mustParseName(t, "sub.example."), dns.TypeRRSIG, 300, [][]byte{delNSSig})
	sets = append(sets, oozNSEC, oozNSEC3, oozRRSIG, apexNSEC, delNSRRSIG)

	built := BuildPresigned(mustParseName(t, "example."), sets)
	pz, ok := built.Attached().(*PresignedZone)
	if !ok || pz == nil {
		t.Fatalf("expected *PresignedZone attachment, got %T", built.Attached())
	}
	if pz.Zone() == nil || pz.Denial() != NSEC || !pz.HasChain() || pz.HasOptOut() || pz.NumLinks() != sz.NumLinks() {
		t.Fatalf("unexpected PresignedZone metadata: denial=%v hasChain=%v hasOptOut=%v links=%d want=%d", pz.Denial(), pz.HasChain(), pz.HasOptOut(), pz.NumLinks(), sz.NumLinks())
	}
	if built.Lookup(mustParseName(t, "www.example."), dns.TypeRRSIG).Kind != dns.NoData {
		t.Fatal("RRSIG leaked into base dns.Zone")
	}
	if built.Lookup(mustParseName(t, "www.example."), dns.TypeNSEC).Kind != dns.NoData {
		t.Fatal("NSEC leaked into base dns.Zone")
	}
	// Delegation NS must NOT have signatures attached, whereas DS at delegation MUST.
	ref := built.Lookup(mustParseName(t, "sub.example."), dns.TypeNS)
	if ref.Kind != dns.Referral || pz.NumSignatures(ref.Position) != 0 {
		t.Fatalf("delegation NS got %d signatures, want 0", pz.NumSignatures(ref.Position))
	}
	dsRes := built.Lookup(mustParseName(t, "sub.example."), dns.TypeDS)
	if dsRes.Kind != dns.Found || pz.NumSignatures(dsRes.Position) != 1 {
		t.Fatalf("delegation DS got %d signatures, want 1", pz.NumSignatures(dsRes.Position))
	}
	// Apex A and SOA must preserve distinct RRSIG wire TTLs.
	aRes := built.Lookup(mustParseName(t, "example."), dns.TypeA)
	soaRes := built.Lookup(mustParseName(t, "example."), dns.TypeSOA)
	if pz.SetSignatureTTL(aRes.Position) != 300 || pz.SetSignatureTTL(soaRes.Position) != 3600 {
		t.Fatalf("distinct apex RRSIG TTLs lost: A=%d SOA=%d", pz.SetSignatureTTL(aRes.Position), pz.SetSignatureTTL(soaRes.Position))
	}
	// NSEC FindProof: exact match, covered interior, wrap-around before apex (not possible since apex is first, test after last).
	pos, match, ok := pz.FindProof(mustParseName(t, "www.example."))
	if !ok || !match || !pz.LinkName(pos).Equal(mustParseName(t, "www.example.")) || pz.LinkType(pos) != dns.TypeNSEC || pz.LinkTTL(pos) == 0 || pz.LinkSignatureTTL(pos) == 0 {
		t.Fatalf("NSEC FindProof(www) unexpected: pos=%d match=%v ok=%v", pos, match, ok)
	}
	if len(pz.AppendLinkData(nil, pos)) == 0 || pz.NumSignatures(pos) != 1 || len(pz.AppendSignature(nil, pos, 0)) == 0 {
		t.Fatal("NSEC link data/signature empty")
	}
	if _, match, ok := pz.FindProof(mustParseName(t, "zzz.example.")); !ok || match {
		t.Fatalf("NSEC FindProof(zzz) should cover, got match=%v ok=%v", match, ok)
	}
	// Verify extra records retained duplicate NSEC and unattached delegation NS RRSIG.
	if len(pz.ExtraRecords()) < 2 {
		t.Fatalf("expected extra records >= 2, got %d", len(pz.ExtraRecords()))
	}
	if pz.EstimatedBytes() <= 0 || ZoneMemoryBytes(built) <= built.EstimatedBytes() {
		t.Fatalf("ZoneMemoryBytes failed to include PresignedZone: base=%d total=%d pz=%d", built.EstimatedBytes(), ZoneMemoryBytes(built), pz.EstimatedBytes())
	}
	// Bounds safety checks.
	if pz.NumSignatures(-1) != 0 || pz.NumSignatures(999999) != 0 ||
		len(pz.AppendSignature(nil, -1, 0)) != 0 || len(pz.AppendSignature(nil, aRes.Position, 99)) != 0 ||
		len(pz.AppendSignature(nil, 999999, 0)) != 0 ||
		pz.SetSignatureTTL(-1) != 0 || pz.LinkSignatureTTL(999999) != 0 {
		t.Fatal("bounds check failed on PresignedZone")
	}
}

func TestBuildPresignedNSEC3ChainSelectionOptOutAndRFC5155(t *testing.T) {
	key := testKey(t, 2)
	zname := mustParseName(t, "sec3.example.")
	salt := []byte{0xde, 0xad, 0xbe, 0xef}
	iters := 5

	soa, _ := dns.ParseRRset(zname, dns.TypeSOA, 3600, []string{"ns1 admin 1 3600 600 86400 300"}, zname)
	ns, _ := dns.ParseRRset(zname, dns.TypeNS, 3600, []string{"ns1.sec3.example."}, zname)
	dk, _ := dns.NewRRset(zname, dns.TypeDNSKEY, 86400, [][]byte{key.Public().AppendData(nil)})
	paramData := append([]byte{hashSHA1, 0, 0, byte(iters), byte(len(salt) & 0xff)}, salt...)
	param, _ := dns.NewRRset(zname, dns.TypeNSEC3PARAM, 0, [][]byte{paramData})
	wild, _ := dns.ParseRRset(mustParseName(t, "*.sec3.example."), dns.TypeTXT, 300, []string{`"wild"`}, zname)

	// Build two NSEC3 links for active chain (with Opt-Out flag=1, salt, iters=5).
	hApex := iteratedHash(zname, salt, iters)
	hWild := iteratedHash(mustParseName(t, "*.sec3.example."), salt, iters)
	hashes := []hash{hApex, hWild}
	slices.SortFunc(hashes, func(a, b hash) int { return bytes.Compare(a[:], b[:]) })

	makeNSEC3 := func(own, next hash, flags byte, it uint16, slt []byte, types []dns.Type) (dns.RRset, dns.RRset) {
		var label [hashLabelLen]byte
		base32Hex.Encode(label[:], own[:])
		owner, _ := zname.Child(string(label[:]))
		rd := make([]byte, 0, 64)
		rd = append(rd, hashSHA1, flags)
		rd = binary.BigEndian.AppendUint16(rd, it)
		rd = append(rd, byte(len(slt)&0xff))
		rd = append(rd, slt...)
		rd = append(rd, hashLen)
		rd = append(rd, next[:]...)
		rd = dns.AppendTypeBitmaps(rd, types)
		rrs, err := dns.NewRRset(owner, dns.TypeNSEC3, 300, [][]byte{rd})
		if err != nil {
			t.Fatalf("NewRRset NSEC3: %v", err)
		}
		sig, err := dns.NewRRset(owner, dns.TypeRRSIG, 300, [][]byte{makeSignedRRSIG(t, key, zname, rrs, testNow)})
		if err != nil {
			t.Fatalf("NewRRset RRSIG(NSEC3): %v", err)
		}
		return rrs, sig
	}

	n1, s1 := makeNSEC3(hashes[0], hashes[1], 1, uint16(iters), salt, []dns.Type{dns.TypeSOA, dns.TypeNS, dns.TypeDNSKEY, dns.TypeNSEC3PARAM, dns.TypeRRSIG})
	n2, s2 := makeNSEC3(hashes[1], hashes[0], 1, uint16(iters), salt, []dns.Type{dns.TypeTXT, dns.TypeRRSIG})
	// Secondary outgoing NSEC3 chain with different salt -> must NOT mix into active chain, must be preserved in ExtraRecords.
	otherSalt := []byte{0x01, 0x02}
	nOther, _ := makeNSEC3(iteratedHash(zname, otherSalt, 0), iteratedHash(zname, otherSalt, 0), 0, 0, otherSalt, []dns.Type{dns.TypeSOA})
	// Invalid/excessive iterations NSEC3 (151 > MaxPresignedNSEC3Iterations) -> must go to ExtraRecords, never hashed.
	nTooMany, _ := makeNSEC3(iteratedHash(zname, nil, 0), iteratedHash(zname, nil, 0), 0, MaxPresignedNSEC3Iterations+1, nil, []dns.Type{dns.TypeSOA})
	// Duplicate owner NSEC3 -> second goes to ExtraRecords.
	nDup, _ := makeNSEC3(hashes[0], hashes[1], 1, uint16(iters), salt, []dns.Type{dns.TypeSOA})
	// Stray NSEC record alongside NSEC3+NSEC3PARAM -> goes to ExtraRecords.
	strayNSEC, _ := dns.ParseRRset(zname, dns.TypeNSEC, 300, []string{"sec3.example. SOA"}, zname)
	// Wrong-depth NSEC3 owner (grandchild, not direct child of zone) -> goes to ExtraRecords.
	badOwner := mustParseName(t, "0123456789abcdefghijklmnopqrstuv.sub.sec3.example.")
	badNSEC3, _ := dns.NewRRset(badOwner, dns.TypeNSEC3, 300, [][]byte{append(append([]byte{1, 0, 0, 0, 0, 20}, bytes.Repeat([]byte{2}, 20)...), 0, 1, 0x40)})

	sets := []dns.RRset{soa, ns, dk, param, wild, n1, s1, n2, s2, nOther, nTooMany, nDup, strayNSEC, badNSEC3}
	built := BuildPresigned(zname, sets)
	pz, ok := built.Attached().(*PresignedZone)
	if !ok || pz == nil {
		t.Fatalf("expected *PresignedZone, got %T", built.Attached())
	}
	gotIters, gotSalt, gotOptOut := pz.NSEC3Params()
	if pz.Denial() != NSEC3 || !pz.HasChain() || !pz.HasOptOut() || pz.NumLinks() != 2 || gotIters != iters || !bytes.Equal(gotSalt, salt) || !gotOptOut {
		t.Fatalf("unexpected NSEC3 params: denial=%v links=%d iters=%d salt=%x optOut=%v hasOptOut=%v", pz.Denial(), pz.NumLinks(), gotIters, gotSalt, gotOptOut, pz.HasOptOut())
	}
	// RFC 5155 §7.2.8: querying exact NSEC3 owner name MUST expand *.sec3.example., NOT return NoData at the NSEC3 node!
	res := built.Lookup(n1.Name, dns.TypeTXT)
	if res.Kind != dns.Found || !res.Wildcard {
		t.Fatalf("Lookup(nsec3-owner, TXT) = (Kind=%v Wildcard=%v), want Found+Wildcard", res.Kind, res.Wildcard)
	}
	// FindProof for apex matches exact hash; FindProof for nonexistent wraps/covers cleanly.
	pos, match, found := pz.FindProof(zname)
	if !found || !match || pz.LinkType(pos) != dns.TypeNSEC3 || pz.NumSignatures(pos) != 1 || len(pz.AppendSignature(nil, pos, 0)) == 0 {
		t.Fatalf("NSEC3 FindProof(apex) failed: pos=%d match=%v found=%v", pos, match, found)
	}
	if pz.LinkTTL(pos) != 300 || pz.LinkSignatureTTL(pos) != 300 || len(pz.AppendLinkData(nil, pos)) == 0 || !pz.LinkName(pos).IsSubdomainOf(zname) {
		t.Fatal("NSEC3 link accessors invalid")
	}
	// Force wrap-around check by probing several nonexistent names.
	for _, label := range []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l"} {
		if _, m, ok := pz.FindProof(mustParseName(t, label+".sec3.example.")); !ok || m {
			t.Fatalf("expected covering NSEC3 for %s", label)
		}
	}
	// ExtraRecords must preserve nOther, nTooMany, nDup, strayNSEC, badNSEC3.
	if len(pz.ExtraRecords()) < 5 {
		t.Fatalf("expected >= 5 extra records, got %d", len(pz.ExtraRecords()))
	}
	// Bounds checks for NSEC3 branch.
	if pz.NumSignatures(999999) != 0 || len(pz.AppendSignature(nil, 999999, 0)) != 0 || pz.LinkSignatureTTL(999999) != 0 {
		t.Fatal("NSEC3 bounds check failed")
	}

	// Without apex NSEC3PARAM, selectNSEC3Chain picks largest valid group deterministically.
	builtNoParam := BuildPresigned(zname, []dns.RRset{soa, ns, n1, s1, n2, s2, nOther})
	pzNoParam, ok := builtNoParam.Attached().(*PresignedZone)
	if !ok || pzNoParam == nil {
		t.Fatalf("expected *PresignedZone without NSEC3PARAM, got %T", builtNoParam.Attached())
	}
	if gi, gs, _ := pzNoParam.NSEC3Params(); gi != iters || !bytes.Equal(gs, salt) || pzNoParam.NumLinks() != 2 {
		t.Fatalf("without NSEC3PARAM expected largest group (iters=%d salt=%x), got (%d %x links=%d)", iters, salt, gi, gs, pzNoParam.NumLinks())
	}

	// Without apex NSEC3PARAM and with NSEC present, prefer NSEC and preserve NSEC3 in ExtraRecords.
	builtPreferNSEC := BuildPresigned(zname, []dns.RRset{soa, ns, strayNSEC, n1})
	pzPref, ok := builtPreferNSEC.Attached().(*PresignedZone)
	if !ok || pzPref == nil {
		t.Fatalf("expected *PresignedZone for mixed NSEC+NSEC3, got %T", builtPreferNSEC.Attached())
	}
	if pzPref.Denial() != NSEC || pzPref.NumLinks() != 1 || len(pzPref.ExtraRecords()) != 1 {
		t.Fatalf("mixed NSEC+NSEC3 without NSEC3PARAM: denial=%v links=%d extra=%d", pzPref.Denial(), pzPref.NumLinks(), len(pzPref.ExtraRecords()))
	}

	// RRSIG-only (no valid chain; only excessive-iteration NSEC3): HasChain() == false, FindProof returns ok=false.
	soaSig, _ := dns.NewRRset(zname, dns.TypeRRSIG, 3600, [][]byte{makeSignedRRSIG(t, key, zname, soa, testNow)})
	builtNoChain := BuildPresigned(zname, []dns.RRset{soa, ns, soaSig, nTooMany})
	pzNoChain, ok := builtNoChain.Attached().(*PresignedZone)
	if !ok || pzNoChain == nil {
		t.Fatalf("expected *PresignedZone for chainless zone, got %T", builtNoChain.Attached())
	}
	if pzNoChain.HasChain() || pzNoChain.HasOptOut() || pzNoChain.NumLinks() != 0 {
		t.Fatalf("expected HasChain=false HasOptOut=false, got hasChain=%v hasOptOut=%v links=%d", pzNoChain.HasChain(), pzNoChain.HasOptOut(), pzNoChain.NumLinks())
	}
	if _, _, ok := pzNoChain.FindProof(zname); ok {
		t.Fatal("FindProof on chainless PresignedZone returned ok=true")
	}
	soaPos := builtNoChain.Lookup(zname, dns.TypeSOA).Position
	if pzNoChain.NumSignatures(soaPos) != 1 {
		t.Fatalf("chainless PresignedZone lost SOA signature: %d", pzNoChain.NumSignatures(soaPos))
	}
}

func TestBuildPresignedNSEC3ApexCacheAndHasOptOut(t *testing.T) {
	if MaxPresignedNSEC3Iterations != 150 {
		t.Fatalf("MaxPresignedNSEC3Iterations = %d, want 150 (DEC-P07)", MaxPresignedNSEC3Iterations)
	}
	zname := mustParseName(t, "apex150.example.")
	upperZname := mustParseName(t, "APEX150.EXAMPLE.")
	wwwName := mustParseName(t, "www.apex150.example.")
	salt := []byte{0x12, 0x34, 0x56, 0x78}
	const iters = MaxPresignedNSEC3Iterations

	soa, _ := dns.ParseRRset(zname, dns.TypeSOA, 3600, []string{"ns1 admin 1 3600 600 86400 300"}, zname)
	ns, _ := dns.ParseRRset(zname, dns.TypeNS, 3600, []string{"ns1.apex150.example."}, zname)
	www, _ := dns.ParseRRset(wwwName, dns.TypeA, 300, []string{"192.0.2.1"}, zname)
	paramData := append([]byte{hashSHA1, 0, byte(iters >> 8), byte(iters & 0xff), byte(len(salt) & 0xff)}, salt...)
	param, _ := dns.NewRRset(zname, dns.TypeNSEC3PARAM, 0, [][]byte{paramData})

	hApex := iteratedHash(zname, salt, iters)
	hWWW := iteratedHash(wwwName, salt, iters)
	makeLink := func(own, next hash, flags byte, types []dns.Type) dns.RRset {
		var label [hashLabelLen]byte
		base32Hex.Encode(label[:], own[:])
		owner, _ := zname.Child(string(label[:]))
		rd := make([]byte, 0, 64)
		rd = append(rd, hashSHA1, flags)
		rd = binary.BigEndian.AppendUint16(rd, uint16(iters))
		rd = append(rd, byte(len(salt)&0xff))
		rd = append(rd, salt...)
		rd = append(rd, hashLen)
		rd = append(rd, next[:]...)
		rd = dns.AppendTypeBitmaps(rd, types)
		rrs, err := dns.NewRRset(owner, dns.TypeNSEC3, 300, [][]byte{rd})
		if err != nil {
			t.Fatalf("NewRRset NSEC3: %v", err)
		}
		return rrs
	}

	var apexLabel [hashLabelLen]byte
	base32Hex.Encode(apexLabel[:], hApex[:])
	wantApexOwner, _ := zname.Child(string(apexLabel[:]))

	for _, optOut := range []bool{false, true} {
		var flags byte
		if optOut {
			flags = 1
		}
		hashes := []hash{hApex, hWWW}
		slices.SortFunc(hashes, func(a, b hash) int { return bytes.Compare(a[:], b[:]) })
		n1 := makeLink(hashes[0], hashes[1], flags, []dns.Type{dns.TypeSOA, dns.TypeNS})
		n2 := makeLink(hashes[1], hashes[0], flags, []dns.Type{dns.TypeA})

		built := BuildPresigned(zname, []dns.RRset{soa, ns, www, param, n1, n2})
		pz, ok := built.Attached().(*PresignedZone)
		if !ok || pz == nil {
			t.Fatalf("optOut=%v: expected *PresignedZone, got %T", optOut, built.Attached())
		}
		if pz.HasOptOut() != optOut {
			t.Fatalf("optOut=%v: HasOptOut() = %v", optOut, pz.HasOptOut())
		}
		if !pz.hasApex {
			t.Fatalf("optOut=%v: expected hasApex=true", optOut)
		}
		pos, match, ok := pz.FindProof(zname)
		if !ok || !match || pos != pz.apexPos || !pz.LinkName(pos).Equal(wantApexOwner) {
			t.Fatalf("optOut=%v: FindProof(apex) = (%d, %v, %v) owner=%s, want pos=%d owner=%s",
				optOut, pos, match, ok, pz.LinkName(pos), pz.apexPos, wantApexOwner)
		}
		upPos, upMatch, upOK := pz.FindProof(upperZname)
		if !upOK || !upMatch || upPos != pz.apexPos {
			t.Fatalf("optOut=%v: FindProof(UPPER apex) = (%d, %v, %v), want (%d, true, true)",
				optOut, upPos, upMatch, upOK, pz.apexPos)
		}
		if allocs := testing.AllocsPerRun(20, func() {
			p, m, found := pz.FindProof(upperZname)
			if !found || !m || p != pz.apexPos {
				t.Fatal("cached apex lookup mismatch")
			}
		}); allocs != 0 {
			t.Fatalf("optOut=%v: cached FindProof(apex) allocated %v times, want 0", optOut, allocs)
		}
	}

	// Incomplete NSEC3 chain missing the apex link must not set hasApex and must return matches=false.
	onlyWWW := makeLink(hWWW, hWWW, 1, []dns.Type{dns.TypeA})
	broken := BuildPresigned(zname, []dns.RRset{soa, ns, www, param, onlyWWW})
	pzBroken, ok := broken.Attached().(*PresignedZone)
	if !ok || pzBroken == nil {
		t.Fatalf("expected *PresignedZone for incomplete chain, got %T", broken.Attached())
	}
	if pzBroken.hasApex {
		t.Fatal("expected hasApex=false when apex NSEC3 is absent")
	}
	if _, match, ok := pzBroken.FindProof(zname); !ok || match {
		t.Fatalf("FindProof(apex) without apex link = (match=%v, ok=%v), want (false, true)", match, ok)
	}
}
