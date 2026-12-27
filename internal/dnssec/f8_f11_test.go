package dnssec

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func verifyECDSAP256RRSIG(t *testing.T, zone dns.Name, pub PublicKey, set dns.RRset, rrsigData []byte) {
	t.Helper()
	if len(rrsigData) < signerAt+64 {
		t.Fatalf("short RRSIG: %d bytes", len(rrsigData))
	}
	signerWire := zone.Lower().AppendWire(nil)
	sigOff := signerAt + len(signerWire)
	if len(rrsigData) != sigOff+64 {
		t.Fatalf("unexpected P-256 RRSIG len %d (want %d)", len(rrsigData), sigOff+64)
	}
	var payload []byte
	payload = append(payload, rrsigData[:sigOff]...)
	payload = set.AppendCanonical(payload)
	sum := sha256.Sum256(payload)

	keyWire := pub.AppendData(nil)
	if len(keyWire) != 4+64 {
		t.Fatalf("unexpected P-256 DNSKEY len %d", len(keyWire))
	}
	ecPub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append([]byte{0x04}, keyWire[4:68]...))
	if err != nil {
		t.Fatalf("ParseUncompressedPublicKey: %v", err)
	}
	r := new(big.Int).SetBytes(rrsigData[sigOff : sigOff+32])
	s := new(big.Int).SetBytes(rrsigData[sigOff+32 : sigOff+64])
	if !ecdsa.Verify(ecPub, sum[:], r, s) {
		t.Fatalf("RRSIG verification failed for %s %s", set.Name, set.Type)
	}
}

func signedExtraSets(z *Zone) []dns.RRset {
	var extra []dns.RRset
	for i := range z.zone.NumNames() {
		n := z.zone.NameAt(i)
		for j := range n.NumSets() {
			pos := n.FirstSet + j
			set := n.Set(j)
			sigs := z.Signatures(pos)
			if sigs.Len() == 0 {
				continue
			}
			raw := make([][]byte, sigs.Len())
			for k := range sigs.Len() {
				raw[k] = sigs.At(k).AppendData(nil, z.name)
			}
			if rrs, err := dns.NewRRset(set.Name, dns.TypeRRSIG, set.TTL, raw); err == nil {
				extra = append(extra, rrs)
			}
		}
	}
	for i := range z.NumLinks() {
		link := z.Link(i)
		if lrr, err := dns.NewRRset(link.Name(), link.Type(), link.TTL(), [][]byte{link.AppendData(nil)}); err == nil {
			extra = append(extra, lrr)
		}
		lsigs := link.Signatures()
		raw := make([][]byte, lsigs.Len())
		for k := range lsigs.Len() {
			raw[k] = lsigs.At(k).AppendData(nil, z.name)
		}
		if rrs, err := dns.NewRRset(link.Name(), dns.TypeRRSIG, link.TTL(), raw); err == nil {
			extra = append(extra, rrs)
		}
	}
	return extra
}

func TestSignedZONEMDRecomputeAndRenewal(t *testing.T) {
	origin := mustName(t, "example.com.")
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

	for _, denial := range []Denial{NSEC, NSEC3} {
		for _, tc := range []struct {
			name string
			alg  uint8
			hex  string
		}{
			{"SHA384", dns.ZONEMDHashSHA384, strings.Repeat("00", 48)},
			{"SHA512", dns.ZONEMDHashSHA512, strings.Repeat("aa", 64)},
		} {
			t.Run(denial.String()+"_"+tc.name, func(t *testing.T) {
				soa, _ := dns.ParseRRset(origin, dns.TypeSOA, 3600, []string{"ns1 admin 2026122501 3600 600 86400 300"}, origin)
				ns, _ := dns.ParseRRset(origin, dns.TypeNS, 3600, []string{"ns1.example.com."}, origin)
				www, _ := dns.ParseRRset(mustName(t, "www.example.com."), dns.TypeA, 300, []string{"192.0.2.10"}, origin)
				// Deliberately stale serial and dummy digest to verify Signing recomputes over the signed zone.
				var zmdText string
				if tc.alg == dns.ZONEMDHashSHA384 {
					zmdText = "1 1 1 " + tc.hex
				} else {
					zmdText = "1 1 2 " + tc.hex
				}
				zmd, err := dns.ParseRRset(origin, dns.TypeZONEMD, 3600, []string{zmdText}, origin)
				if err != nil {
					t.Fatalf("ParseRRset(ZONEMD): %v", err)
				}
				apexSets, err := ApexSets(origin, 3600, denial, key.Public())
				if err != nil {
					t.Fatal(err)
				}
				base, _ := dns.NewZone(origin, append([]dns.RRset{soa, ns, www, zmd}, apexSets...))
				signing, err := Start(base, Config{Denial: denial, Keys: []*PrivateKey{key}}, nil)
				if err != nil {
					t.Fatal(err)
				}
				if err := signing.Sign(now, signing.Missing()); err != nil {
					t.Fatal(err)
				}
				signed, err := signing.FinishAt(now)
				if err != nil {
					t.Fatal(err)
				}

				// 1. ZONEMD must validate over the COMPLETE signed zone (including DNSKEY, NSEC/NSEC3, NSEC3PARAM, RRSIGs).
				if err := dns.VerifyZONEMD(signed.Zone(), signedExtraSets(signed)...); err != nil {
					t.Fatalf("VerifyZONEMD on signed zone failed: %v", err)
				}
				// 2. RRSIG(ZONEMD) must cryptographically verify the recomputed ZONEMD RRset!
				res := signed.Zone().Lookup(origin, dns.TypeZONEMD)
				if res.Kind != dns.Found {
					t.Fatalf("apex ZONEMD lookup: %v", res.Kind)
				}
				if signed.NumSignatures(res.Position) != 1 {
					t.Fatalf("expected 1 RRSIG on ZONEMD, got %d", signed.NumSignatures(res.Position))
				}
				sigData := signed.AppendSignature(nil, res.Position, 0)
				verifyECDSAP256RRSIG(t, origin, key.Public(), res.Set, sigData)

				// 3. Renewing a non-ZONEMD signature later must ALSO recompute ZONEMD and re-sign it.
				later := now.Add(8 * 24 * time.Hour)
				reSign, err := Start(signed.Zone(), Config{Denial: denial, Keys: []*PrivateKey{key}}, signed)
				if err != nil {
					t.Fatal(err)
				}
				reSign.Renew(later, 7*24*time.Hour, 1) // renew just 1 non-ZONEMD signature
				if err := reSign.Sign(later, reSign.Missing()); err != nil {
					t.Fatal(err)
				}
				renewed, err := reSign.FinishAt(later)
				if err != nil {
					t.Fatal(err)
				}
				if err := dns.VerifyZONEMD(renewed.Zone(), signedExtraSets(renewed)...); err != nil {
					t.Fatalf("VerifyZONEMD after signature renewal failed: %v", err)
				}
				res2 := renewed.Zone().Lookup(origin, dns.TypeZONEMD)
				sigData2 := renewed.AppendSignature(nil, res2.Position, 0)
				verifyECDSAP256RRSIG(t, origin, key.Public(), res2.Set, sigData2)
			})
		}
	}
}

func TestSignedWeightedPoolCandidates(t *testing.T) {
	origin := mustName(t, "example.com.")
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

	soa, _ := dns.ParseRRset(origin, dns.TypeSOA, 3600, []string{"ns1 admin 1 3600 600 86400 300"}, origin)
	ns, _ := dns.ParseRRset(origin, dns.TypeNS, 3600, []string{"ns1.example.com."}, origin)
	wwwName := mustName(t, "www.example.com.")
	wwwFull, _ := dns.ParseRRset(wwwName, dns.TypeA, 60, []string{"192.0.2.1", "192.0.2.2"}, origin)
	c1, _ := dns.ParseRRset(wwwName, dns.TypeA, 60, []string{"192.0.2.1"}, origin)
	c2, _ := dns.ParseRRset(wwwName, dns.TypeA, 60, []string{"192.0.2.2"}, origin)
	pool, err := dns.NewWeightedPool([]dns.WeightedCandidate{
		{Weight: 1, RRset: c1},
		{Weight: 9, RRset: c2},
	})
	if err != nil {
		t.Fatal(err)
	}
	apexSets, err := ApexSets(origin, 3600, NSEC3, key.Public())
	if err != nil {
		t.Fatal(err)
	}
	base, _ := dns.NewZone(origin, append([]dns.RRset{soa, ns, wwwFull}, apexSets...))
	cfg := Config{Denial: NSEC3, Keys: []*PrivateKey{key}}
	opts := StartOptions{Weighted: []*dns.WeightedPool{pool}}

	est := SizeOfKeysWeighted(base, NSEC3, []PublicKey{key.Public()}, opts.Weighted)
	signing, err := StartWithOptions(base, cfg, opts, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := signing.Sign(now, signing.Missing()); err != nil {
		t.Fatal(err)
	}
	signed, err := signing.FinishAt(now)
	if err != nil {
		t.Fatal(err)
	}
	if !signed.HasWeighted() {
		t.Fatal("signed zone should report HasWeighted()=true")
	}
	if gotSize := signed.Size(); gotSize.Sets != est.Sets || gotSize.Signatures() != est.Signatures() {
		t.Fatalf("Size mismatch: got %+v, est %+v", gotSize, est)
	}

	res := signed.Zone().Lookup(wwwName, dns.TypeA)
	if res.Kind != dns.Found {
		t.Fatalf("lookup www A: %v", res.Kind)
	}
	gotPool, firstPos, ok := signed.WeightedPool(res.Position)
	if !ok || gotPool != pool {
		t.Fatalf("WeightedPool(%d): ok=%v", res.Position, ok)
	}
	for i := range gotPool.Len() {
		cand := gotPool.Candidate(i).RRset
		if signed.NumSignatures(firstPos+i) != 1 {
			t.Fatalf("candidate %d: expected 1 pre-signed RRSIG, got %d", i, signed.NumSignatures(firstPos+i))
		}
		sigData := signed.AppendSignature(nil, firstPos+i, 0)
		verifyECDSAP256RRSIG(t, origin, key.Public(), cand, sigData)
	}
	// Out-of-range weighted position returns 0 signatures safely.
	if signed.NumSignatures(firstPos+99) != 0 {
		t.Fatal("out-of-range weighted position should return 0 signatures")
	}

	// Re-signing with same candidates reuses all candidate signatures via keep(old).
	reSign, err := StartWithOptions(base, cfg, opts, signed)
	if err != nil {
		t.Fatal(err)
	}
	if reSign.Missing() != 0 {
		t.Fatalf("expected 0 missing signatures on keep(old), got %d", reSign.Missing())
	}
	if _, err := reSign.FinishAt(now); err != nil {
		t.Fatal(err)
	}
	// WeightedPools exposes active pools; mismatched candidate records are ignored by initWeighted.
	if pools := signed.WeightedPools(); len(pools) != 1 || pools[0] != pool {
		t.Fatalf("WeightedPools() = %v, want 1 pool", pools)
	}
	wrongA, _ := dns.ParseRRset(wwwName, dns.TypeA, 300, []string{"192.0.2.99"}, origin)
	wrongPool, err := dns.NewWeightedPool([]dns.WeightedCandidate{{Weight: 1, RRset: wrongA}})
	if err != nil {
		t.Fatal(err)
	}
	mismatchSign, err := StartWithOptions(base, cfg, StartOptions{Weighted: []*dns.WeightedPool{wrongPool}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := mismatchSign.Sign(now, mismatchSign.Missing()); err != nil {
		t.Fatal(err)
	}
	mismatchSigned, err := mismatchSign.FinishAt(now)
	if err != nil {
		t.Fatal(err)
	}
	if mismatchSigned.HasWeighted() {
		t.Fatal("mismatched weighted pool should be rejected by initWeighted")
	}
}
