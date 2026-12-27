package dns

import (
	"errors"
	"strings"
	"testing"
)

func TestDNAMELookupAndSynthesize(t *testing.T) {
	origin := mustName(t, "example.com.")
	soa, err := ParseRRset(origin, TypeSOA, 3600, []string{"ns1 admin 2026122301 3600 600 86400 300"}, origin)
	must(t, err)
	ns, err := ParseRRset(origin, TypeNS, 3600, []string{"ns1.example.com."}, origin)
	must(t, err)
	nsA, err := ParseRRset(mustName(t, "ns1.example.com."), TypeA, 3600, []string{"192.0.2.1"}, origin)
	must(t, err)
	dnameOwner := mustName(t, "old.example.com.")
	dn, err := ParseRRset(dnameOwner, TypeDNAME, 600, []string{"new.example.com."}, origin)
	must(t, err)
	newHost, err := ParseRRset(mustName(t, "www.new.example.com."), TypeA, 300, []string{"192.0.2.50"}, origin)
	must(t, err)

	z, probs := NewZone(origin, []RRset{soa, ns, nsA, dn, newHost})
	for _, p := range probs {
		if !p.Warning {
			t.Fatalf("unexpected zone error: %v", p)
		}
	}

	// Query at the DNAME owner itself returns DNAME (not Redirect).
	r := z.Lookup(dnameOwner, TypeDNAME)
	if r.Kind != Found || r.Set.Type != TypeDNAME {
		t.Fatalf("at DNAME owner: got Kind=%v Type=%v, want Found/DNAME", r.Kind, r.Set.Type)
	}

	// Query strictly below DNAME returns Redirect and synthesizes CNAME.
	qname := mustName(t, "www.old.example.com.")
	r = z.Lookup(qname, TypeA)
	if r.Kind != Redirect || r.Set.Type != TypeDNAME {
		t.Fatalf("below DNAME: got Kind=%v Type=%v, want Redirect/DNAME", r.Kind, r.Set.Type)
	}
	cname, target, err := r.SynthesizeCNAME(qname)
	if err != nil {
		t.Fatalf("SynthesizeCNAME: %v", err)
	}
	if !target.Equal(mustName(t, "www.new.example.com.")) {
		t.Fatalf("synthesized target = %s, want www.new.example.com.", target)
	}
	if cname.Type != TypeCNAME || cname.TTL != 600 || !cname.Name.Equal(qname) {
		t.Fatalf("unexpected synthesized CNAME: %+v", cname)
	}

	// YXDOMAIN when synthesized target exceeds 255 bytes.
	longTarget := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + ".example.com."
	dnLong, err := ParseRRset(dnameOwner, TypeDNAME, 600, []string{longTarget}, origin)
	must(t, err)
	z2, _ := NewZone(origin, []RRset{soa, ns, nsA, dnLong})
	longQ := mustName(t, strings.Repeat("x", 60)+"."+strings.Repeat("y", 40)+".old.example.com.")
	r2 := z2.Lookup(longQ, TypeA)
	if r2.Kind != Redirect {
		t.Fatalf("expected Redirect, got %v", r2.Kind)
	}
	if _, _, err := r2.SynthesizeCNAME(longQ); !errors.Is(err, ErrNameTooLong) {
		t.Fatalf("expected ErrNameTooLong, got %v", err)
	}

	// Patch adding and removing DNAME updates redirection.
	patched, _ := z.Patch([]RRset{{Name: dnameOwner, Type: TypeDNAME}})
	if r3 := patched.Lookup(qname, TypeA); r3.Kind != NoName {
		t.Fatalf("after removing DNAME: got Kind=%v, want NoName", r3.Kind)
	}
}

func TestZONEMDComputeAndVerify(t *testing.T) {
	origin := mustName(t, "example.com.")
	soa, err := ParseRRset(origin, TypeSOA, 3600, []string{"ns1 admin 2026122301 3600 600 86400 300"}, origin)
	must(t, err)
	ns, err := ParseRRset(origin, TypeNS, 3600, []string{"ns1.example.com."}, origin)
	must(t, err)
	a, err := ParseRRset(mustName(t, "ns1.example.com."), TypeA, 3600, []string{"192.0.2.1"}, origin)
	must(t, err)

	z, _ := NewZone(origin, []RRset{soa, ns, a})
	for _, alg := range []uint8{ZONEMDHashSHA384, ZONEMDHashSHA512} {
		rdata, err := ComputeZONEMD(z, ZONEMDSchemeSimple, alg)
		if err != nil {
			t.Fatalf("ComputeZONEMD(alg=%d): %v", alg, err)
		}
		zmdSet, err := NewRRset(origin, TypeZONEMD, 3600, [][]byte{rdata})
		if err != nil {
			t.Fatalf("NewRRset(ZONEMD): %v", err)
		}
		zWithMD, _ := NewZone(origin, []RRset{soa, ns, a, zmdSet})
		if err := VerifyZONEMD(zWithMD); err != nil {
			t.Fatalf("VerifyZONEMD(alg=%d): %v", alg, err)
		}

		// Mutating a record breaks ZONEMD verification.
		a2, err := ParseRRset(mustName(t, "ns1.example.com."), TypeA, 3600, []string{"192.0.2.2"}, origin)
		must(t, err)
		zBad, _ := NewZone(origin, []RRset{soa, ns, a2, zmdSet})
		if err := VerifyZONEMD(zBad); !errors.Is(err, ErrZONEMDMismatch) {
			t.Fatalf("VerifyZONEMD after edit: got %v, want ErrZONEMDMismatch", err)
		}

		// RecomputeZONEMD updates digest automatically and VerifyZONEMD passes.
		zFixed, changed, err := RecomputeZONEMD(zBad)
		if err != nil || !changed {
			t.Fatalf("RecomputeZONEMD: changed=%v err=%v", changed, err)
		}
		if err := VerifyZONEMD(zFixed); err != nil {
			t.Fatalf("VerifyZONEMD after RecomputeZONEMD: %v", err)
		}
		// Calling RecomputeZONEMD again is idempotent (changed=false).
		if _, changed2, err := RecomputeZONEMD(zFixed); err != nil || changed2 {
			t.Fatalf("RecomputeZONEMD idempotent: changed=%v err=%v", changed2, err)
		}
	}

	// ExportBINDWithMeta round-trips disabled and comment through ImportZone.
	www, err := ParseRRset(mustName(t, "www.example.com."), TypeA, 300, []string{"192.0.2.42"}, origin)
	must(t, err)
	exported := ExportBINDWithMeta(origin, []ImportedRRset{
		{RRset: soa},
		{RRset: ns},
		{RRset: a, Comment: "primary ns"},
		{RRset: www, Disabled: true, Comment: "maintenance"},
	})
	imp, err := ImportZone(origin, exported, FormatBIND)
	if err != nil {
		t.Fatalf("ImportZone(ExportBINDWithMeta): %v\n%s", err, exported)
	}
	foundWWW := false
	for _, it := range imp.RRsets {
		if it.RRset.Name.Equal(mustName(t, "www.example.com.")) && it.RRset.Type == TypeA {
			foundWWW = true
			if !it.Disabled || it.Comment != "maintenance" {
				t.Fatalf("round-trip meta = disabled:%v comment:%q", it.Disabled, it.Comment)
			}
		}
	}
	if !foundWWW {
		t.Fatalf("exported www missing after re-import:\n%s", exported)
	}
}

func TestRecomputeZONEMDDeduplicatesSchemeAlgPairs(t *testing.T) {
	origin := mustName(t, "example.com.")
	soa, err := ParseRRset(origin, TypeSOA, 3600, []string{"ns1 admin 2026122601 3600 600 86400 300"}, origin)
	must(t, err)
	ns, err := ParseRRset(origin, TypeNS, 3600, []string{"ns1.example.com."}, origin)
	must(t, err)
	a, err := ParseRRset(mustName(t, "ns1.example.com."), TypeA, 3600, []string{"192.0.2.1"}, origin)
	must(t, err)

	// Two distinct stale SHA-384 ZONEMD records (same scheme=1, hashAlg=1) plus one SHA-512 record.
	stale384a := append([]byte{0, 0, 0, 1, ZONEMDSchemeSimple, ZONEMDHashSHA384}, make([]byte, 48)...)
	stale384b := append([]byte{0, 0, 0, 2, ZONEMDSchemeSimple, ZONEMDHashSHA384}, make([]byte, 48)...)
	stale384b[len(stale384b)-1] = 0xff
	stale512 := append([]byte{0, 0, 0, 1, ZONEMDSchemeSimple, ZONEMDHashSHA512}, make([]byte, 64)...)

	zmdSet, err := NewRRset(origin, TypeZONEMD, 3600, [][]byte{stale384a, stale384b, stale512})
	must(t, err)
	z, _ := NewZone(origin, []RRset{soa, ns, a, zmdSet})

	recomputed, changed, err := RecomputeZONEMD(z)
	if err != nil || !changed {
		t.Fatalf("RecomputeZONEMD with duplicate (scheme, hashAlg): changed=%v err=%v", changed, err)
	}
	apexZMD := recomputed.apex(TypeZONEMD)
	if apexZMD == nil || apexZMD.Len() != 2 {
		t.Fatalf("recomputed ZONEMD len = %d, want 2 (1 SHA-384 + 1 SHA-512)", apexZMD.Len())
	}
	if err := VerifyZONEMD(recomputed); err != nil {
		t.Fatalf("VerifyZONEMD after dedup recompute: %v", err)
	}
	if _, changed2, err := RecomputeZONEMD(recomputed); err != nil || changed2 {
		t.Fatalf("second RecomputeZONEMD: changed=%v err=%v, want false, nil", changed2, err)
	}
}

func TestZoneSetCutsDNAMEAndNSInteraction(t *testing.T) {
	origin := mustName(t, "example.com.")
	soa, _ := ParseRRset(origin, TypeSOA, 3600, []string{"ns1 admin 1 3600 600 86400 300"}, origin)
	ns, _ := ParseRRset(origin, TypeNS, 3600, []string{"ns1.example.com."}, origin)
	nsA, _ := ParseRRset(mustName(t, "ns1.example.com."), TypeA, 3600, []string{"192.0.2.1"}, origin)

	t.Run("NS under DNAME does not mask DNAME and sibling NS still delegates", func(t *testing.T) {
		dnameA, _ := ParseRRset(mustName(t, "a.example.com."), TypeDNAME, 600, []string{"target.other.net."}, origin)
		nsUnder, _ := ParseRRset(mustName(t, "sub.a.example.com."), TypeNS, 600, []string{"ns1.other.net."}, origin)
		leafUnder, _ := ParseRRset(mustName(t, "leaf.sub.a.example.com."), TypeA, 600, []string{"192.0.2.50"}, origin)
		siblingNS, _ := ParseRRset(mustName(t, "b.example.com."), TypeNS, 600, []string{"ns1.other.net."}, origin)

		z, probs := NewZone(origin, []RRset{soa, ns, nsA, dnameA, nsUnder, leafUnder, siblingNS})

		// Queries strictly below a.example.com. must Redirect via DNAME, NOT return Referral for sub.a.
		for _, q := range []string{"sub.a.example.com.", "leaf.sub.a.example.com.", "other.sub.a.example.com."} {
			r := z.Lookup(mustName(t, q), TypeA)
			if r.Kind != Redirect || r.Set.Type != TypeDNAME {
				t.Fatalf("Lookup(%s) = Kind %v Type %v, want Redirect/DNAME", q, r.Kind, r.Set.Type)
			}
		}
		// DNAME owner itself is authoritative.
		if r := z.Lookup(mustName(t, "a.example.com."), TypeDNAME); r.Kind != Found {
			t.Fatalf("Lookup(a.example.com. DNAME) = %v, want Found", r.Kind)
		}
		// Sibling b.example.com. right after a.example.com.'s subtree must STILL be a Delegation!
		if r := z.Lookup(mustName(t, "x.b.example.com."), TypeA); r.Kind != Referral || !r.Set.Name.Equal(mustName(t, "b.example.com.")) {
			t.Fatalf("Lookup(x.b.example.com.) = Kind %v Name %s, want Referral at b.example.com.", r.Kind, r.Set.Name)
		}
		// sub.a.example.com. NS must be warned as ErrUnderDNAME, not ErrDelegated.
		foundUnderDNAME := false
		for _, p := range probs {
			if p.Name.Equal(mustName(t, "sub.a.example.com.")) && p.Type == TypeNS {
				if !errors.Is(p.Err, ErrUnderDNAME) {
					t.Fatalf("sub.a NS problem = %v, want ErrUnderDNAME", p.Err)
				}
				foundUnderDNAME = true
			}
		}
		if !foundUnderDNAME {
			t.Fatalf("expected ErrUnderDNAME warning for sub.a.example.com. NS, probs=%+v", probs)
		}
	})

	t.Run("Patch adding and removing DNAME above NS updates cuts", func(t *testing.T) {
		nsUnder, _ := ParseRRset(mustName(t, "sub.a.example.com."), TypeNS, 600, []string{"ns1.other.net."}, origin)
		leafUnder, _ := ParseRRset(mustName(t, "leaf.sub.a.example.com."), TypeA, 600, []string{"192.0.2.50"}, origin)
		dnameA, _ := ParseRRset(mustName(t, "a.example.com."), TypeDNAME, 600, []string{"target.other.net."}, origin)

		z0, _ := NewZone(origin, []RRset{soa, ns, nsA, nsUnder, leafUnder})
		if r := z0.Lookup(mustName(t, "leaf.sub.a.example.com."), TypeA); r.Kind != Referral {
			t.Fatalf("before DNAME: got %v, want Referral", r.Kind)
		}

		// Patch adds a.example.com. DNAME above sub.a.example.com. NS.
		z1, _ := z0.Patch([]RRset{dnameA})
		if r := z1.Lookup(mustName(t, "leaf.sub.a.example.com."), TypeA); r.Kind != Redirect {
			t.Fatalf("after adding DNAME: got %v, want Redirect", r.Kind)
		}

		// Patch removes a.example.com. DNAME -> sub.a.example.com. becomes a Referral again.
		z2, _ := z1.Patch([]RRset{{Name: mustName(t, "a.example.com."), Type: TypeDNAME}})
		if r := z2.Lookup(mustName(t, "leaf.sub.a.example.com."), TypeA); r.Kind != Referral {
			t.Fatalf("after removing DNAME: got %v, want Referral", r.Kind)
		}
	})

	t.Run("DNAME under NS stays delegated and apex DNAME covers child NS", func(t *testing.T) {
		delNS, _ := ParseRRset(mustName(t, "del.example.com."), TypeNS, 600, []string{"ns1.other.net."}, origin)
		dnameUnderNS, _ := ParseRRset(mustName(t, "d.del.example.com."), TypeDNAME, 600, []string{"target.other.net."}, origin)
		zDel, _ := NewZone(origin, []RRset{soa, ns, nsA, delNS, dnameUnderNS})
		if r := zDel.Lookup(mustName(t, "x.d.del.example.com."), TypeA); r.Kind != Referral {
			t.Fatalf("DNAME under NS: got %v, want Referral", r.Kind)
		}

		apexDN, _ := ParseRRset(origin, TypeDNAME, 600, []string{"target.other.net."}, origin)
		zApex, _ := NewZone(origin, []RRset{soa, ns, nsA, apexDN, delNS})
		if r := zApex.Lookup(origin, TypeSOA); r.Kind != Found {
			t.Fatalf("apex SOA with apex DNAME: got %v, want Found", r.Kind)
		}
		if r := zApex.Lookup(mustName(t, "x.del.example.com."), TypeA); r.Kind != Redirect {
			t.Fatalf("child NS under apex DNAME: got %v, want Redirect", r.Kind)
		}
	})
}
