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
	}
}
