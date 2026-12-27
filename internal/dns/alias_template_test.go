package dns

import (
	"errors"
	"testing"
)

func TestApplyZoneTemplateCNAMEExclusivity(t *testing.T) {
	origin := mustName(t, "child.example.")
	tplOrigin := mustName(t, "tpl.example.")

	soa := mustParseRRset(t, origin, TypeSOA, 3600, []string{"ns1.child.example. admin.child.example. 1 3600 600 86400 300"}, origin)
	ns := mustParseRRset(t, origin, TypeNS, 3600, []string{"ns1.child.example."}, origin)

	t.Run("existing CNAME suppresses template A and TXT", func(t *testing.T) {
		existingCNAME := mustParseRRset(t, mustName(t, "WWW.child.example."), TypeCNAME, 300, []string{"own.example.net."}, origin)
		tplA := mustParseRRset(t, mustName(t, "www.tpl.example."), TypeA, 300, []string{"192.0.2.10"}, tplOrigin)
		tplTXT := mustParseRRset(t, mustName(t, "www.tpl.example."), TypeTXT, 300, []string{`"from-tpl"`}, tplOrigin)
		tplOther := mustParseRRset(t, mustName(t, "api.tpl.example."), TypeA, 300, []string{"192.0.2.20"}, tplOrigin)

		merged, err := ApplyZoneTemplate(origin, []RRset{soa, ns, existingCNAME}, tplOrigin, []RRset{tplA, tplTXT, tplOther})
		if err != nil {
			t.Fatalf("ApplyZoneTemplate: %v", err)
		}
		z, problems := NewZone(origin, merged)
		for _, p := range problems {
			if errors.Is(p.Err, ErrCNAMEAlone) {
				t.Fatalf("unexpected ErrCNAMEAlone: %v", p)
			}
		}
		if _, ok := z.FindSet(mustName(t, "www.child.example."), TypeCNAME); !ok {
			t.Fatal("existing www CNAME missing after merge")
		}
		if _, ok := z.FindSet(mustName(t, "www.child.example."), TypeA); ok {
			t.Fatal("template www A was merged alongside existing www CNAME")
		}
		if _, ok := z.FindSet(mustName(t, "www.child.example."), TypeTXT); ok {
			t.Fatal("template www TXT was merged alongside existing www CNAME")
		}
		if _, ok := z.FindSet(mustName(t, "api.child.example."), TypeA); !ok {
			t.Fatal("unrelated template api A was not inherited")
		}
	})

	t.Run("existing A suppresses template CNAME while allowing sibling AAAA", func(t *testing.T) {
		existingA := mustParseRRset(t, mustName(t, "www.child.example."), TypeA, 300, []string{"192.0.2.55"}, origin)
		tplCNAME := mustParseRRset(t, mustName(t, "WWW.tpl.example."), TypeCNAME, 300, []string{"hijack.example.net."}, tplOrigin)
		tplAAAA := mustParseRRset(t, mustName(t, "www.tpl.example."), TypeAAAA, 300, []string{"2001:db8::55"}, tplOrigin)

		merged, err := ApplyZoneTemplate(origin, []RRset{soa, ns, existingA}, tplOrigin, []RRset{tplCNAME, tplAAAA})
		if err != nil {
			t.Fatalf("ApplyZoneTemplate: %v", err)
		}
		z, problems := NewZone(origin, merged)
		for _, p := range problems {
			if errors.Is(p.Err, ErrCNAMEAlone) {
				t.Fatalf("unexpected ErrCNAMEAlone: %v", p)
			}
		}
		if _, ok := z.FindSet(mustName(t, "www.child.example."), TypeCNAME); ok {
			t.Fatal("template www CNAME was merged alongside existing www A")
		}
		if r := z.Lookup(mustName(t, "www.child.example."), TypeA); r.Kind != Found || r.Set.Type != TypeA {
			t.Fatalf("www A lookup hijacked or missing: kind=%v type=%v", r.Kind, r.Set.Type)
		}
		if _, ok := z.FindSet(mustName(t, "www.child.example."), TypeAAAA); !ok {
			t.Fatal("compatible template www AAAA was not inherited alongside existing www A")
		}
	})

	t.Run("besideCNAME types coexist with CNAME in both directions", func(t *testing.T) {
		existingCNAME := mustParseRRset(t, mustName(t, "alias.child.example."), TypeCNAME, 300, []string{"target.example.net."}, origin)
		tplNSEC := mustParseRRset(t, mustName(t, "alias.tpl.example."), TypeNSEC, 300, []string{"next.tpl.example. CNAME RRSIG NSEC"}, tplOrigin)
		tplA := mustParseRRset(t, mustName(t, "alias.tpl.example."), TypeA, 300, []string{"192.0.2.33"}, tplOrigin)

		// Existing NSEC alone at another owner must NOT block inheriting template CNAME.
		existingNSEC := mustParseRRset(t, mustName(t, "onlynsec.child.example."), TypeNSEC, 300, []string{"next.child.example. CNAME RRSIG NSEC"}, origin)
		tplOnlyCNAME := mustParseRRset(t, mustName(t, "onlynsec.tpl.example."), TypeCNAME, 300, []string{"dest.example.net."}, tplOrigin)

		merged, err := ApplyZoneTemplate(origin, []RRset{soa, ns, existingCNAME, existingNSEC}, tplOrigin, []RRset{tplNSEC, tplA, tplOnlyCNAME})
		if err != nil {
			t.Fatalf("ApplyZoneTemplate: %v", err)
		}
		z, problems := NewZone(origin, merged)
		for _, p := range problems {
			if errors.Is(p.Err, ErrCNAMEAlone) {
				t.Fatalf("unexpected ErrCNAMEAlone with besideCNAME types: %v", p)
			}
		}
		if _, ok := z.FindSet(mustName(t, "alias.child.example."), TypeNSEC); !ok {
			t.Fatal("besideCNAME TypeNSEC should be allowed alongside existing CNAME")
		}
		if _, ok := z.FindSet(mustName(t, "alias.child.example."), TypeA); ok {
			t.Fatal("template TypeA should be omitted alongside existing CNAME")
		}
		if _, ok := z.FindSet(mustName(t, "onlynsec.child.example."), TypeCNAME); !ok {
			t.Fatal("template CNAME should be allowed when existing only has besideCNAME TypeNSEC")
		}
	})

	t.Run("mixed conflicting defaults in template never emit both CNAME and non-CNAME", func(t *testing.T) {
		tplMix1CNAME := mustParseRRset(t, mustName(t, "m1.tpl.example."), TypeCNAME, 300, []string{"a.example.net."}, tplOrigin)
		tplMix1A := mustParseRRset(t, mustName(t, "m1.tpl.example."), TypeA, 300, []string{"192.0.2.1"}, tplOrigin)
		tplMix2A := mustParseRRset(t, mustName(t, "m2.tpl.example."), TypeA, 300, []string{"192.0.2.2"}, tplOrigin)
		tplMix2CNAME := mustParseRRset(t, mustName(t, "m2.tpl.example."), TypeCNAME, 300, []string{"b.example.net."}, tplOrigin)

		merged, err := ApplyZoneTemplate(origin, []RRset{soa, ns}, tplOrigin, []RRset{tplMix1CNAME, tplMix1A, tplMix2A, tplMix2CNAME})
		if err != nil {
			t.Fatalf("ApplyZoneTemplate: %v", err)
		}
		z, problems := NewZone(origin, merged)
		for _, p := range problems {
			if errors.Is(p.Err, ErrCNAMEAlone) {
				t.Fatalf("unexpected ErrCNAMEAlone from mixed template defaults: %v", p)
			}
		}
		if _, ok := z.FindSet(mustName(t, "m1.child.example."), TypeCNAME); !ok {
			t.Fatal("m1 CNAME missing")
		}
		if _, ok := z.FindSet(mustName(t, "m1.child.example."), TypeA); ok {
			t.Fatal("m1 A merged after m1 CNAME")
		}
		if _, ok := z.FindSet(mustName(t, "m2.child.example."), TypeA); !ok {
			t.Fatal("m2 A missing")
		}
		if _, ok := z.FindSet(mustName(t, "m2.child.example."), TypeCNAME); ok {
			t.Fatal("m2 CNAME merged after m2 A")
		}
	})
}
