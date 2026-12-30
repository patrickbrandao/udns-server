package dns

import (
	"errors"
	"math"
	"net/netip"
	"strings"
	"testing"
)

func rrTargetText(t *testing.T, rr RRset) string {
	t.Helper()
	if rr.Len() != 1 {
		t.Fatalf("expected 1 record in %s %s, got %d", rr.Name, rr.Type, rr.Len())
	}
	for r := range rr.Records() {
		return string(AppendData(nil, r.Type, r.Data))
	}
	return ""
}

func TestParseGenerateDirective(t *testing.T) {
	origin := mustName(t, "0.2.192.in-addr.arpa.")

	cases := []struct {
		name      string
		line      string
		defTTL    uint32
		wantStart uint64
		wantStop  uint64
		wantStep  uint64
		wantLHS   string
		wantTTL   uint32
		wantType  Type
		wantRHS   string
	}{
		{
			name:      "full bind reverse",
			line:      "$GENERATE 1-254 $ 3600 IN PTR host-$.clients.example.com.",
			defTTL:    600,
			wantStart: 1, wantStop: 254, wantStep: 1,
			wantLHS: "$", wantTTL: 3600, wantType: TypePTR, wantRHS: "host-$.clients.example.com.",
		},
		{
			name:      "step and bind ttl suffix and class before ttl",
			line:      "$generate 0-255/2 host-$ IN 1h30m A 192.0.2.$",
			defTTL:    600,
			wantStart: 0, wantStop: 255, wantStep: 2,
			wantLHS: "host-$", wantTTL: 5400, wantType: TypeA, wantRHS: "192.0.2.$",
		},
		{
			name:      "omit ttl and class inherits defaultTTL",
			line:      "$GENERATE 10-20 app-$ CNAME lb.example.com.",
			defTTL:    900,
			wantStart: 10, wantStop: 20, wantStep: 1,
			wantLHS: "app-$", wantTTL: 900, wantType: TypeCNAME, wantRHS: "lb.example.com.",
		},
		{
			name:      "explicit zero ttl",
			line:      "$GENERATE 1-5 host-$ 0 IN TXT \"node $ cost $$10\"",
			defTTL:    3600,
			wantStart: 1, wantStop: 5, wantStep: 1,
			wantLHS: "host-$", wantTTL: 0, wantType: TypeTXT, wantRHS: `"node $ cost $$10"`,
		},
		{
			name:      "multi-token SRV rhs",
			line:      "$GENERATE 1-4 svc-$ 300 SRV 10 20 8443 node-$.example.com.",
			defTTL:    3600,
			wantStart: 1, wantStop: 4, wantStep: 1,
			wantLHS: "svc-$", wantTTL: 300, wantType: TypeSRV, wantRHS: "10 20 8443 node-$.example.com.",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec, err := ParseGenerateDirective(tc.line, origin, tc.defTTL)
			if err != nil {
				t.Fatalf("ParseGenerateDirective(%q): %v", tc.line, err)
			}
			if spec.Start != tc.wantStart || spec.Stop != tc.wantStop || spec.Step != tc.wantStep {
				t.Errorf("range = %d-%d/%d, want %d-%d/%d", spec.Start, spec.Stop, spec.Step, tc.wantStart, tc.wantStop, tc.wantStep)
			}
			if spec.LHS != tc.wantLHS || spec.TTL != tc.wantTTL || spec.Type != tc.wantType || spec.RHS != tc.wantRHS {
				t.Errorf("got (%q, ttl=%d, %s, %q), want (%q, ttl=%d, %s, %q)",
					spec.LHS, spec.TTL, spec.Type, spec.RHS, tc.wantLHS, tc.wantTTL, tc.wantType, tc.wantRHS)
			}
		})
	}

	invalid := []string{
		"",
		"$TTL 3600",
		"$GENERATE",
		"$GENERATE 1-10",
		"$GENERATE 10-5 $ PTR host-$.example.com.",
		"$GENERATE 1-10/0 $ PTR host-$.example.com.",
		"$GENERATE 1-10/abc $ PTR host-$.example.com.",
		"$GENERATE -1-10 $ PTR host-$.example.com.",
		"$GENERATE 1-2-3 $ PTR host-$.example.com.",
		"$GENERATE 1-10 $ CH PTR host-$.example.com.",
		"$GENERATE 1-10 $ 999999999999 IN A 192.0.2.$",
		"$GENERATE 1-10 $ IN SOA ns1.example.com. hostmaster.example.com. 1 2 3 4 5",
		"$GENERATE 1-10 $ IN RRSIG foo",
		"$GENERATE 1-10 $ IN NSEC foo",
		"$GENERATE 1-10 $ IN DNSKEY foo",
		"$GENERATE 1-10 $ IN ANY foo",
		"$GENERATE 1-10 $ IN SPF \"v=spf1\"",
		"$GENERATE 1-10 $ IN A",
		"$GENERATE 1-10 $ 300 IN NOTATYPE foo",
	}
	for _, line := range invalid {
		if _, err := ParseGenerateDirective(line, origin, 3600); err == nil {
			t.Errorf("ParseGenerateDirective(%q): expected error, got nil", line)
		}
	}
}

func TestGenerateModifiersAndEscapes(t *testing.T) {
	// Verify BIND 9 modifier semantics (named-checkzone -D): for 'n'/'N', width is the minimum
	// character length of the resulting string including dots (specs/023 §1.A, task 141).
	nibbleVectors := []struct {
		val   uint64
		width int
		base  byte
		want  string
	}{
		{0x0, 0, 'n', "0"},
		{0x0, 4, 'n', "0.0."},
		{0x0, 5, 'n', "0.0.0"},
		{0x0, 7, 'n', "0.0.0.0"},
		{0x0, 8, 'n', "0.0.0.0."},
		{0x0, 7, 'N', "0.0.0.0"},
		{0x10, 0, 'n', "0.1"},
		{0x10, 4, 'n', "0.1."},
		{0x10, 5, 'n', "0.1.0"},
		{0x10, 7, 'n', "0.1.0.0"},
		{0x10, 8, 'n', "0.1.0.0."},
		{0x10, 7, 'N', "0.1.0.0"},
		{0x10, 8, 'N', "0.1.0.0."},
		{0x12ab, 0, 'n', "b.a.2.1"},
		{0x12ab, 4, 'n', "b.a.2.1"},
		{0x12ab, 5, 'n', "b.a.2.1"},
		{0x12ab, 7, 'n', "b.a.2.1"},
		{0x12ab, 8, 'n', "b.a.2.1."},
		{0x12ab, 4, 'N', "B.A.2.1"},
		{0x12ab, 7, 'N', "B.A.2.1"},
		{0x12ab, 8, 'N', "B.A.2.1."},
		{0x12345, 4, 'n', "5.4.3.2.1"},
		{0x12345, 7, 'n', "5.4.3.2.1"},
	}
	for _, tc := range nibbleVectors {
		if got := formatModifier(tc.val, tc.width, tc.base); got != tc.want {
			t.Errorf("formatModifier(%#x, %d, %c) = %q, want %q", tc.val, tc.width, tc.base, got, tc.want)
		}
	}
	if got := formatModifier(42, 4, 'd'); got != "0042" {
		t.Fatalf("42 width=4 d = %q, want 0042", got)
	}
	if got := formatModifier(0755, 5, 'o'); got != "00755" {
		t.Fatalf("0755 width=5 o = %q, want 00755", got)
	}
	if got := formatModifier(0x2a, 4, 'x'); got != "002a" {
		t.Fatalf("0x2a width=4 x = %q, want 002a", got)
	}
	if got := formatModifier(0x2a, 4, 'X'); got != "002A" {
		t.Fatalf("0x2a width=4 X = %q, want 002A", got)
	}

	// Test end-to-end synthesis with all bases, signed offsets, short forms, and $$ literal.
	zone := mustName(t, "example.com.")
	spec := GenerateRuleSpec{
		Mode:  GenerateModeRange,
		Start: 10,
		Stop:  20,
		Step:  2,
		LHS:   "node-$$-${-5,3,o}",
		TTL:   300,
		Type:  TypeTXT,
		RHS:   `"dec=${0} pad=${100,4} hex=${0,4,x} HEX=${0,4,X} nib4=${0,4,n} nib7=${0,7,n} NIB7=${0,7,N} lit=$$ end=$$$"`,
	}
	rule, err := CompileGenerateRule(zone, spec)
	if err != nil {
		t.Fatalf("CompileGenerateRule: %v", err)
	}
	// iter=12: offset -5 -> 7 -> octal width 3 -> "007", owner = "node-$-007.example.com."
	q := mustName(t, `node-\$-007.example.com.`)
	rr, matched, isENT, err := rule.Synthesize(q, TypeTXT)
	if err != nil || !matched || isENT {
		t.Fatalf("Synthesize(%s): matched=%v isENT=%v err=%v", q, matched, isENT, err)
	}
	wantTXT := `"dec=12 pad=0112 hex=000c HEX=000C nib4=c.0. nib7=c.0.0.0 NIB7=C.0.0.0 lit=$ end=$12"`
	if got := rrTargetText(t, rr); got != wantTXT {
		t.Fatalf("TXT = %s, want %s", got, wantTXT)
	}

	// Odd step iter=11 (offset -5 -> 6 -> 006) must NOT match because step=2!
	qMiss := mustName(t, `node-\$-006.example.com.`)
	if _, matched, isENT, err := rule.Synthesize(qMiss, TypeTXT); err != nil || matched || isENT {
		t.Fatalf("step miss returned matched=%v isENT=%v err=%v", matched, isENT, err)
	}

	// Wrong zero-padding ("node-$-7") must NOT match when width=3.
	qBadPad := mustName(t, `node-\$-7.example.com.`)
	if _, matched, _, _ := rule.Synthesize(qBadPad, TypeTXT); matched {
		t.Fatalf("unpadded name unexpectedly matched width=3 rule")
	}

	// Overflow / underflow / bad modifier checks.
	badModSpecs := []GenerateRuleSpec{
		{Start: 5, Stop: 10, LHS: "h-${-6,0,d}", Type: TypeA, RHS: "192.0.2.$"},
		{Start: 1, Stop: math.MaxUint64, LHS: "h-${1,0,d}", Type: TypeA, RHS: "192.0.2.1"},
		{Start: 1, Stop: 10, LHS: "h-${0,33,d}", Type: TypeA, RHS: "192.0.2.$"},
		{Start: 1, Stop: 10, LHS: "h-${0,4,z}", Type: TypeA, RHS: "192.0.2.$"},
		{Start: 1, Stop: 10, LHS: "h-${0,4,d", Type: TypeA, RHS: "192.0.2.$"},
		{Start: 1, Stop: 10, LHS: "h-${}", Type: TypeA, RHS: "192.0.2.$"},
		{Start: 1, Stop: 10, LHS: "h-${0,1,d,x}", Type: TypeA, RHS: "192.0.2.$"},
		{Start: 1, Stop: 10, LHS: "h-${0,-1,d}", Type: TypeA, RHS: "192.0.2.$"},
	}
	for i, s := range badModSpecs {
		if _, err := CompileGenerateRule(zone, s); !errors.Is(err, ErrGenerateModifier) {
			t.Errorf("case %d: expected ErrGenerateModifier, got %v", i, err)
		}
	}

	// Test applyOffset / unapplyOffset at math.MinInt64 without overflow.
	if _, ok := applyOffset(10, math.MinInt64); ok {
		t.Fatal("applyOffset(10, MinInt64) should fail")
	}
	if v, ok := applyOffset(math.MaxUint64, math.MinInt64); !ok || v != math.MaxInt64 {
		t.Fatalf("applyOffset(MaxUint64, MinInt64) = (%d, %v), want (%d, true)", v, ok, math.MaxInt64)
	}
	if it, ok := unapplyOffset(math.MaxInt64, math.MinInt64); !ok || it != math.MaxUint64 {
		t.Fatalf("unapplyOffset(MaxInt64, MinInt64) = (%d, %v), want (%d, true)", it, ok, uint64(math.MaxUint64))
	}
}

func TestGenerateRangeSynthesisAndENT(t *testing.T) {
	// 1. Multi-label template with ENT (RFC 8020).
	zone := mustName(t, "example.com.")
	rule, err := CompileGenerateRule(zone, GenerateRuleSpec{
		Mode:  GenerateModeRange,
		Start: 1,
		Stop:  50,
		Step:  1,
		LHS:   "a.b-$.sub",
		TTL:   600,
		Type:  TypeA,
		RHS:   "192.0.2.$",
	})
	if err != nil {
		t.Fatalf("CompileGenerateRule: %v", err)
	}
	// Leaf match (case-insensitive)
	rr, matched, isENT, err := rule.Synthesize(mustName(t, "A.B-42.SUB.EXAMPLE.COM."), TypeA)
	if err != nil || !matched || isENT || rrTargetText(t, rr) != "192.0.2.42" {
		t.Fatalf("leaf match failed: rr=%v matched=%v isENT=%v err=%v", rr, matched, isENT, err)
	}
	// Leaf NODATA (different qtype)
	rr, matched, isENT, err = rule.Synthesize(mustName(t, "a.b-42.sub.example.com."), TypeAAAA)
	if err != nil || !matched || isENT || rr.Type != 0 {
		t.Fatalf("leaf NODATA failed: rr.Type=%v matched=%v isENT=%v err=%v", rr.Type, matched, isENT, err)
	}
	// Leaf ANY returns the A RRset
	rr, matched, isENT, err = rule.Synthesize(mustName(t, "a.b-42.sub.example.com."), TypeANY)
	if err != nil || !matched || isENT || rr.Type != TypeA {
		t.Fatalf("leaf ANY failed: rr.Type=%v matched=%v isENT=%v err=%v", rr.Type, matched, isENT, err)
	}
	// Valid ENTs
	for _, entName := range []string{"sub.example.com.", "b-42.sub.example.com.", "B-1.SUB.example.com."} {
		rr, matched, isENT, err = rule.Synthesize(mustName(t, entName), TypeA)
		if err != nil || !matched || !isENT || rr.Type != 0 {
			t.Errorf("ENT %s: got matched=%v isENT=%v rr.Type=%v err=%v", entName, matched, isENT, rr.Type, err)
		}
	}
	// Invalid ENTs (must return matched=false -> NXDOMAIN)
	for _, nxName := range []string{"other.example.com.", "b-51.sub.example.com.", "b-0.sub.example.com.", "x.a.b-42.sub.example.com.", "example.com.", "outside.net."} {
		if _, matched, isENT, err := rule.Synthesize(mustName(t, nxName), TypeA); err != nil || matched || isENT {
			t.Errorf("NX %s: expected unmatched, got matched=%v isENT=%v err=%v", nxName, matched, isENT, err)
		}
	}

	// 2. IPv6 nibble range ${0,4,n} with step=2 and ENT detection.
	rev6 := mustName(t, "0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.")
	nibRule, err := CompileGenerateRule(rev6, GenerateRuleSpec{
		Mode:  GenerateModeRange,
		Start: 0x1200,
		Stop:  0x12ff,
		Step:  2,
		LHS:   "${0,4,n}",
		TTL:   3600,
		Type:  TypePTR,
		RHS:   "v6-${0,4,x}.clients.example.com.",
	})
	if err != nil {
		t.Fatalf("CompileGenerateRule nibble: %v", err)
	}
	// Leaf match for 0x12aa -> a.a.2.1.<rev6>
	rr, matched, isENT, err = nibRule.Synthesize(mustName(t, "a.a.2.1."+rev6.String()), TypePTR)
	if err != nil || !matched || isENT || rrTargetText(t, rr) != "v6-12aa.clients.example.com." {
		t.Fatalf("nibble leaf failed: rr=%v matched=%v isENT=%v err=%v", rr, matched, isENT, err)
	}
	// Odd value 0x12ab must not match (step=2)
	if _, matched, isENT, _ := nibRule.Synthesize(mustName(t, "b.a.2.1."+rev6.String()), TypePTR); matched || isENT {
		t.Fatalf("odd nibble 0x12ab matched step=2 rule")
	}
	// Valid nibble ENTs: 1, 2.1, a.2.1
	for _, pref := range []string{"1.", "2.1.", "a.2.1."} {
		if _, matched, isENT, err := nibRule.Synthesize(mustName(t, pref+rev6.String()), TypePTR); err != nil || !matched || !isENT {
			t.Errorf("nibble ENT %s: matched=%v isENT=%v err=%v", pref, matched, isENT, err)
		}
	}
	// Non-overlapping nibble prefixes must be NXDOMAIN: 0., 3.1., 9.9.2.1.
	for _, pref := range []string{"0.", "3.1.", "2."} {
		if _, matched, isENT, _ := nibRule.Synthesize(mustName(t, pref+rev6.String()), TypePTR); matched || isENT {
			t.Errorf("nibble NX %s: unexpectedly matched=%v isENT=%v", pref, matched, isENT)
		}
	}

	// 3. Dynamic width nibble (${0,0,n}) ENT regression: "0.<zone>" must NOT falsely match ENT for 1..255.
	dynNib, err := CompileGenerateRule(zone, GenerateRuleSpec{
		Mode:  GenerateModeRange,
		Start: 1,
		Stop:  255,
		LHS:   "${0,0,n}",
		Type:  TypeTXT,
		RHS:   `"v-$"`,
	})
	if err != nil {
		t.Fatalf("CompileGenerateRule dynNib: %v", err)
	}
	if _, matched, isENT, _ := dynNib.Synthesize(mustName(t, "0.example.com."), TypeTXT); matched || isENT {
		t.Fatalf("0.example.com. falsely matched dynamic-width nibble 1..255")
	}
	// "1.example.com." is a leaf (iter=1), and "0.1.example.com." is a leaf (iter=16).
	if rr, matched, isENT, _ := dynNib.Synthesize(mustName(t, "0.1.example.com."), TypeTXT); !matched || isENT || rrTargetText(t, rr) != `"v-16"` {
		t.Fatalf("0.1.example.com. expected v-16, got matched=%v isENT=%v rr=%v", matched, isENT, rr)
	}

	// 4. Multi-placeholder LHS (delimiter, fixed-len, bounded-split, and constant LHS).
	multiDelim, err := CompileGenerateRule(zone, GenerateRuleSpec{
		Start: 1, Stop: 20, LHS: "s-$-n-$", Type: TypeA, RHS: "192.0.2.$",
	})
	if err != nil {
		t.Fatalf("multiDelim: %v", err)
	}
	if rr, matched, _, _ := multiDelim.Synthesize(mustName(t, "s-15-n-15.example.com."), TypeA); !matched || rrTargetText(t, rr) != "192.0.2.15" {
		t.Fatalf("multiDelim failed")
	}
	if _, matched, _, _ := multiDelim.Synthesize(mustName(t, "s-15-n-16.example.com."), TypeA); matched {
		t.Fatalf("mismatched double placeholder should not match")
	}

	multiFixed, err := CompileGenerateRule(zone, GenerateRuleSpec{
		Start: 1, Stop: 255, LHS: "x${0,3,d}${0,2,x}", Type: TypeA, RHS: "192.0.2.$",
	})
	if err != nil {
		t.Fatalf("multiFixed: %v", err)
	}
	if rr, matched, _, _ := multiFixed.Synthesize(mustName(t, "x0422a.example.com."), TypeA); !matched || rrTargetText(t, rr) != "192.0.2.42" {
		t.Fatalf("multiFixed failed")
	}

	// Adjacent variable placeholders: accepted with linked_pair=false, rejected with linked_pair=true!
	adjSpec := GenerateRuleSpec{
		Start: 1, Stop: 25, LHS: "a-${0,0,d}${0,0,d}", Type: TypeA, RHS: "192.0.2.$", LinkedPair: false,
	}
	adjRule, err := CompileGenerateRule(zone, adjSpec)
	if err != nil {
		t.Fatalf("adjRule (linked_pair=false) failed: %v", err)
	}
	if rr, matched, _, _ := adjRule.Synthesize(mustName(t, "a-1212.example.com."), TypeA); !matched || rrTargetText(t, rr) != "192.0.2.12" {
		t.Fatalf("adjRule synthesis failed")
	}
	adjSpec.LinkedPair = true
	if _, err := CompileGenerateRule(zone, adjSpec); !errors.Is(err, ErrGenerateNotInvertible) {
		t.Fatalf("adjRule (linked_pair=true): expected ErrGenerateNotInvertible, got %v", err)
	}

	// Constant LHS (no placeholders) aggregates small range into one RRset.
	constRule, err := CompileGenerateRule(zone, GenerateRuleSpec{
		Start: 1, Stop: 3, LHS: "pool.sub", Type: TypeA, RHS: "192.0.2.$",
	})
	if err != nil {
		t.Fatalf("constRule: %v", err)
	}
	rr, matched, isENT, err = constRule.Synthesize(mustName(t, "pool.sub.example.com."), TypeA)
	if err != nil || !matched || isENT || rr.Len() != 3 {
		t.Fatalf("constRule leaf: len=%d matched=%v isENT=%v err=%v", rr.Len(), matched, isENT, err)
	}
	if _, matched, isENT, _ := constRule.Synthesize(mustName(t, "sub.example.com."), TypeA); !matched || !isENT {
		t.Fatalf("constRule ENT failed")
	}
}

func TestGenerateCIDRModeV4AndV6(t *testing.T) {
	// 1. IPv4 /22 reverse PTR with {oct3}-{oct4} and ENT checks.
	rev16 := mustName(t, "51.198.in-addr.arpa.")
	revRule, err := CompileGenerateRule(rev16, GenerateRuleSpec{
		Mode:       GenerateModeCIDR,
		CIDR:       "198.51.100.0/22",
		TTL:        1800,
		Type:       TypePTR,
		Template:   "dyn-{oct3}-{oct4}.clients.example.com.",
		LinkedPair: true,
	})
	if err != nil {
		t.Fatalf("CompileGenerateRule CIDR v4 PTR: %v", err)
	}
	if !revRule.Invertible() {
		t.Fatal("expected /22 with {oct3}-{oct4} to be invertible")
	}
	rr, matched, isENT, err := revRule.Synthesize(mustName(t, "42.103.51.198.in-addr.arpa."), TypePTR)
	if err != nil || !matched || isENT || rrTargetText(t, rr) != "dyn-103-42.clients.example.com." {
		t.Fatalf("CIDR v4 PTR failed: rr=%v matched=%v isENT=%v err=%v", rr, matched, isENT, err)
	}
	// Outside /22 (104) must not match leaf OR ENT!
	if _, matched, isENT, _ := revRule.Synthesize(mustName(t, "1.104.51.198.in-addr.arpa."), TypePTR); matched || isENT {
		t.Fatal("198.51.104.1 should be outside /22")
	}
	if _, matched, isENT, _ := revRule.Synthesize(mustName(t, "104.51.198.in-addr.arpa."), TypePTR); matched || isENT {
		t.Fatal("104.51.198.in-addr.arpa. should not be ENT for 198.51.100.0/22")
	}
	if _, matched, isENT, _ := revRule.Synthesize(mustName(t, "102.51.198.in-addr.arpa."), TypePTR); !matched || !isENT {
		t.Fatal("102.51.198.in-addr.arpa. should be ENT for 198.51.100.0/22")
	}

	// 2. Paired forward A rule on clients.example.com.
	fwdZone := mustName(t, "clients.example.com.")
	pairedFwd, err := revRule.CompilePairedRule(fwdZone)
	if err != nil {
		t.Fatalf("CompilePairedRule CIDR v4: %v", err)
	}
	if !pairedFwd.IsPaired() || pairedFwd.Type() != TypeA {
		t.Fatalf("unexpected paired rule metadata: isPaired=%v type=%s", pairedFwd.IsPaired(), pairedFwd.Type())
	}
	rr, matched, isENT, err = pairedFwd.Synthesize(mustName(t, "DYN-103-42.CLIENTS.EXAMPLE.COM."), TypeA)
	if err != nil || !matched || isENT || rrTargetText(t, rr) != "198.51.103.42" {
		t.Fatalf("paired CIDR v4 A failed: rr=%v matched=%v isENT=%v err=%v", rr, matched, isENT, err)
	}
	if _, matched, _, _ := pairedFwd.Synthesize(mustName(t, "dyn-104-42.clients.example.com."), TypeA); matched {
		t.Fatal("dyn-104-42 should be outside /22")
	}
	// PairedOwner and ExtractReverseOwner for suppress_paired_override!
	pZone, pOwner, ok := pairedFwd.PairedOwner(mustName(t, "dyn-103-42.clients.example.com."))
	if !ok || !pZone.Equal(rev16) || !pOwner.Equal(mustName(t, "42.103.51.198.in-addr.arpa.")) {
		t.Fatalf("PairedOwner = (%s, %s, %v)", pZone, pOwner, ok)
	}
	revOwner, ok := pairedFwd.ExtractReverseOwner(mustName(t, "dyn-103-42.clients.example.com."))
	if !ok || !revOwner.Equal(mustName(t, "42.103.51.198.in-addr.arpa.")) {
		t.Fatalf("ExtractReverseOwner = (%s, %v)", revOwner, ok)
	}

	// 3. IPv6 /64 with {ip-hex}, {ip-dash}, {ip-dot} in O(1) without materializing 2^64 records.
	rev6 := mustName(t, "8.b.d.0.1.0.0.2.ip6.arpa.")
	v6Rule, err := CompileGenerateRule(rev6, GenerateRuleSpec{
		Mode:       GenerateModeCIDR,
		CIDR:       "2001:db8:abcd::/48",
		TTL:        3600,
		Type:       TypePTR,
		Template:   "v6-{ip-hex}.pool.clients.example.com.",
		LinkedPair: true,
	})
	if err != nil {
		t.Fatalf("CompileGenerateRule IPv6 /48: %v", err)
	}
	if _, exact := v6Rule.RangeCount(); exact {
		t.Fatal("IPv6 /48 RangeCount should report exact=false (overflow)")
	}
	ip6 := netip.MustParseAddr("2001:db8:abcd:1234::beef")
	revIP6, _ := ReversePTRName(ip6)
	rr, matched, isENT, err = v6Rule.Synthesize(revIP6, TypePTR)
	if err != nil || !matched || isENT || rrTargetText(t, rr) != "v6-20010db8abcd1234000000000000beef.pool.clients.example.com." {
		t.Fatalf("IPv6 /48 PTR failed: rr=%v matched=%v isENT=%v err=%v", rr, matched, isENT, err)
	}
	// IPv6 reverse ENTs: overlapping vs non-overlapping nibbles.
	if _, matched, isENT, _ := v6Rule.Synthesize(mustName(t, "d.c.b.a.8.b.d.0.1.0.0.2.ip6.arpa."), TypePTR); !matched || !isENT {
		t.Fatal("overlapping IPv6 /48 ENT failed")
	}
	if _, matched, isENT, _ := v6Rule.Synthesize(mustName(t, "0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."), TypePTR); matched || isENT {
		t.Fatal("non-overlapping IPv6 nibble falsely matched ENT")
	}
	// Paired forward AAAA + forward ENT ("pool.clients.example.com.")!
	pairedV6, err := v6Rule.CompilePairedRule(fwdZone)
	if err != nil {
		t.Fatalf("CompilePairedRule IPv6 /48: %v", err)
	}
	rr, matched, isENT, err = pairedV6.Synthesize(mustName(t, "v6-20010db8abcd1234000000000000beef.pool.clients.example.com."), TypeAAAA)
	if err != nil || !matched || isENT || rrTargetText(t, rr) != "2001:db8:abcd:1234::beef" {
		t.Fatalf("paired IPv6 /48 AAAA failed: rr=%v matched=%v isENT=%v err=%v", rr, matched, isENT, err)
	}
	if _, matched, isENT, _ := pairedV6.Synthesize(mustName(t, "pool.clients.example.com."), TypeAAAA); !matched || !isENT {
		t.Fatal("forward CIDR ENT pool.clients.example.com. failed")
	}

	// 4. Forward CIDR with {ip-dash}, custom separator, and {ip-dot} + ENT.
	dotRule, err := CompileGenerateRule(fwdZone, GenerateRuleSpec{
		Mode:     GenerateModeCIDR,
		CIDR:     "198.51.100.0/22",
		Type:     TypeA,
		Template: "{ip-dot}.nodes",
	})
	if err != nil {
		t.Fatalf("CompileGenerateRule ip-dot: %v", err)
	}
	rr, matched, isENT, err = dotRule.Synthesize(mustName(t, "198.51.102.7.nodes.clients.example.com."), TypeA)
	if err != nil || !matched || isENT || rrTargetText(t, rr) != "198.51.102.7" {
		t.Fatalf("ip-dot A failed: rr=%v matched=%v isENT=%v err=%v", rr, matched, isENT, err)
	}
	if _, matched, isENT, _ := dotRule.Synthesize(mustName(t, "102.7.nodes.clients.example.com."), TypeA); !matched || !isENT {
		t.Fatal("ip-dot partial ENT 102.7.nodes failed")
	}
	if _, matched, isENT, _ := dotRule.Synthesize(mustName(t, "104.7.nodes.clients.example.com."), TypeA); matched || isENT {
		t.Fatal("ip-dot outside prefix 104.7.nodes falsely matched ENT")
	}
	// Pair forward CIDR A -> reverse PTR!
	pairedRev, err := dotRule.CompilePairedRule(rev16)
	if err != nil {
		t.Fatalf("CompilePairedRule forward CIDR -> reverse PTR: %v", err)
	}
	rr, matched, isENT, err = pairedRev.Synthesize(mustName(t, "7.102.51.198.in-addr.arpa."), TypePTR)
	if err != nil || !matched || isENT || rrTargetText(t, rr) != "198.51.102.7.nodes.clients.example.com." {
		t.Fatalf("paired reverse PTR from forward CIDR failed: rr=%v matched=%v isENT=%v err=%v", rr, matched, isENT, err)
	}

	// 5. CIDR IPv6 {ip-dash} with custom separator and {ip-dot}.
	v6Dash, err := CompileGenerateRule(fwdZone, GenerateRuleSpec{
		Mode:      GenerateModeCIDR,
		CIDR:      "2001:db8:1::/64",
		Type:      TypeAAAA,
		Template:  "h-{ip-dash}",
		Separator: "_",
	})
	if err != nil {
		t.Fatalf("CompileGenerateRule v6Dash: %v", err)
	}
	q6 := mustName(t, "h-2001_0db8_0001_0000_0000_0000_0000_0042.clients.example.com.")
	if rr, matched, isENT, err := v6Dash.Synthesize(q6, TypeAAAA); err != nil || !matched || isENT || rrTargetText(t, rr) != "2001:db8:1::42" {
		t.Fatalf("v6Dash failed: rr=%v matched=%v isENT=%v err=%v", rr, matched, isENT, err)
	}

	// 6. Non-invertible CIDR templates must be rejected when linked_pair=true or TypeA.
	nonInvCases := []GenerateRuleSpec{
		{Mode: GenerateModeCIDR, CIDR: "198.51.100.0/22", Type: TypePTR, Template: "pool-{oct4}.clients.example.com.", LinkedPair: true},
		{Mode: GenerateModeCIDR, CIDR: "198.51.100.0/22", Type: TypeA, Template: "pool-{oct4}.clients.example.com."},
		{Mode: GenerateModeCIDR, CIDR: "198.51.100.0/22", Type: TypeA, Template: "pool-{oct3}{oct4}.clients.example.com."},
		{Mode: GenerateModeCIDR, CIDR: "198.51.100.0/24", Type: TypeA, Template: "pool-{oct4}0.clients.example.com."},
		{Mode: GenerateModeCIDR, CIDR: "198.51.100.0/24", Type: TypeA, Template: "h-{ip-dash}.clients.example.com.", Separator: "1"},
		{Mode: GenerateModeCIDR, CIDR: "2001:db8:1::/64", Type: TypeAAAA, Template: "h-{ip}.clients.example.com.", Separator: "a"},
	}
	for i, s := range nonInvCases {
		z := fwdZone
		if s.Type == TypePTR {
			z = rev16
		}
		if _, err := CompileGenerateRule(z, s); !errors.Is(err, ErrGenerateNotInvertible) {
			t.Errorf("nonInv case %d: expected ErrGenerateNotInvertible, got %v", i, err)
		}
	}
	// Same non-invertible PTR template IS allowed when linked_pair=false!
	if _, err := CompileGenerateRule(rev16, GenerateRuleSpec{
		Mode: GenerateModeCIDR, CIDR: "198.51.100.0/22", Type: TypePTR, Template: "pool-{oct4}.clients.example.com.", LinkedPair: false,
	}); err != nil {
		t.Fatalf("non-invertible PTR with linked_pair=false should succeed: %v", err)
	}
}

func TestGenerateBidirectionalRangePairingAndInferZone(t *testing.T) {
	rev4 := mustName(t, "2.0.192.in-addr.arpa.")
	fwd := mustName(t, "clients.example.com.")
	parentFwd := mustName(t, "example.com.")

	// 1. Reverse PTR range -> Forward A paired rule (specs/023 acceptance criterion #1).
	ptrRule, err := CompileGenerateRule(rev4, GenerateRuleSpec{
		Mode:                   GenerateModeRange,
		Start:                  1,
		Stop:                   254,
		LHS:                    "$",
		TTL:                    3600,
		Type:                   TypePTR,
		RHS:                    "host-$.clients.example.com.",
		LinkedPair:             true,
		LinkedZone:             fwd,
		SuppressPairedOverride: true,
	})
	if err != nil {
		t.Fatalf("CompileGenerateRule PTR: %v", err)
	}
	if td, ok := ptrRule.TargetDomain(); !ok || !td.Equal(fwd) {
		t.Fatalf("TargetDomain = (%s, %v), want %s", td, ok, fwd)
	}
	if inferred, ok := ptrRule.InferLinkedZone([]Name{parentFwd, fwd, rev4}); !ok || !inferred.Equal(fwd) {
		t.Fatalf("InferLinkedZone = (%s, %v), want %s", inferred, ok, fwd)
	}

	pairedA, err := ptrRule.CompilePairedRule(fwd)
	if err != nil {
		t.Fatalf("CompilePairedRule -> A: %v", err)
	}
	rr, matched, isENT, err := pairedA.Synthesize(mustName(t, "host-42.clients.example.com."), TypeA)
	if err != nil || !matched || isENT || rrTargetText(t, rr) != "192.0.2.42" {
		t.Fatalf("paired A failed: rr=%v matched=%v isENT=%v err=%v", rr, matched, isENT, err)
	}
	if _, matched, _, _ := pairedA.Synthesize(mustName(t, "host-255.clients.example.com."), TypeA); matched {
		t.Fatal("host-255 out of 1..254 should not match")
	}
	// PairedOwner on reverse rule -> forward owner; on paired forward rule -> reverse owner.
	_, fwdOwner, ok := ptrRule.PairedOwner(mustName(t, "42.2.0.192.in-addr.arpa."))
	if !ok || !fwdOwner.Equal(mustName(t, "host-42.clients.example.com.")) {
		t.Fatalf("ptrRule.PairedOwner = (%s, %v)", fwdOwner, ok)
	}
	_, revOwner, ok := pairedA.PairedOwner(mustName(t, "host-42.clients.example.com."))
	if !ok || !revOwner.Equal(mustName(t, "42.2.0.192.in-addr.arpa.")) {
		t.Fatalf("pairedA.PairedOwner = (%s, %v)", revOwner, ok)
	}

	// 2. Forward A range -> Reverse PTR paired rule.
	aRule, err := CompileGenerateRule(fwd, GenerateRuleSpec{
		Mode:       GenerateModeRange,
		Start:      1,
		Stop:       254,
		LHS:        "host-$",
		TTL:        3600,
		Type:       TypeA,
		RHS:        "192.0.2.$",
		LinkedPair: true,
	})
	if err != nil {
		t.Fatalf("CompileGenerateRule A: %v", err)
	}
	if pfx, ok := aRule.TargetPrefix(); !ok || !pfx.Contains(netip.MustParseAddr("192.0.2.42")) {
		t.Fatalf("TargetPrefix = (%v, %v)", pfx, ok)
	}
	if inferred, ok := aRule.InferLinkedZone([]Name{mustName(t, "192.in-addr.arpa."), rev4, fwd}); !ok || !inferred.Equal(rev4) {
		t.Fatalf("InferLinkedZone for A = (%s, %v), want %s", inferred, ok, rev4)
	}
	pairedPTR, err := aRule.CompilePairedRule(rev4)
	if err != nil {
		t.Fatalf("CompilePairedRule -> PTR: %v", err)
	}
	rr, matched, isENT, err = pairedPTR.Synthesize(mustName(t, "42.2.0.192.in-addr.arpa."), TypePTR)
	if err != nil || !matched || isENT || rrTargetText(t, rr) != "host-42.clients.example.com." {
		t.Fatalf("paired PTR failed: rr=%v matched=%v isENT=%v err=%v", rr, matched, isENT, err)
	}
	// Paired reverse ENT under 192.in-addr.arpa.
	rev8 := mustName(t, "192.in-addr.arpa.")
	pairedPTRWide, err := aRule.CompilePairedRule(rev8)
	if err != nil {
		t.Fatalf("CompilePairedRule wide rev8: %v", err)
	}
	if _, matched, isENT, _ := pairedPTRWide.Synthesize(mustName(t, "2.0.192.in-addr.arpa."), TypePTR); !matched || !isENT {
		t.Fatal("paired reverse ENT 2.0.192.in-addr.arpa. failed")
	}
	if _, matched, isENT, _ := pairedPTRWide.Synthesize(mustName(t, "1.0.192.in-addr.arpa."), TypePTR); matched || isENT {
		t.Fatal("1.0.192.in-addr.arpa. should not be ENT for 192.0.2.$")
	}

	// 3. Forward AAAA range (with "::" compression!) -> Reverse IPv6 PTR paired rule + ENT.
	rev6 := mustName(t, "1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.")
	aaaaRule, err := CompileGenerateRule(fwd, GenerateRuleSpec{
		Mode:       GenerateModeRange,
		Start:      1,
		Stop:       65535,
		LHS:        "v6-${0,4,x}",
		TTL:        3600,
		Type:       TypeAAAA,
		RHS:        "2001:db8:1::${0,4,x}",
		LinkedPair: true,
	})
	if err != nil {
		t.Fatalf("CompileGenerateRule AAAA: %v", err)
	}
	pairedPTR6, err := aaaaRule.CompilePairedRule(rev6)
	if err != nil {
		t.Fatalf("CompilePairedRule AAAA -> IPv6 PTR: %v", err)
	}
	revAddr6, _ := ReversePTRName(netip.MustParseAddr("2001:db8:1::12ab"))
	rr, matched, isENT, err = pairedPTR6.Synthesize(revAddr6, TypePTR)
	if err != nil || !matched || isENT || rrTargetText(t, rr) != "v6-12ab.clients.example.com." {
		t.Fatalf("paired IPv6 PTR failed: rr=%v matched=%v isENT=%v err=%v", rr, matched, isENT, err)
	}
	// IPv6 ENT on paired PTR
	ent6 := mustName(t, "0.0.0.0."+rev6.String())
	if _, matched, isENT, _ := pairedPTR6.Synthesize(ent6, TypePTR); !matched || !isENT {
		t.Fatal("paired IPv6 PTR ENT failed")
	}
	if _, matched, isENT, _ := pairedPTR6.Synthesize(mustName(t, "f.0.0.0."+rev6.String()), TypePTR); matched || isENT {
		t.Fatal("out-of-prefix IPv6 nibble should not be ENT")
	}

	// 4. Reject ambiguous RHS when linked_pair=true.
	if _, err := CompileGenerateRule(rev4, GenerateRuleSpec{
		Start: 1, Stop: 10, LHS: "$", Type: TypePTR, RHS: "static.clients.example.com.", LinkedPair: true,
	}); !errors.Is(err, ErrGenerateNotInvertible) {
		t.Fatalf("static PTR RHS with start<stop: expected ErrGenerateNotInvertible, got %v", err)
	}
	if _, err := CompileGenerateRule(fwd, GenerateRuleSpec{
		Start: 1, Stop: 10, LHS: "host-$", Type: TypeA, RHS: "192.0.2.1", LinkedPair: true,
	}); !errors.Is(err, ErrGenerateNotInvertible) {
		t.Fatalf("static A RHS with start<stop: expected ErrGenerateNotInvertible, got %v", err)
	}
	// Wrong linked zone -> ErrGenerateLinkedZone.
	if _, err := ptrRule.CompilePairedRule(mustName(t, "other.org.")); !errors.Is(err, ErrGenerateLinkedZone) {
		t.Fatalf("expected ErrGenerateLinkedZone, got %v", err)
	}
}

func TestGenerateSampleRangeCountAndExpand(t *testing.T) {
	rev4 := mustName(t, "0.2.192.in-addr.arpa.")
	rule, err := CompileGenerateRule(rev4, GenerateRuleSpec{
		Start: 1, Stop: 254, Step: 1, LHS: "$", TTL: 3600, Type: TypePTR, RHS: "host-$.clients.example.com.",
	})
	if err != nil {
		t.Fatalf("CompileGenerateRule: %v", err)
	}
	if cnt, exact := rule.RangeCount(); !exact || cnt != 254 {
		t.Fatalf("RangeCount = (%d, %v), want (254, true)", cnt, exact)
	}
	head, tail, err := rule.Sample(5, 5)
	if err != nil || len(head) != 5 || len(tail) != 5 {
		t.Fatalf("Sample(5,5): len=(%d,%d) err=%v", len(head), len(tail), err)
	}
	if rrTargetText(t, head[0]) != "host-1.clients.example.com." || rrTargetText(t, tail[4]) != "host-254.clients.example.com." {
		t.Fatalf("unexpected sample endpoints: %s .. %s", rrTargetText(t, head[0]), rrTargetText(t, tail[4]))
	}

	// Small range avoids overlap between head and tail.
	small, err := CompileGenerateRule(rev4, GenerateRuleSpec{
		Start: 1, Stop: 6, LHS: "$", Type: TypePTR, RHS: "host-$.clients.example.com.",
	})
	if err != nil {
		t.Fatalf("small: %v", err)
	}
	head, tail, err = small.Sample(5, 5)
	if err != nil || len(head) != 5 || len(tail) != 1 {
		t.Fatalf("small Sample(5,5): len=(%d,%d) err=%v", len(head), len(tail), err)
	}

	// Sample on IPv6 /64 (infinite uint64) works in O(1)!
	rev6 := mustName(t, "8.b.d.0.1.0.0.2.ip6.arpa.")
	v6, err := CompileGenerateRule(rev6, GenerateRuleSpec{
		Mode: GenerateModeCIDR, CIDR: "2001:db8:1::/64", Type: TypePTR, Template: "h-{ip-hex}.example.com.",
	})
	if err != nil {
		t.Fatalf("v6 /64: %v", err)
	}
	head, tail, err = v6.Sample(3, 2)
	if err != nil || len(head) != 3 || len(tail) != 2 {
		t.Fatalf("v6 /64 Sample(3,2): len=(%d,%d) err=%v", len(head), len(tail), err)
	}
	if !strings.HasSuffix(rrTargetText(t, tail[1]), "ffffffffffffffff.example.com.") {
		t.Fatalf("v6 /64 last sample = %s", rrTargetText(t, tail[1]))
	}
	if _, err := v6.Expand(4096, nil); !errors.Is(err, ErrGenerateExpandLimit) {
		t.Fatalf("v6 /64 Expand: expected ErrGenerateExpandLimit, got %v", err)
	}

	// Expand with skip function omits explicit overrides.
	override := mustName(t, "42.0.2.192.in-addr.arpa.")
	expanded, err := rule.Expand(300, func(owner Name, typ Type) bool {
		return owner.Equal(override) && typ == TypePTR
	})
	if err != nil {
		t.Fatalf("Expand: %v", err)
	}
	if len(expanded) != 253 {
		t.Fatalf("Expand len = %d, want 253", len(expanded))
	}
	for _, rr := range expanded {
		if rr.Name.Equal(override) {
			t.Fatalf("override %s was not skipped during Expand", override)
		}
	}
	// Limit exceeded returns ErrGenerateExpandLimit.
	if _, err := rule.Expand(100, nil); !errors.Is(err, ErrGenerateExpandLimit) {
		t.Fatalf("Expand(100): expected ErrGenerateExpandLimit, got %v", err)
	}
}

func TestImportAndFormatGenerateBIND(t *testing.T) {
	origin := mustName(t, "example.com.")
	zoneFile := `
$TTL 1800
@ IN SOA ns1.example.com. hostmaster.example.com. 1 3600 600 86400 300
@ IN NS ns1.example.com.
$GENERATE 1-10 host-$ IN A 192.0.2.$ ; dynamic pool
$ORIGIN sub.example.com.
$TTL 600
$GENERATE 1-5/2 app-$ CNAME lb
`
	// 1. Default dynamic mode (ImportZone keeps 100% compatibility and does not expand).
	res, err := ImportZone(origin, []byte(zoneFile), FormatBIND)
	if err != nil {
		t.Fatalf("ImportZone dynamic: %v", err)
	}
	if len(res.GenerateRules) != 2 {
		t.Fatalf("GenerateRules len = %d, want 2", len(res.GenerateRules))
	}
	if len(res.RRsets) != 2 { // SOA + NS only
		t.Fatalf("RRsets len = %d, want 2 (no expansion in dynamic mode)", len(res.RRsets))
	}
	// First rule inherited $TTL 1800.
	if res.GenerateRules[0].Spec.TTL != 1800 || res.GenerateRules[0].Spec.Type != TypeA {
		t.Fatalf("rule 0 spec = %+v", res.GenerateRules[0].Spec)
	}
	// Second rule inherited $ORIGIN sub.example.com. and $TTL 600!
	r1, err := CompileGenerateRule(origin, res.GenerateRules[1].Spec)
	if err != nil {
		t.Fatalf("compile imported rule 1: %v", err)
	}
	rr, matched, isENT, err := r1.Synthesize(mustName(t, "app-3.sub.example.com."), TypeCNAME)
	if err != nil || !matched || isENT || rrTargetText(t, rr) != "lb.sub.example.com." || rr.TTL != 600 {
		t.Fatalf("imported $ORIGIN rule synthesis failed: rr=%v matched=%v isENT=%v err=%v", rr, matched, isENT, err)
	}

	// 2. Expand mode expands into static RRsets up to MaxExpand.
	expRes, err := ImportZoneWithOptions(origin, []byte(zoneFile), ImportOptions{
		Format:       FormatBIND,
		GenerateMode: ImportGenerateExpand,
		MaxExpand:    100,
	})
	if err != nil {
		t.Fatalf("ImportZoneWithOptions expand: %v", err)
	}
	if len(expRes.GenerateRules) != 0 {
		t.Fatalf("expected 0 GenerateRules in expand mode, got %d", len(expRes.GenerateRules))
	}
	// 2 (SOA, NS) + 10 (host-1..10) + 3 (app-1, 3, 5) = 15 RRsets.
	if len(expRes.RRsets) != 15 {
		t.Fatalf("expanded RRsets = %d, want 15", len(expRes.RRsets))
	}

	// 3. Exceeding MaxExpand returns ErrGenerateExpandLimit.
	if _, err := ImportZoneWithOptions(origin, []byte(zoneFile), ImportOptions{
		Format:       FormatBIND,
		GenerateMode: ImportGenerateExpand,
		MaxExpand:    11,
	}); !errors.Is(err, ErrGenerateExpandLimit) {
		t.Fatalf("expected ErrGenerateExpandLimit, got %v", err)
	}

	// 4. Invalid generate_mode option is rejected.
	if _, err := ImportZoneWithOptions(origin, []byte(zoneFile), ImportOptions{
		Format:       FormatBIND,
		GenerateMode: "bogus",
	}); !errors.Is(err, ErrInvalidGenerateOption) {
		t.Fatalf("expected ErrInvalidGenerateOption, got %v", err)
	}

	// 5. FormatGenerateDirective round-trip for range and CIDR.
	line1 := FormatGenerateDirective(res.GenerateRules[0].Spec)
	if line1 != "$GENERATE 1-10 host-$ 1800 IN A 192.0.2.$" {
		t.Fatalf("FormatGenerateDirective range = %q", line1)
	}
	parsedBack, err := ParseGenerateDirective(line1, origin, 3600)
	if err != nil || parsedBack.Start != 1 || parsedBack.Stop != 10 || parsedBack.TTL != 1800 {
		t.Fatalf("round-trip failed: %+v err=%v", parsedBack, err)
	}
	lineStep := FormatGenerateDirective(GenerateRuleSpec{
		Mode: GenerateModeRange, Start: 0, Stop: 10, Step: 2, LHS: "h-$", TTL: 300, Type: TypeA, RHS: "192.0.2.$",
	})
	if lineStep != "$GENERATE 0-10/2 h-$ 300 IN A 192.0.2.$" {
		t.Fatalf("FormatGenerateDirective step = %q", lineStep)
	}
	cidr24 := FormatGenerateDirective(GenerateRuleSpec{
		Mode: GenerateModeCIDR, CIDR: "192.0.2.0/24", TTL: 3600, Type: TypePTR, Template: "host-{ip-dash}.example.com.", LinkedPair: true, LinkedZone: origin,
	})
	if !strings.Contains(cidr24, "; udns-generate mode=cidr") || !strings.Contains(cidr24, "$GENERATE 0-255 $ 3600 IN PTR host-192-0-2-$.example.com.") {
		t.Fatalf("FormatGenerateDirective cidr /24 = %q", cidr24)
	}
	cidr64 := FormatGenerateDirective(GenerateRuleSpec{
		Mode: GenerateModeCIDR, CIDR: "2001:db8:1::/64", TTL: 3600, Type: TypePTR, Template: "v6-{ip-hex}.example.com.",
	})
	if !strings.HasPrefix(cidr64, "; udns-generate mode=cidr") || strings.Contains(cidr64, "$GENERATE") {
		t.Fatalf("FormatGenerateDirective cidr /64 = %q", cidr64)
	}
	cidrA24 := FormatGenerateDirective(GenerateRuleSpec{
		Mode: GenerateModeCIDR, CIDR: "192.0.2.0/24", Type: TypeA, Template: "h-{oct4}.example.com.",
	})
	if !strings.Contains(cidrA24, "$GENERATE 0-255 h-$.example.com. 3600 IN A 192.0.2.$") {
		t.Fatalf("FormatGenerateDirective cidr A /24 = %q", cidrA24)
	}

	// 6. $ORIGIN normalization with @, MX, and SRV.
	originMulti := `
$ORIGIN sub.example.com.
$GENERATE 1-2 @ 300 IN TXT "apex-$"
$GENERATE 1-2 mx-$ 300 IN MX 10 mail-$
$GENERATE 1-2 srv-$ 300 IN SRV 10 20 443 svc-$
`
	resMulti, err := ImportZone(origin, []byte(originMulti), FormatBIND)
	if err != nil {
		t.Fatalf("ImportZone multi $ORIGIN: %v", err)
	}
	if len(resMulti.GenerateRules) != 3 {
		t.Fatalf("expected 3 rules, got %d", len(resMulti.GenerateRules))
	}
	mxRule, err := CompileGenerateRule(origin, resMulti.GenerateRules[1].Spec)
	if err != nil {
		t.Fatalf("compile MX rule: %v", err)
	}
	if rr, ok, _, _ := mxRule.Synthesize(mustName(t, "mx-2.sub.example.com."), TypeMX); !ok || rrTargetText(t, rr) != "10 mail-2.sub.example.com." {
		t.Fatalf("MX $ORIGIN synthesis failed: ok=%v rr=%v", ok, rr)
	}
	srvRule, err := CompileGenerateRule(origin, resMulti.GenerateRules[2].Spec)
	if err != nil {
		t.Fatalf("compile SRV rule: %v", err)
	}
	if rr, ok, _, _ := srvRule.Synthesize(mustName(t, "srv-1.sub.example.com."), TypeSRV); !ok || rrTargetText(t, rr) != "10 20 443 svc-1.sub.example.com." {
		t.Fatalf("SRV $ORIGIN synthesis failed: ok=%v rr=%v", ok, rr)
	}
}

func TestGenerateEdgeCasesAccessorsAndPairedExpansion(t *testing.T) {
	fwd := mustName(t, "clients.example.com.")
	rev4 := mustName(t, "2.0.192.in-addr.arpa.")
	rev6 := mustName(t, "1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.")

	// Nil receiver safety.
	var nilRule *CompiledGenerateRule
	if nilRule.Invertible() {
		t.Fatal("nil rule should not be invertible")
	}
	if _, matched, _, _ := nilRule.Synthesize(fwd, TypeA); matched {
		t.Fatal("nil rule should not match")
	}
	if _, _, ok := nilRule.PairedOwner(fwd); ok {
		t.Fatal("nil rule PairedOwner should be false")
	}
	if _, ok := nilRule.ExtractReverseOwner(fwd); ok {
		t.Fatal("nil rule ExtractReverseOwner should be false")
	}
	if _, ok := nilRule.TargetDomain(); ok {
		t.Fatal("nil rule TargetDomain should be false")
	}
	if _, ok := nilRule.TargetPrefix(); ok {
		t.Fatal("nil rule TargetPrefix should be false")
	}
	if _, ok := nilRule.InferLinkedZone([]Name{fwd}); ok {
		t.Fatal("nil rule InferLinkedZone should be false")
	}
	if cnt, exact := nilRule.RangeCount(); cnt != 0 || !exact {
		t.Fatalf("nil RangeCount = (%d, %v)", cnt, exact)
	}
	if h, tl, err := nilRule.Sample(-1, -1); err != nil || len(h) != 0 || len(tl) != 0 {
		t.Fatalf("nil Sample = (%v, %v, %v)", h, tl, err)
	}
	if sets, err := nilRule.Expand(10, nil); err != nil || len(sets) != 0 {
		t.Fatalf("nil Expand = (%v, %v)", sets, err)
	}

	// Accessors + CIDR /24 IPv4 and /120 IPv6 Sample, Expand, TargetDomain, TargetPrefix, InferLinkedZone.
	cidrV4, err := CompileGenerateRule(rev4, GenerateRuleSpec{
		Mode:         GenerateModeCIDR,
		CIDR:         "192.0.2.0/30",
		TTL:          600,
		Type:         TypePTR,
		Template:     "h-{oct1}-{oct2}-{oct3}-{oct4}.clients.example.com.",
		OverrideMode: GenerateOverrideOwner,
		LinkedPair:   true,
	})
	if err != nil {
		t.Fatalf("cidrV4: %v", err)
	}
	if !cidrV4.Zone().Equal(rev4) || cidrV4.TTL() != 600 || cidrV4.Mode() != GenerateModeCIDR || cidrV4.OverrideMode() != GenerateOverrideOwner {
		t.Fatalf("accessors mismatch: zone=%s ttl=%d mode=%s om=%s", cidrV4.Zone(), cidrV4.TTL(), cidrV4.Mode(), cidrV4.OverrideMode())
	}
	if td, ok := cidrV4.TargetDomain(); !ok || !td.Equal(fwd) {
		t.Fatalf("cidrV4 TargetDomain = (%s, %v)", td, ok)
	}
	if pfx, ok := cidrV4.TargetPrefix(); !ok || pfx.String() != "192.0.2.0/30" {
		t.Fatalf("cidrV4 TargetPrefix = (%v, %v)", pfx, ok)
	}
	if inf, ok := cidrV4.InferLinkedZone([]Name{mustName(t, "example.com."), fwd}); !ok || !inf.Equal(fwd) {
		t.Fatalf("cidrV4 InferLinkedZone = (%s, %v)", inf, ok)
	}
	if revOwner, ok := cidrV4.ExtractReverseOwner(mustName(t, "1.2.0.192.in-addr.arpa.")); !ok || !revOwner.Equal(mustName(t, "1.2.0.192.in-addr.arpa.")) {
		t.Fatalf("cidrV4 ExtractReverseOwner = (%s, %v)", revOwner, ok)
	}
	exp4, err := cidrV4.Expand(10, nil)
	if err != nil || len(exp4) != 4 {
		t.Fatalf("cidrV4 Expand: len=%d err=%v", len(exp4), err)
	}
	pairedCidrA, err := cidrV4.CompilePairedRule(fwd)
	if err != nil {
		t.Fatalf("pairedCidrA: %v", err)
	}
	if h, tl, err := pairedCidrA.Sample(2, 2); err != nil || len(h) != 2 || len(tl) != 2 {
		t.Fatalf("pairedCidrA Sample: (%d,%d) err=%v", len(h), len(tl), err)
	}
	if sets, err := pairedCidrA.Expand(10, nil); err != nil || len(sets) != 4 {
		t.Fatalf("pairedCidrA Expand: len=%d err=%v", len(sets), err)
	}

	// CIDR IPv6 /120 (exact RangeCount = 256) forward AAAA + ip-dot ENT + Expand + InferLinkedZone.
	cidrV6Dot, err := CompileGenerateRule(fwd, GenerateRuleSpec{
		Mode:     GenerateModeCIDR,
		CIDR:     "2001:db8:1::/120",
		TTL:      300,
		Type:     TypeAAAA,
		Template: "{ip-dot}.v6",
	})
	if err != nil {
		t.Fatalf("cidrV6Dot: %v", err)
	}
	if cnt, exact := cidrV6Dot.RangeCount(); !exact || cnt != 256 {
		t.Fatalf("cidrV6Dot RangeCount = (%d, %v), want (256, true)", cnt, exact)
	}
	if inf, ok := cidrV6Dot.InferLinkedZone([]Name{mustName(t, "8.b.d.0.1.0.0.2.ip6.arpa."), rev6}); !ok || !inf.Equal(rev6) {
		t.Fatalf("cidrV6Dot InferLinkedZone = (%s, %v)", inf, ok)
	}
	if _, matched, isENT, _ := cidrV6Dot.Synthesize(mustName(t, "0000.0005.v6.clients.example.com."), TypeAAAA); !matched || !isENT {
		t.Fatal("IPv6 ip-dot partial ENT failed")
	}
	if _, matched, isENT, _ := cidrV6Dot.Synthesize(mustName(t, "0001.0005.v6.clients.example.com."), TypeAAAA); matched || isENT {
		t.Fatal("IPv6 ip-dot out-of-prefix ENT should not match")
	}
	if _, revOwner, ok := cidrV6Dot.PairedOwner(mustName(t, "2001.0db8.0001.0000.0000.0000.0000.000a.v6.clients.example.com.")); !ok || !revOwner.IsSubdomainOf(rev6) {
		t.Fatalf("cidrV6Dot PairedOwner = (%s, %v)", revOwner, ok)
	}
	if sets, err := cidrV6Dot.Expand(300, nil); err != nil || len(sets) != 256 {
		t.Fatalf("cidrV6Dot Expand: len=%d err=%v", len(sets), err)
	}

	// Forward CIDR with leaf label above dynamic label -> tests matchSingleDynLabel ENT!
	cidrNested, err := CompileGenerateRule(fwd, GenerateRuleSpec{
		Mode:     GenerateModeCIDR,
		CIDR:     "192.0.2.0/28",
		Type:     TypeA,
		Template: "svc.h-{ip-dash}",
	})
	if err != nil {
		t.Fatalf("cidrNested: %v", err)
	}
	if _, matched, isENT, _ := cidrNested.Synthesize(mustName(t, "h-192-0-2-5.clients.example.com."), TypeA); !matched || !isENT {
		t.Fatal("nested dynamic label ENT failed")
	}
	if _, matched, isENT, _ := cidrNested.Synthesize(mustName(t, "h-192-0-2-99.clients.example.com."), TypeA); matched || isENT {
		t.Fatal("out-of-prefix nested dynamic label ENT should not match")
	}

	// Paired range Sample & Expand (both PTR->A, PTR6->AAAA, A->PTR, AAAA->PTR with full 8-hextet and hextet prefix!).
	// Under BIND 9 character-width semantics, 4 nibbles ("1.0.0.0") require width=7.
	ptrV6Rule, err := CompileGenerateRule(rev6, GenerateRuleSpec{
		Mode:       GenerateModeRange,
		Start:      1,
		Stop:       4,
		LHS:        "${0,7,n}.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0",
		TTL:        300,
		Type:       TypePTR,
		RHS:        "v6-${0,4,x}.clients.example.com.",
		LinkedPair: true,
	})
	if err != nil {
		t.Fatalf("ptrV6Rule: %v", err)
	}
	pairedAAAA, err := ptrV6Rule.CompilePairedRule(fwd)
	if err != nil {
		t.Fatalf("pairedAAAA: %v", err)
	}
	if h, tl, err := pairedAAAA.Sample(2, 2); err != nil || len(h) != 2 || len(tl) != 2 {
		t.Fatalf("pairedAAAA Sample: (%d,%d) err=%v", len(h), len(tl), err)
	}
	if sets, err := pairedAAAA.Expand(10, nil); err != nil || len(sets) != 4 {
		t.Fatalf("pairedAAAA Expand: len=%d err=%v", len(sets), err)
	}

	// Forward AAAA with 8 explicit hextets (no "::") and prefix inside hextet ("2001:db8:1:0:0:0:0:ab${0,2,x}").
	aaaaFull, err := CompileGenerateRule(fwd, GenerateRuleSpec{
		Mode:       GenerateModeRange,
		Start:      1,
		Stop:       5,
		LHS:        "pfx-${0,2,x}",
		TTL:        300,
		Type:       TypeAAAA,
		RHS:        "2001:db8:1:0:0:0:0:ab${0,2,x}",
		LinkedPair: true,
	})
	if err != nil {
		t.Fatalf("aaaaFull: %v", err)
	}
	if pfx, ok := aaaaFull.TargetPrefix(); !ok || !pfx.Contains(netip.MustParseAddr("2001:db8:1::ab03")) {
		t.Fatalf("aaaaFull TargetPrefix = (%v, %v)", pfx, ok)
	}
	pairedPTR6Full, err := aaaaFull.CompilePairedRule(rev6)
	if err != nil {
		t.Fatalf("pairedPTR6Full: %v", err)
	}
	revAB03, _ := ReversePTRName(netip.MustParseAddr("2001:db8:1::ab03"))
	if rr, ok, isENT, err := pairedPTR6Full.Synthesize(revAB03, TypePTR); err != nil || !ok || isENT || rrTargetText(t, rr) != "pfx-03.clients.example.com." {
		t.Fatalf("pairedPTR6Full synthesis failed: ok=%v isENT=%v err=%v", ok, isENT, err)
	}
	if sets, err := pairedPTR6Full.Expand(10, nil); err != nil || len(sets) != 5 {
		t.Fatalf("pairedPTR6Full Expand: len=%d err=%v", len(sets), err)
	}
	// Paired forward A -> reverse PTR Sample & Expand!
	aSimple, err := CompileGenerateRule(fwd, GenerateRuleSpec{
		Start: 1, Stop: 4, LHS: "h-$", Type: TypeA, RHS: "192.0.2.$", LinkedPair: true,
	})
	if err != nil {
		t.Fatalf("aSimple: %v", err)
	}
	pairedPTR4, err := aSimple.CompilePairedRule(rev4)
	if err != nil {
		t.Fatalf("pairedPTR4: %v", err)
	}
	if h, tl, err := pairedPTR4.Sample(2, 1); err != nil || len(h) != 2 || len(tl) != 1 {
		t.Fatalf("pairedPTR4 Sample: (%d,%d) err=%v", len(h), len(tl), err)
	}

	// Range with middle nibble placeholder and leaf above it ("leaf.${0,7,n}.sub") + escaped literal label!
	midNib, err := CompileGenerateRule(fwd, GenerateRuleSpec{
		Start: 0x10, Stop: 0x20, LHS: `leaf.${0,7,n}.a\.b`, Type: TypeTXT, RHS: `"v-$"`,
	})
	if err != nil {
		t.Fatalf("midNib: %v", err)
	}
	if _, matched, isENT, _ := midNib.Synthesize(mustName(t, `a\.b.clients.example.com.`), TypeTXT); !matched || !isENT {
		t.Fatal("escaped label ENT failed")
	}
	if _, matched, isENT, _ := midNib.Synthesize(mustName(t, `0.1.0.0.a\.b.clients.example.com.`), TypeTXT); !matched || !isENT {
		t.Fatal("full nibble block ENT above leaf failed")
	}

	// Multi-placeholder where LAST modifier is anchor (delimiter before last & fixed-len on last).
	lastDelim, err := CompileGenerateRule(fwd, GenerateRuleSpec{
		Start: 1, Stop: 15, LHS: "${0,0,x}a-${0,0,d}", Type: TypeTXT, RHS: `"v-$"`,
	})
	if err != nil {
		t.Fatalf("lastDelim: %v", err)
	}
	if rr, ok, _, _ := lastDelim.Synthesize(mustName(t, "ca-12.clients.example.com."), TypeTXT); !ok || rrTargetText(t, rr) != `"v-12"` {
		t.Fatal("lastDelim anchorFromEnd failed")
	}
	lastFixed, err := CompileGenerateRule(fwd, GenerateRuleSpec{
		Start: 1, Stop: 20, LHS: "${0,0,d}x${0,3,d}", Type: TypeTXT, RHS: `"v-$"`,
	})
	if err != nil {
		t.Fatalf("lastFixed: %v", err)
	}
	if rr, ok, _, _ := lastFixed.Synthesize(mustName(t, "12x012.clients.example.com."), TypeTXT); !ok || rrTargetText(t, rr) != `"v-12"` {
		t.Fatal("lastFixed anchorFromEnd failed")
	}

	// Exhaustive invalid compilation errors for range & CIDR modes.
	invalidSpecs := []struct {
		zone Name
		spec GenerateRuleSpec
	}{
		{fwd, GenerateRuleSpec{Mode: "unknown", Type: TypeA}},
		{fwd, GenerateRuleSpec{Mode: GenerateModeRange, OverrideMode: "bad", Type: TypeA}},
		{fwd, GenerateRuleSpec{Mode: GenerateModeRange, TTL: MaxTTL + 1, Type: TypeA}},
		{fwd, GenerateRuleSpec{Mode: GenerateModeRange, Start: 10, Stop: 5, LHS: "h-$", Type: TypeA, RHS: "192.0.2.$"}},
		{fwd, GenerateRuleSpec{Mode: GenerateModeRange, Start: 1, Stop: 5, LHS: "h-$.other.org.", Type: TypeA, RHS: "192.0.2.$"}},
		{fwd, GenerateRuleSpec{Mode: GenerateModeRange, Start: 1, Stop: 300, LHS: "static", Type: TypeA, RHS: "192.0.2.1"}},
		{fwd, GenerateRuleSpec{Mode: GenerateModeRange, Start: 1, Stop: 5, LHS: "h-$", Type: TypeTXT, RHS: `"x"`, LinkedPair: true}},
		{fwd, GenerateRuleSpec{Mode: GenerateModeCIDR, CIDR: "not-a-cidr", Type: TypeA, Template: "h-{ip-dash}"}},
		{fwd, GenerateRuleSpec{Mode: GenerateModeCIDR, CIDR: "2001:db8::/64", Type: TypeA, Template: "h-{ip-hex}"}},
		{fwd, GenerateRuleSpec{Mode: GenerateModeCIDR, CIDR: "192.0.2.0/24", Type: TypeAAAA, Template: "h-{ip-hex}"}},
		{fwd, GenerateRuleSpec{Mode: GenerateModeCIDR, CIDR: "192.0.2.0/24", Type: TypeTXT, Template: "h-{ip-hex}"}},
		{fwd, GenerateRuleSpec{Mode: GenerateModeCIDR, CIDR: "192.0.2.0/24", Type: TypePTR, Template: "h-{ip-dash}.clients.example.com."}},
		{rev4, GenerateRuleSpec{Mode: GenerateModeCIDR, CIDR: "2001:db8::/64", Type: TypePTR, Template: "h-{ip-hex}.clients.example.com."}},
		{rev4, GenerateRuleSpec{Mode: GenerateModeCIDR, CIDR: "198.51.100.0/24", Type: TypePTR, Template: "h-{ip-dash}.clients.example.com."}},
		{rev6, GenerateRuleSpec{Mode: GenerateModeCIDR, CIDR: "2001:db8:1::/64", Type: TypePTR, Template: "h-{oct1}.clients.example.com."}},
		{rev4, GenerateRuleSpec{Mode: GenerateModeCIDR, CIDR: "192.0.2.0/24", Type: TypePTR, Template: "h-{bogus}.clients.example.com."}},
		{rev4, GenerateRuleSpec{Mode: GenerateModeCIDR, CIDR: "192.0.2.0/24", Type: TypePTR, Template: "h-{ip-dash.clients.example.com."}},
		{rev4, GenerateRuleSpec{Mode: GenerateModeCIDR, CIDR: "192.0.2.0/24", Type: TypePTR, Template: "h-ip}.clients.example.com."}},
		{rev4, GenerateRuleSpec{Mode: GenerateModeCIDR, CIDR: "192.0.2.0/24", Type: TypePTR, Template: ""}},
		{rev4, GenerateRuleSpec{Mode: GenerateModeCIDR, CIDR: "192.0.2.0/24", Type: TypePTR, Template: "h-{ip-dash}.clients.example.com.", Separator: "!!"}},
		{fwd, GenerateRuleSpec{Mode: GenerateModeCIDR, CIDR: "192.0.2.0/24", Type: TypeA, Template: "h-{ip-dash}.other.org."}},
	}
	for i, tc := range invalidSpecs {
		if _, err := CompileGenerateRule(tc.zone, tc.spec); err == nil {
			t.Errorf("invalidSpec %d: expected error, got nil", i)
		}
	}

	// RangeCount overflow for 0..MaxUint64/1.
	if cnt, exact := rangeCount(0, math.MaxUint64, 1); exact || cnt != math.MaxUint64 {
		t.Fatalf("rangeCount(0, MaxUint64, 1) = (%d, %v)", cnt, exact)
	}

	// Paired reverse ENT with dynamic 3rd IPv4 octet (step=2) and dynamic IPv6 hextet (step=4).
	aDynOct, err := CompileGenerateRule(fwd, GenerateRuleSpec{
		Start: 10, Stop: 20, Step: 2, LHS: "net-$", Type: TypeA, RHS: "10.0.$.1", LinkedPair: true,
	})
	if err != nil {
		t.Fatalf("aDynOct: %v", err)
	}
	pairedDynRev4, err := aDynOct.CompilePairedRule(mustName(t, "10.in-addr.arpa."))
	if err != nil {
		t.Fatalf("pairedDynRev4: %v", err)
	}
	if _, ok, isENT, _ := pairedDynRev4.Synthesize(mustName(t, "12.0.10.in-addr.arpa."), TypePTR); !ok || !isENT {
		t.Fatal("dynamic 3rd octet ENT 12.0.10.in-addr.arpa. failed")
	}
	if _, ok, isENT, _ := pairedDynRev4.Synthesize(mustName(t, "13.0.10.in-addr.arpa."), TypePTR); ok || isENT {
		t.Fatal("odd 3rd octet 13.0.10.in-addr.arpa. should not be ENT with step=2")
	}
	if _, ok, isENT, _ := pairedDynRev4.Synthesize(mustName(t, "1.12.0.10.in-addr.arpa."), TypeA); !ok || isENT {
		t.Fatal("paired reverse leaf NODATA failed")
	}
	if _, ok, isENT, _ := pairedDynRev4.Synthesize(mustName(t, "2.12.0.10.in-addr.arpa."), TypePTR); ok || isENT {
		t.Fatal("non-matching last octet 2 should not match 10.0.$.1")
	}

	// Dynamic IPv6 hextet ENT for stepped range and hextet-prefix range.
	aaaaStepped, err := CompileGenerateRule(fwd, GenerateRuleSpec{
		Start: 0x0100, Stop: 0x02ff, Step: 4, LHS: "s-${0,4,x}", Type: TypeAAAA, RHS: "2001:db8:1::${0,4,x}", LinkedPair: true,
	})
	if err != nil {
		t.Fatalf("aaaaStepped: %v", err)
	}
	pairedRev6Step, err := aaaaStepped.CompilePairedRule(rev6)
	if err != nil {
		t.Fatalf("pairedRev6Step: %v", err)
	}
	// Partial nibble inside last hextet: 0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.<rev6> -> 2001:db8:1::0100/120 -> overlaps!
	entStepOK := mustName(t, "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0."+rev6.String())
	if _, ok, isENT, _ := pairedRev6Step.Synthesize(entStepOK, TypePTR); !ok || !isENT {
		t.Fatal("stepped IPv6 paired reverse ENT failed")
	}
	entStepMiss := mustName(t, "9.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0."+rev6.String())
	if _, ok, isENT, _ := pairedRev6Step.Synthesize(entStepMiss, TypePTR); ok || isENT {
		t.Fatal("non-overlapping stepped IPv6 nibble should not be ENT")
	}
	// Hextet with prefix ("ab${0,2,x}") partial ENT at 2001:db8:1::ab00/124 and exact 2001:db8:1::ab03/128.
	entPfxOK := mustName(t, "b.a.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0."+rev6.String())
	if _, ok, isENT, _ := pairedPTR6Full.Synthesize(entPfxOK, TypePTR); !ok || !isENT {
		t.Fatal("prefixed IPv6 hextet ENT failed")
	}

	// Paired forward NODATA, multi-label ENT, and single-item (start==stop) paired rule!
	ptrMulti, err := CompileGenerateRule(rev4, GenerateRuleSpec{
		Start: 1, Stop: 5, LHS: "$", Type: TypePTR, RHS: "a.b-$.sub.clients.example.com.", LinkedPair: true,
	})
	if err != nil {
		t.Fatalf("ptrMulti: %v", err)
	}
	pairedFwdMulti, err := ptrMulti.CompilePairedRule(fwd)
	if err != nil {
		t.Fatalf("pairedFwdMulti: %v", err)
	}
	if _, ok, isENT, _ := pairedFwdMulti.Synthesize(mustName(t, "b-3.sub.clients.example.com."), TypeA); !ok || !isENT {
		t.Fatal("paired forward multi-label ENT failed")
	}
	if rr, ok, isENT, _ := pairedFwdMulti.Synthesize(mustName(t, "a.b-3.sub.clients.example.com."), TypeAAAA); !ok || isENT || rr.Type != 0 {
		t.Fatal("paired forward leaf NODATA failed")
	}

	ptrSingle, err := CompileGenerateRule(rev4, GenerateRuleSpec{
		Start: 5, Stop: 5, LHS: "$", Type: TypePTR, RHS: "single.clients.example.com.", LinkedPair: true,
	})
	if err != nil {
		t.Fatalf("ptrSingle: %v", err)
	}
	if td, ok := ptrSingle.TargetDomain(); !ok || !td.Equal(fwd) {
		t.Fatalf("ptrSingle TargetDomain = (%s, %v)", td, ok)
	}
	pairedSingle, err := ptrSingle.CompilePairedRule(fwd)
	if err != nil {
		t.Fatalf("pairedSingle: %v", err)
	}
	if rr, ok, isENT, _ := pairedSingle.Synthesize(mustName(t, "single.clients.example.com."), TypeA); !ok || isENT || rrTargetText(t, rr) != "192.0.2.5" {
		t.Fatalf("pairedSingle failed: ok=%v isENT=%v rr=%v", ok, isENT, rr)
	}

	// parseModifierValue negative paths + BIND 9 even-width trailing dot & 16-nibble (31/32-char) 'n' modifier.
	for _, bad := range []struct {
		tok  string
		base byte
	}{
		{"", 'd'},
		{"12a", 'd'},
		{"789", 'o'},
		{"zz", 'x'},
		{".", 'n'},
		{"0..", 'n'},
		{"a0", 'n'},
		{"a-b", 'n'},
		{"g.0", 'n'},
		{strings.Repeat("0.", 16) + "0", 'n'}, // 17 nibbles exceeds 64-bit uint64
	} {
		if _, ok := parseModifierValue(bad.tok, bad.base); ok {
			t.Errorf("parseModifierValue(%q, %c): expected false", bad.tok, bad.base)
		}
	}
	if v, ok := parseModifierValue("0.1.", 'n'); !ok || v != 0x10 {
		t.Fatalf("even-width parseModifierValue(0.1.) = (%#x, %v), want (0x10, true)", v, ok)
	}
	if v, ok := parseModifierValue("b.a.2.1."+strings.Repeat("0.", 11)+"0", 'n'); !ok || v != 0x12ab {
		t.Fatalf("16-nibble (31-char) parseModifierValue = (%#x, %v)", v, ok)
	}
	if v, ok := parseModifierValue("b.a.2.1."+strings.Repeat("0.", 11)+"0.", 'n'); !ok || v != 0x12ab {
		t.Fatalf("16-nibble (32-char trailing dot) parseModifierValue = (%#x, %v)", v, ok)
	}

	// Negative extractIP / parseReverseZonePrefix / importBIND $GENERATE error paths.
	if _, ok, _, _ := pairedCidrA.Synthesize(mustName(t, "h-192-0-2-01.clients.example.com."), TypeA); ok {
		t.Fatal("leading zero octet should not match CIDR A")
	}
	if _, ok, _, _ := pairedCidrA.Synthesize(mustName(t, "h-192-0-2-999.clients.example.com."), TypeA); ok {
		t.Fatal("octet > 255 should not match CIDR A")
	}
	if _, ok, _, _ := pairedCidrA.Synthesize(mustName(t, "h-192-0-2-1-extra.clients.example.com."), TypeA); ok {
		t.Fatal("trailing chars should not match CIDR A")
	}
	if pfx, ok := parseReverseZonePrefix(inAddrArpaName, false); !ok || pfx.Bits() != 0 {
		t.Fatalf("in-addr.arpa. prefix = (%v, %v)", pfx, ok)
	}
	if pfx, ok := parseReverseZonePrefix(ip6ArpaName, true); !ok || pfx.Bits() != 0 {
		t.Fatalf("ip6.arpa. prefix = (%v, %v)", pfx, ok)
	}
	if _, err := ImportZone(fwd, []byte("$GENERATE bad-range $ A 192.0.2.1\n"), FormatBIND); err == nil {
		t.Fatal("expected error for malformed $GENERATE in ImportZone")
	}
	if _, err := ImportZone(fwd, []byte("$GENERATE 1-5 h-$.other.org. A 192.0.2.$\n"), FormatBIND); err == nil {
		t.Fatal("expected error for outside-zone $GENERATE in ImportZone")
	}
	// Invertible() on non-pairable TXT rule returns false; PairedOwner/ExtractReverseOwner return false.
	txtRule, _ := CompileGenerateRule(fwd, GenerateRuleSpec{Start: 1, Stop: 2, LHS: "t-$", Type: TypeTXT, RHS: `"v-$"`})
	if txtRule.Invertible() {
		t.Fatal("TXT rule should not be invertible")
	}
	if _, _, ok := txtRule.PairedOwner(mustName(t, "t-1.clients.example.com.")); ok {
		t.Fatal("TXT PairedOwner should be false")
	}
	if _, ok := txtRule.ExtractReverseOwner(mustName(t, "t-1.clients.example.com.")); ok {
		t.Fatal("TXT ExtractReverseOwner should be false")
	}
	if _, ok := txtRule.InferLinkedZone([]Name{fwd, rev4}); ok {
		t.Fatal("TXT InferLinkedZone should be false")
	}
	if _, err := txtRule.CompilePairedRule(rev4); !errors.Is(err, ErrGenerateNotInvertible) {
		t.Fatalf("TXT CompilePairedRule: expected ErrGenerateNotInvertible, got %v", err)
	}
}

func TestGenerateReviewRegressions(t *testing.T) {
	fwd := mustName(t, "clients.example.com.")
	rev4 := mustName(t, "0.0.10.in-addr.arpa.")
	rev6 := mustName(t, "1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.")

	// Regression #2: variable-width IPv4 decimal placeholder immediately before {ip-hex} must NOT
	// be treated as invertible (would greedily swallow leading hex digits like "0" in 10.0.0.1).
	for _, tpl := range []string{
		"{oct4}{ip-hex}.clients.example.com.",
		"{ip-dash}{ip-hex}.clients.example.com.",
		"{ip}{ip-hex}.clients.example.com.",
	} {
		if _, err := CompileGenerateRule(fwd, GenerateRuleSpec{
			Mode: GenerateModeCIDR, CIDR: "10.0.0.0/24", Type: TypeA, Template: tpl,
		}); !errors.Is(err, ErrGenerateNotInvertible) {
			t.Errorf("TypeA %q: expected ErrGenerateNotInvertible, got %v", tpl, err)
		}
		if _, err := CompileGenerateRule(rev4, GenerateRuleSpec{
			Mode: GenerateModeCIDR, CIDR: "10.0.0.0/24", Type: TypePTR, Template: tpl, LinkedPair: true,
		}); !errors.Is(err, ErrGenerateNotInvertible) {
			t.Errorf("TypePTR linked %q: expected ErrGenerateNotInvertible, got %v", tpl, err)
		}
	}
	// Fixed-width {ip-hex} BEFORE {oct4} IS uniquely invertible and round-trips 10.0.0.1 ("0a0000011").
	hexFirst, err := CompileGenerateRule(fwd, GenerateRuleSpec{
		Mode: GenerateModeCIDR, CIDR: "10.0.0.0/24", Type: TypeA, Template: "{ip-hex}{oct4}",
	})
	if err != nil {
		t.Fatalf("hexFirst: %v", err)
	}
	if rr, ok, isENT, err := hexFirst.Synthesize(mustName(t, "0a0000011.clients.example.com."), TypeA); err != nil || !ok || isENT || rrTargetText(t, rr) != "10.0.0.1" {
		t.Fatalf("hexFirst round-trip failed: ok=%v isENT=%v err=%v", ok, isENT, err)
	}

	// Regression #3a: h-{ip-dot} must NOT falsely report 198.51.100.1.clients.example.com. as ENT!
	hDot, err := CompileGenerateRule(fwd, GenerateRuleSpec{
		Mode: GenerateModeCIDR, CIDR: "198.51.100.0/22", Type: TypeA, Template: "h-{ip-dot}",
	})
	if err != nil {
		t.Fatalf("hDot: %v", err)
	}
	if rr, ok, isENT, err := hDot.Synthesize(mustName(t, "h-198.51.100.1.clients.example.com."), TypeA); err != nil || !ok || isENT || rrTargetText(t, rr) != "198.51.100.1" {
		t.Fatalf("hDot leaf failed: ok=%v isENT=%v err=%v", ok, isENT, err)
	}
	if _, ok, isENT, _ := hDot.Synthesize(mustName(t, "198.51.100.1.clients.example.com."), TypeA); ok || isENT {
		t.Fatal("h-{ip-dot}: 198.51.100.1 must NOT match as ENT or leaf")
	}
	if _, ok, isENT, _ := hDot.Synthesize(mustName(t, "51.100.1.clients.example.com."), TypeA); !ok || !isENT {
		t.Fatal("h-{ip-dot}: 51.100.1 should be a valid ENT")
	}

	// Regression #3b: h-{ip-dot}-x must recognize 100.1-x.clients.example.com. as ENT!
	hDotX, err := CompileGenerateRule(fwd, GenerateRuleSpec{
		Mode: GenerateModeCIDR, CIDR: "198.51.100.0/22", Type: TypeA, Template: "h-{ip-dot}-x",
	})
	if err != nil {
		t.Fatalf("hDotX: %v", err)
	}
	if rr, ok, isENT, err := hDotX.Synthesize(mustName(t, "h-198.51.100.1-x.clients.example.com."), TypeA); err != nil || !ok || isENT || rrTargetText(t, rr) != "198.51.100.1" {
		t.Fatalf("hDotX leaf failed: ok=%v isENT=%v err=%v", ok, isENT, err)
	}
	for _, ent := range []string{"1-x.clients.example.com.", "100.1-x.clients.example.com.", "51.100.1-x.clients.example.com."} {
		if _, ok, isENT, _ := hDotX.Synthesize(mustName(t, ent), TypeA); !ok || !isENT {
			t.Errorf("h-{ip-dot}-x: %s should be valid ENT", ent)
		}
	}
	for _, nx := range []string{"104.1-x.clients.example.com.", "100.1.clients.example.com.", "198.51.100.1-x.clients.example.com."} {
		if _, ok, isENT, _ := hDotX.Synthesize(mustName(t, nx), TypeA); ok || isENT {
			t.Errorf("h-{ip-dot}-x: %s should NOT match (ok=%v isENT=%v)", nx, ok, isENT)
		}
	}

	// Regression #3c: svc.{ip-dash} with Separator="." must recognize all intermediate labels as ENT!
	dotSep, err := CompileGenerateRule(fwd, GenerateRuleSpec{
		Mode: GenerateModeCIDR, CIDR: "198.51.100.0/22", Type: TypeA, Template: "svc.{ip-dash}", Separator: ".",
	})
	if err != nil {
		t.Fatalf("dotSep: %v", err)
	}
	if rr, ok, isENT, err := dotSep.Synthesize(mustName(t, "svc.198.51.100.1.clients.example.com."), TypeA); err != nil || !ok || isENT || rrTargetText(t, rr) != "198.51.100.1" {
		t.Fatalf("dotSep leaf failed: ok=%v isENT=%v err=%v", ok, isENT, err)
	}
	for _, ent := range []string{"1.clients.example.com.", "100.1.clients.example.com.", "51.100.1.clients.example.com.", "198.51.100.1.clients.example.com."} {
		if _, ok, isENT, _ := dotSep.Synthesize(mustName(t, ent), TypeA); !ok || !isENT {
			t.Errorf("dotSep: %s should be valid ENT", ent)
		}
	}
	if _, ok, isENT, _ := dotSep.Synthesize(mustName(t, "104.1.clients.example.com."), TypeA); ok || isENT {
		t.Fatal("dotSep: 104.1 outside /22 must not be ENT")
	}
	// IPv6 with dotted separator and suffix.
	v6DotX, err := CompileGenerateRule(fwd, GenerateRuleSpec{
		Mode: GenerateModeCIDR, CIDR: "2001:db8:1::/120", Type: TypeAAAA, Template: "h-{ip-dash}-x", Separator: ".",
	})
	if err != nil {
		t.Fatalf("v6DotX: %v", err)
	}
	if _, ok, isENT, _ := v6DotX.Synthesize(mustName(t, "0000.0005-x.clients.example.com."), TypeAAAA); !ok || !isENT {
		t.Fatal("v6DotX ENT failed")
	}

	// Regression #4: escaped dot and backslash in LHS (a\.b-$, a\\b-$, a\046b-$).
	for _, lhs := range []string{`a\.b-$`, `a\046b-$`} {
		escRule, err := CompileGenerateRule(fwd, GenerateRuleSpec{
			Start: 1, Stop: 5, LHS: lhs, Type: TypeA, RHS: "192.0.2.$",
		})
		if err != nil {
			t.Fatalf("CompileGenerateRule(%q): %v", lhs, err)
		}
		rr, ok, isENT, err := escRule.Synthesize(mustName(t, `a\.b-3.clients.example.com.`), TypeA)
		if err != nil || !ok || isENT || rrTargetText(t, rr) != "192.0.2.3" {
			t.Fatalf("escaped LHS %q synthesis failed: ok=%v isENT=%v err=%v", lhs, ok, isENT, err)
		}
		if _, ok, _, _ := escRule.Synthesize(mustName(t, `a.b-3.clients.example.com.`), TypeA); ok {
			t.Fatalf("unescaped two-label name falsely matched escaped LHS %q", lhs)
		}
	}
	bsRule, err := CompileGenerateRule(fwd, GenerateRuleSpec{
		Start: 1, Stop: 5, LHS: `a\\b-$`, Type: TypeA, RHS: "192.0.2.$",
	})
	if err != nil {
		t.Fatalf("bsRule: %v", err)
	}
	if rr, ok, isENT, err := bsRule.Synthesize(mustName(t, `a\\b-4.clients.example.com.`), TypeA); err != nil || !ok || isENT || rrTargetText(t, rr) != "192.0.2.4" {
		t.Fatalf("backslash LHS failed: ok=%v isENT=%v err=%v", ok, isENT, err)
	}

	// Regression #6: multiple variable-width nibble modifiers "${0,0,n}.${0,0,n}" ENT matching.
	dblNib, err := CompileGenerateRule(fwd, GenerateRuleSpec{
		Start: 1, Stop: 255, LHS: "${0,0,n}.${0,0,n}", Type: TypeTXT, RHS: `"v-$"`,
	})
	if err != nil {
		t.Fatalf("dblNib: %v", err)
	}
	// iter=0x12 (18) -> leaf "2.1.2.1.clients.example.com."
	// ENTs: "1", "2.1" (consumed first ${0,0,n}), "1.2.1" (into second ${0,0,n})!
	for _, ent := range []string{"1.clients.example.com.", "2.1.clients.example.com.", "1.2.1.clients.example.com."} {
		if _, ok, isENT, _ := dblNib.Synthesize(mustName(t, ent), TypeTXT); !ok || !isENT {
			t.Errorf("dblNib ENT %s failed (ok=%v isENT=%v)", ent, ok, isENT)
		}
	}
	// Mismatched second nibble ("9.2.1" != iter 0x12) must NOT be ENT!
	if _, ok, isENT, _ := dblNib.Synthesize(mustName(t, "9.2.1.clients.example.com."), TypeTXT); ok || isENT {
		t.Fatal("dblNib mismatched second nibble falsely matched ENT")
	}

	// Regression #7: partial IPv6 hextet ENT with literal prefix ("2001:db8:1::ab${0,2,x}").
	// Between 2001:0db8:0001 (12 nibbles in rev6) and the final hextet abXX lie 4 zero hextets = 16 zero nibbles.
	aaaaPfx, err := CompileGenerateRule(fwd, GenerateRuleSpec{
		Start: 1, Stop: 5, LHS: "p-${0,2,x}", Type: TypeAAAA, RHS: "2001:db8:1::ab${0,2,x}", LinkedPair: true,
	})
	if err != nil {
		t.Fatalf("aaaaPfx: %v", err)
	}
	pairedPfx6, err := aaaaPfx.CompilePairedRule(rev6)
	if err != nil {
		t.Fatalf("pairedPfx6: %v", err)
	}
	zero16 := strings.Repeat("0.", 16)
	for _, good := range []string{"a.", "b.a.", "0.b.a."} {
		if _, ok, isENT, _ := pairedPfx6.Synthesize(mustName(t, good+zero16+rev6.String()), TypePTR); !ok || !isENT {
			t.Errorf("pairedPfx6 expected ENT for %s", good)
		}
	}
	for _, bad := range []string{"9.", "c.a.", "1.b.a."} {
		if _, ok, isENT, _ := pairedPfx6.Synthesize(mustName(t, bad+zero16+rev6.String()), TypePTR); ok || isENT {
			t.Errorf("pairedPfx6 unexpectedly matched %s (ok=%v isENT=%v)", bad, ok, isENT)
		}
	}

	// Regression #8: $TTL 0 preservation, inline comments in ParseGenerateDirective, and ${0,,x} empty width.
	specInline, err := ParseGenerateDirective(`$GENERATE 1-5 h-${0,,x} IN TXT "a;b" ; inline comment`, fwd, 0)
	if err != nil {
		t.Fatalf("ParseGenerateDirective inline/empty-width: %v", err)
	}
	if specInline.TTL != 0 || !specInline.ExplicitTTL || specInline.RHS != `"a;b"` {
		t.Fatalf("specInline = %+v", specInline)
	}
	rInline, err := CompileGenerateRule(fwd, specInline)
	if err != nil || rInline.TTL() != 0 {
		t.Fatalf("rInline: ttl=%d err=%v", rInline.TTL(), err)
	}
	if rr, ok, _, _ := rInline.Synthesize(mustName(t, "h-5.clients.example.com."), TypeTXT); !ok || rrTargetText(t, rr) != `"a;b"` {
		t.Fatalf("rInline synthesis failed: ok=%v rr=%v", ok, rr)
	}
	zeroTTLZone := "$TTL 0\n$GENERATE 1-3 h-$ IN A 192.0.2.$ ; disabled ; maint window\n"
	impZero, err := ImportZone(fwd, []byte(zeroTTLZone), FormatBIND)
	if err != nil {
		t.Fatalf("ImportZone $TTL 0: %v", err)
	}
	if len(impZero.GenerateRules) != 1 {
		t.Fatalf("expected 1 rule, got %d", len(impZero.GenerateRules))
	}
	// Regression #8 + #11: TTL == 0 preserved AND Disabled/Comment populated!
	gr := impZero.GenerateRules[0]
	if gr.Spec.TTL != 0 || !gr.Spec.ExplicitTTL || !gr.Disabled || gr.Comment != "maint window" {
		t.Fatalf("imported rule = %+v", gr)
	}

	// Regression #10: FormatGenerateDirective escapes literal '$' in CIDR template as '$$'.
	dollarCIDR := FormatGenerateDirective(GenerateRuleSpec{
		Mode: GenerateModeCIDR, CIDR: "192.0.2.0/24", TTL: 300, Type: TypePTR, Template: "host-$-{oct4}.clients.example.com.",
	})
	if !strings.Contains(dollarCIDR, "$GENERATE 0-255 $ 300 IN PTR host-$$-$.clients.example.com.") {
		t.Fatalf("FormatGenerateDirective did not escape literal $: %q", dollarCIDR)
	}
}

func TestGenerateBIND9NibbleWidthParity(t *testing.T) {
	// 1. Even-width trailing dot concatenated directly with a literal label: "${0,8,n}v6dot".
	// Verified against BIND 9.20.30 (named-checkzone -D): iter=0x10 -> "0.1.0.0.v6dot".
	zone := mustName(t, "example.com.")
	evenRule, err := CompileGenerateRule(zone, GenerateRuleSpec{
		Mode:  GenerateModeRange,
		Start: 0x10,
		Stop:  0x20,
		LHS:   "${0,8,n}v6dot",
		TTL:   3600,
		Type:  TypePTR,
		RHS:   "host-${0,4,x}.example.com.",
	})
	if err != nil {
		t.Fatalf("CompileGenerateRule ${0,8,n}v6dot: %v", err)
	}
	rr, ok, isENT, err := evenRule.Synthesize(mustName(t, "0.1.0.0.v6dot.example.com."), TypePTR)
	if err != nil || !ok || isENT || rrTargetText(t, rr) != "host-0010.example.com." {
		t.Fatalf("${0,8,n}v6dot leaf failed: ok=%v isENT=%v err=%v", ok, isENT, err)
	}
	// ENT checks for "${0,8,n}v6dot" (16..32):
	for _, ent := range []string{"v6dot.example.com.", "0.v6dot.example.com.", "0.0.v6dot.example.com.", "1.0.0.v6dot.example.com.", "2.0.0.v6dot.example.com."} {
		if _, ok, isENT, err := evenRule.Synthesize(mustName(t, ent), TypePTR); err != nil || !ok || !isENT {
			t.Errorf("${0,8,n}v6dot ENT %s: ok=%v isENT=%v err=%v", ent, ok, isENT, err)
		}
	}
	for _, nx := range []string{"3.0.0.v6dot.example.com.", "f.v6dot.example.com.", "1.2.0.0.v6dot.example.com."} {
		if _, ok, isENT, _ := evenRule.Synthesize(mustName(t, nx), TypePTR); ok || isENT {
			t.Errorf("${0,8,n}v6dot NX %s unexpectedly matched (ok=%v isENT=%v)", nx, ok, isENT)
		}
	}

	// 2. Real BIND 9 IPv6 /112 reverse zone using "${0,7,n}" (4 nibbles = 7 chars) + linked_pair AAAA!
	rev112 := mustName(t, "0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.")
	fwdV6 := mustName(t, "v6.example.com.")
	spec112, err := ParseGenerateDirective("$GENERATE 0-65535 ${0,7,n} 3600 IN PTR host-${0,4,x}.v6.example.com.", rev112, 3600)
	if err != nil {
		t.Fatalf("ParseGenerateDirective IPv6 /112: %v", err)
	}
	spec112.LinkedPair = true
	spec112.LinkedZone = fwdV6
	rule112, err := CompileGenerateRule(rev112, spec112)
	if err != nil {
		t.Fatalf("CompileGenerateRule IPv6 /112: %v", err)
	}
	paired112, err := rule112.CompilePairedRule(fwdV6)
	if err != nil {
		t.Fatalf("CompilePairedRule IPv6 /112: %v", err)
	}
	for _, tc := range []struct {
		revNib string
		host   string
		ip     string
	}{
		{"0.0.0.0", "host-0000.v6.example.com.", "2001:db8::"},
		{"0.1.0.0", "host-0010.v6.example.com.", "2001:db8::10"},
		{"b.a.2.1", "host-12ab.v6.example.com.", "2001:db8::12ab"},
		{"f.f.f.f", "host-ffff.v6.example.com.", "2001:db8::ffff"},
	} {
		rrPTR, ok, isENT, err := rule112.Synthesize(mustName(t, tc.revNib+"."+rev112.String()), TypePTR)
		if err != nil || !ok || isENT || rrTargetText(t, rrPTR) != tc.host {
			t.Errorf("IPv6 /112 PTR %s: got (%v, %v, %v), want %s", tc.revNib, ok, isENT, err, tc.host)
		}
		rrAAAA, ok, isENT, err := paired112.Synthesize(mustName(t, tc.host), TypeAAAA)
		if err != nil || !ok || isENT || rrTargetText(t, rrAAAA) != tc.ip {
			t.Errorf("IPv6 /112 paired AAAA %s: got (%v, %v, %v), want %s", tc.host, ok, isENT, err, tc.ip)
		}
	}
	// ENT checks for IPv6 /112 (including leading zeros forced by width=7).
	for _, ent := range []string{"0.", "0.0.", "1.0.0.", "2.1."} {
		if _, ok, isENT, err := rule112.Synthesize(mustName(t, ent+rev112.String()), TypePTR); err != nil || !ok || !isENT {
			t.Errorf("IPv6 /112 ENT %s: ok=%v isENT=%v err=%v", ent, ok, isENT, err)
		}
	}
	// Unpadded "0.1.<rev112>" is an ENT (matching 0x1000..0x10ff? Wait: "0.1" RTL is ["1","0"] -> 0x1000..0x10ff!),
	// while a 5-label query "0.0.1.0.0.<rev112>" must be NXDOMAIN.
	if _, ok, isENT, _ := rule112.Synthesize(mustName(t, "0.0.1.0.0."+rev112.String()), TypePTR); ok || isENT {
		t.Fatal("5-nibble query under ${0,7,n} unexpectedly matched")
	}

	// 3. Even-width "${0,8,n}" supplying the dot directly before an absolute zone name + linked_pair!
	absEvenRule, err := CompileGenerateRule(rev112, GenerateRuleSpec{
		Mode:       GenerateModeRange,
		Start:      0x10,
		Stop:       0x20,
		LHS:        "${0,8,n}" + rev112.String(),
		TTL:        3600,
		Type:       TypePTR,
		RHS:        "abs-${0,4,x}.v6.example.com.",
		LinkedPair: true,
	})
	if err != nil {
		t.Fatalf("CompileGenerateRule ${0,8,n}<zone>: %v", err)
	}
	if rr, ok, isENT, err := absEvenRule.Synthesize(mustName(t, "0.1.0.0."+rev112.String()), TypePTR); err != nil || !ok || isENT || rrTargetText(t, rr) != "abs-0010.v6.example.com." {
		t.Fatalf("${0,8,n}<zone> PTR failed: ok=%v isENT=%v err=%v", ok, isENT, err)
	}
	pairedAbs, err := absEvenRule.CompilePairedRule(fwdV6)
	if err != nil {
		t.Fatalf("CompilePairedRule ${0,8,n}<zone>: %v", err)
	}
	if rr, ok, isENT, err := pairedAbs.Synthesize(mustName(t, "abs-0010.v6.example.com."), TypeAAAA); err != nil || !ok || isENT || rrTargetText(t, rr) != "2001:db8::10" {
		t.Fatalf("${0,8,n}<zone> paired AAAA failed: ok=%v isENT=%v err=%v", ok, isENT, err)
	}

	// 4. Width=5 ("0.1.0" = 3 nibbles) O(1) synthesis and ENT check.
	w5Rule, err := CompileGenerateRule(zone, GenerateRuleSpec{
		Mode:  GenerateModeRange,
		Start: 0x10,
		Stop:  0x15,
		LHS:   "${0,5,n}",
		TTL:   300,
		Type:  TypeTXT,
		RHS:   `"n=${0,5,N}"`,
	})
	if err != nil {
		t.Fatalf("CompileGenerateRule ${0,5,n}: %v", err)
	}
	if rr, ok, isENT, err := w5Rule.Synthesize(mustName(t, "0.1.0.example.com."), TypeTXT); err != nil || !ok || isENT || rrTargetText(t, rr) != `"n=0.1.0"` {
		t.Fatalf("${0,5,n} synthesis failed: ok=%v isENT=%v err=%v", ok, isENT, err)
	}
	if _, ok, isENT, _ := w5Rule.Synthesize(mustName(t, "0.example.com."), TypeTXT); !ok || !isENT {
		t.Fatal("${0,5,n} ENT 0.example.com. failed")
	}
	if _, ok, isENT, _ := w5Rule.Synthesize(mustName(t, "1.0.example.com."), TypeTXT); !ok || !isENT {
		t.Fatal("${0,5,n} ENT 1.0.example.com. failed")
	}
	if _, ok, isENT, _ := w5Rule.Synthesize(mustName(t, "2.0.example.com."), TypeTXT); ok || isENT {
		t.Fatal("${0,5,n} out-of-range 2.0.example.com. unexpectedly matched")
	}
}

func FuzzParseAndSynthesizeGenerate(f *testing.F) {
	f.Add("$GENERATE 1-254 $ 3600 IN PTR host-$.clients.example.com.", "0.2.192.in-addr.arpa.", "42.0.2.192.in-addr.arpa.", uint16(TypePTR))
	f.Add("$GENERATE 1-254 host-$ 300 IN A 192.0.2.$", "clients.example.com.", "host-42.clients.example.com.", uint16(TypeA))
	f.Add("$GENERATE 0-65535/2 ${0,7,n} 3600 IN PTR v6-${0,4,x}.example.com.", "8.b.d.0.1.0.0.2.ip6.arpa.", "a.2.1.0.8.b.d.0.1.0.0.2.ip6.arpa.", uint16(TypePTR))
	f.Add("$GENERATE 16-32 ${0,8,n}v6dot 3600 IN PTR host-${0,4,x}.example.com.", "example.com.", "0.1.0.0.v6dot.example.com.", uint16(TypePTR))
	f.Add("$GENERATE 1-10 node-$$-${-1,3,o} 60 IN TXT \"val=$$-${0,2,X}\"", "example.com.", `node-\$-005.example.com.`, uint16(TypeTXT))
	f.Add("$GENERATE 1-50 a.b-$.sub 300 CNAME target-$.example.com.", "example.com.", "b-10.sub.example.com.", uint16(TypeCNAME))

	f.Fuzz(func(t *testing.T, directive, zoneStr, qnameStr string, qtypeRaw uint16) {
		zone, err := ParseName(zoneStr)
		if err != nil {
			return
		}
		qname, err := ParseName(qnameStr)
		if err != nil {
			return
		}
		spec, err := ParseGenerateDirective(directive, zone, 3600)
		if err != nil {
			return
		}
		rule, err := CompileGenerateRule(zone, spec)
		if err != nil {
			return
		}
		// Synthesize must never panic and any synthesized RRset must be valid and inside zone.
		rr, matched, isENT, err := rule.Synthesize(qname, Type(qtypeRaw))
		if err == nil && matched && !isENT && rr.Type != 0 {
			if !rr.Name.IsSubdomainOf(zone) {
				t.Fatalf("synthesized owner %s outside zone %s", rr.Name, zone)
			}
			for rec := range rr.Records() {
				if err := ValidateData(rec.Type, rec.Data); err != nil {
					t.Fatalf("synthesized invalid RDATA for %s %s: %v", rec.Name, rec.Type, err)
				}
			}
		}
		// Sample, FormatGenerateDirective, and ImportZone must never panic.
		_, _, _ = rule.Sample(2, 2)
		formatted := FormatGenerateDirective(rule.Spec())
		_, _ = ImportZone(zone, []byte(formatted), FormatBIND)
	})
}
