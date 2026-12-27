package auth

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestGranularRuleParsingAndMatching(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		raw      string
		wantPat  string
		wantBase string
		wantWild bool
		wantErr  bool
	}{
		{"home.example.com", "home.example.com", "home.example.com.", false, false},
		{"HOME.EXAMPLE.COM.", "home.example.com", "home.example.com.", false, false},
		{"*.dyn.example.com", "*.dyn.example.com", "dyn.example.com.", true, false},
		{"*.DYN.EXAMPLE.COM.", "*.dyn.example.com", "dyn.example.com.", true, false},
		{"", "", "", false, true},
		{" ", "", "", false, true},
		{" home.example.com", "", "", false, true},
		{"home.example.com ", "", "", false, true},
		{".", "", "", false, true},
		{"*", "", "", false, true},
		{"*.", "", "", false, true},
		{"*foo.example.com", "", "", false, true},
		{"*.*.example.com", "", "", false, true},
		{"a.*.example.com", "", "", false, true},
		{"a..example.com", "", "", false, true},
		{strings.Repeat("a", maxRulePatternLen+1), "", "", false, true},
	} {
		canon, base, wild, err := ParseRulePattern(tc.raw)
		if tc.wantErr {
			if !errors.Is(err, ErrRulePattern) {
				t.Errorf("ParseRulePattern(%q) err = %v, want ErrRulePattern", tc.raw, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseRulePattern(%q) unexpected err: %v", tc.raw, err)
			continue
		}
		if canon != tc.wantPat || base.String() != tc.wantBase || wild != tc.wantWild {
			t.Errorf("ParseRulePattern(%q) = (%q, %q, %v), want (%q, %q, %v)",
				tc.raw, canon, base.String(), wild, tc.wantPat, tc.wantBase, tc.wantWild)
		}
	}

	for _, typ := range []dns.Type{dns.TypeA, dns.TypeAAAA, dns.TypeTXT, dns.TypeCNAME, dns.TypeMX, dns.TypeHTTPS, dns.Type(65280)} {
		if !ValidRuleType(typ) {
			t.Errorf("ValidRuleType(%s) = false, want true", typ)
		}
	}
	for _, typ := range []dns.Type{0, dns.TypeOPT, dns.TypeANY, dns.TypeAXFR, dns.TypeIXFR, dns.TypeTSIG, dns.Type(128), dns.Type(255)} {
		if ValidRuleType(typ) {
			t.Errorf("ValidRuleType(%d) = true, want false", typ)
		}
	}

	rules := []Rule{
		{Pattern: "home.a.example", Types: []dns.Type{dns.TypeA, dns.TypeAAAA}},
		{Pattern: "*.dyn.a.example", Types: []dns.Type{dns.TypeA}},
		{Pattern: "empty.a.example", Types: nil}, // fail-closed
		{Pattern: "", Types: []dns.Type{dns.TypeA}},
	}
	for _, tc := range []struct {
		name string
		typ  dns.Type
		want bool
	}{
		{"home.a.example.", dns.TypeA, true},
		{"HOME.A.EXAMPLE.", dns.TypeAAAA, true},
		{"home.a.example.", dns.TypeTXT, false},
		{"sub.home.a.example.", dns.TypeA, false},
		{"box.dyn.a.example.", dns.TypeA, true},
		{"deep.box.dyn.a.example.", dns.TypeA, true},
		{"dyn.a.example.", dns.TypeA, false},
		{"baddyn.a.example.", dns.TypeA, false},
		// Escaped dot inside a single label is a sibling under a.example., NOT a subdomain of dyn.a.example.
		{`evil\.dyn.a.example.`, dns.TypeA, false},
		{`a.evil\.dyn.a.example.`, dns.TypeA, false},
		{"box.dyn.a.example.", dns.TypeAAAA, false},
		{"empty.a.example.", dns.TypeA, false},
		{"home.a.example.", 0, false},
		{"home.a.example.", dns.TypeANY, false},
		{".", dns.TypeA, false},
	} {
		if got := matchesAnyRule(rules, mustName(tc.name), tc.typ); got != tc.want {
			t.Errorf("matchesAnyRule(%q, %s) = %v, want %v", tc.name, tc.typ, got, tc.want)
		}
	}
}

func TestGranularTokenScopeAndFailClosed(t *testing.T) {
	x := newTester(t)
	x.addZone(zoneA, zoneB)
	x.addAccount("admin", true)
	x.addAccount("ed", false)
	x.permit("ed", zoneA, Editor)
	ctx := t.Context()

	adminSess := x.caller(x.login("admin"))
	edSess := x.caller(x.login("ed"))

	// Create editor token with granular rules (including duplicate types deduplicated & uppercase normalized).
	tok, val, err := x.CreateToken(ctx, edSess, NewToken{
		Name: "ddns",
		Scope: Scope{
			Role:  Editor,
			Zones: []dns.Name{zoneA},
			Rules: []Rule{
				{Pattern: "HOME.A.EXAMPLE.", Types: []dns.Type{dns.TypeA, dns.TypeA, dns.TypeAAAA}},
				{Pattern: "*.dyn.a.example.", Types: []dns.Type{dns.TypeA}},
			},
		},
	})
	if err != nil {
		t.Fatalf("CreateToken with rules: %v", err)
	}
	if len(tok.Scope.Rules) != 2 || tok.Scope.Rules[0].Pattern != "home.a.example" || len(tok.Scope.Rules[0].Types) != 2 {
		t.Fatalf("unexpected normalized token rules: %+v", tok.Scope.Rules)
	}

	// Authenticate and verify Identity.HasRules and granular Check enforcement.
	caller, err := x.Token(ctx, val, store.SourceAPI)
	if err != nil {
		t.Fatalf("Token auth: %v", err)
	}
	ident, err := caller.Identity(ctx)
	if err != nil || !ident.HasRules || ident.ACMEOnly {
		t.Fatalf("Identity = %+v (err=%v), want HasRules=true ACMEOnly=false", ident, err)
	}

	// Allowed actions.
	for _, req := range []Request{
		{Action: SeeZone, Zone: zoneA},
		{Action: ReadRecords, Zone: zoneA, Name: mustName("home.a.example."), Type: dns.TypeA},
		{Action: EditRecords, Zone: zoneA, Name: mustName("home.a.example."), Type: dns.TypeAAAA},
		{Action: EditRecords, Zone: zoneA, Name: mustName("box.dyn.a.example."), Type: dns.TypeA},
	} {
		if err := caller.Check(ctx, req); err != nil {
			t.Errorf("expected allowed %+v, got %v", req, err)
		}
	}

	// Forbidden actions (wrong name, wrong type, whole-zone t==0, management actions).
	for _, req := range []Request{
		{Action: ReadRecords, Zone: zoneA, Name: mustName("home.a.example."), Type: dns.TypeTXT},
		{Action: EditRecords, Zone: zoneA, Name: mustName("other.a.example."), Type: dns.TypeA},
		{Action: EditRecords, Zone: zoneA, Name: mustName("dyn.a.example."), Type: dns.TypeA},
		{Action: ReadRecords, Zone: zoneA},
		{Action: EditRecords, Zone: zoneA},
		{Action: ManageZone, Zone: zoneA},
		{Action: CreateZone, Zone: zoneA},
		{Action: ManageServer},
		{Action: ManageAccounts},
	} {
		wantError(t, caller.Check(ctx, req), ErrForbidden)
	}
	wantError(t, caller.Check(ctx, Request{Action: ReadRecords, Zone: zoneB, Name: mustName("home.b.example."), Type: dns.TypeA}), ErrNotFound)

	// Admin token with AllZones + Rules still cannot ManageServer, CreateZone, or ManageZone.
	_, admRuleVal, err := x.CreateToken(ctx, adminSess, NewToken{
		Name: "adm-rules",
		Scope: Scope{
			Role:     Administrator,
			AllZones: true,
			Rules:    []Rule{{Pattern: "home.a.example", Types: []dns.Type{dns.TypeA}}},
		},
	})
	if err != nil {
		t.Fatalf("CreateToken admin with rules: %v", err)
	}
	admRuleCaller := must[*Caller](t)(x.Token(ctx, admRuleVal, store.SourceAPI))
	for _, req := range []Request{
		{Action: ManageServer},
		{Action: CreateZone, Zone: zoneA},
		{Action: ManageZone, Zone: zoneA},
		{Action: EditRecords, Zone: zoneA},
	} {
		wantError(t, admRuleCaller.Check(ctx, req), ErrForbidden)
	}

	// Standard token without rules omits "rules" from stored JSON (backwards compatibility).
	stdTok, _, err := x.CreateToken(ctx, edSess, NewToken{
		Name:  "std",
		Scope: Scope{Role: Editor, Zones: []dns.Name{zoneA}},
	})
	if err != nil {
		t.Fatalf("CreateToken std: %v", err)
	}
	item := must[store.Item](t)(x.store.Item(ctx, tokenKey("ed", stdTok.ID)))
	if strings.Contains(string(item.Value.Data), `"rules"`) {
		t.Fatalf("standard token unexpectedly persisted rules field: %s", item.Value.Data)
	}

	// Validation failures in CreateToken / checkScopeRules.
	tooMany := make([]Rule, MaxRules+1)
	for i := range tooMany {
		tooMany[i] = Rule{Pattern: "home.a.example", Types: []dns.Type{dns.TypeA}}
	}
	tooManyTypes := make([]dns.Type, MaxRuleTypes+1)
	for i := range tooManyTypes {
		tooManyTypes[i] = dns.Type(i + 1)
	}
	for _, tc := range []struct {
		name  string
		scope Scope
		want  error
	}{
		{"acme+rules", Scope{Role: Editor, Zones: []dns.Name{zoneA}, ACMEOnly: true, Rules: []Rule{{Pattern: "home.a.example", Types: []dns.Type{dns.TypeA}}}}, ErrRulesWithACME},
		{"too many rules", Scope{Role: Editor, Zones: []dns.Name{zoneA}, Rules: tooMany}, ErrTooManyRules},
		{"bad pattern", Scope{Role: Editor, Zones: []dns.Name{zoneA}, Rules: []Rule{{Pattern: "*bad.a.example", Types: []dns.Type{dns.TypeA}}}}, ErrRulePattern},
		{"empty types", Scope{Role: Editor, Zones: []dns.Name{zoneA}, Rules: []Rule{{Pattern: "home.a.example", Types: nil}}}, ErrRuleTypes},
		{"too many types", Scope{Role: Editor, Zones: []dns.Name{zoneA}, Rules: []Rule{{Pattern: "home.a.example", Types: tooManyTypes}}}, ErrRuleTypes},
		{"meta type", Scope{Role: Editor, Zones: []dns.Name{zoneA}, Rules: []Rule{{Pattern: "home.a.example", Types: []dns.Type{dns.TypeANY}}}}, ErrRuleTypes},
		{"outside zone", Scope{Role: Editor, Zones: []dns.Name{zoneA}, Rules: []Rule{{Pattern: "home.b.example", Types: []dns.Type{dns.TypeA}}}}, ErrRuleZone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := x.CreateToken(ctx, edSess, NewToken{Name: "bad-" + tc.name, Scope: tc.scope})
			wantError(t, err, tc.want)
		})
	}

	// Corrupted/invalid persisted rules in SQLite MUST fail closed on Token().
	for i, badJSON := range []string{
		`{"name":"c1","role":"editor","all_zones":true,"zones":[],"acme_only":true,"acme_name":"","rules":[{"pattern":"home.a.example","types":["A"]}]}`,
		`{"name":"c2","role":"editor","all_zones":true,"zones":[],"acme_only":false,"acme_name":"","rules":[{"pattern":"home.a.example","types":[]}]}`,
		`{"name":"c3","role":"editor","all_zones":true,"zones":[],"acme_only":false,"acme_name":"","rules":[{"pattern":"*bad.a.example","types":["A"]}]}`,
		`{"name":"c4","role":"editor","all_zones":true,"zones":[],"acme_only":false,"acme_name":"","rules":[{"pattern":"home.a.example","types":["ANY"]}]}`,
		`{"name":"c5","role":"editor","all_zones":true,"zones":[],"acme_only":false,"acme_name":"","rules":[{"pattern":"home.a.example","types":["NOTATYPE"]}]}`,
	} {
		id, value := newTokenValue()
		digest := digestOf(value)
		must[store.Result](t)(x.store.Commit(ctx, x.Operator().Edit(store.EditItem{
			Key:     tokenKey("admin", id),
			Value:   store.Value{Data: json.RawMessage(badJSON)},
			Private: digest[:],
		})))
		if _, err := x.Token(ctx, value, store.SourceAPI); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("corrupt token %d: got %v, want ErrUnauthenticated", i, err)
		}
	}
}
