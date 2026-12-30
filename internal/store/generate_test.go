package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
)

func TestGenerateRuleKeyProtocolVersionAndClocks(t *testing.T) {
	ctx := t.Context()
	z := name("0.2.192.in-addr.arpa.")

	k := GenerateRuleKey(name("0.2.192.IN-ADDR.ARPA."), "internal", "rule-1")
	if k.Kind != KindGenerateRule || k.Zone != z || k.View != "internal" || k.ID != "rule-1" {
		t.Fatalf("GenerateRuleKey = %+v", k)
	}
	if !strings.Contains(k.String(), "generate-rule") || !strings.Contains(k.String(), "rule-1") {
		t.Fatalf("Key.String() = %q", k.String())
	}
	if owners := k.owners(); len(owners) != 1 || owners[0] != ZoneViewKey(z, "internal") {
		t.Fatalf("GenerateRuleKey.owners() = %+v", owners)
	}
	if v := KindMinProtocolVersion(KindGenerateRule); v != 4 {
		t.Fatalf("KindMinProtocolVersion(KindGenerateRule) = %d, want 4", v)
	}
	if v := BatchMinProtocolVersion(Batch{Changes: []Change{{Key: k}}}); v != 4 {
		t.Fatalf("BatchMinProtocolVersion(v4) = %d, want 4", v)
	}
	if v := BatchMinProtocolVersion(Batch{Changes: []Change{
		{Key: Key{Kind: KindPermission}},
		{Key: TenantKey("acme")},
		{Key: k},
	}}); v != 4 {
		t.Fatalf("BatchMinProtocolVersion(mixed v2+v3+v4) = %d, want 4", v)
	}

	// Key.check() error cases.
	badKeys := []struct {
		name    string
		key     Key
		wantErr error
	}{
		{"empty-id", Key{Kind: KindGenerateRule, Zone: z}, ErrText},
		{"bad-id", Key{Kind: KindGenerateRule, Zone: z, ID: "bad/id"}, ErrText},
		{"bad-view", Key{Kind: KindGenerateRule, Zone: z, View: "default", ID: "r1"}, ErrText},
		{"with-account", Key{Kind: KindGenerateRule, Zone: z, Account: "alice", ID: "r1"}, ErrKeyFields},
		{"with-type", Key{Kind: KindGenerateRule, Zone: z, Type: dns.TypePTR, ID: "r1"}, ErrKeyFields},
		{"with-name", Key{Kind: KindGenerateRule, Zone: z, Name: name("a.0.2.192.in-addr.arpa."), ID: "r1"}, ErrKeyFields},
	}
	for _, tc := range badKeys {
		if _, err := tc.key.check(); !errors.Is(err, tc.wantErr) {
			t.Errorf("%s: check() err = %v, want %v", tc.name, err, tc.wantErr)
		}
	}

	// D-0034 forward compatibility: unknown fields in KindGenerateRule JSON are preserved across edits.
	s := openTestStore(t)
	createTestPrimaryZone(t, s, "0.2.192.in-addr.arpa.")
	rawWithFuture := json.RawMessage(`{"mode":"range","start":1,"stop":10,"lhs":"$","ttl":600,"type":"PTR","rhs":"host-$.example.com.","future_flag":true}`)
	rk := GenerateRuleKey(z, "", "r-future")
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: rk, Value: Value{Data: rawWithFuture}}},
	}); err != nil {
		t.Fatalf("Commit with future field: %v", err)
	}
	gotItem, err := s.Item(ctx, rk)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gotItem.Value.Data), `"future_flag":true`) {
		t.Fatalf("unknown field lost on edit: %s", gotItem.Value.Data)
	}

	// Reject Private bytes and invalid JSON on KindGenerateRule.
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: GenerateRuleKey(z, "", "r-priv"), Value: Value{Data: rawWithFuture}, Private: Private("nope")}},
	}); !errors.Is(err, ErrPrivate) {
		t.Fatalf("Commit KindGenerateRule with Private err = %v, want ErrPrivate", err)
	}
	for _, bad := range []string{`[]`, `"x"`, `{bad`} {
		if _, err := s.Commit(ctx, Edit{
			Author: "admin", Source: SourceAPI,
			Items: []EditItem{{Key: GenerateRuleKey(z, "", "r-bad"), Value: Value{Data: json.RawMessage(bad)}}},
		}); !errors.Is(err, ErrData) {
			t.Fatalf("Commit KindGenerateRule(%q) err = %v, want ErrData", bad, err)
		}
	}

	// ProtocolClocks(3) and ProtocolClocks(2) MUST NOT advance on pure v4 KindGenerateRule writes,
	// while ProtocolClocks(4) advances and ExportSnapshotForProtocolWithClocks(3) omits KindGenerateRule.
	self := s.ServerID()
	tRes, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: TenantKey("acme"), Value: Value{Data: json.RawMessage(`{"name":"Acme"}`)}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	cV3Before, err := s.ProtocolClocks(ctx, 3)
	if err != nil {
		t.Fatal(err)
	}
	if cV3Before[self] != tRes.Version {
		t.Fatalf("ProtocolClocks(3)[self] = %v, want %v", cV3Before[self], tRes.Version)
	}

	_, genRes, err := s.CreateGenerateRule(ctx, z, "", GenerateRule{
		ID: "r-clock", Mode: "range", Start: 1, Stop: 20, LHS: "$", TTL: 300, Type: "PTR", RHS: "c-$.example.com.",
	}, GenerateWriteMeta{Author: "admin", Source: SourceAPI})
	if err != nil {
		t.Fatal(err)
	}
	cV3After, err := s.ProtocolClocks(ctx, 3)
	if err != nil {
		t.Fatal(err)
	}
	if cV3After[self] != tRes.Version {
		t.Fatalf("pure v4 KindGenerateRule advanced ProtocolClocks(3): got %v, want %v", cV3After[self], tRes.Version)
	}
	cV4After, err := s.ProtocolClocks(ctx, 4)
	if err != nil {
		t.Fatal(err)
	}
	if cV4After[self] != genRes.Version {
		t.Fatalf("ProtocolClocks(4)[self] = %v, want %v", cV4After[self], genRes.Version)
	}

	var sawGenInV3 bool
	snapRes, err := s.ExportSnapshotForProtocolWithClocks(ctx, 3, func(ch SnapshotChunk) error {
		for _, it := range ch.Items {
			if it.Key.Kind == KindGenerateRule {
				sawGenInV3 = true
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !snapRes.Omitted || sawGenInV3 {
		t.Fatalf("ExportSnapshotForProtocolWithClocks(3): omitted=%v sawGen=%v, want true/false", snapRes.Omitted, sawGenInV3)
	}
	if snapRes.Clocks[self] != tRes.Version {
		t.Fatalf("snapshot Clocks(3)[self] = %v, want %v", snapRes.Clocks[self], tRes.Version)
	}
}

func TestGenerateRuleCRUDLimitsViewsAndImport(t *testing.T) {
	ctx := t.Context()
	s := openTestStore(t)
	meta := GenerateWriteMeta{Author: "admin", Source: SourceAPI}

	rev := createTestPrimaryZone(t, s, "2.0.192.in-addr.arpa.")
	sec := name("sec.example.")
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{
			Key:   ZoneKey(sec),
			Value: Value{Data: json.RawMessage(`{"kind":"secondary","transfer":{"primaries":[{"address":"192.0.2.53"}]}}`)},
		}},
	}); err != nil {
		t.Fatal(err)
	}

	// Non-primary and missing zones/views are refused.
	if _, _, err := s.CreateGenerateRule(ctx, name("missing.example."), "", GenerateRule{
		Mode: "range", Start: 1, Stop: 5, LHS: "h-$", Type: "A", RHS: "192.0.2.$",
	}, meta); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing zone err = %v, want ErrNotFound", err)
	}
	if _, _, err := s.CreateGenerateRule(ctx, sec, "", GenerateRule{
		Mode: "range", Start: 1, Stop: 5, LHS: "h-$", Type: "A", RHS: "192.0.2.$",
	}, meta); !errors.Is(err, ErrZoneReadOnly) {
		t.Fatalf("secondary zone err = %v, want ErrZoneReadOnly", err)
	}
	if _, err := s.ListGenerateRules(ctx, name("missing.example."), ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ListGenerateRules missing zone err = %v, want ErrNotFound", err)
	}
	if list, err := s.ListGenerateRules(ctx, sec, ""); err != nil || len(list) != 0 {
		t.Fatalf("ListGenerateRules secondary = (%v, %v), want empty nil", list, err)
	}

	// Create rule with auto-generated UUID, default SuppressPairedOverride=true, and SOA serial bump.
	serBefore := s.ZoneSerial(rev)
	v1, res1, err := s.CreateGenerateRule(ctx, rev, "", GenerateRule{
		Priority: 20,
		Comment:  "ISP range",
		Mode:     "range",
		Start:    1, Stop: 100, Step: 1,
		LHS:  "$",
		TTL:  600,
		Type: "PTR",
		RHS:  "dyn-$.isp.example.",
	}, meta)
	if err != nil {
		t.Fatalf("CreateGenerateRule: %v", err)
	}
	if v1.Rule.ID == "" || len(v1.Rule.ID) != 36 {
		t.Fatalf("expected UUID v4 ID, got %q", v1.Rule.ID)
	}
	if !v1.Rule.EffectiveSuppressPairedOverride() || v1.Rule.OverrideMode != dns.GenerateOverrideRRType {
		t.Fatalf("unexpected defaults: %+v", v1.Rule)
	}
	if v1.Status != GenerateStatusActive || v1.RangeCount != 100 || !v1.RangeExact {
		t.Fatalf("unexpected view metadata: %+v", v1)
	}
	if serAfter := s.ZoneSerial(rev); !dns.SerialGreater(serAfter, serBefore) {
		t.Fatalf("CreateGenerateRule did not advance SOA serial: %d -> %d", serBefore, serAfter)
	}

	// Create second rule with lower priority (10) -> must appear FIRST in ListGenerateRules and LookupGenerate.
	v2, _, err := s.CreateGenerateRule(ctx, rev, "", GenerateRule{
		ID:       "first-rule",
		Priority: 10,
		Mode:     "cidr",
		CIDR:     "192.0.2.0/24",
		TTL:      900,
		Type:     "PTR",
		Template: "cidr-{ip-dash}.isp.example.",
	}, meta)
	if err != nil {
		t.Fatalf("CreateGenerateRule CIDR: %v", err)
	}
	list, err := s.ListGenerateRules(ctx, rev, "")
	if err != nil || len(list) != 2 {
		t.Fatalf("ListGenerateRules = (%d, %v), want 2", len(list), err)
	}
	if list[0].Rule.ID != "first-rule" || list[1].Rule.ID != v1.Rule.ID {
		t.Fatalf("ListGenerateRules order = [%s, %s], want [first-rule, %s]", list[0].Rule.ID, list[1].Rule.ID, v1.Rule.ID)
	}
	set := s.ServedSnapshot().LookupGenerate(rev, "")
	if set == nil || set.Len() != 2 || set.OwnCount() != 2 || set.PairedCount() != 0 {
		t.Fatalf("LookupGenerate = %+v", set)
	}
	if set.Rules[0].ID != "first-rule" || set.Rules[1].ID != v1.Rule.ID {
		t.Fatalf("LookupGenerate order = [%s, %s]", set.Rules[0].ID, set.Rules[1].ID)
	}

	// UpdateGenerateRule respects If-Match (*ConflictError on mismatch) and updates snapshot.
	var ce *ConflictError
	if _, _, err := s.UpdateGenerateRule(ctx, rev, "", v1.Rule.ID, GenerateRule{
		Priority: 5, Mode: "range", Start: 1, Stop: 50, LHS: "$", TTL: 300, Type: "PTR", RHS: "upd-$.isp.example.",
	}, Version{}, meta); !errors.As(err, &ce) {
		t.Fatalf("UpdateGenerateRule stale If-Match err = %v, want *ConflictError", err)
	}
	v1Upd, resUpd, err := s.UpdateGenerateRule(ctx, rev, "", v1.Rule.ID, GenerateRule{
		Priority: 5, Mode: "range", Start: 1, Stop: 50, LHS: "$", TTL: 300, Type: "PTR", RHS: "upd-$.isp.example.",
		SuppressPairedOverride: BoolPtr(false), OverrideMode: "owner", ExpandInXFR: true,
	}, res1.Version, meta)
	if err != nil {
		t.Fatalf("UpdateGenerateRule: %v", err)
	}
	if v1Upd.Rule.EffectiveSuppressPairedOverride() || v1Upd.Rule.OverrideMode != "owner" || !v1Upd.Rule.ExpandInXFR {
		t.Fatalf("updated flags not preserved: %+v", v1Upd.Rule)
	}
	setAfterUpd := s.ServedSnapshot().LookupGenerate(rev, "")
	if setAfterUpd.Rules[0].ID != v1.Rule.ID || setAfterUpd.Rules[1].ID != v2.Rule.ID {
		t.Fatalf("order after priority update = [%s, %s]", setAfterUpd.Rules[0].ID, setAfterUpd.Rules[1].ID)
	}

	// DeleteGenerateRule enforces optional IfMatch and removes rule from snapshot.
	if _, err := s.DeleteGenerateRule(ctx, rev, "", v1.Rule.ID, GenerateWriteMeta{
		Author: "admin", Source: SourceAPI, IfMatch: res1.Version,
	}); !errors.As(err, &ce) {
		t.Fatalf("DeleteGenerateRule stale IfMatch err = %v, want *ConflictError", err)
	}
	if _, err := s.DeleteGenerateRule(ctx, rev, "", v1.Rule.ID, GenerateWriteMeta{
		Author: "admin", Source: SourceAPI, IfMatch: resUpd.Version,
	}); err != nil {
		t.Fatalf("DeleteGenerateRule: %v", err)
	}
	if _, err := s.GetGenerateRule(ctx, rev, "", v1.Rule.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetGenerateRule after delete err = %v, want ErrNotFound", err)
	}
	if s.ServedSnapshot().LookupGenerate(rev, "").Len() != 1 {
		t.Fatalf("expected 1 rule remaining in snapshot")
	}

	// Named view isolation: rules on named view "internal" do not leak into default view.
	vd, err := EncodeViewData(ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: ZoneViewKey(rev, "internal"), Value: Value{Data: vd}}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CreateGenerateRule(ctx, rev, "internal", GenerateRule{
		ID: "view-rule", Mode: "range", Start: 1, Stop: 10, LHS: "$", TTL: 120, Type: "PTR", RHS: "int-$.corp.internal.",
	}, meta); err != nil {
		t.Fatalf("CreateGenerateRule on named view: %v", err)
	}
	if s.ServedSnapshot().LookupGenerate(rev, "internal").Len() != 1 {
		t.Fatalf("LookupGenerate(rev, internal) missing rule")
	}
	if s.ServedSnapshot().LookupGenerate(rev, "").Len() != 1 {
		t.Fatalf("default view count leaked from named view")
	}
	vi, ok := s.ViewInfo(rev, "internal")
	if !ok || vi.GenerateRulesCount != 1 {
		t.Fatalf("ViewInfo = (%+v, %v), want GenerateRulesCount=1", vi, ok)
	}

	// Hard limit of 128 rules per (zone, view) enforced by ImportGenerateRules, CreateGenerateRule, and Commit.
	limitZone := createTestPrimaryZone(t, s, "limit.example.")
	rules128 := make([]GenerateRule, MaxGenerateRulesPerZone)
	for i := range MaxGenerateRulesPerZone {
		rules128[i] = GenerateRule{
			ID:       fmt.Sprintf("rule-%03d", i),
			Priority: i,
			Mode:     "range",
			Start:    uint64(i) + 1,
			Stop:     uint64(i) + 1,
			LHS:      fmt.Sprintf("h%d-$", i),
			TTL:      300,
			Type:     "A",
			RHS:      "192.0.2.1",
		}
	}
	// DryRun first: should succeed without writing any rules.
	if dryRes, err := s.CommitZoneImportWithGenerate(ctx, ZoneImportWithGenerateRequest{
		Author: "admin", Source: SourceAPI, Zone: limitZone, DryRun: true, GenerateRules: rules128[:3],
	}); err != nil || len(dryRes.Changes) != 3 {
		t.Fatalf("DryRun CommitZoneImportWithGenerate = (%+v, %v)", dryRes, err)
	}
	if s.ServedSnapshot().LookupGenerate(limitZone, "") != nil {
		t.Fatal("DryRun wrote rules to snapshot")
	}

	// Atomic import of RRset + 128 $GENERATE rules in one transaction!
	aRR := mustParseRR(t, name("static.limit.example."), dns.TypeA, 300, []string{"198.51.100.1"}, limitZone)
	if _, err := s.CommitZoneImportWithGenerate(ctx, ZoneImportWithGenerateRequest{
		Author: "admin", Source: SourceAPI, Zone: limitZone,
		RRsetEdits:    []EditItem{{Key: RRsetKey(limitZone, name("static.limit.example."), dns.TypeA), Value: Value{RRset: &aRR}}},
		GenerateRules: rules128,
	}); err != nil {
		t.Fatalf("CommitZoneImportWithGenerate(128): %v", err)
	}
	if s.ServedSnapshot().LookupGenerate(limitZone, "").Len() != MaxGenerateRulesPerZone {
		t.Fatalf("expected 128 compiled rules")
	}
	if s.Zones().Find(limitZone, dns.TypeA).Lookup(name("static.limit.example."), dns.TypeA).Kind != dns.Found {
		t.Fatal("static RRset from atomic import missing")
	}

	// Rule #129 refused with ErrGenerateLimit via CreateGenerateRule AND via raw Commit!
	extraRule := GenerateRule{ID: "rule-129", Mode: "range", Start: 1, Stop: 1, LHS: "x-$", TTL: 300, Type: "A", RHS: "192.0.2.9"}
	if _, _, err := s.CreateGenerateRule(ctx, limitZone, "", extraRule, meta); !errors.Is(err, ErrGenerateLimit) {
		t.Fatalf("CreateGenerateRule #129 err = %v, want ErrGenerateLimit", err)
	}
	ei, _, err := GenerateRuleEditItem(limitZone, "", extraRule, Version{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Commit(ctx, Edit{Author: "admin", Source: SourceAPI, Items: []EditItem{ei}}); !errors.Is(err, ErrGenerateLimit) {
		t.Fatalf("Commit #129 err = %v, want ErrGenerateLimit", err)
	}

	// ReplaceGenerate: true atomically replaces all 128 rules with 2 rules.
	if _, err := s.ImportGenerateRules(ctx, limitZone, "", rules128[:2], true, meta); err != nil {
		t.Fatalf("ImportGenerateRules replace: %v", err)
	}
	if got := s.ServedSnapshot().LookupGenerate(limitZone, "").Len(); got != 2 {
		t.Fatalf("after replace count = %d, want 2", got)
	}
}

func TestGenerateLinkedPairInferenceLifecycleAndZeroAllocs(t *testing.T) {
	ctx := t.Context()
	s := openTestStore(t)
	meta := GenerateWriteMeta{Author: "admin", Source: SourceAPI}

	rev4 := createTestPrimaryZone(t, s, "0.2.192.in-addr.arpa.")
	fwd := createTestPrimaryZone(t, s, "clients.example.com.")
	rev6 := createTestPrimaryZone(t, s, "1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.")

	// 1. Ambiguous template is rejected with ErrGenerateNotInvertible when linked_pair: true.
	if _, _, err := s.CreateGenerateRule(ctx, rev4, "", GenerateRule{
		ID: "ambig", Mode: "range", Start: 1, Stop: 10, LHS: "$", TTL: 300, Type: "PTR",
		RHS: "host-${0,0,d}${1,0,d}.clients.example.com.", LinkedPair: true, LinkedZone: "clients.example.com.",
	}, meta); !errors.Is(err, dns.ErrGenerateNotInvertible) {
		t.Fatalf("non-invertible linked_pair err = %v, want ErrGenerateNotInvertible", err)
	}

	// 2. CheckLinkedZone enforces authorization without cross-tenant oracle (returns ErrNotFound).
	if _, _, err := s.CreateGenerateRule(ctx, rev4, "", GenerateRule{
		ID: "denied", Mode: "range", Start: 1, Stop: 10, LHS: "$", TTL: 300, Type: "PTR",
		RHS: "host-$.clients.example.com.", LinkedPair: true, LinkedZone: "clients.example.com.",
	}, GenerateWriteMeta{
		Author: "bob", Source: SourceAPI,
		CheckLinkedZone: func(context.Context, dns.Name, string) error { return ErrNotFound },
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("CheckLinkedZone denied err = %v, want ErrNotFound", err)
	}

	// 3. Create PTR range rule on rev4 with linked_pair: true and EMPTY linked_zone -> auto-infers clients.example.com.!
	rv, _, err := s.CreateGenerateRule(ctx, rev4, "", GenerateRule{
		ID: "v4-pair", Priority: 10, Comment: "FCrDNS IPv4",
		Mode: "range", Start: 1, Stop: 254, Step: 1,
		LHS: "$", TTL: 3600, Type: "PTR", RHS: "host-$.clients.example.com.",
		LinkedPair: true,
	}, meta)
	if err != nil {
		t.Fatalf("CreateGenerateRule linked_pair auto-infer: %v", err)
	}
	if rv.Rule.LinkedZone != "clients.example.com." {
		t.Fatalf("inferred linked_zone = %q, want clients.example.com.", rv.Rule.LinkedZone)
	}

	// 4. Create IPv6 /64 CIDR AAAA rule on fwd with linked_pair: true -> auto-infers rev6!
	v6v, _, err := s.CreateGenerateRule(ctx, fwd, "", GenerateRule{
		ID: "v6-pair", Priority: 5,
		Mode: "cidr", CIDR: "2001:db8:1::/64", TTL: 1800, Type: "AAAA",
		Template: "v6-{ip-hex}.clients.example.com.", LinkedPair: true,
	}, meta)
	if err != nil {
		t.Fatalf("CreateGenerateRule IPv6 CIDR linked_pair: %v", err)
	}
	if v6v.Rule.LinkedZone != rev6.String() {
		t.Fatalf("inferred IPv6 linked_zone = %q, want %q", v6v.Rule.LinkedZone, rev6.String())
	}

	// Verify compiled ServedSnapshot on all 3 zones (own + paired)!
	snap := s.ServedSnapshot()
	rev4Gen := snap.LookupGenerate(rev4, "")
	fwdGen := snap.LookupGenerate(fwd, "")
	rev6Gen := snap.LookupGenerate(rev6, "")
	if rev4Gen.OwnCount() != 1 || rev4Gen.PairedCount() != 0 {
		t.Fatalf("rev4Gen counts = (%d, %d), want (1, 0)", rev4Gen.OwnCount(), rev4Gen.PairedCount())
	}
	if fwdGen.OwnCount() != 1 || fwdGen.PairedCount() != 1 {
		t.Fatalf("fwdGen counts = (%d, %d), want (1, 1)", fwdGen.OwnCount(), fwdGen.PairedCount())
	}
	if rev6Gen.OwnCount() != 0 || rev6Gen.PairedCount() != 1 {
		t.Fatalf("rev6Gen counts = (%d, %d), want (0, 1)", rev6Gen.OwnCount(), rev6Gen.PairedCount())
	}
	// Synthesize both directions in O(1) directly from ServedSnapshot!
	rrPTR, ok, ent, err := rev4Gen.Rules[0].Rule.Synthesize(name("42.0.2.192.in-addr.arpa."), dns.TypePTR)
	if err != nil || !ok || ent || rrPTR.Len() != 1 {
		t.Fatalf("rev4 synthesize PTR = (%v, %v, %v, %v)", rrPTR, ok, ent, err)
	}
	pairedFwd := fwdGen.Rules[1]
	if !pairedFwd.InheritedPair || pairedFwd.SourceZone != rev4 || pairedFwd.LinkedZone != rev4 || !pairedFwd.SuppressPairedOverride {
		t.Fatalf("pairedFwd entry metadata = %+v", pairedFwd)
	}
	rrA, ok, ent, err := pairedFwd.Rule.Synthesize(name("host-42.clients.example.com."), dns.TypeA)
	if err != nil || !ok || ent || rrA.Len() != 1 {
		t.Fatalf("fwd paired synthesize A = (%v, %v, %v, %v)", rrA, ok, ent, err)
	}
	// PairedOwner + ZoneForView check for suppress_paired_override:
	pz, po, ok := pairedFwd.Rule.PairedOwner(name("host-42.clients.example.com."))
	if !ok || pz != rev4 || po != name("42.0.2.192.in-addr.arpa.") {
		t.Fatalf("PairedOwner = (%s, %s, %v)", pz, po, ok)
	}
	if snap.ZoneForView(pz, "") == nil || snap.ZoneForView(name("sub.clients.example.com."), "") != nil {
		t.Fatalf("ZoneForView exact zone lookup failed")
	}

	// ListGenerateRules on fwd shows own v6-pair + inherited v4-pair; on rev6 shows inherited CIDR v6-pair!
	fwdList, err := s.ListGenerateRules(ctx, fwd, "")
	if err != nil || len(fwdList) != 2 || fwdList[0].InheritedPair || !fwdList[1].InheritedPair || fwdList[1].SourceZone != rev4.String() {
		t.Fatalf("ListGenerateRules(fwd) = %+v (err=%v)", fwdList, err)
	}
	rev6List, err := s.ListGenerateRules(ctx, rev6, "")
	if err != nil || len(rev6List) != 1 || !rev6List[0].InheritedPair || rev6List[0].Rule.Mode != "cidr" || rev6List[0].Rule.Type != "PTR" {
		t.Fatalf("ListGenerateRules(rev6) = %+v (err=%v)", rev6List, err)
	}

	// Zero-allocation check on ServedSnapshot.LookupGenerate and ServedSnapshot.ZoneForView!
	if !raceEnabled {
		allocsLookup := testing.AllocsPerRun(200, func() {
			if snap.LookupGenerate(fwd, "") == nil {
				t.Fatal("nil")
			}
		})
		allocsZone := testing.AllocsPerRun(200, func() {
			if snap.ZoneForView(rev4, "") == nil {
				t.Fatal("nil")
			}
		})
		if allocsLookup != 0 || allocsZone != 0 {
			t.Fatalf("hot path allocated: LookupGenerate=%.1f ZoneForView=%.1f, want 0", allocsLookup, allocsZone)
		}
	}

	// 5. Disable paired target zone fwd -> paired synthesis suspended silently with operational warning on rev4!
	fwdZI, _ := s.ZoneInfo(ZoneKey(fwd))
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(fwd), Base: fwdZI.Version,
		SetDisabled: true, Disabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if s.ServedSnapshot().LookupGenerate(fwd, "") != nil {
		t.Fatal("disabled zone fwd should have no active compiled generate set")
	}
	if s.ServedSnapshot().LookupGenerate(rev4, "").Len() != 1 {
		t.Fatal("source zone rev4 must stay active when paired target is disabled")
	}
	if s.ServedSnapshot().ZoneForView(fwd, "") != nil {
		t.Fatal("ZoneForView(disabled) must return nil")
	}
	revList, err := s.ListGenerateRules(ctx, rev4, "")
	if err != nil || len(revList) != 1 || revList[0].Status != GenerateStatusActive || !strings.Contains(revList[0].Warning, "disabled") {
		t.Fatalf("rev4 rule warning while fwd disabled = %+v (err=%v)", revList, err)
	}
	revInfo, _ := s.ZoneInfo(ZoneKey(rev4))
	if !slices.ContainsFunc(revInfo.GenerateWarnings, func(w GenerateWarning) bool { return w.Code == GenerateWarnPairedTarget }) {
		t.Fatalf("ZoneInfo(rev4).GenerateWarnings missing paired target warning: %+v", revInfo.GenerateWarnings)
	}

	// Re-enable fwd -> paired synthesis resumes automatically and warning clears!
	fwdZI2, _ := s.ZoneInfo(ZoneKey(fwd))
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(fwd), Base: fwdZI2.Version,
		SetDisabled: true, Disabled: false,
	}); err != nil {
		t.Fatal(err)
	}
	if s.ServedSnapshot().LookupGenerate(fwd, "").PairedCount() != 1 {
		t.Fatal("paired rule did not resume after re-enabling target zone")
	}
	if got, _ := s.GetGenerateRule(ctx, rev4, "", "v4-pair"); got.Warning != "" {
		t.Fatalf("warning did not clear after re-enabling target zone: %q", got.Warning)
	}

	// Delete paired target zone fwd -> paired synthesis suspended silently with "does not exist" warning on rev4!
	fwdItem, err := s.Item(ctx, ZoneKey(fwd))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: ZoneKey(fwd), Base: fwdItem.Version}},
	}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetGenerateRule(ctx, rev4, "", "v4-pair"); err != nil || !strings.Contains(got.Warning, "does not exist") {
		t.Fatalf("rev4 rule after deleting target zone = (%+v, %v)", got, err)
	}
	if s.ServedSnapshot().LookupGenerate(rev4, "").Len() != 1 {
		t.Fatal("rev4 must keep serving own rule after target deletion")
	}
}

func TestGenerateAndAutoPTRDNSSECSignerAndWarnings(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	s, err := Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	type signCall struct {
		key   Key
		whole bool
		dyn   bool
		nChg  int
	}
	var calls []signCall
	if failed, err := s.SetSigner(ctx, func(_ context.Context, z ZoneToSign) (*dns.Zone, error) {
		calls = append(calls, signCall{key: z.Key, whole: z.Whole, dyn: z.HasDynamicSynthesis, nChg: len(z.Changed)})
		return z.Zone, nil
	}); err != nil || len(failed) != 0 {
		t.Fatalf("SetSigner: %v %v", failed, err)
	}

	rev := createTestPrimaryZone(t, s, "2.0.192.in-addr.arpa.")
	fwd := createTestPrimaryZone(t, s, "dyn.example.")

	// Enable DNSSEC on fwd with an RSA key (alg 8) and NSEC3 to test both HasDynamicSynthesis and warnings!
	rsaKey, err := dnssec.GenerateKeyWithAlgorithm(dnssec.AlgRSASHA256, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaPub := rsaKey.Public().AppendData(nil)
	rsaSec := rsaKey.Secret()
	rsaKey.Clear()
	defer clear(rsaSec)

	dFwd, _ := s.DNSSEC(ZoneKey(fwd))
	calls = nil
	if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(fwd), Base: dFwd.Version,
		Action: EnableDNSSEC, Denial: DenialNSEC3,
		NewKey: NewDNSSECKey{Algorithm: dnssec.AlgRSASHA256, PublicKey: rsaPub, Private: Private(rsaSec)},
	}); err != nil {
		t.Fatalf("EnableDNSSEC fwd: %v", err)
	}
	if len(calls) != 1 || calls[0].key != ZoneKey(fwd) || calls[0].dyn {
		t.Fatalf("initial sign calls = %+v, want HasDynamicSynthesis=false", calls)
	}

	// Enable allow_transfer on fwd to also verify XFR warnings.
	fwdZI, _ := s.ZoneInfo(ZoneKey(fwd))
	if _, err := s.SetZoneTransferConfig(ctx, ZoneTransferChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(fwd), Base: fwdZI.Version,
		Transfer: &ZoneTransferConfig{
			AllowTransfer: []TransferACLRule{{CIDRs: []string{"192.0.2.0/24"}}},
		},
	}); err != nil {
		t.Fatalf("SetZoneTransferConfig: %v", err)
	}

	// 1. Creating a linked_pair rule on rev MUST recompile fwd AND invoke Signer on fwd with HasDynamicSynthesis=true, Whole=true!
	calls = nil
	_, rPair, err := s.CreateGenerateRule(ctx, rev, "", GenerateRule{
		ID: "pair-to-signed", Mode: "range", Start: 1, Stop: 254, LHS: "$", TTL: 300, Type: "PTR",
		RHS: "h-$.dyn.example.", LinkedPair: true, LinkedZone: "dyn.example.",
	}, GenerateWriteMeta{Author: "admin", Source: SourceAPI})
	if err != nil {
		t.Fatalf("CreateGenerateRule linked_pair to signed fwd: %v", err)
	}
	if !slices.ContainsFunc(calls, func(c signCall) bool { return c.key == ZoneKey(fwd) && c.dyn && c.whole }) {
		t.Fatalf("Signer on paired signed zone fwd not called with HasDynamicSynthesis=true, Whole=true: %+v", calls)
	}

	// Check operational warnings on fwd: RSA + NSEC3 + XFR not expanded!
	warns := s.GenerateWarnings(fwd, "", 4096)
	hasCode := func(ws []GenerateWarning, code string) bool {
		return slices.ContainsFunc(ws, func(w GenerateWarning) bool { return w.Code == code })
	}
	if !hasCode(warns, GenerateWarnDNSSECRSA) || !hasCode(warns, GenerateWarnDNSSECNSEC3) || !hasCode(warns, GenerateWarnXFRNotExpanded) {
		t.Fatalf("fwd GenerateWarnings = %+v, want RSA + NSEC3 + XFRNotExpanded", warns)
	}

	// Add a huge expand_in_xfr rule on fwd -> GenerateWarnXFRLimit!
	if _, _, err := s.CreateGenerateRule(ctx, fwd, "", GenerateRule{
		ID: "huge-xfr", Mode: "range", Start: 1, Stop: 10000, LHS: "big-$", TTL: 300, Type: "TXT",
		RHS: `"v"`, ExpandInXFR: true,
	}, GenerateWriteMeta{Author: "admin", Source: SourceAPI}); err != nil {
		t.Fatal(err)
	}
	warns2 := s.GenerateWarnings(fwd, "", 4096)
	if !hasCode(warns2, GenerateWarnXFRLimit) {
		t.Fatalf("fwd GenerateWarnings missing GenerateWarnXFRLimit: %+v", warns2)
	}

	// 2. Adding an explicit PTR override on rev (with suppress_paired_override: true) MUST trigger incremental Signer call on fwd!
	calls = nil
	ptrRR := mustParseRR(t, name("42.2.0.192.in-addr.arpa."), dns.TypePTR, 300, []string{"mail.other.example."}, rev)
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: RRsetKey(rev, name("42.2.0.192.in-addr.arpa."), dns.TypePTR), Value: Value{RRset: &ptrRR}}},
	}); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(calls, func(c signCall) bool { return c.key == ZoneKey(fwd) && c.dyn && !c.whole }) {
		t.Fatalf("explicit override on rev did not trigger incremental Signer cache invalidation on fwd: %+v", calls)
	}

	// 3. Reopening the store preserves hasPairedGenerate so SetSigner sees HasDynamicSynthesis=true!
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	calls = nil
	if failed, err := s.SetSigner(ctx, func(_ context.Context, z ZoneToSign) (*dns.Zone, error) {
		calls = append(calls, signCall{key: z.Key, whole: z.Whole, dyn: z.HasDynamicSynthesis, nChg: len(z.Changed)})
		return z.Zone, nil
	}); err != nil || len(failed) != 0 {
		t.Fatalf("SetSigner after reopen: %v %v", failed, err)
	}
	if !slices.ContainsFunc(calls, func(c signCall) bool { return c.key == ZoneKey(fwd) && c.dyn }) {
		t.Fatalf("SetSigner after reopen lost HasDynamicSynthesis on fwd: %+v", calls)
	}

	// 4. Delete both rules -> fwd transitions back to HasDynamicSynthesis=false with Whole=true!
	if _, err := s.DeleteGenerateRule(ctx, fwd, "", "huge-xfr", GenerateWriteMeta{Author: "admin", Source: SourceAPI}); err != nil {
		t.Fatal(err)
	}
	calls = nil
	if _, err := s.DeleteGenerateRule(ctx, rev, "", "pair-to-signed", GenerateWriteMeta{
		Author: "admin", Source: SourceAPI, IfMatch: rPair.Version,
	}); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(calls, func(c signCall) bool { return c.key == ZoneKey(fwd) && !c.dyn && c.whole }) {
		t.Fatalf("deleting last paired rule did not transition fwd to HasDynamicSynthesis=false, Whole=true: %+v", calls)
	}

	// 5. AutoPTR + DNSSEC on rev also toggles HasDynamicSynthesis accurately!
	ecKey, err := dnssec.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ecPub := ecKey.Public().AppendData(nil)
	ecSec := ecKey.Secret()
	ecKey.Clear()
	defer clear(ecSec)

	dRev, _ := s.DNSSEC(ZoneKey(rev))
	if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(rev), Base: dRev.Version,
		Action: EnableDNSSEC, Denial: DenialNSEC,
		NewKey: NewDNSSECKey{Algorithm: dnssec.Algorithm, PublicKey: ecPub, Private: Private(ecSec)},
	}); err != nil {
		t.Fatal(err)
	}
	calls = nil
	revZI, _ := s.ZoneInfo(ZoneKey(rev))
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(rev), Base: revZI.Version,
		SetAutoPTR: true, AutoPTR: &AutoPTRConfig{Enabled: true, Suffix: "isp.example."},
	}); err != nil {
		t.Fatalf("enable AutoPTR on signed rev: %v", err)
	}
	if !slices.ContainsFunc(calls, func(c signCall) bool { return c.key == ZoneKey(rev) && c.dyn && c.whole }) {
		t.Fatalf("enabling AutoPTR on signed rev did not toggle HasDynamicSynthesis=true, Whole=true: %+v", calls)
	}
	// ECDSA + NSEC should emit ZERO RSA or NSEC3 warnings!
	if rw := s.GenerateWarnings(rev, "", 4096); len(rw) != 0 {
		t.Fatalf("ECDSA + NSEC AutoPTR zone had unexpected warnings: %+v", rw)
	}
	calls = nil
	revZI2, _ := s.ZoneInfo(ZoneKey(rev))
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(rev), Base: revZI2.Version,
		SetAutoPTR: true, AutoPTR: nil,
	}); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(calls, func(c signCall) bool { return c.key == ZoneKey(rev) && !c.dyn && c.whole }) {
		t.Fatalf("disabling AutoPTR on signed rev did not toggle HasDynamicSynthesis=false, Whole=true: %+v", calls)
	}
}

func TestGenerateCascadeDeleteRestoreAndRandomOrderReconcile(t *testing.T) {
	ctx := t.Context()
	s := openTestStore(t)
	meta := GenerateWriteMeta{Author: "admin", Source: SourceAPI}

	z := createTestPrimaryZone(t, s, "hist.example.")
	vd, _ := EncodeViewData(ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}})
	vCreateRes, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: ZoneViewKey(z, "corp"), Value: Value{Data: vd}}},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Create rules on default view and named view "corp".
	_, rDef1, err := s.CreateGenerateRule(ctx, z, "", GenerateRule{
		ID: "g1", Mode: "range", Start: 1, Stop: 10, LHS: "d-$", TTL: 300, Type: "A", RHS: "192.0.2.$",
	}, meta)
	if err != nil {
		t.Fatal(err)
	}
	_, rDef2, err := s.UpdateGenerateRule(ctx, z, "", "g1", GenerateRule{
		Mode: "range", Start: 1, Stop: 20, LHS: "d-$", TTL: 600, Type: "A", RHS: "192.0.2.$",
	}, rDef1.Version, meta)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = s.CreateGenerateRule(ctx, z, "corp", GenerateRule{
		ID: "vg1", Mode: "range", Start: 1, Stop: 5, LHS: "v-$", TTL: 300, Type: "A", RHS: "10.0.0.$",
	}, meta)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Store.Restore(RestoreBatch) reverts g1 from stop=20 back to stop=10!
	zi, _ := s.ZoneInfo(ZoneKey(z))
	if _, err := s.Restore(ctx, Restore{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(z), Scope: RestoreBatch, Batch: rDef2.Version, Newest: zi.Newest,
	}); err != nil {
		t.Fatalf("Restore(RestoreBatch) generate rule: %v", err)
	}
	g1After, err := s.GetGenerateRule(ctx, z, "", "g1")
	if err != nil || g1After.Rule.Stop != 10 {
		t.Fatalf("after RestoreBatch g1 = (%+v, %v), want Stop=10", g1After, err)
	}

	// 2. Deleting named view cascades KindGenerateRule on "corp" without affecting default view!
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: ZoneViewKey(z, "corp"), Base: vCreateRes.Version}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Item(ctx, GenerateRuleKey(z, "corp", "vg1")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("corp generate rule survived view delete: %v", err)
	}
	if s.ServedSnapshot().LookupGenerate(z, "corp") != nil {
		t.Fatal("deleted view generate set still in snapshot")
	}
	if s.ServedSnapshot().LookupGenerate(z, "").Len() != 1 {
		t.Fatal("default view generate rule affected by named view delete")
	}

	// 3. Deleting default zone cascades KindGenerateRule; recreating + RestoreInstant restores g1!
	zItem, _ := s.Item(ctx, ZoneKey(z))
	delRes, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: ZoneKey(z), Base: zItem.Version}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Item(ctx, GenerateRuleKey(z, "", "g1")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("g1 survived zone delete: %v", err)
	}
	createTestPrimaryZone(t, s, "hist.example.")
	if s.ServedSnapshot().LookupGenerate(z, "") != nil {
		t.Fatal("recreating zone resurrected old generate rule")
	}
	ziRec, _ := s.ZoneInfo(ZoneKey(z))
	if _, err := s.Restore(ctx, Restore{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(z), Scope: RestoreBatch, Batch: delRes.Version, Newest: ziRec.Newest,
	}); err != nil {
		t.Fatalf("Restore deletion batch with KindGenerateRule: %v", err)
	}
	if restoredG1, err := s.GetGenerateRule(ctx, z, "", "g1"); err != nil || restoredG1.Rule.Stop != 10 {
		t.Fatalf("restored g1 after zone delete = (%+v, %v), want Stop=10", restoredG1, err)
	}

	// 4. Random-order HLC reconciliation across 2 origins converges identically on every permutation!
	origA := newServer(t)
	origB := newServer(t)
	var allBatches []Batch

	bInit := origA.commit(t, newZone("reconcile.example.")...)
	allBatches = append(allBatches, bInit)
	if _, err := origB.Apply(ctx, bInit); err != nil {
		t.Fatal(err)
	}
	origA.after(time.Second)
	_, rA1, err := origA.CreateGenerateRule(ctx, name("reconcile.example."), "", GenerateRule{
		ID: "shared", Priority: 10, Mode: "range", Start: 1, Stop: 10, LHS: "a-$", TTL: 300, Type: "A", RHS: "192.0.2.$",
	}, meta)
	if err != nil {
		t.Fatal(err)
	}
	allBatches = append(allBatches, origA.batch(t, rA1))

	origB.after(2 * time.Second)
	_, rB1, err := origB.CreateGenerateRule(ctx, name("reconcile.example."), "", GenerateRule{
		ID: "shared", Priority: 5, Mode: "range", Start: 1, Stop: 25, LHS: "b-$", TTL: 600, Type: "A", RHS: "198.51.100.$",
	}, meta)
	if err != nil {
		t.Fatal(err)
	}
	allBatches = append(allBatches, origB.batch(t, rB1))

	origA.after(3 * time.Second)
	_, rA2, err := origA.CreateGenerateRule(ctx, name("reconcile.example."), "", GenerateRule{
		ID: "only-a", Priority: 20, Mode: "range", Start: 1, Stop: 5, LHS: "oa-$", TTL: 300, Type: "A", RHS: "203.0.113.$",
	}, meta)
	if err != nil {
		t.Fatal(err)
	}
	allBatches = append(allBatches, origA.batch(t, rA2))

	// Apply in 5 random permutations to fresh stores and verify byte-identical converged state!
	rng := rand.New(rand.NewPCG(42, 99)) //nolint:gosec // deterministic shuffle for HLC convergence test
	var wantState string
	for trial := range 5 {
		replica := openTestStore(t)
		perm := slices.Clone(allBatches)
		rng.Shuffle(len(perm), func(i, j int) { perm[i], perm[j] = perm[j], perm[i] })
		for _, b := range perm {
			if _, err := replica.Apply(ctx, b); err != nil {
				t.Fatalf("trial %d Apply: %v", trial, err)
			}
		}
		got, err := replica.ListGenerateRules(ctx, name("reconcile.example."), "")
		if err != nil {
			t.Fatalf("trial %d ListGenerateRules: %v", trial, err)
		}
		enc, err := json.Marshal(got)
		if err != nil {
			t.Fatalf("trial %d Marshal: %v", trial, err)
		}
		if trial == 0 {
			wantState = string(enc)
		} else if string(enc) != wantState {
			t.Fatalf("trial %d diverged:\ngot:  %s\nwant: %s", trial, enc, wantState)
		}
	}
}

func TestGenerateEdgeCasesViewsRestoreAndValidation(t *testing.T) {
	ctx := t.Context()
	s := openTestStore(t)
	meta := GenerateWriteMeta{Author: "admin", Source: SourceAPI}

	// 1. Nil/zero helper methods on CompiledGenerateSet and ServedSnapshot.
	var nilSet *CompiledGenerateSet
	if nilSet.Len() != 0 || !nilSet.Empty() || nilSet.OwnCount() != 0 || nilSet.PairedCount() != 0 {
		t.Fatal("nil CompiledGenerateSet helpers returned unexpected values")
	}
	var zeroSnap ServedSnapshot
	if zeroSnap.LookupGenerate(name("a.example."), "") != nil || zeroSnap.ZoneForView(name("a.example."), "") != nil {
		t.Fatal("zero ServedSnapshot generate helpers should return nil")
	}
	if (GenerateRule{}).EffectiveOverrideMode() != dns.GenerateOverrideRRType {
		t.Fatal("empty OverrideMode must default to rrtype")
	}
	if _, err := ParseGenerateRule(nil); !errors.Is(err, ErrData) {
		t.Fatalf("ParseGenerateRule(nil) = %v, want ErrData", err)
	}
	if _, err := ParseGenerateRule(json.RawMessage(`{invalid`)); !errors.Is(err, ErrData) {
		t.Fatalf("ParseGenerateRule(invalid) = %v, want ErrData", err)
	}

	// Spec() validation errors.
	for _, tc := range []struct {
		name string
		r    GenerateRule
		want error
	}{
		{"bad-mode", GenerateRule{Mode: "bogus", Type: "A"}, dns.ErrGenerateSyntax},
		{"bad-type", GenerateRule{Mode: "range", Type: "NOTATYPE"}, dns.ErrGenerateType},
		{"bad-linked-zone", GenerateRule{Mode: "range", Type: "PTR", LinkedZone: "."}, dns.ErrGenerateLinkedZone},
		{"bad-override-mode", GenerateRule{Mode: "range", Type: "PTR", OverrideMode: "invalid"}, dns.ErrGenerateSyntax},
	} {
		if _, err := tc.r.Spec(); !errors.Is(err, tc.want) {
			t.Errorf("Spec(%s) = %v, want %v", tc.name, err, tc.want)
		}
	}
	if err := validateGenerateComment(strings.Repeat("a", maxGenerateCommentLen+1)); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("long comment err = %v, want ErrInvalidInput", err)
	}
	if err := validateGenerateComment("line1\nline2"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("control char comment err = %v, want ErrInvalidInput", err)
	}

	// 2. Setup zones, views, secondary zone, and disabled zone.
	rev := createTestPrimaryZone(t, s, "2.0.192.in-addr.arpa.")
	fwd := createTestPrimaryZone(t, s, "edge.example.")
	dis := createTestPrimaryZone(t, s, "disabled.example.")
	disZI, _ := s.ZoneInfo(ZoneKey(dis))
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(dis), Base: disZI.Version, SetDisabled: true, Disabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	sec := name("sec-edge.example.")
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{
			Key:   ZoneKey(sec),
			Value: Value{Data: json.RawMessage(`{"kind":"secondary","transfer":{"primaries":[{"address":"192.0.2.53"}]}}`)},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	vd, _ := EncodeViewData(ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}})
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: ZoneViewKey(fwd, "corp"), Value: Value{Data: vd}}},
	}); err != nil {
		t.Fatal(err)
	}

	// ZoneForView on existing and missing named views.
	snap := s.ServedSnapshot()
	if snap.ZoneForView(fwd, "corp") == nil || snap.ZoneForView(fwd, "nope") != nil {
		t.Fatal("ZoneForView named view lookup failed")
	}

	// 3. Input validation errors across CRUD, GenerateRuleEditItem, and CommitZoneImportWithGenerate.
	validRule := GenerateRule{Mode: "range", Start: 1, Stop: 5, LHS: "$", TTL: 300, Type: "PTR", RHS: "h-$.edge.example."}
	if _, _, err := GenerateRuleEditItem(dns.Name{}, "", validRule, Version{}); !errors.Is(err, ErrKind) {
		t.Fatalf("GenerateRuleEditItem root zone = %v", err)
	}
	if _, _, err := GenerateRuleEditItem(rev, "default", validRule, Version{}); !errors.Is(err, ErrViewData) {
		t.Fatalf("GenerateRuleEditItem bad view = %v", err)
	}
	if _, _, err := GenerateRuleEditItem(rev, "", GenerateRule{ID: "bad/id", Mode: "range", Type: "PTR"}, Version{}); !errors.Is(err, ErrText) {
		t.Fatalf("GenerateRuleEditItem bad id = %v", err)
	}
	if _, _, err := GenerateRuleEditItem(rev, "", GenerateRule{Mode: "range", Type: "PTR", Comment: "bad\x00"}, Version{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("GenerateRuleEditItem bad comment = %v", err)
	}
	if _, _, err := GenerateRuleEditItem(rev, "", GenerateRule{Mode: "range", Type: "PTR", LinkedView: "default"}, Version{}); !errors.Is(err, ErrViewData) {
		t.Fatalf("GenerateRuleEditItem bad linked_view = %v", err)
	}
	// Auto-UUID generation in GenerateRuleEditItem + clearing orphan linked_zone when LinkedPair=false.
	eiAuto, normAuto, err := GenerateRuleEditItem(rev, "", GenerateRule{
		Mode: "range", Start: 1, Stop: 5, LHS: "$", TTL: 300, Type: "PTR", RHS: "h-$.edge.example.",
		LinkedPair: false, LinkedZone: "edge.example.", LinkedView: "corp",
	}, Version{})
	if err != nil || eiAuto.Key.ID == "" || normAuto.LinkedZone != "" || normAuto.LinkedView != "" {
		t.Fatalf("GenerateRuleEditItem auto/clear orphan = (%+v, %+v, %v)", eiAuto, normAuto, err)
	}

	// CRUD invalid args, canceled ctx, Allowed denied, missing items.
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.GetGenerateRule(canceledCtx, rev, "", "r1"); !errors.Is(err, context.Canceled) {
		t.Fatalf("GetGenerateRule canceled = %v", err)
	}
	if _, err := s.ListGenerateRules(canceledCtx, rev, ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("ListGenerateRules canceled = %v", err)
	}
	if _, err := s.ListGenerateRules(ctx, dns.Name{}, ""); !errors.Is(err, ErrKind) {
		t.Fatalf("ListGenerateRules root = %v", err)
	}
	if _, err := s.ListGenerateRules(ctx, rev, "default"); !errors.Is(err, ErrViewData) {
		t.Fatalf("ListGenerateRules bad view = %v", err)
	}
	if _, err := s.ListGenerateRules(ctx, rev, "missing-view"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ListGenerateRules missing view = %v", err)
	}
	if _, err := s.GetGenerateRule(ctx, name("missing.example."), "", "r1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetGenerateRule missing zone = %v", err)
	}
	if _, err := s.GetGenerateRule(ctx, rev, "", "bad/id"); !errors.Is(err, ErrText) {
		t.Fatalf("GetGenerateRule bad id = %v", err)
	}
	if s.GenerateWarnings(name("missing.example."), "", 0) != nil {
		t.Fatal("GenerateWarnings missing zone should be nil")
	}

	deniedErr := errors.New("forbidden")
	deniedMeta := GenerateWriteMeta{Author: "bob", Source: SourceAPI, Allowed: func(context.Context) error { return deniedErr }}
	if _, _, err := s.CreateGenerateRule(ctx, dns.Name{}, "", validRule, meta); !errors.Is(err, ErrKind) {
		t.Fatalf("Create root = %v", err)
	}
	if _, _, err := s.CreateGenerateRule(ctx, rev, "default", validRule, meta); !errors.Is(err, ErrViewData) {
		t.Fatalf("Create bad view = %v", err)
	}
	if _, _, err := s.CreateGenerateRule(ctx, rev, "", GenerateRule{ID: "bad/id"}, meta); !errors.Is(err, ErrText) {
		t.Fatalf("Create bad id = %v", err)
	}
	if _, _, err := s.CreateGenerateRule(ctx, rev, "", validRule, deniedMeta); !errors.Is(err, deniedErr) {
		t.Fatalf("Create denied = %v", err)
	}
	if _, _, err := s.CreateGenerateRule(ctx, rev, "missing-view", validRule, meta); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Create missing view = %v", err)
	}

	if _, _, err := s.UpdateGenerateRule(ctx, dns.Name{}, "", "r1", validRule, Version{}, meta); !errors.Is(err, ErrKind) {
		t.Fatalf("Update root = %v", err)
	}
	if _, _, err := s.UpdateGenerateRule(ctx, rev, "default", "r1", validRule, Version{}, meta); !errors.Is(err, ErrViewData) {
		t.Fatalf("Update bad view = %v", err)
	}
	if _, _, err := s.UpdateGenerateRule(ctx, rev, "", "bad/id", validRule, Version{}, meta); !errors.Is(err, ErrText) {
		t.Fatalf("Update bad id = %v", err)
	}
	if _, _, err := s.UpdateGenerateRule(ctx, rev, "", "missing", validRule, Version{}, deniedMeta); !errors.Is(err, deniedErr) {
		t.Fatalf("Update denied = %v", err)
	}
	if _, _, err := s.UpdateGenerateRule(ctx, rev, "", "missing", validRule, Version{}, meta); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Update missing = %v", err)
	}

	if _, err := s.DeleteGenerateRule(ctx, dns.Name{}, "", "r1", meta); !errors.Is(err, ErrKind) {
		t.Fatalf("Delete root = %v", err)
	}
	if _, err := s.DeleteGenerateRule(ctx, rev, "default", "r1", meta); !errors.Is(err, ErrViewData) {
		t.Fatalf("Delete bad view = %v", err)
	}
	if _, err := s.DeleteGenerateRule(ctx, rev, "", "bad/id", meta); !errors.Is(err, ErrText) {
		t.Fatalf("Delete bad id = %v", err)
	}
	if _, err := s.DeleteGenerateRule(ctx, rev, "", "missing", deniedMeta); !errors.Is(err, deniedErr) {
		t.Fatalf("Delete denied = %v", err)
	}
	if _, err := s.DeleteGenerateRule(ctx, rev, "", "missing", meta); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Delete missing = %v", err)
	}

	// 4. resolveAndValidateGenerateRule edge cases (self-pair, missing, secondary, disabled, missing linked_view, infer fail, CheckLinkedZone infer filter).
	for _, tc := range []struct {
		name string
		r    GenerateRule
		m    GenerateWriteMeta
		want error
	}{
		{"infer-no-target", GenerateRule{Mode: "range", Start: 1, Stop: 5, LHS: "$", TTL: 300, Type: "PTR", RHS: "h-$.unknown-zone.invalid.", LinkedPair: true}, meta, dns.ErrGenerateLinkedZone},
		{"infer-filtered-by-acl", GenerateRule{Mode: "range", Start: 1, Stop: 5, LHS: "$", TTL: 300, Type: "PTR", RHS: "h-$.edge.example.", LinkedPair: true}, GenerateWriteMeta{Author: "bob", Source: SourceAPI, CheckLinkedZone: func(context.Context, dns.Name, string) error { return ErrNotFound }}, dns.ErrGenerateLinkedZone},
		{"self-link", GenerateRule{Mode: "range", Start: 1, Stop: 5, LHS: "$", TTL: 300, Type: "PTR", RHS: "h-$.2.0.192.in-addr.arpa.", LinkedPair: true, LinkedZone: "2.0.192.in-addr.arpa."}, meta, dns.ErrGenerateLinkedZone},
		{"missing-target", GenerateRule{Mode: "range", Start: 1, Stop: 5, LHS: "$", TTL: 300, Type: "PTR", RHS: "h-$.nope.example.", LinkedPair: true, LinkedZone: "nope.example."}, meta, dns.ErrGenerateLinkedZone},
		{"secondary-target", GenerateRule{Mode: "range", Start: 1, Stop: 5, LHS: "$", TTL: 300, Type: "PTR", RHS: "h-$.sec-edge.example.", LinkedPair: true, LinkedZone: "sec-edge.example."}, meta, dns.ErrGenerateLinkedZone},
		{"disabled-target", GenerateRule{Mode: "range", Start: 1, Stop: 5, LHS: "$", TTL: 300, Type: "PTR", RHS: "h-$.disabled.example.", LinkedPair: true, LinkedZone: "disabled.example."}, meta, dns.ErrGenerateLinkedZone},
		{"missing-linked-view", GenerateRule{Mode: "range", Start: 1, Stop: 5, LHS: "$", TTL: 300, Type: "PTR", RHS: "h-$.edge.example.", LinkedPair: true, LinkedZone: "edge.example.", LinkedView: "no-view"}, meta, dns.ErrGenerateLinkedZone},
	} {
		if _, _, err := s.CreateGenerateRule(ctx, rev, "", tc.r, tc.m); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
	}

	// 5. Two paired rules targeting named view "corp" on fwd + one disabled rule + delete linked view!
	if _, _, err := s.CreateGenerateRule(ctx, rev, "", GenerateRule{
		ID: "p-corp-2", Priority: 20, Mode: "range", Start: 11, Stop: 20, LHS: "$", TTL: 300, Type: "PTR",
		RHS: "b-$.edge.example.", LinkedPair: true, LinkedZone: "edge.example.", LinkedView: "corp",
	}, meta); err != nil {
		t.Fatalf("CreateGenerateRule linked_view corp #1: %v", err)
	}
	if _, _, err := s.CreateGenerateRule(ctx, rev, "", GenerateRule{
		ID: "p-corp-1", Priority: 10, Mode: "range", Start: 1, Stop: 10, LHS: "$", TTL: 300, Type: "PTR",
		RHS: "a-$.edge.example.", LinkedPair: true, LinkedZone: "edge.example.", LinkedView: "corp",
	}, meta); err != nil {
		t.Fatalf("CreateGenerateRule linked_view corp #2: %v", err)
	}
	if _, _, err := s.CreateGenerateRule(ctx, rev, "", GenerateRule{
		ID: "dis-rule", Disabled: true, Mode: "range", Start: 1, Stop: 5, LHS: "$", TTL: 300, Type: "PTR", RHS: "d-$.edge.example.",
	}, meta); err != nil {
		t.Fatal(err)
	}
	if gotDis, err := s.GetGenerateRule(ctx, rev, "", "dis-rule"); err != nil || gotDis.Status != GenerateStatusDisabled {
		t.Fatalf("disabled rule view = (%+v, %v), want disabled", gotDis, err)
	}
	corpSet := s.ServedSnapshot().LookupGenerate(fwd, "corp")
	if corpSet.PairedCount() != 2 || corpSet.Rules[0].ID != "p-corp-1" || corpSet.Rules[1].ID != "p-corp-2" {
		t.Fatalf("paired rules on named view corp = %+v", corpSet)
	}

	// RestoreInstant and RestoreBatch(After: true) on named view "corp"!
	_, vRuleRes1, err := s.CreateGenerateRule(ctx, fwd, "corp", GenerateRule{
		ID: "v-r1", Mode: "range", Start: 1, Stop: 10, LHS: "c1-$", TTL: 300, Type: "A", RHS: "10.0.1.$",
	}, meta)
	if err != nil {
		t.Fatal(err)
	}
	_, vRuleRes2, err := s.CreateGenerateRule(ctx, fwd, "corp", GenerateRule{
		ID: "v-r2", Mode: "range", Start: 1, Stop: 10, LHS: "c2-$", TTL: 300, Type: "A", RHS: "10.0.2.$",
	}, meta)
	if err != nil {
		t.Fatal(err)
	}
	// RestoreInstant back to vRuleRes1 on named view "corp" removes v-r2 while keeping v-r1!
	viCorp, _ := s.ViewInfo(fwd, "corp")
	if _, err := s.Restore(ctx, Restore{
		Author: "admin", Source: SourceAPI, Zone: ZoneViewKey(fwd, "corp"), Scope: RestoreInstant, Batch: vRuleRes1.Version, Newest: viCorp.Newest,
	}); err != nil {
		t.Fatalf("RestoreInstant on named view: %v", err)
	}
	if _, err := s.GetGenerateRule(ctx, fwd, "corp", "v-r2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("v-r2 should be deleted after RestoreInstant: %v", err)
	}
	// RestoreBatch(After: true) on vRuleRes2 brings v-r2 back!
	viCorp2, _ := s.ViewInfo(fwd, "corp")
	if _, err := s.Restore(ctx, Restore{
		Author: "admin", Source: SourceAPI, Zone: ZoneViewKey(fwd, "corp"), Scope: RestoreBatch, Batch: vRuleRes2.Version, After: true, Newest: viCorp2.Newest,
	}); err != nil {
		t.Fatalf("RestoreBatch(After: true) on named view: %v", err)
	}
	if _, err := s.GetGenerateRule(ctx, fwd, "corp", "v-r2"); err != nil {
		t.Fatalf("v-r2 not restored by RestoreBatch(After: true): %v", err)
	}

	// Delete named view "corp" -> rev's p-corp-1/p-corp-2 emit "paired target view ... does not exist" warning!
	corpItem, _ := s.Item(ctx, ZoneViewKey(fwd, "corp"))
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: ZoneViewKey(fwd, "corp"), Base: corpItem.Version}},
	}); err != nil {
		t.Fatal(err)
	}
	if g1, _ := s.GetGenerateRule(ctx, rev, "", "p-corp-1"); !strings.Contains(g1.Warning, "paired target view") {
		t.Fatalf("expected missing linked view warning, got %+v", g1)
	}

	// 6. Apply corrupted / uncompilable / mispaired remote KindGenerateRule batches (D-0034 resilience).
	remote := ServerID(0x7777)
	revRow, _ := s.Item(ctx, ZoneKey(rev))
	now := s.now().UTC()
	verBase := Version{Time: milliseconds(now) + 1000, Counter: 1, Server: remote}
	if _, err := s.Apply(ctx, Batch{
		BatchInfo: BatchInfo{Origin: remote, Seq: 1, Version: verBase, Author: "peer", Source: SourceAPI, Time: now},
		Changes: []Change{
			{
				Key: GenerateRuleKey(rev, "", "future-bad-compile"), Op: OpPut,
				Created: Creations{Zone: revRow.Version},
				Value:   Value{Data: json.RawMessage(`{"mode":"future-mode","type":"PTR"}`)},
			},
			{
				Key: GenerateRuleKey(rev, "", "future-no-linked-zone"), Op: OpPut,
				Created: Creations{Zone: revRow.Version},
				Value:   Value{Data: json.RawMessage(`{"mode":"range","start":1,"stop":5,"lhs":"$","ttl":300,"type":"PTR","rhs":"x-$.edge.example.","linked_pair":true}`)},
			},
			{
				Key: GenerateRuleKey(rev, "", "future-sec-target"), Op: OpPut,
				Created: Creations{Zone: revRow.Version},
				Value:   Value{Data: json.RawMessage(`{"mode":"range","start":1,"stop":5,"lhs":"$","ttl":300,"type":"PTR","rhs":"x-$.sec-edge.example.","linked_pair":true,"linked_zone":"sec-edge.example."}`)},
			},
		},
	}); err != nil {
		t.Fatalf("Apply future/uncompilable generate rules: %v", err)
	}
	if bad, err := s.GetGenerateRule(ctx, rev, "", "future-bad-compile"); err != nil || bad.Status != GenerateStatusSuspended || bad.Warning == "" {
		t.Fatalf("future-bad-compile = (%+v, %v), want suspended + warning", bad, err)
	}
	if noLZ, err := s.GetGenerateRule(ctx, rev, "", "future-no-linked-zone"); err != nil || !strings.Contains(noLZ.Warning, "not configured") {
		t.Fatalf("future-no-linked-zone = (%+v, %v)", noLZ, err)
	}
	if secT, err := s.GetGenerateRule(ctx, rev, "", "future-sec-target"); err != nil || !strings.Contains(secT.Warning, "must be primary") {
		t.Fatalf("future-sec-target = (%+v, %v)", secT, err)
	}
	revWarns := s.GenerateWarnings(rev, "", 4096)
	if !slices.ContainsFunc(revWarns, func(w GenerateWarning) bool { return w.Code == GenerateWarnRuleInvalid }) {
		t.Fatalf("GenerateWarnings missing GenerateWarnRuleInvalid: %+v", revWarns)
	}

	// 7. CommitZoneImportWithGenerate error paths.
	if _, err := s.CommitZoneImportWithGenerate(ctx, ZoneImportWithGenerateRequest{Author: "admin", Source: SourceAPI}); !errors.Is(err, ErrKind) {
		t.Fatalf("CommitZoneImportWithGenerate root = %v", err)
	}
	if _, err := s.CommitZoneImportWithGenerate(ctx, ZoneImportWithGenerateRequest{Author: "admin", Source: SourceAPI, Zone: fwd, View: "default"}); !errors.Is(err, ErrViewData) {
		t.Fatalf("CommitZoneImportWithGenerate bad view = %v", err)
	}
	if _, err := s.CommitZoneImportWithGenerate(ctx, ZoneImportWithGenerateRequest{Author: "admin", Source: SourceAPI, Zone: fwd}); !errors.Is(err, ErrNoItems) {
		t.Fatalf("CommitZoneImportWithGenerate empty = %v", err)
	}
	if _, err := s.CommitZoneImportWithGenerate(ctx, ZoneImportWithGenerateRequest{
		Author: "admin", Source: SourceAPI, Zone: fwd,
		GenerateRules: []GenerateRule{
			{ID: "dup", Mode: "range", Start: 1, Stop: 2, LHS: "a-$", Type: "A", RHS: "192.0.2.$"},
			{ID: "dup", Mode: "range", Start: 1, Stop: 2, LHS: "b-$", Type: "A", RHS: "192.0.2.$"},
		},
	}); !errors.Is(err, ErrRepeated) {
		t.Fatalf("CommitZoneImportWithGenerate dup IDs = %v", err)
	}
	if _, err := s.CommitZoneImportWithGenerate(ctx, ZoneImportWithGenerateRequest{
		Author: "admin", Source: SourceAPI, Zone: fwd, Allowed: func(context.Context) error { return deniedErr },
	}); !errors.Is(err, deniedErr) {
		t.Fatalf("CommitZoneImportWithGenerate denied = %v", err)
	}
	if _, err := s.CommitZoneImportWithGenerate(ctx, ZoneImportWithGenerateRequest{
		Author: "admin", Source: SourceAPI, Zone: fwd,
		GenerateRules: []GenerateRule{{ID: "bad/id", Mode: "range", Start: 1, Stop: 2, LHS: "a-$", Type: "A", RHS: "192.0.2.$"}},
	}); !errors.Is(err, ErrText) {
		t.Fatalf("CommitZoneImportWithGenerate bad id = %v", err)
	}
	if _, err := s.CommitZoneImportWithGenerate(ctx, ZoneImportWithGenerateRequest{
		Author: "admin", Source: SourceAPI, Zone: fwd,
		GenerateRules: []GenerateRule{{ID: "bad-spec", Mode: "bogus", Type: "A"}},
	}); !errors.Is(err, dns.ErrGenerateSyntax) {
		t.Fatalf("CommitZoneImportWithGenerate bad spec = %v", err)
	}
	// Exceeding 128 rules via CommitZoneImportWithGenerate without replace -> ErrGenerateLimit.
	tooMany := make([]GenerateRule, MaxGenerateRulesPerZone+1)
	for i := range tooMany {
		tooMany[i] = GenerateRule{Mode: "range", Start: 1, Stop: 1, LHS: fmt.Sprintf("tm%d-$", i), Type: "A", RHS: "192.0.2.1"}
	}
	if _, err := s.CommitZoneImportWithGenerate(ctx, ZoneImportWithGenerateRequest{
		Author: "admin", Source: SourceAPI, Zone: fwd, GenerateRules: tooMany,
	}); !errors.Is(err, ErrGenerateLimit) {
		t.Fatalf("CommitZoneImportWithGenerate >128 = %v, want ErrGenerateLimit", err)
	}
	// Replace with empty slice on a zone that already has rules deletes all rules!
	if _, _, err := s.CreateGenerateRule(ctx, fwd, "", GenerateRule{
		ID: "to-clear", Mode: "range", Start: 1, Stop: 2, LHS: "c-$", Type: "A", RHS: "192.0.2.$",
	}, meta); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ImportGenerateRules(ctx, fwd, "", nil, true, meta); err != nil {
		t.Fatalf("ImportGenerateRules clear all = %v", err)
	}
	if _, err := s.GetGenerateRule(ctx, fwd, "", "to-clear"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("to-clear should have been removed by replace=true empty import: %v", err)
	}
}

func TestGeneratePairedSerialAdvanceAndAutoPTRSignedBump(t *testing.T) {
	ctx := t.Context()
	s := openTestStore(t)
	meta := GenerateWriteMeta{Author: "admin", Source: SourceAPI}

	rev := createTestPrimaryZone(t, s, "2.0.192.in-addr.arpa.")
	fwd := createTestPrimaryZone(t, s, "serialpair.example.")
	vd, err := EncodeViewData(ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: ZoneViewKey(fwd, "corp"), Value: Value{Data: vd}}},
	}); err != nil {
		t.Fatal(err)
	}

	readServedSOASerial := func(z dns.Name, view string) uint32 {
		t.Helper()
		served := s.ServedSnapshot().ZoneForView(z, view)
		if served == nil {
			t.Fatalf("ZoneForView(%s, %q) = nil", z, view)
		}
		rr, ok := served.FindSet(z, dns.TypeSOA)
		if !ok || rr.Len() == 0 {
			t.Fatalf("SOA missing on (%s, %q)", z, view)
		}
		for rec := range rr.Records() {
			soa, err := dns.ReadSOA(rec.Data)
			if err != nil {
				t.Fatalf("ReadSOA: %v", err)
			}
			return soa.Serial
		}
		return 0
	}

	// 1. M-1 (default view): create, update, and delete linked_pair on rev advances fwd's SOA serial monotonically and records IXFR diffs!
	ser0 := s.ZoneSerial(fwd)
	if got := readServedSOASerial(fwd, ""); got != ser0 {
		t.Fatalf("initial served SOA serial = %d, want %d", got, ser0)
	}
	_, rCreate, err := s.CreateGenerateRule(ctx, rev, "", GenerateRule{
		ID: "sp-def", Mode: "range", Start: 1, Stop: 10, LHS: "$", TTL: 300, Type: "PTR",
		RHS: "h-$.serialpair.example.", LinkedPair: true, LinkedZone: "serialpair.example.",
	}, meta)
	if err != nil {
		t.Fatalf("CreateGenerateRule linked_pair default: %v", err)
	}
	ser1 := s.ZoneSerial(fwd)
	if !dns.SerialGreater(ser1, ser0) || readServedSOASerial(fwd, "") != ser1 {
		t.Fatalf("paired default zone SOA serial did not advance on create: %d -> %d (served=%d)", ser0, ser1, readServedSOASerial(fwd, ""))
	}
	if diffs, cont, err := s.IXFRDiffs(ctx, fwd, ser0); err != nil || !cont || len(diffs) == 0 {
		t.Fatalf("paired default zone IXFRDiffs after create = (%d, %v, %v)", len(diffs), cont, err)
	}

	_, rUpdate, err := s.UpdateGenerateRule(ctx, rev, "", "sp-def", GenerateRule{
		Mode: "range", Start: 1, Stop: 20, LHS: "$", TTL: 600, Type: "PTR",
		RHS: "h-$.serialpair.example.", LinkedPair: true, LinkedZone: "serialpair.example.",
	}, rCreate.Version, meta)
	if err != nil {
		t.Fatalf("UpdateGenerateRule linked_pair default: %v", err)
	}
	ser2 := s.ZoneSerial(fwd)
	if !dns.SerialGreater(ser2, ser1) || readServedSOASerial(fwd, "") != ser2 {
		t.Fatalf("paired default zone SOA serial did not advance on update: %d -> %d (served=%d)", ser1, ser2, readServedSOASerial(fwd, ""))
	}

	if _, err := s.DeleteGenerateRule(ctx, rev, "", "sp-def", GenerateWriteMeta{
		Author: "admin", Source: SourceAPI, IfMatch: rUpdate.Version,
	}); err != nil {
		t.Fatalf("DeleteGenerateRule linked_pair default: %v", err)
	}
	ser3 := s.ZoneSerial(fwd)
	if !dns.SerialGreater(ser3, ser2) || readServedSOASerial(fwd, "") != ser3 {
		t.Fatalf("paired default zone SOA serial did not advance on delete: %d -> %d (served=%d)", ser2, ser3, readServedSOASerial(fwd, ""))
	}
	if diffs, cont, err := s.IXFRDiffs(ctx, fwd, ser0); err != nil || !cont || len(diffs) < 3 {
		t.Fatalf("paired default zone IXFRDiffs across create/update/delete = (%d, %v, %v), want >=3 continuous", len(diffs), cont, err)
	}

	// 2. M-1 (named view): create, update, and delete linked_pair targeting named view "corp" advances corp's SOA serial!
	vSer0 := readServedSOASerial(fwd, "corp")
	_, rvCreate, err := s.CreateGenerateRule(ctx, rev, "", GenerateRule{
		ID: "sp-view", Mode: "range", Start: 1, Stop: 10, LHS: "$", TTL: 300, Type: "PTR",
		RHS: "v-$.serialpair.example.", LinkedPair: true, LinkedZone: "serialpair.example.", LinkedView: "corp",
	}, meta)
	if err != nil {
		t.Fatalf("CreateGenerateRule linked_pair named view: %v", err)
	}
	vSer1 := readServedSOASerial(fwd, "corp")
	if !dns.SerialGreater(vSer1, vSer0) {
		t.Fatalf("paired named view SOA serial did not advance on create: %d -> %d", vSer0, vSer1)
	}
	_, rvUpdate, err := s.UpdateGenerateRule(ctx, rev, "", "sp-view", GenerateRule{
		Mode: "range", Start: 1, Stop: 25, LHS: "$", TTL: 900, Type: "PTR",
		RHS: "v-$.serialpair.example.", LinkedPair: true, LinkedZone: "serialpair.example.", LinkedView: "corp",
	}, rvCreate.Version, meta)
	if err != nil {
		t.Fatalf("UpdateGenerateRule linked_pair named view: %v", err)
	}
	vSer2 := readServedSOASerial(fwd, "corp")
	if !dns.SerialGreater(vSer2, vSer1) {
		t.Fatalf("paired named view SOA serial did not advance on update: %d -> %d", vSer1, vSer2)
	}
	if _, err := s.DeleteGenerateRule(ctx, rev, "", "sp-view", GenerateWriteMeta{
		Author: "admin", Source: SourceAPI, IfMatch: rvUpdate.Version,
	}); err != nil {
		t.Fatalf("DeleteGenerateRule linked_pair named view: %v", err)
	}
	vSer3 := readServedSOASerial(fwd, "corp")
	if !dns.SerialGreater(vSer3, vSer2) {
		t.Fatalf("paired named view SOA serial did not advance on delete: %d -> %d", vSer2, vSer3)
	}

	// 3. B-1: CheckLinkedZone infrastructure/cancellation errors during inference MUST propagate (not be swallowed).
	infraErr := errors.New("backend auth unavailable")
	if _, _, err := s.CreateGenerateRule(ctx, rev, "", GenerateRule{
		Mode: "range", Start: 1, Stop: 5, LHS: "$", TTL: 300, Type: "PTR",
		RHS: "h-$.serialpair.example.", LinkedPair: true,
	}, GenerateWriteMeta{
		Author: "admin", Source: SourceAPI,
		CheckLinkedZone: func(context.Context, dns.Name, string) error { return infraErr },
	}); !errors.Is(err, infraErr) {
		t.Fatalf("inference CheckLinkedZone infra error = %v, want %v", err, infraErr)
	}

	// 4. B-2: AutoPTR toggle on a DNSSEC-enabled zone advances SOA serial and records IXFR diff!
	ecKey, err := dnssec.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ecPub := ecKey.Public().AppendData(nil)
	ecSec := ecKey.Secret()
	ecKey.Clear()
	defer clear(ecSec)

	dRev, _ := s.DNSSEC(ZoneKey(rev))
	if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(rev), Base: dRev.Version,
		Action: EnableDNSSEC, Denial: DenialNSEC3,
		NewKey: NewDNSSECKey{Algorithm: dnssec.Algorithm, PublicKey: ecPub, Private: Private(ecSec)},
	}); err != nil {
		t.Fatalf("EnableDNSSEC rev: %v", err)
	}
	revSerBefore := s.ZoneSerial(rev)
	revZI, _ := s.ZoneInfo(ZoneKey(rev))
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(rev), Base: revZI.Version,
		SetAutoPTR: true, AutoPTR: &AutoPTRConfig{Enabled: true, Suffix: "serialpair.example."},
	}); err != nil {
		t.Fatalf("SetZoneOptions auto_ptr on signed zone: %v", err)
	}
	revSerAfter := s.ZoneSerial(rev)
	if !dns.SerialGreater(revSerAfter, revSerBefore) || readServedSOASerial(rev, "") != revSerAfter {
		t.Fatalf("signed AutoPTR enable did not advance SOA serial: %d -> %d (served=%d)", revSerBefore, revSerAfter, readServedSOASerial(rev, ""))
	}
	if diffs, cont, err := s.IXFRDiffs(ctx, rev, revSerBefore); err != nil || !cont || len(diffs) == 0 {
		t.Fatalf("signed AutoPTR IXFRDiffs = (%d, %v, %v), want >=1 continuous", len(diffs), cont, err)
	}
}
