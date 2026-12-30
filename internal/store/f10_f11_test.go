package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func mustParseRR(t *testing.T, owner dns.Name, typ dns.Type, ttl uint32, vals []string, origin dns.Name) dns.RRset {
	t.Helper()
	rr, err := dns.ParseRRset(owner, typ, ttl, vals, origin)
	if err != nil {
		t.Fatalf("ParseRRset(%s %s %v): %v", owner, typ, vals, err)
	}
	return rr
}

func createTestPrimaryZone(t *testing.T, s *Store, zoneName string) dns.Name {
	t.Helper()
	z := name(zoneName)
	soa := mustParseRR(t, z, dns.TypeSOA, 3600, []string{"ns1 admin 1 3600 600 86400 300"}, z)
	ns := mustParseRR(t, z, dns.TypeNS, 3600, []string{"ns1." + strings.TrimSuffix(zoneName, ".") + "."}, z)
	_, err := s.Commit(t.Context(), Edit{
		Author: "admin",
		Source: SourceAPI,
		Items: []EditItem{
			{Key: ZoneKey(z), Value: Value{Data: []byte(`{}`)}},
			{Key: RRsetKey(z, z, dns.TypeSOA), Value: Value{RRset: &soa}},
			{Key: RRsetKey(z, z, dns.TypeNS), Value: Value{RRset: &ns}},
		},
	})
	if err != nil {
		t.Fatalf("create zone %s: %v", zoneName, err)
	}
	return z
}

func TestF8ManagedUnsignedZONEMDAndIXFR(t *testing.T) {
	ctx := t.Context()
	s, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	z := createTestPrimaryZone(t, s, "zonemd.example.")
	dummyHex := strings.Repeat("00", 48)
	zmd := mustParseRR(t, z, dns.TypeZONEMD, 3600, []string{"1 1 1 " + dummyHex}, z)
	www := mustParseRR(t, name("www.zonemd.example."), dns.TypeA, 300, []string{"192.0.2.10"}, z)
	res1, err := s.Commit(ctx, Edit{
		Author: "admin",
		Source: SourceAPI,
		Items: []EditItem{
			{Key: RRsetKey(z, z, dns.TypeZONEMD), Value: Value{RRset: &zmd}},
			{Key: RRsetKey(z, name("www.zonemd.example."), dns.TypeA), Value: Value{RRset: &www}},
		},
	})
	if err != nil {
		t.Fatalf("add ZONEMD: %v", err)
	}
	served := s.Zones().Find(z, dns.TypeZONEMD)
	if err := dns.VerifyZONEMD(served); err != nil {
		t.Fatalf("VerifyZONEMD after initial add: %v", err)
	}
	zi1, _ := s.ZoneInfo(ZoneKey(z))

	// Patch www A: ZONEMD must automatically recompute and IXFR diff must record the updated ZONEMD!
	www2 := mustParseRR(t, name("www.zonemd.example."), dns.TypeA, 300, []string{"192.0.2.20"}, z)
	if _, err := s.Commit(ctx, Edit{
		Author: "admin",
		Source: SourceAPI,
		Items: []EditItem{
			{Key: RRsetKey(z, name("www.zonemd.example."), dns.TypeA), Base: res1.Version, Value: Value{RRset: &www2}},
		},
	}); err != nil {
		t.Fatalf("patch www A: %v", err)
	}
	served2 := s.Zones().Find(z, dns.TypeZONEMD)
	if err := dns.VerifyZONEMD(served2); err != nil {
		t.Fatalf("VerifyZONEMD after patchZone: %v", err)
	}
	diffs, continuous, err := s.IXFRDiffs(ctx, z, zi1.Serial)
	if err != nil || !continuous || len(diffs) != 1 {
		t.Fatalf("IXFRDiffs: continuous=%v len=%d err=%v", continuous, len(diffs), err)
	}
	hasAddedZONEMD := false
	for _, s := range diffs[0].Added {
		if s.Type == dns.TypeZONEMD && s.Name.Equal(z) {
			hasAddedZONEMD = true
		}
	}
	if !hasAddedZONEMD {
		t.Fatalf("IXFR diff missing recomputed ZONEMD: %+v", diffs[0])
	}
}

func TestF10RRsetMetaDisabledAutoHintsSyncPTRAndWeights(t *testing.T) {
	ctx := t.Context()
	s, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	z := createTestPrimaryZone(t, s, "example.com.")
	rev := createTestPrimaryZone(t, s, "2.0.192.in-addr.arpa.")
	ziBefore, _ := s.ZoneInfo(ZoneKey(z))

	// 1. Plain RRset edit without metadata must NOT change KindZone.Version.
	plainA := mustParseRR(t, name("plain.example.com."), dns.TypeA, 300, []string{"192.0.2.5"}, z)
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{
		{EditItem: EditItem{Key: RRsetKey(z, name("plain.example.com."), dns.TypeA), Value: Value{RRset: &plainA}}},
	}, nil, nil); err != nil {
		t.Fatalf("plain CommitRRsets: %v", err)
	}
	ziAfterPlain, _ := s.ZoneInfo(ZoneKey(z))
	if ziAfterPlain.Version != ziBefore.Version {
		t.Fatalf("plain RRset edit modified zone version: %s -> %s", ziBefore.Version, ziAfterPlain.Version)
	}

	// 2. Disabling apex SOA or NS is refused.
	soa := mustParseRR(t, z, dns.TypeSOA, 3600, []string{"ns1 admin 1 3600 600 86400 300"}, z)
	soaItem, _ := s.Item(ctx, RRsetKey(z, z, dns.TypeSOA))
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{
		{
			EditItem: EditItem{Key: RRsetKey(z, z, dns.TypeSOA), Base: soaItem.Version, Value: Value{RRset: &soa}},
			Meta:     &RRsetMetaPatch{SetDisabled: true, Disabled: true},
		},
	}, nil, nil); !errors.Is(err, ErrDisableApex) {
		t.Fatalf("disabling apex SOA: got %v, want ErrDisableApex", err)
	}

	// 3. Put disabled RRset with comment: excluded from DNS zone, still visible in ZoneInfo/SetsAfter/SetDetails.
	disName := name("hidden.example.com.")
	disA := mustParseRR(t, disName, dns.TypeA, 300, []string{"192.0.2.99"}, z)
	exp := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	resDis, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{
		{
			EditItem: EditItem{Key: RRsetKey(z, disName, dns.TypeA), Value: Value{RRset: &disA}},
			Meta: &RRsetMetaPatch{
				SetDisabled:  true,
				Disabled:     true,
				SetComment:   true,
				Comment:      "staging only",
				SetExpiresAt: true,
				ExpiresAt:    &exp,
			},
		},
	}, nil, nil)
	if err != nil {
		t.Fatalf("put disabled RRset: %v", err)
	}
	if r := s.Zones().Find(z, dns.TypeA).Lookup(disName, dns.TypeA); r.Kind != dns.NoName {
		t.Fatalf("disabled RRset leaked into served zone: %v", r.Kind)
	}
	zi, _ := s.ZoneInfo(ZoneKey(z))
	foundInSetsAfter := false
	for id, active := range zi.SetsAfter(SetID{}) {
		if id.Name.Equal(disName) && id.Type == dns.TypeA && active {
			foundInSetsAfter = true
		}
	}
	if !foundInSetsAfter {
		t.Fatal("disabled RRset missing from ZoneInfo.SetsAfter")
	}
	details, _, err := s.SetDetails(ctx, ZoneKey(z), []SetID{{Name: disName, Type: dns.TypeA}}, 65536)
	if err != nil || len(details) != 1 || !details[0].Meta.Disabled || details[0].Meta.Comment != "staging only" || details[0].Meta.ExpiresAt == nil {
		t.Fatalf("SetDetails for disabled RRset: %+v err=%v", details, err)
	}

	// Re-enabling makes it immediately visible in DNS.
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{
		{
			EditItem: EditItem{Key: RRsetKey(z, disName, dns.TypeA), Base: resDis.Version, Value: Value{RRset: &disA}},
			Meta:     &RRsetMetaPatch{SetDisabled: true, Disabled: false},
		},
	}, nil, nil); err != nil {
		t.Fatalf("re-enable RRset: %v", err)
	}
	if r := s.Zones().Find(z, dns.TypeA).Lookup(disName, dns.TypeA); r.Kind != dns.Found {
		t.Fatalf("re-enabled RRset not found in served zone: %v", r.Kind)
	}

	// 4. AutoHints: HTTPS record with auto_hints gets ipv4hint automatically, and updates when A changes.
	webName := name("web.example.com.")
	webA := mustParseRR(t, webName, dns.TypeA, 300, []string{"192.0.2.42"}, z)
	webHTTPS := mustParseRR(t, webName, dns.TypeHTTPS, 300, []string{`1 . alpn="h2"`}, z)
	resWeb, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{
		{
			EditItem: EditItem{Key: RRsetKey(z, webName, dns.TypeA), Value: Value{RRset: &webA}},
			Meta:     &RRsetMetaPatch{SyncPTR: true},
		},
		{
			EditItem: EditItem{Key: RRsetKey(z, webName, dns.TypeHTTPS), Value: Value{RRset: &webHTTPS}},
			Meta:     &RRsetMetaPatch{SetAutoHints: true, AutoHints: true},
		},
	}, nil, nil)
	if err != nil {
		t.Fatalf("commit web A + HTTPS + sync_ptr: %v", err)
	}
	httpsLookup := s.Zones().Find(z, dns.TypeHTTPS).Lookup(webName, dns.TypeHTTPS)
	if httpsLookup.Kind != dns.Found {
		t.Fatalf("web HTTPS not found")
	}
	var httpsText string
	for rec := range httpsLookup.Set.Records() {
		httpsText = string(dns.AppendData(nil, dns.TypeHTTPS, rec.Data))
	}
	if !strings.Contains(httpsText, "ipv4hint=192.0.2.42") {
		t.Fatalf("HTTPS missing auto ipv4hint: %q", httpsText)
	}
	// SyncPTR must have created 42.2.0.192.in-addr.arpa. PTR web.example.com.
	ptrName := name("42.2.0.192.in-addr.arpa.")
	ptrLookup := s.Zones().Find(rev, dns.TypePTR).Lookup(ptrName, dns.TypePTR)
	if ptrLookup.Kind != dns.Found {
		t.Fatalf("sync_ptr did not create PTR in %s: %v", rev, ptrLookup.Kind)
	}

	// Updating web A to 192.0.2.43 with sync_ptr refreshes HTTPS ipv4hint AND moves PTR from .42 to .43!
	webA2 := mustParseRR(t, webName, dns.TypeA, 300, []string{"192.0.2.43"}, z)
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{
		{
			EditItem: EditItem{Key: RRsetKey(z, webName, dns.TypeA), Base: resWeb.Version, Value: Value{RRset: &webA2}},
			Meta:     &RRsetMetaPatch{SyncPTR: true},
		},
	}, nil, nil); err != nil {
		t.Fatalf("update web A: %v", err)
	}
	httpsLookup2 := s.Zones().Find(z, dns.TypeHTTPS).Lookup(webName, dns.TypeHTTPS)
	for rec := range httpsLookup2.Set.Records() {
		httpsText = string(dns.AppendData(nil, dns.TypeHTTPS, rec.Data))
	}
	if !strings.Contains(httpsText, "ipv4hint=192.0.2.43") || strings.Contains(httpsText, "192.0.2.42") {
		t.Fatalf("HTTPS ipv4hint not refreshed after A update: %q", httpsText)
	}
	if r := s.Zones().Find(rev, dns.TypePTR).Lookup(ptrName, dns.TypePTR); r.Kind != dns.NoName {
		t.Fatalf("old PTR .42 should be removed after IP change, got %v", r.Kind)
	}
	if r := s.Zones().Find(rev, dns.TypePTR).Lookup(name("43.2.0.192.in-addr.arpa."), dns.TypePTR); r.Kind != dns.Found {
		t.Fatalf("new PTR .43 missing after IP change, got %v", r.Kind)
	}

	// SyncPTR permission refusal aborts the whole commit atomically.
	permErr := errors.New("forbidden reverse zone")
	webA3 := mustParseRR(t, webName, dns.TypeA, 300, []string{"192.0.2.44"}, z)
	curWebA, _ := s.Item(ctx, RRsetKey(z, webName, dns.TypeA))
	if _, err := s.CommitRRsets(ctx, "editor", SourceAPI, false, []RRsetEdit{
		{
			EditItem: EditItem{Key: RRsetKey(z, webName, dns.TypeA), Base: curWebA.Version, Value: Value{RRset: &webA3}},
			Meta:     &RRsetMetaPatch{SyncPTR: true},
		},
	}, nil, func(_ context.Context, revZone, _ dns.Name) error {
		if revZone.Equal(rev) {
			return permErr
		}
		return nil
	}); !errors.Is(err, permErr) {
		t.Fatalf("sync_ptr permission check: got %v, want %v", err, permErr)
	}

	// 5. Weighted Round Robin pre-compiled in ServedSnapshot.
	lbName := name("lb.example.com.")
	lbA := mustParseRR(t, lbName, dns.TypeA, 60, []string{"192.0.2.1", "192.0.2.2"}, z)
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{
		{
			EditItem: EditItem{Key: RRsetKey(z, lbName, dns.TypeA), Value: Value{RRset: &lbA}},
			Meta:     &RRsetMetaPatch{SetWeights: true, Weights: []uint32{1, 9}},
		},
	}, nil, nil); err != nil {
		t.Fatalf("commit weighted RRset: %v", err)
	}
	snap := s.ServedSnapshot()
	servedZ := snap.Zones.Find(z, dns.TypeA)
	pool := snap.WeightedPool(servedZ, lbName, dns.TypeA)
	if pool == nil || pool.TotalWeight() != 10 || pool.Len() != 2 {
		t.Fatalf("ServedSnapshot.WeightedPool: %v", pool)
	}
}

func TestF11ZoneAliasTemplateAutoPTRAndDNSSECMutualExclusion(t *testing.T) {
	ctx := t.Context()
	s, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	src := createTestPrimaryZone(t, s, "source.example.")
	alias := createTestPrimaryZone(t, s, "alias.example.")
	tpl := createTestPrimaryZone(t, s, "tpl.example.")
	app := createTestPrimaryZone(t, s, "app.example.")
	rev := createTestPrimaryZone(t, s, "2.0.192.in-addr.arpa.")

	// Populate source and template records.
	srcWWW := mustParseRR(t, name("www.source.example."), dns.TypeA, 300, []string{"192.0.2.100"}, src)
	tplCAA := mustParseRR(t, tpl, dns.TypeCAA, 3600, []string{`0 issue "letsencrypt.org"`}, tpl)
	tplWWW := mustParseRR(t, name("www.tpl.example."), dns.TypeA, 300, []string{"192.0.2.200"}, tpl)
	appWWW := mustParseRR(t, name("www.app.example."), dns.TypeA, 300, []string{"192.0.2.201"}, app)
	if _, err := s.Commit(ctx, Edit{
		Author: "admin",
		Source: SourceAPI,
		Items: []EditItem{
			{Key: RRsetKey(src, name("www.source.example."), dns.TypeA), Value: Value{RRset: &srcWWW}},
			{Key: RRsetKey(tpl, tpl, dns.TypeCAA), Value: Value{RRset: &tplCAA}},
			{Key: RRsetKey(tpl, name("www.tpl.example."), dns.TypeA), Value: Value{RRset: &tplWWW}},
			{Key: RRsetKey(app, name("www.app.example."), dns.TypeA), Value: Value{RRset: &appWWW}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Configure alias.example -> alias_of source.example.
	aliasZI, _ := s.ZoneInfo(ZoneKey(alias))
	srcStr := "source.example"
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(alias), Base: aliasZI.Version,
		SetAliasOf: true, AliasOf: &srcStr,
	}); err != nil {
		t.Fatalf("SetZoneOptions alias_of: %v", err)
	}
	if r := s.Zones().Find(alias, dns.TypeA).Lookup(name("www.alias.example."), dns.TypeA); r.Kind != dns.Found {
		t.Fatalf("alias zone missing mirrored www A: %v", r.Kind)
	}

	// Updating source.example automatically updates alias.example!
	srcAPI := mustParseRR(t, name("api.source.example."), dns.TypeA, 300, []string{"192.0.2.101"}, src)
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: RRsetKey(src, name("api.source.example."), dns.TypeA), Value: Value{RRset: &srcAPI}}},
	}); err != nil {
		t.Fatal(err)
	}
	if r := s.Zones().Find(alias, dns.TypeA).Lookup(name("api.alias.example."), dns.TypeA); r.Kind != dns.Found {
		t.Fatalf("alias zone did not auto-refresh when source changed: %v", r.Kind)
	}

	// Cycle detection: source.example cannot alias alias.example!
	srcZI, _ := s.ZoneInfo(ZoneKey(src))
	aliasStr := "alias.example"
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(src), Base: srcZI.Version,
		SetAliasOf: true, AliasOf: &aliasStr,
	}); !errors.Is(err, ErrZoneAliasCycle) {
		t.Fatalf("alias cycle should fail with ErrZoneAliasCycle, got %v", err)
	}

	// Configure app.example -> template tpl.example (merges CAA, preserves app's own www A).
	appZI, _ := s.ZoneInfo(ZoneKey(app))
	tplStr := "tpl.example"
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(app), Base: appZI.Version,
		SetTemplate: true, Template: &tplStr,
	}); err != nil {
		t.Fatalf("SetZoneOptions template: %v", err)
	}
	appServed := s.Zones().Find(app, dns.TypeCAA)
	if r := appServed.Lookup(app, dns.TypeCAA); r.Kind != dns.Found {
		t.Fatalf("template CAA missing in app.example: %v", r.Kind)
	}
	var gotAppIP string
	appA := appServed.Lookup(name("www.app.example."), dns.TypeA)
	for rec := range appA.Set.Records() {
		gotAppIP = string(dns.AppendData(nil, dns.TypeA, rec.Data))
	}
	if gotAppIP != "192.0.2.201" {
		t.Fatalf("template overrode app www A: got %q, want 192.0.2.201", gotAppIP)
	}

	// Configure Auto-PTR on unsigned reverse zone.
	revZI, _ := s.ZoneInfo(ZoneKey(rev))
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(rev), Base: revZI.Version,
		SetAutoPTR: true,
		AutoPTR:    &AutoPTRConfig{Enabled: true, Prefix: "dyn-", Suffix: "isp.example.net", Separator: "-", TTL: 300},
	}); err != nil {
		t.Fatalf("SetZoneOptions auto_ptr: %v", err)
	}
	if ap := s.ServedSnapshot().AutoPTR(rev); ap == nil || ap.TTL != 300 {
		t.Fatalf("ServedSnapshot.AutoPTR missing: %+v", ap)
	}

	// D-0072 (reopening D-0057): enabling DNSSEC on a zone with Auto-PTR active is now ALLOWED
	// (on-the-fly DNSSEC signing + RFC 4470 NSEC), and AutoPTR remains compiled in ServedSnapshot!
	dState, err := s.DNSSEC(ZoneKey(rev))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(rev), Base: dState.Version,
		Action: EnableDNSSEC, Denial: DenialNSEC3,
		NewKey: NewDNSSECKey{Algorithm: 13, PublicKey: make([]byte, 68), Private: Private("dummy-secret-material-32-bytes!!")},
	}); err != nil {
		t.Fatalf("EnableDNSSEC with AutoPTR active: got %v, want nil (D-0072)", err)
	}
	if ap := s.ServedSnapshot().AutoPTR(rev); ap == nil || ap.TTL != 300 {
		t.Fatalf("ServedSnapshot.AutoPTR must remain active with DNSSEC enabled: %+v", ap)
	}

	// Clearing and re-enabling Auto-PTR while DNSSEC is active is also allowed (D-0072)!
	revZI2, _ := s.ZoneInfo(ZoneKey(rev))
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(rev), Base: revZI2.Version,
		SetAutoPTR: true, AutoPTR: nil,
	}); err != nil {
		t.Fatalf("clear auto_ptr: %v", err)
	}
	if ap := s.ServedSnapshot().AutoPTR(rev); ap != nil {
		t.Fatalf("ServedSnapshot.AutoPTR should be nil after clearing: %+v", ap)
	}
	revZI3, _ := s.ZoneInfo(ZoneKey(rev))
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(rev), Base: revZI3.Version,
		SetAutoPTR: true, AutoPTR: &AutoPTRConfig{Enabled: true, Suffix: "isp.example.net"},
	}); err != nil {
		t.Fatalf("SetZoneOptions auto_ptr with DNSSEC active: got %v, want nil (D-0072)", err)
	}
	if ap := s.ServedSnapshot().AutoPTR(rev); ap == nil {
		t.Fatal("ServedSnapshot.AutoPTR should be recompiled with DNSSEC active")
	}

	// SetZoneOptions validation edge cases & clearing disabled/alias_of/template.
	aliasZI2, _ := s.ZoneInfo(ZoneKey(alias))
	empty := ""
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(alias), Base: aliasZI2.Version,
		SetDisabled: true, Disabled: true,
		SetAliasOf: true, AliasOf: &empty,
	}); err != nil {
		t.Fatalf("disable & clear alias_of: %v", err)
	}
	if s.Zones().Find(alias, dns.TypeSOA) != nil {
		t.Fatal("disabled alias zone should not be served")
	}
	aliasZI3, _ := s.ZoneInfo(ZoneKey(alias))
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(alias), Base: aliasZI3.Version,
		SetDisabled: true, Disabled: false,
	}); err != nil {
		t.Fatalf("re-enable zone: %v", err)
	}
	// Self-alias and alias+template together are rejected.
	appZI2, _ := s.ZoneInfo(ZoneKey(app))
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(app), Base: appZI2.Version,
		SetAliasOf: true, AliasOf: &srcStr,
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("alias_of + template together: got %v, want ErrInvalidInput", err)
	}
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(app), Base: appZI2.Version,
		SetTemplate: true, Template: &empty,
	}); err != nil {
		t.Fatalf("clear template: %v", err)
	}
	appSelf := "app.example"
	appZI3, _ := s.ZoneInfo(ZoneKey(app))
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(app), Base: appZI3.Version,
		SetAliasOf: true, AliasOf: &appSelf,
	}); !errors.Is(err, ErrZoneAliasCycle) {
		t.Fatalf("self alias: got %v, want ErrZoneAliasCycle", err)
	}
	// Invalid auto_ptr on non-reverse zone is rejected.
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(app), Base: appZI3.Version,
		SetAutoPTR: true, AutoPTR: &AutoPTRConfig{Enabled: true, Suffix: "isp.example.net"},
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("auto_ptr on non-reverse zone: got %v, want ErrInvalidInput", err)
	}

	// Reopening the database reloads AliasOf/Template zones cleanly via loadAllZones.
	dir := t.TempDir()
	s2, err := Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	zSrc := createTestPrimaryZone(t, s2, "a-src.example.")
	zAli := createTestPrimaryZone(t, s2, "b-ali.example.")
	srcRec := mustParseRR(t, name("www.a-src.example."), dns.TypeA, 300, []string{"192.0.2.55"}, zSrc)
	if _, err := s2.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: RRsetKey(zSrc, name("www.a-src.example."), dns.TypeA), Value: Value{RRset: &srcRec}}},
	}); err != nil {
		t.Fatal(err)
	}
	ziA, _ := s2.ZoneInfo(ZoneKey(zAli))
	aSrcStr := "a-src.example"
	if _, err := s2.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(zAli), Base: ziA.Version,
		SetAliasOf: true, AliasOf: &aSrcStr,
	}); err != nil {
		t.Fatal(err)
	}
	// Test Signer receives ordered WeightedPools in ZoneToSign.
	lbRec := mustParseRR(t, name("lb.a-src.example."), dns.TypeA, 60, []string{"192.0.2.1", "192.0.2.2"}, zSrc)
	if _, err := s2.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{
		{
			EditItem: EditItem{Key: RRsetKey(zSrc, name("lb.a-src.example."), dns.TypeA), Value: Value{RRset: &lbRec}},
			Meta:     &RRsetMetaPatch{SetWeights: true, Weights: []uint32{3, 7}},
		},
	}, nil, nil); err != nil {
		t.Fatal(err)
	}
	dSrc, _ := s2.DNSSEC(ZoneKey(zSrc))
	if _, err := s2.ChangeDNSSEC(ctx, DNSSECChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(zSrc), Base: dSrc.Version,
		Action: EnableDNSSEC, Denial: DenialNSEC3,
		NewKey: NewDNSSECKey{Algorithm: 13, PublicKey: make([]byte, 68), Private: Private("dummy-secret-material-32-bytes!!")},
	}); err != nil {
		t.Fatal(err)
	}
	sawWeighted := false
	if _, err := s2.SetSigner(ctx, func(_ context.Context, z ZoneToSign) (*dns.Zone, error) {
		if z.Key.Zone.Equal(zSrc) && len(z.Weighted) == 1 && z.Weighted[0].TotalWeight() == 10 {
			sawWeighted = true
		}
		return z.Zone, nil
	}); err != nil {
		t.Fatal(err)
	}
	if !sawWeighted {
		t.Fatal("ZoneToSign.Weighted was not passed to Signer")
	}
	if err := s2.Close(); err != nil {
		t.Fatal(err)
	}
	s3, err := Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s3.Close() })
	if r := s3.Zones().Find(zAli, dns.TypeA).Lookup(name("www.b-ali.example."), dns.TypeA); r.Kind != dns.Found {
		t.Fatalf("reopened alias zone missing www A: %v", r.Kind)
	}
}

func TestF10CommitRRsetsValidationAndExpiryEdgeCases(t *testing.T) {
	ctx := t.Context()
	s, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	z := createTestPrimaryZone(t, s, "edge.example.")
	rev6 := createTestPrimaryZone(t, s, "8.b.d.0.1.0.0.2.ip6.arpa.")

	// Empty edits rejected.
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, nil, nil, nil); err == nil {
		t.Fatal("expected error on empty CommitRRsets")
	}
	// auto_hints on A record rejected.
	aRec := mustParseRR(t, name("h.edge.example."), dns.TypeA, 300, []string{"192.0.2.1"}, z)
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{
		{
			EditItem: EditItem{Key: RRsetKey(z, name("h.edge.example."), dns.TypeA), Value: Value{RRset: &aRec}},
			Meta:     &RRsetMetaPatch{SetAutoHints: true, AutoHints: true},
		},
	}, nil, nil); err == nil {
		t.Fatal("expected error for auto_hints on A record")
	}
	// weights on TXT, mismatched count, and zero weight rejected.
	txtRec := mustParseRR(t, name("t.edge.example."), dns.TypeTXT, 300, []string{`"hi"`}, z)
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{
		{
			EditItem: EditItem{Key: RRsetKey(z, name("t.edge.example."), dns.TypeTXT), Value: Value{RRset: &txtRec}},
			Meta:     &RRsetMetaPatch{SetWeights: true, Weights: []uint32{1}},
		},
	}, nil, nil); err == nil {
		t.Fatal("expected error for weights on TXT")
	}
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{
		{
			EditItem: EditItem{Key: RRsetKey(z, name("h.edge.example."), dns.TypeA), Value: Value{RRset: &aRec}},
			Meta:     &RRsetMetaPatch{SetWeights: true, Weights: []uint32{1, 2}},
		},
	}, nil, nil); err == nil {
		t.Fatal("expected error for mismatched weights count")
	}
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{
		{
			EditItem: EditItem{Key: RRsetKey(z, name("h.edge.example."), dns.TypeA), Value: Value{RRset: &aRec}},
			Meta:     &RRsetMetaPatch{SetWeights: true, Weights: []uint32{0}},
		},
	}, nil, nil); err == nil {
		t.Fatal("expected error for zero weight")
	}

	// IPv6 sync_ptr create + delete.
	v6Name := name("v6.edge.example.")
	v6Rec := mustParseRR(t, v6Name, dns.TypeAAAA, 300, []string{"2001:db8::9"}, z)
	resV6, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{
		{
			EditItem: EditItem{Key: RRsetKey(z, v6Name, dns.TypeAAAA), Value: Value{RRset: &v6Rec}},
			Meta:     &RRsetMetaPatch{SyncPTR: true},
		},
	}, nil, nil)
	if err != nil {
		t.Fatalf("v6 sync_ptr put: %v", err)
	}
	ptr6Name := name("9.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.")
	if r := s.Zones().Find(rev6, dns.TypePTR).Lookup(ptr6Name, dns.TypePTR); r.Kind != dns.Found {
		t.Fatalf("v6 sync_ptr PTR missing: %v", r.Kind)
	}
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{
		{
			EditItem: EditItem{Key: RRsetKey(z, v6Name, dns.TypeAAAA), Base: resV6.Version},
			Meta:     &RRsetMetaPatch{SyncPTR: true},
		},
	}, nil, nil); err != nil {
		t.Fatalf("v6 sync_ptr delete: %v", err)
	}
	if r := s.Zones().Find(rev6, dns.TypePTR).Lookup(ptr6Name, dns.TypePTR); r.Kind != dns.NoName {
		t.Fatalf("v6 sync_ptr PTR not cleaned up on delete: %v", r.Kind)
	}

	// PurgeExpiredRRsets must NEVER delete apex SOA even if expires_at was persisted.
	past := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	zItem, _ := s.Item(ctx, ZoneKey(z))
	zd := ParseZoneData(zItem.Value.Data)
	zd.RRsetMeta = map[string]RRsetMeta{
		RRsetMetaKey(z, dns.TypeSOA): {ExpiresAt: &past, Comment: "keep"},
		"badkey":                     {ExpiresAt: &past},
	}
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: ZoneKey(z), Base: zItem.Version, Value: Value{Data: EncodeZoneData(zd)}}},
	}); err != nil {
		t.Fatal(err)
	}
	removed, err := s.PurgeExpiredRRsets(ctx, time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC))
	if err != nil || removed != 0 {
		t.Fatalf("PurgeExpiredRRsets on apex SOA: removed=%d err=%v", removed, err)
	}
	if _, err := s.Item(ctx, RRsetKey(z, z, dns.TypeSOA)); err != nil {
		t.Fatalf("apex SOA was unexpectedly deleted: %v", err)
	}
}

func TestF10F11HelperBranchesAndEdgeCases(t *testing.T) {
	ctx := t.Context()

	// 1. Direct unit coverage for pure helpers in f10_f11.go and views.go.
	var zeroSnap ServedSnapshot
	if zeroSnap.AutoPTR(name("2.0.192.in-addr.arpa.")) != nil {
		t.Fatal("zero ServedSnapshot AutoPTR should be nil")
	}
	if zeroSnap.WeightedMap(nil) != nil || zeroSnap.WeightedPool(nil, name("a.example."), dns.TypeA) != nil {
		t.Fatal("zero ServedSnapshot Weighted helpers should be nil")
	}
	if zoneSetsOf(nil) != nil || recomputeUnsignedZONEMD(nil) != nil || orderedWeightedPools(nil) != nil {
		t.Fatal("nil helpers should return nil")
	}
	if parseOptionalZoneRef("") != (dns.Name{}) || parseOptionalZoneRef(".") != (dns.Name{}) || parseOptionalZoneRef("bad..name") != (dns.Name{}) {
		t.Fatal("parseOptionalZoneRef invalid inputs should return empty name")
	}
	if compileAutoPTR(name("2.0.192.in-addr.arpa."), &AutoPTRConfig{Enabled: true, Suffix: "isp.example."}) == nil {
		t.Fatal("compileAutoPTR should compile valid reverse zone AutoPTR (D-0072)")
	}
	if compileAutoPTR(name("example.com."), &AutoPTRConfig{Enabled: true, Suffix: "isp.example."}) != nil {
		t.Fatal("compileAutoPTR should return nil for forward zone")
	}
	if _, err := mergeZoneDataRRsetMeta([]byte(`not-json`), nil); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("mergeZoneDataRRsetMeta invalid JSON = %v, want ErrCorrupt", err)
	}
	if got, err := mergeZoneDataRRsetMeta([]byte(`{}`), nil); err != nil || string(got) != `{}` {
		t.Fatalf("mergeZoneDataRRsetMeta empty = %q %v", got, err)
	}

	zName := name("w.example.")
	soa := mustParseRR(t, zName, dns.TypeSOA, 3600, []string{"ns1 admin 1 3600 600 86400 300"}, zName)
	ns := mustParseRR(t, zName, dns.TypeNS, 3600, []string{"ns1.example.net."}, zName)
	aSet := mustParseRR(t, name("a.w.example."), dns.TypeA, 300, []string{"192.0.2.1", "192.0.2.2"}, zName)
	txtSet := mustParseRR(t, name("t.w.example."), dns.TypeTXT, 300, []string{`"hello"`}, zName)
	builtZone, probs := dns.NewZone(zName, []dns.RRset{soa, ns, aSet, txtSet})
	if len(probs) > 0 {
		t.Fatal(probs)
	}
	if compileWeightedPools(nil, map[SetID]RRsetMeta{{Name: name("a.w.example."), Type: dns.TypeA}: {Weights: []uint32{1}}}) != nil {
		t.Fatal("compileWeightedPools(nil) should be nil")
	}
	pools := compileWeightedPools(builtZone, map[SetID]RRsetMeta{
		{Name: name("t.w.example."), Type: dns.TypeTXT}:     {Weights: []uint32{1}},
		{Name: name("missing.w.example."), Type: dns.TypeA}: {Weights: []uint32{1}},
		{Name: name("a.w.example."), Type: dns.TypeA}:       {Weights: []uint32{0, 10}},
	})
	if len(pools) != 0 {
		t.Fatalf("expected all invalid weighted entries skipped, got %v", pools)
	}

	// applyAliasOrTemplate defensive paths + fallback SOA/NS when alias lacks own SOA/NS.
	ownOnly := []dns.RRset{soa, ns}
	if got := applyAliasOrTemplate(zName, ZoneData{AliasOf: "other.example."}, ownOnly, nil, 100); len(got) != 2 {
		t.Fatalf("empty allZones should return ownSets")
	}
	secCopy := &zoneCopy{head: zoneHead{kind: ZoneKindSecondary}, zone: builtZone}
	primCopy := &zoneCopy{head: zoneHead{kind: ZoneKindPrimary, rawValue: `{}`}, zone: builtZone}
	cycCopy := &zoneCopy{head: zoneHead{kind: ZoneKindPrimary, rawValue: `{"alias_of":"w.example."}`}, zone: builtZone}
	badNextCopy := &zoneCopy{head: zoneHead{kind: ZoneKindPrimary, rawValue: `{"alias_of":"bad..zone"}`}, zone: builtZone}
	all := map[Key]*zoneCopy{
		ZoneKey(name("sec.example.")):  secCopy,
		ZoneKey(name("prim.example.")): primCopy,
		ZoneKey(name("cyc.example.")):  cycCopy,
		ZoneKey(name("badn.example.")): badNextCopy,
	}
	for _, badRef := range []string{".", "bad..zone", "w.example.", "missing.example.", "sec.example.", "cyc.example."} {
		if got := applyAliasOrTemplate(zName, ZoneData{AliasOf: badRef}, ownOnly, all, 100); len(got) != 2 {
			t.Errorf("AliasOf(%q) should fall back to ownSets, got %d", badRef, len(got))
		}
		if got := applyAliasOrTemplate(zName, ZoneData{Template: badRef}, ownOnly, all, 100); len(got) != 2 {
			t.Errorf("Template(%q) should fall back to ownSets, got %d", badRef, len(got))
		}
	}
	if hasZoneDepCycle(zName, name("badn.example."), all) {
		t.Fatal("bad next ref should terminate cycle check as false")
	}
	// Alias zone with no own SOA/NS falls back to rewritten target SOA/NS using the alias serial.
	targetName := name("prim.example.")
	tSOA := mustParseRR(t, targetName, dns.TypeSOA, 3600, []string{"ns1 admin 1 3600 600 86400 300"}, targetName)
	tNS := mustParseRR(t, targetName, dns.TypeNS, 3600, []string{"ns1.example.net."}, targetName)
	tA := mustParseRR(t, name("www.prim.example."), dns.TypeA, 300, []string{"192.0.2.7"}, targetName)
	tZone, tProbs := dns.NewZone(targetName, []dns.RRset{tSOA, tNS, tA})
	if len(tProbs) > 0 {
		t.Fatal(tProbs)
	}
	all[ZoneKey(targetName)] = &zoneCopy{head: zoneHead{kind: ZoneKindPrimary, rawValue: `{}`}, zone: tZone}
	fallbackAlias := applyAliasOrTemplate(zName, ZoneData{AliasOf: "prim.example."}, nil, all, 987654)
	if len(fallbackAlias) < 3 {
		t.Fatalf("alias fallback missing rewritten SOA/NS/A: got %d sets", len(fallbackAlias))
	}
	for _, rr := range fallbackAlias {
		if rr.Type == dns.TypeSOA {
			for rec := range rr.Records() {
				if parsed, err := dns.ReadSOA(rec.Data); err != nil || parsed.Serial != 987654 {
					t.Fatalf("fallback alias SOA serial = %d (err=%v), want 987654", parsed.Serial, err)
				}
			}
		}
	}

	// 2. Store-level CommitRRsets, PurgeExpiredRRsets, and SetZoneOptions edge cases.
	s, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	z := createTestPrimaryZone(t, s, "edge2.example.")
	rev := createTestPrimaryZone(t, s, "2.0.192.in-addr.arpa.")

	// Empty CommitRRsets -> ErrNoItems; denied allowed -> error; missing zone -> ErrNoOwner.
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, nil, nil, nil); err == nil {
		t.Fatal("empty CommitRRsets should fail")
	}
	deniedErr := errors.New("denied")
	aOne := mustParseRR(t, name("h1.edge2.example."), dns.TypeA, 300, []string{"192.0.2.71"}, z)
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{
		{EditItem: EditItem{Key: RRsetKey(z, name("h1.edge2.example."), dns.TypeA), Value: Value{RRset: &aOne}}},
	}, func(context.Context) error { return deniedErr }, nil); !errors.Is(err, deniedErr) {
		t.Fatalf("allowed callback error: got %v, want %v", err, deniedErr)
	}
	ghost := name("ghost.example.")
	gA := mustParseRR(t, name("a.ghost.example."), dns.TypeA, 300, []string{"192.0.2.1"}, ghost)
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{
		{EditItem: EditItem{Key: RRsetKey(ghost, name("a.ghost.example."), dns.TypeA), Value: Value{RRset: &gA}}},
	}, nil, nil); err == nil {
		t.Fatal("CommitRRsets on missing zone should fail")
	}

	// Set metadata, then clear ExpiresAt=nil, clear Weights=[], clear Comment="" -> deletes RRsetMeta entry.
	exp := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	aTwo := mustParseRR(t, name("h1.edge2.example."), dns.TypeA, 300, []string{"192.0.2.71", "192.0.2.72"}, z)
	r1, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{
		{
			EditItem: EditItem{Key: RRsetKey(z, name("h1.edge2.example."), dns.TypeA), Value: Value{RRset: &aTwo}},
			Meta: &RRsetMetaPatch{
				SetComment: true, Comment: "tmp",
				SetExpiresAt: true, ExpiresAt: &exp,
				SetWeights: true, Weights: []uint32{1, 2},
				SyncPTR: true,
			},
		},
	}, nil, nil)
	if err != nil {
		t.Fatalf("set all meta: %v", err)
	}
	// Replace 192.0.2.72 PTR to point to another host so sync_ptr delete leaves it intact!
	ptr72Name := name("72.2.0.192.in-addr.arpa.")
	ptr72Item, _ := s.Item(ctx, RRsetKey(rev, ptr72Name, dns.TypePTR))
	otherPTR := mustParseRR(t, ptr72Name, dns.TypePTR, 300, []string{"other.edge2.example."}, rev)
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: RRsetKey(rev, ptr72Name, dns.TypePTR), Base: ptr72Item.Version, Value: Value{RRset: &otherPTR}}},
	}); err != nil {
		t.Fatal(err)
	}
	// Clear metadata (nil ExpiresAt, empty Weights, empty Comment) and update IP to unhosted reverse 198.51.100.5.
	aUnhosted := mustParseRR(t, name("h1.edge2.example."), dns.TypeA, 300, []string{"198.51.100.5"}, z)
	// First check checkPTR refusal on delete path!
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{
		{
			EditItem: EditItem{Key: RRsetKey(z, name("h1.edge2.example."), dns.TypeA), Base: r1.Version, Value: Value{RRset: &aUnhosted}},
			Meta:     &RRsetMetaPatch{SyncPTR: true},
		},
	}, nil, func(_ context.Context, _ dns.Name, _ dns.Name) error { return deniedErr }); !errors.Is(err, deniedErr) {
		t.Fatalf("checkPTR on delete: got %v, want %v", err, deniedErr)
	}
	// Now succeed: 71 PTR removed, 72 PTR preserved (belongs to other.edge2.example.), unhosted IP ignored, RRsetMeta cleared.
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{
		{
			EditItem: EditItem{Key: RRsetKey(z, name("h1.edge2.example."), dns.TypeA), Base: r1.Version, Value: Value{RRset: &aUnhosted}},
			Meta: &RRsetMetaPatch{
				SetComment: true, Comment: "",
				SetExpiresAt: true, ExpiresAt: nil,
				SetWeights: true, Weights: nil,
				SyncPTR: true,
			},
		},
	}, nil, nil); err != nil {
		t.Fatalf("clear meta + sync_ptr: %v", err)
	}
	if r := s.Zones().Find(rev, dns.TypePTR).Lookup(name("71.2.0.192.in-addr.arpa."), dns.TypePTR); r.Kind != dns.NoName {
		t.Fatalf("71 PTR should be removed, got %v", r.Kind)
	}
	if r := s.Zones().Find(rev, dns.TypePTR).Lookup(ptr72Name, dns.TypePTR); r.Kind != dns.Found {
		t.Fatalf("72 PTR owned by other host should remain, got %v", r.Kind)
	}

	// PurgeExpiredRRsets skips secondary zones and cleans invalid/apex-only entries.
	secZ := name("sec-exp.example.")
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: ZoneKey(secZ), Value: Value{Data: []byte(`{"kind":"secondary"}`)}}},
	}); err != nil {
		t.Fatal(err)
	}
	past := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	zItem, _ := s.Item(ctx, ZoneKey(z))
	zd := ParseZoneData(zItem.Value.Data)
	zd.RRsetMeta = map[string]RRsetMeta{
		RRsetMetaKey(z, dns.TypeNS):                           {ExpiresAt: &past},
		RRsetMetaKey(z, dns.TypeSOA):                          {ExpiresAt: &past, Comment: "keep-comment"},
		RRsetMetaKey(name("ghost.edge2.example."), dns.TypeA): {ExpiresAt: &past},
		"missing-slash":                                       {ExpiresAt: &past},
		"bad..name./A":                                        {ExpiresAt: &past},
	}
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: ZoneKey(z), Base: zItem.Version, Value: Value{Data: EncodeZoneData(zd)}}},
	}); err != nil {
		t.Fatal(err)
	}
	if removed, err := s.PurgeExpiredRRsets(ctx, time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)); err != nil || removed != 0 {
		t.Fatalf("PurgeExpiredRRsets cleanup: removed=%d err=%v", removed, err)
	}
	// Verify apex NS still exists, stale keys were cleaned, and apex SOA comment survived with ExpiresAt stripped.
	zItemAfter, _ := s.Item(ctx, ZoneKey(z))
	metaAfter := ParseZoneData(zItemAfter.Value.Data).RRsetMeta
	if len(metaAfter) != 1 || metaAfter[RRsetMetaKey(z, dns.TypeSOA)].Comment != "keep-comment" || metaAfter[RRsetMetaKey(z, dns.TypeSOA)].ExpiresAt != nil {
		t.Fatalf("unexpected RRsetMeta after apex/badkey purge: %+v", metaAfter)
	}

	// SetZoneOptions validation branches: mutual exclusion, invalid refs, self-cycle, secondary AutoPTR, forward AutoPTR, clear options.
	zi, _ := s.ZoneInfo(ZoneKey(z))
	refA, refB, badRef, selfRef := "a.example.", "b.example.", "bad..zone", "edge2.example."
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{Author: "admin", Source: SourceAPI, Zone: ZoneKey(z), Base: zi.Version, SetAliasOf: true, AliasOf: &refA, SetTemplate: true, Template: &refB}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("both alias_of and template: got %v, want ErrInvalidInput", err)
	}
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{Author: "admin", Source: SourceAPI, Zone: ZoneKey(z), Base: zi.Version, SetAliasOf: true, AliasOf: &badRef}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid alias_of: got %v, want ErrInvalidInput", err)
	}
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{Author: "admin", Source: SourceAPI, Zone: ZoneKey(z), Base: zi.Version, SetAliasOf: true, AliasOf: &selfRef}); !errors.Is(err, ErrZoneAliasCycle) {
		t.Fatalf("self alias_of: got %v, want ErrZoneAliasCycle", err)
	}
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{Author: "admin", Source: SourceAPI, Zone: ZoneKey(z), Base: zi.Version, SetAutoPTR: true, AutoPTR: &AutoPTRConfig{Enabled: true, Suffix: "isp.example."}}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("forward auto_ptr: got %v, want ErrInvalidInput", err)
	}
	secInfo, _ := s.ZoneInfo(ZoneKey(secZ))
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{Author: "admin", Source: SourceAPI, Zone: ZoneKey(secZ), Base: secInfo.Version, SetAutoPTR: true, AutoPTR: &AutoPTRConfig{Enabled: true, Suffix: "isp.example."}}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("secondary auto_ptr: got %v, want ErrInvalidInput", err)
	}
	// Set and then clear AutoPTR on rev zone, exercising ServedSnapshot.AutoPTR hit & clear.
	revInfo, _ := s.ZoneInfo(ZoneKey(rev))
	rAP, err := s.SetZoneOptions(ctx, ZoneOptionsChange{Author: "admin", Source: SourceAPI, Zone: ZoneKey(rev), Base: revInfo.Version, SetAutoPTR: true, AutoPTR: &AutoPTRConfig{Enabled: true, Suffix: "isp.example.", Prefix: "ip-", Separator: "-", TTL: 300}})
	if err != nil {
		t.Fatalf("enable AutoPTR: %v", err)
	}
	if s.ServedSnapshot().AutoPTR(rev) == nil {
		t.Fatal("ServedSnapshot.AutoPTR should be non-nil after enable")
	}
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{Author: "admin", Source: SourceAPI, Zone: ZoneKey(rev), Base: rAP.Version, SetAutoPTR: true, AutoPTR: nil}); err != nil {
		t.Fatalf("clear AutoPTR: %v", err)
	}
	if s.ServedSnapshot().AutoPTR(rev) != nil {
		t.Fatal("ServedSnapshot.AutoPTR should be nil after clear")
	}

	// Extra coverage: multiple weighted pools, multiple disabled RRsets + SetsAfter cursor,
	// multiple dependent alias/template zones, auto_hints refresh on delete + multiple HTTPS/SVCB,
	// named-view edit inside CommitRRsets, and sync_ptr deduplication/skip paths.
	w1 := mustParseRR(t, name("z1.edge2.example."), dns.TypeA, 300, []string{"192.0.2.81", "192.0.2.82"}, z)
	w2 := mustParseRR(t, name("a1.edge2.example."), dns.TypeA, 300, []string{"192.0.2.83", "192.0.2.84"}, z)
	dis1 := mustParseRR(t, name("d1.edge2.example."), dns.TypeA, 300, []string{"192.0.2.91"}, z)
	dis2 := mustParseRR(t, name("d2.edge2.example."), dns.TypeA, 300, []string{"192.0.2.92"}, z)
	svcb1 := mustParseRR(t, name("a1.edge2.example."), dns.TypeSVCB, 300, []string{`1 . alpn="h2"`}, z)
	https1 := mustParseRR(t, name("a1.edge2.example."), dns.TypeHTTPS, 300, []string{`1 . alpn="h2"`}, z)
	txt1 := mustParseRR(t, name("a1.edge2.example."), dns.TypeTXT, 300, []string{`"note"`}, z)
	resMulti, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{
		{EditItem: EditItem{Key: RRsetKey(z, name("z1.edge2.example."), dns.TypeA), Value: Value{RRset: &w1}}, Meta: &RRsetMetaPatch{SetWeights: true, Weights: []uint32{10, 20}}},
		{EditItem: EditItem{Key: RRsetKey(z, name("a1.edge2.example."), dns.TypeA), Value: Value{RRset: &w2}}, Meta: &RRsetMetaPatch{SetWeights: true, Weights: []uint32{30, 40}, SyncPTR: true}},
		{EditItem: EditItem{Key: RRsetKey(z, name("d1.edge2.example."), dns.TypeA), Value: Value{RRset: &dis1}}, Meta: &RRsetMetaPatch{SetDisabled: true, Disabled: true}},
		{EditItem: EditItem{Key: RRsetKey(z, name("d2.edge2.example."), dns.TypeA), Value: Value{RRset: &dis2}}, Meta: &RRsetMetaPatch{SetDisabled: true, Disabled: true}},
		{EditItem: EditItem{Key: RRsetKey(z, name("a1.edge2.example."), dns.TypeSVCB), Value: Value{RRset: &svcb1}}, Meta: &RRsetMetaPatch{SetAutoHints: true, AutoHints: true}},
		{EditItem: EditItem{Key: RRsetKey(z, name("a1.edge2.example."), dns.TypeHTTPS), Value: Value{RRset: &https1}}, Meta: &RRsetMetaPatch{SetAutoHints: true, AutoHints: true}},
		{EditItem: EditItem{Key: RRsetKey(z, name("a1.edge2.example."), dns.TypeTXT), Value: Value{RRset: &txt1}}, Meta: &RRsetMetaPatch{SyncPTR: true}},
	}, nil, nil)
	if err != nil {
		t.Fatalf("multi CommitRRsets: %v", err)
	}
	// Delete a1/A (with SyncPTR + user edit on PTR 83) to trigger both auto_hints refresh on 2 records and userKeys skip.
	ptr83 := name("83.2.0.192.in-addr.arpa.")
	ptr83Item, _ := s.Item(ctx, RRsetKey(rev, ptr83, dns.TypePTR))
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{
		{EditItem: EditItem{Key: RRsetKey(z, name("a1.edge2.example."), dns.TypeA), Base: resMulti.Version}, Meta: &RRsetMetaPatch{SyncPTR: true}},
		{EditItem: EditItem{Key: RRsetKey(rev, ptr83, dns.TypePTR), Base: ptr83Item.Version}},
	}, nil, nil); err != nil {
		t.Fatalf("delete a1/A with auto_hints + sync_ptr: %v", err)
	}
	// Verify ZoneInfo.SetsAfter paginates cleanly across enabled + disabled RRsets.
	ziEdge, _ := s.ZoneInfo(ZoneKey(z))
	seenSets := 0
	var lastID SetID
	for {
		batch := 0
		for id := range ziEdge.SetsAfter(lastID) {
			seenSets++
			batch++
			lastID = id
			if batch == 2 {
				break
			}
		}
		if batch < 2 {
			break
		}
	}
	if seenSets < 5 {
		t.Fatalf("SetsAfter returned only %d sets", seenSets)
	}
	// Create 2 dependent zones (alias + template) pointing to z, then edit z to trigger dependentZonesOf sort & rebuild.
	dep1 := createTestPrimaryZone(t, s, "dep-b.example.")
	dep2 := createTestPrimaryZone(t, s, "dep-a.example.")
	zRef := "edge2.example."
	d1Info, _ := s.ZoneInfo(ZoneKey(dep1))
	d2Info, _ := s.ZoneInfo(ZoneKey(dep2))
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{Author: "admin", Source: SourceAPI, Zone: ZoneKey(dep1), Base: d1Info.Version, SetAliasOf: true, AliasOf: &zRef}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{Author: "admin", Source: SourceAPI, Zone: ZoneKey(dep2), Base: d2Info.Version, SetTemplate: true, Template: &zRef}); err != nil {
		t.Fatal(err)
	}
	extraRec := mustParseRR(t, name("newdep.edge2.example."), dns.TypeA, 300, []string{"192.0.2.95"}, z)
	if _, err := s.Commit(ctx, Edit{Author: "admin", Source: SourceAPI, Items: []EditItem{{Key: RRsetKey(z, name("newdep.edge2.example."), dns.TypeA), Value: Value{RRset: &extraRec}}}}); err != nil {
		t.Fatal(err)
	}
	if r := s.Zones().Find(dep1, dns.TypeA).Lookup(name("newdep.dep-b.example."), dns.TypeA); r.Kind != dns.Found {
		t.Fatalf("dep1 alias missing updated record: %v", r.Kind)
	}
	if r := s.Zones().Find(dep2, dns.TypeA).Lookup(name("newdep.dep-a.example."), dns.TypeA); r.Kind != dns.Found {
		t.Fatalf("dep2 template missing updated record: %v", r.Kind)
	}
	// Named view edit passed through CommitRRsets + findHostedReverseZone on alias reverse zone.
	vd, _ := EncodeViewData(ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}})
	if _, err := s.Commit(ctx, Edit{Author: "admin", Source: SourceAPI, Items: []EditItem{{Key: ZoneViewKey(z, "corp"), Value: Value{Data: vd}}}}); err != nil {
		t.Fatal(err)
	}
	vA := mustParseRR(t, name("v.edge2.example."), dns.TypeA, 300, []string{"10.0.0.5"}, z)
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{
		{EditItem: EditItem{Key: RRsetViewKey(z, "corp", name("v.edge2.example."), dns.TypeA), Value: Value{RRset: &vA}}},
	}, nil, nil); err != nil {
		t.Fatalf("named-view CommitRRsets: %v", err)
	}
	// Point reverse zone to alias_of -> sync_ptr must ignore it via findHostedReverseZone.
	rev2Info, _ := s.ZoneInfo(ZoneKey(rev))
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{Author: "admin", Source: SourceAPI, Zone: ZoneKey(rev), Base: rev2Info.Version, SetAliasOf: true, AliasOf: &zRef}); err != nil {
		t.Fatal(err)
	}
	aliasIP := mustParseRR(t, name("aliasip.edge2.example."), dns.TypeA, 300, []string{"192.0.2.96"}, z)
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{
		{EditItem: EditItem{Key: RRsetKey(z, name("aliasip.edge2.example."), dns.TypeA), Value: Value{RRset: &aliasIP}}, Meta: &RRsetMetaPatch{SyncPTR: true}},
	}, nil, nil); err != nil {
		t.Fatalf("sync_ptr against alias reverse zone: %v", err)
	}

	// Extra SetZoneOptions validation & option-clearing branches (key kind, view, report_channel, confine, template, DNSSEC+AutoPTR).
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{Author: "admin", Source: SourceAPI, Zone: RRsetKey(z, z, dns.TypeA)}); !errors.Is(err, ErrKind) {
		t.Fatalf("non-zone key: got %v, want ErrKind", err)
	}
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{Author: "admin", Source: SourceAPI, Zone: ZoneViewKey(z, "corp")}); !errors.Is(err, ErrKind) {
		t.Fatalf("view key: got %v, want ErrKind", err)
	}
	badRC := "bad..agent"
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{Author: "admin", Source: SourceAPI, Zone: ZoneKey(z), SetReportChannel: true, ReportChannel: &badRC}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid report_channel: got %v, want ErrInvalidInput", err)
	}
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{Author: "admin", Source: SourceAPI, Zone: ZoneKey(z), SetTemplate: true, Template: &badRef}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid template: got %v, want ErrInvalidInput", err)
	}
	bTrue, bFalse := true, false
	rcAgent, rcEmpty := "agent.example.net.", ""
	ziOpt, _ := s.ZoneInfo(ZoneKey(z))
	rOpt1, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(z), Base: ziOpt.Version,
		SetConfine: true, ConfineToZone: &bTrue,
		SetReportChannel: true, ReportChannel: &rcAgent,
	})
	if err != nil {
		t.Fatalf("set confine=true + rc: %v", err)
	}
	rOpt2, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(z), Base: rOpt1.Version,
		SetConfine: true, ConfineToZone: &bFalse,
		SetReportChannel: true, ReportChannel: &rcEmpty,
	})
	if err != nil {
		t.Fatalf("set confine=false + empty rc: %v", err)
	}
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(z), Base: rOpt2.Version,
		SetConfine: true, ConfineToZone: nil,
		SetReportChannel: true, ReportChannel: nil,
	}); err != nil {
		t.Fatalf("clear confine + rc: %v", err)
	}
	// Missing zone -> ErrNotFound.
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{Author: "admin", Source: SourceAPI, Zone: ZoneKey(name("no-such.example.")), SetDisabled: true, Disabled: true}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing zone SetZoneOptions: got %v, want ErrNotFound", err)
	}
	// AutoPTR is allowed when DNSSEC is already active on a reverse zone (D-0072).
	revDNSSEC := createTestPrimaryZone(t, s, "3.0.192.in-addr.arpa.")
	revDZ, _ := s.ZoneInfo(ZoneKey(revDNSSEC))
	if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(revDNSSEC), Base: revDZ.Version,
		Action: EnableDNSSEC, Denial: DenialNSEC,
		NewKey: NewDNSSECKey{Algorithm: 13, PublicKey: []byte("pub-rev"), Private: Private("priv-rev")},
	}); err != nil {
		t.Fatalf("enable DNSSEC on reverse zone: %v", err)
	}
	revDZ2, _ := s.ZoneInfo(ZoneKey(revDNSSEC))
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(revDNSSEC), Base: revDZ2.Version,
		SetAutoPTR: true, AutoPTR: &AutoPTRConfig{Enabled: true, Suffix: "isp.example."},
	}); err != nil {
		t.Fatalf("AutoPTR on DNSSEC zone: got %v, want nil (D-0072)", err)
	}
	if s.ServedSnapshot().AutoPTR(revDNSSEC) == nil {
		t.Fatal("ServedSnapshot.AutoPTR must be active on DNSSEC reverse zone (D-0072)")
	}
}

func TestF10F11ReviewRegressions(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	s, err := Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	z := createTestPrimaryZone(t, s, "reg.example.")
	rev := createTestPrimaryZone(t, s, "2.0.192.in-addr.arpa.")

	// 1. Changing record count together with another meta field MUST clear stale Weights.
	wName := name("w.reg.example.")
	w2 := mustParseRR(t, wName, dns.TypeA, 300, []string{"192.0.2.1", "192.0.2.2"}, z)
	r1, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{
		{EditItem: EditItem{Key: RRsetKey(z, wName, dns.TypeA), Value: Value{RRset: &w2}}, Meta: &RRsetMetaPatch{SetWeights: true, Weights: []uint32{70, 30}}},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	w3 := mustParseRR(t, wName, dns.TypeA, 300, []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}, z)
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{
		{EditItem: EditItem{Key: RRsetKey(z, wName, dns.TypeA), Base: r1.Version, Value: Value{RRset: &w3}}, Meta: &RRsetMetaPatch{SetComment: true, Comment: "3 ips"}},
	}, nil, nil); err != nil {
		t.Fatal(err)
	}
	wItem, err := s.Item(ctx, RRsetKey(z, wName, dns.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	if wItem.Value.Meta == nil || wItem.Value.Meta.Comment != "3 ips" || len(wItem.Value.Meta.Weights) != 0 {
		t.Fatalf("stale weights not cleared when count changed with comment: %+v", wItem.Value.Meta)
	}

	// 2. Named view overriding a weighted default RRset MUST NOT inherit default Weights.
	vWName := name("vw.reg.example.")
	vwDef := mustParseRR(t, vWName, dns.TypeA, 300, []string{"192.0.2.10", "192.0.2.11"}, z)
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{
		{EditItem: EditItem{Key: RRsetKey(z, vWName, dns.TypeA), Value: Value{RRset: &vwDef}}, Meta: &RRsetMetaPatch{SetWeights: true, Weights: []uint32{90, 10}}},
	}, nil, nil); err != nil {
		t.Fatal(err)
	}
	vd, _ := EncodeViewData(ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}})
	vwOv := mustParseRR(t, vWName, dns.TypeA, 300, []string{"10.0.0.1", "10.0.0.2"}, z)
	if _, err := s.Commit(ctx, Edit{Author: "admin", Source: SourceAPI, Items: []EditItem{
		{Key: ZoneViewKey(z, "int"), Value: Value{Data: vd}},
		{Key: RRsetViewKey(z, "int", vWName, dns.TypeA), Value: Value{RRset: &vwOv}},
	}}); err != nil {
		t.Fatal(err)
	}
	snap := s.ServedSnapshot()
	views := snap.Views(z)
	if len(views) != 1 {
		t.Fatalf("expected 1 view, got %d", len(views))
	}
	if snap.WeightedPool(views[0].Zone, vWName, dns.TypeA) != nil {
		t.Fatal("named view override inherited default-view WeightedPool")
	}

	// 3. Disabling A strips auto_hints ipv4hint AND cleans up sync_ptr; creating disabled A creates no PTR!
	svcName := name("svc.reg.example.")
	svcA := mustParseRR(t, svcName, dns.TypeA, 300, []string{"192.0.2.40"}, z)
	svcHTTPS := mustParseRR(t, svcName, dns.TypeHTTPS, 300, []string{`1 . alpn="h2"`}, z)
	rSvc, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{
		{EditItem: EditItem{Key: RRsetKey(z, svcName, dns.TypeA), Value: Value{RRset: &svcA}}, Meta: &RRsetMetaPatch{SyncPTR: true}},
		{EditItem: EditItem{Key: RRsetKey(z, svcName, dns.TypeHTTPS), Value: Value{RRset: &svcHTTPS}}, Meta: &RRsetMetaPatch{SetAutoHints: true, AutoHints: true}},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Disable svc/A with sync_ptr: PTR 40 must be deleted and HTTPS ipv4hint stripped!
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{
		{EditItem: EditItem{Key: RRsetKey(z, svcName, dns.TypeA), Base: rSvc.Version, Value: Value{RRset: &svcA}}, Meta: &RRsetMetaPatch{SetDisabled: true, Disabled: true, SyncPTR: true}},
	}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if r := s.Zones().Find(rev, dns.TypePTR).Lookup(name("40.2.0.192.in-addr.arpa."), dns.TypePTR); r.Kind != dns.NoName {
		t.Fatalf("PTR remained after disabling A with sync_ptr: %v", r.Kind)
	}
	httpsItem, _ := s.Item(ctx, RRsetKey(z, svcName, dns.TypeHTTPS))
	if strings.Contains(string(dns.AppendData(nil, dns.TypeHTTPS, func() []byte {
		for rec := range httpsItem.Value.RRset.Records() {
			return rec.Data
		}
		return nil
	}())), "192.0.2.40") {
		t.Fatal("disabled A IP leaked in HTTPS ipv4hint")
	}
	// Creating a disabled A with sync_ptr must NOT publish a PTR!
	disNew := mustParseRR(t, name("disnew.reg.example."), dns.TypeA, 300, []string{"192.0.2.41"}, z)
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{
		{EditItem: EditItem{Key: RRsetKey(z, name("disnew.reg.example."), dns.TypeA), Value: Value{RRset: &disNew}}, Meta: &RRsetMetaPatch{SetDisabled: true, Disabled: true, SyncPTR: true}},
	}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if r := s.Zones().Find(rev, dns.TypePTR).Lookup(name("41.2.0.192.in-addr.arpa."), dns.TypePTR); r.Kind != dns.NoName {
		t.Fatalf("creating disabled A with sync_ptr published a PTR: %v", r.Kind)
	}

	// 4. PurgeExpiredRRsets refreshes sibling HTTPS auto_hints AND cleans orphan expired RRsetMeta!
	expName := name("exp.reg.example.")
	expA := mustParseRR(t, expName, dns.TypeA, 300, []string{"192.0.2.44"}, z)
	expHTTPS := mustParseRR(t, expName, dns.TypeHTTPS, 300, []string{`1 . alpn="h2"`}, z)
	past := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{
		{EditItem: EditItem{Key: RRsetKey(z, expName, dns.TypeA), Value: Value{RRset: &expA}}, Meta: &RRsetMetaPatch{SetExpiresAt: true, ExpiresAt: &past}},
		{EditItem: EditItem{Key: RRsetKey(z, expName, dns.TypeHTTPS), Value: Value{RRset: &expHTTPS}}, Meta: &RRsetMetaPatch{SetAutoHints: true, AutoHints: true}},
	}, nil, nil); err != nil {
		t.Fatal(err)
	}
	// Inject a legacy orphan expired RRsetMeta key (no matching RRset in SQLite) to exercise legacy ErrNotFound cleanup.
	zOrphItem, _ := s.Item(ctx, ZoneKey(z))
	zOrph := ParseZoneData(zOrphItem.Value.Data)
	if zOrph.RRsetMeta == nil {
		zOrph.RRsetMeta = map[string]RRsetMeta{}
	}
	zOrph.RRsetMeta["orphan.reg.example./A"] = RRsetMeta{ExpiresAt: &past}
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: ZoneKey(z), Base: zOrphItem.Version, Value: Value{Data: EncodeZoneData(zOrph)}}},
	}); err != nil {
		t.Fatal(err)
	}
	if removed, err := s.PurgeExpiredRRsets(ctx, time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)); err != nil || removed != 1 {
		t.Fatalf("PurgeExpiredRRsets: removed=%d err=%v", removed, err)
	}
	expHTTPSItem, _ := s.Item(ctx, RRsetKey(z, expName, dns.TypeHTTPS))
	for rec := range expHTTPSItem.Value.RRset.Records() {
		if strings.Contains(string(dns.AppendData(nil, dns.TypeHTTPS, rec.Data)), "192.0.2.44") {
			t.Fatal("expired A IP remained in HTTPS ipv4hint after PurgeExpiredRRsets")
		}
	}

	// 5. Same-batch source+dependent renewal AND 3-hop chain (a -> b -> c -> d) across reopen!
	// Create dependent a-alias BEFORE z-source alphabetically in a single Commit batch!
	zA := name("a-chain.example.")
	zB := name("b-chain.example.")
	zC := name("c-chain.example.")
	zD := name("d-chain.example.")
	makeSOA := func(zn dns.Name) dns.RRset {
		return mustParseRR(t, zn, dns.TypeSOA, 3600, []string{"ns1.example.net. admin.example.net. 1 3600 600 86400 300"}, zn)
	}
	makeNS := func(zn dns.Name) dns.RRset {
		return mustParseRR(t, zn, dns.TypeNS, 3600, []string{"ns1.example.net."}, zn)
	}
	sA, nA := makeSOA(zA), makeNS(zA)
	sB, nB := makeSOA(zB), makeNS(zB)
	sC, nC := makeSOA(zC), makeNS(zC)
	sD, nD := makeSOA(zD), makeNS(zD)
	dLeaf := mustParseRR(t, name("leaf.d-chain.example."), dns.TypeA, 300, []string{"192.0.2.200"}, zD)
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{
			{Key: ZoneKey(zA), Value: Value{Data: []byte(`{"alias_of":"b-chain.example"}`)}},
			{Key: RRsetKey(zA, zA, dns.TypeSOA), Value: Value{RRset: &sA}},
			{Key: RRsetKey(zA, zA, dns.TypeNS), Value: Value{RRset: &nA}},
			{Key: ZoneKey(zB), Value: Value{Data: []byte(`{"alias_of":"c-chain.example"}`)}},
			{Key: RRsetKey(zB, zB, dns.TypeSOA), Value: Value{RRset: &sB}},
			{Key: RRsetKey(zB, zB, dns.TypeNS), Value: Value{RRset: &nB}},
			{Key: ZoneKey(zC), Value: Value{Data: []byte(`{"alias_of":"d-chain.example"}`)}},
			{Key: RRsetKey(zC, zC, dns.TypeSOA), Value: Value{RRset: &sC}},
			{Key: RRsetKey(zC, zC, dns.TypeNS), Value: Value{RRset: &nC}},
			{Key: ZoneKey(zD), Value: Value{Data: []byte(`{}`)}},
			{Key: RRsetKey(zD, zD, dns.TypeSOA), Value: Value{RRset: &sD}},
			{Key: RRsetKey(zD, zD, dns.TypeNS), Value: Value{RRset: &nD}},
			{Key: RRsetKey(zD, name("leaf.d-chain.example."), dns.TypeA), Value: Value{RRset: &dLeaf}},
		},
	}); err != nil {
		t.Fatalf("same-batch 3-hop chain commit: %v", err)
	}
	// Immediately after single-batch commit, a-chain must serve leaf.a-chain.example.!
	if r := s.Zones().Find(zA, dns.TypeA).Lookup(name("leaf.a-chain.example."), dns.TypeA); r.Kind != dns.Found {
		t.Fatalf("same-batch renew failed to materialize 3-hop chain on a-chain: %v", r.Kind)
	}
	// Close and reopen store: loadAllZones topological sort must materialize 3-hop chain too!
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s2.Close() })
	if r := s2.Zones().Find(zA, dns.TypeA).Lookup(name("leaf.a-chain.example."), dns.TypeA); r.Kind != dns.Found {
		t.Fatalf("reopen loadAllZones failed to materialize 3-hop chain on a-chain: %v", r.Kind)
	}
}

func TestAudit026AliasTemplateTargetStateAndTransitions(t *testing.T) {
	ctx := t.Context()

	// 1. Direct applyAliasOrTemplate checks: disabled primary, catalog, secondary, and secondary_catalog
	// targets MUST be ignored for both AliasOf and Template.
	zOwn := name("own.example.")
	ownSOA := mustParseRR(t, zOwn, dns.TypeSOA, 3600, []string{"ns1.example.net. admin.example.net. 1 3600 600 86400 300"}, zOwn)
	ownNS := mustParseRR(t, zOwn, dns.TypeNS, 3600, []string{"ns1.example.net."}, zOwn)
	ownSets := []dns.RRset{ownSOA, ownNS}

	makeTargetCopy := func(origin string, kind ZoneKind, disabled bool) (Key, *zoneCopy) {
		zn := name(origin)
		tSOA := mustParseRR(t, zn, dns.TypeSOA, 3600, []string{"ns1.example.net. admin.example.net. 1 3600 600 86400 300"}, zn)
		tNS := mustParseRR(t, zn, dns.TypeNS, 3600, []string{"ns1.example.net."}, zn)
		tA := mustParseRR(t, name("secret."+origin), dns.TypeA, 300, []string{"192.0.2.77"}, zn)
		zBuilt, probs := dns.NewZone(zn, []dns.RRset{tSOA, tNS, tA})
		if len(probs) > 0 {
			t.Fatal(probs)
		}
		return ZoneKey(zn), &zoneCopy{head: zoneHead{kind: kind, disabled: disabled, rawValue: `{}`}, zone: zBuilt}
	}
	all := map[Key]*zoneCopy{}
	for _, spec := range []struct {
		origin   string
		kind     ZoneKind
		disabled bool
	}{
		{"dis.example.", ZoneKindPrimary, true},
		{"cat.example.", ZoneKindCatalog, false},
		{"sec.example.", ZoneKindSecondary, false},
		{"seccat.example.", ZoneKindSecondaryCatalog, false},
	} {
		k, cp := makeTargetCopy(spec.origin, spec.kind, spec.disabled)
		all[k] = cp
	}
	for _, ref := range []string{"dis.example.", "cat.example.", "sec.example.", "seccat.example."} {
		if got := applyAliasOrTemplate(zOwn, ZoneData{AliasOf: ref}, ownSets, all, 100); len(got) != 2 {
			t.Errorf("applyAliasOrTemplate(AliasOf=%q) leaked target records: got %d sets, want 2", ref, len(got))
		}
		if got := applyAliasOrTemplate(zOwn, ZoneData{Template: ref}, ownSets, all, 100); len(got) != 2 {
			t.Errorf("applyAliasOrTemplate(Template=%q) leaked target records: got %d sets, want 2", ref, len(got))
		}
	}

	// 2. Store SetZoneOptions target validation + live disabled/re-enabled/kind-transition re-materialization.
	dir := t.TempDir()
	s, err := Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	target := createTestPrimaryZone(t, s, "target.example.")
	mid := createTestPrimaryZone(t, s, "mid.example.")
	leaf := createTestPrimaryZone(t, s, "leaf.example.")
	tplDep := createTestPrimaryZone(t, s, "tpl-dep.example.")
	disTarget := createTestPrimaryZone(t, s, "dis-target.example.")

	// Create catalog, secondary, and secondary_catalog zones.
	catZ := name("cat-target.example.")
	catSets, err := BuildCatalogRRsets(catZ, nil, "", "ns1.example.net.", "admin.example.net.")
	if err != nil {
		t.Fatal(err)
	}
	catItems := []EditItem{{Key: ZoneKey(catZ), Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindCatalog})}}}
	for _, cs := range catSets {
		cp := cs
		catItems = append(catItems, EditItem{Key: RRsetKey(catZ, cs.Name, cs.Type), Value: Value{RRset: &cp}})
	}
	secZ := name("sec-target.example.")
	secCatZ := name("seccat-target.example.")
	targetSecA := mustParseRR(t, name("secret.target.example."), dns.TypeA, 300, []string{"192.0.2.88"}, target)
	midOwnA := mustParseRR(t, name("own.mid.example."), dns.TypeA, 300, []string{"192.0.2.11"}, mid)
	tplOwnA := mustParseRR(t, name("own.tpl-dep.example."), dns.TypeA, 300, []string{"192.0.2.12"}, tplDep)
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: append(catItems,
			EditItem{Key: ZoneKey(secZ), Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindSecondary})}},
			EditItem{Key: ZoneKey(secCatZ), Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindSecondaryCatalog})}},
			EditItem{Key: RRsetKey(target, name("secret.target.example."), dns.TypeA), Value: Value{RRset: &targetSecA}},
			EditItem{Key: RRsetKey(mid, name("own.mid.example."), dns.TypeA), Value: Value{RRset: &midOwnA}},
			EditItem{Key: RRsetKey(tplDep, name("own.tpl-dep.example."), dns.TypeA), Value: Value{RRset: &tplOwnA}},
		),
	}); err != nil {
		t.Fatal(err)
	}
	disZI, _ := s.ZoneInfo(ZoneKey(disTarget))
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(disTarget), Base: disZI.Version,
		SetDisabled: true, Disabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	// validateZoneOptionRefs refuses missing (ErrNotFound), disabled, catalog, secondary, and secondary_catalog (ErrInvalidInput).
	midZI, _ := s.ZoneInfo(ZoneKey(mid))
	missingRef := "missing.example"
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(mid), Base: midZI.Version,
		SetAliasOf: true, AliasOf: &missingRef,
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing alias_of target: got %v, want ErrNotFound", err)
	}
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(mid), Base: midZI.Version,
		SetTemplate: true, Template: &missingRef,
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing template target: got %v, want ErrNotFound", err)
	}
	for _, badTarget := range []string{"dis-target.example", "cat-target.example", "sec-target.example", "seccat-target.example"} {
		ref := badTarget
		if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
			Author: "admin", Source: SourceAPI, Zone: ZoneKey(mid), Base: midZI.Version,
			SetAliasOf: true, AliasOf: &ref,
		}); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("alias_of=%s: got %v, want ErrInvalidInput", ref, err)
		}
		if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
			Author: "admin", Source: SourceAPI, Zone: ZoneKey(mid), Base: midZI.Version,
			SetTemplate: true, Template: &ref,
		}); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("template=%s: got %v, want ErrInvalidInput", ref, err)
		}
	}

	// Build chain leaf -> mid -> target and template tpl-dep -> target.
	targetRef, midRef := "target.example", "mid.example"
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(mid), Base: midZI.Version,
		SetAliasOf: true, AliasOf: &targetRef,
	}); err != nil {
		t.Fatal(err)
	}
	leafZI, _ := s.ZoneInfo(ZoneKey(leaf))
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(leaf), Base: leafZI.Version,
		SetAliasOf: true, AliasOf: &midRef,
	}); err != nil {
		t.Fatal(err)
	}
	tplDepZI, _ := s.ZoneInfo(ZoneKey(tplDep))
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(tplDep), Base: tplDepZI.Version,
		SetTemplate: true, Template: &targetRef,
	}); err != nil {
		t.Fatal(err)
	}

	assertSecretServed := func(st *Store, want bool, stage string) {
		t.Helper()
		wantKind := dns.NoName
		if want {
			wantKind = dns.Found
		}
		for _, pair := range [][2]string{
			{"mid.example.", "secret.mid.example."},
			{"leaf.example.", "secret.leaf.example."},
			{"tpl-dep.example.", "secret.tpl-dep.example."},
		} {
			z := st.Zones().Find(name(pair[0]), dns.TypeA)
			if z == nil {
				t.Fatalf("%s: dependent zone %s missing from served snapshot", stage, pair[0])
			}
			if got := z.Lookup(name(pair[1]), dns.TypeA).Kind; got != wantKind {
				t.Fatalf("%s: %s lookup = %v, want %v", stage, pair[1], got, wantKind)
			}
		}
	}

	assertSecretServed(s, true, "initial active target")

	// Disable target.example -> ALL dependent zones (including 2-hop leaf and template) MUST stop materializing immediately!
	tZI, _ := s.ZoneInfo(ZoneKey(target))
	tDisRes, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(target), Base: tZI.Version,
		SetDisabled: true, Disabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	assertSecretServed(s, false, "after disabling target")
	if r := s.Zones().Find(mid, dns.TypeA).Lookup(name("own.mid.example."), dns.TypeA); r.Kind != dns.Found {
		t.Fatalf("mid did not fall back to own record when target disabled: %v", r.Kind)
	}
	if r := s.Zones().Find(tplDep, dns.TypeA).Lookup(name("own.tpl-dep.example."), dns.TypeA); r.Kind != dns.Found {
		t.Fatalf("tpl-dep lost own record when target disabled: %v", r.Kind)
	}

	// Reopen database while target.example is disabled -> loadAllZones MUST keep dependents unmaterialized!
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	assertSecretServed(s, false, "after reopen with disabled target")

	// Re-enable target.example -> dependents immediately re-materialize!
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(target), Base: tDisRes.Version,
		SetDisabled: true, Disabled: false,
	}); err != nil {
		t.Fatal(err)
	}
	assertSecretServed(s, true, "after re-enabling target")

	// Transition target.example to Kind=Catalog -> dependents immediately stop materializing!
	tItem, _ := s.Item(ctx, ZoneKey(target))
	catRes, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: ZoneKey(target), Base: tItem.Version, Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindCatalog})}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	assertSecretServed(s, false, "after target changed to catalog")

	// Back to Primary, then transition target.example to Kind=Secondary -> dependents immediately stop materializing!
	primRes, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: ZoneKey(target), Base: catRes.Version, Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindPrimary})}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	assertSecretServed(s, true, "after target restored to primary")
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: ZoneKey(target), Base: primRes.Version, Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindSecondary})}}},
	}); err != nil {
		t.Fatal(err)
	}
	assertSecretServed(s, false, "after target changed to secondary")

	// 3. Transitive CheckTarget enforcement and cycle-oracle prevention in SetZoneOptions / validateZoneOptionRefs.
	ca := createTestPrimaryZone(t, s, "ca.example.")
	cb := createTestPrimaryZone(t, s, "cb.example.")
	cc := createTestPrimaryZone(t, s, "cc.example.")
	ccA := mustParseRR(t, name("deep.cc.example."), dns.TypeA, 300, []string{"192.0.2.222"}, cc)
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: RRsetKey(cc, name("deep.cc.example."), dns.TypeA), Value: Value{RRset: &ccA}}},
	}); err != nil {
		t.Fatal(err)
	}
	cbZI, _ := s.ZoneInfo(ZoneKey(cb))
	ccRef, cbRef, caRef := "cc.example", "cb.example", "ca.example"
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(cb), Base: cbZI.Version,
		SetAliasOf: true, AliasOf: &ccRef,
	}); err != nil {
		t.Fatal(err)
	}

	errDenied := errors.New("target zone denied")
	allowABOnly := func(_ context.Context, z dns.Name) error {
		if z.Equal(ca) || z.Equal(cb) {
			return nil
		}
		return errDenied
	}
	allowABC := func(_ context.Context, z dns.Name) error {
		if z.Equal(ca) || z.Equal(cb) || z.Equal(cc) {
			return nil
		}
		return errDenied
	}

	caZI, _ := s.ZoneInfo(ZoneKey(ca))
	// Transitive denial when cc is active.
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(ca), Base: caZI.Version,
		SetAliasOf: true, AliasOf: &cbRef, CheckTarget: allowABOnly,
	}); !errors.Is(err, errDenied) {
		t.Fatalf("transitive active target without permission: got %v, want errDenied", err)
	}

	// Transitive denial when cc is disabled.
	ccZI, _ := s.ZoneInfo(ZoneKey(cc))
	ccDis, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(cc), Base: ccZI.Version,
		SetDisabled: true, Disabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(ca), Base: caZI.Version,
		SetAliasOf: true, AliasOf: &cbRef, CheckTarget: allowABOnly,
	}); !errors.Is(err, errDenied) {
		t.Fatalf("transitive disabled target without permission: got %v, want errDenied", err)
	}
	ccEn, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(cc), Base: ccDis.Version,
		SetDisabled: true, Disabled: false,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Cycle oracle on cc: cb -> cc -> ca. Denied caller MUST receive errDenied (not ErrZoneAliasCycle);
	// authorized caller MUST receive ErrZoneAliasCycle!
	ccToCA, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(cc), Base: ccEn.Version,
		SetAliasOf: true, AliasOf: &caRef,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(ca), Base: caZI.Version,
		SetAliasOf: true, AliasOf: &cbRef, CheckTarget: allowABOnly,
	}); !errors.Is(err, errDenied) {
		t.Fatalf("transitive cycle without permission on cc: got %v, want errDenied", err)
	}
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(ca), Base: caZI.Version,
		SetAliasOf: true, AliasOf: &cbRef, CheckTarget: allowABC,
	}); !errors.Is(err, ErrZoneAliasCycle) {
		t.Fatalf("transitive cycle with permission on all hops: got %v, want ErrZoneAliasCycle", err)
	}

	// Clear cc -> ca and verify authorized caller succeeds through the full chain ca -> cb -> cc.
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(cc), Base: ccToCA.Version,
		SetAliasOf: true, AliasOf: nil,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(ca), Base: caZI.Version,
		SetAliasOf: true, AliasOf: &cbRef, CheckTarget: allowABC,
	}); err != nil {
		t.Fatalf("authorized transitive alias_of failed: %v", err)
	}
	if r := s.Zones().Find(ca, dns.TypeA).Lookup(name("deep.ca.example."), dns.TypeA); r.Kind != dns.Found {
		t.Fatalf("authorized transitive chain missing deep.ca.example: %v", r.Kind)
	}
}

// TestAudit035PerRRsetMetaInvariantsScaleIXFRAndD0034 verifies all 6 properties of task 035:
// (1) Zone.version is never mutated when editing RRsets with metadata;
// (2) exact MaxBatchItems (1,000) annotated RRsets succeed in a single CommitRRsets batch;
// (3) > 5,000 annotated RRsets in one zone succeed without hitting MaxItemSize (511 KiB);
// (4) incremental patchZone + continuous recordIXFRDiff survive comment, disabled, and weights edits;
// (5) D-0034 wire compatibility (omitted meta when zero, unknown future fields preserved across
// relay/snapshot/edits, legacy 0.13 KindZone.RRsetMeta read-time fallback & explicit "{}" clear).
func TestAudit035PerRRsetMetaInvariantsScaleIXFRAndD0034(t *testing.T) {
	t.Run("ZoneVersionUnchangedAndContinuousIXFR", func(t *testing.T) {
		ctx := t.Context()
		s, err := Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })

		z := createTestPrimaryZone(t, s, "ixfr-meta.example.")
		zVer0 := s.ZoneSerial(z)
		zi0, ok := s.ZoneInfo(ZoneKey(z))
		if !ok {
			t.Fatal("zone missing")
		}
		appName := name("app.ixfr-meta.example.")
		a1 := mustParseRR(t, appName, dns.TypeA, 300, []string{"192.0.2.1"}, z)
		a2 := mustParseRR(t, appName, dns.TypeA, 300, []string{"192.0.2.1", "192.0.2.2"}, z)

		// Step 1: create app with comment + expires_at.
		future := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
		r1, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{{
			EditItem: EditItem{Key: RRsetKey(z, appName, dns.TypeA), Value: Value{RRset: &a1}},
			Meta:     &RRsetMetaPatch{SetComment: true, Comment: "c1", SetExpiresAt: true, ExpiresAt: &future},
		}}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		ser1 := s.ZoneSerial(z)
		if ser1 == zVer0 {
			t.Fatalf("serial did not advance after step 1: %d", ser1)
		}

		// Step 2: change comment ONLY -> must NOT mutate Zone.version and must preserve continuous IXFR!
		r2, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{{
			EditItem: EditItem{Key: RRsetKey(z, appName, dns.TypeA), Base: r1.Version, Value: Value{RRset: &a1}},
			Meta:     &RRsetMetaPatch{SetComment: true, Comment: "c2-only-comment"},
		}}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if diffs, cont, err := s.IXFRDiffs(ctx, z, ser1); err != nil || !cont || len(diffs) != 1 {
			t.Fatalf("comment edit broke IXFR chain: diffs=%d cont=%v err=%v", len(diffs), cont, err)
		}

		// Step 3: toggle disabled=true -> incremental patchZone removes app from zone + records IXFR removal!
		r3, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{{
			EditItem: EditItem{Key: RRsetKey(z, appName, dns.TypeA), Base: r2.Version, Value: Value{RRset: &a1}},
			Meta:     &RRsetMetaPatch{SetDisabled: true, Disabled: true},
		}}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if r := s.Zones().Find(z, dns.TypeA).Lookup(appName, dns.TypeA); r.Kind != dns.NoName {
			t.Fatalf("disabled app still served: %v", r.Kind)
		}

		// Step 4: re-enable + 2 IPs + weights -> incremental patchZone compiles WeightedPool + continuous IXFR!
		if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{{
			EditItem: EditItem{Key: RRsetKey(z, appName, dns.TypeA), Base: r3.Version, Value: Value{RRset: &a2}},
			Meta:     &RRsetMetaPatch{SetDisabled: true, Disabled: false, SetWeights: true, Weights: []uint32{1, 3}},
		}}, nil, nil); err != nil {
			t.Fatal(err)
		}
		if diffs, cont, err := s.IXFRDiffs(ctx, z, ser1); err != nil || !cont || len(diffs) != 3 {
			t.Fatalf("expected continuous 3-step IXFR chain from ser1, got diffs=%d cont=%v err=%v", len(diffs), cont, err)
		}
		snap := s.ServedSnapshot()
		if pool := snap.WeightedPool(snap.Zones.Find(z, dns.TypeA), appName, dns.TypeA); pool == nil || pool.TotalWeight() != 4 {
			t.Fatalf("incremental patchZone WeightedPool = %v, want total weight 4", pool)
		}

		// KindZone.Version must be 100% unchanged across all 4 annotated edits!
		ziAfter, _ := s.ZoneInfo(ZoneKey(z))
		if ziAfter.Version != zi0.Version {
			t.Fatalf("KindZone.Version mutated by CommitRRsets: got %s, want %s", ziAfter.Version, zi0.Version)
		}
	})

	t.Run("Exact1000BatchAndOver5000AnnotatedRRsets", func(t *testing.T) {
		ctx := t.Context()
		s, err := Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })

		z := createTestPrimaryZone(t, s, "scale-meta.example.")
		zi0, _ := s.ZoneInfo(ZoneKey(z))
		longComment := strings.Repeat("c", 200)

		// 1. Exact MaxBatchItems (1,000) annotated RRsets in a single CommitRRsets batch.
		batch1000 := make([]RRsetEdit, MaxBatchItems)
		for i := range MaxBatchItems {
			owner := name(fmt.Sprintf("h%04d.scale-meta.example.", i))
			rr := mustParseRR(t, owner, dns.TypeA, 300, []string{fmt.Sprintf("192.0.%d.%d", i/250+1, i%250+1)}, z)
			batch1000[i] = RRsetEdit{
				EditItem: EditItem{Key: RRsetKey(z, owner, dns.TypeA), Value: Value{RRset: &rr}},
				Meta:     &RRsetMetaPatch{SetComment: true, Comment: longComment, SetDisabled: true, Disabled: i%10 == 0},
			}
		}
		if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, batch1000, nil, nil); err != nil {
			t.Fatalf("exact 1000-item CommitRRsets with meta failed: %v", err)
		}

		// 2. Add 4,200 more annotated RRsets (total 5,200 * >220 B > 1.1 MB aggregate metadata, far above 511 KiB).
		for chunk := range 6 {
			const perChunk = 700
			edits := make([]RRsetEdit, perChunk)
			for j := range perChunk {
				idx := MaxBatchItems + chunk*perChunk + j
				owner := name(fmt.Sprintf("h%04d.scale-meta.example.", idx))
				rr := mustParseRR(t, owner, dns.TypeA, 300, []string{fmt.Sprintf("198.51.%d.%d", (idx/250)%250, idx%250+1)}, z)
				edits[j] = RRsetEdit{
					EditItem: EditItem{Key: RRsetKey(z, owner, dns.TypeA), Value: Value{RRset: &rr}},
					Meta:     &RRsetMetaPatch{SetComment: true, Comment: longComment},
				}
			}
			if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, edits, nil, nil); err != nil {
				t.Fatalf("scale chunk %d failed: %v", chunk, err)
			}
		}

		// Verify KindZone stayed untouched ("{}") and metadata is readable on the 5,199th RRset.
		zItem, err := s.Item(ctx, ZoneKey(z))
		if err != nil {
			t.Fatal(err)
		}
		if zItem.Version != zi0.Version || string(zItem.Value.Data) != `{}` {
			t.Fatalf("KindZone mutated during 5200 annotated RRsets: ver=%s data=%s", zItem.Version, zItem.Value.Data)
		}
		lastOwner := name("h5199.scale-meta.example.")
		det, _, err := s.SetDetails(ctx, ZoneKey(z), []SetID{{Name: lastOwner, Type: dns.TypeA}}, 64<<10)
		if err != nil || len(det) != 1 || det[0].Meta.Comment != longComment {
			t.Fatalf("SetDetails on 5200th annotated RRset = %+v, err=%v", det, err)
		}
	})

	t.Run("D0034WireCompatAndLegacyFallbackAndUnknownFields", func(t *testing.T) {
		a, b, c := newServer(t), newServer(t), newServer(t)
		a.commit(t, newZone(testZone)...)
		b.pull(t, a)
		c.pull(t, a)

		z := name(testZone)
		plainName := name("plain." + testZone)
		plainRR := mustParseRR(t, plainName, dns.TypeA, 300, []string{"192.0.2.1"}, z)
		resPlain, err := a.CommitRRsets(t.Context(), "admin", SourceAPI, false, []RRsetEdit{{
			EditItem: EditItem{Key: RRsetKey(z, plainName, dns.TypeA), Value: Value{RRset: &plainRR}},
		}}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		// 1. Plain RRset wire JSON MUST omit "meta" completely (identical to 0.13 wire format).
		plainBatch := a.batch(t, resPlain)
		wirePlain, err := MarshalWireBatch(plainBatch)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(wirePlain), `"meta"`) {
			t.Fatalf("plain RRset wire batch unexpectedly emitted meta field: %s", wirePlain)
		}

		// 2. Future minor version batch with unknown metadata field inside wireRRset.meta survives
		// Apply, relay via Batches, ExportSnapshot/ImportSnapshot, and local CommitRRsets edits.
		futName := name("fut." + testZone)
		futRR := mustParseRR(t, futName, dns.TypeA, 300, []string{"192.0.2.2"}, z)
		futRaw := rawOf(&futRR)
		futRaw.Meta = json.RawMessage(`{"comment":"from-v15","future_flag":42}`)
		futVer := Version{Time: milliseconds(testStart.Add(2 * time.Second)), Server: 99}
		futBatch := Batch{
			BatchInfo: BatchInfo{Origin: 99, Seq: 1, Version: futVer, Author: "v15", Source: SourceAPI, Time: testStart.Add(2 * time.Second)},
			Changes: []Change{{
				Key:     RRsetKey(z, futName, dns.TypeA),
				Op:      OpPut,
				Value:   Value{Raw: futRaw},
				Created: a.created(t, ZoneKey(z)),
			}},
		}
		wireFut, err := MarshalWireBatch(futBatch)
		if err != nil {
			t.Fatal(err)
		}
		decFut, err := UnmarshalWireBatch(wireFut)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.Apply(t.Context(), decFut); err != nil {
			t.Fatalf("Apply future meta batch: %v", err)
		}
		// Relay via Batches -> b, and via ExportSnapshot/ImportSnapshot -> c.
		b.pull(t, a)
		var chunks []SnapshotChunk
		if err := a.ExportSnapshot(t.Context(), func(ch SnapshotChunk) error {
			wire, merr := MarshalWireSnapshot(ch)
			if merr != nil {
				return merr
			}
			dec, uerr := UnmarshalWireSnapshot(wire)
			if uerr != nil {
				return uerr
			}
			chunks = append(chunks, dec)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := c.ImportSnapshot(t.Context(), chunks); err != nil {
			t.Fatal(err)
		}
		for _, srv := range []*server{a, b, c} {
			got, err := srv.Item(t.Context(), RRsetKey(z, futName, dns.TypeA))
			if err != nil {
				t.Fatal(err)
			}
			if got.Value.Meta == nil || got.Value.Meta.Comment != "from-v15" || !strings.Contains(string(got.Value.Raw.Meta), `"future_flag":42`) {
				t.Fatalf("future unknown meta field lost: meta=%+v raw=%s", got.Value.Meta, got.Value.Raw.Meta)
			}
		}
		// Editing comment locally via CommitRRsets preserves unknown future_flag!
		futCur := a.item(t, RRsetKey(z, futName, dns.TypeA))
		if _, err := a.after(3*time.Second).CommitRRsets(t.Context(), "admin", SourceAPI, false, []RRsetEdit{{
			EditItem: EditItem{Key: futCur.Key, Base: futCur.Version, Value: Value{RRset: &futRR}},
			Meta:     &RRsetMetaPatch{SetComment: true, Comment: "edited-v14"},
		}}, nil, nil); err != nil {
			t.Fatal(err)
		}
		futAfter := a.item(t, futCur.Key)
		if futAfter.Value.Meta == nil || futAfter.Value.Meta.Comment != "edited-v14" || !strings.Contains(string(futAfter.Value.Raw.Meta), `"future_flag":42`) {
			t.Fatalf("CommitRRsets dropped unknown future meta field: meta=%+v raw=%s", futAfter.Value.Meta, futAfter.Value.Raw.Meta)
		}

		// 3. Legacy 0.13 batch carrying ZoneData.RRsetMeta + RRset without "meta" works via fallback,
		// and clearing disabled on 0.14 writes explicit "{}" so disabled NEVER resurrects even after SetZoneOptions.
		legName := name("legacy." + testZone)
		legRR := mustParseRR(t, legName, dns.TypeA, 300, []string{"192.0.2.3"}, z)
		legVer := Version{Time: milliseconds(testStart.Add(4 * time.Second)), Server: 98}
		legZD := ZoneData{RRsetMeta: map[string]RRsetMeta{
			RRsetMetaKey(legName, dns.TypeA): {Disabled: true, Comment: "from-0.13"},
		}}
		legBatch := Batch{
			BatchInfo: BatchInfo{Origin: 98, Seq: 1, Version: legVer, Author: "v13", Source: SourceAPI, Time: testStart.Add(4 * time.Second)},
			Changes: []Change{
				{Key: RRsetKey(z, legName, dns.TypeA), Op: OpPut, Value: Value{RRset: &legRR}, Created: a.created(t, ZoneKey(z))},
				{Key: ZoneKey(z), Op: OpPut, Value: Value{Data: EncodeZoneData(legZD)}, Created: a.created(t, ZoneKey(z))},
			},
		}
		if _, err := a.Apply(t.Context(), legBatch); err != nil {
			t.Fatalf("Apply legacy 0.13 batch: %v", err)
		}
		if r := a.Zones().Find(z, dns.TypeA).Lookup(legName, dns.TypeA); r.Kind != dns.NoName {
			t.Fatalf("legacy 0.13 disabled RRset leaked into DNS answers: %v", r.Kind)
		}
		// Now clear disabled & comment on 0.14 -> writes explicit "{}" tombstone over legacy KindZone map.
		legCur := a.item(t, RRsetKey(z, legName, dns.TypeA))
		if _, err := a.after(5*time.Second).CommitRRsets(t.Context(), "admin", SourceAPI, false, []RRsetEdit{{
			EditItem: EditItem{Key: legCur.Key, Base: legCur.Version, Value: Value{RRset: &legRR}},
			Meta:     &RRsetMetaPatch{SetDisabled: true, Disabled: false, SetComment: true, Comment: ""},
		}}, nil, nil); err != nil {
			t.Fatal(err)
		}
		// Even after a later KindZone edit (e.g. SetZoneECS), legacy disabled MUST NOT resurrect!
		zCur := a.item(t, ZoneKey(z))
		if _, err := a.after(6*time.Second).SetZoneECS(t.Context(), ZoneECSChange{
			Author: "admin", Source: SourceAPI, Zone: ZoneKey(z), Base: zCur.Version, Enabled: true,
		}); err != nil {
			t.Fatal(err)
		}
		if r := a.Zones().Find(z, dns.TypeA).Lookup(legName, dns.TypeA); r.Kind != dns.Found {
			t.Fatalf("cleared legacy disabled RRset resurrected after SetZoneECS: %v", r.Kind)
		}
		legAfter := a.item(t, legCur.Key)
		if legAfter.Value.Meta != nil && !legAfter.Value.Meta.IsZero() {
			t.Fatalf("cleared legacy RRset unexpectedly shows meta: %+v", legAfter.Value.Meta)
		}
	})
}

func TestAudit062DependentZonesDoNotBlockTargetEdits(t *testing.T) {
	ctx := t.Context()
	s, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	tpl := createTestPrimaryZone(t, s, "tpl.example.")
	child := createTestPrimaryZone(t, s, "child.example.")
	child2 := createTestPrimaryZone(t, s, "child2.example.")

	// Use an external apex NS on tpl so adding ns1 CNAME in tpl is valid in tpl itself and only
	// conflicts with child2's own apex NS (ns1.child2.example.).
	tplNSItem, err := s.Item(ctx, RRsetKey(tpl, tpl, dns.TypeNS))
	if err != nil {
		t.Fatal(err)
	}
	tplExtNS := mustParseRR(t, tpl, dns.TypeNS, 3600, []string{"ns1.provider.net."}, tpl)
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: tplNSItem.Key, Base: tplNSItem.Version, Value: Value{RRset: &tplExtNS}}},
	}); err != nil {
		t.Fatal(err)
	}

	// Add a delegation sub.tpl.example. NS in tpl so child's *.sub.child.example. NS starts occluded.
	tplSubNS := mustParseRR(t, name("sub.tpl.example."), dns.TypeNS, 3600, []string{"ns1.other.net."}, tpl)
	tplSubRes, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: RRsetKey(tpl, name("sub.tpl.example."), dns.TypeNS), Value: Value{RRset: &tplSubNS}}},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Populate child with www CNAME, app A, @ MX 10 mail.child.example., and link child -> tpl (template).
	childWWW := mustParseRR(t, name("www.child.example."), dns.TypeCNAME, 300, []string{"own.example.net."}, child)
	childApp := mustParseRR(t, name("app.child.example."), dns.TypeA, 300, []string{"192.0.2.55"}, child)
	childMX := mustParseRR(t, child, dns.TypeMX, 300, []string{"10 mail.child.example."}, child)
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{
			{Key: RRsetKey(child, name("www.child.example."), dns.TypeCNAME), Value: Value{RRset: &childWWW}},
			{Key: RRsetKey(child, name("app.child.example."), dns.TypeA), Value: Value{RRset: &childApp}},
			{Key: RRsetKey(child, child, dns.TypeMX), Value: Value{RRset: &childMX}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Set child2 apex NS to ns1.child2.example. (so ns1 CNAME in tpl triggers ErrTargetAlias in child2).
	child2NSItem, err := s.Item(ctx, RRsetKey(child2, child2, dns.TypeNS))
	if err != nil {
		t.Fatal(err)
	}
	child2NS := mustParseRR(t, child2, dns.TypeNS, 3600, []string{"ns1.child2.example."}, child2)
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: child2NSItem.Key, Base: child2NSItem.Version, Value: Value{RRset: &child2NS}}},
	}); err != nil {
		t.Fatal(err)
	}

	tplRef := "tpl.example"
	childZI, _ := s.ZoneInfo(ZoneKey(child))
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(child), Base: childZI.Version,
		SetTemplate: true, Template: &tplRef,
	}); err != nil {
		t.Fatal(err)
	}
	child2ZI, _ := s.ZoneInfo(ZoneKey(child2))
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(child2), Base: child2ZI.Version,
		SetAliasOf: true, AliasOf: &tplRef,
	}); err != nil {
		t.Fatal(err)
	}

	// Add *.sub.child.example. NS while occluded by inherited sub.child.example. NS delegation.
	childWildNS := mustParseRR(t, name("*.sub.child.example."), dns.TypeNS, 300, []string{"ns1.other.net."}, child)
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: RRsetKey(child, name("*.sub.child.example."), dns.TypeNS), Value: Value{RRset: &childWildNS}}},
	}); err != nil {
		t.Fatal(err)
	}

	// Edit tpl: add www A, app CNAME, mail CNAME, ns1 CNAME, _acme-challenge TXT, and delete sub NS
	// (uncovering ErrWildcardNS in child, ErrTargetAlias in child and child2).
	// Neither Preview nor Commit on tpl may be blocked!
	tplEdits := []EditItem{
		{Key: RRsetKey(tpl, name("www.tpl.example."), dns.TypeA), Value: Value{RRset: ptrRR(mustParseRR(t, name("www.tpl.example."), dns.TypeA, 300, []string{"192.0.2.10"}, tpl))}},
		{Key: RRsetKey(tpl, name("app.tpl.example."), dns.TypeCNAME), Value: Value{RRset: ptrRR(mustParseRR(t, name("app.tpl.example."), dns.TypeCNAME, 300, []string{"hijack.example.net."}, tpl))}},
		{Key: RRsetKey(tpl, name("mail.tpl.example."), dns.TypeCNAME), Value: Value{RRset: ptrRR(mustParseRR(t, name("mail.tpl.example."), dns.TypeCNAME, 300, []string{"mail-alias.example.net."}, tpl))}},
		{Key: RRsetKey(tpl, name("ns1.tpl.example."), dns.TypeCNAME), Value: Value{RRset: ptrRR(mustParseRR(t, name("ns1.tpl.example."), dns.TypeCNAME, 300, []string{"ns1-alias.example.net."}, tpl))}},
		{Key: RRsetKey(tpl, name("_acme-challenge.tpl.example."), dns.TypeTXT), Value: Value{RRset: ptrRR(mustParseRR(t, name("_acme-challenge.tpl.example."), dns.TypeTXT, 60, []string{`"tok"`}, tpl))}},
		{Key: RRsetKey(tpl, name("sub.tpl.example."), dns.TypeNS), Base: tplSubRes.Version},
	}

	prev, err := s.Preview(ctx, Edit{Author: "tpl-ed", Source: SourceAPI, Items: tplEdits})
	if err != nil {
		t.Fatalf("Preview on tpl failed: %v", err)
	}
	if len(prev.Problems) != 0 {
		t.Fatalf("Preview on tpl returned blocking problems: %+v", prev.Problems)
	}

	res, err := s.Commit(ctx, Edit{Author: "tpl-ed", Source: SourceAPI, Items: tplEdits})
	if err != nil {
		t.Fatalf("Commit on tpl blocked by dependent zones: %v", err)
	}

	// Dependent problems are degraded to Warnings (per D-0017) and recorded in s.Problems(child/child2).
	hasChildTargetAlias, hasChildWildcardNS, hasChild2TargetAlias := false, false, false
	for _, w := range res.Warnings {
		switch {
		case w.Zone.Zone.Equal(child) && errors.Is(w.Err, dns.ErrTargetAlias):
			hasChildTargetAlias = true
		case w.Zone.Zone.Equal(child) && errors.Is(w.Err, dns.ErrWildcardNS):
			hasChildWildcardNS = true
		case w.Zone.Zone.Equal(child2) && errors.Is(w.Err, dns.ErrTargetAlias):
			hasChild2TargetAlias = true
		}
	}
	if !hasChildTargetAlias || !hasChildWildcardNS || !hasChild2TargetAlias {
		t.Fatalf("expected degraded dependent warnings, got %+v", res.Warnings)
	}
	for _, p := range s.Problems(ZoneKey(child)) {
		if errors.Is(p.Err, dns.ErrCNAMEAlone) {
			t.Fatalf("child has unexpected ErrCNAMEAlone: %v", p)
		}
	}

	// Direct edits on child still enforce ErrCNAMEAlone and ErrTargetAlias strictly.
	if _, err := s.Commit(ctx, Edit{
		Author: "child-ed", Source: SourceAPI,
		Items: []EditItem{{
			Key:   RRsetKey(child, name("www.child.example."), dns.TypeA),
			Value: Value{RRset: ptrRR(mustParseRR(t, name("www.child.example."), dns.TypeA, 300, []string{"192.0.2.99"}, child))},
		}},
	}); !errors.Is(err, dns.ErrCNAMEAlone) {
		t.Fatalf("direct child ErrCNAMEAlone: got %v, want ErrCNAMEAlone", err)
	}
	if _, err := s.Commit(ctx, Edit{
		Author: "child-ed", Source: SourceAPI,
		Items: []EditItem{{
			Key:   RRsetKey(child, name("mx2.child.example."), dns.TypeMX),
			Value: Value{RRset: ptrRR(mustParseRR(t, name("mx2.child.example."), dns.TypeMX, 300, []string{"10 mail.child.example."}, child))},
		}},
	}); !errors.Is(err, dns.ErrTargetAlias) {
		t.Fatalf("direct child ErrTargetAlias: got %v, want ErrTargetAlias", err)
	}

	// SetZoneOptions directly editing child3 (which has @ MX 10 mail.child3.example.) to point to tpl
	// still enforces ErrTargetAlias because child3 IS directly edited!
	child3 := createTestPrimaryZone(t, s, "child3.example.")
	child3MX := mustParseRR(t, child3, dns.TypeMX, 300, []string{"10 mail.child3.example."}, child3)
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: RRsetKey(child3, child3, dns.TypeMX), Value: Value{RRset: &child3MX}}},
	}); err != nil {
		t.Fatal(err)
	}
	child3ZI, _ := s.ZoneInfo(ZoneKey(child3))
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(child3), Base: child3ZI.Version,
		SetTemplate: true, Template: &tplRef,
	}); !errors.Is(err, dns.ErrTargetAlias) {
		t.Fatalf("SetZoneOptions on conflicting child3: got %v, want ErrTargetAlias", err)
	}
}

func ptrRR(rr dns.RRset) *dns.RRset { return &rr }

func TestAudit069SyncPTROracleAndDisabledReverseZone(t *testing.T) {
	ctx := t.Context()
	s, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	fwd := createTestPrimaryZone(t, s, "tenant.example.")
	rev4 := createTestPrimaryZone(t, s, "2.0.192.in-addr.arpa.")
	rev6 := createTestPrimaryZone(t, s, "8.b.d.0.1.0.0.2.ip6.arpa.")
	revDis := createTestPrimaryZone(t, s, "100.51.198.in-addr.arpa.")

	// Create a catalog reverse zone to confirm non-primary reverse zones are also skipped.
	revCat := name("113.0.203.in-addr.arpa.")
	catSets, err := BuildCatalogRRsets(revCat, []CatalogMember{{Zone: "m1.example"}}, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	catItems := []EditItem{{
		Key:   ZoneKey(revCat),
		Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindCatalog})},
	}}
	for _, cs := range catSets {
		cp := cs
		catItems = append(catItems, EditItem{Key: RRsetKey(revCat, cs.Name, cs.Type), Value: Value{RRset: &cp}})
	}
	if _, err := s.Commit(ctx, Edit{Author: "admin", Source: SourceAPI, Items: catItems}); err != nil {
		t.Fatal(err)
	}

	// Pre-seed PTR records in rev4 and revDis before disabling revDis.
	ptr10Name := name("10.2.0.192.in-addr.arpa.")
	ptr11Name := name("11.2.0.192.in-addr.arpa.")
	ptr12Name := name("12.2.0.192.in-addr.arpa.")
	ptr6Name := name("a.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.")
	ptrDis20Name := name("20.100.51.198.in-addr.arpa.")
	ptrDis21Name := name("21.100.51.198.in-addr.arpa.")

	ptr10 := mustParseRR(t, ptr10Name, dns.TypePTR, 300, []string{"probe.tenant.example."}, rev4)
	ptr11 := mustParseRR(t, ptr11Name, dns.TypePTR, 300, []string{"other.victim.example."}, rev4)
	ptr6 := mustParseRR(t, ptr6Name, dns.TypePTR, 300, []string{"probe6.tenant.example."}, rev6)
	ptrDis20 := mustParseRR(t, ptrDis20Name, dns.TypePTR, 300, []string{"dis-host.tenant.example."}, revDis)
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{
			{Key: RRsetKey(rev4, ptr10Name, dns.TypePTR), Value: Value{RRset: &ptr10}},
			{Key: RRsetKey(rev4, ptr11Name, dns.TypePTR), Value: Value{RRset: &ptr11}},
			{Key: RRsetKey(rev6, ptr6Name, dns.TypePTR), Value: Value{RRset: &ptr6}},
			{Key: RRsetKey(revDis, ptrDis20Name, dns.TypePTR), Value: Value{RRset: &ptrDis20}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Disable revDis.
	revDisZI, _ := s.ZoneInfo(ZoneKey(revDis))
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(revDis), Base: revDisZI.Version,
		SetDisabled: true, Disabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. ErrSkipPTR (including wrapped) silently skips both upsert and removal (dry=true and dry=false)
	// without touching rev4 or rev6, matching the change list of an unhosted reverse zone.
	skipCB := func(_ context.Context, _, _ dns.Name) error {
		return fmt.Errorf("hidden zone: %w", ErrSkipPTR)
	}
	probeName := name("probe.tenant.example.")
	probeA := mustParseRR(t, probeName, dns.TypeA, 300, []string{"192.0.2.10", "192.0.2.11", "192.0.2.12"}, fwd)
	unhostedA := mustParseRR(t, probeName, dns.TypeA, 300, []string{"198.18.0.10"}, fwd)

	drySkip, err := s.CommitRRsets(ctx, "editor", SourceAPI, true, []RRsetEdit{{
		EditItem: EditItem{Key: RRsetKey(fwd, probeName, dns.TypeA), Value: Value{RRset: &probeA}},
		Meta:     &RRsetMetaPatch{SyncPTR: true},
	}}, nil, skipCB)
	if err != nil {
		t.Fatalf("dry upsert with ErrSkipPTR: %v", err)
	}
	dryUnhosted, err := s.CommitRRsets(ctx, "editor", SourceAPI, true, []RRsetEdit{{
		EditItem: EditItem{Key: RRsetKey(fwd, probeName, dns.TypeA), Value: Value{RRset: &unhostedA}},
		Meta:     &RRsetMetaPatch{SyncPTR: true},
	}}, nil, skipCB)
	if err != nil {
		t.Fatalf("dry upsert unhosted: %v", err)
	}
	if len(drySkip.Changes) != 1 || len(dryUnhosted.Changes) != 1 || !drySkip.Changes[0].Key.Zone.Equal(fwd) {
		t.Fatalf("ErrSkipPTR dry_run differed from unhosted: skip=%+v unhosted=%+v", drySkip.Changes, dryUnhosted.Changes)
	}

	resProbe, err := s.CommitRRsets(ctx, "editor", SourceAPI, false, []RRsetEdit{{
		EditItem: EditItem{Key: RRsetKey(fwd, probeName, dns.TypeA), Value: Value{RRset: &probeA}},
		Meta:     &RRsetMetaPatch{SyncPTR: true},
	}}, nil, skipCB)
	if err != nil {
		t.Fatalf("commit upsert with ErrSkipPTR: %v", err)
	}
	if len(resProbe.Changes) != 1 {
		t.Fatalf("upsert with ErrSkipPTR emitted unexpected extra changes: %+v", resProbe.Changes)
	}
	// Verify rev4 PTRs are completely untouched (.10 kept, .11 still other.victim.example., .12 still absent).
	if item, err := s.Item(ctx, RRsetKey(rev4, ptr11Name, dns.TypePTR)); err != nil || item.Value.RRset == nil {
		t.Fatalf("ptr11 unexpectedly missing: %v", err)
	} else {
		for rec := range item.Value.RRset.Records() {
			if got := string(dns.AppendData(nil, dns.TypePTR, rec.Data)); got != "other.victim.example." {
				t.Fatalf("ptr11 overwritten despite ErrSkipPTR: got %q", got)
			}
		}
	}
	if _, err := s.Item(ctx, RRsetKey(rev4, ptr12Name, dns.TypePTR)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ptr12 unexpectedly created despite ErrSkipPTR: err=%v", err)
	}

	// IPv6 upsert & delete with ErrSkipPTR leaves rev6 untouched.
	probe6Name := name("probe6.tenant.example.")
	probe6AAAA := mustParseRR(t, probe6Name, dns.TypeAAAA, 300, []string{"2001:db8::a"}, fwd)
	resProbe6, err := s.CommitRRsets(ctx, "editor", SourceAPI, false, []RRsetEdit{{
		EditItem: EditItem{Key: RRsetKey(fwd, probe6Name, dns.TypeAAAA), Value: Value{RRset: &probe6AAAA}},
		Meta:     &RRsetMetaPatch{SyncPTR: true},
	}}, nil, skipCB)
	if err != nil {
		t.Fatalf("v6 upsert with ErrSkipPTR: %v", err)
	}
	if _, err := s.CommitRRsets(ctx, "editor", SourceAPI, false, []RRsetEdit{{
		EditItem: EditItem{Key: RRsetKey(fwd, probe6Name, dns.TypeAAAA), Base: resProbe6.Version},
		Meta:     &RRsetMetaPatch{SyncPTR: true},
	}}, nil, skipCB); err != nil {
		t.Fatalf("v6 delete with ErrSkipPTR: %v", err)
	}
	if _, err := s.Item(ctx, RRsetKey(rev6, ptr6Name, dns.TypePTR)); err != nil {
		t.Fatalf("v6 PTR unexpectedly deleted despite ErrSkipPTR: %v", err)
	}

	// Removal & dry-run removal with ErrSkipPTR leaves ptr10 (even though it points to probe.tenant.example.) untouched!
	if _, err := s.CommitRRsets(ctx, "editor", SourceAPI, true, []RRsetEdit{{
		EditItem: EditItem{Key: RRsetKey(fwd, probeName, dns.TypeA), Base: resProbe.Version},
		Meta:     &RRsetMetaPatch{SyncPTR: true},
	}}, nil, skipCB); err != nil {
		t.Fatalf("dry delete with ErrSkipPTR: %v", err)
	}
	if _, err := s.CommitRRsets(ctx, "editor", SourceAPI, false, []RRsetEdit{{
		EditItem: EditItem{Key: RRsetKey(fwd, probeName, dns.TypeA), Base: resProbe.Version},
		Meta:     &RRsetMetaPatch{SyncPTR: true},
	}}, nil, skipCB); err != nil {
		t.Fatalf("delete with ErrSkipPTR: %v", err)
	}
	if _, err := s.Item(ctx, RRsetKey(rev4, ptr10Name, dns.TypePTR)); err != nil {
		t.Fatalf("ptr10 deleted despite ErrSkipPTR: %v", err)
	}

	// 2. Non-ErrSkipPTR error (e.g. Viewer -> forbidden) MUST run BEFORE loading/comparing PTR target
	// on removal, failing even when the PTR points to another host (.11) or does not exist (.12)!
	errForbidden := errors.New("viewer forbidden")
	forbidCB := func(_ context.Context, _, _ dns.Name) error { return errForbidden }
	for _, tc := range []struct {
		host string
		ip   string
	}{
		{"other-target.tenant.example.", "192.0.2.11"},
		{"no-ptr.tenant.example.", "192.0.2.12"},
	} {
		hn := name(tc.host)
		rec := mustParseRR(t, hn, dns.TypeA, 300, []string{tc.ip}, fwd)
		rSeed, err := s.CommitRRsets(ctx, "editor", SourceAPI, false, []RRsetEdit{{
			EditItem: EditItem{Key: RRsetKey(fwd, hn, dns.TypeA), Value: Value{RRset: &rec}},
		}}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, dry := range []bool{true, false} {
			if _, err := s.CommitRRsets(ctx, "editor", SourceAPI, dry, []RRsetEdit{{
				EditItem: EditItem{Key: RRsetKey(fwd, hn, dns.TypeA), Base: rSeed.Version},
				Meta:     &RRsetMetaPatch{SyncPTR: true},
			}}, nil, forbidCB); !errors.Is(err, errForbidden) {
				t.Fatalf("delete %s (%s) dry=%v: got %v, want errForbidden before PTR target inspection", tc.host, tc.ip, dry, err)
			}
		}
		// Replacing IP with an unhosted IP also checks permission on the removed IP before PTR inspection.
		rep := mustParseRR(t, hn, dns.TypeA, 300, []string{"198.18.0.99"}, fwd)
		if _, err := s.CommitRRsets(ctx, "editor", SourceAPI, false, []RRsetEdit{{
			EditItem: EditItem{Key: RRsetKey(fwd, hn, dns.TypeA), Base: rSeed.Version, Value: Value{RRset: &rep}},
			Meta:     &RRsetMetaPatch{SyncPTR: true},
		}}, nil, forbidCB); !errors.Is(err, errForbidden) {
			t.Fatalf("replace %s (%s): got %v, want errForbidden", tc.host, tc.ip, err)
		}
	}

	// 3. Disabled primary reverse zone and catalog reverse zone are ignored by findHostedReverseZone
	// even for an unrestricted caller (checkPTR == nil) and never invoke checkPTR!
	checkCalled := false
	failIfCalled := func(_ context.Context, revZone, _ dns.Name) error {
		checkCalled = true
		return fmt.Errorf("unexpected checkPTR call for %s", revZone)
	}
	disHostName := name("dis-host.tenant.example.")
	disHostA := mustParseRR(t, disHostName, dns.TypeA, 300, []string{"198.51.100.20", "198.51.100.21", "203.0.113.5"}, fwd)
	rDisHost, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{{
		EditItem: EditItem{Key: RRsetKey(fwd, disHostName, dns.TypeA), Value: Value{RRset: &disHostA}},
		Meta:     &RRsetMetaPatch{SyncPTR: true},
	}}, nil, failIfCalled)
	if err != nil {
		t.Fatalf("upsert against disabled/catalog reverse zones: %v", err)
	}
	if checkCalled {
		t.Fatal("checkPTR was called for disabled or catalog reverse zone on upsert")
	}
	if _, err := s.Item(ctx, RRsetKey(revDis, ptrDis21Name, dns.TypePTR)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("sync_ptr wrote PTR into disabled reverse zone: err=%v", err)
	}
	if _, err := s.Item(ctx, RRsetKey(revCat, name("5.113.0.203.in-addr.arpa."), dns.TypePTR)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("sync_ptr wrote PTR into catalog reverse zone: err=%v", err)
	}
	// Deleting dis-host with sync_ptr must also ignore revDis and preserve pre-existing ptrDis20!
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{{
		EditItem: EditItem{Key: RRsetKey(fwd, disHostName, dns.TypeA), Base: rDisHost.Version},
		Meta:     &RRsetMetaPatch{SyncPTR: true},
	}}, nil, failIfCalled); err != nil {
		t.Fatalf("delete against disabled/catalog reverse zones: %v", err)
	}
	if checkCalled {
		t.Fatal("checkPTR was called for disabled or catalog reverse zone on delete")
	}
	if _, err := s.Item(ctx, RRsetKey(revDis, ptrDis20Name, dns.TypePTR)); err != nil {
		t.Fatalf("sync_ptr deleted PTR from disabled reverse zone: %v", err)
	}
}

func TestSyncPTRPreservesLegacyPTRMeta(t *testing.T) {
	ctx := t.Context()
	s, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	fwd := createTestPrimaryZone(t, s, "fwd.example.")
	rev := name("2.0.192.in-addr.arpa.")
	revSOA := mustParseRR(t, rev, dns.TypeSOA, 3600, []string{"ns1.example.net. admin.example.net. 1 3600 600 86400 300"}, rev)
	revNS := mustParseRR(t, rev, dns.TypeNS, 3600, []string{"ns1.example.net."}, rev)

	ptr10Name := name("10.2.0.192.in-addr.arpa.")
	ptr11Name := name("11.2.0.192.in-addr.arpa.")
	ptr12Name := name("12.2.0.192.in-addr.arpa.")
	ptr10Old := mustParseRR(t, ptr10Name, dns.TypePTR, 300, []string{"old10.fwd.example."}, rev)
	ptr11Old := mustParseRR(t, ptr11Name, dns.TypePTR, 300, []string{"old11.fwd.example."}, rev)
	ptr12Old := mustParseRR(t, ptr12Name, dns.TypePTR, 300, []string{"old12.fwd.example."}, rev)

	future := time.Date(2030, 5, 1, 0, 0, 0, 0, time.UTC)
	legacyRevZD := ZoneData{
		RRsetMeta: map[string]RRsetMeta{
			RRsetMetaKey(ptr10Name, dns.TypePTR): {Disabled: true, Comment: "legacy-ptr-disabled", ExpiresAt: &future},
			RRsetMetaKey(ptr11Name, dns.TypePTR): {Comment: "legacy-ptr-comment"},
			RRsetMetaKey(ptr12Name, dns.TypePTR): {Disabled: true, Comment: "explicitly-cleared"},
		},
	}

	// Seed the reverse zone in a single commit so KindZone carries pre-0008 rrset_meta
	// while ptr10/ptr11/ptr12 have empty rrset.meta ("").
	resRev, err := s.Commit(ctx, Edit{
		Author: "admin",
		Source: SourceAPI,
		Items: []EditItem{
			{Key: ZoneKey(rev), Value: Value{Data: EncodeZoneData(legacyRevZD)}},
			{Key: RRsetKey(rev, rev, dns.TypeSOA), Value: Value{RRset: &revSOA}},
			{Key: RRsetKey(rev, rev, dns.TypeNS), Value: Value{RRset: &revNS}},
			{Key: RRsetKey(rev, ptr10Name, dns.TypePTR), Value: Value{RRset: &ptr10Old}},
			{Key: RRsetKey(rev, ptr11Name, dns.TypePTR), Value: Value{RRset: &ptr11Old}},
			{Key: RRsetKey(rev, ptr12Name, dns.TypePTR), Value: Value{RRset: &ptr12Old}},
		},
	})
	if err != nil {
		t.Fatalf("seed legacy reverse zone: %v", err)
	}

	// Explicitly clear ptr12 metadata on 0.14 so rrset.meta == "{}" overrides the legacy map.
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{{
		EditItem: EditItem{Key: RRsetKey(rev, ptr12Name, dns.TypePTR), Base: resRev.Version, Value: Value{RRset: &ptr12Old}},
		Meta:     &RRsetMetaPatch{SetDisabled: true, Disabled: false, SetComment: true, Comment: ""},
	}}, nil, nil); err != nil {
		t.Fatalf("clear ptr12 meta: %v", err)
	}

	// Verify initial state: ptr10 & ptr11 rely on legacy fallback (Raw.Meta empty), ptr12 has "{}".
	for _, tc := range []struct {
		name     dns.Name
		disabled bool
	}{
		{ptr10Name, true},
		{ptr11Name, false},
	} {
		got, err := s.Item(ctx, RRsetKey(rev, tc.name, dns.TypePTR))
		if err != nil || got.Value.Raw == nil || len(got.Value.Raw.Meta) != 0 || got.Value.Meta == nil || got.Value.Meta.Disabled != tc.disabled {
			t.Fatalf("pre-sync %s = (meta=%+v raw=%q err=%v)", tc.name, got.Value.Meta, got.Value.Raw.Meta, err)
		}
	}
	if r := s.Zones().Find(rev, dns.TypePTR).Lookup(ptr10Name, dns.TypePTR); r.Kind != dns.NoName {
		t.Fatalf("pre-sync disabled ptr10 leaked into DNS: %v", r.Kind)
	}

	// Update forward A records with sync_ptr=true targeting 192.0.2.10, .11, and .12.
	h10 := name("host10.fwd.example.")
	h11 := name("host11.fwd.example.")
	h12 := name("host12.fwd.example.")
	a10 := mustParseRR(t, h10, dns.TypeA, 300, []string{"192.0.2.10"}, fwd)
	a11 := mustParseRR(t, h11, dns.TypeA, 300, []string{"192.0.2.11"}, fwd)
	a12 := mustParseRR(t, h12, dns.TypeA, 300, []string{"192.0.2.12"}, fwd)
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{
		{EditItem: EditItem{Key: RRsetKey(fwd, h10, dns.TypeA), Value: Value{RRset: &a10}}, Meta: &RRsetMetaPatch{SyncPTR: true}},
		{EditItem: EditItem{Key: RRsetKey(fwd, h11, dns.TypeA), Value: Value{RRset: &a11}}, Meta: &RRsetMetaPatch{SyncPTR: true}},
		{EditItem: EditItem{Key: RRsetKey(fwd, h12, dns.TypeA), Value: Value{RRset: &a12}}, Meta: &RRsetMetaPatch{SyncPTR: true}},
	}, nil, nil); err != nil {
		t.Fatalf("CommitRRsets with sync_ptr: %v", err)
	}

	assertPTRTarget := func(item Item, want string) {
		t.Helper()
		if item.Value.RRset == nil || item.Value.RRset.Len() != 1 {
			t.Fatalf("%s unexpected RRset: %+v", item.Key, item.Value.RRset)
		}
		for rec := range item.Value.RRset.Records() {
			if got := string(dns.AppendData(nil, dns.TypePTR, rec.Data)); got != want {
				t.Fatalf("%s target = %q, want %q", item.Key, got, want)
			}
		}
	}

	// 1. ptr10 must update its target AND preserve legacy disabled=true, comment, expires_at (NOT "{}").
	p10, err := s.Item(ctx, RRsetKey(rev, ptr10Name, dns.TypePTR))
	if err != nil {
		t.Fatal(err)
	}
	assertPTRTarget(p10, "host10.fwd.example.")
	if p10.Value.Raw == nil || len(p10.Value.Raw.Meta) == 0 || string(p10.Value.Raw.Meta) == "{}" ||
		p10.Value.Meta == nil || !p10.Value.Meta.Disabled || p10.Value.Meta.Comment != "legacy-ptr-disabled" ||
		p10.Value.Meta.ExpiresAt == nil || !p10.Value.Meta.ExpiresAt.Equal(future) {
		t.Fatalf("ptr10 lost legacy metadata after sync_ptr: meta=%+v raw=%q", p10.Value.Meta, p10.Value.Raw.Meta)
	}
	if r := s.Zones().Find(rev, dns.TypePTR).Lookup(ptr10Name, dns.TypePTR); r.Kind != dns.NoName {
		t.Fatalf("ptr10 was re-enabled in DNS after sync_ptr: %v", r.Kind)
	}

	// 2. ptr11 must update its target AND preserve legacy comment (NOT "{}").
	p11, err := s.Item(ctx, RRsetKey(rev, ptr11Name, dns.TypePTR))
	if err != nil {
		t.Fatal(err)
	}
	assertPTRTarget(p11, "host11.fwd.example.")
	if p11.Value.Raw == nil || len(p11.Value.Raw.Meta) == 0 || string(p11.Value.Raw.Meta) == "{}" ||
		p11.Value.Meta == nil || p11.Value.Meta.Disabled || p11.Value.Meta.Comment != "legacy-ptr-comment" {
		t.Fatalf("ptr11 lost legacy metadata after sync_ptr: meta=%+v raw=%q", p11.Value.Meta, p11.Value.Raw.Meta)
	}
	if r := s.Zones().Find(rev, dns.TypePTR).Lookup(ptr11Name, dns.TypePTR); r.Kind != dns.Found {
		t.Fatalf("ptr11 missing from DNS after sync_ptr: %v", r.Kind)
	}

	// 3. ptr12 was explicitly cleared ("{}") before sync_ptr and must NOT resurrect legacy disabled=true.
	p12, err := s.Item(ctx, RRsetKey(rev, ptr12Name, dns.TypePTR))
	if err != nil {
		t.Fatal(err)
	}
	assertPTRTarget(p12, "host12.fwd.example.")
	if p12.Value.Meta != nil || p12.Value.Raw == nil || string(p12.Value.Raw.Meta) != "{}" {
		t.Fatalf("ptr12 unexpectedly resurrected legacy meta: meta=%+v raw=%q", p12.Value.Meta, p12.Value.Raw.Meta)
	}
	if r := s.Zones().Find(rev, dns.TypePTR).Lookup(ptr12Name, dns.TypePTR); r.Kind != dns.Found {
		t.Fatalf("ptr12 missing from DNS after sync_ptr: %v", r.Kind)
	}

	// 4. P2P ImportSnapshot (!backup) must NOT run migrate0008RRsetMeta so pre-0008 KindZone
	// state converges unchanged across mixed-version peers (D-0034).
	peer, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peer.Close() })
	var snapChunks []SnapshotChunk
	if err := s.ExportSnapshot(ctx, func(c SnapshotChunk) error {
		snapChunks = append(snapChunks, c)
		return nil
	}); err != nil {
		t.Fatalf("ExportSnapshot: %v", err)
	}
	if err := peer.ImportSnapshot(ctx, snapChunks); err != nil {
		t.Fatalf("ImportSnapshot: %v", err)
	}
	peerRev, err := peer.Item(ctx, ZoneKey(rev))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(peerRev.Value.Data), `"rrset_meta"`) {
		t.Fatalf("P2P ImportSnapshot unexpectedly stripped legacy rrset_meta: %s", peerRev.Value.Data)
	}
}
