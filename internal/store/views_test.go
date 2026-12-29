package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func mustEncodeView(t *testing.T, vd ViewData) Value {
	t.Helper()
	b, err := EncodeViewData(vd)
	if err != nil {
		t.Fatalf("EncodeViewData(%+v): %v", vd, err)
	}
	return Value{Data: b}
}

func viewRR(zone, view, owner string, typ dns.Type, records ...string) EditItem {
	it := rr(zone, owner, typ, records...)
	it.Key.View = view
	return it
}

func viewRRWithTTL(zone, view, owner string, typ dns.Type, ttl uint32, records ...string) EditItem {
	it := viewRR(zone, view, owner, typ, records...)
	if it.Value.RRset != nil {
		cp := *it.Value.RRset
		cp.TTL = ttl
		it.Value.RRset = &cp
	}
	return it
}

func TestViewValidationAndEncoding(t *testing.T) {
	// ValidViewName cases.
	for _, valid := range []string{"a", "0", "eu", "br-1", "lan_corp-09", strings.Repeat("a", 63)} {
		if !ValidViewName(valid) {
			t.Errorf("ValidViewName(%q) = false, want true", valid)
		}
	}
	for _, invalid := range []string{"", "default", "-eu", "_eu", "EU", "a b", "a.b", strings.Repeat("a", 64)} {
		if ValidViewName(invalid) {
			t.Errorf("ValidViewName(%q) = true, want false", invalid)
		}
	}

	// Normalization & deduplication.
	raw := json.RawMessage(`{"priority":50,"networks":["192.168.1.42/24","10.0.0.5/8","192.168.1.99/24","2001:db8:0:1::5/64"],"countries":["us","BR","us"]}`)
	vd, err := ParseViewData(raw)
	if err != nil {
		t.Fatalf("ParseViewData: %v", err)
	}
	if vd.Priority != 50 {
		t.Fatalf("priority = %d, want 50", vd.Priority)
	}
	wantNets := []string{"10.0.0.0/8", "192.168.1.0/24", "2001:db8:0:1::/64"}
	if !slices.Equal(vd.Networks, wantNets) {
		t.Fatalf("networks = %v, want %v", vd.Networks, wantNets)
	}
	wantCountries := []string{"BR", "US"}
	if !slices.Equal(vd.Countries, wantCountries) {
		t.Fatalf("countries = %v, want %v", vd.Countries, wantCountries)
	}
	encoded, err := EncodeViewData(vd)
	if err != nil {
		t.Fatalf("EncodeViewData: %v", err)
	}
	vd2, err := ParseViewData(encoded)
	if err != nil || vd2.Priority != vd.Priority || !slices.Equal(vd2.Networks, wantNets) || !slices.Equal(vd2.Countries, wantCountries) {
		t.Fatalf("round-trip ParseViewData = %+v, %v", vd2, err)
	}

	// Error cases.
	manyNets := make([]string, MaxViewNetworks+1)
	for i := range manyNets {
		manyNets[i] = fmt.Sprintf("10.%d.%d.0/24", i/256, i%256)
	}
	manyCountries := make([]string, MaxViewCountries+1)
	for i := range manyCountries {
		manyCountries[i] = fmt.Sprintf("%c%c", 'A'+(i/26)%26, 'A'+i%26)
	}
	badPayloads := []ViewData{
		{Priority: 0, Networks: []string{"10.0.0.0/8"}},
		{Priority: MaxViewPriority + 1, Networks: []string{"10.0.0.0/8"}},
		{Priority: 10}, // neither networks nor countries
		{Priority: 10, Networks: []string{"not-a-cidr"}},
		{Priority: 10, Networks: []string{"10.0.0.1/33"}},
		{Priority: 10, Countries: []string{"BRA"}},
		{Priority: 10, Countries: []string{"1A"}},
		{Priority: 10, Countries: []string{"A1"}},
		{Priority: 10, Networks: manyNets},
		{Priority: 10, Countries: manyCountries},
	}
	for i, bp := range badPayloads {
		if _, err := EncodeViewData(bp); !errors.Is(err, ErrViewData) {
			t.Errorf("badPayloads[%d]: got %v, want ErrViewData", i, err)
		}
	}
	for _, rawBad := range []json.RawMessage{nil, []byte(`{`), []byte(`{"priority":"bad"}`)} {
		if _, err := ParseViewData(rawBad); !errors.Is(err, ErrViewData) {
			t.Errorf("ParseViewData(%q) = %v, want ErrViewData", string(rawBad), err)
		}
	}

	// ViewRule.Match.
	_, nets, countries, err := compileViewData(encoded)
	if err != nil {
		t.Fatal(err)
	}
	rule := &ViewRule{Name: "test", Priority: 50, Networks: nets, Countries: countries}
	if !rule.Match(netip.MustParseAddr("192.168.1.7"), "") {
		t.Error("IPv4 prefix should match")
	}
	if !rule.Match(netip.MustParseAddr("::ffff:192.168.1.7"), "") {
		t.Error("IPv4-in-IPv6 prefix should match after Unmap")
	}
	if !rule.Match(netip.MustParseAddr("2001:db8:0:1::abcd"), "") {
		t.Error("IPv6 prefix should match")
	}
	if !rule.Match(netip.MustParseAddr("203.0.113.1"), "BR") {
		t.Error("country should match even when IP does not")
	}
	if rule.Match(netip.MustParseAddr("203.0.113.1"), "JP") {
		t.Error("non-matching IP and country should not match")
	}
	if rule.Match(netip.Addr{}, "") {
		t.Error("invalid addr and empty country should not match")
	}
	var nilRule *ViewRule
	if nilRule.Match(netip.MustParseAddr("10.0.0.1"), "BR") {
		t.Error("nil ViewRule should not match")
	}
}

func TestViewsLifecycleMergeAndUpgrade(t *testing.T) {
	// 1. Simulate a 0.1.0 database created without any views, then reopened and upgraded with views.
	dir := t.TempDir()
	s0, err := Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	z := name("example.test.")
	if _, err := s0.Commit(t.Context(), Edit{
		Author: "admin", Source: SourceAPI,
		Items: newZone("example.test.",
			rr("example.test.", "www", dns.TypeA, "192.0.2.1"),
			rr("example.test.", "www", dns.TypeAAAA, "2001:db8::1"),
			rr("example.test.", "mail", dns.TypeA, "192.0.2.25"),
		),
	}); err != nil {
		t.Fatalf("create default zone: %v", err)
	}
	if err := s0.Close(); err != nil {
		t.Fatal(err)
	}

	s, err := Open(t.Context(), dir)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer func() { _ = s.Close() }()

	if s.HasCountryViews() {
		t.Fatal("HasCountryViews should be false before adding country views")
	}
	if def, views := s.ZoneViews(z); def == nil || len(views) != 0 {
		t.Fatalf("ZoneViews before views = (%v, %d)", def != nil, len(views))
	}

	// 2. Reject invalid operations on named views.
	// 2a. Missing default zone.
	if _, err := s.Commit(t.Context(), Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{
			Key:   ZoneViewKey(name("absent.test."), "eu"),
			Value: mustEncodeView(t, ViewData{Priority: 10, Countries: []string{"DE"}}),
		}},
	}); !errors.Is(err, ErrViewNoDefaultZone) {
		t.Fatalf("view without default zone: got %v, want ErrViewNoDefaultZone", err)
	}
	// 2b. Reserved view name "default".
	if _, err := s.Commit(t.Context(), Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{
			Key:   ZoneViewKey(z, "default"),
			Value: mustEncodeView(t, ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}}),
		}},
	}); !errors.Is(err, ErrText) {
		t.Fatalf("view named default: got %v, want ErrText", err)
	}
	// 2c. Non-zone/rrset kind in named view is forbidden.
	if _, err := s.Commit(t.Context(), Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{
			Key:   Key{Kind: KindPermission, Zone: z, View: "eu", Account: "alice"},
			Value: Value{Data: []byte(`{}`)},
		}},
	}); !errors.Is(err, ErrKeyFields) {
		t.Fatalf("permission in named view: got %v, want ErrKeyFields", err)
	}

	// 3. Create two views ("lan" priority 10, "br" priority 20) with overrides.
	if _, err := s.Commit(t.Context(), Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{
			{Key: ZoneViewKey(z, "br"), Value: mustEncodeView(t, ViewData{Priority: 20, Countries: []string{"br"}})},
			viewRR("example.test.", "br", "www", dns.TypeA, "198.51.100.1"),
			viewRR("example.test.", "br", "cdn", dns.TypeA, "198.51.100.99"),
			{Key: ZoneViewKey(z, "lan"), Value: mustEncodeView(t, ViewData{Priority: 10, Networks: []string{"10.1.2.3/8"}})},
			viewRR("example.test.", "lan", "www", dns.TypeA, "10.0.0.10"),
			viewRR("example.test.", "lan", "@", dns.TypeNS, "ns-lan.example.test."),
		},
	}); err != nil {
		t.Fatalf("create views: %v", err)
	}

	// 3a. Forbidden SOA and DNSSEC overrides in named views.
	if _, err := s.Commit(t.Context(), Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{viewRR("example.test.", "lan", "@", dns.TypeSOA, "ns.example.test. host.example.test. 1 3600 600 86400 300")},
	}); !errors.Is(err, ErrViewForbiddenType) {
		t.Fatalf("SOA in named view: got %v, want ErrViewForbiddenType", err)
	}
	if _, err := s.Commit(t.Context(), Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{
			Key:   RRsetViewKey(z, "lan", z, dns.TypeDNSKEY),
			Value: Value{Raw: &RawRRset{TTL: 300, Data: [][]byte{{1, 2, 3, 4}}}},
		}},
	}); !errors.Is(err, ErrNotEditable) {
		t.Fatalf("DNSKEY in named view: got %v, want ErrNotEditable", err)
	}

	// 3b. Deleting overridden @ NS in named view is allowed and falls back to default @ NS!
	lanNSItem, err := s.Item(t.Context(), RRsetViewKey(z, "lan", z, dns.TypeNS))
	if err != nil {
		t.Fatalf("read lan NS: %v", err)
	}
	if _, err := s.Commit(t.Context(), Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: lanNSItem.Key, Base: lanNSItem.Version}},
	}); err != nil {
		t.Fatalf("delete overridden @ NS in named view: %v", err)
	}

	// 4. Verify ZoneInfos only lists default zones, while ListViews / ZoneViews / ServedSnapshot expose views in priority order.
	if infos := s.ZoneInfos(); len(infos) != 1 || infos[0].Zone != z {
		t.Fatalf("ZoneInfos = %+v, want only default example.test.", infos)
	}
	if !s.HasCountryViews() {
		t.Fatal("HasCountryViews should be true with country view 'br'")
	}
	views, err := s.ListViews(t.Context(), z)
	if err != nil {
		t.Fatalf("ListViews: %v", err)
	}
	if len(views) != 2 || views[0].View != "lan" || views[0].Priority != 10 || views[1].View != "br" || views[1].Priority != 20 {
		t.Fatalf("ListViews = %+v", views)
	}
	if views[0].Sets != 1 || views[1].Sets != 2 {
		t.Fatalf("override set counts = (%d, %d), want (1, 2)", views[0].Sets, views[1].Sets)
	}
	if !slices.Equal(views[0].Networks, []string{"10.0.0.0/8"}) || !slices.Equal(views[1].Countries, []string{"BR"}) {
		t.Fatalf("normalized view rules = (%+v, %+v)", views[0], views[1])
	}

	// ViewInfo + ZoneInfo + SetsAfter + SetDetails consistency for named views.
	vi, ok := s.ViewInfo(z, "br")
	if !ok || vi.Priority != 20 || vi.Sets != 2 {
		t.Fatalf("ViewInfo(br) = (%+v, %v)", vi, ok)
	}
	if _, ok := s.ViewInfo(z, ""); ok {
		t.Fatal("ViewInfo with empty view should return false")
	}
	zi, ok := s.ZoneInfo(ZoneViewKey(z, "br"))
	if !ok || zi.Sets != 2 {
		t.Fatalf("ZoneInfo(br) = (%+v, %v), want Sets=2", zi, ok)
	}
	var brSetIDs []SetID
	for id, active := range zi.SetsAfter(SetID{}) {
		if !active {
			t.Fatalf("unexpected inactive set %+v", id)
		}
		brSetIDs = append(brSetIDs, id)
	}
	if len(brSetIDs) != 2 {
		t.Fatalf("SetsAfter(br) = %v, want 2 override sets", brSetIDs)
	}
	details, _, err := s.SetDetails(t.Context(), ZoneViewKey(z, "br"), brSetIDs, 1<<20)
	if err != nil || len(details) != 2 {
		t.Fatalf("SetDetails(br) = (%d, %v), want 2", len(details), err)
	}

	// 5. Verify merged answers for default, lan, and br views.
	defZone, rules := s.ZoneViews(z)
	if defZone == nil || len(rules) != 2 {
		t.Fatalf("ZoneViews = (%v, %d)", defZone != nil, len(rules))
	}
	snap := s.ServedSnapshot()
	if snapViews := snap.Views(z); len(snapViews) != 2 || snapViews[0].Name != "lan" || snapViews[1].Name != "br" {
		t.Fatalf("ServedSnapshot.Views = %+v", snapViews)
	}
	if got := answer(dns.NewZones([]*dns.Zone{defZone}), "www.example.test.", dns.TypeA); got != "192.0.2.1" {
		t.Fatalf("default www A = %q", got)
	}
	if got := answer(dns.NewZones([]*dns.Zone{rules[0].Zone}), "www.example.test.", dns.TypeA); got != "10.0.0.10" {
		t.Fatalf("lan www A = %q", got)
	}
	if got := answer(dns.NewZones([]*dns.Zone{rules[0].Zone}), "www.example.test.", dns.TypeAAAA); got != "2001:db8::1" {
		t.Fatalf("lan inherited www AAAA = %q", got)
	}
	if got := answer(dns.NewZones([]*dns.Zone{rules[1].Zone}), "www.example.test.", dns.TypeA); got != "198.51.100.1" {
		t.Fatalf("br www A = %q", got)
	}
	if got := answer(dns.NewZones([]*dns.Zone{rules[1].Zone}), "cdn.example.test.", dns.TypeA); got != "198.51.100.99" {
		t.Fatalf("br cdn A = %q", got)
	}
	if got := answer(dns.NewZones([]*dns.Zone{defZone}), "cdn.example.test.", dns.TypeA); got != "NoName" {
		t.Fatalf("default should not have br-only cdn: got %q", got)
	}

	// 6. Updating default zone propagates to all named views (inherited records + SOA serial).
	mailItem, err := s.Item(t.Context(), RRsetKey(z, name("mail.example.test."), dns.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	updatedMail := rr("example.test.", "mail", dns.TypeA, "192.0.2.26")
	updatedMail.Base = mailItem.Version
	if _, err := s.Commit(t.Context(), Edit{Author: "admin", Source: SourceAPI, Items: []EditItem{updatedMail}}); err != nil {
		t.Fatalf("update default mail: %v", err)
	}
	_, rules = s.ZoneViews(z)
	for _, r := range rules {
		if got := answer(dns.NewZones([]*dns.Zone{r.Zone}), "mail.example.test.", dns.TypeA); got != "192.0.2.26" {
			t.Fatalf("view %s did not inherit updated default mail: got %q", r.Name, got)
		}
	}

	// 7. Rejecting new problems introduced by merging view over default (e.g. CNAME alongside default A).
	if _, err := s.Commit(t.Context(), Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{viewRR("example.test.", "br", "mail", dns.TypeCNAME, "other.example.test.")},
	}); err == nil {
		t.Fatal("adding CNAME in view where default has A should be rejected")
	}
	// Rejecting default edit that introduces a conflict in an existing view (br has cdn A; adding cdn CNAME in default).
	if _, err := s.Commit(t.Context(), Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{rr("example.test.", "cdn", dns.TypeCNAME, "other.example.test.")},
	}); err == nil {
		t.Fatal("adding default CNAME conflicting with view's A should be rejected")
	}

	// 8. Reopening from SQLite preserves all views and merged data.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(t.Context(), dir)
	if err != nil {
		t.Fatalf("reopen with views: %v", err)
	}
	defer func() { _ = s2.Close() }()
	if !s2.HasCountryViews() {
		t.Fatal("HasCountryViews lost after reopen")
	}
	_, rules2 := s2.ZoneViews(z)
	if len(rules2) != 2 || rules2[0].Name != "lan" || rules2[1].Name != "br" {
		t.Fatalf("after reopen ZoneViews = %+v", rules2)
	}
	if got := answer(dns.NewZones([]*dns.Zone{rules2[1].Zone}), "www.example.test.", dns.TypeA); got != "198.51.100.1" {
		t.Fatalf("after reopen br www A = %q", got)
	}

	// 9. Deleting the default zone immediately stops serving its named views, and recreating
	// the default zone does not resurrect old views.
	defItem, err := s2.Item(t.Context(), ZoneKey(z))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s2.Commit(t.Context(), Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: ZoneKey(z), Base: defItem.Version}},
	}); err != nil {
		t.Fatalf("delete default zone: %v", err)
	}
	if def, r := s2.ZoneViews(z); def != nil || len(r) != 0 {
		t.Fatalf("after deleting default zone: ZoneViews = (%v, %d)", def != nil, len(r))
	}
	if s2.HasCountryViews() {
		t.Fatal("HasCountryViews should be false after deleting default zone")
	}
	if _, err := s2.ListViews(t.Context(), z); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ListViews on deleted zone = %v, want ErrNotFound", err)
	}

	// Recreate default zone: old views must stay gone, and creating "br" again with Base=0 succeeds cleanly.
	if _, err := s2.Commit(t.Context(), Edit{
		Author: "admin", Source: SourceAPI,
		Items: newZone("example.test.", rr("example.test.", "www", dns.TypeA, "192.0.2.50")),
	}); err != nil {
		t.Fatalf("recreate default zone: %v", err)
	}
	if _, r := s2.ZoneViews(z); len(r) != 0 {
		t.Fatalf("recreated zone should have 0 views, got %d", len(r))
	}
	if _, err := s2.Commit(t.Context(), Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{
			{Key: ZoneViewKey(z, "br"), Value: mustEncodeView(t, ViewData{Priority: 5, Countries: []string{"BR"}})},
		},
	}); err != nil {
		t.Fatalf("recreate view 'br' after zone recreation: %v", err)
	}
	// Old overrides from before zone recreation must be gone (cdn must not exist in recreated br).
	_, r3 := s2.ZoneViews(z)
	if len(r3) != 1 || r3[0].Name != "br" {
		t.Fatalf("recreated view list = %+v", r3)
	}
	if got := answer(dns.NewZones([]*dns.Zone{r3[0].Zone}), "cdn.example.test.", dns.TypeA); got != "NoName" {
		t.Fatalf("stale override resurrected after recreate: cdn = %q", got)
	}
	if got := answer(dns.NewZones([]*dns.Zone{r3[0].Zone}), "www.example.test.", dns.TypeA); got != "192.0.2.50" {
		t.Fatalf("recreated br should inherit new default www: got %q", got)
	}
}

func TestViewsLimitAndSameBatchDelete(t *testing.T) {
	s := newServer(t)
	z := name("limit.test.")
	items := newZone("limit.test.", rr("limit.test.", "www", dns.TypeA, "192.0.2.1"))
	for i := range MaxViewsPerZone {
		items = append(items, EditItem{
			Key:   ZoneViewKey(z, fmt.Sprintf("v%02d", i)),
			Value: mustEncodeView(t, ViewData{Priority: i + 1, Networks: []string{fmt.Sprintf("10.0.%d.0/24", i)}}),
		})
	}
	s.commit(t, items...)
	views, err := s.ListViews(t.Context(), z)
	if err != nil || len(views) != MaxViewsPerZone {
		t.Fatalf("ListViews = (%d, %v), want %d", len(views), err, MaxViewsPerZone)
	}

	// 33rd view must fail with ErrTooManyViews.
	if _, err := s.tryCommit(t.Context(), EditItem{
		Key:   ZoneViewKey(z, "v32"),
		Value: mustEncodeView(t, ViewData{Priority: 99, Networks: []string{"10.1.0.0/24"}}),
	}); !errors.Is(err, ErrTooManyViews) {
		t.Fatalf("33rd view: got %v, want ErrTooManyViews", err)
	}

	// Deleting default zone and creating a view in the same batch fails with ErrOwnerDeleted.
	defItem, err := s.Item(t.Context(), ZoneKey(z))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.tryCommitUnread(t.Context(),
		EditItem{Key: ZoneKey(z), Base: defItem.Version},
		EditItem{Key: ZoneViewKey(z, "extra"), Value: mustEncodeView(t, ViewData{Priority: 50, Networks: []string{"10.2.0.0/24"}})},
	); !errors.Is(err, ErrOwnerDeleted) {
		t.Fatalf("delete default + create view in same batch: got %v, want ErrOwnerDeleted", err)
	}

	// Canceled context on ListViews returns context.Canceled.
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.ListViews(canceled, z); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ListViews = %v, want context.Canceled", err)
	}
}

func TestViewsDNSSECSigning(t *testing.T) {
	s := newServer(t)
	z := name("signed.test.")
	s.commit(t, newZone("signed.test.", rr("signed.test.", "www", dns.TypeA, "192.0.2.1"))...)
	s.commit(t,
		EditItem{Key: ZoneViewKey(z, "eu"), Value: mustEncodeView(t, ViewData{Priority: 10, Countries: []string{"DE"}})},
		viewRR("signed.test.", "eu", "www", dns.TypeA, "198.51.100.10"),
	)

	// ChangeDNSSEC on a named view must be rejected.
	if _, err := s.ChangeDNSSEC(t.Context(), DNSSECChange{
		Author: "admin", Source: SourceAPI,
		Zone: ZoneViewKey(z, "eu"), Action: EnableDNSSEC,
		NewKey: NewDNSSECKey{Algorithm: 13, PublicKey: []byte("pub1"), Private: Private("sec1")},
	}); !errors.Is(err, ErrViewForbiddenType) {
		t.Fatalf("ChangeDNSSEC on view = %v, want ErrViewForbiddenType", err)
	}

	// Register a fake signer that opens the private key via ZoneToSign.Private and attaches a marker TXT.
	signedByKey := map[Key]string{}
	signer := func(_ context.Context, in ZoneToSign) (*dns.Zone, error) {
		if len(in.DNSSEC.Keys) == 0 {
			return in.Zone, nil
		}
		priv, err := in.Private(in.DNSSEC.Keys[0].ID)
		if err != nil {
			return nil, fmt.Errorf("open private for %s: %w", in.Key, err)
		}
		marker := string(priv.Reveal())
		signedByKey[in.Key] = marker
		tagData := make([]byte, 1+len(marker))
		tagData[0] = byte(min(len(marker), 255))
		copy(tagData[1:], marker)
		tag, err := dns.NewRRset(name("sig.signed.test."), dns.TypeTXT, 60, [][]byte{tagData})
		if err != nil {
			return nil, err
		}
		patched, _ := in.Zone.Patch([]dns.RRset{tag})
		return patched, nil
	}
	if failed, err := s.SetSigner(t.Context(), signer); err != nil || len(failed) != 0 {
		t.Fatalf("SetSigner: %v, %v", failed, err)
	}

	// Enable DNSSEC on default zone: both default and "eu" view must be signed with the same key!
	d, err := s.DNSSEC(ZoneKey(z))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ChangeDNSSEC(t.Context(), DNSSECChange{
		Author: "admin", Source: SourceAPI,
		Zone: ZoneKey(z), Base: d.Version, Action: EnableDNSSEC,
		NewKey: NewDNSSECKey{Algorithm: 13, PublicKey: []byte("pub-key-1"), Private: Private("secret-key-1")},
	}); err != nil {
		t.Fatalf("EnableDNSSEC: %v", err)
	}

	if signedByKey[ZoneKey(z)] != "secret-key-1" || signedByKey[ZoneViewKey(z, "eu")] != "secret-key-1" {
		t.Fatalf("signedByKey = %+v, want secret-key-1 for both default and eu", signedByKey)
	}
	// Check both served zones carry the signature marker TXT and their respective www A records.
	defZone, rules := s.ZoneViews(z)
	if got := answer(dns.NewZones([]*dns.Zone{defZone}), "sig.signed.test.", dns.TypeTXT); got != `"secret-key-1"` {
		t.Fatalf("default sig TXT = %q", got)
	}
	if len(rules) != 1 || answer(dns.NewZones([]*dns.Zone{rules[0].Zone}), "sig.signed.test.", dns.TypeTXT) != `"secret-key-1"` {
		t.Fatalf("eu view not signed properly: %+v", rules)
	}
	if got := answer(dns.NewZones([]*dns.Zone{rules[0].Zone}), "www.signed.test.", dns.TypeA); got != "198.51.100.10" {
		t.Fatalf("eu www A = %q", got)
	}

	// Adding a brand-new view to an already-signed zone signs it immediately with the same key.
	s.commit(t,
		EditItem{Key: ZoneViewKey(z, "ap"), Value: mustEncodeView(t, ViewData{Priority: 20, Countries: []string{"JP"}})},
		viewRR("signed.test.", "ap", "www", dns.TypeA, "203.0.113.20"),
	)
	if signedByKey[ZoneViewKey(z, "ap")] != "secret-key-1" {
		t.Fatalf("new view 'ap' was not signed with default key: %+v", signedByKey)
	}
	if sec := s.SecureZones(); len(sec) != 3 {
		t.Fatalf("SecureZones len = %d, want 3 (default + eu + ap)", len(sec))
	}
	if vd, err := s.DNSSEC(ZoneViewKey(z, "ap")); err != nil || vd.State != DNSSECAwaitingDS {
		t.Fatalf("DNSSEC(ap) = (%+v, %v)", vd, err)
	}
	if failed, err := s.Resign(t.Context(), ZoneViewKey(z, "ap")); err != nil || len(failed) != 0 {
		t.Fatalf("Resign(ap) = (%v, %v)", failed, err)
	}
}

func TestViewsSyncAndSnapshot(t *testing.T) {
	a, b, c := newServer(t), newServer(t), newServer(t)
	z := name("sync.test.")

	a.commit(t, newZone("sync.test.", rr("sync.test.", "www", dns.TypeA, "192.0.2.1"))...)
	a.commit(t,
		EditItem{Key: ZoneViewKey(z, "br"), Value: mustEncodeView(t, ViewData{Priority: 15, Countries: []string{"BR"}, Networks: []string{"198.51.100.0/24"}})},
		viewRR("sync.test.", "br", "www", dns.TypeA, "198.51.100.5"),
	)

	// Sync via wire batches from a -> b.
	batches, err := a.Batches(t.Context(), a.ServerID(), 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	var decoded []Batch
	for _, batch := range batches {
		wire, err := MarshalWireBatch(batch)
		if err != nil {
			t.Fatalf("MarshalWireBatch: %v", err)
		}
		ub, err := UnmarshalWireBatch(wire)
		if err != nil {
			t.Fatalf("UnmarshalWireBatch: %v", err)
		}
		decoded = append(decoded, ub)
	}
	if _, err := b.ApplyBatches(t.Context(), decoded); err != nil {
		t.Fatalf("ApplyBatches: %v", err)
	}

	if !b.HasCountryViews() {
		t.Fatal("peer b should have country views after ApplyBatches")
	}
	_, bRules := b.ZoneViews(z)
	if len(bRules) != 1 || bRules[0].Name != "br" || bRules[0].Priority != 15 {
		t.Fatalf("peer b ZoneViews = %+v", bRules)
	}
	if got := answer(dns.NewZones([]*dns.Zone{bRules[0].Zone}), "www.sync.test.", dns.TypeA); got != "198.51.100.5" {
		t.Fatalf("peer b br www A = %q", got)
	}

	// Snapshot export from a -> import into c (also covers backup/restore path).
	var chunks []SnapshotChunk
	if err := a.ExportSnapshot(t.Context(), func(ch SnapshotChunk) error {
		chunks = append(chunks, ch)
		return nil
	}); err != nil {
		t.Fatalf("ExportSnapshot: %v", err)
	}
	if err := c.ImportSnapshot(t.Context(), chunks); err != nil {
		t.Fatalf("ImportSnapshot: %v", err)
	}
	if !c.HasCountryViews() {
		t.Fatal("peer c should have country views after ImportSnapshot")
	}
	cViews, err := c.ListViews(t.Context(), z)
	if err != nil || len(cViews) != 1 || cViews[0].View != "br" || cViews[0].Sets != 1 {
		t.Fatalf("peer c ListViews = (%+v, %v)", cViews, err)
	}
	_, cRules := c.ZoneViews(z)
	if len(cRules) != 1 || answer(dns.NewZones([]*dns.Zone{cRules[0].Zone}), "www.sync.test.", dns.TypeA) != "198.51.100.5" {
		t.Fatalf("peer c br answer mismatch: %+v", cRules)
	}

	// Updating view priority/networks in a -> synced to b updates ViewRule immediately.
	brItem, err := a.Item(t.Context(), ZoneViewKey(z, "br"))
	if err != nil {
		t.Fatal(err)
	}
	a.after(time.Second)
	a.commit(t, EditItem{
		Key:   ZoneViewKey(z, "br"),
		Base:  brItem.Version,
		Value: mustEncodeView(t, ViewData{Priority: 5, Networks: []string{"198.51.100.0/24"}}),
	})
	b.pull(t, a)
	if b.HasCountryViews() {
		t.Fatal("peer b HasCountryViews should become false after removing countries from br")
	}
	_, bRules = b.ZoneViews(z)
	if len(bRules) != 1 || bRules[0].Priority != 5 || len(bRules[0].Countries) != 0 {
		t.Fatalf("peer b updated br = %+v", bRules)
	}
}

func TestZoneViewsZeroAllocs(t *testing.T) {
	s := newServer(t)
	z := name("alloc.test.")
	s.commit(t, newZone("alloc.test.", rr("alloc.test.", "www", dns.TypeA, "192.0.2.1"))...)
	s.commit(t,
		EditItem{Key: ZoneViewKey(z, "br"), Value: mustEncodeView(t, ViewData{Priority: 10, Networks: []string{"198.51.100.0/24"}, Countries: []string{"BR"}})},
		viewRR("alloc.test.", "br", "www", dns.TypeA, "198.51.100.1"),
	)
	ip := netip.MustParseAddr("198.51.100.42")
	allocs := testing.AllocsPerRun(1000, func() {
		snap := s.ServedSnapshot()
		rules := snap.Views(z)
		_ = rules[0].Match(ip, "BR")
		_, _ = s.ZoneViews(z)
		_ = s.HasCountryViews()
	})
	if allocs != 0 {
		t.Errorf("lock-free view lookup allocated %.2f allocs/op, want 0", allocs)
	}
}

func TestOrphanViewsHiddenAcrossReadsRestoreAndZoneAt(t *testing.T) {
	s := newServer(t)
	z := name("orphan.test.")
	vk := ZoneViewKey(z, "br")
	wwwKey := RRsetViewKey(z, "br", name("www.orphan.test."), dns.TypeA)
	cdnKey := RRsetViewKey(z, "br", name("cdn.orphan.test."), dns.TypeA)
	setIDs := []SetID{
		{Name: name("cdn.orphan.test."), Type: dns.TypeA},
		{Name: name("www.orphan.test."), Type: dns.TypeA},
	}

	s.commit(t, newZone("orphan.test.", rr("orphan.test.", "www", dns.TypeA, "192.0.2.1"))...)
	s.after(time.Second)
	s.commit(t,
		EditItem{Key: vk, Value: mustEncodeView(t, ViewData{Priority: 10, Countries: []string{"BR"}})},
		viewRR("orphan.test.", "br", "www", dns.TypeA, "198.51.100.1"),
		viewRR("orphan.test.", "br", "cdn", dns.TypeA, "198.51.100.2"),
	)
	s.after(time.Second)
	wwwCur, err := s.Item(t.Context(), wwwKey)
	if err != nil {
		t.Fatalf("read view www before delete: %v", err)
	}
	updWWW := viewRR("orphan.test.", "br", "www", dns.TypeA, "198.51.100.10")
	updWWW.Base = wwwCur.Version
	editBatch := s.commit(t, updWWW).Version

	assertOrphanHidden := func(stage string, at Version, expectDefaultExists bool) {
		t.Helper()
		if _, err := s.Item(t.Context(), vk); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: Item(view) = %v, want ErrNotFound", stage, err)
		}
		if _, err := s.Item(t.Context(), wwwKey); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: Item(view www) = %v, want ErrNotFound", stage, err)
		}
		if _, err := s.Item(t.Context(), cdnKey); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: Item(view cdn) = %v, want ErrNotFound", stage, err)
		}
		zones, err := s.Items(t.Context(), Query{Kind: KindZone})
		if err != nil {
			t.Fatalf("%s: Items(KindZone): %v", stage, err)
		}
		foundDefault := false
		for _, item := range zones {
			if item.Key == vk {
				t.Errorf("%s: Items(KindZone) leaked orphan view %s", stage, item.Key)
			}
			if item.Key == ZoneKey(z) {
				foundDefault = true
			}
		}
		if foundDefault != expectDefaultExists {
			t.Errorf("%s: Items(KindZone) default exists = %v, want %v", stage, foundDefault, expectDefaultExists)
		}
		if got, err := s.Items(t.Context(), Query{Kind: KindZone, Zone: &z, View: "br"}); err != nil || len(got) != 0 {
			t.Errorf("%s: Items(KindZone, view=br) = (%d, %v), want empty", stage, len(got), err)
		}
		if got, err := s.Items(t.Context(), Query{Kind: KindRRset, Zone: &z, View: "br"}); err != nil || len(got) != 0 {
			t.Errorf("%s: Items(KindRRset, view=br) = (%d, %v), want empty", stage, len(got), err)
		}
		if details, read, err := s.SetDetails(t.Context(), vk, setIDs, 1<<20); err != nil || len(details) != 0 || read != len(setIDs) {
			t.Errorf("%s: SetDetails(view) = (len=%d, read=%d, err=%v), want (0, %d, nil)", stage, len(details), read, err, len(setIDs))
		}
		for _, req := range []Restore{
			{Author: "admin", Source: SourceAPI, Zone: vk, Scope: RestoreInstant, Batch: editBatch},
			{Author: "admin", Source: SourceAPI, Zone: vk, Scope: RestoreBatch, Batch: editBatch},
			{Author: "admin", Source: SourceAPI, Zone: vk, Scope: RestoreSet, Batch: editBatch, Name: wwwKey.Name, Type: dns.TypeA},
		} {
			if _, err := s.PreviewRestore(t.Context(), req); !errors.Is(err, ErrNotFound) {
				t.Errorf("%s: PreviewRestore(%s) = %v, want ErrNotFound", stage, req.Scope, err)
			}
			if _, err := s.Restore(t.Context(), req); !errors.Is(err, ErrNotFound) {
				t.Errorf("%s: Restore(%s) = %v, want ErrNotFound", stage, req.Scope, err)
			}
		}
		if _, _, err := s.ZoneAt(t.Context(), vk, at); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: ZoneAt(view, %s) = %v, want ErrNotFound", stage, at, err)
		}
		// Historical instant before the default zone was deleted must still reconstruct the view.
		if val, sets, err := s.ZoneAt(t.Context(), vk, editBatch); err != nil || val.IsZero() || len(sets) != 2 {
			t.Errorf("%s: ZoneAt(view, before delete) = (zero=%v, sets=%d, err=%v), want 2 sets", stage, val.IsZero(), len(sets), err)
		}
	}

	// Stage 1: Delete the default zone.
	defItem, err := s.Item(t.Context(), ZoneKey(z))
	if err != nil {
		t.Fatal(err)
	}
	s.after(time.Second)
	delVer := s.commit(t, EditItem{Key: ZoneKey(z), Base: defItem.Version}).Version
	assertOrphanHidden("after default delete", delVer, false)

	// Stage 2: Recreate the default zone without recreating the view.
	s.after(time.Second)
	recreateVer := s.commit(t, newZone("orphan.test.", rr("orphan.test.", "www", dns.TypeA, "192.0.2.50"))...).Version
	assertOrphanHidden("after default recreate", recreateVer, true)

	// Stage 3: Recreating the view must expose only new records, never stale orphan overrides.
	s.after(time.Second)
	apiKey := RRsetViewKey(z, "br", name("api.orphan.test."), dns.TypeA)
	recreateViewVer := s.commit(t,
		EditItem{Key: vk, Value: mustEncodeView(t, ViewData{Priority: 5, Countries: []string{"BR"}})},
		viewRR("orphan.test.", "br", "api", dns.TypeA, "198.51.100.77"),
	).Version
	if _, err := s.Item(t.Context(), vk); err != nil {
		t.Fatalf("Item(recreated view): %v", err)
	}
	if _, err := s.Item(t.Context(), apiKey); err != nil {
		t.Fatalf("Item(recreated view api): %v", err)
	}
	if _, err := s.Item(t.Context(), wwwKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("stale www after view recreate = %v, want ErrNotFound", err)
	}
	if items, err := s.Items(t.Context(), Query{Kind: KindRRset, Zone: &z, View: "br"}); err != nil || len(items) != 1 || items[0].Key != apiKey {
		t.Fatalf("Items(recreated view) = (%+v, %v), want only api", items, err)
	}
	if _, sets, err := s.ZoneAt(t.Context(), vk, recreateViewVer); err != nil || len(sets) != 1 || sets[0].Key != apiKey {
		t.Fatalf("ZoneAt(recreated view) = (%+v, %v), want only api", sets, err)
	}
	// Pre-delete instant still resolves cleanly even after recreating the view.
	if _, sets, err := s.ZoneAt(t.Context(), vk, editBatch); err != nil || len(sets) != 2 {
		t.Fatalf("ZoneAt(pre-delete after view recreate) = (len=%d, %v), want 2", len(sets), err)
	}

	// Stage 4: Out-of-order batch replication and snapshot import must never leak orphan views.
	src, peerInOrder, peerOutOfOrder, peerSnap := newServer(t), newServer(t), newServer(t), newServer(t)
	sz := name("sync-orphan.test.")
	svk := ZoneViewKey(sz, "eu")
	swww := RRsetViewKey(sz, "eu", name("www.sync-orphan.test."), dns.TypeA)
	src.commit(t, newZone("sync-orphan.test.", rr("sync-orphan.test.", "www", dns.TypeA, "192.0.2.1"))...)
	src.after(time.Second)
	src.commit(t,
		EditItem{Key: svk, Value: mustEncodeView(t, ViewData{Priority: 10, Countries: []string{"DE"}})},
		viewRR("sync-orphan.test.", "eu", "www", dns.TypeA, "198.51.100.9"),
	)
	srcDef, err := src.Item(t.Context(), ZoneKey(sz))
	if err != nil {
		t.Fatal(err)
	}
	src.after(time.Second)
	srcDelVer := src.commit(t, EditItem{Key: ZoneKey(sz), Base: srcDef.Version}).Version

	batches, err := src.Batches(t.Context(), src.ServerID(), 0, 0)
	if err != nil || len(batches) != 3 {
		t.Fatalf("src.Batches = (%d, %v), want 3", len(batches), err)
	}
	if _, err := peerInOrder.ApplyBatches(t.Context(), batches); err != nil {
		t.Fatalf("peerInOrder.ApplyBatches: %v", err)
	}
	// Apply delete batch BEFORE create/view batches (out-of-order delivery across peers).
	if _, err := peerOutOfOrder.ApplyBatches(t.Context(), []Batch{batches[2], batches[0], batches[1]}); err != nil {
		t.Fatalf("peerOutOfOrder.ApplyBatches: %v", err)
	}
	var chunks []SnapshotChunk
	if err := src.ExportSnapshot(t.Context(), func(ch SnapshotChunk) error {
		chunks = append(chunks, ch)
		return nil
	}); err != nil {
		t.Fatalf("ExportSnapshot: %v", err)
	}
	if err := peerSnap.ImportSnapshot(t.Context(), chunks); err != nil {
		t.Fatalf("ImportSnapshot: %v", err)
	}

	for name, peer := range map[string]*server{
		"in-order":     peerInOrder,
		"out-of-order": peerOutOfOrder,
		"snapshot":     peerSnap,
	} {
		if _, err := peer.Item(t.Context(), svk); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: Item(view) = %v, want ErrNotFound", name, err)
		}
		if _, err := peer.Item(t.Context(), swww); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: Item(view www) = %v, want ErrNotFound", name, err)
		}
		if got, err := peer.Items(t.Context(), Query{Kind: KindZone}); err != nil || len(got) != 0 {
			t.Errorf("%s: Items(KindZone) = (%+v, %v), want empty", name, got, err)
		}
		if _, _, err := peer.ZoneAt(t.Context(), svk, srcDelVer); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: ZoneAt(view, delVer) = %v, want ErrNotFound", name, err)
		}
		if def, rules := peer.ZoneViews(sz); def != nil || len(rules) != 0 {
			t.Errorf("%s: ZoneViews = (%v, %d), want (nil, 0)", name, def != nil, len(rules))
		}
	}
}

func TestDNSSECKeyItemAndPrivateForNamedView(t *testing.T) {
	s := newServer(t)
	z := name("keyview.test.")
	vk := ZoneViewKey(z, "eu")
	s.commit(t, newZone("keyview.test.", rr("keyview.test.", "www", dns.TypeA, "192.0.2.1"))...)
	s.commit(t,
		EditItem{Key: vk, Value: mustEncodeView(t, ViewData{Priority: 10, Countries: []string{"DE"}})},
		viewRR("keyview.test.", "eu", "www", dns.TypeA, "198.51.100.1"),
	)
	d, err := s.DNSSEC(ZoneKey(z))
	if err != nil {
		t.Fatal(err)
	}
	const wantPrivate = "shared-dnssec-key-bytes"
	if _, err := s.ChangeDNSSEC(t.Context(), DNSSECChange{
		Author: "admin", Source: SourceAPI,
		Zone: ZoneKey(z), Base: d.Version, Action: EnableDNSSEC,
		NewKey: NewDNSSECKey{Algorithm: 13, PublicKey: []byte("pub-key"), Private: Private(wantPrivate)},
	}); err != nil {
		t.Fatalf("EnableDNSSEC: %v", err)
	}

	// Verify both SecureZones() and SecureZone(vk) expose DNSSEC keys whose Item(sz.Key)
	// points to View == "" and resolves with Store.Private.
	secZones := s.SecureZones()
	foundView := false
	for _, sz := range secZones {
		if len(sz.DNSSEC.Keys) != 1 {
			t.Fatalf("SecureZone %s keys = %d, want 1", sz.Key, len(sz.DNSSEC.Keys))
		}
		keyItem := sz.DNSSEC.Keys[0].Item(sz.Key)
		if keyItem.View != "" {
			t.Errorf("DNSSECKey.Item(%s).View = %q, want empty", sz.Key, keyItem.View)
		}
		priv, err := s.Private(t.Context(), keyItem)
		if err != nil {
			t.Fatalf("Private(%s) for %s: %v", keyItem, sz.Key, err)
		}
		if string(priv.Reveal()) != wantPrivate {
			t.Errorf("Private(%s) = %q, want %q", keyItem, string(priv.Reveal()), wantPrivate)
		}
		if sz.Key == vk {
			foundView = true
		}
	}
	if !foundView {
		t.Fatalf("SecureZones did not include named view %s", vk)
	}

	szView, err := s.SecureZone(vk)
	if err != nil {
		t.Fatalf("SecureZone(view): %v", err)
	}
	priv, err := s.Private(t.Context(), szView.DNSSEC.Keys[0].Item(szView.Key))
	if err != nil || string(priv.Reveal()) != wantPrivate {
		t.Fatalf("Private from SecureZone(view) = (%q, %v), want %q", string(priv.Reveal()), err, wantPrivate)
	}

	// Defensive normalization: DNSSECKey.Item must lowercase Zone and clear View.
	upperItem := szView.DNSSEC.Keys[0].Item(Key{Kind: KindZone, Zone: name("EXAMPLE.TEST."), View: "br"})
	if upperItem.Kind != KindDNSSECKey || upperItem.Zone != name("example.test.") || upperItem.View != "" || upperItem.ID != szView.DNSSEC.Keys[0].ID {
		t.Fatalf("DNSSECKey.Item(EXAMPLE.TEST., br) = %+v, want Zone=example.test. View=\"\"", upperItem)
	}
}

func TestChangeDNSSECRememberedAndServedTTLsAcrossViews(t *testing.T) {
	s := newServer(t)
	z := name("ttlview.test.")
	vk := ZoneViewKey(z, "eu")

	// Default zone with low TTLs (300s).
	s.commit(t, newZone("ttlview.test.", rr("ttlview.test.", "www", dns.TypeA, "192.0.2.1"))...)
	// Named view with a high-TTL RRset (7200s).
	highRR := viewRRWithTTL("ttlview.test.", "eu", "big", dns.TypeA, 7200, "198.51.100.1")
	s.commit(t,
		EditItem{Key: vk, Value: mustEncodeView(t, ViewData{Priority: 10, Countries: []string{"DE"}})},
		highRR,
	)

	// Lower the TTL in the named view from 7200s to 60s before enabling DNSSEC.
	curHigh, err := s.Item(t.Context(), highRR.Key)
	if err != nil {
		t.Fatal(err)
	}
	lowRR := viewRRWithTTL("ttlview.test.", "eu", "big", dns.TypeA, 60, "198.51.100.1")
	lowRR.Base = curHigh.Version
	s.after(time.Second)
	s.commit(t, lowRR)

	// EnableDNSSEC must remember the dropped 7200s TTL from the named view.
	d, err := s.DNSSEC(ZoneKey(z))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ChangeDNSSEC(t.Context(), DNSSECChange{
		Author: "admin", Source: SourceAPI,
		Zone: ZoneKey(z), Base: d.Version, Action: EnableDNSSEC,
		NewKey: NewDNSSECKey{Algorithm: 13, PublicKey: []byte("pub1"), Private: Private("sec1")},
	}); err != nil {
		t.Fatalf("EnableDNSSEC: %v", err)
	}
	d, err = s.DNSSEC(ZoneKey(z))
	if err != nil {
		t.Fatal(err)
	}
	if d.Keys[0].ZoneTTL < 7200 {
		t.Fatalf("EnableDNSSEC ZoneTTL = %d, want >= 7200 (remembered from named view)", d.Keys[0].ZoneTTL)
	}

	// Confirm DS so zone becomes active, advance past old remembered TTL, then test RollDNSSECKey
	// when a named view is deleted (remembered TTL of deleted view) and when a named view still
	// serves a higher-TTL zone while signing apart.
	s.after(3 * time.Hour)
	if _, err := s.ChangeDNSSEC(t.Context(), DNSSECChange{
		Author: "admin", Source: SourceAPI,
		Zone: ZoneKey(z), Base: d.Version, Action: ConfirmDS,
	}); err != nil {
		t.Fatalf("ConfirmDS: %v", err)
	}

	// Create a second view "ap" with a 5400s record, then delete view "ap" right before RollDNSSECKey.
	apKey := ZoneViewKey(z, "ap")
	apRR := viewRRWithTTL("ttlview.test.", "ap", "edge", dns.TypeA, 5400, "203.0.113.5")
	s.after(time.Second)
	s.commit(t,
		EditItem{Key: apKey, Value: mustEncodeView(t, ViewData{Priority: 20, Countries: []string{"JP"}})},
		apRR,
	)
	apItem, err := s.Item(t.Context(), apKey)
	if err != nil {
		t.Fatal(err)
	}
	s.after(time.Second)
	s.commit(t, EditItem{Key: apKey, Base: apItem.Version})

	d, err = s.DNSSEC(ZoneKey(z))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ChangeDNSSEC(t.Context(), DNSSECChange{
		Author: "admin", Source: SourceAPI,
		Zone: ZoneKey(z), Base: d.Version, Action: RollDNSSECKey,
		NewKey: NewDNSSECKey{Algorithm: 13, PublicKey: []byte("pub2"), Private: Private("sec2")},
	}); err != nil {
		t.Fatalf("RollDNSSECKey: %v", err)
	}
	d, err = s.DNSSEC(ZoneKey(z))
	if err != nil {
		t.Fatal(err)
	}
	if d.Keys[0].ZoneTTL < 5400 {
		t.Fatalf("RollDNSSECKey ZoneTTL = %d, want >= 5400 (remembered from deleted view)", d.Keys[0].ZoneTTL)
	}

	// Test servedTTLs(vc.served) on ConfirmDSRemoved: install a signer that attaches a 1800s SOA
	// only on view "eu" (simulating an older served signed view while default SOA is 300s).
	if failed, err := s.SetSigner(t.Context(), func(_ context.Context, in ZoneToSign) (*dns.Zone, error) {
		if in.Key == vk {
			soa := in.Zone.Lookup(z, dns.TypeSOA)
			if soa.Kind == dns.Found {
				raw := rawOf(&soa.Set)
				higher, err := dns.NewRRset(z, dns.TypeSOA, 1800, raw.Data)
				if err != nil {
					return nil, err
				}
				patched, _ := in.Zone.Patch([]dns.RRset{higher})
				return patched, nil
			}
		}
		return in.Zone, nil
	}); err != nil || len(failed) != 0 {
		t.Fatalf("SetSigner: %v, %v", failed, err)
	}
	// Cancel roll, advance past previous remembered TTLs, disable DNSSEC, and confirm DS removed.
	s.after(3 * time.Hour)
	d, err = s.DNSSEC(ZoneKey(z))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ChangeDNSSEC(t.Context(), DNSSECChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(z), Base: d.Version, Action: CancelDNSSEC,
	}); err != nil {
		t.Fatalf("CancelDNSSEC: %v", err)
	}
	d, err = s.DNSSEC(ZoneKey(z))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ChangeDNSSEC(t.Context(), DNSSECChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(z), Base: d.Version, Action: DisableDNSSEC,
	}); err != nil {
		t.Fatalf("DisableDNSSEC: %v", err)
	}
	d, err = s.DNSSEC(ZoneKey(z))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ChangeDNSSEC(t.Context(), DNSSECChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(z), Base: d.Version, Action: ConfirmDSRemoved, DSTTL: 600,
	}); err != nil {
		t.Fatalf("ConfirmDSRemoved: %v", err)
	}
	d, err = s.DNSSEC(ZoneKey(z))
	if err != nil {
		t.Fatal(err)
	}
	if d.Keys[0].DS.KeyTTL < 1800 {
		t.Fatalf("ConfirmDSRemoved KeyTTL = %d, want >= 1800 (from view served SOA TTL)", d.Keys[0].DS.KeyTTL)
	}
}

func TestSetZoneQueryLogRejectsNamedViewAndSameBatchRRsetOwnerDeleted(t *testing.T) {
	s := newServer(t)
	z := name("guard.test.")
	vk := ZoneViewKey(z, "eu")
	s.commit(t, newZone("guard.test.", rr("guard.test.", "www", dns.TypeA, "192.0.2.1"))...)
	s.commit(t,
		EditItem{Key: vk, Value: mustEncodeView(t, ViewData{Priority: 10, Countries: []string{"DE"}})},
		viewRR("guard.test.", "eu", "www", dns.TypeA, "198.51.100.1"),
	)

	// SetZoneQueryLog must reject named views with ErrKind + ErrViewForbiddenType.
	viewItem, err := s.Item(t.Context(), vk)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetZoneQueryLog(t.Context(), ZoneQueryLogChange{
		Author: "admin", Source: SourceAPI, Zone: vk, Base: viewItem.Version, Enabled: true,
	}); !errors.Is(err, ErrKind) || !errors.Is(err, ErrViewForbiddenType) {
		t.Fatalf("SetZoneQueryLog on named view = %v, want ErrKind + ErrViewForbiddenType", err)
	}

	// Deleting default zone + modifying or deleting an RRset of a named view in the same Commit
	// must fail with ErrOwnerDeleted.
	defItem, err := s.Item(t.Context(), ZoneKey(z))
	if err != nil {
		t.Fatal(err)
	}
	wwwViewItem, err := s.Item(t.Context(), RRsetViewKey(z, "eu", name("www.guard.test."), dns.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	putWWW := viewRR("guard.test.", "eu", "www", dns.TypeA, "198.51.100.2")
	putWWW.Base = wwwViewItem.Version
	if _, err := s.tryCommitUnread(t.Context(),
		EditItem{Key: ZoneKey(z), Base: defItem.Version},
		putWWW,
	); !errors.Is(err, ErrOwnerDeleted) {
		t.Fatalf("delete default + put view RRset in same batch: got %v, want ErrOwnerDeleted", err)
	}
	if _, err := s.tryCommitUnread(t.Context(),
		EditItem{Key: ZoneKey(z), Base: defItem.Version},
		EditItem{Key: wwwViewItem.Key, Base: wwwViewItem.Version},
	); !errors.Is(err, ErrOwnerDeleted) {
		t.Fatalf("delete default + delete view RRset in same batch: got %v, want ErrOwnerDeleted", err)
	}
}

func TestPurgeAndRecreateDoesNotResurrectOrphanView(t *testing.T) {
	ctx := t.Context()
	s := newServer(t)
	z := name("purge-orphan.test.")
	vk := ZoneViewKey(z, "br")
	wwwKey := RRsetViewKey(z, "br", name("www.purge-orphan.test."), dns.TypeA)

	// 1. Create default zone + named view "br" + view RRset "www".
	s.commit(t, newZone("purge-orphan.test.", rr("purge-orphan.test.", "www", dns.TypeA, "192.0.2.1"))...)
	s.after(time.Second)
	s.commit(t,
		EditItem{Key: vk, Value: mustEncodeView(t, ViewData{Priority: 10, Countries: []string{"BR"}})},
		viewRR("purge-orphan.test.", "br", "www", dns.TypeA, "198.51.100.1"),
	)

	// 2. Delete default zone.
	defItem, err := s.Item(ctx, ZoneKey(z))
	if err != nil {
		t.Fatal(err)
	}
	s.after(time.Second)
	s.commit(t, EditItem{Key: ZoneKey(z), Base: defItem.Version})

	// 3. Advance clock past DefaultRetentionSyncMin (8 days) and run Store.Purge.
	s.after(8 * 24 * time.Hour)
	rep, err := s.Purge(ctx, RetentionOptions{})
	if err != nil {
		t.Fatalf("Purge: %v", err)
	}
	if rep.Tombstones == 0 {
		t.Fatalf("expected purged tombstones after 8d, got %+v", rep)
	}

	// 4. Recreate default zone (OpCreate with floor = 0): orphan view and its RRsets must stay gone!
	s.after(time.Second)
	s.commit(t, newZone("purge-orphan.test.", rr("purge-orphan.test.", "www", dns.TypeA, "192.0.2.50"))...)

	if _, err := s.Item(ctx, vk); !errors.Is(err, ErrNotFound) {
		t.Errorf("Item(ZoneViewKey) after purge+recreate = %v, want ErrNotFound", err)
	}
	if _, err := s.Item(ctx, wwwKey); !errors.Is(err, ErrNotFound) {
		t.Errorf("Item(RRsetViewKey) after purge+recreate = %v, want ErrNotFound", err)
	}
	if items, err := s.Items(ctx, Query{Kind: KindZone, Zone: &z, View: "br"}); err != nil || len(items) != 0 {
		t.Errorf("Items(KindZone, view=br) = (%+v, %v), want empty", items, err)
	}
	if items, err := s.Items(ctx, Query{Kind: KindRRset, Zone: &z, View: "br"}); err != nil || len(items) != 0 {
		t.Errorf("Items(KindRRset, view=br) = (%+v, %v), want empty", items, err)
	}
	if def, rules := s.ZoneViews(z); def == nil || len(rules) != 0 {
		t.Errorf("ZoneViews after purge+recreate = (def=%v, rules=%d), want (true, 0)", def != nil, len(rules))
	}
	if s.HasCountryViews() {
		t.Errorf("HasCountryViews = true after purge+recreate, want false")
	}

	// 5. Also verify retention does not drop the default-zone tombstone while a newer orphan view
	// (e.g. arriving from a partitioned peer after default delete) is still younger than sync_min,
	// and purges both safely once both are older than sync_min.
	s2 := newServer(t)
	z2 := name("purge-late-orphan.test.")
	vk2 := ZoneViewKey(z2, "eu")
	euWWW := RRsetViewKey(z2, "eu", name("www.purge-late-orphan.test."), dns.TypeA)
	s2.commit(t, newZone("purge-late-orphan.test.")...)
	s2.after(time.Second)
	def2, err := s2.Item(ctx, ZoneKey(z2))
	if err != nil {
		t.Fatal(err)
	}
	s2.commit(t, EditItem{Key: ZoneKey(z2), Base: def2.Version})

	// Simulate a partitioned peer creating view "eu" + RRset 2 days after the default zone was deleted.
	s2.after(2 * 24 * time.Hour)
	lateVer := Version{Time: milliseconds(s2.clock), Server: ServerID(0xBEEF)}
	s2.receive(t, madeBatch(lateVer, 1,
		Change{Key: vk2, Op: OpCreate, Value: mustEncodeView(t, ViewData{Priority: 10, Countries: []string{"DE"}}), Created: Creations{Zone: lateVer}},
		Change{Key: euWWW, Op: OpPut, Value: viewRR("purge-late-orphan.test.", "eu", "www", dns.TypeA, "198.51.100.9").Value, Created: Creations{Zone: lateVer}},
	))

	// At day 8 from default delete (only 6 days after lateVer): default tombstone must be kept so late orphan cannot resurrect.
	s2.after(6 * 24 * time.Hour)
	if _, err := s2.Purge(ctx, RetentionOptions{}); err != nil {
		t.Fatalf("Purge at day 8: %v", err)
	}
	if countTableRows(t, s2.Store, "SELECT count(*) FROM item WHERE kind = 'zone' AND zone = ? AND view = ''", nameKey(z2)) != 1 {
		t.Fatalf("default tombstone purged while younger orphan view still exists")
	}

	// At day 10 from default delete (8 days after lateVer): both orphan view, its RRset, and default tombstone purge cleanly.
	s2.after(2 * 24 * time.Hour)
	if _, err := s2.Purge(ctx, RetentionOptions{}); err != nil {
		t.Fatalf("Purge at day 10: %v", err)
	}
	s2.after(time.Second)
	s2.commit(t, newZone("purge-late-orphan.test.")...)
	if _, err := s2.Item(ctx, vk2); !errors.Is(err, ErrNotFound) {
		t.Errorf("late orphan view resurrected after purge+recreate: %v", err)
	}
	if _, err := s2.Item(ctx, euWWW); !errors.Is(err, ErrNotFound) {
		t.Errorf("late orphan RRset resurrected after purge+recreate: %v", err)
	}
}

func TestConcurrentOpCreateViewAfterDefaultDeleteRecreateDoesNotResurrectRRset(t *testing.T) {
	z := name("poc2.test.")
	vk := ZoneViewKey(z, "br")
	wwwKey := RRsetViewKey(z, "br", name("www.poc2.test."), dns.TypeA)
	apiKey := RRsetViewKey(z, "br", name("api.poc2.test."), dns.TypeA)

	// Run PoC 2 with both sync orders (A->B then B->A, and B->A then A->B, plus out-of-order batches).
	for _, tc := range []struct {
		name     string
		syncAB   bool
		reverseA bool
	}{
		{name: "A-pulls-B-first", syncAB: false},
		{name: "B-pulls-A-first", syncAB: true},
		{name: "B-receives-A-batches-out-of-order", syncAB: true, reverseA: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			a, b := newServer(t), newServer(t)

			// T1: A and B start synchronized with default zone z.
			a.commit(t, newZone("poc2.test.", rr("poc2.test.", "base", dns.TypeA, "192.0.2.1"))...)
			b.pull(t, a)

			// Partition begins.
			// T2: A creates view "br" + "www".
			a.after(time.Second)
			a.commit(t,
				EditItem{Key: vk, Value: mustEncodeView(t, ViewData{Priority: 10, Countries: []string{"BR"}})},
				viewRR("poc2.test.", "br", "www", dns.TypeA, "198.51.100.2"),
			)

			// T3: A deletes default zone z.
			defA, err := a.Item(ctx, ZoneKey(z))
			if err != nil {
				t.Fatal(err)
			}
			a.after(time.Second)
			a.commit(t, EditItem{Key: ZoneKey(z), Base: defA.Version})

			// T4: A recreates default zone z.
			a.after(time.Second)
			a.commit(t, newZone("poc2.test.", rr("poc2.test.", "base", dns.TypeA, "192.0.2.4"))...)

			// T5 > T4: B (still on T1) creates view "br" (OpCreate) + "api".
			b.after(10 * time.Second)
			b.commit(t,
				EditItem{Key: vk, Value: mustEncodeView(t, ViewData{Priority: 20, Countries: []string{"BR"}})},
				viewRR("poc2.test.", "br", "api", dns.TypeA, "198.51.100.5"),
			)

			pullAIntoB := func() {
				batches, err := a.Batches(ctx, a.ServerID(), 0, 0)
				if err != nil {
					t.Fatal(err)
				}
				if tc.reverseA {
					slices.Reverse(batches)
				}
				if _, err := b.ApplyBatches(ctx, batches); err != nil {
					t.Fatalf("b.ApplyBatches: %v", err)
				}
			}

			if tc.syncAB {
				pullAIntoB()
				a.pull(t, b)
			} else {
				a.pull(t, b)
				pullAIntoB()
			}

			for label, peer := range map[string]*server{"A": a, "B": b} {
				if _, err := peer.Item(ctx, ZoneKey(z)); err != nil {
					t.Errorf("%s: default zone missing: %v", label, err)
				}
				if _, err := peer.Item(ctx, vk); err != nil {
					t.Errorf("%s: view br missing: %v", label, err)
				}
				if _, err := peer.Item(ctx, apiKey); err != nil {
					t.Errorf("%s: view api missing: %v", label, err)
				}
				if _, err := peer.Item(ctx, wwwKey); !errors.Is(err, ErrNotFound) {
					t.Errorf("%s: stale view www resurrected: err=%v, want ErrNotFound", label, err)
				}
				if items, err := peer.Items(ctx, Query{Kind: KindRRset, Zone: &z, View: "br"}); err != nil || len(items) != 1 || items[0].Key != apiKey {
					t.Errorf("%s: Items(br) = (%+v, %v), want only api", label, items, err)
				}
				defZone, rules := peer.ZoneViews(z)
				if defZone == nil || len(rules) != 1 || rules[0].Name != "br" || rules[0].Priority != 20 {
					t.Errorf("%s: ZoneViews = (def=%v, rules=%+v), want br priority 20", label, defZone != nil, rules)
					continue
				}
				if got := answer(dns.NewZones([]*dns.Zone{rules[0].Zone}), "api.poc2.test.", dns.TypeA); got != "198.51.100.5" {
					t.Errorf("%s: br api A = %q, want 198.51.100.5", label, got)
				}
				if got := answer(dns.NewZones([]*dns.Zone{rules[0].Zone}), "www.poc2.test.", dns.TypeA); got != "NoName" {
					t.Errorf("%s: br www A = %q, want NoName", label, got)
				}
				if got := answer(dns.NewZones([]*dns.Zone{rules[0].Zone}), "base.poc2.test.", dns.TypeA); got != "192.0.2.4" {
					t.Errorf("%s: br base A = %q, want 192.0.2.4", label, got)
				}
			}

			// Verify both nodes converged to identical ZoneViews metadata and view lists.
			aViews, err := a.ListViews(ctx, z)
			if err != nil {
				t.Fatal(err)
			}
			bViews, err := b.ListViews(ctx, z)
			if err != nil {
				t.Fatal(err)
			}
			if len(aViews) != 1 || len(bViews) != 1 ||
				aViews[0].View != bViews[0].View ||
				aViews[0].Version != bViews[0].Version ||
				aViews[0].Priority != bViews[0].Priority ||
				aViews[0].Sets != bViews[0].Sets {
				t.Errorf("ListViews diverged: A=%+v B=%+v", aViews, bViews)
			}
		})
	}
}

func TestSnapshotMergeDoesNotResurrectOrphanViewRRset(t *testing.T) {
	ctx := t.Context()
	z := name("poc5.test.")
	vk := ZoneViewKey(z, "br")
	wwwKey := RRsetViewKey(z, "br", name("www.poc5.test."), dns.TypeA)
	apiKey := RRsetViewKey(z, "br", name("api.poc5.test."), dns.TypeA)

	exportAll := func(t *testing.T, s *Store) []SnapshotChunk {
		t.Helper()
		var chunks []SnapshotChunk
		if err := s.ExportSnapshot(ctx, func(ch SnapshotChunk) error {
			chunks = append(chunks, ch)
			return nil
		}); err != nil {
			t.Fatalf("ExportSnapshot: %v", err)
		}
		return chunks
	}

	assertConverged := func(t *testing.T, label string, peer *server) {
		t.Helper()
		if _, err := peer.Item(ctx, ZoneKey(z)); err != nil {
			t.Errorf("%s: default zone missing: %v", label, err)
		}
		if _, err := peer.Item(ctx, vk); err != nil {
			t.Errorf("%s: view br missing: %v", label, err)
		}
		if _, err := peer.Item(ctx, apiKey); err != nil {
			t.Errorf("%s: view api missing: %v", label, err)
		}
		if _, err := peer.Item(ctx, wwwKey); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: stale view www resurrected: err=%v, want ErrNotFound", label, err)
		}
		if items, err := peer.Items(ctx, Query{Kind: KindRRset, Zone: &z, View: "br"}); err != nil || len(items) != 1 || items[0].Key != apiKey {
			t.Errorf("%s: Items(br) = (%+v, %v), want only api", label, items, err)
		}
		defZone, rules := peer.ZoneViews(z)
		if defZone == nil || len(rules) != 1 || rules[0].Name != "br" {
			t.Errorf("%s: ZoneViews = (def=%v, rules=%+v), want br", label, defZone != nil, rules)
			return
		}
		if got := answer(dns.NewZones([]*dns.Zone{rules[0].Zone}), "api.poc5.test.", dns.TypeA); got != "198.51.100.5" {
			t.Errorf("%s: br api A = %q, want 198.51.100.5", label, got)
		}
		if got := answer(dns.NewZones([]*dns.Zone{rules[0].Zone}), "www.poc5.test.", dns.TypeA); got != "NoName" {
			t.Errorf("%s: br www A = %q, want NoName", label, got)
		}
	}

	// Setup: A and B start synced at T1.
	// A creates view br + www (T2). B receives T2 (so B has www locally!), then partition:
	// A deletes z (T3), recreates z (T4).
	// B (or a peer C without T2) has OpCreate view br + api at T5 > T4.
	a, b := newServer(t), newServer(t)
	a.commit(t, newZone("poc5.test.", rr("poc5.test.", "base", dns.TypeA, "192.0.2.1"))...)
	b.pull(t, a)

	// T2 on A: create view br + www.
	a.after(time.Second)
	bT2 := a.commit(t,
		EditItem{Key: vk, Value: mustEncodeView(t, ViewData{Priority: 10, Countries: []string{"BR"}})},
		viewRR("poc5.test.", "br", "www", dns.TypeA, "198.51.100.2"),
	)

	// T3 on A: delete default zone z.
	defA, err := a.Item(ctx, ZoneKey(z))
	if err != nil {
		t.Fatal(err)
	}
	a.after(time.Second)
	a.commit(t, EditItem{Key: ZoneKey(z), Base: defA.Version})

	// T4 on A: recreate default zone z.
	a.after(time.Second)
	a.commit(t, newZone("poc5.test.", rr("poc5.test.", "base", dns.TypeA, "192.0.2.4"))...)

	// T5 > T4 on B (still on T1, without T2..T4): OpCreate view br + api.
	b.after(10 * time.Second)
	b.commit(t,
		EditItem{Key: vk, Value: mustEncodeView(t, ViewData{Priority: 20, Countries: []string{"BR"}})},
		viewRR("poc5.test.", "br", "api", dns.TypeA, "198.51.100.5"),
	)
	// Also deliver T2 (www) to B BEFORE B sees T3/T4, so B has both stale www (T2) and fresh api (T5) locally!
	t2Batches, err := a.Batches(ctx, a.ServerID(), bT2.Seq-1, 1)
	if err != nil || len(t2Batches) != 1 {
		t.Fatalf("read T2 batch: (%d, %v)", len(t2Batches), err)
	}
	if _, err := b.Apply(ctx, t2Batches[0]); err != nil {
		t.Fatalf("apply T2 on B: %v", err)
	}

	// Capture snapshots of A (post-T4) and B (post-T5 with local T2 www) before merging.
	snapA := exportAll(t, a.Store)
	snapB := exportAll(t, b.Store)

	// Direction 1: B imports snapshot from A (post-T4) over B's post-T5 state (which had local www T2).
	if err := b.ImportSnapshot(ctx, snapA); err != nil {
		t.Fatalf("B.ImportSnapshot(snapA): %v", err)
	}
	assertConverged(t, "B-imported-snapA", b)

	// Direction 2: A imports snapshot from B (post-T5 containing stale www T2) over A's post-T4 state.
	if err := a.ImportSnapshot(ctx, snapB); err != nil {
		t.Fatalf("A.ImportSnapshot(snapB): %v", err)
	}
	assertConverged(t, "A-imported-snapB", a)

	// Direction 3: C also had a local-only view "eu" created before T4 (absent from snapA):
	// importing snapA must void "eu" and its RRsets in both memory and raw item table.
	c := newServer(t)
	aBatches, err := a.Batches(ctx, a.ServerID(), 0, 1) // T1 only
	if err != nil || len(aBatches) != 1 {
		t.Fatalf("read T1 batch: (%d, %v)", len(aBatches), err)
	}
	if _, err := c.Apply(ctx, aBatches[0]); err != nil {
		t.Fatal(err)
	}
	euKey := ZoneViewKey(z, "eu")
	euWWW := RRsetViewKey(z, "eu", name("eu.poc5.test."), dns.TypeA)
	c.after(500 * time.Millisecond) // before T3/T4
	euCreateVer := c.commit(t,
		EditItem{Key: euKey, Value: mustEncodeView(t, ViewData{Priority: 5, Countries: []string{"DE"}})},
		viewRR("poc5.test.", "eu", "eu", dns.TypeA, "203.0.113.9"),
	).Version
	// Also apply a later OpPut on "eu" under the old creation (T6_eu > T5_eu) before snapA arrives.
	t5EU := Version{Time: milliseconds(a.clock) + 5000, Server: ServerID(0xEE55)}
	t6EU := Version{Time: milliseconds(a.clock) + 6000, Server: ServerID(0xEE66)}
	c.receive(t, madeBatch(t6EU, 1, Change{
		Key:             euKey,
		Op:              OpPut,
		Value:           mustEncodeView(t, ViewData{Priority: 77, Countries: []string{"DE"}}),
		Created:         Creations{Zone: euCreateVer},
		PreviousVersion: euCreateVer,
	}))
	if err := c.ImportSnapshot(ctx, snapA); err != nil {
		t.Fatalf("C.ImportSnapshot(snapA): %v", err)
	}
	if _, err := c.Item(ctx, euKey); !errors.Is(err, ErrNotFound) {
		t.Errorf("C local-only view eu survived default-zone floor in snapA: %v", err)
	}
	if _, err := c.Item(ctx, euWWW); !errors.Is(err, ErrNotFound) {
		t.Errorf("C local-only view eu RRset survived default-zone floor in snapA: %v", err)
	}
	if def, rules := c.ZoneViews(z); def == nil || len(rules) != 0 {
		t.Errorf("C ZoneViews after snapA = (def=%v, rules=%+v), want (true, empty)", def != nil, rules)
	}
	if c.HasCountryViews() {
		t.Errorf("C HasCountryViews = true after snapA voided eu, want false")
	}
	if _, ok := c.ViewInfo(z, "eu"); ok {
		t.Errorf("C ViewInfo(eu) = ok after snapA voided eu, want false")
	}
	if staleRows := countTableRows(t, c.Store,
		"SELECT count(*) FROM item WHERE kind = 'zone' AND zone = ? AND view = 'eu' AND (value IS NOT NULL OR version <> ? OR created <> ?)",
		nameKey(z), Version{}.bytes(), Version{}.bytes()); staleRows != 0 {
		t.Errorf("C raw item table still holds live orphan view eu after snapA: count=%d, want 0", staleRows)
	}
	// Recreating "eu" at T5_eu < T6_eu after snapA must see priority 55, never stale priority 77 from T6_eu.
	c.receive(t, madeBatch(t5EU, 1, Change{
		Key:     euKey,
		Op:      OpCreate,
		Value:   mustEncodeView(t, ViewData{Priority: 55, Countries: []string{"DE"}}),
		Created: Creations{Zone: t5EU},
	}))
	if vi, ok := c.ViewInfo(z, "eu"); !ok || vi.Priority != 55 {
		t.Errorf("C recreated eu after snapA = (%+v, %v), want priority 55 (T6_eu must be purged)", vi, ok)
	}

	// Direction 4: concurrent OpPut T6 > T5 under old creation T2 < T4 promotes T5 from reserve when T4 arrives.
	d1, d2 := newServer(t), newServer(t)
	d1.commit(t, newZone("poc5.test.")...)
	d2.pull(t, d1)
	d1.after(time.Second)
	t2Ver := d1.commit(t, EditItem{Key: vk, Value: mustEncodeView(t, ViewData{Priority: 10, Countries: []string{"BR"}})}).Version
	d2.pull(t, d1)
	// Remote peer puts a newer version T6 > T5 under old creation T2, while another peer creates br at T5 > T4.
	t4Ver := Version{Time: milliseconds(d1.clock) + 4000, Server: ServerID(0xAAAA)}
	t5Ver := Version{Time: milliseconds(d1.clock) + 5000, Server: ServerID(0xBBBB)}
	t6Ver := Version{Time: milliseconds(d1.clock) + 6000, Server: ServerID(0xCCCC)}
	v5 := mustEncodeView(t, ViewData{Priority: 55, Countries: []string{"BR"}})
	v6 := mustEncodeView(t, ViewData{Priority: 66, Countries: []string{"BR"}})
	d2.receive(t,
		madeBatch(t5Ver, 1, Change{Key: vk, Op: OpCreate, Value: v5, Created: Creations{Zone: t5Ver}}),
		madeBatch(t6Ver, 1, Change{Key: vk, Op: OpPut, Value: v6, Created: Creations{Zone: t2Ver}}),
		madeBatch(t4Ver, 1, Change{Key: ZoneKey(z), Op: OpRecreate, Value: Value{Data: []byte(`{}`)}, Created: Creations{Zone: t4Ver}}),
	)
	vi, ok := d2.ViewInfo(z, "br")
	if !ok || vi.Priority != 55 {
		t.Fatalf("after T4 voiding T6(on T2), ViewInfo = (%+v, %v), want priority 55 promoted from reserve", vi, ok)
	}

	// Defensive ExportSnapshot filter: planted stale orphan rows below def.floor are never exported.
	staleVer := Version{Time: milliseconds(d2.clock) - 5000, Server: ServerID(0xDDDD)}
	staleView := ZoneViewKey(z, "stale")
	staleRR := RRsetViewKey(z, "stale", name("old.poc5.test."), dns.TypeA)
	if err := d2.update(ctx, func(tx *txn) error {
		if _, err := tx.exec(`INSERT INTO item (kind, zone, view, account, id, version, value, private, private_missing, zone_created, account_created, floor, created, newest)
			VALUES ('zone', ?, 'stale', '', '', ?, ?, NULL, 0, ?, ?, ?, ?, ?)`,
			nameKey(z), staleVer.bytes(), mustEncodeView(t, ViewData{Priority: 99, Countries: []string{"US"}}).Data,
			staleVer.bytes(), Version{}.bytes(), Version{}.bytes(), staleVer.bytes(), staleVer.bytes()); err != nil {
			return err
		}
		if _, err := tx.exec(`INSERT INTO rrset (zone, view, name, type, version, value, zone_created, active)
			VALUES (?, 'stale', ?, ?, ?, ?, ?, 1)`,
			nameKey(z), nameKey(staleRR.Name), int64(dns.TypeA), staleVer.bytes(), []byte{0, 0, 0, 60, 0, 4, 192, 0, 2, 9}, staleVer.bytes()); err != nil {
			return err
		}
		_, err := tx.exec(`INSERT INTO reserve (zone, view, name, type, kind, account, id, version, value, private, private_missing, zone_created, account_created)
			VALUES (?, 'stale', ?, ?, 'rrset', '', '', ?, ?, NULL, 0, ?, ?)`,
			nameKey(z), nameKey(staleRR.Name), int64(dns.TypeA), staleVer.bytes(), []byte{0, 0, 0, 60, 0, 4, 192, 0, 2, 9}, staleVer.bytes(), Version{}.bytes())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	filteredSnap := exportAll(t, d2.Store)
	for _, ch := range filteredSnap {
		for _, it := range ch.Items {
			if it.Key == staleView && (!it.OwnerCreated.IsZero() || !it.Value.IsZero()) {
				t.Errorf("ExportSnapshot leaked live stale orphan view: %+v", it)
			}
		}
		for _, r := range ch.RRsets {
			if r.Key == staleRR {
				t.Errorf("ExportSnapshot leaked stale orphan view RRset: %+v", r)
			}
		}
		for _, res := range ch.Reserve {
			if res.Key == staleRR {
				t.Errorf("ExportSnapshot leaked stale orphan view reserve: %+v", res)
			}
		}
	}
}

func TestViewHistoryOverriddenByDefaultZoneVoid(t *testing.T) {
	z := name("hist-view.test.")
	vk := ZoneViewKey(z, "br")
	wwwKey := RRsetViewKey(z, "br", name("www.hist-view.test."), dns.TypeA)

	for _, order := range []string{"T4-T5-T6", "T5-T6-T4"} {
		t.Run(order, func(t *testing.T) {
			ctx := t.Context()
			a, b := newServer(t), newServer(t)

			// T1: create default zone z, sync to b.
			a.commit(t, newZone("hist-view.test.", rr("hist-view.test.", "base", dns.TypeA, "192.0.2.1"))...)
			b.pull(t, a)

			// T2: create view "br" (priority 10) + "www", sync to b.
			a.after(time.Second)
			t2Batch := a.commit(t,
				EditItem{Key: vk, Value: mustEncodeView(t, ViewData{Priority: 10, Countries: []string{"BR"}})},
				viewRR("hist-view.test.", "br", "www", dns.TypeA, "198.51.100.2"),
			)
			t2Ver := t2Batch.Version
			b.pull(t, a)

			// Partition begins.
			// T3: a deletes default zone z.
			defA, err := a.Item(ctx, ZoneKey(z))
			if err != nil {
				t.Fatal(err)
			}
			a.after(time.Second)
			t3Batch := a.commit(t, EditItem{Key: ZoneKey(z), Base: defA.Version})

			// T4: a recreates default zone z.
			a.after(time.Second)
			t4Batch := a.commit(t, newZone("hist-view.test.", rr("hist-view.test.", "base", dns.TypeA, "192.0.2.4"))...)

			// T5: a recreates view "br" with priority 55.
			a.after(time.Second)
			t5Batch := a.commit(t, EditItem{
				Key:   vk,
				Value: mustEncodeView(t, ViewData{Priority: 55, Countries: []string{"BR"}}),
			})
			t5Ver := t5Batch.Version

			// T6 > T5: b (still on T2, unaware of T3/T4) performs a concurrent OpPut on view "br"
			// under Created.Zone = T2 with priority 66.
			brB, err := b.Item(ctx, vk)
			if err != nil {
				t.Fatal(err)
			}
			b.after(10 * time.Second)
			t6Batch := b.commit(t, EditItem{
				Key:   vk,
				Base:  brB.Version,
				Value: mustEncodeView(t, ViewData{Priority: 66, Countries: []string{"BR"}}),
			})
			t6Ver := t6Batch.Version
			if !t5Ver.Less(t6Ver) {
				t.Fatalf("expected T6 (%s) > T5 (%s)", t6Ver, t5Ver)
			}

			// Replay T3, T4, T5, T6 onto a fresh peer that has T1 and T2 in the requested order.
			peer := newServer(t)
			initBatches, err := a.Batches(ctx, a.ServerID(), 0, 2) // T1, T2
			if err != nil || len(initBatches) != 2 {
				t.Fatalf("read T1..T2 batches: (%d, %v)", len(initBatches), err)
			}
			if _, err := peer.ApplyBatches(ctx, initBatches); err != nil {
				t.Fatalf("apply T1..T2: %v", err)
			}
			aTail, err := a.Batches(ctx, a.ServerID(), 2, 0) // T3, T4, T5
			if err != nil || len(aTail) != 3 {
				t.Fatalf("read T3..T5 batches: (%d, %v)", len(aTail), err)
			}
			if aTail[0].Version != t3Batch.Version || aTail[1].Version != t4Batch.Version || aTail[2].Version != t5Ver {
				t.Fatalf("unexpected T3..T5 versions: %v", aTail)
			}
			bTail, err := b.Batches(ctx, b.ServerID(), 0, 0) // T6
			if err != nil || len(bTail) != 1 || bTail[0].Version != t6Ver {
				t.Fatalf("read T6 batch: (%d, %v)", len(bTail), err)
			}

			var delivery []Batch
			switch order {
			case "T4-T5-T6":
				delivery = []Batch{aTail[0], aTail[1], aTail[2], bTail[0]}
			case "T5-T6-T4":
				delivery = []Batch{aTail[2], bTail[0], aTail[0], aTail[1]}
			}
			if _, err := peer.ApplyBatches(ctx, delivery); err != nil {
				t.Fatalf("peer.ApplyBatches(%s): %v", order, err)
			}

			// Verify current winning state: T5 (priority 55) wins, T2's www is gone.
			vi, ok := peer.ViewInfo(z, "br")
			if !ok || vi.Priority != 55 {
				t.Fatalf("ViewInfo(br) = (%+v, %v), want priority 55", vi, ok)
			}
			if _, err := peer.Item(ctx, wwwKey); !errors.Is(err, ErrNotFound) {
				t.Fatalf("Item(www) = %v, want ErrNotFound", err)
			}

			// Query view history and verify Overridden flags for T2 (br + www), T5 (br), and T6 (br).
			hist, err := peer.History(ctx, HistoryQuery{
				Kinds: []Kind{KindZone, KindRRset},
				Zone:  z,
				View:  "br",
			})
			if err != nil {
				t.Fatalf("History(view=br): %v", err)
			}
			type entry struct {
				ver Version
				key Key
			}
			got := map[entry]bool{}
			for _, hb := range hist {
				for _, hc := range hb.Changes {
					got[entry{ver: hb.Version, key: hc.Key}] = hc.Overridden
				}
			}
			want := map[entry]bool{
				{ver: t2Ver, key: vk}:     true,  // voided by default zone delete/recreate (T3/T4)
				{ver: t2Ver, key: wwwKey}: true,  // voided by default zone delete/recreate (T3/T4)
				{ver: t5Ver, key: vk}:     false, // winning creation after T4
				{ver: t6Ver, key: vk}:     true,  // late OpPut under T2, voided by T4
			}
			if len(got) != len(want) {
				t.Fatalf("History(view=br) entries = %d (%+v), want %d", len(got), got, len(want))
			}
			for k, wantOverridden := range want {
				gotOverridden, present := got[k]
				if !present {
					t.Errorf("missing history change for ver=%s key=%s", k.ver, k.key)
					continue
				}
				if gotOverridden != wantOverridden {
					t.Errorf("HistoryChange.Overridden(ver=%s, key=%s) = %v, want %v", k.ver, k.key, gotOverridden, wantOverridden)
				}
			}
		})
	}
}

func TestViewDefaultFloorMutations(t *testing.T) {
	ctx := t.Context()
	z := name("floor-mut.test.")
	vk := ZoneViewKey(z, "br")

	exportAll := func(t *testing.T, s *Store) []SnapshotChunk {
		t.Helper()
		var chunks []SnapshotChunk
		if err := s.ExportSnapshot(ctx, func(ch SnapshotChunk) error {
			chunks = append(chunks, ch)
			return nil
		}); err != nil {
			t.Fatalf("ExportSnapshot: %v", err)
		}
		return chunks
	}

	assertViewPriority := func(t *testing.T, label string, s *server, wantPriority int) {
		t.Helper()
		vi, ok := s.ViewInfo(z, "br")
		if !ok || vi.Priority != wantPriority {
			t.Fatalf("%s: ViewInfo(br) = (%+v, %v), want priority %d", label, vi, ok, wantPriority)
		}
		item, err := s.Item(ctx, vk)
		if err != nil {
			t.Fatalf("%s: Item(br): %v", label, err)
		}
		vd, err := ParseViewData(item.Value.Data)
		if err != nil {
			t.Fatalf("%s: ParseViewData: %v", label, err)
		}
		if vd.Priority != wantPriority {
			t.Fatalf("%s: Item(br) priority = %d, want %d", label, vd.Priority, wantPriority)
		}
		_, rules := s.ZoneViews(z)
		if len(rules) != 1 || rules[0].Name != "br" || rules[0].Priority != wantPriority {
			t.Fatalf("%s: ZoneViews = %+v, want br priority %d", label, rules, wantPriority)
		}
	}

	// Setup shared by M4 (ImportSnapshot Phase 1 defRow.floor) and M7 (Apply effectiveOwnFloor):
	// T1: default zone z. T2: view "br" (priority 10). Both A and B have T1+T2.
	// Partition:
	// - A deletes z (T3), recreates z (T4, def.floor = T4), recreates "br" (T5, priority 55, br.floor = 0).
	// - B (still on T2) updates "br" at T6 > T5 under Created.Zone = T2 (priority 66, br.floor = 0).
	a, b := newServer(t), newServer(t)
	a.commit(t, newZone("floor-mut.test.", rr("floor-mut.test.", "base", dns.TypeA, "192.0.2.1"))...)
	a.after(time.Second)
	a.commit(t, EditItem{Key: vk, Value: mustEncodeView(t, ViewData{Priority: 10, Countries: []string{"BR"}})})
	b.pull(t, a)

	defA, err := a.Item(ctx, ZoneKey(z))
	if err != nil {
		t.Fatal(err)
	}
	a.after(time.Second)
	a.commit(t, EditItem{Key: ZoneKey(z), Base: defA.Version}) // T3
	a.after(time.Second)
	a.commit(t, newZone("floor-mut.test.", rr("floor-mut.test.", "base", dns.TypeA, "192.0.2.4"))...) // T4
	a.after(time.Second)
	t5Ver := a.commit(t, EditItem{Key: vk, Value: mustEncodeView(t, ViewData{Priority: 55, Countries: []string{"BR"}})}).Version // T5

	brB, err := b.Item(ctx, vk)
	if err != nil {
		t.Fatal(err)
	}
	b.after(10 * time.Second)
	t6Ver := b.commit(t, EditItem{
		Key:   vk,
		Base:  brB.Version,
		Value: mustEncodeView(t, ViewData{Priority: 66, Countries: []string{"BR"}}),
	}).Version // T6 > T5
	if !t5Ver.Less(t6Ver) {
		t.Fatalf("expected T6 (%s) > T5 (%s)", t6Ver, t5Ver)
	}

	// M4 check: A (T4 + T5) imports snapB (T6 on T2) and B imports snapA (T4 + T5).
	snapA := exportAll(t, a.Store)
	snapB := exportAll(t, b.Store)
	if err := a.ImportSnapshot(ctx, snapB); err != nil {
		t.Fatalf("A.ImportSnapshot(snapB): %v", err)
	}
	assertViewPriority(t, "A-after-ImportSnapshot(snapB)", a, 55)
	if err := b.ImportSnapshot(ctx, snapA); err != nil {
		t.Fatalf("B.ImportSnapshot(snapA): %v", err)
	}
	assertViewPriority(t, "B-after-ImportSnapshot(snapA)", b, 55)

	// M7 check: T4 -> T5 -> T6(on T2) delivered via Apply / ApplyBatches on a fresh server.
	d := newServer(t)
	aAll, err := a.Batches(ctx, a.ServerID(), 0, 0) // T1, T2, T3, T4, T5
	if err != nil || len(aAll) != 5 {
		t.Fatalf("read A batches: (%d, %v), want 5", len(aAll), err)
	}
	bAll, err := b.Batches(ctx, b.ServerID(), 0, 0) // T6
	if err != nil || len(bAll) != 1 || bAll[0].Version != t6Ver {
		t.Fatalf("read B batches: (%d, %v)", len(bAll), err)
	}
	if _, err := d.ApplyBatches(ctx, aAll); err != nil {
		t.Fatalf("d.ApplyBatches(T1..T5): %v", err)
	}
	if _, err := d.Apply(ctx, bAll[0]); err != nil {
		t.Fatalf("d.Apply(T6 on T2): %v", err)
	}
	assertViewPriority(t, "D-after-T4-T5-T6(on T2)", d, 55)
}

func TestEditPreviousOutOfOrderAndOrphanViews(t *testing.T) {
	t.Run("default-zone-out-of-order-put-before-create", func(t *testing.T) {
		ctx := t.Context()
		s := newServer(t)
		z := name("ooo-zone.test.")
		zk := ZoneKey(z)

		// Receive an out-of-order OpPut for the default zone before any OpCreate arrives.
		// Created.Zone is an earlier unseen creation version; r.created stays zero so exists == false.
		createVer := Version{Time: milliseconds(s.clock) - 2000, Server: ServerID(0xA111)}
		putVer := Version{Time: milliseconds(s.clock) - 1000, Server: ServerID(0xA111)}
		const putPayload = `{"note":"out-of-order"}`
		s.receive(t, madeBatch(putVer, 2, Change{
			Key:             zk,
			Op:              OpPut,
			Value:           Value{Data: []byte(putPayload)},
			Created:         Creations{Zone: createVer},
			PreviousVersion: createVer,
		}))

		if _, err := s.Item(ctx, zk); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Item(zone) before local OpCreate = %v, want ErrNotFound", err)
		}

		items := newZone("ooo-zone.test.")
		items[0].Value = Value{Data: []byte(`{"note":"local-create"}`)}
		res, err := s.Commit(ctx, Edit{Author: "admin", Source: SourceAPI, Items: items})
		if err != nil {
			t.Fatalf("Commit local create over out-of-order OpPut: %v", err)
		}
		if res.Changes[0].Key != zk || res.Changes[0].Op != OpCreate {
			t.Fatalf("Changes[0] = (%s, %s), want (%s, create)", res.Changes[0].Key, res.Changes[0].Op, zk)
		}
		if string(res.Changes[0].Previous.Data) != putPayload {
			t.Fatalf("Result.Changes[0].Previous = %q, want %q", string(res.Changes[0].Previous.Data), putPayload)
		}
		if res.Changes[0].PreviousVersion != putVer {
			t.Fatalf("Result.Changes[0].PreviousVersion = %s, want %s", res.Changes[0].PreviousVersion, putVer)
		}

		// Confirm the persisted batch records the same Previous value.
		batches, err := s.Batches(ctx, s.ServerID(), res.Seq-1, 1)
		if err != nil || len(batches) != 1 {
			t.Fatalf("Batches(%d) = (%d, %v), want 1", res.Seq, len(batches), err)
		}
		if string(batches[0].Changes[0].Previous.Data) != putPayload {
			t.Fatalf("persisted batch Changes[0].Previous = %q, want %q", string(batches[0].Changes[0].Previous.Data), putPayload)
		}
	})

	t.Run("account-out-of-order-put-before-create", func(t *testing.T) {
		ctx := t.Context()
		s := newServer(t)
		ak := Key{Kind: KindAccount, Account: "alice"}

		createVer := Version{Time: milliseconds(s.clock) - 2000, Server: ServerID(0xA222)}
		putVer := Version{Time: milliseconds(s.clock) - 1000, Server: ServerID(0xA222)}
		const putPayload = `{"role":"editor"}`
		s.receive(t, madeBatch(putVer, 2, Change{
			Key:             ak,
			Op:              OpPut,
			Value:           Value{Data: []byte(putPayload)},
			Created:         Creations{Account: createVer},
			PreviousVersion: createVer,
		}))

		if _, err := s.Item(ctx, ak); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Item(account) before local OpCreate = %v, want ErrNotFound", err)
		}

		res, err := s.Commit(ctx, Edit{
			Author: "admin", Source: SourceAPI,
			Items: []EditItem{{Key: ak, Value: Value{Data: []byte(`{"role":"admin"}`)}}},
		})
		if err != nil {
			t.Fatalf("Commit account create over out-of-order OpPut: %v", err)
		}
		if res.Changes[0].Op != OpCreate {
			t.Fatalf("Changes[0].Op = %s, want create", res.Changes[0].Op)
		}
		if string(res.Changes[0].Previous.Data) != putPayload {
			t.Fatalf("Changes[0].Previous = %q, want %q", string(res.Changes[0].Previous.Data), putPayload)
		}
	})

	t.Run("named-view-post-floor-out-of-order-put-preserves-previous", func(t *testing.T) {
		ctx := t.Context()
		s := newServer(t)
		z := name("ooo-view.test.")
		vk := ZoneViewKey(z, "br")

		// Create, delete, and recreate default zone so def.floor > 0.
		s.commit(t, newZone("ooo-view.test.")...)
		defItem, err := s.Item(ctx, ZoneKey(z))
		if err != nil {
			t.Fatal(err)
		}
		s.after(time.Second)
		s.commit(t, EditItem{Key: ZoneKey(z), Base: defItem.Version})
		s.after(time.Second)
		recreateVer := s.commit(t, newZone("ooo-view.test.")...).Version

		// Receive an out-of-order OpPut for view "br" created AFTER def.floor (recreateVer),
		// without its OpCreate having arrived yet.
		viewCreateVer := Version{Time: recreateVer.Time + 1000, Server: ServerID(0xA333)}
		viewPutVer := Version{Time: recreateVer.Time + 2000, Server: ServerID(0xA333)}
		putVal := mustEncodeView(t, ViewData{Priority: 42, Countries: []string{"BR"}})
		s.receive(t, madeBatch(viewPutVer, 2, Change{
			Key:             vk,
			Op:              OpPut,
			Value:           putVal,
			Created:         Creations{Zone: viewCreateVer},
			PreviousVersion: viewCreateVer,
		}))

		if _, err := s.Item(ctx, vk); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Item(view) before local OpCreate = %v, want ErrNotFound", err)
		}

		s.after(5 * time.Second)
		res, err := s.Commit(ctx, Edit{
			Author: "admin", Source: SourceAPI,
			Items: []EditItem{{Key: vk, Value: mustEncodeView(t, ViewData{Priority: 10, Countries: []string{"BR"}})}},
		})
		if err != nil {
			t.Fatalf("Commit view create over post-floor OpPut: %v", err)
		}
		if res.Changes[0].Op != OpCreate {
			t.Fatalf("Changes[0].Op = %s, want create", res.Changes[0].Op)
		}
		if string(res.Changes[0].Previous.Data) != string(putVal.Data) {
			t.Fatalf("Changes[0].Previous = %q, want %q", string(res.Changes[0].Previous.Data), string(putVal.Data))
		}
	})

	t.Run("orphan-view-does-not-leak-previous", func(t *testing.T) {
		ctx := t.Context()
		// Case 1: Default zone is deleted (!def.exists), a late view arrives from a partitioned peer,
		// and a local commit recreates default zone + view in the same batch.
		s1 := newServer(t)
		z1 := name("orphan-prev-1.test.")
		vk1 := ZoneViewKey(z1, "br")
		s1.commit(t, newZone("orphan-prev-1.test.")...)
		def1, err := s1.Item(ctx, ZoneKey(z1))
		if err != nil {
			t.Fatal(err)
		}
		s1.after(time.Second)
		s1.commit(t, EditItem{Key: ZoneKey(z1), Base: def1.Version})

		s1.after(time.Second)
		lateVer := Version{Time: milliseconds(s1.clock), Server: ServerID(0xA444)}
		s1.receive(t, madeBatch(lateVer, 1, Change{
			Key:     vk1,
			Op:      OpCreate,
			Value:   mustEncodeView(t, ViewData{Priority: 77, Countries: []string{"BR"}}),
			Created: Creations{Zone: lateVer},
		}))

		s1.after(time.Second)
		items1 := append(newZone("orphan-prev-1.test."), EditItem{
			Key:   vk1,
			Value: mustEncodeView(t, ViewData{Priority: 10, Countries: []string{"BR"}}),
		})
		res1, err := s1.Commit(ctx, Edit{Author: "admin", Source: SourceAPI, Items: items1})
		if err != nil {
			t.Fatalf("recreate default + view over late orphan: %v", err)
		}
		var foundView bool
		for _, c := range res1.Changes {
			if c.Key == vk1 {
				foundView = true
				if !c.Previous.IsZero() {
					t.Fatalf("orphan view (!def.exists) leaked Previous = %q, want zero", string(c.Previous.Data))
				}
			}
		}
		if !foundView {
			t.Fatalf("view change %s not found in Result.Changes", vk1)
		}

		// Case 2: Default zone exists with def.floor > 0, and stale orphan view rows exist in SQLite
		// (one with version < def.floor, and one with version > def.floor but zone_created < def.floor).
		s2 := newServer(t)
		z2 := name("orphan-prev-2.test.")
		s2.commit(t, newZone("orphan-prev-2.test.")...)
		def2, err := s2.Item(ctx, ZoneKey(z2))
		if err != nil {
			t.Fatal(err)
		}
		s2.after(time.Second)
		s2.commit(t, EditItem{Key: ZoneKey(z2), Base: def2.Version})
		s2.after(time.Second)
		recreateVer := s2.commit(t, newZone("orphan-prev-2.test.")...).Version

		staleBeforeFloor := Version{Time: recreateVer.Time - 5000, Server: ServerID(0xA555)}
		staleAfterFloor := Version{Time: recreateVer.Time + 500, Server: ServerID(0xA666)}
		staleVal := mustEncodeView(t, ViewData{Priority: 88, Countries: []string{"US"}}).Data
		if err := s2.update(ctx, func(tx *txn) error {
			if _, err := tx.exec(`INSERT INTO item (kind, zone, view, account, id, version, value, private, private_missing, zone_created, account_created, floor, created, newest)
				VALUES ('zone', ?, 'stale1', '', '', ?, ?, NULL, 0, ?, ?, ?, ?, ?)`,
				nameKey(z2), staleBeforeFloor.bytes(), staleVal,
				staleBeforeFloor.bytes(), Version{}.bytes(), Version{}.bytes(), staleBeforeFloor.bytes(), staleBeforeFloor.bytes()); err != nil {
				return err
			}
			_, err := tx.exec(`INSERT INTO item (kind, zone, view, account, id, version, value, private, private_missing, zone_created, account_created, floor, created, newest)
				VALUES ('zone', ?, 'stale2', '', '', ?, ?, NULL, 0, ?, ?, ?, ?, ?)`,
				nameKey(z2), staleAfterFloor.bytes(), staleVal,
				staleBeforeFloor.bytes(), Version{}.bytes(), Version{}.bytes(), staleBeforeFloor.bytes(), staleAfterFloor.bytes())
			return err
		}); err != nil {
			t.Fatal(err)
		}

		s2.after(2 * time.Second)
		for _, viewName := range []string{"stale1", "stale2"} {
			vk := ZoneViewKey(z2, viewName)
			res, err := s2.Commit(ctx, Edit{
				Author: "admin", Source: SourceAPI,
				Items: []EditItem{{Key: vk, Value: mustEncodeView(t, ViewData{Priority: 5, Countries: []string{"US"}})}},
			})
			if err != nil {
				t.Fatalf("create %s over planted stale orphan: %v", viewName, err)
			}
			if !res.Changes[0].Previous.IsZero() {
				t.Fatalf("planted stale orphan %s leaked Previous = %q, want zero", viewName, string(res.Changes[0].Previous.Data))
			}
		}
	})
}

func TestView4In6PrefixNormalizationAndLegacyLoad(t *testing.T) {
	// 1. Direct NormalizeViewPrefix edge cases (96 <= N <= 128 -> IPv4; N < 96 -> IPv6).
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"::ffff:198.51.100.42/120", "198.51.100.0/24"},
		{"::ffff:198.51.100.42/128", "198.51.100.42/32"},
		{"::ffff:0.0.0.0/96", "0.0.0.0/0"},
		{"::ffff:198.51.100.1/96", "0.0.0.0/0"},
		{"::ffff:0.0.0.0/95", "::fffe:0:0/95"},
		{"::ffff:198.51.100.1/64", "::/64"},
		{"198.51.100.42/24", "198.51.100.0/24"},
		{"2001:db8::1/32", "2001:db8::/32"},
	} {
		got := NormalizeViewPrefix(netip.MustParsePrefix(tc.in)).String()
		if got != tc.want {
			t.Errorf("NormalizeViewPrefix(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// 2. ParseViewData / compileViewData normalizes and deduplicates 4in6 alongside native IPv4.
	raw := json.RawMessage(`{"priority":10,"networks":["::ffff:198.51.100.42/120","198.51.100.99/24","::ffff:203.0.113.5/128","::ffff:0.0.0.0/96","::ffff:0.0.0.0/95"]}`)
	vd, prefixes, _, err := compileViewData(raw)
	if err != nil {
		t.Fatalf("compileViewData: %v", err)
	}
	wantNets := []string{"0.0.0.0/0", "198.51.100.0/24", "203.0.113.5/32", "::fffe:0:0/95"}
	if !slices.Equal(vd.Networks, wantNets) {
		t.Fatalf("vd.Networks = %v, want %v", vd.Networks, wantNets)
	}
	if len(prefixes) != len(wantNets) {
		t.Fatalf("compiled prefixes len = %d, want %d", len(prefixes), len(wantNets))
	}

	// Compiled ViewRule matches real IPv4 and IPv4-in-IPv6 clients across Match, MatchPrefix, MatchECSPrefix.
	_, singlePrefixes, _, err := compileViewData(json.RawMessage(`{"priority":10,"networks":["::ffff:198.51.100.0/120"]}`))
	if err != nil {
		t.Fatalf("compileViewData single: %v", err)
	}
	rule := &ViewRule{Name: "mapped", Priority: 10, Networks: singlePrefixes}
	for _, addr := range []string{"198.51.100.7", "::ffff:198.51.100.7"} {
		ip := netip.MustParseAddr(addr)
		if !rule.Match(ip, "") {
			t.Errorf("rule.Match(%s) = false, want true", addr)
		}
		if bits, ok := rule.MatchPrefix(ip); !ok || bits != 24 {
			t.Errorf("rule.MatchPrefix(%s) = (%d, %v), want (24, true)", addr, bits, ok)
		}
		if bits, ok := rule.MatchECSPrefix(ip, 24); !ok || bits != 24 {
			t.Errorf("rule.MatchECSPrefix(%s, 24) = (%d, %v), want (24, true)", addr, bits, ok)
		}
	}
	if rule.Match(netip.MustParseAddr("198.51.101.7"), "") {
		t.Error("198.51.101.7 must not match 198.51.100.0/24")
	}

	// 3. Legacy SQLite row containing unnormalized ::ffff:198.51.100.0/120 is normalized on Open.
	ctx := t.Context()
	dir := t.TempDir()
	s0, err := Open(ctx, dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	z := name("legacy4in6.test.")
	if _, err := s0.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: append(
			newZone("legacy4in6.test.", rr("legacy4in6.test.", "www", dns.TypeA, "203.0.113.1")),
			EditItem{Key: ZoneViewKey(z, "v4in6"), Value: mustEncodeView(t, ViewData{Priority: 10, Networks: []string{"198.51.100.0/24"}})},
			viewRR("legacy4in6.test.", "v4in6", "www", dns.TypeA, "198.51.100.55"),
		),
	}); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	// Overwrite the stored item value directly in SQLite to simulate a row written before task 032.
	legacyJSON := []byte(`{"priority":10,"networks":["::ffff:198.51.100.0/120"]}`)
	if err := s0.update(ctx, func(tx *txn) error {
		_, err := tx.exec(`UPDATE item SET value = ? WHERE kind = 'zone' AND zone = ? AND view = 'v4in6'`, legacyJSON, nameKey(z))
		return err
	}); err != nil {
		t.Fatalf("plant legacy row: %v", err)
	}
	if err := s0.Close(); err != nil {
		t.Fatal(err)
	}

	s1, err := Open(ctx, dir)
	if err != nil {
		t.Fatalf("reopen with legacy 4in6 row: %v", err)
	}
	defer func() { _ = s1.Close() }()

	vi, ok := s1.ViewInfo(z, "v4in6")
	if !ok || !slices.Equal(vi.Networks, []string{"198.51.100.0/24"}) {
		t.Fatalf("reopened ViewInfo = (%+v, %v), want networks=[198.51.100.0/24]", vi, ok)
	}
	rules := s1.ServedSnapshot().Views(z)
	if len(rules) != 1 || !rules[0].Match(netip.MustParseAddr("198.51.100.42"), "") {
		t.Fatalf("reopened ServedSnapshot view rule failed to match IPv4 client: %+v", rules)
	}
	if bits, ok := rules[0].MatchECSPrefix(netip.MustParseAddr("198.51.100.0"), 24); !ok || bits != 24 {
		t.Fatalf("reopened MatchECSPrefix = (%d, %v), want (24, true)", bits, ok)
	}
}

func TestListViewsIndex(t *testing.T) {
	viewNames := func(list []ViewInfo) []string {
		if list == nil {
			return nil
		}
		out := make([]string, len(list))
		for i, v := range list {
			out[i] = v.View
		}
		return out
	}

	t.Run("active-disabled-invalid-and-incremental-fast-path", func(t *testing.T) {
		ctx := t.Context()
		dir := t.TempDir()
		s, err := Open(ctx, dir)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		defer func() {
			if s != nil {
				_ = s.Close()
			}
		}()

		plain := name("plain.test.")
		active := name("active.test.")
		disabled := name("disabled.test.")
		invalid := name("invalid-view.test.")

		if _, err := s.Commit(ctx, Edit{
			Author: "admin", Source: SourceAPI,
			Items: slices.Concat(
				newZone("plain.test.", rr("plain.test.", "www", dns.TypeA, "192.0.2.1")),
				newZone("active.test.", rr("active.test.", "www", dns.TypeA, "192.0.2.2")),
				newZone("disabled.test.", rr("disabled.test.", "www", dns.TypeA, "192.0.2.3")),
				newZone("invalid-view.test.", rr("invalid-view.test.", "www", dns.TypeA, "192.0.2.4")),
			),
		}); err != nil {
			t.Fatalf("create zones: %v", err)
		}

		// (a) Zone without views returns nil, nil.
		if got, err := s.ListViews(ctx, plain); err != nil || got != nil {
			t.Fatalf("ListViews(plain) = (%#v, %v), want (nil, nil)", got, err)
		}

		// Create views on active (with tied and distinct priorities), disabled, and invalid zones.
		if _, err := s.Commit(ctx, Edit{
			Author: "admin", Source: SourceAPI,
			Items: []EditItem{
				{Key: ZoneViewKey(active, "zeta"), Value: mustEncodeView(t, ViewData{Priority: 20, Networks: []string{"10.0.1.0/24"}})},
				{Key: ZoneViewKey(active, "beta"), Value: mustEncodeView(t, ViewData{Priority: 10, Networks: []string{"10.0.2.0/24"}})},
				{Key: ZoneViewKey(active, "alpha"), Value: mustEncodeView(t, ViewData{Priority: 10, Networks: []string{"10.0.3.0/24"}})},
				{Key: ZoneViewKey(active, "gamma"), Value: mustEncodeView(t, ViewData{Priority: 30, Countries: []string{"BR"}})},
				{Key: ZoneViewKey(disabled, "eu"), Value: mustEncodeView(t, ViewData{Priority: 20, Countries: []string{"DE"}})},
				{Key: ZoneViewKey(disabled, "br"), Value: mustEncodeView(t, ViewData{Priority: 10, Countries: []string{"BR"}})},
				{Key: ZoneViewKey(invalid, "bad"), Value: mustEncodeView(t, ViewData{Priority: 10, Networks: []string{"10.9.0.0/24"}})},
			},
		}); err != nil {
			t.Fatalf("create views: %v", err)
		}

		// (b) Active zone lists multiple views sorted by (Priority ASC, View ASC), case-insensitively.
		gotActive, err := s.ListViews(ctx, name("ACTIVE.TEST."))
		if err != nil {
			t.Fatalf("ListViews(active): %v", err)
		}
		wantActive := []string{"alpha", "beta", "zeta", "gamma"}
		if !slices.Equal(viewNames(gotActive), wantActive) {
			t.Fatalf("ListViews(active) = %v, want %v", viewNames(gotActive), wantActive)
		}
		if gotActive[0].Priority != 10 || gotActive[1].Priority != 10 || gotActive[2].Priority != 20 || gotActive[3].Priority != 30 {
			t.Fatalf("ListViews(active) priorities = %+v", gotActive)
		}

		// (c1) Disabling a zone hides it from ServedSnapshot().Views but preserves ListViews.
		disItem, err := s.Item(ctx, ZoneKey(disabled))
		if err != nil {
			t.Fatalf("Item(disabled): %v", err)
		}
		if _, err := s.Commit(ctx, Edit{
			Author: "admin", Source: SourceAPI,
			Items: []EditItem{{
				Key:   ZoneKey(disabled),
				Base:  disItem.Version,
				Value: Value{Data: []byte(`{"disabled":true}`)},
			}},
		}); err != nil {
			t.Fatalf("disable zone: %v", err)
		}
		if snapViews := s.ServedSnapshot().Views(disabled); len(snapViews) != 0 {
			t.Fatalf("ServedSnapshot.Views(disabled) = %+v, want empty", snapViews)
		}
		gotDisabled, err := s.ListViews(ctx, disabled)
		if err != nil {
			t.Fatalf("ListViews(disabled): %v", err)
		}
		if !slices.Equal(viewNames(gotDisabled), []string{"br", "eu"}) {
			t.Fatalf("ListViews(disabled) = %v, want [br eu]", viewNames(gotDisabled))
		}

		// (c2) A view with !viewValid (e.g. unknown/invalid payload on reopen) remains visible in ListViews.
		if err := s.update(ctx, func(tx *txn) error {
			_, err := tx.exec(`UPDATE item SET value = ? WHERE kind = 'zone' AND zone = ? AND view = 'bad'`,
				[]byte(`{"priority":0}`), nameKey(invalid))
			return err
		}); err != nil {
			t.Fatalf("plant invalid view payload: %v", err)
		}
		if err := s.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		s = nil
		s, err = Open(ctx, dir)
		if err != nil {
			t.Fatalf("reopen: %v", err)
		}
		if snapViews := s.ServedSnapshot().Views(invalid); len(snapViews) != 0 {
			t.Fatalf("ServedSnapshot.Views(invalid) = %+v, want empty", snapViews)
		}
		gotInvalid, err := s.ListViews(ctx, invalid)
		if err != nil || !slices.Equal(viewNames(gotInvalid), []string{"bad"}) {
			t.Fatalf("ListViews(invalid) = (%v, %v), want [bad]", viewNames(gotInvalid), err)
		}

		// (d) Incremental fast-path in (*renewal).copies(): editing an RRset on plain.test.
		// must reuse the existing allViews map pointer while preserving all view listings.
		editPlainWWW := func(ip string) {
			t.Helper()
			cur, err := s.Item(ctx, RRsetKey(plain, name("www.plain.test."), dns.TypeA))
			if err != nil {
				t.Fatalf("Item(plain www): %v", err)
			}
			upd := rr("plain.test.", "www", dns.TypeA, ip)
			upd.Base = cur.Version
			beforePtr := reflect.ValueOf(s.copies.Load().allViews).Pointer()
			if _, err := s.Commit(ctx, Edit{Author: "admin", Source: SourceAPI, Items: []EditItem{upd}}); err != nil {
				t.Fatalf("Commit plain www %s: %v", ip, err)
			}
			afterPtr := reflect.ValueOf(s.copies.Load().allViews).Pointer()
			if beforePtr == 0 || afterPtr != beforePtr {
				t.Fatalf("incremental RRset edit did not preserve allViews map (before=%#x after=%#x)", beforePtr, afterPtr)
			}
		}

		editPlainWWW("192.0.2.11")
		if got, err := s.ListViews(ctx, plain); err != nil || got != nil {
			t.Fatalf("after fast-path ListViews(plain) = (%#v, %v), want (nil, nil)", got, err)
		}
		if got, err := s.ListViews(ctx, active); err != nil || !slices.Equal(viewNames(got), wantActive) {
			t.Fatalf("after fast-path ListViews(active) = (%v, %v), want %v", viewNames(got), err, wantActive)
		}
		if got, err := s.ListViews(ctx, disabled); err != nil || !slices.Equal(viewNames(got), []string{"br", "eu"}) {
			t.Fatalf("after fast-path ListViews(disabled) = (%v, %v), want [br eu]", viewNames(got), err)
		}

		// Create a new view -> allViews rebuilt -> subsequent fast-path preserves it.
		if _, err := s.Commit(ctx, Edit{
			Author: "admin", Source: SourceAPI,
			Items: []EditItem{{
				Key:   ZoneViewKey(active, "delta"),
				Value: mustEncodeView(t, ViewData{Priority: 15, Networks: []string{"10.0.4.0/24"}}),
			}},
		}); err != nil {
			t.Fatalf("create delta view: %v", err)
		}
		wantAfterAdd := []string{"alpha", "beta", "delta", "zeta", "gamma"}
		if got, err := s.ListViews(ctx, active); err != nil || !slices.Equal(viewNames(got), wantAfterAdd) {
			t.Fatalf("after add ListViews(active) = (%v, %v), want %v", viewNames(got), err, wantAfterAdd)
		}
		editPlainWWW("192.0.2.12")
		if got, err := s.ListViews(ctx, active); err != nil || !slices.Equal(viewNames(got), wantAfterAdd) {
			t.Fatalf("after add+fast-path ListViews(active) = (%v, %v), want %v", viewNames(got), err, wantAfterAdd)
		}

		// Remove a view -> allViews rebuilt (never stale) -> subsequent fast-path preserves removal.
		betaItem, err := s.Item(ctx, ZoneViewKey(active, "beta"))
		if err != nil {
			t.Fatalf("Item(beta): %v", err)
		}
		if _, err := s.Commit(ctx, Edit{
			Author: "admin", Source: SourceAPI,
			Items: []EditItem{{Key: ZoneViewKey(active, "beta"), Base: betaItem.Version}},
		}); err != nil {
			t.Fatalf("delete beta view: %v", err)
		}
		wantAfterDel := []string{"alpha", "delta", "zeta", "gamma"}
		if got, err := s.ListViews(ctx, active); err != nil || !slices.Equal(viewNames(got), wantAfterDel) {
			t.Fatalf("after delete ListViews(active) = (%v, %v), want %v", viewNames(got), err, wantAfterDel)
		}
		editPlainWWW("192.0.2.13")
		if got, err := s.ListViews(ctx, active); err != nil || !slices.Equal(viewNames(got), wantAfterDel) {
			t.Fatalf("after delete+fast-path ListViews(active) = (%v, %v), want %v", viewNames(got), err, wantAfterDel)
		}

		// Same-batch delete + create view (same len(r.zones) as len(r.current.zones), different keys).
		zetaItem, err := s.Item(ctx, ZoneViewKey(active, "zeta"))
		if err != nil {
			t.Fatalf("Item(zeta): %v", err)
		}
		if _, err := s.Commit(ctx, Edit{
			Author: "admin", Source: SourceAPI,
			Items: []EditItem{
				{Key: ZoneViewKey(active, "zeta"), Base: zetaItem.Version},
				{Key: ZoneViewKey(active, "omega"), Value: mustEncodeView(t, ViewData{Priority: 5, Networks: []string{"10.0.5.0/24"}})},
			},
		}); err != nil {
			t.Fatalf("replace zeta with omega: %v", err)
		}
		wantAfterSwap := []string{"omega", "alpha", "delta", "gamma"}
		if got, err := s.ListViews(ctx, active); err != nil || !slices.Equal(viewNames(got), wantAfterSwap) {
			t.Fatalf("after swap ListViews(active) = (%v, %v), want %v", viewNames(got), err, wantAfterSwap)
		}
		editPlainWWW("192.0.2.14")
		if got, err := s.ListViews(ctx, active); err != nil || !slices.Equal(viewNames(got), wantAfterSwap) {
			t.Fatalf("after swap+fast-path ListViews(active) = (%v, %v), want %v", viewNames(got), err, wantAfterSwap)
		}

		// Removing all remaining views of active returns ListViews to nil, nil.
		var delAll []EditItem
		for _, vn := range wantAfterSwap {
			it, err := s.Item(ctx, ZoneViewKey(active, vn))
			if err != nil {
				t.Fatalf("Item(%s): %v", vn, err)
			}
			delAll = append(delAll, EditItem{Key: it.Key, Base: it.Version})
		}
		if _, err := s.Commit(ctx, Edit{Author: "admin", Source: SourceAPI, Items: delAll}); err != nil {
			t.Fatalf("delete all active views: %v", err)
		}
		if got, err := s.ListViews(ctx, active); err != nil || got != nil {
			t.Fatalf("after deleting all views ListViews(active) = (%#v, %v), want (nil, nil)", got, err)
		}
	})

	t.Run("500-zones-in-memory", func(t *testing.T) {
		const totalZones = 500
		s := newServer(t)

		zoneNames := make([]dns.Name, totalZones)
		var batch []EditItem
		flush := func() {
			if len(batch) == 0 {
				return
			}
			s.commit(t, batch...)
			batch = batch[:0]
		}
		for i := range totalZones {
			zn := fmt.Sprintf("z%03d.scale.test.", i)
			z := name(zn)
			zoneNames[i] = z
			items := newZone(zn, rr(zn, "www", dns.TypeA, fmt.Sprintf("192.0.2.%d", (i%250)+1)))
			if i == 0 {
				items[0].Value = Value{Data: []byte(`{"disabled":true}`)}
			}
			if i < 10 {
				items = append(items,
					EditItem{Key: ZoneViewKey(z, "v2"), Value: mustEncodeView(t, ViewData{Priority: 20, Networks: []string{fmt.Sprintf("10.%d.2.0/24", i)}})},
					EditItem{Key: ZoneViewKey(z, "v1"), Value: mustEncodeView(t, ViewData{Priority: 10, Networks: []string{fmt.Sprintf("10.%d.1.0/24", i)}})},
				)
			}
			if len(batch)+len(items) > MaxBatchItems {
				flush()
			}
			batch = append(batch, items...)
		}
		flush()

		checkAll := func(stage string) {
			t.Helper()
			for i, z := range zoneNames {
				got, err := s.ListViews(t.Context(), z)
				if err != nil {
					t.Fatalf("%s: ListViews(%s): %v", stage, z, err)
				}
				if i < 10 {
					if !slices.Equal(viewNames(got), []string{"v1", "v2"}) {
						t.Fatalf("%s: ListViews(%s) = %v, want [v1 v2]", stage, z, viewNames(got))
					}
				} else if got != nil {
					t.Fatalf("%s: ListViews(%s) = %#v, want nil", stage, z, got)
				}
			}
		}

		checkAll("initial")

		// Incremental RRset edit on a plain zone among 500 zones reuses allViews cleanly.
		target := zoneNames[250]
		wwwKey := RRsetKey(target, name("www."+target.String()), dns.TypeA)
		cur, err := s.Item(t.Context(), wwwKey)
		if err != nil {
			t.Fatalf("Item(%s): %v", wwwKey, err)
		}
		upd := rr(target.String(), "www", dns.TypeA, "198.51.100.250")
		upd.Base = cur.Version
		beforePtr := reflect.ValueOf(s.copies.Load().allViews).Pointer()
		s.commit(t, upd)
		afterPtr := reflect.ValueOf(s.copies.Load().allViews).Pointer()
		if beforePtr == 0 || afterPtr != beforePtr {
			t.Fatalf("500-zone fast-path did not preserve allViews map (before=%#x after=%#x)", beforePtr, afterPtr)
		}
		checkAll("after-fast-path-edit")
	})
}
