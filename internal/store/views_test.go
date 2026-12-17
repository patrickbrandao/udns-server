package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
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
