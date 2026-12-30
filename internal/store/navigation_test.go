package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func mustCommitNav(t *testing.T, s *Store, items ...EditItem) Result {
	t.Helper()
	res, err := s.Commit(t.Context(), Edit{Author: "admin", Source: SourceAPI, Items: items})
	if err != nil {
		t.Fatalf("commit: %v", err)
	}
	return res
}

func rrWithMeta(zone, owner string, typ dns.Type, meta RRsetMeta, values ...string) EditItem {
	it := rr(zone, owner, typ, values...)
	cp := cloneRRsetMeta(meta)
	it.Value.Meta = &cp
	return it
}

func viewRRWithMeta(zone, view, owner string, typ dns.Type, meta RRsetMeta, values ...string) EditItem {
	it := viewRR(zone, view, owner, typ, values...)
	cp := cloneRRsetMeta(meta)
	it.Value.Meta = &cp
	return it
}

func createTestView(t *testing.T, s *Store, zone, view string, vd ViewData) {
	t.Helper()
	if _, err := s.SetViewOptions(t.Context(), ViewOptionsChange{
		Author: "admin",
		Source: SourceAPI,
		Zone:   name(zone),
		View:   view,
		Data:   vd,
	}); err != nil {
		t.Fatalf("SetViewOptions(%s, %s): %v", zone, view, err)
	}
}

func createTestGroup(t *testing.T, s *Store, group string, data RecordGroupData, sets []GroupRRsetEdit) {
	t.Helper()
	if _, err := s.CreateRecordGroup(t.Context(), CreateRecordGroupRequest{
		Author:      "admin",
		Source:      SourceAPI,
		Name:        group,
		Description: data.Description,
		Disabled:    data.Disabled,
		AllowApexNS: data.AllowApexNS,
		TenantID:    data.TenantID,
	}); err != nil {
		t.Fatalf("CreateRecordGroup(%s): %v", group, err)
	}
	if len(sets) > 0 {
		if _, err := s.CommitGroupRRsets(t.Context(), GroupBatchRequest{
			Author: "admin",
			Source: SourceAPI,
			Group:  group,
			Edits:  sets,
		}); err != nil {
			t.Fatalf("CommitGroupRRsets(%s): %v", group, err)
		}
	}
}

func TestSearchRecordsAllModesAndScopes(t *testing.T) {
	s, err := Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	mustCommitNav(t, s, newZone("alpha.example.",
		rr("alpha.example.", "www", dns.TypeA, "192.0.2.10", "192.0.2.11"),
		rr("alpha.example.", "sub.www", dns.TypeA, "192.0.2.12"),
		rr("alpha.example.", "mail", dns.TypeMX, "10 mail.alpha.example."),
		rr("alpha.example.", "cdn", dns.TypeCNAME, "edge.provider.net."),
		rr("alpha.example.", "note", dns.TypeTXT, `"SecretToken"`, `"utf8-café"`),
		rr("alpha.example.", "note2", dns.TypeTXT, `"secrettoken"`),
		rr("alpha.example.", "v6host", dns.TypeAAAA, "2001:db8::55"),
		rr("alpha.example.", "_acme-challenge.www", dns.TypeTXT, `"acme-token-1"`),
		rr("alpha.example.", "*", dns.TypeA, "192.0.2.99"),
		rr("alpha.example.", `a\.b`, dns.TypeTXT, `"escaped-dot"`),
		rr("alpha.example.", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaab", dns.TypeA, "192.0.2.200"),
	)...)

	mustCommitNav(t, s, newZone("beta.example.",
		rr("beta.example.", "ns1", dns.TypeA, "198.51.100.1"),
		rr("beta.example.", "ns2", dns.TypeA, "198.51.100.2"),
		rr("beta.example.", "ns10", dns.TypeA, "198.51.100.10"),
		rr("beta.example.", "staging.api", dns.TypeA, "198.51.100.50"),
		rr("beta.example.", "mail", dns.TypeA, "198.51.100.25"),
	)...)

	mustCommitNav(t, s, newZone("corp.example.com.",
		rr("corp.example.com.", "app-eu-01", dns.TypeA, "203.0.113.1"),
		rr("corp.example.com.", "app-us-02", dns.TypeA, "203.0.113.2"),
		rr("corp.example.com.", "web-09.prod", dns.TypeA, "203.0.113.9"),
	)...)

	allZones := []SearchZoneScope{
		{Zone: name("corp.example.com."), DefaultViewReadable: true},
		{Zone: name("alpha.example."), DefaultViewReadable: true},
		{Zone: name("beta.example."), DefaultViewReadable: true},
	}

	// 1. Auto mode: exact FQDN prioritized at top before substring matches (with and without trailing dot).
	for _, q := range []string{"www.alpha.example", "WWW.ALPHA.EXAMPLE."} {
		res, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
			Query: q,
			Zones: allZones,
		})
		if err != nil {
			t.Fatalf("auto(%q): %v", q, err)
		}
		if res.EffectiveMatchMode != SearchMatchAuto {
			t.Fatalf("auto(%q) mode=%q, want auto", q, res.EffectiveMatchMode)
		}
		if len(res.Items) != 3 {
			t.Fatalf("auto(%q) got %d items (%+v), want 3 (www, _acme-challenge.www, sub.www)", q, len(res.Items), res.Items)
		}
		if !res.Items[0].ExactMatch || !res.Items[0].FQDN.Equal(name("www.alpha.example.")) {
			t.Fatalf("auto(%q) first item = %+v, want exact www.alpha.example.", q, res.Items[0])
		}
		if res.Items[1].ExactMatch || res.Items[2].ExactMatch {
			t.Fatalf("auto(%q) non-exact items marked exact: %+v", q, res.Items[1:])
		}
		// Ensure ACME challenge record in zc.marked (active=true) was NOT duplicated.
		acmeCount := 0
		for _, it := range res.Items {
			if it.FQDN.Equal(name("_acme-challenge.www.alpha.example.")) {
				acmeCount++
			}
		}
		if acmeCount != 1 {
			t.Fatalf("expected 1 acme challenge match, got %d", acmeCount)
		}
	}

	// 2. Auto mode detecting /regex/ and wildcard (*, ?).
	resRegexAuto, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query: `/^web-[0-9]+\.prod\./`,
		Zones: allZones,
	})
	if err != nil {
		t.Fatalf("auto /regex/: %v", err)
	}
	if resRegexAuto.EffectiveMatchMode != SearchMatchRegex || len(resRegexAuto.Items) != 1 ||
		!resRegexAuto.Items[0].FQDN.Equal(name("web-09.prod.corp.example.com.")) {
		t.Fatalf("auto /regex/ got %+v", resRegexAuto)
	}

	resWildAuto, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query: `ns?.beta.example`,
		Zones: allZones,
	})
	if err != nil {
		t.Fatalf("auto wildcard: %v", err)
	}
	if resWildAuto.EffectiveMatchMode != SearchMatchWildcard || len(resWildAuto.Items) != 2 {
		t.Fatalf("auto wildcard got %+v, want ns1 and ns2 only (not ns10)", resWildAuto)
	}

	// Empty // in auto mode must return ErrInvalidRegex.
	if _, err := s.SearchRecords(t.Context(), SearchRecordsRequest{Query: "//", Zones: allZones}); !errors.Is(err, ErrInvalidRegex) {
		t.Fatalf("auto '//' err=%v, want ErrInvalidRegex", err)
	}

	// Single / in auto mode is treated as substring (not regex).
	if res, err := s.SearchRecords(t.Context(), SearchRecordsRequest{Query: "/", Zones: allZones}); err != nil || res.TotalCount != 0 {
		t.Fatalf("auto '/' = (%+v, %v), want 0 matches, nil err", res, err)
	}

	// 3. Exact mode (with and without trailing dot, case-insensitive).
	resExact, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:     "MAIL.BETA.EXAMPLE.",
		MatchMode: SearchMatchExact,
		Zones:     allZones,
	})
	if err != nil {
		t.Fatalf("exact: %v", err)
	}
	if len(resExact.Items) != 1 || !resExact.Items[0].FQDN.Equal(name("mail.beta.example.")) || !resExact.Items[0].ExactMatch {
		t.Fatalf("exact got %+v", resExact)
	}

	// 4. Substring mode (name + escaped dot + trailing dot).
	resSub, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:     "acme-challenge",
		MatchMode: SearchMatchSubstring,
		Zones:     allZones,
	})
	if err != nil || len(resSub.Items) != 1 {
		t.Fatalf("substring acme-challenge: %+v, %v", resSub, err)
	}
	resSubDot, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:     "beta.example.",
		MatchMode: SearchMatchSubstring,
		Type:      dns.TypeA,
		Zones:     allZones,
	})
	if err != nil || len(resSubDot.Items) != 5 {
		t.Fatalf("substring trailing dot + TypeA: got %d (%v), want 5", len(resSubDot.Items), err)
	}

	// 5. Wildcard mode (cross-label *, single-char ?, trailing dot, non-ASCII UTF-8 value).
	resWildStar, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:     "*.prod.*.com",
		MatchMode: SearchMatchWildcard,
		Zones:     allZones,
	})
	if err != nil || len(resWildStar.Items) != 1 || !resWildStar.Items[0].FQDN.Equal(name("web-09.prod.corp.example.com.")) {
		t.Fatalf("wildcard *.prod.*.com: %+v, %v", resWildStar, err)
	}
	resWildTrail, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:     "app-*.corp.example.com.",
		MatchMode: SearchMatchWildcard,
		Zones:     allZones,
	})
	if err != nil || len(resWildTrail.Items) != 2 {
		t.Fatalf("wildcard trailing dot: got %d (%v), want 2", len(resWildTrail.Items), err)
	}
	resWildUTF8, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:     `*caf\195\169*`,
		MatchMode: SearchMatchWildcard,
		Scope:     SearchScopeValue,
		Zones:     allZones,
	})
	if err != nil || len(resWildUTF8.Items) != 1 || !resWildUTF8.Items[0].FQDN.Equal(name("note.alpha.example.")) {
		t.Fatalf("wildcard escaped TXT value: %+v, %v", resWildUTF8, err)
	}
	// Also exercise non-ASCII UTF-8 wildcard matcher path cleanly without crashing.
	resWildNonASCII, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:     "*CAFÉ*",
		MatchMode: SearchMatchWildcard,
		Scope:     SearchScopeValue,
		Zones:     allZones,
	})
	if err != nil || resWildNonASCII.TotalCount != 0 {
		t.Fatalf("wildcard non-ASCII: %+v, %v", resWildNonASCII, err)
	}

	// 6. Regex mode: case-insensitive default, (?-i) case-sensitive override, trailing dot, invalid regex, ReDoS.
	resReCI, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:     `^APP-(EU|US)-[0-9]{2}\.CORP\.EXAMPLE\.COM$`,
		MatchMode: SearchMatchRegex,
		Zones:     allZones,
	})
	if err != nil || len(resReCI.Items) != 2 {
		t.Fatalf("regex CI: %+v, %v", resReCI, err)
	}
	// Case-sensitive (?-i) on name: stored names are lowercase, so uppercase WWW must NOT match.
	resReCSNameMiss, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:     `(?-i)^WWW\.alpha\.example$`,
		MatchMode: SearchMatchRegex,
		Zones:     allZones,
	})
	if err != nil || len(resReCSNameMiss.Items) != 0 {
		t.Fatalf("regex (?-i) uppercase name got %d, want 0", len(resReCSNameMiss.Items))
	}
	// Case-sensitive (?-i) on TXT value: matches "SecretToken" ONLY, NOT "secrettoken".
	resReCSVal, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:     `(?-i)SecretToken`,
		MatchMode: SearchMatchRegex,
		Scope:     SearchScopeValue,
		Zones:     allZones,
	})
	if err != nil || len(resReCSVal.Items) != 1 || !resReCSVal.Items[0].FQDN.Equal(name("note.alpha.example.")) {
		t.Fatalf("regex (?-i) value got %+v, want only note.alpha.example.", resReCSVal)
	}
	// Default case-insensitive regex on TXT value matches BOTH note and note2.
	resReCIVal, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:     `SecretToken`,
		MatchMode: SearchMatchRegex,
		Scope:     SearchScopeValue,
		Zones:     allZones,
	})
	if err != nil || len(resReCIVal.Items) != 2 {
		t.Fatalf("regex CI value got %d, want 2", len(resReCIVal.Items))
	}
	// Regex with explicit trailing dot.
	resReTrail, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:     `^www\.alpha\.example\.$`,
		MatchMode: SearchMatchRegex,
		Zones:     allZones,
	})
	if err != nil || len(resReTrail.Items) != 1 {
		t.Fatalf("regex trailing dot: %+v, %v", resReTrail, err)
	}
	// Invalid / PCRE regexes must return ErrInvalidRegex.
	for _, bad := range []string{"[unclosed", "(abc", "(?=lookahead)", `\1`, "(?z)foo", "a)(b"} {
		_, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
			Query:     bad,
			MatchMode: SearchMatchRegex,
			Zones:     allZones,
		})
		if !errors.Is(err, ErrInvalidRegex) {
			t.Fatalf("regex %q err=%v, want ErrInvalidRegex", bad, err)
		}
		if strings.Contains(err.Error(), bad) && len(bad) > 3 {
			t.Fatalf("regex error leaked raw pattern %q in %q", bad, err.Error())
		}
	}
	// Classic ReDoS pattern completes in linear time (milliseconds) under RE2.
	t0 := time.Now()
	_, err = s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:     `^(a+)+c$`,
		MatchMode: SearchMatchRegex,
		Zones:     allZones,
	})
	if err != nil {
		t.Fatalf("ReDoS pattern err: %v", err)
	}
	if elapsed := time.Since(t0); elapsed > 100*time.Millisecond {
		t.Fatalf("ReDoS pattern took %v, expected < 100ms under RE2", elapsed)
	}

	// 7. Value and Both scopes (including IPv6 canonicalization, trailing dot CNAME target, no duplicates).
	resValIPv6, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:     "2001:0db8::0055",
		MatchMode: SearchMatchExact,
		Scope:     SearchScopeValue,
		Zones:     allZones,
	})
	if err != nil || len(resValIPv6.Items) != 1 || !resValIPv6.Items[0].FQDN.Equal(name("v6host.alpha.example.")) {
		t.Fatalf("exact IPv6 value: %+v, %v", resValIPv6, err)
	}
	resValCNAME, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:     "edge.provider.net",
		MatchMode: SearchMatchExact,
		Scope:     SearchScopeValue,
		Zones:     allZones,
	})
	if err != nil || len(resValCNAME.Items) != 1 || resValCNAME.Items[0].Type != dns.TypeCNAME {
		t.Fatalf("exact CNAME value without dot: %+v, %v", resValCNAME, err)
	}
	resBoth, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query: "mail.alpha.example",
		Scope: SearchScopeBoth,
		Zones: allZones,
	})
	if err != nil {
		t.Fatalf("scope both: %v", err)
	}
	// mail.alpha.example. MX 10 mail.alpha.example. matches BOTH name and value, emitted ONCE.
	if len(resBoth.Items) != 1 || resBoth.Items[0].MatchedOn != "both" {
		t.Fatalf("scope both got %+v, want 1 match with MatchedOn=both", resBoth.Items)
	}

	// 8. Validation errors and empty scope/query edge cases.
	if res, err := s.SearchRecords(t.Context(), SearchRecordsRequest{Query: "", Zones: allZones}); err != nil || res.TotalCount != 0 {
		t.Fatalf("empty query: %+v, %v", res, err)
	}
	if res, err := s.SearchRecords(t.Context(), SearchRecordsRequest{Query: "www"}); err != nil || res.TotalCount != 0 {
		t.Fatalf("empty zones+groups: %+v, %v", res, err)
	}
	if _, err := s.SearchRecords(t.Context(), SearchRecordsRequest{Query: strings.Repeat("a", MaxSearchQueryLen+1), Zones: allZones}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("overlong query err=%v, want ErrInvalidInput", err)
	}
	if _, err := s.SearchRecords(t.Context(), SearchRecordsRequest{Query: "a", Scope: "invalid", Zones: allZones}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid scope err=%v, want ErrInvalidInput", err)
	}
	if _, err := s.SearchRecords(t.Context(), SearchRecordsRequest{Query: "a", MatchMode: "invalid", Zones: allZones}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid match mode err=%v, want ErrInvalidInput", err)
	}
	if _, err := s.SearchRecords(t.Context(), SearchRecordsRequest{Query: "a", Source: "invalid", Zones: allZones}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid source err=%v, want ErrInvalidInput", err)
	}
}

func TestSearchRecordsGroupsOverridesAndVisibility(t *testing.T) {
	s, err := Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	createTestGroup(t, s, "grp-base", RecordGroupData{}, []GroupRRsetEdit{
		{Owner: "www", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.10"}},
		{Owner: "blog", Type: dns.TypeCNAME, TTL: 300, Records: []string{"lb.shared.net."}},
		{Owner: "info", Type: dns.TypeTXT, TTL: 300, Records: []string{`"base-info"`}},
		{Owner: "promo", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.77"}, Meta: &GroupRRsetMetaPatch{SetDisabled: true, Disabled: true}},
	})
	createTestGroup(t, s, "grp-merge", RecordGroupData{}, []GroupRRsetEdit{
		{Owner: "@", Type: dns.TypeTXT, TTL: 300, Records: []string{`"v=merge {{zone}}"`}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
		{Owner: "info", Type: dns.TypeTXT, TTL: 300, Records: []string{`"merged-info"`}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
		{Owner: "locked", Type: dns.TypeTXT, TTL: 300, Records: []string{`"blocked-by-override"`}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
	})
	createTestGroup(t, s, "grp-hidden", RecordGroupData{}, []GroupRRsetEdit{
		{Owner: "secret-grp", Type: dns.TypeA, TTL: 300, Records: []string{"10.99.99.1"}},
		{Owner: "@", Type: dns.TypeTXT, TTL: 300, Records: []string{`"secret-merged-txt"`}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
		{Owner: "info", Type: dns.TypeTXT, TTL: 300, Records: []string{`"secret-info-txt"`}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
	})
	createTestGroup(t, s, "grp-disabled", RecordGroupData{Disabled: true}, []GroupRRsetEdit{
		{Owner: "off", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.88"}},
	})

	// Create primary zone attaching [grp-base, grp-merge, grp-hidden] + legacy template zone.
	mustCommitNav(t, s, newZone("tpl.example.",
		rr("tpl.example.", "fromtpl", dns.TypeA, "198.51.100.9"),
	)...)
	zoneItems := newZone("site.example.",
		rr("site.example.", "www", dns.TypeA, "203.0.113.99"),
		rr("site.example.", "@", dns.TypeTXT, `"v=own"`),
		rrWithMeta("site.example.", "locked", dns.TypeTXT, RRsetMeta{OverrideGroups: true}, `"only-direct"`),
	)
	zoneData := EncodeZoneData(ZoneData{
		RecordGroups: []string{"grp-base", "grp-merge", "grp-hidden"},
		Template:     "tpl.example.",
	})
	zoneItems[0].Value = Value{Data: zoneData}
	mustCommitNav(t, s, zoneItems...)

	// Simulate an inactive superseded group RRset on grp-base via Apply from a peer server.
	gCopy := s.copies.Load().groups["grp-base"]
	if gCopy == nil {
		t.Fatal("grp-base missing")
	}
	peerTime := time.Now().UTC().Add(time.Second)
	peerVer := Version{Time: milliseconds(peerTime), Server: s.ServerID() ^ 1}
	aPayload, err := EncodeGroupRRsetData(GroupRRsetData{TTL: 300, Records: []string{"192.0.2.55"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Apply(t.Context(), Batch{
		BatchInfo: BatchInfo{
			Origin:  peerVer.Server,
			Seq:     1,
			Version: peerVer,
			Time:    peerTime,
			Author:  "peer",
			Source:  SourceAPI,
		},
		Changes: []Change{{
			Key:     GroupRRsetKey("grp-base", name("blog."), dns.TypeA),
			Op:      OpPut,
			Value:   Value{Data: aPayload},
			Created: Creations{Group: gCopy.created},
		}},
	}); err != nil {
		t.Fatalf("Apply inactive group conflict: %v", err)
	}

	// Search with CanSeeGroup hiding grp-hidden.
	canSee := func(g string) bool { return g != "grp-hidden" }
	res, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:                   "site.example",
		Scope:                   SearchScopeBoth,
		IncludeDisabled:         true,
		IncludeGroupDefinitions: false,
		Zones:                   []SearchZoneScope{{Zone: name("site.example."), DefaultViewReadable: true}},
		CanSeeGroup:             canSee,
	})
	if err != nil {
		t.Fatalf("SearchRecords groups: %v", err)
	}

	byKey := map[string]SearchRecordMatch{}
	for _, it := range res.Items {
		byKey[it.RelativeName+"/"+it.Type.String()] = it
	}

	// Direct override over grp-base www A.
	www := byKey["www/A"]
	if www.Origin != SearchOriginDirect || !www.Overridden || www.SourceGroup != "" {
		t.Fatalf("www override = %+v, want origin=direct overridden=true", www)
	}
	// Group + group merge on info TXT, WITHOUT leaking grp-hidden's "secret-info-txt".
	info := byKey["info/TXT"]
	if info.Origin != SearchOriginGroup || info.SourceGroup != "grp-base" || info.Overridden ||
		!slices.Equal(info.MergedFrom, []string{"grp-merge"}) {
		t.Fatalf("info merged group = %+v", info)
	}
	for _, r := range info.Records {
		if strings.Contains(r, "secret-info-txt") {
			t.Fatalf("leaked invisible group record in info TXT: %v", info.Records)
		}
	}
	// Direct @ TXT merged with grp-merge, WITHOUT leaking grp-hidden's "secret-merged-txt".
	apexTXT := byKey["@/TXT"]
	if apexTXT.Origin != SearchOriginDirect || apexTXT.Overridden || !slices.Equal(apexTXT.MergedFrom, []string{"grp-merge"}) {
		t.Fatalf("@ TXT = %+v, want direct merged_from=[grp-merge]", apexTXT)
	}
	for _, r := range apexTXT.Records {
		if strings.Contains(r, "secret-merged-txt") {
			t.Fatalf("leaked invisible group record in @ TXT: %v", apexTXT.Records)
		}
	}
	if !slices.Contains(apexTXT.Records, `"v=merge site.example"`) {
		t.Fatalf("expected {{zone}} expanded record in @ TXT: %v", apexTXT.Records)
	}
	// Direct locked TXT with OverrideGroups: true blocks grp-merge and sets Overridden: true.
	locked := byKey["locked/TXT"]
	if locked.Origin != SearchOriginDirect || !locked.Overridden || len(locked.MergedFrom) != 0 {
		t.Fatalf("locked TXT = %+v, want direct overridden=true merged_from=[]", locked)
	}
	// Hidden group's exclusive record must NOT appear!
	if _, leaked := byKey["secret-grp/A"]; leaked {
		t.Fatalf("leaked secret-grp from invisible group!")
	}
	// Legacy template record has OriginTemplate.
	if tplRec := byKey["fromtpl/A"]; tplRec.Origin != SearchOriginTemplate {
		t.Fatalf("fromtpl = %+v, want origin=template", tplRec)
	}

	// Source=direct returns only direct; Source=group returns group zone records + group_record definitions.
	resDirect, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:                   "site.example",
		Source:                  SearchSourceDirect,
		IncludeGroupDefinitions: true,
		Zones:                   []SearchZoneScope{{Zone: name("site.example."), DefaultViewReadable: true}},
		Groups:                  []string{"grp-base", "grp-merge"},
		CanSeeGroup:             canSee,
	})
	if err != nil {
		t.Fatalf("Source=direct: %v", err)
	}
	for _, it := range resDirect.Items {
		if it.Origin != SearchOriginDirect || it.Kind != SearchKindZoneRecord {
			t.Fatalf("Source=direct returned non-direct item: %+v", it)
		}
	}

	// Group definitions (kind: "group_record"), including disabled group/record + inactive group record.
	resGrpAll, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:                   "o", // matches blog, info, promo, off
		Source:                  SearchSourceGroup,
		IncludeDisabled:         true,
		IncludeGroupDefinitions: true,
		Groups:                  []string{"grp-base", "grp-base", "grp-merge", "grp-hidden", "grp-disabled", "missing-grp"},
		CanSeeGroup:             canSee,
	})
	if err != nil {
		t.Fatalf("group definitions (includeDisabled=true): %v", err)
	}
	foundPromoDisabled := false
	foundOffDisabled := false
	foundInactiveBlog := false
	for _, it := range resGrpAll.Items {
		if it.Kind != SearchKindGroupRecord {
			t.Fatalf("expected group_record, got %+v", it)
		}
		if it.SourceGroup == "grp-hidden" {
			t.Fatalf("leaked hidden group definition: %+v", it)
		}
		if it.SourceGroup == "grp-base" && it.RelativeName == "promo" && it.Disabled {
			foundPromoDisabled = true
		}
		if it.SourceGroup == "grp-disabled" && it.RelativeName == "off" && it.Disabled {
			foundOffDisabled = true
		}
		if it.SourceGroup == "grp-base" && it.RelativeName == "blog" && !it.Active {
			foundInactiveBlog = true
		}
	}
	if !foundPromoDisabled || !foundOffDisabled || !foundInactiveBlog {
		t.Fatalf("missing group records: promoDisabled=%v offDisabled=%v inactiveBlog=%v items=%+v",
			foundPromoDisabled, foundOffDisabled, foundInactiveBlog, resGrpAll.Items)
	}

	// IncludeDisabled=false hides disabled group and disabled group RRset.
	resGrpEnabled, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:                   "o",
		Source:                  SearchSourceGroup,
		IncludeDisabled:         false,
		IncludeGroupDefinitions: true,
		Groups:                  []string{"grp-base", "grp-disabled"},
	})
	if err != nil {
		t.Fatalf("group definitions (includeDisabled=false): %v", err)
	}
	for _, it := range resGrpEnabled.Items {
		if it.Disabled || it.SourceGroup == "grp-disabled" || it.RelativeName == "promo" {
			t.Fatalf("IncludeDisabled=false leaked disabled group record: %+v", it)
		}
	}
}

func TestSearchRecordsDisabledZoneAndInactiveRRsets(t *testing.T) {
	s, err := Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	mustCommitNav(t, s, newZone("live.example.",
		rr("live.example.", "active", dns.TypeA, "192.0.2.1"),
		rrWithMeta("live.example.", "paused", dns.TypeA, RRsetMeta{Disabled: true}, "192.0.2.2"),
		rr("live.example.", "clash", dns.TypeA, "192.0.2.3"),
	)...)

	// Create a newer CNAME at clash.live.example. via peer Apply, making the older A record inactive (superseded).
	liveCopy := s.copies.Load().zones[ZoneKey(name("live.example."))]
	if liveCopy == nil {
		t.Fatal("live.example missing")
	}
	cnameSet, err := dns.ParseRRset(name("clash.live.example."), dns.TypeCNAME, 300, []string{"target.live.example."}, name("live.example."))
	if err != nil {
		t.Fatal(err)
	}
	peerTime := time.Now().UTC().Add(time.Second)
	peerVer := Version{Time: milliseconds(peerTime), Server: s.ServerID() ^ 1}
	if _, err := s.Apply(t.Context(), Batch{
		BatchInfo: BatchInfo{
			Origin:  peerVer.Server,
			Seq:     1,
			Version: peerVer,
			Time:    peerTime,
			Author:  "peer",
			Source:  SourceAPI,
		},
		Changes: []Change{{
			Key:     RRsetKey(name("live.example."), name("clash.live.example."), dns.TypeCNAME),
			Op:      OpPut,
			Value:   Value{RRset: &cnameSet},
			Created: Creations{Zone: liveCopy.head.created},
		}},
	}); err != nil {
		t.Fatalf("Apply inactive CNAME: %v", err)
	}

	// Disabled zone.
	disZone := newZone("retired.example.", rr("retired.example.", "old", dns.TypeA, "192.0.2.9"))
	disZone[0].Value = Value{Data: EncodeZoneData(ZoneData{Disabled: true})}
	mustCommitNav(t, s, disZone...)

	scopes := []SearchZoneScope{
		{Zone: name("live.example."), DefaultViewReadable: true},
		{Zone: name("retired.example."), DefaultViewReadable: true},
	}

	// IncludeDisabled: false -> excludes paused.live.example and retired.example, keeps active + inactive A.
	resNoDis, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:           "example",
		IncludeDisabled: false,
		Zones:           scopes,
	})
	if err != nil {
		t.Fatalf("IncludeDisabled=false: %v", err)
	}
	foundInactive := false
	for _, it := range resNoDis.Items {
		if it.Disabled || it.Zone.Equal(name("retired.example.")) || it.FQDN.Equal(name("paused.live.example.")) {
			t.Fatalf("IncludeDisabled=false leaked disabled item: %+v", it)
		}
		if it.FQDN.Equal(name("clash.live.example.")) && it.Type == dns.TypeA && !it.Active {
			foundInactive = true
		}
	}
	if !foundInactive {
		t.Fatalf("expected inactive superseded A record to be returned: %+v", resNoDis.Items)
	}

	// IncludeDisabled: true -> includes paused (by value!) and retired.example.
	resDisVal, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:           "192.0.2.2",
		Scope:           SearchScopeValue,
		IncludeDisabled: true,
		Zones:           scopes,
	})
	if err != nil {
		t.Fatalf("IncludeDisabled=true value: %v", err)
	}
	if len(resDisVal.Items) != 1 || !resDisVal.Items[0].Disabled || !resDisVal.Items[0].FQDN.Equal(name("paused.live.example.")) {
		t.Fatalf("disabled value lookup = %+v", resDisVal.Items)
	}

	resRetired, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:           "old.retired.example",
		IncludeDisabled: true,
		Zones:           scopes,
	})
	if err != nil || len(resRetired.Items) != 1 || !resRetired.Items[0].Disabled {
		t.Fatalf("disabled zone lookup = %+v, %v", resRetired.Items, err)
	}
}

func TestSearchRecordsMultiTenantAndExplicitViewIsolation(t *testing.T) {
	s, err := Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	createTestGroup(t, s, "def-grp", RecordGroupData{}, []GroupRRsetEdit{
		{Owner: "defonly", Type: dns.TypeA, TTL: 300, Records: []string{"10.0.0.2"}},
		{Owner: "shared", Type: dns.TypeTXT, TTL: 300, Records: []string{`"from-def-grp"`}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
		{Owner: "viewgrp", Type: dns.TypeTXT, TTL: 300, Records: []string{`"leaked-def-merge"`}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
	})
	createTestGroup(t, s, "view-grp", RecordGroupData{}, []GroupRRsetEdit{
		{Owner: "vghost", Type: dns.TypeA, TTL: 300, Records: []string{"192.168.10.2"}},
		{Owner: "viewgrp", Type: dns.TypeTXT, TTL: 300, Records: []string{`"from-view-grp"`}},
	})

	zoneA := newZone("tenant-a.example.",
		rr("tenant-a.example.", "secret-default", dns.TypeA, "10.0.0.1"),
		rr("tenant-a.example.", "shared", dns.TypeTXT, `"default-own"`),
	)
	zoneA[0].Value = Value{Data: EncodeZoneData(ZoneData{RecordGroups: []string{"def-grp"}})}
	mustCommitNav(t, s, zoneA...)
	mustCommitNav(t, s, newZone("tenant-b.example.",
		rr("tenant-b.example.", "b-secret", dns.TypeA, "172.16.0.1"),
	)...)

	createTestView(t, s, "tenant-a.example.", "internal", ViewData{
		Priority:     10,
		Networks:     []string{"192.168.0.0/16"},
		RecordGroups: []string{"view-grp"},
	})
	createTestView(t, s, "tenant-a.example.", "external", ViewData{
		Priority: 20,
		Networks: []string{"198.51.100.0/24"},
	})
	mustCommitNav(t, s,
		viewRR("tenant-a.example.", "internal", "int-app", dns.TypeA, "192.168.10.1"),
		viewRR("tenant-a.example.", "internal", "shared", dns.TypeTXT, `"from-view-own"`),
		viewRRWithMeta("tenant-a.example.", "internal", "int-off", dns.TypeA, RRsetMeta{Disabled: true}, "192.168.10.99"),
		viewRR("tenant-a.example.", "external", "ext-app", dns.TypeA, "198.51.100.1"),
	)

	// Add $GENERATE on @default AND a separate $GENERATE on view "internal".
	if _, _, err := s.CreateGenerateRule(t.Context(), name("tenant-a.example."), "", GenerateRule{
		ID: "def-gen", Mode: dns.GenerateModeRange, Start: 1, Stop: 10, Step: 1,
		LHS: "defgen-$", TTL: 300, Type: "A", RHS: "10.88.0.$",
	}, GenerateWriteMeta{Author: "admin", Source: SourceAPI}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CreateGenerateRule(t.Context(), name("tenant-a.example."), "internal", GenerateRule{
		ID: "int-gen", Mode: dns.GenerateModeRange, Start: 1, Stop: 10, Step: 1,
		LHS: "intgen-$", TTL: 300, Type: "A", RHS: "192.168.88.$",
	}, GenerateWriteMeta{Author: "admin", Source: SourceAPI}); err != nil {
		t.Fatal(err)
	}

	// Explicit-view caller with @default == none (DefaultViewReadable: false).
	isolatedScope := []SearchZoneScope{
		{Zone: name("tenant-a.example."), View: "internal", DefaultViewReadable: false},
	}

	// Must NEVER leak @default own, @default group, @default SOA/NS, external view, or tenant-b!
	for _, forbidden := range []string{
		"secret-default", "defonly", "ext-app", "b-secret", "tenant-b.example",
		"default-own", "from-def-grp", "leaked-def-merge", "defgen-5.tenant-a.example",
	} {
		res, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
			Query:           forbidden,
			Scope:           SearchScopeBoth,
			IncludeDisabled: true,
			Zones:           isolatedScope,
		})
		if err != nil {
			t.Fatalf("forbidden(%q): %v", forbidden, err)
		}
		if res.TotalCount != 0 {
			t.Fatalf("views_mode explicit LEAK for %q: %+v", forbidden, res.Items)
		}
	}

	// Scanning everything in isolated view returns ONLY internal own + view-grp records (never SOA/NS).
	resAll, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:           "tenant-a.example",
		Scope:           SearchScopeBoth,
		IncludeDisabled: true,
		Zones:           isolatedScope,
	})
	if err != nil {
		t.Fatalf("isolated scan: %v", err)
	}
	gotNames := make([]string, 0, len(resAll.Items))
	for _, it := range resAll.Items {
		if it.View != "internal" {
			t.Fatalf("unexpected view %q in isolated result: %+v", it.View, it)
		}
		if it.Type == dns.TypeSOA || it.Type == dns.TypeNS {
			t.Fatalf("leaked default-view apex record in isolated view: %+v", it)
		}
		for _, r := range it.Records {
			if strings.Contains(r, "from-def-grp") || strings.Contains(r, "leaked-def-merge") {
				t.Fatalf("leaked default-view merged record into isolated view: %+v", it)
			}
		}
		for _, mf := range it.MergedFrom {
			if mf == "def-grp" {
				t.Fatalf("leaked def-grp in MergedFrom: %+v", it)
			}
		}
		gotNames = append(gotNames, it.RelativeName)
	}
	slices.Sort(gotNames)
	wantNames := []string{"int-app", "int-off", "shared", "vghost", "viewgrp"}
	if !slices.Equal(gotNames, wantNames) {
		t.Fatalf("isolated view names = %v, want %v", gotNames, wantNames)
	}

	// View's own $GENERATE rule works in isolated view!
	resIntGen, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query: "intgen-7.tenant-a.example",
		Zones: isolatedScope,
	})
	if err != nil || len(resIntGen.Items) != 1 || resIntGen.Items[0].Origin != SearchOriginGenerate ||
		resIntGen.Items[0].View != "internal" || !slices.Equal(resIntGen.Items[0].Records, []string{"192.168.88.7"}) {
		t.Fatalf("isolated view $GENERATE = %+v, %v", resIntGen.Items, err)
	}

	// Duplicate conflicting scopes in req.Zones must fail closed (DefaultViewReadable: false).
	resDup, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query: "secret-default",
		Zones: []SearchZoneScope{
			{Zone: name("tenant-a.example."), View: "internal", DefaultViewReadable: true},
			{Zone: name("tenant-a.example."), View: "internal", DefaultViewReadable: false},
		},
	})
	if err != nil || resDup.TotalCount != 0 {
		t.Fatalf("conflicting duplicate scope did not fail closed: %+v, %v", resDup.Items, err)
	}

	// Caller WITH DefaultViewReadable: true sees inherited @default records and def-grp.
	resReadable, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query: "secret-default.tenant-a.example",
		Zones: []SearchZoneScope{{Zone: name("tenant-a.example."), View: "internal", DefaultViewReadable: true}},
	})
	if err != nil || len(resReadable.Items) != 1 || resReadable.Items[0].View != "internal" {
		t.Fatalf("DefaultViewReadable=true lookup = %+v, %v", resReadable.Items, err)
	}
}

func TestSearchRecordsGenerateO1PrecedenceSuppressAndD0067Redaction(t *testing.T) {
	s, err := Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	mustCommitNav(t, s, newZone("2.0.192.in-addr.arpa.")...)
	mustCommitNav(t, s, newZone("clients.example.",
		rr("clients.example.", "host-42", dns.TypeA, "203.0.113.42"),   // explicit override of paired A
		rr("clients.example.", "host-60", dns.TypeTXT, `"annotation"`), // coexists under rrtype, blocks under owner
	)...)
	mustCommitNav(t, s, newZone("1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.")...)
	mustCommitNav(t, s, newZone("v6.example.")...)

	// Linked reverse PTR <-> forward A rule (suppress_paired_override: true).
	revView, _, err := s.CreateGenerateRule(t.Context(), name("2.0.192.in-addr.arpa."), "", GenerateRule{
		ID:                     "rev-linked-uuid-001",
		Priority:               10,
		Mode:                   dns.GenerateModeRange,
		Start:                  1,
		Stop:                   254,
		Step:                   1,
		LHS:                    "$",
		TTL:                    3600,
		Type:                   "PTR",
		RHS:                    "host-$.clients.example.",
		LinkedPair:             true,
		LinkedZone:             "clients.example.",
		SuppressPairedOverride: BoolPtr(true),
		OverrideMode:           dns.GenerateOverrideRRType,
	}, GenerateWriteMeta{Author: "admin", Source: SourceAPI})
	if err != nil {
		t.Fatalf("CreateGenerateRule rev: %v", err)
	}

	// Own non-paired forward A rule on clients.example.
	if _, _, err := s.CreateGenerateRule(t.Context(), name("clients.example."), "", GenerateRule{
		ID:           "fwd-own-001",
		Priority:     5,
		Mode:         dns.GenerateModeRange,
		Start:        1,
		Stop:         50,
		Step:         1,
		LHS:          "srv-$",
		TTL:          300,
		Type:         "A",
		RHS:          "198.51.100.$",
		OverrideMode: dns.GenerateOverrideOwner,
	}, GenerateWriteMeta{Author: "admin", Source: SourceAPI}); err != nil {
		t.Fatalf("CreateGenerateRule fwd own: %v", err)
	}

	// Linked IPv6 CIDR PTR <-> AAAA rule.
	if _, _, err := s.CreateGenerateRule(t.Context(), name("1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."), "", GenerateRule{
		ID:                     "v6-cidr-uuid-001",
		Mode:                   dns.GenerateModeCIDR,
		CIDR:                   "2001:db8:1::/64",
		TTL:                    600,
		Type:                   "PTR",
		Template:               "v6-{ip-hex}.v6.example.",
		LinkedPair:             true,
		LinkedZone:             "v6.example.",
		SuppressPairedOverride: BoolPtr(true),
	}, GenerateWriteMeta{Author: "admin", Source: SourceAPI}); err != nil {
		t.Fatalf("CreateGenerateRule v6 CIDR: %v", err)
	}

	// Create explicit PTR override at IP 192.0.2.50 pointing to a DIFFERENT host.
	mustCommitNav(t, s, rr("2.0.192.in-addr.arpa.", "50", dns.TypePTR, "mail.custom.example."))
	// Create explicit TXT at srv-10 (owned by override_mode: "owner" rule!).
	mustCommitNav(t, s, rr("clients.example.", "srv-10", dns.TypeTXT, `"blocks-owner"`))

	allScopes := []SearchZoneScope{
		{Zone: name("2.0.192.in-addr.arpa."), DefaultViewReadable: true},
		{Zone: name("clients.example."), DefaultViewReadable: true},
		{Zone: name("1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."), DefaultViewReadable: true},
		{Zone: name("v6.example."), DefaultViewReadable: true},
	}

	// 1. Concrete FQDN -> synthetic forward A (paired) + reverse PTR (own).
	resFwd, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query: "host-10.clients.example",
		Zones: allScopes,
	})
	if err != nil || len(resFwd.Items) != 1 {
		t.Fatalf("host-10 lookup: %+v, %v", resFwd.Items, err)
	}
	if resFwd.Items[0].Origin != SearchOriginGenerate || !resFwd.Items[0].InheritedPair ||
		resFwd.Items[0].GenerateRuleID != revView.Rule.ID || !slices.Equal(resFwd.Items[0].Records, []string{"192.0.2.10"}) {
		t.Fatalf("host-10 synthetic = %+v", resFwd.Items[0])
	}

	resRev, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:     "10.2.0.192.in-addr.arpa.",
		MatchMode: SearchMatchExact,
		Zones:     allScopes,
	})
	if err != nil || len(resRev.Items) != 1 || resRev.Items[0].Origin != SearchOriginGenerate ||
		resRev.Items[0].InheritedPair || !slices.Equal(resRev.Items[0].Records, []string{"host-10.clients.example."}) {
		t.Fatalf("10.2.0.192.in-addr.arpa. lookup = %+v, %v", resRev.Items, err)
	}

	// 2. Concrete IPv4 lookup in scope=value finds BOTH paired forward A and own forward A in O(1)!
	resIPPaired, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query: "192.0.2.10",
		Scope: SearchScopeValue,
		Zones: allScopes,
	})
	if err != nil || len(resIPPaired.Items) != 1 || !resIPPaired.Items[0].FQDN.Equal(name("host-10.clients.example.")) ||
		resIPPaired.Items[0].Origin != SearchOriginGenerate {
		t.Fatalf("IPv4 paired lookup = %+v, %v", resIPPaired.Items, err)
	}

	resIPOwn, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query: "198.51.100.15",
		Scope: SearchScopeBoth,
		Zones: allScopes,
	})
	if err != nil || len(resIPOwn.Items) != 1 || !resIPOwn.Items[0].FQDN.Equal(name("srv-15.clients.example.")) ||
		resIPOwn.Items[0].Origin != SearchOriginGenerate || resIPOwn.Items[0].GenerateRuleID != "fwd-own-001" {
		t.Fatalf("IPv4 own forward lookup = %+v, %v", resIPOwn.Items, err)
	}

	// 3. Concrete IPv6 lookup (uncompressed) in scope=value finds IPv6 CIDR paired AAAA in O(1)!
	resIPv6, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query: "2001:0db8:0001::000a",
		Scope: SearchScopeValue,
		Zones: allScopes,
	})
	if err != nil || len(resIPv6.Items) != 1 || resIPv6.Items[0].Type != dns.TypeAAAA ||
		resIPv6.Items[0].Origin != SearchOriginGenerate || !slices.Equal(resIPv6.Items[0].Records, []string{"2001:db8:1::a"}) {
		t.Fatalf("IPv6 CIDR lookup = %+v, %v", resIPv6.Items, err)
	}

	// 4. Explicit override precedence: NO duplication!
	resOv42, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query: "host-42.clients.example",
		Zones: allScopes,
	})
	if err != nil || len(resOv42.Items) != 1 || resOv42.Items[0].Origin != SearchOriginDirect ||
		!slices.Equal(resOv42.Items[0].Records, []string{"203.0.113.42"}) {
		t.Fatalf("host-42 override = %+v, want single explicit direct record", resOv42.Items)
	}
	// Searching 192.0.2.42 must NOT return host-42 because host-42 has explicit A override!
	resIP42, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query: "192.0.2.42",
		Scope: SearchScopeValue,
		Zones: allScopes,
	})
	if err != nil || len(resIP42.Items) != 0 {
		t.Fatalf("192.0.2.42 should be overridden, got %+v", resIP42.Items)
	}
	// Reverse 42.2.0.192.in-addr.arpa. is ALSO suppressed by paired forward override (host-42 A 203.0.113.42)!
	resRev42, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query: "42.2.0.192.in-addr.arpa",
		Zones: allScopes,
	})
	if err != nil || len(resRev42.Items) != 0 {
		t.Fatalf("42.2.0.192.in-addr.arpa should be suppressed by paired forward override, got %+v", resRev42.Items)
	}

	// 5. suppress_paired_override: explicit PTR at 50 suppresses paired forward host-50 (both name and IP!).
	resRev50, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query: "50.2.0.192.in-addr.arpa",
		Zones: allScopes,
	})
	if err != nil || len(resRev50.Items) != 1 || resRev50.Items[0].Origin != SearchOriginDirect ||
		!slices.Equal(resRev50.Items[0].Records, []string{"mail.custom.example."}) {
		t.Fatalf("50 reverse override = %+v", resRev50.Items)
	}
	for _, q := range []string{"host-50.clients.example", "192.0.2.50"} {
		res50, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
			Query: q,
			Scope: SearchScopeBoth,
			Zones: allScopes,
		})
		if err != nil || len(res50.Items) != 0 {
			t.Fatalf("suppress_paired_override=true failed for %q: %+v, %v", q, res50.Items, err)
		}
	}

	// 6. override_mode: "rrtype" allows TXT to coexist with $GENERATE A at host-60;
	// override_mode: "owner" blocks $GENERATE A at srv-10 when explicit TXT exists.
	res60, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query: "host-60.clients.example",
		Zones: allScopes,
	})
	if err != nil || len(res60.Items) != 2 {
		t.Fatalf("host-60 (rrtype mode) got %+v, want explicit TXT + synthetic A", res60.Items)
	}
	resSrv10, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query: "srv-10.clients.example",
		Zones: allScopes,
	})
	if err != nil || len(resSrv10.Items) != 1 || resSrv10.Items[0].Type != dns.TypeTXT {
		t.Fatalf("srv-10 (owner mode) got %+v, want ONLY explicit TXT", resSrv10.Items)
	}

	// 7. D-0067 redaction: cross-tenant caller who can see clients.example. but NOT 2.0.192.in-addr.arpa.
	// must receive an opaque "paired-<12hex>" GenerateRuleID (NEVER the foreign UUID!).
	resRedacted, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:          "host-10.clients.example",
		Source:         SearchSourceGenerate,
		Zones:          []SearchZoneScope{{Zone: name("clients.example."), DefaultViewReadable: true}},
		CanSeeZoneView: func(z dns.Name, _ string) bool { return z.Equal(name("clients.example.")) },
	})
	if err != nil || len(resRedacted.Items) != 1 {
		t.Fatalf("D-0067 redacted lookup = %+v, %v", resRedacted.Items, err)
	}
	gotID := resRedacted.Items[0].GenerateRuleID
	wantOpaque := opaqueInheritedGenerateRuleID(name("clients.example."), "", name("2.0.192.in-addr.arpa."), "", revView.Rule.ID)
	if !strings.HasPrefix(gotID, "paired-") || gotID == revView.Rule.ID || gotID != wantOpaque {
		t.Fatalf("D-0067 redaction got %q, want %q (never %q)", gotID, wantOpaque, revView.Rule.ID)
	}
	// Also test fail-closed redaction when CanSeeZoneView is nil and source zone is not in req.Zones.
	resRedactedNil, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query: "192.0.2.10",
		Scope: SearchScopeValue,
		Zones: []SearchZoneScope{{Zone: name("clients.example."), DefaultViewReadable: true}},
	})
	if err != nil || len(resRedactedNil.Items) != 1 || resRedactedNil.Items[0].GenerateRuleID != wantOpaque {
		t.Fatalf("D-0067 fail-closed nil CanSeeZoneView got %+v, want %q", resRedactedNil.Items, wantOpaque)
	}

	// 8. Disable suppress_paired_override -> host-50 and 192.0.2.50 resume synthesizing!
	updRule := revView.Rule
	updRule.SuppressPairedOverride = BoolPtr(false)
	if _, _, err := s.UpdateGenerateRule(t.Context(), name("2.0.192.in-addr.arpa."), "", updRule.ID, updRule, revView.Version, GenerateWriteMeta{
		Author: "admin", Source: SourceAPI,
	}); err != nil {
		t.Fatalf("UpdateGenerateRule: %v", err)
	}
	res50After, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query: "host-50.clients.example",
		Zones: allScopes,
	})
	if err != nil || len(res50After.Items) != 1 || res50After.Items[0].Origin != SearchOriginGenerate {
		t.Fatalf("suppress_paired_override=false got %+v, %v", res50After.Items, err)
	}
}

func TestSearchRecordsTruncationAndContextCancel(t *testing.T) {
	s, err := Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	// Zone aaa.example. has 30 records matching "target.zzz" as substring; zzz.example. has exact "target.zzz.example.".
	aaaItems := newZone("aaa.example.")
	for i := range 30 {
		aaaItems = append(aaaItems, rr("aaa.example.", fmt.Sprintf("sub%02d.target.zzz.example", i), dns.TypeA, "192.0.2.1"))
	}
	mustCommitNav(t, s, aaaItems...)
	mustCommitNav(t, s, newZone("zzz.example.",
		rr("zzz.example.", "target", dns.TypeA, "192.0.2.99"),
	)...)

	scopes := []SearchZoneScope{
		{Zone: name("aaa.example."), DefaultViewReadable: true},
		{Zone: name("zzz.example."), DefaultViewReadable: true},
	}

	// Truncation preserves exact FQDN match at index 0 in auto mode!
	res, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:      "target.zzz.example",
		MaxResults: 5,
		Zones:      scopes,
	})
	if err != nil {
		t.Fatalf("truncated search: %v", err)
	}
	if !res.Truncated || res.TotalCount != 5 || len(res.Items) != 5 {
		t.Fatalf("truncation metadata: truncated=%v total=%d len=%d", res.Truncated, res.TotalCount, len(res.Items))
	}
	if !res.Items[0].ExactMatch || !res.Items[0].FQDN.Equal(name("target.zzz.example.")) {
		t.Fatalf("exact match not surfaced to top under truncation: first=%+v", res.Items[0])
	}

	// Canceled context returns context.Canceled.
	cancelCtx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.SearchRecords(cancelCtx, SearchRecordsRequest{Query: "target", Zones: scopes}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ctx err=%v, want context.Canceled", err)
	}

	// Closed store returns ErrClosed.
	s2, err := Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := s2.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s2.SearchRecords(t.Context(), SearchRecordsRequest{Query: "a", Zones: scopes}); !errors.Is(err, ErrClosed) {
		t.Fatalf("closed store SearchRecords err=%v, want ErrClosed", err)
	}
	if _, err := s2.ZoneTreeBranch(t.Context(), ZoneTreeRequest{Zone: name("aaa.example.")}); !errors.Is(err, ErrClosed) {
		t.Fatalf("closed store ZoneTreeBranch err=%v, want ErrClosed", err)
	}
}

func TestZoneTreeBranchHierarchyPaginationAndIsolation(t *testing.T) {
	s, err := Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	createTestGroup(t, s, "std-site", RecordGroupData{}, []GroupRRsetEdit{
		{Owner: "www", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.10"}},
		{Owner: "cdn", Type: dns.TypeCNAME, TTL: 300, Records: []string{"edge.example.net."}},
		{Owner: "grp.prod.k8s", Type: dns.TypeA, TTL: 300, Records: []string{"10.1.0.5"}},
	})
	createTestGroup(t, s, "def-merge-grp", RecordGroupData{}, []GroupRRsetEdit{
		{Owner: "view-rec", Type: dns.TypeTXT, TTL: 300, Records: []string{`"def-leak"`}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
	})
	createTestGroup(t, s, "view-grp", RecordGroupData{}, []GroupRRsetEdit{
		{Owner: "vg.sub", Type: dns.TypeA, TTL: 300, Records: []string{"192.168.5.5"}},
	})
	createTestGroup(t, s, "dis-grp", RecordGroupData{Disabled: true}, []GroupRRsetEdit{
		{Owner: "x", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.99"}},
	})

	items := newZone("example.com.",
		rr("example.com.", "@", dns.TypeTXT, `"t1"`, `"t2"`, `"t3"`, `"t4"`, `"t5"`),
		rr("example.com.", "www", dns.TypeA, "203.0.113.1"), // overrides std-site www A
		rr("example.com.", "app.prod.k8s", dns.TypeA, "10.0.0.1"),
		rr("example.com.", "app.prod.k8s", dns.TypeAAAA, "2001:db8::1"),
		rr("example.com.", "db.prod.k8s", dns.TypeA, "10.0.0.2"),
		rr("example.com.", "prod.k8s", dns.TypeTXT, `"prod-env"`),
		rr("example.com.", "web.staging.k8s", dns.TypeA, "10.0.1.1"),
		rr("example.com.", `esc\.lbl`, dns.TypeA, "10.0.2.1"),
		rrWithMeta("example.com.", "off-host", dns.TypeA, RRsetMeta{Disabled: true}, "10.0.9.9"),
	)
	for i := range 25 {
		items = append(items, rr("example.com.", fmt.Sprintf("h%02d.bulk", i), dns.TypeA, fmt.Sprintf("10.20.0.%d", i+1)))
	}
	items[0].Value = Value{Data: EncodeZoneData(ZoneData{
		RecordGroups: []string{"std-site", "def-merge-grp", "dis-grp"},
	})}
	mustCommitNav(t, s, items...)

	if _, _, err := s.CreateGenerateRule(t.Context(), name("example.com."), "", GenerateRule{
		ID: "tree-gen-1", Mode: dns.GenerateModeRange, Start: 1, Stop: 10, Step: 1,
		LHS: "dyn-$", TTL: 300, Type: "A", RHS: "10.30.0.$",
	}, GenerateWriteMeta{Author: "admin", Source: SourceAPI}); err != nil {
		t.Fatal(err)
	}

	// Named view with own record + view-grp.
	createTestView(t, s, "example.com.", "internal", ViewData{
		Priority:     10,
		Networks:     []string{"192.168.0.0/16"},
		RecordGroups: []string{"view-grp"},
	})
	mustCommitNav(t, s,
		viewRR("example.com.", "internal", "view-rec", dns.TypeTXT, `"view-only"`),
		viewRRWithMeta("example.com.", "internal", "view-off", dns.TypeA, RRsetMeta{Disabled: true}, "192.168.5.9"),
	)

	// 1. Root expansion (Prefix: "", Depth: 1, IncludeInherited: true, IncludeDisabled: true).
	rootRes, err := s.ZoneTreeBranch(t.Context(), ZoneTreeRequest{
		Zone:                name("example.com."),
		DefaultViewReadable: true,
		Depth:               1,
		IncludeInherited:    true,
		IncludeDisabled:     true,
		Limit:               100,
	})
	if err != nil {
		t.Fatalf("ZoneTreeBranch root: %v", err)
	}
	if rootRes.GenerateRuleCount != 1 {
		t.Fatalf("GenerateRuleCount=%d, want 1", rootRes.GenerateRuleCount)
	}
	if !slices.Equal(rootRes.LinkedGroups, []string{"std-site", "def-merge-grp", "dis-grp"}) {
		t.Fatalf("LinkedGroups=%v", rootRes.LinkedGroups)
	}
	// First child MUST be apex "@".
	if len(rootRes.Children) == 0 || rootRes.Children[0].Label != "@" || rootRes.Children[0].RelativeName != "@" {
		t.Fatalf("first root child = %+v, want @", rootRes.Children)
	}
	// Verify apex TXT Preview capped at MaxTreeRecordPreview (3) with RecordCount == 5.
	foundApexTXT := false
	for _, r := range rootRes.Children[0].Records {
		if r.Type == dns.TypeTXT {
			foundApexTXT = true
			if r.RecordCount != 5 || len(r.Preview) != MaxTreeRecordPreview {
				t.Fatalf("apex TXT summary = %+v, want count=5 preview=3", r)
			}
		}
	}
	if !foundApexTXT {
		t.Fatalf("missing apex TXT in @ node: %+v", rootRes.Children[0].Records)
	}

	byLabel := map[string]ZoneTreeNode{}
	for _, ch := range rootRes.Children {
		byLabel[ch.Label] = ch
	}
	// Check k8s branch counts: app.prod.k8s (2 own) + db.prod.k8s (1 own) + prod.k8s (1 own) + grp.prod.k8s (1 group) + web.staging.k8s (1 own) = 6 total (5 own, 1 group), 2 direct children (prod, staging).
	k8s := byLabel["k8s"]
	if !k8s.HasChildren || k8s.ChildCount != 2 || k8s.RRsetCount != 6 || k8s.OwnRRsetCount != 5 || k8s.GroupRRsetCount != 1 {
		t.Fatalf("k8s node = %+v, want children=2 rrsets=6 own=5 group=1", k8s)
	}
	// Check www override + cdn inherited + off-host disabled + esc\.lbl single escaped label.
	if www := byLabel["www"]; len(www.Records) != 1 || www.Records[0].Origin != SearchOriginDirect || !www.Records[0].Overridden {
		t.Fatalf("www node = %+v, want direct overridden=true", www)
	}
	if cdn := byLabel["cdn"]; len(cdn.Records) != 1 || cdn.Records[0].Origin != SearchOriginGroup || cdn.Records[0].SourceGroup != "std-site" {
		t.Fatalf("cdn node = %+v, want group std-site", cdn)
	}
	if off := byLabel["off-host"]; len(off.Records) != 1 || !off.Records[0].Disabled || off.Records[0].TTL != 300 {
		t.Fatalf("off-host node = %+v, want hydrated disabled record", off)
	}
	if esc := byLabel[`esc\.lbl`]; esc.RelativeName != `esc\.lbl` || esc.HasChildren {
		t.Fatalf("escaped label node = %+v, want single leaf label", esc)
	}

	// 2. Drill down right-to-left: k8s -> prod.k8s -> app.prod.k8s, and Depth: 2 on k8s.
	k8sDepth2, err := s.ZoneTreeBranch(t.Context(), ZoneTreeRequest{
		Zone:                name("example.com."),
		Prefix:              "k8s",
		Depth:               2,
		DefaultViewReadable: true,
		IncludeInherited:    true,
		IncludeDisabled:     true,
	})
	if err != nil {
		t.Fatalf("ZoneTreeBranch k8s depth 2: %v", err)
	}
	if k8sDepth2.TotalChildren != 2 || k8sDepth2.Children[0].RelativeName != "prod.k8s" ||
		len(k8sDepth2.Children[0].Children) != 3 {
		t.Fatalf("k8s depth 2 = %+v", k8sDepth2)
	}
	// prod.k8s carries its own TXT record AND 3 children (app, db, grp).
	if len(k8sDepth2.Children[0].Records) != 1 || k8sDepth2.Children[0].Records[0].Type != dns.TypeTXT {
		t.Fatalf("prod.k8s direct records = %+v", k8sDepth2.Children[0].Records)
	}

	prodRes, err := s.ZoneTreeBranch(t.Context(), ZoneTreeRequest{
		Zone:                name("example.com."),
		Prefix:              "prod.k8s.", // trailing dot accepted and normalized
		Depth:               1,
		DefaultViewReadable: true,
		IncludeInherited:    true,
	})
	if err != nil {
		t.Fatalf("ZoneTreeBranch prod.k8s: %v", err)
	}
	if prodRes.Prefix != "prod.k8s" || prodRes.TotalChildren != 3 || len(prodRes.Records) != 1 {
		t.Fatalf("prod.k8s result = %+v", prodRes)
	}
	if prodRes.Children[0].RelativeName != "app.prod.k8s" || prodRes.Children[0].RRsetCount != 2 ||
		prodRes.Children[2].RelativeName != "grp.prod.k8s" || prodRes.Children[2].GroupRRsetCount != 1 {
		t.Fatalf("prod.k8s children = %+v", prodRes.Children)
	}

	// Prefix "@" returns apex records and 0 children.
	apexOnly, err := s.ZoneTreeBranch(t.Context(), ZoneTreeRequest{
		Zone:                name("example.com."),
		Prefix:              "@",
		DefaultViewReadable: true,
	})
	if err != nil || apexOnly.TotalChildren != 0 || len(apexOnly.Records) < 3 {
		t.Fatalf("Prefix @ = %+v, %v", apexOnly, err)
	}

	// 3. Cursor + Limit pagination across 25 siblings under "bulk".
	var collected []string
	cursor := ""
	pages := 0
	for {
		pg, err := s.ZoneTreeBranch(t.Context(), ZoneTreeRequest{
			Zone:                name("example.com."),
			Prefix:              "bulk",
			Depth:               1,
			DefaultViewReadable: true,
			Limit:               7,
			Cursor:              cursor,
		})
		if err != nil {
			t.Fatalf("bulk page %d: %v", pages, err)
		}
		if pg.TotalChildren != 25 {
			t.Fatalf("bulk TotalChildren=%d, want 25", pg.TotalChildren)
		}
		for _, ch := range pg.Children {
			collected = append(collected, ch.Label)
		}
		pages++
		if pg.NextCursor == "" {
			break
		}
		cursor = pg.NextCursor
		if pages > 10 {
			t.Fatal("pagination loop did not terminate")
		}
	}
	if pages != 4 || len(collected) != 25 || collected[0] != "h00" || collected[24] != "h24" {
		t.Fatalf("pagination pages=%d len=%d items=%v", pages, len(collected), collected)
	}

	// 4. IncludeInherited=false & IncludeDisabled=false hide inherited & disabled nodes.
	noInh, err := s.ZoneTreeBranch(t.Context(), ZoneTreeRequest{
		Zone:                name("example.com."),
		DefaultViewReadable: true,
		IncludeInherited:    false,
		IncludeDisabled:     false,
	})
	if err != nil {
		t.Fatalf("noInh: %v", err)
	}
	for _, ch := range noInh.Children {
		if ch.Label == "cdn" || ch.Label == "off-host" || ch.GroupRRsetCount > 0 {
			t.Fatalf("IncludeInherited=false/IncludeDisabled=false leaked %+v", ch)
		}
	}
	if slices.Contains(noInh.LinkedGroups, "dis-grp") {
		t.Fatalf("IncludeDisabled=false leaked disabled group in LinkedGroups: %v", noInh.LinkedGroups)
	}

	// 5. Strict named-view isolation (DefaultViewReadable: false): NEVER leak @default records/groups/apex!
	isoView, err := s.ZoneTreeBranch(t.Context(), ZoneTreeRequest{
		Zone:                name("example.com."),
		View:                "internal",
		DefaultViewReadable: false,
		Depth:               2,
		IncludeInherited:    true,
		IncludeDisabled:     true,
	})
	if err != nil {
		t.Fatalf("isolated view tree: %v", err)
	}
	if !slices.Equal(isoView.LinkedGroups, []string{"view-grp"}) {
		t.Fatalf("isolated view LinkedGroups=%v, want [view-grp] (no default groups!)", isoView.LinkedGroups)
	}
	isoLabels := make([]string, len(isoView.Children))
	for i, ch := range isoView.Children {
		isoLabels[i] = ch.Label
		if ch.Label == "view-rec" {
			// Verify def-merge-grp's "def-leak" was stripped cleanly!
			if len(ch.Records) != 1 || !slices.Equal(ch.Records[0].Preview, []string{`"view-only"`}) {
				t.Fatalf("isolated view-rec leaked default merge: %+v", ch.Records)
			}
		}
	}
	if !slices.Equal(isoLabels, []string{"sub", "view-off", "view-rec"}) {
		t.Fatalf("isolated view labels=%v, want [sub view-off view-rec]", isoLabels)
	}

	// Same view WITH DefaultViewReadable: true includes @default and def-merge-grp.
	openView, err := s.ZoneTreeBranch(t.Context(), ZoneTreeRequest{
		Zone:                name("example.com."),
		View:                "internal",
		DefaultViewReadable: true,
		IncludeInherited:    true,
		IncludeDisabled:     false,
	})
	if err != nil {
		t.Fatalf("open view tree: %v", err)
	}
	if openView.TotalChildren <= len(isoLabels) || !slices.Contains(openView.LinkedGroups, "std-site") {
		t.Fatalf("DefaultViewReadable=true view tree missing inherited nodes/groups: %+v", openView)
	}

	// Error cases.
	if _, err := s.ZoneTreeBranch(t.Context(), ZoneTreeRequest{}); !errors.Is(err, ErrKind) {
		t.Fatalf("root zone err=%v, want ErrKind", err)
	}
	if _, err := s.ZoneTreeBranch(t.Context(), ZoneTreeRequest{Zone: name("example.com."), View: "INVALID VIEW"}); !errors.Is(err, ErrViewData) {
		t.Fatalf("invalid view err=%v, want ErrViewData", err)
	}
	if _, err := s.ZoneTreeBranch(t.Context(), ZoneTreeRequest{Zone: name("nope.example.")}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown zone err=%v, want ErrNotFound", err)
	}
	if _, err := s.ZoneTreeBranch(t.Context(), ZoneTreeRequest{Zone: name("example.com."), View: "nope"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown view err=%v, want ErrNotFound", err)
	}
	if _, err := s.ZoneTreeBranch(t.Context(), ZoneTreeRequest{Zone: name("example.com."), Prefix: "bad..prefix"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid prefix err=%v, want ErrInvalidInput", err)
	}
	// Cancel context.
	cctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.ZoneTreeBranch(cctx, ZoneTreeRequest{Zone: name("example.com.")}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ctx err=%v, want context.Canceled", err)
	}
}

func setup500Zones50kStore(tb testing.TB) (*Store, []SearchZoneScope) {
	tb.Helper()
	s, err := Open(tb.Context(), tb.TempDir())
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = s.Close() })

	// 500 zones x 100 RRsets each = 50,000 RRsets total.
	const (
		numZones      = 500
		hostsPerZone  = 98 // + SOA + NS = 100 RRsets per zone -> 50,000 RRsets
		zonesPerBatch = 9
	)
	scopes := make([]SearchZoneScope, 0, numZones)

	if raceEnabled {
		// Under -race, pure-Go SQLite is ~30x slower; populate the exact same 500 immutable
		// *dns.Zone trees (50,000 real RRsets) into s.copies directly so -race tests stay fast
		// while still exercising the full 500-zone / 50,000-record SearchRecords engine.
		zones := make(map[Key]*zoneCopy, numZones)
		for z := range numZones {
			zStr := fmt.Sprintf("zone%03d.example.", z)
			zn := name(zStr)
			scopes = append(scopes, SearchZoneScope{Zone: zn, DefaultViewReadable: true})
			sets := make([]dns.RRset, 0, hostsPerZone+2)
			soa, _ := dns.ParseRRset(zn, dns.TypeSOA, 3600, []string{"ns1." + zStr + " hostmaster." + zStr + " 1 7200 900 1209600 300"}, zn)
			ns, _ := dns.ParseRRset(zn, dns.TypeNS, 3600, []string{"ns1." + zStr}, zn)
			sets = append(sets, soa, ns)
			for h := range hostsPerZone {
				var set dns.RRset
				switch h % 4 {
				case 0:
					set, _ = dns.ParseRRset(name(fmt.Sprintf("app-%02d.prod.%s", h, zStr)), dns.TypeA, 300, []string{fmt.Sprintf("192.0.2.%d", (h%250)+1)}, zn)
				case 1:
					set, _ = dns.ParseRRset(name(fmt.Sprintf("db-%02d.staging.%s", h, zStr)), dns.TypeAAAA, 300, []string{fmt.Sprintf("2001:db8:%x::%x", z+1, h+1)}, zn)
				case 2:
					set, _ = dns.ParseRRset(name(fmt.Sprintf("svc-%02d.internal.%s", h, zStr)), dns.TypeCNAME, 300, []string{fmt.Sprintf("lb-%02d.edge.example.", h)}, zn)
				default:
					set, _ = dns.ParseRRset(name(fmt.Sprintf("meta-%02d.ops.%s", h, zStr)), dns.TypeTXT, 300, []string{fmt.Sprintf(`"env=prod zone=%03d id=%02d"`, z, h)}, zn)
				}
				sets = append(sets, set)
			}
			zc := newZoneCopy(zn, sets, 1)
			zc.head.kind = ZoneKindPrimary
			zones[ZoneKey(zn)] = zc
		}
		s.copies.Store(newZoneCopies(zones))
	} else {
		var batch []EditItem
		flush := func() {
			if len(batch) == 0 {
				return
			}
			if _, err := s.Commit(tb.Context(), Edit{Author: "load", Source: SourceAPI, Items: batch}); err != nil {
				tb.Fatalf("commit 50k setup batch: %v", err)
			}
			batch = batch[:0]
		}
		for z := range numZones {
			zStr := fmt.Sprintf("zone%03d.example.", z)
			scopes = append(scopes, SearchZoneScope{Zone: name(zStr), DefaultViewReadable: true})
			zItems := newZone(zStr)
			for h := range hostsPerZone {
				switch h % 4 {
				case 0:
					zItems = append(zItems, rr(zStr, fmt.Sprintf("app-%02d.prod", h), dns.TypeA, fmt.Sprintf("192.0.2.%d", (h%250)+1)))
				case 1:
					zItems = append(zItems, rr(zStr, fmt.Sprintf("db-%02d.staging", h), dns.TypeAAAA, fmt.Sprintf("2001:db8:%x::%x", z+1, h+1)))
				case 2:
					zItems = append(zItems, rr(zStr, fmt.Sprintf("svc-%02d.internal", h), dns.TypeCNAME, fmt.Sprintf("lb-%02d.edge.example.", h)))
				default:
					zItems = append(zItems, rr(zStr, fmt.Sprintf("meta-%02d.ops", h), dns.TypeTXT, fmt.Sprintf(`"env=prod zone=%03d id=%02d"`, z, h)))
				}
			}
			batch = append(batch, zItems...)
			if (z+1)%zonesPerBatch == 0 {
				flush()
			}
		}
		flush()
	}

	// Verify exact 500 zones and 50,000 RRsets in memory.
	copies := s.copies.Load()
	totalSets := 0
	for _, zc := range copies.zones {
		totalSets += zc.zone.NumSets()
	}
	if len(copies.zones) != numZones || totalSets != numZones*(hostsPerZone+2) {
		tb.Fatalf("setup mismatch: zones=%d sets=%d", len(copies.zones), totalSets)
	}
	return s, scopes
}

// TestSearchRecordsPerformance500Zones50kRecords validates RNF-02 of specs/024:
// exact, substring, wildcard, regex (RE2), and value searches across 500 zones / 50,000 records
// complete well within 150 ms with zero SQLite reads.
func TestSearchRecordsPerformance500Zones50kRecords(t *testing.T) {
	s, scopes := setup500Zones50kStore(t)

	cases := []struct {
		name      string
		req       SearchRecordsRequest
		wantCount int
	}{
		{
			name: "exact_fqdn",
			req: SearchRecordsRequest{
				Query:     "app-40.prod.zone250.example",
				MatchMode: SearchMatchExact,
				Zones:     scopes,
			},
			wantCount: 1,
		},
		{
			name: "auto_fqdn",
			req: SearchRecordsRequest{
				Query: "app-40.prod.zone250.example",
				Zones: scopes,
			},
			wantCount: 1,
		},
		{
			name: "substring_name",
			req: SearchRecordsRequest{
				Query:     "prod.zone250",
				MatchMode: SearchMatchSubstring,
				Zones:     scopes,
			},
			wantCount: 25,
		},
		{
			name: "wildcard_name",
			req: SearchRecordsRequest{
				Query:     "app-4?.prod.zone25*.example",
				MatchMode: SearchMatchWildcard,
				Zones:     scopes,
			},
			wantCount: 30, // app-40, app-44, app-48 x zone250..zone259
		},
		{
			name: "regex_re2_name",
			req: SearchRecordsRequest{
				Query:     `^app-4[0-9]\.prod\.zone25[0-9]\.example$`,
				MatchMode: SearchMatchRegex,
				Zones:     scopes,
			},
			wantCount: 30,
		},
		{
			name: "value_ip_ipv4",
			req: SearchRecordsRequest{
				Query:     "192.0.2.41",
				MatchMode: SearchMatchExact,
				Scope:     SearchScopeValue,
				Type:      dns.TypeA,
				Zones:     scopes,
			},
			wantCount: 500,
		},
	}

	// Warm up Go runtime once before timing.
	if _, err := s.SearchRecords(t.Context(), cases[0].req); err != nil {
		t.Fatal(err)
	}

	const budget = 150 * time.Millisecond
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Measure median of 3 runs to filter transient scheduler jitter.
			var durations [3]time.Duration
			var last SearchRecordsResult
			for i := range durations {
				start := time.Now()
				res, err := s.SearchRecords(t.Context(), tc.req)
				durations[i] = time.Since(start)
				if err != nil {
					t.Fatalf("%s: %v", tc.name, err)
				}
				last = res
			}
			slices.Sort(durations[:])
			median := durations[1]
			if last.TotalCount != tc.wantCount {
				t.Fatalf("%s: got %d matches, want %d", tc.name, last.TotalCount, tc.wantCount)
			}
			t.Logf("500 zones / 50k records [%s]: median=%v (runs=%v) matches=%d", tc.name, median, durations, last.TotalCount)
			// Under -race, Go instruments every memory access 4-8x slower; enforce the strict
			// 150 ms production SLA on normal builds and a generous safety ceiling under -race.
			limit := budget
			if raceEnabled {
				limit = 2 * time.Second
			}
			if median > limit {
				t.Fatalf("%s median latency %v exceeded limit %v", tc.name, median, limit)
			}
		})
	}
}

func BenchmarkSearchRecords500Zones50kRecords(b *testing.B) {
	s, scopes := setup500Zones50kStore(b)
	b.Run("exact", func(b *testing.B) {
		req := SearchRecordsRequest{Query: "app-40.prod.zone250.example", MatchMode: SearchMatchExact, Zones: scopes}
		b.ResetTimer()
		for range b.N {
			if res, err := s.SearchRecords(b.Context(), req); err != nil || res.TotalCount != 1 {
				b.Fatalf("exact: %d %v", res.TotalCount, err)
			}
		}
	})
	b.Run("substring", func(b *testing.B) {
		req := SearchRecordsRequest{Query: "prod.zone250", MatchMode: SearchMatchSubstring, Zones: scopes}
		b.ResetTimer()
		for range b.N {
			if res, err := s.SearchRecords(b.Context(), req); err != nil || res.TotalCount != 25 {
				b.Fatalf("substring: %d %v", res.TotalCount, err)
			}
		}
	})
	b.Run("wildcard", func(b *testing.B) {
		req := SearchRecordsRequest{Query: "app-4?.prod.zone25*.example", MatchMode: SearchMatchWildcard, Zones: scopes}
		b.ResetTimer()
		for range b.N {
			if res, err := s.SearchRecords(b.Context(), req); err != nil || res.TotalCount != 30 {
				b.Fatalf("wildcard: %d %v", res.TotalCount, err)
			}
		}
	})
	b.Run("regex_re2", func(b *testing.B) {
		req := SearchRecordsRequest{Query: `^app-4[0-9]\.prod\.zone25[0-9]\.example$`, MatchMode: SearchMatchRegex, Zones: scopes}
		b.ResetTimer()
		for range b.N {
			if res, err := s.SearchRecords(b.Context(), req); err != nil || res.TotalCount != 30 {
				b.Fatalf("regex: %d %v", res.TotalCount, err)
			}
		}
	})
}

func TestSearchRecordsAndTreeAdvancedEdgeCases(t *testing.T) {
	s, err := Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	// 1. All 5 match modes + value scope on Record Group definitions (including UTF-8 values).
	createTestGroup(t, s, "edge-grp", RecordGroupData{}, []GroupRRsetEdit{
		{Owner: "@", Type: dns.TypeTXT, TTL: 300, Records: []string{`"café-utf8"`}},
		{Owner: "api", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.1"}},
		{Owner: "api-v2", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.2"}},
		{Owner: "shadowed", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.3"}},
		{Owner: "blocked-dis", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.4"}},
	})
	createTestGroup(t, s, "edge-merge-def", RecordGroupData{}, []GroupRRsetEdit{
		{Owner: "api", Type: dns.TypeTXT, TTL: 300, Records: []string{`"def-txt"`}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
		{Owner: "vg-only", Type: dns.TypeTXT, TTL: 300, Records: []string{`"from-def-merge"`}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
	})
	createTestGroup(t, s, "edge-view-grp", RecordGroupData{}, []GroupRRsetEdit{
		{Owner: "vg-only", Type: dns.TypeTXT, TTL: 300, Records: []string{`"from-view-grp"`}},
		{Owner: "shadowed", Type: dns.TypeA, TTL: 300, Records: []string{"10.1.1.1"}},
	})
	createTestGroup(t, s, "edge-view-hidden", RecordGroupData{}, []GroupRRsetEdit{
		{Owner: "vg-only", Type: dns.TypeTXT, TTL: 300, Records: []string{`"hidden-view-merge"`}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
	})

	for _, tc := range []struct {
		mode  SearchMatchMode
		scope SearchScope
		query string
		want  int
	}{
		{SearchMatchExact, SearchScopeName, "api", 1},
		{SearchMatchExact, SearchScopeName, "nonexistent", 0},
		{SearchMatchAuto, SearchScopeName, "api", 2}, // api (exact) + api-v2 (substring)
		{SearchMatchSubstring, SearchScopeName, "api", 2},
		{SearchMatchWildcard, SearchScopeName, "api*", 2},
		{SearchMatchRegex, SearchScopeName, `^api(-v[0-9]+)?$`, 2},
		{SearchMatchSubstring, SearchScopeValue, "café", 1},
		{SearchMatchExact, SearchScopeValue, "192.0.2.2", 1},
	} {
		res, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
			Query:                   tc.query,
			MatchMode:               tc.mode,
			Scope:                   tc.scope,
			Source:                  SearchSourceGroup,
			IncludeGroupDefinitions: true,
			Groups:                  []string{"edge-grp"},
		})
		if err != nil || res.TotalCount != tc.want {
			t.Fatalf("group search (%s/%s %q): got %d (%v), want %d", tc.mode, tc.scope, tc.query, res.TotalCount, err, tc.want)
		}
	}

	// 2. Disabled direct RRset with OverrideGroups: true over attached group + named view CNAME conflict + DefaultViewReadable merge.
	mustCommitNav(t, s, newZone("tpl2.example.", rr("tpl2.example.", "tplonly", dns.TypeA, "198.51.100.7"))...)
	zItems := newZone("edge.example.",
		rrWithMeta("edge.example.", "blocked-dis", dns.TypeA, RRsetMeta{Disabled: true, OverrideGroups: true}, "203.0.113.4"),
		rr("edge.example.", "defown", dns.TypeA, "203.0.113.10"),
	)
	zItems[0].Value = Value{Data: EncodeZoneData(ZoneData{
		RecordGroups: []string{"edge-grp", "edge-merge-def"},
		Template:     "tpl2.example.",
	})}
	mustCommitNav(t, s, zItems...)

	createTestView(t, s, "edge.example.", "v1", ViewData{
		Priority:     10,
		Networks:     []string{"10.0.0.0/8"},
		RecordGroups: []string{"edge-view-grp", "edge-view-hidden"},
	})
	mustCommitNav(t, s,
		viewRR("edge.example.", "v1", "shadowed", dns.TypeCNAME, "canon.edge.example."),
		viewRRWithMeta("edge.example.", "v1", "blocked-dis", dns.TypeA, RRsetMeta{Disabled: true, OverrideGroups: true}, "10.0.0.4"),
	)

	// Disabled RRset with OverrideGroups: true shows Overridden: true in both SearchRecords and ZoneTreeBranch!
	resDisOv, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:           "blocked-dis.edge.example",
		IncludeDisabled: true,
		Zones:           []SearchZoneScope{{Zone: name("edge.example."), DefaultViewReadable: true}},
	})
	if err != nil || len(resDisOv.Items) != 1 || !resDisOv.Items[0].Disabled || !resDisOv.Items[0].Overridden {
		t.Fatalf("disabled OverrideGroups search = %+v, %v", resDisOv.Items, err)
	}

	// Named view with DefaultViewReadable: true + CanSeeGroup hiding edge-view-hidden exercises
	// secondaryGroups merge, hasDefOwn, template origin, and invisible merge recomposition.
	hideViewHidden := func(g string) bool { return g != "edge-view-hidden" }
	resV1Open, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:           "edge.example",
		IncludeDisabled: true,
		Zones:           []SearchZoneScope{{Zone: name("edge.example."), View: "v1", DefaultViewReadable: true}},
		CanSeeGroup:     hideViewHidden,
	})
	if err != nil {
		t.Fatalf("v1 open search: %v", err)
	}
	foundVGMerge := false
	foundDefOwn := false
	foundTpl := false
	for _, it := range resV1Open.Items {
		if it.RelativeName == "vg-only" && it.Type == dns.TypeTXT {
			foundVGMerge = true
			if it.Origin != SearchOriginGroup || it.SourceGroup != "edge-view-grp" ||
				!slices.Equal(it.MergedFrom, []string{"edge-merge-def"}) {
				t.Fatalf("v1 vg-only = %+v", it)
			}
			for _, r := range it.Records {
				if strings.Contains(r, "hidden-view-merge") {
					t.Fatalf("leaked hidden view merge group: %+v", it)
				}
			}
		}
		if it.RelativeName == "defown" && it.Origin == SearchOriginDirect {
			foundDefOwn = true
		}
		if it.RelativeName == "tplonly" && it.Origin == SearchOriginTemplate {
			foundTpl = true
		}
	}
	if !foundVGMerge || !foundDefOwn || !foundTpl {
		t.Fatalf("v1 open missing expected entries: vg=%v defown=%v tpl=%v", foundVGMerge, foundDefOwn, foundTpl)
	}

	// Isolated v1 (!DefaultViewReadable) with CanSeeGroup != nil exercises hasViewOwnConflict
	// because view's own CNAME at "shadowed" shadows edge-view-grp's A at "shadowed".
	resV1Iso, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:           "shadowed.edge.example",
		IncludeDisabled: true,
		Zones:           []SearchZoneScope{{Zone: name("edge.example."), View: "v1", DefaultViewReadable: false}},
		CanSeeGroup:     hideViewHidden,
	})
	if err != nil || len(resV1Iso.Items) != 1 || resV1Iso.Items[0].Type != dns.TypeCNAME {
		t.Fatalf("v1 isolated CNAME conflict = %+v, %v", resV1Iso.Items, err)
	}

	// ZoneTreeBranch on v1: isolated, IncludeInherited=false, Depth>max clamping, Limit>max clamping, nested pagination.
	treeIsoV1, err := s.ZoneTreeBranch(t.Context(), ZoneTreeRequest{
		Zone:                name("edge.example."),
		View:                "v1",
		DefaultViewReadable: false,
		Depth:               10,   // clamped to MaxZoneTreeDepth
		Limit:               5000, // clamped to MaxZoneTreeLimit
		IncludeInherited:    true,
		IncludeDisabled:     true,
		CanSeeGroup:         hideViewHidden,
	})
	if err != nil {
		t.Fatalf("treeIsoV1: %v", err)
	}
	if !slices.Equal(treeIsoV1.LinkedGroups, []string{"edge-view-grp"}) {
		t.Fatalf("treeIsoV1 LinkedGroups=%v, want [edge-view-grp]", treeIsoV1.LinkedGroups)
	}

	treeOwnOnlyV1, err := s.ZoneTreeBranch(t.Context(), ZoneTreeRequest{
		Zone:                name("edge.example."),
		View:                "v1",
		DefaultViewReadable: true,
		IncludeInherited:    false,
		IncludeDisabled:     false,
	})
	if err != nil || treeOwnOnlyV1.TotalChildren != 1 || treeOwnOnlyV1.Children[0].Label != "shadowed" {
		t.Fatalf("treeOwnOnlyV1 = %+v, %v", treeOwnOnlyV1, err)
	}

	// Nested pagination: Depth=2 with Limit=2 where child "sub" has 5 children -> NextCursor populated on child node.
	mustCommitNav(t, s, newZone("nested.example.",
		rr("nested.example.", "a1.sub", dns.TypeA, "192.0.2.1"),
		rr("nested.example.", "a2.sub", dns.TypeA, "192.0.2.2"),
		rr("nested.example.", "a3.sub", dns.TypeA, "192.0.2.3"),
		rr("nested.example.", "a4.sub", dns.TypeA, "192.0.2.4"),
		rr("nested.example.", "a5.sub", dns.TypeA, "192.0.2.5"),
	)...)
	nestedTree, err := s.ZoneTreeBranch(t.Context(), ZoneTreeRequest{
		Zone:                name("nested.example."),
		Depth:               2,
		Limit:               2,
		DefaultViewReadable: true,
	})
	if err != nil || len(nestedTree.Children) != 2 || nestedTree.Children[1].Label != "sub" ||
		nestedTree.Children[1].ChildCount != 5 || len(nestedTree.Children[1].Children) != 2 ||
		nestedTree.Children[1].NextCursor != "a2" {
		t.Fatalf("nestedTree pagination = %+v, %v", nestedTree, err)
	}

	// Non-primary (secondary) zone rejects named view in ZoneTreeBranch with ErrNotFound.
	secZone := newZone("sec.example.")
	secZone[0].Value = Value{Data: EncodeZoneData(ZoneData{
		Kind:     ZoneKindSecondary,
		Transfer: &ZoneTransferConfig{Primaries: []PrimaryEndpoint{{Address: "192.0.2.53"}}},
	})}
	mustCommitNav(t, s, secZone[0])
	if _, err := s.ZoneTreeBranch(t.Context(), ZoneTreeRequest{Zone: name("sec.example."), View: "v1"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("secondary zone view err=%v, want ErrNotFound", err)
	}
	// Nonexistent prefix returns empty children cleanly.
	if emptyRes, err := s.ZoneTreeBranch(t.Context(), ZoneTreeRequest{Zone: name("nested.example."), Prefix: "missing"}); err != nil || emptyRes.TotalChildren != 0 {
		t.Fatalf("missing prefix = %+v, %v", emptyRes, err)
	}
}

func TestSearchRecordsGeneratePairedEdgeCasesAndHelpers(t *testing.T) {
	s, err := Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	mustCommitNav(t, s, newZone("1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.")...)
	mustCommitNav(t, s, newZone("v6pair.example.",
		// Explicit AAAA mismatch for ::2 -> suppresses reverse PTR for ::2!
		rr("v6pair.example.", "v6-20010db8000100000000000000000002", dns.TypeAAAA, "2001:db8:99::2"),
		// Explicit AAAA MATCHING ::3 -> does NOT suppress reverse PTR for ::3!
		rr("v6pair.example.", "v6-20010db8000100000000000000000003", dns.TypeAAAA, "2001:db8:1::3"),
		// Explicit CNAME at ::4 -> suppresses reverse PTR for ::4!
		rr("v6pair.example.", "v6-20010db8000100000000000000000004", dns.TypeCNAME, "other.v6pair.example."),
		// Explicit delegation NS at ::5 -> suppresses reverse PTR for ::5!
		rr("v6pair.example.", "v6-20010db8000100000000000000000005", dns.TypeNS, "ns1.deleg.example."),
	)...)

	if _, _, err := s.CreateGenerateRule(t.Context(), name("1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."), "", GenerateRule{
		ID:                     "v6-pair-1",
		Mode:                   dns.GenerateModeCIDR,
		CIDR:                   "2001:db8:1::/64",
		TTL:                    300,
		Type:                   "PTR",
		Template:               "v6-{ip-hex}.v6pair.example.",
		LinkedPair:             true,
		LinkedZone:             "v6pair.example.",
		SuppressPairedOverride: BoolPtr(true),
	}, GenerateWriteMeta{Author: "admin", Source: SourceAPI}); err != nil {
		t.Fatal(err)
	}

	// Overlapping priority rules + truncation preserving $GENERATE exact match.
	mustCommitNav(t, s, newZone("overlap.example.",
		rr("overlap.example.", "z01.hit-5.overlap.example", dns.TypeA, "192.0.2.1"),
		rr("overlap.example.", "z02.hit-5.overlap.example", dns.TypeA, "192.0.2.2"),
		rr("overlap.example.", "z03.hit-5.overlap.example", dns.TypeA, "192.0.2.3"),
	)...)
	if _, _, err := s.CreateGenerateRule(t.Context(), name("overlap.example."), "", GenerateRule{
		ID: "ov-high", Priority: 1, Mode: dns.GenerateModeRange, Start: 1, Stop: 10, Step: 1,
		LHS: "hit-$", TTL: 300, Type: "A", RHS: "198.51.100.$",
	}, GenerateWriteMeta{Author: "admin", Source: SourceAPI}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CreateGenerateRule(t.Context(), name("overlap.example."), "", GenerateRule{
		ID: "ov-low", Priority: 10, Mode: dns.GenerateModeRange, Start: 1, Stop: 10, Step: 1,
		LHS: "hit-$", TTL: 300, Type: "A", RHS: "198.51.100.$",
	}, GenerateWriteMeta{Author: "admin", Source: SourceAPI}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CreateGenerateRule(t.Context(), name("overlap.example."), "", GenerateRule{
		ID: "ov-cname", Priority: 1, Mode: dns.GenerateModeRange, Start: 1, Stop: 5, Step: 1,
		LHS: "alias-$", TTL: 300, Type: "CNAME", RHS: "target.overlap.example.",
	}, GenerateWriteMeta{Author: "admin", Source: SourceAPI}); err != nil {
		t.Fatal(err)
	}

	scopes := []SearchZoneScope{
		{Zone: name("1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."), DefaultViewReadable: true},
		{Zone: name("v6pair.example."), DefaultViewReadable: true},
		{Zone: name("overlap.example."), DefaultViewReadable: true},
	}

	// IPv6 reverse PTR for ::2 (mismatched AAAA), ::4 (CNAME), ::5 (NS delegation) are ALL suppressed!
	for _, hostNib := range []string{"2", "4", "5"} {
		revQ := hostNib + ".0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."
		res, err := s.SearchRecords(t.Context(), SearchRecordsRequest{Query: revQ, Zones: scopes})
		if err != nil || res.TotalCount != 0 {
			t.Fatalf("IPv6 paired suppress for ::%s got %+v, %v", hostNib, res.Items, err)
		}
	}
	// IPv6 reverse PTR for ::3 (MATCHING explicit AAAA 2001:db8:1::3) is NOT suppressed!
	rev3 := "3.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."
	res3, err := s.SearchRecords(t.Context(), SearchRecordsRequest{Query: rev3, Zones: scopes})
	if err != nil || res3.TotalCount != 1 || res3.Items[0].Origin != SearchOriginGenerate {
		t.Fatalf("IPv6 matching AAAA ::3 should NOT suppress PTR: %+v, %v", res3.Items, err)
	}

	// Overlapping rules: priority 1 wins with NO duplicate (both FQDN and IP lookup).
	resOv, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query: "198.51.100.5",
		Scope: SearchScopeValue,
		Zones: scopes,
	})
	if err != nil || resOv.TotalCount != 1 || resOv.Items[0].GenerateRuleID != "ov-high" {
		t.Fatalf("overlapping $GENERATE IP lookup = %+v, %v", resOv.Items, err)
	}

	// Truncated auto search still surfaces $GENERATE exact match at index 0!
	resTruncGen, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:      "hit-5.overlap.example",
		MaxResults: 2,
		Zones:      scopes,
	})
	if err != nil || !resTruncGen.Truncated || len(resTruncGen.Items) != 2 ||
		resTruncGen.Items[0].Origin != SearchOriginGenerate || !resTruncGen.Items[0].ExactMatch {
		t.Fatalf("truncated $GENERATE exact preservation = %+v, %v", resTruncGen, err)
	}

	// Synthetic CNAME works cleanly.
	resCNAME, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query: "alias-2.overlap.example",
		Zones: scopes,
	})
	if err != nil || resCNAME.TotalCount != 1 || resCNAME.Items[0].Type != dns.TypeCNAME {
		t.Fatalf("synthetic CNAME = %+v, %v", resCNAME.Items, err)
	}

	// Direct helper edge-case checks (RawRRset formatting, root/control escaping, UTF-8 lowering, invalid reverse IPs).
	rawVal := Value{Raw: &RawRRset{TTL: 120, Data: [][]byte{{192, 0, 2, 1}, {192, 0, 2, 2}}}}
	recs, cnt := formatValueRecords(dns.TypeA, rawVal, 1)
	if cnt != 2 || len(recs) != 1 || recs[0] != "192.0.2.1" || valueTTL(rawVal) != 120 {
		t.Fatalf("formatValueRecords raw = (%v, %d, ttl=%d)", recs, cnt, valueTTL(rawVal))
	}
	if emptyRecs, emptyCnt := formatValueRecords(dns.TypeA, Value{}, 0); emptyCnt != 0 || emptyRecs != nil || valueTTL(Value{}) != 0 {
		t.Fatalf("formatValueRecords empty = (%v, %d)", emptyRecs, emptyCnt)
	}
	if got := string(appendLowerNameText(nil, []byte{0})); got != "." {
		t.Fatalf("appendLowerNameText(root) = %q", got)
	}
	if got := string(appendLowerNameText(nil, []byte{3, 'A', 0x01, '.', 0})); got != `a\001\..` {
		t.Fatalf("appendLowerNameText(escaped) = %q", got)
	}
	if got := escapeDNSLabel([]byte{'Z', 0x01, '.'}); got != `z\001\.` {
		t.Fatalf("escapeDNSLabel = %q", got)
	}
	var scratch []byte
	if got := string(lowerBytesInto([]byte("CAFÉ"), &scratch)); got != "café" {
		t.Fatalf("lowerBytesInto UTF-8 = %q", got)
	}
	for _, badRev := range []string{"01.2.0.192.in-addr.arpa.", "999.2.0.192.in-addr.arpa.", "x.2.0.192.in-addr.arpa.", "2.0.192.in-addr.arpa.", "z.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.", "short.ip6.arpa."} {
		if _, _, ok := navParseReverseHostIP(name(badRev)); ok {
			t.Fatalf("navParseReverseHostIP(%q) unexpectedly succeeded", badRev)
		}
	}
}

func TestSearchRecordsAndTreeAdditionalCoverage(t *testing.T) {
	s, err := Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	// 1. Zone with inactive CNAME-superseded RRset -> verify ZoneTreeBranch renders Active: false
	// and SearchRecords truncates cleanly during SQLite hydration.
	mustCommitNav(t, s, newZone("clash.example.",
		rr("clash.example.", "node", dns.TypeA, "192.0.2.1"),
		rrWithMeta("clash.example.", "d1", dns.TypeA, RRsetMeta{Disabled: true}, "192.0.2.11"),
		rrWithMeta("clash.example.", "d2", dns.TypeA, RRsetMeta{Disabled: true}, "192.0.2.12"),
	)...)
	zc := s.copies.Load().zones[ZoneKey(name("clash.example."))]
	cnameRR, err := dns.ParseRRset(name("node.clash.example."), dns.TypeCNAME, 300, []string{"dest.clash.example."}, name("clash.example."))
	if err != nil {
		t.Fatal(err)
	}
	pt := time.Now().UTC().Add(time.Second)
	pv := Version{Time: milliseconds(pt), Server: s.ServerID() ^ 1}
	if _, err := s.Apply(t.Context(), Batch{
		BatchInfo: BatchInfo{Origin: pv.Server, Seq: 1, Version: pv, Time: pt, Author: "peer", Source: SourceAPI},
		Changes: []Change{{
			Key:     RRsetKey(name("clash.example."), name("node.clash.example."), dns.TypeCNAME),
			Op:      OpPut,
			Value:   Value{RRset: &cnameRR},
			Created: Creations{Zone: zc.head.created},
		}},
	}); err != nil {
		t.Fatalf("Apply clash CNAME: %v", err)
	}

	treeClash, err := s.ZoneTreeBranch(t.Context(), ZoneTreeRequest{
		Zone:                name("clash.example."),
		DefaultViewReadable: true,
		IncludeDisabled:     true,
		IncludeInherited:    true,
	})
	if err != nil {
		t.Fatalf("ZoneTreeBranch clash: %v", err)
	}
	foundInactiveInTree := false
	for _, ch := range treeClash.Children {
		if ch.Label != "node" {
			continue
		}
		for _, rec := range ch.Records {
			if rec.Type == dns.TypeA && !rec.Active {
				foundInactiveInTree = true
			}
		}
	}
	if !foundInactiveInTree {
		t.Fatalf("expected inactive A record in ZoneTreeBranch for clash.example.: %+v", treeClash.Children)
	}

	// Exact search on disabled record + truncation inside hydrateSearchSQLite.
	resExactDis, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:           "d1.clash.example",
		MatchMode:       SearchMatchExact,
		IncludeDisabled: true,
		Zones:           []SearchZoneScope{{Zone: name("clash.example."), DefaultViewReadable: true}},
	})
	if err != nil || resExactDis.TotalCount != 1 || !resExactDis.Items[0].Disabled {
		t.Fatalf("exact disabled search = %+v, %v", resExactDis, err)
	}
	resTruncDis, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:           "192.0.2.1",
		Scope:           SearchScopeValue,
		IncludeDisabled: true,
		MaxResults:      2,
		Zones:           []SearchZoneScope{{Zone: name("clash.example."), DefaultViewReadable: true}},
	})
	if err != nil || !resTruncDis.Truncated || len(resTruncDis.Items) != 2 {
		t.Fatalf("truncated disabled SQLite search = %+v, %v", resTruncDis, err)
	}

	// 2. Inactive group RRset matched by value + truncated during group SQLite hydration.
	createTestGroup(t, s, "inact-grp", RecordGroupData{}, []GroupRRsetEdit{
		{Owner: "g1", Type: dns.TypeCNAME, TTL: 300, Records: []string{"old-target.example."}},
		{Owner: "g2", Type: dns.TypeCNAME, TTL: 300, Records: []string{"old-target.example."}},
	})
	gCopy := s.copies.Load().groups["inact-grp"]
	gp, _ := EncodeGroupRRsetData(GroupRRsetData{TTL: 300, Records: []string{"192.0.2.66"}})
	gt := time.Now().UTC().Add(2 * time.Second)
	gv := Version{Time: milliseconds(gt), Server: s.ServerID() ^ 2}
	if _, err := s.Apply(t.Context(), Batch{
		BatchInfo: BatchInfo{Origin: gv.Server, Seq: 1, Version: gv, Time: gt, Author: "peer", Source: SourceAPI},
		Changes: []Change{
			{Key: GroupRRsetKey("inact-grp", name("g1."), dns.TypeA), Op: OpPut, Value: Value{Data: gp}, Created: Creations{Group: gCopy.created}},
			{Key: GroupRRsetKey("inact-grp", name("g2."), dns.TypeA), Op: OpPut, Value: Value{Data: gp}, Created: Creations{Group: gCopy.created}},
		},
	}); err != nil {
		t.Fatalf("Apply inactive group RRsets: %v", err)
	}
	resInactGrpVal, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:                   "old-target.example",
		Scope:                   SearchScopeValue,
		Source:                  SearchSourceGroup,
		IncludeGroupDefinitions: true,
		MaxResults:              1,
		Groups:                  []string{"inact-grp"},
	})
	if err != nil || !resInactGrpVal.Truncated || len(resInactGrpVal.Items) != 1 || resInactGrpVal.Items[0].Active {
		t.Fatalf("inactive group value search = %+v, %v", resInactGrpVal, err)
	}

	// 3. Named view with DefaultViewReadable=true over default zone with !def.hasOwnSets + view group
	// (exercises hasDefOwn via def.zone.FindSet) AND exact search + truncation on isolated view.
	createTestGroup(t, s, "only-view-grp", RecordGroupData{}, []GroupRRsetEdit{
		{Owner: "vg", Type: dns.TypeA, TTL: 300, Records: []string{"10.5.5.1"}},
	})
	mustCommitNav(t, s, newZone("plaindef.example.",
		rr("plaindef.example.", "fromdef", dns.TypeA, "198.51.100.1"),
	)...)
	createTestView(t, s, "plaindef.example.", "corp", ViewData{
		Priority:     10,
		Networks:     []string{"10.0.0.0/8"},
		RecordGroups: []string{"only-view-grp"},
	})
	mustCommitNav(t, s,
		viewRR("plaindef.example.", "corp", "a1.exact.plaindef.example", dns.TypeA, "10.5.5.2"),
		viewRR("plaindef.example.", "corp", "a2.exact.plaindef.example", dns.TypeA, "10.5.5.3"),
		viewRR("plaindef.example.", "corp", "exact", dns.TypeA, "10.5.5.4"),
	)

	resPlainOpen, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query: "fromdef.plaindef.example",
		Zones: []SearchZoneScope{{Zone: name("plaindef.example."), View: "corp", DefaultViewReadable: true}},
	})
	if err != nil || resPlainOpen.TotalCount != 1 || resPlainOpen.Items[0].Origin != SearchOriginDirect {
		t.Fatalf("plaindef open view hasDefOwn = %+v, %v", resPlainOpen, err)
	}

	resIsoExact, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:     "exact.plaindef.example",
		MatchMode: SearchMatchExact,
		Zones:     []SearchZoneScope{{Zone: name("plaindef.example."), View: "corp", DefaultViewReadable: false}},
	})
	if err != nil || resIsoExact.TotalCount != 1 || !resIsoExact.Items[0].ExactMatch {
		t.Fatalf("isolated view exact search = %+v, %v", resIsoExact, err)
	}

	resIsoTrunc, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:      "exact.plaindef.example",
		MaxResults: 1,
		Zones:      []SearchZoneScope{{Zone: name("plaindef.example."), View: "corp", DefaultViewReadable: false}},
	})
	if err != nil || !resIsoTrunc.Truncated || len(resIsoTrunc.Items) != 1 || !resIsoTrunc.Items[0].ExactMatch {
		t.Fatalf("isolated view truncated exact preservation = %+v, %v", resIsoTrunc, err)
	}

	// Non-ASCII wildcard on name (exercises reLower == nil path in matchFQDN).
	if res, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:     "*café*",
		MatchMode: SearchMatchWildcard,
		Zones:     []SearchZoneScope{{Zone: name("plaindef.example."), DefaultViewReadable: true}},
	}); err != nil || res.TotalCount != 0 {
		t.Fatalf("non-ASCII name wildcard = %+v, %v", res, err)
	}

	// 4. Paired $GENERATE matching explicit PTR (does NOT suppress forward A) + paired override_mode: "owner" suppression.
	mustCommitNav(t, s, newZone("100.51.198.in-addr.arpa.",
		// Matching explicit PTR -> must NOT suppress forward p-11!
		rr("100.51.198.in-addr.arpa.", "11", dns.TypePTR, "p-11.pairtest.example."),
		// Explicit TXT at 12 -> suppresses paired forward p-12 under override_mode: "owner"!
		rr("100.51.198.in-addr.arpa.", "12", dns.TypeTXT, `"owner-override"`),
	)...)
	mustCommitNav(t, s, newZone("pairtest.example.")...)
	if _, _, err := s.CreateGenerateRule(t.Context(), name("100.51.198.in-addr.arpa."), "", GenerateRule{
		ID:                     "pair-owner-mode",
		Mode:                   dns.GenerateModeRange,
		Start:                  10,
		Stop:                   20,
		Step:                   1,
		LHS:                    "$",
		TTL:                    300,
		Type:                   "PTR",
		RHS:                    "p-$.pairtest.example.",
		LinkedPair:             true,
		LinkedZone:             "pairtest.example.",
		SuppressPairedOverride: BoolPtr(true),
		OverrideMode:           dns.GenerateOverrideRRType,
	}, GenerateWriteMeta{Author: "admin", Source: SourceAPI}); err != nil {
		t.Fatal(err)
	}
	pairScopes := []SearchZoneScope{
		{Zone: name("100.51.198.in-addr.arpa."), DefaultViewReadable: true},
		{Zone: name("pairtest.example."), DefaultViewReadable: true},
	}
	// p-11 matches explicit PTR target -> NOT suppressed!
	resP11, err := s.SearchRecords(t.Context(), SearchRecordsRequest{Query: "p-11.pairtest.example", Zones: pairScopes})
	if err != nil || resP11.TotalCount != 1 || resP11.Items[0].Origin != SearchOriginGenerate {
		t.Fatalf("matching explicit PTR should not suppress paired forward p-11: %+v, %v", resP11, err)
	}
	// Update to override_mode: "owner" -> TXT at reverse 12 now suppresses forward p-12!
	rv, err := s.GetGenerateRule(t.Context(), name("100.51.198.in-addr.arpa."), "", "pair-owner-mode")
	if err != nil {
		t.Fatal(err)
	}
	rv.Rule.OverrideMode = dns.GenerateOverrideOwner
	if _, _, err := s.UpdateGenerateRule(t.Context(), name("100.51.198.in-addr.arpa."), "", rv.Rule.ID, rv.Rule, rv.Version, GenerateWriteMeta{
		Author: "admin", Source: SourceAPI,
	}); err != nil {
		t.Fatal(err)
	}
	resP12, err := s.SearchRecords(t.Context(), SearchRecordsRequest{Query: "p-12.pairtest.example", Zones: pairScopes})
	if err != nil || resP12.TotalCount != 0 {
		t.Fatalf("override_mode=owner TXT on reverse should suppress paired forward p-12: %+v, %v", resP12, err)
	}

	// 5. Additional $GENERATE / ZoneTreeBranch / scope guard paths:
	// - Type filter mismatching IP family (IPv4 query with TypeAAAA), missing/disabled zones in scope,
	//   Source=group fast skip on groupless zone, truncation across multiple $GENERATE types at one FQDN,
	//   and non-invertible forward rule skip on concrete IP lookup.
	if _, _, err := s.CreateGenerateRule(t.Context(), name("pairtest.example."), "", GenerateRule{
		ID: "multi-txt", Priority: 1, Mode: dns.GenerateModeRange, Start: 10, Stop: 20, Step: 1,
		LHS: "p-$", TTL: 300, Type: "TXT", RHS: `"meta-$"`,
	}, GenerateWriteMeta{Author: "admin", Source: SourceAPI}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CreateGenerateRule(t.Context(), name("pairtest.example."), "", GenerateRule{
		ID: "non-inv-a", Priority: 20, Mode: dns.GenerateModeRange, Start: 1, Stop: 5, Step: 1,
		LHS: "dup-$", TTL: 300, Type: "A", RHS: "198.51.101.99",
	}, GenerateWriteMeta{Author: "admin", Source: SourceAPI}); err != nil {
		t.Fatal(err)
	}
	if res, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query: "198.51.101.99",
		Scope: SearchScopeValue,
		Type:  dns.TypeAAAA, // mismatched family
		Zones: append(slices.Clone(pairScopes),
			SearchZoneScope{Zone: name("missing.example."), DefaultViewReadable: true},
			SearchZoneScope{Zone: name("pairtest.example."), View: "missingview", DefaultViewReadable: true},
		),
	}); err != nil || res.TotalCount != 0 {
		t.Fatalf("mismatched IP family / missing zone scopes = %+v, %v", res, err)
	}
	if res, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:  "198.51.101.99",
		Scope:  SearchScopeValue,
		Source: SearchSourceGenerate,
		Zones:  pairScopes,
	}); err != nil || res.TotalCount != 0 {
		t.Fatalf("non-invertible forward rule IP search = %+v, %v", res, err)
	}
	// Truncation across 2 $GENERATE types (TXT + paired A) at p-15.pairtest.example.
	if res, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:      "p-15.pairtest.example",
		Source:     SearchSourceGenerate,
		MaxResults: 1,
		Zones:      pairScopes,
	}); err != nil || !res.Truncated || len(res.Items) != 1 {
		t.Fatalf("truncated $GENERATE FQDN = %+v, %v", res, err)
	}
	// Fast skip for Source=group on a zone with zero attached groups.
	if res, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:  "pairtest",
		Source: SearchSourceGroup,
		Zones:  pairScopes,
	}); err != nil || res.TotalCount != 0 {
		t.Fatalf("Source=group on groupless zones = %+v, %v", res, err)
	}
	// ZoneTreeBranch with disabled RRset directly AT Prefix ("d1") and at apex ("@" TXT disabled + group apex MX).
	createTestGroup(t, s, "apex-grp", RecordGroupData{}, []GroupRRsetEdit{
		{Owner: "@", Type: dns.TypeMX, TTL: 300, Records: []string{"10 mail.clash.example."}},
	})
	mustCommitNav(t, s, rrWithMeta("clash.example.", "@", dns.TypeTXT, RRsetMeta{Disabled: true}, `"apex-dis"`))
	mustCommitNav(t, s, EditItem{
		Key:   ZoneKey(name("clash.example.")),
		Base:  s.copies.Load().zones[ZoneKey(name("clash.example."))].head.version,
		Value: Value{Data: EncodeZoneData(ZoneData{RecordGroups: []string{"apex-grp"}})},
	})
	treePrefixDis, err := s.ZoneTreeBranch(t.Context(), ZoneTreeRequest{
		Zone:                name("clash.example."),
		Prefix:              "d1",
		DefaultViewReadable: true,
		IncludeDisabled:     true,
		IncludeInherited:    true,
	})
	if err != nil || len(treePrefixDis.Records) != 1 || !treePrefixDis.Records[0].Disabled {
		t.Fatalf("ZoneTreeBranch disabled at Prefix=d1: %+v, %v", treePrefixDis, err)
	}
	treeApexGrpDis, err := s.ZoneTreeBranch(t.Context(), ZoneTreeRequest{
		Zone:                name("clash.example."),
		DefaultViewReadable: true,
		IncludeDisabled:     true,
		IncludeInherited:    true,
	})
	if err != nil || len(treeApexGrpDis.Children) == 0 || treeApexGrpDis.Children[0].Label != "@" ||
		treeApexGrpDis.Children[0].GroupRRsetCount != 1 {
		t.Fatalf("ZoneTreeBranch apex group + disabled TXT: %+v, %v", treeApexGrpDis.Children, err)
	}
}

func TestNavigationReviewRegressions(t *testing.T) {
	s, err := Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	// --- Regression 1 [Alto]: Named view (DefaultViewReadable: true) inheriting @default own RRset
	// merged with a hidden @default group (CanSeeGroup == false) + visible @default group. ---
	createTestGroup(t, s, "r1-def-vis", RecordGroupData{}, []GroupRRsetEdit{
		{Owner: "defmerge", Type: dns.TypeTXT, TTL: 300, Records: []string{`"from-def-vis"`}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
	})
	createTestGroup(t, s, "r1-def-hid", RecordGroupData{}, []GroupRRsetEdit{
		{Owner: "defmerge", Type: dns.TypeTXT, TTL: 300, Records: []string{`"from-def-hidden"`}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
	})
	createTestGroup(t, s, "r1-view-grp", RecordGroupData{}, []GroupRRsetEdit{
		{Owner: "vonly", Type: dns.TypeA, TTL: 300, Records: []string{"10.1.1.1"}},
	})
	r1Items := newZone("r1.example.",
		rr("r1.example.", "defmerge", dns.TypeTXT, `"from-def-own"`),
	)
	r1Items[0].Value = Value{Data: EncodeZoneData(ZoneData{RecordGroups: []string{"r1-def-vis", "r1-def-hid"}})}
	mustCommitNav(t, s, r1Items...)
	createTestView(t, s, "r1.example.", "vopen", ViewData{
		Priority:     10,
		Networks:     []string{"10.0.0.0/8"},
		RecordGroups: []string{"r1-view-grp"},
	})

	hideR1 := func(g string) bool { return g != "r1-def-hid" }
	resR1, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:       "defmerge.r1.example",
		Scope:       SearchScopeBoth,
		Zones:       []SearchZoneScope{{Zone: name("r1.example."), View: "vopen", DefaultViewReadable: true}},
		CanSeeGroup: hideR1,
	})
	if err != nil || resR1.TotalCount != 1 {
		t.Fatalf("Regression 1 SearchRecords = %+v, %v (must NOT silently lose @default RRset!)", resR1, err)
	}
	r1Item := resR1.Items[0]
	if r1Item.View != "vopen" || r1Item.Origin != SearchOriginDirect || !slices.Equal(r1Item.MergedFrom, []string{"r1-def-vis"}) {
		t.Fatalf("Regression 1 SearchRecords item = %+v", r1Item)
	}
	if !slices.Contains(r1Item.Records, `"from-def-own"`) || !slices.Contains(r1Item.Records, `"from-def-vis"`) ||
		slices.Contains(r1Item.Records, `"from-def-hidden"`) {
		t.Fatalf("Regression 1 SearchRecords records = %v", r1Item.Records)
	}

	treeR1, err := s.ZoneTreeBranch(t.Context(), ZoneTreeRequest{
		Zone:                name("r1.example."),
		View:                "vopen",
		DefaultViewReadable: true,
		IncludeInherited:    true,
		CanSeeGroup:         hideR1,
	})
	if err != nil {
		t.Fatalf("Regression 1 ZoneTreeBranch: %v", err)
	}
	foundR1Node := false
	for _, ch := range treeR1.Children {
		if ch.Label != "defmerge" {
			continue
		}
		foundR1Node = true
		if ch.RRsetCount != 1 || ch.OwnRRsetCount != 1 || len(ch.Records) != 1 ||
			!slices.Equal(ch.Records[0].MergedFrom, []string{"r1-def-vis"}) ||
			!slices.Contains(ch.Records[0].Preview, `"from-def-own"`) ||
			!slices.Contains(ch.Records[0].Preview, `"from-def-vis"`) ||
			slices.Contains(ch.Records[0].Preview, `"from-def-hidden"`) {
			t.Fatalf("Regression 1 ZoneTreeBranch defmerge = %+v", ch)
		}
	}
	if !foundR1Node {
		t.Fatalf("Regression 1 ZoneTreeBranch missing defmerge node: %+v", treeR1.Children)
	}

	// --- Regression 2 [Médio]: No ghost A alongside CNAME in isolated view when two visible groups conflict. ---
	createTestGroup(t, s, "r2-cname", RecordGroupData{}, []GroupRRsetEdit{
		{Owner: "www", Type: dns.TypeCNAME, TTL: 300, Records: []string{"canon.r2.example."}},
	})
	createTestGroup(t, s, "r2-a", RecordGroupData{}, []GroupRRsetEdit{
		{Owner: "www", Type: dns.TypeA, TTL: 300, Records: []string{"10.2.2.2"}},
	})
	createTestGroup(t, s, "r2-hid-cname", RecordGroupData{}, []GroupRRsetEdit{
		{Owner: "resurrect", Type: dns.TypeCNAME, TTL: 300, Records: []string{"ghost.r2.example."}},
	})
	createTestGroup(t, s, "r2-vis-a", RecordGroupData{}, []GroupRRsetEdit{
		{Owner: "resurrect", Type: dns.TypeA, TTL: 300, Records: []string{"10.2.2.9"}},
	})
	mustCommitNav(t, s, newZone("r2.example.")...)
	createTestView(t, s, "r2.example.", "iso", ViewData{
		Priority:     10,
		Networks:     []string{"10.2.0.0/16"},
		RecordGroups: []string{"r2-cname", "r2-a", "r2-hid-cname", "r2-vis-a"},
	})
	hideR2 := func(g string) bool { return g != "r2-hid-cname" }

	resR2, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:       "www.r2.example",
		Zones:       []SearchZoneScope{{Zone: name("r2.example."), View: "iso", DefaultViewReadable: false}},
		CanSeeGroup: hideR2,
	})
	if err != nil || resR2.TotalCount != 1 || resR2.Items[0].Type != dns.TypeCNAME {
		t.Fatalf("Regression 2 SearchRecords ghost A leak: %+v, %v", resR2.Items, err)
	}
	resR2Res, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:       "resurrect.r2.example",
		Zones:       []SearchZoneScope{{Zone: name("r2.example."), View: "iso", DefaultViewReadable: false}},
		CanSeeGroup: hideR2,
	})
	if err != nil || resR2Res.TotalCount != 1 || resR2Res.Items[0].Type != dns.TypeA {
		t.Fatalf("Regression 2 visible A after hidden CNAME: %+v, %v", resR2Res.Items, err)
	}
	treeR2, err := s.ZoneTreeBranch(t.Context(), ZoneTreeRequest{
		Zone:                name("r2.example."),
		View:                "iso",
		DefaultViewReadable: false,
		IncludeInherited:    true,
		CanSeeGroup:         hideR2,
	})
	if err != nil {
		t.Fatalf("Regression 2 ZoneTreeBranch: %v", err)
	}
	for _, ch := range treeR2.Children {
		if ch.Label == "www" {
			if ch.RRsetCount != 1 || len(ch.Records) != 1 || ch.Records[0].Type != dns.TypeCNAME {
				t.Fatalf("Regression 2 ZoneTreeBranch ghost A on www: %+v", ch)
			}
		}
		if ch.Label == "resurrect" {
			if ch.RRsetCount != 1 || len(ch.Records) != 1 || ch.Records[0].Type != dns.TypeA {
				t.Fatalf("Regression 2 ZoneTreeBranch resurrect: %+v", ch)
			}
		}
	}

	// --- Regression 3 [Médio]: collectMissingExactMatches preserves exact disabled, needSQLiteOwn, and group_record under truncation. ---
	createTestGroup(t, s, "r3-hid-merge", RecordGroupData{}, []GroupRRsetEdit{
		{Owner: "cleanmerge", Type: dns.TypeTXT, TTL: 300, Records: []string{`"hid-val"`}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
	})
	createTestGroup(t, s, "r3-grp-def", RecordGroupData{}, []GroupRRsetEdit{
		{Owner: "grpexact", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.60"}},
	})
	r3Noise := newZone("aaa-r3.example.")
	for i := range 8 {
		r3Noise = append(r3Noise,
			rr("aaa-r3.example.", fmt.Sprintf("n%d.exact-dis.zzz-r3.example", i), dns.TypeA, "192.0.2.1"),
			rr("aaa-r3.example.", fmt.Sprintf("n%d.cleanmerge.zzz-r3.example", i), dns.TypeA, "192.0.2.2"),
			rr("aaa-r3.example.", fmt.Sprintf("n%d-grpexact", i), dns.TypeA, "192.0.2.3"),
		)
	}
	mustCommitNav(t, s, r3Noise...)
	r3Target := newZone("zzz-r3.example.",
		rrWithMeta("zzz-r3.example.", "exact-dis", dns.TypeA, RRsetMeta{Disabled: true}, "192.0.2.50"),
		rr("zzz-r3.example.", "cleanmerge", dns.TypeTXT, `"direct-only"`),
	)
	r3Target[0].Value = Value{Data: EncodeZoneData(ZoneData{RecordGroups: []string{"r3-hid-merge"}})}
	mustCommitNav(t, s, r3Target...)
	r3Scopes := []SearchZoneScope{
		{Zone: name("aaa-r3.example."), DefaultViewReadable: true},
		{Zone: name("zzz-r3.example."), DefaultViewReadable: true},
	}

	// Exact disabled record surfaced at index 0 under MaxResults=2.
	resR3Dis, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:           "exact-dis.zzz-r3.example",
		IncludeDisabled: true,
		MaxResults:      2,
		Zones:           r3Scopes,
	})
	if err != nil || !resR3Dis.Truncated || len(resR3Dis.Items) != 2 ||
		!resR3Dis.Items[0].ExactMatch || !resR3Dis.Items[0].Disabled || !resR3Dis.Items[0].FQDN.Equal(name("exact-dis.zzz-r3.example.")) {
		t.Fatalf("Regression 3 exact disabled under truncation = %+v, %v", resR3Dis, err)
	}
	// Exact needSQLiteOwn record surfaced at index 0 under MaxResults=2 without leaking hidden merge group.
	resR3Clean, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:       "cleanmerge.zzz-r3.example",
		MaxResults:  2,
		Zones:       r3Scopes,
		CanSeeGroup: func(g string) bool { return g != "r3-hid-merge" },
	})
	if err != nil || !resR3Clean.Truncated || len(resR3Clean.Items) != 2 ||
		!resR3Clean.Items[0].ExactMatch || !slices.Equal(resR3Clean.Items[0].Records, []string{`"direct-only"`}) {
		t.Fatalf("Regression 3 exact needSQLiteOwn under truncation = %+v, %v", resR3Clean, err)
	}
	// Exact group_record definition surfaced at index 0 under MaxResults=2.
	resR3Grp, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:                   "grpexact",
		IncludeGroupDefinitions: true,
		MaxResults:              2,
		Zones:                   r3Scopes,
		Groups:                  []string{"r3-grp-def"},
	})
	if err != nil || !resR3Grp.Truncated || len(resR3Grp.Items) != 2 ||
		!resR3Grp.Items[0].ExactMatch || resR3Grp.Items[0].Kind != SearchKindGroupRecord || resR3Grp.Items[0].SourceGroup != "r3-grp-def" {
		t.Fatalf("Regression 3 exact group_record under truncation = %+v, %v", resR3Grp, err)
	}

	// Exact inactive superseded record surfaced under MaxResults=2.
	mustCommitNav(t, s, rr("zzz-r3.example.", "exact-inact", dns.TypeA, "192.0.2.51"))
	for i := range 4 {
		mustCommitNav(t, s, rr("aaa-r3.example.", fmt.Sprintf("m%d.exact-inact.zzz-r3.example", i), dns.TypeA, "192.0.2.4"))
	}
	r3Copy := s.copies.Load().zones[ZoneKey(name("zzz-r3.example."))]
	r3InactTime := time.Now().UTC().Add(2 * time.Second)
	r3InactVer := Version{Time: milliseconds(r3InactTime), Server: s.ServerID() ^ 5}
	r3InactCNAME, _ := dns.ParseRRset(name("exact-inact.zzz-r3.example."), dns.TypeCNAME, 300, []string{"t.zzz-r3.example."}, name("zzz-r3.example."))
	if _, err := s.Apply(t.Context(), Batch{
		BatchInfo: BatchInfo{Origin: r3InactVer.Server, Seq: 1, Version: r3InactVer, Time: r3InactTime, Author: "peer", Source: SourceAPI},
		Changes: []Change{{
			Key:     RRsetKey(name("zzz-r3.example."), name("exact-inact.zzz-r3.example."), dns.TypeCNAME),
			Op:      OpPut,
			Value:   Value{RRset: &r3InactCNAME},
			Created: Creations{Zone: r3Copy.head.created},
		}},
	}); err != nil {
		t.Fatalf("Apply r3 inactive: %v", err)
	}
	resR3Inact, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:      "exact-inact.zzz-r3.example",
		Type:       dns.TypeA,
		MaxResults: 2,
		Zones:      r3Scopes,
	})
	if err != nil || !resR3Inact.Truncated || len(resR3Inact.Items) != 2 ||
		!resR3Inact.Items[0].ExactMatch || resR3Inact.Items[0].Active || resR3Inact.Items[0].Type != dns.TypeA {
		t.Fatalf("Regression 3 exact inactive under truncation = %+v, %v", resR3Inact, err)
	}

	// --- Regression 4 [Médio]: ZoneTreeBranch with disabled zc.marked (IncludeDisabled: false) & disabled zone. ---
	mustCommitNav(t, s, newZone("r4.example.",
		rrWithMeta("r4.example.", "leaf.ghostbranch", dns.TypeA, RRsetMeta{Disabled: true}, "192.0.2.40"),
		rrWithMeta("r4.example.", "one.livebranch", dns.TypeA, RRsetMeta{Disabled: true}, "192.0.2.41"),
		rr("r4.example.", "two.livebranch", dns.TypeA, "192.0.2.42"),
	)...)
	r4Copy := s.copies.Load().zones[ZoneKey(name("r4.example."))]
	r4Time := time.Now().UTC().Add(3 * time.Second)
	r4Ver := Version{Time: milliseconds(r4Time), Server: s.ServerID() ^ 3}
	ghostCNAME, _ := dns.ParseRRset(name("leaf.ghostbranch.r4.example."), dns.TypeCNAME, 300, []string{"t.r4.example."}, name("r4.example."))
	liveCNAME, _ := dns.ParseRRset(name("one.livebranch.r4.example."), dns.TypeCNAME, 300, []string{"t.r4.example."}, name("r4.example."))
	twoCNAME, _ := dns.ParseRRset(name("two.livebranch.r4.example."), dns.TypeCNAME, 300, []string{"t.r4.example."}, name("r4.example."))
	disMeta := RRsetMeta{Disabled: true}
	if _, err := s.Apply(t.Context(), Batch{
		BatchInfo: BatchInfo{Origin: r4Ver.Server, Seq: 1, Version: r4Ver, Time: r4Time, Author: "peer", Source: SourceAPI},
		Changes: []Change{
			{Key: RRsetKey(name("r4.example."), name("leaf.ghostbranch.r4.example."), dns.TypeCNAME), Op: OpPut, Value: Value{RRset: &ghostCNAME, Meta: &disMeta}, Created: Creations{Zone: r4Copy.head.created}},
			{Key: RRsetKey(name("r4.example."), name("one.livebranch.r4.example."), dns.TypeCNAME), Op: OpPut, Value: Value{RRset: &liveCNAME}, Created: Creations{Zone: r4Copy.head.created}},
			{Key: RRsetKey(name("r4.example."), name("two.livebranch.r4.example."), dns.TypeCNAME), Op: OpPut, Value: Value{RRset: &twoCNAME}, Created: Creations{Zone: r4Copy.head.created}},
		},
	}); err != nil {
		t.Fatalf("Apply r4 inactive+disabled: %v", err)
	}

	treeR4NoDis, err := s.ZoneTreeBranch(t.Context(), ZoneTreeRequest{
		Zone:                name("r4.example."),
		Depth:               2,
		DefaultViewReadable: true,
		IncludeDisabled:     false,
	})
	if err != nil {
		t.Fatalf("Regression 4 ZoneTreeBranch IncludeDisabled=false: %v", err)
	}
	for _, ch := range treeR4NoDis.Children {
		if ch.Label == "ghostbranch" {
			t.Fatalf("Regression 4 leaked empty ghostbranch for disabled inactive record: %+v", ch)
		}
		if ch.Label == "livebranch" {
			// one.livebranch: active CNAME only (disabled inactive A filtered out -> 1)
			// two.livebranch: active CNAME + non-disabled inactive A (-> 2)
			if ch.RRsetCount != 3 || ch.OwnRRsetCount != 3 || len(ch.Children) != 2 ||
				ch.Children[0].RRsetCount != 1 || ch.Children[1].RRsetCount != 2 {
				t.Fatalf("Regression 4 livebranch counts = %+v", ch)
			}
		}
	}

	// Verify treeBucket.decrementOwn propagates accurately up ancestor chain.
	rootB := &treeBucket{}
	parentB := &treeBucket{parent: rootB, rrsetCount: 2, ownCount: 2}
	childB := &treeBucket{parent: parentB, rrsetCount: 1, ownCount: 1}
	childB.decrementOwn()
	if childB.rrsetCount != 0 || childB.ownCount != 0 || parentB.rrsetCount != 1 || parentB.ownCount != 1 {
		t.Fatalf("decrementOwn failed: child=(%d,%d) parent=(%d,%d)", childB.rrsetCount, childB.ownCount, parentB.rrsetCount, parentB.ownCount)
	}

	// Whole disabled zone in ZoneTreeBranch matches SearchRecords semantics.
	r4DisZone := newZone("r4-disabled.example.", rr("r4-disabled.example.", "www", dns.TypeA, "192.0.2.80"))
	r4DisZone[0].Value = Value{Data: EncodeZoneData(ZoneData{Disabled: true})}
	mustCommitNav(t, s, r4DisZone...)

	treeDisOff, err := s.ZoneTreeBranch(t.Context(), ZoneTreeRequest{
		Zone:                name("r4-disabled.example."),
		DefaultViewReadable: true,
		IncludeDisabled:     false,
	})
	if err != nil || !treeDisOff.Disabled || treeDisOff.TotalChildren != 0 || len(treeDisOff.Children) != 0 {
		t.Fatalf("Regression 4 disabled zone IncludeDisabled=false = %+v, %v", treeDisOff, err)
	}
	treeDisOn, err := s.ZoneTreeBranch(t.Context(), ZoneTreeRequest{
		Zone:                name("r4-disabled.example."),
		DefaultViewReadable: true,
		IncludeDisabled:     true,
	})
	if err != nil || !treeDisOn.Disabled || treeDisOn.TotalChildren != 2 {
		t.Fatalf("Regression 4 disabled zone IncludeDisabled=true = %+v, %v", treeDisOn, err)
	}
	for _, ch := range treeDisOn.Children {
		for _, rec := range ch.Records {
			if !rec.Disabled {
				t.Fatalf("Regression 4 disabled zone RRset missing Disabled=true: %+v", rec)
			}
		}
	}

	// --- Regression 5 [Baixo]: searchGenerateAtIP ignores blocked CNAME when higher-priority TXT matched. ---
	mustCommitNav(t, s, newZone("r5-gen.example.")...)
	for _, gr := range []GenerateRule{
		{ID: "r5-txt", Priority: 1, Mode: dns.GenerateModeRange, Start: 1, Stop: 10, Step: 1, LHS: "g-$", TTL: 300, Type: "TXT", RHS: `"v-$"`},
		{ID: "r5-cname", Priority: 2, Mode: dns.GenerateModeRange, Start: 1, Stop: 10, Step: 1, LHS: "g-$", TTL: 300, Type: "CNAME", RHS: "other.r5-gen.example."},
		{ID: "r5-a", Priority: 3, Mode: dns.GenerateModeRange, Start: 1, Stop: 10, Step: 1, LHS: "g-$", TTL: 300, Type: "A", RHS: "198.51.102.$"},
	} {
		if _, _, err := s.CreateGenerateRule(t.Context(), name("r5-gen.example."), "", gr, GenerateWriteMeta{
			Author: "admin", Source: SourceAPI,
		}); err != nil {
			t.Fatalf("CreateGenerateRule %s: %v", gr.ID, err)
		}
	}
	resR5, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query: "198.51.102.5",
		Scope: SearchScopeValue,
		Zones: []SearchZoneScope{{Zone: name("r5-gen.example."), DefaultViewReadable: true}},
	})
	if err != nil || resR5.TotalCount != 1 || resR5.Items[0].GenerateRuleID != "r5-a" {
		t.Fatalf("Regression 5 searchGenerateAtIP blocked CNAME = %+v, %v", resR5, err)
	}

	// --- Regression 7 [Baixo]: compileSearchMatcher preserves escaped trailing dot and trims spaces consistently. ---
	if got := trimUnescapedTrailingDot("www.example."); got != "www.example" {
		t.Fatalf("trimUnescapedTrailingDot(www.example.) = %q", got)
	}
	if got := trimUnescapedTrailingDot(`a\.`); got != `a\.` {
		t.Fatalf("trimUnescapedTrailingDot(a\\.) = %q, want preserved escaped dot", got)
	}
	if got := trimUnescapedTrailingDot(`a\\.`); got != `a\\` {
		t.Fatalf("trimUnescapedTrailingDot(a\\\\.) = %q, want trimmed unescaped dot", got)
	}
	if got := trimUnescapedTrailingDot("."); got != "." {
		t.Fatalf("trimUnescapedTrailingDot(.) = %q", got)
	}
	resR7, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:       "  www.r2.example.  ",
		Zones:       []SearchZoneScope{{Zone: name("r2.example."), View: "iso", DefaultViewReadable: false}},
		CanSeeGroup: hideR2,
	})
	if err != nil || resR7.TotalCount != 1 || !resR7.Items[0].ExactMatch {
		t.Fatalf("Regression 7 padded query = %+v, %v", resR7, err)
	}
}

func TestZoneTreeBranchCanSeeRecordAndTotalRRsetCount(t *testing.T) {
	s, err := Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	// Record group attached to isolated named view.
	createTestGroup(t, s, "t150-vg", RecordGroupData{}, []GroupRRsetEdit{
		{Owner: "vg-allow", Type: dns.TypeA, TTL: 300, Records: []string{"198.51.100.10"}},
		{Owner: "vg-deny", Type: dns.TypeA, TTL: 300, Records: []string{"198.51.100.11"}},
	})

	// Primary zone with apex, allowed/denied subdomains, disabled sets, and superseded inactive sets.
	mustCommitNav(t, s, newZone("t150.example.",
		rr("t150.example.", "@", dns.TypeA, "192.0.2.1"),
		rr("t150.example.", "www", dns.TypeA, "192.0.2.2"),
		rr("t150.example.", "www", dns.TypeAAAA, "2001:db8::2"),
		rr("t150.example.", "secret", dns.TypeA, "192.0.2.3"),
		rr("t150.example.", "deep.hidden", dns.TypeA, "192.0.2.4"),
		rr("t150.example.", "mix.branch", dns.TypeA, "192.0.2.5"),
		rr("t150.example.", "mix.branch", dns.TypeTXT, `"hidden-txt"`),
		rr("t150.example.", "onlybad.branch", dns.TypeA, "192.0.2.6"),
		rrWithMeta("t150.example.", "dis-allow", dns.TypeA, RRsetMeta{Disabled: true}, "192.0.2.7"),
		rrWithMeta("t150.example.", "dis-deny", dns.TypeA, RRsetMeta{Disabled: true}, "192.0.2.8"),
		rr("t150.example.", "inact-allow", dns.TypeA, "192.0.2.9"),
		rr("t150.example.", "inact-deny", dns.TypeA, "192.0.2.10"),
	)...)

	// Create inactive A RRsets via concurrent CNAME wins (non-disabled inactive entries in zc.marked).
	zCopy := s.copies.Load().zones[ZoneKey(name("t150.example."))]
	inactTime := time.Now().UTC().Add(2 * time.Second)
	inactVer := Version{Time: milliseconds(inactTime), Server: s.ServerID() ^ 7}
	cnAllow, _ := dns.ParseRRset(name("inact-allow.t150.example."), dns.TypeCNAME, 300, []string{"t.t150.example."}, name("t150.example."))
	cnDeny, _ := dns.ParseRRset(name("inact-deny.t150.example."), dns.TypeCNAME, 300, []string{"t.t150.example."}, name("t150.example."))
	if _, err := s.Apply(t.Context(), Batch{
		BatchInfo: BatchInfo{Origin: inactVer.Server, Seq: 1, Version: inactVer, Time: inactTime, Author: "peer", Source: SourceAPI},
		Changes: []Change{
			{Key: RRsetKey(name("t150.example."), name("inact-allow.t150.example."), dns.TypeCNAME), Op: OpPut, Value: Value{RRset: &cnAllow}, Created: Creations{Zone: zCopy.head.created}},
			{Key: RRsetKey(name("t150.example."), name("inact-deny.t150.example."), dns.TypeCNAME), Op: OpPut, Value: Value{RRset: &cnDeny}, Created: Creations{Zone: zCopy.head.created}},
		},
	}); err != nil {
		t.Fatalf("Apply inactive sets: %v", err)
	}

	// Named view with own records + attached group.
	createTestView(t, s, "t150.example.", "iso", ViewData{
		Priority:     1,
		Networks:     []string{"10.0.0.0/8"},
		RecordGroups: []string{"t150-vg"},
	})
	mustCommitNav(t, s,
		viewRR("t150.example.", "iso", "v-allow", dns.TypeA, "10.0.0.1"),
		viewRR("t150.example.", "iso", "v-deny", dns.TypeA, "10.0.0.2"),
	)

	// 1. Restrict strictly to www.t150.example. A: zero forbidden nodes, zero inflated counts.
	onlyWWWA := func(zone dns.Name, view string, owner dns.Name, typ dns.Type) (bool, error) {
		return zone.Equal(name("t150.example.")) && view == "" && owner.Equal(name("www.t150.example.")) && typ == dns.TypeA, nil
	}
	res1, err := s.ZoneTreeBranch(t.Context(), ZoneTreeRequest{
		Zone:                name("t150.example."),
		Depth:               3,
		DefaultViewReadable: true,
		IncludeInherited:    true,
		IncludeDisabled:     true,
		CanSeeRecord:        onlyWWWA,
	})
	if err != nil {
		t.Fatalf("ZoneTreeBranch onlyWWWA: %v", err)
	}
	if res1.TotalChildren != 1 || res1.TotalRRsetCount != 1 || len(res1.Children) != 1 {
		t.Fatalf("onlyWWWA counts = TotalChildren:%d TotalRRsetCount:%d len:%d (%+v)",
			res1.TotalChildren, res1.TotalRRsetCount, len(res1.Children), res1.Children)
	}
	wwwNode := res1.Children[0]
	if wwwNode.Label != "www" || wwwNode.RRsetCount != 1 || wwwNode.OwnRRsetCount != 1 ||
		wwwNode.GroupRRsetCount != 0 || wwwNode.ChildCount != 0 || wwwNode.HasChildren ||
		len(wwwNode.Records) != 1 || wwwNode.Records[0].Type != dns.TypeA {
		t.Fatalf("onlyWWWA wwwNode = %+v", wwwNode)
	}

	// 2. Mixed allowed records (active + nested branch + disabled + inactive), checking exact counts
	//    on ancestors and TotalRRsetCount even under pagination Limit=1.
	allowedSet := map[SetID]bool{
		{Name: name("www.t150.example."), Type: dns.TypeA}:         true,
		{Name: name("mix.branch.t150.example."), Type: dns.TypeA}:  true,
		{Name: name("dis-allow.t150.example."), Type: dns.TypeA}:   true,
		{Name: name("inact-allow.t150.example."), Type: dns.TypeA}: true,
	}
	canSeeMixed := func(_ dns.Name, _ string, owner dns.Name, typ dns.Type) (bool, error) {
		return allowedSet[SetID{Name: owner.Lower(), Type: typ}], nil
	}
	res2, err := s.ZoneTreeBranch(t.Context(), ZoneTreeRequest{
		Zone:                name("t150.example."),
		Depth:               2,
		DefaultViewReadable: true,
		IncludeInherited:    true,
		IncludeDisabled:     true,
		CanSeeRecord:        canSeeMixed,
	})
	if err != nil {
		t.Fatalf("ZoneTreeBranch mixed: %v", err)
	}
	if res2.TotalChildren != 4 || res2.TotalRRsetCount != 4 {
		t.Fatalf("mixed counts = TotalChildren:%d TotalRRsetCount:%d", res2.TotalChildren, res2.TotalRRsetCount)
	}
	for _, ch := range res2.Children {
		switch ch.Label {
		case "branch":
			if ch.ChildCount != 1 || !ch.HasChildren || ch.RRsetCount != 1 || ch.OwnRRsetCount != 1 ||
				len(ch.Children) != 1 || ch.Children[0].Label != "mix" || ch.Children[0].RRsetCount != 1 ||
				len(ch.Children[0].Records) != 1 || ch.Children[0].Records[0].Type != dns.TypeA {
				t.Fatalf("mixed branch node leaked forbidden sibling/type: %+v", ch)
			}
		case "dis-allow", "inact-allow", "www":
			if ch.RRsetCount != 1 || ch.OwnRRsetCount != 1 {
				t.Fatalf("mixed node %s counts = %+v", ch.Label, ch)
			}
		default:
			t.Fatalf("unexpected leaked child %q: %+v", ch.Label, ch)
		}
	}

	// Pagination Limit=1 still reports exact unfiltered-by-page TotalRRsetCount=4 and TotalChildren=4.
	res2Page, err := s.ZoneTreeBranch(t.Context(), ZoneTreeRequest{
		Zone:                name("t150.example."),
		Limit:               1,
		DefaultViewReadable: true,
		IncludeInherited:    true,
		IncludeDisabled:     true,
		CanSeeRecord:        canSeeMixed,
	})
	if err != nil || res2Page.TotalChildren != 4 || res2Page.TotalRRsetCount != 4 || len(res2Page.Children) != 1 || res2Page.NextCursor != "branch" {
		t.Fatalf("mixed paginated Limit=1 = %+v, %v", res2Page, err)
	}

	// IncludeDisabled=false excludes dis-allow and keeps active + non-disabled inactive (3 visible).
	res2NoDis, err := s.ZoneTreeBranch(t.Context(), ZoneTreeRequest{
		Zone:                name("t150.example."),
		Depth:               2,
		DefaultViewReadable: true,
		IncludeInherited:    true,
		IncludeDisabled:     false,
		CanSeeRecord:        canSeeMixed,
	})
	if err != nil || res2NoDis.TotalChildren != 3 || res2NoDis.TotalRRsetCount != 3 {
		t.Fatalf("mixed IncludeDisabled=false = TotalChildren:%d TotalRRsetCount:%d, err=%v",
			res2NoDis.TotalChildren, res2NoDis.TotalRRsetCount, err)
	}

	// 3. Prefix="@" skips non-apex owners before invoking CanSeeRecord.
	resApex, err := s.ZoneTreeBranch(t.Context(), ZoneTreeRequest{
		Zone:                name("t150.example."),
		Prefix:              "@",
		DefaultViewReadable: true,
		IncludeInherited:    true,
		IncludeDisabled:     true,
		CanSeeRecord: func(_ dns.Name, _ string, owner dns.Name, typ dns.Type) (bool, error) {
			if !owner.Equal(name("t150.example.")) {
				return false, fmt.Errorf("unexpected CanSeeRecord call for non-apex %s", owner)
			}
			return typ == dns.TypeA, nil
		},
	})
	if err != nil || resApex.TotalRRsetCount != 1 || len(resApex.Records) != 1 || resApex.Records[0].Type != dns.TypeA {
		t.Fatalf("Prefix=@ CanSeeRecord = %+v, %v", resApex, err)
	}

	// 4. Isolated named view: IncludeInherited=false (own only) vs IncludeInherited=true (own + view group).
	canSeeView := func(_ dns.Name, view string, owner dns.Name, typ dns.Type) (bool, error) {
		if view != "iso" {
			return false, fmt.Errorf("expected view iso, got %q", view)
		}
		return (owner.Equal(name("v-allow.t150.example.")) || owner.Equal(name("vg-allow.t150.example."))) && typ == dns.TypeA, nil
	}
	resIsoOwn, err := s.ZoneTreeBranch(t.Context(), ZoneTreeRequest{
		Zone:                name("t150.example."),
		View:                "iso",
		DefaultViewReadable: false,
		IncludeInherited:    false,
		CanSeeRecord:        canSeeView,
	})
	if err != nil || resIsoOwn.TotalChildren != 1 || resIsoOwn.TotalRRsetCount != 1 || resIsoOwn.Children[0].Label != "v-allow" {
		t.Fatalf("iso own CanSeeRecord = %+v, %v", resIsoOwn, err)
	}
	resIsoGrp, err := s.ZoneTreeBranch(t.Context(), ZoneTreeRequest{
		Zone:                name("t150.example."),
		View:                "iso",
		DefaultViewReadable: false,
		IncludeInherited:    true,
		CanSeeRecord:        canSeeView,
	})
	if err != nil || resIsoGrp.TotalChildren != 2 || resIsoGrp.TotalRRsetCount != 2 {
		t.Fatalf("iso own+group CanSeeRecord = %+v, %v", resIsoGrp, err)
	}

	// 5. Verify decrementOwn also decrements root.rrsetCount for TotalRRsetCount consistency.
	rootB := &treeBucket{rrsetCount: 2, ownCount: 2}
	childB := &treeBucket{parent: rootB, rrsetCount: 1, ownCount: 1}
	childB.decrementOwn()
	if childB.rrsetCount != 0 || rootB.rrsetCount != 1 {
		t.Fatalf("decrementOwn root propagation: child=%d root=%d", childB.rrsetCount, rootB.rrsetCount)
	}

	// 6. Error propagation from CanSeeRecord across every ZoneTreeBranch path.
	errBoom := errors.New("record rule eval failure")
	errCases := []struct {
		name string
		req  ZoneTreeRequest
	}{
		{
			name: "default-active",
			req: ZoneTreeRequest{
				Zone: name("t150.example."), DefaultViewReadable: true, IncludeInherited: true,
				CanSeeRecord: func(_ dns.Name, _ string, owner dns.Name, _ dns.Type) (bool, error) {
					if owner.Equal(name("www.t150.example.")) {
						return false, errBoom
					}
					return true, nil
				},
			},
		},
		{
			name: "view-own-only",
			req: ZoneTreeRequest{
				Zone: name("t150.example."), View: "iso", DefaultViewReadable: false, IncludeInherited: false,
				CanSeeRecord: func(_ dns.Name, _ string, owner dns.Name, _ dns.Type) (bool, error) {
					if owner.Equal(name("v-allow.t150.example.")) {
						return false, errBoom
					}
					return true, nil
				},
			},
		},
		{
			name: "view-isolated-own",
			req: ZoneTreeRequest{
				Zone: name("t150.example."), View: "iso", DefaultViewReadable: false, IncludeInherited: true,
				CanSeeRecord: func(_ dns.Name, _ string, owner dns.Name, _ dns.Type) (bool, error) {
					if owner.Equal(name("v-deny.t150.example.")) {
						return false, errBoom
					}
					return true, nil
				},
			},
		},
		{
			name: "view-isolated-group",
			req: ZoneTreeRequest{
				Zone: name("t150.example."), View: "iso", DefaultViewReadable: false, IncludeInherited: true,
				CanSeeRecord: func(_ dns.Name, _ string, owner dns.Name, _ dns.Type) (bool, error) {
					if owner.Equal(name("vg-allow.t150.example.")) {
						return false, errBoom
					}
					return true, nil
				},
			},
		},
		{
			name: "disabled-set",
			req: ZoneTreeRequest{
				Zone: name("t150.example."), DefaultViewReadable: true, IncludeInherited: true, IncludeDisabled: true,
				CanSeeRecord: func(_ dns.Name, _ string, owner dns.Name, _ dns.Type) (bool, error) {
					if owner.Equal(name("dis-allow.t150.example.")) {
						return false, errBoom
					}
					return true, nil
				},
			},
		},
		{
			name: "inactive-set",
			req: ZoneTreeRequest{
				Zone: name("t150.example."), DefaultViewReadable: true, IncludeInherited: true, IncludeDisabled: false,
				CanSeeRecord: func(_ dns.Name, _ string, owner dns.Name, typ dns.Type) (bool, error) {
					if owner.Equal(name("inact-allow.t150.example.")) && typ == dns.TypeA {
						return false, errBoom
					}
					return true, nil
				},
			},
		},
	}
	for _, tc := range errCases {
		if _, err := s.ZoneTreeBranch(t.Context(), tc.req); !errors.Is(err, errBoom) {
			t.Fatalf("ZoneTreeBranch error propagation [%s]: got %v, want %v", tc.name, err, errBoom)
		}
	}
}

func TestSearchRecordsCanSeeRecordPreCountAndErrors(t *testing.T) {
	s, err := Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	// Hidden group merged onto direct RRsets to exercise attr.needSQLiteOwn paths.
	createTestGroup(t, s, "t150-hidden-grp", RecordGroupData{}, []GroupRRsetEdit{
		{Owner: "merge-allow", Type: dns.TypeA, TTL: 300, Records: []string{"198.51.101.1"}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
		{Owner: "merge-deny", Type: dns.TypeA, TTL: 300, Records: []string{"198.51.101.2"}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
	})
	createTestGroup(t, s, "t150-iso-grp", RecordGroupData{}, []GroupRRsetEdit{
		{Owner: "isogrp-allow", Type: dns.TypeA, TTL: 300, Records: []string{"10.20.0.1"}},
		{Owner: "isogrp-deny", Type: dns.TypeA, TTL: 300, Records: []string{"10.20.0.2"}},
	})

	// Zone aaa-sr.example.: 10 forbidden active records sorted BEFORE 2 visible active records,
	// plus forbidden records AFTER them, plus disabled, inactive, needSQLiteOwn, and $GENERATE.
	z1Changes := newZone("aaa-sr.example.",
		rr("aaa-sr.example.", "v01", dns.TypeA, "192.0.2.21"),
		rr("aaa-sr.example.", "v02", dns.TypeA, "192.0.2.22"),
		rrWithMeta("aaa-sr.example.", "dis-allow", dns.TypeA, RRsetMeta{Disabled: true}, "192.0.2.31"),
		rrWithMeta("aaa-sr.example.", "dis-deny", dns.TypeA, RRsetMeta{Disabled: true}, "192.0.2.32"),
		rr("aaa-sr.example.", "inact-allow", dns.TypeA, "192.0.2.33"),
		rr("aaa-sr.example.", "inact-deny", dns.TypeA, "192.0.2.34"),
		rr("aaa-sr.example.", "merge-allow", dns.TypeA, "192.0.2.41"),
		rr("aaa-sr.example.", "merge-deny", dns.TypeA, "192.0.2.42"),
	)
	z1Changes[0].Value = Value{Data: EncodeZoneData(ZoneData{RecordGroups: []string{"t150-hidden-grp"}})}
	for i := range 10 {
		z1Changes = append(z1Changes,
			rr("aaa-sr.example.", fmt.Sprintf("a%02d-hidden", i), dns.TypeA, fmt.Sprintf("192.0.2.%d", 100+i)),
			rr("aaa-sr.example.", fmt.Sprintf("z%02d-hidden", i), dns.TypeA, fmt.Sprintf("192.0.2.%d", 120+i)),
		)
	}
	mustCommitNav(t, s, z1Changes...)

	// Supersede inact-allow and inact-deny A RRsets with CNAME so A becomes inactive in zc.marked.
	z1Copy := s.copies.Load().zones[ZoneKey(name("aaa-sr.example."))]
	inactTime := time.Now().UTC().Add(2 * time.Second)
	inactVer := Version{Time: milliseconds(inactTime), Server: s.ServerID() ^ 9}
	cn1, _ := dns.ParseRRset(name("inact-allow.aaa-sr.example."), dns.TypeCNAME, 300, []string{"t.aaa-sr.example."}, name("aaa-sr.example."))
	cn2, _ := dns.ParseRRset(name("inact-deny.aaa-sr.example."), dns.TypeCNAME, 300, []string{"t.aaa-sr.example."}, name("aaa-sr.example."))
	if _, err := s.Apply(t.Context(), Batch{
		BatchInfo: BatchInfo{Origin: inactVer.Server, Seq: 1, Version: inactVer, Time: inactTime, Author: "peer", Source: SourceAPI},
		Changes: []Change{
			{Key: RRsetKey(name("aaa-sr.example."), name("inact-allow.aaa-sr.example."), dns.TypeCNAME), Op: OpPut, Value: Value{RRset: &cn1}, Created: Creations{Zone: z1Copy.head.created}},
			{Key: RRsetKey(name("aaa-sr.example."), name("inact-deny.aaa-sr.example."), dns.TypeCNAME), Op: OpPut, Value: Value{RRset: &cn2}, Created: Creations{Zone: z1Copy.head.created}},
		},
	}); err != nil {
		t.Fatalf("Apply inactive sets in aaa-sr.example: %v", err)
	}

	// $GENERATE rule on aaa-sr.example.
	if _, _, err := s.CreateGenerateRule(t.Context(), name("aaa-sr.example."), "", GenerateRule{
		ID: "sr-gen", Priority: 1, Mode: dns.GenerateModeRange,
		Start: 1, Stop: 10, Step: 1, LHS: "gen-$", TTL: 300, Type: "A", RHS: "198.51.100.$",
	}, GenerateWriteMeta{Author: "admin", Source: SourceAPI}); err != nil {
		t.Fatalf("CreateGenerateRule sr-gen: %v", err)
	}

	// Named view iso (DefaultViewReadable: false) on aaa-sr.example.
	createTestView(t, s, "aaa-sr.example.", "iso", ViewData{
		Priority:     1,
		Networks:     []string{"10.20.0.0/16"},
		RecordGroups: []string{"t150-iso-grp"},
	})
	mustCommitNav(t, s,
		viewRR("aaa-sr.example.", "iso", "v-allow", dns.TypeA, "10.20.1.1"),
		viewRR("aaa-sr.example.", "iso", "v-deny", dns.TypeA, "10.20.1.2"),
	)

	// Second zone zzz-sr.example. to test collectMissingExactMatches under real truncation.
	z2Changes := newZone("zzz-sr.example.",
		rr("zzz-sr.example.", "target-active", dns.TypeA, "192.0.2.201"),
		rr("zzz-sr.example.", "merge-allow", dns.TypeA, "192.0.2.202"),
		rrWithMeta("zzz-sr.example.", "target-dis", dns.TypeA, RRsetMeta{Disabled: true}, "192.0.2.203"),
		rr("zzz-sr.example.", "target-inact", dns.TypeA, "192.0.2.204"),
	)
	z2Changes[0].Value = Value{Data: EncodeZoneData(ZoneData{RecordGroups: []string{"t150-hidden-grp"}})}
	mustCommitNav(t, s, z2Changes...)
	// Create 3 visible substring matches in aaa-sr.example. for each exact target to force truncation before zzz-sr.example.
	for i := range 3 {
		for _, tok := range []string{"target-active", "merge-allow", "target-dis", "target-inact", "gen-7"} {
			mustCommitNav(t, s, rr("aaa-sr.example.", fmt.Sprintf("p%d.%s.zzz-sr.example", i, tok), dns.TypeA, "192.0.2.250"))
		}
	}
	z2Copy := s.copies.Load().zones[ZoneKey(name("zzz-sr.example."))]
	inact2Ver := Version{Time: milliseconds(inactTime.Add(time.Second)), Server: s.ServerID() ^ 11}
	cnTarget, _ := dns.ParseRRset(name("target-inact.zzz-sr.example."), dns.TypeCNAME, 300, []string{"t.zzz-sr.example."}, name("zzz-sr.example."))
	if _, err := s.Apply(t.Context(), Batch{
		BatchInfo: BatchInfo{Origin: inact2Ver.Server, Seq: 1, Version: inact2Ver, Time: inactTime.Add(time.Second), Author: "peer", Source: SourceAPI},
		Changes: []Change{
			{Key: RRsetKey(name("zzz-sr.example."), name("target-inact.zzz-sr.example."), dns.TypeCNAME), Op: OpPut, Value: Value{RRset: &cnTarget}, Created: Creations{Zone: z2Copy.head.created}},
		},
	}); err != nil {
		t.Fatalf("Apply target-inact: %v", err)
	}
	if _, _, err := s.CreateGenerateRule(t.Context(), name("zzz-sr.example."), "", GenerateRule{
		ID: "zzz-gen", Priority: 1, Mode: dns.GenerateModeRange,
		Start: 1, Stop: 10, Step: 1, LHS: "gen-$", TTL: 300, Type: "A", RHS: "198.51.105.$",
	}, GenerateWriteMeta{Author: "admin", Source: SourceAPI}); err != nil {
		t.Fatalf("CreateGenerateRule zzz-gen: %v", err)
	}

	z1Scope := []SearchZoneScope{{Zone: name("aaa-sr.example."), DefaultViewReadable: true}}
	bothScopes := []SearchZoneScope{
		{Zone: name("aaa-sr.example."), DefaultViewReadable: true},
		{Zone: name("zzz-sr.example."), DefaultViewReadable: true},
	}

	// 1. Pre-count filtering: 10 forbidden records before + 10 forbidden records after 2 visible records.
	//    With MaxResults=3 AND MaxResults=2, both visible records are returned with Truncated=false!
	onlyV01V02 := func(_ dns.Name, _ string, owner dns.Name, typ dns.Type) (bool, error) {
		return typ == dns.TypeA && (owner.Equal(name("v01.aaa-sr.example.")) || owner.Equal(name("v02.aaa-sr.example."))), nil
	}
	for _, maxRes := range []int{3, 2} {
		res, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
			Query:           "aaa-sr.example",
			Type:            dns.TypeA,
			IncludeDisabled: true,
			MaxResults:      maxRes,
			Zones:           z1Scope,
			CanSeeRecord:    onlyV01V02,
		})
		if err != nil {
			t.Fatalf("pre-count MaxResults=%d: %v", maxRes, err)
		}
		if res.Truncated || res.TotalCount != 2 || len(res.Items) != 2 ||
			!res.Items[0].FQDN.Equal(name("v01.aaa-sr.example.")) ||
			!res.Items[1].FQDN.Equal(name("v02.aaa-sr.example.")) {
			t.Fatalf("pre-count MaxResults=%d leaked truncation oracle or wrong items: %+v", maxRes, res)
		}
	}

	// MaxResults=1 with 2 visible records DOES legitimately set Truncated=true.
	resRealTrunc, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:        "aaa-sr.example",
		Type:         dns.TypeA,
		MaxResults:   1,
		Zones:        z1Scope,
		CanSeeRecord: onlyV01V02,
	})
	if err != nil || !resRealTrunc.Truncated || resRealTrunc.TotalCount != 1 {
		t.Fatalf("real truncation MaxResults=1 = %+v, %v", resRealTrunc, err)
	}

	// 2. Disabled, inactive, and needSQLiteOwn pre-count filtering.
	hideHiddenGrp := func(g string) bool { return g != "t150-hidden-grp" }
	allowThree := func(_ dns.Name, _ string, owner dns.Name, typ dns.Type) (bool, error) {
		return typ == dns.TypeA && (owner.Equal(name("dis-allow.aaa-sr.example.")) ||
			owner.Equal(name("inact-allow.aaa-sr.example.")) ||
			owner.Equal(name("merge-allow.aaa-sr.example."))), nil
	}
	resSide, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:           "aaa-sr.example",
		Type:            dns.TypeA,
		IncludeDisabled: true,
		MaxResults:      3,
		Zones:           z1Scope,
		CanSeeGroup:     hideHiddenGrp,
		CanSeeRecord:    allowThree,
	})
	if err != nil || resSide.Truncated || resSide.TotalCount != 3 {
		t.Fatalf("side+needSQLiteOwn CanSeeRecord = %+v, %v", resSide, err)
	}

	// 3. $GENERATE filtering by FQDN and by IP.
	allowGen4 := func(_ dns.Name, _ string, owner dns.Name, typ dns.Type) (bool, error) {
		return owner.Equal(name("gen-4.aaa-sr.example.")) && typ == dns.TypeA, nil
	}
	if res, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query: "gen-3.aaa-sr.example", Zones: z1Scope, CanSeeRecord: allowGen4,
	}); err != nil || res.TotalCount != 0 {
		t.Fatalf("$GENERATE FQDN forbidden leaked: %+v, %v", res, err)
	}
	if res, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query: "gen-4.aaa-sr.example", Zones: z1Scope, CanSeeRecord: allowGen4,
	}); err != nil || res.TotalCount != 1 || res.Items[0].Origin != SearchOriginGenerate {
		t.Fatalf("$GENERATE FQDN allowed = %+v, %v", res, err)
	}
	if res, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query: "198.51.100.3", Scope: SearchScopeValue, Zones: z1Scope, CanSeeRecord: allowGen4,
	}); err != nil || res.TotalCount != 0 {
		t.Fatalf("$GENERATE IP forbidden leaked: %+v, %v", res, err)
	}
	if res, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query: "198.51.100.4", Scope: SearchScopeValue, Zones: z1Scope, CanSeeRecord: allowGen4,
	}); err != nil || res.TotalCount != 1 || res.Items[0].Origin != SearchOriginGenerate {
		t.Fatalf("$GENERATE IP allowed = %+v, %v", res, err)
	}

	// 4. Isolated view (!DefaultViewReadable) filtering via CanSeeRecord.
	resIso, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query: "aaa-sr.example",
		Zones: []SearchZoneScope{{Zone: name("aaa-sr.example."), View: "iso", DefaultViewReadable: false}},
		CanSeeRecord: func(_ dns.Name, view string, owner dns.Name, _ dns.Type) (bool, error) {
			return view == "iso" && (owner.Equal(name("v-allow.aaa-sr.example.")) || owner.Equal(name("isogrp-allow.aaa-sr.example."))), nil
		},
	})
	if err != nil || resIso.TotalCount != 2 {
		t.Fatalf("isolated view CanSeeRecord = %+v, %v", resIso, err)
	}

	// 5. collectMissingExactMatches respects CanSeeRecord (forbids hidden exact matches; surfaces visible ones).
	exactCases := []struct {
		name      string
		query     string
		exactFQDN dns.Name
		hideGrp   func(string) bool
	}{
		{"active", "target-active.zzz-sr.example", name("target-active.zzz-sr.example."), nil},
		{"needSQLiteOwn", "merge-allow.zzz-sr.example", name("merge-allow.zzz-sr.example."), hideHiddenGrp},
		{"disabled", "target-dis.zzz-sr.example", name("target-dis.zzz-sr.example."), nil},
		{"inactive", "target-inact.zzz-sr.example", name("target-inact.zzz-sr.example."), nil},
		{"generate", "gen-7.zzz-sr.example", name("gen-7.zzz-sr.example."), nil},
	}
	for _, tc := range exactCases {
		// Forbid exact match in zzz-sr.example while allowing the prefix matches in aaa-sr.example.
		resDeny, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
			Query:           tc.query,
			Type:            dns.TypeA,
			IncludeDisabled: true,
			MaxResults:      2,
			Zones:           bothScopes,
			CanSeeGroup:     tc.hideGrp,
			CanSeeRecord: func(_ dns.Name, _ string, owner dns.Name, _ dns.Type) (bool, error) {
				return !owner.Equal(tc.exactFQDN), nil
			},
		})
		if err != nil || !resDeny.Truncated || len(resDeny.Items) != 2 {
			t.Fatalf("collectMissingExactMatches [%s] deny = %+v, %v", tc.name, resDeny, err)
		}
		for _, it := range resDeny.Items {
			if it.FQDN.Equal(tc.exactFQDN) {
				t.Fatalf("collectMissingExactMatches [%s] leaked forbidden exact match: %+v", tc.name, it)
			}
		}

		// Allow exact match -> surfaced at index 0.
		resAllow, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
			Query:           tc.query,
			Type:            dns.TypeA,
			IncludeDisabled: true,
			MaxResults:      2,
			Zones:           bothScopes,
			CanSeeGroup:     tc.hideGrp,
			CanSeeRecord: func(_ dns.Name, _ string, _ dns.Name, _ dns.Type) (bool, error) {
				return true, nil
			},
		})
		if err != nil || !resAllow.Truncated || len(resAllow.Items) != 2 ||
			!resAllow.Items[0].ExactMatch || !resAllow.Items[0].FQDN.Equal(tc.exactFQDN) {
			t.Fatalf("collectMissingExactMatches [%s] allow = %+v, %v", tc.name, resAllow, err)
		}
	}

	// 6. Error propagation across EVERY SearchRecords path.
	errBoom := errors.New("search record rule failure")
	errCases := []struct {
		name string
		req  SearchRecordsRequest
	}{
		{
			name: "active-scan",
			req: SearchRecordsRequest{
				Query: "aaa-sr.example", Zones: z1Scope,
				CanSeeRecord: func(_ dns.Name, _ string, owner dns.Name, _ dns.Type) (bool, error) {
					if owner.Equal(name("v01.aaa-sr.example.")) {
						return false, errBoom
					}
					return true, nil
				},
			},
		},
		{
			name: "exact-fast-path",
			req: SearchRecordsRequest{
				Query: "v01.aaa-sr.example", MatchMode: SearchMatchExact, Zones: z1Scope,
				CanSeeRecord: func(_ dns.Name, _ string, _ dns.Name, _ dns.Type) (bool, error) {
					return false, errBoom
				},
			},
		},
		{
			name: "isolated-own",
			req: SearchRecordsRequest{
				Query: "aaa-sr.example",
				Zones: []SearchZoneScope{{Zone: name("aaa-sr.example."), View: "iso", DefaultViewReadable: false}},
				CanSeeRecord: func(_ dns.Name, _ string, owner dns.Name, _ dns.Type) (bool, error) {
					if owner.Equal(name("v-allow.aaa-sr.example.")) {
						return false, errBoom
					}
					return true, nil
				},
			},
		},
		{
			name: "isolated-group",
			req: SearchRecordsRequest{
				Query: "aaa-sr.example",
				Zones: []SearchZoneScope{{Zone: name("aaa-sr.example."), View: "iso", DefaultViewReadable: false}},
				CanSeeRecord: func(_ dns.Name, _ string, owner dns.Name, _ dns.Type) (bool, error) {
					if owner.Equal(name("isogrp-allow.aaa-sr.example.")) {
						return false, errBoom
					}
					return true, nil
				},
			},
		},
		{
			name: "needSQLiteOwn",
			req: SearchRecordsRequest{
				Query: "merge-allow.aaa-sr.example", Zones: z1Scope, CanSeeGroup: hideHiddenGrp,
				CanSeeRecord: func(_ dns.Name, _ string, owner dns.Name, _ dns.Type) (bool, error) {
					if owner.Equal(name("merge-allow.aaa-sr.example.")) {
						return false, errBoom
					}
					return true, nil
				},
			},
		},
		{
			name: "disabled-side",
			req: SearchRecordsRequest{
				Query: "dis-allow.aaa-sr.example", IncludeDisabled: true, Zones: z1Scope,
				CanSeeRecord: func(_ dns.Name, _ string, owner dns.Name, _ dns.Type) (bool, error) {
					if owner.Equal(name("dis-allow.aaa-sr.example.")) {
						return false, errBoom
					}
					return true, nil
				},
			},
		},
		{
			name: "inactive-side",
			req: SearchRecordsRequest{
				Query: "inact-allow.aaa-sr.example", Type: dns.TypeA, Zones: z1Scope,
				CanSeeRecord: func(_ dns.Name, _ string, owner dns.Name, typ dns.Type) (bool, error) {
					if owner.Equal(name("inact-allow.aaa-sr.example.")) && typ == dns.TypeA {
						return false, errBoom
					}
					return true, nil
				},
			},
		},
		{
			name: "generate-fqdn",
			req: SearchRecordsRequest{
				Query: "gen-4.aaa-sr.example", Zones: z1Scope,
				CanSeeRecord: func(_ dns.Name, _ string, owner dns.Name, _ dns.Type) (bool, error) {
					if owner.Equal(name("gen-4.aaa-sr.example.")) {
						return false, errBoom
					}
					return true, nil
				},
			},
		},
		{
			name: "generate-ip",
			req: SearchRecordsRequest{
				Query: "198.51.100.4", Scope: SearchScopeValue, Zones: z1Scope,
				CanSeeRecord: func(_ dns.Name, _ string, owner dns.Name, _ dns.Type) (bool, error) {
					if owner.Equal(name("gen-4.aaa-sr.example.")) {
						return false, errBoom
					}
					return true, nil
				},
			},
		},
		{
			name: "missing-exact-active",
			req: SearchRecordsRequest{
				Query: "target-active.zzz-sr.example", Type: dns.TypeA, MaxResults: 2, Zones: bothScopes,
				CanSeeRecord: func(_ dns.Name, _ string, owner dns.Name, _ dns.Type) (bool, error) {
					if owner.Equal(name("target-active.zzz-sr.example.")) {
						return false, errBoom
					}
					return true, nil
				},
			},
		},
		{
			name: "missing-exact-needSQLiteOwn",
			req: SearchRecordsRequest{
				Query: "merge-allow.zzz-sr.example", Type: dns.TypeA, MaxResults: 2, Zones: bothScopes, CanSeeGroup: hideHiddenGrp,
				CanSeeRecord: func(_ dns.Name, _ string, owner dns.Name, _ dns.Type) (bool, error) {
					if owner.Equal(name("merge-allow.zzz-sr.example.")) {
						return false, errBoom
					}
					return true, nil
				},
			},
		},
		{
			name: "missing-exact-disabled",
			req: SearchRecordsRequest{
				Query: "target-dis.zzz-sr.example", Type: dns.TypeA, IncludeDisabled: true, MaxResults: 2, Zones: bothScopes,
				CanSeeRecord: func(_ dns.Name, _ string, owner dns.Name, _ dns.Type) (bool, error) {
					if owner.Equal(name("target-dis.zzz-sr.example.")) {
						return false, errBoom
					}
					return true, nil
				},
			},
		},
		{
			name: "missing-exact-inactive",
			req: SearchRecordsRequest{
				Query: "target-inact.zzz-sr.example", Type: dns.TypeA, MaxResults: 2, Zones: bothScopes,
				CanSeeRecord: func(_ dns.Name, _ string, owner dns.Name, _ dns.Type) (bool, error) {
					if owner.Equal(name("target-inact.zzz-sr.example.")) {
						return false, errBoom
					}
					return true, nil
				},
			},
		},
		{
			name: "missing-exact-generate",
			req: SearchRecordsRequest{
				Query: "gen-7.zzz-sr.example", Type: dns.TypeA, MaxResults: 2, Zones: bothScopes,
				CanSeeRecord: func(_ dns.Name, _ string, owner dns.Name, _ dns.Type) (bool, error) {
					if owner.Equal(name("gen-7.zzz-sr.example.")) {
						return false, errBoom
					}
					return true, nil
				},
			},
		},
	}
	for _, tc := range errCases {
		if _, err := s.SearchRecords(t.Context(), tc.req); !errors.Is(err, errBoom) {
			t.Fatalf("SearchRecords error propagation [%s]: got %v, want %v", tc.name, err, errBoom)
		}
	}
}

func TestSearchRecordsUTF8RuneQueryLimit(t *testing.T) {
	s, err := Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	// Store a group TXT record containing 200 multibyte UTF-8 runes (split into two <=255B TXT strings
	// so DNS TXT wire encoding is valid, while the formatted record text contains 200+ runes > 255 bytes).
	utf8Chunk := strings.Repeat("é", 100)
	utf8Val200 := `"` + utf8Chunk + `" "` + utf8Chunk + `"`
	if len(utf8Val200) <= MaxSearchQueryLen || utf8.RuneCountInString(utf8Val200) > MaxSearchQueryLen {
		t.Fatalf("unexpected UTF-8 query dimensions: bytes=%d runes=%d", len(utf8Val200), utf8.RuneCountInString(utf8Val200))
	}
	createTestGroup(t, s, "utf8-grp", RecordGroupData{}, []GroupRRsetEdit{
		{Owner: "note", Type: dns.TypeTXT, TTL: 300, Records: []string{utf8Val200}},
	})

	// 200 multibyte runes (400 bytes > 255 bytes) MUST be accepted and match the group TXT value.
	res, err := s.SearchRecords(t.Context(), SearchRecordsRequest{
		Query:                   utf8Val200,
		Scope:                   SearchScopeValue,
		IncludeGroupDefinitions: true,
		Groups:                  []string{"utf8-grp"},
	})
	if err != nil {
		t.Fatalf("200-rune UTF-8 query rejected: %v", err)
	}
	if res.TotalCount != 1 || res.Items[0].Kind != SearchKindGroupRecord || res.Items[0].SourceGroup != "utf8-grp" {
		t.Fatalf("200-rune UTF-8 query result = %+v", res)
	}

	// Exact upper bounds: 255 2-byte runes (510 bytes) and 255 4-byte runes (1020 bytes) MUST succeed.
	for _, tc := range []struct {
		name string
		q    string
		mode SearchMatchMode
	}{
		{"255-ascii", strings.Repeat("a", MaxSearchQueryLen), SearchMatchAuto},
		{"255-2byte-runes", strings.Repeat("é", MaxSearchQueryLen), SearchMatchSubstring},
		{"255-4byte-runes", strings.Repeat("🔥", MaxSearchQueryLen), SearchMatchSubstring},
		{"200-utf8-wildcard", "*" + strings.Repeat("é", 198) + "*", SearchMatchAuto},
		{"200-utf8-regex", "/" + strings.Repeat("é", 198) + "/", SearchMatchAuto},
	} {
		if _, err := compileSearchMatcher(tc.q, tc.mode, SearchScopeValue); err != nil {
			t.Fatalf("compileSearchMatcher(%s) unexpected error: %v", tc.name, err)
		}
	}

	// Over-limit queries (> 255 runes or > 1020 bytes) MUST fail with ErrInvalidInput.
	for _, tc := range []struct {
		name string
		q    string
	}{
		{"256-ascii", strings.Repeat("a", MaxSearchQueryLen+1)},
		{"256-2byte-runes", strings.Repeat("é", MaxSearchQueryLen+1)},
		{"256-4byte-runes", strings.Repeat("🔥", MaxSearchQueryLen+1)},
	} {
		if _, err := s.SearchRecords(t.Context(), SearchRecordsRequest{Query: tc.q}); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("SearchRecords(%s) error = %v, want ErrInvalidInput", tc.name, err)
		}
	}
}
