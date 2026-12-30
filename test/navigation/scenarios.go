package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

type coreOpts struct {
	mainURL       string
	cap50URL      string
	caPath        string
	mainBootPass  string
	mainPermPass  string
	cap50BootPass string
	cap50PermPass string
	stateOut      string
	benchIters    int
	benchWarmup   int
}

type isolationOpts struct {
	mainURL   string
	cap50URL  string
	caPath    string
	statePath string
	logDir    string
}

func randomHexToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func runCoreScenarios(ctx context.Context, opts coreOpts, out io.Writer) error {
	hc, err := newHTTPClient(opts.caPath, 30*time.Second)
	if err != nil {
		return err
	}
	mainRest := &restClient{base: opts.mainURL, http: hc}
	cap50Rest := &restClient{base: opts.cap50URL, http: hc}
	canaries := newCanaryBook()
	canaries.add("main_boot_pass", opts.mainBootPass)
	canaries.add("main_perm_pass", opts.mainPermPass)
	canaries.add("cap50_boot_pass", opts.cap50BootPass)
	canaries.add("cap50_perm_pass", opts.cap50PermPass)

	mainCookie, err := mainRest.signInPermanent(ctx, "admin", opts.mainBootPass, opts.mainPermPass)
	if err != nil {
		return fmt.Errorf("main signIn: %w", err)
	}
	canaries.add("main_admin_cookie", mainCookie)

	mainAdminTok, err := mainRest.createToken(ctx, mainCookie, tokenOpts{
		Name: "nav-main-admin", Role: "administrator",
	})
	if err != nil {
		return err
	}
	canaries.add("main_admin_token", mainAdminTok)

	// Create 8 rotated admin bearer tokens for the RNF-02 benchmark so each token stays well below
	// the server's 20 req/s per-credential limit (specs/009) while measuring unbiased server latency.
	benchTokens := make([]string, 0, 8)
	for i := range 8 {
		tok, err := mainRest.createToken(ctx, mainCookie, tokenOpts{
			Name: fmt.Sprintf("nav-bench-%d", i), Role: "administrator",
		})
		if err != nil {
			return err
		}
		canaries.add(fmt.Sprintf("bench_token_%d", i), tok)
		benchTokens = append(benchTokens, tok)
	}

	cap50Cookie, err := cap50Rest.signInPermanent(ctx, "admin", opts.cap50BootPass, opts.cap50PermPass)
	if err != nil {
		return fmt.Errorf("cap50 signIn: %w", err)
	}
	canaries.add("cap50_admin_cookie", cap50Cookie)

	cap50Tok, err := cap50Rest.createToken(ctx, cap50Cookie, tokenOpts{
		Name: "nav-cap50-admin", Role: "administrator",
	})
	if err != nil {
		return err
	}
	canaries.add("cap50_admin_token", cap50Tok)

	if err := checkPaginationAndAllMode(ctx, mainRest, mainAdminTok, cap50Rest, cap50Tok, out); err != nil {
		return fmt.Errorf("scenario 1 (pagination & all mode): %w", err)
	}
	if err := checkDomainTree(ctx, mainRest, mainAdminTok, out); err != nil {
		return fmt.Errorf("scenario 2 (lazy domain tree): %w", err)
	}
	if err := checkGlobalSearchFunctional(ctx, mainRest, mainAdminTok, out); err != nil {
		return fmt.Errorf("scenario 3a (global search functional): %w", err)
	}
	pool := newTokenPool(benchTokens, 55*time.Millisecond)
	if _, err := runSearchBenchmark(ctx, mainRest, pool, defaultBenchCases(), opts.benchWarmup, opts.benchIters, maxSearchP99MS, out); err != nil {
		return fmt.Errorf("scenario 3b (RNF-02 benchmark): %w", err)
	}

	return saveState(opts.stateOut, &suiteState{
		MainAdminCookie: mainCookie,
		MainAdminToken:  mainAdminTok,
		BenchTokens:     benchTokens,
		Cap50AdminToken: cap50Tok,
		Canaries:        canaries.snapshot(),
	})
}

// --- Scenario 1: 500+ zones All-mode, numbered pagination, cursor compat & max_all_items=50 ---

func checkPaginationAndAllMode(ctx context.Context, mainRest *restClient, adminTok string, cap50Rest *restClient, cap50Tok string, out io.Writer) error {
	// 1a. GET /api/v1/zones?per_page=all&fields=compact returns all 505 zones in 1 call.
	code, allBody, raw, err := mainRest.getJSONMap(ctx, "/api/v1/zones?per_page=all&fields=compact", adminTok)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("GET /zones?per_page=all&fields=compact: status=%d err=%w body=%s", code, err, raw)
	}
	allItems, err := jsonSlice(allBody, "items")
	if err != nil {
		return err
	}
	totalZones, err := jsonInt(allBody, "total_count")
	if err != nil {
		return err
	}
	if len(allItems) != totalMainZones || totalZones != totalMainZones || allBody["truncated"] != false || allBody["next_cursor"] != nil {
		return fmt.Errorf("zones per_page=all got len=%d total=%d truncated=%v next=%v, want %d/%d/false/nil",
			len(allItems), totalZones, allBody["truncated"], allBody["next_cursor"], totalMainZones, totalMainZones)
	}
	if p, _ := jsonInt(allBody, "page"); p != 1 {
		return fmt.Errorf("zones per_page=all page=%d, want 1", p)
	}
	if tp, _ := jsonInt(allBody, "total_pages"); tp != 1 {
		return fmt.Errorf("zones per_page=all total_pages=%d, want 1", tp)
	}
	firstZ, err := jsonMap(allItems[0])
	if err != nil {
		return err
	}
	if _, hasSerial := firstZ["serial"]; hasSerial {
		return fmt.Errorf("fields=compact must omit full-only field serial: %v", firstZ)
	}
	for _, wantField := range []string{"name", "kind", "rrset_count", "generate_rule_count", "record_groups", "accessible_views"} {
		if _, ok := firstZ[wantField]; !ok {
			return fmt.Errorf("fields=compact missing %q: %v", wantField, firstZ)
		}
	}

	// 1b. Numbered pagination across ALL UI page sizes: 25, 50, 100, 250, 500, 1000, all.
	for _, sz := range []string{"25", "50", "100", "250", "500", "1000", "all"} {
		code, m, raw, err := mainRest.getJSONMap(ctx, "/api/v1/zones?page=1&per_page="+sz, adminTok)
		if err != nil || code != http.StatusOK {
			return fmt.Errorf("GET /zones?page=1&per_page=%s: status=%d err=%w body=%s", sz, code, err, raw)
		}
		items, err := jsonSlice(m, "items")
		if err != nil {
			return err
		}
		tc, err := jsonInt(m, "total_count")
		if err != nil || tc != totalMainZones {
			return fmt.Errorf("per_page=%s total_count=%d, want %d", sz, tc, totalMainZones)
		}
		wantLen := totalMainZones
		switch sz {
		case "25":
			wantLen = 25
		case "50":
			wantLen = 50
		case "100":
			wantLen = 100
		case "250":
			wantLen = 250
		case "500":
			wantLen = 500
		}
		if len(items) != wantLen {
			return fmt.Errorf("GET /zones?page=1&per_page=%s len=%d, want %d", sz, len(items), wantLen)
		}
	}

	// Verify page 1 and page 2 (per_page=25) are disjoint and ordered.
	_, p1, _, err := mainRest.getJSONMap(ctx, "/api/v1/zones?page=1&per_page=25&fields=compact", adminTok)
	if err != nil {
		return err
	}
	_, p2, _, err := mainRest.getJSONMap(ctx, "/api/v1/zones?page=2&per_page=25&fields=compact", adminTok)
	if err != nil {
		return err
	}
	if err := assertDisjointNamedItems("zones page 1 vs 2", p1, p2, "name"); err != nil {
		return err
	}

	// 1c. Numbered pagination & all mode on /zones/{zone}/rrsets, /record-groups, /record-groups/{group}/rrsets.
	for _, ep := range []struct {
		label    string
		path     string
		perPage  int
		wantMin  int
		nameAttr string
	}{
		{"rrsets", "/api/v1/zones/" + zonePrimary + "/rrsets", 25, 90, ""},
		{"rrsets_inherited", "/api/v1/zones/" + zonePrimary + "/rrsets?include_inherited=true", 50, 120, ""},
		{"record_groups", "/api/v1/record-groups", 25, totalMainGroups, "name"},
		{"group_rrsets", "/api/v1/record-groups/" + groupStdSite + "/rrsets", 25, 34, ""},
	} {
		sep := "?"
		if strings.Contains(ep.path, "?") {
			sep = "&"
		}
		code, pg1, raw, err := mainRest.getJSONMap(ctx, fmt.Sprintf("%s%spage=1&per_page=%d", ep.path, sep, ep.perPage), adminTok)
		if err != nil || code != http.StatusOK {
			return fmt.Errorf("%s page=1: status=%d err=%w body=%s", ep.label, code, err, raw)
		}
		tc, err := jsonInt(pg1, "total_count")
		if err != nil || tc < ep.wantMin {
			return fmt.Errorf("%s page=1 total_count=%d, want >= %d", ep.label, tc, ep.wantMin)
		}
		if pg1["next_cursor"] == nil {
			return fmt.Errorf("%s page=1 expected non-nil next_cursor (total=%d per_page=%d)", ep.label, tc, ep.perPage)
		}
		code, pg2, raw, err := mainRest.getJSONMap(ctx, fmt.Sprintf("%s%spage=2&per_page=%d", ep.path, sep, ep.perPage), adminTok)
		if err != nil || code != http.StatusOK {
			return fmt.Errorf("%s page=2: status=%d err=%w body=%s", ep.label, code, err, raw)
		}
		it2, err := jsonSlice(pg2, "items")
		if err != nil || len(it2) == 0 {
			return fmt.Errorf("%s page=2 empty", ep.label)
		}
		if ep.nameAttr != "" {
			if err := assertDisjointNamedItems(ep.label, pg1, pg2, ep.nameAttr); err != nil {
				return err
			}
		}
		code, pgAll, raw, err := mainRest.getJSONMap(ctx, fmt.Sprintf("%s%sper_page=all", ep.path, sep), adminTok)
		if err != nil || code != http.StatusOK {
			return fmt.Errorf("%s per_page=all: status=%d err=%w body=%s", ep.label, code, err, raw)
		}
		allIt, err := jsonSlice(pgAll, "items")
		if err != nil || len(allIt) != tc || pgAll["truncated"] != false || pgAll["next_cursor"] != nil {
			return fmt.Errorf("%s per_page=all got len=%d total=%d truncated=%v next=%v",
				ep.label, len(allIt), tc, pgAll["truncated"], pgAll["next_cursor"])
		}
	}

	// 1d. Mutual-exclusion & bad parameter refusals -> 400 malformed_request.
	for _, bad := range []string{
		"/api/v1/zones?page=1&cursor=abc",
		"/api/v1/zones?limit=10&per_page=20",
		"/api/v1/zones?limit=all&cursor=abc",
		"/api/v1/zones?per_page=all&page=2",
		"/api/v1/zones?per_page=0",
		"/api/v1/zones?per_page=1001",
		"/api/v1/zones?fields=bogus",
		"/api/v1/zones/" + zonePrimary + "/rrsets?page=1&cursor=abc",
		"/api/v1/record-groups?page=1&cursor=abc",
		"/api/v1/record-groups/" + groupStdSite + "/rrsets?page=1&cursor=abc",
	} {
		code, m, raw, err := mainRest.getJSONMap(ctx, bad, adminTok)
		if err != nil || code != http.StatusBadRequest || m["code"] != "malformed_request" {
			return fmt.Errorf("GET %s: status=%d code=%v err=%w body=%s (want 400 malformed_request)", bad, code, m["code"], err, raw)
		}
	}

	// 1e. Backward compatibility: cursor + limit on /api/v1/zones.
	code, cur1, raw, err := mainRest.getJSONMap(ctx, "/api/v1/zones?limit=100&fields=compact", adminTok)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("cursor page 1: status=%d err=%w body=%s", code, err, raw)
	}
	nextCur, err := jsonStr(cur1, "next_cursor")
	if err != nil || nextCur == "" {
		return fmt.Errorf("cursor page 1 missing next_cursor: %s", raw)
	}
	code, cur2, raw, err := mainRest.getJSONMap(ctx, "/api/v1/zones?limit=100&fields=compact&cursor="+url.QueryEscape(nextCur), adminTok)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("cursor page 2: status=%d err=%w body=%s", code, err, raw)
	}
	if err := assertDisjointNamedItems("zones cursor page 1 vs 2", cur1, cur2, "name"); err != nil {
		return err
	}
	if tc, _ := jsonInt(cur2, "total_count"); tc != totalMainZones {
		return fmt.Errorf("cursor page 2 total_count=%d, want %d", tc, totalMainZones)
	}

	// 1f. Second container configured with UDNS_API_MAX_ALL_ITEMS=50 -> truncated: true + real total_count!
	for _, tc := range []struct {
		label     string
		path      string
		wantTotal int
	}{
		{"cap50_zones_per_page_all", "/api/v1/zones?per_page=all&fields=compact", cap50ZoneCount},
		{"cap50_zones_limit_all", "/api/v1/zones?limit=all", cap50ZoneCount},
		{"cap50_rrsets_all", "/api/v1/zones/c00.cap.test/rrsets?per_page=all", cap50HostCount + 2},
		{"cap50_group_rrsets_all", "/api/v1/record-groups/" + groupCap50 + "/rrsets?per_page=all", cap50GroupCount},
	} {
		code, m, raw, err := cap50Rest.getJSONMap(ctx, tc.path, cap50Tok)
		if err != nil || code != http.StatusOK {
			return fmt.Errorf("%s: status=%d err=%w body=%s", tc.label, code, err, raw)
		}
		items, err := jsonSlice(m, "items")
		if err != nil {
			return err
		}
		total, err := jsonInt(m, "total_count")
		if err != nil {
			return err
		}
		if len(items) != 50 || total != tc.wantTotal || m["truncated"] != true || m["next_cursor"] != nil {
			return fmt.Errorf("%s: got len=%d total=%d truncated=%v next=%v, want 50/%d/true/nil",
				tc.label, len(items), total, m["truncated"], m["next_cursor"], tc.wantTotal)
		}
	}

	_, _ = fmt.Fprintf(out, "navigation [1/4 pagination]: 505 zones in 1 All+compact call, 25/50/100/250/500/1000/all + cursor compat + 400 guards + UDNS_API_MAX_ALL_ITEMS=50 truncation verified\n")
	return nil
}

func assertDisjointNamedItems(label string, p1, p2 map[string]any, attr string) error {
	it1, err := jsonSlice(p1, "items")
	if err != nil {
		return fmt.Errorf("%s p1: %w", label, err)
	}
	it2, err := jsonSlice(p2, "items")
	if err != nil {
		return fmt.Errorf("%s p2: %w", label, err)
	}
	seen := make(map[string]bool, len(it1))
	for _, raw := range it1 {
		m, err := jsonMap(raw)
		if err != nil {
			return err
		}
		v, err := jsonStr(m, attr)
		if err != nil {
			return err
		}
		seen[v] = true
	}
	for _, raw := range it2 {
		m, err := jsonMap(raw)
		if err != nil {
			return err
		}
		v, err := jsonStr(m, attr)
		if err != nil {
			return err
		}
		if seen[v] {
			return fmt.Errorf("%s: item %q duplicated across pages", label, v)
		}
	}
	return nil
}

// --- Scenario 2: Lazy Domain Tree (/api/v1/tree, /tree/zone/{zone}, /tree/group/{group}) ---

func checkDomainTree(ctx context.Context, rest *restClient, tok string, out io.Writer) error {
	// 2a. Root tree: virtual TLDs without empty TLDs + hosted subzone nesting (api.z000.example.com under z000.example.com).
	code, root, raw, err := rest.getJSONMap(ctx, "/api/v1/tree", tok)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("GET /tree: status=%d err=%w body=%s", code, err, raw)
	}
	tz, err := jsonInt(root, "total_zones")
	if err != nil || tz != totalMainZones {
		return fmt.Errorf("GET /tree total_zones=%d, want %d", tz, totalMainZones)
	}
	tg, err := jsonInt(root, "total_groups")
	if err != nil || tg != totalMainGroups {
		return fmt.Errorf("GET /tree total_groups=%d, want %d", tg, totalMainGroups)
	}
	tlds, err := jsonSlice(root, "tlds")
	if err != nil {
		return err
	}
	seenTLDs := make(map[string]bool, len(tlds))
	foundNestedSubzone := false
	for _, rawTLD := range tlds {
		tm, err := jsonMap(rawTLD)
		if err != nil {
			return err
		}
		tldName, err := jsonStr(tm, "tld")
		if err != nil {
			return err
		}
		zc, err := jsonInt(tm, "zone_count")
		if err != nil {
			return err
		}
		zs, err := jsonSlice(tm, "zones")
		if err != nil {
			return err
		}
		if zc <= 0 || len(zs) == 0 {
			return fmt.Errorf("empty virtual TLD %q in /tree: zone_count=%d zones=%d", tldName, zc, len(zs))
		}
		seenTLDs[tldName] = true
		if tldName == "com" {
			for _, rz := range zs {
				zm, err := jsonMap(rz)
				if err != nil {
					return err
				}
				zn, _ := jsonStr(zm, "name")
				if zn == zoneSubHosted {
					return fmt.Errorf("hosted subzone %s appeared at top level of TLD com instead of nested under %s", zoneSubHosted, zonePrimary)
				}
				if zn == zonePrimary {
					subs, err := jsonSlice(zm, "subzones")
					if err != nil {
						return fmt.Errorf("%s missing subzones array: %w", zonePrimary, err)
					}
					for _, rs := range subs {
						sm, err := jsonMap(rs)
						if err != nil {
							return err
						}
						if sn, _ := jsonStr(sm, "name"); sn == zoneSubHosted {
							foundNestedSubzone = true
						}
					}
				}
			}
		}
	}
	for _, wantTLD := range []string{"com", "net", "org", "in-addr.arpa", "navtest"} {
		if !seenTLDs[wantTLD] {
			return fmt.Errorf("GET /tree missing TLD %q (got %v)", wantTLD, seenTLDs)
		}
	}
	if !foundNestedSubzone {
		return fmt.Errorf("GET /tree did not nest hosted subzone %s under %s", zoneSubHosted, zonePrimary)
	}

	// include_disabled=false omits disabled zone z499.example.org.
	code, rootNoDis, raw, err := rest.getJSONMap(ctx, "/api/v1/tree?include_disabled=false", tok)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("GET /tree?include_disabled=false: status=%d err=%w body=%s", code, err, raw)
	}
	if tzNoDis, _ := jsonInt(rootNoDis, "total_zones"); tzNoDis != totalMainZones-1 || strings.Contains(string(raw), zoneDisabled) {
		return fmt.Errorf("GET /tree?include_disabled=false did not omit %s: total_zones=%d", zoneDisabled, tzNoDis)
	}

	// 2b. Lazy zone expansion: paginate > 50 siblings via cursor/limit on z000.example.com.
	seenChildren := make(map[string]bool)
	cursor := ""
	pages := 0
	var totalChildren int
	for range 20 {
		p := "/api/v1/tree/zone/" + zonePrimary + "?limit=25"
		if cursor != "" {
			p += "&cursor=" + url.QueryEscape(cursor)
		}
		code, zt, raw, err := rest.getJSONMap(ctx, p, tok)
		if err != nil || code != http.StatusOK {
			return fmt.Errorf("GET %s: status=%d err=%w body=%s", p, code, err, raw)
		}
		if pages == 0 {
			if gc, _ := jsonInt(zt, "generate_rule_count"); gc != 2 {
				return fmt.Errorf("GET /tree/zone/%s generate_rule_count=%d, want 2", zonePrimary, gc)
			}
			views, err := jsonSlice(zt, "views")
			if err != nil || len(views) != 3 {
				return fmt.Errorf("GET /tree/zone/%s views=%d, want 3 (@default, internal, eu)", zonePrimary, len(views))
			}
		}
		br, err := jsonMap(zt["branch"])
		if err != nil {
			return fmt.Errorf("GET %s missing branch: %w", p, err)
		}
		tc, err := jsonInt(br, "total_children")
		if err != nil {
			return err
		}
		totalChildren = tc
		kids, err := jsonSlice(br, "children")
		if err != nil {
			return err
		}
		for _, rk := range kids {
			km, err := jsonMap(rk)
			if err != nil {
				return err
			}
			lbl, err := jsonStr(km, "label")
			if err != nil {
				return err
			}
			if seenChildren[lbl] {
				return fmt.Errorf("duplicate child %q during /tree/zone cursor pagination", lbl)
			}
			seenChildren[lbl] = true
		}
		pages++
		if br["next_cursor"] == nil {
			break
		}
		cursor, err = jsonStr(br, "next_cursor")
		if err != nil || cursor == "" {
			return fmt.Errorf("invalid next_cursor in /tree/zone: %s", raw)
		}
	}
	if totalChildren <= 50 || len(seenChildren) != totalChildren || pages < 3 {
		return fmt.Errorf("/tree/zone/%s pagination: total=%d collected=%d pages=%d (want >50 siblings, exact match, >=3 pages)",
			zonePrimary, totalChildren, len(seenChildren), pages)
	}

	// Lazy multi-level expansion: k8s -> prod.k8s -> app.prod.k8s.
	code, k8sRes, raw, err := rest.getJSONMap(ctx, "/api/v1/tree/zone/"+zonePrimary+"?prefix=k8s&depth=1", tok)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("GET /tree/zone prefix=k8s: status=%d err=%w body=%s", code, err, raw)
	}
	k8sBr, err := jsonMap(k8sRes["branch"])
	if err != nil {
		return err
	}
	k8sKids, err := jsonSlice(k8sBr, "children")
	if err != nil || len(k8sKids) != 1 {
		return fmt.Errorf("prefix=k8s children=%d, want 1 (prod): %s", len(k8sKids), raw)
	}
	prodNode, err := jsonMap(k8sKids[0])
	if err != nil {
		return err
	}
	if prodNode["relative_name"] != "prod.k8s" || prodNode["has_children"] != true {
		return fmt.Errorf("prefix=k8s child unexpected: %v", prodNode)
	}

	code, prodRes, raw, err := rest.getJSONMap(ctx, "/api/v1/tree/zone/"+zonePrimary+"?prefix=prod.k8s&depth=1", tok)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("GET /tree/zone prefix=prod.k8s: status=%d err=%w body=%s", code, err, raw)
	}
	prodBr, err := jsonMap(prodRes["branch"])
	if err != nil {
		return err
	}
	prodKids, err := jsonSlice(prodBr, "children")
	if err != nil || len(prodKids) != 2 {
		return fmt.Errorf("prefix=prod.k8s children=%d, want 2 (app, svc): %s", len(prodKids), raw)
	}
	if !strings.Contains(string(raw), `"app.prod.k8s.z000.example.com"`) ||
		!strings.Contains(string(raw), `"192.0.2.200"`) ||
		!strings.Contains(string(raw), `"2001:db8:cafe::1"`) {
		return fmt.Errorf("prefix=prod.k8s missing app/svc leaf records: %s", raw)
	}

	// Direct vs inherited group records (std-site-01) and view + disabled checks.
	code, _, rawInh, err := rest.getJSONMap(ctx, "/api/v1/tree/zone/"+zonePrimary+"?prefix=cdn&include_inherited=true", tok)
	if err != nil || code != http.StatusOK || !strings.Contains(string(rawInh), `"origin":"group"`) || !strings.Contains(string(rawInh), groupStdSite) {
		return fmt.Errorf("prefix=cdn include_inherited=true failed: status=%d err=%w body=%s", code, err, rawInh)
	}
	code, noInh, rawNoInh, err := rest.getJSONMap(ctx, "/api/v1/tree/zone/"+zonePrimary+"?prefix=cdn&include_inherited=false", tok)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("prefix=cdn include_inherited=false: status=%d err=%w body=%s", code, err, rawNoInh)
	}
	noInhBr, err := jsonMap(noInh["branch"])
	if err != nil {
		return err
	}
	if recs, _ := jsonSlice(noInhBr, "records"); len(recs) != 0 {
		return fmt.Errorf("prefix=cdn include_inherited=false should omit group records: %s", rawNoInh)
	}

	// Named views ("internal" with $GENERATE rule & "eu").
	code, intTree, rawInt, err := rest.getJSONMap(ctx, "/api/v1/tree/zone/"+zonePrimary+"?view=internal&limit=200", tok)
	if err != nil || code != http.StatusOK || !strings.Contains(string(rawInt), `"int-only"`) {
		return fmt.Errorf("view=internal tree failed: status=%d err=%w body=%s", code, err, rawInt)
	}
	if gc, _ := jsonInt(intTree, "generate_rule_count"); gc != 1 {
		return fmt.Errorf("view=internal generate_rule_count=%d, want 1", gc)
	}
	code, _, rawEU, err := rest.getJSONMap(ctx, "/api/v1/tree/zone/"+zonePrimary+"?view=eu&limit=200", tok)
	if err != nil || code != http.StatusOK || !strings.Contains(string(rawEU), `"eu-only"`) {
		return fmt.Errorf("view=eu tree failed: status=%d err=%w body=%s", code, err, rawEU)
	}

	// Disabled host visibility toggle.
	code, _, rawDisOn, err := rest.getJSONMap(ctx, "/api/v1/tree/zone/"+zonePrimary+"?prefix=disabled-host&include_disabled=true", tok)
	if err != nil || code != http.StatusOK || !strings.Contains(string(rawDisOn), `"192.0.2.250"`) {
		return fmt.Errorf("disabled-host include_disabled=true failed: %s", rawDisOn)
	}
	code, disOff, rawDisOff, err := rest.getJSONMap(ctx, "/api/v1/tree/zone/"+zonePrimary+"?prefix=disabled-host&include_disabled=false", tok)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("disabled-host include_disabled=false failed: status=%d err=%w", code, err)
	}
	if br, err := jsonMap(disOff["branch"]); err == nil {
		if recs, _ := jsonSlice(br, "records"); len(recs) != 0 {
			return fmt.Errorf("disabled-host include_disabled=false should hide disabled record: %s", rawDisOff)
		}
	}

	// 2c. Group tree: paginate std-site-01 records + verify linked_zones.
	seenGrpRecs := make(map[string]bool)
	gCursor := ""
	var totalGrpRecs int
	var linkedZonesText string
	for range 10 {
		p := "/api/v1/tree/group/" + groupStdSite + "?limit=20"
		if gCursor != "" {
			p += "&cursor=" + url.QueryEscape(gCursor)
		}
		code, gt, raw, err := rest.getJSONMap(ctx, p, tok)
		if err != nil || code != http.StatusOK {
			return fmt.Errorf("GET %s: status=%d err=%w body=%s", p, code, err, raw)
		}
		totalGrpRecs, err = jsonInt(gt, "total_records")
		if err != nil {
			return err
		}
		if linkedZonesText == "" {
			linkedZonesText = string(raw)
		}
		recs, err := jsonSlice(gt, "records")
		if err != nil {
			return err
		}
		for _, rr := range recs {
			rm, err := jsonMap(rr)
			if err != nil {
				return err
			}
			key := fmt.Sprintf("%v/%v", rm["name"], rm["type"])
			if seenGrpRecs[key] {
				return fmt.Errorf("duplicate group tree record %q", key)
			}
			seenGrpRecs[key] = true
		}
		if gt["next_cursor"] == nil {
			break
		}
		gCursor, err = jsonStr(gt, "next_cursor")
		if err != nil || gCursor == "" {
			return fmt.Errorf("invalid group tree cursor: %s", raw)
		}
	}
	if totalGrpRecs != 34 || len(seenGrpRecs) != 34 {
		return fmt.Errorf("/tree/group/%s: total=%d collected=%d, want 34", groupStdSite, totalGrpRecs, len(seenGrpRecs))
	}
	for _, wantZone := range []string{zonePrimary, zoneOverride, zoneGroup3, zoneTenantB} {
		if !strings.Contains(linkedZonesText, wantZone) {
			return fmt.Errorf("/tree/group/%s linked_zones missing %s", groupStdSite, wantZone)
		}
	}

	_, _ = fmt.Fprintf(out, "navigation [2/4 tree]: 5 virtual TLDs (0 empty), hosted subzone nesting, %d-sibling cursor pagination (%d pages), lazy k8s->prod->app, group/view/$GENERATE & /tree/group verified\n",
		totalChildren, pages)
	return nil
}

// --- Scenario 3a: Global Search Functional Coverage + 422 invalid_regex + Linear RE2 ReDoS ---

func checkGlobalSearchFunctional(ctx context.Context, rest *restClient, tok string, out io.Writer) error {
	// 1. match=auto: exact prioritized at index 0 + /regex/ + wildcard auto-detection.
	code, autoFQDN, raw, err := rest.getJSONMap(ctx, "/api/v1/search/records?q="+url.QueryEscape("web-01.staging."+zonePrimary), tok)
	if err != nil || code != http.StatusOK || autoFQDN["effective_match_mode"] != "auto" {
		return fmt.Errorf("search auto FQDN: status=%d err=%w body=%s", code, err, raw)
	}
	items, err := jsonSlice(autoFQDN, "items")
	if err != nil || len(items) == 0 {
		return fmt.Errorf("search auto FQDN empty: %s", raw)
	}
	first, err := jsonMap(items[0])
	if err != nil || first["exact_match"] != true || first["fqdn"] != "web-01.staging."+zonePrimary {
		return fmt.Errorf("search auto FQDN did not prioritize exact match at index 0: %s", raw)
	}

	code, autoRe, raw, err := rest.getJSONMap(ctx, "/api/v1/search/records?q="+url.QueryEscape(`/^web-[0-9]{2}\.staging\.z000\.example\.com$/`), tok)
	if err != nil || code != http.StatusOK || autoRe["effective_match_mode"] != "regex" {
		return fmt.Errorf("search auto /regex/: status=%d err=%w body=%s", code, err, raw)
	}
	if tc, _ := jsonInt(autoRe, "total_count"); tc < 1 {
		return fmt.Errorf("search auto /regex/ returned 0: %s", raw)
	}

	code, autoWild, raw, err := rest.getJSONMap(ctx, "/api/v1/search/records?q="+url.QueryEscape("*.staging."+zonePrimary), tok)
	if err != nil || code != http.StatusOK || autoWild["effective_match_mode"] != "wildcard" {
		return fmt.Errorf("search auto wildcard: status=%d err=%w body=%s", code, err, raw)
	}
	if tc, _ := jsonInt(autoWild, "total_count"); tc < 1 {
		return fmt.Errorf("search auto wildcard returned 0: %s", raw)
	}

	// 2. match=exact (uppercase + trailing dot), substring, wildcard.
	code, exRes, raw, err := rest.getJSONMap(ctx, "/api/v1/search/records?q="+url.QueryEscape("WEB-01.STAGING."+strings.ToUpper(zonePrimary)+".")+"&match=exact", tok)
	if err != nil || code != http.StatusOK || exRes["effective_match_mode"] != "exact" {
		return fmt.Errorf("search exact: status=%d err=%w body=%s", code, err, raw)
	}
	if tc, _ := jsonInt(exRes, "total_count"); tc < 1 {
		return fmt.Errorf("search exact returned 0: %s", raw)
	}

	code, subRes, raw, err := rest.getJSONMap(ctx, "/api/v1/search/records?q=prod.k8s&match=substring&zone="+zonePrimary+"&view=@default", tok)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("search substring: status=%d err=%w body=%s", code, err, raw)
	}
	if tc, _ := jsonInt(subRes, "total_count"); tc != 2 {
		return fmt.Errorf("search substring prod.k8s total_count=%d, want 2 (%s)", tc, raw)
	}

	code, wRes, raw, err := rest.getJSONMap(ctx, "/api/v1/search/records?q="+url.QueryEscape("*.prod.k8s.z00?.example.com")+"&match=wildcard&view=@default", tok)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("search wildcard: status=%d err=%w body=%s", code, err, raw)
	}
	if tc, _ := jsonInt(wRes, "total_count"); tc != 2 {
		return fmt.Errorf("search wildcard total_count=%d, want 2 (%s)", tc, raw)
	}

	// 3. RE2 regex case-insensitive default vs (?-i) case-sensitive on TXT value.
	code, reCI, raw, err := rest.getJSONMap(ctx, "/api/v1/search/records?q=mixedcasevalue&match=regex&scope=value&zone="+zonePrimary+"&view=@default", tok)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("search regex CI: status=%d err=%w body=%s", code, err, raw)
	}
	if tc, _ := jsonInt(reCI, "total_count"); tc != 1 {
		return fmt.Errorf("search regex CI total_count=%d, want 1 (%s)", tc, raw)
	}
	code, reCSMatch, raw, err := rest.getJSONMap(ctx, "/api/v1/search/records?q="+url.QueryEscape("(?-i)MixedCaseValue")+"&match=regex&scope=value&zone="+zonePrimary+"&view=@default", tok)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("search regex (?-i) match: status=%d err=%w body=%s", code, err, raw)
	}
	if tc, _ := jsonInt(reCSMatch, "total_count"); tc != 1 {
		return fmt.Errorf("search regex (?-i) MixedCaseValue total_count=%d, want 1 (%s)", tc, raw)
	}
	code, reCSMiss, raw, err := rest.getJSONMap(ctx, "/api/v1/search/records?q="+url.QueryEscape("(?-i)mixedcasevalue")+"&match=regex&scope=value&zone="+zonePrimary+"&view=@default", tok)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("search regex (?-i) miss: status=%d err=%w body=%s", code, err, raw)
	}
	if tc, _ := jsonInt(reCSMiss, "total_count"); tc != 0 {
		return fmt.Errorf("search regex (?-i) mixedcasevalue total_count=%d, want 0 (%s)", tc, raw)
	}

	// 4. scope=value, scope=both, and filters: type, zone, view, source (direct, group, generate), include_disabled.
	code, valRes, raw, err := rest.getJSONMap(ctx, "/api/v1/search/records?q=198.51.100.42&scope=value", tok)
	if err != nil || code != http.StatusOK || !strings.Contains(string(raw), `"matched_on":"value"`) || !strings.Contains(string(raw), "web-01.staging."+zonePrimary) {
		return fmt.Errorf("search scope=value IP failed: status=%d err=%w body=%s", code, err, raw)
	}
	if tc, _ := jsonInt(valRes, "total_count"); tc < 1 {
		return fmt.Errorf("search scope=value total_count=%d", tc)
	}

	code, bothRes, raw, err := rest.getJSONMap(ctx, "/api/v1/search/records?q="+url.QueryEscape("2001:db8:cafe::1")+"&scope=both&type=AAAA&zone="+zonePrimary+"&view=@default", tok)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("search scope=both type=AAAA: status=%d err=%w body=%s", code, err, raw)
	}
	if tc, _ := jsonInt(bothRes, "total_count"); tc != 1 {
		return fmt.Errorf("search scope=both type=AAAA total_count=%d, want 1 (%s)", tc, raw)
	}

	code, viewRes, raw, err := rest.getJSONMap(ctx, "/api/v1/search/records?q=int-only&view=internal&zone="+zonePrimary, tok)
	if err != nil || code != http.StatusOK || !strings.Contains(string(raw), `"view":"internal"`) {
		return fmt.Errorf("search view=internal failed: status=%d err=%w body=%s", code, err, raw)
	}
	if tc, _ := jsonInt(viewRes, "total_count"); tc != 1 {
		return fmt.Errorf("search view=internal total_count=%d, want 1", tc)
	}

	// source=group returns inherited zone records (origin="group", source_group="std-site-01")
	// AND group definition (kind="group_record").
	code, grpRes, raw, err := rest.getJSONMap(ctx, "/api/v1/search/records?q=cdn&source=group", tok)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("search source=group failed: status=%d err=%w body=%s", code, err, raw)
	}
	grpStr := string(raw)
	if !strings.Contains(grpStr, `"origin":"group"`) ||
		!strings.Contains(grpStr, `"source_group":"`+groupStdSite+`"`) ||
		!strings.Contains(grpStr, `"kind":"group_record"`) {
		return fmt.Errorf("search source=group missing origin/source_group/group_record: %s", grpStr)
	}
	if tc, _ := jsonInt(grpRes, "total_count"); tc < 4 {
		return fmt.Errorf("search source=group total_count=%d, want >= 4", tc)
	}

	// Explicit zone override of a group record (cdn on z001.example.com): origin="direct", overridden=true, zero dup.
	code, grpOv, raw, err := rest.getJSONMap(ctx, "/api/v1/search/records?q=cdn."+zoneOverride+"&zone="+zoneOverride+"&view=@default", tok)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("search group override cdn.%s: status=%d err=%w body=%s", zoneOverride, code, err, raw)
	}
	if tc, _ := jsonInt(grpOv, "total_count"); tc != 1 || !strings.Contains(string(raw), `"origin":"direct"`) ||
		!strings.Contains(string(raw), `"overridden":true`) || !strings.Contains(string(raw), `"203.0.113.55"`) {
		return fmt.Errorf("group override cdn.%s unexpected: %s", zoneOverride, raw)
	}

	// source=direct excludes group & generate records.
	code, dirRes, raw, err := rest.getJSONMap(ctx, "/api/v1/search/records?q=cdn&source=direct&zone="+zonePrimary+"&view=@default", tok)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("search source=direct failed: status=%d err=%w body=%s", code, err, raw)
	}
	if tc, _ := jsonInt(dirRes, "total_count"); tc != 0 {
		return fmt.Errorf("search source=direct unexpectedly returned inherited group record: %s", raw)
	}

	// source=generate: range rule (dyn-7) + linked_pair CIDR rule (pool-198-51-100-129).
	code, gen1, raw, err := rest.getJSONMap(ctx, "/api/v1/search/records?q=dyn-7."+zonePrimary+"&source=generate", tok)
	if err != nil || code != http.StatusOK || !strings.Contains(string(raw), `"origin":"generate"`) || !strings.Contains(string(raw), `"192.0.2.7"`) {
		return fmt.Errorf("search source=generate dyn-7 failed: status=%d err=%w body=%s", code, err, raw)
	}
	if tc, _ := jsonInt(gen1, "total_count"); tc != 1 {
		return fmt.Errorf("search source=generate dyn-7 total_count=%d, want 1", tc)
	}

	code, gen2, raw, err := rest.getJSONMap(ctx, "/api/v1/search/records?q=pool-198-51-100-129."+zonePrimary+"&source=generate", tok)
	if err != nil || code != http.StatusOK || !strings.Contains(string(raw), fwdGenRuleID) || !strings.Contains(string(raw), `"198.51.100.129"`) {
		return fmt.Errorf("search source=generate linked_pair failed: status=%d err=%w body=%s", code, err, raw)
	}
	if tc, _ := jsonInt(gen2, "total_count"); tc != 1 {
		return fmt.Errorf("search source=generate linked_pair total_count=%d, want 1", tc)
	}

	// Explicit override zero-duplication: dyn-5.z000.example.com MUST return ONLY the explicit direct override!
	code, ovRes, raw, err := rest.getJSONMap(ctx, "/api/v1/search/records?q=dyn-5."+zonePrimary+"&zone="+zonePrimary+"&view=@default", tok)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("search override dyn-5: status=%d err=%w body=%s", code, err, raw)
	}
	if tc, _ := jsonInt(ovRes, "total_count"); tc != 1 || !strings.Contains(string(raw), `"origin":"direct"`) ||
		!strings.Contains(string(raw), `"192.0.2.254"`) || strings.Contains(string(raw), `"origin":"generate"`) {
		return fmt.Errorf("override dyn-5 duplicated or wrong origin: %s", raw)
	}

	// include_disabled=true vs false.
	code, disOn, raw, err := rest.getJSONMap(ctx, "/api/v1/search/records?q=disabled-host."+zonePrimary+"&include_disabled=true&zone="+zonePrimary+"&view=@default", tok)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("search disabled-host true: status=%d err=%w body=%s", code, err, raw)
	}
	if tc, _ := jsonInt(disOn, "total_count"); tc != 1 {
		return fmt.Errorf("search disabled-host true total_count=%d, want 1", tc)
	}
	code, disOff, raw, err := rest.getJSONMap(ctx, "/api/v1/search/records?q=disabled-host."+zonePrimary+"&include_disabled=false&zone="+zonePrimary+"&view=@default", tok)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("search disabled-host false: status=%d err=%w body=%s", code, err, raw)
	}
	if tc, _ := jsonInt(disOff, "total_count"); tc != 0 {
		return fmt.Errorf("search disabled-host false total_count=%d, want 0 (%s)", tc, raw)
	}

	// 5. 422 invalid_regex without echoing raw pattern!
	for _, badRe := range []string{"[unclosed-secret-re", "(?=lookahead-secret)", `(a)\1`} {
		code, errMap, raw, err := rest.getJSONMap(ctx, "/api/v1/search/records?q="+url.QueryEscape(badRe)+"&match=regex", tok)
		if err != nil || code != http.StatusUnprocessableEntity || errMap["code"] != "invalid_regex" {
			return fmt.Errorf("invalid regex %q: status=%d code=%v err=%w body=%s (want 422 invalid_regex)", badRe, code, errMap["code"], err, raw)
		}
		if strings.Contains(string(raw), badRe) {
			return fmt.Errorf("422 invalid_regex echoed raw pattern %q in response: %s", badRe, raw)
		}
	}

	// 6. Linear-time RE2 ReDoS proof: catastrophic PCRE pattern (a+)+$ completes cleanly in <= 150 ms!
	for _, redos := range []string{"(a+)+$", "^(a+)+b$"} {
		t0 := time.Now()
		code, _, raw, err := rest.getJSONMap(ctx, "/api/v1/search/records?q="+url.QueryEscape(redos)+"&match=regex", tok)
		elapsed := time.Since(t0)
		if err != nil || code != http.StatusOK {
			return fmt.Errorf("ReDoS RE2 %q: status=%d err=%w body=%s", redos, code, err, raw)
		}
		if elapsed > 150*time.Millisecond {
			return fmt.Errorf("ReDoS RE2 %q took %s (> 150 ms)", redos, elapsed)
		}
	}

	_, _ = fmt.Fprintf(out, "navigation [3a/4 search]: auto/exact/substring/wildcard/regex(RE2 + (?-i))/value/both, filters, groups, $GENERATE zero-dup override, 422 no-echo & linear ReDoS verified\n")
	return nil
}

// --- Scenario 4: Multi-Tenant Isolation, views_mode="explicit", record_rules, D-0067, acme_only & Audit Export ---

func runIsolationScenarios(ctx context.Context, opts isolationOpts, out io.Writer) error {
	st, err := loadState(opts.statePath)
	if err != nil {
		return err
	}
	hc, err := newHTTPClient(opts.caPath, 30*time.Second)
	if err != nil {
		return err
	}
	mainRest := &restClient{base: opts.mainURL, http: hc}
	cap50Rest := &restClient{base: opts.cap50URL, http: hc}
	canaries := newCanaryBook()
	for k, v := range st.Canaries {
		canaries.add(k, v)
	}

	// Provision Tenant B user over the live HTTPS API with debug logging active so every secret
	// enters the request/auth pipeline and is verified absent by the zero-leak log scanner!
	tbRand, err := randomHexToken(6)
	if err != nil {
		return err
	}
	tbInitPass := "TbInit-" + tbRand
	tbPermPass := "TbPerm-" + tbRand
	canaries.add("tenantb_init_pass", tbInitPass)
	canaries.add("tenantb_perm_pass", tbPermPass)

	const tbUser = "tenantb-nav"
	code, raw, _, err := mainRest.doJSON(ctx, http.MethodPost, "/api/v1/users", st.MainAdminCookie, "", "", "", map[string]any{
		"username":      tbUser,
		"email":         tbUser + "@tenant-b.example.net",
		"administrator": false,
		"password":      tbInitPass,
	})
	if err != nil || code != http.StatusCreated {
		return fmt.Errorf("create %s: status=%d err=%w body=%s", tbUser, code, err, raw)
	}

	// Grant Tenant B:
	// 1. tenant-b.example.net: views_mode="explicit", @default=none, internal=viewer (eu=none)
	// 2. rules-c.example.org: views_mode="all", record_rules ONLY *.allowed.rules-c.example.org (A)
	// 3. 100.51.198.in-addr.arpa: viewer (reverse-only for D-0067 linked_pair check!)
	// 4. std-site-01: viewer (NO permission on private-a-group or hidden-merge-group!)
	perms := []struct {
		path string
		body map[string]any
	}{
		{
			path: "/api/v1/users/" + tbUser + "/permissions/" + zoneTenantB,
			body: map[string]any{
				"role":       "viewer",
				"views_mode": "explicit",
				"views": []map[string]any{
					{"view": "@default", "role": "none"},
					{"view": "internal", "role": "viewer"},
				},
			},
		},
		{
			path: "/api/v1/users/" + tbUser + "/permissions/" + zoneRulesC,
			body: map[string]any{
				"role":       "viewer",
				"views_mode": "all",
				"record_rules": []map[string]any{
					{"pattern": "*.allowed." + zoneRulesC, "types": []string{"A"}},
				},
			},
		},
		{
			path: "/api/v1/users/" + tbUser + "/permissions/" + zoneReverse,
			body: map[string]any{"role": "viewer"},
		},
		{
			path: "/api/v1/users/" + tbUser + "/group-permissions/" + groupStdSite,
			body: map[string]any{"role": "viewer"},
		},
	}
	for _, p := range perms {
		code, raw, _, err := mainRest.doJSON(ctx, http.MethodPut, p.path, st.MainAdminCookie, "", "", "*", p.body)
		if err != nil || (code != http.StatusOK && code != http.StatusCreated) {
			return fmt.Errorf("PUT %s: status=%d err=%w body=%s", p.path, code, err, raw)
		}
	}

	tbCookie, err := mainRest.signInPermanent(ctx, tbUser, tbInitPass, tbPermPass)
	if err != nil {
		return fmt.Errorf("signIn %s: %w", tbUser, err)
	}
	canaries.add("tenantb_cookie", tbCookie)

	tbTok, err := mainRest.createToken(ctx, tbCookie, tokenOpts{
		Name: "nav-tenantb-tok", Role: "viewer", RecordGroups: []string{groupStdSite},
	})
	if err != nil {
		return err
	}
	canaries.add("tenantb_token", tbTok)

	acmeTok, err := mainRest.createToken(ctx, st.MainAdminCookie, tokenOpts{
		Name: "nav-acme-only", Role: "editor", Zones: []string{zonePrimary}, ACMEOnly: true, ACMEName: "app." + zonePrimary,
	})
	if err != nil {
		return err
	}
	canaries.add("acme_only_token", acmeTok)

	// --- Tenant B Isolation Assertions ---
	forbiddenSubstrings := []string{
		zonePrimary, zoneOverride, zoneSubHosted, zoneTenantAExt, "navtest",
		groupPrivateA, groupHiddenMerge,
		"def-secret", "192.0.2.111",
		"tb-eu-hidden", "198.51.100.222",
		"secret.denied", "secret-a", "secret-grp-rec", "203.0.113.200",
		fwdGenRuleID,
	}
	assertNoLeak := func(label string, raw []byte) error {
		s := string(raw)
		for _, f := range forbiddenSubstrings {
			if strings.Contains(s, f) {
				return fmt.Errorf("%s leaked forbidden Tenant A/hidden string %q in response: %s", label, f, s)
			}
		}
		return nil
	}

	// 1. GET /api/v1/zones?per_page=all&fields=compact -> ONLY 3 visible zones, zero leaks!
	code, tbZones, raw, err := mainRest.getJSONMap(ctx, "/api/v1/zones?per_page=all&fields=compact", tbTok)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("tenantB /zones: status=%d err=%w body=%s", code, err, raw)
	}
	if err := assertNoLeak("tenantB /zones", raw); err != nil {
		return err
	}
	tbZoneItems, err := jsonSlice(tbZones, "items")
	if err != nil || len(tbZoneItems) != 3 {
		return fmt.Errorf("tenantB /zones len=%d, want 3: %s", len(tbZoneItems), raw)
	}
	if tc, _ := jsonInt(tbZones, "total_count"); tc != 3 {
		return fmt.Errorf("tenantB /zones total_count=%d, want 3", tc)
	}
	gotNames := make([]string, 0, 3)
	for _, rz := range tbZoneItems {
		zm, err := jsonMap(rz)
		if err != nil {
			return err
		}
		zn, _ := jsonStr(zm, "name")
		gotNames = append(gotNames, zn)
		if zn == zoneTenantB {
			if zm["default_view_role"] != nil {
				return fmt.Errorf("tenantB %s default_view_role must be null: %v", zoneTenantB, zm)
			}
			av, err := jsonSlice(zm, "accessible_views")
			if err != nil || len(av) != 1 || av[0] != "internal" {
				return fmt.Errorf("tenantB %s accessible_views=%v, want [internal]", zoneTenantB, av)
			}
		}
	}
	slices.Sort(gotNames)
	wantNames := []string{zoneReverse, zoneRulesC, zoneTenantB}
	slices.Sort(wantNames)
	if !slices.Equal(gotNames, wantNames) {
		return fmt.Errorf("tenantB /zones = %v, want %v", gotNames, wantNames)
	}

	// 2. GET /api/v1/tree -> 3 zones, 1 group, NO com/navtest TLDs, NO private-a-group!
	code, tbTree, raw, err := mainRest.getJSONMap(ctx, "/api/v1/tree", tbTok)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("tenantB /tree: status=%d err=%w body=%s", code, err, raw)
	}
	if err := assertNoLeak("tenantB /tree", raw); err != nil {
		return err
	}
	if tz, _ := jsonInt(tbTree, "total_zones"); tz != 3 {
		return fmt.Errorf("tenantB /tree total_zones=%d, want 3", tz)
	}
	if tg, _ := jsonInt(tbTree, "total_groups"); tg != 1 {
		return fmt.Errorf("tenantB /tree total_groups=%d, want 1", tg)
	}
	if strings.Contains(string(raw), `"tld":"com"`) || strings.Contains(string(raw), `"eu"`) {
		return fmt.Errorf("tenantB /tree leaked forbidden TLD com or view eu: %s", raw)
	}

	// 3. /api/v1/tree/zone/* & /tree/group/* isolation.
	code, _, raw, err = mainRest.getJSONMap(ctx, "/api/v1/tree/zone/"+zonePrimary, tbTok)
	if err != nil || code != http.StatusNotFound {
		return fmt.Errorf("tenantB /tree/zone/%s: status=%d err=%w body=%s (want 404)", zonePrimary, code, err, raw)
	}
	code, m, raw, err := mainRest.getJSONMap(ctx, "/api/v1/tree/zone/"+zoneTenantB+"?view=@default", tbTok)
	if err != nil || code != http.StatusForbidden || m["code"] != "view_access_denied" {
		return fmt.Errorf("tenantB /tree/zone/%s?view=@default: status=%d code=%v err=%w body=%s (want 403 view_access_denied)", zoneTenantB, code, m["code"], err, raw)
	}
	code, _, raw, err = mainRest.getJSONMap(ctx, "/api/v1/tree/zone/"+zoneTenantB+"?view=eu", tbTok)
	if err != nil || code != http.StatusNotFound {
		return fmt.Errorf("tenantB /tree/zone/%s?view=eu: status=%d err=%w body=%s (want 404)", zoneTenantB, code, err, raw)
	}
	code, _, raw, err = mainRest.getJSONMap(ctx, "/api/v1/tree/zone/"+zoneTenantB+"?view=internal", tbTok)
	if err != nil || code != http.StatusOK || !strings.Contains(string(raw), `"tb-int"`) {
		return fmt.Errorf("tenantB /tree/zone/%s?view=internal failed: status=%d err=%w body=%s", zoneTenantB, code, err, raw)
	}
	if err := assertNoLeak("tenantB /tree/zone/tenant-b internal", raw); err != nil {
		return err
	}

	// record_rules isolation on Zone C: ONLY allowed -> ok.allowed, ZERO denied/other!
	code, rcTree, raw, err := mainRest.getJSONMap(ctx, "/api/v1/tree/zone/"+zoneRulesC+"?depth=2", tbTok)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("tenantB /tree/zone/%s: status=%d err=%w body=%s", zoneRulesC, code, err, raw)
	}
	if err := assertNoLeak("tenantB /tree/zone/rules-c", raw); err != nil {
		return err
	}
	if !strings.Contains(string(raw), `"ok.allowed"`) || strings.Contains(string(raw), `"other"`) || strings.Contains(string(raw), `"denied"`) {
		return fmt.Errorf("tenantB /tree/zone/%s record_rules mismatch: %s", zoneRulesC, raw)
	}
	rcBr, err := jsonMap(rcTree["branch"])
	if err != nil {
		return err
	}
	if tc, _ := jsonInt(rcBr, "total_children"); tc != 1 {
		return fmt.Errorf("tenantB /tree/zone/%s total_children=%d, want 1", zoneRulesC, tc)
	}

	// Private group 404 + D-0067 linked_zones filtering on std-site-01!
	code, _, raw, err = mainRest.getJSONMap(ctx, "/api/v1/tree/group/"+groupPrivateA, tbTok)
	if err != nil || code != http.StatusNotFound {
		return fmt.Errorf("tenantB /tree/group/%s: status=%d err=%w body=%s (want 404)", groupPrivateA, code, err, raw)
	}
	code, tbGrpTree, raw, err := mainRest.getJSONMap(ctx, "/api/v1/tree/group/"+groupStdSite, tbTok)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("tenantB /tree/group/%s: status=%d err=%w body=%s", groupStdSite, code, err, raw)
	}
	if err := assertNoLeak("tenantB /tree/group/std-site-01", raw); err != nil {
		return err
	}
	lz, err := jsonSlice(tbGrpTree, "linked_zones")
	if err != nil || len(lz) != 1 || !strings.Contains(string(raw), zoneTenantB) {
		return fmt.Errorf("tenantB /tree/group/%s D-0067 linked_zones=%v (want ONLY %s/internal)", groupStdSite, lz, zoneTenantB)
	}

	// 4. GET /api/v1/search/records isolation + ZERO ORACLE + D-0067 redaction!
	// Zero-oracle exact FQDN & out-of-scope zone/view probes MUST return 200 OK with items:[], total_count:0!
	for _, zeroPath := range []string{
		"/api/v1/search/records?q=" + url.QueryEscape("web-01.staging."+zonePrimary) + "&match=exact",
		"/api/v1/search/records?q=h00000&zone=" + zonePrimary,
		"/api/v1/search/records?q=secret-a&zone=" + zoneTenantAExt,
		"/api/v1/search/records?q=def-secret&zone=" + zoneTenantB + "&view=@default",
		"/api/v1/search/records?q=tb-eu-hidden&zone=" + zoneTenantB + "&view=eu",
		"/api/v1/search/records?q=secret.denied." + zoneRulesC + "&match=exact",
		"/api/v1/search/records?q=198.51.100.42&scope=value",
		"/api/v1/search/records?q=192.0.2.111&scope=value",
		"/api/v1/search/records?q=198.51.100.222&scope=value",
		"/api/v1/search/records?q=203.0.113.200&scope=value",
		"/api/v1/search/records?q=secret-grp-rec",
	} {
		code, zm, raw, err := mainRest.getJSONMap(ctx, zeroPath, tbTok)
		if err != nil || code != http.StatusOK {
			return fmt.Errorf("tenantB zero-oracle %s: status=%d err=%w body=%s (want 200)", zeroPath, code, err, raw)
		}
		items, err := jsonSlice(zm, "items")
		if err != nil {
			return err
		}
		if tc, _ := jsonInt(zm, "total_count"); tc != 0 || len(items) != 0 {
			return fmt.Errorf("tenantB zero-oracle %s leaked %d items: %s", zeroPath, tc, raw)
		}
	}

	// Broad wildcard (*) and regex (.*) searches MUST NEVER leak Tenant A, @default, eu, denied rules, or hidden groups!
	for _, broad := range []string{
		"/api/v1/search/records?q=*&match=wildcard&per_page=500",
		"/api/v1/search/records?q=.*&match=regex&per_page=500",
		"/api/v1/search/records?q=.*&match=regex&scope=both&per_page=500",
	} {
		code, bm, raw, err := mainRest.getJSONMap(ctx, broad, tbTok)
		if err != nil || code != http.StatusOK {
			return fmt.Errorf("tenantB broad search %s: status=%d err=%w body=%s", broad, code, err, raw)
		}
		if err := assertNoLeak("tenantB "+broad, raw); err != nil {
			return err
		}
		if tc, _ := jsonInt(bm, "total_count"); tc == 0 {
			return fmt.Errorf("tenantB broad search %s unexpectedly returned 0", broad)
		}
	}

	// Positive Tenant B checks + D-0067 merged_from & inherited linked_pair generate_rule_id redaction!
	code, tbMerge, raw, err := mainRest.getJSONMap(ctx, "/api/v1/search/records?q=shared-txt&zone="+zoneTenantB+"&view=internal", tbTok)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("tenantB merged_from search: status=%d err=%w body=%s", code, err, raw)
	}
	if err := assertNoLeak("tenantB merged_from", raw); err != nil {
		return err
	}
	if tc, _ := jsonInt(tbMerge, "total_count"); tc != 1 || !strings.Contains(string(raw), groupStdSite) {
		return fmt.Errorf("tenantB merged_from expected std-site-01 only: %s", raw)
	}

	code, tbRevGen, raw, err := mainRest.getJSONMap(ctx, "/api/v1/search/records?q=129."+zoneReverse+"&source=generate", tbTok)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("tenantB reverse linked_pair search: status=%d err=%w body=%s", code, err, raw)
	}
	if strings.Contains(string(raw), fwdGenRuleID) {
		return fmt.Errorf("D-0067 leaked forward generate_rule_id %q in reverse search: %s", fwdGenRuleID, raw)
	}
	revItems, err := jsonSlice(tbRevGen, "items")
	if err != nil || len(revItems) != 1 {
		return fmt.Errorf("tenantB reverse linked_pair expected 1 match: %s", raw)
	}
	revItem, err := jsonMap(revItems[0])
	if err != nil {
		return err
	}
	if revItem["zone"] != zoneReverse || revItem["inherited_pair"] != true {
		return fmt.Errorf("tenantB reverse linked_pair unexpected item: %v", revItem)
	}
	rid, err := jsonStr(revItem, "generate_rule_id")
	if err != nil || !strings.HasPrefix(rid, "paired-") || strings.Contains(rid, fwdGenRuleID) {
		return fmt.Errorf("D-0067 failed to sanitize inherited generate_rule_id: got %q (%s)", rid, raw)
	}

	// 5. acme_only refused with 403 credential_not_accepted on /tree* and /search/records!
	for _, p := range []string{
		"/api/v1/tree",
		"/api/v1/tree/zone/" + zonePrimary,
		"/api/v1/tree/group/" + groupStdSite,
		"/api/v1/search/records?q=web",
	} {
		code, em, raw, err := mainRest.getJSONMap(ctx, p, acmeTok)
		if err != nil || code != http.StatusForbidden || em["code"] != "credential_not_accepted" {
			return fmt.Errorf("acme_only GET %s: status=%d code=%v err=%w body=%s (want 403 credential_not_accepted)", p, code, em["code"], err, raw)
		}
	}

	// Export audit_log & access_log from BOTH containers so scan-secrets inspects them alongside container/file logs!
	if err := exportAuditAndAccessLogs(ctx, mainRest, st.MainAdminToken, "nav-main", opts.logDir); err != nil {
		return fmt.Errorf("export main audit/access logs: %w", err)
	}
	if err := exportAuditAndAccessLogs(ctx, cap50Rest, st.Cap50AdminToken, "nav-cap50", opts.logDir); err != nil {
		return fmt.Errorf("export cap50 audit/access logs: %w", err)
	}

	st.Canaries = canaries.snapshot()
	if err := saveState(opts.statePath, st); err != nil {
		return err
	}

	_, _ = fmt.Fprintf(out, "navigation [4/4 isolation]: multi-tenant explicit-view (@default==none), record_rules, D-0067 (linked_zones + merged_from + paired-* generate_rule_id), acme_only 403 & zero-oracle verified\n")
	return nil
}
