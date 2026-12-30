package main

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestNavigationCLIAndHelpers(t *testing.T) {
	tmp := t.TempDir()
	pkiDir := filepath.Join(tmp, "pki")

	var out bytes.Buffer
	if err := runMain(t.Context(), []string{"cert", "-dir", pkiDir, "-hosts", "nav-main,127.0.0.1"}, &out); err != nil {
		t.Fatalf("cert: %v", err)
	}
	for _, f := range []string{"ca.crt", "ca.key", "server.crt", "server.key"} {
		if st, err := os.Stat(filepath.Join(pkiDir, f)); err != nil || st.Size() == 0 {
			t.Fatalf("missing PKI file %s: err=%v", f, err)
		}
	}

	// CLI usage / missing required flags error paths.
	for _, args := range [][]string{
		nil,
		{"unknown"},
		{"cert"},
		{"seed"},
		{"seed", "-dir", filepath.Join(tmp, "badseed"), "-mode", "invalid"},
		{"run-core"},
		{"run-isolation"},
		{"scan-secrets"},
		{"scan-secrets", "-dir", tmp, "-secret-file", "badformat"},
	} {
		if err := runMain(t.Context(), args, io.Discard); err == nil {
			t.Errorf("expected error for args %v", args)
		}
	}

	// Test offline seeding for both "main" (small scale for fast unit test) and "cap50".
	mainDir := filepath.Join(tmp, "seed-main")
	if err := os.MkdirAll(mainDir, 0o700); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := runMain(t.Context(), []string{"seed", "-dir", mainDir, "-mode", "main", "-bulk-zones", "5", "-hosts-per-zone", "10"}, &out); err != nil {
		t.Fatalf("seed main: %v", err)
	}
	dbMain, err := store.Open(t.Context(), mainDir)
	if err != nil {
		t.Fatalf("open seeded main store: %v", err)
	}
	if got := len(dbMain.ZoneInfos()); got != 10 {
		_ = dbMain.Close()
		t.Fatalf("seeded main zones = %d, want 10 (5 bulk + 5 dedicated)", got)
	}
	if got := len(dbMain.RecordGroups("")); got != totalMainGroups {
		_ = dbMain.Close()
		t.Fatalf("seeded main groups = %d, want %d", got, totalMainGroups)
	}
	_ = dbMain.Close()

	capDir := filepath.Join(tmp, "seed-cap50")
	if err := os.MkdirAll(capDir, 0o700); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := runMain(t.Context(), []string{"seed", "-dir", capDir, "-mode", "cap50"}, &out); err != nil {
		t.Fatalf("seed cap50: %v", err)
	}
	dbCap, err := store.Open(t.Context(), capDir)
	if err != nil {
		t.Fatalf("open seeded cap50 store: %v", err)
	}
	if got := len(dbCap.ZoneInfos()); got != cap50ZoneCount {
		_ = dbCap.Close()
		t.Fatalf("seeded cap50 zones = %d, want %d", got, cap50ZoneCount)
	}
	_ = dbCap.Close()

	// Test bulkZoneName across all 3 TLD buckets (.com, .net, .org).
	if got := bulkZoneName(0); got != "z000.example.com" {
		t.Fatalf("bulkZoneName(0) = %q", got)
	}
	if got := bulkZoneName(350); got != "z350.example.net" {
		t.Fatalf("bulkZoneName(350) = %q", got)
	}
	if got := bulkZoneName(499); got != "z499.example.org" {
		t.Fatalf("bulkZoneName(499) = %q", got)
	}

	// Test proc-mem (pass, exceed limit, bad number, missing file).
	origPaths := cgroupMemPaths
	t.Cleanup(func() { cgroupMemPaths = origPaths })
	memFile := filepath.Join(tmp, "memory.peak")
	if err := os.WriteFile(memFile, []byte("104857600\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cgroupMemPaths = []string{memFile}
	out.Reset()
	if err := runMain(t.Context(), []string{"proc-mem", "-label", "unit", "-max-mib", "256"}, &out); err != nil {
		t.Fatalf("proc-mem pass: %v", err)
	}
	if err := runMain(t.Context(), []string{"proc-mem", "-label", "unit", "-max-mib", "50"}, io.Discard); err == nil {
		t.Fatal("expected proc-mem failure when exceeding limit")
	}
	if err := os.WriteFile(memFile, []byte("not-a-number\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runMain(t.Context(), []string{"proc-mem", "-label", "unit", "-max-mib", "256"}, io.Discard); err == nil {
		t.Fatal("expected proc-mem parse error")
	}
	cgroupMemPaths = []string{filepath.Join(tmp, "missing-peak")}
	if err := runMain(t.Context(), []string{"proc-mem", "-label", "unit", "-max-mib", "256"}, io.Discard); err == nil {
		t.Fatal("expected proc-mem missing file error")
	}

	// Test scan-secrets (clean pass + secret leak detection + secret file formats).
	logDir := filepath.Join(tmp, "scanlogs")
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cleanLog := filepath.Join(logDir, "service.log")
	if err := os.WriteFile(cleanLog, []byte("2026-12-30 INFO started server ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	masterKeyFile := filepath.Join(tmp, "master.key")
	if err := os.WriteFile(masterKeyFile, []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	stFile := filepath.Join(tmp, "state.json")
	if err := saveState(stFile, &suiteState{
		Canaries: map[string]string{"unit_tok": "nav-canary-secret-token-value"},
	}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NAV_SECRET_UNIT", "nav-env-canary-value")
	out.Reset()
	if err := runMain(t.Context(), []string{
		"scan-secrets",
		"-state", stFile,
		"-dir", logDir,
		"-secret-file", "srv_key=" + filepath.Join(pkiDir, "server.key"),
		"-secret-file", "master=" + masterKeyFile,
	}, &out); err != nil {
		t.Fatalf("scan-secrets clean: %v", err)
	}
	if !strings.Contains(out.String(), "0 leaks") {
		t.Fatalf("scan-secrets output unexpected: %s", out.String())
	}
	// Inject a leak and verify scan-secrets catches it!
	if err := os.WriteFile(filepath.Join(logDir, "leak.log"), []byte("oops nav-canary-secret-token-value leaked\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runMain(t.Context(), []string{"scan-secrets", "-state", stFile, "-dir", logDir}, io.Discard); err == nil || !strings.Contains(err.Error(), "SECRET LEAK DETECTED") {
		t.Fatalf("expected SECRET LEAK DETECTED, got: %v", err)
	}

	// Helpers: percentileMS, tokenPool, assertDisjointNamedItems, json helpers.
	if got := percentileMS(nil, 0.99); got != 0 {
		t.Fatalf("percentileMS(nil) = %v", got)
	}
	if got := percentileMS([]time.Duration{1 * time.Millisecond, 5 * time.Millisecond, 10 * time.Millisecond}, 0.99); got != 10 {
		t.Fatalf("percentileMS = %v, want 10", got)
	}
	pool := newTokenPool([]string{"t1", "t2"}, time.Millisecond)
	t1, err := pool.acquire(t.Context())
	if err != nil || t1 != "t1" {
		t.Fatalf("pool acquire 1 = %q, %v", t1, err)
	}
	t2, err := pool.acquire(t.Context())
	if err != nil || t2 != "t2" {
		t.Fatalf("pool acquire 2 = %q, %v", t2, err)
	}
	t3, err := pool.acquire(t.Context())
	if err != nil || t3 != "t1" {
		t.Fatalf("pool acquire 3 = %q, %v", t3, err)
	}
	if err := assertDisjointNamedItems("dup", map[string]any{"items": []any{map[string]any{"name": "a"}}}, map[string]any{"items": []any{map[string]any{"name": "a"}}}, "name"); err == nil {
		t.Fatal("expected duplicate item error")
	}
	if _, err := jsonInt(map[string]any{"x": "str"}, "x"); err == nil {
		t.Fatal("expected jsonInt error")
	}
	if _, err := jsonStr(map[string]any{"x": 1}, "x"); err == nil {
		t.Fatal("expected jsonStr error")
	}
	if _, err := jsonSlice(map[string]any{"x": 1}, "x"); err == nil {
		t.Fatal("expected jsonSlice error")
	}
	if _, err := jsonMap("nope"); err == nil {
		t.Fatal("expected jsonMap error")
	}
	if _, err := newHTTPClient(filepath.Join(tmp, "missing-ca.crt"), time.Second); err == nil {
		t.Fatal("expected newHTTPClient error for missing CA")
	}
}

func writeJSON(t *testing.T, w http.ResponseWriter, status int, v any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		t.Errorf("encode JSON: %v", err)
	}
}

func TestNavigationRunCoreAndIsolationAgainstMockServers(t *testing.T) {
	tmp := t.TempDir()
	stateFile := filepath.Join(tmp, "state.json")
	logDir := filepath.Join(tmp, "logs-export")

	mainSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")

		// Auth & provisioning endpoints.
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/session":
			http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: "nav-mock-session-cookie-1234", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			writeJSON(t, w, http.StatusOK, map[string]any{"must_change_password": true})
			return
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/me/password":
			writeJSON(t, w, http.StatusOK, map[string]any{"must_change_password": false})
			return
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/tokens":
			var body struct {
				Name     string `json:"name"`
				ACMEOnly bool   `json:"acme_only"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			sec := "tok-" + body.Name + "-secret-123456"
			if body.ACMEOnly {
				sec = "tok-acme-only-secret-123456"
			} else if body.Name == "nav-tenantb-tok" {
				sec = "tok-tenantb-secret-123456"
			}
			writeJSON(t, w, http.StatusCreated, map[string]any{"token": map[string]any{"id": "1", "version": "v1"}, "secret": sec})
			return
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/users":
			writeJSON(t, w, http.StatusCreated, map[string]any{"username": "tenantb-nav"})
			return
		case r.Method == http.MethodPut && (strings.Contains(r.URL.Path, "/permissions/") || strings.Contains(r.URL.Path, "/group-permissions/")):
			writeJSON(t, w, http.StatusCreated, map[string]any{})
			return
		case r.Method == http.MethodGet && (r.URL.Path == "/api/v1/audit" || r.URL.Path == "/api/v1/access-log"):
			writeJSON(t, w, http.StatusOK, map[string]any{"items": []any{map[string]any{"action": "ok"}}, "next_cursor": nil})
			return
		}

		// acme_only refusals on /tree* and /search/records.
		if tok == "tok-acme-only-secret-123456" {
			writeJSON(t, w, http.StatusForbidden, map[string]any{"code": "credential_not_accepted"})
			return
		}

		// Common pagination invalid-param guard.
		if (q.Has("page") && q.Has("cursor")) ||
			(q.Get("limit") == "10" && q.Get("per_page") == "20") ||
			(q.Get("limit") == "all" && q.Has("cursor")) ||
			(q.Get("per_page") == "all" && q.Get("page") == "2") ||
			q.Get("per_page") == "0" || q.Get("per_page") == "1001" || q.Get("fields") == "bogus" {
			writeJSON(t, w, http.StatusBadRequest, map[string]any{"code": "malformed_request"})
			return
		}

		isTenantB := tok == "tok-tenantb-secret-123456"

		switch r.URL.Path {
		case "/api/v1/zones":
			if isTenantB {
				writeJSON(t, w, http.StatusOK, map[string]any{
					"items": []map[string]any{
						{"name": zoneReverse, "kind": "primary", "default_view_role": "viewer", "accessible_views": []string{}},
						{"name": zoneRulesC, "kind": "primary", "default_view_role": "viewer", "accessible_views": []string{}},
						{"name": zoneTenantB, "kind": "primary", "default_view_role": nil, "accessible_views": []string{"internal"}},
					},
					"total_count": 3, "page": 1, "per_page": 3, "total_pages": 1, "truncated": false, "next_cursor": nil,
				})
				return
			}
			perPage := q.Get("per_page")
			pageNum, _ := strconv.Atoi(q.Get("page"))
			if pageNum <= 0 {
				pageNum = 1
			}
			limit := totalMainZones
			switch perPage {
			case "25", "50", "100", "250", "500":
				limit, _ = strconv.Atoi(perPage)
			case "1000", "all":
				limit = totalMainZones
			default:
				if l := q.Get("limit"); l != "" {
					limit, _ = strconv.Atoi(l)
				}
			}
			offset := (pageNum - 1) * limit
			if q.Get("cursor") != "" {
				offset = limit
			}
			end := min(offset+limit, totalMainZones)
			items := make([]map[string]any, 0, max(end-offset, 0))
			for i := offset; i < end; i++ {
				items = append(items, map[string]any{
					"name": fmt.Sprintf("z%03d.example.com", i), "kind": "primary",
					"rrset_count": 99, "generate_rule_count": 0, "record_groups": []string{}, "accessible_views": []string{},
				})
			}
			var nextCur any
			if end < totalMainZones && perPage != "all" {
				nextCur = "cur-page-2"
			}
			tp := (totalMainZones + limit - 1) / limit
			if perPage == "all" {
				tp = 1
			}
			writeJSON(t, w, http.StatusOK, map[string]any{
				"items": items, "total_count": totalMainZones, "page": pageNum, "per_page": len(items),
				"total_pages": tp, "truncated": false, "next_cursor": nextCur,
			})

		case "/api/v1/zones/" + zonePrimary + "/rrsets":
			total := 99
			if q.Get("include_inherited") == "true" {
				total = 134
			}
			wantLen := total
			var nextCur any
			if pp := q.Get("per_page"); pp != "" && pp != "all" {
				wantLen, _ = strconv.Atoi(pp)
				if q.Get("page") == "1" {
					nextCur = "rr-cur-2"
				}
			}
			items := make([]map[string]any, wantLen)
			for i := range items {
				items[i] = map[string]any{"name": fmt.Sprintf("r%d", i), "type": "A"}
			}
			writeJSON(t, w, http.StatusOK, map[string]any{
				"items": items, "total_count": total, "truncated": false, "next_cursor": nextCur,
			})

		case "/api/v1/record-groups":
			total := totalMainGroups
			pageNum, _ := strconv.Atoi(q.Get("page"))
			if pageNum <= 0 {
				pageNum = 1
			}
			limit := total
			if pp := q.Get("per_page"); pp != "" && pp != "all" {
				limit, _ = strconv.Atoi(pp)
			}
			offset := (pageNum - 1) * limit
			end := min(offset+limit, total)
			items := make([]map[string]any, 0, end-offset)
			for i := offset; i < end; i++ {
				items = append(items, map[string]any{"name": fmt.Sprintf("grp-%02d", i)})
			}
			var nextCur any
			if end < total && q.Get("per_page") != "all" {
				nextCur = "rg-cur-2"
			}
			writeJSON(t, w, http.StatusOK, map[string]any{
				"items": items, "total_count": total, "truncated": false, "next_cursor": nextCur,
			})

		case "/api/v1/record-groups/" + groupStdSite + "/rrsets":
			total := 34
			limit := total
			var nextCur any
			if pp := q.Get("per_page"); pp != "" && pp != "all" {
				limit, _ = strconv.Atoi(pp)
				if q.Get("page") == "1" {
					nextCur = "gr-cur-2"
				}
			}
			items := make([]map[string]any, min(limit, total))
			for i := range items {
				items[i] = map[string]any{"name": fmt.Sprintf("g%02d", i), "type": "A"}
			}
			writeJSON(t, w, http.StatusOK, map[string]any{
				"items": items, "total_count": total, "truncated": false, "next_cursor": nextCur,
			})

		case "/api/v1/tree":
			if isTenantB {
				writeJSON(t, w, http.StatusOK, map[string]any{
					"tlds": []map[string]any{
						{"tld": "in-addr.arpa", "zone_count": 1, "zones": []map[string]any{{"name": zoneReverse}}},
						{"tld": "net", "zone_count": 1, "zones": []map[string]any{{"name": zoneTenantB, "accessible_views": []string{"internal"}}}},
						{"tld": "org", "zone_count": 1, "zones": []map[string]any{{"name": zoneRulesC}}},
					},
					"record_groups": []map[string]any{{"name": groupStdSite}},
					"total_zones":   3, "total_groups": 1,
				})
				return
			}
			tz := totalMainZones
			if q.Get("include_disabled") == "false" {
				tz = totalMainZones - 1
			}
			writeJSON(t, w, http.StatusOK, map[string]any{
				"tlds": []map[string]any{
					{"tld": "com", "zone_count": 301, "zones": []map[string]any{{"name": zonePrimary, "subzones": []map[string]any{{"name": zoneSubHosted}}}}},
					{"tld": "in-addr.arpa", "zone_count": 1, "zones": []map[string]any{{"name": zoneReverse}}},
					{"tld": "navtest", "zone_count": 1, "zones": []map[string]any{{"name": zoneTenantAExt}}},
					{"tld": "net", "zone_count": 101, "zones": []map[string]any{{"name": zoneTenantB}}},
					{"tld": "org", "zone_count": 101, "zones": []map[string]any{{"name": zoneRulesC}}},
				},
				"record_groups": []map[string]any{{"name": groupStdSite}},
				"total_zones":   tz, "total_groups": totalMainGroups,
			})

		case "/api/v1/tree/zone/" + zonePrimary:
			if isTenantB {
				writeJSON(t, w, http.StatusNotFound, map[string]any{"code": "not_found"})
				return
			}
			switch {
			case q.Get("prefix") == "k8s":
				writeJSON(t, w, http.StatusOK, map[string]any{
					"branch": map[string]any{
						"children": []map[string]any{{"label": "prod", "relative_name": "prod.k8s", "has_children": true}},
					},
				})
			case q.Get("prefix") == "prod.k8s":
				writeJSON(t, w, http.StatusOK, map[string]any{
					"branch": map[string]any{
						"children": []map[string]any{
							{"label": "app", "relative_name": "app.prod.k8s", "fqdn": "app.prod.k8s." + zonePrimary, "records": []map[string]any{{"type": "A", "preview": []string{"192.0.2.200"}, "origin": "direct"}}},
							{"label": "svc", "relative_name": "svc.prod.k8s", "fqdn": "svc.prod.k8s." + zonePrimary, "records": []map[string]any{{"type": "AAAA", "preview": []string{"2001:db8:cafe::1"}, "origin": "direct"}}},
						},
					},
				})
			case q.Get("prefix") == "cdn":
				if q.Get("include_inherited") == "false" {
					writeJSON(t, w, http.StatusOK, map[string]any{"branch": map[string]any{"records": []any{}}})
				} else {
					writeJSON(t, w, http.StatusOK, map[string]any{"branch": map[string]any{"records": []map[string]any{{"type": "A", "origin": "group", "source_group": groupStdSite}}}})
				}
			case q.Get("prefix") == "disabled-host":
				if q.Get("include_disabled") == "false" {
					writeJSON(t, w, http.StatusOK, map[string]any{"branch": map[string]any{"records": []any{}}})
				} else {
					writeJSON(t, w, http.StatusOK, map[string]any{"branch": map[string]any{"records": []map[string]any{{"type": "A", "disabled": true, "preview": []string{"192.0.2.250"}}}}})
				}
			case q.Get("view") == "internal":
				writeJSON(t, w, http.StatusOK, map[string]any{"generate_rule_count": 1, "branch": map[string]any{"children": []map[string]any{{"label": "int-only"}}}})
			case q.Get("view") == "eu":
				writeJSON(t, w, http.StatusOK, map[string]any{"generate_rule_count": 0, "branch": map[string]any{"children": []map[string]any{{"label": "eu-only"}}}})
			default:
				const totalKids = 60
				offset := 0
				if c := q.Get("cursor"); c != "" {
					offset, _ = strconv.Atoi(c)
				}
				end := min(offset+25, totalKids)
				kids := make([]map[string]any, 0, end-offset)
				for i := offset; i < end; i++ {
					kids = append(kids, map[string]any{"label": fmt.Sprintf("h%05d", i)})
				}
				var nextCur any
				if end < totalKids {
					nextCur = strconv.Itoa(end)
				}
				writeJSON(t, w, http.StatusOK, map[string]any{
					"generate_rule_count": 2,
					"views":               []map[string]any{{"name": "@default"}, {"name": "internal"}, {"name": "eu"}},
					"linked_groups":       []string{groupStdSite},
					"branch":              map[string]any{"total_children": totalKids, "children": kids, "next_cursor": nextCur},
				})
			}

		case "/api/v1/tree/zone/" + zoneTenantB:
			switch q.Get("view") {
			case "@default":
				writeJSON(t, w, http.StatusForbidden, map[string]any{"code": "view_access_denied"})
			case "eu":
				writeJSON(t, w, http.StatusNotFound, map[string]any{"code": "not_found"})
			default:
				writeJSON(t, w, http.StatusOK, map[string]any{"branch": map[string]any{"children": []map[string]any{{"label": "tb-int"}}}})
			}

		case "/api/v1/tree/zone/" + zoneRulesC:
			writeJSON(t, w, http.StatusOK, map[string]any{
				"branch": map[string]any{
					"total_children": 1,
					"children":       []map[string]any{{"label": "allowed", "children": []map[string]any{{"label": "ok", "relative_name": "ok.allowed"}}}},
				},
			})

		case "/api/v1/tree/group/" + groupPrivateA:
			writeJSON(t, w, http.StatusNotFound, map[string]any{"code": "not_found"})

		case "/api/v1/tree/group/" + groupStdSite:
			if isTenantB {
				writeJSON(t, w, http.StatusOK, map[string]any{
					"total_records": 34,
					"records":       []map[string]any{{"name": "cdn", "type": "A"}},
					"linked_zones":  []map[string]any{{"zone": zoneTenantB, "view": "internal", "position": 0}},
				})
				return
			}
			const totalRecs = 34
			offset := 0
			if c := q.Get("cursor"); c != "" {
				offset, _ = strconv.Atoi(c)
			}
			end := min(offset+20, totalRecs)
			recs := make([]map[string]any, 0, end-offset)
			for i := offset; i < end; i++ {
				recs = append(recs, map[string]any{"name": fmt.Sprintf("g%02d", i), "type": "A"})
			}
			var nextCur any
			if end < totalRecs {
				nextCur = strconv.Itoa(end)
			}
			writeJSON(t, w, http.StatusOK, map[string]any{
				"total_records": totalRecs,
				"records":       recs,
				"next_cursor":   nextCur,
				"linked_zones": []map[string]any{
					{"zone": zonePrimary}, {"zone": zoneOverride}, {"zone": zoneGroup3}, {"zone": zoneTenantB, "view": "internal"},
				},
			})

		case "/api/v1/search/records":
			query := q.Get("q")
			match := q.Get("match")
			scope := q.Get("scope")
			source := q.Get("source")
			if match == "regex" && (strings.Contains(query, "[unclosed") || strings.Contains(query, "(?=") || strings.Contains(query, `\1`)) {
				writeJSON(t, w, http.StatusUnprocessableEntity, map[string]any{"code": "invalid_regex", "detail": "The regular expression is invalid."})
				return
			}
			if isTenantB {
				switch {
				case query == "shared-txt":
					writeJSON(t, w, http.StatusOK, map[string]any{
						"items": []map[string]any{{"name": "shared-txt", "merged_from": []string{groupStdSite}}}, "total_count": 1,
					})
				case strings.Contains(query, zoneReverse) && source == "generate":
					writeJSON(t, w, http.StatusOK, map[string]any{
						"items": []map[string]any{{"name": "129", "zone": zoneReverse, "origin": "generate", "inherited_pair": true, "generate_rule_id": "paired-abcdef0123456789"}}, "total_count": 1,
					})
				case query == "*" || query == ".*":
					writeJSON(t, w, http.StatusOK, map[string]any{
						"items": []map[string]any{{"name": "tb-int", "zone": zoneTenantB, "view": "internal"}}, "total_count": 1,
					})
				default:
					writeJSON(t, w, http.StatusOK, map[string]any{"items": []any{}, "total_count": 0})
				}
				return
			}

			// Admin search responses covering functional tests & benchmark classes.
			switch {
			case query == "h00050.z250.example.com":
				writeJSON(t, w, http.StatusOK, map[string]any{"items": []map[string]any{{"name": "h00050"}}, "total_count": 1, "effective_match_mode": "exact"})
			case query == "h00050.z25":
				writeJSON(t, w, http.StatusOK, map[string]any{"items": []map[string]any{{"name": "h00050"}}, "total_count": 10, "effective_match_mode": "substring"})
			case query == "h0005?.z25*.example.com":
				writeJSON(t, w, http.StatusOK, map[string]any{"items": []map[string]any{{"name": "h00050"}}, "total_count": 100, "effective_match_mode": "wildcard"})
			case strings.HasPrefix(query, "^h0005"):
				writeJSON(t, w, http.StatusOK, map[string]any{"items": []map[string]any{{"name": "h00050"}}, "total_count": 60, "effective_match_mode": "regex"})
			case strings.HasPrefix(query, "/^web-"):
				writeJSON(t, w, http.StatusOK, map[string]any{"items": []map[string]any{{"name": "web-01.staging"}}, "total_count": 1, "effective_match_mode": "regex"})
			case strings.HasPrefix(query, "*.staging."):
				writeJSON(t, w, http.StatusOK, map[string]any{"items": []map[string]any{{"name": "web-01.staging"}}, "total_count": 1, "effective_match_mode": "wildcard"})
			case strings.EqualFold(strings.TrimSuffix(query, "."), "web-01.staging."+zonePrimary):
				eff := match
				if eff == "" {
					eff = "auto"
				}
				writeJSON(t, w, http.StatusOK, map[string]any{
					"items": []map[string]any{{"fqdn": "web-01.staging." + zonePrimary, "exact_match": true}}, "total_count": 1, "effective_match_mode": eff,
				})
			case query == "prod.k8s" || query == "*.prod.k8s.z00?.example.com":
				writeJSON(t, w, http.StatusOK, map[string]any{"items": []map[string]any{{"name": "app.prod.k8s"}, {"name": "svc.prod.k8s"}}, "total_count": 2})
			case query == "(?-i)mixedcasevalue":
				writeJSON(t, w, http.StatusOK, map[string]any{"items": []any{}, "total_count": 0})
			case query == "mixedcasevalue" || query == "(?-i)MixedCaseValue":
				writeJSON(t, w, http.StatusOK, map[string]any{"items": []map[string]any{{"name": "case-rec"}}, "total_count": 1})
			case query == "198.51.100.42" && scope == "value":
				writeJSON(t, w, http.StatusOK, map[string]any{
					"items": []map[string]any{{"fqdn": "web-01.staging." + zonePrimary, "matched_on": "value"}}, "total_count": 1,
				})
			case query == "2001:db8:cafe::1":
				writeJSON(t, w, http.StatusOK, map[string]any{"items": []map[string]any{{"name": "svc.prod.k8s"}}, "total_count": 1})
			case query == "int-only":
				writeJSON(t, w, http.StatusOK, map[string]any{"items": []map[string]any{{"name": "int-only", "view": "internal"}}, "total_count": 1})
			case query == "cdn" && source == "group":
				writeJSON(t, w, http.StatusOK, map[string]any{
					"items": []map[string]any{
						{"kind": "zone_record", "origin": "group", "source_group": groupStdSite, "overridden": true},
						{"kind": "group_record", "origin": "group", "source_group": groupStdSite},
						{"kind": "zone_record", "origin": "group", "source_group": groupStdSite},
						{"kind": "zone_record", "origin": "group", "source_group": groupStdSite},
					},
					"total_count": 4,
				})
			case query == "cdn."+zoneOverride:
				writeJSON(t, w, http.StatusOK, map[string]any{"items": []map[string]any{{"origin": "direct", "overridden": true, "records": []string{"203.0.113.55"}}}, "total_count": 1})
			case query == "cdn" && source == "direct":
				writeJSON(t, w, http.StatusOK, map[string]any{"items": []any{}, "total_count": 0})
			case query == "dyn-7."+zonePrimary:
				writeJSON(t, w, http.StatusOK, map[string]any{"items": []map[string]any{{"origin": "generate", "records": []string{"192.0.2.7"}}}, "total_count": 1})
			case query == "pool-198-51-100-129."+zonePrimary:
				writeJSON(t, w, http.StatusOK, map[string]any{"items": []map[string]any{{"origin": "generate", "generate_rule_id": fwdGenRuleID, "records": []string{"198.51.100.129"}}}, "total_count": 1})
			case query == "dyn-5."+zonePrimary:
				writeJSON(t, w, http.StatusOK, map[string]any{"items": []map[string]any{{"origin": "direct", "records": []string{"192.0.2.254"}}}, "total_count": 1})
			case query == "disabled-host."+zonePrimary:
				if q.Get("include_disabled") == "false" {
					writeJSON(t, w, http.StatusOK, map[string]any{"items": []any{}, "total_count": 0})
				} else {
					writeJSON(t, w, http.StatusOK, map[string]any{"items": []map[string]any{{"disabled": true}}, "total_count": 1})
				}
			default:
				writeJSON(t, w, http.StatusOK, map[string]any{"items": []any{}, "total_count": 0})
			}

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mainSrv.Close()

	cap50MockTok := strings.Repeat("c", 16)
	cap50Srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/session":
			http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: "cap50-session-cookie-1234", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			writeJSON(t, w, http.StatusOK, map[string]any{"must_change_password": false})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/tokens":
			writeJSON(t, w, http.StatusCreated, map[string]any{"token": map[string]any{"id": "1"}, "secret": cap50MockTok})
		case r.URL.Path == "/api/v1/zones":
			writeJSON(t, w, http.StatusOK, map[string]any{"items": make([]map[string]any, 50), "total_count": cap50ZoneCount, "truncated": true, "next_cursor": nil})
		case r.URL.Path == "/api/v1/zones/c00.cap.test/rrsets":
			writeJSON(t, w, http.StatusOK, map[string]any{"items": make([]map[string]any, 50), "total_count": cap50HostCount + 2, "truncated": true, "next_cursor": nil})
		case r.URL.Path == "/api/v1/record-groups/"+groupCap50+"/rrsets":
			writeJSON(t, w, http.StatusOK, map[string]any{"items": make([]map[string]any, 50), "total_count": cap50GroupCount, "truncated": true, "next_cursor": nil})
		case r.URL.Path == "/api/v1/audit" || r.URL.Path == "/api/v1/access-log":
			writeJSON(t, w, http.StatusOK, map[string]any{"items": []any{}, "next_cursor": nil})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer cap50Srv.Close()

	var caBundle bytes.Buffer
	for _, s := range []*httptest.Server{mainSrv, cap50Srv} {
		_ = pem.Encode(&caBundle, &pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
	}
	caPath := filepath.Join(tmp, "bundle.crt")
	if err := os.WriteFile(caPath, caBundle.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := runMain(t.Context(), []string{
		"run-core",
		"-main-url", mainSrv.URL,
		"-cap50-url", cap50Srv.URL,
		"-ca", caPath,
		"-main-boot-pass", "MainBootPass-2026!",
		"-main-perm-pass", "MainPermPass-2026!",
		"-cap50-boot-pass", "CapBootPass-2026!",
		"-cap50-perm-pass", "CapPermPass-2026!",
		"-state-out", stateFile,
		"-bench-warmup", "1",
		"-bench-iters", "2",
	}, &out); err != nil {
		t.Fatalf("run-core against mock servers failed: %v\n%s", err, out.String())
	}

	out.Reset()
	if err := runMain(t.Context(), []string{
		"run-isolation",
		"-main-url", mainSrv.URL,
		"-cap50-url", cap50Srv.URL,
		"-ca", caPath,
		"-state", stateFile,
		"-log-dir", logDir,
	}, &out); err != nil {
		t.Fatalf("run-isolation against mock servers failed: %v\n%s", err, out.String())
	}

	// Confirm exported audit/access logs exist and pass scan-secrets with 0 leaks.
	out.Reset()
	if err := runMain(t.Context(), []string{
		"scan-secrets",
		"-state", stateFile,
		"-dir", logDir,
	}, &out); err != nil {
		t.Fatalf("scan-secrets on exported mock logs failed: %v", err)
	}

	// Confirm benchmark fails objectively if server latency exceeds threshold!
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(15 * time.Millisecond)
		writeJSON(t, w, http.StatusOK, map[string]any{"total_count": 1})
	}))
	defer slowSrv.Close()
	if _, err := runSearchBenchmark(
		t.Context(),
		&restClient{base: slowSrv.URL, http: slowSrv.Client()},
		newTokenPool([]string{"tok"}, 0),
		[]searchBenchCase{{Label: "slow", Query: "a", Match: "exact", Scope: "name", MinCount: 1}},
		0, 2, 5.0, io.Discard,
	); err == nil || !strings.Contains(err.Error(), "RNF-02 FAILED") {
		t.Fatalf("expected RNF-02 FAILED on slow server, got: %v", err)
	}
}
