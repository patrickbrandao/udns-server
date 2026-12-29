package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/server"
	"github.com/patrickbrandao/udns-server/internal/store"
)

type stubPeerUnsupportedSigner struct {
	st server.DNSSECStatus
}

func (s stubPeerUnsupportedSigner) Status(store.Key) (server.DNSSECStatus, error) {
	return s.st, nil
}

func (s stubPeerUnsupportedSigner) Change(context.Context, store.DNSSECChange) (store.Result, error) {
	return store.Result{}, nil
}

func TestWave2AMCPDNSSECPeerPublishedUnsupported(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	x.Signer = stubPeerUnsupportedSigner{
		st: server.DNSSECStatus{
			DNSSEC:                   store.DNSSEC{State: store.DNSSECActive, Denial: store.DenialNSEC3},
			Denial:                   store.DenialNSEC3,
			PeerPublishedUnsupported: true,
		},
	}
	tok, _, _ := x.createToken("admin", auth.NewToken{
		Name:  "adm",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true},
	})
	res := x.callTool(tok, "get_dnssec", map[string]any{"zone": "example.com"})
	if res.isError {
		t.Fatalf("get_dnssec failed: %s", res.text)
	}
	warnings, _ := res.data["warnings"].([]any)
	found := false
	for _, w := range warnings {
		wm, _ := w.(map[string]any)
		if d, _ := wm["detail"].(string); strings.Contains(d, "Algorithm rollover is paused") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected PeerPublishedUnsupported warning in MCP get_dnssec, got: %s", res.text)
	}
}

func TestWave2AMCPZoneTransferParityAndOrdering(t *testing.T) {
	x := newTester(t)
	zname := mustName("cat.example")
	zd := store.ZoneData{
		Kind: store.ZoneKindSecondaryCatalog,
		Transfer: &store.ZoneTransferConfig{
			Primaries: []store.PrimaryEndpoint{{Address: "192.0.2.10", Port: 53, Transport: "tcp"}},
			GroupProfiles: map[string]store.CatalogGroupProfile{
				"zeta":  {MinimumRefresh: 300},
				"alpha": {MinimumRefresh: 60},
				"mid":   {MinimumRefresh: 120},
			},
		},
	}
	if _, err := x.store.Commit(t.Context(), x.Auth.Operator().Edit(store.EditItem{
		Key:   store.ZoneKey(zname),
		Value: store.Value{Data: store.EncodeZoneData(zd)},
	})); err != nil {
		t.Fatal(err)
	}
	tok, _, _ := x.createToken("admin", auth.NewToken{
		Name:  "adm",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true},
	})
	res := x.callTool(tok, "get_zone", map[string]any{"zone": "cat.example"})
	if res.isError {
		t.Fatalf("get_zone failed: %s", res.text)
	}
	tr, _ := res.data["transfer"].(map[string]any)
	if tr == nil {
		t.Fatalf("expected transfer block in MCP get_zone, got: %s", res.text)
	}
	gps, _ := tr["group_profiles"].([]any)
	var groups []string
	for _, g := range gps {
		gm, _ := g.(map[string]any)
		name, _ := gm["group"].(string)
		groups = append(groups, name)
	}
	want := []string{"alpha", "mid", "zeta"}
	if !slices.Equal(groups, want) {
		t.Fatalf("MCP group_profiles order = %v, want %v", groups, want)
	}
}

func TestWave2AMCPMetaTolerance(t *testing.T) {
	x := newTester(t)
	tok, _, _ := x.createToken("admin", auth.NewToken{
		Name:  "adm",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true},
	})

	// Valid _meta object and null accepted on initialize, ping, tools/list, tools/call.
	for _, metaVal := range []any{map[string]any{"progressToken": "tok-1"}, nil} {
		for _, tc := range []struct {
			method string
			params map[string]any
		}{
			{"initialize", map[string]any{"protocolVersion": ProtocolVersion, "_meta": metaVal}},
			{"ping", map[string]any{"_meta": metaVal}},
			{"tools/list", map[string]any{"_meta": metaVal}},
			{"tools/call", map[string]any{"name": "list_zones", "arguments": map[string]any{}, "_meta": metaVal}},
		} {
			r := x.rpc(tok, tc.method, tc.params)
			if r.status != http.StatusOK || r.resp.Error != nil {
				t.Errorf("%s with _meta=%v failed: status=%d err=%v", tc.method, metaVal, r.status, r.resp.Error)
			}
		}
	}

	// Non-object _meta rejected with -32602 on all 4 methods.
	for _, badMeta := range []any{"string", 42, []any{1}} {
		for _, tc := range []struct {
			method string
			params map[string]any
		}{
			{"initialize", map[string]any{"protocolVersion": ProtocolVersion, "_meta": badMeta}},
			{"ping", map[string]any{"_meta": badMeta}},
			{"tools/list", map[string]any{"_meta": badMeta}},
			{"tools/call", map[string]any{"name": "list_zones", "arguments": map[string]any{}, "_meta": badMeta}},
		} {
			r := x.rpc(tok, tc.method, tc.params)
			if r.resp.Error == nil || r.resp.Error.Code != codeInvalidParams {
				t.Errorf("%s with invalid _meta=%v: got err=%v, want -32602", tc.method, badMeta, r.resp.Error)
			}
		}
	}
}

func TestWave2AMCPViewsListAndApplyChanges(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")

	// Create named view "internal" in store.
	encodedView, err := store.EncodeViewData(store.ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.store.Commit(t.Context(), x.Auth.Operator().Edit(store.EditItem{
		Key:   store.ZoneViewKey(mustName("example.com"), "internal"),
		Value: store.Value{Data: encodedView},
	})); err != nil {
		t.Fatal(err)
	}

	tok, _, _ := x.createToken("admin", auth.NewToken{
		Name:  "adm",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true},
	})
	acmeTok, _, _ := x.createToken("admin", auth.NewToken{
		Name:  "acme",
		Scope: auth.Scope{Role: auth.Editor, Zones: []dns.Name{mustName("example.com")}, ACMEOnly: true},
	})

	// tools/list schema advertises "view" on list_records and apply_changes.
	listResp := x.rpc(tok, "tools/list", nil)
	var listData struct {
		Tools []Tool `json:"tools"`
	}
	if err := json.Unmarshal(listResp.resp.Result, &listData); err != nil {
		t.Fatal(err)
	}
	for _, wantTool := range []string{"list_records", "apply_changes"} {
		found := false
		for _, tool := range listData.Tools {
			if tool.Name == wantTool {
				props, _ := tool.InputSchema["properties"].(map[string]any)
				if _, hasView := props["view"]; hasView {
					found = true
				}
			}
		}
		if !found {
			t.Fatalf("tool %s missing view property in InputSchema", wantTool)
		}
	}

	// Write www A in default view (192.0.2.1) and in internal view (10.0.0.1).
	defPut := x.callTool(tok, "apply_changes", map[string]any{
		"zone": "example.com",
		"changes": []map[string]any{
			{"op": "put", "name": "www", "type": "A", "ttl": 300, "records": []string{"192.0.2.1"}, "version": nil},
		},
	})
	if defPut.isError {
		t.Fatalf("default view put failed: %s", defPut.text)
	}
	intPut := x.callTool(tok, "apply_changes", map[string]any{
		"zone": "example.com",
		"view": "internal",
		"changes": []map[string]any{
			{"op": "put", "name": "www", "type": "A", "ttl": 60, "records": []string{"10.0.0.1"}, "version": nil},
		},
	})
	if intPut.isError || intPut.data["batch"] == nil {
		t.Fatalf("internal view put failed: %s", intPut.text)
	}

	// list_records returns distinct records per view.
	intList := x.callTool(tok, "list_records", map[string]any{"zone": "example.com", "view": "internal", "name": "www", "type": "A"})
	if intList.isError {
		t.Fatalf("list_records internal failed: %s", intList.text)
	}
	items, _ := intList.data["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("expected 1 record in internal view, got %d", len(items))
	}
	rec, _ := items[0].(map[string]any)
	recs, _ := rec["records"].([]any)
	if len(recs) != 1 || recs[0] != "10.0.0.1" {
		t.Fatalf("internal view record = %v, want [10.0.0.1]", recs)
	}
	intVer, _ := rec["version"].(string)

	defList := x.callTool(tok, "list_records", map[string]any{"zone": "example.com", "name": "www", "type": "A"})
	defItems, _ := defList.data["items"].([]any)
	defRec0, _ := defItems[0].(map[string]any)
	defRecs, _ := defRec0["records"].([]any)
	if len(defRecs) != 1 || defRecs[0] != "192.0.2.1" {
		t.Fatalf("default view record = %v, want [192.0.2.1]", defRecs)
	}

	// Stale version conflict in named view returns current record from internal view.
	stale := x.callTool(tok, "apply_changes", map[string]any{
		"zone": "example.com",
		"view": "internal",
		"changes": []map[string]any{
			{"op": "put", "name": "www", "type": "A", "ttl": 60, "records": []string{"10.0.0.2"}, "version": store.Version{Time: 1, Server: 1}.String()},
		},
	})
	if !stale.isError || stale.errCode != "version_conflict" || !strings.Contains(stale.text, "10.0.0.1") {
		t.Fatalf("expected version_conflict with internal current 10.0.0.1, got: %s", stale.text)
	}

	// Delete in internal view leaves default view intact.
	delInt := x.callTool(tok, "apply_changes", map[string]any{
		"zone": "example.com",
		"view": "internal",
		"changes": []map[string]any{
			{"op": "delete", "name": "www", "type": "A", "version": intVer},
		},
	})
	if delInt.isError {
		t.Fatalf("delete in internal view failed: %s", delInt.text)
	}
	defAfter := x.callTool(tok, "list_records", map[string]any{"zone": "example.com", "name": "www", "type": "A"})
	defAfterItems, _ := defAfter.data["items"].([]any)
	if len(defAfterItems) != 1 {
		t.Fatalf("deleting from internal view affected default view: %s", defAfter.text)
	}

	// Validation & error cases for view.
	for _, badView := range []string{"default", "UPPER", "bad view", ""} {
		if r := x.callTool(tok, "list_records", map[string]any{"zone": "example.com", "view": badView}); !r.isError || r.errCode != "invalid_request" {
			t.Errorf("list_records bad view %q: got isError=%v code=%q", badView, r.isError, r.errCode)
		}
		if r := x.callTool(tok, "apply_changes", map[string]any{
			"zone": "example.com", "view": badView,
			"changes": []map[string]any{{"op": "put", "name": "a", "type": "A", "records": []string{"10.0.0.9"}, "version": nil}},
		}); !r.isError || r.errCode != "invalid_request" {
			t.Errorf("apply_changes bad view %q: got isError=%v code=%q", badView, r.isError, r.errCode)
		}
	}
	if r := x.callTool(tok, "list_records", map[string]any{"zone": "example.com", "view": "missing"}); !r.isError || r.errCode != "not_found" {
		t.Errorf("missing view list_records: got %s", r.text)
	}
	if r := x.callTool(tok, "apply_changes", map[string]any{
		"zone": "example.com", "view": "missing",
		"changes": []map[string]any{{"op": "put", "name": "a", "type": "A", "records": []string{"10.0.0.9"}, "version": nil}},
	}); !r.isError || r.errCode != "not_found" {
		t.Errorf("missing view apply_changes: got %s", r.text)
	}
	// Forbidden type (SOA) and unsupported metadata (disabled/comment) in named views.
	if r := x.callTool(tok, "apply_changes", map[string]any{
		"zone": "example.com", "view": "internal",
		"changes": []map[string]any{{"op": "put", "name": "@", "type": "SOA", "records": []string{"ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 300"}, "version": nil}},
	}); !r.isError || r.errCode != "invalid_request" {
		t.Errorf("SOA in named view: got %s", r.text)
	}
	if r := x.callTool(tok, "apply_changes", map[string]any{
		"zone": "example.com", "view": "internal",
		"changes": []map[string]any{{"op": "put", "name": "x", "type": "A", "records": []string{"10.0.0.5"}, "disabled": true, "version": nil}},
	}); !r.isError || r.errCode != "invalid_request" {
		t.Errorf("disabled in named view: got %s", r.text)
	}
	// ACME-only token cannot access named views.
	if r := x.callTool(acmeTok, "list_records", map[string]any{"zone": "example.com", "view": "internal"}); !r.isError || r.errCode != "credential_not_accepted" {
		t.Errorf("ACME token list_records with view: got %s", r.text)
	}
	if r := x.callTool(acmeTok, "apply_changes", map[string]any{
		"zone": "example.com", "view": "internal",
		"changes": []map[string]any{{"op": "put", "name": "_acme-challenge", "type": "TXT", "records": []string{`"tok"`}, "version": nil}},
	}); !r.isError || r.errCode != "credential_not_accepted" {
		t.Errorf("ACME token apply_changes with view: got %s", r.text)
	}
}

func TestWave2AMCPGranularRuleToken(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	adminTok, _, _ := x.createToken("admin", auth.NewToken{
		Name:  "adm",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true},
	})
	x.callTool(adminTok, "apply_changes", map[string]any{
		"zone": "example.com",
		"changes": []map[string]any{
			{"op": "put", "name": "home", "type": "A", "records": []string{"192.0.2.1"}, "version": nil},
			{"op": "put", "name": "secret", "type": "A", "records": []string{"192.0.2.2"}, "version": nil},
		},
	})

	ruleTok, _, _ := x.createToken("admin", auth.NewToken{
		Name: "rule-tok",
		Scope: auth.Scope{
			Role:  auth.Editor,
			Zones: []dns.Name{mustName("example.com")},
			Rules: []auth.Rule{{Pattern: "home.example.com", Types: []dns.Type{dns.TypeA}}},
		},
	})

	// tools/list exposes only the 4 record/zone tools.
	listResp := x.rpc(ruleTok, "tools/list", nil)
	var listData struct {
		Tools []Tool `json:"tools"`
	}
	if err := json.Unmarshal(listResp.resp.Result, &listData); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range listData.Tools {
		names = append(names, tool.Name)
	}
	if !slices.Equal(names, []string{"list_zones", "get_zone", "list_records", "apply_changes"}) {
		t.Fatalf("rule token tools = %v, want [list_zones get_zone list_records apply_changes]", names)
	}

	// Non-record tools are forbidden.
	if r := x.callTool(ruleTok, "get_history", map[string]any{"zone": "example.com"}); !r.isError || r.errCode != "forbidden" {
		t.Fatalf("get_history with rule token: got %s", r.text)
	}
	if r := x.callTool(ruleTok, "export_zone", map[string]any{"zone": "example.com"}); !r.isError || r.errCode != "forbidden" {
		t.Fatalf("export_zone with rule token: got %s", r.text)
	}

	// list_records only shows home A.
	recs := x.callTool(ruleTok, "list_records", map[string]any{"zone": "example.com"})
	if recs.isError {
		t.Fatalf("list_records failed: %s", recs.text)
	}
	items, _ := recs.data["items"].([]any)
	item0, _ := items[0].(map[string]any)
	if len(items) != 1 || item0["name"] != "home" {
		t.Fatalf("rule token list_records = %v, want only home A", items)
	}

	// apply_changes allowed for home A, forbidden for secret A and home TXT.
	v, _ := item0["version"].(string)
	if r := x.callTool(ruleTok, "apply_changes", map[string]any{
		"zone":    "example.com",
		"changes": []map[string]any{{"op": "put", "name": "home", "type": "A", "records": []string{"192.0.2.10"}, "version": v}},
	}); r.isError {
		t.Fatalf("allowed apply_changes failed: %s", r.text)
	}
	if r := x.callTool(ruleTok, "apply_changes", map[string]any{
		"zone":    "example.com",
		"changes": []map[string]any{{"op": "put", "name": "secret", "type": "A", "records": []string{"192.0.2.99"}, "version": nil}},
	}); !r.isError || r.errCode != "forbidden" {
		t.Fatalf("out-of-scope apply_changes: got %s", r.text)
	}

	// Finding 3 (MCP): auto_hints HTTPS sibling must not leak in apply_changes response to rule-scoped token.
	if r := x.callTool(adminTok, "apply_changes", map[string]any{
		"zone": "example.com",
		"changes": []map[string]any{{
			"op":         "put",
			"name":       "svc",
			"type":       "HTTPS",
			"records":    []string{`1 home.example.com. alpn="h2" port=8443 ipv4hint=192.0.2.10`},
			"auto_hints": true,
			"version":    nil,
		}},
	}); r.isError {
		t.Fatalf("admin create svc HTTPS failed: %s", r.text)
	}
	recsAfter := x.callTool(ruleTok, "list_records", map[string]any{"zone": "example.com"})
	itemsAfter, _ := recsAfter.data["items"].([]any)
	firstItem, _ := itemsAfter[0].(map[string]any)
	v2, _ := firstItem["version"].(string)
	upd := x.callTool(ruleTok, "apply_changes", map[string]any{
		"zone":    "example.com",
		"dry_run": true,
		"changes": []map[string]any{{"op": "put", "name": "home", "type": "A", "records": []string{"192.0.2.11"}, "version": v2}},
	})
	if upd.isError {
		t.Fatalf("ruleTok dry_run apply_changes failed: %s", upd.text)
	}
	gotChanges, _ := upd.data["changes"].([]any)
	if len(gotChanges) != 1 {
		t.Fatalf("MCP apply_changes leaked out-of-scope auto_hints RRset: %v", gotChanges)
	}
}

func TestAudit101MCPHasRulesViewsFindingOfAndZeroExpiresAt(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")

	// Create a public view and a private view in the store.
	for _, vd := range []struct {
		name string
		data store.ViewData
	}{
		{"public-eu", store.ViewData{Priority: 10, Networks: []string{"198.51.100.0/24"}, Private: false}},
		{"corp-secret", store.ViewData{Priority: 5, Networks: []string{"10.0.0.0/8"}, Private: true}},
	} {
		raw, err := store.EncodeViewData(vd.data)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := x.store.Commit(t.Context(), x.Auth.Operator().Edit(store.EditItem{
			Key:   store.ZoneViewKey(mustName("example.com"), vd.name),
			Value: store.Value{Data: raw},
		})); err != nil {
			t.Fatal(err)
		}
	}

	adminTok, _, _ := x.createToken("admin", auth.NewToken{
		Name:  "adm-101",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true},
	})
	ruleTok, _, _ := x.createToken("admin", auth.NewToken{
		Name: "rule-101",
		Scope: auth.Scope{
			Role:  auth.Editor,
			Zones: []dns.Name{mustName("example.com")},
			Rules: []auth.Rule{{Pattern: "home.example.com", Types: []dns.Type{dns.TypeA}}},
		},
	})

	// 1. C-03 MCP: HasRules token MUST receive identical forbidden error for existing public view,
	// existing private view, and nonexistent view (no not_found view enumeration oracle).
	var listBase, applyBase string
	for _, viewName := range []string{"public-eu", "corp-secret", "missing-view"} {
		lr := x.callTool(ruleTok, "list_records", map[string]any{"zone": "example.com", "view": viewName})
		if !lr.isError || lr.errCode != "forbidden" {
			t.Fatalf("list_records view=%s: got isError=%v code=%q text=%s, want forbidden", viewName, lr.isError, lr.errCode, lr.text)
		}
		if listBase == "" {
			listBase = lr.text
		} else if lr.text != listBase {
			t.Fatalf("list_records view=%s differed (oracle):\ngot:  %s\nwant: %s", viewName, lr.text, listBase)
		}

		ar := x.callTool(ruleTok, "apply_changes", map[string]any{
			"zone": "example.com",
			"view": viewName,
			"changes": []map[string]any{
				{"op": "put", "name": "home", "type": "A", "ttl": 60, "records": []string{"192.0.2.5"}, "version": nil},
			},
		})
		if !ar.isError || ar.errCode != "forbidden" {
			t.Fatalf("apply_changes view=%s: got isError=%v code=%q text=%s, want forbidden", viewName, ar.isError, ar.errCode, ar.text)
		}
		if applyBase == "" {
			applyBase = ar.text
		} else if ar.text != applyBase {
			t.Fatalf("apply_changes view=%s differed (oracle):\ngot:  %s\nwant: %s", viewName, ar.text, applyBase)
		}
	}

	// 2. C-06 MCP: zero UTC timestamp "0001-01-01T00:00:00Z" for expires_at must be rejected like the HTTP API.
	zeroExp := x.callTool(adminTok, "apply_changes", map[string]any{
		"zone": "example.com",
		"changes": []map[string]any{{
			"op":         "put",
			"name":       "temp",
			"type":       "A",
			"ttl":        60,
			"records":    []string{"192.0.2.50"},
			"expires_at": "0001-01-01T00:00:00Z",
			"version":    nil,
		}},
	})
	if !zeroExp.isError || zeroExp.errCode != "invalid_request" || !strings.Contains(zeroExp.text, "expires_at") {
		t.Fatalf("MCP apply_changes zero expires_at: got isError=%v code=%q text=%s, want invalid_request on expires_at",
			zeroExp.isError, zeroExp.errCode, zeroExp.text)
	}

	// 3. C-02 MCP: findingOf/viewResult redact out-of-scope RRsets and omit out-of-bounds Index on extra edits.
	caller, err := x.Auth.Token(t.Context(), config.NewSecret(ruleTok), store.SourceMCP)
	if err != nil {
		t.Fatal(err)
	}
	ident, err := caller.Identity(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	req := &request{Context: t.Context(), caller: caller, identity: ident}
	z := mustName("example.com")
	const genericHidden = "The change would make wrong another set of the zone, which this token does not see."

	hiddenExtra := &store.ItemError{
		Index: 1,
		Key:   store.RRsetKey(z, mustName("svc-secret.example.com"), dns.TypeHTTPS),
		Field: "value",
		Err:   store.ErrItemSize,
	}
	f1 := req.findingOf(z, "", hiddenExtra, true, 1)
	if f1.Detail != genericHidden || f1.Index != nil || f1.Name != nil || f1.Type != nil || f1.Field != nil {
		t.Fatalf("MCP findingOf leaked hidden extra edit: %+v", f1)
	}

	hiddenProbExtra := &store.ItemError{
		Index: 1,
		Key:   store.RRsetKey(z, mustName("home.example.com"), dns.TypeA),
		Field: "records",
		Err: &dns.Problem{
			Name: mustName("hidden-mx.example.com"),
			Type: dns.TypeMX,
			Err:  dns.ErrTargetAlias,
		},
	}
	f2 := req.findingOf(z, "", hiddenProbExtra, true, 1)
	if f2.Detail != genericHidden || f2.Index != nil || f2.Name != nil || f2.Type != nil || f2.Field != nil {
		t.Fatalf("MCP findingOf leaked hidden problem on extra edit: %+v", f2)
	}

	visibleExtra := &store.ItemError{
		Index: 1,
		Key:   store.RRsetKey(z, mustName("home.example.com"), dns.TypeA),
		Field: "value",
		Err:   store.ErrItemSize,
	}
	f3 := req.findingOf(z, "", visibleExtra, true, 1)
	if f3.Index != nil || f3.Name == nil || *f3.Name != "home" || f3.Type == nil || *f3.Type != "A" {
		t.Fatalf("MCP findingOf on visible extra edit should omit Index and keep Name/Type: %+v", f3)
	}

	vr, err := x.viewResult(req, z, "", store.Result{Problems: []*store.ItemError{hiddenProbExtra}}, nil, 1)
	if err != nil {
		t.Fatalf("MCP viewResult failed: %v", err)
	}
	if len(vr.Problems) != 1 || vr.Problems[0].Index != nil || vr.Problems[0].Name != nil || vr.Problems[0].Detail != genericHidden {
		t.Fatalf("MCP viewResult leaked hidden problem: %+v", vr.Problems)
	}
}

func TestAudit103MCPAutoHintsReadScopeBypass(t *testing.T) {
	x := newTester(t)
	for _, z := range []string{"example.com", "disabled.example", "base.example", "tpl.example", "alias.example"} {
		x.addZone(z)
	}

	adminTok, _, _ := x.createToken("admin", auth.NewToken{
		Name:  "adm-103",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true},
	})
	plainEdTok, _, _ := x.createToken("admin", auth.NewToken{
		Name:  "ed-103",
		Scope: auth.Scope{Role: auth.Editor, Zones: []dns.Name{mustName("example.com")}},
	})

	// Seed secret-db A/AAAA in example.com, disabled.example, base.example, plus app A/AAAA in example.com.
	for _, z := range []string{"example.com", "disabled.example", "base.example"} {
		res := x.callTool(adminTok, "apply_changes", map[string]any{
			"zone": z,
			"changes": []map[string]any{
				{"op": "put", "name": "secret-db", "type": "A", "ttl": 300, "records": []string{"192.0.2.99"}, "version": nil},
				{"op": "put", "name": "secret-db", "type": "AAAA", "ttl": 300, "records": []string{"2001:db8::99"}, "version": nil},
			},
		})
		if res.isError {
			t.Fatalf("seed secret-db in %s: %s", z, res.text)
		}
	}
	if res := x.callTool(adminTok, "apply_changes", map[string]any{
		"zone": "example.com",
		"changes": []map[string]any{
			{"op": "put", "name": "app", "type": "A", "ttl": 300, "records": []string{"192.0.2.10"}, "version": nil},
			{"op": "put", "name": "app", "type": "AAAA", "ttl": 300, "records": []string{"2001:db8::10"}, "version": nil},
		},
	}); res.isError {
		t.Fatalf("seed app A/AAAA: %s", res.text)
	}

	// Configure disabled.example, tpl.example, alias.example options directly via store.
	setOpts := func(zname string, fn func(*store.ZoneOptionsChange)) {
		t.Helper()
		z := mustName(zname)
		zi, ok := x.store.ZoneInfo(store.ZoneKey(z))
		if !ok {
			t.Fatalf("missing zone %s", zname)
		}
		chg := store.ZoneOptionsChange{Author: "admin", Source: store.SourceAPI, Zone: store.ZoneKey(z), Base: zi.Version}
		fn(&chg)
		if _, err := x.store.SetZoneOptions(t.Context(), chg); err != nil {
			t.Fatalf("SetZoneOptions(%s): %v", zname, err)
		}
	}
	baseRef := "base.example"
	setOpts("disabled.example", func(c *store.ZoneOptionsChange) { c.SetDisabled = true; c.Disabled = true })
	setOpts("tpl.example", func(c *store.ZoneOptionsChange) { c.SetTemplate = true; c.Template = &baseRef })
	setOpts("alias.example", func(c *store.ZoneOptionsChange) { c.SetAliasOf = true; c.AliasOf = &baseRef })

	httpsOnlyTok, _, _ := x.createToken("admin", auth.NewToken{
		Name: "https-only-mcp",
		Scope: auth.Scope{
			Role: auth.Editor,
			Zones: []dns.Name{
				mustName("example.com"),
				mustName("disabled.example"),
				mustName("tpl.example"),
				mustName("alias.example"),
			},
			Rules: []auth.Rule{
				{Pattern: "app.example.com", Types: []dns.Type{dns.TypeHTTPS}},
				{Pattern: "app.disabled.example", Types: []dns.Type{dns.TypeHTTPS}},
				{Pattern: "app.tpl.example", Types: []dns.Type{dns.TypeHTTPS}},
				{Pattern: "app.alias.example", Types: []dns.Type{dns.TypeHTTPS}},
			},
		},
	})

	// 1. Out-of-scope target returns forbidden in both dry_run=true and dry_run=false across active,
	//    disabled, template, and alias_of zones without leaking secret IPs.
	for _, z := range []string{"example.com", "disabled.example", "tpl.example", "alias.example"} {
		for _, dry := range []bool{true, false} {
			r := x.callTool(httpsOnlyTok, "apply_changes", map[string]any{
				"zone":    z,
				"dry_run": dry,
				"changes": []map[string]any{{
					"op":         "put",
					"name":       "app",
					"type":       "HTTPS",
					"ttl":        300,
					"records":    []string{`1 secret-db.` + z + `. alpn="h2"`},
					"auto_hints": true,
					"version":    nil,
				}},
			})
			if !r.isError || r.errCode != "forbidden" {
				t.Fatalf("MCP apply_changes(%s, dry=%v): got isError=%v code=%q text=%s, want forbidden", z, dry, r.isError, r.errCode, r.text)
			}
			if strings.Contains(r.text, "192.0.2.99") || strings.Contains(r.text, "2001:db8::99") {
				t.Fatalf("MCP apply_changes(%s, dry=%v) leaked secret IP: %s", z, dry, r.text)
			}
		}
	}

	// 2. Pre-existing auto_hints: true saved by admin: scoped token editing without auto_hints: false
	//    gets forbidden; explicitly sending auto_hints: false succeeds.
	seedRes := x.callTool(adminTok, "apply_changes", map[string]any{
		"zone": "example.com",
		"changes": []map[string]any{{
			"op":         "put",
			"name":       "app",
			"type":       "HTTPS",
			"ttl":        300,
			"records":    []string{`1 secret-db.example.com. alpn="h2"`},
			"auto_hints": true,
			"version":    nil,
		}},
	})
	if seedRes.isError {
		t.Fatalf("admin seed app HTTPS: %s", seedRes.text)
	}
	ver, _ := seedRes.data["batch"].(string)

	for _, dry := range []bool{true, false} {
		r := x.callTool(httpsOnlyTok, "apply_changes", map[string]any{
			"zone":    "example.com",
			"dry_run": dry,
			"changes": []map[string]any{{
				"op":      "put",
				"name":    "app",
				"type":    "HTTPS",
				"ttl":     300,
				"records": []string{`1 secret-db.example.com. alpn="h2,h3"`},
				"version": ver,
			}},
		})
		if !r.isError || r.errCode != "forbidden" {
			t.Fatalf("MCP inherited auto_hints (dry=%v): got isError=%v code=%q text=%s, want forbidden", dry, r.isError, r.errCode, r.text)
		}
	}

	offRes := x.callTool(httpsOnlyTok, "apply_changes", map[string]any{
		"zone": "example.com",
		"changes": []map[string]any{{
			"op":         "put",
			"name":       "app",
			"type":       "HTTPS",
			"ttl":        300,
			"records":    []string{`1 secret-db.example.com. alpn="h2,h3"`},
			"auto_hints": false,
			"version":    ver,
		}},
	})
	if offRes.isError {
		t.Fatalf("MCP disable auto_hints failed: %s", offRes.text)
	}
	ver, _ = offRes.data["batch"].(string)

	// 3. Token authorized for app HTTPS, A, AND AAAA using target "." succeeds and refreshes hints.
	selfOKTok, _, _ := x.createToken("admin", auth.NewToken{
		Name: "https-self-ok-mcp",
		Scope: auth.Scope{
			Role:  auth.Editor,
			Zones: []dns.Name{mustName("example.com")},
			Rules: []auth.Rule{
				{Pattern: "app.example.com", Types: []dns.Type{dns.TypeHTTPS, dns.TypeA, dns.TypeAAAA}},
			},
		},
	})
	selfRes := x.callTool(selfOKTok, "apply_changes", map[string]any{
		"zone": "example.com",
		"changes": []map[string]any{{
			"op":         "put",
			"name":       "app",
			"type":       "HTTPS",
			"ttl":        300,
			"records":    []string{`1 . alpn="h2"`},
			"auto_hints": true,
			"version":    ver,
		}},
	})
	if selfRes.isError || !strings.Contains(selfRes.text, "ipv4hint=192.0.2.10") || !strings.Contains(selfRes.text, "ipv6hint=2001:db8::10") {
		t.Fatalf("MCP self-target auto_hints failed: %s", selfRes.text)
	}
	ver, _ = selfRes.data["batch"].(string)

	// 4. Plain editor without rules still works with auto_hints targeting secret-db.
	plainRes := x.callTool(plainEdTok, "apply_changes", map[string]any{
		"zone": "example.com",
		"changes": []map[string]any{{
			"op":         "put",
			"name":       "app",
			"type":       "HTTPS",
			"ttl":        300,
			"records":    []string{`1 secret-db.example.com. alpn="h2"`},
			"auto_hints": true,
			"version":    ver,
		}},
	})
	if plainRes.isError || !strings.Contains(plainRes.text, "ipv4hint=192.0.2.99") || !strings.Contains(plainRes.text, "ipv6hint=2001:db8::99") {
		t.Fatalf("MCP plain editor auto_hints failed: %s", plainRes.text)
	}
}
