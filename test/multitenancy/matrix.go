package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
)

type matrixOptions struct {
	baseURL  string
	caPath   string
	bootPass string
	permPass string
}

type matrixRunner struct {
	rest        *restClient
	hc          *http.Client
	mcpURL      string
	adminCookie string
	out         io.Writer
}

func (m *matrixRunner) mcp(token string) *mcpClient {
	return &mcpClient{endpoint: m.mcpURL, http: m.hc, token: token, pace: mcpPace}
}

func (m *matrixRunner) createUser(ctx context.Context, username string) (string, error) {
	initP := "InitMTPass-2026!"
	permP := "PermMTPass-2026!"
	rep, err := m.rest.do(ctx, http.MethodPost, "/api/v1/users", m.adminCookie, "", "", "", map[string]any{
		"username":      username,
		"email":         username + "@mt.test",
		"administrator": false,
		"password":      initP,
	})
	if err != nil || rep.status != http.StatusCreated {
		return "", fmt.Errorf("create user %s: status=%d err=%w body=%s", username, rep.status, err, rep.raw)
	}
	return m.rest.signInPermanent(ctx, username, initP, permP)
}

func (m *matrixRunner) createZone(ctx context.Context, cookie string, zone, tenantID string) (apiReply, error) {
	body := map[string]any{
		"names":       []string{zone},
		"nameservers": []string{"ns1.mt.test."},
		"contact":     "hostmaster.mt.test.",
	}
	if tenantID != "" {
		body["tenant_id"] = tenantID
	}
	return m.rest.do(ctx, http.MethodPost, "/api/v1/zones", cookie, "", "", "", body)
}

func expectHTTP(label string, rep apiReply, err error, wantStatus int, wantCode string) error {
	if err != nil {
		return fmt.Errorf("%s: transport error: %w", label, err)
	}
	if rep.status != wantStatus {
		return fmt.Errorf("%s: HTTP %d (code=%q), want %d (code=%q); body=%s", label, rep.status, rep.code, wantStatus, wantCode, rep.raw)
	}
	if wantCode != "" && rep.code != wantCode {
		return fmt.Errorf("%s: problem code=%q, want %q; body=%s", label, rep.code, wantCode, rep.raw)
	}
	return nil
}

func expectHTTP2xx(label string, rep apiReply, err error) error {
	if err != nil {
		return fmt.Errorf("%s: transport error: %w", label, err)
	}
	if rep.status != http.StatusOK && rep.status != http.StatusCreated && rep.status != http.StatusNoContent {
		return fmt.Errorf("%s: HTTP %d (code=%q), want 2xx; body=%s", label, rep.status, rep.code, rep.raw)
	}
	return nil
}

func expectMCPOK(label string, res mcpCallResult, err error) error {
	if err != nil {
		return fmt.Errorf("%s: MCP transport error: %w", label, err)
	}
	if res.HTTPStatus != http.StatusOK || res.RPCError != nil || res.IsError {
		return fmt.Errorf("%s: MCP call failed: status=%d rpcErr=%+v isError=%t text=%s", label, res.HTTPStatus, res.RPCError, res.IsError, res.Text)
	}
	return nil
}

func expectMCPErr(label string, res mcpCallResult, err error, wantCode string) error {
	if err != nil {
		return fmt.Errorf("%s: MCP transport error: %w", label, err)
	}
	if res.HTTPStatus != http.StatusOK || res.RPCError != nil || !res.IsError {
		return fmt.Errorf("%s: expected MCP tool error %q, got status=%d rpcErr=%+v isError=%t text=%s",
			label, wantCode, res.HTTPStatus, res.RPCError, res.IsError, res.Text)
	}
	if wantCode != "" && res.ErrCode != wantCode {
		return fmt.Errorf("%s: MCP error code=%q, want %q (text=%s)", label, res.ErrCode, wantCode, res.Text)
	}
	return nil
}

func runMatrix(ctx context.Context, opts matrixOptions, out io.Writer) error {
	hc, err := newHTTPClient(opts.caPath, 20*time.Second)
	if err != nil {
		return err
	}
	rest := &restClient{base: opts.baseURL, http: hc}
	adminCookie, err := rest.signInPermanent(ctx, "admin", opts.bootPass, opts.permPass)
	if err != nil {
		return err
	}
	m := &matrixRunner{
		rest:        rest,
		hc:          hc,
		mcpURL:      opts.baseURL + "/mcp",
		adminCookie: adminCookie,
		out:         out,
	}

	if err := m.runPart1AViewIsolation(ctx); err != nil {
		return fmt.Errorf("part 1a (view isolation): %w", err)
	}
	if err := m.runPart1BGroupPermissions(ctx); err != nil {
		return fmt.Errorf("part 1b (group permissions): %w", err)
	}
	if err := m.runPart1CTenantsAndQuotas(ctx); err != nil {
		return fmt.Errorf("part 1c (tenants & quotas): %w", err)
	}
	if err := m.runPart1DExtendedTokens(ctx); err != nil {
		return fmt.Errorf("part 1d (extended tokens): %w", err)
	}
	_, _ = fmt.Fprintln(out, "multitenancy [matrix]: ALL Part 1 checks (1a view isolation, 1b group perms, 1c tenants/quotas, 1d extended tokens) passed on HTTP + MCP")
	return nil
}

// Part 1a: Strict single-view isolation (views_mode: "explicit") on HTTP API + MCP, plus Zone Admin.
func (m *matrixRunner) runPart1AViewIsolation(ctx context.Context) error {
	const zone = "example.com"
	rep, err := m.createZone(ctx, m.adminCookie, zone, "")
	if err := expectHTTP("create example.com", rep, err, http.StatusCreated, ""); err != nil {
		return err
	}
	// Seed default-view RRset and metadata (transfer + report_channel) that must stay hidden when @default=none.
	rep, err = m.rest.do(ctx, http.MethodGet, "/api/v1/zones/"+zone, m.adminCookie, "", "", "", nil)
	if err := expectHTTP("get example.com", rep, err, http.StatusOK, ""); err != nil {
		return err
	}
	rep, err = m.rest.do(ctx, http.MethodPut, "/api/v1/zones/"+zone+"/options", m.adminCookie, "", rep.etag(), "", map[string]any{
		"report_channel": "reports.mt.test",
	})
	if err := expectHTTP("set report_channel", rep, err, http.StatusOK, ""); err != nil {
		return err
	}
	rep, err = m.rest.do(ctx, http.MethodPut, "/api/v1/zones/"+zone+"/rrsets/defaultonly/A", m.adminCookie, "", "", "*", map[string]any{
		"ttl": 300, "records": []string{"192.0.2.1"},
	})
	if err := expectHTTP2xx("seed defaultonly", rep, err); err != nil {
		return err
	}

	// Create named views internal & external with distinct records.
	for _, v := range []struct {
		name, cidr, owner, ip string
		prio                  int
	}{
		{"internal", "10.0.0.0/8", "app", "10.0.0.1", 10},
		{"external", "198.51.100.0/24", "pub", "198.51.100.1", 20},
	} {
		rep, err = m.rest.do(ctx, http.MethodPost, "/api/v1/zones/"+zone+"/views", m.adminCookie, "", "", "", map[string]any{
			"name": v.name, "priority": v.prio, "networks": []string{v.cidr},
		})
		if err := expectHTTP("create view "+v.name, rep, err, http.StatusCreated, ""); err != nil {
			return err
		}
		rep, err = m.rest.do(ctx, http.MethodPut, "/api/v1/zones/"+zone+"/rrsets/"+v.owner+"/A?view="+v.name, m.adminCookie, "", "", "*", map[string]any{
			"ttl": 300, "records": []string{v.ip},
		})
		if err := expectHTTP2xx("seed "+v.owner+" in "+v.name, rep, err); err != nil {
			return err
		}
	}

	// Create two groups attached to internal view: g-vis (granted viewer) and g-hid (NOT granted).
	for _, gn := range []string{"g-vis", "g-hid"} {
		rep, err = m.rest.do(ctx, http.MethodPost, "/api/v1/record-groups", m.adminCookie, "", "", "", map[string]any{
			"name": gn, "description": "view isolation group " + gn,
		})
		if err := expectHTTP("create group "+gn, rep, err, http.StatusCreated, ""); err != nil {
			return err
		}
		rep, err = m.rest.do(ctx, http.MethodPut, "/api/v1/record-groups/"+gn+"/rrsets/"+gn+"/A", m.adminCookie, "", "", "*", map[string]any{
			"ttl": 300, "records": []string{"10.0.0.50"},
		})
		if err := expectHTTP2xx("seed group "+gn, rep, err); err != nil {
			return err
		}
		rep, err = m.rest.do(ctx, http.MethodPost, "/api/v1/record-groups/"+gn+"/attach", m.adminCookie, "", "", "", map[string]any{
			"targets": []map[string]any{{"zone": zone, "view": "internal"}},
		})
		if err := expectHTTP("attach "+gn+" to internal", rep, err, http.StatusOK, ""); err != nil {
			return err
		}
	}
	rep, err = m.rest.do(ctx, http.MethodPost, "/api/v1/record-groups/g-hid/attach", m.adminCookie, "", "", "", map[string]any{
		"targets": []map[string]any{{"zone": zone}},
	})
	if err := expectHTTP("attach g-hid to default", rep, err, http.StatusOK, ""); err != nil {
		return err
	}

	// Provision viewop: @default=none, internal=editor, external=none, plus viewer on g-vis.
	viewopCookie, err := m.createUser(ctx, "viewop")
	if err != nil {
		return err
	}
	rep, err = m.rest.do(ctx, http.MethodPut, "/api/v1/users/viewop/permissions/"+zone, m.adminCookie, "", "", "*", map[string]any{
		"role":       "none",
		"views_mode": "explicit",
		"views": []map[string]any{
			{"view": "@default", "role": "none"},
			{"view": "internal", "role": "editor"},
			{"view": "external", "role": "none"},
		},
	})
	if err := expectHTTP2xx("grant explicit view perm to viewop", rep, err); err != nil {
		return err
	}
	rep, err = m.rest.do(ctx, http.MethodPut, "/api/v1/users/viewop/group-permissions/g-vis", m.adminCookie, "", "", "*", map[string]any{
		"role": "viewer",
	})
	if err := expectHTTP2xx("grant g-vis viewer to viewop", rep, err); err != nil {
		return err
	}
	viewopTok, err := m.rest.createToken(ctx, viewopCookie, map[string]any{
		"name":              "viewop-mcp",
		"role":              "editor",
		"zones":             []string{zone},
		"all_record_groups": true,
	})
	if err != nil {
		return err
	}
	veMCP := m.mcp(viewopTok)

	// 1. GET /zones/example.com & MCP get_zone hide @default metadata, g-hid, and external.
	rep, err = m.rest.do(ctx, http.MethodGet, "/api/v1/zones/"+zone, viewopCookie, "", "", "", nil)
	if err := expectHTTP("viewop GET /zones/example.com", rep, err, http.StatusOK, ""); err != nil {
		return err
	}
	if rep.body["default_view_role"] != nil || rep.body["report_channel"] != nil ||
		strings.Contains(string(rep.raw), "g-hid") || strings.Contains(string(rep.raw), "external") {
		return fmt.Errorf("viewop GET /zones/example.com leaked default/hidden metadata: %s", rep.raw)
	}
	accViews, _ := rep.body["accessible_views"].([]any)
	if len(accViews) != 1 || accViews[0] != "internal" {
		return fmt.Errorf("viewop accessible_views=%v, want [internal]", accViews)
	}
	mcpGZ, err := veMCP.callTool(ctx, "get_zone", map[string]any{"zone": zone})
	if err := expectMCPOK("viewop MCP get_zone", mcpGZ, err); err != nil {
		return err
	}
	if mcpGZ.Data["default_view_role"] != nil || strings.Contains(mcpGZ.Text, "external") || strings.Contains(mcpGZ.Text, "g-hid") {
		return fmt.Errorf("viewop MCP get_zone leaked hidden fields: %s", mcpGZ.Text)
	}

	// 2. Edit records in ?view=internal (HTTP PUT + batch + MCP apply_changes) -> 200.
	putSvc, err := m.rest.do(ctx, http.MethodPut, "/api/v1/zones/"+zone+"/rrsets/svc/A?view=internal", viewopCookie, "", "", "*", map[string]any{
		"ttl": 300, "records": []string{"10.0.0.2"},
	})
	if err := expectHTTP2xx("viewop PUT svc in internal", putSvc, err); err != nil {
		return err
	}
	svcBatch, _ := putSvc.body["batch"].(string)
	rep, err = m.rest.do(ctx, http.MethodPost, "/api/v1/zones/"+zone+"/batches?view=internal", viewopCookie, "", "", "", map[string]any{
		"changes": []map[string]any{
			{"op": "put", "name": "batchrec", "type": "A", "version": nil, "ttl": 300, "records": []string{"10.0.0.3"}},
		},
	})
	if err := expectHTTP("viewop POST batch in internal", rep, err, http.StatusOK, ""); err != nil {
		return err
	}
	mcpEdit, err := veMCP.callTool(ctx, "apply_changes", map[string]any{
		"zone": zone, "view": "internal",
		"changes": []map[string]any{
			{"op": "put", "name": "mcprec", "type": "A", "version": nil, "ttl": 300, "records": []string{"10.0.0.4"}},
		},
	})
	if err := expectMCPOK("viewop MCP apply_changes internal", mcpEdit, err); err != nil {
		return err
	}

	// 3. 404 not_found on ?view=external and /views/external (HTTP + MCP).
	for _, tc := range []struct {
		label, method, path, inm string
		body                     any
	}{
		{"GET /views/external", http.MethodGet, "/api/v1/zones/" + zone + "/views/external", "", nil},
		{"GET /rrsets?view=external", http.MethodGet, "/api/v1/zones/" + zone + "/rrsets?view=external", "", nil},
		{"PUT /rrsets?view=external", http.MethodPut, "/api/v1/zones/" + zone + "/rrsets/x/A?view=external", "*", map[string]any{"ttl": 300, "records": []string{"198.51.100.9"}}},
		{"POST /batches?view=external", http.MethodPost, "/api/v1/zones/" + zone + "/batches?view=external", "", map[string]any{"changes": []map[string]any{{"op": "put", "name": "x", "type": "A", "version": nil, "ttl": 300, "records": []string{"198.51.100.9"}}}}},
		{"GET /export?view=external", http.MethodGet, "/api/v1/zones/" + zone + "/export?view=external", "", nil},
		{"POST /import?view=external", http.MethodPost, "/api/v1/zones/" + zone + "/import?view=external", "", map[string]any{"format": "bind", "content": "x 300 IN A 198.51.100.9\n"}},
	} {
		rep, err = m.rest.do(ctx, tc.method, tc.path, viewopCookie, "", "", tc.inm, tc.body)
		if err := expectHTTP("viewop "+tc.label, rep, err, http.StatusNotFound, "not_found"); err != nil {
			return err
		}
	}
	for _, mt := range []struct {
		tool string
		args map[string]any
	}{
		{"list_records", map[string]any{"zone": zone, "view": "external"}},
		{"apply_changes", map[string]any{"zone": zone, "view": "external", "changes": []map[string]any{{"op": "put", "name": "x", "type": "A", "version": nil, "ttl": 300, "records": []string{"198.51.100.9"}}}}},
		{"export_zone", map[string]any{"zone": zone, "view": "external"}},
		{"import_zone", map[string]any{"zone": zone, "view": "external", "format": "bind", "content": "x 300 IN A 198.51.100.9\n"}},
	} {
		res, err := veMCP.callTool(ctx, mt.tool, mt.args)
		if err := expectMCPErr("viewop MCP "+mt.tool+" external", res, err, "not_found"); err != nil {
			return err
		}
	}

	// 4. 403 view_access_denied on @default (without ?view=) across RRsets, batches, export, import, restore (HTTP + MCP).
	zCV, _ := m.rest.do(ctx, http.MethodGet, "/api/v1/zones/"+zone, viewopCookie, "", "", "", nil)
	contentVer, _ := zCV.body["content_version"].(string)
	for _, tc := range []struct {
		label, method, path, im, inm string
		body                         any
	}{
		{"GET /rrsets @default", http.MethodGet, "/api/v1/zones/" + zone + "/rrsets", "", "", nil},
		{"PUT /rrsets @default", http.MethodPut, "/api/v1/zones/" + zone + "/rrsets/nope/A", "", "*", map[string]any{"ttl": 300, "records": []string{"192.0.2.9"}}},
		{"POST /batches @default", http.MethodPost, "/api/v1/zones/" + zone + "/batches", "", "", map[string]any{"changes": []map[string]any{{"op": "put", "name": "nope", "type": "A", "version": nil, "ttl": 300, "records": []string{"192.0.2.9"}}}}},
		{"GET /export @default", http.MethodGet, "/api/v1/zones/" + zone + "/export", "", "", nil},
		{"POST /import @default", http.MethodPost, "/api/v1/zones/" + zone + "/import", "", "", map[string]any{"format": "bind", "content": "nope 300 IN A 192.0.2.9\n"}},
		{"POST /restore @default", http.MethodPost, "/api/v1/zones/" + zone + "/restore", contentVer, "", map[string]any{"scope": "batch", "batch": svcBatch}},
	} {
		rep, err = m.rest.do(ctx, tc.method, tc.path, viewopCookie, "", tc.im, tc.inm, tc.body)
		if err := expectHTTP("viewop "+tc.label, rep, err, http.StatusForbidden, "view_access_denied"); err != nil {
			return err
		}
	}
	for _, mt := range []struct {
		tool string
		args map[string]any
	}{
		{"list_records", map[string]any{"zone": zone}},
		{"apply_changes", map[string]any{"zone": zone, "changes": []map[string]any{{"op": "put", "name": "nope", "type": "A", "version": nil, "ttl": 300, "records": []string{"192.0.2.9"}}}}},
		{"export_zone", map[string]any{"zone": zone}},
		{"import_zone", map[string]any{"zone": zone, "format": "bind", "content": "nope 300 IN A 192.0.2.9\n"}},
		{"restore", map[string]any{"zone": zone, "scope": "batch", "batch": svcBatch, "version": contentVer}},
	} {
		res, err := veMCP.callTool(ctx, mt.tool, mt.args)
		if err := expectMCPErr("viewop MCP "+mt.tool+" @default", res, err, "view_access_denied"); err != nil {
			return err
		}
	}

	// 5. GET /views and MCP list_views return ONLY internal (never external or g-hid).
	rep, err = m.rest.do(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/views", viewopCookie, "", "", "", nil)
	if err := expectHTTP("viewop GET /views", rep, err, http.StatusOK, ""); err != nil {
		return err
	}
	if !strings.Contains(string(rep.raw), `"internal"`) || strings.Contains(string(rep.raw), "external") || strings.Contains(string(rep.raw), "g-hid") {
		return fmt.Errorf("viewop GET /views leaked hidden view or group: %s", rep.raw)
	}
	mcpLV, err := veMCP.callTool(ctx, "list_views", map[string]any{"zone": zone})
	if err := expectMCPOK("viewop MCP list_views", mcpLV, err); err != nil {
		return err
	}
	if !strings.Contains(mcpLV.Text, `"internal"`) || strings.Contains(mcpLV.Text, "external") || strings.Contains(mcpLV.Text, "g-hid") {
		return fmt.Errorf("viewop MCP list_views leaked hidden view or group: %s", mcpLV.Text)
	}

	// 6. ?view=internal&include_inherited=true (HTTP + MCP) NEVER leaks @default records (defaultonly, SOA, NS) or external/g-hid.
	rep, err = m.rest.do(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/rrsets?view=internal&include_inherited=true", viewopCookie, "", "", "", nil)
	if err := expectHTTP("viewop GET rrsets?view=internal&include_inherited=true", rep, err, http.StatusOK, ""); err != nil {
		return err
	}
	for _, forbid := range []string{"defaultonly", `"SOA"`, `"NS"`, `"pub"`, "g-hid"} {
		if strings.Contains(string(rep.raw), forbid) {
			return fmt.Errorf("HTTP include_inherited leaked %s: %s", forbid, rep.raw)
		}
	}
	if !strings.Contains(string(rep.raw), `"app"`) || !strings.Contains(string(rep.raw), `"g-vis"`) {
		return fmt.Errorf("HTTP include_inherited missing internal/g-vis records: %s", rep.raw)
	}
	mcpEff, err := veMCP.callTool(ctx, "list_records", map[string]any{"zone": zone, "view": "internal", "include_inherited": true})
	if err := expectMCPOK("viewop MCP list_records include_inherited", mcpEff, err); err != nil {
		return err
	}
	for _, forbid := range []string{"defaultonly", `"SOA"`, `"NS"`, `"pub"`, "g-hid"} {
		if strings.Contains(mcpEff.Text, forbid) {
			return fmt.Errorf("MCP include_inherited leaked %s: %s", forbid, mcpEff.Text)
		}
	}
	if !strings.Contains(mcpEff.Text, `"app"`) || !strings.Contains(mcpEff.Text, `"g-vis"`) {
		return fmt.Errorf("MCP include_inherited missing internal/g-vis records: %s", mcpEff.Text)
	}

	// 7. GET /history and MCP get_history omit @default and external changes completely.
	rep, err = m.rest.do(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/history", viewopCookie, "", "", "", nil)
	if err := expectHTTP("viewop GET /history", rep, err, http.StatusOK, ""); err != nil {
		return err
	}
	for _, forbid := range []string{"defaultonly", `"pub"`, `"zone"`} {
		if strings.Contains(string(rep.raw), forbid) {
			return fmt.Errorf("HTTP history leaked %s: %s", forbid, rep.raw)
		}
	}
	if !strings.Contains(string(rep.raw), `"svc"`) || !strings.Contains(string(rep.raw), `"mcprec"`) {
		return fmt.Errorf("HTTP history missing internal view edits: %s", rep.raw)
	}
	mcpHist, err := veMCP.callTool(ctx, "get_history", map[string]any{"zone": zone})
	if err := expectMCPOK("viewop MCP get_history", mcpHist, err); err != nil {
		return err
	}
	for _, forbid := range []string{"defaultonly", `"pub"`, `"zone"`} {
		if strings.Contains(mcpHist.Text, forbid) {
			return fmt.Errorf("MCP get_history leaked %s: %s", forbid, mcpHist.Text)
		}
	}

	// 8. Export, import, and restore with ?view=internal succeed without leaking @default.
	rep, err = m.rest.do(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/export?view=internal", viewopCookie, "", "", "", nil)
	if err := expectHTTP("viewop export?view=internal", rep, err, http.StatusOK, ""); err != nil {
		return err
	}
	if strings.Contains(string(rep.raw), "defaultonly") || !strings.Contains(string(rep.raw), "svc") {
		return fmt.Errorf("viewop export?view=internal unexpected: %s", rep.raw)
	}
	rep, err = m.rest.do(ctx, http.MethodPost, "/api/v1/zones/"+zone+"/import?view=internal", viewopCookie, "", "", "", map[string]any{
		"format": "bind", "content": "impint 300 IN A 10.0.0.8\n",
	})
	if err := expectHTTP("viewop import?view=internal", rep, err, http.StatusOK, ""); err != nil {
		return err
	}
	prevRest, err := m.rest.do(ctx, http.MethodPost, "/api/v1/zones/"+zone+"/restore?view=internal&dry_run=true", viewopCookie, "", "", "", map[string]any{
		"scope": "batch", "batch": svcBatch,
	})
	if err := expectHTTP("viewop restore dry_run?view=internal", prevRest, err, http.StatusOK, ""); err != nil {
		return err
	}
	viewCV, _ := prevRest.body["content_version"].(string)
	rep, err = m.rest.do(ctx, http.MethodPost, "/api/v1/zones/"+zone+"/restore?view=internal", viewopCookie, "", viewCV, "", map[string]any{
		"scope": "batch", "batch": svcBatch,
	})
	if err := expectHTTP("viewop restore?view=internal", rep, err, http.StatusOK, ""); err != nil {
		return err
	}

	// 9. Anti-hijack: view editor without manage_views CANNOT alter networks/priority/countries/private or create/delete views!
	intView, err := m.rest.do(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/views/internal", viewopCookie, "", "", "", nil)
	if err := expectHTTP("viewop GET /views/internal", intView, err, http.StatusOK, ""); err != nil {
		return err
	}
	rep, err = m.rest.do(ctx, http.MethodPut, "/api/v1/zones/"+zone+"/views/internal", viewopCookie, "", intView.etag(), "", map[string]any{
		"priority": 1, "networks": []string{"0.0.0.0/0"}, "countries": []string{"US"}, "private": true,
	})
	if err := expectHTTP("viewop PUT /views/internal (hijack)", rep, err, http.StatusForbidden, "forbidden"); err != nil {
		return err
	}
	rep, err = m.rest.do(ctx, http.MethodPost, "/api/v1/zones/"+zone+"/views", viewopCookie, "", "", "", map[string]any{
		"name": "hijack", "priority": 1, "networks": []string{"0.0.0.0/0"},
	})
	if err := expectHTTP("viewop POST /views", rep, err, http.StatusForbidden, "forbidden"); err != nil {
		return err
	}
	rep, err = m.rest.do(ctx, http.MethodDelete, "/api/v1/zones/"+zone+"/views/internal", viewopCookie, "", intView.etag(), "", nil)
	if err := expectHTTP("viewop DELETE /views/internal", rep, err, http.StatusForbidden, "forbidden"); err != nil {
		return err
	}

	// 10. Zone Admin (role: zone_admin) CAN manage views & options on example.com, CANNOT delete the zone.
	zaCookie, err := m.createUser(ctx, "zadmin")
	if err != nil {
		return err
	}
	rep, err = m.rest.do(ctx, http.MethodPut, "/api/v1/users/zadmin/permissions/"+zone, m.adminCookie, "", "", "*", map[string]any{
		"role": "zone_admin",
	})
	if err := expectHTTP2xx("grant zone_admin to zadmin", rep, err); err != nil {
		return err
	}
	zaView, err := m.rest.do(ctx, http.MethodPost, "/api/v1/zones/"+zone+"/views", zaCookie, "", "", "", map[string]any{
		"name": "za-tmp", "priority": 50, "networks": []string{"203.0.113.0/24"},
	})
	if err := expectHTTP("zadmin POST /views", zaView, err, http.StatusCreated, ""); err != nil {
		return err
	}
	rep, err = m.rest.do(ctx, http.MethodDelete, "/api/v1/zones/"+zone+"/views/za-tmp", zaCookie, "", zaView.etag(), "", nil)
	if err := expectHTTP("zadmin DELETE /views/za-tmp", rep, err, http.StatusNoContent, ""); err != nil {
		return err
	}
	zaZone, err := m.rest.do(ctx, http.MethodGet, "/api/v1/zones/"+zone, zaCookie, "", "", "", nil)
	if err := expectHTTP("zadmin GET zone", zaZone, err, http.StatusOK, ""); err != nil {
		return err
	}
	rep, err = m.rest.do(ctx, http.MethodDelete, "/api/v1/zones/"+zone, zaCookie, "", zaZone.etag(), "", nil)
	if err := expectHTTP("zadmin DELETE zone refused", rep, err, http.StatusForbidden, "forbidden"); err != nil {
		return err
	}

	_, _ = fmt.Fprintln(m.out, "multitenancy [1a view-isolation]: passed (explicit view editor HTTP+MCP, 404 external, 403 @default, zero @default inheritance/history leak, anti-hijack, zone_admin)")
	return nil
}

// Part 1b: Record Group permissions (KindGroupPermission) + restricted Global Admin token scope isolation.
func (m *matrixRunner) runPart1BGroupPermissions(ctx context.Context) error {
	const (
		zoneA    = "cliente-a.com"
		zoneB    = "cliente-b.com"
		stdGroup = "std-site-01"
		ownGroup = "grp-admin-own"
	)
	for _, z := range []string{zoneA, zoneB} {
		rep, err := m.createZone(ctx, m.adminCookie, z, "")
		if err := expectHTTP("create "+z, rep, err, http.StatusCreated, ""); err != nil {
			return err
		}
	}
	for _, v := range []struct {
		name, cidr string
		prio       int
	}{
		{"internal", "10.10.0.0/16", 10},
		{"external", "198.51.100.0/24", 20},
	} {
		rep, err := m.rest.do(ctx, http.MethodPost, "/api/v1/zones/"+zoneA+"/views", m.adminCookie, "", "", "", map[string]any{
			"name": v.name, "priority": v.prio, "networks": []string{v.cidr},
		})
		if err := expectHTTP("create "+zoneA+" view "+v.name, rep, err, http.StatusCreated, ""); err != nil {
			return err
		}
	}

	// Create std-site-01 and attach to cliente-b.com and (cliente-a.com, external).
	rep, err := m.rest.do(ctx, http.MethodPost, "/api/v1/record-groups", m.adminCookie, "", "", "", map[string]any{
		"name": stdGroup, "description": "Shared standard site group",
	})
	if err := expectHTTP("create std-site-01", rep, err, http.StatusCreated, ""); err != nil {
		return err
	}
	stdGroupVer := rep.etag()
	rep, err = m.rest.do(ctx, http.MethodPut, "/api/v1/record-groups/"+stdGroup+"/rrsets/web/A", m.adminCookie, "", "", "*", map[string]any{
		"ttl": 300, "records": []string{"198.51.100.10"},
	})
	if err := expectHTTP2xx("seed web A in std-site-01", rep, err); err != nil {
		return err
	}
	stdFirstBatch, _ := rep.body["batch"].(string)
	rep, err = m.rest.do(ctx, http.MethodPost, "/api/v1/record-groups/"+stdGroup+"/attach", m.adminCookie, "", "", "", map[string]any{
		"targets": []map[string]any{
			{"zone": zoneB},
			{"zone": zoneA, "view": "external"},
		},
	})
	if err := expectHTTP("attach std-site-01 to cliente-b & cliente-a/external", rep, err, http.StatusOK, ""); err != nil {
		return err
	}

	// 1. User without group permission (nogrp): 404 on ALL HTTP routes & MCP group tools!
	nogrpCookie, err := m.createUser(ctx, "nogrp")
	if err != nil {
		return err
	}
	rep, err = m.rest.do(ctx, http.MethodPut, "/api/v1/users/nogrp/permissions/"+zoneA, m.adminCookie, "", "", "*", map[string]any{"role": "editor"})
	if err := expectHTTP2xx("grant nogrp editor on cliente-a", rep, err); err != nil {
		return err
	}
	nogrpTok, err := m.rest.createToken(ctx, nogrpCookie, map[string]any{
		"name": "nogrp-mcp", "role": "editor", "zones": []string{zoneA}, "all_record_groups": true,
	})
	if err != nil {
		return err
	}
	nogrpMCP := m.mcp(nogrpTok)

	rep, err = m.rest.do(ctx, http.MethodGet, "/api/v1/record-groups", nogrpCookie, "", "", "", nil)
	if err := expectHTTP("nogrp GET /record-groups", rep, err, http.StatusOK, ""); err != nil {
		return err
	}
	if strings.Contains(string(rep.raw), stdGroup) {
		return fmt.Errorf("nogrp GET /record-groups leaked %s: %s", stdGroup, rep.raw)
	}
	for _, tc := range []struct {
		label, method, path, im, inm string
		body                         any
	}{
		{"GET group", http.MethodGet, "/api/v1/record-groups/" + stdGroup, "", "", nil},
		{"GET rrsets", http.MethodGet, "/api/v1/record-groups/" + stdGroup + "/rrsets", "", "", nil},
		{"GET zones", http.MethodGet, "/api/v1/record-groups/" + stdGroup + "/zones", "", "", nil},
		{"GET history", http.MethodGet, "/api/v1/record-groups/" + stdGroup + "/history", "", "", nil},
		{"PUT rrset", http.MethodPut, "/api/v1/record-groups/" + stdGroup + "/rrsets/x/A", "", "*", map[string]any{"ttl": 300, "records": []string{"192.0.2.1"}}},
		{"POST batches", http.MethodPost, "/api/v1/record-groups/" + stdGroup + "/batches", "", "", map[string]any{"changes": []map[string]any{{"op": "put", "name": "x", "type": "A", "version": nil, "ttl": 300, "records": []string{"192.0.2.1"}}}}},
		{"POST attach", http.MethodPost, "/api/v1/record-groups/" + stdGroup + "/attach", "", "", map[string]any{"targets": []map[string]any{{"zone": zoneA}}}},
		{"POST detach", http.MethodPost, "/api/v1/record-groups/" + stdGroup + "/detach", "", "", map[string]any{"targets": []map[string]any{{"zone": zoneA}}}},
		{"PUT metadata", http.MethodPut, "/api/v1/record-groups/" + stdGroup, stdGroupVer, "", map[string]any{"description": "hijack"}},
		{"DELETE group", http.MethodDelete, "/api/v1/record-groups/" + stdGroup, stdGroupVer, "", nil},
		{"POST restore", http.MethodPost, "/api/v1/record-groups/" + stdGroup + "/restore", stdFirstBatch, "", map[string]any{"scope": "batch", "batch": stdFirstBatch}},
	} {
		rep, err = m.rest.do(ctx, tc.method, tc.path, nogrpCookie, "", tc.im, tc.inm, tc.body)
		if err := expectHTTP("nogrp "+tc.label, rep, err, http.StatusNotFound, "not_found"); err != nil {
			return err
		}
	}
	for _, mt := range []struct {
		tool string
		args map[string]any
	}{
		{"get_record_group", map[string]any{"name": stdGroup}},
		{"list_group_records", map[string]any{"name": stdGroup}},
		{"get_group_history", map[string]any{"name": stdGroup}},
		{"apply_group_changes", map[string]any{"name": stdGroup, "changes": []map[string]any{{"op": "put", "name": "x", "type": "A", "version": nil, "ttl": 300, "records": []string{"192.0.2.1"}}}}},
		{"update_record_group", map[string]any{"name": stdGroup, "version": stdGroupVer, "description": "x"}},
		{"delete_record_group", map[string]any{"name": stdGroup, "confirm": stdGroup, "version": stdGroupVer}},
		{"attach_record_group", map[string]any{"name": stdGroup, "targets": []map[string]any{{"zone": zoneA}}}},
		{"detach_record_group", map[string]any{"name": stdGroup, "targets": []map[string]any{{"zone": zoneA}}}},
		{"restore_group", map[string]any{"name": stdGroup, "scope": "batch", "batch": stdFirstBatch, "dry_run": true}},
	} {
		res, err := nogrpMCP.callTool(ctx, mt.tool, mt.args)
		if err := expectMCPErr("nogrp MCP "+mt.tool, res, err, "not_found"); err != nil {
			return err
		}
	}

	// 2. grpviewer: viewer on std-site-01 + editor on cliente-a.com -> attaches std-site-01 to cliente-a.com
	//    and cliente-a.com/internal, receives 403 on group edits, NEVER sees cliente-b.com (D-0067)!
	gvCookie, err := m.createUser(ctx, "grpviewer")
	if err != nil {
		return err
	}
	rep, err = m.rest.do(ctx, http.MethodPut, "/api/v1/users/grpviewer/permissions/"+zoneA, m.adminCookie, "", "", "*", map[string]any{"role": "editor"})
	if err := expectHTTP2xx("grant grpviewer editor on cliente-a", rep, err); err != nil {
		return err
	}
	rep, err = m.rest.do(ctx, http.MethodPut, "/api/v1/users/grpviewer/group-permissions/"+stdGroup, m.adminCookie, "", "", "*", map[string]any{"role": "viewer"})
	if err := expectHTTP2xx("grant grpviewer viewer on std-site-01", rep, err); err != nil {
		return err
	}
	gvTok, err := m.rest.createToken(ctx, gvCookie, map[string]any{
		"name": "gv-mcp", "role": "editor", "zones": []string{zoneA}, "record_groups": []string{stdGroup},
	})
	if err != nil {
		return err
	}
	gvMCP := m.mcp(gvTok)

	// Attach via HTTP to cliente-a.com default, and via MCP to cliente-a.com/internal.
	rep, err = m.rest.do(ctx, http.MethodPost, "/api/v1/record-groups/"+stdGroup+"/attach", gvCookie, "", "", "", map[string]any{
		"targets": []map[string]any{{"zone": zoneA}},
	})
	if err := expectHTTP("grpviewer attach std-site-01 to cliente-a", rep, err, http.StatusOK, ""); err != nil {
		return err
	}
	mcpAtt, err := gvMCP.callTool(ctx, "attach_record_group", map[string]any{
		"name": stdGroup, "targets": []map[string]any{{"zone": zoneA, "view": "internal"}},
	})
	if err := expectMCPOK("grpviewer MCP attach to cliente-a/internal", mcpAtt, err); err != nil {
		return err
	}
	// Editing records in std-site-01 -> 403 forbidden (HTTP + MCP).
	rep, err = m.rest.do(ctx, http.MethodPut, "/api/v1/record-groups/"+stdGroup+"/rrsets/bad/A", gvCookie, "", "", "*", map[string]any{
		"ttl": 300, "records": []string{"192.0.2.99"},
	})
	if err := expectHTTP("grpviewer PUT group rrset", rep, err, http.StatusForbidden, "forbidden"); err != nil {
		return err
	}
	mcpBadEdit, err := gvMCP.callTool(ctx, "apply_group_changes", map[string]any{
		"name": stdGroup, "changes": []map[string]any{{"op": "put", "name": "bad", "type": "A", "version": nil, "ttl": 300, "records": []string{"192.0.2.99"}}},
	})
	if err := expectMCPErr("grpviewer MCP apply_group_changes", mcpBadEdit, err, "forbidden"); err != nil {
		return err
	}
	// Zero leak of cliente-b.com in GET /record-groups/std-site-01/zones and MCP get_record_group!
	rep, err = m.rest.do(ctx, http.MethodGet, "/api/v1/record-groups/"+stdGroup+"/zones", gvCookie, "", "", "", nil)
	if err := expectHTTP("grpviewer GET group zones", rep, err, http.StatusOK, ""); err != nil {
		return err
	}
	if !strings.Contains(string(rep.raw), zoneA) || strings.Contains(string(rep.raw), zoneB) {
		return fmt.Errorf("D-0067 leak in grpviewer GET group zones: %s", rep.raw)
	}
	mcpGG, err := gvMCP.callTool(ctx, "get_record_group", map[string]any{"name": stdGroup})
	if err := expectMCPOK("grpviewer MCP get_record_group", mcpGG, err); err != nil {
		return err
	}
	if !strings.Contains(mcpGG.Text, zoneA) || strings.Contains(mcpGG.Text, zoneB) {
		return fmt.Errorf("D-0067 leak in grpviewer MCP get_record_group: %s", mcpGG.Text)
	}

	// 3. grpeditor (editor on std-site-01, no zones): edits group records (0 zone leak), 403 on metadata/delete!
	geCookie, err := m.createUser(ctx, "grpeditor")
	if err != nil {
		return err
	}
	rep, err = m.rest.do(ctx, http.MethodPut, "/api/v1/users/grpeditor/group-permissions/"+stdGroup, m.adminCookie, "", "", "*", map[string]any{"role": "editor"})
	if err := expectHTTP2xx("grant grpeditor editor on std-site-01", rep, err); err != nil {
		return err
	}
	geTok, err := m.rest.createToken(ctx, geCookie, map[string]any{
		"name": "ge-mcp", "role": "editor", "zones": []string{}, "record_groups": []string{stdGroup},
	})
	if err != nil {
		return err
	}
	geMCP := m.mcp(geTok)

	rep, err = m.rest.do(ctx, http.MethodPut, "/api/v1/record-groups/"+stdGroup+"/rrsets/api/A", geCookie, "", "", "*", map[string]any{
		"ttl": 300, "records": []string{"198.51.100.20"},
	})
	if err := expectHTTP2xx("grpeditor PUT api A", rep, err); err != nil {
		return err
	}
	if strings.Contains(string(rep.raw), zoneA) || strings.Contains(string(rep.raw), zoneB) {
		return fmt.Errorf("grpeditor PUT group rrset leaked zones: %s", rep.raw)
	}
	mcpGE, err := geMCP.callTool(ctx, "apply_group_changes", map[string]any{
		"name": stdGroup, "changes": []map[string]any{{"op": "put", "name": "mcpapi", "type": "A", "version": nil, "ttl": 300, "records": []string{"198.51.100.21"}}},
	})
	if err := expectMCPOK("grpeditor MCP apply_group_changes", mcpGE, err); err != nil {
		return err
	}
	if strings.Contains(mcpGE.Text, zoneA) || strings.Contains(mcpGE.Text, zoneB) {
		return fmt.Errorf("grpeditor MCP apply_group_changes leaked zones: %s", mcpGE.Text)
	}
	rep, err = m.rest.do(ctx, http.MethodPut, "/api/v1/record-groups/"+stdGroup, geCookie, "", stdGroupVer, "", map[string]any{"description": "denied"})
	if err := expectHTTP("grpeditor PUT metadata", rep, err, http.StatusForbidden, "forbidden"); err != nil {
		return err
	}
	rep, err = m.rest.do(ctx, http.MethodDelete, "/api/v1/record-groups/"+stdGroup, geCookie, "", stdGroupVer, "", nil)
	if err := expectHTTP("grpeditor DELETE group", rep, err, http.StatusForbidden, "forbidden"); err != nil {
		return err
	}
	mcpDelGE, err := geMCP.callTool(ctx, "delete_record_group", map[string]any{"name": stdGroup, "confirm": stdGroup, "version": stdGroupVer})
	if err := expectMCPErr("grpeditor MCP delete_record_group", mcpDelGE, err, "forbidden"); err != nil {
		return err
	}

	// 4. grpadmin (group_admin on grp-admin-own): updates metadata and deletes the group (HTTP + MCP).
	rep, err = m.rest.do(ctx, http.MethodPost, "/api/v1/record-groups", m.adminCookie, "", "", "", map[string]any{
		"name": ownGroup, "description": "Owned by group_admin",
	})
	if err := expectHTTP("create grp-admin-own", rep, err, http.StatusCreated, ""); err != nil {
		return err
	}
	ownVer := rep.etag()
	gaCookie, err := m.createUser(ctx, "grpadmin")
	if err != nil {
		return err
	}
	rep, err = m.rest.do(ctx, http.MethodPut, "/api/v1/users/grpadmin/group-permissions/"+ownGroup, m.adminCookie, "", "", "*", map[string]any{"role": "group_admin"})
	if err := expectHTTP2xx("grant group_admin to grpadmin", rep, err); err != nil {
		return err
	}
	gaTok, err := m.rest.createToken(ctx, gaCookie, map[string]any{
		"name": "ga-mcp", "role": "zone_admin", "zones": []string{}, "record_groups": []string{ownGroup},
	})
	if err != nil {
		return err
	}
	gaMCP := m.mcp(gaTok)
	rep, err = m.rest.do(ctx, http.MethodPut, "/api/v1/record-groups/"+ownGroup, gaCookie, "", ownVer, "", map[string]any{"description": "Updated by group_admin"})
	if err := expectHTTP("grpadmin PUT metadata", rep, err, http.StatusOK, ""); err != nil {
		return err
	}
	ownVer = rep.etag()
	mcpGAUpd, err := gaMCP.callTool(ctx, "update_record_group", map[string]any{
		"name": ownGroup, "version": ownVer, "description": "Updated via MCP by group_admin",
	})
	if err := expectMCPOK("grpadmin MCP update_record_group", mcpGAUpd, err); err != nil {
		return err
	}
	ownVer, _ = mcpGAUpd.Data["version"].(string)
	mcpGADel, err := gaMCP.callTool(ctx, "delete_record_group", map[string]any{
		"name": ownGroup, "confirm": ownGroup, "version": ownVer,
	})
	if err := expectMCPOK("grpadmin MCP delete_record_group", mcpGADel, err); err != nil {
		return err
	}

	// 5. Restricted Global Admin token scoped ONLY to (cliente-a.com, view internal) + std-site-01:
	//    NEVER leaks cliente-b.com or external view on HTTP or MCP!
	scopedAdmTok, err := m.rest.createToken(ctx, m.adminCookie, map[string]any{
		"name":          "scoped-global-admin",
		"role":          "zone_admin",
		"zones":         []string{zoneA},
		"views":         []map[string]any{{"zone": zoneA, "views": []string{"internal"}}},
		"record_groups": []string{stdGroup},
	})
	if err != nil {
		return err
	}
	saMCP := m.mcp(scopedAdmTok)
	checkScopedNoLeak := func(label, body string) error {
		if strings.Contains(body, zoneB) || strings.Contains(body, "external") {
			return fmt.Errorf("%s leaked out-of-scope zone/view to restricted Global Admin token: %s", label, body)
		}
		return nil
	}
	rep, err = m.rest.do(ctx, http.MethodGet, "/api/v1/record-groups/"+stdGroup, "", scopedAdmTok, "", "", nil)
	if err := expectHTTP("scoped admin GET std-site-01", rep, err, http.StatusOK, ""); err != nil {
		return err
	}
	if err := checkScopedNoLeak("scoped admin GET std-site-01", string(rep.raw)); err != nil {
		return err
	}
	if zc, _ := rep.body["zone_count"].(float64); int(zc) != 1 {
		return fmt.Errorf("scoped admin zone_count=%v, want 1 (%s)", rep.body["zone_count"], rep.raw)
	}
	rep, err = m.rest.do(ctx, http.MethodGet, "/api/v1/record-groups/"+stdGroup+"/zones", "", scopedAdmTok, "", "", nil)
	if err := expectHTTP("scoped admin GET std-site-01/zones", rep, err, http.StatusOK, ""); err != nil {
		return err
	}
	if err := checkScopedNoLeak("scoped admin GET std-site-01/zones", string(rep.raw)); err != nil {
		return err
	}
	rep, err = m.rest.do(ctx, http.MethodDelete, "/api/v1/record-groups/"+stdGroup, "", scopedAdmTok, stdGroupVer, "", nil)
	if err := expectHTTP("scoped admin DELETE std-site-01 (group_in_use)", rep, err, http.StatusConflict, "group_in_use"); err != nil {
		return err
	}
	if err := checkScopedNoLeak("scoped admin DELETE group_in_use", string(rep.raw)); err != nil {
		return err
	}
	mcpSAGG, err := saMCP.callTool(ctx, "get_record_group", map[string]any{"name": stdGroup})
	if err := expectMCPOK("scoped admin MCP get_record_group", mcpSAGG, err); err != nil {
		return err
	}
	if err := checkScopedNoLeak("scoped admin MCP get_record_group", mcpSAGG.Text); err != nil {
		return err
	}
	if zc, _ := mcpSAGG.Data["zone_count"].(float64); int(zc) != 1 {
		return fmt.Errorf("scoped admin MCP zone_count=%v, want 1 (%s)", mcpSAGG.Data["zone_count"], mcpSAGG.Text)
	}

	_, _ = fmt.Fprintln(m.out, "multitenancy [1b group-permissions]: passed (none=404, viewer attach+D-0067 isolation, editor, group_admin, restricted Global Admin token zero leak)")
	return nil
}

// Part 1c: Tenants, Quotas, allowed_zone_suffixes, and tenant_admin boundaries (D-0070).
func (m *matrixRunner) runPart1CTenantsAndQuotas(ctx context.Context) error {
	// 1. Global Admin creates tenant "acme" (quotas + allowed_zone_suffixes) and "other-co".
	rep, err := m.rest.do(ctx, http.MethodPost, "/api/v1/tenants", m.adminCookie, "", "", "", map[string]any{
		"slug":        "acme",
		"name":        "Acme Corp",
		"description": "Primary tenant",
		"quotas": map[string]any{
			"max_zones":          2,
			"max_record_groups":  1,
			"max_views_per_zone": 1,
		},
		"allowed_zone_suffixes": []string{"acme.test"},
	})
	if err := expectHTTP("create tenant acme", rep, err, http.StatusCreated, ""); err != nil {
		return err
	}
	rep, err = m.rest.do(ctx, http.MethodPost, "/api/v1/tenants", m.adminCookie, "", "", "", map[string]any{
		"slug": "other-co", "name": "Other Corp",
	})
	if err := expectHTTP("create tenant other-co", rep, err, http.StatusCreated, ""); err != nil {
		return err
	}
	rep, err = m.createZone(ctx, m.adminCookie, "secret.other.test", "other-co")
	if err := expectHTTP("create secret.other.test", rep, err, http.StatusCreated, ""); err != nil {
		return err
	}
	rep, err = m.rest.do(ctx, http.MethodPost, "/api/v1/record-groups", m.adminCookie, "", "", "", map[string]any{
		"name": "other-grp", "description": "Other tenant group", "tenant_id": "other-co",
	})
	if err := expectHTTP("create other-grp", rep, err, http.StatusCreated, ""); err != nil {
		return err
	}

	// 2. Global Admin creates accounts tadmin, tuser, outsider and assigns tenant memberships.
	tadminCookie, err := m.createUser(ctx, "tadmin")
	if err != nil {
		return err
	}
	tuserCookie, err := m.createUser(ctx, "tuser")
	if err != nil {
		return err
	}
	if _, err := m.createUser(ctx, "outsider"); err != nil {
		return err
	}
	for _, mem := range []struct{ tenant, user, role string }{
		{"acme", "tadmin", "tenant_admin"},
		{"acme", "tuser", "tenant_viewer"},
		{"acme", "admin", "tenant_admin"}, // verifies tenant_admin never sees/touches Global Admin!
		{"other-co", "outsider", "tenant_viewer"},
	} {
		rep, err = m.rest.do(ctx, http.MethodPut, "/api/v1/tenants/"+mem.tenant+"/members/"+mem.user, m.adminCookie, "", "", "*", map[string]any{
			"role": mem.role,
		})
		if err := expectHTTP2xx("add member "+mem.user+" to "+mem.tenant, rep, err); err != nil {
			return err
		}
	}
	taTok, err := m.rest.createToken(ctx, tadminCookie, map[string]any{
		"name": "tadmin-mcp", "role": "zone_admin", "zones": nil, "all_record_groups": true,
	})
	if err != nil {
		return err
	}
	taMCP := m.mcp(taTok)

	// 3. tadmin creates app1.acme.test (HTTP) & app2.acme.test (MCP), blocked on 3rd (409 quota_exceeded) and forbidden suffix (403 zone_suffix_forbidden).
	rep, err = m.createZone(ctx, tadminCookie, "evil.other.test", "acme")
	if err := expectHTTP("tadmin forbidden suffix HTTP", rep, err, http.StatusForbidden, "zone_suffix_forbidden"); err != nil {
		return err
	}
	mcpBadSuf, err := taMCP.callTool(ctx, "create_zone", map[string]any{
		"name": "evil.other.test", "nameservers": []string{"ns1.mt.test."}, "contact": "hostmaster.mt.test.", "tenant_id": "acme",
	})
	if err := expectMCPErr("tadmin forbidden suffix MCP", mcpBadSuf, err, "zone_suffix_forbidden"); err != nil {
		return err
	}

	rep, err = m.createZone(ctx, tadminCookie, "app1.acme.test", "acme")
	if err := expectHTTP("tadmin create app1.acme.test", rep, err, http.StatusCreated, ""); err != nil {
		return err
	}
	mcpCZ2, err := taMCP.callTool(ctx, "create_zone", map[string]any{
		"name": "app2.acme.test", "nameservers": []string{"ns1.mt.test."}, "contact": "hostmaster.mt.test.", "tenant_id": "acme",
	})
	if err := expectMCPOK("tadmin MCP create app2.acme.test", mcpCZ2, err); err != nil {
		return err
	}
	rep, err = m.createZone(ctx, tadminCookie, "app3.acme.test", "acme")
	if err := expectHTTP("tadmin 3rd zone HTTP quota_exceeded", rep, err, http.StatusConflict, "quota_exceeded"); err != nil {
		return err
	}
	mcpCZ3, err := taMCP.callTool(ctx, "create_zone", map[string]any{
		"name": "app3.acme.test", "nameservers": []string{"ns1.mt.test."}, "contact": "hostmaster.mt.test.", "tenant_id": "acme",
	})
	if err := expectMCPErr("tadmin 3rd zone MCP quota_exceeded", mcpCZ3, err, "quota_exceeded"); err != nil {
		return err
	}

	// 4. MaxRecordGroups (1): 1st succeeds, 2nd -> 409 quota_exceeded (HTTP + MCP).
	rep, err = m.rest.do(ctx, http.MethodPost, "/api/v1/record-groups", tadminCookie, "", "", "", map[string]any{
		"name": "acme-grp1", "description": "Acme group 1", "tenant_id": "acme",
	})
	if err := expectHTTP("tadmin create acme-grp1", rep, err, http.StatusCreated, ""); err != nil {
		return err
	}
	rep, err = m.rest.do(ctx, http.MethodPost, "/api/v1/record-groups", tadminCookie, "", "", "", map[string]any{
		"name": "acme-grp2", "description": "Over quota", "tenant_id": "acme",
	})
	if err := expectHTTP("tadmin 2nd group HTTP quota_exceeded", rep, err, http.StatusConflict, "quota_exceeded"); err != nil {
		return err
	}
	mcpCG2, err := taMCP.callTool(ctx, "create_record_group", map[string]any{"name": "acme-grp2", "tenant_id": "acme"})
	if err := expectMCPErr("tadmin 2nd group MCP quota_exceeded", mcpCG2, err, "quota_exceeded"); err != nil {
		return err
	}

	// 5. MaxViewsPerZone (1): 1st view succeeds, 2nd -> 409 quota_exceeded.
	rep, err = m.rest.do(ctx, http.MethodPost, "/api/v1/zones/app1.acme.test/views", tadminCookie, "", "", "", map[string]any{
		"name": "corp", "priority": 10, "networks": []string{"10.20.0.0/16"},
	})
	if err := expectHTTP("tadmin create 1st view corp", rep, err, http.StatusCreated, ""); err != nil {
		return err
	}
	rep, err = m.rest.do(ctx, http.MethodPost, "/api/v1/zones/app1.acme.test/views", tadminCookie, "", "", "", map[string]any{
		"name": "guest", "priority": 20, "networks": []string{"10.21.0.0/16"},
	})
	if err := expectHTTP("tadmin create 2nd view quota_exceeded", rep, err, http.StatusConflict, "quota_exceeded"); err != nil {
		return err
	}

	// 6. tadmin manages zone/view/group permissions of tuser within tenant acme!
	rep, err = m.rest.do(ctx, http.MethodPut, "/api/v1/users/tuser/permissions/app1.acme.test", tadminCookie, "", "", "*", map[string]any{
		"role":       "none",
		"views_mode": "explicit",
		"views": []map[string]any{
			{"view": "@default", "role": "none"},
			{"view": "corp", "role": "editor"},
		},
	})
	if err := expectHTTP2xx("tadmin set explicit view perm on tuser", rep, err); err != nil {
		return err
	}
	rep, err = m.rest.do(ctx, http.MethodPut, "/api/v1/users/tuser/group-permissions/acme-grp1", tadminCookie, "", "", "*", map[string]any{
		"role": "editor",
	})
	if err := expectHTTP2xx("tadmin set group perm on tuser", rep, err); err != nil {
		return err
	}
	// Verify tuser can now edit app1.acme.test?view=corp and acme-grp1, but gets 403 on @default!
	rep, err = m.rest.do(ctx, http.MethodPut, "/api/v1/zones/app1.acme.test/rrsets/portal/A?view=corp", tuserCookie, "", "", "*", map[string]any{
		"ttl": 300, "records": []string{"10.20.0.5"},
	})
	if err := expectHTTP2xx("tuser edit app1/corp", rep, err); err != nil {
		return err
	}
	rep, err = m.rest.do(ctx, http.MethodPut, "/api/v1/zones/app1.acme.test/rrsets/def/A", tuserCookie, "", "", "*", map[string]any{
		"ttl": 300, "records": []string{"192.0.2.5"},
	})
	if err := expectHTTP("tuser edit app1 @default denied", rep, err, http.StatusForbidden, "view_access_denied"); err != nil {
		return err
	}
	rep, err = m.rest.do(ctx, http.MethodPut, "/api/v1/record-groups/acme-grp1/rrsets/shared/A", tuserCookie, "", "", "*", map[string]any{
		"ttl": 300, "records": []string{"10.20.0.6"},
	})
	if err := expectHTTP2xx("tuser edit acme-grp1", rep, err); err != nil {
		return err
	}

	// 7. D-0070 boundaries: tadmin CANNOT create global accounts (403), CANNOT touch outsider/Global Admin (404),
	//    and CANNOT touch other tenant's zones/groups/tenant (404), and CANNOT see get_servers in MCP!
	rep, err = m.rest.do(ctx, http.MethodPost, "/api/v1/users", tadminCookie, "", "", "", map[string]any{
		"username": "rogue-user", "email": "rogue@acme.test", "administrator": false, "password": "InitMTPass-2026!",
	})
	if err := expectHTTP("tadmin POST /users refused", rep, err, http.StatusForbidden, "forbidden"); err != nil {
		return err
	}
	memList, err := m.rest.do(ctx, http.MethodGet, "/api/v1/tenants/acme/members", tadminCookie, "", "", "", nil)
	if err := expectHTTP("tadmin GET /tenants/acme/members", memList, err, http.StatusOK, ""); err != nil {
		return err
	}
	if strings.Contains(string(memList.raw), `"admin"`) {
		return fmt.Errorf("tadmin member list leaked Global Admin: %s", memList.raw)
	}
	for _, forbiddenUser := range []string{"outsider", "admin"} {
		rep, err = m.rest.do(ctx, http.MethodGet, "/api/v1/tenants/acme/members/"+forbiddenUser, tadminCookie, "", "", "", nil)
		if err := expectHTTP("tadmin GET member "+forbiddenUser, rep, err, http.StatusNotFound, "not_found"); err != nil {
			return err
		}
		rep, err = m.rest.do(ctx, http.MethodPut, "/api/v1/tenants/acme/members/"+forbiddenUser, tadminCookie, "", "", "*", map[string]any{"role": "tenant_editor"})
		if err := expectHTTP("tadmin PUT member "+forbiddenUser, rep, err, http.StatusNotFound, "not_found"); err != nil {
			return err
		}
		rep, err = m.rest.do(ctx, http.MethodPut, "/api/v1/users/"+forbiddenUser+"/permissions/app1.acme.test", tadminCookie, "", "", "*", map[string]any{"role": "viewer"})
		if err := expectHTTP("tadmin PUT zone perm on "+forbiddenUser, rep, err, http.StatusNotFound, "not_found"); err != nil {
			return err
		}
		rep, err = m.rest.do(ctx, http.MethodPut, "/api/v1/users/"+forbiddenUser+"/group-permissions/acme-grp1", tadminCookie, "", "", "*", map[string]any{"role": "viewer"})
		if err := expectHTTP("tadmin PUT group perm on "+forbiddenUser, rep, err, http.StatusNotFound, "not_found"); err != nil {
			return err
		}
	}
	for _, path := range []string{
		"/api/v1/tenants/other-co",
		"/api/v1/zones/secret.other.test",
		"/api/v1/record-groups/other-grp",
	} {
		rep, err = m.rest.do(ctx, http.MethodGet, path, tadminCookie, "", "", "", nil)
		if err := expectHTTP("tadmin GET "+path, rep, err, http.StatusNotFound, "not_found"); err != nil {
			return err
		}
	}
	taTools, err := taMCP.listTools(ctx)
	if err != nil {
		return fmt.Errorf("tadmin MCP tools/list: %w", err)
	}
	if slices.Contains(taTools, "get_servers") {
		return fmt.Errorf("tadmin MCP tools/list leaked get_servers: %v", taTools)
	}
	mcpSrv, err := taMCP.callTool(ctx, "get_servers", nil)
	if err := expectMCPErr("tadmin MCP get_servers", mcpSrv, err, "forbidden"); err != nil {
		return err
	}
	mcpOtherZ, err := taMCP.callTool(ctx, "get_zone", map[string]any{"zone": "secret.other.test"})
	if err := expectMCPErr("tadmin MCP get_zone other tenant", mcpOtherZ, err, "not_found"); err != nil {
		return err
	}
	mcpOtherG, err := taMCP.callTool(ctx, "get_record_group", map[string]any{"name": "other-grp"})
	if err := expectMCPErr("tadmin MCP get_record_group other tenant", mcpOtherG, err, "not_found"); err != nil {
		return err
	}

	_, _ = fmt.Fprintln(m.out, "multitenancy [1c tenants-quotas]: passed (quotas max_zones/groups/views, allowed_zone_suffixes, delegated perms, D-0070 global-account/cross-tenant isolation)")
	return nil
}

// Part 1d: Extended token scopes (views, record_groups: [], capabilities) on HTTP API + MCP.
func (m *matrixRunner) runPart1DExtendedTokens(ctx context.Context) error {
	const zone = "example.com"

	// 1. View-scoped token (even owned by Global Admin!) accesses ONLY view "internal" on HTTP & MCP,
	//    404 on "external", 403 view_access_denied on @default, and blocked from manage_views!
	viewTok, err := m.rest.createToken(ctx, m.adminCookie, map[string]any{
		"name":  "ext-view-internal",
		"role":  "editor",
		"zones": []string{zone},
		"views": []map[string]any{{"zone": zone, "views": []string{"internal"}}},
	})
	if err != nil {
		return err
	}
	vtMCP := m.mcp(viewTok)

	rep, err := m.rest.do(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/rrsets?view=internal", "", viewTok, "", "", nil)
	if err := expectHTTP("viewTok GET ?view=internal", rep, err, http.StatusOK, ""); err != nil {
		return err
	}
	rep, err = m.rest.do(ctx, http.MethodPut, "/api/v1/zones/"+zone+"/rrsets/tokok/A?view=internal", "", viewTok, "", "*", map[string]any{
		"ttl": 300, "records": []string{"10.0.0.77"},
	})
	if err := expectHTTP2xx("viewTok PUT ?view=internal", rep, err); err != nil {
		return err
	}
	rep, err = m.rest.do(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/rrsets?view=external", "", viewTok, "", "", nil)
	if err := expectHTTP("viewTok GET ?view=external", rep, err, http.StatusNotFound, "not_found"); err != nil {
		return err
	}
	rep, err = m.rest.do(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/rrsets", "", viewTok, "", "", nil)
	if err := expectHTTP("viewTok GET @default", rep, err, http.StatusForbidden, "view_access_denied"); err != nil {
		return err
	}
	// Blocked from manage_views!
	intV, err := m.rest.do(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/views/internal", "", viewTok, "", "", nil)
	if err := expectHTTP("viewTok GET /views/internal", intV, err, http.StatusOK, ""); err != nil {
		return err
	}
	rep, err = m.rest.do(ctx, http.MethodPut, "/api/v1/zones/"+zone+"/views/internal", "", viewTok, intV.etag(), "", map[string]any{
		"priority": 1, "networks": []string{"0.0.0.0/0"},
	})
	if err := expectHTTP("viewTok PUT /views/internal blocked", rep, err, http.StatusForbidden, "forbidden"); err != nil {
		return err
	}
	// Same enforcement on MCP.
	mcpLV, err := vtMCP.callTool(ctx, "list_views", map[string]any{"zone": zone})
	if err := expectMCPOK("viewTok MCP list_views", mcpLV, err); err != nil {
		return err
	}
	if !strings.Contains(mcpLV.Text, `"internal"`) || strings.Contains(mcpLV.Text, "external") {
		return fmt.Errorf("viewTok MCP list_views leaked external: %s", mcpLV.Text)
	}
	mcpDef, err := vtMCP.callTool(ctx, "list_records", map[string]any{"zone": zone})
	if err := expectMCPErr("viewTok MCP @default", mcpDef, err, "view_access_denied"); err != nil {
		return err
	}
	mcpExt, err := vtMCP.callTool(ctx, "list_records", map[string]any{"zone": zone, "view": "external"})
	if err := expectMCPErr("viewTok MCP external", mcpExt, err, "not_found"); err != nil {
		return err
	}
	mcpInt, err := vtMCP.callTool(ctx, "apply_changes", map[string]any{
		"zone": zone, "view": "internal", "dry_run": true,
		"changes": []map[string]any{{"op": "put", "name": "tokmcp", "type": "A", "version": nil, "ttl": 300, "records": []string{"10.0.0.78"}}},
	})
	if err := expectMCPOK("viewTok MCP apply_changes internal", mcpInt, err); err != nil {
		return err
	}

	// 2. Token with explicit record_groups: [] MUST NOT see or call any record-group tool in MCP!
	noGrpTok, err := m.rest.createToken(ctx, m.adminCookie, map[string]any{
		"name":          "ext-no-groups",
		"role":          "administrator",
		"zones":         nil,
		"record_groups": []string{},
	})
	if err != nil {
		return err
	}
	ngMCP := m.mcp(noGrpTok)
	ngTools, err := ngMCP.listTools(ctx)
	if err != nil {
		return fmt.Errorf("noGrpTok MCP tools/list: %w", err)
	}
	groupTools := []string{
		"list_record_groups", "get_record_group", "create_record_group", "update_record_group",
		"delete_record_group", "list_group_records", "apply_group_changes",
		"attach_record_group", "detach_record_group", "get_group_history", "restore_group",
	}
	for _, gt := range groupTools {
		if slices.Contains(ngTools, gt) {
			return fmt.Errorf("token with record_groups:[] advertised %q in MCP tools/list: %v", gt, ngTools)
		}
	}
	// list_record_groups & HTTP GET /record-groups return empty list (zero leaked groups);
	// specific group operations return not_found and create_record_group returns forbidden!
	ngList, err := ngMCP.callTool(ctx, "list_record_groups", map[string]any{})
	if err := expectMCPOK("noGrpTok MCP list_record_groups", ngList, err); err != nil {
		return err
	}
	if items, _ := ngList.Data["items"].([]any); len(items) != 0 {
		return fmt.Errorf("noGrpTok MCP list_record_groups leaked groups: %s", ngList.Text)
	}
	for _, call := range []struct {
		tool, wantCode string
		args           map[string]any
	}{
		{"get_record_group", "not_found", map[string]any{"name": "std-site-01"}},
		{"list_group_records", "not_found", map[string]any{"name": "std-site-01"}},
		{"apply_group_changes", "not_found", map[string]any{"name": "std-site-01", "changes": []map[string]any{{"op": "put", "name": "x", "type": "A", "version": nil, "ttl": 300, "records": []string{"192.0.2.1"}}}}},
		{"create_record_group", "forbidden", map[string]any{"name": "blocked-grp"}},
	} {
		res, err := ngMCP.callTool(ctx, call.tool, call.args)
		if err := expectMCPErr("noGrpTok MCP "+call.tool, res, err, call.wantCode); err != nil {
			return err
		}
	}
	rep, err = m.rest.do(ctx, http.MethodGet, "/api/v1/record-groups", "", noGrpTok, "", "", nil)
	if err := expectHTTP("noGrpTok HTTP GET /record-groups", rep, err, http.StatusOK, ""); err != nil {
		return err
	}
	if items, _ := rep.body["items"].([]any); len(items) != 0 {
		return fmt.Errorf("noGrpTok HTTP GET /record-groups leaked groups: %s", rep.raw)
	}
	rep, err = m.rest.do(ctx, http.MethodGet, "/api/v1/record-groups/std-site-01", "", noGrpTok, "", "", nil)
	if err := expectHTTP("noGrpTok HTTP GET /record-groups/std-site-01", rep, err, http.StatusNotFound, "not_found"); err != nil {
		return err
	}
	rep, err = m.rest.do(ctx, http.MethodPost, "/api/v1/record-groups", "", noGrpTok, "", "", map[string]any{"name": "blocked-http-grp"})
	if err := expectHTTP("noGrpTok HTTP POST /record-groups", rep, err, http.StatusForbidden, "forbidden"); err != nil {
		return err
	}

	// 3. Token with restricted capabilities (only manage_options): allows PUT /options, denies POST /views!
	capTok, err := m.rest.createToken(ctx, m.adminCookie, map[string]any{
		"name":         "ext-cap-options-only",
		"role":         "zone_admin",
		"zones":        []string{zone},
		"capabilities": []string{"manage_options"},
	})
	if err != nil {
		return err
	}
	zGet, err := m.rest.do(ctx, http.MethodGet, "/api/v1/zones/"+zone, "", capTok, "", "", nil)
	if err := expectHTTP("capTok GET zone", zGet, err, http.StatusOK, ""); err != nil {
		return err
	}
	rep, err = m.rest.do(ctx, http.MethodPut, "/api/v1/zones/"+zone+"/options", "", capTok, zGet.etag(), "", map[string]any{
		"confine_to_zone": true,
	})
	if err := expectHTTP("capTok PUT /options allowed", rep, err, http.StatusOK, ""); err != nil {
		return err
	}
	rep, err = m.rest.do(ctx, http.MethodPost, "/api/v1/zones/"+zone+"/views", "", capTok, "", "", map[string]any{
		"name": "cap-blocked", "priority": 90, "networks": []string{"203.0.113.0/24"},
	})
	if err := expectHTTP("capTok POST /views blocked", rep, err, http.StatusForbidden, "forbidden"); err != nil {
		return err
	}

	// Verify GET /tokens returns extended scope fields cleanly.
	rep, err = m.rest.do(ctx, http.MethodGet, "/api/v1/tokens", m.adminCookie, "", "", "", nil)
	if err := expectHTTP("admin GET /tokens", rep, err, http.StatusOK, ""); err != nil {
		return err
	}
	var tokList struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(rep.raw, &tokList); err != nil || len(tokList.Items) < 3 {
		return fmt.Errorf("unexpected GET /tokens response: err=%w body=%s", err, rep.raw)
	}

	_, _ = fmt.Fprintln(m.out, "multitenancy [1d extended-tokens]: passed (view-scoped HTTP+MCP, record_groups:[] hidden/blocked in MCP, capabilities enforcement)")
	return nil
}
