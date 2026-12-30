package mcp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// TestAudit153MCPDetachMaterializeExfiltrationBlocked verifies A-1 in MCP:
// detach_record_group with materialize=true enforces CanSeeGroup and DefaultViewReadable so
// neither hidden merge=true groups nor unreadable @default records/groups can be exfiltrated.
func TestAudit153MCPDetachMaterializeExfiltrationBlocked(t *testing.T) {
	x := newTester(t)
	adminTok, _, _ := x.createToken("admin", auth.NewToken{
		Name:  "adm-full",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true, AllRecordGroups: true},
	})

	// Seed g-vis, g-secret (merge: true), and g-def-hidden (merge: true).
	for _, gn := range []string{"g-vis", "g-secret", "g-def-hidden"} {
		if _, err := x.store.CreateRecordGroup(t.Context(), store.CreateRecordGroupRequest{
			Author: "test", Source: store.SourceCLI, Name: gn, Description: gn,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := x.store.CommitGroupRRsets(t.Context(), store.GroupBatchRequest{
		Author: "test", Source: store.SourceCLI, Group: "g-vis",
		Edits: []store.GroupRRsetEdit{
			{Owner: "www", Type: dns.TypeTXT, TTL: 300, Records: []string{`"vis-mcp-txt"`}, Meta: &store.GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
			{Owner: "onlyvis", Type: dns.TypeA, TTL: 300, Records: []string{"10.0.0.1"}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := x.store.CommitGroupRRsets(t.Context(), store.GroupBatchRequest{
		Author: "test", Source: store.SourceCLI, Group: "g-secret",
		Edits: []store.GroupRRsetEdit{
			{Owner: "www", Type: dns.TypeTXT, TTL: 300, Records: []string{`"secret-mcp-group-txt"`}, Meta: &store.GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
			{Owner: "secret", Type: dns.TypeA, TTL: 300, Records: []string{"10.0.0.99"}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := x.store.CommitGroupRRsets(t.Context(), store.GroupBatchRequest{
		Author: "test", Source: store.SourceCLI, Group: "g-def-hidden",
		Edits: []store.GroupRRsetEdit{
			{Owner: "www", Type: dns.TypeTXT, TTL: 300, Records: []string{`"def-hidden-mcp-txt"`}, Meta: &store.GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Default view: scoped editor detaching g-vis with materialize=true must NOT exfiltrate g-secret.
	x.addZone("scoped.example")
	for _, gn := range []string{"g-vis", "g-secret"} {
		if _, err := x.store.AttachRecordGroup(t.Context(), store.AttachGroupRequest{
			Author: "test", Source: store.SourceCLI, Group: gn,
			Targets: []store.GroupTarget{{Zone: mustName("scoped.example")}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	x.addAccount("op153", false)
	x.setZonePermission("op153", "scoped.example", auth.PermissionInput{
		Role:         auth.Editor,
		Capabilities: &auth.ZoneCapabilities{ManageGroupsBinding: true},
	})
	x.setGroupPermission("op153", "g-vis", auth.GroupViewer)
	opTok, _, _ := x.createToken("op153", auth.NewToken{
		Name:  "op153-tok",
		Scope: auth.Scope{Role: auth.Editor, AllZones: true, AllRecordGroups: true},
	})

	det := x.callTool(opTok, "detach_record_group", map[string]any{
		"name":        "g-vis",
		"targets":     []map[string]any{{"zone": "scoped.example"}},
		"materialize": true,
	})
	if det.isError {
		t.Fatalf("detach_record_group failed: %s", det.text)
	}

	recs := x.callTool(adminTok, "list_records", map[string]any{"zone": "scoped.example", "name": "www", "type": "TXT"})
	if recs.isError || !strings.Contains(recs.text, "vis-mcp-txt") {
		t.Fatalf("expected vis-mcp-txt materialized: %s", recs.text)
	}
	if strings.Contains(recs.text, "secret-mcp-group-txt") {
		t.Fatalf("A-1 MCP exfiltration: hidden merge=true group g-secret leaked into materialized www/TXT: %s", recs.text)
	}

	// 2. Global admin with token restricted to RecordGroups=["g-vis"] must ALSO not exfiltrate g-secret.
	x.addZone("tok.example")
	for _, gn := range []string{"g-vis", "g-secret"} {
		if _, err := x.store.AttachRecordGroup(t.Context(), store.AttachGroupRequest{
			Author: "test", Source: store.SourceCLI, Group: gn,
			Targets: []store.GroupTarget{{Zone: mustName("tok.example")}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	restrictedAdmTok, _, _ := x.createToken("admin", auth.NewToken{
		Name: "adm-limited-grp",
		Scope: auth.Scope{
			Role:         auth.Administrator,
			AllZones:     true,
			RecordGroups: []string{"g-vis"},
		},
	})
	detAdm := x.callTool(restrictedAdmTok, "detach_record_group", map[string]any{
		"name":        "g-vis",
		"targets":     []map[string]any{{"zone": "tok.example"}},
		"materialize": true,
	})
	if detAdm.isError {
		t.Fatalf("restricted admin detach_record_group failed: %s", detAdm.text)
	}
	tokRecs := x.callTool(adminTok, "list_records", map[string]any{"zone": "tok.example", "name": "www", "type": "TXT"})
	if tokRecs.isError || !strings.Contains(tokRecs.text, "vis-mcp-txt") {
		t.Fatalf("expected vis-mcp-txt materialized in tok.example: %s", tokRecs.text)
	}
	if strings.Contains(tokRecs.text, "secret-mcp-group-txt") {
		t.Fatalf("A-1 MCP exfiltration via restricted admin token: g-secret leaked: %s", tokRecs.text)
	}

	// 3. Named view target with views_mode="explicit", @default="none", internal="editor":
	// materialize=true must NOT exfiltrate @default own records, @default groups, or hidden view groups.
	x.addZone("iso.example")
	x.putRecord("iso.example", "www", "TXT", `"default-mcp-secret"`)
	if _, err := x.store.AttachRecordGroup(t.Context(), store.AttachGroupRequest{
		Author: "test", Source: store.SourceCLI, Group: "g-def-hidden",
		Targets: []store.GroupTarget{{Zone: mustName("iso.example")}},
	}); err != nil {
		t.Fatal(err)
	}
	x.addView("iso.example", "internal", 10, []string{"10.0.0.0/8"})
	for _, gn := range []string{"g-vis", "g-secret"} {
		if _, err := x.store.AttachRecordGroup(t.Context(), store.AttachGroupRequest{
			Author: "test", Source: store.SourceCLI, Group: gn,
			Targets: []store.GroupTarget{{Zone: mustName("iso.example"), View: "internal"}},
		}); err != nil {
			t.Fatal(err)
		}
	}

	x.addAccount("viewop153", false)
	x.setZonePermission("viewop153", "iso.example", auth.PermissionInput{
		Role:      auth.Editor,
		ViewsMode: auth.ViewsModeExplicit,
		Views: map[string]auth.Role{
			auth.DefaultViewKey: auth.None,
			"internal":          auth.Editor,
		},
		Capabilities: &auth.ZoneCapabilities{ManageGroupsBinding: true},
	})
	x.setGroupPermission("viewop153", "g-vis", auth.GroupViewer)
	viewTok, _, _ := x.createToken("viewop153", auth.NewToken{
		Name:  "viewop153-tok",
		Scope: auth.Scope{Role: auth.Editor, AllZones: true, AllRecordGroups: true},
	})

	detView := x.callTool(viewTok, "detach_record_group", map[string]any{
		"name":        "g-vis",
		"targets":     []map[string]any{{"zone": "iso.example", "view": "internal"}},
		"materialize": true,
	})
	if detView.isError {
		t.Fatalf("named-view detach_record_group failed: %s", detView.text)
	}
	viewRecs := x.callTool(adminTok, "list_records", map[string]any{"zone": "iso.example", "view": "internal", "name": "www", "type": "TXT"})
	if viewRecs.isError || !strings.Contains(viewRecs.text, "vis-mcp-txt") {
		t.Fatalf("expected vis-mcp-txt materialized in iso.example internal view: %s", viewRecs.text)
	}
	for _, leaked := range []string{"default-mcp-secret", "secret-mcp-group-txt", "def-hidden-mcp-txt"} {
		if strings.Contains(viewRecs.text, leaked) {
			t.Fatalf("A-1 MCP exfiltration in named view with @default=none: %q leaked into %s", leaked, viewRecs.text)
		}
	}
}

// TestAudit153MCPGroupWarningsFiltered verifies A-M-1 in MCP:
// apply_group_changes (dry_run and commit) filters impacted_zones[].warnings[] by caller.CanSeeGroup.
func TestAudit153MCPGroupWarningsFiltered(t *testing.T) {
	x := newTester(t)
	x.addZone("warn.example")
	x.putRecord("warn.example", "visconf", "A", "192.0.2.1")
	x.putRecord("warn.example", "secconf", "A", "192.0.2.2")

	for _, gn := range []string{"g-vis", "g-secret"} {
		if _, err := x.store.CreateRecordGroup(t.Context(), store.CreateRecordGroupRequest{
			Author: "test", Source: store.SourceCLI, Name: gn, Description: gn,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := x.store.CommitGroupRRsets(t.Context(), store.GroupBatchRequest{
		Author: "test", Source: store.SourceCLI, Group: "g-vis",
		Edits: []store.GroupRRsetEdit{{Owner: "visconf", Type: dns.TypeCNAME, TTL: 300, Records: []string{"target.example."}}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := x.store.CommitGroupRRsets(t.Context(), store.GroupBatchRequest{
		Author: "test", Source: store.SourceCLI, Group: "g-secret",
		Edits: []store.GroupRRsetEdit{{Owner: "secconf", Type: dns.TypeCNAME, TTL: 300, Records: []string{"secret-target.example."}}},
	}); err != nil {
		t.Fatal(err)
	}
	for _, gn := range []string{"g-vis", "g-secret"} {
		if _, err := x.store.AttachRecordGroup(t.Context(), store.AttachGroupRequest{
			Author: "test", Source: store.SourceCLI, Group: gn,
			Targets: []store.GroupTarget{{Zone: mustName("warn.example")}},
		}); err != nil {
			t.Fatal(err)
		}
	}

	x.addAccount("ged153", false)
	x.setPermission("ged153", "warn.example", auth.Viewer)
	x.setGroupPermission("ged153", "g-vis", auth.GroupEditor)
	gedTok, _, _ := x.createToken("ged153", auth.NewToken{
		Name:  "ged153-tok",
		Scope: auth.Scope{Role: auth.Editor, AllZones: true, AllRecordGroups: true},
	})

	// dry_run=true must include g-vis warning and ZERO g-secret warnings.
	dry := x.callTool(gedTok, "apply_group_changes", map[string]any{
		"name":    "g-vis",
		"dry_run": true,
		"changes": []map[string]any{
			{"op": "put", "name": "extra", "type": "A", "ttl": 300, "records": []string{"192.0.2.50"}, "version": nil},
		},
	})
	if dry.isError {
		t.Fatalf("dry_run apply_group_changes failed: %s", dry.text)
	}
	if !strings.Contains(dry.text, `"g-vis"`) {
		t.Fatalf("expected g-vis warning in dry_run response: %s", dry.text)
	}
	if strings.Contains(dry.text, "g-secret") || strings.Contains(dry.text, "secconf") {
		t.Fatalf("A-M-1 MCP leak in dry_run apply_group_changes: %s", dry.text)
	}

	// Commit must also filter g-secret warnings.
	applied := x.callTool(gedTok, "apply_group_changes", map[string]any{
		"name": "g-vis",
		"changes": []map[string]any{
			{"op": "put", "name": "extra", "type": "A", "ttl": 300, "records": []string{"192.0.2.50"}, "version": nil},
		},
	})
	if applied.isError {
		t.Fatalf("apply_group_changes commit failed: %s", applied.text)
	}
	if !strings.Contains(applied.text, `"g-vis"`) {
		t.Fatalf("expected g-vis warning in commit response: %s", applied.text)
	}
	if strings.Contains(applied.text, "g-secret") || strings.Contains(applied.text, "secconf") {
		t.Fatalf("A-M-1 MCP leak in apply_group_changes commit: %s", applied.text)
	}
}

// TestAudit153MCPKeyFailureAndDenialAudit verifies B-M-01 in MCP:
// Policy denials (mcp.key_management != full, missing manage_keys, non-admin) and handler failures
// (wrong passphrase, key_tag_collision, short TSIG secret, hidden zone) emit TypeSecurity (level=warn,
// result!="ok") and audit_log entries without leaking secrets, passphrases, PEMs, or tokens.
func TestAudit153MCPKeyFailureAndDenialAudit(t *testing.T) {
	x := newTester(t)
	x.KeyManagement = config.MCPKeyManagementFull
	x.addZone("example.com")
	x.addZone("hidden153.example")

	x.addAccount("ed153", false)
	x.setPermission("ed153", "example.com", auth.Editor)

	fullTok, _, _ := x.createToken("admin", auth.NewToken{
		Name:  "adm-full",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true, ManageKeys: true, ExportPrivateKeys: true},
	})
	noKeysTok, _, _ := x.createToken("admin", auth.NewToken{
		Name:  "adm-nokeys",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true},
	})
	edManageTok, _, _ := x.createToken("ed153", auth.NewToken{
		Name:  "ed-manage",
		Scope: auth.Scope{Role: auth.Editor, Zones: []dns.Name{mustName("example.com")}, ManageKeys: true, ExportPrivateKeys: true},
	})

	// Prepare encrypted ECDSA PEM and import into example.com with ds_already_published=true
	// so example.com enters active state immediately.
	rawEC, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(rawEC)
	if err != nil {
		t.Fatal(err)
	}
	plainPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	ecPK, err := dnssec.ImportPrivateKey(plainPEM, dnssec.ImportKeyOptions{Algorithm: 13, Zone: mustName("example.com")})
	if err != nil {
		t.Fatal(err)
	}
	defer ecPK.Clear()
	encPhrase := "mcp-test-enc-phrase-153"
	badPhrase := "mcp-test-wrong-phrase-153"
	encExp, err := dnssec.ExportPrivateKey(ecPK, mustName("example.com"), dnssec.ExportPKCS8EncryptedPEM, []byte(encPhrase))
	if err != nil {
		t.Fatal(err)
	}
	defer encExp.Clear()
	encPEM := string(encExp.PrivatePEM)
	activePEM := string(plainPEM)

	st0 := x.callTool(fullTok, "get_dnssec", map[string]any{"zone": "example.com"})
	if st0.isError {
		t.Fatalf("get_dnssec failed: %s", st0.text)
	}
	imp0 := x.callTool(fullTok, "import_dnssec_key", map[string]any{
		"zone": "example.com", "private_key": encPEM, "passphrase": encPhrase,
		"mode": "import", "ds_already_published": true, "version": st0.data["version"], "confirm_target": "example.com",
	})
	if imp0.isError {
		t.Fatalf("setup import_dnssec_key failed: %s", imp0.text)
	}
	keysArr, _ := imp0.data["keys"].([]any)
	if len(keysArr) == 0 {
		t.Fatalf("expected active DNSSEC key: %s", imp0.text)
	}
	activeKeyID, _ := keysArr[0].(map[string]any)["id"].(string)
	dnssecVer, _ := imp0.data["version"].(string)

	// 1. Export denied because mcp.key_management == lifecycle (catalog.go policy gate).
	x.KeyManagement = config.MCPKeyManagementLifecycle
	expDenied := x.callTool(fullTok, "export_dnssec_key", map[string]any{
		"zone": "example.com", "key_id": activeKeyID, "format": "pkcs8_pem", "confirm_target": "example.com",
	})
	if !expDenied.isError || expDenied.errCode != "forbidden" {
		t.Fatalf("expected forbidden when key_management=lifecycle, got %v %q", expDenied.isError, expDenied.errCode)
	}

	// 2. Lifecycle denied because token lacks manage_keys (catalog.go policy gate).
	noManageDenied := x.callTool(noKeysTok, "manage_dnssec", map[string]any{
		"zone": "example.com", "action": "roll-key", "version": dnssecVer, "confirm_target": "example.com",
	})
	if !noManageDenied.isError || noManageDenied.errCode != "forbidden" {
		t.Fatalf("expected forbidden without manage_keys, got %v %q", noManageDenied.isError, noManageDenied.errCode)
	}

	// Switch back to full mode for subsequent handler-level failure tests.
	x.KeyManagement = config.MCPKeyManagementFull

	// 3. Non-admin denied on global TLS export (catalog.go globalAdmin gate).
	tlsDenied := x.callTool(edManageTok, "export_tls_key", map[string]any{
		"target": "tls", "format": "pkcs8_pem", "confirm_target": "tls",
	})
	if !tlsDenied.isError || tlsDenied.errCode != "forbidden" {
		t.Fatalf("expected forbidden for non-admin export_tls_key, got %v %q", tlsDenied.isError, tlsDenied.errCode)
	}

	// 4. Wrong passphrase on import_dnssec_key -> invalid_request (handler failure).
	badPass := x.callTool(fullTok, "import_dnssec_key", map[string]any{
		"zone": "example.com", "private_key": encPEM, "passphrase": badPhrase,
		"mode": "roll_import", "version": dnssecVer, "confirm_target": "example.com",
	})
	if !badPass.isError || badPass.errCode != "invalid_request" {
		t.Fatalf("expected invalid_request for wrong passphrase, got %v %q (%s)", badPass.isError, badPass.errCode, badPass.text)
	}

	// 5. key_tag_collision on import_dnssec_key roll_import.
	coll := x.callTool(fullTok, "import_dnssec_key", map[string]any{
		"zone": "example.com", "private_key": activePEM,
		"mode": "roll_import", "version": dnssecVer, "confirm_target": "example.com",
	})
	if !coll.isError || coll.errCode != "key_tag_collision" {
		t.Fatalf("expected key_tag_collision, got %v %q (%s)", coll.isError, coll.errCode, coll.text)
	}

	// 6. Short TSIG secret on import_tsig_key -> invalid_request.
	shortTSIG := base64.StdEncoding.EncodeToString([]byte("short-mcp-tsig-153"))
	badTSIG := x.callTool(fullTok, "import_tsig_key", map[string]any{
		"zone": "example.com", "name": "shortbad", "algorithm": "hmac-sha256",
		"secret": shortTSIG, "confirm_target": "example.com",
	})
	if !badTSIG.isError || badTSIG.errCode != "invalid_request" {
		t.Fatalf("expected invalid_request for short TSIG secret, got %v %q", badTSIG.isError, badTSIG.errCode)
	}

	// 7. Hidden zone keeps anti-oracle not_found on create_tsig_key.
	hidErr := x.callTool(edManageTok, "create_tsig_key", map[string]any{
		"zone": "hidden153.example", "name": "probe", "algorithm": "hmac-sha256", "confirm_target": "hidden153.example",
	})
	if !hidErr.isError || hidErr.errCode != "not_found" {
		t.Fatalf("expected not_found on hidden zone, got %v %q", hidErr.isError, hidErr.errCode)
	}

	// 8. System key failure (invalid new_key on rotate_master_key) and refusal (generate_secret without manage_keys).
	badNewMasterKey := strings.Repeat("z", 64)
	badMK := x.callTool(fullTok, "rotate_master_key", map[string]any{
		"new_key": badNewMasterKey, "force": true, "confirm_target": "master.key",
	})
	if !badMK.isError || badMK.errCode != "invalid_request" {
		t.Fatalf("expected invalid_request on bad new_key, got %v %q", badMK.isError, badMK.errCode)
	}
	genDenied := x.callTool(noKeysTok, "generate_secret", map[string]any{"confirm_target": "system"})
	if !genDenied.isError || genDenied.errCode != "forbidden" {
		t.Fatalf("expected forbidden for generate_secret without manage_keys, got %v %q", genDenied.isError, genDenied.errCode)
	}

	// Verify audit_log entries and TypeSecurity WARN logs, with ZERO secret leakage!
	auditPage, err := x.store.ListAudit(t.Context(), store.AuditFilter{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	hasAudit := func(action, sub1, sub2 string) bool {
		for _, it := range auditPage.Items {
			if it.Origin == "mcp" && it.Action == action && strings.Contains(it.Detail, sub1) && strings.Contains(it.Detail, sub2) {
				return true
			}
		}
		return false
	}
	for _, tc := range []struct {
		action, sub1, sub2 string
	}{
		{"dnssec.export", "result=denied", "code=forbidden"},
		{"dnssec.manage", "result=denied", "code=forbidden"},
		{"tls.export", "result=denied", "code=forbidden"},
		{"dnssec.roll_import", "result=error", "code=invalid_request"},
		{"dnssec.roll_import", "result=error", "code=key_tag_collision"},
		{"tsig_key.import", "result=error", "code=invalid_request"},
		{"tsig_key.create", "result=error", "code=not_found"},
		{"system.rotate_master_key", "result=error", "code=invalid_request"},
		{"system.generate_secret", "result=denied", "code=forbidden"},
	} {
		if !hasAudit(tc.action, tc.sub1, tc.sub2) {
			t.Errorf("MCP audit_log missing action=%q detail containing %q and %q; items=%+v",
				tc.action, tc.sub1, tc.sub2, auditPage.Items)
		}
	}

	_ = x.Logger.Shutdown(t.Context())
	logText := x.log.String()
	for _, want := range []string{
		`"type":"security"`,
		`"level":"warn"`,
		`"result":"denied"`,
		`"result":"error"`,
		`"code":"key_tag_collision"`,
	} {
		if !strings.Contains(logText, want) {
			t.Errorf("MCP security log missing %s; log=%s", want, logText)
		}
	}

	var auditBuf strings.Builder
	for _, it := range auditPage.Items {
		auditBuf.WriteString(it.Action + " " + it.Target + " " + it.Detail + "\n")
	}
	combined := logText + "\n" + auditBuf.String()
	for _, secret := range []string{encPhrase, badPhrase, activePEM, encPEM, string(plainPEM), shortTSIG, badNewMasterKey, fullTok, noKeysTok, edManageTok} {
		if strings.Contains(combined, secret) {
			t.Errorf("CRITICAL: secret leaked into MCP security logs or audit_log!")
		}
	}
}

// TestAudit153MCPDeleteAuthzOrdering verifies D-M-01 and D-#2 in MCP:
// delete_record_group and delete_zone enforce authorization (and anti-oracle visibility)
// BEFORE validating version, confirm/confirm_zone, or writes_stopped.
func TestAudit153MCPDeleteAuthzOrdering(t *testing.T) {
	x := newTester(t)

	// Setup two tenants, zones, and record groups.
	x.addTenant(auth.TenantInput{Slug: "ta", Name: "Tenant A"})
	x.addTenant(auth.TenantInput{Slug: "tb", Name: "Tenant B"})

	x.addAccount("adm-setup", true)
	admTok, _, _ := x.createToken("adm-setup", auth.NewToken{
		Name:  "adm-setup-tok",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true, AllRecordGroups: true},
	})

	// Zones: za in Tenant A, zb in Tenant B, zshared (unassigned, viewer-only for taAdmin).
	for _, zc := range []struct {
		name, tenant string
	}{
		{"za.example", "ta"},
		{"zb.example", "tb"},
		{"zshared.example", ""},
	} {
		args := map[string]any{
			"name":        zc.name,
			"nameservers": []string{"ns1.example.net."},
			"contact":     "hostmaster.example.net.",
		}
		if zc.tenant != "" {
			args["tenant_id"] = zc.tenant
		}
		if cr := x.callTool(admTok, "create_zone", args); cr.isError {
			t.Fatalf("create_zone(%s): %s", zc.name, cr.text)
		}
	}

	// Groups: g-ta (Tenant A), g-tb (Tenant B, hidden from taAdmin), g-view (viewer-only for taAdmin).
	for _, gc := range []struct {
		name, tenant string
	}{
		{"g-ta", "ta"},
		{"g-tb", "tb"},
		{"g-view", ""},
	} {
		if _, err := x.store.CreateRecordGroup(t.Context(), store.CreateRecordGroupRequest{
			Author: "test", Source: store.SourceCLI, Name: gc.name, TenantID: gc.tenant,
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Plain viewer without any admin/tenant_admin or group_admin privileges.
	x.addAccount("viewer153", false)
	x.setPermission("viewer153", "zshared.example", auth.Viewer)
	x.setGroupPermission("viewer153", "g-view", auth.GroupViewer)
	viewerTok, _, _ := x.createToken("viewer153", auth.NewToken{
		Name:  "viewer153-tok",
		Scope: auth.Scope{Role: auth.Viewer, AllZones: true, AllRecordGroups: true},
	})

	// Tenant A admin (has ManageZone on za.example and ManageRecordGroup on g-ta,
	// Viewer only on zshared.example and g-view, ZERO access on zb.example and g-tb).
	x.addAccount("ta-admin", false)
	x.setTenantMember("ta", "ta-admin", auth.TenantAdmin)
	x.setPermission("ta-admin", "zshared.example", auth.Viewer)
	x.setGroupPermission("ta-admin", "g-view", auth.GroupEditor)
	taTok, _, _ := x.createToken("ta-admin", auth.NewToken{
		Name:  "ta-admin-tok",
		Scope: auth.Scope{Role: auth.ZoneAdmin, AllZones: true, AllRecordGroups: true},
	})

	// Enable writes_stopped to also verify authz fires BEFORE writes_stopped!
	x.store.setWritesStopped(store.ErrWritesStopped)
	defer x.store.setWritesStopped(nil)

	// --- D-M-01: delete_record_group ---
	// 1. Viewer (no GroupAdmin) calling delete_record_group with missing version & missing confirm -> forbidden (never version_required/invalid_request/writes_stopped).
	if r := x.callTool(viewerTok, "delete_record_group", map[string]any{"name": "g-view"}); !r.isError || r.errCode != "forbidden" {
		t.Fatalf("viewer delete_record_group missing version/confirm: got %v %q, want forbidden", r.isError, r.errCode)
	}
	// 2. Tenant A admin (GroupEditor on g-view) with wrong confirm & missing version -> forbidden.
	if r := x.callTool(taTok, "delete_record_group", map[string]any{"name": "g-view", "confirm": "wrong"}); !r.isError || r.errCode != "forbidden" {
		t.Fatalf("group_editor delete_record_group wrong confirm/missing version: got %v %q, want forbidden", r.isError, r.errCode)
	}
	// 3. Tenant A admin on hidden group g-tb vs nonexistent group -> both return not_found (zero oracle!), never version_required/invalid_request/writes_stopped.
	if r := x.callTool(taTok, "delete_record_group", map[string]any{"name": "g-tb", "confirm": "wrong"}); !r.isError || r.errCode != "not_found" {
		t.Fatalf("ta-admin delete_record_group hidden g-tb: got %v %q, want not_found", r.isError, r.errCode)
	}
	if r := x.callTool(taTok, "delete_record_group", map[string]any{"name": "g-nonexistent", "confirm": "wrong"}); !r.isError || r.errCode != "not_found" {
		t.Fatalf("ta-admin delete_record_group nonexistent: got %v %q, want not_found", r.isError, r.errCode)
	}
	// 4. Tenant A admin on own group g-ta (authorized!): missing version -> version_required; bad confirm -> invalid_request; valid args -> writes_stopped.
	gTA, _ := x.store.RecordGroup("g-ta")
	if r := x.callTool(taTok, "delete_record_group", map[string]any{"name": "g-ta"}); !r.isError || r.errCode != "version_required" {
		t.Fatalf("authorized delete_record_group missing version: got %v %q, want version_required", r.isError, r.errCode)
	}
	if r := x.callTool(taTok, "delete_record_group", map[string]any{"name": "g-ta", "version": gTA.Version.String(), "confirm": "wrong"}); !r.isError || r.errCode != "invalid_request" {
		t.Fatalf("authorized delete_record_group wrong confirm: got %v %q, want invalid_request", r.isError, r.errCode)
	}
	if r := x.callTool(taTok, "delete_record_group", map[string]any{"name": "g-ta", "version": gTA.Version.String(), "confirm": "g-ta"}); !r.isError || r.errCode != "writes_stopped" {
		t.Fatalf("authorized delete_record_group with writes_stopped: got %v %q, want writes_stopped", r.isError, r.errCode)
	}

	// --- D-#2: delete_zone ---
	// 1. Plain viewer with missing version & wrong confirm_zone -> forbidden (never version_required/invalid_request/writes_stopped).
	if r := x.callTool(viewerTok, "delete_zone", map[string]any{"zone": "zshared.example", "confirm_zone": "wrong"}); !r.isError || r.errCode != "forbidden" {
		t.Fatalf("viewer delete_zone missing version/wrong confirm: got %v %q, want forbidden", r.isError, r.errCode)
	}
	// 2. Tenant A admin on visible viewer-only zone zshared.example with missing version & wrong confirm_zone -> forbidden.
	if r := x.callTool(taTok, "delete_zone", map[string]any{"zone": "zshared.example", "confirm_zone": "wrong"}); !r.isError || r.errCode != "forbidden" {
		t.Fatalf("ta-admin delete_zone on viewer-only zone: got %v %q, want forbidden", r.isError, r.errCode)
	}
	// 3. Tenant A admin on hidden zone zb.example vs nonexistent zone -> both return not_found (zero oracle!), never version_required/invalid_request.
	if r := x.callTool(taTok, "delete_zone", map[string]any{"zone": "zb.example", "confirm_zone": "wrong"}); !r.isError || r.errCode != "not_found" {
		t.Fatalf("ta-admin delete_zone hidden zb.example: got %v %q, want not_found", r.isError, r.errCode)
	}
	if r := x.callTool(taTok, "delete_zone", map[string]any{"zone": "missing153.example", "confirm_zone": "wrong"}); !r.isError || r.errCode != "not_found" {
		t.Fatalf("ta-admin delete_zone nonexistent: got %v %q, want not_found", r.isError, r.errCode)
	}
	// 4. Tenant A admin on own zone za.example (authorized!): missing version -> version_required; wrong confirm -> invalid_request; valid -> writes_stopped.
	zA, _ := x.store.ZoneInfo(store.ZoneKey(mustName("za.example")))
	if r := x.callTool(taTok, "delete_zone", map[string]any{"zone": "za.example"}); !r.isError || r.errCode != "version_required" {
		t.Fatalf("authorized delete_zone missing version: got %v %q, want version_required", r.isError, r.errCode)
	}
	if r := x.callTool(taTok, "delete_zone", map[string]any{"zone": "za.example", "version": zA.Version.String(), "confirm_zone": "wrong.example"}); !r.isError || r.errCode != "invalid_request" {
		t.Fatalf("authorized delete_zone wrong confirm_zone: got %v %q, want invalid_request", r.isError, r.errCode)
	}
	if r := x.callTool(taTok, "delete_zone", map[string]any{"zone": "za.example", "version": zA.Version.String(), "confirm_zone": "za.example"}); !r.isError || r.errCode != "writes_stopped" {
		t.Fatalf("authorized delete_zone with writes_stopped: got %v %q, want writes_stopped", r.isError, r.errCode)
	}
}
