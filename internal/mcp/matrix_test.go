package mcp

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

var allTools = []string{
	"list_zones",
	"get_zone",
	"list_views",
	"list_records",
	"apply_changes",
	"get_history",
	"restore",
	"create_zone",
	"delete_zone",
	"get_dnssec",
	"get_servers",
	"import_zone",
	"export_zone",
	"list_record_groups",
	"get_record_group",
	"create_record_group",
	"update_record_group",
	"delete_record_group",
	"list_group_records",
	"apply_group_changes",
	"attach_record_group",
	"detach_record_group",
	"get_group_history",
	"restore_group",
	"list_generate_rules",
	"create_generate_rule",
	"update_generate_rule",
	"delete_generate_rule",
	"preview_generate_rule",
	"get_domain_tree",
	"search_records",
}

// TestRoleMatrix verifies every actor from specs/010, specs/012, specs/021, and specs/022 against both
// tools/list and tools/call across all 24 tools.
func TestRoleMatrix(t *testing.T) {
	x := newTester(t)

	// Zones: example.com (in scope for scoped actors) and other.example (out of scope).
	x.addZone("example.com")
	x.addZone("other.example")
	x.putRecord("example.com", "www", "A", "192.0.2.1")
	x.putRecord("example.com", "_acme-challenge", "TXT", `"tok1"`)
	x.putRecord("example.com", "_acme-challenge.sub", "TXT", `"toksub"`)
	x.putRecord("other.example", "www", "A", "198.51.100.1")
	x.addServerRecord(x.store.ServerID().String(), "ns1", []string{"192.0.2.1:2054"}, "0.0.5")
	if _, err := x.store.CreateRecordGroup(t.Context(), store.CreateRecordGroupRequest{
		Author: "test", Source: store.SourceCLI, Name: "shared-group", Description: "matrix",
	}); err != nil {
		t.Fatal(err)
	}

	// Accounts & permissions.
	x.addAccount("viewer", false)
	x.setPermission("viewer", "example.com", auth.Viewer)
	x.setGroupPermission("viewer", "shared-group", auth.GroupViewer)

	x.addAccount("editor", false)
	x.setPermission("editor", "example.com", auth.Editor)
	x.setGroupPermission("editor", "shared-group", auth.GroupViewer)

	x.addAccount("scopedadmin", true)
	x.addAccount("disabled", true)
	x.addAccount("nozones", false)
	x.addZone("ephemeral.example")
	x.setPermission("nozones", "ephemeral.example", auth.Editor)
	noZonesTok, _, _ := x.createToken("nozones", auth.NewToken{
		Name:  "nozones-tok",
		Scope: auth.Scope{Role: auth.Editor, AllZones: true},
	})
	x.deleteZoneDirect("ephemeral.example")

	// Tokens & credentials.
	adminGlobalTok, _, _ := x.createToken("admin", auth.NewToken{
		Name:  "global-admin",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true},
	})
	adminScopedTok, _, _ := x.createToken("scopedadmin", auth.NewToken{
		Name:  "scoped-admin",
		Scope: auth.Scope{Role: auth.Administrator, Zones: []dns.Name{mustName("example.com")}},
	})
	editorTok, _, _ := x.createToken("editor", auth.NewToken{
		Name:  "editor-tok",
		Scope: auth.Scope{Role: auth.Editor, AllZones: true},
	})
	viewerTok, _, _ := x.createToken("viewer", auth.NewToken{
		Name:  "viewer-tok",
		Scope: auth.Scope{Role: auth.Viewer, AllZones: true},
	})
	acmeEditorTok, _, _ := x.createToken("editor", auth.NewToken{
		Name:  "acme-editor",
		Scope: auth.Scope{Role: auth.Editor, Zones: []dns.Name{mustName("example.com")}, ACMEOnly: true},
	})
	acmeViewerTok, _, _ := x.createToken("viewer", auth.NewToken{
		Name:  "acme-viewer",
		Scope: auth.Scope{Role: auth.Viewer, Zones: []dns.Name{mustName("example.com")}, ACMEOnly: true},
	})

	// Expired, revoked, and disabled-account tokens.
	adminCaller := x.sessionCaller("admin")
	expTime := time.Now().Add(500 * time.Millisecond)
	_, expiredVal, err := x.Auth.CreateToken(t.Context(), adminCaller, auth.NewToken{
		Name:    "expired-tok",
		Scope:   auth.Scope{Role: auth.Administrator, AllZones: true},
		Expires: expTime,
	})
	if err != nil {
		t.Fatal(err)
	}
	expiredTok := expiredVal.Reveal()
	if wait := time.Until(expTime) + 20*time.Millisecond; wait > 0 {
		time.Sleep(wait)
	}
	revokedTok, revokedID, revokedVer := x.createToken("admin", auth.NewToken{
		Name:  "revoked-tok",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true},
	})
	x.deleteToken("admin", revokedID, revokedVer)

	disabledTok, _, _ := x.createToken("disabled", auth.NewToken{
		Name:  "disabled-tok",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true},
	})
	x.deactivateAccount("disabled")

	adminSession := x.login("admin")
	basicHeader := "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:"+newPassword))

	// Part 1: Unauthenticated / invalid / non-Bearer credentials are refused on BOTH tools/list and all 10 tools/call.
	badCreds := []struct {
		name       string
		opts       httpOpts
		wantStatus int
		wantCode   string
	}{
		{"no_credential", httpOpts{}, http.StatusUnauthorized, "authentication_required"},
		{"web_session_cookie", httpOpts{cookie: adminSession}, http.StatusForbidden, "credential_not_accepted"},
		{"basic_auth", httpOpts{authHeader: basicHeader}, http.StatusForbidden, "credential_not_accepted"},
		{"invalid_token", httpOpts{token: "udns_" + strings.Repeat("a", 16) + "_" + strings.Repeat("0", 64)}, http.StatusUnauthorized, "invalid_token"},
		{"expired_token", httpOpts{token: expiredTok}, http.StatusUnauthorized, "invalid_token"},
		{"revoked_token", httpOpts{token: revokedTok}, http.StatusUnauthorized, "invalid_token"},
		{"disabled_account", httpOpts{token: disabledTok}, http.StatusUnauthorized, "invalid_token"},
	}

	for _, bc := range badCreds {
		t.Run("auth_"+bc.name, func(t *testing.T) {
			o := bc.opts
			o.body = map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
			assertHTTPProblem(t, x.doHTTP(o), bc.wantStatus, bc.wantCode)

			for _, tool := range allTools {
				o := bc.opts
				o.body = map[string]any{
					"jsonrpc": "2.0",
					"id":      2,
					"method":  "tools/call",
					"params":  map[string]any{"name": tool, "arguments": map[string]any{}},
				}
				assertHTTPProblem(t, x.doHTTP(o), bc.wantStatus, bc.wantCode)
			}
		})
	}

	// Part 2: Authenticated actors — verify exact tools/list visibility AND tools/call outcome for ALL 10 tools.
	type outcome string
	const (
		allow       outcome = "ok"
		forbid      outcome = "forbidden"
		notAccepted outcome = "credential_not_accepted"
		miss        outcome = "not_found"
	)

	actors := []struct {
		name       string
		token      string
		wantListed []string
		inZone     map[string]outcome // target zone = example.com
		outZone    map[string]outcome // target zone = other.example (for zone-scoped tools)
	}{
		{
			name:  "global_admin",
			token: adminGlobalTok,
			wantListed: append(
				append(slices.Clone(allTools[:24]), "list_dnssec_keys", "list_tsig_keys", "get_tls_status", "get_system_keys_status"),
				"list_generate_rules", "create_generate_rule", "update_generate_rule", "delete_generate_rule", "preview_generate_rule",
				"get_domain_tree", "search_records",
				"list_zone_certificates", "get_zone_certificate", "configure_zone_certificate", "create_record_certificate",
				"renew_zone_certificate", "revoke_zone_certificate", "upload_zone_certificate", "delete_zone_certificate",
				"download_zone_certificate_bundle", "list_zone_certificate_history", "get_zone_certificate_version",
				"list_managed_keys", "get_managed_key", "create_managed_key", "import_managed_key", "rotate_managed_key",
				"generate_managed_key_csr", "list_managed_key_versions", "get_managed_key_private", "delete_managed_key",
				"list_acme_profiles", "roll_zone_acme_account_key",
			),
			inZone: map[string]outcome{
				"list_zones": allow, "get_zone": allow, "list_views": allow, "list_records": allow, "apply_changes": allow,
				"get_history": allow, "restore": allow, "create_zone": allow, "delete_zone": allow,
				"get_dnssec": allow, "get_servers": allow, "import_zone": allow, "export_zone": allow,
				"list_record_groups": allow, "get_record_group": allow, "create_record_group": allow,
				"update_record_group": allow, "delete_record_group": allow, "list_group_records": allow,
				"apply_group_changes": allow, "attach_record_group": allow, "detach_record_group": allow,
				"get_group_history": allow, "restore_group": allow,
				"list_generate_rules": allow, "create_generate_rule": allow, "update_generate_rule": allow,
				"delete_generate_rule": allow, "preview_generate_rule": allow,
				"get_domain_tree": allow, "search_records": allow,
			},
			outZone: map[string]outcome{
				"get_zone": allow, "list_views": allow, "list_records": allow, "apply_changes": allow,
				"get_history": allow, "restore": allow, "get_dnssec": allow,
				"import_zone": allow, "export_zone": allow,
				"attach_record_group": allow, "detach_record_group": allow,
				"list_generate_rules": allow, "create_generate_rule": allow, "update_generate_rule": allow,
				"delete_generate_rule": allow, "preview_generate_rule": allow,
				"get_domain_tree": allow, "search_records": allow,
			},
		},
		{
			name:  "scoped_admin",
			token: adminScopedTok,
			wantListed: []string{
				"list_zones", "get_zone", "list_views", "list_records", "apply_changes", "get_history", "restore", "get_dnssec", "import_zone", "export_zone",
				"list_dnssec_keys", "list_tsig_keys",
				"list_generate_rules", "create_generate_rule", "update_generate_rule", "delete_generate_rule", "preview_generate_rule",
				"get_domain_tree", "search_records",
				"list_zone_certificates", "get_zone_certificate", "configure_zone_certificate", "create_record_certificate",
				"renew_zone_certificate", "revoke_zone_certificate", "upload_zone_certificate", "delete_zone_certificate",
				"download_zone_certificate_bundle", "list_zone_certificate_history", "get_zone_certificate_version",
				"list_managed_keys", "get_managed_key", "create_managed_key", "import_managed_key", "rotate_managed_key",
				"generate_managed_key_csr", "list_managed_key_versions", "get_managed_key_private", "delete_managed_key",
				"list_acme_profiles",
			},
			inZone: map[string]outcome{
				"list_zones": allow, "get_zone": allow, "list_views": allow, "list_records": allow, "apply_changes": allow,
				"get_history": allow, "restore": allow, "create_zone": forbid, "delete_zone": forbid,
				"get_dnssec": allow, "get_servers": forbid, "import_zone": allow, "export_zone": allow,
				"list_record_groups": allow, "get_record_group": miss, "create_record_group": forbid,
				"update_record_group": miss, "delete_record_group": miss, "list_group_records": miss,
				"apply_group_changes": miss, "attach_record_group": miss, "detach_record_group": miss,
				"get_group_history": miss, "restore_group": miss,
				"list_generate_rules": allow, "create_generate_rule": allow, "update_generate_rule": allow,
				"delete_generate_rule": allow, "preview_generate_rule": allow,
				"get_domain_tree": allow, "search_records": allow,
			},
			outZone: map[string]outcome{
				"get_zone": miss, "list_views": miss, "list_records": miss, "apply_changes": miss,
				"get_history": miss, "restore": miss, "get_dnssec": miss,
				"import_zone": miss, "export_zone": miss,
				"attach_record_group": miss, "detach_record_group": miss,
				"list_generate_rules": miss, "create_generate_rule": miss, "update_generate_rule": miss,
				"delete_generate_rule": miss, "preview_generate_rule": miss,
				"get_domain_tree": miss, "search_records": allow,
			},
		},
		{
			name:  "editor",
			token: editorTok,
			wantListed: []string{
				"list_zones", "get_zone", "list_views", "list_records", "apply_changes", "get_history", "restore", "get_dnssec", "import_zone", "export_zone",
				"list_record_groups", "get_record_group", "list_group_records", "attach_record_group", "detach_record_group", "get_group_history",
				"list_dnssec_keys", "list_tsig_keys",
				"list_generate_rules", "preview_generate_rule",
				"get_domain_tree", "search_records",
				"list_zone_certificates", "get_zone_certificate", "list_zone_certificate_history", "get_zone_certificate_version",
				"list_managed_keys", "get_managed_key", "list_managed_key_versions", "list_acme_profiles",
			},
			inZone: map[string]outcome{
				"list_zones": allow, "get_zone": allow, "list_views": allow, "list_records": allow, "apply_changes": allow,
				"get_history": allow, "restore": allow, "create_zone": forbid, "delete_zone": forbid,
				"get_dnssec": allow, "get_servers": forbid, "import_zone": allow, "export_zone": allow,
				"list_record_groups": allow, "get_record_group": allow, "create_record_group": forbid,
				"update_record_group": forbid, "delete_record_group": forbid, "list_group_records": allow,
				"apply_group_changes": forbid, "attach_record_group": allow, "detach_record_group": allow,
				"get_group_history": allow, "restore_group": forbid,
				"list_generate_rules": allow, "create_generate_rule": forbid, "update_generate_rule": forbid,
				"delete_generate_rule": forbid, "preview_generate_rule": allow,
				"get_domain_tree": allow, "search_records": allow,
			},
			outZone: map[string]outcome{
				"get_zone": miss, "list_views": miss, "list_records": miss, "apply_changes": miss,
				"get_history": miss, "restore": miss, "get_dnssec": miss,
				"import_zone": miss, "export_zone": miss,
				"attach_record_group": miss, "detach_record_group": miss,
				"list_generate_rules": miss, "create_generate_rule": miss, "update_generate_rule": miss,
				"delete_generate_rule": miss, "preview_generate_rule": miss,
				"get_domain_tree": miss, "search_records": allow,
			},
		},
		{
			name:  "viewer",
			token: viewerTok,
			wantListed: []string{
				"list_zones", "get_zone", "list_views", "list_records", "get_history", "get_dnssec", "export_zone",
				"list_record_groups", "get_record_group", "list_group_records", "get_group_history",
				"list_dnssec_keys",
				"list_generate_rules", "preview_generate_rule",
				"get_domain_tree", "search_records",
				"list_zone_certificates", "get_zone_certificate", "list_zone_certificate_history", "get_zone_certificate_version",
				"list_managed_keys", "get_managed_key", "list_managed_key_versions", "list_acme_profiles",
			},
			inZone: map[string]outcome{
				"list_zones": allow, "get_zone": allow, "list_views": allow, "list_records": allow, "apply_changes": forbid,
				"get_history": allow, "restore": forbid, "create_zone": forbid, "delete_zone": forbid,
				"get_dnssec": allow, "get_servers": forbid, "import_zone": forbid, "export_zone": allow,
				"list_record_groups": allow, "get_record_group": allow, "create_record_group": forbid,
				"update_record_group": forbid, "delete_record_group": forbid, "list_group_records": allow,
				"apply_group_changes": forbid, "attach_record_group": forbid, "detach_record_group": forbid,
				"get_group_history": allow, "restore_group": forbid,
				"list_generate_rules": allow, "create_generate_rule": forbid, "update_generate_rule": forbid,
				"delete_generate_rule": forbid, "preview_generate_rule": allow,
				"get_domain_tree": allow, "search_records": allow,
			},
			outZone: map[string]outcome{
				"get_zone": miss, "list_views": miss, "list_records": miss, "apply_changes": miss,
				"get_history": miss, "restore": miss, "get_dnssec": miss,
				"import_zone": miss, "export_zone": miss,
				"attach_record_group": miss, "detach_record_group": miss,
				"list_generate_rules": miss, "create_generate_rule": miss, "update_generate_rule": miss,
				"delete_generate_rule": miss, "preview_generate_rule": miss,
				"get_domain_tree": miss, "search_records": allow,
			},
		},
		{
			name:       "acme_editor",
			token:      acmeEditorTok,
			wantListed: []string{"list_zones", "get_zone", "list_records", "apply_changes"},
			inZone: map[string]outcome{
				"list_zones": allow, "get_zone": allow, "list_views": notAccepted, "list_records": allow, "apply_changes": allow,
				"get_history": notAccepted, "restore": notAccepted, "create_zone": notAccepted, "delete_zone": notAccepted,
				"get_dnssec": notAccepted, "get_servers": notAccepted, "import_zone": notAccepted, "export_zone": notAccepted,
				"list_record_groups": notAccepted, "get_record_group": notAccepted, "create_record_group": notAccepted,
				"update_record_group": notAccepted, "delete_record_group": notAccepted, "list_group_records": notAccepted,
				"apply_group_changes": notAccepted, "attach_record_group": notAccepted, "detach_record_group": notAccepted,
				"get_group_history": notAccepted, "restore_group": notAccepted,
				"list_generate_rules": notAccepted, "create_generate_rule": notAccepted, "update_generate_rule": notAccepted,
				"delete_generate_rule": notAccepted, "preview_generate_rule": notAccepted,
				"get_domain_tree": notAccepted, "search_records": notAccepted,
			},
			outZone: map[string]outcome{
				"get_zone": miss, "list_views": notAccepted, "list_records": miss, "apply_changes": miss,
				"get_history": notAccepted, "restore": notAccepted, "get_dnssec": notAccepted,
				"import_zone": notAccepted, "export_zone": notAccepted,
				"attach_record_group": notAccepted, "detach_record_group": notAccepted,
				"list_generate_rules": notAccepted, "create_generate_rule": notAccepted, "update_generate_rule": notAccepted,
				"delete_generate_rule": notAccepted, "preview_generate_rule": notAccepted,
				"get_domain_tree": notAccepted, "search_records": notAccepted,
			},
		},
		{
			name:       "acme_viewer",
			token:      acmeViewerTok,
			wantListed: []string{"list_zones", "get_zone", "list_records"},
			inZone: map[string]outcome{
				"list_zones": allow, "get_zone": allow, "list_views": notAccepted, "list_records": allow, "apply_changes": forbid,
				"get_history": notAccepted, "restore": notAccepted, "create_zone": notAccepted, "delete_zone": notAccepted,
				"get_dnssec": notAccepted, "get_servers": notAccepted, "import_zone": notAccepted, "export_zone": notAccepted,
				"list_record_groups": notAccepted, "get_record_group": notAccepted, "create_record_group": notAccepted,
				"update_record_group": notAccepted, "delete_record_group": notAccepted, "list_group_records": notAccepted,
				"apply_group_changes": notAccepted, "attach_record_group": notAccepted, "detach_record_group": notAccepted,
				"get_group_history": notAccepted, "restore_group": notAccepted,
				"list_generate_rules": notAccepted, "create_generate_rule": notAccepted, "update_generate_rule": notAccepted,
				"delete_generate_rule": notAccepted, "preview_generate_rule": notAccepted,
				"get_domain_tree": notAccepted, "search_records": notAccepted,
			},
			outZone: map[string]outcome{
				"get_zone": miss, "list_views": notAccepted, "list_records": miss, "apply_changes": miss,
				"get_history": notAccepted, "restore": notAccepted, "get_dnssec": notAccepted,
				"import_zone": notAccepted, "export_zone": notAccepted,
				"attach_record_group": notAccepted, "detach_record_group": notAccepted,
				"list_generate_rules": notAccepted, "create_generate_rule": notAccepted, "update_generate_rule": notAccepted,
				"delete_generate_rule": notAccepted, "preview_generate_rule": notAccepted,
				"get_domain_tree": notAccepted, "search_records": notAccepted,
			},
		},
		{
			name:       "no_zones_account",
			token:      noZonesTok,
			wantListed: []string{"list_zones", "get_domain_tree", "search_records"},
			inZone: map[string]outcome{
				"list_zones": allow, "get_zone": miss, "list_views": miss, "list_records": miss, "apply_changes": miss,
				"get_history": miss, "restore": miss, "create_zone": forbid, "delete_zone": forbid,
				"get_dnssec": miss, "get_servers": forbid, "import_zone": miss, "export_zone": miss,
				"list_record_groups": allow, "get_record_group": miss, "create_record_group": forbid,
				"update_record_group": miss, "delete_record_group": miss, "list_group_records": miss,
				"apply_group_changes": miss, "attach_record_group": miss, "detach_record_group": miss,
				"get_group_history": miss, "restore_group": miss,
				"list_generate_rules": miss, "create_generate_rule": miss, "update_generate_rule": miss,
				"delete_generate_rule": miss, "preview_generate_rule": miss,
				"get_domain_tree": miss, "search_records": allow,
			},
		},
	}

	seq := 0
	makeArgs := func(actorName, tool, zone string, acmeStyle bool) map[string]any {
		seq++
		switch tool {
		case "list_zones", "get_servers":
			return map[string]any{}
		case "get_zone", "list_views", "list_records", "get_history", "get_dnssec", "export_zone", "get_domain_tree":
			return map[string]any{"zone": zone}
		case "search_records":
			return map[string]any{"q": "www", "zone": zone}
		case "import_zone":
			return map[string]any{
				"zone":    zone,
				"format":  "bind",
				"dry_run": true,
				"content": fmt.Sprintf("imp%d 300 IN A 192.0.2.88\n", seq),
			}
		case "apply_changes":
			recName := fmt.Sprintf("_acme-challenge.m%d", seq)
			if !acmeStyle {
				recName = fmt.Sprintf("host%d", seq)
			}
			typ, val := "TXT", `"challenge"`
			if !acmeStyle {
				typ, val = "A", "192.0.2.55"
			}
			return map[string]any{
				"zone": zone,
				"changes": []map[string]any{
					{"op": "put", "name": recName, "type": typ, "ttl": 300, "records": []string{val}, "version": nil},
				},
			}
		case "restore":
			ver := x.putRecord(zone, fmt.Sprintf("r%d", seq), "A", "192.0.2.77")
			return map[string]any{
				"zone":    zone,
				"scope":   "batch",
				"batch":   ver.String(),
				"version": ver.String(),
			}
		case "create_zone":
			return map[string]any{
				"name":        fmt.Sprintf("created%d.example", seq),
				"nameservers": []string{"ns1.example.net."},
				"contact":     "hostmaster.example.net.",
			}
		case "delete_zone":
			zName := fmt.Sprintf("del%d.example", seq)
			z := x.addZone(zName)
			return map[string]any{
				"zone":         zName,
				"confirm_zone": zName,
				"version":      z.Version.String(),
			}
		case "list_record_groups":
			return map[string]any{}
		case "get_record_group", "list_group_records", "get_group_history":
			return map[string]any{"name": "shared-group"}
		case "create_record_group":
			return map[string]any{"name": fmt.Sprintf("mcpgrp-%d", seq), "description": "matrix"}
		case "update_record_group":
			g, _ := x.store.RecordGroup("shared-group")
			return map[string]any{"name": "shared-group", "version": g.Version.String(), "description": fmt.Sprintf("u%d", seq)}
		case "delete_record_group":
			if actorName == "global_admin" {
				gName := fmt.Sprintf("delgrp-%d", seq)
				if _, err := x.store.CreateRecordGroup(t.Context(), store.CreateRecordGroupRequest{
					Author: "test", Source: store.SourceCLI, Name: gName,
				}); err != nil {
					t.Fatal(err)
				}
				g, _ := x.store.RecordGroup(gName)
				return map[string]any{"name": gName, "confirm": gName, "version": g.Version.String()}
			}
			g, _ := x.store.RecordGroup("shared-group")
			return map[string]any{"name": "shared-group", "confirm": "shared-group", "version": g.Version.String()}
		case "apply_group_changes":
			return map[string]any{
				"name": "shared-group",
				"changes": []map[string]any{
					{"op": "put", "name": fmt.Sprintf("grec%d", seq), "type": "TXT", "ttl": 300, "records": []string{`"ok"`}, "version": nil},
				},
			}
		case "attach_record_group":
			if zi, ok := x.store.ZoneInfo(store.ZoneKey(mustName(zone))); ok && slices.Contains(zi.RecordGroups, "shared-group") {
				_, _ = x.store.DetachRecordGroup(t.Context(), store.DetachGroupRequest{
					Author: "test", Source: store.SourceCLI, Group: "shared-group",
					Targets: []store.GroupTarget{{Zone: mustName(zone)}},
				})
			}
			return map[string]any{
				"name":    "shared-group",
				"targets": []map[string]any{{"zone": zone}},
			}
		case "detach_record_group":
			if zi, ok := x.store.ZoneInfo(store.ZoneKey(mustName(zone))); ok && !slices.Contains(zi.RecordGroups, "shared-group") {
				_, _ = x.store.AttachRecordGroup(t.Context(), store.AttachGroupRequest{
					Author: "test", Source: store.SourceCLI, Group: "shared-group",
					Targets: []store.GroupTarget{{Zone: mustName(zone)}},
				})
			}
			return map[string]any{
				"name":    "shared-group",
				"targets": []map[string]any{{"zone": zone}},
			}
		case "restore_group":
			br, err := x.store.CommitGroupRRsets(t.Context(), store.GroupBatchRequest{
				Author: "test", Source: store.SourceCLI, Group: "shared-group",
				Edits: []store.GroupRRsetEdit{{Owner: fmt.Sprintf("grst%d", seq), Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.88"}}},
			})
			if err != nil {
				t.Fatal(err)
			}
			return map[string]any{
				"name":    "shared-group",
				"scope":   "batch",
				"batch":   br.Version.String(),
				"version": br.Version.String(),
			}
		case "list_generate_rules":
			return map[string]any{"zone": zone}
		case "create_generate_rule":
			return map[string]any{
				"zone":      zone,
				"dry_run":   true,
				"directive": fmt.Sprintf("$GENERATE 1-3 mcpgen%d-$ 300 IN A 192.0.2.$", seq),
			}
		case "update_generate_rule":
			gv, err := x.store.GetGenerateRule(t.Context(), mustName(zone), "", "mcp-shared-gen")
			if err != nil {
				gv, _, err = x.store.CreateGenerateRule(t.Context(), mustName(zone), "", store.GenerateRule{
					ID: "mcp-shared-gen", Mode: dns.GenerateModeRange, Start: 1, Stop: 3, Step: 1,
					LHS: "mgen-$", TTL: 300, Type: "A", RHS: "192.0.2.$",
				}, store.GenerateWriteMeta{Author: "test", Source: store.SourceCLI})
				if err != nil {
					t.Fatal(err)
				}
			}
			return map[string]any{
				"zone":      zone,
				"id":        gv.Rule.ID,
				"version":   gv.Version.String(),
				"directive": fmt.Sprintf("$GENERATE 1-3 mgen-$ %d IN A 192.0.2.$", 300+(seq%60)),
			}
		case "delete_generate_rule":
			id := "mcp-shared-gen"
			if actorName == "global_admin" || (actorName == "scoped_admin" && zone == "example.com") {
				id = fmt.Sprintf("mcp-del-gen-%d", seq)
				if _, _, err := x.store.CreateGenerateRule(t.Context(), mustName(zone), "", store.GenerateRule{
					ID: id, Mode: dns.GenerateModeRange, Start: 1, Stop: 2, Step: 1,
					LHS: fmt.Sprintf("mdel%d-$", seq), TTL: 300, Type: "A", RHS: "192.0.2.$",
				}, store.GenerateWriteMeta{Author: "test", Source: store.SourceCLI}); err != nil {
					t.Fatal(err)
				}
			}
			return map[string]any{"zone": zone, "id": id, "confirm_zone": zone}
		case "preview_generate_rule":
			return map[string]any{"zone": zone, "qname": "mgen-1", "type": "A"}
		default:
			t.Fatalf("unhandled tool %q", tool)
			return nil
		}
	}

	for _, actor := range actors {
		t.Run("actor_"+actor.name, func(t *testing.T) {
			tools := x.listTools(actor.token)
			got := toolNames(tools)
			if !slices.Equal(got, actor.wantListed) {
				t.Fatalf("tools/list = %v, want %v", got, actor.wantListed)
			}
			for _, td := range tools {
				if td.Name == "delete_zone" || td.Name == "delete_record_group" {
					if !td.Annotations.DestructiveHint || td.Annotations.ReadOnlyHint {
						t.Fatalf("%s annotations = %+v, want destructiveHint=true readOnlyHint=false", td.Name, td.Annotations)
					}
				}
			}

			acmeStyle := strings.HasPrefix(actor.name, "acme_")
			for _, tool := range allTools {
				want := actor.inZone[tool]
				args := makeArgs(actor.name, tool, "example.com", acmeStyle)
				res := x.callTool(actor.token, tool, args)
				checkOutcome(t, actor.name, tool, "example.com", res, string(want))
			}

			for tool, want := range actor.outZone {
				args := makeArgs(actor.name, tool, "other.example", acmeStyle)
				res := x.callTool(actor.token, tool, args)
				checkOutcome(t, actor.name, tool, "other.example", res, string(want))
			}
		})
	}

	// Part 3: Verify acme_only token refuses non-ACME records without leaking other record names.
	t.Run("acme_only_scope_and_non_leakage", func(t *testing.T) {
		// list_records returns ONLY _acme-challenge TXT records (never www A, SOA, NS).
		lr := x.callTool(acmeEditorTok, "list_records", map[string]any{"zone": "example.com"})
		if lr.isError {
			t.Fatalf("acme list_records failed: %s", lr.text)
		}
		if strings.Contains(lr.text, `"www"`) || strings.Contains(lr.text, `"SOA"`) || strings.Contains(lr.text, `"NS"`) {
			t.Fatalf("acme list_records leaked non-ACME records: %s", lr.text)
		}
		if !strings.Contains(lr.text, `"_acme-challenge"`) {
			t.Fatalf("acme list_records did not return _acme-challenge: %s", lr.text)
		}

		// Filtering specifically for www A returns empty items, not forbidden/existence leak.
		lrWww := x.callTool(acmeEditorTok, "list_records", map[string]any{"zone": "example.com", "name": "www", "type": "A"})
		if lrWww.isError {
			t.Fatalf("acme list_records filter failed: %s", lrWww.text)
		}
		items, _ := lrWww.data["items"].([]any)
		if len(items) != 0 {
			t.Fatalf("acme list_records(www/A) returned %d items, want 0", len(items))
		}

		// apply_changes on non-ACME record -> credential_not_accepted.
		badPut := x.callTool(acmeEditorTok, "apply_changes", map[string]any{
			"zone": "example.com",
			"changes": []map[string]any{
				{"op": "put", "name": "evil", "type": "A", "ttl": 300, "records": []string{"192.0.2.99"}, "version": nil},
			},
		})
		if !badPut.isError || badPut.errCode != "credential_not_accepted" {
			t.Fatalf("acme non-ACME put: got isError=%v code=%q, want credential_not_accepted", badPut.isError, badPut.errCode)
		}

		// apply_changes with _acme-challenge A (wrong type) -> credential_not_accepted.
		badType := x.callTool(acmeEditorTok, "apply_changes", map[string]any{
			"zone": "example.com",
			"changes": []map[string]any{
				{"op": "put", "name": "_acme-challenge", "type": "A", "ttl": 300, "records": []string{"192.0.2.99"}, "version": nil},
			},
		})
		if !badType.isError || badType.errCode != "credential_not_accepted" {
			t.Fatalf("acme _acme-challenge A: got isError=%v code=%q, want credential_not_accepted", badType.isError, badType.errCode)
		}

		// Mixed batch (1 valid ACME TXT + 1 forbidden A) -> fails ENTIRE batch atomically!
		mixed := x.callTool(acmeEditorTok, "apply_changes", map[string]any{
			"zone": "example.com",
			"changes": []map[string]any{
				{"op": "put", "name": "_acme-challenge.atomic", "type": "TXT", "ttl": 60, "records": []string{`"ok"`}, "version": nil},
				{"op": "put", "name": "forbidden-host", "type": "A", "ttl": 60, "records": []string{"192.0.2.1"}, "version": nil},
			},
		})
		if !mixed.isError || mixed.errCode != "credential_not_accepted" {
			t.Fatalf("mixed batch: got isError=%v code=%q, want credential_not_accepted", mixed.isError, mixed.errCode)
		}
		// Ensure _acme-challenge.atomic was NOT written.
		checkAtomic := x.callTool(adminGlobalTok, "list_records", map[string]any{"zone": "example.com", "name": "_acme-challenge.atomic", "type": "TXT"})
		if items, _ := checkAtomic.data["items"].([]any); len(items) != 0 {
			t.Fatalf("mixed batch partially wrote _acme-challenge.atomic: %s", checkAtomic.text)
		}

		// Out-of-scope target combined with a form validation error in the same batch must still
		// refuse with credential_not_accepted instead of returning form validation details.
		mixedFormAndScope := x.callTool(acmeEditorTok, "apply_changes", map[string]any{
			"zone": "example.com",
			"changes": []map[string]any{
				{"op": "put", "name": "_acme-challenge.badform", "type": "TXT", "ttl": "not-an-int", "records": []string{}, "version": nil},
				{"op": "put", "name": "out-of-scope", "type": "A", "ttl": 60, "records": []string{"not-an-ip"}, "version": nil},
			},
		})
		if !mixedFormAndScope.isError || mixedFormAndScope.errCode != "credential_not_accepted" {
			t.Fatalf("acme out-of-scope + form error batch: got isError=%v code=%q text=%s, want credential_not_accepted",
				mixedFormAndScope.isError, mixedFormAndScope.errCode, mixedFormAndScope.text)
		}
		badTargetWithFormErr := x.callTool(acmeEditorTok, "apply_changes", map[string]any{
			"zone": "example.com",
			"changes": []map[string]any{
				{"op": "put", "name": "out-of-scope", "type": "A", "ttl": "bad", "records": []string{"not-an-ip"}, "version": nil},
			},
		})
		if !badTargetWithFormErr.isError || badTargetWithFormErr.errCode != "credential_not_accepted" {
			t.Fatalf("acme out-of-scope with own form error: got isError=%v code=%q text=%s, want credential_not_accepted",
				badTargetWithFormErr.isError, badTargetWithFormErr.errCode, badTargetWithFormErr.text)
		}

		// ACMEName restriction: token restricted to sub.example.com cannot touch _acme-challenge at apex or other sub.
		subACMETok, _, _ := x.createToken("editor", auth.NewToken{
			Name: "acme-sub-only",
			Scope: auth.Scope{
				Role:     auth.Editor,
				Zones:    []dns.Name{mustName("example.com")},
				ACMEOnly: true,
				ACMEName: mustName("sub.example.com"),
			},
		})
		subList := x.callTool(subACMETok, "list_records", map[string]any{"zone": "example.com"})
		if subList.isError {
			t.Fatalf("sub ACME list_records failed: %s", subList.text)
		}
		if strings.Contains(subList.text, `"_acme-challenge"`) && !strings.Contains(subList.text, `"_acme-challenge.sub"`) {
			t.Fatalf("sub ACME token saw apex challenge: %s", subList.text)
		}
		subBad := x.callTool(subACMETok, "apply_changes", map[string]any{
			"zone": "example.com",
			"changes": []map[string]any{
				{"op": "put", "name": "_acme-challenge.other", "type": "TXT", "ttl": 60, "records": []string{`"nope"`}, "version": nil},
			},
		})
		if !subBad.isError || subBad.errCode != "credential_not_accepted" {
			t.Fatalf("sub ACME token outside ACMEName: got isError=%v code=%q", subBad.isError, subBad.errCode)
		}

		// Verify list_zones for viewer only returns example.com (never other.example).
		vz := x.callTool(viewerTok, "list_zones", nil)
		if vz.isError || strings.Contains(vz.text, "other.example") || !strings.Contains(vz.text, "example.com") {
			t.Fatalf("viewer list_zones unexpected: %s", vz.text)
		}
	})
}

func checkOutcome(t *testing.T, actor, tool, zone string, res parsedToolCall, want string) {
	t.Helper()
	if res.rpc.status != http.StatusOK || res.rpc.resp.Error != nil {
		t.Fatalf("actor=%s tool=%s zone=%s: unexpected RPC error status=%d err=%v raw=%s",
			actor, tool, zone, res.rpc.status, res.rpc.resp.Error, string(res.rpc.raw))
	}
	if want == "ok" {
		if res.isError {
			t.Fatalf("actor=%s tool=%s zone=%s: expected success, got error %s", actor, tool, zone, res.text)
		}
		return
	}
	if !res.isError || res.errCode != want {
		t.Fatalf("actor=%s tool=%s zone=%s: got isError=%v code=%q text=%s, want code=%q",
			actor, tool, zone, res.isError, res.errCode, res.text, want)
	}
}
