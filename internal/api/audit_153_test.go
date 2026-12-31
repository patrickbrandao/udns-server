package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"strings"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
)

// TestAudit153DetachMaterializeExfiltrationBlocked verifies A-1 on the HTTP API:
// POST /record-groups/{group}/detach with materialize=true wires CanSeeGroup and
// DefaultViewReadable so neither hidden merge=true groups nor unreadable @default
// records/groups can ever be exfiltrated into direct RRsets.
func TestAudit153DetachMaterializeExfiltrationBlocked(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)

	// Setup groups:
	// - g-vis: www/TXT "vis-txt" (merge: true), onlyvis/A 10.0.0.1
	// - g-secret: www/TXT "secret-group-txt" (merge: true), secret/A 10.0.0.99
	// - g-def-hidden: www/TXT "def-hidden-group-txt" (merge: true)
	for _, g := range []string{"g-vis", "g-secret", "g-def-hidden"} {
		x.do(call{
			method: post, path: "/record-groups", session: admin,
			body: object{"name": g, "description": g},
		}).want(http.StatusCreated, "")
	}
	x.do(call{
		method: put, path: "/record-groups/g-vis/rrsets/www/TXT", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"ttl": 300, "records": []string{`"vis-txt"`}, "merge": true},
	}).want(http.StatusOK, "")
	x.do(call{
		method: put, path: "/record-groups/g-vis/rrsets/onlyvis/A", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"ttl": 300, "records": []string{"10.0.0.1"}},
	}).want(http.StatusOK, "")
	x.do(call{
		method: put, path: "/record-groups/g-secret/rrsets/www/TXT", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"ttl": 300, "records": []string{`"secret-group-txt"`}, "merge": true},
	}).want(http.StatusOK, "")
	x.do(call{
		method: put, path: "/record-groups/g-secret/rrsets/secret/A", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"ttl": 300, "records": []string{"10.0.0.99"}},
	}).want(http.StatusOK, "")
	x.do(call{
		method: put, path: "/record-groups/g-def-hidden/rrsets/www/TXT", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"ttl": 300, "records": []string{`"def-hidden-group-txt"`}, "merge": true},
	}).want(http.StatusOK, "")

	// 1. Default-view target: scoped editor detaching g-vis with materialize=true must NOT exfiltrate g-secret.
	x.addZone("scoped.example")
	for _, g := range []string{"g-vis", "g-secret"} {
		x.do(call{
			method: post, path: "/record-groups/" + g + "/attach", session: admin,
			body: object{"targets": []any{object{"zone": "scoped.example"}}},
		}).want(http.StatusOK, "")
	}
	op := x.signedIn("op", false, false)
	x.do(call{
		method: put, path: "/users/op/permissions/scoped.example", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"role": "editor", "capabilities": object{"manage_groups_binding": true}},
	}).want(http.StatusOK, "")
	x.do(call{
		method: put, path: "/users/op/group-permissions/g-vis", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"role": "viewer"},
	}).want(http.StatusOK, "")

	x.do(call{
		method: post, path: "/record-groups/g-vis/detach", session: op,
		body: object{
			"targets":     []any{object{"zone": "scoped.example"}},
			"materialize": true,
		},
	}).want(http.StatusOK, "")

	gotWWW := x.do(call{method: get, path: "/zones/scoped.example/rrsets/www/TXT", session: admin}).want(http.StatusOK, "")
	if !strings.Contains(string(gotWWW.raw), "vis-txt") {
		t.Fatalf("expected vis-txt materialized in scoped.example: %s", gotWWW.raw)
	}
	if strings.Contains(string(gotWWW.raw), "secret-group-txt") {
		t.Fatalf("A-1 exfiltration: hidden merge=true group g-secret leaked into materialized www/TXT: %s", gotWWW.raw)
	}
	x.do(call{method: get, path: "/zones/scoped.example/rrsets/secret/A", session: admin}).want(http.StatusNotFound, "not_found")

	// 2. Global admin using a token restricted to RecordGroups=["g-vis"] must ALSO not exfiltrate g-secret.
	x.addZone("tok.example")
	for _, g := range []string{"g-vis", "g-secret"} {
		x.do(call{
			method: post, path: "/record-groups/" + g + "/attach", session: admin,
			body: object{"targets": []any{object{"zone": "tok.example"}}},
		}).want(http.StatusOK, "")
	}
	_, restrictedAdminTok := x.addToken(admin, auth.NewToken{
		Name: "admin-limited-groups",
		Scope: auth.Scope{
			Role:         auth.Administrator,
			AllZones:     true,
			RecordGroups: []string{"g-vis"},
		},
	})
	x.do(call{
		method: post, path: "/record-groups/g-vis/detach", token: restrictedAdminTok,
		body: object{
			"targets":     []any{object{"zone": "tok.example"}},
			"materialize": true,
		},
	}).want(http.StatusOK, "")
	tokWWW := x.do(call{method: get, path: "/zones/tok.example/rrsets/www/TXT", session: admin}).want(http.StatusOK, "")
	if !strings.Contains(string(tokWWW.raw), "vis-txt") {
		t.Fatalf("expected vis-txt materialized in tok.example: %s", tokWWW.raw)
	}
	if strings.Contains(string(tokWWW.raw), "secret-group-txt") {
		t.Fatalf("A-1 exfiltration via restricted admin token: g-secret leaked into tok.example: %s", tokWWW.raw)
	}

	// 3. Named view target with views_mode="explicit", @default="none", internal="editor":
	// materialize=true must NOT exfiltrate @default own records, @default groups, or hidden view groups.
	x.addZone("iso.example")
	x.do(call{
		method: put, path: "/zones/iso.example/rrsets/www/TXT", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"ttl": 300, "records": []string{`"default-only-secret"`}},
	}).want(http.StatusOK, "")
	x.do(call{
		method: post, path: "/record-groups/g-def-hidden/attach", session: admin,
		body: object{"targets": []any{object{"zone": "iso.example"}}},
	}).want(http.StatusOK, "")
	x.do(call{
		method: post, path: "/zones/iso.example/views", session: admin,
		body: object{"name": "internal", "priority": 10, "networks": []string{"10.0.0.0/8"}},
	}).want(http.StatusCreated, "")
	for _, g := range []string{"g-vis", "g-secret"} {
		x.do(call{
			method: post, path: "/record-groups/" + g + "/attach", session: admin,
			body: object{"targets": []any{object{"zone": "iso.example", "view": "internal"}}},
		}).want(http.StatusOK, "")
	}

	viewop := x.signedIn("viewop153", false, false)
	x.do(call{
		method: put, path: "/users/viewop153/permissions/iso.example", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body: object{
			"role":       "editor",
			"views_mode": "explicit",
			"views": []any{
				object{"view": "@default", "role": "none"},
				object{"view": "internal", "role": "editor"},
			},
			"capabilities": object{"manage_groups_binding": true},
		},
	}).want(http.StatusOK, "")
	x.do(call{
		method: put, path: "/users/viewop153/group-permissions/g-vis", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"role": "viewer"},
	}).want(http.StatusOK, "")

	x.do(call{
		method: post, path: "/record-groups/g-vis/detach", session: viewop,
		body: object{
			"targets":     []any{object{"zone": "iso.example", "view": "internal"}},
			"materialize": true,
		},
	}).want(http.StatusOK, "")

	isoWWW := x.do(call{method: get, path: "/zones/iso.example/rrsets/www/TXT?view=internal", session: admin}).want(http.StatusOK, "")
	if !strings.Contains(string(isoWWW.raw), "vis-txt") {
		t.Fatalf("expected vis-txt materialized in iso.example internal view: %s", isoWWW.raw)
	}
	for _, leaked := range []string{"default-only-secret", "secret-group-txt", "def-hidden-group-txt"} {
		if strings.Contains(string(isoWWW.raw), leaked) {
			t.Fatalf("A-1 exfiltration in named view with @default=none: %q leaked into %s", leaked, isoWWW.raw)
		}
	}

	// 4. Positive control: unrestricted global admin still preserves full merged materialization.
	x.addZone("full.example")
	for _, g := range []string{"g-vis", "g-secret"} {
		x.do(call{
			method: post, path: "/record-groups/" + g + "/attach", session: admin,
			body: object{"targets": []any{object{"zone": "full.example"}}},
		}).want(http.StatusOK, "")
	}
	x.do(call{
		method: post, path: "/record-groups/g-vis/detach", session: admin,
		body: object{
			"targets":     []any{object{"zone": "full.example"}},
			"materialize": true,
		},
	}).want(http.StatusOK, "")
	fullWWW := x.do(call{method: get, path: "/zones/full.example/rrsets/www/TXT", session: admin}).want(http.StatusOK, "")
	if !strings.Contains(string(fullWWW.raw), "vis-txt") || !strings.Contains(string(fullWWW.raw), "secret-group-txt") {
		t.Fatalf("unrestricted global admin should preserve full merged records, got: %s", fullWWW.raw)
	}
}

// TestAudit153GroupWarningsFilteredByCanSeeGroup verifies A-M-1 on the HTTP API:
// PUT /record-groups/{g}/rrsets/... and POST /record-groups/{g}/batches (both dry_run=true
// and commit) filter impacted_zones[].warnings[] by caller.CanSeeGroup.
func TestAudit153GroupWarningsFilteredByCanSeeGroup(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)

	x.addZone("warn.example")
	// Zone owns direct A records at "visconf" and "secconf" so CNAMEs from g-vis and g-secret
	// both trigger CNAME conflict composition warnings in warn.example.
	x.do(call{
		method: put, path: "/zones/warn.example/rrsets/visconf/A", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"ttl": 300, "records": []string{"192.0.2.1"}},
	}).want(http.StatusOK, "")
	x.do(call{
		method: put, path: "/zones/warn.example/rrsets/secconf/A", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"ttl": 300, "records": []string{"192.0.2.2"}},
	}).want(http.StatusOK, "")

	for _, g := range []string{"g-vis", "g-secret"} {
		x.do(call{
			method: post, path: "/record-groups", session: admin,
			body: object{"name": g, "description": g},
		}).want(http.StatusCreated, "")
	}
	x.do(call{
		method: put, path: "/record-groups/g-vis/rrsets/visconf/CNAME", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"ttl": 300, "records": []string{"target.example."}},
	}).want(http.StatusOK, "")
	x.do(call{
		method: put, path: "/record-groups/g-secret/rrsets/secconf/CNAME", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"ttl": 300, "records": []string{"secret-target.example."}},
	}).want(http.StatusOK, "")
	for _, g := range []string{"g-vis", "g-secret"} {
		x.do(call{
			method: post, path: "/record-groups/" + g + "/attach", session: admin,
			body: object{"targets": []any{object{"zone": "warn.example"}}},
		}).want(http.StatusOK, "")
	}

	// Control: global admin dry_run sees warnings from both g-vis and g-secret.
	adminDry := x.do(call{
		method: post, path: "/record-groups/g-vis/batches?dry_run=true", session: admin,
		body: object{
			"changes": []any{
				object{"op": "put", "name": "probe", "type": "A", "ttl": 300, "records": []string{"192.0.2.50"}, "version": nil},
			},
		},
	}).want(http.StatusOK, "")
	if !strings.Contains(string(adminDry.raw), "g-vis") || !strings.Contains(string(adminDry.raw), "g-secret") {
		t.Fatalf("expected global admin to see both g-vis and g-secret warnings, got: %s", adminDry.raw)
	}

	// Scoped user: Viewer on warn.example, GroupEditor on g-vis, NO access to g-secret.
	ged := x.signedIn("ged153", false, false)
	x.permit("ged153", "warn.example", auth.Viewer)
	x.do(call{
		method: put, path: "/users/ged153/group-permissions/g-vis", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"role": "editor"},
	}).want(http.StatusOK, "")

	// 1. PUT /record-groups/g-vis/rrsets/... must not leak g-secret warnings.
	putRes := x.do(call{
		method: put, path: "/record-groups/g-vis/rrsets/extra1/A", session: ged,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"ttl": 300, "records": []string{"192.0.2.51"}},
	}).want(http.StatusOK, "")
	if !strings.Contains(string(putRes.raw), `"g-vis"`) {
		t.Fatalf("expected visible g-vis warning in PUT response: %s", putRes.raw)
	}
	if strings.Contains(string(putRes.raw), "g-secret") || strings.Contains(string(putRes.raw), "secconf") {
		t.Fatalf("A-M-1 leak in PUT /record-groups/{g}/rrsets: hidden group warning leaked: %s", putRes.raw)
	}

	// 2. POST /record-groups/g-vis/batches?dry_run=true must not leak g-secret warnings.
	dryRes := x.do(call{
		method: post, path: "/record-groups/g-vis/batches?dry_run=true", session: ged,
		body: object{
			"changes": []any{
				object{"op": "put", "name": "extra2", "type": "A", "ttl": 300, "records": []string{"192.0.2.52"}, "version": nil},
			},
		},
	}).want(http.StatusOK, "")
	if !strings.Contains(string(dryRes.raw), `"g-vis"`) {
		t.Fatalf("expected visible g-vis warning in dry_run batch response: %s", dryRes.raw)
	}
	if strings.Contains(string(dryRes.raw), "g-secret") || strings.Contains(string(dryRes.raw), "secconf") {
		t.Fatalf("A-M-1 leak in POST /record-groups/{g}/batches?dry_run=true: hidden group warning leaked: %s", dryRes.raw)
	}

	// 3. POST /record-groups/g-vis/batches (commit) must not leak g-secret warnings.
	batchRes := x.do(call{
		method: post, path: "/record-groups/g-vis/batches", session: ged,
		body: object{
			"changes": []any{
				object{"op": "put", "name": "extra2", "type": "A", "ttl": 300, "records": []string{"192.0.2.52"}, "version": nil},
			},
		},
	}).want(http.StatusOK, "")
	if !strings.Contains(string(batchRes.raw), `"g-vis"`) {
		t.Fatalf("expected visible g-vis warning in batch commit response: %s", batchRes.raw)
	}
	if strings.Contains(string(batchRes.raw), "g-secret") || strings.Contains(string(batchRes.raw), "secconf") {
		t.Fatalf("A-M-1 leak in POST /record-groups/{g}/batches: hidden group warning leaked: %s", batchRes.raw)
	}
}

// TestAudit153TransferStatusDeniesDefaultNone verifies A-M-2:
// GET /zones/{zone}/transfer-status requires Viewer access to @default and returns
// 403 view_access_denied when views_mode="explicit" sets @default="none".
func TestAudit153TransferStatusDeniesDefaultNone(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	x.addZone("tr153.example")
	x.do(call{
		method: post, path: "/zones/tr153.example/views", session: admin,
		body: object{"name": "internal", "priority": 10, "networks": []string{"10.0.0.0/8"}},
	}).want(http.StatusCreated, "")

	viewOnly := x.signedIn("tr-viewonly", false, false)
	x.do(call{
		method: put, path: "/users/tr-viewonly/permissions/tr153.example", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body: object{
			"role":       "none",
			"views_mode": "explicit",
			"views": []any{
				object{"view": "@default", "role": "none"},
				object{"view": "internal", "role": "viewer"},
			},
		},
	}).want(http.StatusOK, "")

	// @default == none -> 403 view_access_denied.
	x.do(call{
		method: get, path: "/zones/tr153.example/transfer-status", session: viewOnly,
	}).want(http.StatusForbidden, "view_access_denied")

	// Default-view viewer -> 200 OK.
	defViewer := x.signedIn("tr-defviewer", false, false)
	x.permit("tr-defviewer", "tr153.example", auth.Viewer)
	x.do(call{
		method: get, path: "/zones/tr153.example/transfer-status", session: defViewer,
	}).want(http.StatusOK, "")

	// Caller without zone access -> 404 not_found (anti-oracle).
	outsider := x.signedIn("tr-outsider", false, false)
	x.do(call{
		method: get, path: "/zones/tr153.example/transfer-status", session: outsider,
	}).want(http.StatusNotFound, "not_found")
}

// TestAudit153KeyFailureAndDenialAudit verifies B-M-01 on the HTTP API:
// Denied and failed private-key operations emit TypeSecurity (level=warn, result!="ok")
// and audit_log entries without ever leaking secrets, passphrases, PEMs, or tokens.
func TestAudit153KeyFailureAndDenialAudit(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	x.addZone("hidden153.example")
	admin := x.signedIn("admin", true, false)
	editor := x.signedIn("ed153", false, false)
	x.permit("ed153", "example.com", auth.Editor)

	// Prepare an encrypted ECDSA PEM, import it with ds_already_published=true so example.com
	// enters active state immediately, then test wrong-passphrase (422) and key_tag_collision (409).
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
	goodPass := "CorrectEncPassphrase-153!"
	wrongPass := "SuperSecretWrongPassphrase-153!"
	encExport, err := dnssec.ExportPrivateKey(ecPK, mustName("example.com"), dnssec.ExportPKCS8EncryptedPEM, []byte(goodPass))
	if err != nil {
		t.Fatal(err)
	}
	defer encExport.Clear()
	encPEM := string(encExport.PrivatePEM)
	activePEM := string(plainPEM)

	_, manageOnlyTok := x.addToken(admin, auth.NewToken{
		Name:  "adm-manage-only",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true, ManageKeys: true},
	})
	imp := x.do(call{
		method: post, path: "/zones/example.com/dnssec/keys/import", token: manageOnlyTok,
		ifMatch: x.dnssec("example.com").DNSSEC.Version.String(),
		body: object{
			"private_key":          encPEM,
			"passphrase":           goodPass,
			"mode":                 "import",
			"ds_already_published": true,
		},
	}).want(http.StatusCreated, "")
	activeKeys := arrayOf(imp.body["keys"])
	if len(activeKeys) == 0 {
		t.Fatalf("expected active DNSSEC key: %s", imp.raw)
	}
	activeKeyID, _ := objectOf(activeKeys[0])["id"].(string)
	dnssecVer := imp.text("version")

	// Tokens for authorization refusal tests.
	_, noKeysTok := x.addToken(editor, auth.NewToken{
		Name:  "ed-nokeys",
		Scope: auth.Scope{Role: auth.Editor, Zones: []dns.Name{mustName("example.com")}},
	})
	_, acmeTok := x.addToken(editor, auth.NewToken{
		Name:  "ed-acme",
		Scope: auth.Scope{Role: auth.Editor, Zones: []dns.Name{mustName("example.com")}, ACMEOnly: true},
	})

	// 1. 403 forbidden at router gate: token without manage_keys on TSIG create.
	x.do(call{
		method: post, path: "/zones/example.com/tsig-keys", token: noKeysTok,
		body: object{"name": "denied1", "algorithm": "hmac-sha256", "acme_only": false},
	}).want(http.StatusForbidden, "forbidden")

	// 2. 403 forbidden at router gate: token without export_private_keys on DNSSEC export.
	x.do(call{
		method: post, path: "/zones/example.com/dnssec/keys/" + activeKeyID + "/export", token: manageOnlyTok,
		body: object{"format": "pkcs8_pem"},
	}).want(http.StatusForbidden, "forbidden")

	// 3. 403 credential_not_accepted at router gate: ACMEOnly token on TSIG create.
	x.do(call{
		method: post, path: "/zones/example.com/tsig-keys", token: acmeTok,
		body: object{"name": "denied2", "algorithm": "hmac-sha256", "acme_only": false},
	}).want(http.StatusForbidden, "credential_not_accepted")

	// 4. Default policy (RequireReauthForDownload=false): admin session without reauth passes the
	// auth gate on TLS export (reaching 409 tls_not_configured), while RotateMasterKey still requires
	// reauth (403 reauth_required). Under hardened policy (RequireReauthForDownload=true), admin
	// session without recent reauth receives 403 reauth_required at router gate on TLS export.
	adminNoReauth := x.signedIn("admin-noreauth", true, false)
	x.do(call{
		method: post, path: "/keys/tls/export", session: adminNoReauth,
		body: object{"target": "tls", "format": "pkcs8_pem"},
	}).want(http.StatusConflict, "tls_not_configured")
	x.do(call{
		method: post, path: "/keys/system/rotate-master-key", session: adminNoReauth,
		body: object{"confirm": true, "force": true},
	}).want(http.StatusForbidden, "reauth_required")
	hardened := auth.DefaultKeyPolicy()
	hardened.RequireReauthForDownload = true
	x.Auth.SetKeyPolicy(hardened)
	x.do(call{
		method: post, path: "/keys/tls/export", session: adminNoReauth,
		body: object{"target": "tls", "format": "pkcs8_pem"},
	}).want(http.StatusForbidden, "reauth_required")
	x.Auth.SetKeyPolicy(auth.DefaultKeyPolicy())

	// 5. 422 invalid_request in handler: wrong passphrase on DNSSEC import.
	x.do(call{
		method: post, path: "/zones/example.com/dnssec/keys/import", token: manageOnlyTok, ifMatch: dnssecVer,
		body: object{"private_key": encPEM, "passphrase": wrongPass, "mode": "roll_import"},
	}).want(http.StatusUnprocessableEntity, "invalid_request")

	// 6. 409 key_tag_collision in handler: roll_import the exact active key of example.com.
	x.do(call{
		method: post, path: "/zones/example.com/dnssec/keys/import", token: manageOnlyTok, ifMatch: dnssecVer,
		body: object{"private_key": activePEM, "mode": "roll_import"},
	}).want(http.StatusConflict, "key_tag_collision")

	// 7. 422 invalid_request in handler: short Base64 secret on TSIG import.
	shortTSIGSecret := base64.StdEncoding.EncodeToString([]byte("short-tsig-canary-153"))
	x.do(call{
		method: post, path: "/zones/example.com/tsig-keys", token: manageOnlyTok,
		body: object{
			"name": "shortbad", "algorithm": "hmac-sha256", "acme_only": false, "acme_name": nil, "expires_at": nil,
			"secret": shortTSIGSecret,
		},
	}).want(http.StatusUnprocessableEntity, "invalid_request")

	// 8. 404 anti-oracle preserved on hidden zone key operation.
	x.do(call{
		method: post, path: "/zones/hidden153.example/tsig-keys", session: editor,
		body: object{"name": "probe", "algorithm": "hmac-sha256", "acme_only": false},
	}).want(http.StatusNotFound, "not_found")

	// 9. TLS install invalid PEM failure (422) and system key refusals/failures (403, 422), zero secret leak.
	badKeyPEM := "-----BEGIN PRIVATE KEY-----\nINVALID-TLS-SECRET-CANARY-153\n-----END PRIVATE KEY-----"
	x.do(call{
		method: put, path: "/keys/tls/certificate", token: manageOnlyTok,
		body: object{"cert_pem": "not-a-cert", "key_pem": badKeyPEM},
	}).want(http.StatusUnprocessableEntity, "invalid_request")

	badNewMasterKey := strings.Repeat("z", 64)
	x.do(call{
		method: post, path: "/keys/system/rotate-master-key", token: manageOnlyTok,
		body: object{"confirm": true, "new_key": badNewMasterKey, "force": true},
	}).want(http.StatusUnprocessableEntity, "invalid_request")

	x.do(call{
		method: post, path: "/keys/system/generate-secret", token: noKeysTok,
	}).want(http.StatusForbidden, "forbidden")

	// Inspect TypeSecurity logs and audit_log.
	logText := x.logged()
	auditResp := x.do(call{method: get, path: "/audit?limit=100", session: admin}).want(http.StatusOK, "")
	var auditPage struct {
		Items []struct {
			Action string `json:"action"`
			Target string `json:"target"`
			Detail string `json:"detail"`
		} `json:"items"`
	}
	if err := json.Unmarshal(auditResp.raw, &auditPage); err != nil {
		t.Fatalf("parse audit response: %v", err)
	}

	hasAudit := func(action, wantSubstr1, wantSubstr2 string) bool {
		for _, it := range auditPage.Items {
			if it.Action == action && strings.Contains(it.Detail, wantSubstr1) && strings.Contains(it.Detail, wantSubstr2) {
				return true
			}
		}
		return false
	}

	for _, tc := range []struct {
		action, sub1, sub2 string
	}{
		{"tsig_key.create", "result=denied", "code=forbidden"},
		{"dnssec.export", "result=denied", "code=forbidden"},
		{"tsig_key.create", "result=denied", "code=credential_not_accepted"},
		{"tls.export", "result=denied", "code=reauth_required"},
		{"dnssec.roll_import", "result=error", "code=invalid_request"},
		{"dnssec.roll_import", "result=error", "code=key_tag_collision"},
		{"tsig_key.import", "result=error", "code=invalid_request"},
		{"tsig_key.create", "result=error", "code=not_found"},
		{"tls.install", "result=error", "code=invalid_request"},
		{"system.rotate_master_key", "result=error", "code=invalid_request"},
		{"system.generate_secret", "result=denied", "code=forbidden"},
	} {
		if !hasAudit(tc.action, tc.sub1, tc.sub2) {
			t.Errorf("audit_log missing entry action=%q detail containing %q and %q; items=%+v",
				tc.action, tc.sub1, tc.sub2, auditPage.Items)
		}
	}

	// Verify TypeSecurity WARN events were logged with denied/error results.
	wantParts(t, logText,
		`"type":"security"`,
		`"level":"warn"`,
		`"result":"denied"`,
		`"result":"error"`,
		`"code":"reauth_required"`,
		`"code":"key_tag_collision"`,
		`"code":"credential_not_accepted"`,
	)

	// CRITICAL: zero leakage of any private key, passphrase, TSIG secret, or token in logs or audit_log!
	combined := logText + "\n" + string(auditResp.raw)
	for _, secret := range []string{goodPass, wrongPass, activePEM, encPEM, string(plainPEM), shortTSIGSecret, badKeyPEM, badNewMasterKey, noKeysTok, manageOnlyTok, acmeTok} {
		if strings.Contains(combined, secret) {
			t.Errorf("CRITICAL: secret leaked into security logs or audit_log!")
		}
	}
}
