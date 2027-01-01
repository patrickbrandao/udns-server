package main

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
)

type persistedState struct {
	AdminPermPass    string               `json:"admin_perm_pass"`
	FullToken        string               `json:"full_token"`
	Anchors          map[string][]dsEntry `json:"anchors"`
	WantWWW          map[string]string    `json:"want_www"`
	TSIGZone         string               `json:"tsig_zone"`
	TSIGKeyName      string               `json:"tsig_key_name"`
	TSIGOldSecretB64 string               `json:"tsig_old_secret_b64"`
	TSIGNewSecretB64 string               `json:"tsig_new_secret_b64"`
	ManagedTLSFP     string               `json:"managed_tls_fp"`
	MasterFPBefore   string               `json:"master_fp_before"`
	MasterFPAfter    string               `json:"master_fp_after"`
	Canaries         map[string]string    `json:"canaries"`
}

func saveState(path string, st persistedState) error {
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o600)
}

func loadState(path string) (persistedState, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: explicit state file path from CLI
	if err != nil {
		return persistedState{}, err
	}
	var st persistedState
	if err := json.Unmarshal(raw, &st); err != nil {
		return persistedState{}, err
	}
	if st.Canaries == nil {
		st.Canaries = make(map[string]string)
	}
	return st, nil
}

type mainSuiteOpts struct {
	ns1URL     string
	ns2URL     string
	ns1DNS     string
	ns2DNS     string
	ns1DoT     string
	ns1DoQ     string
	caCertPath string
	caKeyPath  string
	bootPass   string
	permPass   string
	acme1IP    string
	stateOut   string
}

type dnssecStatusResp struct {
	State   string `json:"state"`
	Version string `json:"version"`
	Keys    []struct {
		ID            string `json:"id"`
		KeyTag        uint16 `json:"key_tag"`
		Algorithm     uint8  `json:"algorithm"`
		State         string `json:"state"`
		PrivateStatus string `json:"private_status"`
	} `json:"keys"`
	DS []dsEntry `json:"ds"`
}

type tsigCreateResp struct {
	TSIGKey struct {
		ID                    string `json:"id"`
		Name                  string `json:"name"`
		KeyName               string `json:"key_name"`
		Algorithm             string `json:"algorithm"`
		AllowTransferEligible bool   `json:"allow_transfer_eligible"`
		Version               string `json:"version"`
	} `json:"tsig_key"`
	Secret string `json:"secret"`
}

func getDNSSECStatus(ctx context.Context, rest *restClient, cookie, zone string) (dnssecStatusResp, string, error) {
	code, raw, hdr, err := rest.doJSON(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/dnssec", cookie, "", "", "", nil)
	if err != nil || code != http.StatusOK {
		return dnssecStatusResp{}, "", fmt.Errorf("GET dnssec %s: status=%d err=%w body=%s", zone, code, err, raw)
	}
	var st dnssecStatusResp
	if err := json.Unmarshal(raw, &st); err != nil {
		return dnssecStatusResp{}, "", err
	}
	etag := strings.Trim(hdr.Get("ETag"), `"`)
	if etag == "" {
		etag = st.Version
	}
	return st, etag, nil
}

func assertDSMatches(zone string, wantTag uint16, wantDS, gotDS []dsEntry) error {
	for _, w := range wantDS {
		found := false
		for _, g := range gotDS {
			if g.Tag == wantTag && g.Algorithm == w.Algorithm && g.DigestType == w.DigestType &&
				strings.EqualFold(g.Digest, w.Digest) {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("zone %s missing expected DS (tag=%d alg=%d dt=%d digest=%s) in %+v",
				zone, wantTag, w.Algorithm, w.DigestType, w.Digest, gotDS)
		}
	}
	return nil
}

func waitDNSSECSync(ctx context.Context, rest *restClient, cookie, zone string, wantTag uint16) error {
	deadline := time.Now().Add(25 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		st, _, err := getDNSSECStatus(ctx, rest, cookie, zone)
		if err == nil && st.State == "active" && len(st.Keys) > 0 && st.Keys[0].KeyTag == wantTag && st.Keys[0].PrivateStatus == "present" {
			return nil
		}
		if err != nil {
			lastErr = err
		} else {
			lastErr = fmt.Errorf("state=%s keys=%+v", st.State, st.Keys)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	return fmt.Errorf("zone %s DNSSEC did not sync to peer: %w", zone, lastErr)
}

func waitDNSRecord(ctx context.Context, addr, qname string, qtype dns.Type, wantVal string, dnssecOK bool) error {
	wire, err := buildDNSQuery(0x3141, qname, qtype, dnssecOK)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(20 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		msg, err := exchangeDNS(qctx, "udp", addr, wire)
		cancel()
		switch {
		case err != nil:
			lastErr = err
		case msg.Header.RCode != dns.RCodeNoError:
			lastErr = fmt.Errorf("rcode=%s", msg.Header.RCode)
		default:
			vals, hasSig := extractAnswerValues(&msg, qtype)
			if slices.Contains(vals, wantVal) && (!dnssecOK || hasSig) {
				return nil
			}
			lastErr = fmt.Errorf("vals=%v hasSig=%t (want %q)", vals, hasSig, wantVal)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
	return fmt.Errorf("waitDNSRecord(%s %s %s=%s): %w", addr, qname, qtype, wantVal, lastErr)
}

// runMainSuite executes Scenarios 1, 2, 3, 4, and 5a against ns1 (mcp.key_management=full)
// and ns2 (mcp.key_management=lifecycle), saving all state & secret canaries for Scenarios 6 & 7.
func runMainSuite(ctx context.Context, opts mainSuiteOpts, out io.Writer) error {
	caPool, err := loadCAPool(opts.caCertPath)
	if err != nil {
		return err
	}
	hc := newHTTPClient(caPool, 25*time.Second)
	ns1 := &restClient{base: opts.ns1URL, http: hc}
	ns2 := &restClient{base: opts.ns2URL, http: hc}

	canaries := newCanaryBook()
	canaries.add("admin_boot_pass", opts.bootPass)
	canaries.add("admin_perm_pass", opts.permPass)

	adminCookie, err := ns1.signInPermanent(ctx, "admin", opts.bootPass, opts.permPass)
	if err != nil {
		return fmt.Errorf("bootstrap ns1 admin: %w", err)
	}
	canaries.add("admin_session_cookie", adminCookie)

	// Wait for bootstrap password change to replicate to ns2 and sign in there too.
	var ns2Cookie string
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		c, serr := ns2.signIn(ctx, "admin", opts.permPass)
		if serr == nil {
			ns2Cookie = c
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if ns2Cookie == "" {
		return errors.New("ns2 did not accept replicated permanent admin password")
	}
	canaries.add("ns2_session_cookie", ns2Cookie)

	// Create API/MCP tokens:
	// - regAdminTok: Global Admin WITHOUT manage_keys or export_private_keys (D-0053 regression)
	// - keysAdminTok: Global Admin WITH manage_keys=true, export_private_keys=false
	// - fullAdminTok: Global Admin WITH manage_keys=true AND export_private_keys=true
	_, regAdminTok, _, err := ns1.createToken(ctx, adminCookie, tokenOpts{
		Name: "keys-reg-admin", Role: "administrator",
	})
	if err != nil {
		return err
	}
	_, keysAdminTok, _, err := ns1.createToken(ctx, adminCookie, tokenOpts{
		Name: "keys-mgr-admin", Role: "administrator", ManageKeys: true,
	})
	if err != nil {
		return err
	}
	_, fullAdminTok, _, err := ns1.createToken(ctx, adminCookie, tokenOpts{
		Name: "keys-full-admin", Role: "administrator", ManageKeys: true, ExportPrivateKeys: true,
	})
	if err != nil {
		return err
	}
	canaries.add("tok_reg_admin", regAdminTok)
	canaries.add("tok_keys_admin", keysAdminTok)
	canaries.add("tok_full_admin", fullAdminTok)

	// Provision DNS zone `keys.test` for Pebble ACME resolution (acme1.keys.test -> opts.acme1IP).
	if opts.acme1IP != "" {
		if err := ns1.createZone(ctx, adminCookie, "keys.test"); err != nil {
			return err
		}
		if err := ns1.putRRset(ctx, adminCookie, "keys.test", "acme1", "A", 60, []string{opts.acme1IP}); err != nil {
			return err
		}
		if err := waitDNSRecord(ctx, opts.ns1DNS, "acme1.keys.test.", dns.TypeA, opts.acme1IP, false); err != nil {
			return err
		}
	}

	// =========================================================================
	// SCENARIO 1: BIND dnssec-keygen v1.3 import for ALL 5 algorithms (13, 14, 15, 16, 8)
	// via API and MCP (ds_already_published=true) + PKCS#8 encrypted PEM import +
	// P2P replication to ns2 + independent BIND delv + NLnet Labs Unbound validation!
	// =========================================================================
	keygenDir, err := os.MkdirTemp("", "keys-bind-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(keygenDir) }()

	type algSpec struct {
		zone    string
		algName string
		algNum  uint8
		rsaBits int
		wwwIP   string
		viaMCP  bool
	}
	specs := []algSpec{
		{zone: "alg13.keys.test", algName: "ECDSAP256SHA256", algNum: 13, wwwIP: "198.51.100.13"},
		{zone: "alg14.keys.test", algName: "ECDSAP384SHA384", algNum: 14, wwwIP: "198.51.100.14"},
		{zone: "alg15.keys.test", algName: "ED25519", algNum: 15, wwwIP: "198.51.100.15", viaMCP: true},
		{zone: "alg16.keys.test", algName: "ED448", algNum: 16, wwwIP: "198.51.100.16"},
		{zone: "alg8.keys.test", algName: "RSASHA256", algNum: 8, rsaBits: 2048, wwwIP: "198.51.100.8"},
	}

	anchors := make(map[string][]dsEntry, len(specs)+1)
	wantWWW := make(map[string]string, len(specs)+1)
	alg13KeyID := ""
	ns1MCPFull := &mcpClient{endpoint: opts.ns1URL + "/mcp", http: hc, token: fullAdminTok, pace: 55 * time.Millisecond}
	ns2MCPFull := &mcpClient{endpoint: opts.ns2URL + "/mcp", http: hc, token: fullAdminTok, pace: 55 * time.Millisecond}

	for _, sp := range specs {
		if err := ns1.createZone(ctx, adminCookie, sp.zone); err != nil {
			return err
		}
		if err := ns1.putRRset(ctx, adminCookie, sp.zone, "www", "A", 300, []string{sp.wwwIP}); err != nil {
			return err
		}

		bundle, err := generateBindKey(ctx, keygenDir, sp.zone, sp.algName, sp.algNum, sp.rsaBits)
		if err != nil {
			return err
		}
		canaries.addBINDPrivate("bind_"+sp.algName, bundle.PrivateText)

		st0, etag0, err := getDNSSECStatus(ctx, ns1, adminCookie, sp.zone)
		if err != nil {
			return err
		}
		if st0.State != "unsigned" {
			return fmt.Errorf("zone %s initial DNSSEC state=%s (want unsigned)", sp.zone, st0.State)
		}

		if sp.viaMCP {
			res, err := ns1MCPFull.callTool(ctx, "import_dnssec_key", map[string]any{
				"zone":                 sp.zone,
				"private_key":          bundle.PrivateText,
				"public_key":           bundle.PublicText,
				"mode":                 "import",
				"ds_already_published": true,
				"denial":               "nsec3",
				"version":              etag0,
				"confirm_target":       sp.zone,
			})
			if err != nil || res.IsError || res.Data["state"] != "active" {
				return fmt.Errorf("MCP import_dnssec_key %s (%s) failed: %+v err=%w", sp.zone, sp.algName, res, err)
			}
		} else {
			code, raw, _, err := ns1.doJSON(ctx, http.MethodPost, "/api/v1/zones/"+sp.zone+"/dnssec/keys/import",
				adminCookie, "", etag0, "", map[string]any{
					"private_key":          bundle.PrivateText,
					"public_key":           bundle.PublicText,
					"mode":                 "import",
					"ds_already_published": true,
					"denial":               "nsec3",
				})
			if err != nil || code != http.StatusCreated {
				return fmt.Errorf("API import DNSSEC %s (%s): status=%d err=%w body=%s", sp.zone, sp.algName, code, err, raw)
			}
		}

		st1, _, err := getDNSSECStatus(ctx, ns1, adminCookie, sp.zone)
		if err != nil {
			return err
		}
		if st1.State != "active" || len(st1.Keys) != 1 || st1.Keys[0].KeyTag != bundle.KeyTag || st1.Keys[0].Algorithm != sp.algNum {
			return fmt.Errorf("zone %s (%s) mismatch after import: got state=%s keys=%+v (want active tag=%d alg=%d)",
				sp.zone, sp.algName, st1.State, st1.Keys, bundle.KeyTag, sp.algNum)
		}
		if err := assertDSMatches(sp.zone, bundle.KeyTag, bundle.DS, st1.DS); err != nil {
			return err
		}
		if sp.zone == "alg13.keys.test" {
			alg13KeyID = st1.Keys[0].ID
		}

		// Wait for P2P replication to ns2 and verify identical DS and signed answers on BOTH nodes.
		if err := waitDNSSECSync(ctx, ns2, ns2Cookie, sp.zone, bundle.KeyTag); err != nil {
			return err
		}
		if err := waitDNSRecord(ctx, opts.ns1DNS, "www."+sp.zone+".", dns.TypeA, sp.wwwIP, true); err != nil {
			return err
		}
		if err := waitDNSRecord(ctx, opts.ns2DNS, "www."+sp.zone+".", dns.TypeA, sp.wwwIP, true); err != nil {
			return err
		}
		anchors[sp.zone] = bundle.DS
		wantWWW[sp.zone] = sp.wwwIP
	}

	// Independent BIND delv + NLnet Labs Unbound validation of ALL 5 BIND-generated algorithms on BOTH ns1 and ns2!
	if err := validateDNSSECAnchors(ctx, []string{opts.ns1DNS, opts.ns2DNS}, anchors, wantWWW, out); err != nil {
		return fmt.Errorf("scenario 1 validation: %w", err)
	}
	_, _ = fmt.Fprintln(out, "keys [1/7 bind-import]: all 5 BIND dnssec-keygen algorithms (13, 14, 15 via MCP, 16, 8) matched key_tag/DS and passed delv + unbound on ns1 & ns2")

	// =========================================================================
	// SCENARIO 2: Controlled Export & Hygiene across both D-0074 modes:
	// hardened ns1 (403 reauth_required, reauthenticate, pkcs8_encrypted_pem/
	// pkcs8_pem/bind_private, encrypted PEM re-import), D-0074 default ns2
	// (immediate 200 OK pkcs8_pem without reauth or passphrase),
	// Cache-Control: no-store + Pragma: no-cache, token & MCP lifecycle vs full gating
	// =========================================================================
	// First seed a temporary TSIG key on alg13 so we can verify TSIG export reauth gating too.
	seedTSIGRaw := make([]byte, 32)
	if _, err := rand.Read(seedTSIGRaw); err != nil {
		return err
	}
	seedTSIGB64 := base64.StdEncoding.EncodeToString(seedTSIGRaw)
	canaries.add("tsig_seed_secret", seedTSIGB64)
	code, raw, _, err := ns1.doJSON(ctx, http.MethodPost, "/api/v1/zones/alg13.keys.test/tsig-keys",
		adminCookie, "", "", "", map[string]any{
			"name":       "reauth-check",
			"algorithm":  "hmac-sha256",
			"secret":     seedTSIGB64,
			"acme_only":  false,
			"acme_name":  nil,
			"expires_at": nil,
		})
	if err != nil || code != http.StatusCreated {
		return fmt.Errorf("seed TSIG for reauth check: status=%d err=%w body=%s", code, err, raw)
	}
	var seedTSIG tsigCreateResp
	if err := json.Unmarshal(raw, &seedTSIG); err != nil {
		return err
	}

	// 2a. Web session WITHOUT recent reauthentication MUST get 403 reauth_required on ALL export + rotate-master-key routes!
	reauthPass, err := randomHex(12)
	if err != nil {
		return err
	}
	canaries.add("export_pass_1", reauthPass)

	reauthChecks := []struct {
		label string
		path  string
		body  map[string]any
	}{
		{"dnssec export", "/api/v1/zones/alg13.keys.test/dnssec/keys/" + alg13KeyID + "/export",
			map[string]any{"format": "pkcs8_encrypted_pem", "passphrase": reauthPass}},
		{"tsig export", "/api/v1/zones/alg13.keys.test/tsig-keys/" + seedTSIG.TSIGKey.ID + "/export",
			map[string]any{"format": "base64"}},
		{"tls export", "/api/v1/keys/tls/export",
			map[string]any{"target": "tls", "format": "pkcs8_encrypted_pem", "passphrase": reauthPass}},
		{"rotate master key", "/api/v1/keys/system/rotate-master-key",
			map[string]any{"confirm": true, "force": true}},
	}
	for _, rc := range reauthChecks {
		c, b, _, err := ns1.doJSON(ctx, http.MethodPost, rc.path, adminCookie, "", "", "", rc.body)
		if err != nil || c != http.StatusForbidden || problemCode(b) != "reauth_required" {
			return fmt.Errorf("%s before reauth: status=%d code=%q err=%w body=%s (want 403 reauth_required)",
				rc.label, c, problemCode(b), err, b)
		}
	}

	// 2b. Reauthenticate: wrong password refused, correct password succeeds!
	wrongSuffix, err := randomHex(6)
	if err != nil {
		return err
	}
	wrongReauthPass := "Wrong-" + wrongSuffix + "!"
	canaries.add("wrong_reauth_pass", wrongReauthPass)
	if c, b, err := ns1.reauthenticate(ctx, adminCookie, wrongReauthPass); err != nil || (c != http.StatusUnauthorized && c != http.StatusForbidden) {
		return fmt.Errorf("reauthenticate with wrong password: status=%d err=%w body=%s (want 401/403)", c, err, b)
	}
	if c, b, err := ns1.reauthenticate(ctx, adminCookie, opts.permPass); err != nil || c != http.StatusOK || !strings.Contains(string(b), "reauthenticated_until") {
		return fmt.Errorf("reauthenticate with correct password: status=%d err=%w body=%s (want 200)", c, err, b)
	}

	// 2c. Export DNSSEC key in ALL 3 formats (pkcs8_encrypted_pem, pkcs8_pem, bind_private) + verify headers!
	var encExportedPEM string
	for _, fmtCase := range []struct {
		format     string
		passphrase string
		wantSubstr string
	}{
		{"pkcs8_encrypted_pem", reauthPass, "BEGIN ENCRYPTED PRIVATE KEY"},
		{"pkcs8_pem", "", "BEGIN PRIVATE KEY"},
		{"bind_private", "", "Private-key-format: v1.3"},
	} {
		body := map[string]any{"format": fmtCase.format}
		if fmtCase.passphrase != "" {
			body["passphrase"] = fmtCase.passphrase
		}
		c, b, hdr, err := ns1.doJSON(ctx, http.MethodPost, "/api/v1/zones/alg13.keys.test/dnssec/keys/"+alg13KeyID+"/export",
			adminCookie, "", "", "", body)
		if err != nil || c != http.StatusOK {
			return fmt.Errorf("export DNSSEC %s: status=%d err=%w body=%s", fmtCase.format, c, err, b)
		}
		if err := assertNoCacheHeaders("DNSSEC export "+fmtCase.format, hdr); err != nil {
			return err
		}
		var exp struct {
			PrivateKey string  `json:"private_key"`
			PublicKey  *string `json:"public_key"`
		}
		if err := json.Unmarshal(b, &exp); err != nil || !strings.Contains(exp.PrivateKey, fmtCase.wantSubstr) {
			return fmt.Errorf("export DNSSEC %s unexpected payload: %s", fmtCase.format, b)
		}
		switch fmtCase.format {
		case "pkcs8_encrypted_pem":
			canaries.addPEM("exp_dnssec_enc", exp.PrivateKey)
			encExportedPEM = exp.PrivateKey
			if _, err := dnssec.ParseAnyPrivateKeyPEM([]byte(exp.PrivateKey), []byte(reauthPass)); err != nil {
				return fmt.Errorf("decrypt exported pkcs8_encrypted_pem: %w", err)
			}
		case "pkcs8_pem":
			canaries.addPEM("exp_dnssec_plain", exp.PrivateKey)
		case "bind_private":
			canaries.addBINDPrivate("exp_dnssec_bind", exp.PrivateKey)
			if exp.PublicKey == nil || !strings.Contains(*exp.PublicKey, "DNSKEY") {
				return fmt.Errorf("bind_private export missing .key public_key: %s", b)
			}
		}
	}

	// 2c-default. D-0074 default mode on ns2 (require_reauth_for_download=false,
	// require_encrypted_export=false): a fresh web admin session WITHOUT calling
	// POST /session/reauthenticate MUST immediately export the DNSSEC private key in
	// default pkcs8_pem format (empty JSON body, no passphrase) with 200 OK,
	// Cache-Control: no-store, and Pragma: no-cache.
	ns2FreshCookie, err := ns2.signIn(ctx, "admin", opts.permPass)
	if err != nil {
		return fmt.Errorf("fresh admin sign-in on ns2 for D-0074 default export: %w", err)
	}
	canaries.add("ns2_fresh_session_cookie", ns2FreshCookie)
	if c, b, hdr, err := ns2.doJSON(ctx, http.MethodPost, "/api/v1/zones/alg13.keys.test/dnssec/keys/"+alg13KeyID+"/export",
		ns2FreshCookie, "", "", "", map[string]any{}); err != nil || c != http.StatusOK {
		return fmt.Errorf("ns2 D-0074 default DNSSEC export without reauth: status=%d err=%w body=%s (want 200)", c, err, b)
	} else {
		if err := assertNoCacheHeaders("ns2 D-0074 default DNSSEC export", hdr); err != nil {
			return err
		}
		var exp struct {
			Format     string `json:"format"`
			PrivateKey string `json:"private_key"`
		}
		if err := json.Unmarshal(b, &exp); err != nil || (exp.Format != "" && exp.Format != "pkcs8_pem") || !strings.Contains(exp.PrivateKey, "BEGIN PRIVATE KEY") {
			return fmt.Errorf("ns2 D-0074 default DNSSEC export unexpected payload: err=%w body=%s", err, b)
		}
		if _, err := dnssec.ParseAnyPrivateKeyPEM([]byte(exp.PrivateKey), nil); err != nil {
			return fmt.Errorf("parse ns2 D-0074 default exported pkcs8_pem: %w", err)
		}
		canaries.addPEM("exp_dnssec_ns2_default", exp.PrivateKey)
	}

	// Prove importing PKCS#8 encrypted PEM with passphrase into a fresh zone `encpem.keys.test`
	// (wrong passphrase -> 422, right passphrase + ds_already_published=true -> 201 active + delv/unbound valid!).
	const encZone = "encpem.keys.test"
	if err := ns1.createZone(ctx, adminCookie, encZone); err != nil {
		return err
	}
	if err := ns1.putRRset(ctx, adminCookie, encZone, "www", "A", 300, []string{"198.51.100.99"}); err != nil {
		return err
	}
	_, encEtag, err := getDNSSECStatus(ctx, ns1, adminCookie, encZone)
	if err != nil {
		return err
	}
	wrongImpSuffix, err := randomHex(6)
	if err != nil {
		return err
	}
	wrongImportPass := "WrongKey-" + wrongImpSuffix + "!"
	canaries.add("wrong_import_pass", wrongImportPass)
	if c, b, _, err := ns1.doJSON(ctx, http.MethodPost, "/api/v1/zones/"+encZone+"/dnssec/keys/import",
		adminCookie, "", encEtag, "", map[string]any{
			"private_key":          encExportedPEM,
			"passphrase":           wrongImportPass,
			"mode":                 "import",
			"ds_already_published": true,
		}); err != nil || c != http.StatusUnprocessableEntity {
		return fmt.Errorf("encrypted PKCS#8 import with wrong passphrase: status=%d err=%w body=%s (want 422)", c, err, b)
	}
	if c, b, _, err := ns1.doJSON(ctx, http.MethodPost, "/api/v1/zones/"+encZone+"/dnssec/keys/import",
		adminCookie, "", encEtag, "", map[string]any{
			"private_key":          encExportedPEM,
			"passphrase":           reauthPass,
			"mode":                 "import",
			"ds_already_published": true,
		}); err != nil || c != http.StatusCreated {
		return fmt.Errorf("encrypted PKCS#8 import with right passphrase: status=%d err=%w body=%s (want 201)", c, err, b)
	}
	encSt, _, err := getDNSSECStatus(ctx, ns1, adminCookie, encZone)
	if err != nil || encSt.State != "active" || len(encSt.DS) == 0 {
		return fmt.Errorf("encpem.keys.test DNSSEC status after import: %+v err=%w", encSt, err)
	}
	if err := waitDNSRecord(ctx, opts.ns1DNS, "www."+encZone+".", dns.TypeA, "198.51.100.99", true); err != nil {
		return err
	}
	anchors[encZone] = encSt.DS
	wantWWW[encZone] = "198.51.100.99"

	// 2d. Token WITHOUT export_private_keys (even manage_keys=true!) -> 403 forbidden on API exports;
	// token WITH export_private_keys=true -> 200 on API, refused/hidden on ns2 (mcp.key_management=lifecycle),
	// allowed on ns1 (mcp.key_management=full)!
	for _, expPath := range []struct {
		path string
		body map[string]any
	}{
		{"/api/v1/zones/alg13.keys.test/dnssec/keys/" + alg13KeyID + "/export", map[string]any{"format": "pkcs8_pem"}},
		{"/api/v1/zones/alg13.keys.test/tsig-keys/" + seedTSIG.TSIGKey.ID + "/export", map[string]any{"format": "base64"}},
		{"/api/v1/keys/tls/export", map[string]any{"target": "tls", "format": "pkcs8_pem"}},
	} {
		if c, b, _, err := ns1.doJSON(ctx, http.MethodPost, expPath.path, "", keysAdminTok, "", "", expPath.body); err != nil || c != http.StatusForbidden {
			return fmt.Errorf("token without export_private_keys on %s: status=%d err=%w body=%s (want 403)", expPath.path, c, err, b)
		}
		if c, b, hdr, err := ns1.doJSON(ctx, http.MethodPost, expPath.path, "", fullAdminTok, "", "", expPath.body); err != nil || c != http.StatusOK {
			return fmt.Errorf("token with export_private_keys on %s: status=%d err=%w body=%s (want 200)", expPath.path, c, err, b)
		} else if err := assertNoCacheHeaders("API token export "+expPath.path, hdr); err != nil {
			return err
		}
	}

	// MCP lifecycle (ns2) MUST hide and refuse export_* even for fullAdminTok!
	ns2Tools, err := ns2MCPFull.listToolNames(ctx)
	if err != nil {
		return fmt.Errorf("ns2 lifecycle tools/list: %w", err)
	}
	for _, expTool := range []string{"export_dnssec_key", "export_tsig_key", "export_tls_key"} {
		if slices.Contains(ns2Tools, expTool) {
			return fmt.Errorf("ns2 (mcp.key_management=lifecycle) exposed %s in tools/list", expTool)
		}
		r, err := ns2MCPFull.callTool(ctx, expTool, map[string]any{})
		if err != nil || !r.IsError || !strings.Contains(r.Text, `"forbidden"`) {
			return fmt.Errorf("ns2 (lifecycle) calling %s: want forbidden, got %+v err=%w", expTool, r, err)
		}
	}
	// MCP full (ns1) exposes and executes export_dnssec_key with Cache-Control: no-store + Pragma: no-cache!
	ns1Tools, err := ns1MCPFull.listToolNames(ctx)
	if err != nil {
		return fmt.Errorf("ns1 full tools/list: %w", err)
	}
	for _, expTool := range []string{"export_dnssec_key", "export_tsig_key", "export_tls_key"} {
		if !slices.Contains(ns1Tools, expTool) {
			return fmt.Errorf("ns1 (mcp.key_management=full) missing %s in tools/list", expTool)
		}
	}
	mcpExpPass, err := randomHex(12)
	if err != nil {
		return err
	}
	canaries.add("mcp_export_pass", mcpExpPass)
	mcpExp, err := ns1MCPFull.callTool(ctx, "export_dnssec_key", map[string]any{
		"zone": "alg13.keys.test", "key_id": alg13KeyID,
		"format": "pkcs8_encrypted_pem", "passphrase": mcpExpPass, "confirm_target": "alg13.keys.test",
	})
	if err != nil || mcpExp.IsError {
		return fmt.Errorf("ns1 MCP full export_dnssec_key failed: %+v err=%w", mcpExp, err)
	}
	if err := assertNoCacheHeaders("MCP export_dnssec_key", mcpExp.Header); err != nil {
		return err
	}
	if pk, _ := mcpExp.Data["private_key"].(string); pk != "" {
		canaries.addPEM("mcp_exp_dnssec", pk)
	}
	_, _ = fmt.Fprintln(out, "keys [2/7 export-hygiene]: ns1 hardened 403 reauth_required + reauthenticate + 3 formats, ns2 D-0074 default immediate pkcs8_pem export, encrypted PKCS#8 import, no-store/no-cache, and MCP lifecycle vs full verified")

	// =========================================================================
	// SCENARIO 3: Strict D-0053 Regression & Multi-tenant Isolation (D-0067 / 022)
	// =========================================================================
	if err := checkD0053AndMultiTenantIsolation(ctx, ns1, opts.ns1URL+"/mcp", hc, adminCookie, regAdminTok, seedTSIG.TSIGKey.ID, seedTSIG.TSIGKey.Version, canaries); err != nil {
		return fmt.Errorf("scenario 3: %w", err)
	}
	_, _ = fmt.Fprintln(out, "keys [3/7 d0053-multitenant]: regular tokens without manage_keys blocked on API & all 16 MCP key tools; explicit-view @default:none & cross-tenant isolation verified")

	// =========================================================================
	// SCENARIO 4: Complete TSIG Lifecycle + Live RFC 2136 DNS UPDATE (old refused, new accepted)
	// =========================================================================
	tsigState, err := checkTSIGFullLifecycle(ctx, ns1, opts.ns1DNS, opts.ns2DNS, adminCookie, canaries)
	if err != nil {
		return fmt.Errorf("scenario 4: %w", err)
	}
	_, _ = fmt.Fprintln(out, "keys [4/7 tsig-lifecycle]: bind_conf + Base64 import, If-Match PUT scope enforcement, live rotate (old NOTAUTH / new NOERROR + ns2 sync), and export verified")

	// =========================================================================
	// SCENARIO 5a: Managed TLS Upload + CSR Flow + Zero-Drop Hot-Reload across HTTPS, DoH, DoT, DoQ
	// =========================================================================
	code, raw, _, err = ns1.doJSON(ctx, http.MethodGet, "/api/v1/keys/tls", adminCookie, "", "", "", nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("GET /keys/tls initial: status=%d err=%w body=%s", code, err, raw)
	}
	var tlsInitial struct {
		Source            string `json:"source"`
		SHA256Fingerprint string `json:"sha256_fingerprint"`
	}
	if err := json.Unmarshal(raw, &tlsInitial); err != nil || tlsInitial.SHA256Fingerprint == "" {
		return fmt.Errorf("parse initial /keys/tls: err=%w body=%s", err, raw)
	}

	hrTargets := tlsHotReloadTargets{
		httpsBaseURL: opts.ns1URL,
		dohURL:       opts.ns1URL + "/dns-query",
		dotAddr:      opts.ns1DoT,
		doqAddr:      opts.ns1DoQ,
		tlsHost:      "ns1",
		caPool:       caPool,
		bearerToken:  regAdminTok,
		queryName:    "www.alg13.keys.test.",
		wantIP:       "198.51.100.13",
	}

	// 5a-1: Upload new cert + encrypted private key PEM via PUT /keys/tls/certificate.
	leaf1, err := generateLeafCert(opts.caCertPath, opts.caKeyPath, "ns1", []string{"ns1", "localhost", "127.0.0.1"})
	if err != nil {
		return fmt.Errorf("generateLeafCert: %w", err)
	}
	canaries.addPEM("tls_upload_plain", leaf1.PlainKeyPEM)
	canaries.addPEM("tls_upload_enc", leaf1.EncKeyPEM)
	canaries.add("tls_upload_pass", leaf1.Passphrase)

	fp1, err := runZeroDropHotReload(ctx, "upload", hrTargets, tlsInitial.SHA256Fingerprint, func() (string, error) {
		c, b, _, err := ns1.doJSON(ctx, http.MethodPut, "/api/v1/keys/tls/certificate", adminCookie, "", "", "", map[string]any{
			"cert_pem":   leaf1.ChainPEM,
			"key_pem":    leaf1.EncKeyPEM,
			"passphrase": leaf1.Passphrase,
		})
		if err != nil || c != http.StatusOK {
			return "", fmt.Errorf("PUT /keys/tls/certificate (upload): status=%d err=%w body=%s", c, err, b)
		}
		var resp struct {
			TLS struct {
				Source            string `json:"source"`
				SHA256Fingerprint string `json:"sha256_fingerprint"`
			} `json:"tls"`
		}
		if err := json.Unmarshal(b, &resp); err != nil || resp.TLS.Source != "managed" || resp.TLS.SHA256Fingerprint != leaf1.Fingerprint {
			return "", fmt.Errorf("upload response mismatch: %+v want fp=%s body=%s", resp, leaf1.Fingerprint, b)
		}
		return resp.TLS.SHA256Fingerprint, nil
	}, out)
	if err != nil {
		return fmt.Errorf("scenario 5a upload hot-reload: %w", err)
	}

	// 5a-2: Full CSR flow (POST /keys/tls/csr -> CA signs CSR -> PUT /keys/tls/certificate complete_csr=true).
	fp2, err := runZeroDropHotReload(ctx, "csr", hrTargets, fp1, func() (string, error) {
		c, b, _, err := ns1.doJSON(ctx, http.MethodPost, "/api/v1/keys/tls/csr", adminCookie, "", "", "", map[string]any{
			"common_name":   "ns1",
			"sans":          []string{"ns1", "localhost", "127.0.0.1"},
			"key_algorithm": "ecdsa-p256",
		})
		if err != nil || c != http.StatusCreated {
			return "", fmt.Errorf("POST /keys/tls/csr: status=%d err=%w body=%s", c, err, b)
		}
		var csrResp struct {
			CSRPEM string `json:"csr_pem"`
		}
		if err := json.Unmarshal(b, &csrResp); err != nil || !strings.Contains(csrResp.CSRPEM, "BEGIN CERTIFICATE REQUEST") {
			return "", fmt.Errorf("unexpected CSR response: %s", b)
		}
		signedChain, wantFP, err := signCSR(opts.caCertPath, opts.caKeyPath, csrResp.CSRPEM)
		if err != nil {
			return "", fmt.Errorf("signCSR: %w", err)
		}
		c, b, _, err = ns1.doJSON(ctx, http.MethodPut, "/api/v1/keys/tls/certificate", adminCookie, "", "", "", map[string]any{
			"cert_pem":     signedChain,
			"complete_csr": true,
		})
		if err != nil || c != http.StatusOK {
			return "", fmt.Errorf("PUT /keys/tls/certificate (complete_csr): status=%d err=%w body=%s", c, err, b)
		}
		var resp struct {
			TLS struct {
				Source            string `json:"source"`
				SHA256Fingerprint string `json:"sha256_fingerprint"`
				PendingCSR        any    `json:"pending_csr"`
			} `json:"tls"`
		}
		if err := json.Unmarshal(b, &resp); err != nil || resp.TLS.Source != "managed" ||
			resp.TLS.SHA256Fingerprint != wantFP || resp.TLS.PendingCSR != nil {
			return "", fmt.Errorf("complete_csr response mismatch: %+v want fp=%s body=%s", resp, wantFP, b)
		}
		return resp.TLS.SHA256Fingerprint, nil
	}, out)
	if err != nil {
		return fmt.Errorf("scenario 5a CSR hot-reload: %w", err)
	}

	// Export managed TLS private key (both pkcs8_encrypted_pem & pkcs8_pem) after reauth & record in canaries.
	tlsExpPass, err := randomHex(12)
	if err != nil {
		return err
	}
	canaries.add("tls_exp_pass", tlsExpPass)
	if c, b, hdr, err := ns1.doJSON(ctx, http.MethodPost, "/api/v1/keys/tls/export", adminCookie, "", "", "", map[string]any{
		"target": "tls", "format": "pkcs8_encrypted_pem", "passphrase": tlsExpPass,
	}); err != nil || c != http.StatusOK {
		return fmt.Errorf("export managed TLS key (encrypted): status=%d err=%w body=%s", c, err, b)
	} else {
		if err := assertNoCacheHeaders("TLS export encrypted", hdr); err != nil {
			return err
		}
		var er struct {
			PrivateKeyPEM string `json:"private_key_pem"`
		}
		if err := json.Unmarshal(b, &er); err != nil {
			return err
		}
		if _, err := dnssec.ParseAnyPrivateKeyPEM([]byte(er.PrivateKeyPEM), []byte(tlsExpPass)); err != nil {
			return fmt.Errorf("decrypt exported managed TLS key: %w", err)
		}
		canaries.addPEM("tls_exp_enc", er.PrivateKeyPEM)
	}
	if c, b, hdr, err := ns1.doJSON(ctx, http.MethodPost, "/api/v1/keys/tls/export", adminCookie, "", "", "", map[string]any{
		"target": "tls", "format": "pkcs8_pem",
	}); err != nil || c != http.StatusOK {
		return fmt.Errorf("export managed TLS key (plain): status=%d err=%w body=%s", c, err, b)
	} else {
		if err := assertNoCacheHeaders("TLS export plain", hdr); err != nil {
			return err
		}
		var er struct {
			PrivateKeyPEM string `json:"private_key_pem"`
		}
		if err := json.Unmarshal(b, &er); err != nil {
			return fmt.Errorf("parse managed TLS plain export JSON: %w", err)
		}
		if strings.TrimSpace(er.PrivateKeyPEM) == "" {
			return errors.New("export managed TLS key (plain) returned empty private_key_pem")
		}
		if _, err := dnssec.ParseAnyPrivateKeyPEM([]byte(er.PrivateKeyPEM), nil); err != nil {
			return fmt.Errorf("parse exported managed TLS plain private key: %w", err)
		}
		canaries.addPEM("tls_exp_plain", er.PrivateKeyPEM)
	}

	// Read current master.key fingerprint before Scenario 6 rotation.
	code, raw, _, err = ns1.doJSON(ctx, http.MethodGet, "/api/v1/keys/system", adminCookie, "", "", "", nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("GET /keys/system: status=%d err=%w body=%s", code, err, raw)
	}
	var sysBefore struct {
		MasterKey struct {
			Fingerprint      string `json:"fingerprint"`
			EncryptedSecrets int    `json:"encrypted_secrets"`
		} `json:"master_key"`
	}
	if err := json.Unmarshal(raw, &sysBefore); err != nil || sysBefore.MasterKey.Fingerprint == "" || sysBefore.MasterKey.EncryptedSecrets == 0 {
		return fmt.Errorf("unexpected GET /keys/system: err=%w body=%s", err, raw)
	}

	return saveState(opts.stateOut, persistedState{
		AdminPermPass:    opts.permPass,
		FullToken:        fullAdminTok,
		Anchors:          anchors,
		WantWWW:          wantWWW,
		TSIGZone:         tsigState.zone,
		TSIGKeyName:      tsigState.keyName,
		TSIGOldSecretB64: tsigState.oldSecretB64,
		TSIGNewSecretB64: tsigState.newSecretB64,
		ManagedTLSFP:     fp2,
		MasterFPBefore:   sysBefore.MasterKey.Fingerprint,
		Canaries:         canaries.snapshot(),
	})
}

func checkD0053AndMultiTenantIsolation(ctx context.Context, ns1 *restClient, mcpURL string, hc *http.Client, adminCookie, regAdminTok, seedTSIGID, seedTSIGVer string, canaries *canaryBook) error {
	// 1. Global Admin token WITHOUT manage_keys=true -> 403 on ALL API key write routes!
	_, alg13Etag, err := getDNSSECStatus(ctx, ns1, adminCookie, "alg13.keys.test")
	if err != nil {
		return err
	}
	apiWriteCases := []struct {
		method, path, ifMatch string
		body                  map[string]any
	}{
		{http.MethodPost, "/api/v1/zones/alg13.keys.test/dnssec/keys/import", alg13Etag, map[string]any{"private_key": "dummy"}},
		{http.MethodPost, "/api/v1/zones/alg13.keys.test/tsig-keys", "", map[string]any{"name": "blk", "algorithm": "hmac-sha256", "acme_only": false, "acme_name": nil, "expires_at": nil}},
		{http.MethodPut, "/api/v1/zones/alg13.keys.test/tsig-keys/" + seedTSIGID, seedTSIGVer, map[string]any{"acme_only": false, "acme_name": nil, "expires_at": nil}},
		{http.MethodPost, "/api/v1/zones/alg13.keys.test/tsig-keys/" + seedTSIGID + "/rotate", seedTSIGVer, map[string]any{"secret": nil}},
		{http.MethodDelete, "/api/v1/zones/alg13.keys.test/tsig-keys/" + seedTSIGID, seedTSIGVer, nil},
		{http.MethodPut, "/api/v1/keys/tls/certificate", "", map[string]any{"cert_pem": "dummy"}},
		{http.MethodPost, "/api/v1/keys/tls/csr", "", map[string]any{"common_name": "ns1"}},
		{http.MethodPost, "/api/v1/keys/tls/acme/renew", "", nil},
		{http.MethodPost, "/api/v1/keys/tls/acme/roll-account-key", "", nil},
		{http.MethodPost, "/api/v1/keys/system/generate-secret", "", nil},
		{http.MethodPost, "/api/v1/keys/system/rotate-master-key", "", map[string]any{"confirm": true, "force": true}},
	}
	for _, tc := range apiWriteCases {
		c, b, _, err := ns1.doJSON(ctx, tc.method, tc.path, "", regAdminTok, tc.ifMatch, "", tc.body)
		if err != nil || c != http.StatusForbidden {
			return fmt.Errorf("D-0053 API %s %s without manage_keys: status=%d err=%w body=%s (want 403)", tc.method, tc.path, c, err, b)
		}
	}

	// 2. Global Admin token WITHOUT manage_keys=true -> forbidden on ALL 16 MCP write/export key tools (including manage_dnssec!).
	regMCP := &mcpClient{endpoint: mcpURL, http: hc, token: regAdminTok, pace: 55 * time.Millisecond}
	all16MCPKeyWrites := []string{
		"manage_dnssec", "import_dnssec_key", "export_dnssec_key",
		"create_tsig_key", "import_tsig_key", "update_tsig_key", "rotate_tsig_key", "delete_tsig_key", "export_tsig_key",
		"install_tls_certificate", "generate_tls_csr", "export_tls_key", "renew_acme_certificate", "roll_acme_account_key",
		"generate_secret", "rotate_master_key",
	}
	for _, tool := range all16MCPKeyWrites {
		r, err := regMCP.callTool(ctx, tool, map[string]any{})
		if err != nil || !r.IsError || !strings.Contains(r.Text, `"forbidden"`) {
			return fmt.Errorf("D-0053 MCP %s without manage_keys: want forbidden, got %+v err=%w", tool, r, err)
		}
	}

	// 3. Editor on alg13.keys.test WITHOUT manage_keys=true -> 403 on TSIG API & MCP writes!
	mkUser := func(username string) (string, error) {
		pInit, err := randomHex(8)
		if err != nil {
			return "", err
		}
		pPerm, err := randomHex(8)
		if err != nil {
			return "", err
		}
		initPass := "KeysInit-" + pInit + "!"
		permPass := "KeysPerm-" + pPerm + "!"
		canaries.add("user_init_"+username, initPass)
		canaries.add("user_perm_"+username, permPass)
		c, b, _, err := ns1.doJSON(ctx, http.MethodPost, "/api/v1/users", adminCookie, "", "", "", map[string]any{
			"username": username, "email": username + "@keys.test", "administrator": false, "password": initPass,
		})
		if err != nil || c != http.StatusCreated {
			return "", fmt.Errorf("create user %s: status=%d err=%w body=%s", username, c, err, b)
		}
		return initPass + "|" + permPass, nil
	}

	edPasses, err := mkUser("keys-editor")
	if err != nil {
		return err
	}
	edInit, edPerm, _ := strings.Cut(edPasses, "|")
	if c, b, _, err := ns1.doJSON(ctx, http.MethodPut, "/api/v1/users/keys-editor/permissions/alg13.keys.test", adminCookie, "", "", "*", map[string]any{
		"role": "editor",
	}); err != nil || (c != http.StatusOK && c != http.StatusCreated) {
		return fmt.Errorf("grant editor permission: status=%d err=%w body=%s", c, err, b)
	}
	edCookie, err := ns1.signInPermanent(ctx, "keys-editor", edInit, edPerm)
	if err != nil {
		return err
	}
	_, edTok, _, err := ns1.createToken(ctx, edCookie, tokenOpts{
		Name: "ed-no-keys", Role: "editor", Zones: []string{"alg13.keys.test"},
	})
	if err != nil {
		return err
	}
	canaries.add("tok_ed_nokeys", edTok)
	if c, b, _, err := ns1.doJSON(ctx, http.MethodPost, "/api/v1/zones/alg13.keys.test/tsig-keys", "", edTok, "", "", map[string]any{
		"name": "ed-blk", "algorithm": "hmac-sha256", "acme_only": false, "acme_name": nil, "expires_at": nil,
	}); err != nil || c != http.StatusForbidden {
		return fmt.Errorf("editor without manage_keys POST tsig-keys: status=%d err=%w body=%s (want 403)", c, err, b)
	}
	edMCP := &mcpClient{endpoint: mcpURL, http: hc, token: edTok, pace: 55 * time.Millisecond}
	if r, err := edMCP.callTool(ctx, "create_tsig_key", map[string]any{
		"zone": "alg13.keys.test", "name": "ed-blk", "algorithm": "hmac-sha256", "confirm_target": "alg13.keys.test",
	}); err != nil || !r.IsError || !strings.Contains(r.Text, `"forbidden"`) {
		return fmt.Errorf("editor without manage_keys MCP create_tsig_key: want forbidden, got %+v err=%w", r, err)
	}

	// 4. Explicit-view user (@default: none, internal: editor on alg13.keys.test) WITH manage_keys+export_private_keys:
	// MUST NOT list, create, or export TSIG keys on API or MCP!
	if c, b, _, err := ns1.doJSON(ctx, http.MethodPost, "/api/v1/zones/alg13.keys.test/views", adminCookie, "", "", "", map[string]any{
		"name": "internal", "priority": 10, "networks": []string{"10.0.0.0/8"},
	}); err != nil || c != http.StatusCreated {
		return fmt.Errorf("create internal view on alg13: status=%d err=%w body=%s", c, err, b)
	}
	vePasses, err := mkUser("keys-viewonly")
	if err != nil {
		return err
	}
	veInit, vePerm, _ := strings.Cut(vePasses, "|")
	if c, b, _, err := ns1.doJSON(ctx, http.MethodPut, "/api/v1/users/keys-viewonly/permissions/alg13.keys.test", adminCookie, "", "", "*", map[string]any{
		"role": "none", "views_mode": "explicit",
		"views": []map[string]any{
			{"view": "@default", "role": "none"},
			{"view": "internal", "role": "editor"},
		},
	}); err != nil || (c != http.StatusOK && c != http.StatusCreated) {
		return fmt.Errorf("grant explicit view permission: status=%d err=%w body=%s", c, err, b)
	}
	veCookie, err := ns1.signInPermanent(ctx, "keys-viewonly", veInit, vePerm)
	if err != nil {
		return err
	}
	_, veTok, _, err := ns1.createToken(ctx, veCookie, tokenOpts{
		Name: "ve-keys", Role: "editor", Zones: []string{"alg13.keys.test"}, ManageKeys: true, ExportPrivateKeys: true,
	})
	if err != nil {
		return err
	}
	canaries.add("tok_ve_keys", veTok)
	if c, b, _, err := ns1.doJSON(ctx, http.MethodGet, "/api/v1/keys/tsig", "", veTok, "", "", nil); err != nil || c != http.StatusOK || strings.Contains(string(b), "reauth-check") {
		return fmt.Errorf("@default:none user GET /keys/tsig leaked or failed: status=%d err=%w body=%s", c, err, b)
	}
	if c, b, _, err := ns1.doJSON(ctx, http.MethodPost, "/api/v1/zones/alg13.keys.test/tsig-keys", "", veTok, "", "", map[string]any{
		"name": "ve-blk", "algorithm": "hmac-sha256", "acme_only": false, "acme_name": nil, "expires_at": nil,
	}); err != nil || c != http.StatusForbidden {
		return fmt.Errorf("@default:none user POST tsig-keys: status=%d err=%w body=%s (want 403)", c, err, b)
	}
	veMCP := &mcpClient{endpoint: mcpURL, http: hc, token: veTok, pace: 55 * time.Millisecond}
	if r, err := veMCP.callTool(ctx, "export_tsig_key", map[string]any{
		"zone": "alg13.keys.test", "key_id": seedTSIGID, "format": "base64", "confirm_target": seedTSIGID,
	}); err != nil || !r.IsError || !strings.Contains(r.Text, `"forbidden"`) {
		return fmt.Errorf("@default:none user MCP export_tsig_key: want forbidden, got %+v err=%w", r, err)
	}

	// 5. Other-tenant user (zone_admin ONLY on tenant2.keys.test, WITH manage_keys+export_private_keys):
	// MUST NOT see or access any keys of alg13.keys.test (0 leaks in GET /keys*, 404 anti-oracle on target)!
	if err := ns1.createZone(ctx, adminCookie, "tenant2.keys.test"); err != nil {
		return err
	}
	t2Passes, err := mkUser("keys-tenant2")
	if err != nil {
		return err
	}
	t2Init, t2Perm, _ := strings.Cut(t2Passes, "|")
	if c, b, _, err := ns1.doJSON(ctx, http.MethodPut, "/api/v1/users/keys-tenant2/permissions/tenant2.keys.test", adminCookie, "", "", "*", map[string]any{
		"role": "zone_admin",
	}); err != nil || (c != http.StatusOK && c != http.StatusCreated) {
		return fmt.Errorf("grant tenant2 zone_admin: status=%d err=%w body=%s", c, err, b)
	}
	t2Cookie, err := ns1.signInPermanent(ctx, "keys-tenant2", t2Init, t2Perm)
	if err != nil {
		return err
	}
	_, t2Tok, _, err := ns1.createToken(ctx, t2Cookie, tokenOpts{
		Name: "t2-full", Role: "zone_admin", Zones: []string{"tenant2.keys.test"}, ManageKeys: true, ExportPrivateKeys: true,
	})
	if err != nil {
		return err
	}
	canaries.add("tok_t2_full", t2Tok)

	for _, listPath := range []string{"/api/v1/keys/dnssec", "/api/v1/keys/tsig", "/api/v1/keys"} {
		c, b, _, err := ns1.doJSON(ctx, http.MethodGet, listPath, "", t2Tok, "", "", nil)
		if err != nil || c != http.StatusOK || strings.Contains(string(b), "alg13.keys.test") || strings.Contains(string(b), "reauth-check") {
			return fmt.Errorf("tenant2 %s leaked alg13 keys: status=%d err=%w body=%s", listPath, c, err, b)
		}
	}
	if c, b, _, err := ns1.doJSON(ctx, http.MethodPost, "/api/v1/zones/alg13.keys.test/tsig-keys/"+seedTSIGID+"/export", "", t2Tok, "", "", map[string]any{
		"format": "base64",
	}); err != nil || c != http.StatusNotFound {
		return fmt.Errorf("tenant2 export alg13 TSIG: status=%d err=%w body=%s (want 404 anti-oracle)", c, err, b)
	}
	t2MCP := &mcpClient{endpoint: mcpURL, http: hc, token: t2Tok, pace: 55 * time.Millisecond}
	if r, err := t2MCP.callTool(ctx, "list_dnssec_keys", map[string]any{}); err != nil || r.IsError || strings.Contains(r.Text, "alg13.keys.test") {
		return fmt.Errorf("tenant2 MCP list_dnssec_keys leaked alg13: %+v err=%w", r, err)
	}
	if r, err := t2MCP.callTool(ctx, "export_tsig_key", map[string]any{
		"zone": "alg13.keys.test", "key_id": seedTSIGID, "format": "base64", "confirm_target": seedTSIGID,
	}); err != nil || !r.IsError || !strings.Contains(r.Text, "not_found") {
		return fmt.Errorf("tenant2 MCP export_tsig_key on alg13: want not_found, got %+v err=%w", r, err)
	}
	return nil
}

type tsigLifecycleResult struct {
	zone         string
	keyName      string
	oldSecretB64 string
	newSecretB64 string
}

func checkTSIGFullLifecycle(ctx context.Context, ns1 *restClient, ns1DNS, ns2DNS, adminCookie string, canaries *canaryBook) (tsigLifecycleResult, error) {
	const zone = "alg13.keys.test"

	// 1. Import TSIG key via BIND key stanza (bind_conf, HMAC-SHA256, 32 random bytes).
	oldRaw := make([]byte, 32)
	if _, err := rand.Read(oldRaw); err != nil {
		return tsigLifecycleResult{}, err
	}
	oldB64 := base64.StdEncoding.EncodeToString(oldRaw)
	canaries.add("tsig_bind_old", oldB64)
	bindConf := fmt.Sprintf("key \"dynbind.%s.\" {\n\talgorithm hmac-sha256;\n\tsecret %q;\n};\n", zone, oldB64)

	code, raw, _, err := ns1.doJSON(ctx, http.MethodPost, "/api/v1/zones/"+zone+"/tsig-keys", adminCookie, "", "", "", map[string]any{
		"bind_conf":  bindConf,
		"acme_only":  false,
		"acme_name":  nil,
		"expires_at": nil,
	})
	if err != nil || code != http.StatusCreated {
		return tsigLifecycleResult{}, fmt.Errorf("import TSIG bind_conf: status=%d err=%w body=%s", code, err, raw)
	}
	var k1 tsigCreateResp
	if err := json.Unmarshal(raw, &k1); err != nil || k1.Secret != oldB64 {
		return tsigLifecycleResult{}, fmt.Errorf("import TSIG bind_conf unexpected response: err=%w body=%s", err, raw)
	}

	// Verify live RFC 2136 DNS UPDATE with bind_conf imported secret works!
	upd1, err := buildSignedDNSUpdate(0x4001, zone+".", []updateOp{
		{Name: "upd1." + zone + ".", Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Text: `"bind-conf-ok"`},
	}, tsigOpts{KeyName: k1.TSIGKey.KeyName + ".", Algorithm: dns.TSIGHMACSHA256, Secret: oldRaw, SignTime: time.Now().UTC()})
	if err != nil {
		return tsigLifecycleResult{}, err
	}
	rep, err := exchangeDNS(ctx, "tcp", ns1DNS, upd1)
	if err != nil || rep.Header.RCode != dns.RCodeNoError {
		return tsigLifecycleResult{}, fmt.Errorf("RFC 2136 UPDATE (bind_conf): rcode=%s err=%w", rep.Header.RCode, err)
	}
	if err := waitDNSRecord(ctx, ns1DNS, "upd1."+zone+".", dns.TypeTXT, `"bind-conf-ok"`, false); err != nil {
		return tsigLifecycleResult{}, err
	}

	// 2. Import 2nd TSIG key via Base64 (HMAC-SHA512, 64 random bytes) and verify live UPDATE!
	sha512Raw := make([]byte, 64)
	if _, err := rand.Read(sha512Raw); err != nil {
		return tsigLifecycleResult{}, err
	}
	sha512B64 := base64.StdEncoding.EncodeToString(sha512Raw)
	canaries.add("tsig_b64_sha512", sha512B64)
	code, raw, _, err = ns1.doJSON(ctx, http.MethodPost, "/api/v1/zones/"+zone+"/tsig-keys", adminCookie, "", "", "", map[string]any{
		"name":       "dynb64",
		"algorithm":  "hmac-sha512",
		"secret":     sha512B64,
		"acme_only":  false,
		"acme_name":  nil,
		"expires_at": nil,
	})
	if err != nil || code != http.StatusCreated {
		return tsigLifecycleResult{}, fmt.Errorf("import TSIG base64 sha512: status=%d err=%w body=%s", code, err, raw)
	}
	var k2 tsigCreateResp
	if err := json.Unmarshal(raw, &k2); err != nil {
		return tsigLifecycleResult{}, err
	}
	upd2, err := buildSignedDNSUpdate(0x4002, zone+".", []updateOp{
		{Name: "upd2." + zone + ".", Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Text: `"base64-sha512-ok"`},
	}, tsigOpts{KeyName: k2.TSIGKey.KeyName + ".", Algorithm: dns.TSIGHMACSHA512, Secret: sha512Raw, SignTime: time.Now().UTC()})
	if err != nil {
		return tsigLifecycleResult{}, err
	}
	rep, err = exchangeDNS(ctx, "tcp", ns1DNS, upd2)
	if err != nil || rep.Header.RCode != dns.RCodeNoError {
		return tsigLifecycleResult{}, fmt.Errorf("RFC 2136 UPDATE (base64 sha512): rcode=%s err=%w", rep.Header.RCode, err)
	}
	if err := waitDNSRecord(ctx, ns1DNS, "upd2."+zone+".", dns.TypeTXT, `"base64-sha512-ok"`, false); err != nil {
		return tsigLifecycleResult{}, err
	}

	// 3. PUT scope update on k1 with If-Match: wrong If-Match -> 412, valid If-Match -> 200 restricting to dyn.<zone> TXT!
	if c, b, _, err := ns1.doJSON(ctx, http.MethodPut, "/api/v1/zones/"+zone+"/tsig-keys/"+k1.TSIGKey.ID,
		adminCookie, "", "0000000000000001", "", map[string]any{"acme_only": false, "acme_name": nil, "expires_at": nil}); err != nil || c != http.StatusPreconditionFailed {
		return tsigLifecycleResult{}, fmt.Errorf("PUT tsig-key wrong If-Match: status=%d err=%w body=%s (want 412)", c, err, b)
	}
	code, raw, _, err = ns1.doJSON(ctx, http.MethodPut, "/api/v1/zones/"+zone+"/tsig-keys/"+k1.TSIGKey.ID,
		adminCookie, "", k1.TSIGKey.Version, "", map[string]any{
			"acme_only":  false,
			"acme_name":  nil,
			"expires_at": nil,
			"rules":      []map[string]any{{"pattern": "dyn." + zone, "types": []string{"TXT"}}},
		})
	if err != nil || code != http.StatusOK {
		return tsigLifecycleResult{}, fmt.Errorf("PUT tsig-key scope update: status=%d err=%w body=%s", code, err, raw)
	}
	var updatedK1 struct {
		AllowTransferEligible bool   `json:"allow_transfer_eligible"`
		Version               string `json:"version"`
	}
	if err := json.Unmarshal(raw, &updatedK1); err != nil || updatedK1.AllowTransferEligible || updatedK1.Version == "" {
		return tsigLifecycleResult{}, fmt.Errorf("PUT tsig-key unexpected body: %s", raw)
	}
	// Verify granular rule enforced immediately: A record on blocked.<zone> MUST be refused!
	updBlocked, err := buildSignedDNSUpdate(0x4003, zone+".", []updateOp{
		{Name: "blocked." + zone + ".", Type: dns.TypeA, Class: dns.ClassIN, TTL: 60, Text: "198.51.100.77"},
	}, tsigOpts{KeyName: k1.TSIGKey.KeyName + ".", Algorithm: dns.TSIGHMACSHA256, Secret: oldRaw, SignTime: time.Now().UTC()})
	if err != nil {
		return tsigLifecycleResult{}, err
	}
	rep, err = exchangeDNS(ctx, "tcp", ns1DNS, updBlocked)
	if err != nil || rep.Header.RCode != dns.RCodeRefused {
		return tsigLifecycleResult{}, fmt.Errorf("RFC 2136 UPDATE violating updated rule: rcode=%s err=%w (want REFUSED)", rep.Header.RCode, err)
	}

	// 4. Rotate k1 secret via POST /rotate -> OLD secret refused (NOTAUTH), NEW secret succeeds!
	code, raw, hdr, err := ns1.doJSON(ctx, http.MethodPost, "/api/v1/zones/"+zone+"/tsig-keys/"+k1.TSIGKey.ID+"/rotate",
		adminCookie, "", updatedK1.Version, "", map[string]any{"secret": nil})
	if err != nil || code != http.StatusOK {
		return tsigLifecycleResult{}, fmt.Errorf("rotate TSIG key: status=%d err=%w body=%s", code, err, raw)
	}
	if err := assertNoCacheHeaders("TSIG rotate", hdr); err != nil {
		return tsigLifecycleResult{}, err
	}
	var rotResp tsigCreateResp
	if err := json.Unmarshal(raw, &rotResp); err != nil || rotResp.Secret == "" || rotResp.Secret == oldB64 {
		return tsigLifecycleResult{}, fmt.Errorf("rotate TSIG unexpected response: %s", raw)
	}
	canaries.add("tsig_bind_rotated", rotResp.Secret)
	newRaw, err := base64.StdEncoding.DecodeString(rotResp.Secret)
	if err != nil {
		return tsigLifecycleResult{}, err
	}

	// Old secret MUST now be refused with NOTAUTH!
	updOld, err := buildSignedDNSUpdate(0x4004, zone+".", []updateOp{
		{Name: "dyn." + zone + ".", Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Text: `"old-secret-must-fail"`},
	}, tsigOpts{KeyName: k1.TSIGKey.KeyName + ".", Algorithm: dns.TSIGHMACSHA256, Secret: oldRaw, SignTime: time.Now().UTC()})
	if err != nil {
		return tsigLifecycleResult{}, err
	}
	repOld, err := exchangeDNS(ctx, "tcp", ns1DNS, updOld)
	if err != nil || repOld.Header.RCode != dns.RCodeNotAuth {
		return tsigLifecycleResult{}, fmt.Errorf("RFC 2136 UPDATE with retired TSIG secret: rcode=%s err=%w (want NOTAUTH)", repOld.Header.RCode, err)
	}

	// New secret MUST succeed and replicate to ns2!
	updNew, err := buildSignedDNSUpdate(0x4005, zone+".", []updateOp{
		{Name: "dyn." + zone + ".", Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Text: `"rotated-live-ok"`},
	}, tsigOpts{KeyName: k1.TSIGKey.KeyName + ".", Algorithm: dns.TSIGHMACSHA256, Secret: newRaw, SignTime: time.Now().UTC()})
	if err != nil {
		return tsigLifecycleResult{}, err
	}
	repNew, err := exchangeDNS(ctx, "tcp", ns1DNS, updNew)
	if err != nil || repNew.Header.RCode != dns.RCodeNoError {
		return tsigLifecycleResult{}, fmt.Errorf("RFC 2136 UPDATE with rotated TSIG secret: rcode=%s err=%w (want NOERROR)", repNew.Header.RCode, err)
	}
	if err := waitDNSRecord(ctx, ns2DNS, "dyn."+zone+".", dns.TypeTXT, `"rotated-live-ok"`, false); err != nil {
		return tsigLifecycleResult{}, fmt.Errorf("rotated TSIG update did not replicate to ns2: %w", err)
	}

	// 5. Export k1 in base64 and bind_conf formats and verify exact secret match, BIND stanza syntax & no-cache headers!
	for _, fmtName := range []string{"base64", "bind_conf"} {
		c, b, h, err := ns1.doJSON(ctx, http.MethodPost, "/api/v1/zones/"+zone+"/tsig-keys/"+k1.TSIGKey.ID+"/export",
			adminCookie, "", "", "", map[string]any{"format": fmtName})
		if err != nil || c != http.StatusOK {
			return tsigLifecycleResult{}, fmt.Errorf("export TSIG %s: status=%d err=%w body=%s", fmtName, c, err, b)
		}
		if err := assertNoCacheHeaders("TSIG export "+fmtName, h); err != nil {
			return tsigLifecycleResult{}, err
		}
		var exp struct {
			Secret   *string `json:"secret"`
			BindConf *string `json:"bind_conf"`
		}
		if err := json.Unmarshal(b, &exp); err != nil {
			return tsigLifecycleResult{}, fmt.Errorf("parse TSIG export %s JSON: %w", fmtName, err)
		}
		if fmtName == "base64" {
			if exp.Secret == nil || *exp.Secret != rotResp.Secret || exp.BindConf != nil {
				return tsigLifecycleResult{}, fmt.Errorf("export TSIG base64 unexpected body: %s", b)
			}
		} else {
			if exp.BindConf == nil || exp.Secret != nil {
				return tsigLifecycleResult{}, fmt.Errorf("export TSIG bind_conf unexpected body: %s", b)
			}
			if err := validateTSIGBindConfStanza(*exp.BindConf, k1.TSIGKey.KeyName+".", "hmac-sha256", rotResp.Secret); err != nil {
				return tsigLifecycleResult{}, err
			}
		}
	}

	return tsigLifecycleResult{
		zone:         zone,
		keyName:      k1.TSIGKey.KeyName + ".",
		oldSecretB64: oldB64,
		newSecretB64: rotResp.Secret,
	}, nil
}

// runACMESuite executes Scenario 5b against a real Pebble ACME CA and acme1 udns-server:
// initial issuance, POST /keys/tls/acme/renew, POST /keys/tls/acme/roll-account-key (RFC 8555 §7.3.5),
// subsequent MCP renew_acme_certificate proving the rolled account key works, and ACME account key export.
func runACMESuite(ctx context.Context, acmeURL, acmeHostPort, pebbleMgmtURL, caCertPath, bootPass, permPass, statePath, logExportDir string, out io.Writer) error {
	testPool, err := loadCAPool(caCertPath)
	if err != nil {
		return err
	}
	pebbleHC := newHTTPClient(testPool, 15*time.Second)

	// Fetch Pebble's ephemeral ACME root CA certificate from /roots/0.
	var pebbleRootPEM []byte
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(pebbleMgmtURL, "/")+"/roots/0", nil)
		if err != nil {
			return err
		}
		resp, err := pebbleHC.Do(req)
		if err == nil {
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK && strings.Contains(string(body), "BEGIN CERTIFICATE") {
				pebbleRootPEM = body
				break
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	if len(pebbleRootPEM) == 0 {
		return errors.New("failed to fetch Pebble root CA from /roots/0")
	}
	acmePool := x509.NewCertPool()
	if !acmePool.AppendCertsFromPEM(pebbleRootPEM) {
		return errors.New("failed to parse Pebble root CA PEM")
	}

	// Wait until acme1 serves a valid Pebble-issued TLS certificate!
	var fp0 string
	deadline = time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := dialTLS(ctx, acmeHostPort, "acme1.keys.test", acmePool, []string{"h2", "http/1.1"})
		if err == nil {
			fp0 = certSHA256Fingerprint(conn.ConnectionState().PeerCertificates[0])
			_ = conn.Close()
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	if fp0 == "" {
		return errors.New("acme1 did not present a Pebble-issued certificate in time")
	}

	acmeHC := newHTTPClient(acmePool, 30*time.Second)
	acmeRest := &restClient{base: acmeURL, http: acmeHC}
	canaries := newCanaryBook()
	canaries.add("acme_boot_pass", bootPass)
	canaries.add("acme_perm_pass", permPass)

	acmeCookie, err := acmeRest.signInPermanent(ctx, "admin", bootPass, permPass)
	if err != nil {
		return fmt.Errorf("bootstrap acme1 admin: %w", err)
	}
	canaries.add("acme_session_cookie", acmeCookie)

	type acmeTLSResp struct {
		Source            string `json:"source"`
		SHA256Fingerprint string `json:"sha256_fingerprint"`
		ACME              *struct {
			Enabled              bool   `json:"enabled"`
			AccountURL           string `json:"account_url"`
			AccountKeyThumbprint string `json:"account_key_thumbprint"`
		} `json:"acme"`
	}
	getACMETLS := func() (acmeTLSResp, error) {
		c, b, _, err := acmeRest.doJSON(ctx, http.MethodGet, "/api/v1/keys/tls", acmeCookie, "", "", "", nil)
		if err != nil || c != http.StatusOK {
			return acmeTLSResp{}, fmt.Errorf("GET acme1 /keys/tls: status=%d err=%w body=%s", c, err, b)
		}
		var r acmeTLSResp
		if err := json.Unmarshal(b, &r); err != nil {
			return acmeTLSResp{}, err
		}
		return r, nil
	}

	st0, err := getACMETLS()
	if err != nil || st0.Source != "acme" || st0.SHA256Fingerprint != fp0 || st0.ACME == nil || !st0.ACME.Enabled || st0.ACME.AccountKeyThumbprint == "" {
		return fmt.Errorf("initial acme1 /keys/tls invalid: %+v err=%w", st0, err)
	}
	thumb0 := st0.ACME.AccountKeyThumbprint

	// 1. Trigger POST /keys/tls/acme/renew -> fresh cert & new fingerprint!
	c, b, _, err := acmeRest.doJSON(ctx, http.MethodPost, "/api/v1/keys/tls/acme/renew", acmeCookie, "", "", "", nil)
	if err != nil || c != http.StatusOK {
		return fmt.Errorf("POST /keys/tls/acme/renew: status=%d err=%w body=%s", c, err, b)
	}
	st1, err := getACMETLS()
	if err != nil || st1.SHA256Fingerprint == "" || st1.SHA256Fingerprint == fp0 {
		return fmt.Errorf("acme renew did not replace cert: fp0=%s st1=%+v err=%w", fp0, st1, err)
	}
	if conn, err := dialTLS(ctx, acmeHostPort, "acme1.keys.test", acmePool, nil); err != nil {
		return fmt.Errorf("TLS handshake after renew: %w", err)
	} else {
		gotFP := certSHA256Fingerprint(conn.ConnectionState().PeerCertificates[0])
		_ = conn.Close()
		if gotFP != st1.SHA256Fingerprint {
			return fmt.Errorf("live cert after renew=%s, want %s", gotFP, st1.SHA256Fingerprint)
		}
	}

	// 1b. Verify D-0053 on live ACME-enabled node: admin token without manage_keys gets 403 on renew & roll-account-key.
	_, acmeNoKeysTok, _, err := acmeRest.createToken(ctx, acmeCookie, tokenOpts{
		Name: "acme-no-keys", Role: "administrator",
	})
	if err != nil {
		return fmt.Errorf("create acme-no-keys token: %w", err)
	}
	canaries.add("acme_no_keys_tok", acmeNoKeysTok)
	for _, acmePath := range []string{"/api/v1/keys/tls/acme/renew", "/api/v1/keys/tls/acme/roll-account-key"} {
		if c, b, _, err := acmeRest.doJSON(ctx, http.MethodPost, acmePath, "", acmeNoKeysTok, "", "", nil); err != nil || c != http.StatusForbidden {
			return fmt.Errorf("D-0053 acme1 %s without manage_keys: status=%d err=%w body=%s (want 403)", acmePath, c, err, b)
		}
	}

	// 1c. Reauthenticate and export the INITIAL ACME account private key in plaintext PEM so Scenario 7
	// verifies the pre-roll account key never leaked into any log (RF-04).
	if c, b, err := acmeRest.reauthenticate(ctx, acmeCookie, permPass); err != nil || c != http.StatusOK {
		return fmt.Errorf("acme1 reauth (pre-roll): status=%d err=%w body=%s", c, err, b)
	}
	var acmeKeyBeforePEM string
	if c, b, hdr, err := acmeRest.doJSON(ctx, http.MethodPost, "/api/v1/keys/tls/export", acmeCookie, "", "", "", map[string]any{
		"target": "acme", "format": "pkcs8_pem",
	}); err != nil || c != http.StatusOK {
		return fmt.Errorf("export pre-roll ACME account key (plain): status=%d err=%w body=%s", c, err, b)
	} else {
		if err := assertNoCacheHeaders("ACME key export plain before roll", hdr); err != nil {
			return err
		}
		var er struct {
			PrivateKeyPEM string `json:"private_key_pem"`
		}
		if err := json.Unmarshal(b, &er); err != nil {
			return fmt.Errorf("parse pre-roll ACME key export JSON: %w", err)
		}
		if strings.TrimSpace(er.PrivateKeyPEM) == "" {
			return errors.New("pre-roll ACME key export returned empty private_key_pem")
		}
		if _, err := dnssec.ParseAnyPrivateKeyPEM([]byte(er.PrivateKeyPEM), nil); err != nil {
			return fmt.Errorf("parse pre-roll ACME account key PEM: %w", err)
		}
		acmeKeyBeforePEM = er.PrivateKeyPEM
		canaries.addPEM("acme_account_key_before_plain", acmeKeyBeforePEM)
	}

	// 2. Trigger POST /keys/tls/acme/roll-account-key (RFC 8555 §7.3.5 keyChange)!
	c, b, _, err = acmeRest.doJSON(ctx, http.MethodPost, "/api/v1/keys/tls/acme/roll-account-key", acmeCookie, "", "", "", nil)
	if err != nil || c != http.StatusOK {
		return fmt.Errorf("POST /keys/tls/acme/roll-account-key: status=%d err=%w body=%s", c, err, b)
	}
	var rollResp struct {
		AccountKeyThumbprint string `json:"account_key_thumbprint"`
	}
	if err := json.Unmarshal(b, &rollResp); err != nil || rollResp.AccountKeyThumbprint == "" || rollResp.AccountKeyThumbprint == thumb0 {
		return fmt.Errorf("roll-account-key did not rotate thumbprint: before=%q body=%s", thumb0, b)
	}
	thumb1 := rollResp.AccountKeyThumbprint

	st2, err := getACMETLS()
	if err != nil || st2.ACME == nil || st2.ACME.AccountKeyThumbprint != thumb1 {
		return fmt.Errorf("GET /keys/tls after roll-account-key: got %+v want thumb=%s", st2, thumb1)
	}

	// 3. Prove subsequent renewal works with the NEW rolled account key (via MCP renew_acme_certificate)
	// AND that live TLS handshakes immediately present the newly issued certificate!
	_, acmeMCPTok, _, err := acmeRest.createToken(ctx, acmeCookie, tokenOpts{
		Name: "acme-mcp-full", Role: "administrator", ManageKeys: true, ExportPrivateKeys: true,
	})
	if err != nil {
		return err
	}
	canaries.add("acme_mcp_tok", acmeMCPTok)
	acmeMCP := &mcpClient{endpoint: acmeURL + "/mcp", http: acmeHC, token: acmeMCPTok, pace: 55 * time.Millisecond}
	mcpRenew, err := acmeMCP.callTool(ctx, "renew_acme_certificate", map[string]any{"confirm_target": "acme"})
	if err != nil || mcpRenew.IsError {
		return fmt.Errorf("post-keyChange MCP renew_acme_certificate failed: %+v err=%w", mcpRenew, err)
	}
	st3, err := getACMETLS()
	if err != nil || st3.SHA256Fingerprint == "" || st3.SHA256Fingerprint == st1.SHA256Fingerprint {
		return fmt.Errorf("post-keyChange renewal did not issue fresh cert: prev=%s st3=%+v err=%w", st1.SHA256Fingerprint, st3, err)
	}
	if conn, err := dialTLS(ctx, acmeHostPort, "acme1.keys.test", acmePool, nil); err != nil {
		return fmt.Errorf("TLS handshake after post-keyChange MCP renew: %w", err)
	} else {
		gotFP := certSHA256Fingerprint(conn.ConnectionState().PeerCertificates[0])
		_ = conn.Close()
		if gotFP != st3.SHA256Fingerprint {
			return fmt.Errorf("live cert after post-keyChange MCP renew=%s, want %s", gotFP, st3.SHA256Fingerprint)
		}
	}

	// 4. Reauthenticate and export POST-ROLL ACME account key (both pkcs8_encrypted_pem & pkcs8_pem)
	// to verify export, key change, and register plaintext + encrypted forms in the zero-leak scanner!
	if c, b, err := acmeRest.reauthenticate(ctx, acmeCookie, permPass); err != nil || c != http.StatusOK {
		return fmt.Errorf("acme1 reauth (post-roll): status=%d err=%w body=%s", c, err, b)
	}
	acmeExpPass, err := randomHex(12)
	if err != nil {
		return err
	}
	canaries.add("acme_export_pass", acmeExpPass)
	if c, b, hdr, err := acmeRest.doJSON(ctx, http.MethodPost, "/api/v1/keys/tls/export", acmeCookie, "", "", "", map[string]any{
		"target": "acme", "format": "pkcs8_encrypted_pem", "passphrase": acmeExpPass,
	}); err != nil || c != http.StatusOK {
		return fmt.Errorf("export ACME account key (encrypted): status=%d err=%w body=%s", c, err, b)
	} else {
		if err := assertNoCacheHeaders("ACME key export encrypted", hdr); err != nil {
			return err
		}
		var er struct {
			PrivateKeyPEM string `json:"private_key_pem"`
		}
		if err := json.Unmarshal(b, &er); err != nil {
			return err
		}
		if _, err := dnssec.ParseAnyPrivateKeyPEM([]byte(er.PrivateKeyPEM), []byte(acmeExpPass)); err != nil {
			return fmt.Errorf("decrypt exported ACME account key: %w", err)
		}
		canaries.addPEM("acme_account_key_after_enc", er.PrivateKeyPEM)
	}
	if c, b, hdr, err := acmeRest.doJSON(ctx, http.MethodPost, "/api/v1/keys/tls/export", acmeCookie, "", "", "", map[string]any{
		"target": "acme", "format": "pkcs8_pem",
	}); err != nil || c != http.StatusOK {
		return fmt.Errorf("export post-roll ACME account key (plain): status=%d err=%w body=%s", c, err, b)
	} else {
		if err := assertNoCacheHeaders("ACME key export plain after roll", hdr); err != nil {
			return err
		}
		var er struct {
			PrivateKeyPEM string `json:"private_key_pem"`
		}
		if err := json.Unmarshal(b, &er); err != nil {
			return fmt.Errorf("parse post-roll ACME key export JSON: %w", err)
		}
		if strings.TrimSpace(er.PrivateKeyPEM) == "" {
			return errors.New("post-roll ACME key export returned empty private_key_pem")
		}
		if _, err := dnssec.ParseAnyPrivateKeyPEM([]byte(er.PrivateKeyPEM), nil); err != nil {
			return fmt.Errorf("parse post-roll ACME account key PEM: %w", err)
		}
		if er.PrivateKeyPEM == acmeKeyBeforePEM {
			return errors.New("post-roll ACME account key PEM matches pre-roll key")
		}
		canaries.addPEM("acme_account_key_after_plain", er.PrivateKeyPEM)
	}

	// Export acme1 audit & access logs for Scenario 7 and verify ACME security audit actions.
	if err := exportAuditAndAccessLogs(ctx, acmeRest, acmeCookie, logExportDir, "acme1"); err != nil {
		return err
	}
	acmeAuditRaw, err := os.ReadFile(filepath.Join(logExportDir, "acme1-audit.json")) //nolint:gosec // G304: explicit export path
	if err != nil {
		return err
	}
	for _, wantAct := range []string{"tls.acme_renew", "tls.acme_roll_account_key", "tls.export"} {
		if !strings.Contains(string(acmeAuditRaw), wantAct) {
			return fmt.Errorf("acme1 audit_log missing expected action %q", wantAct)
		}
	}

	// Merge ACME canaries into persisted state.
	st, err := loadState(statePath)
	if err != nil {
		return err
	}
	merged := newCanaryBook()
	merged.merge(st.Canaries)
	merged.merge(canaries.snapshot())
	st.Canaries = merged.snapshot()
	if err := saveState(statePath, st); err != nil {
		return err
	}

	_, _ = fmt.Fprintf(out, "keys [5b/7 pebble-acme]: renew (%s.. -> %s..), RFC 8555 keyChange (%s.. -> %s..), post-roll MCP renew (%s..), and ACME key export verified\n",
		fp0[:10], st1.SHA256Fingerprint[:10], thumb0[:10], thumb1[:10], st3.SHA256Fingerprint[:10])
	return nil
}

// runRotateMasterKey executes Scenario 6 part 1: generate-secret + atomic POST /keys/system/rotate-master-key.
func runRotateMasterKey(ctx context.Context, ns1URL, caCertPath, statePath string, out io.Writer) error {
	st, err := loadState(statePath)
	if err != nil {
		return err
	}
	caPool, err := loadCAPool(caCertPath)
	if err != nil {
		return err
	}
	hc := newHTTPClient(caPool, 25*time.Second)
	ns1 := &restClient{base: ns1URL, http: hc}

	cookie, err := ns1.signIn(ctx, "admin", st.AdminPermPass)
	if err != nil {
		return err
	}
	if c, b, err := ns1.reauthenticate(ctx, cookie, st.AdminPermPass); err != nil || c != http.StatusOK {
		return fmt.Errorf("reauthenticate before rotate-master-key: status=%d err=%w body=%s", c, err, b)
	}

	canaries := newCanaryBook()
	canaries.merge(st.Canaries)

	// 1. Exercise POST /keys/system/generate-secret and record hex + base64 as zero-leak canaries!
	c, b, hdr, err := ns1.doJSON(ctx, http.MethodPost, "/api/v1/keys/system/generate-secret", cookie, "", "", "", nil)
	if err != nil || c != http.StatusOK {
		return fmt.Errorf("POST /keys/system/generate-secret: status=%d err=%w body=%s", c, err, b)
	}
	if err := assertNoCacheHeaders("generate-secret", hdr); err != nil {
		return err
	}
	var gs struct {
		Hex         string `json:"hex"`
		Base64      string `json:"base64"`
		LengthBytes int    `json:"length_bytes"`
	}
	if err := json.Unmarshal(b, &gs); err != nil || len(gs.Hex) != 64 || gs.LengthBytes != 32 {
		return fmt.Errorf("unexpected generate-secret response: %s", b)
	}
	canaries.add("generated_secret_hex", gs.Hex)
	canaries.add("generated_secret_b64", gs.Base64)

	// 2. Without recent backup and force=false -> 422 invalid_request.
	if c, b, _, err := ns1.doJSON(ctx, http.MethodPost, "/api/v1/keys/system/rotate-master-key", cookie, "", "", "", map[string]any{
		"confirm": true, "force": false,
	}); err != nil || c != http.StatusUnprocessableEntity {
		return fmt.Errorf("rotate-master-key without backup & force=false: status=%d err=%w body=%s (want 422)", c, err, b)
	}

	// 3. Atomic master.key rotation with confirm=true, force=true!
	c, b, _, err = ns1.doJSON(ctx, http.MethodPost, "/api/v1/keys/system/rotate-master-key", cookie, "", "", "", map[string]any{
		"confirm": true, "force": true,
	})
	if err != nil || c != http.StatusOK {
		return fmt.Errorf("POST /keys/system/rotate-master-key: status=%d err=%w body=%s", c, err, b)
	}
	var rot struct {
		Fingerprint      string `json:"fingerprint"`
		EncryptedSecrets int    `json:"encrypted_secrets"`
	}
	if err := json.Unmarshal(b, &rot); err != nil || rot.Fingerprint == "" || rot.Fingerprint == st.MasterFPBefore {
		return fmt.Errorf("rotate-master-key fingerprint did not change: before=%q body=%s", st.MasterFPBefore, b)
	}

	// Confirm GET /keys/system reports the new fingerprint.
	c, b, _, err = ns1.doJSON(ctx, http.MethodGet, "/api/v1/keys/system", cookie, "", "", "", nil)
	if err != nil || c != http.StatusOK || !strings.Contains(string(b), rot.Fingerprint) {
		return fmt.Errorf("GET /keys/system after rotate: status=%d err=%w body=%s", c, err, b)
	}

	st.MasterFPAfter = rot.Fingerprint
	st.Canaries = canaries.snapshot()
	if err := saveState(statePath, st); err != nil {
		return err
	}

	_, _ = fmt.Fprintf(out, "keys [6a/7 rotate-master-key]: atomic master.key rotated (%s -> %s, %d encrypted secrets re-encrypted)\n",
		st.MasterFPBefore, rot.Fingerprint, rot.EncryptedSecrets)
	return nil
}

// runVerifyRestart executes Scenario 6 part 2 AFTER `docker stop` + `docker start` on ns1 (same volume):
// verifies master_key.fingerprint, delv+unbound DNSSEC validation, rotated TSIG live DNS UPDATE,
// managed TLS certificate (tls/managed.key.enc) across HTTPS/DoH/DoT/DoQ, and exports audit/access logs!
func runVerifyRestart(ctx context.Context, ns1URL, ns2URL, ns1DNS, ns1DoT, ns1DoQ, caCertPath, statePath, logExportDir string, out io.Writer) error {
	st, err := loadState(statePath)
	if err != nil {
		return err
	}
	caPool, err := loadCAPool(caCertPath)
	if err != nil {
		return err
	}
	hc := newHTTPClient(caPool, 25*time.Second)
	ns1 := &restClient{base: ns1URL, http: hc}
	ns2 := &restClient{base: ns2URL, http: hc}

	// 1. Verify managed TLS certificate (tls/managed.key.enc) survived master.key rotation + restart
	// across ALL 4 TLS transports (HTTPS, DoH, DoT, DoQ)!
	if err := verifyTLSEndpointsFingerprint(ctx, tlsHotReloadTargets{
		httpsBaseURL: ns1URL,
		dohURL:       ns1URL + "/dns-query",
		dotAddr:      ns1DoT,
		doqAddr:      ns1DoQ,
		tlsHost:      "ns1",
		caPool:       caPool,
		bearerToken:  st.FullToken,
		queryName:    "www.alg13.keys.test.",
		wantIP:       "198.51.100.13",
	}, st.ManagedTLSFP); err != nil {
		return fmt.Errorf("post-restart managed TLS check across HTTPS/DoH/DoT/DoQ: %w", err)
	}

	// 2. Verify GET /keys/system still shows rotated master.key fingerprint!
	cookie, err := ns1.signIn(ctx, "admin", st.AdminPermPass)
	if err != nil {
		return fmt.Errorf("post-restart sign-in: %w", err)
	}
	c, b, _, err := ns1.doJSON(ctx, http.MethodGet, "/api/v1/keys/system", cookie, "", "", "", nil)
	if err != nil || c != http.StatusOK || !strings.Contains(string(b), st.MasterFPAfter) {
		return fmt.Errorf("post-restart GET /keys/system: status=%d err=%w body=%s (want fp %s)", c, err, b, st.MasterFPAfter)
	}

	// 3. Verify ALL 6 DNSSEC zones still validate with BIND delv + NLnet Labs Unbound on restarted ns1!
	if err := validateDNSSECAnchors(ctx, []string{ns1DNS}, st.Anchors, st.WantWWW, out); err != nil {
		return fmt.Errorf("post-restart DNSSEC validation: %w", err)
	}

	// 4. Verify rotated TSIG key still authenticates live RFC 2136 DNS UPDATE with NEW secret and rejects OLD secret!
	oldRaw, err := base64.StdEncoding.DecodeString(st.TSIGOldSecretB64)
	if err != nil {
		return err
	}
	newRaw, err := base64.StdEncoding.DecodeString(st.TSIGNewSecretB64)
	if err != nil {
		return err
	}
	updOld, err := buildSignedDNSUpdate(0x5001, st.TSIGZone+".", []updateOp{
		{Name: "dyn." + st.TSIGZone + ".", Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Text: `"post-restart-old"`},
	}, tsigOpts{KeyName: st.TSIGKeyName, Algorithm: dns.TSIGHMACSHA256, Secret: oldRaw, SignTime: time.Now().UTC()})
	if err != nil {
		return err
	}
	if rep, err := exchangeDNS(ctx, "tcp", ns1DNS, updOld); err != nil || rep.Header.RCode != dns.RCodeNotAuth {
		return fmt.Errorf("post-restart TSIG old secret: rcode=%s err=%w (want NOTAUTH)", rep.Header.RCode, err)
	}
	updNew, err := buildSignedDNSUpdate(0x5002, st.TSIGZone+".", []updateOp{
		{Name: "dyn." + st.TSIGZone + ".", Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Text: `"post-restart-ok"`},
	}, tsigOpts{KeyName: st.TSIGKeyName, Algorithm: dns.TSIGHMACSHA256, Secret: newRaw, SignTime: time.Now().UTC()})
	if err != nil {
		return err
	}
	if rep, err := exchangeDNS(ctx, "tcp", ns1DNS, updNew); err != nil || rep.Header.RCode != dns.RCodeNoError {
		return fmt.Errorf("post-restart TSIG new secret: rcode=%s err=%w (want NOERROR)", rep.Header.RCode, err)
	}
	if err := waitDNSRecord(ctx, ns1DNS, "dyn."+st.TSIGZone+".", dns.TypeTXT, `"post-restart-ok"`, false); err != nil {
		return err
	}

	// 5. Export audit_log & access_log from ns1 and ns2 for Scenario 7 leak scanning,
	// and verify mandatory security audit trail entries exist!
	if err := exportAuditAndAccessLogs(ctx, ns1, cookie, logExportDir, "ns1"); err != nil {
		return err
	}
	ns2Cookie, err := ns2.signIn(ctx, "admin", st.AdminPermPass)
	if err != nil {
		return fmt.Errorf("ns2 sign-in for log export: %w", err)
	}
	if err := exportAuditAndAccessLogs(ctx, ns2, ns2Cookie, logExportDir, "ns2"); err != nil {
		return err
	}

	auditRaw, err := os.ReadFile(filepath.Join(logExportDir, "ns1-audit.json")) //nolint:gosec // G304: explicit export path
	if err != nil {
		return err
	}
	auditText := string(auditRaw)
	for _, wantAction := range []string{
		"session.reauthenticate",
		"dnssec.import",
		"dnssec.export",
		"tsig_key.import",
		"tsig_key.update",
		"tsig_key.rotate",
		"tsig_key.export",
		"tls.install",
		"tls.generate_csr",
		"tls.export",
		"system.generate_secret",
		"system.rotate_master_key",
	} {
		if !strings.Contains(auditText, wantAction) {
			return fmt.Errorf("ns1 audit_log missing expected security action %q", wantAction)
		}
	}

	_, _ = fmt.Fprintln(out, "keys [6b/7 post-restart]: ns1 intact after docker stop/start (new master.key fp, 6 DNSSEC zones delv+unbound valid, rotated TSIG live, managed TLS fp across HTTPS/DoH/DoT/DoQ, full audit trail verified)")
	return nil
}

func validateTSIGBindConfStanza(conf, fqdn, algorithm, secret string) error {
	wantKey := fmt.Sprintf("key %q {", strings.ToLower(strings.TrimSuffix(fqdn, "."))+".")
	wantAlg := fmt.Sprintf("algorithm %s;", algorithm)
	wantSec := fmt.Sprintf("secret %q;", secret)
	if !strings.Contains(conf, wantKey) || !strings.Contains(conf, wantAlg) || !strings.Contains(conf, wantSec) || !strings.Contains(conf, "};") {
		return fmt.Errorf("export TSIG bind_conf malformed stanza: got %q (want %q, %q, %q, \"};\")", conf, wantKey, wantAlg, wantSec)
	}
	return nil
}

func exportAuditAndAccessLogs(ctx context.Context, rest *restClient, cookie, dir, label string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, ep := range []struct {
		basePath, file string
	}{
		{"/api/v1/audit?limit=1000", label + "-audit.json"},
		{"/api/v1/access-log?limit=1000", label + "-access.json"},
	} {
		var allItems []json.RawMessage
		cursor := ""
		for pageNum := range 100 {
			reqPath := ep.basePath
			if cursor != "" {
				reqPath += "&cursor=" + url.QueryEscape(cursor)
			}
			c, b, _, err := rest.doJSON(ctx, http.MethodGet, reqPath, cookie, "", "", "", nil)
			if err != nil || c != http.StatusOK {
				return fmt.Errorf("export %s %s (page %d): status=%d err=%w body=%s", label, reqPath, pageNum+1, c, err, b)
			}
			var page struct {
				Items      []json.RawMessage `json:"items"`
				NextCursor *string           `json:"next_cursor"`
			}
			if err := json.Unmarshal(b, &page); err != nil {
				return fmt.Errorf("parse %s %s page %d: %w", label, reqPath, pageNum+1, err)
			}
			allItems = append(allItems, page.Items...)
			if page.NextCursor == nil || *page.NextCursor == "" {
				break
			}
			if *page.NextCursor == cursor {
				return fmt.Errorf("export %s %s stuck pagination cursor %q", label, ep.basePath, cursor)
			}
			cursor = *page.NextCursor
		}
		if allItems == nil {
			allItems = []json.RawMessage{}
		}
		combined, err := json.Marshal(struct {
			Items []json.RawMessage `json:"items"`
		}{Items: allItems})
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, ep.file), combined, 0o600); err != nil {
			return err
		}
	}
	return nil
}
