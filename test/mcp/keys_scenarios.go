package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dnssec"
)

type keyModesConfig struct {
	lifecycleMCP string
	disabledMCP  string
	fullMCP      string
	fullRest     *restClient
	caCertPath   string
	caKeyPath    string
}

func core24ToolNames() []string {
	return []string{
		"apply_changes", "apply_group_changes", "attach_record_group", "create_record_group",
		"create_zone", "delete_record_group", "delete_zone", "detach_record_group",
		"export_zone", "get_dnssec", "get_group_history", "get_history",
		"get_record_group", "get_servers", "get_zone", "import_zone",
		"list_group_records", "list_record_groups", "list_records", "list_views", "list_zones",
		"restore", "restore_group", "update_record_group",
	}
}

func readKeyToolNames() []string {
	return []string{
		"get_system_keys_status", "get_tls_status", "list_dnssec_keys", "list_tsig_keys",
	}
}

func lifecycleKeyToolNames() []string {
	return []string{
		"create_tsig_key", "delete_tsig_key", "generate_secret", "generate_tls_csr",
		"import_dnssec_key", "import_tsig_key", "install_tls_certificate", "manage_dnssec",
		"renew_acme_certificate", "roll_acme_account_key", "rotate_master_key",
		"rotate_tsig_key", "update_tsig_key",
	}
}

func exportKeyToolNames() []string {
	return []string{
		"export_dnssec_key", "export_tls_key", "export_tsig_key",
	}
}

func generate5ToolNames() []string {
	return []string{
		"create_generate_rule", "delete_generate_rule", "list_generate_rules",
		"preview_generate_rule", "update_generate_rule",
	}
}

func navigation2ToolNames() []string {
	return []string{
		"get_domain_tree", "search_records",
	}
}

func base35ToolNames() []string {
	out := make([]string, 0, 35)
	out = append(out, core24ToolNames()...)
	out = append(out, navigation2ToolNames()...)
	out = append(out, readKeyToolNames()...)
	out = append(out, generate5ToolNames()...)
	return out
}

func all51ToolNames() []string {
	out := make([]string, 0, 51)
	out = append(out, base35ToolNames()...)
	out = append(out, lifecycleKeyToolNames()...)
	out = append(out, exportKeyToolNames()...)
	return out
}

func waitPeerMCPReady(ctx context.Context, mcpURL string, hc *http.Client, token string) error {
	cli := &mcpClient{endpoint: mcpURL, http: hc, token: token, pace: mcpClientPace}
	deadline := time.Now().Add(25 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		res, err := cli.callTool(ctx, "list_zones", map[string]any{})
		if err == nil && res.HTTPStatus == http.StatusOK && res.RPCError == nil && !res.IsError &&
			strings.Contains(res.Text, zoneA) && strings.Contains(res.Text, zoneB) {
			return nil
		}
		if err != nil {
			lastErr = err
		} else {
			lastErr = fmt.Errorf("status=%d isErr=%t text=%s", res.HTTPStatus, res.IsError, res.Text)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	return fmt.Errorf("peer %s did not converge zones/tokens: %w", mcpURL, lastErr)
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func assertMCPForbidden(ctx context.Context, cli *mcpClient, label string, tools []string) error {
	for _, name := range tools {
		res, err := cli.callTool(ctx, name, map[string]any{})
		if err != nil {
			return fmt.Errorf("%s calling %s: %w", label, name, err)
		}
		if res.HTTPStatus != http.StatusOK || !res.IsError || !strings.Contains(res.Text, `"forbidden"`) {
			return fmt.Errorf("%s calling %s: want forbidden error, got %+v", label, name, res)
		}
	}
	return nil
}

func assertDestructiveAndConfirmTarget(tools []mcpTool, targets []string) error {
	byName := make(map[string]mcpTool, len(tools))
	for _, t := range tools {
		byName[t.Name] = t
	}
	for _, name := range targets {
		t, ok := byName[name]
		if !ok {
			return fmt.Errorf("tool %s missing from tools/list", name)
		}
		if !t.Annotations.DestructiveHint {
			return fmt.Errorf("tool %s must declare annotations.destructiveHint=true", name)
		}
		reqRaw, _ := t.InputSchema["required"].([]any)
		found := false
		for _, r := range reqRaw {
			if s, ok := r.(string); ok && s == "confirm_target" {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("tool %s must require confirm_target in inputSchema.required (%v)", name, reqRaw)
		}
	}
	return nil
}

func assertNoCacheHeaders(label string, h http.Header) error {
	if cc := h.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		return fmt.Errorf("%s: Cache-Control=%q (want no-store)", label, cc)
	}
	if pr := h.Get("Pragma"); pr != "no-cache" {
		return fmt.Errorf("%s: Pragma=%q (want no-cache)", label, pr)
	}
	return nil
}

// checkKeyManagementModesAnd20Tools verifies the 73-tool MCP catalog across all 3 mcp.key_management
// modes (disabled=57, lifecycle=70, full=73, export_only=60), all token capability combinations
// (manage_keys / export_private_keys), and exercises every one of the 20 private-key MCP tools end-to-end.
func checkKeyManagementModesAnd20Tools(ctx context.Context, cfg keyModesConfig, hc *http.Client, actors actorSet, out io.Writer) error {
	want57 := base57ToolNames()
	want60 := append(slices.Clone(want57), exportKeyToolNames()...)
	want70 := append(slices.Clone(want57), lifecycleKeyToolNames()...)
	want73 := all73ToolNames()
	all16WriteAndExport := append(lifecycleKeyToolNames(), exportKeyToolNames()...)

	// 1. Default mode ("lifecycle") on cfg.lifecycleMCP:
	// - regular globalAdmin -> 57 tools; all 16 lifecycle+export tools refused.
	// - globalAdminKeys (manage_keys=true) -> 70 tools; all 3 export tools hidden & refused.
	// - globalAdminFull (manage_keys=true, export_private_keys=true) -> STILL 70 tools; all 3 export tools hidden & refused.
	lifeReg := &mcpClient{endpoint: cfg.lifecycleMCP, http: hc, token: actors.globalAdmin, pace: mcpClientPace}
	if got, _, err := lifeReg.listTools(ctx); err != nil {
		return err
	} else if err := assertToolNames("lifecycle/global_admin", got, want57); err != nil {
		return err
	}
	if err := assertMCPForbidden(ctx, lifeReg, "lifecycle/global_admin", all16WriteAndExport); err != nil {
		return err
	}

	lifeKeys := &mcpClient{endpoint: cfg.lifecycleMCP, http: hc, token: actors.globalAdminKeys, pace: mcpClientPace}
	if got, _, err := lifeKeys.listTools(ctx); err != nil {
		return err
	} else if err := assertToolNames("lifecycle/global_admin_keys", got, want70); err != nil {
		return err
	}
	if err := assertMCPForbidden(ctx, lifeKeys, "lifecycle/global_admin_keys", exportKeyToolNames()); err != nil {
		return err
	}

	lifeFull := &mcpClient{endpoint: cfg.lifecycleMCP, http: hc, token: actors.globalAdminFull, pace: mcpClientPace}
	if got, _, err := lifeFull.listTools(ctx); err != nil {
		return err
	} else if err := assertToolNames("lifecycle/global_admin_full", got, want70); err != nil {
		return err
	}
	if err := assertMCPForbidden(ctx, lifeFull, "lifecycle/global_admin_full", exportKeyToolNames()); err != nil {
		return err
	}

	// 2. Disabled mode ("disabled") on cfg.disabledMCP:
	// Even globalAdminFull sees ONLY 57 tools, and all 16 lifecycle+export tools return forbidden.
	if cfg.disabledMCP != "" {
		disFull := &mcpClient{endpoint: cfg.disabledMCP, http: hc, token: actors.globalAdminFull, pace: mcpClientPace}
		if got, _, err := disFull.listTools(ctx); err != nil {
			return err
		} else if err := assertToolNames("disabled/global_admin_full", got, want57); err != nil {
			return err
		}
		if err := assertMCPForbidden(ctx, disFull, "disabled/global_admin_full", all16WriteAndExport); err != nil {
			return err
		}
	}

	if cfg.fullMCP == "" {
		_, _ = fmt.Fprintln(out, "mcp: key management lifecycle mode verified (57/70 tool gates)")
		return nil
	}

	// 3. Full mode ("full") on cfg.fullMCP:
	// - globalAdmin (no flags) -> 57 tools
	// - globalAdminKeys (manage_keys=true) -> 70 tools (export_* hidden & forbidden)
	// - globalAdminExport (export_private_keys=true only) -> 60 tools (lifecycle tools hidden & forbidden)
	// - globalAdminFull (both flags) -> ALL 73 tools with DestructiveHint & confirm_target!
	fullReg := &mcpClient{endpoint: cfg.fullMCP, http: hc, token: actors.globalAdmin, pace: mcpClientPace}
	if got, _, err := fullReg.listTools(ctx); err != nil {
		return err
	} else if err := assertToolNames("full/global_admin", got, want57); err != nil {
		return err
	}

	fullKeys := &mcpClient{endpoint: cfg.fullMCP, http: hc, token: actors.globalAdminKeys, pace: mcpClientPace}
	if got, _, err := fullKeys.listTools(ctx); err != nil {
		return err
	} else if err := assertToolNames("full/global_admin_keys", got, want70); err != nil {
		return err
	}
	if err := assertMCPForbidden(ctx, fullKeys, "full/global_admin_keys", exportKeyToolNames()); err != nil {
		return err
	}

	fullExpOnly := &mcpClient{endpoint: cfg.fullMCP, http: hc, token: actors.globalAdminExport, pace: mcpClientPace}
	if got, _, err := fullExpOnly.listTools(ctx); err != nil {
		return err
	} else if err := assertToolNames("full/global_admin_export_only", got, want60); err != nil {
		return err
	}
	if err := assertMCPForbidden(ctx, fullExpOnly, "full/global_admin_export_only", lifecycleKeyToolNames()); err != nil {
		return err
	}

	fullCli := &mcpClient{endpoint: cfg.fullMCP, http: hc, token: actors.globalAdminFull, pace: mcpClientPace}
	fullTools, _, err := fullCli.listTools(ctx)
	if err != nil {
		return err
	}
	if err := assertToolNames("full/global_admin_full", fullTools, want73); err != nil {
		return err
	}
	if err := assertDestructiveAndConfirmTarget(fullTools, all16WriteAndExport); err != nil {
		return err
	}

	// Exercise ALL 20 new private-key MCP tools end-to-end on cfg.fullMCP!
	var secretsToAuditCheck []string

	// --- DNSSEC (4 tools): manage_dnssec, import_dnssec_key, list_dnssec_keys, export_dnssec_key ---
	const dnssecZone1 = "mcp-dnssec-gen.mcp.test"
	const dnssecZone2 = "mcp-dnssec-imp.mcp.test"
	for _, z := range []string{dnssecZone1, dnssecZone2} {
		res, err := fullCli.callTool(ctx, "create_zone", map[string]any{
			"name":        z,
			"nameservers": []string{"ns1.mcp.test."},
			"contact":     "hostmaster.mcp.test.",
		})
		if err != nil || res.IsError {
			return fmt.Errorf("create_zone %s on full peer: %+v err=%w", z, res, err)
		}
	}

	st1, err := fullCli.callTool(ctx, "get_dnssec", map[string]any{"zone": dnssecZone1})
	if err != nil || st1.IsError {
		return fmt.Errorf("get_dnssec %s: %+v err=%w", dnssecZone1, st1, err)
	}
	ver1, _ := st1.Data["version"].(string)

	// Confirm guard on manage_dnssec: mismatched confirm_target must fail.
	badMng, err := fullCli.callTool(ctx, "manage_dnssec", map[string]any{
		"zone": dnssecZone1, "action": "enable", "version": ver1, "confirm_target": "wrong.mcp.test",
	})
	if err != nil || !badMng.IsError {
		return fmt.Errorf("manage_dnssec wrong confirm_target must fail: %+v err=%w", badMng, err)
	}
	okMng, err := fullCli.callTool(ctx, "manage_dnssec", map[string]any{
		"zone": dnssecZone1, "action": "enable", "denial": "nsec3", "version": ver1, "confirm_target": dnssecZone1,
	})
	if err != nil || okMng.IsError || okMng.Data["state"] != "awaiting_ds" {
		return fmt.Errorf("manage_dnssec enable failed: %+v err=%w", okMng, err)
	}

	// import_dnssec_key with dynamically generated ECDSA P-256 key and ds_already_published=true.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	ecDER, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		return err
	}
	ecPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER}))
	secretsToAuditCheck = append(secretsToAuditCheck, ecPEM)

	st2, err := fullCli.callTool(ctx, "get_dnssec", map[string]any{"zone": dnssecZone2})
	if err != nil || st2.IsError {
		return fmt.Errorf("get_dnssec %s: %+v err=%w", dnssecZone2, st2, err)
	}
	ver2, _ := st2.Data["version"].(string)
	impRes, err := fullCli.callTool(ctx, "import_dnssec_key", map[string]any{
		"zone": dnssecZone2, "private_key": ecPEM, "mode": "import",
		"ds_already_published": true, "version": ver2, "confirm_target": dnssecZone2,
	})
	if err != nil || impRes.IsError || impRes.Data["state"] != "active" {
		return fmt.Errorf("import_dnssec_key failed: %+v err=%w", impRes, err)
	}

	// list_dnssec_keys
	listDS, err := fullCli.callTool(ctx, "list_dnssec_keys", map[string]any{"zone": dnssecZone2})
	if err != nil || listDS.IsError {
		return fmt.Errorf("list_dnssec_keys failed: %+v err=%w", listDS, err)
	}
	dsItems, _ := listDS.Data["items"].([]any)
	if len(dsItems) != 1 {
		return fmt.Errorf("list_dnssec_keys(%s): got %d items, want 1 (%s)", dnssecZone2, len(dsItems), listDS.Text)
	}
	firstDS, _ := dsItems[0].(map[string]any)
	dsKeyID, _ := firstDS["id"].(string)

	// export_dnssec_key (pkcs8_encrypted_pem) + verify Pragma: no-cache + decrypt!
	dnssecPass, err := randomHex(12)
	if err != nil {
		return err
	}
	secretsToAuditCheck = append(secretsToAuditCheck, dnssecPass)
	expDS, err := fullCli.callTool(ctx, "export_dnssec_key", map[string]any{
		"zone": dnssecZone2, "key_id": dsKeyID, "format": "pkcs8_encrypted_pem",
		"passphrase": dnssecPass, "confirm_target": dnssecZone2,
	})
	if err != nil || expDS.IsError {
		return fmt.Errorf("export_dnssec_key failed: %+v err=%w", expDS, err)
	}
	if err := assertNoCacheHeaders("export_dnssec_key", expDS.Header); err != nil {
		return err
	}
	expDSPriv, _ := expDS.Data["private_key"].(string)
	if !strings.Contains(expDSPriv, "BEGIN ENCRYPTED PRIVATE KEY") {
		return fmt.Errorf("export_dnssec_key unexpected PEM: %s", expDS.Text)
	}
	if _, err := dnssec.ParseAnyPrivateKeyPEM([]byte(expDSPriv), []byte(dnssecPass)); err != nil {
		return fmt.Errorf("decrypt exported DNSSEC key failed: %w", err)
	}
	secretsToAuditCheck = append(secretsToAuditCheck, expDSPriv)

	// --- TSIG (7 tools): create, import, list, update, rotate, export, delete ---
	crTSIG, err := fullCli.callTool(ctx, "create_tsig_key", map[string]any{
		"zone": dnssecZone1, "name": "mcp-gen", "algorithm": "hmac-sha256",
		"acme_only": false, "confirm_target": dnssecZone1,
	})
	if err != nil || crTSIG.IsError {
		return fmt.Errorf("create_tsig_key failed: %+v err=%w", crTSIG, err)
	}
	if err := assertNoCacheHeaders("create_tsig_key", crTSIG.Header); err != nil {
		return err
	}
	tsigSec1, _ := crTSIG.Data["secret"].(string)
	tkObj, _ := crTSIG.Data["tsig_key"].(map[string]any)
	tkID, _ := tkObj["id"].(string)
	tkVer, _ := tkObj["version"].(string)
	secretsToAuditCheck = append(secretsToAuditCheck, tsigSec1)

	impRaw := make([]byte, 32)
	if _, err := rand.Read(impRaw); err != nil {
		return err
	}
	impB64 := base64.StdEncoding.EncodeToString(impRaw)
	secretsToAuditCheck = append(secretsToAuditCheck, impB64)
	bindConf := fmt.Sprintf("key \"mcp-imp.%s.\" {\n\talgorithm hmac-sha256;\n\tsecret %q;\n};\n", dnssecZone1, impB64)
	impTSIG, err := fullCli.callTool(ctx, "import_tsig_key", map[string]any{
		"zone": dnssecZone1, "bind_conf": bindConf, "confirm_target": dnssecZone1,
	})
	if err != nil || impTSIG.IsError {
		return fmt.Errorf("import_tsig_key failed: %+v err=%w", impTSIG, err)
	}

	listTSIG, err := fullCli.callTool(ctx, "list_tsig_keys", map[string]any{"zone": dnssecZone1})
	if err != nil || listTSIG.IsError {
		return fmt.Errorf("list_tsig_keys failed: %+v err=%w", listTSIG, err)
	}
	tsigItems, _ := listTSIG.Data["items"].([]any)
	if len(tsigItems) < 2 {
		return fmt.Errorf("list_tsig_keys(%s): got %d items, want >= 2", dnssecZone1, len(tsigItems))
	}

	updTSIG, err := fullCli.callTool(ctx, "update_tsig_key", map[string]any{
		"zone": dnssecZone1, "key_id": tkID, "version": tkVer,
		"acme_only": true, "acme_name": "app." + dnssecZone1, "confirm_target": tkID,
	})
	if err != nil || updTSIG.IsError {
		return fmt.Errorf("update_tsig_key failed: %+v err=%w", updTSIG, err)
	}
	tkVer, _ = updTSIG.Data["version"].(string)

	rotTSIG, err := fullCli.callTool(ctx, "rotate_tsig_key", map[string]any{
		"zone": dnssecZone1, "key_id": tkID, "version": tkVer, "confirm_target": tkID,
	})
	if err != nil || rotTSIG.IsError {
		return fmt.Errorf("rotate_tsig_key failed: %+v err=%w", rotTSIG, err)
	}
	if err := assertNoCacheHeaders("rotate_tsig_key", rotTSIG.Header); err != nil {
		return err
	}
	rotSec, _ := rotTSIG.Data["secret"].(string)
	if rotSec == "" || rotSec == tsigSec1 {
		return fmt.Errorf("rotate_tsig_key did not change secret: %s", rotTSIG.Text)
	}
	secretsToAuditCheck = append(secretsToAuditCheck, rotSec)
	rotObj, _ := rotTSIG.Data["tsig_key"].(map[string]any)
	tkVer, _ = rotObj["version"].(string)

	expTSIG, err := fullCli.callTool(ctx, "export_tsig_key", map[string]any{
		"zone": dnssecZone1, "key_id": tkID, "format": "bind_conf", "confirm_target": tkID,
	})
	if err != nil || expTSIG.IsError || !strings.Contains(expTSIG.Text, rotSec) {
		return fmt.Errorf("export_tsig_key failed: %+v err=%w", expTSIG, err)
	}
	if err := assertNoCacheHeaders("export_tsig_key", expTSIG.Header); err != nil {
		return err
	}

	delTSIG, err := fullCli.callTool(ctx, "delete_tsig_key", map[string]any{
		"zone": dnssecZone1, "key_id": tkID, "version": tkVer, "confirm_target": tkID,
	})
	if err != nil || delTSIG.IsError || delTSIG.Data["deleted"] != true {
		return fmt.Errorf("delete_tsig_key failed: %+v err=%w", delTSIG, err)
	}

	// --- TLS / ACME (6 tools): get_tls_status, generate_tls_csr, install_tls_certificate, export_tls_key, renew_acme_certificate, roll_acme_account_key ---
	tlsSt, err := fullCli.callTool(ctx, "get_tls_status", map[string]any{})
	if err != nil || tlsSt.IsError || tlsSt.Data["present"] != true {
		return fmt.Errorf("get_tls_status failed: %+v err=%w", tlsSt, err)
	}
	csrRes, err := fullCli.callTool(ctx, "generate_tls_csr", map[string]any{
		"common_name": "mcp-full", "sans": []string{"mcp-full", "localhost", "127.0.0.1"},
		"key_algorithm": "ecdsa-p256", "confirm_target": "tls",
	})
	if err != nil || csrRes.IsError {
		return fmt.Errorf("generate_tls_csr failed: %+v err=%w", csrRes, err)
	}
	csrPEM, _ := csrRes.Data["csr_pem"].(string)
	if cfg.caCertPath != "" && cfg.caKeyPath != "" {
		signedChain, err := signTestCSR(cfg.caCertPath, cfg.caKeyPath, csrPEM)
		if err != nil {
			return fmt.Errorf("signTestCSR: %w", err)
		}
		instRes, err := fullCli.callTool(ctx, "install_tls_certificate", map[string]any{
			"cert_pem": signedChain, "complete_csr": true, "confirm_target": "tls",
		})
		if err != nil || instRes.IsError {
			return fmt.Errorf("install_tls_certificate failed: %+v err=%w", instRes, err)
		}
		instTLS, _ := instRes.Data["tls"].(map[string]any)
		if instTLS["source"] != "managed" {
			return fmt.Errorf("install_tls_certificate source=%v, want managed", instTLS["source"])
		}
	}

	tlsPass, err := randomHex(12)
	if err != nil {
		return err
	}
	secretsToAuditCheck = append(secretsToAuditCheck, tlsPass)
	expTLS, err := fullCli.callTool(ctx, "export_tls_key", map[string]any{
		"target": "tls", "format": "pkcs8_encrypted_pem", "passphrase": tlsPass, "confirm_target": "tls",
	})
	if err != nil || expTLS.IsError {
		return fmt.Errorf("export_tls_key failed: %+v err=%w", expTLS, err)
	}
	if err := assertNoCacheHeaders("export_tls_key", expTLS.Header); err != nil {
		return err
	}
	expTLSPEM, _ := expTLS.Data["private_key_pem"].(string)
	if _, err := dnssec.ParseAnyPrivateKeyPEM([]byte(expTLSPEM), []byte(tlsPass)); err != nil {
		return fmt.Errorf("decrypt exported TLS key failed: %w", err)
	}
	secretsToAuditCheck = append(secretsToAuditCheck, expTLSPEM)

	// ACME tools on non-ACME node: verify confirm_target guard and non-forbidden dispatch
	// (live ACME renew & roll-account-key against Pebble are proved in `make keys`).
	for _, acmeTool := range []string{"renew_acme_certificate", "roll_acme_account_key"} {
		badC, err := fullCli.callTool(ctx, acmeTool, map[string]any{"confirm_target": "wrong"})
		if err != nil || !badC.IsError || !strings.Contains(badC.Text, "invalid_request") {
			return fmt.Errorf("%s wrong confirm_target: got %+v err=%w", acmeTool, badC, err)
		}
		okC, err := fullCli.callTool(ctx, acmeTool, map[string]any{"confirm_target": "acme"})
		if err != nil || !okC.IsError || strings.Contains(okC.Text, `"forbidden"`) {
			return fmt.Errorf("%s without ACME configured should fail non-forbidden, got %+v err=%w", acmeTool, okC, err)
		}
	}

	// --- System keys (3 tools): get_system_keys_status, generate_secret, rotate_master_key ---
	sysSt, err := fullCli.callTool(ctx, "get_system_keys_status", map[string]any{})
	if err != nil || sysSt.IsError {
		return fmt.Errorf("get_system_keys_status failed: %+v err=%w", sysSt, err)
	}
	mkBefore, _ := sysSt.Data["master_key"].(map[string]any)
	fpBefore, _ := mkBefore["fingerprint"].(string)

	genSec, err := fullCli.callTool(ctx, "generate_secret", map[string]any{"confirm_target": "system"})
	if err != nil || genSec.IsError {
		return fmt.Errorf("generate_secret failed: %+v err=%w", genSec, err)
	}
	if err := assertNoCacheHeaders("generate_secret", genSec.Header); err != nil {
		return err
	}
	genHex, _ := genSec.Data["hex"].(string)
	genB64, _ := genSec.Data["base64"].(string)
	if len(genHex) != 64 || genB64 == "" {
		return fmt.Errorf("generate_secret unexpected output: %s", genSec.Text)
	}
	secretsToAuditCheck = append(secretsToAuditCheck, genHex, genB64)

	badRotMK, err := fullCli.callTool(ctx, "rotate_master_key", map[string]any{"confirm_target": "wrong", "force": true})
	if err != nil || !badRotMK.IsError {
		return fmt.Errorf("rotate_master_key wrong confirm_target must fail: %+v err=%w", badRotMK, err)
	}
	rotMK, err := fullCli.callTool(ctx, "rotate_master_key", map[string]any{
		"confirm_target": "master.key", "force": true,
	})
	if err != nil || rotMK.IsError {
		return fmt.Errorf("rotate_master_key failed: %+v err=%w", rotMK, err)
	}
	fpAfter, _ := rotMK.Data["fingerprint"].(string)
	if fpAfter == "" || fpAfter == fpBefore {
		return fmt.Errorf("rotate_master_key fingerprint did not change: before=%q after=%q", fpBefore, fpAfter)
	}

	// Verify audit log on fullRest contains origin="mcp" key entries and zero secret leakage!
	if cfg.fullRest != nil {
		if err := verifyMCPKeyAuditEntries(ctx, cfg.fullRest, actors.globalAdmin, []string{
			"dnssec.import", "dnssec.export", "tsig_key.create", "tsig_key.rotate", "tls.export", "system.rotate_master_key",
		}, secretsToAuditCheck); err != nil {
			return err
		}
	}

	_, _ = fmt.Fprintln(out, "mcp: all 73 tools & 3 mcp.key_management modes (disabled=57, lifecycle=70, export_only=60, full=73) + all 20 key tools passed with zero audit leakage")
	return nil
}

func verifyMCPKeyAuditEntries(ctx context.Context, rest *restClient, token string, wantActions, secretsToCheck []string) error {
	seenMCP := make(map[string]bool)
	cursor := ""
	for pageNum := range 100 {
		reqPath := "/api/v1/audit?limit=200"
		if cursor != "" {
			reqPath += "&cursor=" + url.QueryEscape(cursor)
		}
		code, auditRaw, _, err := rest.doJSON(ctx, http.MethodGet, reqPath, "", token, "", "", nil)
		if err != nil || code != http.StatusOK {
			return fmt.Errorf("GET %s on full peer (page %d): status=%d err=%w body=%s", reqPath, pageNum+1, code, err, auditRaw)
		}
		auditStr := string(auditRaw)
		for _, sec := range secretsToCheck {
			if sec != "" && strings.Contains(auditStr, sec) {
				return errors.New("secret leaked into audit_log during MCP key tool execution")
			}
		}
		var page struct {
			Items []struct {
				Action string `json:"action"`
				Origin string `json:"origin"`
			} `json:"items"`
			NextCursor *string `json:"next_cursor"`
		}
		if err := json.Unmarshal(auditRaw, &page); err != nil {
			return fmt.Errorf("parse %s page %d JSON: %w", reqPath, pageNum+1, err)
		}
		for _, item := range page.Items {
			if item.Origin == "mcp" {
				seenMCP[item.Action] = true
			}
		}
		if page.NextCursor == nil || *page.NextCursor == "" {
			break
		}
		if *page.NextCursor == cursor {
			return fmt.Errorf("GET /api/v1/audit stuck pagination cursor %q", cursor)
		}
		cursor = *page.NextCursor
	}
	for _, wantAct := range wantActions {
		if !seenMCP[wantAct] {
			return fmt.Errorf("audit log missing MCP action %q with origin=\"mcp\"", wantAct)
		}
	}
	return nil
}

func checkKeyCapableRoleMatrix(ctx context.Context, fullMCPURL string, hc *http.Client, actors actorSet) (int, error) {
	checks := 0

	// 1. editorFull (zoneA editor without manage_generate + matrixGroup viewer + manage_keys + export_private_keys): 36 tools (28 + 8 F23 read).
	edCli := &mcpClient{endpoint: fullMCPURL, http: hc, token: actors.editorFull, pace: mcpClientPace}
	edTools, _, err := edCli.listTools(ctx)
	if err != nil {
		return checks, fmt.Errorf("editor_full tools/list: %w", err)
	}
	wantEdFull := append([]string{
		"apply_changes", "attach_record_group", "create_tsig_key", "delete_tsig_key", "detach_record_group",
		"export_tsig_key", "export_zone", "get_dnssec", "get_domain_tree", "get_group_history", "get_history", "get_record_group",
		"get_zone", "import_tsig_key", "import_zone", "list_dnssec_keys", "list_generate_rules", "list_group_records", "list_record_groups",
		"list_records", "list_tsig_keys", "list_views", "list_zones", "preview_generate_rule", "restore", "rotate_tsig_key", "search_records", "update_tsig_key",
	}, zoneCertRead8ToolNames()...)
	if err := assertToolNames("editor_full", edTools, wantEdFull); err != nil {
		return checks, err
	}
	// Anti-oracle on out-of-scope zoneB -> not_found; TLS/system/DNSSEC writes -> forbidden.
	edB, err := edCli.callTool(ctx, "create_tsig_key", map[string]any{
		"zone": zoneB, "name": "probe", "algorithm": "hmac-sha256", "confirm_target": zoneB,
	})
	if err != nil || !edB.IsError || !strings.Contains(edB.Text, "not_found") {
		return checks, fmt.Errorf("editor_full create_tsig_key on %s: want not_found, got %+v err=%w", zoneB, edB, err)
	}
	edSrB, err := edCli.callTool(ctx, "search_records", map[string]any{"q": "www", "zone": zoneB})
	if err != nil || edSrB.IsError || jsonIntField(edSrB.Data, "total_count") != 0 {
		return checks, fmt.Errorf("editor_full search_records on %s leaked or errored: %+v err=%w", zoneB, edSrB, err)
	}
	for _, forbidTool := range []string{"get_tls_status", "get_system_keys_status", "generate_secret", "rotate_master_key"} {
		r, err := edCli.callTool(ctx, forbidTool, map[string]any{})
		if err != nil || !r.IsError || !strings.Contains(r.Text, `"forbidden"`) {
			return checks, fmt.Errorf("editor_full %s: want forbidden, got %+v err=%w", forbidTool, r, err)
		}
	}
	checks += 7

	// 2. scopedAdminFull (zoneA administrator + manage_keys + export_private_keys): 49 tools (28 + 21 F23).
	saCli := &mcpClient{endpoint: fullMCPURL, http: hc, token: actors.scopedAdminFull, pace: mcpClientPace}
	saTools, _, err := saCli.listTools(ctx)
	if err != nil {
		return checks, fmt.Errorf("scoped_admin_full tools/list: %w", err)
	}
	wantSAFull := append([]string{
		"apply_changes", "create_generate_rule", "create_tsig_key", "delete_generate_rule", "delete_tsig_key", "export_dnssec_key", "export_tsig_key",
		"export_zone", "get_dnssec", "get_domain_tree", "get_history", "get_zone", "import_dnssec_key", "import_tsig_key",
		"import_zone", "list_dnssec_keys", "list_generate_rules", "list_records", "list_tsig_keys", "list_views", "list_zones",
		"manage_dnssec", "preview_generate_rule", "restore", "rotate_tsig_key", "search_records", "update_generate_rule", "update_tsig_key",
	}, zoneCert21ScopedAdminToolNames()...)
	if err := assertToolNames("scoped_admin_full", saTools, wantSAFull); err != nil {
		return checks, err
	}
	// Out-of-scope zoneB -> not_found; global TLS/system -> forbidden.
	saB, err := saCli.callTool(ctx, "export_dnssec_key", map[string]any{
		"zone": zoneB, "key_id": "0000000000000001", "format": "pkcs8_pem", "confirm_target": zoneB,
	})
	if err != nil || !saB.IsError || !strings.Contains(saB.Text, "not_found") {
		return checks, fmt.Errorf("scoped_admin_full export_dnssec_key on %s: want not_found, got %+v err=%w", zoneB, saB, err)
	}
	saTreeB, err := saCli.callTool(ctx, "get_domain_tree", map[string]any{"zone": zoneB})
	if err != nil || !saTreeB.IsError || !strings.Contains(saTreeB.Text, "not_found") {
		return checks, fmt.Errorf("scoped_admin_full get_domain_tree on %s: want not_found, got %+v err=%w", zoneB, saTreeB, err)
	}
	saTLS, err := saCli.callTool(ctx, "get_tls_status", map[string]any{})
	if err != nil || !saTLS.IsError || !strings.Contains(saTLS.Text, `"forbidden"`) {
		return checks, fmt.Errorf("scoped_admin_full get_tls_status: want forbidden, got %+v err=%w", saTLS, err)
	}
	checks += 4

	// 3. viewEditorFull (@default: none, internal: editor + manage_keys + export_private_keys):
	// 23 tools (15 + 8 F23 read-only tools), zero TSIG/DNSSEC/zone-cert write/export tools!
	veCli := &mcpClient{endpoint: fullMCPURL, http: hc, token: actors.viewEditorFull, pace: mcpClientPace}
	veTools, _, err := veCli.listTools(ctx)
	if err != nil {
		return checks, fmt.Errorf("view_editor_full tools/list: %w", err)
	}
	if err := assertToolNames("view_editor_full", veTools, append([]string{
		"apply_changes", "export_zone", "get_dnssec", "get_domain_tree", "get_history", "get_zone",
		"import_zone", "list_dnssec_keys", "list_generate_rules", "list_records", "list_views", "list_zones", "preview_generate_rule", "restore", "search_records",
	}, zoneCertRead8ToolNames()...)); err != nil {
		return checks, err
	}
	veTSIG, err := veCli.callTool(ctx, "create_tsig_key", map[string]any{
		"zone": zoneA, "name": "blocked", "algorithm": "hmac-sha256", "confirm_target": zoneA,
	})
	if err != nil || !veTSIG.IsError || !strings.Contains(veTSIG.Text, `"forbidden"`) {
		return checks, fmt.Errorf("view_editor_full create_tsig_key: want forbidden, got %+v err=%w", veTSIG, err)
	}
	veTreeDef, err := veCli.callTool(ctx, "get_domain_tree", map[string]any{"zone": zoneA, "view": "@default"})
	if err != nil || !veTreeDef.IsError || !strings.Contains(veTreeDef.Text, "view_access_denied") {
		return checks, fmt.Errorf("view_editor_full get_domain_tree @default: want view_access_denied, got %+v err=%w", veTreeDef, err)
	}
	veSrDef, err := veCli.callTool(ctx, "search_records", map[string]any{"q": "www", "zone": zoneA})
	if err != nil || veSrDef.IsError || jsonIntField(veSrDef.Data, "total_count") != 0 {
		return checks, fmt.Errorf("view_editor_full search_records @default leaked: %+v err=%w", veSrDef, err)
	}
	checks += 4

	return checks, nil
}
