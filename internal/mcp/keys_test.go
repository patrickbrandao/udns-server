package mcp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/api"
	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/cert"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/store"
)

type stubMCPTLSManager struct {
	*cert.Manager
	acmeStub bool
}

func (m *stubMCPTLSManager) RenewACME(ctx context.Context) error {
	if m.acmeStub {
		return nil
	}
	return m.Manager.RenewACME(ctx)
}

func (m *stubMCPTLSManager) RollACMEAccountKey(ctx context.Context) (string, error) {
	if m.acmeStub {
		return "mcpthumbprint0123456789", nil
	}
	return m.Manager.RollACMEAccountKey(ctx)
}

type stubMCPSystemKeys struct {
	backupKey    api.SystemBackupKeyInfo
	groupSecret  api.SystemGroupSecretInfo
	recentBackup api.SystemBackupRecency
}

func (s *stubMCPSystemKeys) BackupKeyInfo() api.SystemBackupKeyInfo     { return s.backupKey }
func (s *stubMCPSystemKeys) GroupSecretInfo() api.SystemGroupSecretInfo { return s.groupSecret }
func (s *stubMCPSystemKeys) RecentBackup(context.Context) api.SystemBackupRecency {
	return s.recentBackup
}

func signMCPCSR(t *testing.T, csrPEM string) string {
	t.Helper()
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		t.Fatalf("invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "MCP Test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               csr.Subject,
		DNSNames:              csr.DNSNames,
		IPAddresses:           csr.IPAddresses,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, csr.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})) +
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
}

func TestMCPKeyManagementModesAndAnnotations(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")

	regTok, _, _ := x.createToken("admin", auth.NewToken{
		Name:  "reg",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true},
	})
	mgrTok, _, _ := x.createToken("admin", auth.NewToken{
		Name:  "mgr",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true, ManageKeys: true},
	})
	fullTok, _, _ := x.createToken("admin", auth.NewToken{
		Name:  "full",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true, ManageKeys: true, ExportPrivateKeys: true},
	})

	lifecycleTools := []string{
		"manage_dnssec", "import_dnssec_key",
		"create_tsig_key", "import_tsig_key", "update_tsig_key", "rotate_tsig_key", "delete_tsig_key",
		"install_tls_certificate", "generate_tls_csr", "renew_acme_certificate", "roll_acme_account_key",
		"generate_secret", "rotate_master_key",
	}
	exportTools := []string{"export_dnssec_key", "export_tsig_key", "export_tls_key"}
	readKeyTools := []string{"list_dnssec_keys", "list_tsig_keys", "get_tls_status", "get_system_keys_status"}

	// 1. Default mode ("lifecycle"):
	// - regTok sees only readKeyTools + F23 zone-cert/managed-key tools (57 total), never F18 lifecycle or export.
	// - mgrTok sees lifecycleTools + readKeyTools + F23 (70 total), never export.
	// - fullTok STILL never sees exportTools under lifecycle mode (70 total) and export calls return forbidden!
	if got := toolNames(x.listTools(regTok)); len(got) != 57 {
		t.Fatalf("lifecycle regTok count = %d, want 57", len(got))
	}
	mgrListed := toolNames(x.listTools(mgrTok))
	if len(mgrListed) != 70 {
		t.Fatalf("lifecycle mgrTok count = %d, want 70", len(mgrListed))
	}
	for _, name := range lifecycleTools {
		if !slices.Contains(mgrListed, name) {
			t.Errorf("lifecycle mgrTok missing %s", name)
		}
	}
	for _, name := range exportTools {
		if slices.Contains(toolNames(x.listTools(fullTok)), name) {
			t.Errorf("lifecycle mode must NOT expose export tool %s", name)
		}
		res := x.callTool(fullTok, name, map[string]any{})
		if !res.isError || res.errCode != "forbidden" {
			t.Errorf("lifecycle mode %s: got isError=%v code=%q, want forbidden", name, res.isError, res.errCode)
		}
	}
	// Regular token without manage_keys is refused on all lifecycle tools.
	for _, name := range lifecycleTools {
		res := x.callTool(regTok, name, map[string]any{})
		if !res.isError || res.errCode != "forbidden" {
			t.Errorf("regTok calling %s: got isError=%v code=%q, want forbidden", name, res.isError, res.errCode)
		}
	}

	// 2. Disabled mode ("disabled"):
	// Even fullTok sees zero F18 lifecycle/export tools (57 total) and calling any lifecycle/export returns forbidden.
	x.KeyManagement = config.MCPKeyManagementDisabled
	disabledListed := toolNames(x.listTools(fullTok))
	if len(disabledListed) != 57 {
		t.Fatalf("disabled fullTok count = %d, want 57: %v", len(disabledListed), disabledListed)
	}
	for _, name := range append(slices.Clone(lifecycleTools), exportTools...) {
		res := x.callTool(fullTok, name, map[string]any{})
		if !res.isError || res.errCode != "forbidden" {
			t.Errorf("disabled mode %s: got isError=%v code=%q, want forbidden", name, res.isError, res.errCode)
		}
	}
	for _, name := range readKeyTools {
		if !slices.Contains(disabledListed, name) {
			t.Errorf("disabled mode missing read tool %s", name)
		}
	}

	// 3. Full mode ("full"):
	// - fullTok sees ALL 73 tools.
	// - mgrTok (without export_private_keys) STILL does NOT see exportTools (70 tools) and gets forbidden!
	// - Every lifecycle and export tool has DestructiveHint=true and requires confirm_target!
	x.KeyManagement = config.MCPKeyManagementFull
	fullTools := x.listTools(fullTok)
	if len(fullTools) != 73 {
		t.Fatalf("full mode fullTok count = %d, want 73", len(fullTools))
	}
	if got := len(x.listTools(mgrTok)); got != 70 {
		t.Fatalf("full mode mgrTok (no export_private_keys) count = %d, want 70", got)
	}
	destructiveSet := make(map[string]bool)
	for _, n := range append(slices.Clone(lifecycleTools), exportTools...) {
		destructiveSet[n] = true
	}
	for _, td := range fullTools {
		if !destructiveSet[td.Name] {
			continue
		}
		if !td.Annotations.DestructiveHint {
			t.Errorf("tool %s missing DestructiveHint=true", td.Name)
		}
		reqList, _ := td.InputSchema["required"].([]any)
		hasConfirm := false
		for _, r := range reqList {
			if r == "confirm_target" {
				hasConfirm = true
			}
		}
		if !hasConfirm {
			t.Errorf("tool %s missing required confirm_target in schema: %v", td.Name, td.InputSchema["required"])
		}
	}
}

func TestMCPAll20KeyToolsEndToEndAndZeroLeakage(t *testing.T) {
	x := newTester(t)
	x.KeyManagement = config.MCPKeyManagementFull
	tlsMgr, err := cert.NewManager(cert.ManagerConfig{DataDir: t.TempDir(), Sealer: x.store, Logger: x.Logger})
	if err != nil {
		t.Fatal(err)
	}
	stubTLS := &stubMCPTLSManager{Manager: tlsMgr, acmeStub: true}
	x.TLSManager = stubTLS
	lastBk := time.Now().UTC().Add(-time.Hour)
	sysStub := &stubMCPSystemKeys{
		backupKey:    api.SystemBackupKeyInfo{Configured: true, Source: "env", Fingerprint: "0123456789abcdef"},
		groupSecret:  api.SystemGroupSecretInfo{Configured: true, Source: "config", PeersCurrent: 2},
		recentBackup: api.SystemBackupRecency{Recent: true, LastBackupAt: &lastBk},
	}
	x.SystemKeys = sysStub
	var tsigCallbacks atomic.Int32
	x.OnTSIGChange = func(context.Context) { tsigCallbacks.Add(1) }

	x.addZone("example.com")
	x.addZone("migrate.example")
	x.addZone("other.example")

	fullTok, _, _ := x.createToken("admin", auth.NewToken{
		Name:  "full-admin",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true, ManageKeys: true, ExportPrivateKeys: true},
	})

	// --- DNSSEC tools (4): manage_dnssec, import_dnssec_key, list_dnssec_keys, export_dnssec_key ---
	// 1. manage_dnssec: wrong confirm_target rejected!
	st0 := x.callTool(fullTok, "get_dnssec", map[string]any{"zone": "example.com"})
	if st0.isError {
		t.Fatalf("get_dnssec: %s", st0.text)
	}
	ver0, _ := st0.data["version"].(string)
	badConfirm := x.callTool(fullTok, "manage_dnssec", map[string]any{
		"zone": "example.com", "action": "enable", "version": ver0, "confirm_target": "wrong.example",
	})
	if !badConfirm.isError || badConfirm.errCode != "invalid_request" {
		t.Fatalf("expected invalid_request for confirm_target mismatch: %s", badConfirm.text)
	}

	en := x.callTool(fullTok, "manage_dnssec", map[string]any{
		"zone": "example.com", "action": "enable", "denial": "nsec3", "version": ver0, "confirm_target": "example.com",
	})
	if en.isError || en.data["state"] != "awaiting_ds" {
		t.Fatalf("manage_dnssec enable failed: %s", en.text)
	}

	// 2. import_dnssec_key into migrate.example with ds_already_published=true.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	ecPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER}))
	stMig := x.callTool(fullTok, "get_dnssec", map[string]any{"zone": "migrate.example"})
	verMig, _ := stMig.data["version"].(string)
	impDNSSEC := x.callTool(fullTok, "import_dnssec_key", map[string]any{
		"zone": "migrate.example", "private_key": ecPEM, "mode": "import",
		"ds_already_published": true, "version": verMig, "confirm_target": "migrate.example",
	})
	if impDNSSEC.isError || impDNSSEC.data["state"] != "active" {
		t.Fatalf("import_dnssec_key failed: %s", impDNSSEC.text)
	}

	// 3. list_dnssec_keys lists keys across both zones (and filters by zone).
	listedDNSSEC := x.callTool(fullTok, "list_dnssec_keys", map[string]any{})
	if listedDNSSEC.isError {
		t.Fatalf("list_dnssec_keys failed: %s", listedDNSSEC.text)
	}
	dnssecItems, _ := listedDNSSEC.data["items"].([]any)
	if len(dnssecItems) != 2 {
		t.Fatalf("list_dnssec_keys items = %d, want 2: %s", len(dnssecItems), listedDNSSEC.text)
	}
	migList := x.callTool(fullTok, "list_dnssec_keys", map[string]any{"zone": "migrate.example"})
	migItems, _ := migList.data["items"].([]any)
	if len(migItems) != 1 {
		t.Fatalf("filtered list_dnssec_keys = %d, want 1", len(migItems))
	}
	migKeyID, _ := migItems[0].(map[string]any)["id"].(string)

	// 4. export_dnssec_key with passphrase + Pragma: no-cache.
	dnssecPass := strings.Repeat("d", 16)
	expDNSSECResp := x.doHTTP(httpOpts{
		token: fullTok,
		body: map[string]any{
			"jsonrpc": "2.0", "id": 42, "method": "tools/call",
			"params": map[string]any{
				"name": "export_dnssec_key",
				"arguments": map[string]any{
					"zone": "migrate.example", "key_id": migKeyID,
					"format": "pkcs8_encrypted_pem", "passphrase": dnssecPass,
					"confirm_target": "migrate.example",
				},
			},
		},
	})
	if expDNSSECResp.header.Get("Pragma") != "no-cache" {
		t.Errorf("export_dnssec_key missing Pragma: no-cache")
	}
	expDNSSEC := x.callTool(fullTok, "export_dnssec_key", map[string]any{
		"zone": "migrate.example", "key_id": migKeyID,
		"format": "pkcs8_encrypted_pem", "passphrase": dnssecPass,
		"confirm_target": "migrate.example",
	})
	if expDNSSEC.isError || !strings.Contains(fmt.Sprint(expDNSSEC.data["private_key"]), "BEGIN ENCRYPTED PRIVATE KEY") {
		t.Fatalf("export_dnssec_key failed: %s", expDNSSEC.text)
	}

	// --- TSIG tools (7): create, import, list, update, rotate, export, delete ---
	createdTSIG := x.callTool(fullTok, "create_tsig_key", map[string]any{
		"zone": "example.com", "name": "mcp-key", "algorithm": "hmac-sha256",
		"acme_only": false, "confirm_target": "example.com",
	})
	if createdTSIG.isError {
		t.Fatalf("create_tsig_key failed: %s", createdTSIG.text)
	}
	tsigSec1, _ := createdTSIG.data["secret"].(string)
	tk1, _ := createdTSIG.data["tsig_key"].(map[string]any)
	tk1ID, _ := tk1["id"].(string)
	tk1Ver, _ := tk1["version"].(string)

	rawImp := make([]byte, 32)
	for i := range rawImp {
		rawImp[i] = byte(50 + i)
	}
	impB64 := base64.StdEncoding.EncodeToString(rawImp)
	bindConf := fmt.Sprintf("key \"mcp-bind.example.com.\" {\n\talgorithm hmac-sha256;\n\tsecret %q;\n};\n", impB64)
	importedTSIG := x.callTool(fullTok, "import_tsig_key", map[string]any{
		"zone": "example.com", "bind_conf": bindConf, "confirm_target": "example.com",
	})
	if importedTSIG.isError {
		t.Fatalf("import_tsig_key failed: %s", importedTSIG.text)
	}

	listTSIG := x.callTool(fullTok, "list_tsig_keys", map[string]any{"zone": "example.com"})
	tsigItems, _ := listTSIG.data["items"].([]any)
	if listTSIG.isError || len(tsigItems) != 2 {
		t.Fatalf("list_tsig_keys failed: %s", listTSIG.text)
	}

	updTSIG := x.callTool(fullTok, "update_tsig_key", map[string]any{
		"zone": "example.com", "key_id": tk1ID, "version": tk1Ver,
		"acme_only": true, "acme_name": "app.example.com", "confirm_target": tk1ID,
	})
	if updTSIG.isError || updTSIG.data["allow_transfer_eligible"] != false {
		t.Fatalf("update_tsig_key failed: %s", updTSIG.text)
	}
	tk1Ver, _ = updTSIG.data["version"].(string)

	rotTSIG := x.callTool(fullTok, "rotate_tsig_key", map[string]any{
		"zone": "example.com", "key_id": tk1ID, "version": tk1Ver, "confirm_target": tk1ID,
	})
	if rotTSIG.isError {
		t.Fatalf("rotate_tsig_key failed: %s", rotTSIG.text)
	}
	rotSec, _ := rotTSIG.data["secret"].(string)
	if rotSec == "" || rotSec == tsigSec1 {
		t.Fatalf("rotate_tsig_key did not generate new secret")
	}
	tk1Ver, _ = rotTSIG.data["tsig_key"].(map[string]any)["version"].(string)

	expTSIG := x.callTool(fullTok, "export_tsig_key", map[string]any{
		"zone": "example.com", "key_id": tk1ID, "format": "bind_conf", "confirm_target": tk1ID,
	})
	if expTSIG.isError || !strings.Contains(fmt.Sprint(expTSIG.data["bind_conf"]), rotSec) {
		t.Fatalf("export_tsig_key failed: %s", expTSIG.text)
	}

	delTSIG := x.callTool(fullTok, "delete_tsig_key", map[string]any{
		"zone": "example.com", "key_id": tk1ID, "version": tk1Ver, "confirm_target": tk1ID,
	})
	if delTSIG.isError || delTSIG.data["deleted"] != true {
		t.Fatalf("delete_tsig_key failed: %s", delTSIG.text)
	}
	if tsigCallbacks.Load() < 5 {
		t.Errorf("expected OnTSIGChange called >= 5 times, got %d", tsigCallbacks.Load())
	}

	// --- TLS / ACME tools (6): get_tls_status, generate_tls_csr, install_tls_certificate, export_tls_key, renew_acme, roll_acme ---
	tls0 := x.callTool(fullTok, "get_tls_status", map[string]any{})
	if tls0.isError || tls0.data["present"] != false {
		t.Fatalf("get_tls_status failed: %s", tls0.text)
	}
	csrRes := x.callTool(fullTok, "generate_tls_csr", map[string]any{
		"common_name": "ns1.example.net", "sans": []string{"ns1.example.net"}, "key_algorithm": "ecdsa-p256",
		"confirm_target": "tls",
	})
	if csrRes.isError {
		t.Fatalf("generate_tls_csr failed: %s", csrRes.text)
	}
	signedChain := signMCPCSR(t, fmt.Sprint(csrRes.data["csr_pem"]))
	instRes := x.callTool(fullTok, "install_tls_certificate", map[string]any{
		"cert_pem": signedChain, "complete_csr": true, "confirm_target": "tls",
	})
	instTLS, _ := instRes.data["tls"].(map[string]any)
	if instRes.isError || instTLS["source"] != cert.SourceManaged {
		t.Fatalf("install_tls_certificate failed: %s", instRes.text)
	}
	tlsPass := strings.Repeat("t", 16)
	expTLS := x.callTool(fullTok, "export_tls_key", map[string]any{
		"target": "tls", "format": "pkcs8_encrypted_pem", "passphrase": tlsPass, "confirm_target": "tls",
	})
	if expTLS.isError {
		t.Fatalf("export_tls_key failed: %s", expTLS.text)
	}
	if _, err := dnssec.ParseAnyPrivateKeyPEM([]byte(fmt.Sprint(expTLS.data["private_key_pem"])), []byte(tlsPass)); err != nil {
		t.Fatalf("exported TLS key did not decrypt: %v", err)
	}
	if r := x.callTool(fullTok, "renew_acme_certificate", map[string]any{"confirm_target": "acme"}); r.isError {
		t.Fatalf("renew_acme_certificate failed: %s", r.text)
	}
	rollACME := x.callTool(fullTok, "roll_acme_account_key", map[string]any{"confirm_target": "acme"})
	if rollACME.isError || rollACME.data["account_key_thumbprint"] != "mcpthumbprint0123456789" {
		t.Fatalf("roll_acme_account_key failed: %s", rollACME.text)
	}

	// --- System tools (3): get_system_keys_status, generate_secret, rotate_master_key ---
	sys0 := x.callTool(fullTok, "get_system_keys_status", map[string]any{})
	if sys0.isError {
		t.Fatalf("get_system_keys_status failed: %s", sys0.text)
	}
	oldFP, _ := sys0.data["master_key"].(map[string]any)["fingerprint"].(string)

	genSec := x.callTool(fullTok, "generate_secret", map[string]any{"confirm_target": "system"})
	if genSec.isError {
		t.Fatalf("generate_secret failed: %s", genSec.text)
	}
	genHex, _ := genSec.data["hex"].(string)
	if _, err := hex.DecodeString(genHex); err != nil || len(genHex) != 64 {
		t.Fatalf("invalid generated hex secret: %s", genSec.text)
	}

	// Without recent backup & force=false -> invalid_request.
	sysStub.recentBackup = api.SystemBackupRecency{Recent: false}
	if r := x.callTool(fullTok, "rotate_master_key", map[string]any{"confirm_target": "master.key"}); !r.isError || r.errCode != "invalid_request" {
		t.Fatalf("expected invalid_request without recent backup: %s", r.text)
	}
	rotMK := x.callTool(fullTok, "rotate_master_key", map[string]any{
		"new_key": genHex, "force": true, "confirm_target": "master.key",
	})
	if rotMK.isError || rotMK.data["fingerprint"] == oldFP {
		t.Fatalf("rotate_master_key failed: %s", rotMK.text)
	}

	// Verify audit_log has origin="mcp" entries and zero secrets leaked in logs or audit_log!
	auditPage, err := x.store.ListAudit(t.Context(), store.AuditFilter{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	if len(auditPage.Items) < 10 {
		t.Fatalf("expected >= 10 MCP key audit entries, got %d", len(auditPage.Items))
	}
	var auditBuf strings.Builder
	for _, entry := range auditPage.Items {
		auditBuf.WriteString(entry.Action)
		auditBuf.WriteString(" ")
		auditBuf.WriteString(entry.Detail)
		auditBuf.WriteString("\n")
	}
	_ = x.Logger.Shutdown(t.Context())
	combined := x.log.String() + "\n" + auditBuf.String()
	for _, secret := range []string{ecPEM, dnssecPass, tsigSec1, impB64, rotSec, tlsPass, genHex, fmt.Sprint(genSec.data["base64"])} {
		if strings.Contains(combined, secret) {
			t.Errorf("secret leaked in MCP logs or audit_log!")
		}
	}
}

func TestMCPKeyToolsMultiTenantAndAntiOracle(t *testing.T) {
	x := newTester(t)
	x.KeyManagement = config.MCPKeyManagementFull
	x.addZone("alpha.example")
	x.addZone("beta.example")
	x.enableDNSSEC("alpha.example")
	x.enableDNSSEC("beta.example")

	x.addAccount("edalpha", false)
	x.setPermission("edalpha", "alpha.example", auth.Editor)
	edTok, _, _ := x.createToken("edalpha", auth.NewToken{
		Name:  "ed-full",
		Scope: auth.Scope{Role: auth.Editor, AllZones: true, ManageKeys: true, ExportPrivateKeys: true},
	})

	// Editor sees TSIG tools + list_dnssec_keys, NEVER DNSSEC write/export or TLS/system tools.
	edTools := toolNames(x.listTools(edTok))
	for _, want := range []string{"list_dnssec_keys", "list_tsig_keys", "create_tsig_key", "export_tsig_key"} {
		if !slices.Contains(edTools, want) {
			t.Errorf("editor missing expected tool %s", want)
		}
	}
	for _, forbid := range []string{"manage_dnssec", "import_dnssec_key", "export_dnssec_key", "get_tls_status", "get_system_keys_status", "rotate_master_key"} {
		if slices.Contains(edTools, forbid) {
			t.Errorf("editor unexpectedly saw %s", forbid)
		}
	}

	// Editor calling create_tsig_key on invisible beta.example receives 404 not_found (anti-oracle).
	res := x.callTool(edTok, "create_tsig_key", map[string]any{
		"zone": "beta.example", "name": "probe", "algorithm": "hmac-sha256", "confirm_target": "beta.example",
	})
	if !res.isError || res.errCode != "not_found" {
		t.Fatalf("editor on invisible zone: got isError=%v code=%q, want not_found", res.isError, res.errCode)
	}

	// Editor calling list_dnssec_keys sees ONLY alpha.example.
	list := x.callTool(edTok, "list_dnssec_keys", map[string]any{})
	items, _ := list.data["items"].([]any)
	firstItem, _ := items[0].(map[string]any)
	if len(items) != 1 || firstItem["zone"] != "alpha.example" {
		t.Fatalf("editor list_dnssec_keys leaked beta.example: %s", list.text)
	}

	// Editor calling get_tls_status or rotate_master_key receives forbidden.
	for _, tool := range []string{"get_tls_status", "get_system_keys_status"} {
		r := x.callTool(edTok, tool, map[string]any{})
		if !r.isError || r.errCode != "forbidden" {
			t.Errorf("editor calling %s: got %q, want forbidden", tool, r.errCode)
		}
	}

	// [B2] Probing invisible beta.example with invalid passphrase/format/version returns not_found BEFORE 422 invalid_request!
	if r := x.callTool(edTok, "export_dnssec_key", map[string]any{
		"zone": "beta.example", "key_id": "bad", "format": "pkcs8_encrypted_pem", "passphrase": "short", "confirm_target": "beta.example",
	}); !r.isError || r.errCode != "not_found" {
		t.Errorf("export_dnssec_key on invisible zone with short passphrase: got %q, want not_found", r.errCode)
	}
	if r := x.callTool(edTok, "rotate_tsig_key", map[string]any{
		"zone": "beta.example", "key_id": "bad", "version": "not-a-version", "confirm_target": "bad",
	}); !r.isError || r.errCode != "not_found" {
		t.Errorf("rotate_tsig_key on invisible zone with bad version: got %q, want not_found", r.errCode)
	}
	if r := x.callTool(edTok, "export_tsig_key", map[string]any{
		"zone": "beta.example", "key_id": "bad", "format": "invalid-fmt", "confirm_target": "bad",
	}); !r.isError || r.errCode != "not_found" {
		t.Errorf("export_tsig_key on invisible zone with bad format: got %q, want not_found", r.errCode)
	}

	// [A1] Account with views_mode="explicit", @default="none", internal="editor" MUST NOT see or call TSIG key tools.
	x.addView("alpha.example", "internal", 10, []string{"192.0.2.0/24"})
	x.addAccount("adm", true)
	admCaller := x.Auth.Operator()
	x.addAccount("view-ed", false)
	explicitTSIGCap := auth.ZoneCapabilities{ManageTSIG: true, ManageGroupsBinding: true}
	if _, err := x.Auth.SetZonePermission(t.Context(), admCaller, "view-ed", mustName("alpha.example."), auth.PermissionInput{
		Role:         auth.Editor,
		ViewsMode:    auth.ViewsModeExplicit,
		Views:        map[string]auth.Role{auth.DefaultViewKey: auth.None, "internal": auth.Editor},
		Capabilities: &explicitTSIGCap,
	}, store.Version{}); err != nil {
		t.Fatal(err)
	}
	veTok, _, _ := x.createToken("view-ed", auth.NewToken{
		Name:  "ve-full",
		Scope: auth.Scope{Role: auth.Editor, AllZones: true, ManageKeys: true, ExportPrivateKeys: true},
	})
	veTools := toolNames(x.listTools(veTok))
	for _, forbid := range []string{"list_tsig_keys", "create_tsig_key", "import_tsig_key", "update_tsig_key", "rotate_tsig_key", "delete_tsig_key", "export_tsig_key"} {
		if slices.Contains(veTools, forbid) {
			t.Errorf("explicit-view editor (@default=none) unexpectedly saw %s in tools/list", forbid)
		}
	}
	// Seed a TSIG key in alpha.example as edalpha so we confirm view-ed gets empty list and forbidden on direct calls.
	seeded := x.callTool(edTok, "create_tsig_key", map[string]any{
		"zone": "alpha.example", "name": "alpha-tsig", "algorithm": "hmac-sha256", "confirm_target": "alpha.example",
	})
	if seeded.isError {
		t.Fatalf("seed TSIG key failed: %s", seeded.text)
	}
	seededKey, _ := seeded.data["tsig_key"].(map[string]any)
	seededID, _ := seededKey["id"].(string)
	seededVer, _ := seededKey["version"].(string)

	veList := x.callTool(veTok, "list_tsig_keys", map[string]any{})
	veItems, _ := veList.data["items"].([]any)
	if veList.isError || len(veItems) != 0 {
		t.Fatalf("explicit-view editor (@default=none) saw TSIG keys in list_tsig_keys: %s", veList.text)
	}
	if r := x.callTool(veTok, "create_tsig_key", map[string]any{
		"zone": "alpha.example", "name": "blocked", "algorithm": "hmac-sha256", "confirm_target": "alpha.example",
	}); !r.isError || r.errCode != "forbidden" {
		t.Errorf("explicit-view editor create_tsig_key: got %q, want forbidden", r.errCode)
	}
	if r := x.callTool(veTok, "rotate_tsig_key", map[string]any{
		"zone": "alpha.example", "key_id": seededID, "version": seededVer, "confirm_target": seededID,
	}); !r.isError || r.errCode != "forbidden" {
		t.Errorf("explicit-view editor rotate_tsig_key: got %q, want forbidden", r.errCode)
	}
	if r := x.callTool(veTok, "export_tsig_key", map[string]any{
		"zone": "alpha.example", "key_id": seededID, "format": "base64", "confirm_target": seededID,
	}); !r.isError || r.errCode != "forbidden" {
		t.Errorf("explicit-view editor export_tsig_key: got %q, want forbidden", r.errCode)
	}

	// [A3] Fail-closed: rotate_master_key with SystemKeys == nil and force == false returns invalid_request.
	admTok, _, _ := x.createToken("adm", auth.NewToken{
		Name:  "adm-mk",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true, ManageKeys: true},
	})
	if r := x.callTool(admTok, "rotate_master_key", map[string]any{
		"confirm_target": "master.key",
	}); !r.isError || r.errCode != "invalid_request" {
		t.Errorf("rotate_master_key with nil SystemKeys and force=false: got %q, want invalid_request", r.errCode)
	}
}
