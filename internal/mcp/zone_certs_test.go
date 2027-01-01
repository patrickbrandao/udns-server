package mcp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/cert"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/metrics"
	"github.com/patrickbrandao/udns-server/internal/store"
)

type mcpMockACME struct {
	server   *httptest.Server
	caKey    *ecdsa.PrivateKey
	caCert   *x509.Certificate
	mu       sync.Mutex
	orderSeq int
	orders   map[string]struct {
		domains []string
		certPEM []byte
	}
	revoked  int
	keyRolls int
}

func newMCPMockACME(t *testing.T) *mcpMockACME {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "MCP Test ACME CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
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
	m := &mcpMockACME{
		caKey:  caKey,
		caCert: caCert,
		orders: make(map[string]struct {
			domains []string
			certPEM []byte
		}),
	}
	var baseURL string
	mux := http.NewServeMux()
	writeJSONResp := func(w http.ResponseWriter, v any) {
		b, err := json.Marshal(v)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(b)
	}
	mux.HandleFunc("/directory", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		writeJSONResp(w, map[string]any{
			"newNonce":   baseURL + "/new-nonce",
			"newAccount": baseURL + "/new-acct",
			"newOrder":   baseURL + "/new-order",
			"revokeCert": baseURL + "/revoke-cert",
			"keyChange":  baseURL + "/key-change",
		})
	})
	mux.HandleFunc("/new-nonce", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Replay-Nonce", "mcp-nonce-1")
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/new-acct", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Replay-Nonce", "mcp-nonce-2")
		w.Header().Set("Location", baseURL+"/acct/1")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		writeJSONResp(w, map[string]any{"status": "valid"})
	})
	mux.HandleFunc("/new-order", func(w http.ResponseWriter, r *http.Request) {
		var env struct {
			Payload string `json:"payload"`
		}
		_ = json.NewDecoder(r.Body).Decode(&env)
		raw, _ := base64.RawURLEncoding.DecodeString(env.Payload)
		var req struct {
			Identifiers []struct {
				Value string `json:"value"`
			} `json:"identifiers"`
		}
		_ = json.Unmarshal(raw, &req)
		domains := make([]string, 0, len(req.Identifiers))
		authz := make([]string, 0, len(req.Identifiers))
		m.mu.Lock()
		m.orderSeq++
		oid := "ord-" + big.NewInt(int64(m.orderSeq)).String()
		for i, id := range req.Identifiers {
			domains = append(domains, id.Value)
			authz = append(authz, baseURL+"/authz/"+oid+"-"+big.NewInt(int64(i)).String())
		}
		m.orders[oid] = struct {
			domains []string
			certPEM []byte
		}{domains: domains}
		m.mu.Unlock()
		w.Header().Set("Replay-Nonce", "mcp-nonce-3")
		w.Header().Set("Location", baseURL+"/order/"+oid)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		writeJSONResp(w, map[string]any{
			"status":         "pending",
			"authorizations": authz,
			"finalize":       baseURL + "/finalize/" + oid,
		})
	})
	mux.HandleFunc("/authz/", func(w http.ResponseWriter, r *http.Request) {
		aid := strings.TrimPrefix(r.URL.Path, "/authz/")
		w.Header().Set("Replay-Nonce", "mcp-nonce-4")
		w.Header().Set("Content-Type", "application/json")
		writeJSONResp(w, map[string]any{
			"status":     "valid",
			"identifier": map[string]any{"type": "dns", "value": "example.com"},
			"challenges": []map[string]any{
				{"type": "dns-01", "url": baseURL + "/chal/" + aid, "token": "tok-" + aid, "status": "valid"},
			},
		})
	})
	mux.HandleFunc("/chal/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Replay-Nonce", "mcp-nonce-5")
		w.Header().Set("Content-Type", "application/json")
		writeJSONResp(w, map[string]any{"status": "valid"})
	})
	mux.HandleFunc("/order/", func(w http.ResponseWriter, r *http.Request) {
		oid := strings.TrimPrefix(r.URL.Path, "/order/")
		m.mu.Lock()
		ord := m.orders[oid]
		m.mu.Unlock()
		w.Header().Set("Replay-Nonce", "mcp-nonce-6")
		w.Header().Set("Content-Type", "application/json")
		if len(ord.certPEM) == 0 {
			writeJSONResp(w, map[string]any{
				"status":   "ready",
				"finalize": baseURL + "/finalize/" + oid,
			})
			return
		}
		writeJSONResp(w, map[string]any{
			"status":      "valid",
			"certificate": baseURL + "/cert/" + oid,
		})
	})
	mux.HandleFunc("/finalize/", func(w http.ResponseWriter, r *http.Request) {
		oid := strings.TrimPrefix(r.URL.Path, "/finalize/")
		var env struct {
			Payload string `json:"payload"`
		}
		_ = json.NewDecoder(r.Body).Decode(&env)
		raw, _ := base64.RawURLEncoding.DecodeString(env.Payload)
		var req struct {
			CSR string `json:"csr"`
		}
		_ = json.Unmarshal(raw, &req)
		csrDER, _ := base64.RawURLEncoding.DecodeString(req.CSR)
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		ord := m.orders[oid]
		serial := big.NewInt(int64(200 + m.orderSeq))
		m.mu.Unlock()
		now := time.Now().UTC()
		leafTmpl := &x509.Certificate{
			SerialNumber: serial,
			Subject:      pkix.Name{CommonName: ord.domains[0]},
			DNSNames:     ord.domains,
			NotBefore:    now.Add(-time.Minute),
			NotAfter:     now.Add(90 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, m.caCert, csr.PublicKey, m.caKey)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		var chain strings.Builder
		chain.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}))
		chain.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: m.caCert.Raw}))
		m.mu.Lock()
		ord.certPEM = []byte(chain.String())
		m.orders[oid] = ord
		m.mu.Unlock()
		w.Header().Set("Replay-Nonce", "mcp-nonce-7")
		w.Header().Set("Content-Type", "application/json")
		writeJSONResp(w, map[string]any{
			"status":      "valid",
			"certificate": baseURL + "/cert/" + oid,
		})
	})
	mux.HandleFunc("/cert/", func(w http.ResponseWriter, r *http.Request) {
		oid := strings.TrimPrefix(r.URL.Path, "/cert/")
		m.mu.Lock()
		ord := m.orders[oid]
		m.mu.Unlock()
		w.Header().Set("Replay-Nonce", "mcp-nonce-8")
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = w.Write(ord.certPEM)
	})
	mux.HandleFunc("/revoke-cert", func(w http.ResponseWriter, _ *http.Request) {
		m.mu.Lock()
		m.revoked++
		m.mu.Unlock()
		w.Header().Set("Replay-Nonce", "mcp-nonce-9")
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/key-change", func(w http.ResponseWriter, _ *http.Request) {
		m.mu.Lock()
		m.keyRolls++
		m.mu.Unlock()
		w.Header().Set("Replay-Nonce", "mcp-nonce-10")
		w.WriteHeader(http.StatusOK)
	})
	m.server = httptest.NewTLSServer(mux)
	baseURL = m.server.URL
	t.Cleanup(m.server.Close)
	return m
}

func attachMCPZoneCertCoordinator(t *testing.T, x *tester) (*mcpMockACME, *metrics.ZoneCertMetrics) {
	t.Helper()
	ca := newMCPMockACME(t)
	zm := metrics.NewZoneCertMetrics()
	autoRot := true
	ariOff := false
	cfgFn := func() config.ZoneCertificatesConfig {
		return config.ZoneCertificatesConfig{
			Enabled:                true,
			DefaultEnabled:         false,
			DefaultProfile:         "letsencrypt",
			DefaultIncludeApex:     true,
			DefaultIncludeWildcard: true,
			DefaultKeyAlgorithm:    "ecdsa-p384",
			RenewBeforeFraction:    0.333,
			MaxSANsPerCert:         25,
			MaxCertsPerZone:        50,
			RequireQuorum:          false,
			DelegationCheck:        config.DelegationCheckConfig{Mode: config.DelegationCheckDisabled},
			Profiles: map[string]config.ZoneCertProfileConfig{
				"letsencrypt": {
					Directory:            ca.server.URL + "/directory",
					Email:                "ops@example.com",
					AcceptTerms:          true,
					ChallengeType:        config.ACMEChallengeDNS01,
					CAAIdentities:        []string{"acme.example.com"},
					AccountKeyAlgorithm:  "ecdsa-p384",
					AutoRotateOnCAReject: &autoRot,
					ARIEnabled:           &ariOff,
				},
			},
		}
	}
	svc, err := cert.NewZoneCertService(cert.ZoneCertServiceConfig{
		Store:                 x.store.Store,
		Config:                cfgFn,
		AllowRSA16384Generate: func() bool { return false },
		Now:                   x.now,
	})
	if err != nil {
		t.Fatal(err)
	}
	coord, err := cert.NewZoneCertCoordinator(cert.ZoneCertCoordinatorConfig{
		Store:             x.store.Store,
		Service:           svc,
		Config:            cfgFn,
		Now:               x.now,
		PollInterval:      5 * time.Millisecond,
		TXTPropagateWait:  5 * time.Millisecond,
		TXTPropagateTries: 1,
		NewACMEClient: func(_ string, p config.ZoneCertProfileConfig) (*cert.ZoneACMEClient, error) {
			return cert.NewZoneACMEClient(cert.ZoneACMEClientConfig{
				DirectoryURL:         p.Directory,
				HTTPClient:           ca.server.Client(),
				AllowPrivateARIHosts: true,
				Now:                  x.now,
			})
		},
		OnIssuance: func(profile, result string) { zm.RecordIssuance(profile, result) },
	})
	if err != nil {
		t.Fatal(err)
	}
	x.ZoneCerts = coord
	x.ZoneCertService = svc
	x.ZoneCertMetrics = zm
	x.ZoneCertConfig = cfgFn
	return ca, zm
}

func makeMCPTestCertPair(t *testing.T, sans []string) (string, string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(77),
		Subject:      pkix.Name{CommonName: sans[0]},
		DNSNames:     sans,
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(400 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))
}

func TestF23MCPZoneCertificatesManagedKeysAndPolicy(t *testing.T) {
	x := newTester(t)
	ca, zm := attachMCPZoneCertCoordinator(t, x)
	x.addZone("example.com")

	adminTok, _, _ := x.createToken("admin", auth.NewToken{
		Name: "admin-f23",
		Scope: auth.Scope{
			Role:              auth.Administrator,
			AllZones:          true,
			AllRecordGroups:   true,
			ManageKeys:        true,
			ExportPrivateKeys: true,
		},
	})

	// 1. Verify catalog annotations (DestructiveHint on all 4 destructive F23 tools).
	tools := x.listTools(adminTok)
	destructiveWanted := map[string]bool{
		"revoke_zone_certificate":    false,
		"delete_zone_certificate":    false,
		"delete_managed_key":         false,
		"roll_zone_acme_account_key": false,
	}
	for _, td := range tools {
		if _, ok := destructiveWanted[td.Name]; ok {
			if !td.Annotations.DestructiveHint || td.Annotations.ReadOnlyHint {
				t.Fatalf("tool %s expected DestructiveHint=true, ReadOnlyHint=false; got %+v", td.Name, td.Annotations)
			}
			destructiveWanted[td.Name] = true
		}
	}
	for name, seen := range destructiveWanted {
		if !seen {
			t.Fatalf("destructive tool %s missing from tools/list", name)
		}
	}

	// 2. list_acme_profiles, configure_zone_certificate, renew_zone_certificate, download_zone_certificate_bundle.
	profRes := x.callTool(adminTok, "list_acme_profiles", map[string]any{})
	if profRes.isError || !strings.Contains(profRes.text, "ml-dsa-65") {
		t.Fatalf("list_acme_profiles: %s", profRes.text)
	}
	if res := x.callTool(adminTok, "configure_zone_certificate", map[string]any{
		"zone": "example.com", "enabled": true, "dns01_enabled": true,
	}); res.isError {
		t.Fatalf("configure_zone_certificate: %s", res.text)
	}
	if res := x.callTool(adminTok, "renew_zone_certificate", map[string]any{"zone": "example.com"}); res.isError {
		t.Fatalf("renew_zone_certificate: %s", res.text)
	}
	bundleRes := x.callTool(adminTok, "download_zone_certificate_bundle", map[string]any{"zone": "example.com"})
	if bundleRes.isError {
		t.Fatalf("download_zone_certificate_bundle: %s", bundleRes.text)
	}
	var bundle map[string]any
	if err := json.Unmarshal([]byte(bundleRes.text), &bundle); err != nil {
		t.Fatalf("decode bundle: %v", err)
	}
	privPEM, _ := bundle["private_key"].(string)
	if !strings.Contains(privPEM, "BEGIN PRIVATE KEY") {
		t.Fatalf("expected plaintext PKCS#8 private key in MCP bundle, got: %s", bundleRes.text)
	}
	if snap := zm.Snapshot(nil); len(snap.Downloads) == 0 {
		t.Fatalf("expected ZoneCertMetrics download recorded from MCP")
	}

	// 3. upload_zone_certificate, list_zone_certificate_history, get_zone_certificate_version (with include_private).
	manCert, manKey := makeMCPTestCertPair(t, []string{"example.com", "*.example.com"})
	if res := x.callTool(adminTok, "upload_zone_certificate", map[string]any{
		"zone": "example.com", "cert_pem": manCert, "private_key_pem": manKey,
	}); res.isError {
		t.Fatalf("upload_zone_certificate: %s", res.text)
	}
	histRes := x.callTool(adminTok, "list_zone_certificate_history", map[string]any{"zone": "example.com"})
	if histRes.isError || !strings.Contains(histRes.text, `"total_count":2`) {
		t.Fatalf("list_zone_certificate_history: %s", histRes.text)
	}
	v1Res := x.callTool(adminTok, "get_zone_certificate_version", map[string]any{
		"zone": "example.com", "version": 1, "include_private": true,
	})
	if v1Res.isError || !strings.Contains(v1Res.text, "BEGIN PRIVATE KEY") {
		t.Fatalf("get_zone_certificate_version include_private: %s", v1Res.text)
	}

	// 4. Re-enable ACME, renew, revoke_zone_certificate (reissue=true), roll_zone_acme_account_key.
	if res := x.callTool(adminTok, "configure_zone_certificate", map[string]any{"zone": "example.com", "enabled": true}); res.isError {
		t.Fatalf("re-enable ACME: %s", res.text)
	}
	if res := x.callTool(adminTok, "renew_zone_certificate", map[string]any{"zone": "example.com"}); res.isError {
		t.Fatalf("renew v3: %s", res.text)
	}
	if res := x.callTool(adminTok, "revoke_zone_certificate", map[string]any{
		"zone": "example.com", "reason": "keyCompromise", "reissue": true,
	}); res.isError || ca.revoked < 1 {
		t.Fatalf("revoke_zone_certificate: err=%v revoked=%d text=%s", res.isError, ca.revoked, res.text)
	}
	if res := x.callTool(adminTok, "roll_zone_acme_account_key", map[string]any{
		"profile": "letsencrypt", "algorithm": "ecdsa-p384",
	}); res.isError || ca.keyRolls < 1 {
		t.Fatalf("roll_zone_acme_account_key: err=%v keyRolls=%d text=%s", res.isError, ca.keyRolls, res.text)
	}

	// 5. Managed PQC keys: create_managed_key (ml-dsa-65), generate_managed_key_csr, rotate_managed_key,
	//    list_managed_key_versions, get_managed_key_private (seed/expanded), import_managed_key, delete_managed_key.
	if res := x.callTool(adminTok, "create_managed_key", map[string]any{
		"zone": "example.com", "key_id": "pqc-mcp", "algorithm": "ml-dsa-65", "usage": "tls",
	}); res.isError {
		t.Fatalf("create_managed_key: %s", res.text)
	}
	if res := x.callTool(adminTok, "generate_managed_key_csr", map[string]any{
		"zone": "example.com", "key_id": "pqc-mcp", "common_name": "pqc.example.com", "sans": []string{"pqc.example.com"},
	}); res.isError || !strings.Contains(res.text, "BEGIN CERTIFICATE REQUEST") {
		t.Fatalf("generate_managed_key_csr: %s", res.text)
	}
	if res := x.callTool(adminTok, "rotate_managed_key", map[string]any{
		"zone": "example.com", "key_id": "pqc-mcp", "reason": "scheduled",
	}); res.isError {
		t.Fatalf("rotate_managed_key: %s", res.text)
	}
	if res := x.callTool(adminTok, "list_managed_key_versions", map[string]any{
		"zone": "example.com", "key_id": "pqc-mcp",
	}); res.isError || !strings.Contains(res.text, `"total_count":2`) {
		t.Fatalf("list_managed_key_versions: %s", res.text)
	}
	pqcPriv := x.callTool(adminTok, "get_managed_key_private", map[string]any{
		"zone": "example.com", "key_id": "pqc-mcp", "version": "latest", "pqc_format": "expanded",
	})
	if pqcPriv.isError || !strings.Contains(pqcPriv.text, "BEGIN PRIVATE KEY") {
		t.Fatalf("get_managed_key_private: %s", pqcPriv.text)
	}
	if res := x.callTool(adminTok, "import_managed_key", map[string]any{
		"key_id": "global-imp", "private_key_pem": manKey, "usage": "tls",
	}); res.isError {
		t.Fatalf("import_managed_key global: %s", res.text)
	}
	if res := x.callTool(adminTok, "list_managed_keys", map[string]any{"scope": "all"}); res.isError || !strings.Contains(res.text, "global-imp") {
		t.Fatalf("list_managed_keys: %s", res.text)
	}
	if res := x.callTool(adminTok, "get_managed_key", map[string]any{"key_id": "global-imp"}); res.isError {
		t.Fatalf("get_managed_key global: %s", res.text)
	}
	if res := x.callTool(adminTok, "delete_managed_key", map[string]any{"key_id": "global-imp"}); res.isError {
		t.Fatalf("delete_managed_key global: %s", res.text)
	}

	// 6. Per-record self-service via granular rule token (mail.example.com) when dns01_enabled=true.
	x.putRecord("example.com", "mail", "A", "192.0.2.25")
	x.addAccount("mail-ed", false)
	x.setPermission("mail-ed", "example.com", auth.Editor)
	mailTok, _, _ := x.createToken("mail-ed", auth.NewToken{
		Name: "mail-rule-tok",
		Scope: auth.Scope{
			Role:  auth.Editor,
			Zones: []dns.Name{mustName("example.com")},
			Rules: []auth.Rule{{Pattern: "mail.example.com", Types: []dns.Type{dns.TypeA}}},
		},
	})
	mailTools := toolNames(x.listTools(mailTok))
	if !slices.Contains(mailTools, "create_record_certificate") || !slices.Contains(mailTools, "download_zone_certificate_bundle") {
		t.Fatalf("expected rule token on dns01_enabled zone to see record cert tools, got %v", mailTools)
	}
	if res := x.callTool(mailTok, "create_record_certificate", map[string]any{
		"zone": "example.com", "record_name": "mail.example.com", "mode": "acme", "enabled": true,
	}); res.isError {
		t.Fatalf("mail-ed create_record_certificate: %s", res.text)
	}
	if res := x.callTool(mailTok, "renew_zone_certificate", map[string]any{
		"zone": "example.com", "cert_id": "mail.example.com",
	}); res.isError {
		t.Fatalf("mail-ed renew record cert: %s", res.text)
	}
	if res := x.callTool(mailTok, "download_zone_certificate_bundle", map[string]any{
		"zone": "example.com", "cert_id": "mail.example.com",
	}); res.isError {
		t.Fatalf("mail-ed download record cert bundle: %s", res.text)
	}
	// Refused on default wildcard cert!
	if res := x.callTool(mailTok, "download_zone_certificate_bundle", map[string]any{
		"zone": "example.com", "cert_id": "default",
	}); !res.isError || res.errCode != "forbidden" {
		t.Fatalf("mail-ed must be forbidden on default cert: %+v", res)
	}
	if res := x.callTool(mailTok, "delete_zone_certificate", map[string]any{
		"zone": "example.com", "cert_id": "mail.example.com", "keep_history": false,
	}); res.isError {
		t.Fatalf("mail-ed delete_zone_certificate: %s", res.text)
	}

	// 7. mcp.zone_certificates_private_key = false hides private tools and refuses direct calls + include_private=true.
	x.Auth.SetKeyPolicy(auth.KeyPolicy{MCPZoneCertificatesPrivateKey: false})
	restrictedList := toolNames(x.listTools(adminTok))
	if slices.Contains(restrictedList, "download_zone_certificate_bundle") || slices.Contains(restrictedList, "get_managed_key_private") {
		t.Fatalf("mcp.zone_certificates_private_key=false must hide private tools, got %v", restrictedList)
	}
	if res := x.callTool(adminTok, "download_zone_certificate_bundle", map[string]any{"zone": "example.com"}); !res.isError || res.errCode != "forbidden" {
		t.Fatalf("expected forbidden on download_zone_certificate_bundle when disabled: %+v", res)
	}
	if res := x.callTool(adminTok, "get_managed_key_private", map[string]any{"zone": "example.com", "key_id": "pqc-mcp"}); !res.isError || res.errCode != "forbidden" {
		t.Fatalf("expected forbidden on get_managed_key_private when disabled: %+v", res)
	}
	if res := x.callTool(adminTok, "get_zone_certificate_version", map[string]any{"zone": "example.com", "version": 1, "include_private": true}); !res.isError || res.errCode != "forbidden" {
		t.Fatalf("expected forbidden on include_private=true when disabled: %+v", res)
	}

	// 8. create_zone with auto_certificate: true + apply_changes with auto_certificate: true.
	x.Auth.SetKeyPolicy(auth.DefaultKeyPolicy())
	if res := x.callTool(adminTok, "create_zone", map[string]any{
		"name":             "mcpauto.example",
		"nameservers":      []string{"ns1.example.net."},
		"contact":          "hostmaster.example.net.",
		"auto_certificate": true,
	}); res.isError {
		t.Fatalf("create_zone auto_certificate: %s", res.text)
	}
	autoCert := x.callTool(adminTok, "get_zone_certificate", map[string]any{"zone": "mcpauto.example"})
	if autoCert.isError || !strings.Contains(autoCert.text, `"enabled":true`) {
		t.Fatalf("expected auto_certificate enabled on mcpauto.example: %s", autoCert.text)
	}
	if res := x.callTool(adminTok, "apply_changes", map[string]any{
		"zone": "mcpauto.example",
		"changes": []map[string]any{{
			"op":               "put",
			"name":             "api",
			"type":             "A",
			"version":          nil,
			"records":          []string{"192.0.2.50"},
			"auto_certificate": true,
		}},
	}); res.isError {
		t.Fatalf("apply_changes auto_certificate: %s", res.text)
	}
	recList := x.callTool(adminTok, "list_zone_certificates", map[string]any{"zone": "mcpauto.example"})
	if recList.isError || !strings.Contains(recList.text, "api.mcpauto.example") {
		t.Fatalf("expected auto-linked record cert api.mcpauto.example: %s", recList.text)
	}

	// 9. Audit log origin="mcp" and zero private-key leakage in server logs.
	auditPage, err := x.store.ListAudit(t.Context(), store.AuditFilter{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	foundMCPCertAudit := false
	for _, entry := range auditPage.Items {
		if entry.Origin == string(store.SourceMCP) && strings.HasPrefix(entry.Action, "zone_cert.") {
			foundMCPCertAudit = true
			break
		}
	}
	if !foundMCPCertAudit {
		t.Fatalf("expected origin=mcp zone_cert.* audit entries, got %+v", auditPage.Items)
	}
	logText := x.log.String()
	for _, secret := range []string{privPEM, manKey} {
		lines := strings.Split(strings.TrimSpace(secret), "\n")
		if len(lines) >= 3 && strings.Contains(logText, lines[1]) {
			t.Fatalf("PRIVATE KEY MATERIAL LEAKED INTO MCP SERVER LOGS!")
		}
	}
}
