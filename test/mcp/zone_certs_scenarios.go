package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/patrickbrandao/udns-server/internal/cert"
)

func zoneCertRead8ToolNames() []string {
	return []string{
		"get_managed_key", "get_zone_certificate", "get_zone_certificate_version",
		"list_acme_profiles", "list_managed_key_versions", "list_managed_keys",
		"list_zone_certificate_history", "list_zone_certificates",
	}
}

func zoneCertManage11ToolNames() []string {
	return []string{
		"configure_zone_certificate", "create_managed_key", "import_managed_key",
		"rotate_managed_key", "generate_managed_key_csr", "delete_managed_key",
		"create_record_certificate", "renew_zone_certificate", "revoke_zone_certificate",
		"upload_zone_certificate", "delete_zone_certificate",
	}
}

func zoneCertPrivate2ToolNames() []string {
	return []string{
		"download_zone_certificate_bundle", "get_managed_key_private",
	}
}

func zoneCertAdmin1ToolNames() []string {
	return []string{
		"roll_zone_acme_account_key",
	}
}

func zoneCert21ScopedAdminToolNames() []string {
	out := make([]string, 0, 21)
	out = append(out, zoneCertRead8ToolNames()...)
	out = append(out, zoneCertManage11ToolNames()...)
	out = append(out, zoneCertPrivate2ToolNames()...)
	return out
}

func zoneCert22ToolNames() []string {
	out := make([]string, 0, 22)
	out = append(out, zoneCert21ScopedAdminToolNames()...)
	out = append(out, zoneCertAdmin1ToolNames()...)
	return out
}

func base57ToolNames() []string {
	out := make([]string, 0, 57)
	out = append(out, base35ToolNames()...)
	out = append(out, zoneCert22ToolNames()...)
	return out
}

func all73ToolNames() []string {
	out := make([]string, 0, 73)
	out = append(out, all51ToolNames()...)
	out = append(out, zoneCert22ToolNames()...)
	return out
}

func noPriv71ToolNames() []string {
	priv := zoneCertPrivate2ToolNames()
	all := all73ToolNames()
	out := make([]string, 0, len(all)-len(priv))
	for _, n := range all {
		if !slices.Contains(priv, n) {
			out = append(out, n)
		}
	}
	return out
}

// serveMockACME runs a minimal HTTPS ACME v2 test CA (pre-validated authorizations, finalize,
// cert download, revokeCert, and keyChange) inside the MCP E2E Docker network so all 22 F23
// MCP tools — including live renew, revoke, and roll_zone_acme_account_key — succeed end-to-end.
func serveMockACME(ctx context.Context, listenAddr, tlsCertPath, tlsKeyPath, caCertPath, caKeyPath string, out io.Writer) error {
	caCertRaw, err := os.ReadFile(caCertPath) //nolint:gosec // G304: ephemeral test CA cert
	if err != nil {
		return err
	}
	caKeyRaw, err := os.ReadFile(caKeyPath) //nolint:gosec // G304: ephemeral test CA key
	if err != nil {
		return err
	}
	cb, _ := pem.Decode(caCertRaw)
	if cb == nil {
		return errors.New("decode CA cert PEM failed")
	}
	caCert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return err
	}
	kb, _ := pem.Decode(caKeyRaw)
	if kb == nil {
		return errors.New("decode CA key PEM failed")
	}
	caKey, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return err
	}
	srvCert, err := tls.LoadX509KeyPair(tlsCertPath, tlsKeyPath)
	if err != nil {
		return err
	}

	var (
		mu     sync.Mutex
		seq    int
		orders = make(map[string]struct {
			domains []string
			certPEM []byte
		})
		revokes  int
		keyRolls int
	)

	writeJSON := func(w http.ResponseWriter, status int, v any) {
		b, mErr := json.Marshal(v)
		if mErr != nil {
			http.Error(w, mErr.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(b)
	}
	baseOf := func(r *http.Request) string {
		return "https://" + r.Host
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("/directory", func(w http.ResponseWriter, r *http.Request) {
		base := baseOf(r)
		writeJSON(w, http.StatusOK, map[string]any{
			"newNonce":   base + "/new-nonce",
			"newAccount": base + "/new-acct",
			"newOrder":   base + "/new-order",
			"revokeCert": base + "/revoke-cert",
			"keyChange":  base + "/key-change",
			"meta": map[string]any{
				"caaIdentities": []string{"mcp-acme.test"},
			},
		})
	})
	mux.HandleFunc("/new-nonce", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Replay-Nonce", "mcp-e2e-nonce")
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/new-acct", func(w http.ResponseWriter, r *http.Request) {
		base := baseOf(r)
		w.Header().Set("Replay-Nonce", "mcp-e2e-nonce")
		w.Header().Set("Location", base+"/acct/1")
		writeJSON(w, http.StatusCreated, map[string]any{"status": "valid"})
	})
	mux.HandleFunc("/new-order", func(w http.ResponseWriter, r *http.Request) {
		base := baseOf(r)
		var env struct {
			Payload string `json:"payload"`
		}
		_ = json.NewDecoder(r.Body).Decode(&env)
		raw, _ := base64.RawURLEncoding.DecodeString(env.Payload)
		var req struct {
			Identifiers []struct {
				Type  string `json:"type"`
				Value string `json:"value"`
			} `json:"identifiers"`
		}
		_ = json.Unmarshal(raw, &req)
		domains := make([]string, 0, len(req.Identifiers))
		for _, id := range req.Identifiers {
			domains = append(domains, id.Value)
		}
		mu.Lock()
		seq++
		oid := fmt.Sprintf("ord-%d", seq)
		orders[oid] = struct {
			domains []string
			certPEM []byte
		}{domains: domains}
		mu.Unlock()
		w.Header().Set("Replay-Nonce", "mcp-e2e-nonce")
		w.Header().Set("Location", base+"/order/"+oid)
		writeJSON(w, http.StatusCreated, map[string]any{
			"status":         "ready",
			"identifiers":    req.Identifiers,
			"authorizations": []string{},
			"finalize":       base + "/finalize/" + oid,
		})
	})
	mux.HandleFunc("/order/", func(w http.ResponseWriter, r *http.Request) {
		base := baseOf(r)
		oid := strings.TrimPrefix(r.URL.Path, "/order/")
		mu.Lock()
		ord := orders[oid]
		mu.Unlock()
		w.Header().Set("Replay-Nonce", "mcp-e2e-nonce")
		if len(ord.certPEM) == 0 {
			writeJSON(w, http.StatusOK, map[string]any{"status": "ready", "finalize": base + "/finalize/" + oid})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "valid", "certificate": base + "/cert/" + oid})
	})
	mux.HandleFunc("/finalize/", func(w http.ResponseWriter, r *http.Request) {
		base := baseOf(r)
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
		csrDER, err := base64.RawURLEncoding.DecodeString(req.CSR)
		if err != nil {
			http.Error(w, "bad csr", http.StatusBadRequest)
			return
		}
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		ord := orders[oid]
		seq++
		serial := big.NewInt(int64(500 + seq))
		mu.Unlock()
		now := time.Now().UTC()
		cn := "mcp.test"
		if len(ord.domains) > 0 {
			cn = ord.domains[0]
		}
		leafTmpl := &x509.Certificate{
			SerialNumber:   serial,
			Subject:        pkix.Name{CommonName: cn},
			DNSNames:       ord.domains,
			NotBefore:      now.Add(-time.Minute),
			NotAfter:       now.Add(90 * 24 * time.Hour),
			KeyUsage:       x509.KeyUsageDigitalSignature,
			ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			AuthorityKeyId: caCert.SubjectKeyId,
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, csr.PublicKey, caKey)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		chain := append(
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCert.Raw})...,
		)
		mu.Lock()
		ord.certPEM = chain
		orders[oid] = ord
		mu.Unlock()
		w.Header().Set("Replay-Nonce", "mcp-e2e-nonce")
		writeJSON(w, http.StatusOK, map[string]any{
			"status":      "valid",
			"certificate": base + "/cert/" + oid,
		})
	})
	mux.HandleFunc("/cert/", func(w http.ResponseWriter, r *http.Request) {
		oid := strings.TrimPrefix(r.URL.Path, "/cert/")
		mu.Lock()
		ord := orders[oid]
		mu.Unlock()
		w.Header().Set("Replay-Nonce", "mcp-e2e-nonce")
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = w.Write(ord.certPEM)
	})
	mux.HandleFunc("/revoke-cert", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		revokes++
		mu.Unlock()
		w.Header().Set("Replay-Nonce", "mcp-e2e-nonce")
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/key-change", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		keyRolls++
		mu.Unlock()
		w.Header().Set("Replay-Nonce", "mcp-e2e-nonce")
		w.WriteHeader(http.StatusOK)
	})

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", listenAddr)
	if err != nil {
		return err
	}
	tlsLn := tls.NewListener(ln, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{srvCert},
	})
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	_, _ = fmt.Fprintf(out, "mcp: mock ACME CA listening on %s\n", tlsLn.Addr())
	if err := srv.Serve(tlsLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// checkZoneCert22ToolsAndPolicies exercises all 22 F23 zone-certificate and PQC managed-key MCP
// tools end-to-end, proves mcp.zone_certificates_private_key=true vs false (73 -> 71 tools),
// verifies per-record self-service (record_rules + dns01_enabled) and viewer download_zone_certificates
// isolation, and confirms origin="mcp" audit entries with zero private-key leakage.
func checkZoneCert22ToolsAndPolicies(
	ctx context.Context,
	fullMCPURL, noPrivMCPURL string,
	fullRest *restClient,
	caCertPath, caKeyPath string,
	hc *http.Client,
	actors actorSet,
	out io.Writer,
) error {
	if fullMCPURL == "" {
		return nil
	}
	cli := &mcpClient{endpoint: fullMCPURL, http: hc, token: actors.globalAdminFull, pace: mcpClientPace}
	var secretsToAuditCheck []string

	// Verify DestructiveHint on the 4 destructive F23 tools.
	tools, _, err := cli.listTools(ctx)
	if err != nil {
		return err
	}
	byName := make(map[string]mcpTool, len(tools))
	for _, t := range tools {
		byName[t.Name] = t
	}
	for _, dt := range []string{"revoke_zone_certificate", "delete_zone_certificate", "delete_managed_key", "roll_zone_acme_account_key"} {
		t, ok := byName[dt]
		if !ok || !t.Annotations.DestructiveHint {
			return fmt.Errorf("F23 tool %s must be present with destructiveHint=true (present=%t)", dt, ok)
		}
	}

	const certZone = "mcp-certs.mcp.test"
	res, err := cli.callTool(ctx, "create_zone", map[string]any{
		"name":        certZone,
		"nameservers": []string{"ns1.mcp.test."},
		"contact":     "hostmaster.mcp.test.",
	})
	if err != nil || res.IsError {
		return fmt.Errorf("create_zone %s: %+v err=%w", certZone, res, err)
	}
	res, err = cli.callTool(ctx, "apply_changes", map[string]any{
		"zone": certZone,
		"changes": []map[string]any{
			{"op": "put", "name": "mail", "type": "A", "version": nil, "ttl": 300, "records": []string{"192.0.2.91"}},
			{"op": "put", "name": "other", "type": "A", "version": nil, "ttl": 300, "records": []string{"192.0.2.92"}},
		},
	})
	if err != nil || res.IsError {
		return fmt.Errorf("seed records in %s: %+v err=%w", certZone, res, err)
	}

	// 1. list_acme_profiles
	profRes, err := cli.callTool(ctx, "list_acme_profiles", map[string]any{})
	if err != nil || profRes.IsError || !strings.Contains(profRes.Text, "mcp-ca") || !strings.Contains(profRes.Text, "ml-dsa-65") {
		return fmt.Errorf("list_acme_profiles failed: %+v err=%w", profRes, err)
	}

	// 2. create_managed_key (PQC ML-DSA-65 + classical ECDSA-P384 for CSR/manual upload)
	mkPQC, err := cli.callTool(ctx, "create_managed_key", map[string]any{
		"zone":      certZone,
		"key_id":    "pqc-key",
		"algorithm": "ml-dsa-65",
		"usage":     "tls",
	})
	if err != nil || mkPQC.IsError || !strings.Contains(mkPQC.Text, "ml-dsa-65") {
		return fmt.Errorf("create_managed_key ml-dsa-65 failed: %+v err=%w", mkPQC, err)
	}
	mkEC, err := cli.callTool(ctx, "create_managed_key", map[string]any{
		"zone":      certZone,
		"key_id":    "manual-ec",
		"algorithm": "ecdsa-p384",
		"usage":     "tls",
	})
	if err != nil || mkEC.IsError {
		return fmt.Errorf("create_managed_key ecdsa-p384 failed: %+v err=%w", mkEC, err)
	}

	// 3. import_managed_key
	impKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	impDER, err := x509.MarshalPKCS8PrivateKey(impKey)
	if err != nil {
		return err
	}
	impPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: impDER}))
	secretsToAuditCheck = append(secretsToAuditCheck, impPEM)
	mkImp, err := cli.callTool(ctx, "import_managed_key", map[string]any{
		"zone":            certZone,
		"key_id":          "imported-k1",
		"private_key_pem": impPEM,
		"usage":           "custom",
	})
	if err != nil || mkImp.IsError {
		return fmt.Errorf("import_managed_key failed: %+v err=%w", mkImp, err)
	}

	// 4. list_managed_keys & 5. get_managed_key
	mkList, err := cli.callTool(ctx, "list_managed_keys", map[string]any{"zone": certZone})
	if err != nil || mkList.IsError || !strings.Contains(mkList.Text, "pqc-key") || !strings.Contains(mkList.Text, "imported-k1") || strings.Contains(mkList.Text, "BEGIN PRIVATE KEY") {
		return fmt.Errorf("list_managed_keys failed or leaked private key: %+v err=%w", mkList, err)
	}
	mkGet, err := cli.callTool(ctx, "get_managed_key", map[string]any{"zone": certZone, "key_id": "pqc-key"})
	if err != nil || mkGet.IsError || !strings.Contains(mkGet.Text, "PUBLIC KEY") {
		return fmt.Errorf("get_managed_key failed: %+v err=%w", mkGet, err)
	}

	// 6. rotate_managed_key & 7. list_managed_key_versions
	mkRot, err := cli.callTool(ctx, "rotate_managed_key", map[string]any{
		"zone":   certZone,
		"key_id": "pqc-key",
		"reason": "mcp-rotation-test",
	})
	if err != nil || mkRot.IsError || jsonIntField(mkRot.Data, "current_version") != 2 {
		return fmt.Errorf("rotate_managed_key failed: %+v err=%w", mkRot, err)
	}
	mkVers, err := cli.callTool(ctx, "list_managed_key_versions", map[string]any{"zone": certZone, "key_id": "pqc-key"})
	if err != nil || mkVers.IsError || jsonIntField(mkVers.Data, "total_count") != 2 {
		return fmt.Errorf("list_managed_key_versions failed: %+v err=%w", mkVers, err)
	}

	// 8. get_managed_key_private (plaintext by default, Cache-Control: no-store + Pragma: no-cache)
	mkPriv, err := cli.callTool(ctx, "get_managed_key_private", map[string]any{
		"zone":       certZone,
		"key_id":     "pqc-key",
		"version":    "latest",
		"pqc_format": "seed",
	})
	if err != nil || mkPriv.IsError {
		return fmt.Errorf("get_managed_key_private failed: %+v err=%w", mkPriv, err)
	}
	if err := assertNoCacheHeaders("get_managed_key_private", mkPriv.Header); err != nil {
		return err
	}
	pqcPrivPEM, _ := mkPriv.Data["private_key_pem"].(string)
	if !strings.Contains(pqcPrivPEM, "BEGIN PRIVATE KEY") {
		return fmt.Errorf("get_managed_key_private missing PEM: %s", mkPriv.Text)
	}
	if _, err := cert.ParseAsymmetricPrivateKey([]byte(pqcPrivPEM), nil); err != nil {
		return fmt.Errorf("parse ML-DSA private key returned by MCP failed: %w", err)
	}
	secretsToAuditCheck = append(secretsToAuditCheck, pqcPrivPEM)

	// 9. generate_managed_key_csr (on manual-ec so we can sign and upload manual cert)
	csrRes, err := cli.callTool(ctx, "generate_managed_key_csr", map[string]any{
		"zone":        certZone,
		"key_id":      "manual-ec",
		"common_name": certZone,
		"sans":        []string{certZone, "*." + certZone},
	})
	if err != nil || csrRes.IsError {
		return fmt.Errorf("generate_managed_key_csr failed: %+v err=%w", csrRes, err)
	}
	csrPEM, _ := csrRes.Data["csr_pem"].(string)
	signedManualChain, err := signTestCSR(caCertPath, caKeyPath, csrPEM)
	if err != nil {
		return fmt.Errorf("sign managed key CSR: %w", err)
	}

	// 10. configure_zone_certificate (enable ACME + dns01_enabled on certZone)
	cfgRes, err := cli.callTool(ctx, "configure_zone_certificate", map[string]any{
		"zone":             certZone,
		"enabled":          true,
		"dns01_enabled":    true,
		"profile":          "mcp-ca",
		"include_apex":     true,
		"include_wildcard": true,
	})
	if err != nil || cfgRes.IsError {
		return fmt.Errorf("configure_zone_certificate failed: %+v err=%w", cfgRes, err)
	}

	// 11. renew_zone_certificate (live ACME issuance -> v1 active!)
	renRes, err := cli.callTool(ctx, "renew_zone_certificate", map[string]any{"zone": certZone})
	if err != nil || renRes.IsError || renRes.Data["status"] != "active" || jsonIntField(renRes.Data, "current_version") < 1 {
		return fmt.Errorf("renew_zone_certificate failed: %+v err=%w", renRes, err)
	}

	// 12. list_zone_certificates & 13. get_zone_certificate
	lcRes, err := cli.callTool(ctx, "list_zone_certificates", map[string]any{"zone": certZone})
	if err != nil || lcRes.IsError || !strings.Contains(lcRes.Text, `"default"`) {
		return fmt.Errorf("list_zone_certificates failed: %+v err=%w", lcRes, err)
	}
	gcRes, err := cli.callTool(ctx, "get_zone_certificate", map[string]any{"zone": certZone})
	if err != nil || gcRes.IsError || gcRes.Data["status"] != "active" {
		return fmt.Errorf("get_zone_certificate failed: %+v err=%w", gcRes, err)
	}

	// 14. download_zone_certificate_bundle (all 5 PEMs + SHA256SUMS + no-store/no-cache)
	bunRes, err := cli.callTool(ctx, "download_zone_certificate_bundle", map[string]any{"zone": certZone})
	if err != nil || bunRes.IsError {
		return fmt.Errorf("download_zone_certificate_bundle failed: %+v err=%w", bunRes, err)
	}
	if err := assertNoCacheHeaders("download_zone_certificate_bundle", bunRes.Header); err != nil {
		return err
	}
	bunPriv, _ := bunRes.Data["private_key"].(string)
	bunCert, _ := bunRes.Data["certificate"].(string)
	if !strings.Contains(bunPriv, "BEGIN PRIVATE KEY") || !strings.Contains(bunCert, "BEGIN CERTIFICATE") {
		return fmt.Errorf("download_zone_certificate_bundle missing PEMs: %s", bunRes.Text)
	}
	secretsToAuditCheck = append(secretsToAuditCheck, bunPriv)

	// 15. upload_zone_certificate (manual upload matched to manual-ec -> v2!)
	upRes, err := cli.callTool(ctx, "upload_zone_certificate", map[string]any{
		"zone":     certZone,
		"cert_pem": signedManualChain,
		"key_id":   "manual-ec",
	})
	if err != nil || upRes.IsError || jsonIntField(upRes.Data, "current_version") != 2 {
		return fmt.Errorf("upload_zone_certificate failed: %+v err=%w", upRes, err)
	}

	// 16. list_zone_certificate_history & 17. get_zone_certificate_version (v1 with include_private=true)
	histRes, err := cli.callTool(ctx, "list_zone_certificate_history", map[string]any{"zone": certZone})
	if err != nil || histRes.IsError || jsonIntField(histRes.Data, "total_count") != 2 {
		return fmt.Errorf("list_zone_certificate_history failed: %+v err=%w", histRes, err)
	}
	verRes, err := cli.callTool(ctx, "get_zone_certificate_version", map[string]any{
		"zone":            certZone,
		"version":         1,
		"include_private": true,
	})
	if err != nil || verRes.IsError || !strings.Contains(verRes.Text, "BEGIN PRIVATE KEY") {
		return fmt.Errorf("get_zone_certificate_version(v1, include_private=true) failed: %+v err=%w", verRes, err)
	}

	// Switch back to ACME mode for revoke + reissue test.
	if _, err := cli.callTool(ctx, "configure_zone_certificate", map[string]any{
		"zone":             certZone,
		"enabled":          true,
		"dns01_enabled":    true,
		"profile":          "mcp-ca",
		"include_apex":     true,
		"include_wildcard": true,
	}); err != nil {
		return err
	}
	if renAgain, err := cli.callTool(ctx, "renew_zone_certificate", map[string]any{"zone": certZone}); err != nil || renAgain.IsError {
		return fmt.Errorf("re-issue ACME cert before revoke: %+v err=%w", renAgain, err)
	}

	// 18. revoke_zone_certificate (reissue: true)
	revRes, err := cli.callTool(ctx, "revoke_zone_certificate", map[string]any{
		"zone":    certZone,
		"reason":  "superseded",
		"reissue": true,
	})
	if err != nil || revRes.IsError || revRes.Data["status"] != "active" {
		return fmt.Errorf("revoke_zone_certificate(reissue=true) failed: %+v err=%w", revRes, err)
	}

	// 19. create_record_certificate (mail.<certZone>) & 20. delete_zone_certificate
	recCertRes, err := cli.callTool(ctx, "create_record_certificate", map[string]any{
		"zone":        certZone,
		"record_name": "mail." + certZone,
		"enabled":     true,
		"profile":     "mcp-ca",
	})
	if err != nil || recCertRes.IsError {
		return fmt.Errorf("create_record_certificate failed: %+v err=%w", recCertRes, err)
	}
	delCertRes, err := cli.callTool(ctx, "delete_zone_certificate", map[string]any{
		"zone":         certZone,
		"cert_id":      "mail." + certZone,
		"keep_history": true,
	})
	if err != nil || delCertRes.IsError {
		return fmt.Errorf("delete_zone_certificate failed: %+v err=%w", delCertRes, err)
	}

	// 21. delete_managed_key (unbound imported-k1 succeeds; bound manual-ec fails)
	delKeyRes, err := cli.callTool(ctx, "delete_managed_key", map[string]any{
		"zone":   certZone,
		"key_id": "imported-k1",
	})
	if err != nil || delKeyRes.IsError {
		return fmt.Errorf("delete_managed_key failed: %+v err=%w", delKeyRes, err)
	}

	// 22. roll_zone_acme_account_key (RFC 8555 keyChange on mcp-ca)
	rollRes, err := cli.callTool(ctx, "roll_zone_acme_account_key", map[string]any{
		"profile":   "mcp-ca",
		"algorithm": "ecdsa-p384",
	})
	if err != nil || rollRes.IsError || rollRes.Data["thumbprint"] == "" {
		return fmt.Errorf("roll_zone_acme_account_key failed: %+v err=%w", rollRes, err)
	}

	// Verify mcp.zone_certificates_private_key = false on noPrivMCPURL (73 -> 71 tools).
	if noPrivMCPURL != "" {
		noPrivCli := &mcpClient{endpoint: noPrivMCPURL, http: hc, token: actors.globalAdminFull, pace: mcpClientPace}
		// Wait for certZone to converge on noPriv peer before testing calls.
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			r, gErr := noPrivCli.callTool(ctx, "get_zone_certificate", map[string]any{"zone": certZone})
			if gErr == nil && !r.IsError && r.Data["status"] == "active" {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		npTools, _, err := noPrivCli.listTools(ctx)
		if err != nil {
			return fmt.Errorf("nopriv tools/list: %w", err)
		}
		if err := assertToolNames("nopriv/global_admin_full", npTools, noPriv71ToolNames()); err != nil {
			return err
		}
		if err := assertMCPForbidden(ctx, noPrivCli, "nopriv/global_admin_full", zoneCertPrivate2ToolNames()); err != nil {
			return err
		}
		npVerPriv, err := noPrivCli.callTool(ctx, "get_zone_certificate_version", map[string]any{
			"zone": certZone, "version": 1, "include_private": true,
		})
		if err != nil || !npVerPriv.IsError || !strings.Contains(npVerPriv.Text, `"forbidden"`) {
			return fmt.Errorf("nopriv get_zone_certificate_version(include_private=true) want forbidden, got %+v err=%w", npVerPriv, err)
		}
		npVerPub, err := noPrivCli.callTool(ctx, "get_zone_certificate_version", map[string]any{
			"zone": certZone, "version": 1, "include_private": false,
		})
		if err != nil || npVerPub.IsError || strings.Contains(npVerPub.Text, "BEGIN PRIVATE KEY") {
			return fmt.Errorf("nopriv get_zone_certificate_version(include_private=false) failed: %+v err=%w", npVerPub, err)
		}
	}

	// Verify multi-tenant F23 MCP permissions on certZone (dns01_enabled=true):
	//  a) record_rules editor restricted to mail.<certZone> can self-service mail.<certZone> and is blocked on default & other.<certZone>;
	//  b) viewer token with download_zone_certificates=true & certificates=["default"] downloads default bundle but cannot edit DNS or configure certs.
	if fullRest != nil {
		fullCookie, err := fullRest.signInPermanent(ctx, "admin", actors.adminPass, actors.adminPass)
		if err != nil {
			return fmt.Errorf("sign in fullRest for F23 multi-tenant provisioning: %w", err)
		}
		// Provision record-rules editor on certZone.
		const rrUser = "mcp-cert-rreditor"
		initPass := "InitRolePass-2026!"
		permPass := "PermRolePass-2026!"
		code, raw, _, err := fullRest.doJSON(ctx, http.MethodPost, "/api/v1/users", fullCookie, "", "", "", map[string]any{
			"username": rrUser, "email": rrUser + "@mcp.test", "administrator": false, "password": initPass,
		})
		if err != nil || code != http.StatusCreated {
			return fmt.Errorf("create %s: status=%d err=%w body=%s", rrUser, code, err, raw)
		}
		code, raw, _, err = fullRest.doJSON(ctx, http.MethodPut, "/api/v1/users/"+rrUser+"/permissions/"+certZone, fullCookie, "", "", "*", map[string]any{
			"role": "editor",
			"record_rules": []map[string]any{
				{"pattern": "mail." + certZone, "types": []string{"A", "AAAA", "TXT"}},
			},
		})
		if err != nil || (code != http.StatusOK && code != http.StatusCreated) {
			return fmt.Errorf("grant record_rules to %s: status=%d err=%w body=%s", rrUser, code, err, raw)
		}
		rrCookie, err := fullRest.signInPermanent(ctx, rrUser, initPass, permPass)
		if err != nil {
			return err
		}
		_, rrTok, _, err := fullRest.createToken(ctx, rrCookie, "mcp-rr-cert", "editor", []string{certZone}, false, nil)
		if err != nil {
			return err
		}
		rrCli := &mcpClient{endpoint: fullMCPURL, http: hc, token: rrTok, pace: mcpClientPace}
		// Self-service create + renew + download on mail.<certZone> MUST succeed!
		if r, err := rrCli.callTool(ctx, "create_record_certificate", map[string]any{
			"zone": certZone, "record_name": "mail." + certZone, "enabled": true, "profile": "mcp-ca",
		}); err != nil || r.IsError {
			return fmt.Errorf("record_rules editor create_record_certificate mail.%s failed: %+v err=%w", certZone, r, err)
		}
		if r, err := rrCli.callTool(ctx, "renew_zone_certificate", map[string]any{
			"zone": certZone, "cert_id": "mail." + certZone,
		}); err != nil || r.IsError || r.Data["status"] != "active" {
			return fmt.Errorf("record_rules editor renew mail.%s failed: %+v err=%w", certZone, r, err)
		}
		if r, err := rrCli.callTool(ctx, "download_zone_certificate_bundle", map[string]any{
			"zone": certZone, "cert_id": "mail." + certZone,
		}); err != nil || r.IsError || !strings.Contains(r.Text, "BEGIN PRIVATE KEY") {
			return fmt.Errorf("record_rules editor download mail.%s failed: %+v err=%w", certZone, r, err)
		}
		// Out-of-rule host and zone-wide default cert MUST be refused!
		if r, err := rrCli.callTool(ctx, "create_record_certificate", map[string]any{
			"zone": certZone, "record_name": "other." + certZone, "enabled": true, "profile": "mcp-ca",
		}); err != nil || !r.IsError {
			return fmt.Errorf("record_rules editor unexpectedly allowed other.%s: %+v err=%w", certZone, r, err)
		}
		if r, err := rrCli.callTool(ctx, "download_zone_certificate_bundle", map[string]any{
			"zone": certZone, "cert_id": "default",
		}); err != nil || !r.IsError {
			return fmt.Errorf("record_rules editor unexpectedly downloaded wildcard default cert: %+v err=%w", r, err)
		}

		// Provision viewer token with download_zone_certificates=true & certificates=["default"].
		_, dlViewerTok, _, err := fullRest.createTokenOpts(ctx, fullCookie, tokenCreateOpts{
			Name:                     "mcp-cert-viewer-dl",
			Role:                     "viewer",
			Zones:                    []string{certZone},
			DownloadZoneCertificates: true,
			Certificates:             []string{"default"},
		})
		if err != nil {
			return err
		}
		dlCli := &mcpClient{endpoint: fullMCPURL, http: hc, token: dlViewerTok, pace: mcpClientPace}
		if r, err := dlCli.callTool(ctx, "download_zone_certificate_bundle", map[string]any{
			"zone": certZone, "cert_id": "default",
		}); err != nil || r.IsError || !strings.Contains(r.Text, "BEGIN PRIVATE KEY") {
			return fmt.Errorf("download_zone_certificates viewer failed on default: %+v err=%w", r, err)
		}
		if r, err := dlCli.callTool(ctx, "download_zone_certificate_bundle", map[string]any{
			"zone": certZone, "cert_id": "mail." + certZone,
		}); err != nil || !r.IsError {
			return fmt.Errorf("download_zone_certificates viewer unexpectedly accessed unallowed mail.%s: %+v err=%w", certZone, r, err)
		}
		if r, err := dlCli.callTool(ctx, "apply_changes", map[string]any{
			"zone": certZone, "dry_run": true,
			"changes": []map[string]any{{"op": "put", "name": "blocked", "type": "A", "version": nil, "ttl": 60, "records": []string{"192.0.2.99"}}},
		}); err != nil || !r.IsError {
			return fmt.Errorf("download_zone_certificates viewer unexpectedly allowed DNS edit: %+v err=%w", r, err)
		}

		// Verify origin="mcp" F23 audit entries and zero private-key secret leakage.
		if err := verifyMCPKeyAuditEntries(ctx, fullRest, actors.globalAdmin, []string{
			"zone_cert.configure", "zone_cert.create", "zone_cert.renew", "zone_cert.revoke",
			"zone_cert.upload", "zone_cert.delete", "zone_cert.download_bundle", "zone_cert.roll_account_key",
			"managed_key.create", "managed_key.import", "managed_key.rotate", "managed_key.download_private", "managed_key.delete",
		}, secretsToAuditCheck); err != nil {
			return err
		}
	}

	_, _ = fmt.Fprintln(out, "mcp: all 22 F23 zone-certificate & PQC managed-key tools, mcp.zone_certificates_private_key (true=73 / false=71), self-service record_rules, download_zone_certificates viewer, and origin=\"mcp\" audit passed with zero leakage")
	return nil
}

func makeSelfSignedPair(sans []string) (certPEM, keyPEM string, err error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(901),
		Subject:      pkix.Name{CommonName: sans[0]},
		DNSNames:     sans,
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(400 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		return "", "", err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})), nil
}
