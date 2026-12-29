package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func selfSignedPEMPair(t *testing.T, serial int64, expires time.Time) (certPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "ns1.example.net"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     expires,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"ns1.example.net"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	must(t, err)
	priv, err := x509.MarshalPKCS8PrivateKey(key)
	must(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv}))
}

func signCSRWithTestCA(t *testing.T, csrPEM string, serial int64, expires time.Time) string {
	t.Helper()
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil {
		t.Fatal("invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	must(t, err)
	must(t, csr.CheckSignature())

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(9000),
		Subject:               pkix.Name{CommonName: "Test F20 CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              expires.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	must(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	must(t, err)

	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      csr.Subject,
		DNSNames:     csr.DNSNames,
		IPAddresses:  append(csr.IPAddresses, net.IPv4(127, 0, 0, 1)),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     expires,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, csr.PublicKey, caKey)
	must(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})) +
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
}

func (c *apiClient) doRaw(method, path string, body any, header map[string]string) (int, http.Header, []byte) {
	c.t.Helper()
	var reader io.Reader = http.NoBody
	if body != nil {
		data, err := json.Marshal(body)
		must(c.t, err)
		reader = bytes.NewReader(data)
	}
	r, err := http.NewRequestWithContext(c.t.Context(), method, c.base+path, reader)
	must(c.t, err)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-UDNS-Request", "web")
	if c.session != "" {
		r.Header.Set("Cookie", "__Host-udns-session="+c.session)
	}
	for k, v := range header {
		r.Header.Set(k, v)
	}
	resp, err := c.client.Do(r)
	must(c.t, err)
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	must(c.t, err)
	for _, cookie := range resp.Cookies() {
		c.session, c.maxAge = cookie.Value, cookie.MaxAge
	}
	return resp.StatusCode, resp.Header.Clone(), raw
}

func TestF20ManagedTLSHotReloadMasterKeyRotateAndRestart(t *testing.T) {
	dir := shortDir(t)
	fileExp := time.Now().Add(2 * time.Hour).Truncate(time.Second)
	certFile, keyFile := certificate(t, dir, fileExp)
	backupKeyVal := strings.Repeat("a", 64)
	groupKeyVal := strings.Repeat("g", 32)
	exportPhrase := strings.Repeat("p", 16)

	e := newTestEnv(t, map[string]string{
		"UDNS_DATA_DIR":           dir,
		"UDNS_LOG_SERVICE":        "stdout",
		"UDNS_ADMIN_USERNAME":     "alice",
		"UDNS_ADMIN_PASSWORD":     adminPassword,
		"UDNS_HTTP_LISTEN":        anyPort,
		"UDNS_HTTPS_LISTEN":       anyOtherPort,
		"UDNS_DOT_LISTEN":         anyDoTPort,
		"UDNS_HTTPS_CERT_FILE":    certFile,
		"UDNS_HTTPS_KEY_FILE":     keyFile,
		"UDNS_BACKUP_KEY":         backupKeyVal,
		"UDNS_SYNC_GROUP_SECRET":  groupKeyVal,
		"UDNS_MCP_KEY_MANAGEMENT": "full",
	})
	wrapDoTListen(e)
	_, done := startServe(t, e)
	started := waitRecord(t, e.stdout.String, "started")
	addr := func(name string) string {
		s, _ := started[name].(string)
		return s
	}
	httpsAddr := addr("https")
	dotAddr := addr("dot")
	if httpsAddr == "" || dotAddr == "" {
		t.Fatalf("expected https and dot addresses, got started=%v", started)
	}

	// 1. Both HTTPS and DoT initially present the PEM file certificate.
	fileSerial := strconvBig(fileExp.Unix())
	if got := presented(t, httpsAddr); got != fileSerial {
		t.Fatalf("initial HTTPS serial = %s, want %s", got, fileSerial)
	}
	if got := presented(t, dotAddr); got != fileSerial {
		t.Fatalf("initial DoT serial = %s, want %s", got, fileSerial)
	}

	insecure := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // G402: self-signed test cert
	defer insecure.CloseIdleConnections()
	cl := &apiClient{t: t, base: "https://" + httpsAddr, client: insecure}
	if st := cl.signIn("alice", adminPassword, nil); st != http.StatusOK {
		t.Fatalf("signIn status=%d", st)
	}
	newPass := "staple battery horse correct"
	if st, _ := cl.do(http.MethodPut, "/me/password", map[string]any{
		"current_password": adminPassword,
		"new_password":     newPass,
	}, nil); st != http.StatusOK {
		t.Fatalf("change password status=%d", st)
	}
	if st, _ := cl.do(http.MethodPost, "/session/reauthenticate", map[string]any{
		"password": newPass,
	}, nil); st != http.StatusOK {
		t.Fatalf("reauthenticate status=%d", st)
	}

	// 2. Upload managed TLS cert -> hot-reloads both HTTPS and DoT immediately.
	const uploadSerial = int64(20260001)
	upCert, upKey := selfSignedPEMPair(t, uploadSerial, time.Now().Add(48*time.Hour))
	st, upBody := cl.do(http.MethodPut, "/keys/tls/certificate", map[string]any{
		"cert_pem": upCert,
		"key_pem":  upKey,
	}, nil)
	if st != http.StatusOK {
		t.Fatalf("install managed TLS status=%d body=%v", st, upBody)
	}
	if got := presented(t, httpsAddr); got != strconvBig(uploadSerial) {
		t.Fatalf("post-upload HTTPS serial = %s, want %d", got, uploadSerial)
	}
	if got := presented(t, dotAddr); got != strconvBig(uploadSerial) {
		t.Fatalf("post-upload DoT serial = %s, want %d", got, uploadSerial)
	}

	// 3. CSR workflow -> complete_csr -> hot-reloads both HTTPS and DoT again.
	st, csrBody := cl.do(http.MethodPost, "/keys/tls/csr", map[string]any{
		"common_name":   "ns1.example.net",
		"sans":          []string{"ns1.example.net", "127.0.0.1"},
		"key_algorithm": "ecdsa-p256",
	}, nil)
	if st != http.StatusCreated {
		t.Fatalf("generate CSR status=%d body=%v", st, csrBody)
	}
	csrPEM, _ := csrBody["csr_pem"].(string)
	const csrSerial = int64(20260002)
	signedChain := signCSRWithTestCA(t, csrPEM, csrSerial, time.Now().Add(72*time.Hour))
	st, compBody := cl.do(http.MethodPut, "/keys/tls/certificate", map[string]any{
		"cert_pem":     signedChain,
		"complete_csr": true,
	}, nil)
	if st != http.StatusOK {
		t.Fatalf("complete CSR status=%d body=%v", st, compBody)
	}
	if got := presented(t, httpsAddr); got != strconvBig(csrSerial) {
		t.Fatalf("post-CSR HTTPS serial = %s, want %d", got, csrSerial)
	}
	if got := presented(t, dotAddr); got != strconvBig(csrSerial) {
		t.Fatalf("post-CSR DoT serial = %s, want %d", got, csrSerial)
	}

	// 4. Create zone + TSIG key + update + rotate + export (exercises OnTSIGChange & Cache-Control).
	if st, zBody := cl.do(http.MethodPost, "/zones", map[string]any{
		"names":       []string{"f20.example"},
		"nameservers": []string{"ns1.example.net."},
		"contact":     "hostmaster.example.net.",
	}, nil); st != http.StatusCreated {
		t.Fatalf("create zone status=%d body=%v", st, zBody)
	}
	tsigStatus, tsigHdr, tsigRaw := cl.doRaw(http.MethodPost, "/api/v1/zones/f20.example/tsig-keys", map[string]any{
		"name":       "xfer",
		"algorithm":  "hmac-sha256",
		"acme_only":  false,
		"acme_name":  nil,
		"expires_at": nil,
	}, nil)
	if tsigStatus != http.StatusCreated {
		t.Fatalf("create TSIG status=%d body=%s", tsigStatus, tsigRaw)
	}
	if cc := tsigHdr.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Errorf("create TSIG Cache-Control=%q, want no-store", cc)
	}
	if pr := tsigHdr.Get("Pragma"); pr != "no-cache" {
		t.Errorf("create TSIG Pragma=%q, want no-cache", pr)
	}
	var createdTSIG map[string]any
	must(t, json.Unmarshal(tsigRaw, &createdTSIG))
	tkObj, _ := createdTSIG["tsig_key"].(map[string]any)
	tkID, _ := tkObj["id"].(string)
	tkVer, _ := tkObj["version"].(string)

	st, updTSIG := cl.do(http.MethodPut, "/zones/f20.example/tsig-keys/"+tkID, map[string]any{
		"acme_only":  true,
		"acme_name":  nil,
		"expires_at": nil,
	}, map[string]string{"If-Match": `"` + tkVer + `"`})
	if st != http.StatusOK {
		t.Fatalf("update TSIG status=%d body=%v", st, updTSIG)
	}
	tkVer2, _ := updTSIG["version"].(string)
	rotStatus, rotHdr, rotRaw := cl.doRaw(http.MethodPost, "/api/v1/zones/f20.example/tsig-keys/"+tkID+"/rotate", map[string]any{
		"secret": nil,
	}, map[string]string{"If-Match": `"` + tkVer2 + `"`})
	if rotStatus != http.StatusOK {
		t.Fatalf("rotate TSIG status=%d body=%s", rotStatus, rotRaw)
	}
	if cc := rotHdr.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Errorf("rotate TSIG Cache-Control=%q, want no-store", cc)
	}

	// 5. System keys status reports env backup.key + group_secret without leaking secrets.
	sysStatus, _, sysRaw := cl.doRaw(http.MethodGet, "/api/v1/keys/system", nil, nil)
	if sysStatus != http.StatusOK {
		t.Fatalf("GET /keys/system status=%d body=%s", sysStatus, sysRaw)
	}
	if strings.Contains(string(sysRaw), backupKeyVal) || strings.Contains(string(sysRaw), groupKeyVal) {
		t.Fatalf("GET /keys/system leaked raw secret: %s", sysRaw)
	}
	var sysObj map[string]any
	must(t, json.Unmarshal(sysRaw, &sysObj))
	mkObj, _ := sysObj["master_key"].(map[string]any)
	oldMasterFP, _ := mkObj["fingerprint"].(string)
	bkObj, _ := sysObj["backup_key"].(map[string]any)
	if configured, _ := bkObj["configured"].(bool); !configured || bkObj["source"] != "env" {
		t.Fatalf("unexpected backup_key=%v", bkObj)
	}
	if fp, _ := bkObj["fingerprint"].(string); len(fp) != 16 {
		t.Fatalf("expected 16-hex backup_key fingerprint, got %q", fp)
	}
	gsObj, _ := sysObj["group_secret"].(map[string]any)
	if configured, _ := gsObj["configured"].(bool); !configured || gsObj["source"] != "env" {
		t.Fatalf("unexpected group_secret=%v", gsObj)
	}

	// 6. Rotate master.key (re-encrypts both SQLite secrets and managed.key.enc).
	st, rotMK := cl.do(http.MethodPost, "/keys/system/rotate-master-key", map[string]any{
		"confirm": true,
		"force":   true,
	}, nil)
	if st != http.StatusOK {
		t.Fatalf("rotate master.key status=%d body=%v", st, rotMK)
	}
	newMasterFP, _ := rotMK["fingerprint"].(string)
	if newMasterFP == "" || newMasterFP == oldMasterFP {
		t.Fatalf("master.key fingerprint did not rotate: old=%q new=%q", oldMasterFP, newMasterFP)
	}

	// 7. MCP full mode: token with manage_keys + export_private_keys can call export_tls_key over /mcp.
	st, tokBody := cl.do(http.MethodPost, "/tokens", map[string]any{
		"name":                "mcp-full-keys",
		"role":                "administrator",
		"zones":               nil,
		"acme_only":           false,
		"acme_name":           nil,
		"expires_at":          nil,
		"manage_keys":         true,
		"export_private_keys": true,
	}, nil)
	if st != http.StatusCreated {
		t.Fatalf("create MCP token status=%d body=%v", st, tokBody)
	}
	mcpToken, _ := tokBody["secret"].(string)

	mcpStatus, mcpHdr, mcpRaw := cl.doRaw(http.MethodPost, "/mcp", map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "export_tls_key",
			"arguments": map[string]any{
				"target":         "tls",
				"format":         "pkcs8_encrypted_pem",
				"passphrase":     exportPhrase,
				"confirm_target": "tls",
			},
		},
	}, map[string]string{"Authorization": "Bearer " + mcpToken})
	if mcpStatus != http.StatusOK {
		t.Fatalf("MCP export_tls_key status=%d body=%s", mcpStatus, mcpRaw)
	}
	if !strings.Contains(string(mcpRaw), "ENCRYPTED PRIVATE KEY") {
		t.Fatalf("expected encrypted PEM in MCP export_tls_key response, got %s", mcpRaw)
	}
	if cc := mcpHdr.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Errorf("MCP export Cache-Control=%q, want no-store", cc)
	}

	// Verify logs never leaked secrets.
	logs := e.stdout.String() + e.stderr.String()
	for _, secret := range []string{backupKeyVal, groupKeyVal, upKey, exportPhrase} {
		if strings.Contains(logs, secret) {
			t.Fatalf("server logs leaked secret material (%q)", secret[:12])
		}
	}

	// 8. Stop first server and restart WITHOUT https.cert_file/key_file:
	//    persisted managed.pem + managed.key.enc (decrypted with rotated master.key) must auto-start HTTPS & DoT.
	stopServe(t, e, done)

	e2 := newTestEnv(t, map[string]string{
		"UDNS_DATA_DIR":     dir,
		"UDNS_LOG_SERVICE":  "stdout",
		"UDNS_HTTP_LISTEN":  anyPort,
		"UDNS_HTTPS_LISTEN": anyOtherPort,
		"UDNS_DOT_LISTEN":   anyDoTPort,
	})
	wrapDoTListen(e2)
	_, done2 := startServe(t, e2)
	defer stopServe(t, e2, done2)
	started2 := waitRecord(t, e2.stdout.String, "started")
	httpsAddr2, _ := started2["https"].(string)
	dotAddr2, _ := started2["dot"].(string)
	if httpsAddr2 == "" || dotAddr2 == "" {
		t.Fatalf("restart without file cert did not start HTTPS/DoT from persisted managed cert: started=%v", started2)
	}
	if got := presented(t, httpsAddr2); got != strconvBig(csrSerial) {
		t.Fatalf("restarted HTTPS serial = %s, want %d", got, csrSerial)
	}
	if got := presented(t, dotAddr2); got != strconvBig(csrSerial) {
		t.Fatalf("restarted DoT serial = %s, want %d", got, csrSerial)
	}
}

func TestF20MCPKeyManagementLifecycleDefault(t *testing.T) {
	dir := shortDir(t)
	e := newTestEnv(t, map[string]string{
		"UDNS_DATA_DIR":       dir,
		"UDNS_LOG_SERVICE":    "stdout",
		"UDNS_ADMIN_USERNAME": "alice",
		"UDNS_ADMIN_PASSWORD": adminPassword,
		"UDNS_HTTP_LISTEN":    anyPort,
	})
	_, done := startServe(t, e)
	defer stopServe(t, e, done)
	started := waitRecord(t, e.stdout.String, "started")
	httpAddr, _ := started["http"].(string)

	cl := &apiClient{t: t, base: "http://" + httpAddr, client: http.DefaultClient}
	if st := cl.signIn("alice", adminPassword, nil); st != http.StatusOK {
		t.Fatalf("signIn status=%d", st)
	}
	if st, _ := cl.do(http.MethodPut, "/me/password", map[string]any{
		"current_password": adminPassword,
		"new_password":     "staple battery horse correct",
	}, nil); st != http.StatusOK {
		t.Fatalf("change password status=%d", st)
	}
	st, tokBody := cl.do(http.MethodPost, "/tokens", map[string]any{
		"name":                "mcp-keys-tok",
		"role":                "administrator",
		"zones":               nil,
		"acme_only":           false,
		"acme_name":           nil,
		"expires_at":          nil,
		"manage_keys":         true,
		"export_private_keys": true,
	}, nil)
	if st != http.StatusCreated {
		t.Fatalf("create token status=%d body=%v", st, tokBody)
	}
	mcpToken, _ := tokBody["secret"].(string)

	// Default mcp.key_management is "lifecycle": export_tls_key is hidden from tools/list and refused.
	listStatus, _, listRaw := cl.doRaw(http.MethodPost, "/mcp", map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/list",
	}, map[string]string{"Authorization": "Bearer " + mcpToken})
	if listStatus != http.StatusOK {
		t.Fatalf("MCP tools/list status=%d body=%s", listStatus, listRaw)
	}
	if strings.Contains(string(listRaw), `"export_tls_key"`) {
		t.Fatalf("default lifecycle mode must hide export_tls_key from tools/list")
	}
	if !strings.Contains(string(listRaw), `"generate_secret"`) {
		t.Fatalf("default lifecycle mode must expose generate_secret for manage_keys token")
	}

	callStatus, _, callRaw := cl.doRaw(http.MethodPost, "/mcp", map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "generate_secret",
			"arguments": map[string]any{
				"confirm_target": "system",
			},
		},
	}, map[string]string{"Authorization": "Bearer " + mcpToken})
	if callStatus != http.StatusOK {
		t.Fatalf("MCP generate_secret status=%d body=%s", callStatus, callRaw)
	}
	var rpcRes struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	must(t, json.Unmarshal(callRaw, &rpcRes))
	if len(rpcRes.Result.Content) == 0 || !strings.Contains(rpcRes.Result.Content[0].Text, `"length_bytes":32`) {
		t.Fatalf("unexpected generate_secret response: %s", callRaw)
	}
}

func strconvBig(n int64) string {
	return big.NewInt(n).String()
}
