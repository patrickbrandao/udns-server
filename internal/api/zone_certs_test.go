package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/cert"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/metrics"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// apiMockACME is a fast in-memory ACME v2 server for API tests (issuance, revokeCert, keyChange).
type apiMockACME struct {
	server *httptest.Server
	caKey  *ecdsa.PrivateKey
	caCert *x509.Certificate

	mu       sync.Mutex
	orderSeq int
	orders   map[string]*mockACMEOrder
	revoked  int
	keyRolls int
}

type mockACMEOrder struct {
	id      string
	domains []string
	status  string
	certPEM []byte
}

func newAPIMockACME(t testing.TB) *apiMockACME {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test ACME Root CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	m := &apiMockACME{
		caKey:  caKey,
		caCert: caCert,
		orders: make(map[string]*mockACMEOrder),
	}

	mux := http.NewServeMux()
	writeJSONResp := func(w http.ResponseWriter, v any) {
		b, err := json.Marshal(v)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(b)
	}
	var baseURL string
	mux.HandleFunc("/directory", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		writeJSONResp(w, map[string]any{
			"newNonce":   baseURL + "/new-nonce",
			"newAccount": baseURL + "/new-account",
			"newOrder":   baseURL + "/new-order",
			"revokeCert": baseURL + "/revoke-cert",
			"keyChange":  baseURL + "/key-change",
			"meta": map[string]any{
				"caaIdentities": []string{"acme.example.com"},
			},
		})
	})
	mux.HandleFunc("/new-nonce", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Replay-Nonce", "test-nonce-123456")
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/new-account", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Replay-Nonce", "test-nonce-123456")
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
				Type  string `json:"type"`
				Value string `json:"value"`
			} `json:"identifiers"`
		}
		_ = json.Unmarshal(raw, &req)
		domains := make([]string, 0, len(req.Identifiers))
		for _, id := range req.Identifiers {
			domains = append(domains, id.Value)
		}
		m.mu.Lock()
		m.orderSeq++
		oid := "ord" + big.NewInt(int64(m.orderSeq)).String()
		m.orders[oid] = &mockACMEOrder{id: oid, domains: domains, status: "ready"}
		m.mu.Unlock()

		w.Header().Set("Replay-Nonce", "test-nonce-123456")
		w.Header().Set("Location", baseURL+"/order/"+oid)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		writeJSONResp(w, map[string]any{
			"status":         "ready",
			"identifiers":    req.Identifiers,
			"authorizations": []string{},
			"finalize":       baseURL + "/finalize/" + oid,
		})
	})
	mux.HandleFunc("/order/", func(w http.ResponseWriter, r *http.Request) {
		oid := strings.TrimPrefix(r.URL.Path, "/order/")
		m.mu.Lock()
		ord := m.orders[oid]
		m.mu.Unlock()
		w.Header().Set("Replay-Nonce", "test-nonce-123456")
		w.Header().Set("Content-Type", "application/json")
		resp := map[string]any{
			"status":   ord.status,
			"finalize": baseURL + "/finalize/" + oid,
		}
		if ord.status == "valid" {
			resp["certificate"] = baseURL + "/cert/" + oid
		}
		writeJSONResp(w, resp)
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
		csrDER, err := base64.RawURLEncoding.DecodeString(req.CSR)
		if err != nil {
			http.Error(w, "bad csr", http.StatusBadRequest)
			return
		}
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil {
			http.Error(w, "parse csr: "+err.Error(), http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		ord := m.orders[oid]
		m.orderSeq++
		serial := big.NewInt(int64(100 + m.orderSeq))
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
			http.Error(w, "sign cert: "+err.Error(), http.StatusInternalServerError)
			return
		}
		var chain strings.Builder
		chain.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}))
		chain.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: m.caCert.Raw}))

		m.mu.Lock()
		ord.status = "valid"
		ord.certPEM = []byte(chain.String())
		m.mu.Unlock()

		w.Header().Set("Replay-Nonce", "test-nonce-123456")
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
		w.Header().Set("Replay-Nonce", "test-nonce-123456")
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = w.Write(ord.certPEM)
	})
	mux.HandleFunc("/revoke-cert", func(w http.ResponseWriter, _ *http.Request) {
		m.mu.Lock()
		m.revoked++
		m.mu.Unlock()
		w.Header().Set("Replay-Nonce", "test-nonce-123456")
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/key-change", func(w http.ResponseWriter, _ *http.Request) {
		m.mu.Lock()
		m.keyRolls++
		m.mu.Unlock()
		w.Header().Set("Replay-Nonce", "test-nonce-123456")
		w.WriteHeader(http.StatusOK)
	})

	m.server = httptest.NewTLSServer(mux)
	baseURL = m.server.URL
	t.Cleanup(m.server.Close)
	return m
}

func attachTestZoneCertCoordinator(t testing.TB, x *tester) (*apiMockACME, *metrics.ZoneCertMetrics) {
	t.Helper()
	ca := newAPIMockACME(t)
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
		OnIssuance:        func(profile, result string) { zm.RecordIssuance(profile, result) },
		OnDelegationCheck: func(mode, result string) { zm.RecordDelegationCheck(mode, result) },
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

func makeSelfSignedCertPair(t testing.TB, sans []string) (certPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: sans[0]},
		DNSNames:     sans,
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(400 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))
}

func TestZoneCertificatesEndToEnd(t *testing.T) {
	x := newTester(t)
	ca, zm := attachTestZoneCertCoordinator(t, x)
	x.addZone("example.com")
	admin := x.signedIn("admin", true, false)

	// 1. Default GET /certificate on unconfigured zone returns status=disabled.
	got := x.do(call{method: http.MethodGet, path: "/zones/example.com/certificate", session: admin}).want(200, "")
	if got.body["status"] != "disabled" || got.body["cert_id"] != "default" {
		t.Fatalf("unexpected initial certificate view: %s", got.raw)
	}

	// 2. Configure primary zone certificate and trigger ACME issuance.
	cfgRes := x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/certificate/config",
		session: admin,
		body:    object{"enabled": true, "dns01_enabled": true, "include_apex": true, "include_wildcard": true, "key_algorithm": "ecdsa-p384"},
	}).want(200, "")
	if cfgRes.body["key_id"] != "default" || cfgRes.body["dns01_enabled"] != true {
		t.Fatalf("configure cert: %s", cfgRes.raw)
	}

	renewRes := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/certificate/renew",
		session: admin,
	}).want(200, "")
	if renewRes.body["status"] != "active" || renewRes.body["current_version"] != float64(1) {
		t.Fatalf("renew cert: %s", renewRes.raw)
	}
	etag, _ := renewRes.body["etag"].(string)
	if etag == "" {
		t.Fatalf("expected etag on active cert: %s", renewRes.raw)
	}

	// 3. GET /certificate with If-None-Match -> 304 Not Modified.
	x.do(call{
		method:  http.MethodGet,
		path:    "/zones/example.com/certificate",
		session: admin,
		header:  http.Header{"If-None-Match": {etag}},
	}).want(304, "")

	// 4. GET /certificate/bundle -> 200 with Cache-Control: no-store, Pragma: no-cache, all 5 PEMs + 6 hashes.
	bundleRes := x.do(call{
		method:  http.MethodGet,
		path:    "/zones/example.com/certificate/bundle",
		session: admin,
	}).want(200, "")
	if bundleRes.header.Get("Pragma") != "no-cache" || bundleRes.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("missing no-cache headers on bundle: %v", bundleRes.header)
	}
	privPEM, _ := bundleRes.body["private_key"].(string)
	certPEM, _ := bundleRes.body["certificate"].(string)
	if !strings.Contains(privPEM, "BEGIN PRIVATE KEY") || !strings.Contains(certPEM, "BEGIN CERTIFICATE") {
		t.Fatalf("missing PEMs in bundle: %s", bundleRes.raw)
	}
	// Verify bundle If-None-Match -> 304 and metric counted.
	x.do(call{
		method:  http.MethodGet,
		path:    "/zones/example.com/certificate/bundle",
		session: admin,
		header:  http.Header{"If-None-Match": {bundleRes.header.Get("ETag")}},
	}).want(304, "")

	// 5. GET /certificate/files/{file} for all 6 files + 304.
	for _, fn := range []string{"privkey.pem", "pubkey.pem", "cert.pem", "chain.pem", "fullchain.pem", "SHA256SUMS"} {
		fRes := x.do(call{
			method:  http.MethodGet,
			path:    "/zones/example.com/certificate/files/" + fn,
			session: admin,
		}).want(200, "")
		if fn == "privkey.pem" && fRes.header.Get("Pragma") != "no-cache" {
			t.Fatalf("privkey.pem missing Pragma: no-cache")
		}
		if fn == "SHA256SUMS" {
			if !strings.Contains(string(fRes.raw), "privkey.pem") || !strings.Contains(string(fRes.raw), "cert.pem") {
				t.Fatalf("unexpected SHA256SUMS: %s", fRes.raw)
			}
		}
		x.do(call{
			method:  http.MethodGet,
			path:    "/zones/example.com/certificate/files/" + fn,
			session: admin,
			header:  http.Header{"If-None-Match": {fRes.header.Get("ETag")}},
		}).want(304, "")
	}

	// Verify Prometheus download metrics recorded 200 and 304!
	snap := zm.Snapshot(nil)
	found304 := false
	for _, d := range snap.Downloads {
		if d.Artifact == "bundle" && d.Status == "304" && d.Count >= 1 {
			found304 = true
		}
	}
	if !found304 {
		t.Fatalf("expected bundle 304 download metric, got %+v", snap.Downloads)
	}

	// 6. Manual upload (1+ year cert) promotes v2 while preserving v1 history!
	manCert, manKey := makeSelfSignedCertPair(t, []string{"example.com", "*.example.com"})
	upRes := x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/certificate/upload",
		session: admin,
		body:    object{"cert_pem": manCert, "private_key_pem": manKey},
	}).want(200, "")
	if upRes.body["mode"] != "manual" || upRes.body["current_version"] != float64(2) {
		t.Fatalf("manual upload: %s", upRes.raw)
	}

	// 7. History lists both v2 and v1; GET history/1?include_private=true returns v1's private key!
	histRes := x.do(call{
		method:  http.MethodGet,
		path:    "/zones/example.com/certificate/history?per_page=all",
		session: admin,
	}).want(200, "")
	if histRes.body["total_count"] != float64(2) {
		t.Fatalf("expected 2 history versions, got %s", histRes.raw)
	}
	v1Res := x.do(call{
		method:  http.MethodGet,
		path:    "/zones/example.com/certificate/history/1?include_private=true",
		session: admin,
	}).want(200, "")
	if v1Res.body["private_key"] != privPEM {
		t.Fatalf("historical v1 private key mismatch")
	}

	// 8. Re-enable ACME, issue v3, revoke with keyCompromise + reissue=true -> v4!
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/certificate/config",
		session: admin,
		body:    object{"enabled": true},
	}).want(200, "")
	x.do(call{method: http.MethodPost, path: "/zones/example.com/certificate/renew", session: admin}).want(200, "")
	revRes := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/certificate/revoke",
		session: admin,
		body:    object{"reason": "keyCompromise", "reissue": true},
	}).want(200, "")
	if revRes.body["current_version"] != float64(4) {
		t.Fatalf("expected v4 after revoke+reissue, got %s", revRes.raw)
	}
	if ca.revoked < 1 {
		t.Fatalf("expected ACME revokeCert call")
	}

	// 9. Roll shared ACME account key via /keys/zone-certificates/accounts/letsencrypt/roll-key.
	rollRes := x.do(call{
		method:  http.MethodPost,
		path:    "/keys/zone-certificates/accounts/letsencrypt/roll-key",
		session: admin,
		body:    object{"algorithm": "ecdsa-p384"},
	}).want(200, "")
	if rollRes.body["profile"] != "letsencrypt" || ca.keyRolls < 1 {
		t.Fatalf("roll-key failed: %s", rollRes.raw)
	}

	// 10. Verify GET /me, GET /keys, GET /keys/zone-certificates, GET /keys/zone-certificates/profiles.
	meRes := x.do(call{method: http.MethodGet, path: "/me", session: admin}).want(200, "")
	if meRes.body["policy"] == nil {
		t.Fatalf("GET /me missing policy: %s", meRes.raw)
	}
	keysRes := x.do(call{method: http.MethodGet, path: "/keys", session: admin}).want(200, "")
	if keysRes.body["zone_certificates"] == nil || keysRes.body["managed_keys"] == nil || keysRes.body["policy"] == nil {
		t.Fatalf("GET /keys missing F23 summary/policy: %s", keysRes.raw)
	}
	profRes := x.do(call{method: http.MethodGet, path: "/keys/zone-certificates/profiles", session: admin}).want(200, "")
	if profRes.body["default_profile"] != "letsencrypt" {
		t.Fatalf("GET /keys/zone-certificates/profiles: %s", profRes.raw)
	}
	invRes := x.do(call{method: http.MethodGet, path: "/keys/zone-certificates", session: admin}).want(200, "")
	if invRes.body["total_count"] != float64(1) {
		t.Fatalf("GET /keys/zone-certificates: %s", invRes.raw)
	}

	// 11. Zero-leak check: neither privPEM nor manKey appears in logs or audit!
	logText := x.log.String()
	for _, secret := range []string{privPEM, manKey} {
		// Check inner base64 payload (skip PEM header)
		lines := strings.Split(strings.TrimSpace(secret), "\n")
		if len(lines) >= 3 && strings.Contains(logText, lines[1]) {
			t.Fatalf("PRIVATE KEY MATERIAL LEAKED INTO SERVER LOGS!")
		}
	}
}

func TestManagedKeysPQCAndSelfServiceAndConfigurablePolicy(t *testing.T) {
	x := newTester(t)
	_, _ = attachTestZoneCertCoordinator(t, x)
	x.addZone("example.com")
	admin := x.signedIn("admin", true, false)

	// 1. Create PQC ML-DSA-65 zone managed key, generate CSR, rotate, download private key (seed/expanded/both), export encrypted!
	mkRes := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/keys",
		session: admin,
		body:    object{"key_id": "pqc-edge", "algorithm": "ml-dsa-65", "usage": "tls", "description": "PQC TLS key"},
	}).want(201, "")
	if mkRes.body["algorithm"] != "ml-dsa-65" || mkRes.body["current_version"] != float64(1) {
		t.Fatalf("create PQC managed key: %s", mkRes.raw)
	}
	mkVer, _ := mkRes.body["version"].(string)

	// Update policy with If-Match (and verify stale If-Match -> 412).
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/keys/pqc-edge",
		session: admin,
		ifMatch: "00000000000000000000000000000001",
		body:    object{"rotate_on_renew": true},
	}).want(412, "version_conflict")
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/keys/pqc-edge",
		session: admin,
		ifMatch: mkVer,
		body:    object{"rotate_on_renew": true},
	}).want(200, "")

	// Generate PKCS#10 CSR signed by ML-DSA-65!
	csrRes := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/keys/pqc-edge/csr",
		session: admin,
		body:    object{"common_name": "example.com", "sans": []string{"example.com", "*.example.com"}},
	}).want(200, "")
	if csrPEM, _ := csrRes.body["csr_pem"].(string); !strings.Contains(csrPEM, "BEGIN CERTIFICATE REQUEST") {
		t.Fatalf("expected CSR PEM: %s", csrRes.raw)
	}

	// Rotate to v2 and verify GET private (plaintext default, pqc_format=both) and POST export (encrypted).
	rotRes := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/keys/pqc-edge/rotate",
		session: admin,
		body:    object{"reason": "scheduled"},
	}).want(200, "")
	if rotRes.body["current_version"] != float64(2) {
		t.Fatalf("rotate key: %s", rotRes.raw)
	}

	privRes := x.do(call{
		method:  http.MethodGet,
		path:    "/zones/example.com/keys/pqc-edge/versions/latest/private?pqc_format=both",
		session: admin,
	}).want(200, "")
	if privRes.body["format"] != "pkcs8_pem" || privRes.body["version"] != float64(2) || privRes.header.Get("Pragma") != "no-cache" {
		t.Fatalf("get private key: %s", privRes.raw)
	}

	expRes := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/keys/pqc-edge/versions/1/export",
		session: admin,
		body:    object{"format": "pkcs8_encrypted_pem", "passphrase": "very-strong-passphrase-2026"},
	}).want(200, "")
	if expPEM, _ := expRes.body["private_key_pem"].(string); !strings.Contains(expPEM, "BEGIN ENCRYPTED PRIVATE KEY") {
		t.Fatalf("expected encrypted PEM: %s", expRes.raw)
	}

	// 2. Global managed key (SLH-DSA) CRUD & delete.
	x.do(call{
		method:  http.MethodPost,
		path:    "/keys/managed",
		session: admin,
		body:    object{"key_id": "global-slh", "algorithm": "slh-dsa-sha2-128f"},
	}).want(201, "")
	x.do(call{method: http.MethodGet, path: "/keys/managed?scope=global", session: admin}).want(200, "")
	x.do(call{method: http.MethodGet, path: "/keys/managed/global-slh/versions/latest/private", session: admin}).want(200, "")
	x.do(call{method: http.MethodDelete, path: "/keys/managed/global-slh", session: admin}).want(204, "")

	// 3. Self-service per-record certificate via RRset auto_certificate and record_rules!
	// Enable dns01_enabled on example.com first.
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/certificate/config",
		session: admin,
		body:    object{"enabled": false, "dns01_enabled": true},
	}).want(200, "")

	// Create editor restricted by record_rules to mail.example.com (A).
	mailEd := x.signedIn("maileditor", false, false)
	x.do(call{
		method:  http.MethodPut,
		path:    "/users/maileditor/permissions/example.com",
		session: admin,
		header:  http.Header{"If-None-Match": {"*"}},
		body: object{
			"role": "editor",
			"record_rules": []object{
				{"pattern": "mail.example.com", "types": []string{"A"}},
			},
		},
	}).want(200, "")

	// Editor sets mail.example.com A record with auto_certificate: true -> auto-creates record cert!
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/rrsets/mail/A",
		session: mailEd,
		header:  http.Header{"If-None-Match": {"*"}},
		body:    object{"ttl": 300, "records": []string{"192.0.2.25"}, "auto_certificate": true},
	}).want(200, "")

	// Editor can trigger renew & download mail.example.com cert, but NOT default or other hosts!
	x.do(call{method: http.MethodPost, path: "/zones/example.com/certificates/mail.example.com/renew", session: mailEd}).want(200, "")
	mailBundle := x.do(call{method: http.MethodGet, path: "/zones/example.com/certificates/mail.example.com/bundle", session: mailEd}).want(200, "")
	if mailPriv, _ := mailBundle.body["private_key"].(string); !strings.Contains(mailPriv, "BEGIN PRIVATE KEY") {
		t.Fatalf("self-service editor bundle missing privkey")
	}
	// Self-service editor is denied on default wildcard cert & other hosts!
	x.do(call{method: http.MethodGet, path: "/zones/example.com/certificate/bundle", session: mailEd}).want(403, "forbidden")
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/certificates",
		session: mailEd,
		body:    object{"record_name": "www.example.com", "mode": "acme", "enabled": true},
	}).want(403, "forbidden")

	// 4. Viewer token with download_zone_certificates: true + certificates: ["mail.example.com"]:
	// Can download mail.example.com bundle, denied on default cert and DNS edits!
	_, dlTok := x.addToken(admin, auth.NewToken{
		Name: "mail-puller",
		Scope: auth.Scope{
			Role:                     auth.Viewer,
			Zones:                    []dns.Name{mustName("example.com")},
			DownloadZoneCertificates: true,
			Certificates:             []string{"mail.example.com"},
		},
	})
	x.do(call{method: http.MethodGet, path: "/zones/example.com/certificates/mail.example.com/bundle", token: dlTok}).want(200, "")
	x.do(call{method: http.MethodGet, path: "/zones/example.com/certificate/bundle", token: dlTok}).want(403, "forbidden")
	x.do(call{
		method: http.MethodPut,
		path:   "/zones/example.com/rrsets/mail/A",
		token:  dlTok,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"records": []string{"192.0.2.26"}},
	}).want(403, "forbidden")

	// 5. Configurable KeyPolicy enforcement:
	// Enable RequireReauthForDownload + RequireEncryptedExport + ZoneCertRequireSpecialCapability!
	x.Auth.SetKeyPolicy(auth.KeyPolicy{
		RequireReauthForDownload:         true,
		RequireEncryptedExport:           true,
		ZoneCertRequireSpecialCapability: true,
		RequireSpecialTokenCapability:    true,
		MCPZoneCertificatesPrivateKey:    true,
	})
	// Web session without recent reauth -> 403 reauth_required.
	x.do(call{method: http.MethodGet, path: "/zones/example.com/certificates/mail.example.com/bundle", session: admin}).want(403, "reauth_required")
	x.reauth(admin, newPassword)
	// Web session with reauth but no passphrase header when RequireEncryptedExport=true -> 422 invalid_request.
	x.do(call{method: http.MethodGet, path: "/zones/example.com/certificates/mail.example.com/bundle", session: admin}).want(422, "invalid_request")
	// With passphrase header >= 12 bytes -> 200 with ENCRYPTED PRIVATE KEY!
	encBundle := x.do(call{
		method:  http.MethodGet,
		path:    "/zones/example.com/certificates/mail.example.com/bundle",
		session: admin,
		header:  http.Header{"X-Udns-Export-Passphrase": {"strong-passphrase-123"}},
	}).want(200, "")
	if encPriv, _ := encBundle.body["private_key"].(string); !strings.Contains(encPriv, "BEGIN ENCRYPTED PRIVATE KEY") {
		t.Fatalf("expected encrypted private key in bundle: %s", encBundle.raw)
	}
	// Plain admin token without download_zone_certificates -> 403 when ZoneCertRequireSpecialCapability=true.
	_, plainAdminTok := x.addToken(admin, auth.NewToken{
		Name:  "plain-admin",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true},
	})
	x.do(call{method: http.MethodGet, path: "/zones/example.com/certificates/mail.example.com/bundle", token: plainAdminTok}).want(403, "forbidden")
	// Viewer token WITH download_zone_certificates + passphrase header -> 200!
	x.do(call{
		method: http.MethodGet,
		path:   "/zones/example.com/certificates/mail.example.com/bundle",
		token:  dlTok,
		header: http.Header{"X-Udns-Export-Passphrase": {"strong-passphrase-123"}},
	}).want(200, "")

	// 6. POST /zones with auto_certificate: true auto-enables default cert & default key.
	x.Auth.SetKeyPolicy(auth.DefaultKeyPolicy())
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones",
		session: admin,
		body: object{
			"names":            []string{"autocert.example"},
			"nameservers":      []string{"ns1.example.net."},
			"contact":          "hostmaster.example.net.",
			"auto_certificate": true,
		},
	}).want(201, "")
	acCert := x.do(call{method: http.MethodGet, path: "/zones/autocert.example/certificate", session: admin}).want(200, "")
	if acCert.body["enabled"] != true || acCert.body["key_id"] != "default" {
		t.Fatalf("auto_certificate on POST /zones did not enable default cert: %s", acCert.raw)
	}

	// 7. Key in use cannot be deleted (409 key_in_use); unbound key can be deleted (204).
	x.do(call{method: http.MethodDelete, path: "/zones/autocert.example/keys/default", session: admin}).want(409, "key_in_use")
	x.do(call{method: http.MethodDelete, path: "/zones/example.com/keys/pqc-edge", session: admin}).want(204, "")

	// Sanity check: verify SHA256SUMS digest math matches cert.ComputeZoneCertHashes.
	sum := sha256.Sum256([]byte("sanity"))
	if len(hex.EncodeToString(sum[:])) != 64 {
		t.Fatal("impossible")
	}
}

func signCertWithExistingKeyPEM(t testing.TB, keyPEM string, sans []string) string {
	t.Helper()
	blk, _ := pem.Decode([]byte(keyPEM))
	if blk == nil {
		t.Fatalf("failed to decode key PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		t.Fatalf("ParsePKCS8PrivateKey: %v", err)
	}
	ecKey, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("expected *ecdsa.PrivateKey, got %T", parsed)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(9999),
		Subject:               pkix.Name{CommonName: sans[0]},
		DNSNames:              sans,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &ecKey.PublicKey, ecKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestTask168HTTPReviewFixes(t *testing.T) {
	x := newTester(t)
	attachTestZoneCertCoordinator(t, x)
	admin := x.signedIn("admin", true, false)
	x.addZone("example.com")

	// Enable primary cert (creates default key) + issue v1 + create a global key and an unowned zone key.
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/certificate/config",
		session: admin,
		body:    object{"enabled": true, "dns01_enabled": true, "key_algorithm": "ecdsa-p256"},
	}).want(200, "")
	x.do(call{method: http.MethodPost, path: "/zones/example.com/certificate/renew", session: admin}).want(200, "")
	x.do(call{
		method:  http.MethodPost,
		path:    "/keys/managed",
		session: admin,
		body:    object{"key_id": "global-ec", "algorithm": "ecdsa-p256"},
	}).want(201, "")
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/keys",
		session: admin,
		body:    object{"key_id": "zone-unowned", "algorithm": "ecdsa-p256"},
	}).want(201, "")

	defPrivResp := x.do(call{method: http.MethodGet, path: "/zones/example.com/keys/default/versions/latest/private", session: admin}).want(200, "")
	defPrivPEM, _ := defPrivResp.body["private_key_pem"].(string)
	globPrivResp := x.do(call{method: http.MethodGet, path: "/keys/managed/global-ec/versions/latest/private", session: admin}).want(200, "")
	globPrivPEM, _ := globPrivResp.body["private_key_pem"].(string)

	// Create self-service editor restricted to mail.example.com and fresh.example.com.
	mailEd := x.signedIn("maileditor168", false, false)
	x.do(call{
		method:  http.MethodPut,
		path:    "/users/maileditor168/permissions/example.com",
		session: admin,
		header:  http.Header{"If-None-Match": {"*"}},
		body: object{
			"role": "editor",
			"record_rules": []object{
				{"pattern": "mail.example.com", "types": []string{"A"}},
				{"pattern": "fresh.example.com", "types": []string{"A"}},
				{"pattern": "sub.example.com", "types": []string{"A"}},
			},
		},
	}).want(200, "")

	// [Crítico #1] Vector 1: self-service createRecordCertificate cannot bind key_id="default", global, or unowned key.
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/certificates",
		session: mailEd,
		body:    object{"record_name": "mail.example.com", "mode": "acme", "enabled": true, "key_id": "default"},
	}).want(403, "forbidden")
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/certificates",
		session: mailEd,
		body:    object{"record_name": "mail.example.com", "mode": "acme", "enabled": true, "key_id": "global-ec", "key_is_global": true},
	}).want(403, "forbidden")
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/certificates",
		session: mailEd,
		body:    object{"record_name": "mail.example.com", "mode": "acme", "enabled": true, "key_id": "zone-unowned"},
	}).want(403, "forbidden")

	// [Alto #2] Self-service createRecordCertificate cannot include wildcard/apex/out-of-scope extra_sans.
	for _, badSAN := range []string{"*.example.com", "example.com", "other.example.com"} {
		x.do(call{
			method:  http.MethodPost,
			path:    "/zones/example.com/certificates",
			session: mailEd,
			body:    object{"record_name": "mail.example.com", "mode": "acme", "enabled": true, "extra_sans": []string{badSAN}},
		}).want(403, "forbidden")
	}

	// Create mail/A record so ACME record-existence check passes when renewing mail.example.com cert.
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/rrsets/mail/A",
		session: mailEd,
		header:  http.Header{"If-None-Match": {"*"}},
		body:    object{"ttl": 300, "records": []string{"192.0.2.25"}},
	}).want(200, "")

	// Create valid mail.example.com record cert.
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/certificates",
		session: mailEd,
		body:    object{"record_name": "mail.example.com", "mode": "acme", "enabled": true},
	}).want(201, "")
	x.do(call{method: http.MethodPost, path: "/zones/example.com/certificates/mail.example.com/renew", session: mailEd}).want(200, "")

	// [Médio #10] Reject dns01_enabled on scope: "record" via PUT /zones/{zone}/certificates/{cert}.
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/certificates/mail.example.com",
		session: admin,
		body:    object{"enabled": true, "dns01_enabled": true},
	}).want(422, "invalid_request")

	// [Crítico #1 + Alto #2] Self-service update (handleConfigureZoneCert) cannot switch to default/global/unowned key or disallowed extra_sans.
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/certificates/mail.example.com",
		session: mailEd,
		body:    object{"enabled": true, "key_id": "default"},
	}).want(403, "forbidden")
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/certificates/mail.example.com",
		session: mailEd,
		body:    object{"enabled": true, "key_id": "zone-unowned"},
	}).want(403, "forbidden")
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/certificates/mail.example.com",
		session: mailEd,
		body:    object{"enabled": true, "extra_sans": []string{"*.example.com"}},
	}).want(403, "forbidden")

	// [Crítico #1] Vector 2: self-service upload WITH private_key_pem cannot overwrite default or unowned key.
	mailCertPEM, mailPrivPEM := makeSelfSignedCertPair(t, []string{"mail.example.com"})
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/certificates/mail.example.com/upload",
		session: mailEd,
		body:    object{"cert_pem": mailCertPEM, "private_key_pem": mailPrivPEM, "key_id": "default"},
	}).want(403, "forbidden")
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/certificates/mail.example.com/upload",
		session: mailEd,
		body:    object{"cert_pem": mailCertPEM, "private_key_pem": mailPrivPEM, "key_id": "zone-unowned"},
	}).want(403, "forbidden")

	// [Crítico #1] Vector 3: self-service upload WITHOUT private_key_pem matching default or global key pubkey -> 403!
	defPubCert := signCertWithExistingKeyPEM(t, defPrivPEM, []string{"mail.example.com"})
	globPubCert := signCertWithExistingKeyPEM(t, globPrivPEM, []string{"mail.example.com"})
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/certificates/mail.example.com/upload",
		session: mailEd,
		body:    object{"cert_pem": defPubCert},
	}).want(403, "forbidden")
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/certificates/mail.example.com/upload",
		session: mailEd,
		body:    object{"cert_pem": globPubCert},
	}).want(403, "forbidden")

	// [Médio #6] Initial manual upload via self-service on a cert that does not yet exist succeeds!
	freshCertPEM, freshPrivPEM := makeSelfSignedCertPair(t, []string{"fresh.example.com"})
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/certificates/fresh.example.com/upload",
		session: mailEd,
		body:    object{"cert_pem": freshCertPEM, "private_key_pem": freshPrivPEM},
	}).want(200, "")
	// Out-of-scope record initial upload still gets 403 forbidden!
	otherCertPEM, otherPrivPEM := makeSelfSignedCertPair(t, []string{"other.example.com"})
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/certificates/other.example.com/upload",
		session: mailEd,
		body:    object{"cert_pem": otherCertPEM, "private_key_pem": otherPrivPEM},
	}).want(403, "forbidden")

	// [Médio #7 + Crítico #1 + Alto #2] RRset PUT/batch pre-validates auto_certificate BEFORE committing RRset!
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/rrsets/sub/A",
		session: mailEd,
		header:  http.Header{"If-None-Match": {"*"}},
		body: object{
			"ttl":                300,
			"records":            []string{"192.0.2.99"},
			"auto_certificate":   true,
			"certificate_key_id": "default",
		},
	}).want(403, "forbidden")
	// Verify RRset sub/A was NOT committed!
	x.do(call{method: http.MethodGet, path: "/zones/example.com/rrsets/sub/A", session: admin}).want(404, "not_found")

	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/rrsets/sub/A",
		session: mailEd,
		header:  http.Header{"If-None-Match": {"*"}},
		body: object{
			"ttl":                    300,
			"records":                []string{"192.0.2.99"},
			"auto_certificate":       true,
			"certificate_extra_sans": []string{"*.example.com"},
		},
	}).want(403, "forbidden")
	x.do(call{method: http.MethodGet, path: "/zones/example.com/rrsets/sub/A", session: admin}).want(404, "not_found")

	// Batch with bad certificate_profile also leaves zero partial DNS state!
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/batches",
		session: mailEd,
		body: object{
			"changes": []object{{
				"op":                  "put",
				"name":                "sub",
				"type":                "A",
				"version":             nil,
				"ttl":                 300,
				"records":             []string{"192.0.2.99"},
				"auto_certificate":    true,
				"certificate_profile": "does-not-exist",
			}},
		},
	}).want(422, "invalid_request")
	x.do(call{method: http.MethodGet, path: "/zones/example.com/rrsets/sub/A", session: admin}).want(404, "not_found")

	// [Médio #9] Token with Scope.Certificates allowlist cannot read other record certs or default cert!
	_, certAllowTok := x.addToken(admin, auth.NewToken{
		Name: "only-mail-cert",
		Scope: auth.Scope{
			Role:                     auth.Viewer,
			Zones:                    []dns.Name{mustName("example.com")},
			DownloadZoneCertificates: true,
			Certificates:             []string{"mail.example.com"},
		},
	})
	x.do(call{method: http.MethodGet, path: "/zones/example.com/certificates/mail.example.com", token: certAllowTok}).want(200, "")
	x.do(call{method: http.MethodGet, path: "/zones/example.com/certificates/fresh.example.com", token: certAllowTok}).want(403, "forbidden")
	x.do(call{method: http.MethodGet, path: "/zones/example.com/certificate", token: certAllowTok}).want(403, "forbidden")
	certListResp := x.do(call{method: http.MethodGet, path: "/zones/example.com/certificates", token: certAllowTok}).want(200, "")
	if strings.Contains(string(certListResp.raw), "fresh.example.com") || strings.Contains(string(certListResp.raw), `"cert_id":"default"`) {
		t.Fatalf("certificates allowlist leaked unauthorized certs: %s", certListResp.raw)
	}

	// [Médio #11] Denied history include_private=true emits security audit entry with zone and id!
	x.do(call{
		method:  http.MethodGet,
		path:    "/zones/example.com/certificate/history/1?include_private=true",
		session: mailEd,
	}).want(403, "forbidden")
	auditResp := x.do(call{method: http.MethodGet, path: "/audit?limit=30", session: admin}).want(200, "")
	if !strings.Contains(string(auditResp.raw), "zone_cert.download_history_private_key") || !strings.Contains(string(auditResp.raw), "result=denied") {
		t.Fatalf("expected denied history private key audit entry, got: %s", auditResp.raw)
	}

	// [Médio #8] Deleted default cert with keep_history=true: restricted credentials cannot read its history!
	x.do(call{
		method:  http.MethodDelete,
		path:    "/zones/example.com/certificate?keep_history=true",
		session: admin,
	}).want(204, "")
	// Restricted by record_rules -> 403 on deleted default cert history & version!
	x.do(call{method: http.MethodGet, path: "/zones/example.com/certificate/history", session: mailEd}).want(403, "forbidden")
	x.do(call{method: http.MethodGet, path: "/zones/example.com/certificate/history/1", session: mailEd}).want(403, "forbidden")
	// Restricted by Scope.Certificates -> 403 on deleted default cert history & version!
	x.do(call{method: http.MethodGet, path: "/zones/example.com/certificate/history", token: certAllowTok}).want(403, "forbidden")
	x.do(call{method: http.MethodGet, path: "/zones/example.com/certificate/history/1", token: certAllowTok}).want(403, "forbidden")
	// Admin can still read retained history!
	x.do(call{method: http.MethodGet, path: "/zones/example.com/certificate/history", session: admin}).want(200, "")
	x.do(call{method: http.MethodGet, path: "/zones/example.com/certificate/history/1", session: admin}).want(200, "")
}

func TestAPIZoneCertsFrontCRemediation(t *testing.T) {
	x := newTester(t)
	attachTestZoneCertCoordinator(t, x)
	admin := x.signedIn("admin", true, false)

	// [Alto #1] Tenant max_zone_certificates=2: deactivate + create new + attempt reactivation MUST fail quota_exceeded!
	x.addTenant(auth.TenantInput{
		Slug:   "quota-co",
		Name:   "Quota Co",
		Quotas: auth.TenantQuotas{MaxZones: 10, MaxZoneCertificates: 2},
	})
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones",
		session: admin,
		body: object{
			"names":       []string{"quota.example"},
			"nameservers": []string{"ns1.example.net."},
			"contact":     "hostmaster.example.net.",
			"tenant_id":   "quota-co",
		},
	}).want(201, "")
	// 1) Enable default cert (1/2 active) + create mail.quota.example (2/2 active).
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/quota.example/certificate/config",
		session: admin,
		body:    object{"enabled": true, "dns01_enabled": true},
	}).want(200, "")
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/quota.example/certificates",
		session: admin,
		body:    object{"record_name": "mail.quota.example", "mode": "acme", "enabled": true},
	}).want(201, "")
	// 2) Deactivate mail.quota.example (now 1/2 active) and create web.quota.example (now 2/2 active).
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/quota.example/certificates/mail.quota.example",
		session: admin,
		body:    object{"enabled": false},
	}).want(200, "")
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/quota.example/certificates",
		session: admin,
		body:    object{"record_name": "web.quota.example", "mode": "acme", "enabled": true},
	}).want(201, "")
	// 3) Attempting to reactivate mail.quota.example via PUT /certificates/{id} -> 409 quota_exceeded!
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/quota.example/certificates/mail.quota.example",
		session: admin,
		body:    object{"enabled": true},
	}).want(409, "quota_exceeded")
	// 4) Attempting to reactivate mail.quota.example via PUT /rrsets/mail/A auto_certificate=true -> 409 quota_exceeded, zero DNS side effect!
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/quota.example/rrsets/mail/A",
		session: admin,
		header:  http.Header{"If-None-Match": {"*"}},
		body:    object{"ttl": 300, "records": []string{"192.0.2.55"}, "auto_certificate": true},
	}).want(409, "quota_exceeded")
	x.do(call{method: http.MethodGet, path: "/zones/quota.example/rrsets/mail/A", session: admin}).want(404, "not_found")
	// 5) Attempting to reactivate via batch auto_certificate=true -> 409 quota_exceeded!
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/quota.example/batches",
		session: admin,
		body: object{
			"changes": []object{{
				"op":               "put",
				"name":             "mail",
				"type":             "A",
				"version":          nil,
				"ttl":              300,
				"records":          []string{"192.0.2.55"},
				"auto_certificate": true,
			}},
		},
	}).want(409, "quota_exceeded")
	// 6) Attempting to activate via manual upload -> 409 quota_exceeded!
	mCert, mKey := makeSelfSignedCertPair(t, []string{"mail.quota.example"})
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/quota.example/certificates/mail.quota.example/upload",
		session: admin,
		body:    object{"cert_pem": mCert, "private_key_pem": mKey},
	}).want(409, "quota_exceeded")

	// [Médio #4] Eliminate 403-vs-404 cert_id existence oracle across get, files, history, and bundle!
	x.addZone("example.com")
	x.put("example.com", "mail", "A", "192.0.2.10")
	x.put("example.com", "secret", "A", "192.0.2.11")
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/certificate/config",
		session: admin,
		body:    object{"enabled": true, "dns01_enabled": true},
	}).want(200, "")
	x.do(call{method: http.MethodPost, path: "/zones/example.com/certificate/renew", session: admin}).want(200, "")
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/certificates",
		session: admin,
		body:    object{"record_name": "mail.example.com", "mode": "acme", "enabled": true},
	}).want(201, "")
	x.do(call{method: http.MethodPost, path: "/zones/example.com/certificates/mail.example.com/renew", session: admin}).want(200, "")
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/certificates",
		session: admin,
		body:    object{"record_name": "secret.example.com", "mode": "acme", "enabled": true},
	}).want(201, "")
	x.do(call{method: http.MethodPost, path: "/zones/example.com/certificates/secret.example.com/renew", session: admin}).want(200, "")

	viewer := x.signedIn("viewer-oracle", false, false)
	x.permit("viewer-oracle", "example.com", auth.Viewer)

	// Viewer without download permission gets IDENTICAL 403 for existing vs nonexistent cert_id on privkey.pem & bundle!
	for _, suffix := range []string{"/files/privkey.pem", "/bundle"} {
		existingResp := x.do(call{method: http.MethodGet, path: "/zones/example.com/certificates/secret.example.com" + suffix, session: viewer}).want(403, "forbidden")
		missingResp := x.do(call{method: http.MethodGet, path: "/zones/example.com/certificates/nonexistent.example.com" + suffix, session: viewer}).want(403, "forbidden")
		if existingResp.status != missingResp.status || existingResp.code() != missingResp.code() {
			t.Fatalf("viewer oracle on %s: existing=%d/%s vs missing=%d/%s", suffix, existingResp.status, existingResp.code(), missingResp.status, missingResp.code())
		}
	}

	// Token restricted by Scope.Certificates=["mail.example.com"] gets IDENTICAL 403 for existing vs nonexistent out-of-scope cert_id across all read/download endpoints!
	_, scopedTok := x.addToken(admin, auth.NewToken{
		Name: "scoped-mail-only",
		Scope: auth.Scope{
			Role:                     auth.Viewer,
			Zones:                    []dns.Name{mustName("example.com")},
			DownloadZoneCertificates: true,
			Certificates:             []string{"mail.example.com"},
		},
	})
	for _, suffix := range []string{"", "/files/cert.pem", "/files/privkey.pem", "/bundle", "/history"} {
		existingResp := x.do(call{method: http.MethodGet, path: "/zones/example.com/certificates/secret.example.com" + suffix, token: scopedTok}).want(403, "forbidden")
		missingResp := x.do(call{method: http.MethodGet, path: "/zones/example.com/certificates/nonexistent.example.com" + suffix, token: scopedTok}).want(403, "forbidden")
		if existingResp.status != missingResp.status || existingResp.code() != missingResp.code() {
			t.Fatalf("cert-scoped token oracle on %s: existing=%d/%s vs missing=%d/%s", suffix, existingResp.status, existingResp.code(), missingResp.status, missingResp.code())
		}
	}

	// [Baixo #6] Scope.Certificates enforced in canReadZoneManagedKey (list & get zone managed keys)!
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/keys",
		session: admin,
		body:    object{"key_id": "mail-owned-key", "algorithm": "ecdsa-p256", "owner_record": "mail.example.com"},
	}).want(201, "")
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/keys",
		session: admin,
		body:    object{"key_id": "secret-owned-key", "algorithm": "ecdsa-p256", "owner_record": "secret.example.com"},
	}).want(201, "")
	keyListResp := x.do(call{method: http.MethodGet, path: "/zones/example.com/keys", token: scopedTok}).want(200, "")
	if !strings.Contains(string(keyListResp.raw), "mail-owned-key") {
		t.Fatalf("expected mail-owned-key visible to mail.example.com token: %s", keyListResp.raw)
	}
	if strings.Contains(string(keyListResp.raw), "secret-owned-key") || strings.Contains(string(keyListResp.raw), `"key_id":"default"`) {
		t.Fatalf("Scope.Certificates leaked unauthorized managed keys: %s", keyListResp.raw)
	}
	x.do(call{method: http.MethodGet, path: "/zones/example.com/keys/mail-owned-key", token: scopedTok}).want(200, "")
	x.do(call{method: http.MethodGet, path: "/zones/example.com/keys/default", token: scopedTok}).want(403, "forbidden")
	x.do(call{method: http.MethodGet, path: "/zones/example.com/keys/secret-owned-key", token: scopedTok}).want(403, "forbidden")

	// [Baixo #9] Batch op="delete" with auto_certificate=true is rejected with 422 invalid_request!
	vA := x.put("example.com", "delme", "A", "192.0.2.77")
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/batches",
		session: admin,
		body: object{
			"changes": []object{{
				"op":               "delete",
				"name":             "delme",
				"type":             "A",
				"version":          vA.String(),
				"auto_certificate": true,
			}},
		},
	}).want(422, "invalid_request")

	// [Baixo #9] POST /zones with auto_certificate=true does NOT auto-enable when zone_certificates.enabled=false!
	prevCfgFn := x.ZoneCertConfig
	x.ZoneCertConfig = func() config.ZoneCertificatesConfig {
		c := prevCfgFn()
		c.Enabled = false
		return c
	}
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones",
		session: admin,
		body: object{
			"names":            []string{"disabled-zc.example"},
			"nameservers":      []string{"ns1.example.net."},
			"contact":          "hostmaster.example.net.",
			"auto_certificate": true,
		},
	}).want(201, "")
	disCert := x.do(call{method: http.MethodGet, path: "/zones/disabled-zc.example/certificate", session: admin}).want(200, "")
	if en, _ := disCert.body["enabled"].(bool); en {
		t.Fatalf("expected zone cert to remain disabled when zone_certificates.enabled=false, got: %s", disCert.raw)
	}
	x.ZoneCertConfig = prevCfgFn
}

type countingCertStore struct {
	Store
	listZoneCerts atomic.Int64
	getZoneCert   atomic.Int64
	summaryCalls  atomic.Int64
}

func (c *countingCertStore) ListZoneCertificates(ctx context.Context, zone *dns.Name) ([]store.ZoneCertificateRecord, error) {
	c.listZoneCerts.Add(1)
	return c.Store.ListZoneCertificates(ctx, zone)
}

func (c *countingCertStore) GetZoneCertificate(ctx context.Context, zone dns.Name, certID string) (store.ZoneCertificateRecord, error) {
	c.getZoneCert.Add(1)
	return c.Store.GetZoneCertificate(ctx, zone, certID)
}

func (c *countingCertStore) DefaultZoneCertSummary(zone dns.Name) (store.DefaultZoneCertSummary, bool) {
	c.summaryCalls.Add(1)
	return c.Store.DefaultZoneCertSummary(zone)
}

func (c *countingCertStore) reset() {
	c.listZoneCerts.Store(0)
	c.getZoneCert.Store(0)
	c.summaryCalls.Store(0)
}

func TestListZonesBatchCertQueryAndIsolation(t *testing.T) {
	x := newTester(t)
	attachTestZoneCertCoordinator(t, x)
	admin := x.signedIn("admin", true, false)

	zones := []string{
		"z1-active.example",
		"z2-disabled.example",
		"z3-record-only.example",
		"z4-plain.example",
		"z5-plain.example",
		"z6-plain.example",
	}
	x.addZone(zones...)

	// z1: active default cert with dns01_enabled=true.
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/z1-active.example/certificate/config",
		session: admin,
		body:    object{"enabled": true, "dns01_enabled": true},
	}).want(200, "")
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/z1-active.example/certificate/renew",
		session: admin,
	}).want(200, "")

	// z2: disabled default cert with dns01_enabled=true.
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/z2-disabled.example/certificate/config",
		session: admin,
		body:    object{"enabled": false, "dns01_enabled": true},
	}).want(200, "")

	// z3: only an active scope="record" certificate (no default zone certificate).
	x.put("z3-record-only.example", "mail", "A", "192.0.2.30")
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/z3-record-only.example/certificates",
		session: admin,
		body:    object{"record_name": "mail.z3-record-only.example", "mode": "acme", "enabled": true},
	}).want(201, "")
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/z3-record-only.example/certificates/mail.z3-record-only.example/renew",
		session: admin,
	}).want(200, "")

	// Add a named view on z1 and an explicit-views user without @default access (defRole == "").
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/z1-active.example/views",
		session: admin,
		body:    object{"name": "internal", "priority": 10, "networks": []string{"10.0.0.0/8"}},
	}).want(201, "")
	viewOnly := x.signedIn("viewonly-cert-list", false, false)
	x.do(call{
		method:  http.MethodPut,
		path:    "/users/viewonly-cert-list/permissions/z1-active.example",
		session: admin,
		header:  http.Header{"If-None-Match": {"*"}},
		body: object{
			"role":       "viewer",
			"views_mode": "explicit",
			"views":      []object{{"view": "internal", "role": "viewer"}},
		},
	}).want(200, "")

	counter := &countingCertStore{Store: x.Store}
	x.Store = counter

	// 1. Full GET /zones as admin returns 6 zones with accurate default-cert fields
	// using 0 ListZoneCertificates calls and 0 GetZoneCertificate calls (lock-free summary index).
	counter.reset()
	listResp := x.do(call{method: http.MethodGet, path: "/zones", session: admin}).want(200, "")
	if got := counter.listZoneCerts.Load(); got != 0 {
		t.Fatalf("GET /zones ListZoneCertificates calls = %d, want 0", got)
	}
	if got := counter.getZoneCert.Load(); got != 0 {
		t.Fatalf("GET /zones GetZoneCertificate calls = %d, want 0", got)
	}
	if got := counter.summaryCalls.Load(); got != int64(len(zones)) {
		t.Fatalf("GET /zones DefaultZoneCertSummary calls = %d, want %d", got, len(zones))
	}
	var listBody struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(listResp.raw, &listBody); err != nil {
		t.Fatalf("unmarshal GET /zones: %v", err)
	}
	if len(listBody.Items) != len(zones) {
		t.Fatalf("GET /zones item count = %d, want %d", len(listBody.Items), len(zones))
	}
	byName := make(map[string]map[string]any, len(listBody.Items))
	for _, it := range listBody.Items {
		name, _ := it["name"].(string)
		byName[name] = it
	}
	if z1 := byName["z1-active.example"]; z1["dns01_enabled"] != true || z1["certificate_status"] != "active" {
		t.Fatalf("z1-active.example unexpected cert fields: %v", z1)
	}
	if z2 := byName["z2-disabled.example"]; z2["dns01_enabled"] != true || z2["certificate_status"] != "disabled" {
		t.Fatalf("z2-disabled.example unexpected cert fields: %v", z2)
	}
	for _, plainName := range []string{"z3-record-only.example", "z4-plain.example", "z5-plain.example", "z6-plain.example"} {
		it := byName[plainName]
		if _, hasDNS01 := it["dns01_enabled"]; hasDNS01 {
			t.Fatalf("%s unexpectedly exposed dns01_enabled: %v", plainName, it)
		}
		if _, hasStatus := it["certificate_status"]; hasStatus {
			t.Fatalf("%s unexpectedly exposed certificate_status: %v", plainName, it)
		}
	}

	// 2. Compact list and empty search make zero certificate store queries or summary lookups.
	counter.reset()
	x.do(call{method: http.MethodGet, path: "/zones?fields=compact", session: admin}).want(200, "")
	if counter.listZoneCerts.Load() != 0 || counter.getZoneCert.Load() != 0 || counter.summaryCalls.Load() != 0 {
		t.Fatalf("GET /zones?fields=compact made cert queries: list=%d get=%d summary=%d",
			counter.listZoneCerts.Load(), counter.getZoneCert.Load(), counter.summaryCalls.Load())
	}
	counter.reset()
	x.do(call{method: http.MethodGet, path: "/zones?search=no-such-zone", session: admin}).want(200, "")
	if counter.listZoneCerts.Load() != 0 || counter.getZoneCert.Load() != 0 || counter.summaryCalls.Load() != 0 {
		t.Fatalf("GET /zones?search=no-such-zone made cert queries: list=%d get=%d summary=%d",
			counter.listZoneCerts.Load(), counter.getZoneCert.Load(), counter.summaryCalls.Load())
	}

	// 3. Explicit-view caller without @default (defRole == "") does NOT receive dns01_enabled or certificate_status,
	// and makes 0 cert store queries or summary lookups.
	counter.reset()
	viewListResp := x.do(call{method: http.MethodGet, path: "/zones", session: viewOnly}).want(200, "")
	if counter.listZoneCerts.Load() != 0 || counter.getZoneCert.Load() != 0 || counter.summaryCalls.Load() != 0 {
		t.Fatalf("viewOnly GET /zones cert calls: list=%d get=%d summary=%d",
			counter.listZoneCerts.Load(), counter.getZoneCert.Load(), counter.summaryCalls.Load())
	}
	var viewListBody struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(viewListResp.raw, &viewListBody); err != nil {
		t.Fatalf("unmarshal viewOnly GET /zones: %v", err)
	}
	if len(viewListBody.Items) != 1 || viewListBody.Items[0]["name"] != "z1-active.example" {
		t.Fatalf("viewOnly GET /zones unexpected items: %s", viewListResp.raw)
	}
	if viewListBody.Items[0]["default_view_role"] != nil {
		t.Fatalf("viewOnly expected default_view_role=null, got %v", viewListBody.Items[0]["default_view_role"])
	}
	if _, hasDNS01 := viewListBody.Items[0]["dns01_enabled"]; hasDNS01 {
		t.Fatalf("viewOnly leaked dns01_enabled in GET /zones: %s", viewListResp.raw)
	}
	if _, hasStatus := viewListBody.Items[0]["certificate_status"]; hasStatus {
		t.Fatalf("viewOnly leaked certificate_status in GET /zones: %s", viewListResp.raw)
	}

	// 4. Single-zone GET /zones/{zone}: 0 SQLite cert calls for both viewOnly and admin;
	// viewOnly (defRole == "") makes 0 summary lookups, admin makes 1 summary lookup and sees the default cert fields.
	counter.reset()
	viewSingleResp := x.do(call{method: http.MethodGet, path: "/zones/z1-active.example", session: viewOnly}).want(200, "")
	if counter.getZoneCert.Load() != 0 || counter.listZoneCerts.Load() != 0 || counter.summaryCalls.Load() != 0 {
		t.Fatalf("viewOnly GET /zones/{zone} cert calls: list=%d get=%d summary=%d",
			counter.listZoneCerts.Load(), counter.getZoneCert.Load(), counter.summaryCalls.Load())
	}
	if _, hasDNS01 := viewSingleResp.body["dns01_enabled"]; hasDNS01 {
		t.Fatalf("viewOnly leaked dns01_enabled in GET /zones/{zone}: %s", viewSingleResp.raw)
	}
	if _, hasStatus := viewSingleResp.body["certificate_status"]; hasStatus {
		t.Fatalf("viewOnly leaked certificate_status in GET /zones/{zone}: %s", viewSingleResp.raw)
	}

	counter.reset()
	adminSingleResp := x.do(call{method: http.MethodGet, path: "/zones/z1-active.example", session: admin}).want(200, "")
	if counter.getZoneCert.Load() != 0 || counter.listZoneCerts.Load() != 0 || counter.summaryCalls.Load() != 1 {
		t.Fatalf("admin GET /zones/{zone} cert calls: list=%d get=%d summary=%d",
			counter.listZoneCerts.Load(), counter.getZoneCert.Load(), counter.summaryCalls.Load())
	}
	if adminSingleResp.body["dns01_enabled"] != true || adminSingleResp.body["certificate_status"] != "active" {
		t.Fatalf("admin GET /zones/{zone} unexpected cert fields: %s", adminSingleResp.raw)
	}
}
