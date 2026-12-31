package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/cert"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func signCSRForTest(t *testing.T, csrPEM string) string {
	t.Helper()
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		t.Fatalf("invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Fatal(err)
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Internal CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(2 * 365 * 24 * time.Hour),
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

func TestSessionReauthenticateAndTokenFlags(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	admin := x.signedIn("admin", true, false)

	// Wrong password fails with 401 invalid_credentials.
	x.do(call{
		method:  post,
		path:    "/session/reauthenticate",
		session: admin,
		body:    object{"password": "wrong password"},
	}).want(401, "invalid_credentials")

	// Valid password returns reauthenticated_until ~5 minutes ahead.
	re := x.do(call{
		method:  post,
		path:    "/session/reauthenticate",
		session: admin,
		body:    object{"password": newPassword},
	}).want(200, "")
	if re.text("reauthenticated_until") == "" {
		t.Fatalf("missing reauthenticated_until: %s", re.raw)
	}

	// Token creation defaults manage_keys and export_private_keys to false.
	defTok := x.do(call{
		method:  post,
		path:    "/tokens",
		session: admin,
		body: object{
			"name":       "default-tok",
			"role":       "administrator",
			"zones":      nil,
			"acme_only":  false,
			"acme_name":  nil,
			"expires_at": nil,
		},
	}).want(201, "")
	tokObj := objectOf(defTok.body["token"])
	if tokObj["manage_keys"] != false || tokObj["export_private_keys"] != false {
		t.Fatalf("expected false defaults: %s", defTok.raw)
	}
	if defTok.header.Get("Pragma") != "no-cache" {
		t.Errorf("Pragma header on token creation: %q", defTok.header.Get("Pragma"))
	}

	// Token creation with opt-in manage_keys and export_private_keys persists and displays them.
	optTok := x.do(call{
		method:  post,
		path:    "/tokens",
		session: admin,
		body: object{
			"name":                "opt-in-tok",
			"role":                "administrator",
			"zones":               nil,
			"acme_only":           false,
			"acme_name":           nil,
			"expires_at":          nil,
			"manage_keys":         true,
			"export_private_keys": true,
		},
	}).want(201, "")
	optObj := objectOf(optTok.body["token"])
	if optObj["manage_keys"] != true || optObj["export_private_keys"] != true {
		t.Fatalf("expected opt-in flags true: %s", optTok.raw)
	}

	// ACME-only token cannot opt in to manage_keys or export_private_keys (rejected by auth).
	x.do(call{
		method:  post,
		path:    "/tokens",
		session: admin,
		body: object{
			"name":        "bad-acme-tok",
			"role":        "editor",
			"zones":       []string{"example.com"},
			"acme_only":   true,
			"acme_name":   nil,
			"expires_at":  nil,
			"manage_keys": true,
		},
	}).want(422, "invalid_request")
}

func TestDNSSECImportAndExportAllFormats(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com", "rsa.example", "ed.example", "other.example")
	admin := x.signedIn("admin", true, false)
	outsider := x.signedIn("outsider", false, false)
	x.permit("outsider", "other.example", auth.Editor)

	_, regularAdminTok := x.addToken(admin, auth.NewToken{Name: "reg", Scope: auth.Scope{Role: auth.Administrator, AllZones: true}})
	_, manageTok := x.addToken(admin, auth.NewToken{Name: "mgr", Scope: auth.Scope{Role: auth.Administrator, AllZones: true, ManageKeys: true}})
	_, exportTok := x.addToken(admin, auth.NewToken{Name: "exp", Scope: auth.Scope{Role: auth.Administrator, AllZones: true, ManageKeys: true, ExportPrivateKeys: true}})

	// Generate an ECDSA P-256 key and encrypt as PKCS#8 PEM to test encrypted import + ds_already_published.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	importPass := "import-secret-passphrase-123"
	encPEM, err := dnssec.EncryptPKCS8PEM(ecDER, []byte(importPass))
	if err != nil {
		t.Fatal(err)
	}

	// Regular admin token without manage_keys: true is refused (403 forbidden).
	x.do(call{
		method:  post,
		path:    "/zones/example.com/dnssec/keys/import",
		token:   regularAdminTok,
		ifMatch: x.dnssec("example.com").DNSSEC.Version.String(),
		body:    object{"private_key": string(encPEM), "passphrase": importPass},
	}).want(403, "forbidden")

	// Wrong passphrase returns 422 invalid_request on passphrase.
	x.do(call{
		method:  post,
		path:    "/zones/example.com/dnssec/keys/import",
		token:   manageTok,
		ifMatch: x.dnssec("example.com").DNSSEC.Version.String(),
		body:    object{"private_key": string(encPEM), "passphrase": "wrong-passphrase-1234"},
	}).want(422, "invalid_request")

	// Import encrypted ECDSA key with ds_already_published=true -> enters active directly.
	imp := x.do(call{
		method:  post,
		path:    "/zones/example.com/dnssec/keys/import",
		token:   manageTok,
		ifMatch: x.dnssec("example.com").DNSSEC.Version.String(),
		body: object{
			"private_key":          string(encPEM),
			"passphrase":           importPass,
			"mode":                 "import",
			"ds_already_published": true,
			"denial":               "nsec3",
		},
	}).want(201, "")
	if imp.text("state") != "active" {
		t.Fatalf("expected active state with ds_already_published=true: %s", imp.raw)
	}
	keys := arrayOf(imp.body["keys"])
	if len(keys) != 1 {
		t.Fatalf("expected 1 key, got %d", len(keys))
	}
	keyID := fmt.Sprint(objectOf(keys[0])["id"])
	if keyID == "" || objectOf(keys[0])["private_status"] != "present" {
		t.Fatalf("unexpected imported key view: %s", imp.raw)
	}

	// Re-importing the exact same key as roll_import triggers 409 key_tag_collision.
	x.do(call{
		method:  post,
		path:    "/zones/example.com/dnssec/keys/import",
		token:   manageTok,
		ifMatch: x.dnssec("example.com").DNSSEC.Version.String(),
		body: object{
			"private_key": string(encPEM),
			"passphrase":  importPass,
			"mode":        "roll_import",
		},
	}).want(409, "key_tag_collision")

	// Import Ed25519 key via roll_import -> enters rolling.
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edDER, err := x509.MarshalPKCS8PrivateKey(edPriv)
	if err != nil {
		t.Fatal(err)
	}
	edPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: edDER}))
	rollImp := x.do(call{
		method:  post,
		path:    "/zones/example.com/dnssec/keys/import",
		token:   manageTok,
		ifMatch: x.dnssec("example.com").DNSSEC.Version.String(),
		body: object{
			"private_key": edPEM,
			"mode":        "roll_import",
		},
	}).want(201, "")
	if rollImp.text("state") != "rolling" {
		t.Fatalf("expected rolling state after roll_import: %s", rollImp.raw)
	}

	// RSA PEM requires explicit algorithm (8 or 10).
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaPEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}))
	x.do(call{
		method:  post,
		path:    "/zones/rsa.example/dnssec/keys/import",
		session: admin,
		ifMatch: x.dnssec("rsa.example").DNSSEC.Version.String(),
		body:    object{"private_key": rsaPEM},
	}).want(422, "invalid_request")
	x.do(call{
		method:  post,
		path:    "/zones/rsa.example/dnssec/keys/import",
		session: admin,
		ifMatch: x.dnssec("rsa.example").DNSSEC.Version.String(),
		body:    object{"private_key": rsaPEM, "algorithm": 8},
	}).want(201, "")

	// Export gating: outsider -> 404 (before 403/reauth); token with manage_keys only -> 403 forbidden.
	// Default KeyPolicy (RequireReauthForDownload=false): web session exports WITHOUT reauth.
	x.do(call{
		method:  post,
		path:    "/zones/example.com/dnssec/keys/" + keyID + "/export",
		session: outsider,
		body:    object{"format": "pkcs8_pem"},
	}).want(404, "not_found")
	x.do(call{
		method:  post,
		path:    "/zones/example.com/dnssec/keys/" + keyID + "/export",
		session: admin,
		body:    object{"format": "pkcs8_pem"},
	}).want(200, "")
	// Hardened KeyPolicy (RequireReauthForDownload=true): web session without reauth -> 403 reauth_required.
	hardened := auth.DefaultKeyPolicy()
	hardened.RequireReauthForDownload = true
	x.Auth.SetKeyPolicy(hardened)
	x.do(call{
		method:  post,
		path:    "/zones/example.com/dnssec/keys/" + keyID + "/export",
		session: admin,
		body:    object{"format": "pkcs8_pem"},
	}).want(403, "reauth_required")
	x.do(call{
		method: post,
		path:   "/zones/example.com/dnssec/keys/" + keyID + "/export",
		token:  manageTok,
		body:   object{"format": "pkcs8_pem"},
	}).want(403, "forbidden")

	// Passphrase shorter than 12 chars is rejected (422).
	x.do(call{
		method: post,
		path:   "/zones/example.com/dnssec/keys/" + keyID + "/export",
		token:  exportTok,
		body:   object{"format": "pkcs8_encrypted_pem", "passphrase": "short"},
	}).want(422, "invalid_request")

	// Export in all 3 formats with export_private_keys token and reauthenticated session.
	exportPass := "export-secret-passphrase-999"
	expEnc := x.do(call{
		method: post,
		path:   "/zones/example.com/dnssec/keys/" + keyID + "/export",
		token:  exportTok,
		body:   object{"format": "pkcs8_encrypted_pem", "passphrase": exportPass},
	}).want(200, "")
	if expEnc.header.Get("Cache-Control") != "no-store" || expEnc.header.Get("Pragma") != "no-cache" {
		t.Errorf("missing no-store/no-cache headers: %v", expEnc.header)
	}
	if !strings.Contains(expEnc.text("private_key"), "BEGIN ENCRYPTED PRIVATE KEY") || expEnc.body["public_key"] != nil {
		t.Fatalf("unexpected encrypted export: %s", expEnc.raw)
	}

	x.reauth(admin, newPassword)
	expBind := x.do(call{
		method:  post,
		path:    "/zones/example.com/dnssec/keys/" + keyID + "/export",
		session: admin,
		body:    object{"format": "bind_private"},
	}).want(200, "")
	if !strings.Contains(expBind.text("private_key"), "Private-key-format: v1.3") || expBind.text("public_key") == "" {
		t.Fatalf("unexpected bind export: %s", expBind.raw)
	}

	// Re-import the exported BIND v1.3 key into ed.example to prove full round-trip fidelity!
	x.do(call{
		method:  post,
		path:    "/zones/ed.example/dnssec/keys/import",
		session: admin,
		ifMatch: x.dnssec("ed.example").DNSSEC.Version.String(),
		body:    object{"private_key": expBind.text("private_key")},
	}).want(201, "")

	expPlain := x.do(call{
		method:  post,
		path:    "/zones/example.com/dnssec/keys/" + keyID + "/export",
		session: admin,
		body:    object{"format": "pkcs8_pem"},
	}).want(200, "")
	if !strings.Contains(expPlain.text("private_key"), "BEGIN PRIVATE KEY") {
		t.Fatalf("unexpected plain export: %s", expPlain.raw)
	}

	// Verify audit_log recorded import and export, and NEVER leaked any private key or passphrase!
	auditPage := x.do(call{method: get, path: "/audit?limit=100", session: admin}).want(200, "")
	logText := x.logged()
	combined := logText + string(auditPage.raw)
	wantParts(t, logText, `"DNSSEC private key imported"`, `"DNSSEC private key exported"`)
	for _, secret := range []string{importPass, exportPass, expPlain.text("private_key"), expBind.text("private_key"), edPEM} {
		if strings.Contains(combined, secret) {
			t.Errorf("secret leaked in logs or audit_log!")
		}
	}
}

func TestTSIGImportUpdateRotateExportAndCallback(t *testing.T) {
	x := newTester(t)
	var callbackCalls atomic.Int32
	x.OnTSIGChange = func(context.Context) { callbackCalls.Add(1) }

	x.addZone("example.com")
	admin := x.signedIn("admin", true, false)
	editor := x.signedIn("ed", false, false)
	x.permit("ed", "example.com", auth.Editor)
	_, manageTok := x.addToken(editor, auth.NewToken{Name: "ed-keys", Scope: auth.Scope{Role: auth.Editor, Zones: []dns.Name{mustName("example.com")}, ManageKeys: true}})
	_, exportTok := x.addToken(editor, auth.NewToken{Name: "ed-exp", Scope: auth.Scope{Role: auth.Editor, Zones: []dns.Name{mustName("example.com")}, ManageKeys: true, ExportPrivateKeys: true}})

	// Short Base64 secret (< 32 bytes for hmac-sha256) rejected per RFC 8945 §8.
	shortSec := base64.StdEncoding.EncodeToString([]byte("too-short-16byte"))
	x.do(call{
		method: post,
		path:   "/zones/example.com/tsig-keys",
		token:  manageTok,
		body: object{
			"name": "shortkey", "algorithm": "hmac-sha256", "acme_only": false, "acme_name": nil, "expires_at": nil,
			"secret": shortSec,
		},
	}).want(422, "invalid_request")

	// Import Base64 secret (>= 32 bytes) with manage_keys token.
	rawImport := make([]byte, 32)
	for i := range rawImport {
		rawImport[i] = byte(i + 1)
	}
	b64Import := base64.StdEncoding.EncodeToString(rawImport)
	impRes := x.do(call{
		method: post,
		path:   "/zones/example.com/tsig-keys",
		token:  manageTok,
		body: object{
			"name": "xfer-key", "algorithm": "hmac-sha256", "acme_only": false, "acme_name": nil, "expires_at": nil,
			"secret": b64Import,
		},
	}).want(201, "")
	if impRes.text("secret") != b64Import {
		t.Fatalf("imported secret mismatch")
	}
	if impRes.header.Get("Pragma") != "no-cache" {
		t.Errorf("expected Pragma: no-cache")
	}
	tk := objectOf(impRes.body["tsig_key"])
	if tk["allow_transfer_eligible"] != true || tk["private_status"] != "present" {
		t.Fatalf("unexpected imported TSIG view: %s", impRes.raw)
	}
	keyID := fmt.Sprint(tk["id"])
	ver := fmt.Sprint(tk["version"])

	// Import via bind_conf (extracting label + algorithm automatically!).
	raw512 := make([]byte, 64)
	for i := range raw512 {
		raw512[i] = byte(100 + i)
	}
	b64512 := base64.StdEncoding.EncodeToString(raw512)
	bindConf := fmt.Sprintf("key \"bindkey.example.com.\" {\n\talgorithm hmac-sha512;\n\tsecret %q;\n};\n", b64512)
	bindRes := x.do(call{
		method:  post,
		path:    "/zones/example.com/tsig-keys",
		session: editor,
		body: object{
			"bind_conf": bindConf, "acme_only": true, "acme_name": nil, "expires_at": nil,
		},
	}).want(201, "")
	bindKey := objectOf(bindRes.body["tsig_key"])
	if bindKey["name"] != "bindkey" || bindKey["algorithm"] != "hmac-sha512" || bindKey["allow_transfer_eligible"] != false {
		t.Fatalf("unexpected bind_conf TSIG key: %s", bindRes.raw)
	}

	// Mutual exclusion: both secret and bind_conf rejected (422).
	x.do(call{
		method:  post,
		path:    "/zones/example.com/tsig-keys",
		session: editor,
		body: object{
			"name": "both", "algorithm": "hmac-sha256", "secret": b64Import, "bind_conf": bindConf,
			"acme_only": false, "acme_name": nil, "expires_at": nil,
		},
	}).want(422, "invalid_request")

	// PUT update changes acme_only to true -> allow_transfer_eligible becomes false, triggers OnTSIGChange!
	updRes := x.do(call{
		method:  put,
		path:    "/zones/example.com/tsig-keys/" + keyID,
		token:   manageTok,
		ifMatch: ver,
		body:    object{"acme_only": true, "acme_name": "app.example.com", "expires_at": nil},
	}).want(200, "")
	if updRes.body["allow_transfer_eligible"] != false || updRes.body["acme_name"] != "app.example.com" {
		t.Fatalf("unexpected updated TSIG view: %s", updRes.raw)
	}
	ver = updRes.text("version")

	// POST rotate with secret:null generates a fresh secret and updates stored secret.
	rotRes := x.do(call{
		method:  post,
		path:    "/zones/example.com/tsig-keys/" + keyID + "/rotate",
		token:   manageTok,
		ifMatch: ver,
		body:    object{"secret": nil},
	}).want(200, "")
	rotSecret := rotRes.text("secret")
	if rotSecret == "" || rotSecret == b64Import {
		t.Fatalf("expected new rotated secret")
	}
	if rotRes.header.Get("Pragma") != "no-cache" {
		t.Errorf("expected Pragma: no-cache on rotate")
	}

	// Export gating: manage_keys-only token refused; export_private_keys token succeeds in both base64 and bind_conf.
	x.do(call{
		method: post,
		path:   "/zones/example.com/tsig-keys/" + keyID + "/export",
		token:  manageTok,
		body:   object{"format": "base64"},
	}).want(403, "forbidden")

	expB64 := x.do(call{
		method: post,
		path:   "/zones/example.com/tsig-keys/" + keyID + "/export",
		token:  exportTok,
		body:   object{"format": "base64"},
	}).want(200, "")
	if expB64.text("secret") != rotSecret || expB64.body["bind_conf"] != nil {
		t.Fatalf("unexpected base64 export: %s", expB64.raw)
	}
	if expB64.header.Get("Pragma") != "no-cache" {
		t.Errorf("expected Pragma: no-cache on export")
	}

	x.reauth(admin, newPassword)
	expBind := x.do(call{
		method:  post,
		path:    "/zones/example.com/tsig-keys/" + keyID + "/export",
		session: admin,
		body:    object{"format": "bind_conf"},
	}).want(200, "")
	if !strings.Contains(expBind.text("bind_conf"), `key "xfer-key.example.com."`) || !strings.Contains(expBind.text("bind_conf"), rotSecret) {
		t.Fatalf("unexpected bind_conf export: %s", expBind.raw)
	}

	if callbackCalls.Load() < 4 {
		t.Errorf("expected OnTSIGChange called >= 4 times, got %d", callbackCalls.Load())
	}

	// Verify no TSIG secret ever leaked to logs.
	logText := x.logged()
	wantParts(t, logText, `"TSIG key imported"`, `"TSIG key updated"`, `"TSIG key rotated"`, `"TSIG key exported"`)
	for _, secret := range []string{b64Import, b64512, rotSecret} {
		if strings.Contains(logText, secret) {
			t.Errorf("TSIG secret leaked in service logs")
		}
	}
}

func TestTLSManagedCSRInstallExportAndACMEErrors(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	x.reauth(admin, newPassword)

	// Initially no certificate installed -> present=false, source=none.
	st0 := x.do(call{method: get, path: "/keys/tls", session: admin}).want(200, "")
	if st0.body["present"] != false || st0.text("source") != cert.SourceNone {
		t.Fatalf("unexpected initial TLS status: %s", st0.raw)
	}

	// ACME actions return 409 acme_not_configured when ACME is not configured.
	x.do(call{method: post, path: "/keys/tls/acme/renew", session: admin}).want(409, "acme_not_configured")
	x.do(call{method: post, path: "/keys/tls/acme/roll-account-key", session: admin}).want(409, "acme_not_configured")

	// Export without certificate -> 409 tls_not_configured.
	x.do(call{
		method:  post,
		path:    "/keys/tls/export",
		session: admin,
		body:    object{"target": "tls", "format": "pkcs8_pem"},
	}).want(409, "tls_not_configured")

	// Complete CSR without pending CSR -> 409 no_pending_csr.
	certPEM, _ := cachedTestTLSPair()
	x.do(call{
		method:  put,
		path:    "/keys/tls/certificate",
		session: admin,
		body:    object{"cert_pem": certPEM, "complete_csr": true},
	}).want(409, "no_pending_csr")

	// Generate pending CSR -> 201 with CSR PEM.
	csrRes := x.do(call{
		method:  post,
		path:    "/keys/tls/csr",
		session: admin,
		body: object{
			"common_name":   "ns1.example.net",
			"sans":          []string{"ns1.example.net", "dns.example.net"},
			"key_algorithm": "ecdsa-p256",
		},
	}).want(201, "")
	csrPEM := csrRes.text("csr_pem")
	if !strings.Contains(csrPEM, "BEGIN CERTIFICATE REQUEST") {
		t.Fatalf("expected CSR PEM: %s", csrRes.raw)
	}

	// Sign CSR and install via complete_csr=true.
	signedChain := signCSRForTest(t, csrPEM)
	inst := x.do(call{
		method:  put,
		path:    "/keys/tls/certificate",
		session: admin,
		body:    object{"cert_pem": signedChain, "complete_csr": true},
	}).want(200, "")
	tlsObj := objectOf(inst.body["tls"])
	if tlsObj["present"] != true || tlsObj["source"] != cert.SourceManaged || tlsObj["pending_csr"] != nil {
		t.Fatalf("unexpected installed TLS status: %s", inst.raw)
	}

	// Export TLS key in encrypted PKCS#8 PEM and decrypt it to verify validity.
	exportPass := "tls-export-passphrase-12345"
	exp := x.do(call{
		method:  post,
		path:    "/keys/tls/export",
		session: admin,
		body:    object{"target": "tls", "format": "pkcs8_encrypted_pem", "passphrase": exportPass},
	}).want(200, "")
	if exp.header.Get("Pragma") != "no-cache" {
		t.Errorf("expected Pragma: no-cache")
	}
	if !strings.Contains(exp.text("private_key_pem"), "BEGIN ENCRYPTED PRIVATE KEY") || exp.text("chain_pem") == "" {
		t.Fatalf("unexpected TLS export: %s", exp.raw)
	}
	if _, err := dnssec.ParseAnyPrivateKeyPEM([]byte(exp.text("private_key_pem")), []byte(exportPass)); err != nil {
		t.Fatalf("exported TLS key failed to decrypt: %v", err)
	}

	// Generate and then cancel another CSR.
	x.do(call{
		method:  post,
		path:    "/keys/tls/csr",
		session: admin,
		body:    object{"common_name": "cancel.example.net"},
	}).want(201, "")
	x.do(call{method: del, path: "/keys/tls/csr", session: admin}).want(204, "")
	stAfterCancel := x.do(call{method: get, path: "/keys/tls", session: admin}).want(200, "")
	if stAfterCancel.body["pending_csr"] != nil {
		t.Fatalf("expected pending_csr null after cancel: %s", stAfterCancel.raw)
	}

	// Verify logs never contain passphrase or private key PEM.
	logText := x.logged()
	wantParts(t, logText, `"Pending TLS CSR generated"`, `"Managed TLS certificate installed"`, `"Server TLS private key exported"`, `"Pending TLS CSR canceled"`)
	for _, secret := range []string{exportPass, exp.text("private_key_pem")} {
		if strings.Contains(logText, secret) {
			t.Errorf("TLS secret leaked in logs")
		}
	}
}

func TestSystemKeysGenerateAndMasterKeyRotation(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	admin := x.signedIn("admin", true, false)
	x.reauth(admin, newPassword)

	// Install managed TLS cert and create a TSIG key so master-key rotation re-encrypts both SQLite & TLS files!
	certPEM, keyPEM := cachedTestTLSPair()
	x.do(call{
		method:  put,
		path:    "/keys/tls/certificate",
		session: admin,
		body:    object{"cert_pem": certPEM, "key_pem": keyPEM},
	}).want(200, "")
	tsigRes := x.do(call{
		method:  post,
		path:    "/zones/example.com/tsig-keys",
		session: admin,
		body:    object{"name": "rot-tsig", "algorithm": "hmac-sha256", "acme_only": false, "acme_name": nil, "expires_at": nil},
	}).want(201, "")
	tsigID := fmt.Sprint(objectOf(tsigRes.body["tsig_key"])["id"])
	tsigSecret := tsigRes.text("secret")

	// GET /keys/system returns non-sensitive fingerprints and metadata.
	sysBefore := x.do(call{method: get, path: "/keys/system", session: admin}).want(200, "")
	mkBefore := objectOf(sysBefore.body["master_key"])
	oldFP := fmt.Sprint(mkBefore["fingerprint"])
	if len(oldFP) != 16 {
		t.Fatalf("expected 16-hex master_key fingerprint: %s", sysBefore.raw)
	}

	// POST /keys/system/generate-secret returns 32 random bytes in hex and base64 with no-cache.
	gen := x.do(call{method: post, path: "/keys/system/generate-secret", session: admin}).want(200, "")
	if gen.header.Get("Pragma") != "no-cache" {
		t.Errorf("expected Pragma: no-cache")
	}
	hexSecret := gen.text("hex")
	rawHex, err := hex.DecodeString(hexSecret)
	if err != nil || len(rawHex) != 32 {
		t.Fatalf("expected 32-byte hex secret: %s", gen.raw)
	}
	if gen.text("base64") != base64.StdEncoding.EncodeToString(rawHex) {
		t.Fatalf("hex and base64 mismatch: %s", gen.raw)
	}

	// Without recent backup and force=false, rotate-master-key is refused (422).
	x.sysKeys.recentBackup = SystemBackupRecency{Recent: false}
	x.do(call{
		method:  post,
		path:    "/keys/system/rotate-master-key",
		session: admin,
		body:    object{"confirm": true},
	}).want(422, "invalid_request")

	// With force=true and explicit new_key, rotate-master-key rotates and changes fingerprint.
	explicitNewKey := hexSecret
	rot := x.do(call{
		method:  post,
		path:    "/keys/system/rotate-master-key",
		session: admin,
		body:    object{"confirm": true, "new_key": explicitNewKey, "force": true},
	}).want(200, "")
	newFP := rot.text("fingerprint")
	if len(newFP) != 16 || newFP == oldFP {
		t.Fatalf("expected new fingerprint != %s, got %s", oldFP, rot.raw)
	}

	// Rotating again with the SAME key fails with 422 invalid_request.
	x.do(call{
		method:  post,
		path:    "/keys/system/rotate-master-key",
		session: admin,
		body:    object{"confirm": true, "new_key": explicitNewKey, "force": true},
	}).want(422, "invalid_request")

	// Verify both TSIG secret and TLS private key remain readable after rotation!
	expTSIG := x.do(call{
		method:  post,
		path:    "/zones/example.com/tsig-keys/" + tsigID + "/export",
		session: admin,
		body:    object{"format": "base64"},
	}).want(200, "")
	if expTSIG.text("secret") != tsigSecret {
		t.Fatalf("TSIG secret corrupted after master key rotation")
	}
	x.do(call{
		method:  post,
		path:    "/keys/tls/export",
		session: admin,
		body:    object{"target": "tls", "format": "pkcs8_pem"},
	}).want(200, "")

	// Verify generated secret and explicit new_key never appear in logs!
	logText := x.logged()
	wantParts(t, logText, `"Operational secret generated"`, `"Master key rotated"`)
	for _, secret := range []string{hexSecret, gen.text("base64"), tsigSecret} {
		if strings.Contains(logText, secret) {
			t.Errorf("system secret leaked in logs!")
		}
	}
}

func TestKeysSummaryAndInventoryMultiTenantIsolation(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	x.addZone("alpha.example", "beta.example")
	x.act("alpha.example", store.EnableDNSSEC)
	x.act("beta.example", store.EnableDNSSEC)
	x.addTSIGKey("alpha.example", "admin", "alpha-key")
	x.addTSIGKey("beta.example", "admin", "beta-key")

	viewerAlpha := x.signedIn("valpha", false, false)
	x.permit("valpha", "alpha.example", auth.Viewer)
	editorAlpha := x.signedIn("ealpha", false, false)
	x.permit("ealpha", "alpha.example", auth.Editor)

	// Global admin sees both zones + tls + system in GET /keys.
	adminSum := x.do(call{method: get, path: "/keys", session: admin}).want(200, "")
	if objectOf(adminSum.body["dnssec"])["zones"] != float64(2) ||
		objectOf(adminSum.body["tsig"])["keys"] != float64(2) ||
		adminSum.body["tls"] == nil || adminSum.body["system"] == nil {
		t.Fatalf("unexpected admin /keys summary: %s", adminSum.raw)
	}

	// Viewer of alpha.example sees ONLY alpha.example DNSSEC, tsig.accessible=false (0 keys), tls=null, system=null!
	viewerSum := x.do(call{method: get, path: "/keys", session: viewerAlpha}).want(200, "")
	if objectOf(viewerSum.body["dnssec"])["zones"] != float64(1) ||
		objectOf(viewerSum.body["tsig"])["accessible"] != false ||
		objectOf(viewerSum.body["tsig"])["keys"] != float64(0) ||
		viewerSum.body["tls"] != nil || viewerSum.body["system"] != nil {
		t.Fatalf("unexpected viewer /keys summary: %s", viewerSum.raw)
	}
	vDNSSEC := x.do(call{method: get, path: "/keys/dnssec", session: viewerAlpha}).want(200, "")
	if len(vDNSSEC.items()) != 1 || vDNSSEC.items()[0]["zone"] != "alpha.example" {
		t.Fatalf("viewer leaked beta.example DNSSEC keys: %s", vDNSSEC.raw)
	}
	// Filtering by invisible zone beta.example returns empty list (never leaks existence).
	vFilter := x.do(call{method: get, path: "/keys/dnssec?zone=beta.example", session: viewerAlpha}).want(200, "")
	if len(vFilter.items()) != 0 {
		t.Fatalf("expected 0 items for hidden zone filter: %s", vFilter.raw)
	}
	// Viewer gets 0 items on /keys/tsig.
	vTSIG := x.do(call{method: get, path: "/keys/tsig", session: viewerAlpha}).want(200, "")
	if len(vTSIG.items()) != 0 {
		t.Fatalf("viewer saw TSIG keys: %s", vTSIG.raw)
	}

	// Editor of alpha.example sees ONLY alpha.example TSIG key and tls=null, system=null.
	edSum := x.do(call{method: get, path: "/keys", session: editorAlpha}).want(200, "")
	if objectOf(edSum.body["tsig"])["accessible"] != true ||
		objectOf(edSum.body["tsig"])["keys"] != float64(1) ||
		edSum.body["tls"] != nil || edSum.body["system"] != nil {
		t.Fatalf("unexpected editor /keys summary: %s", edSum.raw)
	}
	edTSIG := x.do(call{method: get, path: "/keys/tsig", session: editorAlpha}).want(200, "")
	if len(edTSIG.items()) != 1 || edTSIG.items()[0]["zone"] != "alpha.example" || edTSIG.items()[0]["name"] != "alpha-key" {
		t.Fatalf("editor /keys/tsig mismatch: %s", edTSIG.raw)
	}

	// Non-global-admin gets 403 forbidden on /keys/tls and /keys/system.
	x.do(call{method: get, path: "/keys/tls", session: editorAlpha}).want(403, "forbidden")
	x.do(call{method: get, path: "/keys/system", session: editorAlpha}).want(403, "forbidden")

	// Zone-scoped admin token cannot access server-global TLS/system keys.
	_, scopedAdminTok := x.addToken(admin, auth.NewToken{
		Name:  "scoped-admin",
		Scope: auth.Scope{Role: auth.Administrator, Zones: []dns.Name{mustName("alpha.example")}, ManageKeys: true},
	})
	x.do(call{method: get, path: "/keys/tls", token: scopedAdminTok}).want(403, "forbidden")
	x.do(call{method: get, path: "/keys/system", token: scopedAdminTok}).want(403, "forbidden")
	scopedSum := x.do(call{method: get, path: "/keys", token: scopedAdminTok}).want(200, "")
	if scopedSum.body["tls"] != nil || scopedSum.body["system"] != nil {
		t.Fatalf("zone-scoped admin token leaked server TLS/system summary: %s", scopedSum.raw)
	}

	// [A1] Account with views_mode="explicit", @default="none", internal="editor" MUST NOT list, create,
	// edit, rotate, delete, or export TSIG keys on alpha.example, and sees tsig.accessible=false in GET /keys.
	viewEd := x.signedIn("view-ed", false, false)
	x.reauth(viewEd, newPassword)
	x.do(call{
		method:  post,
		path:    "/zones/alpha.example/views",
		session: admin,
		body:    object{"name": "internal", "priority": 10, "networks": []string{"192.0.2.0/24"}},
	}).want(201, "")
	x.do(call{
		method:  put,
		path:    "/users/view-ed/permissions/alpha.example",
		session: admin,
		header:  http.Header{"If-None-Match": {"*"}},
		body: object{
			"role":       "editor",
			"views_mode": "explicit",
			"views": []object{
				{"view": "@default", "role": "none"},
				{"view": "internal", "role": "editor"},
			},
			"capabilities": object{"manage_tsig": true, "manage_groups_binding": true},
		},
	}).want(200, "")

	veSum := x.do(call{method: get, path: "/keys", session: viewEd}).want(200, "")
	if objectOf(veSum.body["tsig"])["accessible"] != false || objectOf(veSum.body["tsig"])["keys"] != float64(0) {
		t.Fatalf("explicit-view editor (@default=none) saw TSIG in GET /keys: %s", veSum.raw)
	}
	veTSIGInv := x.do(call{method: get, path: "/keys/tsig", session: viewEd}).want(200, "")
	if len(veTSIGInv.items()) != 0 {
		t.Fatalf("explicit-view editor (@default=none) saw TSIG in GET /keys/tsig: %s", veTSIGInv.raw)
	}
	alphaKeys := x.do(call{method: get, path: "/zones/alpha.example/tsig-keys", session: admin}).want(200, "")
	alphaKeyID, _ := alphaKeys.items()[0]["id"].(string)
	alphaKeyVer, _ := alphaKeys.items()[0]["version"].(string)
	x.do(call{method: get, path: "/zones/alpha.example/tsig-keys", session: viewEd}).want(403, "forbidden")
	x.do(call{
		method: post, path: "/zones/alpha.example/tsig-keys", session: viewEd,
		body: object{"name": "sneaky", "algorithm": "hmac-sha256", "acme_only": false, "acme_name": nil, "expires_at": nil},
	}).want(403, "forbidden")
	x.do(call{
		method: put, path: "/zones/alpha.example/tsig-keys/" + alphaKeyID, session: viewEd, ifMatch: alphaKeyVer,
		body: object{"acme_only": true, "acme_name": nil, "expires_at": nil},
	}).want(403, "forbidden")
	x.do(call{
		method: post, path: "/zones/alpha.example/tsig-keys/" + alphaKeyID + "/rotate", session: viewEd, ifMatch: alphaKeyVer,
		body: object{"secret": nil},
	}).want(403, "forbidden")
	x.do(call{
		method: del, path: "/zones/alpha.example/tsig-keys/" + alphaKeyID, session: viewEd, ifMatch: alphaKeyVer,
	}).want(403, "forbidden")
	x.do(call{
		method: post, path: "/zones/alpha.example/tsig-keys/" + alphaKeyID + "/export", session: viewEd,
		body: object{"format": "base64"},
	}).want(403, "forbidden")

	// [B5] Cross-zone TSIG update/rotate/export using alphaKeyID under beta.example returns 404 not_found.
	x.reauth(admin, newPassword)
	x.do(call{
		method: put, path: "/zones/beta.example/tsig-keys/" + alphaKeyID, session: admin, ifMatch: alphaKeyVer,
		body: object{"acme_only": true, "acme_name": nil, "expires_at": nil},
	}).want(404, "not_found")
	x.do(call{
		method: post, path: "/zones/beta.example/tsig-keys/" + alphaKeyID + "/rotate", session: admin, ifMatch: alphaKeyVer,
		body: object{"secret": nil},
	}).want(404, "not_found")
	x.do(call{
		method: post, path: "/zones/beta.example/tsig-keys/" + alphaKeyID + "/export", session: admin,
		body: object{"format": "base64"},
	}).want(404, "not_found")

	// [A3] Fail-closed: rotate-master-key with SystemKeys == nil and force == false returns 422 invalid_request,
	// while explicit force == true succeeds.
	x.SystemKeys = nil
	x.do(call{
		method:  post,
		path:    "/keys/system/rotate-master-key",
		session: admin,
		body:    object{"confirm": true},
	}).want(422, "invalid_request")
	x.do(call{
		method:  post,
		path:    "/keys/system/rotate-master-key",
		session: admin,
		body:    object{"confirm": true, "force": true},
	}).want(200, "")
}
