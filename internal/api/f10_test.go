package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	cachedTestPEMOnce sync.Once
	cachedTestPEM     string
)

func testSelfSignedPEM() string {
	cachedTestPEMOnce.Do(func() {
		priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "test.example.com"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
		}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
		cachedTestPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	})
	return cachedTestPEM
}

func TestF10ImportExportCloneAndTLSA(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	admin := x.signedIn("admin", true, false)

	// 1. Dry-run import (Cloudflare JSON).
	cfJSON := `{"result": [
		{"name": "www.example.com", "type": "A", "content": "192.0.2.50", "ttl": 300, "proxied": true},
		{"name": "api.example.com", "type": "AAAA", "content": "2001:db8::50", "ttl": 300}
	]}`
	dry := x.do(call{
		method: post, path: "/zones/example.com/import?dry_run=true", session: admin,
		body: object{"format": "auto", "content": cfJSON},
	}).want(200, "")
	if dry.body["format"] != "cloudflare" || dry.body["imported"] != 2.0 || dry.body["dry_run"] != true {
		t.Fatalf("dry_run import: %s", dry.raw)
	}
	// Verify dry_run did not persist www.
	x.do(call{method: get, path: "/zones/example.com/rrsets/www/A", session: admin}).want(404, "not_found")

	// 2. Real import (Cloudflare JSON).
	imp := x.do(call{
		method: post, path: "/zones/example.com/import", session: admin,
		body: object{"format": "auto", "content": cfJSON},
	}).want(200, "")
	if imp.body["imported"] != 2.0 || imp.body["dry_run"] != false {
		t.Fatalf("real import: %s", imp.raw)
	}
	gotA := x.do(call{method: get, path: "/zones/example.com/rrsets/www/A", session: admin}).want(200, "")
	if got := texts(gotA.body["records"]); len(got) != 1 || got[0] != "192.0.2.50" {
		t.Fatalf("imported www A: %v", got)
	}

	// 3. Export BIND Zone File.
	exp := x.do(call{method: get, path: "/zones/example.com/export", session: admin}).want(200, "")
	if ct := exp.header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("export Content-Type = %q", ct)
	}
	if !strings.Contains(string(exp.raw), "$ORIGIN example.com.") || !strings.Contains(string(exp.raw), "192.0.2.50") {
		t.Fatalf("unexpected BIND export:\n%s", exp.raw)
	}

	// 4. Clone zone.
	cl := x.do(call{
		method: post, path: "/zones/example.com/clone", session: admin,
		body: object{"target": "staging.example.com"},
	}).want(201, "")
	if cl.body["name"] != "staging.example.com" {
		t.Fatalf("cloned zone: %s", cl.raw)
	}
	gotCloneA := x.do(call{method: get, path: "/zones/staging.example.com/rrsets/www/A", session: admin}).want(200, "")
	if got := texts(gotCloneA.body["records"]); len(got) != 1 || got[0] != "192.0.2.50" {
		t.Fatalf("cloned www A: %v", got)
	}

	// 5. TLSA from PEM helper.
	tlsa := x.do(call{
		method: post, path: "/tools/tlsa-from-pem", session: admin,
		body: object{"pem": testSelfSignedPEM(), "usage": 3, "selector": 1, "matching": 1},
	}).want(200, "")
	rec, _ := tlsa.body["record"].(string)
	if !strings.HasPrefix(rec, "3 1 1 ") || len(rec) != 6+64 {
		t.Fatalf("unexpected TLSA record: %q", rec)
	}
}
