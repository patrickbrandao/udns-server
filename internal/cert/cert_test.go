package cert

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// newPair makes a certificate that signs itself.
func newPair(t *testing.T, expires time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: expires.Add(-time.Hour), NotAfter: expires, DNSNames: []string{"ns1.example.net"}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestFile(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if _, err := Load(certFile, keyFile); err == nil || !strings.Contains(err.Error(), "cannot read the certificate") {
		t.Errorf("without files: %v", err)
	}
	first, later := time.Now().Add(time.Hour).UTC().Truncate(time.Second), time.Now().Add(2*time.Hour).UTC().Truncate(time.Second)
	cert1, key1 := newPair(t, first)
	cert2, key2 := newPair(t, later)
	write(t, certFile, cert1)
	if _, err := Load(certFile, keyFile); err == nil || !strings.Contains(err.Error(), "cannot read the key") {
		t.Errorf("without a key: %v", err)
	}
	write(t, keyFile, key1)
	f, err := Load(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	inUse := func(want time.Time) {
		t.Helper()
		c, err := f.GetCertificate(nil)
		if err != nil || !c.Leaf.NotAfter.Equal(want) || !f.Expires().Equal(want) {
			t.Errorf("the certificate ends at %v, want %v (%v)", f.Expires(), want, err)
		}
	}
	inUse(first)
	if changed, err := f.Check(); changed || err != nil {
		t.Errorf("without a change: %t, %v", changed, err)
	}

	// Half of the change is there: the one in use goes on, and the error comes once.
	write(t, certFile, cert2)
	if changed, err := f.Check(); changed || err == nil || strings.Contains(err.Error(), "BEGIN") {
		t.Errorf("the key is of another certificate: %t, %v", changed, err)
	}
	if changed, err := f.Check(); changed || err != nil {
		t.Errorf("the same error again: %t, %v", changed, err)
	}
	inUse(first)
	write(t, keyFile, key2)
	if changed, err := f.Check(); !changed || err != nil {
		t.Errorf("changed: %t, %v", changed, err)
	}
	inUse(later)
	write(t, certFile, cert1)
	if _, err := f.Check(); err == nil {
		t.Error("an error after a success is not reported")
	}

	other := filepath.Join(dir, "other")
	write(t, other+"c", cert1)
	write(t, other+"k", key1)
	f.SetFiles(other+"c", other+"k")
	if changed, err := f.Reload(); !changed || err != nil {
		t.Errorf("other files: %t, %v", changed, err)
	}
	inUse(first)
	write(t, other+"k", bytes.Repeat([]byte("a"), maxFile+1))
	if _, err := f.Reload(); err == nil || !strings.Contains(err.Error(), "1 MB") {
		t.Errorf("a huge file: %v", err)
	}
	inUse(first)
}
