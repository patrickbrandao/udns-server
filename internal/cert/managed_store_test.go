package cert_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/cert"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// Compile-time check that *store.Store satisfies cert.LocalSealer directly (task 125 & 126).
var _ cert.LocalSealer = (*store.Store)(nil)

func selfSignedPair(t *testing.T, cn string, now time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func TestManagerWithStoreRotateMasterKey(t *testing.T) {
	ctx := t.Context()
	dataDir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)

	st, err := store.Open(ctx, dataDir)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}

	mgr, err := cert.NewManager(cert.ManagerConfig{
		DataDir: dataDir,
		Sealer:  st,
		Now:     func() time.Time { return now },
	})
	if err != nil {
		_ = st.Close()
		t.Fatalf("NewManager: %v", err)
	}

	certPEM, keyPEM := selfSignedPair(t, "store-rot.example.net", now)
	if _, _, err := mgr.InstallCertificate(cert.InstallCertRequest{CertPEM: certPEM, KeyPEM: keyPEM}); err != nil {
		_ = st.Close()
		t.Fatalf("InstallCertificate: %v", err)
	}
	if _, err := mgr.GenerateCSR(cert.GenerateCSRRequest{CommonName: "csr-rot.example.net"}); err != nil {
		_ = st.Close()
		t.Fatalf("GenerateCSR: %v", err)
	}

	// Run concurrent InstallCertificate and GenerateCSR alongside RotateMasterKey to prove
	// there is no lock-order inversion deadlock between Store.keyMu and Manager.mu, and that
	// every concurrent operation completes cleanly without stale-key errors.
	concCertPEM, concKeyPEM := selfSignedPair(t, "concurrent-install.example.net", now)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 5 {
			if _, err := mgr.GenerateCSR(cert.GenerateCSRRequest{CommonName: "concurrent.example.net"}); err != nil {
				t.Errorf("concurrent GenerateCSR: %v", err)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for range 5 {
			if _, _, err := mgr.InstallCertificate(cert.InstallCertRequest{CertPEM: concCertPEM, KeyPEM: concKeyPEM}); err != nil {
				t.Errorf("concurrent InstallCertificate: %v", err)
			}
		}
	}()

	beforeInfo, err := st.MasterKeyStatus(ctx)
	if err != nil {
		_ = st.Close()
		t.Fatalf("MasterKeyStatus before: %v", err)
	}
	afterInfo, err := st.RotateMasterKey(ctx, nil, mgr.PrepareMasterKeyReencrypt)
	if err != nil {
		_ = st.Close()
		t.Fatalf("RotateMasterKey: %v", err)
	}
	wg.Wait()

	if afterInfo.Fingerprint == "" || afterInfo.Fingerprint == beforeInfo.Fingerprint {
		_ = st.Close()
		t.Fatalf("master key fingerprint did not change: before=%q after=%q", beforeInfo.Fingerprint, afterInfo.Fingerprint)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("store.Close: %v", err)
	}

	// Re-open store and Manager from disk to verify both managed.key.enc and pending-csr.key.enc
	// are readable under the rotated master.key.
	st2, err := store.Open(ctx, dataDir)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer func() { _ = st2.Close() }()

	mgr2, err := cert.NewManager(cert.ManagerConfig{
		DataDir: dataDir,
		Sealer:  st2,
		Now:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("reload Manager after RotateMasterKey: %v", err)
	}
	insp := mgr2.Inspect()
	if !insp.Present || insp.Source != cert.SourceManaged || insp.PendingCSR == nil {
		t.Fatalf("reloaded Inspect after RotateMasterKey = %+v", insp)
	}
}
