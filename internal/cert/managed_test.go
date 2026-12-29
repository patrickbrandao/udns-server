package cert

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
)

// testLocalSealer implements LocalSealer using AES-256-GCM bound to purpose AAD,
// mirroring *store.Store.SealLocal / OpenLocal.
type testLocalSealer struct {
	mu      sync.RWMutex
	aead    cipher.AEAD
	failAll bool
}

func newTestLocalSealer(t *testing.T) *testLocalSealer {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	return &testLocalSealer{aead: aead}
}

func (s *testLocalSealer) SealLocal(purpose string, plain []byte) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.failAll {
		return nil, errors.New("simulated seal failure")
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return s.aead.Seal(append([]byte{1}, nonce...), nonce, plain, []byte(purpose)), nil
}

func (s *testLocalSealer) OpenLocal(purpose string, sealed []byte) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.failAll {
		return nil, errors.New("simulated open failure")
	}
	start := 1 + s.aead.NonceSize()
	if len(sealed) < start || sealed[0] != 1 {
		return nil, errors.New("invalid sealed blob")
	}
	return s.aead.Open(nil, sealed[1:start], sealed[start:], []byte(purpose))
}

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newTestCA(t *testing.T, cn string, notBefore, notAfter time.Time) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"uDNS Test CA"}},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{
		cert: parsed,
		key:  key,
		pem:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	}
}

func (ca *testCA) issueLeaf(t *testing.T, cn string, dnsNames []string, ips []net.IP, pub crypto.PublicKey, notBefore, notAfter time.Time) (leafCert *x509.Certificate, chainPEM []byte) {
	t.Helper()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatal(err)
	}
	serial.Add(serial, big.NewInt(10))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              dnsNames,
		IPAddresses:           ips,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	buf.Write(ca.pem)
	return parsed, buf.Bytes()
}

func (ca *testCA) signCSRPEM(t *testing.T, csrPEM string, notBefore, notAfter time.Time) (*x509.Certificate, []byte) {
	t.Helper()
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		t.Fatalf("invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatalf("parse CSR: %v", err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Fatalf("CSR signature invalid: %v", err)
	}
	return ca.issueLeaf(t, csr.Subject.CommonName, csr.DNSNames, csr.IPAddresses, csr.PublicKey, notBefore, notAfter)
}

func TestManagerUploadFormatsAndAlgorithms(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ca := newTestCA(t, "Test Intermediate CA", now.Add(-24*time.Hour), now.Add(5*365*24*time.Hour))

	// 1. ECDSA P-256 PKCS#8 plain PEM
	ec256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ec256DER, err := x509.MarshalPKCS8PrivateKey(ec256)
	if err != nil {
		t.Fatal(err)
	}
	ec256PEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ec256DER})

	// 2. ECDSA P-384 SEC1 ("EC PRIVATE KEY")
	ec384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ec384SEC1, err := x509.MarshalECPrivateKey(ec384)
	if err != nil {
		t.Fatal(err)
	}
	ec384PEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ec384SEC1})

	// 3. RSA 2048 PKCS#1 ("RSA PRIVATE KEY")
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)})

	// 4. Ed25519 encrypted PKCS#8 PEM
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edDER, err := x509.MarshalPKCS8PrivateKey(edPriv)
	if err != nil {
		t.Fatal(err)
	}
	passphrase := []byte("strong-test-passphrase-2026")
	edEncPEM, err := dnssec.EncryptPKCS8PEM(edDER, passphrase)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name       string
		cn         string
		pub        crypto.PublicKey
		keyPEM     []byte
		passphrase []byte
		wantAlg    string
		wantBits   int
	}{
		{"ecdsa-p256-pkcs8", "p256.example.net", &ec256.PublicKey, ec256PEM, nil, "ecdsa-p256", 256},
		{"ecdsa-p384-sec1", "p384.example.net", &ec384.PublicKey, ec384PEM, nil, "ecdsa-p384", 384},
		{"rsa-2048-pkcs1", "rsa.example.net", &rsaKey.PublicKey, rsaPEM, nil, "rsa-2048", 2048},
		{"ed25519-enc-pkcs8", "ed.example.net", edPub, edEncPEM, passphrase, "ed25519", 256},
	}

	sealer := newTestLocalSealer(t)
	dataDir := t.TempDir()
	mgr, err := NewManager(ManagerConfig{
		DataDir: dataDir,
		Sealer:  sealer,
		Now:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			leaf, chainPEM := ca.issueLeaf(t, tc.cn, []string{tc.cn, "alt." + tc.cn}, []net.IP{net.ParseIP("192.0.2.10")}, tc.pub, now.Add(-time.Hour), now.Add(90*24*time.Hour))
			inspect, warnings, err := mgr.InstallCertificate(InstallCertRequest{
				CertPEM:    chainPEM,
				KeyPEM:     tc.keyPEM,
				Passphrase: tc.passphrase,
			})
			if err != nil {
				t.Fatalf("InstallCertificate(%s): %v", tc.name, err)
			}
			if len(warnings) != 0 {
				t.Errorf("unexpected warnings: %v", warnings)
			}
			if !inspect.Present || inspect.Source != SourceManaged {
				t.Fatalf("unexpected inspect presence/source: %+v", inspect)
			}
			if inspect.KeyAlgorithm != tc.wantAlg || inspect.KeyBits != tc.wantBits {
				t.Errorf("key = %s/%d, want %s/%d", inspect.KeyAlgorithm, inspect.KeyBits, tc.wantAlg, tc.wantBits)
			}
			wantSum := sha256.Sum256(leaf.Raw)
			wantFP := hex.EncodeToString(wantSum[:])
			if inspect.SHA256Fingerprint != wantFP || len(inspect.SHA256Fingerprint) != 64 {
				t.Errorf("fingerprint = %q, want %q", inspect.SHA256Fingerprint, wantFP)
			}
			if !strings.Contains(inspect.ChainPEM, "BEGIN CERTIFICATE") {
				t.Error("ChainPEM missing PEM block")
			}
			if len(inspect.SANs) != 3 {
				t.Errorf("SANs = %v, want 3 entries", inspect.SANs)
			}
			if st := mgr.Status(); st.Source != SourceManaged || !st.NotAfter.Equal(leaf.NotAfter.UTC()) {
				t.Errorf("Status = %+v", st)
			}
			if !mgr.Expires().Equal(leaf.NotAfter.UTC()) {
				t.Errorf("Expires = %v, want %v", mgr.Expires(), leaf.NotAfter.UTC())
			}
		})
	}

	// Verify disk permissions (0700 dir, 0600 files) and encrypted key file (no plaintext PEM).
	tlsDir := filepath.Join(dataDir, "tls")
	if info, err := os.Stat(tlsDir); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("tls dir mode = %o (err=%v), want 0700", info.Mode().Perm(), err)
	}
	for _, fn := range []string{managedCertFile, managedKeyFile} {
		p := filepath.Join(tlsDir, fn)
		info, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat %s: %v", fn, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %o, want 0600", fn, info.Mode().Perm())
		}
	}
	encKeyBytes, err := os.ReadFile(filepath.Join(tlsDir, managedKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encKeyBytes, []byte("PRIVATE KEY")) {
		t.Fatal("managed.key.enc contains plaintext PEM header")
	}

	// Verify reload from disk on startup preserves the last installed certificate (Ed25519).
	reloaded, err := NewManager(ManagerConfig{
		DataDir: dataDir,
		Sealer:  sealer,
		Now:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("reload Manager: %v", err)
	}
	insp := reloaded.Inspect()
	if !insp.Present || insp.Source != SourceManaged || insp.KeyAlgorithm != "ed25519" {
		t.Fatalf("reloaded Inspect = %+v", insp)
	}

	// Encrypted PKCS#8 with wrong or missing passphrase must fail.
	_, chainPEM := ca.issueLeaf(t, "ed.example.net", []string{"ed.example.net"}, nil, edPub, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	if _, _, err := mgr.InstallCertificate(InstallCertRequest{CertPEM: chainPEM, KeyPEM: edEncPEM}); !errors.Is(err, dnssec.ErrPassphraseRequired) {
		t.Errorf("missing passphrase err = %v, want ErrPassphraseRequired", err)
	}
	if _, _, err := mgr.InstallCertificate(InstallCertRequest{CertPEM: chainPEM, KeyPEM: edEncPEM, Passphrase: []byte("wrong-passphrase-123")}); !errors.Is(err, dnssec.ErrDecryptFailed) {
		t.Errorf("wrong passphrase err = %v, want ErrDecryptFailed", err)
	}
}

func TestManagerInstallValidationErrorsAndWarnings(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ca := newTestCA(t, "CA One", now.Add(-24*time.Hour), now.Add(365*24*time.Hour))
	otherCA := newTestCA(t, "CA Two", now.Add(-24*time.Hour), now.Add(365*24*time.Hour))
	expiredCA := newTestCA(t, "Expired CA", now.Add(-48*time.Hour), now.Add(-1*time.Hour))

	k1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k1PEM, _ := marshalECDSAPrivateKeyPEM(k1)
	k2PEM, _ := marshalECDSAPrivateKeyPEM(k2)

	mgr, err := NewManager(ManagerConfig{
		DataDir: t.TempDir(),
		Sealer:  newTestLocalSealer(t),
		Now:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// Expired certificate refused without AllowExpired.
	_, expChain := ca.issueLeaf(t, "exp.example.net", []string{"exp.example.net"}, nil, &k1.PublicKey, now.Add(-48*time.Hour), now.Add(-time.Hour))
	if _, _, err := mgr.InstallCertificate(InstallCertRequest{CertPEM: expChain, KeyPEM: k1PEM}); !errors.Is(err, ErrCertificateExpired) {
		t.Fatalf("expired cert without AllowExpired = %v, want ErrCertificateExpired", err)
	}
	// Accepted with AllowExpired=true and warning.
	insp, warnings, err := mgr.InstallCertificate(InstallCertRequest{CertPEM: expChain, KeyPEM: k1PEM, AllowExpired: true})
	if err != nil {
		t.Fatalf("expired cert with AllowExpired: %v", err)
	}
	if !insp.Present || len(warnings) == 0 || !strings.Contains(warnings[0], "expired") {
		t.Errorf("expected expired warning, got warnings=%v", warnings)
	}

	// Expiring in < 30 days produces warning.
	_, soonChain := ca.issueLeaf(t, "soon.example.net", []string{"soon.example.net"}, nil, &k1.PublicKey, now.Add(-time.Hour), now.Add(15*24*time.Hour))
	_, warnings, err = mgr.InstallCertificate(InstallCertRequest{CertPEM: soonChain, KeyPEM: k1PEM})
	if err != nil {
		t.Fatalf("soon-expiring cert: %v", err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "less than 30 days") {
		t.Errorf("expected expiring-soon warning, got %v", warnings)
	}

	// NotBefore in future produces warning.
	_, futureChain := ca.issueLeaf(t, "future.example.net", []string{"future.example.net"}, nil, &k1.PublicKey, now.Add(24*time.Hour), now.Add(90*24*time.Hour))
	_, warnings, err = mgr.InstallCertificate(InstallCertRequest{CertPEM: futureChain, KeyPEM: k1PEM})
	if err != nil {
		t.Fatalf("future cert: %v", err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "not yet valid") {
		t.Errorf("expected not-yet-valid warning, got %v", warnings)
	}

	// Expired intermediate emits warning but succeeds.
	_, expIntermChain := expiredCA.issueLeaf(t, "interm.example.net", []string{"interm.example.net"}, nil, &k1.PublicKey, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	_, warnings, err = mgr.InstallCertificate(InstallCertRequest{CertPEM: expIntermChain, KeyPEM: k1PEM})
	if err != nil {
		t.Fatalf("cert with expired intermediate: %v", err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "intermediate") {
		t.Errorf("expected intermediate warning, got %v", warnings)
	}

	// Key mismatch rejected.
	_, validChain := ca.issueLeaf(t, "ok.example.net", []string{"ok.example.net"}, nil, &k1.PublicKey, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	if _, _, err := mgr.InstallCertificate(InstallCertRequest{CertPEM: validChain, KeyPEM: k2PEM}); !errors.Is(err, ErrKeyMismatch) {
		t.Errorf("key mismatch err = %v, want ErrKeyMismatch", err)
	}

	// Broken X.509 chain (leaf signed by ca, paired with unrelated otherCA) rejected.
	leafBlock, _ := pem.Decode(validChain)
	brokenChain := append(pem.EncodeToMemory(leafBlock), otherCA.pem...)
	if _, _, err := mgr.InstallCertificate(InstallCertRequest{CertPEM: brokenChain, KeyPEM: k1PEM}); !errors.Is(err, ErrInvalidCertChain) {
		t.Errorf("broken chain err = %v, want ErrInvalidCertChain", err)
	}

	// Conflicting CompleteCSR + KeyPEM rejected.
	if _, _, err := mgr.InstallCertificate(InstallCertRequest{CertPEM: validChain, KeyPEM: k1PEM, CompleteCSR: true}); err == nil {
		t.Error("expected error when both KeyPEM and CompleteCSR are set")
	}

	// CompleteCSR with no pending CSR rejected.
	if _, _, err := mgr.InstallCertificate(InstallCertRequest{CertPEM: validChain, CompleteCSR: true}); !errors.Is(err, ErrNoPendingCSR) {
		t.Errorf("CompleteCSR without pending CSR = %v, want ErrNoPendingCSR", err)
	}

	// Empty / corrupt / trailing non-PEM / wrong block type rejected.
	for _, bad := range [][]byte{
		nil,
		[]byte("not pem"),
		append(bytes.Clone(validChain), []byte("garbage")...),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}}),
	} {
		if _, _, err := mgr.InstallCertificate(InstallCertRequest{CertPEM: bad, KeyPEM: k1PEM}); !errors.Is(err, ErrInvalidCertChain) {
			t.Errorf("bad certPEM err = %v, want ErrInvalidCertChain", err)
		}
	}

	// Ed448 private key is rejected for TLS (unsupported by Go crypto/tls).
	ed448Key, err := dnssec.GenerateKeyWithAlgorithm(dnssec.AlgED448, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer ed448Key.Clear()
	ed448Exported, err := dnssec.ExportPrivateKey(ed448Key, dns.Name{}, dnssec.ExportPKCS8PEM, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ed448Exported.Clear()
	if _, _, err := mgr.InstallCertificate(InstallCertRequest{CertPEM: validChain, KeyPEM: ed448Exported.PrivatePEM}); !errors.Is(err, ErrUnsupportedKeyType) {
		t.Errorf("ed448 key err = %v, want ErrUnsupportedKeyType", err)
	}
}

func TestManagerCSRWorkflowAndCleanup(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	ca := newTestCA(t, "CSR Signing CA", now.Add(-24*time.Hour), now.Add(5*365*24*time.Hour))
	sealer := newTestLocalSealer(t)
	dataDir := t.TempDir()

	var logBuf bytes.Buffer
	logger, err := ulog.New(ulog.Options{
		Server:  "ns1.example.net",
		Level:   ulog.LevelInfo,
		Service: []ulog.Destination{ulog.DestStdout},
		Stdout:  &logBuf,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Shutdown(context.Background()) }()

	mgr, err := NewManager(ManagerConfig{
		DataDir: dataDir,
		Sealer:  sealer,
		Logger:  logger,
		Now:     nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Test CSR algorithm matrix (including default ecdsa-p256, ecdsa-p384, ed25519, rsa-2048).
	for _, tc := range []struct {
		alg      string
		wantAlg  string
		wantBits int
	}{
		{"", "ecdsa-p256", 256},
		{"ecdsa-p384", "ecdsa-p384", 384},
		{"ed25519", "ed25519", 256},
		{"rsa-2048", "rsa-2048", 2048},
	} {
		res, err := mgr.GenerateCSR(GenerateCSRRequest{
			CommonName:   "ns1.example.net",
			SANs:         []string{"ns1.example.net", "*.dns.example.net", "192.0.2.1", "2001:db8::1", "ns1.example.net"},
			KeyAlgorithm: tc.alg,
		})
		if err != nil {
			t.Fatalf("GenerateCSR(%q): %v", tc.alg, err)
		}
		if res.KeyAlgorithm != tc.wantAlg || res.KeyBits != tc.wantBits {
			t.Errorf("GenerateCSR(%q) = %s/%d, want %s/%d", tc.alg, res.KeyAlgorithm, res.KeyBits, tc.wantAlg, tc.wantBits)
		}
		if len(res.SANs) != 4 {
			t.Errorf("deduplicated SANs = %v, want 4", res.SANs)
		}
		if !strings.Contains(res.CSRPEM, "BEGIN CERTIFICATE REQUEST") {
			t.Fatalf("missing CSR PEM header")
		}
	}

	// Reload manager from disk and verify pending CSR survives restart.
	reloaded, err := NewManager(ManagerConfig{
		DataDir: dataDir,
		Sealer:  sealer,
		Logger:  logger,
		Now:     nowFn,
	})
	if err != nil {
		t.Fatalf("reload with pending CSR: %v", err)
	}
	insp := reloaded.Inspect()
	if insp.PendingCSR == nil || insp.PendingCSR.CommonName != "ns1.example.net" || insp.PendingCSR.KeyAlgorithm != "rsa-2048" {
		t.Fatalf("reloaded PendingCSR = %+v", insp.PendingCSR)
	}

	// Mismatched certificate during CompleteCSR must fail AND keep the pending CSR intact!
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, wrongChain := ca.issueLeaf(t, "ns1.example.net", []string{"ns1.example.net"}, nil, &otherKey.PublicKey, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	if _, _, err := reloaded.InstallCertificate(InstallCertRequest{CertPEM: wrongChain, CompleteCSR: true}); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("CompleteCSR mismatch err = %v, want ErrKeyMismatch", err)
	}
	if reloaded.Inspect().PendingCSR == nil {
		t.Fatal("pending CSR was lost after mismatched CompleteCSR")
	}

	// Sign the actual CSR and complete via implicit KeyPEM=nil mode.
	leaf, signedChain := ca.signCSRPEM(t, insp.PendingCSR.CSRPEM, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	after, warnings, err := reloaded.InstallCertificate(InstallCertRequest{CertPEM: signedChain})
	if err != nil {
		t.Fatalf("CompleteCSR failed: %v", err)
	}
	if len(warnings) != 0 {
		t.Errorf("unexpected warnings: %v", warnings)
	}
	if !after.Present || after.Source != SourceManaged || after.PendingCSR != nil {
		t.Fatalf("unexpected Inspect after CompleteCSR: %+v", after)
	}
	if after.KeyAlgorithm != "rsa-2048" || !after.NotAfter.Equal(leaf.NotAfter.UTC()) {
		t.Errorf("completed cert metadata mismatch: %+v", after)
	}
	// Verify pending-csr.* files were removed from disk.
	for _, fn := range []string{pendingCSRKeyFile, pendingCSRMetaFile} {
		if _, err := os.Stat(filepath.Join(dataDir, "tls", fn)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s still exists after CompleteCSR (err=%v)", fn, err)
		}
	}

	// Generate another CSR and test CancelCSR + idempotency.
	if _, err := reloaded.GenerateCSR(GenerateCSRRequest{CommonName: "cancel.example.net"}); err != nil {
		t.Fatal(err)
	}
	if reloaded.Inspect().PendingCSR == nil {
		t.Fatal("expected pending CSR before CancelCSR")
	}
	if err := reloaded.CancelCSR(); err != nil {
		t.Fatalf("CancelCSR: %v", err)
	}
	if reloaded.Inspect().PendingCSR != nil {
		t.Fatal("pending CSR still present after CancelCSR")
	}
	if err := reloaded.CancelCSR(); err != nil {
		t.Fatalf("second CancelCSR should be idempotent: %v", err)
	}

	// Test CleanupExpiredPendingCSR (30d retention from specs/004 / specs/020).
	if _, err := reloaded.GenerateCSR(GenerateCSRRequest{SANs: []string{"expire.example.net"}}); err != nil {
		t.Fatal(err)
	}
	if removed, err := reloaded.CleanupExpiredPendingCSR(0); err != nil || removed {
		t.Fatalf("CleanupExpiredPendingCSR too early: removed=%v err=%v", removed, err)
	}
	mu.Lock()
	now = now.Add(31 * 24 * time.Hour)
	mu.Unlock()
	if removed, err := reloaded.CleanupExpiredPendingCSR(0); err != nil || !removed {
		t.Fatalf("CleanupExpiredPendingCSR after 31d: removed=%v err=%v", removed, err)
	}
	if reloaded.Inspect().PendingCSR != nil {
		t.Fatal("expired pending CSR not cleared")
	}

	// Invalid CSR requests must be rejected.
	invalidReqs := []GenerateCSRRequest{
		{},
		{CommonName: "https://bad.example.net"},
		{CommonName: "host:443"},
		{CommonName: "*.com"},
		{CommonName: "*.*.example.net"},
		{CommonName: "-bad.example.net"},
		{CommonName: "fe80::1%eth0"},
		{SANs: []string{""}},
		{SANs: []string{"a.*.example.net"}},
		{SANs: []string{"fe80::1%lo0"}},
		{CommonName: "ok.example.net", KeyAlgorithm: "dsa-1024"},
	}
	for i, req := range invalidReqs {
		if _, err := reloaded.GenerateCSR(req); err == nil {
			t.Errorf("invalid CSR case %d (%+v) unexpectedly succeeded", i, req)
		}
	}
}

func TestManagerZeroDropHotReloadLiveTLS(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ca := newTestCA(t, "HotReload CA", now.Add(-24*time.Hour), now.Add(365*24*time.Hour))

	mgr, err := NewManager(ManagerConfig{
		DataDir: t.TempDir(),
		Sealer:  newTestLocalSealer(t),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Install cert #1.
	k1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k1PEM, _ := marshalECDSAPrivateKeyPEM(k1)
	_, chain1 := ca.issueLeaf(t, "v1.example.net", []string{"v1.example.net", "localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, &k1.PublicKey, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	if _, _, err := mgr.InstallCertificate(InstallCertRequest{CertPEM: chain1, KeyPEM: k1PEM}); err != nil {
		t.Fatalf("install cert1: %v", err)
	}

	// Start a real TLS echo server backed by mgr.GetCertificate.
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: mgr.GetCertificate,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer func() { _ = c.Close() }()
				buf := make([]byte, 64)
				for {
					n, rerr := c.Read(buf)
					if n > 0 {
						if _, werr := c.Write(buf[:n]); werr != nil {
							return
						}
					}
					if rerr != nil {
						return
					}
				}
			}(conn)
		}
	}()

	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)

	// Open long-lived TLS connection #1 and verify it receives cert #1.
	dialer1 := &tls.Dialer{
		Config: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: "v1.example.net",
			RootCAs:    roots,
		},
	}
	rawConn1, err := dialer1.DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial conn1: %v", err)
	}
	conn1, ok := rawConn1.(*tls.Conn)
	if !ok {
		_ = rawConn1.Close()
		t.Fatalf("conn1 type = %T, want *tls.Conn", rawConn1)
	}
	defer func() { _ = conn1.Close() }()
	if cn := conn1.ConnectionState().PeerCertificates[0].Subject.CommonName; cn != "v1.example.net" {
		t.Fatalf("conn1 peer CN = %q, want v1.example.net", cn)
	}
	if _, err := conn1.Write([]byte("ping-before")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 11)
	if _, err := io.ReadFull(conn1, reply); err != nil || string(reply) != "ping-before" {
		t.Fatalf("conn1 echo before reload = %q (%v)", reply, err)
	}

	// Hot-reload to cert #2 while conn1 remains open!
	k2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k2PEM, _ := marshalECDSAPrivateKeyPEM(k2)
	_, chain2 := ca.issueLeaf(t, "v2.example.net", []string{"v2.example.net", "localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, &k2.PublicKey, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	if _, _, err := mgr.InstallCertificate(InstallCertRequest{CertPEM: chain2, KeyPEM: k2PEM}); err != nil {
		t.Fatalf("install cert2: %v", err)
	}

	// New connection #2 immediately observes cert #2.
	dialer2 := &tls.Dialer{
		Config: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: "v2.example.net",
			RootCAs:    roots,
		},
	}
	rawConn2, err := dialer2.DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial conn2 after hot-reload: %v", err)
	}
	conn2, ok := rawConn2.(*tls.Conn)
	if !ok {
		_ = rawConn2.Close()
		t.Fatalf("conn2 type = %T, want *tls.Conn", rawConn2)
	}
	if cn := conn2.ConnectionState().PeerCertificates[0].Subject.CommonName; cn != "v2.example.net" {
		t.Fatalf("conn2 peer CN = %q, want v2.example.net", cn)
	}
	_ = conn2.Close()

	// Active connection #1 MUST continue working without drop!
	if _, err := conn1.Write([]byte("ping-after!")); err != nil {
		t.Fatalf("conn1 write after hot-reload failed: %v", err)
	}
	if _, err := io.ReadFull(conn1, reply); err != nil || string(reply) != "ping-after!" {
		t.Fatalf("conn1 echo after hot-reload = %q (%v)", reply, err)
	}
	_ = conn1.Close()
	_ = ln.Close()
	wg.Wait()
}

func TestManagerPrecedenceACMEALPNAndExport(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ca := newTestCA(t, "Export Test CA", now.Add(-24*time.Hour), now.Add(365*24*time.Hour))

	// 1. Empty Manager (SourceNone).
	emptyMgr, err := NewManager(ManagerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := emptyMgr.GetCertificate(nil); !errors.Is(err, ErrNoCertificate) {
		t.Errorf("empty GetCertificate = %v, want ErrNoCertificate", err)
	}
	if !emptyMgr.Expires().IsZero() || emptyMgr.Status().Source != SourceNone {
		t.Errorf("empty Expires/Status = %v / %+v", emptyMgr.Expires(), emptyMgr.Status())
	}
	if insp := emptyMgr.Inspect(); insp.Present || insp.Source != SourceNone {
		t.Errorf("empty Inspect = %+v", insp)
	}
	if _, err := emptyMgr.ExportPrivateKey("tls", dnssec.ExportPKCS8PEM, nil); !errors.Is(err, ErrNoCertificate) {
		t.Errorf("empty ExportPrivateKey(tls) = %v, want ErrNoCertificate", err)
	}
	if _, err := emptyMgr.ExportPrivateKey("acme", dnssec.ExportPKCS8PEM, nil); !errors.Is(err, ErrACMENotConfigured) {
		t.Errorf("empty ExportPrivateKey(acme) = %v, want ErrACMENotConfigured", err)
	}
	if err := emptyMgr.RenewACME(context.Background()); !errors.Is(err, ErrACMENotConfigured) {
		t.Errorf("empty RenewACME = %v, want ErrACMENotConfigured", err)
	}
	if _, err := emptyMgr.RollACMEAccountKey(context.Background()); !errors.Is(err, ErrACMENotConfigured) {
		t.Errorf("empty RollACMEAccountKey = %v, want ErrACMENotConfigured", err)
	}

	// 2. File-backed Manager + export.
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	fileCertPEM, fileKeyPEM := newPair(t, now.Add(48*time.Hour))
	write(t, certPath, fileCertPEM)
	write(t, keyPath, fileKeyPEM)
	fProv, err := Load(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}

	fileMgr, err := NewManager(ManagerConfig{File: fProv})
	if err != nil {
		t.Fatal(err)
	}
	if fileMgr.File() != fProv || fileMgr.ACME() != nil {
		t.Fatal("accessors mismatch")
	}
	if protos := fileMgr.NextProtos(); len(protos) != 2 || protos[0] != "h2" {
		t.Errorf("NextProtos without ACME = %v", protos)
	}
	fInsp := fileMgr.Inspect()
	if !fInsp.Present || fInsp.Source != SourceFile || len(fInsp.SHA256Fingerprint) != 64 || fInsp.ChainPEM == "" {
		t.Fatalf("file Inspect = %+v", fInsp)
	}
	if fc, err := fileMgr.GetCertificate(nil); err != nil || fc == nil {
		t.Fatalf("fileMgr.GetCertificate = %v (%v)", fc, err)
	}
	if fileMgr.Expires().IsZero() || fileMgr.Status().Source != SourceFile {
		t.Fatalf("fileMgr Expires/Status = %v / %+v", fileMgr.Expires(), fileMgr.Status())
	}
	exportedFilePEM, err := fileMgr.ExportPrivateKey("tls", dnssec.ExportPKCS8PEM, nil)
	if err != nil {
		t.Fatalf("ExportPrivateKey(file, pkcs8_pem): %v", err)
	}
	if _, err := dnssec.ParseAnyPrivateKeyPEM(exportedFilePEM, nil); err != nil {
		t.Fatalf("exported file key invalid: %v", err)
	}

	// 3. ACME + Managed precedence + TLS-ALPN-01 delegation + Export ("tls" and "acme").
	fakeCA := newFakeACMEServer(t, func() time.Time { return now })
	dataDir := t.TempDir()
	acmeProv, err := NewACME(ACMEConfig{
		Domain:         "ns1.example.net",
		Email:          "admin@example.net",
		Directory:      fakeCA.directoryURL(),
		AcceptTerms:    true,
		DataDir:        dataDir,
		HTTPPortActive: true,
		Challenge:      ChallengeHTTP01,
		HTTPClient:     fakeCA.httpClient(),
		Now:            func() time.Time { return now },
		PollInterval:   time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := httptest.NewServer(acmeProv.HTTPHandler())
	t.Cleanup(httpSrv.Close)
	fakeCA.mu.Lock()
	fakeCA.http01Target = httpSrv.URL
	fakeCA.mu.Unlock()

	mgr, err := NewManager(ManagerConfig{
		DataDir: dataDir,
		Sealer:  newTestLocalSealer(t),
		File:    fProv,
		ACME:    acmeProv,
		Now:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.RenewACME(context.Background()); err != nil {
		t.Fatalf("RenewACME: %v", err)
	}
	if protos := mgr.NextProtos(); len(protos) != 3 || protos[2] != ALPNProto {
		t.Errorf("NextProtos with ACME = %v", protos)
	}
	acmeInsp := mgr.Inspect()
	if !acmeInsp.Present || acmeInsp.Source != SourceACME || acmeInsp.ACME == nil || !acmeInsp.ACME.Enabled || acmeInsp.ACME.AccountKeyThumbprint == "" {
		t.Fatalf("ACME Inspect = %+v", acmeInsp)
	}
	if ac, err := mgr.GetCertificate(nil); err != nil || ac == nil {
		t.Fatalf("mgr.GetCertificate(ACME) = %v (%v)", ac, err)
	}
	if mgr.Expires().IsZero() || mgr.Status().Source != SourceACME {
		t.Fatalf("mgr(ACME) Expires/Status = %v / %+v", mgr.Expires(), mgr.Status())
	}

	// Export ACME cert key (encrypted default) and ACME account key (encrypted & plain).
	pass := []byte("export-passphrase-minimum-12")
	if _, err := mgr.ExportPrivateKey("tls", "", []byte("too-short")); !errors.Is(err, dnssec.ErrPassphraseTooShort) {
		t.Errorf("short passphrase err = %v, want ErrPassphraseTooShort", err)
	}
	encCertKey, err := mgr.ExportPrivateKey("tls", "", pass)
	if err != nil {
		t.Fatalf("ExportPrivateKey(acme tls, default encrypted): %v", err)
	}
	if !bytes.Contains(encCertKey, []byte("BEGIN ENCRYPTED PRIVATE KEY")) {
		t.Fatal("expected ENCRYPTED PRIVATE KEY PEM")
	}
	if _, err := dnssec.ParseAnyPrivateKeyPEM(encCertKey, pass); err != nil {
		t.Fatalf("decrypt exported ACME tls key: %v", err)
	}

	encAccKey, err := mgr.ExportPrivateKey("acme", dnssec.ExportPKCS8EncryptedPEM, pass)
	if err != nil {
		t.Fatalf("ExportPrivateKey(acme account): %v", err)
	}
	accPriv, err := dnssec.ParseAnyPrivateKeyPEM(encAccKey, pass)
	if err != nil {
		t.Fatalf("decrypt exported ACME account key: %v", err)
	}
	accEC, ok := accPriv.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("exported ACME account key type = %T, want *ecdsa.PrivateKey", accPriv)
	}
	if thumb, _ := jwkThumbprint(&accEC.PublicKey); thumb != acmeInsp.ACME.AccountKeyThumbprint {
		t.Errorf("exported account key thumbprint = %q, want %q", thumb, acmeInsp.ACME.AccountKeyThumbprint)
	}

	// Invalid export target and format must be rejected.
	if _, err := mgr.ExportPrivateKey("other", dnssec.ExportPKCS8PEM, nil); !errors.Is(err, ErrInvalidExportTarget) {
		t.Errorf("invalid target err = %v, want ErrInvalidExportTarget", err)
	}
	if _, err := mgr.ExportPrivateKey("tls", dnssec.ExportBINDPrivate, nil); !errors.Is(err, dnssec.ErrUnsupportedFormat) {
		t.Errorf("unsupported format err = %v, want ErrUnsupportedFormat", err)
	}

	// Install managed certificate: takes precedence over ACME for normal TLS,
	// while ALPN "acme-tls/1" MUST still delegate to ACME!
	mKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mKeyPEM, _ := marshalECDSAPrivateKeyPEM(mKey)
	_, mChain := ca.issueLeaf(t, "managed.example.net", []string{"managed.example.net"}, nil, &mKey.PublicKey, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	if _, _, err := mgr.InstallCertificate(InstallCertRequest{CertPEM: mChain, KeyPEM: mKeyPEM}); err != nil {
		t.Fatal(err)
	}
	normalCert, err := mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: "ns1.example.net", SupportedProtos: []string{"h2"}})
	if err != nil || normalCert.Leaf.Subject.CommonName != "managed.example.net" {
		t.Fatalf("normal cert = %v (%v), want managed.example.net", normalCert, err)
	}

	// Activate a TLS-ALPN-01 challenge on ACME and verify Manager delegates it!
	cleanup, err := acmeProv.activateChallenge("tls-alpn-01", "tok123", "tok123.thumb")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	alpnCert, err := mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: "ns1.example.net", SupportedProtos: []string{ALPNProto}})
	if err != nil || alpnCert.Leaf.Subject.CommonName != "ns1.example.net" {
		t.Fatalf("ALPN challenge cert = %v (%v), want ns1.example.net challenge cert", alpnCert, err)
	}

	// Managed ExportPrivateKey("tls") exports the managed key.
	expManaged, err := mgr.ExportPrivateKey("tls", dnssec.ExportPKCS8PEM, nil)
	if err != nil {
		t.Fatal(err)
	}
	parsedManaged, err := dnssec.ParseAnyPrivateKeyPEM(expManaged, nil)
	if err != nil {
		t.Fatal(err)
	}
	ecManaged, ok := parsedManaged.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("exported managed key type = %T, want *ecdsa.PrivateKey", parsedManaged)
	}
	if !ecManaged.PublicKey.Equal(&mKey.PublicKey) {
		t.Fatal("exported managed key does not match installed managed key")
	}

	// RollACMEAccountKey via Manager works even while managed cert is active.
	rolledThumb, err := mgr.RollACMEAccountKey(context.Background())
	if err != nil || rolledThumb == acmeInsp.ACME.AccountKeyThumbprint {
		t.Fatalf("RollACMEAccountKey = %q (%v)", rolledThumb, err)
	}
}

func TestManagerPrepareMasterKeyReencryptCommitAndAbort(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ca := newTestCA(t, "Reencrypt CA", now.Add(-24*time.Hour), now.Add(365*24*time.Hour))
	dataDir := t.TempDir()
	oldSealer := newTestLocalSealer(t)
	newSealer := newTestLocalSealer(t)

	mgr, err := NewManager(ManagerConfig{
		DataDir: dataDir,
		Sealer:  oldSealer,
		Now:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// Install managed certificate AND generate a pending CSR so both .enc files exist.
	k1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k1PEM, _ := marshalECDSAPrivateKeyPEM(k1)
	_, chain1 := ca.issueLeaf(t, "reenc.example.net", []string{"reenc.example.net"}, nil, &k1.PublicKey, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	if _, _, err := mgr.InstallCertificate(InstallCertRequest{CertPEM: chain1, KeyPEM: k1PEM}); err != nil {
		t.Fatal(err)
	}
	csrRes, err := mgr.GenerateCSR(GenerateCSRRequest{CommonName: "next.example.net", KeyAlgorithm: "ecdsa-p256"})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Prepare + Abort must leave live files encrypted under oldSealer and remove temps.
	_, abort, err := mgr.PrepareMasterKeyReencrypt(oldSealer.OpenLocal, newSealer.SealLocal)
	if err != nil {
		t.Fatalf("PrepareMasterKeyReencrypt (abort case): %v", err)
	}
	abort()
	abort() // idempotent

	// Verify no .tmp files left behind.
	entries, err := os.ReadDir(filepath.Join(dataDir, "tls"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp.") {
			t.Errorf("leftover temp file after abort: %s", e.Name())
		}
	}
	// Reloading with oldSealer still works; reloading with newSealer fails.
	if _, err := NewManager(ManagerConfig{DataDir: dataDir, Sealer: oldSealer, Now: func() time.Time { return now }}); err != nil {
		t.Fatalf("reload with oldSealer after abort failed: %v", err)
	}
	if _, err := NewManager(ManagerConfig{DataDir: dataDir, Sealer: newSealer, Now: func() time.Time { return now }}); err == nil {
		t.Fatal("expected reload with newSealer after abort to fail")
	}

	// 2. Prepare error (open failure / seal failure) must clean up and release mutex cleanly.
	if _, _, err := mgr.PrepareMasterKeyReencrypt(newSealer.OpenLocal, newSealer.SealLocal); err == nil {
		t.Fatal("expected error when opening with wrong key")
	}
	failingSealer := newTestLocalSealer(t)
	failingSealer.failAll = true
	if _, _, err := mgr.PrepareMasterKeyReencrypt(oldSealer.OpenLocal, failingSealer.SealLocal); err == nil {
		t.Fatal("expected error when seal fails")
	}
	if _, _, err := mgr.PrepareMasterKeyReencrypt(nil, newSealer.SealLocal); err == nil {
		t.Fatal("expected error with nil callbacks")
	}

	// 3. Prepare + Commit atomically switches both managed.key.enc and pending-csr.key.enc to newSealer.
	commit, _, err := mgr.PrepareMasterKeyReencrypt(oldSealer.OpenLocal, newSealer.SealLocal)
	if err != nil {
		t.Fatalf("PrepareMasterKeyReencrypt (commit case): %v", err)
	}
	if err := commit(); err != nil {
		t.Fatalf("commit failed: %v", err)
	}
	if err := commit(); err != nil { // idempotent
		t.Fatalf("second commit failed: %v", err)
	}

	// Old sealer can no longer open managed.key.enc.
	if _, err := NewManager(ManagerConfig{DataDir: dataDir, Sealer: oldSealer, Now: func() time.Time { return now }}); err == nil {
		t.Fatal("expected reload with oldSealer after commit to fail")
	}
	// New sealer reloads managed cert AND completes the pending CSR cleanly!
	reloaded, err := NewManager(ManagerConfig{DataDir: dataDir, Sealer: newSealer, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("reload with newSealer after commit failed: %v", err)
	}
	if insp := reloaded.Inspect(); !insp.Present || insp.PendingCSR == nil {
		t.Fatalf("reloaded inspect after commit = %+v", insp)
	}
	_, signedCSRChain := ca.signCSRPEM(t, csrRes.CSRPEM, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	afterCSR, _, err := reloaded.InstallCertificate(InstallCertRequest{CertPEM: signedCSRChain, CompleteCSR: true})
	if err != nil {
		t.Fatalf("CompleteCSR after master key rotation failed: %v", err)
	}
	if afterCSR.Subject != "CN=next.example.net" || afterCSR.PendingCSR != nil {
		t.Fatalf("unexpected state after CompleteCSR: %+v", afterCSR)
	}
}

func TestManagerInMemoryAndSecurityChecks(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ca := newTestCA(t, "Mem CA", now.Add(-24*time.Hour), now.Add(365*24*time.Hour))

	// DataDir without Sealer must be refused.
	if _, err := NewManager(ManagerConfig{DataDir: t.TempDir()}); err == nil {
		t.Fatal("expected NewManager(DataDir != '', Sealer == nil) to fail")
	}

	// In-memory mode (DataDir == "", Sealer == nil) supports full CSR -> CompleteCSR and no-op reencrypt.
	memMgr, err := NewManager(ManagerConfig{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	csr, err := memMgr.GenerateCSR(GenerateCSRRequest{CommonName: "mem.example.net", KeyAlgorithm: "ed25519"})
	if err != nil {
		t.Fatal(err)
	}
	_, signed := ca.signCSRPEM(t, csr.CSRPEM, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	insp, _, err := memMgr.InstallCertificate(InstallCertRequest{CertPEM: signed, CompleteCSR: true})
	if err != nil {
		t.Fatalf("in-memory CompleteCSR: %v", err)
	}
	if !insp.Present || insp.KeyAlgorithm != "ed25519" {
		t.Fatalf("in-memory inspect = %+v", insp)
	}
	commit, abort, err := memMgr.PrepareMasterKeyReencrypt(nil, nil)
	if err != nil || commit() != nil {
		t.Fatalf("in-memory PrepareMasterKeyReencrypt: err=%v", err)
	}
	abort()

	// Symlink rejection in <data_dir>/tls/.
	symDir := t.TempDir()
	realDir := t.TempDir()
	if err := os.Symlink(realDir, filepath.Join(symDir, "tls")); err != nil {
		t.Fatal(err)
	}
	if _, err := NewManager(ManagerConfig{DataDir: symDir, Sealer: newTestLocalSealer(t)}); !errors.Is(err, errSymlink) {
		t.Fatalf("symlink tls dir err = %v, want errSymlink", err)
	}

	// Symlink file inside <data_dir>/tls/ rejected on startup.
	symFileDir := t.TempDir()
	tlsSub := filepath.Join(symFileDir, "tls")
	if err := os.MkdirAll(tlsSub, 0o700); err != nil {
		t.Fatal(err)
	}
	targetFile := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(targetFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetFile, filepath.Join(tlsSub, pendingCSRKeyFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := NewManager(ManagerConfig{DataDir: symFileDir, Sealer: newTestLocalSealer(t)}); !errors.Is(err, errSymlink) {
		t.Fatalf("symlink pending-csr.key.enc err = %v, want errSymlink", err)
	}

	// Incomplete managed pair and unreadable pending-csr.json warn and do not crash startup.
	incDir := t.TempDir()
	incTLS := filepath.Join(incDir, "tls")
	if err := os.MkdirAll(incTLS, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(incTLS, managedCertFile), []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(incTLS, pendingCSRKeyFile), []byte("sealed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(incTLS, pendingCSRMetaFile), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	logger, err := ulog.New(ulog.Options{
		Server:  "ns1.example.net",
		Level:   ulog.LevelWarn,
		Service: []ulog.Destination{ulog.DestStdout},
		Stdout:  &logBuf,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Shutdown(context.Background()) }()
	incMgr, err := NewManager(ManagerConfig{DataDir: incDir, Sealer: newTestLocalSealer(t), Logger: logger})
	if err != nil {
		t.Fatalf("NewManager with incomplete pair / bad pending-csr.json: %v", err)
	}
	if insp := incMgr.Inspect(); insp.Present || insp.PendingCSR != nil {
		t.Fatalf("expected empty inspect for incomplete disk files, got %+v", insp)
	}

	// In-memory direct upload and sealer failure path.
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	kPEM, _ := marshalECDSAPrivateKeyPEM(k)
	_, ch := ca.issueLeaf(t, "mem-upload.example.net", []string{"mem-upload.example.net"}, nil, &k.PublicKey, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	if insp, _, err := memMgr.InstallCertificate(InstallCertRequest{CertPEM: ch, KeyPEM: kPEM}); err != nil || !insp.Present {
		t.Fatalf("in-memory upload failed: insp=%+v err=%v", insp, err)
	}
	failSealer := newTestLocalSealer(t)
	failSealer.failAll = true
	failMgr, err := NewManager(ManagerConfig{DataDir: t.TempDir(), Sealer: failSealer, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := failMgr.InstallCertificate(InstallCertRequest{CertPEM: ch, KeyPEM: kPEM}); err == nil {
		t.Fatal("expected seal failure during InstallCertificate")
	}
	if _, err := failMgr.GenerateCSR(GenerateCSRRequest{CommonName: "fail.example.net"}); err == nil {
		t.Fatal("expected seal failure during GenerateCSR")
	}

	// RSA 3072 & RSA 4096 CSR generation support.
	for _, tc := range []struct {
		alg  string
		bits int
	}{
		{"rsa-3072", 3072},
		{"rsa-4096", 4096},
	} {
		res, err := memMgr.GenerateCSR(GenerateCSRRequest{CommonName: tc.alg + ".example.net", KeyAlgorithm: tc.alg})
		if err != nil {
			t.Fatalf("GenerateCSR(%s): %v", tc.alg, err)
		}
		if res.KeyAlgorithm != tc.alg || res.KeyBits != tc.bits {
			t.Errorf("GenerateCSR(%s) = %s/%d, want %s/%d", tc.alg, res.KeyAlgorithm, res.KeyBits, tc.alg, tc.bits)
		}
	}

	// Zero-value File.ExportPrivateKeyDER returns ErrNoCertificate.
	var zeroFile File
	if _, err := zeroFile.ExportPrivateKeyDER(); !errors.Is(err, ErrNoCertificate) {
		t.Errorf("zero File.ExportPrivateKeyDER = %v, want ErrNoCertificate", err)
	}

	// clearPrivateKey must zero discarded ECDSA scalar D (D-0064).
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clearPrivateKey(ecKey)
	if ecKey.D.Sign() != 0 { //nolint:staticcheck // SA1019: verifying zeroing of discarded ECDSA scalar per D-0064
		t.Fatalf("expected clearPrivateKey to zero ECDSA D, got Sign()=%d", ecKey.D.Sign()) //nolint:staticcheck // SA1019: verifying zeroing of discarded ECDSA scalar per D-0064
	}

	// readSecureFile must immediately reject a FIFO without blocking.
	fifoBase := t.TempDir()
	sd, err := newSecureDir(filepath.Join(fifoBase, "tls"), "tls")
	if err != nil {
		t.Fatal(err)
	}
	fifoPath := filepath.Join(sd.dir, managedCertFile)
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	fifoErrCh := make(chan error, 1)
	go func() {
		_, rerr := sd.readSecureFile(managedCertFile)
		fifoErrCh <- rerr
	}()
	select {
	case rerr := <-fifoErrCh:
		if rerr == nil || !strings.Contains(rerr.Error(), "not a regular file") {
			t.Fatalf("readSecureFile(fifo) = %v, want 'not a regular file'", rerr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("readSecureFile blocked on FIFO instead of rejecting non-regular file")
	}
}
