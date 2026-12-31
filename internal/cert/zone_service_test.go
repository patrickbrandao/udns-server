package cert

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func openTestCertStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func mustParseDNSName(t *testing.T, s string) dns.Name {
	t.Helper()
	n, err := dns.ParseName(s)
	if err != nil {
		t.Fatalf("dns.ParseName(%q): %v", s, err)
	}
	return n
}

func mustCreatePrimaryZone(t *testing.T, st *store.Store, zoneStr string, zoneData store.ZoneData) dns.Name {
	t.Helper()
	z := mustParseDNSName(t, zoneStr)
	ns1 := mustParseDNSName(t, "ns1."+strings.TrimSuffix(z.String(), ".")+".")
	rname := mustParseDNSName(t, "hostmaster."+strings.TrimSuffix(z.String(), ".")+".")
	soa := dns.SOA{MName: ns1, RName: rname, Refresh: 3600, Retry: 600, Expire: 86400, Minimum: 300}
	soaSet, err := dns.NewRRset(z, dns.TypeSOA, 3600, [][]byte{soa.AppendData(nil)})
	if err != nil {
		t.Fatalf("NewRRset SOA: %v", err)
	}
	nsSet, err := dns.NewRRset(z, dns.TypeNS, 3600, [][]byte{ns1.AppendWire(nil)})
	if err != nil {
		t.Fatalf("NewRRset NS: %v", err)
	}

	items := []store.EditItem{
		{Key: store.ZoneKey(z), Value: store.Value{Data: store.EncodeZoneData(zoneData)}},
	}
	if store.NormalizeZoneKind(zoneData.Kind) == store.ZoneKindPrimary {
		items = append(items,
			store.EditItem{Key: store.RRsetKey(z, z, dns.TypeSOA), Value: store.Value{RRset: &soaSet}},
			store.EditItem{Key: store.RRsetKey(z, z, dns.TypeNS), Value: store.Value{RRset: &nsSet}},
		)
	}
	if _, err := st.Commit(context.Background(), store.Edit{
		Author: "admin",
		Source: store.SourceAPI,
		Items:  items,
	}); err != nil {
		t.Fatalf("commit zone %s: %v", zoneStr, err)
	}
	return z
}

func mustSignTestCertPEM(t *testing.T, key *AsymmetricKey, sans []string, notBefore, notAfter time.Time) ([]byte, []byte, []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Manual Intermediate CA"},
		NotBefore:             notBefore.Add(-time.Hour),
		NotAfter:              notAfter.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          []byte{0x11, 0x22, 0x33, 0x44},
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	var pub any
	switch {
	case key.ecdsaKey != nil:
		pub = &key.ecdsaKey.PublicKey
	case key.rsaKey != nil:
		pub = &key.rsaKey.PublicKey
	case key.ed25519Key != nil:
		pub = key.ed25519Key.Public()
	case key.mldsaKey != nil:
		pub = key.mldsaKey.PublicKey()
	default:
		t.Fatalf("unsupported test cert signing key algorithm %s", key.Algorithm)
	}

	leafTmpl := &x509.Certificate{
		SerialNumber:   big.NewInt(4242),
		Subject:        pkix.Name{CommonName: sans[0]},
		DNSNames:       sans,
		NotBefore:      notBefore,
		NotAfter:       notAfter,
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		AuthorityKeyId: caCert.SubjectKeyId,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, pub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	chainPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	fullPEM := append(bytes.Clone(certPEM), chainPEM...)
	return certPEM, chainPEM, fullPEM
}

func TestZoneCertServiceManagedKeyCRUDAndPQC(t *testing.T) {
	ctx := context.Background()
	st := openTestCertStore(t)
	z := mustCreatePrimaryZone(t, st, "example.com.", store.ZoneData{})

	now := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	svc, err := NewZoneCertService(ZoneCertServiceConfig{
		Store: st,
		Now:   func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. RSA-16384 generation blocked when AllowRSA16384Generate is false.
	if _, _, err := svc.CreateManagedKey(ctx, CreateManagedKeyRequest{
		Zone:      z,
		KeyID:     "huge-rsa",
		Algorithm: "rsa-16384",
	}); !errors.Is(err, ErrRSA16384Disallowed) {
		t.Fatalf("expected ErrRSA16384Disallowed, got %v", err)
	}

	// 2. Create ML-DSA-65 key in zone and verify CSR + seed/expanded/both + encrypted export.
	mk, mv, err := svc.CreateManagedKey(ctx, CreateManagedKeyRequest{
		Zone:        z,
		KeyID:       "pqc-key",
		Algorithm:   "ml-dsa-65",
		Description: "Primary PQC key",
		Actor:       EditActor{Author: "admin", Source: store.SourceAPI},
	})
	if err != nil {
		t.Fatalf("CreateManagedKey(ml-dsa-65): %v", err)
	}
	if mk.Data.CurrentVersion != 1 || mv.Data.Algorithm != "ml-dsa-65" || mv.Data.Status != store.ManagedKeyStatusActive {
		t.Fatalf("unexpected created key: mk=%+v mv=%+v", mk.Data, mv.Data)
	}

	// Duplicate key ID rejected.
	if _, _, err := svc.CreateManagedKey(ctx, CreateManagedKeyRequest{
		Zone:      z,
		KeyID:     "pqc-key",
		Algorithm: "ecdsa-p384",
	}); !errors.Is(err, ErrManagedKeyExists) {
		t.Fatalf("expected ErrManagedKeyExists, got %v", err)
	}

	// Generate PKCS#10 CSR and verify cryptographically.
	csrPEM, err := svc.GenerateManagedKeyCSR(ctx, z, "pqc-key", 0, GenerateManagedKeyCSRRequest{
		CommonName: "example.com",
		SANs:       []string{"example.com", "*.example.com"},
	})
	if err != nil {
		t.Fatalf("GenerateManagedKeyCSR(ml-dsa-65): %v", err)
	}
	parsedCSR, err := VerifyAsymmetricCSR(csrPEM)
	if err != nil {
		t.Fatalf("VerifyAsymmetricCSR: %v", err)
	}
	if parsedCSR.Algorithm != AlgMLDSA65 || len(parsedCSR.DNSNames) != 2 {
		t.Fatalf("unexpected parsed CSR: %+v", parsedCSR)
	}

	// Export plaintext default (seed-only), expanded, both, and encrypted PBES2.
	plainPEM, _, err := svc.ExportManagedKeyPrivate(ctx, z, "pqc-key", 1, ExportKeyOptions{})
	if err != nil || !strings.Contains(string(plainPEM), "BEGIN PRIVATE KEY") {
		t.Fatalf("plaintext export failed: err=%v", err)
	}
	defer clear(plainPEM)

	expPEM, _, err := svc.ExportManagedKeyPrivate(ctx, z, "pqc-key", 1, ExportKeyOptions{PQCFormat: PQCFormatExpanded})
	if err != nil {
		t.Fatalf("expanded export failed: %v", err)
	}
	defer clear(expPEM)

	bothPEM, _, err := svc.ExportManagedKeyPrivate(ctx, z, "pqc-key", 1, ExportKeyOptions{PQCFormat: PQCFormatBoth})
	if err != nil {
		t.Fatalf("both export failed: %v", err)
	}
	defer clear(bothPEM)

	// Short passphrase rejected.
	if _, _, err := svc.ExportManagedKeyPrivate(ctx, z, "pqc-key", 1, ExportKeyOptions{
		Encrypted:  true,
		Passphrase: []byte("too-short"),
	}); !errors.Is(err, ErrPassphraseTooShort) {
		t.Fatalf("expected ErrPassphraseTooShort, got %v", err)
	}

	encPEM, _, err := svc.ExportManagedKeyPrivate(ctx, z, "pqc-key", 1, ExportKeyOptions{
		Encrypted:  true,
		Passphrase: []byte("very-strong-passphrase-2026"),
	})
	if err != nil || !strings.Contains(string(encPEM), "BEGIN ENCRYPTED PRIVATE KEY") {
		t.Fatalf("encrypted export failed: err=%v", err)
	}
	defer clear(encPEM)

	// 3. Import encrypted PKCS#8 key into global vault!
	impKey, impVer, err := svc.ImportManagedKey(ctx, ImportManagedKeyRequest{
		Zone:          dns.Name{}, // global
		KeyID:         "global-imported-pqc",
		PrivateKeyPEM: encPEM,
		Passphrase:    []byte("very-strong-passphrase-2026"),
		Actor:         EditActor{Author: "admin", Source: store.SourceAPI},
	})
	if err != nil {
		t.Fatalf("ImportManagedKey(encrypted): %v", err)
	}
	if !impVer.Data.Imported || impKey.Data.Algorithm != "ml-dsa-65" {
		t.Fatalf("unexpected imported key: %+v %+v", impKey.Data, impVer.Data)
	}

	// 4. UpdateManagedKeyPolicy & RotateManagedKey.
	rot := true
	newAlg := "ecdsa-p384"
	desc := "Updated description"
	updated, err := svc.UpdateManagedKeyPolicy(ctx, z, "pqc-key", ManagedKeyPolicyPatch{
		RotateOnRenew: &rot,
		Algorithm:     &newAlg,
		Description:   &desc,
	})
	if err != nil {
		t.Fatalf("UpdateManagedKeyPolicy: %v", err)
	}
	if !updated.Data.RotateOnRenew || updated.Data.Algorithm != "ecdsa-p384" || updated.Data.Description != desc {
		t.Fatalf("unexpected updated policy: %+v", updated.Data)
	}

	now = now.Add(time.Hour)
	mk2, mv2, err := svc.RotateManagedKey(ctx, z, "pqc-key", RotateManagedKeyRequest{
		Reason: "scheduled_rotation",
	})
	if err != nil {
		t.Fatalf("RotateManagedKey: %v", err)
	}
	if mk2.Data.CurrentVersion != 2 || mv2.KeyVersion != 2 || mv2.Data.Algorithm != "ecdsa-p384" {
		t.Fatalf("unexpected rotated key: mk=%+v mv=%+v", mk2.Data, mv2.Data)
	}
	v1After, err := st.GetManagedKeyVersion(ctx, z, "pqc-key", 1)
	if err != nil || v1After.Data.Status != store.ManagedKeyStatusRetired || v1After.Data.ReplacedAt == nil {
		t.Fatalf("v1 should be retired with ReplacedAt, got %+v err=%v", v1After.Data, err)
	}

	// 5. DeleteManagedKey works when unreferenced.
	if err := svc.DeleteManagedKey(ctx, dns.Name{}, "global-imported-pqc", EditActor{}); err != nil {
		t.Fatalf("DeleteManagedKey(global): %v", err)
	}
	if _, err := st.GetManagedKey(ctx, dns.Name{}, "global-imported-pqc"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected global key deleted, got %v", err)
	}
}

func TestZoneCertServiceConfigureRecordQuotasManualUploadAndAtomicBundle(t *testing.T) {
	ctx := context.Background()
	st := openTestCertStore(t)

	// Create tenant with max_zone_certificates = 2.
	tenantJSON, err := json.Marshal(map[string]any{
		"name":   "Acme Tenant",
		"quotas": map[string]int{"max_zone_certificates": 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.TenantKey("acme"), Value: store.Value{Data: tenantJSON}}},
	}); err != nil {
		t.Fatal(err)
	}

	z := mustCreatePrimaryZone(t, st, "example.com.", store.ZoneData{TenantID: "acme"})
	revZone := mustCreatePrimaryZone(t, st, "1.0.10.in-addr.arpa.", store.ZoneData{})
	disabledZone := mustCreatePrimaryZone(t, st, "disabled.example.", store.ZoneData{Disabled: true})
	secZone := mustCreatePrimaryZone(t, st, "secondary.example.", store.ZoneData{Kind: store.ZoneKindSecondary})

	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	autoRot := true
	svc, err := NewZoneCertService(ZoneCertServiceConfig{
		Store: st,
		Now:   func() time.Time { return now },
		Config: func() config.ZoneCertificatesConfig {
			return config.ZoneCertificatesConfig{
				Enabled:                true,
				DefaultProfile:         "letsencrypt",
				DefaultIncludeApex:     true,
				DefaultIncludeWildcard: true,
				DefaultKeyAlgorithm:    "ecdsa-p384",
				MaxSANsPerCert:         3,
				MaxCertsPerZone:        5,
				Profiles: map[string]config.ZoneCertProfileConfig{
					"letsencrypt": {
						Directory:            "https://acme.test/directory",
						AcceptTerms:          true,
						AutoRotateOnCAReject: &autoRot,
					},
				},
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Ineligible zones rejected.
	for _, badZ := range []dns.Name{revZone, disabledZone, secZone} {
		if _, err := svc.ConfigureZoneCertificate(ctx, badZ, ConfigureZoneCertRequest{Enabled: true}); !errors.Is(err, ErrZoneNotEligible) {
			t.Fatalf("expected ErrZoneNotEligible for %s, got %v", badZ, err)
		}
	}

	// 2. SAN outside zone and max_sans_per_cert enforced.
	if _, err := svc.ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
		Enabled:   true,
		ExtraSANs: []string{"evil.other.com"},
	}); !errors.Is(err, ErrSANOutsideZone) {
		t.Fatalf("expected ErrSANOutsideZone, got %v", err)
	}
	if _, err := svc.ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
		Enabled:   true,
		ExtraSANs: []string{"a.example.com", "b.example.com"}, // + apex + wildcard = 4 > max 3
	}); !errors.Is(err, ErrSANLimitExceeded) {
		t.Fatalf("expected ErrSANLimitExceeded, got %v", err)
	}

	// 3. ConfigureZoneCertificate auto-creates "default" ManagedKey and sets [example.com, *.example.com].
	certRec, err := svc.ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
		Enabled: true,
		Actor:   EditActor{Author: "admin", Source: store.SourceAPI},
	})
	if err != nil {
		t.Fatalf("ConfigureZoneCertificate: %v", err)
	}
	if certRec.Data.KeyID != "default" || !certRec.Data.DNS01Enabled || len(certRec.Data.SANs) != 2 {
		t.Fatalf("unexpected configured cert: %+v", certRec.Data)
	}
	// Deleting "default" key while bound to active cert must be refused!
	if err := svc.DeleteManagedKey(ctx, z, "default", EditActor{}); !errors.Is(err, ErrManagedKeyInUse) {
		t.Fatalf("expected ErrManagedKeyInUse, got %v", err)
	}

	// 4. CreateRecordCertificate creates 2nd active cert; 3rd hits tenant max_zone_certificates=2!
	recCert, err := svc.CreateRecordCertificate(ctx, z, CreateRecordCertRequest{
		RecordName: "mail.example.com",
		Enabled:    true,
		Actor:      EditActor{Author: "editor", Source: store.SourceAPI},
	})
	if err != nil {
		t.Fatalf("CreateRecordCertificate: %v", err)
	}
	if recCert.CertID != "mail.example.com" || recCert.Data.Scope != store.ZoneCertScopeRecord {
		t.Fatalf("unexpected record cert: %+v", recCert.Data)
	}
	if _, err := svc.CreateRecordCertificate(ctx, z, CreateRecordCertRequest{
		RecordName: "imap.example.com",
		Enabled:    true,
	}); !errors.Is(err, ErrTenantCertQuotaExceeded) {
		t.Fatalf("expected ErrTenantCertQuotaExceeded, got %v", err)
	}

	// 5. UploadManualCertificate matching existing vault key (no private key in upload!).
	defaultKey, _, err := svc.loadManagedKeyAsymmetric(ctx, z, "default", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer defaultKey.Clear()

	_, _, fullPEMv1 := mustSignTestCertPEM(t, defaultKey, []string{"example.com", "*.example.com"}, now.Add(-time.Hour), now.Add(365*24*time.Hour))
	upCert1, upVer1, err := svc.UploadManualCertificate(ctx, z, "default", UploadManualCertRequest{
		CertPEM: fullPEMv1,
		Actor:   EditActor{Author: "admin", Source: store.SourceAPI},
	})
	if err != nil {
		t.Fatalf("UploadManualCertificate (vault match): %v", err)
	}
	if upCert1.Data.CurrentVersion != 1 || upVer1.Data.KeyID != "default" || upVer1.Data.KeyVersion != 1 || upVer1.Data.Hashes.BundleSHA256 == "" {
		t.Fatalf("unexpected manual cert v1: cert=%+v ver=%+v", upCert1.Data, upVer1.Data)
	}

	// Expired upload rejected unless AllowExpired=true.
	_, _, expiredPEM := mustSignTestCertPEM(t, defaultKey, []string{"example.com"}, now.Add(-48*time.Hour), now.Add(-time.Hour))
	if _, _, err := svc.UploadManualCertificate(ctx, z, "default", UploadManualCertRequest{
		CertPEM: expiredPEM,
	}); !errors.Is(err, ErrCertificateExpired) {
		t.Fatalf("expected ErrCertificateExpired, got %v", err)
	}

	// 6. UploadManualCertificate with a brand-new PQC ML-DSA-65 private key -> creates key v2 + cert v2 atomically!
	pqcLeafKey, err := GenerateAsymmetricKey(AlgMLDSA65, GenerateKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer pqcLeafKey.Clear()
	pqcPrivPEM, err := MarshalPrivateKeyPEM(pqcLeafKey, ExportKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(pqcPrivPEM)
	_, _, fullPEMv2 := mustSignTestCertPEM(t, pqcLeafKey, []string{"example.com", "*.example.com"}, now.Add(-time.Hour), now.Add(400*24*time.Hour))

	// First test mismatched private key rejection.
	wrongKey, _ := GenerateAsymmetricKey(AlgECDSAP256, GenerateKeyOptions{})
	defer wrongKey.Clear()
	wrongPrivPEM, _ := MarshalPrivateKeyPEM(wrongKey, ExportKeyOptions{})
	defer clear(wrongPrivPEM)
	if _, _, err := svc.UploadManualCertificate(ctx, z, "default", UploadManualCertRequest{
		CertPEM:       fullPEMv2,
		PrivateKeyPEM: wrongPrivPEM,
	}); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("expected ErrKeyMismatch, got %v", err)
	}

	// Also test unmatched vault key when PrivateKeyPEM is omitted.
	if _, _, err := svc.UploadManualCertificate(ctx, z, "default", UploadManualCertRequest{
		CertPEM: fullPEMv2,
	}); !errors.Is(err, ErrCertificateNoMatchingKey) {
		t.Fatalf("expected ErrCertificateNoMatchingKey, got %v", err)
	}

	now = now.Add(time.Minute)
	upCert2, upVer2, err := svc.UploadManualCertificate(ctx, z, "default", UploadManualCertRequest{
		CertPEM:       fullPEMv2,
		PrivateKeyPEM: pqcPrivPEM,
		Actor:         EditActor{Author: "admin", Source: store.SourceAPI},
	})
	if err != nil {
		t.Fatalf("UploadManualCertificate (PQC pair): %v", err)
	}
	if upCert2.Data.CurrentVersion != 2 || upVer2.Data.KeyVersion != 2 || upVer2.Data.KeyAlgorithm != "ml-dsa-65" {
		t.Fatalf("unexpected manual cert v2: cert=%+v ver=%+v", upCert2.Data, upVer2.Data)
	}

	// 7. Verify atomic bundle binding: latest (v2) returns key v2 + cert v2; history (v1) returns key v1 + cert v1!
	bundleV2, err := svc.BuildCertificateBundle(ctx, z, "default", 0, true, ExportKeyOptions{})
	if err != nil {
		t.Fatalf("BuildCertificateBundle(latest): %v", err)
	}
	if bundleV2.CertVersion != 2 || bundleV2.KeyVersion != 2 || bundleV2.ETag != FormatETag(bundleV2.Hashes.BundleSHA256) {
		t.Fatalf("unexpected v2 bundle: ver=%d keyVer=%d etag=%q", bundleV2.CertVersion, bundleV2.KeyVersion, bundleV2.ETag)
	}
	// Verify every file from GetCertificateFile matches SHA256SUMS!
	for _, fn := range []string{"privkey.pem", "pubkey.pem", "cert.pem", "chain.pem", "fullchain.pem", "SHA256SUMS"} {
		f, err := svc.GetCertificateFile(ctx, z, "default", 0, fn, ExportKeyOptions{})
		if err != nil {
			t.Fatalf("GetCertificateFile(%s): %v", fn, err)
		}
		if f.ETag != bundleV2.ETag {
			t.Fatalf("file %s ETag mismatch", fn)
		}
		if fn != "SHA256SUMS" {
			sum := sha256.Sum256(f.Content)
			hexSum := hex.EncodeToString(sum[:])
			if !strings.Contains(bundleV2.SHA256SUMS, hexSum+"  "+fn) {
				t.Fatalf("SHA256SUMS missing exact digest for %s", fn)
			}
		}
		f.Clear()
	}
	if _, err := svc.GetCertificateFile(ctx, z, "default", 0, "unknown.txt", ExportKeyOptions{}); !errors.Is(err, ErrInvalidFileName) {
		t.Fatalf("expected ErrInvalidFileName, got %v", err)
	}

	// Historical v1 bundle MUST still return v1 key matching v1 cert!
	bundleV1, err := svc.BuildCertificateBundle(ctx, z, "default", 1, true, ExportKeyOptions{})
	if err != nil {
		t.Fatalf("BuildCertificateBundle(v1): %v", err)
	}
	if bundleV1.CertVersion != 1 || bundleV1.KeyVersion != 1 || bundleV1.KeyAlgorithm != "ecdsa-p384" {
		t.Fatalf("v1 bundle broke historical binding: %+v", bundleV1)
	}
	v1KeyParsed, err := ParseAsymmetricPrivateKey([]byte(bundleV1.PrivateKey), nil)
	if err != nil {
		t.Fatalf("parse v1 bundle private key: %v", err)
	}
	defer v1KeyParsed.Clear()
	v1Blk, _ := pem.Decode([]byte(bundleV1.Certificate))
	v1SPKI, _ := ExtractCertSPKIDER(v1Blk.Bytes)
	if !PublicKeysMatch(v1SPKI, v1KeyParsed.SPKIDER()) {
		t.Fatal("v1 bundle private key does not match v1 certificate!")
	}

	// 8. DeleteZoneCertificate with keepHistory=true retains versions; keepHistory=false deletes all versions.
	if err := svc.DeleteZoneCertificate(ctx, z, "default", true, EditActor{}); err != nil {
		t.Fatalf("DeleteZoneCertificate(keepHistory=true): %v", err)
	}
	if vers, err := st.ListZoneCertificateVersions(ctx, z, "default"); err != nil || len(vers) != 2 {
		t.Fatalf("expected 2 retained versions after keepHistory=true, got %d err=%v", len(vers), err)
	}
	if err := svc.DeleteZoneCertificate(ctx, z, "mail.example.com", false, EditActor{}); err != nil {
		t.Fatalf("DeleteZoneCertificate(keepHistory=false): %v", err)
	}
	if _, err := st.GetZoneCertificate(ctx, z, "mail.example.com"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected mail.example.com cert deleted, got %v", err)
	}
}

func TestZoneCertServiceEdgeCasesSANsExpandedPQCAndGlobalKeyMatch(t *testing.T) {
	ctx := context.Background()
	st := openTestCertStore(t)
	z := mustCreatePrimaryZone(t, st, "example.com.", store.ZoneData{})

	now := time.Date(2026, 12, 31, 14, 0, 0, 0, time.UTC)
	svc, err := NewZoneCertService(ZoneCertServiceConfig{
		Store: st,
		Now:   func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. ValidateSANForZone edge cases.
	badSANs := []string{
		"", " example.com", "192.0.2.1", "*.*.example.com", "bad label.example.com",
		"-bad.example.com", "singlelabel", "other.org", "*.other.org",
	}
	for _, s := range badSANs {
		if _, err := ValidateSANForZone(z, s); err == nil {
			t.Errorf("ValidateSANForZone(%q) succeeded, want error", s)
		}
	}
	if got, err := ValidateSANForZone(z, "*.API.Example.COM."); err != nil || got != "*.api.example.com" {
		t.Fatalf("ValidateSANForZone wildcard = (%q, %v)", got, err)
	}

	// 2. Import expandedKey-only ML-DSA-44 key -> stored with PQCFormatExpanded and re-exported as expanded!
	rawMLDSA, err := GenerateAsymmetricKey(AlgMLDSA44, GenerateKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer rawMLDSA.Clear()
	expandedPEM, err := MarshalPrivateKeyPEM(rawMLDSA, ExportKeyOptions{PQCFormat: PQCFormatExpanded})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(expandedPEM)

	_, expVer, err := svc.ImportManagedKey(ctx, ImportManagedKeyRequest{
		Zone:          z,
		KeyID:         "mldsa-expanded",
		PrivateKeyPEM: expandedPEM,
	})
	if err != nil {
		t.Fatalf("ImportManagedKey(expanded ML-DSA): %v", err)
	}
	if expVer.Data.Algorithm != "ml-dsa-44" {
		t.Fatalf("unexpected alg %q", expVer.Data.Algorithm)
	}
	exportedExp, _, err := svc.ExportManagedKeyPrivate(ctx, z, "mldsa-expanded", 1, ExportKeyOptions{})
	if err != nil {
		t.Fatalf("ExportManagedKeyPrivate(expanded): %v", err)
	}
	defer clear(exportedExp)

	// 3. RotateManagedKey by importing an existing key + marking previous version compromised.
	rotKey, _ := GenerateAsymmetricKey(AlgECDSAP256, GenerateKeyOptions{})
	defer rotKey.Clear()
	rotPrivPEM, _ := MarshalPrivateKeyPEM(rotKey, ExportKeyOptions{})
	defer clear(rotPrivPEM)
	_, mv2, err := svc.RotateManagedKey(ctx, z, "mldsa-expanded", RotateManagedKeyRequest{
		PrivateKeyPEM:           rotPrivPEM,
		Reason:                  "keyCompromise",
		MarkPreviousCompromised: true,
	})
	if err != nil || mv2.KeyVersion != 2 || !mv2.Data.Imported {
		t.Fatalf("RotateManagedKey(import): mv2=%+v err=%v", mv2, err)
	}
	v1Check, _ := st.GetManagedKeyVersion(ctx, z, "mldsa-expanded", 1)
	if v1Check.Data.Status != store.ManagedKeyStatusCompromised || v1Check.Data.CompromisedAt == nil {
		t.Fatalf("expected v1 compromised, got %+v", v1Check.Data)
	}

	// 4. Create global key and match it automatically in UploadManualCertificate for a new record cert!
	_, _, err = svc.CreateManagedKey(ctx, CreateManagedKeyRequest{
		Zone:      dns.Name{},
		KeyID:     "global-ec",
		Algorithm: "ecdsa-p256",
	})
	if err != nil {
		t.Fatal(err)
	}
	globalKey, _, err := svc.loadManagedKeyAsymmetric(ctx, dns.Name{}, "global-ec", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer globalKey.Clear()

	_, _, webCertPEM := mustSignTestCertPEM(t, globalKey, []string{"web.example.com"}, now.Add(-time.Hour), now.Add(365*24*time.Hour))
	upCert, upVer, err := svc.UploadManualCertificate(ctx, z, "web.example.com", UploadManualCertRequest{
		CertPEM:    webCertPEM,
		RecordName: "web.example.com",
	})
	if err != nil {
		t.Fatalf("UploadManualCertificate(global vault match): %v", err)
	}
	if !upCert.Data.KeyIsGlobal || upCert.Data.KeyID != "global-ec" || upVer.Data.KeyID != "global-ec" {
		t.Fatalf("expected global-ec match: cert=%+v ver=%+v", upCert.Data, upVer.Data)
	}
	// Deleting global key while bound to active cert must be refused!
	if err := svc.DeleteManagedKey(ctx, dns.Name{}, "global-ec", EditActor{}); !errors.Is(err, ErrManagedKeyInUse) {
		t.Fatalf("expected ErrManagedKeyInUse for bound global key, got %v", err)
	}
	// BuildCertificateBundle for global-key-bound cert succeeds.
	b, err := svc.BuildCertificateBundle(ctx, z, "web.example.com", 0, true, ExportKeyOptions{})
	if err != nil || b.PrivateKey == "" {
		t.Fatalf("BuildCertificateBundle(global key): err=%v", err)
	}

	// 5. ConfigureZoneCertificate update path (disabling apex, updating extra SANs, toggling enabled=false).
	f := false
	tr := true
	cfgRec, err := svc.ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
		Enabled:         true,
		IncludeApex:     &f,
		IncludeWildcard: &tr,
		ExtraSANs:       []string{"api.example.com"},
		KeyID:           "global-ec",
		KeyIsGlobal:     true,
		RotateOnRenew:   &tr,
	})
	if err != nil {
		t.Fatalf("ConfigureZoneCertificate(global key): %v", err)
	}
	if len(cfgRec.Data.SANs) != 2 || !cfgRec.Data.KeyIsGlobal || !cfgRec.Data.EffectiveRotateOnRenew() {
		t.Fatalf("unexpected configured cert: %+v", cfgRec.Data)
	}
	// Update to disabled.
	cfgRec2, err := svc.ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
		Enabled:         false,
		IncludeApex:     &f,
		IncludeWildcard: &tr,
		KeyID:           "global-ec",
		KeyIsGlobal:     true,
	})
	if err != nil || cfgRec2.Data.Status != store.ZoneCertStatusDisabled {
		t.Fatalf("expected disabled status, got %+v err=%v", cfgRec2.Data, err)
	}
}
