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
	"slices"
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
	defer bundleV2.Clear()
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
	defer bundleV1.Clear()
	if bundleV1.CertVersion != 1 || bundleV1.KeyVersion != 1 || bundleV1.KeyAlgorithm != "ecdsa-p384" {
		t.Fatalf("v1 bundle broke historical binding: %+v", bundleV1)
	}
	v1KeyParsed, err := ParseAsymmetricPrivateKey(bundleV1.PrivateKeyPEM, nil)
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
	if err != nil || len(b.PrivateKeyPEM) == 0 {
		t.Fatalf("BuildCertificateBundle(global key): err=%v", err)
	}
	b.Clear()
	if len(b.PrivateKeyPEM) != 0 {
		t.Fatal("expected Clear() to wipe PrivateKeyPEM")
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

func TestZoneCertServiceTask163ReviewFixes(t *testing.T) {
	ctx := context.Background()
	st := openTestCertStore(t)
	z := mustCreatePrimaryZone(t, st, "example.com.", store.ZoneData{})
	z2 := mustCreatePrimaryZone(t, st, "second.example.", store.ZoneData{})

	now := time.Date(2026, 12, 31, 16, 0, 0, 0, time.UTC)
	svc, err := NewZoneCertService(ZoneCertServiceConfig{
		Store: st,
		Now:   func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. [M2] Reject CanSign == false algorithms across ConfigureZoneCertificate,
	// CreateRecordCertificate, UploadManualCertificate, and UpdateManagedKeyPolicy (TLS usage).
	nonSignAlgs := []string{"ml-kem-768", "xwing", "x25519", "x448", "brainpool-p256r1"}
	for _, alg := range nonSignAlgs {
		if _, err := svc.ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
			Enabled:      true,
			KeyID:        "bad-" + alg,
			KeyAlgorithm: alg,
		}); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Errorf("ConfigureZoneCertificate(%s) = %v, want ErrUnsupportedAlgorithm", alg, err)
		}
		if _, err := svc.CreateRecordCertificate(ctx, z, CreateRecordCertRequest{
			RecordName:   "rec.example.com",
			Enabled:      true,
			KeyID:        "badrec-" + alg,
			KeyAlgorithm: alg,
		}); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Errorf("CreateRecordCertificate(%s) = %v, want ErrUnsupportedAlgorithm", alg, err)
		}
	}

	// Existing non-signing key (e.g. Usage="pqc", ml-kem-768) cannot be bound to TLS cert.
	if _, _, err := svc.CreateManagedKey(ctx, CreateManagedKeyRequest{
		Zone:      z,
		KeyID:     "kem-key",
		Algorithm: "ml-kem-768",
		Usage:     "pqc",
	}); err != nil {
		t.Fatalf("CreateManagedKey(ml-kem-768, pqc): %v", err)
	}
	if _, err := svc.ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
		Enabled: true,
		KeyID:   "kem-key",
	}); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("ConfigureZoneCertificate(existing ml-kem-768) = %v, want ErrUnsupportedAlgorithm", err)
	}

	// TLS ManagedKey policy rejects switching algorithm to CanSign==false; non-TLS pqc key allows it.
	tlsKeyRec, _, err := svc.CreateManagedKey(ctx, CreateManagedKeyRequest{
		Zone:      z,
		KeyID:     "tls-key-a",
		Algorithm: "ecdsa-p256",
		Usage:     "tls",
	})
	if err != nil {
		t.Fatal(err)
	}
	badAlg := "x25519"
	if _, err := svc.UpdateManagedKeyPolicy(ctx, z, "tls-key-a", ManagedKeyPolicyPatch{
		Algorithm: &badAlg,
	}); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("UpdateManagedKeyPolicy(tls -> x25519) = %v, want ErrUnsupportedAlgorithm", err)
	}
	okKem := "ml-kem-1024"
	if _, err := svc.UpdateManagedKeyPolicy(ctx, z, "kem-key", ManagedKeyPolicyPatch{
		Algorithm: &okKem,
	}); err != nil {
		t.Fatalf("UpdateManagedKeyPolicy(pqc -> ml-kem-1024) should succeed: %v", err)
	}

	// 2. [M2] Switching key_id updates KeyVersion to target key's CurrentVersion, and
	// conflicting KeyAlgorithm against existing key is rejected.
	if _, _, err := svc.RotateManagedKey(ctx, z, "tls-key-a", RotateManagedKeyRequest{Reason: "bump-v2"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.CreateManagedKey(ctx, CreateManagedKeyRequest{
		Zone:      z,
		KeyID:     "tls-key-b",
		Algorithm: "ecdsa-p384",
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.RotateManagedKey(ctx, z, "tls-key-b", RotateManagedKeyRequest{Reason: "v2"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.RotateManagedKey(ctx, z, "tls-key-b", RotateManagedKeyRequest{Reason: "v3"}); err != nil {
		t.Fatal(err)
	}
	// Reject conflicting KeyAlgorithm vs existing tls-key-a (ecdsa-p256 vs rsa-2048).
	if _, err := svc.ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
		Enabled:      true,
		KeyID:        "tls-key-a",
		KeyAlgorithm: "rsa-2048",
	}); !errors.Is(err, store.ErrInvalidInput) {
		t.Fatalf("ConfigureZoneCertificate conflicting KeyAlgorithm = %v, want ErrInvalidInput", err)
	}
	if _, err := svc.CreateRecordCertificate(ctx, z, CreateRecordCertRequest{
		RecordName:   "conflict.example.com",
		Enabled:      true,
		KeyID:        "tls-key-a",
		KeyAlgorithm: "rsa-2048",
	}); !errors.Is(err, store.ErrInvalidInput) {
		t.Fatalf("CreateRecordCertificate conflicting KeyAlgorithm = %v, want ErrInvalidInput", err)
	}
	// Bind default cert to tls-key-a (v2), then switch to tls-key-b (v3) -> KeyVersion must update to 3!
	c1, err := svc.ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
		Enabled: true,
		KeyID:   "tls-key-a",
	})
	if err != nil || c1.Data.KeyVersion != 2 {
		t.Fatalf("ConfigureZoneCertificate(tls-key-a): keyVer=%d err=%v", c1.Data.KeyVersion, err)
	}
	c2, err := svc.ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
		Enabled: true,
		KeyID:   "tls-key-b",
	})
	if err != nil || c2.Data.KeyID != "tls-key-b" || c2.Data.KeyVersion != 3 || c2.Data.KeyAlgorithm != "ecdsa-p384" {
		t.Fatalf("switching key_id failed to update KeyVersion: %+v err=%v", c2.Data, err)
	}

	// 3. [Low #5] ExpectedVersion optimistic concurrency on UpdateManagedKeyPolicy, ConfigureZoneCertificate, UploadManualCertificate.
	staleVer := tlsKeyRec.Version // version before RotateManagedKey
	desc := "stale"
	var conflictErr *store.ConflictError
	if _, err := svc.UpdateManagedKeyPolicy(ctx, z, "tls-key-a", ManagedKeyPolicyPatch{
		Description:     &desc,
		ExpectedVersion: &staleVer,
	}); !errors.As(err, &conflictErr) {
		t.Fatalf("UpdateManagedKeyPolicy(stale ExpectedVersion) = %v, want ConflictError", err)
	}
	if _, err := svc.ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
		Enabled:         true,
		KeyID:           "tls-key-b",
		ExpectedVersion: &c1.Version, // stale!
	}); !errors.As(err, &conflictErr) {
		t.Fatalf("ConfigureZoneCertificate(stale ExpectedVersion) = %v, want ConflictError", err)
	}

	// 4. [M3] DeleteManagedKey refuses keys referenced by disabled cert OR retained cert versions (zone + global).
	// Disable default cert (still bound to tls-key-b) -> DeleteManagedKey must refuse!
	cDisabled, err := svc.ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
		Enabled: false,
		KeyID:   "tls-key-b",
	})
	if err != nil || cDisabled.Data.Status != store.ZoneCertStatusDisabled {
		t.Fatalf("disable cert: %+v err=%v", cDisabled.Data, err)
	}
	if err := svc.DeleteManagedKey(ctx, z, "tls-key-b", EditActor{}); !errors.Is(err, ErrManagedKeyInUse) {
		t.Fatalf("DeleteManagedKey on disabled cert = %v, want ErrManagedKeyInUse", err)
	}

	// Global key bound to manual cert in z2, then deleted with keepHistory=true -> retained version STILL blocks DeleteManagedKey!
	if _, _, err := svc.CreateManagedKey(ctx, CreateManagedKeyRequest{
		Zone:      dns.Name{},
		KeyID:     "global-retained",
		Algorithm: "ecdsa-p256",
	}); err != nil {
		t.Fatal(err)
	}
	gKey, _, err := svc.loadManagedKeyAsymmetric(ctx, dns.Name{}, "global-retained", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer gKey.Clear()
	_, _, z2FullPEM := mustSignTestCertPEM(t, gKey, []string{"second.example", "*.second.example"}, now.Add(-time.Hour), now.Add(365*24*time.Hour))
	upZ2, _, err := svc.UploadManualCertificate(ctx, z2, "default", UploadManualCertRequest{
		CertPEM: z2FullPEM,
	})
	if err != nil || !upZ2.Data.KeyIsGlobal {
		t.Fatalf("UploadManualCertificate(z2 global): %+v err=%v", upZ2.Data, err)
	}
	// [M4] Verify matched ManagedKey Bindings updated on keyless manual upload!
	mkG, err := st.GetManagedKey(ctx, dns.Name{}, "global-retained")
	if err != nil || !slices.Contains(mkG.Data.Bindings, "default") {
		t.Fatalf("expected Bindings to include default after keyless manual upload, got %+v err=%v", mkG.Data.Bindings, err)
	}

	// [M4] Uploading new PrivateKeyPEM to existing global-key-bound cert with KeyID=="" && !KeyIsGlobal respects existing.Data.KeyIsGlobal!
	gKey2, _ := GenerateAsymmetricKey(AlgECDSAP256, GenerateKeyOptions{})
	defer gKey2.Clear()
	gKey2PEM, _ := MarshalPrivateKeyPEM(gKey2, ExportKeyOptions{})
	defer clear(gKey2PEM)
	_, _, z2FullPEM2 := mustSignTestCertPEM(t, gKey2, []string{"second.example", "*.second.example"}, now.Add(-time.Hour), now.Add(365*24*time.Hour))

	// First test stale ExpectedVersion on UploadManualCertificate.
	if _, _, err := svc.UploadManualCertificate(ctx, z2, "default", UploadManualCertRequest{
		CertPEM:         z2FullPEM2,
		PrivateKeyPEM:   gKey2PEM,
		ExpectedVersion: &c1.Version, // wrong version!
	}); !errors.As(err, &conflictErr) {
		t.Fatalf("UploadManualCertificate(stale ExpectedVersion) = %v, want ConflictError", err)
	}

	upZ2v2, _, err := svc.UploadManualCertificate(ctx, z2, "default", UploadManualCertRequest{
		CertPEM:         z2FullPEM2,
		PrivateKeyPEM:   gKey2PEM,
		ExpectedVersion: &upZ2.Version,
	})
	if err != nil {
		t.Fatalf("UploadManualCertificate(preserve global): %v", err)
	}
	if !upZ2v2.Data.KeyIsGlobal || upZ2v2.Data.KeyID != "global-retained" || upZ2v2.Data.KeyVersion != 2 {
		t.Fatalf("UploadManualCertificate did not preserve existing global key: %+v", upZ2v2.Data)
	}
	if _, err := st.GetManagedKey(ctx, z2, "global-retained"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected no duplicate zone key created when rotating existing global key, got err=%v", err)
	}

	// Delete z2 cert with keepHistory=true -> retained version must still block DeleteManagedKey(global-retained)!
	if err := svc.DeleteZoneCertificate(ctx, z2, "default", true, EditActor{}); err != nil {
		t.Fatal(err)
	}
	if err := svc.DeleteManagedKey(ctx, dns.Name{}, "global-retained", EditActor{}); !errors.Is(err, ErrManagedKeyInUse) {
		t.Fatalf("DeleteManagedKey with retained global cert version = %v, want ErrManagedKeyInUse", err)
	}

	// 5. [M4] parseAndValidateZoneCertChain rejects leaf.IsCA, broken Issuer/Subject chain, and invalid signature;
	// UploadManualCertificate rejects non-signing privkey, record SAN mismatch, and never stores wildcard in RecordName.
	caKey1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafAsCA := &x509.Certificate{
		SerialNumber:          big.NewInt(77),
		Subject:               pkix.Name{CommonName: "example.com"},
		DNSNames:              []string{"example.com"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	leafAsCADER, _ := x509.CreateCertificate(rand.Reader, leafAsCA, leafAsCA, &caKey1.PublicKey, caKey1)
	leafAsCAPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafAsCADER})
	if _, err := parseAndValidateZoneCertChain(leafAsCAPEM, z, now, false); !errors.Is(err, ErrInvalidCertChain) {
		t.Fatalf("expected ErrInvalidCertChain for leaf.IsCA=true, got %v", err)
	}

	// Broken chain: leaf issued by CA1, paired with unrelated CA2 intermediate.
	ca1Tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "CA One"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(48 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	ca1DER, _ := x509.CreateCertificate(rand.Reader, ca1Tmpl, ca1Tmpl, &caKey1.PublicKey, caKey1)
	ca1Cert, _ := x509.ParseCertificate(ca1DER)

	caKey2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca2Tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "CA Two"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(48 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	ca2DER, _ := x509.CreateCertificate(rand.Reader, ca2Tmpl, ca2Tmpl, &caKey2.PublicKey, caKey2)

	leafKey, _ := GenerateAsymmetricKey(AlgECDSAP256, GenerateKeyOptions{})
	defer leafKey.Clear()
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
	}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, ca1Cert, &leafKey.ecdsaKey.PublicKey, caKey1)
	brokenIssuerPEM := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca2DER})...,
	)
	if _, err := parseAndValidateZoneCertChain(brokenIssuerPEM, z, now, false); !errors.Is(err, ErrInvalidCertChain) {
		t.Fatalf("expected ErrInvalidCertChain for mismatched Issuer/Subject, got %v", err)
	}

	// Forged signature: CA2 has same Subject DN ("CA One") as CA1, but different key!
	forgedCATmpl := *ca1Tmpl
	forgedCATmpl.SerialNumber = big.NewInt(99)
	forgedCADER, _ := x509.CreateCertificate(rand.Reader, &forgedCATmpl, &forgedCATmpl, &caKey2.PublicKey, caKey2)
	forgedSigPEM := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: forgedCADER})...,
	)
	if _, err := parseAndValidateZoneCertChain(forgedSigPEM, z, now, false); !errors.Is(err, ErrInvalidCertChain) {
		t.Fatalf("expected ErrInvalidCertChain for invalid intermediate signature, got %v", err)
	}

	// UploadManualCertificate with non-signing private key (X25519) rejected!
	x25519Key, _ := GenerateAsymmetricKey(AlgX25519, GenerateKeyOptions{})
	defer x25519Key.Clear()
	x25519PEM, _ := MarshalPrivateKeyPEM(x25519Key, ExportKeyOptions{})
	defer clear(x25519PEM)
	validCertPEM := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca1DER})...,
	)
	if _, _, err := svc.UploadManualCertificate(ctx, z, "x25519-cert", UploadManualCertRequest{
		CertPEM:       validCertPEM,
		PrivateKeyPEM: x25519PEM,
	}); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("UploadManualCertificate(X25519 privkey) = %v, want ErrUnsupportedAlgorithm", err)
	}

	// Existing record-scoped cert ("mail.example.com") rejects manual upload whose SANs do not cover mail.example.com!
	if _, err := svc.CreateRecordCertificate(ctx, z, CreateRecordCertRequest{
		RecordName: "mail.example.com",
		Mode:       store.ZoneCertModeManual,
	}); err != nil {
		t.Fatal(err)
	}
	otherKey, _ := GenerateAsymmetricKey(AlgECDSAP256, GenerateKeyOptions{})
	defer otherKey.Clear()
	otherKeyPEM, _ := MarshalPrivateKeyPEM(otherKey, ExportKeyOptions{})
	defer clear(otherKeyPEM)
	_, _, wrongSANPEM := mustSignTestCertPEM(t, otherKey, []string{"web.example.com"}, now.Add(-time.Hour), now.Add(24*time.Hour))
	if _, _, err := svc.UploadManualCertificate(ctx, z, "mail.example.com", UploadManualCertRequest{
		CertPEM:       wrongSANPEM,
		PrivateKeyPEM: otherKeyPEM,
	}); !errors.Is(err, ErrInvalidSAN) {
		t.Fatalf("UploadManualCertificate(wrong record SAN) = %v, want ErrInvalidSAN", err)
	}
	// Wildcard *.example.com covers mail.example.com -> accepted!
	_, _, wildSANPEM := mustSignTestCertPEM(t, otherKey, []string{"*.example.com"}, now.Add(-time.Hour), now.Add(24*time.Hour))
	if _, _, err := svc.UploadManualCertificate(ctx, z, "mail.example.com", UploadManualCertRequest{
		CertPEM:       wildSANPEM,
		PrivateKeyPEM: otherKeyPEM,
	}); err != nil {
		t.Fatalf("UploadManualCertificate(wildcard covering record) failed: %v", err)
	}

	// [Low #6] New non-default upload with wildcard-only SANs does NOT store "*.example.com" in RecordName!
	wildCert, _, err := svc.UploadManualCertificate(ctx, z, "wild-custom", UploadManualCertRequest{
		CertPEM:       wildSANPEM,
		PrivateKeyPEM: otherKeyPEM,
	})
	if err != nil {
		t.Fatalf("UploadManualCertificate(wild-custom): %v", err)
	}
	if strings.HasPrefix(wildCert.Data.RecordName, "*.") {
		t.Fatalf("RecordName must never store a wildcard, got %q", wildCert.Data.RecordName)
	}

	// [Low #2] CertificateBundle MarshalJSON encodes "private_key", and Clear() zeroes it in place!
	bundle, err := svc.BuildCertificateBundle(ctx, z, "mail.example.com", 0, true, ExportKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	rawJSON, err := json.Marshal(bundle)
	if err != nil || !strings.Contains(string(rawJSON), `"private_key":"-----BEGIN PRIVATE KEY-----`) {
		t.Fatalf("expected private_key in marshaled JSON, err=%v json=%s", err, rawJSON)
	}
	backing := bundle.PrivateKeyPEM
	bundle.Clear()
	if bundle.PrivateKeyPEM != nil {
		t.Fatal("Clear() must nil PrivateKeyPEM")
	}
	for i, b := range backing {
		if b != 0 {
			t.Fatalf("Clear() failed to zero backing slice at byte %d", i)
		}
	}
	rawAfter, err := json.Marshal(bundle)
	if err != nil {
		t.Fatalf("json.Marshal(bundle) after Clear: %v", err)
	}
	if strings.Contains(string(rawAfter), `"private_key"`) {
		t.Fatalf("expected private_key omitted after Clear(), got %s", rawAfter)
	}
}

func TestConfigureZoneCertificateKeySwitchClearsPendingOrder(t *testing.T) {
	ctx := context.Background()
	st := openTestCertStore(t)
	z := mustCreatePrimaryZone(t, st, "example.com.", store.ZoneData{})
	now := time.Date(2026, 12, 31, 22, 0, 0, 0, time.UTC)

	svc, err := NewZoneCertService(ZoneCertServiceConfig{
		Store: st,
		Now:   func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, _, err := svc.CreateManagedKey(ctx, CreateManagedKeyRequest{
		Zone:      z,
		KeyID:     "key-a",
		Algorithm: "ecdsa-p256",
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.CreateManagedKey(ctx, CreateManagedKeyRequest{
		Zone:      z,
		KeyID:     "key-b",
		Algorithm: "ecdsa-p384",
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.CreateManagedKey(ctx, CreateManagedKeyRequest{
		Zone:      dns.Name{},
		KeyID:     "key-b",
		Algorithm: "ecdsa-p256",
	}); err != nil {
		t.Fatal(err)
	}

	certRec, err := svc.ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
		Enabled: true,
		KeyID:   "key-a",
	})
	if err != nil {
		t.Fatal(err)
	}

	setPendingOrder := func(rec store.ZoneCertificateRecord, url string, keyVer uint64) {
		t.Helper()
		exp := now.Add(time.Hour)
		d := rec.Data
		d.PendingOrderURL = url
		d.PendingOrderPhase = "challenge"
		d.PendingOrderExpiresAt = &exp
		d.PendingKeyVersion = keyVer
		item, err := store.ZoneCertificateEditItem(z, rec.CertID, d, rec.Version)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Commit(ctx, store.Edit{
			Source: store.SourceServer,
			Items:  []store.EditItem{item},
		}); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Reconfiguring with the SAME key_id (keySwitched == false) preserves PendingOrder*.
	setPendingOrder(certRec, "https://ca.example/order/1", 1)
	rotTrue := true
	sameKeyRec, err := svc.ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
		Enabled:       true,
		KeyID:         "key-a",
		RotateOnRenew: &rotTrue,
	})
	if err != nil {
		t.Fatal(err)
	}
	if sameKeyRec.Data.PendingOrderURL != "https://ca.example/order/1" ||
		sameKeyRec.Data.PendingOrderPhase != "challenge" ||
		sameKeyRec.Data.PendingOrderExpiresAt == nil ||
		sameKeyRec.Data.PendingKeyVersion != 1 {
		t.Fatalf("same-key ConfigureZoneCertificate unexpectedly cleared PendingOrder*: %+v", sameKeyRec.Data)
	}

	// 2. Switching key_id ("key-a" -> "key-b", keySwitched == true) MUST clear PendingOrder*.
	switchedRec, err := svc.ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
		Enabled: true,
		KeyID:   "key-b",
	})
	if err != nil {
		t.Fatal(err)
	}
	if switchedRec.Data.KeyID != "key-b" ||
		switchedRec.Data.PendingOrderURL != "" ||
		switchedRec.Data.PendingOrderPhase != "" ||
		switchedRec.Data.PendingOrderExpiresAt != nil ||
		switchedRec.Data.PendingKeyVersion != 0 {
		t.Fatalf("key_id switch did not clear PendingOrder*: %+v", switchedRec.Data)
	}

	// 3. Switching KeyIsGlobal (false -> true with same key_id "key-b", keySwitched == true) MUST also clear PendingOrder*.
	setPendingOrder(switchedRec, "https://ca.example/order/2", 1)
	globalRec, err := svc.ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
		Enabled:     true,
		KeyID:       "key-b",
		KeyIsGlobal: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !globalRec.Data.KeyIsGlobal ||
		globalRec.Data.PendingOrderURL != "" ||
		globalRec.Data.PendingOrderPhase != "" ||
		globalRec.Data.PendingOrderExpiresAt != nil ||
		globalRec.Data.PendingKeyVersion != 0 {
		t.Fatalf("KeyIsGlobal switch did not clear PendingOrder*: %+v", globalRec.Data)
	}
}

func TestTask168SelfServiceKeyIsolationAndCSROrgCountry(t *testing.T) {
	ctx := context.Background()
	st := openTestCertStore(t)
	z := mustCreatePrimaryZone(t, st, "example.com.", store.ZoneData{})
	now := time.Date(2026, 12, 31, 23, 0, 0, 0, time.UTC)

	svc, err := NewZoneCertService(ZoneCertServiceConfig{
		Store: st,
		Now:   func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// Seed zone default key, unowned zone key, another record's key, mail's own key, and a global key.
	if _, err := svc.ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
		Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.CreateManagedKey(ctx, CreateManagedKeyRequest{
		Zone:      z,
		KeyID:     "zone-shared",
		Algorithm: "ecdsa-p256",
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.CreateManagedKey(ctx, CreateManagedKeyRequest{
		Zone:        z,
		KeyID:       "other-key",
		Algorithm:   "ecdsa-p256",
		OwnerRecord: "other.example.com",
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.CreateManagedKey(ctx, CreateManagedKeyRequest{
		Zone:        z,
		KeyID:       "mail-key",
		Algorithm:   "ecdsa-p256",
		OwnerRecord: "mail.example.com",
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.CreateManagedKey(ctx, CreateManagedKeyRequest{
		Zone:      dns.Name{},
		KeyID:     "global-key",
		Algorithm: "ecdsa-p256",
	}); err != nil {
		t.Fatal(err)
	}

	// Vector 1: CreateRecordCertificate / ConfigureZoneCertificate binding default, global, unowned, or other-record key -> ErrForbidden.
	for _, tc := range []struct {
		name        string
		keyID       string
		keyIsGlobal bool
	}{
		{"default", store.DefaultManagedKeyID, false},
		{"global", "global-key", true},
		{"unowned", "zone-shared", false},
		{"other-owner", "other-key", false},
	} {
		_, err := svc.CreateRecordCertificate(ctx, z, CreateRecordCertRequest{
			RecordName:               "mail.example.com",
			Mode:                     store.ZoneCertModeACME,
			Enabled:                  true,
			KeyID:                    tc.keyID,
			KeyIsGlobal:              tc.keyIsGlobal,
			RestrictKeyToOwnerRecord: "mail.example.com",
		})
		if !errors.Is(err, ErrForbidden) {
			t.Fatalf("CreateRecordCertificate (%s): err=%v, want ErrForbidden", tc.name, err)
		}
	}

	// Valid self-service CreateRecordCertificate with mail-key succeeds.
	if _, err := svc.CreateRecordCertificate(ctx, z, CreateRecordCertRequest{
		RecordName:               "mail.example.com",
		Mode:                     store.ZoneCertModeACME,
		Enabled:                  true,
		KeyID:                    "mail-key",
		RestrictKeyToOwnerRecord: "mail.example.com",
	}); err != nil {
		t.Fatalf("CreateRecordCertificate with own key: %v", err)
	}

	// Vector 1b: ConfigureZoneCertificate trying to switch mail.example.com to default/global/other -> ErrForbidden.
	for _, tc := range []struct {
		name        string
		keyID       string
		keyIsGlobal bool
	}{
		{"default", store.DefaultManagedKeyID, false},
		{"global", "global-key", true},
		{"unowned", "zone-shared", false},
		{"other-owner", "other-key", false},
	} {
		_, err := svc.ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
			CertID:                   "mail.example.com",
			Enabled:                  true,
			KeyID:                    tc.keyID,
			KeyIsGlobal:              tc.keyIsGlobal,
			RestrictKeyToOwnerRecord: "mail.example.com",
		})
		if !errors.Is(err, ErrForbidden) {
			t.Fatalf("ConfigureZoneCertificate (%s): err=%v, want ErrForbidden", tc.name, err)
		}
	}

	// Vector 2: UploadManualCertificate WITH PrivateKeyPEM trying to overwrite default, global, unowned, or other-record key -> ErrForbidden.
	freshKey, err := GenerateAsymmetricKey(AlgECDSAP256, GenerateKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer freshKey.Clear()
	freshPrivPEM, err := MarshalPrivateKeyPEM(freshKey, ExportKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	freshCertPEM, _, _ := mustSignTestCertPEM(t, freshKey, []string{"mail.example.com"}, now.Add(-time.Hour), now.Add(30*24*time.Hour))

	for _, tc := range []struct {
		name        string
		keyID       string
		keyIsGlobal bool
	}{
		{"default", store.DefaultManagedKeyID, false},
		{"global", "global-key", true},
		{"unowned", "zone-shared", false},
		{"other-owner", "other-key", false},
	} {
		_, _, err := svc.UploadManualCertificate(ctx, z, "mail.example.com", UploadManualCertRequest{
			CertPEM:                       freshCertPEM,
			PrivateKeyPEM:                 freshPrivPEM,
			KeyID:                         tc.keyID,
			KeyIsGlobal:                   tc.keyIsGlobal,
			RestrictKeyMatchToOwnerRecord: "mail.example.com",
			DisallowGlobalKeyMatch:        true,
		})
		if !errors.Is(err, ErrForbidden) {
			t.Fatalf("UploadManualCertificate with privkey (%s): err=%v, want ErrForbidden", tc.name, err)
		}
	}

	// Verify default key was NOT rotated/overwritten.
	defKeyAfter, err := st.GetManagedKey(ctx, z, store.DefaultManagedKeyID)
	if err != nil || defKeyAfter.Data.CurrentVersion != 1 {
		t.Fatalf("default key must remain at v1, got %+v err=%v", defKeyAfter, err)
	}

	// Vector 3: UploadManualCertificate WITHOUT PrivateKeyPEM using cert signed by default/global/other key -> ErrForbidden!
	loadKey := func(kz dns.Name, kid string) *AsymmetricKey {
		t.Helper()
		priv, _, err := svc.ExportManagedKeyPrivate(ctx, kz, kid, 0, ExportKeyOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer clear(priv)
		k, err := ParseAsymmetricPrivateKey(priv, nil)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	defAsym := loadKey(z, store.DefaultManagedKeyID)
	defer defAsym.Clear()
	defMatchCert, _, _ := mustSignTestCertPEM(t, defAsym, []string{"mail.example.com"}, now.Add(-time.Hour), now.Add(30*24*time.Hour))

	globAsym := loadKey(dns.Name{}, "global-key")
	defer globAsym.Clear()
	globMatchCert, _, _ := mustSignTestCertPEM(t, globAsym, []string{"mail.example.com"}, now.Add(-time.Hour), now.Add(30*24*time.Hour))

	otherAsym := loadKey(z, "other-key")
	defer otherAsym.Clear()
	otherMatchCert, _, _ := mustSignTestCertPEM(t, otherAsym, []string{"mail.example.com"}, now.Add(-time.Hour), now.Add(30*24*time.Hour))

	for _, tc := range []struct {
		name    string
		certPEM []byte
		keyID   string
	}{
		{"match-default-auto", defMatchCert, ""},
		{"match-default-explicit", defMatchCert, store.DefaultManagedKeyID},
		{"match-global-auto", globMatchCert, ""},
		{"match-other-owner-auto", otherMatchCert, ""},
		{"match-other-owner-explicit", otherMatchCert, "other-key"},
	} {
		_, _, err := svc.UploadManualCertificate(ctx, z, "mail.example.com", UploadManualCertRequest{
			CertPEM:                       tc.certPEM,
			KeyID:                         tc.keyID,
			RestrictKeyMatchToOwnerRecord: "mail.example.com",
			DisallowGlobalKeyMatch:        true,
		})
		if !errors.Is(err, ErrForbidden) {
			t.Fatalf("UploadManualCertificate without privkey (%s): err=%v, want ErrForbidden", tc.name, err)
		}
	}

	// Positive: matching mail.example.com's OWN key without PrivateKeyPEM succeeds!
	mailAsym := loadKey(z, "mail-key")
	defer mailAsym.Clear()
	mailMatchCert, _, _ := mustSignTestCertPEM(t, mailAsym, []string{"mail.example.com"}, now.Add(-time.Hour), now.Add(30*24*time.Hour))
	if _, _, err := svc.UploadManualCertificate(ctx, z, "mail.example.com", UploadManualCertRequest{
		CertPEM:                       mailMatchCert,
		RestrictKeyMatchToOwnerRecord: "mail.example.com",
		DisallowGlobalKeyMatch:        true,
	}); err != nil {
		t.Fatalf("UploadManualCertificate matching own key failed: %v", err)
	}

	// Positive: creating a brand-new manual record cert with PrivateKeyPEM sets OwnerRecord.
	appCertPEM, _, _ := mustSignTestCertPEM(t, freshKey, []string{"app.example.com"}, now.Add(-time.Hour), now.Add(30*24*time.Hour))
	appRec, _, err := svc.UploadManualCertificate(ctx, z, "app.example.com", UploadManualCertRequest{
		CertPEM:                       appCertPEM,
		PrivateKeyPEM:                 freshPrivPEM,
		RestrictKeyMatchToOwnerRecord: "app.example.com",
		DisallowGlobalKeyMatch:        true,
	})
	if err != nil {
		t.Fatalf("self-service initial manual upload: %v", err)
	}
	appKey, err := st.GetManagedKey(ctx, z, appRec.Data.KeyID)
	if err != nil || appKey.Data.OwnerRecord != "app.example.com" {
		t.Fatalf("auto-created key must set OwnerRecord=app.example.com, got %+v err=%v", appKey, err)
	}

	// Medium #13: GenerateManagedKeyCSR forwards Organization and Country into Subject (classical & PQC).
	if _, _, err := svc.CreateManagedKey(ctx, CreateManagedKeyRequest{
		Zone:      z,
		KeyID:     "pqc-csr-key",
		Algorithm: "ml-dsa-65",
	}); err != nil {
		t.Fatal(err)
	}
	for _, kid := range []string{"mail-key", "pqc-csr-key"} {
		csrPEM, err := svc.GenerateManagedKeyCSR(ctx, z, kid, 0, GenerateManagedKeyCSRRequest{
			CommonName:   "mail.example.com",
			SANs:         []string{"mail.example.com"},
			Organization: "UDNS Example Org",
			Country:      "BR",
		})
		if err != nil {
			t.Fatalf("GenerateManagedKeyCSR(%s): %v", kid, err)
		}
		parsed, err := VerifyAsymmetricCSR(csrPEM)
		if err != nil {
			t.Fatalf("VerifyAsymmetricCSR(%s): %v", kid, err)
		}
		if len(parsed.Subject.Organization) != 1 || parsed.Subject.Organization[0] != "UDNS Example Org" {
			t.Fatalf("CSR(%s) Organization = %v, want [UDNS Example Org]", kid, parsed.Subject.Organization)
		}
		if len(parsed.Subject.Country) != 1 || parsed.Subject.Country[0] != "BR" {
			t.Fatalf("CSR(%s) Country = %v, want [BR]", kid, parsed.Subject.Country)
		}
	}
}

func TestZoneCertServiceRecreateAfterKeepHistoryAndRetainedKeyVersions(t *testing.T) {
	ctx := context.Background()
	st := openTestCertStore(t)
	z := mustCreatePrimaryZone(t, st, "example.com.", store.ZoneData{})
	now := time.Date(2027, 1, 1, 4, 0, 0, 0, time.UTC)

	svc, err := NewZoneCertService(ZoneCertServiceConfig{
		Store: st,
		Now:   func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	seedOrphanKeyVersion := func(t *testing.T, keyZone dns.Name, keyID string, ver uint64) {
		t.Helper()
		k, err := GenerateAsymmetricKey(AlgECDSAP256, GenerateKeyOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer k.Clear()
		vd, vp, err := buildManagedKeyVersionPayloads(keyID, ver, k, store.ManagedKeyStatusRetired, false, "retained_history", now)
		if err != nil {
			t.Fatal(err)
		}
		defer vp.Clear()
		item, err := store.ManagedKeyVersionEditItem(keyZone, keyID, ver, vd, &vp, store.Version{})
		if err != nil {
			t.Fatal(err)
		}
		defer clear(item.Private.Reveal())
		if _, err := st.Commit(ctx, store.Edit{Source: store.SourceServer, Items: []store.EditItem{item}}); err != nil {
			t.Fatalf("seed orphan key version %s:%d: %v", keyID, ver, err)
		}
	}

	t.Run("ManualUpload_DeleteKeepHistory_RecreateManualAndConfigure", func(t *testing.T) {
		k1, err := GenerateAsymmetricKey(AlgECDSAP256, GenerateKeyOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer k1.Clear()
		k1PEM, err := MarshalPrivateKeyPEM(k1, ExportKeyOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer clear(k1PEM)
		_, _, full1 := mustSignTestCertPEM(t, k1, []string{"example.com", "*.example.com"}, now.Add(-time.Hour), now.Add(90*24*time.Hour))

		// 1. Upload manual v1.
		c1, v1, err := svc.UploadManualCertificate(ctx, z, store.DefaultZoneCertID, UploadManualCertRequest{
			CertPEM:       full1,
			PrivateKeyPEM: k1PEM,
			Actor:         EditActor{Author: "admin"},
		})
		if err != nil {
			t.Fatalf("UploadManualCertificate v1: %v", err)
		}
		if c1.Data.CurrentVersion != 1 || c1.Data.NextVersion != 2 || v1.CertVersion != 1 {
			t.Fatalf("unexpected v1 metadata: cur=%d next=%d ver=%d", c1.Data.CurrentVersion, c1.Data.NextVersion, v1.CertVersion)
		}

		// 2. Delete with keep_history=true.
		if err := svc.DeleteZoneCertificate(ctx, z, store.DefaultZoneCertID, true, EditActor{Author: "admin"}); err != nil {
			t.Fatalf("DeleteZoneCertificate(keepHistory=true): %v", err)
		}
		if _, err := st.GetZoneCertificate(ctx, z, store.DefaultZoneCertID); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("expected ErrNotFound after delete, got %v", err)
		}

		// 3. Re-upload manual cert directly (isNew=true with v1 retained) -> must create v2 and keep v1 intact.
		k2, err := GenerateAsymmetricKey(AlgECDSAP256, GenerateKeyOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer k2.Clear()
		k2PEM, err := MarshalPrivateKeyPEM(k2, ExportKeyOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer clear(k2PEM)
		_, _, full2 := mustSignTestCertPEM(t, k2, []string{"example.com", "*.example.com"}, now.Add(-30*time.Minute), now.Add(180*24*time.Hour))

		c2, v2, err := svc.UploadManualCertificate(ctx, z, store.DefaultZoneCertID, UploadManualCertRequest{
			CertPEM:       full2,
			PrivateKeyPEM: k2PEM,
			Actor:         EditActor{Author: "admin"},
		})
		if err != nil {
			t.Fatalf("UploadManualCertificate recreate v2: %v", err)
		}
		if c2.Data.CurrentVersion != 2 || c2.Data.NextVersion != 3 || v2.CertVersion != 2 {
			t.Fatalf("unexpected v2 metadata: cur=%d next=%d ver=%d", c2.Data.CurrentVersion, c2.Data.NextVersion, v2.CertVersion)
		}

		// 4. Delete again with keep_history=true, recreate via ConfigureZoneCertificate, then upload v3.
		if err := svc.DeleteZoneCertificate(ctx, z, store.DefaultZoneCertID, true, EditActor{Author: "admin"}); err != nil {
			t.Fatalf("second DeleteZoneCertificate(keepHistory=true): %v", err)
		}
		reconf, err := svc.ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
			Enabled: false,
			Actor:   EditActor{Author: "admin"},
		})
		if err != nil {
			t.Fatalf("ConfigureZoneCertificate after second keep_history delete: %v", err)
		}
		if reconf.Data.CurrentVersion != 0 || reconf.Data.NextVersion != 3 {
			t.Fatalf("reconfigured cert versions = (cur=%d, next=%d), want (0, 3)", reconf.Data.CurrentVersion, reconf.Data.NextVersion)
		}
		c3, v3, err := svc.UploadManualCertificate(ctx, z, store.DefaultZoneCertID, UploadManualCertRequest{
			CertPEM: full2, // matches existing key v2 in vault
			Actor:   EditActor{Author: "admin"},
		})
		if err != nil {
			t.Fatalf("UploadManualCertificate v3 after reconfigure: %v", err)
		}
		if c3.Data.CurrentVersion != 3 || c3.Data.NextVersion != 4 || v3.CertVersion != 3 {
			t.Fatalf("unexpected v3 metadata: cur=%d next=%d ver=%d", c3.Data.CurrentVersion, c3.Data.NextVersion, v3.CertVersion)
		}

		vers, err := st.ListZoneCertificateVersions(ctx, z, store.DefaultZoneCertID)
		if err != nil {
			t.Fatal(err)
		}
		if len(vers) != 3 || vers[0].CertVersion != 1 || vers[1].CertVersion != 2 || vers[2].CertVersion != 3 {
			t.Fatalf("expected preserved versions [1, 2, 3], got %d", len(vers))
		}
		if vers[0].Data.ETag != v1.Data.ETag || vers[1].Data.ETag != v2.Data.ETag {
			t.Fatalf("historical versions altered: v1=%s(want %s) v2=%s(want %s)", vers[0].Data.ETag, v1.Data.ETag, vers[1].Data.ETag, v2.Data.ETag)
		}
	})

	t.Run("RecordCert_ManualUpload_DeleteKeepHistory_Recreate", func(t *testing.T) {
		k, err := GenerateAsymmetricKey(AlgECDSAP256, GenerateKeyOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer k.Clear()
		kPEM, err := MarshalPrivateKeyPEM(k, ExportKeyOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer clear(kPEM)
		_, _, full := mustSignTestCertPEM(t, k, []string{"mail.example.com"}, now.Add(-time.Hour), now.Add(90*24*time.Hour))

		_, v1, err := svc.UploadManualCertificate(ctx, z, "mail.example.com", UploadManualCertRequest{
			RecordName:    "mail.example.com",
			CertPEM:       full,
			PrivateKeyPEM: kPEM,
		})
		if err != nil {
			t.Fatalf("UploadManualCertificate record v1: %v", err)
		}
		if err := svc.DeleteZoneCertificate(ctx, z, "mail.example.com", true, EditActor{Author: "admin"}); err != nil {
			t.Fatalf("DeleteZoneCertificate record: %v", err)
		}
		rec, err := svc.CreateRecordCertificate(ctx, z, CreateRecordCertRequest{
			RecordName: "mail.example.com",
			Mode:       store.ZoneCertModeManual,
		})
		if err != nil {
			t.Fatalf("CreateRecordCertificate recreate: %v", err)
		}
		if rec.Data.NextVersion != 2 {
			t.Fatalf("recreated record cert NextVersion = %d, want 2", rec.Data.NextVersion)
		}
		c2, v2, err := svc.UploadManualCertificate(ctx, z, "mail.example.com", UploadManualCertRequest{
			CertPEM: full,
		})
		if err != nil {
			t.Fatalf("UploadManualCertificate record v2: %v", err)
		}
		if c2.Data.CurrentVersion != 2 || c2.Data.NextVersion != 3 || v2.CertVersion != 2 {
			t.Fatalf("unexpected record v2: cur=%d next=%d ver=%d", c2.Data.CurrentVersion, c2.Data.NextVersion, v2.CertVersion)
		}
		vers, err := st.ListZoneCertificateVersions(ctx, z, "mail.example.com")
		if err != nil || len(vers) != 2 || vers[0].Data.ETag != v1.Data.ETag {
			t.Fatalf("expected [v1, v2] with intact v1, got len=%d err=%v", len(vers), err)
		}
	})

	t.Run("ManagedKey_RetainedHistory_CreateImportRotateAndAutoCreate", func(t *testing.T) {
		// 1. CreateManagedKey with retained key versions 1 and 2 -> must start at v3.
		seedOrphanKeyVersion(t, z, "hist-create-key", 1)
		seedOrphanKeyVersion(t, z, "hist-create-key", 2)
		mkCreate, kvCreate, err := svc.CreateManagedKey(ctx, CreateManagedKeyRequest{
			Zone:      z,
			KeyID:     "hist-create-key",
			Algorithm: "ecdsa-p256",
		})
		if err != nil {
			t.Fatalf("CreateManagedKey with retained history: %v", err)
		}
		if mkCreate.Data.CurrentVersion != 3 || mkCreate.Data.NextVersion != 4 || kvCreate.KeyVersion != 3 {
			t.Fatalf("CreateManagedKey versions = (cur=%d, next=%d, ver=%d), want (3, 4, 3)", mkCreate.Data.CurrentVersion, mkCreate.Data.NextVersion, kvCreate.KeyVersion)
		}

		// 2. ImportManagedKey with retained key version 1 -> must start at v2.
		seedOrphanKeyVersion(t, z, "hist-import-key", 1)
		impKey, err := GenerateAsymmetricKey(AlgECDSAP256, GenerateKeyOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer impKey.Clear()
		impPEM, err := MarshalPrivateKeyPEM(impKey, ExportKeyOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer clear(impPEM)
		mkImp, kvImp, err := svc.ImportManagedKey(ctx, ImportManagedKeyRequest{
			Zone:          z,
			KeyID:         "hist-import-key",
			PrivateKeyPEM: impPEM,
		})
		if err != nil {
			t.Fatalf("ImportManagedKey with retained history: %v", err)
		}
		if mkImp.Data.CurrentVersion != 2 || mkImp.Data.NextVersion != 3 || kvImp.KeyVersion != 2 {
			t.Fatalf("ImportManagedKey versions = (cur=%d, next=%d, ver=%d), want (2, 3, 2)", mkImp.Data.CurrentVersion, mkImp.Data.NextVersion, kvImp.KeyVersion)
		}

		// 3. RotateManagedKey when retained v3 already exists while NextVersion == 3 -> must advance to v4.
		seedOrphanKeyVersion(t, z, "hist-import-key", 3)
		mkRot, kvRot, err := svc.RotateManagedKey(ctx, z, "hist-import-key", RotateManagedKeyRequest{
			Algorithm: "ecdsa-p256",
		})
		if err != nil {
			t.Fatalf("RotateManagedKey with retained v3: %v", err)
		}
		if mkRot.Data.CurrentVersion != 4 || mkRot.Data.NextVersion != 5 || kvRot.KeyVersion != 4 {
			t.Fatalf("RotateManagedKey versions = (cur=%d, next=%d, ver=%d), want (4, 5, 4)", mkRot.Data.CurrentVersion, mkRot.Data.NextVersion, kvRot.KeyVersion)
		}

		// 4. Auto-created keys in ConfigureZoneCertificate, CreateRecordCertificate, and UploadManualCertificate.
		seedOrphanKeyVersion(t, z, "hist-auto-zone-key", 1)
		zCert, err := svc.ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
			CertID:  "hist-zone-cert",
			Enabled: false,
			KeyID:   "hist-auto-zone-key",
		})
		if err != nil {
			t.Fatalf("ConfigureZoneCertificate auto-key with retained v1: %v", err)
		}
		if zCert.Data.KeyVersion != 2 {
			t.Fatalf("ConfigureZoneCertificate KeyVersion = %d, want 2", zCert.Data.KeyVersion)
		}

		seedOrphanKeyVersion(t, z, "hist-auto-rec-key", 1)
		rCert, err := svc.CreateRecordCertificate(ctx, z, CreateRecordCertRequest{
			RecordName: "api.example.com",
			Mode:       store.ZoneCertModeManual,
			KeyID:      "hist-auto-rec-key",
		})
		if err != nil {
			t.Fatalf("CreateRecordCertificate auto-key with retained v1: %v", err)
		}
		if rCert.Data.KeyVersion != 2 {
			t.Fatalf("CreateRecordCertificate KeyVersion = %d, want 2", rCert.Data.KeyVersion)
		}

		// UploadManualCertificate with PrivateKeyPEM: both new key with retained v1 -> v2,
		// and existing key with retained v3 -> v4.
		seedOrphanKeyVersion(t, z, "hist-manual-key", 1)
		manKey, err := GenerateAsymmetricKey(AlgECDSAP256, GenerateKeyOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer manKey.Clear()
		manPEM, err := MarshalPrivateKeyPEM(manKey, ExportKeyOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer clear(manPEM)
		_, _, manFull := mustSignTestCertPEM(t, manKey, []string{"cdn.example.com"}, now.Add(-time.Hour), now.Add(90*24*time.Hour))
		mCert1, _, err := svc.UploadManualCertificate(ctx, z, "cdn.example.com", UploadManualCertRequest{
			RecordName:    "cdn.example.com",
			CertPEM:       manFull,
			PrivateKeyPEM: manPEM,
			KeyID:         "hist-manual-key",
		})
		if err != nil {
			t.Fatalf("UploadManualCertificate new key with retained v1: %v", err)
		}
		if mCert1.Data.KeyVersion != 2 {
			t.Fatalf("UploadManualCertificate new key KeyVersion = %d, want 2", mCert1.Data.KeyVersion)
		}

		seedOrphanKeyVersion(t, z, "hist-manual-key", 3)
		mCert2, _, err := svc.UploadManualCertificate(ctx, z, "cdn.example.com", UploadManualCertRequest{
			CertPEM:       manFull,
			PrivateKeyPEM: manPEM,
			KeyID:         "hist-manual-key",
		})
		if err != nil {
			t.Fatalf("UploadManualCertificate existing key with retained v3: %v", err)
		}
		if mCert2.Data.KeyVersion != 4 {
			t.Fatalf("UploadManualCertificate existing key KeyVersion = %d, want 4", mCert2.Data.KeyVersion)
		}
	})
}

func TestTask174AuditFrontAAndCServiceFixes(t *testing.T) {
	st := openTestCertStore(t)
	now := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)

	// Create tenant with max_zone_certificates = 2.
	tenantData, err := json.Marshal(struct {
		Name   string `json:"name"`
		Quotas struct {
			MaxZoneCertificates int `json:"max_zone_certificates"`
		} `json:"quotas"`
	}{
		Name: "Quota Tenant",
		Quotas: struct {
			MaxZoneCertificates int `json:"max_zone_certificates"`
		}{MaxZoneCertificates: 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	z1 := mustCreatePrimaryZone(t, st, "quota1.example.", store.ZoneData{TenantID: "acme-co"})
	z2 := mustCreatePrimaryZone(t, st, "quota2.example.", store.ZoneData{TenantID: "acme-co"})
	zDel := mustCreatePrimaryZone(t, st, "delbind.example.", store.ZoneData{})

	ctx := context.Background()
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin",
		Source: store.SourceAPI,
		Items:  []store.EditItem{{Key: store.TenantKey("acme-co"), Value: store.Value{Data: tenantData}}},
	}); err != nil {
		t.Fatal(err)
	}

	svc, err := NewZoneCertService(ZoneCertServiceConfig{
		Store: st,
		Now:   func() time.Time { return now },
		Config: func() config.ZoneCertificatesConfig {
			return config.ZoneCertificatesConfig{
				Enabled:                true,
				DefaultProfile:         "le",
				DefaultIncludeApex:     true,
				DefaultIncludeWildcard: true,
				MaxCertsPerZone:        2,
				Profiles: map[string]config.ZoneCertProfileConfig{
					"le": {Directory: "https://acme.example/dir", AcceptTerms: true},
				},
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. [MÉDIO-3] RotateManagedKey MUST block non-signing (CanSign: false) algorithms
	// (both generation and import) when Usage=="" / "tls" / len(Bindings) > 0, while
	// allowing them for unbound non-TLS KEM keys.
	t.Run("M3_RotateManagedKeyRejectsNonSigning", func(t *testing.T) {
		if _, _, err := svc.CreateManagedKey(ctx, CreateManagedKeyRequest{
			Zone:      z1,
			KeyID:     "tls-key",
			Algorithm: "ecdsa-p256",
			Usage:     "tls",
		}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := svc.RotateManagedKey(ctx, z1, "tls-key", RotateManagedKeyRequest{
			Algorithm: "ml-kem-768",
		}); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Fatalf("RotateManagedKey(tls -> ml-kem-768 generate) = %v, want ErrUnsupportedAlgorithm", err)
		}
		if _, _, err := svc.RotateManagedKey(ctx, z1, "tls-key", RotateManagedKeyRequest{
			Algorithm: "x25519",
		}); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Fatalf("RotateManagedKey(tls -> x25519 generate) = %v, want ErrUnsupportedAlgorithm", err)
		}
		kemKey, err := GenerateAsymmetricKey(AlgMLKEM768, GenerateKeyOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer kemKey.Clear()
		kemPEM, err := MarshalPrivateKeyPEM(kemKey, ExportKeyOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer clear(kemPEM)
		if _, _, err := svc.RotateManagedKey(ctx, z1, "tls-key", RotateManagedKeyRequest{
			PrivateKeyPEM: kemPEM,
		}); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Fatalf("RotateManagedKey(tls -> ml-kem-768 import) = %v, want ErrUnsupportedAlgorithm", err)
		}

		// Key with Usage == "" also requires signing.
		if _, _, err := svc.CreateManagedKey(ctx, CreateManagedKeyRequest{
			Zone:      z1,
			KeyID:     "empty-usage-key",
			Algorithm: "ecdsa-p256",
		}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := svc.RotateManagedKey(ctx, z1, "empty-usage-key", RotateManagedKeyRequest{
			Algorithm: "x448",
		}); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Fatalf("RotateManagedKey(empty usage -> x448) = %v, want ErrUnsupportedAlgorithm", err)
		}

		// Unbound key with Usage == "kem" MAY still rotate to ML-KEM.
		if _, _, err := svc.CreateManagedKey(ctx, CreateManagedKeyRequest{
			Zone:      z1,
			KeyID:     "kem-only-key",
			Algorithm: "ml-kem-768",
			Usage:     "kem",
		}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := svc.RotateManagedKey(ctx, z1, "kem-only-key", RotateManagedKeyRequest{
			Algorithm: "ml-kem-1024",
		}); err != nil {
			t.Fatalf("RotateManagedKey(unbound kem -> ml-kem-1024) failed: %v", err)
		}
	})

	// 2. [C-M5] CreateRecordCertificate reserves "default" for scope: "zone" and enforces
	// certID == recNorm when RestrictKeyToOwnerRecord != "".
	t.Run("CM5_CreateRecordCertIDGuards", func(t *testing.T) {
		if _, err := svc.CreateRecordCertificate(ctx, z1, CreateRecordCertRequest{
			CertID:     store.DefaultZoneCertID,
			RecordName: "mail.quota1.example",
			Mode:       store.ZoneCertModeManual,
		}); !errors.Is(err, store.ErrInvalidInput) {
			t.Fatalf("CreateRecordCertificate(cert_id=default) = %v, want ErrInvalidInput", err)
		}
		if _, err := svc.CreateRecordCertificate(ctx, z1, CreateRecordCertRequest{
			CertID:                   "vpn.quota1.example",
			RecordName:               "mail.quota1.example",
			Mode:                     store.ZoneCertModeManual,
			RestrictKeyToOwnerRecord: "mail.quota1.example",
		}); !errors.Is(err, ErrForbidden) {
			t.Fatalf("self-service CreateRecordCertificate squatting vpn = %v, want ErrForbidden", err)
		}
		if _, err := svc.CreateRecordCertificate(ctx, z1, CreateRecordCertRequest{
			CertID:                   store.DefaultZoneCertID,
			RecordName:               "mail.quota1.example",
			Mode:                     store.ZoneCertModeManual,
			RestrictKeyToOwnerRecord: "mail.quota1.example",
		}); !errors.Is(err, ErrForbidden) {
			t.Fatalf("self-service CreateRecordCertificate cert_id=default = %v, want ErrForbidden", err)
		}
		rec, err := svc.CreateRecordCertificate(ctx, z1, CreateRecordCertRequest{
			RecordName:               "mail.quota1.example",
			Mode:                     store.ZoneCertModeManual,
			RestrictKeyToOwnerRecord: "mail.quota1.example",
		})
		if err != nil || rec.CertID != "mail.quota1.example" {
			t.Fatalf("self-service CreateRecordCertificate valid = (%+v, %v)", rec, err)
		}
		// Clean up so quota tests below start from a known count.
		if err := svc.DeleteZoneCertificate(ctx, z1, "mail.quota1.example", false, EditActor{Author: "admin"}); err != nil {
			t.Fatal(err)
		}
	})

	// 3. [C-A1] Reactivating a disabled cert via ConfigureZoneCertificate or UploadManualCertificate
	// MUST enforce tenant max_zone_certificates quota without falsely tripping max_certs_per_zone!
	t.Run("CA1_ReactivationEnforcesTenantQuota", func(t *testing.T) {
		// Create 2 active certs in z1 (hits both max_certs_per_zone=2 and tenant max=2).
		if _, err := svc.ConfigureZoneCertificate(ctx, z1, ConfigureZoneCertRequest{
			Enabled: true,
			Profile: "le",
		}); err != nil {
			t.Fatalf("create z1 default: %v", err)
		}
		if _, err := svc.CreateRecordCertificate(ctx, z1, CreateRecordCertRequest{
			RecordName: "app.quota1.example",
			Mode:       store.ZoneCertModeACME,
			Enabled:    true,
			Profile:    "le",
		}); err != nil {
			t.Fatalf("create z1 app: %v", err)
		}

		// Disable z1 default -> active tenant certs drops from 2 to 1.
		if _, err := svc.ConfigureZoneCertificate(ctx, z1, ConfigureZoneCertRequest{
			Enabled: false,
			Profile: "le",
		}); err != nil {
			t.Fatalf("disable z1 default: %v", err)
		}

		// Re-enabling z1 default while z1 already has 2 certs (max_certs_per_zone=2) and tenant has 1/2
		// MUST succeed (existing cert does not increase zone cert count!).
		if _, err := svc.ConfigureZoneCertificate(ctx, z1, ConfigureZoneCertRequest{
			Enabled: true,
			Profile: "le",
		}); err != nil {
			t.Fatalf("re-enabling z1 default within tenant quota failed: %v", err)
		}

		// Disable z1 default again, then create an active cert in z2 -> tenant quota is now 2/2!
		if _, err := svc.ConfigureZoneCertificate(ctx, z1, ConfigureZoneCertRequest{
			Enabled: false,
			Profile: "le",
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.ConfigureZoneCertificate(ctx, z2, ConfigureZoneCertRequest{
			Enabled: true,
			Profile: "le",
		}); err != nil {
			t.Fatalf("create z2 default (fills tenant quota 2/2): %v", err)
		}

		// Attempting to re-enable z1 default via ConfigureZoneCertificate MUST return ErrTenantCertQuotaExceeded.
		if _, err := svc.ConfigureZoneCertificate(ctx, z1, ConfigureZoneCertRequest{
			Enabled: true,
			Profile: "le",
		}); !errors.Is(err, ErrTenantCertQuotaExceeded) {
			t.Fatalf("ConfigureZoneCertificate reactivation over quota = %v, want ErrTenantCertQuotaExceeded", err)
		}

		// Attempting to reactivate z1 default via UploadManualCertificate MUST also return ErrTenantCertQuotaExceeded.
		k, err := GenerateAsymmetricKey(AlgECDSAP256, GenerateKeyOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer k.Clear()
		kPEM, err := MarshalPrivateKeyPEM(k, ExportKeyOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer clear(kPEM)
		_, _, full := mustSignTestCertPEM(t, k, []string{"quota1.example", "*.quota1.example"}, now.Add(-time.Hour), now.Add(90*24*time.Hour))
		if _, _, err := svc.UploadManualCertificate(ctx, z1, store.DefaultZoneCertID, UploadManualCertRequest{
			CertPEM:       full,
			PrivateKeyPEM: kPEM,
		}); !errors.Is(err, ErrTenantCertQuotaExceeded) {
			t.Fatalf("UploadManualCertificate reactivation over quota = %v, want ErrTenantCertQuotaExceeded", err)
		}
	})

	// 4. [BAIXO-2] DeleteZoneCertificate removes certID from ManagedKey.Data.Bindings atomically
	// when !keepHistory (or when no retained history references the key pair), and keeps it when
	// keepHistory==true with retained versions referencing that key.
	t.Run("B2_DeleteZoneCertCleansManagedKeyBindings", func(t *testing.T) {
		// Case A: never-issued cert deleted with keepHistory=true -> no retained versions -> binding removed!
		if _, err := svc.ConfigureZoneCertificate(ctx, zDel, ConfigureZoneCertRequest{
			Enabled: false,
			Profile: "le",
		}); err != nil {
			t.Fatal(err)
		}
		mkBefore, err := st.GetManagedKey(ctx, zDel, store.DefaultManagedKeyID)
		if err != nil || !slices.Contains(mkBefore.Data.Bindings, store.DefaultZoneCertID) {
			t.Fatalf("expected default binding before delete, got %+v err=%v", mkBefore.Data.Bindings, err)
		}
		if err := svc.DeleteZoneCertificate(ctx, zDel, store.DefaultZoneCertID, true, EditActor{Author: "admin"}); err != nil {
			t.Fatal(err)
		}
		mkAfterA, err := st.GetManagedKey(ctx, zDel, store.DefaultManagedKeyID)
		if err != nil || slices.Contains(mkAfterA.Data.Bindings, store.DefaultZoneCertID) {
			t.Fatalf("expected binding removed when no retained history exists, got %+v err=%v", mkAfterA.Data.Bindings, err)
		}

		// Case B: issued manual cert deleted with keepHistory=true -> retained v1 exists -> binding preserved;
		// then recreate and delete with keepHistory=false -> binding removed!
		k, err := GenerateAsymmetricKey(AlgECDSAP256, GenerateKeyOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer k.Clear()
		kPEM, err := MarshalPrivateKeyPEM(k, ExportKeyOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer clear(kPEM)
		_, _, full := mustSignTestCertPEM(t, k, []string{"api.delbind.example"}, now.Add(-time.Hour), now.Add(90*24*time.Hour))
		if _, _, err := svc.UploadManualCertificate(ctx, zDel, "api.delbind.example", UploadManualCertRequest{
			RecordName:    "api.delbind.example",
			CertPEM:       full,
			PrivateKeyPEM: kPEM,
			KeyID:         "api-key",
		}); err != nil {
			t.Fatal(err)
		}
		if err := svc.DeleteZoneCertificate(ctx, zDel, "api.delbind.example", true, EditActor{Author: "admin"}); err != nil {
			t.Fatal(err)
		}
		mkKeep, err := st.GetManagedKey(ctx, zDel, "api-key")
		if err != nil || !slices.Contains(mkKeep.Data.Bindings, "api.delbind.example") {
			t.Fatalf("expected binding preserved while retained history references key, got %+v err=%v", mkKeep.Data.Bindings, err)
		}

		// Recreate and delete with keepHistory=false -> all versions deleted -> binding MUST be removed!
		if _, _, err := svc.UploadManualCertificate(ctx, zDel, "api.delbind.example", UploadManualCertRequest{
			RecordName:    "api.delbind.example",
			CertPEM:       full,
			PrivateKeyPEM: kPEM,
			KeyID:         "api-key",
		}); err != nil {
			t.Fatal(err)
		}
		if err := svc.DeleteZoneCertificate(ctx, zDel, "api.delbind.example", false, EditActor{Author: "admin"}); err != nil {
			t.Fatal(err)
		}
		mkPurged, err := st.GetManagedKey(ctx, zDel, "api-key")
		if err != nil || slices.Contains(mkPurged.Data.Bindings, "api.delbind.example") {
			t.Fatalf("expected binding removed when keepHistory=false, got %+v err=%v", mkPurged.Data.Bindings, err)
		}
	})
}
