package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func TestZoneCertKeysValidationAndProtocolV5(t *testing.T) {
	validIDs := []string{"a", "0", "default", "mail-key_1", strings.Repeat("a", 63)}
	for _, id := range validIDs {
		if !ValidManagedKeyID(id) {
			t.Errorf("ValidManagedKeyID(%q) = false, want true", id)
		}
		if !ValidZoneCertProfileName(id) {
			t.Errorf("ValidZoneCertProfileName(%q) = false, want true", id)
		}
	}
	invalidKeyIDs := []string{"", "-a", "_a", "A", "a.b", "a:1", strings.Repeat("a", 64)}
	for _, id := range invalidKeyIDs {
		if ValidManagedKeyID(id) {
			t.Errorf("ValidManagedKeyID(%q) = true, want false", id)
		}
		if ValidZoneCertProfileName(id) {
			t.Errorf("ValidZoneCertProfileName(%q) = true, want false", id)
		}
	}

	validCertIDs := []string{"a", "0", "default", "mail.example.com", "sub_1-a.b", strings.Repeat("z", 128)}
	for _, id := range validCertIDs {
		if !ValidZoneCertID(id) {
			t.Errorf("ValidZoneCertID(%q) = false, want true", id)
		}
	}
	invalidCertIDs := []string{"", ".a", "-a", "_a", "Mail.example.com", "a:1", "a/b", strings.Repeat("z", 129)}
	for _, id := range invalidCertIDs {
		if ValidZoneCertID(id) {
			t.Errorf("ValidZoneCertID(%q) = true, want false", id)
		}
	}

	// ParseVersionedID boundary cases.
	if base, ver, ok := ParseVersionedID("default:1", ValidManagedKeyID); !ok || base != "default" || ver != 1 {
		t.Fatalf("ParseVersionedID(default:1) = (%q, %d, %v)", base, ver, ok)
	}
	if base, ver, ok := ParseVersionedID("mail.example.com:42", ValidZoneCertID); !ok || base != "mail.example.com" || ver != 42 {
		t.Fatalf("ParseVersionedID(mail.example.com:42) = (%q, %d, %v)", base, ver, ok)
	}
	badVerIDs := []string{
		"", ":1", "default:", "default:0", "default:01", "default:-1",
		"default:abc", "default:1:2", "BAD:1", "default:99999999999999999999999999",
		"default:18446744073709551616",
	}
	for _, raw := range badVerIDs {
		if _, _, ok := ParseVersionedID(raw, ValidManagedKeyID); ok {
			t.Errorf("ParseVersionedID(%q) = ok, want false", raw)
		}
	}
	if _, _, ok := ParseVersionedID("default:1", nil); ok {
		t.Error("ParseVersionedID with nil validator must return false")
	}

	z := name("Example.COM.")
	mkZone := ManagedKeyKey(z, "default")
	mkGlobal := ManagedKeyKey(dns.Name{}, "global-pqc")
	mkvZone := ManagedKeyVersionKey(z, "default", 2)
	mkvGlobal := ManagedKeyVersionKey(dns.Name{}, "global-pqc", 1)
	zc := ZoneCertificateKey(z, "mail.example.com")
	zcv := ZoneCertificateVersionKey(z, "mail.example.com", 3)
	acc := ZoneCertAccountKey("letsencrypt")

	for _, k := range []Key{mkZone, mkGlobal, mkvZone, mkvGlobal, zc, zcv, acc} {
		if field, err := k.check(); err != nil {
			t.Errorf("valid key %s check() = (%q, %v)", k, field, err)
		}
		if v := KindMinProtocolVersion(k.Kind); v != 5 {
			t.Errorf("KindMinProtocolVersion(%s) = %d, want 5", k.Kind, v)
		}
		if s := k.String(); s == "" {
			t.Errorf("key %+v String() empty", k)
		}
	}
	if !strings.Contains(mkGlobal.String(), "global") {
		t.Errorf("global managed key String() = %q, want 'global'", mkGlobal.String())
	}
	if owners := mkGlobal.owners(); len(owners) != 0 {
		t.Errorf("global managed key owners = %+v, want empty", owners)
	}
	if owners := mkvGlobal.owners(); len(owners) != 0 {
		t.Errorf("global managed key version owners = %+v, want empty", owners)
	}
	if owners := mkZone.owners(); len(owners) != 1 || owners[0] != ZoneKey(z) {
		t.Errorf("zone managed key owners = %+v", owners)
	}
	if owners := zc.owners(); len(owners) != 1 || owners[0] != ZoneKey(z) {
		t.Errorf("zone cert owners = %+v", owners)
	}
	if owners := acc.owners(); len(owners) != 0 {
		t.Errorf("zone cert account owners = %+v, want empty", owners)
	}

	// BatchMinProtocolVersion across mixed batches.
	if v := BatchMinProtocolVersion(Batch{Changes: []Change{
		{Key: ZoneKey(z)},
		{Key: TenantKey("acme")},
		{Key: GenerateRuleKey(z, "", "r1")},
		{Key: zc},
	}}); v != 5 {
		t.Fatalf("BatchMinProtocolVersion(mixed v2+v3+v4+v5) = %d, want 5", v)
	}

	// Key.check() error cases.
	badKeys := []struct {
		name    string
		key     Key
		wantErr error
	}{
		{"managed-key-view", Key{Kind: KindManagedKey, Zone: z.Lower(), View: "internal", ID: "default"}, ErrKeyFields},
		{"managed-key-bad-id", Key{Kind: KindManagedKey, Zone: z.Lower(), ID: "BadID"}, ErrText},
		{"managed-key-account", Key{Kind: KindManagedKey, Zone: z.Lower(), Account: "alice", ID: "default"}, ErrKeyFields},
		{"managed-key-ver-view", Key{Kind: KindManagedKeyVersion, Zone: z.Lower(), View: "v", ID: "default:1"}, ErrKeyFields},
		{"managed-key-ver-bad-id", Key{Kind: KindManagedKeyVersion, Zone: z.Lower(), ID: "default:0"}, ErrText},
		{"zone-cert-root-zone", Key{Kind: KindZoneCertificate, ID: "default"}, ErrKeyFields},
		{"zone-cert-view", Key{Kind: KindZoneCertificate, Zone: z.Lower(), View: "v", ID: "default"}, ErrKeyFields},
		{"zone-cert-bad-id", Key{Kind: KindZoneCertificate, Zone: z.Lower(), ID: "BAD"}, ErrText},
		{"zone-cert-ver-root-zone", Key{Kind: KindZoneCertificateVersion, ID: "default:1"}, ErrKeyFields},
		{"zone-cert-ver-view", Key{Kind: KindZoneCertificateVersion, Zone: z.Lower(), View: "v", ID: "default:1"}, ErrKeyFields},
		{"zone-cert-ver-bad-id", Key{Kind: KindZoneCertificateVersion, Zone: z.Lower(), ID: "default"}, ErrText},
		{"cert-account-with-zone", Key{Kind: KindZoneCertAccount, Zone: z.Lower(), ID: "letsencrypt"}, ErrKeyFields},
		{"cert-account-bad-id", Key{Kind: KindZoneCertAccount, ID: "LetsEncrypt"}, ErrText},
	}
	for _, tc := range badKeys {
		if _, err := tc.key.check(); !errors.Is(err, tc.wantErr) {
			t.Errorf("%s: check() err = %v, want %v", tc.name, err, tc.wantErr)
		}
	}
}

func TestZoneCertsCRUDPrivateZeroRAMAndZoneDeletion(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	s, err := Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	z1 := name("alpha.example.")
	z2 := name("beta.example.")
	z1Res := mustCommitZone(t, s, "alpha.example.")
	mustCommitZone(t, s, "beta.example.")

	// Assign z1 and z2 to tenant "acme" to test CountTenantZoneCertificates.
	for _, zn := range []dns.Name{z1, z2} {
		zi, ok := s.ZoneInfo(ZoneKey(zn))
		if !ok {
			t.Fatalf("missing zone %s", zn)
		}
		if _, err := s.Commit(ctx, Edit{
			Author: "admin", Source: SourceAPI,
			Items: []EditItem{{
				Key:   ZoneKey(zn),
				Base:  zi.Version,
				Value: Value{Data: EncodeZoneData(ZoneData{TenantID: "acme"})},
			}},
		}); err != nil {
			t.Fatalf("assign tenant on %s: %v", zn, err)
		}
	}

	infoBefore, ok := s.ZoneInfo(ZoneKey(z1))
	if !ok {
		t.Fatal("z1 missing")
	}

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	exp := now.Add(90 * 24 * time.Hour)
	secretZoneKey := []byte("SUPER-SECRET-ZONE-PKCS8-MATERIAL-9911")
	secretGlobalKey := []byte("SUPER-SECRET-GLOBAL-MLDSA65-SEED-8822")
	secretACMEKey := []byte("SUPER-SECRET-ACME-ACCOUNT-KEY-7733")

	mkZoneItem, err := ManagedKeyEditItem(z1, DefaultManagedKeyID, ManagedKeyData{
		Algorithm:      "ecdsa-p384",
		KeyBits:        384,
		Usage:          "tls",
		CurrentVersion: 10,
		RotateOnRenew:  false,
		Bindings:       []string{DefaultZoneCertID},
		CreatedAt:      &now,
	}, Version{})
	if err != nil {
		t.Fatal(err)
	}
	mkGlobalItem, err := ManagedKeyEditItem(dns.Name{}, "shared-pqc", ManagedKeyData{
		Algorithm:      "ml-dsa-65",
		Usage:          "tls",
		CurrentVersion: 1,
		CreatedAt:      &now,
	}, Version{})
	if err != nil {
		t.Fatal(err)
	}

	mkv1Item, err := ManagedKeyVersionEditItem(z1, DefaultManagedKeyID, 1, ManagedKeyVersionData{
		Algorithm:       "ecdsa-p384",
		Status:          ManagedKeyStatusRetired,
		PublicKeyPEM:    "-----BEGIN PUBLIC KEY-----\nV1\n-----END PUBLIC KEY-----",
		PublicKeySHA256: "pubhash1",
		CreatedAt:       &now,
	}, &ManagedKeyVersionPrivate{PKCS8DER: []byte("old-key-v1")}, Version{})
	if err != nil {
		t.Fatal(err)
	}
	mkv2Item, err := ManagedKeyVersionEditItem(z1, DefaultManagedKeyID, 2, ManagedKeyVersionData{
		Algorithm:       "ecdsa-p384",
		Status:          ManagedKeyStatusRetired,
		PublicKeyPEM:    "-----BEGIN PUBLIC KEY-----\nV2\n-----END PUBLIC KEY-----",
		PublicKeySHA256: "pubhash2",
		CreatedAt:       &now,
	}, &ManagedKeyVersionPrivate{PKCS8DER: []byte("old-key-v2")}, Version{})
	if err != nil {
		t.Fatal(err)
	}
	mkv10Item, err := ManagedKeyVersionEditItem(z1, DefaultManagedKeyID, 10, ManagedKeyVersionData{
		Algorithm:        "ecdsa-p384",
		Status:           ManagedKeyStatusActive,
		PublicKeyPEM:     "-----BEGIN PUBLIC KEY-----\nV10\n-----END PUBLIC KEY-----",
		PublicKeySHA256:  "pubhash10",
		PrivateKeySHA256: "privhash10",
		CreatedAt:        &now,
		ActivatedAt:      &now,
	}, &ManagedKeyVersionPrivate{PKCS8DER: slices.Clone(secretZoneKey), PKCS8PEM: slices.Clone(secretZoneKey)}, Version{})
	if err != nil {
		t.Fatal(err)
	}
	mkvGlobalItem, err := ManagedKeyVersionEditItem(dns.Name{}, "shared-pqc", 1, ManagedKeyVersionData{
		Algorithm:       "ml-dsa-65",
		Status:          ManagedKeyStatusActive,
		PublicKeyPEM:    "-----BEGIN PUBLIC KEY-----\nPQC1\n-----END PUBLIC KEY-----",
		PublicKeySHA256: "pqchash1",
		CreatedAt:       &now,
	}, &ManagedKeyVersionPrivate{PKCS8DER: slices.Clone(secretGlobalKey), PQCFormat: "seed"}, Version{})
	if err != nil {
		t.Fatal(err)
	}

	incApex, incWild := true, true
	hashes := ZoneCertHashes{
		PrivateKeySHA256:   "h-priv",
		PublicKeySHA256:    "h-pub",
		CertificateSHA256:  "h-cert",
		IntermediateSHA256: "h-chain",
		FullchainSHA256:    "h-full",
		BundleSHA256:       "h-bundle",
	}
	ariWin := &ZoneCertARIWindow{
		Start:          now.Add(60 * 24 * time.Hour),
		End:            now.Add(62 * 24 * time.Hour),
		ExplanationURL: "https://ca.example/ari",
		CertID:         "aki.serial",
		FetchedAt:      &now,
	}
	zcDefItem, err := ZoneCertificateEditItem(z1, DefaultZoneCertID, ZoneCertificateData{
		Scope:           ZoneCertScopeZone,
		Mode:            ZoneCertModeACME,
		Enabled:         true,
		DNS01Enabled:    true,
		Profile:         "letsencrypt",
		IncludeApex:     &incApex,
		IncludeWildcard: &incWild,
		KeyID:           DefaultManagedKeyID,
		KeyVersion:      10,
		KeyAlgorithm:    "ecdsa-p384",
		Status:          ZoneCertStatusActive,
		CurrentVersion:  10,
		SANs:            []string{"alpha.example", "*.alpha.example"},
		Issuer:          "Test CA",
		Serial:          "010203",
		NotBefore:       &now,
		NotAfter:        &exp,
		Hashes:          &hashes,
		ETag:            `"h-bundle"`,
		ARIWindow:       ariWin,
		CreatedAt:       &now,
	}, Version{})
	if err != nil {
		t.Fatal(err)
	}
	zcRecDisabledItem, err := ZoneCertificateEditItem(z1, "mail.alpha.example", ZoneCertificateData{
		Scope:      ZoneCertScopeRecord,
		RecordName: "mail.alpha.example.",
		Mode:       ZoneCertModeACME,
		Enabled:    false,
		Status:     ZoneCertStatusDisabled,
	}, Version{})
	if err != nil {
		t.Fatal(err)
	}
	zcManualZ2Item, err := ZoneCertificateEditItem(z2, DefaultZoneCertID, ZoneCertificateData{
		Scope:          ZoneCertScopeZone,
		Mode:           ZoneCertModeManual,
		Enabled:        false,
		KeyID:          "shared-pqc",
		KeyIsGlobal:    true,
		KeyVersion:     1,
		Status:         ZoneCertStatusActive,
		CurrentVersion: 1,
	}, Version{})
	if err != nil {
		t.Fatal(err)
	}
	zcv2Item, err := ZoneCertificateVersionEditItem(z1, DefaultZoneCertID, 2, ZoneCertificateVersionData{
		Mode:         ZoneCertModeACME,
		KeyID:        DefaultManagedKeyID,
		KeyVersion:   2,
		CertPEM:      "CERT-V2",
		FullchainPEM: "FULL-V2",
		Hashes:       hashes,
		IssuedAt:     &now,
	}, Version{})
	if err != nil {
		t.Fatal(err)
	}
	zcv10Item, err := ZoneCertificateVersionEditItem(z1, DefaultZoneCertID, 10, ZoneCertificateVersionData{
		Mode:         ZoneCertModeACME,
		Profile:      "letsencrypt",
		KeyID:        DefaultManagedKeyID,
		KeyVersion:   10,
		KeyAlgorithm: "ecdsa-p384",
		SANs:         []string{"alpha.example", "*.alpha.example"},
		CertPEM:      "CERT-V10",
		ChainPEM:     "CHAIN-V10",
		FullchainPEM: "FULL-V10",
		PublicKeyPEM: "PUB-V10",
		Hashes:       hashes,
		ETag:         `"h-bundle"`,
		IssuedAt:     &now,
		NotBefore:    &now,
		NotAfter:     &exp,
	}, Version{})
	if err != nil {
		t.Fatal(err)
	}
	accItem, err := ZoneCertAccountEditItem("letsencrypt", ZoneCertAccountData{
		Directory:  "https://acme-v02.api.letsencrypt.org/directory",
		AccountURL: "https://acme-v02.api.letsencrypt.org/acme/acct/123",
		Algorithm:  "ecdsa-p384",
		Thumbprint: "thumb-123",
		KeyVersion: 1,
		CreatedAt:  &now,
	}, &ZoneCertAccountPrivate{PKCS8DER: slices.Clone(secretACMEKey)}, Version{})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{
			mkZoneItem, mkGlobalItem,
			mkv1Item, mkv2Item, mkv10Item, mkvGlobalItem,
			zcDefItem, zcRecDisabledItem, zcManualZ2Item,
			zcv2Item, zcv10Item, accItem,
		},
	}); err != nil {
		t.Fatalf("commit F23 v5 items: %v", err)
	}

	// Verify RNF-01: zero impact on ZoneInfo / DNS hot path (Sets, Serial, Newest unchanged!).
	infoAfter, _ := s.ZoneInfo(ZoneKey(z1))
	if infoAfter.Sets != infoBefore.Sets || infoAfter.Serial != infoBefore.Serial || infoAfter.Newest != infoBefore.Newest {
		t.Fatalf("v5 cert/key items unexpectedly mutated zone hot path: before=%+v after=%+v", infoBefore, infoAfter)
	}

	// Verify encrypted-at-rest: raw SQLite file must NOT contain any plaintext secret bytes (D-0035).
	dbBytes, err := os.ReadFile(filepath.Join(dir, "udns.db"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range [][]byte{secretZoneKey, secretGlobalKey, secretACMEKey} {
		if bytes.Contains(dbBytes, secret) {
			t.Fatalf("plaintext secret %q leaked into udns.db", secret)
		}
	}

	// Verify on-demand Get/List/Private helpers.
	gotMK, err := s.GetManagedKey(ctx, z1, DefaultManagedKeyID)
	if err != nil || gotMK.Data.CurrentVersion != 10 || gotMK.Data.Algorithm != "ecdsa-p384" {
		t.Fatalf("GetManagedKey(zone) = (%+v, %v)", gotMK, err)
	}
	gotGlobalMK, err := s.GetManagedKey(ctx, dns.Name{}, "shared-pqc")
	if err != nil || !gotGlobalMK.Zone.IsRoot() || gotGlobalMK.Data.Algorithm != "ml-dsa-65" {
		t.Fatalf("GetManagedKey(global) = (%+v, %v)", gotGlobalMK, err)
	}
	allKeys, err := s.ListManagedKeys(ctx, nil)
	if err != nil || len(allKeys) != 2 {
		t.Fatalf("ListManagedKeys(nil) = %d items, err=%v", len(allKeys), err)
	}
	globalZero := dns.Name{}
	globalOnly, err := s.ListManagedKeys(ctx, &globalZero)
	if err != nil || len(globalOnly) != 1 || globalOnly[0].KeyID != "shared-pqc" {
		t.Fatalf("ListManagedKeys(global) = %+v, err=%v", globalOnly, err)
	}
	z1Keys, err := s.ListManagedKeys(ctx, &z1)
	if err != nil || len(z1Keys) != 1 || z1Keys[0].KeyID != DefaultManagedKeyID {
		t.Fatalf("ListManagedKeys(z1) = %+v, err=%v", z1Keys, err)
	}

	// ListManagedKeyVersions must be sorted numerically (1, 2, 10), not lexicographically ("1", "10", "2").
	vers, err := s.ListManagedKeyVersions(ctx, z1, DefaultManagedKeyID)
	if err != nil || len(vers) != 3 || vers[0].KeyVersion != 1 || vers[1].KeyVersion != 2 || vers[2].KeyVersion != 10 {
		t.Fatalf("ListManagedKeyVersions(z1) = %+v, err=%v", vers, err)
	}
	gotMKV, err := s.GetManagedKeyVersion(ctx, z1, DefaultManagedKeyID, 10)
	if err != nil || gotMKV.Data.Status != ManagedKeyStatusActive || gotMKV.PrivateMissing {
		t.Fatalf("GetManagedKeyVersion = (%+v, %v)", gotMKV, err)
	}
	privMKV, err := s.GetManagedKeyVersionPrivate(ctx, z1, DefaultManagedKeyID, 10)
	if err != nil || !bytes.Equal(privMKV.PKCS8DER, secretZoneKey) {
		t.Fatalf("GetManagedKeyVersionPrivate(z1) = (%+v, %v)", privMKV, err)
	}
	privMKV.Clear()
	if privMKV.PKCS8DER != nil || privMKV.PKCS8PEM != nil {
		t.Fatal("ManagedKeyVersionPrivate.Clear did not nil slices")
	}
	privGlobal, err := s.GetManagedKeyVersionPrivate(ctx, dns.Name{}, "shared-pqc", 1)
	if err != nil || !bytes.Equal(privGlobal.PKCS8DER, secretGlobalKey) || privGlobal.PQCFormat != "seed" {
		t.Fatalf("GetManagedKeyVersionPrivate(global) = (%+v, %v)", privGlobal, err)
	}
	privGlobal.Clear()

	// ZoneCertificate and Version reads.
	gotCert, err := s.GetZoneCertificate(ctx, z1, DefaultZoneCertID)
	if err != nil || gotCert.Data.CurrentVersion != 10 || gotCert.Data.ARIWindow == nil || gotCert.Data.ARIWindow.CertID != "aki.serial" {
		t.Fatalf("GetZoneCertificate = (%+v, %v)", gotCert, err)
	}
	certVers, err := s.ListZoneCertificateVersions(ctx, z1, DefaultZoneCertID)
	if err != nil || len(certVers) != 2 || certVers[0].CertVersion != 2 || certVers[1].CertVersion != 10 {
		t.Fatalf("ListZoneCertificateVersions = %+v, err=%v", certVers, err)
	}
	gotCV, err := s.GetZoneCertificateVersion(ctx, z1, DefaultZoneCertID, 10)
	if err != nil || gotCV.Data.CertPEM != "CERT-V10" || gotCV.Data.Hashes.BundleSHA256 != "h-bundle" {
		t.Fatalf("GetZoneCertificateVersion = (%+v, %v)", gotCV, err)
	}
	z1Certs, err := s.ListZoneCertificates(ctx, &z1)
	if err != nil || len(z1Certs) != 2 {
		t.Fatalf("ListZoneCertificates(z1) = %d, err=%v", len(z1Certs), err)
	}
	allCerts, err := s.ListZoneCertificates(ctx, nil)
	if err != nil || len(allCerts) != 3 {
		t.Fatalf("ListZoneCertificates(nil) = %d, err=%v", len(allCerts), err)
	}

	// Counts (per-zone and per-tenant).
	if n, err := s.CountZoneCertificates(ctx, z1, false); err != nil || n != 2 {
		t.Fatalf("CountZoneCertificates(z1, all) = (%d, %v), want 2", n, err)
	}
	if n, err := s.CountZoneCertificates(ctx, z1, true); err != nil || n != 1 {
		t.Fatalf("CountZoneCertificates(z1, active) = (%d, %v), want 1", n, err)
	}
	if n, err := s.CountTenantZoneCertificates(ctx, "acme", false); err != nil || n != 3 {
		t.Fatalf("CountTenantZoneCertificates(acme, all) = (%d, %v), want 3", n, err)
	}
	if n, err := s.CountTenantZoneCertificates(ctx, "acme", true); err != nil || n != 2 {
		t.Fatalf("CountTenantZoneCertificates(acme, active) = (%d, %v), want 2", n, err)
	}
	if n, err := s.CountTenantZoneCertificates(ctx, "empty-tenant", true); err != nil || n != 0 {
		t.Fatalf("CountTenantZoneCertificates(empty) = (%d, %v), want 0", n, err)
	}
	if n, err := s.CountTenantZoneCertificates(ctx, "", true); err != nil || n != 0 {
		t.Fatalf("CountTenantZoneCertificates('') = (%d, %v), want 0", n, err)
	}

	// ZoneCertAccount reads and decryption.
	gotAcc, err := s.GetZoneCertAccount(ctx, "letsencrypt")
	if err != nil || gotAcc.Data.AccountURL != "https://acme-v02.api.letsencrypt.org/acme/acct/123" {
		t.Fatalf("GetZoneCertAccount = (%+v, %v)", gotAcc, err)
	}
	allAccs, err := s.ListZoneCertAccounts(ctx)
	if err != nil || len(allAccs) != 1 {
		t.Fatalf("ListZoneCertAccounts = %d, err=%v", len(allAccs), err)
	}
	privAcc, err := s.GetZoneCertAccountPrivate(ctx, "letsencrypt")
	if err != nil || !bytes.Equal(privAcc.PKCS8DER, secretACMEKey) {
		t.Fatalf("GetZoneCertAccountPrivate = (%+v, %v)", privAcc, err)
	}
	privAcc.Clear()
	if privAcc.PKCS8DER != nil {
		t.Fatal("ZoneCertAccountPrivate.Clear did not nil slice")
	}

	// Snapshot round-trip (full v5) AND protocol-filtered v4 export.
	var fullChunks []SnapshotChunk
	if err := s.ExportSnapshot(ctx, func(ch SnapshotChunk) error {
		fullChunks = append(fullChunks, ch)
		return nil
	}); err != nil {
		t.Fatalf("ExportSnapshot: %v", err)
	}
	s2 := openTestStore(t)
	if err := s2.ImportSnapshot(ctx, fullChunks); err != nil {
		t.Fatalf("ImportSnapshot(v5): %v", err)
	}
	if p, err := s2.GetManagedKeyVersionPrivate(ctx, dns.Name{}, "shared-pqc", 1); err != nil || !bytes.Equal(p.PKCS8DER, secretGlobalKey) {
		t.Fatalf("snapshot global key private mismatch: %+v, err=%v", p, err)
	}
	if p, err := s2.GetZoneCertAccountPrivate(ctx, "letsencrypt"); err != nil || !bytes.Equal(p.PKCS8DER, secretACMEKey) {
		t.Fatalf("snapshot acme account private mismatch: %+v, err=%v", p, err)
	}
	if c, err := s2.GetZoneCertificateVersion(ctx, z1, DefaultZoneCertID, 10); err != nil || c.Data.CertPEM != "CERT-V10" {
		t.Fatalf("snapshot cert version mismatch: %+v, err=%v", c, err)
	}

	var v4Chunks []SnapshotChunk
	v4Res, err := s.ExportSnapshotForProtocolWithClocks(ctx, 4, func(ch SnapshotChunk) error {
		v4Chunks = append(v4Chunks, ch)
		return nil
	})
	if err != nil || !v4Res.Omitted {
		t.Fatalf("ExportSnapshotForProtocolWithClocks(4) = (%+v, %v), want Omitted=true", v4Res, err)
	}
	for _, ch := range v4Chunks {
		for _, it := range ch.Items {
			if KindMinProtocolVersion(it.Key.Kind) > 4 {
				t.Fatalf("v4 filtered snapshot leaked v5 item: %s", it.Key)
			}
		}
	}

	// Deleting z1 must automatically remove z1's managed keys and certificates, while keeping
	// global managed keys, z2's certificates, and shared ACME accounts intact!
	ziNow, _ := s.ZoneInfo(ZoneKey(z1))
	_ = z1Res
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: ZoneKey(z1), Base: ziNow.Version}},
	}); err != nil {
		t.Fatalf("delete z1: %v", err)
	}
	if _, err := s.GetManagedKey(ctx, z1, DefaultManagedKeyID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("z1 managed key should be gone after zone delete: err=%v", err)
	}
	if _, err := s.GetZoneCertificate(ctx, z1, DefaultZoneCertID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("z1 cert should be gone after zone delete: err=%v", err)
	}
	if vers, err := s.ListZoneCertificateVersions(ctx, z1, DefaultZoneCertID); err != nil || len(vers) != 0 {
		t.Fatalf("z1 cert versions should be empty after zone delete: %+v, err=%v", vers, err)
	}
	if _, err := s.GetManagedKey(ctx, dns.Name{}, "shared-pqc"); err != nil {
		t.Fatalf("global managed key must survive z1 deletion: %v", err)
	}
	if _, err := s.GetZoneCertAccount(ctx, "letsencrypt"); err != nil {
		t.Fatalf("shared ACME account must survive z1 deletion: %v", err)
	}
	if _, err := s.GetZoneCertificate(ctx, z2, DefaultZoneCertID); err != nil {
		t.Fatalf("z2 cert must survive z1 deletion: %v", err)
	}
}

func TestZoneCertsValidationHelpersAndErrorPaths(t *testing.T) {
	ctx := t.Context()
	s := openTestStore(t)

	// Enum Valid() and default helpers.
	if !ManagedKeyStatusStaged.Valid() || ManagedKeyVersionStatus("bogus").Valid() {
		t.Error("ManagedKeyVersionStatus.Valid mismatch")
	}
	if !ZoneCertScopeZone.Valid() || !ZoneCertScopeRecord.Valid() || ZoneCertScope("bad").Valid() {
		t.Error("ZoneCertScope.Valid mismatch")
	}
	if !ZoneCertModeACME.Valid() || !ZoneCertModeManual.Valid() || ZoneCertMode("bad").Valid() {
		t.Error("ZoneCertMode.Valid mismatch")
	}
	if !ZoneCertStatusCAABlocked.Valid() || ZoneCertStatus("bad").Valid() {
		t.Error("ZoneCertStatus.Valid mismatch")
	}
	if !(ZoneCertHashes{}).IsZero() || (ZoneCertHashes{BundleSHA256: "x"}).IsZero() {
		t.Error("ZoneCertHashes.IsZero mismatch")
	}
	defCert := ZoneCertificateData{}
	if !defCert.EffectiveIncludeApex() || !defCert.EffectiveIncludeWildcard() || defCert.EffectiveRotateOnRenew() {
		t.Error("ZoneCertificateData default effective flags mismatch")
	}
	recCert := ZoneCertificateData{Scope: ZoneCertScopeRecord}
	if recCert.EffectiveIncludeApex() || recCert.EffectiveIncludeWildcard() {
		t.Error("record-scoped cert should default apex/wildcard to false")
	}
	f, tr := false, true
	customCert := ZoneCertificateData{IncludeApex: &f, IncludeWildcard: &f, RotateOnRenew: &tr}
	if customCert.EffectiveIncludeApex() || customCert.EffectiveIncludeWildcard() || !customCert.EffectiveRotateOnRenew() {
		t.Error("explicit bool pointers on ZoneCertificateData mismatch")
	}

	// Nil receiver Clear() safety.
	(*ManagedKeyVersionPrivate)(nil).Clear()
	(*ZoneCertAccountPrivate)(nil).Clear()

	// Validation error paths.
	if _, err := EncodeManagedKeyData(ManagedKeyData{KeyBits: -1}); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("EncodeManagedKeyData negative bits err = %v", err)
	}
	if _, err := EncodeManagedKeyVersionData(ManagedKeyVersionData{KeyID: "BAD"}); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("EncodeManagedKeyVersionData bad key_id err = %v", err)
	}
	if _, err := EncodeManagedKeyVersionData(ManagedKeyVersionData{KeyBits: -1}); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("EncodeManagedKeyVersionData negative bits err = %v", err)
	}
	if _, err := EncodeManagedKeyVersionData(ManagedKeyVersionData{Status: "bad"}); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("EncodeManagedKeyVersionData bad status err = %v", err)
	}
	if _, err := MarshalManagedKeyVersionPrivate(ManagedKeyVersionPrivate{}); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("MarshalManagedKeyVersionPrivate empty err = %v", err)
	}
	if _, err := UnmarshalManagedKeyVersionPrivate(nil); !errors.Is(err, ErrData) {
		t.Errorf("UnmarshalManagedKeyVersionPrivate empty err = %v", err)
	}
	if _, err := UnmarshalManagedKeyVersionPrivate(Private("{bad")); !errors.Is(err, ErrData) {
		t.Errorf("UnmarshalManagedKeyVersionPrivate corrupt err = %v", err)
	}
	if _, err := EncodeZoneCertificateData(ZoneCertificateData{CertID: "BAD"}); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("EncodeZoneCertificateData bad cert_id err = %v", err)
	}
	if _, err := EncodeZoneCertificateData(ZoneCertificateData{Scope: "bad"}); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("EncodeZoneCertificateData bad scope err = %v", err)
	}
	if _, err := EncodeZoneCertificateData(ZoneCertificateData{Mode: "bad"}); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("EncodeZoneCertificateData bad mode err = %v", err)
	}
	if _, err := EncodeZoneCertificateData(ZoneCertificateData{Status: "bad"}); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("EncodeZoneCertificateData bad status err = %v", err)
	}
	if _, err := EncodeZoneCertificateData(ZoneCertificateData{KeyID: "BAD"}); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("EncodeZoneCertificateData bad key_id err = %v", err)
	}
	if _, err := EncodeZoneCertificateData(ZoneCertificateData{Profile: "BAD"}); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("EncodeZoneCertificateData bad profile err = %v", err)
	}
	if _, err := EncodeZoneCertificateData(ZoneCertificateData{FailureCount: -1}); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("EncodeZoneCertificateData negative failure_count err = %v", err)
	}
	if _, err := EncodeZoneCertificateVersionData(ZoneCertificateVersionData{CertID: "BAD"}); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("EncodeZoneCertificateVersionData bad cert_id err = %v", err)
	}
	if _, err := EncodeZoneCertificateVersionData(ZoneCertificateVersionData{Mode: "bad"}); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("EncodeZoneCertificateVersionData bad mode err = %v", err)
	}
	if _, err := EncodeZoneCertificateVersionData(ZoneCertificateVersionData{KeyID: "BAD"}); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("EncodeZoneCertificateVersionData bad key_id err = %v", err)
	}
	if _, err := EncodeZoneCertificateVersionData(ZoneCertificateVersionData{Profile: "BAD"}); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("EncodeZoneCertificateVersionData bad profile err = %v", err)
	}
	if _, err := EncodeZoneCertAccountData(ZoneCertAccountData{Profile: "BAD"}); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("EncodeZoneCertAccountData bad profile err = %v", err)
	}
	if _, err := MarshalZoneCertAccountPrivate(ZoneCertAccountPrivate{}); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("MarshalZoneCertAccountPrivate empty err = %v", err)
	}
	if _, err := UnmarshalZoneCertAccountPrivate(nil); !errors.Is(err, ErrData) {
		t.Errorf("UnmarshalZoneCertAccountPrivate empty err = %v", err)
	}
	if _, err := UnmarshalZoneCertAccountPrivate(Private("{bad")); !errors.Is(err, ErrData) {
		t.Errorf("UnmarshalZoneCertAccountPrivate corrupt err = %v", err)
	}
	if _, err := marshalPrivateJSON(make(chan int)); err == nil {
		t.Error("marshalPrivateJSON(chan) expected error")
	}

	// Parse empty and corrupt JSON.
	if _, err := ParseManagedKeyData(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseManagedKeyData([]byte("{bad")); !errors.Is(err, ErrData) {
		t.Fatalf("ParseManagedKeyData corrupt = %v", err)
	}
	if _, err := ParseManagedKeyVersionData(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseManagedKeyVersionData([]byte("{bad")); !errors.Is(err, ErrData) {
		t.Fatalf("ParseManagedKeyVersionData corrupt = %v", err)
	}
	if _, err := ParseZoneCertificateData(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseZoneCertificateData([]byte("{bad")); !errors.Is(err, ErrData) {
		t.Fatalf("ParseZoneCertificateData corrupt = %v", err)
	}
	if _, err := ParseZoneCertificateVersionData(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseZoneCertificateVersionData([]byte("{bad")); !errors.Is(err, ErrData) {
		t.Fatalf("ParseZoneCertificateVersionData corrupt = %v", err)
	}
	if _, err := ParseZoneCertAccountData(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseZoneCertAccountData([]byte("{bad")); !errors.Is(err, ErrData) {
		t.Fatalf("ParseZoneCertAccountData corrupt = %v", err)
	}

	// List/Count invalid arguments and EditItem error cases.
	if _, err := s.ListManagedKeyVersions(ctx, dns.Name{}, "BAD"); !errors.Is(err, ErrText) {
		t.Errorf("ListManagedKeyVersions bad key = %v", err)
	}
	if _, err := s.ListZoneCertificateVersions(ctx, dns.Name{}, "default"); !errors.Is(err, ErrKeyFields) {
		t.Errorf("ListZoneCertificateVersions root zone = %v", err)
	}
	if _, err := s.ListZoneCertificateVersions(ctx, name("a.example."), "BAD"); !errors.Is(err, ErrText) {
		t.Errorf("ListZoneCertificateVersions bad cert_id = %v", err)
	}
	if _, err := s.CountZoneCertificates(ctx, dns.Name{}, false); !errors.Is(err, ErrKeyFields) {
		t.Errorf("CountZoneCertificates root zone = %v", err)
	}
	if _, err := ManagedKeyEditItem(dns.Name{}, "BAD", ManagedKeyData{}, Version{}); !errors.Is(err, ErrText) {
		t.Errorf("ManagedKeyEditItem bad key = %v", err)
	}
	if _, err := ManagedKeyVersionEditItem(dns.Name{}, "default", 0, ManagedKeyVersionData{}, nil, Version{}); !errors.Is(err, ErrText) {
		t.Errorf("ManagedKeyVersionEditItem version 0 = %v", err)
	}
	if _, err := ZoneCertificateEditItem(dns.Name{}, "default", ZoneCertificateData{}, Version{}); !errors.Is(err, ErrKeyFields) {
		t.Errorf("ZoneCertificateEditItem root zone = %v", err)
	}
	if _, err := ZoneCertificateVersionEditItem(name("a.example."), "default", 0, ZoneCertificateVersionData{}, Version{}); !errors.Is(err, ErrText) {
		t.Errorf("ZoneCertificateVersionEditItem version 0 = %v", err)
	}
	if _, err := ZoneCertAccountEditItem("BAD", ZoneCertAccountData{}, nil, Version{}); !errors.Is(err, ErrText) {
		t.Errorf("ZoneCertAccountEditItem bad profile = %v", err)
	}
	if _, err := s.GetZoneCertAccount(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetZoneCertAccount missing = %v", err)
	}
	if _, err := s.GetZoneCertAccountPrivate(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetZoneCertAccountPrivate missing = %v", err)
	}
	if _, err := s.GetManagedKeyVersionPrivate(ctx, dns.Name{}, "missing", 1); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetManagedKeyVersionPrivate missing = %v", err)
	}
	if _, err := s.GetZoneCertificateVersion(ctx, name("a.example."), "default", 1); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetZoneCertificateVersion missing = %v", err)
	}
}

func TestRRsetMetaAutoCertificateCommitAndRestore(t *testing.T) {
	ctx := t.Context()
	s := openTestStore(t)
	z := name("certs.example.")
	mustCommitZone(t, s, "certs.example.")

	mailName := name("mail.certs.example.")
	a1 := makeRRset(t, "mail.certs.example.", dns.TypeA, 300, "192.0.2.10")
	a2 := makeRRset(t, "mail.certs.example.", dns.TypeA, 300, "192.0.2.20")

	// Reject invalid certificate_key_id and certificate_profile in RRsetMetaPatch.
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{{
		EditItem: EditItem{Key: RRsetKey(z, mailName, dns.TypeA), Value: Value{RRset: &a1}},
		Meta:     &RRsetMetaPatch{SetCertificateKeyID: true, CertificateKeyID: "BAD_KEY"},
	}}, nil, nil); err == nil {
		t.Fatal("expected invalid certificate_key_id error")
	}
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{{
		EditItem: EditItem{Key: RRsetKey(z, mailName, dns.TypeA), Value: Value{RRset: &a1}},
		Meta:     &RRsetMetaPatch{SetCertificateProfile: true, CertificateProfile: "BAD_PROFILE"},
	}}, nil, nil); err == nil {
		t.Fatal("expected invalid certificate_profile error")
	}

	// Reject invalid certificate_extra_sans in RRsetMetaPatch.
	tooManySANs := make([]string, maxCertificateExtraSANs+1)
	for i := range tooManySANs {
		tooManySANs[i] = "s.certs.example"
	}
	badExtraSANs := [][]string{
		{""},
		{"a\nb.certs.example"},
		{"a\x00b.certs.example"},
		{"a b.certs.example"},
		{"\xff.certs.example"},
		{strings.Repeat("a", maxCertificateExtraSANLen+1)},
		tooManySANs,
	}
	for _, bad := range badExtraSANs {
		if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{{
			EditItem: EditItem{Key: RRsetKey(z, mailName, dns.TypeA), Value: Value{RRset: &a1}},
			Meta:     &RRsetMetaPatch{SetCertificateExtraSANs: true, CertificateExtraSANs: bad},
		}}, nil, nil); err == nil {
			t.Fatalf("expected invalid certificate_extra_sans error for %q (len=%d)", bad[0], len(bad))
		}
	}

	// Commit with auto_certificate metadata.
	res1, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{{
		EditItem: EditItem{Key: RRsetKey(z, mailName, dns.TypeA), Value: Value{RRset: &a1}},
		Meta: &RRsetMetaPatch{
			SetAutoCertificate:      true,
			AutoCertificate:         true,
			SetCertificateKeyID:     true,
			CertificateKeyID:        "mail-key",
			SetCertificateProfile:   true,
			CertificateProfile:      "letsencrypt",
			SetCertificateExtraSANs: true,
			CertificateExtraSANs:    []string{"smtp.certs.example", "imap.certs.example"},
		},
	}}, nil, nil)
	if err != nil {
		t.Fatalf("CommitRRsets with auto_certificate: %v", err)
	}

	it1, err := s.Item(ctx, RRsetKey(z, mailName, dns.TypeA))
	if err != nil || it1.Value.Meta == nil {
		t.Fatalf("read back mail RRset: %+v, err=%v", it1, err)
	}
	if !it1.Value.Meta.AutoCertificate || it1.Value.Meta.CertificateKeyID != "mail-key" ||
		it1.Value.Meta.CertificateProfile != "letsencrypt" ||
		!slices.Equal(it1.Value.Meta.CertificateExtraSANs, []string{"smtp.certs.example", "imap.certs.example"}) {
		t.Fatalf("unexpected meta after commit 1: %+v", *it1.Value.Meta)
	}

	// Update record value without Meta patch -> preserves auto_certificate fields; then clear them.
	res2, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{{
		EditItem: EditItem{Key: RRsetKey(z, mailName, dns.TypeA), Base: res1.Version, Value: Value{RRset: &a2}},
	}}, nil, nil)
	if err != nil {
		t.Fatalf("CommitRRsets preserve meta: %v", err)
	}
	it2, err := s.Item(ctx, RRsetKey(z, mailName, dns.TypeA))
	if err != nil || !EqualRRsetMeta(it1.Value.Meta, it2.Value.Meta) {
		t.Fatalf("meta not preserved across value edit: want %+v, got %+v", it1.Value.Meta, it2.Value.Meta)
	}

	// Clear auto_certificate fields.
	res3, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{{
		EditItem: EditItem{Key: RRsetKey(z, mailName, dns.TypeA), Base: res2.Version, Value: Value{RRset: &a2}},
		Meta: &RRsetMetaPatch{
			SetAutoCertificate:      true,
			AutoCertificate:         false,
			SetCertificateKeyID:     true,
			CertificateKeyID:        "",
			SetCertificateProfile:   true,
			CertificateProfile:      "",
			SetCertificateExtraSANs: true,
			CertificateExtraSANs:    nil,
		},
	}}, nil, nil)
	if err != nil {
		t.Fatalf("CommitRRsets clear meta: %v", err)
	}
	it3, err := s.Item(ctx, RRsetKey(z, mailName, dns.TypeA))
	if err != nil || it3.Value.Meta != nil {
		t.Fatalf("expected nil meta after clear, got %+v, err=%v", it3.Value.Meta, err)
	}

	// Restore batch res3 (before clearing) -> restores all 4 auto_certificate fields!
	zi, _ := s.ZoneInfo(ZoneKey(z))
	if _, err := s.Restore(ctx, Restore{
		Author: "admin", Source: SourceAPI,
		Zone:   ZoneKey(z),
		Scope:  RestoreBatch,
		Batch:  res3.Version,
		Newest: zi.Newest,
	}); err != nil {
		t.Fatalf("Restore batch res3: %v", err)
	}
	itRestored, err := s.Item(ctx, RRsetKey(z, mailName, dns.TypeA))
	if err != nil || !EqualRRsetMeta(it1.Value.Meta, itRestored.Value.Meta) {
		t.Fatalf("Restore did not restore auto_certificate meta: want %+v, got %+v (err=%v)", it1.Value.Meta, itRestored.Value.Meta, err)
	}

	// Forward-compatible mergeRRsetMetaJSON preserves unknown fields while updating F23 fields.
	merged, err := mergeRRsetMetaJSON(`{"future_field":123,"auto_certificate":true}`, RRsetMeta{
		AutoCertificate:      true,
		CertificateKeyID:     "k1",
		CertificateProfile:   "stepca",
		CertificateExtraSANs: []string{"alt.certs.example"},
	})
	if err != nil {
		t.Fatalf("mergeRRsetMetaJSON: %v", err)
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(merged, &rawMap); err != nil {
		t.Fatal(err)
	}
	if string(rawMap["future_field"]) != "123" || string(rawMap["certificate_key_id"]) != `"k1"` {
		t.Fatalf("mergeRRsetMetaJSON lost unknown or F23 fields: %s", merged)
	}
	cleared, err := mergeRRsetMetaJSON(string(merged), RRsetMeta{})
	if err != nil || string(cleared) != `{"future_field":123}` {
		t.Fatalf("mergeRRsetMetaJSON clear = (%s, %v), want {\"future_field\":123}", cleared, err)
	}
}

func TestZoneCertsVoidOnRecreatePostPurgeCreateAndSnapshotFloor(t *testing.T) {
	ctx := t.Context()
	zName := "voidcert.example."
	z := name(zName)
	zOther := name("othercert.example.")
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)

	seedF23ZoneAndGlobal := func(t *testing.T, srv *server, zone dns.Name, suffix string) {
		t.Helper()
		mk, err := ManagedKeyEditItem(zone, "default", ManagedKeyData{
			Algorithm: "ecdsa-p384", CurrentVersion: 1, Description: "v1-" + suffix, CreatedAt: &now,
		}, Version{})
		if err != nil {
			t.Fatal(err)
		}
		mkv, err := ManagedKeyVersionEditItem(zone, "default", 1, ManagedKeyVersionData{
			Algorithm: "ecdsa-p384", Status: ManagedKeyStatusActive, PublicKeyPEM: "PUB-" + suffix,
		}, &ManagedKeyVersionPrivate{PKCS8DER: []byte("ZONE-PRIV-" + suffix)}, Version{})
		if err != nil {
			t.Fatal(err)
		}
		zc, err := ZoneCertificateEditItem(zone, DefaultZoneCertID, ZoneCertificateData{
			Scope: ZoneCertScopeZone, Mode: ZoneCertModeACME, Enabled: true,
			KeyID: "default", KeyVersion: 1, Status: ZoneCertStatusActive, CurrentVersion: 1,
		}, Version{})
		if err != nil {
			t.Fatal(err)
		}
		zcv, err := ZoneCertificateVersionEditItem(zone, DefaultZoneCertID, 1, ZoneCertificateVersionData{
			Mode: ZoneCertModeACME, KeyID: "default", KeyVersion: 1, CertPEM: "CERT-" + suffix,
		}, Version{})
		if err != nil {
			t.Fatal(err)
		}
		b1 := srv.after(time.Second).commit(t, mk, mkv, zc, zcv)

		// Update each of the 4 items once so reserve also holds pre-floor entries for this zone!
		mk2, err := ManagedKeyEditItem(zone, "default", ManagedKeyData{
			Algorithm: "ecdsa-p384", CurrentVersion: 1, Description: "v2-" + suffix, CreatedAt: &now,
		}, b1.Version)
		if err != nil {
			t.Fatal(err)
		}
		mkv2, err := ManagedKeyVersionEditItem(zone, "default", 1, ManagedKeyVersionData{
			Algorithm: "ecdsa-p384", Status: ManagedKeyStatusActive, PublicKeyPEM: "PUB2-" + suffix,
		}, &ManagedKeyVersionPrivate{PKCS8DER: []byte("ZONE-PRIV2-" + suffix)}, b1.Version)
		if err != nil {
			t.Fatal(err)
		}
		zc2, err := ZoneCertificateEditItem(zone, DefaultZoneCertID, ZoneCertificateData{
			Scope: ZoneCertScopeZone, Mode: ZoneCertModeACME, Enabled: true,
			KeyID: "default", KeyVersion: 1, Status: ZoneCertStatusActive, CurrentVersion: 1,
			Issuer: "CA2-" + suffix,
		}, b1.Version)
		if err != nil {
			t.Fatal(err)
		}
		zcv2, err := ZoneCertificateVersionEditItem(zone, DefaultZoneCertID, 1, ZoneCertificateVersionData{
			Mode: ZoneCertModeACME, KeyID: "default", KeyVersion: 1, CertPEM: "CERT2-" + suffix,
		}, b1.Version)
		if err != nil {
			t.Fatal(err)
		}
		srv.after(time.Second).commit(t, mk2, mkv2, zc2, zcv2)
	}

	assertZoneF23Gone := func(t *testing.T, s *Store, zone dns.Name, label string) {
		t.Helper()
		if _, err := s.GetManagedKey(ctx, zone, "default"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s: GetManagedKey err = %v, want ErrNotFound", label, err)
		}
		if _, err := s.GetManagedKeyVersion(ctx, zone, "default", 1); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s: GetManagedKeyVersion err = %v, want ErrNotFound", label, err)
		}
		if _, err := s.GetManagedKeyVersionPrivate(ctx, zone, "default", 1); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s: GetManagedKeyVersionPrivate err = %v, want ErrNotFound", label, err)
		}
		if _, err := s.GetZoneCertificate(ctx, zone, DefaultZoneCertID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s: GetZoneCertificate err = %v, want ErrNotFound", label, err)
		}
		if _, err := s.GetZoneCertificateVersion(ctx, zone, DefaultZoneCertID, 1); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s: GetZoneCertificateVersion err = %v, want ErrNotFound", label, err)
		}
		var itemRows, reserveRows int
		if err := s.view(ctx, func(tx *txn) error {
			if _, err := tx.get(
				`SELECT count(*) FROM item WHERE kind IN ('managed-key', 'managed-key-version', 'zone-cert', 'zone-cert-version') AND zone = ?`,
				[]any{nameKey(zone)}, &itemRows,
			); err != nil {
				return err
			}
			_, err := tx.get(
				`SELECT count(*) FROM reserve WHERE kind IN ('managed-key', 'managed-key-version', 'zone-cert', 'zone-cert-version') AND zone = ?`,
				[]any{nameKey(zone)}, &reserveRows,
			)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if itemRows != 0 || reserveRows != 0 {
			t.Fatalf("%s: residual rows for %s: item=%d reserve=%d, want 0/0", label, zone, itemRows, reserveRows)
		}
	}

	assertGlobalIntact := func(t *testing.T, s *Store, label string) {
		t.Helper()
		if _, err := s.GetManagedKey(ctx, dns.Name{}, "global-keep"); err != nil {
			t.Fatalf("%s: global managed key missing: %v", label, err)
		}
		p, err := s.GetManagedKeyVersionPrivate(ctx, dns.Name{}, "global-keep", 1)
		if err != nil || string(p.PKCS8DER) != "GLOBAL-KEEP-SECRET" {
			t.Fatalf("%s: global managed key private = (%+v, %v)", label, p, err)
		}
		p.Clear()
	}

	// Case 1: Delete zone + OpRecreate (both local and remote voided single-batch OpRecreate),
	// plus preservation of global managed key (Zone == "") and other zone's items.
	s1 := newServer(t)
	s2 := newServer(t)
	bInitZones := s1.commit(t, append(newZone(zName), newZone("othercert.example.")...)...)
	mkGlobal, _ := ManagedKeyEditItem(dns.Name{}, "global-keep", ManagedKeyData{Algorithm: "ml-dsa-65", CurrentVersion: 1}, Version{})
	mkvGlobal, _ := ManagedKeyVersionEditItem(dns.Name{}, "global-keep", 1, ManagedKeyVersionData{
		Algorithm: "ml-dsa-65", Status: ManagedKeyStatusActive,
	}, &ManagedKeyVersionPrivate{PKCS8DER: []byte("GLOBAL-KEEP-SECRET")}, Version{})
	bGlobal := s1.after(time.Second).commit(t, mkGlobal, mkvGlobal)
	seedF23ZoneAndGlobal(t, s1, z, "gen1")
	seedF23ZoneAndGlobal(t, s1, zOther, "other")

	// Replicate initial state to s2 via full snapshot so s2 has both item and reserve rows for z.
	var initSnap []SnapshotChunk
	if err := s1.ExportSnapshot(ctx, func(ch SnapshotChunk) error {
		initSnap = append(initSnap, ch)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s2.ImportSnapshot(ctx, initSnap); err != nil {
		t.Fatal(err)
	}
	_ = bInitZones
	_ = bGlobal

	// Delete z on s1, then immediately recreate z on s1 (produces OpRecreate).
	zi1, _ := s1.ZoneInfo(ZoneKey(z))
	bDel := s1.after(time.Second).commit(t, EditItem{Key: ZoneKey(z), Base: zi1.Version})
	assertZoneF23Gone(t, s1.Store, z, "s1 after OpDelete")
	assertGlobalIntact(t, s1.Store, "s1 after OpDelete")

	bRec := s1.after(time.Second).commit(t, newZone(zName)...)
	if len(bRec.Changes) == 0 || bRec.Changes[0].Op != OpRecreate {
		t.Fatalf("expected OpRecreate on recreating deleted zone, got %+v", bRec.Changes)
	}
	assertZoneF23Gone(t, s1.Store, z, "s1 after OpRecreate")
	assertGlobalIntact(t, s1.Store, "s1 after OpRecreate")
	if _, err := s1.GetZoneCertificate(ctx, zOther, DefaultZoneCertID); err != nil {
		t.Fatalf("other zone cert unexpectedly affected on s1: %v", err)
	}

	// Apply ONLY bRec (OpRecreate) directly on s2 without bDel so applier.void fires directly on live pre-floor rows!
	_ = bDel
	if _, err := s2.Apply(ctx, bRec); err != nil {
		t.Fatalf("s2 apply OpRecreate directly: %v", err)
	}
	assertZoneF23Gone(t, s2.Store, z, "s2 after direct OpRecreate void")
	assertGlobalIntact(t, s2.Store, "s2 after direct OpRecreate void")
	if _, err := s2.GetZoneCertificate(ctx, zOther, DefaultZoneCertID); err != nil {
		t.Fatalf("other zone cert unexpectedly affected on s2: %v", err)
	}

	// Case 2: Delete zone + Purge tombstone + OpCreate of same zone -> old F23 items must NEVER resurrect!
	s3 := newServer(t)
	s3.commit(t, newZone(zName)...)
	s3.after(time.Second).commit(t, mkGlobal, mkvGlobal)
	seedF23ZoneAndGlobal(t, s3, z, "postpurge")

	zi3, _ := s3.ZoneInfo(ZoneKey(z))
	s3.after(time.Second).commit(t, EditItem{Key: ZoneKey(z), Base: zi3.Version})
	assertZoneF23Gone(t, s3.Store, z, "s3 after OpDelete")

	s3.clock = s3.clock.Add(DefaultRetentionSyncMin + 24*time.Hour)
	rep, err := s3.Purge(ctx, RetentionOptions{})
	if err != nil {
		t.Fatalf("s3 Purge tombstone: %v", err)
	}
	if rep.Tombstones == 0 {
		t.Fatalf("expected zone tombstone to be purged, got report %+v", rep)
	}
	var zoneRows int
	if err := s3.view(ctx, func(tx *txn) error {
		_, err := tx.get("SELECT count(*) FROM item WHERE kind = 'zone' AND zone = ?", []any{nameKey(z)}, &zoneRows)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if zoneRows != 0 {
		t.Fatalf("expected zone tombstone removed before OpCreate, found %d rows", zoneRows)
	}

	bCreateAgain := s3.after(time.Second).commit(t, newZone(zName)...)
	if len(bCreateAgain.Changes) == 0 || bCreateAgain.Changes[0].Op != OpCreate {
		t.Fatalf("expected OpCreate after tombstone purge, got %+v", bCreateAgain.Changes)
	}
	assertZoneF23Gone(t, s3.Store, z, "s3 after post-purge OpCreate")
	assertGlobalIntact(t, s3.Store, "s3 after post-purge OpCreate")

	// Case 3: voidLocalUnderFloor during ImportSnapshot!
	// Node src and dst start with identical live zone + all 4 F23 items (in both item and reserve) + global key.
	// src deletes z (floor F1), then exports snapshot -> dst imports snapshot -> voidLocalUnderFloor deletes dst's pre-floor F23 items!
	// Also test src recreating z (floor F2) -> dst2 (which still has pre-floor z + F23 items) imports snapshot -> zero pre-floor F23 rows!
	src := newServer(t)
	dstDel := newServer(t)
	dstRec := newServer(t)

	src.commit(t, newZone(zName)...)
	src.after(time.Second).commit(t, mkGlobal, mkvGlobal)
	seedF23ZoneAndGlobal(t, src, z, "snap")

	var baseSnap []SnapshotChunk
	if err := src.ExportSnapshot(ctx, func(ch SnapshotChunk) error {
		baseSnap = append(baseSnap, ch)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := dstDel.ImportSnapshot(ctx, baseSnap); err != nil {
		t.Fatal(err)
	}
	if err := dstRec.ImportSnapshot(ctx, baseSnap); err != nil {
		t.Fatal(err)
	}
	// Sanity-check dstDel and dstRec both hold the pre-floor F23 items + reserves before the floor snapshot.
	if _, err := dstDel.GetManagedKeyVersionPrivate(ctx, z, "default", 1); err != nil {
		t.Fatalf("dstDel missing seeded key private before floor snapshot: %v", err)
	}

	// 3a: src deletes z and exports snapshot -> dstDel imports it (voidLocalUnderFloor on deleted owner).
	ziSrc, _ := src.ZoneInfo(ZoneKey(z))
	src.after(time.Second).commit(t, EditItem{Key: ZoneKey(z), Base: ziSrc.Version})
	var delSnap []SnapshotChunk
	if err := src.ExportSnapshot(ctx, func(ch SnapshotChunk) error {
		delSnap = append(delSnap, ch)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := dstDel.ImportSnapshot(ctx, delSnap); err != nil {
		t.Fatalf("dstDel ImportSnapshot(deleted zone): %v", err)
	}
	assertZoneF23Gone(t, dstDel.Store, z, "dstDel after voidLocalUnderFloor (deleted zone)")
	assertGlobalIntact(t, dstDel.Store, "dstDel after voidLocalUnderFloor (deleted zone)")

	// 3b: src recreates z at a newer floor and exports snapshot -> dstRec imports it (voidLocalUnderFloor on recreated owner).
	src.after(time.Second).commit(t, newZone(zName)...)
	var recSnap []SnapshotChunk
	if err := src.ExportSnapshot(ctx, func(ch SnapshotChunk) error {
		recSnap = append(recSnap, ch)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := dstRec.ImportSnapshot(ctx, recSnap); err != nil {
		t.Fatalf("dstRec ImportSnapshot(recreated zone): %v", err)
	}
	assertZoneF23Gone(t, dstRec.Store, z, "dstRec after voidLocalUnderFloor (recreated zone)")
	assertGlobalIntact(t, dstRec.Store, "dstRec after voidLocalUnderFloor (recreated zone)")
}
