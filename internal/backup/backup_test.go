package backup

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestVerifyResultCountsF23ManagedKeysZoneCertsAndAccounts(t *testing.T) {
	ctx := context.Background()
	st, _, _ := newPopulatedStore(t)
	key := testKey(t, 0x55)
	now := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)

	// 1. Baseline backup without F23 items: zero counters and omitempty in JSON.
	baseData, _, err := CreateBytes(ctx, st, "ns1", key, now)
	if err != nil {
		t.Fatalf("CreateBytes baseline: %v", err)
	}
	baseInfo, err := VerifyBytes(baseData, key)
	if err != nil {
		t.Fatalf("VerifyBytes baseline: %v", err)
	}
	if baseInfo.ManagedKeys != 0 || baseInfo.ZoneCertificates != 0 || baseInfo.ZoneCertAccounts != 0 {
		t.Fatalf("baseline F23 counters = (%d, %d, %d), want (0, 0, 0)",
			baseInfo.ManagedKeys, baseInfo.ZoneCertificates, baseInfo.ZoneCertAccounts)
	}
	baseJSON, err := json.Marshal(baseInfo)
	if err != nil {
		t.Fatalf("marshal baseline VerifyResult: %v", err)
	}
	for _, field := range []string{"managed_keys", "zone_certificates", "zone_cert_accounts"} {
		if strings.Contains(string(baseJSON), field) {
			t.Fatalf("baseline VerifyResult JSON unexpectedly contains %q: %s", field, baseJSON)
		}
	}

	// 2. Commit 2 ManagedKeys (1 zone + 1 global), 2 ZoneCertificates (zone + record), and 1 ZoneCertAccount.
	z := mustName(t, "example.test.")
	zoneKeySecret := []byte("BACKUP-F23-ZONE-KEY-SECRET")
	globalKeySecret := []byte("BACKUP-F23-GLOBAL-KEY-SECRET")
	acmeSecret := []byte("BACKUP-F23-ACME-ACCOUNT-SECRET")

	mkZone, err := store.ManagedKeyEditItem(z, store.DefaultManagedKeyID, store.ManagedKeyData{
		Algorithm: "ecdsa-p384", CurrentVersion: 1, CreatedAt: &now,
	}, store.Version{})
	if err != nil {
		t.Fatal(err)
	}
	mkvZone, err := store.ManagedKeyVersionEditItem(z, store.DefaultManagedKeyID, 1, store.ManagedKeyVersionData{
		Algorithm: "ecdsa-p384", Status: store.ManagedKeyStatusActive, PublicKeyPEM: "PUB-ZONE",
	}, &store.ManagedKeyVersionPrivate{PKCS8DER: slices.Clone(zoneKeySecret)}, store.Version{})
	if err != nil {
		t.Fatal(err)
	}
	mkGlobal, err := store.ManagedKeyEditItem(dns.Name{}, "corp-pqc", store.ManagedKeyData{
		Algorithm: "ml-dsa-65", CurrentVersion: 1, CreatedAt: &now,
	}, store.Version{})
	if err != nil {
		t.Fatal(err)
	}
	mkvGlobal, err := store.ManagedKeyVersionEditItem(dns.Name{}, "corp-pqc", 1, store.ManagedKeyVersionData{
		Algorithm: "ml-dsa-65", Status: store.ManagedKeyStatusActive, PublicKeyPEM: "PUB-PQC",
	}, &store.ManagedKeyVersionPrivate{PKCS8DER: slices.Clone(globalKeySecret), PQCFormat: "seed"}, store.Version{})
	if err != nil {
		t.Fatal(err)
	}
	zcDefault, err := store.ZoneCertificateEditItem(z, store.DefaultZoneCertID, store.ZoneCertificateData{
		Scope: store.ZoneCertScopeZone, Mode: store.ZoneCertModeACME, Enabled: true, DNS01Enabled: true,
		Profile: "letsencrypt", KeyID: store.DefaultManagedKeyID, KeyVersion: 1,
		Status: store.ZoneCertStatusActive, CurrentVersion: 1,
	}, store.Version{})
	if err != nil {
		t.Fatal(err)
	}
	zcvDefault, err := store.ZoneCertificateVersionEditItem(z, store.DefaultZoneCertID, 1, store.ZoneCertificateVersionData{
		Mode: store.ZoneCertModeACME, Profile: "letsencrypt", KeyID: store.DefaultManagedKeyID, KeyVersion: 1,
		CertPEM: "CERT-DEFAULT-1", FullchainPEM: "FULLCHAIN-DEFAULT-1",
	}, store.Version{})
	if err != nil {
		t.Fatal(err)
	}
	zcRecord, err := store.ZoneCertificateEditItem(z, "www.example.test", store.ZoneCertificateData{
		Scope: store.ZoneCertScopeRecord, RecordName: "www.example.test.", Mode: store.ZoneCertModeManual,
		Enabled: true, KeyIsGlobal: true, KeyID: "corp-pqc", KeyVersion: 1,
		Status: store.ZoneCertStatusActive, CurrentVersion: 1,
	}, store.Version{})
	if err != nil {
		t.Fatal(err)
	}
	zcvRecord, err := store.ZoneCertificateVersionEditItem(z, "www.example.test", 1, store.ZoneCertificateVersionData{
		Mode: store.ZoneCertModeManual, KeyIsGlobal: true, KeyID: "corp-pqc", KeyVersion: 1,
		CertPEM: "CERT-WWW-1", FullchainPEM: "FULLCHAIN-WWW-1",
	}, store.Version{})
	if err != nil {
		t.Fatal(err)
	}
	acc, err := store.ZoneCertAccountEditItem("letsencrypt", store.ZoneCertAccountData{
		Directory: "https://acme.example/dir", AccountURL: "https://acme.example/acct/1", Algorithm: "ecdsa-p384",
	}, &store.ZoneCertAccountPrivate{PKCS8DER: slices.Clone(acmeSecret)}, store.Version{})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := st.Commit(ctx, store.Edit{
		Author: "alice", Source: store.SourceAPI,
		Items: []store.EditItem{mkZone, mkvZone, mkGlobal, mkvGlobal, zcDefault, zcvDefault, zcRecord, zcvRecord, acc},
	}); err != nil {
		t.Fatalf("commit F23 items: %v", err)
	}

	// 3. Verify backup via VerifyBytes and Verify (file) and check JSON tags.
	data, hdr, err := CreateBytes(ctx, st, "ns1", key, now)
	if err != nil {
		t.Fatalf("CreateBytes F23: %v", err)
	}
	info, err := VerifyBytes(data, key)
	if err != nil {
		t.Fatalf("VerifyBytes F23: %v", err)
	}
	if info.ManagedKeys != 2 || info.ZoneCertificates != 2 || info.ZoneCertAccounts != 1 {
		t.Fatalf("VerifyBytes F23 counters = (keys=%d, certs=%d, accounts=%d), want (2, 2, 1)",
			info.ManagedKeys, info.ZoneCertificates, info.ZoneCertAccounts)
	}

	backupPath := filepath.Join(t.TempDir(), formatBackupFilename(hdr.CreatedAt, "ns1"))
	if err := os.WriteFile(backupPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	fileInfo, err := Verify(backupPath, key)
	if err != nil {
		t.Fatalf("Verify file F23: %v", err)
	}
	if fileInfo.ManagedKeys != 2 || fileInfo.ZoneCertificates != 2 || fileInfo.ZoneCertAccounts != 1 {
		t.Fatalf("Verify file F23 counters = (keys=%d, certs=%d, accounts=%d), want (2, 2, 1)",
			fileInfo.ManagedKeys, fileInfo.ZoneCertificates, fileInfo.ZoneCertAccounts)
	}

	encoded, err := json.Marshal(fileInfo)
	if err != nil {
		t.Fatalf("marshal F23 VerifyResult: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("unmarshal F23 VerifyResult JSON: %v", err)
	}
	if decoded["managed_keys"] != float64(2) ||
		decoded["zone_certificates"] != float64(2) ||
		decoded["zone_cert_accounts"] != float64(1) {
		t.Fatalf("unexpected F23 VerifyResult JSON fields: %s", encoded)
	}

	// 4. RestoreNewGroup preserves F23 public and private items intact.
	targetDir := filepath.Join(t.TempDir(), "restored-f23")
	if _, err := RestoreNewGroup(ctx, backupPath, key, targetDir, false); err != nil {
		t.Fatalf("RestoreNewGroup F23: %v", err)
	}
	restored, err := store.Open(ctx, targetDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = restored.Close() }()

	if p, err := restored.GetManagedKeyVersionPrivate(ctx, z, store.DefaultManagedKeyID, 1); err != nil || !bytes.Equal(p.PKCS8DER, zoneKeySecret) {
		t.Fatalf("restored zone key private mismatch: %+v, err=%v", p, err)
	} else {
		p.Clear()
	}
	if p, err := restored.GetManagedKeyVersionPrivate(ctx, dns.Name{}, "corp-pqc", 1); err != nil || !bytes.Equal(p.PKCS8DER, globalKeySecret) {
		t.Fatalf("restored global key private mismatch: %+v, err=%v", p, err)
	} else {
		p.Clear()
	}
	if p, err := restored.GetZoneCertAccountPrivate(ctx, "letsencrypt"); err != nil || !bytes.Equal(p.PKCS8DER, acmeSecret) {
		t.Fatalf("restored acme account private mismatch: %+v, err=%v", p, err)
	} else {
		p.Clear()
	}
}
