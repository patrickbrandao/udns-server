package backup

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestRestoreNewGroupPreservesDSAndAssignsNewIdentity(t *testing.T) {
	ctx := context.Background()
	src, srcDir, dsBefore := newPopulatedStore(t)
	srcID := src.ServerID()
	srcMasterKey, err := os.ReadFile(filepath.Join(srcDir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}

	key := testKey(t, 0x66)
	backupData, hdr, err := CreateBytes(ctx, src, "ns1", key, time.Date(2026, 12, 17, 3, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("CreateBytes: %v", err)
	}
	backupPath := filepath.Join(t.TempDir(), formatBackupFilename(hdr.CreatedAt, "ns1"))
	if err := os.WriteFile(backupPath, backupData, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Tampered backup and wrong key must fail BEFORE creating targetDataDir!
	untouchedDir := filepath.Join(t.TempDir(), "should-not-exist")
	if _, err := RestoreNewGroup(ctx, backupPath, testKey(t, 0x99), untouchedDir, false); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("wrong key RestoreNewGroup err = %v, want ErrAuthFailed", err)
	}
	if _, err := os.Stat(untouchedDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("target dir was created despite wrong backup key")
	}

	tamperedPath := filepath.Join(t.TempDir(), "tampered.udnsbak")
	tampered := bytes.Clone(backupData)
	tampered[len(tampered)-1] ^= 0x80
	if err := os.WriteFile(tamperedPath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RestoreNewGroup(ctx, tamperedPath, key, untouchedDir, false); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("tampered RestoreNewGroup err = %v, want ErrAuthFailed", err)
	}
	if _, err := os.Stat(untouchedDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("target dir was created despite tampered backup")
	}

	// 2. Restore into a fresh directory using ONLY backupPath + key (no old master.key!).
	targetDir := filepath.Join(t.TempDir(), "restored")
	res, err := RestoreNewGroup(ctx, backupPath, key, targetDir, false)
	if err != nil {
		t.Fatalf("RestoreNewGroup: %v", err)
	}
	if res.NewServerID == 0 || res.NewServerID == srcID {
		t.Fatalf("NewServerID = %s, must be non-zero and differ from %s", res.NewServerID, srcID)
	}

	// New master.key must exist with 0600 and differ from original master.key.
	newMasterKey, err := os.ReadFile(filepath.Join(targetDir, "master.key"))
	if err != nil {
		t.Fatalf("read new master.key: %v", err)
	}
	if bytes.Equal(newMasterKey, srcMasterKey) {
		t.Fatal("restored server reused old master.key instead of generating a new one")
	}

	// Open the restored store and verify EVERY requirement of specs/015.
	restored, err := store.Open(ctx, targetDir)
	if err != nil {
		t.Fatalf("store.Open(restored): %v", err)
	}
	defer func() { _ = restored.Close() }()

	if restored.ServerID() != res.NewServerID || restored.ServerID() == srcID {
		t.Fatalf("restored ServerID = %s, want %s (src=%s)", restored.ServerID(), res.NewServerID, srcID)
	}
	if gid, ok := restored.GroupID(); ok || gid != nil {
		t.Fatalf("restored GroupID = (%x, %v), want unset", gid, ok)
	}
	if !restored.FirstCopyDone() {
		t.Fatal("restored FirstCopyDone = false, want true")
	}

	// Verify zones and RRsets.
	z := mustName(t, "example.test.")
	zk := store.ZoneKey(z)
	if _, ok := restored.ZoneInfo(zk); !ok {
		t.Fatal("restored zone missing")
	}
	if _, err := restored.Item(ctx, store.RRsetKey(z, mustName(t, "www.example.test."), dns.TypeA)); err != nil {
		t.Fatalf("restored www A missing: %v", err)
	}

	// Verify DNSSEC key produces the EXACT same DS record and has the private key intact!
	dAfter, err := restored.DNSSEC(zk)
	if err != nil || len(dAfter.Keys) != 1 {
		t.Fatalf("restored DNSSEC = (%+v, %v)", dAfter, err)
	}
	pubAfter, err := dnssec.ParsePublicKey(dAfter.Keys[0].PublicKey)
	if err != nil {
		t.Fatalf("ParsePublicKey after restore: %v", err)
	}
	dsAfter := pubAfter.DS(z)
	if !bytes.Equal(dsAfter, dsBefore) {
		t.Fatalf("DS mismatch after restore: got %x, want %x", dsAfter, dsBefore)
	}
	privAfter, err := restored.Private(ctx, dAfter.Keys[0].Item(zk))
	if err != nil || len(privAfter.Reveal()) == 0 {
		t.Fatalf("DNSSEC private key missing after restore: %v", err)
	}
	if _, err := dnssec.ParsePrivateKey(privAfter.Reveal()); err != nil {
		t.Fatalf("ParsePrivateKey after restore: %v", err)
	}

	// Verify account, permission, token, and TSIG secrets were re-encrypted under the new master.key.
	if p, err := restored.Private(ctx, store.Key{Kind: store.KindAccount, Account: "alice"}); err != nil || string(p.Reveal()) != "super-secret-password-hash-alice" {
		t.Fatalf("restored account private = (%q, %v)", string(p.Reveal()), err)
	}
	if p, err := restored.Private(ctx, store.Key{Kind: store.KindToken, Account: "alice", ID: "tok1"}); err != nil || string(p.Reveal()) != "super-secret-api-token-value" {
		t.Fatalf("restored token private = (%q, %v)", string(p.Reveal()), err)
	}
	if p, err := restored.Private(ctx, store.Key{Kind: store.KindTSIGKey, Zone: z, Account: "alice", ID: "tsig1"}); err != nil || string(p.Reveal()) != "super-secret-tsig-key-material" {
		t.Fatalf("restored TSIG private = (%q, %v)", string(p.Reveal()), err)
	}

	// Verify NO old servers, access_log, audit_log, or local switches carried over.
	if srvs, err := restored.Items(ctx, store.Query{Kind: store.KindServer}); err != nil || len(srvs) != 0 {
		t.Fatalf("KindServer = (%d, %v), want 0", len(srvs), err)
	}
	if acc, err := restored.ListAccess(ctx, store.AccessFilter{}); err != nil || len(acc.Items) != 0 {
		t.Fatalf("access_log = (%d, %v), want 0", len(acc.Items), err)
	}
	if aud, err := restored.ListAudit(ctx, store.AuditFilter{}); err != nil || len(aud.Items) != 0 {
		t.Fatalf("audit_log = (%d, %v), want 0", len(aud.Items), err)
	}
	if sw, err := restored.GetSwitch(ctx, store.SwitchQueryLog); err != nil || sw.Enabled {
		t.Fatalf("query_log switch = (%+v, %v), want disabled", sw, err)
	}

	// 3. Refuses overwriting existing data without force, AND refuses while store is open (locked)!
	if _, err := RestoreNewGroup(ctx, backupPath, key, targetDir, false); !errors.Is(err, ErrTargetNotEmpty) {
		t.Fatalf("existing dir without force err = %v, want ErrTargetNotEmpty", err)
	}
	if _, err := RestoreNewGroup(ctx, backupPath, key, targetDir, true); !errors.Is(err, store.ErrInUse) {
		t.Fatalf("locked dir with force err = %v, want store.ErrInUse", err)
	}

	// Close restored store, then force-overwrite succeeds and preserves <targetDir>/backups/.
	_ = restored.Close()
	keepBackupPath, err := WriteLocal(targetDir, "udns-backup-20261217T030000.000Z-ns1.udnsbak", backupData)
	if err != nil {
		t.Fatal(err)
	}
	res2, err := RestoreNewGroup(ctx, keepBackupPath, key, targetDir, true)
	if err != nil {
		t.Fatalf("RestoreNewGroup(force=true) from inside targetDir/backups: %v", err)
	}
	if res2.NewServerID == 0 || res2.NewServerID == srcID {
		t.Fatalf("force restore NewServerID = %s", res2.NewServerID)
	}
	if _, err := os.Stat(keepBackupPath); err != nil {
		t.Fatalf("backups/ file inside targetDir was deleted by force restore: %v", err)
	}
}

func TestRestoreNewGroupOlderAndFutureSchema(t *testing.T) {
	ctx := context.Background()
	src, _, _ := newPopulatedStore(t)
	key := testKey(t, 0x77)
	now := time.Date(2026, 12, 17, 3, 0, 0, 0, time.UTC)

	var chunks []store.SnapshotChunk
	if err := src.ExportSnapshot(ctx, func(c store.SnapshotChunk) error {
		chunks = append(chunks, c)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Future schema must fail BEFORE touching targetDir.
	futureBlob, _, err := sealBackup(chunks, FormatVersion, currentSchemaVersion()+1, "ns1", key, now)
	if err != nil {
		t.Fatal(err)
	}
	futurePath := filepath.Join(t.TempDir(), "future.udnsbak")
	if err := os.WriteFile(futurePath, futureBlob, 0o600); err != nil {
		t.Fatal(err)
	}
	untouched := filepath.Join(t.TempDir(), "untouched")
	if _, err := RestoreNewGroup(ctx, futurePath, key, untouched, false); !errors.Is(err, ErrNewerSchema) {
		t.Fatalf("future schema restore err = %v, want ErrNewerSchema", err)
	}
	if _, err := os.Stat(untouched); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("future schema restore created target dir")
	}

	// Older schema (version 1) must be accepted and migrated into current schema cleanly!
	olderBlob, _, err := sealBackup(chunks, FormatVersion, 1, "ns1", key, now)
	if err != nil {
		t.Fatal(err)
	}
	olderPath := filepath.Join(t.TempDir(), "older.udnsbak")
	if err := os.WriteFile(olderPath, olderBlob, 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "migrated")
	if _, err := RestoreNewGroup(ctx, olderPath, key, target, false); err != nil {
		t.Fatalf("older schema RestoreNewGroup: %v", err)
	}
	st, err := store.Open(ctx, target)
	if err != nil {
		t.Fatalf("open migrated store: %v", err)
	}
	defer func() { _ = st.Close() }()
	if _, ok := st.ZoneInfo(store.ZoneKey(mustName(t, "example.test."))); !ok {
		t.Fatal("migrated zone missing")
	}
}

func TestRestoreZoneDeletedAndExistingDiff(t *testing.T) {
	ctx := context.Background()
	st, _, _ := newPopulatedStore(t)
	key := testKey(t, 0x88)

	backupData, hdr, err := CreateBytes(ctx, st, "ns1", key, time.Date(2026, 12, 17, 3, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	backupPath := filepath.Join(t.TempDir(), formatBackupFilename(hdr.CreatedAt, "ns1"))
	if err := os.WriteFile(backupPath, backupData, 0o600); err != nil {
		t.Fatal(err)
	}

	z := mustName(t, "example.test.")
	zk := store.ZoneKey(z)

	// 1. Delete the zone from liveStore, then restore it with RestoreZone!
	curZ, err := st.Item(ctx, zk)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Commit(ctx, store.Edit{
		Author: "alice",
		Source: store.SourceAPI,
		Items:  []store.EditItem{{Key: zk, Base: curZ.Version}},
	}); err != nil {
		t.Fatalf("delete zone: %v", err)
	}
	if _, ok := st.ZoneInfo(zk); ok {
		t.Fatal("zone still exists after delete")
	}

	res, err := RestoreZone(ctx, backupPath, key, st, "example.test", "ops-admin")
	if err != nil {
		t.Fatalf("RestoreZone(deleted): %v", err)
	}
	if !res.Created || res.RRsetsRestored != 4 || len(res.Batches) != 1 {
		t.Fatalf("unexpected RestoreZoneResult: %+v", res)
	}
	if _, ok := st.ZoneInfo(zk); !ok {
		t.Fatal("zone missing after RestoreZone")
	}
	// Verify batch is recorded with SourceCLI and propagates as a normal edit!
	batches, err := st.Batches(ctx, st.ServerID(), 0, 100)
	if err != nil || len(batches) == 0 {
		t.Fatalf("read restored batches = (%d, %v)", len(batches), err)
	}
	lastBatch := batches[len(batches)-1]
	if lastBatch.Version != res.Batches[0] || lastBatch.Source != store.SourceCLI || lastBatch.Author != "ops-admin" {
		t.Fatalf("last batch = %+v, want version=%s source=cli author=ops-admin", lastBatch.BatchInfo, res.Batches[0])
	}
	// Verify restored zone metadata and RRsets.
	gotZone, err := st.Item(ctx, zk)
	if err != nil {
		t.Fatal(err)
	}
	if !equalJSON(gotZone.Value.Data, []byte(`{"query_log":{"enabled":true}}`)) {
		t.Fatalf("restored zone metadata = %s", string(gotZone.Value.Data))
	}

	// 2. Running RestoreZone again when already identical is a clean no-op.
	resNoop, err := RestoreZone(ctx, backupPath, key, st, "example.test.", "ops-admin")
	if err != nil {
		t.Fatalf("RestoreZone(noop): %v", err)
	}
	if resNoop.Created || resNoop.ChangesApplied != 0 || len(resNoop.Batches) != 0 {
		t.Fatalf("expected no-op restore, got %+v", resNoop)
	}

	// 3. Mutate the live zone: replace www A with a CNAME, add an extra record, change zone metadata.
	wwwA, err := st.Item(ctx, store.RRsetKey(z, mustName(t, "www.example.test."), dns.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Commit(ctx, store.Edit{
		Author: "alice",
		Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: zk, Base: gotZone.Version, Value: store.Value{Data: []byte(`{}`)}},
			{Key: wwwA.Key, Base: wwwA.Version}, // delete A
			{Key: store.RRsetKey(z, mustName(t, "www.example.test."), dns.TypeCNAME), Value: store.Value{RRset: mustRRset(t, "www.example.test.", dns.TypeCNAME, 300, "other.example.test.")}},
			{Key: store.RRsetKey(z, mustName(t, "extra.example.test."), dns.TypeA), Value: store.Value{RRset: mustRRset(t, "extra.example.test.", dns.TypeA, 300, "192.0.2.99")}},
		},
	}); err != nil {
		t.Fatalf("mutate live zone: %v", err)
	}

	resDiff, err := RestoreZone(ctx, backupPath, key, st, "example.test.", "")
	if err != nil {
		t.Fatalf("RestoreZone(diff): %v", err)
	}
	if resDiff.Created || resDiff.ChangesApplied != 4 || len(resDiff.Batches) != 1 {
		t.Fatalf("unexpected diff RestoreZoneResult: %+v", resDiff)
	}
	// Verify www A is back, www CNAME and extra A are gone.
	if _, err := st.Item(ctx, store.RRsetKey(z, mustName(t, "www.example.test."), dns.TypeA)); err != nil {
		t.Fatalf("www A not restored: %v", err)
	}
	if _, err := st.Item(ctx, store.RRsetKey(z, mustName(t, "www.example.test."), dns.TypeCNAME)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("www CNAME still exists: %v", err)
	}
	if _, err := st.Item(ctx, store.RRsetKey(z, mustName(t, "extra.example.test."), dns.TypeA)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("extra A still exists: %v", err)
	}

	// 4. Negative cases: missing zone, invalid name, wrong key.
	if _, err := RestoreZone(ctx, backupPath, key, st, "nonexistent.test.", "ops"); !errors.Is(err, ErrZoneNotFound) {
		t.Fatalf("missing zone err = %v, want ErrZoneNotFound", err)
	}
	if _, err := RestoreZone(ctx, backupPath, key, st, ".", "ops"); !errors.Is(err, ErrZoneNotFound) {
		t.Fatalf("root zone err = %v, want ErrZoneNotFound", err)
	}
	if _, err := RestoreZone(ctx, backupPath, testKey(t, 0x11), st, "example.test.", "ops"); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("wrong key RestoreZone err = %v, want ErrAuthFailed", err)
	}
}

func TestRestoreZoneLargeMultiBatch(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	z := "large.test."
	zn := mustName(t, z)
	zk := store.ZoneKey(zn)
	initItems := []store.EditItem{
		{Key: zk, Value: store.Value{Data: []byte(`{}`)}},
		{Key: store.RRsetKey(zn, zn, dns.TypeSOA), Value: store.Value{RRset: mustRRset(t, z, dns.TypeSOA, 3600, "ns1.large.test. hostmaster.large.test. 0 7200 3600 1209600 300")}},
		{Key: store.RRsetKey(zn, zn, dns.TypeNS), Value: store.Value{RRset: mustRRset(t, z, dns.TypeNS, 3600, "ns1.large.test.")}},
	}
	if _, err := st.Commit(ctx, store.Edit{Author: "alice", Source: store.SourceCLI, Items: initItems}); err != nil {
		t.Fatal(err)
	}
	// Add 550 records so RestoreZone exercises multi-batch chunking (> maxRestoreBatchItems=500).
	for batchStart := 0; batchStart < 550; batchStart += 200 {
		var items []store.EditItem
		for i := batchStart; i < min(batchStart+200, 550); i++ {
			host := fmt.Sprintf("h%04d.%s", i, z)
			ip := fmt.Sprintf("192.0.2.%d", (i%250)+1)
			items = append(items, store.EditItem{
				Key:   store.RRsetKey(zn, mustName(t, host), dns.TypeA),
				Value: store.Value{RRset: mustRRset(t, host, dns.TypeA, 300, ip)},
			})
		}
		if _, err := st.Commit(ctx, store.Edit{Author: "alice", Source: store.SourceCLI, Items: items}); err != nil {
			t.Fatal(err)
		}
	}

	key := testKey(t, 0xaa)
	blob, hdr, err := CreateBytes(ctx, st, "ns1", key, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	bp := filepath.Join(t.TempDir(), formatBackupFilename(hdr.CreatedAt, "ns1"))
	if err := os.WriteFile(bp, blob, 0o600); err != nil {
		t.Fatal(err)
	}

	// Restore into a fresh live store.
	dst, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dst.Close() }()

	res, err := RestoreZone(ctx, bp, key, dst, z, "cli")
	if err != nil {
		t.Fatalf("RestoreZone(large): %v", err)
	}
	if !res.Created || res.RRsetsRestored != 552 || len(res.Batches) < 2 {
		t.Fatalf("unexpected large RestoreZoneResult: %+v", res)
	}
	if _, err := dst.Item(ctx, store.RRsetKey(zn, mustName(t, "h0549."+z), dns.TypeA)); err != nil {
		t.Fatalf("last record missing after multi-batch restore: %v", err)
	}

	// Also test multi-batch diff on an ALREADY EXISTING large zone!
	for i := range 520 {
		host := fmt.Sprintf("extra%04d.%s", i, z)
		ip := fmt.Sprintf("198.51.100.%d", (i%250)+1)
		if i%200 == 0 {
			// Batch additions cleanly.
			var batch []store.EditItem
			for j := i; j < min(i+200, 520); j++ {
				h := fmt.Sprintf("extra%04d.%s", j, z)
				a := fmt.Sprintf("198.51.100.%d", (j%250)+1)
				batch = append(batch, store.EditItem{
					Key:   store.RRsetKey(zn, mustName(t, h), dns.TypeA),
					Value: store.Value{RRset: mustRRset(t, h, dns.TypeA, 300, a)},
				})
			}
			if _, err := dst.Commit(ctx, store.Edit{Author: "alice", Source: store.SourceCLI, Items: batch}); err != nil {
				t.Fatal(err)
			}
		}
		_, _ = host, ip
	}
	resDiff, err := RestoreZone(ctx, bp, key, dst, z, "cli")
	if err != nil {
		t.Fatalf("RestoreZone(large diff): %v", err)
	}
	if resDiff.Created || resDiff.ChangesApplied != 520 || len(resDiff.Batches) < 2 {
		t.Fatalf("unexpected large diff RestoreZoneResult: %+v", resDiff)
	}
}

func TestRestoreZoneLargePreviousDeletion(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	z := "bigdel.test."
	zn := mustName(t, z)
	zk := store.ZoneKey(zn)
	initItems := []store.EditItem{
		{Key: zk, Value: store.Value{Data: []byte(`{}`)}},
		{Key: store.RRsetKey(zn, zn, dns.TypeSOA), Value: store.Value{RRset: mustRRset(t, z, dns.TypeSOA, 3600, "ns1.bigdel.test. hostmaster.bigdel.test. 0 7200 3600 1209600 300")}},
		{Key: store.RRsetKey(zn, zn, dns.TypeNS), Value: store.Value{RRset: mustRRset(t, z, dns.TypeNS, 3600, "ns1.bigdel.test.")}},
	}
	if _, err := st.Commit(ctx, store.Edit{Author: "alice", Source: store.SourceCLI, Items: initItems}); err != nil {
		t.Fatal(err)
	}

	// Take backup BEFORE the 45 large TXT RRsets exist.
	key := testKey(t, 0xab)
	blob, hdr, err := CreateBytes(ctx, st, "ns1", key, time.Date(2026, 12, 17, 3, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("CreateBytes: %v", err)
	}
	bp := filepath.Join(t.TempDir(), formatBackupFilename(hdr.CreatedAt, "ns1"))
	if err := os.WriteFile(bp, blob, 0o600); err != nil {
		t.Fatal(err)
	}

	// Build a ~28 KiB TXT RRset (115 distinct 250-byte TXT records => ~28.8 KiB wire data).
	// Deleting 45 of these produces > 1.25 MiB of previous values, exceeding store.MaxBatchSize (1 MiB)
	// if cur.Value is not accounted for in estimateEditItemSize.
	const numLargeRRsets = 45
	const recordsPerRRset = 115
	largeTXT := func(owner string) *dns.RRset {
		t.Helper()
		texts := make([]string, recordsPerRRset)
		pad := strings.Repeat("x", 240)
		for i := range recordsPerRRset {
			texts[i] = fmt.Sprintf(`"%04d-%s"`, i, pad)
		}
		return mustRRset(t, owner, dns.TypeTXT, 300, texts...)
	}

	// Commit the 45 large TXT RRsets in chunks of 10 (~288 KiB per batch) into the existing zone.
	for start := 0; start < numLargeRRsets; start += 10 {
		var batch []store.EditItem
		for i := start; i < min(start+10, numLargeRRsets); i++ {
			owner := fmt.Sprintf("big%02d.%s", i, z)
			batch = append(batch, store.EditItem{
				Key:   store.RRsetKey(zn, mustName(t, owner), dns.TypeTXT),
				Value: store.Value{RRset: largeTXT(owner)},
			})
		}
		if _, err := st.Commit(ctx, store.Edit{Author: "alice", Source: store.SourceCLI, Items: batch}); err != nil {
			t.Fatalf("seed large TXT batch starting at %d: %v", start, err)
		}
	}

	// RestoreZone must split the 45 large deletions across multiple batches under store.MaxBatchSize.
	res, err := RestoreZone(ctx, bp, key, st, z, "cli")
	if err != nil {
		t.Fatalf("RestoreZone(large previous deletion): %v", err)
	}
	if res.Created || res.ChangesApplied != numLargeRRsets || len(res.Batches) < 3 {
		t.Fatalf("unexpected RestoreZoneResult for large previous deletion: %+v", res)
	}

	// Verify all 45 large TXT RRsets were deleted.
	for i := range numLargeRRsets {
		owner := fmt.Sprintf("big%02d.%s", i, z)
		if _, err := st.Item(ctx, store.RRsetKey(zn, mustName(t, owner), dns.TypeTXT)); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("expected %s TXT to be deleted, got err = %v", owner, err)
		}
	}
}

func TestRestoreEdgeCasesAndCNAMESettlement(t *testing.T) {
	ctx := context.Background()
	key := testKey(t, 0xbb)

	if _, err := RestoreNewGroup(ctx, "x", key, "", false); err == nil {
		t.Fatal("RestoreNewGroup empty targetDir succeeded")
	}
	if _, err := RestoreZone(ctx, "x", key, nil, "example.test.", "cli"); err == nil {
		t.Fatal("RestoreZone nil store succeeded")
	}

	// Create valid backup file for symlink/sidecar tests.
	src, _, _ := newPopulatedStore(t)
	blob, hdr, err := CreateBytes(ctx, src, "ns1", key, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	bp := filepath.Join(t.TempDir(), formatBackupFilename(hdr.CreatedAt, "ns1"))
	if err := os.WriteFile(bp, blob, 0o600); err != nil {
		t.Fatal(err)
	}

	// Target path is a file (not directory) -> rejected.
	fileTarget := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(fileTarget, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RestoreNewGroup(ctx, bp, key, fileTarget, true); err == nil {
		t.Fatal("RestoreNewGroup into file succeeded")
	}

	// Symlink at udns.db in targetDir -> rejected with ErrSymlink.
	symTarget := t.TempDir()
	if err := os.Symlink("/etc/hosts", filepath.Join(symTarget, "udns.db")); err != nil {
		t.Fatal(err)
	}
	if _, err := RestoreNewGroup(ctx, bp, key, symTarget, true); !errors.Is(err, ErrSymlink) {
		t.Fatalf("symlink udns.db err = %v, want ErrSymlink", err)
	}

	// Stale udns.db.schema-1 sidecar is cleaned on force restore.
	sidecarTarget := t.TempDir()
	staleSidecar := filepath.Join(sidecarTarget, "udns.db.schema-1")
	if err := os.WriteFile(staleSidecar, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RestoreNewGroup(ctx, bp, key, sidecarTarget, true); err != nil {
		t.Fatalf("RestoreNewGroup with sidecar: %v", err)
	}
	if _, err := os.Stat(staleSidecar); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale sidecar was not removed: %v", err)
	}

	// Unit test settleActiveBackupRRsets for both CNAME-wins and A-wins (D-0017).
	zn := mustName(t, "example.test.")
	n := mustName(t, "alias.example.test.")
	aOld := store.SnapshotRRset{Key: store.RRsetKey(zn, n, dns.TypeA), Version: store.Version{Time: 10, Server: 1}}
	cNew := store.SnapshotRRset{Key: store.RRsetKey(zn, n, dns.TypeCNAME), Version: store.Version{Time: 20, Server: 1}}
	got1 := settleActiveBackupRRsets([]store.SnapshotRRset{aOld, cNew})
	if len(got1) != 1 || got1[0].Key.Type != dns.TypeCNAME {
		t.Fatalf("CNAME-newer settle = %+v", got1)
	}
	aNew := store.SnapshotRRset{Key: store.RRsetKey(zn, n, dns.TypeA), Version: store.Version{Time: 30, Server: 1}}
	got2 := settleActiveBackupRRsets([]store.SnapshotRRset{aNew, cNew})
	if len(got2) != 1 || got2[0].Key.Type != dns.TypeA {
		t.Fatalf("A-newer settle = %+v", got2)
	}
}

func TestRestoreZonePreservesViewsAndOverrides(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	z := "views.test."
	zn := mustName(t, z)
	zk := store.ZoneKey(zn)

	lanData, err := store.EncodeViewData(store.ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}})
	if err != nil {
		t.Fatal(err)
	}
	brData, err := store.EncodeViewData(store.ViewData{Priority: 20, Countries: []string{"BR"}})
	if err != nil {
		t.Fatal(err)
	}
	delViewData, err := store.EncodeViewData(store.ViewData{Priority: 30, Networks: []string{"192.168.0.0/16"}})
	if err != nil {
		t.Fatal(err)
	}

	// Seed default zone + 3 views + overrides, then delete one view before taking the backup.
	if _, err := st.Commit(ctx, store.Edit{
		Author: "alice",
		Source: store.SourceCLI,
		Items: []store.EditItem{
			{Key: zk, Value: store.Value{Data: []byte(`{"query_log":{"enabled":true}}`)}},
			{Key: store.RRsetKey(zn, zn, dns.TypeSOA), Value: store.Value{RRset: mustRRset(t, z, dns.TypeSOA, 3600, "ns1.views.test. hostmaster.views.test. 0 7200 3600 1209600 300")}},
			{Key: store.RRsetKey(zn, zn, dns.TypeNS), Value: store.Value{RRset: mustRRset(t, z, dns.TypeNS, 3600, "ns1.views.test.")}},
			{Key: store.RRsetKey(zn, mustName(t, "www."+z), dns.TypeA), Value: store.Value{RRset: mustRRset(t, "www."+z, dns.TypeA, 300, "192.0.2.10")}},
			{Key: store.RRsetKey(zn, mustName(t, "shared."+z), dns.TypeTXT), Value: store.Value{RRset: mustRRset(t, "shared."+z, dns.TypeTXT, 300, `"default"`)}},

			{Key: store.ZoneViewKey(zn, "lan"), Value: store.Value{Data: lanData}},
			{Key: store.RRsetViewKey(zn, "lan", mustName(t, "www."+z), dns.TypeA), Value: store.Value{RRset: mustRRset(t, "www."+z, dns.TypeA, 300, "10.0.0.10")}},
			{Key: store.RRsetViewKey(zn, "lan", mustName(t, "internal."+z), dns.TypeA), Value: store.Value{RRset: mustRRset(t, "internal."+z, dns.TypeA, 300, "10.0.0.50")}},

			{Key: store.ZoneViewKey(zn, "br"), Value: store.Value{Data: brData}},
			{Key: store.RRsetViewKey(zn, "br", mustName(t, "www."+z), dns.TypeA), Value: store.Value{RRset: mustRRset(t, "www."+z, dns.TypeA, 300, "198.51.100.10")}},
			{Key: store.RRsetViewKey(zn, "br", mustName(t, "geo."+z), dns.TypeTXT), Value: store.Value{RRset: mustRRset(t, "geo."+z, dns.TypeTXT, 300, `"brazil"`)}},

			{Key: store.ZoneViewKey(zn, "obsolete"), Value: store.Value{Data: delViewData}},
			{Key: store.RRsetViewKey(zn, "obsolete", mustName(t, "old."+z), dns.TypeA), Value: store.Value{RRset: mustRRset(t, "old."+z, dns.TypeA, 300, "192.168.1.1")}},
		},
	}); err != nil {
		t.Fatalf("seed zone with views: %v", err)
	}

	// Delete the obsolete view so its tombstone is present in the snapshot.
	obsItem, err := st.Item(ctx, store.ZoneViewKey(zn, "obsolete"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Commit(ctx, store.Edit{
		Author: "alice",
		Source: store.SourceCLI,
		Items:  []store.EditItem{{Key: obsItem.Key, Base: obsItem.Version}},
	}); err != nil {
		t.Fatalf("delete obsolete view: %v", err)
	}

	key := testKey(t, 0xcd)
	blob, hdr, err := CreateBytes(ctx, st, "ns1", key, time.Date(2026, 12, 18, 1, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("CreateBytes: %v", err)
	}
	bp := filepath.Join(t.TempDir(), formatBackupFilename(hdr.CreatedAt, "ns1"))
	if err := os.WriteFile(bp, blob, 0o600); err != nil {
		t.Fatal(err)
	}

	verifyExactState := func(label string) {
		t.Helper()
		views, err := st.ListViews(ctx, zn)
		if err != nil {
			t.Fatalf("%s: ListViews: %v", label, err)
		}
		if len(views) != 2 || views[0].View != "lan" || views[0].Priority != 10 || views[1].View != "br" || views[1].Priority != 20 {
			t.Fatalf("%s: unexpected views = %+v", label, views)
		}
		if _, err := st.Item(ctx, store.ZoneViewKey(zn, "obsolete")); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("%s: obsolete view should not exist, err=%v", label, err)
		}
		checkA := func(view, host, wantIP string) {
			t.Helper()
			it, err := st.Item(ctx, store.RRsetViewKey(zn, view, mustName(t, host), dns.TypeA))
			if err != nil {
				t.Fatalf("%s: view %q %s A missing: %v", label, view, host, err)
			}
			rdata, err := dns.ParseData(dns.TypeA, wantIP, mustName(t, host))
			if err != nil {
				t.Fatal(err)
			}
			want := store.Value{Raw: &store.RawRRset{TTL: 300, Data: [][]byte{rdata}}}
			if !equalRRsetValue(dns.TypeA, it.Value, want) {
				t.Fatalf("%s: view %q %s A mismatch", label, view, host)
			}
		}
		checkA("", "www."+z, "192.0.2.10")
		checkA("lan", "www."+z, "10.0.0.10")
		checkA("lan", "internal."+z, "10.0.0.50")
		checkA("br", "www."+z, "198.51.100.10")
		if _, err := st.Item(ctx, store.RRsetViewKey(zn, "br", mustName(t, "geo."+z), dns.TypeTXT)); err != nil {
			t.Fatalf("%s: br geo TXT missing: %v", label, err)
		}
	}

	// 1. Delete the entire zone, then restore with RestoreZone: default zone + both views + overrides must come back!
	curZ, err := st.Item(ctx, zk)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Commit(ctx, store.Edit{
		Author: "alice",
		Source: store.SourceAPI,
		Items:  []store.EditItem{{Key: zk, Base: curZ.Version}},
	}); err != nil {
		t.Fatalf("delete zone: %v", err)
	}

	resDeleted, err := RestoreZone(ctx, bp, key, st, z, "ops-views")
	if err != nil {
		t.Fatalf("RestoreZone(deleted with views): %v", err)
	}
	// 4 default RRsets + 2 lan RRsets + 2 br RRsets = 8 RRsets; + 1 default zone + 2 views = 11 changes.
	if !resDeleted.Created || resDeleted.RRsetsRestored != 8 || resDeleted.ChangesApplied != 11 || len(resDeleted.Batches) != 1 {
		t.Fatalf("unexpected deleted RestoreZoneResult: %+v", resDeleted)
	}
	verifyExactState("after deleted restore")

	// 2. Immediate re-run is a clean no-op across default zone and all views.
	resNoop, err := RestoreZone(ctx, bp, key, st, z, "ops-views")
	if err != nil {
		t.Fatalf("RestoreZone(noop with views): %v", err)
	}
	if resNoop.Created || resNoop.ChangesApplied != 0 || len(resNoop.Batches) != 0 {
		t.Fatalf("expected no-op with views, got %+v", resNoop)
	}

	// 3. Mutate the live zone: delete view "br", alter view "lan" metadata + overrides (including CNAME swap
	// and extra override), add an extra view "eu" with overrides, and alter default zone www A.
	brCur, err := st.Item(ctx, store.ZoneViewKey(zn, "br"))
	if err != nil {
		t.Fatal(err)
	}
	lanCur, err := st.Item(ctx, store.ZoneViewKey(zn, "lan"))
	if err != nil {
		t.Fatal(err)
	}
	lanWwwCur, err := st.Item(ctx, store.RRsetViewKey(zn, "lan", mustName(t, "www."+z), dns.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	lanIntCur, err := st.Item(ctx, store.RRsetViewKey(zn, "lan", mustName(t, "internal."+z), dns.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	defWwwCur, err := st.Item(ctx, store.RRsetKey(zn, mustName(t, "www."+z), dns.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	lanMutData, err := store.EncodeViewData(store.ViewData{Priority: 99, Networks: []string{"172.16.0.0/12"}})
	if err != nil {
		t.Fatal(err)
	}
	euData, err := store.EncodeViewData(store.ViewData{Priority: 30, Countries: []string{"DE"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Commit(ctx, store.Edit{
		Author: "alice",
		Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: brCur.Key, Base: brCur.Version}, // delete br view
			{Key: lanCur.Key, Base: lanCur.Version, Value: store.Value{Data: lanMutData}},
			{Key: lanWwwCur.Key, Base: lanWwwCur.Version, Value: store.Value{RRset: mustRRset(t, "www."+z, dns.TypeA, 300, "10.9.9.9")}},
			{Key: lanIntCur.Key, Base: lanIntCur.Version}, // delete internal A
			{Key: store.RRsetViewKey(zn, "lan", mustName(t, "internal."+z), dns.TypeCNAME), Value: store.Value{RRset: mustRRset(t, "internal."+z, dns.TypeCNAME, 300, "other.views.test.")}},
			{Key: store.RRsetViewKey(zn, "lan", mustName(t, "extra-lan."+z), dns.TypeA), Value: store.Value{RRset: mustRRset(t, "extra-lan."+z, dns.TypeA, 300, "10.1.1.1")}},
			{Key: store.ZoneViewKey(zn, "eu"), Value: store.Value{Data: euData}},
			{Key: store.RRsetViewKey(zn, "eu", mustName(t, "www."+z), dns.TypeA), Value: store.Value{RRset: mustRRset(t, "www."+z, dns.TypeA, 300, "203.0.113.5")}},
			{Key: defWwwCur.Key, Base: defWwwCur.Version, Value: store.Value{RRset: mustRRset(t, "www."+z, dns.TypeA, 300, "192.0.2.99")}},
		},
	}); err != nil {
		t.Fatalf("mutate zone views: %v", err)
	}

	resDiff, err := RestoreZone(ctx, bp, key, st, z, "ops-diff")
	if err != nil {
		t.Fatalf("RestoreZone(diff with views): %v", err)
	}
	if resDiff.Created || resDiff.ChangesApplied == 0 || len(resDiff.Batches) == 0 {
		t.Fatalf("unexpected diff RestoreZoneResult with views: %+v", resDiff)
	}
	verifyExactState("after diff restore")
	if _, err := st.Item(ctx, store.ZoneViewKey(zn, "eu")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("extra eu view still exists: %v", err)
	}
	if _, err := st.Item(ctx, store.RRsetViewKey(zn, "lan", mustName(t, "extra-lan."+z), dns.TypeA)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("extra-lan override still exists: %v", err)
	}
	if _, err := st.Item(ctx, store.RRsetViewKey(zn, "lan", mustName(t, "internal."+z), dns.TypeCNAME)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("lan internal CNAME still exists: %v", err)
	}

	// Re-running after diff must be a no-op.
	resNoop2, err := RestoreZone(ctx, bp, key, st, z, "ops-diff")
	if err != nil {
		t.Fatalf("RestoreZone(noop2): %v", err)
	}
	if resNoop2.ChangesApplied != 0 || len(resNoop2.Batches) != 0 {
		t.Fatalf("expected no-op after diff restore, got %+v", resNoop2)
	}

	// 4. Large multi-batch restore with views (> maxRestoreBatchItems=500 across default + view).
	bigZone := "bigviews.test."
	bigZN := mustName(t, bigZone)
	bigZK := store.ZoneKey(bigZN)
	if _, err := st.Commit(ctx, store.Edit{
		Author: "alice",
		Source: store.SourceCLI,
		Items: []store.EditItem{
			{Key: bigZK, Value: store.Value{Data: []byte(`{}`)}},
			{Key: store.RRsetKey(bigZN, bigZN, dns.TypeSOA), Value: store.Value{RRset: mustRRset(t, bigZone, dns.TypeSOA, 3600, "ns1.bigviews.test. hostmaster.bigviews.test. 0 7200 3600 1209600 300")}},
			{Key: store.RRsetKey(bigZN, bigZN, dns.TypeNS), Value: store.Value{RRset: mustRRset(t, bigZone, dns.TypeNS, 3600, "ns1.bigviews.test.")}},
			{Key: store.ZoneViewKey(bigZN, "lan"), Value: store.Value{Data: lanData}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	for start := 0; start < 300; start += 150 {
		var batch []store.EditItem
		for i := start; i < start+150; i++ {
			h := fmt.Sprintf("h%03d.%s", i, bigZone)
			ipDef := fmt.Sprintf("192.0.2.%d", (i%250)+1)
			ipLan := fmt.Sprintf("10.0.%d.%d", i/250, (i%250)+1)
			batch = append(batch,
				store.EditItem{Key: store.RRsetKey(bigZN, mustName(t, h), dns.TypeA), Value: store.Value{RRset: mustRRset(t, h, dns.TypeA, 300, ipDef)}},
				store.EditItem{Key: store.RRsetViewKey(bigZN, "lan", mustName(t, h), dns.TypeA), Value: store.Value{RRset: mustRRset(t, h, dns.TypeA, 300, ipLan)}},
			)
		}
		if _, err := st.Commit(ctx, store.Edit{Author: "alice", Source: store.SourceCLI, Items: batch}); err != nil {
			t.Fatal(err)
		}
	}
	bigBlob, bigHdr, err := CreateBytes(ctx, st, "ns1", key, time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	bigBP := filepath.Join(t.TempDir(), formatBackupFilename(bigHdr.CreatedAt, "ns1"))
	if err := os.WriteFile(bigBP, bigBlob, 0o600); err != nil {
		t.Fatal(err)
	}

	dst, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dst.Close() }()

	resBig, err := RestoreZone(ctx, bigBP, key, dst, bigZone, "ops-big")
	if err != nil {
		t.Fatalf("RestoreZone(big with views): %v", err)
	}
	if !resBig.Created || resBig.RRsetsRestored != 602 || len(resBig.Batches) < 2 {
		t.Fatalf("unexpected big view RestoreZoneResult: %+v", resBig)
	}
	if _, err := dst.Item(ctx, store.RRsetViewKey(bigZN, "lan", mustName(t, "h299."+bigZone), dns.TypeA)); err != nil {
		t.Fatalf("last view override missing after multi-batch restore: %v", err)
	}
}

func TestRestoreNewGroupRollsBackMasterKeyOnDBRenameFailure(t *testing.T) {
	ctx := context.Background()
	key := testKey(t, 0x73)

	// Build a valid backup from a small source store.
	srcStore, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srcStore.Close() }()
	blob, hdr, err := CreateBytes(ctx, srcStore, "ns1", key, time.Date(2026, 12, 18, 5, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	bp := filepath.Join(t.TempDir(), formatBackupFilename(hdr.CreatedAt, "ns1"))
	if err := os.WriteFile(bp, blob, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Existing master.key + WAL/SHM sidecars + directory at udns.db (causes os.Rename(file, dir) to fail).
	targetDir := t.TempDir()
	origKey := []byte("0123456789abcdef0123456789abcdef")
	origWal := []byte("existing-wal-data")
	origShm := []byte("existing-shm-data")
	if err := os.WriteFile(filepath.Join(targetDir, "master.key"), origKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(targetDir, "udns.db-wal"), origWal, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(targetDir, "udns.db-shm"), origShm, 0o600); err != nil {
		t.Fatal(err)
	}
	// Make udns.db a non-empty directory so renaming the staged regular file over it fails on both macOS and Linux.
	if err := os.MkdirAll(filepath.Join(targetDir, "udns.db", "blocker"), 0o700); err != nil {
		t.Fatal(err)
	}

	if _, err := RestoreNewGroup(ctx, bp, key, targetDir, true); err == nil {
		t.Fatal("expected RestoreNewGroup to fail when udns.db is a directory")
	}

	// Original master.key MUST have been restored intact, and WAL/SHM sidecars MUST remain untouched!
	gotKey, err := os.ReadFile(filepath.Join(targetDir, "master.key"))
	if err != nil {
		t.Fatalf("read restored master.key: %v", err)
	}
	if !bytes.Equal(gotKey, origKey) {
		t.Fatalf("master.key was NOT rolled back on udns.db rename failure: got %q, want %q", gotKey, origKey)
	}
	gotWal, err := os.ReadFile(filepath.Join(targetDir, "udns.db-wal"))
	if err != nil || !bytes.Equal(gotWal, origWal) {
		t.Fatalf("udns.db-wal was prematurely deleted or altered: (%q, %v)", gotWal, err)
	}
	gotShm, err := os.ReadFile(filepath.Join(targetDir, "udns.db-shm"))
	if err != nil || !bytes.Equal(gotShm, origShm) {
		t.Fatalf("udns.db-shm was prematurely deleted or altered: (%q, %v)", gotShm, err)
	}

	// 2. No pre-existing master.key + directory blocking udns.db -> no stray master.key left behind on rollback.
	noKeyDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(noKeyDir, "udns.db", "blocker"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := RestoreNewGroup(ctx, bp, key, noKeyDir, true); err == nil {
		t.Fatal("expected RestoreNewGroup to fail when udns.db is a directory (no pre-existing master.key)")
	}
	if _, err := os.Lstat(filepath.Join(noKeyDir, "master.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stray master.key remained after failed udns.db rename (err=%v)", err)
	}

	// 3. Symlink schema sidecar must be rejected BEFORE touching existing master.key.
	symSideDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(symSideDir, "master.key"), origKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/hosts", filepath.Join(symSideDir, "udns.db.schema-1")); err != nil {
		t.Fatal(err)
	}
	if _, err := RestoreNewGroup(ctx, bp, key, symSideDir, true); !errors.Is(err, ErrSymlink) {
		t.Fatalf("symlink schema sidecar err = %v, want ErrSymlink", err)
	}
	if gotKey2, err := os.ReadFile(filepath.Join(symSideDir, "master.key")); err != nil || !bytes.Equal(gotKey2, origKey) {
		t.Fatalf("master.key modified despite symlink schema sidecar rejection: (%q, %v)", gotKey2, err)
	}
}

func TestRestoreZoneExistingLargeSameOwnerAcrossViewsAndCNAME(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	z := "bigowner.test."
	zn := mustName(t, z)
	zk := store.ZoneKey(zn)
	sharedOwner := "shared." + z
	sharedName := mustName(t, sharedOwner)
	megaOwner := "mega." + z
	megaName := mustName(t, megaOwner)

	// Build ~28-30 KiB RRsets (within the 32 KiB DNS RRset limit) for multiple editable types.
	make30KiBTXT := func(owner, tag string) *dns.RRset {
		t.Helper()
		const nRecs = 115
		texts := make([]string, nRecs)
		pad := strings.Repeat("v", 240)
		for i := range nRecs {
			texts[i] = fmt.Sprintf(`"%s-%04d-%s"`, tag, i, pad)
		}
		return mustRRset(t, owner, dns.TypeTXT, 300, texts...)
	}
	make30KiBCAA := func(owner, tag string) *dns.RRset {
		t.Helper()
		const nRecs = 110
		vals := make([]string, nRecs)
		pad := strings.Repeat("c", 220)
		for i := range nRecs {
			vals[i] = fmt.Sprintf(`0 issue "%s-%04d.%s.example"`, tag, i, pad)
		}
		return mustRRset(t, owner, dns.TypeCAA, 300, vals...)
	}
	make30KiBMX := func(owner, tag string) *dns.RRset {
		t.Helper()
		const nRecs = 140
		vals := make([]string, nRecs)
		lbl := strings.Repeat("m", 55)
		for i := range nRecs {
			vals[i] = fmt.Sprintf("%d %s-%04d.%s.%s.example.", i+1, tag, i, lbl, lbl)
		}
		return mustRRset(t, owner, dns.TypeMX, 300, vals...)
	}
	make30KiBPTR := func(owner, tag string) *dns.RRset {
		t.Helper()
		const nRecs = 140
		vals := make([]string, nRecs)
		lbl := strings.Repeat("p", 55)
		for i := range nRecs {
			vals[i] = fmt.Sprintf("%s-%04d.%s.%s.example.", tag, i, lbl, lbl)
		}
		return mustRRset(t, owner, dns.TypePTR, 300, vals...)
	}
	make30KiBSRV := func(owner, tag string) *dns.RRset {
		t.Helper()
		const nRecs = 140
		vals := make([]string, nRecs)
		lbl := strings.Repeat("s", 55)
		for i := range nRecs {
			vals[i] = fmt.Sprintf("10 20 %d %s-%04d.%s.%s.example.", 1000+i, tag, i, lbl, lbl)
		}
		return mustRRset(t, owner, dns.TypeSRV, 300, vals...)
	}

	// Seed default zone + 20 named views.
	const numNamedViews = 20
	namedViews := make([]string, 0, numNamedViews)
	initItems := []store.EditItem{
		{Key: zk, Value: store.Value{Data: []byte(`{}`)}},
		{Key: store.RRsetKey(zn, zn, dns.TypeSOA), Value: store.Value{RRset: mustRRset(t, z, dns.TypeSOA, 3600, "ns1.bigowner.test. hostmaster.bigowner.test. 0 7200 3600 1209600 300")}},
		{Key: store.RRsetKey(zn, zn, dns.TypeNS), Value: store.Value{RRset: mustRRset(t, z, dns.TypeNS, 3600, "ns1.bigowner.test.")}},
	}
	for i := 1; i <= numNamedViews; i++ {
		vName := fmt.Sprintf("v%02d", i)
		namedViews = append(namedViews, vName)
		vd, err := store.EncodeViewData(store.ViewData{
			Priority: i * 10,
			Networks: []string{fmt.Sprintf("10.%d.0.0/16", i)},
		})
		if err != nil {
			t.Fatal(err)
		}
		initItems = append(initItems, store.EditItem{
			Key:   store.ZoneViewKey(zn, vName),
			Value: store.Value{Data: vd},
		})
	}
	if _, err := st.Commit(ctx, store.Edit{Author: "alice", Source: store.SourceCLI, Items: initItems}); err != nil {
		t.Fatalf("seed zone+20 views: %v", err)
	}

	// 1. Populate the SAME ownerName (sharedOwner) across all 20 named views with ~29 KiB TXT + ~27 KiB CAA each
	// (~1.12 MiB total new values, > 2.2 MiB combined prev+new on updates for a single ownerName — well above store.MaxBatchSize=1 MiB!).
	// Because default view has no record at sharedOwner, individual named views can swap to CNAME independently.
	wantSharedTXT := make(map[string]*dns.RRset, len(namedViews))
	wantSharedCAA := make(map[string]*dns.RRset, len(namedViews))
	for i, v := range namedViews {
		txt := make30KiBTXT(sharedOwner, fmt.Sprintf("a%02d", i))
		caa := make30KiBCAA(sharedOwner, fmt.Sprintf("a%02d", i))
		wantSharedTXT[v] = txt
		wantSharedCAA[v] = caa
		if _, err := st.Commit(ctx, store.Edit{
			Author: "alice",
			Source: store.SourceCLI,
			Items: []store.EditItem{
				{Key: store.RRsetViewKey(zn, v, sharedName, dns.TypeTXT), Value: store.Value{RRset: txt}},
				{Key: store.RRsetViewKey(zn, v, sharedName, dns.TypeCAA), Value: store.Value{RRset: caa}},
			},
		}); err != nil {
			t.Fatalf("seed shared rrsets for view %q: %v", v, err)
		}
	}

	// Also seed inheritOwner in default view (A) to verify cross-view default-A <-> view-CNAME swaps.
	inheritOwner := "inherit." + z
	inheritName := mustName(t, inheritOwner)
	inheritA := mustRRset(t, inheritOwner, dns.TypeA, 300, "192.0.2.77")
	if _, err := st.Commit(ctx, store.Edit{
		Author: "alice",
		Source: store.SourceCLI,
		Items:  []store.EditItem{{Key: store.RRsetKey(zn, inheritName, dns.TypeA), Value: store.Value{RRset: inheritA}}},
	}); err != nil {
		t.Fatalf("seed inheritOwner: %v", err)
	}

	// Also seed megaOwner in default view with 5 large types (~140 KiB total) to test intra-(view,owner) chunked CNAME splits.
	megaA := map[dns.Type]*dns.RRset{
		dns.TypeTXT: make30KiBTXT(megaOwner, "ma"),
		dns.TypeCAA: make30KiBCAA(megaOwner, "ma"),
		dns.TypeMX:  make30KiBMX(megaOwner, "ma"),
		dns.TypePTR: make30KiBPTR(megaOwner, "ma"),
		dns.TypeSRV: make30KiBSRV(megaOwner, "ma"),
	}
	var megaInit []store.EditItem
	for typ, rr := range megaA {
		megaInit = append(megaInit, store.EditItem{
			Key:   store.RRsetViewKey(zn, "", megaName, typ),
			Value: store.Value{RRset: rr},
		})
	}
	if _, err := st.Commit(ctx, store.Edit{Author: "alice", Source: store.SourceCLI, Items: megaInit}); err != nil {
		t.Fatalf("seed megaOwner: %v", err)
	}

	// Backup #1 ("large"): has 20 named views × (TXT+CAA) on sharedOwner (> 1.1 MiB), default A on inheritOwner, and 5 types on megaOwner.
	key := testKey(t, 0xde)
	blobLarge, hdrLarge, err := CreateBytes(ctx, st, "ns1", key, time.Date(2026, 12, 18, 6, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("CreateBytes(large): %v", err)
	}
	bpLarge := filepath.Join(t.TempDir(), "large-"+formatBackupFilename(hdrLarge.CreatedAt, "ns1"))
	if err := os.WriteFile(bpLarge, blobLarge, 0o600); err != nil {
		t.Fatal(err)
	}

	// Mutate live state on all 20 named views of sharedOwner:
	// - Views v01..v02 swap TXT+CAA to CNAME (testing CNAME transition alongside huge multi-view diff on same ownerName).
	// - Remaining 18 views update both TXT and CAA to distinct ~28 KiB sets (> 2 MiB combined diff on sharedOwner!).
	for i, v := range namedViews {
		curTXT, err := st.Item(ctx, store.RRsetViewKey(zn, v, sharedName, dns.TypeTXT))
		if err != nil {
			t.Fatal(err)
		}
		curCAA, err := st.Item(ctx, store.RRsetViewKey(zn, v, sharedName, dns.TypeCAA))
		if err != nil {
			t.Fatal(err)
		}
		if v == "v01" || v == "v02" {
			if _, err := st.Commit(ctx, store.Edit{
				Author: "alice",
				Source: store.SourceAPI,
				Items: []store.EditItem{
					{Key: curTXT.Key, Base: curTXT.Version},
					{Key: curCAA.Key, Base: curCAA.Version},
					{Key: store.RRsetViewKey(zn, v, sharedName, dns.TypeCNAME), Value: store.Value{RRset: mustRRset(t, sharedOwner, dns.TypeCNAME, 300, "alias.bigowner.test.")}},
				},
			}); err != nil {
				t.Fatalf("swap view %q to CNAME: %v", v, err)
			}
			continue
		}
		if _, err := st.Commit(ctx, store.Edit{
			Author: "alice",
			Source: store.SourceAPI,
			Items: []store.EditItem{
				{Key: curTXT.Key, Base: curTXT.Version, Value: store.Value{RRset: make30KiBTXT(sharedOwner, fmt.Sprintf("b%02d", i))}},
				{Key: curCAA.Key, Base: curCAA.Version, Value: store.Value{RRset: make30KiBCAA(sharedOwner, fmt.Sprintf("b%02d", i))}},
			},
		}); err != nil {
			t.Fatalf("mutate view %q: %v", v, err)
		}
	}

	// Swap inheritOwner from default A to named-view v01 CNAME.
	curInherit, err := st.Item(ctx, store.RRsetKey(zn, inheritName, dns.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Commit(ctx, store.Edit{
		Author: "alice",
		Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: curInherit.Key, Base: curInherit.Version},
			{Key: store.RRsetViewKey(zn, "v01", inheritName, dns.TypeCNAME), Value: store.Value{RRset: mustRRset(t, inheritOwner, dns.TypeCNAME, 300, "inh.bigowner.test.")}},
		},
	}); err != nil {
		t.Fatalf("swap inheritOwner to v01 CNAME: %v", err)
	}

	// Also replace all 5 types on (default, megaOwner) with a CNAME.
	var megaSwap []store.EditItem
	for typ := range megaA {
		cur, err := st.Item(ctx, store.RRsetViewKey(zn, "", megaName, typ))
		if err != nil {
			t.Fatal(err)
		}
		megaSwap = append(megaSwap, store.EditItem{Key: cur.Key, Base: cur.Version})
	}
	megaSwap = append(megaSwap, store.EditItem{
		Key:   store.RRsetViewKey(zn, "", megaName, dns.TypeCNAME),
		Value: store.Value{RRset: mustRRset(t, megaOwner, dns.TypeCNAME, 300, "target.bigowner.test.")},
	})
	if _, err := st.Commit(ctx, store.Edit{Author: "alice", Source: store.SourceAPI, Items: megaSwap}); err != nil {
		t.Fatalf("swap megaOwner to CNAME: %v", err)
	}

	// Backup #2 ("cname"): has CNAME on (v01, sharedOwner), (v02, sharedOwner), (v01, inheritOwner), and (default, megaOwner).
	blobCNAME, hdrCNAME, err := CreateBytes(ctx, st, "ns1", key, time.Date(2026, 12, 18, 6, 5, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("CreateBytes(cname): %v", err)
	}
	bpCNAME := filepath.Join(t.TempDir(), "cname-"+formatBackupFilename(hdrCNAME.CreatedAt, "ns1"))
	if err := os.WriteFile(bpCNAME, blobCNAME, 0o600); err != nil {
		t.Fatal(err)
	}

	// Restore Backup #1 ("large") onto the existing zone with PRODUCTION batch limits (512 KiB / store 1 MiB):
	// Previously failed with store.ErrBatchSize because all 20 views of sharedOwner were merged into one > 2 MiB group.
	res1, err := RestoreZone(ctx, bpLarge, key, st, z, "ops-large")
	if err != nil {
		t.Fatalf("RestoreZone(large multi-view same owner): %v", err)
	}
	if res1.Created || len(res1.Batches) < 4 {
		t.Fatalf("expected multi-batch diff restore under store.MaxBatchSize, got %+v", res1)
	}

	assertRRsetEqual := func(k store.Key, want *dns.RRset) {
		t.Helper()
		it, err := st.Item(ctx, k)
		if err != nil {
			t.Fatalf("missing %s: %v", k, err)
		}
		var rawData [][]byte
		for r := range want.Records() {
			rawData = append(rawData, r.Data)
		}
		wantVal := store.Value{Raw: &store.RawRRset{TTL: want.TTL, Data: rawData}}
		if !equalRRsetValue(k.Type, it.Value, wantVal) {
			t.Fatalf("value mismatch for %s", k)
		}
	}
	for _, v := range namedViews {
		assertRRsetEqual(store.RRsetViewKey(zn, v, sharedName, dns.TypeTXT), wantSharedTXT[v])
		assertRRsetEqual(store.RRsetViewKey(zn, v, sharedName, dns.TypeCAA), wantSharedCAA[v])
		if _, err := st.Item(ctx, store.RRsetViewKey(zn, v, sharedName, dns.TypeCNAME)); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("view %q shared CNAME still exists: %v", v, err)
		}
	}
	assertRRsetEqual(store.RRsetKey(zn, inheritName, dns.TypeA), inheritA)
	if _, err := st.Item(ctx, store.RRsetViewKey(zn, "v01", inheritName, dns.TypeCNAME)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("v01 inherit CNAME still exists: %v", err)
	}
	for typ, rr := range megaA {
		assertRRsetEqual(store.RRsetViewKey(zn, "", megaName, typ), rr)
	}
	if _, err := st.Item(ctx, store.RRsetViewKey(zn, "", megaName, dns.TypeCNAME)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("mega CNAME still exists: %v", err)
	}

	// Immediate re-run must be a clean no-op.
	if noop, err := RestoreZone(ctx, bpLarge, key, st, z, "ops-large"); err != nil || noop.ChangesApplied != 0 {
		t.Fatalf("expected no-op re-restore, got (%+v, %v)", noop, err)
	}

	// 2. Test oversized SINGLE (view, ownerName) group splitting with CNAME transitions in both directions:
	// Set batch budget to 64 KiB so megaOwner's 5 × ~30 KiB (~150 KiB) exceeds one batch and forces
	// chunked deletes before Put CNAME (large -> CNAME) and Delete CNAME before chunked puts (CNAME -> large).
	origBudget := restoreBatchBytesLimit
	restoreBatchBytesLimit = 64 << 10
	t.Cleanup(func() { restoreBatchBytesLimit = origBudget })

	// 2a. 5 × ~30 KiB (~150 KiB) -> CNAME on (default, megaOwner) plus multi-view sharedOwner diff.
	resToCNAME, err := RestoreZone(ctx, bpCNAME, key, st, z, "ops-to-cname")
	if err != nil {
		t.Fatalf("RestoreZone(oversized single group -> CNAME): %v", err)
	}
	if resToCNAME.Created || len(resToCNAME.Batches) < 10 {
		t.Fatalf("expected chunked multi-batch restore for oversized single group -> CNAME, got %+v", resToCNAME)
	}
	if _, err := st.Item(ctx, store.RRsetViewKey(zn, "", megaName, dns.TypeCNAME)); err != nil {
		t.Fatalf("mega CNAME missing: %v", err)
	}
	for typ := range megaA {
		if _, err := st.Item(ctx, store.RRsetViewKey(zn, "", megaName, typ)); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("mega %s still exists after ->CNAME restore: %v", typ, err)
		}
	}

	// 2b. CNAME -> 5 × ~30 KiB (~150 KiB) on (default, megaOwner) plus multi-view sharedOwner diff.
	resFromCNAME, err := RestoreZone(ctx, bpLarge, key, st, z, "ops-from-cname")
	if err != nil {
		t.Fatalf("RestoreZone(CNAME -> oversized single group): %v", err)
	}
	if resFromCNAME.Created || len(resFromCNAME.Batches) < 10 {
		t.Fatalf("expected chunked multi-batch restore for CNAME -> oversized single group, got %+v", resFromCNAME)
	}
	if _, err := st.Item(ctx, store.RRsetViewKey(zn, "", megaName, dns.TypeCNAME)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("mega CNAME still exists after CNAME->large restore: %v", err)
	}
	for typ, rr := range megaA {
		assertRRsetEqual(store.RRsetViewKey(zn, "", megaName, typ), rr)
	}
}

func TestCopyExistingFileSizeLimitAndRestoreNewGroupForceGuard(t *testing.T) {
	dir := t.TempDir()

	// Exactly 1 MiB succeeds.
	exactSrc := filepath.Join(dir, "exact.key")
	exactDst := filepath.Join(dir, "exact.dst")
	exactData := bytes.Repeat([]byte("K"), 1<<20)
	if err := os.WriteFile(exactSrc, exactData, 0o600); err != nil {
		t.Fatal(err)
	}
	copied, err := copyExistingFile(exactSrc, exactDst)
	if err != nil || !copied {
		t.Fatalf("copyExistingFile(1 MiB) = (%v, %v), want (true, nil)", copied, err)
	}
	gotExact, err := os.ReadFile(exactDst)
	if err != nil || !bytes.Equal(gotExact, exactData) {
		t.Fatalf("exact copy content mismatch (len=%d, err=%v)", len(gotExact), err)
	}

	// 1 MiB + 1 byte fails explicitly with ErrPayloadTooLarge without creating dst.
	overSrc := filepath.Join(dir, "over.key")
	overDst := filepath.Join(dir, "over.dst")
	overData := bytes.Repeat([]byte("M"), (1<<20)+1)
	if err := os.WriteFile(overSrc, overData, 0o600); err != nil {
		t.Fatal(err)
	}
	copied, err = copyExistingFile(overSrc, overDst)
	if copied || !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("copyExistingFile(1 MiB + 1) = (%v, %v), want (false, ErrPayloadTooLarge)", copied, err)
	}
	if _, statErr := os.Lstat(overDst); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("overDst should not exist on oversized copy failure, statErr = %v", statErr)
	}

	// End-to-end: RestoreNewGroup with force=true refuses an oversized (> 1 MiB) master.key without overwriting it.
	ctx := context.Background()
	key := testKey(t, 0xe1)
	srcStore, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srcStore.Close() }()
	blob, hdr, err := CreateBytes(ctx, srcStore, "ns1", key, time.Date(2026, 12, 18, 7, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	bp := filepath.Join(t.TempDir(), formatBackupFilename(hdr.CreatedAt, "ns1"))
	if err := os.WriteFile(bp, blob, 0o600); err != nil {
		t.Fatal(err)
	}

	targetDir := t.TempDir()
	masterPath := filepath.Join(targetDir, "master.key")
	if err := os.WriteFile(masterPath, overData, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RestoreNewGroup(ctx, bp, key, targetDir, true); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("RestoreNewGroup(oversized master.key) err = %v, want ErrPayloadTooLarge", err)
	}
	stillThere, err := os.ReadFile(masterPath)
	if err != nil || !bytes.Equal(stillThere, overData) {
		t.Fatalf("oversized master.key was modified on failure (len=%d, err=%v)", len(stillThere), err)
	}
}

func TestAudit035BackupRestoreZonePreservesAndDiffsRRsetMeta(t *testing.T) {
	ctx := t.Context()
	key := testKey(t, 0x35)
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	z := "meta-bak.test."
	zn := mustName(t, z)
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceCLI,
		Items: []store.EditItem{
			{Key: store.ZoneKey(zn), Value: store.Value{Data: []byte(`{}`)}},
			{Key: store.RRsetKey(zn, zn, dns.TypeSOA), Value: store.Value{RRset: mustRRset(t, z, dns.TypeSOA, 3600, "ns1.meta-bak.test. hostmaster.meta-bak.test. 0 7200 3600 1209600 300")}},
			{Key: store.RRsetKey(zn, zn, dns.TypeNS), Value: store.Value{RRset: mustRRset(t, z, dns.TypeNS, 3600, "ns1.meta-bak.test.")}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	appName := mustName(t, "app."+z)
	appRR := mustRRset(t, "app."+z, dns.TypeA, 300, "192.0.2.1", "192.0.2.2")
	r1, err := st.CommitRRsets(ctx, "admin", store.SourceAPI, false, []store.RRsetEdit{{
		EditItem: store.EditItem{Key: store.RRsetKey(zn, appName, dns.TypeA), Value: store.Value{RRset: appRR}},
		Meta:     &store.RRsetMetaPatch{SetDisabled: true, Disabled: true, SetComment: true, Comment: "bak-comment", SetWeights: true, Weights: []uint32{4, 6}},
	}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	blob, hdr, err := CreateBytes(ctx, st, "ns1", key, time.Date(2026, 12, 26, 8, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	bp := filepath.Join(t.TempDir(), formatBackupFilename(hdr.CreatedAt, "ns1"))
	if err := os.WriteFile(bp, blob, 0o600); err != nil {
		t.Fatal(err)
	}

	// Mutate ONLY metadata (re-enable + change comment) while keeping identical RDATA.
	if _, err := st.CommitRRsets(ctx, "admin", store.SourceAPI, false, []store.RRsetEdit{{
		EditItem: store.EditItem{Key: store.RRsetKey(zn, appName, dns.TypeA), Base: r1.Version, Value: store.Value{RRset: appRR}},
		Meta:     &store.RRsetMetaPatch{SetDisabled: true, Disabled: false, SetComment: true, Comment: "changed"},
	}}, nil, nil); err != nil {
		t.Fatal(err)
	}

	// RestoreZone must detect the metadata-only diff and restore disabled=true, comment="bak-comment", weights=[4,6].
	res, err := RestoreZone(ctx, bp, key, st, z, "ops")
	if err != nil {
		t.Fatalf("RestoreZone: %v", err)
	}
	if res.ChangesApplied != 1 {
		t.Fatalf("RestoreZone ChangesApplied = %d, want 1", res.ChangesApplied)
	}
	got, err := st.Item(ctx, store.RRsetKey(zn, appName, dns.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	if got.Value.Meta == nil || !got.Value.Meta.Disabled || got.Value.Meta.Comment != "bak-comment" || !slices.Equal(got.Value.Meta.Weights, []uint32{4, 6}) {
		t.Fatalf("restored RRset meta = %+v, want disabled=true comment=bak-comment weights=[4,6]", got.Value.Meta)
	}
}

// Regression for task 057: validates FormatVersion=1 binary round-trip compatibility
// (CreateBytes <-> sealBackup <-> Verify/VerifyBytes/ReadBackupBytes), caller-slice
// immutability, O(1) chunk retention during Verify/RestoreZone/RestoreNewGroup over a
// multi-zone backup with multi-MiB history, zero-write rejection on tampered or corrupt
// payloads, and 0 orphan .tmp / .udns-restore-* artifacts left behind.
func TestVerifyAndRestoreZoneStreamingPeakAlloc(t *testing.T) {
	ctx := context.Background()
	srcDir := t.TempDir()
	src, err := store.Open(ctx, srcDir)
	if err != nil {
		t.Fatalf("store.Open(src): %v", err)
	}
	defer func() { _ = src.Close() }()

	targetZone := "target.stream.test."
	targetName := mustName(t, targetZone)
	targetZK := store.ZoneKey(targetName)
	lanData, err := store.EncodeViewData(store.ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}})
	if err != nil {
		t.Fatal(err)
	}

	// Seed target zone (default + named view + metadata + DNSSEC) plus accounts/tokens/TSIG.
	if _, err := src.Commit(ctx, store.Edit{
		Author: "alice",
		Source: store.SourceCLI,
		Items: []store.EditItem{
			{Key: targetZK, Value: store.Value{Data: []byte(`{"query_log":{"enabled":true}}`)}},
			{Key: store.RRsetKey(targetName, targetName, dns.TypeSOA), Value: store.Value{RRset: mustRRset(t, targetZone, dns.TypeSOA, 3600, "ns1.target.stream.test. hostmaster.target.stream.test. 0 7200 3600 1209600 300")}},
			{Key: store.RRsetKey(targetName, targetName, dns.TypeNS), Value: store.Value{RRset: mustRRset(t, targetZone, dns.TypeNS, 3600, "ns1.target.stream.test.")}},
			{Key: store.RRsetKey(targetName, mustName(t, "www."+targetZone), dns.TypeA), Value: store.Value{RRset: mustRRset(t, "www."+targetZone, dns.TypeA, 300, "192.0.2.10")}},
			{Key: store.ZoneViewKey(targetName, "lan"), Value: store.Value{Data: lanData}},
			{Key: store.RRsetViewKey(targetName, "lan", mustName(t, "www."+targetZone), dns.TypeA), Value: store.Value{RRset: mustRRset(t, "www."+targetZone, dns.TypeA, 300, "10.0.0.10")}},
			{Key: store.Key{Kind: store.KindAccount, Account: "alice"}, Value: store.Value{Data: []byte(`{"role":"admin"}`)}, Private: store.Private("stream-account-secret-057")},
			{Key: store.Key{Kind: store.KindToken, Account: "alice", ID: "tok1"}, Value: store.Value{Data: []byte(`{"name":"ci"}`)}, Private: store.Private("stream-token-secret-057")},
			{Key: store.Key{Kind: store.KindTSIGKey, Zone: targetName, Account: "alice", ID: "tsig1"}, Value: store.Value{Data: []byte(`{"alg":"hmac-sha256"}`)}, Private: store.Private("stream-tsig-secret-057")},
		},
	}); err != nil {
		t.Fatalf("seed target zone: %v", err)
	}
	appName := mustName(t, "app."+targetZone)
	if _, err := src.CommitRRsets(ctx, "alice", store.SourceAPI, false, []store.RRsetEdit{{
		EditItem: store.EditItem{
			Key:   store.RRsetKey(targetName, appName, dns.TypeA),
			Value: store.Value{RRset: mustRRset(t, "app."+targetZone, dns.TypeA, 300, "192.0.2.20")},
		},
		Meta: &store.RRsetMetaPatch{SetComment: true, Comment: "stream-target-meta"},
	}}, nil, nil); err != nil {
		t.Fatalf("seed target app RRset meta: %v", err)
	}

	// Enable DNSSEC on target zone to verify exact DS preservation after streaming RestoreNewGroup.
	priv, err := dnssec.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pub := priv.Public()
	dsBefore := pub.DS(targetName)
	d0, err := src.DNSSEC(targetZK)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := src.ChangeDNSSEC(ctx, store.DNSSECChange{
		Author: "alice",
		Source: store.SourceCLI,
		Zone:   targetZK,
		Base:   d0.Version,
		Action: store.EnableDNSSEC,
		NewKey: store.NewDNSSECKey{
			Algorithm: dnssec.Algorithm,
			PublicKey: pub.AppendData(nil),
			Private:   store.Private(priv.Secret()),
		},
	}); err != nil {
		t.Fatalf("EnableDNSSEC: %v", err)
	}

	// Seed 3 additional noise zones with large TXT records and repeated history mutations
	// so the backup spans >= 5 snapshot chunks and several MiB of non-target data + history.
	noiseZones := []string{"noise1.stream.test.", "noise2.stream.test.", "noise3.stream.test."}
	pad := strings.Repeat("n", 220)
	for zi, nz := range noiseZones {
		nn := mustName(t, nz)
		if _, err := src.Commit(ctx, store.Edit{
			Author: "alice",
			Source: store.SourceCLI,
			Items: []store.EditItem{
				{Key: store.ZoneKey(nn), Value: store.Value{Data: []byte(`{}`)}},
				{Key: store.RRsetKey(nn, nn, dns.TypeSOA), Value: store.Value{RRset: mustRRset(t, nz, dns.TypeSOA, 3600, "ns1."+nz+" hostmaster."+nz+" 0 7200 3600 1209600 300")}},
				{Key: store.RRsetKey(nn, nn, dns.TypeNS), Value: store.Value{RRset: mustRRset(t, nz, dns.TypeNS, 3600, "ns1."+nz)}},
			},
		}); err != nil {
			t.Fatalf("seed noise zone %s: %v", nz, err)
		}
		// 20 large TXT RRsets per noise zone + an update pass to generate multi-MiB history batches.
		for batchStart := 0; batchStart < 20; batchStart += 10 {
			var items []store.EditItem
			for i := batchStart; i < batchStart+10; i++ {
				owner := fmt.Sprintf("h%02d.%s", i, nz)
				texts := make([]string, 85)
				for j := range texts {
					texts[j] = fmt.Sprintf(`"v1-%d-%02d-%02d-%s"`, zi, i, j, pad)
				}
				items = append(items, store.EditItem{
					Key:   store.RRsetKey(nn, mustName(t, owner), dns.TypeTXT),
					Value: store.Value{RRset: mustRRset(t, owner, dns.TypeTXT, 300, texts...)},
				})
			}
			if _, err := src.Commit(ctx, store.Edit{Author: "alice", Source: store.SourceAPI, Items: items}); err != nil {
				t.Fatalf("seed noise zone %s batch %d: %v", nz, batchStart, err)
			}
		}
		// Mutate first 10 TXT RRsets in each noise zone to double batch history volume.
		var updates []store.EditItem
		for i := range 10 {
			owner := fmt.Sprintf("h%02d.%s", i, nz)
			k := store.RRsetKey(nn, mustName(t, owner), dns.TypeTXT)
			cur, err := src.Item(ctx, k)
			if err != nil {
				t.Fatal(err)
			}
			texts := make([]string, 85)
			for j := range texts {
				texts[j] = fmt.Sprintf(`"v2-%d-%02d-%02d-%s"`, zi, i, j, pad)
			}
			updates = append(updates, store.EditItem{
				Key:   k,
				Base:  cur.Version,
				Value: store.Value{RRset: mustRRset(t, owner, dns.TypeTXT, 300, texts...)},
			})
		}
		if _, err := src.Commit(ctx, store.Edit{Author: "alice", Source: store.SourceAPI, Items: updates}); err != nil {
			t.Fatalf("mutate noise zone %s: %v", nz, err)
		}
	}

	// 1. Create backup and verify FormatVersion=1 binary round-trip compatibility & immutability.
	key := testKey(t, 0x58)
	now := time.Date(2026, 12, 26, 3, 15, 0, 0, time.UTC)
	blob, hdr, err := CreateBytes(ctx, src, "ns-stream", key, now)
	if err != nil {
		t.Fatalf("CreateBytes: %v", err)
	}
	assertNoTmpFilesInDir(t, filepath.Join(srcDir, "tmp"))

	backupPath := filepath.Join(t.TempDir(), formatBackupFilename(hdr.CreatedAt, "ns-stream"))
	if err := os.WriteFile(backupPath, blob, 0o600); err != nil {
		t.Fatal(err)
	}

	blobBefore := bytes.Clone(blob)
	verifyBytesRes, err := VerifyBytes(blob, key)
	if err != nil {
		t.Fatalf("VerifyBytes: %v", err)
	}
	if !bytes.Equal(blob, blobBefore) {
		t.Fatal("VerifyBytes mutated caller slice")
	}
	verifyFileRes, err := Verify(backupPath, key)
	if err != nil {
		t.Fatalf("Verify(file): %v", err)
	}
	if *verifyFileRes != *verifyBytesRes {
		t.Fatalf("Verify(file) = %+v, want %+v", verifyFileRes, verifyBytesRes)
	}
	if verifyFileRes.FormatVersion != FormatVersion || verifyFileRes.ChunkCount < 5 || verifyFileRes.Zones != 5 { // 4 default zones + 1 named view
		t.Fatalf("unexpected VerifyResult on multi-zone backup: %+v", verifyFileRes)
	}

	// Cross-check binary FormatVersion=1 compatibility with legacy sealBackup <-> ReadBackupBytes.
	decoded, err := ReadBackupBytes(blob, key)
	if err != nil {
		t.Fatalf("ReadBackupBytes: %v", err)
	}
	if !bytes.Equal(blob, blobBefore) {
		t.Fatal("ReadBackupBytes mutated caller slice")
	}
	resealed, _, err := sealBackup(decoded.Chunks, FormatVersion, hdr.SchemaVersion, hdr.ServerName, key, hdr.CreatedAt)
	ClearDecodedBackup(decoded)
	if err != nil {
		t.Fatalf("sealBackup round-trip: %v", err)
	}
	resealedInfo, err := VerifyBytes(resealed, key)
	if err != nil {
		t.Fatalf("VerifyBytes(resealed): %v", err)
	}
	if resealedInfo.ChunkCount != verifyFileRes.ChunkCount ||
		resealedInfo.Zones != verifyFileRes.Zones ||
		resealedInfo.RRsets != verifyFileRes.RRsets ||
		resealedInfo.Accounts != verifyFileRes.Accounts ||
		resealedInfo.Batches != verifyFileRes.Batches {
		t.Fatalf("resealed summary mismatch: got %+v, want %+v", resealedInfo, verifyFileRes)
	}

	// 2. Prove O(1) chunk streaming in streamBackupFile + zoneExtractor:
	// - Each chunk's Private bytes are wiped before the next chunk arrives.
	// - zoneExtractor retains ONLY target.stream.test. records and discards all 3 noise zones and history.
	ext := newZoneExtractor(targetZK)
	var prevPriv []byte
	chunksVisited := 0
	if _, _, err := streamBackupFile(backupPath, key, currentSchemaVersion(), func(chunk store.SnapshotChunk) error {
		chunksVisited++
		if len(prevPriv) > 0 {
			for i, b := range prevPriv {
				if b != 0 {
					t.Fatalf("streamBackupFile did not zero previous chunk Private[%d]=%d before chunk %d", i, b, chunk.Seq)
				}
			}
			prevPriv = nil
		}
		for _, it := range chunk.Items {
			if len(it.Private) > 0 {
				prevPriv = it.Private
				break
			}
		}
		ext.addChunk(chunk)
		return nil
	}); err != nil {
		t.Fatalf("streamBackupFile: %v", err)
	}
	if chunksVisited != verifyFileRes.ChunkCount {
		t.Fatalf("chunksVisited = %d, want %d", chunksVisited, verifyFileRes.ChunkCount)
	}
	// target.stream.test. has only 4 default RRsets (SOA, NS, www A, app A) and 1 lan RRset (www A),
	// whereas the backup has 66+ RRsets across 4 zones plus dozens of large history batches.
	if len(ext.rawDefaultSets) != 4 || len(ext.rawViewSets["lan"]) != 1 || len(ext.rawViews) != 1 {
		t.Fatalf("zoneExtractor retained unexpected records: default=%d lan=%d views=%d",
			len(ext.rawDefaultSets), len(ext.rawViewSets["lan"]), len(ext.rawViews))
	}

	// 3. Streaming RestoreZone into a fresh live store restores ONLY target.stream.test.
	liveDir := t.TempDir()
	liveStore, err := store.Open(ctx, liveDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = liveStore.Close() }()

	zr, err := RestoreZone(ctx, backupPath, key, liveStore, targetZone, "ops-stream")
	if err != nil {
		t.Fatalf("RestoreZone: %v", err)
	}
	if !zr.Created || zr.RRsetsRestored != 5 {
		t.Fatalf("unexpected RestoreZoneResult: %+v", zr)
	}
	if _, ok := liveStore.ZoneInfo(targetZK); !ok {
		t.Fatal("target zone missing after streaming RestoreZone")
	}
	if gotApp, err := liveStore.Item(ctx, store.RRsetKey(targetName, appName, dns.TypeA)); err != nil ||
		gotApp.Value.Meta == nil || gotApp.Value.Meta.Comment != "stream-target-meta" {
		t.Fatalf("target app RRset meta not preserved: (%+v, %v)", gotApp.Value.Meta, err)
	}
	if _, err := liveStore.Item(ctx, store.RRsetViewKey(targetName, "lan", mustName(t, "www."+targetZone), dns.TypeA)); err != nil {
		t.Fatalf("target lan view override missing: %v", err)
	}
	for _, nz := range noiseZones {
		if _, ok := liveStore.ZoneInfo(store.ZoneKey(mustName(t, nz))); ok {
			t.Fatalf("unrelated noise zone %s leaked into RestoreZone target", nz)
		}
	}
	assertNoTmpFilesInDir(t, filepath.Join(liveDir, "tmp"))

	// 4. Zero-write rejection on valid-GCM backup carrying a corrupt payload (both RestoreZone & RestoreNewGroup).
	sealCorruptGzip := func(rawPlain []byte) string {
		t.Helper()
		var gzBuf bytes.Buffer
		w := gzip.NewWriter(&gzBuf)
		_, _ = w.Write(rawPlain)
		_ = w.Close()
		var nonce [NonceSize]byte
		_, _ = rand.Read(nonce[:])
		h := Header{
			FormatVersion: FormatVersion,
			SchemaVersion: currentSchemaVersion(),
			CreatedAt:     now,
			Nonce:         nonce,
			ServerName:    "ns-corrupt",
		}
		aad, err := encodeHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		block, _ := aes.NewCipher(key)
		gcm, _ := cipher.NewGCM(block)
		sealed := gcm.Seal(append([]byte(nil), aad...), nonce[:], gzBuf.Bytes(), aad)
		p := filepath.Join(t.TempDir(), "corrupt-valid-gcm.udnsbak")
		if err := os.WriteFile(p, sealed, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// Chunk 0 valid with Start=true, End=false; chunk 1 truncated -> fails during streaming decode.
	c0Bytes, err := store.MarshalWireSnapshot(store.SnapshotChunk{
		Seq:   0,
		Start: true,
		Items: []store.SnapshotItem{{
			Key:     targetZK,
			Version: store.Version{Time: 1, Server: 1},
			Value:   store.Value{Data: []byte(`{}`)},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var corruptPlain bytes.Buffer
	corruptPlain.Write([]byte{0, 0, 0, 2})                                       // 2 chunks
	corruptPlain.Write(binary.BigEndian.AppendUint32(nil, uint32(len(c0Bytes)))) //nolint:gosec // G115: c0Bytes is a small test chunk
	corruptPlain.Write(c0Bytes)
	corruptPlain.Write([]byte{0, 0, 0, 100, '{', '"'}) // truncated chunk 1
	corruptPath := sealCorruptGzip(corruptPlain.Bytes())

	untouchedDir := filepath.Join(t.TempDir(), "must-not-be-created")
	if _, err := RestoreNewGroup(ctx, corruptPath, key, untouchedDir, false); !errors.Is(err, ErrCorruptPayload) {
		t.Fatalf("RestoreNewGroup(corrupt payload) err = %v, want ErrCorruptPayload", err)
	}
	if _, err := os.Stat(untouchedDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("RestoreNewGroup created target dir despite corrupt payload: err=%v", err)
	}
	// RestoreZone also rejects corrupt backup without altering liveStore.
	beforeBatches, err := liveStore.Batches(ctx, liveStore.ServerID(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RestoreZone(ctx, corruptPath, key, liveStore, targetZone, "ops-corrupt"); !errors.Is(err, ErrCorruptPayload) {
		t.Fatalf("RestoreZone(corrupt payload) err = %v, want ErrCorruptPayload", err)
	}
	afterBatches, err := liveStore.Batches(ctx, liveStore.ServerID(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(afterBatches) != len(beforeBatches) {
		t.Fatalf("RestoreZone wrote batches despite corrupt payload: before=%d after=%d", len(beforeBatches), len(afterBatches))
	}

	// 5. Streaming RestoreNewGroup over the multi-zone, multi-chunk backup via SnapshotSpool.
	restoredDir := filepath.Join(t.TempDir(), "restored-stream")
	ngRes, err := RestoreNewGroup(ctx, backupPath, key, restoredDir, false)
	if err != nil {
		t.Fatalf("RestoreNewGroup(stream): %v", err)
	}
	if ngRes.NewServerID == 0 || ngRes.NewServerID == src.ServerID() {
		t.Fatalf("unexpected NewServerID = %s (src=%s)", ngRes.NewServerID, src.ServerID())
	}
	if ngRes.Info.ChunkCount != verifyFileRes.ChunkCount || ngRes.Info.Zones != verifyFileRes.Zones {
		t.Fatalf("RestoreNewGroup Info = %+v, want %+v", ngRes.Info, verifyFileRes)
	}

	// Confirm 0 leftover staging dirs or .tmp files in restoredDir.
	entries, err := os.ReadDir(restoredDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".udns-restore-") || strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("leftover restore staging artifact in %s: %s", restoredDir, e.Name())
		}
	}
	assertNoTmpFilesInDir(t, filepath.Join(restoredDir, "tmp"))

	// Open restored store and confirm all 4 zones, views, secrets, history, and exact DS match.
	restored, err := store.Open(ctx, restoredDir)
	if err != nil {
		t.Fatalf("store.Open(restored): %v", err)
	}
	defer func() { _ = restored.Close() }()

	if _, ok := restored.ZoneInfo(targetZK); !ok {
		t.Fatal("target zone missing after RestoreNewGroup")
	}
	for _, nz := range noiseZones {
		nn := mustName(t, nz)
		if _, ok := restored.ZoneInfo(store.ZoneKey(nn)); !ok {
			t.Fatalf("noise zone %s missing after RestoreNewGroup", nz)
		}
		if _, err := restored.Item(ctx, store.RRsetKey(nn, mustName(t, "h19."+nz), dns.TypeTXT)); err != nil {
			t.Fatalf("noise zone %s last TXT missing: %v", nz, err)
		}
	}
	dAfter, err := restored.DNSSEC(targetZK)
	if err != nil || len(dAfter.Keys) != 1 {
		t.Fatalf("restored DNSSEC = (%+v, %v)", dAfter, err)
	}
	pubAfter, err := dnssec.ParsePublicKey(dAfter.Keys[0].PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pubAfter.DS(targetName), dsBefore) {
		t.Fatalf("DS mismatch after streaming RestoreNewGroup: got %x, want %x", pubAfter.DS(targetName), dsBefore)
	}
	if p, err := restored.Private(ctx, store.Key{Kind: store.KindAccount, Account: "alice"}); err != nil || string(p.Reveal()) != "stream-account-secret-057" {
		t.Fatalf("restored account secret = (%q, %v)", string(p.Reveal()), err)
	}
	if p, err := restored.Private(ctx, store.Key{Kind: store.KindToken, Account: "alice", ID: "tok1"}); err != nil || string(p.Reveal()) != "stream-token-secret-057" {
		t.Fatalf("restored token secret = (%q, %v)", string(p.Reveal()), err)
	}
	if p, err := restored.Private(ctx, store.Key{Kind: store.KindTSIGKey, Zone: targetName, Account: "alice", ID: "tsig1"}); err != nil || string(p.Reveal()) != "stream-tsig-secret-057" {
		t.Fatalf("restored TSIG secret = (%q, %v)", string(p.Reveal()), err)
	}
	if _, err := restored.Item(ctx, store.RRsetViewKey(targetName, "lan", mustName(t, "www."+targetZone), dns.TypeA)); err != nil {
		t.Fatalf("restored target lan view override missing: %v", err)
	}
}

// seedPre0008LegacyStore creates a store containing zoneName with pre-0008 legacy
// ZoneData.RRsetMeta in KindZone and empty rrset.meta ("") on every RRset row.
func seedPre0008LegacyStore(t *testing.T, zoneName string, expTime time.Time) *store.Store {
	t.Helper()
	ctx := t.Context()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	zn := mustName(t, zoneName)
	disName := mustName(t, "dis."+zoneName)
	lbName := mustName(t, "lb."+zoneName)
	expName := mustName(t, "exp."+zoneName)
	svcName := mustName(t, "svc."+zoneName)
	plainName := mustName(t, "plain."+zoneName)

	legacyZD := store.ZoneData{
		ECSEnabled:      true,
		QueryLogEnabled: true,
		RRsetMeta: map[string]store.RRsetMeta{
			store.RRsetMetaKey(disName, dns.TypeA):     {Disabled: true, Comment: "legacy-disabled"},
			store.RRsetMetaKey(lbName, dns.TypeA):      {Comment: "legacy-weighted", Weights: []uint32{3, 7}},
			store.RRsetMetaKey(expName, dns.TypeA):     {ExpiresAt: &expTime},
			store.RRsetMetaKey(svcName, dns.TypeHTTPS): {AutoHints: true, Comment: "legacy-hints"},
		},
	}

	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin",
		Source: store.SourceCLI,
		Items: []store.EditItem{
			{Key: store.ZoneKey(zn), Value: store.Value{Data: store.EncodeZoneData(legacyZD)}},
			{Key: store.RRsetKey(zn, zn, dns.TypeSOA), Value: store.Value{RRset: mustRRset(t, zoneName, dns.TypeSOA, 3600, "ns1."+zoneName+" hostmaster."+zoneName+" 0 7200 3600 1209600 300")}},
			{Key: store.RRsetKey(zn, zn, dns.TypeNS), Value: store.Value{RRset: mustRRset(t, zoneName, dns.TypeNS, 3600, "ns1."+zoneName)}},
			{Key: store.RRsetKey(zn, disName, dns.TypeA), Value: store.Value{RRset: mustRRset(t, "dis."+zoneName, dns.TypeA, 300, "192.0.2.10")}},
			{Key: store.RRsetKey(zn, lbName, dns.TypeA), Value: store.Value{RRset: mustRRset(t, "lb."+zoneName, dns.TypeA, 300, "192.0.2.20", "192.0.2.21")}},
			{Key: store.RRsetKey(zn, expName, dns.TypeA), Value: store.Value{RRset: mustRRset(t, "exp."+zoneName, dns.TypeA, 60, "192.0.2.30")}},
			{Key: store.RRsetKey(zn, svcName, dns.TypeHTTPS), Value: store.Value{RRset: mustRRset(t, "svc."+zoneName, dns.TypeHTTPS, 300, `1 . alpn="h2"`)}},
			{Key: store.RRsetKey(zn, plainName, dns.TypeA), Value: store.Value{RRset: mustRRset(t, "plain."+zoneName, dns.TypeA, 300, "192.0.2.40")}},
		},
	}); err != nil {
		t.Fatalf("seed legacy zone %s: %v", zoneName, err)
	}

	// Sanity check: live store really uses legacy KindZone.rrset_meta with empty rrset.meta.
	zItem, err := st.Item(ctx, store.ZoneKey(zn))
	if err != nil || !hasLegacyRRsetMeta(zItem.Value.Data) {
		t.Fatalf("seeded zone missing legacy rrset_meta: data=%s err=%v", zItem.Value.Data, err)
	}
	disItem, err := st.Item(ctx, store.RRsetKey(zn, disName, dns.TypeA))
	if err != nil || disItem.Value.Meta == nil || !disItem.Value.Meta.Disabled || (disItem.Value.Raw != nil && len(disItem.Value.Raw.Meta) > 0) {
		t.Fatalf("seeded dis RRset should rely on legacy fallback only: meta=%+v rawMeta=%q err=%v",
			disItem.Value.Meta, disItem.Value.Raw.Meta, err)
	}
	if r := st.Zones().Find(zn, dns.TypeA).Lookup(disName, dns.TypeA); r.Kind != dns.NoName {
		t.Fatalf("seeded disabled RRset leaked into DNS before restore: %v", r.Kind)
	}
	return st
}

// sealPre0008Backup exports st and seals a schema-7 FormatVersion=1 backup file, asserting
// that KindZone carries legacy "rrset_meta" and every SnapshotRRset carries empty meta.
func sealPre0008Backup(t *testing.T, st *store.Store, key []byte, now time.Time) string {
	t.Helper()
	ctx := t.Context()
	var chunks []store.SnapshotChunk
	if err := st.ExportSnapshot(ctx, func(c store.SnapshotChunk) error {
		chunks = append(chunks, c)
		return nil
	}); err != nil {
		t.Fatalf("ExportSnapshot: %v", err)
	}
	sawLegacyZone := false
	for _, c := range chunks {
		for _, it := range c.Items {
			if it.Key.Kind == store.KindZone && it.Key.View == "" && hasLegacyRRsetMeta(it.Value.Data) {
				sawLegacyZone = true
			}
		}
		for _, rr := range c.RRsets {
			if rr.Value.Meta != nil || (rr.Value.Raw != nil && len(rr.Value.Raw.Meta) > 0) {
				t.Fatalf("pre-0008 snapshot RRset %s unexpectedly carries native meta", rr.Key)
			}
		}
	}
	if !sawLegacyZone {
		t.Fatal("pre-0008 snapshot missing legacy KindZone rrset_meta")
	}
	blob, _, err := sealBackup(chunks, FormatVersion, 7, "ns-pre0008", key, now)
	if err != nil {
		t.Fatalf("sealBackup(schema=7): %v", err)
	}
	bp := filepath.Join(t.TempDir(), "pre0008.udnsbak")
	if err := os.WriteFile(bp, blob, 0o600); err != nil {
		t.Fatal(err)
	}
	return bp
}

func TestRestoreNewGroupMigratesPre0008RRsetMeta(t *testing.T) {
	ctx := t.Context()
	key := testKey(t, 0x71)
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	past := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)

	const z = "legacy-ng.test."
	src := seedPre0008LegacyStore(t, z, past)
	bp := sealPre0008Backup(t, src, key, now)

	targetDir := filepath.Join(t.TempDir(), "restored-ng")
	if _, err := RestoreNewGroup(ctx, bp, key, targetDir, false); err != nil {
		t.Fatalf("RestoreNewGroup(pre-0008): %v", err)
	}

	restored, err := store.Open(ctx, targetDir)
	if err != nil {
		t.Fatalf("store.Open(restored): %v", err)
	}
	defer func() { _ = restored.Close() }()

	zn := mustName(t, z)
	disName := mustName(t, "dis."+z)
	lbName := mustName(t, "lb."+z)
	expName := mustName(t, "exp."+z)
	svcName := mustName(t, "svc."+z)
	plainName := mustName(t, "plain."+z)

	// 1. KindZone must have "rrset_meta" stripped while keeping other zone options.
	zItem, err := restored.Item(ctx, store.ZoneKey(zn))
	if err != nil {
		t.Fatalf("read restored KindZone: %v", err)
	}
	if hasLegacyRRsetMeta(zItem.Value.Data) || bytes.Contains(zItem.Value.Data, []byte(`"rrset_meta"`)) {
		t.Fatalf("restored KindZone still contains legacy rrset_meta: %s", zItem.Value.Data)
	}
	zd := store.ParseZoneData(zItem.Value.Data)
	if !zd.ECSEnabled || !zd.QueryLogEnabled {
		t.Fatalf("restored KindZone lost options: %+v", zd)
	}
	zVerBeforePurge := zItem.Version

	// 2. Every annotated RRset must have native rrset.meta populated in SQLite.
	disGot, err := restored.Item(ctx, store.RRsetKey(zn, disName, dns.TypeA))
	if err != nil || disGot.Value.Raw == nil || len(disGot.Value.Raw.Meta) == 0 ||
		disGot.Value.Meta == nil || !disGot.Value.Meta.Disabled || disGot.Value.Meta.Comment != "legacy-disabled" {
		t.Fatalf("migrated dis RRset = (meta=%+v raw=%q err=%v)", disGot.Value.Meta, disGot.Value.Raw.Meta, err)
	}
	lbGot, err := restored.Item(ctx, store.RRsetKey(zn, lbName, dns.TypeA))
	if err != nil || lbGot.Value.Raw == nil || len(lbGot.Value.Raw.Meta) == 0 ||
		lbGot.Value.Meta == nil || lbGot.Value.Meta.Comment != "legacy-weighted" || !slices.Equal(lbGot.Value.Meta.Weights, []uint32{3, 7}) {
		t.Fatalf("migrated lb RRset = (meta=%+v raw=%q err=%v)", lbGot.Value.Meta, lbGot.Value.Raw.Meta, err)
	}
	expGot, err := restored.Item(ctx, store.RRsetKey(zn, expName, dns.TypeA))
	if err != nil || expGot.Value.Raw == nil || len(expGot.Value.Raw.Meta) == 0 ||
		expGot.Value.Meta == nil || expGot.Value.Meta.ExpiresAt == nil || !expGot.Value.Meta.ExpiresAt.Equal(past) {
		t.Fatalf("migrated exp RRset = (meta=%+v raw=%q err=%v)", expGot.Value.Meta, expGot.Value.Raw.Meta, err)
	}
	svcGot, err := restored.Item(ctx, store.RRsetKey(zn, svcName, dns.TypeHTTPS))
	if err != nil || svcGot.Value.Raw == nil || len(svcGot.Value.Raw.Meta) == 0 ||
		svcGot.Value.Meta == nil || !svcGot.Value.Meta.AutoHints || svcGot.Value.Meta.Comment != "legacy-hints" {
		t.Fatalf("migrated svc RRset = (meta=%+v raw=%q err=%v)", svcGot.Value.Meta, svcGot.Value.Raw.Meta, err)
	}
	plainGot, err := restored.Item(ctx, store.RRsetKey(zn, plainName, dns.TypeA))
	if err != nil || plainGot.Value.Meta != nil || (plainGot.Value.Raw != nil && len(plainGot.Value.Raw.Meta) > 0) {
		t.Fatalf("plain RRset unexpectedly got meta: meta=%+v raw=%q err=%v", plainGot.Value.Meta, plainGot.Value.Raw.Meta, err)
	}

	// 3. Disabled RRset must NOT be served in DNS, plain RRset IS served, and WeightedPool is compiled.
	servedZ := restored.Zones().Find(zn, dns.TypeA)
	if servedZ == nil {
		t.Fatal("restored zone missing from served snapshot")
	}
	if r := servedZ.Lookup(disName, dns.TypeA); r.Kind != dns.NoName {
		t.Fatalf("disabled RRset leaked into DNS after RestoreNewGroup: %v", r.Kind)
	}
	if r := servedZ.Lookup(plainName, dns.TypeA); r.Kind != dns.Found {
		t.Fatalf("plain RRset missing from DNS after RestoreNewGroup: %v", r.Kind)
	}
	if pool := restored.ServedSnapshot().WeightedPool(servedZ, lbName, dns.TypeA); pool == nil || pool.TotalWeight() != 10 {
		t.Fatalf("migrated WeightedPool = %v, want total weight 10", pool)
	}

	// 4. PurgeExpiredRRsets must purge exp via native rrset.meta without mutating KindZone.Version.
	purged, err := restored.PurgeExpiredRRsets(ctx, now)
	if err != nil || purged != 1 {
		t.Fatalf("PurgeExpiredRRsets after RestoreNewGroup: purged=%d err=%v", purged, err)
	}
	if _, err := restored.Item(ctx, store.RRsetKey(zn, expName, dns.TypeA)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expired RRset still present after purge: err=%v", err)
	}
	zAfterPurge, err := restored.Item(ctx, store.ZoneKey(zn))
	if err != nil || zAfterPurge.Version != zVerBeforePurge {
		t.Fatalf("PurgeExpiredRRsets mutated KindZone.Version: %s -> %s (err=%v)", zVerBeforePurge, zAfterPurge.Version, err)
	}

	// 5. ExportSnapshot from restored store emits migrated format (no legacy KindZone.rrset_meta).
	if err := restored.ExportSnapshot(ctx, func(c store.SnapshotChunk) error {
		for _, it := range c.Items {
			if it.Key.Kind == store.KindZone && hasLegacyRRsetMeta(it.Value.Data) {
				t.Fatalf("exported KindZone still contains rrset_meta: %s", it.Value.Data)
			}
		}
		for _, rr := range c.RRsets {
			if rr.Key.Name.Equal(disName) && rr.Key.Type == dns.TypeA {
				if rr.Value.Meta == nil || !rr.Value.Meta.Disabled || rr.Value.Raw == nil || len(rr.Value.Raw.Meta) == 0 {
					t.Fatalf("exported dis RRset missing native meta: %+v", rr.Value)
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("ExportSnapshot(restored): %v", err)
	}
}

func TestRestoreZoneOverLegacyRRsetMetaPreservesDisabled(t *testing.T) {
	// Unit-check structural JSON detection for hasLegacyRRsetMeta (no substring false positives).
	if !hasLegacyRRsetMeta(json.RawMessage(`{"rrset_meta":{"a.test./A":{"disabled":true}}}`)) {
		t.Fatal("hasLegacyRRsetMeta returned false for top-level rrset_meta key")
	}
	if hasLegacyRRsetMeta(json.RawMessage(`{"note":"mentions \"rrset_meta\" in a string value"}`)) {
		t.Fatal("hasLegacyRRsetMeta false positive on string value containing rrset_meta")
	}
	if hasLegacyRRsetMeta(json.RawMessage(`{}`)) || hasLegacyRRsetMeta(json.RawMessage(`{"rrset_meta":`)) {
		t.Fatal("hasLegacyRRsetMeta returned true on empty or malformed JSON")
	}

	ctx := t.Context()
	key := testKey(t, 0x72)
	now := time.Date(2026, 12, 26, 13, 0, 0, 0, time.UTC)
	future := time.Date(2030, 6, 1, 0, 0, 0, 0, time.UTC)
	const z = "legacy-rz.test."
	zn := mustName(t, z)
	disName := mustName(t, "dis."+z)
	lbName := mustName(t, "lb."+z)
	expName := mustName(t, "exp."+z)
	svcName := mustName(t, "svc."+z)
	plainName := mustName(t, "plain."+z)

	verifyMigratedLiveZone := func(t *testing.T, label string, st *store.Store) {
		t.Helper()
		zItem, err := st.Item(ctx, store.ZoneKey(zn))
		if err != nil {
			t.Fatalf("%s: read KindZone: %v", label, err)
		}
		if hasLegacyRRsetMeta(zItem.Value.Data) || bytes.Contains(zItem.Value.Data, []byte(`"rrset_meta"`)) {
			t.Fatalf("%s: KindZone still contains legacy rrset_meta: %s", label, zItem.Value.Data)
		}
		if !store.ParseZoneData(zItem.Value.Data).ECSEnabled {
			t.Fatalf("%s: KindZone lost ecs_enabled: %s", label, zItem.Value.Data)
		}

		disGot, err := st.Item(ctx, store.RRsetKey(zn, disName, dns.TypeA))
		if err != nil || disGot.Value.Raw == nil || len(disGot.Value.Raw.Meta) == 0 ||
			disGot.Value.Meta == nil || !disGot.Value.Meta.Disabled || disGot.Value.Meta.Comment != "legacy-disabled" {
			t.Fatalf("%s: dis RRset lost meta: meta=%+v raw=%q err=%v", label, disGot.Value.Meta, disGot.Value.Raw.Meta, err)
		}
		lbGot, err := st.Item(ctx, store.RRsetKey(zn, lbName, dns.TypeA))
		if err != nil || lbGot.Value.Raw == nil || len(lbGot.Value.Raw.Meta) == 0 ||
			lbGot.Value.Meta == nil || lbGot.Value.Meta.Comment != "legacy-weighted" || !slices.Equal(lbGot.Value.Meta.Weights, []uint32{3, 7}) {
			t.Fatalf("%s: lb RRset lost meta: meta=%+v raw=%q err=%v", label, lbGot.Value.Meta, lbGot.Value.Raw.Meta, err)
		}
		expGot, err := st.Item(ctx, store.RRsetKey(zn, expName, dns.TypeA))
		if err != nil || expGot.Value.Raw == nil || len(expGot.Value.Raw.Meta) == 0 ||
			expGot.Value.Meta == nil || expGot.Value.Meta.ExpiresAt == nil || !expGot.Value.Meta.ExpiresAt.Equal(future) {
			t.Fatalf("%s: exp RRset lost meta: meta=%+v raw=%q err=%v", label, expGot.Value.Meta, expGot.Value.Raw.Meta, err)
		}
		svcGot, err := st.Item(ctx, store.RRsetKey(zn, svcName, dns.TypeHTTPS))
		if err != nil || svcGot.Value.Raw == nil || len(svcGot.Value.Raw.Meta) == 0 ||
			svcGot.Value.Meta == nil || !svcGot.Value.Meta.AutoHints || svcGot.Value.Meta.Comment != "legacy-hints" {
			t.Fatalf("%s: svc RRset lost meta: meta=%+v raw=%q err=%v", label, svcGot.Value.Meta, svcGot.Value.Raw.Meta, err)
		}
		plainGot, err := st.Item(ctx, store.RRsetKey(zn, plainName, dns.TypeA))
		if err != nil || plainGot.Value.Meta != nil || (plainGot.Value.Raw != nil && len(plainGot.Value.Raw.Meta) > 0) {
			t.Fatalf("%s: plain RRset unexpectedly got meta: meta=%+v raw=%q err=%v", label, plainGot.Value.Meta, plainGot.Value.Raw.Meta, err)
		}

		servedZ := st.Zones().Find(zn, dns.TypeA)
		if servedZ == nil {
			t.Fatalf("%s: zone missing from served snapshot", label)
		}
		if r := servedZ.Lookup(disName, dns.TypeA); r.Kind != dns.NoName {
			t.Fatalf("%s: disabled RRset was silently re-enabled in DNS: %v", label, r.Kind)
		}
		if r := servedZ.Lookup(plainName, dns.TypeA); r.Kind != dns.Found {
			t.Fatalf("%s: plain RRset missing from DNS: %v", label, r.Kind)
		}
		if pool := st.ServedSnapshot().WeightedPool(servedZ, lbName, dns.TypeA); pool == nil || pool.TotalWeight() != 10 {
			t.Fatalf("%s: WeightedPool = %v, want total weight 10", label, pool)
		}
	}

	// Build a pre-0008 backup (schema 7, KindZone.rrset_meta, rrset.meta == "").
	livePre := seedPre0008LegacyStore(t, z, future)
	pre0008Path := sealPre0008Backup(t, livePre, key, now)

	// Subcase A: RestoreZone with pre-0008 backup onto live legacy zone with IDENTICAL RRsets & metadata.
	resA, err := RestoreZone(ctx, pre0008Path, key, livePre, z, "ops-pre0008")
	if err != nil {
		t.Fatalf("RestoreZone(pre-0008 over legacy live): %v", err)
	}
	if resA.Created || resA.ChangesApplied != 5 { // 4 backfilled RRsets + 1 KindZone strip
		t.Fatalf("unexpected RestoreZone(pre-0008) result: %+v", resA)
	}
	verifyMigratedLiveZone(t, "pre-0008 over legacy", livePre)

	// Immediate re-run must be a clean no-op.
	if noop, err := RestoreZone(ctx, pre0008Path, key, livePre, z, "ops-noop"); err != nil || noop.ChangesApplied != 0 || len(noop.Batches) != 0 {
		t.Fatalf("expected no-op re-restore after migration, got (%+v, %v)", noop, err)
	}

	// Create a modern post-0008 backup from the migrated livePre store (native rrset.meta, no KindZone.rrset_meta).
	modernBlob, modernHdr, err := CreateBytes(ctx, livePre, "ns-modern", key, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("CreateBytes(modern): %v", err)
	}
	modernPath := filepath.Join(t.TempDir(), formatBackupFilename(modernHdr.CreatedAt, "ns-modern"))
	if err := os.WriteFile(modernPath, modernBlob, 0o600); err != nil {
		t.Fatal(err)
	}

	// Subcase B: RestoreZone with post-0008 backup onto a fresh live legacy zone with IDENTICAL RRsets & metadata.
	liveModern := seedPre0008LegacyStore(t, z, future)
	resB, err := RestoreZone(ctx, modernPath, key, liveModern, z, "ops-modern")
	if err != nil {
		t.Fatalf("RestoreZone(post-0008 over legacy live): %v", err)
	}
	if resB.Created || resB.ChangesApplied != 5 {
		t.Fatalf("unexpected RestoreZone(post-0008) result: %+v", resB)
	}
	verifyMigratedLiveZone(t, "post-0008 over legacy", liveModern)

	// Subcase C: Multi-batch RestoreZone over live legacy zone (KindZone strip deferred after RRset backfills).
	origBudget := restoreBatchBytesLimit
	restoreBatchBytesLimit = 450
	t.Cleanup(func() { restoreBatchBytesLimit = origBudget })

	liveMulti := seedPre0008LegacyStore(t, z, future)
	resC, err := RestoreZone(ctx, modernPath, key, liveMulti, z, "ops-multi")
	if err != nil {
		t.Fatalf("RestoreZone(multi-batch over legacy live): %v", err)
	}
	if resC.Created || resC.ChangesApplied != 5 || len(resC.Batches) < 2 {
		t.Fatalf("expected multi-batch backfill restore, got %+v", resC)
	}
	verifyMigratedLiveZone(t, "multi-batch over legacy", liveMulti)
}

func TestBackupAndRestoreAfterMasterKeyRotationAndDNSSECImport(t *testing.T) {
	ctx := t.Context()
	key := testKey(t, 0x73)
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)

	srcDir := t.TempDir()
	src, err := store.Open(ctx, srcDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = src.Close() }()

	zn := mustName(t, "imported.test.")
	zk := store.ZoneKey(zn)
	soa := mustRRset(t, "imported.test.", dns.TypeSOA, 300, "ns1.imported.test. hostmaster.imported.test. 0 3600 600 86400 300")
	ns := mustRRset(t, "imported.test.", dns.TypeNS, 300, "ns1.imported.test.")
	if _, err := src.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceWeb,
		Items: []store.EditItem{
			{Key: zk, Value: store.Value{Data: []byte(`{}`)}},
			{Key: store.RRsetKey(zn, zn, dns.TypeSOA), Value: store.Value{RRset: soa}},
			{Key: store.RRsetKey(zn, zn, dns.TypeNS), Value: store.Value{RRset: ns}},
		},
	}); err != nil {
		t.Fatalf("seed zone: %v", err)
	}

	importedKey, err := dnssec.GenerateKeyWithAlgorithm(dnssec.AlgED25519, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer importedKey.Clear()
	wantDS := importedKey.Public().DS(zn)

	d0, err := src.DNSSEC(zk)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := src.ChangeDNSSEC(ctx, store.DNSSECChange{
		Author:             "admin",
		Source:             store.SourceAPI,
		Zone:               zk,
		Base:               d0.Version,
		Action:             store.ImportDNSSEC,
		ImportedKey:        importedKey,
		DSAlreadyPublished: true,
	}); err != nil {
		t.Fatalf("ImportDNSSEC: %v", err)
	}

	if _, err := src.RotateMasterKey(ctx, nil, nil); err != nil {
		t.Fatalf("RotateMasterKey: %v", err)
	}

	blob, hdr, err := CreateBytes(ctx, src, "ns1", key, now)
	if err != nil {
		t.Fatalf("CreateBytes after RotateMasterKey: %v", err)
	}
	bakPath := filepath.Join(t.TempDir(), formatBackupFilename(hdr.CreatedAt, "ns1"))
	if err := os.WriteFile(bakPath, blob, 0o600); err != nil {
		t.Fatal(err)
	}

	targetDir := t.TempDir()
	if _, err := RestoreNewGroup(ctx, bakPath, key, targetDir, false); err != nil {
		t.Fatalf("RestoreNewGroup: %v", err)
	}
	restored, err := store.Open(ctx, targetDir)
	if err != nil {
		t.Fatalf("Open restored store: %v", err)
	}
	defer func() { _ = restored.Close() }()

	dAfter, err := restored.DNSSEC(zk)
	if err != nil || dAfter.State != store.DNSSECActive || len(dAfter.Keys) != 1 {
		t.Fatalf("restored DNSSEC = (%+v, %v), want Active with 1 key", dAfter, err)
	}
	meta, priv, err := restored.DNSSECKeyPrivate(ctx, zk, dAfter.Keys[0].ID)
	if err != nil {
		t.Fatalf("restored DNSSECKeyPrivate: %v", err)
	}
	defer clear(priv)
	parsed, err := dnssec.ParsePrivateKeyWithAlgorithm(meta.Algorithm, priv.Reveal())
	if err != nil {
		t.Fatalf("ParsePrivateKeyWithAlgorithm: %v", err)
	}
	defer parsed.Clear()
	if !bytes.Equal(parsed.Public().DS(zn), wantDS) {
		t.Fatal("restored imported DNSSEC key DS mismatch")
	}
}
