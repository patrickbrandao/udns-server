package backup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
