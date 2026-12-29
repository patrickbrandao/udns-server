package backup

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestMultitenancyBackupVerifyAndRestore(t *testing.T) {
	ctx := context.Background()
	src, _, _ := newPopulatedStore(t)

	z := mustName(t, "example.test.")

	// Assign tenant_id to zone example.test.
	zi, ok := src.ZoneInfo(store.ZoneKey(z))
	if !ok {
		t.Fatal("example.test. missing")
	}
	if _, err := src.SetZoneOptions(ctx, store.ZoneOptionsChange{
		Author: "alice", Source: store.SourceAPI, Zone: store.ZoneKey(z), Base: zi.Version,
		SetTenantID: true, TenantID: "acme",
	}); err != nil {
		t.Fatalf("SetZoneOptions tenant_id: %v", err)
	}

	// Create a Record Group belonging to tenant "acme".
	grpRes, err := src.CreateRecordGroup(ctx, store.CreateRecordGroupRequest{
		Author: "alice", Source: store.SourceAPI, Name: "acme-web", Description: "Acme web", TenantID: "acme",
	})
	if err != nil {
		t.Fatalf("CreateRecordGroup: %v", err)
	}

	// Create all 4 F19 multi-tenant kinds: KindTenant, KindTenantMember, KindScopedPermission, KindGroupPermission.
	scopedKey := store.ScopedPermissionKey(z, "alice")
	groupPermKey := store.GroupPermissionKey("alice", "acme-web")
	tenantKey := store.TenantKey("acme")
	memberKey := store.TenantMemberKey("alice", "acme")
	secondTenantKey := store.TenantKey("beta")

	if _, err := src.Commit(ctx, store.Edit{
		Author: "alice", Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: scopedKey, Value: store.Value{Data: json.RawMessage(`{"views_mode":"explicit","views":{"internal":"editor"}}`)}},
			{Key: groupPermKey, Value: store.Value{Data: json.RawMessage(`{"role":"group_admin"}`)}},
			{Key: tenantKey, Value: store.Value{Data: json.RawMessage(`{"name":"Acme Corp","max_zones":50}`)}},
			{Key: secondTenantKey, Value: store.Value{Data: json.RawMessage(`{"name":"Beta LLC"}`)}},
			{Key: memberKey, Value: store.Value{Data: json.RawMessage(`{"role":"tenant_admin"}`)}},
		},
	}); err != nil {
		t.Fatalf("commit multi-tenant items: %v", err)
	}

	// Create, verify, and restore encrypted backup.
	key := testKey(t, 0x88)
	now := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	backupData, hdr, err := CreateBytes(ctx, src, "ns1", key, now)
	if err != nil {
		t.Fatalf("CreateBytes: %v", err)
	}
	backupPath := filepath.Join(t.TempDir(), formatBackupFilename(hdr.CreatedAt, "ns1"))
	if err := os.WriteFile(backupPath, backupData, 0o600); err != nil {
		t.Fatal(err)
	}

	ver, err := Verify(backupPath, key)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if ver.Tenants != 2 {
		t.Fatalf("VerifyResult.Tenants = %d, want 2", ver.Tenants)
	}
	if ver.RecordGroups != 1 {
		t.Fatalf("VerifyResult.RecordGroups = %d, want 1", ver.RecordGroups)
	}

	targetDir := filepath.Join(t.TempDir(), "restored-mt")
	if _, err := RestoreNewGroup(ctx, backupPath, key, targetDir, false); err != nil {
		t.Fatalf("RestoreNewGroup: %v", err)
	}

	restored, err := store.Open(ctx, targetDir)
	if err != nil {
		t.Fatalf("store.Open(restored): %v", err)
	}
	defer func() { _ = restored.Close() }()

	// Verify all 4 new kinds and TenantID fields survived restore identically.
	for _, k := range []store.Key{scopedKey, groupPermKey, tenantKey, secondTenantKey, memberKey} {
		want, err := src.Item(ctx, k)
		if err != nil {
			t.Fatalf("src Item(%s): %v", k, err)
		}
		got, err := restored.Item(ctx, k)
		if err != nil {
			t.Fatalf("restored Item(%s): %v", k, err)
		}
		if got.Version != want.Version || string(got.Value.Data) != string(want.Value.Data) {
			t.Fatalf("restored %s mismatch: got (%v, %s), want (%v, %s)",
				k, got.Version, got.Value.Data, want.Version, want.Value.Data)
		}
	}

	rzi, ok := restored.ZoneInfo(store.ZoneKey(z))
	if !ok || rzi.TenantID != "acme" {
		t.Fatalf("restored ZoneInfo.TenantID = %q (ok=%v), want acme", rzi.TenantID, ok)
	}
	rgi, ok := restored.RecordGroup("acme-web")
	if !ok || rgi.TenantID != "acme" {
		t.Fatalf("restored RecordGroupInfo.TenantID = %q (ok=%v), want acme", rgi.TenantID, ok)
	}
	zones, rrsets, groups := restored.TenantResourceCounts("acme")
	if zones != 1 || rrsets < 2 || groups != 1 {
		t.Fatalf("restored TenantResourceCounts(acme) = (%d, %d, %d), want (1, >=2, 1)", zones, rrsets, groups)
	}

	// Verify owner lineage survived restore: deleting acme-web voids KindGroupPermission,
	// and deleting alice voids KindScopedPermission and KindTenantMember!
	if _, err := restored.DeleteRecordGroup(ctx, store.DeleteRecordGroupRequest{
		Author: "alice", Source: store.SourceAPI, Name: "acme-web", Base: grpRes.Version,
	}); err != nil {
		t.Fatalf("DeleteRecordGroup after restore: %v", err)
	}
	if _, err := restored.Item(ctx, groupPermKey); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("KindGroupPermission not voided after deleting group on restored store: %v", err)
	}

	aliceItem, err := restored.Item(ctx, store.Key{Kind: store.KindAccount, Account: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restored.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.Key{Kind: store.KindAccount, Account: "alice"}, Base: aliceItem.Version}},
	}); err != nil {
		t.Fatalf("delete alice after restore: %v", err)
	}
	for _, k := range []store.Key{scopedKey, memberKey} {
		if _, err := restored.Item(ctx, k); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("%s not voided after deleting account on restored store: %v", k, err)
		}
	}
	if _, err := restored.Item(ctx, tenantKey); err != nil {
		t.Fatalf("KindTenant should remain after account deletion: %v", err)
	}
}
