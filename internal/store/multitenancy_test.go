package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func mustCommitZone(t *testing.T, s *Store, zoneName string) Result {
	t.Helper()
	z := name(zoneName)
	soa := makeRRset(t, zoneName, dns.TypeSOA, 3600, "ns1."+zoneName+" hostmaster."+zoneName+" 1 3600 600 86400 300")
	ns := makeRRset(t, zoneName, dns.TypeNS, 3600, "ns1."+zoneName)
	res, err := s.Commit(t.Context(), Edit{
		Author: "admin",
		Source: SourceAPI,
		Items: []EditItem{
			{Key: ZoneKey(z), Value: Value{Data: json.RawMessage(`{}`)}},
			{Key: RRsetKey(z, z, dns.TypeSOA), Value: Value{RRset: &soa}},
			{Key: RRsetKey(z, z, dns.TypeNS), Value: Value{RRset: &ns}},
		},
	})
	if err != nil {
		t.Fatalf("create zone %s: %v", zoneName, err)
	}
	return res
}

func makeRRset(t *testing.T, owner string, typ dns.Type, ttl uint32, records ...string) dns.RRset {
	t.Helper()
	n := name(owner)
	data := make([][]byte, len(records))
	for i, r := range records {
		b, err := dns.ParseData(typ, r, dns.Name{})
		if err != nil {
			t.Fatalf("ParseData(%s, %q): %v", typ, r, err)
		}
		data[i] = b
	}
	set, err := dns.NewRRset(n, typ, ttl, data)
	if err != nil {
		t.Fatalf("NewRRset(%s, %s): %v", owner, typ, err)
	}
	return set
}

func mustCommitAccount(t *testing.T, s *Store, account string) Result {
	t.Helper()
	res, err := s.Commit(t.Context(), Edit{
		Author: "admin",
		Source: SourceAPI,
		Items: []EditItem{{
			Key:     Key{Kind: KindAccount, Account: account},
			Value:   Value{Data: json.RawMessage(`{"role":"user"}`)},
			Private: Private("hash-" + account),
		}},
	})
	if err != nil {
		t.Fatalf("create account %s: %v", account, err)
	}
	return res
}

func TestMultitenancyKeysValidationAndProtocolVersions(t *testing.T) {
	// ValidTenantSlug boundary cases: ^[a-z0-9][a-z0-9_-]{0,62}$
	validSlugs := []string{"a", "0", "acme", "default", "client-01_prod", strings.Repeat("a", 63)}
	for _, slug := range validSlugs {
		if !ValidTenantSlug(slug) {
			t.Errorf("ValidTenantSlug(%q) = false, want true", slug)
		}
	}
	invalidSlugs := []string{
		"", "-acme", "_acme", "Acme", "ACME", "acme.com", "acme/1", "acme 1",
		strings.Repeat("a", 64), "acme\x00", "açme",
	}
	for _, slug := range invalidSlugs {
		if ValidTenantSlug(slug) {
			t.Errorf("ValidTenantSlug(%q) = true, want false", slug)
		}
	}

	z := name("Example.COM.")
	sp := ScopedPermissionKey(z, "alice")
	if sp.Kind != KindScopedPermission || sp.Zone != name("example.com.") || sp.Account != "alice" || sp.View != "" {
		t.Fatalf("ScopedPermissionKey = %+v", sp)
	}
	if !strings.Contains(sp.String(), "scoped-permission") || !strings.Contains(sp.String(), "alice") {
		t.Fatalf("ScopedPermissionKey.String() = %q", sp.String())
	}
	if owners := sp.owners(); len(owners) != 2 || owners[0] != ZoneKey(z) || owners[1] != (Key{Kind: KindAccount, Account: "alice"}) {
		t.Fatalf("ScopedPermissionKey.owners() = %+v", owners)
	}

	gp := GroupPermissionKey("alice", "std-site-01")
	if gp.Kind != KindGroupPermission || gp.Account != "alice" || gp.ID != "std-site-01" {
		t.Fatalf("GroupPermissionKey = %+v", gp)
	}
	if owners := gp.owners(); len(owners) != 2 || owners[0] != (Key{Kind: KindAccount, Account: "alice"}) || owners[1] != RecordGroupKey("std-site-01") {
		t.Fatalf("GroupPermissionKey.owners() = %+v", owners)
	}

	tk := TenantKey("acme")
	if tk.Kind != KindTenant || tk.ID != "acme" || len(tk.owners()) != 0 {
		t.Fatalf("TenantKey = %+v owners=%+v", tk, tk.owners())
	}

	tm := TenantMemberKey("alice", "acme")
	if tm.Kind != KindTenantMember || tm.Account != "alice" || tm.ID != "acme" {
		t.Fatalf("TenantMemberKey = %+v", tm)
	}
	if owners := tm.owners(); len(owners) != 1 || owners[0] != (Key{Kind: KindAccount, Account: "alice"}) {
		t.Fatalf("TenantMemberKey.owners() = %+v", owners)
	}

	// Key.check() error cases.
	badKeys := []struct {
		name    string
		key     Key
		wantErr error
	}{
		{"scoped-perm-with-view", Key{Kind: KindScopedPermission, Zone: z.Lower(), View: "internal", Account: "alice"}, ErrKeyFields},
		{"scoped-perm-with-id", Key{Kind: KindScopedPermission, Zone: z.Lower(), Account: "alice", ID: "x"}, ErrKeyFields},
		{"scoped-perm-no-account", Key{Kind: KindScopedPermission, Zone: z.Lower()}, ErrText},
		{"group-perm-bad-group", Key{Kind: KindGroupPermission, Account: "alice", ID: "BAD_GROUP"}, dns.ErrGroupName},
		{"group-perm-no-account", Key{Kind: KindGroupPermission, ID: "std-site-01"}, ErrText},
		{"group-perm-with-zone", Key{Kind: KindGroupPermission, Zone: z.Lower(), Account: "alice", ID: "std-site-01"}, ErrKeyFields},
		{"tenant-bad-slug", Key{Kind: KindTenant, ID: "BadSlug"}, ErrText},
		{"tenant-with-account", Key{Kind: KindTenant, Account: "alice", ID: "acme"}, ErrKeyFields},
		{"tenant-member-bad-slug", Key{Kind: KindTenantMember, Account: "alice", ID: "-bad"}, ErrText},
		{"tenant-member-no-account", Key{Kind: KindTenantMember, ID: "acme"}, ErrText},
		{"tenant-member-with-zone", Key{Kind: KindTenantMember, Zone: z.Lower(), Account: "alice", ID: "acme"}, ErrKeyFields},
	}
	for _, tc := range badKeys {
		if _, err := tc.key.check(); !errors.Is(err, tc.wantErr) {
			t.Errorf("%s: check() err = %v, want %v", tc.name, err, tc.wantErr)
		}
	}

	// Protocol version mapping (D-0034, D-0070).
	for _, k := range []Kind{KindScopedPermission, KindGroupPermission, KindTenant, KindTenantMember} {
		if v := KindMinProtocolVersion(k); v != 3 {
			t.Errorf("KindMinProtocolVersion(%s) = %d, want 3", k, v)
		}
	}
	for _, k := range []Kind{KindZone, KindRRset, KindDNSSECKey, KindDNSSEC, KindTSIGKey, KindPermission, KindAccount, KindToken, KindServer, KindRecordGroup, KindGroupRRset} {
		if v := KindMinProtocolVersion(k); v != 2 {
			t.Errorf("KindMinProtocolVersion(%s) = %d, want 2", k, v)
		}
	}
	if v := BatchMinProtocolVersion(Batch{}); v != 2 {
		t.Fatalf("empty BatchMinProtocolVersion = %d, want 2", v)
	}
	if v := BatchMinProtocolVersion(Batch{Changes: []Change{{Key: Key{Kind: KindPermission}}}}); v != 2 {
		t.Fatalf("v2 BatchMinProtocolVersion = %d, want 2", v)
	}
	if v := BatchMinProtocolVersion(Batch{Changes: []Change{{Key: Key{Kind: KindPermission}}, {Key: sp}}}); v != 3 {
		t.Fatalf("mixed v2+v3 BatchMinProtocolVersion = %d, want 3", v)
	}

	// Commit payload and Private checks for all 4 kinds.
	ctx := t.Context()
	s := openTestStore(t)
	mustCommitZone(t, s, "example.com.")
	mustCommitAccount(t, s, "alice")
	if _, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{
		Author: "admin", Source: SourceAPI, Name: "std-site-01",
	}); err != nil {
		t.Fatal(err)
	}

	for _, k := range []Key{sp, gp, tk, tm} {
		// Reject non-object JSON payloads.
		for _, bad := range []string{`[]`, `"hello"`, `123`, `null`, `{bad`, "\xff\xfe"} {
			_, err := s.Commit(ctx, Edit{
				Author: "admin", Source: SourceAPI,
				Items: []EditItem{{Key: k, Value: Value{Data: json.RawMessage(bad)}}},
			})
			if !errors.Is(err, ErrData) {
				t.Errorf("Commit(%s, %q) err = %v, want ErrData", k, bad, err)
			}
		}
		// Reject Private bytes.
		_, err := s.Commit(ctx, Edit{
			Author: "admin", Source: SourceAPI,
			Items: []EditItem{{Key: k, Value: Value{Data: json.RawMessage(`{}`)}, Private: Private("secret")}},
		})
		if !errors.Is(err, ErrPrivate) {
			t.Errorf("Commit(%s with Private) err = %v, want ErrPrivate", k, err)
		}
	}

	// Reject missing owners.
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: ScopedPermissionKey(name("missing.example."), "alice"), Value: Value{Data: json.RawMessage(`{}`)}}},
	}); !errors.Is(err, ErrNoOwner) {
		t.Fatalf("scoped-permission without zone err = %v, want ErrNoOwner", err)
	}
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: GroupPermissionKey("alice", "missing-group"), Value: Value{Data: json.RawMessage(`{}`)}}},
	}); !errors.Is(err, ErrNoOwner) {
		t.Fatalf("group-permission without group err = %v, want ErrNoOwner", err)
	}
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: GroupPermissionKey("ghost", "std-site-01"), Value: Value{Data: json.RawMessage(`{}`)}}},
	}); !errors.Is(err, ErrNoOwner) {
		t.Fatalf("group-permission without account err = %v, want ErrNoOwner", err)
	}
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: TenantMemberKey("ghost", "acme"), Value: Value{Data: json.RawMessage(`{}`)}}},
	}); !errors.Is(err, ErrNoOwner) {
		t.Fatalf("tenant-member without account err = %v, want ErrNoOwner", err)
	}

	// Reject OpCreate on non-owner new kinds via Apply.
	ver := Version{Time: milliseconds(time.Now()), Counter: 1, Server: ServerID(0x9999)}
	for _, k := range []Key{sp, gp, tk, tm} {
		_, err := s.Apply(ctx, Batch{
			BatchInfo: BatchInfo{Origin: ver.Server, Seq: 1, Version: ver, Author: "a", Source: SourceAPI, Time: time.Now().UTC()},
			Changes:   []Change{{Key: k, Op: OpCreate, Value: Value{Data: json.RawMessage(`{}`)}}},
		})
		if !errors.Is(err, ErrOperation) {
			t.Errorf("Apply OpCreate(%s) err = %v, want ErrOperation", k, err)
		}
	}
}

func TestMultitenancyOwnerVoidingAndSnapshot(t *testing.T) {
	ctx := t.Context()
	s := openTestStore(t)

	z := name("tenant.example.")
	zRes := mustCommitZone(t, s, "tenant.example.")
	accRes := mustCommitAccount(t, s, "alice")
	grpRes, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{
		Author: "admin", Source: SourceAPI, Name: "shared-web",
	})
	if err != nil {
		t.Fatal(err)
	}
	grpBefore, ok := s.RecordGroup("shared-web")
	if !ok {
		t.Fatal("shared-web missing")
	}

	spKey := ScopedPermissionKey(z, "alice")
	gpKey := GroupPermissionKey("alice", "shared-web")
	tkKey := TenantKey("acme")
	tmKey := TenantMemberKey("alice", "acme")

	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{
			{Key: spKey, Value: Value{Data: json.RawMessage(`{"views_mode":"explicit","views":{"internal":"editor"}}`)}},
			{Key: gpKey, Value: Value{Data: json.RawMessage(`{"role":"editor"}`)}},
			{Key: tkKey, Value: Value{Data: json.RawMessage(`{"name":"Acme Corp","max_zones":50}`)}},
			{Key: tmKey, Value: Value{Data: json.RawMessage(`{"role":"tenant_admin"}`)}},
		},
	}); err != nil {
		t.Fatalf("commit multi-tenant items: %v", err)
	}

	// Updating KindGroupPermission must NOT advance the Record Group's Newest content version.
	grpAfter, _ := s.RecordGroup("shared-web")
	if grpAfter.Newest != grpBefore.Newest {
		t.Fatalf("KindGroupPermission unexpectedly advanced group Newest: %v -> %v", grpBefore.Newest, grpAfter.Newest)
	}

	// Verify Item/Items listing for all 4 kinds.
	for _, k := range []Key{spKey, gpKey, tkKey, tmKey} {
		it, err := s.Item(ctx, k)
		if err != nil {
			t.Fatalf("Item(%s): %v", k, err)
		}
		if !it.Active || len(it.Value.Data) == 0 {
			t.Fatalf("Item(%s) = %+v", k, it)
		}
		list, err := s.Items(ctx, Query{Kind: k.Kind})
		if err != nil || len(list) != 1 || list[0].Key != k {
			t.Fatalf("Items(%s) = (%+v, %v)", k.Kind, list, err)
		}
	}

	// Verify snapshot round-trip preserves all 4 kinds and their owner lineages.
	var chunks []SnapshotChunk
	if err := s.ExportSnapshot(ctx, func(c SnapshotChunk) error {
		chunks = append(chunks, c)
		return nil
	}); err != nil {
		t.Fatalf("ExportSnapshot: %v", err)
	}
	clone := openTestStore(t)
	if err := clone.ImportSnapshot(ctx, chunks); err != nil {
		t.Fatalf("ImportSnapshot: %v", err)
	}
	for _, k := range []Key{spKey, gpKey, tkKey, tmKey} {
		if _, err := clone.Item(ctx, k); err != nil {
			t.Fatalf("clone Item(%s): %v", k, err)
		}
	}

	// 1. Delete Record Group + recreate it -> KindGroupPermission MUST be voided!
	if _, err := s.DeleteRecordGroup(ctx, DeleteRecordGroupRequest{
		Author: "admin", Source: SourceAPI, Name: "shared-web", Base: grpRes.Version,
	}); err != nil {
		t.Fatalf("DeleteRecordGroup: %v", err)
	}
	if _, err := s.Item(ctx, gpKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("group-permission after group delete err = %v, want ErrNotFound", err)
	}
	grpRes2, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{
		Author: "admin", Source: SourceAPI, Name: "shared-web",
	})
	if err != nil {
		t.Fatalf("recreate group: %v", err)
	}
	if _, err := s.Item(ctx, gpKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("group-permission resurrected after group recreate! err = %v", err)
	}

	// Also verify ImportSnapshot voids KindGroupPermission on clone when group floor advances!
	var snapAfterGroupDel []SnapshotChunk
	if err := s.ExportSnapshot(ctx, func(c SnapshotChunk) error {
		snapAfterGroupDel = append(snapAfterGroupDel, c)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := clone.ImportSnapshot(ctx, snapAfterGroupDel); err != nil {
		t.Fatalf("clone ImportSnapshot after group recreate: %v", err)
	}
	if _, err := clone.Item(ctx, gpKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("clone group-permission should be voided after snapshot import, got err=%v", err)
	}

	// Re-grant group permission under new group generation, then delete + recreate zone -> KindScopedPermission voided!
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: gpKey, Value: Value{Data: json.RawMessage(`{"role":"viewer"}`)}}},
	}); err != nil {
		t.Fatal(err)
	}
	_ = grpRes2
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: ZoneKey(z), Base: zRes.Version}},
	}); err != nil {
		t.Fatalf("delete zone: %v", err)
	}
	if _, err := s.Item(ctx, spKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("scoped-permission after zone delete err = %v, want ErrNotFound", err)
	}
	mustCommitZone(t, s, "tenant.example.")
	if _, err := s.Item(ctx, spKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("scoped-permission resurrected after zone recreate! err = %v", err)
	}
	// Verify snapshot import on clone also voids KindScopedPermission when zone floor advances.
	var snapAfterZoneDel []SnapshotChunk
	if err := s.ExportSnapshot(ctx, func(c SnapshotChunk) error {
		snapAfterZoneDel = append(snapAfterZoneDel, c)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := clone.ImportSnapshot(ctx, snapAfterZoneDel); err != nil {
		t.Fatalf("clone ImportSnapshot after zone recreate: %v", err)
	}
	if _, err := clone.Item(ctx, spKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("clone scoped-permission should be voided after zone recreate snapshot, got err=%v", err)
	}

	// Re-grant scoped-permission, then delete + recreate account -> ALL of scoped-perm, group-perm, tenant-member voided!
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: spKey, Value: Value{Data: json.RawMessage(`{"role":"zone_admin"}`)}}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: Key{Kind: KindAccount, Account: "alice"}, Base: accRes.Version}},
	}); err != nil {
		t.Fatalf("delete account: %v", err)
	}
	for _, k := range []Key{spKey, gpKey, tmKey} {
		if _, err := s.Item(ctx, k); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s after account delete err = %v, want ErrNotFound", k, err)
		}
	}
	// KindTenant itself has no account owner and MUST remain alive!
	if _, err := s.Item(ctx, tkKey); err != nil {
		t.Fatalf("tenant unexpectedly gone after account delete: %v", err)
	}
	mustCommitAccount(t, s, "alice")
	for _, k := range []Key{spKey, gpKey, tmKey} {
		if _, err := s.Item(ctx, k); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s resurrected after account recreate! err = %v", k, err)
		}
	}
}

func TestMultitenancyRandomOrderHLCReconciliation(t *testing.T) {
	ctx := t.Context()

	// Build a set of batches across 3 independent servers exercising:
	// - concurrent creation & deletion/recreation of zone, account, record-group
	// - concurrent edits to KindScopedPermission, KindGroupPermission (multi-owner reserve!),
	//   KindTenant, KindTenantMember
	// - cross-server replication where older creations compete with newer creations.
	s1 := openTestStore(t)
	s2 := openTestStore(t)
	s3 := openTestStore(t)

	z := name("multi.example.")
	spKey := ScopedPermissionKey(z, "bob")
	gpKey := GroupPermissionKey("bob", "grp-hlc")
	tkKey := TenantKey("client-a")
	tmKey := TenantMemberKey("bob", "client-a")

	// Initial creations on s1.
	z1 := mustCommitZone(t, s1, "multi.example.")
	a1 := mustCommitAccount(t, s1, "bob")
	g1, err := s1.CreateRecordGroup(ctx, CreateRecordGroupRequest{Author: "admin", Source: SourceAPI, Name: "grp-hlc"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s1.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{
			{Key: spKey, Value: Value{Data: json.RawMessage(`{"views_mode":"explicit","views":{"internal":"viewer"}}`)}},
			{Key: gpKey, Value: Value{Data: json.RawMessage(`{"role":"viewer"}`)}},
			{Key: tkKey, Value: Value{Data: json.RawMessage(`{"max_zones":10}`)}},
			{Key: tmKey, Value: Value{Data: json.RawMessage(`{"role":"tenant_viewer"}`)}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Replicate initial state to s2 and s3.
	syncBatches := func(from, to *Store) {
		t.Helper()
		rec, err := from.Received(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for orig := range rec {
			bs, err := from.Batches(ctx, orig, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, b := range bs {
				if _, err := to.Apply(ctx, b); err != nil {
					t.Fatalf("Apply(%s seq %d): %v", b.Origin, b.Seq, err)
				}
			}
		}
	}
	syncBatches(s1, s2)
	syncBatches(s1, s3)

	// Partitioned concurrent mutations:
	// - s1 deletes + recreates record group "grp-hlc" and sets gpKey=group_admin on new group generation.
	if _, err := s1.DeleteRecordGroup(ctx, DeleteRecordGroupRequest{Author: "admin", Source: SourceAPI, Name: "grp-hlc", Base: g1.Version}); err != nil {
		t.Fatal(err)
	}
	if _, err := s1.CreateRecordGroup(ctx, CreateRecordGroupRequest{Author: "admin", Source: SourceAPI, Name: "grp-hlc"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s1.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{
			{Key: gpKey, Value: Value{Data: json.RawMessage(`{"role":"group_admin"}`)}},
			{Key: tkKey, Base: func() Version { it, _ := s1.Item(ctx, tkKey); return it.Version }(), Value: Value{Data: json.RawMessage(`{"max_zones":25}`)}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// - s2 (unaware of s1's group recreate) deletes + recreates account "bob" and sets gpKey=editor + spKey=zone_admin + tmKey=tenant_admin!
	if _, err := s2.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: Key{Kind: KindAccount, Account: "bob"}, Base: a1.Version}},
	}); err != nil {
		t.Fatal(err)
	}
	mustCommitAccount(t, s2, "bob")
	if _, err := s2.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{
			{Key: gpKey, Value: Value{Data: json.RawMessage(`{"role":"editor"}`)}},
			{Key: spKey, Value: Value{Data: json.RawMessage(`{"role":"zone_admin"}`)}},
			{Key: tmKey, Value: Value{Data: json.RawMessage(`{"role":"tenant_admin"}`)}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// - s3 (unaware of s1/s2) updates spKey, deletes+recreates zone, and updates tenant.
	if _, err := s3.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: ZoneKey(z), Base: z1.Version}},
	}); err != nil {
		t.Fatal(err)
	}
	mustCommitZone(t, s3, "multi.example.")
	if _, err := s3.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{
			{Key: spKey, Value: Value{Data: json.RawMessage(`{"views_mode":"explicit","views":{"eu":"editor"}}`)}},
			{Key: tkKey, Base: func() Version { it, _ := s3.Item(ctx, tkKey); return it.Version }(), Value: Value{Data: json.RawMessage(`{"max_zones":99}`)}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Gather all unique batches across s1, s2, s3.
	seen := map[Version]bool{}
	var allBatches []Batch
	for _, src := range []*Store{s1, s2, s3} {
		rec, err := src.Received(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for orig := range rec {
			bs, err := src.Batches(ctx, orig, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, b := range bs {
				if !seen[b.Version] {
					seen[b.Version] = true
					allBatches = append(allBatches, b)
				}
			}
		}
	}

	dumpState := func(st *Store) string {
		var buf bytes.Buffer
		for _, k := range []Kind{KindZone, KindAccount, KindRecordGroup, KindScopedPermission, KindGroupPermission, KindTenant, KindTenantMember} {
			items, err := st.Items(ctx, Query{Kind: k})
			if err != nil {
				t.Fatalf("Items(%s): %v", k, err)
			}
			for _, it := range items {
				fmt.Fprintf(&buf, "%s|%s|%s\n", it.Key.String(), it.Version.String(), string(it.Value.Data))
			}
		}
		return buf.String()
	}

	// Replay all batches in 15 random orders and verify 100% deterministic convergence!
	rng := rand.New(rand.NewPCG(20261229, 116)) //nolint:gosec // G404: deterministic PRNG for reproducible order permutations
	var baseline string
	var baselineStore *Store
	for trial := range 15 {
		perm := slices.Clone(allBatches)
		rng.Shuffle(len(perm), func(i, j int) { perm[i], perm[j] = perm[j], perm[i] })
		peer := openTestStore(t)
		for _, b := range perm {
			if _, err := peer.Apply(ctx, b); err != nil {
				t.Fatalf("trial %d Apply(%s seq %d): %v", trial, b.Origin, b.Seq, err)
			}
		}
		state := dumpState(peer)
		if trial == 0 {
			baseline = state
			baselineStore = peer
		} else if state != baseline {
			t.Fatalf("trial %d diverged!\ngot:\n%s\nwant:\n%s", trial, state, baseline)
		}
	}

	// Also verify snapshot from converged store produces identical state.
	var snap []SnapshotChunk
	if err := baselineStore.ExportSnapshot(ctx, func(c SnapshotChunk) error {
		snap = append(snap, c)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	fromSnap := openTestStore(t)
	if err := fromSnap.ImportSnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}
	if got := dumpState(fromSnap); got != baseline {
		t.Fatalf("snapshot state diverged!\ngot:\n%s\nwant:\n%s", got, baseline)
	}
}

func TestMultitenancyRetentionAndFutureGroupPermission(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	s := openTestStore(t)
	s.SetClocks(func() time.Time { return now }, func() time.Duration { return time.Second })

	mustCommitAccount(t, s, "alice")
	gRes, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{Author: "admin", Source: SourceAPI, Name: "ret-grp"})
	if err != nil {
		t.Fatal(err)
	}
	gpKey := GroupPermissionKey("alice", "ret-grp")
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: gpKey, Value: Value{Data: json.RawMessage(`{"role":"editor"}`)}}},
	}); err != nil {
		t.Fatal(err)
	}
	tkKey := TenantKey("ret-tenant")
	tkRes, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: tkKey, Value: Value{Data: json.RawMessage(`{"name":"Ret"}`)}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Delete tenant and record group.
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: tkKey, Base: tkRes.Version}},
	}); err != nil {
		t.Fatal(err)
	}
	delRes, err := s.DeleteRecordGroup(ctx, DeleteRecordGroupRequest{
		Author: "admin", Source: SourceAPI, Name: "ret-grp", Base: gRes.Version,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Verify hasFutureOwnerData blocks tombstone purge if a future KindGroupPermission exists.
	futureVer := Version{Time: delRes.Version.Time + 1000, Counter: 1, Server: ServerID(0x5555)}
	if err := s.update(ctx, func(tx *txn) error {
		if _, err := tx.exec(
			`INSERT INTO item (kind, zone, view, account, id, version, value, private, private_missing, zone_created, account_created, floor, created, newest)
			 VALUES ('group-permission', x'', '', 'alice', 'ret-grp', ?, ?, NULL, 0, ?, ?, zeroblob(16), zeroblob(16), zeroblob(16))`,
			futureVer.bytes(), []byte(`{"role":"viewer"}`), futureVer.bytes(), futureVer.bytes(),
		); err != nil {
			return err
		}
		has, err := s.hasFutureOwnerData(tx, KindRecordGroup, nil, "", "", "ret-grp", delRes.Version)
		if err != nil {
			return err
		}
		if !has {
			t.Fatal("hasFutureOwnerData should be true when a future KindGroupPermission exists")
		}
		// Clean up synthetic future row so normal purge test can proceed.
		_, err = tx.exec(`DELETE FROM item WHERE kind = 'group-permission' AND id = 'ret-grp'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// Advance clock past SyncMin (7d) and run Purge -> tenant tombstone and sync batches purge cleanly.
	now = now.Add(10 * 24 * time.Hour)
	rep, err := s.Purge(ctx, RetentionOptions{})
	if err != nil {
		t.Fatalf("Purge: %v", err)
	}
	if rep.Tombstones == 0 {
		t.Fatalf("expected tombstones purged, got report=%+v", rep)
	}
}

func TestMultitenancyTenantIDAndResourceCounts(t *testing.T) {
	ctx := t.Context()
	s := openTestStore(t)

	// 1. ZoneData.TenantID encoding, validation, D-0034 unknown-field preservation, and clearing.
	if got := string(EncodeZoneData(ZoneData{})); got != `{}` {
		t.Fatalf("EncodeZoneData(zero) = %s, want {}", got)
	}
	if got := string(EncodeZoneData(ZoneData{TenantID: "acme"})); !strings.Contains(got, `"tenant_id":"acme"`) {
		t.Fatalf("EncodeZoneData(TenantID) = %s", got)
	}

	z1 := name("one.acme.test.")
	z2 := name("two.acme.test.")
	zOther := name("other.beta.test.")

	// Invalid tenant_id on direct KindZone Commit is rejected.
	soaBad := makeRRset(t, "bad.test.", dns.TypeSOA, 3600, "ns1.bad.test. hostmaster.bad.test. 1 3600 600 86400 300")
	nsBad := makeRRset(t, "bad.test.", dns.TypeNS, 3600, "ns1.bad.test.")
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{
			{Key: ZoneKey(name("bad.test.")), Value: Value{Data: json.RawMessage(`{"tenant_id":"BAD_SLUG"}`)}},
			{Key: RRsetKey(name("bad.test."), name("bad.test."), dns.TypeSOA), Value: Value{RRset: &soaBad}},
			{Key: RRsetKey(name("bad.test."), name("bad.test."), dns.TypeNS), Value: Value{RRset: &nsBad}},
		},
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid ZoneData.TenantID on Commit err = %v, want ErrInvalidInput", err)
	}

	// Create zone with an unknown future JSON field (D-0034).
	soa1 := makeRRset(t, "one.acme.test.", dns.TypeSOA, 3600, "ns1.one.acme.test. hostmaster.one.acme.test. 1 3600 600 86400 300")
	ns1 := makeRRset(t, "one.acme.test.", dns.TypeNS, 3600, "ns1.one.acme.test.")
	a1 := makeRRset(t, "www.one.acme.test.", dns.TypeA, 300, "192.0.2.1")
	z1Res, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{
			{Key: ZoneKey(z1), Value: Value{Data: json.RawMessage(`{"future_ext":"keep-zone"}`)}},
			{Key: RRsetKey(z1, z1, dns.TypeSOA), Value: Value{RRset: &soa1}},
			{Key: RRsetKey(z1, z1, dns.TypeNS), Value: Value{RRset: &ns1}},
			{Key: RRsetKey(z1, name("www.one.acme.test."), dns.TypeA), Value: Value{RRset: &a1}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Invalid slug via SetZoneOptions rejected.
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(z1), Base: z1Res.Version,
		SetTenantID: true, TenantID: "-invalid",
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("SetZoneOptions invalid tenant_id err = %v, want ErrInvalidInput", err)
	}

	// Set TenantID via SetZoneOptions -> updates ZoneInfo.TenantID AND preserves unknown field!
	_, err = s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(z1), Base: z1Res.Version,
		SetTenantID: true, TenantID: "acme",
	})
	if err != nil {
		t.Fatal(err)
	}
	zi, ok := s.ZoneInfo(ZoneKey(z1))
	if !ok || zi.TenantID != "acme" {
		t.Fatalf("ZoneInfo(z1).TenantID = %q (ok=%v), want acme", zi.TenantID, ok)
	}
	rawItem, err := s.Item(ctx, ZoneKey(z1))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(rawItem.Value.Data, []byte(`"future_ext":"keep-zone"`)) || !bytes.Contains(rawItem.Value.Data, []byte(`"tenant_id":"acme"`)) {
		t.Fatalf("ZoneData JSON did not preserve unknown key or tenant_id: %s", rawItem.Value.Data)
	}

	// Add a named view on z1 with 2 own RRsets.
	if _, err := s.SetViewOptions(ctx, ViewOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: z1, View: "internal",
		Data: ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}},
	}); err != nil {
		t.Fatal(err)
	}
	vA1 := makeRRset(t, "www.one.acme.test.", dns.TypeA, 300, "10.0.0.1")
	vA2 := makeRRset(t, "int.one.acme.test.", dns.TypeA, 300, "10.0.0.2")
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{
			{Key: RRsetViewKey(z1, "internal", name("www.one.acme.test."), dns.TypeA), Value: Value{RRset: &vA1}},
			{Key: RRsetViewKey(z1, "internal", name("int.one.acme.test."), dns.TypeA), Value: Value{RRset: &vA2}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// ZoneViewRRsetCount returns ONLY own RRsets of the view (2), never default-view sets (3)!
	if got := s.ZoneViewRRsetCount(ZoneViewKey(z1, "internal")); got != 2 {
		t.Fatalf("ZoneViewRRsetCount(internal) = %d, want 2", got)
	}
	if got := s.ZoneViewRRsetCount(ZoneKey(z1)); got != 3 {
		t.Fatalf("ZoneViewRRsetCount(default) = %d, want 3", got)
	}
	if got := s.ZoneViewRRsetCount(ZoneViewKey(z1, "nonexistent")); got != 0 {
		t.Fatalf("ZoneViewRRsetCount(nonexistent) = %d, want 0", got)
	}
	if got := s.ZoneViewRRsetCount(Key{Kind: KindTenant, ID: "acme"}); got != 0 {
		t.Fatalf("ZoneViewRRsetCount(non-zone) = %d, want 0", got)
	}

	// Second zone in acme (2 RRsets: SOA+NS), plus another zone in beta.
	z2Res := mustCommitZone(t, s, "two.acme.test.")
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(z2), Base: z2Res.Version,
		SetTenantID: true, TenantID: "acme",
	}); err != nil {
		t.Fatal(err)
	}
	zOtherRes := mustCommitZone(t, s, "other.beta.test.")
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(zOther), Base: zOtherRes.Version,
		SetTenantID: true, TenantID: "beta",
	}); err != nil {
		t.Fatal(err)
	}

	// 2. RecordGroupData.TenantID validation, D-0034 unknown-field preservation, and clearing.
	if _, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{
		Author: "admin", Source: SourceAPI, Name: "bad-tenant-grp", TenantID: "INVALID",
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("CreateRecordGroup invalid tenant_id err = %v, want ErrInvalidInput", err)
	}
	// Commit a group with an unknown future JSON field, then update TenantID via UpdateRecordGroup.
	grpRes, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: RecordGroupKey("acme-grp"), Value: Value{Data: json.RawMessage(`{"future_rg":42}`)}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	grpRes, err = s.UpdateRecordGroup(ctx, UpdateRecordGroupRequest{
		Author: "admin", Source: SourceAPI, Name: "acme-grp", Base: grpRes.Version,
		SetTenantID: true, TenantID: "acme",
	})
	if err != nil {
		t.Fatal(err)
	}
	gi, ok := s.RecordGroup("acme-grp")
	if !ok || gi.TenantID != "acme" {
		t.Fatalf("RecordGroup(acme-grp).TenantID = %q (ok=%v), want acme", gi.TenantID, ok)
	}
	rawGrp, err := s.Item(ctx, RecordGroupKey("acme-grp"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(rawGrp.Value.Data, []byte(`"future_rg":42`)) || !bytes.Contains(rawGrp.Value.Data, []byte(`"tenant_id":"acme"`)) {
		t.Fatalf("RecordGroupData JSON did not preserve unknown field or tenant_id: %s", rawGrp.Value.Data)
	}
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin", Source: SourceAPI, Group: "acme-grp",
		Edits: []GroupRRsetEdit{
			{Owner: "shared", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.50"}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	// Attach acme-grp to BOTH z1 and z2 -> inherited records must NOT double-count in TenantResourceCounts!
	if _, err := s.AttachRecordGroup(ctx, AttachGroupRequest{
		Author: "admin", Source: SourceAPI, Group: "acme-grp",
		Targets: []GroupTarget{{Zone: z1}, {Zone: z2}},
	}); err != nil {
		t.Fatal(err)
	}

	// Verify TenantResourceCounts:
	// acme: 2 zones (z1, z2), rrsets = 3 (z1 own) + 2 (z1 internal view) + 2 (z2 own) + 1 (acme-grp) = 8, 1 group.
	zones, rrsets, groups := s.TenantResourceCounts("acme")
	if zones != 2 || rrsets != 8 || groups != 1 {
		t.Fatalf("TenantResourceCounts(acme) = (%d, %d, %d), want (2, 8, 1)", zones, rrsets, groups)
	}
	bz, br, bg := s.TenantResourceCounts("beta")
	if bz != 1 || br != 2 || bg != 0 {
		t.Fatalf("TenantResourceCounts(beta) = (%d, %d, %d), want (1, 2, 0)", bz, br, bg)
	}
	if ez, er, eg := s.TenantResourceCounts(""); ez != 0 || er != 0 || eg != 0 {
		t.Fatalf("TenantResourceCounts(\"\") = (%d, %d, %d), want (0, 0, 0)", ez, er, eg)
	}

	// Clear TenantID on z1 and acme-grp while preserving unknown keys!
	z1Item, _ := s.Item(ctx, ZoneKey(z1))
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(z1), Base: z1Item.Version,
		SetTenantID: true, TenantID: "",
	}); err != nil {
		t.Fatal(err)
	}
	z1After, _ := s.Item(ctx, ZoneKey(z1))
	if bytes.Contains(z1After.Value.Data, []byte(`"tenant_id"`)) || !bytes.Contains(z1After.Value.Data, []byte(`"future_ext":"keep-zone"`)) {
		t.Fatalf("clearing ZoneData.TenantID failed: %s", z1After.Value.Data)
	}
	if _, err := s.UpdateRecordGroup(ctx, UpdateRecordGroupRequest{
		Author: "admin", Source: SourceAPI, Name: "acme-grp", Base: grpRes.Version,
		SetTenantID: true, TenantID: "",
	}); err != nil {
		t.Fatal(err)
	}
	gAfter, _ := s.Item(ctx, RecordGroupKey("acme-grp"))
	if bytes.Contains(gAfter.Value.Data, []byte(`"tenant_id"`)) || !bytes.Contains(gAfter.Value.Data, []byte(`"future_rg":42`)) {
		t.Fatalf("clearing RecordGroupData.TenantID failed: %s", gAfter.Value.Data)
	}
	zones, rrsets, groups = s.TenantResourceCounts("acme")
	if zones != 1 || rrsets != 2 || groups != 0 {
		t.Fatalf("TenantResourceCounts(acme) after clear = (%d, %d, %d), want (1, 2, 0)", zones, rrsets, groups)
	}
}

func TestZoneEffectiveRRsetsWithOptionsStrictViewIsolation(t *testing.T) {
	ctx := t.Context()
	s := openTestStore(t)

	// Legacy template zone.
	tpl := name("tpl.example.")
	mustCommitZone(t, s, "tpl.example.")
	tplRec := makeRRset(t, "fromtpl.tpl.example.", dns.TypeA, 300, "198.51.100.77")
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: RRsetKey(tpl, name("fromtpl.tpl.example."), dns.TypeA), Value: Value{RRset: &tplRec}}},
	}); err != nil {
		t.Fatal(err)
	}

	// Three Record Groups: default-view group, visible view group, hidden view group.
	for _, g := range []struct {
		name  string
		owner string
		ip    string
	}{
		{"grp-default", "defgrp", "198.51.100.10"},
		{"grp-view-vis", "vvis", "10.10.0.10"},
		{"grp-view-hid", "vhid", "10.10.0.20"},
	} {
		if _, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{Author: "admin", Source: SourceAPI, Name: g.name}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
			Author: "admin", Source: SourceAPI, Group: g.name,
			Edits: []GroupRRsetEdit{{Owner: g.owner, Type: dns.TypeA, TTL: 300, Records: []string{g.ip}}},
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Primary zone corp.example. with default-view own records, grp-default, and template tpl.example.
	z := name("corp.example.")
	zRes := mustCommitZone(t, s, "corp.example.")
	defWWW := makeRRset(t, "www.corp.example.", dns.TypeA, 300, "192.0.2.1")
	defSecret := makeRRset(t, "secret.corp.example.", dns.TypeA, 300, "192.0.2.99")
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{
			{Key: RRsetKey(z, name("www.corp.example."), dns.TypeA), Value: Value{RRset: &defWWW}},
			{Key: RRsetKey(z, name("secret.corp.example."), dns.TypeA), Value: Value{RRset: &defSecret}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	tplStr := "tpl.example"
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(z), Base: zRes.Version,
		SetTemplate: true, Template: &tplStr,
		SetRecordGroups: true, RecordGroups: []string{"grp-default"},
	}); err != nil {
		t.Fatal(err)
	}

	// Named view "internal" with its own RRsets and two attached groups (grp-view-vis, grp-view-hid).
	if _, err := s.SetViewOptions(ctx, ViewOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: z, View: "internal",
		Data: ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}, RecordGroups: []string{"grp-view-vis", "grp-view-hid"}},
	}); err != nil {
		t.Fatal(err)
	}
	viewWWW := makeRRset(t, "www.corp.example.", dns.TypeA, 300, "10.0.0.2")
	viewOnly := makeRRset(t, "intonly.corp.example.", dns.TypeA, 300, "10.0.0.1")
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{
			{Key: RRsetViewKey(z, "internal", name("www.corp.example."), dns.TypeA), Value: Value{RRset: &viewWWW}},
			{Key: RRsetViewKey(z, "internal", name("intonly.corp.example."), dns.TypeA), Value: Value{RRset: &viewOnly}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	viewKey := ZoneViewKey(z, "internal")
	hasOwner := func(items []EffectiveRRset, owner string, typ dns.Type) bool {
		n := name(owner)
		for _, it := range items {
			if it.Owner.Equal(n) && it.Type == typ {
				return true
			}
		}
		return false
	}

	// 1. Legacy ZoneEffectiveRRsets(viewKey, true) still includes default view + groups + template.
	full, err := s.ZoneEffectiveRRsets(ctx, viewKey, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []struct {
		owner string
		typ   dns.Type
	}{
		{"corp.example.", dns.TypeSOA},
		{"secret.corp.example.", dns.TypeA},
		{"defgrp.corp.example.", dns.TypeA},
		{"fromtpl.corp.example.", dns.TypeA},
		{"intonly.corp.example.", dns.TypeA},
		{"vvis.corp.example.", dns.TypeA},
		{"vhid.corp.example.", dns.TypeA},
	} {
		if !hasOwner(full, want.owner, want.typ) {
			t.Fatalf("legacy ZoneEffectiveRRsets missing %s %s", want.owner, want.typ)
		}
	}

	// 2. IncludeDefaultView == false, CanSeeGroup == nil: ONLY view own + view groups, ZERO default/template leak!
	isolated, err := s.ZoneEffectiveRRsetsWithOptions(ctx, viewKey, EffectiveRRsetOptions{
		IncludeInherited:   true,
		IncludeDefaultView: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"www.corp.example.", "intonly.corp.example.", "vvis.corp.example.", "vhid.corp.example."} {
		if !hasOwner(isolated, want, dns.TypeA) {
			t.Fatalf("isolated view missing %s A: %+v", want, isolated)
		}
	}
	for _, forbidden := range []struct {
		owner string
		typ   dns.Type
	}{
		{"corp.example.", dns.TypeSOA},
		{"corp.example.", dns.TypeNS},
		{"secret.corp.example.", dns.TypeA},
		{"defgrp.corp.example.", dns.TypeA},
		{"fromtpl.corp.example.", dns.TypeA},
	} {
		if hasOwner(isolated, forbidden.owner, forbidden.typ) {
			t.Fatalf("SECURITY LEAK: isolated view (IncludeDefaultView=false) exposed default-view record %s %s!", forbidden.owner, forbidden.typ)
		}
	}

	// 3. IncludeDefaultView == false + CanSeeGroup filtering: omits grp-view-hid too!
	scoped, err := s.ZoneEffectiveRRsetsWithOptions(ctx, viewKey, EffectiveRRsetOptions{
		IncludeInherited:   true,
		IncludeDefaultView: false,
		CanSeeGroup:        func(g string) bool { return g == "grp-view-vis" },
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(scoped) != 3 {
		t.Fatalf("scoped view count = %d, want 3 (www, intonly, vvis): %+v", len(scoped), scoped)
	}
	if hasOwner(scoped, "vhid.corp.example.", dns.TypeA) || hasOwner(scoped, "secret.corp.example.", dns.TypeA) {
		t.Fatalf("SECURITY LEAK in scoped view: %+v", scoped)
	}
	for _, it := range scoped {
		if it.SourceGroup == "grp-view-hid" || it.SourceGroup == "grp-default" {
			t.Fatalf("SECURITY LEAK: hidden group name exposed: %+v", it)
		}
	}

	// 4. Default view with CanSeeGroup == false hides grp-default.
	defFiltered, err := s.ZoneEffectiveRRsetsWithOptions(ctx, ZoneKey(z), EffectiveRRsetOptions{
		IncludeInherited:   true,
		IncludeDefaultView: true,
		CanSeeGroup:        func(string) bool { return false },
	})
	if err != nil {
		t.Fatal(err)
	}
	if hasOwner(defFiltered, "defgrp.corp.example.", dns.TypeA) {
		t.Fatalf("default view exposed hidden group grp-default: %+v", defFiltered)
	}
	if !hasOwner(defFiltered, "secret.corp.example.", dns.TypeA) {
		t.Fatalf("default view missing own secret record")
	}
}

func TestHistoryAllowedViewFilteringAndPagination(t *testing.T) {
	ctx := t.Context()
	s := openTestStore(t)

	z := name("hist.example.")
	mustCommitZone(t, s, "hist.example.")
	if _, err := s.SetViewOptions(ctx, ViewOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: z, View: "internal",
		Data: ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetViewOptions(ctx, ViewOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: z, View: "external",
		Data: ViewData{Priority: 20, Networks: []string{"198.51.100.0/24"}},
	}); err != nil {
		t.Fatal(err)
	}

	putA := func(view, label, ip string) Result {
		t.Helper()
		fqdn := label + ".hist.example."
		rr := makeRRset(t, fqdn, dns.TypeA, 300, ip)
		res, err := s.Commit(ctx, Edit{
			Author: "admin", Source: SourceAPI,
			Items: []EditItem{{Key: RRsetViewKey(z, view, name(fqdn), dns.TypeA), Value: Value{RRset: &rr}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	// 4 external-only batches.
	for i := range 4 {
		putA("external", fmt.Sprintf("ext-old-%d", i), fmt.Sprintf("198.51.100.%d", i+1))
	}

	// 1 mixed batch touching default, internal, and external simultaneously!
	mDef := makeRRset(t, "mix.hist.example.", dns.TypeA, 300, "192.0.2.10")
	mInt := makeRRset(t, "mix.hist.example.", dns.TypeA, 300, "10.0.0.10")
	mExt := makeRRset(t, "mix.hist.example.", dns.TypeA, 300, "198.51.100.10")
	mixRes, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{
			{Key: RRsetViewKey(z, "", name("mix.hist.example."), dns.TypeA), Value: Value{RRset: &mDef}},
			{Key: RRsetViewKey(z, "internal", name("mix.hist.example."), dns.TypeA), Value: Value{RRset: &mInt}},
			{Key: RRsetViewKey(z, "external", name("mix.hist.example."), dns.TypeA), Value: Value{RRset: &mExt}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 3 internal-only batches.
	var intBatches []Version
	for i := range 3 {
		r := putA("internal", fmt.Sprintf("int-%d", i), fmt.Sprintf("10.0.0.%d", i+20))
		intBatches = append(intBatches, r.Version)
	}

	// 5 newest external-only batches (must be completely skipped when paginating internal!).
	for i := range 5 {
		putA("external", fmt.Sprintf("ext-new-%d", i), fmt.Sprintf("198.51.100.%d", i+50))
	}

	allowInternal := func(v string) bool { return v == "internal" }
	kindsAll := []Kind{KindZone, KindRRset}

	// Paginate with Limit: 2 across the whole history -> must collect exactly 5 visible batches
	// (3 int-*, 1 mixed with ONLY internal change, 1 internal view creation) and ZERO external/default batches!
	var collected []HistoryBatch
	var cursor Version
	for {
		page, err := s.History(ctx, HistoryQuery{
			Kinds:       kindsAll,
			Zone:        z,
			Before:      cursor,
			Limit:       2,
			AllowedView: allowInternal,
		})
		if err != nil {
			t.Fatalf("History page: %v", err)
		}
		if len(page) == 0 {
			break
		}
		for _, b := range page {
			if len(b.Changes) == 0 {
				t.Fatalf("empty HistoryBatch returned: %+v", b)
			}
			for _, c := range b.Changes {
				if c.Key.View != "internal" {
					t.Fatalf("SECURITY LEAK: hidden view %q leaked in HistoryBatch %s", c.Key.View, b.Version)
				}
			}
			if b.Version == mixRes.Version && len(b.Changes) != 1 {
				t.Fatalf("mixed batch leaked non-internal changes: %+v", b.Changes)
			}
		}
		collected = append(collected, page...)
		cursor = page[len(page)-1].Version
	}
	if len(collected) != 5 {
		t.Fatalf("collected internal batches = %d, want 5 (3 int + 1 mixed + 1 view create)", len(collected))
	}
	if collected[0].Version != intBatches[2] || collected[1].Version != intBatches[1] || collected[2].Version != intBatches[0] || collected[3].Version != mixRes.Version {
		t.Fatalf("unexpected batch order: %v", []Version{collected[0].Version, collected[1].Version, collected[2].Version, collected[3].Version})
	}

	// Querying a forbidden explicit View returns empty immediately.
	hiddenExplicit, err := s.History(ctx, HistoryQuery{
		Kinds:       kindsAll,
		Zone:        z,
		View:        "external",
		AllowedView: allowInternal,
	})
	if err != nil || len(hiddenExplicit) != 0 {
		t.Fatalf("History(View=external, allowInternal) = (%d, %v), want (0, nil)", len(hiddenExplicit), err)
	}

	// Querying an allowed explicit View works cleanly.
	allowedExplicit, err := s.History(ctx, HistoryQuery{
		Kinds:       kindsAll,
		Zone:        z,
		View:        "internal",
		AllowedView: allowInternal,
	})
	if err != nil || len(allowedExplicit) != 5 {
		t.Fatalf("History(View=internal, allowInternal) = (%d, %v), want (5, nil)", len(allowedExplicit), err)
	}

	// Size cap works with AllowedView.
	sized, err := s.History(ctx, HistoryQuery{
		Kinds:       kindsAll,
		Zone:        z,
		Size:        1, // returns first visible batch, then stops
		AllowedView: allowInternal,
	})
	if err != nil || len(sized) != 1 || sized[0].Version != intBatches[2] {
		t.Fatalf("History(Size=1, allowInternal) = (%d, %v), want 1 batch (%v)", len(sized), err, intBatches[2])
	}

	// AllowedView allowing default + internal sees default creation + mixed (2 changes) + internal, never external!
	defAndInt, err := s.History(ctx, HistoryQuery{
		Kinds:       kindsAll,
		Zone:        z,
		AllowedView: func(v string) bool { return v == "" || v == "internal" },
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(defAndInt) != 6 {
		t.Fatalf("History(default+internal) = %d batches, want 6", len(defAndInt))
	}
	for _, b := range defAndInt {
		for _, c := range b.Changes {
			if c.Key.View == "external" {
				t.Fatalf("external view leaked into default+internal history: %+v", b)
			}
		}
		if b.Version == mixRes.Version && len(b.Changes) != 2 {
			t.Fatalf("mixed batch should have 2 visible changes (default+internal), got %d", len(b.Changes))
		}
	}
}

func TestExportSnapshotForProtocolFiltering(t *testing.T) {
	ctx := t.Context()
	s := openTestStore(t)

	z := name("proto.example.")
	mustCommitZone(t, s, "proto.example.")
	mustCommitAccount(t, s, "alice")
	if _, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{Author: "admin", Source: SourceAPI, Name: "p-grp"}); err != nil {
		t.Fatal(err)
	}
	permKey := Key{Kind: KindPermission, Zone: z, Account: "alice"}
	pRes, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: permKey, Value: Value{Data: json.RawMessage(`{"role":"editor"}`)}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Delete legacy KindPermission (v2 batch) so a tombstone exists!
	delPermRes, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: permKey, Base: pRes.Version}},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Now commit v3 items (scoped-permission, group-permission, tenant, tenant-member).
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{
			{Key: ScopedPermissionKey(z, "alice"), Value: Value{Data: json.RawMessage(`{"views_mode":"explicit","views":{"internal":"editor"}}`)}},
			{Key: GroupPermissionKey("alice", "p-grp"), Value: Value{Data: json.RawMessage(`{"role":"viewer"}`)}},
			{Key: TenantKey("acme"), Value: Value{Data: json.RawMessage(`{"max_zones":10}`)}},
			{Key: TenantMemberKey("alice", "acme"), Value: Value{Data: json.RawMessage(`{"role":"tenant_admin"}`)}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Export for v2: must omit all v3 items/batches, preserve KindPermission tombstone, and cap Received!
	var v2Chunks []SnapshotChunk
	omitted, err := s.ExportSnapshotForProtocol(ctx, 2, func(c SnapshotChunk) error {
		v2Chunks = append(v2Chunks, c)
		return nil
	})
	if err != nil {
		t.Fatalf("ExportSnapshotForProtocol(2): %v", err)
	}
	if !omitted {
		t.Fatal("expected omitted=true for protocol version 2")
	}
	if got := v2Chunks[0].Received[s.ServerID()]; got != delPermRes.Seq {
		t.Fatalf("v2 snapshot Received[self] = %d, want %d (just before v3 batch)", got, delPermRes.Seq)
	}
	sawPermTombstone := false
	for _, ch := range v2Chunks {
		for _, it := range ch.Items {
			if KindMinProtocolVersion(it.Key.Kind) > 2 {
				t.Fatalf("v2 snapshot leaked v3 item: %s", it.Key)
			}
			if it.Key == permKey && it.Value.IsZero() {
				sawPermTombstone = true
			}
		}
		for _, r := range ch.Reserve {
			if KindMinProtocolVersion(r.Key.Kind) > 2 {
				t.Fatalf("v2 snapshot leaked v3 reserve: %s", r.Key)
			}
		}
		for _, b := range ch.Batches {
			if BatchMinProtocolVersion(b) > 2 {
				t.Fatalf("v2 snapshot leaked v3 batch seq=%d", b.Seq)
			}
		}
	}
	if !sawPermTombstone {
		t.Fatal("v2 snapshot did not include KindPermission deletion tombstone")
	}

	// Import v2 snapshot into a peer that previously had legacy KindPermission -> fails closed!
	peer := openTestStore(t)
	if err := peer.ImportSnapshot(ctx, v2Chunks); err != nil {
		t.Fatalf("peer ImportSnapshot(v2Chunks): %v", err)
	}
	if _, err := peer.Item(ctx, permKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("peer should have zero KindPermission (fail-closed), got err=%v", err)
	}
	if _, err := peer.Item(ctx, ScopedPermissionKey(z, "alice")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("peer should not have KindScopedPermission, got err=%v", err)
	}

	// Export for v3: nothing omitted!
	var v3Chunks []SnapshotChunk
	omittedV3, err := s.ExportSnapshotForProtocol(ctx, 3, func(c SnapshotChunk) error {
		v3Chunks = append(v3Chunks, c)
		return nil
	})
	if err != nil || omittedV3 {
		t.Fatalf("ExportSnapshotForProtocol(3) = (omitted=%v, err=%v), want (false, nil)", omittedV3, err)
	}

	// Pruned-batch case: remove all batches from s while keeping v3 items in table item ->
	// ExportSnapshotForProtocol(2) must cap Received[selfID] to 0 so upgraded peers trigger full snapshot!
	if err := s.update(ctx, func(tx *txn) error {
		_, err := tx.exec("DELETE FROM batch")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var prunedChunks []SnapshotChunk
	omittedPruned, err := s.ExportSnapshotForProtocol(ctx, 2, func(c SnapshotChunk) error {
		prunedChunks = append(prunedChunks, c)
		return nil
	})
	if err != nil || !omittedPruned {
		t.Fatalf("pruned ExportSnapshotForProtocol(2) = (%v, %v), want (true, nil)", omittedPruned, err)
	}
	if got := prunedChunks[0].Received[s.ServerID()]; got != 0 {
		t.Fatalf("pruned v2 snapshot Received[self] = %d, want 0", got)
	}
}

func TestExportSnapshotForProtocolPartialPruning(t *testing.T) {
	ctx := t.Context()

	// Case 1 (exact reviewer scenario): old-tenant at seq=1, new-tenant at seq=2; prune ONLY seq=1
	// while keeping seq=2 alive in batch -> ExportSnapshotForProtocol(2) MUST cap rec[self] to 0
	// (not 1!) so an upgraded v3 peer requests a full snapshot instead of missing old-tenant forever.
	s := openTestStore(t)
	r1, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: TenantKey("old-tenant"), Value: Value{Data: json.RawMessage(`{"name":"Old"}`)}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	r2, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: TenantKey("new-tenant"), Value: Value{Data: json.RawMessage(`{"name":"New"}`)}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if r1.Seq != 1 || r2.Seq != 2 {
		t.Fatalf("unexpected seqs: r1=%d r2=%d, want 1 and 2", r1.Seq, r2.Seq)
	}
	if err := s.update(ctx, func(tx *txn) error {
		if _, err := tx.exec("DELETE FROM change WHERE version = ?", r1.Version.bytes()); err != nil {
			return err
		}
		_, err := tx.exec("DELETE FROM batch WHERE seq = 1")
		return err
	}); err != nil {
		t.Fatal(err)
	}

	var chunks []SnapshotChunk
	omitted, err := s.ExportSnapshotForProtocol(ctx, 2, func(c SnapshotChunk) error {
		chunks = append(chunks, c)
		return nil
	})
	if err != nil || !omitted {
		t.Fatalf("ExportSnapshotForProtocol(2) = (%v, %v), want (true, nil)", omitted, err)
	}
	if got := chunks[0].Received[s.ServerID()]; got != 0 {
		t.Fatalf("partially pruned v2 snapshot Received[self] = %d, want 0 (must not lose old-tenant at seq=1)", got)
	}
	for _, ch := range chunks {
		for _, b := range ch.Batches {
			if b.Origin == s.ServerID() {
				t.Fatalf("partially pruned v2 snapshot leaked batch seq=%d for pruned origin", b.Seq)
			}
		}
	}

	// Case 2: preceding v2 batch at seq=1, pruned v3 batch at seq=2, live v3 batch at seq=3 ->
	// ExportSnapshotForProtocol(2) still caps Received[self] to 0 and omits self batches.
	s2 := openTestStore(t)
	mustCommitZone(t, s2, "partial.example.")
	oldRes, err := s2.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: TenantKey("old-t"), Value: Value{Data: json.RawMessage(`{"name":"Old"}`)}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s2.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: TenantKey("new-t"), Value: Value{Data: json.RawMessage(`{"name":"New"}`)}}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s2.update(ctx, func(tx *txn) error {
		if _, err := tx.exec("DELETE FROM change WHERE version = ?", oldRes.Version.bytes()); err != nil {
			return err
		}
		_, err := tx.exec("DELETE FROM batch WHERE version = ?", oldRes.Version.bytes())
		return err
	}); err != nil {
		t.Fatal(err)
	}

	var chunks2 []SnapshotChunk
	omitted2, err := s2.ExportSnapshotForProtocol(ctx, 2, func(c SnapshotChunk) error {
		chunks2 = append(chunks2, c)
		return nil
	})
	if err != nil || !omitted2 {
		t.Fatalf("case 2 ExportSnapshotForProtocol(2) = (%v, %v), want (true, nil)", omitted2, err)
	}
	if got := chunks2[0].Received[s2.ServerID()]; got != 0 {
		t.Fatalf("case 2 partially pruned v2 snapshot Received[self] = %d, want 0", got)
	}
}

func TestProtocolClocksAndExportWithClocks(t *testing.T) {
	ctx := t.Context()
	s := openTestStore(t)
	self := s.ServerID()
	z := name("clocks.example.")

	// 1. Zone + account + record group + legacy permission (all v2).
	mustCommitZone(t, s, "clocks.example.")
	mustCommitAccount(t, s, "alice")
	if _, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{Author: "admin", Source: SourceAPI, Name: "c-grp"}); err != nil {
		t.Fatal(err)
	}
	permKey := Key{Kind: KindPermission, Zone: z, Account: "alice"}
	permRes, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: permKey, Value: Value{Data: json.RawMessage(`{"role":"editor"}`)}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	cV2, err := s.ProtocolClocks(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	if cV2[self] != permRes.Version {
		t.Fatalf("ProtocolClocks(2)[self] = %v, want %v", cV2[self], permRes.Version)
	}

	// 2. Pure v3 write MUST NOT advance ProtocolClocks(2), while ProtocolClocks(3) advances.
	tenantRes, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: TenantKey("acme"), Value: Value{Data: json.RawMessage(`{"name":"Acme"}`)}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	cV2AfterTenant, err := s.ProtocolClocks(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	if cV2AfterTenant[self] != permRes.Version {
		t.Fatalf("v3 tenant unexpectedly advanced ProtocolClocks(2): got %v, want %v", cV2AfterTenant[self], permRes.Version)
	}
	cV3, err := s.ProtocolClocks(ctx, 3)
	if err != nil {
		t.Fatal(err)
	}
	if cV3[self] != tenantRes.Version {
		t.Fatalf("ProtocolClocks(3)[self] = %v, want %v", cV3[self], tenantRes.Version)
	}

	// 3. Mixed batch (v2 OpDelete KindPermission + v3 OpPut KindScopedPermission) advances ProtocolClocks(2)!
	mixedRes, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{
			{Key: permKey, Base: permRes.Version},
			{Key: ScopedPermissionKey(z, "alice"), Value: Value{Data: json.RawMessage(`{"views_mode":"explicit","views":{"internal":"editor"}}`)}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	cV2AfterMixed, err := s.ProtocolClocks(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	if cV2AfterMixed[self] != mixedRes.Version {
		t.Fatalf("mixed batch did not advance ProtocolClocks(2): got %v, want %v", cV2AfterMixed[self], mixedRes.Version)
	}

	// 4. RRset & group_rrset edits advance ProtocolClocks(2), and ExportSnapshotForProtocolWithClocks
	// returns identical Clocks atomically in the same read transaction.
	grpEditRes, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin", Source: SourceAPI, Group: "c-grp",
		Edits: []GroupRRsetEdit{{Owner: "app", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.44"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	snapRes, err := s.ExportSnapshotForProtocolWithClocks(ctx, 2, func(SnapshotChunk) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if !snapRes.Omitted {
		t.Fatal("expected Omitted=true for protocol 2")
	}
	if snapRes.Clocks[self] != grpEditRes.Version {
		t.Fatalf("ExportSnapshotForProtocolWithClocks(2).Clocks[self] = %v, want %v", snapRes.Clocks[self], grpEditRes.Version)
	}
	cV2Final, err := s.ProtocolClocks(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	if cV2Final[self] != snapRes.Clocks[self] {
		t.Fatalf("ProtocolClocks(2)[self] = %v != snapshot Clocks[self] = %v", cV2Final[self], snapRes.Clocks[self])
	}
}

func TestMultitenancyF23CertCapabilitiesAndTenantQuotaJSONRoundTrip(t *testing.T) {
	ctx := t.Context()
	s := openTestStore(t)
	z := name("tenant-certs.example.")
	mustCommitZone(t, s, "tenant-certs.example.")
	mustCommitAccount(t, s, "ops")

	// Commit KindScopedPermission with F23 certificate capabilities and KindTenant with max_zone_certificates.
	spKey := ScopedPermissionKey(z, "ops")
	tkKey := TenantKey("acme-tls")
	spPayload := json.RawMessage(`{"role":"zone_admin","views_mode":"all","capabilities":{"manage_dnssec":true,"manage_certificates":true,"download_certificates":true}}`)
	tkPayload := json.RawMessage(`{"name":"Acme TLS","quotas":{"max_zones":10,"max_zone_certificates":25}}`)

	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{
			{Key: spKey, Value: Value{Data: spPayload}},
			{Key: tkKey, Value: Value{Data: tkPayload}},
		},
	}); err != nil {
		t.Fatalf("commit F23 multitenancy payloads: %v", err)
	}

	gotSP, err := s.Item(ctx, spKey)
	if err != nil {
		t.Fatalf("read KindScopedPermission: %v", err)
	}
	var spObj struct {
		Capabilities struct {
			ManageCertificates   bool `json:"manage_certificates"`
			DownloadCertificates bool `json:"download_certificates"`
		} `json:"capabilities"`
	}
	if err := json.Unmarshal(gotSP.Value.Data, &spObj); err != nil {
		t.Fatal(err)
	}
	if !spObj.Capabilities.ManageCertificates || !spObj.Capabilities.DownloadCertificates {
		t.Fatalf("F23 scoped permission capabilities lost: %s", gotSP.Value.Data)
	}

	gotTK, err := s.Item(ctx, tkKey)
	if err != nil {
		t.Fatalf("read KindTenant: %v", err)
	}
	var tkObj struct {
		Quotas struct {
			MaxZones            int `json:"max_zones"`
			MaxZoneCertificates int `json:"max_zone_certificates"`
		} `json:"quotas"`
	}
	if err := json.Unmarshal(gotTK.Value.Data, &tkObj); err != nil {
		t.Fatal(err)
	}
	if tkObj.Quotas.MaxZones != 10 || tkObj.Quotas.MaxZoneCertificates != 25 {
		t.Fatalf("F23 tenant quotas lost: %s", gotTK.Value.Data)
	}
}
