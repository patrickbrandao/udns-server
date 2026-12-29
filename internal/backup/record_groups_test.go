package backup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func rrText(t *testing.T, z *dns.Zone, owner string, typ dns.Type) []string {
	t.Helper()
	r := z.Lookup(mustName(t, owner), typ)
	if r.Kind != dns.Found {
		return nil
	}
	var out []string
	for rec := range r.Set.Records() {
		out = append(out, string(dns.AppendData(nil, rec.Type, rec.Data)))
	}
	slices.Sort(out)
	return out
}

func TestRecordGroupsBackupVerifyAndRestore(t *testing.T) {
	ctx := context.Background()
	src, _, _ := newPopulatedStore(t)

	// Create two Record Groups + one deleted group (producing dropped_group_rrset).
	if _, err := src.CreateRecordGroup(ctx, store.CreateRecordGroupRequest{
		Author: "alice", Source: store.SourceAPI, Name: "std-site-01", Description: "Standard web hosting",
	}); err != nil {
		t.Fatalf("CreateRecordGroup std-site-01: %v", err)
	}
	if _, err := src.CreateRecordGroup(ctx, store.CreateRecordGroupRequest{
		Author: "alice", Source: store.SourceAPI, Name: "mail-m365", Description: "M365 mail",
	}); err != nil {
		t.Fatalf("CreateRecordGroup mail-m365: %v", err)
	}
	ephRes, err := src.CreateRecordGroup(ctx, store.CreateRecordGroupRequest{
		Author: "alice", Source: store.SourceAPI, Name: "ephemeral",
	})
	if err != nil {
		t.Fatalf("CreateRecordGroup ephemeral: %v", err)
	}

	exp := time.Date(2030, 6, 1, 0, 0, 0, 0, time.UTC)
	if _, err := src.CommitGroupRRsets(ctx, store.GroupBatchRequest{
		Author: "alice", Source: store.SourceAPI, Group: "std-site-01",
		Edits: []store.GroupRRsetEdit{
			{Owner: "app", Type: dns.TypeA, TTL: 300, Records: []string{"198.51.100.10", "198.51.100.11"}, Meta: &store.GroupRRsetMetaPatch{SetWeights: true, Weights: []uint32{3, 1}, SetComment: true, Comment: "weighted app"}},
			{Owner: "@", Type: dns.TypeTXT, TTL: 300, Records: []string{`"v=spf1 a:{{zone}} ~all"`}, Meta: &store.GroupRRsetMetaPatch{SetMerge: true, Merge: true, SetExpiresAt: true, ExpiresAt: &exp}},
		},
	}); err != nil {
		t.Fatalf("CommitGroupRRsets std-site-01: %v", err)
	}
	if _, err := src.CommitGroupRRsets(ctx, store.GroupBatchRequest{
		Author: "alice", Source: store.SourceAPI, Group: "mail-m365",
		Edits: []store.GroupRRsetEdit{
			{Owner: "@", Type: dns.TypeMX, TTL: 600, Records: []string{"10 mail"}},
			{Owner: "@", Type: dns.TypeTXT, TTL: 300, Records: []string{`"dmarc={{zone_fqdn}}"`}, Meta: &store.GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
		},
	}); err != nil {
		t.Fatalf("CommitGroupRRsets mail-m365: %v", err)
	}
	if _, err := src.CommitGroupRRsets(ctx, store.GroupBatchRequest{
		Author: "alice", Source: store.SourceAPI, Group: "ephemeral",
		Edits: []store.GroupRRsetEdit{
			{Owner: "old", Type: dns.TypeA, TTL: 60, Records: []string{"192.0.2.99"}},
		},
	}); err != nil {
		t.Fatalf("CommitGroupRRsets ephemeral: %v", err)
	}
	if _, err := src.DeleteRecordGroup(ctx, store.DeleteRecordGroupRequest{
		Author: "alice", Source: store.SourceAPI, Name: "ephemeral", Base: ephRes.Version,
	}); err != nil {
		t.Fatalf("DeleteRecordGroup ephemeral: %v", err)
	}

	// Attach both groups to example.test. and std-site-01 to named view internal.
	z := mustName(t, "example.test.")
	if _, err := src.AttachRecordGroup(ctx, store.AttachGroupRequest{
		Author: "alice", Source: store.SourceAPI, Group: "std-site-01",
		Targets: []store.GroupTarget{{Zone: z}},
	}); err != nil {
		t.Fatalf("Attach std-site-01: %v", err)
	}
	if _, err := src.AttachRecordGroup(ctx, store.AttachGroupRequest{
		Author: "alice", Source: store.SourceAPI, Group: "mail-m365",
		Targets: []store.GroupTarget{{Zone: z}},
	}); err != nil {
		t.Fatalf("Attach mail-m365: %v", err)
	}
	if _, err := src.SetViewOptions(ctx, store.ViewOptionsChange{
		Author: "alice", Source: store.SourceAPI, Zone: z, View: "internal",
		Data: store.ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}, RecordGroups: []string{"std-site-01"}},
	}); err != nil {
		t.Fatalf("SetViewOptions: %v", err)
	}

	// Create, verify, and restore encrypted backup.
	key := testKey(t, 0x77)
	now := time.Date(2026, 12, 29, 4, 0, 0, 0, time.UTC)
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
	if ver.RecordGroups != 2 {
		t.Fatalf("VerifyResult.RecordGroups = %d, want 2", ver.RecordGroups)
	}
	if ver.GroupRRsets != 4 {
		t.Fatalf("VerifyResult.GroupRRsets = %d, want 4", ver.GroupRRsets)
	}

	targetDir := filepath.Join(t.TempDir(), "restored-rg")
	if _, err := RestoreNewGroup(ctx, backupPath, key, targetDir, false); err != nil {
		t.Fatalf("RestoreNewGroup: %v", err)
	}

	restored, err := store.Open(ctx, targetDir)
	if err != nil {
		t.Fatalf("store.Open(restored): %v", err)
	}
	defer func() { _ = restored.Close() }()

	// Verify groups, metadata, RRsets, linked zones, and compiled DNS responses.
	groups := restored.RecordGroups("")
	if len(groups) != 2 || groups[0].Name != "mail-m365" || groups[1].Name != "std-site-01" {
		t.Fatalf("restored RecordGroups = %+v", groups)
	}
	if _, ok := restored.RecordGroup("ephemeral"); ok {
		t.Fatal("deleted group ephemeral should not be active after restore")
	}
	if refs := restored.GroupZones("std-site-01"); len(refs) != 2 {
		t.Fatalf("restored GroupZones(std-site-01) = %+v, want 2 (zone + view)", refs)
	}
	served := restored.Zones().Find(z, dns.TypeA)
	if got := rrText(t, served, "app.example.test.", dns.TypeA); !slices.Equal(got, []string{"198.51.100.10", "198.51.100.11"}) {
		t.Fatalf("restored app A = %v", got)
	}
	if got := rrText(t, served, "example.test.", dns.TypeMX); !slices.Equal(got, []string{"10 mail.example.test."}) {
		t.Fatalf("restored MX = %v", got)
	}
	if got := rrText(t, served, "example.test.", dns.TypeTXT); !slices.Equal(got, []string{`"dmarc=example.test."`, `"v=spf1 a:example.test ~all"`}) {
		t.Fatalf("restored merged TXT = %v", got)
	}
	if hist, err := restored.GroupHistory(ctx, store.GroupHistoryQuery{Group: "std-site-01"}); err != nil || len(hist) < 2 {
		t.Fatalf("restored GroupHistory(std-site-01) = (%d, %v), want >= 2", len(hist), err)
	}
	if histDel, err := restored.GroupHistory(ctx, store.GroupHistoryQuery{Group: "ephemeral"}); err != nil || len(histDel) < 2 {
		t.Fatalf("restored GroupHistory(ephemeral) = (%d, %v), want >= 2", len(histDel), err)
	}

	// Verify reactive recompilation works seamlessly on the restored store!
	appItem, err := restored.GroupRRset(ctx, "std-site-01", "app", dns.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	if appItem.Meta.Comment != "weighted app" || !slices.Equal(appItem.Meta.Weights, []uint32{3, 1}) {
		t.Fatalf("restored app meta = %+v", appItem.Meta)
	}
	if _, err := restored.CommitGroupRRsets(ctx, store.GroupBatchRequest{
		Author: "alice", Source: store.SourceAPI, Group: "std-site-01",
		Edits: []store.GroupRRsetEdit{{
			Owner: "app", Type: dns.TypeA, Base: appItem.Version, TTL: 300, Records: []string{"203.0.113.55"},
		}},
	}); err != nil {
		t.Fatalf("edit group after restore: %v", err)
	}
	if got := rrText(t, restored.Zones().Find(z, dns.TypeA), "app.example.test.", dns.TypeA); !slices.Equal(got, []string{"203.0.113.55"}) {
		t.Fatalf("app A after post-restore group edit = %v, want [203.0.113.55]", got)
	}
}

func TestValidateAndDeliverChunkDuplicateGroupRRsetRejected(t *testing.T) {
	rel, err := dns.ParseGroupOwner("www")
	if err != nil {
		t.Fatal(err)
	}
	dup := store.SnapshotGroupRRset{
		Key: store.GroupRRsetKey("std-site-01", rel, dns.TypeA),
	}
	chunk := store.SnapshotChunk{
		Seq:         0,
		Start:       true,
		End:         true,
		GroupRRsets: []store.SnapshotGroupRRset{dup, dup},
	}
	summary := &VerifyResult{}
	err = validateAndDeliverChunk(
		0, 1, &chunk, summary,
		map[[32]byte]struct{}{}, map[[32]byte]struct{}{}, map[[32]byte]struct{}{},
		true, func(store.SnapshotChunk) error { return nil },
	)
	if !errors.Is(err, ErrCorruptPayload) {
		t.Fatalf("duplicate GroupRRset err = %v, want ErrCorruptPayload", err)
	}
}
