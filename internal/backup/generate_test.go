package backup

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestGenerateRulesBackupVerifyRestoreNewGroupAndRestoreZone(t *testing.T) {
	ctx := context.Background()
	src, _, _ := newPopulatedStore(t)

	rev := mustName(t, "0.2.192.in-addr.arpa.")
	fwd := mustName(t, "example.test.")

	// Create reverse zone 0.2.192.in-addr.arpa. and a named view "internal" on example.test.
	soaData, err := dns.ParseData(dns.TypeSOA, "ns1.example.test. hostmaster.example.test. 1 3600 600 86400 300", rev)
	if err != nil {
		t.Fatal(err)
	}
	soa, err := dns.NewRRset(rev, dns.TypeSOA, 3600, [][]byte{soaData})
	if err != nil {
		t.Fatal(err)
	}
	nsData, err := dns.ParseData(dns.TypeNS, "ns1.example.test.", rev)
	if err != nil {
		t.Fatal(err)
	}
	ns, err := dns.NewRRset(rev, dns.TypeNS, 3600, [][]byte{nsData})
	if err != nil {
		t.Fatal(err)
	}
	vd, err := store.EncodeViewData(store.ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := src.Commit(ctx, store.Edit{
		Author: "alice", Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: store.ZoneKey(rev), Value: store.Value{Data: json.RawMessage(`{}`)}},
			{Key: store.RRsetKey(rev, rev, dns.TypeSOA), Value: store.Value{RRset: &soa}},
			{Key: store.RRsetKey(rev, rev, dns.TypeNS), Value: store.Value{RRset: &ns}},
			{Key: store.ZoneViewKey(fwd, "internal"), Value: store.Value{Data: vd}},
		},
	}); err != nil {
		t.Fatalf("create reverse zone + view: %v", err)
	}

	meta := store.GenerateWriteMeta{Author: "alice", Source: store.SourceAPI}
	// Rule 1: linked_pair range rule on rev -> pairs onto fwd!
	if _, _, err := src.CreateGenerateRule(ctx, rev, "", store.GenerateRule{
		ID: "rev-pair", Priority: 10, Comment: "Reverse pair",
		Mode: "range", Start: 1, Stop: 254, LHS: "$", TTL: 3600, Type: "PTR",
		RHS: "host-$.example.test.", LinkedPair: true, LinkedZone: "example.test.",
	}, meta); err != nil {
		t.Fatalf("CreateGenerateRule rev-pair: %v", err)
	}
	// Rule 2: CIDR rule on fwd default view.
	if _, _, err := src.CreateGenerateRule(ctx, fwd, "", store.GenerateRule{
		ID: "fwd-cidr", Priority: 20, Mode: "cidr", CIDR: "198.51.100.0/24", TTL: 600, Type: "A",
		Template: "pool-{ip-dash}.example.test.",
	}, meta); err != nil {
		t.Fatalf("CreateGenerateRule fwd-cidr: %v", err)
	}
	// Rule 3: range rule on fwd named view "internal".
	if _, _, err := src.CreateGenerateRule(ctx, fwd, "internal", store.GenerateRule{
		ID: "fwd-int", Priority: 5, Mode: "range", Start: 1, Stop: 50, LHS: "int-$", TTL: 300, Type: "A",
		RHS: "10.0.0.$",
	}, meta); err != nil {
		t.Fatalf("CreateGenerateRule fwd-int: %v", err)
	}

	// 1. Create and Verify backup.
	key := testKey(t, 0x91)
	now := time.Date(2026, 12, 30, 6, 0, 0, 0, time.UTC)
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
	if ver.GenerateRules != 3 {
		t.Fatalf("VerifyResult.GenerateRules = %d, want 3", ver.GenerateRules)
	}

	// 2. RestoreNewGroup preserves 100% of KindGenerateRule + paired snapshot + owner cascade!
	targetDir := filepath.Join(t.TempDir(), "restored-gen")
	if _, err := RestoreNewGroup(ctx, backupPath, key, targetDir, false); err != nil {
		t.Fatalf("RestoreNewGroup: %v", err)
	}
	restored, err := store.Open(ctx, targetDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = restored.Close() }()

	for _, tc := range []struct {
		zone dns.Name
		view string
		id   string
	}{
		{rev, "", "rev-pair"},
		{fwd, "", "fwd-cidr"},
		{fwd, "internal", "fwd-int"},
	} {
		want, err := src.GetGenerateRule(ctx, tc.zone, tc.view, tc.id)
		if err != nil {
			t.Fatalf("src GetGenerateRule(%s,%s,%s): %v", tc.zone, tc.view, tc.id, err)
		}
		got, err := restored.GetGenerateRule(ctx, tc.zone, tc.view, tc.id)
		if err != nil {
			t.Fatalf("restored missing (%s,%s,%s): %v", tc.zone, tc.view, tc.id, err)
		}
		if got.Version != want.Version || got.Rule.Mode != want.Rule.Mode || got.Rule.LinkedZone != want.Rule.LinkedZone {
			t.Fatalf("restored rule mismatch: got %+v, want %+v", got, want)
		}
	}
	if snap := restored.ServedSnapshot(); snap.LookupGenerate(fwd, "").OwnCount() != 1 ||
		snap.LookupGenerate(fwd, "").PairedCount() != 1 ||
		snap.LookupGenerate(fwd, "internal").OwnCount() != 1 {
		t.Fatalf("restored ServedSnapshot generate counts incorrect")
	}

	// 3. RestoreZone into a fresh live store (zone creation) restores default + named view $GENERATE rules!
	liveStore, err := store.Open(ctx, filepath.Join(t.TempDir(), "live-fresh"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = liveStore.Close() }()

	rz1, err := RestoreZone(ctx, backupPath, key, liveStore, "example.test.", "operator")
	if err != nil {
		t.Fatalf("RestoreZone(example.test., new): %v", err)
	}
	if !rz1.Created || rz1.GenerateRulesRestored != 2 {
		t.Fatalf("RestoreZone(example.test.) = %+v, want Created=true GenerateRulesRestored=2", rz1)
	}
	if _, err := liveStore.GetGenerateRule(ctx, fwd, "", "fwd-cidr"); err != nil {
		t.Fatalf("liveStore missing fwd-cidr after RestoreZone: %v", err)
	}
	if _, err := liveStore.GetGenerateRule(ctx, fwd, "internal", "fwd-int"); err != nil {
		t.Fatalf("liveStore missing fwd-int after RestoreZone: %v", err)
	}
	// Restore reverse zone too -> paired rule becomes active automatically on example.test.!
	rzRev, err := RestoreZone(ctx, backupPath, key, liveStore, "0.2.192.in-addr.arpa.", "operator")
	if err != nil {
		t.Fatalf("RestoreZone(rev, new): %v", err)
	}
	if !rzRev.Created || rzRev.GenerateRulesRestored != 1 {
		t.Fatalf("RestoreZone(rev) = %+v, want Created=true GenerateRulesRestored=1", rzRev)
	}
	if liveStore.ServedSnapshot().LookupGenerate(fwd, "").PairedCount() != 1 {
		t.Fatal("paired rule did not activate after RestoreZone restored both zones")
	}

	// 4. RestoreZone over an EXISTING zone diffs $GENERATE rules (deletes extras, restores removed, reverts modified)!
	if _, _, err := liveStore.CreateGenerateRule(ctx, fwd, "", store.GenerateRule{
		ID: "extra-live", Mode: "range", Start: 1, Stop: 5, LHS: "x-$", TTL: 300, Type: "TXT", RHS: `"x"`,
	}, meta); err != nil {
		t.Fatal(err)
	}
	if _, err := liveStore.DeleteGenerateRule(ctx, fwd, "internal", "fwd-int", meta); err != nil {
		t.Fatal(err)
	}
	curCidr, err := liveStore.GetGenerateRule(ctx, fwd, "", "fwd-cidr")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := liveStore.UpdateGenerateRule(ctx, fwd, "", "fwd-cidr", store.GenerateRule{
		Priority: 99, Mode: "cidr", CIDR: "198.51.100.0/24", TTL: 120, Type: "A",
		Template: "changed-{ip-dash}.example.test.",
	}, curCidr.Version, meta); err != nil {
		t.Fatal(err)
	}

	rz2, err := RestoreZone(ctx, backupPath, key, liveStore, "example.test.", "operator")
	if err != nil {
		t.Fatalf("RestoreZone(example.test., existing): %v", err)
	}
	if rz2.Created || rz2.ChangesApplied == 0 {
		t.Fatalf("RestoreZone existing = %+v, want Created=false ChangesApplied>0", rz2)
	}
	if _, err := liveStore.GetGenerateRule(ctx, fwd, "", "extra-live"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("extra-live not deleted by RestoreZone: %v", err)
	}
	if gotInt, err := liveStore.GetGenerateRule(ctx, fwd, "internal", "fwd-int"); err != nil || gotInt.Rule.Stop != 50 {
		t.Fatalf("fwd-int not restored by RestoreZone: %+v %v", gotInt, err)
	}
	if gotCidr, err := liveStore.GetGenerateRule(ctx, fwd, "", "fwd-cidr"); err != nil || gotCidr.Rule.TTL != 600 || gotCidr.Rule.Template != "pool-{ip-dash}.example.test." {
		t.Fatalf("fwd-cidr not reverted by RestoreZone: %+v %v", gotCidr, err)
	}
}
