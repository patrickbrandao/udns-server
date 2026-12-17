package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func TestMigration0006FromSchema5(t *testing.T) {
	all, err := loadMigrations(migrationFiles)
	if err != nil {
		t.Fatal(err)
	}
	if got := SchemaVersion(); got != len(all) || got < 6 {
		t.Fatalf("SchemaVersion() = %d, want %d (>= 6)", got, len(all))
	}
	schema5 := all[:5]

	dir := t.TempDir()
	s5, err := open(t.Context(), dir, schema5)
	if err != nil {
		t.Fatal(err)
	}
	if err := s5.loadSyncState(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := s5.loadZones(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := s5.Commit(t.Context(), Edit{
		Author: "admin",
		Source: SourceCLI,
		Items:  newZone(testZone),
	}); err != nil {
		t.Fatal(err)
	}
	closeTest(t, s5)

	s, err := Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer closeTest(t, s)

	// New local tables work cleanly on upgraded database and never leak into ExportSnapshot.
	if _, err := s.RecordAudit(t.Context(), AuditEntry{
		Account: "admin", IP: "192.0.2.10", Origin: "web", Action: "zone.create", Target: testZone, Detail: "created",
	}); err != nil {
		t.Fatalf("RecordAudit: %v", err)
	}
	if _, err := s.RecordAccess(t.Context(), AccessEntry{
		Account: "admin", IP: "192.0.2.10", Method: "POST", Route: "/zones", Status: 201,
	}); err != nil {
		t.Fatalf("RecordAccess: %v", err)
	}
	until := s.now().UTC().Add(time.Hour)
	if _, err := s.SetSwitch(t.Context(), SwitchDebug, 0, true, &until); err != nil {
		t.Fatalf("SetSwitch: %v", err)
	}

	var chunks []SnapshotChunk
	if err := s.ExportSnapshot(t.Context(), func(c SnapshotChunk) error {
		chunks = append(chunks, c)
		return nil
	}); err != nil {
		t.Fatalf("ExportSnapshot: %v", err)
	}
	// Restore into a second store and verify local tables are empty there.
	dst, err := Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer closeTest(t, dst)
	if err := dst.ImportSnapshot(t.Context(), chunks); err != nil {
		t.Fatalf("ImportSnapshot: %v", err)
	}
	audits, err := dst.ListAudit(t.Context(), AuditFilter{})
	if err != nil || len(audits.Items) != 0 {
		t.Fatalf("dst.ListAudit = (%d, %v), want empty (local table must not sync)", len(audits.Items), err)
	}
	accesses, err := dst.ListAccess(t.Context(), AccessFilter{})
	if err != nil || len(accesses.Items) != 0 {
		t.Fatalf("dst.ListAccess = (%d, %v), want empty (local table must not sync)", len(accesses.Items), err)
	}
	sw, err := dst.GetSwitch(t.Context(), SwitchDebug)
	if err != nil || sw.Enabled || sw.Version != 0 {
		t.Fatalf("dst.GetSwitch(debug) = (%+v, %v), want disabled version 0", sw, err)
	}
}

func TestAuditAndAccessLogs(t *testing.T) {
	srv := newServer(t)
	s := srv.Store
	ctx := t.Context()

	receivedBefore, err := s.Received(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// Record 5 audit entries across two accounts and an anonymous entry.
	base := testStart
	entries := []AuditEntry{
		{Time: base, Account: "alice", IP: "192.0.2.1", Origin: "web", Action: "user.create", Target: "bob", Detail: "created"},
		{Time: base.Add(time.Minute), Account: "bob", IP: "192.0.2.2", Origin: "api", Action: "token.create", Target: "tok-1"},
		{Account: "alice", IP: "", Origin: "cli", Action: "password.reset", Target: "bob"},
		{Time: base.Add(3 * time.Minute), Account: "", IP: "198.51.100.5", Origin: "api", Action: "login.failed", Target: "root"},
		{Time: base.Add(4 * time.Minute), Account: "alice", IP: "192.0.2.1", Origin: "web", Action: "permission.set", Target: "bob", Detail: "editor"},
	}
	var ids []int64
	for _, e := range entries {
		got, err := s.RecordAudit(ctx, e)
		if err != nil {
			t.Fatalf("RecordAudit(%+v): %v", e, err)
		}
		if got.ID <= 0 {
			t.Fatalf("expected positive ID, got %d", got.ID)
		}
		ids = append(ids, got.ID)
	}

	// Recording audit/access never generates sync batches.
	receivedAfter, err := s.Received(ctx)
	if err != nil || len(receivedAfter) != len(receivedBefore) {
		t.Fatalf("audit write altered Received: before=%v after=%v err=%v", receivedBefore, receivedAfter, err)
	}

	// Paginate all audit entries newest-to-oldest with Limit=2.
	var gotIDs []int64
	cursor := ""
	for pages := 0; ; pages++ {
		page, err := s.ListAudit(ctx, AuditFilter{Cursor: cursor, Limit: 2})
		if err != nil {
			t.Fatalf("ListAudit page %d: %v", pages, err)
		}
		for _, it := range page.Items {
			gotIDs = append(gotIDs, it.ID)
		}
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
		if pages > 10 {
			t.Fatal("too many pages")
		}
	}
	wantReverse := []int64{ids[4], ids[3], ids[2], ids[1], ids[0]}
	if len(gotIDs) != len(wantReverse) {
		t.Fatalf("got %d audit IDs %v, want %v", len(gotIDs), gotIDs, wantReverse)
	}
	for i := range wantReverse {
		if gotIDs[i] != wantReverse[i] {
			t.Fatalf("audit order mismatch: got %v, want %v", gotIDs, wantReverse)
		}
	}

	// Filter by account.
	alicePage, err := s.ListAudit(ctx, AuditFilter{Account: "alice", Limit: 100})
	if err != nil {
		t.Fatalf("ListAudit(alice): %v", err)
	}
	if len(alicePage.Items) != 3 || alicePage.NextCursor != "" {
		t.Fatalf("alice audit items = %d, next=%q, want 3, empty", len(alicePage.Items), alicePage.NextCursor)
	}

	// Invalid inputs and cursors.
	if _, err := s.RecordAudit(ctx, AuditEntry{Origin: "", Action: "x"}); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("empty origin err = %v, want ErrInvalidInput", err)
	}
	if _, err := s.RecordAudit(ctx, AuditEntry{Origin: "web", Action: ""}); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("empty action err = %v, want ErrInvalidInput", err)
	}
	if _, err := s.ListAudit(ctx, AuditFilter{Limit: -1}); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("negative limit err = %v, want ErrInvalidInput", err)
	}
	for _, bad := range []string{"not-base64!!!", "aWQ6MA", "aWQ6LTE", "eDp5", strings.Repeat("a", 80), "aWQ6MQ=="} {
		if _, err := s.ListAudit(ctx, AuditFilter{Cursor: bad}); !errors.Is(err, ErrInvalidCursor) {
			t.Errorf("bad cursor %q err = %v, want ErrInvalidCursor", bad, err)
		}
	}
	// Limit above MaxLogListLimit is clamped without error.
	if _, err := s.ListAudit(ctx, AuditFilter{Limit: MaxLogListLimit + 500}); err != nil {
		t.Errorf("large limit err = %v", err)
	}

	// Access log recording, reverse pagination and account filter.
	accEntries := []AccessEntry{
		{Time: base, Account: "", IP: "198.51.100.7", Method: "POST", Route: "/session", Status: 401},
		{Time: base.Add(time.Second), Account: "alice", IP: "192.0.2.1", Method: "GET", Route: "/zones", Status: 200},
		{Account: "alice", IP: "192.0.2.1", Method: "PUT", Route: "/zones/example.com/query-log", Status: 200},
		{Time: base.Add(3 * time.Second), Account: "bob", IP: "192.0.2.2", Method: "GET", Route: "/status", Status: 403},
	}
	var accIDs []int64
	for _, e := range accEntries {
		got, err := s.RecordAccess(ctx, e)
		if err != nil {
			t.Fatalf("RecordAccess: %v", err)
		}
		accIDs = append(accIDs, got.ID)
	}
	p1, err := s.ListAccess(ctx, AccessFilter{Limit: 2})
	if err != nil || len(p1.Items) != 2 || p1.NextCursor == "" {
		t.Fatalf("ListAccess p1 = (%d, %q, %v)", len(p1.Items), p1.NextCursor, err)
	}
	if p1.Items[0].ID != accIDs[3] || p1.Items[1].ID != accIDs[2] {
		t.Fatalf("ListAccess p1 order wrong: %+v", p1.Items)
	}
	p2, err := s.ListAccess(ctx, AccessFilter{Cursor: p1.NextCursor, Limit: 2})
	if err != nil || len(p2.Items) != 2 || p2.NextCursor != "" {
		t.Fatalf("ListAccess p2 = (%d, %q, %v)", len(p2.Items), p2.NextCursor, err)
	}
	if p2.Items[0].ID != accIDs[1] || p2.Items[1].ID != accIDs[0] {
		t.Fatalf("ListAccess p2 order wrong: %+v", p2.Items)
	}
	aliceAcc, err := s.ListAccess(ctx, AccessFilter{Account: "alice"})
	if err != nil || len(aliceAcc.Items) != 2 {
		t.Fatalf("ListAccess(alice) = (%d, %v), want 2", len(aliceAcc.Items), err)
	}

	// Access validation errors.
	if _, err := s.RecordAccess(ctx, AccessEntry{Method: "", Route: "/x", Status: 200}); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("empty method err = %v", err)
	}
	if _, err := s.RecordAccess(ctx, AccessEntry{Method: "GET", Route: "", Status: 200}); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("empty route err = %v", err)
	}
	if _, err := s.RecordAccess(ctx, AccessEntry{Method: "GET", Route: "/x", Status: 99}); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("invalid status err = %v", err)
	}
	if _, err := s.ListAccess(ctx, AccessFilter{Limit: -2}); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("negative access limit err = %v", err)
	}
	if _, err := s.ListAccess(ctx, AccessFilter{Cursor: "bad!"}); !errors.Is(err, ErrInvalidCursor) {
		t.Errorf("bad access cursor err = %v", err)
	}
}

func TestLocalSwitchesAndRestartExpiration(t *testing.T) {
	dir := t.TempDir()
	now := testStart
	openWithClock := func() *Store {
		s, err := Open(t.Context(), dir)
		if err != nil {
			t.Fatal(err)
		}
		s.now = func() time.Time { return now }
		return s
	}

	s := openWithClock()
	ctx := t.Context()

	// Initial state: off, version 0.
	st, err := s.GetSwitch(ctx, SwitchQueryLog)
	if err != nil || st.Enabled || st.Until != nil || st.Version != 0 {
		t.Fatalf("initial GetSwitch = (%+v, %v), want disabled v0", st, err)
	}

	// Invalid switch name and durations.
	if _, err := s.GetSwitch(ctx, "unknown"); !errors.Is(err, ErrInvalidSwitch) {
		t.Errorf("unknown GetSwitch err = %v", err)
	}
	if _, err := s.SetSwitch(ctx, "unknown", 0, false, nil); !errors.Is(err, ErrInvalidSwitch) {
		t.Errorf("unknown SetSwitch err = %v", err)
	}
	if _, err := s.SetSwitch(ctx, SwitchQueryLog, 0, true, nil); !errors.Is(err, ErrInvalidSwitch) {
		t.Errorf("enable without until err = %v", err)
	}
	past := now.Add(-time.Second)
	if _, err := s.SetSwitch(ctx, SwitchQueryLog, 0, true, &past); !errors.Is(err, ErrInvalidSwitch) {
		t.Errorf("enable with past until err = %v", err)
	}
	tooLong := now.Add(MaxSwitchDuration + time.Second)
	if _, err := s.SetSwitch(ctx, SwitchQueryLog, 0, true, &tooLong); !errors.Is(err, ErrInvalidSwitch) {
		t.Errorf("enable > 72h err = %v", err)
	}
	validUntil := now.Add(6 * time.Hour)
	if _, err := s.SetSwitch(ctx, SwitchQueryLog, 0, false, &validUntil); !errors.Is(err, ErrInvalidSwitch) {
		t.Errorf("disable with until err = %v", err)
	}

	// Turn query_log on for 6h.
	st, err = s.SetSwitch(ctx, SwitchQueryLog, 0, true, &validUntil)
	if err != nil || !st.Enabled || st.Until == nil || !st.Until.Equal(validUntil) || st.Version != 1 {
		t.Fatalf("SetSwitch enable = (%+v, %v)", st, err)
	}

	// Stale expectedVersion returns *SwitchConflictError with current state.
	var conflict *SwitchConflictError
	if _, err := s.SetSwitch(ctx, SwitchQueryLog, 0, false, nil); !errors.As(err, &conflict) {
		t.Fatalf("stale SetSwitch err = %v, want *SwitchConflictError", err)
	}
	if conflict.Current.Version != 1 || !conflict.Current.Enabled || conflict.Error() == "" {
		t.Fatalf("unexpected conflict payload: %+v", conflict)
	}

	// Reopen before deadline: still enabled (persisted across restart).
	closeTest(t, s)
	now = now.Add(3 * time.Hour)
	s = openWithClock()
	st, err = s.GetSwitch(ctx, SwitchQueryLog)
	if err != nil || !st.Enabled || st.Version != 1 || st.Until == nil || !st.Until.Equal(validUntil) {
		t.Fatalf("after restart before deadline: (%+v, %v)", st, err)
	}

	// Reopen after deadline: automatically disabled while preserving optimistic version (specs/014:97).
	closeTest(t, s)
	now = validUntil
	s = openWithClock()
	st, err = s.GetSwitch(ctx, SwitchQueryLog)
	if err != nil || st.Enabled || st.Until != nil || st.Version != 1 {
		t.Fatalf("after restart at deadline: (%+v, %v), want disabled v1", st, err)
	}

	// Conflict after expiration reports effective disabled state and version 1.
	conflict = nil
	if _, err := s.SetSwitch(ctx, SwitchQueryLog, 0, false, nil); !errors.As(err, &conflict) || conflict.Current.Enabled || conflict.Current.Version != 1 {
		t.Fatalf("conflict after expiration = (%v, %+v)", err, conflict)
	}

	// Explicit disable increments version to 2.
	st, err = s.SetSwitch(ctx, SwitchQueryLog, 1, false, nil)
	if err != nil || st.Enabled || st.Until != nil || st.Version != 2 {
		t.Fatalf("explicit disable = (%+v, %v), want disabled v2", st, err)
	}
	closeTest(t, s)
}

func TestZoneQueryLogSyncAndExpiration(t *testing.T) {
	a := newServer(t)
	b := newServer(t)
	ctx := t.Context()

	// Helper coverage for ParseZoneData / EncodeZoneData.
	if zd := ParseZoneData(nil); zd.QueryLogEnabled || zd.QueryLogUntil != nil {
		t.Fatalf("ParseZoneData(nil) = %+v", zd)
	}
	if zd := ParseZoneData(json.RawMessage(`not-json`)); zd.QueryLogEnabled {
		t.Fatalf("ParseZoneData(bad) = %+v", zd)
	}
	if zd := ParseZoneData(json.RawMessage(`{"query_log_enabled":false,"query_log_until":"2030-01-01T00:00:00Z"}`)); zd.QueryLogEnabled || zd.QueryLogUntil != nil {
		t.Fatalf("ParseZoneData(disabled with until) = %+v", zd)
	}
	if enc := string(EncodeZoneData(ZoneData{})); enc != `{}` {
		t.Fatalf("EncodeZoneData(off) = %s, want {}", enc)
	}
	u0 := testStart.Add(2 * time.Hour)
	enc := EncodeZoneData(ZoneData{QueryLogEnabled: true, QueryLogUntil: &u0})
	if dec := ParseZoneData(enc); !dec.QueryLogEnabled || dec.QueryLogUntil == nil || !dec.QueryLogUntil.Equal(u0) {
		t.Fatalf("round-trip ZoneData = %+v", dec)
	}

	// Create zone on server A with an unknown future JSON field to prove preservation.
	zk := ZoneKey(name(testZone))
	zItems := newZone(testZone)
	zItems[0].Value = Value{Data: json.RawMessage(`{"future_flag":42}`)}
	res := a.commit(t, zItems...)
	b.receive(t, res)

	// Enable indefinitely on server A.
	info, ok := a.ZoneInfo(zk)
	if !ok || info.QueryLogEnabled || a.ZoneQueryLogActive(name(testZone)) {
		t.Fatalf("initial ZoneInfo = (%+v, %v)", info, ok)
	}
	r1, err := a.SetZoneQueryLog(ctx, ZoneQueryLogChange{
		Author: "admin", Source: SourceWeb, Zone: zk, Base: info.Version, Enabled: true, Until: nil,
	})
	if err != nil {
		t.Fatalf("SetZoneQueryLog indefinite: %v", err)
	}
	infoA, _ := a.ZoneInfo(zk)
	if !infoA.QueryLogEnabled || infoA.QueryLogUntil != nil || !a.ZoneQueryLogActive(name(testZone)) {
		t.Fatalf("after enable: ZoneInfo=%+v", infoA)
	}
	// Future field preserved in KindZone JSON.
	rawZone := a.item(t, zk)
	if !strings.Contains(string(rawZone.Value.Data), `"future_flag":42`) {
		t.Errorf("future_flag lost from KindZone JSON: %s", rawZone.Value.Data)
	}

	// Sync batch to server B and verify ZoneInfo updates there too.
	b.receive(t, a.batch(t, r1))
	infoB, ok := b.ZoneInfo(zk)
	if !ok || !infoB.QueryLogEnabled || infoB.QueryLogUntil != nil || !b.ZoneQueryLogActive(name(testZone)) {
		t.Fatalf("synced ZoneInfo on B = (%+v, %v)", infoB, ok)
	}

	// Enable with 12h deadline on server A.
	until := a.clock.Add(12 * time.Hour)
	if _, err := a.SetZoneQueryLog(ctx, ZoneQueryLogChange{
		Author: "admin", Source: SourceAPI, Zone: zk, Base: infoA.Version, Enabled: true, Until: &until,
	}); err != nil {
		t.Fatalf("SetZoneQueryLog timed: %v", err)
	}
	infoA, _ = a.ZoneInfo(zk)
	if !infoA.QueryLogEnabled || infoA.QueryLogUntil == nil || !infoA.QueryLogUntil.Equal(until) {
		t.Fatalf("timed ZoneInfo = %+v", infoA)
	}

	// Advance clock past deadline: automatically inactive without any write!
	a.clock = until
	infoExpired, _ := a.ZoneInfo(zk)
	if infoExpired.QueryLogEnabled || infoExpired.QueryLogUntil != nil || a.ZoneQueryLogActive(name(testZone)) {
		t.Fatalf("expired ZoneInfo = %+v, want disabled", infoExpired)
	}
	// Non-existent zone returns false for ZoneQueryLogActive.
	if a.ZoneQueryLogActive(name("nope.test.")) {
		t.Fatal("ZoneQueryLogActive on unknown zone = true")
	}

	// Optimistic conflict with stale Base.
	var conflict *ConflictError
	if _, err := a.SetZoneQueryLog(ctx, ZoneQueryLogChange{
		Author: "admin", Source: SourceAPI, Zone: zk, Base: info.Version, Enabled: false,
	}); !errors.As(err, &conflict) {
		t.Fatalf("stale SetZoneQueryLog err = %v, want *ConflictError", err)
	}

	// Disable cleanly with current Base.
	if _, err := a.SetZoneQueryLog(ctx, ZoneQueryLogChange{
		Author: "admin", Source: SourceAPI, Zone: zk, Base: infoExpired.Version, Enabled: false,
	}); err != nil {
		t.Fatalf("SetZoneQueryLog disable: %v", err)
	}

	// Validation errors.
	if _, err := a.SetZoneQueryLog(ctx, ZoneQueryLogChange{
		Author: "admin", Source: SourceAPI, Zone: Key{Kind: KindAccount, Account: "a"}, Enabled: false,
	}); !errors.Is(err, ErrKind) {
		t.Errorf("non-zone key err = %v, want ErrKind", err)
	}
	if _, err := a.SetZoneQueryLog(ctx, ZoneQueryLogChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(name("missing.test.")), Enabled: true,
	}); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing zone err = %v, want ErrNotFound", err)
	}
	badUntil := a.clock.Add(MaxSwitchDuration + time.Minute)
	if _, err := a.SetZoneQueryLog(ctx, ZoneQueryLogChange{
		Author: "admin", Source: SourceAPI, Zone: zk, Base: a.item(t, zk).Version, Enabled: true, Until: &badUntil,
	}); !errors.Is(err, ErrInvalidSwitch) {
		t.Errorf(">72h zone query log err = %v, want ErrInvalidSwitch", err)
	}
	okUntil := a.clock.Add(time.Hour)
	if _, err := a.SetZoneQueryLog(ctx, ZoneQueryLogChange{
		Author: "admin", Source: SourceAPI, Zone: zk, Base: a.item(t, zk).Version, Enabled: false, Until: &okUntil,
	}); !errors.Is(err, ErrInvalidSwitch) {
		t.Errorf("disable with until err = %v, want ErrInvalidSwitch", err)
	}
	errDenied := errors.New("denied")
	if _, err := a.SetZoneQueryLog(ctx, ZoneQueryLogChange{
		Author: "admin", Source: SourceAPI, Zone: zk, Base: a.item(t, zk).Version, Enabled: true,
		Allowed: func(context.Context) error { return errDenied },
	}); !errors.Is(err, errDenied) {
		t.Errorf("Allowed err = %v, want errDenied", err)
	}
}

func TestBackupRestoreNewGroupAndResetIdentity(t *testing.T) {
	ctx := t.Context()
	src := newServer(t)
	if _, err := src.InitGroup(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if err := src.MarkFirstCopyDone(ctx); err != nil {
		t.Fatal(err)
	}

	zk := ZoneKey(name(testZone))
	src.commit(t, newZone(testZone)...)
	src.commit(t,
		rr(testZone, "www", dns.TypeA, "192.0.2.42"),
		data(Key{Kind: KindAccount, Account: "alice"}, `{"role":"admin"}`, "hash-alice"),
		data(Key{Kind: KindPermission, Zone: name(testZone), Account: "alice"}, `{"role":"editor"}`, ""),
		data(Key{Kind: KindToken, Account: "alice", ID: "tok1"}, `{"name":"ci"}`, "token-secret-1"),
		data(Key{Kind: KindTSIGKey, Zone: name(testZone), Account: "alice", ID: "tsig1"}, `{"alg":"hmac-sha256"}`, "tsig-secret-1"),
		data(Key{Kind: KindServer, ID: src.ServerID().String()}, `{"name":"ns1"}`, ""),
		data(Key{Kind: KindServer, ID: "0000000000000099"}, `{"name":"ns2"}`, ""),
	)
	// Enable DNSSEC so there is a real DNSSEC key with private material and DS.
	d, err := src.DNSSEC(zk)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := src.ChangeDNSSEC(ctx, DNSSECChange{
		Author: "alice", Source: SourceCLI, Zone: zk, Base: d.Version, Action: EnableDNSSEC,
		NewKey: NewDNSSECKey{Algorithm: 13, PublicKey: []byte("dnskey-public-bytes"), Private: Private("dnskey-private-bytes")},
	}); err != nil {
		t.Fatalf("EnableDNSSEC: %v", err)
	}
	dBefore, err := src.DNSSEC(zk)
	if err != nil || len(dBefore.Keys) != 1 {
		t.Fatalf("src DNSSEC = (%+v, %v)", dBefore, err)
	}
	privKeyBefore, err := src.Private(ctx, dBefore.Keys[0].Item(zk))
	if err != nil {
		t.Fatalf("src DNSSEC private: %v", err)
	}

	var chunks []SnapshotChunk
	if err := src.ExportSnapshot(ctx, func(c SnapshotChunk) error {
		chunks = append(chunks, c)
		return nil
	}); err != nil {
		t.Fatalf("ExportSnapshot: %v", err)
	}

	// Destination server already has old unrelated data, old group_id, old logs and switches.
	dstDir := t.TempDir()
	dst, err := Open(ctx, dstDir)
	if err != nil {
		t.Fatal(err)
	}
	oldDstID := dst.ServerID()
	oldGroupID, err := dst.InitGroup(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dst.Commit(ctx, Edit{Author: "old", Source: SourceCLI, Items: newZone("stale.test.")}); err != nil {
		t.Fatal(err)
	}
	if _, err := dst.RecordAccess(ctx, AccessEntry{IP: "192.0.2.1", Method: "GET", Route: "/old", Status: 200}); err != nil {
		t.Fatal(err)
	}
	if _, err := dst.RecordAudit(ctx, AuditEntry{Origin: "cli", Action: "old.action", Target: "x"}); err != nil {
		t.Fatal(err)
	}
	u := dst.now().UTC().Add(time.Hour)
	if _, err := dst.SetSwitch(ctx, SwitchQueryLog, 0, true, &u); err != nil {
		t.Fatal(err)
	}

	// Restore with newGroup = true (--new-group).
	if err := dst.ImportBackupSnapshot(ctx, chunks, true); err != nil {
		t.Fatalf("ImportBackupSnapshot(--new-group): %v", err)
	}

	newID := dst.ServerID()
	if newID == 0 || newID == oldDstID || newID == src.ServerID() {
		t.Fatalf("new ServerID = %s, must differ from old (%s) and src (%s)", newID, oldDstID, src.ServerID())
	}
	if gid, ok := dst.GroupID(); ok || gid != nil {
		t.Fatalf("GroupID after --new-group = (%x, %v), want (nil, false) (old=%x)", gid, ok, oldGroupID)
	}
	if !dst.FirstCopyDone() {
		t.Fatal("FirstCopyDone = false after backup restore")
	}

	// Stale zone is gone; backup zone, RRsets, DNSSEC key (same private & DS), account, permission, token, TSIG all restored!
	if _, ok := dst.ZoneInfo(ZoneKey(name("stale.test."))); ok {
		t.Fatal("stale.test. survived --new-group restore")
	}
	if _, ok := dst.ZoneInfo(zk); !ok {
		t.Fatal("restored zone missing from ZoneInfo")
	}
	if _, err := dst.Item(ctx, RRsetKey(name(testZone), name("www."+testZone), dns.TypeA)); err != nil {
		t.Fatalf("restored www A missing: %v", err)
	}
	dAfter, err := dst.DNSSEC(zk)
	if err != nil || len(dAfter.Keys) != 1 || dAfter.Keys[0].ID != dBefore.Keys[0].ID || !bytes.Equal(dAfter.Keys[0].PublicKey, dBefore.Keys[0].PublicKey) {
		t.Fatalf("DNSSEC key/DS mismatch: got %+v, want %+v (err %v)", dAfter, dBefore, err)
	}
	privKeyAfter, err := dst.Private(ctx, dAfter.Keys[0].Item(zk))
	if err != nil || !bytes.Equal(privKeyAfter.Reveal(), privKeyBefore.Reveal()) {
		t.Fatalf("DNSSEC private key mismatch after restore: err=%v", err)
	}
	if got, err := dst.Private(ctx, Key{Kind: KindToken, Account: "alice", ID: "tok1"}); err != nil || string(got.Reveal()) != "token-secret-1" {
		t.Fatalf("restored token secret = (%q, %v)", string(got.Reveal()), err)
	}
	if got, err := dst.Private(ctx, Key{Kind: KindTSIGKey, Zone: name(testZone), Account: "alice", ID: "tsig1"}); err != nil || string(got.Reveal()) != "tsig-secret-1" {
		t.Fatalf("restored TSIG secret = (%q, %v)", string(got.Reveal()), err)
	}

	// Old KindServer entries and local logs/switches were removed.
	servers, err := dst.Items(ctx, Query{Kind: KindServer})
	if err != nil || len(servers) != 0 {
		t.Fatalf("KindServer after --new-group = (%d, %v), want 0", len(servers), err)
	}
	if acc, err := dst.ListAccess(ctx, AccessFilter{}); err != nil || len(acc.Items) != 0 {
		t.Fatalf("access_log after --new-group = (%d, %v), want 0", len(acc.Items), err)
	}
	if aud, err := dst.ListAudit(ctx, AuditFilter{}); err != nil || len(aud.Items) != 0 {
		t.Fatalf("audit_log after --new-group = (%d, %v), want 0", len(aud.Items), err)
	}
	if sw, err := dst.GetSwitch(ctx, SwitchQueryLog); err != nil || sw.Enabled || sw.Version != 0 {
		t.Fatalf("switch after --new-group = (%+v, %v), want off v0", sw, err)
	}

	// Server can commit new batches with its fresh identity and survive reopen.
	if _, err := dst.Commit(ctx, Edit{
		Author: "alice", Source: SourceCLI,
		Items: []EditItem{rr(testZone, "api", dns.TypeA, "192.0.2.99")},
	}); err != nil {
		t.Fatalf("Commit after restore: %v", err)
	}
	closeTest(t, dst)

	reopened, err := Open(ctx, dstDir)
	if err != nil {
		t.Fatal(err)
	}
	defer closeTest(t, reopened)
	if reopened.ServerID() != newID {
		t.Fatalf("reopened ServerID = %s, want %s", reopened.ServerID(), newID)
	}
	if _, ok := reopened.GroupID(); ok {
		t.Fatal("reopened GroupID should still be unset")
	}

	// Test ResetIdentityForNewGroup standalone and ImportBackupSnapshot(newGroup=false).
	if _, err := reopened.InitGroup(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.Commit(ctx, Edit{
		Author: "alice", Source: SourceCLI,
		Items: []EditItem{data(Key{Kind: KindServer, ID: reopened.ServerID().String()}, `{"name":"self"}`, "")},
	}); err != nil {
		t.Fatal(err)
	}
	resetID, err := reopened.ResetIdentityForNewGroup(ctx)
	if err != nil {
		t.Fatalf("ResetIdentityForNewGroup: %v", err)
	}
	if resetID == 0 || resetID == newID {
		t.Fatalf("ResetIdentityForNewGroup returned %s, want new distinct ID", resetID)
	}
	if _, ok := reopened.GroupID(); ok {
		t.Fatal("GroupID still set after ResetIdentityForNewGroup")
	}
	if srvs, err := reopened.Items(ctx, Query{Kind: KindServer}); err != nil || len(srvs) != 0 {
		t.Fatalf("KindServer after ResetIdentityForNewGroup = (%d, %v), want 0", len(srvs), err)
	}

	// Non-new-group restore also rotates ServerID to avoid sequence collisions.
	dst2, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer closeTest(t, dst2)
	beforeID := dst2.ServerID()
	if err := dst2.ImportBackupSnapshot(ctx, chunks, false); err != nil {
		t.Fatalf("ImportBackupSnapshot(newGroup=false): %v", err)
	}
	if dst2.ServerID() == beforeID || dst2.ServerID() == src.ServerID() {
		t.Fatalf("dst2 ServerID = %s, want fresh ID", dst2.ServerID())
	}

	// Closed store error paths for operational methods.
	closedStore, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	closeTest(t, closedStore)
	if _, err := closedStore.RecordAudit(ctx, AuditEntry{Origin: "cli", Action: "x"}); !errors.Is(err, ErrClosed) {
		t.Errorf("closed RecordAudit = %v", err)
	}
	if _, err := closedStore.ListAudit(ctx, AuditFilter{}); !errors.Is(err, ErrClosed) {
		t.Errorf("closed ListAudit = %v", err)
	}
	if _, err := closedStore.RecordAccess(ctx, AccessEntry{Method: "GET", Route: "/", Status: 200}); !errors.Is(err, ErrClosed) {
		t.Errorf("closed RecordAccess = %v", err)
	}
	if err := closedStore.RecordAccessBatch(ctx, []AccessEntry{{Method: "GET", Route: "/", Status: 200}}); !errors.Is(err, ErrClosed) {
		t.Errorf("closed RecordAccessBatch(non-empty) = %v", err)
	}
	if err := closedStore.RecordAccessBatch(ctx, nil); !errors.Is(err, ErrClosed) {
		t.Errorf("closed RecordAccessBatch(nil) = %v", err)
	}
	if err := closedStore.RecordAccessBatch(ctx, []AccessEntry{}); !errors.Is(err, ErrClosed) {
		t.Errorf("closed RecordAccessBatch(empty) = %v", err)
	}
	if _, err := closedStore.ListAccess(ctx, AccessFilter{}); !errors.Is(err, ErrClosed) {
		t.Errorf("closed ListAccess = %v", err)
	}
	if _, err := closedStore.GetSwitch(ctx, SwitchDebug); !errors.Is(err, ErrClosed) {
		t.Errorf("closed GetSwitch = %v", err)
	}
	if _, err := closedStore.SetSwitch(ctx, SwitchDebug, 0, false, nil); !errors.Is(err, ErrClosed) {
		t.Errorf("closed SetSwitch = %v", err)
	}
	if _, err := closedStore.ResetIdentityForNewGroup(ctx); !errors.Is(err, ErrClosed) {
		t.Errorf("closed ResetIdentityForNewGroup = %v", err)
	}
	if _, err := closedStore.Purge(ctx, RetentionOptions{}); !errors.Is(err, ErrClosed) {
		t.Errorf("closed Purge = %v", err)
	}
}

func TestRecordAccessBatch(t *testing.T) {
	srv := newServer(t)
	s := srv.Store
	ctx := t.Context()

	receivedBefore, err := s.Received(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// Empty batches (nil and empty slice) on an open store are no-ops.
	if err := s.RecordAccessBatch(ctx, nil); err != nil {
		t.Fatalf("RecordAccessBatch(nil): %v", err)
	}
	if err := s.RecordAccessBatch(ctx, []AccessEntry{}); err != nil {
		t.Fatalf("RecordAccessBatch(empty): %v", err)
	}
	emptyPage, err := s.ListAccess(ctx, AccessFilter{})
	if err != nil || len(emptyPage.Items) != 0 {
		t.Fatalf("ListAccess after empty batches = (%d, %v), want 0", len(emptyPage.Items), err)
	}

	// Multi-entry batch with explicit UTC, non-UTC, and zero times preserves order and UTC normalization.
	brt := time.FixedZone("BRT", -3*3600)
	base := testStart.UTC()
	nonUTC := base.Add(time.Second).In(brt)
	batch := []AccessEntry{
		{Time: base, Account: "", IP: "198.51.100.1", Method: "POST", Route: "/session", Status: 401},
		{Time: nonUTC, Account: "alice", IP: "192.0.2.1", Method: "GET", Route: "/zones", Status: 200},
		{Account: "alice", IP: "192.0.2.1", Method: "GET", Route: "/zones/example.com", Status: 200},
		{Time: base.Add(3 * time.Second), Account: "bob", IP: "192.0.2.2", Method: "DELETE", Route: "/tokens/1", Status: 204},
	}
	if err := s.RecordAccessBatch(ctx, batch); err != nil {
		t.Fatalf("RecordAccessBatch: %v", err)
	}
	// Caller slice must not be mutated.
	if !batch[2].Time.IsZero() {
		t.Errorf("caller batch[2].Time was mutated to %v", batch[2].Time)
	}

	page, err := s.ListAccess(ctx, AccessFilter{Limit: 10})
	if err != nil {
		t.Fatalf("ListAccess: %v", err)
	}
	if len(page.Items) != len(batch) {
		t.Fatalf("ListAccess returned %d items, want %d", len(page.Items), len(batch))
	}
	// ListAccess returns newest first (reverse of slice order) with strictly decreasing IDs.
	for i, got := range page.Items {
		wantIdx := len(batch) - 1 - i
		want := batch[wantIdx]
		wantTime := want.Time.UTC()
		if want.Time.IsZero() {
			wantTime = srv.clock.UTC()
		}
		if got.Account != want.Account || got.IP != want.IP || got.Method != want.Method || got.Route != want.Route || got.Status != want.Status {
			t.Errorf("item[%d] = %+v, want fields of batch[%d]=%+v", i, got, wantIdx, want)
		}
		if !got.Time.Equal(wantTime) || got.Time.Location() != time.UTC {
			t.Errorf("item[%d].Time = %v (%s), want %v (UTC)", i, got.Time, got.Time.Location(), wantTime)
		}
		if i > 0 && got.ID >= page.Items[i-1].ID {
			t.Errorf("IDs not strictly descending: item[%d].ID=%d >= item[%d].ID=%d", i, got.ID, i-1, page.Items[i-1].ID)
		}
	}

	// Invalid entry in the middle of the batch returns ErrInvalidInput and writes nothing.
	invalidCases := []struct {
		name string
		bad  AccessEntry
	}{
		{"empty_method", AccessEntry{Method: "", Route: "/bad", Status: 200}},
		{"empty_route", AccessEntry{Method: "GET", Route: "", Status: 200}},
		{"status_low", AccessEntry{Method: "GET", Route: "/bad", Status: 99}},
		{"status_high", AccessEntry{Method: "GET", Route: "/bad", Status: 600}},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			entries := []AccessEntry{
				{Method: "GET", Route: "/before-invalid", Status: 200},
				tc.bad,
				{Method: "GET", Route: "/after-invalid", Status: 200},
			}
			if err := s.RecordAccessBatch(ctx, entries); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("RecordAccessBatch(%s) err = %v, want ErrInvalidInput", tc.name, err)
			}
			after, err := s.ListAccess(ctx, AccessFilter{Limit: 100})
			if err != nil {
				t.Fatal(err)
			}
			if len(after.Items) != len(batch) {
				t.Fatalf("after invalid batch %s, row count = %d, want %d", tc.name, len(after.Items), len(batch))
			}
		})
	}

	// Mid-transaction database failure rolls back the entire batch atomically.
	mustExec(t, s, `CREATE TRIGGER fail_access_mid BEFORE INSERT ON access_log
		WHEN NEW.route = '/boom'
		BEGIN SELECT RAISE(ABORT, 'mid-tx boom'); END`)
	err = s.RecordAccessBatch(ctx, []AccessEntry{
		{Method: "GET", Route: "/rolled-back-1", Status: 200},
		{Method: "GET", Route: "/boom", Status: 500},
		{Method: "GET", Route: "/rolled-back-2", Status: 200},
	})
	if err == nil {
		t.Fatal("RecordAccessBatch with failing trigger succeeded, want error")
	}
	mustExec(t, s, `DROP TRIGGER fail_access_mid`)
	afterTrigger, err := s.ListAccess(ctx, AccessFilter{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(afterTrigger.Items) != len(batch) {
		t.Fatalf("mid-tx error was not atomic: row count = %d, want %d", len(afterTrigger.Items), len(batch))
	}

	// Canceled context fails without writing rows.
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := s.RecordAccessBatch(canceled, []AccessEntry{
		{Method: "GET", Route: "/canceled", Status: 200},
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("RecordAccessBatch(canceled) = %v, want context.Canceled", err)
	}
	afterCancel, err := s.ListAccess(ctx, AccessFilter{Limit: 100})
	if err != nil || len(afterCancel.Items) != len(batch) {
		t.Fatalf("after canceled batch: count=%d err=%v, want %d", len(afterCancel.Items), err, len(batch))
	}

	// Access entries written via RecordAccessBatch remain strictly local: no sync batches and no snapshot/backup leak.
	receivedAfter, err := s.Received(ctx)
	if err != nil || len(receivedAfter) != len(receivedBefore) {
		t.Fatalf("RecordAccessBatch altered Received: before=%v after=%v err=%v", receivedBefore, receivedAfter, err)
	}
	var chunks []SnapshotChunk
	if err := s.ExportSnapshot(ctx, func(c SnapshotChunk) error {
		chunks = append(chunks, c)
		return nil
	}); err != nil {
		t.Fatalf("ExportSnapshot: %v", err)
	}
	dst, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer closeTest(t, dst)
	if err := dst.ImportSnapshot(ctx, chunks); err != nil {
		t.Fatalf("ImportSnapshot: %v", err)
	}
	dstAccess, err := dst.ListAccess(ctx, AccessFilter{})
	if err != nil || len(dstAccess.Items) != 0 {
		t.Fatalf("dst.ListAccess after ImportSnapshot = (%d, %v), want 0", len(dstAccess.Items), err)
	}
	dstBackup, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer closeTest(t, dstBackup)
	if err := dstBackup.ImportBackupSnapshot(ctx, chunks, true); err != nil {
		t.Fatalf("ImportBackupSnapshot: %v", err)
	}
	dstBackupAccess, err := dstBackup.ListAccess(ctx, AccessFilter{})
	if err != nil || len(dstBackupAccess.Items) != 0 {
		t.Fatalf("dstBackup.ListAccess after ImportBackupSnapshot = (%d, %v), want 0", len(dstBackupAccess.Items), err)
	}
}

func TestRecordAccessBatchConcurrent(t *testing.T) {
	srv := newServer(t)
	s := srv.Store
	ctx := t.Context()

	const writers = 6
	const batchesPerWriter = 5
	const entriesPerBatch = 8

	var wg sync.WaitGroup
	errCh := make(chan error, writers*2)
	for w := range writers {
		wg.Add(2)
		go func(worker int) {
			defer wg.Done()
			for b := range batchesPerWriter {
				entries := make([]AccessEntry, entriesPerBatch)
				for i := range entries {
					entries[i] = AccessEntry{
						Account: fmt.Sprintf("user-%d", worker),
						IP:      "192.0.2.10",
						Method:  "GET",
						Route:   fmt.Sprintf("/zones/%d/%d/%d", worker, b, i),
						Status:  200,
					}
				}
				if err := s.RecordAccessBatch(ctx, entries); err != nil {
					errCh <- err
					return
				}
			}
		}(w)
		go func() {
			defer wg.Done()
			for range batchesPerWriter {
				if _, err := s.ListAccess(ctx, AccessFilter{Limit: 20}); err != nil {
					errCh <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent access batch error: %v", err)
	}

	page, err := s.ListAccess(ctx, AccessFilter{Limit: MaxLogListLimit})
	if err != nil {
		t.Fatalf("ListAccess: %v", err)
	}
	wantTotal := writers * batchesPerWriter * entriesPerBatch
	if len(page.Items) != wantTotal {
		t.Fatalf("total persisted entries = %d, want %d", len(page.Items), wantTotal)
	}
}
