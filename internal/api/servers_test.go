package api

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// addServer writes a KindServer item directly into the store and returns its version.
func (x *tester) addServer(id, name string, addresses []string, software string) string {
	x.t.Helper()
	data := must[[]byte](x.t)(json.Marshal(ServerData{
		Name:      name,
		Addresses: addresses,
		Software:  software,
	}))
	res := must[store.Result](x.t)(x.store.Store.Commit(x.t.Context(), x.Auth.Operator().Edit(store.EditItem{
		Key:   store.Key{Kind: store.KindServer, ID: id},
		Value: store.Value{Data: data},
	})))
	return res.Version.String()
}

type fakeSync struct {
	status SyncStatus
	peers  []SyncPeer
}

func (f *fakeSync) SyncStatus() SyncStatus { return f.status }
func (f *fakeSync) SyncPeers() []SyncPeer  { return f.peers }

func TestServersListAndRemove(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	editor := x.signedIn("ed", false, false)
	x.addZone("example.com")
	x.permit("ed", "example.com", auth.Editor)
	_, adminTok := x.addToken(admin, auth.NewToken{Name: "adm", Scope: auth.Scope{Role: auth.Administrator, AllZones: true}})
	_, acmeTok := x.addToken(admin, auth.NewToken{Name: "acme", Scope: auth.Scope{Role: auth.Editor, AllZones: true, ACMEOnly: true}})

	// Empty list when no servers are persisted.
	empty := x.do(call{method: get, path: "/servers", session: admin}).want(200, "")
	if len(empty.items()) != 0 || empty.body["next_cursor"] != nil {
		t.Fatalf("empty servers: %s", empty.raw)
	}

	selfID := x.store.ServerID().String()
	selfVer := x.addServer(selfID, "", []string{"192.0.2.1:2054"}, "0.0.4")
	peer2Ver := x.addServer("a1b2c3d4e5f60002", "ns2", []string{"192.0.2.2:2054", "[2001:db8::2]:2054"}, "0.0.4")
	peer3Ver := x.addServer("a1b2c3d4e5f60003", "ns3", []string{"192.0.2.3:2054"}, "0.0.3")

	// Fallback behavior with Sync == nil: self gets a.Server name, connected=true, synchronized; peers disconnected with null state.
	got := x.do(call{method: get, path: "/servers", session: admin}).want(200, "")
	items := got.items()
	if len(items) != 3 || items[0]["name"] != "ns1" || items[1]["name"] != "ns2" || items[2]["name"] != "ns3" {
		t.Fatalf("sorted servers: %s", got.raw)
	}
	if items[0]["self"] != true || items[0]["connected"] != true || items[0]["state"] != "synchronized" || items[0]["version"] != selfVer {
		t.Fatalf("self fallback: %v", items[0])
	}
	if items[1]["self"] != false || items[1]["connected"] != false || items[1]["state"] != nil || items[1]["lag_ms"] != nil || items[1]["last_confirmed_at"] != nil {
		t.Fatalf("peer fallback: %v", items[1])
	}
	// With Peers > 0 and Sync == nil, self reports isolated.
	x.Peers = 2
	iso := x.do(call{method: get, path: "/servers", session: admin}).want(200, "").items()
	if iso[0]["state"] != "isolated" {
		t.Fatalf("self isolated fallback: %v", iso[0])
	}
	x.Peers = 0

	// Cursor pagination works and stays sorted by name.
	p1 := x.do(call{method: get, path: "/servers?limit=2", token: adminTok}).want(200, "")
	if len(p1.items()) != 2 || p1.items()[0]["name"] != "ns1" || p1.items()[1]["name"] != "ns2" || p1.text("next_cursor") == "" {
		t.Fatalf("page 1: %s", p1.raw)
	}
	p2 := x.do(call{method: get, path: "/servers?limit=2" + p1.after(""), token: adminTok}).want(200, "")
	if len(p2.items()) != 1 || p2.items()[0]["name"] != "ns3" || p2.body["next_cursor"] != nil {
		t.Fatalf("page 2: %s", p2.raw)
	}

	// Attach SyncProvider and verify live state merging.
	since := time.Date(2026, 2, 1, 10, 0, 0, 0, time.UTC)
	confirmed := time.Date(2026, 2, 1, 10, 5, 0, 0, time.UTC)
	lag := uint64(37)
	x.Sync = &fakeSync{
		status: SyncStatus{
			State:          SyncPartial,
			Since:          since,
			PeersTotal:     2,
			PeersConnected: 1,
			PendingBatches: 4,
			Warnings: []SyncWarning{
				{Code: "clock_skew", Detail: "The clock of ns2 is 12 seconds ahead."},
				{Code: "not_in_contract", Detail: "ignored"},
			},
		},
		peers: []SyncPeer{
			{
				ID:              "a1b2c3d4e5f60002",
				State:           SyncSynchronized,
				Addresses:       []string{"192.0.2.22:2054"},
				Software:        "0.0.4-live",
				Connected:       true,
				Since:           since,
				LastConfirmedAt: confirmed,
				PendingBatches:  0,
				LagMS:           &lag,
				Warnings: []SyncWarning{
					{Code: "clock_skew", Detail: "12s ahead"},
				},
			},
			{
				ID:             "a1b2c3d4e5f60003",
				State:          "",
				Connected:      false,
				Since:          since,
				PendingBatches: 4,
				Warnings: []SyncWarning{
					{Code: "incompatible_version", Detail: "Protocol version 0 is not supported."},
				},
			},
		},
	}

	merged := x.do(call{method: get, path: "/servers", session: admin}).want(200, "").items()
	if merged[0]["self"] != true || merged[0]["state"] != "partial" || merged[0]["pending_batches"] != 4.0 || len(arrayOf(merged[0]["warnings"])) != 1 {
		t.Fatalf("merged self: %v", merged[0])
	}
	if merged[1]["state"] != "synchronized" || merged[1]["connected"] != true || merged[1]["lag_ms"] != 37.0 ||
		merged[1]["software"] != "0.0.4-live" || merged[1]["last_confirmed_at"] != "2026-02-01T10:05:00Z" ||
		fmt.Sprint(arrayOf(merged[1]["addresses"])) != "[192.0.2.22:2054]" {
		t.Fatalf("merged ns2: %v", merged[1])
	}
	if merged[2]["state"] != nil || merged[2]["connected"] != false || merged[2]["pending_batches"] != 4.0 || merged[2]["lag_ms"] != nil ||
		len(arrayOf(merged[2]["warnings"])) != 1 {
		t.Fatalf("merged ns3: %v", merged[2])
	}

	// Non-admin and ACME tokens are refused.
	x.do(call{method: get, path: "/servers", session: editor}).want(403, "forbidden")
	x.do(call{method: get, path: "/servers", token: acmeTok}).want(403, "credential_not_accepted")
	x.do(call{method: del, path: "/servers/a1b2c3d4e5f60002", session: editor, ifMatch: peer2Ver}).want(403, "forbidden")
	x.do(call{method: del, path: "/servers/a1b2c3d4e5f60002", token: acmeTok, ifMatch: peer2Ver}).want(403, "credential_not_accepted")

	// Removing self returns 409 own_server and leaves self intact.
	x.do(call{method: del, path: "/servers/" + selfID, session: admin, ifMatch: selfVer}).want(409, "own_server")
	x.do(call{method: del, path: "/servers/" + selfID, token: adminTok, ifMatch: selfVer}).want(409, "own_server")

	// Wrong If-Match returns 412 version_conflict with current Server (including live sync state).
	conf := x.do(call{method: del, path: "/servers/a1b2c3d4e5f60002", session: admin, ifMatch: "stale"}).want(412, "version_conflict")
	cur := objectOf(conf.body["current"])
	if cur["id"] != "a1b2c3d4e5f60002" || cur["version"] != peer2Ver || cur["connected"] != true || cur["lag_ms"] != 37.0 {
		t.Fatalf("server conflict current: %s", conf.raw)
	}

	// Missing or invalid IDs return 404.
	for _, bad := range []string{"unknown", "bad%20id", strings.Repeat("a", 65)} {
		x.do(call{method: del, path: "/servers/" + bad, session: admin, ifMatch: peer2Ver}).want(404, "not_found")
	}

	// Valid DELETE removes peer (works with both session and admin token).
	x.do(call{method: del, path: "/servers/a1b2c3d4e5f60002", token: adminTok, ifMatch: peer2Ver}).want(204, "")
	x.do(call{method: del, path: "/servers/a1b2c3d4e5f60002", session: admin, ifMatch: peer2Ver}).want(404, "not_found")

	// Concurrent deletion before Commit returns 404 (not 412).
	x.store.onCommit = func() {
		ver := must[store.Version](t)(store.ParseVersion(peer3Ver))
		must[store.Result](t)(x.store.Store.Commit(t.Context(), x.Auth.Operator().Edit(store.EditItem{
			Key: store.Key{Kind: store.KindServer, ID: "a1b2c3d4e5f60003"}, Base: ver,
		})))
	}
	x.do(call{method: del, path: "/servers/a1b2c3d4e5f60003", session: admin, ifMatch: peer3Ver}).want(404, "not_found")

	// Only self remains.
	after := x.do(call{method: get, path: "/servers", session: admin}).want(200, "").items()
	if len(after) != 1 || after[0]["id"] != selfID {
		t.Fatalf("after removals: %v", after)
	}

	// Store read error returns 503 storage_unavailable.
	x.store.set(store.ErrIO, nil)
	x.do(call{method: get, path: "/servers", session: admin}).want(503, "storage_unavailable")
	x.store.set(nil, nil)

	log := x.logged()
	wantParts(t, log, `"server removed"`, `"server_id":"a1b2c3d4e5f60002"`)
}

func TestStatusWithSyncProvider(t *testing.T) {
	x := newTester(t)
	session := x.signedIn("admin", true, false)

	since := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	sync := &fakeSync{
		status: SyncStatus{
			State:          SyncDelayed,
			Since:          since,
			PeersTotal:     3,
			PeersConnected: 3,
			PendingBatches: 12,
			Warnings: []SyncWarning{
				{Code: "duplicate_identity", Detail: "Another server uses the same identity."},
				{Code: "clock_skew", Detail: "A batch from ns2 is more than 24 hours ahead."},
				{Code: "incompatible_version", Detail: "An invalid batch from ns3 stopped its summary."},
				{Code: "snapshot_failed", Detail: "Failed to import synchronization snapshot. The server log has the cause."},
				{Code: "bogus_warning", Detail: "must be filtered"},
			},
		},
	}
	x.Sync = sync

	got := x.do(call{method: get, path: "/status", session: session}).want(200, "")
	if got.text("state") != "delayed" || got.text("since") != "2026-02-01T12:00:00Z" ||
		got.body["peers_total"] != 3.0 || got.body["peers_connected"] != 3.0 || got.body["pending_batches"] != 12.0 {
		t.Fatalf("status with sync: %s", got.raw)
	}
	var codes []string
	for _, w := range arrayOf(got.body["warnings"]) {
		codes = append(codes, fmt.Sprint(objectOf(w)["code"]))
	}
	if strings.Join(codes, " ") != "duplicate_identity clock_skew incompatible_version snapshot_failed backup_disabled" {
		t.Fatalf("warnings: %v", codes)
	}

	// Test every contract SyncState value.
	for _, st := range []SyncState{SyncWaiting, SyncSynchronized, SyncDelayed, SyncPartial, SyncIsolated} {
		sync.status.State = st
		ans := x.do(call{method: get, path: "/status", session: session}).want(200, "")
		if ans.text("state") != string(st) {
			t.Errorf("state %s: got %s", st, ans.text("state"))
		}
	}

	// Empty state in SyncStatus falls back safely (isolated when peers_total > 0, synchronized otherwise).
	sync.status.State = ""
	sync.status.PeersTotal = 2
	if ans := x.do(call{method: get, path: "/status", session: session}).want(200, ""); ans.text("state") != "isolated" {
		t.Errorf("empty state with peers: got %s", ans.text("state"))
	}
	sync.status.PeersTotal = 0
	if ans := x.do(call{method: get, path: "/status", session: session}).want(200, ""); ans.text("state") != "synchronized" {
		t.Errorf("empty state alone: got %s", ans.text("state"))
	}

	// Warnings are capped at 100 (contract maxItems: 100).
	many := make([]SyncWarning, 120)
	for i := range many {
		many[i] = SyncWarning{Code: "clock_skew", Detail: fmt.Sprintf("w%d", i)}
	}
	sync.status.Warnings = many
	capped := x.do(call{method: get, path: "/status", session: session}).want(200, "")
	if len(arrayOf(capped.body["warnings"])) != maxWarnings {
		t.Errorf("capped warnings: got %d, want %d", len(arrayOf(capped.body["warnings"])), maxWarnings)
	}
}
