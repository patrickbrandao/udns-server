package metrics

import (
	"bytes"
	"strings"
	"testing"
	"time"

	usync "github.com/patrickbrandao/udns-server/internal/sync"
)

func TestSyncCollector(t *testing.T) {
	lag := uint64(42)
	confirmed := time.Unix(1700000123, 500*int64(time.Millisecond)).UTC()
	st := usync.Stats{
		State:               usync.StatePartial,
		PeersTotal:          2,
		PeersConnected:      1,
		PendingBatches:      3,
		BatchesSent:         11,
		BatchesReceived:     12,
		SnapshotsSent:       1,
		SnapshotsReceived:   2,
		AuthFailures:        4,
		SlowPeerDrops:       5,
		InvalidBatches:      6,
		DuplicateIdentities: 7,
		MissingPrivateItems: 8,
		MissingPrivateRes:   9,
		Peers: []usync.PeerMetrics{
			{
				ID:              "0001020304050607",
				Name:            "ns2.example.net",
				Connected:       true,
				PendingBatches:  1,
				LagMS:           &lag,
				LastConfirmedAt: confirmed,
			},
			{
				ID:             "08090a0b0c0d0e0f",
				Name:           "ns3.example.net",
				Connected:      false,
				PendingBatches: 2,
			},
		},
	}

	reg := NewRegistry()
	reg.Register(SyncCollector(func() usync.Stats { return st }))

	var buf bytes.Buffer
	if err := reg.Gather(&buf); err != nil {
		t.Fatalf("Gather: %v", err)
	}
	out := buf.String()

	wants := []string{
		`udns_sync_state{state="waiting"} 0`,
		`udns_sync_state{state="synchronized"} 0`,
		`udns_sync_state{state="delayed"} 0`,
		`udns_sync_state{state="partial"} 1`,
		`udns_sync_state{state="isolated"} 0`,
		"udns_sync_peers 2",
		"udns_sync_peers_connected 1",
		"udns_sync_pending_batches 3",
		"udns_sync_batches_sent_total 11",
		"udns_sync_batches_received_total 12",
		"udns_sync_snapshots_sent_total 1",
		"udns_sync_snapshots_received_total 2",
		"udns_sync_auth_failures_total 4",
		"udns_sync_slow_peer_drops_total 5",
		"udns_sync_invalid_batches_total 6",
		"udns_sync_duplicate_identities_total 7",
		"udns_sync_missing_private_items 8",
		"udns_sync_missing_private_reserved 9",
		`udns_sync_peer_connected{peer_id="0001020304050607",peer="ns2.example.net"} 1`,
		`udns_sync_peer_connected{peer_id="08090a0b0c0d0e0f",peer="ns3.example.net"} 0`,
		`udns_sync_peer_pending_batches{peer_id="0001020304050607",peer="ns2.example.net"} 1`,
		`udns_sync_peer_pending_batches{peer_id="08090a0b0c0d0e0f",peer="ns3.example.net"} 2`,
		`udns_sync_peer_lag_seconds{peer_id="0001020304050607",peer="ns2.example.net"} 0.042`,
		`udns_sync_peer_last_confirmed_timestamp_seconds{peer_id="0001020304050607",peer="ns2.example.net"} 1.7000001235e+09`,
	}
	for _, want := range wants {
		if !strings.Contains(out, "\n"+want+"\n") {
			t.Errorf("missing line %q in:\n%s", want, out)
		}
	}
	// Peer without lag or last confirmation must not emit samples for those families.
	if strings.Contains(out, `udns_sync_peer_lag_seconds{peer_id="08090a0b0c0d0e0f"`) {
		t.Errorf("unexpected lag sample for disconnected peer in:\n%s", out)
	}
	if strings.Contains(out, `udns_sync_peer_last_confirmed_timestamp_seconds{peer_id="08090a0b0c0d0e0f"`) {
		t.Errorf("unexpected last_confirmed sample for peer without confirmation in:\n%s", out)
	}
}
