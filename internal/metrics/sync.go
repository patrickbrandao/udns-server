package metrics

import usync "github.com/patrickbrandao/udns-server/internal/sync"

// syncStates are the values of the label state of udns_sync_state, in the order in which they are written.
var syncStates = []usync.State{
	usync.StateWaiting,
	usync.StateSynchronized,
	usync.StateDelayed,
	usync.StatePartial,
	usync.StateIsolated,
}

// SyncCollector writes the synchronization state, counters, missing private parts and per-peer lag
// and confirmation timestamps (specs/008, specs/014). stats is called on each scrape.
func SyncCollector(stats func() usync.Stats) Collector {
	return CollectorFunc(func(w *Writer) {
		s := stats()
		w.Family("udns_sync_state", "Synchronization state of this server (1 for the active state, 0 for the others).", Gauge)
		for _, st := range syncStates {
			w.Sample(boolValue(s.State == st), L("state", string(st)))
		}
		w.Family("udns_sync_peers", "Other servers known in the group.", Gauge)
		w.Sample(float64(s.PeersTotal))
		w.Family("udns_sync_peers_connected", "Other servers currently connected.", Gauge)
		w.Sample(float64(s.PeersConnected))
		w.Family("udns_sync_pending_batches", "Batches waiting to be sent to or received from connected peers.", Gauge)
		w.Sample(float64(s.PendingBatches))
		w.Family("udns_sync_batches_sent_total", "Synchronization batches sent to peers.", Counter)
		w.Sample(float64(s.BatchesSent))
		w.Family("udns_sync_batches_received_total", "Synchronization batches received from peers.", Counter)
		w.Sample(float64(s.BatchesReceived))
		w.Family("udns_sync_snapshots_sent_total", "Full snapshots sent to peers.", Counter)
		w.Sample(float64(s.SnapshotsSent))
		w.Family("udns_sync_snapshots_received_total", "Full snapshots received from peers.", Counter)
		w.Sample(float64(s.SnapshotsReceived))
		w.Family("udns_sync_auth_failures_total", "Synchronization connections rejected during authentication.", Counter)
		w.Sample(float64(s.AuthFailures))
		w.Family("udns_sync_slow_peer_drops_total", "Synchronization connections closed because the peer outbound queue filled.", Counter)
		w.Sample(float64(s.SlowPeerDrops))
		w.Family("udns_sync_invalid_batches_total", "Synchronization batches rejected because their structure was invalid.", Counter)
		w.Sample(float64(s.InvalidBatches))
		w.Family("udns_sync_duplicate_identities_total", "Detections of another server using this server identity.", Counter)
		w.Sample(float64(s.DuplicateIdentities))
		w.Family("udns_sync_missing_private_items", "Active items waiting for their private part from another server.", Gauge)
		w.Sample(float64(s.MissingPrivateItems))
		w.Family("udns_sync_missing_private_reserved", "Reserved items waiting for their private part from another server.", Gauge)
		w.Sample(float64(s.MissingPrivateRes))

		w.Family("udns_sync_peer_connected", "Whether a peer is currently connected (1) or not (0).", Gauge)
		for _, p := range s.Peers {
			w.Sample(boolValue(p.Connected), L("peer_id", p.ID), L("peer", p.Name))
		}
		w.Family("udns_sync_peer_pending_batches", "Batches pending to send to or receive from each peer.", Gauge)
		for _, p := range s.Peers {
			w.Sample(float64(p.PendingBatches), L("peer_id", p.ID), L("peer", p.Name))
		}
		w.Family("udns_sync_peer_lag_seconds", "Measured synchronization lag to each peer, in seconds.", Gauge)
		for _, p := range s.Peers {
			if p.LagMS != nil {
				w.Sample(float64(*p.LagMS)/1000, L("peer_id", p.ID), L("peer", p.Name))
			}
		}
		w.Family("udns_sync_peer_last_confirmed_timestamp_seconds",
			"Unix timestamp of the last summary confirmation received from each peer.", Gauge)
		for _, p := range s.Peers {
			if !p.LastConfirmedAt.IsZero() {
				w.Sample(float64(p.LastConfirmedAt.UnixMilli())/1000, L("peer_id", p.ID), L("peer", p.Name))
			}
		}
	})
}
