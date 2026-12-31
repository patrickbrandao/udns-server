package sync

import (
	"context"
	"net"
	"time"

	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	// DefaultPort is the default TCP port for synchronization (specs/008, D-0012).
	DefaultPort = 2054

	// ProtocolVersion is the current synchronization wire protocol version.
	// Each release speaks ProtocolVersion and PreviousProtocolVersion (specs/008, D-0034).
	ProtocolVersion = 5
	// PreviousProtocolVersion is the previous minor release wire protocol version.
	PreviousProtocolVersion = 4
	// MinProtocolVersion is the oldest wire protocol version still negotiated by default,
	// preserving compatibility with v0.19.x (v4), v0.18.x (v4), v0.17.0 (v3), and the v2 rolling-upgrade suite.
	MinProtocolVersion = 2
)

// State is the synchronization state of a server, matching SyncState in openapi.yaml
// and specs/008.
type State string

const (
	// StateWaiting means the initial copy has not completed yet (DNS answers SERVFAIL).
	StateWaiting State = "waiting"
	// StateSynchronized means the summary matches all other servers in the group.
	StateSynchronized State = "synchronized"
	// StateDelayed means connected to all peers with batches pending to send or receive.
	StateDelayed State = "delayed"
	// StatePartial means connected to only a subset of the group.
	StatePartial State = "partial"
	// StateIsolated means connected to no peer in a multi-server group.
	StateIsolated State = "isolated"
)

// Warning codes matching the Warning schema in openapi.yaml.
const (
	WarningClockSkew           = "clock_skew"
	WarningIncompatibleVersion = "incompatible_version"
	WarningDuplicateIdentity   = "duplicate_identity"
	WarningSnapshotFailed      = "snapshot_failed"
)

// Warning is an operational synchronization warning for GET /status and GET /servers.
type Warning struct {
	Code   string
	Detail string
}

// Status is the live synchronization status of this server (maps directly to api.SyncStatus).
type Status struct {
	State          State
	Since          time.Time
	PeersTotal     int
	PeersConnected int
	PendingBatches uint64
	Warnings       []Warning
}

// QuorumStatus reports the live cluster quorum state used by multi-master coordinators
// such as automatic zone certificate issuance (specs/025 §6, D-0010).
type QuorumStatus struct {
	SelfID          store.ServerID
	SelfReady       bool // store.FirstCopyDone()
	ConnectedSynced int  // remote connected peers that have reported have and are not waiting
	TotalServers    int  // total active servers in the cluster (including self)
	HasQuorum       bool // SelfReady && (ConnectedSynced + 1) > TotalServers / 2
}

// PeerStatus is the live synchronization state of one peer (maps directly to api.SyncPeer).
type PeerStatus struct {
	ID              string
	Name            string
	State           State // empty when unknown
	Addresses       []string
	Software        string
	Connected       bool
	Since           time.Time
	LastConfirmedAt time.Time // zero if none
	PendingBatches  uint64
	LagMS           *uint64 // nil if unknown
	Warnings        []Warning
}

// ServerData is the public JSON stored in store.KindServer items, matching api.ServerData.
type ServerData struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses"`
	Software  string   `json:"software"`
}

// PeerMetrics holds per-peer metric values for Prometheus exposition (/metrics).
type PeerMetrics struct {
	ID              string
	Name            string
	Connected       bool
	PendingBatches  uint64
	LagMS           *uint64
	LastConfirmedAt time.Time
}

// Stats is a snapshot of synchronization counters and gauges for /metrics.
type Stats struct {
	State               State
	PeersTotal          int
	PeersConnected      int
	PendingBatches      uint64
	BatchesSent         uint64
	BatchesReceived     uint64
	SnapshotsSent       uint64
	SnapshotsReceived   uint64
	AuthFailures        uint64
	SlowPeerDrops       uint64
	InvalidBatches      uint64
	DuplicateIdentities uint64
	MissingPrivateItems int
	MissingPrivateRes   int
	Peers               []PeerMetrics
}

// Default timing and queue parameters (specs/008).
const (
	defaultPingInterval                     = 5 * time.Second
	defaultReadTimeout                      = 15 * time.Second
	defaultHandshakeTimeout                 = 10 * time.Second
	defaultReconnectMin                     = 1 * time.Second
	defaultReconnectMax                     = 30 * time.Second
	defaultOutboundQueue                    = 256
	defaultOutboundMaxBytes           int64 = 8 << 20 // 8 MiB aggregate byte cap per peer outbound queue
	defaultApplyMaxBytes              int64 = 8 << 20 // 8 MiB aggregate byte cap per peer inbound apply queue
	defaultClockSkewThreshold               = 10 * time.Second
	defaultDeferredRetry                    = 5 * time.Second
	defaultMaxConcurrentHandshakes          = 64
	defaultMaxHandshakesPerSource           = 8
	defaultMaxOutboundSnapshotExports       = 2 // bounds Phase 1 SQLite exports so >= 2 s.reader connections remain free
	defaultMaxInboundSnapshots              = 2 // bounds concurrent inbound snapshot staging/imports across peers

	maxApplyBatchGroup            = 64
	batchReadPageSize             = 64
	maxPeerAddresses              = 20
	maxMissingPrivatePerMsg       = 256
	maxPeerMissingTracked         = 8192
	maxResentPrivatePerConn       = 4096
	maxSnapshotChunks             = 65536   // disk-staged safety cap for one unclosed P2P snapshot stream
	maxSnapshotBytes        int64 = 4 << 30 // 4 GiB disk-staged safety cap for one unclosed P2P snapshot stream
	maxDeferredBatches            = 256
	maxWarningsKept               = 100
)

// Options configures a synchronization Engine.
type Options struct {
	// Store is the local database (required).
	Store *store.Store
	// Logger receives service and security log records (optional).
	Logger *ulog.Logger

	// ServerName is the human-readable name of this server.
	ServerName string
	// Software is the software version advertised to peers and recorded in KindServer.
	Software string

	// Listen is the TCP address to listen on (for example ":2054"). Empty disables listening
	// unless Listener is provided.
	Listen string
	// Listener is an optional pre-bound TCP listener; if set, Listen is ignored.
	Listener net.Listener
	// Advertise lists host:port addresses where peers reach this server.
	// If empty, the listener address (or detected interface IPs) is used.
	Advertise []string
	// Peers lists initial seed host:port addresses of other servers in the group.
	Peers []string
	// NewGroup initializes a new group if this server has no group identity yet (specs/008).
	NewGroup bool

	// GroupSecret is the current shared secret authenticating the group (D-0011).
	GroupSecret []byte
	// PreviousSecret is the previous shared secret accepted during secret rotation (specs/008).
	PreviousSecret []byte

	// OnFirstCopyDone is called once when the initial copy finishes and zones are published
	// in memory (used by cmd/udns-server to end the SERVFAIL / 503 waiting state).
	OnFirstCopyDone func()

	// DialContext overrides TCP dialing (used by tests for latency or partition injection).
	DialContext func(ctx context.Context, network, address string) (net.Conn, error)

	// Clocks override wall time and monotonic duration (used by tests).
	Now     func() time.Time
	Running func() time.Duration

	// Tunables (optional; zero values use the specs/008 defaults).
	PingInterval            time.Duration
	ReadTimeout             time.Duration
	HandshakeTimeout        time.Duration
	ReconnectMin            time.Duration
	ReconnectMax            time.Duration
	OutboundQueue           int
	ClockSkewThreshold      time.Duration
	DeferredRetry           time.Duration
	ProtocolMin             int
	ProtocolMax             int
	MaxConcurrentHandshakes int
	MaxHandshakesPerSource  int
}

func (o *Options) withDefaults() Options {
	out := *o
	if out.PingInterval <= 0 {
		out.PingInterval = defaultPingInterval
	}
	if out.ReadTimeout <= 0 {
		out.ReadTimeout = defaultReadTimeout
	}
	if out.HandshakeTimeout <= 0 {
		out.HandshakeTimeout = defaultHandshakeTimeout
	}
	if out.ReconnectMin <= 0 {
		out.ReconnectMin = defaultReconnectMin
	}
	if out.ReconnectMax <= 0 {
		out.ReconnectMax = defaultReconnectMax
	}
	if out.ReconnectMax < out.ReconnectMin {
		out.ReconnectMax = out.ReconnectMin
	}
	if out.OutboundQueue <= 0 {
		out.OutboundQueue = defaultOutboundQueue
	}
	if out.ClockSkewThreshold <= 0 {
		out.ClockSkewThreshold = defaultClockSkewThreshold
	}
	if out.DeferredRetry <= 0 {
		out.DeferredRetry = defaultDeferredRetry
	}
	if out.ProtocolMin <= 0 {
		out.ProtocolMin = MinProtocolVersion
	}
	if out.ProtocolMax <= 0 {
		out.ProtocolMax = ProtocolVersion
	}
	if out.ProtocolMax < out.ProtocolMin {
		out.ProtocolMax = out.ProtocolMin
	}
	if out.MaxConcurrentHandshakes <= 0 {
		out.MaxConcurrentHandshakes = defaultMaxConcurrentHandshakes
	}
	if out.MaxHandshakesPerSource <= 0 {
		out.MaxHandshakesPerSource = defaultMaxHandshakesPerSource
	}
	if out.Now == nil {
		out.Now = time.Now
	}
	if out.Running == nil {
		start := time.Now()
		out.Running = func() time.Duration { return time.Since(start) }
	}
	if out.DialContext == nil {
		var d net.Dialer
		out.DialContext = d.DialContext
	}
	return out
}
