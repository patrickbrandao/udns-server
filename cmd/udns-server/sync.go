package main

import (
	"context"
	"encoding/json"
	"net"
	"time"

	"github.com/patrickbrandao/udns-server/internal/api"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/metrics"
	dnsserver "github.com/patrickbrandao/udns-server/internal/server"
	"github.com/patrickbrandao/udns-server/internal/store"
	usync "github.com/patrickbrandao/udns-server/internal/sync"
)

// tsigLookupTimeout bounds how long a DNS responder waits when reading a TSIG key from the store.
const tsigLookupTimeout = 2 * time.Second

// unwrapStore extracts the underlying *store.Store from db, walking any test wrappers.
func unwrapStore(db database) *store.Store {
	for db != nil {
		if st, ok := db.(*store.Store); ok {
			return st
		}
		u, ok := db.(interface{ unwrap() database })
		if !ok {
			return nil
		}
		db = u.unwrap()
	}
	return nil
}

// syncEnabled reports whether the synchronization engine should run for cfg.
// A standalone server without sync.group_secret has no peer authentication material (internal/config
// forbids sync.peers without sync.group_secret and warns on sync.new_group without it).
func syncEnabled(cfg *config.Config) bool {
	if !cfg.Sync.GroupSecret.IsSet() {
		return false
	}
	return cfg.Sync.Listen != "" || len(cfg.Sync.Peers) > 0 || cfg.Sync.NewGroup
}

// initSync creates the synchronization engine and binds sync.listen before signZones starts, so the
// DNSSEC Signer receives the live server.Group handle. Network loops begin in startSync after the
// Signer has registered its hook with the store.
func (s *server) initSync(ctx context.Context) error {
	if !syncEnabled(s.cfg) {
		return nil
	}
	st := unwrapStore(s.db)
	if st == nil {
		return nil
	}
	var ln net.Listener
	if s.cfg.Sync.Listen != "" {
		var err error
		ln, err = s.sys.listen(ctx, "tcp", s.cfg.Sync.Listen)
		if err != nil {
			return err
		}
	}
	var prev []byte
	if s.cfg.Sync.GroupSecretPrevious.IsSet() {
		prev = []byte(s.cfg.Sync.GroupSecretPrevious.Reveal())
	}
	engine, err := usync.New(usync.Options{
		Store:           st,
		Logger:          s.logger,
		ServerName:      s.cfg.Server.Name,
		Software:        currentVersion().Version,
		Listen:          s.cfg.Sync.Listen,
		Listener:        ln,
		Advertise:       s.cfg.Sync.Advertise,
		Peers:           s.cfg.Sync.Peers,
		NewGroup:        s.cfg.Sync.NewGroup,
		GroupSecret:     []byte(s.cfg.Sync.GroupSecret.Reveal()),
		PreviousSecret:  prev,
		OnFirstCopyDone: s.firstCopyDone,
		Now:             s.sys.now,
	})
	if err != nil {
		if ln != nil {
			_ = ln.Close()
		}
		return err
	}
	s.sync = engine
	s.syncListener = ln
	s.syncSecret = s.cfg.Sync.GroupSecret
	s.syncSecretPrev = s.cfg.Sync.GroupSecretPrevious
	return nil
}

// startSync begins accepting and dialing peers, registers sync metrics and installs the shutdown
// hook. It runs after signZones so every zone arriving in a snapshot or batch is signed before it
// becomes visible to DNS queries.
func (s *server) startSync(ctx context.Context) error {
	if s.sync == nil {
		return nil
	}
	if err := s.sync.Start(ctx); err != nil {
		if s.syncListener != nil {
			_ = s.syncListener.Close()
			s.syncListener = nil
		}
		return err
	}
	s.syncListener = nil // owned and closed by s.sync.Stop from now on
	s.syncAddr = s.sync.Addr()
	s.registry.Register(metrics.SyncCollector(s.sync.Stats))
	s.listeners = append(s.listeners, listener{"sync service", s.sync.Stop})
	return nil
}

// reloadSync applies sync.group_secret and sync.group_secret_previous on SIGHUP without restarting
// the process (specs/008:44-50, 153). Enabling or disabling synchronization still requires a restart.
func (s *server) reloadSync(cfg *config.Config) (restart []string) {
	if s.sync == nil {
		if cfg.Sync.GroupSecret.IsSet() {
			restart = append(restart, "sync.group_secret")
		}
		if cfg.Sync.GroupSecretPrevious.IsSet() {
			restart = append(restart, "sync.group_secret_previous")
		}
		return restart
	}
	if !cfg.Sync.GroupSecret.IsSet() {
		return []string{"sync.group_secret"}
	}
	if s.syncSecret.Equal(cfg.Sync.GroupSecret) && s.syncSecretPrev.Equal(cfg.Sync.GroupSecretPrevious) {
		return nil
	}
	var prev []byte
	if cfg.Sync.GroupSecretPrevious.IsSet() {
		prev = []byte(cfg.Sync.GroupSecretPrevious.Reveal())
	}
	if err := s.sync.SetSecrets([]byte(cfg.Sync.GroupSecret.Reveal()), prev); err != nil {
		s.logger.Error("sync group secrets not reloaded; keeping the current ones", ulog.String("error", s.reason(err)))
		return nil
	}
	s.syncSecret = cfg.Sync.GroupSecret
	s.syncSecretPrev = cfg.Sync.GroupSecretPrevious
	s.logger.Security(ulog.LevelInfo, "sync group secrets reloaded",
		ulog.Bool("has_previous", cfg.Sync.GroupSecretPrevious.IsSet()))
	return nil
}

// syncProvider adapts *usync.Engine to api.SyncProvider.
type syncProvider struct {
	engine *usync.Engine
}

func (p *syncProvider) SyncStatus() api.SyncStatus {
	st := p.engine.Status()
	return api.SyncStatus{
		State:          api.SyncState(st.State),
		Since:          st.Since,
		PeersTotal:     st.PeersTotal,
		PeersConnected: st.PeersConnected,
		PendingBatches: st.PendingBatches,
		Warnings:       convertSyncWarnings(st.Warnings),
	}
}

func (p *syncProvider) SyncPeers() []api.SyncPeer {
	peers := p.engine.Peers()
	out := make([]api.SyncPeer, 0, len(peers))
	for _, peer := range peers {
		out = append(out, api.SyncPeer{
			ID:              peer.ID,
			State:           api.SyncState(peer.State),
			Addresses:       peer.Addresses,
			Software:        peer.Software,
			Connected:       peer.Connected,
			Since:           peer.Since,
			LastConfirmedAt: peer.LastConfirmedAt,
			PendingBatches:  peer.PendingBatches,
			LagMS:           peer.LagMS,
			Warnings:        convertSyncWarnings(peer.Warnings),
		})
	}
	return out
}

func convertSyncWarnings(in []usync.Warning) []api.SyncWarning {
	if len(in) == 0 {
		return nil
	}
	out := make([]api.SyncWarning, len(in))
	for i, w := range in {
		out[i] = api.SyncWarning{Code: w.Code, Detail: w.Detail}
	}
	return out
}

// tsigKeyLookup looks up active TSIG keys in the store for signed DNS QUERY and UPDATE messages
// (specs/013). Keys are stored as KindTSIGKey items under their zone with full name "<label>.<zone>".
type tsigKeyLookup struct {
	db     database
	health *metrics.Health
	now    func() time.Time
}

func (l tsigKeyLookup) LookupTSIGKey(name dns.Name) (dnsserver.TSIGKey, bool) {
	if l.db == nil || (l.health != nil && l.health.Waiting()) {
		return dnsserver.TSIGKey{}, false
	}
	n := name.Lower()
	if n.NumLabels() < 2 {
		return dnsserver.TSIGKey{}, false
	}
	zone := n.Parent()
	ctx, cancel := context.WithTimeout(context.Background(), tsigLookupTimeout)
	defer cancel()

	items, err := l.db.Items(ctx, store.Query{Kind: store.KindTSIGKey, Zone: &zone})
	if err != nil {
		return dnsserver.TSIGKey{}, false
	}
	now := l.now()
	for _, item := range items {
		var data api.TSIGKeyData
		if err := json.Unmarshal(item.Value.Data, &data); err != nil || data.Name == "" {
			continue
		}
		fullName, err := dns.ParseName(data.Name + "." + zone.String())
		if err != nil || !fullName.Equal(n) {
			continue
		}
		if item.PrivateMissing {
			return dnsserver.TSIGKey{}, false
		}
		var expires time.Time
		if data.ExpiresAt != nil {
			expires = *data.ExpiresAt
			if !now.Before(expires) {
				return dnsserver.TSIGKey{}, false
			}
		}
		alg, err := dns.ParseTSIGAlgorithm(data.Algorithm)
		if err != nil {
			return dnsserver.TSIGKey{}, false
		}
		secret, err := l.db.Private(ctx, item.Key)
		if err != nil || len(secret) == 0 {
			return dnsserver.TSIGKey{}, false
		}
		dnsKey, err := dns.NewTSIGKey(fullName, alg, secret)
		if err != nil {
			return dnsserver.TSIGKey{}, false
		}
		var acmeName dns.Name
		if data.ACMEOnly && data.ACMEName != "" {
			parsed, err := dns.ParseName(data.ACMEName)
			if err != nil || !parsed.IsSubdomainOf(zone) {
				return dnsserver.TSIGKey{}, false
			}
			acmeName = parsed.Lower()
		}
		return dnsserver.TSIGKey{
			Key:      dnsKey,
			Zone:     item.Key.Zone.Lower(),
			Account:  item.Key.Account,
			ID:       item.Key.ID,
			ACMEOnly: data.ACMEOnly,
			ACMEName: acmeName,
			Expires:  expires,
		}, true
	}
	return dnsserver.TSIGKey{}, false
}
