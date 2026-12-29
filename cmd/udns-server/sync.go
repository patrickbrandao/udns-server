package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/api"
	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/metrics"
	dnsserver "github.com/patrickbrandao/udns-server/internal/server"
	"github.com/patrickbrandao/udns-server/internal/store"
	usync "github.com/patrickbrandao/udns-server/internal/sync"
)

const (
	// tsigLookupTimeout bounds how long TSIG cache refreshes wait when reading keys from the store.
	tsigLookupTimeout = 2 * time.Second
	// tsigRetryInterval is the initial delay before retrying a failed background TSIG cache refresh.
	tsigRetryInterval = 250 * time.Millisecond
	// tsigRetryMaxInterval caps the exponential backoff delay between consecutive refresh failures.
	tsigRetryMaxInterval = 30 * time.Second
	// tsigWarnRepeatInterval suppresses identical repeated refresh failure warnings within this window.
	tsigWarnRepeatInterval = 5 * time.Minute
)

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
	s.syncSecMu.Lock()
	s.syncSecret = s.cfg.Sync.GroupSecret
	s.syncSecretPrev = s.cfg.Sync.GroupSecretPrevious
	s.syncSecMu.Unlock()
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
	s.syncSecMu.RLock()
	same := s.syncSecret.Equal(cfg.Sync.GroupSecret) && s.syncSecretPrev.Equal(cfg.Sync.GroupSecretPrevious)
	s.syncSecMu.RUnlock()
	if same {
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
	s.syncSecMu.Lock()
	s.syncSecret = cfg.Sync.GroupSecret
	s.syncSecretPrev = cfg.Sync.GroupSecretPrevious
	s.syncSecMu.Unlock()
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

// tsigSnapshot is an immutable in-memory index of active, decrypted TSIG keys keyed by lowercased
// full DNS name ("<label>.<zone>"). Multiple entries per name preserve store ordering so lookups
// can skip keys that expire after the snapshot was built and fall through to a valid duplicate.
// knownNames records every syntactically valid local TSIG key name present in the store (including
// expired, revoked, or private-missing keys) so Update Forwarding never falls back to unauthenticated
// passthrough for a local key.
type tsigSnapshot struct {
	byName     map[string][]dnsserver.TSIGKey
	knownNames map[string]struct{}
}

var _ dnsserver.TSIGKeyStatus = (*tsigKeyLookup)(nil)

// tsigKeyLookup serves TSIG key lookups for signed DNS QUERY and UPDATE messages strictly from an
// atomic in-memory snapshot (specs/001 RF-03, specs/013), never touching SQLite on the DNS query
// hot path. The snapshot is refreshed on startup, on store changes (both local commits/restores
// and store subscriptions from sync), and when the initial group copy finishes.
type tsigKeyLookup struct {
	db     database
	auth   dnsserver.KeyAuthorizer
	health *metrics.Health
	now    func() time.Time
	logger *ulog.Logger

	snap             atomic.Pointer[tsigSnapshot]
	refreshMu        sync.Mutex
	retryInterval    time.Duration       // optional test override for initial background refresh retry delay
	retryMaxInterval time.Duration       // optional test override for max background refresh retry delay
	warnRepeat       time.Duration       // optional test override for repeated-warning summary window
	onRetry          func(time.Duration) // optional test hook called whenever a retry is scheduled
	onWatchRefresh   func()              // optional test hook called after watch completes a refresh attempt

	sub      *store.Subscription
	cancel   context.CancelFunc
	doneCh   chan struct{}
	stopOnce sync.Once
}

func newTSIGKeyLookup(db database, authorizer dnsserver.KeyAuthorizer, health *metrics.Health, now func() time.Time, logger *ulog.Logger) *tsigKeyLookup {
	if now == nil {
		now = time.Now
	}
	return &tsigKeyLookup{
		db:     db,
		auth:   authorizer,
		health: health,
		now:    now,
		logger: logger,
	}
}

func (l *tsigKeyLookup) nowFn() time.Time {
	if l.now != nil {
		return l.now()
	}
	return time.Now()
}

// Start loads the initial in-memory TSIG snapshot and subscribes to store updates so changes
// arriving via local writes, restores, or group synchronization refresh the snapshot automatically.
func (l *tsigKeyLookup) Start(ctx context.Context) error {
	if l == nil || l.db == nil {
		return nil
	}
	// Subscribe before the initial Refresh so no update between the snapshot read and watch start is missed.
	if st := unwrapStore(l.db); st != nil {
		sub := st.Subscribe()
		if err := l.Refresh(ctx); err != nil {
			sub.Close()
			return err
		}
		watchCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		l.sub = sub
		l.cancel = cancel
		l.doneCh = make(chan struct{})
		go l.watch(watchCtx)
		return nil
	}
	return l.Refresh(ctx)
}

// Stop terminates the background store subscription watcher and waits until it exits or ctx ends.
func (l *tsigKeyLookup) Stop(ctx context.Context) error {
	if l == nil {
		return nil
	}
	l.stopOnce.Do(func() {
		if l.cancel != nil {
			l.cancel()
		}
	})
	if l.doneCh == nil {
		return nil
	}
	select {
	case <-l.doneCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *tsigKeyLookup) watch(watchCtx context.Context) {
	defer close(l.doneCh)
	defer l.sub.Close()

	baseDelay := l.retryInterval
	if baseDelay <= 0 {
		baseDelay = tsigRetryInterval
	}
	maxDelay := l.retryMaxInterval
	if maxDelay <= 0 {
		maxDelay = tsigRetryMaxInterval
	}
	if maxDelay < baseDelay {
		maxDelay = baseDelay
	}
	warnRepeat := l.warnRepeat
	if warnRepeat <= 0 {
		warnRepeat = tsigWarnRepeatInterval
	}

	currentDelay := baseDelay
	var (
		failing    bool
		suppressed int
		lastErrMsg string
		lastWarnAt time.Time
	)

	var retryTimer *time.Timer
	var retryCh <-chan time.Time
	stopRetry := func() {
		if retryTimer != nil {
			retryTimer.Stop()
			retryTimer = nil
			retryCh = nil
		}
	}
	defer stopRetry()

	scheduleRetry := func(delay time.Duration) {
		if l.onRetry != nil {
			l.onRetry(delay)
		}
		if retryTimer == nil {
			retryTimer = time.NewTimer(delay)
			retryCh = retryTimer.C
		} else {
			retryTimer.Reset(delay)
		}
	}

	runRefresh := func() {
		defer func() {
			if l.onWatchRefresh != nil {
				l.onWatchRefresh()
			}
		}()
		rctx, cancel := context.WithTimeout(watchCtx, tsigLookupTimeout)
		err := l.Refresh(rctx)
		cancel()
		if err == nil {
			stopRetry()
			currentDelay = baseDelay
			if failing {
				if l.logger != nil {
					if suppressed > 0 {
						l.logger.Info("TSIG key cache refresh recovered", ulog.Int("suppressed_failures", suppressed))
					} else {
						l.logger.Info("TSIG key cache refresh recovered")
					}
				}
				failing = false
				suppressed = 0
				lastErrMsg = ""
				lastWarnAt = time.Time{}
			}
			return
		}
		if errors.Is(err, store.ErrClosed) || watchCtx.Err() != nil {
			stopRetry()
			return
		}
		delay := currentDelay
		if !errors.Is(err, context.Canceled) && l.logger != nil {
			errMsg := err.Error()
			now := l.nowFn()
			shouldWarn := !failing || errMsg != lastErrMsg || now.Sub(lastWarnAt) >= warnRepeat || now.Before(lastWarnAt)
			if shouldWarn {
				fields := []ulog.Field{ulog.Err(err), ulog.Duration("retry_in_ms", delay)}
				if suppressed > 0 {
					fields = append(fields, ulog.Int("suppressed_failures", suppressed))
				}
				l.logger.Warn("failed to refresh TSIG key cache", fields...)
				lastErrMsg = errMsg
				lastWarnAt = now
				suppressed = 0
			} else {
				suppressed++
			}
		}
		failing = true
		scheduleRetry(delay)
		if currentDelay >= maxDelay/2 {
			currentDelay = maxDelay
		} else {
			currentDelay *= 2
		}
	}

	for {
		select {
		case <-watchCtx.Done():
			return
		case <-retryCh:
			retryTimer = nil
			retryCh = nil
			runRefresh()
		case <-l.sub.Ready():
			ch := l.sub.Take()
			if !tsigChangeRelevant(ch) {
				continue
			}
			stopRetry()
			currentDelay = baseDelay
			runRefresh()
		}
	}
}

func tsigChangeRelevant(ch store.Changes) bool {
	return ch.Missed || tsigKeysChanged(ch.Keys)
}

func tsigKeysChanged(keys []store.Key) bool {
	for _, k := range keys {
		switch k.Kind {
		case store.KindTSIGKey, store.KindZone, store.KindAccount, store.KindPermission:
			return true
		}
	}
	return false
}

// Refresh rebuilds the in-memory TSIG snapshot from the store and publishes it atomically.
// If the database read fails, the previous snapshot remains active and the error is returned.
func (l *tsigKeyLookup) Refresh(ctx context.Context) error {
	if l == nil || l.db == nil {
		return nil
	}
	l.refreshMu.Lock()
	defer l.refreshMu.Unlock()

	items, err := l.db.Items(ctx, store.Query{Kind: store.KindTSIGKey})
	if err != nil {
		return err
	}
	now := l.nowFn()
	byName := make(map[string][]dnsserver.TSIGKey, len(items))
	knownNames := make(map[string]struct{}, len(items))
	for _, item := range items {
		zone := item.Key.Zone.Lower()
		if zone.NumLabels() < 1 {
			continue
		}
		var head struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(item.Value.Data, &head); err != nil || head.Name == "" {
			continue
		}
		fullName, err := dns.ParseName(head.Name + "." + zone.String())
		if err != nil {
			continue
		}
		fullName = fullName.Lower()
		if fullName.NumLabels() < 2 || !fullName.Parent().Equal(zone) {
			continue
		}
		keyName := fullName.String()
		knownNames[keyName] = struct{}{}

		// Fail closed on unknown JSON fields from newer server versions (D-0034): a newer
		// version may carry a restriction this binary does not know how to enforce.
		// knownNames already recorded keyName above so UpdateForwarding stays blocked (D-0067).
		var data api.TSIGKeyData
		dec := json.NewDecoder(bytes.NewReader(item.Value.Data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&data); err != nil || data.Name == "" {
			continue
		}
		if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
			continue
		}
		if l.auth != nil {
			caller := l.auth.Key(item.Key.Account, auth.Scope{Role: auth.Editor, Zones: []dns.Name{zone}})
			role, rerr := caller.Role(ctx, zone)
			if rerr != nil {
				if errors.Is(rerr, auth.ErrUnauthenticated) || errors.Is(rerr, auth.ErrForbidden) ||
					errors.Is(rerr, auth.ErrNotFound) || errors.Is(rerr, auth.ErrPasswordChange) {
					continue
				}
				return rerr
			}
			if !role.AtLeast(auth.Editor) {
				continue
			}
		}
		if item.PrivateMissing {
			continue
		}
		var expires time.Time
		if data.ExpiresAt != nil {
			expires = *data.ExpiresAt
			if !now.Before(expires) {
				continue
			}
		}
		alg, err := dns.ParseTSIGAlgorithm(data.Algorithm)
		if err != nil {
			continue
		}
		secret, err := l.db.Private(ctx, item.Key)
		if err != nil {
			clear(secret)
			if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrPrivateMissing) || errors.Is(err, store.ErrSecretDamaged) {
				continue
			}
			return err
		}
		if len(secret) == 0 {
			clear(secret)
			continue
		}
		dnsKey, err := dns.NewTSIGKey(fullName, alg, secret)
		clear(secret)
		if err != nil {
			continue
		}
		var acmeName dns.Name
		if data.ACMEOnly && data.ACMEName != "" {
			parsed, err := dns.ParseName(data.ACMEName)
			if err != nil || !parsed.IsSubdomainOf(zone) {
				continue
			}
			acmeName = parsed.Lower()
		}
		var updateRules []dnsserver.UpdateRule
		if len(data.Rules) > 0 {
			if data.ACMEOnly || len(data.Rules) > auth.MaxRules {
				continue
			}
			validRules := true
			updateRules = make([]dnsserver.UpdateRule, 0, len(data.Rules))
			for _, rule := range data.Rules {
				canon, base, _, rerr := auth.ParseRulePattern(rule.Pattern)
				if rerr != nil || !base.IsSubdomainOf(zone) || len(rule.Types) == 0 || len(rule.Types) > auth.MaxRuleTypes {
					validRules = false
					break
				}
				types := make([]dns.Type, 0, len(rule.Types))
				for _, ts := range rule.Types {
					t, terr := dns.ParseType(ts)
					if terr != nil || !auth.ValidRuleType(t) {
						validRules = false
						break
					}
					if !slices.Contains(types, t) {
						types = append(types, t)
					}
				}
				if !validRules || len(types) == 0 {
					validRules = false
					break
				}
				updateRules = append(updateRules, dnsserver.UpdateRule{Pattern: canon, Types: types})
			}
			if !validRules {
				continue
			}
		}
		byName[keyName] = append(byName[keyName], dnsserver.TSIGKey{
			Key:      dnsKey,
			Zone:     zone,
			Account:  item.Key.Account,
			ID:       item.Key.ID,
			ACMEOnly: data.ACMEOnly,
			ACMEName: acmeName,
			Expires:  expires,
			Rules:    updateRules,
		})
	}
	l.snap.Store(&tsigSnapshot{byName: byName, knownNames: knownNames})
	return nil
}

// HasLocalTSIGKey reports whether name exists as a local TSIG key in the store (including
// expired, revoked, or private-missing keys) and whether the server is still waiting for its
// initial group copy. Performs zero database reads (specs/001 RF-03, specs/019).
func (l *tsigKeyLookup) HasLocalTSIGKey(name dns.Name) (known, waiting bool) {
	if l == nil {
		return false, false
	}
	if l.health != nil && l.health.Waiting() {
		return false, true
	}
	snap := l.snap.Load()
	if snap == nil {
		return false, true
	}
	n := name.Lower()
	if n.NumLabels() < 2 {
		return false, false
	}
	_, known = snap.knownNames[n.String()]
	return known, false
}

// LookupTSIGKey performs a lock-free in-memory lookup with zero database access (specs/001 RF-03).
func (l *tsigKeyLookup) LookupTSIGKey(name dns.Name) (dnsserver.TSIGKey, bool) {
	if l == nil || (l.health != nil && l.health.Waiting()) {
		return dnsserver.TSIGKey{}, false
	}
	n := name.Lower()
	if n.NumLabels() < 2 {
		return dnsserver.TSIGKey{}, false
	}
	snap := l.snap.Load()
	if snap == nil {
		return dnsserver.TSIGKey{}, false
	}
	candidates := snap.byName[n.String()]
	if len(candidates) == 0 {
		return dnsserver.TSIGKey{}, false
	}
	now := l.nowFn()
	for _, k := range candidates {
		if !k.Expires.IsZero() && !now.Before(k.Expires) {
			continue
		}
		return k, true
	}
	return dnsserver.TSIGKey{}, false
}
