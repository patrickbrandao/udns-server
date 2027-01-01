package main

import (
	"context"
	"errors"
	"time"

	"github.com/patrickbrandao/udns-server/internal/api"
	"github.com/patrickbrandao/udns-server/internal/backup"
	"github.com/patrickbrandao/udns-server/internal/cert"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/metrics"
	dnsserver "github.com/patrickbrandao/udns-server/internal/server"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// trackedDatabase wraps database to record edit counts by source and version conflicts for
// metrics.EditsCollector (specs/014) and notify local in-memory caches on commits/restores
// without altering storage behavior.
type trackedDatabase struct {
	database
	edits    *metrics.EditCounters
	onChange func(ctx context.Context, changed []store.Key)
}

func (d *trackedDatabase) unwrap() database          { return d.database }
func (d *trackedDatabase) UnwrapStore() *store.Store { return unwrapStore(d.database) }

func (d *trackedDatabase) Commit(ctx context.Context, e store.Edit) (store.Result, error) {
	res, err := d.database.Commit(ctx, e)
	d.recordResult(e.Source, err)
	if err == nil && d.onChange != nil && tsigKeysChanged(res.Changed) {
		d.onChange(ctx, res.Changed)
	}
	return res, err
}

func (d *trackedDatabase) CommitRRsets(ctx context.Context, author string, source store.Source, dry bool, edits []store.RRsetEdit, allowed func(context.Context) error, checkPTR func(ctx context.Context, revZone, ptrName dns.Name) error, opts ...store.RRsetCommitOptions) (store.Result, error) {
	res, err := d.database.CommitRRsets(ctx, author, source, dry, edits, allowed, checkPTR, opts...)
	if !dry {
		d.recordResult(source, err)
		if err == nil && d.onChange != nil && tsigKeysChanged(res.Changed) {
			d.onChange(ctx, res.Changed)
		}
	}
	return res, err
}

func (d *trackedDatabase) SetZoneOptions(ctx context.Context, c store.ZoneOptionsChange) (store.Result, error) {
	res, err := d.database.SetZoneOptions(ctx, c)
	d.recordResult(c.Source, err)
	return res, err
}

func (d *trackedDatabase) Restore(ctx context.Context, r store.Restore) (store.Restoration, error) {
	res, err := d.database.Restore(ctx, r)
	d.recordResult(r.Source, err)
	if err == nil && d.onChange != nil {
		d.onChange(ctx, nil)
	}
	return res, err
}

// onStoreChange synchronously refreshes the in-memory TSIG key cache after local commits or
// restores that may affect TSIG keys, zones, accounts or permissions.
func (s *server) onStoreChange(ctx context.Context, _ []store.Key) {
	k := s.tsigKeys.Load()
	if k == nil {
		return
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), tsigLookupTimeout)
	defer cancel()
	if err := k.Refresh(rctx); err != nil && !errors.Is(err, store.ErrClosed) && !errors.Is(err, context.Canceled) && s.logger != nil {
		s.logger.Warn("failed to refresh TSIG key cache", ulog.Err(err))
	}
}

func (d *trackedDatabase) SetZoneQueryLog(ctx context.Context, c store.ZoneQueryLogChange) (store.Result, error) {
	res, err := d.database.SetZoneQueryLog(ctx, c)
	d.recordResult(c.Source, err)
	return res, err
}

func (d *trackedDatabase) SetZoneECS(ctx context.Context, c store.ZoneECSChange) (store.Result, error) {
	res, err := d.database.SetZoneECS(ctx, c)
	d.recordResult(c.Source, err)
	return res, err
}

func (d *trackedDatabase) ChangeDNSSEC(ctx context.Context, c store.DNSSECChange) (store.Result, error) {
	res, err := d.database.ChangeDNSSEC(ctx, c)
	d.recordResult(c.Source, err)
	return res, err
}

func (d *trackedDatabase) SetZoneTransferConfig(ctx context.Context, c store.ZoneTransferChange) (store.Result, error) {
	res, err := d.database.SetZoneTransferConfig(ctx, c)
	d.recordResult(c.Source, err)
	return res, err
}

func (d *trackedDatabase) SetCatalogMembers(ctx context.Context, c store.CatalogMembersChange) (store.Result, error) {
	res, err := d.database.SetCatalogMembers(ctx, c)
	d.recordResult(c.Source, err)
	return res, err
}

func (d *trackedDatabase) SetViewOptions(ctx context.Context, c store.ViewOptionsChange) (store.Result, error) {
	res, err := d.database.SetViewOptions(ctx, c)
	d.recordResult(c.Source, err)
	return res, err
}

func (d *trackedDatabase) CreateRecordGroup(ctx context.Context, req store.CreateRecordGroupRequest) (store.Result, error) {
	res, err := d.database.CreateRecordGroup(ctx, req)
	d.recordResult(req.Source, err)
	return res, err
}

func (d *trackedDatabase) UpdateRecordGroup(ctx context.Context, req store.UpdateRecordGroupRequest) (store.Result, error) {
	res, err := d.database.UpdateRecordGroup(ctx, req)
	d.recordResult(req.Source, err)
	return res, err
}

func (d *trackedDatabase) DeleteRecordGroup(ctx context.Context, req store.DeleteRecordGroupRequest) (store.Result, error) {
	res, err := d.database.DeleteRecordGroup(ctx, req)
	d.recordResult(req.Source, err)
	return res, err
}

func (d *trackedDatabase) CommitGroupRRsets(ctx context.Context, req store.GroupBatchRequest) (store.GroupBatchResult, error) {
	res, err := d.database.CommitGroupRRsets(ctx, req)
	if !req.DryRun {
		d.recordResult(req.Source, err)
	}
	return res, err
}

func (d *trackedDatabase) AttachRecordGroup(ctx context.Context, req store.AttachGroupRequest) (store.Result, error) {
	res, err := d.database.AttachRecordGroup(ctx, req)
	d.recordResult(req.Source, err)
	return res, err
}

func (d *trackedDatabase) DetachRecordGroup(ctx context.Context, req store.DetachGroupRequest) (store.Result, error) {
	res, err := d.database.DetachRecordGroup(ctx, req)
	d.recordResult(req.Source, err)
	return res, err
}

func (d *trackedDatabase) RestoreGroup(ctx context.Context, r store.GroupRestore) (store.Restoration, error) {
	res, err := d.database.RestoreGroup(ctx, r)
	d.recordResult(r.Source, err)
	return res, err
}

func (d *trackedDatabase) CreateGenerateRule(ctx context.Context, zone dns.Name, view string, rule store.GenerateRule, meta store.GenerateWriteMeta) (store.GenerateRuleView, store.Result, error) {
	gv, res, err := d.database.CreateGenerateRule(ctx, zone, view, rule, meta)
	d.recordResult(meta.Source, err)
	return gv, res, err
}

func (d *trackedDatabase) UpdateGenerateRule(ctx context.Context, zone dns.Name, view, id string, rule store.GenerateRule, ifMatch store.Version, meta store.GenerateWriteMeta) (store.GenerateRuleView, store.Result, error) {
	gv, res, err := d.database.UpdateGenerateRule(ctx, zone, view, id, rule, ifMatch, meta)
	d.recordResult(meta.Source, err)
	return gv, res, err
}

func (d *trackedDatabase) DeleteGenerateRule(ctx context.Context, zone dns.Name, view, id string, meta store.GenerateWriteMeta) (store.Result, error) {
	res, err := d.database.DeleteGenerateRule(ctx, zone, view, id, meta)
	d.recordResult(meta.Source, err)
	return res, err
}

func (d *trackedDatabase) CommitZoneImportWithGenerate(ctx context.Context, req store.ZoneImportWithGenerateRequest) (store.Result, error) {
	res, err := d.database.CommitZoneImportWithGenerate(ctx, req)
	if !req.DryRun {
		d.recordResult(req.Source, err)
	}
	return res, err
}

func (d *trackedDatabase) SetSwitch(ctx context.Context, name store.SwitchName, expectedVersion uint64, enabled bool, until *time.Time) (store.SwitchState, error) {
	st, err := d.database.SetSwitch(ctx, name, expectedVersion, enabled, until)
	if _, ok := errors.AsType[*store.SwitchConflictError](err); ok && d.edits != nil {
		d.edits.IncConflict()
	}
	return st, err
}

func (d *trackedDatabase) recordResult(source store.Source, err error) {
	if d.edits == nil {
		return
	}
	if err == nil {
		d.edits.IncEdit(string(source))
		return
	}
	if _, ok := errors.AsType[*store.ConflictError](err); ok {
		d.edits.IncConflict()
	}
}

// editStats returns the current edit, conflict and inactive-RRset counts for /metrics.
func (s *server) editStats() metrics.EditStats {
	inactive := 0
	if s.db != nil {
		for _, zi := range s.db.ZoneInfos() {
			inactive += zi.Inactive
		}
	}
	return s.edits.Snapshot(inactive)
}

// zoneMemoryBytes returns the consolidated estimated memory in bytes of all served zones
// (default zones plus active named views, including DNSSEC signatures) for udns_zone_memory_bytes.
func (s *server) zoneMemoryBytes() uint64 {
	if s.db == nil {
		return 0
	}
	snap := s.db.ServedSnapshot()
	if snap.Zones == nil {
		return 0
	}
	var total int64
	for z := range snap.Zones.All() {
		total += dnssec.ZoneMemoryBytes(z)
		for _, v := range snap.Views(z.Name()) {
			if v.Zone != nil {
				total += dnssec.ZoneMemoryBytes(v.Zone)
			}
		}
	}
	for z := range snap.AllCatalogZones() {
		total += dnssec.ZoneMemoryBytes(z)
	}
	if total < 0 {
		return 0
	}
	return uint64(total)
}

// startRetention launches the daily local retention scheduler (specs/004).
func (s *server) startRetention(ctx context.Context) error {
	st := unwrapStore(s.db)
	if st == nil {
		return nil
	}
	rs := store.NewRetentionScheduler(st, store.RetentionSchedulerConfig{
		Interval:     s.sys.retentionInterval,
		InitialDelay: s.sys.retentionInitialDelay,
		Options:      s.retentionOptions,
		OnReport: func(rep store.RetentionReport, err error) {
			if s.certManager != nil {
				if removed, cerr := s.certManager.CleanupExpiredPendingCSR(30 * 24 * time.Hour); cerr != nil {
					s.logger.Warn("pending CSR retention cleanup failed", ulog.String("error", s.reason(cerr)))
				} else if removed {
					s.logger.Info("expired pending TLS CSR removed")
				}
			}
			if err != nil {
				if !errors.Is(err, context.Canceled) && !errors.Is(err, store.ErrClosed) {
					s.logger.Error("retention purge failed", ulog.String("error", s.reason(err)))
				}
				return
			}
			s.logger.Info("retention purge completed",
				ulog.Int64("total", rep.Total()),
				ulog.Int64("history_batches", rep.HistoryBatches),
				ulog.Int64("dropped_rrsets", rep.DroppedRRsets),
				ulog.Int64("acme_history_changes", rep.ACMEHistoryChanges),
				ulog.Int64("audit_entries", rep.AuditEntries),
				ulog.Int64("access_entries", rep.AccessEntries),
				ulog.Int64("sync_batches", rep.SyncBatches),
				ulog.Int64("tombstones", rep.Tombstones),
				ulog.Int64("reserves", rep.Reserves),
				ulog.Int64("profiles", rep.Profiles),
				ulog.Int64("certificate_versions", rep.CertificateVersions),
				ulog.Int64("managed_key_versions", rep.ManagedKeyVersions),
				ulog.Int64("temp_files", rep.TempFiles),
				ulog.Duration("duration_ms", rep.Duration))
		},
	})
	rs.Start(context.WithoutCancel(ctx))
	s.retention = rs
	s.listeners = append(s.listeners, listener{"retention scheduler", func(stopCtx context.Context) error {
		done := make(chan struct{})
		go func() {
			defer close(done)
			rs.Stop()
		}()
		select {
		case <-done:
			return nil
		case <-stopCtx.Done():
			return stopCtx.Err()
		}
	}})
	return nil
}

// startZoneCertificates initializes the F23 zone certificate service, metrics collector, and
// background ACME issuance/renewal coordinator (specs/025).
func (s *server) startZoneCertificates(ctx context.Context) error {
	s.zoneCertMetrics = metrics.NewZoneCertMetrics()
	s.registry.Register(s.zoneCertMetrics.Collector(s.zoneCertGauges, metrics.ZoneCertCollectorOptions{
		InhibitZero: s.cfg.Metrics.InhibitZero,
	}))
	st := unwrapStore(s.db)
	if st == nil {
		return nil
	}
	cfgFn := func() config.ZoneCertificatesConfig { return s.cfg.ZoneCertificates }
	svc, err := cert.NewZoneCertService(cert.ZoneCertServiceConfig{
		Store:                 st,
		Config:                cfgFn,
		AllowRSA16384Generate: func() bool { return s.cfg.Keys.AllowRSA16384Generate },
		Now:                   s.sys.now,
	})
	if err != nil {
		return err
	}
	s.zoneCertService = svc

	var quorum cert.QuorumProvider
	if s.sync != nil {
		quorum = s.sync
	}
	coord, err := cert.NewZoneCertCoordinator(cert.ZoneCertCoordinatorConfig{
		Store:             st,
		Service:           svc,
		Quorum:            quorum,
		Config:            cfgFn,
		Logger:            s.logger,
		Now:               s.sys.now,
		OnIssuance:        func(profile, result string) { s.zoneCertMetrics.RecordIssuance(profile, result) },
		OnDelegationCheck: func(mode, result string) { s.zoneCertMetrics.RecordDelegationCheck(mode, result) },
	})
	if err != nil {
		return err
	}
	s.zoneCertCoord = coord
	if !s.cfg.ZoneCertificates.Enabled {
		return nil
	}
	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan struct{})
	go func() {
		defer close(done)
		coord.Run(runCtx)
	}()
	s.listeners = append(s.listeners, listener{"zone certificates coordinator", func(stopCtx context.Context) error {
		cancel()
		select {
		case <-done:
			return nil
		case <-stopCtx.Done():
			return stopCtx.Err()
		}
	}})
	return nil
}

// zoneCertGauges snapshots live zone and record certificate counts and expirations for Prometheus.
func (s *server) zoneCertGauges() metrics.ZoneCertGaugeSnapshot {
	snap := metrics.ZoneCertGaugeSnapshot{
		ByStatus: make(map[string]int),
	}
	if s.db == nil {
		return snap
	}
	gctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	certs, err := s.db.ListZoneCertificates(gctx, nil)
	if err != nil {
		return snap
	}
	now := s.sys.now()
	zoneMin := make(map[string]float64)
	for _, c := range certs {
		st := string(c.Data.Status)
		if st == "" {
			st = string(store.ZoneCertStatusDisabled)
		}
		snap.ByStatus[st]++
		if c.Data.Status == store.ZoneCertStatusActive && c.Data.NotAfter != nil {
			rem := c.Data.NotAfter.Sub(now).Seconds()
			if !snap.HasMinExpiry || rem < snap.MinExpirySeconds {
				snap.HasMinExpiry = true
				snap.MinExpirySeconds = rem
			}
			zn := c.Zone.Lower().String()
			if prev, ok := zoneMin[zn]; !ok || rem < prev {
				zoneMin[zn] = rem
			}
		}
	}
	for z, sec := range zoneMin {
		snap.ZoneExpiry = append(snap.ZoneExpiry, metrics.ZoneCertExpirySample{Zone: z, Seconds: sec})
	}
	return snap
}

// retentionOptions builds the current RetentionOptions from configuration, live sync peer
// confirmations and peer missing-private batches.
func (s *server) retentionOptions(_ context.Context) store.RetentionOptions {
	opts := store.RetentionOptions{
		History:      s.cfg.Retention.History,
		ACMEHistory:  s.cfg.Retention.ACMEHistory,
		Audit:        s.cfg.Retention.Audit,
		Access:       s.cfg.Retention.Access,
		SyncMin:      s.cfg.Retention.SyncMin,
		Profiles:     s.cfg.Retention.Profiles,
		IXFRMin:      s.cfg.Retention.IXFRMin,
		Certificates: s.cfg.Retention.Certificates,
	}
	if unwrapStore(s.db) == nil {
		return opts
	}
	if s.sync != nil {
		opts.PeerConfirmed = s.sync.PeerConfirmed()
		if missing := s.sync.PeerMissingPrivate(); len(missing) > 0 {
			protected := make(map[store.Version]struct{}, len(missing))
			for _, v := range missing {
				protected[v] = struct{}{}
			}
			opts.ProtectedBatches = protected
		}
	}
	return opts
}

// startBackup initializes and starts the encrypted backup scheduler and its metrics collector (specs/015).
func (s *server) startBackup(ctx context.Context) error {
	st := unwrapStore(s.db)
	if st == nil {
		return nil
	}
	sched, err := backup.NewScheduler(backup.Options{
		Store:      st,
		DataDir:    s.cfg.DataDir,
		ServerName: s.cfg.Server.Name,
		Config:     s.cfg.Backup,
		Logger:     s.logger,
		Now:        s.sys.now,
		HTTPClient: s.sys.backupHTTPClient,
	})
	if err != nil {
		return err
	}
	s.backup = sched
	s.registry.Register(metrics.BackupCollector(sched.Stats))
	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan struct{})
	go func() {
		defer close(done)
		sched.Run(runCtx)
	}()
	s.listeners = append(s.listeners, listener{"backup scheduler", func(stopCtx context.Context) error {
		cancel()
		select {
		case <-done:
			return nil
		case <-stopCtx.Done():
			return stopCtx.Err()
		}
	}})
	return nil
}

// apiBackupStatus adapts backup.Scheduler.Status to api.BackupStatus for GET /status warnings.
func (s *server) apiBackupStatus() api.BackupStatus {
	if s.backup == nil {
		return api.BackupStatus{Enabled: false}
	}
	st := s.backup.Status()
	bs := api.BackupStatus{Enabled: st.Enabled}
	for _, w := range st.Warnings {
		if w.Code == "backup_failed" {
			bs.Failing = true
			bs.LastError = w.Detail
			return bs
		}
	}
	if st.Local.LastError != "" {
		bs.Failing = true
		bs.LastError = st.Local.LastError
	} else if st.S3 != nil && st.S3.LastError != "" {
		bs.Failing = true
		bs.LastError = st.S3.LastError
	}
	return bs
}

// initLoggingSwitches reads persisted local switches (query_log and debug) at startup so deadlines
// survive restarts (specs/014:97). Switches whose persisted deadline has already passed start
// disabled immediately while keeping their deadline populated so checkSwitchExpiry persists
// enabled = false in SQLite.
func (s *server) initLoggingSwitches(ctx context.Context) (queryLogEnabled, debugEnabled bool) {
	if s.db == nil {
		return false, false
	}
	now := s.sys.now()
	s.loggingMu.Lock()
	defer s.loggingMu.Unlock()
	if ql, err := s.db.GetSwitch(ctx, store.SwitchQueryLog); err != nil {
		if s.logger != nil {
			s.logger.Warn("could not read query log switch at startup", ulog.Err(err))
		}
		s.queryLogUntil = nil
	} else if ql.Enabled {
		queryLogEnabled = ql.Until == nil || now.Before(*ql.Until)
		s.queryLogUntil = cloneTimePtr(ql.Until)
		s.queryLogVersion = ql.Version
	} else {
		s.queryLogUntil = nil
	}
	if dbg, err := s.db.GetSwitch(ctx, store.SwitchDebug); err != nil {
		if s.logger != nil {
			s.logger.Warn("could not read debug switch at startup", ulog.Err(err))
		}
		s.debugUntil = nil
	} else if dbg.Enabled {
		debugEnabled = dbg.Until == nil || now.Before(*dbg.Until)
		s.debugUntil = cloneTimePtr(dbg.Until)
		s.debugVersion = dbg.Version
	} else {
		s.debugUntil = nil
	}
	return queryLogEnabled, debugEnabled
}

// onSwitchChange updates the live DNS responder flags and API switch cache immediately when a
// local switch is toggled through the HTTP API or the local CLI socket.
func (s *server) onSwitchChange(name store.SwitchName, st store.SwitchState) {
	s.loggingMu.Lock()
	switch name {
	case store.SwitchQueryLog:
		s.queryLogRetryDisable = false
		s.queryLogVersion = st.Version
		if st.Enabled {
			s.queryLogUntil = cloneTimePtr(st.Until)
		} else {
			s.queryLogUntil = nil
		}
	case store.SwitchDebug:
		s.debugRetryDisable = false
		s.debugVersion = st.Version
		if st.Enabled {
			s.debugUntil = cloneTimePtr(st.Until)
		} else {
			s.debugUntil = nil
		}
	}
	s.applyResponderLoggingLocked()
	apiSrv := s.api
	s.loggingMu.Unlock()
	if apiSrv != nil {
		apiSrv.NotifySwitch(name, st)
	}
}

// checkSwitchExpiry disables global query_log or debug as soon as their persisted deadline passes
// (specs/014:97), updating the DNS responder when active, notifying the API switch cache, and
// persisting enabled=false in SQLite. If persisting the disabled state fails transiently, the
// retry flag is kept so the next tick retries without losing the persistent shutdown.
func (s *server) checkSwitchExpiry(ctx context.Context) {
	type expiredSwitch struct {
		name    store.SwitchName
		version uint64
	}
	now := s.sys.now()
	s.loggingMu.Lock()
	var expired []expiredSwitch
	responderChanged := false
	if s.queryLogUntil != nil && !now.Before(*s.queryLogUntil) {
		s.queryLogUntil = nil
		s.queryLogRetryDisable = false
		expired = append(expired, expiredSwitch{name: store.SwitchQueryLog, version: s.queryLogVersion})
		responderChanged = true
	} else if s.queryLogRetryDisable && s.queryLogUntil == nil {
		s.queryLogRetryDisable = false
		expired = append(expired, expiredSwitch{name: store.SwitchQueryLog, version: s.queryLogVersion})
	}
	if s.debugUntil != nil && !now.Before(*s.debugUntil) {
		s.debugUntil = nil
		s.debugRetryDisable = false
		expired = append(expired, expiredSwitch{name: store.SwitchDebug, version: s.debugVersion})
		responderChanged = true
	} else if s.debugRetryDisable && s.debugUntil == nil {
		s.debugRetryDisable = false
		expired = append(expired, expiredSwitch{name: store.SwitchDebug, version: s.debugVersion})
	}
	if responderChanged && s.responder != nil {
		s.applyResponderLoggingLocked()
	}
	apiSrv := s.api
	db := s.db
	s.loggingMu.Unlock()

	if len(expired) == 0 {
		return
	}
	markRetry := func(name store.SwitchName) {
		s.loggingMu.Lock()
		switch name {
		case store.SwitchQueryLog:
			if s.queryLogUntil == nil {
				s.queryLogRetryDisable = true
			}
		case store.SwitchDebug:
			if s.debugUntil == nil {
				s.debugRetryDisable = true
			}
		}
		s.loggingMu.Unlock()
	}
	for _, exp := range expired {
		disabled := store.SwitchState{Name: exp.name, Enabled: false, Version: exp.version}
		if db == nil {
			if apiSrv != nil {
				apiSrv.NotifySwitch(exp.name, disabled)
			}
			continue
		}
		sctx, cancel := context.WithTimeout(ctx, switchExpiryTimeout)
		cur, err := db.GetSwitch(sctx, exp.name)
		if err != nil {
			cancel()
			markRetry(exp.name)
			if apiSrv != nil {
				apiSrv.NotifySwitch(exp.name, disabled)
			}
			continue
		}
		notify := cur
		if cur.Enabled && (cur.Until == nil || !now.Before(*cur.Until)) {
			updated, err := db.SetSwitch(sctx, exp.name, cur.Version, false, nil)
			if err != nil {
				markRetry(exp.name)
				notify = store.SwitchState{Name: exp.name, Enabled: false, Version: cur.Version}
			} else {
				notify = updated
			}
		}
		cancel()
		if apiSrv != nil {
			apiSrv.NotifySwitch(exp.name, notify)
		}
	}
}

func (s *server) applyResponderLoggingLocked() {
	if s.responder == nil {
		return
	}
	now := s.sys.now()
	ql := s.queryLogUntil != nil && now.Before(*s.queryLogUntil)
	dbg := s.debugUntil != nil && now.Before(*s.debugUntil)
	s.responder.SetLogging(ql, dbg)
}

func cloneTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	v := t.UTC()
	return &v
}

// onQueryLog forwards one DNS query-log event to the asynchronous query log queue (specs/014).
func (s *server) onQueryLog(ev dnsserver.QueryLogEvent) {
	if s.logger == nil {
		return
	}
	var ecsStr string
	if ev.ECS.IsValid() {
		ecsStr = ev.ECS.String()
	}
	s.logger.LogQuery(ulog.QueryRecord{
		Client:     ev.Source,
		Port:       ev.Port,
		Transport:  ev.Transport.String(),
		Zone:       ev.Zone,
		Name:       ev.Name,
		Type:       ev.Type.String(),
		Rcode:      ev.RCode.String(),
		Size:       ev.Size,
		DurationUS: max(ev.Duration.Microseconds(), 0),
		View:       ev.View,
		ECS:        ecsStr,
	})
	if s.logger.DNSTAPEnabled() && (len(ev.QueryWire) > 0 || len(ev.ResponseWire) > 0) {
		s.logger.LogDNSTAP(ulog.DNSTAPEvent{
			Client:       ev.Source,
			Port:         ev.Port,
			Transport:    ev.Transport.String(),
			Zone:         ev.Zone,
			QueryTime:    ev.QueryTime,
			ResponseTime: ev.ResponseTime,
			QueryWire:    ev.QueryWire,
			ResponseWire: ev.ResponseWire,
		})
	}
}

// onDebugDNS forwards decoded, secret-free DNS request/response summaries to the debug log queue (specs/014).
func (s *server) onDebugDNS(ev dnsserver.DebugEvent) {
	if s.logger == nil {
		return
	}
	transport := ev.Transport.String()
	s.logger.LogDebugDNS(ulog.DebugDNSRecord{
		Direction:  "request",
		Client:     ev.Source,
		Port:       ev.Port,
		Transport:  transport,
		Opcode:     ev.Request.Opcode.String(),
		Rcode:      ev.Request.RCode.String(),
		ID:         ev.Request.ID,
		Flags:      ev.Request.Flags,
		Question:   ev.Request.Question,
		Answers:    ev.Request.Answers,
		Authority:  ev.Request.Authority,
		Additional: ev.Request.Additional,
		Size:       ev.Request.Size,
		TSIGKey:    ev.Request.TSIGKey,
	})
	if ev.HasReply {
		s.logger.LogDebugDNS(ulog.DebugDNSRecord{
			Direction:  "response",
			Client:     ev.Source,
			Port:       ev.Port,
			Transport:  transport,
			Opcode:     ev.Response.Opcode.String(),
			Rcode:      ev.Response.RCode.String(),
			ID:         ev.Response.ID,
			Flags:      ev.Response.Flags,
			Question:   ev.Response.Question,
			Answers:    ev.Response.Answers,
			Authority:  ev.Response.Authority,
			Additional: ev.Response.Additional,
			Size:       ev.Response.Size,
			TSIGKey:    ev.Response.TSIGKey,
		})
	}
}
