package main

import (
	"context"
	"errors"
	"io/fs"
	stdlog "log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/patrickbrandao/udns-server/internal/api"
	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/metrics"
	dnsserver "github.com/patrickbrandao/udns-server/internal/server"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// part is something that the server keeps open while it runs.
type part struct {
	// failure says what could not be done, when start fails, and key is the configuration
	// key to look at.
	failure, key string
	// start opens the part. ctx ends the wait to open it, not the part. A part that receives
	// requests adds itself to server.listeners.
	start func(ctx context.Context) error
}

// parts returns the parts of the server, in the order in which they start. The server stops
// in the opposite sense: what receives requests first, all at the same time, and then the
// database (stop).
func (s *server) parts() []part {
	certPart := part{"cannot start the HTTPS service", "https.listen", s.initCertificate}
	if s.cfg.HTTPS.Listen == "" && s.cfg.DoT.Listen != "" {
		certPart = part{"cannot start the DoT service", "dot.listen", s.initCertificate}
	} else if s.cfg.HTTPS.Listen == "" && s.cfg.DoQ.Listen != "" {
		certPart = part{"cannot start the DoQ service", "doq.listen", s.initCertificate}
	}
	dnsPart := part{"cannot start the DNS service", "dns.listen", s.startDNS}
	if s.cfg.DNS.Listen == "" && s.cfg.DoT.Listen != "" {
		dnsPart = part{"cannot start the DoT service", "dot.listen", s.startDNS}
	} else if s.cfg.DNS.Listen == "" && s.cfg.DoQ.Listen != "" {
		dnsPart = part{"cannot start the DoQ service", "doq.listen", s.startDNS}
	}
	httpPart := part{"cannot start the HTTP service", "http.listen", s.startHTTP}
	if s.cfg.HTTP.Listen == "" && s.cfg.HTTP.UnixSocket != "" {
		httpPart = part{"cannot start the HTTP service", "http.unix_socket", s.startHTTP}
	}
	return []part{
		// Before the others, so that /healthz and /readyz answer while the zones are read.
		{"cannot start the metrics endpoint", "metrics.listen", s.startMetrics},
		{"cannot open the database", "data_dir", s.openDatabase},
		{"cannot start", "sync.new_group", s.startAccounts},
		// Create the sync engine before signing so the DNSSEC Signer receives the live Group handle.
		{"cannot start the sync service", "sync.listen", s.initSync},
		// Before the first answer, so that it has its signatures.
		{"cannot sign the zones", "data_dir", s.signZones},
		// Start accepting and dialing peers after the Signer registers with the store.
		{"cannot start the sync service", "sync.listen", s.startSync},
		// Daily local retention purge, encrypted backup scheduler, and F23 zone certificates.
		{"cannot start the retention scheduler", "retention", s.startRetention},
		{"cannot start the backup scheduler", "backup", s.startBackup},
		{"cannot start the zone certificates service", "zone_certificates", s.startZoneCertificates},
		// GeoIP database watcher and server TLS certificate before DNS/DoT and HTTP/HTTPS.
		{"cannot start the GeoIP watcher", "geoip.file", s.startGeoIP},
		certPart,
		// After the database, what answers from it.
		dnsPart,
		httpPart,
		{"cannot start the HTTPS service", "https.listen", s.startHTTPS},
		{"cannot open the local socket", "data_dir", s.startLocal},
	}
}

// listener is a part that receives requests, or that uses the database by itself.
type listener struct {
	name string
	// stop stops receiving, waits for the answers in progress until ctx ends, and then closes
	// everything as it is and returns an error.
	stop func(ctx context.Context) error
}

// database is what serve uses of store.Store.
type database interface {
	dnsserver.ZoneStore
	dnsserver.UpdateStore
	dnsserver.ViewSource
	auth.Store
	api.Store
	FirstCopyDone() bool
	MarkFirstCopyDone(ctx context.Context) error
	PurgeExpiredRRsets(ctx context.Context, now time.Time) (int, error)
	ZoneQueryLogActive(zone dns.Name) bool
	Warnings() []string
	Close() error
}

var _ dnsserver.ViewSource = (*trackedDatabase)(nil)

// openStore opens the database, as store.Open.
func openStore(ctx context.Context, dir string) (database, error) {
	db, err := store.Open(ctx, dir)
	if err != nil {
		return nil, err // not db: a nil *store.Store is not a nil database
	}
	return db, nil
}

// startMetrics opens the metrics and health endpoint, unless metrics.listen is empty.
// ctx ends the wait to open it, such as for the resolution of a host name in
// metrics.listen; it does not end the requests.
func (s *server) startMetrics(ctx context.Context) error {
	v := currentVersion()
	s.registry.Register(
		metrics.BuildInfo(v.Version, v.Commit),
		metrics.ProcessCollector(s.start),
		&s.health,
		metrics.LogCollector(s.logger.Stats),
	)
	if s.cfg.Metrics.Listen == "" {
		return nil
	}

	ln, err := s.sys.listen(ctx, "tcp", s.cfg.Metrics.Listen)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           metrics.Handler(&s.registry, &s.health),
		ReadHeaderTimeout: metricsReadHeaderTimeout,
		ReadTimeout:       metricsReadTimeout,
		WriteTimeout:      metricsWriteTimeout,
		IdleTimeout:       metricsIdleTimeout,
		MaxHeaderBytes:    metricsMaxHeaderBytes,
		ErrorLog:          stdlog.New(newHTTPErrorLog(s.logger, "metrics endpoint"), "", 0),
		BaseContext:       func(net.Listener) context.Context { return context.WithoutCancel(ctx) },
	}
	serveErr := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			serveErr <- err
		}
	}()
	s.metrics, s.metricsAddr, s.metricsErr = srv, ln.Addr().String(), serveErr
	s.listeners = append(s.listeners, listener{"metrics endpoint", func(ctx context.Context) error {
		err := srv.Shutdown(ctx)
		if err != nil {
			_ = srv.Close()
		}
		return err
	}})
	return nil
}

// openDatabase opens the database and reads the zones into memory.
func (s *server) openDatabase(ctx context.Context) error {
	db, err := s.sys.openStore(ctx, s.cfg.DataDir)
	if err != nil {
		return err
	}
	s.db = &trackedDatabase{database: db, edits: &s.edits, onChange: s.onStoreChange}
	// Register EditsCollector only after s.db is set so Registry.Register/Gather establishes
	// a happens-before edge with s.editStats reads on /metrics.
	s.registry.Register(metrics.EditsCollector(s.editStats))
	for _, w := range db.Warnings() {
		s.logger.Warn("database warning", ulog.String("warning", w))
	}
	received, err := db.Received(ctx)
	if err != nil {
		return err
	}
	s.empty = len(received) == 0
	return nil
}

// signZones signs the zones with DNSSEC, and keeps them signed.
func (s *server) signZones(ctx context.Context) error {
	built, _ := time.Parse(time.RFC3339, currentVersion().Date) // or unknown
	var group dnsserver.Group
	if s.sync != nil {
		group = s.sync
	}
	signer := dnsserver.NewSigner(dnsserver.SignerOptions{
		Store:  s.db,
		Logger: s.logger,
		Memory: s.signatures,
		Group:  group,
		Built:  built,
		Dynamic: dnsserver.DynamicDNSSECConfig{
			CacheSize:         s.cfg.DNSSEC.DynamicCacheSize,
			CacheSizeSet:      true,
			SigTTL:            s.cfg.DNSSEC.DynamicSigTTL,
			GlobalSignRate:    s.cfg.DNSSEC.DynamicSignRate,
			GlobalSignRateSet: true,
			PerNetSignRate:    s.cfg.DNSSEC.DynamicSignRatePerNet,
			PerNetSignRateSet: true,
		},
	})
	if err := signer.Start(ctx); err != nil {
		return err
	}
	s.signer = signer
	s.registry.Register(metrics.DNSSECCollector(signer.Stats))
	s.listeners = append(s.listeners, listener{"zone signer", signer.Shutdown})
	return nil
}

// startDNS opens the DNS service over UDP, TCP and DoT (when configured) and creates the
// Responder also shared by DoH (RFC 8484). When dns.listen, dot.listen and doh.enabled are
// all off, nothing is started and DNS metrics remain absent.
func (s *server) startDNS(ctx context.Context) error {
	qlEnabled, dbgEnabled := s.initLoggingSwitches(ctx)
	if s.cfg.DNS.Listen == "" && s.cfg.DoT.Listen == "" && s.cfg.DoQ.Listen == "" && !s.cfg.DoH.Enabled {
		return nil
	}
	tsigKeys := newTSIGKeyLookup(s.db, s.auth, &s.health, s.sys.now, s.logger)
	if err := tsigKeys.Start(ctx); err != nil {
		return err
	}
	s.tsigKeys.Store(tsigKeys)
	s.listeners = append(s.listeners, listener{"TSIG key cache", tsigKeys.Stop})
	var tm *dnsserver.TransferManager
	if rawStore := unwrapStore(s.db); rawStore != nil {
		tm = dnsserver.NewTransferManager(dnsserver.TransferOptions{
			Store:           rawStore,
			Keys:            tsigKeys,
			Auth:            s.auth,
			Logger:          s.logger,
			MaxConcurrent:   s.cfg.Transfer.MaxConcurrent,
			Timeout:         s.cfg.Transfer.Timeout,
			MaxZoneSize:     s.cfg.Transfer.MaxZoneSize,
			IXFRFallbackTTL: s.cfg.Transfer.IXFRFallbackTTL,
			MinRefresh:      s.cfg.Transfer.MinRefresh,
			MaxRefresh:      s.cfg.Transfer.MaxRefresh,
			MinRetry:        s.cfg.Transfer.MinRetry,
			MaxRetry:        s.cfg.Transfer.MaxRetry,
			MinExpire:       s.cfg.Transfer.MinExpire,
			MaxExpire:       s.cfg.Transfer.MaxExpire,
			MaxXFRExpand:    s.cfg.Transfer.MaxXFRExpand,
			MaxXFRExpandSet: true,
			Now:             s.sys.now,
		})
		tm.Start(context.WithoutCancel(ctx))
		s.transfers = tm
		s.registry.Register(metrics.TransferCollector(tm.Stats))
		s.listeners = append(s.listeners, listener{"zone transfers", tm.Shutdown})
	}
	fw, err := dnsserver.CompileFirewall(s.cfg.DNS.Firewall)
	if err != nil {
		return err
	}
	responder := dnsserver.NewResponderWithOptions(dnsserver.ResponderOptions{
		Source:            answeredZones{s.db, &s.health},
		Logger:            s.logger,
		Keys:              tsigKeys,
		Auth:              s.auth,
		Update:            dnsserver.NewUpdateHandler(s.db, s.auth, s.logger),
		Transfers:         tm,
		GeoIP:             s.geoip,
		Now:               s.sys.now,
		QueryLogEnabled:   qlEnabled,
		DebugEnabled:      dbgEnabled,
		ZoneQueryLog:      s.db.ZoneQueryLogActive,
		OnQueryLog:        s.onQueryLog,
		CaptureDNSTAPWire: s.logger != nil && s.logger.DNSTAPEnabled(),
		OnDebug:           s.onDebugDNS,
		RateLimit:         s.cfg.DNS.RateLimit,
		RateLimitNetwork:  s.cfg.DNS.RateLimitNetwork,
		RateLimitExempt:   s.cfg.DNS.RateLimitExempt,
		Firewall:          fw,
		ConfineToZone:     s.cfg.DNS.ConfineToZone,
		ReportChannel:     s.cfg.DNS.ReportChannel,
	})
	s.responder = responder
	if s.cfg.DNS.Listen == "" && s.cfg.DoT.Listen == "" && s.cfg.DoQ.Listen == "" {
		s.registry.Register(metrics.DNSCollectorWithOptions(responder.DoHStats, metrics.DNSCollectorOptions{
			InhibitZero:     s.cfg.Metrics.InhibitZero,
			ZoneMemoryBytes: s.zoneMemoryBytes,
		}))
		return nil
	}
	dnsOpts := dnsserver.Options{
		Address:            s.cfg.DNS.Listen,
		DoTAddress:         s.cfg.DoT.Listen,
		DoQAddress:         s.cfg.DoQ.Listen,
		TLSConfig:          s.dotTLSConfig(),
		Handler:            responder.Respond,
		Logger:             s.logger,
		RateLimit:          s.cfg.DNS.RateLimit,
		RateLimitNetwork:   s.cfg.DNS.RateLimitNetwork,
		RateLimitExempt:    s.cfg.DNS.RateLimitExempt,
		ProxyProtocol:      s.cfg.DNS.ProxyProtocol,
		Firewall:           fw,
		ReusePort:          s.cfg.DNS.ReusePort,
		UDPBatchSize:       s.cfg.DNS.UDPBatchSize,
		IPFreebind:         s.cfg.DNS.IPFreebind,
		UDPRcvBuf:          s.cfg.DNS.UDPRcvBuf,
		UDPSndBuf:          s.cfg.DNS.UDPSndBuf,
		TCPFastOpen:        s.cfg.DNS.TCPFastOpen,
		TCPOverloadTimeout: s.cfg.DNS.TCPOverloadTimeout,
	}
	if tm != nil {
		dnsOpts.TCPStreamHandler = tm.HandleTCPTransfer
		dnsOpts.DoQStreamHandler = tm.HandleDoQStream
	}
	l, err := s.sys.listenDNS(ctx, dnsOpts)
	if err != nil {
		return err
	}
	s.dnsListener = l
	for _, a := range l.Addrs() {
		s.dnsAddrs = append(s.dnsAddrs, a.String())
	}
	for _, a := range l.DoTAddrs() {
		s.dotAddrs = append(s.dotAddrs, a.String())
	}
	for _, a := range l.DoQAddrs() {
		s.doqAddrs = append(s.doqAddrs, a.String())
	}
	s.registry.Register(metrics.DNSCollectorWithOptions(func() dnsserver.Stats {
		return dnsserver.MergeStats(l.Stats(), responder.DoHStats())
	}, metrics.DNSCollectorOptions{
		InhibitZero:     s.cfg.Metrics.InhibitZero,
		ZoneMemoryBytes: s.zoneMemoryBytes,
	}))
	s.listeners = append(s.listeners, listener{"DNS service", l.Shutdown})
	return nil
}

// reloadDNS hot-reloads dns.firewall, dns.proxy_protocol, dns.confine_to_zone and dns.report_channel on SIGHUP (D-0056, D-0063).
func (s *server) reloadDNS(cfg *config.Config) {
	if s.responder != nil {
		fw, err := dnsserver.CompileFirewall(cfg.DNS.Firewall)
		if err != nil {
			s.logger.Error("dns.firewall not reloaded; keeping the current rules", ulog.String("error", err.Error()))
		} else {
			s.responder.SetFirewall(fw)
			if s.dnsListener != nil {
				s.dnsListener.SetFirewall(fw)
			}
		}
		s.responder.SetConfineToZone(cfg.DNS.ConfineToZone)
		s.responder.SetReportChannel(cfg.DNS.ReportChannel)
	}
	if s.dnsListener != nil {
		s.dnsListener.SetProxyProtocol(cfg.DNS.ProxyProtocol)
	}
}

// startParts starts the parts, in order. It returns the one that failed, with the error, or
// nil when the server may go on: all of them started, or a shutdown request cut the start of
// one short.
func (s *server) startParts(ctx context.Context) (*part, error) {
	for _, p := range s.parts() {
		if err := p.start(ctx); err != nil {
			if interrupted(ctx, err) {
				return nil, nil //nolint:nilnil // neither a failure nor a part that failed
			}
			return &p, err
		}
	}
	return nil, nil //nolint:nilnil // neither a failure nor a part that failed
}

// stop stops what startParts started: the server is no longer ready, every listener stops
// receiving and sends the answers in progress, and only then the database is closed. ctx
// only has values: each step has a limit of its own.
func (s *server) stop(ctx context.Context) {
	s.health.SetReady(false)
	s.waitBgMu.Lock()
	cancelWait := s.waitBgCancel
	s.waitBgMu.Unlock()
	if cancelWait != nil {
		cancelWait()
	}
	if s.syncListener != nil {
		_ = s.syncListener.Close()
		s.syncListener = nil
	}
	lctx, cancel := context.WithTimeout(ctx, listenersTimeout)
	defer cancel()
	var wg sync.WaitGroup
	wg.Go(func() {
		bgDone := make(chan struct{})
		go func() {
			s.waitBgWG.Wait()
			close(bgDone)
		}()
		select {
		case <-bgDone:
		case <-lctx.Done():
			s.logger.Warn("background maintenance did not stop in time")
		}
	})
	for _, l := range s.listeners {
		wg.Go(func() {
			if err := l.stop(lctx); err != nil {
				s.logger.Warn("a service did not finish its answers in time, and was closed", ulog.String("service", l.name),
					ulog.String("error", s.reason(err)))
			}
		})
	}
	wg.Wait()
	if s.db == nil {
		return
	}
	if s.auth != nil {
		s.auth.Close()
	}

	// Close has no limit, and may have to wait for the disk. Without it, or with it half done,
	// nothing is lost: the next start recovers the database, as after a crash.
	closed := make(chan error, 1)
	go func() { closed <- s.db.Close() }()
	timer := time.NewTimer(databaseTimeout)
	defer timer.Stop()
	select {
	case err := <-closed:
		if err != nil {
			s.logger.Warn("the database was not closed well; the next start recovers it", ulog.String("error", s.reason(err)))
		}
	case <-timer.C:
		s.logger.Warn("the database did not close in time; the next start recovers it")
	}
}

// checkWrites tells, once, when the database stops taking changes (specs/007): in the log, in
// /readyz and in the metrics. Queries go on being answered from memory.
func (s *server) checkWrites() {
	if s.db == nil || s.health.WritesStopped() {
		return
	}
	if err := s.db.WritesStopped(); err != nil {
		s.health.SetWritesStopped(true)
		s.logger.Error("the database stopped taking changes; DNS queries are still answered; check the disk and "+
			"restart the server", ulog.String("error", s.reason(err)))
	}
}

// reason returns the text of an error of a part without the values of the configuration that
// it repeats (D-0053): the address of a listener, a host name or the data folder. The message
// names the key instead.
func (s *server) reason(err error) string {
	text := err.Error()
	if dir, aerr := filepath.Abs(s.cfg.DataDir); aerr == nil {
		text = strings.TrimPrefix(text, "data folder "+dir+": ")
	}
	if e, ok := errors.AsType[*fs.PathError](err); ok && filepath.IsAbs(e.Path) {
		text = strings.Replace(text, e.Error(), e.Op+": "+e.Err.Error(), 1)
	}
	if e, ok := errors.AsType[*os.LinkError](err); ok && (filepath.IsAbs(e.Old) || filepath.IsAbs(e.New)) {
		text = strings.Replace(text, e.Error(), e.Op+": "+e.Err.Error(), 1)
	}
	if e, ok := errors.AsType[*net.OpError](err); ok {
		text = strings.Replace(text, e.Error(), e.Op+" "+e.Net+": "+e.Err.Error(), 1)
	}
	if e, ok := errors.AsType[*net.DNSError](err); ok {
		text = strings.Replace(text, e.Error(), "lookup: "+e.Err, 1)
	}
	if e, ok := errors.AsType[*net.AddrError](err); ok {
		text = strings.Replace(text, e.Error(), e.Err, 1)
	}
	return text
}
