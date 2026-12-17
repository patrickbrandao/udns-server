package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	stdlog "log"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/api"
	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/auth/rules"
	"github.com/patrickbrandao/udns-server/internal/cert"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/metrics"
	"github.com/patrickbrandao/udns-server/web"
)

// certificateInterval is how often the server looks whether the files of the certificate changed.
const certificateInterval = time.Minute

// errNoData is the reason of a server without data that does not know where they come from (specs/016).
var errNoData = errors.New("this server has no data, and nothing says where they come from. To start a new group of servers, " +
	"set sync.new_group to true, only here, with admin.username and admin.password for the first administrator. To join a group " +
	"that exists, set sync.peers with the address of one of its servers, and sync.group_secret")

// startAccounts opens the accounts, and creates the first administrator in the server of a new group.
func (s *server) startAccounts(ctx context.Context) error {
	if s.empty && !s.cfg.Sync.NewGroup && len(s.cfg.Sync.Peers) == 0 {
		return errNoData
	}
	s.auth = auth.New(s.db, auth.Options{SessionIdle: s.cfg.Auth.SessionIdle, SessionMax: s.cfg.Auth.SessionMax})
	created := false
	if s.cfg.Sync.NewGroup {
		if s.cfg.Admin.Username != "" {
			var err error
			created, err = s.auth.CreateFirstAdministrator(ctx, s.cfg.Admin.Username, s.cfg.Admin.Password)
			switch {
			case err != nil && s.empty:
				return fmt.Errorf("the first administrator was not created: %w", err)
			case err != nil && !interrupted(ctx, err):
				// The server has zones to answer for.
				s.logger.Error("the administrator of admin.username was not created", ulog.String("error", s.reason(err)))
			case created:
				s.logger.Security(ulog.LevelInfo, "first administrator created; remove admin.username and admin.password once the password is changed",
					ulog.String("user", rules.Fold(s.cfg.Admin.Username)))
			}
		}
		if !s.db.FirstCopyDone() {
			if err := s.db.MarkFirstCopyDone(ctx); err != nil {
				return err
			}
		}
	} else if len(s.cfg.Sync.Peers) > 0 && !s.db.FirstCopyDone() {
		s.logger.Warn("this server waits for the first copy of the data of its group from sync.peers: " +
			"DNS queries get SERVFAIL and the API answers not_ready until the copy is complete")
		// Before the DNS service and the API begin. An administrator comes with the copy too.
		s.health.SetWaiting(true)
		if s.sys.waiting != nil {
			s.sys.waiting(s.firstCopyDone)
		}
		return nil
	}
	administrators, err := s.auth.Administrators(ctx)
	if err != nil {
		return err
	}
	switch {
	case administrators == 0:
		s.logger.Warn("there is no active administrator", ulog.String("solution", api.NoAdministrator))
	case !created && s.cfg.Admin.Password.IsSet():
		// Nothing of the password goes here, nor its length.
		s.logger.Warn("admin.username and admin.password are still in the configuration, and are of no use any more: there is an " +
			"administrator; remove both, so that the password is not left there")
	}
	return nil
}

// firstCopyDone ends the wait for the first copy, once all of it is in the database and its zones are in memory. It is the only
// thing that ends it, and what the DNS service, /readyz, the metrics and the API say changes with it, at the same time, because
// all of them ask health.
func (s *server) firstCopyDone() {
	s.firstCopyOnce.Do(func() {
		if s.db != nil && !s.db.FirstCopyDone() {
			ctx, cancel := context.WithTimeout(context.Background(), databaseTimeout)
			_ = s.db.MarkFirstCopyDone(ctx)
			cancel()
		}
		s.health.SetWaiting(false)
		s.logger.Info("the first copy of the data of the group is complete")
	})
}

// answeredZones is where the DNS service gets the zones: none, not even the ones that came already, until the first copy is
// whole. Every answer is then SERVFAIL, so that the resolver asks another server (specs/005).
type answeredZones struct {
	db     database
	health *metrics.Health
}

func (z answeredZones) Zones() *dns.Zones {
	if z.health.Waiting() {
		return nil
	}
	return z.db.Zones()
}

// service is the HTTP or the HTTPS service.
type service struct {
	name   string // http or https
	server *api.Server
	addr   string
}

// serviceFailure is the error of a service that stopped by itself.
type serviceFailure struct {
	service string
	err     error
}

// startHTTP opens the HTTP service, unless http.listen is empty.
func (s *server) startHTTP(ctx context.Context) error {
	var syncProv api.SyncProvider
	if s.sync != nil {
		syncProv = &syncProvider{engine: s.sync}
	}
	s.api = api.New(api.Options{
		Store: s.db, Signer: s.signer, Auth: s.auth, Sync: syncProv, Logger: s.logger, Server: s.cfg.Server.Name, Started: s.start,
		Peers: len(s.cfg.Sync.Peers), SessionMax: s.cfg.Auth.SessionMax, TrustedProxies: s.cfg.HTTP.TrustedProxies, Waiting: s.health.Waiting,
	})
	s.failures = make(chan serviceFailure, 2) // one for each service, so that nobody waits
	if s.cfg.HTTP.Listen == "" {
		return nil
	}
	return s.serveAPI(ctx, "http", s.cfg.HTTP.Listen, nil)
}

// startHTTPS opens the HTTPS service, when there is a certificate, and then shows the metrics of both services.
func (s *server) startHTTPS(ctx context.Context) error {
	if err := s.openHTTPS(ctx); err != nil {
		return err
	}
	s.registry.Register(metrics.APICollector(s.apiStats))
	return nil
}

func (s *server) openHTTPS(ctx context.Context) error {
	if s.cfg.HTTPS.Listen == "" {
		return nil
	}
	if s.cfg.HTTPS.CertFile == "" {
		if s.cfg.HTTPS.ACME.Enabled {
			s.logger.Warn("https.acme is not in this version yet: the HTTPS service is off; use https.cert_file and https.key_file")
		}
		return nil
	}
	certificate, err := cert.Load(s.cfg.HTTPS.CertFile, s.cfg.HTTPS.KeyFile)
	if err != nil {
		return fmt.Errorf("https.cert_file and https.key_file: %w", err)
	}
	s.certificate, s.certCheck = certificate, make(chan struct{}, 1)
	s.warnExpired()
	err = s.serveAPI(ctx, "https", s.cfg.HTTPS.Listen, &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: certificate.GetCertificate})
	if err != nil {
		return err
	}
	stop := make(chan struct{})
	go s.watchCertificate(stop)
	s.listeners = append(s.listeners, listener{"certificate", func(context.Context) error { close(stop); return nil }})
	return nil
}

func (s *server) serveAPI(ctx context.Context, name, address string, t *tls.Config) error {
	ln, err := s.sys.listen(ctx, "tcp", address)
	if err != nil {
		return err
	}
	if s.site == nil { // the interface takes memory, which a server without these services does not need
		s.site = api.Site(s.api, web.Handler())
	}
	srv := api.Serve(ctx, ln, api.ServerOptions{
		Handler: s.site, TLS: t, Trusted: s.api.IsProxy, ErrorLog: stdlog.New(httpErrorLog{s.logger, strings.ToUpper(name) + " service"}, "", 0),
		Failed: func(err error) { s.failures <- serviceFailure{strings.ToUpper(name) + " service", err} },
	})
	s.services = append(s.services, service{name, srv, ln.Addr().String()})
	s.listeners = append(s.listeners, listener{strings.ToUpper(name) + " service", srv.Shutdown})
	return nil
}

// address returns the address of a service, or "" when it is off.
func (s *server) address(name string) string {
	for _, v := range s.services {
		if v.name == name {
			return v.addr
		}
	}
	return ""
}

func (s *server) apiStats() metrics.APIStats {
	out := metrics.APIStats{Answers: s.api.Answers()}
	for _, v := range s.services {
		open, refused, evicted := v.server.Connections()
		out.Listeners = append(out.Listeners, metrics.APIListener{Service: v.name, Connections: open, Refused: refused, Evicted: evicted})
	}
	if s.certificate != nil {
		out.CertificateExpires = s.certificate.Expires()
	}
	return out
}

// watchCertificate reads the files of the certificate again from time to time, and after a SIGHUP, until stop is closed.
func (s *server) watchCertificate(stop <-chan struct{}) {
	tick := time.NewTicker(certificateInterval)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			return
		case <-s.certCheck:
		case <-tick.C:
		}
		changed, err := s.certificate.Check()
		if err != nil {
			s.logger.Error("the certificate of HTTPS could not be read again; the one in use goes on", ulog.String("error", s.reason(err)))
		}
		if changed {
			s.logger.Info("the certificate of HTTPS changed", ulog.Time("expires", s.certificate.Expires()))
			s.warnExpired()
		}
	}
}

func (s *server) warnExpired() {
	if end := s.certificate.Expires(); s.sys.now().After(end) {
		s.logger.Warn("the certificate of HTTPS has expired", ulog.Time("expires", end))
	}
}

// reloadAPI applies what SIGHUP may change in the API. It returns the keys that need a restart: the HTTPS service does not
// begin, nor end, while the server runs.
func (s *server) reloadAPI(cfg *config.Config) (restart []string) {
	if s.api != nil {
		s.api.SetTrustedProxies(cfg.HTTP.TrustedProxies)
	}
	if (s.cfg.HTTPS.CertFile == "") != (cfg.HTTPS.CertFile == "") {
		return []string{"https.cert_file", "https.key_file"}
	}
	if s.certificate != nil {
		s.certificate.SetFiles(cfg.HTTPS.CertFile, cfg.HTTPS.KeyFile)
		select {
		case s.certCheck <- struct{}{}:
		default: // one is already on its way
		}
	}
	return nil
}
