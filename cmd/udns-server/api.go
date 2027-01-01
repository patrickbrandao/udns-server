package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	stdlog "log"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/patrickbrandao/udns-server/internal/api"
	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/auth/rules"
	"github.com/patrickbrandao/udns-server/internal/backup"
	"github.com/patrickbrandao/udns-server/internal/cert"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/mcp"
	"github.com/patrickbrandao/udns-server/internal/metrics"
	dnsserver "github.com/patrickbrandao/udns-server/internal/server"
	"github.com/patrickbrandao/udns-server/internal/store"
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
	s.auth.SetKeyPolicy(auth.KeyPolicyFromConfig(s.cfg.Keys, s.cfg.MCP))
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
			if err := s.db.MarkFirstCopyDone(ctx); err != nil && s.logger != nil {
				s.logger.Warn("could not persist first copy completion", ulog.Err(err))
			}
			cancel()
		}
		if k := s.tsigKeys.Load(); k != nil {
			ctx, cancel := context.WithTimeout(context.Background(), databaseTimeout)
			if err := k.Refresh(ctx); err != nil && s.logger != nil {
				s.logger.Warn("could not refresh TSIG keys after first copy", ulog.Err(err))
			}
			cancel()
		}
		s.health.SetWaiting(false)
		if s.logger != nil {
			s.logger.Info("the first copy of the data of the group is complete")
		}
		s.notifyReady()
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

func (z answeredZones) ServedSnapshot() store.ServedSnapshot {
	if z.health.Waiting() {
		return store.ServedSnapshot{}
	}
	return z.db.ServedSnapshot()
}

var _ dnsserver.ViewSource = answeredZones{}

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

// initCertificate prepares the unified server TLS certificate manager (managed <data_dir>/tls/,
// ACME, and PEM files) before DoT, DoQ, HTTP and HTTPS listeners start so all TLS listeners share
// zero-drop hot-reload, HTTP-01/TLS-ALPN-01 challenges work seamlessly, and GET /keys/tls +
// GET /status report live certificate metadata (specs/003, specs/018, specs/020).
func (s *server) initCertificate(context.Context) error {
	tlsListeners := s.cfg.HTTPS.Listen != "" || s.cfg.DoT.Listen != "" || s.cfg.DoQ.Listen != ""
	if tlsListeners {
		if s.cfg.HTTPS.CertFile != "" {
			certificate, err := cert.Load(s.cfg.HTTPS.CertFile, s.cfg.HTTPS.KeyFile)
			if err != nil {
				return fmt.Errorf("https.cert_file and https.key_file: %w", err)
			}
			s.certificate = certificate
			s.certCheck = make(chan struct{}, 1)
		} else if s.cfg.HTTPS.ACME.Enabled {
			mgr, err := cert.NewACME(cert.ACMEConfig{
				Domain:          s.cfg.Server.Name,
				Email:           s.cfg.HTTPS.ACME.Email,
				Directory:       s.cfg.HTTPS.ACME.Directory,
				AcceptTerms:     s.cfg.HTTPS.ACME.AcceptTerms,
				DataDir:         s.cfg.DataDir,
				HTTPPortActive:  s.cfg.HTTP.Listen != "",
				HTTPSPortActive: s.cfg.HTTPS.Listen != "",
				Challenge:       s.sys.acmeChallenge,
				HTTPClient:      s.sys.acmeHTTPClient,
				Logger:          s.logger,
				Now:             s.sys.now,
				CheckInterval:   s.sys.acmeCheckInterval,
				PollInterval:    s.sys.acmePollInterval,
			})
			if err != nil {
				return fmt.Errorf("https.acme: %w", err)
			}
			s.acme = mgr
		}
	}

	mgrCfg := cert.ManagerConfig{
		File:   s.certificate,
		ACME:   s.acme,
		Logger: s.logger,
		Now:    s.sys.now,
	}
	if st := unwrapStore(s.db); st != nil && s.cfg.DataDir != "" {
		mgrCfg.DataDir = s.cfg.DataDir
		mgrCfg.Sealer = st
	}
	cm, err := cert.NewManager(mgrCfg)
	if err != nil {
		return fmt.Errorf("tls manager: %w", err)
	}
	s.certManager = cm
	if tlsListeners && (s.certificate != nil || s.acme != nil || cm.Status().Source != cert.SourceNone) {
		s.certProvider = cm
	}
	return nil
}

// dotTLSConfig builds the TLS configuration for DNS over TLS/QUIC (RFC 7858, RFC 9250) and
// XoT/XoQ sharing the server's dynamic certificate provider so live rotations across managed,
// ACME, and PEM-file certificates apply to new connections without dropping established sessions.
func (s *server) dotTLSConfig() *tls.Config {
	if s.certProvider == nil {
		return nil
	}
	provider := s.certProvider
	// Pass nil ClientHelloInfo so TLS-ALPN-01 challenge certificates are never served on DoT/DoQ/XoT/XoQ.
	getCert := func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return provider.GetCertificate(nil)
	}
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		NextProtos:     []string{"dot"},
		GetCertificate: getCert,
	}
}

// systemKeysProvider supplies non-sensitive local operational key metadata and backup recency
// for GET /keys, GET /keys/system, POST /keys/system/rotate-master-key, and MCP (specs/020 §5).
type systemKeysProvider struct {
	s *server
}

func secretSourceOf(cfg *config.Config, key string, configured bool) string {
	if !configured || cfg == nil {
		return "none"
	}
	for _, e := range cfg.Entries() {
		if e.Key == key {
			if strings.HasPrefix(e.Source, "env") {
				return "env"
			}
			return "config"
		}
	}
	return "config"
}

func (p *systemKeysProvider) BackupKeyInfo() api.SystemBackupKeyInfo {
	cfg := p.s.cfg
	if cfg == nil || !cfg.Backup.Key.IsSet() {
		return api.SystemBackupKeyInfo{Source: "none"}
	}
	raw := []byte(cfg.Backup.Key.Reveal())
	defer clear(raw)
	h := sha256.New()
	_, _ = h.Write([]byte("udns-backup-key-v1:"))
	_, _ = h.Write(raw)
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return api.SystemBackupKeyInfo{
		Configured:  true,
		Source:      secretSourceOf(cfg, "backup.key", true),
		Fingerprint: hex.EncodeToString(sum[:8]),
	}
}

func (p *systemKeysProvider) GroupSecretInfo() api.SystemGroupSecretInfo {
	s := p.s
	s.syncSecMu.RLock()
	configured := s.syncSecret.IsSet() || (s.cfg != nil && s.cfg.Sync.GroupSecret.IsSet())
	hasPrev := s.syncSecretPrev.IsSet() || (s.cfg != nil && s.cfg.Sync.GroupSecretPrevious.IsSet())
	s.syncSecMu.RUnlock()

	var peersCur, peersPrev int
	if s.sync != nil {
		if counter, ok := any(s.sync).(interface{ SecretPeerCounts() (int, int) }); ok {
			peersCur, peersPrev = counter.SecretPeerCounts()
		} else {
			peersCur = s.sync.Status().PeersConnected
		}
	}
	return api.SystemGroupSecretInfo{
		Configured:    configured,
		Source:        secretSourceOf(s.cfg, "sync.group_secret", configured),
		HasPrevious:   hasPrev,
		PeersCurrent:  peersCur,
		PeersPrevious: peersPrev,
		Writable:      false,
	}
}

func (p *systemKeysProvider) RecentBackup(context.Context) api.SystemBackupRecency {
	s := p.s
	var latest time.Time
	if s.backup != nil {
		st := s.backup.Status()
		if st.Local.LastSuccess.After(latest) {
			latest = st.Local.LastSuccess
		}
		if st.S3 != nil && st.S3.LastSuccess.After(latest) {
			latest = st.S3.LastSuccess
		}
	}
	if s.cfg != nil && s.cfg.DataDir != "" {
		if entries, err := backup.ListLocal(s.cfg.DataDir); err == nil {
			for _, e := range entries {
				if e.Timestamp.After(latest) {
					latest = e.Timestamp
				}
			}
		}
	}
	if latest.IsZero() {
		return api.SystemBackupRecency{}
	}
	latest = latest.UTC()
	now := s.sys.now().UTC()
	return api.SystemBackupRecency{
		Recent:       now.Sub(latest) <= 24*time.Hour,
		LastBackupAt: &latest,
	}
}

// siteHandler routes /mcp (and unnormalized or sub-path /mcp* variants so they never leak the
// web interface HTML; mcpHandler itself enforces exact /mcp and returns 404 JSON otherwise),
// /api to the HTTP API, and all other paths to the web interface (specs/012, D-0053).
func siteHandler(apiHandler, mcpHandler, pageHandler http.Handler) http.Handler {
	base := api.Site(apiHandler, pageHandler)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mcpHandler != nil && (ofMCP(r.URL.Path) || ofMCP(path.Clean("/"+r.URL.Path))) {
			mcpHandler.ServeHTTP(w, r)
			return
		}
		base.ServeHTTP(w, r)
	})
}

func ofMCP(p string) bool { return p == "/mcp" || strings.HasPrefix(p, "/mcp/") }

// startHTTP opens the HTTP service on http.listen and/or http.unix_socket.
func (s *server) startHTTP(ctx context.Context) error {
	var syncProv api.SyncProvider
	if s.sync != nil {
		syncProv = &syncProvider{engine: s.sync}
	}
	var certStatus func() api.CertStatus
	if s.certProvider != nil {
		certStatus = s.apiCertStatus
	}
	var doh api.DoHResponder
	if s.cfg.DoH.Enabled {
		doh = s.responder
	}
	var transfers api.TransferController
	if s.transfers != nil {
		transfers = s.transfers
	}
	var tlsMgr api.TLSKeyManager
	if s.certManager != nil {
		tlsMgr = s.certManager
	}
	sysKeys := &systemKeysProvider{s: s}
	onTSIGChange := func(ctx context.Context) { s.onStoreChange(ctx, nil) }
	s.api = api.New(api.Options{
		Store: s.db, Signer: s.signer, Auth: s.auth, Sync: syncProv, Logger: s.logger, Server: s.cfg.Server.Name, Started: s.start,
		Peers: len(s.cfg.Sync.Peers), SessionMax: s.cfg.Auth.SessionMax, TrustedProxies: s.cfg.HTTP.TrustedProxies, Waiting: s.health.Waiting,
		BackupStatus: s.apiBackupStatus, CertStatus: certStatus, GeoIP: s.geoip, DoH: doh, Transfers: transfers,
		TLSManager: tlsMgr, SystemKeys: sysKeys, OnTSIGChange: onTSIGChange, OnSwitchChange: s.onSwitchChange,
		ZoneCerts: s.zoneCertCoord, ZoneCertService: s.zoneCertService, ZoneCertMetrics: s.zoneCertMetrics,
		ZoneCertConfig: func() config.ZoneCertificatesConfig { return s.cfg.ZoneCertificates },
		KeysConfig:     func() config.KeysConfig { return s.cfg.Keys },
		MaxXFRExpand:   s.cfg.Transfer.MaxXFRExpand, MaxXFRExpandSet: true, MaxAllItems: s.cfg.API.MaxAllItems,
		BeforeListAccess: func(ctx context.Context) {
			if s.mcp != nil {
				s.mcp.FlushAccess(ctx)
			}
		},
	})
	s.mcp = mcp.New(mcp.Options{
		Store: s.db, Signer: s.signer, Auth: s.auth, Sync: syncProv,
		TLSManager: tlsMgr, SystemKeys: sysKeys, OnTSIGChange: onTSIGChange, KeyManagement: s.cfg.MCP.KeyManagement,
		ZoneCerts: s.zoneCertCoord, ZoneCertService: s.zoneCertService, ZoneCertMetrics: s.zoneCertMetrics,
		ZoneCertConfig: func() config.ZoneCertificatesConfig { return s.cfg.ZoneCertificates },
		KeysConfig:     func() config.KeysConfig { return s.cfg.Keys },
		Logger:         s.logger, Server: s.cfg.Server.Name, Version: currentVersion().Version, Started: s.start,
		Peers: len(s.cfg.Sync.Peers), TrustedProxies: s.cfg.HTTP.TrustedProxies, Waiting: s.health.Waiting,
		MaxXFRExpand: s.cfg.Transfer.MaxXFRExpand, MaxXFRExpandSet: true, MaxAllItems: s.cfg.API.MaxAllItems,
	})
	s.failures = make(chan serviceFailure, 3) // http, http-unix, https
	if s.cfg.HTTP.Listen != "" {
		if err := s.serveAPI(ctx, "http", s.cfg.HTTP.Listen, nil); err != nil {
			return err
		}
	}
	if s.cfg.HTTP.UnixSocket != "" {
		if err := s.serveAPIUnix(ctx, s.cfg.HTTP.UnixSocket); err != nil {
			return err
		}
	}
	return nil
}

const (
	// unixProbeTimeout bounds the liveness check of an existing http.unix_socket file.
	unixProbeTimeout = 200 * time.Millisecond
	// unixMaxSunPath is a conservative bound for sockaddr_un.sun_path (104 bytes on
	// Darwin/BSD, 108 on Linux, including the trailing NUL byte).
	unixMaxSunPath = 103
)

// serveAPIUnix opens an HTTP/API/DoH listener on a Unix domain socket (D-0056).
// The socket is created inside a private 0700 directory, chmodded to 0600, and
// moved into place with os.Rename so it is never visible with wider permissions,
// never follows symlinks, and never clobbers an active listener.
func (s *server) serveAPIUnix(ctx context.Context, sockPath string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := checkExistingUnixSocket(ctx, sockPath); err != nil {
		return err
	}
	ln, ownedInfo, err := listenUnixAtomic(sockPath)
	if err != nil {
		return err
	}
	if s.site == nil {
		s.site = siteHandler(s.api, s.mcp, web.Handler())
	}
	srv := api.Serve(ctx, &unixLoopbackListener{Listener: ln}, api.ServerOptions{
		Handler:  s.site,
		Trusted:  s.api.IsProxy,
		ErrorLog: stdlog.New(newHTTPErrorLog(s.logger, "HTTP-UNIX service"), "", 0),
		Failed:   func(err error) { s.failures <- serviceFailure{"HTTP-UNIX service", err} },
	})
	s.services = append(s.services, service{"http-unix", srv, sockPath})
	s.listeners = append(s.listeners, listener{"HTTP-UNIX service", func(stopCtx context.Context) error {
		err := srv.Shutdown(stopCtx)
		if cur, lerr := os.Lstat(sockPath); lerr == nil && ownedInfo != nil && os.SameFile(ownedInfo, cur) {
			_ = os.Remove(sockPath)
		}
		if s.api != nil {
			s.api.FlushAccess(stopCtx)
		}
		if s.mcp != nil {
			s.mcp.FlushAccess(stopCtx)
		}
		return err
	}})
	return nil
}

// checkExistingUnixSocket inspects an existing path at sockPath without following
// symlinks. Non-socket paths and sockets served by an active process are refused
// without leaking sockPath; only clearly stale or already-vanished sockets may be
// replaced atomically by listenUnixAtomic.
func checkExistingUnixSocket(ctx context.Context, sockPath string) error {
	info, err := os.Lstat(sockPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode().Type() != fs.ModeSocket {
		return errors.New("http.unix_socket exists and is not a socket")
	}
	pctx, cancel := context.WithTimeout(ctx, unixProbeTimeout)
	defer cancel()
	var d net.Dialer
	probe, derr := d.DialContext(pctx, "unix", sockPath)
	if derr == nil {
		_ = probe.Close()
		return errors.New("http.unix_socket is already in use by another process")
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(derr, syscall.ECONNREFUSED) || errors.Is(derr, fs.ErrNotExist) {
		return nil
	}
	if errors.Is(derr, context.DeadlineExceeded) || errors.Is(derr, syscall.EAGAIN) {
		return errors.New("http.unix_socket is already in use by another process")
	}
	return derr
}

// listenUnixAtomic binds a Unix socket inside a private 0700 directory beside
// sockPath, applies mode 0600, captures its FileInfo before moving it into place,
// and atomically renames it to sockPath.
func listenUnixAtomic(sockPath string) (net.Listener, fs.FileInfo, error) {
	dir := filepath.Dir(sockPath)
	prefix := ".udns-http-*"
	// os.MkdirTemp substitutes up to 10 random decimal digits; fall back to the
	// short prefix used by listenLocal when the longer name would exceed sun_path.
	if len(dir)+len("/.udns-http-")+10+len("/s") > unixMaxSunPath {
		prefix = ".s"
	}
	own, err := os.MkdirTemp(dir, prefix)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = os.RemoveAll(own) }()

	tmpSock := filepath.Join(own, "s")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: tmpSock, Net: "unix"})
	if err != nil {
		return nil, nil, err
	}
	ln.SetUnlinkOnClose(false)
	if err := os.Chmod(tmpSock, 0o600); err != nil {
		_ = ln.Close()
		return nil, nil, err
	}
	ownedInfo, err := os.Lstat(tmpSock)
	if err != nil {
		_ = ln.Close()
		return nil, nil, err
	}
	if err := os.Rename(tmpSock, sockPath); err != nil {
		_ = ln.Close()
		return nil, nil, err
	}
	return ln, ownedInfo, nil
}

// unixLoopbackListener reports accepted Unix domain socket peers as 127.0.0.1 so
// api.Serve and clientOf treat local UDS proxy connections consistently with loopback.
type unixLoopbackListener struct{ net.Listener }

func (l *unixLoopbackListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &unixLoopbackConn{Conn: c}, nil
}

type unixLoopbackConn struct{ net.Conn }

var unixLoopbackAddr = &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}

func (c *unixLoopbackConn) RemoteAddr() net.Addr { return unixLoopbackAddr }

// startHTTPS opens the HTTPS service when configured, starts the background certificate
// watcher or ACME renewal loop whenever a certificate is active (for HTTPS and/or DoT),
// and registers API and certificate metrics.
func (s *server) startHTTPS(ctx context.Context) error {
	if err := s.openHTTPS(ctx); err != nil {
		return err
	}
	s.startCertManager(ctx)
	s.registry.Register(metrics.APICollector(s.apiStats))
	if s.certProvider != nil {
		s.registry.Register(metrics.CertCollector(s.certProvider.Status))
	}
	return nil
}

func (s *server) openHTTPS(ctx context.Context) error {
	if s.cfg.HTTPS.Listen == "" || s.certProvider == nil {
		return nil
	}
	tlsCfg := &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: s.certProvider.GetCertificate,
	}
	if s.certManager != nil {
		tlsCfg.NextProtos = s.certManager.NextProtos()
	} else if s.acme != nil {
		tlsCfg.NextProtos = s.acme.NextProtos()
	}
	return s.serveAPI(ctx, "https", s.cfg.HTTPS.Listen, tlsCfg)
}

func (s *server) startCertManager(ctx context.Context) {
	if s.acme != nil {
		acmeCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		done := make(chan struct{})
		go func() {
			defer close(done)
			s.acme.Run(acmeCtx)
		}()
		s.listeners = append(s.listeners, listener{"ACME certificate manager", func(stopCtx context.Context) error {
			cancel()
			select {
			case <-done:
				return nil
			case <-stopCtx.Done():
				return stopCtx.Err()
			}
		}})
		return
	}
	if s.certificate == nil {
		return
	}
	s.warnExpired()
	stop := make(chan struct{})
	done := make(chan struct{})
	watchCtx := context.WithoutCancel(ctx)
	go func() {
		defer close(done)
		s.watchCertificateCtx(watchCtx, stop)
	}()
	s.listeners = append(s.listeners, listener{"certificate", func(stopCtx context.Context) error {
		close(stop)
		select {
		case <-done:
			return nil
		case <-stopCtx.Done():
			return stopCtx.Err()
		}
	}})
}

func (s *server) apiCertStatus() api.CertStatus {
	if s.certProvider == nil {
		return api.CertStatus{}
	}
	st := s.certProvider.Status()
	return api.CertStatus{
		RenewalFailing: st.RenewalFailing,
		LastError:      st.LastError,
	}
}

func (s *server) serveAPI(ctx context.Context, name, address string, t *tls.Config) error {
	ln, err := s.sys.listen(ctx, "tcp", address)
	if err != nil {
		return err
	}
	if s.site == nil { // the interface takes memory, which a server without these services does not need
		s.site = siteHandler(s.api, s.mcp, web.Handler())
	}
	handler := s.site
	if name == "http" && s.acme != nil {
		handler = s.acme.WrapHTTPHandler(handler)
	}
	var h3Conn net.PacketConn
	useHTTP3 := name == "https" && t != nil && s.cfg.DoH.Enabled && s.cfg.DoH.HTTP3
	if useHTTP3 {
		var lc net.ListenConfig
		pc, perr := lc.ListenPacket(ctx, "udp", ln.Addr().String())
		if perr != nil {
			_ = ln.Close()
			return fmt.Errorf("HTTP/3 UDP %s: %w", ln.Addr().String(), perr)
		}
		h3Conn = pc
	}
	srv := api.Serve(ctx, ln, api.ServerOptions{
		Handler: handler, TLS: t, HTTP3: useHTTP3, HTTP3Conn: h3Conn, Trusted: s.api.IsProxy,
		ErrorLog: stdlog.New(newHTTPErrorLog(s.logger, strings.ToUpper(name)+" service"), "", 0),
		Failed:   func(err error) { s.failures <- serviceFailure{strings.ToUpper(name) + " service", err} },
	})
	s.services = append(s.services, service{name, srv, ln.Addr().String()})
	s.listeners = append(s.listeners, listener{strings.ToUpper(name) + " service", func(stopCtx context.Context) error {
		err := srv.Shutdown(stopCtx)
		if s.api != nil {
			s.api.FlushAccess(stopCtx)
		}
		if s.mcp != nil {
			s.mcp.FlushAccess(stopCtx)
		}
		return err
	}})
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
	if s.certProvider != nil {
		out.CertificateExpires = s.certProvider.Expires()
	}
	return out
}

// watchCertificate reads the files of the certificate again from time to time, and after a SIGHUP, until stop is closed.
func (s *server) watchCertificate(stop <-chan struct{}) {
	s.watchCertificateCtx(context.Background(), stop)
}

func (s *server) watchCertificateCtx(parent context.Context, stop <-chan struct{}) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	go func() {
		defer cancel()
		for {
			select {
			case <-stop:
				return
			case <-s.certCheck:
				s.certificate.TriggerReload()
			}
		}
	}()
	s.certificate.Watch(ctx, certificateInterval, func(changed bool, err error) {
		if err != nil {
			if s.logger != nil {
				s.logger.Error("the certificate of HTTPS could not be read again; the one in use goes on", ulog.String("error", s.reason(err)))
			}
			return
		}
		if changed {
			if s.logger != nil {
				s.logger.Info("the certificate of HTTPS changed", ulog.Time("expires", s.certificate.Expires()))
			}
			s.warnExpired()
		}
	})
}

func (s *server) warnExpired() {
	if s.certificate == nil {
		return
	}
	if end := s.certificate.Expires(); s.sys.now().After(end) && s.logger != nil {
		s.logger.Warn("the certificate of HTTPS has expired", ulog.Time("expires", end))
	}
}

// reloadAPI applies what SIGHUP may change in the API and MCP. It returns the keys that need a
// restart: the HTTPS service does not begin, nor end, while the server runs.
func (s *server) reloadAPI(cfg *config.Config) (restart []string) {
	if s.api != nil {
		s.api.SetTrustedProxies(cfg.HTTP.TrustedProxies)
	}
	if s.mcp != nil {
		s.mcp.SetTrustedProxies(cfg.HTTP.TrustedProxies)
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
