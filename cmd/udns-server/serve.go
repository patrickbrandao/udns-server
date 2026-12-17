package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/patrickbrandao/udns-server/internal/api"
	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/backup"
	"github.com/patrickbrandao/udns-server/internal/cert"
	"github.com/patrickbrandao/udns-server/internal/config"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/mcp"
	"github.com/patrickbrandao/udns-server/internal/metrics"
	dnsserver "github.com/patrickbrandao/udns-server/internal/server"
	"github.com/patrickbrandao/udns-server/internal/store"
	usync "github.com/patrickbrandao/udns-server/internal/sync"
)

// Shutdown limits (specs/016: the process ends within 10 seconds of SIGTERM or SIGINT).
const (
	// listenersTimeout bounds the wait for the answers in progress, of all the services that
	// receive requests together.
	listenersTimeout = 2 * time.Second
	// databaseTimeout bounds the wait for the database to close, after them.
	databaseTimeout = time.Second
	// shutdownLimit bounds the whole shutdown. It covers listenersTimeout, databaseTimeout,
	// ulog.FlushTimeout and stderrWait with room to spare, and, with watchdogWait, ends
	// the process before 10 seconds even if a step does not respect its own limit.
	shutdownLimit = 9500 * time.Millisecond
	// stderrWait bounds the wait for a message to the standard error. The standard
	// error may be a pipe that nobody reads, such as 2>&1 | ... or a stalled journal: a
	// message there is best effort and never delays the shutdown (D-0053).
	stderrWait = 500 * time.Millisecond
	// watchdogWait bounds the wait for the message of the watchdog, after shutdownLimit.
	watchdogWait = 250 * time.Millisecond
	// startErrorWait bounds the wait for the message of a failed start, such as an
	// invalid configuration or an incorrect option. No shutdown limit runs yet, and that
	// message is the only report of the failure, so it waits longer than stderrWait for a
	// slow standard error. SIGTERM or SIGINT, even when it arrived earlier in the start,
	// cuts the wait for a standard error that is stuck to stderrWait more; the message is
	// always tried (task 043).
	startErrorWait = 5 * time.Second
)

// Timeouts of the metrics endpoint, which only serves short local requests.
const (
	metricsReadHeaderTimeout = 5 * time.Second
	metricsReadTimeout       = 10 * time.Second
	metricsWriteTimeout      = 10 * time.Second
	metricsIdleTimeout       = 60 * time.Second
	metricsMaxHeaderBytes    = 16 << 10
)

// writesCheckInterval is how often the server looks whether the database still takes changes.
const writesCheckInterval = time.Second

// reloadableKeys are the keys that SIGHUP applies without a restart (specs/008, specs/016).
// reloadAPI and reloadSync apply the ones that are not of the log, and say when a change needs a
// restart after all.
var reloadableKeys = []string{
	"log.level",
	"https.cert_file",
	"https.key_file",
	"http.trusted_proxies",
	"sync.group_secret",
	"sync.group_secret_previous",
}

func runServe(sys *system, args []string) int {
	// A reader of the logs that goes away, such as a pipe whose reader ends, must not end
	// the server: with SIGPIPE ignored, the write fails, the destination counts the
	// records lost, and the server goes on (D-0053). Without this, Go ends the process on a
	// broken standard output or standard error, even before a start error is reported.
	sys.ignore(syscall.SIGPIPE)
	// Subscribe first, before anything can fail: from here on, SIGHUP never ends serve,
	// not even while it waits for the message of a failed start, where it changes
	// nothing (specs/016). SIGTERM or SIGINT ends every wait of the start, and the
	// process ends within the limit of a shutdown (task 035).
	sigs := sys.subscribe()
	defer sigs.release()

	fs := newFlagSet("serve", "[--config <file>]",
		"Start the server in the foreground: open the database, and answer DNS queries and the HTTP API.\n"+
			"It stops on SIGTERM or SIGINT, within 10 seconds. SIGHUP reloads the log level, the trusted\n"+
			"proxies, the certificate and the group secrets.")
	fs.bounded = true
	fs.stop = sigs.ctx.Done()
	path := fs.configFlag()
	if code, done := fs.parse(sys, args); done {
		return code
	}
	if code, done := fs.checkConfig(sys, *path); done {
		return code
	}

	start := sys.now()
	cfg, opts, err := sys.loadConfig(*path)
	if err != nil {
		sys.startErrorf(sigs.ctx.Done(), "%s serve: %v\n", programName, err)
		return exitFailure
	}
	s := &server{sys: sys, opts: opts, cfg: cfg, start: start, sigs: sigs}
	return s.run(sigs.ctx)
}

// server is one run of the serve command.
type server struct {
	sys    *system
	opts   config.Options
	cfg    *config.Config // configuration read at start
	start  time.Time
	logger *ulog.Logger
	health metrics.Health
	// sigs is the subscription to signals of runServe.
	sigs *signals

	// What startParts started.
	registry       metrics.Registry
	listeners      []listener
	metrics        *http.Server // nil when metrics.listen is empty
	metricsAddr    string
	metricsErr     <-chan error // receives the error when the metrics endpoint stops by itself
	signatures     int64        // memory for them (signatureMemory)
	db             database
	signer         *dnsserver.Signer
	empty          bool // the database had nothing at the start
	dnsAddrs       []string
	responder      *dnsserver.Responder
	auth           *auth.Manager
	api            *api.API
	mcp            *mcp.Server
	site           http.Handler // the API, MCP and the web interface; nil until a service needs it
	services       []service    // the ones in use; not changed once APICollector is registered
	failures       chan serviceFailure
	certificate    *cert.File    // nil without file-backed HTTPS
	acme           *cert.ACME    // nil without ACME HTTPS
	certProvider   cert.Provider // certificate or acme; nil without HTTPS
	certCheck      chan struct{} // asks watchCertificate to look now
	sync           *usync.Engine // nil in standalone mode without sync.group_secret
	syncListener   net.Listener  // bound by initSync, handed to sync.Start in startSync
	syncAddr       string
	syncSecret     config.Secret
	syncSecretPrev config.Secret
	firstCopyOnce  sync.Once
	retention      *store.RetentionScheduler
	backup         *backup.Scheduler
	edits          metrics.EditCounters
	loggingMu      sync.Mutex
	queryLogUntil  *time.Time
	debugUntil     *time.Time
}

// logLevel converts the configured log level to the level of the logger.
func logLevel(l config.LogLevel) ulog.Level {
	switch l {
	case config.LevelDebug:
		return ulog.LevelDebug
	case config.LevelWarn:
		return ulog.LevelWarn
	case config.LevelError:
		return ulog.LevelError
	default:
		return ulog.LevelInfo
	}
}

// logDestinations converts configured destinations, which use the same names as the
// logger; ulog.New refuses an unknown one.
func logDestinations(list []config.LogDestination) []ulog.Destination {
	var out []ulog.Destination
	for _, d := range list {
		out = append(out, ulog.Destination(d))
	}
	return out
}

// logOptions converts the log configuration to the options of the logger.
func logOptions(cfg *config.Config, stdout io.Writer) ulog.Options {
	opts := ulog.Options{
		Server:  cfg.Server.Name,
		Level:   logLevel(cfg.Log.Level),
		Service: logDestinations(cfg.Log.Service),
		Query:   logDestinations(cfg.Log.Query),
		Debug:   logDestinations(cfg.Log.Debug),
		File: ulog.FileOptions{
			Dir:     cfg.Log.File.Dir,
			MaxSize: cfg.Log.File.MaxSize,
			MaxAge:  cfg.Log.File.MaxAge,
		},
		Stdout: stdout,
	}
	if cfg.Log.Syslog.Address != "" {
		opts.Remote.Address = cfg.Log.Syslog.Network + "://" + cfg.Log.Syslog.Address
	}
	return opts
}

// run starts the server, waits for a signal and shuts it down. ctx ends with SIGTERM
// or SIGINT during the start: it ends every wait of the start, and then the server
// shuts down at once, with exitOK, as when it was up.
func (s *server) run(ctx context.Context) int {
	sys := s.sys
	// The shutdown has limits of its own, and must not end as soon as it starts.
	base := context.WithoutCancel(ctx)
	logger, err := sys.newLogger(logOptions(s.cfg, sys.stdout))
	if err != nil {
		sys.startErrorf(ctx.Done(), "%s serve: cannot start the logs: %v\n", programName, err)
		return exitFailure
	}
	s.logger = logger
	for _, w := range s.cfg.Warnings() {
		s.logger.Warn("configuration warning", ulog.String("warning", w))
	}
	memory := sys.limitMemory()
	s.signatures = sys.signatureMemory(memory)

	defer s.guardStart(ctx)()
	if failed, err := s.startParts(ctx); failed != nil {
		// A real failure, such as an address in use, is one even when a shutdown was
		// requested meanwhile: the exit code, the message and the record say so (D-0053).
		reason := failed.key + ": " + s.reason(err)
		s.logger.Error(failed.failure, ulog.String("error", reason))
		// What had started stops, and the logs are written, while the message waits for the
		// standard error, not after it, so that a failed start with both outputs stuck ends
		// after one wait, not two. A signal that ends the wait for the message still leaves
		// them their own limits, within the 10 seconds of a shutdown.
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			s.stop(base)
			s.flushLogs(base)
		}()
		sys.startErrorf(ctx.Done(), "%s serve: %s: %s\n", programName, failed.failure, reason)
		<-stopped
		return exitFailure
	}

	// A shutdown requested during the start, such as while the host name of
	// metrics.listen was being resolved, skips the wait.
	sig := s.sigs.endStart()
	if sig == nil {
		s.health.SetReady(true)
		v := currentVersion()
		s.logger.Info("started", ulog.String("version", v.Version), ulog.String("commit", v.Commit),
			ulog.String("config", s.cfg.Path), ulog.String("defaults", s.opts.Profile.String()),
			ulog.String("dns", strings.Join(s.dnsAddrs, ",")), ulog.String("http", s.address("http")),
			ulog.String("https", s.address("https")), ulog.String("sync", s.syncAddr),
			ulog.String("metrics", s.metricsAddr), ulog.Int64("memory_limit_bytes", memory),
			ulog.Int("pid", os.Getpid()))
		if sys.started != nil {
			sys.started(s.metricsAddr)
		}
		sig = s.wait()
	}
	s.logger.Info("stopping", ulog.String("signal", signalName(sig)))

	stopping := sys.now()
	watchdog := startWatchdog(sys, sys.shutdownLimit)
	defer watchdog.Stop()

	s.stop(base)
	s.logger.Info("stopped", ulog.Duration("shutdown_ms", sys.now().Sub(stopping)),
		ulog.Duration("uptime_ms", sys.now().Sub(s.start)))
	s.flushLogs(base)
	return exitOK
}

// guardStart starts the watchdog when a shutdown is requested during the start, so that a part
// that takes no notice of it, such as a database on a disk that does not answer, does not
// hold the process. The function that it returns ends the guard.
func (s *server) guardStart(ctx context.Context) func() {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			defer startWatchdog(s.sys, s.sys.shutdownLimit).Stop()
			<-done
		case <-done:
		}
	}()
	return func() { close(done) }
}

// interrupted reports whether err only says that the start was interrupted by the
// shutdown request that ended ctx, such as a lookup of the host name of metrics.listen
// cut short by SIGTERM, and is no failure of its own.
func interrupted(ctx context.Context, err error) bool {
	return ctx.Err() != nil && errors.Is(err, context.Canceled)
}

// wait serves until SIGTERM or SIGINT, which it returns. It applies SIGHUP meanwhile, and
// looks whether the database still takes changes. A shutdown request comes first: one that
// is waiting when a SIGHUP is taken stops the server without a reload, and one that arrives
// during the reading of the configuration drops that reading, unapplied and unreported, and
// stops the server (task 047).
//
// A metrics endpoint that stops by itself is reported, and the DNS service goes on: the
// failure of a service never ends the answers (specs/001, RF-02).
func (s *server) wait() os.Signal {
	writes := time.NewTicker(writesCheckInterval)
	defer writes.Stop()
	for {
		if sig, ok := s.stopRequested(); ok {
			return sig
		}
		select {
		case sig := <-s.sigs.stop:
			return sig
		case <-writes.C:
			s.checkWrites()
			s.checkSwitchExpiry()
		case <-s.sigs.reload:
			// The system may hand SIGHUP over before a SIGTERM or SIGINT sent just before
			// it, such as by the order of their numbers: the request is looked for again
			// before the reading and before its result is applied.
			if s.sys.hupTaken != nil {
				s.sys.hupTaken()
			}
			if sig, ok := s.stopRequested(); ok {
				return sig
			}
			cfg, err := s.sys.load(s.opts)
			if sig, ok := s.stopRequested(); ok {
				return sig
			}
			s.reload(cfg, err)
		case f := <-s.failures:
			s.logger.Error("a service stopped; restart the server to have it back", ulog.String("service", f.service),
				ulog.String("error", s.reason(f.err)))
		case err := <-s.metricsErr:
			s.logger.Error("the metrics endpoint stopped; restart the server to have it back",
				ulog.String("error", s.reason(err)))
		}
	}
}

// flushLogs writes the records still queued, for up to ulog.FlushTimeout. Then it
// reports on the standard error, for up to stderrWait more, the records lost since the
// start, if any: by entry queue, the ones that never got in, and by destination, the
// ones dropped and the ones failed. Nothing is reported when no record was lost.
func (s *server) flushLogs(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, ulog.FlushTimeout)
	defer cancel()
	var msg strings.Builder
	if err := s.logger.Shutdown(ctx); err != nil {
		printf(&msg, "%s serve: the logs were not fully written within %s (%v)\n", programName, ulog.FlushTimeout, err)
	}
	// After Shutdown the counts are final.
	for _, line := range lostRecords(s.logger.Stats()) {
		printf(&msg, "%s serve: log records lost: %s\n", programName, line)
	}
	if msg.Len() > 0 {
		s.sys.warnf(s.sys.stderrWait, "%s", msg.String())
	}
}

// lostRecords describes the records lost in st, one line per entry queue and per
// destination that lost any, without adding up counts of different kinds: a record
// that did not get into a queue reached no destination, and a record handed to several
// destinations is counted by each one. Queues and destinations keep the names of the
// metrics (docs/metrics.md) and of the configuration.
func lostRecords(st ulog.Stats) []string {
	var lines []string
	for _, q := range []struct {
		name  string
		stats ulog.QueueStats
	}{{"general", st.General}, {"security", st.Security}} {
		if q.stats.Dropped > 0 {
			lines = append(lines, fmt.Sprintf("queue %s: %d not queued", q.name, q.stats.Dropped))
		}
	}
	for _, d := range st.Destinations {
		if d.Dropped > 0 || d.Failed > 0 {
			lines = append(lines, fmt.Sprintf("destination %s: %d dropped, %d failed", d.Destination, d.Dropped, d.Failed))
		}
	}
	return lines
}

// stopRequested takes the shutdown request that waits, if any, without waiting.
func (s *server) stopRequested() (os.Signal, bool) {
	select {
	case sig := <-s.sigs.stop:
		return sig, true
	default:
		return nil, false
	}
}

// reload applies cfg, a new reading of the configuration on SIGHUP, or reports err,
// the reason it could not be read. Only the keys of reloadableKeys are applied; a change to
// any other key is reported as needing a restart. An invalid configuration is reported and
// the current one is kept.
func (s *server) reload(cfg *config.Config, err error) {
	if err != nil {
		s.logger.Error("configuration not reloaded; keeping the current one", ulog.String("error", err.Error()))
		return
	}
	level := logLevel(cfg.Log.Level)
	known := s.cfg.Warnings()
	for _, w := range cfg.Warnings() {
		if !slices.Contains(known, w) {
			s.logger.Warn("configuration warning", ulog.String("warning", w))
		}
	}
	// The record of a reload applied is an info record, as any normal event, and leaves
	// when the old level or the new one lets info through (D-0053): it is queued before
	// the new level applies when the old one admits it, or else after, when the new one
	// does. With both above info, the reload applied leaves no record; log.level is the
	// filter of the operator. The logger filters a record when it is queued, never later.
	reloaded := func() { s.logger.Info("configuration reloaded", ulog.String("log_level", level.String())) }
	before := s.logger.Level() <= ulog.LevelInfo
	if before {
		reloaded()
	}
	s.logger.SetLevel(level)
	if !before {
		reloaded()
	}
	keys := append(restartKeys(s.cfg, cfg), s.reloadAPI(cfg)...)
	keys = append(keys, s.reloadSync(cfg)...)
	if len(keys) > 0 {
		s.logger.Warn("configuration changes need a restart to take effect", ulog.String("settings", strings.Join(keys, ",")))
	}
}

// secretKeys returns the value of each secret key, which Entries never shows. A secret
// is compared with Secret.Equal, so that a change of value alone is found without
// revealing either value.
var secretKeys = map[string]func(*config.Config) config.Secret{
	"sync.group_secret":          func(c *config.Config) config.Secret { return c.Sync.GroupSecret },
	"sync.group_secret_previous": func(c *config.Config) config.Secret { return c.Sync.GroupSecretPrevious },
	"admin.password":             func(c *config.Config) config.Secret { return c.Admin.Password },
	"backup.key":                 func(c *config.Config) config.Secret { return c.Backup.Key },
	"backup.s3.access_key":       func(c *config.Config) config.Secret { return c.Backup.S3.AccessKey },
	"backup.s3.secret_key":       func(c *config.Config) config.Secret { return c.Backup.S3.SecretKey },
}

// restartKeys lists the keys whose value or kind of source differs between the running
// configuration and a new reading, except the ones SIGHUP applies. A secret is listed
// by its name when its value changed; the value itself is never revealed. The position
// of a key in the file is no change: a comment added on top moves every line below.
func restartKeys(running, next *config.Config) []string {
	old := map[string]config.Entry{}
	for _, e := range running.Entries() {
		old[e.Key] = e
	}
	var keys []string
	for _, e := range next.Entries() {
		if slices.Contains(reloadableKeys, e.Key) {
			continue
		}
		o := old[e.Key]
		changed := o.Value != e.Value || sourceKind(o.Source) != sourceKind(e.Source)
		if secret, ok := secretKeys[e.Key]; ok && !changed {
			changed = !secret(running).Equal(secret(next))
		}
		if changed {
			keys = append(keys, e.Key)
		}
	}
	return keys
}

// sourceKind returns the source of a configuration entry without its position:
// "default", "env <variable>" or "file <file>", from "file <file:line:column>".
func sourceKind(source string) string {
	rest, ok := strings.CutPrefix(source, "file ")
	if !ok {
		return source
	}
	for range 2 { // column, then line
		i := strings.LastIndexByte(rest, ':')
		if i < 0 {
			return source
		}
		if _, err := strconv.Atoi(rest[i+1:]); err != nil {
			return source
		}
		rest = rest[:i]
	}
	return "file " + rest
}

// startWatchdog ends the process with exitFailure if the shutdown takes longer than
// limit. Each step of the shutdown has its own, shorter limit; this is the last guard.
// Its message waits at most watchdogWait: the process ends even if the standard error
// is stuck.
func startWatchdog(sys *system, limit time.Duration) *time.Timer {
	return time.AfterFunc(limit, func() {
		sys.warnf(watchdogWait, "%s serve: shutdown took longer than %s; exiting now\n", programName, limit)
		sys.exit(exitFailure)
	})
}

// warnf writes a message to the standard error, waiting at most wait for the write,
// and reports whether it was written in time. A write still blocked goes on in its
// goroutine and ends with the process; later messages wait behind it, each for its own
// limit.
func (s *system) warnf(wait time.Duration, format string, a ...any) bool {
	return s.writeStderr(wait, nil, fmt.Sprintf(format, a...))
}

// startErrorf reports why serve did not start, as warnf does, but waits up to
// s.startWait: a slow standard error, such as a journal that catches up or a pipe
// reader that comes back, still gets the only report of the failure. stop, closed by
// SIGTERM or SIGINT, cuts the wait to s.stderrWait more, even when it was closed
// before (writeTo); SIGHUP changes nothing. stop comes from the subscription of serve, or is nil outside serve,
// such as for a broken marker of the image: then the wait subscribes by itself, SIGHUP
// included, so that SIGHUP does not end the process.
func (s *system) startErrorf(stop <-chan struct{}, format string, a ...any) bool {
	if stop == nil {
		own := s.subscribe()
		defer own.release()
		stop = own.ctx.Done()
	}
	return s.writeStderr(s.startWait, stop, fmt.Sprintf(format, a...))
}

// writeStderr writes msg to the standard error and waits for the write until wait
// passes or stop, when not nil, is closed. It reports whether msg was written in time.
func (s *system) writeStderr(wait time.Duration, stop <-chan struct{}, msg string) bool {
	return s.writeTo(&s.stderrMu, s.stderr, wait, stop, msg)
}

// writeTo writes msg to w, holding mu, and waits for the write until wait passes, if
// wait is above zero, or stop, when not nil, is closed. It reports whether msg was
// written in time. The write is always tried, even when stop was closed before: stop
// only cuts short the wait for an output that is stuck, which gets s.stderrWait more,
// within wait, to take msg (task 043). A write still blocked goes on in its goroutine
// and ends with the process.
func (s *system) writeTo(mu *sync.Mutex, w io.Writer, wait time.Duration, stop <-chan struct{}, msg string) bool {
	done := make(chan struct{})
	go func() {
		defer close(done)
		mu.Lock()
		defer mu.Unlock()
		_, _ = io.WriteString(w, msg) // nowhere else to report a failure
	}()
	var limit <-chan time.Time
	if wait > 0 {
		timer := s.newTimer(wait)
		defer timer.Stop()
		limit = timer.C
	}
	select {
	case <-done:
		return true
	case <-limit:
		return written(done)
	case <-stop: // never ready when stop is nil
	}
	grace := s.newTimer(s.stderrWait)
	defer grace.Stop()
	select {
	case <-done:
		return true
	case <-limit:
	case <-grace.C:
	}
	return written(done)
}

// written reports whether the write that closes done has ended: one that ended at the
// same moment as a wait still counts.
func written(done <-chan struct{}) bool {
	select {
	case <-done:
		return true
	default:
		return false
	}
}

// signalName returns the conventional name of a shutdown signal.
func signalName(sig os.Signal) string {
	switch sig {
	case syscall.SIGTERM:
		return "SIGTERM"
	case syscall.SIGINT:
		return "SIGINT"
	case syscall.SIGHUP:
		return "SIGHUP"
	}
	return sig.String()
}

// httpErrorLog sends the errors of an HTTP server, such as a malformed request, to
// the service log.
type httpErrorLog struct {
	logger  *ulog.Logger
	service string
}

func (h httpErrorLog) Write(p []byte) (int, error) {
	level, text := ulog.LevelWarn, strings.TrimSpace(string(p))
	if strings.Contains(text, "TLS handshake error") {
		level = ulog.LevelDebug // anybody who tries the port makes one
	}
	h.logger.Log(ulog.TypeService, level, h.service+" error", ulog.String("error", text))
	return len(p), nil
}
