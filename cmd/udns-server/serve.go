package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	stdlog "log"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/patrickbrandao/udns-server/internal/config"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/metrics"
)

// Shutdown limits (specs/016: the process ends within 10 seconds of SIGTERM or SIGINT).
const (
	// httpShutdownTimeout bounds the wait for open requests to the metrics endpoint.
	httpShutdownTimeout = 2 * time.Second
	// shutdownLimit bounds the whole shutdown. It covers httpShutdownTimeout,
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
	// slow standard error; SIGTERM or SIGINT ends the wait at once.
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

// reloadableKeys are the keys that SIGHUP applies without a restart (specs/016).
// Today only log.level has an effect; certificates and trusted proxies take effect when
// the HTTPS service and the API exist, and are listed so that changing them is not
// reported as needing a restart.
var reloadableKeys = []string{"log.level", "https.cert_file", "https.key_file", "http.trusted_proxies"}

func runServe(sys *system, args []string) int {
	// A reader of the logs that goes away, such as a pipe whose reader ends, must not end
	// the server: with SIGPIPE ignored, the write fails, the destination counts the
	// records lost, and the server goes on (D-0053). Without this, Go ends the process on a
	// broken standard output or standard error, even before a start error is reported.
	sys.ignore(syscall.SIGPIPE)
	// Subscribe first, before anything can fail: SIGHUP never ends serve, not even while
	// it waits for the message of a failed start, where it changes nothing (specs/016).
	// SIGTERM or SIGINT that arrives during the start is handled once the server is up,
	// or ends the wait for that message.
	sigs := make(chan os.Signal, signalBuffer)
	sys.notify(sigs, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer sys.stopNotify(sigs)

	fs := newFlagSet("serve", "[--config <file>]",
		"Start the server in the foreground. It stops on SIGTERM or SIGINT, within 10 seconds,\n"+
			"and reloads the log level on SIGHUP.")
	fs.bounded = true
	fs.sigs = sigs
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
		sys.startErrorf(sigs, "%s serve: %v\n", programName, err)
		return exitFailure
	}
	s := &server{sys: sys, opts: opts, cfg: cfg, start: start, sigs: sigs}
	return s.run(context.Background())
}

// signalBuffer is the capacity of the channel of signals of serve. Signals that arrive
// while it is full are lost, so it leaves room for a few that arrive during the start.
const signalBuffer = 8

// server is one run of the serve command.
type server struct {
	sys    *system
	opts   config.Options
	cfg    *config.Config // configuration read at start
	start  time.Time
	logger *ulog.Logger
	health metrics.Health
	// sigs receives SIGTERM, SIGINT and SIGHUP, subscribed by runServe.
	sigs <-chan os.Signal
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

// run starts the server, waits for a signal and shuts it down.
func (s *server) run(ctx context.Context) int {
	sys := s.sys
	logger, err := ulog.New(logOptions(s.cfg, sys.stdout))
	if err != nil {
		sys.startErrorf(nil, "%s serve: cannot start the logs: %v\n", programName, err)
		return exitFailure
	}
	s.logger = logger
	for _, w := range s.cfg.Warnings() {
		s.logger.Warn("configuration warning", ulog.String("warning", w))
	}

	srv, addr, serveErr, err := s.startMetrics(ctx)
	if err != nil {
		s.logger.Error("cannot start the metrics endpoint", ulog.String("error", err.Error()))
		// The logs are written while the message waits for the standard error, not after
		// it, so that a failed start with both outputs stuck ends after one wait, not two.
		// A signal that ends the wait for the message still leaves the logs their own
		// flush limit, well within the 10 seconds of a shutdown.
		flushed := make(chan struct{})
		go func() {
			defer close(flushed)
			s.flushLogs(ctx)
		}()
		sys.startErrorf(s.sigs, "%s serve: cannot start the metrics endpoint: %v\n", programName, err)
		<-flushed
		return exitFailure
	}

	s.health.SetReady(true)
	v := currentVersion()
	s.logger.Info("started", ulog.String("version", v.Version), ulog.String("commit", v.Commit),
		ulog.String("config", s.cfg.Path), ulog.String("metrics", addr), ulog.Int("pid", os.Getpid()))
	if sys.started != nil {
		sys.started(addr)
	}

	code := exitOK
wait:
	for {
		select {
		case sig := <-s.sigs:
			if sig == syscall.SIGHUP {
				s.reload()
				continue
			}
			s.logger.Info("stopping", ulog.String("signal", signalName(sig)))
			break wait
		case err := <-serveErr:
			s.logger.Error("the metrics endpoint stopped", ulog.String("error", err.Error()))
			sys.warnf(stderrWait, "%s serve: the metrics endpoint stopped: %v\n", programName, err)
			code = exitFailure
			break wait
		}
	}

	stopping := sys.now()
	watchdog := startWatchdog(sys, sys.shutdownLimit)
	defer watchdog.Stop()

	s.health.SetReady(false)
	if srv != nil {
		hctx, cancel := context.WithTimeout(ctx, httpShutdownTimeout)
		if err := srv.Shutdown(hctx); err != nil {
			_ = srv.Close()
		}
		cancel()
	}
	s.logger.Info("stopped", ulog.Duration("shutdown_ms", sys.now().Sub(stopping)),
		ulog.Duration("uptime_ms", sys.now().Sub(s.start)))
	s.flushLogs(ctx)
	return code
}

// startMetrics opens the metrics and health endpoint, unless metrics.listen is empty.
// It returns the server, the address it listens on and a channel that receives the
// error if it stops serving.
func (s *server) startMetrics(ctx context.Context) (*http.Server, string, <-chan error, error) {
	if s.cfg.Metrics.Listen == "" {
		return nil, "", nil, nil
	}
	reg := metrics.NewRegistry()
	v := currentVersion()
	reg.Register(
		metrics.BuildInfo(v.Version, v.Commit),
		metrics.ProcessCollector(s.start),
		&s.health,
		metrics.LogCollector(s.logger.Stats),
	)

	lc := net.ListenConfig{}
	ln, err := lc.Listen(ctx, "tcp", s.cfg.Metrics.Listen)
	if err != nil {
		return nil, "", nil, err
	}
	srv := &http.Server{
		Handler:           metrics.Handler(reg, &s.health),
		ReadHeaderTimeout: metricsReadHeaderTimeout,
		ReadTimeout:       metricsReadTimeout,
		WriteTimeout:      metricsWriteTimeout,
		IdleTimeout:       metricsIdleTimeout,
		MaxHeaderBytes:    metricsMaxHeaderBytes,
		ErrorLog:          stdlog.New(httpErrorLog{s.logger}, "", 0),
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	serveErr := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			serveErr <- err
		}
	}()
	return srv, ln.Addr().String(), serveErr, nil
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
		s.sys.warnf(stderrWait, "%s", msg.String())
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

// reload applies a new reading of the configuration on SIGHUP. Only the log level is
// applied; a change to any other key is reported as needing a restart. An invalid
// configuration is reported and the current one is kept.
func (s *server) reload() {
	cfg, err := config.Load(s.opts)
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
	s.logger.SetLevel(level)
	s.logger.Info("configuration reloaded", ulog.String("log_level", level.String()))
	if keys := restartKeys(s.cfg, cfg); len(keys) > 0 {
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
// reader that comes back, still gets the only report of the failure. SIGTERM or SIGINT
// ends the wait at once; SIGHUP changes nothing. sigs is the subscription of serve to
// signals, or nil outside serve, such as for an invalid build profile: then the wait
// subscribes by itself, SIGHUP included, so that SIGHUP does not end the process.
func (s *system) startErrorf(sigs <-chan os.Signal, format string, a ...any) bool {
	if sigs == nil {
		own := make(chan os.Signal, signalBuffer)
		s.notify(own, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
		defer s.stopNotify(own)
		sigs = own
	}
	return s.writeStderr(s.startWait, sigs, fmt.Sprintf(format, a...))
}

// writeStderr writes msg to the standard error and waits for the write until wait
// passes or sigs, when not nil, receives SIGTERM or SIGINT. It reports whether msg was
// written in time.
func (s *system) writeStderr(wait time.Duration, sigs <-chan os.Signal, msg string) bool {
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.stderrMu.Lock()
		defer s.stderrMu.Unlock()
		_, _ = io.WriteString(s.stderr, msg) // nowhere else to report a failure
	}()
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		select {
		case <-done:
			return true
		case <-timer.C:
			return false
		case sig := <-sigs: // never ready when sigs is nil
			if sig == syscall.SIGTERM || sig == syscall.SIGINT {
				return false
			}
		}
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

// httpErrorLog sends the errors of the HTTP server, such as a malformed request, to
// the service log.
type httpErrorLog struct {
	logger *ulog.Logger
}

func (h httpErrorLog) Write(p []byte) (int, error) {
	h.logger.Warn("metrics endpoint error", ulog.String("error", strings.TrimSpace(string(p))))
	return len(p), nil
}
