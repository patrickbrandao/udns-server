// Command udns-server is an authoritative-only DNS server.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/patrickbrandao/udns-server/internal/cert"
	"github.com/patrickbrandao/udns-server/internal/config"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	dnsserver "github.com/patrickbrandao/udns-server/internal/server"
)

// Exit codes shared by every command (specs/016).
const (
	exitOK      = 0
	exitFailure = 1
	exitUsage   = 2
)

const programName = "udns-server"

// system is what the commands use from the process: output streams, environment,
// signals, exit and the steps of the start of serve that may wait. Tests replace parts
// of it.
type system struct {
	stdout, stderr io.Writer
	lookupEnv      func(string) (string, bool)
	environ        func() []string
	hostname       func() (string, error)
	// imageMarker is the file that only the Docker image has: imageMarkerPath.
	imageMarker string
	// profile is what runSystem read from imageMarker.
	profile config.Profile

	// stderrMu keeps whole the messages that warnf writes from its goroutines, and
	// stdoutMu the help of serve (flagSet.parse).
	stderrMu, stdoutMu sync.Mutex

	// park keeps the signals subscribed once serve has released them (parked).
	park     chan os.Signal
	parkOnce sync.Once

	// notify and stopNotify subscribe to signals, as signal.Notify and signal.Stop.
	notify     func(c chan<- os.Signal, sig ...os.Signal)
	stopNotify func(c chan<- os.Signal)
	// ignore ignores signals, as signal.Ignore.
	ignore func(sig ...os.Signal)
	// exit ends the process at once; used only when shutdown overruns its limit.
	exit func(code int)
	now  func() time.Time
	// newTimer starts the timers of the waits for the standard error, as time.NewTimer.
	newTimer func(time.Duration) *time.Timer
	// shutdownLimit bounds the whole shutdown of serve.
	shutdownLimit time.Duration
	// startWait bounds the wait for the message of a failed start of serve.
	startWait time.Duration
	// stderrWait bounds the wait for the other messages of serve on the standard error,
	// such as the report of the log records lost.
	stderrWait time.Duration
	// load reads the configuration, as config.Load.
	load func(config.Options) (*config.Config, error)
	// newLogger starts the logs, as ulog.New.
	newLogger func(ulog.Options) (*ulog.Logger, error)
	// listen opens a listening socket, as net.ListenConfig.Listen: ctx ends the wait,
	// such as for the resolution of a host name.
	listen func(ctx context.Context, network, address string) (net.Listener, error)
	// openStore opens the database, as store.Open.
	openStore func(ctx context.Context, dir string) (database, error)
	// root is the root of the file system, where the limits of the container are.
	root fs.FS
	// setMemoryLimit sets the limit of memory of Go, as debug.SetMemoryLimit.
	setMemoryLimit func(int64) int64
	// euid returns the user of the process, as os.Geteuid.
	euid func() int
	// listenDNS opens the DNS service, as dnsserver.Listen.
	listenDNS func(ctx context.Context, o dnsserver.Options) (*dnsserver.Listener, error)
	// started, when not nil, is called by serve once it is ready, with the address of
	// the metrics endpoint ("" when it is off).
	started func(metricsAddr string)
	// hupTaken, when not nil, is called by serve each time it takes a SIGHUP, before it
	// looks for a shutdown request again; the tests deliver one there.
	hupTaken func()
	// waiting, when not nil, is called by serve when it begins to wait for the first copy, with
	// what ends the wait (server.firstCopyDone): the tests do what the synchronization will do.
	waiting func(firstCopyDone func())
	// Optional overrides for background managers (used only in tests).
	acmeHTTPClient        *http.Client
	acmeChallenge         cert.ChallengePreference
	acmeCheckInterval     time.Duration
	acmePollInterval      time.Duration
	backupHTTPClient      *http.Client
	retentionInterval     time.Duration
	retentionInitialDelay time.Duration
	geoipPollInterval     time.Duration
	expiryCheckInterval   time.Duration
}

func newSystem(stdout, stderr io.Writer) *system {
	return &system{
		stdout:        stdout,
		stderr:        stderr,
		lookupEnv:     os.LookupEnv,
		environ:       os.Environ,
		hostname:      os.Hostname,
		imageMarker:   imageMarkerPath,
		notify:        signal.Notify,
		stopNotify:    signal.Stop,
		ignore:        signal.Ignore,
		exit:          os.Exit,
		now:           time.Now,
		newTimer:      time.NewTimer,
		shutdownLimit: shutdownLimit,
		startWait:     startErrorWait,
		stderrWait:    stderrWait,
		load:          config.Load,
		newLogger:     ulog.New,
		listen: func(ctx context.Context, network, address string) (net.Listener, error) {
			var lc net.ListenConfig
			return lc.Listen(ctx, network, address)
		},
		openStore: openStore,
		listenDNS: dnsserver.Listen,
		root:      os.DirFS("/"), setMemoryLimit: debug.SetMemoryLimit, euid: os.Geteuid,
	}
}

// configOptions returns the options of config.Load for a --config value.
func (s *system) configOptions(path string) config.Options {
	return config.Options{
		Path:      path,
		Profile:   s.profile,
		LookupEnv: s.lookupEnv,
		Environ:   s.environ,
		Hostname:  s.hostname,
	}
}

// command is a subcommand of the udns-server binary. A command with subcommands, such
// as "config", has no run function of its own.
type command struct {
	name    string
	summary string
	run     func(sys *system, args []string) int
	sub     []command
}

// commands lists the available commands, in the order shown by the usage text.
var commands = []command{
	{name: "serve", summary: "start the server", run: runServe},
	{name: "status", summary: "show local server and synchronization status", run: runStatus},
	{name: "admin", sub: []command{
		{name: "reset-password", summary: "give an account a temporary password", run: runResetPassword},
	}},
	{name: "backup", sub: []command{
		{name: "create", summary: "create an encrypted backup now", run: runBackupCreate},
		{name: "list", summary: "list local and S3 backups", run: runBackupList},
		{name: "verify", summary: "verify integrity of a backup file", run: runBackupVerify},
		{name: "restore", summary: "restore a backup into a new group or a single zone", run: runBackupRestore},
	}},
	{name: "cert", sub: []command{
		{name: "pull", summary: "pull a zone or record TLS certificate bundle with ETag/SHA-256 verification", run: runCertPull},
		{name: "status", summary: "show local zone or record certificate status", run: runCertStatus},
		{name: "renew", summary: "trigger immediate check or renewal for a zone or record certificate", run: runCertRenew},
	}},
	{name: "completion", summary: "generate shell completion script (bash or zsh)", run: runCompletion},
	{name: "config", sub: []command{
		{name: "check", summary: "validate the configuration and show it, without secrets", run: runConfigCheck},
	}},
	{name: "debug", sub: []command{
		{name: "on", summary: "enable temporary DNS and API debug logging", run: runDebugOn},
		{name: "off", summary: "disable debug logging", run: runDebugOff},
	}},
	{name: "group", sub: []command{
		{name: "secret", summary: "generate a new group secret", run: runGroupSecret},
		{name: "list", summary: "list reusable record groups", run: runGroupList},
		{name: "show", summary: "show details, records and linked zones of a record group", run: runGroupShow},
		{name: "create", summary: "create a reusable record group", run: runGroupCreate},
		{name: "delete", summary: "delete a reusable record group", run: runGroupDelete},
		{name: "attach", summary: "attach a record group to a primary zone or view", run: runGroupAttach},
		{name: "detach", summary: "detach a record group from a primary zone or view", run: runGroupDetach},
	}},
	{name: "healthcheck", summary: "exit with 0 if the running server is ready", run: runHealthcheck},
	{name: "licenses", summary: "show third-party licenses and notices", run: runLicenses},
	{name: "query-log", sub: []command{
		{name: "on", summary: "enable DNS query logging globally or for one zone", run: runQueryLogOn},
		{name: "off", summary: "disable DNS query logging globally or for one zone", run: runQueryLogOff},
	}},
	{name: "server", sub: []command{
		{name: "remove", summary: "remove a server from the group", run: runServerRemove},
	}},
	{name: "version", summary: "show version, commit and platform", run: runVersion},
	{name: "zone", sub: []command{
		{name: "import", summary: "import DNS records into a zone from BIND or cloud JSON", run: runZoneImport},
		{name: "export", summary: "export a zone as a BIND zone file", run: runZoneExport},
		{name: "check", summary: "validate a zone or import file offline", run: runZoneCheck},
		{name: "mem", summary: "estimate memory usage for a zone or file", run: runZoneMem},
		{name: "resync", summary: "trigger an immediate refresh/AXFR for a secondary zone", run: runZoneResync},
		{name: "notify", summary: "send a manual DNS NOTIFY for a primary or catalog zone", run: runZoneNotify},
		{name: "generate", summary: "manage dynamic $GENERATE rules (list|add|delete|preview)", run: runZoneGenerate},
	}},
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run executes the command line and returns the process exit code.
func run(args []string, stdout, stderr io.Writer) int {
	return runSystem(newSystem(stdout, stderr), args)
}

// runSystem executes the command line with sys, after it has learned, once, which defaults
// apply: the ones of a host or the ones of the Docker image.
func runSystem(sys *system, args []string) int {
	p, err := readProfile(sys.imageMarker)
	if err != nil {
		// A broken marker stops every command, serve included, so the message must not
		// leave the process stuck on a standard error that nobody reads, nor end it by
		// SIGPIPE when the reader went away: every command ends with exitFailure here. Only
		// this path ignores SIGPIPE; the other commands keep the usual behavior of a
		// command line tool, such as "config check | head".
		sys.ignore(syscall.SIGPIPE)
		sys.startErrorf(nil, "%s: %v\n", programName, err)
		return exitFailure
	}
	sys.profile = p
	return runWith(sys, args)
}

// runWith dispatches the command line to its command.
func runWith(sys *system, args []string) int {
	if len(args) == 0 {
		writeUsage(sys.stderr)
		return exitUsage
	}
	if isHelp(args[0]) {
		writeUsage(sys.stdout)
		return exitOK
	}

	c, ok := findCommand(commands, args[0])
	if !ok {
		printf(sys.stderr, "%s: unknown command %q\n", programName, args[0])
		printf(sys.stderr, "Run '%s help' for usage.\n", programName)
		return exitUsage
	}
	if c.sub == nil {
		return c.run(sys, args[1:])
	}

	switch {
	case len(args) < 2:
		printf(sys.stderr, "%s %s: missing subcommand\n", programName, c.name)
		writeGroupUsage(sys.stderr, c)
		return exitUsage
	case isHelp(args[1]):
		writeGroupUsage(sys.stdout, c)
		return exitOK
	}
	sc, ok := findCommand(c.sub, args[1])
	if !ok {
		printf(sys.stderr, "%s %s: unknown subcommand %q\n", programName, c.name, args[1])
		writeGroupUsage(sys.stderr, c)
		return exitUsage
	}
	return sc.run(sys, args[2:])
}

func isHelp(arg string) bool {
	switch arg {
	case "help", "-h", "-help", "--help":
		return true
	}
	return false
}

func findCommand(list []command, name string) (command, bool) {
	for _, c := range list {
		if c.name == name {
			return c, true
		}
	}
	return command{}, false
}

func writeUsage(w io.Writer) {
	printf(w, "Usage: %s <command> [options]\n\nCommands:\n", programName)
	for _, c := range commands {
		if c.sub == nil {
			printf(w, "  %-14s %s\n", c.name, c.summary)
			continue
		}
		for _, sc := range c.sub {
			printf(w, "  %-14s %s\n", c.name+" "+sc.name, sc.summary)
		}
	}
	printf(w, "\nRun '%s <command> -h' for the options of a command.\n", programName)
}

func writeGroupUsage(w io.Writer, c command) {
	printf(w, "Usage: %s %s <subcommand> [options]\n\nSubcommands:\n", programName, c.name)
	for _, sc := range c.sub {
		printf(w, "  %-10s %s\n", sc.name, sc.summary)
	}
}

// flagSet parses the options of one command and prints its usage.
type flagSet struct {
	*flag.FlagSet
	name    string // command name, such as "config check"
	summary string // usage line after the command name, such as "[--json]"
	about   string // what the command does, one sentence
	options [][2]string
	// argument is what the command calls the argument that it needs, such as "<account>"; "" when it takes none.
	argument string
	value    string // the argument
	// bounded makes a usage error wait at most system.startWait for the standard error,
	// and the help wait for the standard output only until stop is closed, as serve
	// needs: it has subscribed to the signals, which then no longer end the process by
	// themselves (task 043). Other commands write both as any command line tool does,
	// and a signal has its default effect.
	bounded bool
	// stop is closed by SIGTERM or SIGINT, which ends those waits; nil makes the wait of
	// a usage error subscribe by itself.
	stop <-chan struct{}
}

func newFlagSet(name, summary, about string) *flagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return &flagSet{FlagSet: fs, name: name, summary: summary, about: about}
}

// option documents an option in the usage text.
func (f *flagSet) option(name, help string) {
	f.options = append(f.options, [2]string{name, help})
}

func (f *flagSet) usage(w io.Writer) {
	if f.summary == "" {
		printf(w, "Usage: %s %s\n\n%s\n", programName, f.name, f.about)
	} else {
		printf(w, "Usage: %s %s %s\n\n%s\n", programName, f.name, f.summary, f.about)
	}
	if len(f.options) == 0 {
		return
	}
	width := 0
	for _, o := range f.options {
		width = max(width, len(o[0]))
	}
	printf(w, "\nOptions:\n")
	for _, o := range f.options {
		printf(w, "  %-*s  %s\n", width, o[0], o[1])
	}
}

// parse reads args. It returns done with the exit code when the command must stop
// here: after printing the help, or on incorrect usage.
func (f *flagSet) parse(sys *system, args []string) (code int, done bool) {
	var msg strings.Builder
	err := f.Parse(args)
	if err == nil && f.argument != "" && f.NArg() > 0 {
		// The options may come after it too.
		f.value = f.Arg(0)
		err = f.Parse(f.Args()[1:])
	}
	switch {
	case errors.Is(err, flag.ErrHelp):
		if f.bounded && f.stop != nil {
			// A standard output that nobody reads, such as a full pipe, must not keep
			// the process past SIGTERM or SIGINT (D-0053).
			var b strings.Builder
			f.usage(&b)
			sys.writeTo(&sys.stdoutMu, sys.stdout, 0, f.stop, b.String())
			return exitOK, true
		}
		f.usage(sys.stdout)
		return exitOK, true
	case err != nil:
		printf(&msg, "%s %s: %v\n", programName, f.name, err)
	case f.argument != "" && f.value == "":
		printf(&msg, "%s %s: %s is missing\n", programName, f.name, f.argument)
	case f.NArg() > 0:
		printf(&msg, "%s %s: unexpected argument %q\n", programName, f.name, f.Arg(0))
	default:
		return exitOK, false
	}
	return f.fail(sys, msg.String())
}

// fail reports incorrect usage: msg, then the usage text. It returns exitUsage.
func (f *flagSet) fail(sys *system, msg string) (code int, done bool) {
	var b strings.Builder
	b.WriteString(msg)
	f.usage(&b)
	if f.bounded {
		sys.startErrorf(f.stop, "%s", b.String())
	} else {
		printf(sys.stderr, "%s", b.String())
	}
	return exitUsage, true
}

// checkConfig refuses a --config value that holds a control character, without
// showing it (D-0053): written in a message or in the source of a key, it could forge
// a line of the output. It returns done with exitUsage when the value is refused.
func (f *flagSet) checkConfig(sys *system, path string) (code int, done bool) {
	if !unsafePath(path) {
		return exitOK, false
	}
	return f.fail(sys, fmt.Sprintf("%s %s: --config: %s\n", programName, f.name, unsafePathReason))
}

// configFlag adds the --config option.
func (f *flagSet) configFlag() *string {
	f.option("--config <file>", "configuration file; default: UDNS_CONFIG, then "+
		config.ProfileHost.DefaultPath()+" ("+config.ProfileContainer.DefaultPath()+" in the Docker image)")
	return f.String("config", "", "configuration file")
}

// jsonFlag adds the --json option.
func (f *flagSet) jsonFlag() *bool {
	f.option("--json", "print the result as JSON")
	return f.Bool("json", false, "print the result as JSON")
}

// printf writes usage and error messages to a terminal stream. A failed write there
// cannot be reported anywhere else, so the error is ignored on purpose.
func printf(w io.Writer, format string, a ...any) {
	_, _ = fmt.Fprintf(w, format, a...)
}
