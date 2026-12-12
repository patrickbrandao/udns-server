// Command udns-server is an authoritative-only DNS server.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/patrickbrandao/udns-server/internal/config"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
)

// Exit codes shared by every command (specs/016).
const (
	exitOK      = 0
	exitFailure = 1
	exitUsage   = 2
)

const programName = "udns-server"

// profile selects the defaults of a host installation ("host" or empty) or of the
// Docker image ("container"). It is set at build time, never by the environment, so
// that the defaults of the image do not override the configuration file (D-0053):
//
//	go build -ldflags "-X main.profile=container" ./cmd/udns-server
var profile = ""

// Values of profile.
const (
	profileHost      = "host"
	profileContainer = "container"
)

// parseProfile returns the configuration profile named by the build.
func parseProfile(s string) (config.Profile, error) {
	switch s {
	case "", profileHost:
		return config.ProfileHost, nil
	case profileContainer:
		return config.ProfileContainer, nil
	}
	return 0, fmt.Errorf("invalid build profile %q; build with -X main.profile=%s or %s",
		s, profileHost, profileContainer)
}

// system is what the commands use from the process: output streams, environment,
// signals, exit and the steps of the start of serve that may wait. Tests replace parts
// of it.
type system struct {
	stdout, stderr io.Writer
	lookupEnv      func(string) (string, bool)
	environ        func() []string
	hostname       func() (string, error)
	profile        config.Profile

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
	// started, when not nil, is called by serve once it is ready, with the address of
	// the metrics endpoint ("" when it is off).
	started func(metricsAddr string)
	// hupTaken, when not nil, is called by serve each time it takes a SIGHUP, before it
	// looks for a shutdown request again; the tests deliver one there.
	hupTaken func()
}

func newSystem(stdout, stderr io.Writer) *system {
	return &system{
		stdout:        stdout,
		stderr:        stderr,
		lookupEnv:     os.LookupEnv,
		environ:       os.Environ,
		hostname:      os.Hostname,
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
	{name: "config", sub: []command{
		{name: "check", summary: "validate the configuration and show it, without secrets", run: runConfigCheck},
	}},
	{name: "group", sub: []command{
		{name: "secret", summary: "generate a new group secret", run: runGroupSecret},
	}},
	{name: "healthcheck", summary: "exit with 0 if the running server is ready", run: runHealthcheck},
	{name: "version", summary: "show version, commit and platform", run: runVersion},
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run executes the command line and returns the process exit code.
func run(args []string, stdout, stderr io.Writer) int {
	return runSystem(newSystem(stdout, stderr), args)
}

// runSystem executes the command line with sys, after the build profile is checked.
func runSystem(sys *system, args []string) int {
	p, err := parseProfile(profile)
	if err != nil {
		// A broken build stops every command, serve included, so the message must not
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
	printf(w, "Usage: %s %s %s\n\n%s\n", programName, f.name, f.summary, f.about)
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
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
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
		}
		printf(&msg, "%s %s: %v\n", programName, f.name, err)
	} else if f.NArg() > 0 {
		printf(&msg, "%s %s: unexpected argument %q\n", programName, f.name, f.Arg(0))
	} else {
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
