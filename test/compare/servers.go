package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/server"
)

// daemon is one of the other servers: a program of the image (test/compare/Dockerfile).
type daemon struct {
	name    string
	version []string // the command that prints it
	run     []string // %s is the configuration file
	// config returns the configuration for a folder that the server may write in, a port of
	// 127.0.0.1 and the zones, whose files are in the folder too.
	config func(dir, port string, zones []string) string
}

// zoneEntries returns what format gives for each zone, whose file is <zone>zone in dir.
func zoneEntries(dir string, zones []string, format string) string {
	var s strings.Builder
	for _, z := range zones {
		fmt.Fprintf(&s, format, z, filepath.Join(dir, z+"zone"))
	}
	return s.String()
}

// The settings take away what is not of the zones: limits of answers, versions, transfers,
// recursion, DNSSEC. They give the sizes of specs/005 and, where a server has a choice, the
// addresses that go along with an answer, which ours always gives when there is room.
var daemons = []daemon{
	{
		name:    "bind",
		version: []string{"named", "-v"},
		run:     []string{"named", "-g", "-n", "2", "-c", "%s"},
		config: func(dir, port string, zones []string) string {
			return `options {
	directory "` + dir + `";
	pid-file none;
	session-keyfile none;
	listen-on port ` + port + ` { 127.0.0.1; };
	listen-on-v6 { none; };
	recursion no;
	allow-query { any; };
	allow-transfer { none; };
	allow-update { none; };
	notify no;
	empty-zones-enable no;
	dnssec-validation no;
	version none;
	hostname none;
	server-id none;
	minimal-responses no-auth;
	minimal-any no;
	zero-no-soa-ttl no;
	edns-udp-size 1232;
	max-udp-size 1232;
	check-names primary ignore;
	check-integrity no;
	max-records-per-type 0;
};
controls { };
` + zoneEntries(dir, zones, "zone \"%s\" { type primary; file \"%s\"; };\n")
		},
	},
	{
		name:    "knot",
		version: []string{"knotd", "--version"},
		run:     []string{"knotd", "-c", "%s"},
		config: func(dir, port string, zones []string) string {
			return `server:
  rundir: ` + dir + `
  listen: 127.0.0.1@` + port + `
  udp-max-payload: 1232
  udp-workers: 2
  tcp-workers: 2
  background-workers: 1
  version: ""
  identity: ""
  nsid: ""
log:
  - target: stderr
    any: info
database:
  storage: ` + dir + `
template:
  - id: default
    storage: ` + dir + `
    semantic-checks: off
    journal-content: none
zone:
` + zoneEntries(dir, zones, "  - domain: \"%s\"\n    file: \"%s\"\n")
		},
	},
	{
		name:    "nsd",
		version: []string{"nsd", "-v"},
		run:     []string{"nsd", "-d", "-c", "%s"},
		config: func(dir, port string, zones []string) string {
			return `server:
  ip-address: 127.0.0.1@` + port + `
  server-count: 2
  username: ""
  chroot: ""
  zonesdir: "` + dir + `"
  pidfile: "` + dir + `/nsd.pid"
  xfrdfile: "` + dir + `/xfrd.state"
  zonelistfile: "` + dir + `/zone.list"
  xfrdir: "` + dir + `"
  hide-version: yes
  hide-identity: yes
  minimal-responses: yes
  refuse-any: no
  ipv4-edns-size: 1232
  rrl-ratelimit: 0
  tcp-count: 200
remote-control:
  control-enable: no
` + zoneEntries(dir, zones, "zone:\n  name: \"%s\"\n  zonefile: \"%s\"\n")
		},
	},
}

// process is a server that is running.
type process struct {
	name    string
	address string
	log     lockedBuffer
	stop    func()
	signal  func(os.Signal)
	done    chan struct{} // closed when it ends
}

// lockedBuffer keeps the output of a server.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// writeZones writes the zone files in dir.
func writeZones(dir string, zones []zone) error {
	for i := range zones {
		text := "$ORIGIN " + zones[i].name + "\n" + zones[i].text
		if err := os.WriteFile(filepath.Join(dir, zones[i].name+"zone"), []byte(text), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// start starts the server in a folder of its own, in a port that the system chose.
func (d *daemon) start(ctx context.Context, dir string, zones []zone) (*process, error) {
	dir = filepath.Join(dir, d.name)
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, err
	}
	if err := writeZones(dir, zones); err != nil {
		return nil, err
	}
	port, err := freePort(ctx, "127.0.0.1")
	if err != nil {
		return nil, err
	}
	var names []string
	for i := range zones {
		names = append(names, zones[i].name)
	}
	config := filepath.Join(dir, d.name+".conf")
	if err := os.WriteFile(config, []byte(d.config(dir, port, append(names, pendingZone))), 0o600); err != nil {
		return nil, err
	}
	args := make([]string, len(d.run))
	for i, a := range d.run {
		args[i] = strings.ReplaceAll(a, "%s", config)
	}
	return startProcess(ctx, d.name, dir, net.JoinHostPort("127.0.0.1", port), args)
}

// startProcess starts a server that listens on address, in the folder dir.
func startProcess(ctx context.Context, name, dir, address string, args []string) (*process, error) {
	ctx, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(ctx, args[0], args[1:]...) //nolint:gosec // a fixed command, with the name of a file made here
	cmd.Dir = dir
	p := &process{name: name, address: address, done: make(chan struct{})}
	cmd.Stdout, cmd.Stderr = &p.log, &p.log
	if err := cmd.Start(); err != nil {
		cancel()
		return nil, err
	}
	p.signal = func(s os.Signal) { _ = cmd.Process.Signal(s) } // the error is that it ended
	p.stop = func() {
		cancel()
		<-p.done
	}
	go func() {
		_ = cmd.Wait()
		close(p.done)
	}()
	return p, nil
}

// versionOf returns the first line that the server prints about its version.
func (d *daemon) versionOf(ctx context.Context) string {
	out, _ := exec.CommandContext(ctx, d.version[0], d.version[1:]...).CombinedOutput() //nolint:gosec // a fixed command
	line, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	return line
}

// The ports of the servers.
const firstPort, portCount = 10000, 20000

var (
	portsUsed atomic.Uint32
	// portsFrom is any place, for another run of this program at the same time.
	portsFrom = rand.Uint32N(portCount) //nolint:gosec // G404: any place will do
)

// freePort returns a port of an address of this machine that is free over UDP and TCP. It is below the ones that the
// system gives to who does not choose one, such as the connections of the clients, which could
// otherwise take it before the server does, and the next call returns another one.
func freePort(ctx context.Context, host string) (string, error) {
	var (
		lc   net.ListenConfig
		last error
	)
	for range 100 {
		port := strconv.FormatUint(uint64(firstPort+(portsFrom+portsUsed.Add(1))%portCount), 10)
		l, err := lc.Listen(ctx, "tcp", net.JoinHostPort(host, port))
		if err != nil {
			last = err
			continue
		}
		u, err := lc.ListenPacket(ctx, "udp", net.JoinHostPort(host, port))
		_ = l.Close()
		if err != nil {
			last = err
			continue
		}
		_ = u.Close()
		return port, nil
	}
	return "", fmt.Errorf("no port is free over UDP and TCP: %w", last)
}

// waitReady waits until the server answers about the zone name, over UDP and TCP.
func waitReady(ctx context.Context, address, name string, done <-chan struct{}, limit time.Duration) error {
	wire, err := packName(name)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	c := &client{address: address, patience: time.Second, attempts: 1, tally: &tally{}}
	defer c.close()
	last := errNoAnswer
	for _, network := range []string{"udp", "tcp"} {
		for id := uint16(1); ; id++ {
			b, err := c.ask(ctx, network, (&query{id: id, name: wire, typ: typeSOA, class: classIN}).pack())
			if err == nil {
				m, err := readMessage(b)
				if err == nil && m.rcode == 0 && len(m.sections[answer]) == 1 {
					break
				}
				last = fmt.Errorf("no zone yet: the answer to its SOA is %x", b)
			} else if ctx.Err() == nil {
				last = err
			}
			select {
			case <-done:
				return fmt.Errorf("it ended: %w", last)
			case <-ctx.Done():
				return fmt.Errorf("after %v: %w", limit, last)
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
	return nil
}

// fixedZones is a server.Source whose zones do not change.
type fixedZones struct{ zones *dns.Zones }

func (f fixedZones) Zones() *dns.Zones { return f.zones }

// problems keeps what our server logs: anything outside security events is a defect here.
// Security events (log.TypeSecurity) are ignored because the comparison suite intentionally
// sends unauthenticated requests such as unsigned DNS UPDATE queries.
type problems struct {
	mu    sync.Mutex
	lines []string
}

func (p *problems) Log(t log.Type, level log.Level, msg string, fields ...log.Field) {
	if t == log.TypeSecurity {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	line := level.String() + " " + msg
	for _, f := range fields {
		line += fmt.Sprintf(" %s=%v", f.Key, f)
	}
	p.lines = append(p.lines, line)
}

func (p *problems) all() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lines
}

// listenOurs starts the code of the product: what answers, and what has the sockets. The limit of
// equal answers is off, as in the other servers.
func listenOurs(ctx context.Context, host string, zones *dns.Zones, logger server.Logger) (*server.Listener, netip.AddrPort, error) {
	return listenWith(ctx, host, server.NewResponder(fixedZones{zones}, logger).Respond, logger)
}

func listenWith(ctx context.Context, host string, h server.Handler, logger server.Logger) (*server.Listener, netip.AddrPort, error) {
	for attempt := 1; ; attempt++ {
		port, err := freePort(ctx, host)
		if err != nil {
			return nil, netip.AddrPort{}, err
		}
		l, err := server.Listen(ctx, server.Options{Address: net.JoinHostPort(host, port), Handler: h, Logger: logger})
		switch {
		case err == nil:
			return l, l.Addrs()[0], nil
		case !errors.Is(err, syscall.EADDRINUSE) || attempt == 20:
			return nil, netip.AddrPort{}, err
		}
		// A process that starts at the same time has, for a moment, the sockets of this one, also
		// the ones that freePort had.
	}
}
