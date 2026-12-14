package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// anchor is the DS records of a zone that a validator trusts.
type anchor struct {
	zone string
	ds   [][]byte
}

// stub is a zone and the server that a resolver asks about it.
type stub struct {
	zone, address string
	cache         bool // the server is another resolver, and not one that has the zone
}

// resolver is an unbound that checks what it gets.
type resolver struct {
	*process
	client *client
	id     uint16
	quiet  int // how many times in a row the log did not have the reason of an answer
}

// unboundConfig returns the configuration of an unbound that asks only the servers of stubs. With tcp, over TCP.
func unboundConfig(port string, anchors []anchor, stubs []stub, tcp bool, more string) string {
	var s strings.Builder
	fmt.Fprintf(&s, `server:
  interface: 127.0.0.1@%s
  do-daemonize: no
  use-syslog: no
  logfile: ""
  username: ""
  chroot: ""
  directory: ""
  pidfile: ""
  num-threads: 1
  do-ip6: no
  do-not-query-localhost: no
  module-config: "validator iterator"
  val-log-level: 2
  hide-trustanchor: yes
  trust-anchor-signaling: no
  root-key-sentinel: no
  tcp-upstream: %s
  outgoing-range: 256
  outgoing-port-avoid: "%d-%d"
  msg-cache-size: 8m
  rrset-cache-size: 16m
%s`, port, map[bool]string{false: "no", true: "yes"}[tcp], firstPort, firstPort+portCount, more)
	for _, a := range anchors {
		for _, d := range a.ds {
			fmt.Fprintf(&s, "  trust-anchor: \"%s DS %s\"\n", a.zone, dsText(d))
		}
	}
	// By default it answers about the zones of tests by itself (RFC 6761; RFC 6303).
	for _, z := range append([]string{"test."}, stubZones(stubs)...) {
		fmt.Fprintf(&s, "  local-zone: \"%s\" nodefault\n", z)
	}
	s.WriteString("remote-control:\n  control-enable: no\n")
	for _, z := range stubs {
		kind := "stub"
		if z.cache {
			kind = "forward"
		}
		fmt.Fprintf(&s, "%s-zone:\n  name: \"%s\"\n  %[1]s-addr: %[3]s\n", kind, z.zone, strings.ReplaceAll(z.address, ":", "@"))
	}
	return s.String()
}

func stubZones(stubs []stub) (names []string) {
	for _, s := range stubs {
		names = append(names, s.zone)
	}
	return names
}

// startUnbound starts a resolver in a new folder and waits until it answers.
func startUnbound(ctx context.Context, dir string, anchors []anchor, stubs []stub, tcp bool, more string) (*resolver, error) {
	port, err := freePort(ctx, "127.0.0.1")
	if err != nil {
		return nil, err
	}
	config := filepath.Join(dir, "unbound.conf")
	if err := os.WriteFile(config, []byte(unboundConfig(port, anchors, stubs, tcp, more)), 0o600); err != nil {
		return nil, err
	}
	address := net.JoinHostPort("127.0.0.1", port)
	p, err := startProcess(ctx, "unbound", dir, address, []string{"unbound", "-d", "-c", config})
	if err != nil {
		return nil, err
	}
	r := &resolver{process: p, client: newClient(address)}
	// It answers this one by itself.
	local, _ := packName("localhost.") // a name that is right
	for start := time.Now(); ; {
		c := &client{address: address, patience: time.Second, attempts: 1, tally: &tally{}}
		_, err := c.query(ctx, "udp", 1, local, typeA)
		c.close()
		if err == nil {
			return r, nil
		}
		select {
		case <-p.done:
			return nil, fmt.Errorf("unbound ended:\n%s", indent(p.log.String()))
		case <-time.After(50 * time.Millisecond):
		}
		if ctx.Err() != nil || time.Since(start) > startLimit {
			p.stop()
			return nil, fmt.Errorf("unbound does not answer: %w\n%s", err, indent(p.log.String()))
		}
	}
}

func (r *resolver) end() {
	r.client.close()
	r.stop()
}

// ask asks the resolver a question. When it says SERVFAIL, why has what its log says of it.
func (r *resolver) ask(ctx context.Context, name []byte, typ uint16) (m *message, why string, err error) {
	before := len(r.log.String())
	r.id++
	m, err = r.client.query(ctx, "udp", r.id, name, typ)
	if err != nil {
		return nil, "", err
	}
	if m.flags&flagTC != 0 {
		r.id++
		if m, err = r.client.query(ctx, "tcp", r.id, name, typ); err != nil {
			return nil, "", err
		}
	}
	if m.rcode != servFail {
		return m, "", nil
	}
	// The reason is written before the answer is sent, but comes another way, and in pieces. There is none when what it
	// asked the zone for was refused before, as it is when nothing is right: then each question would take the whole time.
	patience := slowAnswer
	if r.quiet > 3 {
		patience = 100 * time.Millisecond
	}
	for start := time.Now(); ; time.Sleep(10 * time.Millisecond) {
		why = r.log.String()[before:]
		_, line, found := strings.Cut(why, "<"+nameText(name))
		told, late := found && strings.Contains(line, "\n"), time.Since(start) > patience
		if told || late {
			r.quiet++
			if told {
				r.quiet = 0
			}
			return m, strings.TrimSpace(why), nil
		}
	}
}

// delv asks the server at address a question and returns what delv says of the answer.
func delv(ctx context.Context, dir, address string, a anchor, network string, name []byte, typ uint16) (said string, err error) {
	var s strings.Builder
	s.WriteString("trust-anchors {\n")
	for _, d := range a.ds {
		text := strings.SplitN(dsText(d), " ", 4)
		fmt.Fprintf(&s, "  \"%s\" static-ds %s %s %s \"%s\";\n", a.zone, text[0], text[1], text[2], text[3])
	}
	s.WriteString("};\n")
	f, err := os.CreateTemp(dir, "anchors-")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	_, err = f.WriteString(s.String())
	if cerr := f.Close(); err != nil || cerr != nil {
		return "", fmt.Errorf("%w %w", err, cerr)
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", err
	}
	args := []string{"delv", "@" + host, "-p", port, "-a", f.Name(), "+root=" + a.zone, "+vtrace", "-q", fileName(name), "-t", typeText(typ)}
	if network == "tcp" {
		args = append(args, "+tcp")
	}
	said, _, err = runTool(ctx, args...)
	return said, err
}
