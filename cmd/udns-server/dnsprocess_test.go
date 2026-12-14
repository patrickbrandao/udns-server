//go:build linux || darwin

package main

import (
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// startDNSChild starts serve, as startChild does, on the data folder dir and with the DNS
// service on every address, at a port that was free a moment ago.
func startDNSChild(t *testing.T, dir string) (c *child, port uint16) {
	t.Helper()
	for attempt := 1; ; attempt++ {
		var lc net.ListenConfig
		udp, err := lc.ListenPacket(t.Context(), "udp", ":0")
		must(t, err)
		port = netip.MustParseAddrPort(udp.LocalAddr().String()).Port()
		must(t, udp.Close())
		c, ok := tryStartChild(t, freePort(t), map[string]string{
			"UDNS_DATA_DIR": dir, "UDNS_DNS_LISTEN": ":" + strconv.Itoa(int(port)), "UDNS_DNS_RATE_LIMIT": "0",
		}, nil, nil)
		if ok {
			return c, port
		}
		if attempt == portAttempts || !strings.Contains(c.stderrText(), "address already in use") {
			t.Fatalf("the child ended before being ready: %v; stderr %q", c.waitErr, c.stderrText())
		}
	}
}

// TestProcessAnswers checks that the real process answers, over UDP and TCP and in IPv4 and IPv6,
// a zone that was in the database before it started, and that SIGTERM with queries going on
// cuts no answer and ends the process in time.
func TestProcessAnswers(t *testing.T) {
	dir := t.TempDir()
	seedZone(t, dir)
	c, port := startDNSChild(t, dir)
	wantAnswers(t, port, map[string]string{testHost: "NOERROR 192.0.2.1", "missing." + testZone: "NXDOMAIN",
		"www.example.org": "REFUSED"})

	// Each client asks for the longest answer, one after the other, until the server goes.
	const clients = 16
	var wg sync.WaitGroup
	var answers atomic.Int64
	for i := range clients {
		conn := dialDNS(t, "tcp", loopbacks(port)[[]string{"IPv4", "IPv6"}[i%2]])
		msg := query(t, uint16(i), "big."+testZone, dns.TypeTXT)
		wg.Go(func() {
			for conn.send(msg) == nil {
				answer, err := conn.receive()
				if err != nil {
					var timeout net.Error
					if errors.Is(err, errCut) || errors.As(err, &timeout) && timeout.Timeout() {
						t.Errorf("client %d: %v", i, err)
					}
					return
				}
				if len(answer) < 28000 {
					t.Errorf("client %d: an answer of %d bytes", i, len(answer))
				}
				answers.Add(1)
			}
		})
	}
	waitFor(t, startTimeout, "answers", func() bool { return answers.Load() > 10*clients })
	code, elapsed := c.stop(t, syscall.SIGTERM)
	t.Logf("shutdown took %v after %d answers", elapsed, answers.Load())
	wg.Wait()
	if elapsed > shutdownDeadline {
		t.Errorf("shutdown took %v", elapsed)
	}
	if code != exitOK {
		t.Errorf("exit code %d, stderr %q", code, c.stderrText())
	}
	if out := c.stdout.String(); !hasRecord(t, out, "stopped") {
		t.Errorf("stdout:\n%s", out)
	}
}
