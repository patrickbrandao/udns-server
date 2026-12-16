package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// loginBurstConfig configures the 100 simultaneous logins check (from task 122).
type loginBurstConfig struct {
	baseURL     string
	dnsAddr     string
	zoneName    string
	validUsers  []string
	validPass   string
	totalLogins int
	client      *http.Client
	out         io.Writer
}

type loginBurstResult struct {
	total      int
	succeeded  int
	rejected   int // 401 invalid_credentials (decoy Argon2id verified)
	overloaded int // 503 overloaded (queue full)
	other      int
	elapsed    time.Duration
	dnsQueries int64
	dnsErrors  int64
	dnsP99     time.Duration
}

// runLoginBurst fires totalLogins (100) concurrent sign-in requests from distinct client IPs
// through the trusted reverse proxy while sending continuous DNSSEC queries over UDP.
func runLoginBurst(ctx context.Context, cfg loginBurstConfig) (loginBurstResult, error) {
	if cfg.totalLogins <= 0 {
		cfg.totalLogins = 100
	}

	// Start concurrent DNS probe if dnsAddr is configured.
	probeCtx, stopProbe := context.WithCancel(ctx)
	var dnsCount, dnsErrs atomic.Int64
	var dnsSamplesMu sync.Mutex
	var dnsSamples []time.Duration
	var probeWG sync.WaitGroup
	if cfg.dnsAddr != "" && cfg.zoneName != "" {
		probeWG.Add(1)
		go func() {
			defer probeWG.Done()
			runDNSProbe(probeCtx, cfg.dnsAddr, cfg.zoneName, &dnsCount, &dnsErrs, &dnsSamplesMu, &dnsSamples)
		}()
	}

	start := make(chan struct{})
	type outcome struct {
		status int
		code   string
		err    error
	}
	outcomes := make([]outcome, cfg.totalLogins)
	var wg sync.WaitGroup

	for i := range cfg.totalLogins {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			user := fmt.Sprintf("burst-unknown-%d", idx)
			pass := "wrong-burst-password-12345"
			if idx < len(cfg.validUsers) {
				user = cfg.validUsers[idx]
				pass = cfg.validPass
			}
			<-start
			res, err := doRequest(ctx, cfg.client, cfg.baseURL, callSpec{
				method:   http.MethodPost,
				path:     "/session",
				clientIP: fmt.Sprintf("203.0.113.%d", (idx%250)+1),
				body:     map[string]any{"username": user, "password": pass},
			})
			if err != nil {
				outcomes[idx] = outcome{err: err}
				return
			}
			outcomes[idx] = outcome{status: res.status, code: res.problem.Code}
		}(i)
	}

	t0 := time.Now()
	close(start)
	wg.Wait()
	elapsed := time.Since(t0)

	stopProbe()
	probeWG.Wait()

	res := loginBurstResult{
		total:      cfg.totalLogins,
		elapsed:    elapsed,
		dnsQueries: dnsCount.Load(),
		dnsErrors:  dnsErrs.Load(),
	}
	dnsSamplesMu.Lock()
	if len(dnsSamples) > 0 {
		slices.Sort(dnsSamples)
		res.dnsP99 = dnsSamples[(len(dnsSamples)*99)/100]
	}
	dnsSamplesMu.Unlock()

	var firstErr error
	for i, o := range outcomes {
		if o.err != nil {
			res.other++
			if firstErr == nil {
				firstErr = fmt.Errorf("login %d transport error: %w", i, o.err)
			}
			continue
		}
		switch {
		case o.status == http.StatusOK:
			res.succeeded++
		case o.status == http.StatusUnauthorized && o.code == "invalid_credentials":
			res.rejected++
		case o.status == http.StatusServiceUnavailable && o.code == "overloaded":
			res.overloaded++
		default:
			res.other++
			if firstErr == nil {
				firstErr = fmt.Errorf("login %d unexpected status %d code %q", i, o.status, o.code)
			}
		}
	}

	checked := res.succeeded + res.rejected
	_, _ = fmt.Fprintf(cfg.out, "roles: 100 simultaneous logins: checked=%d (ok=%d invalid=%d) overloaded=%d other=%d elapsed=%s dns_queries=%d dns_errors=%d dns_p99=%s\n",
		checked, res.succeeded, res.rejected, res.overloaded, res.other, res.elapsed.Round(time.Millisecond), res.dnsQueries, res.dnsErrors, res.dnsP99.Round(time.Microsecond))

	if firstErr != nil {
		return res, firstErr
	}
	if res.other > 0 {
		return res, fmt.Errorf("100 simultaneous logins had %d unexpected responses", res.other)
	}
	if checked == 0 {
		return res, fmt.Errorf("100 simultaneous logins checked 0 passwords")
	}
	if res.overloaded == 0 && cfg.totalLogins > 32 {
		return res, fmt.Errorf("100 simultaneous logins had 0 overloaded refusals; expected queue cap of 32 to shed excess load")
	}
	if res.dnsErrors > 0 {
		return res, fmt.Errorf("DNS probe had %d errors during 100 simultaneous logins", res.dnsErrors)
	}
	return res, nil
}

// buildDNSQuery encodes a standard UDP query with EDNS0 DO=1 using internal/dns.
func buildDNSQuery(id uint16, qname string, qtype dns.Type) ([]byte, error) {
	name, err := dns.ParseName(qname)
	if err != nil {
		return nil, err
	}
	var buf [512]byte
	var b dns.Builder
	b.Reset(buf[:], dns.Header{ID: id})
	if err := b.AddQuestion(dns.Question{Name: name, Type: qtype, Class: dns.ClassIN}); err != nil {
		return nil, err
	}
	if err := b.SetEDNS(dns.EDNS{UDPSize: 1232, DO: true}); err != nil {
		return nil, err
	}
	msg, err := b.Finish()
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(msg))
	copy(out, msg)
	return out, nil
}

func runDNSProbe(ctx context.Context, addr, zone string, count, errs *atomic.Int64, mu *sync.Mutex, samples *[]time.Duration) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		errs.Add(1)
		return
	}
	defer func() { _ = conn.Close() }()

	query, err := buildDNSQuery(1, zone, dns.TypeSOA)
	if err != nil {
		errs.Add(1)
		return
	}
	respBuf := make([]byte, 2048)
	var msg dns.Message
	var id uint16 = 1
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		id++
		binary.BigEndian.PutUint16(query[:2], id)
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		t0 := time.Now()
		if _, err := conn.Write(query); err != nil {
			if ctx.Err() != nil {
				return
			}
			errs.Add(1)
			continue
		}
		n, err := conn.Read(respBuf)
		dt := time.Since(t0)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			errs.Add(1)
			continue
		}
		if err := msg.Unpack(respBuf[:n]); err != nil || msg.Header.ID != id || !msg.Header.Response || msg.Header.RCode != dns.RCodeNoError {
			errs.Add(1)
			continue
		}
		count.Add(1)
		mu.Lock()
		*samples = append(*samples, dt)
		mu.Unlock()
	}
}
