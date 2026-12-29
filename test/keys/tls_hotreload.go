package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"slices"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

type tlsHotReloadTargets struct {
	httpsBaseURL string
	dohURL       string
	dotAddr      string
	doqAddr      string
	tlsHost      string
	caPool       *x509.CertPool
	bearerToken  string
	queryName    string
	wantIP       string
}

func dialTLS(ctx context.Context, addr, serverName string, pool *x509.CertPool, nextProtos []string) (*tls.Conn, error) {
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 5 * time.Second},
		Config: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    pool,
			ServerName: serverName,
			NextProtos: nextProtos,
		},
	}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	tc, ok := c.(*tls.Conn)
	if !ok {
		_ = c.Close()
		return nil, errors.New("expected *tls.Conn")
	}
	return tc, nil
}

func dialDoQ(ctx context.Context, addr, serverName string, pool *x509.CertPool) (*quic.Conn, error) {
	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return quic.DialAddr(dctx, addr, &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    pool,
		ServerName: serverName,
		NextProtos: []string{"doq"},
	}, &quic.Config{
		MaxIdleTimeout: 30 * time.Second,
	})
}

func newKeepAliveClient(pool *x509.CertPool, serverName string) (*http.Client, *http.Transport) {
	tr := &http.Transport{
		MaxIdleConns:        1,
		MaxIdleConnsPerHost: 1,
		MaxConnsPerHost:     1,
		IdleConnTimeout:     60 * time.Second,
		ForceAttemptHTTP2:   false,
		TLSNextProto:        map[string]func(string, *tls.Conn) http.RoundTripper{},
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    pool,
			ServerName: serverName,
		},
	}
	return &http.Client{Timeout: 10 * time.Second, Transport: tr}, tr
}

func doStatusWithTrace(ctx context.Context, client *http.Client, statusURL, token string) (status int, reused, newHandshake bool, fp string, err error) {
	traceCtx := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			reused = info.Reused
		},
		TLSHandshakeStart: func() {
			newHandshake = true
		},
		TLSHandshakeDone: func(cs tls.ConnectionState, herr error) {
			if herr == nil && len(cs.PeerCertificates) > 0 {
				fp = certSHA256Fingerprint(cs.PeerCertificates[0])
			}
		},
	})
	req, err := http.NewRequestWithContext(traceCtx, http.MethodGet, statusURL, nil)
	if err != nil {
		return 0, false, false, "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return 0, reused, newHandshake, fp, err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, reused, newHandshake, fp, nil
}

func doDoHWithTrace(ctx context.Context, client *http.Client, dohURL string, qWire []byte) (status int, msg dns.Message, reused, newHandshake bool, fp string, err error) {
	traceCtx := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			reused = info.Reused
		},
		TLSHandshakeStart: func() {
			newHandshake = true
		},
		TLSHandshakeDone: func(cs tls.ConnectionState, herr error) {
			if herr == nil && len(cs.PeerCertificates) > 0 {
				fp = certSHA256Fingerprint(cs.PeerCertificates[0])
			}
		},
	})
	status, msg, err = exchangeDoH(traceCtx, client, dohURL, qWire)
	return status, msg, reused, newHandshake, fp, err
}

// runZeroDropHotReload opens 4 persistent connections (HTTPS, DoH, DoT, DoQ) observing oldFP,
// invokes rotateFn (which returns wantNewFP), proves new connections on all 4 transports immediately
// serve wantNewFP, and proves all 4 pre-existing connections continue answering with 0 errors and 0 reconnects.
func runZeroDropHotReload(ctx context.Context, label string, t tlsHotReloadTargets, oldFP string, rotateFn func() (string, error), out io.Writer) (string, error) {
	qWire, err := buildDNSQuery(0x7001, t.queryName, dns.TypeA, true)
	if err != nil {
		return "", err
	}
	statusURL := t.httpsBaseURL + "/api/v1/status"

	// 1. Open persistent HTTPS keep-alive connection.
	httpsClient, httpsTr := newKeepAliveClient(t.caPool, t.tlsHost)
	defer httpsTr.CloseIdleConnections()
	var httpsBeforeFP string
	for i := range 3 {
		st, reused, _, fp, err := doStatusWithTrace(ctx, httpsClient, statusURL, t.bearerToken)
		if err != nil || st != http.StatusOK {
			return "", fmt.Errorf("%s pre-reload HTTPS #%d: status=%d err=%w", label, i, st, err)
		}
		if i == 0 {
			httpsBeforeFP = fp
		} else if !reused {
			return "", fmt.Errorf("%s pre-reload HTTPS #%d did not reuse connection", label, i)
		}
	}
	if oldFP != "" && httpsBeforeFP != oldFP {
		return "", fmt.Errorf("%s pre-reload HTTPS fp=%s, want %s", label, httpsBeforeFP, oldFP)
	}

	// 2. Open persistent DoH keep-alive connection.
	dohClient, dohTr := newKeepAliveClient(t.caPool, t.tlsHost)
	defer dohTr.CloseIdleConnections()
	var dohBeforeFP string
	for i := range 3 {
		st, msg, reused, _, fp, err := doDoHWithTrace(ctx, dohClient, t.dohURL, qWire)
		if err != nil || st != http.StatusOK || msg.Header.RCode != dns.RCodeNoError {
			return "", fmt.Errorf("%s pre-reload DoH #%d: status=%d rcode=%s err=%w", label, i, st, msg.Header.RCode, err)
		}
		vals, _ := extractAnswerValues(&msg, dns.TypeA)
		if !slices.Contains(vals, t.wantIP) {
			return "", fmt.Errorf("%s pre-reload DoH #%d vals=%v want %s", label, i, vals, t.wantIP)
		}
		if i == 0 {
			dohBeforeFP = fp
		} else if !reused {
			return "", fmt.Errorf("%s pre-reload DoH #%d did not reuse connection", label, i)
		}
	}
	if dohBeforeFP != httpsBeforeFP {
		return "", fmt.Errorf("%s pre-reload DoH fp=%s != HTTPS fp=%s", label, dohBeforeFP, httpsBeforeFP)
	}

	// 3. Open persistent DoT connection.
	dotConn, err := dialTLS(ctx, t.dotAddr, t.tlsHost, t.caPool, []string{"dot"})
	if err != nil {
		return "", fmt.Errorf("%s dial persistent DoT: %w", label, err)
	}
	defer func() { _ = dotConn.Close() }()
	dotBeforeFP := certSHA256Fingerprint(dotConn.ConnectionState().PeerCertificates[0])
	if dotBeforeFP != httpsBeforeFP {
		return "", fmt.Errorf("%s pre-reload DoT fp=%s != HTTPS fp=%s", label, dotBeforeFP, httpsBeforeFP)
	}
	for i := range 3 {
		rep, err := sendFramedDNS(dotConn, qWire, 5*time.Second)
		if err != nil || rep.Header.RCode != dns.RCodeNoError {
			return "", fmt.Errorf("%s pre-reload DoT #%d: rcode=%s err=%w", label, i, rep.Header.RCode, err)
		}
	}

	// 4. Open persistent DoQ QUIC connection (ALPN "doq").
	doqConn, err := dialDoQ(ctx, t.doqAddr, t.tlsHost, t.caPool)
	if err != nil {
		return "", fmt.Errorf("%s dial persistent DoQ: %w", label, err)
	}
	defer func() { _ = doqConn.CloseWithError(0, "done") }()
	doqBeforeFP := certSHA256Fingerprint(doqConn.ConnectionState().TLS.PeerCertificates[0])
	if doqBeforeFP != httpsBeforeFP {
		return "", fmt.Errorf("%s pre-reload DoQ fp=%s != HTTPS fp=%s", label, doqBeforeFP, httpsBeforeFP)
	}
	for i := range 3 {
		qctx, qcancel := context.WithTimeout(ctx, 5*time.Second)
		rep, err := sendDoQQuery(qctx, doqConn, qWire)
		qcancel()
		if err != nil || rep.Header.RCode != dns.RCodeNoError {
			return "", fmt.Errorf("%s pre-reload DoQ #%d: rcode=%s err=%w", label, i, rep.Header.RCode, err)
		}
	}

	// 5. Trigger certificate swap (API upload or CSR completion).
	newFP, err := rotateFn()
	if err != nil {
		return "", err
	}
	if newFP == "" || newFP == httpsBeforeFP {
		return "", fmt.Errorf("%s rotateFn returned unchanged/empty fingerprint %q (before=%q)", label, newFP, httpsBeforeFP)
	}

	// 6. Prove NEW connections on HTTPS, DoH, DoT, and DoQ all immediately serve newFP!
	if err := verifyTLSEndpointsFingerprint(ctx, t, newFP); err != nil {
		return "", fmt.Errorf("%s verify new endpoints: %w", label, err)
	}

	// 7. Prove ALL 4 pre-existing persistent connections stayed alive with 0 drops and 0 reconnects!
	for i := range 5 {
		st, reused, newHS, _, err := doStatusWithTrace(ctx, httpsClient, statusURL, t.bearerToken)
		if err != nil || st != http.StatusOK || !reused || newHS {
			return "", fmt.Errorf("%s post-reload existing HTTPS #%d dropped/reconnected: status=%d reused=%t newHS=%t err=%w",
				label, i, st, reused, newHS, err)
		}
	}
	for i := range 5 {
		st, msg, reused, newHS, _, err := doDoHWithTrace(ctx, dohClient, t.dohURL, qWire)
		if err != nil || st != http.StatusOK || msg.Header.RCode != dns.RCodeNoError || !reused || newHS {
			return "", fmt.Errorf("%s post-reload existing DoH #%d dropped/reconnected: status=%d rcode=%s reused=%t newHS=%t err=%w",
				label, i, st, msg.Header.RCode, reused, newHS, err)
		}
		vals, _ := extractAnswerValues(&msg, dns.TypeA)
		if !slices.Contains(vals, t.wantIP) {
			return "", fmt.Errorf("%s post-reload existing DoH #%d vals=%v want %s", label, i, vals, t.wantIP)
		}
	}
	for i := range 5 {
		rep, err := sendFramedDNS(dotConn, qWire, 5*time.Second)
		if err != nil || rep.Header.RCode != dns.RCodeNoError {
			return "", fmt.Errorf("%s post-reload existing DoT #%d failed (connection dropped!): rcode=%s err=%w",
				label, i, rep.Header.RCode, err)
		}
		vals, _ := extractAnswerValues(&rep, dns.TypeA)
		if !slices.Contains(vals, t.wantIP) {
			return "", fmt.Errorf("%s post-reload existing DoT #%d vals=%v want %s", label, i, vals, t.wantIP)
		}
	}
	if certSHA256Fingerprint(dotConn.ConnectionState().PeerCertificates[0]) != dotBeforeFP {
		return "", fmt.Errorf("%s existing DoT cert unexpectedly changed", label)
	}
	for i := range 5 {
		qctx, qcancel := context.WithTimeout(ctx, 5*time.Second)
		rep, err := sendDoQQuery(qctx, doqConn, qWire)
		qcancel()
		if err != nil || rep.Header.RCode != dns.RCodeNoError {
			return "", fmt.Errorf("%s post-reload existing DoQ #%d failed (connection dropped!): rcode=%s err=%w",
				label, i, rep.Header.RCode, err)
		}
		vals, _ := extractAnswerValues(&rep, dns.TypeA)
		if !slices.Contains(vals, t.wantIP) {
			return "", fmt.Errorf("%s post-reload existing DoQ #%d vals=%v want %s", label, i, vals, t.wantIP)
		}
	}
	if certSHA256Fingerprint(doqConn.ConnectionState().TLS.PeerCertificates[0]) != doqBeforeFP {
		return "", fmt.Errorf("%s existing DoQ cert unexpectedly changed", label)
	}

	_, _ = fmt.Fprintf(out, "keys [tls-%s]: hot-reload %s.. -> %s.. succeeded across HTTPS, DoH, DoT, and DoQ with 0 dropped persistent connections\n",
		label, httpsBeforeFP[:12], newFP[:12])
	return newFP, nil
}

// verifyTLSEndpointsFingerprint dials fresh HTTPS, DoH, DoT, and DoQ connections and confirms all 4
// negotiate the exact SHA-256 certificate fingerprint wantFP and answer validly.
func verifyTLSEndpointsFingerprint(ctx context.Context, t tlsHotReloadTargets, wantFP string) error {
	qWire, err := buildDNSQuery(0x7099, t.queryName, dns.TypeA, true)
	if err != nil {
		return err
	}

	// 1. Fresh HTTPS.
	freshHTTPS, trHTTPS := newKeepAliveClient(t.caPool, t.tlsHost)
	defer trHTTPS.CloseIdleConnections()
	st, _, _, fpHTTPS, err := doStatusWithTrace(ctx, freshHTTPS, t.httpsBaseURL+"/api/v1/status", t.bearerToken)
	if err != nil || st != http.StatusOK || fpHTTPS != wantFP {
		return fmt.Errorf("fresh HTTPS: status=%d fp=%q (want %q) err=%w", st, fpHTTPS, wantFP, err)
	}

	// 2. Fresh DoH.
	freshDoH, trDoH := newKeepAliveClient(t.caPool, t.tlsHost)
	defer trDoH.CloseIdleConnections()
	st, msg, _, _, fpDoH, err := doDoHWithTrace(ctx, freshDoH, t.dohURL, qWire)
	if err != nil || st != http.StatusOK || msg.Header.RCode != dns.RCodeNoError || fpDoH != wantFP {
		return fmt.Errorf("fresh DoH: status=%d rcode=%s fp=%q (want %q) err=%w", st, msg.Header.RCode, fpDoH, wantFP, err)
	}
	if vals, _ := extractAnswerValues(&msg, dns.TypeA); !slices.Contains(vals, t.wantIP) {
		return fmt.Errorf("fresh DoH vals=%v want %s", vals, t.wantIP)
	}

	// 3. Fresh DoT.
	dotConn, err := dialTLS(ctx, t.dotAddr, t.tlsHost, t.caPool, []string{"dot"})
	if err != nil {
		return fmt.Errorf("fresh DoT dial: %w", err)
	}
	defer func() { _ = dotConn.Close() }()
	fpDoT := certSHA256Fingerprint(dotConn.ConnectionState().PeerCertificates[0])
	if fpDoT != wantFP {
		return fmt.Errorf("fresh DoT fp=%q (want %q)", fpDoT, wantFP)
	}
	repDoT, err := sendFramedDNS(dotConn, qWire, 5*time.Second)
	if err != nil || repDoT.Header.RCode != dns.RCodeNoError {
		return fmt.Errorf("fresh DoT query: rcode=%s err=%w", repDoT.Header.RCode, err)
	}
	if vals, _ := extractAnswerValues(&repDoT, dns.TypeA); !slices.Contains(vals, t.wantIP) {
		return fmt.Errorf("fresh DoT vals=%v want %s", vals, t.wantIP)
	}

	// 4. Fresh DoQ.
	doqConn, err := dialDoQ(ctx, t.doqAddr, t.tlsHost, t.caPool)
	if err != nil {
		return fmt.Errorf("fresh DoQ dial: %w", err)
	}
	defer func() { _ = doqConn.CloseWithError(0, "done") }()
	fpDoQ := certSHA256Fingerprint(doqConn.ConnectionState().TLS.PeerCertificates[0])
	if fpDoQ != wantFP {
		return fmt.Errorf("fresh DoQ fp=%q (want %q)", fpDoQ, wantFP)
	}
	qctx, qcancel := context.WithTimeout(ctx, 5*time.Second)
	repDoQ, err := sendDoQQuery(qctx, doqConn, qWire)
	qcancel()
	if err != nil || repDoQ.Header.RCode != dns.RCodeNoError {
		return fmt.Errorf("fresh DoQ query: rcode=%s err=%w", repDoQ.Header.RCode, err)
	}
	if vals, _ := extractAnswerValues(&repDoQ, dns.TypeA); !slices.Contains(vals, t.wantIP) {
		return fmt.Errorf("fresh DoQ vals=%v want %s", vals, t.wantIP)
	}
	return nil
}
