package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

const (
	dotDohZone        = "dotdoh.test"
	dotDohZoneFQDN    = "dotdoh.test."
	dotDohDefaultIP   = "192.0.2.1"
	dotDohNetCorpIP   = "198.51.100.11"
	dotDohGeoBRIP     = "203.0.113.22"
	unhostedQueryName = "www.unhosted.invalid."
)

// setupDotDoh provisions dotdoh.test (NSEC3 DNSSEC), 2 views (net-corp + geo-br), and enables query logging.
func setupDotDoh(ctx context.Context, baseURL, dnsAddr, caFile, bootPass, permPass string, out io.Writer) error {
	caPool, err := loadCAPool(caFile)
	if err != nil {
		return err
	}
	cli := newAPIClient(caPool, 15*time.Second)
	cookie, err := cli.rotateBootstrapPassword(ctx, baseURL, "admin", bootPass, permPass)
	if err != nil {
		return fmt.Errorf("bootstrap admin: %w", err)
	}

	// Create zone.
	code, raw, _, err := cli.doJSON(ctx, http.MethodPost, baseURL+"/api/v1/zones", cookie, nil, map[string]any{
		"names":       []string{dotDohZone},
		"contact":     "hostmaster." + dotDohZone + ".",
		"nameservers": []string{"ns1." + dotDohZone + ".", "ns2." + dotDohZone + "."},
	})
	if err != nil || code != http.StatusCreated {
		return fmtOptionalErr(fmt.Sprintf("create zone %s: status=%d body=%s", dotDohZone, code, raw), err)
	}

	// Default records.
	for _, r := range []struct {
		name, typ string
		vals      []string
	}{
		{"www", "A", []string{dotDohDefaultIP}},
		{"v6", "AAAA", []string{"2001:db8::1"}},
		{"note", "TXT", []string{`"dotdoh-default"`}},
	} {
		if err := putRRset(ctx, cli, baseURL, cookie, dotDohZone, "", r.name, r.typ, r.vals); err != nil {
			return err
		}
	}

	// Enable DNSSEC NSEC3.
	code, raw, hdr, err := cli.doJSON(ctx, http.MethodGet, baseURL+"/api/v1/zones/"+dotDohZone+"/dnssec", cookie, nil, nil)
	if err != nil || code != http.StatusOK {
		return fmtOptionalErr(fmt.Sprintf("GET dnssec: status=%d body=%s", code, raw), err)
	}
	code, raw, _, err = cli.doJSON(ctx, http.MethodPost, baseURL+"/api/v1/zones/"+dotDohZone+"/dnssec/enable", cookie,
		map[string]string{"If-Match": hdr.Get("ETag")}, map[string]any{})
	if err != nil || code != http.StatusOK {
		return fmtOptionalErr(fmt.Sprintf("enable dnssec: status=%d body=%s", code, raw), err)
	}

	// Create 2 named views: net-corp (CIDR) and geo-br (MMDB country).
	for _, v := range []struct {
		payload map[string]any
		name    string
		wwwIP   string
	}{
		{map[string]any{"name": "net-corp", "priority": 10, "networks": []string{"198.51.100.0/24"}}, "net-corp", dotDohNetCorpIP},
		{map[string]any{"name": "geo-br", "priority": 20, "countries": []string{"BR"}}, "geo-br", dotDohGeoBRIP},
	} {
		code, raw, _, err := cli.doJSON(ctx, http.MethodPost, baseURL+"/api/v1/zones/"+dotDohZone+"/views", cookie, nil, v.payload)
		if err != nil || code != http.StatusCreated {
			return fmtOptionalErr(fmt.Sprintf("create view %s: status=%d body=%s", v.name, code, raw), err)
		}
		if err := putRRset(ctx, cli, baseURL, cookie, dotDohZone, v.name, "www", "A", []string{v.wwwIP}); err != nil {
			return err
		}
	}

	// Enable global query logging so query.log records transport and view.
	code, raw, _, err = cli.doJSON(ctx, http.MethodGet, baseURL+"/api/v1/query-log", cookie, nil, nil)
	if err != nil || code != http.StatusOK {
		return fmtOptionalErr(fmt.Sprintf("GET query-log: status=%d body=%s", code, raw), err)
	}
	var ql struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(raw, &ql); err != nil {
		return err
	}
	code, raw, _, err = cli.doJSON(ctx, http.MethodPut, baseURL+"/api/v1/query-log", cookie,
		map[string]string{"If-Match": `"` + ql.Version + `"`},
		map[string]any{"enabled": true, "hours": 1})
	if err != nil || code != http.StatusOK {
		return fmtOptionalErr(fmt.Sprintf("enable query-log: status=%d body=%s", code, raw), err)
	}

	// Wait for DNSSEC signatures to become live.
	if err := waitSignedUDP(ctx, dnsAddr, "www."+dotDohZoneFQDN, dotDohDefaultIP, 15*time.Second); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(out, "dotdoh [setup]: provisioned signed dotdoh.test with net-corp & geo-br views and query logging")
	return nil
}

func putRRset(ctx context.Context, cli *apiClient, baseURL, cookie, zone, view, name, typ string, values []string) error {
	u := fmt.Sprintf("%s/api/v1/zones/%s/rrsets/%s/%s", baseURL, zone, name, typ)
	if view != "" {
		u += "?view=" + view
	}
	code, raw, _, err := cli.doJSON(ctx, http.MethodPut, u, cookie,
		map[string]string{"If-None-Match": "*"},
		map[string]any{"ttl": 300, "records": values})
	if err != nil || (code != http.StatusCreated && code != http.StatusOK) {
		return fmtOptionalErr(fmt.Sprintf("put %s: status=%d body=%s", u, code, raw), err)
	}
	return nil
}

func waitSignedUDP(ctx context.Context, dnsAddr, qname, wantIP string, timeout time.Duration) error {
	wire, err := buildDNSQuery(0x1111, qname, dns.TypeA, true)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		rep, err := exchangeUDP(ctx, dnsAddr, wire)
		switch {
		case err != nil:
			lastErr = err
		case rep.Header.RCode != dns.RCodeNoError:
			lastErr = fmt.Errorf("rcode=%s", rep.Header.RCode)
		default:
			vals, hasSig := extractAnswerValues(&rep, dns.TypeA)
			if slices.Contains(vals, wantIP) && hasSig {
				return nil
			}
			lastErr = fmt.Errorf("vals=%v hasSig=%v", vals, hasSig)
		}
		time.Sleep(150 * time.Millisecond)
	}
	return fmtOptionalErr(fmt.Sprintf("waitSignedUDP(%s)", qname), lastErr)
}

type clientCheckOptions struct {
	serverHost    string
	dnsPort       int
	httpPort      int
	httpsPort     int
	dotPort       int
	proxyHost     string
	proxyNetPort  int
	proxyGeoPort  int
	proxyDefPort  int
	caFile        string
	serverTLSHost string
	proxyTLSHost  string
}

// checkClients executes Scenarios 1 & 2 (specs/018:12-13, 18-21, 35):
//   - BIND 9 dig and Knot kdig across UDP, TCP, DoT, DoH POST, DoH GET (equivalent signed answers + REFUSED)
//   - TLS 1.1 rejection on DoT and HTTPS/DoH
//   - Plain HTTP 403 refusal on /dns-query (direct and with forged X-Forwarded-Proto)
//   - DoH behind trusted TLS reverse proxy selecting CIDR view (net-corp), MMDB country view (geo-br), and default
//   - Forged X-Forwarded-For ignored on direct HTTPS DoH
func checkClients(ctx context.Context, opts clientCheckOptions, out io.Writer) error {
	caPool, err := loadCAPool(opts.caFile)
	if err != nil {
		return err
	}

	// 1a. Both independent clients (BIND dig + Knot kdig) across all 5 transports.
	transports := []struct {
		mode string
		port int
	}{
		{"udp", opts.dnsPort},
		{"tcp", opts.dnsPort},
		{"dot", opts.dotPort},
		{"doh-post", opts.httpsPort},
		{"doh-get", opts.httpsPort},
	}
	for _, tool := range []string{"dig", "kdig"} {
		for _, tr := range transports {
			res, raw, err := runClientQuery(ctx, tool, tr.mode, opts.serverHost, tr.port, opts.serverTLSHost, opts.caFile, "www."+dotDohZoneFQDN, "A", true)
			if err != nil {
				return err
			}
			if res.RCode != "NOERROR" || !res.AA || !res.HasRRSIG || !slices.Equal(res.Answers, []string{dotDohDefaultIP}) {
				return fmt.Errorf("%s %s www.%s: got rcode=%s aa=%v rrsig=%v answers=%v (want NOERROR aa=true rrsig=true [%s])\n%s",
					tool, tr.mode, dotDohZoneFQDN, res.RCode, res.AA, res.HasRRSIG, res.Answers, dotDohDefaultIP, raw)
			}

			ref, rawRef, err := runClientQuery(ctx, tool, tr.mode, opts.serverHost, tr.port, opts.serverTLSHost, opts.caFile, unhostedQueryName, "A", false)
			if err != nil {
				return err
			}
			if ref.RCode != "REFUSED" {
				return fmt.Errorf("%s %s %s: got rcode=%s (want REFUSED)\n%s", tool, tr.mode, unhostedQueryName, ref.RCode, rawRef)
			}
		}
	}
	_, _ = fmt.Fprintln(out, "dotdoh [clients]: BIND dig and Knot kdig matched across UDP, TCP, DoT, DoH POST, and DoH GET (signed + REFUSED)")

	// 1b. TLS 1.1 rejected on both DoT and HTTPS/DoH ports (specs/018:19).
	for _, target := range []struct {
		label string
		addr  string
	}{
		{"DoT", net.JoinHostPort(opts.serverHost, fmt.Sprintf("%d", opts.dotPort))},
		{"HTTPS/DoH", net.JoinHostPort(opts.serverHost, fmt.Sprintf("%d", opts.httpsPort))},
	} {
		if err := assertTLS11Rejected(ctx, target.addr, opts.serverTLSHost, caPool); err != nil {
			return fmt.Errorf("%s TLS 1.1 check: %w", target.label, err)
		}
	}
	_, _ = fmt.Fprintln(out, "dotdoh [tls]: rejected TLS 1.1 on both DoT and HTTPS/DoH ports")

	// 1c. Plain HTTP /dns-query refused with 403 outside loopback and trusted proxy (specs/018:20).
	plainURL := fmt.Sprintf("http://%s:%d/dns-query", opts.serverHost, opts.httpPort)
	qWire, err := buildDNSQuery(0x2222, "www."+dotDohZoneFQDN, dns.TypeA, true)
	if err != nil {
		return err
	}
	plainClient := &http.Client{Timeout: 5 * time.Second}
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		for _, hdrs := range []map[string]string{nil, {"X-Forwarded-Proto": "https", "X-Forwarded-For": "198.51.100.50"}} {
			status, _, _, err := exchangeDoH(ctx, plainClient, plainURL, method, qWire, hdrs)
			if err != nil {
				return fmt.Errorf("plain HTTP DoH %s hdrs=%v: %w", method, hdrs, err)
			}
			if status != http.StatusForbidden {
				return fmt.Errorf("plain HTTP DoH %s hdrs=%v: status=%d (want 403)", method, hdrs, status)
			}
		}
	}
	_, _ = fmt.Fprintln(out, "dotdoh [http]: plain HTTP /dns-query refused with 403 (direct and forged X-Forwarded-Proto)")

	// 2a. Both dig and kdig behind trusted TLS reverse proxy receive CIDR view, MMDB country view, and default view.
	proxyCases := []struct {
		label  string
		port   int
		wantIP string
	}{
		{"net-corp (CIDR)", opts.proxyNetPort, dotDohNetCorpIP},
		{"geo-br (MMDB)", opts.proxyGeoPort, dotDohGeoBRIP},
		{"default", opts.proxyDefPort, dotDohDefaultIP},
	}
	for _, tool := range []string{"dig", "kdig"} {
		for _, mode := range []string{"doh-post", "doh-get"} {
			for _, pc := range proxyCases {
				res, raw, err := runClientQuery(ctx, tool, mode, opts.proxyHost, pc.port, opts.proxyTLSHost, opts.caFile, "www."+dotDohZoneFQDN, "A", true)
				if err != nil {
					return fmt.Errorf("proxy %s %s %s: %w", tool, mode, pc.label, err)
				}
				if res.RCode != "NOERROR" || !res.HasRRSIG || !slices.Equal(res.Answers, []string{pc.wantIP}) {
					return fmt.Errorf("proxy %s %s %s: got rcode=%s rrsig=%v answers=%v (want [%s])\n%s",
						tool, mode, pc.label, res.RCode, res.HasRRSIG, res.Answers, pc.wantIP, raw)
				}
			}
		}
	}
	_, _ = fmt.Fprintln(out, "dotdoh [proxy-views]: BIND dig and Knot kdig (POST & GET) selected net-corp, geo-br (MMDB), and default via trusted proxy X-Forwarded-For")

	// 2b. Forged X-Forwarded-For on direct HTTPS DoH must be ignored (must stay on default view).
	directHTTPSClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: caPool, ServerName: opts.serverTLSHost},
		},
	}
	directURL := fmt.Sprintf("https://%s:%d/dns-query", opts.serverHost, opts.httpsPort)
	for _, spoofIP := range []string{"198.51.100.50", "203.0.113.77"} {
		for _, method := range []string{http.MethodPost, http.MethodGet} {
			status, msg, _, err := exchangeDoH(ctx, directHTTPSClient, directURL, method, qWire, map[string]string{
				"X-Forwarded-For": spoofIP,
			})
			if err != nil || status != http.StatusOK {
				return fmtOptionalErr(fmt.Sprintf("direct forged XFF %s %s: status=%d", method, spoofIP, status), err)
			}
			vals, _ := extractAnswerValues(&msg, dns.TypeA)
			if !slices.Equal(vals, []string{dotDohDefaultIP}) {
				return fmt.Errorf("direct forged XFF %s %s was honored! got=%v want=[%s]", method, spoofIP, vals, dotDohDefaultIP)
			}
		}
	}
	_, _ = fmt.Fprintln(out, "dotdoh [proxy-views]: forged X-Forwarded-For ignored on direct HTTPS DoH")
	return nil
}

func dialTLSContext(ctx context.Context, addr string, timeout time.Duration, cfg *tls.Config) (*tls.Conn, error) {
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: timeout},
		Config:    cfg,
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

func assertTLS11Rejected(ctx context.Context, addr, serverName string, caPool *x509.CertPool) error {
	tlsCfg := &tls.Config{ //nolint:gosec // G402: intentionally testing TLS 1.1 rejection
		MinVersion: tls.VersionTLS11,
		MaxVersion: tls.VersionTLS11,
		RootCAs:    caPool,
		ServerName: serverName,
	}
	conn, err := dialTLSContext(ctx, addr, 5*time.Second, tlsCfg)
	if err == nil {
		_ = conn.Close()
		return fmt.Errorf("TLS 1.1 handshake unexpectedly succeeded against %s", addr)
	}
	return nil
}

// runCertRotation proves specs/018:36: replacing cert.pem/key.pem + SIGHUP does NOT drop already-open
// persistent DoT or keep-alive HTTPS/DoH connections while new connections immediately see the new serial.
func runCertRotation(ctx context.Context, dotAddr, dohURL, tlsHost, caFile, readyFile, rotatedFile string, out io.Writer) error {
	caPool, err := loadCAPool(caFile)
	if err != nil {
		return err
	}
	qWire, err := buildDNSQuery(0x3333, "www."+dotDohZoneFQDN, dns.TypeA, true)
	if err != nil {
		return err
	}

	// 1. Open persistent DoT connection and verify initial certificate serial (1001).
	dotTLS := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    caPool,
		ServerName: tlsHost,
		NextProtos: []string{"dot"},
	}
	dotConn, err := dialTLSContext(ctx, dotAddr, 5*time.Second, dotTLS)
	if err != nil {
		return fmt.Errorf("dial persistent DoT: %w", err)
	}
	defer func() { _ = dotConn.Close() }()
	dotSerialBefore := dotConn.ConnectionState().PeerCertificates[0].SerialNumber
	if dotSerialBefore.Cmp(big.NewInt(serialV1)) != 0 {
		return fmt.Errorf("initial DoT cert serial=%s (want %d)", dotSerialBefore, serialV1)
	}
	for i := range 5 {
		rep, err := sendFramedDNS(dotConn, qWire, 5*time.Second)
		if err != nil || rep.Header.RCode != dns.RCodeNoError {
			return fmtOptionalErr(fmt.Sprintf("pre-rotation DoT query #%d: rcode=%s", i, rep.Header.RCode), err)
		}
	}

	// 2. Open persistent HTTPS/DoH keep-alive connection (HTTP/1.1 with MaxConnsPerHost=1) and verify serial 1001.
	keepAliveTransport := &http.Transport{
		MaxIdleConns:        1,
		MaxIdleConnsPerHost: 1,
		MaxConnsPerHost:     1,
		IdleConnTimeout:     60 * time.Second,
		ForceAttemptHTTP2:   false,
		TLSNextProto:        map[string]func(string, *tls.Conn) http.RoundTripper{},
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    caPool,
			ServerName: tlsHost,
		},
	}
	defer keepAliveTransport.CloseIdleConnections()
	keepAliveClient := &http.Client{Timeout: 5 * time.Second, Transport: keepAliveTransport}

	var dohSerialBefore *big.Int
	for i := range 5 {
		method := http.MethodPost
		if i%2 == 1 {
			method = http.MethodGet
		}
		var reused bool
		traceCtx := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) {
				reused = info.Reused
			},
			TLSHandshakeDone: func(cs tls.ConnectionState, err error) {
				if err == nil && len(cs.PeerCertificates) > 0 {
					dohSerialBefore = cs.PeerCertificates[0].SerialNumber
				}
			},
		})
		status, msg, _, err := exchangeDoH(traceCtx, keepAliveClient, dohURL, method, qWire, nil)
		if err != nil || status != http.StatusOK || msg.Header.RCode != dns.RCodeNoError {
			return fmtOptionalErr(fmt.Sprintf("pre-rotation DoH #%d: status=%d rcode=%s", i, status, msg.Header.RCode), err)
		}
		if i > 0 && !reused {
			return fmt.Errorf("pre-rotation DoH #%d did not reuse keep-alive connection", i)
		}
	}
	if dohSerialBefore == nil || dohSerialBefore.Cmp(big.NewInt(serialV1)) != 0 {
		return fmt.Errorf("initial HTTPS/DoH cert serial=%v (want %d)", dohSerialBefore, serialV1)
	}

	// 3. Signal orchestrator to atomically rotate cert.pem/key.pem to serial 2002 + SIGHUP.
	if err := os.WriteFile(readyFile, []byte("ready\n"), 0o644); err != nil { //nolint:gosec // G306: sync marker file
		return err
	}
	waitDeadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(waitDeadline) {
		if _, err := os.Stat(rotatedFile); err == nil { //nolint:gosec // G703: explicit sync marker path
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if _, err := os.Stat(rotatedFile); err != nil { //nolint:gosec // G703: explicit sync marker path
		return fmt.Errorf("timed out waiting for %s", rotatedFile)
	}

	// 4. Verify NEW DoT and HTTPS/DoH connections immediately negotiate serial 2002 and answer queries.
	if err := waitNewCertSerialDoT(ctx, dotAddr, dotTLS, qWire, serialV2, 10*time.Second); err != nil {
		return fmt.Errorf("new DoT connection after rotation: %w", err)
	}
	if err := waitNewCertSerialDoH(ctx, dohURL, tlsHost, caPool, qWire, serialV2, 10*time.Second); err != nil {
		return fmt.Errorf("new HTTPS/DoH connection after rotation: %w", err)
	}

	// 5. Verify EXISTING open DoT connection continues serving 10 queries with 0 errors and original serial 1001.
	for i := range 10 {
		rep, err := sendFramedDNS(dotConn, qWire, 5*time.Second)
		if err != nil || rep.Header.RCode != dns.RCodeNoError {
			return fmtOptionalErr(fmt.Sprintf("post-rotation existing DoT query #%d failed (connection dropped!): rcode=%s", i, rep.Header.RCode), err)
		}
		vals, _ := extractAnswerValues(&rep, dns.TypeA)
		if !slices.Equal(vals, []string{dotDohDefaultIP}) {
			return fmt.Errorf("post-rotation existing DoT query #%d: vals=%v want=[%s]", i, vals, dotDohDefaultIP)
		}
	}
	if dotConn.ConnectionState().PeerCertificates[0].SerialNumber.Cmp(big.NewInt(serialV1)) != 0 {
		return errors.New("existing DoT connection serial unexpectedly changed")
	}

	// 6. Verify EXISTING open HTTPS/DoH keep-alive connection continues serving 10 queries with Reused=true and 0 errors.
	for i := range 10 {
		method := http.MethodPost
		if i%2 == 1 {
			method = http.MethodGet
		}
		reused := false
		newHandshake := false
		traceCtx := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) {
				reused = info.Reused
			},
			TLSHandshakeStart: func() {
				newHandshake = true
			},
		})
		status, msg, _, err := exchangeDoH(traceCtx, keepAliveClient, dohURL, method, qWire, nil)
		if err != nil || status != http.StatusOK || msg.Header.RCode != dns.RCodeNoError {
			return fmtOptionalErr(fmt.Sprintf("post-rotation existing DoH #%d failed: status=%d rcode=%s", i, status, msg.Header.RCode), err)
		}
		if !reused || newHandshake {
			return fmt.Errorf("post-rotation existing DoH #%d reconnected (reused=%v newHandshake=%v): keep-alive connection was dropped",
				i, reused, newHandshake)
		}
	}

	_, _ = fmt.Fprintf(out, "dotdoh [cert-rotate]: live rotation %d -> %d succeeded with 0 dropped queries on persistent DoT & HTTPS/DoH connections\n",
		serialV1, serialV2)
	return nil
}

func waitNewCertSerialDoT(ctx context.Context, dotAddr string, tlsCfg *tls.Config, qWire []byte, wantSerial int64, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var lastSerial string
	var lastErr error
	for time.Now().Before(deadline) {
		c, err := dialTLSContext(ctx, dotAddr, 3*time.Second, tlsCfg)
		if err != nil {
			lastErr = err
			time.Sleep(150 * time.Millisecond)
			continue
		}
		serial := c.ConnectionState().PeerCertificates[0].SerialNumber
		lastSerial = serial.String()
		if serial.Cmp(big.NewInt(wantSerial)) == 0 {
			rep, qerr := sendFramedDNS(c, qWire, 3*time.Second)
			_ = c.Close()
			if qerr != nil {
				return fmt.Errorf("query on new DoT cert failed: %w", qerr)
			}
			if rep.Header.RCode != dns.RCodeNoError {
				return fmt.Errorf("query on new DoT cert failed: rcode=%s", rep.Header.RCode)
			}
			return nil
		}
		_ = c.Close()
		time.Sleep(150 * time.Millisecond)
	}
	return fmtOptionalErr(fmt.Sprintf("last serial=%s (want %d)", lastSerial, wantSerial), lastErr)
}

func waitNewCertSerialDoH(ctx context.Context, dohURL, tlsHost string, caPool *x509.CertPool, qWire []byte, wantSerial int64, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var lastSerial string
	var lastErr error
	for time.Now().Before(deadline) {
		tr := &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    caPool,
				ServerName: tlsHost,
			},
		}
		cli := &http.Client{Timeout: 3 * time.Second, Transport: tr}
		var serial *big.Int
		tctx := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
			TLSHandshakeDone: func(cs tls.ConnectionState, err error) {
				if err == nil && len(cs.PeerCertificates) > 0 {
					serial = cs.PeerCertificates[0].SerialNumber
				}
			},
		})
		status, msg, _, err := exchangeDoH(tctx, cli, dohURL, http.MethodPost, qWire, nil)
		tr.CloseIdleConnections()
		if err != nil {
			lastErr = err
			time.Sleep(150 * time.Millisecond)
			continue
		}
		if serial != nil {
			lastSerial = serial.String()
			if serial.Cmp(big.NewInt(wantSerial)) == 0 && status == http.StatusOK && msg.Header.RCode == dns.RCodeNoError {
				return nil
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	return fmtOptionalErr(fmt.Sprintf("last serial=%s (want %d)", lastSerial, wantSerial), lastErr)
}

func fmtOptionalErr(msg string, err error) error {
	if err != nil {
		return fmt.Errorf("%s: %w", msg, err)
	}
	return errors.New(msg)
}

// checkMetrics verifies /metrics exposes udns_dns_answers_total and udns_dns_answer_seconds for dot and doh (specs/018).
func checkMetrics(ctx context.Context, metricsURL string, out io.Writer) error {
	body, err := fetchMetrics(ctx, metricsURL)
	if err != nil {
		return err
	}
	for _, tr := range []string{"udp", "tcp", "dot", "doh"} {
		lbl := fmt.Sprintf(`transport="%s"`, tr)
		ans, ok := parseMetricSum(body, "udns_dns_answers_total", lbl)
		if !ok || ans <= 0 {
			return fmt.Errorf("/metrics missing positive udns_dns_answers_total{%s} (got %.0f, ok=%v)", lbl, ans, ok)
		}
		cnt, ok := parseMetricSum(body, "udns_dns_answer_seconds_count", lbl)
		if !ok || cnt <= 0 {
			return fmt.Errorf("/metrics missing positive udns_dns_answer_seconds_count{%s} (got %.0f, ok=%v)", lbl, cnt, ok)
		}
	}
	_, _ = fmt.Fprintln(out, "dotdoh [metrics]: verified udns_dns_answers_total and udns_dns_answer_seconds for udp, tcp, dot, and doh")
	return nil
}

func fetchMetrics(ctx context.Context, metricsURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metricsURL+"/metrics", nil) //nolint:gosec // G704: explicit E2E test metrics URL
	if err != nil {
		return "", err
	}
	cli := &http.Client{Timeout: 5 * time.Second}
	resp, err := cli.Do(req) //nolint:gosec // G704: explicit E2E test metrics URL
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET %s/metrics: HTTP %d", metricsURL, resp.StatusCode)
	}
	return string(raw), nil
}

// checkLimits verifies specs/018:22 against a rate-limited server:
//   - DoT per-source rate limit drops excess answers while UDP remains unaffected (isolated limiters)
//   - DoH per-source rate limit returns HTTP 429 with Retry-After
//   - DoT per-source connection limit (50) refuses excess connections and increments udns_dns_tcp_connections_refused_total
func checkLimits(ctx context.Context, dnsAddr, dotAddr, dohURL, metricsURL, tlsHost, caFile string, out io.Writer) error {
	caPool, err := loadCAPool(caFile)
	if err != nil {
		return err
	}
	dotTLS := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    caPool,
		ServerName: tlsHost,
		NextProtos: []string{"dot"},
	}

	// 1. DoT rate limit (isolated from UDP).
	qDoT, err := buildDNSQuery(0x4101, "ratelimit.invalid.", dns.TypeA, false)
	if err != nil {
		return err
	}
	beforeMetrics, err := fetchMetrics(ctx, metricsURL)
	if err != nil {
		return err
	}
	droppedBefore, _ := parseMetricSum(beforeMetrics, "udns_dns_limited_answers_total", `action="dropped"`)

	c, err := dialTLSContext(ctx, dotAddr, 5*time.Second, dotTLS)
	if err != nil {
		return fmt.Errorf("dial DoT for rate-limit: %w", err)
	}
	// Send 15 pipelined identical queries rapidly on the DoT connection (rate limit = 5/s).
	for i := range 15 {
		q, _ := buildDNSQuery(uint16(0x4200+i), "ratelimit.invalid.", dns.TypeA, false)
		framed := make([]byte, 2+len(q))
		framed[0] = byte((len(q) >> 8) & 0xFF)
		framed[1] = byte(len(q) & 0xFF)
		copy(framed[2:], q)
		if _, err := c.Write(framed); err != nil {
			_ = c.Close()
			return fmt.Errorf("write pipelined DoT #%d: %w", i, err)
		}
	}
	// Immediately verify UDP for the same name still answers without being blocked by DoT's limiter.
	udpRep, err := exchangeUDP(ctx, dnsAddr, qDoT)
	if err != nil {
		_ = c.Close()
		return fmt.Errorf("UDP blocked while DoT rate-limited: %w", err)
	}
	if udpRep.Header.Truncated {
		_ = c.Close()
		return errors.New("UDP unexpectedly truncated by DoT rate limit")
	}
	// Drain the answers that did pass on DoT; excess queries must have been dropped.
	dotAnswered := 0
	for range 15 {
		_ = c.SetReadDeadline(time.Now().Add(350 * time.Millisecond))
		var lb [2]byte
		if _, err := io.ReadFull(c, lb[:]); err != nil {
			break
		}
		n := int(lb[0])<<8 | int(lb[1])
		buf := make([]byte, n)
		if _, err := io.ReadFull(c, buf); err != nil {
			break
		}
		dotAnswered++
	}
	_ = c.Close()
	afterDoTMetrics, err := fetchMetrics(ctx, metricsURL)
	if err != nil {
		return err
	}
	droppedAfterDoT, _ := parseMetricSum(afterDoTMetrics, "udns_dns_limited_answers_total", `action="dropped"`)
	if dotAnswered >= 15 || droppedAfterDoT <= droppedBefore {
		return fmt.Errorf("DoT rate limit did not trigger: answered=%d/15 dropped_before=%.0f dropped_after=%.0f",
			dotAnswered, droppedBefore, droppedAfterDoT)
	}
	_, _ = fmt.Fprintf(out, "dotdoh [limits]: DoT rate limit dropped %.0f answers (%d/15 answered) while UDP stayed isolated\n",
		droppedAfterDoT-droppedBefore, dotAnswered)

	// 2. DoH rate limit returns HTTP 429 with Retry-After.
	dohClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: caPool, ServerName: tlsHost},
		},
	}
	got429 := 0
	gotRetryAfter := false
	for i := range 25 {
		q, _ := buildDNSQuery(uint16(0x4300+i), "dohlimit.invalid.", dns.TypeA, false)
		status, _, hdr, err := exchangeDoH(ctx, dohClient, dohURL, http.MethodPost, q, nil)
		if err != nil {
			return fmt.Errorf("DoH rate-limit query #%d: %w", i, err)
		}
		if status == http.StatusTooManyRequests {
			got429++
			if hdr.Get("Retry-After") != "" {
				gotRetryAfter = true
			}
		}
	}
	if got429 == 0 || !gotRetryAfter {
		return fmt.Errorf("DoH rate limit failed: got429=%d retry_after=%v", got429, gotRetryAfter)
	}
	_, _ = fmt.Fprintf(out, "dotdoh [limits]: DoH rate limit returned HTTP 429 (%d/25) with Retry-After\n", got429)

	// 3. DoT per-source connection limit (50): hold 50 connections open, verify extras refused in /metrics.
	refBefore, _ := parseMetricSum(afterDoTMetrics, "udns_dns_tcp_connections_refused_total")
	held := make([]*tls.Conn, 0, 50)
	defer func() {
		for _, hc := range held {
			_ = hc.Close()
		}
	}()
	for i := range 50 {
		hc, err := dialTLSContext(ctx, dotAddr, 5*time.Second, dotTLS)
		if err != nil {
			return fmt.Errorf("open DoT held conn #%d: %w", i, err)
		}
		held = append(held, hc)
	}
	extraRejected := 0
	for range 6 {
		ec, err := dialTLSContext(ctx, dotAddr, 2*time.Second, dotTLS)
		if err != nil {
			extraRejected++
			continue
		}
		// If accepted and immediately aborted before handshake finished, writing/reading must fail.
		_, qerr := sendFramedDNS(ec, qDoT, 1*time.Second)
		_ = ec.Close()
		if qerr != nil {
			extraRejected++
		}
	}
	finalMetrics, err := fetchMetrics(ctx, metricsURL)
	if err != nil {
		return err
	}
	refAfter, _ := parseMetricSum(finalMetrics, "udns_dns_tcp_connections_refused_total")
	if extraRejected == 0 || refAfter <= refBefore {
		return fmt.Errorf("DoT connection limit did not refuse excess connections: rejected=%d/6 refused_before=%.0f refused_after=%.0f",
			extraRejected, refBefore, refAfter)
	}
	_, _ = fmt.Fprintf(out, "dotdoh [limits]: DoT per-source connection limit refused %d/6 excess connections (metric +%.0f)\n",
		extraRejected, refAfter-refBefore)
	return nil
}

// containsAll checks if s contains every substring in subs (used in tests/helpers).
func containsAll(s string, subs ...string) bool {
	for _, sub := range subs {
		if !strings.Contains(s, sub) {
			return false
		}
	}
	return true
}
