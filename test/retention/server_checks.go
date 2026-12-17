package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/backup"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const sessionCookieName = "__Host-udns-session"

func generateTestPKI(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: bind-mounted into test containers
		return err
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	caSerial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          caSerial,
		Subject:               pkix.Name{CommonName: "udns-retention-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o644); err != nil { //nolint:gosec // G306: public test CA
		return err
	}

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	srvSerial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	srvTmpl := &x509.Certificate{
		SerialNumber:          srvSerial,
		Subject:               pkix.Name{CommonName: "ret-srv"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"ret-switch", "ret-stuck", "ret-leak", "localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(srvKey)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "server.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}), 0o644); err != nil { //nolint:gosec // G306: test cert
		return err
	}
	return os.WriteFile(filepath.Join(dir, "server.key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o644) //nolint:gosec // G306: ephemeral test key mounted read-only for user 10001
}

func newHTTPClient(caPath string, timeout time.Duration) (*http.Client, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caPath != "" {
		raw, err := os.ReadFile(caPath) //nolint:gosec // G304: test CA path
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(raw) {
			return nil, fmt.Errorf("parse CA %s failed", caPath)
		}
		tlsCfg.RootCAs = pool
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{TLSClientConfig: tlsCfg},
	}, nil
}

type apiClient struct {
	base string
	http *http.Client
}

func (c *apiClient) doJSON(ctx context.Context, method, pathStr, cookie, token, ifMatch, ifNoneMatch string, body any) (int, []byte, http.Header, error) {
	var br io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, nil, err
		}
		br = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.base, "/")+pathStr, br)
	if err != nil {
		return 0, nil, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	switch {
	case token != "":
		req.Header.Set("Authorization", "Bearer "+token)
	case cookie != "":
		req.Header.Set("Cookie", sessionCookieName+"="+cookie)
		if method != http.MethodGet {
			req.Header.Set("X-UDNS-Request", "web")
		}
	case method != http.MethodGet:
		req.Header.Set("X-UDNS-Request", "web")
	}
	if ifMatch != "" {
		if !strings.HasPrefix(ifMatch, `"`) {
			ifMatch = `"` + ifMatch + `"`
		}
		req.Header.Set("If-Match", ifMatch)
	}
	if ifNoneMatch != "" {
		req.Header.Set("If-None-Match", ifNoneMatch)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	return resp.StatusCode, raw, resp.Header, err
}

func (c *apiClient) signInPermanent(ctx context.Context, user, initPass, permPass string) (string, error) {
	code, raw, hdr, err := c.doJSON(ctx, http.MethodPost, "/api/v1/session", "", "", "", "", map[string]string{
		"username": user,
		"password": initPass,
	})
	if err != nil || code != http.StatusOK {
		return "", fmt.Errorf("sign in %s: status=%d err=%w body=%s", user, code, err, raw)
	}
	cookie := ""
	for _, sc := range hdr.Values("Set-Cookie") {
		if after, ok := strings.CutPrefix(sc, sessionCookieName+"="); ok {
			cookie, _, _ = strings.Cut(after, ";")
			break
		}
	}
	if cookie == "" {
		return "", fmt.Errorf("sign in %s: missing session cookie", user)
	}
	var sess struct {
		MustChangePassword bool `json:"must_change_password"`
	}
	if json.Unmarshal(raw, &sess) == nil && sess.MustChangePassword {
		code, raw, _, err = c.doJSON(ctx, http.MethodPut, "/api/v1/me/password", cookie, "", "", "", map[string]string{
			"current_password": initPass,
			"new_password":     permPass,
		})
		if err != nil || code != http.StatusOK {
			return "", fmt.Errorf("change password %s: status=%d err=%w body=%s", user, code, err, raw)
		}
	}
	return cookie, nil
}

// setSwitchDeadline updates local_switch.until through store.Open/SetSwitch in a stopped
// server's data directory to test real-process restart expiration (specs/014:97).
func setSwitchDeadline(ctx context.Context, dataDir string, delta time.Duration) error {
	st, err := store.Open(ctx, dataDir)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	target := time.Now().UTC().Add(delta)
	updated := 0
	for _, name := range []store.SwitchName{store.SwitchQueryLog, store.SwitchDebug} {
		cur, err := st.GetSwitch(ctx, name)
		if err != nil {
			return err
		}
		if !cur.Enabled {
			continue
		}
		if _, err := st.SetSwitch(ctx, name, cur.Version, true, &target); err != nil {
			return err
		}
		updated++
	}
	if updated == 0 {
		return fmt.Errorf("no enabled switches in %s", dataDir)
	}
	return nil
}

func checkSwitchState(ctx context.Context, apiURL, dnsAddr, caPath, user, pass string, wantEnabled bool, queryName string, out io.Writer) error {
	hc, err := newHTTPClient(caPath, 15*time.Second)
	if err != nil {
		return err
	}
	cli := &apiClient{base: apiURL, http: hc}
	permPass := pass + "-Perm1"
	cookie, err := cli.signInPermanent(ctx, user, permPass, permPass)
	if err != nil {
		cookie, err = cli.signInPermanent(ctx, user, pass, permPass)
		if err != nil {
			return err
		}
	}
	code, raw, _, err := cli.doJSON(ctx, http.MethodGet, "/api/v1/status", cookie, "", "", "", nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("GET /status: status=%d err=%w body=%s", code, err, raw)
	}
	var st struct {
		QueryLog struct {
			Enabled bool `json:"enabled"`
		} `json:"query_log"`
		Debug struct {
			Enabled bool `json:"enabled"`
		} `json:"debug"`
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("decode /status: %w (%s)", err, raw)
	}
	if st.QueryLog.Enabled != wantEnabled || st.Debug.Enabled != wantEnabled {
		return fmt.Errorf("switch state mismatch: query_log=%t debug=%t, want %t (body=%s)",
			st.QueryLog.Enabled, st.Debug.Enabled, wantEnabled, raw)
	}
	if dnsAddr != "" && queryName != "" {
		if _, err := sendSingleDNSQuery(ctx, dnsAddr, queryName); err != nil {
			return fmt.Errorf("DNS probe %s: %w", queryName, err)
		}
	}
	_, _ = fmt.Fprintf(out, "retention: switch status verified (query_log=%t, debug=%t, probe=%s)\n",
		st.QueryLog.Enabled, st.Debug.Enabled, queryName)
	return nil
}

func buildDNSQueryWire(fqdn string) ([]byte, error) {
	name, err := dns.ParseName(fqdn)
	if err != nil {
		return nil, err
	}
	var buf [512]byte
	var b dns.Builder
	b.Reset(buf[:], dns.Header{ID: 0x3344})
	if err := b.AddQuestion(dns.Question{Name: name, Type: dns.TypeA, Class: dns.ClassIN}); err != nil {
		return nil, err
	}
	return b.Finish()
}

func sendSingleDNSQuery(ctx context.Context, addr, fqdn string) (time.Duration, error) {
	wire, err := buildDNSQueryWire(fqdn)
	if err != nil {
		return 0, err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return 0, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	t0 := time.Now()
	if _, err := conn.Write(wire); err != nil {
		return 0, err
	}
	var resp [1500]byte
	if _, err := conn.Read(resp[:]); err != nil {
		return 0, err
	}
	return time.Since(t0), nil
}

// runStuckTCPServer listens on addr and accepts TCP connections without ever reading,
// simulating a stalled remote syslog destination (specs/014:94).
func runStuckTCPServer(ctx context.Context, addr string) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	defer func() { _ = ln.Close() }()
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	var conns []net.Conn
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetReadBuffer(4096)
		}
		conns = append(conns, c)
	}
}

// runStuckFlood floods a server whose file & syslog-remote destinations are stuck while firing
// 20 real security events (failed logins), verifying fast DNS latency, counted drops, and zero
// security-queue drops (specs/014:94-95).
func runStuckFlood(ctx context.Context, apiURL, dnsAddr, metricsURL, caPath string, totalQueries int, out io.Writer) error {
	wire, err := buildDNSQueryWire("flood.stuck.test.")
	if err != nil {
		return err
	}
	hc, err := newHTTPClient(caPath, 10*time.Second)
	if err != nil {
		return err
	}
	cli := &apiClient{base: apiURL, http: hc}

	const workers = 8
	perWorker := max(totalQueries/workers, 1)
	var (
		wg        sync.WaitGroup
		errCount  atomic.Int64
		latMu     sync.Mutex
		latencies = make([]time.Duration, 0, totalQueries/10+16)
		secDone   = make(chan error, 1)
	)

	// Concurrently trigger 20 security events (failed logins) right in the middle of the DNS flood.
	go func() {
		time.Sleep(150 * time.Millisecond)
		for i := 1; i <= 20; i++ {
			user := fmt.Sprintf("sec-canary-%02d", i)
			code, _, _, cerr := cli.doJSON(ctx, http.MethodPost, "/api/v1/session", "", "", "", "", map[string]string{
				"username": user,
				"password": "WrongPassword-FloodCheck!",
			})
			if cerr != nil {
				secDone <- fmt.Errorf("security event %s failed: %w", user, cerr)
				return
			}
			if code != http.StatusUnauthorized && code != http.StatusTooManyRequests {
				secDone <- fmt.Errorf("security event %s got HTTP %d, want 401", user, code)
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		secDone <- nil
	}()

	start := time.Now()
	for w := range workers {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			var d net.Dialer
			conn, derr := d.DialContext(ctx, "udp", dnsAddr)
			if derr != nil {
				errCount.Add(int64(perWorker))
				return
			}
			defer func() { _ = conn.Close() }()
			localWire := append([]byte(nil), wire...)
			var resp [1500]byte
			localLats := make([]time.Duration, 0, perWorker/10+4)
			for i := range perWorker {
				binary.BigEndian.PutUint16(localWire[:2], uint16((workerID*4096+i)&0xffff))
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				t0 := time.Now()
				if _, werr := conn.Write(localWire); werr != nil {
					errCount.Add(1)
					continue
				}
				if _, rerr := conn.Read(resp[:]); rerr != nil {
					errCount.Add(1)
					continue
				}
				if i%10 == 0 {
					localLats = append(localLats, time.Since(t0))
				}
			}
			latMu.Lock()
			latencies = append(latencies, localLats...)
			latMu.Unlock()
		}(w)
	}
	wg.Wait()
	elapsed := time.Since(start)
	if serr := <-secDone; serr != nil {
		return serr
	}

	if errCount.Load() > int64(totalQueries/20) {
		return fmt.Errorf("too many DNS errors during stuck-log flood: %d / %d", errCount.Load(), totalQueries)
	}
	if len(latencies) == 0 {
		return fmt.Errorf("no DNS latency samples recorded")
	}
	slices.Sort(latencies)
	p99 := latencies[(len(latencies)*99)/100]
	if p99 > 50*time.Millisecond {
		return fmt.Errorf("DNS p99 latency under stuck logs was %v (too slow; > 50ms)", p99)
	}

	// Scrape /metrics and verify drops were counted on general/destinations and 0 dropped on security queue.
	metrics, err := scrapeMetrics(ctx, metricsURL)
	if err != nil {
		return err
	}
	genDrop := metrics[`udns_log_queue_dropped_total{queue="general"}`]
	secDrop := metrics[`udns_log_queue_dropped_total{queue="security"}`]
	fileDrop := metrics[`udns_log_destination_dropped_total{destination="file"}`]
	remoteDrop := metrics[`udns_log_destination_dropped_total{destination="syslog-remote"}`]
	fileFail := metrics[`udns_log_destination_failed_total{destination="file"}`]
	remoteFail := metrics[`udns_log_destination_failed_total{destination="syslog-remote"}`]

	if fileDrop+fileFail <= 0 {
		return fmt.Errorf("expected drops/failures counted on stuck file destination, got fileDrop=%v fileFail=%v (gen=%v)",
			fileDrop, fileFail, genDrop)
	}
	if remoteDrop+remoteFail <= 0 {
		return fmt.Errorf("expected drops/failures counted on stuck syslog-remote destination, got remoteDrop=%v remoteFail=%v (gen=%v)",
			remoteDrop, remoteFail, genDrop)
	}
	if secDrop != 0 {
		return fmt.Errorf("security queue dropped %v records during DNS flood (specs/014:95 requires 0)", secDrop)
	}

	_, _ = fmt.Fprintf(out, "retention: stuck-log flood passed (%d queries in %v, p99=%v, dropped: general=%.0f file=%.0f syslog-remote=%.0f, failed: file=%.0f syslog-remote=%.0f, security_dropped=0)\n",
		totalQueries, elapsed.Round(time.Millisecond), p99.Round(time.Microsecond), genDrop, fileDrop, remoteDrop, fileFail, remoteFail)
	return nil
}

func verifySecurityCanaries(logPath string, count int, out io.Writer) error {
	raw, err := os.ReadFile(logPath) //nolint:gosec // G304: test log output file
	if err != nil {
		return err
	}
	found := 0
	for line := range strings.SplitSeq(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var rec struct {
			Type string `json:"type"`
			Msg  string `json:"msg"`
		}
		if json.Unmarshal([]byte(line), &rec) == nil && rec.Type == "security" && rec.Msg == "sign in refused" {
			found++
		}
	}
	if found < count {
		return fmt.Errorf("only %d/%d security log records (\"sign in refused\") present in %s during DNS flood (specs/014:95)", found, count, logPath)
	}
	_, _ = fmt.Fprintf(out, "retention: verified all %d/%d security log entries preserved during DNS flood\n", found, count)
	return nil
}

type leakCanaries struct {
	AdminInitPass string `json:"admin_init_pass"`
	AdminPermPass string `json:"admin_perm_pass"`
	UserPass      string `json:"user_pass"`
	SessionCookie string `json:"session_cookie"`
	APIToken      string `json:"api_token"`
	TSIGSecret    string `json:"tsig_secret"`
	GroupSecret   string `json:"group_secret"`
	BackupKey     string `json:"backup_key"`
	S3SecretKey   string `json:"s3_secret_key"`
}

// runLeakExercise performs logins, user creation, API token + MCP usage, TSIG key + signed DNS UPDATE,
// and DNSSEC enable while debug mode and query logging are active, saving all secret canaries.
func runLeakExercise(ctx context.Context, apiURL, dnsAddr, caPath, user, initPass, groupSecret, backupKey, s3Secret, outFile string, out io.Writer) error {
	hc, err := newHTTPClient(caPath, 20*time.Second)
	if err != nil {
		return err
	}
	cli := &apiClient{base: apiURL, http: hc}

	permPass := "CanarySecret-OpPerm-987654321!"
	cookie, err := cli.signInPermanent(ctx, user, initPass, permPass)
	if err != nil {
		return err
	}

	// Create zone and enable DNSSEC.
	code, raw, _, err := cli.doJSON(ctx, http.MethodPost, "/api/v1/zones", cookie, "", "", "", map[string]any{
		"names":       []string{"leak.ret.test"},
		"nameservers": []string{"ns1.ret.test."},
		"contact":     "hostmaster.ret.test.",
	})
	if err != nil || code != http.StatusCreated {
		return fmt.Errorf("create leak.ret.test: status=%d err=%w body=%s", code, err, raw)
	}
	code, _, hdr, err := cli.doJSON(ctx, http.MethodGet, "/api/v1/zones/leak.ret.test/dnssec", cookie, "", "", "", nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("get dnssec: status=%d err=%w", code, err)
	}
	etag := strings.Trim(hdr.Get("ETag"), `"`)
	code, raw, _, err = cli.doJSON(ctx, http.MethodPost, "/api/v1/zones/leak.ret.test/dnssec/enable", cookie, "", etag, "", map[string]any{})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("enable dnssec: status=%d err=%w body=%s", code, err, raw)
	}

	// Create secondary user with unique canary password and sign in.
	userPass := "CanarySecret-Member-456789123!"
	code, raw, _, err = cli.doJSON(ctx, http.MethodPost, "/api/v1/users", cookie, "", "", "", map[string]any{
		"username":      "leak-user",
		"email":         "leak@ret.test",
		"administrator": false,
		"password":      userPass,
	})
	if err != nil || code != http.StatusCreated {
		return fmt.Errorf("create leak-user: status=%d err=%w body=%s", code, err, raw)
	}

	// Create API token and use it on both REST API and /mcp.
	code, raw, _, err = cli.doJSON(ctx, http.MethodPost, "/api/v1/tokens", cookie, "", "", "", map[string]any{
		"name": "leak-tok", "role": "administrator", "zones": nil, "acme_only": false, "acme_name": nil, "expires_at": nil,
	})
	if err != nil || code != http.StatusCreated {
		return fmt.Errorf("create token: status=%d err=%w body=%s", code, err, raw)
	}
	var tokResp struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(raw, &tokResp); err != nil || tokResp.Secret == "" {
		return fmt.Errorf("missing token secret: %s", raw)
	}
	code, _, _, err = cli.doJSON(ctx, http.MethodGet, "/api/v1/zones", "", tokResp.Secret, "", "", nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("GET /zones with token: status=%d err=%w", code, err)
	}
	mcpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(apiURL, "/")+"/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping","params":{}}`))
	if err != nil {
		return err
	}
	mcpReq.Header.Set("Content-Type", "application/json")
	mcpReq.Header.Set("Authorization", "Bearer "+tokResp.Secret)
	mresp, err := hc.Do(mcpReq)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, mresp.Body)
	_ = mresp.Body.Close()

	// Create TSIG key and send a signed DNS UPDATE + regular DNS query.
	code, raw, _, err = cli.doJSON(ctx, http.MethodPost, "/api/v1/zones/leak.ret.test/tsig-keys", cookie, "", "", "", map[string]any{
		"name": "leak-tsig", "algorithm": "hmac-sha256", "acme_only": false, "acme_name": nil, "expires_at": nil,
	})
	if err != nil || code != http.StatusCreated {
		return fmt.Errorf("create tsig key: status=%d err=%w body=%s", code, err, raw)
	}
	var tsigResp struct {
		TSIGKey struct {
			KeyName string `json:"key_name"`
		} `json:"tsig_key"`
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(raw, &tsigResp); err != nil || tsigResp.Secret == "" {
		return fmt.Errorf("missing tsig secret: %s", raw)
	}
	if dnsAddr != "" {
		if err := sendSignedUpdate(ctx, dnsAddr, "leak.ret.test.", tsigResp.TSIGKey.KeyName+".", tsigResp.Secret); err != nil {
			return fmt.Errorf("send TSIG update: %w", err)
		}
		if _, err := sendSingleDNSQuery(ctx, dnsAddr, "tsig-probe.leak.ret.test."); err != nil {
			return fmt.Errorf("DNS query after TSIG update: %w", err)
		}
	}

	canaries := leakCanaries{
		AdminInitPass: initPass,
		AdminPermPass: permPass,
		UserPass:      userPass,
		SessionCookie: cookie,
		APIToken:      tokResp.Secret,
		TSIGSecret:    tsigResp.Secret,
		GroupSecret:   groupSecret,
		BackupKey:     backupKey,
		S3SecretKey:   s3Secret,
	}
	b, err := json.MarshalIndent(canaries, "", "  ") //nolint:gosec // G117: test canary file written with 0600 inside temp work dir
	if err != nil {
		return err
	}
	if err := os.WriteFile(outFile, b, 0o600); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(out, "retention: executed secret-heavy workload under debug + query-log mode")
	return nil
}

func sendSignedUpdate(ctx context.Context, addr, zone, keyName, secretB64 string) error {
	secret, err := base64.StdEncoding.DecodeString(secretB64)
	if err != nil {
		return err
	}
	zname, err := dns.ParseName(zone)
	if err != nil {
		return err
	}
	kname, err := dns.ParseName(keyName)
	if err != nil {
		return err
	}
	rname, err := dns.ParseName("tsig-probe." + zone)
	if err != nil {
		return err
	}
	rdata, err := dns.ParseData(dns.TypeA, "192.0.2.88", zname)
	if err != nil {
		return err
	}
	var buf [1024]byte
	var b dns.Builder
	b.Reset(buf[:], dns.Header{ID: 0x7788, Opcode: dns.OpcodeUpdate})
	if err := b.AddQuestion(dns.Question{Name: zname, Type: dns.TypeSOA, Class: dns.ClassIN}); err != nil {
		return err
	}
	if err := b.AddRecord(dns.SectionAuthority, dns.Record{Name: rname, Type: dns.TypeA, Class: dns.ClassIN, TTL: 60, Data: rdata}); err != nil {
		return err
	}
	unsigned, err := b.Finish()
	if err != nil {
		return err
	}
	// Sign with RFC 8945 HMAC-SHA256 TSIG.
	now := time.Now().UTC()
	var macInput bytes.Buffer
	macInput.Write(unsigned)
	macInput.Write(kname.Lower().AppendWire(nil))
	_ = binary.Write(&macInput, binary.BigEndian, uint16(dns.ClassANY))
	_ = binary.Write(&macInput, binary.BigEndian, uint32(0))
	algName, _ := dns.ParseName("hmac-sha256.")
	macInput.Write(algName.AppendWire(nil))
	tsec := uint64(now.Unix()) //nolint:gosec // G115: current UTC unix timestamp
	var tbuf [8]byte
	binary.BigEndian.PutUint64(tbuf[:], tsec)
	macInput.Write(tbuf[2:])
	_ = binary.Write(&macInput, binary.BigEndian, uint16(300))
	_ = binary.Write(&macInput, binary.BigEndian, uint16(0))
	_ = binary.Write(&macInput, binary.BigEndian, uint16(0))
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(macInput.Bytes())
	digest := mac.Sum(nil)

	var tsigRData bytes.Buffer
	tsigRData.Write(algName.AppendWire(nil))
	tsigRData.Write(tbuf[2:])
	_ = binary.Write(&tsigRData, binary.BigEndian, uint16(300))
	_ = binary.Write(&tsigRData, binary.BigEndian, uint16(len(digest))) //nolint:gosec // G115: 32 bytes
	tsigRData.Write(digest)
	_ = binary.Write(&tsigRData, binary.BigEndian, uint16(0x7788))
	_ = binary.Write(&tsigRData, binary.BigEndian, uint16(0))
	_ = binary.Write(&tsigRData, binary.BigEndian, uint16(0))

	signed := make([]byte, 0, len(unsigned)+128)
	signed = append(signed, unsigned...)
	arCount := binary.BigEndian.Uint16(signed[10:12])
	binary.BigEndian.PutUint16(signed[10:12], arCount+1)
	signed = append(signed, kname.AppendWire(nil)...)
	signed = binary.BigEndian.AppendUint16(signed, uint16(dns.TypeTSIG))
	signed = binary.BigEndian.AppendUint16(signed, uint16(dns.ClassANY))
	signed = binary.BigEndian.AppendUint32(signed, 0)
	signed = binary.BigEndian.AppendUint16(signed, uint16(tsigRData.Len())) //nolint:gosec // G115
	signed = append(signed, tsigRData.Bytes()...)

	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(signed); err != nil {
		return err
	}
	var resp [1500]byte
	n, err := conn.Read(resp[:])
	if err != nil {
		return err
	}
	var msg dns.Message
	if err := msg.Unpack(resp[:n]); err != nil {
		return err
	}
	if msg.Header.RCode != dns.RCodeNoError {
		return fmt.Errorf("TSIG DNS UPDATE returned %s, want NOERROR", msg.Header.RCode)
	}
	return nil
}

// runLeakScan inspects every log file, stdout/stderr, config check output, and audit/access store
// logs for any occurrence of secret canaries, master.key, or DNSSEC private keys (specs/004:94, specs/014:96).
func runLeakScan(ctx context.Context, canariesPath, logFilesCSV, masterKeyPath, backupPath, backupKeyHex, dataDir string, out io.Writer) error {
	raw, err := os.ReadFile(canariesPath) //nolint:gosec // G304: test canary file
	if err != nil {
		return err
	}
	var c leakCanaries
	if err := json.Unmarshal(raw, &c); err != nil {
		return err
	}

	secrets := map[string][]string{
		"admin_init_pass": {c.AdminInitPass},
		"admin_perm_pass": {c.AdminPermPass},
		"user_pass":       {c.UserPass},
		"session_cookie":  {c.SessionCookie},
		"api_token":       {c.APIToken},
		"tsig_secret":     {c.TSIGSecret},
		"group_secret":    {c.GroupSecret},
		"backup_key":      {c.BackupKey},
		"s3_secret_key":   {c.S3SecretKey},
		"pem_private_key": {"PRIVATE KEY"},
	}
	if _, suffix, ok := strings.Cut(c.APIToken, "_"); ok && len(suffix) >= 12 {
		secrets["api_token_suffix"] = []string{suffix}
	}
	if tsigRaw, err := base64.StdEncoding.DecodeString(c.TSIGSecret); err == nil && len(tsigRaw) >= 16 {
		secrets["tsig_secret_hex"] = []string{hex.EncodeToString(tsigRaw)}
	}
	if masterKeyPath != "" {
		if mk, err := os.ReadFile(masterKeyPath); err == nil && len(mk) >= 16 { //nolint:gosec // G304: test data dir
			trimmed := strings.TrimSpace(string(mk))
			secrets["master_key"] = []string{trimmed, hex.EncodeToString(mk), base64.StdEncoding.EncodeToString(mk)}
		}
	}
	if backupPath != "" && backupKeyHex != "" {
		if bkey, err := hex.DecodeString(backupKeyHex); err == nil && len(bkey) == 32 {
			if decoded, derr := backup.ReadBackup(backupPath, bkey); derr == nil {
				for _, chunk := range decoded.Chunks {
					for _, it := range chunk.Items {
						if it.Key.Kind == "dnssec-key" && len(it.Private) >= 16 {
							secrets["dnssec_private_key"] = []string{
								hex.EncodeToString(it.Private),
								base64.StdEncoding.EncodeToString(it.Private),
								base64.RawStdEncoding.EncodeToString(it.Private),
							}
						}
					}
				}
			}
		}
	}

	checkText := func(source, content string) error {
		lower := strings.ToLower(content)
		for label, forms := range secrets {
			for _, f := range forms {
				if len(f) < 8 {
					continue
				}
				if strings.Contains(content, f) || (label != "pem_private_key" && strings.Contains(lower, strings.ToLower(f))) {
					return fmt.Errorf("SECRET LEAK DETECTED: %s found in %s", label, source)
				}
			}
		}
		return nil
	}

	scannedFiles := 0
	nonEmptyLogs := 0
	for p := range strings.SplitSeq(logFilesCSV, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		b, rerr := os.ReadFile(p) //nolint:gosec // G304: test log path
		if rerr != nil {
			return fmt.Errorf("read log file %s: %w", p, rerr)
		}
		scannedFiles++
		if len(bytes.TrimSpace(b)) > 0 {
			nonEmptyLogs++
		}
		if err := checkText(filepath.Base(p), string(b)); err != nil {
			return err
		}
	}
	if scannedFiles == 0 || nonEmptyLogs < 3 {
		return fmt.Errorf("expected >= 3 non-empty log outputs (service, query, debug), got %d/%d", nonEmptyLogs, scannedFiles)
	}

	// Scan audit_log and access_log entries through internal/store (specs/001).
	if dataDir != "" {
		st, err := store.Open(ctx, dataDir)
		if err != nil {
			return err
		}
		defer func() { _ = st.Close() }()
		audits, err := st.ListAudit(ctx, store.AuditFilter{Limit: 1000})
		if err != nil {
			return fmt.Errorf("list audit_log: %w", err)
		}
		var auditSB strings.Builder
		for _, a := range audits.Items {
			fmt.Fprintf(&auditSB, "%s %s %s %s %s %s\n", a.Account, a.IP, a.Origin, a.Action, a.Target, a.Detail)
		}
		if err := checkText("audit_log", auditSB.String()); err != nil {
			return err
		}
		accesses, err := st.ListAccess(ctx, store.AccessFilter{Limit: 1000})
		if err != nil {
			return fmt.Errorf("list access_log: %w", err)
		}
		var accessSB strings.Builder
		for _, a := range accesses.Items {
			fmt.Fprintf(&accessSB, "%s %s %s %s\n", a.Account, a.IP, a.Method, a.Route)
		}
		if err := checkText("access_log", accessSB.String()); err != nil {
			return err
		}
	}

	_, _ = fmt.Fprintf(out, "retention: zero secret leaks across %d log outputs + audit_log + access_log (%d secret categories checked)\n",
		scannedFiles, len(secrets))
	return nil
}

func scrapeMetrics(ctx context.Context, metricsURL string) (map[string]float64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(metricsURL, "/")+"/metrics", nil)
	if err != nil {
		return nil, err
	}
	hc := &http.Client{Timeout: 10 * time.Second}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET /metrics returned HTTP %d", resp.StatusCode)
	}
	out := make(map[string]float64)
	for line := range strings.SplitSeq(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if v, err := strconv.ParseFloat(fields[1], 64); err == nil {
			out[fields[0]] = v
		}
	}
	return out, nil
}
