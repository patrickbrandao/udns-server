package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/patrickbrandao/udns-server/internal/cert"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
	usync "github.com/patrickbrandao/udns-server/internal/sync"
)

const adminPassword = "correct horse battery"

// apiClient makes requests to the API of a server.
type apiClient struct {
	t       *testing.T
	base    string
	client  *http.Client
	session string
	maxAge  int // of the cookie of the session
}

func (c *apiClient) do(method, path string, body any, header map[string]string) (int, map[string]any) {
	c.t.Helper()
	data, err := json.Marshal(body)
	must(c.t, err)
	var reader io.Reader = http.NoBody
	if body != nil {
		reader = bytes.NewReader(data)
	}
	r, err := http.NewRequestWithContext(c.t.Context(), method, c.base+"/api/v1"+path, reader)
	must(c.t, err)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-UDNS-Request", "web")
	if c.session != "" {
		r.Header.Set("Cookie", "__Host-udns-session="+c.session)
	}
	for name, value := range header {
		r.Header.Set(name, value)
	}
	answer, err := c.client.Do(r)
	must(c.t, err)
	defer func() { _ = answer.Body.Close() }()
	var out map[string]any
	if err := json.NewDecoder(answer.Body).Decode(&out); err != nil && !errors.Is(err, io.EOF) {
		c.t.Fatal(err)
	}
	for _, cookie := range answer.Cookies() {
		c.session, c.maxAge = cookie.Value, cookie.MaxAge
	}
	return answer.StatusCode, out
}

func (c *apiClient) signIn(user, password string, header map[string]string) int {
	c.t.Helper()
	status, _ := c.do(http.MethodPost, "/session", map[string]string{"username": user, "password": password}, header)
	return status
}

// shortDir returns a data folder whose path fits the one of a Unix socket, which t.TempDir does not give in macOS.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "u") //nolint:usetesting // t.TempDir is too long
	must(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// certificate writes a certificate for 127.0.0.1 that ends at the given time.
func certificate(t *testing.T, dir string, expires time.Time) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(expires.Unix()), NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: expires,
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	must(t, err)
	private, err := x509.MarshalPKCS8PrivateKey(key)
	must(t, err)
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	must(t, os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	must(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), 0o600))
	return certFile, keyFile
}

// presented returns the serial number of the certificate that a server presents.
func presented(t *testing.T, address string) string {
	t.Helper()
	d := tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // G402: the test looks at the certificate itself
	c, err := d.DialContext(t.Context(), "tcp", address)
	must(t, err)
	defer func() { _ = c.Close() }()
	conn, ok := c.(*tls.Conn)
	if !ok {
		t.Fatal("the connection is not of TLS")
	}
	return conn.ConnectionState().PeerCertificates[0].SerialNumber.String()
}

// TestServeAPI goes from an empty data folder to an administrator that changed the password, over HTTP and HTTPS, with a
// certificate that changes meanwhile.
func TestServeAPI(t *testing.T) {
	dir := shortDir(t)
	first, second := time.Now().Add(time.Hour).Truncate(time.Second), time.Now().Add(2*time.Hour).Truncate(time.Second)
	certFile, keyFile := certificate(t, dir, first)
	e := newTestEnv(t, map[string]string{
		"UDNS_DATA_DIR": dir, "UDNS_LOG_SERVICE": "stdout", "UDNS_ADMIN_USERNAME": "Alice", "UDNS_ADMIN_PASSWORD": adminPassword,
		"UDNS_HTTP_LISTEN": anyPort, "UDNS_HTTPS_LISTEN": anyOtherPort, "UDNS_HTTPS_CERT_FILE": certFile, "UDNS_HTTPS_KEY_FILE": keyFile,
		"UDNS_AUTH_SESSION_MAX": "2h",
	})
	metricsAddr, done := startServe(t, e)
	started := waitRecord(t, e.stdout.String, "started")
	address := func(name string) string {
		text, _ := started[name].(string)
		return text
	}
	if _, ok := started["memory_limit_bytes"].(float64); !ok {
		t.Errorf("started record %v", started)
	}

	plain := &apiClient{t: t, base: "http://" + address("http"), client: http.DefaultClient}
	proxied := map[string]string{"X-Forwarded-For": "192.0.2.7", "X-Forwarded-Proto": "https"}
	if got := plain.signIn("alice", adminPassword, proxied); got != http.StatusForbidden {
		t.Errorf("signing in through a proxy that is not in the list: %d", got)
	}
	if got := plain.signIn("alice", adminPassword, nil); got != http.StatusOK {
		t.Errorf("signing in from the machine itself: %d", got)
	}
	insecure := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // G402: the server has no certificate that anybody knows
	defer insecure.CloseIdleConnections()
	secure := &apiClient{t: t, base: "https://" + address("https"), client: insecure}
	if got := secure.signIn("alice", adminPassword, nil); got != http.StatusOK {
		t.Fatalf("signing in over HTTPS: %d", got)
	}
	if secure.maxAge != 2*60*60 { // auth.session_max
		t.Errorf("the cookie is for %d seconds", secure.maxAge)
	}
	for version, accepted := range map[uint16]bool{tls.VersionTLS11: false, tls.VersionTLS12: true, tls.VersionTLS13: true} {
		d := tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true, MinVersion: version, MaxVersion: version}} //nolint:gosec // G402: the test asks for each version
		c, err := d.DialContext(t.Context(), "tcp", address("https"))
		if err == nil {
			_ = c.Close()
		}
		if accepted != (err == nil) {
			t.Errorf("%s: %v", tls.VersionName(version), err)
		}
	}
	const changed = "staple battery horse"
	if status, body := secure.do(http.MethodPut, "/me/password", map[string]string{"current_password": adminPassword, "new_password": changed}, nil); status != 200 {
		t.Fatalf("changing the password: %d %v", status, body)
	}
	if status, body := secure.do(http.MethodGet, "/status", nil, nil); status != 200 || body["server"] != "ns1.test" || body["state"] != "synchronized" {
		t.Errorf("status: %d %v", status, body)
	}
	zone := map[string]any{"names": []string{"example.com"}, "nameservers": []string{"ns1.example.net."}, "contact": "admin.example.net."}
	if status, body := secure.do(http.MethodPost, "/zones", zone, nil); status != 201 {
		t.Fatalf("creating a zone: %d %v", status, body)
	}
	_, state := secure.do(http.MethodGet, "/zones/example.com/dnssec", nil, nil)
	if status, body := secure.do(http.MethodPost, "/zones/example.com/dnssec/enable", map[string]string{},
		map[string]string{"If-Match": fmt.Sprintf("%q", state["version"])}); status != 200 || body["next_step"] != "wait_zone_ttl" {
		t.Errorf("enabling DNSSEC: %d %v", status, body)
	}

	// SIGHUP brings the new certificate and the list of proxies, without a restart.
	if got := presented(t, address("https")); got != strconv.FormatInt(first.Unix(), 10) {
		t.Errorf("certificate %s", got)
	}
	certificate(t, dir, second)
	e.vars["UDNS_TRUSTED_PROXIES"] = "127.0.0.0/8"
	e.signal(syscall.SIGHUP)
	waitRecord(t, e.stdout.String, "the certificate of HTTPS changed")
	if got := presented(t, address("https")); got != strconv.FormatInt(second.Unix(), 10) {
		t.Errorf("certificate after the change: %s", got)
	}
	if got := plain.signIn("alice", changed, proxied); got != http.StatusOK {
		t.Errorf("signing in through a proxy of the list: %d", got)
	}
	if hasRecord(t, e.stdout.String(), "configuration changes need a restart to take effect") {
		t.Error("the reload asks for a restart")
	}
	must(t, os.WriteFile(keyFile, []byte("not a key"), 0o600))
	e.signal(syscall.SIGHUP)
	waitRecord(t, e.stdout.String, "the certificate of HTTPS could not be read again; the one in use goes on")
	delete(e.vars, "UDNS_HTTPS_CERT_FILE")
	delete(e.vars, "UDNS_HTTPS_KEY_FILE")
	e.signal(syscall.SIGHUP)
	if r := waitRecord(t, e.stdout.String, "configuration changes need a restart to take effect"); r["settings"] != "https.cert_file,https.key_file" {
		t.Errorf("record %v", r)
	}

	_, body, err := httpGet(t, "http://"+metricsAddr+"/metrics")
	must(t, err)
	for _, want := range []string{"\nudns_http_answers_total{status=\"200\"} ", "\nudns_http_connections{service=\"http\"} ", "\nudns_http_connections{service=\"https\"} ",
		"\nudns_https_certificate_expiry_timestamp_seconds ", "\nudns_dns_answer_seconds_count{transport=\"udp\"} 0\n", "\nudns_dnssec_zones{state=\"signed\"} 1\n"} {
		if !strings.Contains(body, want) {
			t.Errorf("the metrics do not have %q", want)
		}
	}
	stopServe(t, e, done)
	out := e.stdout.String()
	if strings.Contains(out, adminPassword) || strings.Contains(out, changed) || strings.Contains(out, secure.session) {
		t.Error("the log has a password or a session")
	}
	if r := record(t, out, "first administrator created; remove admin.username and admin.password once the password is changed"); r["user"] != "alice" {
		t.Errorf("record %v", r)
	}
}

// startOnce runs serve until it is ready, stops it and returns its log.
func startOnce(t *testing.T, vars map[string]string) string {
	t.Helper()
	vars["UDNS_LOG_SERVICE"] = "stdout"
	e := newTestEnv(t, vars)
	_, done := startServe(t, e)
	stopServe(t, e, done)
	return e.stdout.String()
}

// TestServeWithoutData: a server without data only starts when it is told where they come from.
func TestServeWithoutData(t *testing.T) {
	dir := t.TempDir()
	e := newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir, "UDNS_LOG_SERVICE": "stdout", "UDNS_SYNC_NEW_GROUP": "false"})
	e.sys.started = func(string) { e.signal(syscall.SIGTERM) } // it must not get there
	if code := e.run("serve"); code != exitFailure {
		t.Errorf("exit code %d", code)
	}
	for _, want := range []string{"cannot start: sync.new_group: ", "set sync.new_group to true", "set sync.peers"} {
		if !strings.Contains(e.stderr.String(), want) {
			t.Errorf("%q is missing in %q", want, e.stderr.String())
		}
	}
	if !hasRecord(t, e.stdout.String(), "cannot start") {
		t.Errorf("stdout:\n%s", e.stdout.String())
	}

	const waits = "this server waits for the first copy of the data of its group from sync.peers: " +
		"DNS queries get SERVFAIL and the API answers not_ready until the copy is complete"
	out := startOnce(t, map[string]string{"UDNS_DATA_DIR": dir, "UDNS_SYNC_NEW_GROUP": "false", "UDNS_SYNC_PEERS": "192.0.2.1:2054",
		"UDNS_SYNC_GROUP_SECRET": strings.Repeat("g", 32)})
	if !hasRecord(t, out, waits) || hasRecord(t, out, "there is no active administrator") {
		t.Errorf("with peers:\n%s", out)
	}

	// The failures before left nothing that counts as data.
	out = startOnce(t, map[string]string{"UDNS_DATA_DIR": dir})
	if !hasRecord(t, out, "there is no active administrator") {
		t.Errorf("without an administrator:\n%s", out)
	}
	admin := map[string]string{"UDNS_DATA_DIR": dir, "UDNS_ADMIN_USERNAME": "alice", "UDNS_ADMIN_PASSWORD": adminPassword}
	const created = "first administrator created; remove admin.username and admin.password once the password is changed"
	if out = startOnce(t, admin); !hasRecord(t, out, created) || hasRecord(t, out, "there is no active administrator") {
		t.Errorf("with an administrator:\n%s", out)
	}
	const still = "admin.username and admin.password are still in the configuration, and are of no use any more: there is an " +
		"administrator; remove both, so that the password is not left there"
	if hasRecord(t, out, still) {
		t.Errorf("in the start that creates the administrator:\n%s", out)
	}
	// Each start tells that the keys are still there, and nothing of the password.
	for _, newGroup := range []string{"true", "true", "false"} {
		admin["UDNS_SYNC_NEW_GROUP"] = newGroup
		out = startOnce(t, admin)
		if hasRecord(t, out, created) {
			t.Errorf("the administrator was created again:\n%s", out)
		}
		if r := record(t, out, still); r["level"] != "warn" {
			t.Errorf("sync.new_group: %s: record %v", newGroup, r)
		}
		if strings.Contains(out, adminPassword) {
			t.Error("the log has the password")
		}
	}
	// With data, no key is needed any more.
	if out = startOnce(t, map[string]string{"UDNS_DATA_DIR": dir, "UDNS_SYNC_NEW_GROUP": "false"}); hasRecord(t, out, still) {
		t.Errorf("without the keys:\n%s", out)
	}
}

// TestServeFirstCopy runs a server that waits for its first copy: until it is whole, also when a part of it is already in the
// database, the DNS service, the health, the metrics, healthcheck and the API all say so. They change together.
func TestServeFirstCopy(t *testing.T) {
	waits := map[string]string{"UDNS_LOG_SERVICE": "stdout", "UDNS_HTTP_LISTEN": anyPort, "UDNS_SYNC_NEW_GROUP": "false",
		"UDNS_SYNC_PEERS": "192.0.2.1:2054", "UDNS_SYNC_GROUP_SECRET": strings.Repeat("g", 32)}
	e := newTestEnv(t, waits)
	db := keepStore(e)
	var firstCopyDone func()
	e.sys.waiting = func(done func()) { firstCopyDone = done }
	addr, done := startServe(t, e)
	started := waitRecord(t, e.stdout.String, "started")
	if firstCopyDone == nil {
		t.Fatal("the server does not wait")
	}
	// wantAll checks everything that says whether the server is ready.
	wantAll := func(when string, ready bool, answers map[string]string) {
		t.Helper()
		code, body, metric, exit, status := 503, "not ready\n", "udns_ready 0", exitFailure, 503
		if ready {
			code, body, metric, exit, status = 200, "ready\n", "udns_ready 1", exitOK, 401
		}
		for name, want := range answers {
			for _, network := range []string{"udp", "tcp"} {
				if got := ask(t, network, e.dnsAddrs[0], name); got != want {
					t.Errorf("%s, %s over %s: %s, want %s", when, name, network, got, want)
				}
			}
		}
		if c, b, err := httpGet(t, "http://"+addr+"/readyz"); err != nil || c != code || b != body {
			t.Errorf("%s, /readyz: %d %q %v", when, c, b, err)
		}
		if c, b, err := httpGet(t, "http://"+addr+"/healthz"); err != nil || c != 200 || b != "ok\n" {
			t.Errorf("%s, /healthz: %d %q %v", when, c, b, err)
		}
		if _, b, err := httpGet(t, "http://"+addr+"/metrics"); err != nil || !strings.Contains(b, "\n"+metric+"\n") {
			t.Errorf("%s: no %q in the metrics, %v", when, metric, err)
		}
		if c := newTestEnv(t, e.vars).run("healthcheck"); c != exit { // its output is apart from the log
			t.Errorf("%s, healthcheck: exit code %d, want %d", when, c, exit)
		}
		api := &apiClient{t: t, base: fmt.Sprint("http://", started["http"]), client: http.DefaultClient}
		if got, answer := api.do(http.MethodPost, "/session", map[string]string{"username": "nobody", "password": adminPassword}, nil); got != status ||
			(answer["code"] == "not_ready") == ready {
			t.Errorf("%s, the API: %d %v", when, got, answer)
		}
	}

	wantAll("without data", false, map[string]string{testHost: "SERVFAIL", "www.example.org": "SERVFAIL"})
	items := zoneItems(t)
	last := len(items) - 1
	commitEdit(t, *db, items[:last]...)
	wantAll("with a part of the copy", false, map[string]string{testHost: "SERVFAIL", "www.example.org": "SERVFAIL"})
	commitEdit(t, *db, items[last])
	firstCopyDone()
	wantAll("with the copy", true, map[string]string{testHost: "NOERROR 192.0.2.1", "www.example.org": "REFUSED"})
	waitRecord(t, e.stdout.String, "the first copy of the data of the group is complete")
	stopServe(t, e, done)

	// With data, a server whose peers do not answer is ready from the start (D-0010).
	e.retry()
	firstCopyDone = nil
	addr, done = startServe(t, e)
	started = waitRecord(t, e.stdout.String, "started")
	if firstCopyDone != nil {
		t.Error("a server with data waits for a copy")
	}
	wantAll("with data, and without the others", true, map[string]string{testHost: "NOERROR 192.0.2.1", "www.example.org": "REFUSED"})
	stopServe(t, e, done)
}

// TestFirstCopyWhileStopping: the end of the copy does not make ready a server that is stopping.
func TestFirstCopyWhileStopping(t *testing.T) {
	e := newTestEnv(t, nil)
	logger, err := e.sys.newLogger(ulog.Options{})
	must(t, err)
	defer func() { must(t, logger.Shutdown(context.Background())) }()
	s := &server{sys: e.sys, logger: logger}
	s.health.SetWaiting(true)
	s.health.SetReady(true)
	s.stop(t.Context())
	s.firstCopyDone()
	if s.health.Ready() {
		t.Error("the server is ready again")
	}
}

// TestCertificateEveryMinute: new files are in use in a minute, and nobody has to send a SIGHUP.
func TestCertificateEveryMinute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir, first := t.TempDir(), time.Now().Add(time.Hour)
		file, err := cert.Load(certificate(t, dir, first))
		must(t, err)
		s := &server{sys: &system{now: time.Now}, certificate: file, certCheck: make(chan struct{}, 1)}
		stop := make(chan struct{})
		go s.watchCertificate(stop)
		certificate(t, dir, first.Add(time.Hour))
		time.Sleep(time.Minute - time.Second)
		synctest.Wait()
		if got := file.Expires(); !got.Equal(first) {
			t.Errorf("before a minute: the certificate ends at %s", got)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if got := file.Expires(); !got.Equal(first.Add(time.Hour)) {
			t.Errorf("after a minute: the certificate ends at %s", got)
		}
		close(stop)
	})
}

// TestServeAccountErrors: what stops the start of an empty server is only an error in the log of one with data.
func TestServeAccountErrors(t *testing.T) {
	dir := t.TempDir()
	broken := errors.New("broken by the test")
	run := func(vars map[string]string, d *fakeDatabase) (int, *testEnv) {
		t.Helper()
		vars["UDNS_DATA_DIR"], vars["UDNS_LOG_SERVICE"] = dir, "stdout"
		e := newTestEnv(t, vars)
		d.use(e)
		e.sys.started = func(string) { e.signal(syscall.SIGTERM) }
		return e.run("serve"), e
	}
	admin := func() map[string]string {
		return map[string]string{"UDNS_ADMIN_USERNAME": "alice", "UDNS_ADMIN_PASSWORD": adminPassword}
	}
	if code, e := run(map[string]string{}, &fakeDatabase{received: broken}); code != exitFailure || !strings.Contains(e.stderr.String(), "cannot open the database: data_dir: broken by the test") {
		t.Errorf("exit code %d, stderr %q", code, e.stderr.String())
	}
	if code, e := run(admin(), &fakeDatabase{commit: broken}); code != exitFailure ||
		!strings.Contains(e.stderr.String(), "the first administrator was not created: broken by the test") {
		t.Errorf("exit code %d, stderr %q", code, e.stderr.String())
	}
	if code, e := run(map[string]string{}, &fakeDatabase{items: broken}); code != exitFailure {
		t.Errorf("exit code %d, stderr %q", code, e.stderr.String())
	}
	seedZone(t, dir)
	if code, e := run(admin(), &fakeDatabase{commit: broken}); code != exitOK || !hasRecord(t, e.stdout.String(), "the administrator of admin.username was not created") {
		t.Errorf("exit code %d, stdout %q", code, e.stdout.String())
	}
}

// TestServeHTTPFailures checks the messages of what does not open, and of what is not in this version.
func TestServeHTTPFailures(t *testing.T) {
	dir := t.TempDir()
	var lc net.ListenConfig
	taken, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	must(t, err)
	defer func() { _ = taken.Close() }()
	certFile, keyFile := certificate(t, dir, time.Now().Add(-time.Hour))
	for _, c := range []struct {
		name string
		vars map[string]string
		want string
	}{
		{"HTTP port in use", map[string]string{"UDNS_HTTP_LISTEN": taken.Addr().String()}, "cannot start the HTTP service: http.listen: "},
		{"HTTPS port in use", map[string]string{"UDNS_HTTPS_LISTEN": taken.Addr().String(), "UDNS_HTTPS_CERT_FILE": certFile, "UDNS_HTTPS_KEY_FILE": keyFile},
			"cannot start the HTTPS service: https.listen: "},
		{"not a certificate", map[string]string{"UDNS_HTTPS_LISTEN": anyOtherPort, "UDNS_HTTPS_CERT_FILE": keyFile, "UDNS_HTTPS_KEY_FILE": keyFile},
			"cannot start the HTTPS service: https.listen: https.cert_file and https.key_file: tls: "},
	} {
		e := newTestEnv(t, c.vars)
		if code := e.run("serve"); code != exitFailure || !strings.Contains(e.stderr.String(), c.want) || strings.Contains(e.stderr.String(), taken.Addr().String()) {
			t.Errorf("%s: exit code %d, stderr %q", c.name, code, e.stderr.String())
		}
	}
	if out := startOnce(t, map[string]string{"UDNS_HTTPS_LISTEN": anyOtherPort, "UDNS_HTTPS_CERT_FILE": certFile, "UDNS_HTTPS_KEY_FILE": keyFile}); !hasRecord(t, out, "the certificate of HTTPS has expired") {
		t.Errorf("with an expired certificate:\n%s", out)
	}
	// With ACME enabled and accept_terms=true, HTTPS starts even before the CA answers.
	out := startOnce(t, map[string]string{
		"UDNS_HTTPS_LISTEN":            anyOtherPort,
		"UDNS_HTTPS_ACME_ENABLED":      "true",
		"UDNS_HTTPS_ACME_ACCEPT_TERMS": "true",
		"UDNS_HTTPS_ACME_DIRECTORY":    "https://" + taken.Addr().String() + "/directory",
	})
	if r := record(t, out, "started"); r["https"] == "" {
		t.Errorf("with ACME, HTTPS did not start:\n%s", out)
	}
}

// failingSyncListener wraps a net.Listener so a test can inject a forced Accept error before
// closing the underlying listener (causing acceptLoop to log the error and then exit).
type failingSyncListener struct {
	net.Listener
	mu        sync.Mutex
	forcedErr error
	returned  bool
}

func (l *failingSyncListener) failAndClose(err error) error {
	l.mu.Lock()
	l.forcedErr = err
	l.mu.Unlock()
	return l.Close()
}

func (l *failingSyncListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.forcedErr != nil && !l.returned {
			l.returned = true
			return nil, l.forcedErr
		}
	}
	return conn, err
}

// TestServeAPIAndSyncFailDNSContinues proves specs/001:90 (RF-02): forcing failures in both the
// HTTP API listener and the synchronization service does not interrupt authoritative DNS answers
// over UDP or TCP, and the server still shuts down cleanly on SIGTERM.
func TestServeAPIAndSyncFailDNSContinues(t *testing.T) {
	ctx := t.Context()
	dir := shortDir(t)
	seedZone(t, dir)

	// Start a live peer sync engine so serve's synchronization engine establishes a real group
	// connection and reaches synchronized state before we force failures.
	peerStore, err := store.Open(ctx, t.TempDir())
	must(t, err)
	defer func() { _ = peerStore.Close() }()
	var lc net.ListenConfig
	peerLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	must(t, err)
	peerLogger, err := ulog.New(ulog.Options{Server: "ns2.test", Service: []ulog.Destination{ulog.DestStdout}, Stdout: io.Discard})
	must(t, err)
	defer func() { _ = peerLogger.Shutdown(ctx) }()
	peerEng, err := usync.New(usync.Options{
		Store:        peerStore,
		Logger:       peerLogger,
		ServerName:   "ns2.test",
		Software:     "0.1.0",
		Listen:       peerLn.Addr().String(),
		Listener:     peerLn,
		GroupSecret:  []byte(fixtureGroup),
		PingInterval: 2 * time.Second,
		ReconnectMin: 50 * time.Millisecond,
		ReconnectMax: 200 * time.Millisecond,
	})
	must(t, err)
	must(t, peerEng.Start(ctx))
	defer func() { _ = peerEng.Stop(context.Background()) }()

	e := newTestEnv(t, map[string]string{
		"UDNS_DATA_DIR":          dir,
		"UDNS_LOG_SERVICE":       "stdout",
		"UDNS_HTTP_LISTEN":       anyPort,
		"UDNS_SYNC_LISTEN":       anySyncPort,
		"UDNS_SYNC_PEERS":        peerLn.Addr().String(),
		"UDNS_SYNC_GROUP_SECRET": fixtureGroup,
		"UDNS_SYNC_NEW_GROUP":    "true",
	})

	var lnMu sync.Mutex
	var httpLn net.Listener
	var syncLn *failingSyncListener
	origListen := e.sys.listen
	e.sys.listen = func(lctx context.Context, network, address string) (net.Listener, error) {
		ln, err := origListen(lctx, network, address)
		if err != nil {
			return nil, err
		}
		lnMu.Lock()
		defer lnMu.Unlock()
		switch address {
		case anyPort:
			httpLn = ln
		case anySyncPort:
			wrapped := &failingSyncListener{Listener: ln}
			syncLn = wrapped
			return wrapped, nil
		}
		return ln, nil
	}

	metricsAddr, done := startServe(t, e)
	started := waitRecord(t, e.stdout.String, "started")
	httpAddr, _ := started["http"].(string)
	syncAddr, _ := started["sync"].(string)
	dnsAddr := e.dnsAddrs[0]
	if httpAddr == "" || syncAddr == "" {
		t.Fatalf("expected both http and sync addresses in started record: %v", started)
	}

	// 1. Confirm DNS (UDP and TCP), HTTP API, and synchronization are all active.
	for _, network := range []string{"udp", "tcp"} {
		if got := ask(t, network, dnsAddr, testHost); got != "NOERROR 192.0.2.1" {
			t.Fatalf("DNS %s before failures: %s", network, got)
		}
	}
	if code, _, err := httpGet(t, "http://"+httpAddr+"/"); err != nil || code != http.StatusOK {
		t.Fatalf("HTTP API before failure: status=%d err=%v", code, err)
	}
	waitFor(t, startTimeout, "sync peer connected and synchronized", func() bool {
		_, mbody, err := httpGet(t, "http://"+metricsAddr+"/metrics")
		return err == nil &&
			strings.Contains(mbody, "udns_sync_peers_connected 1\n") &&
			strings.Contains(mbody, `udns_sync_state{state="synchronized"} 1`+"\n")
	})

	// 2. Force failures in BOTH the HTTP API service and the synchronization service.
	lnMu.Lock()
	hLn, sLn := httpLn, syncLn
	lnMu.Unlock()
	if hLn == nil || sLn == nil {
		t.Fatalf("missing captured listeners: http=%v sync=%v", hLn != nil, sLn != nil)
	}
	must(t, hLn.Close())
	if r := waitRecord(t, e.stdout.String, "a service stopped; restart the server to have it back"); r["service"] != "HTTP service" {
		t.Fatalf("unexpected HTTP failure record: %v", r)
	}

	must(t, sLn.failAndClose(errors.New("forced sync failure")))
	must(t, peerEng.Stop(ctx))
	if r := waitRecord(t, e.stdout.String, "sync listener accept error"); !strings.Contains(fmt.Sprint(r["error"]), "forced sync failure") {
		t.Fatalf("unexpected sync failure record: %v", r)
	}
	waitFor(t, startTimeout, "sync isolated after forced failure", func() bool {
		_, mbody, err := httpGet(t, "http://"+metricsAddr+"/metrics")
		return err == nil &&
			strings.Contains(mbody, "udns_sync_peers_connected 0\n") &&
			strings.Contains(mbody, `udns_sync_state{state="isolated"} 1`+"\n")
	})

	// Verify both HTTP API and sync TCP listeners are actually down.
	var dialer net.Dialer
	if conn, err := dialer.DialContext(ctx, "tcp", httpAddr); err == nil {
		_ = conn.Close()
		t.Fatalf("expected HTTP API listener %s to be closed", httpAddr)
	}
	if conn, err := dialer.DialContext(ctx, "tcp", syncAddr); err == nil {
		_ = conn.Close()
		t.Fatalf("expected sync listener %s to be closed", syncAddr)
	}

	// 3. Authoritative DNS must keep answering over both UDP and TCP after both failures.
	for _, network := range []string{"udp", "tcp"} {
		if got := ask(t, network, dnsAddr, testHost); got != "NOERROR 192.0.2.1" {
			t.Errorf("DNS %s after API and sync failures: %s, want NOERROR 192.0.2.1", network, got)
		}
		if got := ask(t, network, dnsAddr, "other.invalid"); got != "REFUSED" {
			t.Errorf("DNS %s REFUSED check after API and sync failures: %s, want REFUSED", network, got)
		}
	}
	if code, body, err := httpGet(t, "http://"+metricsAddr+"/readyz"); err != nil || code != http.StatusOK || body != "ready\n" {
		t.Errorf("/readyz after API and sync failures: %d %q %v", code, body, err)
	}

	// 4. Clean shutdown on SIGTERM.
	stopServe(t, e, done)
}

// TestServeServiceStops: a service that ends by itself is reported, and the server goes on.
func TestServeServiceStops(t *testing.T) {
	e := newTestEnv(t, map[string]string{"UDNS_LOG_SERVICE": "stdout", "UDNS_HTTP_LISTEN": anyPort})
	var last net.Listener
	listen := e.sys.listen
	e.sys.listen = func(ctx context.Context, network, address string) (net.Listener, error) {
		ln, err := listen(ctx, network, address)
		last = ln
		return ln, err
	}
	addr, done := startServe(t, e)
	must(t, last.Close())
	if r := waitRecord(t, e.stdout.String, "a service stopped; restart the server to have it back"); r["service"] != "HTTP service" {
		t.Errorf("record %v", r)
	}
	if code, _, err := httpGet(t, "http://"+addr+"/readyz"); err != nil || code != http.StatusOK {
		t.Errorf("readyz %d, %v", code, err)
	}
	stopServe(t, e, done)
}

func TestResetPassword(t *testing.T) {
	dir := shortDir(t)
	vars := map[string]string{"UDNS_DATA_DIR": dir, "UDNS_LOG_SERVICE": "stdout", "UDNS_ADMIN_USERNAME": "alice", "UDNS_ADMIN_PASSWORD": adminPassword,
		"UDNS_HTTP_LISTEN": anyPort}
	reset := func(t *testing.T, want int, args ...string) (resetResult, *testEnv) {
		t.Helper()
		e := newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir})
		if code := e.run(append([]string{"admin", "reset-password"}, args...)...); code != want {
			t.Fatalf("exit code %d, stdout %q, stderr %q", code, e.stdout.String(), e.stderr.String())
		}
		var r resetResult
		_ = json.Unmarshal([]byte(e.stdout.String()), &r) // it is text without --json
		return r, e
	}
	if r, _ := reset(t, exitFailure, "--json", "alice"); !strings.Contains(r.Error, "there is no database in the data folder") {
		t.Errorf("without data: %+v", r)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) > 0 {
		t.Errorf("the command created %v, %v", files, err)
	}

	// With the server running, and a socket that a server left behind when it was killed.
	must(t, os.WriteFile(filepath.Join(dir, localSocket), nil, 0o600))
	e := newTestEnv(t, vars)
	_, done := startServe(t, e)
	info, err := os.Stat(filepath.Join(dir, localSocket))
	must(t, err)
	if info.Mode() != fs0600Socket {
		t.Errorf("the socket has the mode %v", info.Mode())
	}
	running, _ := reset(t, exitOK, "ALICE", "--json")
	if running.User != "alice" || len(running.Password) != 23 || !running.Active || !running.Administrator || running.Error != "" {
		t.Errorf("with the server running: %+v", running)
	}
	address, _ := waitRecord(t, e.stdout.String, "started")["http"].(string)
	client := &apiClient{t: t, base: "http://" + address, client: http.DefaultClient}
	if got := client.signIn("alice", running.Password, nil); got != http.StatusOK {
		t.Errorf("signing in with the temporary password: %d", got)
	}
	const onlineChangedPass = "staple battery horse correct"
	if st, body := client.do(http.MethodPut, "/me/password", map[string]string{
		"current_password": running.Password,
		"new_password":     onlineChangedPass,
	}, nil); st != http.StatusOK {
		t.Fatalf("changing temporary password: %d %v", st, body)
	}
	stAudit, auditResp := client.do(http.MethodGet, "/audit", nil, nil)
	if stAudit != http.StatusOK {
		t.Fatalf("GET /audit after online reset-password: %d %v", stAudit, auditResp)
	}
	rawAudit := string(mustMarshal(t, auditResp))
	if strings.Contains(rawAudit, running.Password) || strings.Contains(rawAudit, "$argon2id$") {
		t.Errorf("GET /audit leaked password or hash: %s", rawAudit)
	}
	auditItems, _ := auditResp["items"].([]any)
	foundOnlineAudit := false
	for _, it := range auditItems {
		rec, _ := it.(map[string]any)
		if rec["origin"] == string(store.SourceCLI) && rec["action"] == "account.reset_password" && rec["target"] == "alice" {
			foundOnlineAudit = true
			break
		}
	}
	if !foundOnlineAudit {
		t.Errorf("GET /audit missing CLI account.reset_password entry for alice: %s", rawAudit)
	}
	if r, _ := reset(t, exitFailure, "--json", "nobody"); r.Error != "there is no account with this name" {
		t.Errorf("of an account that does not exist: %+v", r)
	}

	// Something is listening, and it is not the server.
	must(t, os.Rename(filepath.Join(dir, localSocket), filepath.Join(dir, "away")))
	if r, _ := reset(t, exitFailure, "--json", "alice"); !strings.Contains(r.Error, "the server is running and has no local socket") {
		t.Errorf("without the socket: %+v", r)
	}
	must(t, os.Rename(filepath.Join(dir, "away"), filepath.Join(dir, localSocket)))
	stopServe(t, e, done)
	if _, err := os.Stat(filepath.Join(dir, localSocket)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the socket after the server stopped: %v", err)
	}
	out := e.stdout.String()
	if r := record(t, out, "temporary password given by the local operator"); r["user"] != "alice" || strings.Contains(out, running.Password) {
		t.Errorf("stdout:\n%s", out)
	}

	// With the server stopped.
	_, stopped := reset(t, exitOK, "alice")
	if text := stopped.stdout.String(); !strings.HasPrefix(text, "Temporary password of alice: ") || strings.Contains(text, running.Password) {
		t.Errorf("stdout %q", text)
	}
	offlineFirstLine, _, _ := strings.Cut(stopped.stdout.String(), "\n")
	offlinePass := strings.TrimPrefix(offlineFirstLine, "Temporary password of alice: ")
	if len(offlinePass) != 23 {
		t.Errorf("unexpected offline temporary password length: %q", offlinePass)
	}
	other := newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir})
	other.sys.euid = func() int { return os.Geteuid() + 1 }
	if code := other.run("admin", "reset-password", "alice"); code != exitFailure || !strings.Contains(other.stderr.String(), "run this command as that user") {
		t.Errorf("as another user: exit code %d, stderr %q", code, other.stderr.String())
	}

	// Verify both online and offline password resets persisted in audit_log without leaking passwords or hashes.
	db, err := store.Open(t.Context(), dir)
	must(t, err)
	auditPage, err := db.ListAudit(t.Context(), store.AuditFilter{Limit: 50})
	must(t, err)
	resetAuditCount := 0
	for _, entry := range auditPage.Items {
		if entry.Origin == string(store.SourceCLI) && entry.Action == "account.reset_password" && entry.Target == "alice" {
			resetAuditCount++
		}
		for _, secret := range []string{running.Password, offlinePass, onlineChangedPass, "$argon2id$"} {
			if secret != "" && (strings.Contains(entry.Detail, secret) || strings.Contains(entry.Target, secret)) {
				t.Errorf("audit_log entry leaked secret %q: %+v", secret, entry)
			}
		}
	}
	if resetAuditCount != 2 {
		t.Errorf("expected 2 CLI account.reset_password audit entries (online + offline), got %d: %+v", resetAuditCount, auditPage.Items)
	}

	// The last active administrator cannot be deactivated, so the account is changed in the database.
	item, err := db.Item(t.Context(), store.Key{Kind: store.KindAccount, Account: "alice"})
	must(t, err)
	item.Value.Data = bytes.Replace(item.Value.Data, []byte(`"active":true`), []byte(`"active":false`), 1)
	commitEdit(t, db, store.EditItem{Key: item.Key, Base: item.Version, Value: item.Value})
	must(t, db.Close())
	if _, e := reset(t, exitOK, "alice"); !strings.Contains(e.stdout.String(), "The account is not active") {
		t.Errorf("stdout %q", e.stdout.String())
	}
}

const fs0600Socket = os.ModeSocket | 0o600

func TestResetPasswordUsage(t *testing.T) {
	for _, args := range [][]string{{}, {"--json"}, {"a", "b"}, {"a", "--nothing"}} {
		e := newTestEnv(t, nil)
		if code := e.run(append([]string{"admin", "reset-password"}, args...)...); code != exitUsage || !strings.Contains(e.stderr.String(), "<account>") {
			t.Errorf("%q: exit code %d, stderr %q", args, code, e.stderr.String())
		}
	}
	e := newTestEnv(t, map[string]string{"UDNS_LOG_LEVEL": "loud"})
	if code := e.run("admin", "reset-password", "a"); code != exitFailure {
		t.Errorf("with an invalid configuration: exit code %d", code)
	}
}

// TestLocalSocketOff: a path that does not fit a socket only takes the command away.
func TestLocalSocketOff(t *testing.T) {
	dir := filepath.Join(t.TempDir(), strings.Repeat("long", 30))
	must(t, os.Mkdir(dir, 0o700))
	out := startOnce(t, map[string]string{"UDNS_DATA_DIR": dir, "UDNS_ADMIN_USERNAME": "alice", "UDNS_ADMIN_PASSWORD": adminPassword})
	if !hasRecord(t, out, "the local socket is off; local CLI commands (status, healthcheck, admin reset-password, server remove, query-log, debug, backup) cannot reach the running server") || strings.Contains(out, dir) {
		t.Errorf("stdout:\n%s", out)
	}
	e := newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir})
	if code := e.run("admin", "reset-password", "alice"); code != exitOK {
		t.Errorf("with the server stopped: exit code %d, stderr %q", code, e.stderr.String())
	}
}

// TestLocalSocketOfAnother: what answers is not the server, and nobody knows what it did.
func TestLocalSocketOfAnother(t *testing.T) {
	dir := shortDir(t)
	ln, err := listenLocal(dir)
	must(t, err)
	srv := &http.Server{Handler: http.NotFoundHandler(), ReadHeaderTimeout: startTimeout}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()
	e := newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir})
	if code := e.run("admin", "reset-password", "alice"); code != exitFailure || !strings.Contains(e.stderr.String(), "it answered 404 Not Found") {
		t.Errorf("exit code %d, stderr %q", code, e.stderr.String())
	}
}

func unixHTTPClient(sockPath string) *http.Client {
	return &http.Client{
		Timeout: endLimit,
		Transport: &http.Transport{
			Proxy:             nil,
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
	}
}

// TestServeAPIUnixOnlyAndDoH verifies that a server configured solely with
// http.unix_socket (and DoH enabled) creates the socket atomically with mode
// 0600, leaves no temporary directory behind, serves both HTTP/API and DoH
// queries, and removes its socket on clean shutdown.
func TestServeAPIUnixOnlyAndDoH(t *testing.T) {
	dir := shortDir(t)
	sockDir := shortDir(t)
	sockPath := filepath.Join(sockDir, "http.sock")
	seedZone(t, dir)

	e := newTestEnv(t, map[string]string{
		"UDNS_DATA_DIR":         dir,
		"UDNS_DNS_LISTEN":       "",
		"UDNS_HTTP_LISTEN":      "",
		"UDNS_HTTPS_LISTEN":     "",
		"UDNS_SYNC_LISTEN":      "",
		"UDNS_HTTP_UNIX_SOCKET": sockPath,
		"UDNS_DOH_ENABLED":      "true",
		"UDNS_TRUSTED_PROXIES":  "127.0.0.1/32",
	})
	_, done := startServe(t, e)

	info, err := os.Lstat(sockPath)
	must(t, err)
	if info.Mode() != fs0600Socket {
		t.Errorf("http.unix_socket mode = %v, want %v", info.Mode(), fs0600Socket)
	}
	entries, err := os.ReadDir(sockDir)
	must(t, err)
	if len(entries) != 1 || entries[0].Name() != "http.sock" {
		t.Errorf("unexpected entries left in socket dir: %v", entries)
	}

	client := unixHTTPClient(sockPath)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://unix/", http.NoBody)
	must(t, err)
	resp, err := client.Do(req)
	must(t, err)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET / over http.unix_socket = %d, want 200", resp.StatusCode)
	}

	status, desc, _ := askDoH(t, client, "http://unix", http.MethodGet, "www."+testZone, map[string]string{
		"X-Forwarded-For":   "198.51.100.7",
		"X-Forwarded-Proto": "https",
	})
	if status != http.StatusOK || !strings.Contains(desc, "NOERROR") || !strings.Contains(desc, "192.0.2.1") {
		t.Errorf("DoH GET over http.unix_socket = %d %q", status, desc)
	}

	stopServe(t, e, done)
	if _, err := os.Lstat(sockPath); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("http.unix_socket after clean shutdown: %v, want ErrNotExist", err)
	}
}

// TestServeAPIUnixRefusesActiveSocket verifies that serve refuses to overwrite
// an active Unix listener at http.unix_socket and never leaks sockPath.
func TestServeAPIUnixRefusesActiveSocket(t *testing.T) {
	sockDir := shortDir(t)
	sockPath := filepath.Join(sockDir, "active.sock")

	activeLn, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	must(t, err)
	defer func() { _ = activeLn.Close() }()
	activeInfo, err := os.Lstat(sockPath)
	must(t, err)
	go func() {
		for {
			c, aerr := activeLn.Accept()
			if aerr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	e := newTestEnv(t, map[string]string{
		"UDNS_HTTP_LISTEN":      "",
		"UDNS_HTTP_UNIX_SOCKET": sockPath,
	})
	code := e.run("serve")
	if code != exitFailure {
		t.Fatalf("exit code = %d, want %d; stderr=%q", code, exitFailure, e.stderr.String())
	}
	stderr := e.stderr.String()
	if !strings.Contains(stderr, "http.unix_socket: http.unix_socket is already in use by another process") {
		t.Errorf("stderr = %q, want active socket error", stderr)
	}
	if strings.Contains(stderr, sockPath) {
		t.Errorf("stderr leaked sockPath %q: %q", sockPath, stderr)
	}

	afterInfo, err := os.Lstat(sockPath)
	must(t, err)
	if !os.SameFile(activeInfo, afterInfo) {
		t.Fatal("active Unix socket inode was replaced")
	}
	var d net.Dialer
	conn, err := d.DialContext(t.Context(), "unix", sockPath)
	must(t, err)
	_ = conn.Close()
}

// TestServeAPIUnixRefusesNonSockets verifies that regular files, symlinks, and
// directories at http.unix_socket are rejected untouched and without leaking sockPath.
func TestServeAPIUnixRefusesNonSockets(t *testing.T) {
	t.Run("regular file", func(t *testing.T) {
		sockDir := shortDir(t)
		sockPath := filepath.Join(sockDir, "regular.sock")
		must(t, os.WriteFile(sockPath, []byte("keep-me"), 0o600))

		e := newTestEnv(t, map[string]string{
			"UDNS_HTTP_LISTEN":      "",
			"UDNS_HTTP_UNIX_SOCKET": sockPath,
		})
		if code := e.run("serve"); code != exitFailure {
			t.Fatalf("exit code = %d, want %d", code, exitFailure)
		}
		stderr := e.stderr.String()
		if !strings.Contains(stderr, "http.unix_socket: http.unix_socket exists and is not a socket") {
			t.Errorf("stderr = %q", stderr)
		}
		if strings.Contains(stderr, sockPath) {
			t.Errorf("stderr leaked sockPath %q: %q", sockPath, stderr)
		}
		got, err := os.ReadFile(sockPath)
		must(t, err)
		if string(got) != "keep-me" {
			t.Errorf("regular file modified: %q", got)
		}
	})

	t.Run("symlink to socket", func(t *testing.T) {
		sockDir := shortDir(t)
		target := filepath.Join(sockDir, "target.sock")
		staleLn, err := net.ListenUnix("unix", &net.UnixAddr{Name: target, Net: "unix"})
		must(t, err)
		staleLn.SetUnlinkOnClose(false)
		must(t, staleLn.Close())

		sockPath := filepath.Join(sockDir, "link.sock")
		must(t, os.Symlink(target, sockPath))

		e := newTestEnv(t, map[string]string{
			"UDNS_HTTP_LISTEN":      "",
			"UDNS_HTTP_UNIX_SOCKET": sockPath,
		})
		if code := e.run("serve"); code != exitFailure {
			t.Fatalf("exit code = %d, want %d", code, exitFailure)
		}
		stderr := e.stderr.String()
		if !strings.Contains(stderr, "http.unix_socket exists and is not a socket") {
			t.Errorf("stderr = %q", stderr)
		}
		if strings.Contains(stderr, sockPath) || strings.Contains(stderr, target) {
			t.Errorf("stderr leaked path: %q", stderr)
		}
		if info, err := os.Lstat(sockPath); err != nil || info.Mode().Type() != fs.ModeSymlink {
			t.Errorf("symlink changed: info=%v err=%v", info, err)
		}
	})

	t.Run("directory", func(t *testing.T) {
		sockDir := shortDir(t)
		sockPath := filepath.Join(sockDir, "dir.sock")
		must(t, os.Mkdir(sockPath, 0o700))

		e := newTestEnv(t, map[string]string{
			"UDNS_HTTP_LISTEN":      "",
			"UDNS_HTTP_UNIX_SOCKET": sockPath,
		})
		if code := e.run("serve"); code != exitFailure {
			t.Fatalf("exit code = %d, want %d", code, exitFailure)
		}
		stderr := e.stderr.String()
		if !strings.Contains(stderr, "http.unix_socket exists and is not a socket") || strings.Contains(stderr, sockPath) {
			t.Errorf("stderr = %q", stderr)
		}
		if info, err := os.Lstat(sockPath); err != nil || !info.IsDir() {
			t.Errorf("directory changed: info=%v err=%v", info, err)
		}
	})
}

// TestServeAPIUnixReplacesStaleSocket verifies that a dead socket left behind
// by a crashed process is replaced atomically with a new 0600 socket inode.
func TestServeAPIUnixReplacesStaleSocket(t *testing.T) {
	sockDir := shortDir(t)
	sockPath := filepath.Join(sockDir, "stale.sock")

	staleLn, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	must(t, err)
	staleLn.SetUnlinkOnClose(false)
	must(t, os.Chmod(sockPath, 0o644))
	must(t, staleLn.Close())
	staleInfo, err := os.Lstat(sockPath)
	must(t, err)

	e := newTestEnv(t, map[string]string{
		"UDNS_HTTP_LISTEN":      "",
		"UDNS_HTTP_UNIX_SOCKET": sockPath,
	})
	_, done := startServe(t, e)

	liveInfo, err := os.Lstat(sockPath)
	must(t, err)
	if liveInfo.Mode() != fs0600Socket {
		t.Errorf("replaced socket mode = %v, want %v", liveInfo.Mode(), fs0600Socket)
	}
	if os.SameFile(staleInfo, liveInfo) {
		t.Error("stale socket inode was not replaced")
	}

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://unix/", http.NoBody)
	must(t, err)
	resp, err := unixHTTPClient(sockPath).Do(req)
	must(t, err)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET / over replaced socket = %d, want 200", resp.StatusCode)
	}

	stopServe(t, e, done)
	if _, err := os.Lstat(sockPath); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("socket after shutdown: %v, want ErrNotExist", err)
	}
}

// TestServeAPIUnixShutdownPreservesReplacedInode verifies that shutdown does
// not remove http.unix_socket when another inode replaced it while running.
func TestServeAPIUnixShutdownPreservesReplacedInode(t *testing.T) {
	sockDir := shortDir(t)
	sockPath := filepath.Join(sockDir, "http.sock")

	e := newTestEnv(t, map[string]string{
		"UDNS_HTTP_LISTEN":      "",
		"UDNS_HTTP_UNIX_SOCKET": sockPath,
	})
	_, done := startServe(t, e)

	origInfo, err := os.Lstat(sockPath)
	must(t, err)

	// Atomically swap sockPath with a different socket inode while serve is running.
	otherPath := filepath.Join(sockDir, "other.sock")
	otherLn, err := net.ListenUnix("unix", &net.UnixAddr{Name: otherPath, Net: "unix"})
	must(t, err)
	otherLn.SetUnlinkOnClose(false)
	defer func() {
		_ = otherLn.Close()
		_ = os.Remove(sockPath)
	}()
	must(t, os.Rename(otherPath, sockPath))
	replacedInfo, err := os.Lstat(sockPath)
	must(t, err)
	if os.SameFile(origInfo, replacedInfo) {
		t.Fatal("replacement socket unexpectedly shared original inode")
	}

	stopServe(t, e, done)

	afterInfo, err := os.Lstat(sockPath)
	must(t, err)
	if !os.SameFile(replacedInfo, afterInfo) {
		t.Fatal("shutdown removed or altered the replacement inode at sockPath")
	}
}

// TestListenUnixAtomicShortPrefixFallback verifies that listenUnixAtomic falls
// back to the short temp prefix near the sun_path length bound and still binds
// atomically with mode 0600 and cleans up its temporary directory.
func TestListenUnixAtomicShortPrefixFallback(t *testing.T) {
	base := shortDir(t)
	// Pad dir so len(dir)+len("/.udns-http-")+10+len("/s") > unixMaxSunPath (103),
	// while len(dir)+len("/.s")+10+len("/s") <= unixMaxSunPath.
	targetLen := unixMaxSunPath - len("/.s") - 10 - len("/s") - 2 // 86 bytes
	if len(base) >= targetLen {
		t.Skipf("temp dir base %q (%d bytes) already too long", base, len(base))
	}
	pad := strings.Repeat("d", targetLen-len(base)-1)
	dir := filepath.Join(base, pad)
	must(t, os.Mkdir(dir, 0o700))

	sockPath := filepath.Join(dir, "h.sock")
	ln, ownedInfo, err := listenUnixAtomic(sockPath)
	must(t, err)
	defer func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}()

	cur, err := os.Lstat(sockPath)
	must(t, err)
	if cur.Mode() != fs0600Socket {
		t.Errorf("mode = %v, want %v", cur.Mode(), fs0600Socket)
	}
	if !os.SameFile(ownedInfo, cur) {
		t.Error("ownedInfo does not match final socket inode")
	}
	entries, err := os.ReadDir(dir)
	must(t, err)
	if len(entries) != 1 || entries[0].Name() != "h.sock" {
		t.Errorf("unexpected leftover entries in dir: %v", entries)
	}
}
