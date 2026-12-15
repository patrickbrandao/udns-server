package containers

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// linkedFile finds the files that the page of the interface loads.
var linkedFile = regexp.MustCompile(`(?:src|href)="(/[^"]+)"`)

// checkInterface: the image has the web interface, and delivers it at the ports that Docker publishes. Passwords are
// taken over HTTPS and from a proxy of the list, and not over HTTP, whatever the client writes in its headers (specs/003).
func (r *run) checkInterface(t *testing.T) {
	c := r.inspect(t, r.containers["udns1"])
	plain := "http://" + hostPort(t, c, "2080/tcp")
	r.checkPage(t, plain)
	r.checkSignIn(t, plain, "", http.StatusForbidden)
	r.checkSignIn(t, plain, "https", http.StatusForbidden) // forged: no proxy is in the list

	// Another one, with a certificate, where the test itself is the proxy.
	name := r.project + "-interface"
	certificates := filepath.Join(r.shared, "certificate")
	writeCertificate(t, certificates)
	if res := r.ownContainer("run", "-d", "--name", name, "--read-only", "--cap-drop", "ALL", "--env-file", r.secrets,
		"-v", certificates+":/certificate:ro", "-p", bindAddress+"::2080", "-p", bindAddress+"::2443",
		"-e", "UDNS_SYNC_NEW_GROUP=true", "-e", "UDNS_ADMIN_USERNAME=admin",
		"-e", "UDNS_HTTPS_CERT_FILE=/certificate/cert.pem", "-e", "UDNS_HTTPS_KEY_FILE=/certificate/private.pem",
		"-e", "UDNS_TRUSTED_PROXIES=10.0.0.0/8,172.16.0.0/12,192.168.0.0/16", r.imageRef()); res.err != nil {
		t.Fatal(res.err)
	}
	for deadline := time.Now().Add(healthyWithin); r.cmd(nil, nil, "docker", "exec", name, "/usr/local/bin/udns-server", "healthcheck").err != nil; {
		if time.Now().After(deadline) {
			t.Fatalf("%s is not ready %s after its start; logs:\n%s", name, healthyWithin, r.logs(name))
		}
		time.Sleep(250 * time.Millisecond)
	}
	c = r.inspect(t, name)
	encrypted, proxied := "https://"+hostPort(t, c, "2443/tcp"), "http://"+hostPort(t, c, "2080/tcp")
	r.checkPage(t, encrypted)
	r.checkPage(t, proxied)
	r.checkSignIn(t, encrypted, "", http.StatusOK)
	r.checkSignIn(t, proxied, "https", http.StatusOK)
	r.checkSignIn(t, proxied, "http", http.StatusForbidden)
	if res := r.cmd(nil, nil, "docker", "rm", "-f", "-v", name); res.err != nil {
		t.Fatal(res.err)
	}
	if !t.Failed() {
		t.Log("interface: the page and its files over HTTP, over HTTPS and from a proxy; a password is refused over HTTP, also with a forged X-Forwarded-Proto")
	}
}

// hostPort returns the address in this machine of a published port.
func hostPort(t *testing.T, c container, port string) string {
	t.Helper()
	published := c.NetworkSettings.Ports[port]
	if len(published) == 0 {
		t.Fatalf("the port %s is not published", port)
	}
	return bindAddress + ":" + published[0].HostPort
}

// writeCertificate writes an ephemeral certificate and key that the container user (10001) can
// read through a bind mount, even when the host runs with a restrictive umask such as 077. The
// parent run folder keeps its own permissions so the execution folder stays isolated.
func writeCertificate(t *testing.T, dir string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"udns.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, block := range map[string]*pem.Block{"cert.pem": {Type: "CERTIFICATE", Bytes: der}, "private.pem": {Type: "PRIVATE KEY", Bytes: private}} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// ask makes a request, and returns the status, the headers and the body of the answer.
func (r *run) ask(t *testing.T, method, url string, header map[string]string, body []byte) (int, http.Header, string) {
	t.Helper()
	q, err := http.NewRequestWithContext(r.ctx, method, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range header {
		q.Header.Set(name, value)
	}
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // G402: the certificate is of the test
	answer, err := client.Do(q)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = answer.Body.Close() }()
	text, err := io.ReadAll(answer.Body)
	if err != nil {
		t.Fatal(err)
	}
	return answer.StatusCode, answer.Header, string(text)
}

// checkPage: the page is the interface, and not the one that says that it was not built, and its files are there.
func (r *run) checkPage(t *testing.T, base string) {
	t.Helper()
	status, header, page := r.ask(t, http.MethodGet, base+"/zones", nil, nil)
	files := linkedFile.FindAllStringSubmatch(page, -1)
	if status != http.StatusOK || !strings.Contains(header.Get("Content-Security-Policy"), "default-src 'self'") ||
		strings.Contains(page, "was not built") || len(files) < 3 { // the icon, the style and the script
		t.Fatalf("%s: not the page of the interface: %d %v\n%s", base, status, header, page)
	}
	for _, file := range files {
		if status, header, _ := r.ask(t, http.MethodGet, base+file[1], nil, nil); status != http.StatusOK || strings.Contains(header.Get("Content-Type"), "html") {
			t.Errorf("%s%s: %d %v", base, file[1], status, header)
		}
	}
	if status, header, _ := r.ask(t, http.MethodGet, base+"/api/nothing", nil, nil); status != http.StatusNotFound || header.Get("Content-Type") != "application/problem+json" {
		t.Errorf("%s/api/nothing: %d %v", base, status, header)
	}
}

// checkSignIn signs in with the first administrator. forwarded, when not empty, goes in X-Forwarded-Proto.
func (r *run) checkSignIn(t *testing.T, base, forwarded string, want int) {
	t.Helper()
	header := map[string]string{"Content-Type": "application/json", "X-UDNS-Request": "web"}
	if forwarded != "" {
		header["X-Forwarded-Proto"], header["X-Forwarded-For"] = forwarded, "192.0.2.7"
	}
	body := fmt.Sprintf(`{"username":"admin","password":%q}`, readDotenv(t, r.secrets)["UDNS_ADMIN_PASSWORD"])
	if status, _, _ := r.ask(t, http.MethodPost, base+"/api/v1/session", header, []byte(body)); status != want {
		t.Errorf("signing in at %s with X-Forwarded-Proto %q: %d, want %d", base, forwarded, status, want)
	}
}
