package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/patrickbrandao/udns-server/internal/dns"
	dnsserver "github.com/patrickbrandao/udns-server/internal/server"
)

func TestF14ServeDoQAndDoHHTTP3EndToEnd(t *testing.T) {
	dir := shortDir(t)
	certFile, keyFile := certificate(t, dir, time.Now().Add(2*time.Hour).Truncate(time.Second))
	cfgFile := filepath.Join(dir, "config.yaml")

	const anyDoQPort = "127.0.0.1:49854"
	var b strings.Builder
	b.WriteString("server:\n  name: ns1.example.net\n")
	b.WriteString("data_dir: " + strconv.Quote(dir) + "\n")
	b.WriteString("dns:\n  listen: " + strconv.Quote("127.0.0.1:"+strconv.Itoa(freePort(t))) + "\n")
	b.WriteString("dot:\n  listen: " + strconv.Quote(anyDoTPort) + "\n")
	b.WriteString("doq:\n  listen: " + strconv.Quote(anyDoQPort) + "\n")
	b.WriteString("doh:\n  enabled: true\n  http3: true\n")
	b.WriteString("http:\n  listen: \"\"\n")
	b.WriteString("https:\n  listen: " + strconv.Quote(anyOtherPort) + "\n  cert_file: " + strconv.Quote(certFile) + "\n  key_file: " + strconv.Quote(keyFile) + "\n")
	b.WriteString("sync:\n  new_group: true\n")
	b.WriteString("admin:\n  username: alice\n  password: " + strconv.Quote(adminPassword) + "\n")
	b.WriteString("log:\n  service: [stdout]\n  query: [file]\n")
	writeFile(t, cfgFile, b.String())

	e := newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir})
	delete(e.vars, "UDNS_DATA_DIR")
	delete(e.vars, "UDNS_SYNC_NEW_GROUP")
	delete(e.vars, "UDNS_HTTP_LISTEN")
	e.dnsAddress = "127.0.0.1:0"
	origListenDNS := e.sys.listenDNS
	e.sys.listenDNS = func(ctx context.Context, o dnsserver.Options) (*dnsserver.Listener, error) {
		if o.DoTAddress == anyDoTPort {
			o.DoTAddress = "127.0.0.1:0"
		}
		if o.DoQAddress == anyDoQPort {
			o.DoQAddress = "127.0.0.1:0"
		}
		return origListenDNS(ctx, o)
	}

	stopServe := runServeAsync(t, e, "--config", cfgFile)
	defer stopServe()

	started := waitRecord(t, e.stdout.String, "started")
	doqAddr, _ := started["doq"].(string)
	httpsAddr, _ := started["https"].(string)
	metricsAddr, _ := started["metrics"].(string)
	if doqAddr == "" || httpsAddr == "" || started["doh_http3"] != true {
		t.Fatalf("unexpected started record: %v", started)
	}

	ac := &apiClient{t: t, base: "https://" + httpsAddr, client: insecureHTTPSClient()}
	adminLoginReady(t, ac)
	createTestZoneAPI(t, ac, "quic.example")
	if st, body := ac.do(http.MethodPut, "/zones/quic.example/rrsets/www/A", map[string]any{
		"ttl": 300, "records": []string{"198.51.100.99"},
	}, map[string]string{"If-None-Match": "*"}); st != http.StatusOK && st != http.StatusCreated {
		t.Fatalf("create www record: %d %v", st, body)
	}
	// Enable global query log.
	_, qlState := ac.do(http.MethodGet, "/query-log", nil, nil)
	qlVer, _ := qlState["version"].(string)
	if st, body := ac.do(http.MethodPut, "/query-log", map[string]any{"enabled": true, "hours": 1},
		map[string]string{"If-Match": `"` + qlVer + `"`}); st != http.StatusOK {
		t.Fatalf("enable query-log: %d %v", st, body)
	}

	// Build DNS query for www.quic.example A.
	var bd dns.Builder
	qbuf := make([]byte, dns.MaxMessageLen)
	bd.Reset(qbuf, dns.Header{ID: 0x7777, RecursionDesired: true})
	qn, err := dns.ParseName("www.quic.example.")
	if err != nil {
		t.Fatal(err)
	}
	if err := bd.AddQuestion(dns.Question{Name: qn, Type: dns.TypeA, Class: dns.ClassIN}); err != nil {
		t.Fatal(err)
	}
	qWire, err := bd.Finish()
	if err != nil {
		t.Fatal(err)
	}
	qWire = append([]byte(nil), qWire...)

	// 1. Query over DoQ (RFC 9250).
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	qconn, err := quic.DialAddr(ctx, doqAddr, &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // self-signed test cert
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{"doq"},
	}, nil)
	if err != nil {
		t.Fatalf("DoQ dial %s: %v", doqAddr, err)
	}
	st, err := qconn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("DoQ OpenStreamSync: %v", err)
	}
	var lhdr [2]byte
	binary.BigEndian.PutUint16(lhdr[:], uint16(len(qWire)&0xffff))
	_, _ = st.Write(lhdr[:])
	_, _ = st.Write(qWire)
	_ = st.Close()
	if _, err := io.ReadFull(st, lhdr[:]); err != nil {
		t.Fatalf("DoQ read len: %v", err)
	}
	respWire := make([]byte, int(binary.BigEndian.Uint16(lhdr[:])))
	if _, err := io.ReadFull(st, respWire); err != nil {
		t.Fatalf("DoQ read resp: %v", err)
	}
	_ = qconn.CloseWithError(dnsserver.DoQNoError, "")
	var dm dns.Message
	if err := dm.Unpack(respWire); err != nil || dm.Header.RCode != dns.RCodeNoError {
		t.Fatalf("DoQ reply invalid: err=%v rcode=%v", err, dm.Header.RCode)
	}

	// 2. Query over DoH HTTP/3 (GET & POST).
	h3Tr := &http3.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // self-signed test cert
			MinVersion:         tls.VersionTLS13,
		},
	}
	defer func() { _ = h3Tr.Close() }()
	h3Client := &http.Client{Transport: h3Tr}
	reqPost, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+httpsAddr+"/dns-query", bytes.NewReader(qWire))
	reqPost.Header.Set("Content-Type", "application/dns-message")
	reqPost.Header.Set("Accept", "application/dns-message")
	resPost, err := h3Client.Do(reqPost)
	if err != nil {
		t.Fatalf("DoH-H3 POST: %v", err)
	}
	_, _ = io.ReadAll(resPost.Body)
	_ = resPost.Body.Close()
	if resPost.StatusCode != http.StatusOK || resPost.ProtoMajor != 3 {
		t.Fatalf("DoH-H3 POST status=%d proto=%s", resPost.StatusCode, resPost.Proto)
	}

	reqGet, _ := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://"+httpsAddr+"/dns-query?dns="+base64.RawURLEncoding.EncodeToString(qWire), nil)
	reqGet.Header.Set("Accept", "application/dns-message")
	resGet, err := h3Client.Do(reqGet)
	if err != nil {
		t.Fatalf("DoH-H3 GET: %v", err)
	}
	_, _ = io.ReadAll(resGet.Body)
	_ = resGet.Body.Close()
	if resGet.StatusCode != http.StatusOK || resGet.ProtoMajor != 3 {
		t.Fatalf("DoH-H3 GET status=%d proto=%s", resGet.StatusCode, resGet.Proto)
	}

	// 3. Verify /metrics exposes both transport="doq" and transport="doh-h3".
	waitMetrics(t, "http://"+metricsAddr+"/metrics", "DoQ and DoH-H3 metrics", func(body string) bool {
		return strings.Contains(body, `udns_dns_answers_total{transport="doq",type="A",rcode="NOERROR"} 1`) &&
			strings.Contains(body, `udns_dns_answers_total{transport="doh-h3",type="A",rcode="NOERROR"} 2`)
	})
}
