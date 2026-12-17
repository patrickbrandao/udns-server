package containers

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

type probeHTTPReply struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}

// containerHTTP runs `probe http` inside the network namespace of service svc (so loopback
// endpoints 127.0.0.1:2055 and 127.0.0.1:2080 are reachable without changing the compose setup).
func (r *run) containerHTTP(t *testing.T, svc, method, url string, headers map[string]string, body string) probeHTTPReply {
	t.Helper()
	args := []string{
		"--rm", "--name", r.project + "-http-" + randomHex(t, 4),
		"--network", "container:" + r.containers[svc],
		"--user", serviceUser, "--read-only", "--cap-drop", "ALL",
		"--security-opt", "no-new-privileges:true",
		"-v", r.probe + ":/probe:ro", "--entrypoint", "/probe",
		r.imageRef(), "http", method, url,
	}
	for k, v := range headers {
		args = append(args, "-H", k+": "+v)
	}
	if body != "" {
		args = append(args, "-body", body)
	}
	res := r.ownContainer("run", args...)
	if res.err != nil {
		t.Fatalf("%s %s %s via probe failed: %v", svc, method, url, res.err)
	}
	var out probeHTTPReply
	if err := json.Unmarshal([]byte(res.stdout), &out); err != nil {
		t.Fatalf("%s %s %s invalid probe output %q: %v", svc, method, url, res.stdout, err)
	}
	return out
}

func queryA(t *testing.T, network, addr, qname string) (string, error) {
	t.Helper()
	name, err := dns.ParseName(qname)
	if err != nil {
		return "", err
	}
	var b dns.Builder
	b.Reset(make([]byte, dns.MaxMessageLen), dns.Header{ID: 0x55aa})
	if err := b.AddQuestion(dns.Question{Name: name, Type: dns.TypeA, Class: dns.ClassIN}); err != nil {
		return "", err
	}
	wire, err := b.Finish()
	if err != nil {
		return "", err
	}
	var d net.Dialer
	conn, err := d.DialContext(t.Context(), network, addr)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return "", err
	}
	var raw []byte
	if network == "tcp" {
		frame := append(binary.BigEndian.AppendUint16(nil, uint16(len(wire)&0xffff)), wire...)
		if _, err := conn.Write(frame); err != nil {
			return "", err
		}
		var hdr [2]byte
		if _, err := conn.Read(hdr[:]); err != nil {
			return "", err
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		raw = make([]byte, n)
		for got := 0; got < n; {
			k, rerr := conn.Read(raw[got:])
			if rerr != nil {
				return "", rerr
			}
			got += k
		}
	} else {
		if _, err := conn.Write(wire); err != nil {
			return "", err
		}
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err != nil {
			return "", err
		}
		raw = buf[:n]
	}
	var resp dns.Message
	if err := resp.Unpack(raw); err != nil {
		return "", err
	}
	text := resp.Header.RCode.String()
	for rr := range resp.Records(dns.SectionAnswer) {
		text += " " + string(dns.AppendData(nil, rr.Type, rr.Data))
	}
	return text, nil
}

// checkSync verifies that the three servers in deploy/dev formed a real synchronized group:
// udns2 and udns3 joined via first copy, all three report synchronized state in /metrics and the
// API, and a zone/record created on udns1 via the API is answered over DNS by all three servers.
func (r *run) checkSync(t *testing.T) {
	// 1. udns2 and udns3 must have completed initial copy (neither has UDNS_SYNC_NEW_GROUP).
	for _, svc := range []string{"udns2", "udns3"} {
		logs := r.logs(r.containers[svc])
		if !strings.Contains(logs, "the first copy of the data of the group is complete") {
			t.Fatalf("%s did not log first copy completion; logs:\n%s", svc, logs)
		}
	}

	// 2. All three servers must report ready and synchronized with 2 connected peers in /metrics.
	for _, svc := range []string{"udns1", "udns2", "udns3"} {
		deadline := time.Now().Add(20 * time.Second)
		for {
			rep := r.containerHTTP(t, svc, http.MethodGet, "http://127.0.0.1:2055/metrics", nil, "")
			if rep.Status == http.StatusOK &&
				strings.Contains(rep.Body, "\nudns_ready 1\n") &&
				strings.Contains(rep.Body, "\nudns_sync_state{state=\"synchronized\"} 1\n") &&
				strings.Contains(rep.Body, "\nudns_sync_peers 2\n") &&
				strings.Contains(rep.Body, "\nudns_sync_peers_connected 2\n") {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s did not reach synchronized metrics (status=%d):\n%s", svc, rep.Status, rep.Body)
			}
			time.Sleep(500 * time.Millisecond)
		}
	}

	// 3. Sign in on udns1 loopback HTTP API, change temporary password, inspect /status & /servers,
	// and create a zone + A record.
	adminPass := readDotenv(t, r.secrets)["UDNS_ADMIN_PASSWORD"]
	newPass := randomHex(t, 16)
	signInBody := fmt.Sprintf(`{"username":"admin","password":%q}`, adminPass)
	rep := r.containerHTTP(t, "udns1", http.MethodPost, "http://127.0.0.1:2080/api/v1/session", map[string]string{
		"Content-Type":   "application/json",
		"X-UDNS-Request": "web",
	}, signInBody)
	if rep.Status != http.StatusOK {
		t.Fatalf("udns1 sign-in status = %d, body = %s", rep.Status, rep.Body)
	}
	cookie := ""
	for _, line := range strings.Split(rep.Headers["Set-Cookie"], "\n") {
		if strings.HasPrefix(line, "__Host-udns-session=") {
			cookie = strings.SplitN(line, ";", 2)[0]
			break
		}
	}
	if cookie == "" {
		t.Fatalf("udns1 sign-in returned no session cookie; headers = %v", rep.Headers)
	}

	authHeaders := map[string]string{
		"Content-Type":   "application/json",
		"X-UDNS-Request": "web",
		"Cookie":         cookie,
	}
	pwBody := fmt.Sprintf(`{"current_password":%q,"new_password":%q}`, adminPass, newPass)
	if rep := r.containerHTTP(t, "udns1", http.MethodPut, "http://127.0.0.1:2080/api/v1/me/password", authHeaders, pwBody); rep.Status != http.StatusOK {
		t.Fatalf("udns1 change password status = %d, body = %s", rep.Status, rep.Body)
	}

	// Verify /status and /servers on udns1.
	rep = r.containerHTTP(t, "udns1", http.MethodGet, "http://127.0.0.1:2080/api/v1/status", authHeaders, "")
	if rep.Status != http.StatusOK {
		t.Fatalf("udns1 GET /status = %d, body = %s", rep.Status, rep.Body)
	}
	var stObj map[string]any
	if err := json.Unmarshal([]byte(rep.Body), &stObj); err != nil {
		t.Fatalf("decode /status: %v", err)
	}
	if stObj["state"] != "synchronized" || stObj["peers_total"] != float64(2) || stObj["peers_connected"] != float64(2) {
		t.Fatalf("udns1 /status unexpected sync state: %v", stObj)
	}

	rep = r.containerHTTP(t, "udns1", http.MethodGet, "http://127.0.0.1:2080/api/v1/servers", authHeaders, "")
	if rep.Status != http.StatusOK {
		t.Fatalf("udns1 GET /servers = %d, body = %s", rep.Status, rep.Body)
	}
	var srvObj struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal([]byte(rep.Body), &srvObj); err != nil {
		t.Fatalf("decode /servers: %v", err)
	}
	if len(srvObj.Items) != 3 {
		t.Fatalf("udns1 GET /servers returned %d servers, want 3: %s", len(srvObj.Items), rep.Body)
	}

	// Create zone and A record on udns1.
	zonePayload := `{"names":["cluster-sync.example"],"nameservers":["ns1.cluster-sync.example."],"contact":"hostmaster.cluster-sync.example."}`
	if rep := r.containerHTTP(t, "udns1", http.MethodPost, "http://127.0.0.1:2080/api/v1/zones", authHeaders, zonePayload); rep.Status != http.StatusCreated {
		t.Fatalf("udns1 create zone = %d, body = %s", rep.Status, rep.Body)
	}
	putHeaders := map[string]string{
		"Content-Type":   "application/json",
		"X-UDNS-Request": "web",
		"Cookie":         cookie,
		"If-None-Match":  "*",
	}
	rrPayload := `{"ttl":60,"records":["192.0.2.88"]}`
	if rep := r.containerHTTP(t, "udns1", http.MethodPut, "http://127.0.0.1:2080/api/v1/zones/cluster-sync.example/rrsets/www/A", putHeaders, rrPayload); rep.Status != http.StatusOK && rep.Status != http.StatusCreated {
		t.Fatalf("udns1 create A record = %d, body = %s", rep.Status, rep.Body)
	}

	// 4. Confirm udns1, udns2 and udns3 all answer NOERROR 192.0.2.88 over TCP and UDP.
	for _, svc := range []string{"udns1", "udns2", "udns3"} {
		c := r.inspect(t, r.containers[svc])
		tcpAddr := hostPort(t, c, "2053/tcp")
		udpAddr := hostPort(t, c, "2053/udp")
		deadline := time.Now().Add(15 * time.Second)
		for {
			got, err := queryA(t, "tcp", tcpAddr, "www.cluster-sync.example.")
			if err == nil && got == "NOERROR 192.0.2.88" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s TCP DNS did not propagate www.cluster-sync.example (last=%q, err=%v)", svc, got, err)
			}
			time.Sleep(200 * time.Millisecond)
		}
		got, err := queryA(t, "udp", udpAddr, "www.cluster-sync.example.")
		if err != nil || got != "NOERROR 192.0.2.88" {
			t.Fatalf("%s UDP DNS answer = %q (%v), want NOERROR 192.0.2.88", svc, got, err)
		}
	}
	t.Log("sync: udns2 and udns3 joined via first copy, all 3 containers synchronized in /metrics and API, and DNS edits on udns1 propagated to udns2 and udns3")
}
