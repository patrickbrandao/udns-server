package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func startMockDNS(t *testing.T, handler func(q dns.Question) (dns.RCode, []dns.Record)) string {
	t.Helper()
	var (
		lc   net.ListenConfig
		pc   net.PacketConn
		ln   net.Listener
		addr string
		err  error
	)
	for range 16 {
		pc, err = lc.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
		if err != nil {
			continue
		}
		addr = pc.LocalAddr().String()
		ln, err = lc.Listen(t.Context(), "tcp", addr)
		if err == nil {
			break
		}
		_ = pc.Close()
		pc = nil
	}
	if err != nil || pc == nil || ln == nil {
		t.Fatalf("bind mock UDP+TCP DNS port: %v", err)
	}
	t.Cleanup(func() {
		_ = pc.Close()
		_ = ln.Close()
	})
	replyWire := func(reqRaw []byte) []byte {
		var req dns.Message
		if err := req.Unpack(reqRaw); err != nil {
			return nil
		}
		rc, answers := handler(req.Question)
		var buf [4096]byte
		var b dns.Builder
		b.Reset(buf[:], dns.Header{ID: req.Header.ID, Response: true, Authoritative: true, RCode: rc})
		_ = b.AddQuestion(req.Question)
		for _, rr := range answers {
			_ = b.AddRecord(dns.SectionAnswer, rr)
		}
		msg, err := b.Finish()
		if err != nil {
			return nil
		}
		out := make([]byte, len(msg))
		copy(out, msg)
		return out
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, raddr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if resp := replyWire(buf[:n]); len(resp) > 0 {
				_, _ = pc.WriteTo(resp, raddr)
			}
		}
	}()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				var lbuf [2]byte
				if _, err := io.ReadFull(c, lbuf[:]); err != nil {
					return
				}
				raw := make([]byte, binary.BigEndian.Uint16(lbuf[:]))
				if _, err := io.ReadFull(c, raw); err != nil {
					return
				}
				if resp := replyWire(raw); len(resp) > 0 {
					framed := make([]byte, 2+len(resp))
					binary.BigEndian.PutUint16(framed[:2], uint16(len(resp))) //nolint:gosec // G115: short test DNS message
					copy(framed[2:], resp)
					_, _ = c.Write(framed)
				}
			}(conn)
		}
	}()
	return addr
}

func mustRR(t *testing.T, owner string, typ dns.Type, val string) dns.Record {
	t.Helper()
	n, err := dns.ParseName(owner)
	if err != nil {
		t.Fatal(err)
	}
	set, err := dns.ParseRRset(n, typ, 300, []string{val}, n)
	if err != nil {
		t.Fatal(err)
	}
	for r := range set.Records() {
		return r
	}
	t.Fatalf("no record for %s %s", owner, typ)
	return dns.Record{}
}

func TestCLIUsageCertAndSecrets(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pki")
	var out bytes.Buffer
	if err := runMain(t.Context(), []string{"cert", "-dir", dir, "-hosts", "mt,ns-new,127.0.0.1"}, &out); err != nil {
		t.Fatalf("cert: %v", err)
	}
	for _, f := range []string{"ca.crt", "cert.pem", "key.pem"} {
		if st, err := os.Stat(filepath.Join(dir, f)); err != nil || st.Size() == 0 {
			t.Fatalf("missing %s: err=%v", f, err)
		}
	}
	for _, args := range [][]string{
		nil,
		{"unknown"},
		{"cert"},
		{"matrix"},
		{"rolling-before"},
		{"rolling-after"},
		{"scan-secrets"},
		{"scan-secrets", "-dir", t.TempDir(), "-secret-file", "invalid"},
	} {
		if err := runMain(t.Context(), args, io.Discard); err == nil {
			t.Errorf("expected error for args %v", args)
		}
	}
	if _, err := newHTTPClient(filepath.Join(t.TempDir(), "missing.crt"), 0); err == nil {
		t.Error("expected error for missing CA")
	}
	badCA := filepath.Join(t.TempDir(), "bad.crt")
	if err := os.WriteFile(badCA, []byte("not-pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newHTTPClient(badCA, 0); err == nil {
		t.Error("expected error for invalid CA PEM")
	}

	// Secret scanning: clean + leak + missing file + empty dir.
	logDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(logDir, "mt.log"), []byte("server started ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	secFile := filepath.Join(t.TempDir(), "master.key")
	if err := os.WriteFile(secFile, bytes.Repeat([]byte{0x5a}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MT_SECRET_UNIT", "UnitTestPassPhrase1")
	out.Reset()
	if err := runMain(t.Context(), []string{"scan-secrets", "-dir", logDir, "-secret-file", "mk=" + secFile}, &out); err != nil {
		t.Fatalf("clean scan-secrets failed: %v", err)
	}
	if !strings.Contains(out.String(), "0 leaks") {
		t.Fatalf("unexpected scan-secrets output: %s", out.String())
	}
	if err := os.WriteFile(filepath.Join(logDir, "bad.log"), []byte("leaked UnitTestPassPhrase1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runMain(t.Context(), []string{"scan-secrets", "-dir", logDir}, io.Discard); err == nil {
		t.Error("expected secret leak detection")
	}
	if _, err := scanLogDirForSecrets(t.TempDir(), nil); err == nil {
		t.Error("expected error for empty log dir")
	}
	if _, err := loadSecretFileForms("missing", filepath.Join(t.TempDir(), "nope")); err == nil {
		t.Error("expected error for missing secret file")
	}
	shortFile := filepath.Join(t.TempDir(), "short.key")
	if err := os.WriteFile(shortFile, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadSecretFileForms("short", shortFile); err == nil {
		t.Error("expected error for short secret file")
	}

	if runtime.GOOS == "linux" {
		if err := runMain(t.Context(), []string{"proc-mem", "-label", "unit", "-max-mib", "65536"}, io.Discard); err != nil {
			t.Logf("proc-mem on linux host: %v", err)
		}
	}
}

func writeJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func writeMCPTool(t *testing.T, w http.ResponseWriter, id json.RawMessage, isErr bool, text string) {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"result": map[string]any{
			"isError": isErr,
			"content": []map[string]any{{"type": "text", "text": text}},
		},
	})
	if err != nil {
		t.Errorf("marshal MCP tool response: %v", err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}

func TestMatrixAgainstMockServer(t *testing.T) {
	origPace := mcpPace
	mcpPace = 0
	t.Cleanup(func() { mcpPace = origPace })

	var (
		mu             sync.Mutex
		rest429Once    = true
		mcp429Once     = true
		acmeZoneCount  = 0
		acmeGroupCount = 0
		acmeViewCount  = 0
	)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		// Identify caller via Bearer token or session cookie.
		actor := "admin"
		if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
			actor = strings.TrimPrefix(auth, "Bearer ")
		} else if ck, err := r.Cookie(sessionCookieName); err == nil {
			actor = ck.Value
		}

		// Handle MCP endpoint.
		if r.URL.Path == "/mcp" {
			if mcp429Once {
				mcp429Once = false
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			var req struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
				Params map[string]any  `json:"params"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.Method == "tools/list" {
				tools := []map[string]any{{"name": "list_zones"}, {"name": "get_zone"}, {"name": "list_views"}}
				if actor == "tok-tadmin-mcp" {
					tools = append(tools, map[string]any{"name": "create_zone"}, map[string]any{"name": "create_record_group"})
				}
				b, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"tools": tools}})
				if err != nil {
					t.Errorf("marshal tools/list: %v", err)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(b)
				return
			}
			name, _ := req.Params["name"].(string)
			args, _ := req.Params["arguments"].(map[string]any)
			vw, _ := args["view"].(string)

			switch actor {
			case "tok-viewop-mcp", "tok-ext-view-internal":
				switch name {
				case "get_zone":
					writeMCPTool(t, w, req.ID, false, `{"name":"example.com","default_view_role":null,"accessible_views":["internal"]}`)
				case "list_views":
					writeMCPTool(t, w, req.ID, false, `{"items":[{"name":"internal","role":"editor"}]}`)
				case "list_records":
					switch vw {
					case "external":
						writeMCPTool(t, w, req.ID, true, `{"code":"not_found"}`)
					case "":
						writeMCPTool(t, w, req.ID, true, `{"code":"view_access_denied"}`)
					default:
						writeMCPTool(t, w, req.ID, false, `{"items":[{"name":"app","type":"A"},{"name":"g-vis","type":"A"}]}`)
					}
				case "apply_changes", "export_zone", "import_zone", "restore":
					switch vw {
					case "external":
						writeMCPTool(t, w, req.ID, true, `{"code":"not_found"}`)
					case "":
						writeMCPTool(t, w, req.ID, true, `{"code":"view_access_denied"}`)
					default:
						writeMCPTool(t, w, req.ID, false, `{"ok":true}`)
					}
				case "get_history":
					writeMCPTool(t, w, req.ID, false, `{"items":[{"id":"b1","changes":[{"name":"svc"}]}]}`)
				}
			case "tok-nogrp-mcp":
				writeMCPTool(t, w, req.ID, true, `{"code":"not_found"}`)
			case "tok-gv-mcp":
				switch name {
				case "attach_record_group":
					writeMCPTool(t, w, req.ID, false, `{"batch":"ba1"}`)
				case "apply_group_changes":
					writeMCPTool(t, w, req.ID, true, `{"code":"forbidden"}`)
				case "get_record_group":
					writeMCPTool(t, w, req.ID, false, `{"name":"std-site-01","zone_count":2,"zones":[{"zone":"cliente-a.com"}]}`)
				}
			case "tok-ge-mcp":
				if name == "apply_group_changes" {
					writeMCPTool(t, w, req.ID, false, `{"batch":"bg1","impacted_zones_count":0,"impacted_zones":[]}`)
				} else {
					writeMCPTool(t, w, req.ID, true, `{"code":"forbidden"}`)
				}
			case "tok-ga-mcp":
				switch name {
				case "update_record_group":
					writeMCPTool(t, w, req.ID, false, `{"name":"grp-admin-own","version":"gv3"}`)
				case "delete_record_group":
					writeMCPTool(t, w, req.ID, false, `{"deleted":true}`)
				}
			case "tok-scoped-global-admin":
				writeMCPTool(t, w, req.ID, false, `{"name":"std-site-01","zone_count":1,"zones":[{"zone":"cliente-a.com","view":"internal"}]}`)
			case "tok-tadmin-mcp":
				switch name {
				case "create_zone":
					zn, _ := args["name"].(string)
					if !strings.HasSuffix(zn, ".acme.test") {
						writeMCPTool(t, w, req.ID, true, `{"code":"zone_suffix_forbidden"}`)
						return
					}
					if acmeZoneCount >= 2 {
						writeMCPTool(t, w, req.ID, true, `{"code":"quota_exceeded"}`)
						return
					}
					acmeZoneCount++
					writeMCPTool(t, w, req.ID, false, `{"name":"`+zn+`","tenant_id":"acme"}`)
				case "create_record_group":
					if acmeGroupCount >= 1 {
						writeMCPTool(t, w, req.ID, true, `{"code":"quota_exceeded"}`)
						return
					}
					acmeGroupCount++
					writeMCPTool(t, w, req.ID, false, `{"name":"acme-grp1"}`)
				case "get_servers":
					writeMCPTool(t, w, req.ID, true, `{"code":"forbidden"}`)
				default:
					writeMCPTool(t, w, req.ID, true, `{"code":"not_found"}`)
				}
			case "tok-ext-no-groups":
				switch name {
				case "list_record_groups":
					writeMCPTool(t, w, req.ID, false, `{"items":[],"next_cursor":null}`)
				case "create_record_group":
					writeMCPTool(t, w, req.ID, true, `{"code":"forbidden"}`)
				default:
					writeMCPTool(t, w, req.ID, true, `{"code":"not_found"}`)
				}
			}
			return
		}

		// Exercise REST 429 retry once.
		if rest429Once && r.URL.Path == "/api/v1/zones" && r.Method == http.MethodPost {
			rest429Once = false
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}

		// REST API routes.
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/session":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: body["username"], Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			writeJSON(w, http.StatusOK, `{"must_change_password":true}`)
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/me/password":
			writeJSON(w, http.StatusOK, `{"must_change_password":false}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/users":
			if actor == "tadmin" {
				writeJSON(w, http.StatusForbidden, `{"code":"forbidden"}`)
				return
			}
			writeJSON(w, http.StatusCreated, `{}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/tokens":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			tn, _ := body["name"].(string)
			writeJSON(w, http.StatusCreated, fmt.Sprintf(`{"token":{"id":"t1"},"secret":"tok-%s"}`, tn))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/tokens":
			writeJSON(w, http.StatusOK, `{"items":[{"id":"t1"},{"id":"t2"},{"id":"t3"}]}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/tenants":
			writeJSON(w, http.StatusCreated, `{"slug":"acme"}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/tenants/other-co" && actor == "tadmin":
			writeJSON(w, http.StatusNotFound, `{"code":"not_found"}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/tenants/acme/members":
			writeJSON(w, http.StatusOK, `{"items":[{"username":"tadmin"},{"username":"tuser"}]}`)
		case strings.HasPrefix(r.URL.Path, "/api/v1/tenants/acme/members/"):
			u := strings.TrimPrefix(r.URL.Path, "/api/v1/tenants/acme/members/")
			if actor == "tadmin" && (u == "outsider" || u == "admin") {
				writeJSON(w, http.StatusNotFound, `{"code":"not_found"}`)
				return
			}
			writeJSON(w, http.StatusOK, `{}`)
		case strings.HasPrefix(r.URL.Path, "/api/v1/tenants/other-co/members/"):
			writeJSON(w, http.StatusOK, `{}`)
		case r.Method == http.MethodPut && (strings.Contains(r.URL.Path, "/permissions/") || strings.Contains(r.URL.Path, "/group-permissions/")):
			if actor == "tadmin" && (strings.Contains(r.URL.Path, "/users/outsider/") || strings.Contains(r.URL.Path, "/users/admin/")) {
				writeJSON(w, http.StatusNotFound, `{"code":"not_found"}`)
				return
			}
			w.Header().Set("ETag", `"p1"`)
			writeJSON(w, http.StatusOK, `{}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/zones":
			var body struct {
				Names []string `json:"names"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if actor == "tadmin" {
				if len(body.Names) > 0 && !strings.HasSuffix(body.Names[0], ".acme.test") {
					writeJSON(w, http.StatusForbidden, `{"code":"zone_suffix_forbidden"}`)
					return
				}
				if acmeZoneCount >= 2 {
					writeJSON(w, http.StatusConflict, `{"code":"quota_exceeded"}`)
					return
				}
				acmeZoneCount++
			}
			writeJSON(w, http.StatusCreated, `{}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/zones/secret.other.test" && actor == "tadmin":
			writeJSON(w, http.StatusNotFound, `{"code":"not_found"}`)
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/zones/example.com" && actor == "zadmin":
			writeJSON(w, http.StatusForbidden, `{"code":"forbidden"}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/zones/example.com":
			w.Header().Set("ETag", `"zv1"`)
			if actor == "viewop" {
				writeJSON(w, http.StatusOK, `{"name":"example.com","default_view_role":null,"accessible_views":["internal"],"content_version":"cv1"}`)
				return
			}
			writeJSON(w, http.StatusOK, `{"name":"example.com","version":"zv1","content_version":"cv1"}`)
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/options"):
			writeJSON(w, http.StatusOK, `{}`)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/views"):
			if actor == "viewop" || actor == "tok-ext-cap-options-only" {
				writeJSON(w, http.StatusForbidden, `{"code":"forbidden"}`)
				return
			}
			if actor == "tadmin" {
				if acmeViewCount >= 1 {
					writeJSON(w, http.StatusConflict, `{"code":"quota_exceeded"}`)
					return
				}
				acmeViewCount++
			}
			w.Header().Set("ETag", `"vv1"`)
			writeJSON(w, http.StatusCreated, `{}`)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/views"):
			writeJSON(w, http.StatusOK, `{"items":[{"name":"internal","record_groups":["g-vis"]}]}`)
		case strings.Contains(r.URL.Path, "/views/external"):
			writeJSON(w, http.StatusNotFound, `{"code":"not_found"}`)
		case strings.Contains(r.URL.Path, "/views/internal"):
			if r.Method == http.MethodGet {
				w.Header().Set("ETag", `"vi1"`)
				writeJSON(w, http.StatusOK, `{"name":"internal"}`)
				return
			}
			writeJSON(w, http.StatusForbidden, `{"code":"forbidden"}`)
		case r.Method == http.MethodDelete && strings.HasSuffix(r.URL.Path, "/views/za-tmp"):
			w.WriteHeader(http.StatusNoContent)
		case strings.HasPrefix(r.URL.Path, "/api/v1/zones/") && (strings.Contains(r.URL.Path, "/rrsets") || strings.HasSuffix(r.URL.Path, "/batches") || strings.HasSuffix(r.URL.Path, "/export") || strings.HasSuffix(r.URL.Path, "/import") || strings.HasSuffix(r.URL.Path, "/restore")):
			vw := r.URL.Query().Get("view")
			if actor == "viewop" || actor == "tok-ext-view-internal" || actor == "tuser" {
				if vw == "external" {
					writeJSON(w, http.StatusNotFound, `{"code":"not_found"}`)
					return
				}
				if vw == "" {
					writeJSON(w, http.StatusForbidden, `{"code":"view_access_denied"}`)
					return
				}
			}
			switch {
			case strings.HasSuffix(r.URL.Path, "/export"):
				writeJSON(w, http.StatusOK, `{"content":"svc 300 IN A 10.0.0.2\n"}`)
			case strings.HasSuffix(r.URL.Path, "/restore"):
				writeJSON(w, http.StatusOK, `{"content_version":"vcv1"}`)
			case strings.HasSuffix(r.URL.Path, "/rrsets"):
				writeJSON(w, http.StatusOK, `{"items":[{"name":"app","type":"A"},{"name":"g-vis","type":"A"}]}`)
			default:
				writeJSON(w, http.StatusOK, `{"batch":"b-svc"}`)
			}
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/history") && strings.HasPrefix(r.URL.Path, "/api/v1/zones/"):
			writeJSON(w, http.StatusOK, `{"items":[{"id":"b1","changes":[{"name":"svc"},{"name":"mcprec"}]}]}`)
		case r.URL.Path == "/api/v1/record-groups" && r.Method == http.MethodGet:
			writeJSON(w, http.StatusOK, `{"items":[]}`)
		case r.URL.Path == "/api/v1/record-groups" && r.Method == http.MethodPost:
			if actor == "tok-ext-no-groups" {
				writeJSON(w, http.StatusForbidden, `{"code":"forbidden"}`)
				return
			}
			if actor == "tadmin" {
				if acmeGroupCount >= 1 {
					writeJSON(w, http.StatusConflict, `{"code":"quota_exceeded"}`)
					return
				}
				acmeGroupCount++
			}
			w.Header().Set("ETag", `"gv1"`)
			writeJSON(w, http.StatusCreated, `{"version":"gv1"}`)
		case strings.HasPrefix(r.URL.Path, "/api/v1/record-groups/"):
			if actor == "nogrp" || actor == "tok-ext-no-groups" || (actor == "tadmin" && strings.Contains(r.URL.Path, "other-grp")) {
				writeJSON(w, http.StatusNotFound, `{"code":"not_found"}`)
				return
			}
			if actor == "grpviewer" {
				switch {
				case strings.HasSuffix(r.URL.Path, "/attach"):
					writeJSON(w, http.StatusOK, `{}`)
				case strings.HasSuffix(r.URL.Path, "/zones"):
					writeJSON(w, http.StatusOK, `{"items":[{"zone":"cliente-a.com"}]}`)
				default:
					writeJSON(w, http.StatusForbidden, `{"code":"forbidden"}`)
				}
				return
			}
			if actor == "grpeditor" {
				if strings.Contains(r.URL.Path, "/rrsets/") {
					writeJSON(w, http.StatusOK, `{"batch":"bge","impacted_zones_count":0}`)
				} else {
					writeJSON(w, http.StatusForbidden, `{"code":"forbidden"}`)
				}
				return
			}
			if actor == "tok-scoped-global-admin" {
				switch {
				case r.Method == http.MethodDelete:
					writeJSON(w, http.StatusConflict, `{"code":"group_in_use","zone_count":1,"zones":[{"zone":"cliente-a.com","view":"internal"}]}`)
				case strings.HasSuffix(r.URL.Path, "/zones"):
					writeJSON(w, http.StatusOK, `{"items":[{"zone":"cliente-a.com","view":"internal"}]}`)
				default:
					writeJSON(w, http.StatusOK, `{"name":"std-site-01","zone_count":1,"zones":[{"zone":"cliente-a.com","view":"internal"}]}`)
				}
				return
			}
			w.Header().Set("ETag", `"gv2"`)
			writeJSON(w, http.StatusOK, `{"batch":"bg1","version":"gv2"}`)
		default:
			writeJSON(w, http.StatusNotFound, `{"code":"not_found"}`)
		}
	}))
	defer srv.Close()

	caPath := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := runMain(t.Context(), []string{
		"matrix", "-url", srv.URL, "-ca", caPath,
		"-boot-pass", "InitPass1!", "-perm-pass", "PermPass1!",
	}, &out); err != nil {
		t.Fatalf("matrix against mock failed: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "ALL Part 1 checks") {
		t.Fatalf("unexpected matrix output:\n%s", out.String())
	}
}

func TestRollingUpgradeAgainstMockNodes(t *testing.T) {
	var (
		mu              sync.Mutex
		restrictedAlice = false
		upgradedOld     = false
		afterUpWritten  = false
		wwwReplicated   = false
	)

	dnsAddr := startMockDNS(t, func(q dns.Question) (dns.RCode, []dns.Record) {
		mu.Lock()
		defer mu.Unlock()
		if strings.EqualFold(q.Name.String(), "www.roll.test.") && q.Type == dns.TypeA && wwwReplicated {
			return dns.RCodeNoError, []dns.Record{mustRR(t, "www.roll.test.", dns.TypeA, "192.0.2.99")}
		}
		return dns.RCodeNXDomain, nil
	})

	metricsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "# TYPE udns_sync_invalid_batches_total counter\nudns_sync_invalid_batches_total 0\n")
	}))
	defer metricsSrv.Close()

	mkNode := func(isNew bool) *httptest.Server {
		return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()

			user := "admin"
			if ck, err := r.Cookie(sessionCookieName); err == nil {
				user = ck.Value
			}
			isV16 := isNew || upgradedOld

			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/api/v1/session":
				var body map[string]string
				_ = json.NewDecoder(r.Body).Decode(&body)
				http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: body["username"], Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
				writeJSON(w, http.StatusOK, `{"must_change_password":false}`)
			case r.Method == http.MethodGet && r.URL.Path == "/api/v1/status":
				warns := "[]"
				if isNew && !upgradedOld && restrictedAlice {
					warns = `[{"code":"incompatible_version","detail":"peer v2"}]`
				}
				// Also flag warning right after tenant t1 (simulated once restrictedAlice or POST /tenants).
				if isNew && !upgradedOld && wwwReplicated {
					warns = `[{"code":"incompatible_version","detail":"peer v2"}]`
				}
				writeJSON(w, http.StatusOK, fmt.Sprintf(`{"state":"synchronized","peers_total":1,"peers_connected":1,"pending_batches":0,"warnings":%s}`, warns))
			case r.Method == http.MethodPost && r.URL.Path == "/api/v1/tenants":
				wwwReplicated = true // enables incompatible_version warning on nsNew until upgrade
				writeJSON(w, http.StatusCreated, `{"slug":"t1"}`)
			case r.Method == http.MethodGet && r.URL.Path == "/api/v1/tenants/t1":
				if !isV16 {
					writeJSON(w, http.StatusNotFound, `{"code":"not_found"}`)
					return
				}
				writeJSON(w, http.StatusOK, `{"slug":"t1"}`)
			case r.Method == http.MethodPost && r.URL.Path == "/api/v1/zones":
				writeJSON(w, http.StatusCreated, `{}`)
			case r.Method == http.MethodPost && r.URL.Path == "/api/v1/users":
				writeJSON(w, http.StatusCreated, `{}`)
			case r.Method == http.MethodPost && r.URL.Path == "/api/v1/record-groups":
				writeJSON(w, http.StatusCreated, `{}`)
			case r.Method == http.MethodGet && r.URL.Path == "/api/v1/record-groups/roll-grp":
				if !isV16 {
					writeJSON(w, http.StatusNotFound, `{"code":"not_found"}`)
					return
				}
				writeJSON(w, http.StatusOK, `{"name":"roll-grp"}`)
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/views"):
				writeJSON(w, http.StatusCreated, `{}`)
			case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/permissions/"):
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				if strings.Contains(r.URL.Path, "/users/alice/") && body["views_mode"] == "explicit" {
					restrictedAlice = true
				}
				w.Header().Set("ETag", `"pv1"`)
				writeJSON(w, http.StatusOK, `{}`)
			case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/group-permissions/"):
				writeJSON(w, http.StatusOK, `{}`)
			case r.Method == http.MethodGet && r.URL.Path == "/api/v1/zones":
				if !isV16 && (user == "bob" || (user == "alice" && restrictedAlice)) {
					writeJSON(w, http.StatusOK, `{"items":[]}`)
					return
				}
				writeJSON(w, http.StatusOK, `{"items":[{"name":"roll.test"}]}`)
			case strings.HasPrefix(r.URL.Path, "/api/v1/zones/roll.test"):
				if !isV16 && (user == "bob" || (user == "alice" && restrictedAlice)) {
					writeJSON(w, http.StatusNotFound, `{"code":"not_found"}`)
					return
				}
				if isV16 && (user == "bob" || (user == "alice" && restrictedAlice)) {
					vw := r.URL.Query().Get("view")
					if strings.HasSuffix(r.URL.Path, "/views") {
						writeJSON(w, http.StatusOK, `{"items":[{"name":"internal"}]}`)
						return
					}
					if strings.HasSuffix(r.URL.Path, "/views/external") || vw == "external" {
						writeJSON(w, http.StatusNotFound, `{"code":"not_found"}`)
						return
					}
					if strings.HasSuffix(r.URL.Path, "/rrsets") && vw == "" {
						writeJSON(w, http.StatusForbidden, `{"code":"view_access_denied"}`)
						return
					}
					if r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/rrsets/after-up/A") {
						afterUpWritten = true
						writeJSON(w, http.StatusOK, `{}`)
						return
					}
					items := `{"items":[{"name":"app","type":"A"}]}`
					if afterUpWritten {
						items = `{"items":[{"name":"app","type":"A"},{"name":"after-up","type":"A"}]}`
					}
					writeJSON(w, http.StatusOK, items)
					return
				}
				writeJSON(w, http.StatusOK, `{"name":"roll.test","items":[{"name":"www","type":"A"}]}`)
			default:
				writeJSON(w, http.StatusNotFound, `{"code":"not_found"}`)
			}
		}))
	}

	newSrv := mkNode(true)
	defer newSrv.Close()
	oldSrv := mkNode(false)
	defer oldSrv.Close()

	// Combine both test server certificates into one CA bundle.
	caPath := filepath.Join(t.TempDir(), "ca.crt")
	var pemBuf bytes.Buffer
	pemBuf.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: newSrv.Certificate().Raw}))
	pemBuf.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: oldSrv.Certificate().Raw}))
	if err := os.WriteFile(caPath, pemBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(t.TempDir(), "state.json")

	var out bytes.Buffer
	if err := runMain(t.Context(), []string{
		"rolling-before",
		"-new-url", newSrv.URL, "-old-url", oldSrv.URL,
		"-old-dns", dnsAddr,
		"-new-metrics", metricsSrv.URL, "-old-metrics", metricsSrv.URL,
		"-ca", caPath, "-boot-pass", "RollBoot1!", "-perm-pass", "RollPerm1!",
		"-state", statePath,
	}, &out); err != nil {
		t.Fatalf("rolling-before mock failed: %v\n%s", err, out.String())
	}

	// Simulate in-place upgrade of ns-old to v0.16.0.
	mu.Lock()
	upgradedOld = true
	mu.Unlock()

	if err := runMain(t.Context(), []string{
		"rolling-after",
		"-new-url", newSrv.URL, "-old-url", oldSrv.URL,
		"-new-dns", dnsAddr, "-old-dns", dnsAddr,
		"-new-metrics", metricsSrv.URL, "-old-metrics", metricsSrv.URL,
		"-ca", caPath, "-perm-pass", "RollPerm1!",
		"-state", statePath,
	}, &out); err != nil {
		t.Fatalf("rolling-after mock failed: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "UPGRADE & CONVERGENCE PROVEN") {
		t.Fatalf("unexpected rolling output:\n%s", out.String())
	}
}

func TestHelpersAndErrorBranches(t *testing.T) {
	// Assertion helper failure paths.
	if err := expectHTTP("x", apiReply{status: 200}, fmt.Errorf("net"), 200, ""); err == nil {
		t.Error("expected transport error")
	}
	if err := expectHTTP("x", apiReply{status: 500}, nil, 200, ""); err == nil {
		t.Error("expected status mismatch error")
	}
	if err := expectHTTP("x", apiReply{status: 403, code: "forbidden"}, nil, 403, "view_access_denied"); err == nil {
		t.Error("expected code mismatch error")
	}
	if err := expectHTTP2xx("x", apiReply{status: 200}, fmt.Errorf("net")); err == nil {
		t.Error("expected 2xx transport error")
	}
	if err := expectHTTP2xx("x", apiReply{status: 500}, nil); err == nil {
		t.Error("expected 2xx status error")
	}
	if err := expectMCPOK("x", mcpCallResult{}, fmt.Errorf("net")); err == nil {
		t.Error("expected MCP ok transport error")
	}
	if err := expectMCPOK("x", mcpCallResult{HTTPStatus: 200, IsError: true}, nil); err == nil {
		t.Error("expected MCP ok isError")
	}
	if err := expectMCPErr("x", mcpCallResult{}, fmt.Errorf("net"), "not_found"); err == nil {
		t.Error("expected MCP err transport error")
	}
	if err := expectMCPErr("x", mcpCallResult{HTTPStatus: 200, IsError: false}, nil, "not_found"); err == nil {
		t.Error("expected MCP err not-isError")
	}
	if err := expectMCPErr("x", mcpCallResult{HTTPStatus: 200, IsError: true, ErrCode: "forbidden"}, nil, "not_found"); err == nil {
		t.Error("expected MCP err code mismatch")
	}

	// TCP DNS exchange fallback and waitDNSExact error branches.
	tcpAddr := startMockDNS(t, func(q dns.Question) (dns.RCode, []dns.Record) {
		return dns.RCodeNoError, []dns.Record{mustRR(t, q.Name.String(), dns.TypeA, "192.0.2.42")}
	})
	wire, err := func() ([]byte, error) {
		n, err := dns.ParseName("tcp.roll.test.")
		if err != nil {
			return nil, err
		}
		var buf [512]byte
		var b dns.Builder
		b.Reset(buf[:], dns.Header{ID: 1})
		_ = b.AddQuestion(dns.Question{Name: n, Type: dns.TypeA, Class: dns.ClassIN})
		return b.Finish()
	}()
	if err != nil {
		t.Fatal(err)
	}
	rep, err := exchangeDNS(t.Context(), "tcp", tcpAddr, wire)
	if err != nil || rep.Header.RCode != dns.RCodeNoError {
		t.Fatalf("exchangeDNS tcp: rc=%v err=%v", rep.Header.RCode, err)
	}
	if err := waitDNSExact(t.Context(), tcpAddr, "tcp.roll.test.", dns.TypeA, []string{"192.0.2.99"}, 1); err == nil {
		t.Error("expected waitDNSExact mismatch timeout")
	}
	if err := waitSyncCondition(t.Context(), 1, "never", func() (bool, error) { return false, nil }); err == nil {
		t.Error("expected waitSyncCondition timeout")
	}

	// fetchMetricValue empty URL, non-200, and missing metric.
	badMet := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer badMet.Close()
	if v, err := fetchMetricValue(t.Context(), badMet.Client(), "", "foo"); err != nil || v != 0 {
		t.Fatalf("empty metrics URL: v=%v err=%v", v, err)
	}
	if _, err := fetchMetricValue(t.Context(), badMet.Client(), badMet.URL, "foo"); err == nil {
		t.Error("expected non-200 metrics error")
	}
	okMet := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "# comment\nother_metric 3\n")
	}))
	defer okMet.Close()
	if v, err := fetchMetricValue(t.Context(), okMet.Client(), okMet.URL, "missing_metric"); err != nil || v != 0 {
		t.Fatalf("missing metric: v=%v err=%v", v, err)
	}

	// MCP non-200 HTTP problem decoding & error paths.
	errMCP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusForbidden, `{"code":"insecure_connection"}`)
	}))
	defer errMCP.Close()
	mc := &mcpClient{endpoint: errMCP.URL, http: errMCP.Client(), token: "t"}
	if _, err := mc.listTools(t.Context()); err == nil {
		t.Error("expected listTools error on 403")
	}
	res, err := mc.callTool(t.Context(), "list_zones", nil)
	if err != nil || res.HTTPStatus != http.StatusForbidden || res.ProblemCode != "insecure_connection" {
		t.Fatalf("callTool 403: res=%+v err=%v", res, err)
	}
}
