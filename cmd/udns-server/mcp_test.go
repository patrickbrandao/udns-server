package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/api"
	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/mcp"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestSiteHandlerMCPExactPathAndNoHTMLLeak(t *testing.T) {
	db, err := store.Open(t.Context(), t.TempDir())
	must(t, err)
	defer func() { must(t, db.Close()) }()

	logger, err := ulog.New(ulog.Options{Server: "ns1"})
	must(t, err)
	defer func() { must(t, logger.Shutdown(context.Background())) }()

	authMgr := auth.New(db, auth.Options{Hash: func(password, salt []byte) []byte {
		sum := sha256.Sum256(append(slices.Clone(salt), password...))
		return sum[:]
	}})
	defer authMgr.Close()

	_, err = authMgr.CreateAccount(t.Context(), authMgr.Operator(), auth.NewAccount{
		Name:          "admin",
		Administrator: true,
		Password:      config.NewSecret("correct horse battery"),
	})
	must(t, err)
	sess, err := authMgr.Login(t.Context(), "admin", config.NewSecret("correct horse battery"), netip.MustParseAddr("192.0.2.1"))
	must(t, err)
	_, err = authMgr.ChangePassword(t.Context(), sess.Value, netip.MustParseAddr("192.0.2.1"),
		config.NewSecret("correct horse battery"), config.NewSecret("staple battery horse"))
	must(t, err)
	caller, err := authMgr.Session(t.Context(), sess.Value)
	must(t, err)
	_, tokSecret, err := authMgr.CreateToken(t.Context(), caller, auth.NewToken{
		Name:  "mcp-admin",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true},
	})
	must(t, err)
	token := tokSecret.Reveal()

	apiSrv := api.New(api.Options{
		Store:   db,
		Auth:    authMgr,
		Logger:  logger,
		Server:  "ns1",
		Started: time.Now(),
	})
	defer apiSrv.FlushAccess(context.Background())

	mcpSrv := mcp.New(mcp.Options{
		Store:   db,
		Auth:    authMgr,
		Logger:  logger,
		Server:  "ns1",
		Version: "0.3.5",
		Started: time.Now(),
	})
	defer mcpSrv.FlushAccess(context.Background())

	pageCalls := 0
	pageHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		pageCalls++
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<!doctype html><html><body>spa</body></html>"))
	})

	handler := siteHandler(apiSrv, mcpSrv, pageHandler)

	createPayload, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "create_zone",
			"arguments": map[string]any{
				"name":        "site-mcp.example",
				"nameservers": []string{"ns1.example.net."},
				"contact":     "hostmaster.example.net.",
			},
		},
	})
	must(t, err)

	send := func(method, rawPath string, body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), method, "https://ns1.example.net"+rawPath, bytes.NewReader(body))
		req.RequestURI = rawPath
		req.RemoteAddr = "198.51.100.40:45000"
		req.TLS = &tls.ConnectionState{}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 1. Exact /mcp succeeds and never touches pageHandler.
	pingPayload := []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	okRec := send(http.MethodPost, "/mcp", pingPayload)
	if okRec.Code != http.StatusOK {
		t.Fatalf("POST /mcp status = %d, want 200: %s", okRec.Code, okRec.Body.String())
	}
	if pageCalls != 0 {
		t.Fatalf("POST /mcp invoked pageHandler %d times", pageCalls)
	}

	// 2. Non-exact /mcp variants must go to mcpHandler -> 404 JSON, never HTML, never execute create_zone.
	for _, rawPath := range []string{"/mcp/extra", "/mcp/", "//mcp", "/a/../mcp", "/./mcp", "/%6dcp"} {
		for _, method := range []string{http.MethodPost, http.MethodGet} {
			var body []byte
			if method == http.MethodPost {
				body = createPayload
			}
			rec := send(method, rawPath, body)
			if rec.Code != http.StatusNotFound {
				t.Errorf("%s %s: status = %d, want 404: %s", method, rawPath, rec.Code, rec.Body.String())
				continue
			}
			if ct := rec.Header().Get("Content-Type"); ct != "application/problem+json" {
				t.Errorf("%s %s: Content-Type = %q, want application/problem+json", method, rawPath, ct)
			}
			if strings.Contains(strings.ToLower(rec.Body.String()), "<html") || strings.Contains(strings.ToLower(rec.Body.String()), "<!doctype") {
				t.Errorf("%s %s: leaked HTML: %s", method, rawPath, rec.Body.String())
			}
			var prob map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &prob); err != nil {
				t.Errorf("%s %s: invalid JSON: %v (%s)", method, rawPath, err, rec.Body.String())
			} else if prob["code"] != "not_found" {
				t.Errorf("%s %s: code = %v, want not_found", method, rawPath, prob["code"])
			}
		}
	}
	if pageCalls != 0 {
		t.Fatalf("non-exact /mcp paths invoked pageHandler %d times", pageCalls)
	}
	zName, err := dns.ParseName("site-mcp.example.")
	must(t, err)
	if _, ok := db.ZoneInfo(store.ZoneKey(zName)); ok {
		t.Fatal("non-exact /mcp path unexpectedly executed create_zone")
	}

	// 3. Regular web UI paths still route to pageHandler.
	uiRec := send(http.MethodGet, "/zones", nil)
	if uiRec.Code != http.StatusOK || pageCalls != 1 {
		t.Fatalf("GET /zones status=%d pageCalls=%d, want 200 / 1", uiRec.Code, pageCalls)
	}
}
