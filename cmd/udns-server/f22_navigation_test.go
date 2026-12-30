package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestF22APIMaxAllItemsWiringAPIAndMCP(t *testing.T) {
	dir := shortDir(t)
	db, err := store.Open(t.Context(), dir)
	must(t, err)
	for i := range 5 {
		seedNamedZone(t, db, fmt.Sprintf("w%d.example.com", i))
	}
	must(t, db.Close())

	cfgPath := filepath.Join(t.TempDir(), "udns.yaml")
	cfgYAML := fmt.Sprintf("data_dir: %q\napi:\n  max_all_items: 3\n", dir)
	must(t, os.WriteFile(cfgPath, []byte(cfgYAML), 0o600))

	e := newTestEnv(t, map[string]string{
		"UDNS_CONFIG":         cfgPath,
		"UDNS_DATA_DIR":       dir,
		"UDNS_LOG_SERVICE":    "stdout",
		"UDNS_ADMIN_USERNAME": "admin",
		"UDNS_ADMIN_PASSWORD": adminPassword,
		"UDNS_HTTP_LISTEN":    anyPort,
	})
	metricsAddr, done := startServe(t, e)
	defer stopServe(t, e, done)
	_ = metricsAddr

	started := waitRecord(t, e.stdout.String, "started")
	httpAddr, _ := started["http"].(string)
	if httpAddr == "" {
		t.Fatalf("missing http listen address in started log: %v", started)
	}

	cli := &apiClient{t: t, base: "http://" + httpAddr, client: &http.Client{}}
	// Sign in, change temporary password, and create an admin API token.
	status, _ := cli.do(http.MethodPost, "/session", map[string]any{
		"username": "admin",
		"password": adminPassword,
	}, nil)
	if status != http.StatusOK {
		t.Fatalf("POST /session status = %d, want 200", status)
	}
	status, _ = cli.do(http.MethodPut, "/me/password", map[string]any{
		"current_password": adminPassword,
		"new_password":     "staple battery horse",
	}, nil)
	if status != http.StatusOK {
		t.Fatalf("PUT /me/password status = %d, want 200", status)
	}
	status, tokBody := cli.do(http.MethodPost, "/tokens", map[string]any{
		"name":       "f22-wiring-tok",
		"role":       "administrator",
		"zones":      nil,
		"acme_only":  false,
		"acme_name":  nil,
		"expires_at": nil,
	}, nil)
	if status != http.StatusCreated {
		t.Fatalf("POST /tokens status = %d, want 201 (%v)", status, tokBody)
	}
	token, _ := tokBody["secret"].(string)
	if token == "" {
		t.Fatalf("empty token secret: %v", tokBody)
	}

	// 1. Verify HTTP API GET /api/v1/zones?per_page=all&fields=compact caps at 3 (from api.max_all_items) with truncated=true and total_count=5.
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+httpAddr+"/api/v1/zones?per_page=all&fields=compact", nil)
	must(t, err)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	must(t, err)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/zones?per_page=all status = %d, want 200", resp.StatusCode)
	}
	var apiBody struct {
		Items      []map[string]any `json:"items"`
		TotalCount int              `json:"total_count"`
		Truncated  bool             `json:"truncated"`
		NextCursor *string          `json:"next_cursor"`
	}
	must(t, json.NewDecoder(resp.Body).Decode(&apiBody))
	if len(apiBody.Items) != 3 || apiBody.TotalCount != 5 || !apiBody.Truncated || apiBody.NextCursor != nil {
		t.Fatalf("HTTP API max_all_items wiring failed: len=%d total=%d truncated=%v next=%v",
			len(apiBody.Items), apiBody.TotalCount, apiBody.Truncated, apiBody.NextCursor)
	}

	// 2. Verify MCP list_zones with limit="all" ALSO caps at 3 with truncated=true and total_count=5.
	mcpPayload, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "list_zones",
			"arguments": map[string]any{"limit": "all"},
		},
	})
	must(t, err)
	mcpReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+httpAddr+"/mcp", bytes.NewReader(mcpPayload))
	must(t, err)
	mcpReq.Header.Set("Authorization", "Bearer "+token)
	mcpReq.Header.Set("Content-Type", "application/json")
	mcpResp, err := http.DefaultClient.Do(mcpReq)
	must(t, err)
	defer func() { _ = mcpResp.Body.Close() }()
	if mcpResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /mcp list_zones status = %d, want 200", mcpResp.StatusCode)
	}
	var rpcResp struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	must(t, json.NewDecoder(mcpResp.Body).Decode(&rpcResp))
	if rpcResp.Result.IsError || len(rpcResp.Result.Content) == 0 {
		t.Fatalf("MCP list_zones failed: %+v", rpcResp)
	}
	var mcpBody struct {
		Items      []map[string]any `json:"items"`
		TotalCount int              `json:"total_count"`
		Truncated  bool             `json:"truncated"`
		NextCursor *string          `json:"next_cursor"`
	}
	must(t, json.Unmarshal([]byte(rpcResp.Result.Content[0].Text), &mcpBody))
	if len(mcpBody.Items) != 3 || mcpBody.TotalCount != 5 || !mcpBody.Truncated || mcpBody.NextCursor != nil {
		t.Fatalf("MCP max_all_items wiring failed: len=%d total=%d truncated=%v next=%v",
			len(mcpBody.Items), mcpBody.TotalCount, mcpBody.Truncated, mcpBody.NextCursor)
	}
}
