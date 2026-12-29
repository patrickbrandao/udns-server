package api

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/log"
)

func TestF13ZoneECSAndPrivateViewAPI(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	admin := x.signedIn("admin", true, false)
	editor := x.signedIn("editor", false, false)
	x.permit("editor", "example.com", auth.Editor)

	// Zone starts with ecs_enabled: false.
	got := x.do(call{method: http.MethodGet, path: "/zones/example.com", session: admin}).want(200, "")
	var z map[string]any
	if err := json.Unmarshal(got.raw, &z); err != nil {
		t.Fatal(err)
	}
	if z["ecs_enabled"] != false {
		t.Fatalf("initial ecs_enabled = %v, want false", z["ecs_enabled"])
	}
	ver, _ := z["version"].(string)

	// Editor cannot toggle ECS (administrator only).
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/ecs",
		session: editor,
		ifMatch: ver,
		body:    map[string]any{"enabled": true},
	}).want(403, "forbidden")

	// Missing If-Match -> 428.
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/ecs",
		session: admin,
		body:    map[string]any{"enabled": true},
	}).want(428, "version_required")

	// Enable ECS -> 200 with ecs_enabled: true.
	got = x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/ecs",
		session: admin,
		ifMatch: ver,
		body:    map[string]any{"enabled": true},
	}).want(200, "")
	if err := json.Unmarshal(got.raw, &z); err != nil {
		t.Fatal(err)
	}
	if z["ecs_enabled"] != true {
		t.Fatalf("updated ecs_enabled = %v, want true", z["ecs_enabled"])
	}

	// Stale If-Match -> 412 with current zone.
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/ecs",
		session: admin,
		ifMatch: ver,
		body:    map[string]any{"enabled": false},
	}).want(412, "version_conflict")

	// Create private view and toggle private via PUT (requires manage_views capability).
	got = x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/views",
		session: admin,
		body: map[string]any{
			"name":     "corp",
			"priority": 10,
			"networks": []string{"192.0.2.0/24"},
			"private":  true,
		},
	}).want(201, "")
	var v map[string]any
	if err := json.Unmarshal(got.raw, &v); err != nil {
		t.Fatal(err)
	}
	if v["private"] != true {
		t.Fatalf("created view private = %v, want true", v["private"])
	}
	viewVer, _ := v["version"].(string)

	// Update omitting private resets to default false (full PUT replacement semantics).
	got = x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/views/corp",
		session: admin,
		ifMatch: viewVer,
		body: map[string]any{
			"priority": 15,
			"networks": []string{"192.0.2.0/24"},
		},
	}).want(200, "")
	if err := json.Unmarshal(got.raw, &v); err != nil {
		t.Fatal(err)
	}
	if v["private"] != false {
		t.Fatalf("updated view omitting private = %v, want false", v["private"])
	}

	viewVer2, _ := v["version"].(string)
	// Update explicitly setting private: true.
	got = x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/views/corp",
		session: admin,
		ifMatch: viewVer2,
		body: map[string]any{
			"priority": 15,
			"networks": []string{"192.0.2.0/24"},
			"private":  true,
		},
	}).want(200, "")
	if err := json.Unmarshal(got.raw, &v); err != nil {
		t.Fatal(err)
	}
	if v["private"] != true {
		t.Fatalf("updated view private=true = %v, want true", v["private"])
	}

	// Query log entries and export include ecs field.
	qdir := t.TempDir()
	ql, err := log.New(log.Options{
		Server: "ns1",
		Query:  []log.Destination{log.DestFile},
		File:   log.FileOptions{Dir: qdir, MaxSize: 1 << 20, MaxAge: 7 * 24 * time.Hour},
	})
	if err != nil {
		t.Fatal(err)
	}
	ql.LogQuery(log.QueryRecord{
		Client:     netip.MustParseAddr("203.0.113.9"),
		Port:       53000,
		Transport:  "udp",
		Zone:       "example.com",
		Name:       "www.example.com",
		Type:       "A",
		Rcode:      "NOERROR",
		Size:       88,
		DurationUS: 30,
		View:       "eu",
		ECS:        "198.51.100.0/24",
	})
	_ = ql.Shutdown(t.Context())

	qlReader, err := log.New(log.Options{
		Server: "ns1",
		Query:  []log.Destination{log.DestFile},
		File:   log.FileOptions{Dir: qdir, MaxSize: 1 << 20, MaxAge: 7 * 24 * time.Hour},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = qlReader.Shutdown(t.Context()) }()
	x.QueryLog = qlReader

	got = x.do(call{method: http.MethodGet, path: "/query-log/entries?zone=example.com", session: admin}).want(200, "")
	if !strings.Contains(string(got.raw), `"ecs":"198.51.100.0/24"`) {
		t.Fatalf("GET /query-log/entries missing ecs: %s", got.raw)
	}
	gotCSV := x.do(call{method: http.MethodGet, path: "/query-log/export?format=csv&zone=example.com", session: admin}).want(200, "")
	if !strings.Contains(string(gotCSV.raw), "view,ecs\n") || !strings.Contains(string(gotCSV.raw), ",eu,198.51.100.0/24\n") {
		t.Fatalf("CSV export missing ecs column/value:\n%s", gotCSV.raw)
	}
}
