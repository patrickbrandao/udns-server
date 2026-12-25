package api

import "testing"

func TestF16ZoneOptionsEndpoint(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	x.addZone("example.com")
	v := x.zone("example.com").Version.String()

	// 1. Set both confine_to_zone and report_channel.
	z := x.do(call{
		method:  put,
		path:    "/zones/example.com/options",
		session: admin,
		ifMatch: v,
		body:    object{"confine_to_zone": true, "report_channel": "agent.example.net."},
	}).want(200, "").body
	if z["confine_to_zone"] != true || z["report_channel"] != "agent.example.net" {
		t.Fatalf("unexpected zone view: %#v", z)
	}

	// 2. Explicitly disable report_channel with "" and reset confine_to_zone to null.
	v2, _ := z["version"].(string)
	z = x.do(call{
		method:  put,
		path:    "/zones/example.com/options",
		session: admin,
		ifMatch: v2,
		body:    object{"confine_to_zone": nil, "report_channel": ""},
	}).want(200, "").body
	if z["confine_to_zone"] != nil || z["report_channel"] != "" {
		t.Fatalf("unexpected zone view after disable: %#v", z)
	}

	// 3. Invalid inputs return 422.
	v3, _ := z["version"].(string)
	for name, body := range map[string]object{
		"empty body":          {},
		"bad confine type":    {"confine_to_zone": "yes"},
		"invalid domain":      {"report_channel": "."},
		"bad report type":     {"report_channel": 123},
		"unknown extra field": {"confine_to_zone": true, "extra": 1},
	} {
		x.do(call{
			method:  put,
			path:    "/zones/example.com/options",
			session: admin,
			ifMatch: v3,
			body:    body,
		}).want(422, "invalid_request")
		_ = name
	}

	// 4. Stale If-Match returns 412 with current zone.
	x.do(call{
		method:  put,
		path:    "/zones/example.com/options",
		session: admin,
		ifMatch: v,
		body:    object{"confine_to_zone": false},
	}).want(412, "version_conflict")
}

func TestF16TransferSOABoundsViaAPI(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	x.addZone("example.com")
	v := x.zone("example.com").Version.String()

	z := x.do(call{
		method:  put,
		path:    "/zones/example.com/transfer",
		session: admin,
		ifMatch: v,
		body: object{
			"transfer": object{
				"min_refresh": 120,
				"max_refresh": 7200,
				"min_retry":   60,
				"max_retry":   1800,
				"min_expire":  3600,
				"max_expire":  604800,
			},
		},
	}).want(200, "").body
	tr, _ := z["transfer"].(map[string]any)
	if tr["min_refresh"] != float64(120) || tr["max_expire"] != float64(604800) {
		t.Fatalf("unexpected transfer config: %#v", tr)
	}

	// Inverted bounds (min_refresh > max_refresh) MUST be rejected with 422.
	v2, _ := z["version"].(string)
	x.do(call{
		method:  put,
		path:    "/zones/example.com/transfer",
		session: admin,
		ifMatch: v2,
		body: object{
			"transfer": object{
				"min_refresh": 7200,
				"max_refresh": 60,
			},
		},
	}).want(422, "invalid_request")
}
