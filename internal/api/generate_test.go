package api

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestGenerateCRUDDirectiveCIDRAndDryRun(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	x.addZone("example.com", "2.0.192.in-addr.arpa")
	x.addView("example.com", "internal", 10, []string{"10.0.0.0/8"}, nil)

	// 1. Empty list on default view and named view.
	lst := x.do(call{method: http.MethodGet, path: "/zones/example.com/generate", session: admin}).want(http.StatusOK, "")
	if len(lst.items()) != 0 {
		t.Fatalf("expected 0 rules, got %d", len(lst.items()))
	}

	// 2. Dry-run with raw BIND $GENERATE directive returns 5 first + 5 last samples and writes nothing.
	dry := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/generate",
		session: admin,
		body: map[string]any{
			"dry_run":   true,
			"directive": "$GENERATE 1-20 host-$ 300 A 192.0.2.$",
		},
	}).want(http.StatusOK, "")
	if dry.body["dry_run"] != true {
		t.Fatalf("expected dry_run=true: %v", dry.body)
	}
	samples := arrayOf(dry.body["samples"])
	if len(samples) != 10 {
		t.Fatalf("expected 10 samples (5 first + 5 last), got %d: %v", len(samples), samples)
	}
	// Verify nothing was persisted.
	if got := x.do(call{method: http.MethodGet, path: "/zones/example.com/generate", session: admin}).want(http.StatusOK, "").items(); len(got) != 0 {
		t.Fatalf("dry_run persisted rules: %v", got)
	}

	// 3. Create range rule via raw BIND directive.
	created := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/generate",
		session: admin,
		body: map[string]any{
			"directive": "$GENERATE 1-20 host-$ 300 A 192.0.2.$",
			"comment":   "dhcp pool",
		},
	}).want(http.StatusOK, "")
	ruleObj := objectOf(created.body["rule"])
	ruleID, _ := ruleObj["id"].(string)
	ruleVer, _ := ruleObj["version"].(string)
	if ruleID == "" || ruleVer == "" {
		t.Fatalf("missing id/version in created rule: %v", ruleObj)
	}
	if ruleObj["mode"] != "range" || ruleObj["type"] != "A" || ruleObj["range_count"] != float64(20) || ruleObj["range_exact"] != true {
		t.Fatalf("unexpected created rule fields: %v", ruleObj)
	}
	if !strings.Contains(fmt.Sprint(ruleObj["directive"]), "$GENERATE 1-20") {
		t.Fatalf("missing formatted directive: %v", ruleObj["directive"])
	}

	// 4. Create CIDR rule with linked_pair auto-inference and verify samples on both sides.
	cidrDry := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/generate?dry_run=true",
		session: admin,
		body: map[string]any{
			"mode":        "cidr",
			"cidr":        "192.0.2.0/28",
			"type":        "A",
			"template":    "pool-{ip}",
			"separator":   "-",
			"linked_pair": true,
		},
	}).want(http.StatusOK, "")
	if len(arrayOf(cidrDry.body["samples"])) != 10 || len(arrayOf(cidrDry.body["paired_samples"])) != 10 {
		t.Fatalf("expected 10 forward and 10 paired samples in dry-run: %v", cidrDry.body)
	}

	cidrCreated := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/generate",
		session: admin,
		body: map[string]any{
			"mode":          "cidr",
			"cidr":          "192.0.2.0/28",
			"type":          "A",
			"template":      "pool-{ip}",
			"separator":     "-",
			"linked_pair":   true,
			"expand_in_xfr": true,
		},
	}).want(http.StatusOK, "")
	cidrObj := objectOf(cidrCreated.body["rule"])
	if cidrObj["linked_zone"] != "2.0.192.in-addr.arpa" {
		t.Fatalf("expected auto-inferred linked_zone 2.0.192.in-addr.arpa, got %v", cidrObj["linked_zone"])
	}

	// Zone summary reflects generate_rule_count on both forward (2 own) and reverse (1 inherited pair).
	fwdZone := x.do(call{method: http.MethodGet, path: "/zones/example.com", session: admin}).want(http.StatusOK, "")
	if fwdZone.body["generate_rule_count"] != float64(2) {
		t.Fatalf("expected generate_rule_count=2 on example.com, got %v", fwdZone.body["generate_rule_count"])
	}
	revZone := x.do(call{method: http.MethodGet, path: "/zones/2.0.192.in-addr.arpa", session: admin}).want(http.StatusOK, "")
	if revZone.body["generate_rule_count"] != float64(1) {
		t.Fatalf("expected generate_rule_count=1 (inherited pair) on reverse zone, got %v", revZone.body["generate_rule_count"])
	}

	// 5. PUT requires If-Match (428 when missing, 412 with current on stale).
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/generate/" + ruleID,
		session: admin,
		body:    map[string]any{"directive": "$GENERATE 1-10 host-$ 600 A 192.0.2.$"},
	}).want(http.StatusPreconditionRequired, "version_required")

	stale := x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/generate/" + ruleID,
		session: admin,
		ifMatch: "00000000000000010000000000000001",
		body:    map[string]any{"directive": "$GENERATE 1-10 host-$ 600 A 192.0.2.$"},
	}).want(http.StatusPreconditionFailed, "version_conflict")
	if objectOf(stale.body["current"])["id"] != ruleID {
		t.Fatalf("expected current rule in 412 response: %v", stale.body)
	}

	updated := x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/generate/" + ruleID,
		session: admin,
		ifMatch: ruleVer,
		body: map[string]any{
			"directive":     "$GENERATE 1-10 host-$ 600 A 192.0.2.$",
			"override_mode": "owner",
			"priority":      5,
		},
	}).want(http.StatusOK, "")
	updVer, _ := updated.body["version"].(string)
	if updated.body["ttl"] != float64(600) || updated.body["override_mode"] != "owner" || updated.body["priority"] != float64(5) {
		t.Fatalf("unexpected updated rule: %v", updated.body)
	}

	// 6. Named view rule creation and View metadata generate_rule_count.
	viewCreated := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/generate?view=internal",
		session: admin,
		body:    map[string]any{"directive": "$GENERATE 1-5 priv-$ 300 A 192.0.2.$"},
	}).want(http.StatusOK, "")
	viewRuleID, _ := objectOf(viewCreated.body["rule"])["id"].(string)
	viewMeta := x.do(call{method: http.MethodGet, path: "/zones/example.com/views/internal", session: admin}).want(http.StatusOK, "")
	if viewMeta.body["generate_rule_count"] != float64(1) {
		t.Fatalf("expected view generate_rule_count=1, got %v", viewMeta.body["generate_rule_count"])
	}

	// 7. DELETE supports optional If-Match: stale fails with 412, matching or omitted succeeds with 204.
	x.do(call{
		method:  http.MethodDelete,
		path:    "/zones/example.com/generate/" + ruleID,
		session: admin,
		ifMatch: ruleVer, // stale after update
	}).want(http.StatusPreconditionFailed, "version_conflict")

	x.do(call{
		method:  http.MethodDelete,
		path:    "/zones/example.com/generate/" + ruleID,
		session: admin,
		ifMatch: updVer,
	}).want(http.StatusNoContent, "")

	// Delete view rule without If-Match.
	x.do(call{
		method:  http.MethodDelete,
		path:    "/zones/example.com/generate/" + viewRuleID + "?view=internal",
		session: admin,
	}).want(http.StatusNoContent, "")

	// Deleting nonexistent rule returns 404 not_found.
	x.do(call{
		method:  http.MethodDelete,
		path:    "/zones/example.com/generate/" + ruleID,
		session: admin,
	}).want(http.StatusNotFound, "not_found")
}

func TestGeneratePermissionsMultiTenancyAndD0067Sanitization(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	viewer := x.signedIn("viewer", false, false)
	edNoCap := x.signedIn("ed-nocap", false, false)
	edCap := x.signedIn("ed-cap", false, false)
	viewEd := x.signedIn("view-ed", false, false)
	revViewer := x.signedIn("rev-viewer", false, false)

	x.addZone("fwd.example", "100.51.198.in-addr.arpa")
	x.addView("fwd.example", "corp", 10, []string{"192.0.2.0/24"}, nil)
	x.addView("fwd.example", "secret", 20, []string{"198.51.100.0/24"}, nil)

	x.permit("viewer", "fwd.example", auth.Viewer)
	x.permit("ed-nocap", "fwd.example", auth.Editor)
	x.permitScoped("ed-cap", "fwd.example", auth.PermissionInput{
		Role: auth.Editor,
		Capabilities: &auth.ZoneCapabilities{
			ManageGenerate: true,
		},
	})
	x.permitScoped("view-ed", "fwd.example", auth.PermissionInput{
		Role:      auth.Editor,
		ViewsMode: auth.ViewsModeExplicit,
		Views: map[string]auth.Role{
			auth.DefaultViewKey: auth.None,
			"corp":              auth.Editor,
		},
		Capabilities: &auth.ZoneCapabilities{
			ManageGenerate: true,
		},
	})
	x.permit("rev-viewer", "100.51.198.in-addr.arpa", auth.Viewer)

	// Viewer: read & preview allowed, writes forbidden.
	x.do(call{method: http.MethodGet, path: "/zones/fwd.example/generate", session: viewer}).want(http.StatusOK, "")
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/fwd.example/generate/preview",
		session: viewer,
		body:    map[string]any{"qname": "h-1.fwd.example", "type": "A"},
	}).want(http.StatusOK, "")
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/fwd.example/generate",
		session: viewer,
		body:    map[string]any{"directive": "$GENERATE 1-2 h-$ A 198.51.100.$"},
	}).want(http.StatusForbidden, "forbidden")

	// Editor without manage_generate: writes forbidden.
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/fwd.example/generate",
		session: edNoCap,
		body:    map[string]any{"directive": "$GENERATE 1-2 h-$ A 198.51.100.$"},
	}).want(http.StatusForbidden, "forbidden")

	// Editor with manage_generate: writes succeed on fwd.example.
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/fwd.example/generate",
		session: edCap,
		body:    map[string]any{"directive": "$GENERATE 1-5 h-$ A 198.51.100.$"},
	}).want(http.StatusOK, "")

	// Token scoping: Editor token WITHOUT manage_generate vs WITH manage_generate.
	_, tokNoCap := x.addToken(edCap, auth.NewToken{
		Name:  "ed-tok-no-gen",
		Scope: auth.Scope{Role: auth.Editor, Zones: []dns.Name{mustName("fwd.example")}},
	})
	_, tokWithCap := x.addToken(edCap, auth.NewToken{
		Name: "ed-tok-with-gen",
		Scope: auth.Scope{
			Role:         auth.Editor,
			Zones:        []dns.Name{mustName("fwd.example")},
			Capabilities: []string{"manage_generate"},
		},
	})
	x.do(call{
		method: http.MethodPost,
		path:   "/zones/fwd.example/generate",
		token:  tokNoCap,
		body:   map[string]any{"directive": "$GENERATE 6-10 t-$ A 198.51.100.$"},
	}).want(http.StatusForbidden, "forbidden")
	x.do(call{
		method: http.MethodPost,
		path:   "/zones/fwd.example/generate",
		token:  tokWithCap,
		body:   map[string]any{"directive": "$GENERATE 6-10 t-$ A 198.51.100.$"},
	}).want(http.StatusOK, "")

	// Cross-tenant anti-oracle: ed-cap has NO access to 100.51.198.in-addr.arpa.
	// Attempting linked_pair against existing out-of-scope zone OR nonexistent zone MUST return identical 404 not_found.
	for _, target := range []string{"100.51.198.in-addr.arpa", "99.51.198.in-addr.arpa"} {
		x.do(call{
			method:  http.MethodPost,
			path:    "/zones/fwd.example/generate",
			session: edCap,
			body: map[string]any{
				"mode":        "cidr",
				"cidr":        "198.51.100.0/29",
				"type":        "A",
				"template":    "p-{ip}",
				"linked_pair": true,
				"linked_zone": target,
			},
		}).want(http.StatusNotFound, "not_found")
	}

	// views_mode="explicit": @default==none -> 403 view_access_denied, unlisted secret -> 404 not_found, corp -> 200.
	x.do(call{method: http.MethodGet, path: "/zones/fwd.example/generate", session: viewEd}).want(http.StatusForbidden, "view_access_denied")
	x.do(call{method: http.MethodGet, path: "/zones/fwd.example/generate?view=secret", session: viewEd}).want(http.StatusNotFound, "not_found")
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/fwd.example/generate?view=corp",
		session: viewEd,
		body:    map[string]any{"directive": "$GENERATE 1-3 c-$ A 192.0.2.$"},
	}).want(http.StatusOK, "")
	// Zone response for view-ed (with @default==none) must zero generate_rule_count and omit default warnings.
	zViewEd := x.do(call{method: http.MethodGet, path: "/zones/fwd.example", session: viewEd}).want(http.StatusOK, "")
	if zViewEd.body["generate_rule_count"] != float64(0) {
		t.Fatalf("expected generate_rule_count=0 when @default==none, got %v", zViewEd.body["generate_rule_count"])
	}

	// D-0067 cross-tenant sanitization (A-1 regression): admin creates a linked_pair rule with a secret comment canary.
	// Enable allow_transfer on reverse zone so an XFR warning is generated for the inherited paired rule too!
	const secretCommentCanary = "SECRET-TENANT-A-COMMENT-CANARY"
	linkedCreated := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/fwd.example/generate",
		session: admin,
		body: map[string]any{
			"mode":        "cidr",
			"cidr":        "198.51.100.0/29",
			"type":        "A",
			"template":    "cust-{ip}",
			"comment":     secretCommentCanary,
			"linked_pair": true,
			"linked_zone": "100.51.198.in-addr.arpa",
		},
	}).want(http.StatusOK, "")
	realLinkedID, _ := objectOf(linkedCreated.body["rule"])["id"].(string)
	if realLinkedID == "" {
		t.Fatalf("missing created linked rule id: %v", linkedCreated.body)
	}
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/100.51.198.in-addr.arpa/transfer",
		session: admin,
		ifMatch: x.zone("100.51.198.in-addr.arpa").Version.String(),
		body: map[string]any{
			"transfer": map[string]any{
				"allow_transfer": []any{map[string]any{"cidrs": []string{"192.0.2.0/24"}, "transports": []string{"tcp"}}},
			},
		},
	}).want(http.StatusOK, "")

	// rev-viewer has access ONLY to reverse zone, NOT fwd.example:
	// 1. GET /zones/100.51.198.in-addr.arpa/generate replaces foreign UUID with opaque ID and hides
	//    comment, source_zone, source_view, linked_zone, version, and foreign rule_id in warnings.
	revList := x.do(call{method: http.MethodGet, path: "/zones/100.51.198.in-addr.arpa/generate", session: revViewer}).want(http.StatusOK, "")
	if len(revList.items()) != 1 {
		t.Fatalf("expected 1 inherited rule on reverse zone, got %d", len(revList.items()))
	}
	inh := revList.items()[0]
	inhID, _ := inh["id"].(string)
	if !strings.HasPrefix(inhID, "paired-") || inhID == realLinkedID {
		t.Fatalf("D-0067 A-1 leak: inherited rule exposed foreign UUID %q (want opaque paired-*): %v", inhID, inh)
	}
	if inh["comment"] != nil {
		t.Fatalf("D-0067 A-1 leak: inherited rule exposed comment: %v", inh["comment"])
	}
	if strings.Contains(string(revList.raw), secretCommentCanary) || strings.Contains(string(revList.raw), realLinkedID) {
		t.Fatalf("D-0067 A-1 leak: raw response leaked secret canary or real UUID: %s", revList.raw)
	}
	if inh["inherited_pair"] != true || inh["source_zone"] != nil || inh["source_view"] != nil || inh["linked_zone"] != nil || inh["version"] != nil {
		t.Fatalf("D-0067 leak on inherited rule: %v", inh)
	}
	if strings.Contains(fmt.Sprint(inh["directive"]), "linked_zone=") {
		t.Fatalf("directive leaked linked_zone metadata: %v", inh["directive"])
	}
	for _, rawW := range arrayOf(revList.body["warnings"]) {
		w := objectOf(rawW)
		if w["rule_id"] != nil || strings.Contains(fmt.Sprint(w["message"]), "fwd.example") || strings.Contains(fmt.Sprint(w["message"]), realLinkedID) {
			t.Fatalf("D-0067 leak in generate warning: %v", w)
		}
	}
	// 2. Preview on reverse zone hides matched_rule_id and paired_preview because rev-viewer cannot read fwd.example.
	revPrev := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/100.51.198.in-addr.arpa/generate/preview",
		session: revViewer,
		body:    map[string]any{"ip": "198.51.100.2"},
	}).want(http.StatusOK, "")
	if revPrev.body["source"] != "generate" || revPrev.body["inherited_pair"] != true {
		t.Fatalf("expected inherited generate hit on reverse preview: %v", revPrev.body)
	}
	if revPrev.body["matched_rule_id"] != nil || revPrev.body["paired_preview"] != nil {
		t.Fatalf("D-0067 A-1 leak: matched_rule_id or paired_preview exposed to reverse-only viewer: %v", revPrev.body)
	}
	if strings.Contains(string(revPrev.raw), realLinkedID) || strings.Contains(string(revPrev.raw), secretCommentCanary) {
		t.Fatalf("D-0067 A-1 leak in preview raw output: %s", revPrev.raw)
	}
	// 3. Admin preview & list on reverse zone DOES see real ID, comment, source_zone, and paired_preview!
	admList := x.do(call{method: http.MethodGet, path: "/zones/100.51.198.in-addr.arpa/generate", session: admin}).want(http.StatusOK, "")
	if len(admList.items()) != 1 || admList.items()[0]["id"] != realLinkedID || admList.items()[0]["comment"] != secretCommentCanary {
		t.Fatalf("admin should see full inherited rule metadata: %v", admList.items())
	}
	admPrev := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/100.51.198.in-addr.arpa/generate/preview",
		session: admin,
		body:    map[string]any{"ip": "198.51.100.2"},
	}).want(http.StatusOK, "")
	pp := objectOf(admPrev.body["paired_preview"])
	if admPrev.body["matched_rule_id"] != realLinkedID || pp == nil || pp["zone"] != "fwd.example" || pp["source"] != "generate" {
		t.Fatalf("expected matched_rule_id and paired_preview for admin: %v", admPrev.body)
	}
}

func TestGeneratePreviewPrecedenceOverridesAndCandidate(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	x.addZone("example.com", "2.0.192.in-addr.arpa")

	// Create a linked_pair CIDR rule covering 192.0.2.0/28 -> pool-192-0-2-X.example.com <-> X.2.0.192.in-addr.arpa.
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/generate",
		session: admin,
		body: map[string]any{
			"mode":        "cidr",
			"cidr":        "192.0.2.0/28",
			"type":        "A",
			"template":    "pool-{ip}",
			"linked_pair": true,
			"linked_zone": "2.0.192.in-addr.arpa",
		},
	}).want(http.StatusOK, "")
	// Create a wildcard in example.com and an explicit override at pool-192-0-2-5.example.com (A) + TXT at pool-192-0-2-6.
	x.put("example.com", "*.wild", "A", "192.0.2.250")
	x.put("example.com", "pool-192-0-2-5", "A", "192.0.2.99")
	x.put("example.com", "deep.sub.ent", "A", "192.0.2.240")
	// Enable Auto-PTR on reverse zone to verify auto_ptr fallback outside $GENERATE range.
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/2.0.192.in-addr.arpa/options",
		session: admin,
		ifMatch: x.zone("2.0.192.in-addr.arpa").Version.String(),
		body: map[string]any{
			"auto_ptr": map[string]any{"enabled": true, "prefix": "auto-", "separator": "-", "suffix": "example.com.", "ttl": 300},
		},
	}).want(http.StatusOK, "")

	// 1. Dynamic generate hit (with paired preview).
	pGen := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/generate/preview",
		session: admin,
		body:    map[string]any{"qname": "pool-192-0-2-3.example.com", "type": "A"},
	}).want(http.StatusOK, "")
	if pGen.body["source"] != "generate" || pGen.body["override_active"] != false {
		t.Fatalf("expected generate source: %v", pGen.body)
	}
	if objectOf(pGen.body["paired_preview"])["source"] != "generate" {
		t.Fatalf("expected paired generate preview: %v", pGen.body["paired_preview"])
	}

	// 2. Explicit override at pool-192-0-2-5.example.com (override_active=true).
	pExp := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/generate/preview",
		session: admin,
		body:    map[string]any{"qname": "pool-192-0-2-5", "type": "A"},
	}).want(http.StatusOK, "")
	if pExp.body["source"] != "explicit" || pExp.body["override_active"] != true {
		t.Fatalf("expected explicit with override_active=true: %v", pExp.body)
	}

	// 3. Paired FCrDNS override suppression: 5.2.0.192.in-addr.arpa PTR is suppressed because forward owner has explicit override!
	// Wait: with Auto-PTR enabled on 2.0.192.in-addr.arpa, after paired rule is suppressed, Auto-PTR answers at 5.2.0.192.in-addr.arpa with paired_override_suppressed=true!
	pSup := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/2.0.192.in-addr.arpa/generate/preview",
		session: admin,
		body:    map[string]any{"ip": "192.0.2.5"},
	}).want(http.StatusOK, "")
	if pSup.body["paired_override_suppressed"] != true {
		t.Fatalf("expected paired_override_suppressed=true: %v", pSup.body)
	}

	// 4. Auto-PTR fallback outside the /28 CIDR (e.g. 192.0.2.200).
	pAuto := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/2.0.192.in-addr.arpa/generate/preview",
		session: admin,
		body:    map[string]any{"ip": "192.0.2.200"},
	}).want(http.StatusOK, "")
	if pAuto.body["source"] != "auto_ptr" {
		t.Fatalf("expected auto_ptr fallback, got: %v", pAuto.body)
	}

	// 5. Wildcard, ENT, and NXDOMAIN in example.com.
	pWild := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/generate/preview",
		session: admin,
		body:    map[string]any{"qname": "anything.wild.example.com", "type": "A"},
	}).want(http.StatusOK, "")
	if pWild.body["source"] != "wildcard" {
		t.Fatalf("expected wildcard, got: %v", pWild.body)
	}
	pENT := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/generate/preview",
		session: admin,
		body:    map[string]any{"qname": "sub.ent.example.com", "type": "A"},
	}).want(http.StatusOK, "")
	if pENT.body["source"] != "ent" || pENT.body["nodata"] != true {
		t.Fatalf("expected ent with nodata=true, got: %v", pENT.body)
	}
	pNX := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/generate/preview",
		session: admin,
		body:    map[string]any{"qname": "does-not-exist.example.com", "type": "A"},
	}).want(http.StatusOK, "")
	if pNX.body["source"] != "nxdomain" {
		t.Fatalf("expected nxdomain, got: %v", pNX.body)
	}

	// 6. Forward preview by IP infers matching forward owner name.
	pByIP := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/generate/preview",
		session: admin,
		body:    map[string]any{"ip": "192.0.2.3"},
	}).want(http.StatusOK, "")
	if pByIP.body["qname"] != "pool-192-0-2-3.example.com" || pByIP.body["source"] != "generate" {
		t.Fatalf("expected forward preview by IP to match pool-192-0-2-3.example.com, got: %v", pByIP.body)
	}

	// 7. Live candidate preview without saving.
	pCand := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/generate/preview",
		session: admin,
		body: map[string]any{
			"qname": "live-12.example.com",
			"type":  "A",
			"candidate": map[string]any{
				"directive": "$GENERATE 10-20 live-$ 300 A 192.0.2.$",
			},
		},
	}).want(http.StatusOK, "")
	if pCand.body["source"] != "generate" || pCand.body["matched_rule_id"] != "preview" {
		t.Fatalf("expected candidate rule match: %v", pCand.body)
	}
	if len(arrayOf(pCand.body["candidate_samples"])) != 10 {
		t.Fatalf("expected 10 candidate_samples, got: %v", pCand.body["candidate_samples"])
	}
}

func TestGenerateLimitImportExportAndAutoPTRWithDNSSEC(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	edNoCap := x.signedIn("ed-nocap", false, false)
	x.addZone("imp.example", "lim.example", "2.0.192.in-addr.arpa")
	x.permit("ed-nocap", "imp.example", auth.Editor)

	// 1. BIND import with $GENERATE in dynamic mode requires manage_generate.
	bindWithGen := "$ORIGIN imp.example.\nwww 300 IN A 192.0.2.10\n$GENERATE 1-5 dyn-$ 300 A 192.0.2.$\n"
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/imp.example/import",
		session: edNoCap,
		body:    map[string]any{"format": "bind", "content": bindWithGen, "generate_mode": "dynamic"},
	}).want(http.StatusForbidden, "forbidden")

	// Editor without manage_generate CAN import with generate_mode="expand" (static records only).
	expDry := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/imp.example/import?dry_run=true",
		session: edNoCap,
		body:    map[string]any{"format": "bind", "content": bindWithGen, "generate_mode": "expand"},
	}).want(http.StatusOK, "")
	if expDry.body["imported"] != float64(6) || expDry.body["generate_rules"] != float64(0) {
		t.Fatalf("expected 6 expanded RRsets and 0 generate_rules: %v", expDry.body)
	}

	// Admin imports in dynamic mode (default): commits explicit RRsets + dynamic $GENERATE rules atomically.
	dynImp := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/imp.example/import",
		session: admin,
		body:    map[string]any{"format": "bind", "content": bindWithGen},
	}).want(http.StatusOK, "")
	if dynImp.body["imported"] != float64(1) || dynImp.body["generate_rules"] != float64(1) {
		t.Fatalf("expected 1 explicit RRset and 1 generate_rule: %v", dynImp.body)
	}

	// Export emits the active $GENERATE directive in BIND output!
	exp := x.do(call{method: http.MethodGet, path: "/zones/imp.example/export", session: admin}).want(http.StatusOK, "")
	if !strings.Contains(string(exp.raw), "$GENERATE 1-5 dyn-$") {
		t.Fatalf("exported BIND zone missing $GENERATE directive:\n%s", string(exp.raw))
	}

	// 2. 128-rule ceiling returns 409 limit_reached.
	for i := range store.MaxGenerateRulesPerZone {
		rule := store.GenerateRule{
			Mode:  dns.GenerateModeRange,
			Start: 1,
			Stop:  2,
			Step:  1,
			LHS:   fmt.Sprintf("r%d-$", i),
			TTL:   300,
			Type:  "A",
			RHS:   "192.0.2.$",
		}
		if _, _, err := x.store.Store.CreateGenerateRule(t.Context(), mustName("lim.example"), "", rule, store.GenerateWriteMeta{
			Author: "test",
			Source: store.SourceCLI,
		}); err != nil {
			t.Fatalf("seed rule %d: %v", i, err)
		}
	}
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/lim.example/generate",
		session: admin,
		body:    map[string]any{"directive": "$GENERATE 1-2 overflow-$ A 192.0.2.$"},
	}).want(http.StatusConflict, "limit_reached")

	// 3. AutoPTR + DNSSEC coexistence (D-0072): enabling AutoPTR and DNSSEC together succeeds without ErrAutoPTRWithDNSSEC!
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/2.0.192.in-addr.arpa/options",
		session: admin,
		ifMatch: x.zone("2.0.192.in-addr.arpa").Version.String(),
		body: map[string]any{
			"auto_ptr": map[string]any{"enabled": true, "prefix": "host-", "separator": "-", "suffix": "example.com.", "ttl": 300},
		},
	}).want(http.StatusOK, "")

	dnssecState := x.do(call{method: http.MethodGet, path: "/zones/2.0.192.in-addr.arpa/dnssec", session: admin}).want(http.StatusOK, "")
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/2.0.192.in-addr.arpa/dnssec/enable",
		session: admin,
		ifMatch: dnssecState.text("version"),
		body:    map[string]any{"algorithm": 13, "denial": "nsec3"},
	}).want(http.StatusOK, "")

	// Updating Auto-PTR on an already-signed zone also succeeds!
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/2.0.192.in-addr.arpa/options",
		session: admin,
		ifMatch: x.zone("2.0.192.in-addr.arpa").Version.String(),
		body: map[string]any{
			"auto_ptr": map[string]any{"enabled": true, "prefix": "ptr-", "separator": "-", "suffix": "example.com.", "ttl": 600},
		},
	}).want(http.StatusOK, "")

	// Signed NSEC3 zone with Auto-PTR exposes generate_warnings (e.g. NSEC3 dynamic notice) on GET /zones/{zone}.
	revAfter := x.do(call{method: http.MethodGet, path: "/zones/2.0.192.in-addr.arpa", session: admin}).want(http.StatusOK, "")
	if len(arrayOf(revAfter.body["generate_warnings"])) == 0 {
		t.Fatalf("expected generate_warnings for NSEC3+AutoPTR on reverse zone: %v", revAfter.body)
	}
}

func TestGenerateReviewRegressionsM1M3B1(t *testing.T) {
	// 1. M-1 fail-closed unit tests for SanitizeGenerateWarnings.
	t.Run("SanitizeGenerateWarnings fail-closed", func(t *testing.T) {
		warns := []store.GenerateWarning{
			{Code: store.GenerateWarnPairedTarget, RuleID: "r1", Message: "paired zone secret.tenant.example is disabled"},
			{Code: store.GenerateWarnXFRNotExpanded, RuleID: "foreign-uuid-123", Message: "rule foreign-uuid-123 not expanded"},
			{Code: store.GenerateWarnXFRLimit, RuleID: "foreign-uuid-456", Message: "rule foreign-uuid-456 exceeds limit"},
		}
		// rules == nil + canRead == nil: MUST sanitize paired target AND redact foreign RuleIDs on XFR warnings.
		gotNil := SanitizeGenerateWarnings(warns, nil, nil)
		if len(gotNil) != 3 {
			t.Fatalf("expected 3 warnings, got %d", len(gotNil))
		}
		if strings.Contains(gotNil[0].Message, "secret.tenant.example") || gotNil[0].Message != sanitizedPairedUnavailableMsg {
			t.Fatalf("M-1 fail-open on paired target with nil rules/canRead: %+v", gotNil[0])
		}
		if gotNil[1].RuleID != nil || strings.Contains(gotNil[1].Message, "foreign-uuid-123") {
			t.Fatalf("M-1 fail-open on XFRNotExpanded with nil rules: %+v", gotNil[1])
		}
		if gotNil[2].RuleID != nil || strings.Contains(gotNil[2].Message, "foreign-uuid-456") {
			t.Fatalf("M-1 fail-open on XFRLimit with nil rules: %+v", gotNil[2])
		}

		// Inherited rule with unparseable SourceZone MUST be treated as unreadable (fail-closed) even when canRead returns true!
		badRules := []store.GenerateRuleView{
			{Rule: store.GenerateRule{ID: "foreign-uuid-123"}, InheritedPair: true, SourceZone: ""},
		}
		gotBad := SanitizeGenerateWarnings(warns[1:2], badRules, func(dns.Name, string) bool { return true })
		if gotBad[0].RuleID != nil || strings.Contains(gotBad[0].Message, "foreign-uuid-123") {
			t.Fatalf("M-1 fail-open on unparseable SourceZone: %+v", gotBad[0])
		}
	})

	// 2. M-3 explicit MaxXFRExpand=0 warnings on live list and dry-run, plus B-1 edge cases.
	x := newTester(t)
	x.MaxXFRExpand = 0
	x.MaxXFRExpandSet = true
	admin := x.signedIn("admin", true, false)
	edCap := x.signedIn("ed-cap", false, false)
	viewUser := x.signedIn("view-user", false, false)

	x.addZone("alpha.example", "beta.example", "2.0.192.in-addr.arpa", "113.0.203.in-addr.arpa")
	x.addView("alpha.example", "corp", 10, []string{"192.0.2.0/24"}, nil)
	x.addView("alpha.example", "hidden", 20, []string{"198.51.100.0/24"}, nil)
	x.addView("2.0.192.in-addr.arpa", "rev-deny", 10, []string{"192.0.2.0/24"}, nil)

	x.permitScoped("ed-cap", "alpha.example", auth.PermissionInput{
		Role:         auth.Editor,
		Capabilities: &auth.ZoneCapabilities{ManageGenerate: true},
	})
	x.permitScoped("ed-cap", "2.0.192.in-addr.arpa", auth.PermissionInput{
		Role:      auth.Editor,
		ViewsMode: auth.ViewsModeExplicit,
		Views: map[string]auth.Role{
			auth.DefaultViewKey: auth.Editor,
			"rev-deny":          auth.None,
		},
		Capabilities: &auth.ZoneCapabilities{ManageGenerate: true},
	})
	x.permitScoped("view-user", "alpha.example", auth.PermissionInput{
		Role:      auth.Editor,
		ViewsMode: auth.ViewsModeExplicit,
		Views: map[string]auth.Role{
			auth.DefaultViewKey: auth.None,
			"corp":              auth.Editor,
		},
		Capabilities: &auth.ZoneCapabilities{ManageGenerate: true},
	})

	// Enable allow_transfer on alpha.example and verify MaxXFRExpand=0 emits limit warning with "(0 records)".
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/alpha.example/transfer",
		session: admin,
		ifMatch: x.zone("alpha.example").Version.String(),
		body: map[string]any{
			"transfer": map[string]any{
				"allow_transfer": []any{map[string]any{"cidrs": []string{"192.0.2.0/24"}, "transports": []string{"tcp"}}},
			},
		},
	}).want(http.StatusOK, "")

	dryZero := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/alpha.example/generate?dry_run=true",
		session: admin,
		body: map[string]any{
			"directive":     "$GENERATE 1-2 z-$ 300 A 192.0.2.$",
			"expand_in_xfr": true,
		},
	}).want(http.StatusOK, "")
	if ws := arrayOf(dryZero.body["warnings"]); len(ws) == 0 || objectOf(ws[0])["code"] != store.GenerateWarnXFRLimit || !strings.Contains(fmt.Sprint(objectOf(ws[0])["message"]), "(0 records)") {
		t.Fatalf("M-3 expected generate_xfr_expand_limit (0 records) on dry-run, got: %v", dryZero.body["warnings"])
	}

	// Create rule on alpha.example without linked_pair, then test PUT toggling linked_pair false->true and cross-zone ID.
	created := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/alpha.example/generate",
		session: edCap,
		body: map[string]any{
			"mode":          "cidr",
			"cidr":          "192.0.2.0/29",
			"type":          "A",
			"template":      "t-{ip}",
			"expand_in_xfr": true,
		},
	}).want(http.StatusOK, "")
	rObj := objectOf(created.body["rule"])
	rid, _ := rObj["id"].(string)
	rver, _ := rObj["version"].(string)
	if ws := arrayOf(created.body["warnings"]); len(ws) == 0 || objectOf(ws[0])["code"] != store.GenerateWarnXFRLimit || !strings.Contains(fmt.Sprint(objectOf(ws[0])["message"]), "(0 records)") {
		t.Fatalf("M-3 expected generate_xfr_expand_limit (0 records) on create, got: %v", created.body["warnings"])
	}

	// dry_run=true with out-of-scope linked_zone MUST return 404 not_found (anti-oracle).
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/alpha.example/generate?dry_run=true",
		session: edCap,
		body: map[string]any{
			"mode":        "cidr",
			"cidr":        "203.0.113.0/29",
			"type":        "A",
			"template":    "dry-{ip}",
			"linked_pair": true,
			"linked_zone": "113.0.203.in-addr.arpa",
		},
	}).want(http.StatusNotFound, "not_found")

	// PUT toggling linked_pair false -> true against out-of-scope linked_zone -> 404 not_found.
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/alpha.example/generate/" + rid,
		session: edCap,
		ifMatch: rver,
		body: map[string]any{
			"mode":        "cidr",
			"cidr":        "203.0.113.0/29",
			"type":        "A",
			"template":    "t-{ip}",
			"linked_pair": true,
			"linked_zone": "113.0.203.in-addr.arpa",
		},
	}).want(http.StatusNotFound, "not_found")

	// PUT with linked_view denied ("rev-deny" has role=none on 2.0.192.in-addr.arpa) -> 403 view_access_denied or 404 not_found.
	lvDenied := x.do(call{
		method:  http.MethodPut,
		path:    "/zones/alpha.example/generate/" + rid,
		session: edCap,
		ifMatch: rver,
		body: map[string]any{
			"mode":        "cidr",
			"cidr":        "192.0.2.0/29",
			"type":        "A",
			"template":    "t-{ip}",
			"linked_pair": true,
			"linked_zone": "2.0.192.in-addr.arpa",
			"linked_view": "rev-deny",
		},
	})
	if lvDenied.status != http.StatusNotFound && lvDenied.status != http.StatusForbidden {
		t.Fatalf("linked_view denied got %d %s, want 403 or 404", lvDenied.status, lvDenied.code())
	}

	// PUT toggling linked_pair false -> true on authorized linked_zone succeeds!
	updPair := x.do(call{
		method:  http.MethodPut,
		path:    "/zones/alpha.example/generate/" + rid,
		session: edCap,
		ifMatch: rver,
		body: map[string]any{
			"mode":        "cidr",
			"cidr":        "192.0.2.0/29",
			"type":        "A",
			"template":    "t-{ip}",
			"linked_pair": true,
			"linked_zone": "2.0.192.in-addr.arpa",
		},
	}).want(http.StatusOK, "")
	if updPair.body["linked_pair"] != true || updPair.body["linked_zone"] != "2.0.192.in-addr.arpa" {
		t.Fatalf("expected updated linked_pair rule: %v", updPair.body)
	}

	// Cross-zone PUT using alpha.example's rule ID on beta.example MUST return 404 not_found.
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/beta.example/generate/" + rid,
		session: admin,
		ifMatch: updPair.text("version"),
		body:    map[string]any{"directive": "$GENERATE 1-2 b-$ 300 A 192.0.2.$"},
	}).want(http.StatusNotFound, "not_found")

	// Restricted tokens: acme_only, granular rules, and views-scoped tokens.
	_, acmeTok := x.addToken(admin, auth.NewToken{
		Name:  "acme-gen-test",
		Scope: auth.Scope{Role: auth.Editor, Zones: []dns.Name{mustName("alpha.example")}, ACMEOnly: true},
	})
	_, rulesTok := x.addToken(admin, auth.NewToken{
		Name: "rules-gen-test",
		Scope: auth.Scope{
			Role:  auth.Editor,
			Zones: []dns.Name{mustName("alpha.example")},
			Rules: []auth.Rule{{Pattern: "www.alpha.example", Types: []dns.Type{dns.TypeA}}},
		},
	})
	_, viewsTok := x.addToken(admin, auth.NewToken{
		Name: "views-gen-test",
		Scope: auth.Scope{
			Role:  auth.Viewer,
			Zones: []dns.Name{mustName("alpha.example")},
			Views: map[dns.Name][]string{mustName("alpha.example"): {"corp"}},
		},
	})
	x.do(call{method: http.MethodGet, path: "/zones/alpha.example/generate", token: acmeTok}).want(http.StatusForbidden, "credential_not_accepted")
	x.do(call{method: http.MethodGet, path: "/zones/alpha.example/generate", token: rulesTok}).want(http.StatusForbidden, "forbidden")
	x.do(call{method: http.MethodGet, path: "/zones/alpha.example/generate", token: viewsTok}).want(http.StatusForbidden, "view_access_denied")
	x.do(call{method: http.MethodGet, path: "/zones/alpha.example/generate?view=corp", token: viewsTok}).want(http.StatusOK, "")

	// Import with generate_mode="expand" exceeding 4096 records returns 422 invalid_request.
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/beta.example/import",
		session: admin,
		body: map[string]any{
			"format":        "bind",
			"generate_mode": "expand",
			"content":       "$ORIGIN beta.example.\n$GENERATE 1-5000 big-$ 300 A 192.0.2.1\n",
		},
	}).want(http.StatusUnprocessableEntity, "invalid_request")

	// Export with views_mode="explicit": @default==none -> 403 view_access_denied, hidden -> 404 not_found, corp -> 200 with view's $GENERATE.
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/alpha.example/generate?view=corp",
		session: viewUser,
		body:    map[string]any{"directive": "$GENERATE 1-3 cv-$ 300 A 192.0.2.$"},
	}).want(http.StatusOK, "")
	x.do(call{method: http.MethodGet, path: "/zones/alpha.example/export", session: viewUser}).want(http.StatusForbidden, "view_access_denied")
	x.do(call{method: http.MethodGet, path: "/zones/alpha.example/export?view=hidden", session: viewUser}).want(http.StatusNotFound, "not_found")
	expCorp := x.do(call{method: http.MethodGet, path: "/zones/alpha.example/export?view=corp", session: viewUser}).want(http.StatusOK, "")
	if !strings.Contains(string(expCorp.raw), "$GENERATE 1-3 cv-$") {
		t.Fatalf("export?view=corp missing view $GENERATE directive:\n%s", string(expCorp.raw))
	}
}

func TestGenerateBoundaryValidationErrorsReturn422(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	x.addZone("example.com")

	// Seed one valid rule so PUT can also be exercised against boundary errors.
	seed := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/generate",
		session: admin,
		body:    map[string]any{"directive": "$GENERATE 1-10 ok-$ 300 IN A 192.0.2.$"},
	}).want(http.StatusOK, "")
	ruleObj := objectOf(seed.body["rule"])
	ruleID, _ := ruleObj["id"].(string)
	ruleVer, _ := ruleObj["version"].(string)

	longLabel := strings.Repeat("a", 63) + "-$"
	cases := []struct {
		name      string
		payload   map[string]any
		wantField string
	}{
		{
			name:      "directive boundary RDATA invalid IPv4 octet (i=2000)",
			payload:   map[string]any{"directive": "$GENERATE 1-2000 dyn-$ 300 IN A 192.0.2.$"},
			wantField: "directive",
		},
		{
			name: "structured boundary RDATA invalid IPv4 octet (i=2000)",
			payload: map[string]any{
				"mode": "range", "start": 1, "stop": 2000, "step": 1,
				"lhs": "dyn-$", "ttl": 300, "type": "A", "rhs": "192.0.2.$",
			},
			wantField: "rhs",
		},
		{
			name:      "directive boundary LHS label > 63 bytes",
			payload:   map[string]any{"directive": "$GENERATE 1-2 " + longLabel + " 300 IN A 192.0.2.$"},
			wantField: "directive",
		},
		{
			name: "structured boundary LHS label > 63 bytes",
			payload: map[string]any{
				"mode": "range", "start": 1, "stop": 2, "step": 1,
				"lhs": longLabel, "ttl": 300, "type": "A", "rhs": "192.0.2.$",
			},
			wantField: "lhs",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// 1. POST /zones/{zone}/generate -> 422 invalid_request (never 500).
			postRes := x.do(call{
				method:  http.MethodPost,
				path:    "/zones/example.com/generate",
				session: admin,
				body:    tc.payload,
			}).want(http.StatusUnprocessableEntity, "invalid_request")
			if !strings.HasPrefix(postRes.field(), tc.wantField+":") {
				t.Errorf("POST field = %q, want prefix %q", postRes.field(), tc.wantField+":")
			}

			// 2. POST /zones/{zone}/generate?dry_run=true -> 422 invalid_request.
			dryRes := x.do(call{
				method:  http.MethodPost,
				path:    "/zones/example.com/generate?dry_run=true",
				session: admin,
				body:    tc.payload,
			}).want(http.StatusUnprocessableEntity, "invalid_request")
			if !strings.HasPrefix(dryRes.field(), tc.wantField+":") {
				t.Errorf("POST dry_run field = %q, want prefix %q", dryRes.field(), tc.wantField+":")
			}

			// 3. PUT /zones/{zone}/generate/{id} -> 422 invalid_request.
			putRes := x.do(call{
				method:  http.MethodPut,
				path:    "/zones/example.com/generate/" + ruleID,
				session: admin,
				ifMatch: ruleVer,
				body:    tc.payload,
			}).want(http.StatusUnprocessableEntity, "invalid_request")
			if !strings.HasPrefix(putRes.field(), tc.wantField+":") {
				t.Errorf("PUT field = %q, want prefix %q", putRes.field(), tc.wantField+":")
			}

			// 4. POST /zones/{zone}/generate/preview with candidate -> 422 invalid_request.
			prevRes := x.do(call{
				method:  http.MethodPost,
				path:    "/zones/example.com/generate/preview",
				session: admin,
				body: map[string]any{
					"qname":     "dyn-1.example.com",
					"type":      "A",
					"candidate": tc.payload,
				},
			}).want(http.StatusUnprocessableEntity, "invalid_request")
			if !strings.HasPrefix(prevRes.field(), tc.wantField+":") {
				t.Errorf("preview candidate field = %q, want prefix %q", prevRes.field(), tc.wantField+":")
			}
		})
	}
}
