package api

import (
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestAudit108APIUnknownDNSSECActionAndLongCatalogNames(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)

	// C4-L2: Unknown DNSSEC action on a non-primary zone MUST return 404 not_found, not 409 zone_read_only.
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones",
		session: admin,
		body: map[string]any{
			"names": []string{"sec108.example"},
			"kind":  "secondary",
			"transfer": map[string]any{
				"primaries": []any{map[string]any{"address": "192.0.2.10", "port": 53, "transport": "tcp"}},
			},
		},
	}).want(http.StatusCreated, "")
	secDNSSECVer := x.do(call{method: http.MethodGet, path: "/zones/sec108.example/dnssec", session: admin}).want(http.StatusOK, "").text("version")
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/sec108.example/dnssec/nonexistent-action",
		session: admin,
		ifMatch: secDNSSECVer,
		body:    map[string]any{},
	}).want(http.StatusNotFound, "not_found")

	// C4-L3a: Creating a catalog zone whose name exceeds 247 wire bytes (overflowing version.<catalog>)
	// MUST return 422 invalid_request, not 500 internal_error.
	lbl61 := strings.Repeat("a", 61)
	tooLongCat := lbl61 + "." + lbl61 + "." + lbl61 + "." + lbl61
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones",
		session: admin,
		body: map[string]any{
			"names": []string{tooLongCat},
			"kind":  "catalog",
		},
	}).want(http.StatusUnprocessableEntity, "invalid_request")

	// C4-L3b: Adding a catalog member with a group whose TXT owner (group.<uid>.zones.<catalog>)
	// exceeds 255 wire bytes MUST return 422 invalid_request, not 500 internal_error.
	lbl61b := strings.Repeat("b", 61)
	lbl52 := strings.Repeat("c", 52)
	catForGroup := lbl61b + "." + lbl61b + "." + lbl61b + "." + lbl52
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones",
		session: admin,
		body: map[string]any{
			"names": []string{catForGroup},
			"kind":  "catalog",
		},
	}).want(http.StatusCreated, "")
	catVer := x.zone(catForGroup).Version.String()
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/" + catForGroup + "/catalog-members",
		session: admin,
		ifMatch: catVer,
		body: map[string]any{
			"zone":      "member108.example",
			"unique_id": "uid1",
			"group":     "eu",
		},
	}).want(http.StatusUnprocessableEntity, "invalid_request")
}

func TestAudit109DisabledResyncAndTruncatedErrors(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)

	// 1. Disabled secondary zone refuses POST /resync with 422 invalid_request.
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones",
		session: admin,
		body: map[string]any{
			"names": []string{"sec109.example"},
			"kind":  "secondary",
			"transfer": map[string]any{
				"primaries": []any{map[string]any{"address": "192.0.2.10", "port": 53, "transport": "tcp"}},
			},
		},
	}).want(http.StatusCreated, "")
	secVer := x.zone("sec109.example").Version.String()
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/sec109.example/options",
		session: admin,
		ifMatch: secVer,
		body:    map[string]any{"disabled": true},
	}).want(http.StatusOK, "")
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/sec109.example/resync",
		session: admin,
	}).want(http.StatusUnprocessableEntity, "invalid_request")

	// 2. TransferStatus.last_error is truncated to 1024 runes per openapi.yaml.
	secName, err := dns.ParseName("sec109.example.")
	if err != nil {
		t.Fatal(err)
	}
	hugeErr := strings.Repeat("x", 1500)
	if err := x.store.SaveSecondaryStateOnly(t.Context(), store.SecondaryState{
		Zone:         secName,
		State:        "error",
		LastError:    hugeErr,
		ExpectedKind: store.ZoneKindSecondary,
	}); err != nil {
		t.Fatalf("SaveSecondaryStateOnly: %v", err)
	}
	stResp := x.do(call{
		method:  http.MethodGet,
		path:    "/zones/sec109.example/transfer-status",
		session: admin,
	}).want(http.StatusOK, "")
	gotErr, _ := stResp.body["last_error"].(string)
	if utf8.RuneCountInString(gotErr) != 1024 || !strings.HasSuffix(gotErr, "...") {
		t.Fatalf("transfer-status last_error len=%d suffix=%q, want 1024 ending in ...", utf8.RuneCountInString(gotErr), gotErr[max(0, len(gotErr)-5):])
	}

	// 3. addCatalogMember truncates oversized ErrInvalidInput detail to <= 2000 runes.
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones",
		session: admin,
		body: map[string]any{
			"names": []string{"cat109.example"},
			"kind":  "catalog",
		},
	}).want(http.StatusCreated, "")
	catVer := x.zone("cat109.example").Version.String()
	badCOO := strings.Repeat("\u200b", 900)
	errResp := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/cat109.example/catalog-members",
		session: admin,
		ifMatch: catVer,
		body: map[string]any{
			"zone": "member109.example",
			"coo":  badCOO,
		},
	}).want(http.StatusUnprocessableEntity, "invalid_request")
	detail, _ := errResp.body["detail"].(string)
	if utf8.RuneCountInString(detail) > 2000 {
		t.Fatalf("addCatalogMember detail exceeded 2000 runes: got %d", utf8.RuneCountInString(detail))
	}
}
