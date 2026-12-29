package api

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// addTSIGKey writes a TSIG key directly into the store and returns its ID and version.
func (x *tester) addTSIGKey(zone, owner, name string) (id, version string) {
	x.t.Helper()
	id = newTSIGKeyID()
	data := must[[]byte](x.t)(json.Marshal(TSIGKeyData{
		Name:      name,
		Algorithm: tsigAlgoSHA256,
		CreatedAt: x.now().UTC().Truncate(time.Millisecond),
	}))
	key := store.Key{Kind: store.KindTSIGKey, Zone: mustName(zone).Lower(), Account: owner, ID: id}
	res := must[store.Result](x.t)(x.store.Store.Commit(x.t.Context(), x.Auth.Operator().Edit(store.EditItem{
		Key:     key,
		Value:   store.Value{Data: data},
		Private: store.Private(newTSIGSecret(tsigAlgoSHA256)),
	})))
	return id, res.Version.String()
}

func TestTSIGKeysLifecycleAndSecrets(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com", "other.example")
	admin := x.signedIn("admin", true, false)
	editor := x.signedIn("ed", false, false)
	x.permit("ed", "example.com", auth.Editor)
	viewer := x.signedIn("view", false, false)
	x.permit("view", "example.com", auth.Viewer)
	outsider := x.signedIn("out", false, false)
	x.permit("out", "other.example", auth.Editor)

	_, adminTok := x.addToken(admin, auth.NewToken{Name: "adm", Scope: auth.Scope{Role: auth.Administrator, AllZones: true}})
	_, editorTok := x.addToken(editor, auth.NewToken{Name: "edt", Scope: auth.Scope{Role: auth.Editor, Zones: []dns.Name{mustName("example.com")}}})
	_, acmeTok := x.addToken(editor, auth.NewToken{Name: "acme", Scope: auth.Scope{Role: auth.Editor, Zones: []dns.Name{mustName("example.com")}, ACMEOnly: true}})

	future := x.now().Add(48 * time.Hour).UTC().Truncate(time.Second).Format(time.RFC3339)

	// Create an HMAC-SHA-256 key (32-byte secret) as editor.
	created256 := x.do(call{
		method:  post,
		path:    "/zones/example.com/tsig-keys",
		session: editor,
		body: object{
			"name":       "certbot",
			"algorithm":  "hmac-sha256",
			"acme_only":  true,
			"acme_name":  "APP.EXAMPLE.COM.",
			"expires_at": future,
		},
	}).want(201, "")
	k256 := objectOf(created256.body["tsig_key"])
	sec256 := created256.text("secret")
	raw256, err := base64.StdEncoding.DecodeString(sec256)
	if err != nil || len(raw256) != 32 {
		t.Fatalf("sha256 secret: len=%d err=%v", len(raw256), err)
	}
	if k256["name"] != "certbot" || k256["key_name"] != "certbot.example.com" || k256["algorithm"] != "hmac-sha256" ||
		k256["owner"] != "ed" || k256["acme_only"] != true || k256["acme_name"] != "app.example.com" ||
		k256["expires_at"] != future {
		t.Fatalf("unexpected sha256 key: %s", created256.raw)
	}
	// Verify raw secret bytes are encrypted and retrievable via store.Private.
	storedPriv := must[store.Private](t)(x.store.Private(t.Context(), store.Key{
		Kind: store.KindTSIGKey, Zone: mustName("example.com"), Account: "ed", ID: fmt.Sprint(k256["id"]),
	}))
	if string(storedPriv.Reveal()) != string(raw256) {
		t.Fatalf("stored private bytes do not match returned base64 secret")
	}

	// Create an HMAC-SHA-512 key (64-byte secret) as admin, with acme_only=false.
	created512 := x.do(call{
		method:  post,
		path:    "/zones/example.com/tsig-keys",
		session: admin,
		body: object{
			"name":       "alpha-512",
			"algorithm":  "hmac-sha512",
			"acme_only":  false,
			"acme_name":  nil,
			"expires_at": nil,
		},
	}).want(201, "")
	k512 := objectOf(created512.body["tsig_key"])
	sec512 := created512.text("secret")
	raw512, err := base64.StdEncoding.DecodeString(sec512)
	if err != nil || len(raw512) != 64 {
		t.Fatalf("sha512 secret: len=%d err=%v", len(raw512), err)
	}
	if k512["name"] != "alpha-512" || k512["key_name"] != "alpha-512.example.com" || k512["owner"] != "admin" ||
		k512["acme_name"] != nil || k512["expires_at"] != nil {
		t.Fatalf("unexpected sha512 key: %s", created512.raw)
	}

	// Create a third key with acme_name equal to the zone apex.
	createdApex := x.do(call{
		method:  post,
		path:    "/zones/example.com/tsig-keys",
		session: editor,
		body: object{
			"name":       "zeta",
			"algorithm":  "hmac-sha256",
			"acme_only":  true,
			"acme_name":  "example.com",
			"expires_at": nil,
		},
	}).want(201, "")
	if objectOf(createdApex.body["tsig_key"])["acme_name"] != "example.com" {
		t.Fatalf("apex acme_name: %s", createdApex.raw)
	}

	// Duplicate name in the same zone (even by a different owner) returns 409 name_in_use.
	dup := x.do(call{
		method:  post,
		path:    "/zones/example.com/tsig-keys",
		session: admin,
		body: object{
			"name":       "certbot",
			"algorithm":  "hmac-sha512",
			"acme_only":  false,
			"acme_name":  nil,
			"expires_at": nil,
		},
	}).want(409, "name_in_use")
	if dup.field() != "name: This name is already in use." {
		t.Errorf("dup field: %q", dup.field())
	}

	// Same name in another zone is allowed.
	x.do(call{
		method:  post,
		path:    "/zones/other.example/tsig-keys",
		session: admin,
		body: object{
			"name":       "certbot",
			"algorithm":  "hmac-sha256",
			"acme_only":  false,
			"acme_name":  nil,
			"expires_at": nil,
		},
	}).want(201, "")

	// List is sorted by name, paginated by cursor, works with editor/admin session or token, never exposes secret.
	x.do(call{method: get, path: "/zones/example.com/tsig-keys", token: editorTok}).want(200, "")
	x.do(call{method: get, path: "/zones/example.com/tsig-keys", token: adminTok}).want(200, "")

	p1 := x.do(call{method: get, path: "/zones/example.com/tsig-keys?limit=2", session: editor}).want(200, "")
	if len(p1.items()) != 2 || p1.items()[0]["name"] != "alpha-512" || p1.items()[1]["name"] != "certbot" || p1.text("next_cursor") == "" {
		t.Fatalf("page 1: %s", p1.raw)
	}
	p2 := x.do(call{method: get, path: "/zones/example.com/tsig-keys?limit=2" + p1.after(""), session: editor}).want(200, "")
	if len(p2.items()) != 1 || p2.items()[0]["name"] != "zeta" || p2.body["next_cursor"] != nil {
		t.Fatalf("page 2: %s", p2.raw)
	}

	// Regular tokens without manage_keys:true get 403 forbidden on POST/DELETE; ACME token gets 403 credential_not_accepted on all; viewer forbidden; outsider not_found.
	for _, tok := range []string{adminTok, editorTok} {
		x.do(call{method: post, path: "/zones/example.com/tsig-keys", token: tok, body: object{
			"name": "tok-key", "algorithm": "hmac-sha256", "acme_only": false, "acme_name": nil, "expires_at": nil,
		}}).want(403, "forbidden")
		x.do(call{method: del, path: "/zones/example.com/tsig-keys/" + fmt.Sprint(k256["id"]), token: tok, ifMatch: fmt.Sprint(k256["version"])}).want(403, "forbidden")
	}
	x.do(call{method: post, path: "/zones/example.com/tsig-keys", token: acmeTok, body: object{
		"name": "tok-key", "algorithm": "hmac-sha256", "acme_only": false, "acme_name": nil, "expires_at": nil,
	}}).want(403, "credential_not_accepted")
	x.do(call{method: del, path: "/zones/example.com/tsig-keys/" + fmt.Sprint(k256["id"]), token: acmeTok, ifMatch: fmt.Sprint(k256["version"])}).want(403, "credential_not_accepted")
	x.do(call{method: get, path: "/zones/example.com/tsig-keys", token: acmeTok}).want(403, "credential_not_accepted")
	x.do(call{method: get, path: "/zones/example.com/tsig-keys", session: viewer}).want(403, "forbidden")
	x.do(call{method: get, path: "/zones/example.com/tsig-keys", session: outsider}).want(404, "not_found")

	// DELETE: wrong If-Match returns 412 with current TsigKey (without secret).
	conflictAns := x.do(call{
		method:  del,
		path:    "/zones/example.com/tsig-keys/" + fmt.Sprint(k256["id"]),
		session: editor,
		ifMatch: "another",
	}).want(412, "version_conflict")
	cur := objectOf(conflictAns.body["current"])
	if cur["id"] != k256["id"] || cur["version"] != k256["version"] || cur["name"] != "certbot" {
		t.Fatalf("conflict current: %s", conflictAns.raw)
	}
	if _, hasSecret := cur["secret"]; hasSecret {
		t.Fatalf("conflict leaked secret key")
	}

	// Invalid/unknown IDs return 404.
	for _, badID := range []string{"unknown", "bad%20id", strings.Repeat("a", 65)} {
		x.do(call{method: del, path: "/zones/example.com/tsig-keys/" + badID, session: editor, ifMatch: fmt.Sprint(k256["version"])}).want(404, "not_found")
	}

	// Editor can delete a key created by admin in the same zone.
	x.do(call{method: del, path: "/zones/example.com/tsig-keys/" + fmt.Sprint(k512["id"]), session: editor, ifMatch: fmt.Sprint(k512["version"])}).want(204, "")
	x.do(call{method: del, path: "/zones/example.com/tsig-keys/" + fmt.Sprint(k512["id"]), session: editor, ifMatch: fmt.Sprint(k512["version"])}).want(404, "not_found")

	// Concurrent deletion before Commit returns 404 (not 412 with null current).
	x.store.onCommit = func() {
		key := store.Key{Kind: store.KindTSIGKey, Zone: mustName("example.com"), Account: "ed", ID: fmt.Sprint(k256["id"])}
		ver := must[store.Version](t)(store.ParseVersion(fmt.Sprint(k256["version"])))
		must[store.Result](t)(x.store.Store.Commit(t.Context(), x.Auth.Operator().Edit(store.EditItem{Key: key, Base: ver})))
	}
	x.do(call{method: del, path: "/zones/example.com/tsig-keys/" + fmt.Sprint(k256["id"]), session: editor, ifMatch: fmt.Sprint(k256["version"])}).want(404, "not_found")

	// Secrets never appear in list responses, conflict responses, or service logs.
	log := x.logged()
	wantParts(t, log, `"TSIG key created"`, `"TSIG key deleted"`, `"zone":"example.com"`)
	combined := string(p1.raw) + string(p2.raw) + string(conflictAns.raw) + log
	for _, secret := range []string{sec256, sec512} {
		if strings.Contains(combined, secret) {
			t.Errorf("base64 secret leaked in responses or logs")
		}
	}
	for _, raw := range [][]byte{raw256, raw512} {
		for _, form := range formsOf(raw) {
			if strings.Contains(log, form) || strings.Contains(string(p1.raw), form) || strings.Contains(string(conflictAns.raw), form) {
				t.Errorf("raw secret form leaked in responses or logs")
			}
		}
	}
}

func TestTSIGKeyValidationAndLimit(t *testing.T) {
	x := newTester(t)
	longZone := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + "." + strings.Repeat("d", 30) + ".example"
	x.addZone("example.com", longZone)
	admin := x.signedIn("admin", true, false)

	base := func(changes object) object {
		o := object{
			"name":       "valid-key",
			"algorithm":  "hmac-sha256",
			"acme_only":  false,
			"acme_name":  nil,
			"expires_at": nil,
		}
		for k, v := range changes {
			if v == nil && k == "__delete__" {
				continue
			}
			o[k] = v
		}
		return o
	}

	for _, tc := range []struct {
		zone   string
		body   object
		delete string
		want   string
	}{
		{"example.com", base(object{"name": ""}), "", "name: Must be a DNS label of lowercase letters, digits and hyphens, without leading or trailing hyphen."},
		{"example.com", base(object{"name": "Upper"}), "", "name: Must be a DNS label of lowercase letters, digits and hyphens, without leading or trailing hyphen."},
		{"example.com", base(object{"name": "-bad"}), "", "name: Must be a DNS label of lowercase letters, digits and hyphens, without leading or trailing hyphen."},
		{"example.com", base(object{"name": "bad-"}), "", "name: Must be a DNS label of lowercase letters, digits and hyphens, without leading or trailing hyphen."},
		{"example.com", base(object{"name": "a.b"}), "", "name: Must be a DNS label of lowercase letters, digits and hyphens, without leading or trailing hyphen."},
		{"example.com", base(object{"name": "a b"}), "", "name: Must be a DNS label of lowercase letters, digits and hyphens, without leading or trailing hyphen."},
		{"example.com", base(object{"name": strings.Repeat("a", 64)}), "", "name: Has more than 63 characters."},
		{longZone, base(object{"name": strings.Repeat("z", 50)}), "", "name: The full key name is too long for DNS."},
		{"example.com", base(object{"name": 123}), "", "name: Must be a text."},
		{"example.com", base(nil), "name", "name: Is missing."},
		{"example.com", base(object{"algorithm": "hmac-sha1"}), "", "algorithm: Must be one of: hmac-sha256, hmac-sha512."},
		{"example.com", base(object{"algorithm": nil}), "", "algorithm: Must be one of: hmac-sha256, hmac-sha512."},
		{"example.com", base(nil), "algorithm", "algorithm: Is missing."},
		{"example.com", base(object{"acme_only": "true"}), "", "acme_only: Must be true or false."},
		{"example.com", base(nil), "acme_only", "acme_only: Is missing."},
		{"example.com", base(object{"acme_name": "app.example.com"}), "", "acme_name: Only goes with acme_only."},
		{"example.com", base(object{"acme_only": true, "acme_name": "."}), "", "acme_name: Must be a complete name, or null."},
		{"example.com", base(object{"acme_only": true, "acme_name": "a..b"}), "", "acme_name: Must be a complete name, or null."},
		{"example.com", base(object{"acme_only": true, "acme_name": "other.example"}), "", "acme_name: The name is not in this zone."},
		{"example.com", base(object{"acme_only": true, "acme_name": 42}), "", "acme_name: Must be a text."},
		{"example.com", base(object{"expires_at": ""}), "", "expires_at: Must be an instant in UTC, such as 2026-01-31T12:00:00Z."},
		{"example.com", base(object{"expires_at": "2099-01-01T00:00:00+01:00"}), "", "expires_at: Must be an instant in UTC, such as 2026-01-31T12:00:00Z."},
		{"example.com", base(object{"expires_at": "tomorrow"}), "", "expires_at: Must be an instant in UTC, such as 2026-01-31T12:00:00Z."},
		{"example.com", base(object{"expires_at": "2020-01-01T00:00:00Z"}), "", "expires_at: The expiration is in the past."},
		{"example.com", base(object{"expires_at": "0001-01-01T00:00:00Z"}), "", "expires_at: The expiration is in the past."},
		{"example.com", base(object{"expires_at": "0001-01-01T00:00:00.000Z"}), "", "expires_at: The expiration is in the past."},
		{"example.com", base(object{"expires_at": 123}), "", "expires_at: Must be a text."},
		{"example.com", base(nil), "expires_at", "expires_at: Is missing."},
		{"example.com", base(object{"expires_at": x.now().UTC().Truncate(time.Millisecond).Format(time.RFC3339Nano)}), "", "expires_at: The expiration is in the past."},
		{"example.com", base(object{"extra": 1}), "", "<nil>: There is a field that does not exist. This request has: acme_name, acme_only, algorithm, bind_conf, expires_at, name, rules, secret."},
	} {
		if tc.delete != "" {
			delete(tc.body, tc.delete)
		}
		got := x.do(call{method: post, path: "/zones/" + tc.zone + "/tsig-keys", session: admin, body: tc.body}).want(422, "invalid_request")
		if got.field() != tc.want {
			t.Errorf("zone=%s body=%v: got %q, want %q", tc.zone, tc.body, got.field(), tc.want)
		}
	}
	if stored, err := x.store.Items(t.Context(), store.Query{Kind: store.KindTSIGKey}); err != nil {
		t.Fatal(err)
	} else if len(stored) != 0 {
		t.Fatalf("expected 0 TSIG keys stored after validation failures, got %d", len(stored))
	}

	// Single-character labels (a, 0) are valid per KeyLabel pattern.
	x.do(call{method: post, path: "/zones/example.com/tsig-keys", session: admin, body: base(object{"name": "a"})}).want(201, "")
	x.do(call{method: post, path: "/zones/example.com/tsig-keys", session: admin, body: base(object{"name": "0"})}).want(201, "")

	// Fill up to 100 TSIG keys and verify the 101st fails with 409 limit_reached.
	for i := range 98 {
		x.addTSIGKey("example.com", "admin", fmt.Sprintf("fill-%d", i))
	}
	x.do(call{method: post, path: "/zones/example.com/tsig-keys", session: admin, body: base(object{"name": "overflow"})}).want(409, "limit_reached")
}

func TestTSIGKeyConcurrencyAndErrors(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com", "vanishing.example")
	admin := x.signedIn("admin", true, false)

	// Two concurrent creations with the same name: exactly one 201 and one 409 name_in_use.
	var wg sync.WaitGroup
	statuses := make([]int, 2)
	codes := make([]string, 2)
	for i := range 2 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c := call{
				method:  post,
				path:    "/zones/example.com/tsig-keys",
				session: admin,
				body: object{
					"name":       "race-key",
					"algorithm":  "hmac-sha256",
					"acme_only":  false,
					"acme_name":  nil,
					"expires_at": nil,
				},
			}
			st, body := x.serveRaw(c.request(t))
			statuses[idx] = st
			codes[idx], _ = body["code"].(string)
		}(i)
	}
	wg.Wait()
	ok0 := statuses[0] == 201 && statuses[1] == 409 && codes[1] == "name_in_use"
	ok1 := statuses[1] == 201 && statuses[0] == 409 && codes[0] == "name_in_use"
	if !ok0 && !ok1 {
		t.Fatalf("concurrent create: statuses=%v codes=%v", statuses, codes)
	}

	// Zone deleted while createTSIGKey waits for its turn -> 404 not_found (store.ErrNoOwner).
	z := x.zone("vanishing.example")
	x.store.onCommit = func() {
		must[store.Result](t)(x.store.Store.Commit(t.Context(), x.Auth.Operator().Edit(store.EditItem{
			Key: store.ZoneKey(z.Zone), Base: z.Version,
		})))
	}
	x.do(call{
		method:  post,
		path:    "/zones/vanishing.example/tsig-keys",
		session: admin,
		body: object{
			"name":       "late-key",
			"algorithm":  "hmac-sha256",
			"acme_only":  false,
			"acme_name":  nil,
			"expires_at": nil,
		},
	}).want(404, "not_found")

	// Store read failure on list returns 503 storage_unavailable.
	x.store.set(store.ErrIO, nil)
	x.do(call{method: get, path: "/zones/example.com/tsig-keys", session: admin}).want(503, "storage_unavailable")
	x.store.set(nil, nil)
}
