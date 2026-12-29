package api

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/api/contract"
	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	get, post, put, patch, del = http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete
)

type object = map[string]any

func TestSession(t *testing.T) {
	x := newTester(t)
	x.addAccount("ana", true)
	in := x.do(call{method: post, path: "/session", body: object{"username": " ANA ", "password": testPassword}}).want(200, "")
	if in.text("username") != "ana" || in.body["must_change_password"] != true || in.body["email"] != nil {
		t.Errorf("account: %s", in.raw)
	}
	set := in.header.Get("Set-Cookie")
	value, rest, _ := strings.Cut(strings.TrimPrefix(set, sessionCookie+"="), ";")
	if rest != " Path=/; Max-Age=86400; HttpOnly; Secure; SameSite=Strict" || len(value) != 64 {
		t.Errorf("Set-Cookie: %s", set)
	}

	// Until the password is changed, only these.
	x.do(call{method: get, path: "/me", session: value}).want(200, "")
	x.do(call{method: get, path: "/users", session: value}).want(403, "password_change_required")
	change := func(current, password string) *answer {
		return x.do(call{method: put, path: "/me/password", session: value, body: object{"current_password": current, "new_password": password}})
	}
	for _, c := range [][3]string{
		{testPassword, "short", "new_password: A password has from 12 to 128 characters."},
		{testPassword, strings.Repeat("a", 129), "new_password: A password has from 12 to 128 characters."},
		{testPassword, "my name is ana", "new_password: The password must not contain the user name."},
		{testPassword, "passwordpassword", "new_password: This password is too common."},
		{testPassword, testPassword, "new_password: Choose a password different from the current one."},
		{"not the current one", newPassword, "current_password: The current password is wrong."},
	} {
		if got := change(c[0], c[1]).want(422, "invalid_request").field(); got != c[2] {
			t.Errorf("got %q, want %q", got, c[2])
		}
	}
	if got := change(testPassword, newPassword).want(200, ""); got.body["must_change_password"] != false {
		t.Errorf("after the change: %s", got.raw)
	}
	x.do(call{method: get, path: "/users", session: value}).want(200, "")

	// Another login in the same browser ends the session before it.
	again := x.do(call{method: post, path: "/session", session: value, body: object{"username": "ana", "password": newPassword}}).want(200, "")
	x.do(call{method: get, path: "/me", session: value}).want(401, "authentication_required")
	value, _, _ = strings.Cut(strings.TrimPrefix(again.header.Get("Set-Cookie"), sessionCookie+"="), ";")
	out := x.do(call{method: del, path: "/session", session: value, plain: true}).want(204, "")
	if got := out.header.Get("Set-Cookie"); got != sessionCookie+"=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict" {
		t.Errorf("Set-Cookie: %s", got)
	}
	x.do(call{method: get, path: "/me", session: value}).want(401, "authentication_required")
	x.do(call{method: del, path: "/session"}).want(204, "")
}

// Nothing in the answer, nor in the log, tells whether the account exists, or what was typed.
func TestSignInRefused(t *testing.T) {
	x := newTester(t)
	x.addAccount("ana", true)
	x.addAccount("bia", false)
	off := false
	must[auth.Account](t)(x.Auth.UpdateAccount(t.Context(), x.Auth.Operator(), "bia", must[store.Version](t)(store.ParseVersion(x.version("bia"))),
		auth.AccountChange{Active: &off}))
	try := func(name, password string) *answer {
		return x.do(call{method: post, path: "/session", body: object{"username": name, "password": password}})
	}
	first := try("ana", "a wrong password")
	for _, name := range []string{"bia", "nobody", "typed-in-the-wrong-field", "a/b", ""} {
		if got := try(name, testPassword).want(401, "invalid_credentials"); string(got.raw) != string(first.raw) {
			t.Errorf("%q: %s, and not %s", name, got.raw, first.raw)
		}
	}
	for range 4 {
		try("ana", "a wrong password").want(401, "invalid_credentials")
	}
	if got := try("ana", testPassword).want(429, "too_many_attempts"); got.header.Get("Retry-After") != "900" {
		t.Errorf("Retry-After: %s", got.header.Get("Retry-After"))
	}
	x.do(call{method: post, path: "/session", remote: "192.0.2.9:1", body: object{"username": "ana", "password": testPassword}}).want(200, "")
	log := x.logged()
	wantParts(t, log, `"sign in refused"`, `"user":"ana"`, `"user":"bia"`, `"unknown_user":true`, `"reason":"too many failed attempts"`, `"signed in"`)
	for _, typed := range []string{"nobody", "typed-in", testPassword, "a wrong"} {
		if strings.Contains(log, typed) {
			t.Errorf("the log has %q", typed)
		}
	}
}

func TestUsers(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	do := func(c call) *answer { c.session = admin; return x.do(c) }
	user := func(name string, email any) object {
		return object{"username": name, "email": email, "administrator": false, "password": testPassword}
	}
	made := do(call{method: post, path: "/users", body: user("Bob", "bob@example.com")}).want(201, "")
	if made.text("username") != "bob" || made.text("email") != "bob@example.com" || made.body["active"] != true ||
		made.body["must_change_password"] != true || made.body["last_sign_in_at"] != nil {
		t.Errorf("created: %s", made.raw)
	}
	do(call{method: post, path: "/users", body: user("bob", nil)}).want(409, "user_exists")
	for _, c := range []struct {
		change func(object)
		want   string
	}{
		{func(o object) { o["username"] = " bob2 " }, "username: A user name has up to 64 letters, digits and the characters . _ - @ +, and begins with a letter or a digit."},
		{func(o object) { delete(o, "username") }, "username: Is missing."},
		{func(o object) { o["username"] = 5 }, "username: Must be a text."},
		{func(o object) { o["username"] = strings.Repeat("a", 1001) }, "username: Has more than 1000 characters."},
		{func(o object) { o["email"] = "" }, "email: This is not an e-mail address."},
		{func(o object) { o["email"] = "bob" }, "email: This is not an e-mail address."},
		{func(o object) { delete(o, "email") }, "email: Is missing."},
		{func(o object) { o["administrator"] = nil }, "administrator: Must be true or false."},
		{func(o object) { delete(o, "administrator") }, "administrator: Is missing."},
		{func(o object) { o["password"] = "bob4 has a long one" }, "password: The password must not contain the user name."},
		{func(o object) { o["Email"] = "x" }, "<nil>: There is a field that does not exist. This request has: administrator, email, password, username."},
	} {
		body := user("bob4", nil)
		c.change(body)
		if got := do(call{method: post, path: "/users", body: body}).want(422, "invalid_request").field(); got != c.want {
			t.Errorf("got %q, want %q", got, c.want)
		}
	}

	version := made.text("version")
	if got := do(call{method: get, path: "/users/BOB"}).want(200, ""); got.text("version") != version {
		t.Errorf("read: %s", got.raw)
	}
	for _, name := range []string{"nobody", "%20bob", "a%2Fb", "%00"} {
		do(call{method: get, path: "/users/" + name}).want(404, "not_found")
		do(call{method: patch, path: "/users/" + name, ifMatch: version, body: object{"active": false}}).want(404, "not_found")
		do(call{method: del, path: "/users/" + name, ifMatch: version}).want(404, "not_found")
		do(call{method: get, path: "/users/" + name + "/permissions"}).want(404, "not_found")
		do(call{method: del, path: "/users/" + name + "/permissions/example.com", ifMatch: version}).want(404, "not_found")
		do(call{method: put, path: "/users/" + name + "/permissions/example.com", ifMatch: version, body: object{"role": "editor"}}).want(404, "not_found")
	}

	changed := do(call{method: patch, path: "/users/bob", ifMatch: version, body: object{"email": nil, "administrator": true, "active": false, "password": newPassword}}).want(200, "")
	if changed.body["email"] != nil || changed.body["administrator"] != true || changed.body["active"] != false {
		t.Errorf("changed: %s", changed.raw)
	}
	for _, c := range []call{
		{method: patch, ifMatch: version, body: object{"active": true}},
		{method: patch, ifMatch: "another", body: object{"active": true}},
		{method: patch, ifMatch: strings.Repeat("0", 32), body: object{"active": true}},
		{method: del, ifMatch: version},
	} {
		c.path = "/users/bob"
		current, _ := do(c).want(412, "version_conflict").body["current"].(object)
		if current["version"] != changed.text("version") || current["administrator"] != true {
			t.Errorf("current: %v", current)
		}
	}
	if got := do(call{method: patch, path: "/users/bob", ifMatch: changed.text("version"), body: object{"email": "x"}}).want(422, "invalid_request"); got.field() != "email: This is not an e-mail address." {
		t.Errorf("got %s", got.field())
	}
	do(call{method: patch, path: "/users/admin", ifMatch: x.version("admin"), body: object{"active": false}}).want(409, "last_administrator")
	do(call{method: del, path: "/users/admin", ifMatch: x.version("admin")}).want(409, "last_administrator")
	do(call{method: del, path: "/users/bob", ifMatch: changed.text("version")}).want(204, "")
	do(call{method: del, path: "/users/bob", ifMatch: changed.text("version")}).want(404, "not_found")
	log := x.logged()
	wantParts(t, log, `"account created"`, `"account changed"`, `"account deleted"`, `"by":"admin"`)
	for _, secret := range []string{testPassword, newPassword, "bob@example.com", admin} {
		if strings.Contains(log, secret) {
			t.Errorf("the log has %q", secret)
		}
	}
}

func TestPages(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	for i := range 5 {
		x.addAccount(fmt.Sprint("u", i), false)
	}
	list := func(path string) *answer { return x.do(call{method: get, path: path, session: admin}) }
	names := func(a *answer) (out []string) {
		for _, item := range a.want(200, "").items() {
			out = append(out, fmt.Sprint(item["username"]))
		}
		return out
	}
	first := list("/users?limit=3")
	if got := names(first); !slices.Equal(got, []string{"admin", "u0", "u1"}) {
		t.Errorf("first page: %v", got)
	}
	// The item where the page ended is gone: the next one begins after its place.
	if err := x.Auth.DeleteAccount(t.Context(), x.Auth.Operator(), "u1", must[store.Version](t)(store.ParseVersion(x.version("u1")))); err != nil {
		t.Fatal(err)
	}
	second := list("/users?limit=3&cursor=" + first.text("next_cursor"))
	if got := names(second); len(got) != 3 || got[0] != "u2" || second.body["next_cursor"] != nil {
		t.Errorf("second page: %s", second.raw)
	}
	list("/tokens?cursor="+first.text("next_cursor")).want(400, "invalid_cursor")
	list("/users/u0/permissions?cursor="+first.text("next_cursor")).want(400, "invalid_cursor")

	// The permissions are in the order of DNS, and the cursor of one account is not of another.
	zones := []string{"example", "a.example", "z.a.example", `*.z.example`, `\000.z.example`, "Z.example", strings.Repeat(strings.Repeat(`\001`, 62)+".", 3) + "example"}
	x.addZone(zones...)
	for _, zone := range zones {
		x.permit("u0", zone, auth.Viewer)
	}
	var got []string
	path := "/users/u0/permissions?limit=1"
	for path != "" {
		page := list(path).want(200, "")
		for _, item := range page.items() {
			got = append(got, fmt.Sprint(item["zone"]))
		}
		next := page.text("next_cursor")
		if path = ""; next != "" {
			list("/users/u2/permissions?limit=1&cursor="+next).want(400, "invalid_cursor")
			path = "/users/u0/permissions?limit=1&cursor=" + next
		}
	}
	want := slices.Clone(zones)
	slices.SortFunc(want, func(a, b string) int { return mustName(a).Compare(mustName(b)) })
	for i := range want {
		want[i] = strings.ToLower(want[i])
	}
	if !slices.Equal(got, want) {
		t.Errorf("permissions:\n%q\nwant\n%q", got, want)
	}
}

// A page ends before its limit when it is large.
func TestPageSize(t *testing.T) {
	items := make([]string, 30)
	for i := range items {
		items[i] = fmt.Sprintf("%02d", i) + strings.Repeat("x", 100<<10)
	}
	r := &request{query: map[string][]string{"limit": {"1000"}}, route: &route{path: "/x"}}
	answer := must[reply](t)(listPage(r, items, func(s string) string { return s[:2] }, func(s string) any { return s }))
	if p, _ := answer.body.(page); len(p.Items) != 11 || p.NextCursor == nil {
		t.Errorf("%d items", len(p.Items))
	}
}

func TestPermissions(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	x.addAccount("bob", false)
	x.addZone("example.com", "0/25.2.0.192.in-addr.arpa")
	path := "/users/bob/permissions/"
	do := func(method, zone, version string, role any) *answer {
		c := call{method: method, path: path + zone, session: admin, ifMatch: version}
		if version == "" {
			c.header = http.Header{"If-None-Match": {"*"}}
		}
		if method == put {
			c.body = object{"role": role}
		}
		return x.do(c)
	}
	made := do(put, "Example.COM.", "", "viewer").want(200, "")
	if made.text("zone") != "example.com" || made.text("role") != "viewer" {
		t.Errorf("given: %s", made.raw)
	}
	for _, zone := range []string{"0%2F25.2.0.192.in-addr.arpa", "0%5C04725.2.0.192.in-addr.arpa"} {
		given := do(put, zone, "", "editor").want(200, "")
		do(del, zone, given.text("version"), nil).want(204, "")
	}
	if current := do(put, "example.com", "", "editor").want(412, "version_conflict").body["current"]; current == nil {
		t.Error("the conflict has no current value")
	}
	changed := do(put, "example.com", made.text("version"), "editor").want(200, "")
	current, _ := do(del, "example.com", made.text("version"), nil).want(412, "version_conflict").body["current"].(object)
	if current["version"] != changed.text("version") {
		t.Errorf("current: %v", current)
	}
	for _, role := range []any{"administrator", "", nil, 1} {
		if got := do(put, "example.com", changed.text("version"), role).want(422, "invalid_request").field(); got != "role: Must be one of: none, viewer, editor, zone_admin." {
			t.Errorf("role %v: %s", role, got)
		}
	}
	do(put, "nowhere.example", "", "viewer").want(404, "not_found")
	do(put, "a..b", "", "viewer").want(404, "not_found")
	do(del, "example.com", changed.text("version"), nil).want(204, "")
	do(del, "example.com", changed.text("version"), nil).want(404, "not_found")
	gone := do(put, "example.com", changed.text("version"), "viewer").want(412, "version_conflict")
	if current, ok := gone.body["current"]; !ok || current != nil {
		t.Errorf("a permission that is gone: %s", gone.raw)
	}
}

func TestTokens(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com", "example.net", "example.org")
	session := x.signedIn("bob", false, false)
	x.permit("bob", "example.com", auth.Editor)
	x.permit("bob", "example.net", auth.Viewer)
	scope := func(name string, change object) object {
		out := object{"name": name, "role": "editor", "zones": []string{"example.com"}, "acme_only": false, "acme_name": nil, "expires_at": nil}
		maps.Copy(out, change)
		return out
	}
	create := func(body object) *answer {
		return x.do(call{method: post, path: "/tokens", session: session, body: body})
	}
	expires := time.Now().Add(time.Hour).UTC().Truncate(time.Second).Format(time.RFC3339)
	made := create(scope("certificates", object{"zones": []string{"Example.com."}, "acme_only": true, "acme_name": "App.example.com.", "expires_at": expires})).want(201, "")
	view, _ := made.body["token"].(object)
	if view["acme_name"] != "app.example.com" || view["expires_at"] != expires || fmt.Sprint(view["zones"]) != "[example.com]" || view["last_used_at"] != nil {
		t.Errorf("created: %v", view)
	}
	x.do(call{method: get, path: "/tokens", token: made.text("secret")}).want(403, "credential_not_accepted")
	all := create(scope("all", object{"zones": nil})).want(201, "")
	if view, _ := all.body["token"].(object); view["zones"] != nil || view["expires_at"] != nil {
		t.Errorf("created: %v", view)
	}
	x.do(call{method: get, path: "/me", token: all.text("secret")}).want(200, "")
	create(scope("all", nil)).want(409, "name_in_use")
	for _, c := range []struct {
		change object
		want   string
	}{
		{object{"name": ""}, "name: A name has from 1 to 64 visible characters."},
		{object{"role": "owner"}, "role: Must be one of: administrator, zone_admin, editor, viewer."},
		{object{"role": "administrator"}, "role: A token cannot do more than its account in these zones."},
		{object{"zones": []string{}}, "zones: Choose at least one zone, or all of them."},
		{object{"zones": "example.com"}, "zones: Must be a list of at most 1000 items."},
		{object{"zones": []any{"example.com", 1}}, "zones[1]: Must be a text."},
		{object{"zones": []string{"example.com", "example.org"}}, "zones[1]: There is no such zone, or it is not visible to this account."},
		{object{"zones": []string{"example.com", "nowhere.example"}}, "zones[1]: There is no such zone, or it is not visible to this account."},
		{object{"zones": []string{"."}}, "zones[0]: There is no such zone, or it is not visible to this account."},
		{object{"zones": []string{"a..b"}}, "zones[0]: There is no such zone, or it is not visible to this account."},
		{object{"acme_only": true, "role": "viewer"}, "role: A token restricted to ACME challenges has the role editor."},
		{object{"acme_name": "example.com"}, "acme_name: Only goes with acme_only."},
		{object{"acme_only": true, "acme_name": "."}, "acme_name: Must be a complete name, or null."},
		{object{"acme_only": true, "acme_name": "example.net"}, "acme_name: The name is in none of the zones of the token."},
		{object{"expires_at": "2020-01-01T00:00:00Z"}, "expires_at: The expiration is in the past."},
		{object{"expires_at": "0001-01-01T00:00:00Z"}, "expires_at: The expiration is in the past."},
		{object{"expires_at": "0001-01-01T00:00:00.000Z"}, "expires_at: The expiration is in the past."},
		{object{"expires_at": ""}, "expires_at: Must be an instant in UTC, such as 2026-01-31T12:00:00Z."},
		{object{"expires_at": "2099-01-01T00:00:00+01:00"}, "expires_at: Must be an instant in UTC, such as 2026-01-31T12:00:00Z."},
		{object{"expires_at": "tomorrow"}, "expires_at: Must be an instant in UTC, such as 2026-01-31T12:00:00Z."},
		{object{"expires_at": 123}, "expires_at: Must be a text."},
		{object{"expires_at": strings.Repeat("a", 41)}, "expires_at: Has more than 40 characters."},
	} {
		if got := create(scope("x", c.change)).want(422, "invalid_request").field(); got != c.want {
			t.Errorf("%v: got %q, want %q", c.change, got, c.want)
		}
	}

	listed := x.do(call{method: get, path: "/tokens", session: session}).want(200, "").items()
	if len(listed) != 2 || listed[0]["name"] != "all" || listed[0]["last_used_at"] == nil || listed[1]["name"] != "certificates" {
		t.Errorf("list: %v", listed)
	}
	id := fmt.Sprint(listed[0]["id"])
	remove := func(session, version string) *answer {
		return x.do(call{method: del, path: "/tokens/" + id, session: session, ifMatch: version})
	}
	current, _ := remove(session, "another").want(412, "version_conflict").body["current"].(object)
	if current["id"] != id {
		t.Errorf("current: %v", current)
	}
	remove(x.signedIn("eve", true, false), fmt.Sprint(listed[0]["version"])).want(404, "not_found")
	remove(session, fmt.Sprint(listed[0]["version"])).want(204, "")
	remove(session, fmt.Sprint(listed[0]["version"])).want(404, "not_found")
	x.do(call{method: get, path: "/me", token: all.text("secret")}).want(401, "invalid_token")

	for i := range 99 {
		x.addToken(session, auth.NewToken{Name: fmt.Sprint(i), Scope: auth.Scope{Role: auth.Viewer, AllZones: true}})
	}
	create(scope("one more", nil)).want(409, "limit_reached")
	log := x.logged()
	wantParts(t, log, `"token created"`, `"token deleted"`, `"id":"`+id+`"`)
	if strings.Contains(log, made.text("secret")) {
		t.Error("the log has the value of a token")
	}
}

func TestCreateTokenExpiresAt(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	session := x.signedIn("bob", false, false)
	x.permit("bob", "example.com", auth.Editor)

	base := func() object {
		return object{
			"name":       "tok",
			"role":       "editor",
			"zones":      []string{"example.com"},
			"acme_only":  false,
			"acme_name":  nil,
			"expires_at": nil,
		}
	}
	storedTokens := func() int {
		t.Helper()
		items, err := x.store.Items(t.Context(), store.Query{Kind: store.KindToken})
		if err != nil {
			t.Fatal(err)
		}
		return len(items)
	}

	for _, tc := range []struct {
		name   string
		mutate func(object)
		want   string
	}{
		{
			name:   "empty string",
			mutate: func(o object) { o["expires_at"] = "" },
			want:   "expires_at: Must be an instant in UTC, such as 2026-01-31T12:00:00Z.",
		},
		{
			name:   "zero time RFC3339",
			mutate: func(o object) { o["expires_at"] = "0001-01-01T00:00:00Z" },
			want:   "expires_at: The expiration is in the past.",
		},
		{
			name:   "zero time with milliseconds",
			mutate: func(o object) { o["expires_at"] = "0001-01-01T00:00:00.000Z" },
			want:   "expires_at: The expiration is in the past.",
		},
		{
			name:   "non-string type produces single error",
			mutate: func(o object) { o["expires_at"] = 123 },
			want:   "expires_at: Must be a text.",
		},
		{
			name:   "omitted required field",
			mutate: func(o object) { delete(o, "expires_at") },
			want:   "expires_at: Is missing.",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := base()
			tc.mutate(body)
			ans := x.do(call{method: post, path: "/tokens", session: session, body: body}).want(422, "invalid_request")
			if got := ans.field(); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
			if errs := arrayOf(ans.body["errors"]); len(errs) != 1 {
				t.Errorf("expected 1 validation error, got %d: %s", len(errs), ans.raw)
			}
			if n := storedTokens(); n != 0 {
				t.Errorf("expected 0 tokens stored after rejected request, got %d", n)
			}
		})
	}

	// Explicit null continues to create a permanent token with expires_at: null.
	created := x.do(call{method: post, path: "/tokens", session: session, body: base()}).want(201, "")
	view := objectOf(created.body["token"])
	if val, present := view["expires_at"]; !present || val != nil {
		t.Errorf("expected expires_at: null, got present=%v val=%v (%s)", present, val, created.raw)
	}
	if n := storedTokens(); n != 1 {
		t.Errorf("expected 1 token stored after valid request, got %d", n)
	}
}

func TestStatus(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	viewer := x.signedIn("ana", false, false)
	editor := x.signedIn("eva", false, false)
	x.permit("ana", "example.com", auth.Viewer)
	x.permit("eva", "example.com", auth.Editor)

	read := func(session string) *answer {
		return x.do(call{method: get, path: "/status", session: session}).want(200, "")
	}
	codes := func(a *answer) string {
		list, _ := a.body["warnings"].([]any)
		var out []string
		for _, v := range list {
			w, _ := v.(object)
			out = append(out, fmt.Sprint(w["code"]))
		}
		return strings.Join(out, " ")
	}

	// Non-administrators receive missing_secrets: 0 and warnings: [] even when
	// no_administrator, writes_stopped, missing secrets, backup_failed, and certificate_not_renewed are active (D-0053).
	x.store.missingPrivate = 4
	x.store.writesStopped = errBroken
	x.BackupStatus = func() BackupStatus {
		return BackupStatus{Enabled: true, Failing: true, LastError: "PUT https://s3.internal/bucket/k: 403 AccessDenied"}
	}
	x.CertStatus = func() CertStatus {
		return CertStatus{RenewalFailing: true, LastError: "open /etc/udns/cert.pem: permission denied"}
	}
	for _, nonAdmin := range []struct {
		name, session string
	}{{"viewer", viewer}, {"editor", editor}} {
		got := read(nonAdmin.session)
		if got.text("server") != "ns1" || got.text("state") != "synchronized" || got.body["pending_batches"] != 0.0 ||
			got.body["missing_secrets"] != 0.0 || codes(got) != "" {
			t.Errorf("non-admin %s alone: %s", nonAdmin.name, got.raw)
		}
		if strings.Contains(string(got.raw), "/etc/udns") || strings.Contains(string(got.raw), "s3.internal") {
			t.Errorf("non-admin %s leaked server error detail: %s", nonAdmin.name, got.raw)
		}
	}

	// Administrators receive missing_secrets and all active warnings with sanitized details.
	x.store.writesStopped = nil
	x.BackupStatus = nil
	x.CertStatus = nil
	admin := x.signedIn("bia", true, false)
	x.Peers, x.store.writesStopped = 2, errBroken
	got := read(admin)
	received := must[map[store.ServerID]uint64](t)(x.store.Received(t.Context()))
	wantPending := float64(received[x.store.ServerID()])
	if got.text("state") != "isolated" || got.body["peers_total"] != 2.0 || got.body["peers_connected"] != 0.0 ||
		got.body["pending_batches"] != wantPending || got.body["missing_secrets"] != 4.0 ||
		codes(got) != "writes_stopped backup_disabled" {
		t.Errorf("admin in a group: %s", got.raw)
	}
	// Non-admin still sees sync state/counters, but missing_secrets: 0 and warnings: [].
	for _, nonAdmin := range []struct {
		name, session string
	}{{"viewer", viewer}, {"editor", editor}} {
		got = read(nonAdmin.session)
		if got.text("state") != "isolated" || got.body["peers_total"] != 2.0 || got.body["missing_secrets"] != 0.0 || codes(got) != "" {
			t.Errorf("non-admin %s in a group: %s", nonAdmin.name, got.raw)
		}
	}

	// Scoped tokens issued by an administrator account must obey auth.ManageServer:
	// viewer, editor, and zone-restricted administrator tokens must receive missing_secrets: 0 and warnings: [],
	// while a global administrator token (all_zones: true) sees missing_secrets and sanitized warnings.
	x.BackupStatus = func() BackupStatus {
		return BackupStatus{Enabled: true, Failing: true, LastError: "PUT https://s3.internal/bucket/k: 403 AccessDenied"}
	}
	x.CertStatus = func() CertStatus {
		return CertStatus{RenewalFailing: true, LastError: "open /etc/udns/cert.pem: permission denied"}
	}
	makeToken := func(name, role string, zones any) string {
		t.Helper()
		res := x.do(call{
			method:  post,
			path:    "/tokens",
			session: admin,
			body:    object{"name": name, "role": role, "zones": zones, "acme_only": false, "acme_name": nil, "expires_at": nil},
		}).want(201, "")
		return res.text("secret")
	}
	viewerTok := makeToken("admin-viewer", "viewer", nil)
	editorTok := makeToken("admin-editor", "editor", nil)
	zoneAdminTok := makeToken("admin-zone-scoped", "administrator", []string{"example.com"})
	globalAdminTok := makeToken("admin-global", "administrator", nil)

	for _, tc := range []struct {
		name, tok string
	}{
		{"admin viewer token", viewerTok},
		{"admin editor token", editorTok},
		{"admin zone-scoped administrator token", zoneAdminTok},
	} {
		tokGot := x.do(call{method: get, path: "/status", token: tc.tok}).want(200, "")
		if tokGot.body["missing_secrets"] != 0.0 || codes(tokGot) != "" {
			t.Errorf("%s must hide missing_secrets and warnings, got %s", tc.name, tokGot.raw)
		}
		if strings.Contains(string(tokGot.raw), "/etc/udns") || strings.Contains(string(tokGot.raw), "s3.internal") {
			t.Errorf("%s leaked internal error detail: %s", tc.name, tokGot.raw)
		}
	}
	for _, tc := range []struct {
		name string
		c    call
	}{
		{"global admin token", call{method: get, path: "/status", token: globalAdminTok}},
		{"admin session", call{method: get, path: "/status", session: admin}},
	} {
		admGot := x.do(tc.c).want(200, "")
		if admGot.body["missing_secrets"] != 4.0 || codes(admGot) != "writes_stopped certificate_not_renewed backup_failed" {
			t.Errorf("%s must see missing_secrets and active warnings, got %s", tc.name, admGot.raw)
		}
		if strings.Contains(string(admGot.raw), "/etc/udns") || strings.Contains(string(admGot.raw), "s3.internal") {
			t.Errorf("%s leaked internal error detail: %s", tc.name, admGot.raw)
		}
	}
}

// Until a server has its first whole copy, it has no accounts either, or only some.
func TestNotReady(t *testing.T) {
	x := newTester(t)
	x.addAccount("ana", false)
	x.waiting.Store(true)
	x.do(call{method: get, path: "/me"}).want(401, "authentication_required")
	signIn := call{method: post, path: "/session", body: object{"username": "ana", "password": testPassword}}
	for _, c := range []call{signIn, {method: get, path: "/me", session: "x"}, {method: get, path: "/status", token: "x"}} {
		if got := x.do(c).want(503, "not_ready"); got.header.Get("Retry-After") != "10" {
			t.Errorf("Retry-After: %s", got.header.Get("Retry-After"))
		}
	}
	x.do(call{method: get, path: "/openapi.json"}).want(200, "")
	x.waiting.Store(false)
	x.do(signIn).want(200, "")

	// The server of a new group waits for nobody, also without accounts.
	newTester(t).do(signIn).want(401, "invalid_credentials")
}

// Somebody else changes the item between the check of the version and the writing of the change, or the disk fails.
func TestStoreErrors(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	x.addAccount("bob", false)
	x.addZone("example.com")
	change := func(active bool) call {
		return call{method: patch, path: "/users/bob", session: admin, ifMatch: x.version("bob"), body: object{"active": active}}
	}
	x.store.onCommit = func() {
		if _, err := x.store.Store.Commit(context.Background(), x.Auth.Operator().Edit(store.EditItem{
			Key: store.Key{Kind: store.KindAccount, Account: "bob"}, Base: must[store.Version](t)(store.ParseVersion(x.version("bob")))})); err != nil {
			t.Error(err)
		}
	}
	x.do(change(false)).want(404, "not_found")
	x.addAccount("bob", false)

	for _, c := range []struct {
		err    error
		status int
		code   string
		read   string // in an operation that changes nothing
	}{
		{fmt.Errorf("disk: %w", store.ErrCommitUnknown), 500, "result_unknown", ""},
		{store.ErrWritesStopped, 503, "writes_stopped", "storage_unavailable"},
		{store.ErrFull, 503, "storage_full", "storage_unavailable"},
		{store.ErrIO, 503, "storage_unavailable", "storage_unavailable"},
		{store.ErrCorrupt, 503, "storage_unavailable", "storage_unavailable"},
		{store.ErrClock, 503, "storage_unavailable", "storage_unavailable"},
		{store.ErrClosed, 503, "not_ready", "not_ready"},
		{context.DeadlineExceeded, 503, "overloaded", "overloaded"},
		{store.ErrPrivateMissing, 409, "secret_missing", ""},
		{errBroken, 500, "internal_error", "internal_error"},
	} {
		x.store.set(nil, c.err)
		x.do(change(false)).want(c.status, c.code)
		if c.read != "" {
			x.store.set(c.err, nil)
			if got := x.do(call{method: get, path: "/status", session: admin}); got.code() != c.read {
				t.Errorf("%v: got %s, want %s", c.err, got.raw, c.read)
			}
		}
		x.store.set(nil, nil)
	}
	x.do(change(false)).want(200, "")
	log := x.logged()
	wantParts(t, log, "broken by the test", `"code":"result_unknown"`)
}

// Two changes of the own password at the same time, and a token that is of nobody any more.
func TestEndedDuringRequest(t *testing.T) {
	x := newTester(t)
	session := x.signedIn("ana", true, false)
	_, token := x.addToken(session, auth.NewToken{Name: "t", Scope: auth.Scope{Role: auth.Administrator, AllZones: true}})
	x.routes = append(x.routes, route{method: get, path: "/ended", segments: []string{"ended"}, handle: func(r *request) (reply, error) {
		return reply{}, auth.ErrUnauthenticated
	}})
	call1, call2 := call{method: get, path: "/ended", session: session}, call{method: get, path: "/ended", token: token}
	if code := codeOf(t, x, call1); code != "authentication_required" {
		t.Error(code)
	}
	if code := codeOf(t, x, call2); code != "invalid_token" {
		t.Error(code)
	}
}

// codeOf makes a request to a route that is not in the contract.
func codeOf(t *testing.T, x *tester, c call) string {
	t.Helper()
	x.clock = x.clock.Add(time.Second)
	w := httptest.NewRecorder()
	x.ServeHTTP(w, c.request(t))
	var body object
	if w.Body.Len() > 0 {
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
	}
	code, _ := body["code"].(string)
	return code
}

// A zone of the path is checked by the base, before the operation.
func TestZoneOfPath(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com", "example.net")
	admin, bob := x.signedIn("admin", true, false), x.signedIn("bob", false, false)
	x.permit("bob", "example.com", auth.Viewer)
	_, acme := x.addToken(admin, auth.NewToken{Name: "a", Scope: auth.Scope{Role: auth.Editor, Zones: []dns.Name{mustName("example.com")}, ACMEOnly: true}})
	x.routes = nil // these take the place of the ones of the contract
	for _, r := range []route{
		{method: get, path: "/zones/{zone}", role: auth.Viewer, credentials: anyCredential},
		{method: del, path: "/zones/{zone}", role: auth.Administrator},
	} {
		r.segments = []string{"zones", "{zone}"}
		r.handle = func(r *request) (reply, error) {
			if r.zone != mustName("example.com") || !r.role.AtLeast(r.route.role) {
				t.Errorf("zone %s, role %s", r.zone, r.role)
			}
			return reply{status: http.StatusNoContent}, nil
		}
		x.routes = append(x.routes, r)
	}
	for _, c := range []struct{ method, zone, session, token, want string }{
		{get, "Example.com.", admin, "", ""},
		{get, "example.com", bob, "", ""},
		{get, "example.com", "", acme, ""},
		{get, "example.net", bob, "", "not_found"},
		{get, "example.net", "", acme, "not_found"},
		{get, "nowhere.example", bob, "", "not_found"},
		{get, "nowhere.example", admin, "", "not_found"},
		{get, "www.example.com", admin, "", "not_found"},
		{get, "a..b", admin, "", "not_found"},
		{del, "example.com", admin, "", ""},
		{del, "example.com", bob, "", "forbidden"},
		{del, "example.net", bob, "", "not_found"},
		{del, "nowhere.example", bob, "", "not_found"},
		{del, "nowhere.example", admin, "", "not_found"},
		{del, "example.com", "", acme, "credential_not_accepted"},
	} {
		if got := codeOf(t, x, call{method: c.method, path: "/zones/" + c.zone, session: c.session, token: c.token}); got != c.want {
			t.Errorf("%s %s: got %q, want %q", c.method, c.zone, got, c.want)
		}
	}
	log := x.logged()
	wantParts(t, log, `"zone":"example.com"`)
	if strings.Contains(log, "nowhere") || strings.Contains(log, "example.net") {
		t.Error("the log has the zone of a request that was refused")
	}
}

// A defect in an operation is an error 500, and does not end the server, nor tells anybody what it had in hand.
func TestPanic(t *testing.T) {
	x := newTester(t)
	var none []int
	for path, handle := range map[string]func(*request) (reply, error){
		"p1": func(*request) (reply, error) { panic("a secret " + testPassword) },
		"p2": func(*request) (reply, error) { return reply{status: none[len(x.routes)]}, nil },
		"p3": func(*request) (reply, error) { return reply{body: func() {}}, nil },
	} {
		x.routes = append(x.routes, route{method: get, path: "/" + path, segments: []string{path}, credentials: noCredential, handle: handle})
		if got := codeOf(t, x, call{method: get, path: "/" + path}); got != "internal_error" {
			t.Errorf("%s: %q", path, got)
		}
	}
	if got := x.Answers(); got[500] != 3 {
		t.Errorf("answers: %v", got)
	}
	log := x.logged()
	wantParts(t, log, "panic of type string", "index out of range", `"GET /api/v1/p1"`, "accounts_test.go")
	if strings.Contains(log, testPassword) {
		t.Error("the log has the value of a panic")
	}
}

func TestStatusesOfContract(t *testing.T) {
	all := must[*contract.Contract](t)(theContract())
	for _, c := range all.Codes {
		if statuses[c.Code] != c.Status {
			t.Errorf("%s is %d, and %d in the contract", c.Code, statuses[c.Code], c.Status)
		}
	}
	if len(all.Codes) != len(statuses) {
		t.Errorf("%d codes, and %d in the contract", len(statuses), len(all.Codes))
	}
}
