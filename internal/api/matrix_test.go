package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/api/contract"
	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// pending has the operations of the contract that the server does not have yet, with the task, or the phase, that
// brings them. Whoever adds a route takes it from here, and gives it a sample below.
var pending = map[string]string{
	"listTsigKeys": "F3", "createTsigKey": "F3", "deleteTsigKey": "F3", "listServers": "F3", "removeServer": "F3",
	"setZoneQueryLog": "F4", "getQueryLog": "F4", "setQueryLog": "F4", "listQueries": "F4", "getDebug": "F4", "setDebug": "F4",
	"listAudit": "F4", "listAccesses": "F4",
}

// samples has, for each operation, a request that works for whoever may do it. It is made again for each actor, with
// what it needs: n is different in each one.
var samples = map[string]func(x *tester, who actor, n int) call{
	"getContract": func(*tester, actor, int) call { return call{path: "/openapi.json"} },
	"signIn": func(x *tester, _ actor, n int) call {
		name := fmt.Sprint("signer", n)
		x.addAccount(name, false)
		return call{path: "/session", body: map[string]any{"username": name, "password": testPassword}, remote: fmt.Sprintf("192.0.3.%d:1", n)}
	},
	"signOut": func(*tester, actor, int) call { return call{path: "/session"} },
	"getMe":   func(*tester, actor, int) call { return call{path: "/me"} },
	"changeOwnPassword": func(_ *tester, who actor, n int) call {
		current := newPassword
		if who.TemporaryPassword {
			current = testPassword
		}
		return call{path: "/me/password", body: map[string]any{"current_password": current, "new_password": fmt.Sprint("another long password ", n)}}
	},
	"getStatus": func(*tester, actor, int) call { return call{path: "/status"} },
	"listZones": func(*tester, actor, int) call { return call{path: "/zones"} },
	"createZones": func(_ *tester, _ actor, n int) call {
		return call{path: "/zones", body: map[string]any{"names": []string{fmt.Sprintf("new%d.example", n)},
			"nameservers": []string{"ns1.example.net."}, "contact": "hostmaster.example.net."}}
	},
	"getZone": func(*tester, actor, int) call { return call{path: "/zones/example.com"} },
	"deleteZone": func(x *tester, who actor, n int) call {
		if who.Role != contract.Administrator {
			return call{path: "/zones/example.com", ifMatch: x.zone("example.com").Version.String()}
		}
		zone := fmt.Sprintf("old%d.example", n)
		x.addZone(zone)
		return call{path: "/zones/" + zone, ifMatch: x.zone(zone).Version.String()}
	},
	"listRRsets": func(*tester, actor, int) call { return call{path: "/zones/example.com/rrsets"} },
	// The records are the ones that a token for ACME challenges may use too.
	"getRRset": func(x *tester, _ actor, n int) call {
		x.put("example.com", fmt.Sprint("_acme-challenge.get", n), "TXT", "x")
		return call{path: fmt.Sprintf("/zones/example.com/rrsets/_acme-challenge.get%d/TXT", n)}
	},
	"putRRset": func(_ *tester, _ actor, n int) call {
		return call{path: fmt.Sprintf("/zones/example.com/rrsets/_acme-challenge.put%d/TXT", n), header: http.Header{"If-None-Match": {"*"}},
			body: map[string]any{"records": []string{"x"}}}
	},
	"deleteRRset": func(x *tester, _ actor, n int) call {
		name := fmt.Sprint("_acme-challenge.del", n)
		return call{path: "/zones/example.com/rrsets/" + name + "/TXT", ifMatch: x.put("example.com", name, "TXT", "x").String()}
	},
	"createBatch": func(_ *tester, _ actor, n int) call {
		return call{path: "/zones/example.com/batches", body: map[string]any{"changes": []any{map[string]any{
			"op": "put", "name": fmt.Sprint("_acme-challenge.batch", n), "type": "TXT", "records": []string{"x"}, "version": nil}}}}
	},
	"listHistory": func(*tester, actor, int) call { return call{path: "/zones/example.com/history"} },
	"restoreZone": func(x *tester, _ actor, n int) call {
		version := x.put("example.com", fmt.Sprint("restored", n), "A", "192.0.2.1").String()
		return call{path: "/zones/example.com/restore", ifMatch: version, body: map[string]any{"scope": "batch", "batch": version}}
	},
	"getDnssec": func(*tester, actor, int) call { return call{path: "/zones/example.com/dnssec"} },
	"actOnDnssec": func(x *tester, who actor, n int) call {
		zone := "example.com"
		if who.Role == contract.Administrator && !who.TemporaryPassword {
			zone = fmt.Sprintf("secure%d.example", n)
			x.addZone(zone)
			x.act(zone, store.EnableDNSSEC)
		}
		return call{path: "/zones/" + zone + "/dnssec/set-denial", ifMatch: x.dnssec(zone).DNSSEC.Version.String(), body: map[string]any{"denial": "nsec"}}
	},
	"listTokens": func(*tester, actor, int) call { return call{path: "/tokens"} },
	"createToken": func(_ *tester, who actor, n int) call {
		return call{path: "/tokens", body: map[string]any{"name": fmt.Sprint("made ", n), "role": "viewer", "zones": []string{who.zone()},
			"acme_only": false, "acme_name": nil, "expires_at": nil}}
	},
	"deleteToken": func(x *tester, who actor, n int) call {
		id, version := "0123456789abcdef", store.Version{Time: 1}
		if who.session != "" && !who.TemporaryPassword {
			made, _ := x.addToken(who.session, auth.NewToken{Name: fmt.Sprint("old ", n), Scope: auth.Scope{Role: auth.Viewer, Zones: []dns.Name{mustName(who.zone())}}})
			id, version = made.ID, made.Version
		}
		return call{path: "/tokens/" + id, ifMatch: version.String()}
	},
	"listUsers": func(*tester, actor, int) call { return call{path: "/users"} },
	"createUser": func(_ *tester, _ actor, n int) call {
		return call{path: "/users", body: map[string]any{"username": fmt.Sprint("Made", n), "email": "made@example.com", "administrator": false, "password": testPassword}}
	},
	"getUser": func(*tester, actor, int) call { return call{path: "/users/target"} },
	"updateUser": func(x *tester, _ actor, n int) call {
		return call{path: "/users/target", ifMatch: x.version("target"), body: map[string]any{"email": fmt.Sprintf("t%d@example.com", n)}}
	},
	"deleteUser": func(x *tester, _ actor, n int) call {
		name := fmt.Sprint("deleted", n)
		return call{path: "/users/" + name, ifMatch: x.addAccount(name, false).Version.String()}
	},
	"listPermissions": func(*tester, actor, int) call { return call{path: "/users/target/permissions"} },
	"putPermission": func(x *tester, _ actor, n int) call {
		zone := fmt.Sprintf("put%d.example", n)
		x.addZone(zone)
		return call{path: "/users/target/permissions/" + zone, header: http.Header{"If-None-Match": {"*"}}, body: map[string]any{"role": "viewer"}}
	},
	"deletePermission": func(x *tester, _ actor, n int) call {
		zone := fmt.Sprintf("del%d.example", n)
		x.addZone(zone)
		return call{path: "/users/target/permissions/" + zone, ifMatch: x.permit("target", zone, auth.Viewer).Version.String()}
	},
}

// actor is somebody who makes requests.
type actor struct {
	contract.Actor

	name, session, token string
}

// zone returns a zone that the actor sees. The one without a role does not see example.com, of which are the requests
// of the matrix.
func (a *actor) zone() string {
	if a.Role == "" {
		return "other.example"
	}
	return "example.com"
}

// actors creates one of each kind: every role, with a session and with a token.
func actors(x *tester) []actor {
	x.t.Helper()
	x.addZone("example.com", "other.example")
	x.addAccount("target", false)
	out := []actor{{name: "nobody"}}
	for _, role := range []auth.Role{auth.Administrator, auth.Editor, auth.Viewer, ""} {
		name := "has-no-role"
		if role != "" {
			name = string(role)
		}
		session := x.signedIn(name, role == auth.Administrator, false)
		out = append(out, actor{contract.Actor{Credential: contract.SessionCredential, Role: contract.Role(role)}, name, session, ""})
		if role == "" {
			x.permit(name, "other.example", auth.Viewer)
			continue
		}
		if role != auth.Administrator {
			x.permit(name, "example.com", role)
		}
		_, value := x.addToken(session, auth.NewToken{Name: "of " + name, Scope: auth.Scope{Role: role, AllZones: true}})
		out = append(out, actor{contract.Actor{Credential: contract.TokenCredential, Role: contract.Role(role)}, "token of " + name, "", value})
		if role == auth.Viewer {
			continue
		}
		_, value = x.addToken(session, auth.NewToken{Name: "ACME of " + name, Scope: auth.Scope{Role: auth.Editor, AllZones: true, ACMEOnly: true}})
		out = append(out, actor{contract.Actor{Credential: contract.AcmeTokenCredential, Role: contract.Editor}, "ACME token of " + name, "", value})
	}
	// The password of the one of the matrix changes, so each request of changeOwnPassword has another account.
	for _, administrator := range []bool{true, false} {
		role := contract.Viewer
		if administrator {
			role = contract.Administrator
		}
		name := "temporary-" + string(role)
		out = append(out, actor{contract.Actor{Credential: contract.SessionCredential, TemporaryPassword: true, Role: role}, name, x.signedIn(name, administrator, true), ""})
	}
	return out
}

// TestRoutesOfContract compares the routes with the contract: each operation is in one of the lists, and is declared here
// as it is there.
func TestRoutesOfContract(t *testing.T) {
	x := newTester(t)
	all := must[*contract.Contract](t)(theContract())
	var document struct {
		Paths map[string]map[string]struct {
			Parameters  []map[string]any `json:"parameters"`
			RequestBody any              `json:"requestBody"`
		} `json:"paths"`
	}
	if err := json.Unmarshal([]byte(withoutParametersOfPaths(t)), &document); err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, o := range all.Operations {
		var route *route
		for i := range x.routes {
			if x.routes[i].method == o.Method && x.routes[i].path == o.Path {
				route = &x.routes[i]
			}
		}
		if (route == nil) == (pending[o.ID] == "") {
			t.Errorf("%s has to have a route or to be in the list of the pending ones, and not both", o.ID)
		}
		if route == nil {
			continue
		}
		found++
		role := contract.Role(route.role)
		if route.credentials == noCredential {
			role = contract.None
		} else if role == "" {
			role = contract.Any
		}
		open := route.credentials == noCredential
		got := []any{role, !open, !open && route.credentials != sessionOnly, route.credentials == anyCredential, route.temporary, !route.quiet}
		want := []any{o.MinimumRole, o.Session, o.Token, o.AcmeToken, o.TemporaryPassword, o.RenewsSession}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s: role and credentials are %v, want %v", o.ID, got, want)
		}

		details := document.Paths[o.Path][strings.ToLower(o.Method)]
		if (details.RequestBody != nil) != (route.body > 0) {
			t.Errorf("%s: body of up to %d", o.ID, route.body)
		}
		version, query := noVersion, ""
		for _, p := range details.Parameters {
			switch reference := fmt.Sprint(p["$ref"], p["name"]); {
			case strings.HasSuffix(reference, "/IfMatch<nil>"):
				version = needsVersion
			case strings.HasSuffix(reference, "/IfMatchOrNew<nil>"):
				version = versionOrNew
			case strings.HasSuffix(reference, "/IfMatchUnlessDryRun<nil>"):
				version = unlessDryRun
			case strings.HasSuffix(reference, "/DryRun<nil>"):
				query += "dry_run "
			case strings.HasSuffix(reference, "/Cursor<nil>"):
				query += "cursor "
			case strings.HasSuffix(reference, "/Limit<nil>"):
				query += "limit "
			case p["in"] == "query":
				query += fmt.Sprint(p["name"], " ")
			}
		}
		if version != route.version {
			t.Errorf("%s: version %d, want %d", o.ID, route.version, version)
		}
		if got := strings.Join(append(route.query, ""), " "); got != query {
			t.Errorf("%s: parameters %q, want %q", o.ID, got, query)
		}
	}
	if found != len(x.routes) {
		t.Errorf("%d of the %d routes are in the contract", found, len(x.routes))
	}
	for id := range pending {
		if !strings.Contains(string(Contract()), `"operationId": "`+id+`"`) && !strings.Contains(string(Contract()), `"operationId":"`+id+`"`) {
			t.Errorf("the pending operation %s is not in the contract", id)
		}
	}
}

// withoutParametersOfPaths returns the contract without the parameters of a whole path, which are not an operation.
func withoutParametersOfPaths(t *testing.T) string {
	t.Helper()
	var document struct {
		Paths map[string]map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(Contract(), &document); err != nil {
		t.Fatal(err)
	}
	for _, path := range document.Paths {
		delete(path, "parameters")
	}
	return string(must[[]byte](t)(json.Marshal(document)))
}

// TestRoles makes every request of the contract as everybody, and compares the answer with what the contract says that it
// is for them. A new route without a sample fails here.
func TestRoles(t *testing.T) {
	x := newTester(t)
	everybody := actors(x)
	all := must[*contract.Contract](t)(theContract())
	n := 0
	for _, o := range all.Operations {
		if pending[o.ID] != "" {
			x.do(call{method: o.Method, path: strings.NewReplacer("{", "", "}", "").Replace(o.Path)})
			continue
		}
		sample := samples[o.ID]
		if sample == nil {
			t.Errorf("%s has no sample", o.ID)
			continue
		}
		for _, who := range everybody {
			n++
			if o.ID == "changeOwnPassword" && who.session != "" {
				// It changes the account, so it has one of its own.
				name := fmt.Sprint("changes", n)
				who.session = x.signedIn(name, who.Role == contract.Administrator, who.TemporaryPassword)
			}
			c := sample(x, who, n)
			c.method = o.Method
			c.session, c.token = who.session, who.token
			if o.ID == "signOut" || o.ID == "signIn" {
				c.session = "" // it would end, and the others need it
			}
			got := x.do(c)
			if status, code := o.Refusal(who.Actor); got.code() != code || status != 0 && got.status != status || status == 0 && got.status >= 400 {
				t.Errorf("%s, as %s: got %d %s, want %d %q", o.ID, who.name, got.status, got.raw, status, code)
			}
		}
	}
}

// TestRefusals breaks every request of the contract in the same ways.
func TestRefusals(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	x.addAccount("target", false)
	admin := actor{contract.Actor{Credential: contract.SessionCredential, Role: contract.Administrator}, "admin", x.signedIn("admin", true, false), ""}
	_, token := x.addToken(admin.session, auth.NewToken{Name: "t", Scope: auth.Scope{Role: auth.Administrator, AllZones: true}})
	editor := x.signedIn("editor", false, false)
	n := 100
	for i := range x.routes {
		route := &x.routes[i]
		o := must[*contract.Contract](t)(theContract()).Find(route.method, basePath+strings.NewReplacer("{", "", "}", "").Replace(route.path))
		n++
		good := samples[o.ID](x, admin, n)
		good.method = o.Method
		open := route.credentials == noCredential
		if !open {
			good.session = admin.session
		}
		refused := func(status int, code string, change func(*call)) {
			t.Helper()
			c := good
			c.header = good.header.Clone()
			if c.header == nil {
				c.header = http.Header{}
			}
			change(&c)
			if got := x.do(c); got.status != status || got.code() != code {
				t.Errorf("%s: got %d %s, want %d %s", o.ID, got.status, got.raw, status, code)
			}
		}

		if !open || route.signIn {
			refused(403, "insecure_connection", func(c *call) { c.plain = true })
			refused(403, "insecure_connection", func(c *call) { c.plain = true; c.session = "wrong" })
			refused(403, "insecure_connection", func(c *call) { c.plain = true; c.header.Set("X-Forwarded-Proto", "https") })
		}
		if !open {
			refused(401, "authentication_required", func(c *call) { c.session = "wrong" })
			refused(401, "authentication_required", func(c *call) { c.header.Set("Cookie", sessionCookie+"=a; "+sessionCookie+"="+admin.session) })
			refused(401, "authentication_required", func(c *call) { c.session = ""; c.header.Set("Authorization", "Basic YTpi") })
			refused(401, "invalid_token", func(c *call) { c.header.Set("Authorization", "Bearer") })
			refused(401, "invalid_token", func(c *call) { c.token = token[:len(token)-1] + "x" })
			refused(400, "malformed_request", func(c *call) { c.header["Authorization"] = []string{"Bearer " + token, "Bearer " + token} })
		}
		if route.role == auth.Administrator {
			if route.ofZone() {
				x.permit("editor", strings.Split(good.path, "/")[2], auth.Editor)
			}
			// The role comes before what is wrong in the rest of the request.
			refused(403, "forbidden", func(c *call) { c.session = editor; c.path += "?nothing=1" })
		}
		if o.Method != http.MethodGet {
			refused(403, "forged_request", func(c *call) { c.noOrigin = true })
			refused(403, "forged_request", func(c *call) { c.header["X-Udns-Request"] = []string{"web", "web"} })
		}
		refused(400, "malformed_request", func(c *call) { c.path += "?nothing=1" })
		refused(400, "malformed_request", func(c *call) { c.path += "?%zz" })
		for _, name := range route.query {
			refused(400, "malformed_request", func(c *call) { c.path += "?" + name + "=1&" + name + "=1" })
		}
		for _, name := range []string{"dry_run", "active", "query_log"} {
			if slices.Contains(route.query, name) {
				for _, value := range []string{"", "1", "True", "yes"} {
					refused(400, "malformed_request", func(c *call) { c.path += "?" + name + "=" + value })
				}
			}
		}
		if slices.Contains(route.query, "search") {
			refused(400, "malformed_request", func(c *call) { c.path += "?search=" })
			refused(400, "malformed_request", func(c *call) { c.path += "?search=" + strings.Repeat("a", 256) })
		}
		if slices.Contains(route.query, "type") {
			for _, filter := range []string{"type=", "type=nothing", "type=a", "name=", "name=a..b", "name=www.example.com."} {
				refused(400, "malformed_request", func(c *call) { c.path += "?" + filter })
			}
		}
		if slices.Contains(route.query, "limit") {
			for _, limit := range []string{"", "0", "1001", "01", "-1", "a", "+1"} {
				refused(400, "malformed_request", func(c *call) { c.path += "?limit=" + strings.ReplaceAll(limit, "+", "%2B") })
			}
			for _, cursor := range []string{"", "a", "AAAAAAAAAAAAAAAA", "%20"} {
				refused(400, "invalid_cursor", func(c *call) { c.path += "?cursor=" + cursor })
			}
		}
		if route.version != noVersion {
			refused(428, "version_required", func(c *call) { c.ifMatch = ""; c.header.Del("If-None-Match") })
			for _, tag := range []string{"", "abc", `""`, `W/"abc"`, `"a", "b"`, `"` + strings.Repeat("a", 65) + `"`, "*"} {
				refused(400, "malformed_request", func(c *call) { c.ifMatch = ""; c.header.Del("If-None-Match"); c.header.Set("If-Match", tag) })
			}
			refused(400, "malformed_request", func(c *call) {
				c.ifMatch = ""
				c.header.Del("If-None-Match")
				c.header["If-Match"] = []string{`"a"`, `"a"`}
			})
		}
		if route.version == versionOrNew {
			refused(400, "malformed_request", func(c *call) { c.header.Set("If-None-Match", `"a"`) })
			refused(400, "malformed_request", func(c *call) { c.header.Set("If-None-Match", "*"); c.ifMatch = "a" })
		}
		if route.body == 0 {
			refused(400, "malformed_request", func(c *call) { c.body = "{}" })
			continue
		}
		for _, kind := range []string{"", "text/plain", "application/json; charset=latin1", "application/x-www-form-urlencoded", "application/json; a"} {
			refused(415, "unsupported_media_type", func(c *call) { c.header.Set("Content-Type", kind) })
		}
		refused(415, "unsupported_media_type", func(c *call) { c.header.Set("Content-Encoding", "gzip") })
		refused(413, "body_too_large", func(c *call) { c.body = strings.Repeat(" ", int(route.body)+1) })
		for _, body := range []string{"", " ", "{", "[]", "null", `"a"`, "{} {}", `{"a":1,"a":2}`, "{\"a\":\"\xff\"}", `{"a":1,}`} {
			refused(400, "malformed_request", func(c *call) { c.body = body })
		}
		refused(422, "invalid_request", func(c *call) { c.body = "{}" })
		refused(422, "invalid_request", func(c *call) { c.body = `{"correct horse battery":1}` })
	}
}

// TestPaths: what is not in the contract, and what this version does not have, answers the same.
func TestPaths(t *testing.T) {
	x := newTester(t)
	for _, path := range []string{"", "/", "/nothing", "/me/", "//me", "/Me", "/%6De", "/me/password/x", "/users//permissions", "/tokens/", "/zones/", "/zones/example.com/", "/zones/a/b.example", "/audit"} {
		x.do(call{method: http.MethodGet, path: path}).want(404, "route_not_found")
	}
	for _, method := range []string{http.MethodHead, http.MethodPost, http.MethodOptions, "SOMETHING"} {
		got := x.do(call{method: method, path: "/me"}).want(405, "method_not_allowed")
		if got.header.Get("Allow") != "GET" {
			t.Errorf("Allow: %q", got.header.Get("Allow"))
		}
	}
	if got := x.do(call{method: http.MethodPut, path: "/session"}).want(405, "method_not_allowed"); got.header.Get("Allow") != "DELETE, POST" {
		t.Errorf("Allow: %q", got.header.Get("Allow"))
	}
}
