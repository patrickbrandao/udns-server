package contract

import (
	"fmt"
	"net/http"
	"net/url"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

const version = "019c14182c00000000a1b2c3d4e5f607"

func find(t *testing.T, c *Contract, id string) *Operation {
	t.Helper()
	for _, o := range c.Operations {
		if o.ID == id {
			return o
		}
	}
	t.Fatalf("no operation %s", id)
	return nil
}

func TestFind(t *testing.T) {
	c := loaded(t)
	for _, r := range []struct{ method, path, want string }{
		{"GET", "/api/v1/zones", "listZones"},
		{"POST", "/api/v1/zones", "createZones"},
		{"GET", "/api/v1/zones/example.com", "getZone"},
		{"GET", "/api/v1/zones/0%2F25.2.0.192.in-addr.arpa/rrsets/@/MX", "getRRset"},
		{"GET", "/api/v1/query-log/entries", "listQueries"},
		{"DELETE", "/api/v1/users/bob/permissions/example.com", "deletePermission"},
		{"GET", "/api/v1/zones/", ""},
		{"GET", "/api/v1/zones/0/25.2.0.192.in-addr.arpa", ""},
		{"PATCH", "/api/v1/zones", ""},
		{"GET", "/zones", ""},
		{"GET", "/api/v1", ""},
	} {
		got := ""
		if o := c.Find(r.method, r.path); o != nil {
			got = o.ID
		}
		if got != r.want {
			t.Errorf("%s %s: got %q, want %q", r.method, r.path, got, r.want)
		}
	}
}

func TestRefusal(t *testing.T) {
	c := loaded(t)
	session := func(r Role) Actor { return Actor{Credential: SessionCredential, Role: r} }
	token := func(r Role) Actor { return Actor{Credential: TokenCredential, Role: r} }
	acme := Actor{Credential: AcmeTokenCredential, Role: Editor}
	temporary := Actor{Credential: SessionCredential, TemporaryPassword: true, Role: Administrator}
	for _, r := range []struct {
		id    string
		actor Actor
		want  string
	}{
		{"getContract", Actor{}, ""}, {"signIn", Actor{}, ""}, {"signOut", temporary, ""},
		{"getMe", Actor{}, "401 authentication_required"}, {"getMe", temporary, ""}, {"getMe", session(None), ""},
		{"getMe", acme, "403 credential_not_accepted"}, {"changeOwnPassword", temporary, ""},
		{"changeOwnPassword", token(Administrator), "403 credential_not_accepted"},
		{"listTokens", token(Administrator), "403 credential_not_accepted"}, {"listTokens", session(None), ""},
		{"listZones", session(None), ""}, {"listZones", acme, ""}, {"listZones", temporary, "403 password_change_required"},
		{"getZone", Actor{}, "401 authentication_required"}, {"getZone", session(None), "404 not_found"},
		{"getZone", session(Viewer), ""}, {"getZone", acme, ""},
		{"putRRset", token(None), "404 not_found"}, {"putRRset", token(Viewer), "403 forbidden"},
		{"putRRset", token(Editor), ""}, {"putRRset", acme, ""},
		{"putRRset", Actor{Credential: AcmeTokenCredential, Role: None}, "404 not_found"},
		{"restoreZone", acme, "403 credential_not_accepted"},
		{"deleteZone", session(None), "404 not_found"}, {"deleteZone", session(Editor), "403 forbidden"},
		{"deleteZone", session(Administrator), ""},
		{"createZones", session(None), "403 forbidden"}, {"createZones", session(Administrator), ""},
		{"putPermission", session(None), "403 forbidden"}, {"putPermission", session(Administrator), ""},
		{"putPermission", token(Administrator), "403 credential_not_accepted"}, {"listPermissions", token(Administrator), ""},
		{"deleteTsigKey", token(Editor), "403 forbidden"}, {"listTsigKeys", token(Editor), ""},
		{"deleteTsigKey", Actor{Credential: TokenCredential, Role: Editor, ManageKeys: true}, ""},
		{"exportDnssecKey", session(Administrator), ""},
		{"exportDnssecKey", Actor{Credential: SessionCredential, Role: Administrator, RequireReauthForDownload: true}, "403 reauth_required"},
		{"exportDnssecKey", Actor{Credential: SessionCredential, Role: Administrator, RequireReauthForDownload: true, Reauthenticated: true}, ""},
		{"exportDnssecKey", Actor{Credential: TokenCredential, Role: Administrator, ManageKeys: true}, "403 forbidden"},
		{"exportDnssecKey", Actor{Credential: TokenCredential, Role: Administrator, ExportPrivateKeys: true}, ""},
		{"rotateMasterKey", session(Administrator), "403 reauth_required"},
		{"rotateMasterKey", Actor{Credential: SessionCredential, Role: Administrator, Reauthenticated: true}, ""},
		{"rotateMasterKey", token(Administrator), "403 forbidden"},
		{"rotateMasterKey", Actor{Credential: TokenCredential, Role: Administrator, ManageKeys: true}, ""},
	} {
		status, code := find(t, c, r.id).Refusal(r.actor)
		got := ""
		if status != 0 {
			got = fmt.Sprintf("%d %s", status, code)
		}
		if got != r.want {
			t.Errorf("%s, %+v: got %q, want %q", r.id, r.actor, got, r.want)
		}
	}
}

// The refusal of an operation is always one of its answers.
func TestRefusalIsInTheContract(t *testing.T) {
	for _, o := range loaded(t).Operations {
		for credential := NoCredential; credential <= AcmeTokenCredential; credential++ {
			for _, role := range roles {
				for _, temporary := range []bool{false, true} {
					for _, manageKeys := range []bool{false, true} {
						for _, exportKeys := range []bool{false, true} {
							for _, reauth := range []bool{false, true} {
								for _, reqReauthDL := range []bool{false, true} {
									status, code := o.Refusal(Actor{
										Credential:               credential,
										TemporaryPassword:        temporary,
										Role:                     role,
										ManageKeys:               manageKeys,
										ExportPrivateKeys:        exportKeys,
										Reauthenticated:          reauth,
										RequireReauthForDownload: reqReauthDL,
									})
									if status != 0 && (o.responses[status] == nil || !slices.Contains(o.responses[status].codes, code)) {
										t.Errorf("%s: %d %s is not one of its answers", o.ID, status, code)
									}
								}
							}
						}
					}
				}
			}
		}
	}
}

func problem(status int, code, more string) string {
	return fmt.Sprintf(`{"type": "about:blank", "title": %q, "status": %d, "code": %q, "detail": "Wrong."%s}`, http.StatusText(status), status, code, more)
}

func TestCheck(t *testing.T) {
	c := loaded(t)
	const (
		permission = `{"zone": "example.com", "role": "editor", "version": "` + version + `"}`
		account    = `{"username": "alice", "email": null, "administrator": false, "must_change_password": false}`
		errors     = `, "errors": [{"index": null, "field": "role", "name": null, "type": null, "detail": "Wrong."}]`
		edit       = `{"batch": null, "changes": [], "problems": [], "warnings": [], "content_version": "` + version + `"}`
		input      = `{"role": "editor"}`
		sent       = `{"username": "alice", "password": "a-long-secret"}`
	)
	tag := http.Header{"Etag": {`"` + version + `"`}}
	for _, r := range []struct {
		name, id string
		status   int
		header   http.Header
		request  string
		body     string
		query    url.Values
		want     string
	}{
		{"success", "putPermission", 200, tag, input, permission, nil, ""},
		{"no tag", "putPermission", 200, nil, input, permission, nil, "the header ETag is missing"},
		{"another tag", "putPermission", 200, http.Header{"Etag": {`"1"`}}, input, permission, nil, "not the version of the body"},
		{"weak tag", "putPermission", 200, http.Header{"Etag": {`W/"1"`}}, input, permission, nil, "ETag: does not match the pattern"},
		{"two tags", "putPermission", 200, http.Header{"Etag": {`"1"`, `"2"`}}, input, permission, nil, "the header ETag is repeated"},
		{"unknown field", "putPermission", 200, tag, input, strings.Replace(permission, "{", `{"id": 1, `, 1), nil, `body: the field "id" is not in the contract`},
		{"missing field", "putPermission", 200, tag, input, `{"zone": "example.com", "role": "editor"}`, nil, "body: the field version is missing"},
		{"wrong word", "putPermission", 200, tag, input, strings.Replace(permission, "editor", "owner", 1), nil, "body.role: is not one of the values"},
		{"not JSON", "putPermission", 200, tag, input, "<html>", nil, "the body is not JSON"},
		{"two values", "putPermission", 200, tag, input, permission + permission, nil, "the body is not JSON"},
		{"another type", "putPermission", 200, http.Header{"Etag": tag["Etag"], "Content-Type": {"text/html"}}, input, permission, nil, `Content-Type is "text/html"`},
		{"status out of the contract", "putPermission", 201, tag, input, permission, nil, "the contract has no answer 201"},
		{"accepted a wrong body", "putPermission", 200, tag, `{"role": "owner"}`, permission, nil, "the server accepted a body"},
		{"accepted a field out of the contract", "putPermission", 200, tag, `{"role": "editor", "zone": "a"}`, permission, nil, "the server accepted a body"},
		{"accepted no body", "putPermission", 200, tag, "", permission, nil, "the server accepted a body"},

		{"tag of an edit", "putRRset", 200, tag, `{"ttl": 300, "records": ["192.0.2.1"]}`, edit, nil, ""},
		{"another tag of an edit", "putRRset", 200, http.Header{"Etag": {`"1"`}}, `{"ttl": 300, "records": ["192.0.2.1"]}`, edit, nil, "not the version of the body"},

		{"no body", "deleteZone", 204, nil, "", "", nil, ""},
		{"body in 204", "deleteZone", 204, nil, "", "{}", nil, "it has a body"},

		{"list", "listPermissions", 200, nil, "", `{"items": [` + permission + `], "next_cursor": null}`, url.Values{"limit": {"1000"}}, ""},
		{"limit too high", "listPermissions", 200, nil, "", `{"items": [], "next_cursor": null}`, url.Values{"limit": {"1001"}}, "limit: is above maximum"},
		{"limit not a number", "listPermissions", 200, nil, "", `{"items": [], "next_cursor": null}`, url.Values{"limit": {"all"}}, "limit: is not integer"},
		{"unknown parameter", "listPermissions", 200, nil, "", `{"items": [], "next_cursor": null}`, url.Values{"page": {"1"}}, "the server accepted the parameter page"},
		{"repeated parameter", "listPermissions", 200, nil, "", `{"items": [], "next_cursor": null}`, url.Values{"limit": {"1", "2"}}, "the server accepted the parameter limit"},
		{"true or false", "listZones", 200, nil, "", `{"items": [], "next_cursor": null, "total_count": 0, "truncated": false}`, url.Values{"query_log": {"yes"}}, "query_log: is not boolean"},
		{"error of a wrong parameter", "listPermissions", 400, nil, "", problem(400, "malformed_request", ""), url.Values{"page": {"1"}}, ""},

		{"error", "putPermission", 404, nil, input, problem(404, "not_found", ""), nil, ""},
		{"code of another answer", "putPermission", 404, nil, input, problem(404, "route_not_found", ""), nil, "the code route_not_found is not one of this answer"},
		{"code of another operation", "deleteUser", 409, nil, "", problem(409, "secret_missing", ""), nil, "the code secret_missing is not one of this answer"},
		{"unknown code", "putPermission", 404, nil, input, problem(404, "gone", ""), nil, "body.code: is not one of the values"},
		{"another status in the body", "putPermission", 404, nil, input, problem(400, "not_found", ""), nil, "the field status is 400"},
		{"errors", "putPermission", 422, nil, `{"role": "owner"}`, problem(422, "invalid_request", errors), nil, ""},
		{"errors missing", "putPermission", 422, nil, input, problem(422, "invalid_request", ""), nil, "body: the field errors is missing"},
		{"error as JSON", "putPermission", 404, http.Header{"Content-Type": {"application/json"}}, input, problem(404, "not_found", ""), nil, "and not application/problem+json"},
		{"no challenge", "getMe", 401, nil, "", problem(401, "invalid_token", ""), nil, "the header WWW-Authenticate is missing"},
		{"no time to wait", "getMe", 429, nil, "", problem(429, "rate_limited", ""), nil, "the header Retry-After is missing"},
		{"time to wait", "getMe", 429, http.Header{"Retry-After": {"1"}}, "", problem(429, "rate_limited", ""), nil, ""},
		{"date to wait for", "getMe", 429, http.Header{"Retry-After": {"Wed, 21 Oct 2026 07:28:00 GMT"}}, "", problem(429, "rate_limited", ""), nil, "Retry-After: is not integer"},
		{"unknown result of a reading", "getMe", 500, nil, "", problem(500, "result_unknown", ""), nil, "the code result_unknown is not one of this answer"},

		{"signed in", "signIn", 200, http.Header{"Set-Cookie": {"__Host-udns-session=x"}}, sent, account, nil, ""},
		{"password in the body", "signIn", 200, http.Header{"Set-Cookie": {"__Host-udns-session=x"}}, sent, strings.Replace(account, "alice", "is-a-long-secret", 1), nil, "it repeats a secret of the request"},
		{"password in a header", "signIn", 200, http.Header{"Set-Cookie": {"__Host-udns-session=a-long-secret"}}, sent, account, nil, "it repeats a secret of the request"},
		{"password in an error", "signIn", 422, nil, sent, problem(422, "invalid_request", strings.Replace(errors, "Wrong", `a-long-secret`, 1)), nil, "it repeats a secret of the request"},
		{"token in an error", "getMe", 404, nil, "", "", nil, "the contract has no answer 404"},
	} {
		t.Run(r.name, func(t *testing.T) {
			header := http.Header{"Content-Type": {"application/json; charset=utf-8"}}
			if r.status >= 400 {
				header.Set("Content-Type", "application/problem+json")
			}
			for name, values := range r.header {
				header[name] = values
			}
			err := c.Check(find(t, c, r.id), Exchange{Query: r.query, RequestBody: []byte(r.request), Status: r.status, Header: header, Body: []byte(r.body)})
			verdict(t, err, r.want)
			if err != nil && strings.Contains(err.Error(), "a-long-secret") {
				t.Errorf("the error shows the secret: %v", err)
			}
		})
	}
}

func verdict(t *testing.T, err error, want string) {
	t.Helper()
	if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
		t.Errorf("got %v, want %q", err, want)
	}
}

func TestCheckSecretsGiven(t *testing.T) {
	c := loaded(t)
	x := Exchange{
		Secrets: []string{"shown-token"}, Status: 401,
		Header: http.Header{"Content-Type": {"application/problem+json"}, "Www-Authenticate": {"Bearer"}},
		Body:   []byte(strings.Replace(problem(401, "invalid_token", ""), "Wrong", `The token shown\u002dtoken is wrong`, 1)),
	}
	verdict(t, c.Check(find(t, c, "getMe"), x), "it repeats a secret of the request")
	x.Secrets = []string{"token"} // too short to say anything
	verdict(t, c.Check(find(t, c, "getMe"), x), "")
}

func TestCheckUnrouted(t *testing.T) {
	c := loaded(t)
	header := http.Header{"Content-Type": {"application/problem+json"}}
	x := Exchange{Status: 404, Header: header, Body: []byte(problem(404, "route_not_found", ""))}
	verdict(t, c.CheckUnrouted(x), "")
	x.Body = []byte(problem(404, "not_found", ""))
	verdict(t, c.CheckUnrouted(x), "the code not_found is not one of this answer")
	x = Exchange{Status: 405, Header: header, Body: []byte(problem(405, "method_not_allowed", ""))}
	verdict(t, c.CheckUnrouted(x), "the header Allow is missing")
	x.Status = 200
	verdict(t, c.CheckUnrouted(x), "gets 404 or 405, and not 200")
}

func TestSchemas(t *testing.T) {
	for _, c := range []struct{ schema, value, want string }{
		{`{"type": "string", "format": "date-time"}`, `"2026-02-28T23:59:59.123Z"`, ""},
		{`{"type": "string", "format": "date-time"}`, `"2026-02-29T00:00:00Z"`, "is not an instant"},
		{`{"type": "string", "format": "date-time"}`, `"2026-02-28T00:00:00+00:00"`, "is not an instant"},
		{`{"type": "string", "format": "date-time"}`, `"2026-02-28t00:00:00z"`, "is not an instant"},
		{`{"type": "string", "maxLength": 2, "x-free-text": true}`, `"éé"`, ""},
		{`{"type": "string", "maxLength": 2, "x-free-text": true}`, `"ééé"`, "is above maxLength"},
		{`{"type": "string", "minLength": 1, "maxLength": 2, "x-free-text": true}`, `""`, "is below minLength"},
		{`{"type": "integer", "minimum": -1, "maximum": 9007199254740991}`, `9007199254740992`, "is above maximum"},
		{`{"type": "integer", "minimum": -1, "maximum": 1}`, `-2`, "is below minimum"},
		{`{"type": "integer", "minimum": -1, "maximum": 1}`, `1.0`, "is number, and not integer"},
		{`{"type": ["integer", "null"], "minimum": 0, "maximum": 1}`, `null`, ""},
		{`{"type": "integer", "minimum": 0, "maximum": 1}`, `null`, "is null, and not integer"},
		{`{"type": "array", "minItems": 1, "maxItems": 2, "items": {"type": "boolean"}}`, `[]`, "is below minItems"},
		{`{"type": "array", "maxItems": 2, "items": {"type": "boolean"}}`, `[true, 1]`, "value[1]: is integer, and not boolean"},
		{`{"type": "array", "maxItems": 1, "items": {"type": "boolean"}}`, `[true, true]`, "is above maxItems"},
		{`{"type": "object", "minProperties": 1, "properties": {"a": {"type": "boolean"}}}`, `{}`, "is below minProperties"},
		{`{"type": "object", "additionalProperties": true}`, `{"a": 1}`, ""},
		{`{"oneOf": [{"type": "boolean"}, {"type": "null"}]}`, `null`, ""},
		{`{"oneOf": [{"type": "boolean"}, {"type": "null"}]}`, `1`, "follows none of the schemas"},
		{`{"oneOf": [{"type": "boolean"}, {"type": ["boolean", "null"]}]}`, `true`, "follows more than one"},
		{`{"type": ["string", "null"], "enum": ["a", null]}`, `null`, ""},
	} {
		l := &loader{}
		s := l.schema(value(t, c.schema), "#")
		if l.errs != nil {
			t.Errorf("%s: %v", c.schema, l.errs)
			continue
		}
		t.Run(c.schema+c.value, func(t *testing.T) { verdict(t, s.check(value(t, c.value), "value"), c.want) })
	}
}

// Secrets are found wherever the contract marks them.
func TestSecretsOfASchema(t *testing.T) {
	l := &loader{}
	const hidden = `{"type": "string", "maxLength": 9, "x-free-text": true, "x-secret": true}`
	s := l.schema(value(t, `{"type": "object", "properties": {"a": {"type": "array", "maxItems": 2, "items": {"oneOf": [`+hidden+`, {"type": "null"}]}},
		"b": {"type": "string", "maxLength": 9, "x-free-text": true}}}`), "#")
	if got := s.secrets(value(t, `{"a": ["one", null, "two"], "b": "three"}`)); l.errs != nil || !slices.Equal(got, []string{"one", "two"}) {
		t.Errorf("got %v, %v", got, l.errs)
	}
}

// The checker, and the YAML reader for it, are no part of the product.
func TestTheProductDoesNotImportTheChecker(t *testing.T) {
	const module = "github.com/patrickbrandao/udns-server/"
	// Without -buildvcs=false, the go command asks Git about a main package, and fails where Git does.
	cmd := exec.CommandContext(t.Context(), "go", "list", "-buildvcs=false", "-deps", module+"cmd/udns-server", module+"internal/api")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%v: %s", err, stderr.String())
	}
	packages := strings.Fields(string(out))
	if !slices.Contains(packages, module+"internal/api") || slices.ContainsFunc(packages, func(p string) bool {
		return strings.HasPrefix(p, module+"internal/api/contract")
	}) {
		t.Errorf("the product imports the checker, or the list is wrong: %v", packages)
	}
}
