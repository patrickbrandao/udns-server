package contract

import (
	"errors"
	"fmt"
	"maps"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// Credential is how somebody is known to the API.
type Credential int

// Credentials.
const (
	NoCredential Credential = iota
	SessionCredential
	TokenCredential
	AcmeTokenCredential // a token restricted to ACME challenges
)

// Actor is who asks for an operation.
type Actor struct {
	Credential Credential
	// TemporaryPassword: the session is of an account that has to change its password first.
	TemporaryPassword bool
	// Role, in a path that starts with /zones/{zone}, is the one in that zone, or None when the account, or
	// the token, does not see it. In the other paths, it is Administrator or anything less.
	Role Role
	// ManageKeys: token carries opt-in manage_keys capability (specs/020, D-0071).
	ManageKeys bool
	// ExportPrivateKeys: token carries opt-in export_private_keys capability (specs/020, D-0071).
	ExportPrivateKeys bool
	// Reauthenticated: web session recently confirmed password via POST /session/reauthenticate (specs/020, D-0071).
	Reauthenticated bool
	// RequireReauthForDownload: server enforces keys.require_reauth_for_download=true on private-key
	// export/download operations (default false per specs/025 §8.A, D-0074). Non-export operations
	// marked x-reauth-required (such as rotateMasterKey) always require web-session reauth.
	RequireReauthForDownload bool
}

// Refusal returns the status and the code that an operation answers to somebody who may not do it, or
// zero and "" when the role and the credential allow it. Whatever else is wrong in the request comes after.
func (o *Operation) Refusal(a Actor) (status int, code string) {
	inScoped := strings.HasPrefix(o.Path, "/zones/{zone}") ||
		strings.HasPrefix(o.Path, "/record-groups/{group}") ||
		strings.HasPrefix(o.Path, "/tree/zone/{zone}") ||
		strings.HasPrefix(o.Path, "/tree/group/{group}") ||
		(o.Path == "/tenants/{tenant}" && o.Method == http.MethodGet)
	switch {
	case o.MinimumRole == None:
		return 0, ""
	case a.Credential == NoCredential:
		return http.StatusUnauthorized, "authentication_required"
	case a.Credential == SessionCredential && a.TemporaryPassword && !o.TemporaryPassword:
		return http.StatusForbidden, "password_change_required"
	case a.Credential == SessionCredential && !o.Session,
		a.Credential == TokenCredential && !o.Token,
		a.Credential == AcmeTokenCredential && !o.AcmeToken:
		return http.StatusForbidden, "credential_not_accepted"
	case o.MinimumRole == Any, o.MinimumRole == Viewer && !inScoped: // list of zones, groups, or tenants visible to caller
		return 0, ""
	case inScoped && slices.Index(roles, a.Role) < slices.Index(roles, Viewer):
		return http.StatusNotFound, "not_found"
	case slices.Index(roles, a.Role) < slices.Index(roles, o.MinimumRole):
		return http.StatusForbidden, "forbidden"
	case a.Credential == TokenCredential && o.ManageKeys && !a.ManageKeys:
		return http.StatusForbidden, "forbidden"
	case a.Credential == TokenCredential && o.ExportPrivateKeys && !a.ExportPrivateKeys:
		return http.StatusForbidden, "forbidden"
	case a.Credential == SessionCredential && o.ReauthRequired && (!o.ExportPrivateKeys || a.RequireReauthForDownload) && !a.Reauthenticated:
		return http.StatusForbidden, "reauth_required"
	}
	return 0, ""
}

// Find returns the operation of a request, given its method and the escaped path of its address
// (url.URL.EscapedPath), or nil when the contract has none.
func (c *Contract) Find(method, escapedPath string) *Operation {
	path, ok := strings.CutPrefix(escapedPath, c.base)
	if !ok {
		return nil
	}
	parts := strings.Split(path, "/")
	for _, o := range c.Operations {
		names := strings.Split(o.Path, "/")
		if o.Method == method && slices.EqualFunc(names, parts, func(name, part string) bool {
			return name == part || strings.HasPrefix(name, "{") && part != ""
		}) {
			return o
		}
	}
	return nil
}

// Exchange is a request and its answer.
type Exchange struct {
	// Query is the one of the request, and RequestBody its body. Both are checked only when the answer is a
	// success: a server must not accept what the contract does not.
	Query       url.Values
	RequestBody []byte
	// Secrets are the texts that the answer must not have, besides the ones that the contract marks
	// as secret in RequestBody: the token of the request, for instance.
	Secrets []string

	Status int
	Header http.Header
	Body   []byte
}

// Check says in what an exchange does not follow the contract.
func (c *Contract) Check(o *Operation, x Exchange) error {
	r := o.responses[x.Status]
	if r == nil {
		return fmt.Errorf("%s %s: the contract has no answer %d", o.Method, o.Path, x.Status)
	}
	if err := c.checkAnswer(o, r, x); err != nil {
		return fmt.Errorf("%s %s: answer %d: %w", o.Method, o.Path, x.Status, err)
	}
	return nil
}

// CheckUnrouted does the same for a request that has no operation in the contract (see Find).
func (c *Contract) CheckUnrouted(x Exchange) error {
	r := c.unrouted[x.Status]
	if r == nil {
		return fmt.Errorf("what is not in the contract gets 404 or 405, and not %d", x.Status)
	}
	if err := c.checkAnswer(nil, r, x); err != nil {
		return fmt.Errorf("answer %d to what is not in the contract: %w", x.Status, err)
	}
	return nil
}

func (c *Contract) checkAnswer(o *Operation, r *response, x Exchange) error {
	var body any
	if r.content == nil {
		if len(x.Body) > 0 {
			return errors.New("it has a body")
		}
	} else {
		var err error
		if body, err = readBody(r, x); err != nil {
			return err
		}
	}
	for _, name := range slices.Sorted(maps.Keys(r.headers)) {
		if err := checkHeader(r.headers[name], name, x.Header); err != nil {
			return err
		}
	}
	if err := checkTag(r, x, body); err != nil {
		return err
	}
	if x.Status >= http.StatusBadRequest {
		if err := c.checkProblem(r, x.Status, body, "body"); err != nil {
			return err
		}
	} else if err := o.checkAccepted(x); err != nil {
		return err
	}
	return checkSecrets(o, x, body)
}

// checkTag checks that ETag has the version of the body, or, in the result of an edit, its content_version:
// the version of the sets of a batch is the one of the batch. For certificate bundles and status endpoints,
// ETag may match the body's bundle etag field.
func checkTag(r *response, x Exchange, body any) error {
	if r.headers["ETag"] == nil {
		return nil
	}
	fields, _ := body.(map[string]any)
	tag := x.Header.Get("ETag")
	if tag == "" {
		return nil
	}
	if etagVal, ok := fields["etag"].(string); ok && etagVal != "" && (tag == etagVal || tag == fmt.Sprintf("%q", etagVal)) {
		return nil
	}
	version, ok := fields["version"]
	if !ok {
		version, ok = fields["content_version"]
	}
	if ok && tag != fmt.Sprintf("%q", version) {
		return fmt.Errorf("ETag is %s, and not the version of the body", tag)
	}
	return nil
}

func readBody(r *response, x Exchange) (any, error) {
	if x.Status < http.StatusBadRequest && len(r.mediaTypes) > 0 {
		got, _, err := mime.ParseMediaType(x.Header.Get("Content-Type"))
		if err != nil || !slices.Contains(r.mediaTypes, got) {
			return nil, fmt.Errorf("Content-Type is %q, and not one of %v", x.Header.Get("Content-Type"), r.mediaTypes)
		}
		return string(x.Body), nil
	}
	want := jsonType
	if x.Status >= http.StatusBadRequest {
		want = problemType
	}
	if got, _, err := mime.ParseMediaType(x.Header.Get("Content-Type")); err != nil || got != want {
		return nil, fmt.Errorf("Content-Type is %q, and not %s", x.Header.Get("Content-Type"), want)
	}
	body, err := decode(x.Body)
	if err != nil {
		return nil, fmt.Errorf("the body is not JSON: %w", err)
	}
	return body, r.content.check(body, "body")
}

func checkHeader(p *parameter, name string, header http.Header) error {
	values := header.Values(name)
	switch {
	case len(values) == 0 && p.required:
		return fmt.Errorf("the header %s is missing", name)
	case len(values) == 0:
		return nil
	case len(values) > 1:
		return fmt.Errorf("the header %s is repeated", name)
	}
	return p.schema.checkText(values[0], name)
}

// checkText checks a value that came as text, in a header or in an address.
func (s *schema) checkText(text, at string) error {
	if slices.Contains(s.kinds, "integer") || slices.Contains(s.kinds, "boolean") {
		v, err := decode([]byte(text))
		if err != nil || kindOf(v) == "string" {
			return fmt.Errorf("%s: is not %s", at, strings.Join(s.kinds, " or "))
		}
		return s.check(v, at)
	}
	return s.check(text, at)
}

// checkAccepted checks a request that the server accepted.
func (o *Operation) checkAccepted(x Exchange) error {
	for _, name := range slices.Sorted(maps.Keys(x.Query)) {
		p := o.parameters["query "+name]
		if p == nil || len(x.Query[name]) != 1 {
			return fmt.Errorf("the server accepted the parameter %s, which is repeated or not in the contract", name)
		}
		if err := p.schema.checkText(x.Query[name][0], name); err != nil {
			return fmt.Errorf("the server accepted a parameter that the contract does not: %w", err)
		}
	}
	if o.request == nil {
		return nil
	}
	body, err := decode(x.RequestBody)
	if err == nil {
		err = o.request.check(body, "request body")
	}
	if err != nil {
		return fmt.Errorf("the server accepted a body that the contract does not: %w", err)
	}
	return nil
}

// shortest is the length of the shortest secret that is looked for: a shorter one may be part of any text.
const shortest = 6

// checkSecrets looks for the secrets of the request in the answer.
func checkSecrets(o *Operation, x Exchange, body any) error {
	secrets := slices.Clone(x.Secrets)
	// createTsigKey and rotateTsigKey intentionally return the key's Base64 secret in their 2xx response
	// even when the caller imported a secret; all errors (>= 400), all other operations, and all x.Secrets
	// (such as Bearer tokens or passwords) are still strictly checked.
	allowTSIGEcho := x.Status < http.StatusBadRequest && o != nil && o.showSecret &&
		(o.ID == "createTsigKey" || o.ID == "rotateTsigKey")
	if o != nil && o.request != nil && !allowTSIGEcho {
		if sent, err := decode(x.RequestBody); err == nil {
			secrets = append(secrets, o.request.secrets(sent)...)
		}
	}
	texts := textsOf(body)
	for name, values := range x.Header {
		texts = append(append(texts, name), values...)
	}
	for _, secret := range secrets {
		if len(secret) >= shortest && slices.ContainsFunc(texts, func(text string) bool { return strings.Contains(text, secret) }) {
			return errors.New("it repeats a secret of the request")
		}
	}
	return nil
}

// textsOf returns every text of a value, names of fields included.
func textsOf(v any) []string {
	switch v := v.(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, item := range v {
			out = append(out, textsOf(item)...)
		}
		return out
	case map[string]any:
		var out []string
		for name, item := range v {
			out = append(append(out, name), textsOf(item)...)
		}
		return out
	}
	return nil
}
