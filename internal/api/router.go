package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/auth/rules"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	basePath = "/api/v1"

	// maxBody is the default limit of specs/009. Smaller caps apply to routes that never carry large payloads:
	// maxTLSABody (128 KiB) for PEM-to-TLSA conversion (whose PEM field is capped at 64 KiB) and maxSignIn
	// (32 KiB) for sign-in, own-password changes and token creation.
	maxBody     = 1 << 20
	maxTLSABody = 128 << 10
	maxSignIn   = 32 << 10

	// bodyReadChunk is the incremental block size used when charging body memory budgets as bytes arrive.
	bodyReadChunk = 16 << 10

	// signInReadTime is the shorter body read deadline for unauthenticated sign-in requests (maxSignIn = 32 KiB).
	signInReadTime = 5 * time.Second

	// requestTime bounds the whole work of a request, with the reading of its body (readTime).
	requestTime = 50 * time.Second
)

// credentials are the ones that an operation takes.
type credentials uint8

const (
	// sessionOrToken: a token restricted to ACME challenges is not accepted.
	sessionOrToken credentials = iota
	// sessionOnly: also what changes who has access, so that a token that leaks leaves nothing behind (D-0053).
	sessionOnly
	// anyCredential: also a token restricted to ACME challenges. The handler checks each set of records.
	anyCredential
	// noCredential: the operation is open, and a credential that comes with it is not even looked at.
	noCredential
)

// precondition is what an operation asks of If-Match and If-None-Match.
type precondition uint8

const (
	noVersion       precondition = iota
	needsVersion                 // If-Match
	versionOrNew                 // If-Match, or If-None-Match: * to create
	unlessDryRun                 // If-Match, except with dry_run=true
	optionalVersion              // If-Match optional; enforced when supplied
)

// route is an operation of the contract.
type route struct {
	method string
	// path has the names of its parameters in braces. One that begins with /zones/{zone} is of a zone: the base
	// answers 404 for the zones that the caller does not see.
	path string
	// role is the least one: in the zone, or of the whole server. "" is any account.
	role auth.Role
	// action optionally selects a fine-grained F19 auth.Action checked in findZone / findRecordGroup.
	action auth.Action
	// tenantAdminAllowed permits tenant_admin accounts past the pre-query global-admin gate
	// so handlers can enforce strict tenant-scoped access (specs/022 §2, D-0070).
	tenantAdminAllowed bool
	// rulesAllowed permits tokens with granular Scope.Rules into the handler so per-record
	// certificate and managed-key self-service authorization runs against those rules (specs/025 §3.B).
	rulesAllowed bool
	// handlerAuth defers the zone role/capability check from findZone to the handler itself so
	// zone_admin, self-service record editors, and viewer download tokens can be evaluated accurately.
	handlerAuth bool
	credentials credentials
	// temporary: open to a session whose password has to be changed.
	temporary bool
	// quiet: asked by the page by itself, so it does not keep the session alive.
	quiet bool
	// signIn: the body has a credential, so it is as protected as one.
	signIn  bool
	query   []string
	version precondition
	body    int64 // the most bytes of the body; zero for no body at all
	handle  func(*request) (reply, error)

	segments []string
}

func (t *route) write() bool { return t.method != http.MethodGet }

func (t *route) ofZone() bool {
	return t.path == "/zones/{zone}" || strings.HasPrefix(t.path, "/zones/{zone}/") || t.path == "/tree/zone/{zone}"
}

func (t *route) ofRecordGroup() bool {
	return t.path == "/record-groups" || strings.HasPrefix(t.path, "/record-groups/")
}

func (t *route) ofRecordGroupItem() bool {
	return t.path == "/record-groups/{group}" || strings.HasPrefix(t.path, "/record-groups/{group}/") || t.path == "/tree/group/{group}"
}

func (t *route) ofTenantItem() bool {
	return t.path == "/tenants/{tenant}" && t.method == http.MethodGet
}

func (t *route) ofKeys() bool {
	return t.path == "/keys" || strings.HasPrefix(t.path, "/keys/")
}

func (t *route) ofNavigation() bool {
	return t.path == "/tree" || strings.HasPrefix(t.path, "/tree/") || t.path == "/search/records"
}

// keyFlags returns whether the route's auth action requires opt-in manage_keys,
// export_private_keys, or recent web-session reauthentication (specs/020, D-0071).
func (t *route) keyFlags() (manageKeys, exportPrivateKeys, reauthRequired bool) {
	switch t.action {
	case auth.ManageDNSSECKeys, auth.ManageTSIGKeys, auth.ManageServerTLS, auth.ManageSystemKeys:
		return true, false, false
	case auth.RotateMasterKey:
		return true, false, true
	case auth.ExportDNSSECKey, auth.ExportTSIGKey, auth.ExportTLSKey:
		return false, true, true
	default:
		return false, false, false
	}
}

// request is a request on its way through the base. A handler finds in it only what was checked.
type request struct {
	// Never replaced: the goroutines of the database go on reading it for a while.
	context.Context

	http        *http.Request
	w           http.ResponseWriter
	route       *route
	matchedPath string // route template path when the path matched another method (405)
	client      client
	key         rateKey
	// params has the values of the parameters of the path, in order.
	params []string
	query  url.Values
	body   []byte

	// caller and identity are zero in an operation without credentials.
	caller        *auth.Caller
	identity      auth.Identity
	tokenID       string // non-secret 16-char token ID when authenticated via Bearer token, for security audit logs
	accessAccount string // set by POST /session on successful sign-in for access_log
	// zone, view, and role are the ones of an operation on a zone.
	zone dns.Name
	view string
	role auth.Role

	// base is the version of If-Match; zero with create, which is If-None-Match: *.
	// ifMatch holds the unquoted EntityTag text of If-Match (also used for non-Version ETags like ServerSwitch).
	base    store.Version
	ifMatch string
	create  bool
	// dryRun is the parameter dry_run: only say what would happen.
	dryRun bool

	// rateDone and bodyFree hold the active rate-limiter slot and body memory budget until
	// ServeHTTP finishes writing the response and recording debug logs.
	rateDone func()
	bodyFree func()

	// keyAudited and optional safe key audit metadata ensure every private-key lifecycle or export
	// request emits exactly one keySecurityAudit event (including refusals and failures) without
	// ever reading or logging secret material or passphrases (specs/020 §6.4).
	keyAudited bool
	keyAction  string
	keyTarget  string
	keyID      string
	keyFormat  string
	keyMode    string
}

func (r *request) release() {
	if r.bodyFree != nil {
		r.bodyFree()
		r.bodyFree = nil
	}
	if r.rateDone != nil {
		r.rateDone()
		r.rateDone = nil
	}
}

// reply is an answer without error.
type reply struct {
	status int // zero is 200
	body   any // nil for none
	// version or etag goes in ETag, unless empty/zero.
	version     store.Version
	etag        string
	cookie      *http.Cookie
	contentType string // defaults to application/json when empty
	disposition string // optional Content-Disposition header
	noCache     bool   // sets Pragma: no-cache in addition to Cache-Control: no-store on secret responses
}

// find returns the route of a request and the values of its parameters. The path is compared as it came, without
// any correction: a proxy and this server must not read different things in it.
func (a *API) find(method, escapedPath string) (*route, []string, string, *problem) {
	path, ok := strings.CutPrefix(escapedPath, basePath+"/")
	if !ok {
		return nil, nil, "", newProblem("route_not_found", "The API has no such path in this version.")
	}
	parts := strings.Split(path, "/")
	var allowed []string
	matchedPath := ""
	for i := range a.routes {
		t := &a.routes[i]
		params, match := t.match(parts)
		if !match {
			continue
		}
		if t.method == method {
			return t, params, t.path, nil
		}
		if matchedPath == "" {
			matchedPath = t.path
		}
		allowed = append(allowed, t.method)
	}
	if allowed == nil {
		return nil, nil, "", newProblem("route_not_found", "The API has no such path in this version.")
	}
	slices.Sort(allowed)
	p := newProblem("method_not_allowed", "This path does not take this method.")
	p.allow = strings.Join(allowed, ", ")
	return nil, nil, matchedPath, p
}

func (t *route) match(parts []string) (params []string, ok bool) {
	if len(parts) != len(t.segments) {
		return nil, false
	}
	for i, segment := range t.segments {
		if segment[0] != '{' {
			if parts[i] != segment {
				return nil, false
			}
			continue
		}
		value, err := url.PathUnescape(parts[i])
		if err != nil || value == "" {
			return nil, false
		}
		params = append(params, value)
	}
	return params, true
}

// ServeHTTP answers a request.
func (a *API) ServeHTTP(w http.ResponseWriter, h *http.Request) {
	if a.DoH != nil && h.URL.EscapedPath() == dohPath {
		a.ServeDoH(w, h)
		return
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(h.Context(), requestTime)
	defer cancel()
	r := &request{Context: ctx, http: h, w: w, client: clientOf(h, *a.proxies.Load())}
	defer r.release()
	answer, quiet, err := a.protect(r) //nolint:contextcheck // a request is a context itself
	var p *problem
	if err != nil {
		p = problemOf(err, r.route != nil && r.route.write())
		// Nobody but the client knows this route: it says which credential was not good.
		if _, ok := bearerOf(h); ok && p.code == "authentication_required" {
			p.code, p.detail = "invalid_token", "The token is not valid."
		}
		a.auditKeyFailure(r, p) //nolint:contextcheck // a request is a context itself
	}
	status, data := a.write(w, r, answer, p)
	if isSensitiveDebugRoute(r) {
		defer clear(data)
	}
	took := time.Since(start)
	a.counts.add(status)
	if !quiet {
		a.record(r, status, p, took)
		a.recordAccess(r, status) //nolint:contextcheck // access_log batches persist asynchronously after the request completes
		a.recordDebug(ctx, r, status, w.Header(), data, took)
	}
}

// protect runs serve, and turns a panic into an error: one defect does not end the process.
func (a *API) protect(r *request) (answer reply, quiet bool, err error) {
	defer func() {
		if v := recover(); v != nil {
			// The value of a panic may have anything in it. The one of the runtime has only indexes and types.
			cause := fmt.Errorf("panic of type %T", v)
			if e, ok := v.(runtime.Error); ok {
				cause = fmt.Errorf("panic: %w", e)
			}
			a.Logger.Error("defect in a request", ulog.String("route", r.name()), ulog.Err(cause), ulog.String("stack", string(debug.Stack())))
			answer, quiet, err = reply{}, false, cause
		}
	}()
	return a.serve(r)
}

// serve checks a request, in the order of the contract, and then has it done. quiet is for a request that is not
// worth a record.
func (a *API) serve(r *request) (answer reply, quiet bool, err error) {
	t, params, matchedPath, p := a.find(r.http.Method, r.http.URL.EscapedPath())
	r.matchedPath = matchedPath
	if p != nil {
		// It costs nothing, and the contract has no other answer for it. Only its records are limited.
		v := a.rate.begin(addressKey(r.client.address))
		if v.done != nil {
			r.rateDone = v.done
		}
		return reply{}, v.done == nil && !v.first, p
	}
	r.route, r.params = t, params
	err = a.authenticate(r)

	key := addressKey(r.client.address)
	if r.caller != nil {
		_, value := credentialOf(r.http)
		key = credentialKey(value.Reveal())
	}
	r.key = key
	v := a.rate.begin(key)
	switch {
	case v.done == nil && v.wait == 0:
		return reply{}, !v.first, newProblem("overloaded", "Too many requests of this client are in progress.")
	case v.done == nil:
		p := newProblem("rate_limited", "More than 20 requests in a second.")
		p.wait = v.wait
		return reply{}, !v.first, p
	}
	r.rateDone = v.done
	if err != nil {
		return reply{}, false, err
	}

	for _, check := range []func(*request) error{a.authorize, readParameters, readVersion} {
		if err := check(r); err != nil {
			return reply{}, false, err
		}
	}
	free, err := a.readBody(r)
	if err != nil {
		return reply{}, false, err
	}
	r.bodyFree = free
	if isSensitiveDebugRoute(r) {
		defer clear(r.body)
	}
	answer, err = t.handle(r)
	return answer, false, err
}

// sessionCookie has the prefix that makes the browser refuse it without Secure, or from another host.
const sessionCookie = "__Host-udns-session"

type credentialKind uint8

const (
	nothing credentialKind = iota
	session
	token
)

// credentialOf returns the credential of a request. A token, which somebody put there on purpose, comes before
// the cookie, which the browser puts in everything. Another scheme in Authorization is not for this server: some
// proxies ask for a password of their own.
func credentialOf(h *http.Request) (credentialKind, config.Secret) {
	if value, ok := bearerOf(h); ok {
		return token, config.NewSecret(value)
	}
	cookies := h.CookiesNamed(sessionCookie)
	switch len(cookies) {
	case 0:
		return nothing, config.Secret{}
	case 1:
		return session, config.NewSecret(cookies[0].Value)
	}
	// No browser sends two with this prefix: neither is worth a look.
	return session, config.Secret{}
}

// bearerOf returns the token of Authorization, which may be empty, and whether there is one.
func bearerOf(h *http.Request) (value string, ok bool) {
	scheme, value, _ := strings.Cut(h.Header.Get("Authorization"), " ")
	return strings.TrimSpace(value), strings.EqualFold(scheme, "Bearer")
}

// extractTokenID returns the public 16-character token identifier from a Bearer token
// ("udns_<16-hex-id>_<64-hex-secret>"), or "" if the format does not match. It never returns
// any bytes of the secret portion.
func extractTokenID(raw string) string {
	const prefix = "udns_"
	const idLen = 16
	const totalLen = len(prefix) + idLen + 1 + 64
	if len(raw) != totalLen || !strings.HasPrefix(raw, prefix) || raw[len(prefix)+idLen] != '_' {
		return ""
	}
	return raw[len(prefix) : len(prefix)+idLen]
}

// authenticate finds out who makes a request.
func (a *API) authenticate(r *request) error {
	if len(r.http.Header["Authorization"]) > 1 {
		return malformed("The header Authorization is repeated.")
	}
	kind, value := credentialOf(r.http)
	open := r.route.credentials == noCredential
	if !r.client.secure && (r.route.signIn || !open && kind != nothing) {
		return newProblem("insecure_connection", "Passwords, sessions and tokens are only accepted over HTTPS. "+
			"If this one went through a network, change it.")
	}
	if open {
		return nil
	}
	if kind == nothing {
		return newProblem("authentication_required", "Sign in, or send a token.")
	}
	if a.waiting() {
		return noData()
	}
	caller, err := a.callerOf(r, kind, value)
	if err != nil {
		return err
	}
	identity, err := caller.Identity(r)
	if err != nil {
		return err
	}
	r.caller, r.identity = caller, identity
	if kind == token {
		r.tokenID = extractTokenID(value.Reveal())
	}
	return checkAccount(r)
}

// checkAccount verifies that a session belongs to the account named in X-UDNS-Account, when sent.
// The header is optional, ignored with a token, and never counts as a credential.
func checkAccount(r *request) error {
	if !r.identity.Session {
		return nil
	}
	values := r.http.Header["X-Udns-Account"]
	if len(values) == 0 {
		return nil
	}
	if len(values) > 1 {
		return malformed("The header X-UDNS-Account is repeated.")
	}
	text, err := url.PathUnescape(values[0])
	if err != nil || !utf8.ValidString(text) {
		return malformed("The header X-UDNS-Account cannot be read.")
	}
	want := rules.Fold(text)
	if want == "" {
		return malformed("The header X-UDNS-Account is empty.")
	}
	if want != r.identity.Account.Name {
		return newProblem("wrong_account", "Your session belongs to another account. Sign in again.")
	}
	return nil
}

func (a *API) callerOf(r *request, kind credentialKind, value config.Secret) (*auth.Caller, error) {
	switch {
	case kind == token:
		return a.Auth.Token(r, value, store.SourceAPI)
	case r.route.quiet:
		return a.Auth.PeekSession(r, value)
	}
	return a.Auth.Session(r, value)
}

// noData is the answer of a server that waits for its first copy of the data.
func noData() *problem {
	p := newProblem("not_ready", "This server has no data yet: it waits for the first copy from the other servers of the group.")
	p.wait = 10 * time.Second
	return p
}

// authorize checks whether who makes the request may do it.
func (a *API) authorize(r *request) error {
	t := r.route
	// The session of a browser goes also in what another site makes it send. That site cannot add this header.
	if t.write() && (t.credentials == noCredential || r.identity.Session) && !slices.Equal(r.http.Header["X-Udns-Request"], []string{"web"}) {
		return newProblem("forged_request", "A change from a page needs the header X-UDNS-Request: web.")
	}
	if t.credentials == noCredential {
		return nil
	}
	if r.identity.Session && r.identity.Account.MustChangePassword && !t.temporary {
		return auth.ErrPasswordChange
	}
	switch {
	case t.credentials == sessionOnly && !r.identity.Session:
		return newProblem("credential_not_accepted", "No token does this. Sign in, and use the session.")
	case t.credentials == sessionOrToken && r.identity.ACMEOnly:
		return newProblem("credential_not_accepted", "A token restricted to ACME challenges does not do this.")
	case t.credentials == sessionOrToken && (t.ofZone() || t.ofRecordGroup() || t.ofKeys() || t.ofNavigation()) && r.identity.HasRules && !t.rulesAllowed:
		return newProblem("forbidden", "A token restricted by granular rules cannot perform this operation.")
	}
	if t.ofZone() {
		return a.findZone(r)
	}
	if t.ofRecordGroupItem() {
		return a.findRecordGroup(r)
	}
	if t.ofRecordGroup() {
		if t.role == auth.Viewer {
			return r.caller.Check(r, auth.Request{Action: auth.ReadRecordGroup})
		}
		if t.tenantAdminAllowed {
			ok, err := r.caller.IsAnyTenantAdmin(r)
			if err != nil {
				return err
			}
			if ok {
				return nil
			}
		}
		return r.caller.Check(r, auth.Request{Action: auth.ManageRecordGroup})
	}
	if t.ofTenantItem() {
		if r.identity.HasRules {
			return newProblem("forbidden", "A token restricted by granular rules cannot perform this operation.")
		}
		slug := r.params[0]
		if !store.ValidTenantSlug(slug) {
			return notFound()
		}
		if _, _, err := a.Auth.Tenant(r, r.caller, slug); err != nil {
			return err
		}
		return nil
	}
	if t.action != 0 {
		return r.caller.Check(r, auth.Request{Action: t.action})
	}
	// Each one sees the list of its own zones or tenants: anybody who signed in has the role of viewer, for that.
	if t.role == "" || t.role == auth.Viewer {
		return nil
	}
	if t.tenantAdminAllowed {
		ok, err := r.caller.IsAnyTenantAdmin(r)
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
	}
	return r.caller.Check(r, auth.Request{Action: auth.ManageServer})
}

// findRecordGroup checks anti-oracle group visibility (404 when hidden or missing) and required group action.
func (a *API) findRecordGroup(r *request) error {
	group := r.params[0]
	if !dns.ValidRecordGroupName(group) {
		return notFound()
	}
	if err := r.caller.Check(r, auth.Request{Action: auth.ReadRecordGroup, Group: group}); err != nil {
		return err
	}
	if _, ok := a.Store.RecordGroup(group); !ok {
		return notFound()
	}
	switch r.route.action {
	case auth.EditRecordGroup, auth.ManageRecordGroup:
		return r.caller.Check(r, auth.Request{Action: r.route.action, Group: group})
	}
	if r.route.role == auth.Editor {
		ok, err := r.caller.HasAnyZoneRole(r, auth.Editor)
		if err != nil {
			return err
		}
		if !ok {
			return auth.ErrForbidden
		}
	}
	return nil
}

// findZone finds the zone of the path, which is the first parameter. One that does not exist, one that the caller
// does not see and what could not be the name of one have the same answer, also when the role would not be enough.
func (a *API) findZone(r *request) error {
	zone, err := dns.ParseName(r.params[0])
	if err != nil {
		return notFound()
	}
	role, err := r.caller.Role(r, zone)
	if err != nil {
		return err
	}
	if role == "" {
		return notFound()
	}
	if _, err := a.Store.Item(r, store.ZoneKey(zone)); err != nil {
		return err
	}
	if role != auth.Administrator {
		views, err := a.Store.ListViews(r, zone)
		if err != nil {
			return err
		}
		visible, _, _, _, err := r.caller.ZoneSummary(r, zone, viewNamesOf(views))
		if err != nil {
			return err
		}
		if !visible {
			return notFound()
		}
	}
	switch {
	case r.route.action != 0:
		if err := r.caller.Check(r, auth.Request{Action: r.route.action, Zone: zone}); err != nil {
			return err
		}
	case r.route.handlerAuth:
		// Pre-query gate for F23 certificate and managed-key routes (specs/009, specs/025 §8.B):
		// verify authorization before parameter validation so forbidden callers always receive 403
		// rather than 400 malformed_request.
		zLower := zone.Lower()
		isDownload := strings.HasSuffix(r.route.path, "/bundle") ||
			strings.HasSuffix(r.route.path, "/private") ||
			strings.HasSuffix(r.route.path, "/export")
		switch {
		case strings.HasPrefix(r.route.path, "/zones/{zone}/certificate/"), r.route.path == "/zones/{zone}/certificate":
			// Zone-wide default certificate shortcut: self-service never applies here.
			if isDownload {
				if err := r.caller.CanDownloadZoneCertificate(r, zLower, store.DefaultZoneCertID); err != nil {
					return err
				}
			} else if err := r.caller.CanManageZoneCertificate(r, zLower); err != nil {
				return err
			}
		case strings.HasPrefix(r.route.path, "/zones/{zone}/certificates/{cert}"):
			certID := strings.ToLower(strings.TrimSuffix(r.params[1], "."))
			rec, gerr := a.Store.GetZoneCertificate(r, zLower, certID)
			if gerr == nil && rec.Data.Scope == store.ZoneCertScopeRecord {
				if isDownload {
					if err := a.checkCanDownloadCert(r, zLower, rec); err != nil {
						return err
					}
				} else if err := a.checkCanManageCert(r, zLower, rec); err != nil {
					return err
				}
			} else if errors.Is(gerr, store.ErrNotFound) && r.route.path == "/zones/{zone}/certificates/{cert}/upload" && certID != store.DefaultZoneCertID {
				if err := r.caller.CanManageRecordCertificate(r, zLower, parseOwnerFQDN(certID), a.isZoneDNS01Enabled(r, zLower)); err != nil {
					return err
				}
			} else if isDownload {
				if err := r.caller.CanDownloadZoneCertificate(r, zLower, certID); err != nil {
					return err
				}
			} else if err := r.caller.CanManageZoneCertificate(r, zLower); err != nil {
				return err
			}
		case strings.HasPrefix(r.route.path, "/zones/{zone}/keys/{key}"):
			keyID := strings.ToLower(strings.TrimSpace(r.params[1]))
			var ownerFQDN dns.Name
			if rec, gerr := a.Store.GetManagedKey(r, zLower, keyID); gerr == nil {
				ownerFQDN = parseOwnerFQDN(rec.Data.OwnerRecord)
			}
			dns01 := a.isZoneDNS01Enabled(r, zLower)
			if isDownload {
				if err := r.caller.CanDownloadZoneManagedKey(r, zLower, keyID, ownerFQDN, dns01); err != nil {
					return err
				}
			} else if err := r.caller.CanManageZoneManagedKey(r, zLower, keyID, ownerFQDN, dns01); err != nil {
				return err
			}
		default:
			// POST /zones/{zone}/certificates and POST /zones/{zone}/keys:
			// if dns01_enabled is off, self-service cannot apply so require zone-level manage permission now.
			if !a.isZoneDNS01Enabled(r, zLower) {
				if err := r.caller.CanManageZoneCertificate(r, zLower); err != nil {
					return err
				}
			}
		}
	case !role.AtLeast(r.route.role):
		return newProblem("forbidden", "Your role in this zone does not allow this.")
	}
	r.zone, r.role = zone.Lower(), role
	return nil
}

// readParameters reads the query. What is not in the contract is refused, so that a mistake in the name of a filter
// does not pass for a list without it.
func readParameters(r *request) error {
	query, err := url.ParseQuery(r.http.URL.RawQuery)
	if err != nil {
		return malformed("The parameters of the address cannot be read.")
	}
	for name, values := range query {
		if !slices.Contains(r.route.query, name) {
			if len(r.route.query) == 0 {
				return malformed("This path takes no parameters in the address.")
			}
			return malformed("There is an unknown parameter in the address. This path takes: " + strings.Join(r.route.query, ", ") + ".")
		}
		if len(values) > 1 {
			return malformed("The parameter " + name + " is repeated.")
		}
	}
	r.query = query
	dry, err := r.flag("dry_run")
	r.dryRun = dry != nil && *dry
	return err
}

// flag returns a parameter that is true or false, or nil when it is not there.
func (r *request) flag(name string) (*bool, error) {
	value := false
	switch {
	case !r.query.Has(name):
		return nil, nil //nolint:nilnil // it is not an error, nor false
	case r.query.Get(name) == "true":
		value = true
	case r.query.Get(name) != "false":
		return nil, malformed("The parameter " + name + " must be true or false.")
	}
	return &value, nil
}

// readVersion reads If-Match and If-None-Match.
func readVersion(r *request) error {
	match, none := r.http.Header["If-Match"], r.http.Header["If-None-Match"]
	if r.route.version == noVersion || r.route.version == unlessDryRun && r.dryRun {
		return nil
	}
	if r.route.version == optionalVersion {
		if len(match) == 0 {
			return nil
		}
		text, ok := unquote(match[0])
		if len(match) > 1 || !ok {
			return malformed("If-Match must be one version, in quotes.")
		}
		r.ifMatch = text
		r.base = versionOf(text)
		return nil
	}
	if r.route.version == versionOrNew && len(none) > 0 {
		if len(match) > 0 || len(none) > 1 || strings.TrimSpace(none[0]) != "*" {
			return malformed("If-None-Match must be *, and without If-Match.")
		}
		r.create = true
		return nil
	}
	if len(match) == 0 {
		return newProblem("version_required", "Send the version that you read in If-Match.")
	}
	text, ok := unquote(match[0])
	if len(match) > 1 || !ok {
		return malformed("If-Match must be one version, in quotes.")
	}
	r.ifMatch = text
	r.base = versionOf(text)
	return nil
}

// versionOf returns the version that a text of the form of the contract says.
func versionOf(text string) store.Version {
	v, err := store.ParseVersion(text)
	if err != nil || v.IsZero() {
		// A version of something else, such as another server: it is of no item. Never zero, which creates.
		return store.Version{Server: math.MaxUint64}
	}
	return v
}

// unquote returns the text of an entity tag of the contract.
func unquote(tag string) (string, bool) {
	tag = strings.TrimSpace(tag)
	if len(tag) < 3 || tag[0] != '"' || tag[len(tag)-1] != '"' {
		return "", false
	}
	text := tag[1 : len(tag)-1]
	return text, isVersion(text)
}

// isVersion reports whether a text has the form of a version in the contract.
func isVersion(text string) bool {
	return text != "" && len(text) <= 64 && strings.IndexFunc(text, func(c rune) bool {
		return (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && c != '-' && c != '_'
	}) < 0
}

func (a *API) bodyReadTimeout(t *route) time.Duration {
	if a.readTimeout > 0 {
		return a.readTimeout
	}
	if t != nil && t.signIn {
		return signInReadTime
	}
	return readTime
}

func (a *API) bodyWriteTimeout(r *http.Request) time.Duration {
	if a.writeTimeout > 0 {
		return a.writeTimeout
	}
	if ListenerOverloaded(r) {
		return overloadWriteTime
	}
	return writeTime
}

// readBody reads the body, if the route has one. free gives back the memory that it takes.
func (a *API) readBody(r *request) (free func(), err error) {
	if r.w != nil {
		rc := http.NewResponseController(r.w)
		_ = rc.SetReadDeadline(time.Now().Add(a.bodyReadTimeout(r.route)))
		if r.http.ProtoMajor == 1 {
			defer func() { _ = rc.SetReadDeadline(time.Time{}) }()
		}
	}
	limit, length := r.route.body, r.http.ContentLength
	if limit == 0 {
		if length > 0 {
			return nil, malformed("This request has no body.")
		}
		// HTTP/3 (RFC 9114) and chunked requests without Content-Length arrive with ContentLength == -1
		// even when no body bytes are sent; probe 1 byte so empty bodies succeed while actual bodies fail.
		if length < 0 && r.http.Body != nil {
			var probe [1]byte
			n, err := r.http.Body.Read(probe[:])
			if n > 0 {
				return nil, malformed("This request has no body.")
			}
			if err != nil && !errors.Is(err, io.EOF) {
				return nil, malformed("The body did not arrive whole, or in time.")
			}
		}
		return func() {}, nil
	}
	kind, params, err := mime.ParseMediaType(r.http.Header.Get("Content-Type"))
	charset, encodings := params["charset"], r.http.Header["Content-Encoding"]
	if err != nil || len(r.http.Header["Content-Type"]) > 1 || kind != "application/json" ||
		charset != "" && !strings.EqualFold(charset, "utf-8") || len(encodings) > 0 {
		return nil, newProblem("unsupported_media_type", "Send the body as application/json, in UTF-8 and without compression.")
	}
	tooLarge := newProblem("body_too_large", fmt.Sprintf("The body has more than %d KB.", limit>>10))
	if length > limit {
		return nil, tooLarge
	}
	bodies := &a.bodies
	bodyKey := r.key
	if r.caller == nil {
		bodies = &a.anonymous
	} else if r.identity.Account.Name != "" {
		bodyKey = accountKey(r.identity.Account.Name)
	}
	var data bytes.Buffer
	var reserved int64
	release := func() {
		if reserved > 0 {
			bodies.release(bodyKey, reserved)
			reserved = 0
		}
	}
	if r.http.Body != nil {
		var buf [bodyReadChunk]byte
		for {
			want := min(int64(len(buf)), limit+1-int64(data.Len()))
			n, rerr := r.http.Body.Read(buf[:want])
			if n > 0 {
				if int64(data.Len())+int64(n) > limit {
					release()
					return nil, tooLarge
				}
				if !bodies.add(bodyKey, int64(n)) {
					release()
					return nil, newProblem("overloaded", "Too many requests are waiting. Try again in a few seconds.")
				}
				reserved += int64(n)
				_, _ = data.Write(buf[:n])
			}
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					break
				}
				release()
				return nil, malformed("The body did not arrive whole, or in time.")
			}
		}
	}
	r.body = data.Bytes()
	return release, nil
}

// headers are the ones of every answer. Nothing of the API is to be kept, shown as a page or used by another site.
var headers = map[string]string{
	"Cache-Control":                "no-store",
	"Content-Security-Policy":      "default-src 'none'; frame-ancestors 'none'",
	"Cross-Origin-Resource-Policy": "same-origin",
	"Referrer-Policy":              "no-referrer",
	"X-Content-Type-Options":       "nosniff",
	"X-Frame-Options":              "DENY",
}

// write writes an answer, or a problem when there is one, and returns its status and serialized body.
func (a *API) write(w http.ResponseWriter, r *request, answer reply, p *problem) (int, []byte) {
	header, status, body, kind := w.Header(), answer.status, answer.body, "application/json"
	if status == 0 {
		status = http.StatusOK
	}
	if p == nil && answer.contentType != "" {
		kind = answer.contentType
	}
	if p == nil && answer.disposition != "" {
		header.Set("Content-Disposition", answer.disposition)
	}
	if p != nil {
		status, body, kind = statuses[p.code], p.body(), "application/problem+json"
		if p.allow != "" {
			header.Set("Allow", p.allow)
		}
		switch status {
		case http.StatusUnauthorized:
			header.Set("WWW-Authenticate", "Bearer")
		case http.StatusTooManyRequests, http.StatusServiceUnavailable:
			seconds := int(math.Ceil(p.wait.Seconds()))
			header.Set("Retry-After", strconv.Itoa(min(max(seconds, 1), 3600)))
		}
	}
	var data []byte
	if raw, ok := body.([]byte); ok {
		data = raw
	} else if body != nil {
		var err error
		if data, err = json.Marshal(body); err != nil {
			a.Logger.Error("an answer could not be written", ulog.Err(err))
			status, kind = http.StatusInternalServerError, "application/problem+json"
			data = []byte(`{"type":"about:blank","title":"Internal Server Error","status":500,"code":"internal_error","detail":"The server failed."}`)
			answer = reply{}
		}
	}
	for name, value := range headers {
		header.Set(name, value)
	}
	if p == nil && answer.noCache {
		header.Set("Pragma", "no-cache")
	}
	if answer.cookie != nil {
		http.SetCookie(w, answer.cookie)
	}
	if answer.etag != "" {
		header.Set("ETag", strconv.Quote(answer.etag))
	} else if !answer.version.IsZero() {
		header.Set("ETag", strconv.Quote(answer.version.String()))
	}
	// A body that was not read is not waited for either.
	if r.http.ProtoMajor == 1 && r.http.ContentLength != 0 && r.body == nil {
		header.Set("Connection", "close")
		// Otherwise, net/http would read some of it after the answer, for as long as the client takes to send it.
		_ = http.NewResponseController(w).SetReadDeadline(time.Now())
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(a.bodyWriteTimeout(r.http)))
	if r.http.ProtoMajor == 1 {
		defer func() { _ = rc.SetWriteDeadline(time.Time{}) }()
	}
	if body != nil {
		header.Set("Content-Type", kind)
		header.Set("Content-Length", strconv.Itoa(len(data)))
	} else if status >= 200 && status != http.StatusNoContent && status != http.StatusNotModified {
		header.Set("Content-Length", "0")
	}
	w.WriteHeader(status)
	if len(data) > 0 {
		_, _ = w.Write(data) // nobody is there to be told
	}
	if r.http.ProtoMajor == 1 {
		_ = rc.Flush()
	}
	return status, data
}

// name returns the operation of a request, without the values that are in its path: in a path that is wrong they
// may be anything, also a token.
func (r *request) name() string {
	if r.route == nil {
		return ""
	}
	return r.route.method + " " + basePath + r.route.path
}

// record writes the record of a request (specs/014).
func (a *API) record(r *request, status int, p *problem, took time.Duration) {
	fields := []ulog.Field{
		ulog.IP("client", r.client.address), ulog.String("route", r.name()), ulog.Int("status", status),
		ulog.Duration("duration_ms", took),
	}
	if r.identity.Account.Name != "" {
		fields = append(fields, ulog.String("account", r.identity.Account.Name))
	}
	if !r.zone.IsRoot() {
		fields = append(fields, ulog.String("zone", nameText(r.zone)))
	}
	level := ulog.LevelInfo
	if p != nil {
		fields = append(fields, ulog.String("code", p.code))
		if status >= http.StatusInternalServerError && p.cause != nil && !errors.Is(p.cause, context.Canceled) {
			level = ulog.LevelError
			fields = append(fields, ulog.Err(p.cause))
		}
		if p.code == "not_enough_memory" { // the cause has the numbers, for who operates the server
			level = ulog.LevelWarn
			fields = append(fields, ulog.Err(p.cause))
		}
	} else if r.route.quiet {
		level = ulog.LevelDebug // every page asks for it every few seconds
	}
	a.Logger.Log(ulog.TypeService, level, "API request", fields...)
}
