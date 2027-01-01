package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/api/contract"
)

// pendingOperations lists future-phase OpenAPI operations not yet implemented.
// All 163 operations of openapi.yaml are now active in activeOperations.
var pendingOperations = map[string]string{}

// loadContractYAML reads openapi.yaml directly and parses it with internal/api/contract.
func loadContractYAML(path string) (*contract.Contract, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: contract path passed by test harness
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	jsonBytes, err := contract.FromYAML(raw)
	if err != nil {
		return nil, fmt.Errorf("convert %s to JSON: %w", path, err)
	}
	c, err := contract.Load(jsonBytes)
	if err != nil {
		return nil, fmt.Errorf("load contract %s: %w", path, err)
	}
	return c, nil
}

// checkCoverage verifies that every operation in openapi.yaml has a row in active (or is a known
// future-phase entry in pending), that no F2 operation is hidden in pending, and that no stale
// entry remains. A new route added to openapi.yaml without a matrix row always fails here.
func checkCoverage(c *contract.Contract, active map[string]opBuilder, pending map[string]string) error {
	var errs []string
	seen := make(map[string]bool, len(c.Operations))
	for _, o := range c.Operations {
		seen[o.ID] = true
		_, inActive := active[o.ID]
		phase, inPending := pending[o.ID]
		switch {
		case !inActive && !inPending:
			errs = append(errs, fmt.Sprintf("operation %s (%s %s, phase %s) in openapi.yaml has no row in the role matrix", o.ID, o.Method, o.Path, o.Phase))
		case inActive && inPending:
			errs = append(errs, fmt.Sprintf("operation %s (%s %s) is in both active matrix and pending list", o.ID, o.Method, o.Path))
		case inPending && (o.Phase == "F2" || o.Phase == "F3" || o.Phase == "F4"):
			errs = append(errs, fmt.Sprintf("operation %s (%s %s) is in phase %s and must have a row in the role matrix, not pending (%s)", o.ID, o.Method, o.Path, o.Phase, phase))
		}
	}
	for id := range active {
		if !seen[id] {
			errs = append(errs, fmt.Sprintf("active matrix entry %s does not exist in openapi.yaml", id))
		}
	}
	for id := range pending {
		if !seen[id] {
			errs = append(errs, fmt.Sprintf("pending entry %s does not exist in openapi.yaml", id))
		}
	}
	if len(errs) > 0 {
		slices.Sort(errs)
		return errors.New(strings.Join(errs, "\n"))
	}
	return nil
}

type actor struct {
	name     string
	username string
	password string
	cookie   string
	token    string
	ca       contract.Actor
}

func (a *actor) visibleZone() string {
	if a.ca.Role == contract.None {
		return "other.example"
	}
	return "example.com"
}

func (a *actor) paceKey() string {
	if a.token != "" {
		return "tok:" + a.name
	}
	if a.cookie != "" {
		return "ses:" + a.name
	}
	return "anon"
}

type opBuilder func(ctx context.Context, r *runner, who *actor, seq int) (callSpec, error)

type runner struct {
	contract    *contract.Contract
	client      *http.Client
	pacer       *pacer
	proxyHTTPS  string
	proxyHTTP   string
	directHTTP  string
	directHTTPS string
	dnsAddr     string
	adminUser   string
	adminPass   string
	out         io.Writer

	adminSession string
	adminToken   string
	actors       []*actor
	ipSeq        int
}

const (
	rolePassword = "roles-matrix-password-2026"
	tempPassword = "roles-temp-password-2026"
)

func (r *runner) nextIP() string {
	r.ipSeq++
	return fmt.Sprintf("198.51.100.%d", (r.ipSeq%250)+1)
}

// adminCall performs a paced administrative request using the runner's admin session (or token).
func (r *runner) adminCall(ctx context.Context, method, path string, body any, ifMatch string, extra http.Header) (callResult, error) {
	if err := r.pacer.wait(ctx, "setup-admin"); err != nil {
		return callResult{}, err
	}
	spec := callSpec{
		method:   method,
		path:     path,
		body:     body,
		ifMatch:  ifMatch,
		headers:  extra,
		cookie:   r.adminSession,
		clientIP: "198.51.100.251",
	}
	return doRequest(ctx, r.client, r.proxyHTTPS, spec)
}

func (r *runner) signIn(ctx context.Context, baseURL, user, pass, clientIP string, headers http.Header) (callResult, error) {
	return doRequest(ctx, r.client, baseURL, callSpec{
		method:   http.MethodPost,
		path:     "/session",
		clientIP: clientIP,
		headers:  headers,
		body:     map[string]any{"username": user, "password": pass},
	})
}

func (r *runner) waitReady(ctx context.Context) error {
	deadline := time.Now().Add(30 * time.Second)
	for {
		res, err := doRequest(ctx, r.client, r.proxyHTTPS, callSpec{
			method: http.MethodGet,
			path:   "/openapi.json",
		})
		if err == nil && res.status == http.StatusOK {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("server did not become ready at %s: last err=%w status=%d", r.proxyHTTPS, err, res.status)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
}

// checkInsecureAuthRefused verifies that authenticated requests (GET /me) with a session cookie
// and with an Authorization: Bearer token are refused with 403 insecure_connection over plain HTTP.
func (r *runner) checkInsecureAuthRefused(ctx context.Context, label, baseURL, sessionCookieVal, tokenVal, clientIP string, extra http.Header) error {
	res, err := doRequest(ctx, r.client, baseURL, callSpec{
		method:   http.MethodGet,
		path:     "/me",
		cookie:   sessionCookieVal,
		clientIP: clientIP,
		headers:  extra,
	})
	if err != nil {
		return fmt.Errorf("%s GET /me with session: %w", label, err)
	}
	if res.status != http.StatusForbidden || res.problem.Code != "insecure_connection" {
		return fmt.Errorf("%s GET /me with session: got status %d code %q, want 403 insecure_connection", label, res.status, res.problem.Code)
	}

	res, err = doRequest(ctx, r.client, baseURL, callSpec{
		method:   http.MethodGet,
		path:     "/me",
		token:    tokenVal,
		clientIP: clientIP,
		headers:  extra,
	})
	if err != nil {
		return fmt.Errorf("%s GET /me with bearer token: %w", label, err)
	}
	if res.status != http.StatusForbidden || res.problem.Code != "insecure_connection" {
		return fmt.Errorf("%s GET /me with bearer token: got status %d code %q, want 403 insecure_connection", label, res.status, res.problem.Code)
	}
	return nil
}

// checkPublished verifies that login and authenticated requests (session cookie and Bearer token)
// over a published HTTP port are refused (plain and with forged X-Forwarded-Proto/X-Forwarded-For),
// while direct HTTPS succeeds.
func checkPublished(ctx context.Context, httpURL, httpsURL, user, pass string, out io.Writer) error {
	client := newHTTPClient(15 * time.Second)
	r := &runner{client: client}

	// Plain HTTP on published Docker port: must be refused with 403 insecure_connection.
	res, err := r.signIn(ctx, httpURL, user, pass, "", nil)
	if err != nil {
		return fmt.Errorf("published HTTP sign-in request failed: %w", err)
	}
	if res.status != http.StatusForbidden || res.problem.Code != "insecure_connection" {
		return fmt.Errorf("published HTTP sign-in: got status %d code %q, want 403 insecure_connection", res.status, res.problem.Code)
	}

	// Forged X-Forwarded-Proto: https on published HTTP port (untrusted peer): must also be refused.
	forged := http.Header{
		"X-Forwarded-Proto": {"https"},
		"X-Forwarded-For":   {"127.0.0.1"},
	}
	res, err = r.signIn(ctx, httpURL, user, pass, "", forged)
	if err != nil {
		return fmt.Errorf("published HTTP forged sign-in request failed: %w", err)
	}
	if res.status != http.StatusForbidden || res.problem.Code != "insecure_connection" {
		return fmt.Errorf("published HTTP forged sign-in: got status %d code %q, want 403 insecure_connection", res.status, res.problem.Code)
	}

	// Direct HTTPS on published port: must succeed and yield a valid session cookie.
	sessCookie := "published-http-session-check"
	if httpsURL != "" {
		res, err = r.signIn(ctx, httpsURL, user, pass, "", nil)
		if err != nil {
			return fmt.Errorf("published HTTPS sign-in request failed: %w", err)
		}
		if res.status != http.StatusOK || res.cookie == "" {
			return fmt.Errorf("published HTTPS sign-in: got status %d code %q, want 200 with session cookie", res.status, res.problem.Code)
		}
		sessCookie = res.cookie

		// Confirm the session cookie is accepted over HTTPS before verifying HTTP refusal.
		meRes, err := doRequest(ctx, r.client, httpsURL, callSpec{
			method: http.MethodGet,
			path:   "/me",
			cookie: sessCookie,
		})
		if err != nil || meRes.status != http.StatusOK {
			return fmt.Errorf("published HTTPS GET /me with session: err=%w status=%d code=%q, want 200", err, meRes.status, meRes.problem.Code)
		}
	}

	// Authenticated requests (session cookie and Bearer token) over published HTTP must be refused
	// both plain and with forged forwarding headers (specs/003).
	const probeToken = "published-http-bearer-check"
	if err := r.checkInsecureAuthRefused(ctx, "published HTTP", httpURL, sessCookie, probeToken, "", nil); err != nil {
		return err
	}
	if err := r.checkInsecureAuthRefused(ctx, "published HTTP forged", httpURL, sessCookie, probeToken, "", forged); err != nil {
		return err
	}

	_, _ = fmt.Fprintf(out, "roles: published port checks passed (HTTP login, session and bearer token refused 403 insecure_connection; forged headers refused; HTTPS accepted)\n")
	return nil
}

// checkTransport verifies all HTTP/HTTPS/reverse-proxy transport modes over the Docker network,
// covering login, valid session cookie, and valid Bearer token (specs/003).
func (r *runner) checkTransport(ctx context.Context) error {
	forged := http.Header{
		"X-Forwarded-Proto": {"https"},
		"X-Forwarded-For":   {"127.0.0.1"},
	}

	// 1. Direct HTTP without proxy: refused.
	if r.directHTTP != "" {
		res, err := r.signIn(ctx, r.directHTTP, r.adminUser, r.adminPass, "", nil)
		if err != nil {
			return fmt.Errorf("direct HTTP sign-in: %w", err)
		}
		if res.status != http.StatusForbidden || res.problem.Code != "insecure_connection" {
			return fmt.Errorf("direct HTTP sign-in: got %d %q, want 403 insecure_connection", res.status, res.problem.Code)
		}
		// 2. Direct HTTP with forged X-Forwarded-Proto: https from untrusted peer: refused.
		res, err = r.signIn(ctx, r.directHTTP, r.adminUser, r.adminPass, "", forged)
		if err != nil {
			return fmt.Errorf("direct HTTP forged sign-in: %w", err)
		}
		if res.status != http.StatusForbidden || res.problem.Code != "insecure_connection" {
			return fmt.Errorf("direct HTTP forged sign-in: got %d %q, want 403 insecure_connection", res.status, res.problem.Code)
		}
	}

	// 3. Through trusted reverse proxy over plain HTTP (X-Forwarded-Proto: http): refused.
	if r.proxyHTTP != "" {
		res, err := r.signIn(ctx, r.proxyHTTP, r.adminUser, r.adminPass, r.nextIP(), nil)
		if err != nil {
			return fmt.Errorf("proxy HTTP sign-in: %w", err)
		}
		if res.status != http.StatusForbidden || res.problem.Code != "insecure_connection" {
			return fmt.Errorf("proxy HTTP sign-in: got %d %q, want 403 insecure_connection", res.status, res.problem.Code)
		}
	}

	// 4. Direct HTTPS to udns-server: accepted.
	if r.directHTTPS != "" {
		res, err := r.signIn(ctx, r.directHTTPS, r.adminUser, r.adminPass, "", nil)
		if err != nil {
			return fmt.Errorf("direct HTTPS sign-in: %w", err)
		}
		if res.status != http.StatusOK || res.cookie == "" {
			return fmt.Errorf("direct HTTPS sign-in: got %d %q, want 200", res.status, res.problem.Code)
		}
	}

	// 5. Through trusted reverse proxy over HTTPS (X-Forwarded-Proto: https): accepted.
	res, err := r.signIn(ctx, r.proxyHTTPS, r.adminUser, r.adminPass, r.nextIP(), nil)
	if err != nil {
		return fmt.Errorf("proxy HTTPS sign-in: %w", err)
	}
	if res.status != http.StatusOK || res.cookie == "" {
		return fmt.Errorf("proxy HTTPS sign-in: got %d %q, want 200", res.status, res.problem.Code)
	}
	r.adminSession = res.cookie

	// If first administrator has a temporary password, change it now so adminSession can manage everything.
	m, err := decodeMap(res.body)
	if err == nil {
		if mustChange, _ := m["must_change_password"].(bool); mustChange {
			newPass := r.adminPass + "-permanent"
			ch, err := r.adminCall(ctx, http.MethodPut, "/me/password", map[string]any{
				"current_password": r.adminPass,
				"new_password":     newPass,
			}, "", nil)
			if err != nil || ch.status != http.StatusOK {
				return fmt.Errorf("change initial admin password: err=%w status=%d body=%s", err, ch.status, ch.body)
			}
			r.adminPass = newPass
		}
	}

	// 6. Verify GET /me with a real valid session cookie and a real valid Bearer token:
	// accepted over HTTPS (direct and proxy) and refused with 403 insecure_connection over plain HTTP
	// (direct HTTP, direct HTTP with forged forwarding headers, and proxy HTTP).
	tokID, tokSecret, tokVer, err := r.createToken(ctx, r.adminSession, "transport-check-tok", "administrator", nil, false)
	if err != nil {
		return fmt.Errorf("create transport check token: %w", err)
	}
	for _, secure := range []struct {
		label    string
		url      string
		clientIP string
	}{
		{"proxy HTTPS", r.proxyHTTPS, r.nextIP()},
		{"direct HTTPS", r.directHTTPS, ""},
	} {
		if secure.url == "" {
			continue
		}
		meSess, err := doRequest(ctx, r.client, secure.url, callSpec{
			method:   http.MethodGet,
			path:     "/me",
			cookie:   r.adminSession,
			clientIP: secure.clientIP,
		})
		if err != nil || meSess.status != http.StatusOK {
			return fmt.Errorf("%s GET /me with session: err=%w status=%d code=%q, want 200", secure.label, err, meSess.status, meSess.problem.Code)
		}
		meTok, err := doRequest(ctx, r.client, secure.url, callSpec{
			method:   http.MethodGet,
			path:     "/me",
			token:    tokSecret,
			clientIP: secure.clientIP,
		})
		if err != nil || meTok.status != http.StatusOK {
			return fmt.Errorf("%s GET /me with bearer token: err=%w status=%d code=%q, want 200", secure.label, err, meTok.status, meTok.problem.Code)
		}
	}

	if r.directHTTP != "" {
		if err := r.checkInsecureAuthRefused(ctx, "direct HTTP", r.directHTTP, r.adminSession, tokSecret, "", nil); err != nil {
			return err
		}
		if err := r.checkInsecureAuthRefused(ctx, "direct HTTP forged", r.directHTTP, r.adminSession, tokSecret, "", forged); err != nil {
			return err
		}
	}
	if r.proxyHTTP != "" {
		if err := r.checkInsecureAuthRefused(ctx, "proxy HTTP", r.proxyHTTP, r.adminSession, tokSecret, r.nextIP(), nil); err != nil {
			return err
		}
	}

	delRes, err := r.adminCall(ctx, http.MethodDelete, "/tokens/"+tokID, nil, tokVer, nil)
	if err != nil || delRes.status != http.StatusNoContent {
		return fmt.Errorf("delete transport check token: err=%w status=%d body=%s", err, delRes.status, delRes.body)
	}

	_, _ = fmt.Fprintf(r.out, "roles: transport security checks passed (direct HTTP, forged headers, proxy HTTP refused for login, session and bearer token; direct HTTPS and proxy HTTPS accepted)\n")
	return nil
}

func (r *runner) createZone(ctx context.Context, name string) (string, error) {
	res, err := r.adminCall(ctx, http.MethodPost, "/zones", map[string]any{
		"names":       []string{name},
		"nameservers": []string{"ns1.example.net."},
		"contact":     "hostmaster.example.net.",
	}, "", nil)
	if err != nil {
		return "", fmt.Errorf("create zone %s: %w", name, err)
	}
	if res.status != http.StatusCreated {
		return "", fmt.Errorf("create zone %s: status %d body %s", name, res.status, res.body)
	}
	return r.zoneVersion(ctx, url.PathEscape(name))
}

func (r *runner) ensureSecondaryZone(ctx context.Context) error {
	res, err := r.adminCall(ctx, http.MethodGet, "/zones/sec.example", nil, "", nil)
	if err == nil && res.status == http.StatusOK {
		return nil
	}
	res, err = r.adminCall(ctx, http.MethodPost, "/zones", map[string]any{
		"names": []string{"sec.example"},
		"kind":  "secondary",
		"transfer": map[string]any{
			"primaries": []any{map[string]any{"address": "192.0.2.10", "port": 53, "transport": "tcp"}},
		},
	}, "", nil)
	if err != nil {
		return err
	}
	if res.status != http.StatusCreated && res.status != http.StatusConflict {
		return fmt.Errorf("create secondary zone sec.example: status %d body %s", res.status, res.body)
	}
	return nil
}

func (r *runner) ensureCatalogZone(ctx context.Context, who *actor) error {
	res, err := r.adminCall(ctx, http.MethodGet, "/zones/cat.example", nil, "", nil)
	if err != nil || res.status != http.StatusOK {
		res, err = r.adminCall(ctx, http.MethodPost, "/zones", map[string]any{
			"names": []string{"cat.example"},
			"kind":  "catalog",
		}, "", nil)
		if err != nil {
			return err
		}
		if res.status != http.StatusCreated && res.status != http.StatusConflict {
			return fmt.Errorf("create catalog zone cat.example: status %d body %s", res.status, res.body)
		}
	}
	if who != nil && who.username != "" && (who.ca.Role == contract.Viewer || who.ca.Role == contract.Editor) {
		// Grant the same zone role on cat.example as on example.com.
		_, _ = r.adminCall(ctx, http.MethodPut, "/users/"+who.username+"/permissions/cat.example",
			map[string]any{"role": string(who.ca.Role)}, "", http.Header{"If-None-Match": {"*"}})
	}
	return nil
}

func (r *runner) zoneVersion(ctx context.Context, rawName string) (string, error) {
	res, err := r.adminCall(ctx, http.MethodGet, "/zones/"+rawName, nil, "", nil)
	if err != nil {
		return "", err
	}
	if res.status != http.StatusOK {
		return "", fmt.Errorf("get zone %s: status %d body %s", rawName, res.status, res.body)
	}
	return res.etag, nil
}

func (r *runner) createUser(ctx context.Context, username, pass string, administrator bool) (string, error) {
	res, err := r.adminCall(ctx, http.MethodPost, "/users", map[string]any{
		"username":      username,
		"email":         username + "@example.com",
		"administrator": administrator,
		"password":      pass,
	}, "", nil)
	if err != nil {
		return "", fmt.Errorf("create user %s: %w", username, err)
	}
	if res.status != http.StatusCreated {
		return "", fmt.Errorf("create user %s: status %d body %s", username, res.status, res.body)
	}
	return res.etag, nil
}

func (r *runner) signInPermanent(ctx context.Context, username, initialPass, permPass string) (string, error) {
	res, err := r.signIn(ctx, r.proxyHTTPS, username, initialPass, r.nextIP(), nil)
	if err != nil || res.status != http.StatusOK || res.cookie == "" {
		return "", fmt.Errorf("sign in %s: err=%w status=%d body=%s", username, err, res.status, res.body)
	}
	ch, err := doRequest(ctx, r.client, r.proxyHTTPS, callSpec{
		method:   http.MethodPut,
		path:     "/me/password",
		cookie:   res.cookie,
		clientIP: r.nextIP(),
		body: map[string]any{
			"current_password": initialPass,
			"new_password":     permPass,
		},
	})
	if err != nil || ch.status != http.StatusOK {
		return "", fmt.Errorf("set permanent password for %s: err=%w status=%d body=%s", username, err, ch.status, ch.body)
	}
	return res.cookie, nil
}

func (r *runner) grantPermission(ctx context.Context, username, zonePath, role string) (string, error) {
	res, err := r.adminCall(ctx, http.MethodPut, "/users/"+username+"/permissions/"+zonePath,
		map[string]any{"role": role}, "", http.Header{"If-None-Match": {"*"}})
	if err != nil || (res.status != http.StatusOK && res.status != http.StatusCreated) {
		return "", fmt.Errorf("grant %s on %s to %s: err=%w status=%d body=%s", role, zonePath, username, err, res.status, res.body)
	}
	return res.etag, nil
}

func (r *runner) grantGroupPermission(ctx context.Context, username, group, role string) (string, error) {
	res, err := r.adminCall(ctx, http.MethodPut, "/users/"+username+"/group-permissions/"+group,
		map[string]any{"role": role}, "", http.Header{"If-None-Match": {"*"}})
	if err != nil || (res.status != http.StatusOK && res.status != http.StatusCreated) {
		return "", fmt.Errorf("grant group %s on %s to %s: err=%w status=%d body=%s", role, group, username, err, res.status, res.body)
	}
	return res.etag, nil
}

func (r *runner) createTenant(ctx context.Context, slug, name string) (string, error) {
	res, err := r.adminCall(ctx, http.MethodPost, "/tenants", map[string]any{
		"slug":        slug,
		"name":        name,
		"description": "roles matrix tenant",
	}, "", nil)
	if err != nil || res.status != http.StatusCreated {
		return "", fmt.Errorf("create tenant %s: err=%w status=%d body=%s", slug, err, res.status, res.body)
	}
	return res.etag, nil
}

func (r *runner) ensureTenant(ctx context.Context, slug string) (string, error) {
	res, err := r.adminCall(ctx, http.MethodGet, "/tenants/"+slug, nil, "", nil)
	if err != nil {
		return "", err
	}
	if res.status == http.StatusOK {
		return res.etag, nil
	}
	return r.createTenant(ctx, slug, "Shared Tenant")
}

func (r *runner) grantTenantMember(ctx context.Context, slug, username, role string) (string, error) {
	res, err := r.adminCall(ctx, http.MethodPut, "/tenants/"+slug+"/members/"+username,
		map[string]any{"role": role}, "", http.Header{"If-None-Match": {"*"}})
	if err != nil || (res.status != http.StatusOK && res.status != http.StatusCreated) {
		return "", fmt.Errorf("grant tenant %s %s to %s: err=%w status=%d body=%s", role, slug, username, err, res.status, res.body)
	}
	return res.etag, nil
}

func (r *runner) createToken(ctx context.Context, sessionCookieVal, name, role string, zones []string, acmeOnly bool, allRecordGroups ...bool) (id, secret, version string, err error) {
	allGroups := len(allRecordGroups) > 0 && allRecordGroups[0]
	return r.createTokenWithKeys(ctx, sessionCookieVal, name, role, zones, acmeOnly, allGroups, false, false)
}

func (r *runner) createTokenWithKeys(ctx context.Context, sessionCookieVal, name, role string, zones []string, acmeOnly, allRecordGroups, manageKeys, exportPrivateKeys bool) (id, secret, version string, err error) {
	body := map[string]any{
		"name":                name,
		"role":                role,
		"zones":               zones,
		"acme_only":           acmeOnly,
		"acme_name":           nil,
		"expires_at":          nil,
		"manage_keys":         manageKeys,
		"export_private_keys": exportPrivateKeys,
	}
	if allRecordGroups {
		body["all_record_groups"] = true
	}
	res, err := doRequest(ctx, r.client, r.proxyHTTPS, callSpec{
		method:   http.MethodPost,
		path:     "/tokens",
		cookie:   sessionCookieVal,
		clientIP: r.nextIP(),
		body:     body,
	})
	if err != nil || res.status != http.StatusCreated {
		return "", "", "", fmt.Errorf("create token %s: err=%w status=%d body=%s", name, err, res.status, res.body)
	}
	m, err := decodeMap(res.body)
	if err != nil {
		return "", "", "", err
	}
	tokObj, _ := m["token"].(map[string]any)
	id, _ = tokObj["id"].(string)
	version, _ = tokObj["version"].(string)
	secret, _ = m["secret"].(string)
	if id == "" || secret == "" || version == "" {
		return "", "", "", fmt.Errorf("create token %s: unexpected body %s", name, res.body)
	}
	return id, secret, version, nil
}

func (r *runner) reauthenticate(ctx context.Context, sessionCookieVal, password string) error {
	res, err := doRequest(ctx, r.client, r.proxyHTTPS, callSpec{
		method:   http.MethodPost,
		path:     "/session/reauthenticate",
		cookie:   sessionCookieVal,
		clientIP: r.nextIP(),
		body:     map[string]any{"password": password},
	})
	if err != nil || res.status != http.StatusOK {
		return fmt.Errorf("reauthenticate session: err=%w status=%d body=%s", err, res.status, res.body)
	}
	return nil
}

func (r *runner) ensureSignedZone(ctx context.Context, zone string) (string, error) {
	st, err := r.adminCall(ctx, http.MethodGet, "/zones/"+zone+"/dnssec", nil, "", nil)
	if err != nil || st.status != http.StatusOK {
		return "", fmt.Errorf("get dnssec %s: err=%w status=%d body=%s", zone, err, st.status, st.body)
	}
	firstKeyID := func(raw []byte) string {
		m, derr := decodeMap(raw)
		if derr != nil {
			return ""
		}
		keys, _ := m["keys"].([]any)
		for _, item := range keys {
			km, _ := item.(map[string]any)
			if id, _ := km["id"].(string); id != "" {
				return id
			}
		}
		return ""
	}
	if id := firstKeyID(st.body); id != "" {
		return id, nil
	}
	en, err := r.adminCall(ctx, http.MethodPost, "/zones/"+zone+"/dnssec/enable", map[string]any{}, st.etag, nil)
	if err != nil || en.status != http.StatusOK {
		return "", fmt.Errorf("enable dnssec %s: err=%w status=%d body=%s", zone, err, en.status, en.body)
	}
	if id := firstKeyID(en.body); id != "" {
		return id, nil
	}
	return "", fmt.Errorf("enable dnssec %s produced no key id: %s", zone, en.body)
}

func (r *runner) ensureSharedTSIGKey(ctx context.Context, zone, name string) (id, version string, err error) {
	res, err := r.adminCall(ctx, http.MethodGet, "/zones/"+zone+"/tsig-keys", nil, "", nil)
	if err != nil || res.status != http.StatusOK {
		return "", "", fmt.Errorf("list tsig keys %s: err=%w status=%d body=%s", zone, err, res.status, res.body)
	}
	m, err := decodeMap(res.body)
	if err != nil {
		return "", "", err
	}
	items, _ := m["items"].([]any)
	for _, raw := range items {
		item, _ := raw.(map[string]any)
		if itemName, _ := item["name"].(string); itemName == name {
			kid, _ := item["id"].(string)
			kver, _ := item["version"].(string)
			if kid != "" && kver != "" {
				return kid, kver, nil
			}
		}
	}
	return r.createTsigKey(ctx, zone, name)
}

func rolesTestSelfSignedPair() (certPEM, keyPEM string) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "ns1.example.net"},
		DNSNames:     []string{"ns1.example.net"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(48 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		panic(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		panic(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))
}

func rolesTestECDSAPEM() string {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		panic(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))
}

func (r *runner) putRRset(ctx context.Context, zone, name, typ string, records []string) (string, error) {
	res, err := r.adminCall(ctx, http.MethodPut, fmt.Sprintf("/zones/%s/rrsets/%s/%s", zone, name, typ),
		map[string]any{"records": records}, "", http.Header{"If-None-Match": {"*"}})
	if err != nil || (res.status != http.StatusCreated && res.status != http.StatusOK) {
		return "", fmt.Errorf("put rrset %s %s in %s: err=%w status=%d body=%s", name, typ, zone, err, res.status, res.body)
	}
	return res.etag, nil
}

func (r *runner) createView(ctx context.Context, zone, name string, priority int, networks []string) (string, error) {
	res, err := r.adminCall(ctx, http.MethodPost, "/zones/"+zone+"/views", map[string]any{
		"name":     name,
		"priority": priority,
		"networks": networks,
	}, "", nil)
	if err != nil || res.status != http.StatusCreated {
		return "", fmt.Errorf("create view %s in %s: err=%w status=%d body=%s", name, zone, err, res.status, res.body)
	}
	return res.etag, nil
}

func (r *runner) getViewVersion(ctx context.Context, zone, name string) (string, error) {
	res, err := r.adminCall(ctx, http.MethodGet, "/zones/"+zone+"/views/"+name, nil, "", nil)
	if err != nil {
		return "", err
	}
	if res.status == http.StatusNotFound {
		return "", nil
	}
	if res.status != http.StatusOK {
		return "", fmt.Errorf("get view %s in %s: status=%d body=%s", name, zone, res.status, res.body)
	}
	return res.etag, nil
}

func (r *runner) ensureRecordGroup(ctx context.Context, name string) (string, error) {
	res, err := r.adminCall(ctx, http.MethodGet, "/record-groups/"+name, nil, "", nil)
	if err != nil {
		return "", err
	}
	if res.status == http.StatusOK {
		return res.etag, nil
	}
	res, err = r.adminCall(ctx, http.MethodPost, "/record-groups", map[string]any{
		"name":        name,
		"description": "roles matrix group",
	}, "", nil)
	if err != nil {
		return "", err
	}
	if res.status != http.StatusCreated {
		return "", fmt.Errorf("create record group %s: status=%d body=%s", name, res.status, res.body)
	}
	return res.etag, nil
}

func (r *runner) createRecordGroup(ctx context.Context, name string) (string, error) {
	res, err := r.adminCall(ctx, http.MethodPost, "/record-groups", map[string]any{
		"name":        name,
		"description": "roles matrix group",
	}, "", nil)
	if err != nil || res.status != http.StatusCreated {
		return "", fmt.Errorf("create record group %s: err=%w status=%d body=%s", name, err, res.status, res.body)
	}
	return res.etag, nil
}

func (r *runner) putGroupRRset(ctx context.Context, group, owner, typ string, records []string) (string, error) {
	res, err := r.adminCall(ctx, http.MethodPut, fmt.Sprintf("/record-groups/%s/rrsets/%s/%s", group, owner, typ),
		map[string]any{"records": records}, "", http.Header{"If-None-Match": {"*"}})
	if err != nil || res.status != http.StatusOK {
		return "", fmt.Errorf("put group rrset %s/%s/%s: err=%w status=%d body=%s", group, owner, typ, err, res.status, res.body)
	}
	return res.etag, nil
}

func (r *runner) ensureGroupAttached(ctx context.Context, group, zone string, wantAttached bool) error {
	res, err := r.adminCall(ctx, http.MethodGet, "/zones/"+zone, nil, "", nil)
	if err != nil || res.status != http.StatusOK {
		return fmt.Errorf("get zone %s: err=%w status=%d body=%s", zone, err, res.status, res.body)
	}
	m, err := decodeMap(res.body)
	if err != nil {
		return err
	}
	attached := false
	if rawGroups, ok := m["record_groups"].([]any); ok {
		for _, g := range rawGroups {
			if gs, _ := g.(string); gs == group {
				attached = true
				break
			}
		}
	}
	if attached == wantAttached {
		return nil
	}
	action := "/detach"
	if wantAttached {
		action = "/attach"
	}
	res, err = r.adminCall(ctx, http.MethodPost, "/record-groups/"+group+action, map[string]any{
		"targets": []any{map[string]any{"zone": zone}},
	}, "", nil)
	if err != nil || res.status != http.StatusOK {
		return fmt.Errorf("%s %s on %s: err=%w status=%d body=%s", action, group, zone, err, res.status, res.body)
	}
	return nil
}

func (r *runner) createGenerateRule(ctx context.Context, zone, directive string) (id, version string, err error) {
	res, err := r.adminCall(ctx, http.MethodPost, "/zones/"+zone+"/generate", map[string]any{
		"directive": directive,
	}, "", nil)
	if err != nil || res.status != http.StatusOK {
		return "", "", fmt.Errorf("create generate rule in %s: err=%w status=%d body=%s", zone, err, res.status, res.body)
	}
	m, err := decodeMap(res.body)
	if err != nil {
		return "", "", err
	}
	ruleObj, _ := m["rule"].(map[string]any)
	id, _ = ruleObj["id"].(string)
	version, _ = ruleObj["version"].(string)
	if id == "" || version == "" {
		return "", "", fmt.Errorf("create generate rule in %s: unexpected body %s", zone, res.body)
	}
	return id, version, nil
}

func (r *runner) ensureSharedGenerateRule(ctx context.Context, zone string) (id, version string, err error) {
	res, err := r.adminCall(ctx, http.MethodGet, "/zones/"+zone+"/generate", nil, "", nil)
	if err != nil || res.status != http.StatusOK {
		return "", "", fmt.Errorf("list generate rules %s: err=%w status=%d body=%s", zone, err, res.status, res.body)
	}
	m, err := decodeMap(res.body)
	if err != nil {
		return "", "", err
	}
	items, _ := m["items"].([]any)
	for _, raw := range items {
		item, _ := raw.(map[string]any)
		inherited, _ := item["inherited_pair"].(bool)
		if inherited {
			continue
		}
		if rid, _ := item["id"].(string); rid != "" {
			if rver, _ := item["version"].(string); rver != "" {
				return rid, rver, nil
			}
		}
	}
	return r.createGenerateRule(ctx, zone, "$GENERATE 1-5 shared-$ A 192.0.2.$")
}

func (r *runner) createTsigKey(ctx context.Context, zone, name string) (id, version string, err error) {
	res, err := r.adminCall(ctx, http.MethodPost, "/zones/"+zone+"/tsig-keys", map[string]any{
		"name":       name,
		"algorithm":  "hmac-sha256",
		"acme_only":  false,
		"acme_name":  nil,
		"expires_at": nil,
	}, "", nil)
	if err != nil || res.status != http.StatusCreated {
		return "", "", fmt.Errorf("create tsig key %s in %s: err=%w status=%d body=%s", name, zone, err, res.status, res.body)
	}
	m, err := decodeMap(res.body)
	if err != nil {
		return "", "", err
	}
	keyObj, _ := m["tsig_key"].(map[string]any)
	id, _ = keyObj["id"].(string)
	version, _ = keyObj["version"].(string)
	if id == "" || version == "" {
		return "", "", fmt.Errorf("create tsig key %s: unexpected body %s", name, res.body)
	}
	return id, version, nil
}

func (r *runner) findPeerServer(ctx context.Context) (id, version string, err error) {
	res, err := r.adminCall(ctx, http.MethodGet, "/servers", nil, "", nil)
	if err != nil || res.status != http.StatusOK {
		return "", "", fmt.Errorf("list servers: err=%w status=%d body=%s", err, res.status, res.body)
	}
	m, err := decodeMap(res.body)
	if err != nil {
		return "", "", err
	}
	items, _ := m["items"].([]any)
	for _, raw := range items {
		item, _ := raw.(map[string]any)
		if self, _ := item["self"].(bool); self {
			continue
		}
		peerID, _ := item["id"].(string)
		peerVer, _ := item["version"].(string)
		if peerID != "" && peerVer != "" {
			return peerID, peerVer, nil
		}
	}
	return "", "", nil
}

// setupActors creates the zones and all 12 test actors through the real HTTP API.
func (r *runner) setupActors(ctx context.Context) error {
	if _, err := r.createZone(ctx, "example.com"); err != nil {
		return err
	}
	if _, err := r.createZone(ctx, "other.example"); err != nil {
		return err
	}
	if _, err := r.createUser(ctx, "target", tempPassword, false); err != nil {
		return err
	}
	if _, err := r.ensureRecordGroup(ctx, "shared-group"); err != nil {
		return err
	}
	if _, err := r.ensureTenant(ctx, "shared-tenant"); err != nil {
		return err
	}
	if _, err := r.grantPermission(ctx, "target", "example.com", "viewer"); err != nil {
		return err
	}
	if _, err := r.grantGroupPermission(ctx, "target", "shared-group", "viewer"); err != nil {
		return err
	}
	if _, err := r.grantTenantMember(ctx, "shared-tenant", "target", "tenant_viewer"); err != nil {
		return err
	}

	// Admin token (administrator role, all zones: zones=null).
	_, adminTok, _, err := r.createToken(ctx, r.adminSession, "matrix-admin-tok", "administrator", nil, false)
	if err != nil {
		return err
	}
	r.adminToken = adminTok

	// Dedicated admin user for the matrix so adminSession stays dedicated to fixture setup.
	if _, err := r.createUser(ctx, "mat-admin", tempPassword, true); err != nil {
		return err
	}
	matAdminSess, err := r.signInPermanent(ctx, "mat-admin", tempPassword, rolePassword)
	if err != nil {
		return err
	}

	if err := r.ensureCatalogZone(ctx, nil); err != nil {
		return err
	}
	if err := r.ensureSecondaryZone(ctx); err != nil {
		return err
	}
	// Editor on example.com, cat.example and sec.example.
	if _, err := r.createUser(ctx, "mat-editor", tempPassword, false); err != nil {
		return err
	}
	for _, zn := range []string{"example.com", "cat.example", "sec.example"} {
		if _, err := r.grantPermission(ctx, "mat-editor", zn, "editor"); err != nil {
			return err
		}
	}
	if _, err := r.grantGroupPermission(ctx, "mat-editor", "shared-group", "viewer"); err != nil {
		return err
	}
	if _, err := r.grantTenantMember(ctx, "shared-tenant", "mat-editor", "tenant_viewer"); err != nil {
		return err
	}
	editorSess, err := r.signInPermanent(ctx, "mat-editor", tempPassword, rolePassword)
	if err != nil {
		return err
	}
	_, editorTok, _, err := r.createToken(ctx, editorSess, "matrix-editor-tok", "editor", []string{"example.com", "cat.example", "sec.example"}, false, true)
	if err != nil {
		return err
	}
	_, acmeTok, _, err := r.createToken(ctx, editorSess, "matrix-acme-tok", "editor", []string{"example.com"}, true)
	if err != nil {
		return err
	}

	// Viewer on example.com, cat.example and sec.example.
	if _, err := r.createUser(ctx, "mat-viewer", tempPassword, false); err != nil {
		return err
	}
	for _, zn := range []string{"example.com", "cat.example", "sec.example"} {
		if _, err := r.grantPermission(ctx, "mat-viewer", zn, "viewer"); err != nil {
			return err
		}
	}
	if _, err := r.grantGroupPermission(ctx, "mat-viewer", "shared-group", "viewer"); err != nil {
		return err
	}
	if _, err := r.grantTenantMember(ctx, "shared-tenant", "mat-viewer", "tenant_viewer"); err != nil {
		return err
	}
	viewerSess, err := r.signInPermanent(ctx, "mat-viewer", tempPassword, rolePassword)
	if err != nil {
		return err
	}
	_, viewerTok, _, err := r.createToken(ctx, viewerSess, "matrix-viewer-tok", "viewer", []string{"example.com", "cat.example", "sec.example"}, false, true)
	if err != nil {
		return err
	}

	// Authenticated user with permission only on other.example (NO permission on example.com).
	if _, err := r.createUser(ctx, "mat-noperm", tempPassword, false); err != nil {
		return err
	}
	if _, err := r.grantPermission(ctx, "mat-noperm", "other.example", "viewer"); err != nil {
		return err
	}
	noPermSess, err := r.signInPermanent(ctx, "mat-noperm", tempPassword, rolePassword)
	if err != nil {
		return err
	}
	_, noPermTok, _, err := r.createToken(ctx, noPermSess, "matrix-noperm-tok", "viewer", []string{"other.example"}, false)
	if err != nil {
		return err
	}

	// Temporary-password sessions (admin and viewer).
	if _, err := r.createUser(ctx, "mat-temp-admin", tempPassword, true); err != nil {
		return err
	}
	tmpAdminRes, err := r.signIn(ctx, r.proxyHTTPS, "mat-temp-admin", tempPassword, r.nextIP(), nil)
	if err != nil || tmpAdminRes.status != http.StatusOK || tmpAdminRes.cookie == "" {
		return fmt.Errorf("sign in mat-temp-admin: err=%w status=%d", err, tmpAdminRes.status)
	}

	if _, err := r.createUser(ctx, "mat-temp-viewer", tempPassword, false); err != nil {
		return err
	}
	if _, err := r.grantPermission(ctx, "mat-temp-viewer", "example.com", "viewer"); err != nil {
		return err
	}
	tmpViewerRes, err := r.signIn(ctx, r.proxyHTTPS, "mat-temp-viewer", tempPassword, r.nextIP(), nil)
	if err != nil || tmpViewerRes.status != http.StatusOK || tmpViewerRes.cookie == "" {
		return fmt.Errorf("sign in mat-temp-viewer: err=%w status=%d", err, tmpViewerRes.status)
	}

	// Reauthenticated admin & editor sessions + opt-in key-capable tokens (F20, specs/020, D-0071).
	if _, err := r.createUser(ctx, "mat-admin-reauth", tempPassword, true); err != nil {
		return err
	}
	matAdminReauthSess, err := r.signInPermanent(ctx, "mat-admin-reauth", tempPassword, rolePassword)
	if err != nil {
		return err
	}
	if err := r.reauthenticate(ctx, matAdminReauthSess, rolePassword); err != nil {
		return err
	}
	_, adminKeysTok, _, err := r.createTokenWithKeys(ctx, r.adminSession, "matrix-admin-keys-tok", "administrator", nil, false, false, true, false)
	if err != nil {
		return err
	}
	_, adminExportTok, _, err := r.createTokenWithKeys(ctx, r.adminSession, "matrix-admin-export-tok", "administrator", nil, false, false, true, true)
	if err != nil {
		return err
	}

	if _, err := r.createUser(ctx, "mat-editor-reauth", tempPassword, false); err != nil {
		return err
	}
	for _, zn := range []string{"example.com", "cat.example", "sec.example"} {
		if _, err := r.grantPermission(ctx, "mat-editor-reauth", zn, "editor"); err != nil {
			return err
		}
	}
	if _, err := r.grantGroupPermission(ctx, "mat-editor-reauth", "shared-group", "viewer"); err != nil {
		return err
	}
	if _, err := r.grantTenantMember(ctx, "shared-tenant", "mat-editor-reauth", "tenant_viewer"); err != nil {
		return err
	}
	editorReauthSess, err := r.signInPermanent(ctx, "mat-editor-reauth", tempPassword, rolePassword)
	if err != nil {
		return err
	}
	if err := r.reauthenticate(ctx, editorReauthSess, rolePassword); err != nil {
		return err
	}
	_, editorKeysTok, _, err := r.createTokenWithKeys(ctx, editorSess, "matrix-editor-keys-tok", "editor", []string{"example.com", "cat.example", "sec.example"}, false, true, true, false)
	if err != nil {
		return err
	}
	_, editorExportTok, _, err := r.createTokenWithKeys(ctx, editorSess, "matrix-editor-export-tok", "editor", []string{"example.com", "cat.example", "sec.example"}, false, true, true, true)
	if err != nil {
		return err
	}

	r.actors = []*actor{
		{name: "anonymous", ca: contract.Actor{Credential: contract.NoCredential, Role: contract.None}},
		{name: "admin", username: "mat-admin", password: rolePassword, cookie: matAdminSess, ca: contract.Actor{Credential: contract.SessionCredential, Role: contract.Administrator}},
		{name: "admin-reauth", username: "mat-admin-reauth", password: rolePassword, cookie: matAdminReauthSess, ca: contract.Actor{Credential: contract.SessionCredential, Role: contract.Administrator, Reauthenticated: true}},
		{name: "admin-token", username: "admin", token: adminTok, ca: contract.Actor{Credential: contract.TokenCredential, Role: contract.Administrator}},
		{name: "admin-keys-token", username: "admin", token: adminKeysTok, ca: contract.Actor{Credential: contract.TokenCredential, Role: contract.Administrator, ManageKeys: true}},
		{name: "admin-export-token", username: "admin", token: adminExportTok, ca: contract.Actor{Credential: contract.TokenCredential, Role: contract.Administrator, ManageKeys: true, ExportPrivateKeys: true}},
		{name: "editor", username: "mat-editor", password: rolePassword, cookie: editorSess, ca: contract.Actor{Credential: contract.SessionCredential, Role: contract.Editor}},
		{name: "editor-reauth", username: "mat-editor-reauth", password: rolePassword, cookie: editorReauthSess, ca: contract.Actor{Credential: contract.SessionCredential, Role: contract.Editor, Reauthenticated: true}},
		{name: "editor-token", username: "mat-editor", token: editorTok, ca: contract.Actor{Credential: contract.TokenCredential, Role: contract.Editor}},
		{name: "editor-keys-token", username: "mat-editor", token: editorKeysTok, ca: contract.Actor{Credential: contract.TokenCredential, Role: contract.Editor, ManageKeys: true}},
		{name: "editor-export-token", username: "mat-editor", token: editorExportTok, ca: contract.Actor{Credential: contract.TokenCredential, Role: contract.Editor, ManageKeys: true, ExportPrivateKeys: true}},
		{name: "acme-token", username: "mat-editor", token: acmeTok, ca: contract.Actor{Credential: contract.AcmeTokenCredential, Role: contract.Editor}},
		{name: "viewer", username: "mat-viewer", password: rolePassword, cookie: viewerSess, ca: contract.Actor{Credential: contract.SessionCredential, Role: contract.Viewer}},
		{name: "viewer-token", username: "mat-viewer", token: viewerTok, ca: contract.Actor{Credential: contract.TokenCredential, Role: contract.Viewer}},
		{name: "no-perm", username: "mat-noperm", password: rolePassword, cookie: noPermSess, ca: contract.Actor{Credential: contract.SessionCredential, Role: contract.None}},
		{name: "no-perm-token", username: "mat-noperm", token: noPermTok, ca: contract.Actor{Credential: contract.TokenCredential, Role: contract.None}},
		{name: "temp-admin", username: "mat-temp-admin", password: tempPassword, cookie: tmpAdminRes.cookie, ca: contract.Actor{Credential: contract.SessionCredential, TemporaryPassword: true, Role: contract.Administrator}},
		{name: "temp-viewer", username: "mat-temp-viewer", password: tempPassword, cookie: tmpViewerRes.cookie, ca: contract.Actor{Credential: contract.SessionCredential, TemporaryPassword: true, Role: contract.Viewer}},
	}
	return nil
}

// activeOperations maps every operationId in openapi.yaml (118/118) to a request builder.
var activeOperations = map[string]opBuilder{
	"getContract": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/openapi.json"}, nil
	},
	"signIn": func(_ context.Context, r *runner, who *actor, _ int) (callSpec, error) {
		// Do not send an existing session cookie, because POST /session ends the previous session.
		// Reuse the pre-created "target" account (with a distinct X-Forwarded-For IP per call).
		spec := callSpec{
			path:         "/session",
			clientIP:     r.nextIP(),
			headers:      http.Header{"X-UDNS-Request": {"web"}},
			body:         map[string]any{"username": "target", "password": tempPassword},
			overrideCred: who.cookie != "",
		}
		return spec, nil
	},
	"signOut": func(ctx context.Context, r *runner, who *actor, _ int) (callSpec, error) {
		// Use a fresh disposable session for session actors so the main session stays valid.
		if who.cookie != "" {
			res, err := r.signIn(ctx, r.proxyHTTPS, "target", tempPassword, r.nextIP(), nil)
			if err != nil || res.status != http.StatusOK || res.cookie == "" {
				return callSpec{}, fmt.Errorf("sign in disposable target: err=%w status=%d", err, res.status)
			}
			return callSpec{path: "/session", cookie: res.cookie, headers: http.Header{"X-UDNS-Request": {"web"}}}, nil
		}
		return callSpec{path: "/session", headers: http.Header{"X-UDNS-Request": {"web"}}}, nil
	},
	"reauthenticateSession": func(ctx context.Context, r *runner, who *actor, _ int) (callSpec, error) {
		// Use a fresh disposable session for permanent session actors so un-reauthenticated actors
		// keep Reauthenticated=false for later export/rotate checks.
		if who.cookie != "" && !who.ca.TemporaryPassword {
			res, err := r.signIn(ctx, r.proxyHTTPS, who.username, who.password, r.nextIP(), nil)
			if err != nil || res.status != http.StatusOK || res.cookie == "" {
				return callSpec{}, fmt.Errorf("sign in disposable %s for reauth: err=%w status=%d", who.username, err, res.status)
			}
			return callSpec{
				path:   "/session/reauthenticate",
				cookie: res.cookie,
				body:   map[string]any{"password": who.password},
			}, nil
		}
		return callSpec{
			path: "/session/reauthenticate",
			body: map[string]any{"password": rolePassword},
		}, nil
	},
	"getMe": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/me"}, nil
	},
	"changeOwnPassword": func(ctx context.Context, r *runner, who *actor, n int) (callSpec, error) {
		// For session actors, use a fresh disposable session with the same temporary-password state.
		if who.cookie != "" {
			name := fmt.Sprintf("chpw-%d", n)
			isAdmin := who.ca.Role == contract.Administrator
			if _, err := r.createUser(ctx, name, tempPassword, isAdmin); err != nil {
				return callSpec{}, err
			}
			curPass := tempPassword
			var sess string
			var err error
			if who.ca.TemporaryPassword {
				res, serr := r.signIn(ctx, r.proxyHTTPS, name, tempPassword, r.nextIP(), nil)
				if serr != nil || res.status != http.StatusOK || res.cookie == "" {
					return callSpec{}, fmt.Errorf("sign in temp %s: err=%w status=%d", name, serr, res.status)
				}
				sess = res.cookie
			} else {
				curPass = rolePassword
				sess, err = r.signInPermanent(ctx, name, tempPassword, rolePassword)
				if err != nil {
					return callSpec{}, err
				}
			}
			return callSpec{
				path:   "/me/password",
				cookie: sess,
				body:   map[string]any{"current_password": curPass, "new_password": fmt.Sprintf("changed-password-seq-%d", n)},
			}, nil
		}
		return callSpec{
			path: "/me/password",
			body: map[string]any{"current_password": rolePassword, "new_password": fmt.Sprintf("changed-password-seq-%d", n)},
		}, nil
	},
	"getStatus": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/status"}, nil
	},
	"listZones": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/zones"}, nil
	},
	"createZones": func(_ context.Context, _ *runner, _ *actor, n int) (callSpec, error) {
		return callSpec{
			path: "/zones",
			body: map[string]any{
				"names":       []string{fmt.Sprintf("new-%d.example", n)},
				"nameservers": []string{"ns1.example.net."},
				"contact":     "hostmaster.example.net.",
			},
		}, nil
	},
	"getZone": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/zones/example.com"}, nil
	},
	"deleteZone": func(ctx context.Context, r *runner, who *actor, n int) (callSpec, error) {
		if who.ca.Role != contract.Administrator || who.ca.TemporaryPassword {
			v, err := r.zoneVersion(ctx, "example.com")
			if err != nil {
				return callSpec{}, err
			}
			return callSpec{path: "/zones/example.com", ifMatch: v}, nil
		}
		zone := fmt.Sprintf("del-%d.example", n)
		v, err := r.createZone(ctx, zone)
		if err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/zones/" + zone, ifMatch: v}, nil
	},
	"listViews": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/zones/example.com/views"}, nil
	},
	"createView": func(_ context.Context, _ *runner, _ *actor, n int) (callSpec, error) {
		return callSpec{
			path: "/zones/example.com/views",
			body: map[string]any{
				"name":     fmt.Sprintf("mat-view-%d", n),
				"priority": (n % 100) + 1,
				"networks": []string{"192.0.2.0/24"},
			},
		}, nil
	},
	"getView": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		v, err := r.getViewVersion(ctx, "example.com", "mat-shared")
		if err != nil {
			return callSpec{}, err
		}
		if v == "" {
			if _, err := r.createView(ctx, "example.com", "mat-shared", 10, []string{"192.0.2.0/24"}); err != nil {
				return callSpec{}, err
			}
		}
		return callSpec{path: "/zones/example.com/views/mat-shared"}, nil
	},
	"putView": func(ctx context.Context, r *runner, _ *actor, n int) (callSpec, error) {
		v, err := r.getViewVersion(ctx, "example.com", "mat-shared")
		if err != nil {
			return callSpec{}, err
		}
		if v == "" {
			v, err = r.createView(ctx, "example.com", "mat-shared", 10, []string{"192.0.2.0/24"})
			if err != nil {
				return callSpec{}, err
			}
		}
		return callSpec{
			path:    "/zones/example.com/views/mat-shared",
			ifMatch: v,
			body: map[string]any{
				"priority": (n % 100) + 1,
				"networks": []string{"192.0.2.0/24"},
			},
		}, nil
	},
	"deleteView": func(ctx context.Context, r *runner, who *actor, n int) (callSpec, error) {
		name, ver := "mat-shared", "00000000000000010000000000000001"
		if who.ca.Credential != contract.NoCredential && who.ca.Credential != contract.AcmeTokenCredential &&
			!who.ca.TemporaryPassword && who.ca.Role == contract.Administrator {
			name = fmt.Sprintf("mat-del-view-%d", n)
			var err error
			ver, err = r.createView(ctx, "example.com", name, 20, []string{"192.0.2.0/24"})
			if err != nil {
				return callSpec{}, err
			}
		} else if existing, err := r.getViewVersion(ctx, "example.com", name); err == nil && existing != "" {
			ver = existing
		}
		return callSpec{path: "/zones/example.com/views/" + name, ifMatch: ver}, nil
	},
	"listRRsets": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/zones/example.com/rrsets"}, nil
	},
	"getRRset": func(ctx context.Context, r *runner, _ *actor, n int) (callSpec, error) {
		name := fmt.Sprintf("_acme-challenge.get%d", n)
		if _, err := r.putRRset(ctx, "example.com", name, "TXT", []string{"v"}); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/zones/example.com/rrsets/" + name + "/TXT"}, nil
	},
	"putRRset": func(_ context.Context, _ *runner, _ *actor, n int) (callSpec, error) {
		return callSpec{
			path:    fmt.Sprintf("/zones/example.com/rrsets/_acme-challenge.put%d/TXT", n),
			headers: http.Header{"If-None-Match": {"*"}},
			body:    map[string]any{"records": []string{"v"}},
		}, nil
	},
	"deleteRRset": func(ctx context.Context, r *runner, _ *actor, n int) (callSpec, error) {
		name := fmt.Sprintf("_acme-challenge.del%d", n)
		v, err := r.putRRset(ctx, "example.com", name, "TXT", []string{"v"})
		if err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/zones/example.com/rrsets/" + name + "/TXT", ifMatch: v}, nil
	},
	"createBatch": func(_ context.Context, _ *runner, _ *actor, n int) (callSpec, error) {
		return callSpec{
			path: "/zones/example.com/batches",
			body: map[string]any{
				"changes": []any{map[string]any{
					"op":      "put",
					"name":    fmt.Sprintf("_acme-challenge.batch%d", n),
					"type":    "TXT",
					"records": []string{"v"},
					"version": nil,
				}},
			},
		}, nil
	},
	"listHistory": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/zones/example.com/history"}, nil
	},
	"restoreZone": func(ctx context.Context, r *runner, _ *actor, n int) (callSpec, error) {
		v, err := r.putRRset(ctx, "example.com", fmt.Sprintf("restored%d", n), "A", []string{"192.0.2.1"})
		if err != nil {
			return callSpec{}, err
		}
		return callSpec{
			path:    "/zones/example.com/restore",
			ifMatch: v,
			body:    map[string]any{"scope": "batch", "batch": v},
		}, nil
	},
	"getDnssec": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/zones/example.com/dnssec"}, nil
	},
	"actOnDnssec": func(ctx context.Context, r *runner, who *actor, n int) (callSpec, error) {
		zone := "example.com"
		if who.ca.Role == contract.Administrator && !who.ca.TemporaryPassword {
			zone = fmt.Sprintf("dnssec-%d.example", n)
			if _, err := r.createZone(ctx, zone); err != nil {
				return callSpec{}, err
			}
			// Enable DNSSEC first so set-denial is an allowed action.
			st, err := r.adminCall(ctx, http.MethodGet, "/zones/"+zone+"/dnssec", nil, "", nil)
			if err != nil || st.status != http.StatusOK {
				return callSpec{}, fmt.Errorf("get dnssec %s: err=%w status=%d", zone, err, st.status)
			}
			en, err := r.adminCall(ctx, http.MethodPost, "/zones/"+zone+"/dnssec/enable", map[string]any{}, st.etag, nil)
			if err != nil || en.status != http.StatusOK {
				return callSpec{}, fmt.Errorf("enable dnssec %s: err=%w status=%d body=%s", zone, err, en.status, en.body)
			}
		}
		st, err := r.adminCall(ctx, http.MethodGet, "/zones/"+zone+"/dnssec", nil, "", nil)
		if err != nil || st.status != http.StatusOK {
			return callSpec{}, fmt.Errorf("get dnssec version %s: err=%w status=%d", zone, err, st.status)
		}
		return callSpec{
			path:    "/zones/" + zone + "/dnssec/set-denial",
			ifMatch: st.etag,
			body:    map[string]any{"denial": "nsec"},
		}, nil
	},
	"importDnssecKey": func(ctx context.Context, r *runner, who *actor, n int) (callSpec, error) {
		zone := "example.com"
		canManage := who.ca.Role == contract.Administrator && !who.ca.TemporaryPassword &&
			(who.ca.Credential == contract.SessionCredential || (who.ca.Credential == contract.TokenCredential && who.ca.ManageKeys))
		if canManage {
			zone = fmt.Sprintf("dnssec-imp-%d.example", n)
			if _, err := r.createZone(ctx, zone); err != nil {
				return callSpec{}, err
			}
		}
		st, err := r.adminCall(ctx, http.MethodGet, "/zones/"+zone+"/dnssec", nil, "", nil)
		if err != nil || st.status != http.StatusOK {
			return callSpec{}, fmt.Errorf("get dnssec %s: err=%w status=%d", zone, err, st.status)
		}
		return callSpec{
			path:    "/zones/" + zone + "/dnssec/keys/import",
			ifMatch: st.etag,
			body: map[string]any{
				"private_key":          rolesTestECDSAPEM(),
				"mode":                 "import",
				"ds_already_published": false,
				"denial":               "nsec3",
			},
		}, nil
	},
	"exportDnssecKey": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		keyID, err := r.ensureSignedZone(ctx, "example.com")
		if err != nil {
			return callSpec{}, err
		}
		return callSpec{
			path: "/zones/example.com/dnssec/keys/" + keyID + "/export",
			body: map[string]any{
				"format":     "pkcs8_encrypted_pem",
				"passphrase": rolePassword,
			},
		}, nil
	},
	"setZoneQueryLog": func(ctx context.Context, r *runner, who *actor, _ int) (callSpec, error) {
		v, err := r.zoneVersion(ctx, "example.com")
		if err != nil {
			return callSpec{}, err
		}
		body := map[string]any{"enabled": true, "hours": 6}
		if who.name == "admin-token" {
			body = map[string]any{"enabled": false, "hours": nil}
		}
		return callSpec{
			path:    "/zones/example.com/query-log",
			ifMatch: v,
			body:    body,
		}, nil
	},
	"setZoneEcs": func(ctx context.Context, r *runner, who *actor, _ int) (callSpec, error) {
		v, err := r.zoneVersion(ctx, "example.com")
		if err != nil {
			return callSpec{}, err
		}
		return callSpec{
			path:    "/zones/example.com/ecs",
			ifMatch: v,
			body:    map[string]any{"enabled": who.name != "admin-token"},
		}, nil
	},
	"setZoneOptions": func(ctx context.Context, r *runner, who *actor, _ int) (callSpec, error) {
		v, err := r.zoneVersion(ctx, "example.com")
		if err != nil {
			return callSpec{}, err
		}
		return callSpec{
			path:    "/zones/example.com/options",
			ifMatch: v,
			body:    map[string]any{"confine_to_zone": who.name != "admin-token", "report_channel": nil},
		}, nil
	},
	"setZoneTransfer": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		v, err := r.zoneVersion(ctx, "example.com")
		if err != nil {
			return callSpec{}, err
		}
		return callSpec{
			path:    "/zones/example.com/transfer",
			ifMatch: v,
			body: map[string]any{
				"transfer": map[string]any{
					"allow_transfer": []any{map[string]any{"cidrs": []string{"192.0.2.0/24"}, "transports": []string{"tcp"}}},
				},
			},
		}, nil
	},
	"getZoneTransferStatus": func(context.Context, *runner, *actor, int) (callSpec, error) {
		return callSpec{path: "/zones/example.com/transfer-status"}, nil
	},
	"resyncZone": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if err := r.ensureSecondaryZone(ctx); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/zones/sec.example/resync"}, nil
	},
	"notifyZone": func(context.Context, *runner, *actor, int) (callSpec, error) {
		return callSpec{path: "/zones/example.com/notify"}, nil
	},
	"listCatalogMembers": func(ctx context.Context, r *runner, who *actor, _ int) (callSpec, error) {
		if err := r.ensureCatalogZone(ctx, who); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/zones/cat.example/catalog-members"}, nil
	},
	"addCatalogMember": func(ctx context.Context, r *runner, who *actor, n int) (callSpec, error) {
		if err := r.ensureCatalogZone(ctx, who); err != nil {
			return callSpec{}, err
		}
		v, err := r.zoneVersion(ctx, "cat.example")
		if err != nil {
			return callSpec{}, err
		}
		return callSpec{
			path:    "/zones/cat.example/catalog-members",
			ifMatch: v,
			body:    map[string]any{"zone": fmt.Sprintf("catm%d.example", n), "group": "eu"},
		}, nil
	},
	"deleteCatalogMember": func(ctx context.Context, r *runner, who *actor, n int) (callSpec, error) {
		if err := r.ensureCatalogZone(ctx, who); err != nil {
			return callSpec{}, err
		}
		m := fmt.Sprintf("catdel%d.example", n)
		v, err := r.zoneVersion(ctx, "cat.example")
		if err != nil {
			return callSpec{}, err
		}
		res, err := r.adminCall(ctx, http.MethodPost, "/zones/cat.example/catalog-members", map[string]any{"zone": m}, v, nil)
		if err != nil {
			return callSpec{}, err
		}
		if res.status != http.StatusOK {
			return callSpec{}, fmt.Errorf("seed catalog member %s: status %d", m, res.status)
		}
		v2, err := r.zoneVersion(ctx, "cat.example")
		if err != nil {
			return callSpec{}, err
		}
		return callSpec{
			path:    "/zones/cat.example/catalog-members/" + m,
			ifMatch: v2,
		}, nil
	},
	"listTsigKeys": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/zones/example.com/tsig-keys"}, nil
	},
	"createTsigKey": func(_ context.Context, _ *runner, _ *actor, n int) (callSpec, error) {
		return callSpec{
			path: "/zones/example.com/tsig-keys",
			body: map[string]any{
				"name":       fmt.Sprintf("key-%d", n),
				"algorithm":  "hmac-sha256",
				"acme_only":  false,
				"acme_name":  nil,
				"expires_at": nil,
			},
		}, nil
	},
	"updateTsigKey": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		id, version, err := r.ensureSharedTSIGKey(ctx, "example.com", "mat-shared-tsig")
		if err != nil {
			return callSpec{}, err
		}
		return callSpec{
			path:    "/zones/example.com/tsig-keys/" + id,
			ifMatch: version,
			body: map[string]any{
				"acme_only":  false,
				"acme_name":  nil,
				"expires_at": nil,
			},
		}, nil
	},
	"deleteTsigKey": func(ctx context.Context, r *runner, who *actor, n int) (callSpec, error) {
		id, version := "0123456789abcdef", "00000000000000010000000000000001"
		canManage := !who.ca.TemporaryPassword &&
			(who.ca.Role == contract.Administrator || who.ca.Role == contract.Editor) &&
			(who.ca.Credential == contract.SessionCredential || (who.ca.Credential == contract.TokenCredential && who.ca.ManageKeys))
		if canManage {
			var err error
			id, version, err = r.createTsigKey(ctx, "example.com", fmt.Sprintf("del-key-%d", n))
			if err != nil {
				return callSpec{}, err
			}
		}
		return callSpec{path: "/zones/example.com/tsig-keys/" + id, ifMatch: version}, nil
	},
	"rotateTsigKey": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		id, version, err := r.ensureSharedTSIGKey(ctx, "example.com", "mat-shared-tsig")
		if err != nil {
			return callSpec{}, err
		}
		return callSpec{
			path:    "/zones/example.com/tsig-keys/" + id + "/rotate",
			ifMatch: version,
			body:    map[string]any{"secret": nil},
		}, nil
	},
	"exportTsigKey": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		id, _, err := r.ensureSharedTSIGKey(ctx, "example.com", "mat-shared-tsig")
		if err != nil {
			return callSpec{}, err
		}
		return callSpec{
			path: "/zones/example.com/tsig-keys/" + id + "/export",
			body: map[string]any{"format": "base64"},
		}, nil
	},
	"getKeysSummary": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/keys"}, nil
	},
	"listAllDnssecKeys": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/keys/dnssec"}, nil
	},
	"listAllTsigKeys": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/keys/tsig"}, nil
	},
	"getTlsStatus": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/keys/tls"}, nil
	},
	"installTlsCertificate": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		certPEM, keyPEM := rolesTestSelfSignedPair()
		return callSpec{
			path: "/keys/tls/certificate",
			body: map[string]any{
				"cert_pem": certPEM,
				"key_pem":  keyPEM,
			},
		}, nil
	},
	"generateTlsCsr": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{
			path: "/keys/tls/csr",
			body: map[string]any{
				"common_name":   "ns1.example.net",
				"sans":          []string{"ns1.example.net"},
				"key_algorithm": "ecdsa-p256",
			},
		}, nil
	},
	"cancelTlsCsr": func(ctx context.Context, r *runner, who *actor, _ int) (callSpec, error) {
		canManage := who.ca.Role == contract.Administrator && !who.ca.TemporaryPassword &&
			(who.ca.Credential == contract.SessionCredential || (who.ca.Credential == contract.TokenCredential && who.ca.ManageKeys))
		if canManage {
			_, _ = r.adminCall(ctx, http.MethodPost, "/keys/tls/csr", map[string]any{
				"common_name":   "ns1.example.net",
				"sans":          []string{"ns1.example.net"},
				"key_algorithm": "ecdsa-p256",
			}, "", nil)
		}
		return callSpec{path: "/keys/tls/csr"}, nil
	},
	"exportTlsKey": func(ctx context.Context, r *runner, who *actor, _ int) (callSpec, error) {
		canExport := who.ca.Role == contract.Administrator && !who.ca.TemporaryPassword &&
			((who.ca.Credential == contract.SessionCredential && who.ca.Reauthenticated) ||
				(who.ca.Credential == contract.TokenCredential && who.ca.ExportPrivateKeys))
		if canExport {
			certPEM, keyPEM := rolesTestSelfSignedPair()
			_, _ = r.adminCall(ctx, http.MethodPut, "/keys/tls/certificate", map[string]any{
				"cert_pem": certPEM,
				"key_pem":  keyPEM,
			}, "", nil)
		}
		return callSpec{
			path: "/keys/tls/export",
			body: map[string]any{
				"target":     "tls",
				"format":     "pkcs8_encrypted_pem",
				"passphrase": rolePassword,
			},
		}, nil
	},
	"renewAcmeCertificate": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/keys/tls/acme/renew"}, nil
	},
	"rollAcmeAccountKey": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/keys/tls/acme/roll-account-key"}, nil
	},
	"getSystemKeysStatus": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/keys/system"}, nil
	},
	"generateSystemSecret": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/keys/system/generate-secret"}, nil
	},
	"rotateMasterKey": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{
			path: "/keys/system/rotate-master-key",
			body: map[string]any{
				"confirm": true,
				"force":   true,
			},
		}, nil
	},
	"listTokens": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/tokens"}, nil
	},
	"createToken": func(_ context.Context, _ *runner, who *actor, n int) (callSpec, error) {
		return callSpec{
			path: "/tokens",
			body: map[string]any{
				"name":       fmt.Sprintf("made-%d", n),
				"role":       "viewer",
				"zones":      []string{who.visibleZone()},
				"acme_only":  false,
				"acme_name":  nil,
				"expires_at": nil,
			},
		}, nil
	},
	"deleteToken": func(ctx context.Context, r *runner, who *actor, n int) (callSpec, error) {
		id, version := "0123456789abcdef", "00000000000000010000000000000001"
		if who.cookie != "" && !who.ca.TemporaryPassword {
			var err error
			id, _, version, err = r.createToken(ctx, who.cookie, fmt.Sprintf("del-tok-%d", n), "viewer", []string{who.visibleZone()}, false)
			if err != nil {
				return callSpec{}, err
			}
		}
		return callSpec{path: "/tokens/" + id, ifMatch: version}, nil
	},
	"listUsers": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/users"}, nil
	},
	"createUser": func(_ context.Context, _ *runner, _ *actor, n int) (callSpec, error) {
		return callSpec{
			path: "/users",
			body: map[string]any{
				"username":      fmt.Sprintf("madeuser-%d", n),
				"email":         "made@example.com",
				"administrator": false,
				"password":      tempPassword,
			},
		}, nil
	},
	"getUser": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/users/target"}, nil
	},
	"updateUser": func(ctx context.Context, r *runner, _ *actor, n int) (callSpec, error) {
		res, err := r.adminCall(ctx, http.MethodGet, "/users/target", nil, "", nil)
		if err != nil || res.status != http.StatusOK {
			return callSpec{}, fmt.Errorf("get target user: err=%w status=%d", err, res.status)
		}
		return callSpec{
			path:    "/users/target",
			ifMatch: res.etag,
			body:    map[string]any{"email": fmt.Sprintf("t%d@example.com", n)},
		}, nil
	},
	"deleteUser": func(ctx context.Context, r *runner, who *actor, n int) (callSpec, error) {
		if who.ca.Credential != contract.SessionCredential || who.ca.Role != contract.Administrator || who.ca.TemporaryPassword {
			res, err := r.adminCall(ctx, http.MethodGet, "/users/target", nil, "", nil)
			if err != nil || res.status != http.StatusOK {
				return callSpec{}, fmt.Errorf("get target user: err=%w status=%d", err, res.status)
			}
			return callSpec{path: "/users/target", ifMatch: res.etag}, nil
		}
		name := fmt.Sprintf("deluser-%d", n)
		v, err := r.createUser(ctx, name, tempPassword, false)
		if err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/users/" + name, ifMatch: v}, nil
	},
	"listPermissions": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/users/target/permissions"}, nil
	},
	"getPermission": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/users/target/permissions/example.com"}, nil
	},
	"putPermission": func(ctx context.Context, r *runner, who *actor, n int) (callSpec, error) {
		zone := "other.example"
		if who.ca.Credential == contract.SessionCredential && who.ca.Role == contract.Administrator && !who.ca.TemporaryPassword {
			zone = fmt.Sprintf("perm-put-%d.example", n)
			if _, err := r.createZone(ctx, zone); err != nil {
				return callSpec{}, err
			}
		}
		return callSpec{
			path:    "/users/target/permissions/" + zone,
			headers: http.Header{"If-None-Match": {"*"}},
			body:    map[string]any{"role": "viewer"},
		}, nil
	},
	"deletePermission": func(ctx context.Context, r *runner, who *actor, n int) (callSpec, error) {
		if who.ca.Credential != contract.SessionCredential || who.ca.Role != contract.Administrator || who.ca.TemporaryPassword {
			return callSpec{path: "/users/target/permissions/other.example", ifMatch: "00000000000000010000000000000001"}, nil
		}
		zone := fmt.Sprintf("perm-del-%d.example", n)
		if _, err := r.createZone(ctx, zone); err != nil {
			return callSpec{}, err
		}
		v, err := r.grantPermission(ctx, "target", zone, "viewer")
		if err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/users/target/permissions/" + zone, ifMatch: v}, nil
	},
	"listGroupPermissions": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/users/target/group-permissions"}, nil
	},
	"getGroupPermission": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/users/target/group-permissions/shared-group"}, nil
	},
	"setGroupPermission": func(ctx context.Context, r *runner, who *actor, n int) (callSpec, error) {
		group := "shared-group"
		if who.ca.Credential == contract.SessionCredential && who.ca.Role == contract.Administrator && !who.ca.TemporaryPassword {
			group = fmt.Sprintf("gperm-put-%d", n)
			if _, err := r.createRecordGroup(ctx, group); err != nil {
				return callSpec{}, err
			}
		}
		return callSpec{
			path:    "/users/target/group-permissions/" + group,
			headers: http.Header{"If-None-Match": {"*"}},
			body:    map[string]any{"role": "viewer"},
		}, nil
	},
	"deleteGroupPermission": func(ctx context.Context, r *runner, who *actor, n int) (callSpec, error) {
		if who.ca.Credential != contract.SessionCredential || who.ca.Role != contract.Administrator || who.ca.TemporaryPassword {
			return callSpec{path: "/users/target/group-permissions/shared-group", ifMatch: "00000000000000010000000000000001"}, nil
		}
		group := fmt.Sprintf("gperm-del-%d", n)
		if _, err := r.createRecordGroup(ctx, group); err != nil {
			return callSpec{}, err
		}
		v, err := r.grantGroupPermission(ctx, "target", group, "viewer")
		if err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/users/target/group-permissions/" + group, ifMatch: v}, nil
	},
	"listTenants": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/tenants"}, nil
	},
	"createTenant": func(_ context.Context, _ *runner, _ *actor, n int) (callSpec, error) {
		return callSpec{
			path: "/tenants",
			body: map[string]any{
				"slug":        fmt.Sprintf("mat-t-%d", n),
				"name":        fmt.Sprintf("Matrix Tenant %d", n),
				"description": "roles matrix",
			},
		}, nil
	},
	"getTenant": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if _, err := r.ensureTenant(ctx, "shared-tenant"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/tenants/shared-tenant"}, nil
	},
	"updateTenant": func(ctx context.Context, r *runner, _ *actor, n int) (callSpec, error) {
		v, err := r.ensureTenant(ctx, "shared-tenant")
		if err != nil {
			return callSpec{}, err
		}
		return callSpec{
			path:    "/tenants/shared-tenant",
			ifMatch: v,
			body: map[string]any{
				"name":        fmt.Sprintf("Shared Tenant %d", n),
				"description": "updated",
			},
		}, nil
	},
	"deleteTenant": func(ctx context.Context, r *runner, who *actor, n int) (callSpec, error) {
		if who.ca.Credential != contract.SessionCredential || who.ca.Role != contract.Administrator || who.ca.TemporaryPassword {
			v, err := r.ensureTenant(ctx, "shared-tenant")
			if err != nil {
				return callSpec{}, err
			}
			return callSpec{path: "/tenants/shared-tenant", ifMatch: v}, nil
		}
		slug := fmt.Sprintf("del-t-%d", n)
		v, err := r.createTenant(ctx, slug, "Delete Tenant")
		if err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/tenants/" + slug, ifMatch: v}, nil
	},
	"listTenantMembers": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/tenants/shared-tenant/members"}, nil
	},
	"getTenantMember": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/tenants/shared-tenant/members/target"}, nil
	},
	"setTenantMember": func(ctx context.Context, r *runner, who *actor, n int) (callSpec, error) {
		user := "target"
		if who.ca.Credential == contract.SessionCredential && who.ca.Role == contract.Administrator && !who.ca.TemporaryPassword {
			user = fmt.Sprintf("tmem-put-%d", n)
			if _, err := r.createUser(ctx, user, tempPassword, false); err != nil {
				return callSpec{}, err
			}
		}
		return callSpec{
			path:    "/tenants/shared-tenant/members/" + user,
			headers: http.Header{"If-None-Match": {"*"}},
			body:    map[string]any{"role": "tenant_viewer"},
		}, nil
	},
	"deleteTenantMember": func(ctx context.Context, r *runner, who *actor, n int) (callSpec, error) {
		if who.ca.Credential != contract.SessionCredential || who.ca.Role != contract.Administrator || who.ca.TemporaryPassword {
			return callSpec{path: "/tenants/shared-tenant/members/target", ifMatch: "00000000000000010000000000000001"}, nil
		}
		user := fmt.Sprintf("tmem-del-%d", n)
		if _, err := r.createUser(ctx, user, tempPassword, false); err != nil {
			return callSpec{}, err
		}
		v, err := r.grantTenantMember(ctx, "shared-tenant", user, "tenant_viewer")
		if err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/tenants/shared-tenant/members/" + user, ifMatch: v}, nil
	},
	"listServers": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/servers"}, nil
	},
	"removeServer": func(ctx context.Context, r *runner, who *actor, _ int) (callSpec, error) {
		if who.ca.Role == contract.Administrator && !who.ca.TemporaryPassword && who.ca.Credential != contract.AcmeTokenCredential {
			id, version, err := r.findPeerServer(ctx)
			if err != nil {
				return callSpec{}, err
			}
			if id != "" {
				return callSpec{path: "/servers/" + id, ifMatch: version}, nil
			}
		}
		return callSpec{path: "/servers/0123456789abcdef", ifMatch: "00000000000000010000000000000001"}, nil
	},
	"getQueryLog": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/query-log"}, nil
	},
	"setQueryLog": func(ctx context.Context, r *runner, who *actor, _ int) (callSpec, error) {
		res, err := r.adminCall(ctx, http.MethodGet, "/query-log", nil, "", nil)
		if err != nil || res.status != http.StatusOK {
			return callSpec{}, fmt.Errorf("get query-log: err=%w status=%d", err, res.status)
		}
		body := map[string]any{"enabled": true, "hours": 6}
		if who.name == "admin-token" {
			body = map[string]any{"enabled": false, "hours": nil}
		}
		return callSpec{
			path:    "/query-log",
			ifMatch: res.etag,
			body:    body,
		}, nil
	},
	"listQueries": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/query-log/entries"}, nil
	},
	"exportQueries": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/query-log/export"}, nil
	},
	"importZone": func(_ context.Context, _ *runner, _ *actor, n int) (callSpec, error) {
		return callSpec{
			path: "/zones/example.com/import?dry_run=true",
			body: map[string]any{"format": "bind", "content": fmt.Sprintf("imp%d 300 IN A 192.0.2.1\n", n)},
		}, nil
	},
	"exportZone": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/zones/example.com/export"}, nil
	},
	"listGenerateRules": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/zones/example.com/generate"}, nil
	},
	"createGenerateRule": func(_ context.Context, _ *runner, _ *actor, n int) (callSpec, error) {
		start := (n % 200) + 1
		return callSpec{
			path: "/zones/example.com/generate",
			body: map[string]any{
				"directive": fmt.Sprintf("$GENERATE %d-%d gen-%d-$ A 192.0.2.$", start, start+1, n),
			},
		}, nil
	},
	"previewGenerateRule": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{
			path: "/zones/example.com/generate/preview",
			body: map[string]any{
				"qname": "shared-1.example.com",
				"type":  "A",
			},
		}, nil
	},
	"updateGenerateRule": func(ctx context.Context, r *runner, _ *actor, n int) (callSpec, error) {
		id, ver, err := r.ensureSharedGenerateRule(ctx, "example.com")
		if err != nil {
			return callSpec{}, err
		}
		return callSpec{
			path:    "/zones/example.com/generate/" + id,
			ifMatch: ver,
			body: map[string]any{
				"mode":  "range",
				"start": 1,
				"stop":  5,
				"step":  1,
				"lhs":   fmt.Sprintf("upd%d-$", n),
				"ttl":   300,
				"type":  "A",
				"rhs":   "192.0.2.$",
			},
		}, nil
	},
	"deleteGenerateRule": func(ctx context.Context, r *runner, who *actor, n int) (callSpec, error) {
		var id, ver string
		var err error
		if who.ca.Credential != contract.NoCredential && who.ca.Credential != contract.AcmeTokenCredential &&
			!who.ca.TemporaryPassword && who.ca.Role == contract.Administrator {
			id, ver, err = r.createGenerateRule(ctx, "example.com", fmt.Sprintf("$GENERATE 1-2 del%d-$ A 192.0.2.$", n))
		} else {
			id, ver, err = r.ensureSharedGenerateRule(ctx, "example.com")
		}
		if err != nil {
			return callSpec{}, err
		}
		return callSpec{
			path:    "/zones/example.com/generate/" + id,
			ifMatch: ver,
		}, nil
	},
	"cloneZone": func(_ context.Context, _ *runner, _ *actor, n int) (callSpec, error) {
		return callSpec{
			path: "/zones/example.com/clone",
			body: map[string]any{"target": fmt.Sprintf("clone-%d.example", n)},
		}, nil
	},
	"tlsaFromPEM": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{
			path: "/tools/tlsa-from-pem",
			body: map[string]any{"pem": rolesTestSelfSignedPEM(), "usage": 3, "selector": 1, "matching": 1},
		}, nil
	},
	"getDebug": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/debug"}, nil
	},
	"setDebug": func(ctx context.Context, r *runner, who *actor, _ int) (callSpec, error) {
		res, err := r.adminCall(ctx, http.MethodGet, "/debug", nil, "", nil)
		if err != nil || res.status != http.StatusOK {
			return callSpec{}, fmt.Errorf("get debug: err=%w status=%d", err, res.status)
		}
		body := map[string]any{"enabled": true, "hours": 6}
		if who.name == "admin-token" {
			body = map[string]any{"enabled": false, "hours": nil}
		}
		return callSpec{
			path:    "/debug",
			ifMatch: res.etag,
			body:    body,
		}, nil
	},
	"listAudit": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/audit"}, nil
	},
	"listAccesses": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/access-log"}, nil
	},
	"listRecordGroups": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/record-groups"}, nil
	},
	"createRecordGroup": func(_ context.Context, _ *runner, _ *actor, n int) (callSpec, error) {
		return callSpec{
			path: "/record-groups",
			body: map[string]any{
				"name":        fmt.Sprintf("mgrp-%d", n),
				"description": "matrix group",
			},
		}, nil
	},
	"getRecordGroup": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if _, err := r.ensureRecordGroup(ctx, "shared-group"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/record-groups/shared-group"}, nil
	},
	"updateRecordGroup": func(ctx context.Context, r *runner, _ *actor, n int) (callSpec, error) {
		v, err := r.ensureRecordGroup(ctx, "shared-group")
		if err != nil {
			return callSpec{}, err
		}
		return callSpec{
			path:    "/record-groups/shared-group",
			ifMatch: v,
			body:    map[string]any{"description": fmt.Sprintf("updated-%d", n)},
		}, nil
	},
	"deleteRecordGroup": func(ctx context.Context, r *runner, who *actor, n int) (callSpec, error) {
		if who.ca.Role != contract.Administrator || who.ca.TemporaryPassword ||
			who.ca.Credential == contract.NoCredential || who.ca.Credential == contract.AcmeTokenCredential {
			v, err := r.ensureRecordGroup(ctx, "shared-group")
			if err != nil {
				return callSpec{}, err
			}
			return callSpec{path: "/record-groups/shared-group", ifMatch: v}, nil
		}
		name := fmt.Sprintf("delgrp-%d", n)
		v, err := r.createRecordGroup(ctx, name)
		if err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/record-groups/" + name, ifMatch: v}, nil
	},
	"listGroupRRsets": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if _, err := r.ensureRecordGroup(ctx, "shared-group"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/record-groups/shared-group/rrsets"}, nil
	},
	"putGroupRRset": func(ctx context.Context, r *runner, _ *actor, n int) (callSpec, error) {
		if _, err := r.ensureRecordGroup(ctx, "shared-group"); err != nil {
			return callSpec{}, err
		}
		return callSpec{
			path:    fmt.Sprintf("/record-groups/shared-group/rrsets/rec%d/TXT", n),
			headers: http.Header{"If-None-Match": {"*"}},
			body:    map[string]any{"records": []string{"x"}},
		}, nil
	},
	"deleteGroupRRset": func(ctx context.Context, r *runner, who *actor, n int) (callSpec, error) {
		if _, err := r.ensureRecordGroup(ctx, "shared-group"); err != nil {
			return callSpec{}, err
		}
		owner, ver := "delrec0", "00000000000000010000000000000001"
		if who.ca.Role == contract.Administrator && !who.ca.TemporaryPassword &&
			who.ca.Credential != contract.NoCredential && who.ca.Credential != contract.AcmeTokenCredential {
			owner = fmt.Sprintf("delrec%d", n)
			var err error
			ver, err = r.putGroupRRset(ctx, "shared-group", owner, "TXT", []string{"x"})
			if err != nil {
				return callSpec{}, err
			}
		}
		return callSpec{
			path:    "/record-groups/shared-group/rrsets/" + owner + "/TXT",
			ifMatch: ver,
		}, nil
	},
	"createGroupBatch": func(ctx context.Context, r *runner, _ *actor, n int) (callSpec, error) {
		if _, err := r.ensureRecordGroup(ctx, "shared-group"); err != nil {
			return callSpec{}, err
		}
		return callSpec{
			path: "/record-groups/shared-group/batches",
			body: map[string]any{
				"changes": []any{map[string]any{
					"op": "put", "name": fmt.Sprintf("batch%d", n), "type": "TXT", "records": []string{"x"}, "version": nil,
				}},
			},
		}, nil
	},
	"listGroupZones": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if _, err := r.ensureRecordGroup(ctx, "shared-group"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/record-groups/shared-group/zones"}, nil
	},
	"attachRecordGroup": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if _, err := r.ensureRecordGroup(ctx, "shared-group"); err != nil {
			return callSpec{}, err
		}
		if err := r.ensureGroupAttached(ctx, "shared-group", "example.com", false); err != nil {
			return callSpec{}, err
		}
		return callSpec{
			path: "/record-groups/shared-group/attach",
			body: map[string]any{"targets": []any{map[string]any{"zone": "example.com"}}},
		}, nil
	},
	"detachRecordGroup": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if _, err := r.ensureRecordGroup(ctx, "shared-group"); err != nil {
			return callSpec{}, err
		}
		if err := r.ensureGroupAttached(ctx, "shared-group", "example.com", true); err != nil {
			return callSpec{}, err
		}
		return callSpec{
			path: "/record-groups/shared-group/detach",
			body: map[string]any{"targets": []any{map[string]any{"zone": "example.com"}}},
		}, nil
	},
	"listGroupHistory": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if _, err := r.ensureRecordGroup(ctx, "shared-group"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/record-groups/shared-group/history"}, nil
	},
	"restoreRecordGroup": func(ctx context.Context, r *runner, who *actor, n int) (callSpec, error) {
		if _, err := r.ensureRecordGroup(ctx, "shared-group"); err != nil {
			return callSpec{}, err
		}
		ver := "00000000000000010000000000000001"
		if who.ca.Role == contract.Administrator && !who.ca.TemporaryPassword &&
			who.ca.Credential != contract.NoCredential && who.ca.Credential != contract.AcmeTokenCredential {
			var err error
			ver, err = r.putGroupRRset(ctx, "shared-group", fmt.Sprintf("rst%d", n), "A", []string{"192.0.2.1"})
			if err != nil {
				return callSpec{}, err
			}
		}
		return callSpec{
			path:    "/record-groups/shared-group/restore",
			ifMatch: ver,
			body:    map[string]any{"scope": "batch", "batch": ver},
		}, nil
	},
	"getDomainTree": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/tree"}, nil
	},
	"getZoneTree": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/tree/zone/example.com"}, nil
	},
	"getGroupTree": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if _, err := r.ensureRecordGroup(ctx, "shared-group"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/tree/group/shared-group"}, nil
	},
	"searchRecords": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/search/records?q=example"}, nil
	},

	// F23 Zone certificates (primary shortcut + collection + per-record).
	"getZoneCertificate": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if err := r.ensureZoneCertUploaded(ctx, "example.com"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/zones/example.com/certificate"}, nil
	},
	"deleteZoneCertificate": func(ctx context.Context, r *runner, who *actor, n int) (callSpec, error) {
		if err := r.ensureZoneCertUploaded(ctx, "example.com"); err != nil {
			return callSpec{}, err
		}
		if who.ca.Role == contract.Administrator && !who.ca.TemporaryPassword &&
			who.ca.Credential != contract.NoCredential && who.ca.Credential != contract.AcmeTokenCredential {
			z := fmt.Sprintf("delcert-%d.example", n)
			if _, err := r.createZone(ctx, z); err != nil {
				return callSpec{}, err
			}
			if err := r.ensureZoneCertUploaded(ctx, z); err != nil {
				return callSpec{}, err
			}
			return callSpec{path: "/zones/" + z + "/certificate"}, nil
		}
		return callSpec{path: "/zones/example.com/certificate"}, nil
	},
	"getZoneCertificateBundle": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if err := r.ensureZoneCertUploaded(ctx, "example.com"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/zones/example.com/certificate/bundle"}, nil
	},
	"getZoneCertificateFile": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if err := r.ensureZoneCertUploaded(ctx, "example.com"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/zones/example.com/certificate/files/cert.pem"}, nil
	},
	"configureZoneCertificate": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if err := r.ensureZoneCertUploaded(ctx, "example.com"); err != nil {
			return callSpec{}, err
		}
		return callSpec{
			path: "/zones/example.com/certificate/config",
			body: map[string]any{"enabled": false, "dns01_enabled": false, "include_apex": true, "include_wildcard": true},
		}, nil
	},
	"renewZoneCertificate": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if err := r.ensureZoneCertUploaded(ctx, "example.com"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/zones/example.com/certificate/renew"}, nil
	},
	"revokeZoneCertificate": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if err := r.ensureZoneCertUploaded(ctx, "example.com"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/zones/example.com/certificate/revoke", body: map[string]any{"reason": "superseded", "reissue": false}}, nil
	},
	"uploadZoneCertificate": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		certPEM, keyPEM, err := generateTestSelfSignedCert([]string{"example.com", "*.example.com"})
		if err != nil {
			return callSpec{}, err
		}
		return callSpec{
			path: "/zones/example.com/certificate/upload",
			body: map[string]any{"cert_pem": certPEM, "private_key_pem": keyPEM},
		}, nil
	},
	"listZoneCertificateHistory": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if err := r.ensureZoneCertUploaded(ctx, "example.com"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/zones/example.com/certificate/history"}, nil
	},
	"getZoneCertificateVersion": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if err := r.ensureZoneCertUploaded(ctx, "example.com"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/zones/example.com/certificate/history/1"}, nil
	},
	"listZoneCertificates": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if err := r.ensureZoneCertUploaded(ctx, "example.com"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/zones/example.com/certificates"}, nil
	},
	"createRecordCertificate": func(_ context.Context, _ *runner, _ *actor, n int) (callSpec, error) {
		return callSpec{
			path: "/zones/example.com/certificates",
			body: map[string]any{"record_name": fmt.Sprintf("rec%d.example.com", n), "mode": "manual", "enabled": false},
		}, nil
	},
	"getZoneCertificateById": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if err := r.ensureRecordCertUploaded(ctx, "example.com", "mail.example.com"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/zones/example.com/certificates/mail.example.com"}, nil
	},
	"updateZoneCertificateById": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if err := r.ensureRecordCertUploaded(ctx, "example.com", "mail.example.com"); err != nil {
			return callSpec{}, err
		}
		return callSpec{
			path: "/zones/example.com/certificates/mail.example.com",
			body: map[string]any{"enabled": false},
		}, nil
	},
	"deleteZoneCertificateById": func(ctx context.Context, r *runner, who *actor, n int) (callSpec, error) {
		if err := r.ensureRecordCertUploaded(ctx, "example.com", "mail.example.com"); err != nil {
			return callSpec{}, err
		}
		cid := "mail.example.com"
		if who.ca.Role == contract.Administrator && !who.ca.TemporaryPassword &&
			who.ca.Credential != contract.NoCredential && who.ca.Credential != contract.AcmeTokenCredential {
			cid = fmt.Sprintf("delrec%d.example.com", n)
			res, err := r.adminCall(ctx, http.MethodPost, "/zones/example.com/certificates",
				map[string]any{"record_name": cid, "mode": "manual", "enabled": false}, "", nil)
			if err != nil || (res.status != http.StatusCreated && res.status != http.StatusOK) {
				return callSpec{}, fmt.Errorf("create temp record cert %s: err=%w status=%d body=%s", cid, err, res.status, res.body)
			}
		}
		return callSpec{path: "/zones/example.com/certificates/" + cid}, nil
	},
	"getZoneCertificateBundleById": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if err := r.ensureRecordCertUploaded(ctx, "example.com", "mail.example.com"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/zones/example.com/certificates/mail.example.com/bundle"}, nil
	},
	"getZoneCertificateFileById": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if err := r.ensureRecordCertUploaded(ctx, "example.com", "mail.example.com"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/zones/example.com/certificates/mail.example.com/files/cert.pem"}, nil
	},
	"renewZoneCertificateById": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if err := r.ensureRecordCertUploaded(ctx, "example.com", "mail.example.com"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/zones/example.com/certificates/mail.example.com/renew"}, nil
	},
	"revokeZoneCertificateById": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if err := r.ensureRecordCertUploaded(ctx, "example.com", "mail.example.com"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/zones/example.com/certificates/mail.example.com/revoke", body: map[string]any{"reason": "superseded", "reissue": false}}, nil
	},
	"uploadZoneCertificateById": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if err := r.ensureRecordCertUploaded(ctx, "example.com", "mail.example.com"); err != nil {
			return callSpec{}, err
		}
		certPEM, keyPEM, err := generateTestSelfSignedCert([]string{"mail.example.com"})
		if err != nil {
			return callSpec{}, err
		}
		return callSpec{
			path: "/zones/example.com/certificates/mail.example.com/upload",
			body: map[string]any{"cert_pem": certPEM, "private_key_pem": keyPEM},
		}, nil
	},
	"listZoneCertificateHistoryById": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if err := r.ensureRecordCertUploaded(ctx, "example.com", "mail.example.com"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/zones/example.com/certificates/mail.example.com/history"}, nil
	},
	"getZoneCertificateVersionById": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if err := r.ensureRecordCertUploaded(ctx, "example.com", "mail.example.com"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/zones/example.com/certificates/mail.example.com/history/1"}, nil
	},

	// F23 Zone managed asymmetric/PQC keys.
	"listZoneManagedKeys": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if err := r.ensureManagedKey(ctx, "/zones/example.com/keys", "shared-key"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/zones/example.com/keys"}, nil
	},
	"createZoneManagedKey": func(_ context.Context, _ *runner, _ *actor, n int) (callSpec, error) {
		return callSpec{
			path: "/zones/example.com/keys",
			body: map[string]any{"key_id": fmt.Sprintf("zk-%d", n), "algorithm": "ecdsa-p256"},
		}, nil
	},
	"getZoneManagedKey": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if err := r.ensureManagedKey(ctx, "/zones/example.com/keys", "shared-key"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/zones/example.com/keys/shared-key"}, nil
	},
	"updateZoneManagedKey": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if err := r.ensureManagedKey(ctx, "/zones/example.com/keys", "shared-key"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/zones/example.com/keys/shared-key", body: map[string]any{"rotate_on_renew": false}}, nil
	},
	"deleteZoneManagedKey": func(ctx context.Context, r *runner, who *actor, n int) (callSpec, error) {
		if err := r.ensureManagedKey(ctx, "/zones/example.com/keys", "shared-key"); err != nil {
			return callSpec{}, err
		}
		kid := "shared-key"
		if who.ca.Role == contract.Administrator && !who.ca.TemporaryPassword &&
			who.ca.Credential != contract.NoCredential && who.ca.Credential != contract.AcmeTokenCredential {
			kid = fmt.Sprintf("delzk-%d", n)
			if err := r.ensureManagedKey(ctx, "/zones/example.com/keys", kid); err != nil {
				return callSpec{}, err
			}
		}
		return callSpec{path: "/zones/example.com/keys/" + kid}, nil
	},
	"rotateZoneManagedKey": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if err := r.ensureManagedKey(ctx, "/zones/example.com/keys", "shared-key"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/zones/example.com/keys/shared-key/rotate", body: map[string]any{"reason": "matrix"}}, nil
	},
	"listZoneManagedKeyVersions": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if err := r.ensureManagedKey(ctx, "/zones/example.com/keys", "shared-key"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/zones/example.com/keys/shared-key/versions"}, nil
	},
	"getZoneManagedKeyPrivate": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if err := r.ensureManagedKey(ctx, "/zones/example.com/keys", "shared-key"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/zones/example.com/keys/shared-key/versions/latest/private"}, nil
	},
	"exportZoneManagedKey": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if err := r.ensureManagedKey(ctx, "/zones/example.com/keys", "shared-key"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/zones/example.com/keys/shared-key/versions/latest/export", body: map[string]any{"format": "pkcs8_pem"}}, nil
	},
	"generateZoneManagedKeyCsr": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if err := r.ensureManagedKey(ctx, "/zones/example.com/keys", "shared-key"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/zones/example.com/keys/shared-key/csr", body: map[string]any{"common_name": "example.com"}}, nil
	},

	// F23 Global inventory, ACME profiles, and global managed keys.
	"listAllZoneCertificates": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/keys/zone-certificates"}, nil
	},
	"listZoneCertProfiles": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/keys/zone-certificates/profiles"}, nil
	},
	"rollZoneAcmeAccountKey": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/keys/zone-certificates/accounts/letsencrypt/roll-key", body: map[string]any{"algorithm": "ecdsa-p384"}}, nil
	},
	"listAllManagedKeys": func(_ context.Context, _ *runner, _ *actor, _ int) (callSpec, error) {
		return callSpec{path: "/keys/managed"}, nil
	},
	"createGlobalManagedKey": func(_ context.Context, _ *runner, _ *actor, n int) (callSpec, error) {
		return callSpec{
			path: "/keys/managed",
			body: map[string]any{"key_id": fmt.Sprintf("gk-%d", n), "algorithm": "ecdsa-p256"},
		}, nil
	},
	"getGlobalManagedKey": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if err := r.ensureManagedKey(ctx, "/keys/managed", "shared-global"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/keys/managed/shared-global"}, nil
	},
	"updateGlobalManagedKey": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if err := r.ensureManagedKey(ctx, "/keys/managed", "shared-global"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/keys/managed/shared-global", body: map[string]any{"rotate_on_renew": false}}, nil
	},
	"deleteGlobalManagedKey": func(ctx context.Context, r *runner, who *actor, n int) (callSpec, error) {
		if err := r.ensureManagedKey(ctx, "/keys/managed", "shared-global"); err != nil {
			return callSpec{}, err
		}
		kid := "shared-global"
		if who.ca.Role == contract.Administrator && !who.ca.TemporaryPassword &&
			who.ca.Credential != contract.NoCredential && who.ca.Credential != contract.AcmeTokenCredential {
			kid = fmt.Sprintf("delgk-%d", n)
			if err := r.ensureManagedKey(ctx, "/keys/managed", kid); err != nil {
				return callSpec{}, err
			}
		}
		return callSpec{path: "/keys/managed/" + kid}, nil
	},
	"rotateGlobalManagedKey": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if err := r.ensureManagedKey(ctx, "/keys/managed", "shared-global"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/keys/managed/shared-global/rotate", body: map[string]any{"reason": "matrix"}}, nil
	},
	"listGlobalManagedKeyVersions": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if err := r.ensureManagedKey(ctx, "/keys/managed", "shared-global"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/keys/managed/shared-global/versions"}, nil
	},
	"getGlobalManagedKeyPrivate": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if err := r.ensureManagedKey(ctx, "/keys/managed", "shared-global"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/keys/managed/shared-global/versions/latest/private"}, nil
	},
	"exportGlobalManagedKey": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if err := r.ensureManagedKey(ctx, "/keys/managed", "shared-global"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/keys/managed/shared-global/versions/latest/export", body: map[string]any{"format": "pkcs8_pem"}}, nil
	},
	"generateGlobalManagedKeyCsr": func(ctx context.Context, r *runner, _ *actor, _ int) (callSpec, error) {
		if err := r.ensureManagedKey(ctx, "/keys/managed", "shared-global"); err != nil {
			return callSpec{}, err
		}
		return callSpec{path: "/keys/managed/shared-global/csr", body: map[string]any{"common_name": "global.example.com"}}, nil
	},
}

func generateTestSelfSignedCert(sans []string) (certPEM, keyPEM string, err error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(now.UnixNano()),
		Subject:               pkix.Name{CommonName: sans[0]},
		DNSNames:              sans,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		return "", "", err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})), nil
}

func (r *runner) ensureZoneCertUploaded(ctx context.Context, zone string) error {
	getRes, err := r.adminCall(ctx, http.MethodGet, "/zones/"+zone+"/certificate", nil, "", nil)
	if err != nil {
		return err
	}
	if getRes.status == http.StatusOK {
		if m, merr := decodeMap(getRes.body); merr == nil {
			if cv, ok := m["current_version"].(float64); ok && cv > 0 {
				return nil
			}
		}
	}
	certPEM, keyPEM, err := generateTestSelfSignedCert([]string{zone, "*." + zone})
	if err != nil {
		return err
	}
	upRes, err := r.adminCall(ctx, http.MethodPut, "/zones/"+zone+"/certificate/upload",
		map[string]any{"cert_pem": certPEM, "private_key_pem": keyPEM}, "", nil)
	if err != nil || upRes.status != http.StatusOK {
		return fmt.Errorf("upload default zone cert for %s: err=%w status=%d body=%s", zone, err, upRes.status, upRes.body)
	}
	return nil
}

func (r *runner) ensureRecordCertUploaded(ctx context.Context, zone, certID string) error {
	getRes, err := r.adminCall(ctx, http.MethodGet, "/zones/"+zone+"/certificates/"+certID, nil, "", nil)
	if err == nil && getRes.status == http.StatusOK {
		if m, merr := decodeMap(getRes.body); merr == nil {
			if cv, ok := m["current_version"].(float64); ok && cv > 0 {
				return nil
			}
		}
	} else {
		crRes, cerr := r.adminCall(ctx, http.MethodPost, "/zones/"+zone+"/certificates",
			map[string]any{"record_name": certID, "mode": "manual", "enabled": false}, "", nil)
		if cerr != nil || (crRes.status != http.StatusCreated && crRes.status != http.StatusOK) {
			return fmt.Errorf("create record cert %s: err=%w status=%d body=%s", certID, cerr, crRes.status, crRes.body)
		}
	}
	certPEM, keyPEM, err := generateTestSelfSignedCert([]string{certID})
	if err != nil {
		return err
	}
	upRes, err := r.adminCall(ctx, http.MethodPut, "/zones/"+zone+"/certificates/"+certID+"/upload",
		map[string]any{"cert_pem": certPEM, "private_key_pem": keyPEM}, "", nil)
	if err != nil || upRes.status != http.StatusOK {
		return fmt.Errorf("upload record cert %s: err=%w status=%d body=%s", certID, err, upRes.status, upRes.body)
	}
	return nil
}

func (r *runner) ensureManagedKey(ctx context.Context, basePath, keyID string) error {
	getRes, err := r.adminCall(ctx, http.MethodGet, basePath+"/"+keyID, nil, "", nil)
	if err == nil && getRes.status == http.StatusOK {
		return nil
	}
	crRes, cerr := r.adminCall(ctx, http.MethodPost, basePath,
		map[string]any{"key_id": keyID, "algorithm": "ecdsa-p256"}, "", nil)
	if cerr != nil || (crRes.status != http.StatusCreated && crRes.status != http.StatusOK) {
		return fmt.Errorf("create managed key %s at %s: err=%w status=%d body=%s", keyID, basePath, cerr, crRes.status, crRes.body)
	}
	return nil
}

// runMatrix executes every active F2 operation from openapi.yaml against every actor over the real
// network via the reverse proxy, validates every response against the OpenAPI contract, and verifies
// every pending future-phase operation still returns 404 route_not_found.
func (r *runner) runMatrix(ctx context.Context) error {
	if err := checkCoverage(r.contract, activeOperations, pendingOperations); err != nil {
		return fmt.Errorf("openapi.yaml coverage check failed:\n%w", err)
	}

	seq := 0
	totalCalls := 0
	pendingChecked := 0

	for _, op := range r.contract.Operations {
		if _, isPending := pendingOperations[op.ID]; isPending {
			pendingChecked++
			path := strings.NewReplacer("{", "", "}", "").Replace(op.Path)
			res, err := doRequest(ctx, r.client, r.proxyHTTPS, callSpec{
				method:   op.Method,
				path:     path,
				cookie:   r.adminSession,
				clientIP: r.nextIP(),
			})
			if err != nil {
				return fmt.Errorf("pending %s (%s %s): %w", op.ID, op.Method, op.Path, err)
			}
			if res.status != http.StatusNotFound || res.problem.Code != "route_not_found" {
				return fmt.Errorf("pending %s (%s %s) returned status %d code %q (expected 404 route_not_found; if implemented, move to activeOperations)",
					op.ID, op.Method, op.Path, res.status, res.problem.Code)
			}
			if err := r.contract.CheckUnrouted(res.toExchange()); err != nil {
				return fmt.Errorf("pending %s contract check: %w", op.ID, err)
			}
			continue
		}

		builder := activeOperations[op.ID]
		for _, who := range r.actors {
			seq++
			totalCalls++
			spec, err := builder(ctx, r, who, seq)
			if err != nil {
				return fmt.Errorf("%s as %s: build request: %w", op.ID, who.name, err)
			}
			spec.method = op.Method
			if !spec.overrideCred && spec.cookie == "" && spec.token == "" {
				spec.cookie = who.cookie
				spec.token = who.token
			}
			if spec.clientIP == "" {
				spec.clientIP = r.nextIP()
			}
			if err := r.pacer.wait(ctx, who.paceKey()); err != nil {
				return err
			}
			res, err := doRequest(ctx, r.client, r.proxyHTTPS, spec)
			if err != nil {
				return fmt.Errorf("%s (%s %s) as %s: request failed: %w", op.ID, op.Method, op.Path, who.name, err)
			}

			var secrets []string
			if who.token != "" {
				secrets = append(secrets, who.token)
			}
			if who.password != "" {
				secrets = append(secrets, who.password)
			}
			if err := r.contract.Check(op, res.toExchange(secrets...)); err != nil {
				return fmt.Errorf("%s (%s %s) as %s: OpenAPI validation failed: %w\nbody: %s",
					op.ID, op.Method, op.Path, who.name, err, res.body)
			}

			wantStatus, wantCode := op.Refusal(who.ca)
			if wantStatus != 0 {
				if res.status != wantStatus || res.problem.Code != wantCode {
					return fmt.Errorf("%s (%s %s) as %s: got status %d code %q, want %d %q\nbody: %s",
						op.ID, op.Method, op.Path, who.name, res.status, res.problem.Code, wantStatus, wantCode, res.body)
				}
			} else if res.status < 200 || res.status >= 300 {
				// On a standalone server without peers registered in the store, DELETE /servers/{server}
				// has no peer to remove: reaching 404 not_found proves authorization succeeded.
				standaloneNoPeer := op.ID == "removeServer" && spec.path == "/servers/0123456789abcdef" &&
					res.status == http.StatusNotFound && res.problem.Code == "not_found"
				// In environments without a file destination for query logs (such as in-process unit tests),
				// GET /query-log/entries answers 409 log_unavailable after authorization succeeds.
				queryLogUnavailable := (op.ID == "listQueries" || op.ID == "exportQueries") &&
					res.status == http.StatusConflict && res.problem.Code == "log_unavailable"
				// In environments without a configured TLS manager (such as the in-process roles unit test),
				// server TLS operations answer 409 tls_not_configured after authorization/reauth succeeds.
				tlsNotConfigured := (op.ID == "installTlsCertificate" || op.ID == "generateTlsCsr" ||
					op.ID == "cancelTlsCsr" || op.ID == "exportTlsKey") &&
					res.status == http.StatusConflict && res.problem.Code == "tls_not_configured"
				// On servers without ACME enabled (the default in both in-process and Docker matrix tests),
				// ACME operations answer 409 acme_not_configured or zone_certificate_disabled after authorization succeeds.
				acmeNotConfigured := (op.ID == "renewAcmeCertificate" || op.ID == "rollAcmeAccountKey" ||
					op.ID == "renewZoneCertificate" || op.ID == "renewZoneCertificateById" ||
					op.ID == "revokeZoneCertificate" || op.ID == "revokeZoneCertificateById" ||
					op.ID == "rollZoneAcmeAccountKey") &&
					res.status == http.StatusConflict &&
					(res.problem.Code == "acme_not_configured" || res.problem.Code == "zone_certificate_disabled")
				if !standaloneNoPeer && !queryLogUnavailable && !tlsNotConfigured && !acmeNotConfigured {
					return fmt.Errorf("%s (%s %s) as %s: allowed operation got status %d code %q\nbody: %s",
						op.ID, op.Method, op.Path, who.name, res.status, res.problem.Code, res.body)
				}
			}
		}
	}

	_, _ = fmt.Fprintf(r.out, "roles: matrix passed (%d active operations x %d actors = %d live checks; %d pending routes)\n",
		len(activeOperations), len(r.actors), totalCalls, pendingChecked)
	return nil
}

// checkEncodedSlash exercises RFC 2317 classless reverse zones containing %2F (and %5C047)
// through the real reverse proxy (task 124).
func (r *runner) checkEncodedSlash(ctx context.Context) error {
	const (
		zoneName  = "0/25.2.0.192.in-addr.arpa"
		zonePct2F = "0%2F25.2.0.192.in-addr.arpa"
		zoneEsc47 = "0%5C04725.2.0.192.in-addr.arpa"
	)
	if _, err := r.createZone(ctx, zoneName); err != nil {
		return fmt.Errorf("create RFC 2317 zone: %w", err)
	}

	// adminRaw executes a paced raw-path request with the runner's admin session so it never
	// bursts past the 20 req/s per-session rate limit right before runMatrix starts.
	adminRaw := func(method, rawPath string, ifMatch string, headers http.Header, body any) (callResult, error) {
		if err := r.pacer.wait(ctx, "setup-admin"); err != nil {
			return callResult{}, err
		}
		return doRequest(ctx, r.client, r.proxyHTTPS, callSpec{
			method:   method,
			rawPath:  rawPath,
			cookie:   r.adminSession,
			ifMatch:  ifMatch,
			headers:  headers,
			body:     body,
			clientIP: r.nextIP(),
		})
	}

	// GET with %2F behind proxy.
	res, err := adminRaw(http.MethodGet, apiPrefix+"/zones/"+zonePct2F, "", nil, nil)
	if err != nil || res.status != http.StatusOK {
		return fmt.Errorf("GET zone with %%2F behind proxy: err=%w status=%d body=%s", err, res.status, res.body)
	}
	zoneVer := res.etag

	// GET with %5C047 (\047 fallback) behind proxy.
	res, err = adminRaw(http.MethodGet, apiPrefix+"/zones/"+zoneEsc47, "", nil, nil)
	if err != nil || res.status != http.StatusOK {
		return fmt.Errorf("GET zone with %%5C047 behind proxy: err=%w status=%d body=%s", err, res.status, res.body)
	}

	// PUT and GET PTR RRset via %2F behind proxy.
	res, err = adminRaw(http.MethodPut, apiPrefix+"/zones/"+zonePct2F+"/rrsets/1/PTR", "",
		http.Header{"If-None-Match": {"*"}}, map[string]any{"records": []string{"host1.example.com."}})
	if err != nil || (res.status != http.StatusOK && res.status != http.StatusCreated) {
		return fmt.Errorf("PUT PTR via %%2F behind proxy: err=%w status=%d body=%s", err, res.status, res.body)
	}
	res, err = adminRaw(http.MethodGet, apiPrefix+"/zones/"+zonePct2F+"/rrsets/1/PTR", "", nil, nil)
	if err != nil || res.status != http.StatusOK {
		return fmt.Errorf("GET PTR via %%2F behind proxy: err=%w status=%d body=%s", err, res.status, res.body)
	}

	// Grant viewer permission via %2F behind proxy and verify viewer read allowed / write forbidden.
	permRes, err := adminRaw(http.MethodPut, apiPrefix+"/users/mat-viewer/permissions/"+zonePct2F, "",
		http.Header{"If-None-Match": {"*"}}, map[string]any{"role": "viewer"})
	if err != nil || (permRes.status != http.StatusOK && permRes.status != http.StatusCreated) {
		return fmt.Errorf("PUT permission via %%2F behind proxy: err=%w status=%d body=%s", err, permRes.status, permRes.body)
	}

	var viewerCookie string
	for _, a := range r.actors {
		if a.name == "viewer" {
			viewerCookie = a.cookie
			break
		}
	}
	res, err = doRequest(ctx, r.client, r.proxyHTTPS, callSpec{
		method:   http.MethodGet,
		rawPath:  apiPrefix + "/zones/" + zonePct2F,
		cookie:   viewerCookie,
		clientIP: r.nextIP(),
	})
	if err != nil || res.status != http.StatusOK {
		return fmt.Errorf("viewer GET %%2F zone behind proxy: err=%w status=%d body=%s", err, res.status, res.body)
	}
	res, err = doRequest(ctx, r.client, r.proxyHTTPS, callSpec{
		method:   http.MethodPut,
		rawPath:  apiPrefix + "/zones/" + zonePct2F + "/rrsets/2/PTR",
		cookie:   viewerCookie,
		clientIP: r.nextIP(),
		headers:  http.Header{"If-None-Match": {"*"}},
		body:     map[string]any{"records": []string{"host2.example.com."}},
	})
	if err != nil || res.status != http.StatusForbidden || res.problem.Code != "forbidden" {
		return fmt.Errorf("viewer PUT %%2F zone behind proxy: err=%w status=%d code=%q, want 403 forbidden", err, res.status, res.problem.Code)
	}

	// Unescaped slash must not match the zone route; encoded /api%2Fv1%2Fzones must be 404.
	res, err = adminRaw(http.MethodGet, apiPrefix+"/zones/"+zoneName, "", nil, nil)
	if err != nil || res.status != http.StatusNotFound || res.problem.Code != "route_not_found" {
		return fmt.Errorf("unescaped slash behind proxy: err=%w status=%d code=%q, want 404 route_not_found", err, res.status, res.problem.Code)
	}
	res, err = adminRaw(http.MethodGet, "/api%2Fv1%2Fzones", "", nil, nil)
	if err != nil || res.status != http.StatusNotFound {
		return fmt.Errorf("encoded /api%%2Fv1%%2Fzones behind proxy: err=%w status=%d, want 404", err, res.status)
	}

	// Clean up zone via %2F.
	res, err = adminRaw(http.MethodDelete, apiPrefix+"/zones/"+zonePct2F, zoneVer, nil, nil)
	if err != nil || res.status != http.StatusNoContent {
		return fmt.Errorf("DELETE %%2F zone behind proxy: err=%w status=%d body=%s", err, res.status, res.body)
	}

	_, _ = fmt.Fprintf(r.out, "roles: %%2F behind reverse proxy checks passed (%%2F and %%5C047 read/write/permissions, unescaped / rejected)\n")
	return nil
}

// checkAccountHeader verifies X-UDNS-Account, X-UDNS-Request CSRF protection, and ACME token scoping
// against the real server over the network.
func (r *runner) checkAccountHeader(ctx context.Context) error {
	var adminActor, editorActor, adminTokActor, acmeTokActor *actor
	for _, a := range r.actors {
		switch a.name {
		case "admin":
			adminActor = a
		case "editor":
			editorActor = a
		case "admin-token":
			adminTokActor = a
		case "acme-token":
			acmeTokActor = a
		}
	}

	// 1. Matching X-UDNS-Account on session read succeeds.
	res, err := doRequest(ctx, r.client, r.proxyHTTPS, callSpec{
		method:   http.MethodGet,
		path:     "/me",
		cookie:   editorActor.cookie,
		clientIP: r.nextIP(),
		headers:  http.Header{"X-UDNS-Account": {editorActor.username}},
	})
	if err != nil || res.status != http.StatusOK {
		return fmt.Errorf("matching X-UDNS-Account GET /me: err=%w status=%d body=%s", err, res.status, res.body)
	}

	// 2. Mismatched X-UDNS-Account on session read returns 401 wrong_account.
	res, err = doRequest(ctx, r.client, r.proxyHTTPS, callSpec{
		method:   http.MethodGet,
		path:     "/zones",
		cookie:   editorActor.cookie,
		clientIP: r.nextIP(),
		headers:  http.Header{"X-UDNS-Account": {adminActor.username}},
	})
	if err != nil || res.status != http.StatusUnauthorized || res.problem.Code != "wrong_account" {
		return fmt.Errorf("mismatched X-UDNS-Account GET /zones: err=%w status=%d code=%q, want 401 wrong_account", err, res.status, res.problem.Code)
	}

	// 3. Mismatched X-UDNS-Account on session write returns 401 wrong_account and writes NOTHING.
	res, err = doRequest(ctx, r.client, r.proxyHTTPS, callSpec{
		method:   http.MethodPut,
		path:     "/zones/example.com/rrsets/wrong-acct/A",
		cookie:   editorActor.cookie,
		clientIP: r.nextIP(),
		headers:  http.Header{"If-None-Match": {"*"}, "X-UDNS-Account": {adminActor.username}},
		body:     map[string]any{"records": []string{"192.0.2.99"}},
	})
	if err != nil || res.status != http.StatusUnauthorized || res.problem.Code != "wrong_account" {
		return fmt.Errorf("mismatched X-UDNS-Account PUT rrset: err=%w status=%d code=%q, want 401 wrong_account", err, res.status, res.problem.Code)
	}
	checkRes, err := r.adminCall(ctx, http.MethodGet, "/zones/example.com/rrsets/wrong-acct/A", nil, "", nil)
	if err != nil || checkRes.status != http.StatusNotFound {
		return fmt.Errorf("wrong_account write must not persist: err=%w status=%d", err, checkRes.status)
	}

	// 4. X-UDNS-Account is ignored with a Bearer token.
	res, err = doRequest(ctx, r.client, r.proxyHTTPS, callSpec{
		method:   http.MethodGet,
		path:     "/me",
		token:    adminTokActor.token,
		clientIP: r.nextIP(),
		headers:  http.Header{"X-UDNS-Account": {"someone-else"}},
	})
	if err != nil || res.status != http.StatusOK {
		return fmt.Errorf("X-UDNS-Account with token must be ignored: err=%w status=%d body=%s", err, res.status, res.body)
	}

	// 5. X-UDNS-Account without a credential is never accepted as authentication.
	res, err = doRequest(ctx, r.client, r.proxyHTTPS, callSpec{
		method:   http.MethodGet,
		path:     "/me",
		clientIP: r.nextIP(),
		headers:  http.Header{"X-UDNS-Account": {adminActor.username}},
	})
	if err != nil || res.status != http.StatusUnauthorized || res.problem.Code != "authentication_required" {
		return fmt.Errorf("X-UDNS-Account without session: err=%w status=%d code=%q, want 401 authentication_required", err, res.status, res.problem.Code)
	}

	// 6. Empty and repeated X-UDNS-Account return 400 malformed_request.
	for name, vals := range map[string][]string{"empty": {""}, "repeated": {editorActor.username, editorActor.username}} {
		res, err = doRequest(ctx, r.client, r.proxyHTTPS, callSpec{
			method:   http.MethodGet,
			path:     "/me",
			cookie:   editorActor.cookie,
			clientIP: r.nextIP(),
			headers:  http.Header{"X-UDNS-Account": vals},
		})
		if err != nil || res.status != http.StatusBadRequest || res.problem.Code != "malformed_request" {
			return fmt.Errorf("%s X-UDNS-Account: err=%w status=%d code=%q, want 400 malformed_request", name, err, res.status, res.problem.Code)
		}
	}

	// 7. Missing X-UDNS-Request: web on session write returns 403 forged_request.
	res, err = doRequest(ctx, r.client, r.proxyHTTPS, callSpec{
		method:   http.MethodPut,
		path:     "/zones/example.com/rrsets/csrf-check/A",
		cookie:   editorActor.cookie,
		noOrigin: true,
		clientIP: r.nextIP(),
		headers:  http.Header{"If-None-Match": {"*"}},
		body:     map[string]any{"records": []string{"192.0.2.100"}},
	})
	if err != nil || res.status != http.StatusForbidden || res.problem.Code != "forged_request" {
		return fmt.Errorf("session write without X-UDNS-Request: err=%w status=%d code=%q, want 403 forged_request", err, res.status, res.problem.Code)
	}

	// 8. ACME-only token cannot edit non-ACME RRsets (403 credential_not_accepted).
	res, err = doRequest(ctx, r.client, r.proxyHTTPS, callSpec{
		method:   http.MethodPut,
		path:     "/zones/example.com/rrsets/non-acme-host/A",
		token:    acmeTokActor.token,
		clientIP: r.nextIP(),
		headers:  http.Header{"If-None-Match": {"*"}},
		body:     map[string]any{"records": []string{"192.0.2.101"}},
	})
	if err != nil || res.status != http.StatusForbidden || res.problem.Code != "credential_not_accepted" {
		return fmt.Errorf("ACME token on non-ACME RRset: err=%w status=%d code=%q, want 403 credential_not_accepted", err, res.status, res.problem.Code)
	}

	_, _ = fmt.Fprintf(r.out, "roles: X-UDNS-Account, CSRF and ACME-token checks passed\n")
	return nil
}

// checkGenerateMultiTenant validates F21 $GENERATE authorization boundaries:
//   - manage_generate=false vs manage_generate=true on Editor
//   - views_mode="explicit" (@default=none -> 403 view_access_denied, unlisted view -> 404 not_found, allowed view -> 200)
//   - linked_pair cross-tenant 404 not_found anti-oracle and D-0067 inherited_pair source sanitization
func (r *runner) checkGenerateMultiTenant(ctx context.Context) error {
	const (
		fwdZone = "gen-mt.example"
		revZone = "113.0.203.in-addr.arpa"
	)
	if _, err := r.createZone(ctx, fwdZone); err != nil {
		return fmt.Errorf("create %s: %w", fwdZone, err)
	}
	if _, err := r.createZone(ctx, revZone); err != nil {
		return fmt.Errorf("create %s: %w", revZone, err)
	}
	if _, err := r.createView(ctx, fwdZone, "allow-v", 10, []string{"192.0.2.0/24"}); err != nil {
		return fmt.Errorf("create view allow-v: %w", err)
	}
	if _, err := r.createView(ctx, fwdZone, "hidden-v", 20, []string{"198.51.100.0/24"}); err != nil {
		return fmt.Errorf("create view hidden-v: %w", err)
	}

	// 1. Editor without manage_generate vs with manage_generate=true.
	if _, err := r.createUser(ctx, "gen-ed", tempPassword, false); err != nil {
		return err
	}
	edCookie, err := r.signInPermanent(ctx, "gen-ed", tempPassword, rolePassword)
	if err != nil {
		return err
	}
	permVer, err := r.grantPermission(ctx, "gen-ed", fwdZone, "editor")
	if err != nil {
		return err
	}

	// Read and preview allowed for Editor without manage_generate.
	res, err := doRequest(ctx, r.client, r.proxyHTTPS, callSpec{
		method: http.MethodGet, path: "/zones/" + fwdZone + "/generate", cookie: edCookie, clientIP: r.nextIP(),
	})
	if err != nil || res.status != http.StatusOK {
		return fmt.Errorf("editor GET generate: err=%w status=%d body=%s", err, res.status, res.body)
	}
	// Create denied without manage_generate.
	res, err = doRequest(ctx, r.client, r.proxyHTTPS, callSpec{
		method: http.MethodPost, path: "/zones/" + fwdZone + "/generate", cookie: edCookie, clientIP: r.nextIP(),
		body: map[string]any{"directive": "$GENERATE 1-5 no-cap-$ A 203.0.113.$"},
	})
	if err != nil || res.status != http.StatusForbidden || res.problem.Code != "forbidden" {
		return fmt.Errorf("editor without manage_generate POST generate: err=%w status=%d code=%q, want 403 forbidden", err, res.status, res.problem.Code)
	}

	// Grant manage_generate=true to gen-ed on fwdZone (still NO access to revZone).
	upPerm, err := r.adminCall(ctx, http.MethodPut, "/users/gen-ed/permissions/"+fwdZone, map[string]any{
		"role":         "editor",
		"capabilities": map[string]any{"manage_generate": true},
	}, permVer, nil)
	if err != nil || upPerm.status != http.StatusOK {
		return fmt.Errorf("grant manage_generate to gen-ed: err=%w status=%d body=%s", err, upPerm.status, upPerm.body)
	}
	res, err = doRequest(ctx, r.client, r.proxyHTTPS, callSpec{
		method: http.MethodPost, path: "/zones/" + fwdZone + "/generate", cookie: edCookie, clientIP: r.nextIP(),
		body: map[string]any{"directive": "$GENERATE 1-5 cap-ok-$ A 203.0.113.$"},
	})
	if err != nil || res.status != http.StatusOK {
		return fmt.Errorf("editor with manage_generate POST generate: err=%w status=%d body=%s", err, res.status, res.body)
	}

	// 2. Cross-tenant linked_pair anti-oracle: both existing-out-of-scope revZone and nonexistent zone must return 404 not_found.
	for _, targetRev := range []string{revZone, "99.0.203.in-addr.arpa"} {
		res, err = doRequest(ctx, r.client, r.proxyHTTPS, callSpec{
			method: http.MethodPost, path: "/zones/" + fwdZone + "/generate", cookie: edCookie, clientIP: r.nextIP(),
			body: map[string]any{
				"mode":        "cidr",
				"cidr":        "203.0.113.0/29",
				"type":        "A",
				"template":    "pair-{ip}",
				"linked_pair": true,
				"linked_zone": targetRev,
			},
		})
		if err != nil || res.status != http.StatusNotFound || res.problem.Code != "not_found" {
			return fmt.Errorf("cross-tenant linked_pair to %s: err=%w status=%d code=%q, want 404 not_found", targetRev, err, res.status, res.problem.Code)
		}
	}

	// 3. views_mode="explicit" with @default=none, allow-v=editor, hidden-v unlisted.
	if _, err := r.createUser(ctx, "gen-ved", tempPassword, false); err != nil {
		return err
	}
	vedCookie, err := r.signInPermanent(ctx, "gen-ved", tempPassword, rolePassword)
	if err != nil {
		return err
	}
	vpRes, err := r.adminCall(ctx, http.MethodPut, "/users/gen-ved/permissions/"+fwdZone, map[string]any{
		"role":         "editor",
		"views_mode":   "explicit",
		"views":        []any{map[string]any{"view": "@default", "role": "none"}, map[string]any{"view": "allow-v", "role": "editor"}},
		"capabilities": map[string]any{"manage_generate": true},
	}, "", http.Header{"If-None-Match": {"*"}})
	if err != nil || (vpRes.status != http.StatusOK && vpRes.status != http.StatusCreated) {
		return fmt.Errorf("grant explicit view perm to gen-ved: err=%w status=%d body=%s", err, vpRes.status, vpRes.body)
	}
	// @default == none -> 403 view_access_denied
	res, err = doRequest(ctx, r.client, r.proxyHTTPS, callSpec{
		method: http.MethodGet, path: "/zones/" + fwdZone + "/generate", cookie: vedCookie, clientIP: r.nextIP(),
	})
	if err != nil || res.status != http.StatusForbidden || res.problem.Code != "view_access_denied" {
		return fmt.Errorf("explicit @default=none GET generate: err=%w status=%d code=%q, want 403 view_access_denied", err, res.status, res.problem.Code)
	}
	// Unlisted hidden view -> 404 not_found
	res, err = doRequest(ctx, r.client, r.proxyHTTPS, callSpec{
		method: http.MethodGet, path: "/zones/" + fwdZone + "/generate?view=hidden-v", cookie: vedCookie, clientIP: r.nextIP(),
	})
	if err != nil || res.status != http.StatusNotFound || res.problem.Code != "not_found" {
		return fmt.Errorf("explicit hidden-v GET generate: err=%w status=%d code=%q, want 404 not_found", err, res.status, res.problem.Code)
	}
	// Allowed view -> 200 on list and create
	res, err = doRequest(ctx, r.client, r.proxyHTTPS, callSpec{
		method: http.MethodPost, path: "/zones/" + fwdZone + "/generate?view=allow-v", cookie: vedCookie, clientIP: r.nextIP(),
		body: map[string]any{"directive": "$GENERATE 1-4 vhost-$ A 192.0.2.$"},
	})
	if err != nil || res.status != http.StatusOK {
		return fmt.Errorf("explicit allow-v POST generate: err=%w status=%d body=%s", err, res.status, res.body)
	}

	// 4. D-0067 cross-tenant sanitization on inherited_pair rule seen by a reverse-only viewer.
	linkedRes, err := r.adminCall(ctx, http.MethodPost, "/zones/"+fwdZone+"/generate", map[string]any{
		"mode":        "cidr",
		"cidr":        "203.0.113.0/29",
		"type":        "A",
		"template":    "pub-{ip}",
		"linked_pair": true,
		"linked_zone": revZone,
	}, "", nil)
	if err != nil || linkedRes.status != http.StatusOK {
		return fmt.Errorf("admin create linked_pair rule: err=%w status=%d body=%s", err, linkedRes.status, linkedRes.body)
	}
	if _, err := r.createUser(ctx, "gen-rev-viewer", tempPassword, false); err != nil {
		return err
	}
	revViewerCookie, err := r.signInPermanent(ctx, "gen-rev-viewer", tempPassword, rolePassword)
	if err != nil {
		return err
	}
	if _, err := r.grantPermission(ctx, "gen-rev-viewer", revZone, "viewer"); err != nil {
		return err
	}
	revList, err := doRequest(ctx, r.client, r.proxyHTTPS, callSpec{
		method: http.MethodGet, path: "/zones/" + revZone + "/generate", cookie: revViewerCookie, clientIP: r.nextIP(),
	})
	if err != nil || revList.status != http.StatusOK {
		return fmt.Errorf("rev-viewer GET generate: err=%w status=%d body=%s", err, revList.status, revList.body)
	}
	m, err := decodeMap(revList.body)
	if err != nil {
		return err
	}
	items, _ := m["items"].([]any)
	foundInherited := false
	for _, raw := range items {
		item, _ := raw.(map[string]any)
		if inh, _ := item["inherited_pair"].(bool); inh {
			foundInherited = true
			if item["source_zone"] != nil || item["source_view"] != nil || item["linked_zone"] != nil {
				return fmt.Errorf("D-0067 leak on inherited_pair rule for reverse-only viewer: %v", item)
			}
		}
	}
	if !foundInherited {
		return fmt.Errorf("expected inherited_pair rule on %s, got: %s", revZone, revList.body)
	}

	_, _ = fmt.Fprintf(r.out, "roles: F21 $GENERATE multi-tenant checks passed (manage_generate, views_mode=explicit, linked_pair 404 anti-oracle, D-0067 sanitization)\n")
	return nil
}

// checkNavigationMultiTenant verifies F22 numbered pagination, compact zones, lazy /tree* isolation,
// and /search/records zero-oracle & RE2 invalid_regex behavior across multi-tenant actors (specs/024).
func (r *runner) checkNavigationMultiTenant(ctx context.Context) error {
	const (
		visZone = "nav-vis.example.com"
		subZone = "api.nav-vis.example.com"
		hidZone = "nav-hid.other-tld"
		visGrp  = "nav-shared-grp"
	)
	for _, z := range []string{visZone, subZone, hidZone} {
		if _, err := r.createZone(ctx, z); err != nil {
			return err
		}
	}
	if _, err := r.createRecordGroup(ctx, visGrp); err != nil {
		return err
	}
	if _, err := r.putGroupRRset(ctx, visGrp, "cdn", "A", []string{"192.0.2.55"}); err != nil {
		return err
	}
	// Attach visGrp to BOTH visZone and hidZone so linked_zones filtering is proven!
	for _, target := range []string{visZone, hidZone} {
		res, err := r.adminCall(ctx, http.MethodPost, "/record-groups/"+visGrp+"/attach",
			map[string]any{"targets": []any{map[string]any{"zone": target}}}, "", nil)
		if err != nil || res.status != http.StatusOK {
			return fmt.Errorf("attach %s to %s: err=%w status=%d body=%s", visGrp, target, err, res.status, res.body)
		}
	}
	// Put a direct record in hidZone and a named view on visZone.
	res, err := r.adminCall(ctx, http.MethodPut, "/zones/"+hidZone+"/rrsets/secret/A",
		map[string]any{"ttl": 300, "records": []string{"198.51.100.99"}}, "", http.Header{"If-None-Match": {"*"}})
	if err != nil || res.status != http.StatusOK {
		return fmt.Errorf("put secret record in %s: err=%w status=%d body=%s", hidZone, err, res.status, res.body)
	}
	for _, vn := range []string{"nav-allow", "nav-hidden"} {
		vRes, err := r.adminCall(ctx, http.MethodPost, "/zones/"+visZone+"/views",
			map[string]any{"name": vn, "priority": 10, "networks": []string{"192.0.2.0/24"}}, "", nil)
		if err != nil || vRes.status != http.StatusCreated {
			return fmt.Errorf("create view %s on %s: err=%w status=%d body=%s", vn, visZone, err, vRes.status, vRes.body)
		}
	}
	res, err = r.adminCall(ctx, http.MethodPut, "/zones/"+visZone+"/rrsets/int/A?view=nav-allow",
		map[string]any{"ttl": 300, "records": []string{"192.0.2.11"}}, "", http.Header{"If-None-Match": {"*"}})
	if err != nil || res.status != http.StatusOK {
		return fmt.Errorf("put nav-allow record: err=%w status=%d body=%s", err, res.status, res.body)
	}

	// Create scoped viewer with explicit view access (@default=none, nav-allow=viewer) on visZone,
	// full viewer on subZone, viewer on visGrp, and ZERO access on hidZone.
	if _, err := r.createUser(ctx, "nav-scoped", tempPassword, false); err != nil {
		return err
	}
	scopedCookie, err := r.signInPermanent(ctx, "nav-scoped", tempPassword, rolePassword)
	if err != nil {
		return err
	}
	vpRes, err := r.adminCall(ctx, http.MethodPut, "/users/nav-scoped/permissions/"+visZone, map[string]any{
		"role":       "viewer",
		"views_mode": "explicit",
		"views":      []any{map[string]any{"view": "@default", "role": "none"}, map[string]any{"view": "nav-allow", "role": "viewer"}},
	}, "", http.Header{"If-None-Match": {"*"}})
	if err != nil || (vpRes.status != http.StatusOK && vpRes.status != http.StatusCreated) {
		return fmt.Errorf("grant explicit perm on %s: err=%w status=%d body=%s", visZone, err, vpRes.status, vpRes.body)
	}
	if _, err := r.grantPermission(ctx, "nav-scoped", subZone, "viewer"); err != nil {
		return err
	}
	if _, err := r.grantGroupPermission(ctx, "nav-scoped", visGrp, "viewer"); err != nil {
		return err
	}

	// 1. GET /zones?page=1&per_page=all&fields=compact: returns only visible zones, with exact total_count.
	zCompact, err := doRequest(ctx, r.client, r.proxyHTTPS, callSpec{
		method: http.MethodGet, path: "/zones?page=1&per_page=all&fields=compact", cookie: scopedCookie, clientIP: r.nextIP(),
	})
	if err != nil || zCompact.status != http.StatusOK {
		return fmt.Errorf("scoped GET /zones compact all: err=%w status=%d body=%s", err, zCompact.status, zCompact.body)
	}
	if strings.Contains(string(zCompact.body), hidZone) || !strings.Contains(string(zCompact.body), visZone) {
		return fmt.Errorf("scoped GET /zones compact leaked/missed zones: %s", zCompact.body)
	}

	// 2. GET /tree: hides other-tld and hidZone completely; shows visZone and subZone nested under com.
	treeRes, err := doRequest(ctx, r.client, r.proxyHTTPS, callSpec{
		method: http.MethodGet, path: "/tree", cookie: scopedCookie, clientIP: r.nextIP(),
	})
	if err != nil || treeRes.status != http.StatusOK {
		return fmt.Errorf("scoped GET /tree: err=%w status=%d body=%s", err, treeRes.status, treeRes.body)
	}
	if strings.Contains(string(treeRes.body), hidZone) || strings.Contains(string(treeRes.body), "other-tld") {
		return fmt.Errorf("scoped GET /tree leaked hidden zone/TLD: %s", treeRes.body)
	}

	// 3. GET /tree/zone/{zone}: 404 on hidZone, 403 view_access_denied on ?view=@default, 404 on ?view=nav-hidden, 200 on ?view=nav-allow.
	res, err = doRequest(ctx, r.client, r.proxyHTTPS, callSpec{
		method: http.MethodGet, path: "/tree/zone/" + hidZone, cookie: scopedCookie, clientIP: r.nextIP(),
	})
	if err != nil || res.status != http.StatusNotFound || res.problem.Code != "not_found" {
		return fmt.Errorf("scoped GET /tree/zone/%s: err=%w status=%d code=%q, want 404 not_found", hidZone, err, res.status, res.problem.Code)
	}
	res, err = doRequest(ctx, r.client, r.proxyHTTPS, callSpec{
		method: http.MethodGet, path: "/tree/zone/" + visZone + "?view=@default", cookie: scopedCookie, clientIP: r.nextIP(),
	})
	if err != nil || res.status != http.StatusForbidden || res.problem.Code != "view_access_denied" {
		return fmt.Errorf("scoped GET /tree/zone/%s?view=@default: err=%w status=%d code=%q, want 403 view_access_denied", visZone, err, res.status, res.problem.Code)
	}
	res, err = doRequest(ctx, r.client, r.proxyHTTPS, callSpec{
		method: http.MethodGet, path: "/tree/zone/" + visZone + "?view=nav-hidden", cookie: scopedCookie, clientIP: r.nextIP(),
	})
	if err != nil || res.status != http.StatusNotFound || res.problem.Code != "not_found" {
		return fmt.Errorf("scoped GET /tree/zone/%s?view=nav-hidden: err=%w status=%d code=%q, want 404 not_found", visZone, err, res.status, res.problem.Code)
	}
	res, err = doRequest(ctx, r.client, r.proxyHTTPS, callSpec{
		method: http.MethodGet, path: "/tree/zone/" + visZone + "?view=nav-allow", cookie: scopedCookie, clientIP: r.nextIP(),
	})
	if err != nil || res.status != http.StatusOK || strings.Contains(string(res.body), "nav-hidden") {
		return fmt.Errorf("scoped GET /tree/zone/%s?view=nav-allow: err=%w status=%d body=%s", visZone, err, res.status, res.body)
	}

	// 4. GET /tree/group/{group}: linked_zones must NOT leak hidZone or inaccessible @default of visZone!
	gTreeRes, err := doRequest(ctx, r.client, r.proxyHTTPS, callSpec{
		method: http.MethodGet, path: "/tree/group/" + visGrp, cookie: scopedCookie, clientIP: r.nextIP(),
	})
	if err != nil || gTreeRes.status != http.StatusOK {
		return fmt.Errorf("scoped GET /tree/group/%s: err=%w status=%d body=%s", visGrp, err, gTreeRes.status, gTreeRes.body)
	}
	if strings.Contains(string(gTreeRes.body), hidZone) || strings.Contains(string(gTreeRes.body), visZone) {
		return fmt.Errorf("scoped GET /tree/group/%s leaked inaccessible linked zones: %s", visGrp, gTreeRes.body)
	}

	// 5. GET /search/records: zero-oracle empty 200 for hidZone & nav-hidden, 422 invalid_regex on malformed RE2.
	for _, qPath := range []string{
		"/search/records?q=secret&zone=" + hidZone,
		"/search/records?q=int&zone=" + visZone + "&view=nav-hidden",
		"/search/records?q=secret",
	} {
		sRes, err := doRequest(ctx, r.client, r.proxyHTTPS, callSpec{
			method: http.MethodGet, path: qPath, cookie: scopedCookie, clientIP: r.nextIP(),
		})
		if err != nil || sRes.status != http.StatusOK {
			return fmt.Errorf("scoped GET %s: err=%w status=%d body=%s", qPath, err, sRes.status, sRes.body)
		}
		m, err := decodeMap(sRes.body)
		if err != nil {
			return err
		}
		if tc, _ := m["total_count"].(float64); tc != 0 {
			return fmt.Errorf("scoped GET %s leaked results: %s", qPath, sRes.body)
		}
	}
	badRe, err := doRequest(ctx, r.client, r.proxyHTTPS, callSpec{
		method: http.MethodGet, path: "/search/records?q=[invalid&match=regex", cookie: scopedCookie, clientIP: r.nextIP(),
	})
	if err != nil || badRe.status != http.StatusUnprocessableEntity || badRe.problem.Code != "invalid_regex" {
		return fmt.Errorf("invalid regex GET /search/records: err=%w status=%d code=%q, want 422 invalid_regex", err, badRe.status, badRe.problem.Code)
	}

	_, _ = fmt.Fprintf(r.out, "roles: F22 navigation multi-tenant checks passed (compact/all pagination, /tree*, /search/records zero-oracle, 422 invalid_regex)\n")
	return nil
}

// runAll executes the complete end-to-end roles, proxy, %2F, X-UDNS-Account, and 100-login burst suite.
func (r *runner) runAll(ctx context.Context, runBurst bool) error {
	if err := r.waitReady(ctx); err != nil {
		return err
	}
	if err := r.checkTransport(ctx); err != nil {
		return err
	}
	if err := r.setupActors(ctx); err != nil {
		return err
	}
	if err := r.checkEncodedSlash(ctx); err != nil {
		return err
	}
	if err := r.runMatrix(ctx); err != nil {
		return err
	}
	if err := r.checkAccountHeader(ctx); err != nil {
		return err
	}
	if err := r.checkGenerateMultiTenant(ctx); err != nil {
		return err
	}
	if err := r.checkNavigationMultiTenant(ctx); err != nil {
		return err
	}
	if runBurst {
		// Create 16 real accounts so the 100-login burst exercises both valid (200) and invalid (401)
		// Argon2id verifications alongside queue saturation (503 overloaded).
		const validCount = 16
		validUsers := make([]string, validCount)
		for i := range validCount {
			u := fmt.Sprintf("burst-valid-%d", i)
			if _, err := r.createUser(ctx, u, tempPassword, false); err != nil {
				return fmt.Errorf("create burst user %s: %w", u, err)
			}
			validUsers[i] = u
		}
		if _, err := runLoginBurst(ctx, loginBurstConfig{
			baseURL:     r.proxyHTTPS,
			dnsAddr:     r.dnsAddr,
			zoneName:    "example.com",
			validUsers:  validUsers,
			validPass:   tempPassword,
			totalLogins: 100,
			client:      r.client,
			out:         r.out,
		}); err != nil {
			return err
		}
	}
	return nil
}
