package api

import (
	"container/list"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	// refusedLogGlobalBurst and refusedLogGlobalRate bound refused-password TypeSecurity log entries
	// globally (matching internal/sync preAuthLogBurst/Rate) so distributed brute-force floods cannot
	// drown security logs while never blocking logins or dropping moderate bursts (specs/014).
	refusedLogGlobalBurst = 64
	refusedLogGlobalRate  = 16 // entries per second
	// refusedLogNetworkBurst and refusedLogNetworkRate bound entries per client network (IPv4 / IPv6 /56).
	refusedLogNetworkBurst = 32
	refusedLogNetworkRate  = 4 // entries per second
	refusedLogMaxNetworks  = 4096
)

type refusedNetBucket struct {
	key    rateKey
	tokens float64
	last   time.Time
}

// refusedLogLimiter applies a global and per-network token bucket to refusedPassword security logs,
// tracking suppressed entries so the next emitted record reports not_logged.
type refusedLogLimiter struct {
	now func() time.Time

	mu           sync.Mutex
	globalTokens float64
	globalLast   time.Time
	suppressed   int64
	nets         map[rateKey]*list.Element
	order        *list.List
}

func newRefusedLogLimiter(now func() time.Time) *refusedLogLimiter {
	if now == nil {
		now = time.Now
	}
	return &refusedLogLimiter{
		now:          now,
		globalTokens: refusedLogGlobalBurst,
		nets:         make(map[rateKey]*list.Element),
		order:        list.New(),
	}
}

func (l *refusedLogLimiter) allow(addr netip.Addr) (ok bool, notLogged int64) {
	now := l.now()
	k := addressKey(addr)

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.globalLast.IsZero() {
		l.globalTokens = refusedLogGlobalBurst
		l.globalLast = now
	} else if elapsed := now.Sub(l.globalLast); elapsed > 0 {
		l.globalTokens = min(float64(refusedLogGlobalBurst), l.globalTokens+elapsed.Seconds()*refusedLogGlobalRate)
		l.globalLast = now
	} else if elapsed < 0 {
		l.globalLast = now
	}

	e := l.nets[k]
	var nb *refusedNetBucket
	if e == nil {
		if l.order.Len() >= refusedLogMaxNetworks {
			if back := l.order.Back(); back != nil {
				if evicted, _ := l.order.Remove(back).(*refusedNetBucket); evicted != nil {
					delete(l.nets, evicted.key)
				}
			}
		}
		nb = &refusedNetBucket{key: k, tokens: refusedLogNetworkBurst, last: now}
		e = l.order.PushFront(nb)
		l.nets[k] = e
	} else {
		l.order.MoveToFront(e)
		nb, _ = e.Value.(*refusedNetBucket)
		if elapsed := now.Sub(nb.last); elapsed > 0 {
			nb.tokens = min(float64(refusedLogNetworkBurst), nb.tokens+elapsed.Seconds()*refusedLogNetworkRate)
			nb.last = now
		} else if elapsed < 0 {
			nb.last = now
		}
	}

	if l.globalTokens < 1 || nb.tokens < 1 {
		l.suppressed++
		return false, 0
	}
	l.globalTokens--
	nb.tokens--
	skipped := l.suppressed
	l.suppressed = 0
	return true, skipped
}

// maxTyped is the most characters of a name or of a password in a request: well over the ones of an account, so that
// what is too long gets the answer of what is wrong.
const maxTyped = 1000

// meTenantView is the schema MeTenant of the contract (F19).
type meTenantView struct {
	Slug string `json:"slug"`
	Name string `json:"name"`
	Role string `json:"role"`
}

func meTenantViews(tenants []auth.MeTenant) []meTenantView {
	if len(tenants) == 0 {
		return nil
	}
	out := make([]meTenantView, len(tenants))
	for i, t := range tenants {
		out[i] = meTenantView{Slug: t.Slug, Name: t.Name, Role: string(t.Role)}
	}
	return out
}

// account is the schema Account of the contract.
type account struct {
	Username             string               `json:"username"`
	Email                *string              `json:"email"`
	Administrator        bool                 `json:"administrator"`
	MustChangePassword   bool                 `json:"must_change_password"`
	Tenants              []meTenantView       `json:"tenants,omitempty"`
	AccessibleGroupCount *int                 `json:"accessible_group_count,omitempty"`
	Policy               *keyPolicyPublicView `json:"policy,omitempty"`
}

func viewAccount(a auth.Account) account {
	return account{
		Username:           a.Name,
		Email:              orNull(a.Email),
		Administrator:      a.Administrator,
		MustChangePassword: a.MustChangePassword,
	}
}

// orNull returns nil for an empty text.
func orNull(text string) *string {
	if text == "" {
		return nil
	}
	return &text
}

// security writes a record of the security log, which names who did something, from where, and to what.
func (a *API) security(r *request, level ulog.Level, msg string, fields ...ulog.Field) {
	fields = append(fields, ulog.IP("client", r.client.address))
	if name := r.identity.Account.Name; name != "" {
		fields = append(fields, ulog.String("by", name))
	}
	a.Logger.Security(level, msg, fields...)
}

func cookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: sessionCookie, Value: value, Path: "/", MaxAge: maxAge, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
}

func (a *API) signIn(r *request) (reply, error) {
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	username, password := f.text("username", maxTyped), f.text("password", maxTyped)
	if err := f.done(); err != nil {
		return reply{}, err
	}
	if a.waiting() {
		return reply{}, noData()
	}
	s, err := a.Auth.Login(r, username, config.NewSecret(password), r.client.address)
	if err != nil {
		a.refusedPassword(r, "sign in refused", err)
		return reply{}, err
	}
	// The browser replaces the cookie, and nobody could use the session before it any more.
	if kind, value := credentialOf(r.http); kind == session {
		a.Auth.EndSession(value)
	}
	r.accessAccount = s.Account.Name
	a.security(r, ulog.LevelInfo, "signed in", ulog.String("user", s.Account.Name))
	return reply{body: viewAccount(s.Account), cookie: cookie(s.Value.Reveal(), int(a.SessionMax.Seconds()))}, nil
}

// refusedPassword records a password that was not accepted. What was typed as the name is there only when it is the one
// of an account: otherwise it may be a password, in the wrong field. Emissions are rate-limited globally and per network
// with a not_logged summary count so brute-force floods cannot drown TypeSecurity logs.
func (a *API) refusedPassword(r *request, msg string, err error) {
	var fields []ulog.Field
	if e, ok := errors.AsType[*auth.LoginError](err); ok {
		user := ulog.String("user", e.Account)
		if e.Account == "" {
			user = ulog.Bool("unknown_user", true)
		}
		fields = []ulog.Field{ulog.String("reason", "wrong credentials"), user}
	} else if _, ok := errors.AsType[*auth.WaitError](err); ok {
		fields = []ulog.Field{ulog.String("reason", "too many failed attempts")}
	} else {
		return
	}
	if a.refusedLog != nil {
		ok, skipped := a.refusedLog.allow(r.client.address)
		if !ok {
			return
		}
		if skipped > 0 {
			fields = append(fields, ulog.Int64("not_logged", skipped))
		}
	}
	a.security(r, ulog.LevelWarn, msg, fields...)
}

func (a *API) signOut(r *request) (reply, error) {
	for _, c := range r.http.CookiesNamed(sessionCookie) {
		a.Auth.EndSession(config.NewSecret(c.Value))
	}
	return reply{status: http.StatusNoContent, cookie: cookie("", -1)}, nil
}

func (a *API) reauthenticateSession(r *request) (reply, error) {
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	password := f.text("password", maxTyped)
	if err := f.done(); err != nil {
		return reply{}, err
	}
	passBuf := []byte(password)
	defer clear(passBuf)
	until, err := a.Auth.Reauthenticate(r, r.caller, config.NewSecret(password), r.client.address)
	if err != nil {
		a.refusedPassword(r, "reauthentication refused", err)
		return reply{}, err
	}
	a.security(r, ulog.LevelInfo, "session reauthenticated", ulog.String("credential", "session"), ulog.String("result", "ok"))
	a.audit(r, "session.reauthenticate", r.identity.Account.Name, "credential=session result=ok")
	return reply{body: map[string]any{"reauthenticated_until": until.UTC()}}, nil
}

// credentialLabel returns "session" for web sessions and "token" for Bearer tokens.
func (r *request) credentialLabel() string {
	if r.identity.Session {
		return "session"
	}
	return "token"
}

// keySecurityAudit records both a security log entry and a persistent audit_log entry for any
// private-key lifecycle or export event without ever logging secret material or passphrases (specs/020 §6).
func (a *API) keySecurityAudit(r *request, msg, category, action, target, result string, fields []ulog.Field, detailParts []string) {
	if r != nil {
		r.keyAudited = true
	}
	cred := r.credentialLabel()
	secFields := make([]ulog.Field, 0, len(fields)+4)
	secFields = append(secFields,
		ulog.String("credential", cred),
		ulog.String("category", category),
		ulog.String("result", result),
	)
	if r.tokenID != "" {
		secFields = append(secFields, ulog.String("token_id", r.tokenID))
	}
	secFields = append(secFields, fields...)
	level := ulog.LevelInfo
	if result != "ok" {
		level = ulog.LevelWarn
	}
	a.security(r, level, msg, secFields...)

	parts := make([]string, 0, len(detailParts)+4)
	parts = append(parts, "credential="+cred)
	if r.tokenID != "" {
		parts = append(parts, "token_id="+r.tokenID)
	}
	parts = append(parts, "category="+category)
	parts = append(parts, detailParts...)
	parts = append(parts, "result="+result)
	a.audit(r, action, target, joinSpace(parts))
}

func keyFailureResult(code string) string {
	switch code {
	case "forbidden", "reauth_required", "credential_not_accepted", "forged_request", "password_change_required", "view_access_denied":
		return "denied"
	default:
		return "error"
	}
}

func safeZoneAuditTarget(r *request) string {
	if !r.zone.IsRoot() {
		return nameText(r.zone)
	}
	if len(r.params) > 0 {
		if z, err := dns.ParseName(r.params[0]); err == nil && !z.IsRoot() {
			return nameText(z)
		}
	}
	return ""
}

func routeKeyAuditMeta(r *request) (category, action, target, opLabel string, ok bool) {
	t := r.route
	if t == nil {
		return "", "", "", "", false
	}
	switch {
	case t.method == http.MethodPost && t.path == "/zones/{zone}/dnssec/{action}":
		act := "dnssec.manage"
		if len(r.params) > 1 {
			if _, valid := dnssecActions[store.DNSSECAction(r.params[1])]; valid {
				act = "dnssec." + strings.ReplaceAll(r.params[1], "-", "_")
			}
		}
		return "dnssec", act, safeZoneAuditTarget(r), "DNSSEC operation", true
	case t.method == http.MethodPost && t.path == "/zones/{zone}/dnssec/keys/import":
		return "dnssec", "dnssec.import", safeZoneAuditTarget(r), "DNSSEC private key import", true
	case t.method == http.MethodPost && t.path == "/zones/{zone}/dnssec/keys/{key}/export":
		return "dnssec", "dnssec.export", safeZoneAuditTarget(r), "DNSSEC private key export", true
	case t.method == http.MethodPost && t.path == "/zones/{zone}/tsig-keys":
		return "tsig", "tsig_key.create", safeZoneAuditTarget(r), "TSIG key operation", true
	case t.method == http.MethodPut && t.path == "/zones/{zone}/tsig-keys/{key}":
		return "tsig", "tsig_key.update", safeZoneAuditTarget(r), "TSIG key update", true
	case t.method == http.MethodDelete && t.path == "/zones/{zone}/tsig-keys/{key}":
		return "tsig", "tsig_key.delete", safeZoneAuditTarget(r), "TSIG key deletion", true
	case t.method == http.MethodPost && t.path == "/zones/{zone}/tsig-keys/{key}/rotate":
		return "tsig", "tsig_key.rotate", safeZoneAuditTarget(r), "TSIG key rotation", true
	case t.method == http.MethodPost && t.path == "/zones/{zone}/tsig-keys/{key}/export":
		return "tsig", "tsig_key.export", safeZoneAuditTarget(r), "TSIG key export", true
	case t.method == http.MethodPut && t.path == "/keys/tls/certificate":
		return "tls", "tls.install", "server-tls", "TLS certificate installation", true
	case t.method == http.MethodPost && t.path == "/keys/tls/csr":
		return "tls", "tls.generate_csr", "server-tls", "TLS CSR generation", true
	case t.method == http.MethodDelete && t.path == "/keys/tls/csr":
		return "tls", "tls.cancel_csr", "server-tls", "TLS CSR cancellation", true
	case t.method == http.MethodPost && t.path == "/keys/tls/export":
		return "tls", "tls.export", "server-tls", "TLS private key export", true
	case t.method == http.MethodPost && t.path == "/keys/tls/acme/renew":
		return "tls", "tls.acme_renew", "acme", "ACME certificate renewal", true
	case t.method == http.MethodPost && t.path == "/keys/tls/acme/roll-account-key":
		return "tls", "tls.acme_roll_account_key", "acme", "ACME account key roll", true
	case t.method == http.MethodPost && t.path == "/keys/system/generate-secret":
		return "system", "system.generate_secret", "operational-secret", "Operational secret generation", true
	case t.method == http.MethodPost && t.path == "/keys/system/rotate-master-key":
		return "system", "system.rotate_master_key", "master.key", "Master key rotation", true
	case t.path == "/zones/{zone}/certificate/bundle" || t.path == "/zones/{zone}/certificates/{cert}/bundle":
		return "zone_cert", "zone_cert.download_bundle", safeZoneAuditTarget(r), "Zone certificate bundle download", true
	case t.path == "/zones/{zone}/certificate/files/{file}" || t.path == "/zones/{zone}/certificates/{cert}/files/{file}":
		if len(r.params) > 0 && r.params[len(r.params)-1] == "privkey.pem" {
			return "zone_cert", "zone_cert.download_private_key", safeZoneAuditTarget(r), "Zone certificate private key download", true
		}
		return "", "", "", "", false
	case t.path == "/zones/{zone}/certificate/history/{version}" || t.path == "/zones/{zone}/certificates/{cert}/history/{version}":
		q := r.query
		if q == nil && r.http != nil && r.http.URL != nil {
			q = r.http.URL.Query()
		}
		if q.Get("include_private") == "true" {
			return "zone_cert", "zone_cert.download_history_private_key", safeZoneAuditTarget(r), "Historical certificate private key download", true
		}
		return "", "", "", "", false
	case t.path == "/zones/{zone}/certificate/revoke" || t.path == "/zones/{zone}/certificates/{cert}/revoke":
		return "zone_cert", "zone_cert.revoke", safeZoneAuditTarget(r), "Zone certificate revocation", true
	case t.path == "/zones/{zone}/certificate/upload" || t.path == "/zones/{zone}/certificates/{cert}/upload":
		return "zone_cert", "zone_cert.upload", safeZoneAuditTarget(r), "Zone certificate upload", true
	case t.method == http.MethodDelete && (t.path == "/zones/{zone}/certificate" || t.path == "/zones/{zone}/certificates/{cert}"):
		return "zone_cert", "zone_cert.delete", safeZoneAuditTarget(r), "Zone certificate deletion", true
	case t.method == http.MethodPost && t.path == "/zones/{zone}/keys":
		return "managed_key", "managed_key.create", safeZoneAuditTarget(r), "Managed key operation", true
	case t.method == http.MethodDelete && t.path == "/zones/{zone}/keys/{key}":
		return "managed_key", "managed_key.delete", safeZoneAuditTarget(r), "Managed key deletion", true
	case t.method == http.MethodPost && t.path == "/zones/{zone}/keys/{key}/rotate":
		return "managed_key", "managed_key.rotate", safeZoneAuditTarget(r), "Managed key rotation", true
	case t.path == "/zones/{zone}/keys/{key}/versions/{version}/private" || t.path == "/zones/{zone}/keys/{key}/versions/{version}/export":
		return "managed_key", "managed_key.download_private", safeZoneAuditTarget(r), "Managed private key download", true
	case t.method == http.MethodPost && t.path == "/keys/managed":
		return "managed_key", "managed_key.create", "global", "Global managed key operation", true
	case t.method == http.MethodDelete && t.path == "/keys/managed/{key}":
		return "managed_key", "managed_key.delete", "global", "Global managed key deletion", true
	case t.method == http.MethodPost && t.path == "/keys/managed/{key}/rotate":
		return "managed_key", "managed_key.rotate", "global", "Global managed key rotation", true
	case t.path == "/keys/managed/{key}/versions/{version}/private" || t.path == "/keys/managed/{key}/versions/{version}/export":
		return "managed_key", "managed_key.download_private", "global", "Global managed private key download", true
	case t.path == "/keys/zone-certificates/accounts/{profile}/roll-key":
		return "zone_cert", "zone_cert.acme_roll_account_key", "zone-acme", "Zone ACME account key roll", true
	default:
		return "", "", "", "", false
	}
}

// auditKeyFailure records a TypeSecurity warning and persistent audit_log entry whenever an
// authenticated private-key lifecycle or export request is refused or fails (specs/020 §6.4).
// It inspects only validated route/problem metadata and never logs secret material or passphrases.
func (a *API) auditKeyFailure(r *request, p *problem) {
	if r == nil || r.caller == nil || r.route == nil || r.keyAudited || p == nil {
		return
	}
	if p.code == "rate_limited" || p.code == "overloaded" {
		return
	}
	category, action, target, opLabel, ok := routeKeyAuditMeta(r)
	if !ok {
		return
	}
	if r.keyAction != "" {
		action = r.keyAction
	}
	if r.keyTarget != "" {
		target = r.keyTarget
	}
	result := keyFailureResult(p.code)
	msg := opLabel + " failed"
	if result == "denied" {
		msg = opLabel + " refused"
	}

	fields := make([]ulog.Field, 0, 5)
	details := make([]string, 0, 5)
	if category == "dnssec" || category == "tsig" || category == "zone_cert" || category == "managed_key" {
		zoneName := safeZoneAuditTarget(r)
		if zoneName != "" {
			fields = append(fields, ulog.String("zone", zoneName))
		}
	}
	keyID := r.keyID
	if keyID == "" {
		switch category {
		case "dnssec", "tsig":
			if len(r.params) > 1 && isVersion(r.params[1]) {
				keyID = r.params[1]
			}
		case "zone_cert":
			switch {
			case strings.HasPrefix(r.route.path, "/zones/{zone}/certificate/") || r.route.path == "/zones/{zone}/certificate":
				keyID = store.DefaultZoneCertID
			case strings.HasPrefix(r.route.path, "/zones/{zone}/certificates/{cert}") && len(r.params) > 1:
				if cid := strings.ToLower(strings.TrimSuffix(r.params[1], ".")); store.ValidZoneCertID(cid) {
					keyID = cid
				}
			case r.route.path == "/keys/zone-certificates/accounts/{profile}/roll-key" && len(r.params) > 0:
				if prof := strings.ToLower(r.params[0]); store.ValidZoneCertProfileName(prof) {
					keyID = prof
					target = prof
				}
			}
		case "managed_key":
			switch {
			case strings.HasPrefix(r.route.path, "/zones/{zone}/keys/{key}") && len(r.params) > 1:
				if kid := strings.ToLower(r.params[1]); store.ValidManagedKeyID(kid) {
					keyID = kid
				}
			case strings.HasPrefix(r.route.path, "/keys/managed/{key}") && len(r.params) > 0:
				if kid := strings.ToLower(r.params[0]); store.ValidManagedKeyID(kid) {
					keyID = kid
				}
			}
		}
	}
	if keyID != "" {
		fields = append(fields, ulog.String("id", keyID))
		details = append(details, "id="+keyID)
	}
	if r.keyMode != "" {
		fields = append(fields, ulog.String("mode", r.keyMode))
		details = append(details, "mode="+r.keyMode)
	}
	if r.keyFormat != "" {
		fields = append(fields, ulog.String("format", r.keyFormat))
		details = append(details, "format="+r.keyFormat)
	}
	fields = append(fields, ulog.String("code", p.code))
	details = append(details, "code="+p.code)

	a.keySecurityAudit(r, msg, category, action, target, result, fields, details)
}

func joinSpace(parts []string) string {
	var out []byte
	for _, p := range parts {
		if p == "" {
			continue
		}
		if len(out) > 0 {
			out = append(out, ' ')
		}
		out = append(out, p...)
	}
	return string(out)
}

func (a *API) getMe(r *request) (reply, error) {
	v := viewAccount(r.identity.Account)
	tenants, err := r.caller.Tenants(r)
	if err != nil {
		return reply{}, err
	}
	v.Tenants = meTenantViews(tenants)
	groupCount, err := r.caller.AccessibleGroupCount(r)
	if err != nil {
		return reply{}, err
	}
	v.AccessibleGroupCount = &groupCount
	pol := a.publicKeyPolicy()
	v.Policy = &pol
	return reply{body: v}, nil
}

func (a *API) changeOwnPassword(r *request) (reply, error) {
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	current, password := f.text("current_password", maxTyped), f.text("new_password", maxTyped)
	if err := f.done(); err != nil {
		return reply{}, err
	}
	_, value := credentialOf(r.http)
	changed, err := a.Auth.ChangePassword(r, value, r.client.address, config.NewSecret(current), config.NewSecret(password))
	if err != nil {
		a.refusedPassword(r, "password change refused", err)
		if e, ok := errors.AsType[*auth.FieldError](err); ok {
			switch e.Field {
			case "current":
				return reply{}, invalid("invalid_request", fieldFinding("current_password", sentence(auth.ErrPasswordWrong)))
			case "password":
				return reply{}, invalid("invalid_request", fieldFinding("new_password", sentence(e.Err)))
			}
		}
		return reply{}, err
	}
	a.security(r, ulog.LevelInfo, "password changed", ulog.String("user", changed.Name))
	a.audit(r, "password.change", changed.Name, "own password changed")
	return reply{body: viewAccount(changed)}, nil
}
