package api

import (
	"container/list"
	"errors"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/config"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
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
	Username             string         `json:"username"`
	Email                *string        `json:"email"`
	Administrator        bool           `json:"administrator"`
	MustChangePassword   bool           `json:"must_change_password"`
	Tenants              []meTenantView `json:"tenants,omitempty"`
	AccessibleGroupCount *int           `json:"accessible_group_count,omitempty"`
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
