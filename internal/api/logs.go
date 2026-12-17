package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/auth/rules"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	maxSwitchHours = 72
	maxDebugBody   = 16 << 10
	logRecordWait  = 2 * time.Second
)

// switchView is the schema ServerSwitch of the contract.
type switchView struct {
	Enabled bool       `json:"enabled"`
	Until   *time.Time `json:"until"`
	Version string     `json:"version"`
}

func viewSwitch(st store.SwitchState) switchView {
	return switchView{
		Enabled: st.Enabled,
		Until:   st.Until,
		Version: strconv.FormatUint(st.Version, 10),
	}
}

// queryEntryView is the schema QueryEntry of the contract.
type queryEntryView struct {
	Time       time.Time `json:"time"`
	Server     string    `json:"server"`
	Client     string    `json:"client"`
	Port       int       `json:"port"`
	Transport  string    `json:"transport"`
	Zone       *string   `json:"zone"`
	Name       string    `json:"name"`
	Type       string    `json:"type"`
	Rcode      string    `json:"rcode"`
	Size       int       `json:"size"`
	DurationUS int64     `json:"duration_us"`
	View       *string   `json:"view"`
}

type queryPageView struct {
	Items      []queryEntryView `json:"items"`
	NextCursor *string          `json:"next_cursor"`
}

// auditEntryView is the schema AuditEntry of the contract.
type auditEntryView struct {
	ID      string    `json:"id"`
	Time    time.Time `json:"time"`
	Account *string   `json:"account"`
	IP      *string   `json:"ip"`
	Origin  string    `json:"origin"`
	Action  string    `json:"action"`
	Target  string    `json:"target"`
	Detail  *string   `json:"detail"`
}

type auditPageView struct {
	Items      []auditEntryView `json:"items"`
	NextCursor *string          `json:"next_cursor"`
}

// accessEntryView is the schema AccessEntry of the contract.
type accessEntryView struct {
	ID      string    `json:"id"`
	Time    time.Time `json:"time"`
	Account *string   `json:"account"`
	IP      string    `json:"ip"`
	Method  string    `json:"method"`
	Route   string    `json:"route"`
	Status  int       `json:"status"`
}

type accessPageView struct {
	Items      []accessEntryView `json:"items"`
	NextCursor *string           `json:"next_cursor"`
}

// readSwitchBody parses ServerSwitchChange (requireHoursOnEnable=true) or ZoneSwitchChange (false).
func readSwitchBody(body []byte, requireHoursOnEnable bool) (enabled bool, hours *int, err error) {
	f, err := readForm(body)
	if err != nil {
		return false, nil, err
	}
	enabled = f.boolean("enabled")
	enabledValid := f.fields["enabled"] != nil && (f.fields["enabled"].Kind() == 't' || f.fields["enabled"].Kind() == 'f')

	hoursBefore := len(f.findings)
	hoursNull := f.orNull("hours", func() {
		v := f.fields["hours"]
		if v.Kind() != '0' {
			f.fail("hours", "Must be a whole number from 1 to %d.", maxSwitchHours)
			return
		}
		n, parseErr := strconv.Atoi(string(v))
		if parseErr != nil || n < 1 || n > maxSwitchHours {
			f.fail("hours", "Must be a whole number from 1 to %d.", maxSwitchHours)
			return
		}
		hours = &n
	})
	hoursPresent := f.fields["hours"] != nil
	hoursValid := hoursPresent && len(f.findings) == hoursBefore
	if enabledValid && hoursValid {
		switch {
		case !enabled && !hoursNull:
			f.fail("hours", "Must be null when turning it off.")
		case enabled && hoursNull && requireHoursOnEnable:
			f.fail("hours", "Must be a whole number from 1 to %d when turning it on.", maxSwitchHours)
		}
	}
	if err := f.done(); err != nil {
		return false, nil, err
	}
	return enabled, hours, nil
}

func switchDetail(enabled bool, hours *int) string {
	if !enabled {
		return "disabled"
	}
	if hours == nil {
		return "enabled (indefinite)"
	}
	return fmt.Sprintf("enabled (%dh)", *hours)
}

func (a *API) switchDeadline(enabled bool, hours *int) *time.Time {
	if !enabled || hours == nil {
		return nil
	}
	// Truncate down to whole seconds so the deadline never exceeds MaxSwitchDuration relative to store.Store's clock.
	u := a.switchNow().UTC().Truncate(time.Second).Add(time.Duration(*hours) * time.Hour)
	return &u
}

func (a *API) setZoneQueryLog(r *request) (reply, error) {
	enabled, hours, err := readSwitchBody(r.body, false)
	if err != nil {
		return reply{}, err
	}
	until := a.switchDeadline(enabled, hours)
	allowed := func(ctx context.Context) error {
		return r.caller.Check(ctx, auth.Request{Action: auth.ManageZone, Zone: r.zone})
	}
	if err := allowed(r); err != nil {
		return reply{}, err
	}
	by := r.caller.Edit()
	result, err := a.Store.SetZoneQueryLog(r, store.ZoneQueryLogChange{
		Author:  by.Author,
		Source:  by.Source,
		Zone:    store.ZoneKey(r.zone),
		Base:    r.base,
		Enabled: enabled,
		Until:   until,
		Allowed: allowed,
	})
	if _, ok := errors.AsType[*store.ConflictError](err); ok {
		return reply{}, a.zoneConflict(r)
	}
	if err != nil {
		return reply{}, err
	}
	zoneName := nameText(r.zone)
	a.security(r, ulog.LevelInfo, "zone query log changed", ulog.String("zone", zoneName), ulog.Bool("enabled", enabled))
	a.audit(r, "zone.query_log", zoneName, switchDetail(enabled, hours))

	z, ok := a.Store.ZoneInfo(store.ZoneKey(r.zone))
	if !ok {
		z = store.ZoneInfo{
			Zone:            r.zone,
			Version:         result.Version,
			Newest:          result.Version,
			DNSSEC:          store.DNSSECUnsigned,
			QueryLogEnabled: enabled,
			QueryLogUntil:   until,
		}
		return reply{body: viewZone(z, r.role, nil), version: z.Version}, nil
	}
	view, err := a.zoneOf(r, z, r.role)
	return reply{body: view, version: z.Version}, err
}

func (a *API) getQueryLog(r *request) (reply, error) { return a.getSwitch(r, store.SwitchQueryLog) }
func (a *API) setQueryLog(r *request) (reply, error) {
	return a.setSwitch(r, store.SwitchQueryLog, "query_log.set")
}
func (a *API) getDebug(r *request) (reply, error) { return a.getSwitch(r, store.SwitchDebug) }
func (a *API) setDebug(r *request) (reply, error) {
	return a.setSwitch(r, store.SwitchDebug, "debug.set")
}

func (a *API) getSwitch(r *request, name store.SwitchName) (reply, error) {
	st, err := a.Store.GetSwitch(r, name)
	if err != nil {
		return reply{}, err
	}
	return reply{body: viewSwitch(st), etag: strconv.FormatUint(st.Version, 10)}, nil
}

func (a *API) setSwitch(r *request, name store.SwitchName, auditAction string) (reply, error) {
	enabled, hours, err := readSwitchBody(r.body, true)
	if err != nil {
		return reply{}, err
	}
	until := a.switchDeadline(enabled, hours)

	a.switchMu.Lock()
	defer a.switchMu.Unlock()
	if a.onSwitchTurn != nil {
		a.onSwitchTurn()
	}
	if err := r.caller.Check(r, auth.Request{Action: auth.ManageServer}); err != nil {
		return reply{}, err
	}

	expected, parseErr := strconv.ParseUint(r.ifMatch, 10, 64)
	if parseErr != nil || strconv.FormatUint(expected, 10) != r.ifMatch {
		cur, getErr := a.Store.GetSwitch(r, name)
		if getErr != nil {
			return reply{}, getErr
		}
		return reply{}, conflict("state", viewSwitch(cur))
	}
	updated, err := a.Store.SetSwitch(r, name, expected, enabled, until)
	if ce, ok := errors.AsType[*store.SwitchConflictError](err); ok {
		return reply{}, conflict("state", viewSwitch(ce.Current))
	}
	if err != nil {
		return reply{}, err
	}
	if a.OnSwitchChange != nil {
		a.OnSwitchChange(name, updated)
	}
	a.security(r, ulog.LevelInfo, string(name)+" changed", ulog.Bool("enabled", enabled))
	a.audit(r, auditAction, a.serverTarget(), switchDetail(enabled, hours))
	return reply{body: viewSwitch(updated), etag: strconv.FormatUint(updated.Version, 10)}, nil
}

func (a *API) queryLogReader() QueryLogReader {
	if a.QueryLog != nil {
		return a.QueryLog
	}
	if a.Logger != nil {
		return a.Logger
	}
	return nil
}

func (a *API) listQueries(r *request) (reply, error) {
	var zoneFilter string
	if r.query.Has("zone") {
		n, ok := readName(r.query.Get("zone"))
		if !ok {
			return reply{}, malformed("zone must be a valid DNS name.")
		}
		zoneFilter = nameText(n)
	}
	limit, innerCursor, err := r.pageOf()
	if err != nil {
		return reply{}, err
	}
	reader := a.queryLogReader()
	if reader == nil {
		return reply{}, ulog.ErrQueryLogUnavailable
	}
	res, err := reader.ReadQueries(ulog.QueryFilter{
		Zone:   zoneFilter,
		Cursor: innerCursor,
		Limit:  limit,
	})
	if err != nil {
		return reply{}, err
	}
	items := make([]queryEntryView, 0, len(res.Items))
	for _, e := range res.Items {
		items = append(items, viewQueryEntry(e))
	}
	var nextCursor *string
	if res.NextCursor != "" {
		c := r.cursor(res.NextCursor)
		nextCursor = &c
	}
	return reply{body: queryPageView{Items: items, NextCursor: nextCursor}}, nil
}

func viewQueryEntry(e ulog.QueryEntry) queryEntryView {
	var zone *string
	if e.Zone != nil {
		if z := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(*e.Zone), ".")); z != "" {
			zone = &z
		}
	}
	name := strings.ToLower(strings.TrimSuffix(e.Name, "."))
	if name == "" {
		name = "."
	}
	var view *string
	if e.View != nil && *e.View != "" {
		v := *e.View
		view = &v
	}
	return queryEntryView{
		Time:       e.Time.UTC(),
		Server:     e.Server,
		Client:     strings.ToLower(e.Client),
		Port:       min(max(e.Port, 0), 65535),
		Transport:  strings.ToLower(e.Transport),
		Zone:       zone,
		Name:       name,
		Type:       strings.ToUpper(e.Type),
		Rcode:      strings.ToUpper(e.Rcode),
		Size:       min(max(e.Size, 0), 65535),
		DurationUS: max(e.DurationUS, 0),
		View:       view,
	}
}

func readAccountFilter(r *request) (string, error) {
	if !r.query.Has("account") {
		return "", nil
	}
	raw := r.query.Get("account")
	if err := rules.AccountName(raw); err != nil {
		return "", malformed("account must be a valid user name.")
	}
	return rules.Fold(raw), nil
}

func (a *API) listAudit(r *request) (reply, error) {
	account, err := readAccountFilter(r)
	if err != nil {
		return reply{}, err
	}
	limit, innerCursor, err := r.pageOf()
	if err != nil {
		return reply{}, err
	}
	res, err := a.Store.ListAudit(r, store.AuditFilter{
		Account: account,
		Cursor:  innerCursor,
		Limit:   limit,
	})
	if err != nil {
		return reply{}, err
	}
	items := make([]auditEntryView, 0, len(res.Items))
	for _, e := range res.Items {
		items = append(items, viewAuditEntry(e))
	}
	var nextCursor *string
	if res.NextCursor != "" {
		c := r.cursor(res.NextCursor)
		nextCursor = &c
	}
	return reply{body: auditPageView{Items: items, NextCursor: nextCursor}}, nil
}

func viewAuditEntry(e store.AuditEntry) auditEntryView {
	return auditEntryView{
		ID:      strconv.FormatInt(e.ID, 10),
		Time:    e.Time.UTC(),
		Account: orNull(e.Account),
		IP:      orNull(e.IP),
		Origin:  originText(e.Origin),
		Action:  e.Action,
		Target:  e.Target,
		Detail:  orNull(e.Detail),
	}
}

func originText(origin string) string {
	switch origin {
	case "web", "api", "mcp", "cli", "server", "dns_update":
		return origin
	case string(store.SourceDNSUpdate):
		return "dns_update"
	default:
		return "server"
	}
}

func (a *API) listAccesses(r *request) (reply, error) {
	account, err := readAccountFilter(r)
	if err != nil {
		return reply{}, err
	}
	limit, innerCursor, err := r.pageOf()
	if err != nil {
		return reply{}, err
	}
	res, err := a.Store.ListAccess(r, store.AccessFilter{
		Account: account,
		Cursor:  innerCursor,
		Limit:   limit,
	})
	if err != nil {
		return reply{}, err
	}
	items := make([]accessEntryView, 0, len(res.Items))
	for _, e := range res.Items {
		items = append(items, viewAccessEntry(e))
	}
	var nextCursor *string
	if res.NextCursor != "" {
		c := r.cursor(res.NextCursor)
		nextCursor = &c
	}
	return reply{body: accessPageView{Items: items, NextCursor: nextCursor}}, nil
}

func viewAccessEntry(e store.AccessEntry) accessEntryView {
	ip := e.IP
	if ip == "" {
		ip = "0.0.0.0"
	}
	return accessEntryView{
		ID:      strconv.FormatInt(e.ID, 10),
		Time:    e.Time.UTC(),
		Account: orNull(e.Account),
		IP:      ip,
		Method:  accessMethod(e.Method),
		Route:   e.Route,
		Status:  e.Status,
	}
}

func (r *request) origin() string {
	if r.identity.Session {
		return string(store.SourceWeb)
	}
	return string(store.SourceAPI)
}

func (a *API) serverTarget() string {
	if a.Server != "" {
		return a.Server
	}
	return "server"
}

// audit records an administrative action in audit_log. Failures are logged and never fail a committed operation.
func (a *API) audit(r *request, action, target, detail string) {
	if a.Store == nil {
		return
	}
	ip := ""
	if r.client.address.IsValid() {
		ip = r.client.address.WithZone("").String()
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context), logRecordWait)
	defer cancel()
	if _, err := a.Store.RecordAudit(ctx, store.AuditEntry{
		Account: r.identity.Account.Name,
		IP:      ip,
		Origin:  r.origin(),
		Action:  action,
		Target:  target,
		Detail:  detail,
	}); err != nil {
		a.Logger.Warn("failed to record audit entry", ulog.String("action", action), ulog.Err(err))
	}
}

// recordAccess persists one HTTP API access record in access_log without request bodies or credentials.
// Errors are never allowed to fail the HTTP response.
func (a *API) recordAccess(reqCtx context.Context, r *request, status int) {
	if a.Store == nil {
		return
	}
	ip := "0.0.0.0"
	if r.client.address.IsValid() {
		ip = r.client.address.WithZone("").String()
	}
	account := r.identity.Account.Name
	if account == "" {
		account = r.accessAccount
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(reqCtx), logRecordWait)
	defer cancel()
	if _, err := a.Store.RecordAccess(ctx, store.AccessEntry{
		Account: account,
		IP:      ip,
		Method:  accessMethod(r.http.Method),
		Route:   accessRoute(r),
		Status:  status,
	}); err != nil && !errors.Is(err, store.ErrClosed) {
		a.Logger.Debug("failed to record access entry", ulog.Err(err))
	}
}

func accessRoute(r *request) string {
	if r.route != nil {
		return r.route.path
	}
	if r.matchedPath != "" {
		return r.matchedPath
	}
	return "(unmatched)"
}

func accessMethod(method string) string {
	var b strings.Builder
	b.Grow(min(len(method), 20))
	for i := range len(method) {
		c := method[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		if c >= 'A' && c <= 'Z' {
			b.WriteByte(c)
			if b.Len() == 20 {
				break
			}
		}
	}
	if b.Len() == 0 {
		return "UNKNOWN"
	}
	return b.String()
}

// recordDebug emits sanitized request and response debug entries when the local debug switch is enabled.
func (a *API) recordDebug(reqCtx context.Context, r *request, status int, respHeaders http.Header, respBody []byte, took time.Duration) {
	if a.Logger == nil || !a.Logger.Enabled(ulog.TypeDebug, ulog.LevelDebug) || a.Store == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(reqCtx), logRecordWait)
	defer cancel()
	st, err := a.Store.GetSwitch(ctx, store.SwitchDebug)
	if err != nil || !st.Enabled {
		return
	}
	account := r.identity.Account.Name
	if account == "" {
		account = r.accessAccount
	}
	routePath := accessRoute(r)
	method := accessMethod(r.http.Method)
	sensitive := isSensitiveDebugRoute(r)
	durUS := max(took.Microseconds(), 0)

	var reqBody, resBody []byte
	if !sensitive {
		reqBody = clipDebugBody(r.body)
		resBody = clipDebugBody(respBody)
	}
	a.Logger.LogDebugAPI(ulog.DebugAPIRecord{
		Direction:  "request",
		Client:     r.client.address,
		Method:     method,
		Route:      routePath,
		Status:     status,
		Account:    account,
		DurationUS: durUS,
		Headers:    debugHeaders(r.http.Header),
		Body:       reqBody,
		Sensitive:  sensitive,
	})
	a.Logger.LogDebugAPI(ulog.DebugAPIRecord{
		Direction:  "response",
		Client:     r.client.address,
		Method:     method,
		Route:      routePath,
		Status:     status,
		Account:    account,
		DurationUS: durUS,
		Headers:    debugHeaders(respHeaders),
		Body:       resBody,
		Sensitive:  sensitive,
	})
}

func isSensitiveDebugRoute(r *request) bool {
	if r.route == nil {
		return true
	}
	switch r.route.path {
	case "/session", "/me/password", "/users", "/users/{user}", "/tokens", "/tokens/{token}",
		"/zones/{zone}/tsig-keys", "/zones/{zone}/tsig-keys/{key}",
		"/zones/{zone}/dnssec", "/zones/{zone}/dnssec/{action}":
		return true
	default:
		return false
	}
}

func debugHeaders(h http.Header) map[string]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string]string, len(h))
	for k, vals := range h {
		switch strings.ToLower(k) {
		case "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-csrf-token":
			out[k] = "[redacted]"
		default:
			out[k] = strings.Join(vals, ", ")
		}
	}
	return out
}

func clipDebugBody(b []byte) []byte {
	if len(b) > maxDebugBody {
		return b[:maxDebugBody]
	}
	return b
}
