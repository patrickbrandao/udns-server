package api

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/auth/rules"
	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	maxSwitchHours        = 72
	logRecordWait         = 2 * time.Second
	accessQueueCap        = 4096
	accessBatchMax        = 64
	accessFlushDelay      = 25 * time.Millisecond
	accessDropLogInterval = 10 * time.Second
	debugSwitchCacheTTL   = time.Second
)

type accessFlushWaiter struct {
	target int64
	ch     chan struct{}
}

type accessRing struct {
	buf   []store.AccessEntry
	head  int
	count int
}

func (r *accessRing) push(e store.AccessEntry, limit int) bool {
	if r.count >= limit {
		return false
	}
	if r.count == len(r.buf) {
		newCap := min(max(len(r.buf)*2, accessBatchMax), limit)
		nb := make([]store.AccessEntry, newCap)
		first := min(r.count, len(r.buf)-r.head)
		copy(nb, r.buf[r.head:r.head+first])
		if first < r.count {
			copy(nb[first:], r.buf[:r.count-first])
		}
		r.buf, r.head = nb, 0
	}
	r.buf[(r.head+r.count)%len(r.buf)] = e
	r.count++
	return true
}

func (r *accessRing) popBatch(dst []store.AccessEntry, maxN int) []store.AccessEntry {
	n := min(r.count, maxN)
	dst = dst[:0]
	for i := range n {
		idx := (r.head + i) % len(r.buf)
		dst = append(dst, r.buf[idx])
		r.buf[idx] = store.AccessEntry{}
	}
	r.head = (r.head + n) % len(r.buf)
	r.count -= n
	if r.count == 0 {
		r.head = 0
	}
	return dst
}

func (r *accessRing) reset() {
	r.buf = nil
	r.head = 0
	r.count = 0
}

type accessLogState struct {
	mu          sync.Mutex
	ring        accessRing
	running     bool
	wake        chan struct{}
	enqueued    int64
	popped      int64
	flushed     int64
	waiters     []accessFlushWaiter
	store       Store
	logger      *ulog.Logger
	dropped     int64
	lastDropLog time.Time
}

func (s *accessLogState) notifyWaitersLocked() {
	if len(s.waiters) == 0 {
		return
	}
	kept := s.waiters[:0]
	for _, w := range s.waiters {
		if w.target <= s.flushed {
			close(w.ch)
			continue
		}
		kept = append(kept, w)
	}
	for i := len(kept); i < len(s.waiters); i++ {
		s.waiters[i] = accessFlushWaiter{}
	}
	s.waiters = kept
}

type debugCacheEntry struct {
	enabled  bool
	hasUntil bool
	until    time.Time
	version  uint64
	fetched  time.Time
}

func makeDebugCacheEntry(st store.SwitchState, fetched time.Time) *debugCacheEntry {
	entry := &debugCacheEntry{
		enabled: st.Enabled,
		version: st.Version,
		fetched: fetched,
	}
	if st.Until != nil {
		entry.hasUntil = true
		entry.until = st.Until.UTC()
	}
	return entry
}

func (c *debugCacheEntry) activeAt(now time.Time) bool {
	if !c.enabled {
		return false
	}
	return !c.hasUntil || now.Before(c.until)
}

func (a *API) wallNow() time.Time {
	if a.switchNow != nil {
		return a.switchNow().UTC()
	}
	return time.Now().UTC()
}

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
	ECS        *string   `json:"ecs"`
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
		return r.caller.Check(ctx, auth.Request{Action: auth.ManageOptions, Zone: r.zone})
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
	a.NotifySwitch(name, st)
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
	a.NotifySwitch(name, updated)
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
	res, err := reader.ReadQueriesContext(r, ulog.QueryFilter{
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

const (
	defaultExportLimit = 1000
	maxExportLimit     = 1000
	exportSinceSkew    = 5 * time.Second
)

// csvSafe neutralizes spreadsheet formula injection (CWE-1236) in CSV cells by
// prefixing a leading apostrophe when a cell begins with a formula trigger
// (=, +, -, @, tab, CR, LF) or leading ASCII spaces followed by one.
func csvSafe(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r', '\n':
		return "'" + s
	case ' ':
		trimmed := strings.TrimLeft(s, " ")
		if trimmed != "" {
			switch trimmed[0] {
			case '=', '+', '-', '@', '\t', '\r', '\n':
				return "'" + s
			}
		}
	}
	return s
}

// exportQueries exports logged DNS queries as NDJSON or CSV with optional filters (D-0056).
func (a *API) exportQueries(r *request) (reply, error) {
	format := "ndjson"
	if r.query.Has("format") {
		format = strings.ToLower(r.query.Get("format"))
		if format != "ndjson" && format != "csv" {
			return reply{}, malformed("format must be ndjson or csv.")
		}
	}
	var zoneFilter string
	if r.query.Has("zone") {
		n, ok := readName(r.query.Get("zone"))
		if !ok {
			return reply{}, malformed("zone must be a valid DNS name.")
		}
		zoneFilter = nameText(n)
	}
	var nameFilter string
	if r.query.Has("name") {
		n, ok := readName(r.query.Get("name"))
		if !ok {
			return reply{}, malformed("name must be a valid DNS name.")
		}
		nameFilter = nameText(n)
	}
	var typeFilter string
	if r.query.Has("type") {
		rawType := strings.ToUpper(r.query.Get("type"))
		if rawType == "" {
			return reply{}, malformed("type must be a valid DNS record type.")
		}
		t, err := dns.ParseType(rawType)
		if err != nil {
			return reply{}, malformed("type must be a valid DNS record type.")
		}
		typeFilter = strings.ToUpper(t.String())
	}
	var rcodeFilter string
	if r.query.Has("rcode") {
		rcodeFilter = strings.ToUpper(strings.TrimSpace(r.query.Get("rcode")))
		if rcodeFilter == "" {
			return reply{}, malformed("rcode must not be empty.")
		}
	}
	var transportFilter string
	if r.query.Has("transport") {
		transportFilter = strings.ToLower(strings.TrimSpace(r.query.Get("transport")))
		switch transportFilter {
		case "udp", "tcp", "dot", "doh", "doh-h3", "doq":
		default:
			return reply{}, malformed("transport must be udp, tcp, dot, doh, doh-h3 or doq.")
		}
	}
	var sinceTime, untilTime time.Time
	if r.query.Has("since") {
		t, err := time.Parse(time.RFC3339, r.query.Get("since"))
		if err != nil {
			return reply{}, malformed("since must be an RFC 3339 timestamp.")
		}
		sinceTime = t.UTC()
	}
	if r.query.Has("until") {
		t, err := time.Parse(time.RFC3339, r.query.Get("until"))
		if err != nil {
			return reply{}, malformed("until must be an RFC 3339 timestamp.")
		}
		untilTime = t.UTC()
	}
	limit := defaultExportLimit
	if r.query.Has("limit") {
		rawLimit := r.query.Get("limit")
		if rawLimit == "" || strings.HasPrefix(rawLimit, "0") {
			return reply{}, malformed(fmt.Sprintf("limit must be from 1 to %d.", maxExportLimit))
		}
		v, err := strconv.ParseUint(rawLimit, 10, 32)
		if err != nil || v < 1 || v > maxExportLimit {
			return reply{}, malformed(fmt.Sprintf("limit must be from 1 to %d.", maxExportLimit))
		}
		limit = int(v)
	}
	reader := a.queryLogReader()
	if reader == nil {
		return reply{}, ulog.ErrQueryLogUnavailable
	}

	var sinceCutoff time.Time
	if !sinceTime.IsZero() {
		sinceCutoff = sinceTime.Add(-exportSinceSkew)
	}

	var matched []queryEntryView
	cursor := ""
	stopScan := false
	for len(matched) < limit {
		pageSize := min(maxPage, limit-len(matched))
		if nameFilter != "" || typeFilter != "" || rcodeFilter != "" || transportFilter != "" || !sinceTime.IsZero() || !untilTime.IsZero() {
			pageSize = maxPage
		}
		res, err := reader.ReadQueriesContext(r, ulog.QueryFilter{
			Zone:   zoneFilter,
			Cursor: cursor,
			Limit:  pageSize,
		})
		if err != nil {
			return reply{}, err
		}
		for _, e := range res.Items {
			v := viewQueryEntry(e)
			if !sinceTime.IsZero() && v.Time.Before(sinceTime) {
				if v.Time.Before(sinceCutoff) {
					stopScan = true
					break
				}
				continue
			}
			if !untilTime.IsZero() && v.Time.After(untilTime) {
				continue
			}
			if nameFilter != "" && v.Name != nameFilter {
				continue
			}
			if typeFilter != "" && v.Type != typeFilter {
				continue
			}
			if rcodeFilter != "" && v.Rcode != rcodeFilter {
				continue
			}
			if transportFilter != "" && v.Transport != transportFilter {
				continue
			}
			matched = append(matched, v)
			if len(matched) >= limit {
				break
			}
		}
		if stopScan || res.NextCursor == "" || len(res.Items) == 0 {
			break
		}
		cursor = res.NextCursor
	}

	var buf bytes.Buffer
	if format == "csv" {
		w := csv.NewWriter(&buf)
		_ = w.Write([]string{"time", "server", "client", "port", "transport", "zone", "name", "type", "rcode", "size", "duration_us", "view", "ecs"})
		for _, v := range matched {
			z, vw, ecs := "", "", ""
			if v.Zone != nil {
				z = *v.Zone
			}
			if v.View != nil {
				vw = *v.View
			}
			if v.ECS != nil {
				ecs = *v.ECS
			}
			_ = w.Write([]string{
				v.Time.Format(time.RFC3339Nano), csvSafe(v.Server), csvSafe(v.Client),
				strconv.Itoa(v.Port), csvSafe(v.Transport), csvSafe(z), csvSafe(v.Name), csvSafe(v.Type), csvSafe(v.Rcode),
				strconv.Itoa(v.Size), strconv.FormatInt(v.DurationUS, 10), csvSafe(vw), csvSafe(ecs),
			})
		}
		w.Flush()
		return reply{
			body:        buf.Bytes(),
			contentType: "text/csv; charset=utf-8",
			disposition: `attachment; filename="query-log.csv"`,
		}, nil
	}
	for _, v := range matched {
		line, err := json.Marshal(v)
		if err != nil {
			return reply{}, err
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	return reply{
		body:        buf.Bytes(),
		contentType: "application/x-ndjson; charset=utf-8",
		disposition: `attachment; filename="query-log.ndjson"`,
	}, nil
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
	var ecs *string
	if e.ECS != nil && *e.ECS != "" {
		c := *e.ECS
		ecs = &c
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
		ECS:        ecs,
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
	a.FlushAccess(r)
	if a.BeforeListAccess != nil {
		a.BeforeListAccess(r)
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

// recordAccess queues one HTTP API access record for asynchronous batched persistence in access_log
// without request bodies or credentials. Enqueueing never blocks or fails the HTTP response.
func (a *API) recordAccess(r *request, status int) {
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
	a.enqueueAccess(store.AccessEntry{
		Time:    a.wallNow(),
		Account: account,
		IP:      ip,
		Method:  accessMethod(r.http.Method),
		Route:   accessRoute(r),
		Status:  status,
	})
}

func (a *API) enqueueAccess(entry store.AccessEntry) {
	st := a.Store
	if st == nil {
		return
	}
	logger := a.Logger
	limit := a.accessCap
	if limit <= 0 {
		limit = accessQueueCap
	}

	var dropLog bool
	var droppedTotal int64
	var wake chan struct{}
	var needWake bool

	a.access.mu.Lock()
	a.access.store = st
	a.access.logger = logger
	if !a.access.ring.push(entry, limit) {
		a.access.dropped++
		now := a.wallNow()
		if a.access.lastDropLog.IsZero() || now.Sub(a.access.lastDropLog) >= accessDropLogInterval || now.Before(a.access.lastDropLog) {
			a.access.lastDropLog = now
			dropLog = true
			droppedTotal = a.access.dropped
		}
		a.access.mu.Unlock()
		if dropLog && logger != nil {
			logger.Warn("access log queue full, dropping entry", ulog.Int64("dropped", droppedTotal))
		}
		return
	}
	a.access.enqueued++
	if a.access.wake == nil {
		a.access.wake = make(chan struct{}, 1)
	}
	wake = a.access.wake
	needWake = a.access.ring.count >= accessBatchMax || len(a.access.waiters) > 0
	if !a.access.running {
		a.access.running = true
		go a.runAccessWorker()
	}
	a.access.mu.Unlock()

	if needWake {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
}

func (a *API) runAccessWorker() {
	delay := a.accessDelay
	if delay <= 0 {
		delay = accessFlushDelay
	}
	batch := make([]store.AccessEntry, 0, accessBatchMax)
	for {
		a.access.mu.Lock()
		n := a.access.ring.count
		flushing := len(a.access.waiters) > 0
		if n == 0 {
			a.access.running = false
			a.access.ring.reset()
			a.access.notifyWaitersLocked()
			a.access.mu.Unlock()
			return
		}
		wake := a.access.wake
		a.access.mu.Unlock()

		if n < accessBatchMax && !flushing {
			timer := time.NewTimer(delay)
			select {
			case <-timer.C:
			case <-wake:
				timer.Stop()
			}
		}

		a.access.mu.Lock()
		if a.access.ring.count == 0 {
			a.access.running = false
			a.access.ring.reset()
			a.access.notifyWaitersLocked()
			a.access.mu.Unlock()
			return
		}
		batch = a.access.ring.popBatch(batch, accessBatchMax)
		a.access.popped += int64(len(batch))
		endSeq := a.access.popped
		st := a.access.store
		logger := a.access.logger
		a.access.mu.Unlock()

		ctx, cancel := context.WithTimeout(context.Background(), logRecordWait)
		err := st.RecordAccessBatch(ctx, batch)
		cancel()
		if err != nil && !errors.Is(err, store.ErrClosed) && logger != nil {
			logger.Warn("failed to record access entry", ulog.Err(err))
		}

		a.access.mu.Lock()
		a.access.flushed = endSeq
		a.access.notifyWaitersLocked()
		if a.access.ring.count == 0 {
			a.access.running = false
			a.access.ring.reset()
			a.access.mu.Unlock()
			return
		}
		a.access.mu.Unlock()
	}
}

// FlushAccess synchronously drains all access_log entries queued before the call (waiting for any
// in-flight batch to finish) or returns early if ctx is canceled.
func (a *API) FlushAccess(ctx context.Context) {
	a.access.mu.Lock()
	target := a.access.enqueued
	if a.access.flushed >= target {
		a.access.mu.Unlock()
		return
	}
	wake := a.access.wake
	if ctx.Err() != nil {
		a.access.mu.Unlock()
		if wake != nil {
			select {
			case wake <- struct{}{}:
			default:
			}
		}
		return
	}
	ch := make(chan struct{})
	a.access.waiters = append(a.access.waiters, accessFlushWaiter{target: target, ch: ch})
	a.access.mu.Unlock()

	if wake != nil {
		select {
		case wake <- struct{}{}:
		default:
		}
	}

	select {
	case <-ch:
	case <-ctx.Done():
		a.access.mu.Lock()
		for i, w := range a.access.waiters {
			if w.ch == ch {
				last := len(a.access.waiters) - 1
				a.access.waiters[i] = a.access.waiters[last]
				a.access.waiters[last] = accessFlushWaiter{}
				a.access.waiters = a.access.waiters[:last]
				break
			}
		}
		a.access.mu.Unlock()
	}
}

// NotifySwitch updates cached local operational switch state immediately so toggles via the HTTP
// API or the local CLI socket take effect on the very next request.
func (a *API) NotifySwitch(name store.SwitchName, st store.SwitchState) {
	if name != store.SwitchDebug {
		return
	}
	a.debugMu.Lock()
	defer a.debugMu.Unlock()
	if cur := a.debugCache.Load(); cur != nil && st.Version < cur.version {
		return
	}
	a.debugCache.Store(makeDebugCacheEntry(st, a.wallNow()))
}

func (a *API) debugEnabled(reqCtx context.Context) bool {
	now := a.wallNow()
	if c := a.debugCache.Load(); c != nil && !now.Before(c.fetched) && now.Sub(c.fetched) < debugSwitchCacheTTL {
		return c.activeAt(now)
	}
	a.debugMu.Lock()
	defer a.debugMu.Unlock()
	now = a.wallNow()
	if c := a.debugCache.Load(); c != nil && !now.Before(c.fetched) && now.Sub(c.fetched) < debugSwitchCacheTTL {
		return c.activeAt(now)
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(reqCtx), logRecordWait)
	defer cancel()
	st, err := a.Store.GetSwitch(ctx, store.SwitchDebug)
	if err != nil {
		return false
	}
	entry := makeDebugCacheEntry(st, now)
	a.debugCache.Store(entry)
	return entry.activeAt(now)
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
	if !a.debugEnabled(reqCtx) {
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
		reqBody = r.body
		resBody = respBody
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
	p := r.route.path
	if p == "/keys" || strings.HasPrefix(p, "/keys/") ||
		strings.HasPrefix(p, "/zones/{zone}/tsig-keys") ||
		strings.HasPrefix(p, "/zones/{zone}/dnssec") ||
		strings.HasPrefix(p, "/zones/{zone}/certificate") ||
		strings.HasPrefix(p, "/zones/{zone}/keys") {
		return true
	}
	switch p {
	case "/session", "/session/reauthenticate", "/me", "/me/password", "/users", "/users/{user}", "/tokens", "/tokens/{token}",
		"/tools/tlsa-from-pem":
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
		case "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-csrf-token", "x-udns-export-passphrase":
			out[k] = "[redacted]"
		default:
			out[k] = strings.Join(vals, ", ")
		}
	}
	return out
}
