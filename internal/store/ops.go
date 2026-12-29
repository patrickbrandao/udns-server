package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

const (
	// DefaultLogListLimit is the default page size for ListAudit and ListAccess.
	DefaultLogListLimit = 100
	// MaxLogListLimit is the maximum page size for ListAudit and ListAccess (openapi.yaml).
	MaxLogListLimit = 1000

	// MaxSwitchDuration is the maximum duration a local switch (query_log, debug) or timed
	// per-zone query log may remain enabled (specs/004, specs/014).
	MaxSwitchDuration = 72 * time.Hour

	maxCursorLen = 64
)

// AuditEntry is a local operational audit record for accounts, keys, zones and servers (specs/004, openapi.yaml).
// Audit records are never synchronized across servers and never included in snapshots or backups.
type AuditEntry struct {
	ID      int64
	Time    time.Time
	Account string // empty when nobody was identified
	IP      string // empty for CLI or internal actions
	Origin  string // e.g. web, api, mcp, dns-update, cli, server
	Action  string // e.g. user.create, permission.set
	Target  string
	Detail  string // empty when no detail
}

// AuditFilter selects a page of audit records from newest to oldest.
type AuditFilter struct {
	Account string
	Cursor  string
	Limit   int
}

// AuditPage is one page of audit records.
type AuditPage struct {
	Items      []AuditEntry
	NextCursor string
}

// AccessEntry is a local HTTP/API access log record (specs/004, openapi.yaml).
// Access records are never synchronized across servers and never included in snapshots or backups.
type AccessEntry struct {
	ID      int64
	Time    time.Time
	Account string // empty when unauthenticated
	IP      string
	Method  string
	Route   string
	Status  int
}

// AccessFilter selects a page of access records from newest to oldest.
type AccessFilter struct {
	Account string
	Cursor  string
	Limit   int
}

// AccessPage is one page of access records.
type AccessPage struct {
	Items      []AccessEntry
	NextCursor string
}

// SwitchName identifies a local operational switch persisted in local_switch (specs/004, 014).
type SwitchName string

const (
	// SwitchQueryLog controls server-wide DNS query logging on this server only (up to 72 h).
	SwitchQueryLog SwitchName = "query_log"
	// SwitchDebug controls debug mode on this server only (up to 72 h).
	SwitchDebug SwitchName = "debug"
)

func validSwitchName(name SwitchName) bool {
	return name == SwitchQueryLog || name == SwitchDebug
}

// SwitchState is the state of a local operational switch.
type SwitchState struct {
	Name    SwitchName
	Enabled bool
	Until   *time.Time
	Version uint64
}

// SwitchConflictError is returned by SetSwitch when expectedVersion does not match the current
// stored version of the switch, so the API can answer 412 Precondition Failed with Current.
type SwitchConflictError struct {
	Current SwitchState
}

func (e *SwitchConflictError) Error() string {
	return fmt.Sprintf("switch %s changed after it was read (current version %d)", e.Current.Name, e.Current.Version)
}

func normalizeLogLimit(limit int) (int, error) {
	if limit < 0 {
		return 0, fmt.Errorf("limit %d: %w", limit, ErrInvalidInput)
	}
	if limit == 0 {
		return DefaultLogListLimit, nil
	}
	if limit > MaxLogListLimit {
		return MaxLogListLimit, nil
	}
	return limit, nil
}

func encodeIDCursor(id int64) string {
	return base64.RawURLEncoding.EncodeToString([]byte("id:" + strconv.FormatInt(id, 10)))
}

func decodeIDCursor(cursor string) (int64, error) {
	if cursor == "" {
		return 0, nil
	}
	if len(cursor) > maxCursorLen {
		return 0, ErrInvalidCursor
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return 0, ErrInvalidCursor
	}
	numStr, ok := strings.CutPrefix(string(raw), "id:")
	if !ok {
		return 0, ErrInvalidCursor
	}
	id, err := strconv.ParseInt(numStr, 10, 64)
	if err != nil || id <= 0 || encodeIDCursor(id) != cursor {
		return 0, ErrInvalidCursor
	}
	return id, nil
}

// RecordAudit writes one local audit entry into audit_log and returns it with its assigned ID and UTC time.
func (s *Store) RecordAudit(ctx context.Context, entry AuditEntry) (AuditEntry, error) {
	if entry.Origin == "" || entry.Action == "" {
		return AuditEntry{}, fmt.Errorf("audit entry requires origin and action: %w", ErrInvalidInput)
	}
	if entry.Time.IsZero() {
		entry.Time = s.now().UTC()
	} else {
		entry.Time = entry.Time.UTC()
	}
	err := s.update(ctx, func(t *txn) error {
		res, err := t.exec(`INSERT INTO audit_log (time, account, ip, origin, action, target, detail)
			VALUES (?, ?, ?, ?, ?, ?, ?)`,
			entry.Time.UnixNano(), entry.Account, entry.IP, entry.Origin, entry.Action, entry.Target, entry.Detail)
		if err != nil {
			return err
		}
		id, err := res.LastInsertId()
		if err != nil {
			return dbError("read audit id", err)
		}
		entry.ID = id
		return nil
	})
	if err != nil {
		return AuditEntry{}, err
	}
	return entry, nil
}

// ListAudit lists local audit entries from newest to oldest with optional account filter and opaque cursor pagination.
func (s *Store) ListAudit(ctx context.Context, filter AuditFilter) (AuditPage, error) {
	limit, err := normalizeLogLimit(filter.Limit)
	if err != nil {
		return AuditPage{}, err
	}
	cursorID, err := decodeIDCursor(filter.Cursor)
	if err != nil {
		return AuditPage{}, err
	}
	var page AuditPage
	err = s.view(ctx, func(t *txn) error {
		var where condition
		if filter.Account != "" {
			where.and("account = ?", filter.Account)
		}
		if cursorID > 0 {
			where.and("id < ?", cursorID)
		}
		query := "SELECT id, time, account, ip, origin, action, target, detail FROM audit_log"
		if where.text.Len() > 0 {
			query += " WHERE " + where.text.String()
		}
		query += " ORDER BY id DESC LIMIT ?"
		where.args = append(where.args, limit+1)
		return t.each(query, where.args, func(scan func(...any) error) error {
			var e AuditEntry
			var ns int64
			if err := scan(&e.ID, &ns, &e.Account, &e.IP, &e.Origin, &e.Action, &e.Target, &e.Detail); err != nil {
				return dbError("read audit entry", err)
			}
			e.Time = time.Unix(0, ns).UTC()
			page.Items = append(page.Items, e)
			return nil
		})
	})
	if err != nil {
		return AuditPage{}, err
	}
	if len(page.Items) > limit {
		page.Items = page.Items[:limit]
		page.NextCursor = encodeIDCursor(page.Items[limit-1].ID)
	}
	return page, nil
}

const insertAccessSQL = `INSERT INTO access_log (time, account, ip, method, route, status)
			VALUES (?, ?, ?, ?, ?, ?)`

func validateAccessEntry(entry AccessEntry) error {
	if entry.Method == "" || entry.Route == "" || entry.Status < 100 || entry.Status > 599 {
		return fmt.Errorf("access entry requires method, route and HTTP status 100..599: %w", ErrInvalidInput)
	}
	return nil
}

// RecordAccess writes one local API access record into access_log and returns it with its assigned ID and UTC time.
func (s *Store) RecordAccess(ctx context.Context, entry AccessEntry) (AccessEntry, error) {
	if err := validateAccessEntry(entry); err != nil {
		return AccessEntry{}, err
	}
	if entry.Time.IsZero() {
		entry.Time = s.now().UTC()
	} else {
		entry.Time = entry.Time.UTC()
	}
	err := s.update(ctx, func(t *txn) error {
		res, err := t.exec(insertAccessSQL,
			entry.Time.UnixNano(), entry.Account, entry.IP, entry.Method, entry.Route, entry.Status)
		if err != nil {
			return err
		}
		id, err := res.LastInsertId()
		if err != nil {
			return dbError("read access id", err)
		}
		entry.ID = id
		return nil
	})
	if err != nil {
		return AccessEntry{}, err
	}
	return entry, nil
}

// RecordAccessBatch writes multiple local API access records into access_log in a single
// transaction, preserving slice order. All entries are validated before opening a transaction;
// if any entry is invalid, ErrInvalidInput is returned and no rows are written.
func (s *Store) RecordAccessBatch(ctx context.Context, entries []AccessEntry) error {
	if len(entries) == 0 {
		done, err := s.operation()
		if err != nil {
			return err
		}
		done()
		return nil
	}
	times := make([]int64, len(entries))
	for i, e := range entries {
		if err := validateAccessEntry(e); err != nil {
			return fmt.Errorf("access entry %d: %w", i, err)
		}
		ts := e.Time
		if ts.IsZero() {
			ts = s.now()
		}
		times[i] = ts.UTC().UnixNano()
	}
	return s.update(ctx, func(t *txn) error {
		for i, e := range entries {
			if _, err := t.exec(insertAccessSQL,
				times[i], e.Account, e.IP, e.Method, e.Route, e.Status); err != nil {
				return err
			}
		}
		return nil
	})
}

// ListAccess lists local API access records from newest to oldest with optional account filter and opaque cursor pagination.
func (s *Store) ListAccess(ctx context.Context, filter AccessFilter) (AccessPage, error) {
	limit, err := normalizeLogLimit(filter.Limit)
	if err != nil {
		return AccessPage{}, err
	}
	cursorID, err := decodeIDCursor(filter.Cursor)
	if err != nil {
		return AccessPage{}, err
	}
	var page AccessPage
	err = s.view(ctx, func(t *txn) error {
		var where condition
		if filter.Account != "" {
			where.and("account = ?", filter.Account)
		}
		if cursorID > 0 {
			where.and("id < ?", cursorID)
		}
		query := "SELECT id, time, account, ip, method, route, status FROM access_log"
		if where.text.Len() > 0 {
			query += " WHERE " + where.text.String()
		}
		query += " ORDER BY id DESC LIMIT ?"
		where.args = append(where.args, limit+1)
		return t.each(query, where.args, func(scan func(...any) error) error {
			var e AccessEntry
			var ns int64
			if err := scan(&e.ID, &ns, &e.Account, &e.IP, &e.Method, &e.Route, &e.Status); err != nil {
				return dbError("read access entry", err)
			}
			e.Time = time.Unix(0, ns).UTC()
			page.Items = append(page.Items, e)
			return nil
		})
	})
	if err != nil {
		return AccessPage{}, err
	}
	if len(page.Items) > limit {
		page.Items = page.Items[:limit]
		page.NextCursor = encodeIDCursor(page.Items[limit-1].ID)
	}
	return page, nil
}

func effectiveSwitch(raw SwitchState, now time.Time) SwitchState {
	if raw.Enabled && raw.Until != nil && !now.Before(*raw.Until) {
		return SwitchState{Name: raw.Name, Enabled: false, Until: nil, Version: raw.Version}
	}
	out := raw
	if raw.Until != nil {
		u := raw.Until.UTC()
		out.Until = &u
	}
	return out
}

func readSwitch(t *txn, name SwitchName) (SwitchState, error) {
	raw := SwitchState{Name: name}
	var enabled bool
	var until sql.NullInt64
	var version int64
	found, err := t.get("SELECT enabled, until, version FROM local_switch WHERE name = ?", []any{string(name)}, &enabled, &until, &version)
	if err != nil || !found {
		return raw, err
	}
	raw.Enabled = enabled
	raw.Version = uint64(max(version, 0))
	if until.Valid {
		u := time.Unix(0, until.Int64).UTC()
		raw.Until = &u
	}
	return raw, nil
}

// GetSwitch returns the effective state of a local switch ("query_log" or "debug").
// If a persisted switch has passed its expiration deadline according to the store clock,
// GetSwitch reports it as disabled while preserving its stored optimistic version (specs/014).
func (s *Store) GetSwitch(ctx context.Context, name SwitchName) (SwitchState, error) {
	if !validSwitchName(name) {
		return SwitchState{}, fmt.Errorf("unknown switch %q: %w", name, ErrInvalidSwitch)
	}
	var raw SwitchState
	err := s.view(ctx, func(t *txn) error {
		var err error
		raw, err = readSwitch(t, name)
		return err
	})
	if err != nil {
		return SwitchState{}, err
	}
	return effectiveSwitch(raw, s.now().UTC()), nil
}

// SetSwitch updates a local switch ("query_log" or "debug") with optimistic concurrency control.
// When expectedVersion does not match the persisted version, it returns *SwitchConflictError.
// Turning a local switch on requires a future expiration within MaxSwitchDuration (72 h);
// turning it off requires until == nil (specs/004, specs/014, openapi.yaml).
func (s *Store) SetSwitch(ctx context.Context, name SwitchName, expectedVersion uint64, enabled bool, until *time.Time) (SwitchState, error) {
	if !validSwitchName(name) {
		return SwitchState{}, fmt.Errorf("unknown switch %q: %w", name, ErrInvalidSwitch)
	}
	var updated SwitchState
	err := s.update(ctx, func(t *txn) error {
		now := s.now().UTC()
		var untilArg any
		var untilCopy *time.Time
		if enabled {
			if until == nil {
				return fmt.Errorf("enabling %s requires an expiration within %s: %w", name, MaxSwitchDuration, ErrInvalidSwitch)
			}
			u := until.UTC()
			if !u.After(now) || u.Sub(now) > MaxSwitchDuration {
				return fmt.Errorf("%s expiration must be between now and %s from now: %w", name, MaxSwitchDuration, ErrInvalidSwitch)
			}
			untilArg = u.UnixNano()
			untilCopy = &u
		} else if until != nil {
			return fmt.Errorf("disabling %s must not set an expiration: %w", name, ErrInvalidSwitch)
		}

		cur, err := readSwitch(t, name)
		if err != nil {
			return err
		}
		if cur.Version != expectedVersion {
			return &SwitchConflictError{Current: effectiveSwitch(cur, now)}
		}
		nextVersion := cur.Version + 1
		if _, err := t.exec(`INSERT INTO local_switch (name, enabled, until, version) VALUES (?1, ?2, ?3, ?4)
			ON CONFLICT (name) DO UPDATE SET enabled = ?2, until = ?3, version = ?4`,
			string(name), enabled, untilArg, int64(nextVersion)); err != nil { //nolint:gosec // G115: monotonic counter
			return err
		}
		updated = SwitchState{Name: name, Enabled: enabled, Until: untilCopy, Version: nextVersion}
		return nil
	})
	if err != nil {
		return SwitchState{}, err
	}
	return updated, nil
}

// ZoneQueryLogChange updates the synchronized per-zone query logging setting on a zone (specs/014, openapi.yaml).
type ZoneQueryLogChange struct {
	Author  string
	Source  Source
	Zone    Key     // ZoneKey(name)
	Base    Version // expected zone item version (If-Match)
	Enabled bool
	// Until is optional when Enabled is true (nil means indefinite, up to MaxSwitchDuration when set).
	// Must be nil when Enabled is false.
	Until   *time.Time
	Allowed func(context.Context) error
}

// SetZoneQueryLog updates per-zone query logging in KindZone as a normal synchronized batch,
// verifying Base optimistically (returning *ConflictError on mismatch) and updating ZoneInfo in memory.
func (s *Store) SetZoneQueryLog(ctx context.Context, c ZoneQueryLogChange) (Result, error) {
	zone := c.Zone.normalized()
	if _, err := zone.check(); err != nil || zone.Kind != KindZone {
		return Result{}, fmt.Errorf("zone query log requires a valid zone key: %w", ErrKind)
	}
	if zone.View != "" {
		return Result{}, errors.Join(ErrKind, ErrViewForbiddenType)
	}
	return s.edit(ctx, c.Author, c.Source, false, func(ed *editor) ([]EditItem, error) {
		if err := s.permitted(ctx, c.Allowed); err != nil {
			return nil, err
		}
		now := s.now().UTC()
		var untilCopy *time.Time
		if c.Enabled {
			if c.Until != nil {
				u := c.Until.UTC()
				if !u.After(now) || u.Sub(now) > MaxSwitchDuration {
					return nil, fmt.Errorf("zone query log expiration must be between now and %s from now: %w", MaxSwitchDuration, ErrInvalidSwitch)
				}
				untilCopy = &u
			}
		} else if c.Until != nil {
			return nil, fmt.Errorf("disabling zone query log must not set an expiration: %w", ErrInvalidSwitch)
		}

		r, err := ed.load(zone)
		if err != nil {
			return nil, err
		}
		if !r.exists(zone) {
			return nil, fmt.Errorf("%s: %w", zone, ErrNotFound)
		}
		data, err := mergeZoneQueryLogJSON(r.value, c.Enabled, untilCopy)
		if err != nil {
			return nil, err
		}
		return []EditItem{{
			Key:   zone,
			Base:  c.Base,
			Value: Value{Data: data},
		}}, nil
	})
}

func mergeZoneQueryLogJSON(existing []byte, enabled bool, until *time.Time) (json.RawMessage, error) {
	obj := map[string]json.RawMessage{}
	if len(existing) > 0 {
		if err := json.Unmarshal(existing, &obj); err != nil {
			return nil, fmt.Errorf("decode zone metadata: %w", ErrCorrupt)
		}
	}
	if enabled {
		obj["query_log_enabled"] = json.RawMessage("true")
		if until != nil {
			rawUntil, err := json.Marshal(until.UTC())
			if err != nil {
				return nil, err
			}
			obj["query_log_until"] = rawUntil
		} else {
			delete(obj, "query_log_until")
		}
	} else {
		delete(obj, "query_log_enabled")
		delete(obj, "query_log_until")
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(out), nil
}

// ZoneECSChange updates the synchronized EDNS Client Subnet opt-in flag on a zone (F13, D-0060).
type ZoneECSChange struct {
	Author  string
	Source  Source
	Zone    Key     // ZoneKey(name)
	Base    Version // expected zone item version (If-Match)
	Enabled bool
	Allowed func(context.Context) error
}

// SetZoneECS updates ecs_enabled in KindZone as a synchronized batch, verifying Base optimistically.
func (s *Store) SetZoneECS(ctx context.Context, c ZoneECSChange) (Result, error) {
	zone := c.Zone.normalized()
	if _, err := zone.check(); err != nil || zone.Kind != KindZone {
		return Result{}, fmt.Errorf("zone ECS setting requires a valid zone key: %w", ErrKind)
	}
	if zone.View != "" {
		return Result{}, errors.Join(ErrKind, ErrViewForbiddenType)
	}
	return s.edit(ctx, c.Author, c.Source, false, func(ed *editor) ([]EditItem, error) {
		if err := s.permitted(ctx, c.Allowed); err != nil {
			return nil, err
		}
		r, err := ed.load(zone)
		if err != nil {
			return nil, err
		}
		if !r.exists(zone) {
			return nil, fmt.Errorf("%s: %w", zone, ErrNotFound)
		}
		obj := map[string]json.RawMessage{}
		if len(r.value) > 0 {
			if err := json.Unmarshal(r.value, &obj); err != nil {
				return nil, fmt.Errorf("decode zone metadata: %w", ErrCorrupt)
			}
		}
		if c.Enabled {
			obj["ecs_enabled"] = json.RawMessage("true")
		} else {
			delete(obj, "ecs_enabled")
		}
		data, err := json.Marshal(obj)
		if err != nil {
			return nil, err
		}
		return []EditItem{{
			Key:   zone,
			Base:  c.Base,
			Value: Value{Data: json.RawMessage(data)},
		}}, nil
	})
}

// ZoneOptionsChange updates per-zone DNS protocol overrides (confine_to_zone and report_channel,
// F16, D-0063) and F10/F11 synchronized zone options (disabled, alias_of, template, auto_ptr, D-0057).
// A nil pointer clears the override so the zone inherits the global default (or disables the feature);
// an empty ReportChannel ("") explicitly disables RFC 9567 reporting for that zone.
type ZoneOptionsChange struct {
	Author           string
	Source           Source
	Zone             Key
	Base             Version
	SetConfine       bool
	ConfineToZone    *bool
	SetReportChannel bool
	ReportChannel    *string
	SetDisabled      bool
	Disabled         bool
	SetAliasOf       bool
	AliasOf          *string
	SetTemplate      bool
	Template         *string
	SetAutoPTR       bool
	AutoPTR          *AutoPTRConfig
	SetRecordGroups  bool
	RecordGroups     []string
	SetTenantID      bool
	TenantID         string
	Allowed          func(context.Context) error
	CheckTarget      func(ctx context.Context, target dns.Name) error
	CheckGroup       func(ctx context.Context, group string) error
}

// SetZoneOptions atomically updates per-zone protocol overrides and F10/F11 options
// in KindZone metadata and replicates them via HLC sync (F10/F11/F16, D-0057, D-0063).
func (s *Store) SetZoneOptions(ctx context.Context, c ZoneOptionsChange) (Result, error) {
	zone := c.Zone.normalized()
	if _, err := zone.check(); err != nil || zone.Kind != KindZone {
		return Result{}, fmt.Errorf("zone options setting requires a valid zone key: %w", ErrKind)
	}
	if zone.View != "" {
		return Result{}, errors.Join(ErrKind, ErrViewForbiddenType)
	}
	var normalizedRC *string
	if c.SetReportChannel && c.ReportChannel != nil {
		raw := strings.TrimSpace(*c.ReportChannel)
		if raw == "" {
			empty := ""
			normalizedRC = &empty
		} else {
			n, err := dns.ParseName(raw)
			if err != nil || n.IsRoot() {
				return Result{}, fmt.Errorf("invalid report_channel domain %q: %w", raw, ErrInvalidInput)
			}
			clean := strings.TrimSuffix(n.Lower().String(), ".")
			normalizedRC = &clean
		}
	}
	var normalizedAlias string
	if c.SetAliasOf && c.AliasOf != nil {
		raw := strings.TrimSpace(*c.AliasOf)
		if raw != "" {
			n, err := dns.ParseName(raw)
			if err != nil || n.IsRoot() {
				return Result{}, fmt.Errorf("invalid alias_of zone %q: %w", raw, ErrInvalidInput)
			}
			normalizedAlias = strings.TrimSuffix(n.Lower().String(), ".")
		}
	}
	var normalizedTemplate string
	if c.SetTemplate && c.Template != nil {
		raw := strings.TrimSpace(*c.Template)
		if raw != "" {
			n, err := dns.ParseName(raw)
			if err != nil || n.IsRoot() {
				return Result{}, fmt.Errorf("invalid template zone %q: %w", raw, ErrInvalidInput)
			}
			normalizedTemplate = strings.TrimSuffix(n.Lower().String(), ".")
		}
	}
	var normalizedAutoPTR *AutoPTRConfig
	if c.SetAutoPTR && c.AutoPTR != nil && c.AutoPTR.Enabled {
		ap, err := dns.NewAutoPTR(zone.Zone, c.AutoPTR.Prefix, c.AutoPTR.Suffix, c.AutoPTR.Separator, c.AutoPTR.TTL)
		if err != nil {
			return Result{}, fmt.Errorf("invalid auto_ptr configuration: %w: %w", err, ErrInvalidInput)
		}
		normalizedAutoPTR = &AutoPTRConfig{
			Enabled:   true,
			Prefix:    ap.Prefix,
			Suffix:    strings.TrimSuffix(ap.Suffix, "."),
			Separator: ap.Separator,
			TTL:       ap.TTL,
		}
	}
	var normalizedGroups []string
	if c.SetRecordGroups && len(c.RecordGroups) > 0 {
		if err := validateRecordGroupList(c.RecordGroups); err != nil {
			return Result{}, err
		}
		normalizedGroups = append([]string(nil), c.RecordGroups...)
	}
	if c.SetTenantID && c.TenantID != "" && !ValidTenantSlug(c.TenantID) {
		return Result{}, fmt.Errorf("invalid tenant_id %q: %w", c.TenantID, ErrInvalidInput)
	}
	return s.edit(ctx, c.Author, c.Source, false, func(ed *editor) ([]EditItem, error) {
		if err := s.permitted(ctx, c.Allowed); err != nil {
			return nil, err
		}
		r, err := ed.load(zone)
		if err != nil {
			return nil, err
		}
		if !r.exists(zone) {
			return nil, fmt.Errorf("%s: %w", zone, ErrNotFound)
		}
		curZD := ParseZoneData(r.value)
		kind := NormalizeZoneKind(curZD.Kind)
		if kind != ZoneKindPrimary && c.SetRecordGroups && len(normalizedGroups) > 0 {
			return nil, fmt.Errorf("%s (%s): %w", zone, kind, ErrZoneReadOnly)
		}
		if kind != ZoneKindPrimary && ((c.SetAliasOf && normalizedAlias != "") || (c.SetTemplate && normalizedTemplate != "") || (c.SetAutoPTR && normalizedAutoPTR != nil)) {
			return nil, fmt.Errorf("%s zones cannot configure alias_of, template, or auto_ptr: %w", kind, ErrInvalidInput)
		}
		nextAlias := curZD.AliasOf
		if c.SetAliasOf {
			nextAlias = normalizedAlias
		}
		nextTemplate := curZD.Template
		if c.SetTemplate {
			nextTemplate = normalizedTemplate
		}
		nextGroups := curZD.RecordGroups
		if c.SetRecordGroups {
			nextGroups = normalizedGroups
		}
		if nextAlias != "" && len(nextGroups) > 0 {
			return nil, ErrAliasReadOnly
		}
		if c.SetRecordGroups && len(normalizedGroups) > 0 {
			for _, g := range normalizedGroups {
				if c.CheckGroup != nil {
					if err := s.permitted(ctx, func(pctx context.Context) error { return c.CheckGroup(pctx, g) }); err != nil {
						return nil, err
					}
				}
				gk := RecordGroupKey(g)
				gr, gerr := ed.load(gk)
				if gerr != nil {
					return nil, gerr
				}
				if !gr.exists(gk) {
					return nil, fmt.Errorf("record group %q: %w", g, ErrNotFound)
				}
			}
		}
		settingRef := (c.SetAliasOf && normalizedAlias != "") || (c.SetTemplate && normalizedTemplate != "")
		var checkTarget func(dns.Name) error
		if c.CheckTarget != nil {
			checkTarget = func(target dns.Name) error {
				return s.permitted(ctx, func(pctx context.Context) error {
					return c.CheckTarget(pctx, target)
				})
			}
		}
		if err := validateZoneOptionRefs(zone.Zone, nextAlias, nextTemplate, s.copies.Load(), settingRef, checkTarget); err != nil {
			return nil, err
		}
		if c.SetAutoPTR && normalizedAutoPTR != nil {
			d, derr := loadDNSSEC(ed.t, zone)
			if derr != nil {
				return nil, derr
			}
			if len(d.Keys) > 0 {
				return nil, fmt.Errorf("%s: %w", zone, ErrAutoPTRWithDNSSEC)
			}
		}

		obj := map[string]json.RawMessage{}
		if len(r.value) > 0 {
			if err := json.Unmarshal(r.value, &obj); err != nil {
				return nil, fmt.Errorf("decode zone metadata: %w", ErrCorrupt)
			}
		}
		if c.SetConfine {
			switch {
			case c.ConfineToZone == nil:
				delete(obj, "confine_to_zone")
			case *c.ConfineToZone:
				obj["confine_to_zone"] = json.RawMessage("true")
			default:
				obj["confine_to_zone"] = json.RawMessage("false")
			}
		}
		if c.SetReportChannel {
			if normalizedRC == nil {
				delete(obj, "report_channel")
			} else {
				encoded, merr := json.Marshal(*normalizedRC)
				if merr != nil {
					return nil, merr
				}
				obj["report_channel"] = encoded
			}
		}
		if c.SetDisabled {
			if c.Disabled {
				obj["disabled"] = json.RawMessage("true")
			} else {
				delete(obj, "disabled")
			}
		}
		if c.SetAliasOf {
			if normalizedAlias == "" {
				delete(obj, "alias_of")
			} else {
				encoded, merr := json.Marshal(normalizedAlias)
				if merr != nil {
					return nil, merr
				}
				obj["alias_of"] = encoded
			}
		}
		if c.SetTemplate {
			if normalizedTemplate == "" {
				delete(obj, "template")
			} else {
				encoded, merr := json.Marshal(normalizedTemplate)
				if merr != nil {
					return nil, merr
				}
				obj["template"] = encoded
			}
		}
		if c.SetAutoPTR {
			if normalizedAutoPTR == nil {
				delete(obj, "auto_ptr")
			} else {
				encoded, merr := json.Marshal(normalizedAutoPTR)
				if merr != nil {
					return nil, merr
				}
				obj["auto_ptr"] = encoded
			}
		}
		if c.SetRecordGroups {
			if len(normalizedGroups) == 0 {
				delete(obj, "record_groups")
			} else {
				encoded, merr := json.Marshal(normalizedGroups)
				if merr != nil {
					return nil, merr
				}
				obj["record_groups"] = encoded
			}
		}
		if c.SetTenantID {
			if c.TenantID == "" {
				delete(obj, "tenant_id")
			} else {
				encoded, merr := json.Marshal(c.TenantID)
				if merr != nil {
					return nil, merr
				}
				obj["tenant_id"] = encoded
			}
		}
		data, err := json.Marshal(obj)
		if err != nil {
			return nil, err
		}
		return []EditItem{{
			Key:   zone,
			Base:  c.Base,
			Value: Value{Data: json.RawMessage(data)},
		}}, nil
	})
}
