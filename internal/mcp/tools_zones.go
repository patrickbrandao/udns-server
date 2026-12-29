package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	defaultPage    = 100
	maxPage        = 1000
	pageSize       = 1 << 20
	markSize       = 8
	maxNameText    = 1010
	maxNameservers = 20
	newTTL         = 3600
	newSOA         = "0 7200 3600 1209600 300"
	setsOfZone     = 3
	staleAfter     = 24 * time.Hour
	maxStale       = 100
)

type page struct {
	Items      []json.RawMessage `json:"items"`
	NextCursor *string           `json:"next_cursor"`
}

type toggle struct {
	Enabled bool       `json:"enabled"`
	Until   *time.Time `json:"until"`
}

type autoPTRView struct {
	Enabled   bool   `json:"enabled"`
	Prefix    string `json:"prefix,omitempty"`
	Suffix    string `json:"suffix,omitempty"`
	Separator string `json:"separator,omitempty"`
	TTL       uint32 `json:"ttl,omitempty"`
}

type groupProfileView struct {
	Group            string                        `json:"group"`
	Primaries        []store.PrimaryEndpoint       `json:"primaries,omitempty"`
	AllowNotify      []store.NotifyACLRule         `json:"allow_notify,omitempty"`
	AllowTransfer    []store.TransferACLRule       `json:"allow_transfer,omitempty"`
	ZoneMDValidation string                        `json:"zonemd_validation,omitempty"`
	UpdateForwarding *store.UpdateForwardingPolicy `json:"update_forwarding,omitempty"`
	MinimumRefresh   int                           `json:"minimum_refresh,omitempty"`
	MinRefresh       int                           `json:"min_refresh,omitempty"`
	MaxRefresh       int                           `json:"max_refresh,omitempty"`
	MinRetry         int                           `json:"min_retry,omitempty"`
	MaxRetry         int                           `json:"max_retry,omitempty"`
	MinExpire        int                           `json:"min_expire,omitempty"`
	MaxExpire        int                           `json:"max_expire,omitempty"`
}

type transferConfigView struct {
	AllowTransfer    []store.TransferACLRule       `json:"allow_transfer,omitempty"`
	AlsoNotify       []store.NotifyTarget          `json:"also_notify,omitempty"`
	NotifyZoneNS     bool                          `json:"notify_zone_ns,omitempty"`
	Primaries        []store.PrimaryEndpoint       `json:"primaries,omitempty"`
	AllowNotify      []store.NotifyACLRule         `json:"allow_notify,omitempty"`
	ZoneMDValidation string                        `json:"zonemd_validation,omitempty"`
	UpdateForwarding *store.UpdateForwardingPolicy `json:"update_forwarding,omitempty"`
	MinimumRefresh   int                           `json:"minimum_refresh,omitempty"`
	MinRefresh       int                           `json:"min_refresh,omitempty"`
	MaxRefresh       int                           `json:"max_refresh,omitempty"`
	MinRetry         int                           `json:"min_retry,omitempty"`
	MaxRetry         int                           `json:"max_retry,omitempty"`
	MinExpire        int                           `json:"min_expire,omitempty"`
	MaxExpire        int                           `json:"max_expire,omitempty"`
	GroupProfiles    []groupProfileView            `json:"group_profiles,omitempty"`
	OwnerCatalog     string                        `json:"owner_catalog,omitempty"`
	CatalogUID       string                        `json:"catalog_uid,omitempty"`
}

func toTransferConfigView(cfg *store.ZoneTransferConfig) *transferConfigView {
	if cfg == nil {
		return nil
	}
	v := &transferConfigView{
		AllowTransfer:    cfg.AllowTransfer,
		AlsoNotify:       cfg.AlsoNotify,
		NotifyZoneNS:     cfg.NotifyZoneNS,
		Primaries:        cfg.Primaries,
		AllowNotify:      cfg.AllowNotify,
		ZoneMDValidation: cfg.ZoneMDValidation,
		UpdateForwarding: cfg.UpdateForwarding,
		MinimumRefresh:   cfg.MinimumRefresh,
		MinRefresh:       cfg.MinRefresh,
		MaxRefresh:       cfg.MaxRefresh,
		MinRetry:         cfg.MinRetry,
		MaxRetry:         cfg.MaxRetry,
		MinExpire:        cfg.MinExpire,
		MaxExpire:        cfg.MaxExpire,
		OwnerCatalog:     cfg.OwnerCatalog,
		CatalogUID:       cfg.CatalogUID,
	}
	if len(cfg.GroupProfiles) > 0 {
		v.GroupProfiles = make([]groupProfileView, 0, len(cfg.GroupProfiles))
		for g, p := range cfg.GroupProfiles {
			v.GroupProfiles = append(v.GroupProfiles, groupProfileView{
				Group:            g,
				Primaries:        p.Primaries,
				AllowNotify:      p.AllowNotify,
				AllowTransfer:    p.AllowTransfer,
				ZoneMDValidation: p.ZoneMDValidation,
				UpdateForwarding: p.UpdateForwarding,
				MinimumRefresh:   p.MinimumRefresh,
				MinRefresh:       p.MinRefresh,
				MaxRefresh:       p.MaxRefresh,
				MinRetry:         p.MinRetry,
				MaxRetry:         p.MaxRetry,
				MinExpire:        p.MinExpire,
				MaxExpire:        p.MaxExpire,
			})
		}
		slices.SortFunc(v.GroupProfiles, func(a, b groupProfileView) int { return strings.Compare(a.Group, b.Group) })
	}
	return v
}

type zoneView struct {
	Name            string              `json:"name"`
	Kind            string              `json:"kind"`
	Role            string              `json:"role"`
	Sets            int                 `json:"rrset_count"`
	Inactive        int                 `json:"inactive_rrset_count"`
	Serial          uint32              `json:"serial"`
	UpdatedAt       time.Time           `json:"updated_at"`
	DNSSEC          string              `json:"dnssec"`
	QueryLog        toggle              `json:"query_log"`
	ECSEnabled      bool                `json:"ecs_enabled"`
	Disabled        bool                `json:"disabled"`
	AliasOf         *string             `json:"alias_of"`
	Template        *string             `json:"template"`
	AutoPTR         *autoPTRView        `json:"auto_ptr"`
	ConfineToZone   *bool               `json:"confine_to_zone"`
	ReportChannel   *string             `json:"report_channel"`
	RecordGroups    []string            `json:"record_groups,omitempty"`
	GroupWarnings   []groupWarningView  `json:"group_warnings,omitempty"`
	StaleChallenges []string            `json:"stale_challenges"`
	ContentVersion  string              `json:"content_version"`
	Version         string              `json:"version"`
	Transfer        *transferConfigView `json:"transfer,omitempty"`
}

type seenZone struct {
	store.ZoneInfo
	role auth.Role
}

func instantOf(v store.Version) time.Time {
	return time.UnixMilli(int64(v.Time)).UTC() //nolint:gosec // G115: HLC time uses 48 bits
}

func instantOrNull(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	v := t.UTC().Truncate(time.Millisecond)
	return &v
}

func nameText(n dns.Name) string {
	if n.IsRoot() {
		return "."
	}
	return strings.TrimSuffix(n.Lower().String(), ".")
}

func nameKey(n dns.Name) string {
	var labels []string
	for wire := string(n.Lower().AppendWire(nil)); len(wire) > 1; wire = wire[1+int(wire[0]):] {
		labels = append(labels, wire[1:][:wire[0]])
	}
	var key strings.Builder
	for _, label := range slices.Backward(labels) {
		for i := range len(label) {
			if c := label[i]; c <= 1 {
				key.WriteByte(1)
				key.WriteByte(c + 1)
			} else {
				key.WriteByte(c)
			}
		}
		key.WriteByte(0)
	}
	return key.String()
}

func readName(text string) (dns.Name, bool) {
	n, err := dns.ParseName(text)
	return n, err == nil && !n.IsRoot() && len(text) <= maxNameText
}

func listMark(parts ...string) string {
	h := sha256.New()
	for _, text := range parts {
		_, _ = h.Write([]byte(strconv.Itoa(len(text)) + ":" + text))
	}
	return string(h.Sum(nil)[:markSize])
}

func encodeCursor(mark, key string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(mark + key))
}

func decodeCursor(mark, cursor string) (string, error) {
	if cursor == "" {
		return "", nil
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(cursor)
	if err != nil || len(data) <= markSize || string(data[:markSize]) != mark {
		return "", newProblem("invalid_cursor", "The cursor is not of this list. Read it from the start.")
	}
	return string(data[markSize:]), nil
}

func listPage[T any](items []T, limit int, mark, last string, key func(T) string, view func(T) any) (page, error) {
	start, found := slices.BinarySearchFunc(items, last, func(item T, last string) int {
		return strings.Compare(key(item), last)
	})
	if found {
		start++
	}
	out, size := page{Items: []json.RawMessage{}}, 0
	for i, item := range items[start:] {
		if i == limit || size >= pageSize {
			next := encodeCursor(mark, key(items[start+i-1]))
			out.NextCursor = &next
			break
		}
		data, err := json.Marshal(view(item))
		if err != nil {
			return page{}, err
		}
		size += len(data)
		out.Items = append(out.Items, data)
	}
	return out, nil
}

func nonEmptyStrPtr(s string) *string {
	if s == "" {
		return nil
	}
	v := s
	return &v
}

func toAutoPTRView(cfg *store.AutoPTRConfig) *autoPTRView {
	if cfg == nil || !cfg.Enabled {
		return nil
	}
	return &autoPTRView{
		Enabled:   cfg.Enabled,
		Prefix:    cfg.Prefix,
		Suffix:    cfg.Suffix,
		Separator: cfg.Separator,
		TTL:       cfg.TTL,
	}
}

func viewZone(z store.ZoneInfo, role auth.Role, stale []string) zoneView {
	var recordGroups []string
	if len(z.RecordGroups) > 0 {
		recordGroups = slices.Clone(z.RecordGroups)
	}
	return zoneView{
		Name:            nameText(z.Zone),
		Kind:            string(store.NormalizeZoneKind(z.Kind)),
		Role:            string(role),
		Sets:            z.Sets,
		Inactive:        z.Inactive,
		Serial:          z.Serial,
		UpdatedAt:       instantOf(z.Newest),
		DNSSEC:          string(z.DNSSEC),
		QueryLog:        toggle{Enabled: z.QueryLogEnabled, Until: z.QueryLogUntil},
		ECSEnabled:      z.ECSEnabled,
		Disabled:        z.Disabled,
		AliasOf:         nonEmptyStrPtr(z.AliasOf),
		Template:        nonEmptyStrPtr(z.Template),
		AutoPTR:         toAutoPTRView(z.AutoPTR),
		ConfineToZone:   z.ConfineToZone,
		ReportChannel:   z.ReportChannel,
		RecordGroups:    recordGroups,
		StaleChallenges: append([]string{}, stale...),
		ContentVersion:  z.Newest.String(),
		Version:         z.Version.String(),
		Transfer:        toTransferConfigView(z.Transfer),
	}
}

func (s *Server) zoneOf(r *request, z store.ZoneInfo, role auth.Role) (zoneView, error) {
	var stale []string
	for name, version := range z.Challenges() {
		if s.now().Sub(instantOf(version)) <= staleAfter {
			continue
		}
		err := r.caller.Check(r, auth.Request{Action: auth.ReadRecords, Zone: z.Zone, Name: name, Type: dns.TypeTXT})
		if errors.Is(err, auth.ErrForbidden) {
			continue
		} else if err != nil {
			return zoneView{}, err
		}
		if stale = append(stale, relativeText(name, z.Zone)); len(stale) == maxStale {
			break
		}
	}
	v := viewZone(z, role, stale)
	if warns := s.Store.ZoneGroupWarnings(store.ZoneKey(z.Zone)); len(warns) > 0 {
		v.GroupWarnings = toGroupWarnings(z.Zone, warns)
	}
	return v, nil
}

// findZone validates zone access and role. Missing or inaccessible zones always return not_found.
func (s *Server) findZone(r *request, rawZone string, minRole auth.Role) (dns.Name, auth.Role, error) {
	zone, err := dns.ParseName(rawZone)
	if err != nil || zone.IsRoot() {
		return dns.Name{}, "", notFound()
	}
	role, err := r.caller.Role(r, zone)
	if err != nil {
		return dns.Name{}, "", err
	}
	if role == "" {
		return dns.Name{}, "", notFound()
	}
	if _, err := s.Store.Item(r, store.ZoneKey(zone)); err != nil {
		return dns.Name{}, "", err
	}
	if !role.AtLeast(minRole) {
		return dns.Name{}, "", newProblem("forbidden", "Your role in this zone does not allow this.")
	}
	return zone.Lower(), role, nil
}

func (s *Server) zoneConflict(r *request, zone dns.Name, role auth.Role) error {
	z, ok := s.Store.ZoneInfo(store.ZoneKey(zone))
	if !ok {
		return notFound()
	}
	view, err := s.zoneOf(r, z, role)
	if err != nil {
		return err
	}
	return conflict("zone", view)
}

func (s *Server) checkWritesStopped() error {
	if err := s.Store.WritesStopped(); err != nil {
		if errors.Is(err, store.ErrWritesStopped) {
			return err
		}
		return store.ErrWritesStopped
	}
	return nil
}

func (s *Server) toolListZones(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	searchText, hasSearch := f.optionalText("search", 255)
	if hasSearch && searchText == "" {
		f.fail("search", "Must have from 1 to 255 characters.")
	}
	logged := f.optionalBool("query_log")
	cursorStr, _ := f.optionalText("cursor", 1024)
	limit := f.optionalIntRange("limit", 1, maxPage, defaultPage)
	if err := f.done(); err != nil {
		return nil, err
	}

	search := strings.ToLower(searchText)
	loggedMark := ""
	if logged != nil {
		loggedMark = strconv.FormatBool(*logged)
	}
	mark := listMark("list_zones", search, loggedMark)
	last, err := decodeCursor(mark, cursorStr)
	if err != nil {
		return nil, err
	}

	var zones []seenZone
	for _, z := range s.Store.ZoneInfos() {
		role, err := r.caller.Role(r, z.Zone)
		if err != nil {
			return nil, err
		}
		if role != "" && strings.Contains(nameText(z.Zone), search) && (logged == nil || z.QueryLogEnabled == *logged) {
			zones = append(zones, seenZone{z, role})
		}
	}
	slices.SortFunc(zones, func(a, b seenZone) int {
		return strings.Compare(nameKey(a.Zone), nameKey(b.Zone))
	})

	var failed error
	out, err := listPage(zones, limit, mark, last, func(z seenZone) string { return nameKey(z.Zone) }, func(z seenZone) any {
		view, err := s.zoneOf(r, z.ZoneInfo, z.role)
		failed = errors.Join(failed, err)
		return view
	})
	return out, errors.Join(failed, err)
}

func (s *Server) toolGetZone(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone := f.text("zone", maxNameText)
	if err := f.done(); err != nil {
		return nil, err
	}
	zone, role, err := s.findZone(r, rawZone, auth.Viewer)
	if err != nil {
		return nil, err
	}
	z, ok := s.Store.ZoneInfo(store.ZoneKey(zone))
	if !ok {
		return nil, notFound()
	}
	return s.zoneOf(r, z, role)
}

func recordName(text string) (dns.Name, string) {
	n, err := dns.ParseName(text)
	switch {
	case strings.Contains(text, "@") && !strings.Contains(text, `\@`):
		return n, `Must be a name, and not an address: first.last@example.net is first\.last.example.net.`
	case err != nil:
		return n, sentence(err)
	case n.IsRoot() || len(text) > maxNameText:
		return n, "Must be the name of a server or of a mailbox."
	case !isAbsolute(text, n):
		return n, "Must end in a dot: without it, the name would be relative to the zone."
	}
	return n, ""
}

func isAbsolute(text string, n dns.Name) bool {
	elsewhere, err := dns.ParseName("x.")
	if err != nil {
		return false
	}
	relative, err := dns.ParseRelativeName(text, elsewhere)
	return err == nil && relative.Equal(n)
}

func (s *Server) toolCreateZone(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawName := f.text("name", maxNameText)
	zone, ok := readName(rawName)
	if len(f.findings) == 0 && !ok {
		f.fail("name", "Must be the complete name of a zone.")
	}
	var servers []string
	for i, text := range f.texts("nameservers", maxNameservers) {
		n, wrong := recordName(text)
		if text = n.String(); wrong != "" {
			f.item("nameservers", i, wrong)
		} else if slices.ContainsFunc(servers, func(other string) bool { return strings.EqualFold(text, other) }) {
			f.item("nameservers", i, "This name is already in the list.")
		}
		servers = append(servers, text)
	}
	contact, wrong := recordName(f.text("contact", maxNameText))
	if wrong != "" && f.fields["contact"].Kind() == '"' {
		f.fail("contact", "%s", wrong)
	}
	if err := f.done(); err != nil {
		return nil, err
	}

	if err := s.checkWritesStopped(); err != nil {
		return nil, err
	}

	soa, err1 := dns.ParseRRset(zone, dns.TypeSOA, newTTL, []string{servers[0] + " " + contact.String() + " " + newSOA}, zone)
	ns, err2 := dns.ParseRRset(zone, dns.TypeNS, newTTL, servers, zone)
	if err := errors.Join(err1, err2); err != nil {
		return nil, err
	}

	items := []store.EditItem{
		{Key: store.ZoneKey(zone), Value: store.Value{Data: []byte(`{}`)}},
		{Key: store.RRsetKey(zone, zone, dns.TypeSOA), Value: store.Value{RRset: &soa}},
		{Key: store.RRsetKey(zone, zone, dns.TypeNS), Value: store.Value{RRset: &ns}},
	}
	if err := r.caller.Check(r, auth.Request{Action: auth.ManageServer}, auth.Request{Action: auth.CreateZone, Zone: zone}); err != nil {
		return nil, err
	}

	edit := r.caller.Edit(items...)
	baseAllowed := edit.Allowed
	edit.Allowed = func(ctx context.Context) error {
		if err := r.caller.Check(ctx, auth.Request{Action: auth.ManageServer}); err != nil {
			return err
		}
		return baseAllowed(ctx)
	}

	result, err := s.Store.Commit(r, edit)
	if err != nil {
		return nil, creationProblem(err, zone)
	}
	z, ok := s.Store.ZoneInfo(store.ZoneKey(zone))
	if !ok {
		z = store.ZoneInfo{Zone: zone, Version: result.Version, Newest: result.Version, Sets: setsOfZone - 1, DNSSEC: store.DNSSECUnsigned}
	}
	view := viewZone(z, auth.Administrator, nil)
	s.security(r, ulog.LevelInfo, "zone created", ulog.String("zone", view.Name))
	s.audit(r, "zone.create", view.Name, "")
	return view, nil
}

func creationProblem(err error, zone dns.Name) error {
	if _, ok := errors.AsType[*store.ConflictError](err); ok {
		return invalid("zone_exists", fieldFinding("name", "The zone "+nameText(zone)+" already exists."))
	}
	if e, ok := errors.AsType[*store.InvalidError](err); ok {
		findings := make([]finding, 0, len(e.Items))
		for _, item := range e.Items {
			if otherZone(item.Key, zone) {
				findings = append(findings, fieldFinding("name", "The change would affect another zone."))
				continue
			}
			findings = append(findings, fieldFinding("name", detailOf(item)))
		}
		return invalid("invalid_request", findings...)
	}
	return err
}

func (s *Server) toolDeleteZone(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone := f.text("zone", maxNameText)
	confirmZone, hasConfirm := f.optionalText("confirm_zone", maxNameText)
	rawVersion, hasVersion := f.optionalText("version", 64)
	if err := f.done(); err != nil {
		return nil, err
	}

	if !hasVersion || rawVersion == "" {
		return nil, newProblem("version_required", "Send the version that you read from get_zone.")
	}
	if !isVersion(rawVersion) {
		return nil, invalid("invalid_request", fieldFinding("version", "Must be a version, as it was read."))
	}

	zone, err := dns.ParseName(rawZone)
	if err != nil || zone.IsRoot() {
		return nil, notFound()
	}
	confirm, err := dns.ParseName(confirmZone)
	if !hasConfirm || confirmZone == "" || err != nil || confirm.IsRoot() || !confirm.Equal(zone) {
		return nil, invalid("invalid_request", fieldFinding("confirm_zone", "Must match the exact zone name to confirm deletion."))
	}

	if _, err := s.Store.Item(r, store.ZoneKey(zone)); err != nil {
		return nil, err
	}
	if err := s.checkWritesStopped(); err != nil {
		return nil, err
	}

	zone = zone.Lower()
	if err := r.caller.Check(r, auth.Request{Action: auth.ManageServer}, auth.Request{Action: auth.ManageZone, Zone: zone}); err != nil {
		return nil, err
	}

	edit := r.caller.Edit(store.EditItem{Key: store.ZoneKey(zone), Base: versionOf(rawVersion)})
	baseAllowed := edit.Allowed
	edit.Allowed = func(ctx context.Context) error {
		if err := r.caller.Check(ctx, auth.Request{Action: auth.ManageServer}); err != nil {
			return err
		}
		return baseAllowed(ctx)
	}

	_, err = s.Store.Commit(r, edit)
	if _, ok := errors.AsType[*store.ConflictError](err); ok {
		return nil, s.zoneConflict(r, zone, auth.Administrator)
	}
	if err != nil {
		return nil, err
	}
	s.security(r, ulog.LevelInfo, "zone deleted", ulog.String("zone", nameText(zone)))
	s.audit(r, "zone.delete", nameText(zone), "")
	return map[string]any{"deleted": true, "zone": nameText(zone)}, nil
}

type importZoneResult struct {
	Zone     string              `json:"zone"`
	Format   string              `json:"format"`
	Imported int                 `json:"imported"`
	Skipped  int                 `json:"skipped"`
	DryRun   bool                `json:"dry_run"`
	Warnings []dns.ImportWarning `json:"warnings"`
}

func (s *Server) toolImportZone(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone := f.text("zone", maxNameText)
	format := dns.FormatAuto
	if f.has("format") {
		format = dns.ImportFormat(f.word("format", "auto", "bind", "route53", "cloudflare", "gcp", "azure", "technitium"))
	}
	overwritePtr := f.optionalBool("overwrite")
	overwrite := overwritePtr != nil && *overwritePtr
	dryRunPtr := f.optionalBool("dry_run")
	dryRun := dryRunPtr != nil && *dryRunPtr

	// Check zone access, editor role, and hold slot before decoding content.
	if rawZone == "" && len(f.findings) > 0 {
		f.known["content"] = true
		return nil, f.done()
	}
	zone, role, err := s.findZone(r, rawZone, auth.Editor)
	if err != nil {
		return nil, err
	}
	if zi, ok := s.Store.ZoneInfo(store.ZoneKey(zone)); ok && store.NormalizeZoneKind(zi.Kind) != store.ZoneKindPrimary {
		return nil, zoneReadOnlyProblem(zi.Kind)
	}
	req := auth.Request{Action: auth.EditRecords, Zone: zone}
	if err := r.caller.Check(r, req); err != nil {
		return nil, err
	}
	var free func()
	zone, role, free, err = s.hold(r, rawZone, auth.Editor, zone, role)
	if err != nil {
		return nil, err
	}
	defer free()
	req.Zone = zone

	zi, ok := s.Store.ZoneInfo(store.ZoneKey(zone))
	if !ok {
		return nil, notFound()
	}
	if store.NormalizeZoneKind(zi.Kind) != store.ZoneKindPrimary {
		return nil, zoneReadOnlyProblem(zi.Kind)
	}
	content := f.text("content", maxBody)
	if strings.TrimSpace(content) == "" && f.fields["content"].Kind() == '"' {
		f.fail("content", "Must not be empty.")
	}
	if err := f.done(); err != nil {
		return nil, err
	}
	if !dryRun {
		if err := s.checkWritesStopped(); err != nil {
			return nil, err
		}
	}
	res, err := dns.ImportZone(zone, []byte(content), format)
	if err != nil {
		return nil, invalid("invalid_request", fieldFinding("content", cut(err.Error())))
	}
	warnings := res.Warnings
	if warnings == nil {
		warnings = []dns.ImportWarning{}
	}

	existing := map[store.Key]store.Version{}
	items, err := s.Store.Items(r, store.Query{Kind: store.KindRRset, Zone: &zone})
	if err != nil {
		return nil, err
	}
	for _, it := range items {
		if it.Key.Kind == store.KindRRset && it.Key.View == "" {
			existing[it.Key] = it.Version
		}
	}
	importedKeys := make(map[store.Key]bool, len(res.RRsets))
	for _, item := range res.RRsets {
		importedKeys[store.RRsetKey(zone, item.RRset.Name, item.RRset.Type)] = true
	}
	var edits []store.RRsetEdit
	if overwrite {
		for k, ver := range existing {
			if importedKeys[k] {
				continue
			}
			if k.Name.Equal(zone) && (k.Type == dns.TypeSOA || k.Type == dns.TypeNS) {
				continue
			}
			edits = append(edits, store.RRsetEdit{EditItem: store.EditItem{Key: k, Base: ver}})
		}
	}
	for _, item := range res.RRsets {
		if len(item.Comment) > maxCommentLen {
			return nil, invalid("invalid_request", fieldFinding("content",
				fmt.Sprintf("Comment for %s %s exceeds the maximum length of %d bytes.", item.RRset.Name, item.RRset.Type, maxCommentLen)))
		}
		rr := item.RRset
		k := store.RRsetKey(zone, rr.Name, rr.Type)
		disabled := item.Disabled
		if disabled && rr.Name.Equal(zone) && (rr.Type == dns.TypeSOA || rr.Type == dns.TypeNS) {
			disabled = false
			warnings = append(warnings, dns.ImportWarning{
				Name:    rr.Name.String(),
				Type:    rr.Type.String(),
				Message: "apex SOA and NS records cannot be disabled; imported as enabled",
			})
		}
		edits = append(edits, store.RRsetEdit{
			EditItem: store.EditItem{Key: k, Base: existing[k], Value: store.Value{RRset: &rr}},
			Meta: &store.RRsetMetaPatch{
				SetDisabled: true,
				Disabled:    disabled,
				SetComment:  true,
				Comment:     item.Comment,
			},
		})
	}
	if len(edits) > store.MaxBatchItems {
		return nil, invalid("invalid_request", fieldFinding("content",
			fmt.Sprintf("The import produces %d changes, exceeding the atomic limit of %d per operation.", len(edits), store.MaxBatchItems)))
	}
	if len(edits) > 0 {
		by := r.caller.Edit()
		allowed := func(ctx context.Context) error {
			return r.caller.Check(ctx, req)
		}
		if dryRun {
			previewRes, perr := s.Store.CommitRRsets(r, by.Author, by.Source, true, edits, allowed, nil)
			if perr != nil {
				if _, ok := errors.AsType[*store.ConflictError](perr); ok {
					return nil, s.zoneConflict(r, zone, role)
				}
				if e, ok := errors.AsType[*store.InvalidError](perr); ok {
					return nil, r.refusal(zone, e.Items, false, len(edits))
				}
				return nil, perr
			}
			if len(previewRes.Problems) > 0 {
				return nil, r.refusal(zone, previewRes.Problems, false, len(edits))
			}
		} else if _, err := s.Store.CommitRRsets(r, by.Author, by.Source, false, edits, allowed, nil); err != nil {
			if _, ok := errors.AsType[*store.ConflictError](err); ok {
				return nil, s.zoneConflict(r, zone, role)
			}
			if e, ok := errors.AsType[*store.InvalidError](err); ok {
				return nil, r.refusal(zone, e.Items, false, len(edits))
			}
			return nil, err
		}
		if !dryRun {
			s.audit(r, "zone.import", nameText(zone), string(res.Format))
		}
	}
	return importZoneResult{
		Zone:     nameText(zone),
		Format:   string(res.Format),
		Imported: len(res.RRsets),
		Skipped:  res.Skipped,
		DryRun:   dryRun,
		Warnings: warnings,
	}, nil
}

func (s *Server) toolExportZone(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone := f.text("zone", maxNameText)
	if err := f.done(); err != nil {
		return nil, err
	}
	zone, role, err := s.findZone(r, rawZone, auth.Viewer)
	if err != nil {
		return nil, err
	}
	if err := r.caller.Check(r, auth.Request{Action: auth.ReadRecords, Zone: zone}); err != nil {
		return nil, err
	}
	var free func()
	zone, _, free, err = s.hold(r, rawZone, auth.Viewer, zone, role)
	if err != nil {
		return nil, err
	}
	defer free()

	zi, ok := s.Store.ZoneInfo(store.ZoneKey(zone))
	if !ok {
		return nil, notFound()
	}
	var data []byte
	if zi.Kind.IsSecondary() {
		sets, err := s.Store.SecondaryRRsets(r, zone)
		if err != nil {
			return nil, err
		}
		exported := make([]dns.ImportedRRset, 0, len(sets))
		for _, rr := range sets {
			exported = append(exported, dns.ImportedRRset{RRset: rr})
		}
		data = dns.ExportBINDWithMeta(zone, exported)
	} else {
		items, err := s.Store.Items(r, store.Query{Kind: store.KindRRset, Zone: &zone})
		if err != nil {
			return nil, err
		}
		exported := make([]dns.ImportedRRset, 0, len(items))
		for _, it := range items {
			if it.Key.Kind == store.KindRRset && it.Key.View == "" && it.Active && it.Value.RRset != nil {
				var m store.RRsetMeta
				if it.Value.Meta != nil {
					m = *it.Value.Meta
				}
				exported = append(exported, dns.ImportedRRset{
					RRset:    *it.Value.RRset,
					Disabled: m.Disabled,
					Comment:  m.Comment,
				})
			}
		}
		data = dns.ExportBINDWithMeta(zone, exported)
	}
	return map[string]any{
		"zone":    nameText(zone),
		"format":  "bind",
		"content": string(data),
	}, nil
}
