package api

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// valueView is the schema RRsetValue of the contract.
type valueView struct {
	TTL     uint32   `json:"ttl"`
	Records []string `json:"records"`
}

// rrsetView is the schema RRset of the contract.
type rrsetView struct {
	Name string `json:"name"`
	Type string `json:"type"`
	valueView
	Active               bool       `json:"active"`
	Editable             bool       `json:"editable"`
	Disabled             bool       `json:"disabled,omitempty"`
	Comment              *string    `json:"comment,omitempty"`
	ExpiresAt            *time.Time `json:"expires_at,omitempty"`
	AutoHints            bool       `json:"auto_hints,omitempty"`
	Weights              []uint32   `json:"weights,omitempty"`
	Origin               string     `json:"origin,omitempty"`
	SourceGroup          string     `json:"source_group,omitempty"`
	MergedFrom           []string   `json:"merged_from,omitempty"`
	Overridden           bool       `json:"overridden,omitempty"`
	Merge                bool       `json:"merge,omitempty"`
	OverrideGroups       bool       `json:"override_groups,omitempty"`
	AutoCertificate      bool       `json:"auto_certificate,omitempty"`
	CertificateKeyID     string     `json:"certificate_key_id,omitempty"`
	CertificateProfile   string     `json:"certificate_profile,omitempty"`
	CertificateExtraSANs []string   `json:"certificate_extra_sans,omitempty"`
	InactiveReason       *string    `json:"inactive_reason"`
	SupersededBy         []string   `json:"superseded_by"`
	Supersedes           []string   `json:"supersedes"`
	UpdatedAt            time.Time  `json:"updated_at"`
	UpdatedBy            *string    `json:"updated_by"`
	Version              string     `json:"version"`
}

const (
	// maxRecords and maxRecordText are the limits of the contract for the records of a set.
	maxRecords    = 2500
	maxRecordText = 140000
	// detailsChunk is how many bytes of records are read at once: the texts and the JSON of them take some times
	// more.
	detailsChunk = 256 << 10
)

// relativeText writes a name of a zone as the contract says.
func relativeText(n, zone dns.Name) string {
	if n.Equal(zone) {
		return "@"
	}
	return strings.TrimSuffix(nameText(n), "."+nameText(zone))
}

// appendRelative does the same as relativeText, with nearly no work for the names that have no character to escape: a
// search looks at all the names of the zone.
func appendRelative(dst []byte, n, zone dns.Name) []byte {
	start := len(dst)
	wire := n.Lower().AppendWire(dst)
	end := len(wire) - zone.Len()
	if end <= start {
		return append(dst, '@')
	}
	for i := start; i < end; {
		next := i + 1 + int(wire[i])
		for _, c := range wire[i+1 : next] {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' && c != '*' {
				return append(wire[:start], relativeText(n, zone)...)
			}
		}
		wire[i] = '.'
		i = next
	}
	return append(wire[:start], wire[start+1:end]...)
}

// viewValue writes the records of a set, also of one that this version does not accept, or returns nil for none.
func viewValue(t dns.Type, v store.Value) *valueView {
	if v.IsZero() {
		return nil
	}
	if v.RRset != nil {
		out := &valueView{TTL: v.RRset.TTL}
		for record := range v.RRset.Records() {
			out.Records = append(out.Records, recordText(t, record.Data))
		}
		return out
	}
	// It may have anything: the answer follows the contract all the same.
	out := &valueView{TTL: min(v.Raw.TTL, dns.MaxTTL)}
	for _, data := range v.Raw.Data[:min(len(v.Raw.Data), maxRecords)] {
		out.Records = append(out.Records, recordText(t, data))
	}
	if len(out.Records) == 0 {
		out.Records = []string{string(dns.AppendUnknownData(nil, nil))}
	}
	return out
}

func recordText(t dns.Type, data []byte) string {
	text := dns.AppendData(nil, t, data)
	if len(text) > maxRecordText {
		text = dns.AppendUnknownData(nil, data)
	}
	return string(text)
}

func typeTexts(types []dns.Type) []string {
	out := make([]string, len(types))
	for i, t := range types {
		out[i] = t.String()
	}
	return out
}

func viewRRset(d store.SetDetails) rrsetView {
	v := rrsetView{
		Name: relativeText(d.Key.Name, d.Key.Zone), Type: d.Key.Type.String(), valueView: *viewValue(d.Key.Type, d.Value),
		Active: d.Active, Editable: d.Key.Type.Editable(),
		Disabled: d.Meta.Disabled, AutoHints: d.Meta.AutoHints,
		OverrideGroups:       d.Meta.OverrideGroups,
		AutoCertificate:      d.Meta.AutoCertificate,
		CertificateKeyID:     d.Meta.CertificateKeyID,
		CertificateProfile:   d.Meta.CertificateProfile,
		CertificateExtraSANs: slices.Clone(d.Meta.CertificateExtraSANs),
		SupersededBy:         typeTexts(d.SupersededBy), Supersedes: typeTexts(d.Supersedes),
		UpdatedAt: instantOf(d.Version), Version: d.Version.String(),
	}
	if d.Meta.Comment != "" {
		c := d.Meta.Comment
		v.Comment = &c
	}
	if d.Meta.ExpiresAt != nil {
		t := d.Meta.ExpiresAt.UTC()
		v.ExpiresAt = &t
	}
	if len(d.Meta.Weights) > 0 {
		v.Weights = slices.Clone(d.Meta.Weights)
	}
	if !d.Active {
		reason := "not_accepted"
		if d.Superseded {
			reason = "superseded"
		}
		v.InactiveReason = &reason
	}
	if d.Author != "" {
		v.UpdatedBy = &d.Author
	}
	return v
}

// relativeName reads the name of a set, relative to its zone, and says what is wrong with it.
func relativeName(text string, zone dns.Name) (dns.Name, string) {
	n, err := dns.ParseRelativeName(text, zone)
	switch {
	case len(text) > maxNameText:
		return n, "Is too long."
	case err != nil:
		return n, sentence(err)
	case text != "@" && !zone.IsRoot():
		if whole, err := dns.ParseName(text); err == nil && whole.Equal(n) {
			return n, "Must be relative to the zone, without the final dot. @ is the zone itself."
		}
	}
	return n.Lower(), ""
}

// readType reads the type of a set, and says what is wrong with it. The contract has them in capital letters.
func readType(text string) (dns.Type, string) {
	t, err := dns.ParseType(text)
	switch {
	case err != nil:
		return 0, sentence(err)
	case text != strings.ToUpper(text):
		return 0, "Must be in capital letters, such as AAAA."
	}
	return t, ""
}

// setOfPath returns the set that the path says. What could not be one does not exist.
func (r *request) setOfPath() (id store.SetID, badName, badType string) {
	id.Name, badName = relativeName(r.params[1], r.zone)
	id.Type, badType = readType(r.params[2])
	return id, badName, badType
}

// allow checks whether the caller may read or change a set in view. It has to be called right before that.
func (r *request) allow(action auth.Action, view string, id store.SetID) error {
	err := r.caller.Check(r, auth.Request{Action: action, Zone: r.zone, View: view, Name: id.Name, Type: id.Type})
	if errors.Is(err, auth.ErrForbidden) && r.identity.ACMEOnly {
		return newProblem("credential_not_accepted", "This token is only for the TXT records of ACME challenges, below the name that it has.")
	}
	return err
}

// sees reports whether the caller may read a set in view, for what is left out when it may not.
func (r *request) sees(view string, id store.SetID) (bool, error) {
	if r.caller == nil {
		return true, nil
	}
	hasRules, err := r.caller.HasRecordRules(r, r.zone)
	if err != nil {
		return false, err
	}
	if !hasRules {
		vr, err := r.caller.ViewRole(r, r.zone, view)
		if err != nil {
			return false, err
		}
		return vr.AtLeast(auth.Viewer), nil
	}
	if r.identity.ACMEOnly && !id.IsChallenge() {
		return false, nil
	}
	err = r.caller.Check(r, auth.Request{Action: auth.ReadRecords, Zone: r.zone, View: view, Name: id.Name, Type: id.Type})
	if errors.Is(err, auth.ErrForbidden) || errors.Is(err, auth.ErrViewAccessDenied) || errors.Is(err, auth.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// setFilter are the parameters of the list of sets.
type setFilter struct {
	name   *dns.Name
	typ    dns.Type
	search string
	active *bool
}

func (r *request) setFilter() (f setFilter, err error) {
	if r.query.Has("name") {
		n, wrong := relativeName(r.query.Get("name"), r.zone)
		if wrong != "" {
			return f, malformed("The parameter name is not a name relative to the zone.")
		}
		f.name = &n
	}
	if r.query.Has("type") {
		var wrong string
		if f.typ, wrong = readType(r.query.Get("type")); wrong != "" {
			return f, malformed("The parameter type is not a type of record, in capital letters.")
		}
	}
	if f.active, err = r.flag("active"); err != nil {
		return f, err
	}
	f.search, err = r.search()
	return f, err
}

// setKey and setOfKey are of the cursors of the list of sets.
func setKey(id store.SetID) string {
	return string(binary.BigEndian.AppendUint16(nil, uint16(id.Type))) + nameText(id.Name)
}

func setOfKey(key string) (id store.SetID, ok bool) {
	if len(key) <= 2 {
		return id, false
	}
	var err error
	id.Type = dns.Type(binary.BigEndian.Uint16([]byte(key)))
	id.Name, err = dns.ParseName(key[2:])
	return id, err == nil
}

func compareSetID(a, b store.SetID) int {
	return cmp.Or(a.Name.Compare(b.Name), cmp.Compare(a.Type, b.Type))
}

// pick returns up to limit matching sets in z strictly after after.
func (r *request) pick(z store.ZoneInfo, view string, after store.SetID, f setFilter, limit int) ([]store.SetID, error) {
	spec := pageSpec{
		limit:     limit,
		hasCursor: !after.Name.IsRoot() || after.Type != 0,
		page:      1,
	}
	ids, _, err := r.pickPaginated(z, view, after, spec, limit, f)
	if len(ids) > limit {
		ids = ids[:limit]
	}
	return ids, err
}

// pickPaginated counts ALL matching visible sets in z (exact total_count) and collects the
// requested page slice in a single in-memory pass over z.SetsAfter.
func (r *request) pickPaginated(
	z store.ZoneInfo,
	view string,
	after store.SetID,
	spec pageSpec,
	maxAll int,
	f setFilter,
) (out []store.SetID, totalCount int, err error) {
	hasRules := false
	if r.caller != nil {
		hasRules, err = r.caller.HasRecordRules(r, r.zone)
		if err != nil {
			return nil, 0, err
		}
		if !hasRules {
			vr, err := r.caller.ViewRole(r, r.zone, view)
			if err != nil {
				return nil, 0, err
			}
			if !vr.AtLeast(auth.Viewer) {
				return nil, 0, nil
			}
		}
	}

	var want int
	var offset int
	var skipOffset bool
	switch {
	case spec.all:
		want = maxAll
	case spec.hasCursor:
		want = spec.limit + 1
	case spec.numbered:
		want = spec.limit
		if spec.page-1 > math.MaxInt/spec.limit {
			skipOffset = true
		} else {
			offset = (spec.page - 1) * spec.limit
		}
	default:
		want = spec.limit + 1
	}

	var start store.SetID
	if f.name != nil {
		start = store.SetID{Name: *f.name}
	}

	var text []byte // of a name: the same memory for all of them
	for id, active := range z.SetsAfter(start) {
		if text = text[:0]; f.search != "" {
			text = appendRelative(text, id.Name, r.zone)
		}
		switch {
		case f.name != nil && !id.Name.Equal(*f.name): // they are in order
			return out, totalCount, nil
		case f.typ != 0 && id.Type != f.typ, f.active != nil && active != *f.active,
			f.search != "" && !bytes.Contains(text, []byte(f.search)):
			continue
		}
		if hasRules {
			if ok, err := r.sees(view, id); err != nil {
				return nil, 0, err
			} else if !ok {
				continue
			}
		}
		idx := totalCount
		totalCount++
		if skipOffset || len(out) >= want {
			continue
		}
		if spec.hasCursor {
			if compareSetID(id, after) <= 0 {
				continue
			}
		} else if idx < offset {
			continue
		}
		out = append(out, id)
	}
	return out, totalCount, nil
}

// viewEffectiveRRset renders one EffectiveRRset for GET /zones/{zone}/rrsets?include_inherited=true.
func viewEffectiveRRset(zone dns.Name, e store.EffectiveRRset, fallbackVer store.Version) rrsetView {
	ver := e.Version
	if ver.IsZero() {
		ver = fallbackVer
	}
	rrCopy := e.RRset
	v := rrsetView{
		Name:                 relativeText(e.Owner, zone),
		Type:                 e.Type.String(),
		valueView:            *viewValue(e.Type, store.Value{RRset: &rrCopy}),
		Active:               e.Active,
		Editable:             e.Origin == dns.OriginDirect && e.Type.Editable(),
		Disabled:             e.Disabled,
		AutoHints:            e.Meta.AutoHints,
		Origin:               string(e.Origin),
		SourceGroup:          e.SourceGroup,
		MergedFrom:           slices.Clone(e.MergedFrom),
		Overridden:           e.Overridden,
		Merge:                e.Merge,
		OverrideGroups:       e.OverrideGroups,
		AutoCertificate:      e.Meta.AutoCertificate,
		CertificateKeyID:     e.Meta.CertificateKeyID,
		CertificateProfile:   e.Meta.CertificateProfile,
		CertificateExtraSANs: slices.Clone(e.Meta.CertificateExtraSANs),
		SupersededBy:         typeTexts(e.SupersededBy),
		Supersedes:           typeTexts(e.Supersedes),
		UpdatedAt:            instantOf(ver),
		Version:              ver.String(),
	}
	if e.Meta.Comment != "" {
		c := e.Meta.Comment
		v.Comment = &c
	}
	if e.Meta.ExpiresAt != nil {
		t := e.Meta.ExpiresAt.UTC()
		v.ExpiresAt = &t
	}
	if len(e.Meta.Weights) > 0 {
		v.Weights = slices.Clone(e.Meta.Weights)
	}
	if !e.Active {
		reason := "not_accepted"
		if e.Superseded {
			reason = "superseded"
		}
		v.InactiveReason = &reason
	}
	if e.Author != "" {
		a := e.Author
		v.UpdatedBy = &a
	}
	return v
}

func effectiveSetKey(e store.EffectiveRRset) string {
	ov := byte('0')
	if e.Overridden {
		ov = '1'
	}
	act := byte('0')
	if !e.Active {
		act = '1'
	}
	var b strings.Builder
	b.WriteString(nameKey(e.Owner))
	b.WriteByte(0)
	b.Write(binary.BigEndian.AppendUint16(nil, uint16(e.Type)))
	b.WriteByte(ov)
	b.WriteByte(act)
	b.WriteString(string(e.Origin))
	b.WriteByte(0)
	b.WriteString(e.SourceGroup)
	return b.String()
}

// listRRsets finds the sets of the page in the zone in memory, and reads only these from the database.
func (a *API) listRRsets(r *request) (reply, error) {
	view, err := r.viewParam()
	if err != nil {
		return reply{}, err
	}
	if err := r.caller.CheckView(r, r.zone, view, auth.Viewer); err != nil {
		return reply{}, err
	}
	includeInherited, err := r.flag("include_inherited")
	if err != nil {
		return reply{}, err
	}
	if includeInherited != nil && *includeInherited {
		if r.identity.ACMEOnly {
			return reply{}, newProblem("credential_not_accepted", "A token restricted to ACME challenges cannot read inherited record group entries.")
		}
		if r.identity.HasRules {
			return reply{}, newProblem("forbidden", "A token restricted by granular rules cannot read inherited record group entries.")
		}
		filter, err := r.setFilter()
		if err != nil {
			return reply{}, err
		}
		free, err := a.hold(r)
		if err != nil {
			return reply{}, err
		}
		defer free()
		zoneKey := store.ZoneViewKey(r.zone, view)
		z, ok := a.Store.ZoneInfo(zoneKey)
		if !ok {
			return reply{}, notFound()
		}
		defRole, err := r.caller.ViewRole(r, r.zone, "")
		if err != nil {
			return reply{}, err
		}
		effective, err := a.Store.ZoneEffectiveRRsetsWithOptions(r, zoneKey, store.EffectiveRRsetOptions{
			IncludeInherited:   true,
			IncludeDefaultView: defRole != "",
			CanSeeGroup:        func(g string) bool { return r.caller.CanSeeGroup(r, g) },
		})
		if err != nil {
			return reply{}, err
		}
		hasRules, err := r.caller.HasRecordRules(r, r.zone)
		if err != nil {
			return reply{}, err
		}
		if !hasRules {
			vr, err := r.caller.ViewRole(r, r.zone, view)
			if err != nil {
				return reply{}, err
			}
			if !vr.AtLeast(auth.Viewer) {
				effective = nil
			}
		}
		var text []byte
		filtered := make([]store.EffectiveRRset, 0, len(effective))
		for _, e := range effective {
			if filter.name != nil && !e.Owner.Equal(*filter.name) {
				continue
			}
			if filter.typ != 0 && e.Type != filter.typ {
				continue
			}
			if filter.active != nil && e.Active != *filter.active {
				continue
			}
			if filter.search != "" {
				text = appendRelative(text[:0], e.Owner, r.zone)
				if !bytes.Contains(text, []byte(filter.search)) {
					continue
				}
			}
			if hasRules {
				if ok, err := r.sees(view, store.SetID{Name: e.Owner, Type: e.Type}); err != nil {
					return reply{}, err
				} else if !ok {
					continue
				}
			}
			filtered = append(filtered, e)
		}
		slices.SortFunc(filtered, func(a, b store.EffectiveRRset) int {
			return strings.Compare(effectiveSetKey(a), effectiveSetKey(b))
		})
		return listPaginated(a, r, filtered, effectiveSetKey, func(e store.EffectiveRRset) any {
			return viewEffectiveRRset(r.zone, e, z.Newest)
		})
	}
	spec, err := r.paginatedPageOf(defaultPage, maxPage, true)
	if err != nil {
		return reply{}, err
	}
	var after store.SetID
	if spec.hasCursor {
		var ok bool
		if after, ok = setOfKey(spec.last); !ok {
			return reply{}, newProblem("invalid_cursor", "The cursor is not of this list. Read it from the start.")
		}
	}
	filter, err := r.setFilter()
	if err != nil {
		return reply{}, err
	}
	free, err := a.hold(r)
	if err != nil {
		return reply{}, err
	}
	defer free()
	zoneKey := store.ZoneViewKey(r.zone, view)
	z, ok := a.Store.ZoneInfo(zoneKey)
	if !ok {
		return reply{}, notFound()
	}
	maxAll := a.maxAllItems()
	ids, totalCount, err := r.pickPaginated(z, view, after, spec, maxAll, filter)
	if err != nil {
		return reply{}, err
	}

	out := paginatedPage{Items: []json.RawMessage{}, TotalCount: totalCount}
	switch {
	case spec.all:
		out.Truncated = totalCount > maxAll
		for len(ids) > 0 {
			details, read, err := a.Store.SetDetails(r, zoneKey, ids, detailsChunk)
			if err != nil {
				return reply{}, err
			}
			if read <= 0 {
				break
			}
			for _, d := range details {
				if filter.active != nil && d.Active != *filter.active {
					continue
				}
				data, err := json.Marshal(viewRRset(d))
				if err != nil {
					return reply{}, err
				}
				out.Items = append(out.Items, data)
			}
			ids = ids[read:]
		}
		p1 := 1
		pp := len(out.Items)
		tp := 0
		if totalCount > 0 {
			tp = 1
		}
		out.Page, out.PerPage, out.TotalPages = &p1, &pp, &tp
		return reply{body: out}, nil

	case spec.numbered:
		p := spec.page
		pp := spec.limit
		tp := calcTotalPages(totalCount, pp)
		out.Page, out.PerPage, out.TotalPages = &p, &pp, &tp
		collected := len(ids)
		var lastID store.SetID
		for len(ids) > 0 {
			details, read, err := a.Store.SetDetails(r, zoneKey, ids, detailsChunk)
			if err != nil {
				return reply{}, err
			}
			if read <= 0 {
				break
			}
			for _, d := range details {
				if filter.active != nil && d.Active != *filter.active {
					continue
				}
				data, err := json.Marshal(viewRRset(d))
				if err != nil {
					return reply{}, err
				}
				out.Items = append(out.Items, data)
			}
			lastID, ids = ids[read-1], ids[read:]
		}
		if collected > 0 && spec.page-1 <= totalCount/spec.limit {
			offset := (spec.page - 1) * spec.limit
			if offset+collected < totalCount && len(out.Items) > 0 {
				next := r.cursor(setKey(lastID))
				out.NextCursor = &next
			}
		}
		return reply{body: out}, nil

	default:
		more := len(ids) > spec.limit
		ids = ids[:min(len(ids), spec.limit)]
		size := 0
		for len(ids) > 0 && size < pageSize {
			details, read, err := a.Store.SetDetails(r, zoneKey, ids, min(detailsChunk, pageSize-size))
			if err != nil {
				return reply{}, err
			}
			if read <= 0 {
				break
			}
			for _, d := range details {
				if filter.active != nil && d.Active != *filter.active {
					continue // it changed meanwhile
				}
				data, err := json.Marshal(viewRRset(d))
				if err != nil {
					return reply{}, err
				}
				size += len(data)
				out.Items = append(out.Items, data)
			}
			after, ids = ids[read-1], ids[read:]
		}
		cutBySize := len(ids) > 0
		if more || cutBySize {
			next := r.cursor(setKey(after))
			out.NextCursor = &next
		}
		if !spec.hasCursor && !cutBySize {
			p1 := 1
			pp := spec.limit
			tp := calcTotalPages(totalCount, pp)
			out.Page, out.PerPage, out.TotalPages = &p1, &pp, &tp
		}
		return reply{body: out}, nil
	}
}

// currentSet returns a set as it is now, or nil when it does not exist.
func (a *API) currentSet(r *request, view string, id store.SetID) (*store.SetDetails, error) {
	details, _, err := a.Store.SetDetails(r, store.ZoneViewKey(r.zone, view), []store.SetID{id}, 1)
	if err != nil || len(details) == 0 {
		return nil, err
	}
	return &details[0], nil
}

func (a *API) getRRset(r *request) (reply, error) {
	view, err := r.viewParam()
	if err != nil {
		return reply{}, err
	}
	if err := r.caller.CheckView(r, r.zone, view, auth.Viewer); err != nil {
		return reply{}, err
	}
	if view != "" {
		if _, ok := a.Store.ViewInfo(r.zone, view); !ok {
			return reply{}, notFound()
		}
	}
	id, badName, badType := r.setOfPath()
	if badName != "" || badType != "" {
		return reply{}, notFound()
	}
	if err := r.allow(auth.ReadRecords, view, id); err != nil {
		return reply{}, err
	}
	d, err := a.currentSet(r, view, id)
	if err != nil {
		return reply{}, err
	}
	if d == nil {
		return reply{}, notFound()
	}
	return reply{body: viewRRset(*d), version: d.Version}, nil
}

const maxCommentLen = 500

// readSetWithClient reads TTL, records (with DDNS "request-ip" substitution for A/AAAA, F11),
// and optional F10/F11 RRset metadata (disabled, comment, expires_at, auto_hints, sync_ptr, weights).
func readSetWithClient(f *form, id store.SetID, view string, zone dns.Name, clientAddr netip.Addr) (store.Value, *store.RRsetMetaPatch, []string) {
	ttl := f.integer("ttl", dns.MaxTTL, newTTL)
	texts := f.texts("records", maxRecords)
	meta := readSetMeta(f, id, view, zone, texts, false)
	switch {
	case len(f.findings) > 0 || id.Type == 0:
		return store.Value{}, nil, nil
	case !id.Type.Editable():
		f.fail("type", "%s", sentence(store.ErrNotEditable))
		return store.Value{}, nil, nil
	}
	if id.Type == dns.TypeA || id.Type == dns.TypeAAAA {
		for i, text := range texts {
			if strings.EqualFold(strings.TrimSpace(text), "request-ip") {
				ip := clientAddr.Unmap()
				if !ip.IsValid() || (id.Type == dns.TypeA && !ip.Is4()) || (id.Type == dns.TypeAAAA && !ip.Is6()) {
					f.item("records", i, "request-ip requires a matching client IP address family.")
					return store.Value{}, nil, nil
				}
				texts[i] = ip.String()
			}
		}
	}
	set, err := dns.ParseRRset(id.Name, id.Type, ttl, texts, zone)
	if err != nil {
		f.fail("records", "%s", cut(sentence(err)))
		return store.Value{}, nil, nil
	}
	if meta != nil && meta.SetWeights && len(meta.Weights) > 0 {
		aligned, werr := dns.AlignWeights(id.Type, texts, zone, meta.Weights)
		if werr != nil {
			f.fail("weights", "%s", cut(sentence(werr)))
			return store.Value{}, nil, nil
		}
		meta.Weights = aligned
	}
	var warnings []string
	if slices.ContainsFunc(texts, func(text string) bool { return becameStrings(id.Type, text, zone) }) {
		warnings = append(warnings, "Without quotes, the value became several strings, which are read together without spaces.")
	}
	return store.Value{RRset: &set}, meta, warnings
}

func readSetMeta(f *form, id store.SetID, view string, zone dns.Name, texts []string, deleteOnly bool) *store.RRsetMetaPatch {
	if deleteOnly {
		if _, present := f.fields["auto_certificate"]; present {
			f.known["auto_certificate"] = true
			_ = f.boolean("auto_certificate")
			f.fail("auto_certificate", "Is not supported on delete operations.")
		}
		if !f.has("sync_ptr") {
			return nil
		}
		syncPTR := f.boolean("sync_ptr")
		if syncPTR {
			if view != "" {
				f.fail("sync_ptr", "Is not supported in named views.")
				return nil
			}
			if id.Type != 0 && id.Type != dns.TypeA && id.Type != dns.TypeAAAA {
				f.fail("sync_ptr", "Only applies to A and AAAA records.")
				return nil
			}
			return &store.RRsetMetaPatch{SyncPTR: true}
		}
		return nil
	}

	var patch store.RRsetMetaPatch
	hasAny := false
	if f.has("disabled") {
		hasAny = true
		patch.SetDisabled = true
		patch.Disabled = f.boolean("disabled")
		if view != "" {
			f.fail("disabled", "Is not supported in named views.")
		} else if patch.Disabled && id.Name.Equal(zone) && (id.Type == dns.TypeSOA || id.Type == dns.TypeNS) {
			f.fail("disabled", "%s", sentence(store.ErrDisableApex))
		}
	}
	if f.has("comment") {
		hasAny = true
		patch.SetComment = true
		if f.fields["comment"].Kind() == 'n' {
			patch.Comment = ""
		} else {
			patch.Comment = f.text("comment", maxCommentLen)
		}
		if view != "" {
			f.fail("comment", "Is not supported in named views.")
		}
	}
	if f.has("expires_at") {
		hasAny = true
		patch.SetExpiresAt = true
		if f.fields["expires_at"].Kind() == 'n' {
			patch.ExpiresAt = nil
		} else {
			before := len(f.findings)
			t := f.instant("expires_at")
			if len(f.findings) == before && t.IsZero() {
				f.fail("expires_at", "Must be an instant in UTC, such as 2026-01-31T12:00:00Z, or null.")
			} else if !t.IsZero() {
				u := t.UTC()
				patch.ExpiresAt = &u
			}
		}
		if view != "" {
			f.fail("expires_at", "Is not supported in named views.")
		}
	}
	if f.has("auto_hints") {
		hasAny = true
		patch.SetAutoHints = true
		patch.AutoHints = f.boolean("auto_hints")
		if view != "" {
			f.fail("auto_hints", "Is not supported in named views.")
		} else if patch.AutoHints && id.Type != 0 && id.Type != dns.TypeSVCB && id.Type != dns.TypeHTTPS {
			f.fail("auto_hints", "Only applies to SVCB and HTTPS records.")
		}
	}
	if f.has("sync_ptr") {
		hasAny = true
		patch.SyncPTR = f.boolean("sync_ptr")
		if patch.SyncPTR {
			if view != "" {
				f.fail("sync_ptr", "Is not supported in named views.")
			} else if id.Type != 0 && id.Type != dns.TypeA && id.Type != dns.TypeAAAA {
				f.fail("sync_ptr", "Only applies to A and AAAA records.")
			}
		}
	}
	if f.has("weights") {
		hasAny = true
		patch.SetWeights = true
		v := f.fields["weights"]
		switch v.Kind() {
		case 'n':
			patch.Weights = nil
		case '[':
			weights, bad, ok := readPositiveUint32s(v, maxRecords)
			if !ok {
				f.fail("weights", "Must be a list of positive whole numbers.")
			} else if len(weights) > 0 {
				switch {
				case view != "":
					f.fail("weights", "Is not supported in named views.")
				case id.Type != 0 && id.Type != dns.TypeA && id.Type != dns.TypeAAAA:
					f.fail("weights", "%s", sentence(dns.ErrWeightedType))
				default:
					for _, i := range bad {
						f.item("weights", i, "Must be a whole number of at least 1.")
					}
					if len(bad) == 0 {
						if len(texts) > 0 && len(weights) != len(texts) {
							f.fail("weights", "Must have one weight for each record in records.")
						} else {
							patch.Weights = weights
						}
					}
				}
			}
		default:
			f.fail("weights", "Must be a list of positive whole numbers or null.")
		}
	}
	if f.has("override_groups") {
		hasAny = true
		patch.SetOverrideGroups = true
		patch.OverrideGroups = f.boolean("override_groups")
	}
	if f.has("auto_certificate") {
		hasAny = true
		patch.SetAutoCertificate = true
		patch.AutoCertificate = f.boolean("auto_certificate")
		if view != "" {
			f.fail("auto_certificate", "Is only supported in the default view.")
		} else if patch.AutoCertificate && id.Type != 0 {
			switch id.Type {
			case dns.TypeA, dns.TypeAAAA, dns.TypeCNAME, dns.TypeSVCB, dns.TypeHTTPS:
			default:
				f.fail("auto_certificate", "Only applies to A, AAAA, CNAME, SVCB, and HTTPS records.")
			}
		}
	}
	if f.has("certificate_key_id") {
		hasAny = true
		patch.SetCertificateKeyID = true
		if f.fields["certificate_key_id"].Kind() == 'n' {
			patch.CertificateKeyID = ""
		} else {
			before := len(f.findings)
			kid := strings.TrimSpace(f.text("certificate_key_id", 63))
			if len(f.findings) == before && kid != "" && !store.ValidManagedKeyID(kid) {
				f.fail("certificate_key_id", "Must be a valid managed key identifier.")
			}
			patch.CertificateKeyID = kid
		}
		if view != "" {
			f.fail("certificate_key_id", "Is only supported in the default view.")
		}
	}
	if f.has("certificate_profile") {
		hasAny = true
		patch.SetCertificateProfile = true
		if f.fields["certificate_profile"].Kind() == 'n' {
			patch.CertificateProfile = ""
		} else {
			before := len(f.findings)
			prof := strings.TrimSpace(f.text("certificate_profile", 63))
			if len(f.findings) == before && prof != "" && !store.ValidZoneCertProfileName(prof) {
				f.fail("certificate_profile", "Must be a valid ACME profile name.")
			}
			patch.CertificateProfile = prof
		}
		if view != "" {
			f.fail("certificate_profile", "Is only supported in the default view.")
		}
	}
	if f.has("certificate_extra_sans") {
		hasAny = true
		patch.SetCertificateExtraSANs = true
		if f.fields["certificate_extra_sans"].Kind() == 'n' {
			patch.CertificateExtraSANs = nil
		} else {
			patch.CertificateExtraSANs = readOptionalStringList(f, "certificate_extra_sans", 100, 255)
		}
		if view != "" {
			f.fail("certificate_extra_sans", "Is only supported in the default view.")
		}
	}
	if !hasAny {
		return nil
	}
	return &patch
}

// becameStrings reports whether the text of a record, written without quotes, has several strings: who wrote it
// hardly wanted to lose the spaces.
func becameStrings(t dns.Type, text string, zone dns.Name) bool {
	if t != dns.TypeTXT || strings.ContainsAny(text, `"`) || strings.HasPrefix(text, `\#`) {
		return false
	}
	data, err := dns.ParseData(t, text, zone)
	return err == nil && len(data) > 0 && len(data) > 1+int(data[0])
}

// about adds the set to a finding.
func (f finding) about(id store.SetID, zone dns.Name) finding {
	name, typ := relativeText(id.Name, zone), id.Type.String()
	f.Name, f.Type = &name, &typ
	return f
}

func (a *API) putRRset(r *request) (reply, error) {
	if err := a.requireWritableZone(r); err != nil {
		return reply{}, err
	}
	view, err := r.viewParam()
	if err != nil {
		return reply{}, err
	}
	if err := r.caller.CheckView(r, r.zone, view, auth.Editor); err != nil {
		return reply{}, err
	}
	if view != "" {
		if _, ok := a.Store.ViewInfo(r.zone, view); !ok {
			return reply{}, notFound()
		}
	}
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	id, badName, badType := r.setOfPath()
	if badName != "" {
		f.fail("name", "%s", badName)
	}
	if badType != "" {
		f.fail("type", "%s", badType)
	} else if view != "" && isViewForbiddenType(id.Type) {
		f.fail("type", "%s", sentence(store.ErrViewForbiddenType))
	}
	if len(f.findings) == 0 {
		// What an ACME or rule-scoped caller may not change is refused as such, whatever is wrong in the rest.
		if err := r.allow(auth.EditRecords, view, id); err != nil {
			return reply{}, err
		}
	}
	value, meta, notes := readSetWithClient(f, id, view, r.zone, r.client.address)
	if err := f.done(); err != nil {
		return reply{}, err
	}
	edits := []store.RRsetEdit{{
		EditItem: store.EditItem{Key: store.RRsetViewKey(r.zone, view, id.Name, id.Type), Base: r.base, Value: value},
		Meta:     meta,
	}}
	if view == "" && meta != nil && meta.SetAutoCertificate {
		if cerr := a.prevalidateRRsetAutoCertificates(r, view, edits); cerr != nil {
			return reply{}, cerr
		}
	}
	result, err := a.editRRsets(r, view, edits)
	if err != nil {
		return reply{}, a.setProblem(r, view, id, err)
	}
	if !r.dryRun && view == "" && meta != nil && meta.SetAutoCertificate {
		if cerr := a.syncRecordCertFromRRset(r, id.Name, meta); cerr != nil {
			return reply{}, cerr
		}
	}
	var warnings []finding
	for _, note := range notes {
		warnings = append(warnings, fieldFinding("records", note).about(id, r.zone))
	}
	body, err := a.viewResult(r, result, warnings, 1)
	return reply{body: body, version: result.Version}, err
}

func (a *API) deleteRRset(r *request) (reply, error) {
	if err := a.requireWritableZone(r); err != nil {
		return reply{}, err
	}
	view, err := r.viewParam()
	if err != nil {
		return reply{}, err
	}
	if err := r.caller.CheckView(r, r.zone, view, auth.Editor); err != nil {
		return reply{}, err
	}
	if view != "" {
		if _, ok := a.Store.ViewInfo(r.zone, view); !ok {
			return reply{}, notFound()
		}
	}
	id, badName, badType := r.setOfPath()
	if badName != "" || badType != "" {
		return reply{}, notFound()
	}
	if view != "" && isViewForbiddenType(id.Type) {
		return reply{}, invalid("invalid_request", fieldFinding("type", sentence(store.ErrViewForbiddenType)))
	}
	if _, err := a.editRRsets(r, view, []store.RRsetEdit{{EditItem: store.EditItem{Key: store.RRsetViewKey(r.zone, view, id.Name, id.Type), Base: r.base}}}); err != nil {
		p := a.setProblem(r, view, id, err)
		if e, ok := errors.AsType[*problem](p); ok && e.code == "version_conflict" && e.extra["current"] == nil {
			return reply{}, notFound() // as for any other item that is to be deleted
		}
		return reply{}, p
	}
	return reply{status: http.StatusNoContent}, nil
}

// editRRsets makes a batch (or previews it on dry_run) with optional F10/F11 metadata, auto-hints,
// and reverse PTR sync. Permissions and tenant RRset quotas are verified before and inside the store write turn.
func (a *API) editRRsets(r *request, view string, edits []store.RRsetEdit) (store.Result, error) {
	plain := make([]store.EditItem, len(edits))
	netAdded := 0
	for i, item := range edits {
		if err := r.allow(auth.EditRecords, item.Key.View, store.SetID{Name: item.Key.Name, Type: item.Key.Type}); err != nil {
			return store.Result{}, err
		}
		plain[i] = item.EditItem
		if !item.Value.IsZero() && item.Base.IsZero() {
			netAdded++
		} else if item.Value.IsZero() {
			netAdded--
		}
	}
	baseEdit := r.caller.Edit(plain...)
	allowed := func(ctx context.Context) error {
		if err := baseEdit.Allowed(ctx); err != nil {
			return err
		}
		if netAdded > 0 {
			if zi, ok := a.Store.ZoneInfo(store.ZoneKey(r.zone)); ok && zi.TenantID != "" {
				if err := r.caller.CheckTenantRRsetQuota(ctx, zi.TenantID, netAdded); err != nil {
					return err
				}
			}
		}
		return nil
	}
	checkPTR := func(ctx context.Context, revZone, ptrName dns.Name) error {
		err := r.caller.Check(ctx, auth.Request{Action: auth.EditRecords, Zone: revZone, Name: ptrName, Type: dns.TypePTR})
		if errors.Is(err, auth.ErrNotFound) || errors.Is(err, auth.ErrViewAccessDenied) {
			return store.ErrSkipPTR
		}
		return err
	}
	var opts []store.RRsetCommitOptions
	hasRules, _ := r.caller.HasRecordRules(r, r.zone)
	if hasRules {
		opts = append(opts, store.RRsetCommitOptions{
			CheckAutoHintTarget: func(target dns.Name) error {
				t := target.Lower()
				okA, err := r.sees(view, store.SetID{Name: t, Type: dns.TypeA})
				if err != nil {
					return err
				}
				if !okA {
					return auth.ErrForbidden
				}
				okAAAA, err := r.sees(view, store.SetID{Name: t, Type: dns.TypeAAAA})
				if err != nil {
					return err
				}
				if !okAAAA {
					return auth.ErrForbidden
				}
				return nil
			},
		})
	}
	return a.Store.CommitRRsets(r, baseEdit.Author, baseEdit.Source, r.dryRun, edits, allowed, checkPTR, opts...)
}

// setProblem returns what the client gets for a change of one set that was refused.
func (a *API) setProblem(r *request, view string, id store.SetID, err error) error {
	if _, ok := errors.AsType[*store.ConflictError](err); ok {
		if view != "" {
			if _, ok := a.Store.ViewInfo(r.zone, view); !ok {
				return notFound()
			}
		}
		d, err := a.currentSet(r, view, id)
		if err != nil {
			return err
		}
		if d == nil {
			return conflict("set", nil)
		}
		return conflict("set", viewRRset(*d))
	}
	if e, ok := errors.AsType[*store.InvalidError](err); ok {
		return r.refusal(e.Items, false, 1)
	}
	return err
}

const maxBatch = store.MaxBatchItems

func (a *API) createBatch(r *request) (reply, error) {
	if err := a.requireWritableZone(r); err != nil {
		return reply{}, err
	}
	view, err := r.viewParam()
	if err != nil {
		return reply{}, err
	}
	if err := r.caller.CheckView(r, r.zone, view, auth.Editor); err != nil {
		return reply{}, err
	}
	if view != "" {
		if _, ok := a.Store.ViewInfo(r.zone, view); !ok {
			return reply{}, notFound()
		}
	}
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	free, err := a.hold(r)
	if err != nil {
		return reply{}, err
	}
	defer free()
	hasRules, err := r.caller.HasRecordRules(r, r.zone)
	if err != nil {
		return reply{}, err
	}
	var items []store.RRsetEdit
	var warnings []finding
	for i, change := range f.objects("changes", maxBatch) {
		item, notes := r.readChange(change, view)
		id := store.SetID{Name: item.Key.Name, Type: item.Key.Type}
		if hasRules && id.Type != 0 {
			// What an ACME or rule-scoped caller may not change is refused as such, whatever is wrong in the rest.
			if err := r.allow(auth.EditRecords, view, id); err != nil {
				return reply{}, err
			}
		}
		// place says where a finding is. The name and the type only go when they are right.
		place := func(found finding) finding {
			found.Index = &i
			if id.Type != 0 {
				found = found.about(id, r.zone)
			}
			return found
		}
		for _, found := range change.all() {
			f.findings = append(f.findings, place(found))
		}
		for _, note := range notes {
			warnings = append(warnings, place(fieldFinding("records", note)))
		}
		items = append(items, item)
	}
	if err := f.done(); err != nil {
		return reply{}, err
	}
	if view == "" {
		if cerr := a.prevalidateRRsetAutoCertificates(r, view, items); cerr != nil {
			return reply{}, cerr
		}
	}
	result, err := a.editRRsets(r, view, items)
	if e, ok := errors.AsType[*store.ConflictError](err); ok {
		return reply{}, a.batchConflict(r, view, e)
	}
	if e, ok := errors.AsType[*store.InvalidError](err); ok {
		return reply{}, r.refusal(e.Items, true, len(items))
	}
	if err != nil {
		return reply{}, err
	}
	if !r.dryRun && view == "" {
		for _, it := range items {
			if it.Meta != nil && it.Meta.SetAutoCertificate {
				if cerr := a.syncRecordCertFromRRset(r, it.Key.Name, it.Meta); cerr != nil {
					return reply{}, cerr
				}
			}
		}
	}
	body, err := a.viewResult(r, result, warnings, len(items))
	return reply{body: body}, err
}

// readChange reads one change of a batch. The type of the key is zero when the name or the type are wrong.
func (r *request) readChange(f *form, view string) (item store.RRsetEdit, notes []string) {
	op := f.word("op", "put", "delete")
	id := r.readSetID(f)
	if view != "" && id.Type != 0 && isViewForbiddenType(id.Type) {
		f.fail("type", "%s", sentence(store.ErrViewForbiddenType))
	}
	if f.known["version"] = true; op == "put" {
		if f.orNull("version", func() { item.Base = f.version("version") }) {
			item.Base = store.Version{}
		}
		item.Value, item.Meta, notes = readSetWithClient(f, id, view, r.zone, r.client.address)
	} else if op == "delete" {
		item.Base = f.version("version")
		item.Meta = readSetMeta(f, id, view, r.zone, nil, true)
	} else {
		f.known["ttl"], f.known["records"] = true, true // the operation is what is wrong
		for _, extra := range []string{"disabled", "comment", "expires_at", "auto_hints", "sync_ptr", "weights", "override_groups", "auto_certificate", "certificate_key_id", "certificate_profile", "certificate_extra_sans"} {
			f.known[extra] = true
		}
	}
	item.Key = store.RRsetViewKey(r.zone, view, id.Name, id.Type)
	return item, notes
}

// readSetID reads the fields name and type, and returns the zero value when one of them is wrong.
func (r *request) readSetID(f *form) (id store.SetID) {
	before := len(f.findings)
	if text := f.text("name", maxNameText); len(f.findings) == before {
		var wrong string
		if id.Name, wrong = relativeName(text, r.zone); wrong != "" {
			f.fail("name", "%s", wrong)
		}
	}
	named := len(f.findings)
	if text := f.text("type", 16); len(f.findings) == named {
		var wrong string
		if id.Type, wrong = readType(text); wrong != "" {
			f.fail("type", "%s", wrong)
		}
	}
	if len(f.findings) > before {
		return store.SetID{Name: r.zone}
	}
	return id
}

// version returns a version of the form of the contract.
func (f *form) version(name string) store.Version {
	before := len(f.findings)
	text := f.text(name, 64)
	if len(f.findings) == before && !isVersion(text) {
		f.fail(name, "Must be a version, as it was read.")
	}
	return versionOf(text)
}

// batchConflict returns the problem of a batch with sets that changed after they were read, with them as they are now.
func (a *API) batchConflict(r *request, viewName string, e *store.ConflictError) error {
	if viewName != "" {
		if _, ok := a.Store.ViewInfo(r.zone, viewName); !ok {
			return notFound()
		}
	}
	type view struct {
		Index   int             `json:"index"`
		Name    string          `json:"name"`
		Type    string          `json:"type"`
		Current json.RawMessage `json:"current"`
	}
	var conflicts []view
	size := 0
	for _, c := range e.Items {
		if size >= pageSize {
			break // the client reads these again, and finds the others in the next attempt
		}
		d, err := a.currentSet(r, viewName, store.SetID{Name: c.Key.Name, Type: c.Key.Type})
		if err != nil {
			return err
		}
		current := json.RawMessage("null")
		if d != nil {
			if current, err = json.Marshal(viewRRset(*d)); err != nil {
				return err
			}
		}
		size += len(current)
		conflicts = append(conflicts, view{c.Index, relativeText(c.Key.Name, r.zone), c.Key.Type.String(), current})
	}
	p := newProblem("version_conflict", "Some sets changed after they were read. Nothing was written.")
	p.extra = map[string]any{"conflicts": conflicts}
	return p
}

// editResult is the schema EditResult of the contract.
type editResult struct {
	Batch          *string       `json:"batch"`
	Changes        []*changeView `json:"changes"`
	Problems       []finding     `json:"problems"`
	Warnings       []finding     `json:"warnings"`
	ContentVersion string        `json:"content_version"`
}

// aheadLimit is how far the clock of the server may be from the others before they stop taking its changes.
const aheadLimit = 24 * time.Hour

// viewResult writes what an edit did, or would do. What was wrong in the request itself is an error also in a dry run:
// only what the zone would have wrong goes in problems. userEditCount is the number of edits sent by the caller
// (or -1 when indexes reference result.Changes rather than a caller list, such as restore previews).
func (a *API) viewResult(r *request, result store.Result, warnings []finding, userEditCount int) (*editResult, error) {
	if slices.ContainsFunc(result.Problems, func(e *store.ItemError) bool { return !ofZone(e.Err) }) {
		return nil, r.refusal(result.Problems, true, userEditCount)
	}
	out := &editResult{Changes: []*changeView{}, Problems: []finding{}, ContentVersion: result.Version.String()}
	if !result.Version.IsZero() {
		batch := result.Version.String()
		out.Batch = &batch
	} else if z, ok := a.Store.ZoneInfo(store.ZoneKey(r.zone)); ok {
		out.ContentVersion = z.Newest.String()
	} else {
		return nil, notFound()
	}
	var (
		hasRulesChecked bool
		hasRules        bool
		viewRoleChecked bool
		checkedView     string
		checkedViewOK   bool
	)
	canSee := func(view string, id store.SetID) (bool, error) {
		if r.caller == nil {
			return true, nil
		}
		if !hasRulesChecked {
			var err error
			hasRules, err = r.caller.HasRecordRules(r, r.zone)
			if err != nil {
				return false, err
			}
			hasRulesChecked = true
		}
		if !hasRules {
			if !viewRoleChecked || checkedView != view {
				vr, err := r.caller.ViewRole(r, r.zone, view)
				if err != nil {
					return false, err
				}
				checkedView = view
				checkedViewOK = vr.AtLeast(auth.Viewer)
				viewRoleChecked = true
			}
			return checkedViewOK, nil
		}
		return r.sees(view, id)
	}
	for _, c := range result.Changes {
		if !c.Key.Zone.Equal(r.zone) {
			continue
		}
		if c.Key.Kind == store.KindRRset {
			id := store.SetID{Name: c.Key.Name.Lower(), Type: c.Key.Type}
			if ok, err := canSee(c.Key.View, id); err != nil && out.Batch == nil {
				return nil, err
			} else if !ok {
				continue
			}
		}
		out.Changes = append(out.Changes, viewChange(store.HistoryChange{Change: c}))
	}
	for _, e := range result.Problems {
		if otherZone(e.Key, r.zone) {
			continue
		}
		out.Problems = append(out.Problems, r.findingOf(e, true, userEditCount))
		if len(out.Problems) == maxFindings {
			break
		}
	}
	for i := range result.Warnings {
		w := &result.Warnings[i]
		if !w.Zone.Zone.Equal(r.zone) {
			continue
		}
		id := store.SetID{Name: w.Name.Lower(), Type: w.Type}
		// What was there before may be of sets that an ACME token does not see. Once the change is written, not knowing
		// it only leaves the warning out: an error would say that nothing was done.
		if ok, err := canSee(w.Zone.View, id); err != nil && out.Batch == nil {
			return nil, err
		} else if ok {
			warnings = append(warnings, finding{Detail: problemText(&w.Problem)}.about(id, r.zone))
		}
	}
	if len(result.NotSigned) > 0 {
		warnings = append(warnings, finding{Detail: "The change is recorded. " + notSignedText(result.NotSigned[0].Err)})
	}
	if result.Ahead > aheadLimit {
		warnings = append(warnings, finding{Detail: "The clock of this server is, or was, more than 24 hours ahead: the other servers " +
			"only take this change when their clocks get there."})
	}
	out.Warnings = append([]finding{}, warnings[:min(len(warnings), maxFindings)]...)
	return out, nil
}

// ofZone tells what is wrong with the zone that an edit would leave from what is wrong with the request itself.
func ofZone(err error) bool {
	if _, ok := errors.AsType[*dns.Problem](err); ok {
		return true
	}
	return slices.ContainsFunc([]error{store.ErrZoneNeeds, dns.ErrSOAPlace, dns.ErrApexCNAME}, func(of error) bool { return errors.Is(err, of) })
}

// refusal returns the problem of an edit that was not accepted. The indexes only go when the request has a list
// and the error index falls within userEditCount (or userEditCount < 0).
func (r *request) refusal(items []*store.ItemError, list bool, userEditCount int) error {
	code := "invalid_zone"
	findings := make([]finding, len(items))
	for i, e := range items {
		if errors.Is(e.Err, store.ErrNoOwner) {
			return notFound() // somebody deleted the zone meanwhile
		}
		findings[i] = r.findingOf(e, list, userEditCount)
		if !ofZone(e.Err) {
			code = "invalid_request"
		}
	}
	return invalid(code, findings...)
}

// otherZone reports whether key identifies an item belonging to a zone different from zone.
// Zero keys (batch-level errors without a specific item key) belong to the request's zone.
func otherZone(key store.Key, zone dns.Name) bool {
	return (key.Kind != "" || !key.Zone.IsRoot()) && !key.Zone.Equal(zone)
}

// findingOf returns what an error of package store says to the client.
// When userEditCount >= 0, indexes >= userEditCount belong to store-generated follow-up edits
// (such as auto_hints or sync_ptr) and never expose an out-of-range Index; any RRset outside
// the caller's scope is redacted to a generic message without Name, Type, Field, or Index.
func (r *request) findingOf(e *store.ItemError, list bool, userEditCount int) finding {
	if otherZone(e.Key, r.zone) {
		return finding{Detail: "The change would affect another zone."}
	}
	f := finding{Detail: detailOf(e)}
	p, ofSet := errors.AsType[*dns.Problem](e.Err)
	hidden := false
	keyHidden := false
	v := e.Key.View
	if v == "" {
		v = r.view
	}
	if e.Key.Kind == store.KindRRset {
		if ok, err := r.sees(v, store.SetID{Name: e.Key.Name.Lower(), Type: e.Key.Type}); err != nil || !ok {
			hidden = true
			keyHidden = true
			f.Detail = "The change would make wrong another set of the zone, which this token does not see."
		}
	}
	if !hidden && ofSet && (!errors.Is(p, dns.ErrCNAMEAlone) || !p.Name.Equal(e.Key.Name)) {
		// A change of a challenge may make another set wrong, such as an MX that leads to it. Only that the name of the challenge
		// is an alias is said to whoever asked to change that name, and could not do it without knowing why.
		if ok, err := r.sees(v, store.SetID{Name: p.Name.Lower(), Type: p.Type}); err != nil || !ok {
			hidden = true
			f.Detail = "The change would make wrong another set of the zone, which this token does not see."
		}
	}
	extra := e.Index >= 0 && userEditCount >= 0 && e.Index >= userEditCount
	if !keyHidden && (!hidden || !extra) {
		if field := strings.Replace(e.Field, "value", "records", 1); slices.Contains([]string{"records", "name", "type", "disabled", "comment", "expires_at", "auto_hints", "sync_ptr", "weights", "override_groups"}, field) {
			f.Field = &field
		}
	}
	if e.Index < 0 {
		// It is of the whole edit; a problem of the zone still says where it is.
		if ofSet && !hidden {
			f.Detail = problemText(p)
			return f.about(store.SetID{Name: p.Name.Lower(), Type: p.Type}, r.zone)
		}
		return f
	}
	if keyHidden || (hidden && extra) {
		return f
	}
	if list && !extra {
		idx := e.Index
		f.Index = &idx
	}
	if e.Key.Kind == store.KindRRset {
		f = f.about(store.SetID{Name: e.Key.Name, Type: e.Key.Type}, r.zone)
	}
	return f
}

// detailOf writes what is wrong with an item. When the problem is of another set, which the change made wrong, it says
// which one.
func detailOf(e *store.ItemError) string {
	p, ok := e.Err.(*dns.Problem) //nolint:errorlint // one that is wrapped has a text around it
	switch {
	case !ok:
		return cut(sentence(e.Err))
	case p.Name.Equal(e.Key.Name) && (p.Type == e.Key.Type || errors.Is(p, dns.ErrCNAMEAlone)):
		return problemText(p)
	}
	return cut("In the " + p.Type.String() + " records of " + nameText(p.Name) + ": " + reasonOf(p) + ".")
}

// problemText writes what is wrong with a set, for who already knows which one it is.
func problemText(p *dns.Problem) string {
	return cut(sentence(errors.New(reasonOf(p)))) //nolint:err113 // only its text is used
}

func reasonOf(p *dns.Problem) string {
	if p.Field == "" {
		return p.Err.Error()
	}
	return p.Field + " " + nameText(p.Target) + ": " + p.Err.Error()
}

// cut keeps a text in the limit of the contract: two names may have more than it.
func cut(text string) string {
	return cutTo(text, 2000)
}

func cutTo(text string, limit int) string {
	if utf8.RuneCountInString(text) <= limit {
		return text
	}
	return string([]rune(text)[:limit-3]) + "..."
}
