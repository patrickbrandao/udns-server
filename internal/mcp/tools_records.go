package mcp

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	maxRecords    = 2500
	maxRecordText = 140000
	maxCommentLen = 500
	detailsChunk  = 256 << 10
	maxBatch      = store.MaxBatchItems
	aheadLimit    = 24 * time.Hour
)

type valueView struct {
	TTL     uint32   `json:"ttl"`
	Records []string `json:"records"`
}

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
	AutoCertificate      bool       `json:"auto_certificate,omitempty"`
	CertificateKeyID     *string    `json:"certificate_key_id,omitempty"`
	CertificateProfile   *string    `json:"certificate_profile,omitempty"`
	CertificateExtraSANs []string   `json:"certificate_extra_sans,omitempty"`
	Weights              []uint32   `json:"weights,omitempty"`
	OverrideGroups       bool       `json:"override_groups,omitempty"`
	Origin               string     `json:"origin,omitempty"`
	SourceGroup          *string    `json:"source_group,omitempty"`
	MergedFrom           []string   `json:"merged_from,omitempty"`
	Overridden           bool       `json:"overridden,omitempty"`
	Merge                bool       `json:"merge,omitempty"`
	InactiveReason       *string    `json:"inactive_reason"`
	SupersededBy         []string   `json:"superseded_by"`
	Supersedes           []string   `json:"supersedes"`
	UpdatedAt            time.Time  `json:"updated_at"`
	UpdatedBy            *string    `json:"updated_by"`
	Version              string     `json:"version"`
}

type editResult struct {
	Batch          *string       `json:"batch"`
	Changes        []*changeView `json:"changes"`
	Problems       []finding     `json:"problems"`
	Warnings       []finding     `json:"warnings"`
	ContentVersion string        `json:"content_version"`
}

type setFilter struct {
	name   *dns.Name
	typ    dns.Type
	search string
	active *bool
}

func relativeText(n, zone dns.Name) string {
	if n.Equal(zone) {
		return "@"
	}
	return strings.TrimSuffix(nameText(n), "."+nameText(zone))
}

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
		Name:            relativeText(d.Key.Name, d.Key.Zone),
		Type:            d.Key.Type.String(),
		valueView:       *viewValue(d.Key.Type, d.Value),
		Active:          d.Active,
		Editable:        d.Key.Type.Editable(),
		Disabled:        d.Meta.Disabled,
		AutoHints:       d.Meta.AutoHints,
		AutoCertificate: d.Meta.AutoCertificate,
		OverrideGroups:  d.Meta.OverrideGroups,
		SupersededBy:    typeTexts(d.SupersededBy),
		Supersedes:      typeTexts(d.Supersedes),
		UpdatedAt:       instantOf(d.Version),
		Version:         d.Version.String(),
	}
	if d.Meta.Comment != "" {
		c := d.Meta.Comment
		v.Comment = &c
	}
	if d.Meta.ExpiresAt != nil {
		t := d.Meta.ExpiresAt.UTC()
		v.ExpiresAt = &t
	}
	if d.Meta.CertificateKeyID != "" {
		k := d.Meta.CertificateKeyID
		v.CertificateKeyID = &k
	}
	if d.Meta.CertificateProfile != "" {
		p := d.Meta.CertificateProfile
		v.CertificateProfile = &p
	}
	if len(d.Meta.CertificateExtraSANs) > 0 {
		v.CertificateExtraSANs = slices.Clone(d.Meta.CertificateExtraSANs)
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

func viewEffectiveRRset(zone dns.Name, e store.EffectiveRRset) rrsetView {
	recs := make([]string, 0, e.RRset.Len())
	for rec := range e.RRset.Records() {
		recs = append(recs, recordText(e.Type, rec.Data))
	}
	v := rrsetView{
		Name:            relativeText(e.Owner, zone),
		Type:            e.Type.String(),
		valueView:       valueView{TTL: e.RRset.TTL, Records: recs},
		Active:          e.Active,
		Editable:        e.Origin == dns.OriginDirect && e.Type.Editable(),
		Disabled:        e.Meta.Disabled,
		AutoHints:       e.Meta.AutoHints,
		AutoCertificate: e.Meta.AutoCertificate,
		OverrideGroups:  e.OverrideGroups,
		Origin:          string(e.Origin),
		SourceGroup:     nonEmptyStrPtr(e.SourceGroup),
		Overridden:      e.Overridden,
		Merge:           e.Merge,
		SupersededBy:    typeTexts(e.SupersededBy),
		Supersedes:      typeTexts(e.Supersedes),
		UpdatedAt:       instantOf(e.Version),
		Version:         e.Version.String(),
	}
	if len(e.MergedFrom) > 0 {
		v.MergedFrom = slices.Clone(e.MergedFrom)
	}
	if e.Meta.Comment != "" {
		c := e.Meta.Comment
		v.Comment = &c
	}
	if e.Meta.ExpiresAt != nil {
		t := e.Meta.ExpiresAt.UTC()
		v.ExpiresAt = &t
	}
	if e.Meta.CertificateKeyID != "" {
		k := e.Meta.CertificateKeyID
		v.CertificateKeyID = &k
	}
	if e.Meta.CertificateProfile != "" {
		p := e.Meta.CertificateProfile
		v.CertificateProfile = &p
	}
	if len(e.Meta.CertificateExtraSANs) > 0 {
		v.CertificateExtraSANs = slices.Clone(e.Meta.CertificateExtraSANs)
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

func (r *request) allow(zone dns.Name, view string, action auth.Action, id store.SetID) error {
	err := r.caller.Check(r, auth.Request{Action: action, Zone: zone, View: view, Name: id.Name, Type: id.Type})
	if errors.Is(err, auth.ErrForbidden) && r.identity.ACMEOnly {
		return newProblem("credential_not_accepted", "This token is only for the TXT records of ACME challenges, below the name that it has.")
	}
	return err
}

func isViewForbiddenType(t dns.Type) bool {
	switch t {
	case dns.TypeSOA, dns.TypeDNSKEY, dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNSEC3, dns.TypeNSEC3PARAM:
		return true
	}
	return false
}

func (r *request) sees(zone dns.Name, view string, id store.SetID) (bool, error) {
	if !r.identity.ACMEOnly && !r.identity.HasRules {
		hasRules, err := r.caller.HasRecordRules(r, zone)
		if err != nil {
			return false, err
		}
		if !hasRules {
			vr, err := r.caller.ViewRole(r, zone, view)
			if err != nil {
				return false, err
			}
			return vr.AtLeast(auth.Viewer), nil
		}
	}
	if r.identity.ACMEOnly && !id.IsChallenge() {
		return false, nil
	}
	err := r.caller.Check(r, auth.Request{Action: auth.ReadRecords, Zone: zone, View: view, Name: id.Name, Type: id.Type})
	if errors.Is(err, auth.ErrForbidden) || errors.Is(err, auth.ErrViewAccessDenied) || errors.Is(err, auth.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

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

func (r *request) pickPaginated(
	zone dns.Name,
	view string,
	z store.ZoneInfo,
	after store.SetID,
	pArgs pageArgs,
	maxAll int,
	f setFilter,
) (out []store.SetID, totalCount int, err error) {
	var want int
	var offset int
	var skipOffset bool
	switch {
	case pArgs.all:
		want = maxAll
	case pArgs.hasCursor:
		want = pArgs.limit + 1
	case pArgs.numbered:
		want = pArgs.limit
		if pArgs.page-1 > math.MaxInt/pArgs.limit {
			skipOffset = true
		} else {
			offset = (pArgs.page - 1) * pArgs.limit
		}
	default:
		want = pArgs.limit + 1
	}

	var start store.SetID
	if f.name != nil {
		start = store.SetID{Name: *f.name}
	}

	var text []byte
	for id, active := range z.SetsAfter(start) {
		if text = text[:0]; f.search != "" {
			text = appendRelative(text, id.Name, zone)
		}
		switch {
		case f.name != nil && !id.Name.Equal(*f.name):
			return out, totalCount, nil
		case f.typ != 0 && id.Type != f.typ, f.active != nil && active != *f.active,
			f.search != "" && !bytes.Contains(text, []byte(f.search)):
			continue
		}
		if ok, err := r.sees(zone, view, id); err != nil {
			return nil, 0, err
		} else if !ok {
			continue
		}
		idx := totalCount
		totalCount++
		if skipOffset || len(out) >= want {
			continue
		}
		if pArgs.hasCursor {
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

func (s *Server) toolListRecords(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone := f.text("zone", maxNameText)
	beforeView := len(f.findings)
	rawView, hasView := f.optionalText("view", 63)
	if hasView && len(f.findings) == beforeView {
		if r.identity.ACMEOnly {
			return nil, newProblem("credential_not_accepted", "A token restricted to ACME challenges can only access the default view.")
		}
		if r.identity.HasRules && !r.identity.HasViews {
			return nil, newProblem("forbidden", "A token restricted by granular rules can only access the default view.")
		}
		if !store.ValidViewName(rawView) {
			f.fail("view", "Must be a valid named view identifier.")
		}
	}
	rawName, hasName := f.optionalText("name", maxNameText)
	rawType, hasType := f.optionalText("type", 16)
	rawSearch, hasSearch := f.optionalText("search", 255)
	if hasSearch && rawSearch == "" {
		f.fail("search", "Must have from 1 to 255 characters.")
	}
	active := f.optionalBool("active")
	includeInheritedPtr := f.optionalBool("include_inherited")
	includeInherited := includeInheritedPtr != nil && *includeInheritedPtr
	if includeInherited {
		if r.identity.ACMEOnly {
			return nil, newProblem("credential_not_accepted", "A token restricted to ACME challenges cannot read inherited record group entries.")
		}
		if r.identity.HasRules {
			return nil, newProblem("forbidden", "A token restricted by granular rules cannot read inherited record group entries.")
		}
	}
	pArgs := readPageArgs(f, defaultPage, maxPage, true)
	if err := f.done(); err != nil {
		return nil, err
	}

	zone, role, err := s.findZone(r, rawZone, auth.Viewer)
	if err != nil {
		return nil, err
	}
	if err := r.caller.CheckView(r, zone, rawView, auth.Viewer); err != nil {
		return nil, err
	}

	var filter setFilter
	if hasName {
		n, wrong := relativeName(rawName, zone)
		if wrong != "" {
			return nil, invalid("invalid_request", fieldFinding("name", wrong))
		}
		filter.name = &n
	}
	if hasType {
		t, wrong := readType(rawType)
		if wrong != "" {
			return nil, invalid("invalid_request", fieldFinding("type", wrong))
		}
		filter.typ = t
	}
	filter.active = active
	filter.search = strings.ToLower(rawSearch)

	activeMark := ""
	if active != nil {
		activeMark = strconv.FormatBool(*active)
	}
	inheritedMark := ""
	if includeInherited {
		inheritedMark = "true"
	}
	mark := listMark("list_records", nameText(zone), rawView, rawName, rawType, filter.search, activeMark, inheritedMark)
	last, err := decodeCursor(mark, pArgs.cursor)
	if err != nil {
		return nil, err
	}
	if includeInherited {
		var free func()
		zone, _, free, err = s.hold(r, rawZone, auth.Viewer, zone, role)
		if err != nil {
			return nil, err
		}
		defer free()
		if err := r.caller.CheckView(r, zone, rawView, auth.Viewer); err != nil {
			return nil, err
		}
		zoneKey := store.ZoneViewKey(zone, rawView)
		if _, ok := s.Store.ZoneInfo(zoneKey); !ok {
			return nil, notFound()
		}
		defRole, err := r.caller.ViewRole(r, zone, "")
		if err != nil {
			return nil, err
		}
		all, err := s.Store.ZoneEffectiveRRsetsWithOptions(r, zoneKey, store.EffectiveRRsetOptions{
			IncludeInherited:   true,
			IncludeDefaultView: defRole != "",
			CanSeeGroup:        func(g string) bool { return r.caller.CanSeeGroup(r, g) },
		})
		if err != nil {
			return nil, err
		}
		filtered := make([]store.EffectiveRRset, 0, len(all))
		for _, e := range all {
			if filter.name != nil && !e.Owner.Equal(*filter.name) {
				continue
			}
			if filter.typ != 0 && e.Type != filter.typ {
				continue
			}
			if filter.active != nil && e.Active != *filter.active {
				continue
			}
			if filter.search != "" && !strings.Contains(strings.ToLower(relativeText(e.Owner, zone)), filter.search) {
				continue
			}
			if ok, err := r.sees(zone, rawView, store.SetID{Name: e.Owner.Lower(), Type: e.Type}); err != nil {
				return nil, err
			} else if !ok {
				continue
			}
			filtered = append(filtered, e)
		}
		slices.SortFunc(filtered, func(a, b store.EffectiveRRset) int {
			return strings.Compare(effectiveSetKey(a), effectiveSetKey(b))
		})
		return listPaginated(s, filtered, pArgs, mark, last, effectiveSetKey, func(e store.EffectiveRRset) any {
			return viewEffectiveRRset(zone, e)
		})
	}
	var after store.SetID
	if pArgs.hasCursor {
		var ok bool
		if after, ok = setOfKey(last); !ok {
			return nil, newProblem("invalid_cursor", "The cursor is not of this list. Read it from the start.")
		}
	}

	var free func()
	zone, _, free, err = s.hold(r, rawZone, auth.Viewer, zone, role)
	if err != nil {
		return nil, err
	}
	defer free()
	if err := r.caller.CheckView(r, zone, rawView, auth.Viewer); err != nil {
		return nil, err
	}

	zoneKey := store.ZoneViewKey(zone, rawView)
	z, ok := s.Store.ZoneInfo(zoneKey)
	if !ok {
		return nil, notFound()
	}
	maxAll := s.maxAllItems()
	ids, totalCount, err := r.pickPaginated(zone, rawView, z, after, pArgs, maxAll, filter)
	if err != nil {
		return nil, err
	}

	out := paginatedPage{Items: []json.RawMessage{}, TotalCount: totalCount}
	switch {
	case pArgs.all:
		out.Truncated = totalCount > maxAll
		for len(ids) > 0 {
			details, read, err := s.Store.SetDetails(r, zoneKey, ids, detailsChunk)
			if err != nil {
				return nil, err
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
					return nil, err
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
		return out, nil

	case pArgs.numbered:
		p := pArgs.page
		pp := pArgs.limit
		tp := calcTotalPages(totalCount, pp)
		out.Page, out.PerPage, out.TotalPages = &p, &pp, &tp
		collected := len(ids)
		var lastID store.SetID
		for len(ids) > 0 {
			details, read, err := s.Store.SetDetails(r, zoneKey, ids, detailsChunk)
			if err != nil {
				return nil, err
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
					return nil, err
				}
				out.Items = append(out.Items, data)
			}
			lastID, ids = ids[read-1], ids[read:]
		}
		if collected > 0 && pArgs.page-1 <= totalCount/pArgs.limit {
			offset := (pArgs.page - 1) * pArgs.limit
			if offset+collected < totalCount && len(out.Items) > 0 {
				next := encodeCursor(mark, setKey(lastID))
				out.NextCursor = &next
			}
		}
		return out, nil

	default:
		more := len(ids) > pArgs.limit
		ids = ids[:min(len(ids), pArgs.limit)]
		size := 0
		for len(ids) > 0 && size < pageSize {
			details, read, err := s.Store.SetDetails(r, zoneKey, ids, min(detailsChunk, pageSize-size))
			if err != nil {
				return nil, err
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
					return nil, err
				}
				size += len(data)
				out.Items = append(out.Items, data)
			}
			after, ids = ids[read-1], ids[read:]
		}
		cutBySize := len(ids) > 0
		if more || cutBySize {
			next := encodeCursor(mark, setKey(after))
			out.NextCursor = &next
		}
		if !pArgs.hasCursor && !cutBySize {
			p1 := 1
			pp := pArgs.limit
			tp := calcTotalPages(totalCount, pp)
			out.Page, out.PerPage, out.TotalPages = &p1, &pp, &tp
		}
		return out, nil
	}
}

func (s *Server) currentSet(r *request, zone dns.Name, view string, id store.SetID) (*store.SetDetails, error) {
	details, _, err := s.Store.SetDetails(r, store.ZoneViewKey(zone, view), []store.SetID{id}, 1)
	if err != nil || len(details) == 0 {
		return nil, err
	}
	return &details[0], nil
}

func readSet(f *form, id store.SetID, view string, zone dns.Name) (store.Value, *store.RRsetMetaPatch, []string) {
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
			_ = f.optionalBool("auto_certificate")
			f.fail("auto_certificate", "Is not supported on delete operations.")
		}
		if syncPtr := f.optionalBool("sync_ptr"); syncPtr != nil && *syncPtr {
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
	if b := f.optionalBool("disabled"); b != nil {
		hasAny = true
		patch.SetDisabled = true
		patch.Disabled = *b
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
			raw := f.text("expires_at", 40)
			if len(f.findings) == before {
				if raw == "" {
					f.fail("expires_at", "Must be an instant in UTC, such as 2026-01-31T12:00:00Z, or null.")
				} else if t, err := time.Parse(time.RFC3339, raw); err != nil || !strings.HasSuffix(raw, "Z") {
					f.fail("expires_at", "Must be an instant in UTC, such as 2026-01-31T12:00:00Z.")
				} else if t.IsZero() {
					f.fail("expires_at", "Must be an instant in UTC, such as 2026-01-31T12:00:00Z, or null.")
				} else {
					u := t.UTC()
					patch.ExpiresAt = &u
				}
			}
		}
		if view != "" {
			f.fail("expires_at", "Is not supported in named views.")
		}
	}
	if b := f.optionalBool("auto_hints"); b != nil {
		hasAny = true
		patch.SetAutoHints = true
		patch.AutoHints = *b
		if view != "" {
			f.fail("auto_hints", "Is not supported in named views.")
		} else if patch.AutoHints && id.Type != 0 && id.Type != dns.TypeSVCB && id.Type != dns.TypeHTTPS {
			f.fail("auto_hints", "Only applies to SVCB and HTTPS records.")
		}
	}
	if b := f.optionalBool("sync_ptr"); b != nil {
		hasAny = true
		patch.SyncPTR = *b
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
	if b := f.optionalBool("override_groups"); b != nil {
		hasAny = true
		patch.SetOverrideGroups = true
		patch.OverrideGroups = *b
	}
	if f.has("auto_certificate") {
		hasAny = true
		patch.SetAutoCertificate = true
		if b := f.optionalBool("auto_certificate"); b != nil {
			patch.AutoCertificate = *b
		}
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
			kid := strings.TrimSpace(f.text("certificate_key_id", 128))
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
			prof := strings.TrimSpace(f.text("certificate_profile", 64))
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
			patch.CertificateExtraSANs = f.texts("certificate_extra_sans", 100)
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

func becameStrings(t dns.Type, text string, zone dns.Name) bool {
	if t != dns.TypeTXT || strings.ContainsAny(text, `"`) || strings.HasPrefix(text, `\#`) {
		return false
	}
	data, err := dns.ParseData(t, text, zone)
	return err == nil && len(data) > 0 && len(data) > 1+int(data[0])
}

func (f finding) about(id store.SetID, zone dns.Name) finding {
	name, typ := relativeText(id.Name, zone), id.Type.String()
	f.Name, f.Type = &name, &typ
	return f
}

func readSetID(f *form, zone dns.Name) (id store.SetID) {
	before := len(f.findings)
	if text := f.text("name", maxNameText); len(f.findings) == before {
		var wrong string
		if id.Name, wrong = relativeName(text, zone); wrong != "" {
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
		return store.SetID{Name: zone}
	}
	return id
}

func (s *Server) toolApplyChanges(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone := f.text("zone", maxNameText)
	beforeView := len(f.findings)
	rawView, hasView := f.optionalText("view", 63)
	if hasView && len(f.findings) == beforeView {
		if r.identity.ACMEOnly {
			return nil, newProblem("credential_not_accepted", "A token restricted to ACME challenges can only access the default view.")
		}
		if r.identity.HasRules && !r.identity.HasViews {
			return nil, newProblem("forbidden", "A token restricted by granular rules can only access the default view.")
		}
		if !store.ValidViewName(rawView) {
			f.fail("view", "Must be a valid named view identifier.")
		}
	}
	dryRunPtr := f.optionalBool("dry_run")
	dryRun := dryRunPtr != nil && *dryRunPtr

	// Check zone access, editor role, and hold slot before expanding changes.
	if rawZone == "" && len(f.findings) > 0 {
		f.known["changes"] = true
		return nil, f.done()
	}
	zone, role, err := s.findZone(r, rawZone, auth.Editor)
	if err != nil {
		return nil, err
	}
	if zi, ok := s.Store.ZoneInfo(store.ZoneKey(zone)); ok && store.NormalizeZoneKind(zi.Kind) != store.ZoneKindPrimary {
		return nil, zoneReadOnlyProblem(zi.Kind)
	}
	if len(f.findings) > 0 {
		f.known["changes"] = true
		return nil, f.done()
	}
	if err := r.caller.CheckView(r, zone, rawView, auth.Editor); err != nil {
		return nil, err
	}

	var free func()
	zone, _, free, err = s.hold(r, rawZone, auth.Editor, zone, role)
	if err != nil {
		return nil, err
	}
	defer free()
	zi, ok := s.Store.ZoneInfo(store.ZoneKey(zone))
	if !ok {
		return nil, notFound()
	}
	if store.NormalizeZoneKind(zi.Kind) != store.ZoneKindPrimary {
		return nil, zoneReadOnlyProblem(zi.Kind)
	}
	if err := r.caller.CheckView(r, zone, rawView, auth.Editor); err != nil {
		return nil, err
	}
	if rawView != "" {
		if _, ok := s.Store.ZoneInfo(store.ZoneViewKey(zone, rawView)); !ok {
			return nil, notFound()
		}
	}
	changesForms := f.objects("changes", maxBatch)

	var items []store.RRsetEdit
	var warnings []finding
	netAdded := 0
	for i, change := range changesForms {
		op := change.word("op", "put", "delete")
		id := readSetID(change, zone)
		if rawView != "" && id.Type != 0 && isViewForbiddenType(id.Type) {
			change.fail("type", "%s", sentence(store.ErrViewForbiddenType))
		}
		// Enforce ACME, view, or granular rule scope immediately when a valid set target is outside scope.
		if id.Type != 0 {
			if err := r.allow(zone, rawView, auth.EditRecords, id); err != nil {
				return nil, err
			}
		}
		var item store.RRsetEdit
		var notes []string
		change.known["version"] = true
		switch op {
		case "put":
			if change.orNull("version", func() { item.Base = change.version("version") }) {
				item.Base = store.Version{}
				netAdded++
			}
			item.Value, item.Meta, notes = readSet(change, id, rawView, zone)
		case "delete":
			item.Base = change.version("version")
			item.Meta = readSetMeta(change, id, rawView, zone, nil, true)
			netAdded--
		default:
			change.known["ttl"], change.known["records"] = true, true
			for _, extra := range []string{"disabled", "comment", "expires_at", "auto_hints", "sync_ptr", "weights", "override_groups", "auto_certificate", "certificate_key_id", "certificate_profile", "certificate_extra_sans"} {
				change.known[extra] = true
			}
		}
		item.Key = store.RRsetViewKey(zone, rawView, id.Name, id.Type)

		place := func(found finding) finding {
			found.Index = &i
			if id.Type != 0 {
				found = found.about(id, zone)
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
		return nil, err
	}

	if !dryRun {
		if err := s.checkWritesStopped(); err != nil {
			return nil, err
		}
	}

	plain := make([]store.EditItem, len(items))
	for i, item := range items {
		if err := r.allow(zone, rawView, auth.EditRecords, store.SetID{Name: item.Key.Name, Type: item.Key.Type}); err != nil {
			return nil, err
		}
		plain[i] = item.EditItem
	}
	if rawView == "" {
		if err := s.prevalidateRRsetAutoCertificates(r, zone, rawView, items); err != nil {
			return nil, err
		}
	}

	baseEdit := r.caller.Edit(plain...)
	baseAllowed := baseEdit.Allowed
	allowed := func(ctx context.Context) error {
		if err := baseAllowed(ctx); err != nil {
			return err
		}
		if netAdded > 0 && zi.TenantID != "" {
			if err := r.caller.CheckTenantRRsetQuota(ctx, zi.TenantID, netAdded); err != nil {
				return err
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
	hasAcctRules, err := r.caller.HasRecordRules(r, zone)
	if err != nil {
		return nil, err
	}
	var opts []store.RRsetCommitOptions
	if r.identity.HasRules || r.identity.ACMEOnly || hasAcctRules {
		opts = append(opts, store.RRsetCommitOptions{
			CheckAutoHintTarget: func(target dns.Name) error {
				t := target.Lower()
				okA, err := r.sees(zone, rawView, store.SetID{Name: t, Type: dns.TypeA})
				if err != nil {
					return err
				}
				if !okA {
					return auth.ErrForbidden
				}
				okAAAA, err := r.sees(zone, rawView, store.SetID{Name: t, Type: dns.TypeAAAA})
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
	result, err := s.Store.CommitRRsets(r, baseEdit.Author, baseEdit.Source, dryRun, items, allowed, checkPTR, opts...)
	if errors.Is(err, auth.ErrForbidden) && r.identity.ACMEOnly {
		return nil, newProblem("credential_not_accepted", "This token is only for the TXT records of ACME challenges, below the name that it has.")
	}
	if e, ok := errors.AsType[*store.ConflictError](err); ok {
		return nil, s.batchConflict(r, zone, rawView, e)
	}
	if e, ok := errors.AsType[*store.InvalidError](err); ok {
		return nil, r.refusal(zone, rawView, e.Items, true, len(items))
	}
	if err != nil {
		return nil, err
	}
	if !dryRun && rawView == "" {
		for _, item := range items {
			if item.Meta != nil && item.Meta.SetAutoCertificate {
				if cerr := s.syncRecordCertFromRRset(r, zone, item.Key.Name, item.Meta); cerr != nil {
					return nil, cerr
				}
			}
		}
	}
	return s.viewResult(r, zone, rawView, result, warnings, len(items))
}

func (s *Server) batchConflict(r *request, zone dns.Name, viewName string, e *store.ConflictError) error {
	if viewName != "" {
		if _, ok := s.Store.ZoneInfo(store.ZoneViewKey(zone, viewName)); !ok {
			return notFound()
		}
	}
	type view struct {
		Index   int             `json:"index"`
		Name    string          `json:"name"`
		Type    string          `json:"type"`
		Current json.RawMessage `json:"current"`
	}
	conflicts := make([]view, 0, len(e.Items))
	size := 0
	for _, c := range e.Items {
		if size >= pageSize {
			break
		}
		id := store.SetID{Name: c.Key.Name, Type: c.Key.Type}
		ok, err := r.sees(zone, viewName, id)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		d, err := s.currentSet(r, zone, viewName, id)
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
		conflicts = append(conflicts, view{c.Index, relativeText(c.Key.Name, zone), c.Key.Type.String(), current})
	}
	p := newProblem("version_conflict", "Some sets changed after they were read. Nothing was written.")
	p.extra = map[string]any{"conflicts": conflicts}
	return p
}

func (s *Server) viewResult(r *request, zone dns.Name, viewName string, result store.Result, warnings []finding, userEditCount int) (*editResult, error) {
	if slices.ContainsFunc(result.Problems, func(e *store.ItemError) bool { return !ofZone(e.Err) }) {
		return nil, r.refusal(zone, viewName, result.Problems, true, userEditCount)
	}
	out := &editResult{Changes: []*changeView{}, Problems: []finding{}, ContentVersion: result.Version.String()}
	if !result.Version.IsZero() {
		batch := result.Version.String()
		out.Batch = &batch
	} else if z, ok := s.Store.ZoneInfo(store.ZoneKey(zone)); ok {
		out.ContentVersion = z.Newest.String()
	} else {
		return nil, notFound()
	}
	for _, c := range result.Changes {
		if !c.Key.Zone.Equal(zone) {
			continue
		}
		if c.Key.Kind == store.KindRRset {
			id := store.SetID{Name: c.Key.Name.Lower(), Type: c.Key.Type}
			if ok, err := r.sees(zone, c.Key.View, id); err != nil && out.Batch == nil {
				return nil, err
			} else if !ok {
				continue
			}
		}
		out.Changes = append(out.Changes, viewChange(store.HistoryChange{Change: c}))
	}
	for _, e := range result.Problems {
		if otherZone(e.Key, zone) {
			continue
		}
		out.Problems = append(out.Problems, r.findingOf(zone, viewName, e, true, userEditCount))
		if len(out.Problems) == maxFindings {
			break
		}
	}
	for i := range result.Warnings {
		w := &result.Warnings[i]
		if !w.Zone.Zone.Equal(zone) {
			continue
		}
		id := store.SetID{Name: w.Name.Lower(), Type: w.Type}
		if ok, err := r.sees(zone, w.Zone.View, id); err != nil && out.Batch == nil {
			return nil, err
		} else if ok {
			warnings = append(warnings, finding{Detail: problemText(&w.Problem)}.about(id, zone))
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

func ofZone(err error) bool {
	if _, ok := errors.AsType[*dns.Problem](err); ok {
		return true
	}
	return slices.ContainsFunc([]error{store.ErrZoneNeeds, dns.ErrSOAPlace, dns.ErrApexCNAME}, func(of error) bool { return errors.Is(err, of) })
}

func (r *request) refusal(zone dns.Name, viewName string, items []*store.ItemError, list bool, userEditCount int) error {
	code := "invalid_zone"
	findings := make([]finding, len(items))
	for i, e := range items {
		if errors.Is(e.Err, store.ErrNoOwner) {
			return notFound()
		}
		findings[i] = r.findingOf(zone, viewName, e, list, userEditCount)
		if !ofZone(e.Err) {
			code = "invalid_request"
		}
	}
	return invalid(code, findings...)
}

func otherZone(key store.Key, zone dns.Name) bool {
	return (key.Kind != "" || !key.Zone.IsRoot()) && !key.Zone.Equal(zone)
}

func (r *request) findingOf(zone dns.Name, viewName string, e *store.ItemError, list bool, userEditCount int) finding {
	if otherZone(e.Key, zone) {
		return finding{Detail: "The change would affect another zone."}
	}
	f := finding{Detail: detailOf(e)}
	p, ofSet := errors.AsType[*dns.Problem](e.Err)
	hidden := false
	keyHidden := false
	v := e.Key.View
	if v == "" {
		v = viewName
	}
	if e.Key.Kind == store.KindRRset {
		if ok, err := r.sees(zone, v, store.SetID{Name: e.Key.Name.Lower(), Type: e.Key.Type}); err != nil || !ok {
			hidden = true
			keyHidden = true
			f.Detail = "The change would make wrong another set of the zone, which this token does not see."
		}
	}
	if !hidden && ofSet && (!errors.Is(p, dns.ErrCNAMEAlone) || !p.Name.Equal(e.Key.Name)) {
		if ok, err := r.sees(zone, v, store.SetID{Name: p.Name.Lower(), Type: p.Type}); err != nil || !ok {
			hidden = true
			f.Detail = "The change would make wrong another set of the zone, which this token does not see."
		}
	}
	extra := e.Index >= 0 && userEditCount >= 0 && e.Index >= userEditCount
	if !keyHidden && (!hidden || !extra) {
		if field := strings.Replace(e.Field, "value", "records", 1); slices.Contains([]string{"records", "name", "type", "disabled", "comment", "expires_at", "auto_hints", "sync_ptr", "weights"}, field) {
			f.Field = &field
		}
	}
	if e.Index < 0 {
		if ofSet && !hidden {
			f.Detail = problemText(p)
			return f.about(store.SetID{Name: p.Name.Lower(), Type: p.Type}, zone)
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
		f = f.about(store.SetID{Name: e.Key.Name, Type: e.Key.Type}, zone)
	}
	return f
}

func detailOf(e *store.ItemError) string {
	p, ok := e.Err.(*dns.Problem) //nolint:errorlint // wrapped errors carry their own context text
	switch {
	case !ok:
		return cut(sentence(e.Err))
	case p.Name.Equal(e.Key.Name) && (p.Type == e.Key.Type || errors.Is(p, dns.ErrCNAMEAlone)):
		return problemText(p)
	}
	return cut("In the " + p.Type.String() + " records of " + nameText(p.Name) + ": " + reasonOf(p) + ".")
}

func problemText(p *dns.Problem) string {
	return cut(sentence(errors.New(reasonOf(p))))
}

func reasonOf(p *dns.Problem) string {
	if p.Field == "" {
		return p.Err.Error()
	}
	return p.Field + " " + nameText(p.Target) + ": " + p.Err.Error()
}

func cut(text string) string {
	const limit = 2000
	if utf8.RuneCountInString(text) <= limit {
		return text
	}
	return string([]rune(text)[:limit-3]) + "..."
}
