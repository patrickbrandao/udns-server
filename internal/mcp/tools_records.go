package mcp

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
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
	Active         bool      `json:"active"`
	Editable       bool      `json:"editable"`
	InactiveReason *string   `json:"inactive_reason"`
	SupersededBy   []string  `json:"superseded_by"`
	Supersedes     []string  `json:"supersedes"`
	UpdatedAt      time.Time `json:"updated_at"`
	UpdatedBy      *string   `json:"updated_by"`
	Version        string    `json:"version"`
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
		Name:         relativeText(d.Key.Name, d.Key.Zone),
		Type:         d.Key.Type.String(),
		valueView:    *viewValue(d.Key.Type, d.Value),
		Active:       d.Active,
		Editable:     d.Key.Type.Editable(),
		SupersededBy: typeTexts(d.SupersededBy),
		Supersedes:   typeTexts(d.Supersedes),
		UpdatedAt:    instantOf(d.Version),
		Version:      d.Version.String(),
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

func (r *request) allow(zone dns.Name, action auth.Action, id store.SetID) error {
	err := r.caller.Check(r, auth.Request{Action: action, Zone: zone, Name: id.Name, Type: id.Type})
	if errors.Is(err, auth.ErrForbidden) && r.identity.ACMEOnly {
		return newProblem("credential_not_accepted", "This token is only for the TXT records of ACME challenges, below the name that it has.")
	}
	return err
}

func (r *request) sees(zone dns.Name, id store.SetID) (bool, error) {
	if !r.identity.ACMEOnly {
		return true, nil
	}
	if !id.IsChallenge() {
		return false, nil
	}
	err := r.caller.Check(r, auth.Request{Action: auth.ReadRecords, Zone: zone, Name: id.Name, Type: id.Type})
	if errors.Is(err, auth.ErrForbidden) {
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

func (r *request) pick(zone dns.Name, z store.ZoneInfo, after store.SetID, f setFilter, limit int) (out []store.SetID, err error) {
	if f.name != nil && after.Name.Compare(*f.name) < 0 {
		after = store.SetID{Name: *f.name}
	}
	var text []byte
	for id, active := range z.SetsAfter(after) {
		if text = text[:0]; f.search != "" {
			text = appendRelative(text, id.Name, zone)
		}
		switch {
		case f.name != nil && !id.Name.Equal(*f.name):
			return out, nil
		case f.typ != 0 && id.Type != f.typ, f.active != nil && active != *f.active,
			f.search != "" && !bytes.Contains(text, []byte(f.search)):
			continue
		}
		if ok, err := r.sees(zone, id); err != nil {
			return nil, err
		} else if !ok {
			continue
		}
		if out = append(out, id); len(out) == limit {
			break
		}
	}
	return out, nil
}

func (s *Server) toolListRecords(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone := f.text("zone", maxNameText)
	rawName, hasName := f.optionalText("name", maxNameText)
	rawType, hasType := f.optionalText("type", 16)
	rawSearch, hasSearch := f.optionalText("search", 255)
	if hasSearch && rawSearch == "" {
		f.fail("search", "Must have from 1 to 255 characters.")
	}
	active := f.optionalBool("active")
	cursorStr, _ := f.optionalText("cursor", 1024)
	limit := f.optionalIntRange("limit", 1, maxPage, defaultPage)
	if err := f.done(); err != nil {
		return nil, err
	}

	zone, role, err := s.findZone(r, rawZone, auth.Viewer)
	if err != nil {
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
	mark := listMark("list_records", nameText(zone), rawName, rawType, filter.search, activeMark)
	last, err := decodeCursor(mark, cursorStr)
	if err != nil {
		return nil, err
	}
	var after store.SetID
	if last != "" {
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

	z, ok := s.Store.ZoneInfo(store.ZoneKey(zone))
	if !ok {
		return nil, notFound()
	}
	ids, err := r.pick(zone, z, after, filter, limit+1)
	if err != nil {
		return nil, err
	}
	more := len(ids) > limit
	ids = ids[:min(len(ids), limit)]

	out, size := page{Items: []json.RawMessage{}}, 0
	for len(ids) > 0 && size < pageSize {
		details, read, err := s.Store.SetDetails(r, store.ZoneKey(zone), ids, min(detailsChunk, pageSize-size))
		if err != nil {
			return nil, err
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
	if more || len(ids) > 0 {
		next := encodeCursor(mark, setKey(after))
		out.NextCursor = &next
	}
	return out, nil
}

func (s *Server) currentSet(r *request, zone dns.Name, id store.SetID) (*store.SetDetails, error) {
	details, _, err := s.Store.SetDetails(r, store.ZoneKey(zone), []store.SetID{id}, 1)
	if err != nil || len(details) == 0 {
		return nil, err
	}
	return &details[0], nil
}

func readSet(f *form, id store.SetID, zone dns.Name) (store.Value, []string) {
	ttl := f.integer("ttl", dns.MaxTTL, newTTL)
	texts := f.texts("records", maxRecords)
	switch {
	case len(f.findings) > 0 || id.Type == 0:
		return store.Value{}, nil
	case !id.Type.Editable():
		f.fail("type", "%s", sentence(store.ErrNotEditable))
		return store.Value{}, nil
	}
	set, err := dns.ParseRRset(id.Name, id.Type, ttl, texts, zone)
	if err != nil {
		f.fail("records", "%s", cut(sentence(err)))
		return store.Value{}, nil
	}
	var warnings []string
	if slices.ContainsFunc(texts, func(text string) bool { return becameStrings(id.Type, text, zone) }) {
		warnings = append(warnings, "Without quotes, the value became several strings, which are read together without spaces.")
	}
	return store.Value{RRset: &set}, warnings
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
	dryRunPtr := f.optionalBool("dry_run")
	dryRun := dryRunPtr != nil && *dryRunPtr
	changesForms := f.objects("changes", maxBatch)

	// Check zone access and editor role before returning argument details about the zone.
	if rawZone == "" && len(f.findings) > 0 {
		return nil, f.done()
	}
	zone, role, err := s.findZone(r, rawZone, auth.Editor)
	if err != nil {
		return nil, err
	}
	if zi, ok := s.Store.ZoneInfo(store.ZoneKey(zone)); ok && zi.Kind.IsSecondary() {
		return nil, newProblem("zone_read_only", "This secondary zone is read-only and cannot be edited directly.")
	}

	var free func()
	zone, _, free, err = s.hold(r, rawZone, auth.Editor, zone, role)
	if err != nil {
		return nil, err
	}
	defer free()

	var items []store.EditItem
	var warnings []finding
	for i, change := range changesForms {
		op := change.word("op", "put", "delete")
		id := readSetID(change, zone)
		// Enforce ACME scope immediately when a valid set target is outside scope.
		if id.Type != 0 {
			if err := r.allow(zone, auth.EditRecords, id); err != nil {
				return nil, err
			}
		}
		var item store.EditItem
		var notes []string
		change.known["version"] = true
		switch op {
		case "put":
			if change.orNull("version", func() { item.Base = change.version("version") }) {
				item.Base = store.Version{}
			}
			item.Value, notes = readSet(change, id, zone)
		case "delete":
			item.Base = change.version("version")
		default:
			change.known["ttl"], change.known["records"] = true, true
		}
		item.Key = store.RRsetKey(zone, id.Name, id.Type)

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

	for _, item := range items {
		if err := r.allow(zone, auth.EditRecords, store.SetID{Name: item.Key.Name, Type: item.Key.Type}); err != nil {
			return nil, err
		}
	}

	edit := r.caller.Edit(items...)
	var result store.Result
	if dryRun {
		result, err = s.Store.Preview(r, edit)
	} else {
		result, err = s.Store.Commit(r, edit)
	}
	if errors.Is(err, auth.ErrForbidden) && r.identity.ACMEOnly {
		return nil, newProblem("credential_not_accepted", "This token is only for the TXT records of ACME challenges, below the name that it has.")
	}
	if e, ok := errors.AsType[*store.ConflictError](err); ok {
		return nil, s.batchConflict(r, zone, e)
	}
	if e, ok := errors.AsType[*store.InvalidError](err); ok {
		return nil, r.refusal(zone, e.Items, true)
	}
	if err != nil {
		return nil, err
	}
	return s.viewResult(r, zone, result, warnings)
}

func (s *Server) batchConflict(r *request, zone dns.Name, e *store.ConflictError) error {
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
		ok, err := r.sees(zone, id)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		d, err := s.currentSet(r, zone, id)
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

func (s *Server) viewResult(r *request, zone dns.Name, result store.Result, warnings []finding) (*editResult, error) {
	if slices.ContainsFunc(result.Problems, func(e *store.ItemError) bool { return !ofZone(e.Err) }) {
		return nil, r.refusal(zone, result.Problems, true)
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
		out.Changes = append(out.Changes, viewChange(store.HistoryChange{Change: c}))
	}
	for _, e := range result.Problems[:min(len(result.Problems), maxFindings)] {
		out.Problems = append(out.Problems, r.findingOf(zone, e, true))
	}
	for i := range result.Warnings {
		w := &result.Warnings[i]
		id := store.SetID{Name: w.Name.Lower(), Type: w.Type}
		if ok, err := r.sees(zone, id); err != nil && out.Batch == nil {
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

func (r *request) refusal(zone dns.Name, items []*store.ItemError, list bool) error {
	code := "invalid_zone"
	findings := make([]finding, len(items))
	for i, e := range items {
		if errors.Is(e.Err, store.ErrNoOwner) {
			return notFound()
		}
		findings[i] = r.findingOf(zone, e, list)
		if !ofZone(e.Err) {
			code = "invalid_request"
		}
	}
	return invalid(code, findings...)
}

func (r *request) findingOf(zone dns.Name, e *store.ItemError, list bool) finding {
	f := finding{Detail: detailOf(e)}
	p, ofSet := errors.AsType[*dns.Problem](e.Err)
	hidden := false
	if ofSet && (!errors.Is(p, dns.ErrCNAMEAlone) || !p.Name.Equal(e.Key.Name)) {
		if ok, err := r.sees(zone, store.SetID{Name: p.Name.Lower(), Type: p.Type}); err != nil || !ok {
			hidden = true
			f.Detail = "The change would make wrong another set of the zone, which this token does not see."
		}
	}
	if field := strings.Replace(e.Field, "value", "records", 1); slices.Contains([]string{"records", "name", "type"}, field) {
		f.Field = &field
	}
	if e.Index < 0 {
		if ofSet && !hidden {
			f.Detail = problemText(p)
			return f.about(store.SetID{Name: p.Name.Lower(), Type: p.Type}, zone)
		}
		return f
	}
	if list {
		f.Index = &e.Index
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
