package dns

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

// ImportFormat identifies the source format of an imported zone (D-0055).
type ImportFormat string

const (
	FormatAuto       ImportFormat = "auto"
	FormatBIND       ImportFormat = "bind"
	FormatRoute53    ImportFormat = "route53"
	FormatCloudflare ImportFormat = "cloudflare"
	FormatGCP        ImportFormat = "gcp"
	FormatAzure      ImportFormat = "azure"
	FormatTechnitium ImportFormat = "technitium"
)

const (
	// ImportGenerateDynamic imports BIND $GENERATE directives as dynamic rules without expanding (default).
	ImportGenerateDynamic = "dynamic"
	// ImportGenerateExpand expands BIND $GENERATE directives into static RRsets up to MaxExpand.
	ImportGenerateExpand = "expand"
)

var (
	ErrIncludeForbidden      = errors.New("$INCLUDE directive is forbidden for security")
	ErrUnknownFormat         = errors.New("unsupported zone import format")
	ErrInvalidGenerateOption = errors.New("invalid generate_mode option (expected dynamic or expand)")
)

// ImportOptions controls zone import behavior, including BIND $GENERATE handling (specs/023).
type ImportOptions struct {
	Format       ImportFormat
	GenerateMode string // "dynamic" (default) | "expand"
	MaxExpand    int    // maximum total records expanded in "expand" mode (default 4096)
}

// ImportedRRset is one RRset extracted by ImportZone, together with optional metadata.
type ImportedRRset struct {
	RRset    RRset
	Disabled bool
	Comment  string
}

// ImportedGenerateRule is a BIND $GENERATE directive extracted in dynamic import mode.
type ImportedGenerateRule struct {
	Line     int
	Raw      string
	Origin   Name
	Spec     GenerateRuleSpec
	Disabled bool
	Comment  string
}

// ImportWarning describes a non-fatal conversion or skipped proprietary feature during import.
type ImportWarning struct {
	Line    int    `json:"line,omitempty"`
	Name    string `json:"name,omitempty"`
	Type    string `json:"type,omitempty"`
	Message string `json:"message"`
}

// ImportResult is the output of ImportZone (used for both dry_run preview and actual apply).
type ImportResult struct {
	Format        ImportFormat
	RRsets        []ImportedRRset
	GenerateRules []ImportedGenerateRule
	Warnings      []ImportWarning
	Skipped       int
}

// ImportZone parses zone data in BIND RFC 1035 or native cloud JSON formats (AWS Route 53,
// Cloudflare, Google Cloud DNS, Azure DNS, Technitium), auto-detecting the format when
// format is "" or FormatAuto (D-0055). BIND $GENERATE directives default to dynamic mode.
func ImportZone(origin Name, data []byte, format ImportFormat) (*ImportResult, error) {
	return ImportZoneWithOptions(origin, data, ImportOptions{
		Format:       format,
		GenerateMode: ImportGenerateDynamic,
		MaxExpand:    DefaultGenerateMaxExpand,
	})
}

// ImportZoneWithOptions parses zone data with explicit import options (including BIND $GENERATE
// dynamic vs expand mode, specs/023 section 4.B).
func ImportZoneWithOptions(origin Name, data []byte, opts ImportOptions) (*ImportResult, error) {
	format := opts.Format
	if format == "" {
		format = FormatAuto
	}
	genMode := opts.GenerateMode
	if genMode == "" {
		genMode = ImportGenerateDynamic
	}
	if genMode != ImportGenerateDynamic && genMode != ImportGenerateExpand {
		return nil, ErrInvalidGenerateOption
	}
	maxExpand := opts.MaxExpand
	if maxExpand <= 0 {
		maxExpand = DefaultGenerateMaxExpand
	}

	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return &ImportResult{Format: format}, nil
	}
	if format == FormatAuto {
		format = detectImportFormat(trimmed)
	}
	switch format {
	case FormatBIND:
		return importBIND(origin, trimmed, genMode, maxExpand)
	case FormatRoute53:
		return importRoute53(origin, trimmed)
	case FormatCloudflare:
		return importCloudflare(origin, trimmed)
	case FormatGCP:
		return importGCP(origin, trimmed)
	case FormatAzure:
		return importAzure(origin, trimmed)
	case FormatTechnitium:
		return importTechnitium(origin, trimmed)
	default:
		return nil, ErrUnknownFormat
	}
}

func detectImportFormat(b []byte) ImportFormat {
	if len(b) == 0 || (b[0] != '{' && b[0] != '[') {
		return FormatBIND
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(b, &obj); err == nil {
		if _, ok := obj["ResourceRecordSets"]; ok {
			return FormatRoute53
		}
		if _, ok := obj["rrsets"]; ok {
			return FormatGCP
		}
		if _, ok := obj["value"]; ok {
			return FormatAzure
		}
		if _, ok := obj["response"]; ok {
			return FormatTechnitium
		}
		if _, ok := obj["records"]; ok {
			return FormatTechnitium
		}
		if _, ok := obj["result"]; ok {
			return FormatCloudflare
		}
	}
	var arr []map[string]json.RawMessage
	if err := json.Unmarshal(b, &arr); err == nil && len(arr) > 0 {
		first := arr[0]
		if _, ok := first["rrdatas"]; ok {
			return FormatGCP
		}
		if _, ok := first["properties"]; ok {
			return FormatAzure
		}
		if _, ok := first["rData"]; ok {
			return FormatTechnitium
		}
		if _, ok := first["content"]; ok {
			return FormatCloudflare
		}
	}
	return FormatBIND
}

type rrsetKey struct {
	owner string
	typ   Type
}

type rrsetAccumulator struct {
	origin        Name
	order         []rrsetKey
	byKey         map[rrsetKey]*accEntry
	generateRules []ImportedGenerateRule
	warnings      []ImportWarning
	skipped       int
}

type accEntry struct {
	name     Name
	typ      Type
	ttl      uint32
	records  [][]byte
	seen     map[string]struct{}
	disabled bool
	comment  string
}

func newAcc(origin Name) *rrsetAccumulator {
	return &rrsetAccumulator{origin: origin, byKey: map[rrsetKey]*accEntry{}}
}

func (a *rrsetAccumulator) addText(line int, owner Name, typName string, ttl uint32, rdataText string, disabled bool, comment string) error {
	return a.addTextWithOrigin(line, owner, a.origin, typName, ttl, rdataText, disabled, comment)
}

func (a *rrsetAccumulator) addTextWithOrigin(line int, owner, rdataOrigin Name, typName string, ttl uint32, rdataText string, disabled bool, comment string) error {
	up := strings.ToUpper(strings.TrimSpace(typName))
	switch up {
	case "ALIAS", "ANAME", "APP", "FWD":
		a.skipped++
		a.warnings = append(a.warnings, ImportWarning{
			Line: line, Name: owner.String(), Type: up,
			Message: "proprietary record type skipped; udns-server is purely authoritative (D-0003)",
		})
		return nil
	case "SPF":
		a.warnings = append(a.warnings, ImportWarning{
			Line: line, Name: owner.String(), Type: "SPF",
			Message: "obsolete SPF record (RFC 7208) converted to TXT",
		})
		up = "TXT"
	}
	typ, err := ParseType(up)
	if err != nil {
		a.skipped++
		a.warnings = append(a.warnings, ImportWarning{
			Line: line, Name: owner.String(), Type: up,
			Message: "unknown record type skipped",
		})
		return nil //nolint:nilerr // unknown record types are skipped with an explicit warning (D-0055)
	}
	if typ == TypeRRSIG || typ == TypeNSEC || typ == TypeNSEC3 || typ == TypeNSEC3PARAM || typ == TypeDNSKEY {
		a.skipped++
		a.warnings = append(a.warnings, ImportWarning{
			Line: line, Name: owner.String(), Type: typ.String(),
			Message: "server-managed DNSSEC record skipped; enable DNSSEC on the zone after import",
		})
		return nil
	}
	if !typ.Editable() {
		a.skipped++
		a.warnings = append(a.warnings, ImportWarning{
			Line: line, Name: owner.String(), Type: typ.String(),
			Message: "obsolete or non-editable record type skipped (D-0054)",
		})
		return nil
	}
	if !owner.IsSubdomainOf(a.origin) {
		a.skipped++
		a.warnings = append(a.warnings, ImportWarning{
			Line: line, Name: owner.String(), Type: typ.String(),
			Message: "record outside zone origin skipped",
		})
		return nil
	}
	wire, err := ParseData(typ, rdataText, rdataOrigin)
	if err != nil {
		return fmt.Errorf("line %d (%s %s): %w", line, owner.String(), typ.String(), err)
	}
	k := rrsetKey{owner: owner.Lower().String(), typ: typ}
	ent, ok := a.byKey[k]
	if !ok {
		ent = &accEntry{
			name:     owner,
			typ:      typ,
			ttl:      ttl,
			seen:     make(map[string]struct{}, 1),
			disabled: disabled,
			comment:  comment,
		}
		a.byKey[k] = ent
		a.order = append(a.order, k)
	} else {
		if comment != "" && ent.comment == "" {
			ent.comment = comment
		}
		if !disabled {
			ent.disabled = false
		}
	}
	// Deduplicate canonically equivalent records in O(1) (RFC 4034 §6.2).
	canon := string(AppendCanonicalData(nil, typ, wire))
	if _, dup := ent.seen[canon]; !dup {
		ent.seen[canon] = struct{}{}
		ent.records = append(ent.records, wire)
	}
	return nil
}

func (a *rrsetAccumulator) addWireRRset(rr RRset, disabled bool, comment string) {
	k := rrsetKey{owner: rr.Name.Lower().String(), typ: rr.Type}
	ent, ok := a.byKey[k]
	if !ok {
		ent = &accEntry{
			name:     rr.Name,
			typ:      rr.Type,
			ttl:      rr.TTL,
			seen:     make(map[string]struct{}, len(rr.data)),
			disabled: disabled,
			comment:  comment,
		}
		a.byKey[k] = ent
		a.order = append(a.order, k)
	} else {
		if comment != "" && ent.comment == "" {
			ent.comment = comment
		}
		if !disabled {
			ent.disabled = false
		}
	}
	for _, wire := range rr.data {
		canon := string(AppendCanonicalData(nil, rr.Type, wire))
		if _, dup := ent.seen[canon]; !dup {
			ent.seen[canon] = struct{}{}
			ent.records = append(ent.records, wire)
		}
	}
}

func (a *rrsetAccumulator) finish(format ImportFormat) (*ImportResult, error) {
	out := &ImportResult{
		Format:        format,
		GenerateRules: a.generateRules,
		Warnings:      a.warnings,
		Skipped:       a.skipped,
	}
	for _, k := range a.order {
		ent := a.byKey[k]
		if (ent.typ == TypeSOA || ent.typ == TypeCNAME || ent.typ == TypeDNAME) && len(ent.records) > 1 {
			ent.records = ent.records[:1]
		}
		rrset, err := NewRRset(ent.name, ent.typ, ent.ttl, ent.records)
		if err != nil {
			return nil, fmt.Errorf("%s %s: %w", ent.name.String(), ent.typ.String(), err)
		}
		out.RRsets = append(out.RRsets, ImportedRRset{
			RRset:    rrset,
			Disabled: ent.disabled,
			Comment:  ent.comment,
		})
	}
	return out, nil
}

// --- BIND Zone File (RFC 1035) ---

func importBIND(zoneOrigin Name, data []byte, genMode string, maxExpand int) (*ImportResult, error) {
	acc := newAcc(zoneOrigin)
	origin := zoneOrigin
	defaultTTL := uint32(3600)
	hasDefaultTTL := false
	lastOwner := zoneOrigin
	expandedTotal := 0

	lines := joinBINDLines(string(data))
	for _, bl := range lines {
		text := bl.text
		if strings.TrimSpace(text) == "" {
			continue
		}
		if strings.HasPrefix(text, "$") {
			fields := strings.Fields(text)
			switch strings.ToUpper(fields[0]) {
			case "$INCLUDE":
				return nil, ErrIncludeForbidden
			case "$ORIGIN":
				if len(fields) < 2 {
					return nil, fmt.Errorf("line %d: $ORIGIN requires a domain name", bl.line)
				}
				n, err := ParseRelativeName(fields[1], origin)
				if err != nil {
					return nil, fmt.Errorf("line %d: invalid $ORIGIN: %w", bl.line, err)
				}
				origin = n
				continue
			case "$TTL":
				if len(fields) < 2 {
					return nil, fmt.Errorf("line %d: $TTL requires a duration", bl.line)
				}
				ttl, err := parseBINDTTL(fields[1])
				if err != nil {
					return nil, fmt.Errorf("line %d: invalid $TTL: %w", bl.line, err)
				}
				defaultTTL = ttl
				hasDefaultTTL = true
				continue
			case "$GENERATE":
				spec, err := parseGenerateDirectiveWithDefault(text, origin, defaultTTL, hasDefaultTTL)
				if err != nil {
					return nil, fmt.Errorf("line %d: invalid $GENERATE: %w", bl.line, err)
				}
				spec = normalizeGenerateOrigin(spec, origin, zoneOrigin)
				compiled, err := CompileGenerateRule(zoneOrigin, spec)
				if err != nil {
					return nil, fmt.Errorf("line %d: invalid $GENERATE: %w", bl.line, err)
				}
				disabled, comment := parseBINDCommentMeta(bl.comment)
				if genMode == ImportGenerateExpand {
					remaining := maxExpand - expandedTotal
					if remaining <= 0 {
						return nil, fmt.Errorf("line %d: %w", bl.line, ErrGenerateExpandLimit)
					}
					sets, err := compiled.Expand(remaining, nil)
					if err != nil {
						return nil, fmt.Errorf("line %d: %w", bl.line, err)
					}
					for _, rr := range sets {
						expandedTotal += rr.Len()
						acc.addWireRRset(rr, disabled, comment)
					}
					continue
				}
				acc.generateRules = append(acc.generateRules, ImportedGenerateRule{
					Line:     bl.line,
					Raw:      strings.TrimSpace(text),
					Origin:   origin,
					Spec:     compiled.Spec(),
					Disabled: disabled,
					Comment:  comment,
				})
				continue
			default:
				acc.warnings = append(acc.warnings, ImportWarning{
					Line: bl.line, Message: "unknown directive " + fields[0] + " ignored",
				})
				continue
			}
		}

		// Parse owner (blank leading whitespace inherits lastOwner).
		var owner Name
		var rest string
		if text[0] == ' ' || text[0] == '\t' {
			owner = lastOwner
			rest = strings.TrimLeft(text, " \t")
		} else {
			tok, after := splitFirstToken(text)
			n, err := ParseRelativeName(tok, origin)
			if err != nil {
				return nil, fmt.Errorf("line %d: invalid owner name: %w", bl.line, err)
			}
			owner = n
			lastOwner = owner
			rest = after
		}

		// Parse optional TTL and optional Class (in either order) followed by Type.
		ttl := defaultTTL
		var typName string
		for {
			tok, after := splitFirstToken(rest)
			if tok == "" {
				return nil, fmt.Errorf("line %d: missing record type", bl.line)
			}
			rest = after
			up := strings.ToUpper(tok)
			if up == "IN" {
				continue
			}
			if up == "CH" || up == "HS" || up == "CS" {
				acc.skipped++
				acc.warnings = append(acc.warnings, ImportWarning{
					Line: bl.line, Name: owner.String(), Message: "non-IN class " + up + " skipped",
				})
				typName = ""
				break
			}
			if v, err := parseBINDTTL(tok); err == nil {
				ttl = v
				continue
			}
			typName = tok
			break
		}
		if typName == "" {
			continue
		}
		disabled, comment := parseBINDCommentMeta(bl.comment)
		if err := acc.addTextWithOrigin(bl.line, owner, origin, typName, ttl, strings.TrimSpace(rest), disabled, comment); err != nil {
			return nil, err
		}
	}
	return acc.finish(FormatBIND)
}

type bindLine struct {
	line    int
	text    string
	comment string
}

// joinBINDLines handles quotes, semicolons and multiline parentheses per RFC 1035 §5.1.
func joinBINDLines(src string) []bindLine {
	var out []bindLine
	rawLines := strings.Split(src, "\n")
	var cur strings.Builder
	var comment string
	startLine := 1
	parens := 0
	for i, raw := range rawLines {
		raw = strings.TrimRight(raw, "\r")
		if parens == 0 {
			startLine = i + 1
			comment = ""
		}
		inQuote := false
		escaped := false
		for j := 0; j < len(raw); j++ {
			c := raw[j]
			if escaped {
				cur.WriteByte(c)
				escaped = false
				continue
			}
			if c == '\\' {
				cur.WriteByte(c)
				escaped = true
				continue
			}
			if c == '"' {
				inQuote = !inQuote
				cur.WriteByte(c)
				continue
			}
			if !inQuote {
				if c == ';' {
					if comment == "" {
						comment = strings.TrimSpace(raw[j+1:])
					}
					break
				}
				if c == '(' {
					parens++
					cur.WriteByte(' ')
					continue
				}
				if c == ')' {
					if parens > 0 {
						parens--
					}
					cur.WriteByte(' ')
					continue
				}
			}
			cur.WriteByte(c)
		}
		if parens > 0 {
			cur.WriteByte(' ')
			continue
		}
		s := cur.String()
		cur.Reset()
		if strings.TrimSpace(s) != "" {
			out = append(out, bindLine{line: startLine, text: s, comment: comment})
		}
	}
	if cur.Len() > 0 && strings.TrimSpace(cur.String()) != "" {
		out = append(out, bindLine{line: startLine, text: cur.String(), comment: comment})
	}
	return out
}

func splitFirstToken(s string) (tok, rest string) {
	s = strings.TrimLeft(s, " \t")
	i := strings.IndexAny(s, " \t")
	if i < 0 {
		return s, ""
	}
	return s[:i], strings.TrimLeft(s[i+1:], " \t")
}

func parseBINDTTL(s string) (uint32, error) {
	if s == "" {
		return 0, ErrTTL
	}
	if v, err := strconv.ParseUint(s, 10, 32); err == nil {
		if v > MaxTTL {
			return 0, ErrTTL
		}
		return uint32(v), nil
	}
	var total uint64
	var num uint64
	hasDigit := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			d := uint64(c - '0')
			if num > (MaxTTL-d)/10 {
				return 0, ErrTTL
			}
			num = num*10 + d
			hasDigit = true
			continue
		}
		if !hasDigit {
			return 0, ErrTTL
		}
		var mult uint64
		switch c {
		case 's', 'S':
			mult = 1
		case 'm', 'M':
			mult = 60
		case 'h', 'H':
			mult = 3600
		case 'd', 'D':
			mult = 86400
		case 'w', 'W':
			mult = 604800
		default:
			return 0, ErrTTL
		}
		if num > MaxTTL/mult {
			return 0, ErrTTL
		}
		part := num * mult
		if total > MaxTTL-part {
			return 0, ErrTTL
		}
		total += part
		num = 0
		hasDigit = false
	}
	if hasDigit {
		if total > MaxTTL-num {
			return 0, ErrTTL
		}
		total += num
	}
	return uint32(total & 0x7fffffff), nil
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		b[i] = lower(c)
	}
	return string(b)
}

func findCommentMetaTag(low string) int {
	const tag = "comment:"
	for off := 0; off < len(low); {
		idx := strings.Index(low[off:], tag)
		if idx < 0 {
			return -1
		}
		pos := off + idx
		if pos == 0 || low[pos-1] == ' ' || low[pos-1] == '\t' || low[pos-1] == ';' {
			return pos
		}
		off = pos + len(tag)
	}
	return -1
}

func isMetaKey(k string) bool {
	for i := range len(k) {
		c := k[i]
		if (c >= 'a' && c <= 'z') || (i > 0 && ((c >= '0' && c <= '9') || c == '_' || c == '-')) {
			continue
		}
		return false
	}
	return len(k) > 0
}

func isAllMetaTokens(s string) bool {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return false
	}
	for _, f := range fields {
		f = strings.TrimRight(f, ";,")
		k, v, ok := strings.Cut(f, "=")
		if !ok || k == "" || v == "" || !isMetaKey(k) {
			return false
		}
	}
	return true
}

func parseBINDCommentMeta(comment string) (disabled bool, text string) {
	trimmed := strings.TrimSpace(comment)
	if trimmed == "" {
		return false, ""
	}
	low := asciiLower(trimmed)
	prefix := low
	if idx := findCommentMetaTag(low); idx >= 0 {
		prefix = low[:idx]
		text = strings.TrimSpace(trimmed[idx+len("comment:"):])
	}
	if semi := strings.IndexByte(prefix, ';'); semi >= 0 {
		if strings.TrimSpace(prefix[:semi]) == "disabled" {
			if text == "" {
				if rest := strings.TrimSpace(trimmed[semi+1 : len(prefix)]); rest != "" && !isAllMetaTokens(asciiLower(rest)) {
					text = rest
				}
			}
			return true, text
		}
		return false, text
	}
	p := strings.TrimSpace(prefix)
	if p == "disabled" {
		return true, text
	}
	if rest, ok := strings.CutPrefix(p, "disabled"); ok && (rest[0] == ' ' || rest[0] == '\t') {
		if isAllMetaTokens(rest) {
			return true, text
		}
	}
	return false, text
}

// --- AWS Route 53 JSON ---

func importRoute53(origin Name, data []byte) (*ImportResult, error) {
	var doc struct {
		ResourceRecordSets []struct {
			Name            string `json:"Name"`
			Type            string `json:"Type"`
			TTL             uint32 `json:"TTL"`
			Weight          *int   `json:"Weight"`
			Failover        string `json:"Failover"`
			HealthCheckID   string `json:"HealthCheckId"`
			Region          string `json:"Region"`
			AliasTarget     any    `json:"AliasTarget"`
			ResourceRecords []struct {
				Value string `json:"Value"`
			} `json:"ResourceRecords"`
		} `json:"ResourceRecordSets"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("invalid Route 53 JSON: %w", err)
	}
	acc := newAcc(origin)
	for i, rr := range doc.ResourceRecordSets {
		owner, err := ParseRelativeName(rr.Name, origin)
		if err != nil {
			return nil, fmt.Errorf("item %d: invalid name %q: %w", i+1, rr.Name, err)
		}
		if rr.AliasTarget != nil {
			acc.skipped++
			acc.warnings = append(acc.warnings, ImportWarning{
				Line: i + 1, Name: owner.String(), Type: rr.Type,
				Message: "AWS Route 53 AliasTarget skipped; udns-server is purely authoritative (D-0003)",
			})
			continue
		}
		if rr.Failover != "" || rr.HealthCheckID != "" {
			acc.warnings = append(acc.warnings, ImportWarning{
				Line: i + 1, Name: owner.String(), Type: rr.Type,
				Message: "Route 53 failover/health-check policy ignored (out of scope per D-0003); record values imported",
			})
		}
		if rr.Region != "" {
			acc.warnings = append(acc.warnings, ImportWarning{
				Line: i + 1, Name: owner.String(), Type: rr.Type,
				Message: "Route 53 latency/region policy ignored (out of scope per 017); record values imported",
			})
		}
		ttl := rr.TTL
		if ttl == 0 {
			ttl = 300
		}
		for _, rec := range rr.ResourceRecords {
			if err := acc.addText(i+1, owner, rr.Type, ttl, rec.Value, false, ""); err != nil {
				return nil, err
			}
		}
	}
	return acc.finish(FormatRoute53)
}

func parseFQDNOrRelative(raw string, origin Name) (Name, error) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "@" {
		return origin, nil
	}
	if !strings.HasSuffix(s, ".") {
		origNoDot := strings.TrimSuffix(origin.Lower().String(), ".")
		low := strings.ToLower(s)
		if low == origNoDot || strings.HasSuffix(low, "."+origNoDot) {
			s += "."
		}
	}
	return ParseRelativeName(s, origin)
}

// ensureFQDN appends a trailing dot to non-empty domain targets from native cloud JSON
// formats (Cloudflare, Azure, Technitium) where FQDNs are exported without a root dot.
func ensureFQDN(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || s == "@" || strings.HasSuffix(s, ".") {
		return s
	}
	return s + "."
}

// quoteSingleRFC1035 formats s as a single RFC 1035 quoted string using \DDD escapes.
func quoteSingleRFC1035(s string) string {
	return string(appendQuoted(make([]byte, 0, len(s)+2), s))
}

// quoteTXTRFC1035 formats s as one or more RFC 1035 quoted character-strings of at most
// 255 bytes each, using \DDD escapes for control and non-ASCII bytes.
func quoteTXTRFC1035(s string) string {
	if len(s) <= 255 {
		return quoteSingleRFC1035(s)
	}
	dst := make([]byte, 0, len(s)+2*(len(s)/255+1))
	for off := 0; off < len(s); off += 255 {
		if off > 0 {
			dst = append(dst, ' ')
		}
		end := min(off+255, len(s))
		dst = appendQuoted(dst, s[off:end])
	}
	return string(dst)
}

func decodeJSONWithNumbers(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("unexpected trailing JSON data")
		}
		return err
	}
	return nil
}

func jsonMapStr(m map[string]any, k string) string {
	if v, ok := m[k]; ok && v != nil {
		if n, isNum := v.(json.Number); isNum {
			return n.String()
		}
		return fmt.Sprint(v)
	}
	return ""
}

func formatCloudflareTXT(val string, origin Name) string {
	trimmed := strings.TrimSpace(val)
	if strings.HasPrefix(trimmed, `"`) {
		if _, err := ParseData(TypeTXT, trimmed, origin); err == nil {
			return trimmed
		}
		if inner, ok := unwrapSingleQuoted(trimmed); ok {
			if decoded, err := appendDecoded(nil, inner); err == nil {
				return quoteTXTRFC1035(string(decoded))
			}
			return quoteTXTRFC1035(inner)
		}
	}
	return quoteTXTRFC1035(val)
}

func unwrapSingleQuoted(s string) (string, bool) {
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return "", false
	}
	inner := s[1 : len(s)-1]
	for i := 0; i < len(inner); i++ {
		if inner[i] == '\\' {
			i++
			if i >= len(inner) {
				return "", false
			}
			continue
		}
		if inner[i] == '"' {
			return "", false
		}
	}
	return inner, true
}

// --- Cloudflare JSON ---

func importCloudflare(origin Name, data []byte) (*ImportResult, error) {
	type cfRecord struct {
		Name     string         `json:"name"`
		Type     string         `json:"type"`
		Content  string         `json:"content"`
		Data     map[string]any `json:"data"`
		TTL      uint32         `json:"ttl"`
		Priority *int           `json:"priority"`
		Proxied  bool           `json:"proxied"`
		Comment  string         `json:"comment"`
	}
	var records []cfRecord
	var wrapped struct {
		Result []cfRecord `json:"result"`
	}
	if err := decodeJSONWithNumbers(data, &wrapped); err == nil && wrapped.Result != nil {
		records = wrapped.Result
	} else if err := decodeJSONWithNumbers(data, &records); err != nil {
		return nil, fmt.Errorf("invalid Cloudflare JSON: %w", err)
	}
	acc := newAcc(origin)
	for i, rec := range records {
		owner, err := parseFQDNOrRelative(rec.Name, origin)
		if err != nil {
			return nil, fmt.Errorf("item %d: invalid name %q: %w", i+1, rec.Name, err)
		}
		if rec.Proxied {
			acc.warnings = append(acc.warnings, ImportWarning{
				Line: i + 1, Name: owner.String(), Type: rec.Type,
				Message: "Cloudflare proxy (orange cloud) is an HTTP CDN feature and was ignored; underlying DNS record imported",
			})
		}
		ttl := rec.TTL
		if ttl <= 1 {
			ttl = 300
		}
		val := rec.Content
		up := strings.ToUpper(strings.TrimSpace(rec.Type))
		switch up {
		case "CNAME", "NS", "PTR", "DNAME":
			val = ensureFQDN(val)
		case "MX":
			if fields := strings.Fields(val); len(fields) == 1 && rec.Priority != nil {
				val = strconv.Itoa(*rec.Priority) + " " + ensureFQDN(fields[0])
			} else if len(fields) == 2 {
				val = fields[0] + " " + ensureFQDN(fields[1])
			}
		case "SRV":
			if target := jsonMapStr(rec.Data, "target"); target != "" {
				prio := jsonMapStr(rec.Data, "priority")
				if prio == "" && rec.Priority != nil {
					prio = strconv.Itoa(*rec.Priority)
				}
				val = fmt.Sprintf("%s %s %s %s", prio, jsonMapStr(rec.Data, "weight"), jsonMapStr(rec.Data, "port"), ensureFQDN(target))
			} else if fields := strings.Fields(val); len(fields) == 4 {
				val = fmt.Sprintf("%s %s %s %s", fields[0], fields[1], fields[2], ensureFQDN(fields[3]))
			} else if len(fields) == 3 && rec.Priority != nil {
				val = fmt.Sprintf("%d %s %s %s", *rec.Priority, fields[0], fields[1], ensureFQDN(fields[2]))
			}
		case "SOA":
			if fields := strings.Fields(val); len(fields) == 7 {
				fields[0] = ensureFQDN(fields[0])
				fields[1] = ensureFQDN(fields[1])
				val = strings.Join(fields, " ")
			}
		case "TXT", "SPF":
			val = formatCloudflareTXT(val, origin)
		case "CAA":
			if tag := jsonMapStr(rec.Data, "tag"); tag != "" {
				val = fmt.Sprintf("%s %s %s", jsonMapStr(rec.Data, "flags"), tag, quoteSingleRFC1035(jsonMapStr(rec.Data, "value")))
			} else if _, err := ParseData(TypeCAA, val, origin); err != nil {
				flags, rest1 := splitFirstToken(val)
				tag, rest2 := splitFirstToken(rest1)
				rest2 = strings.TrimSpace(rest2)
				if flags != "" && tag != "" && rest2 != "" {
					if inner, ok := unwrapSingleQuoted(rest2); ok {
						if decoded, derr := appendDecoded(nil, inner); derr == nil {
							rest2 = string(decoded)
						} else {
							rest2 = inner
						}
					}
					val = fmt.Sprintf("%s %s %s", flags, tag, quoteSingleRFC1035(rest2))
				}
			}
		case "SVCB", "HTTPS":
			if target := jsonMapStr(rec.Data, "target"); target != "" {
				prio := jsonMapStr(rec.Data, "priority")
				if prio == "" && rec.Priority != nil {
					prio = strconv.Itoa(*rec.Priority)
				}
				if target != "." {
					target = ensureFQDN(target)
				}
				if params := strings.TrimSpace(jsonMapStr(rec.Data, "value")); params != "" {
					val = fmt.Sprintf("%s %s %s", prio, target, params)
				} else {
					val = fmt.Sprintf("%s %s", prio, target)
				}
			} else {
				prio, rest1 := splitFirstToken(val)
				target, rest2 := splitFirstToken(rest1)
				if prio != "" && target != "" {
					if target != "." {
						target = ensureFQDN(target)
					}
					if rest2 != "" {
						val = prio + " " + target + " " + rest2
					} else {
						val = prio + " " + target
					}
				}
			}
		}
		if err := acc.addText(i+1, owner, up, ttl, val, false, rec.Comment); err != nil {
			return nil, err
		}
	}
	return acc.finish(FormatCloudflare)
}

// --- Google Cloud DNS JSON ---

func importGCP(origin Name, data []byte) (*ImportResult, error) {
	type gcpRRset struct {
		Name          string   `json:"name"`
		Type          string   `json:"type"`
		TTL           uint32   `json:"ttl"`
		RRDatas       []string `json:"rrdatas"`
		RoutingPolicy any      `json:"routingPolicy"`
	}
	var rrsets []gcpRRset
	var wrapped struct {
		RRSets []gcpRRset `json:"rrsets"`
	}
	if err := json.Unmarshal(data, &wrapped); err == nil && wrapped.RRSets != nil {
		rrsets = wrapped.RRSets
	} else if err := json.Unmarshal(data, &rrsets); err != nil {
		return nil, fmt.Errorf("invalid Google Cloud DNS JSON: %w", err)
	}
	acc := newAcc(origin)
	for i, rr := range rrsets {
		owner, err := ParseRelativeName(rr.Name, origin)
		if err != nil {
			return nil, fmt.Errorf("item %d: invalid name %q: %w", i+1, rr.Name, err)
		}
		if rr.RoutingPolicy != nil {
			acc.warnings = append(acc.warnings, ImportWarning{
				Line: i + 1, Name: owner.String(), Type: rr.Type,
				Message: "Google Cloud DNS routingPolicy ignored; static rrdatas imported",
			})
		}
		ttl := rr.TTL
		if ttl == 0 {
			ttl = 300
		}
		for _, rd := range rr.RRDatas {
			if err := acc.addText(i+1, owner, rr.Type, ttl, rd, false, ""); err != nil {
				return nil, err
			}
		}
	}
	return acc.finish(FormatGCP)
}

// --- Azure DNS JSON ---

func importAzure(origin Name, data []byte) (*ImportResult, error) {
	type azureRR struct {
		Name       string `json:"name"`
		Type       string `json:"type"`
		Properties struct {
			TTL            uint32 `json:"TTL"`
			TargetResource *struct {
				ID string `json:"id"`
			} `json:"targetResource"`
			ARecords []struct {
				IPv4 string `json:"ipv4Address"`
			} `json:"ARecords"`
			AAAARecords []struct {
				IPv6 string `json:"ipv6Address"`
			} `json:"AAAARecords"`
			CnameRecord *struct {
				Cname string `json:"cname"`
			} `json:"CNAMERecord"`
			MxRecords []struct {
				Preference int    `json:"preference"`
				Exchange   string `json:"exchange"`
			} `json:"MXRecords"`
			TxtRecords []struct {
				Value []string `json:"value"`
			} `json:"TXTRecords"`
			NsRecords []struct {
				Nsdname string `json:"nsdname"`
			} `json:"NSRecords"`
			PtrRecords []struct {
				Ptrdname string `json:"ptrdname"`
			} `json:"PTRRecords"`
			SrvRecords []struct {
				Priority int    `json:"priority"`
				Weight   int    `json:"weight"`
				Port     int    `json:"port"`
				Target   string `json:"target"`
			} `json:"SRVRecords"`
			CaaRecords []struct {
				Flags int    `json:"flags"`
				Tag   string `json:"tag"`
				Value string `json:"value"`
			} `json:"caaRecords"`
		} `json:"properties"`
	}
	var items []azureRR
	var wrapped struct {
		Value []azureRR `json:"value"`
	}
	if err := json.Unmarshal(data, &wrapped); err == nil && wrapped.Value != nil {
		items = wrapped.Value
	} else if err := json.Unmarshal(data, &items); err != nil {
		return nil, fmt.Errorf("invalid Azure DNS JSON: %w", err)
	}
	acc := newAcc(origin)
	for i, it := range items {
		typName := it.Type
		if idx := strings.LastIndex(typName, "/"); idx >= 0 {
			typName = typName[idx+1:]
		}
		owner, err := ParseRelativeName(it.Name, origin)
		if err != nil {
			return nil, fmt.Errorf("item %d: invalid name %q: %w", i+1, it.Name, err)
		}
		if it.Properties.TargetResource != nil && strings.TrimSpace(it.Properties.TargetResource.ID) != "" {
			acc.skipped++
			acc.warnings = append(acc.warnings, ImportWarning{
				Line: i + 1, Name: owner.String(), Type: typName,
				Message: "Azure DNS targetResource alias skipped (D-0003)",
			})
			continue
		}
		ttl := it.Properties.TTL
		if ttl == 0 {
			ttl = 300
		}
		for _, a := range it.Properties.ARecords {
			if err := acc.addText(i+1, owner, "A", ttl, a.IPv4, false, ""); err != nil {
				return nil, err
			}
		}
		for _, a := range it.Properties.AAAARecords {
			if err := acc.addText(i+1, owner, "AAAA", ttl, a.IPv6, false, ""); err != nil {
				return nil, err
			}
		}
		if it.Properties.CnameRecord != nil {
			if err := acc.addText(i+1, owner, "CNAME", ttl, ensureFQDN(it.Properties.CnameRecord.Cname), false, ""); err != nil {
				return nil, err
			}
		}
		for _, mx := range it.Properties.MxRecords {
			if err := acc.addText(i+1, owner, "MX", ttl, fmt.Sprintf("%d %s", mx.Preference, ensureFQDN(mx.Exchange)), false, ""); err != nil {
				return nil, err
			}
		}
		for _, txt := range it.Properties.TxtRecords {
			var parts []string
			for _, s := range txt.Value {
				parts = append(parts, quoteTXTRFC1035(s))
			}
			if len(parts) > 0 {
				if err := acc.addText(i+1, owner, "TXT", ttl, strings.Join(parts, " "), false, ""); err != nil {
					return nil, err
				}
			}
		}
		for _, ns := range it.Properties.NsRecords {
			if err := acc.addText(i+1, owner, "NS", ttl, ensureFQDN(ns.Nsdname), false, ""); err != nil {
				return nil, err
			}
		}
		for _, ptr := range it.Properties.PtrRecords {
			if err := acc.addText(i+1, owner, "PTR", ttl, ensureFQDN(ptr.Ptrdname), false, ""); err != nil {
				return nil, err
			}
		}
		for _, srv := range it.Properties.SrvRecords {
			if err := acc.addText(i+1, owner, "SRV", ttl, fmt.Sprintf("%d %d %d %s", srv.Priority, srv.Weight, srv.Port, ensureFQDN(srv.Target)), false, ""); err != nil {
				return nil, err
			}
		}
		for _, caa := range it.Properties.CaaRecords {
			if err := acc.addText(i+1, owner, "CAA", ttl, fmt.Sprintf("%d %s %s", caa.Flags, caa.Tag, quoteSingleRFC1035(caa.Value)), false, ""); err != nil {
				return nil, err
			}
		}
	}
	return acc.finish(FormatAzure)
}

// --- Technitium DNS Server JSON ---

func importTechnitium(origin Name, data []byte) (*ImportResult, error) {
	type techRec struct {
		Name     string         `json:"name"`
		Type     string         `json:"type"`
		TTL      uint32         `json:"ttl"`
		Disabled bool           `json:"disabled"`
		Comments string         `json:"comments"`
		RData    map[string]any `json:"rData"`
	}
	var records []techRec
	var respWrap struct {
		Response *struct {
			Records []techRec `json:"records"`
		} `json:"response"`
		Records []techRec `json:"records"`
	}
	if err := decodeJSONWithNumbers(data, &respWrap); err == nil {
		if respWrap.Response != nil && respWrap.Response.Records != nil {
			records = respWrap.Response.Records
		} else if respWrap.Records != nil {
			records = respWrap.Records
		}
	}
	if records == nil {
		if err := decodeJSONWithNumbers(data, &records); err != nil {
			return nil, fmt.Errorf("invalid Technitium JSON: %w", err)
		}
	}
	acc := newAcc(origin)
	for i, rec := range records {
		owner, err := parseFQDNOrRelative(rec.Name, origin)
		if err != nil {
			return nil, fmt.Errorf("item %d: invalid name %q: %w", i+1, rec.Name, err)
		}
		up := strings.ToUpper(strings.TrimSpace(rec.Type))
		val, ok := formatTechnitiumRData(up, rec.RData)
		if !ok {
			switch up {
			case "ALIAS", "ANAME", "APP", "FWD":
				_ = acc.addText(i+1, owner, rec.Type, rec.TTL, "", rec.Disabled, rec.Comments)
				continue
			}
			if typ, err := ParseType(up); err != nil || !typ.Editable() {
				_ = acc.addText(i+1, owner, rec.Type, rec.TTL, "", rec.Disabled, rec.Comments)
				continue
			}
			acc.skipped++
			acc.warnings = append(acc.warnings, ImportWarning{
				Line: i + 1, Name: owner.String(), Type: up,
				Message: "unsupported or unmappable Technitium rData skipped",
			})
			continue
		}
		if err := acc.addText(i+1, owner, rec.Type, rec.TTL, val, rec.Disabled, rec.Comments); err != nil {
			return nil, err
		}
	}
	return acc.finish(FormatTechnitium)
}

var (
	techDigestTypes = map[string]string{
		"SHA1": "1", "SHA-1": "1",
		"SHA256": "2", "SHA-256": "2",
		"SHA384": "4", "SHA-384": "4",
	}
	techTLSAUsage = map[string]string{
		"PKIX-TA": "0", "PKIX_TA": "0", "PKIXTA": "0",
		"PKIX-EE": "1", "PKIX_EE": "1", "PKIXEE": "1",
		"DANE-TA": "2", "DANE_TA": "2", "DANETA": "2",
		"DANE-EE": "3", "DANE_EE": "3", "DANEEE": "3",
	}
	techTLSASelector = map[string]string{
		"CERT": "0", "FULL": "0",
		"SPKI": "1",
	}
	techTLSAMatching = map[string]string{
		"FULL": "0", "EXACT": "0", "NOHASH": "0",
		"SHA2-256": "1", "SHA256": "1", "SHA2_256": "1",
		"SHA2-512": "2", "SHA512": "2", "SHA2_512": "2",
	}
	techSSHFPAlg = map[string]string{
		"RSA": "1", "DSA": "2", "ECDSA": "3", "ED25519": "4", "ED448": "6",
	}
	techSSHFPType = map[string]string{
		"SHA1": "1", "SHA-1": "1",
		"SHA256": "2", "SHA-256": "2",
	}
)

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func parseTechEnum(raw string, names map[string]string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if _, err := strconv.ParseUint(s, 10, 8); err == nil {
		return s
	}
	if open := strings.LastIndexByte(s, '('); open >= 0 && strings.HasSuffix(s, ")") {
		inner := strings.TrimSpace(s[open+1 : len(s)-1])
		if _, err := strconv.ParseUint(inner, 10, 8); err == nil {
			return inner
		}
		s = strings.TrimSpace(s[:open])
	}
	if mapped, ok := names[strings.ToUpper(s)]; ok {
		return mapped
	}
	return s
}

func jsonScalarStr(v any) string {
	if v == nil {
		return ""
	}
	if n, isNum := v.(json.Number); isNum {
		return n.String()
	}
	return fmt.Sprint(v)
}

func formatSvcParamToken(k, v string) string {
	k = strings.TrimSpace(k)
	v = strings.TrimSpace(v)
	if v == "" {
		return k
	}
	lowK := asciiLower(k)
	if lowK == "alpn" || lowK == "dohpath" || lowK == "docpath" || strings.ContainsAny(v, " \t\";()\\") {
		return k + "=" + quoteSingleRFC1035(v)
	}
	return k + "=" + v
}

func formatTechnitiumSvcParams(raw any) (string, bool) {
	if raw == nil {
		return "", true
	}
	switch pv := raw.(type) {
	case string:
		s := strings.TrimSpace(pv)
		if s == "" {
			return "", true
		}
		if !strings.Contains(s, "|") {
			return s, true
		}
		parts := strings.Split(s, "|")
		if len(parts)%2 != 0 {
			return "", false
		}
		tokens := make([]string, 0, len(parts)/2)
		for i := 0; i < len(parts); i += 2 {
			k := strings.TrimSpace(parts[i])
			if k == "" {
				return "", false
			}
			tokens = append(tokens, formatSvcParamToken(k, parts[i+1]))
		}
		return strings.Join(tokens, " "), true
	case map[string]any:
		if len(pv) == 0 {
			return "", true
		}
		keys := make([]string, 0, len(pv))
		for k := range pv {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		tokens := make([]string, 0, len(keys))
		for _, k := range keys {
			var vStr string
			if arr, ok := pv[k].([]any); ok {
				items := make([]string, 0, len(arr))
				for _, el := range arr {
					items = append(items, jsonScalarStr(el))
				}
				vStr = strings.Join(items, ",")
			} else {
				vStr = jsonScalarStr(pv[k])
			}
			tokens = append(tokens, formatSvcParamToken(k, vStr))
		}
		return strings.Join(tokens, " "), true
	default:
		return "", false
	}
}

func formatTechnitiumRData(typ string, m map[string]any) (string, bool) {
	str := func(k string) string { return jsonMapStr(m, k) }
	switch typ {
	case "A", "AAAA":
		return str("ipAddress"), str("ipAddress") != ""
	case "CNAME":
		c := ensureFQDN(str("cname"))
		return c, c != ""
	case "NS":
		ns := ensureFQDN(str("nameServer"))
		return ns, ns != ""
	case "PTR":
		ptr := ensureFQDN(str("ptrName"))
		return ptr, ptr != ""
	case "DNAME":
		t := ensureFQDN(str("target"))
		return t, t != ""
	case "TXT", "SPF":
		return quoteTXTRFC1035(str("text")), true
	case "MX":
		ex := ensureFQDN(str("exchange"))
		return str("preference") + " " + ex, ex != ""
	case "SRV":
		t := ensureFQDN(str("target"))
		return fmt.Sprintf("%s %s %s %s", str("priority"), str("weight"), str("port"), t), t != ""
	case "CAA":
		return fmt.Sprintf("%s %s %s", str("flags"), str("tag"), quoteSingleRFC1035(str("value"))), str("tag") != ""
	case "SOA":
		mname := ensureFQDN(str("primaryNameServer"))
		rname := ensureFQDN(str("responsiblePerson"))
		return fmt.Sprintf("%s %s %s %s %s %s %s",
			mname, rname, str("serial"),
			str("refresh"), str("retry"), str("expire"), str("minimum")), mname != ""
	case "DS":
		tag := str("keyTag")
		alg := parseTechEnum(str("algorithm"), nil)
		dt := parseTechEnum(str("digestType"), techDigestTypes)
		dig := str("digest")
		return fmt.Sprintf("%s %s %s %s", tag, alg, dt, dig), tag != "" && alg != "" && dt != "" && dig != ""
	case "TLSA":
		usage := parseTechEnum(firstNonEmpty(str("certificateUsage"), str("tlsaCertificateUsage")), techTLSAUsage)
		sel := parseTechEnum(firstNonEmpty(str("selector"), str("tlsaSelector")), techTLSASelector)
		mt := parseTechEnum(firstNonEmpty(str("matchingType"), str("tlsaMatchingType")), techTLSAMatching)
		assoc := firstNonEmpty(str("certificateAssociationData"), str("tlsaCertificateAssociationData"))
		return fmt.Sprintf("%s %s %s %s", usage, sel, mt, assoc), usage != "" && sel != "" && mt != "" && assoc != ""
	case "SSHFP":
		alg := parseTechEnum(firstNonEmpty(str("algorithm"), str("sshfpAlgorithm")), techSSHFPAlg)
		fpType := parseTechEnum(firstNonEmpty(str("fingerprintType"), str("fpType"), str("sshfpFingerprintType")), techSSHFPType)
		fp := firstNonEmpty(str("fingerprint"), str("sshfpFingerprint"))
		return fmt.Sprintf("%s %s %s", alg, fpType, fp), alg != "" && fpType != "" && fp != ""
	case "SVCB", "HTTPS":
		prio := firstNonEmpty(str("svcPriority"), str("priority"))
		target := firstNonEmpty(str("svcTargetName"), str("targetName"), str("target"))
		if prio == "" || target == "" {
			return "", false
		}
		if target != "." {
			target = ensureFQDN(target)
		}
		params, ok := formatTechnitiumSvcParams(m["svcParams"])
		if !ok {
			return "", false
		}
		if params != "" {
			return fmt.Sprintf("%s %s %s", prio, target, params), true
		}
		return fmt.Sprintf("%s %s", prio, target), true
	case "URI":
		prio := firstNonEmpty(str("priority"), str("uriPriority"))
		weight := firstNonEmpty(str("weight"), str("uriWeight"))
		target := firstNonEmpty(str("uri"), str("target"))
		return fmt.Sprintf("%s %s %s", prio, weight, quoteSingleRFC1035(target)), prio != "" && weight != "" && target != ""
	case "NAPTR":
		order := firstNonEmpty(str("order"), str("naptrOrder"))
		pref := firstNonEmpty(str("preference"), str("naptrPreference"))
		flags := firstNonEmpty(str("flags"), str("naptrFlags"))
		services := firstNonEmpty(str("services"), str("naptrServices"))
		regexp := firstNonEmpty(str("regexp"), str("naptrRegexp"))
		repl := firstNonEmpty(str("replacement"), str("naptrReplacement"))
		if repl == "" {
			repl = "."
		} else if repl != "." {
			repl = ensureFQDN(repl)
		}
		return fmt.Sprintf("%s %s %s %s %s %s",
			order, pref,
			quoteSingleRFC1035(flags), quoteSingleRFC1035(services), quoteSingleRFC1035(regexp),
			repl), order != "" && pref != ""
	default:
		if v := str("value"); v != "" {
			return v, true
		}
		return "", false
	}
}

// --- BIND Zone File Exporter (RFC 1035) ---

// ExportBIND writes zone z as a standards-compliant RFC 1035 BIND Zone File.
func ExportBIND(z *Zone) []byte {
	var buf bytes.Buffer
	origin := z.Name().String()
	fmt.Fprintf(&buf, "$ORIGIN %s\n$TTL 3600\n", origin)
	writeSet := func(s RRset) {
		for r := range s.Records() {
			buf.WriteString(r.Name.String())
			buf.WriteByte('\t')
			buf.WriteString(strconv.FormatUint(uint64(r.TTL), 10))
			buf.WriteString("\tIN\t")
			buf.WriteString(r.Type.String())
			buf.WriteByte('\t')
			buf.Write(AppendData(nil, r.Type, r.Data))
			buf.WriteByte('\n')
		}
	}
	// Emit apex SOA first, then apex NS, then remaining RRsets in canonical order.
	if soa := z.apex(TypeSOA); soa != nil {
		writeSet(soa.RRset)
	}
	if ns := z.apex(TypeNS); ns != nil {
		writeSet(ns.RRset)
	}
	for i := range z.nodes {
		for j := range z.nodes[i].sets {
			s := z.nodes[i].sets[j].RRset
			if s.Name.Equal(z.name) && (s.Type == TypeSOA || s.Type == TypeNS) {
				continue
			}
			writeSet(s)
		}
	}
	return buf.Bytes()
}

// ExportBINDWithMeta writes zone items (including optional disabled and comment metadata) as a
// standards-compliant RFC 1035 BIND Zone File that round-trips through ImportZone (D-0055).
func ExportBINDWithMeta(origin Name, items []ImportedRRset) []byte {
	var buf bytes.Buffer
	orig := origin.Lower()
	fmt.Fprintf(&buf, "$ORIGIN %s\n$TTL 3600\n", orig.String())
	sorted := slices.Clone(items)
	slices.SortFunc(sorted, func(a, b ImportedRRset) int {
		aApex := a.RRset.Name.Equal(orig)
		bApex := b.RRset.Name.Equal(orig)
		rank := func(apex bool, t Type) int {
			if apex && t == TypeSOA {
				return 0
			}
			if apex && t == TypeNS {
				return 1
			}
			return 2
		}
		if ra, rb := rank(aApex, a.RRset.Type), rank(bApex, b.RRset.Type); ra != rb {
			if ra < rb {
				return -1
			}
			return 1
		}
		if c := a.RRset.Name.Lower().Compare(b.RRset.Name.Lower()); c != 0 {
			return c
		}
		if a.RRset.Type < b.RRset.Type {
			return -1
		}
		if a.RRset.Type > b.RRset.Type {
			return 1
		}
		if a.RRset.Type == TypeRRSIG {
			ac, bc := rrsetRRSIGCoveredType(a.RRset), rrsetRRSIGCoveredType(b.RRset)
			if ac < bc {
				return -1
			}
			if ac > bc {
				return 1
			}
		}
		return 0
	})
	sanitizeComment := func(s string) string {
		s = strings.ReplaceAll(s, "\r", " ")
		s = strings.ReplaceAll(s, "\n", " ")
		return strings.TrimSpace(s)
	}
	for _, it := range sorted {
		comment := sanitizeComment(it.Comment)
		var suffix string
		switch {
		case it.Disabled && comment != "":
			suffix = " ; disabled comment: " + comment
		case it.Disabled:
			suffix = " ; disabled"
		case comment != "":
			suffix = " ; comment: " + comment
		}
		for r := range it.RRset.Records() {
			buf.WriteString(r.Name.String())
			buf.WriteByte('\t')
			buf.WriteString(strconv.FormatUint(uint64(r.TTL), 10))
			buf.WriteString("\tIN\t")
			buf.WriteString(r.Type.String())
			buf.WriteByte('\t')
			buf.Write(AppendData(nil, r.Type, r.Data))
			if suffix != "" {
				buf.WriteString(suffix)
			}
			buf.WriteByte('\n')
		}
	}
	return buf.Bytes()
}

func rrsetRRSIGCoveredType(s RRset) Type {
	if s.Type != TypeRRSIG || len(s.data) == 0 || len(s.data[0]) < 2 {
		return 0
	}
	return Type(binary.BigEndian.Uint16(s.data[0][:2]))
}
