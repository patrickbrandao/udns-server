package dns

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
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

var (
	ErrIncludeForbidden = errors.New("$INCLUDE directive is forbidden for security")
	ErrUnknownFormat    = errors.New("unsupported zone import format")
)

// ImportedRRset is one RRset extracted by ImportZone, together with optional metadata.
type ImportedRRset struct {
	RRset    RRset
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
	Format   ImportFormat
	RRsets   []ImportedRRset
	Warnings []ImportWarning
	Skipped  int
}

// ImportZone parses zone data in BIND RFC 1035 or native cloud JSON formats (AWS Route 53,
// Cloudflare, Google Cloud DNS, Azure DNS, Technitium), auto-detecting the format when
// format is "" or FormatAuto (D-0055).
func ImportZone(origin Name, data []byte, format ImportFormat) (*ImportResult, error) {
	if format == "" {
		format = FormatAuto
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
		return importBIND(origin, trimmed)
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
	origin   Name
	order    []rrsetKey
	byKey    map[rrsetKey]*accEntry
	warnings []ImportWarning
	skipped  int
}

type accEntry struct {
	name     Name
	typ      Type
	ttl      uint32
	records  [][]byte
	disabled bool
	comment  string
}

func newAcc(origin Name) *rrsetAccumulator {
	return &rrsetAccumulator{origin: origin, byKey: map[rrsetKey]*accEntry{}}
}

func (a *rrsetAccumulator) addText(line int, owner Name, typName string, ttl uint32, rdataText string, disabled bool, comment string) error {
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
	wire, err := ParseData(typ, rdataText, a.origin)
	if err != nil {
		return fmt.Errorf("line %d (%s %s): %w", line, owner.String(), typ.String(), err)
	}
	k := rrsetKey{owner: owner.Lower().String(), typ: typ}
	ent, ok := a.byKey[k]
	if !ok {
		ent = &accEntry{name: owner, typ: typ, ttl: ttl, disabled: disabled, comment: comment}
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
	// Deduplicate identical records in the same RRset.
	if !slices.ContainsFunc(ent.records, func(b []byte) bool { return bytes.Equal(b, wire) }) {
		ent.records = append(ent.records, wire)
	}
	return nil
}

func (a *rrsetAccumulator) finish(format ImportFormat) (*ImportResult, error) {
	out := &ImportResult{Format: format, Warnings: a.warnings, Skipped: a.skipped}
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

func importBIND(zoneOrigin Name, data []byte) (*ImportResult, error) {
	acc := newAcc(zoneOrigin)
	origin := zoneOrigin
	defaultTTL := uint32(3600)
	lastOwner := zoneOrigin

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
				n, err := ParseRelativeName(fields[1], zoneOrigin)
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
		if err := acc.addText(bl.line, owner, typName, ttl, strings.TrimSpace(rest), disabled, comment); err != nil {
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
	if v, err := strconv.ParseUint(s, 10, 32); err == nil && v <= MaxTTL {
		return uint32(v), nil
	}
	var total uint64
	var num uint64
	hasDigit := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			num = num*10 + uint64(c-'0')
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
		total += num * mult
		num = 0
		hasDigit = false
	}
	if hasDigit {
		total += num
	}
	if total > MaxTTL {
		return 0, ErrTTL
	}
	return uint32(total & 0x7fffffff), nil
}

func parseBINDCommentMeta(comment string) (disabled bool, text string) {
	if comment == "" {
		return false, ""
	}
	low := strings.ToLower(comment)
	if strings.Contains(low, "disabled") {
		disabled = true
	}
	if idx := strings.Index(low, "comment:"); idx >= 0 {
		text = strings.TrimSpace(comment[idx+len("comment:"):])
	}
	return disabled, text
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

// --- Cloudflare JSON ---

func importCloudflare(origin Name, data []byte) (*ImportResult, error) {
	type cfRecord struct {
		Name     string `json:"name"`
		Type     string `json:"type"`
		Content  string `json:"content"`
		TTL      uint32 `json:"ttl"`
		Priority *int   `json:"priority"`
		Proxied  bool   `json:"proxied"`
		Comment  string `json:"comment"`
	}
	var records []cfRecord
	var wrapped struct {
		Result []cfRecord `json:"result"`
	}
	if err := json.Unmarshal(data, &wrapped); err == nil && wrapped.Result != nil {
		records = wrapped.Result
	} else if err := json.Unmarshal(data, &records); err != nil {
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
		up := strings.ToUpper(rec.Type)
		if up == "MX" && rec.Priority != nil && !strings.Contains(strings.TrimSpace(val), " ") {
			val = strconv.Itoa(*rec.Priority) + " " + val
		}
		if up == "TXT" && !strings.HasPrefix(strings.TrimSpace(val), `"`) {
			val = strconv.Quote(val)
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
			TargetResource any    `json:"targetResource"`
			ARecords       []struct {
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
		if it.Properties.TargetResource != nil {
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
			if err := acc.addText(i+1, owner, "CNAME", ttl, it.Properties.CnameRecord.Cname, false, ""); err != nil {
				return nil, err
			}
		}
		for _, mx := range it.Properties.MxRecords {
			if err := acc.addText(i+1, owner, "MX", ttl, fmt.Sprintf("%d %s", mx.Preference, mx.Exchange), false, ""); err != nil {
				return nil, err
			}
		}
		for _, txt := range it.Properties.TxtRecords {
			var parts []string
			for _, s := range txt.Value {
				parts = append(parts, strconv.Quote(s))
			}
			if len(parts) > 0 {
				if err := acc.addText(i+1, owner, "TXT", ttl, strings.Join(parts, " "), false, ""); err != nil {
					return nil, err
				}
			}
		}
		for _, ns := range it.Properties.NsRecords {
			if err := acc.addText(i+1, owner, "NS", ttl, ns.Nsdname, false, ""); err != nil {
				return nil, err
			}
		}
		for _, ptr := range it.Properties.PtrRecords {
			if err := acc.addText(i+1, owner, "PTR", ttl, ptr.Ptrdname, false, ""); err != nil {
				return nil, err
			}
		}
		for _, srv := range it.Properties.SrvRecords {
			if err := acc.addText(i+1, owner, "SRV", ttl, fmt.Sprintf("%d %d %d %s", srv.Priority, srv.Weight, srv.Port, srv.Target), false, ""); err != nil {
				return nil, err
			}
		}
		for _, caa := range it.Properties.CaaRecords {
			if err := acc.addText(i+1, owner, "CAA", ttl, fmt.Sprintf("%d %s %s", caa.Flags, caa.Tag, strconv.Quote(caa.Value)), false, ""); err != nil {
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
		Response struct {
			Records []techRec `json:"records"`
		} `json:"response"`
		Records []techRec `json:"records"`
	}
	if err := json.Unmarshal(data, &respWrap); err == nil {
		if len(respWrap.Response.Records) > 0 {
			records = respWrap.Response.Records
		} else {
			records = respWrap.Records
		}
	}
	if records == nil {
		if err := json.Unmarshal(data, &records); err != nil {
			return nil, fmt.Errorf("invalid Technitium JSON: %w", err)
		}
	}
	acc := newAcc(origin)
	for i, rec := range records {
		owner, err := parseFQDNOrRelative(rec.Name, origin)
		if err != nil {
			return nil, fmt.Errorf("item %d: invalid name %q: %w", i+1, rec.Name, err)
		}
		val, ok := formatTechnitiumRData(strings.ToUpper(rec.Type), rec.RData)
		if !ok {
			if err := acc.addText(i+1, owner, rec.Type, rec.TTL, "", rec.Disabled, rec.Comments); err != nil {
				return nil, err
			}
			continue
		}
		if err := acc.addText(i+1, owner, rec.Type, rec.TTL, val, rec.Disabled, rec.Comments); err != nil {
			return nil, err
		}
	}
	return acc.finish(FormatTechnitium)
}

func formatTechnitiumRData(typ string, m map[string]any) (string, bool) {
	str := func(k string) string {
		if v, ok := m[k]; ok && v != nil {
			return fmt.Sprint(v)
		}
		return ""
	}
	switch typ {
	case "A", "AAAA":
		return str("ipAddress"), str("ipAddress") != ""
	case "CNAME":
		return str("cname"), str("cname") != ""
	case "NS":
		return str("nameServer"), str("nameServer") != ""
	case "PTR":
		return str("ptrName"), str("ptrName") != ""
	case "DNAME":
		return str("target"), str("target") != ""
	case "TXT":
		return strconv.Quote(str("text")), true
	case "MX":
		return str("preference") + " " + str("exchange"), str("exchange") != ""
	case "SRV":
		return fmt.Sprintf("%s %s %s %s", str("priority"), str("weight"), str("port"), str("target")), str("target") != ""
	case "CAA":
		return fmt.Sprintf("%s %s %s", str("flags"), str("tag"), strconv.Quote(str("value"))), str("tag") != ""
	case "SOA":
		return fmt.Sprintf("%s %s %s %s %s %s %s",
			str("primaryNameServer"), str("responsiblePerson"), str("serial"),
			str("refresh"), str("retry"), str("expire"), str("minimum")), str("primaryNameServer") != ""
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
