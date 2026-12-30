package dns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strconv"
	"strings"
)

// Constants for dynamic $GENERATE rules (specs/023, D-0072).
const (
	GenerateModeRange = "range"
	GenerateModeCIDR  = "cidr"

	GenerateOverrideRRType = "rrtype"
	GenerateOverrideOwner  = "owner"

	DefaultGenerateTTL uint32 = 3600
)

const (
	DefaultGenerateMaxExpand = 4096
	MaxGenerateRulesPerZone  = 128
	MaxGenerateModifierWidth = 32

	// maxStaticMultiOwner caps how many records a constant-LHS $GENERATE rule
	// (no placeholders in LHS) can synthesize at a single owner name.
	maxStaticMultiOwner = 256
)

// Errors returned when parsing, compiling, pairing, or expanding $GENERATE rules.
var (
	ErrGenerateSyntax        = errors.New("dns: invalid $GENERATE directive syntax")
	ErrGenerateRange         = errors.New("dns: invalid $GENERATE range (require 0 <= start <= stop and step >= 1)")
	ErrGenerateModifier      = errors.New("dns: invalid $GENERATE modifier")
	ErrGenerateType          = errors.New("dns: $GENERATE record type is not allowed")
	ErrGenerateCIDR          = errors.New("dns: invalid $GENERATE CIDR block")
	ErrGenerateTemplate      = errors.New("dns: invalid $GENERATE template")
	ErrGenerateOutsideZone   = errors.New("dns: $GENERATE owner falls outside the zone")
	ErrGenerateNotInvertible = errors.New("dns: $GENERATE template is not uniquely invertible in O(1)")
	ErrGenerateLinkedZone    = errors.New("dns: $GENERATE rule cannot be paired with the target zone")
	ErrGenerateExpandLimit   = errors.New("dns: $GENERATE expansion exceeds the configured limit")
)

// GenerateRuleSpec describes a dynamic $GENERATE rule in either BIND "range" mode
// or structured IPv4/IPv6 "cidr" mode (specs/023).
type GenerateRuleSpec struct {
	Mode string // "range" (default when empty) | "cidr"

	// Mode "range" (BIND $GENERATE syntax):
	Start       uint64
	Stop        uint64
	Step        uint64 // defaults to 1 when 0
	LHS         string
	TTL         uint32 // defaults to DefaultGenerateTTL (3600) when 0 and !ExplicitTTL
	ExplicitTTL bool   // set when TTL == 0 was explicitly configured
	Type        Type
	RHS         string

	// Mode "cidr" (IPv4/IPv6 CIDR block):
	CIDR      string
	Template  string
	Separator string // defaults to "-" when empty

	// Bidirectional forward <-> reverse pairing and override precedence:
	LinkedPair             bool
	LinkedZone             Name   // optional explicit complementary zone
	SuppressPairedOverride bool   // suppresses paired record when explicit override exists
	OverrideMode           string // "rrtype" (default when empty) | "owner"
}

// templateSeg is one literal or modifier piece of a BIND $GENERATE template.
type templateSeg struct {
	literal string
	isMod   bool
	offset  int64
	width   int  // 0..32
	base    byte // 'd', 'o', 'x', 'X', 'n', 'N'
}

// labelSpec describes one DNS label inside a compiled relative range template.
type labelSpec struct {
	segs        []templateSeg
	fixedLower  string // populated when hasMod == false
	hasMod      bool
	singleNMod  bool // true when the label is solely a single 'n'/'N' modifier
	nMod        templateSeg
	nMinNibbles int // minimum nibbles rendered (for 'n'/'N')
	nMaxNibbles int // maximum nibbles rendered (for 'n'/'N')
}

// rangeExtractor extracts a candidate iterator value from a lowercased string in O(1).
type rangeExtractor struct {
	segs          []templateSeg
	prefixLower   string
	suffixLower   string
	firstModIdx   int
	lastModIdx    int
	modCount      int
	strictInvert  bool
	anchorKind    anchorKind
	anchorModIdx  int
	anchorSep     string
	anchorFixLen  int
	anchorFromEnd bool
}

type anchorKind uint8

const (
	anchorNone anchorKind = iota
	anchorSingle
	anchorFixedLen
	anchorDelimiter
	anchorBoundedSplit // non-strict fallback for linked_pair: false with adjacent variable mods
)

// cidrSegKind identifies placeholders in a "cidr" mode hostname template.
type cidrSegKind uint8

const (
	cidrSegLiteral cidrSegKind = iota
	cidrSegIP
	cidrSegIPDash
	cidrSegIPDot
	cidrSegIPHex
	cidrSegOct1
	cidrSegOct2
	cidrSegOct3
	cidrSegOct4
	// Internal per-group segments produced when expanding multi-label IPv6 placeholders
	// ({ip-dot} or {ip}/{ip-dash} with a dotted separator) for O(1) ENT matching.
	cidrSegV6Grp0
	cidrSegV6Grp1
	cidrSegV6Grp2
	cidrSegV6Grp3
	cidrSegV6Grp4
	cidrSegV6Grp5
	cidrSegV6Grp6
	cidrSegV6Grp7
)

type cidrSeg struct {
	kind    cidrSegKind
	literal string
}

type cidrLabelSpec struct {
	segs       []cidrSeg
	fixedLower string
	hasDyn     bool
}

// compiledRange holds the pre-compiled data for a "range" mode rule.
type compiledRange struct {
	start        uint64
	stop         uint64
	step         uint64
	lastIter     uint64 // start + ((stop-start)/step)*step
	lhsRaw       []templateSeg
	lhsRel       []templateSeg // relative to zone, lowercased literals
	rhsRaw       []templateSeg
	lhsExt       rangeExtractor
	rhsExt       rangeExtractor // populated for hostname RHS (PTR/CNAME/etc.)
	lhsLabels    []labelSpec    // right-to-left (zone -> leaf) for O(1) ENT detection
	staticOwner  Name           // set when lhs has no placeholders
	staticSet    RRset          // pre-built when lhs has no placeholders
	rhsIsIPv4    bool
	rhsIsIPv6    bool
	rhsIPv4Segs  [4][]templateSeg
	rhsIPv4Ext   [4]rangeExtractor
	rhsIPv6Segs  [8][]templateSeg
	rhsIPv6Ext   [8]rangeExtractor
	rhsIPv6Fixed [8]bool
	rhsIPv6Val   [8]uint16
	rhsIPv4Fixed [4]bool
	rhsIPv4Val   [4]byte
	rhsIPInvert  bool
}

// compiledCIDR holds the pre-compiled data for a "cidr" mode rule.
type compiledCIDR struct {
	prefix       netip.Prefix
	isV6         bool
	sep          string
	tplSegs      []cidrSeg
	tplRelSegs   []cidrSeg // relative to direct zone (for A/AAAA)
	tplLabels    []cidrLabelSpec
	targetSuffix Name // longest fixed domain suffix of Template
	invertible   bool
	varOctMask   uint8 // bit i (0..3) set if IPv4 octet i+1 varies across prefix
	tplOctMask   uint8 // bit i (0..3) set if template includes {oct(i+1)}
	hasFullIP    bool  // true if template has {ip}, {ip-dash}, {ip-dot}, or {ip-hex}
}

// CompiledGenerateRule is a pre-compiled, immutable, O(1) dynamic record synthesizer.
// It is safe for concurrent use by any number of goroutines.
type CompiledGenerateRule struct {
	spec         GenerateRuleSpec
	zone         Name // lowercased
	zoneWire     string
	typ          Type
	ttl          uint32
	overrideMode string
	isPaired     bool
	isV4RevZone  bool
	isV6RevZone  bool
	revZonePfx   netip.Prefix
	hasRevPfx    bool

	rng  *compiledRange
	cidr *compiledCIDR

	// For paired rules derived from a "range" rule on a complementary zone:
	pairedFrom *CompiledGenerateRule
}

// ParseGenerateDirective parses a BIND $GENERATE directive line:
//
//	$GENERATE start-stop[/step] lhs [ttl] [class] type rhs [; comment]
//
// Relative names in lhs and rhs are preserved; defaultTTL is used when TTL is omitted
// (including an explicit $TTL 0). Inline BIND comments outside quotes/escapes are stripped.
func ParseGenerateDirective(line string, origin Name, defaultTTL uint32) (GenerateRuleSpec, error) {
	return parseGenerateDirectiveWithDefault(line, origin, defaultTTL, true)
}

func parseGenerateDirectiveWithDefault(line string, origin Name, defaultTTL uint32, hasDefaultTTL bool) (GenerateRuleSpec, error) {
	s := strings.TrimSpace(stripBINDInlineComment(line))
	if s == "" {
		return GenerateRuleSpec{}, ErrGenerateSyntax
	}
	dir, rest := splitFirstToken(s)
	if !strings.EqualFold(dir, "$GENERATE") {
		return GenerateRuleSpec{}, ErrGenerateSyntax
	}
	rangeTok, rest := splitFirstToken(rest)
	if rangeTok == "" || rest == "" {
		return GenerateRuleSpec{}, ErrGenerateSyntax
	}
	start, stop, step, err := parseGenerateRange(rangeTok)
	if err != nil {
		return GenerateRuleSpec{}, err
	}
	lhs, rest := splitFirstToken(rest)
	if lhs == "" || rest == "" {
		return GenerateRuleSpec{}, ErrGenerateSyntax
	}

	ttl := defaultTTL
	explicitTTL := hasDefaultTTL
	seenClass := false
	seenTTL := false
	var typ Type
	var foundType bool

	for rest != "" {
		tok, after := splitFirstToken(rest)
		if tok == "" {
			break
		}
		rest = after
		up := strings.ToUpper(tok)
		if !seenClass && up == "IN" {
			seenClass = true
			continue
		}
		if !seenClass && (up == "CH" || up == "HS" || up == "CS" || up == "ANY" || up == "NONE") {
			return GenerateRuleSpec{}, ErrClass
		}
		if !seenTTL && isDigit(tok[0]) {
			v, err := parseBINDTTL(tok)
			if err != nil {
				return GenerateRuleSpec{}, err
			}
			ttl = v
			seenTTL = true
			explicitTTL = true
			continue
		}
		t, err := ParseType(tok)
		if err != nil {
			return GenerateRuleSpec{}, ErrGenerateType
		}
		typ = t
		foundType = true
		break
	}
	rhs := strings.TrimSpace(rest)
	if !foundType || rhs == "" {
		return GenerateRuleSpec{}, ErrGenerateSyntax
	}
	if !validGenerateType(typ) {
		return GenerateRuleSpec{}, ErrGenerateType
	}
	if ttl > MaxTTL {
		return GenerateRuleSpec{}, ErrTTL
	}
	_ = origin // origin is resolved relative to zone during CompileGenerateRule or importBIND normalization
	return GenerateRuleSpec{
		Mode:        GenerateModeRange,
		Start:       start,
		Stop:        stop,
		Step:        step,
		LHS:         lhs,
		TTL:         ttl,
		ExplicitTTL: explicitTTL,
		Type:        typ,
		RHS:         rhs,
	}, nil
}

// stripBINDInlineComment removes any trailing unquoted, unescaped ';' comment from s.
func stripBINDInlineComment(s string) string {
	inQuote := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' {
			escaped = true
			continue
		}
		if c == '"' {
			inQuote = !inQuote
			continue
		}
		if !inQuote && c == ';' {
			return s[:i]
		}
	}
	return s
}

func parseGenerateRange(tok string) (start, stop, step uint64, err error) {
	step = 1
	rangePart := tok
	if slash := strings.IndexByte(tok, '/'); slash >= 0 {
		stepStr := tok[slash+1:]
		if stepStr == "" || !isAllDigits(stepStr) {
			return 0, 0, 0, ErrGenerateRange
		}
		s, err := strconv.ParseUint(stepStr, 10, 64)
		if err != nil || s == 0 {
			return 0, 0, 0, ErrGenerateRange
		}
		step = s
		rangePart = tok[:slash]
	}
	dash := strings.IndexByte(rangePart, '-')
	if dash <= 0 || dash == len(rangePart)-1 || strings.IndexByte(rangePart[dash+1:], '-') >= 0 {
		return 0, 0, 0, ErrGenerateRange
	}
	startStr, stopStr := rangePart[:dash], rangePart[dash+1:]
	if !isAllDigits(startStr) || !isAllDigits(stopStr) {
		return 0, 0, 0, ErrGenerateRange
	}
	start, err = strconv.ParseUint(startStr, 10, 64)
	if err != nil {
		return 0, 0, 0, ErrGenerateRange
	}
	stop, err = strconv.ParseUint(stopStr, 10, 64)
	if err != nil || start > stop {
		return 0, 0, 0, ErrGenerateRange
	}
	return start, stop, step, nil
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func validGenerateType(t Type) bool {
	return t.Editable() && t != TypeSOA
}

// FormatGenerateDirective formats a GenerateRuleSpec for BIND zone file export.
// Range rules export as native BIND "$GENERATE" directives. CIDR rules export as a
// structured comment, plus an equivalent BIND "$GENERATE" directive when representable
// as a single contiguous single-octet IPv4 range (specs/023, section 4.B).
func FormatGenerateDirective(spec GenerateRuleSpec) string {
	ttl := spec.TTL
	if ttl == 0 && !spec.ExplicitTTL {
		ttl = DefaultGenerateTTL
	}
	mode := spec.Mode
	if mode == "" {
		mode = GenerateModeRange
	}
	if mode == GenerateModeCIDR {
		sep := spec.Separator
		if sep == "" {
			sep = "-"
		}
		var b strings.Builder
		fmt.Fprintf(&b, "; udns-generate mode=cidr cidr=%s ttl=%d type=%s template=%s separator=%s",
			spec.CIDR, ttl, spec.Type.String(), spec.Template, sep)
		if spec.LinkedPair {
			b.WriteString(" linked_pair=true")
			if !spec.LinkedZone.IsRoot() {
				b.WriteString(" linked_zone=")
				b.WriteString(spec.LinkedZone.Lower().String())
			}
		}
		if eq := cidrEquivalentBINDDirective(spec, ttl, sep); eq != "" {
			b.WriteByte('\n')
			b.WriteString(eq)
		}
		return b.String()
	}
	step := spec.Step
	if step == 0 {
		step = 1
	}
	if step > 1 {
		return fmt.Sprintf("$GENERATE %d-%d/%d %s %d IN %s %s",
			spec.Start, spec.Stop, step, spec.LHS, ttl, spec.Type.String(), spec.RHS)
	}
	return fmt.Sprintf("$GENERATE %d-%d %s %d IN %s %s",
		spec.Start, spec.Stop, spec.LHS, ttl, spec.Type.String(), spec.RHS)
}

func cidrEquivalentBINDDirective(spec GenerateRuleSpec, ttl uint32, sep string) string {
	pfx, err := netip.ParsePrefix(strings.TrimSpace(spec.CIDR))
	if err != nil || !pfx.Addr().Is4() || pfx.Bits() < 24 {
		return ""
	}
	pfx = pfx.Masked()
	b := pfx.Addr().As4()
	hostBits := 32 - pfx.Bits()
	start := uint64(b[3])
	stop := start + (uint64(1) << hostBits) - 1
	tpl := strings.ReplaceAll(spec.Template, "$", "$$")
	escSep := strings.ReplaceAll(sep, "$", "$$")
	repl := func(s string) string {
		ipPrefix := fmt.Sprintf("%d%s%d%s%d%s$", b[0], escSep, b[1], escSep, b[2], escSep)
		ipDot := fmt.Sprintf("%d.%d.%d.$", b[0], b[1], b[2])
		ipHex := fmt.Sprintf("%02x%02x%02x${0,2,x}", b[0], b[1], b[2])
		r := strings.NewReplacer(
			"{ip-dash}", ipPrefix,
			"{ip}", ipPrefix,
			"{ip-dot}", ipDot,
			"{ip-hex}", ipHex,
			"{oct1}", strconv.Itoa(int(b[0])),
			"{oct2}", strconv.Itoa(int(b[1])),
			"{oct3}", strconv.Itoa(int(b[2])),
			"{oct4}", "$",
		)
		return r.Replace(s)
	}
	switch spec.Type {
	case TypePTR:
		return fmt.Sprintf("$GENERATE %d-%d $ %d IN PTR %s", start, stop, ttl, repl(tpl))
	case TypeA:
		return fmt.Sprintf("$GENERATE %d-%d %s %d IN A %d.%d.%d.$", start, stop, repl(tpl), ttl, b[0], b[1], b[2])
	default:
		return ""
	}
}

// CompileGenerateRule validates and pre-compiles a $GENERATE rule for zone so that
// Synthesize operates in O(1) without materializing records into memory or storage.
func CompileGenerateRule(zone Name, spec GenerateRuleSpec) (*CompiledGenerateRule, error) {
	zoneLow := zone.Lower()
	mode := spec.Mode
	if mode == "" {
		mode = GenerateModeRange
	}
	overrideMode := spec.OverrideMode
	if overrideMode == "" {
		overrideMode = GenerateOverrideRRType
	}
	if overrideMode != GenerateOverrideRRType && overrideMode != GenerateOverrideOwner {
		return nil, ErrGenerateSyntax
	}
	ttl := spec.TTL
	if ttl == 0 && !spec.ExplicitTTL {
		ttl = DefaultGenerateTTL
	}
	if ttl > MaxTTL {
		return nil, ErrTTL
	}
	if !validGenerateType(spec.Type) {
		return nil, ErrGenerateType
	}

	normSpec := spec
	normSpec.Mode = mode
	normSpec.TTL = ttl
	normSpec.OverrideMode = overrideMode
	if normSpec.Mode == GenerateModeRange && normSpec.Step == 0 {
		normSpec.Step = 1
	}
	if normSpec.Mode == GenerateModeCIDR && normSpec.Separator == "" {
		normSpec.Separator = "-"
	}

	r := &CompiledGenerateRule{
		spec:         normSpec,
		zone:         zoneLow,
		zoneWire:     zoneLow.wire,
		typ:          spec.Type,
		ttl:          ttl,
		overrideMode: overrideMode,
		isV4RevZone:  zoneLow.IsSubdomainOf(inAddrArpaName),
		isV6RevZone:  zoneLow.IsSubdomainOf(ip6ArpaName),
	}
	if r.isV4RevZone || r.isV6RevZone {
		if pfx, ok := parseReverseZonePrefix(zoneLow, r.isV6RevZone); ok {
			r.revZonePfx = pfx
			r.hasRevPfx = true
		}
	}

	switch mode {
	case GenerateModeRange:
		if err := r.compileRange(); err != nil {
			return nil, err
		}
	case GenerateModeCIDR:
		if err := r.compileCIDR(); err != nil {
			return nil, err
		}
	default:
		return nil, ErrGenerateSyntax
	}
	return r, nil
}

// --- Range mode compilation ---

func (r *CompiledGenerateRule) compileRange() error {
	spec := r.spec
	if spec.Start > spec.Stop || spec.Step == 0 {
		return ErrGenerateRange
	}
	if strings.TrimSpace(spec.LHS) == "" || strings.TrimSpace(spec.RHS) == "" {
		return ErrGenerateSyntax
	}
	lhsSegs, err := parseGenerateTemplate(spec.LHS)
	if err != nil {
		return err
	}
	rhsSegs, err := parseGenerateTemplate(spec.RHS)
	if err != nil {
		return err
	}
	lastIter := spec.Start + ((spec.Stop-spec.Start)/spec.Step)*spec.Step

	// Validate modifier offsets against [start, lastIter] boundaries (no underflow or overflow).
	for _, seg := range lhsSegs {
		if seg.isMod {
			if _, ok := applyOffset(spec.Start, seg.offset); !ok {
				return ErrGenerateModifier
			}
			if _, ok := applyOffset(lastIter, seg.offset); !ok {
				return ErrGenerateModifier
			}
		}
	}
	for _, seg := range rhsSegs {
		if seg.isMod {
			if _, ok := applyOffset(spec.Start, seg.offset); !ok {
				return ErrGenerateModifier
			}
			if _, ok := applyOffset(lastIter, seg.offset); !ok {
				return ErrGenerateModifier
			}
		}
	}

	cr := &compiledRange{
		start:    spec.Start,
		stop:     spec.Stop,
		step:     spec.Step,
		lastIter: lastIter,
		lhsRaw:   lhsSegs,
		rhsRaw:   rhsSegs,
	}

	// Validate boundaries (start, second, mid, lastIter) for both LHS owner and RHS RDATA.
	sampleIters := boundaryIters(spec.Start, lastIter, spec.Step)
	for _, it := range sampleIters {
		owner, err := renderLHSName(lhsSegs, it, r.zone)
		if err != nil {
			return err
		}
		if !owner.IsSubdomainOf(r.zone) {
			return ErrGenerateOutsideZone
		}
		rhsText, ok := renderTemplate(rhsSegs, it)
		if !ok {
			return ErrGenerateModifier
		}
		wire, err := ParseData(r.typ, rhsText, r.zone)
		if err != nil {
			return err
		}
		if _, err := NewRRset(owner, r.typ, r.ttl, [][]byte{wire}); err != nil {
			return err
		}
	}

	// Build relative LHS template (labels below r.zone).
	relSegs, err := stripZoneFromLHS(lhsSegs, r.zone, spec.Start, lastIter)
	if err != nil {
		return err
	}
	cr.lhsRel = relSegs
	cr.lhsExt = compileRangeExtractor(relSegs, spec.Start, lastIter, true)

	// If LHS has no placeholders, pre-build the static owner RRset (bounded).
	if cr.lhsExt.modCount == 0 {
		owner, err := renderLHSName(lhsSegs, spec.Start, r.zone)
		if err != nil {
			return err
		}
		cr.staticOwner = owner.Lower()
		count, exact := rangeCount(spec.Start, spec.Stop, spec.Step)
		if !exact || count > maxStaticMultiOwner {
			return ErrGenerateNotInvertible
		}
		var records [][]byte
		for it := spec.Start; ; {
			rhsText, ok := renderTemplate(rhsSegs, it)
			if !ok {
				return ErrGenerateModifier
			}
			wire, err := ParseData(r.typ, rhsText, r.zone)
			if err != nil {
				return err
			}
			records = append(records, wire)
			if it == lastIter {
				break
			}
			it += spec.Step
		}
		rr, err := NewRRset(cr.staticOwner, r.typ, r.ttl, records)
		if err != nil {
			return err
		}
		cr.staticSet = rr
	} else {
		// Pre-compile right-to-left label structure for O(1) ENT detection (RFC 8020).
		cr.lhsLabels, err = compileLabelSpecs(relSegs, spec.Start, lastIter)
		if err != nil {
			return err
		}
	}

	// Pre-compile RHS invertibility analyzers for linked_pair support.
	switch r.typ {
	case TypePTR:
		cr.rhsExt = compileRangeExtractor(rhsSegs, spec.Start, lastIter, true)
	case TypeA:
		cr.rhsIsIPv4 = true
		cr.compileRHSIPv4()
	case TypeAAAA:
		cr.rhsIsIPv6 = true
		cr.compileRHSIPv6()
	}

	// Strict invertibility validation when linked_pair is requested on creation.
	if spec.LinkedPair {
		if !r.canPairRange(cr) {
			return ErrGenerateNotInvertible
		}
	}

	r.rng = cr
	return nil
}

func (r *CompiledGenerateRule) canPairRange(cr *compiledRange) bool {
	switch r.typ {
	case TypePTR:
		if !r.isV4RevZone && !r.isV6RevZone {
			return false
		}
		// LHS must synthesize valid reverse host owners and RHS must be strictly invertible.
		for _, it := range boundaryIters(cr.start, cr.lastIter, cr.step) {
			owner, err := renderLHSName(cr.lhsRaw, it, r.zone)
			if err != nil {
				return false
			}
			if _, isHost, _ := parseReverseWire(owner.Lower().wire, r.isV6RevZone); !isHost {
				return false
			}
		}
		return cr.rhsExt.strictInvert
	case TypeA, TypeAAAA:
		if !cr.lhsExt.strictInvert {
			return false
		}
		return cr.rhsIPInvert
	default:
		return false
	}
}

func (cr *compiledRange) compileRHSIPv4() {
	parts := splitTemplateByByte(cr.rhsRaw, '.')
	if len(parts) != 4 {
		return
	}
	hasMod := false
	strict := true
	for i := range 4 {
		cr.rhsIPv4Segs[i] = parts[i]
		ext := compileRangeExtractor(parts[i], cr.start, cr.lastIter, false)
		cr.rhsIPv4Ext[i] = ext
		if ext.modCount == 0 {
			lit, ok := renderTemplate(parts[i], cr.start)
			if !ok {
				return
			}
			v, err := strconv.ParseUint(lit, 10, 8)
			if err != nil {
				return
			}
			cr.rhsIPv4Fixed[i] = true
			cr.rhsIPv4Val[i] = byte(v)
		} else {
			hasMod = true
			if !ext.strictInvert {
				strict = false
			}
		}
	}
	if !hasMod {
		cr.rhsIPInvert = cr.start == cr.lastIter
		return
	}
	cr.rhsIPInvert = strict
}

func (cr *compiledRange) compileRHSIPv6() {
	// Expand "::" in the IPv6 template into 8 colon-separated hextet templates.
	hextets, ok := splitIPv6Template(cr.rhsRaw)
	if !ok {
		return
	}
	hasMod := false
	strict := true
	for i := range 8 {
		cr.rhsIPv6Segs[i] = hextets[i]
		ext := compileRangeExtractor(hextets[i], cr.start, cr.lastIter, true)
		cr.rhsIPv6Ext[i] = ext
		if ext.modCount == 0 {
			lit, ok := renderTemplate(hextets[i], cr.start)
			if !ok {
				return
			}
			v, err := strconv.ParseUint(lit, 16, 16)
			if err != nil {
				return
			}
			cr.rhsIPv6Fixed[i] = true
			cr.rhsIPv6Val[i] = uint16(v)
		} else {
			hasMod = true
			// A single hex/dec/oct modifier in a hextet is always strictly invertible;
			// multiple modifiers require strict extractor.
			if !ext.strictInvert {
				strict = false
			}
		}
	}
	if !hasMod {
		cr.rhsIPInvert = cr.start == cr.lastIter
		return
	}
	cr.rhsIPInvert = strict
}

func splitIPv6Template(segs []templateSeg) ([8][]templateSeg, bool) {
	var out [8][]templateSeg
	// First check whether any literal contains "::".
	parts := splitTemplateByByte(segs, ':')
	// Find empty parts produced by "::".
	emptyIdx := -1
	emptyCount := 0
	for i, p := range parts {
		if len(p) == 0 {
			emptyCount++
			if emptyIdx < 0 {
				emptyIdx = i
			}
		}
	}
	if emptyCount == 0 {
		if len(parts) != 8 {
			return out, false
		}
		for i := range 8 {
			out[i] = parts[i]
		}
		return out, true
	}
	// Handle "::" at start (e.g. "::1" -> ["", "", "1"]), end ("2001:db8::" -> ["2001","db8","",""]),
	// or middle ("2001:db8::1" -> ["2001","db8","","1"]), or "::" alone (["","",""]).
	var left, right [][]templateSeg
	switch {
	case len(parts) == 3 && len(parts[0]) == 0 && len(parts[1]) == 0 && len(parts[2]) == 0:
		// "::"
	case len(parts) >= 3 && len(parts[0]) == 0 && len(parts[1]) == 0:
		right = parts[2:]
	case len(parts) >= 3 && len(parts[len(parts)-1]) == 0 && len(parts[len(parts)-2]) == 0:
		left = parts[:len(parts)-2]
	default:
		if emptyCount != 1 {
			return out, false
		}
		left = parts[:emptyIdx]
		right = parts[emptyIdx+1:]
	}
	for _, p := range left {
		if len(p) == 0 {
			return out, false
		}
	}
	for _, p := range right {
		if len(p) == 0 {
			return out, false
		}
	}
	if len(left)+len(right) >= 8 {
		return out, false
	}
	zeroSeg := []templateSeg{{literal: "0"}}
	idx := 0
	for _, p := range left {
		out[idx] = p
		idx++
	}
	zeros := 8 - len(left) - len(right)
	for range zeros {
		out[idx] = zeroSeg
		idx++
	}
	for _, p := range right {
		out[idx] = p
		idx++
	}
	return out, true
}

func splitTemplateByByte(segs []templateSeg, sep byte) [][]templateSeg {
	var parts [][]templateSeg
	var cur []templateSeg
	for _, s := range segs {
		if s.isMod {
			cur = append(cur, s)
			continue
		}
		lit := s.literal
		for {
			idx := strings.IndexByte(lit, sep)
			if idx < 0 {
				if lit != "" {
					cur = append(cur, templateSeg{literal: lit})
				}
				break
			}
			if idx > 0 {
				cur = append(cur, templateSeg{literal: lit[:idx]})
			}
			parts = append(parts, cur)
			cur = nil
			lit = lit[idx+1:]
		}
	}
	parts = append(parts, cur)
	return parts
}

func boundaryIters(start, lastIter, step uint64) []uint64 {
	out := []uint64{start}
	if lastIter > start {
		if next := start + step; next < lastIter {
			out = append(out, next)
		}
		mid := start + (((lastIter - start) / step) / 2 * step)
		if mid != start && mid != lastIter && (len(out) < 2 || mid != out[1]) {
			out = append(out, mid)
		}
		out = append(out, lastIter)
	}
	return out
}

func parseGenerateTemplate(s string) ([]templateSeg, error) {
	var segs []templateSeg
	var lit strings.Builder
	flush := func() {
		if lit.Len() > 0 {
			segs = append(segs, templateSeg{literal: lit.String()})
			lit.Reset()
		}
	}
	for i := 0; i < len(s); {
		if s[i] != '$' {
			lit.WriteByte(s[i])
			i++
			continue
		}
		if i+1 < len(s) && s[i+1] == '$' {
			lit.WriteByte('$')
			i += 2
			continue
		}
		if i+1 < len(s) && s[i+1] == '{' {
			closeIdx := strings.IndexByte(s[i+2:], '}')
			if closeIdx < 0 {
				return nil, ErrGenerateModifier
			}
			inner := s[i+2 : i+2+closeIdx]
			mod, err := parseModifier(inner)
			if err != nil {
				return nil, err
			}
			flush()
			segs = append(segs, mod)
			i = i + 2 + closeIdx + 1
			continue
		}
		flush()
		segs = append(segs, templateSeg{isMod: true, offset: 0, width: 0, base: 'd'})
		i++
	}
	flush()
	return segs, nil
}

func parseModifier(inner string) (templateSeg, error) {
	if inner == "" {
		return templateSeg{}, ErrGenerateModifier
	}
	parts := strings.Split(inner, ",")
	if len(parts) > 3 {
		return templateSeg{}, ErrGenerateModifier
	}
	off, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return templateSeg{}, ErrGenerateModifier
	}
	width := 0
	if len(parts) >= 2 && parts[1] != "" {
		if !isAllDigits(parts[1]) {
			return templateSeg{}, ErrGenerateModifier
		}
		w, err := strconv.Atoi(parts[1])
		if err != nil || w < 0 || w > MaxGenerateModifierWidth {
			return templateSeg{}, ErrGenerateModifier
		}
		width = w
	}
	base := byte('d')
	if len(parts) == 3 {
		if len(parts[2]) != 1 {
			return templateSeg{}, ErrGenerateModifier
		}
		switch parts[2][0] {
		case 'd', 'o', 'x', 'X', 'n', 'N':
			base = parts[2][0]
		default:
			return templateSeg{}, ErrGenerateModifier
		}
	}
	return templateSeg{isMod: true, offset: off, width: width, base: base}, nil
}

// negOffsetMagnitude returns |offset| for any negative int64 without signed overflow.
func negOffsetMagnitude(offset int64) uint64 {
	if offset == math.MinInt64 {
		return 1 << 63
	}
	return uint64((-offset) & math.MaxInt64)
}

func applyOffset(iter uint64, offset int64) (uint64, bool) {
	if offset >= 0 {
		u := uint64(offset)
		if iter > math.MaxUint64-u {
			return 0, false
		}
		return iter + u, true
	}
	mag := negOffsetMagnitude(offset)
	if iter < mag {
		return 0, false
	}
	return iter - mag, true
}

func unapplyOffset(val uint64, offset int64) (uint64, bool) {
	if offset >= 0 {
		u := uint64(offset)
		if val < u {
			return 0, false
		}
		return val - u, true
	}
	mag := negOffsetMagnitude(offset)
	if val > math.MaxUint64-mag {
		return 0, false
	}
	return val + mag, true
}

func formatModifier(val uint64, width int, base byte) string {
	switch base {
	case 'd':
		s := strconv.FormatUint(val, 10)
		return padLeftZeros(s, width)
	case 'o':
		s := strconv.FormatUint(val, 8)
		return padLeftZeros(s, width)
	case 'x':
		s := strconv.FormatUint(val, 16)
		return padLeftZeros(s, width)
	case 'X':
		s := strings.ToUpper(strconv.FormatUint(val, 16))
		return padLeftZeros(s, width)
	case 'n', 'N':
		digits := "0123456789abcdef"
		if base == 'N' {
			digits = "0123456789ABCDEF"
		}
		// Compute minimum nibbles needed for val (at least 1 nibble "0" for val == 0).
		nibbles := 1
		for tmp := val >> 4; tmp > 0; tmp >>= 4 {
			nibbles++
		}
		targetLen := max(nibbles*2-1, width)
		buf := make([]byte, 0, targetLen)
		v := val
		for i := range nibbles {
			if i > 0 {
				buf = append(buf, '.')
			}
			buf = append(buf, digits[v&0x0f])
			v >>= 4
		}
		// BIND 9 semantics (named-checkzone -D): width is the minimum character length
		// including dots; pad alternately with '.' and '0' until len(buf) == width.
		for len(buf) < width {
			if buf[len(buf)-1] != '.' {
				buf = append(buf, '.')
			} else {
				buf = append(buf, '0')
			}
		}
		return string(buf)
	default:
		return strconv.FormatUint(val, 10)
	}
}

func padLeftZeros(s string, width int) string {
	if len(s) >= width {
		return s
	}
	var b strings.Builder
	b.Grow(width)
	for range width - len(s) {
		b.WriteByte('0')
	}
	b.WriteString(s)
	return b.String()
}

func parseModifierValue(tok string, base byte) (uint64, bool) {
	if tok == "" {
		return 0, false
	}
	switch base {
	case 'd':
		if !isAllDigits(tok) {
			return 0, false
		}
		v, err := strconv.ParseUint(tok, 10, 64)
		return v, err == nil
	case 'o':
		for i := range len(tok) {
			if tok[i] < '0' || tok[i] > '7' {
				return 0, false
			}
		}
		v, err := strconv.ParseUint(tok, 8, 64)
		return v, err == nil
	case 'x', 'X':
		for i := range len(tok) {
			if _, ok := parseHexByte(tok[i]); !ok {
				return 0, false
			}
		}
		v, err := strconv.ParseUint(tok, 16, 64)
		return v, err == nil
	case 'n', 'N':
		// BIND 9 character-width padding with an even width ends in a trailing dot (e.g. "0.1.0.0.").
		if len(tok)%2 == 0 {
			if len(tok) < 2 || tok[len(tok)-1] != '.' {
				return 0, false
			}
			tok = tok[:len(tok)-1]
		}
		nibbles := (len(tok) + 1) / 2
		if nibbles == 0 || nibbles > 16 {
			return 0, false
		}
		var val uint64
		for i := range nibbles {
			if i > 0 && tok[2*i-1] != '.' {
				return 0, false
			}
			d, ok := parseHexByte(tok[2*i])
			if !ok {
				return 0, false
			}
			val |= uint64(d) << (4 * i)
		}
		return val, true
	default:
		return 0, false
	}
}

func renderTemplate(segs []templateSeg, iter uint64) (string, bool) {
	var b strings.Builder
	for _, s := range segs {
		if !s.isMod {
			b.WriteString(s.literal)
			continue
		}
		val, ok := applyOffset(iter, s.offset)
		if !ok {
			return "", false
		}
		b.WriteString(formatModifier(val, s.width, s.base))
	}
	return b.String(), true
}

func renderLHSName(segs []templateSeg, iter uint64, zone Name) (Name, error) {
	text, ok := renderTemplate(segs, iter)
	if !ok {
		return Name{}, ErrGenerateModifier
	}
	return ParseRelativeName(text, zone)
}

// modAlwaysEndsWithDot reports whether a BIND 9 'n'/'N' modifier always renders with a
// trailing '.' across [start, lastIter] (which happens when width is even and covers all values).
func modAlwaysEndsWithDot(m templateSeg, start, lastIter uint64) bool {
	if !m.isMod || (m.base != 'n' && m.base != 'N') || m.width == 0 || m.width%2 != 0 {
		return false
	}
	v0, ok0 := applyOffset(start, m.offset)
	v1, ok1 := applyOffset(lastIter, m.offset)
	if !ok0 || !ok1 {
		return false
	}
	return strings.HasSuffix(formatModifier(v0, m.width, m.base), ".") &&
		strings.HasSuffix(formatModifier(v1, m.width, m.base), ".")
}

// stripZoneFromLHS removes a trailing zone suffix from an absolute LHS template
// and returns the relative template segments below zone with lowercased literals.
func stripZoneFromLHS(segs []templateSeg, zone Name, start, lastIter uint64) ([]templateSeg, error) {
	// Single "@" means the zone apex itself.
	if len(segs) == 1 && !segs[0].isMod && segs[0].literal == "@" {
		return nil, nil
	}
	out := make([]templateSeg, len(segs))
	copy(out, segs)
	for i := range out {
		if !out[i].isMod {
			out[i].literal = canonicalizeLHSRelLiteral(out[i].literal)
		}
	}
	// Check if the template ends with an unescaped trailing dot (absolute FQDN).
	if len(out) > 0 && !out[len(out)-1].isMod && hasUnescapedTrailingDot(out[len(out)-1].literal) {
		zoneStr := zone.Lower().String()
		last := out[len(out)-1].literal
		if zone.IsRoot() {
			out[len(out)-1].literal = strings.TrimSuffix(last, ".")
		} else {
			dotZone := "." + zoneStr
			switch {
			case strings.HasSuffix(last, dotZone):
				out[len(out)-1].literal = strings.TrimSuffix(last, dotZone)
			case len(out) == 1 && last == zoneStr:
				return nil, nil
			case len(out) >= 2 && last == zoneStr && modAlwaysEndsWithDot(out[len(out)-2], start, lastIter):
				// Even-width 'n'/'N' modifier supplied the separating dot before zoneStr;
				// strip zoneStr and trim the trailing dot from the relative copy's width.
				out = out[:len(out)-1]
				out[len(out)-1].width--
				return out, nil
			default:
				return nil, ErrGenerateOutsideZone
			}
		}
		if out[len(out)-1].literal == "" {
			out = out[:len(out)-1]
		}
	}
	return out, nil
}

func hasUnescapedTrailingDot(s string) bool {
	base, ok := strings.CutSuffix(s, ".")
	if !ok {
		return false
	}
	return (len(base)-len(strings.TrimRight(base, `\`)))%2 == 0
}

// canonicalizeLHSRelLiteral decodes RFC 1035 escapes in an LHS literal segment, lowercases
// ASCII letters, and re-escapes literal dots and backslashes (while keeping unescaped label
// separator dots as '.') so it matches relativeLowerLabels's canonical representation.
func canonicalizeLHSRelLiteral(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return asciiLower(s)
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		c := s[i]
		if c == '\\' {
			if dec, sz := unescape(s[i+1:]); sz > 0 {
				dec = lower(dec)
				if dec == '.' || dec == '\\' {
					b.WriteByte('\\')
				}
				b.WriteByte(dec)
				i += 1 + sz
				continue
			}
		}
		b.WriteByte(lower(c))
		i++
	}
	return b.String()
}

func modCanEmitChar(base byte, c byte) bool {
	c = lower(c)
	switch base {
	case 'd':
		return c >= '0' && c <= '9'
	case 'o':
		return c >= '0' && c <= '7'
	case 'x', 'X':
		return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
	case 'n', 'N':
		return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || c == '.'
	default:
		return true
	}
}

func modFormattedLenBounds(m templateSeg, start, lastIter uint64) (minLen, maxLen int) {
	v0, _ := applyOffset(start, m.offset)
	v1, _ := applyOffset(lastIter, m.offset)
	l0 := len(formatModifier(v0, m.width, m.base))
	l1 := len(formatModifier(v1, m.width, m.base))
	return min(l0, l1), max(l0, l1)
}

func compileRangeExtractor(segs []templateSeg, start, lastIter uint64, foldCase bool) rangeExtractor {
	norm := make([]templateSeg, len(segs))
	copy(norm, segs)
	if foldCase {
		for i := range norm {
			if !norm[i].isMod {
				norm[i].literal = asciiLower(norm[i].literal)
			}
		}
	}
	ext := rangeExtractor{
		segs:        norm,
		firstModIdx: -1,
		lastModIdx:  -1,
	}
	for i, s := range norm {
		if s.isMod {
			if ext.firstModIdx < 0 {
				ext.firstModIdx = i
			}
			ext.lastModIdx = i
			ext.modCount++
		}
	}
	if ext.modCount == 0 {
		if len(norm) == 1 {
			ext.prefixLower = norm[0].literal
		}
		ext.strictInvert = start == lastIter
		return ext
	}
	if ext.firstModIdx > 0 {
		ext.prefixLower = norm[0].literal
	}
	if ext.lastModIdx < len(norm)-1 {
		ext.suffixLower = norm[len(norm)-1].literal
	}

	if ext.modCount == 1 {
		ext.strictInvert = true
		ext.anchorKind = anchorSingle
		ext.anchorModIdx = ext.firstModIdx
		return ext
	}

	// Multiple placeholders: check if any two placeholders are directly adjacent
	// with variable width, which makes the template ambiguous for linked_pair.
	hasAdjacentVar := false
	for i := 0; i+1 < len(norm); i++ {
		if norm[i].isMod && norm[i+1].isMod {
			mnA, mxA := modFormattedLenBounds(norm[i], start, lastIter)
			mnB, mxB := modFormattedLenBounds(norm[i+1], start, lastIter)
			if mnA != mxA || mnB != mxB {
				hasAdjacentVar = true
				break
			}
		}
	}

	// 1) Try fixed formatted length on first or last modifier.
	firstMin, firstMax := modFormattedLenBounds(norm[ext.firstModIdx], start, lastIter)
	if firstMin == firstMax {
		ext.anchorKind = anchorFixedLen
		ext.anchorModIdx = ext.firstModIdx
		ext.anchorFixLen = firstMin
		ext.anchorFromEnd = false
		ext.strictInvert = !hasAdjacentVar
		return ext
	}
	lastMin, lastMax := modFormattedLenBounds(norm[ext.lastModIdx], start, lastIter)
	if lastMin == lastMax {
		ext.anchorKind = anchorFixedLen
		ext.anchorModIdx = ext.lastModIdx
		ext.anchorFixLen = lastMin
		ext.anchorFromEnd = true
		ext.strictInvert = !hasAdjacentVar
		return ext
	}

	// 2) Try delimiter immediately after first modifier whose first byte cannot appear in first modifier.
	if ext.firstModIdx+1 < len(norm) && !norm[ext.firstModIdx+1].isMod {
		sep := norm[ext.firstModIdx+1].literal
		if sep != "" && !modCanEmitChar(norm[ext.firstModIdx].base, sep[0]) {
			ext.anchorKind = anchorDelimiter
			ext.anchorModIdx = ext.firstModIdx
			ext.anchorSep = sep
			ext.anchorFromEnd = false
			ext.strictInvert = !hasAdjacentVar
			return ext
		}
	}

	// 3) Try delimiter immediately before last modifier whose last byte cannot appear in last modifier.
	if ext.lastModIdx > 0 && !norm[ext.lastModIdx-1].isMod {
		sep := norm[ext.lastModIdx-1].literal
		if sep != "" && !modCanEmitChar(norm[ext.lastModIdx].base, sep[len(sep)-1]) {
			ext.anchorKind = anchorDelimiter
			ext.anchorModIdx = ext.lastModIdx
			ext.anchorSep = sep
			ext.anchorFromEnd = true
			ext.strictInvert = !hasAdjacentVar
			return ext
		}
	}

	// 4) Non-strict bounded split fallback (for linked_pair: false only): tries at most
	// maxLen-minLen+1 candidate lengths for the first modifier (<= 63) and round-trip verifies.
	ext.anchorKind = anchorBoundedSplit
	ext.anchorModIdx = ext.firstModIdx
	ext.strictInvert = false
	return ext
}

// extract finds the unique iterator in [start, lastIter] aligned to step that renders to target.
func (e *rangeExtractor) extract(target string, start, lastIter, step uint64, foldCase bool) (uint64, bool) {
	if foldCase {
		target = asciiLower(target)
	}
	if e.modCount == 0 {
		if target == e.prefixLower {
			return start, true
		}
		return 0, false
	}
	if len(target) < len(e.prefixLower)+len(e.suffixLower) {
		return 0, false
	}
	if !strings.HasPrefix(target, e.prefixLower) || !strings.HasSuffix(target, e.suffixLower) {
		return 0, false
	}
	mid := target[len(e.prefixLower) : len(target)-len(e.suffixLower)]

	verify := func(tok string, mod templateSeg) (uint64, bool) {
		val, ok := parseModifierValue(tok, mod.base)
		if !ok {
			return 0, false
		}
		iter, ok := unapplyOffset(val, mod.offset)
		if !ok || iter < start || iter > lastIter || (iter-start)%step != 0 {
			return 0, false
		}
		rendered, ok := renderTemplate(e.segs, iter)
		if !ok {
			return 0, false
		}
		if foldCase {
			rendered = asciiLower(rendered)
		}
		if rendered != target {
			return 0, false
		}
		return iter, true
	}

	mod := e.segs[e.anchorModIdx]
	switch e.anchorKind {
	case anchorSingle:
		return verify(mid, mod)
	case anchorFixedLen:
		if len(mid) < e.anchorFixLen {
			return 0, false
		}
		if e.anchorFromEnd {
			return verify(mid[len(mid)-e.anchorFixLen:], mod)
		}
		return verify(mid[:e.anchorFixLen], mod)
	case anchorDelimiter:
		if e.anchorFromEnd {
			idx := strings.LastIndex(mid, e.anchorSep)
			if idx < 0 {
				return 0, false
			}
			return verify(mid[idx+len(e.anchorSep):], mod)
		}
		idx := strings.Index(mid, e.anchorSep)
		if idx < 0 {
			return 0, false
		}
		return verify(mid[:idx], mod)
	case anchorBoundedSplit:
		minL, maxL := modFormattedLenBounds(mod, start, lastIter)
		if maxL > len(mid) {
			maxL = len(mid)
		}
		for l := minL; l <= maxL; l++ {
			if iter, ok := verify(mid[:l], mod); ok {
				return iter, true
			}
		}
		return 0, false
	default:
		return 0, false
	}
}

// compileLabelSpecs splits relSegs into DNS labels in right-to-left order (closest to zone first)
// so ENT detection runs in O(number of labels).
func compileLabelSpecs(relSegs []templateSeg, start, lastIter uint64) ([]labelSpec, error) {
	if len(relSegs) == 0 {
		return nil, nil
	}
	// Expand even-width 'n'/'N' modifiers that always end with '.' (e.g. "${0,8,n}v6dot")
	// into an odd-width nibble modifier followed by an explicit '.' label separator.
	expanded := make([]templateSeg, 0, len(relSegs))
	for _, s := range relSegs {
		if modAlwaysEndsWithDot(s, start, lastIter) {
			m := s
			m.width--
			expanded = append(expanded, m, templateSeg{literal: "."})
			continue
		}
		expanded = append(expanded, s)
	}
	// Split on unescaped dots inside literal segments.
	parts := splitTemplateByUnescapedDot(expanded)
	specs := make([]labelSpec, 0, len(parts))
	for i := len(parts) - 1; i >= 0; i-- {
		p := parts[i]
		if len(p) == 0 {
			return nil, ErrGenerateSyntax
		}
		ls := labelSpec{segs: p}
		mods := 0
		for _, s := range p {
			if s.isMod {
				mods++
			}
		}
		if mods == 0 {
			ls.fixedLower = asciiLower(p[0].literal)
		} else {
			ls.hasMod = true
			if len(p) == 1 && (p[0].base == 'n' || p[0].base == 'N') {
				ls.singleNMod = true
				ls.nMod = p[0]
				minL, maxL := modFormattedLenBounds(p[0], start, lastIter)
				ls.nMinNibbles = (minL + 1) / 2
				ls.nMaxNibbles = (maxL + 1) / 2
			}
		}
		specs = append(specs, ls)
	}
	return specs, nil
}

func splitTemplateByUnescapedDot(segs []templateSeg) [][]templateSeg {
	var parts [][]templateSeg
	var cur []templateSeg
	for _, s := range segs {
		if s.isMod {
			cur = append(cur, s)
			continue
		}
		lit := s.literal
		segStart := 0
		escaped := false
		for i := 0; i < len(lit); i++ {
			c := lit[i]
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '.' {
				if i > segStart {
					cur = append(cur, templateSeg{literal: lit[segStart:i]})
				}
				parts = append(parts, cur)
				cur = nil
				segStart = i + 1
			}
		}
		if segStart < len(lit) {
			cur = append(cur, templateSeg{literal: lit[segStart:]})
		}
	}
	parts = append(parts, cur)
	return parts
}

// matchRangeENT reports whether relLabels (right-to-left, closest to zone first)
// is a strict ancestor Empty Non-Terminal of at least one generated leaf name.
func (cr *compiledRange) matchRangeENT(relLabels []string) bool {
	if len(relLabels) == 0 || len(cr.lhsLabels) == 0 {
		return false
	}
	return cr.matchRangeENTAt(relLabels, 0, 0, cr.start, cr.lastIter)
}

func (cr *compiledRange) matchRangeENTAt(relLabels []string, si, qi int, iterLo, iterHi uint64) bool {
	if qi == len(relLabels) {
		// All query labels matched; ensure there is at least one more generated label below
		// and at least one aligned valid iterator in [iterLo, iterHi].
		return si < len(cr.lhsLabels) && hasAlignedIterInRange(iterLo, iterHi, cr.start, cr.step)
	}
	if si >= len(cr.lhsLabels) {
		return false
	}
	ls := &cr.lhsLabels[si]
	if !ls.hasMod {
		if relLabels[qi] != unescapeLabelLower(ls.fixedLower) {
			return false
		}
		return cr.matchRangeENTAt(relLabels, si+1, qi+1, iterLo, iterHi)
	}
	if ls.singleNMod {
		rem := len(relLabels) - qi
		isLastSpec := si == len(cr.lhsLabels)-1
		// Test each valid rendered nibble width for this modifier (bounded by <= 32, O(1)).
		for totalNib := ls.nMinNibbles; totalNib <= ls.nMaxNibbles; totalNib++ {
			if rem < totalNib {
				// Query terminates strictly inside this nibble block -> valid ENT if prefix matches.
				if nibblePrefixMatchesRange(relLabels[qi:], totalNib, ls.nMod.width, ls.nMod.offset, iterLo, iterHi, cr.start, cr.step) {
					return true
				}
				continue
			}
			if isLastSpec && rem == totalNib {
				// Consuming all nibbles of the final template spec reaches a leaf, not an ENT.
				continue
			}
			if !isLastSpec {
				// Consume all totalNib nibbles of this modifier and continue matching deeper specs.
				var tok strings.Builder
				tok.Grow(totalNib*2 - 1)
				valid := true
				for k := totalNib - 1; k >= 0; k-- {
					lbl := relLabels[qi+k]
					if len(lbl) != 1 {
						valid = false
						break
					}
					if k < totalNib-1 {
						tok.WriteByte('.')
					}
					tok.WriteByte(lbl[0])
				}
				if !valid {
					continue
				}
				val, ok := parseModifierValue(tok.String(), ls.nMod.base)
				if !ok {
					continue
				}
				// Verify exact rendered nibble count matches totalNib (reject spurious leading zeros).
				if (len(formatModifier(val, ls.nMod.width, ls.nMod.base))+1)/2 != totalNib {
					continue
				}
				iter, ok := unapplyOffset(val, ls.nMod.offset)
				if !ok || iter < iterLo || iter > iterHi || (iter-cr.start)%cr.step != 0 {
					continue
				}
				if cr.matchRangeENTAt(relLabels, si+1, qi+totalNib, iter, iter) {
					return true
				}
			}
		}
		return false
	}
	// Non-nibble dynamic label (always a single DNS label): extract iterator in O(1).
	ext := compileRangeExtractor(ls.segs, cr.start, cr.lastIter, true)
	iter, ok := ext.extract(relLabels[qi], iterLo, iterHi, cr.step, true)
	if !ok {
		return false
	}
	return cr.matchRangeENTAt(relLabels, si+1, qi+1, iter, iter)
}

func nibblePrefixMatchesRange(topLabels []string, totalNibbles, width int, offset int64, iterLo, iterHi, start, step uint64) bool {
	if len(topLabels) == 0 || len(topLabels) > totalNibbles {
		return false
	}
	// If totalNibbles exceeds the forced minimum nibble count for BIND character width
	// (ceil(width/2), at least 1), the most significant nibble cannot be zero.
	minForcedNibbles := max(1, (width+1)/2)
	if totalNibbles > minForcedNibbles && topLabels[0] == "0" {
		return false
	}
	var prefixVal uint64
	for idx, lbl := range topLabels {
		if len(lbl) != 1 {
			return false
		}
		d, ok := parseHexByte(lbl[0])
		if !ok {
			return false
		}
		nibPos := totalNibbles - 1 - idx
		if nibPos >= 16 {
			if d != 0 {
				return false
			}
			continue
		}
		prefixVal |= uint64(d) << (4 * nibPos)
	}
	freeNibbles := totalNibbles - len(topLabels)
	var loVal, hiVal uint64
	if freeNibbles >= 16 {
		loVal = 0
		hiVal = math.MaxUint64
	} else {
		loVal = prefixVal
		mask := (uint64(1) << (4 * freeNibbles)) - 1
		hiVal = prefixVal | mask
	}
	// Also enforce that val actually renders with totalNibbles (when width < totalNibbles, MSB > 0).
	return valRangeHasAlignedIter(loVal, hiVal, offset, iterLo, iterHi, start, step)
}

func valRangeHasAlignedIter(loVal, hiVal uint64, offset int64, iterLo, iterHi, start, step uint64) bool {
	// Convert [loVal, hiVal] to iterator bounds via unapplyOffset.
	var loIt, hiIt uint64
	if offset >= 0 {
		u := uint64(offset)
		if hiVal < u {
			return false
		}
		if loVal > u {
			loIt = loVal - u
		}
		hiIt = hiVal - u
	} else {
		mag := negOffsetMagnitude(offset)
		if loVal > math.MaxUint64-mag {
			return false
		}
		loIt = loVal + mag
		if hiVal > math.MaxUint64-mag {
			hiIt = math.MaxUint64
		} else {
			hiIt = hiVal + mag
		}
	}
	if loIt < iterLo {
		loIt = iterLo
	}
	if hiIt > iterHi {
		hiIt = iterHi
	}
	return hasAlignedIterInRange(loIt, hiIt, start, step)
}

func hasAlignedIterInRange(lo, hi, start, step uint64) bool {
	if lo > hi {
		return false
	}
	if lo < start {
		lo = start
	}
	if lo > hi {
		return false
	}
	rem := (lo - start) % step
	if rem == 0 {
		return true
	}
	add := step - rem
	if lo > math.MaxUint64-add {
		return false
	}
	return lo+add <= hi
}

func unescapeLabelLower(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return asciiLower(s)
	}
	n, err := ParseName(s + ".")
	if err != nil || len(n.wire) == 0 {
		return asciiLower(s)
	}
	return asciiLower(n.wire[1 : 1+int(n.wire[0])])
}

// --- CIDR mode compilation ---

func (r *CompiledGenerateRule) compileCIDR() error {
	spec := r.spec
	pfx, err := netip.ParsePrefix(strings.TrimSpace(spec.CIDR))
	if err != nil || !pfx.IsValid() || pfx.Addr().Is4In6() {
		return ErrGenerateCIDR
	}
	pfx = pfx.Masked()
	isV6 := pfx.Addr().Is6()

	switch r.typ {
	case TypePTR:
		if isV6 && !r.isV6RevZone {
			return ErrGenerateOutsideZone
		}
		if !isV6 && !r.isV4RevZone {
			return ErrGenerateOutsideZone
		}
		if r.hasRevPfx && !r.revZonePfx.Overlaps(pfx) {
			return ErrGenerateOutsideZone
		}
	case TypeA:
		if isV6 {
			return ErrGenerateType
		}
	case TypeAAAA:
		if !isV6 {
			return ErrGenerateType
		}
	default:
		return ErrGenerateType
	}

	sep := spec.Separator
	if sep == "" {
		sep = "-"
	}
	if !validAutoPTRFragment(sep, true) {
		return ErrGenerateTemplate
	}
	tpl := strings.TrimSpace(spec.Template)
	if tpl == "" {
		return ErrGenerateTemplate
	}
	segs, err := parseCIDRTemplate(tpl, isV6)
	if err != nil {
		return err
	}

	cc := &compiledCIDR{
		prefix:  pfx,
		isV6:    isV6,
		sep:     sep,
		tplSegs: segs,
	}

	// Track which IPv4 octets vary across prefix and which placeholders exist.
	if !isV6 {
		bits := pfx.Bits()
		for k := range 4 {
			if bits < (k+1)*8 {
				cc.varOctMask |= 1 << k
			}
		}
	}
	for _, s := range segs {
		switch s.kind {
		case cidrSegIP, cidrSegIPDash, cidrSegIPDot, cidrSegIPHex:
			cc.hasFullIP = true
		case cidrSegOct1:
			cc.tplOctMask |= 1 << 0
		case cidrSegOct2:
			cc.tplOctMask |= 1 << 1
		case cidrSegOct3:
			cc.tplOctMask |= 1 << 2
		case cidrSegOct4:
			cc.tplOctMask |= 1 << 3
		}
	}

	// Validate boundary IPs (first and last IP in prefix).
	firstIP := pfx.Addr()
	lastIP := lastPrefixAddr(pfx)
	for _, ip := range []netip.Addr{firstIP, lastIP} {
		host, err := cc.renderHostname(ip, r.zone)
		if err != nil {
			return err
		}
		if r.typ != TypePTR && !host.IsSubdomainOf(r.zone) {
			return ErrGenerateOutsideZone
		}
		if r.typ == TypePTR && ValidateData(TypePTR, host.AppendWire(nil)) != nil {
			return ErrGenerateTemplate
		}
	}

	// Compute longest fixed domain suffix of Template for InferLinkedZone / TargetDomain.
	cc.targetSuffix = cc.computeTargetSuffix(firstIP, r.zone)

	// Check strict O(1) invertibility of Template <-> IP within prefix.
	cc.invertible = cc.checkInvertibility()

	// For forward zones (A/AAAA), strip zone suffix so Synthesize matches relative labels in O(1),
	// and require strict invertibility (since QNAME must map uniquely to an IP in O(1)).
	if r.typ == TypeA || r.typ == TypeAAAA {
		if !cc.invertible {
			return ErrGenerateNotInvertible
		}
		relSegs, err := stripZoneFromCIDRTemplate(segs, r.zone)
		if err != nil {
			return err
		}
		cc.tplRelSegs = relSegs
		cc.tplLabels = compileCIDRLabelSpecs(relSegs, cc.isV6, cc.sep)
	} else if spec.LinkedPair && !cc.invertible {
		return ErrGenerateNotInvertible
	}

	r.cidr = cc
	return nil
}

func parseCIDRTemplate(tpl string, isV6 bool) ([]cidrSeg, error) {
	var segs []cidrSeg
	var lit strings.Builder
	flush := func() {
		if lit.Len() > 0 {
			segs = append(segs, cidrSeg{kind: cidrSegLiteral, literal: lit.String()})
			lit.Reset()
		}
	}
	for i := 0; i < len(tpl); {
		if tpl[i] != '{' {
			if tpl[i] == '}' {
				return nil, ErrGenerateTemplate
			}
			lit.WriteByte(tpl[i])
			i++
			continue
		}
		end := strings.IndexByte(tpl[i+1:], '}')
		if end < 0 {
			return nil, ErrGenerateTemplate
		}
		name := tpl[i+1 : i+1+end]
		var kind cidrSegKind
		switch name {
		case "ip":
			kind = cidrSegIP
		case "ip-dash":
			kind = cidrSegIPDash
		case "ip-dot":
			kind = cidrSegIPDot
		case "ip-hex":
			kind = cidrSegIPHex
		case "oct1":
			if isV6 {
				return nil, ErrGenerateTemplate
			}
			kind = cidrSegOct1
		case "oct2":
			if isV6 {
				return nil, ErrGenerateTemplate
			}
			kind = cidrSegOct2
		case "oct3":
			if isV6 {
				return nil, ErrGenerateTemplate
			}
			kind = cidrSegOct3
		case "oct4":
			if isV6 {
				return nil, ErrGenerateTemplate
			}
			kind = cidrSegOct4
		default:
			return nil, ErrGenerateTemplate
		}
		flush()
		segs = append(segs, cidrSeg{kind: kind})
		i = i + 1 + end + 1
	}
	flush()
	return segs, nil
}

func (cc *compiledCIDR) checkInvertibility() bool {
	// 1. Check whether template covers all variable bits of prefix.
	if cc.isV6 {
		if cc.prefix.Bits() < 128 && !cc.hasFullIP {
			return false
		}
	} else {
		if cc.varOctMask != 0 && !cc.hasFullIP && (cc.tplOctMask&cc.varOctMask) != cc.varOctMask {
			return false
		}
	}
	// 2. Check separator ambiguity for {ip} / {ip-dash}.
	for _, s := range cc.tplSegs {
		if s.kind == cidrSegIP || s.kind == cidrSegIPDash {
			if cc.isV6 {
				// Separator cannot start or end with a hex digit.
				if _, ok := parseHexByte(cc.sep[0]); ok {
					return false
				}
				if _, ok := parseHexByte(cc.sep[len(cc.sep)-1]); ok {
					return false
				}
			} else if isDigit(cc.sep[0]) || isDigit(cc.sep[len(cc.sep)-1]) {
				return false
			}
		}
	}
	// 3. No two dynamic segments may be directly adjacent unless the left segment has fixed
	// formatted width (ip-hex for IPv4/IPv6, or fixed-width IPv6 group placeholders), because
	// variable-width IPv4 decimal segments would greedily consume leading digits of the next segment.
	for i := 0; i+1 < len(cc.tplSegs); i++ {
		a, b := cc.tplSegs[i], cc.tplSegs[i+1]
		if a.kind != cidrSegLiteral && b.kind != cidrSegLiteral {
			aFixed := a.kind == cidrSegIPHex || (cc.isV6 && (a.kind == cidrSegIP || a.kind == cidrSegIPDash || a.kind == cidrSegIPDot))
			if !aFixed {
				return false
			}
		}
		// A literal immediately after a variable-length IPv4 decimal segment cannot start with a digit.
		if !cc.isV6 && a.kind != cidrSegLiteral && a.kind != cidrSegIPHex && b.kind == cidrSegLiteral {
			if b.literal != "" && isDigit(b.literal[0]) {
				return false
			}
		}
	}
	return true
}

func (cc *compiledCIDR) renderString(ip netip.Addr) string {
	var b strings.Builder
	b.Grow(64)
	if cc.isV6 {
		a := ip.As16()
		for _, s := range cc.tplSegs {
			switch s.kind {
			case cidrSegLiteral:
				b.WriteString(s.literal)
			case cidrSegIP, cidrSegIPDash:
				writeIPv6Groups(&b, a, cc.sep)
			case cidrSegIPDot:
				writeIPv6Groups(&b, a, ".")
			case cidrSegIPHex:
				writeHexBytes(&b, a[:])
			}
		}
		return b.String()
	}
	a := ip.As4()
	for _, s := range cc.tplSegs {
		switch s.kind {
		case cidrSegLiteral:
			b.WriteString(s.literal)
		case cidrSegIP, cidrSegIPDash:
			fmt.Fprintf(&b, "%d%s%d%s%d%s%d", a[0], cc.sep, a[1], cc.sep, a[2], cc.sep, a[3])
		case cidrSegIPDot:
			fmt.Fprintf(&b, "%d.%d.%d.%d", a[0], a[1], a[2], a[3])
		case cidrSegIPHex:
			writeHexBytes(&b, a[:])
		case cidrSegOct1:
			b.WriteString(strconv.Itoa(int(a[0])))
		case cidrSegOct2:
			b.WriteString(strconv.Itoa(int(a[1])))
		case cidrSegOct3:
			b.WriteString(strconv.Itoa(int(a[2])))
		case cidrSegOct4:
			b.WriteString(strconv.Itoa(int(a[3])))
		}
	}
	return b.String()
}

func writeIPv6Groups(b *strings.Builder, a [16]byte, sep string) {
	const hex = "0123456789abcdef"
	for g := range 8 {
		if g > 0 {
			b.WriteString(sep)
		}
		hi, lo := a[2*g], a[2*g+1]
		b.WriteByte(hex[hi>>4])
		b.WriteByte(hex[hi&0x0f])
		b.WriteByte(hex[lo>>4])
		b.WriteByte(hex[lo&0x0f])
	}
}

func writeHexBytes(b *strings.Builder, data []byte) {
	const hex = "0123456789abcdef"
	for _, v := range data {
		b.WriteByte(hex[v>>4])
		b.WriteByte(hex[v&0x0f])
	}
}

func (cc *compiledCIDR) renderHostname(ip netip.Addr, zone Name) (Name, error) {
	return ParseRelativeName(cc.renderString(ip), zone)
}

func (cc *compiledCIDR) computeTargetSuffix(sampleIP netip.Addr, zone Name) Name {
	// Take the trailing literal after the last placeholder.
	lastDyn := -1
	for i, s := range cc.tplSegs {
		if s.kind != cidrSegLiteral {
			lastDyn = i
		}
	}
	if lastDyn < 0 {
		if n, err := cc.renderHostname(sampleIP, zone); err == nil {
			return n.Lower()
		}
		return Name{}
	}
	if lastDyn == len(cc.tplSegs)-1 {
		return zone.Lower()
	}
	tail := cc.tplSegs[lastDyn+1].literal
	if dot := strings.IndexByte(tail, '.'); dot >= 0 {
		if n, err := ParseRelativeName(tail[dot+1:], zone); err == nil {
			return n.Lower()
		}
	}
	return zone.Lower()
}

func stripZoneFromCIDRTemplate(segs []cidrSeg, zone Name) ([]cidrSeg, error) {
	out := make([]cidrSeg, len(segs))
	copy(out, segs)
	for i := range out {
		if out[i].kind == cidrSegLiteral {
			out[i].literal = asciiLower(out[i].literal)
		}
	}
	if len(out) > 0 && out[len(out)-1].kind == cidrSegLiteral && hasUnescapedTrailingDot(out[len(out)-1].literal) {
		zoneStr := zone.Lower().String()
		last := out[len(out)-1].literal
		if zone.IsRoot() {
			out[len(out)-1].literal = strings.TrimSuffix(last, ".")
		} else {
			dotZone := "." + zoneStr
			switch {
			case strings.HasSuffix(last, dotZone):
				out[len(out)-1].literal = strings.TrimSuffix(last, dotZone)
			case len(out) == 1 && last == zoneStr:
				return nil, nil
			default:
				return nil, ErrGenerateOutsideZone
			}
		}
		if out[len(out)-1].literal == "" {
			out = out[:len(out)-1]
		}
	}
	return out, nil
}

func expandMultiLabelCIDRSegs(relSegs []cidrSeg, isV6 bool, sep string) []cidrSeg {
	out := make([]cidrSeg, 0, len(relSegs))
	sepHasDot := strings.ContainsRune(sep, '.')
	for _, s := range relSegs {
		var useSep string
		switch s.kind {
		case cidrSegIPDot:
			useSep = "."
		case cidrSegIP, cidrSegIPDash:
			if !sepHasDot {
				out = append(out, s)
				continue
			}
			useSep = sep
		default:
			out = append(out, s)
			continue
		}
		if !isV6 {
			for k := range 4 {
				if k > 0 && useSep != "" {
					out = append(out, cidrSeg{kind: cidrSegLiteral, literal: asciiLower(useSep)})
				}
				out = append(out, cidrSeg{kind: cidrSegOct1 + cidrSegKind(k)})
			}
		} else {
			for g := range 8 {
				if g > 0 && useSep != "" {
					out = append(out, cidrSeg{kind: cidrSegLiteral, literal: asciiLower(useSep)})
				}
				out = append(out, cidrSeg{kind: cidrSegV6Grp0 + cidrSegKind(g)})
			}
		}
	}
	return out
}

func compileCIDRLabelSpecs(relSegs []cidrSeg, isV6 bool, sep string) []cidrLabelSpec {
	if len(relSegs) == 0 {
		return nil
	}
	expanded := expandMultiLabelCIDRSegs(relSegs, isV6, sep)
	var parts [][]cidrSeg
	var cur []cidrSeg
	appendLit := func(lit string) {
		if lit == "" {
			return
		}
		if len(cur) > 0 && cur[len(cur)-1].kind == cidrSegLiteral {
			cur[len(cur)-1].literal += lit
			return
		}
		cur = append(cur, cidrSeg{kind: cidrSegLiteral, literal: lit})
	}
	for _, s := range expanded {
		if s.kind != cidrSegLiteral {
			cur = append(cur, s)
			continue
		}
		lit := s.literal
		for {
			idx := strings.IndexByte(lit, '.')
			if idx < 0 {
				appendLit(lit)
				break
			}
			appendLit(lit[:idx])
			parts = append(parts, cur)
			cur = nil
			lit = lit[idx+1:]
		}
	}
	parts = append(parts, cur)

	specs := make([]cidrLabelSpec, 0, len(parts))
	for i := len(parts) - 1; i >= 0; i-- {
		p := parts[i]
		ls := cidrLabelSpec{segs: p}
		if len(p) == 1 && p[0].kind == cidrSegLiteral {
			ls.fixedLower = asciiLower(p[0].literal)
		} else {
			ls.hasDyn = true
		}
		specs = append(specs, ls)
	}
	return specs
}

// extractIP extracts the IP address represented by relative hostname relQName in O(1).
func (cc *compiledCIDR) extractIP(relQName string, zone Name) (netip.Addr, bool) {
	s := asciiLower(relQName)
	var v4 [4]byte
	var v6 [16]byte
	if cc.isV6 {
		v6 = cc.prefix.Addr().As16()
	} else {
		v4 = cc.prefix.Addr().As4()
	}

	pos := 0
	for i, seg := range cc.tplRelSegs {
		switch seg.kind {
		case cidrSegLiteral:
			if !strings.HasPrefix(s[pos:], seg.literal) {
				return netip.Addr{}, false
			}
			pos += len(seg.literal)
		case cidrSegIPHex:
			wantLen := 8
			if cc.isV6 {
				wantLen = 32
			}
			if pos+wantLen > len(s) {
				return netip.Addr{}, false
			}
			tok := s[pos : pos+wantLen]
			pos += wantLen
			if cc.isV6 {
				if !parseHexInto(tok, v6[:]) {
					return netip.Addr{}, false
				}
			} else if !parseHexInto(tok, v4[:]) {
				return netip.Addr{}, false
			}
		case cidrSegIP, cidrSegIPDash, cidrSegIPDot:
			sep := cc.sep
			if seg.kind == cidrSegIPDot {
				sep = "."
			}
			if cc.isV6 {
				// 8 groups of 4 hex digits separated by sep.
				wantLen := 8*4 + 7*len(sep)
				if pos+wantLen > len(s) {
					return netip.Addr{}, false
				}
				if !parseIPv6Groups(s[pos:pos+wantLen], sep, &v6) {
					return netip.Addr{}, false
				}
				pos += wantLen
			} else {
				consumed, ok := parseIPv4Sep(s[pos:], sep, &v4)
				if !ok {
					return netip.Addr{}, false
				}
				pos += consumed
			}
		case cidrSegOct1, cidrSegOct2, cidrSegOct3, cidrSegOct4:
			// Read 1..3 decimal digits bounded by next literal (or end of string).
			end := pos
			maxEnd := min(pos+3, len(s))
			for end < maxEnd && isDigit(s[end]) {
				end++
			}
			if end == pos {
				return netip.Addr{}, false
			}
			// If next segment is a literal that starts with something, we stopped at non-digit.
			_ = i
			oct, ok := parseStrictOctet(s[pos:end])
			if !ok {
				return netip.Addr{}, false
			}
			v4[seg.kind-cidrSegOct1] = oct
			pos = end
		}
	}
	if pos != len(s) {
		return netip.Addr{}, false
	}

	var addr netip.Addr
	if cc.isV6 {
		addr = netip.AddrFrom16(v6)
	} else {
		addr = netip.AddrFrom4(v4)
	}
	if !cc.prefix.Contains(addr) {
		return netip.Addr{}, false
	}
	// Round-trip confirmation for 0 false positives.
	rendered, err := cc.renderHostname(addr, zone)
	if err != nil {
		return netip.Addr{}, false
	}
	fullQName, err := ParseRelativeName(relQName, zone)
	if err != nil || !rendered.Equal(fullQName) {
		return netip.Addr{}, false
	}
	return addr, true
}

func parseHexInto(s string, dst []byte) bool {
	if len(s) != len(dst)*2 {
		return false
	}
	for i := range dst {
		hi, ok1 := parseHexByte(s[2*i])
		lo, ok2 := parseHexByte(s[2*i+1])
		if !ok1 || !ok2 {
			return false
		}
		dst[i] = (hi << 4) | lo
	}
	return true
}

func parseIPv6Groups(s, sep string, dst *[16]byte) bool {
	off := 0
	for g := range 8 {
		if g > 0 {
			if !strings.HasPrefix(s[off:], sep) {
				return false
			}
			off += len(sep)
		}
		if off+4 > len(s) {
			return false
		}
		if !parseHexInto(s[off:off+4], dst[2*g:2*g+2]) {
			return false
		}
		off += 4
	}
	return off == len(s)
}

func parseIPv4Sep(s, sep string, dst *[4]byte) (int, bool) {
	off := 0
	for g := range 4 {
		if g > 0 {
			if !strings.HasPrefix(s[off:], sep) {
				return 0, false
			}
			off += len(sep)
		}
		end := off
		maxEnd := min(off+3, len(s))
		for end < maxEnd && isDigit(s[end]) {
			end++
		}
		oct, ok := parseStrictOctet(s[off:end])
		if !ok {
			return 0, false
		}
		dst[g] = oct
		off = end
	}
	return off, true
}

func parseStrictOctet(s string) (byte, bool) {
	if len(s) == 0 || len(s) > 3 {
		return 0, false
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, false
	}
	var v uint16
	for i := range len(s) {
		if !isDigit(s[i]) {
			return 0, false
		}
		v = v*10 + uint16(s[i]-'0')
	}
	if v > 255 {
		return 0, false
	}
	return byte(v), true
}

// matchForwardENT checks whether relLabels (right-to-left) is a valid RFC 8020 ENT
// for a forward CIDR rule (e.g. "pool.clients", "h-{ip-dot}-x", or dotted Separator).
func (cc *compiledCIDR) matchForwardENT(relLabels []string) bool {
	if len(relLabels) == 0 || len(relLabels) >= len(cc.tplLabels) {
		return false
	}
	var seenV4 [4]byte
	var seenV4Mask uint8
	var seenV6 [8]uint16
	var seenV6Mask uint8
	for i, lbl := range relLabels {
		ls := &cc.tplLabels[i]
		if !ls.hasDyn {
			if lbl != ls.fixedLower {
				return false
			}
			continue
		}
		if !cc.matchCIDRLabel(ls.segs, lbl, &seenV4, &seenV4Mask, &seenV6, &seenV6Mask) {
			return false
		}
	}
	return true
}

func (cc *compiledCIDR) matchCIDRLabel(segs []cidrSeg, lbl string, seenV4 *[4]byte, seenV4Mask *uint8, seenV6 *[8]uint16, seenV6Mask *uint8) bool {
	s := asciiLower(lbl)
	pos := 0
	bits := cc.prefix.Bits()
	checkOct := func(idx int, val byte) bool {
		bit := uint8(1 << idx)
		if (*seenV4Mask&bit) != 0 && seenV4[idx] != val {
			return false
		}
		base := cc.prefix.Addr().As4()
		startBit := idx * 8
		if bits > startBit {
			constrained := min(bits-startBit, 8)
			mask := byte(0xff << (8 - constrained))
			if (val & mask) != (base[idx] & mask) {
				return false
			}
		}
		seenV4[idx] = val
		*seenV4Mask |= bit
		return true
	}
	checkGrp := func(idx int, val uint16) bool {
		bit := uint8(1 << idx)
		if (*seenV6Mask&bit) != 0 && seenV6[idx] != val {
			return false
		}
		base := cc.prefix.Addr().As16()
		startBit := idx * 16
		if bits > startBit {
			constrained := min(bits-startBit, 16)
			mask := uint16(0xffff << (16 - constrained))
			want := binary.BigEndian.Uint16(base[2*idx : 2*idx+2])
			if (val & mask) != (want & mask) {
				return false
			}
		}
		seenV6[idx] = val
		*seenV6Mask |= bit
		return true
	}

	for _, seg := range segs {
		switch seg.kind {
		case cidrSegLiteral:
			if !strings.HasPrefix(s[pos:], seg.literal) {
				return false
			}
			pos += len(seg.literal)
		case cidrSegIPHex:
			wantLen := 8
			if cc.isV6 {
				wantLen = 32
			}
			if pos+wantLen > len(s) {
				return false
			}
			tok := s[pos : pos+wantLen]
			pos += wantLen
			if cc.isV6 {
				var v6 [16]byte
				if !parseHexInto(tok, v6[:]) || !cc.prefix.Contains(netip.AddrFrom16(v6)) {
					return false
				}
				for g := range 8 {
					if !checkGrp(g, binary.BigEndian.Uint16(v6[2*g:2*g+2])) {
						return false
					}
				}
			} else {
				var v4 [4]byte
				if !parseHexInto(tok, v4[:]) || !cc.prefix.Contains(netip.AddrFrom4(v4)) {
					return false
				}
				for k := range 4 {
					if !checkOct(k, v4[k]) {
						return false
					}
				}
			}
		case cidrSegIP, cidrSegIPDash:
			if cc.isV6 {
				wantLen := 8*4 + 7*len(cc.sep)
				if pos+wantLen > len(s) {
					return false
				}
				var v6 [16]byte
				if !parseIPv6Groups(s[pos:pos+wantLen], cc.sep, &v6) || !cc.prefix.Contains(netip.AddrFrom16(v6)) {
					return false
				}
				for g := range 8 {
					if !checkGrp(g, binary.BigEndian.Uint16(v6[2*g:2*g+2])) {
						return false
					}
				}
				pos += wantLen
			} else {
				var v4 [4]byte
				consumed, ok := parseIPv4Sep(s[pos:], cc.sep, &v4)
				if !ok || !cc.prefix.Contains(netip.AddrFrom4(v4)) {
					return false
				}
				for k := range 4 {
					if !checkOct(k, v4[k]) {
						return false
					}
				}
				pos += consumed
			}
		case cidrSegOct1, cidrSegOct2, cidrSegOct3, cidrSegOct4:
			end := pos
			maxEnd := min(pos+3, len(s))
			for end < maxEnd && isDigit(s[end]) {
				end++
			}
			oct, ok := parseStrictOctet(s[pos:end])
			if !ok || !checkOct(int(seg.kind-cidrSegOct1), oct) {
				return false
			}
			pos = end
		case cidrSegV6Grp0, cidrSegV6Grp1, cidrSegV6Grp2, cidrSegV6Grp3,
			cidrSegV6Grp4, cidrSegV6Grp5, cidrSegV6Grp6, cidrSegV6Grp7:
			if pos+4 > len(s) {
				return false
			}
			var grp [2]byte
			if !parseHexInto(s[pos:pos+4], grp[:]) {
				return false
			}
			if !checkGrp(int(seg.kind-cidrSegV6Grp0), binary.BigEndian.Uint16(grp[:])) {
				return false
			}
			pos += 4
		default:
			return false
		}
	}
	return pos == len(s)
}

// --- Public accessors and Synthesize ---

// Spec returns the normalized specification used to compile r.
func (r *CompiledGenerateRule) Spec() GenerateRuleSpec { return r.spec }

// Zone returns the lowercased origin zone of r.
func (r *CompiledGenerateRule) Zone() Name { return r.zone }

// Type returns the DNS record type synthesized by r.
func (r *CompiledGenerateRule) Type() Type { return r.typ }

// TTL returns the TTL of records synthesized by r.
func (r *CompiledGenerateRule) TTL() uint32 { return r.ttl }

// Mode returns "range" or "cidr".
func (r *CompiledGenerateRule) Mode() string { return r.spec.Mode }

// OverrideMode returns "rrtype" or "owner".
func (r *CompiledGenerateRule) OverrideMode() string { return r.overrideMode }

// IsPaired reports whether r was synthesized as the inverse half of a linked_pair rule.
func (r *CompiledGenerateRule) IsPaired() bool { return r.isPaired }

// Invertible reports whether r supports O(1) bidirectional pairing (linked_pair: true).
func (r *CompiledGenerateRule) Invertible() bool {
	if r == nil {
		return false
	}
	if r.cidr != nil {
		return r.cidr.invertible
	}
	if r.rng != nil {
		return r.canPairRange(r.rng)
	}
	return false
}

// Synthesize attempts to synthesize a record for (qname, qtype) in O(1) without tables.
//
// Return semantics:
//   - matched=true, isENT=false, rr.Type != 0: leaf match for qtype (or ANY).
//   - matched=true, isENT=false, rr.Type == 0: leaf match for qname, but qtype is absent (NODATA).
//   - matched=true, isENT=true, rr.Type == 0: RFC 8020 Empty Non-Terminal ancestor (NODATA).
//   - matched=false: qname is neither generated by this rule nor an ENT of it.
func (r *CompiledGenerateRule) Synthesize(qname Name, qtype Type) (rr RRset, matched bool, isENT bool, err error) {
	if r == nil || !qname.IsSubdomainOf(r.zone) {
		return RRset{}, false, false, nil
	}
	if r.pairedFrom != nil {
		return r.synthesizePairedRange(qname, qtype)
	}
	if r.cidr != nil {
		return r.synthesizeCIDR(qname, qtype)
	}
	return r.synthesizeRange(qname, qtype)
}

func (r *CompiledGenerateRule) synthesizeRange(qname Name, qtype Type) (RRset, bool, bool, error) {
	cr := r.rng
	// Constant-LHS rule (no placeholders in LHS).
	if cr.lhsExt.modCount == 0 {
		if qname.Equal(cr.staticOwner) {
			if qtype != r.typ && qtype != TypeANY {
				return RRset{}, true, false, nil
			}
			return cr.staticSet.WithName(qname), true, false, nil
		}
		if cr.staticOwner.IsSubdomainOf(qname) && !qname.Equal(r.zone) {
			return RRset{}, true, true, nil
		}
		return RRset{}, false, false, nil
	}

	if qname.Equal(r.zone) {
		// Apex exists as zone apex already; never treat apex as synthetic ENT.
		return RRset{}, false, false, nil
	}

	relStr, relLabels := relativeLowerLabels(qname.wire, r.zoneWire)
	iter, ok := cr.lhsExt.extract(relStr, cr.start, cr.lastIter, cr.step, true)
	if ok {
		// Confirm exact wire match with ParseRelativeName (handles escapes & normalization).
		renderedOwner, err := renderLHSName(cr.lhsRaw, iter, r.zone)
		if err == nil && renderedOwner.Equal(qname) {
			if qtype != r.typ && qtype != TypeANY {
				return RRset{}, true, false, nil
			}
			rr, err := r.buildRangeRRset(qname, iter)
			if err != nil {
				return RRset{}, false, false, err
			}
			return rr, true, false, nil
		}
	}

	// Check RFC 8020 Empty Non-Terminal in O(1).
	if cr.matchRangeENT(relLabels) {
		return RRset{}, true, true, nil
	}
	return RRset{}, false, false, nil
}

func (r *CompiledGenerateRule) buildRangeRRset(owner Name, iter uint64) (RRset, error) {
	rhsText, ok := renderTemplate(r.rng.rhsRaw, iter)
	if !ok {
		return RRset{}, ErrGenerateModifier
	}
	wire, err := ParseData(r.typ, rhsText, r.zone)
	if err != nil {
		return RRset{}, err
	}
	return RRset{
		Name: owner,
		Type: r.typ,
		TTL:  r.ttl,
		data: [][]byte{wire},
	}, nil
}

func (r *CompiledGenerateRule) synthesizeCIDR(qname Name, qtype Type) (RRset, bool, bool, error) {
	cc := r.cidr
	if qname.Equal(r.zone) {
		return RRset{}, false, false, nil
	}

	if r.typ == TypePTR {
		ipBytes, isHost, isRevENT := parseReverseWire(qname.Lower().wire, cc.isV6)
		if isRevENT {
			if revENTOverlapsPrefix(qname.Lower().wire, cc.prefix) {
				return RRset{}, true, true, nil
			}
			return RRset{}, false, false, nil
		}
		if !isHost {
			return RRset{}, false, false, nil
		}
		var addr netip.Addr
		if cc.isV6 {
			addr = netip.AddrFrom16(ipBytes)
		} else {
			addr = netip.AddrFrom4([4]byte(ipBytes[:4]))
		}
		if !cc.prefix.Contains(addr) {
			return RRset{}, false, false, nil
		}
		if qtype != TypePTR && qtype != TypeANY {
			return RRset{}, true, false, nil
		}
		target, err := cc.renderHostname(addr, r.zone)
		if err != nil {
			return RRset{}, false, false, err
		}
		return RRset{
			Name: qname,
			Type: TypePTR,
			TTL:  r.ttl,
			data: [][]byte{target.AppendWire(nil)},
		}, true, false, nil
	}

	// Forward zone (TypeA or TypeAAAA): extract IP from QNAME in O(1).
	relStr, relLabels := relativeLowerLabels(qname.wire, r.zoneWire)
	addr, ok := cc.extractIP(relStr, r.zone)
	if ok {
		if qtype != r.typ && qtype != TypeANY {
			return RRset{}, true, false, nil
		}
		var wire []byte
		if cc.isV6 {
			a := addr.As16()
			wire = make([]byte, 16)
			copy(wire, a[:])
		} else {
			a := addr.As4()
			wire = make([]byte, 4)
			copy(wire, a[:])
		}
		return RRset{
			Name: qname,
			Type: r.typ,
			TTL:  r.ttl,
			data: [][]byte{wire},
		}, true, false, nil
	}
	if cc.matchForwardENT(relLabels) {
		return RRset{}, true, true, nil
	}
	return RRset{}, false, false, nil
}

// --- Paired rule compilation & synthesis (linked_pair: true) ---

// CompilePairedRule derives the complementary O(1) synthesizer for linkedZone:
//   - A PTR rule on a reverse zone produces an A (IPv4) or AAAA (IPv6) rule on linkedZone.
//   - An A/AAAA rule on a forward zone produces a PTR rule on the reverse linkedZone.
func (r *CompiledGenerateRule) CompilePairedRule(linkedZone Name) (*CompiledGenerateRule, error) {
	if r == nil || linkedZone.IsRoot() {
		return nil, ErrGenerateLinkedZone
	}
	linkedLow := linkedZone.Lower()

	if r.cidr != nil {
		return r.compilePairedCIDR(linkedLow)
	}
	return r.compilePairedRange(linkedLow)
}

func (r *CompiledGenerateRule) compilePairedCIDR(linkedZone Name) (*CompiledGenerateRule, error) {
	cc := r.cidr
	if !cc.invertible {
		return nil, ErrGenerateNotInvertible
	}
	var pairedType Type
	switch r.typ {
	case TypePTR:
		if cc.isV6 {
			pairedType = TypeAAAA
		} else {
			pairedType = TypeA
		}
	case TypeA, TypeAAAA:
		pairedType = TypePTR
	default:
		return nil, ErrGenerateLinkedZone
	}
	pairedSpec := GenerateRuleSpec{
		Mode:                   GenerateModeCIDR,
		CIDR:                   r.spec.CIDR,
		TTL:                    r.ttl,
		ExplicitTTL:            true,
		Type:                   pairedType,
		Template:               r.spec.Template,
		Separator:              cc.sep,
		LinkedPair:             false,
		LinkedZone:             r.zone,
		SuppressPairedOverride: r.spec.SuppressPairedOverride,
		OverrideMode:           r.overrideMode,
	}
	// If the original rule was forward with a relative template, make it absolute so
	// the reverse PTR target points back to the original forward zone!
	if pairedType == TypePTR && !hasUnescapedTrailingDot(pairedSpec.Template) {
		pairedSpec.Template = pairedSpec.Template + "." + r.zone.String()
	}
	paired, err := CompileGenerateRule(linkedZone, pairedSpec)
	if err != nil {
		if errors.Is(err, ErrGenerateOutsideZone) {
			return nil, ErrGenerateLinkedZone
		}
		return nil, err
	}
	paired.isPaired = true
	return paired, nil
}

func (r *CompiledGenerateRule) compilePairedRange(linkedZone Name) (*CompiledGenerateRule, error) {
	cr := r.rng
	if !r.canPairRange(cr) {
		return nil, ErrGenerateNotInvertible
	}

	switch r.typ {
	case TypePTR:
		// Source is reverse PTR; paired is forward A (IPv4) or AAAA (IPv6) on linkedZone.
		pairedType := TypeA
		if r.isV6RevZone {
			pairedType = TypeAAAA
		}
		// Validate boundary RHS targets fall inside linkedZone.
		for _, it := range boundaryIters(cr.start, cr.lastIter, cr.step) {
			rhsText, ok := renderTemplate(cr.rhsRaw, it)
			if !ok {
				return nil, ErrGenerateModifier
			}
			target, err := ParseRelativeName(rhsText, r.zone)
			if err != nil || !target.IsSubdomainOf(linkedZone) {
				return nil, ErrGenerateLinkedZone
			}
		}
		relSegs, err := stripZoneFromLHS(cr.rhsRaw, linkedZone, cr.start, cr.lastIter)
		if err != nil {
			return nil, ErrGenerateLinkedZone
		}
		ext := compileRangeExtractor(relSegs, cr.start, cr.lastIter, true)
		if !ext.strictInvert {
			return nil, ErrGenerateNotInvertible
		}
		labels, err := compileLabelSpecs(relSegs, cr.start, cr.lastIter)
		if err != nil {
			return nil, err
		}
		pcr := &compiledRange{
			start:     cr.start,
			stop:      cr.stop,
			step:      cr.step,
			lastIter:  cr.lastIter,
			lhsRaw:    cr.rhsRaw,
			lhsRel:    relSegs,
			lhsExt:    ext,
			lhsLabels: labels,
		}
		if ext.modCount == 0 {
			owner, err := renderLHSName(cr.rhsRaw, cr.start, linkedZone)
			if err != nil {
				return nil, err
			}
			pcr.staticOwner = owner.Lower()
		}
		paired := &CompiledGenerateRule{
			spec: GenerateRuleSpec{
				Mode:                   GenerateModeRange,
				Start:                  cr.start,
				Stop:                   cr.stop,
				Step:                   cr.step,
				LHS:                    r.spec.RHS,
				TTL:                    r.ttl,
				ExplicitTTL:            true,
				Type:                   pairedType,
				RHS:                    r.spec.LHS,
				LinkedPair:             false,
				LinkedZone:             r.zone,
				SuppressPairedOverride: r.spec.SuppressPairedOverride,
				OverrideMode:           r.overrideMode,
			},
			zone:         linkedZone,
			zoneWire:     linkedZone.wire,
			typ:          pairedType,
			ttl:          r.ttl,
			overrideMode: r.overrideMode,
			isPaired:     true,
			rng:          pcr,
			pairedFrom:   r,
		}
		return paired, nil

	case TypeA, TypeAAAA:
		// Source is forward A/AAAA; paired is reverse PTR on linkedZone (in-addr.arpa./ip6.arpa.).
		wantV6 := r.typ == TypeAAAA
		if wantV6 && !linkedZone.IsSubdomainOf(ip6ArpaName) {
			return nil, ErrGenerateLinkedZone
		}
		if !wantV6 && !linkedZone.IsSubdomainOf(inAddrArpaName) {
			return nil, ErrGenerateLinkedZone
		}
		for _, it := range boundaryIters(cr.start, cr.lastIter, cr.step) {
			rhsText, ok := renderTemplate(cr.rhsRaw, it)
			if !ok {
				return nil, ErrGenerateModifier
			}
			addr, err := netip.ParseAddr(strings.TrimSpace(rhsText))
			if err != nil {
				return nil, ErrGenerateLinkedZone
			}
			rev, err := ReversePTRName(addr)
			if err != nil || !rev.IsSubdomainOf(linkedZone) {
				return nil, ErrGenerateLinkedZone
			}
		}
		revPfx, hasRevPfx := parseReverseZonePrefix(linkedZone, wantV6)
		paired := &CompiledGenerateRule{
			spec: GenerateRuleSpec{
				Mode:                   GenerateModeRange,
				Start:                  cr.start,
				Stop:                   cr.stop,
				Step:                   cr.step,
				LHS:                    r.spec.RHS,
				TTL:                    r.ttl,
				ExplicitTTL:            true,
				Type:                   TypePTR,
				RHS:                    r.spec.LHS,
				LinkedPair:             false,
				LinkedZone:             r.zone,
				SuppressPairedOverride: r.spec.SuppressPairedOverride,
				OverrideMode:           r.overrideMode,
			},
			zone:         linkedZone,
			zoneWire:     linkedZone.wire,
			typ:          TypePTR,
			ttl:          r.ttl,
			overrideMode: r.overrideMode,
			isPaired:     true,
			isV4RevZone:  !wantV6,
			isV6RevZone:  wantV6,
			revZonePfx:   revPfx,
			hasRevPfx:    hasRevPfx,
			rng:          cr,
			pairedFrom:   r,
		}
		return paired, nil

	default:
		return nil, ErrGenerateLinkedZone
	}
}

func (r *CompiledGenerateRule) synthesizePairedRange(qname Name, qtype Type) (RRset, bool, bool, error) {
	src := r.pairedFrom
	if qname.Equal(r.zone) {
		return RRset{}, false, false, nil
	}
	if r.typ == TypeA || r.typ == TypeAAAA {
		// Paired forward A/AAAA derived from reverse PTR rule.
		pcr := r.rng
		var iter uint64
		var matchedLeaf bool
		if pcr.lhsExt.modCount == 0 {
			if qname.Equal(pcr.staticOwner) {
				iter = pcr.start
				matchedLeaf = true
			} else if pcr.staticOwner.IsSubdomainOf(qname) {
				return RRset{}, true, true, nil
			}
		} else {
			relStr, relLabels := relativeLowerLabels(qname.wire, r.zoneWire)
			if it, ok := pcr.lhsExt.extract(relStr, pcr.start, pcr.lastIter, pcr.step, true); ok {
				if owner, err := renderLHSName(pcr.lhsRaw, it, r.zone); err == nil && owner.Equal(qname) {
					iter = it
					matchedLeaf = true
				}
			}
			if !matchedLeaf {
				if pcr.matchRangeENT(relLabels) {
					return RRset{}, true, true, nil
				}
				return RRset{}, false, false, nil
			}
		}
		if !matchedLeaf {
			return RRset{}, false, false, nil
		}
		if qtype != r.typ && qtype != TypeANY {
			return RRset{}, true, false, nil
		}
		// Render source reverse LHS to get the IP bytes.
		revOwner, err := renderLHSName(src.rng.lhsRaw, iter, src.zone)
		if err != nil {
			return RRset{}, false, false, err
		}
		ipBytes, isHost, _ := parseReverseWire(revOwner.Lower().wire, src.isV6RevZone)
		if !isHost {
			return RRset{}, false, false, ErrGenerateLinkedZone
		}
		var wire []byte
		if r.typ == TypeAAAA {
			wire = make([]byte, 16)
			copy(wire, ipBytes[:])
		} else {
			wire = make([]byte, 4)
			copy(wire, ipBytes[:4])
		}
		return RRset{
			Name: qname,
			Type: r.typ,
			TTL:  r.ttl,
			data: [][]byte{wire},
		}, true, false, nil
	}

	// Paired reverse PTR derived from forward A/AAAA rule.
	wantV6 := src.typ == TypeAAAA
	ipBytes, isHost, isRevENT := parseReverseWire(qname.Lower().wire, wantV6)
	if isRevENT {
		if src.rng.matchPairedReverseENT(qname.Lower().wire, wantV6) {
			return RRset{}, true, true, nil
		}
		return RRset{}, false, false, nil
	}
	if !isHost {
		return RRset{}, false, false, nil
	}
	iter, ok := src.rng.extractIterFromIP(ipBytes, wantV6)
	if !ok {
		return RRset{}, false, false, nil
	}
	if qtype != TypePTR && qtype != TypeANY {
		return RRset{}, true, false, nil
	}
	target, err := renderLHSName(src.rng.lhsRaw, iter, src.zone)
	if err != nil {
		return RRset{}, false, false, err
	}
	return RRset{
		Name: qname,
		Type: TypePTR,
		TTL:  r.ttl,
		data: [][]byte{target.AppendWire(nil)},
	}, true, false, nil
}

func (cr *compiledRange) extractIterFromIP(ip [16]byte, isV6 bool) (uint64, bool) {
	if !isV6 {
		var iter uint64
		found := false
		for i := range 4 {
			if cr.rhsIPv4Fixed[i] {
				if ip[i] != cr.rhsIPv4Val[i] {
					return 0, false
				}
				continue
			}
			if !found {
				it, ok := cr.rhsIPv4Ext[i].extract(strconv.Itoa(int(ip[i])), cr.start, cr.lastIter, cr.step, false)
				if !ok {
					return 0, false
				}
				iter = it
				found = true
			}
		}
		if !found {
			iter = cr.start
		}
		// Round-trip verify exact IP equality.
		rhsText, ok := renderTemplate(cr.rhsRaw, iter)
		if !ok {
			return 0, false
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(rhsText))
		if err != nil || !addr.Is4() {
			return 0, false
		}
		a4 := addr.As4()
		if a4[0] != ip[0] || a4[1] != ip[1] || a4[2] != ip[2] || a4[3] != ip[3] {
			return 0, false
		}
		return iter, true
	}

	var iter uint64
	found := false
	for i := range 8 {
		hv := binary.BigEndian.Uint16(ip[2*i : 2*i+2])
		if cr.rhsIPv6Fixed[i] {
			if hv != cr.rhsIPv6Val[i] {
				return 0, false
			}
			continue
		}
		if !found {
			// Fast path: single hex modifier in hextet -> hv is directly val.
			segs := cr.rhsIPv6Segs[i]
			if len(segs) == 1 && segs[0].isMod && (segs[0].base == 'x' || segs[0].base == 'X') {
				it, ok := unapplyOffset(uint64(hv), segs[0].offset)
				if !ok || it < cr.start || it > cr.lastIter || (it-cr.start)%cr.step != 0 {
					return 0, false
				}
				iter = it
				found = true
				continue
			}
			// General hextet extraction: try unpadded hex and 1..4 zero-padded hex forms.
			rawHex := strconv.FormatUint(uint64(hv), 16)
			for w := len(rawHex); w <= 4 && !found; w++ {
				if it, ok := cr.rhsIPv6Ext[i].extract(padLeftZeros(rawHex, w), cr.start, cr.lastIter, cr.step, true); ok {
					iter = it
					found = true
				}
			}
			if !found {
				return 0, false
			}
		}
	}
	if !found {
		iter = cr.start
	}
	rhsText, ok := renderTemplate(cr.rhsRaw, iter)
	if !ok {
		return 0, false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(rhsText))
	if err != nil || !addr.Is6() {
		return 0, false
	}
	if addr.As16() != ip {
		return 0, false
	}
	return iter, true
}

// matchPairedReverseENT reports whether a partial reverse wire name is a valid ENT
// for a paired reverse PTR rule derived from a forward A/AAAA range rule, in O(1).
func (cr *compiledRange) matchPairedReverseENT(wire string, isV6 bool) bool {
	qPfx, ok := parseReverseENTPrefix(wire, isV6)
	if !ok {
		return false
	}
	// Fast check against start/lastIter endpoints.
	for _, it := range []uint64{cr.start, cr.lastIter} {
		if rhsText, ok := renderTemplate(cr.rhsRaw, it); ok {
			if addr, err := netip.ParseAddr(strings.TrimSpace(rhsText)); err == nil && qPfx.Contains(addr) {
				return true
			}
		}
	}
	// Check whether fixed octets/hextets conflict with qPfx, and intersect any dynamic
	// octet/hextet partially or fully constrained by qPfx.
	bits := qPfx.Bits()
	if !isV6 {
		base := qPfx.Addr().As4()
		coveredOctets := bits / 8
		iterLo, iterHi := cr.start, cr.lastIter
		for i := range coveredOctets {
			if cr.rhsIPv4Fixed[i] {
				if cr.rhsIPv4Val[i] != base[i] {
					return false
				}
				continue
			}
			it, ok := cr.rhsIPv4Ext[i].extract(strconv.Itoa(int(base[i])), iterLo, iterHi, cr.step, false)
			if !ok {
				return false
			}
			iterLo, iterHi = it, it
		}
		return hasAlignedIterInRange(iterLo, iterHi, cr.start, cr.step)
	}

	base := qPfx.Addr().As16()
	iterLo, iterHi := cr.start, cr.lastIter
	for i := range 8 {
		startBit := i * 16
		if bits <= startBit {
			break
		}
		constrained := min(bits-startBit, 16)
		mask := uint16(0xffff << (16 - constrained))
		want := binary.BigEndian.Uint16(base[2*i:2*i+2]) & mask
		if cr.rhsIPv6Fixed[i] {
			if (cr.rhsIPv6Val[i] & mask) != want {
				return false
			}
			continue
		}
		segs := cr.rhsIPv6Segs[i]
		if len(segs) == 1 && segs[0].isMod && (segs[0].base == 'x' || segs[0].base == 'X') {
			loVal := uint64(want)
			hiVal := uint64(want | ^mask)
			if !valRangeHasAlignedIter(loVal, hiVal, segs[0].offset, iterLo, iterHi, cr.start, cr.step) {
				return false
			}
			// Narrow [iterLo, iterHi] to this hextet's interval.
			if nLo, ok := unapplyOffset(loVal, segs[0].offset); ok && nLo > iterLo {
				iterLo = nLo
			}
			if nHi, ok := unapplyOffset(hiVal, segs[0].offset); ok && nHi < iterHi {
				iterHi = nHi
			}
			continue
		}
		// If constrained == 16, try extracting exact iterator for this hextet.
		if constrained == 16 {
			rawHex := strconv.FormatUint(uint64(want), 16)
			matched := false
			for w := len(rawHex); w <= 4; w++ {
				if it, ok := cr.rhsIPv6Ext[i].extract(padLeftZeros(rawHex, w), iterLo, iterHi, cr.step, true); ok {
					iterLo, iterHi = it, it
					matched = true
					break
				}
			}
			if !matched {
				return false
			}
			continue
		}
		// Partial hextet constraint (constrained is 4, 8, or 12 bits) with literal prefix/suffix:
		// verify whether the hextet's value range over [iterLo, iterHi] overlaps [want, want|^mask].
		if !hextetLiteralMatchesPartial(segs, want, mask, iterLo, iterHi) {
			return false
		}
	}
	return hasAlignedIterInRange(iterLo, iterHi, cr.start, cr.step)
}

func hextetLiteralMatchesPartial(segs []templateSeg, want, mask uint16, iterLo, iterHi uint64) bool {
	sLo, ok0 := renderTemplate(segs, iterLo)
	sHi, ok1 := renderTemplate(segs, iterHi)
	if !ok0 || !ok1 {
		return false
	}
	vLo, err0 := strconv.ParseUint(sLo, 16, 16)
	vHi, err1 := strconv.ParseUint(sHi, 16, 16)
	if err0 != nil || err1 != nil {
		return false
	}
	hMin := min(uint16(vLo), uint16(vHi))
	hMax := max(uint16(vLo), uint16(vHi))
	qLo := want
	qHi := want | ^mask
	// Check whether [hMin, hMax] intersects [qLo, qHi] when formatted length is uniform,
	// or whether any boundary satisfies (v & mask) == want.
	if len(sLo) == len(sHi) {
		return hMax >= qLo && hMin <= qHi
	}
	// Variable formatted length across the hextet: check if either endpoint or the nibble
	// prefix length overlap can produce want.
	if (uint16(vLo)&mask) == want || (uint16(vHi)&mask) == want {
		return true
	}
	return hMax >= qLo && hMin <= qHi
}

// --- Pairing helpers: TargetDomain, TargetPrefix, InferLinkedZone, PairedOwner, ExtractReverseOwner ---

// TargetDomain returns the fixed domain suffix targeted by a PTR rule (e.g. clients.example.com.),
// or false if the rule is not a PTR rule.
func (r *CompiledGenerateRule) TargetDomain() (Name, bool) {
	if r == nil || r.typ != TypePTR {
		return Name{}, false
	}
	if r.cidr != nil {
		if r.cidr.targetSuffix.IsRoot() {
			return Name{}, false
		}
		return r.cidr.targetSuffix, true
	}
	if r.rng != nil {
		// Compute longest common suffix of rendered start and lastIter PTR targets.
		t0Text, ok0 := renderTemplate(r.rng.rhsRaw, r.rng.start)
		t1Text, ok1 := renderTemplate(r.rng.rhsRaw, r.rng.lastIter)
		if !ok0 || !ok1 {
			return Name{}, false
		}
		n0, err0 := ParseRelativeName(t0Text, r.zone)
		n1, err1 := ParseRelativeName(t1Text, r.zone)
		if err0 != nil || err1 != nil {
			return Name{}, false
		}
		common := commonSuffixName(n0.Lower(), n1.Lower())
		if common.IsRoot() {
			return Name{}, false
		}
		// If start == lastIter and target is a single host, return its parent domain if non-root.
		if r.rng.start == r.rng.lastIter && common.NumLabels() > 1 {
			return common.Parent(), true
		}
		return common, true
	}
	return Name{}, false
}

// TargetPrefix returns the CIDR prefix covered by a CIDR rule, or the bounding prefix for
// a forward A/AAAA range rule if determinable.
func (r *CompiledGenerateRule) TargetPrefix() (netip.Prefix, bool) {
	if r == nil {
		return netip.Prefix{}, false
	}
	if r.cidr != nil {
		return r.cidr.prefix, true
	}
	if r.rng != nil && (r.typ == TypeA || r.typ == TypeAAAA) {
		t0, ok0 := renderTemplate(r.rng.rhsRaw, r.rng.start)
		t1, ok1 := renderTemplate(r.rng.rhsRaw, r.rng.lastIter)
		if !ok0 || !ok1 {
			return netip.Prefix{}, false
		}
		a0, err0 := netip.ParseAddr(strings.TrimSpace(t0))
		a1, err1 := netip.ParseAddr(strings.TrimSpace(t1))
		if err0 != nil || err1 != nil {
			return netip.Prefix{}, false
		}
		return coveringPrefix(a0, a1), true
	}
	return netip.Prefix{}, false
}

// InferLinkedZone selects the most specific complementary zone from existingZones
// that can host the paired rule for r.
func (r *CompiledGenerateRule) InferLinkedZone(existingZones []Name) (Name, bool) {
	if r == nil || len(existingZones) == 0 {
		return Name{}, false
	}
	var best Name
	bestLabels := -1

	switch r.typ {
	case TypePTR:
		var sampleTargets []Name
		if r.cidr != nil {
			t0, err0 := r.cidr.renderHostname(r.cidr.prefix.Addr(), r.zone)
			t1, err1 := r.cidr.renderHostname(lastPrefixAddr(r.cidr.prefix), r.zone)
			if err0 != nil || err1 != nil {
				return Name{}, false
			}
			sampleTargets = []Name{t0.Lower(), t1.Lower()}
		} else if r.rng != nil {
			for _, it := range boundaryIters(r.rng.start, r.rng.lastIter, r.rng.step) {
				txt, ok := renderTemplate(r.rng.rhsRaw, it)
				if !ok {
					return Name{}, false
				}
				n, err := ParseRelativeName(txt, r.zone)
				if err != nil {
					return Name{}, false
				}
				sampleTargets = append(sampleTargets, n.Lower())
			}
		}
		for _, cand := range existingZones {
			c := cand.Lower()
			if c.IsRoot() || c.IsSubdomainOf(inAddrArpaName) || c.IsSubdomainOf(ip6ArpaName) {
				continue
			}
			allIn := true
			for _, t := range sampleTargets {
				if !t.IsSubdomainOf(c) {
					allIn = false
					break
				}
			}
			if allIn && c.NumLabels() > bestLabels {
				best = c
				bestLabels = c.NumLabels()
			}
		}
	case TypeA, TypeAAAA:
		wantV6 := r.typ == TypeAAAA
		var sampleRevs []Name
		if r.cidr != nil {
			rev0, err0 := ReversePTRName(r.cidr.prefix.Addr())
			rev1, err1 := ReversePTRName(lastPrefixAddr(r.cidr.prefix))
			if err0 != nil || err1 != nil {
				return Name{}, false
			}
			sampleRevs = []Name{rev0.Lower(), rev1.Lower()}
		} else if r.rng != nil {
			for _, it := range boundaryIters(r.rng.start, r.rng.lastIter, r.rng.step) {
				txt, ok := renderTemplate(r.rng.rhsRaw, it)
				if !ok {
					return Name{}, false
				}
				addr, err := netip.ParseAddr(strings.TrimSpace(txt))
				if err != nil {
					return Name{}, false
				}
				rev, err := ReversePTRName(addr)
				if err != nil {
					return Name{}, false
				}
				sampleRevs = append(sampleRevs, rev.Lower())
			}
		}
		for _, cand := range existingZones {
			c := cand.Lower()
			if wantV6 && !c.IsSubdomainOf(ip6ArpaName) {
				continue
			}
			if !wantV6 && !c.IsSubdomainOf(inAddrArpaName) {
				continue
			}
			allIn := true
			for _, rev := range sampleRevs {
				if !rev.IsSubdomainOf(c) {
					allIn = false
					break
				}
			}
			if allIn && c.NumLabels() > bestLabels {
				best = c
				bestLabels = c.NumLabels()
			}
		}
	}

	if bestLabels < 0 {
		return Name{}, false
	}
	return best, true
}

// PairedOwner returns the complementary zone and owner name corresponding to qname in O(1),
// enabling suppress_paired_override checks without maintaining per-IP override tables.
func (r *CompiledGenerateRule) PairedOwner(qname Name) (pairedZone Name, pairedOwner Name, ok bool) {
	if r == nil {
		return Name{}, Name{}, false
	}
	rr, matched, isENT, err := r.Synthesize(qname, r.typ)
	if err != nil || !matched || isENT || rr.Len() == 0 {
		return Name{}, Name{}, false
	}
	switch r.typ {
	case TypePTR:
		target, ok := DataTarget(TypePTR, rr.data[0])
		if !ok {
			return Name{}, Name{}, false
		}
		return r.spec.LinkedZone.Lower(), target.Lower(), true
	case TypeA:
		if len(rr.data[0]) != 4 {
			return Name{}, Name{}, false
		}
		rev, err := ReversePTRName(netip.AddrFrom4([4]byte(rr.data[0])))
		if err != nil {
			return Name{}, Name{}, false
		}
		return r.spec.LinkedZone.Lower(), rev.Lower(), true
	case TypeAAAA:
		if len(rr.data[0]) != 16 {
			return Name{}, Name{}, false
		}
		rev, err := ReversePTRName(netip.AddrFrom16([16]byte(rr.data[0])))
		if err != nil {
			return Name{}, Name{}, false
		}
		return r.spec.LinkedZone.Lower(), rev.Lower(), true
	default:
		return Name{}, Name{}, false
	}
}

// ExtractReverseOwner computes the canonical in-addr.arpa./ip6.arpa. owner corresponding
// to qname in O(1) so servers can check reverse PTR overrides for suppress_paired_override.
func (r *CompiledGenerateRule) ExtractReverseOwner(qname Name) (revOwner Name, ok bool) {
	if r == nil {
		return Name{}, false
	}
	if r.typ == TypePTR {
		_, matched, isENT, err := r.Synthesize(qname, TypePTR)
		if err != nil || !matched || isENT {
			return Name{}, false
		}
		return qname.Lower(), true
	}
	if r.typ == TypeA || r.typ == TypeAAAA {
		_, owner, ok := r.PairedOwner(qname)
		return owner, ok
	}
	return Name{}, false
}

// --- RangeCount, Sample, Expand ---

// RangeCount returns the number of generated items in r and whether the count fits
// accurately in uint64 (exact is false for IPv6 prefixes with >= 64 host bits or
// full uint64 ranges).
func (r *CompiledGenerateRule) RangeCount() (uint64, bool) {
	if r == nil {
		return 0, true
	}
	if r.cidr != nil {
		if !r.cidr.isV6 {
			hostBits := 32 - r.cidr.prefix.Bits()
			return uint64(1) << hostBits, true
		}
		hostBits := 128 - r.cidr.prefix.Bits()
		if hostBits >= 64 {
			return math.MaxUint64, false
		}
		return uint64(1) << hostBits, true
	}
	if r.rng != nil {
		return rangeCount(r.rng.start, r.rng.stop, r.rng.step)
	}
	return 0, true
}

func rangeCount(start, stop, step uint64) (uint64, bool) {
	if start > stop || step == 0 {
		return 0, true
	}
	steps := (stop - start) / step
	if steps == math.MaxUint64 {
		return math.MaxUint64, false
	}
	return steps + 1, true
}

// Sample returns up to the first and last records synthesized by r without
// materializing the full range, avoiding duplicates when the total count is <= first+last.
func (r *CompiledGenerateRule) Sample(first, last int) (head []RRset, tail []RRset, err error) {
	if r == nil {
		return nil, nil, nil
	}
	if first < 0 {
		first = 0
	}
	if last < 0 {
		last = 0
	}
	total, exact := r.RangeCount()
	headN := uint64(first)
	if exact && headN > total {
		headN = total
	}
	tailN := uint64(last)
	if exact {
		rem := total - headN
		if tailN > rem {
			tailN = rem
		}
	}

	if r.cidr != nil {
		base := r.cidr.prefix.Addr()
		end := lastPrefixAddr(r.cidr.prefix)
		head = make([]RRset, 0, headN)
		for i := range headN {
			ip := addOffsetToAddr(base, i)
			rr, err := r.buildCIDRRRset(ip)
			if err != nil {
				return nil, nil, err
			}
			head = append(head, rr)
		}
		tail = make([]RRset, 0, tailN)
		for i := range tailN {
			off := tailN - 1 - i
			ip := subOffsetFromAddr(end, off)
			rr, err := r.buildCIDRRRset(ip)
			if err != nil {
				return nil, nil, err
			}
			tail = append(tail, rr)
		}
		return head, tail, nil
	}

	cr := r.rng
	head = make([]RRset, 0, headN)
	for i := range headN {
		it := cr.start + i*cr.step
		rr, err := r.buildRangeItem(it)
		if err != nil {
			return nil, nil, err
		}
		head = append(head, rr)
	}
	tail = make([]RRset, 0, tailN)
	for i := range tailN {
		off := tailN - 1 - i
		it := cr.lastIter - off*cr.step
		rr, err := r.buildRangeItem(it)
		if err != nil {
			return nil, nil, err
		}
		tail = append(tail, rr)
	}
	return head, tail, nil
}

// Expand materializes up to limit records from r, skipping any (owner, typ) for which
// skip returns true. Returns ErrGenerateExpandLimit if expansion would exceed limit.
func (r *CompiledGenerateRule) Expand(limit int, skip func(owner Name, typ Type) bool) ([]RRset, error) {
	if r == nil {
		return nil, nil
	}
	if limit <= 0 {
		limit = DefaultGenerateMaxExpand
	}
	total, exact := r.RangeCount()
	// Fail fast in O(1) for huge/infinite ranges so Expand never spins over millions of items.
	maxScan := uint64(limit)
	if skip != nil {
		maxScan = uint64(limit)*4 + 1024
	}
	if !exact || total > maxScan {
		return nil, ErrGenerateExpandLimit
	}

	acc := newAcc(r.zone)
	emitted := 0
	addItem := func(rr RRset) error {
		if skip != nil && skip(rr.Name, rr.Type) {
			return nil
		}
		emitted++
		if emitted > limit {
			return ErrGenerateExpandLimit
		}
		k := rrsetKey{owner: rr.Name.Lower().String(), typ: rr.Type}
		ent, ok := acc.byKey[k]
		if !ok {
			ent = &accEntry{
				name: rr.Name,
				typ:  rr.Type,
				ttl:  rr.TTL,
				seen: make(map[string]struct{}, 1),
			}
			acc.byKey[k] = ent
			acc.order = append(acc.order, k)
		}
		for _, wire := range rr.data {
			canon := string(AppendCanonicalData(nil, rr.Type, wire))
			if _, dup := ent.seen[canon]; !dup {
				ent.seen[canon] = struct{}{}
				ent.records = append(ent.records, wire)
			}
		}
		return nil
	}

	if r.cidr != nil {
		base := r.cidr.prefix.Addr()
		for i := range total {
			rr, err := r.buildCIDRRRset(addOffsetToAddr(base, i))
			if err != nil {
				return nil, err
			}
			if err := addItem(rr); err != nil {
				return nil, err
			}
		}
	} else {
		cr := r.rng
		for i := range total {
			it := cr.start + i*cr.step
			rr, err := r.buildRangeItem(it)
			if err != nil {
				return nil, err
			}
			if err := addItem(rr); err != nil {
				return nil, err
			}
		}
	}

	res, err := acc.finish(FormatBIND)
	if err != nil {
		return nil, err
	}
	out := make([]RRset, len(res.RRsets))
	for i := range res.RRsets {
		out[i] = res.RRsets[i].RRset
	}
	return out, nil
}

func (r *CompiledGenerateRule) buildRangeItem(iter uint64) (RRset, error) {
	if r.pairedFrom != nil {
		src := r.pairedFrom
		if r.typ == TypePTR {
			rhsText, ok := renderTemplate(src.rng.rhsRaw, iter)
			if !ok {
				return RRset{}, ErrGenerateModifier
			}
			addr, err := netip.ParseAddr(strings.TrimSpace(rhsText))
			if err != nil {
				return RRset{}, err
			}
			rev, err := ReversePTRName(addr)
			if err != nil {
				return RRset{}, err
			}
			target, err := renderLHSName(src.rng.lhsRaw, iter, src.zone)
			if err != nil {
				return RRset{}, err
			}
			return RRset{
				Name: rev.Lower(),
				Type: TypePTR,
				TTL:  r.ttl,
				data: [][]byte{target.AppendWire(nil)},
			}, nil
		}
		// Paired forward A/AAAA from reverse PTR rule.
		owner, err := renderLHSName(r.rng.lhsRaw, iter, r.zone)
		if err != nil {
			return RRset{}, err
		}
		revOwner, err := renderLHSName(src.rng.lhsRaw, iter, src.zone)
		if err != nil {
			return RRset{}, err
		}
		ipBytes, isHost, _ := parseReverseWire(revOwner.Lower().wire, src.isV6RevZone)
		if !isHost {
			return RRset{}, ErrGenerateLinkedZone
		}
		var wire []byte
		if r.typ == TypeAAAA {
			wire = make([]byte, 16)
			copy(wire, ipBytes[:])
		} else {
			wire = make([]byte, 4)
			copy(wire, ipBytes[:4])
		}
		return RRset{
			Name: owner.Lower(),
			Type: r.typ,
			TTL:  r.ttl,
			data: [][]byte{wire},
		}, nil
	}

	owner, err := renderLHSName(r.rng.lhsRaw, iter, r.zone)
	if err != nil {
		return RRset{}, err
	}
	return r.buildRangeRRset(owner.Lower(), iter)
}

func (r *CompiledGenerateRule) buildCIDRRRset(ip netip.Addr) (RRset, error) {
	cc := r.cidr
	host, err := cc.renderHostname(ip, r.zone)
	if err != nil {
		return RRset{}, err
	}
	if r.typ == TypePTR {
		rev, err := ReversePTRName(ip)
		if err != nil {
			return RRset{}, err
		}
		return RRset{
			Name: rev.Lower(),
			Type: TypePTR,
			TTL:  r.ttl,
			data: [][]byte{host.AppendWire(nil)},
		}, nil
	}
	var wire []byte
	if cc.isV6 {
		a := ip.As16()
		wire = make([]byte, 16)
		copy(wire, a[:])
	} else {
		a := ip.As4()
		wire = make([]byte, 4)
		copy(wire, a[:])
	}
	return RRset{
		Name: host.Lower(),
		Type: r.typ,
		TTL:  r.ttl,
		data: [][]byte{wire},
	}, nil
}

// --- Low-level wire & address helpers ---

// relativeLowerLabels returns the canonicalized lowercased dotted relative string (left-to-right,
// with literal '.' and '\' inside labels escaped as '\.' and '\\') and the slice of raw lowercased
// labels in right-to-left order (closest to zone first).
func relativeLowerLabels(qWire, zoneWire string) (relStr string, rtlLabels []string) {
	body := qWire[:len(qWire)-len(zoneWire)]
	if body == "" {
		return "", nil
	}
	// First pass: count labels.
	count := 0
	for i := 0; i < len(body); i += 1 + int(body[i]) {
		count++
	}
	rtlLabels = make([]string, count)
	var b strings.Builder
	b.Grow(len(body))
	idx := count - 1
	for i := 0; i < len(body); {
		n := int(body[i])
		lbl := asciiLower(body[i+1 : i+1+n])
		if i > 0 {
			b.WriteByte('.')
		}
		for j := range len(lbl) {
			c := lbl[j]
			if c == '.' || c == '\\' {
				b.WriteByte('\\')
			}
			b.WriteByte(c)
		}
		rtlLabels[idx] = lbl
		idx--
		i += 1 + n
	}
	return b.String(), rtlLabels
}

func parseReverseZonePrefix(zone Name, isV6 bool) (netip.Prefix, bool) {
	wire := zone.Lower().wire
	if !isV6 {
		if wire == inAddrArpaWire {
			return netip.PrefixFrom(netip.AddrFrom4([4]byte{}), 0), true
		}
		if len(wire) <= len(inAddrArpaWire) {
			return netip.Prefix{}, false
		}
		body := wire[:len(wire)-len(inAddrArpaWire)]
		var octets [4]byte
		count := 0
		for i := 0; i < len(body); {
			n := int(body[i])
			if n == 0 || n > 3 || i+1+n > len(body) || count == 4 {
				return netip.Prefix{}, false
			}
			oct, ok := parseStrictOctet(body[i+1 : i+1+n])
			if !ok {
				return netip.Prefix{}, false
			}
			octets[count] = oct
			count++
			i += 1 + n
		}
		var ip4 [4]byte
		for k := range count {
			ip4[k] = octets[count-1-k]
		}
		return netip.PrefixFrom(netip.AddrFrom4(ip4), count*8), true
	}

	if wire == ip6ArpaWire {
		return netip.PrefixFrom(netip.AddrFrom16([16]byte{}), 0), true
	}
	if len(wire) <= len(ip6ArpaWire) {
		return netip.Prefix{}, false
	}
	body := wire[:len(wire)-len(ip6ArpaWire)]
	if len(body)%2 != 0 || len(body) > 64 {
		return netip.Prefix{}, false
	}
	count := len(body) / 2
	var ip6 [16]byte
	for k := range count {
		if body[2*k] != 1 {
			return netip.Prefix{}, false
		}
		d, ok := parseHexByte(body[2*k+1])
		if !ok {
			return netip.Prefix{}, false
		}
		nibIdx := count - 1 - k // 0 = MSB nibble of ip6[0]
		if nibIdx%2 == 0 {
			ip6[nibIdx/2] |= d << 4
		} else {
			ip6[nibIdx/2] |= d
		}
	}
	return netip.PrefixFrom(netip.AddrFrom16(ip6), count*4), true
}

func parseReverseENTPrefix(wire string, isV6 bool) (netip.Prefix, bool) {
	return parseReverseZonePrefix(Name{wire: wire}, isV6)
}

func revENTOverlapsPrefix(wire string, cidrPfx netip.Prefix) bool {
	qPfx, ok := parseReverseENTPrefix(wire, cidrPfx.Addr().Is6())
	if !ok {
		return false
	}
	return qPfx.Overlaps(cidrPfx)
}

func lastPrefixAddr(pfx netip.Prefix) netip.Addr {
	pfx = pfx.Masked()
	if pfx.Addr().Is4() {
		a := pfx.Addr().As4()
		v := binary.BigEndian.Uint32(a[:])
		hostBits := uint(32 - pfx.Bits())
		if hostBits == 32 {
			v = math.MaxUint32
		} else if hostBits > 0 {
			v |= (uint32(1) << hostBits) - 1
		}
		binary.BigEndian.PutUint32(a[:], v)
		return netip.AddrFrom4(a)
	}
	a := pfx.Addr().As16()
	hi := binary.BigEndian.Uint64(a[0:8])
	lo := binary.BigEndian.Uint64(a[8:16])
	hostBits := 128 - pfx.Bits()
	switch {
	case hostBits >= 128:
		hi, lo = math.MaxUint64, math.MaxUint64
	case hostBits >= 64:
		lo = math.MaxUint64
		rem := uint(hostBits - 64)
		if rem > 0 {
			hi |= (uint64(1) << rem) - 1
		}
	case hostBits > 0:
		lo |= (uint64(1) << uint(hostBits)) - 1
	}
	binary.BigEndian.PutUint64(a[0:8], hi)
	binary.BigEndian.PutUint64(a[8:16], lo)
	return netip.AddrFrom16(a)
}

func addOffsetToAddr(base netip.Addr, off uint64) netip.Addr {
	if base.Is4() {
		a := base.As4()
		v := uint64(binary.BigEndian.Uint32(a[:])) + off
		binary.BigEndian.PutUint32(a[:], uint32(v&0xffffffff))
		return netip.AddrFrom4(a)
	}
	a := base.As16()
	hi := binary.BigEndian.Uint64(a[0:8])
	lo := binary.BigEndian.Uint64(a[8:16])
	newLo := lo + off
	if newLo < lo {
		hi++
	}
	binary.BigEndian.PutUint64(a[0:8], hi)
	binary.BigEndian.PutUint64(a[8:16], newLo)
	return netip.AddrFrom16(a)
}

func subOffsetFromAddr(end netip.Addr, off uint64) netip.Addr {
	if end.Is4() {
		a := end.As4()
		v := uint64(binary.BigEndian.Uint32(a[:])) - off
		binary.BigEndian.PutUint32(a[:], uint32(v&0xffffffff))
		return netip.AddrFrom4(a)
	}
	a := end.As16()
	hi := binary.BigEndian.Uint64(a[0:8])
	lo := binary.BigEndian.Uint64(a[8:16])
	newLo := lo - off
	if newLo > lo {
		hi--
	}
	binary.BigEndian.PutUint64(a[0:8], hi)
	binary.BigEndian.PutUint64(a[8:16], newLo)
	return netip.AddrFrom16(a)
}

func commonSuffixName(a, b Name) Name {
	var sa, sb [maxLabels]uint8
	na, nb := a.labelStarts(&sa), b.labelStarts(&sb)
	i, j := na, nb
	for i > 0 && j > 0 {
		if !equalFold(a.label(sa[i-1]), b.label(sb[j-1])) {
			break
		}
		i--
		j--
	}
	if i == na {
		return Name{}
	}
	return Name{wire: a.wire[sa[i]:]}
}

// normalizeGenerateOrigin resolves relative LHS/RHS names against origin when
// a $GENERATE directive appears under a BIND $ORIGIN different from zoneOrigin.
func normalizeGenerateOrigin(spec GenerateRuleSpec, origin, zoneOrigin Name) GenerateRuleSpec {
	if origin.Equal(zoneOrigin) {
		return spec
	}
	origStr := origin.String()
	resolveName := func(s string) string {
		if s == "@" {
			return origStr
		}
		if hasUnescapedTrailingDot(s) {
			return s
		}
		return s + "." + origStr
	}
	spec.LHS = resolveName(spec.LHS)
	switch spec.Type {
	case TypePTR, TypeCNAME, TypeDNAME, TypeNS:
		spec.RHS = resolveName(strings.TrimSpace(spec.RHS))
	case TypeMX, TypeKX, TypeAFSDB, TypeLP:
		if f := strings.Fields(spec.RHS); len(f) == 2 {
			spec.RHS = f[0] + " " + resolveName(f[1])
		}
	case TypeSRV:
		if f := strings.Fields(spec.RHS); len(f) == 4 {
			spec.RHS = f[0] + " " + f[1] + " " + f[2] + " " + resolveName(f[3])
		}
	}
	return spec
}

func coveringPrefix(a, b netip.Addr) netip.Prefix {
	if a.Is4() && b.Is4() {
		va := binary.BigEndian.Uint32(a.AsSlice())
		vb := binary.BigEndian.Uint32(b.AsSlice())
		diff := va ^ vb
		bits := 32
		for diff != 0 {
			diff >>= 1
			bits--
		}
		return netip.PrefixFrom(a, bits).Masked()
	}
	if a.Is6() && b.Is6() {
		sa, sb := a.As16(), b.As16()
		hiDiff := binary.BigEndian.Uint64(sa[:8]) ^ binary.BigEndian.Uint64(sb[:8])
		loDiff := binary.BigEndian.Uint64(sa[8:]) ^ binary.BigEndian.Uint64(sb[8:])
		bits := 128
		if hiDiff != 0 {
			bits = 64
			for hiDiff != 0 {
				hiDiff >>= 1
				bits--
			}
		} else {
			for loDiff != 0 {
				loDiff >>= 1
				bits--
			}
		}
		return netip.PrefixFrom(a, bits).Masked()
	}
	return netip.Prefix{}
}
