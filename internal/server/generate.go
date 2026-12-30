package server

import (
	"bytes"
	"slices"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	inAddrArpaWireSuffix = "\x07in-addr\x04arpa\x00"
	ip6ArpaWireSuffix    = "\x03ip6\x04arpa\x00"
)

type dynMatchKind uint8

const (
	dynNone dynMatchKind = iota
	dynFound
	dynAlias
	dynRedirect
	dynReferral
	dynNoData
)

type dynMatch struct {
	kind  dynMatchKind
	set   dns.RRset
	isENT bool
}

// parseReverseHostIP extracts the raw 4-byte IPv4 or 16-byte IPv6 address and complementary
// forward RR type (A or AAAA) from a full reverse host name under in-addr.arpa. or ip6.arpa.
func parseReverseHostIP(name dns.Name) (ip []byte, rrtype dns.Type, ok bool) {
	var buf [dns.MaxNameLen]byte
	w := name.Lower().AppendWire(buf[:0])
	if len(w) > len(inAddrArpaWireSuffix) && string(w[len(w)-len(inAddrArpaWireSuffix):]) == inAddrArpaWireSuffix {
		body := w[:len(w)-len(inAddrArpaWireSuffix)]
		var octs [4]byte
		count := 0
		for i := 0; i < len(body); {
			n := int(body[i])
			if n == 0 || n > 3 || i+1+n > len(body) || count == 4 {
				return nil, 0, false
			}
			if n > 1 && body[i+1] == '0' {
				return nil, 0, false
			}
			var v uint16
			for j := range n {
				c := body[i+1+j]
				if c < '0' || c > '9' {
					return nil, 0, false
				}
				v = v*10 + uint16(c-'0')
			}
			if v > 255 {
				return nil, 0, false
			}
			octs[count] = byte(v)
			count++
			i += 1 + n
		}
		if count != 4 {
			return nil, 0, false
		}
		return []byte{octs[3], octs[2], octs[1], octs[0]}, dns.TypeA, true
	}
	if len(w) > len(ip6ArpaWireSuffix) && string(w[len(w)-len(ip6ArpaWireSuffix):]) == ip6ArpaWireSuffix {
		body := w[:len(w)-len(ip6ArpaWireSuffix)]
		if len(body) != 64 {
			return nil, 0, false
		}
		var nibs [32]byte
		for k := range 32 {
			if body[2*k] != 1 {
				return nil, 0, false
			}
			c := body[2*k+1]
			var v byte
			switch {
			case c >= '0' && c <= '9':
				v = c - '0'
			case c >= 'a' && c <= 'f':
				v = c - 'a' + 10
			default:
				return nil, 0, false
			}
			nibs[k] = v
		}
		out := make([]byte, 16)
		for i := range 16 {
			out[i] = (nibs[31-2*i] << 4) | nibs[30-2*i]
		}
		return out, dns.TypeAAAA, true
	}
	return nil, 0, false
}

// isSuppressedByPairedOverride implements specs/023 §3.2 cross-zone FCrDNS suppression in O(log N)
// against the paired zone/view in the same atomic ServedSnapshot.
func isSuppressedByPairedOverride(snap store.ServedSnapshot, entry *store.CompiledGenerateEntry, qname dns.Name) bool {
	if entry == nil || !entry.SuppressPairedOverride || entry.LinkedZone.IsRoot() || entry.Rule == nil {
		return false
	}
	_, pairedOwner, ok := entry.Rule.PairedOwner(qname)
	if !ok {
		return false
	}
	pairedZone := snap.ZoneForView(entry.LinkedZone, entry.LinkedView)
	if pairedZone == nil {
		return false
	}
	pairedRes := pairedZone.Lookup(pairedOwner, dns.TypeANY)
	switch pairedRes.Kind {
	case dns.Referral, dns.Redirect:
		return true
	case dns.Found:
		if pairedRes.Wildcard {
			return false
		}
		// Explicit CNAME at pairedOwner suppresses all types on the paired side (RFC 1034 §3.6.2).
		if pairedRes.Set.Type == dns.TypeCNAME {
			return true
		}
		// Under override_mode: "owner", any explicit RRset at pairedOwner suppresses the paired rule.
		if entry.OverrideMode == dns.GenerateOverrideOwner {
			return true
		}
	default:
		// NoData (ENT) or NoName: no explicit RRset at pairedOwner.
		return false
	}

	// override_mode: "rrtype": inspect the complementary RRtype on pairedOwner.
	switch entry.Rule.Type() {
	case dns.TypeA, dns.TypeAAAA:
		compSet, hasComp := pairedZone.FindSet(pairedOwner, dns.TypePTR)
		if !hasComp {
			return false
		}
		for rec := range compSet.Records() {
			if target, tok := dns.DataTarget(dns.TypePTR, rec.Data); tok && target.Equal(qname) {
				return false
			}
		}
		return true
	case dns.TypePTR:
		wantIP, compType, ok := parseReverseHostIP(qname)
		if !ok {
			return false
		}
		compSet, hasComp := pairedZone.FindSet(pairedOwner, compType)
		if !hasComp {
			return false
		}
		for rec := range compSet.Records() {
			if bytes.Equal(rec.Data, wantIP) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

// zoneExplicitNode locates name in zone in O(log N) binary search over canonical ZoneName order.
func zoneExplicitNode(zone *dns.Zone, name dns.Name) (dns.ZoneName, bool) {
	if zone == nil {
		return dns.ZoneName{}, false
	}
	n := zone.NumNames()
	lo, hi := 0, n
	target := name.Lower()
	for lo < hi {
		mid := int(uint(lo+hi) / 2)
		if zone.NameAt(mid).Name.Lower().Compare(target) < 0 {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	if lo >= n {
		return dns.ZoneName{}, false
	}
	zn := zone.NameAt(lo)
	if !zn.Name.Equal(target) {
		return dns.ZoneName{}, false
	}
	return zn, true
}

// zoneOwnerTypes returns the authoritative explicit RR types present at name in zone, along
// with its DNSSEC place (InZone, Delegation, or Delegated) and whether an explicit node exists.
func zoneOwnerTypes(zone *dns.Zone, name dns.Name) (types []dns.Type, place dns.Place, hasNode bool) {
	zn, ok := zoneExplicitNode(zone, name)
	if !ok {
		return nil, dns.InZone, false
	}
	if zn.Place == dns.Delegated {
		return nil, dns.Delegated, true
	}
	if zn.Place == dns.Delegation {
		out := make([]dns.Type, 0, 2)
		for j := range zn.NumSets() {
			t := zn.Type(j)
			if t == dns.TypeNS || t == dns.TypeDS {
				out = append(out, t)
			}
		}
		return out, dns.Delegation, true
	}
	out := make([]dns.Type, zn.NumSets())
	for j := range zn.NumSets() {
		out[j] = zn.Type(j)
	}
	return out, dns.InZone, true
}

// collectAuthoritativeTypes returns all authoritative RR types (explicit + non-suppressed
// synthetic $GENERATE / Auto-PTR) present at owner in (zone, genSet, autoPTR). Used both for
// RFC 4470 SignNODATA bitmaps and for DynamicSigner.OwnerTypes (RFC 8198 safety).
func collectAuthoritativeTypes(
	snap store.ServedSnapshot,
	zone *dns.Zone,
	genSet *store.CompiledGenerateSet,
	autoPTR *dns.AutoPTR,
	owner dns.Name,
) []dns.Type {
	explicit, place, hasNode := zoneOwnerTypes(zone, owner)
	if hasNode && (place == dns.Delegated || place == dns.Delegation) {
		return explicit
	}
	// If owner is strictly below an explicit delegation or explicit DNAME, nothing is authoritative here.
	if zone != nil && !hasNode {
		chk := zone.Lookup(owner, dns.TypeNS)
		if chk.Kind == dns.Referral || chk.Kind == dns.Redirect {
			return nil
		}
	}
	hasExplicit := len(explicit) > 0
	if hasExplicit && slices.Contains(explicit, dns.TypeCNAME) {
		return explicit
	}
	out := explicit
	seenCNAME := false
	hasNonCNAME := hasExplicit

	if genSet != nil {
		for i := range genSet.Rules {
			entry := &genSet.Rules[i]
			if entry.Rule == nil {
				continue
			}
			rt := entry.Rule.Type()
			if hasExplicit && (entry.OverrideMode == dns.GenerateOverrideOwner || rt == dns.TypeCNAME) {
				continue
			}
			if rt == dns.TypeCNAME && hasNonCNAME {
				continue
			}
			if seenCNAME {
				break
			}
			_, matched, isENT, err := entry.Rule.Synthesize(owner, rt)
			if err != nil || !matched || isENT {
				continue
			}
			if entry.SuppressPairedOverride && !entry.LinkedZone.IsRoot() && isSuppressedByPairedOverride(snap, entry, owner) {
				continue
			}
			if rt == dns.TypeNS && !owner.Equal(entry.Rule.Zone()) {
				// Synthetic delegation cut exposes only NS (no DS).
				if !slices.Contains(out, dns.TypeNS) {
					out = append(out, dns.TypeNS)
				}
				return out
			}
			if !slices.Contains(out, rt) {
				out = append(out, rt)
			}
			if rt == dns.TypeCNAME {
				seenCNAME = true
				break
			}
			hasNonCNAME = true
		}
	}
	if !seenCNAME && autoPTR != nil && !slices.Contains(out, dns.TypePTR) {
		if rr, exists, err := autoPTR.Synthesize(owner, dns.TypePTR); err == nil && exists && rr.Type == dns.TypePTR {
			out = append(out, dns.TypePTR)
		}
	}
	return out
}

func capSyntheticTTL(rr dns.RRset, capDNSSEC bool) dns.RRset {
	if capDNSSEC && rr.TTL > dnssec.MaxTTL {
		rr.TTL = dnssec.MaxTTL
	}
	return rr
}

// synthesizeAt evaluates active $GENERATE rules (own sorted by (Priority, ID), then inherited
// paired rules) and legacy Auto-PTR at (name, typ) under specs/023 §3 precedence.
func synthesizeAt(
	snap store.ServedSnapshot,
	genSet *store.CompiledGenerateSet,
	autoPTR *dns.AutoPTR,
	name dns.Name,
	typ dns.Type,
	hasExplicitRRsets bool,
	capDNSSEC bool,
) dynMatch {
	matchedLeaf := false
	matchedENT := false

	if genSet != nil {
		for i := range genSet.Rules {
			entry := &genSet.Rules[i]
			if entry.Rule == nil {
				continue
			}
			rt := entry.Rule.Type()
			if hasExplicitRRsets {
				if entry.OverrideMode == dns.GenerateOverrideOwner || rt == dns.TypeCNAME {
					continue
				}
			}
			if matchedLeaf && rt == dns.TypeCNAME {
				continue
			}

			synthQType := typ
			if rt == dns.TypeCNAME && typ != dns.TypeRRSIG && typ != dns.TypeNSEC {
				synthQType = dns.TypeCNAME
			} else if rt == dns.TypeNS && !name.Equal(entry.Rule.Zone()) && typ != dns.TypeDS {
				synthQType = dns.TypeNS
			}

			rr, matched, isENT, err := entry.Rule.Synthesize(name, synthQType)
			if err != nil || !matched {
				continue
			}
			if isENT {
				matchedENT = true
				continue
			}
			if entry.SuppressPairedOverride && !entry.LinkedZone.IsRoot() && isSuppressedByPairedOverride(snap, entry, name) {
				continue
			}

			matchedLeaf = true
			if rt == dns.TypeNS && !name.Equal(entry.Rule.Zone()) {
				if typ == dns.TypeDS {
					return dynMatch{kind: dynNoData}
				}
				return dynMatch{kind: dynReferral, set: capSyntheticTTL(rr.WithName(name), capDNSSEC)}
			}
			if rt == dns.TypeCNAME {
				if rr.Type == dns.TypeCNAME {
					rr = capSyntheticTTL(rr.WithName(name), capDNSSEC)
					if typ == dns.TypeCNAME || typ == dns.TypeANY {
						return dynMatch{kind: dynFound, set: rr}
					}
					return dynMatch{kind: dynAlias, set: rr}
				}
				return dynMatch{kind: dynNoData}
			}
			if rr.Type != 0 {
				return dynMatch{kind: dynFound, set: capSyntheticTTL(rr.WithName(name), capDNSSEC)}
			}
		}
	}

	if autoPTR != nil {
		if rr, exists, err := autoPTR.Synthesize(name, typ); err == nil && exists {
			if rr.Type != 0 {
				return dynMatch{kind: dynFound, set: capSyntheticTTL(rr.WithName(name), capDNSSEC)}
			}
			return dynMatch{kind: dynNoData}
		}
	}

	if matchedLeaf {
		return dynMatch{kind: dynNoData}
	}
	if matchedENT {
		return dynMatch{kind: dynNoData, isENT: true}
	}
	return dynMatch{kind: dynNone}
}

// findDynamicAncestorCutOrDNAME checks strict ancestors of name (shallowest first) when genSet
// contains any DNAME or NS rule, implementing RFC 1034 delegation cuts and RFC 6672 DNAME redirects
// for synthesized rules. Zero cost when genSet has no DNAME/NS rules.
func findDynamicAncestorCutOrDNAME(
	snap store.ServedSnapshot,
	zone *dns.Zone,
	genSet *store.CompiledGenerateSet,
	name dns.Name,
	capDNSSEC bool,
) dynMatch {
	if genSet == nil || name.Equal(zone.Name()) {
		return dynMatch{kind: dynNone}
	}
	hasCutOrDNAME := false
	for i := range genSet.Rules {
		if r := genSet.Rules[i].Rule; r != nil && (r.Type() == dns.TypeDNAME || r.Type() == dns.TypeNS) {
			hasCutOrDNAME = true
			break
		}
	}
	if !hasCutOrDNAME {
		return dynMatch{kind: dynNone}
	}

	// Collect strict ancestors between zone.Name() and name (exclusive of both).
	var ancBuf [dns.MaxNameLen / 2]dns.Name
	ancCount := 0
	for cur := name.Parent(); cur.NumLabels() > zone.Name().NumLabels() && ancCount < len(ancBuf); cur = cur.Parent() {
		ancBuf[ancCount] = cur
		ancCount++
	}
	// Evaluate shallowest ancestor first (closest to zone apex wins per RFC 1034 / RFC 6672).
	for k := ancCount - 1; k >= 0; k-- {
		anc := ancBuf[k]
		_, _, hasExplicit := zoneOwnerTypes(zone, anc)
		for i := range genSet.Rules {
			entry := &genSet.Rules[i]
			if entry.Rule == nil {
				continue
			}
			rt := entry.Rule.Type()
			if rt != dns.TypeNS && rt != dns.TypeDNAME {
				continue
			}
			if hasExplicit && entry.OverrideMode == dns.GenerateOverrideOwner {
				continue
			}
			if hasExplicit {
				if _, hasSame := zone.FindSet(anc, rt); hasSame {
					continue
				}
				if _, hasCNAME := zone.FindSet(anc, dns.TypeCNAME); hasCNAME {
					continue
				}
			}
			rr, matched, isENT, err := entry.Rule.Synthesize(anc, rt)
			if err != nil || !matched || isENT || rr.Type == 0 {
				continue
			}
			rr = capSyntheticTTL(rr.WithName(anc), capDNSSEC)
			if rt == dns.TypeNS {
				return dynMatch{kind: dynReferral, set: rr}
			}
			return dynMatch{kind: dynRedirect, set: rr}
		}
	}
	return dynMatch{kind: dynNone}
}

// dynamicNameExists reports whether name exists (as a non-suppressed leaf or ENT) via genSet
// or autoPTR. Used to find closer enclosers above NXDOMAIN/wildcard queries (RFC 4592 / RFC 4470).
func dynamicNameExists(
	snap store.ServedSnapshot,
	zone *dns.Zone,
	genSet *store.CompiledGenerateSet,
	autoPTR *dns.AutoPTR,
	name dns.Name,
) bool {
	if genSet == nil && autoPTR == nil {
		return false
	}
	_, _, hasExplicit := zoneOwnerTypes(zone, name)
	if genSet != nil {
		for i := range genSet.Rules {
			entry := &genSet.Rules[i]
			if entry.Rule == nil {
				continue
			}
			if hasExplicit && entry.OverrideMode == dns.GenerateOverrideOwner {
				continue
			}
			_, matched, isENT, err := entry.Rule.Synthesize(name, entry.Rule.Type())
			if err != nil || !matched {
				continue
			}
			if isENT {
				return true
			}
			if entry.SuppressPairedOverride && !entry.LinkedZone.IsRoot() && isSuppressedByPairedOverride(snap, entry, name) {
				continue
			}
			return true
		}
	}
	if autoPTR != nil {
		if _, exists, err := autoPTR.Synthesize(name, dns.TypePTR); err == nil && exists {
			return true
		}
	}
	return false
}

// closestDynamicEncloser refines explicitEncloser by checking strict ancestors of name between
// name.Parent() and explicitEncloser against active $GENERATE / Auto-PTR rules.
func closestDynamicEncloser(
	snap store.ServedSnapshot,
	zone *dns.Zone,
	genSet *store.CompiledGenerateSet,
	autoPTR *dns.AutoPTR,
	name dns.Name,
	explicitEncloser dns.Name,
) dns.Name {
	if genSet == nil && autoPTR == nil {
		return explicitEncloser
	}
	minLabels := explicitEncloser.NumLabels()
	for anc := name.Parent(); anc.NumLabels() > minLabels; anc = anc.Parent() {
		if dynamicNameExists(snap, zone, genSet, autoPTR, anc) {
			return anc
		}
	}
	return explicitEncloser
}

// synthesizeDNAME builds the RFC 6672 §3.2 synthesized CNAME for a DNAME RRset at qname.
func synthesizeDNAME(dnameSet dns.RRset, qname dns.Name) (dns.RRset, dns.Name, error) {
	var rawTarget []byte
	for rec := range dnameSet.Records() {
		rawTarget = rec.Data
		break
	}
	target, err := dns.ParseWireName(rawTarget)
	if err != nil {
		return dns.RRset{}, dns.Name{}, dns.ErrNameTooLong
	}
	ownerWire := dnameSet.Name.AppendWire(nil)
	qWire := qname.AppendWire(nil)
	if len(qWire) <= len(ownerWire) {
		return dns.RRset{}, dns.Name{}, dns.ErrNameTooLong
	}
	prefix := qWire[:len(qWire)-len(ownerWire)]
	targetWire := target.AppendWire(nil)
	if len(prefix)+len(targetWire) > dns.MaxNameLen {
		return dns.RRset{}, dns.Name{}, dns.ErrNameTooLong
	}
	synthWire := make([]byte, 0, len(prefix)+len(targetWire))
	synthWire = append(synthWire, prefix...)
	synthWire = append(synthWire, targetWire...)
	synthName, err := dns.ParseWireName(synthWire)
	if err != nil {
		return dns.RRset{}, dns.Name{}, dns.ErrNameTooLong
	}
	cname, err := dns.NewRRset(qname, dns.TypeCNAME, dnameSet.TTL, [][]byte{synthName.AppendWire(nil)})
	if err != nil {
		return dns.RRset{}, dns.Name{}, err
	}
	return cname, synthName, nil
}
