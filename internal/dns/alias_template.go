package dns

import "strings"

// ApplyZoneTemplate merges default template RRsets into existing RRsets of origin without
// overriding any (owner, type) already present in existing or violating CNAME exclusivity
// (RFC 1034, section 3.6.2; existing records take precedence in both directions) (F11, D-0057).
func ApplyZoneTemplate(origin Name, existing []RRset, templateOrigin Name, defaults []RRset) ([]RRset, error) {
	present := make(map[rrsetKey]bool, len(existing))
	hasCNAME := make(map[string]bool)
	hasNonCNAME := make(map[string]bool)
	out := make([]RRset, 0, len(existing)+len(defaults))
	for _, s := range existing {
		owner := s.Name.Lower().String()
		present[rrsetKey{owner: owner, typ: s.Type}] = true
		if s.Type == TypeCNAME {
			hasCNAME[owner] = true
		} else if !besideCNAME(s.Type) {
			hasNonCNAME[owner] = true
		}
		out = append(out, s)
	}
	for _, d := range defaults {
		if d.Type == TypeSOA {
			continue // never override zone SOA from template
		}
		newOwner, err := rewriteOwner(d.Name, templateOrigin, origin)
		if err != nil {
			return nil, err
		}
		owner := newOwner.Lower().String()
		k := rrsetKey{owner: owner, typ: d.Type}
		if present[k] {
			continue
		}
		if (hasCNAME[owner] && !besideCNAME(d.Type)) || (d.Type == TypeCNAME && hasNonCNAME[owner]) {
			continue
		}
		var recs []string
		for rec := range d.Records() {
			recs = append(recs, string(AppendData(nil, rec.Type, rec.Data)))
		}
		rr, err := ParseRRset(newOwner, d.Type, d.TTL, recs, origin)
		if err != nil {
			return nil, err
		}
		present[k] = true
		if d.Type == TypeCNAME {
			hasCNAME[owner] = true
		} else if !besideCNAME(d.Type) {
			hasNonCNAME[owner] = true
		}
		out = append(out, rr)
	}
	return out, nil
}

// RewriteZoneAlias materializes a Zone Alias (aliasOrigin mirroring targetOrigin) by
// rewriting all owner suffixes from targetOrigin to aliasOrigin while preserving
// aliasOrigin's own SOA/NS if provided (F11, D-0057).
func RewriteZoneAlias(aliasOrigin, targetOrigin Name, targetSets []RRset) ([]RRset, error) {
	out := make([]RRset, 0, len(targetSets))
	for _, s := range targetSets {
		newOwner, err := rewriteOwner(s.Name, targetOrigin, aliasOrigin)
		if err != nil {
			return nil, err
		}
		var recs []string
		for rec := range s.Records() {
			recs = append(recs, string(AppendData(nil, rec.Type, rec.Data)))
		}
		rr, err := ParseRRset(newOwner, s.Type, s.TTL, recs, aliasOrigin)
		if err != nil {
			return nil, err
		}
		out = append(out, rr)
	}
	return out, nil
}

func rewriteOwner(owner, fromOrigin, toOrigin Name) (Name, error) {
	if owner.Equal(fromOrigin) {
		return toOrigin, nil
	}
	fromStr := "." + fromOrigin.Lower().String()
	low := owner.Lower().String()
	rel := strings.TrimSuffix(low, fromStr)
	return ParseRelativeName(rel, toOrigin)
}
