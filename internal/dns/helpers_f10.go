package dns

import (
	"fmt"
	"net/netip"
	"strings"
)

// ReversePTRName returns the canonical in-addr.arpa. or ip6.arpa. owner name for addr
// (RFC 1035, section 3.5; RFC 3596, section 2.5).
func ReversePTRName(addr netip.Addr) (Name, error) {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return Name{}, ErrNameChar
	}
	if addr.Is4() {
		b := addr.As4()
		return ParseName(fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa.", b[3], b[2], b[1], b[0]))
	}
	b := addr.As16()
	var sb strings.Builder
	sb.Grow(73)
	const hexDigits = "0123456789abcdef"
	for i := 15; i >= 0; i-- {
		sb.WriteByte(hexDigits[b[i]&0x0f])
		sb.WriteByte('.')
		sb.WriteByte(hexDigits[b[i]>>4])
		sb.WriteByte('.')
	}
	sb.WriteString("ip6.arpa.")
	return ParseName(sb.String())
}

// UpdateSVCBHints refreshes ipv4hint and ipv6hint parameters on service-mode SVCB/HTTPS
// records in rrset using in-zone A and AAAA records of the target (D-0057).
func UpdateSVCBHints(rrset RRset, z *Zone) (RRset, bool, error) {
	if (rrset.Type != TypeSVCB && rrset.Type != TypeHTTPS) || z == nil {
		return rrset, false, nil
	}
	var newTexts []string
	changed := false
	for rec := range rrset.Records() {
		origText := string(AppendData(nil, rec.Type, rec.Data))
		fields := strings.Fields(origText)
		if len(fields) < 2 || fields[0] == "0" {
			// AliasMode (priority 0) forbids parameters (RFC 9460 §2.4.2).
			newTexts = append(newTexts, origText)
			continue
		}
		targetName := rec.Name
		if fields[1] != "." {
			t, err := ParseName(fields[1])
			if err != nil {
				newTexts = append(newTexts, origText)
				continue
			}
			targetName = t
		}
		var v4s, v6s []string
		if r := z.Lookup(targetName, TypeA); r.Kind == Found {
			for a := range r.Set.Records() {
				v4s = append(v4s, string(AppendData(nil, TypeA, a.Data)))
			}
		}
		if r := z.Lookup(targetName, TypeAAAA); r.Kind == Found {
			for aaaa := range r.Set.Records() {
				v6s = append(v6s, string(AppendData(nil, TypeAAAA, aaaa.Data)))
			}
		}
		// Keep existing non-hint parameters.
		kept := []string{fields[0], fields[1]}
		for _, tok := range fields[2:] {
			if strings.HasPrefix(tok, "ipv4hint=") || strings.HasPrefix(tok, "ipv6hint=") {
				continue
			}
			kept = append(kept, tok)
		}
		if len(v4s) > 0 {
			kept = append(kept, "ipv4hint="+strings.Join(v4s, ","))
		}
		if len(v6s) > 0 {
			kept = append(kept, "ipv6hint="+strings.Join(v6s, ","))
		}
		updated := strings.Join(kept, " ")
		if updated != origText {
			changed = true
		}
		newTexts = append(newTexts, updated)
	}
	if !changed {
		return rrset, false, nil
	}
	out, err := ParseRRset(rrset.Name, rrset.Type, rrset.TTL, newTexts, z.Name())
	if err != nil {
		return rrset, false, err
	}
	return out, true, nil
}
