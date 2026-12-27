package dns

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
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

// SVCBHintTargets returns the deduplicated, lowercased effective target names that
// UpdateSVCBHints would look up for in-zone A and AAAA records when refreshing ipv4hint
// and ipv6hint on rrset. AliasMode records (SvcPriority == 0) are skipped because
// RFC 9460 §2.4.2 forbids parameters on them, and root targets (".") resolve to rrset.Name.
func SVCBHintTargets(rrset RRset) []Name {
	if (rrset.Type != TypeSVCB && rrset.Type != TypeHTTPS) || len(rrset.data) == 0 {
		return nil
	}
	var out []Name
	for _, data := range rrset.data {
		if len(data) < 3 || binary.BigEndian.Uint16(data[:2]) == 0 {
			continue
		}
		targetLen, ok := plainName(data[2:])
		if !ok {
			continue
		}
		target := rrset.Name
		if targetLen > 0 {
			target = Name{wire: string(data[2 : 2+targetLen])}
		}
		target = target.Lower()
		if !slices.Contains(out, target) {
			out = append(out, target)
		}
	}
	return out
}

// UpdateSVCBHints refreshes ipv4hint and ipv6hint parameters on service-mode SVCB/HTTPS
// records in rrset using in-zone A and AAAA records of the target (D-0057).
// Parameters are manipulated directly in RFC 9460 wire format so all other SvcParams
// (including unknown keyNNN, alpn, ech, and port) are preserved byte-for-byte.
func UpdateSVCBHints(rrset RRset, z *Zone) (RRset, bool, error) {
	if (rrset.Type != TypeSVCB && rrset.Type != TypeHTTPS) || z == nil || len(rrset.data) == 0 {
		return rrset, false, nil
	}
	newData := make([][]byte, 0, len(rrset.data))
	changed := false
	for _, recData := range rrset.data {
		updated, recChanged := updateSVCBWireHints(rrset.Name, recData, z)
		if recChanged {
			changed = true
		}
		newData = append(newData, updated)
	}
	if !changed {
		return rrset, false, nil
	}
	out, err := NewRRset(rrset.Name, rrset.Type, rrset.TTL, newData)
	if err != nil {
		return rrset, false, err
	}
	return out, true, nil
}

type rawSvcParam struct {
	key   uint16
	value []byte
}

func updateSVCBWireHints(owner Name, data []byte, z *Zone) ([]byte, bool) {
	if len(data) < 3 || binary.BigEndian.Uint16(data[:2]) == 0 {
		// AliasMode (priority 0) forbids parameters (RFC 9460 §2.4.2).
		return data, false
	}
	targetLen, ok := plainName(data[2:])
	if !ok {
		return data, false
	}
	headerEnd := 2 + targetLen + 1
	targetName := owner
	if targetLen > 0 {
		targetName = Name{wire: string(data[2 : 2+targetLen])}
	}

	var v4Hint, v6Hint []byte
	if r := z.Lookup(targetName, TypeA); r.Kind == Found {
		v4Hint = make([]byte, 0, len(r.Set.data)*4)
		for _, a := range r.Set.data {
			v4Hint = append(v4Hint, a...)
		}
	}
	if r := z.Lookup(targetName, TypeAAAA); r.Kind == Found {
		v6Hint = make([]byte, 0, len(r.Set.data)*16)
		for _, aaaa := range r.Set.data {
			v6Hint = append(v6Hint, aaaa...)
		}
	}

	hasV4, hasV6 := len(v4Hint) > 0, len(v6Hint) > 0
	var params []rawSvcParam
	for rem := data[headerEnd:]; len(rem) > 0; {
		key, val, rest, ok := nextParam(rem)
		if !ok {
			return data, false
		}
		rem = rest
		switch key {
		case paramIPv4Hint, paramIPv6Hint:
			continue
		case paramMandatory:
			val = filterMandatoryHints(val, hasV4, hasV6)
			if len(val) == 0 {
				continue
			}
		}
		params = append(params, rawSvcParam{key: key, value: val})
	}
	if hasV4 {
		params = append(params, rawSvcParam{key: paramIPv4Hint, value: v4Hint})
	}
	if hasV6 {
		params = append(params, rawSvcParam{key: paramIPv6Hint, value: v6Hint})
	}
	slices.SortFunc(params, func(a, b rawSvcParam) int {
		return cmp.Compare(a.key, b.key)
	})

	newWire := make([]byte, 0, len(data)+len(v4Hint)+len(v6Hint)+8)
	newWire = append(newWire, data[:headerEnd]...)
	for _, p := range params {
		newWire = binary.BigEndian.AppendUint16(newWire, p.key)
		newWire = binary.BigEndian.AppendUint16(newWire, uint16(len(p.value)&0xffff))
		newWire = append(newWire, p.value...)
	}
	if bytes.Equal(newWire, data) {
		return data, false
	}
	return newWire, true
}

func filterMandatoryHints(val []byte, hasV4, hasV6 bool) []byte {
	var out []byte
	for i := 0; i+1 < len(val); i += 2 {
		k := binary.BigEndian.Uint16(val[i:])
		if (k == paramIPv4Hint && !hasV4) || (k == paramIPv6Hint && !hasV6) {
			if out == nil {
				out = make([]byte, 0, len(val)-2)
				out = append(out, val[:i]...)
			}
			continue
		}
		if out != nil {
			out = append(out, val[i], val[i+1])
		}
	}
	if out == nil {
		return val
	}
	return out
}
