package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
)

// What follows tells whether an answer of ours is right by specs/005 alone, whatever the other
// servers answer: an accepted difference, or the same defect in two servers, could hide it.

// complaints collects what is wrong.
type complaints []string

func (c *complaints) add(wrong bool, format string, args ...any) {
	if wrong {
		*c = append(*c, fmt.Sprintf(format, args...))
	}
}

// questionRules returns what is wrong in the answer to a question. letters has the names of the
// zones, as written there.
func questionRules(q *question, id uint16, m *message, letters map[string]bool) []string {
	var c complaints
	want := (&query{name: q.wire, typ: q.typ, class: classIN}).pack()[headerLen:]
	c.add(m.id != id, "identifier %d, not %d", m.id, id)
	c.add(m.flags&flagQR == 0, "without QR")
	c.add(m.opcode != 0, "opcode %d", m.opcode)
	c.add(m.flags&flagRA != 0, "with RA")
	c.add(m.flags&flagRD != q.mode.flags&flagRD, "RD is not the one of the query")
	c.add(m.flags&(flagZ|flagAD|flagCD) != 0, "with Z, AD or CD")
	c.add(!bytes.Equal(m.question, want), "the question is not the one of the query, letters included")
	c.add(m.size > q.mode.most, "%d bytes, over %d", m.size, q.mode.most)
	c.add((m.edns != nil) != q.mode.edns, "OPT record in only one of the query and the answer")
	if m.edns != nil {
		c.add(m.edns.size != 1232 || m.edns.version != 0 || m.edns.do != q.mode.do || m.edns.z != 0 || !allowedEDNSOptions(m.rcode, m.edns.options), "EDNS %+v", *m.edns)
	}
	records := len(m.sections[answer]) + len(m.sections[authority]) + len(m.sections[additional])
	// The exception of specs/005, which vastRow looks at.
	partial := q.mode.network == "tcp" && q.name == vastQuestion
	c.add(m.flags&flagTC != 0 && records > 0 && !partial, "TC with %d records", records)
	c.add(m.flags&flagTC != 0 && q.mode.network == "tcp" && !partial, "TC over TCP")
	for s, all := range m.sections {
		for _, r := range all {
			c.add(r.class != classIN, "%s: class %d", section(s), r.class)
			c.add(bytes.Equal(lowerASCII(r.name), lowerASCII(q.wire)) && !bytes.Equal(r.name, q.wire),
				"%s: the record of %s does not have the letters of the question", section(s), nameText(r.name))
			names := [][]byte{r.name}
			for _, n := range r.names {
				names = append(names, r.data[n.start:n.end])
			}
			for _, name := range names {
				c.add(!rightLetters(q.wire, name, letters), "%s: %s is neither in the letters of the question nor in the ones of the zone",
					section(s), nameText(name))
			}
		}
		keys := recordKeys(all, true)
		c.add(len(slices.Compact(slices.Clone(keys))) != len(keys), "%s: the same record twice", section(s))
	}
	return c
}

// rightLetters reports whether a name of an answer is written as it should: as in the question,
// when it is that name; when it is above it, as there or as in the zone; and any other as in the
// zone.
func rightLetters(asked, name []byte, letters map[string]bool) bool {
	if len(asked) == len(name) && bytes.Equal(lowerASCII(asked), lowerASCII(name)) {
		// Data that leads to the name of the question has the letters of the zone.
		return bytes.Equal(asked, name) || letters[string(name)]
	}
	for above := asked; len(above) > 1; above = above[1+int(above[0]):] {
		if bytes.Equal(above, name) {
			return true
		}
	}
	return letters[string(name)]
}

// zoneLetters returns the names that the zones have, as they are written there: the ones of the
// records and the ones in their data.
func zoneLetters(zones []zone) (map[string]bool, error) {
	letters := map[string]bool{"\x00": true}
	names := zoneNames(zones)
	for i := range zones {
		for _, l := range zones[i].lines {
			switch l.typ {
			case "NS", "CNAME", "PTR", "MX", "SOA":
				for _, f := range strings.Fields(l.data) {
					names = append(names, zones[i].absolute(f))
				}
			}
		}
	}
	for _, name := range names {
		wire, err := packName(name)
		if err != nil {
			return nil, err
		}
		letters[string(wire)] = true
	}
	return letters, nil
}

// messageRules returns what is wrong in the answer to a raw message, which may be none.
func messageRules(raw *rawMessage, network string, m *message) []string {
	var c complaints
	want := raw.want
	if strings.HasPrefix(raw.label, longMessage) && network == "tcp" {
		want = 0 // it is too long only for UDP
	}
	if m == nil || want == dropped {
		c.add(m != nil, "an answer to what should have none")
		c.add(want != dropped, "no answer, and not %s", rcodeText(want))
		return c
	}
	flags := uint16(raw.bytes[2])<<8 | uint16(raw.bytes[3])
	c.add(m.rcode != want, "%s, and not %s", rcodeText(m.rcode), rcodeText(want))
	c.add(m.opcode != int(flags>>11&0xf), "opcode %d", m.opcode)
	c.add(m.flags&flagQR == 0, "without QR")
	c.add(m.flags&^(flagQR|flagAA|flagTC|flagRD) != 0, "flags%s", flagsText(m.flags))
	c.add((m.flags^flags)&flagRD != 0, "RD is not the one of the query")
	c.add(want != 0 && m.flags&flagAA != 0, "AA in an error")
	for s, records := range m.sections {
		c.add((want != 0 || m.flags&flagTC != 0) && len(records) > 0, "%s: records in an error, or with TC", section(s))
	}
	if m.edns != nil {
		c.add(m.edns.size != 1232 || m.edns.version != 0 || m.edns.z != 0 || !allowedEDNSOptions(m.rcode, m.edns.options), "EDNS %+v", *m.edns)
	}
	return c
}

// allowedEDNSOptions reports whether the hex-encoded EDNS options are valid for rcode:
// empty on success, or an RFC 8914 Extended DNS Error (option 15, 2-byte info-code) on errors (D-0054).
func allowedEDNSOptions(rcode int, options string) bool {
	if options == "" {
		return true
	}
	return rcode != 0 && rcode != 3 && len(options) == 12 && strings.HasPrefix(options, "000f0002")
}

// anyRules returns what is wrong in the answers to type ANY: each has the set whose data is the
// shortest of the ones that the server has at that name, and nothing else, also when the answer
// of another server has a different one.
func anyRules(server string, names []string, seen map[subject]*message) []string {
	var c complaints
	for _, name := range names {
		for i := range modes {
			// Over TCP everything fits, so there the server says all that it has.
			whole := subject{server: server, name: name, mode: "tcp"}
			got := seen[subject{server, name, "ANY", modes[i].name}]
			if got == nil || got.rcode != 0 || got.flags&flagAA == 0 || len(got.sections[answer]) == 0 {
				continue
			}
			where := fmt.Sprintf("%s: %s ANY over %s", server, name, modes[i].name)
			c.add(len(got.sections[authority])+len(got.sections[additional]) != 0, "%s: more than an answer", where)
			set := recordKeys(got.sections[answer], false)
			size, found := dataLen(got.sections[answer]), false
			for _, t := range typeNames {
				whole.typ = t.name
				m := seen[whole]
				if t.number == typeANY || m == nil || len(m.sections[answer]) == 0 {
					continue
				}
				found = found || slices.Equal(set, recordKeys(m.sections[answer], false))
				c.add(dataLen(m.sections[answer]) < size, "%s: the %s set is shorter", where, t.name)
			}
			c.add(!found, "%s: not a whole set of the name", where)
		}
	}
	return c
}

func dataLen(records []record) (n int) {
	for _, r := range records {
		n += len(r.data)
	}
	return n
}

// additionalRules returns what is wrong in the additional sections, where a server has a choice, so
// that many of the accepted differences are there. Each set has to be whole, the same that the
// server has for who asks for it (addresses has the ones below a delegation, which nobody can ask
// for), and of a name that the records of the answer lead to.
func additionalRules(seen map[subject]*message, addresses map[string][]string) []string {
	direct := make(map[string][]string)
	for s, m := range seen {
		if s.mode != "tcp" || s.typ == messageType || m == nil || m.rcode != 0 || len(m.question) == 0 {
			continue
		}
		name, typ := m.question[:len(m.question)-4], binary.BigEndian.Uint16(m.question[len(m.question)-4:])
		set := slices.DeleteFunc(slices.Clone(m.sections[answer]), func(r record) bool {
			return r.typ != typ || !bytes.Equal(lowerASCII(r.name), lowerASCII(name))
		})
		if len(set) > 0 {
			direct[setKey(name, typ)] = recordKeys(set, true)
		}
	}
	var c complaints
	for s, m := range seen { // report sorts what it finds
		if m == nil || len(m.sections[additional]) == 0 {
			continue
		}
		cited := make(map[string]bool)
		for _, r := range slices.Concat(m.sections[answer], m.sections[authority]) {
			if name := r.target(); name != nil {
				cited[string(lowerASCII(name))] = true
			}
		}
		sets := make(map[string][]record)
		var order []string
		for _, r := range m.sections[additional] {
			key := setKey(r.name, r.typ)
			if sets[key] == nil {
				order = append(order, key)
			}
			sets[key] = append(sets[key], r)
		}
		for _, key := range order {
			set := sets[key]
			what := fmt.Sprintf("%s: additional: %s %s", s, nameText(set[0].name), typeText(set[0].typ))
			c.add(!cited[string(lowerASCII(set[0].name))], "%s: no record of the answer leads to it", what)
			want, asked := direct[key]
			if !asked {
				want = addresses[key]
			}
			c.add(!slices.Equal(recordKeys(set, true), want), "%s: not the set that the server has, whole: %d records, and not %d", what, len(set), len(want))
		}
	}
	return c
}

// row is a line of the table of answers of specs/005, and a question that shows it. The other
// servers are asked the same: the difference, if there is any, is in acceptedDifferences.
type row struct {
	situation       string
	name, typ, mode string
	holds           func(*message) bool
}

func noData(m *message) bool {
	return m.rcode == 0 && m.flags&flagAA != 0 && len(m.sections[answer]) == 0 && onlySOA(m)
}

func onlySOA(m *message) bool {
	return len(m.sections[authority]) == 1 && m.sections[authority][0].typ == typeSOA
}

func data(types ...uint16) func(*message) bool {
	return func(m *message) bool {
		got := make([]uint16, 0, len(types))
		for _, r := range m.sections[answer] {
			got = append(got, r.typ)
		}
		return m.rcode == 0 && m.flags&flagAA != 0 && slices.Equal(got, types)
	}
}

func code(rcode int) func(*message) bool {
	return func(m *message) bool {
		return m.rcode == rcode && m.flags&flagAA == 0 && len(m.sections[answer])+len(m.sections[authority]) == 0
	}
}

// sized is for an answer without TC that has a given number of bytes.
func sized(n int) func(*message) bool {
	return func(m *message) bool { return m.size == n && m.flags&flagTC == 0 && len(m.sections[answer]) == 1 }
}

func truncated(m *message) bool { return m.rcode == 0 && m.flags&flagTC != 0 }

// vastRow is for the delegation of vastZone over TCP: it has all the NS and, of the sets of
// addresses, every one that fits, with TC because one does not.
func vastRow(m *message) bool {
	count := make(map[string]int)
	for _, r := range m.sections[additional] {
		count[setKey(r.name, r.typ)]++
	}
	whole := 0
	for _, n := range count {
		if n == vastSet {
			whole++
		}
	}
	return m.rcode == 0 && m.flags&(flagAA|flagTC) == flagTC && len(m.sections[answer]) == 0 && len(m.sections[authority]) == vastSets+1 &&
		len(count) == vastSets && whole == vastSets-1
}

var rows = []row{
	{"name and type that exist", "www.example.", "A", "udp", data(typeA)},
	{"name that exists, without the type", "www.example.", "MX", "udp", noData},
	{"name that does not exist", "nothing.example.", "A", "udp", func(m *message) bool { return m.rcode == 3 && m.flags&flagAA != 0 && onlySOA(m) }},
	{"name that is only the parent of another one", "empty.parent.example.", "A", "udp", noData},
	{"wildcard", "any.wild.example.", "A", "udp", data(typeA)},
	{"name below a delegation", "www.sub.example.", "A", "udp", func(m *message) bool {
		return m.rcode == 0 && m.flags&flagAA == 0 && len(m.sections[answer]) == 0 && len(m.sections[authority]) == 3 && len(m.sections[additional]) == 3
	}},
	{"DS at a delegation", "child.example.", "DS", "udp", data(typeDS)},
	{"CNAME", "alias.example.", "A", "udp", data(typeCNAME, typeA)},
	{"zone that is not hosted", "www.elsewhere.invalid.", "A", "udp", code(5)},
	{"server without its first whole copy", "www.pending.test.", "A", "udp", code(2)},
	{"malformed query", "bytes-after", messageType, "udp", code(1)},
	{"malformed query whose header cannot be read", "short-header", messageType, "udp", func(m *message) bool { return m == nil }},
	{"operation that is not supported", "notify", messageType, "udp", code(4)},
	{"AXFR", "axfr", messageType, "tcp", code(5)},
	{"IXFR", "ixfr", messageType, "tcp", code(5)},
	{"unknown version of EDNS", "edns-version-1", messageType, "udp", code(16)},
	{"class other than IN", "class-ch", messageType, "udp", code(5)},
	{"ANY", "www.example.", "ANY", "udp", data(typeA)},
	{"addresses of a delegation that do not fit over TCP", vastQuestion, "A", "tcp", vastRow},

	// The section on sizes. The TXT of fit-<n> makes an answer of n bytes, and the one of over-<n> one
	// of a byte more.
	{"512 bytes without EDNS", "fit-512.example.", "TXT", "udp", sized(512)},
	{"513 bytes without EDNS", "over-512.example.", "TXT", "udp", truncated},
	{"900 bytes, for a client that takes 900", "fit-900.example.", "TXT", "edns-900", sized(900)},
	{"901 bytes, for a client that takes 900", "over-900.example.", "TXT", "edns-900", truncated},
	{"1232 bytes", "fit-1232.example.", "TXT", "edns", sized(1232)},
	{"1233 bytes", "over-1232.example.", "TXT", "edns", truncated},
	{"512 bytes, for a client that takes 1", "edns-size-1", messageType, "udp", sized(512)},
	{"513 bytes, for a client that takes 1", "edns-size-1-over", messageType, "udp", truncated},
	{"512 bytes, for a client that takes 511", "edns-size-511", messageType, "udp", sized(512)},
	{"513 bytes, for a client that takes 511", "edns-size-511-over", messageType, "udp", truncated},
}

// rowRules returns the rows of the table that the answers do not show.
func rowRules(server string, seen map[subject]*message) []string {
	var c complaints
	for _, r := range rows {
		m, asked := seen[subject{server, r.name, r.typ, r.mode}]
		switch {
		case !asked:
			c.add(true, "specs/005, %s: %s %s over %s was not asked", r.situation, r.name, r.typ, r.mode)
		case !r.holds(m):
			c.add(true, "specs/005, %s: %s %s over %s\n%s", r.situation, r.name, r.typ, r.mode, indent(m.String()))
		}
	}
	return c
}
