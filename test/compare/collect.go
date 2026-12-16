package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"

	"github.com/patrickbrandao/udns-server/internal/dnssec"
)

type signedSet struct {
	name []byte
	typ  uint16
}

// signedZone is a whole zone with what DNSSEC adds to it, as a server sent it in its answers. There are no zone
// transfers, so it is put together with questions.
type signedZone struct {
	name       string
	wire       []byte
	nsec3      bool
	hasSOA     bool
	soaTTL     uint32
	soaMinimum uint32
	signedSets []signedSet
	lines      []string // the records of the zone, as in the file that the server was given
	added      []record // the ones of DNSSEC
}

// collector asks one server for a zone.
type collector struct {
	*client
	zone *signedZone
	seen map[string]bool
	id   uint16
}

func newClient(address string) *client {
	return &client{address: address, patience: defaultPatience, attempts: defaultAttempts, slow: slowAnswer, tally: &tally{}}
}

// query asks a question with DO, and RD, which only a resolver looks at.
func (c *client) query(ctx context.Context, network string, id uint16, name []byte, typ uint16) (*message, error) {
	b, err := c.ask(ctx, network, (&query{id: id, flags: flagRD, name: name, typ: typ, class: classIN, hasEDNS: true, size: 1232, do: true}).pack())
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", nameText(name), typeText(typ), err)
	}
	m, err := readMessage(b)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", nameText(name), typeText(typ), err)
	}
	return m, nil
}

// get asks over TCP, where nothing is left out, and keeps what the answer has of the chain.
func (c *collector) get(ctx context.Context, name []byte, typ uint16) (*message, error) {
	c.id++
	m, err := c.query(ctx, "tcp", c.id, name, typ)
	if err != nil {
		return nil, err
	}
	for _, records := range m.sections {
		c.keep(records, func(t uint16) bool { return t == typeNSEC || t == typeNSEC3 })
	}
	return m, nil
}

// keep keeps the records of some types that the zone signed, and their signatures. The same server may have the zone
// of a delegation too, which signs with its own key.
func (c *collector) keep(records []record, want func(uint16) bool) {
	ours := func(r *record) bool {
		return r.covered() != 0 && bytes.HasPrefix(r.data[rrsigSigner:], lowerASCII(c.zone.wire))
	}
	for _, r := range records {
		switch {
		case want(r.typ) && slices.ContainsFunc(records, func(s record) bool {
			return s.covered() == r.typ && ours(&s) && sameName(s.name, r.name)
		}):
		case want(r.covered()) && ours(&r):
		default:
			continue
		}
		if key := recordKeys([]record{r}, true)[0]; !c.seen[key] {
			c.seen[key] = true
			c.zone.added = append(c.zone.added, r)
		}
	}
}

// collect asks the server at address for the whole zone. Without DNSSEC, only the SOA record is asked for, whose serial
// is of the server.
func collect(ctx context.Context, address string, z *zone, signed bool) (*signedZone, error) {
	wire, err := packName(z.name)
	if err != nil {
		return nil, err
	}
	c := &collector{client: newClient(address), zone: &signedZone{name: z.name, wire: wire}, seen: make(map[string]bool)}
	defer c.close()
	for _, l := range z.lines {
		if l.typ == "SOA" {
			continue // the server gives the serial: see signatures
		}
		owner, err := packName(z.absolute(l.owner))
		if err != nil {
			return nil, err
		}
		ttl := l.ttl
		if signed {
			ttl = min(ttl, dnssec.MaxTTL)
		}
		c.zone.lines = append(c.zone.lines, fmt.Sprintf("%s %d %s %s", fileName(owner), ttl, l.typ, l.data))
	}
	if !signed {
		m, err := c.get(ctx, wire, typeSOA)
		if err == nil && len(m.sections[answer]) == 1 {
			c.zone.lines = append([]string{soaLineOf(&m.sections[answer][0])}, c.zone.lines...)
		}
		return c.zone, err
	}
	for _, typ := range []uint16{typeDNSKEY, typeNSEC3PARAM} {
		m, err := c.get(ctx, wire, typ)
		if err != nil {
			return nil, err
		}
		c.keep(m.sections[answer], func(t uint16) bool { return t == typ })
		if typ == typeDNSKEY {
			c.zone.signedSets = append(c.zone.signedSets, signedSet{name: wire, typ: typeDNSKEY})
		} else if len(m.sections[answer]) > 0 {
			c.zone.nsec3 = true
			c.zone.signedSets = append(c.zone.signedSets, signedSet{name: wire, typ: typeNSEC3PARAM})
		}
	}
	if err := c.signatures(ctx, z); err != nil {
		return nil, fmt.Errorf("zone %s: %w", z.name, err)
	}
	walk := c.walkNSEC
	if c.zone.nsec3 {
		walk = c.walkNSEC3
	}
	if err := walk(ctx); err != nil {
		return nil, fmt.Errorf("zone %s: %w", z.name, err)
	}
	return c.zone, nil
}

// signatures asks for each set of the zone that is signed: not for what is at or below a delegation, except for the
// DS records.
func (c *collector) signatures(ctx context.Context, z *zone) error {
	var cuts [][]byte
	names := make([][]byte, len(z.lines))
	for i, l := range z.lines {
		name, err := packName(z.absolute(l.owner))
		if err != nil {
			return err
		}
		names[i] = name
		if l.typ == "NS" && !sameName(name, c.zone.wire) && !bytes.HasPrefix(name, []byte("\x01*")) {
			cuts = append(cuts, name)
		}
	}
	asked := make(map[string]bool)
	for i, l := range z.lines {
		typ, err := typeNumber(l.typ)
		if err != nil {
			return err
		}
		key := setKey(names[i], typ)
		if asked[key] || slices.ContainsFunc(cuts, func(cut []byte) bool {
			return inZone(names[i], cut) && (typ != typeDS || len(cut) != len(names[i]))
		}) {
			continue
		}
		asked[key] = true
		c.zone.signedSets = append(c.zone.signedSets, signedSet{name: names[i], typ: typ})
		m, err := c.get(ctx, names[i], typ)
		if err != nil {
			return err
		}
		var signature []record
		// The NS records of a wildcard, asked for by its own name, come as those of a delegation, and signed.
		for _, r := range slices.Concat(m.sections[answer], m.sections[authority]) {
			if r.typ == typeSOA && typ == typeSOA {
				c.zone.lines = append([]string{soaLineOf(&r)}, c.zone.lines...)
				c.zone.soaTTL = r.ttl
				c.zone.soaMinimum = binary.BigEndian.Uint32(r.data[r.names[1].end+16:])
				c.zone.hasSOA = true
			}
			if sameName(r.name, names[i]) && r.covered() == typ {
				signature = append(signature, r)
			}
		}
		before := len(c.zone.added)
		c.keep(signature, func(t uint16) bool { return t == typ })
		if len(c.zone.added) == before {
			return fmt.Errorf("%s %s: no signature in the answer:\n%s", nameText(names[i]), l.typ, indent(m.String()))
		}
	}
	return nil
}

// soaLineOf returns the line of the SOA record of a zone.
func soaLineOf(r *record) string {
	n := r.data[r.names[1].end:]
	return fmt.Sprintf("@ %d SOA %s %s %d %d %d %d %d", r.ttl, fileName(r.data[:r.names[0].end]), fileName(r.data[r.names[1].start:r.names[1].end]),
		binary.BigEndian.Uint32(n), binary.BigEndian.Uint32(n[4:]), binary.BigEndian.Uint32(n[8:]), binary.BigEndian.Uint32(n[12:]), binary.BigEndian.Uint32(n[16:]))
}

// typeNumber returns the number of a type of a zone file.
func typeNumber(text string) (uint16, error) {
	for _, n := range typeNames {
		if n.name == text {
			return n.number, nil
		}
	}
	return 0, fmt.Errorf("type %s is not one of typeNames", text)
}

// link returns the record of the chain that is at a name.
func (c *collector) link(name []byte) *record {
	i := slices.IndexFunc(c.zone.added, func(r record) bool {
		return (r.typ == typeNSEC || r.typ == typeNSEC3) && sameName(r.name, name)
	})
	if i < 0 {
		return nil
	}
	return &c.zone.added[i]
}

// walkNSEC goes from each name to the next one, as anyone can.
func (c *collector) walkNSEC(ctx context.Context) error {
	name := c.zone.wire
	for range 1 << 16 {
		if _, err := c.get(ctx, name, typeNSEC); err != nil {
			return err
		}
		if c.link(name) == nil {
			// A delegation says nothing of itself. The record is in the proof that there is not a name right after
			// it and what is below it.
			after := append([]byte{name[0] + 1}, name[1:1+int(name[0])]...)
			after = append(append(after, 0), parentOf(name)...)
			if _, err := c.get(ctx, after, typeA); err != nil {
				return err
			}
		}
		r := c.link(name)
		if r == nil {
			return fmt.Errorf("the NSEC record of %s is in no answer", nameText(name))
		}
		next, _, err := nextOf(r)
		if err != nil {
			return err
		}
		if sameName(next, c.zone.wire) {
			return nil
		}
		name = next
	}
	return fmt.Errorf("the chain of NSEC records does not end")
}

// walkNSEC3 finds the records of the chain by asking for names that do not exist, whose hashes it chooses so that they
// come right after the one of each record.
func (c *collector) walkNSEC3(ctx context.Context) error {
	type guess struct{ hash, name []byte }
	guesses := make([]guess, 1<<16)
	for i := range guesses {
		label := fmt.Sprintf("nothing-%d", i)
		name := append(append([]byte{byte(len(label) & 63)}, label...), c.zone.wire...)
		guesses[i] = guess{hashName(name), name}
	}
	slices.SortFunc(guesses, func(a, b guess) int { return bytes.Compare(a.hash, b.hash) })
	hash := hashName(c.zone.wire)
	first := hash
	if _, err := c.get(ctx, c.zone.wire, typeNothing); err != nil {
		return err
	}
	for range 1 << 16 {
		name := []byte(nsec3.EncodeToString(hash))
		name = append(append([]byte{byte(len(name) & 63)}, name...), c.zone.wire...)
		if c.link(name) == nil {
			i, _ := slices.BinarySearchFunc(guesses, hash, func(g guess, h []byte) int { return bytes.Compare(g.hash, h) })
			if _, err := c.get(ctx, guesses[i%len(guesses)].name, typeA); err != nil {
				return err
			}
		}
		r := c.link(name)
		if r == nil {
			return fmt.Errorf("the NSEC3 record %s is in no answer", nameText(name))
		}
		next, _, err := nextOf(r)
		if err != nil {
			return err
		}
		if bytes.Equal(next, first) {
			return nil
		}
		hash = next
	}
	return fmt.Errorf("the chain of NSEC3 records does not end")
}

// clone returns a copy whose records may be changed.
func (z *signedZone) clone() *signedZone {
	out := *z
	out.added = slices.Clone(z.added)
	for i := range out.added {
		out.added[i].data = bytes.Clone(out.added[i].data)
	}
	return &out
}

// links returns the places, in added, of the records of the chain, in its order.
func (z *signedZone) links() []int {
	var all []int
	for i := range z.added {
		if t := z.added[i].typ; t == typeNSEC || t == typeNSEC3 {
			all = append(all, i)
		}
	}
	slices.SortFunc(all, func(a, b int) int { return compareNames(z.added[a].name, z.added[b].name) })
	return all
}

// text returns the zone file.
func (z *signedZone) text() (string, error) {
	var s strings.Builder
	fmt.Fprintf(&s, "$ORIGIN %s\n", z.name)
	for _, l := range z.lines {
		s.WriteString(l + "\n")
	}
	for i := range z.added {
		line, err := zoneLineOf(&z.added[i])
		if err != nil {
			return "", err
		}
		s.WriteString(line + "\n")
	}
	return s.String(), nil
}

// check verifies that every signed set and chain record has one signature per key of the zone,
// and that the TTL of NSEC and NSEC3 records (and their signatures) equals min(SOA TTL, minimum)
// per RFC 9077.
func (z *signedZone) check(keys int) error {
	if !z.hasSOA {
		return fmt.Errorf("zone %s: no SOA record collected", z.name)
	}
	var wantTags []uint16
	for _, r := range z.added {
		if r.typ == typeDNSKEY && sameName(r.name, z.wire) && len(r.data) > 4 && binary.BigEndian.Uint16(r.data)&1 != 0 {
			wantTags = append(wantTags, keyTag(r.data))
		}
	}
	slices.Sort(wantTags)
	if len(wantTags) != keys {
		return fmt.Errorf("zone %s: collected %d DNSKEY records, want %d", z.name, len(wantTags), keys)
	}
	for _, s := range z.signedSets {
		if got := signatureTags(z.added, s.name, s.typ); !slices.Equal(got, wantTags) {
			return fmt.Errorf("zone %s: %s %s: signed by key tags %v, want %v", z.name, nameText(s.name), typeText(s.typ), got, wantTags)
		}
	}
	links := z.links()
	if len(links) == 0 {
		return fmt.Errorf("zone %s: no NSEC or NSEC3 records in the chain", z.name)
	}
	wantTTL := min(z.soaTTL, z.soaMinimum)
	for _, i := range links {
		r := &z.added[i]
		if r.ttl != wantTTL {
			return fmt.Errorf("zone %s: %s %s has TTL %d, want %d (min of SOA TTL %d and minimum %d)",
				z.name, nameText(r.name), typeText(r.typ), r.ttl, wantTTL, z.soaTTL, z.soaMinimum)
		}
		if got := signatureTags(z.added, r.name, r.typ); !slices.Equal(got, wantTags) {
			return fmt.Errorf("zone %s: %s %s: signed by key tags %v, want %v", z.name, nameText(r.name), typeText(r.typ), got, wantTags)
		}
	}
	for _, r := range z.added {
		if c := r.covered(); c == typeNSEC || c == typeNSEC3 {
			origTTL := binary.BigEndian.Uint32(r.data[4:8])
			if r.ttl != wantTTL || origTTL != wantTTL {
				return fmt.Errorf("zone %s: %s RRSIG(%s) has TTL %d and original TTL %d, want %d (min of SOA TTL %d and minimum %d)",
					z.name, nameText(r.name), typeText(c), r.ttl, origTTL, wantTTL, z.soaTTL, z.soaMinimum)
			}
		}
	}
	return nil
}

// signatureTags returns the sorted key tags of all RRSIG records in records that cover (owner, typ).
func signatureTags(records []record, owner []byte, typ uint16) []uint16 {
	var tags []uint16
	for _, r := range records {
		if r.covered() == typ && sameName(r.name, owner) {
			tags = append(tags, binary.BigEndian.Uint16(r.data[rrsigTag:]))
		}
	}
	slices.Sort(tags)
	return tags
}

// trust returns the data of the DS records of the keys that are in an answer.
func trust(ctx context.Context, address string, zoneName string) ([][]byte, error) {
	wire, err := packName(zoneName)
	if err != nil {
		return nil, err
	}
	c := newClient(address)
	defer c.close()
	m, err := c.query(ctx, "tcp", 1, wire, typeDNSKEY)
	if err != nil {
		return nil, err
	}
	var all [][]byte
	for _, r := range m.sections[answer] {
		if r.typ == typeDNSKEY && len(r.data) > 4 && binary.BigEndian.Uint16(r.data)&1 != 0 {
			all = append(all, dsOf(wire, r.data))
		}
	}
	if len(all) == 0 {
		return nil, fmt.Errorf("%s has no DNSKEY record:\n%s", zoneName, indent(m.String()))
	}
	return all, nil
}
