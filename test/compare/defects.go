package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// A validator that approves everything proves nothing. So each one also gets zones and answers with a single defect,
// where everything else is right, down to the signatures of what was changed, and has to refuse them for that reason.

// The zone of the defects, and the name whose records are made wrong.
const (
	brokenZone = "hard.test."
	brokenName = "mail." + brokenZone
)

// breaker makes a zone, or an answer about it, wrong. It has the keys of the zone.
type breaker struct {
	keys []signingKey
	zone *signedZone
	now  time.Time
}

// resign signs a set again with the key of each of its signatures, which are in records, and the times if they are given.
func (b *breaker) resign(records []record, name []byte, typ uint16, inception, expiration time.Time) error {
	var set []record
	for _, r := range records {
		if r.typ == typ && sameName(r.name, name) {
			set = append(set, r)
		}
	}
	signed := 0
	for i := range records {
		r := &records[i]
		if r.covered() != typ || !sameName(r.name, name) {
			continue
		}
		for j := range b.keys {
			if tag := b.keys[j].tag(); r.data[rrsigTag] != byte(tag>>8) || r.data[rrsigTag+1] != byte(tag&0xff) {
				continue
			}
			data, err := b.keys[j].sign(r.data, set, inception, expiration)
			if err != nil {
				return err
			}
			r.data = data
			signed++
		}
	}
	if signed == 0 {
		return fmt.Errorf("%s %s: no signature to make again", nameText(name), typeText(typ))
	}
	return nil
}

// each calls do for each signature of a set. It is an error when there is none.
func (b *breaker) each(records []record, name []byte, typ uint16, do func(r *record)) error {
	found := false
	for i := range records {
		if r := &records[i]; r.covered() == typ && sameName(r.name, name) {
			do(r)
			found = true
		}
	}
	if !found {
		return fmt.Errorf("%s %s: no signature", nameText(name), typeText(typ))
	}
	return nil
}

// without returns the records without a set and its signatures.
func without(records []record, name []byte, typ uint16) []record {
	return slices.DeleteFunc(slices.Clone(records), func(r record) bool {
		return sameName(r.name, name) && (r.typ == typ || r.covered() == typ)
	})
}

// linkOf returns the place, in links, of the record of the chain for a name.
func (z *signedZone) linkOf(name []byte, links []int) (int, error) {
	if z.nsec3 {
		hash := []byte(nsec3.EncodeToString(hashName(name)))
		name = append(append([]byte{byte(len(hash) & 63)}, hash...), z.wire...)
	}
	if i := slices.IndexFunc(links, func(i int) bool { return sameName(z.added[i].name, name) }); i >= 0 {
		return i, nil
	}
	return 0, fmt.Errorf("%s: no record of the chain", nameText(name))
}

// skip takes a name out of the chain, as if the zone had no such name: the record before it leads to the one after it,
// and is signed again.
func (b *breaker) skip(name []byte) (*signedZone, error) {
	z := b.zone.clone()
	links := z.links()
	at, err := z.linkOf(name, links)
	if err != nil {
		return nil, err
	}
	gone, before := z.added[links[at]], &z.added[links[(at+len(links)-1)%len(links)]]
	next, _, err := nextOf(&gone)
	if err != nil {
		return nil, err
	}
	old, types, err := nextOf(before)
	if err != nil {
		return nil, err
	}
	before.data = slices.Concat(before.data[:types-len(old)], next, before.data[types:])
	if err := b.resign(z.added, before.name, before.typ, time.Time{}, time.Time{}); err != nil {
		return nil, err
	}
	z.added = without(z.added, gone.name, gone.typ)
	return z, nil
}

// defect is something that a server could do wrong.
type defect struct {
	name string
	// zone makes the whole zone wrong, and message an answer about it. Either may be missing.
	zone    func(b *breaker) (*signedZone, error)
	message func(b *breaker, m *message) error
	// ask is what is asked for, relative to the zone, and typ its type.
	ask string
	typ uint16
	// anchor changes what is trusted of the zone.
	anchor func(ds [][]byte) [][]byte
	// reasons has, for each validator that has to find it, a part of what it says then, in lower case.
	reasons map[string]string
}

// broken returns the name whose records are made wrong.
func broken() []byte {
	name, _ := packName(brokenName) // it is right
	return name
}

// onZone applies a change of records to a copy of the zone.
func onZone(change func(b *breaker, records []record) ([]record, error)) func(*breaker) (*signedZone, error) {
	return func(b *breaker) (*signedZone, error) {
		z := b.zone.clone()
		records, err := change(b, z.added)
		z.added = records
		return z, err
	}
}

// onAnswer applies it to the answer section, together with the signatures.
func onAnswer(change func(b *breaker, records []record) ([]record, error)) func(*breaker, *message) error {
	return func(b *breaker, m *message) error {
		records, err := change(b, m.sections[answer])
		m.sections[answer] = records
		return err
	}
}

func flipSignature(b *breaker, records []record) ([]record, error) {
	return records, b.each(records, broken(), typeA, func(r *record) { r.data[len(r.data)-1] ^= 1 })
}

func dropSignature(_ *breaker, records []record) ([]record, error) {
	before := len(records)
	records = slices.DeleteFunc(slices.Clone(records), func(r record) bool { return r.covered() == typeA && sameName(r.name, broken()) })
	if len(records) == before {
		return nil, errors.New("no signature to take out")
	}
	return records, nil
}

// signedAt signs the addresses of broken at another time. The data of them is not in the records of signedZone.
func signedAt(from, to time.Duration) (inZone func(*breaker) (*signedZone, error), inAnswer func(*breaker, *message) error) {
	change := func(b *breaker, records, set []record) error {
		all := append(slices.Clone(set), records...)
		if err := b.resign(all, broken(), typeA, b.now.Add(from), b.now.Add(to)); err != nil {
			return err
		}
		copy(records, all[len(set):])
		return nil
	}
	return func(b *breaker) (*signedZone, error) {
			z := b.zone.clone()
			return z, change(b, z.added, brokenSet())
		}, func(b *breaker, m *message) error {
			return change(b, m.sections[answer], nil)
		}
}

// brokenSet is the addresses of broken in the file of the zone.
func brokenSet() []record {
	return []record{
		{name: broken(), typ: typeA, class: classIN, ttl: 300, data: []byte{192, 0, 2, 25}},
		{name: broken(), typ: typeA, class: classIN, ttl: 300, data: []byte{192, 0, 2, 5}},
	}
}

func isProof(r record) bool {
	return r.typ == typeNSEC || r.typ == typeNSEC3 || r.covered() == typeNSEC || r.covered() == typeNSEC3
}

// dropProofs takes all the proofs out of an answer.
func dropProofs(_ *breaker, m *message) error {
	before := len(m.sections[authority])
	m.sections[authority] = slices.DeleteFunc(m.sections[authority], isProof)
	if len(m.sections[authority]) == before {
		return errors.New("no proof to take out")
	}
	return nil
}

// dropProofOf takes out of an answer only the proof of one name: the one at it or, if there is none, the one over it.
func dropProofOf(name string) func(*breaker, *message) error {
	return func(b *breaker, m *message) error {
		wire, err := packName(name)
		if err != nil {
			return err
		}
		for _, r := range m.sections[authority] {
			if r.typ != typeNSEC && r.typ != typeNSEC3 {
				continue
			}
			over, err := covers(&r, wire)
			if err != nil {
				return err
			}
			if over {
				m.sections[authority] = without(m.sections[authority], r.name, r.typ)
				return nil
			}
		}
		return fmt.Errorf("no proof of %s to take out", name)
	}
}

// covers reports whether a record of a chain is at a name or says that it does not exist.
func covers(r *record, name []byte) (bool, error) {
	next, _, err := nextOf(r)
	if err != nil {
		return false, err
	}
	compare, from := compareNames, r.name
	if r.typ == typeNSEC3 {
		compare, name = bytes.Compare, hashName(name)
		if from, err = linkHash(r); err != nil {
			return false, err
		}
	}
	after, before := compare(name, from) >= 0, compare(name, next) < 0
	if compare(from, next) >= 0 { // the last one
		return after || before, nil
	}
	return after && before, nil
}

// shortChain puts, in the place of the proof about broken, what a server whose chain has not that name would send.
func shortChain(b *breaker, m *message) error {
	z, err := b.skip(broken())
	if err != nil {
		return err
	}
	if err := dropProofOf(brokenName)(b, m); err != nil {
		return err
	}
	for _, i := range z.links() {
		r := z.added[i]
		over, err := covers(&r, broken())
		if err != nil {
			return err
		}
		if over {
			m.sections[authority] = append(m.sections[authority], r)
			for _, s := range z.added {
				if s.covered() == r.typ && sameName(s.name, r.name) {
					m.sections[authority] = append(m.sections[authority], s)
				}
			}
			return nil
		}
	}
	return errors.New("the short chain has nothing over the name")
}

// fewerTypes takes the type A out of the types that the chain says that broken has.
func fewerTypes(b *breaker) (*signedZone, error) {
	z := b.zone.clone()
	links := z.links()
	at, err := z.linkOf(broken(), links)
	if err != nil {
		return nil, err
	}
	r := &z.added[links[at]]
	_, types, err := nextOf(r)
	if err != nil {
		return nil, err
	}
	r.data[types+2] &^= 0x80 >> typeA
	return z, b.resign(z.added, r.name, r.typ, time.Time{}, time.Time{})
}

func otherDS(ds [][]byte) [][]byte {
	out := make([][]byte, len(ds))
	for i := range ds {
		out[i] = bytes.Clone(ds[i])
		out[i][len(out[i])-1] ^= 1
	}
	return out
}

// stripSignatures takes all that DNSSEC adds out of an answer.
func stripSignatures(_ *breaker, m *message) error {
	for s := range m.sections {
		m.sections[s] = slices.DeleteFunc(m.sections[s], func(r record) bool { return r.typ == typeRRSIG || isProof(r) })
	}
	return nil
}

// denyBroken says that broken does not exist, with the good proofs of another name.
func denyBroken(b *breaker, m *message) error {
	m.rcode = nxDomain
	m.sections[answer] = nil
	z := b.zone
	for _, name := range []string{"y.y.y." + brokenZone, "*." + brokenZone, brokenZone} {
		wire, err := packName(name)
		if err != nil {
			return err
		}
		for _, i := range z.links() {
			if over, err := covers(&z.added[i], wire); err != nil || !over {
				continue
			}
			for _, r := range z.added {
				if sameName(r.name, z.added[i].name) && isProof(r) {
					m.sections[authority] = append(m.sections[authority], r)
				}
			}
		}
	}
	return nil
}

// The validators by name, in the order of the report.
const (
	byBIND    = "dnssec-verify"
	byKnot    = "kzonecheck"
	byLDNS    = "ldns-verify-zone"
	byDelv    = "delv"
	byUnbound = "unbound"
)

// defects returns every defect, with what each validator has to say of it. A validator is not in the list of a defect
// that it does not look for: the DS records in dnssec-verify and kzonecheck, and the types of the chain in
// ldns-verify-zone.
func defects() []defect {
	const days = 24 * time.Hour
	const noSignature, badSignature = "no correct ecdsap256sha256 signature for mail.hard.test a", "no valid signature for a record (record type a)"
	expiredZone, expiredAnswer := signedAt(-30*days, -3*days) // unbound forgives up to a day
	futureZone, futureAnswer := signedAt(3*days, 17*days)
	return []defect{
		{name: "wrong signature", zone: onZone(flipSignature), message: onAnswer(flipSignature), ask: "mail", typ: typeA, reasons: map[string]string{
			byBIND: noSignature, byKnot: badSignature, byLDNS: "bogus dnssec signature for mail.", byDelv: "rrsig failed to verify", byUnbound: "signature crypto failed"}},
		{name: "missing signature", zone: onZone(dropSignature), message: onAnswer(dropSignature), ask: "mail", typ: typeA, reasons: map[string]string{
			byBIND: "no signatures for mail.hard.test/a", byKnot: badSignature, byLDNS: "no signatures for mail.", byDelv: "insecurity proof failed", byUnbound: "no signatures"}},
		{name: "expired signature", zone: expiredZone, message: expiredAnswer, ask: "mail", typ: typeA, reasons: map[string]string{
			byBIND: noSignature, byKnot: badSignature, byLDNS: "signature has expired for mail.", byDelv: "rrsig has expired", byUnbound: "signature expired"}},
		{name: "signature of the future", zone: futureZone, message: futureAnswer, ask: "mail", typ: typeA, reasons: map[string]string{
			byBIND: noSignature, byKnot: badSignature, byLDNS: "signature not incepted yet for mail.", byDelv: "validity period has not begun", byUnbound: "signature before inception date"}},
		{name: "answer without DNSSEC", message: stripSignatures, ask: "mail", typ: typeA, reasons: map[string]string{
			byDelv: "insecurity proof failed", byUnbound: "no signatures"}},
		{name: "missing proof", zone: func(b *breaker) (*signedZone, error) {
			z := b.zone.clone()
			links := z.links()
			at, err := z.linkOf(broken(), links)
			if err != nil {
				return nil, err
			}
			z.added = without(z.added, z.added[links[at]].name, z.added[links[at]].typ)
			return z, nil
		}, message: dropProofs, ask: "y.y.y", typ: typeA, reasons: map[string]string{
			byBIND: "completeness test failed", byKnot: "missing nsec(3) record", byLDNS: "there is no nsec(3) for mail.", byDelv: "insecurity proof failed", byUnbound: "for ds y.hard.test. while building chain of trust"}},
		{name: "missing proof of the name", message: dropProofOf("y." + brokenZone), ask: "y", typ: typeA, reasons: map[string]string{
			byDelv: "insecurity proof failed", byUnbound: "nameerror proof failed"}},
		{name: "missing proof of the wildcard", message: dropProofOf("*." + brokenZone), ask: "y", typ: typeA, reasons: map[string]string{
			byDelv: "insecurity proof failed", byUnbound: "nameerror proof failed"}},
		{name: "missing proof of no data", message: dropProofs, ask: "mail", typ: typeTXT, reasons: map[string]string{
			byDelv: "insecurity proof failed", byUnbound: "no signatures"}}, // nothing but the SOA record
		{name: "wildcard without the proof", message: dropProofs, ask: "a.wild", typ: typeA, reasons: map[string]string{
			byDelv: "noqname proof not found", byUnbound: "wildcard proof failed"}},
		{name: "delegation without the proof", message: dropProofs, ask: "unsigned", typ: typeDS, reasons: map[string]string{
			byDelv: "resolution failed", byUnbound: "no dnssec records"}},
		{name: "chain without a name", zone: func(b *breaker) (*signedZone, error) { return b.skip(broken()) }, message: shortChain, ask: "mail", typ: typeTXT, reasons: map[string]string{
			byBIND: "completeness test failed", byKnot: "missing nsec(3) record", byLDNS: "there is no nsec(3) for mail.", byDelv: "insecurity proof failed", byUnbound: "nodata proof failed"}},
		{name: "type missing in the chain", zone: fewerTypes, reasons: map[string]string{
			byBIND: "completeness test failed", byKnot: "wrong nsec(3) bitmap"}},
		{name: "name denied with the proof of another", message: denyBroken, ask: "mail", typ: typeA, reasons: map[string]string{
			byDelv: "insecurity proof failed", byUnbound: "nameerror proof failed"}},
		{name: "wrong DS", zone: func(b *breaker) (*signedZone, error) { return b.zone, nil }, anchor: otherDS, ask: "mail", typ: typeA, reasons: map[string]string{
			byLDNS: "no keys with the keytag and algorithm from the rrsig found", byDelv: "broken trust chain", byUnbound: "failed to prime trust anchor"}},
	}
}

// verdictOf is what a validator made of a zone or of an answer.
type verdictOf struct {
	approved bool
	said     string
}

// wrongly says what is wrong with a verdict about a defect, or nothing. Without a reason, there is no defect.
func (v *verdictOf) wrongly(reason string) error {
	switch {
	case reason == "" && !v.approved:
		return errors.New("refused, and nothing is wrong")
	case reason != "" && v.approved:
		return errors.New("approved")
	case !strings.Contains(strings.ToLower(v.said), reason):
		return fmt.Errorf("refused, but without %q", reason)
	}
	return nil
}

// plant gives each defect to each validator, and the same without any defect first. The answers come from the server at
// address.
//
// A defect that cannot be planted is a wrong one too, and does not keep the rest from being checked: there is no proof
// to take out, for one, when the server does not send it.
func (b *breaker) plant(ctx context.Context, f *folders, address string, ds [][]byte, t *tested) error {
	dir, err := f.next("defects")
	if err != nil {
		return err
	}
	none := defect{name: "none", zone: func(b *breaker) (*signedZone, error) { return b.zone, nil }, ask: "mail", typ: typeA,
		reasons: map[string]string{byBIND: "", byKnot: "", byLDNS: "", byDelv: "", byUnbound: ""}}
	for _, d := range append([]defect{none}, defects()...) {
		verdicts, err := b.verdicts(ctx, f, dir, address, &d, ds)
		if err != nil && !errors.Is(err, errNotPlanted) {
			return fmt.Errorf("%s: %w", d.name, err)
		}
		for name, reason := range d.reasons {
			v, ok := verdicts[name]
			wrong := err
			switch {
			case wrong != nil:
			case ok:
				wrong = v.wrongly(reason)
			default:
				wrong = errors.New("was not asked")
			}
			t.add(name, kindDefect, d.name, wrong, v.said)
		}
	}
	return nil
}

var errNotPlanted = errors.New("the defect could not be planted")

// verdicts returns what each validator says of a defect. The error is errNotPlanted when there is nothing to say it of.
func (b *breaker) verdicts(ctx context.Context, f *folders, dir, address string, d *defect, ds [][]byte) (map[string]verdictOf, error) {
	trusted := ds
	if d.anchor != nil {
		trusted = d.anchor(ds)
	}
	verdicts := make(map[string]verdictOf)
	if d.zone != nil {
		z, err := d.zone(b)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errNotPlanted, err)
		}
		for i := range zoneCheckers {
			c := &zoneCheckers[i]
			said, ok, err := c.check(ctx, dir, z, trusted)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", c.name, err)
			}
			verdicts[c.name] = verdictOf{ok, said}
		}
	}
	if d.ask != "" {
		if err := b.ask(ctx, f, address, d, trusted, verdicts); err != nil {
			return nil, err
		}
	}
	return verdicts, nil
}

// ask asks delv and an unbound that knows nothing yet, with the defect in the answer to that question.
func (b *breaker) ask(ctx context.Context, f *folders, address string, d *defect, trusted [][]byte, verdicts map[string]verdictOf) error {
	name, err := packName(d.ask + "." + brokenZone)
	if err != nil {
		return err
	}
	changed := 0
	var wrong error
	m, err := startMangler(ctx, address, func(m *message) {
		if n := len(name); m.flags&flagTC == 0 && len(m.question) == n+4 && sameName(m.question[:n], name) && m.question[n+1] == byte(d.typ&0xff) {
			changed++
			if d.message != nil {
				wrong = errors.Join(wrong, d.message(b, m))
			}
		}
	})
	if err != nil {
		return err
	}
	defer m.close()
	dir, err := f.next("defect")
	if err != nil {
		return err
	}
	a := anchor{brokenZone, trusted}
	said, err := delv(ctx, dir, m.address, a, "udp", name, d.typ)
	if err != nil {
		return err
	}
	verdicts[byDelv] = verdictOf{strings.Contains(said, "fully validated\n"), said}
	// Only what is asked for, so that it does not get to the same by way of other questions.
	r, err := startUnbound(ctx, dir, []anchor{a}, []stub{{zone: brokenZone, address: m.address}}, false, "  aggressive-nsec: no\n  qname-minimisation: no\n")
	if err != nil {
		return err
	}
	defer r.end()
	got, why, err := r.ask(ctx, name, d.typ)
	if err := errors.Join(err, m.problem()); err != nil {
		return err
	}
	verdicts[byUnbound] = verdictOf{got.rcode != servFail, why + "\n" + got.String()}
	m.close()
	if changed < 2 && d.anchor == nil {
		return fmt.Errorf("%w: the question was asked %d times, and both validators had to", errNotPlanted, changed)
	}
	if wrong != nil {
		return fmt.Errorf("%w: %w", errNotPlanted, wrong)
	}
	return nil
}
