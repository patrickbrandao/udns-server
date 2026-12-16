package main

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/patrickbrandao/udns-server/internal/store"
)

// The other servers get our signed zones, as files, and have to answer as ours does, with DO. They only send what is in
// the files, so what is compared is the choice of the proofs and where the signatures go. What differs without DNSSEC
// too is for [compare] to judge, and is only looked up in its list.

// signedTypes are the types that are asked for. RRSIG and ANY are not there: which of the sets of the name comes is for
// each server to choose (RFC 8482), and the validators see all the signatures.
var signedTypes = []string{"A", "AAAA", "CNAME", "DS", "HTTPS", "MX", "NS", "PTR", "SOA", "TXT", "NSEC", "DNSKEY", "TYPE65400"}

// signedAnswer is a question and the two answers to it.
type signedAnswer struct {
	subject
	denial       store.Denial
	wire         []byte
	ours, theirs *message
}

// allowed is a difference between signed answers that is right as it is. It is told by what the answers say, and every one has
// to be seen in each run.
type allowed struct {
	reason  string
	servers []string
	denial  store.Denial // both, when it is empty
	holds   func(a *signedAnswer) bool
}

// proven reports whether a message has a record of the chain at a name or over it.
func proven(m *message, name string) bool {
	wire, err := packName(name)
	return err == nil && slices.ContainsFunc(m.sections[authority], func(r record) bool {
		if r.typ != typeNSEC && r.typ != typeNSEC3 {
			return false
		}
		over, err := covers(&r, wire)
		return err == nil && over
	})
}

// proofsOnly reports whether the answers are the same but for the records of the chain.
func (a *signedAnswer) proofsOnly() bool {
	return len(differences(withoutDNSSEC(a.ours), withoutDNSSEC(a.theirs))) == 0
}

var allowedDifferences = []allowed{
	{
		reason:  "name below a wildcard that has no records, only names below it: the wildcard exists, so there is no data (RFC 4592, section 2.2.3); BIND says that the name does not exist",
		servers: bind, holds: func(a *signedAnswer) bool {
			return strings.HasSuffix(a.name, ".hollow.hard.test.") && a.ours.rcode == noError && a.theirs.rcode == nxDomain && len(a.ours.sections[answer]) == 0
		},
	},
	{
		reason:  "type NSEC at a delegation: ours answers with the delegation, as for any type but DS, and BIND with the record, which is of the zone above (RFC 4035, section 3.1.4.1, says it only of DS)",
		servers: bind, denial: store.DenialNSEC, holds: func(a *signedAnswer) bool {
			return a.typ == "NSEC" && a.ours.flags&flagAA == 0 && len(a.theirs.sections[answer]) > 0 && len(a.ours.sections[answer]) == 0
		},
	},
	{
		reason:  "alias that leads to itself: specs/005 answers NOERROR with the alias, and BIND SERVFAIL, as without DNSSEC",
		servers: bind, holds: func(a *signedAnswer) bool {
			return a.name == "loop.hard.test." && a.ours.rcode == noError && a.theirs.rcode == servFail && aliases(a.ours) == 1
		},
	},
	{
		reason: "type NSEC at an alias, in a zone with NSEC3: ours follows the alias. Under RFC 6840, section 4.3, the NSEC3 record at a CNAME does not prove " +
			"that another type does not exist, though delv still accepts that answer; BIND and Knot send it without following the alias",
		servers: []string{"bind", "knot"}, denial: store.DenialNSEC3, holds: func(a *signedAnswer) bool {
			long := a.mode == "udp" && a.ours.flags&flagTC != 0
			return a.typ == "NSEC" && (long || aliases(a.ours) > 0) && aliases(a.theirs) == 0
		},
	},
	{
		reason:  "NS records at a wildcard: docs/dns.md says that they delegate nothing, and RFC 4592, section 4.2, does not say what they mean; Knot sends a delegation",
		servers: knot, holds: func(a *signedAnswer) bool {
			return strings.HasSuffix(a.name, ".w.cut.test.") && a.theirs.flags&flagAA == 0 && a.ours.flags&flagAA != 0
		},
	},
	{
		reason:  "NS records at a wildcard, and no data of another type: NSD leaves out the record at the wildcard, which says that (RFC 5155, section 7.2.5)",
		servers: nsd, denial: store.DenialNSEC3, holds: func(a *signedAnswer) bool {
			return strings.HasSuffix(a.name, ".w.cut.test.") && a.proofsOnly() && proven(a.ours, "*.w.cut.test.") && !proven(a.theirs, "*.w.cut.test.")
		},
	},
	{
		reason:  "no data at a wildcard that has no records: ours also proves that the wildcard has none, with the NSEC record over it (RFC 4035, section 3.1.3.4); Knot leaves it out",
		servers: knot, denial: store.DenialNSEC, holds: func(a *signedAnswer) bool {
			return a.proofsOnly() && a.ours.rcode == noError && hasAll(a.ours.sections[authority], a.theirs.sections[authority])
		},
	},
	{
		reason:  `name after \000\000, in a zone that has \001\000.\000: ours sends the record over the name; the one of Knot is not over it, as it has another order of these names than RFC 4034, section 6.1`,
		servers: knot, denial: store.DenialNSEC, holds: func(a *signedAnswer) bool {
			return strings.HasSuffix(a.name, ".order.test.") && a.proofsOnly() && proven(a.ours, a.name) && !proven(a.theirs, a.name)
		},
	},
	{
		reason: "no wildcard right below the zone, where the name before it has none of its own records: ours sends the NSEC record over the wildcard " +
			"(RFC 4035, section 3.1.3.2); NSD 4.12.0 sends the one before, which is not over it, so its answer proves something only when the same record is over the name too",
		servers: nsd, denial: store.DenialNSEC, holds: func(a *signedAnswer) bool {
			return strings.HasSuffix(a.name, "."+brokenZone) && a.proofsOnly() && a.ours.rcode == nxDomain && (proven(a.ours, a.name) || aliases(a.ours) > 0) &&
				proven(a.ours, "*."+brokenZone) && (!proven(a.theirs, "*."+brokenZone) || hasAll(a.theirs.sections[authority], a.ours.sections[authority]))
		},
	},
	{
		reason:  "no data at a wildcard asked for by its own name: the record at the name is enough (RFC 5155, section 7.2.3); NSD sends others too",
		servers: nsd, denial: store.DenialNSEC3, holds: func(a *signedAnswer) bool {
			return strings.HasPrefix(a.name, "*.") && a.proofsOnly() && proven(a.ours, a.name) && hasAll(a.theirs.sections[authority], a.ours.sections[authority])
		},
	},
}

// withoutDNSSEC returns an answer without the records that are there because of DO, and without the additional section.
func withoutDNSSEC(m *message) *message {
	out := *m
	for s := range out.sections {
		out.sections[s] = slices.DeleteFunc(slices.Clone(out.sections[s]), func(r record) bool { return r.typ == typeRRSIG || isProof(r) })
	}
	out.sections[additional] = nil
	return &out
}

// signedDifferences returns the fields in which two answers differ. The letters of the names and the order of the sets are
// for [compare], and so is what goes along in the additional section: here, what both have there has to have the same
// signatures, when there is room for everything.
func signedDifferences(ours, theirs *message, network string) []string {
	a, b := *ours, *theirs
	a.sections[additional], b.sections[additional] = nil, nil
	fields := slices.DeleteFunc(differences(&a, &b), func(f string) bool { return f == fieldLetters || f == fieldOrder })
	if network == "tcp" && !slices.Equal(commonSignatures(ours, theirs), commonSignatures(theirs, ours)) {
		fields = append(fields, additional.String())
	}
	return fields
}

// commonSignatures returns the signatures, in the additional section of a message, of the sets that the one of the other has too.
func commonSignatures(m, other *message) []string {
	return recordKeys(slices.DeleteFunc(slices.Clone(m.sections[additional]), func(r record) bool {
		return r.covered() == 0 || !slices.ContainsFunc(other.sections[additional], func(o record) bool {
			return o.typ == r.covered() && sameName(o.name, r.name)
		})
	}), true)
}

// plainlyAccepted has the server, the name and the type of each difference that [compare] accepts.
func plainlyAccepted() map[subject]bool {
	all := make(map[subject]bool)
	for i := range acceptedDifferences {
		for _, s := range acceptedDifferences[i].subjects() {
			s.mode = ""
			all[s] = true
		}
	}
	return all
}

// peerZones returns the zones that another server can have. without is a name that is not asked for, or nothing.
func peerZones(server string, zones []zone, denial store.Denial) (theirs []zone, without func(name string) bool) {
	switch {
	case server == "bind":
		// It does not load a zone with NS records at a wildcard.
		return slices.DeleteFunc(slices.Clone(zones), func(z zone) bool { return z.name == cutZone }),
			func(name string) bool { return strings.HasSuffix("."+name, "."+cutZone) }
	case server == "nsd" && denial == store.DenialNSEC3:
		// NSD 4.12.0 ends by itself with a name so long that the one of a wildcard below it would not fit: it works out
		// the hash of it all the same.
		long := func(name string) bool {
			wire, err := packName(name)
			return err == nil && len(wire) > 253
		}
		theirs = slices.Clone(zones)
		for i := range theirs {
			z := &theirs[i]
			z.text = strings.Join(slices.DeleteFunc(strings.SplitAfter(z.text, "\n"), func(line string) bool {
				owner, _, _ := strings.Cut(line, " ")
				return long(z.absolute(owner))
			}), "")
		}
		// The names above it are not there either.
		return theirs, func(name string) bool { return strings.Contains(name, strings.Repeat("m", 50)) }
	}
	return zones, func(string) bool { return false }
}

// peerReport is what a comparison of signed answers found.
type peerReport struct {
	answers int // that were compared
	plain   int // that differ without DNSSEC too
	counts  map[string]int
	wrong   []string
}

// peers asks our server, at address, and the others, which get the zones in files, the same questions.
func peers(ctx context.Context, f *folders, address string, zones []zone, denial store.Denial) (*peerReport, error) {
	dir, err := f.next("peers")
	if err != nil {
		return nil, err
	}
	type peer struct {
		target
		without func(string) bool
	}
	var others []peer
	for i := range daemons {
		d := &daemons[i]
		theirs, without := peerZones(d.name, zones, denial)
		p, err := d.start(ctx, dir, theirs)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", d.name, err)
		}
		defer p.stop()
		for j := range theirs {
			if err := waitReady(ctx, p.address, theirs[j].name, p.done, startLimit); err != nil {
				return nil, fmt.Errorf("%s, zone %s: %w\n%s", p.name, theirs[j].name, err, indent(p.log.String()))
			}
		}
		others = append(others, peer{target{name: d.name, address: p.address}, without})
	}
	names, err := signedNames(zones)
	if err != nil {
		return nil, err
	}
	var mu sync.Mutex
	accepted := plainlyAccepted()
	r := &peerReport{counts: make(map[string]int)}
	err = each(ctx, 4, names, func(ctx context.Context, name string) error {
		wire, err := packName(name)
		if err != nil {
			return err
		}
		ours := newClient(address)
		defer ours.close()
		clients := make([]*client, len(others))
		for i := range others {
			clients[i] = newClient(others[i].address)
			defer clients[i].close()
		}
		for _, typ := range signedTypes {
			number, err := typeNumber(typ)
			if err != nil {
				return err
			}
			for _, network := range []string{"udp", "tcp"} {
				mine, err := ours.query(ctx, network, 1, wire, number)
				if err != nil {
					return fmt.Errorf("our server: %w", err)
				}
				for i := range others {
					if others[i].without(name) {
						continue
					}
					m, err := clients[i].query(ctx, network, 1, wire, number)
					if err != nil {
						return fmt.Errorf("%s: %w", others[i].name, err)
					}
					a := &signedAnswer{subject{others[i].name, name, typ, network}, denial, wire, mine, m}
					mu.Lock()
					r.judge(a, accepted)
					mu.Unlock()
				}
			}
		}
		return nil
	})
	return r, err
}

// judge compares two answers and counts what it finds.
func (r *peerReport) judge(a *signedAnswer, accepted map[subject]bool) {
	r.answers++
	fields := signedDifferences(a.ours, a.theirs, a.mode)
	if len(fields) == 0 {
		return
	}
	for i := range allowedDifferences {
		d := &allowedDifferences[i]
		if slices.Contains(d.servers, a.server) && (d.denial == "" || d.denial == a.denial) && d.holds(a) {
			r.counts[d.reason]++
			return
		}
	}
	key := a.subject
	key.mode = ""
	if !a.proofsOnly() && accepted[key] {
		r.plain++
		return
	}
	r.wrong = append(r.wrong, fmt.Sprintf("%s: differs in %s\n  ours:\n%s  %s:\n%s", a.subject, fieldList(fields), indent(a.ours.String()), a.server, indent(a.theirs.String())))
}

// stale returns the differences that are allowed and that no answer has.
func (r *peerReport) stale(denial store.Denial) []string {
	var gone []string
	for i := range allowedDifferences {
		if d := &allowedDifferences[i]; (d.denial == "" || d.denial == denial) && r.counts[d.reason] == 0 {
			gone = append(gone, fmt.Sprintf("%v: no answer differs like this: %s", d.servers, d.reason))
		}
	}
	return gone
}

// summary returns a line for each difference that was seen.
func (r *peerReport) summary() []string {
	var lines []string
	for _, reason := range slices.Sorted(maps.Keys(r.counts)) {
		lines = append(lines, fmt.Sprintf("allowed, %d answers: %s", r.counts[reason], reason))
	}
	return lines
}

// signedNames returns the names that are asked for: the ones of the zones, the ones that [compare] asks for, and the ones
// that the validators ask for.
func signedNames(zones []zone) ([]string, error) {
	plain, err := readZones()
	if err != nil {
		return nil, err
	}
	names, err := questionNames(plain, questionFile)
	if err != nil {
		return nil, err
	}
	names = append(names, zoneNames(zones)...)
	for i := range proofCases {
		z := zone{name: proofCases[i].zone}
		for n := range strings.FieldsSeq(proofCases[i].names) {
			names = append(names, z.absolute(n))
		}
	}
	seen := make(map[string]bool)
	return slices.DeleteFunc(names, func(n string) bool {
		again := seen[n] || isPending(n)
		seen[n] = true
		return again
	}), nil
}
