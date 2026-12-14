package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/patrickbrandao/udns-server/internal/store"
)

// The kinds of answer that the validators have to approve (specs/006, acceptance criteria).
const (
	kindData       = "data"
	kindNoName     = "NXDOMAIN"
	kindNoData     = "no data"
	kindWildcard   = "wildcard"
	kindDelegation = "delegation"
	kindZone       = "whole zones" // for who checks a file, and not answers
	kindDefect     = "defects"     // that were found
	kindRefused    = "known refusals"
)

const (
	noError  = 0
	servFail = 2
	nxDomain = 3
)

// proofCase is a type that is asked for at some names, where what has to come, and be proven, is the same.
type proofCase struct {
	kind  string
	zone  string
	names string // relative to the zone, with spaces between them; @ is the zone
	typ   uint16
	rcode int
	// records is whether there are records of the type in the answer.
	records bool
	// Only a resolver gets to the zone of a delegation. There, insecure is for when it is proven that nothing can be
	// checked.
	resolver, insecure bool
}

// proofCases has what tends to go wrong of each kind. The zones are in the folders zones and signed.
var proofCases = []proofCase{
	{kind: kindData, zone: "hard.test.", names: `mail MAIL ns1 \000 \000.\001 a\000 \255\200 \@\. zerottl longttl alias chain a.*.inside *.wild ` +
		strings.TrimSuffix(strings.Repeat("z.", 65), "."), typ: typeA, records: true},
	{kind: kindData, zone: "hard.test.", names: "@", typ: typeSOA, records: true},
	{kind: kindData, zone: "hard.test.", names: "@", typ: typeDNSKEY, records: true},
	{kind: kindData, zone: "hard.test.", names: "a.b.c.d.deep x.d.deep there.wild", typ: typeTXT, records: true},
	{kind: kindData, zone: "hard.test.", names: "chain loop out lost", typ: typeCNAME, records: true},
	{kind: kindData, zone: "example.", names: "all @ mail", typ: typeA, records: true},
	{kind: kindData, zone: "example.", names: "all @ noservice", typ: typeHTTPS, records: true},
	{kind: kindData, zone: "example.", names: "all svc", typ: typeSVCB, records: true},
	{kind: kindData, zone: "example.", names: "all @ null", typ: typeMX, records: true},
	{kind: kindData, zone: "example.", names: "over-1232 fit-900", typ: typeTXT, records: true},
	{kind: kindData, zone: "2.0.192.in-addr.arpa.", names: "1 80", typ: typePTR, records: true},
	{kind: kindData, zone: "8.b.d.0.1.0.0.2.ip6.arpa.", names: strings.TrimSuffix("1."+strings.Repeat("0.", 23), "."), typ: typePTR, records: true},

	{kind: kindData, zone: "order.test.", names: `\000 \000\000 \001\000.\000 \001 [x] Z{ z{ z`, typ: typeA, records: true},

	{kind: kindNoName, zone: "order.test.", names: `\000\001 \000\000\000 \002.\000 a.\000 \001\000 {x} z| z[ ~`, typ: typeA, rcode: nxDomain},
	{kind: kindNoName, zone: "hard.test.", names: `y.d.deep y.y.y 0 zzzzzz a.there.wild a.*.wild \000.\000 \255\201 a.mail a.*.mail lost`, typ: typeA, rcode: nxDomain},
	{kind: kindNoName, zone: "example.", names: "nothing nothing.at.all 0 zz a.b nothing.node.wild gone", typ: typeAAAA, rcode: nxDomain},
	{kind: kindNoName, zone: "rfc4592.test.", names: "_telnet._tcp.host1 ghost.*", typ: typeSRV, rcode: nxDomain},
	{kind: kindNoName, zone: "2.0.192.in-addr.arpa.", names: "2 200", typ: typePTR, rcode: nxDomain},
	{kind: kindNoName, zone: "8.b.d.0.1.0.0.2.ip6.arpa.", names: "2 2." + strings.TrimSuffix(strings.Repeat("0.", 23), "."), typ: typePTR, rcode: nxDomain},

	{kind: kindNoData, zone: "hard.test.", names: `deep wild there.wild hollow *.hollow inside nothing.cut cut \001 z.z.z.z`, typ: typeA},
	{kind: kindNoData, zone: "hard.test.", names: "mail b.c.d.deep chain alias @ zerottl", typ: typeTXT},
	{kind: kindNoData, zone: "example.", names: "empty.parent parent www nodata", typ: typeAAAA},
	{kind: kindNoData, zone: "rfc4592.test.", names: "host1", typ: typeMX},

	{kind: kindWildcard, zone: "hard.test.", names: "a.wild c.b.a.wild a.toalias b.a.toalias", typ: typeA, records: true},
	{kind: kindWildcard, zone: "hard.test.", names: "a.wild c.b.a.wild", typ: typeMX, records: true},
	{kind: kindWildcard, zone: "hard.test.", names: "a.wild b.a.wild a.toalias a.hollow b.a.hollow", typ: typeTXT},
	{kind: kindWildcard, zone: "rfc4592.test.", names: "host3 foo.bar", typ: typeMX, records: true},
	{kind: kindWildcard, zone: "rfc4592.test.", names: "host3 foo.bar", typ: typeA},
	{kind: kindWildcard, zone: "cut.test.", names: "any.w b.a.w", typ: typeNS, records: true},
	{kind: kindWildcard, zone: "cut.test.", names: "any.w", typ: typeA},
	{kind: kindWildcard, zone: "example.", names: "any.wild any.thing.wild towild any.toalias any.deeper.toalias", typ: typeA, records: true},

	{kind: kindDelegation, zone: "hard.test.", names: "unsigned below.nothing.cut", typ: typeDS},
	{kind: kindDelegation, zone: "hard.test.", names: "signed", typ: typeDS, records: true},
	{kind: kindDelegation, zone: "example.", names: "sub bare far wide sibling", typ: typeDS},
	{kind: kindDelegation, zone: "example.", names: "child signed", typ: typeDS, records: true},
	{kind: kindDelegation, zone: "rfc4592.test.", names: "subdel", typ: typeDS},
	{kind: kindDelegation, zone: "2.0.192.in-addr.arpa.", names: "128/25", typ: typeDS},
	{kind: kindDelegation, zone: "child.example.", names: "www", typ: typeA, records: true, resolver: true},
	{kind: kindDelegation, zone: "child.example.", names: "nothing", typ: typeA, rcode: nxDomain, resolver: true},
	{kind: kindDelegation, zone: "child.example.", names: "www", typ: typeTXT, resolver: true},
	{kind: kindDelegation, zone: "signed.example.", names: "www", typ: typeA, records: true, resolver: true}, // see refusals
	{kind: kindDelegation, zone: "bare.example.", names: "www", typ: typeA, records: true, resolver: true, insecure: true},
	{kind: kindDelegation, zone: "bare.example.", names: "nothing", typ: typeA, rcode: nxDomain, resolver: true, insecure: true},
}

// names returns each name of the case, whole.
func (c *proofCase) all() ([][]byte, error) {
	var names [][]byte
	z := zone{name: c.zone}
	for _, n := range strings.Fields(c.names) {
		wire, err := packName(z.absolute(n))
		if err != nil {
			return nil, err
		}
		names = append(names, wire)
	}
	return names, nil
}

// judgeDelv says what is wrong with what delv said, or nothing.
func (c *proofCase) judgeDelv(said string) error {
	if !strings.Contains(said, "fully validated\n") || strings.Contains(said, "; unsigned answer") {
		return errors.New("not validated")
	}
	rcode, denied := noError, strings.Contains(said, `;-$NXRRSET`)
	if strings.Contains(said, `;-$NXDOMAIN`) {
		rcode, denied = nxDomain, true
	}
	if rcode != c.rcode || denied == c.records {
		return fmt.Errorf("validated as %s, with records %v", rcodeText(rcode), !denied)
	}
	return nil
}

// judgeMessage says what is wrong with an answer of a resolver, or nothing.
func (c *proofCase) judgeMessage(m *message) error {
	records := slices.ContainsFunc(m.sections[answer], func(r record) bool { return r.typ == c.typ })
	if m.rcode != c.rcode || records != c.records || m.flags&flagAD != 0 == c.insecure {
		return fmt.Errorf("%s, with records %v and AD %v", rcodeText(m.rcode), records, m.flags&flagAD != 0)
	}
	return nil
}

// refusal is something that a validator does not approve, and why that is right, or not for us to change. It has to be refused,
// always: one that is approved is not a refusal anymore.
type refusal struct {
	validator string
	denial    store.Denial // both, when it is empty
	what      string       // the zone, or the name and the type
	said      string       // a part of the reason that the validator gives, in lower case
	reason    string
}

const wildcardNS = "NS records at a wildcard: RFC 4592, section 4.2, does not say what they mean, and our server takes the zone with a warning. " +
	"To the validators, they are a delegation, which would not be signed"

var refusals = []refusal{
	{validator: byBIND, what: cutZone, said: "invalid ns owner name (wildcard)", reason: wildcardNS},
	{validator: byKnot, denial: store.DenialNSEC3, what: cutZone, said: "wrong nsec(3) bitmap", reason: wildcardNS},
	{validator: byKnot, denial: store.DenialNSEC, what: cutZone, said: "no valid signature for a record (record type ns)", reason: wildcardNS},
	{validator: byDelv, what: "any.w.cut.test. NS", said: "ns signer mismatch", reason: wildcardNS},
	{validator: byDelv, what: "b.a.w.cut.test. NS", said: "ns signer mismatch", reason: wildcardNS},
	{validator: byDelv, what: "any.w.cut.test. A", said: "resolution failed", reason: wildcardNS},
	{validator: byUnbound, what: "any.w.cut.test. A", said: "nodata proof failed", reason: wildcardNS},
	{
		validator: byKnot, denial: store.DenialNSEC, what: "order.test.", said: "inconsistent nsec(3) chain",
		reason: `\001\000.\000 comes before \000\000 (RFC 4034, section 6.1), and Knot has them in another order; the other validators agree with ours`,
	},
	{validator: byUnbound, what: "www.signed.example. A", said: "validation failure", reason: "the DS record in the zone above is of another key, so it has to be refused"},
}

// tested counts what each validator approved, by kind.
type tested struct {
	denial store.Denial

	mu     sync.Mutex
	counts map[[2]string]int // by validator and kind
	wrong  []string
}

// add counts what a validator, whose name may have a network after it, said of something. err is why it is not as it should.
func (t *tested) add(validator, kind, what string, err error, said string) {
	name, _, _ := strings.Cut(validator, " ")
	for i := range refusals {
		r := &refusals[i]
		if kind == kindDefect || r.validator != name || r.what != what || r.denial != "" && r.denial != t.denial {
			continue
		}
		kind = kindRefused
		if err == nil {
			err = fmt.Errorf("approved, and it is in the list of refusals: %s", r.reason)
		} else if strings.Contains(strings.ToLower(said), r.said) {
			err = nil
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.counts == nil {
		t.counts = make(map[[2]string]int)
	}
	if err == nil {
		t.counts[[2]string{validator, kind}]++
		return
	}
	t.wrong = append(t.wrong, fmt.Sprintf("%s: %s: %s: %v\n%s", validator, kind, what, err, indent(said)))
}

// summary returns a line for each validator.
func (t *tested) summary() []string {
	var lines []string
	for _, v := range []string{byBIND, byKnot, byLDNS, byDelv, byDelv + " udp", byDelv + " tcp", byUnbound, byUnbound + " udp", byUnbound + " tcp"} {
		var found []string
		for _, k := range []string{kindZone, kindData, kindNoName, kindNoData, kindWildcard, kindDelegation, kindDefect, kindRefused} {
			if n := t.counts[[2]string{v, k}]; n > 0 {
				found = append(found, fmt.Sprintf("%s %d", k, n))
			}
		}
		lines = append(lines, v+": "+strings.Join(found, ", "))
	}
	return lines
}

// online asks for every case, of the server at address, by way of the validators: delv itself, and unbound, over UDP and
// over TCP. anchors has the zones that they trust, and stubs every zone.
func online(ctx context.Context, f *folders, address string, anchors []anchor, stubs []stub, t *tested) error {
	for _, network := range []string{"udp", "tcp"} {
		dir, err := f.next("online-" + network)
		if err != nil {
			return err
		}
		// It asks each time, and does not work out an answer from the proofs that it has.
		r, err := startUnbound(ctx, dir, anchors, stubs, network == "tcp", "  aggressive-nsec: no\n  prefetch: no\n")
		if err != nil {
			return err
		}
		defer r.end()
		type job struct {
			c    *proofCase
			name []byte
		}
		var jobs []job
		for i := range proofCases {
			c := &proofCases[i]
			names, err := c.all()
			if err != nil {
				return err
			}
			for _, name := range names {
				jobs = append(jobs, job{c, name})
				m, why, err := r.ask(ctx, name, c.typ)
				if err != nil {
					return fmt.Errorf("unbound: %w", err)
				}
				t.add("unbound "+network, c.kind, nameText(name)+" "+typeText(c.typ), c.judgeMessage(m), why+"\n"+m.String())
			}
		}
		if err := each(ctx, 4, jobs, func(ctx context.Context, j job) error {
			i := slices.IndexFunc(anchors, func(a anchor) bool { return a.zone == j.c.zone })
			if j.c.resolver || i < 0 {
				return nil
			}
			said, err := delv(ctx, dir, address, anchors[i], network, j.name, j.c.typ)
			if err != nil {
				return err
			}
			t.add("delv "+network, j.c.kind, nameText(j.name)+" "+typeText(j.c.typ), j.c.judgeDelv(said), said)
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// each calls do for each item, some at a time, and returns the first error.
func each[T any](ctx context.Context, workers int, items []T, do func(context.Context, T) error) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	queue := make(chan T)
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for item := range queue {
				if ctx.Err() == nil {
					if err := do(ctx, item); err != nil {
						cancel(err)
					}
				}
			}
		})
	}
	for _, item := range items {
		queue <- item
	}
	close(queue)
	wg.Wait()
	return context.Cause(ctx)
}

// sameName reports whether two names are the same, whatever their case.
func sameName(a, b []byte) bool { return bytes.Equal(lowerASCII(a), lowerASCII(b)) }
