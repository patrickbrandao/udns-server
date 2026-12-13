package main

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// accepted is a difference that is right as it is. It is valid only for the questions written in
// it, each of which must have it: one that is no longer there fails the comparison, so that the
// list never has more than what happens.
type accepted struct {
	reason  string
	servers []string
	names   []string
	// types and modes are all of them when empty; except takes types out of all.
	types, except, modes []string
	fields               string // exactly the ones that differ, as in differences
	// holds tells whether the two answers differ in the way that the reason says. The fields
	// that are not in the list are equal already.
	holds func(ours, theirs *message) bool
}

// numbered returns format with each number from 1 to last.
func numbered(format string, last int) []string {
	names := make([]string, last)
	for i := range names {
		names[i] = fmt.Sprintf(format, i+1)
	}
	return names
}

// subjects returns every question that the difference is about.
func (a *accepted) subjects() []subject {
	types, modeNames := a.types, a.modes
	if len(types) == 0 {
		for _, t := range typeNames {
			if !slices.Contains(a.except, t.name) {
				types = append(types, t.name)
			}
		}
	}
	if len(modeNames) == 0 {
		if slices.Equal(types, []string{messageType}) {
			modeNames = []string{"udp", "tcp"}
		} else {
			for i := range modes {
				modeNames = append(modeNames, modes[i].name)
			}
		}
	}
	var all []subject
	for _, server := range a.servers {
		for _, name := range a.names {
			for _, typ := range types {
				for _, mode := range modeNames {
					all = append(all, subject{server, name, typ, mode})
				}
			}
		}
	}
	return all
}

// verdict is what is left of the differences after the accepted ones.
type verdict struct {
	unexpected []difference
	stale      []string
	counts     []int // of the differences that each of the accepted explains
}

// judge compares the differences with the list.
func judge(differences []difference, list []accepted) (*verdict, error) {
	v := &verdict{counts: make([]int, len(list))}
	entry := make(map[subject]int)
	for i := range list {
		for _, s := range list[i].subjects() {
			if _, again := entry[s]; again {
				return nil, fmt.Errorf("accepted differences: %s is there twice", s)
			}
			entry[s] = i
		}
	}
	for _, d := range differences {
		i, ok := entry[d.subject]
		if !ok || list[i].fields != d.fields || !list[i].holds(d.ours, d.theirs) {
			v.unexpected = append(v.unexpected, d)
		} else {
			v.counts[i]++
		}
		delete(entry, d.subject)
	}
	for _, s := range slices.SortedFunc(maps.Keys(entry), func(a, b subject) int { return strings.Compare(a.String(), b.String()) }) {
		v.stale = append(v.stale, fmt.Sprintf("%s: the answers are now equivalent, and differed in %s: %s",
			s, list[entry[s]].fields, list[entry[s]].reason))
	}
	return v, nil
}

// What the differences look like.

// hasAll reports whether all the records of b are in a, whatever the case of their names.
func hasAll(a, b []record) bool {
	keys := recordKeys(a, true)
	return !slices.ContainsFunc(recordKeys(b, true), func(k string) bool { return !slices.Contains(keys, k) })
}

func aliases(m *message) (n int) {
	for _, r := range m.sections[answer] {
		if r.typ == typeCNAME {
			n++
		}
	}
	return n
}

func codes(ours, theirs int) func(o, t *message) bool {
	return func(o, t *message) bool { return o.rcode == ours && t.rcode == theirs }
}

// moreAdditional is for when ours has addresses, or services, that the other server leaves out.
func moreAdditional(o, t *message) bool {
	return len(o.sections[additional]) > len(t.sections[additional]) &&
		hasAll(o.sections[additional], t.sections[additional])
}

// onlyOurs is for when only ours has an additional section.
func onlyOurs(o, t *message) bool {
	return len(o.sections[additional]) > 0 && len(t.sections[additional]) == 0
}

// oneSet is for type ANY: ours has one set. Which one is told by anyRules.
func oneSet(o, _ *message) bool { return len(setOrder(o.sections[answer])) == 1 }

// chain is for an alias that each server follows up to a number of steps.
func chain(ours, theirs int) func(o, t *message) bool {
	return func(o, t *message) bool {
		short, long := o, t
		if ours > theirs {
			short, long = t, o
		}
		return aliases(o) == ours && aliases(t) == theirs && len(short.sections[answer]) == min(ours, theirs) &&
			hasAll(long.sections[answer], short.sections[answer])
	}
}

// aliasOnly is for when ours has only the alias, and the other one goes on from it.
func aliasOnly(o, t *message) bool {
	return aliases(o) == 1 && len(o.sections[answer]) == 1 && len(o.sections[authority]) == 0 &&
		len(o.sections[additional]) == 0 && hasAll(t.sections[answer], o.sections[answer])
}

// besideAlias is for the types that a name may have together with a CNAME: ours says that there is none, and the
// other server answers with the alias.
func besideAlias(o, t *message) bool {
	return o.rcode == 0 && len(o.sections[answer]) == 0 && len(o.sections[authority]) == 1 && o.sections[authority][0].typ == typeSOA && aliases(t) > 0
}

func always(_, _ *message) bool { return true }

var (
	bind  = []string{"bind"}
	knot  = []string{"knot"}
	nsd   = []string{"nsd"}
	every = []string{"bind", "knot", "nsd"}

	mixed = []string{"WwW.eXaMpLe.", "MIXED.case.Example.", "aNy.WiLd.ExAmPlE."}

	beside = []string{"RRSIG", "NSEC"} // a CNAME: see besideAlias

	raw = []string{messageType} // the type of what rawMessages has
)

// acceptedDifferences has every difference between our answers and the ones of the other servers
// that is right. docs/development.md has a summary.
var acceptedDifferences = []accepted{
	// --- Aliases ---
	{
		reason: "chain of more than 8 CNAME: specs/005 stops at 8, with NOERROR and what is there; BIND and NSD go on to the end of this one. " +
			"RFC 1034, section 5.2.2, sets no number, and the client goes on from the last one",
		servers: []string{"bind", "nsd"}, names: numbered("c%d.example.", 3), types: []string{"A"}, fields: "answer",
		holds: func(o, t *message) bool {
			return aliases(o) == 8 && aliases(t) > 8 && hasAll(t.sections[answer], o.sections[answer])
		},
	},
	{
		reason:  "the same chain, with a type that its end does not have: only who gets there adds the SOA",
		servers: []string{"bind", "nsd"}, names: numbered("c%d.example.", 3), except: []string{"A", "CNAME", "ANY", "RRSIG", "NSEC"}, fields: "answer,authority",
		holds: func(o, t *message) bool {
			return aliases(o) == 8 && aliases(t) > 8 && hasAll(t.sections[answer], o.sections[answer]) && len(o.sections[authority]) == 0
		},
	},
	{
		reason:  "chain of more than 8 CNAME: Knot stops at 5",
		servers: knot, names: numbered("c%d.example.", 3), except: []string{"CNAME", "ANY", "RRSIG", "NSEC"}, fields: "answer", holds: chain(8, 5),
	},
	{
		reason:  "chain of 6 to 8 CNAME: specs/005 follows up to 8, and Knot up to 5, so it does not get to the address at the end",
		servers: knot, names: []string{"c4.example.", "c5.example.", "c6.example."}, types: []string{"A"}, fields: "answer",
		holds: func(o, t *message) bool {
			return aliases(o) > 5 && aliases(t) == 5 && len(o.sections[answer]) == aliases(o)+1 && hasAll(o.sections[answer], t.sections[answer])
		},
	},
	{
		reason:  "the same chain, with a type that its end does not have: ours gets there, and adds the SOA",
		servers: knot, names: []string{"c4.example.", "c5.example.", "c6.example."}, except: []string{"A", "CNAME", "ANY", "RRSIG", "NSEC"}, fields: "answer,authority",
		holds: func(o, t *message) bool {
			return aliases(o) > 5 && aliases(t) == 5 && hasAll(o.sections[answer], t.sections[answer]) &&
				len(o.sections[authority]) == 1 && len(t.sections[authority]) == 0
		},
	},
	{
		reason:  "loop of CNAME: specs/005 answers NOERROR with the aliases of the loop, as Knot and NSD do; BIND answers SERVFAIL with the same records",
		servers: bind, names: []string{"loop1.example.", "loop2.example.", "self.example.", "toloop.example."}, except: []string{"CNAME", "ANY", "RRSIG", "NSEC"},
		fields: "rcode", holds: codes(0, 2),
	},
	{
		reason: "target in another zone of the same server: specs/005 adds only what is in the zone of the alias. NSD adds the address. " +
			"A client cannot trust it more than the alias (RFC 2181, section 5.4.1), and asks for the target",
		servers: nsd, names: []string{"neighbor.example.", "tochild.example.", "toorphan.example."}, types: []string{"A"}, fields: "answer", holds: aliasOnly,
	},
	{
		reason:  "target in another zone of the same server, the other way around, with the types that the target has",
		servers: nsd, names: []string{"back.other.test.", "up.child.example."}, types: []string{"A", "TXT"}, fields: "answer", holds: aliasOnly,
	},
	{
		reason:  "target in another zone of the same server, without the type: NSD adds the SOA of that zone",
		servers: nsd, names: []string{"neighbor.example.", "tochild.example.", "toorphan.example."}, except: []string{"A", "CNAME", "ANY", "RRSIG", "NSEC"}, fields: "authority", holds: aliasOnly,
	},
	{
		reason:  "target in another zone of the same server, without the type, the other way around",
		servers: nsd, names: []string{"back.other.test.", "up.child.example."}, except: []string{"A", "TXT", "CNAME", "ANY", "RRSIG", "NSEC"}, fields: "authority", holds: aliasOnly,
	},
	{
		reason:  "target in a zone of the same server that is delegated in the zone of the alias: ours stops, since the target is in another zone; Knot adds the delegation",
		servers: knot, names: []string{"tochild.example."}, except: []string{"CNAME", "ANY", "RRSIG", "NSEC"}, fields: "authority,additional", holds: aliasOnly,
	},
	{
		reason: "target in a zone of the same server that the zone of the alias does not delegate: for Knot the name does not exist in the zone of the alias, " +
			"while ours knows that another zone has it and stops",
		servers: knot, names: []string{"toorphan.example."}, except: []string{"CNAME", "ANY", "RRSIG", "NSEC"}, fields: "rcode,authority",
		holds: func(o, t *message) bool { return o.rcode == 0 && t.rcode == 3 && aliasOnly(o, t) },
	},

	{
		reason: "RRSIG and NSEC of a name that is an alias: they are beside the CNAME (RFC 4035, section 2.5), and are not looked for at its target, so the answer is that " +
			"the name has none, as the ones of BIND and Knot; NSD answers with the alias. Here the end of the alias has no such type either, so both answers have the SOA",
		servers: nsd, names: []string{
			"*.deeper.toalias.example.", "*.toalias.example.", "aNy.ToAlIaS.example.", "alias.example.", "alias2.example.",
			"any.deeper.toalias.example.", "any.toalias.example.", "c1.example.", "c10.example.", "c11.example.", "c2.example.", "c3.example.",
			"c4.example.", "c5.example.", "c6.example.", "c7.example.", "c8.example.", "c9.example.", "nodata.example.", "toapex.example.",
			"tohollow.example.", "towild.example.",
		}, types: beside, fields: "answer", holds: besideAlias,
	},
	{
		reason:  "the same types at other aliases: the alias leads to itself, or to another zone",
		servers: nsd, names: []string{
			"129.2.0.192.in-addr.arpa.", "130.2.0.192.in-addr.arpa.", "away.example.", "back.other.test.", "loop1.example.", "loop2.example.",
			"neighbor.example.", "self.example.", "tochild.example.", "toloop.example.", "toorphan.example.", "up.child.example.",
		}, types: beside, fields: "answer,authority", holds: besideAlias,
	},
	{
		reason:  "the same types at other aliases: for NSD, a name that the alias leads to does not exist",
		servers: nsd, names: []string{
			"*.lost.example.", "any.lost.example.", "gone.example.", "gonefar.example.",
		}, types: beside, fields: "rcode,answer", holds: besideAlias,
	},
	{
		reason:  "the same types at other aliases: the alias leads to a delegation",
		servers: nsd, names: []string{
			"tocut.example.", "tosub.example.",
		}, types: beside, fields: "answer,authority,additional", holds: besideAlias,
	},
	{
		reason:  "the same types at other aliases: the name is asked for in other letters",
		servers: nsd, names: []string{
			"AlIaS.eXaMpLe.",
		}, types: beside, fields: "answer,letters", holds: besideAlias,
	},

	// --- Wildcards ---
	{
		reason: "wildcard that exists only as the parent of another name: it covers names, without any data, so the answer is NOERROR " +
			"(RFC 4592, sections 2.2.2 and 3.3.1), as Knot and NSD answer; for BIND it is not there, and the answer is NXDOMAIN",
		servers: bind, names: []string{"any.hollow.example.", "x.any.hollow.example.", "www.any.inside.example."}, fields: "rcode", holds: codes(0, 3),
	},
	{
		reason:  "alias to a name under the same wildcard without data",
		servers: bind, names: []string{"tohollow.example."}, except: []string{"CNAME", "ANY", "RRSIG", "NSEC"}, fields: "rcode", holds: codes(0, 3),
	},

	// --- Delegations ---
	{
		reason: "delegation to a server whose name is in the zone and outside the delegation: ours adds its addresses, which are there to be had, as Knot and NSD do. " +
			"BIND adds only those inside delegations, the ones that are needed (RFC 9471, section 2)",
		servers: bind, names: []string{"bare.example.", "signed.example."}, except: []string{"DS"}, fields: "additional", holds: onlyOurs,
	},
	{
		reason:  "names below the same delegations, also with DS",
		servers: bind, names: []string{"www.bare.example.", "www.signed.example."}, fields: "additional", holds: onlyOurs,
	},
	{
		reason: "delegation with more addresses inside it than what fits: the answer has TC (RFC 9471, section 3.1), as the one of Knot. " +
			"BIND and NSD send what fits without TC. Ours has no records then (specs/005)",
		servers: []string{"bind", "nsd"}, names: []string{"wide.example."}, except: []string{"DS"}, modes: []string{"udp", "edns-900"},
		fields: "tc,authority,additional", holds: cutReferral,
	},
	{
		reason:  "names below the same delegation, also with DS",
		servers: []string{"bind", "nsd"}, names: append(numbered("a-name-server-%d.wide.example.", 13), "nothing.wide.example."), modes: []string{"udp", "edns-900"},
		fields: "tc,authority,additional", holds: cutReferral,
	},
	{
		reason: "delegation whose addresses do not fit in the 64 KB of TCP: ours, as Knot, has the sets that do, with TC because some are missing " +
			"(specs/005; RFC 9471, section 3.1). BIND sends the same without TC",
		servers: bind, names: []string{vastQuestion}, types: []string{"A"}, modes: []string{"tcp", "tcp-do"}, fields: "tc",
		holds: func(o, _ *message) bool { return vastRow(o) },
	},
	{
		reason:  "the same delegation: NSD sends a part of a set, without TC. A set goes whole or not at all (RFC 2181, section 5)",
		servers: nsd, names: []string{vastQuestion}, types: []string{"A"}, modes: []string{"tcp", "tcp-do"}, fields: "tc,additional",
		holds: func(o, t *message) bool { return vastRow(o) && t.flags&flagTC == 0 },
	},
	{
		reason:  "the same delegation over UDP, where the addresses do not fit either: NSD sends what fits without TC",
		servers: nsd, names: []string{vastQuestion}, types: []string{"A"}, modes: []string{"udp", "edns", "edns-900"},
		fields: "tc,authority,additional", holds: cutReferral,
	},
	{
		reason: "DS of a zone of the same server that the zone above does not delegate: the zone itself says that it has no DS. It is a choice of ours " +
			"(docs/dns.md): RFC 4035, section 3.1.4.1, has the zone above answer, and does not tell this case. BIND and Knot do so, with NXDOMAIN, which denies a zone that exists",
		servers: []string{"bind", "knot"}, names: []string{"orphan.example."}, types: []string{"DS"}, fields: "rcode,authority", holds: codes(0, 3),
	},
	{
		reason:  "the same DS: NSD denies only the type, with the SOA of the zone above",
		servers: nsd, names: []string{"orphan.example."}, types: []string{"DS"}, fields: "authority", holds: codes(0, 0),
	},
	{
		reason:  "DS at the top of a zone without data yet: specs/005 answers SERVFAIL to everything then; BIND looks for the zone above, which it does not have",
		servers: bind, names: []string{"pending.test."}, types: []string{"DS"}, fields: "rcode", holds: codes(2, 5),
	},

	// --- Additional section: what a server adds there is its choice ---
	{
		reason: "more than 13 names in a set: BIND adds no address, as a limit of work (CVE-2024-11187); ours adds as many as fit. " +
			"NSD is set to add none, since it can only add them together with the NS of the zone",
		servers: []string{"bind", "nsd"}, names: []string{"post.example."}, types: []string{"MX"}, modes: []string{"edns", "edns-900", "tcp", "tcp-do"},
		fields: "additional", holds: onlyOurs,
	},
	{
		reason: "addresses that do not all fit: ours stops at the first set that does not, and Knot goes on with the ones that are smaller " +
			"(RFC 2181, section 9: whatever is missing is asked for)",
		servers: knot, names: []string{"post.example."}, types: []string{"MX"}, modes: []string{"edns"}, fields: "additional",
		holds: func(o, t *message) bool { return moreAdditional(t, o) && len(o.sections[additional]) > 0 },
	},
	{
		reason:  "addresses of MX, SRV, SVCB and HTTPS, which ours adds (RFC 1035, section 3.3.9; RFC 2782; RFC 9460, section 4.1): NSD is set to add none",
		servers: nsd, names: []string{"all.example."}, types: []string{"MX", "SRV", "SVCB", "HTTPS"}, fields: "additional", holds: onlyOurs,
	},
	{
		reason:  "the same addresses, at other names",
		servers: nsd, names: []string{
			"example.", "toapex.example.", "towild.example.", "*.wild.example.", "any.wild.example.", "any.thing.wild.example.",
			"*.deeper.toalias.example.", "any.deeper.toalias.example.",
		}, types: []string{"MX", "HTTPS"}, fields: "additional", holds: onlyOurs,
	},
	{
		reason:  "the same addresses, of an HTTPS that is an alias (RFC 9460, section 4.1)",
		servers: nsd, names: []string{"service.example."}, types: []string{"HTTPS"}, fields: "additional", holds: onlyOurs,
	},
	{
		reason:  "the same addresses, in the zone of RFC 4592",
		servers: nsd, names: []string{"*.rfc4592.test.", "foo.bar.rfc4592.test.", "host3.rfc4592.test.", "sub.any.rfc4592.test."}, types: []string{"MX"},
		fields: "additional", holds: onlyOurs,
	},
	{
		reason:  "the same addresses, of SRV in the zone of RFC 4592",
		servers: nsd, names: []string{"_ssh._tcp.host1.rfc4592.test.", "_ssh._tcp.host2.rfc4592.test."}, types: []string{"SRV"},
		fields: "additional", holds: onlyOurs,
	},
	{
		reason:  "the same addresses, at a name asked for in other letters",
		servers: nsd, names: []string{"aNy.WiLd.ExAmPlE."}, types: []string{"HTTPS"}, fields: "additional", holds: onlyOurs,
	},
	{
		reason: `HTTPS with the target ".", which stands for the name of the record: ours adds the addresses of that name (RFC 9460, sections 2.5.2 and 4.1), as BIND does; ` +
			"Knot does not",
		servers: knot, names: []string{
			"all.example.", "example.", "toapex.example.", "towild.example.", "*.wild.example.", "any.wild.example.", "any.thing.wild.example.", "aNy.WiLd.ExAmPlE.",
			"*.deeper.toalias.example.", "any.deeper.toalias.example.",
		}, types: []string{"HTTPS"}, fields: "additional", holds: onlyOurs,
	},
	{
		reason:  `SVCB with two targets, one of them ".": Knot adds what goes with the other one only`,
		servers: knot, names: []string{"all.example."}, types: []string{"SVCB"}, fields: "additional", holds: moreAdditional,
	},
	{
		reason:  `HTTPS with the target "." at a wildcard, asked for by the name of the wildcard itself: BIND does not add its addresses, and does for the names that it covers`,
		servers: bind, names: []string{"*.wild.example."}, types: []string{"HTTPS"}, fields: "additional", holds: onlyOurs,
	},
	{
		reason:  "SVCB that leads to a name with an SVCB: ours adds that one too (RFC 9460, section 4.1), as Knot does; BIND adds only the addresses",
		servers: bind, names: []string{"all.example."}, types: []string{"SVCB"}, fields: "additional", holds: moreAdditional,
	},

	// --- ANY ---
	{
		reason:  "ANY: specs/005 answers with a single set (RFC 8482, section 4.1); BIND is set to answer with all of them, so that ours is compared with what there is",
		servers: bind, names: slices.Concat(numbered("mail-exchanger-%d.post.example.", 20), []string{
			"example.", "www.example.", "WwW.eXaMpLe.", "mail.example.", "ns1.example.", "svc.example.", "null.example.", "noservice.example.", "MiXeD.CaSe.example.", "MIXED.case.Example.",
			"*.wild.example.", "any.wild.example.", "any.thing.wild.example.", "aNy.WiLd.ExAmPlE.", "child.example.", "orphan.example.", "other.test.",
			"2.0.192.in-addr.arpa.", "8.b.d.0.1.0.0.2.ip6.arpa.", "rfc4592.test.", "*.rfc4592.test.", "foo.bar.rfc4592.test.", "host3.rfc4592.test.", "sub.any.rfc4592.test.",
		}), types: []string{"ANY"}, fields: "answer", holds: allSets,
	},
	{
		reason:  "ANY at a name with every type",
		servers: bind, names: []string{"all.example."}, types: []string{"ANY"}, modes: []string{"edns", "edns-900", "tcp", "tcp-do"}, fields: "answer", holds: allSets,
	},
	{
		reason:  "ANY at a name with every type, over UDP without EDNS: all the sets do not fit, and one does",
		servers: bind, names: []string{"all.example."}, types: []string{"ANY"}, modes: []string{"udp"}, fields: "tc,answer",
		holds: func(o, t *message) bool { return oneSet(o, t) && o.flags&flagTC == 0 },
	},
	{
		reason:  "ANY: ours answers with the set whose data is the shortest, to amplify less, and the other server with another one (RFC 8482, section 4.1, lets it choose)",
		servers: []string{"knot", "nsd"}, names: []string{"all.example."}, types: []string{"ANY"}, fields: "answer", holds: anotherSet,
	},
	{
		reason:  "ANY at a name with an address and an HTTPS that says that there is no service: the data of the HTTPS is the shortest",
		servers: []string{"knot", "nsd"}, names: []string{"noservice.example."}, types: []string{"ANY"}, fields: "answer", holds: anotherSet,
	},
	{
		reason:  "ANY, with the choice of NSD at other names",
		servers: nsd, names: []string{
			"example.", "child.example.", "orphan.example.", "other.test.", "2.0.192.in-addr.arpa.", "8.b.d.0.1.0.0.2.ip6.arpa.", "rfc4592.test.",
			"*.rfc4592.test.", "foo.bar.rfc4592.test.", "host3.rfc4592.test.", "sub.any.rfc4592.test.",
		}, types: []string{"ANY"}, fields: "answer", holds: anotherSet,
	},
	{
		reason:  "ANY, with the choice of Knot: an MX, with its address",
		servers: knot, names: []string{"*.rfc4592.test.", "foo.bar.rfc4592.test.", "host3.rfc4592.test.", "sub.any.rfc4592.test."}, types: []string{"ANY"},
		fields: "answer,additional", holds: anotherSet,
	},
	{
		reason:  "ANY: ours adds no addresses, to amplify less, and Knot does",
		servers: knot, names: []string{"other.test.", "service.example.", "_ssh._tcp.host1.rfc4592.test.", "_ssh._tcp.host2.rfc4592.test."}, types: []string{"ANY"},
		fields: "additional", holds: func(o, t *message) bool { return oneSet(o, t) && onlyOurs(t, o) },
	},
	{
		reason:  "ANY at a name with a large MX, where the addresses of Knot do not fit over UDP without EDNS",
		servers: knot, names: []string{"post.example."}, types: []string{"ANY"}, modes: []string{"edns", "edns-900", "tcp", "tcp-do"},
		fields: "additional", holds: func(o, t *message) bool { return oneSet(o, t) && onlyOurs(t, o) },
	},

	// --- Letters: rightLetters says whether ours are right, whatever the others write ---
	{
		reason: "letters of names, which mean nothing (RFC 4343, section 4): ours writes the name of the question, and the ones above it, as the client did, " +
			"and the rest as in the zone. The others write some of them differently, such as a name compressed with one in other letters",
		servers: every, names: []string{"WwW.SuB.eXaMpLe.", "nOtHiNg.ExAmPlE."}, fields: "letters", holds: always,
	},
	{
		reason:  "letters of an alias",
		servers: []string{"bind", "knot"}, names: []string{"AlIaS.eXaMpLe."}, fields: "letters", holds: always,
	},
	{
		reason:  "letters of an alias; the types that are beside it are above",
		servers: nsd, names: []string{"AlIaS.eXaMpLe."}, except: beside, fields: "letters", holds: always,
	},
	{
		reason:  "letters of a name in a wildcard with a CNAME: BIND writes the name of the question in lower case, and ours as the client did",
		servers: bind, names: []string{"aNy.ToAlIaS.example."}, except: beside, fields: "letters", holds: always,
	},
	{
		reason:  "letters, at names that have more than aliases: the ones of the SOA, where there is one",
		servers: bind, names: mixed, except: []string{"ANY"}, fields: "letters", holds: always,
	},
	{
		reason:  "letters of the SOA, with the types that each name does not have",
		servers: knot, names: []string{"MIXED.case.Example."}, except: []string{"A", "ANY"}, fields: "letters", holds: always,
	},
	{
		reason:  "letters of the SOA, with the types that each name does not have",
		servers: []string{"knot", "nsd"}, names: []string{"WwW.eXaMpLe."}, except: []string{"A", "TXT", "ANY"}, fields: "letters", holds: always,
	},
	{
		reason:  "letters of the SOA, with the types that each name does not have, and of the target of MX",
		servers: knot, names: []string{"aNy.WiLd.ExAmPlE."}, except: []string{"A", "HTTPS", "ANY"}, fields: "letters", holds: always,
	},
	{
		reason:  "letters of the SOA, with the types that each name does not have",
		servers: nsd, names: []string{"MIXED.case.Example."}, except: []string{"A", "MX", "ANY"}, fields: "letters", holds: always,
	},
	{
		reason:  "letters of the SOA, with the types that each name does not have",
		servers: nsd, names: []string{"aNy.WiLd.ExAmPlE."}, except: []string{"A", "MX", "HTTPS", "ANY"}, fields: "letters", holds: always,
	},
	{
		reason:  "letters of the target of MX, which the zone has as MaIl",
		servers: []string{"bind", "knot"}, names: []string{"MiXeD.CaSe.example."}, types: []string{"MX"}, fields: "letters", holds: always,
	},
	{
		reason:  "letters of the target of MX, and its addresses, which NSD is set not to add",
		servers: nsd, names: []string{"MiXeD.CaSe.example.", "MIXED.case.Example.", "aNy.WiLd.ExAmPlE."}, types: []string{"MX"}, fields: "additional,letters", holds: onlyOurs,
	},

	// --- Messages that are not ordinary questions (rawMessages) ---
	{
		reason:  "AXFR: specs/005 answers REFUSED for every name, since the server has no transfers; RFC 5936, section 2.2.1, has NOTAUTH for a zone that is not there",
		servers: every, names: []string{"axfr-not-hosted"}, types: raw, modes: []string{"tcp"}, fields: "rcode", holds: codes(5, 9),
	},
	{
		reason:  "AXFR and IXFR: Knot answers NOTAUTH to who may not transfer the zone",
		servers: knot, names: []string{"axfr", "ixfr"}, types: raw, modes: []string{"tcp"}, fields: "rcode", holds: codes(5, 9),
	},
	{
		reason:  "IXFR over UDP: Knot answers NOTAUTH to who may not transfer the zone",
		servers: knot, names: []string{"ixfr"}, types: raw, modes: []string{"udp"}, fields: "rcode", holds: codes(5, 9),
	},
	{
		reason:  "AXFR over UDP, of a zone that is not there: BIND answers as over TCP",
		servers: bind, names: []string{"axfr-not-hosted"}, types: raw, modes: []string{"udp"}, fields: "rcode", holds: codes(5, 9),
	},
	{
		reason:  "AXFR over UDP, which is not defined (RFC 5936, section 4.2): Knot and NSD answer NOTIMP",
		servers: []string{"knot", "nsd"}, names: []string{"axfr", "axfr-not-hosted"}, types: raw, modes: []string{"udp"}, fields: "rcode", holds: codes(5, 4),
	},
	{
		reason:  "NOTIFY: NOTIMP in specs/005, since the server has no secondary zones; BIND takes it, also in a primary",
		servers: bind, names: []string{"notify"}, types: raw, fields: "rcode,aa", holds: codes(4, 0),
	},
	{
		reason:  "NOTIFY: for BIND and Knot, the one who sends it, or the zone, is not the right one",
		servers: []string{"bind", "knot"}, names: []string{"notify-not-hosted"}, types: raw, fields: "rcode", holds: codes(4, 9),
	},
	{
		reason:  "NOTIFY: for Knot, the one who sends it is not the right one",
		servers: knot, names: []string{"notify"}, types: raw, fields: "rcode", holds: codes(4, 9),
	},
	{
		reason:  "NOTIFY: NSD refuses it, without the question",
		servers: nsd, names: []string{"notify"}, types: raw, fields: "rcode,aa,question", holds: codes(4, 5),
	},
	{
		reason:  "NOTIFY: for NSD, the zone does not exist",
		servers: nsd, names: []string{"notify-not-hosted"}, types: raw, fields: "rcode,aa,question", holds: codes(4, 3),
	},
	{
		reason:  "UPDATE: NOTIMP until DNS UPDATE is there (specs/013, phase F3); BIND has it and refuses",
		servers: bind, names: []string{"update"}, types: raw, fields: "rcode", holds: codes(4, 5),
	},
	{
		reason:  "UPDATE: NOTIMP until DNS UPDATE is there (specs/013, phase F3); Knot has it and refuses",
		servers: knot, names: []string{"update"}, types: raw, fields: "rcode", holds: codes(4, 9),
	},
	{
		reason: "operation that is not supported: ours repeats the question and the EDNS of what could be read, as Knot does; the others send only the header " +
			"(RFC 8906, section 3.1.4, asks only for NOTIMP)",
		servers: []string{"bind", "nsd"}, names: []string{"opcode-iquery", "opcode-status", "opcode-3", "opcode-15"}, types: raw, fields: "question", holds: codes(4, 4),
	},
	{
		reason: "the same, with EDNS", servers: bind, names: []string{"opcode-15-edns"}, types: raw, fields: "question", holds: codes(4, 4),
	},
	{
		reason: "the same, with EDNS, that NSD leaves out", servers: nsd, names: []string{"opcode-15-edns"}, types: raw, fields: "question,edns", holds: codes(4, 4),
	},
	{
		reason: "the same, with UPDATE", servers: nsd, names: []string{"update"}, types: raw, fields: "question", holds: codes(4, 4),
	},
	{
		reason: "operation that is not supported, with more records than ours reads: NOTIMP with a header alone, and RD as in the query, as in any answer " +
			"(RFC 1035, section 4.1.1); BIND leaves RD out",
		servers: bind, names: []string{"opcode-15-5-records"}, types: raw, fields: "rd", holds: codes(4, 4),
	},
	{
		reason:  "the same: Knot repeats the question",
		servers: knot, names: []string{"opcode-15-5-records"}, types: raw, fields: "question", holds: codes(4, 4),
	},
	{
		reason: "operation that is not supported, whose message cannot be read as a query: NOTIMP whatever comes after the header, which may have another format " +
			"(RFC 8906, section 3.1.4), as NSD answers; for BIND it is malformed",
		servers: bind, names: []string{"opcode-15-5-records-missing", "opcode-15-cut"}, types: raw, fields: "rcode,rd", holds: codes(4, 1),
	},
	{
		reason:  "the same: for Knot it is malformed, and has the question",
		servers: knot, names: []string{"opcode-15-5-records-missing"}, types: raw, fields: "rcode,question", holds: codes(4, 1),
	},
	{
		reason:  "the same: Knot does not answer when it cannot read the question",
		servers: knot, names: []string{"opcode-15-cut"}, types: raw, fields: "answered", holds: func(o, t *message) bool { return o != nil && t == nil && o.rcode == 4 },
	},
	{
		reason:  "class ANY: specs/005 refuses every class but IN; for BIND, it is malformed",
		servers: bind, names: []string{"class-any"}, types: raw, fields: "rcode", holds: codes(5, 1),
	},
	{
		reason:  "class ANY: Knot answers from class IN",
		servers: knot, names: []string{"class-any"}, types: raw, fields: "rcode,aa,answer", holds: codes(5, 0),
	},
	{
		reason:  "class ANY: NSD answers from class IN, without AA",
		servers: nsd, names: []string{"class-any"}, types: raw, fields: "rcode,answer", holds: codes(5, 0),
	},
	{
		reason:  "class HS: NSD refuses it too, without the question",
		servers: nsd, names: []string{"class-hs"}, types: raw, fields: "question", holds: codes(5, 5),
	},
	{
		reason:  "class CH: specs/005 refuses every class but IN and tells no version; BIND has a zone for it, which says that there is none",
		servers: bind, names: []string{"class-ch"}, types: raw, fields: "rcode,aa,authority", holds: codes(5, 0),
	},
	{
		reason: "type OPT, TKEY or TSIG in a question: to ours they are types that the name does not have, as to Knot and NSD; for BIND the query is malformed. " +
			"RFC 6895, section 3.1, gives them no meaning in a question",
		servers: bind, names: []string{"type-opt", "type-tkey", "type-tsig"}, types: raw, fields: "rcode,aa,authority", holds: codes(0, 1),
	},
	{
		reason:  "types MAILB and MAILA, obsolete (RFC 1035, section 3.2.3): types that the name does not have, as to Knot and NSD; BIND answers NOTIMP",
		servers: bind, names: []string{"type-mailb", "type-maila"}, types: raw, fields: "rcode,aa,authority", holds: codes(0, 4),
	},
	{
		reason:  "type 0, reserved (RFC 6895, section 3.1): a type that the name does not have, as to BIND and NSD; Knot answers NOTIMP",
		servers: knot, names: []string{"type-0"}, types: raw, fields: "rcode,aa,authority", holds: codes(0, 4),
	},
	{
		reason:  "CD is copied only by a server that validates (RFC 4035, section 3.1.6, has an authoritative one clear it); BIND copies it",
		servers: bind, names: []string{"flag-cd"}, types: raw, fields: "cd", holds: always,
	},
	{
		reason:  "response code in a query: it means nothing there (RFC 1035, section 4.1.1), and ours ignores it, as BIND and Knot do; for NSD the query is malformed",
		servers: nsd, names: []string{"rcode-in-the-query"}, types: raw, fields: "rcode,aa,question,answer", holds: codes(0, 1),
	},
	{
		reason:  "DO in the answer with BADVERS: ours copies it from the query (RFC 3225, section 3), and NSD does not",
		servers: nsd, names: []string{"edns-version-255-do"}, types: raw, fields: "edns",
		holds: func(o, t *message) bool { return o.edns != nil && t.edns != nil && o.edns.do && !t.edns.do },
	},
	{
		reason:  "size of UDP from 1 to 511 in EDNS: it counts as 512 (RFC 6891, section 6.2.3), as for BIND and NSD. So it does for Knot with 511, and 1 is malformed",
		servers: knot, names: []string{"edns-size-1"}, types: raw, fields: "rcode,aa,edns,answer", holds: codes(0, 1),
	},
	{
		reason:  "the same, with an answer of 513 bytes, over TCP",
		servers: knot, names: []string{"edns-size-1-over"}, types: raw, modes: []string{"tcp"}, fields: "rcode,aa,edns,answer", holds: codes(0, 1),
	},
	{
		reason:  "the same, with an answer of 513 bytes, which over UDP has TC",
		servers: knot, names: []string{"edns-size-1-over"}, types: raw, modes: []string{"udp"}, fields: "rcode,aa,tc,edns", holds: codes(0, 1),
	},
	{
		reason:  "name that goes through 127 pointers: specs/005 takes it, as Knot does, and no RFC has a number; for BIND it is malformed",
		servers: bind, names: []string{"pointers-127"}, types: raw, fields: "rcode,aa,edns,answer", holds: codes(0, 1),
	},
	{
		reason:  "the same: for NSD, a query with a record like that one is malformed, whatever its name is",
		servers: nsd, names: []string{"pointers-127"}, types: raw, fields: "rcode,aa,question,edns,answer", holds: codes(0, 1),
	},
	{
		reason:  "name that goes through 128 pointers: malformed in specs/005, as for BIND, which leaves out the OPT record",
		servers: bind, names: []string{"pointers-128"}, types: raw, fields: "edns", holds: codes(1, 1),
	},
	{
		reason:  "the same: NSD leaves out the question too",
		servers: nsd, names: []string{"pointers-128"}, types: raw, fields: "question,edns", holds: codes(1, 1),
	},
	{
		reason:  "the same: Knot takes it. The limit of specs/005 is for a name not to take long to read",
		servers: knot, names: []string{"pointers-128"}, types: raw, fields: "rcode,aa,answer", holds: codes(1, 0),
	},
	{
		reason:  "malformed EDNS: ours answers FORMERR with an OPT record, which says that it has EDNS (RFC 6891, section 7); the others leave it out",
		servers: []string{"bind", "knot"}, names: []string{"edns-option-cut", "edns-twice"}, types: raw, fields: "edns", holds: codes(1, 1),
	},
	{
		reason:  "OPT record with a name: malformed (RFC 6891, section 6.1.2), as for BIND, which leaves out the OPT record of the answer",
		servers: bind, names: []string{"edns-with-a-name"}, types: raw, fields: "edns", holds: codes(1, 1),
	},
	{
		reason:  "OPT record with a name: malformed (RFC 6891, section 6.1.2), and Knot takes it",
		servers: knot, names: []string{"edns-with-a-name"}, types: raw, fields: "rcode,aa,answer", holds: codes(1, 0),
	},
	{
		reason:  "malformed EDNS: NSD leaves out the question too",
		servers: nsd, names: []string{"edns-option-cut", "edns-twice", "edns-with-a-name"}, types: raw, fields: "question,edns", holds: codes(1, 1),
	},
	{
		reason:  "query with a record in the answer section: ours refuses it by its header, with a header alone (specs/005); BIND and Knot also answer FORMERR to this one, with the question",
		servers: []string{"bind", "knot"}, names: []string{"edns-in-the-answer"}, types: raw, fields: "question", holds: codes(1, 1),
	},
	{
		reason:  "query with a record in the answer section: FORMERR in specs/005, as in NSD; BIND and Knot ignore the record",
		servers: []string{"bind", "knot"}, names: []string{"record-in-answer", "record-in-answer-rd"}, types: raw, fields: "rcode,aa,question,answer", holds: codes(1, 0),
	},
	{
		reason:  "query with a record in the authority or in the additional section: specs/005 takes one, because of IXFR and TSIG, as BIND and Knot do; for NSD it is malformed",
		servers: nsd, names: []string{"record-in-authority", "record-in-additional"}, types: raw, fields: "rcode,aa,question,answer", holds: codes(0, 1),
	},
	{
		reason:  "query without the record that its header announces: malformed for both, and NSD leaves out the question",
		servers: nsd, names: []string{"record-missing"}, types: raw, fields: "question", holds: codes(1, 1),
	},
	{
		reason:  "bytes after the last record: malformed in specs/005, as for Knot; BIND and NSD ignore them",
		servers: []string{"bind", "nsd"}, names: []string{"bytes-after"}, types: raw, fields: "rcode,aa,answer", holds: codes(1, 0),
	},
	{
		reason:  "query without a question, with EDNS: FORMERR for ours, as for BIND and Knot; NSD answers NOERROR",
		servers: nsd, names: []string{"no-question-edns"}, types: raw, fields: "rcode", holds: codes(1, 0),
	},
	{
		reason:  "question that cannot be read: specs/005 answers FORMERR when the header can be, as BIND and NSD do; Knot does not answer",
		servers: knot, names: []string{"two-questions", "question-missing", "question-cut", "question-cut-rd", "pointer-to-itself", "pointer-forward", "label-type-01", "name-too-long"},
		types: raw, fields: "answered", holds: silent,
	},
	{
		reason:  "message with a header alone, over TCP: FORMERR in specs/005; NSD does not answer",
		servers: nsd, names: []string{"no-question", "no-question-rd", "question-missing"}, types: raw, modes: []string{"tcp"}, fields: "answered", holds: silent,
	},
	{
		reason:  "message over UDP longer than the 1232 bytes that the server announces (RFC 6891, section 6.2.3): FORMERR with a header alone, without reading it (docs/dns.md); the others read it",
		servers: every, names: []string{"over-1232-bytes", "over-1232-bytes-rd"}, types: raw, modes: []string{"udp"}, fields: "rcode,aa,question,edns,answer", holds: codes(1, 0),
	},
}

// silent is for when ours answers FORMERR and the other server does not answer.
func silent(o, t *message) bool { return o != nil && t == nil && o.rcode == 1 }

// cutReferral is for a referral of ours that does not fit.
func cutReferral(o, t *message) bool {
	return o.flags&flagTC != 0 && t.flags&flagTC == 0 && len(t.sections[authority]) > 0
}

// allSets is for an ANY that the other server answers with all the sets.
func allSets(o, t *message) bool {
	return oneSet(o, t) && len(setOrder(t.sections[answer])) > 1 && hasAll(t.sections[answer], o.sections[answer])
}

// anotherSet is for an ANY that the other server answers with one set too.
func anotherSet(o, t *message) bool {
	return oneSet(o, t) && oneSet(t, o) && len(o.sections[additional]) == 0
}
