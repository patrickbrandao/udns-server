package validate

import (
	"slices"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// Kind is what a response was proven to say.
type Kind string

// Kinds of response.
const (
	// Positive: the records asked for, after any aliases.
	Positive Kind = "positive"
	// Alias: only aliases. The last one leads to a name that the response says nothing about.
	Alias Kind = "alias"
	// NoData: the name exists, or a wildcard covers it, without records of the type.
	NoData Kind = "no data"
	// NoName: the name does not exist, and no wildcard covers it.
	NoName Kind = "no name"
	// SignedDelegation: the name is in a zone of other servers, which is signed.
	SignedDelegation Kind = "signed delegation"
	// UnsignedDelegation: the same, of a zone that is not signed.
	UnsignedDelegation Kind = "unsigned delegation"
)

// maxAliases is how many aliases of a response are followed.
const maxAliases = 16

// Message checks a response that was read by Unpack: see Response.
func (v *Validator) Message(m *dns.Message) (Kind, error) {
	if !m.HasQuestion {
		return "", bogus("the message has no question")
	}
	return v.Response(m.Question, m.Header.RCode, slices.Collect(m.Records(dns.SectionAnswer)),
		slices.Collect(m.Records(dns.SectionAuthority)), slices.Collect(m.Records(dns.SectionAdditional)))
}

// Response checks a response of a server of the zone to a question of class IN: every signature, and
// the proof of what it says that does not exist. Every set has to be signed, except for the NS
// records of a delegation and for the ones in the additional section, where signatures may be
// missing for lack of room but not be wrong.
func (v *Validator) Response(q dns.Question, rcode dns.RCode, answer, authority, additional []dns.Record) (Kind, error) {
	zone, asked := nameOf(v.Zone), nameOf(q.Name)
	if !asked.within(zone) {
		return "", bogus("%s is not in the zone", asked)
	}
	if rcode != dns.RCodeNoError && rcode != dns.RCodeNXDomain {
		return "", bogus("the response code is %s", rcode)
	}
	answers, err := newSets(answer)
	if err != nil {
		return "", err
	}
	others, err := newSets(authority)
	if err != nil {
		return "", err
	}
	more, err := newSets(additional)
	if err != nil {
		return "", err
	}
	for _, s := range more {
		if len(s.signatures) > 0 {
			if _, _, err := v.verify(s); err != nil {
				return "", err
			}
		}
	}

	// The NS records of a delegation are not signed. What is in the authority section besides them
	// is, also what may prove something.
	var delegation *set
	for _, s := range others {
		if s.typ == dns.TypeNS && !s.owner.equal(zone) {
			if delegation != nil || len(s.signatures) > 0 {
				return "", bogus("%s is of a delegation, and is signed or is not the only one", s)
			}
			delegation, s.used = s, true
			continue
		}
		_, expanded, err := v.verify(s)
		if err != nil {
			return "", err
		}
		if expanded { // RFC 4035, section 5.4
			return "", bogus("%s comes from a wildcard", s)
		}
	}
	proof, noProof := newDenial(zone, others)
	negative := slices.ContainsFunc(others, func(s *set) bool { return s.typ == dns.TypeSOA && s.owner.equal(zone) })

	kind, at := Kind(""), asked
	for aliases := 0; kind == ""; {
		next, found, err := v.answer(answers, at, q.Type, proof, noProof)
		switch {
		case err != nil:
			return "", err
		case found:
			kind = Positive
		case next == nil && aliases > 0 && rcode == dns.RCodeNoError && delegation == nil && !negative:
			kind = Alias
		case next == nil && delegation == nil && !negative:
			return "", bogus("there are no records for %s, and no SOA", at)
		case next == nil:
			if kind, err = negate(at, q.Type, rcode, others, delegation, proof, noProof); err != nil {
				return "", err
			}
		case aliases == maxAliases:
			return "", bogus("more than %d aliases", maxAliases)
		case !next.within(zone):
			kind = Alias
		}
		if next != nil {
			at = next
			aliases++
		}
	}
	if rcode == dns.RCodeNXDomain && kind != NoName {
		return "", bogus("the response code is NXDOMAIN, and the records do not say so")
	}
	if delegation != nil && kind != SignedDelegation && kind != UnsignedDelegation {
		return "", bogus("%s is of no use in the response", delegation)
	}
	for _, s := range answers {
		if !s.used {
			return "", bogus("%s was not asked for", s)
		}
	}
	return kind, nil
}

// answer checks the records of the answer section that a name has. It returns whether they are the
// ones asked for or, with an alias, the name that it leads to.
func (v *Validator) answer(answers []*set, at name, t dns.Type, proof denial, noProof error) (next name, found bool, err error) {
	for _, s := range answers {
		if !s.owner.equal(at) || s.used {
			continue
		}
		asked := s.typ == t || t == dns.TypeANY
		if !asked && s.typ != dns.TypeCNAME {
			return nil, false, bogus("%s was not asked for", s)
		}
		encloser, expanded, err := v.verify(s)
		if err != nil {
			return nil, false, err
		}
		if expanded { // RFC 4035, section 5.3.4; RFC 5155, section 8.8
			if noProof != nil {
				return nil, false, noProof
			}
			if err := proof.noCloser(at, encloser); err != nil {
				return nil, false, err
			}
		}
		if asked {
			found = true
			continue
		}
		target, _, ok := readName(s.data[0])
		if !ok || len(s.data) != 1 {
			return nil, false, bogus("%s is not a single name", s)
		}
		next = target
	}
	if found && next != nil {
		return nil, false, bogus("%s is an alias, and has the records asked for too", at)
	}
	return next, found, nil
}

// negate checks a response, or the end of one, without the records asked for.
func negate(at name, t dns.Type, rcode dns.RCode, others []*set, delegation *set, proof denial, noProof error) (Kind, error) {
	if delegation != nil {
		if !at.within(delegation.owner) {
			return "", bogus("%s is not below the delegation of %s", at, delegation.owner)
		}
		for _, s := range others {
			if s.typ == dns.TypeDS && s.owner.equal(delegation.owner) {
				return SignedDelegation, nil
			}
		}
		if noProof != nil {
			return "", noProof
		}
		return UnsignedDelegation, proof.noDS(delegation.owner)
	}
	if noProof != nil {
		return "", noProof
	}
	if rcode == dns.RCodeNXDomain {
		encloser, err := proof.noName(at)
		if err == nil {
			_, err = proof.noName(encloser.wildcard())
		}
		return NoName, err
	}
	// The name exists, or else the wildcard that covers it does.
	encloser, absent := proof.noName(at)
	if absent != nil {
		return NoData, proof.noType(at, t)
	}
	err := proof.noType(encloser.wildcard(), t)
	if err != nil && t == dns.TypeDS {
		err = proof.noType(at, t) // a delegation that was left out
	}
	return NoData, err
}
