package dns

import (
	"errors"
	"slices"
)

// Problem is something wrong with a set of records of a zone, or with the zone.
type Problem struct {
	// Name and Type are the ones of the set: of the one that is missing, if it is the case.
	Name Name
	Type Type
	// Field is the field of the data that is wrong, as in DataError, and Target is the name that
	// the field has. Both are empty when the problem is not of one field.
	Field  string
	Target Name
	// Err is the reason: one of the errors below.
	Err error
	// Warning means that the zone does what its records say, but hardly what someone wants: it is
	// no reason to refuse an edit.
	Warning bool
}

// Error says what is wrong and where, for the user of the API. Unlike DataError, it has the names
// of the records, which are valid.
func (p *Problem) Error() string {
	s := p.Name.String() + " " + p.Type.String()
	if p.Field != "" {
		s += " " + p.Field + " " + p.Target.String()
	}
	return s + ": " + p.Err.Error()
}

// Unwrap returns the reason.
func (p *Problem) Unwrap() error { return p.Err }

// Reasons to refuse a zone (specs/005).
var (
	ErrOutOfZone   = errors.New("the name is not in the zone")
	ErrRepeatedSet = errors.New("the zone has another set with the same name and type")
	ErrNoSOA       = errors.New("the zone has no SOA record")
	ErrNoNS        = errors.New("the zone has no NS record at its own name")
	ErrSOAPlace    = errors.New("only the name of the zone has a SOA record")
	ErrApexCNAME   = errors.New("the name of the zone cannot be an alias (CNAME)")
	ErrCNAMEAlone  = errors.New("a name with a CNAME record cannot have records of other types")
	ErrTargetAlias = errors.New("the name is an alias (CNAME) in this zone; use the name that the alias leads to")
)

// Reasons for a warning.
var (
	ErrNoAddress  = errors.New("the name has no address (A or AAAA) in this zone")
	ErrAliasEnd   = errors.New("the alias leads to a name that does not exist in this zone")
	ErrAliasLoop  = errors.New("the alias is in a loop, or in a chain that is too long for one answer")
	ErrDelegated  = errors.New("the name is delegated to other servers, so this record is never in an answer")
	ErrLoneDS     = errors.New("a DS record only has a use together with the NS records of a delegation")
	ErrWildcardNS = errors.New("a wildcard delegates nothing: the NS records are only an answer to who asks for them")
)

// targetField has the types whose data leads to a name that has to have addresses, and the name
// of that field.
var targetField = map[Type]string{TypeNS: "name server", TypeMX: "exchange", TypeSRV: "target"}

// checker looks for the problems of a zone that is being made, and for the addresses that go
// along with its sets, which takes the same work.
type checker struct {
	z        *Zone
	problems []Problem
}

// CheckPlace returns why a set of this name and type has no place in a zone, whatever else the
// zone has, or nil.
func CheckPlace(zone, name Name, t Type) error {
	atTop := name.Len() == zone.Len()
	switch {
	case !name.IsSubdomainOf(zone):
		return ErrOutOfZone
	case t == TypeSOA && !atTop:
		return ErrSOAPlace
	case t == TypeCNAME && atTop:
		return ErrApexCNAME
	}
	return nil
}

func (c *checker) report(s *RRset, err error) {
	c.problems = append(c.problems, Problem{Name: s.Name, Type: s.Type, Err: err})
}

func (c *checker) warn(s *RRset, err error) {
	c.problems = append(c.problems, Problem{Name: s.Name, Type: s.Type, Err: err, Warning: true})
}

// field reports a problem of the name in a field.
func (c *checker) field(s *RRset, field string, target Name, err error, warning bool) {
	c.problems = append(c.problems, Problem{s.Name, s.Type, field, target, err, warning})
}

// check looks at the zone when all is in its place but the additional records.
func (c *checker) check() {
	for _, t := range []struct {
		typ Type
		err error
	}{{TypeSOA, ErrNoSOA}, {TypeNS, ErrNoNS}} {
		if c.z.apex(t.typ) == nil {
			c.report(&RRset{Name: c.z.name, Type: t.typ}, t.err)
		}
	}
	for i := range c.z.nodes {
		n := &c.z.nodes[i]
		if alias := n.set(TypeCNAME); alias != nil {
			for j := range n.sets {
				if t := n.sets[j].Type; t != TypeCNAME && !besideCNAME(t) {
					c.report(&alias.RRset, ErrCNAMEAlone)
					break
				}
			}
		}
		for j := range n.sets {
			c.checkSet(i, &n.sets[j])
		}
	}
}

// checkSet looks at a set of the node at index i.
func (c *checker) checkSet(i int, s *zoneSet) {
	n := &c.z.nodes[i]
	if n.cut != none && !isAddress(s.Type) && (n.cut != i || s.Type != TypeNS && s.Type != TypeDS) {
		c.warn(&s.RRset, ErrDelegated)
		return
	}
	switch s.Type {
	case TypeDS:
		if n.cut != i {
			c.warn(&s.RRset, ErrLoneDS)
		}
	case TypeCNAME:
		c.checkAlias(s)
	case TypeNS, TypeMX, TypeSRV, TypeSVCB, TypeHTTPS:
		c.addTargets(i, s)
	}
	if s.Type == TypeNS && n.cut == i && s.Name.isWildcard() {
		c.warn(&s.RRset, ErrWildcardNS)
	}
}

// checkAlias follows an alias.
func (c *checker) checkAlias(s *zoneSet) {
	r := Result{Set: s.RRset}
	first := r.Target()
	target := first
	for range MaxAliases {
		r = c.z.Lookup(target, TypeCNAME)
		switch {
		case r.Kind == NoName:
			c.field(&s.RRset, "target", first, ErrAliasEnd, true)
			return
		case r.Kind != Found:
			return
		}
		target = r.Target()
	}
	c.field(&s.RRset, "target", first, ErrAliasLoop, true)
}

// addTargets looks for the addresses of the names that the records of a set lead to, which go
// along with it (RFC 1035, sections 3.3.9 and 3.3.11; RFC 2782; RFC 9460, section 4.1).
func (c *checker) addTargets(i int, s *zoneSet) {
	var (
		glue, others []extra
		seen         = make(map[Name]struct{}, len(s.data))
		cut          = c.z.nodes[i].cut == i
	)
	for _, data := range s.data {
		target, ok := DataTarget(s.Type, data)
		service := s.Type == TypeSVCB || s.Type == TypeHTTPS
		self := ok && service && target.IsRoot() && (data[0] != 0 || data[1] != 0) // RFC 9460, section 2.5.2
		if self {
			target = s.Name
		}
		if !ok || target.IsRoot() || !target.IsSubdomainOf(c.z.name) {
			continue
		}
		if _, again := seen[target.Lower()]; again {
			continue
		}
		seen[target.Lower()] = struct{}{}

		rel, _ := target.relativeTo(c.z.name)
		var buf keyBuffer
		p := c.z.find(appendKey(buf[:0], rel))
		var found []extra
		alias := false
		if p.node != none {
			n := &c.z.nodes[p.node]
			alias = n.set(TypeCNAME) != nil
			for _, t := range []Type{TypeA, TypeAAAA, s.Type} {
				if t == s.Type && (!service || p.node == i) || alias {
					continue
				}
				if a := n.set(t); a != nil {
					found = append(found, extra{set: a.WithName(target), self: self})
				}
			}
		}
		inside := cut && target.IsSubdomainOf(s.Name)
		if inside {
			glue = append(glue, found...)
		} else {
			others = append(others, found...)
		}
		if field, ok := targetField[s.Type]; ok {
			switch {
			case alias && p.cut == none:
				c.field(&s.RRset, field, target, ErrTargetAlias, false)
			case len(found) == 0 && (inside || p.cut == none):
				c.field(&s.RRset, field, target, ErrNoAddress, true)
			}
		}
	}
	s.glue = len(glue)
	s.extra = slices.Concat(glue, others)
}

func isAddress(t Type) bool { return t == TypeA || t == TypeAAAA }

// isWildcard reports whether the first label of n is a single asterisk.
func (n Name) isWildcard() bool { return len(n.wire) >= 2 && n.wire[:2] == "\x01*" }
