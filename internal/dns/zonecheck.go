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
	ErrWildcardNS  = errors.New("a wildcard delegates nothing: NS records at a wildcard are refused")
)

// Reasons for a warning.
var (
	ErrNoAddress  = errors.New("the name has no address (A or AAAA) in this zone")
	ErrAliasEnd   = errors.New("the alias leads to a name that does not exist in this zone")
	ErrAliasLoop  = errors.New("the alias is in a loop, or in a chain that is too long for one answer")
	ErrDelegated  = errors.New("the name is delegated to other servers, so this record is never in an answer")
	ErrUnderDNAME = errors.New("the name is below a DNAME record, so this record is occluded")
	ErrLoneDS     = errors.New("a DS record only has a use together with the NS records of a delegation")
)

// targetField has the types whose data leads to a name that has to have addresses, and the name
// of that field.
var targetField = map[Type]string{TypeNS: "name server", TypeMX: "exchange", TypeSRV: "target"}

// checker looks for the problems of a zone that is being made, and for the addresses that go
// along with its sets, which takes the same work.
type checker struct {
	z        *Zone
	problems []Problem
	// aliases has, for each node, where its alias leads to, if it was already looked for. It is
	// nil until the first one. With few, which is for a Patch, some has them.
	aliases []alias
	few     bool
	some    map[int]alias
	buf     keyBuffer // of eachTarget
}

// alias is where the alias of a node leads to.
type alias struct {
	kind aliasKind
	node int // of the target, with toAlias
}

type aliasKind uint8

const (
	notFollowed aliasKind = iota
	toAlias               // another alias of the zone
	toNothing             // a name that does not exist
	toOther               // a name that is no alias, or that the zone knows nothing about
)

// CheckPlace returns why a set of this name and type has no place in a zone, whatever else the
// zone has, or nil.
func CheckPlace(zone, name Name, t Type) error {
	if !name.IsSubdomainOf(zone) {
		return ErrOutOfZone
	}
	return checkType(name.Len() == zone.Len(), t)
}

// checkType is CheckPlace for a name that is in the zone, and that is the one of the zone or not.
func checkType(atTop bool, t Type) error {
	switch {
	case t == TypeSOA && !atTop:
		return ErrSOAPlace
	case t == TypeCNAME && atTop:
		return ErrApexCNAME
	}
	return nil
}

// add grows the list to twice its length each time: every set of a large zone may have a problem.
func (c *checker) add(p Problem) {
	if len(c.problems) == cap(c.problems) {
		c.problems = slices.Grow(c.problems, len(c.problems)+1)
	}
	c.problems = append(c.problems, p)
}

func (c *checker) report(s *RRset, err error) {
	c.add(Problem{Name: s.Name, Type: s.Type, Err: err})
}

func (c *checker) warn(s *RRset, err error) {
	c.add(Problem{Name: s.Name, Type: s.Type, Err: err, Warning: true})
}

// field reports a problem of the name in a field.
func (c *checker) field(s *RRset, field string, target Name, err error, warning bool) {
	c.add(Problem{s.Name, s.Type, field, target, err, warning})
}

// checkApex looks for what every zone has to have.
func (c *checker) checkApex() {
	for _, t := range []struct {
		typ Type
		err error
	}{{TypeSOA, ErrNoSOA}, {TypeNS, ErrNoNS}} {
		if c.z.apex(t.typ) == nil {
			c.report(&RRset{Name: c.z.name, Type: t.typ}, t.err)
		}
	}
}

// checkNode looks at the sets of the node at index i, when all the zone is in its place but the additional
// records.
func (c *checker) checkNode(i int) {
	n, before := &c.z.nodes[i], len(c.problems)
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
	n.problems = int32((len(c.problems) - before) & 0x7fffffff)
}

// checkSet looks at a set of the node at index i.
func (c *checker) checkSet(i int, s *zoneSet) {
	n := &c.z.nodes[i]
	cut := int(n.cut)
	if cut != none && !isAddress(s.Type) && (cut != i || s.Type != TypeNS && s.Type != TypeDS) {
		c.warn(&s.RRset, ErrDelegated)
		return
	}
	if dn := int(n.dname); dn != none && dn != i {
		c.warn(&s.RRset, ErrUnderDNAME)
		return
	}
	switch s.Type {
	case TypeDS:
		if cut != i {
			c.warn(&s.RRset, ErrLoneDS)
		}
	case TypeCNAME:
		c.checkAlias(i, s)
	case TypeNS, TypeMX, TypeSRV, TypeSVCB, TypeHTTPS:
		c.addTargets(i, s)
	}
	if s.Type == TypeNS && cut == i && s.Name.IsWildcard() {
		c.report(&s.RRset, ErrWildcardNS)
	}
}

// checkAlias follows the alias of the node at index i.
func (c *checker) checkAlias(i int, s *zoneSet) {
	first := c.follow(i)
	a, err := first, ErrAliasLoop
	for range MaxAliases - 1 {
		if a.kind != toAlias {
			break
		}
		a = c.follow(a.node)
	}
	switch a.kind {
	case toOther:
		return
	case toNothing:
		err = ErrAliasEnd
	}
	data := s.data[0] // which follow found to be a name
	node := none
	if first.kind == toAlias {
		node = first.node
	}
	c.field(&s.RRset, "target", c.nameOf(data[:len(data)-1], node), err, true)
}

// follow returns where the alias of the node at index i leads to. Each one is looked for only
// once, however many chains go through it.
func (c *checker) follow(i int) alias {
	switch {
	case c.few:
		a, ok := c.some[i]
		if !ok {
			if c.some == nil {
				c.some = map[int]alias{}
			}
			a = c.lead(i)
			c.some[i] = a
		}
		return a
	case c.aliases == nil:
		c.aliases = make([]alias, len(c.z.nodes))
	}
	a := &c.aliases[i]
	if a.kind == notFollowed {
		*a = c.lead(i)
	}
	return *a
}

// lead looks for what follow returns.
func (c *checker) lead(i int) alias {
	var buf keyBuffer
	s := c.z.nodes[i].set(TypeCNAME)
	if _, key, _, ok := c.target(buf[:0], s, s.data[0]); ok {
		p := c.z.find(key)
		switch {
		case p.cut != none:
		case p.node != none && c.z.nodes[p.node].set(TypeCNAME) != nil:
			return alias{toAlias, p.node}
		case !p.exists && c.z.soa.Type != 0: // without a SOA, the zone does not say it
			return alias{kind: toNothing}
		}
	}
	return alias{kind: toOther}
}

// target returns the labels of the name of the zone that data, of a record of s, leads to, and its
// key, written in dst. With self, it is the name of the record instead. It is false when there is
// no such name.
func (c *checker) target(dst []byte, s *zoneSet, data []byte) (wire, key []byte, self, ok bool) {
	prefix, ok := targetPrefix(s.Type)
	if !ok || len(data) <= prefix {
		return nil, nil, false, false
	}
	wire = data[prefix:]
	if isService(s.Type) { // the name is not all the rest of the data
		n, ok := plainName(wire)
		if !ok {
			return nil, nil, false, false
		}
		if n == 0 && (data[0] != 0 || data[1] != 0) { // RFC 9460, section 2.5.2
			key, ok = appendKey(dst, s.Name.wire, c.z.name)
			return nil, key, true, ok
		}
		wire = wire[:n+1]
	}
	end := len(wire) - 1
	if end > maxWire || wire[end] != 0 {
		return nil, nil, false, false
	}
	wire = wire[:end]
	key, ok = appendKey(dst, wire, c.z.name) // which checks the labels too
	return wire, key, false, ok
}

// nameOf returns the name in wire. When it is written as the one of the records of a node, it is
// the same string, and not another one for each record that leads there.
func (c *checker) nameOf(wire []byte, node int) Name {
	if node != none {
		if name := c.z.nodes[node].sets[0].Name; name.wire == string(wire) {
			return name
		}
	}
	return Name{wire: string(wire)}
}

// addTargets looks for the addresses of the names that the records of a set lead to, which go
// along with it (RFC 1035, sections 3.3.9 and 3.3.11; RFC 2782; RFC 9460, section 4.1).
func (c *checker) addTargets(i int, s *zoneSet) {
	var (
		glue, others []extra
		buf          [3]extra
		keyBuf       keyBuffer
		seen         map[string]struct{} // keys
		cut          = int(c.z.nodes[i].cut) == i
		service      = isService(s.Type)
	)
	if len(s.data) > 1 {
		seen = make(map[string]struct{}, len(s.data))
	}
	for _, data := range s.data {
		wire, key, self, ok := c.target(keyBuf[:0], s, data)
		if !ok || len(wire) == 0 && (!self || s.Name.IsRoot()) {
			continue
		}
		if seen != nil {
			if _, again := seen[string(key)]; again {
				continue
			}
			seen[string(key)] = struct{}{}
		}

		inside := cut && under(key, c.z.keys[i]) // before find, which changes key
		p := c.z.find(key)
		found := buf[:0]
		alias := false
		if p.node != none {
			n := &c.z.nodes[p.node]
			alias = n.set(TypeCNAME) != nil
			for _, t := range []Type{TypeA, TypeAAAA, s.Type} {
				if t == s.Type && (!service || p.node == i) || alias {
					continue
				}
				if a := n.set(t); a != nil {
					found = append(found, extra{set: a.RRset, self: self})
				}
			}
		}
		var err error
		switch {
		case service:
		case alias && p.cut == none:
			err = ErrTargetAlias
		case len(found) == 0 && (inside || p.cut == none):
			err = ErrNoAddress
		}
		if len(found) == 0 && err == nil {
			continue
		}

		target := s.Name
		if !self {
			target = c.nameOf(wire, p.node)
		}
		for j := range found {
			found[j].set = found[j].set.WithName(target)
		}
		if inside {
			glue = append(glue, found...)
		} else {
			others = append(others, found...)
		}
		if err != nil {
			c.field(&s.RRset, targetField[s.Type], target, err, errors.Is(err, ErrNoAddress))
		}
	}
	s.glue = len(glue)
	s.extra = slices.Concat(glue, others)
}

func isService(t Type) bool { return t == TypeSVCB || t == TypeHTTPS }

func isAddress(t Type) bool { return t == TypeA || t == TypeAAAA }

// IsWildcard reports whether the first label of n is a single asterisk.
func (n Name) IsWildcard() bool { return len(n.wire) >= 2 && n.wire[:2] == "\x01*" }
