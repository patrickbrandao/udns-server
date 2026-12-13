package main

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
)

// Fields in which two answers may differ, besides the names of the flags and of the sections.
const (
	fieldAnswered = "answered" // only one of the servers answered
	fieldRCode    = "rcode"
	fieldOpcode   = "opcode"
	fieldQuestion = "question"
	fieldEDNS     = "edns"
	fieldOrder    = "order"   // the same sets in the answer section, in another order
	fieldLetters  = "letters" // the same names, in upper or lower case
)

// differences returns the fields in which the answers differ, in a fixed order, or nothing when
// they are equivalent. The order of the records of a set does not count, nor the one of the sets
// in the authority and additional sections (RFC 2181, section 5; RFC 1034, section 3.6), nor the
// identifier. When both are truncated, neither do the records: the client ignores them (RFC 2181,
// section 9).
func differences(ours, theirs *message) []string {
	if ours == nil || theirs == nil {
		if ours == theirs {
			return nil
		}
		return []string{fieldAnswered}
	}
	var fields []string
	add := func(different bool, field string) {
		if different {
			fields = append(fields, field)
		}
	}
	add(ours.rcode != theirs.rcode, fieldRCode)
	add(ours.opcode != theirs.opcode, fieldOpcode)
	for _, f := range flagNames {
		add((ours.flags^theirs.flags)&f.bit != 0, f.name)
	}
	add(!bytes.Equal(ours.question, theirs.question), fieldQuestion)
	add((ours.edns == nil) != (theirs.edns == nil) ||
		ours.edns != nil && ours.edns.withoutOptions() != theirs.edns.withoutOptions(), fieldEDNS)
	if ours.flags&theirs.flags&flagTC != 0 {
		return fields
	}
	letters := false
	for s := range ours.sections {
		a, b := ours.sections[s], theirs.sections[s]
		different := !slices.Equal(recordKeys(a, true), recordKeys(b, true))
		add(different, section(s).String())
		if different {
			continue
		}
		if section(s) == answer {
			add(!slices.Equal(setOrder(a), setOrder(b)), fieldOrder)
		}
		letters = letters || !slices.Equal(recordKeys(a, false), recordKeys(b, false))
	}
	add(letters, fieldLetters)
	return fields
}

// recordKeys returns something for each record that is the same only for the same record, sorted.
// With lower, the case of names does not count.
func recordKeys(records []record, lower bool) []string {
	keys := make([]string, len(records))
	for i, r := range records {
		if lower {
			r = r.lower()
		}
		keys[i] = fmt.Sprintf("%x %d %d %d %x", r.name, r.class, r.typ, r.ttl, r.data)
	}
	slices.Sort(keys)
	return keys
}

// setOrder returns the sets of a section in the order in which they begin.
func setOrder(records []record) []string {
	var order []string
	for _, r := range records {
		key := fmt.Sprintf("%x %d", lowerASCII(r.name), r.typ)
		if !slices.Contains(order, key) {
			order = append(order, key)
		}
	}
	return order
}

func fieldList(fields []string) string { return strings.Join(fields, ",") }
