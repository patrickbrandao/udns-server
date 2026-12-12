package config

import (
	"strconv"
	"strings"
)

// Problem is one reason why the configuration was refused.
type Problem struct {
	// Where locates the value: "file:line:column" for the file, the variable name
	// for the environment, or "" for a combination of keys.
	Where string
	// Key is the configuration key, the keys of a combination, or the section that
	// holds an unknown key ("" at the top level). The name of an unknown key is never
	// repeated.
	Key string
	// Message says why the value was refused. It never repeats a value read from the
	// file or from a variable, of any key (D-0053).
	Message string
}

// String returns "where: key: message".
func (p Problem) String() string {
	var b strings.Builder
	if p.Where != "" {
		b.WriteString(p.Where)
		b.WriteString(": ")
	}
	if p.Key != "" {
		b.WriteString(p.Key)
		b.WriteString(": ")
	}
	b.WriteString(p.Message)
	return b.String()
}

// Error lists the problems found in the configuration: all of them, up to a limit
// that keeps the output readable.
type Error struct {
	Problems []Problem
	// Omitted counts the problems found beyond the limit and left out of Problems.
	Omitted int
}

// Error returns one line per problem, and a last line with the number of problems
// left out.
func (e *Error) Error() string {
	if len(e.Problems) == 1 && e.Omitted == 0 {
		return "invalid configuration: " + e.Problems[0].String()
	}
	var b strings.Builder
	b.WriteString("invalid configuration:")
	for _, p := range e.Problems {
		b.WriteString("\n  ")
		b.WriteString(p.String())
	}
	if e.Omitted > 0 {
		b.WriteString("\n  ... and ")
		b.WriteString(strconv.Itoa(e.Omitted))
		if e.Omitted == 1 {
			b.WriteString(" more problem, not shown")
		} else {
			b.WriteString(" more problems, not shown")
		}
	}
	return b.String()
}
