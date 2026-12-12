package config

import (
	"strings"
)

// Problem is one reason why the configuration was refused.
type Problem struct {
	// Where locates the value: "file:line:column" for the file, the variable name
	// for the environment, or "" for a combination of keys.
	Where string
	// Key is the configuration key, or the keys of a combination.
	Key string
	// Message says why the value was refused. It never contains a secret value.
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

// Error lists every problem found in the configuration.
type Error struct {
	Problems []Problem
}

// Error returns one line per problem.
func (e *Error) Error() string {
	if len(e.Problems) == 1 {
		return "invalid configuration: " + e.Problems[0].String()
	}
	var b strings.Builder
	b.WriteString("invalid configuration:")
	for _, p := range e.Problems {
		b.WriteString("\n  ")
		b.WriteString(p.String())
	}
	return b.String()
}
