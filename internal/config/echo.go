package config

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

// Limits on what a message repeats from the input, so that a wrong value cannot
// make the error output grow without bound.
const (
	// maxEcho is the longest value repeated in a message, in bytes.
	maxEcho = 100
	// maxPath is the longest file path repeated in a message, in bytes.
	maxPath = 256
	// maxField is the longest Where, Key or warning text kept, in bytes. It is a
	// backstop: values in messages are already cut at maxEcho.
	maxField = 1024
	// maxProblems is the number of problems kept in an Error; the others are only
	// counted.
	maxProblems = 50
)

// redactedUserinfo replaces the credentials of a URL in messages.
const redactedUserinfo = "[redacted]@"

// head returns the first n bytes of s at most, cut on a character boundary, and
// the mark to write after them when s was cut.
func head(s string, n int) (first, mark string) {
	if len(s) <= n {
		return s, ""
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n], "... (" + strconv.Itoa(len(s)) + " bytes in all)"
}

// clip cuts s to about n bytes and marks the cut.
func clip(s string, n int) string {
	first, mark := head(s, n)
	return first + mark
}

// quote returns s quoted for a message, cut at maxEcho bytes. Quoting escapes
// control characters.
func quote(s string) string {
	first, mark := head(s, maxEcho)
	return strconv.Quote(first) + mark
}

// quoteURL is quote for a URL or an address: it never repeats the credentials, valid
// or not, nor the query.
func quoteURL(s string) string {
	return quote(withoutCredentials(s))
}

// withoutCredentials removes what may hold credentials from a URL or an address,
// even one that does not parse: everything between the scheme and the last "@"
// (user and password, which may hold "/", "?" or "#" when typed unescaped), and
// the query and fragment after the host.
func withoutCredentials(s string) string {
	start := 0
	if i := strings.Index(s, "://"); i > 0 && isScheme(s[:i]) {
		start = i + len("://")
	}
	rest := s[start:]
	if at := strings.LastIndexByte(rest, '@'); at >= 0 {
		rest = redactedUserinfo + rest[at+1:]
	}
	if q := strings.IndexAny(rest, "?#"); q >= 0 {
		rest = rest[:q] + rest[q:q+1] + "[redacted]"
	}
	return s[:start] + rest
}

// isScheme reports whether s is a URL scheme: a letter followed by letters, digits,
// "+", "-" or ".".
func isScheme(s string) bool {
	for i := range len(s) {
		c := s[i]
		letter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		if !letter && (i == 0 || ((c < '0' || c > '9') && c != '+' && c != '-' && c != '.')) {
			return false
		}
	}
	return s != ""
}
