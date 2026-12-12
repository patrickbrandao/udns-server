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
const redactedUserinfo = Redacted + "@"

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

// quoteURL is quote for a URL or an address: it repeats at most the scheme and the
// host, with the port, of a URL valid or not; never the credentials, the path, the
// query nor the fragment.
func quoteURL(s string) string {
	return quote(schemeAndHost(s))
}

// schemeAndHost reduces a URL or an address, even one that does not parse, to its
// scheme and host. The user and password before an "@" become [redacted]@, and the
// path, query and fragment become their first character followed by [redacted].
// When an "@" follows a "/", "?" or "#", it may end a password typed unescaped as
// well as sit in the path or query: the host cannot be told apart from the
// credentials, and everything after the scheme is replaced.
func schemeAndHost(s string) string {
	start := 0
	if i := strings.Index(s, "://"); i > 0 && isScheme(s[:i]) {
		start = i + len("://")
	}
	rest := s[start:]
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	host, tail := rest[:end], rest[end:]
	if strings.Contains(tail, "@") {
		return s[:start] + Redacted
	}
	if at := strings.LastIndexByte(host, '@'); at >= 0 {
		host = redactedUserinfo + host[at+1:]
	}
	if tail != "" {
		host += tail[:1] + Redacted
	}
	return s[:start] + host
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
