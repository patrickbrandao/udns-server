package config

import (
	"strconv"
	"unicode/utf8"
)

// Messages of this package never repeat a value read from the file or from a
// variable, of any key, nor the name of an unknown key of the file (D-0053): a
// secret may sit in any of them when the file is malformed, as when a quote left open
// makes the value of one key swallow the lines below it. A message names the known
// key, where it was found (file, line and column, or the variable) and why the value
// was refused. What a message may repeat is limited too, so that a wrong input cannot
// make the error output grow without bound.
const (
	// maxEcho is the longest name of an unknown UDNS_* variable repeated in a
	// message, in bytes. Names of variables are shown; their values never are.
	maxEcho = 100
	// maxField is the longest Where, Key, Message or warning text kept, in bytes.
	maxField = 1024
	// maxProblems is the number of problems kept in an Error; the others are only
	// counted.
	maxProblems = 50
)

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

// itemError is the error of one item of a list. Load reports it at the position of
// the item, when the list is a YAML sequence, and always with its number.
type itemError struct {
	// index counts the items from 0, leaving out the empty ones.
	index int
	err   error
}

func (e *itemError) Error() string {
	return "item " + strconv.Itoa(e.index+1) + ": " + e.err.Error()
}

func (e *itemError) Unwrap() error {
	return e.err
}
