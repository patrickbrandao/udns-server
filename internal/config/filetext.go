package config

import (
	"bytes"
	"unicode/utf8"

	"go.yaml.in/yaml/v4"
)

// No key of the configuration needs a value of more than one line, and a quote left
// open, a line indented below a key or a block scalar is how the value of one key
// swallows the lines below it, a secret among them, while the file stays valid YAML.
// So a value that takes more than one line of the file is refused, in every key and
// before any check of the key itself (D-0053, task 027). The YAML reader gives only
// where a node starts; fileText finds where it ends.

// byteOrderMark may start a UTF-8 file; YAML skips it, and does not count it in the
// columns.
var byteOrderMark = []byte("\xef\xbb\xbf")

// fileText is the text of the configuration file, with the offset where each of its
// lines starts.
type fileText struct {
	data  []byte
	lines []int
}

// newFileText splits data into lines as YAML does: CR LF, CR, LF, NEL, LS and PS all
// end a line.
func newFileText(data []byte) *fileText {
	s := &fileText{data: data, lines: []int{0}}
	if bytes.HasPrefix(data, byteOrderMark) {
		s.lines[0] = len(byteOrderMark)
	}
	for i := 0; i < len(data); {
		// The bytes of a line break never occur inside another UTF-8 character, so the
		// scan can go byte by byte.
		n := breakLen(data[i:])
		if n == 0 {
			i++
			continue
		}
		i += n
		s.lines = append(s.lines, i)
	}
	return s
}

// breakLen returns the length of the line break at the start of b, or 0.
func breakLen(b []byte) int {
	switch {
	case len(b) == 0:
		return 0
	case b[0] == '\n':
		return 1
	case b[0] == '\r':
		if len(b) > 1 && b[1] == '\n' {
			return 2
		}
		return 1
	case bytes.HasPrefix(b, []byte("\u0085")):
		return 2
	case bytes.HasPrefix(b, []byte("\u2028")), bytes.HasPrefix(b, []byte("\u2029")):
		return 3
	}
	return 0
}

// offset returns where the character at line and column, both counted from 1 and the
// column in characters as YAML counts it, starts in the data: the end of the line for
// the column after its last character, and -1 past it or for a line that does not
// exist.
func (s *fileText) offset(line, col int) int {
	if line < 1 || line > len(s.lines) || col < 1 {
		return -1
	}
	i := s.lines[line-1]
	for range col - 1 {
		if i >= len(s.data) || breakLen(s.data[i:]) > 0 {
			return -1
		}
		_, size := utf8.DecodeRune(s.data[i:])
		i += size
	}
	return i
}

// lineAt returns the rest of the line that starts at offset i, without the line
// break.
func (s *fileText) lineAt(i int) []byte {
	rest := s.data[i:]
	for j := range rest {
		if breakLen(rest[j:]) > 0 {
			return rest[:j]
		}
	}
	return rest
}

// spans reports whether the scalar n takes more than one line of the file: a block
// scalar (| or >), a quoted value that does not close on the line where it opens, a
// plain value that goes on in the lines below, or a value written on the line below
// its tag. A value whose start cannot be found counts as taking more than one line.
func (s *fileText) spans(n *yaml.Node) bool {
	style := n.Style &^ yaml.TaggedStyle
	switch {
	case style == 0 && n.Value == "":
		// An empty plain value, as in "key:" or "key: !!str", has no text at all.
		return false
	case style == yaml.LiteralStyle || style == yaml.FoldedStyle:
		// A block scalar starts on the line after its indicator. Even a block of one
		// line, which no key needs either, is refused, so that the rule stays simple.
		return true
	}
	i := s.offset(n.Line, n.Column)
	if i < 0 {
		return true
	}
	line := s.lineAt(i)
	if n.Style&yaml.TaggedStyle != 0 {
		// The node starts at its tag; the value follows it after blanks, on the same
		// line or below.
		tag := bytes.IndexAny(line, " \t")
		if tag < 0 {
			tag = len(line)
		}
		line = bytes.TrimLeft(line[tag:], " \t")
	}
	switch style {
	case yaml.DoubleQuotedStyle:
		return !closes(line, '"')
	case yaml.SingleQuotedStyle:
		return !closes(line, '\'')
	default:
		// A plain value of one line is the text of its line, from its start; one that
		// goes on below joins the next lines to it, so it is longer than that text.
		return !bytes.HasPrefix(line, []byte(n.Value))
	}
}

// closes reports whether b starts with a value quoted with q that closes in b. In
// double quotes a backslash escapes the next character; in single quotes a quote is
// written twice.
func closes(b []byte, q byte) bool {
	if len(b) == 0 || b[0] != q {
		return false
	}
	for i := 1; i < len(b); i++ {
		switch {
		case q == '"' && b[i] == '\\':
			i++
		case b[i] == q && q == '\'' && i+1 < len(b) && b[i+1] == '\'':
			i++
		case b[i] == q:
			return true
		}
	}
	return false
}

// leadingTab returns the column, counted from 1, of the first tab in the indentation
// of line, or 0 when there is none.
func (s *fileText) leadingTab(line int) int {
	i := s.offset(line, 1)
	if i < 0 {
		return 0
	}
	for col, c := range s.lineAt(i) {
		switch c {
		case '\t':
			return col + 1
		case ' ':
		default:
			return 0
		}
	}
	return 0
}

// unclosedQuote reports whether a quote opens at line and column and is never closed
// in the rest of the file.
func (s *fileText) unclosedQuote(line, col int) bool {
	i := s.offset(line, col)
	if i < 0 || i >= len(s.data) || (s.data[i] != '"' && s.data[i] != '\'') {
		return false
	}
	return !closes(s.data[i:], s.data[i])
}

// unsafeText reports whether s is not UTF-8 text, or holds a control character (C0,
// DEL or C1), a line or paragraph separator, or a mark that changes the direction of
// the text. No key that is not secret accepts them: shown by "config check" or written
// to a log, they could forge a line or drive the terminal.
func unsafeText(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	for _, r := range s {
		switch {
		case r < 0x20, r >= 0x7f && r <= 0x9f:
			return true
		case r == 0x2028, r == 0x2029:
			return true
		case r == 0x061c, r == 0x200e, r == 0x200f, r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069:
			return true
		}
	}
	return false
}
