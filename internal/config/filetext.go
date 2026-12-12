package config

import (
	"bytes"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v4"
)

// No key of the configuration needs a value of more than one line, and a quote left
// open, a line indented below a key or a block scalar is how the value of one key
// swallows the lines below it, a secret among them, while the file stays valid YAML.
// So a value that takes more than one line of the file is refused, in every key and
// before any check of the key itself, and so is a value that starts on a line below
// its key, or an item of a list that starts on a line below its "-" (D-0053, tasks 027
// and 030). The YAML reader gives only where a node starts; fileText finds where it
// ends.
//
// Every question asked to fileText costs work in proportion to the text of the node
// asked about, never to the rest of its line or of the file: the lines are split once,
// and a column is turned into an offset in constant time, so that a file of many
// values on one line is read in linear time (task 030). steps counts the bytes and the
// characters examined, so that tests prove it without measuring time.

// byteOrderMark is the UTF-8 form of U+FEFF, the byte order mark.
var byteOrderMark = []byte("\xef\xbb\xbf")

// dropByteOrderMark is the one place where every text file that the configuration
// reads, the configuration file and the secret files of the _file forms, loses the
// byte order mark that may start it, before any other reading of its text (D-0053,
// task 034). Only one mark is dropped. It returns the text without it, and where the
// first other U+FEFF starts in that text, or -1 when there is none: the caller refuses
// the file then.
//
// The YAML reader drops the first mark too, but it also drops one character at the
// start of each line while its buffer starts with a second one: from a file that
// starts with two marks it read "#  password: x" as a key, and its lines no longer
// matched those of fileText, so a value could swallow the line of a secret. With no
// U+FEFF left in the text, the YAML reader and fileText read the same text, with the
// same lines and columns. The bytes of U+FEFF never occur inside another UTF-8
// character, so a search for them finds every U+FEFF, and only them.
func dropByteOrderMark(data []byte) (text []byte, stray int) {
	text = bytes.TrimPrefix(data, byteOrderMark)
	return text, bytes.Index(text, byteOrderMark)
}

// errByteOrderMark refuses a configuration file with a U+FEFF other than a single one
// at its start. The problem gives the line and column of the first such U+FEFF.
const errByteOrderMark = "the configuration file holds a byte order mark (U+FEFF, an invisible character) " +
	"here, which YAML misreads: only one is allowed, at the very start of the file; remove this one"

// fileText is the text of the configuration file, split into lines. The text has no
// byte order mark: dropByteOrderMark took it away.
type fileText struct {
	data []byte
	// lines holds where each line starts, ends where its text ends, before its line
	// break, and ascii whether its text is only ASCII, where a column is a byte.
	lines []int
	ends  []int
	ascii []bool
	// chars holds, for a line that is not only ASCII, where each of its characters
	// starts, from the start of the line, and then its end. It is built the first time
	// a column of the line is asked for.
	chars map[int][]int
	// steps counts the bytes and the characters examined.
	steps int
}

// newFileText splits data into lines as YAML does: CR LF, CR, LF, NEL, LS and PS all
// end a line.
func newFileText(data []byte) *fileText {
	s := &fileText{data: data, lines: []int{0}, chars: map[int][]int{}}
	ascii := true
	for i := 0; i < len(data); {
		s.steps++
		// The bytes of a line break never occur inside another UTF-8 character, so the
		// scan can go byte by byte.
		n := breakLen(data[i:])
		if n == 0 {
			ascii = ascii && data[i] < utf8.RuneSelf
			i++
			continue
		}
		s.ends = append(s.ends, i)
		s.ascii = append(s.ascii, ascii)
		i += n
		s.lines = append(s.lines, i)
		ascii = true
	}
	s.ends = append(s.ends, len(data))
	s.ascii = append(s.ascii, ascii)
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
	case bytes.HasPrefix(b, []byte(" ")), bytes.HasPrefix(b, []byte(" ")):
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
	start, end := s.lines[line-1], s.ends[line-1]
	if s.ascii[line-1] {
		if i := start + col - 1; i <= end {
			return i
		}
		return -1
	}
	chars := s.charsOf(line)
	if col > len(chars) {
		return -1
	}
	return start + chars[col-1]
}

// place returns the line and the column, both counted from 1 and the column in
// characters as YAML counts it, of the character that starts at offset i of the data;
// i is inside the text of a line, not in a line break.
func (s *fileText) place(i int) (line, col int) {
	line = sort.SearchInts(s.lines, i+1)
	start := s.lines[line-1]
	s.steps += i - start
	return line, utf8.RuneCount(s.data[start:i]) + 1
}

// charsOf returns where each character of a line starts, from the start of the line,
// and then the end of the line.
func (s *fileText) charsOf(line int) []int {
	if chars, ok := s.chars[line]; ok {
		return chars
	}
	start, end := s.lines[line-1], s.ends[line-1]
	var chars []int
	for i := start; i < end; {
		s.steps++
		chars = append(chars, i-start)
		_, size := utf8.DecodeRune(s.data[i:end])
		i += size
	}
	chars = append(chars, end-start)
	s.chars[line] = chars
	return chars
}

// rest returns the text of a line from a column on, without the line break, or false
// when the place does not exist.
func (s *fileText) rest(line, col int) ([]byte, bool) {
	i := s.offset(line, col)
	if i < 0 {
		return nil, false
	}
	return s.data[i:s.ends[line-1]], true
}

// noText reports whether n is an empty plain value, as in "key:" or "key: !!str",
// which has no text at all.
func noText(n *yaml.Node) bool {
	return n.Style&^yaml.TaggedStyle == 0 && n.Value == ""
}

// spans reports whether the scalar n takes more than one line of the file: a block
// scalar (| or >), a quoted value that does not close on the line where it opens, a
// plain value that goes on in the lines below, or a value written on the line below
// its tag. A value whose start cannot be found counts as taking more than one line.
func (s *fileText) spans(n *yaml.Node) bool {
	style := n.Style &^ yaml.TaggedStyle
	switch {
	case noText(n):
		return false
	case style == yaml.LiteralStyle || style == yaml.FoldedStyle:
		// A block scalar starts on the line after its indicator. Even a block of one
		// line, which no key needs either, is refused, so that the rule stays simple.
		return true
	}
	line, ok := s.rest(n.Line, n.Column)
	if !ok {
		return true
	}
	if n.Style&yaml.TaggedStyle != 0 {
		// The node starts at its tag; the value follows it after blanks, on the same
		// line or below.
		line = s.skipBlanks(line[s.blankAt(line):])
	}
	switch style {
	case yaml.DoubleQuotedStyle:
		return !s.closes(line, '"')
	case yaml.SingleQuotedStyle:
		return !s.closes(line, '\'')
	default:
		// A plain value of one line is the text of its line, from its start; one that
		// goes on below joins the next lines to it, so it is longer than that text.
		s.steps += min(len(line), len(n.Value))
		return !bytes.HasPrefix(line, []byte(n.Value))
	}
}

// startsBeside reports whether the scalar n starts where the rule of D-0053 wants it:
// on the line of its key, when parent is the key; on the line of its "-", when parent
// is a block sequence; anywhere in a flow sequence, whose items may take a line each.
// An empty plain value has no text, and is always in its place.
func (s *fileText) startsBeside(parent, n *yaml.Node) bool {
	switch {
	case noText(n):
		return true
	case parent.Kind != yaml.SequenceNode:
		return n.Line == parent.Line
	case parent.Style&yaml.FlowStyle != 0:
		return true
	}
	// In a block sequence only blanks may stand between the "-" and its item, and only
	// blanks before the "-".
	i := s.offset(n.Line, n.Column)
	if i < 0 {
		return false
	}
	start := s.lines[n.Line-1]
	before := s.trimBlanksRight(s.data[start:i])
	if len(before) == 0 || before[len(before)-1] != '-' {
		return false
	}
	return len(s.trimBlanksRight(before[:len(before)-1])) == 0
}

// blankAt returns the index of the first blank (space or tab) of b, or len(b).
func (s *fileText) blankAt(b []byte) int {
	for i, c := range b {
		s.steps++
		if c == ' ' || c == '\t' {
			return i
		}
	}
	return len(b)
}

// skipBlanks returns b without the blanks that start it.
func (s *fileText) skipBlanks(b []byte) []byte {
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\t') {
		s.steps++
		b = b[1:]
	}
	return b
}

// trimBlanksRight returns b without the blanks that end it.
func (s *fileText) trimBlanksRight(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == ' ' || b[len(b)-1] == '\t') {
		s.steps++
		b = b[:len(b)-1]
	}
	return b
}

// closes reports whether b starts with a value quoted with q that closes in b. In
// double quotes a backslash escapes the next character; in single quotes a quote is
// written twice.
func (s *fileText) closes(b []byte, q byte) bool {
	if len(b) == 0 || b[0] != q {
		return false
	}
	for i := 1; i < len(b); i++ {
		s.steps++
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
	text, ok := s.rest(line, 1)
	if !ok {
		return 0
	}
	for col, c := range text {
		s.steps++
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

// yamlDirective returns the version that a %YAML directive on line names, and false
// when the line holds no such directive.
func (s *fileText) yamlDirective(line int) (version string, ok bool) {
	text, found := s.rest(line, 1)
	if !found {
		return "", false
	}
	s.steps += len(text)
	fields := strings.Fields(string(text))
	if len(fields) < 2 || fields[0] != "%YAML" {
		return "", false
	}
	return fields[1], true
}

// repeatedDirective reports whether a %YAML directive comes before line among the
// directives that start the current document: since the start of the file, or since
// its last "..." (the end of a document), only blank lines, comments and directives
// come before line, and one of them is %YAML. When anything else comes in between,
// such as a key or "---", the directive on line is out of its place, not repeated.
func (s *fileText) repeatedDirective(line int) bool {
	seen, inDocument := s.directivesBefore(line)
	return seen && !inDocument
}

// directivesBefore reads the lines before line, since the start of the file or since
// its last "..." (the end of a document). It reports whether a %YAML directive comes
// among the directives that start the document, and whether the document has started:
// anything but blank lines, comments and directives, such as a key or "---", starts
// it.
func (s *fileText) directivesBefore(line int) (seen, inDocument bool) {
	for n := 1; n < line; n++ {
		text, _ := s.rest(n, 1)
		s.steps += len(text)
		trimmed := strings.TrimSpace(string(text))
		switch {
		case trimmed == "...":
			seen, inDocument = false, false
		case trimmed == "" || strings.HasPrefix(trimmed, "#"):
		case text[0] == '%' && !inDocument:
			seen = seen || s.directiveName(text) == "%YAML"
		default:
			inDocument = true
		}
	}
	return seen, inDocument
}

// directiveBehind finds the %YAML directive that an error of the YAML reader on line
// comes from, when line is not the line of the directive itself: the reader reports a
// directive without the "---" that must follow it, or one after the start of the
// document, on the line after it, such as the first key, or at the end of the file. It
// returns the line of the last %YAML directive before line, when only blank lines,
// comments and other directives come between them. A directive that the start of a
// document, "---", follows is in its place, and the error is not its own: it returns
// false then.
func (s *fileText) directiveBehind(line int) (int, bool) {
	directive := 0
search:
	for n := min(line, len(s.lines)+1) - 1; n >= 1; n-- {
		text, _ := s.rest(n, 1)
		s.steps += len(text)
		trimmed := strings.TrimSpace(string(text))
		switch {
		case trimmed == "" || strings.HasPrefix(trimmed, "#"):
		case text[0] == '%':
			if directive == 0 && s.directiveName(text) == "%YAML" {
				directive = n
			}
		default:
			break search
		}
	}
	if directive == 0 {
		return 0, false
	}
	if _, inDocument := s.directivesBefore(directive); inDocument {
		return directive, true
	}
	// Before the document: the directive is in its place when "---" comes next.
	for n := directive + 1; n <= len(s.lines); n++ {
		text, _ := s.rest(n, 1)
		s.steps += len(text)
		trimmed := strings.TrimSpace(string(text))
		switch {
		case trimmed == "" || strings.HasPrefix(trimmed, "#"):
		case text[0] == '%':
		default:
			return directive, !documentStart(text)
		}
	}
	return directive, true
}

// documentStart reports whether a line is the start of a document: "---" alone, or
// followed by a space or a tab and the rest of the line.
func documentStart(text []byte) bool {
	rest, ok := bytes.CutPrefix(text, []byte("---"))
	return ok && (len(rest) == 0 || rest[0] == ' ' || rest[0] == '\t')
}

// directiveName returns the first word of a directive line, such as "%YAML".
func (s *fileText) directiveName(text []byte) string {
	if f := strings.Fields(string(text)); len(f) > 0 {
		return f[0]
	}
	return ""
}

// unclosedQuote reports whether a quote opens at line and column and is never closed
// in the rest of the file.
func (s *fileText) unclosedQuote(line, col int) bool {
	i := s.offset(line, col)
	if i < 0 || i >= len(s.data) || (s.data[i] != '"' && s.data[i] != '\'') {
		return false
	}
	return !s.closes(s.data[i:], s.data[i])
}

// unsafeText reports whether s is not UTF-8 text, or holds a control character (C0,
// DEL or C1), a line or paragraph separator, a mark that changes the direction of the
// text, or an invisible character (invisibleRune). No key that is not secret accepts
// them, nor the path of a secret file or of the configuration file: shown by "config
// check" or written to a log, they could forge a line, drive the terminal, or show a
// value other than the one the operator reads (D-0053).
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
		case invisibleRune(r):
			// The marks that change the direction of the text (U+061C, U+200E, U+200F,
			// U+202A to U+202E, U+2066 to U+2069) are format characters, refused here.
			return true
		}
	}
	return false
}

// UnsafeText reports whether a text is refused in the value of a key that is not
// secret (unsafeText). The command line applies it to the path of the configuration
// file, in --config and UDNS_CONFIG, which this package does not check (D-0053).
func UnsafeText(s string) bool {
	return unsafeText(s)
}

// ignorable are the tables of the code points that invisibleRune refuses: every format
// character (general category Cf), the variation selectors and the other code points
// that Unicode makes ignorable by default (D-0053, task 043).
var ignorable = []*unicode.RangeTable{unicode.Cf, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point}

// invisibleRune reports whether r is a code point that D-0053 refuses in values that
// are not secret because it is invisible, or changes how the text around it shows:
// a format character (Cf), a variation selector or another code point ignorable by
// default. The set comes from the tables of the unicode package, in the Unicode version
// of the Go release (unicode.Version), not from a list of its own.
//
// It is Default_Ignorable_Code_Point of Unicode (DerivedCoreProperties.txt) plus the
// format characters that that property leaves out for being visible or for laying out
// other characters: the interlinear annotation characters (U+FFF9 to U+FFFB), which are
// invisible too, the Egyptian hieroglyph format controls (U+13430 to U+1343F) and the
// prepended concatenation marks, such as U+0600 (Arabic number sign). No value of the
// configuration needs them, and refusing them is the safe side. The White_Space
// exclusion of the property removes nothing from these tables, which hold no white
// space; TestInvisibleRune checks both differences.
func invisibleRune(r rune) bool {
	return r >= 0xad && unicode.In(r, ignorable...)
}
