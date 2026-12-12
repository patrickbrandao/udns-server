package config

import (
	"encoding/binary"
	"testing"
	"unicode/utf16"

	"go.yaml.in/yaml/v4"
)

func TestFileTextLines(t *testing.T) {
	// The byte order mark is dropped before fileText reads the text.
	text, stray := dropByteOrderMark([]byte("\ufeffa\r\nb\rc\u0085d\u2028e\u2029f\ng"))
	if stray != -1 {
		t.Fatalf("stray = %d", stray)
	}
	s := newFileText(text)
	for i, want := range []string{"a", "b", "c", "d", "e", "f", "g"} {
		if got, ok := s.rest(i+1, 1); !ok || string(got) != want {
			t.Errorf("line %d = %q, want %q", i+1, got, want)
		}
	}
	if got, ok := s.rest(9, 1); ok || got != nil {
		t.Errorf("rest of a missing line = %q, %v", got, ok)
	}
	if breakLen(nil) != 0 {
		t.Error("breakLen(nil) != 0")
	}
	for _, at := range [][2]int{{0, 1}, {8, 1}, {1, 0}, {1, 3}, {7, 3}} {
		if got := s.offset(at[0], at[1]); got != -1 {
			t.Errorf("offset(%d, %d) = %d, want -1", at[0], at[1], got)
		}
	}
	if got := s.offset(7, 1); got != len(s.data)-1 {
		t.Errorf("offset(7, 1) = %d", got)
	}
	// The column after the last character of a line is its end.
	if got := s.offset(7, 2); got != len(s.data) {
		t.Errorf("offset(7, 2) = %d", got)
	}
}

func TestFileTextSpans(t *testing.T) {
	s := newFileText([]byte("a: x\nb: !!str\n"))
	for _, tt := range []struct {
		n    yaml.Node
		want bool
	}{
		{yaml.Node{Value: "x", Line: 1, Column: 4}, false},
		{yaml.Node{Value: "x", Line: 9, Column: 4}, true}, // a start that cannot be found
		{yaml.Node{Value: "y", Line: 1, Column: 4}, true}, // a value that is not the text of its line
		{yaml.Node{Value: "x", Line: 2, Column: 4, Style: yaml.TaggedStyle}, true},
		{yaml.Node{Value: "", Line: 2, Column: 4, Style: yaml.TaggedStyle}, false},
		{yaml.Node{Value: "x", Line: 1, Column: 4, Style: yaml.DoubleQuotedStyle}, true},
		{yaml.Node{Value: "", Line: 1, Column: 4, Style: yaml.LiteralStyle}, true},
	} {
		if got := s.spans(&tt.n); got != tt.want {
			t.Errorf("spans(%+v) = %v, want %v", tt.n, got, tt.want)
		}
	}
	for _, tt := range []struct {
		text string
		q    byte
		want bool
	}{
		{`"x"`, '"', true}, {`"x\"y"`, '"', true}, {`"x\"`, '"', false}, {`"x\\"`, '"', true}, {`"`, '"', false},
		{`'x'`, '\'', true}, {`'x''`, '\'', false}, {`'x'''`, '\'', true}, {`''`, '\'', true}, {`'x\'`, '\'', true},
		{`x`, '"', false}, {``, '"', false},
	} {
		if got := s.closes([]byte(tt.text), tt.q); got != tt.want {
			t.Errorf("closes(%s) = %v, want %v", tt.text, got, tt.want)
		}
	}
}

func TestFileTextTabsAndQuotes(t *testing.T) {
	s := newFileText([]byte("a:\n  \tb\n    \n  c: \"x\n  d: 'y'\n"))
	for line, want := range map[int]int{0: 0, 1: 0, 2: 3, 3: 0, 4: 0, 9: 0} {
		if got := s.leadingTab(line); got != want {
			t.Errorf("leadingTab(%d) = %d, want %d", line, got, want)
		}
	}
	for at, want := range map[[2]int]bool{{4, 6}: true, {5, 6}: false, {4, 3}: false, {0, 0}: false, {5, 9}: false} {
		if got := s.unclosedQuote(at[0], at[1]); got != want {
			t.Errorf("unclosedQuote(%d, %d) = %v, want %v", at[0], at[1], got, want)
		}
	}
}

func TestUnsafeText(t *testing.T) {
	for s, want := range map[string]bool{
		"/srv/udns": false, "é ü ç 日本": false, "a b": false, "\u00a0": false, "": false,
		"\t": true, "\x00": true, "\x1b": true, "\x7f": true, "\u0080": true, "\u009f": true, "\u0085": true,
		"\u2028": true, "\u2029": true, "\u061c": true, "\u200e": true, "\u200f": true, "\u202a": true, "\u202e": true,
		"\u2066": true, "\u2069": true, "\xff": true, "a\xc3": true,
	} {
		if got := unsafeText(s); got != want {
			t.Errorf("unsafeText(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestProblemPlaces(t *testing.T) {
	l := &loader{path: "c.yaml"}
	for where, want := range map[string]place{
		"c.yaml:3:4":             {inFile: true, line: 3, col: 4},
		"c.yaml:3:4, UDNS_X":     {inFile: true, line: 3, col: 4},
		"c.yaml:x:4":             {},
		"c.yaml":                 {},
		"UDNS_X":                 {},
		"other.yaml:3:4":         {},
		"c.yaml:3:4, c.yaml:1:1": {inFile: true, line: 3, col: 4},
	} {
		if got := l.placeOf(where); got != want {
			t.Errorf("placeOf(%q) = %+v, want %+v", where, got, want)
		}
	}
	if got := (&loader{}).placeOf(":3:4"); got != (place{}) {
		t.Errorf("placeOf without a file = %+v", got)
	}
}

// A file in UTF-16 or in UTF-32, with a byte order mark, is refused with a message
// that names both, and never repeats the text of the file (task 030).
func TestWideTextConfigRefused(t *testing.T) {
	const msg = "the configuration file is UTF-16 or UTF-32 text; save it as UTF-8"
	// The text has only characters of the BMP, one unit of UTF-16 each.
	units := utf16.Encode([]rune("\ufeffdata_dir: /srv/" + leakBody + "\n"))
	for name, encode := range map[string]func(b []byte, u uint16) []byte{
		"UTF-16BE": binary.BigEndian.AppendUint16,
		"UTF-16LE": binary.LittleEndian.AppendUint16,
		"UTF-32BE": func(b []byte, u uint16) []byte { return binary.BigEndian.AppendUint32(b, uint32(u)) },
		"UTF-32LE": func(b []byte, u uint16) []byte { return binary.LittleEndian.AppendUint32(b, uint32(u)) },
	} {
		var data []byte
		for _, u := range units {
			data = encode(data, u)
		}
		c, err := load(t, string(data), nil)
		for _, leak := range markerLeaks(c, err) {
			t.Errorf("%s: %s", name, leak)
		}
		problemAt(t, err, "config.yaml", "", msg)
		if p := problems(t, err); len(p) != 1 || p[0].Message != msg {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The columns of a line that is not only ASCII are found once, and then in constant
// time; those of a line of ASCII text cost nothing (task 030).
func TestFileTextColumnsAreIndexed(t *testing.T) {
	s := newFileText([]byte("aé\u00e9b\nxy\n"))
	read := s.steps
	for col, want := range map[int]int{1: 0, 2: 1, 3: 3, 4: 5, 5: 6, 6: -1} {
		if got := s.offset(1, col); got != want {
			t.Errorf("offset(1, %d) = %d, want %d", col, got, want)
		}
	}
	if s.steps-read != 4 {
		t.Errorf("the columns of a line of 4 characters took %d steps", s.steps-read)
	}
	read = s.steps
	for col, want := range map[int]int{1: 7, 2: 8, 3: 9, 4: -1} {
		if got := s.offset(2, col); got != want {
			t.Errorf("offset(2, %d) = %d, want %d", col, got, want)
		}
	}
	if s.steps != read {
		t.Errorf("the columns of a line of ASCII text took %d steps", s.steps-read)
	}
}

// startsBeside wants a value on the line of its key, and an item of a block sequence
// on the line of its "-"; an item of a flow sequence, and an empty value, may start
// anywhere (task 030).
func TestFileTextStartsBeside(t *testing.T) {
	s := newFileText([]byte("k: v\n  - a\n  -\n   b\n- c\n x - d\n  -- e\n\t-\tf\n"))
	key := &yaml.Node{Kind: yaml.ScalarNode, Line: 1, Column: 1}
	block := &yaml.Node{Kind: yaml.SequenceNode}
	flow := &yaml.Node{Kind: yaml.SequenceNode, Style: yaml.FlowStyle}
	for _, tt := range []struct {
		parent    *yaml.Node
		line, col int
		value     string
		want      bool
	}{
		{key, 1, 4, "v", true},
		{key, 2, 3, "v", false},
		{key, 2, 3, "", true},
		{block, 2, 5, "a", true},
		{block, 4, 4, "b", false},
		{block, 5, 3, "c", true},
		{block, 6, 6, "d", false},
		{block, 7, 6, "e", false},
		{block, 8, 4, "f", true},
		{block, 9, 1, "g", false},
		{block, 99, 1, "h", false}, // a start that cannot be found
		{flow, 4, 4, "b", true},
	} {
		n := &yaml.Node{Kind: yaml.ScalarNode, Line: tt.line, Column: tt.col, Value: tt.value}
		if got := s.startsBeside(tt.parent, n); got != tt.want {
			t.Errorf("startsBeside(%d:%d %q) = %v, want %v", tt.line, tt.col, tt.value, got, tt.want)
		}
	}
}
