package config

import (
	"testing"

	"go.yaml.in/yaml/v4"
)

func TestFileTextLines(t *testing.T) {
	s := newFileText([]byte("\ufeffa\r\nb\rc\u0085d\u2028e\u2029f\ng"))
	for i, want := range []string{"a", "b", "c", "d", "e", "f", "g"} {
		if got := string(s.lineAt(s.offset(i+1, 1))); got != want {
			t.Errorf("line %d = %q, want %q", i+1, got, want)
		}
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
		if got := closes([]byte(tt.text), tt.q); got != tt.want {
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

func TestUTF16ConfigRefused(t *testing.T) {
	for _, bom := range []string{"\xfe\xff", "\xff\xfe"} {
		_, err := load(t, bom+"\x00a\x00:\x00 \x001\x00\n", nil)
		problemAt(t, err, "config.yaml", "", "the configuration file is UTF-16 text; save it as UTF-8")
	}
}
