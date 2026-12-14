package rules

import (
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func TestNFC(t *testing.T) {
	for _, c := range [][2]string{
		{"", ""}, {"plain text", "plain text"}, {"\u00e9", "\u00e9"}, {"e\u0301", "\u00e9"}, {"\xffe\u0301", "\xffe\u0301"},
		{"vie\u0323\u0302t", "vi\u1ec7t"}, {"vie\u0302\u0323t", "vi\u1ec7t"}, {"vi\u00ea\u0323t", "vi\u1ec7t"}, // whatever the order
		{"\u0301e", "\u0301e"}, {"e\u0334\u0301", "\u00e9\u0334"}, // the one between them has another class
		{"a\u0315\u0300\u05ae\u0300b", "\u00e0\u05ae\u0300\u0315b"}, // from NormalizationTest.txt
		{"c\u0338\u0327", "\u00e7\u0338"}, {"e\u200d\u0301", "e\u200d\u0301"}, {"e\u0301\u0301", "\u00e9\u0301"},
		{"\u212b", "\u00c5"}, {"\u2126", "\u03a9"}, {"\u0340", "\u0300"}, {"\uf900", "\u8c48"}, // replaced by others
		{"\u0958", "\u0915\u093c"}, {"\u0915\u093c", "\u0915\u093c"}, {"\u2adc", "\u2add\u0338"}, // apart also in the normal form
		{"\u1100\u1161\u11a8", "\uac01"}, {"\uac00\u11a8", "\uac01"}, {"\u1100\u1161", "\uac00"}, {"\uac01\u11a8", "\uac01\u11a8"},
		{"\uac00\u11a7", "\uac00\u11a7"}, {"\u1112\u1175\u11c2", "\ud7a3"}, {"\ud7a3", "\ud7a3"}, {"\u1161", "\u1161"},
		{"\u09c7\u09be", "\u09cb"}, {"\U00011099\U000110ba", "\U0001109a"}, {"\U00010041\u0301", "\U00010041\u0301"},
		{"\ufb01", "\ufb01"}, {"\uff21", "\uff21"}, // the same only for who reads
	} {
		if got := NFC(c[0]); got != c[1] {
			t.Errorf("%+q: got %+q, want %+q", c[0], got, c[1])
		}
	}
}

// conformance returns the normal forms of testdata/nfc.txt, each one with the texts that have it.
func conformance(t *testing.T) map[string][]string {
	t.Helper()
	data, err := os.ReadFile("testdata/nfc.txt")
	if err != nil {
		t.Fatal(err)
	}
	read := func(text string) string {
		var out []rune
		for code := range strings.SplitSeq(text, "+") {
			c, err := strconv.ParseInt(code, 16, 32)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, rune(c))
		}
		return string(out)
	}
	forms, texts := map[string][]string{}, 0
	for line := range strings.Lines(string(data)) {
		if line[0] == '#' {
			continue
		}
		form, list, _ := strings.Cut(strings.TrimSuffix(line, "\n"), "=")
		key := read(form)
		forms[key] = nil
		if list == "" {
			continue
		}
		for text := range strings.SplitSeq(list, ",") {
			forms[key] = append(forms[key], read(text))
			texts++
		}
	}
	if len(forms) != 9738 || texts != 5619 {
		t.Fatalf("the file has %d forms and %d texts", len(forms), texts)
	}
	return forms
}

// The conformance test of Unicode, whole: what its file says, and that every other character stays as it is.
func TestNFCConformance(t *testing.T) {
	changed := map[rune]bool{}
	for form, texts := range conformance(t) {
		if got := NFC(form); got != form {
			t.Errorf("%+q: it is a normal form, and became %+q", form, got)
		}
		for _, text := range texts {
			if got := NFC(text); got != form {
				t.Errorf("%+q: got %+q, want %+q", text, got, form)
			}
			if c, size := utf8.DecodeRuneInString(text); size == len(text) {
				changed[c] = true
			}
		}
	}
	if len(changed) != 1120 {
		t.Errorf("%d characters have another form, and Unicode has 1120", len(changed))
	}
	// The Hangul syllables are in the order of their letters.
	syllable := '\uac00'
	for lead := '\u1100'; lead <= '\u1112'; lead++ {
		for vowel := '\u1161'; vowel <= '\u1175'; vowel++ {
			for tail := '\u11a7'; tail <= '\u11c2'; tail++ {
				parts := string([]rune{lead, vowel, tail})
				if tail == '\u11a7' { // none
					parts = string([]rune{lead, vowel})
				}
				if got := NFC(parts); got != string(syllable) {
					t.Errorf("%+q: got %+q, want %+q", parts, got, syllable)
				}
				syllable++
			}
		}
	}
	// Many at a time: nothing joins the end of a line.
	var others []rune
	for c := range rune(unicode.MaxRune + 1) {
		if utf8.ValidRune(c) && !changed[c] {
			others = append(others, c, '\n')
		}
	}
	if len(others) < 2*1_100_000 {
		t.Errorf("%d other characters", len(others)/2)
	}
	for block := range slices.Chunk(others, 1<<12) {
		text := string(block)
		if NFC(text) == text {
			continue
		}
		for _, c := range block {
			if got := NFC(string(c)); got != string(c) {
				t.Errorf("%+q became %+q", c, got)
			}
		}
	}
}

// The name of an account is the same from every keyboard, and stays the same when it is read again.
func TestFoldOfEveryCharacter(t *testing.T) {
	for form, texts := range conformance(t) {
		want := Fold(form)
		for _, text := range append(texts, want) {
			if got := Fold(text); got != want {
				t.Errorf("%+q is kept as %+q, and %+q as %+q", form, want, text, got)
			}
		}
	}
	for c := range rune(unicode.MaxRune + 1) {
		if lower := unicode.ToLower(c); lower != c {
			if name := Fold(string(c)); Fold(name) != name {
				t.Errorf("%+q is kept as %+q, and that as %+q", c, name, Fold(name))
			}
		}
	}
	for _, text := range []string{"\u0130", "I\u0307"} {
		if got := Fold(text); got != "i" {
			t.Errorf("%+q is kept as %+q", text, got)
		}
	}
}

func TestNFCData(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("a line that is wrong was read")
		}
	}()
	readNFC("c0=41+300\nnothing\n")
}

func TestNormalFormOfTheRules(t *testing.T) {
	if got := Fold(" JOA\u0303O "); got != "jo\u00e3o" {
		t.Errorf("Fold: %+q", got)
	}
	// This J has no character of its own with the accent, and the j has.
	if got := Fold("J\u030cana"); got != "\u01f0ana" {
		t.Errorf("Fold: %+q", got)
	}
	if err := Password("\u01f0ana", "I am J\u030cana, again"); !errors.Is(err, ErrPasswordName) {
		t.Errorf("a password with the name in capitals: %v", err)
	}
	apart := strings.Repeat("e\u0301", 64)
	if err := AccountName(apart); err != nil {
		t.Errorf("a name of 64 letters: %v", err)
	}
	if err := AccountName(apart + "e\u0301"); !errors.Is(err, ErrAccountName) {
		t.Errorf("a name of 65 letters: %v", err)
	}
	for text, want := range map[string]error{
		strings.Repeat("e\u0301", 11): ErrPasswordLength, strings.Repeat("e\u0301", 128): nil, "sou o joa\u0303o de novo": ErrPasswordName,
	} {
		if err := Password("jo\u00e3o", text); !errors.Is(err, want) {
			t.Errorf("%+q: got %v, want %v", text, err, want)
		}
	}
}
