package rules

import (
	_ "embed"
	"fmt"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

// nfcData has what the normalization of Unicode 17 needs, from UnicodeData.txt and CompositionExclusions.txt
// (license in nfc.LICENSE.txt), without the Hangul syllables, which are made by rule. In hexadecimal, each line is:
//
//   - c0=41+300: U+00C0 is U+0041 and U+0300, and these two become it;
//   - 340>300: U+0340 is always replaced by what comes after it;
//   - 300-314:230: the combining class of these characters, in decimal. The others have zero.
//
// The normal form of a text whose characters Unicode already has never changes in a later version.
//
//go:embed nfc.txt
var nfcData string

// nfc is nfcData, read.
type nfc struct {
	parts    map[rune][]rune // of a character, as far as they go
	composed map[[2]rune]rune
	class    map[rune]uint8
}

var nfcTables = sync.OnceValue(func() *nfc { return readNFC(nfcData) })

func readNFC(data string) *nfc {
	t := &nfc{parts: map[rune][]rune{}, composed: map[[2]rune]rune{}, class: map[rune]uint8{}}
	for line := range strings.Lines(data) {
		line = strings.TrimSuffix(line, "\n")
		var c, a, b rune
		var class uint8
		if text, replaced, ok := strings.Cut(line, ">"); ok {
			_, err := fmt.Sscanf(text, "%x", &c)
			for part := range strings.SplitSeq(replaced, "+") {
				if err == nil {
					_, err = fmt.Sscanf(part, "%x", &a)
				}
				t.parts[c] = append(t.parts[c], a)
			}
			mustRead(line, err)
		} else if strings.Contains(line, "=") {
			_, err := fmt.Sscanf(line, "%x=%x+%x", &c, &a, &b)
			mustRead(line, err)
			t.parts[c], t.composed[[2]rune{a, b}] = []rune{a, b}, c
		} else {
			_, err := fmt.Sscanf(line, "%x-%x:%d", &a, &b, &class)
			mustRead(line, err)
			for c := a; c <= b; c++ {
				t.class[c] = class
			}
		}
	}
	return t
}

func mustRead(line string, err error) {
	if err != nil {
		panic("nfc.txt: " + line) // it is in the program, and the tests read all of it
	}
}

// The Hangul syllables, and the letters that they are made of (Unicode, section 3.12).
const (
	hangulFirst, hangulLeads, hangulVowels, hangulTails = 0xac00, 0x1100, 0x1161, 0x11a7
	leads, vowels, tails                                = 19, 21, 28
)

// decompose appends the parts of a character that have no parts.
func (t *nfc) decompose(out []rune, c rune) []rune {
	if n := c - hangulFirst; n >= 0 && n < leads*vowels*tails {
		out = append(out, hangulLeads+n/(vowels*tails), hangulVowels+n%(vowels*tails)/tails)
		if tail := n % tails; tail > 0 {
			out = append(out, hangulTails+tail)
		}
		return out
	}
	parts := t.parts[c]
	if parts == nil {
		return append(out, c)
	}
	for _, part := range parts {
		out = t.decompose(out, part)
	}
	return out
}

// compose returns the character that two others make, if there is one.
func (t *nfc) compose(a, b rune) (rune, bool) {
	if l, v := a-hangulLeads, b-hangulVowels; l >= 0 && l < leads && v >= 0 && v < vowels {
		return hangulFirst + (l*vowels+v)*tails, true
	}
	if s, tail := a-hangulFirst, b-hangulTails; s >= 0 && s < leads*vowels*tails && s%tails == 0 && tail > 0 && tail < tails {
		return a + tail, true
	}
	c, ok := t.composed[[2]rune{a, b}]
	return c, ok
}

// NFC returns a text in the normal form C of Unicode: the same letters are then the same bytes, whatever the keyboard or
// the system that they come from. What is not UTF-8 stays as it is.
func NFC(text string) string {
	// Nothing below U+0300 combines with what is before it.
	if strings.IndexFunc(text, func(c rune) bool { return c >= 0x300 }) < 0 || !utf8.ValidString(text) {
		return text
	}
	t := nfcTables()
	var all []rune
	for _, c := range text {
		all = t.decompose(all, c)
	}
	// The marks of each letter go in the order of their classes.
	for i := 0; i < len(all); i++ {
		end := i
		for end < len(all) && t.class[all[end]] > 0 {
			end++
		}
		slices.SortStableFunc(all[i:end], func(a, b rune) int { return int(t.class[a]) - int(t.class[b]) })
		i = end
	}
	// Each character joins the last one of class zero, unless another one between them has its class, or zero.
	out := all[:0]
	start, last := -1, 0 // where that one is, and the class of the one before this
	for _, c := range all {
		class := int(t.class[c])
		if start >= 0 && (start == len(out)-1 || last != 0 && last < class) {
			if joined, ok := t.compose(out[start], c); ok {
				out[start] = joined
				continue
			}
		}
		if out, last = append(out, c), class; class == 0 {
			start = len(out) - 1
		}
	}
	return string(out)
}
