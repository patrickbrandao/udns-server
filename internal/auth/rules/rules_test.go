package rules

import (
	"errors"
	"strings"
	"testing"
)

func TestPassword(t *testing.T) {
	for _, c := range []struct {
		want      error
		passwords []string
	}{
		{ErrPasswordLength, []string{"", "12345678901", strings.Repeat("é", 11), strings.Repeat("é", 129)}},
		{ErrPasswordName, []string{"the bob of the house", "The BOB of the house"}},
		{ErrPasswordCommon, []string{"qwerty123456", "QWERTY123456", "1q2w3e4r5t6y"}},
		{nil, []string{strings.Repeat("é", 12), strings.Repeat("\U0001f511", 128), "qwerty1234567890 and more"}},
	} {
		for _, password := range c.passwords {
			if err := Password(" Bob", password); !errors.Is(err, c.want) {
				t.Errorf("%q: got %v, want %v", password, err, c.want)
			}
		}
	}
	lines := strings.Split(strings.TrimSuffix(commonPasswords, "\n"), "\n")
	for _, password := range []string{lines[0], lines[len(lines)-1]} {
		if err := Password("bob", password); !errors.Is(err, ErrPasswordCommon) {
			t.Errorf("%q: got %v", password, err)
		}
	}
	for _, line := range lines {
		if len([]rune(line)) < MinPassword || line != strings.ToLower(line) {
			t.Fatalf("the list has %q, that would never be found", line)
		}
	}
}

func TestAccountName(t *testing.T) {
	for _, name := range []string{"a", "alice", "Alice", "0", "ana.maria_2-x@example.com+dns", "joão", "joão", "用户", strings.Repeat("é", 64)} {
		if err := AccountName(name); err != nil {
			t.Errorf("%q: %v", name, err)
		}
	}
	for _, name := range []string{"", " a", "a b", "a/b", "a:b", ".a", "-a", "@a", "̃a", "a\x00", "a\u200db", "aㅤ", "\xff", "a\xff",
		strings.Repeat("a", 65)} {
		if err := AccountName(name); !errors.Is(err, ErrAccountName) {
			t.Errorf("%q: got %v", name, err)
		}
	}
	if got := Fold(" Alice "); got != "alice" {
		t.Errorf("Fold: %q", got)
	}
}
