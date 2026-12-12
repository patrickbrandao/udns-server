package config

import (
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// The tests of this file check the rule of D-0053 on invisible characters (task 035):
// a value of a key that is not secret holds none of the invisible format characters
// below, whether it comes from the file, written as it is or as an escape, or from a
// variable. Secrets keep every character. Before the task, U+FEFF and U+200B from a
// variable or an escape were accepted, and "config check" showed a value other than
// the one the operator read.

// invisibleRunes are the invisible format characters of D-0053.
var invisibleRunes = []rune{0xfeff, 0x200b, 0x200c, 0x200d, 0x2060, 0x00ad, 0x180e}

// msgInvisible is the part of errUnsafeText that names them.
const msgInvisible = "an invisible character"

func TestInvisibleRune(t *testing.T) {
	for r := rune(0); r <= utf8.MaxRune; r++ {
		if got, want := invisibleRune(r), slices.Contains(invisibleRunes, r); got != want {
			t.Errorf("invisibleRune(%U) = %v, want %v", r, got, want)
		}
	}
	for _, r := range invisibleRunes {
		if !unsafeText("a"+string(r)+"b") || !unsafeText(string(r)) {
			t.Errorf("unsafeText accepts %U", r)
		}
	}
}

// insertRune returns s with r at the rune position i, counted in runes.
func insertRune(s string, i int, r rune) string {
	rs := []rune(s)
	i = min(i, len(rs))
	return string(rs[:i]) + string(r) + string(rs[i:])
}

// TestInvisibleCharactersRefused writes each invisible character into the valid
// value of every key that is not secret: from a variable, in the file as it is, and in
// the file as an escape. Each one is refused at its key, and the message repeats
// neither the value nor the character.
func TestInvisibleCharactersRefused(t *testing.T) {
	for _, kc := range keyCases {
		f := fieldFor(t, kc.key)
		if f.secret {
			continue
		}
		t.Run(kc.key, func(t *testing.T) {
			for _, r := range invisibleRunes {
				for _, at := range []int{0, len([]rune(kc.envVal)) / 2, len([]rune(kc.envVal))} {
					v := insertRune(kc.envVal, at, r)
					name := strconv.QuoteToASCII(v)
					check := func(form string, err error, where string) {
						t.Helper()
						if err == nil {
							t.Errorf("%s %s: accepted", form, name)
							return
						}
						wantProblem(t, err, where, kc.key, msgInvisible)
						if strings.ContainsRune(err.Error(), r) || strings.Contains(err.Error(), v) {
							t.Errorf("%s %s: the error shows the value: %q", form, name, err.Error())
						}
					}

					e := maps.Clone(kc.extra)
					if e == nil {
						e = env{}
					}
					e[f.env] = v
					_, err := load(t, "", e)
					check("variable", err, f.env)

					// The file, without the variable, in double quotes: as it is and as an
					// escape. U+FEFF as it is stops at the rule of the byte order mark.
					_, err = load(t, yamlFor(kc.key, strconv.QuoteToASCII(v)), maps.Clone(kc.extra))
					check("escape", err, "config.yaml:")
					_, err = load(t, yamlFor(kc.key, `"`+v+`"`), maps.Clone(kc.extra))
					if r == 0xfeff {
						if p := problems(t, err); len(p) != 1 || p[0].Message != errByteOrderMark {
							t.Errorf("U+FEFF as it is in %s: %v", name, err)
						}
						continue
					}
					check("file", err, "config.yaml:")
				}
			}
		})
	}
}

// TestInvisibleCharactersInListItems checks the items of a YAML sequence, which have
// a place of their own, and the escapes of eight hexadecimal digits.
func TestInvisibleCharactersInListItems(t *testing.T) {
	for _, item := range []string{`"10.0.0.1\u200b"`, `"\U0000FEFF10.0.0.1"`, "10.0.0.1\u2060", "'10.0.0.1\u00ad'"} {
		_, err := load(t, "dns:\n  rate_limit_exempt:\n    - 192.0.2.0/24\n    - "+item+"\n", nil)
		problemAt(t, err, "config.yaml:4:7", "dns.rate_limit_exempt", msgInvisible)
	}
	_, err := load(t, "dns:\n  rate_limit_exempt: [192.0.2.0/24, \"10.0.0.1\\u180e\"]\n", nil)
	wantProblem(t, err, "config.yaml:2:", "dns.rate_limit_exempt", msgInvisible)
	_, err = load(t, "admin:\n  username: \"ro\\uFEFFot\"\n  password: '"+testPassword+"'\n", nil)
	problemAt(t, err, "config.yaml:2:3", "admin.username", msgInvisible)
}

// TestInvisibleCharactersInSecrets checks that secrets keep every character, from a
// variable, from the file and from a secret file, and that the rule of the byte order
// mark in secret files did not change.
func TestInvisibleCharactersInSecrets(t *testing.T) {
	for _, r := range invisibleRunes {
		password := insertRune(testPassword, 7, r)
		base := env{"UDNS_ADMIN_USERNAME": "root", "UDNS_SYNC_NEW_GROUP": "true"}

		e := maps.Clone(base)
		e["UDNS_ADMIN_PASSWORD"] = password
		e["UDNS_SYNC_GROUP_SECRET"] = testSecret + string(r)
		c := mustLoad(t, "", e)
		if c.Admin.Password.Reveal() != password || c.Sync.GroupSecret.Reveal() != testSecret+string(r) {
			t.Errorf("%U from a variable: password %q, group secret %q", r, c.Admin.Password.Reveal(), c.Sync.GroupSecret.Reveal())
		}

		c = mustLoad(t, "admin:\n  password: "+strconv.QuoteToASCII(password)+"\n", base)
		if c.Admin.Password.Reveal() != password {
			t.Errorf("%U as an escape: password %q", r, c.Admin.Password.Reveal())
		}

		if r == 0xfeff {
			continue // a U+FEFF inside a secret file is refused, as before: see below
		}
		file := writeFile(t, t.TempDir(), "admin.password", password+"\n", 0o600)
		c = mustLoad(t, "admin:\n  password_file: "+file+"\n", base)
		if c.Admin.Password.Reveal() != password {
			t.Errorf("%U in a secret file: password %q", r, c.Admin.Password.Reveal())
		}
	}
	file := writeFile(t, t.TempDir(), "admin.password", insertRune(testPassword, 7, 0xfeff), 0o600)
	_, err := load(t, "admin:\n  password_file: "+filepath.ToSlash(file)+"\n", env{"UDNS_ADMIN_USERNAME": "root"})
	wantProblem(t, err, "config.yaml:2:", "admin.password", errSecretByteOrderMark)
}

// invisibleBase is a valid configuration as values, each one with its key and
// whether it is secret.
var invisibleBase = []struct {
	key, line, value string
	secret           bool
}{
	{"server.name", "server:\n  name: ", "ns1.example.net", false},
	{"data_dir", "data_dir: ", "\"/srv/udns\"", false},
	{"dns.listen", "dns:\n  listen: ", "\":53\"", false},
	{"dns.rate_limit_exempt", "  rate_limit_exempt:\n    - 192.0.2.0/24\n    - ", "'2001:db8::/32'", false},
	{"log.file.dir", "log:\n  level: info\n  file:\n    dir: ", "logs", false},
	{"admin.username", "admin:\n  username: ", "\"root\"", false},
	{"admin.password", "  password: ", "\"" + testPassword + "\"", true},
	{"sync.group_secret", "sync:\n  new_group: true\n  group_secret: ", testSecret, true},
	{"sync.peers", "  peers: ", "[ns2.example.net:2054, ns3.example.net:2054]", false},
}

// TestInvisibleCharacterMutations writes an invisible character, as it is or as an
// escape inside double quotes, at random places of the values of a valid
// configuration: a value that is not secret is refused at its key, with a single
// problem, and a secret keeps the character.
func TestInvisibleCharacterMutations(t *testing.T) {
	r := &testRand{s: 35}
	for range 400 {
		pick := r.intn(len(invisibleBase))
		ch := invisibleRunes[1+r.intn(len(invisibleRunes)-1)] // U+FEFF as it is has a rule of its own
		var b strings.Builder
		var changed string
		for i, kv := range invisibleBase {
			value := kv.value
			if i == pick {
				// Inside the text of the value: past an opening quote or bracket, before
				// a closing one.
				rs := []rune(value)
				lo, hi := 0, len(rs)
				if strings.ContainsRune("\"'[", rs[0]) {
					lo, hi = 1, len(rs)-1
				}
				at := lo + r.intn(hi-lo+1)
				text := string(ch)
				if rs[0] == '"' && r.intn(2) == 0 {
					text = strconv.QuoteToASCII(string(ch))
					text = text[1 : len(text)-1]
				}
				value = string(rs[:at]) + text + string(rs[at:])
				changed = value
			}
			b.WriteString(kv.line + value + "\n")
		}
		kv := invisibleBase[pick]
		c, err := load(t, b.String(), nil)
		name := strconv.QuoteToASCII(changed)
		if !kv.secret {
			if err == nil {
				t.Errorf("%s in %s: accepted", name, kv.key)
				continue
			}
			if p := problems(t, err); len(p) != 1 || p[0].Key != kv.key || !strings.Contains(p[0].Message, msgInvisible) {
				t.Errorf("%s in %s: %v", name, kv.key, err)
			}
			if strings.ContainsRune(err.Error(), ch) || strings.Contains(err.Error(), testPassword) {
				t.Errorf("%s in %s: the error shows a value: %q", name, kv.key, err.Error())
			}
			continue
		}
		if err != nil {
			t.Errorf("%s in the secret %s: %v", name, kv.key, err)
			continue
		}
		secret := c.Admin.Password.Reveal()
		if kv.key == "sync.group_secret" {
			secret = c.Sync.GroupSecret.Reveal()
		}
		if !strings.ContainsRune(secret, ch) {
			t.Errorf("%s in the secret %s: the character was lost: %q", name, kv.key, secret)
		}
		for _, leak := range unsafeLeaks(c, nil) {
			t.Errorf("%s: %s", name, leak)
		}
	}
}
