package config

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode"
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

// defaultIgnorable reports whether r has the property Default_Ignorable_Code_Point of
// Unicode, as DerivedCoreProperties.txt derives it: Other_Default_Ignorable_Code_Point,
// plus Cf, plus Variation_Selector, minus White_Space, minus U+FFF9 to U+FFFB, minus
// U+13430 to U+13440, minus Prepended_Concatenation_Mark.
func defaultIgnorable(r rune) bool {
	switch {
	case !unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Cf, unicode.Variation_Selector):
		return false
	case unicode.Is(unicode.White_Space, r), r >= 0xfff9 && r <= 0xfffb, r >= 0x13430 && r <= 0x13440,
		unicode.Is(unicode.Prepended_Concatenation_Mark, r):
		return false
	}
	return true
}

// TestInvisibleRune walks every code point: invisibleRune refuses
// Default_Ignorable_Code_Point, and besides it only the format characters that the
// property leaves out, which no value needs (D-0053, task 043). Before the task, only
// seven code points were refused.
func TestInvisibleRune(t *testing.T) {
	var extra []rune
	for r := rune(0); r <= utf8.MaxRune; r++ {
		got := invisibleRune(r)
		switch {
		case defaultIgnorable(r) && !got:
			t.Errorf("invisibleRune(%U) = false for a code point ignorable by default", r)
		case got && !defaultIgnorable(r):
			extra = append(extra, r)
		}
		if got && unicode.Is(unicode.White_Space, r) {
			t.Errorf("invisibleRune(%U) = true for white space", r)
		}
	}
	for _, r := range extra {
		visible := (r >= 0xfff9 && r <= 0xfffb) || (r >= 0x13430 && r <= 0x13440) ||
			unicode.Is(unicode.Prepended_Concatenation_Mark, r)
		if !visible || !unicode.Is(unicode.Cf, r) {
			t.Errorf("invisibleRune(%U) = true, outside Default_Ignorable_Code_Point and its format characters", r)
		}
	}
	if len(extra) == 0 {
		t.Error("invisibleRune leaves out U+FFF9 to U+FFFB and the other format characters")
	}
	// The ones the review found, besides the seven of task 034.
	found := []rune{0x2061, 0x2064, 0xfe00, 0xfe0f, 0xe0100, 0x115f, 0x1160, 0x3164, 0xffa0, 0x034f, 0x17b4, 0x17b5,
		0x180b, 0x180f, 0x206a, 0x206f, 0xfff9, 0xfffb, 0xe0001, 0xe007f}
	for _, r := range append(slices.Clone(invisibleRunes), found...) {
		if !invisibleRune(r) || !unsafeText("a"+string(r)+"b") || !unsafeText(string(r)) {
			t.Errorf("unsafeText accepts %U", r)
		}
	}
	// Out of the rule, by decision: combining marks, look-alike letters and U+2800.
	for _, r := range []rune{0x0301, 0x20dd, 0x0430, 0x2800, 0x3000, 0x00a0, 0xe000} {
		if invisibleRune(r) || unsafeText("a"+string(r)+"b") {
			t.Errorf("unsafeText refuses %U", r)
		}
	}
}

// ignorableRunes returns every code point of the tables of the unicode package that
// D-0053 refuses: Cf, Variation_Selector and Other_Default_Ignorable_Code_Point.
func ignorableRunes() []rune {
	var list []rune
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if unicode.In(r, unicode.Cf, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point) {
			list = append(list, r)
		}
	}
	return list
}

// yamlTree writes a YAML document that sets each dotted key to its YAML value, with the
// keys of a section under a single line of the section.
func yamlTree(values map[string]string) string {
	keys := slices.Sorted(maps.Keys(values))
	var b strings.Builder
	var open []string
	for _, key := range keys {
		parts := strings.Split(key, ".")
		common := 0
		for common < len(open) && common < len(parts)-1 && open[common] == parts[common] {
			common++
		}
		open = open[:common]
		for i := common; i < len(parts)-1; i++ {
			b.WriteString(strings.Repeat("  ", i) + parts[i] + ":\n")
			open = append(open, parts[i])
		}
		b.WriteString(strings.Repeat("  ", len(parts)-1) + parts[len(parts)-1] + ": " + values[key] + "\n")
	}
	return b.String()
}

// TestEveryIgnorableCodePointRefused writes every code point that invisibleRune refuses
// into three values that are not secret, one from a variable, one in the file as it is
// and one in the file as an escape, and into the path of a secret file, from a variable
// or from the file. Each one is refused at its key, without being shown. The keys turn
// with the code points, and each load writes several of them, so that the whole
// property is walked in a few hundred loads (task 043).
func TestEveryIgnorableCodePointRefused(t *testing.T) {
	t.Parallel()
	var plain, secrets []*field
	for i := range fields {
		if fields[i].secret {
			secrets = append(secrets, &fields[i])
		} else {
			plain = append(plain, &fields[i])
		}
	}
	runes := ignorableRunes()
	if len(runes) < 4000 {
		t.Fatalf("%d code points; the tables are not the ones expected", len(runes))
	}
	per := len(secrets) // each code point of a load takes a secret of its own
	if 3*per > len(plain) {
		t.Fatalf("%d keys that are not secret for %d code points a load", len(plain), per)
	}
	// One file, written again for each load: a folder of its own for each one would
	// make the file system, not the loads, the cost of the test.
	path := filepath.Join(t.TempDir(), "config.yaml")
	turn := 0
	for start := 0; start < len(runes); start += per {
		chunk := runes[start:min(start+per, len(runes))]
		e, file := env{}, map[string]string{}
		type placement struct{ key, where string }
		var want []placement
		for k, r := range chunk {
			text := "/x" + string(r) + "y"
			escape := strconv.QuoteToASCII(text)
			pick := func(n int) *field { return plain[(turn+3*k+n)%len(plain)] }
			fromEnv, raw, escaped := pick(0), pick(1), pick(2)
			e[fromEnv.env] = text
			want = append(want, placement{fromEnv.key, fromEnv.env})
			file[raw.key] = `"` + text + `"`
			if r == 0xfeff { // as it is, U+FEFF stops at the rule of the byte order mark
				file[raw.key] = escape
			}
			want = append(want, placement{raw.key, "config.yaml:"})
			file[escaped.key] = escape
			want = append(want, placement{escaped.key, "config.yaml:"})
			s := secrets[k]
			if (turn+k)%2 == 0 {
				e[s.env+envFileSuffix] = text
				want = append(want, placement{s.key, s.env + envFileSuffix})
			} else {
				file[s.key+fileSuffix] = escape
				want = append(want, placement{s.key, "config.yaml:"})
			}
		}
		turn++
		if err := os.WriteFile(path, []byte(yamlTree(file)), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := Load(e.options(path))
		if err == nil {
			t.Fatalf("code points %U: accepted", chunk)
		}
		got := problems(t, err)
		if len(got) != len(want) {
			t.Errorf("code points %U: %d problems, want %d: %v", chunk, len(got), len(want), err)
		}
		for _, w := range want {
			if !slices.ContainsFunc(got, func(p Problem) bool {
				return p.Key == w.key && strings.Contains(p.Where, w.where) && strings.Contains(p.Message, msgInvisible)
			}) {
				t.Errorf("code points %U: no problem at %s for %s in %v", chunk, w.where, w.key, err)
			}
		}
		for _, r := range chunk {
			if strings.ContainsRune(err.Error(), r) || strings.Contains(err.Error(), "/x") {
				t.Errorf("code points %U: the error shows a value: %q", chunk, err.Error())
			}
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

// TestSecretFilePathRefused reproduces the review of task 035: the path of a secret
// file with ZWJ was accepted, while the same path was refused in every key that is not
// secret. The path of a secret file is not a secret, and follows that rule, without
// being shown; the content of the secret file is still out of it.
func TestSecretFilePathRefused(t *testing.T) {
	dir := t.TempDir()
	base := env{"UDNS_ADMIN_USERNAME": "root", "UDNS_SYNC_NEW_GROUP": "true"}
	for _, r := range []rune{0x200d, 0x200c, 0x00ad, 0x2061, 0xfe0f, 0xe0001, 0x202e, 0x2066, '\n', '\t', 0x1b} {
		// The file exists: before the task, it was read.
		path := writeFile(t, dir, "QQ"+string(r)+"ZZ", testPassword+"\n", 0o600)
		name := strconv.QuoteToASCII(path)

		e := maps.Clone(base)
		e["UDNS_ADMIN_PASSWORD_FILE"] = path
		_, fromEnv := load(t, "", e)
		if p := problems(t, fromEnv); len(p) != 1 {
			t.Errorf("%s from a variable: %v", name, fromEnv)
		}
		problemAt(t, fromEnv, "UDNS_ADMIN_PASSWORD_FILE", "admin.password",
			"the path of the secret file named by UDNS_ADMIN_PASSWORD_FILE "+errUnsafePath)

		_, fromFile := load(t, "admin:\n  password_file: "+strconv.QuoteToASCII(path)+"\n", maps.Clone(base))
		problemAt(t, fromFile, "config.yaml:2:3", "admin.password",
			"the path of the secret file named by admin.password_file "+errUnsafePath)

		_, relative := load(t, "sync:\n  new_group: true\n  group_secret_file: "+strconv.QuoteToASCII("QQ"+string(r)+"ZZ")+"\n", nil)
		problemAt(t, relative, "config.yaml:3:3", "sync.group_secret", "named by sync.group_secret_file "+errUnsafePath)

		for _, err := range []error{fromEnv, fromFile, relative} {
			if out := err.Error(); strings.ContainsRune(out, r) || strings.Contains(out, "QQ") {
				t.Errorf("%s: the error shows the path: %q", name, out)
			}
		}
	}
	// A plain path is read as before.
	path := writeFile(t, dir, "password", testPassword+"\n", 0o600)
	e := maps.Clone(base)
	e["UDNS_ADMIN_PASSWORD_FILE"] = path
	if c := mustLoad(t, "", e); c.Admin.Password.Reveal() != testPassword {
		t.Errorf("password %q", c.Admin.Password.Reveal())
	}
}

// TestSecretFilePathAsGiven reproduces the review of task 043: the path of a secret file
// is checked as given, but no test told it from the path resolved against the folder of
// the configuration file, and a check of the resolved path only passed every test. A
// relative path such as "a<ZWJ>/../pw" resolves to "pw", which has no hidden character
// left: it is still refused, by key and by variable (task 047).
func TestSecretFilePathAsGiven(t *testing.T) {
	for _, r := range []rune{0x200d, 0x200c, 0x00ad, 0x2060, 0xfe0f, 0x202e, '\n', 0x1b} {
		for _, given := range []string{"a" + string(r) + "/../pw", string(r) + "/../pw", "./" + string(r) + "/../pw", "a/" + string(r) + "/../../pw"} {
			name := strconv.QuoteToASCII(given)
			dir := t.TempDir()
			// The file that the path resolves to exists, and holds a valid secret: a check
			// of the resolved path alone reads it, and accepts the configuration.
			writeFile(t, dir, "pw", testSecret+"\n", 0o600)
			cfg := filepath.Join(dir, "config.yaml")
			for _, tt := range []struct{ yaml, where, key, form string }{
				{"admin:\n  username: root\n  password_file: " + strconv.QuoteToASCII(given) + "\n", "config.yaml:3:3",
					"admin.password", "admin.password_file"},
				{"sync:\n  new_group: true\n  group_secret_file: " + strconv.QuoteToASCII(given) + "\n", "config.yaml:3:3",
					"sync.group_secret", "sync.group_secret_file"},
			} {
				writeFile(t, dir, "config.yaml", tt.yaml, 0o600)
				_, err := Load(env{}.options(cfg))
				if p := problems(t, err); len(p) != 1 {
					t.Errorf("%s in %s: %v", name, tt.form, err)
					continue
				}
				problemAt(t, err, tt.where, tt.key, "the path of the secret file named by "+tt.form+" "+errUnsafePath)
				if strings.ContainsRune(err.Error(), r) || strings.Contains(err.Error(), "/../") {
					t.Errorf("%s in %s: the error shows the path: %q", name, tt.form, err)
				}
			}
			// By variable, the path is used as given; its folders exist, so that it could be
			// opened.
			if err := os.MkdirAll(filepath.Join(dir, "a", string(r), "x"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(dir, string(r)), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(dir, "a"+string(r)), 0o700); err != nil {
				t.Fatal(err)
			}
			e := env{"UDNS_ADMIN_USERNAME": "root", "UDNS_ADMIN_PASSWORD_FILE": dir + "/" + given}
			_, fromEnv := load(t, "", e)
			problemAt(t, fromEnv, "UDNS_ADMIN_PASSWORD_FILE", "admin.password",
				"the path of the secret file named by UDNS_ADMIN_PASSWORD_FILE "+errUnsafePath)
		}
	}
	// The same paths without the character resolve to the same file, which is read.
	dir := t.TempDir()
	writeFile(t, dir, "pw", testSecret+"\n", 0o600)
	cfg := writeFile(t, dir, "config.yaml", "admin:\n  username: root\n  password_file: a/../pw\n"+
		"sync:\n  new_group: true\n  group_secret_file: ./x/../pw\n", 0o600)
	c, err := Load(env{}.options(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if c.Admin.Password.Reveal() != testSecret || c.Sync.GroupSecret.Reveal() != testSecret {
		t.Error("the secret file was not read through its resolved path")
	}
}
