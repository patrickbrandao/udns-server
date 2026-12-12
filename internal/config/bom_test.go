package config

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"go.yaml.in/yaml/v4"
)

// The tests of this file check the rule of D-0053 on byte order marks (task 034): a
// text file read by the configuration may start with a single UTF-8 byte order mark,
// which is dropped; any other U+FEFF stops the load, with a message that gives where
// it is and never repeats the text. With two marks at the start, the YAML reader
// dropped the first character of each line of the start of the file: comments became
// keys, and the lines of the YAML reader no longer matched those of fileText. The
// tests that use only Load also ran against the code before the task, and failed.

const bom = "\ufeff"

// testRand is a small generator of repeatable test data: the same seed gives the same
// inputs on every run.
// The multiplication of int wraps around in Go, as the generator wants.
type testRand struct{ s int }

func (r *testRand) intn(n int) int {
	r.s = r.s*6364136223846793005 + 1442695040888963407
	return ((r.s >> 33) & (1<<30 - 1)) % n
}

func (r *testRand) pick(list []string) string {
	return list[r.intn(len(list))]
}

// yamlBreaks are the line breaks that YAML reads.
var yamlBreaks = []string{"\n", "\r\n", "\r", "\u0085", "\u2028", "\u2029"}

// refPlace returns the line and the column, both counted from 1 and the column in
// characters, of offset i of text, counting lines as YAML does. It is written apart
// from fileText, to check it.
func refPlace(text []byte, i int) (line, col int) {
	p := refPlaces(text[:i])
	return p[i][0], p[i][1]
}

// refPlaces returns the line and the column of every offset of text, and of its end,
// as refPlace does; an offset inside a character or a line end gets the place of its
// start.
func refPlaces(text []byte) [][2]int {
	places := make([][2]int, len(text)+1)
	line, col := 1, 1
	s := string(text)
	for j := 0; j < len(s); {
		n := 0
		switch {
		case strings.HasPrefix(s[j:], "\r\n"):
			n = 2
		case s[j] == '\r' || s[j] == '\n':
			n = 1
		case strings.HasPrefix(s[j:], "\u0085"):
			n = 2
		case strings.HasPrefix(s[j:], "\u2028"), strings.HasPrefix(s[j:], "\u2029"):
			n = 3
		}
		if n == 0 {
			_, n = utf8.DecodeRuneInString(s[j:])
		}
		for k := j; k < j+n && k < len(s); k++ {
			places[k] = [2]int{line, col}
		}
		if n > 0 && (s[j] == '\r' || s[j] == '\n' || strings.HasPrefix(s[j:], "\u0085") ||
			strings.HasPrefix(s[j:], "\u2028") || strings.HasPrefix(s[j:], "\u2029")) {
			line, col = line+1, 1
		} else {
			col++
		}
		j += n
	}
	places[len(s)] = [2]int{line, col}
	return places
}

// bomProblem fails unless err refuses the configuration file for a byte order mark,
// as its only problem, at line and column.
func bomProblem(t *testing.T, name string, err error, line, col int) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: accepted", name)
		return
	}
	where := "config.yaml:" + strconv.Itoa(line) + ":" + strconv.Itoa(col)
	p := problems(t, err)
	if len(p) != 1 || !strings.HasSuffix(p[0].Where, "/"+where) || p[0].Key != "" || p[0].Message != errByteOrderMark {
		t.Errorf("%s: want only the byte order mark at %s, got:\n%v", name, where, err)
	}
}

// TestReviewedByteOrderMarks holds the inputs of the review of task 030: each file
// starts with two byte order marks. The first was valid, with the commented lines as
// configuration, the administrator and its password among them; the second was valid,
// with the password in the value of log.file.dir; the others were refused at a wrong
// place, or named a key without its first letter.
func TestReviewedByteOrderMarks(t *testing.T) {
	const m = leakBody
	for _, tt := range []struct{ name, yaml string }{
		{"comments read as keys", bom + bom + "data_dir: /srv/a\n#log:\n#  level: debug\n#admin:\n#  username: root\n" +
			"#  password: " + testPassword + "\n#sync:\n#  new_group: true\n"},
		{"comments read as keys, with the marker", bom + bom + "data_dir: /srv/a\n#admin:\n#  username: root\n" +
			"#  password: " + m + "\n#sync:\n#  new_group: true\n"},
		{"a value that swallows the password", bom + bom + "log:\n\n  file: #\"\"\n    dir: \"logs\nadmin:\n" +
			"  username: root\n  password: " + m + "\"\n"},
		{"a problem at a wrong place", bom + bom + "data_dir: /srv/a\nlog:\n  level: loud\n"},
		{"a key without its first letter", bom + bom + "xlog:\n  level: debug\n"},
	} {
		for _, br := range []string{"\n", "\r\n"} {
			text := strings.ReplaceAll(tt.yaml, "\n", br)
			c, err := load(t, text, nil)
			for _, leak := range markerLeaks(c, err) {
				t.Errorf("%s: %s", tt.name, leak)
			}
			if err != nil && strings.Contains(err.Error(), testPassword) {
				t.Errorf("%s: the error shows the password: %v", tt.name, err)
			}
			if err == nil {
				for _, e := range c.Entries() {
					if e.Source != "default" {
						t.Errorf("%s: accepted, %s = %q from %s", tt.name, e.Key, e.Value, e.Source)
					}
				}
			}
			bomProblem(t, tt.name, err, 1, 1)
		}
	}

	// With a single mark, the same files are read as written: the comments stay
	// comments, and the problem is where it is.
	c := mustLoad(t, bom+"data_dir: /srv/a\n#admin:\n#  username: root\n#  password: "+testPassword+"\n", nil)
	if c.Admin.Username != "" || c.Admin.Password.Reveal() != "" || c.DataDir != "/srv/a" {
		t.Errorf("single mark: username %q, data_dir %q", c.Admin.Username, c.DataDir)
	}
	if got := source(t, c, "data_dir"); !strings.HasSuffix(got, "config.yaml:1:1") {
		t.Errorf("single mark: source of data_dir = %q", got)
	}
	_, err := load(t, bom+"data_dir: /srv/a\nlog:\n  level: loud\n", nil)
	problemAt(t, err, "config.yaml:3:3", "log.level", "unknown log level")
	_, err = load(t, bom+"log:\n\n  file: #\"\"\n    dir: \"logs\nadmin:\n  username: root\n  password: "+leakBody+"\"\n", nil)
	problemAt(t, err, "config.yaml:4:10", "log.file.dir", "the value spans more than one line of the file")
}

// Every U+FEFF other than a single one at the start stops the load, wherever it is,
// and the problem gives its line and column, counted without the mark at the start.
func TestStrayByteOrderMarks(t *testing.T) {
	const m = leakBody
	for _, tt := range []struct {
		name, yaml string
		line, col  int
	}{
		{"two at the start", bom + bom + "log:\n  level: debug\n", 1, 1},
		{"three at the start", bom + bom + bom + "log:\n  level: debug\n", 1, 1},
		{"one, not at the start", "log:\n" + bom + "  level: debug\n", 2, 1},
		{"after blanks", "  " + bom + "log:\n  level: debug\n", 1, 3},
		{"after blanks, after the mark", bom + "  " + bom + "log:\n  level: debug\n", 1, 3},
		{"after a line break", "\n" + bom + "log:\n  level: debug\n", 2, 1},
		{"in the middle of a line", "log:\n  lev" + bom + "el: debug\n", 2, 6},
		{"after a key", "log:\n  level:" + bom + " debug\n", 2, 9},
		{"in a comment", "log:\n  level: debug # é" + bom + "\n", 2, 19},
		{"in a comment at the start of a line", bom + "# " + bom + "\nlog:\n  level: debug\n", 1, 3},
		{"in a plain value", "log:\n  file:\n    dir: /srv/" + bom + "logs\n", 3, 15},
		{"in a double-quoted value", "admin:\n  password: \"" + m + bom + "\"\n", 2, 47},
		{"in a single-quoted value", "admin:\n  password: '" + bom + m + "'\n", 2, 14},
		{"after ---", "---\n" + bom + "log:\n  level: debug\n", 2, 1},
		{"after --- on its line", "--- " + bom + "\nlog:\n  level: debug\n", 1, 5},
		{"after ...", "log:\n  level: debug\n...\n" + bom, 4, 1},
		{"at the end", "log:\n  level: debug\n" + bom, 3, 1},
		{"after CR LF", "log:\r\n  level: debug\r\n" + bom + "\r\n", 3, 1},
		{"after CR", "log:\r  level: debug\r" + bom, 3, 1},
		{"after NEL", "log:\n  level: debug\u0085" + bom, 3, 1},
		{"after LS", "log:\n  level: debug\u2028" + bom, 3, 1},
		{"after a character of four bytes", "log:\n  level: debug # 😀😀" + bom + "\n", 2, 20},
		{"a file of only marks", bom + bom, 1, 1},
		{"a mark and a line break", bom + "\n" + bom, 2, 1},
	} {
		c, err := load(t, tt.yaml, nil)
		for _, leak := range markerLeaks(c, err) {
			t.Errorf("%s: %s", tt.name, leak)
		}
		bomProblem(t, tt.name, err, tt.line, tt.col)
	}
	// The mark at the start alone is no problem, in an empty file too.
	for _, text := range []string{bom, bom + "\n", bom + "# comment\n", bom + "---\nlog:\n  level: debug\n"} {
		if _, err := load(t, text, nil); err != nil {
			t.Errorf("%q: %v", text, err)
		}
	}
	// A mark before the byte order mark of UTF-16 does not make YAML read UTF-16.
	_, err := load(t, bom+"\xff\xfe"+"l\x00o\x00g\x00", nil)
	problemAt(t, err, "config.yaml", "", errWideText)
}

// A secret file follows the same rule: a single mark at its start is dropped, any
// other U+FEFF is refused, and the message names the key or the variable, without
// the content nor the column.
func TestSecretFileByteOrderMarks(t *testing.T) {
	dir := t.TempDir()
	const msg = "holds a byte order mark (U+FEFF, an invisible character) other than a single one at its very start"
	for _, content := range []string{bom + testSecret, bom + testSecret + "\n", bom + testSecret + "\r\n"} {
		p := writeFile(t, dir, "secret", content, 0o600)
		if c := mustLoad(t, "", env{"UDNS_SYNC_GROUP_SECRET_FILE": p}); c.Sync.GroupSecret.Reveal() != testSecret {
			t.Errorf("%q: secret = %q", content, c.Sync.GroupSecret.Reveal())
		}
		c := mustLoad(t, "sync:\n  group_secret_file: "+p+"\n", nil)
		if c.Sync.GroupSecret.Reveal() != testSecret {
			t.Errorf("%q in the file: secret = %q", content, c.Sync.GroupSecret.Reveal())
		}
	}
	p := writeFile(t, dir, "secret", bom+"\n", 0o600)
	_, err := load(t, "", env{"UDNS_SYNC_GROUP_SECRET_FILE": p})
	wantProblem(t, err, "UDNS_SYNC_GROUP_SECRET_FILE", "sync.group_secret", "is empty")

	for _, content := range []string{
		bom + bom + testSecret, bom + bom + bom + testSecret + "\n", testSecret[:20] + bom + testSecret[20:],
		testSecret + bom, testSecret + bom + "\n", " " + bom + testSecret, bom + " " + bom + testSecret,
		bom + bom, bom + testSecret + "\n" + bom,
	} {
		p := writeFile(t, dir, "secret", content, 0o600)
		_, err := load(t, "", env{"UDNS_SYNC_GROUP_SECRET_FILE": p})
		wantProblem(t, err, "UDNS_SYNC_GROUP_SECRET_FILE", "sync.group_secret", msg)
		c, err2 := load(t, "sync:\n  group_secret_file: "+p+"\n", nil)
		problemAt(t, err2, "config.yaml:2:3", "sync.group_secret", "the secret file named by sync.group_secret_file "+msg)
		for _, e := range []error{err, err2} {
			if e != nil && (strings.Contains(e.Error(), testSecret[:8]) || strings.Contains(e.Error(), testSecret[24:])) {
				t.Errorf("%q: the error shows the secret: %v", content, e)
			}
		}
		for _, leak := range unsafeLeaks(c, err2) {
			t.Errorf("%q: %s", content, leak)
		}
	}
}

// The configurations of deploy/ stay valid, and give the same keys, with and without
// a single mark at the start, with LF and with CR LF line ends. With two marks they
// are refused.
func TestDeployConfigsWithByteOrderMark(t *testing.T) {
	for path, profile := range map[string]Profile{
		filepath.Join("..", "..", "deploy", "examples", "config.yaml"): ProfileHost,
		filepath.Join("..", "..", "deploy", "dev", "config.yaml"):      ProfileContainer,
	} {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		var lines []string
		for sc := bufio.NewScanner(f); sc.Scan(); {
			if strings.Contains(sc.Text(), bom) || strings.Contains(sc.Text(), "\r") {
				t.Fatalf("%s already holds a mark or a CR", path)
			}
			lines = append(lines, sc.Text())
		}
		_ = f.Close()
		o := env{}.options(path)
		o.Profile = profile
		want, err := Load(o)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		dir := t.TempDir()
		for _, start := range []string{"", bom} {
			for _, br := range []string{"\n", "\r\n"} {
				name := strconv.Quote(start + br)
				o.Path = writeFile(t, dir, "config.yaml", start+strings.Join(lines, br)+br, 0o600)
				got, err := Load(o)
				if err != nil {
					t.Errorf("%s %s: %v", path, name, err)
					continue
				}
				for i, e := range want.Entries() {
					g := got.Entries()[i]
					if g.Value != e.Value || strings.TrimPrefix(g.Source, "file "+o.Path) != strings.TrimPrefix(e.Source, "file "+path) {
						t.Errorf("%s %s: %s = %q from %q, want %q from %q", path, name, e.Key, g.Value, g.Source, e.Value, e.Source)
					}
				}
				if len(got.Warnings()) != len(want.Warnings()) {
					t.Errorf("%s %s: warnings %q, want %q", path, name, got.Warnings(), want.Warnings())
				}
				o.Path = writeFile(t, dir, "config.yaml", bom+bom+strings.Join(lines, br)+br, 0o600)
				_, err = Load(o)
				if p := problems(t, err); len(p) != 1 || p[0].Message != errByteOrderMark || !strings.HasSuffix(p[0].Where, ":1:1") {
					t.Errorf("%s with two marks %s: %v", path, name, err)
				}
			}
		}
	}
}

// bomBase is a valid configuration, with a commented line that holds the marker and
// the password of the administrator in a value.
func bomBase(br string) string {
	text := "# udns-server\nserver:\n  name: ns1.example.net\ndata_dir: /srv/udns\ndns:\n  listen: \":53\"\n" +
		"  rate_limit_exempt:\n    - 192.0.2.0/24\n    - \"2001:db8::/32\"\nlog:\n  level: info\n  file:\n" +
		"    dir: logs # é\n#  password: " + leakBody + "\nadmin:\n  username: root\n  password: '" + testPassword +
		"'\nsync:\n  new_group: true\n  group_secret: " + testSecret + "\n  peers: [ns2.example.net:2054,\n    ns3.example.net:2054]\n"
	return strings.ReplaceAll(text, "\n", br)
}

// TestByteOrderMarkMutations writes the U+FEFF into a valid configuration at
// random places, from one to four times, in every kind of line end: it is never
// accepted, unless it is a single one at the start, which changes nothing. The
// problem gives the place of the first other one, and never the text.
func TestByteOrderMarkMutations(t *testing.T) {
	r := &testRand{s: 34}
	path := filepath.Join(t.TempDir(), "config.yaml")
	for _, br := range yamlBreaks {
		base := bomBase(br)
		if err := os.WriteFile(path, []byte(base), 0o600); err != nil {
			t.Fatal(err)
		}
		want, err := Load(env{}.options(path))
		if err != nil {
			t.Fatalf("%q: %v", br, err)
		}
		for range 150 {
			text := base
			for n := 1 + r.intn(4); n > 0; n-- {
				i := 0
				if r.intn(4) > 0 {
					i = r.intn(len(text) + 1)
					for i < len(text) && !utf8.RuneStart(text[i]) {
						i++
					}
				}
				text = text[:i] + bom + text[i:]
			}
			if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
			c, err := Load(env{}.options(path))
			name := strconv.Quote(text)
			for _, leak := range markerLeaks(c, err) {
				t.Errorf("%s: %s", name, leak)
			}
			if err != nil && strings.Contains(err.Error(), testPassword) {
				t.Errorf("%s: the error shows the password", name)
			}
			rest := strings.TrimPrefix(text, bom)
			stray := strings.Index(rest, bom)
			if stray < 0 {
				if err != nil {
					t.Errorf("%s: %v", name, err)
					continue
				}
				for i, e := range want.Entries() {
					if g := c.Entries()[i]; g.Value != e.Value || g.Source != e.Source {
						t.Errorf("%s: %s = %q from %q, want %q from %q", name, e.Key, g.Value, g.Source, e.Value, e.Source)
					}
				}
				continue
			}
			line, col := refPlace([]byte(rest), stray)
			bomProblem(t, name, err, line, col)
		}
	}
}

// nodeStart returns the characters that the node n may start with in the file, or ""
// when that cannot be told: an empty plain value has no text. A mapping may also start
// with its first key.
func nodeStart(n *yaml.Node) string {
	// Any node may follow a tag; the tag "!" leaves no mark in the node.
	set := "!"
	if n.Anchor != "" {
		set += "&"
	}
	switch n.Kind {
	case yaml.AliasNode:
		return "*"
	case yaml.SequenceNode:
		if n.Style&yaml.FlowStyle != 0 {
			return set + "["
		}
		return set + "-"
	case yaml.MappingNode:
		if n.Style&yaml.FlowStyle != 0 {
			set += "{"
		}
		return set + "?"
	case yaml.ScalarNode:
		switch n.Style &^ yaml.TaggedStyle {
		case yaml.DoubleQuotedStyle:
			return set + "\""
		case yaml.SingleQuotedStyle:
			return set + "'"
		case yaml.LiteralStyle:
			return set + "|"
		case yaml.FoldedStyle:
			return set + ">"
		}
		if n.Value == "" {
			return ""
		}
		r, _ := utf8.DecodeRuneInString(n.Value)
		return set + string(r)
	}
	return ""
}

// randomYAML writes a YAML text of nested mappings, sequences, comments and blank
// lines, with every kind of line end, keys and values of every style, characters of
// one to four bytes and tabs, from parts mappings at the top level. Then, in a third
// of the texts, it inserts a piece of
// YAML syntax at a random place. Most texts are valid YAML, the others are not.
func randomYAML(r *testRand, parts int) string {
	g := &yamlGen{r: r}
	switch r.intn(6) {
	case 0:
		g.line("---")
	case 1:
		g.line("%YAML 1.1")
		g.line("---")
	}
	for range parts {
		g.mapping("", 0)
	}
	if r.intn(6) == 0 {
		g.line(r.pick([]string{"...", "... # c", "---", "--- x", "...\n# c"}))
	}
	text := g.b.String()
	pieces := []string{
		":", ": ", " ", "\t", "- ", "#", "\"", "'", "[", "]", "{", "}", ",", "é", "€", "😀", "!!str ", "&a ", "*a",
		"|", ">", "---", "...", "%YAML 1.1\n", "? ", "\\", "\u00a0", "\r", "\u0085", "\u2028",
	}
	if r.intn(3) == 0 {
		i := r.intn(len(text) + 1)
		for i < len(text) && !utf8.RuneStart(text[i]) {
			i++
		}
		text = text[:i] + r.pick(pieces) + text[i:]
	}
	return text
}

// yamlGen builds the text of randomYAML.
type yamlGen struct {
	r    *testRand
	b    strings.Builder
	keys int
}

// line writes one line, with a random line end, and sometimes a comment or a blank
// line after it.
func (g *yamlGen) line(text string) {
	g.b.WriteString(text + g.r.pick(yamlBreaks))
	switch g.r.intn(8) {
	case 0:
		g.b.WriteString(strings.Repeat(" ", g.r.intn(5)) + "# c é😀" + g.r.pick(yamlBreaks))
	case 1:
		g.b.WriteString(strings.Repeat(" ", g.r.intn(3)) + g.r.pick(yamlBreaks))
	}
}

// key returns a new key, in one of the styles of YAML.
func (g *yamlGen) key() string {
	g.keys++
	n := strconv.Itoa(g.keys)
	return g.r.pick([]string{
		"a" + n, "é" + n, "日本" + n, "k😀" + n, "\"q k" + n + "\"", "'s k" + n + "'", "&n" + n + " a" + n,
		"!!str b" + n, "\"é\\t" + n + "\"",
	})
}

// value returns a scalar, or a flow collection, of one line, or rarely of several,
// whose next lines are indented more than indent.
func (g *yamlGen) value(indent string) string {
	more := "\n" + indent + "    "
	return g.r.pick([]string{
		"x", "1", "! v", "é x", "😀 y", "a\tb", "\"q é\"", "'s''t'", "[a, é]", "{a: b}", "&v v", "!!str v", "~",
		"\"a\\\"b\"", "x # c", "'😀'", "\"\\u00e9\"", "[a, {b: c}]", "{a: [b, c]}", "[]", "{}", "\"\"", "''",
		"\"two" + more + "lines\"", "plain" + more + "more", "|" + more + "block", ">-" + more + "folded",
	})
}

// mapping writes a block mapping with its keys at indent.
func (g *yamlGen) mapping(indent string, depth int) {
	for range 1 + g.r.intn(4) {
		k := g.key()
		switch c := g.r.intn(6); {
		case c < 3 || depth > 2:
			g.line(indent + k + ": " + g.value(indent))
		case c == 3:
			g.line(indent + k + ":")
			g.mapping(indent+"  ", depth+1)
		case c == 4:
			g.line(indent + k + ":")
			g.sequence(indent+g.r.pick([]string{"", "  "}), depth+1)
		default:
			g.line(indent + k + ":" + g.r.pick([]string{"", " ", " # c"}))
		}
	}
}

// sequence writes a block sequence with its "-" at indent.
func (g *yamlGen) sequence(indent string, depth int) {
	for range 1 + g.r.intn(3) {
		switch c := g.r.intn(4); {
		case c < 2 || depth > 2:
			g.line(indent + "-" + g.r.pick([]string{" ", "  ", "\t"}) + g.value(indent))
		case c == 2:
			g.line(indent + "- " + g.key() + ": " + g.value(indent))
		default:
			g.line(indent + "-")
			g.mapping(indent+"  ", depth+1)
		}
	}
}

// TestYAMLAndFileTextAgree is a differential test of the lines and the columns: for
// random texts, some with U+FEFF at random places, every node that the YAML reader
// finds must start, at the line and column it gives, with the character it is read
// from, in fileText and in refPlace. A text with a U+FEFF left after
// dropByteOrderMark never reaches the YAML reader: Load refuses it, at the place of
// that U+FEFF. Any difference between the text that the YAML reader reads and the one
// that fileText checks shows here as a node at a wrong place.
func TestYAMLAndFileTextAgree(t *testing.T) {
	r := &testRand{s: 2026}
	path := filepath.Join(t.TempDir(), "config.yaml")
	nodes, docs, long, refused := 0, 0, 0, 0
	for i := range 6000 {
		// The last texts are long, so that the YAML reader fills its buffer many times,
		// and a line end may fall across two fillings.
		parts := 1
		if i >= 5940 {
			parts = 50 + r.intn(100)
		}
		text := randomYAML(r, parts)
		if r.intn(3) == 0 {
			for n := 1 + r.intn(3); n > 0; n-- {
				i := 0
				if r.intn(3) > 0 {
					i = r.intn(len(text) + 1)
					for i < len(text) && !utf8.RuneStart(text[i]) {
						i++
					}
				}
				text = text[:i] + bom + text[i:]
			}
		}
		data, stray := dropByteOrderMark([]byte(text))
		if stray >= 0 {
			refused++
			if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(env{}.options(path))
			line, col := refPlace(data, stray)
			bomProblem(t, strconv.Quote(text), err, line, col)
			continue
		}
		var doc yaml.Node
		if yaml.Load(data, &doc) != nil {
			continue
		}
		docs++
		if parts > 1 {
			long++
		}
		s := newFileText(data)
		places := refPlaces(data)
		var walk func(n *yaml.Node)
		walk = func(n *yaml.Node) {
			for _, c := range n.Content {
				walk(c)
			}
			want := nodeStart(n)
			if n.Kind == yaml.DocumentNode || want == "" {
				// An empty value at the end of a text without a final line break is put on
				// a line after the last one by the YAML reader; it has no text to check.
				return
			}
			nodes++
			i := s.offset(n.Line, n.Column)
			if i < 0 {
				t.Errorf("%q: node %q at %d:%d is not in fileText", text, n.Value, n.Line, n.Column)
				return
			}
			if p := places[i]; p[0] != n.Line || p[1] != n.Column {
				t.Errorf("%q: node at %d:%d is at %d:%d for refPlace", text, n.Line, n.Column, p[0], p[1])
			}
			if n.Kind == yaml.MappingNode && len(n.Content) > 0 && i == s.offset(n.Content[0].Line, n.Content[0].Column) {
				return
			}
			if got, _ := utf8.DecodeRune(data[i:]); !strings.ContainsRune(want, got) {
				t.Errorf("%q: node %q (kind %d, style %d) at %d:%d starts with %q, want one of %q", text, n.Value, n.Kind,
					n.Style, n.Line, n.Column, got, want)
			}
		}
		walk(&doc)
	}
	// The texts must reach every branch: valid documents with many nodes, and texts
	// refused for a U+FEFF.
	if docs < 1800 || long < 20 || nodes < 50000 || refused < 1200 {
		t.Errorf("valid documents %d, long %d, nodes %d, refused %d", docs, long, nodes, refused)
	}
	t.Logf("valid documents %d, long %d, nodes %d, refused for a U+FEFF %d", docs, long, nodes, refused)
}

// place finds the line and the column of an offset as refPlace does, in every kind
// of line end and with characters of more than one byte.
func TestFileTextPlace(t *testing.T) {
	data := []byte("a\r\nbé\rc\u0085d\u2028e\u2029😀f\ng")
	s := newFileText(data)
	for i := range len(data) {
		if !utf8.RuneStart(data[i]) || breakLen(data[i:]) > 0 || (i > 0 && data[i-1] == '\r' && data[i] == '\n') {
			continue
		}
		wl, wc := refPlace(data, i)
		if l, c := s.place(i); l != wl || c != wc {
			t.Errorf("place(%d) = %d:%d, want %d:%d", i, l, c, wl, wc)
		}
		if got := s.offset(wl, wc); got != i {
			t.Errorf("offset(%d, %d) = %d, want %d", wl, wc, got, i)
		}
	}
	if text, stray := dropByteOrderMark([]byte(bom + bom + "a")); string(text) != bom+"a" || stray != 0 {
		t.Errorf("two marks: %q, %d", text, stray)
	}
	if text, stray := dropByteOrderMark([]byte("a")); string(text) != "a" || stray != -1 {
		t.Errorf("no mark: %q, %d", text, stray)
	}
}
