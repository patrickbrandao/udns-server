package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// write makes a folder with inputs, and returns it.
func write(t *testing.T, inputs ...string) string {
	t.Helper()
	dir := t.TempDir()
	for i, text := range inputs {
		if err := os.WriteFile(filepath.Join(dir, string(rune('a'+i))), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// made runs the command and returns what it made.
func made(t *testing.T, from, count string) []string {
	t.Helper()
	to := filepath.Join(t.TempDir(), "new")
	if err := run([]string{from, to, count}); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(to)
	if err != nil {
		t.Fatal(err)
	}
	var texts []string
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join(to, f.Name()))
		if err != nil {
			t.Fatal(err)
		}
		texts = append(texts, string(b))
	}
	return texts
}

// Every input is another one, that the go command can read, and the same ones come each time.
func TestNewInputs(t *testing.T) {
	const query = "\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07example\x00\x00\x01\x00\x01"
	known := []string{
		header + "\n[]byte(\"" + `\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\aexample\x00\x00\x01\x00\x01` + "\")\nbool(true)\nuint16(300)\n",
		header + "\n[]byte(\"\")\nbool(false)\nuint16(0)\n", // nothing to change
	}
	dir := write(t, known...)
	texts := made(t, dir, "3000")
	if !slices.Equal(texts, made(t, dir, "3000")) {
		t.Error("another run makes other inputs")
	}
	seen := map[string]bool{known[0]: true, known[1]: true}
	names := map[string]bool{}
	for _, text := range texts {
		if seen[text] {
			t.Fatalf("it was there already: %q", text)
		}
		seen[text] = true
		values, err := parse(text)
		if err != nil || len(values) != 3 || values[0].typ != "[]byte" || values[1].typ != "bool" || values[2].typ != "uint16" {
			t.Fatalf("%q: %v", text, err)
		}
		// Still the same message, about another name.
		if b := values[0].content; len(b) == len(query) && string(b[:13]) == query[:13] && b[16] == 7 && string(b[24:]) == query[24:] {
			names[string(b[13:24])] = true
		}
	}
	if len(names) < 750 {
		t.Errorf("only %d of 1500 queries have a name of their own", len(names))
	}
}

func TestRefused(t *testing.T) {
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"no arguments":     {nil, "usage"},
		"no number":        {[]string{write(t), t.TempDir(), "many"}, "invalid syntax"},
		"negative count":   {[]string{write(t), "new", "-2"}, "must be positive"},
		"no folder":        {[]string{"/nowhere/at/all", "new", "1"}, "no such file"},
		"no input":         {[]string{write(t), "new", "1"}, "no input to start from"},
		"another file":     {[]string{write(t, "something else\n"), "new", "1"}, "a: the first line is not"},
		"without values":   {[]string{write(t, header+"\n\n"), "new", "1"}, "it has no value"},
		"not a value":      {[]string{write(t, header+"\nstring\n"), "new", "1"}, "is not a value"},
		"a wrong text":     {[]string{write(t, header+"\nstring(x)\n"), "new", "1"}, "invalid syntax"},
		"too few of them":  {[]string{write(t, header+"\nbool(true)\nuint8(1)\n"), "new", "300"}, "of 300 new inputs"},
		"the folder is in": {[]string{write(t, header+"\nstring(\"a\")\n"), t.TempDir(), "1"}, "file exists"},
	} {
		if err := run(c.args); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, without %q", name, err, c.want)
		}
	}
}
