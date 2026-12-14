package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The contract in JSON is YAML too.
func TestRun(t *testing.T) {
	text, err := os.ReadFile("../../openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	source, target := filepath.Join(dir, "openapi.yaml"), filepath.Join(dir, "openapi.json")
	file := func(path string, text []byte) {
		t.Helper()
		if err := os.WriteFile(path, text, 0o600); err != nil { //nolint:gosec // G703: the path is in the folder of the test
			t.Fatal(err)
		}
	}
	check := func(code int, want string, args ...string) {
		t.Helper()
		var out bytes.Buffer
		if got := run(args, &out, &out); got != code || !strings.Contains(out.String(), want) {
			t.Errorf("%v: got %d and %.300s\nwant %d and %s", args, got, out.String(), code, want)
		}
	}
	check(2, "usage", source)
	check(2, "usage", "-read", source, target)
	check(1, "no such file", source, target)
	file(source, text)
	check(1, "run make contract-write", source, target)
	check(0, "operations", "-write", source, target)
	check(0, "operations", source, target)
	if got, err := os.ReadFile(target); err != nil || !bytes.Equal(got, text) {
		t.Errorf("the file written is not the one of the repository (%v)", err)
	}
	check(1, "no such file", "-write", source, filepath.Join(dir, "none", "openapi.json"))
	file(target, append(text, '\n'))
	check(1, "run make contract-write", source, target)
	file(source, bytes.Replace(text, []byte("schemas/ZonePage\""), []byte("schemas/Nothing\""), 1))
	check(1, "leads nowhere", "-write", source, target)
	file(source, []byte("a: ["))
	check(1, "cannot be read", source, target)
}
