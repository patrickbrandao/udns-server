package containers

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The tests of task 057: the patterns of .dockerignore in a fixed form, and the other files that
// Docker would read instead of it.

// baseDockerignore is wantDockerignore as a file: the patterns of .dockerignore, without comments.
var baseDockerignore = strings.TrimPrefix(wantDockerignore, "\n")

func TestWantDockerignore(t *testing.T) {
	got := ignorePatterns(wantDockerignore)
	if len(got) < 300 || got[0].text() != "*" || got[len(got)-1].text() != "**/.grill/**" {
		t.Errorf("wantDockerignore has %d patterns, from %q to %q", len(got), got[0].text(), got[len(got)-1].text())
	}
	for _, in := range got {
		if strings.Contains(in.text(), "_test") {
			t.Errorf("wantDockerignore has %q: no pattern may name Go test files", in.text())
		}
	}
}

// TestDockerignoreForm: any pattern added, removed, changed or moved fails, with its line and what
// to do; comments and blank lines do not count.
func TestDockerignoreForm(t *testing.T) {
	if p := dockerignoreFormProblems(baseDockerignore); len(p) != 0 {
		t.Fatalf("wantDockerignore: %v", p)
	}
	same := strings.Replace(baseDockerignore, "!web\n", "# **/*_test.go\n!web\n\n  \n#\n", 1)
	if same == baseDockerignore {
		t.Fatal("!web not found")
	}
	if p := dockerignoreFormProblems(same); len(p) != 0 {
		t.Errorf("other comments and blank lines: %v", p)
	}
	const last = "**/.grill/**\n"
	for _, c := range []struct{ name, from, to, want string }{
		// The patterns of the review of task 055.
		{"every test file", last, last + "**/*_test.go\n", `found "**/*_test.go", which wantDockerignore does not have`},
		{"the tests of cmd", last, last + "cmd/**/*_test.go\n", `found "cmd/**/*_test.go"`},
		{"the tests of a package", last, last + "internal/log/*_test.go\n", `found "internal/log/*_test.go"`},
		{"one test file", last, last + "internal/metrics/process_test.go\n", `found "internal/metrics/process_test.go"`},

		{"at the top", "*\n!go.mod\n", "**/*_test.go\n*\n!go.mod\n", `line 1: found "**/*_test.go"`},
		{"changed", "!docs/logging.md\n", "!docs\n", `line 9: found "!docs", want "!docs/logging.md"`},
		{"removed", "!go.sum\n", "", `missing "!go.sum" (wantDockerignore has it before line 3)`},
		{"last removed", last, "", `missing "**/.grill/**" (wantDockerignore has it at the end)`},
		{"moved", "*\n!go.mod\n", "!go.mod\n*\n", `"!go.mod"`},
		{"exception for a test key", last, last + "!internal/x/testdata/server.key\n", `found "!internal/x/testdata/server.key"`},
		// Docker reads an indented # as a pattern, and trims the spaces around one.
		{"indented #", last, last + " # x\n", `found " # x"`},
		{"spaces around a pattern", last, last + "  **/*_test.go \n", `found "  **/*_test.go "`},
		{"byte order mark", "*\n!go.mod\n", "\ufeff*\n!go.mod\n", `line 1: found "\ufeff*", want "*"`},
	} {
		di := strings.Replace(baseDockerignore, c.from, c.to, 1)
		if di == baseDockerignore {
			t.Fatalf("%s: %q not found", c.name, c.from)
		}
		p := strings.Join(dockerignoreFormProblems(di), "\n")
		if !strings.Contains(p, c.want) {
			t.Errorf("%s: problems %q, want one with %q", c.name, p, c.want)
		}
		if !strings.Contains(p, "update wantDockerignore in the same commit") || !strings.Contains(p, wantIgnoreFile) {
			t.Errorf("%s: the message does not say what to do: %q", c.name, p)
		}
	}
	// With the line ends of Windows every pattern differs: the list is cut.
	p := strings.Join(dockerignoreFormProblems(strings.ReplaceAll(baseDockerignore, "\n", "\r\n")), "\n")
	if n := strings.Count(p, "\n\tline "); n != maxIgnoreDiff || !strings.Contains(p, "\n\tand ") {
		t.Errorf("CRLF: %d differences shown, want %d and the number of the others: %q", n, maxIgnoreDiff, p)
	}
}

func TestIgnoreFileProblems(t *testing.T) {
	for _, c := range []struct {
		name, want string // want is empty for no problem
	}{
		{"Dockerfile", ""},
		{"dockerignore.md", ""},
		{"Dockerfile.dockerignore", "Dockerfile.dockerignore is in the root"},
		{"dockerfile.DockerIgnore", "dockerfile.DockerIgnore is in the root"},
		{"other.Dockerfile.dockerignore", "other.Dockerfile.dockerignore is in the root"},
	} {
		dir := t.TempDir()
		for _, n := range []string{".dockerignore", c.name} {
			if err := os.WriteFile(filepath.Join(dir, n), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		checkIgnoreFiles(t, c.name, dir, c.want)
	}
	// A link: BuildKit 0.35.1 excludes nothing when it leads out of the build context.
	dir := t.TempDir()
	if err := os.Symlink(filepath.Join("..", "x"), filepath.Join(dir, ".dockerignore")); err != nil {
		t.Fatal(err)
	}
	checkIgnoreFiles(t, "link", dir, ".dockerignore is not a regular file")
}

func checkIgnoreFiles(t *testing.T, name, dir, want string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	p := ignoreFileProblems(entries)
	if (want == "") != (len(p) == 0) || !strings.Contains(strings.Join(p, "\n"), want) {
		t.Errorf("%s: problems %q, want one with %q", name, p, want)
	}
}
