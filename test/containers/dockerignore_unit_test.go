package containers

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The tests of task 057: the patterns of .dockerignore in a fixed form, and the other files that
// Docker would read instead of it. In make check, only TestRepositoryFiles reads the .dockerignore of
// the repository and compares it with wantDockerignore: no other test may expect a pattern of either
// at a given place, or an exception added as docs/development.md says would fail (task 059).

// TestWantDockerignore: the patterns still leave out every family of protectedSources and
// protectedPaths (task 063), and none that leaves files out names Go test files. An exception may:
// !internal/x/testdata/server_test.key lets a file in.
func TestWantDockerignore(t *testing.T) {
	problems, err := protectedProblems(wantDockerignore)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Errorf("wantDockerignore: %s", p)
	}
	for _, in := range ignorePatterns(wantDockerignore) {
		if strings.Contains(in.text(), "_test") && !strings.HasPrefix(in.text(), "!") {
			t.Errorf("wantDockerignore has %q: no pattern may leave out Go test files", in.text())
		}
	}
}

// TestLeftOut: the patterns are read as Docker reads them. The expected values are what
// docker buildx build exported for the same .dockerignore and files (BuildKit 0.35.1).
func TestLeftOut(t *testing.T) {
	walk, err := newIgnoreWalk(`*
!go.mod
!cmd
!/web/
# !tmp
**/[sS]ecrets
**/*.[kK]ey
 **/x?.txt 
!cmd/**/[0-9a-z]*.go
web/dist
**/node_modules
**/*.[kK]ey/**
**/a+b/**
!cmd/testdata/server.key
cmd/**/draft.md
  !cmd/a/draft.md
! cmd/b/draft.md
`)
	if err != nil {
		t.Fatal(err)
	}
	for file, want := range map[string]bool{
		"go.mod":                          false,
		"go.sum":                          true,
		"tmp/go.mod":                      true,
		"cmd/main.go":                     false,
		"cmd/a/b/notes.txt":               false,
		"web/index.html":                  false,
		"cmd/server.key":                  true,
		"cmd/a/b/server.Key":              true,
		"cmd/server.KEY":                  false,
		"cmd/serverxkey":                  false,
		"cmd/server.key.bak":              false,
		"cmd/dd.key/main.go":              true,
		"cmd/x1.txt":                      true,
		"cmd/x12.txt":                     false,
		"cmd/secrets/prod.txt":            true,
		"cmd/secrets/main.go":             false,
		"web/secrets/main.go":             true,
		"web/dist/index.html":             true,
		"web/src/dist/index.html":         false,
		"cmd/a+b/x.txt":                   true,
		"cmd/aab/x.txt":                   false,
		"cmd/b/a+b":                       false, // the last ** of **/a+b/** stands for one name at least
		"cmd/draft.md":                    true,  // the ** of cmd/**/draft.md, for none here
		"cmd/c/d/draft.md":                true,
		"cmd/a/draft.md":                  false, // spaces before the !
		"cmd/b/draft.md":                  false, // and after it
		"cmd/testdata/server.key":         false,
		"cmd/testdata/a/server.key":       true,
		"cmd/node_modules/x/main.js":      true,
		"cmd/node_modules/x/main.go":      true,
		"cmd/secrets/node_modules/x/a.go": false, // why the folder lines (<name>/**) exist
	} {
		if got := walk.leftOut(file); got != want {
			t.Errorf("leftOut(%s) = %v, want %v", file, got, want)
		}
	}
	// What Docker reads in its own way: the review of task 063 found that [[:alpha:]] and \w let in
	// secrets that these tests took as left out, and that [^_] and [.-0] match a /.
	for _, p := range []string{"**/*.[k", "**/x**y", "!cmd/**/*.[[:alpha:]]*", `!cmd/**/*.\w*`, `!cmd/**/*.\1`,
		"!internal[^_]*[^_]*.key", "!internal[.-0]*[.-0]*.pem", "!cmd/**/*.[+-9]*", "!cmd/a|b"} {
		if _, err := ignoreRules("*\n" + p + "\n"); err == nil || !strings.Contains(err.Error(), strconv.Quote(p)) {
			t.Errorf("the pattern %s: error %v, want one that names it", p, err)
		}
	}
}

// TestProtectedProblems: a family taken out of wantDockerignore, or let in by an exception, is
// reported by name; the exceptions that docs/development.md describes are not. No case depends on
// the place of a pattern.
func TestProtectedProblems(t *testing.T) {
	without := func(drop func(pattern string) bool) string {
		var b strings.Builder
		for _, in := range ignorePatterns(wantDockerignore) {
			if !drop(in.text()) {
				b.WriteString(in.text() + "\n")
			}
		}
		return b.String()
	}
	has := func(s string) func(string) bool {
		return func(p string) bool { return strings.Contains(p, s) }
	}
	all := without(func(string) bool { return false })
	// A letter in both cases, as the patterns of secrets, databases and keys write it.
	anyCase := regexp.MustCompile(`\[[a-z][A-Z]\]`)
	var families []string
	for _, f := range protectedSources {
		if f.name != "Git" {
			for _, n := range f.files {
				families = append(families, f.name+": the patterns no longer leave "+n+" out")
			}
		}
	}
	for _, c := range []struct {
		name, di string
		want     []string // none for no problem
	}{
		{"every pattern in any case removed", without(anyCase.MatchString), families},
		{"keys removed", without(has(".[kK][eE][yY]")), []string{"private keys: the patterns no longer leave server.key out"}},
		{"databases removed", without(has(".[dD][bB]")), []string{"databases: the patterns no longer leave udns.db out"}},
		{"keys in lower case only", strings.ReplaceAll(all, ".[kK][eE][yY]", ".key"), []string{"cmd/SERVER.KEY would get in"}},
		{"folder lines removed", without(func(p string) bool { return strings.HasSuffix(p, "/**") }),
			[]string{"cmd/server.key/bait.go would get in"}},
		{"copies with a suffix removed", without(func(p string) bool { return strings.HasSuffix(strings.TrimSuffix(p, "/**"), ".*") }),
			[]string{"leave server.key.old out", "leave server.pem.1 out", "leave id_rsa.old out", "leave server.crt.old out",
				"leave api.token.old out", "leave udns.db.old out", "leave udns.dump.old out", "leave service.log.1 out"}},
		{".git removed", without(has("/.git")), []string{"Git: the patterns no longer leave .git out"}},
		{"no allowlist", without(func(p string) bool { return p == "*" }), []string{"leave tmp/notes.md out", "leave data/config.yaml out"}},
		{"tmp let in", strings.Replace(all, "*\n", "*\n!tmp\n", 1), []string{"local material: the patterns no longer leave tmp/notes.md out"}},
		{"wide exception", all + "!internal/**/*.db\n", []string{"internal/udns.db would get in"}},
		{"exception for a folder let in", all + "!cmd/*\n", []string{"cmd/.env would get in", "cmd/server.key would get in"}},
		{"exceptions for one level", all + "!internal/*.key\n!web/src/*/*.crt\n",
			[]string{"internal/server.key would get in", "web/src/leak-check/server.crt would get in"}},
		{"local secret let in", all + "!web/.env.local\n", []string{"leave web/.env.local out"}},

		{"one more file in the list at the top, the versioned .env, and a test file at the end",
			strings.Replace(all, "*\n", "*\n!docs/docker.md\n!.env\n", 1) + "!internal/config/testdata/server.key\n", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			problems, err := protectedProblems(c.di)
			if err != nil {
				t.Fatal(err)
			}
			p := strings.Join(problems, "\n")
			if len(c.want) == 0 && p != "" {
				t.Errorf("problems %q, want none", p)
			}
			for _, want := range c.want {
				if !strings.Contains(p, want) {
					t.Errorf("problems %q, want one with %q", p, want)
				}
			}
		})
	}
}

// TestDockerignoreForm: any pattern added, removed, changed or moved fails, with its line and what
// to do; comments and blank lines do not count. The patterns are the ones of sampleDockerignore.
func TestDockerignoreForm(t *testing.T) {
	var want strings.Builder
	for _, in := range ignorePatterns(sampleDockerignore) {
		want.WriteString(in.text() + "\n")
	}
	base := want.String()
	if p := dockerignoreFormProblems(base, sampleDockerignore); len(p) != 0 {
		t.Fatalf("the same patterns, with comments and blank lines: %v", p)
	}
	same := strings.Replace(base, "!web\n", "# **/*_test.go\n!web\n\n  \n#\n", 1)
	if same == base {
		t.Fatal("!web not found")
	}
	if p := dockerignoreFormProblems(base, same); len(p) != 0 {
		t.Errorf("other comments and blank lines: %v", p)
	}
	const last = "!internal/x/testdata/server.key\n"
	for _, c := range []struct{ name, from, to, want string }{
		// The patterns of the review of task 055.
		{"every test file", last, last + "**/*_test.go\n", `found "**/*_test.go", which wantDockerignore does not have`},
		{"the tests of cmd", last, last + "cmd/**/*_test.go\n", `found "cmd/**/*_test.go"`},
		{"the tests of a package", last, last + "internal/log/*_test.go\n", `found "internal/log/*_test.go"`},
		{"one test file", last, last + "internal/metrics/process_test.go\n", `found "internal/metrics/process_test.go"`},

		{"at the top", "*\n!go.mod\n", "**/*_test.go\n*\n!go.mod\n", `line 1: found "**/*_test.go"`},
		{"changed", "**/*.key\n", "**/*.pem\n", `line 8: found "**/*.pem", want "**/*.key"`},
		{"removed", "!cmd\n", "", `missing "!cmd" (wantDockerignore has it before line 3)`},
		{"last removed", last, "", `missing "!internal/x/testdata/server.key" (wantDockerignore has it at the end)`},
		{"moved", "*\n!go.mod\n", "!go.mod\n*\n", `"!go.mod"`},
		{"exception for a test key", last, last + "!internal/x/testdata/server.crt\n", `found "!internal/x/testdata/server.crt"`},
		// Docker reads an indented # as a pattern, and trims the spaces around one.
		{"indented #", last, last + " # x\n", `found " # x"`},
		{"spaces around a pattern", last, last + "  **/*_test.go \n", `found "  **/*_test.go "`},
		{"byte order mark", "*\n!go.mod\n", "\ufeff*\n!go.mod\n", `line 1: found "\ufeff*", want "*"`},
	} {
		di := strings.Replace(base, c.from, c.to, 1)
		if di == base {
			t.Fatalf("%s: %q not found", c.name, c.from)
		}
		p := strings.Join(dockerignoreFormProblems(base, di), "\n")
		if !strings.Contains(p, c.want) {
			t.Errorf("%s: problems %q, want one with %q", c.name, p, c.want)
		}
		if !strings.Contains(p, "update wantDockerignore in the same commit") || !strings.Contains(p, wantIgnoreFile) {
			t.Errorf("%s: the message does not say what to do: %q", c.name, p)
		}
	}
	// With the line ends of Windows every pattern differs: the list is cut.
	long := strings.Repeat("**/*.key\n", maxIgnoreDiff+5)
	p := strings.Join(dockerignoreFormProblems(long, strings.ReplaceAll(long, "\n", "\r\n")), "\n")
	if n := strings.Count(p, "\n\tline "); n != maxIgnoreDiff || !strings.Contains(p, "\n\tand 5 more") {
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
