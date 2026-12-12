package web

import (
	"bytes"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"testing"
)

// TestEmbeddedRoots fails when the embed pattern takes in an entry of web/ other than the
// two folders of the interface, such as a stray "dist.old".
func TestEmbeddedRoots(t *testing.T) {
	t.Parallel()
	entries, err := fs.ReadDir(embedded, ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != builtDir && e.Name() != missingDir {
			t.Errorf("web/%s is embedded in the binary; only %s and %s should be", e.Name(), builtDir, missingDir)
		}
	}
}

// TestEmbeddedMatchesDist checks that every file of web/dist on disk is embedded. It runs
// only when the interface is built.
func TestEmbeddedMatchesDist(t *testing.T) {
	t.Parallel()
	if !Built() {
		t.Skip("web/dist not built")
	}
	err := fs.WalkDir(os.DirFS(builtDir), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if _, err := fs.Stat(FS(), name); err != nil {
			t.Errorf("dist/%s is not embedded: %v", name, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestEmbedKeepsAllFiles compiles a copy of this package with a dist folder holding files
// whose names start with "_" and ".", which a plain go:embed pattern would drop, and
// checks that the compiled program serves them.
func TestEmbedKeepsAllFiles(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("compiles a program")
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go command not found")
	}

	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	sources, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, src := range sources {
		if strings.HasSuffix(src, "_test.go") {
			continue
		}
		data, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, root, "web/"+src, data)
	}
	files := map[string]string{
		"go.mod":                       "module embedcheck\n\ngo 1.25\n",
		"web/dist/index.html":          `<!doctype html><html><head><meta name="csp-nonce" nonce="__UDNS_CSP_NONCE__" /></head></html>`,
		"web/dist/assets/_x.js":        "underscore chunk",
		"web/dist/.well-known/dot.txt": "dot file",
		"web/dist-missing/index.html":  `<!doctype html><html><head><meta name="csp-nonce" nonce="__UDNS_CSP_NONCE__" /></head></html>`,
		"main.go": `package main

import (
	"fmt"
	"net/http/httptest"
	"os"

	"embedcheck/web"
)

func main() {
	h := web.Handler()
	for _, target := range os.Args[1:] {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", target, nil))
		fmt.Printf("%s %d %s\n", target, rec.Code, rec.Body.String())
	}
}
`,
	}
	for name, data := range files {
		writeFile(t, root, name, []byte(data))
	}

	cmd := exec.CommandContext(t.Context(), "go", "run", ".", "/assets/_x.js", "/.well-known/dot.txt")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOFLAGS=", "GOWORK=off", "GOTOOLCHAIN=local", "CGO_ENABLED=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go run: %v\n%s", err, out)
	}
	for _, want := range []string{"/assets/_x.js 200 underscore chunk", "/.well-known/dot.txt 200 dot file"} {
		if !bytes.Contains(out, []byte(want)) {
			t.Errorf("output does not contain %q:\n%s", want, out)
		}
	}
}

// writeFile writes a file inside root, creating its folders. name uses slashes.
func writeFile(t *testing.T, root *os.Root, name string, data []byte) {
	t.Helper()
	if err := root.MkdirAll(path.Dir(name), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile(name, data, 0o600); err != nil {
		t.Fatal(err)
	}
}
