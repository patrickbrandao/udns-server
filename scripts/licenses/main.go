// Command licenses collects the licenses and the notices of everything that enters the binary of
// udns-server, and refuses what has no license or has one that is not accepted (task 132).
//
// Usage, from the root of the repository (make licenses, make licenses-write):
//
//	go run ./scripts/licenses check <bundle.json>
//	go run ./scripts/licenses write <bundle.json>
//
// <bundle.json> is what scripts/licenses/bundle.mjs writes: the modules that reach web/dist. The rest comes
// from the go command: the packages of ./cmd/udns-server for each platform of a release, with the files
// that are compiled there. For each platform there is a file, cmd/udns-server/licenses/<os>_<arch>.txt,
// which is versioned and embedded in the binary. write makes the two, and check fails when one is not
// what write would make. The files have no date and no path of this machine, so the same commit
// gives the same bytes everywhere.
//
// Where the texts come from:
//
//   - the files with a name of a license (LICENSE, COPYING, NOTICE, PATENTS...) in the folder of each
//     package that is linked and in the ones above it, up to the root of its module, of the Go
//     standard library or of the npm package;
//   - the comments of the files that are compiled, for code that was copied from somewhere else and
//     keeps its own notice;
//   - <name>.LICENSE.txt, beside a file of other people that this project embeds.
//
// Every text must be one of the licenses of accepted, in rules.go. A text that is not one of them, or that
// says more, fails with the name of the package, until somebody reads it and adds an entry to reviewed.
package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// platform is one for which a version has a binary.
type platform struct{ os, arch string }

func (p platform) String() string { return p.os + "/" + p.arch }

// file is where the notices of the platform are, from the root of the repository.
func (p platform) file() string {
	return "cmd/udns-server/licenses/" + p.os + "_" + p.arch + ".txt"
}

// platforms are the ones of a release (D-0027).
var platforms = []platform{{"linux", "amd64"}, {"linux", "arm64"}}

// product is the package whose binary is released.
const product = "./cmd/udns-server"

// listPackagesFn is replaced in tests to avoid scanning the full Go standard library repeatedly.
var listPackagesFn = listPackages

type problem struct {
	platform platform
	text     string
}

func main() {
	if err := run(os.Args[1:], ".", productRules(), os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "licenses: %v\n", err)
		os.Exit(1)
	}
}

// run collects the notices of the repository in root, and compares them with the files or writes them.
func run(args []string, root string, r *rules, out io.Writer) error {
	if len(args) != 2 || (args[0] != "check" && args[0] != "write") {
		return errors.New("usage: licenses check|write <bundle.json>")
	}
	write := args[0] == "write"

	web, err := readBundle(args[1], root)
	if err != nil {
		return err
	}
	var found []problem
	made := make(map[platform][]byte)
	for _, p := range platforms {
		if write {
			// The go command does not list a package whose embedded file is missing.
			if err := makeEmpty(filepath.Join(root, p.file())); err != nil {
				return err
			}
		}
		packages, err := listPackagesFn(root, product, p)
		if err != nil {
			return err
		}
		c := &collector{rules: r, root: root}
		c.addProject()
		c.addGo(packages)
		c.addWeb(web)
		c.finish()
		for _, text := range c.problems {
			found = append(found, problem{p, text})
		}
		made[p] = c.render(p)
	}
	if problems := append(onePerText(found), r.unused()...); len(problems) > 0 {
		return fmt.Errorf("%d problem(s):\n  %s\n\n%s", len(problems), strings.Join(problems, "\n  "), advice)
	}

	for _, p := range platforms {
		name := filepath.Join(root, p.file())
		if write {
			if err := os.WriteFile(name, made[p], 0o644); err != nil { //nolint:gosec // A public file of the repository.
				return err
			}
			_, _ = fmt.Fprintf(out, "licenses: wrote %s (%d bytes)\n", p.file(), len(made[p]))
			continue
		}
		have, err := readFile(name)
		if err != nil {
			return fmt.Errorf("%w: run make licenses-write", err)
		}
		if !bytes.Equal(have, made[p]) {
			return fmt.Errorf("%s is not what enters the binary for %s: %s.\nRun make licenses-write, read what changed and commit it",
				p.file(), p, firstDifference(have, made[p]))
		}
		_, _ = fmt.Fprintf(out, "licenses: %s has every notice of the binary for %s\n", p.file(), p)
	}
	return nil
}

const advice = "A package that enters the product needs a license that is accepted (scripts/licenses/rules.go), and a file with its text.\n" +
	"See scripts/licenses/README.md."

// onePerText gives each problem once, and names the platform only when not every one has it.
func onePerText(problems []problem) []string {
	seen := make(map[string]int)
	for _, p := range problems {
		seen[p.text]++
	}
	var out []string
	for _, p := range problems {
		switch n := seen[p.text]; {
		case n == 0:
		case n < len(platforms):
			out = append(out, p.platform.String()+": "+p.text)
		default:
			out = append(out, p.text)
			seen[p.text] = 0
		}
	}
	return out
}

// firstDifference says where two files stop being the same.
func firstDifference(have, want []byte) string {
	h, w := strings.Split(string(have), "\n"), strings.Split(string(want), "\n")
	for i := range max(len(h), len(w)) {
		a, b := "the end of the file", "the end of the file"
		if i < len(h) {
			a = fmt.Sprintf("%q", h[i])
		}
		if i < len(w) {
			b = fmt.Sprintf("%q", w[i])
		}
		if a != b {
			return fmt.Sprintf("line %d is %s and should be %s", i+1, a, b)
		}
	}
	return "they differ"
}

func makeEmpty(name string) error {
	if _, err := os.Stat(name); err == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil { //nolint:gosec // A folder of the repository.
		return err
	}
	return os.WriteFile(name, nil, 0o644) //nolint:gosec // A public file of the repository.
}

// readFile reads a file of the repository, of a module or of a package.
func readFile(name string) ([]byte, error) {
	return os.ReadFile(name) //nolint:gosec // The names come from the go command and from the bundle of this repository.
}
