//go:build linux || darwin

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// childCoverDir returns the coverage folder of one child, or "" when the tests do not
// measure coverage. go test gives the test binary a GOCOVERDIR, and a child, which is
// the same binary, writes its coverage there when it ends. Children that end at the same
// time wrote the same temporary file there, and one of them failed with "coverage
// meta-data emit failed" on its standard error (task 029). Each child gets a folder of
// its own instead, and its files are moved to the folder of the test binary once the
// test ends, so that the coverage of the children still counts.
func childCoverDir(t *testing.T) string {
	t.Helper()
	parent := os.Getenv("GOCOVERDIR")
	if parent == "" {
		return ""
	}
	dir := t.TempDir()
	// Cleanups run last first: this one runs after the child has ended, which startChild
	// and the tests wait for, and before the folder is removed.
	t.Cleanup(func() {
		if err := collectCoverage(parent, dir); err != nil {
			t.Errorf("coverage of a child: %v", err)
		}
	})
	return dir
}

// collectCoverage moves the coverage files of a child, from src, to dst. A counter file
// has a name of its own, with the process and the time. The meta-data file has the same
// name and content for every child of the same binary, so it is copied only when dst
// does not have it yet. Each file is written to a temporary name of its own and then
// renamed, so that no reader ever sees half a file and no two children collide.
// Temporary files of a child that did not end are left out.
func collectCoverage(dst, src string) error {
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range entries {
		name := e.Name()
		meta := strings.HasPrefix(name, "covmeta.")
		if !meta && !strings.HasPrefix(name, "covcounters.") {
			continue
		}
		target := filepath.Join(dst, name)
		if meta {
			//nolint:gosec // G703: a folder of go test, from GOCOVERDIR, and a name read from a folder of the test
			if _, err := os.Stat(target); err == nil {
				continue
			}
		}
		errs = append(errs, copyFile(target, filepath.Join(src, name)))
	}
	return errors.Join(errs...)
}

// copyFile copies src to dst through a temporary file in the folder of dst.
func copyFile(dst, src string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), "tmp.child.*")
	if err != nil {
		return err
	}
	_, err = tmp.Write(data)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), dst) //nolint:gosec // G703: paths of the coverage folders of the test
	}
	if err != nil {
		_ = os.Remove(tmp.Name()) //nolint:gosec // G703: a temporary file that this function created
	}
	return err
}

// TestChildCoverDir reproduces the review of task 025: every child inherited the
// GOCOVERDIR of the test binary. Now each child has its own, and its files reach the
// folder of the test binary when the test ends.
func TestChildCoverDir(t *testing.T) {
	parent := t.TempDir()
	t.Setenv("GOCOVERDIR", parent)
	var dirs []string
	t.Run("children", func(t *testing.T) {
		for i := range 2 {
			var got []string
			for _, kv := range childEnviron(t, t.TempDir(), "2055", nil) {
				if v, ok := strings.CutPrefix(kv, "GOCOVERDIR="); ok {
					got = append(got, v)
				}
			}
			if len(got) != 1 || got[0] == parent || (i > 0 && got[0] == dirs[0]) {
				t.Fatalf("child %d: GOCOVERDIR %q; the test binary has %q, the other child %q", i, got, parent, dirs)
			}
			dirs = append(dirs, got[0])
			writeFile(t, filepath.Join(got[0], "covmeta.0a1b"), "meta")
			writeFile(t, filepath.Join(got[0], "covcounters.0a1b."+string(rune('1'+i))+".42"), "counters")
			writeFile(t, filepath.Join(got[0], "tmp.covmeta.0a1b123"), "partial")
		}
	})
	entries, err := os.ReadDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if want := "covcounters.0a1b.1.42 covcounters.0a1b.2.42 covmeta.0a1b"; strings.Join(names, " ") != want {
		t.Errorf("folder of the test binary: %q, want %q", names, want)
	}

	t.Setenv("GOCOVERDIR", "")
	for _, kv := range childEnviron(t, t.TempDir(), "2055", nil) {
		if strings.HasPrefix(kv, "GOCOVERDIR=") {
			t.Errorf("child of a test binary without coverage: %q", kv)
		}
	}
}

func TestCollectCoverageErrors(t *testing.T) {
	if err := collectCoverage(t.TempDir(), filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("no error for a missing folder")
	}
	src := t.TempDir()
	writeFile(t, filepath.Join(src, "covcounters.0a1b.1.42"), "counters")
	if err := collectCoverage(filepath.Join(t.TempDir(), "missing"), src); err == nil {
		t.Error("no error for a missing target folder")
	}
}
