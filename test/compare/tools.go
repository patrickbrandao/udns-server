package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// toolLimit is for one run of a program that checks something, in a machine that may be very busy.
const toolLimit = 2 * time.Minute

// runTool runs a program that ends by itself, and returns all that it said. ok is whether it ended with success.
func runTool(ctx context.Context, args ...string) (said string, ok bool, err error) {
	ctx, cancel := context.WithTimeoutCause(ctx, toolLimit, fmt.Errorf("%s did not end in %v", args[0], toolLimit))
	defer cancel()
	out, err := exec.CommandContext(ctx, args[0], args[1:]...).CombinedOutput() //nolint:gosec // G204: a fixed program, with files made here
	if cause := context.Cause(ctx); cause != nil {
		return string(out), false, cause
	}
	var ended *exec.ExitError
	if errors.As(err, &ended) && ended.Exited() {
		return string(out), false, nil
	}
	return string(out), err == nil, err
}

// zoneChecker is a program that checks a whole signed zone.
type zoneChecker struct {
	name    string
	version []string
	// args returns its command for a zone, its file and a file with a DS record of it.
	args func(name, file, ds string) []string
}

var zoneCheckers = []zoneChecker{
	{
		name: "dnssec-verify", version: []string{"dnssec-verify", "-V"},
		// -z: there is a single key, which signs everything.
		args: func(name, file, _ string) []string { return []string{"dnssec-verify", "-z", "-o", name, file} },
	},
	{
		name: "kzonecheck", version: []string{"kzonecheck", "--version"},
		args: func(name, file, _ string) []string { return []string{"kzonecheck", "-d", "on", "-o", name, file} },
	},
	{
		name: "ldns-verify-zone", version: []string{"ldns-verify-zone", "-v"},
		args: func(_, file, ds string) []string { return []string{"ldns-verify-zone", "-V", "3", "-k", ds, file} },
	},
}

// check runs the program over a zone, whose files it writes in a new folder in dir. ds is the data of the DS records
// that are trusted.
func (c *zoneChecker) check(ctx context.Context, dir string, z *signedZone, ds [][]byte) (said string, ok bool, err error) {
	dir, err = os.MkdirTemp(dir, "zone-")
	if err != nil {
		return "", false, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	file, anchor := filepath.Join(dir, "zone"), filepath.Join(dir, "ds")
	text, err := z.text()
	if err != nil {
		return "", false, err
	}
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		return "", false, err
	}
	var s strings.Builder
	for _, d := range ds {
		fmt.Fprintf(&s, "%s 3600 IN DS %s\n", z.name, dsText(d))
	}
	if err := os.WriteFile(anchor, []byte(s.String()), 0o600); err != nil {
		return "", false, err
	}
	return runTool(ctx, c.args(z.name, file, anchor)...)
}
