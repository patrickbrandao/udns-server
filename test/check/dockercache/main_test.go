package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

type fakeRunner struct {
	duOut     string
	duErr     error
	pruneErr  error
	prunedIDs []string
	builder   string
}

func (f *fakeRunner) du(builder string) (string, error) {
	f.builder = builder
	if f.duErr != nil {
		return "", f.duErr
	}
	return f.duOut, nil
}

func (f *fakeRunner) pruneID(builder, id string) error {
	f.builder = builder
	if f.pruneErr != nil {
		return f.pruneErr
	}
	f.prunedIDs = append(f.prunedIDs, id)
	return nil
}

const sampleDU = `
ID:           other-big
Created at:   2026-12-20 10:00:00 +0000 UTC
Mutable:      true
Reclaimable:  true
Size:         2.5GB
Description:  cached mount /root/.cache from exec /bin/sh -c npm ci with id "other-project-npm"
Type:         exec.cachemount

ID:           udns-not-reclaimable
Created at:   2026-12-20 11:00:00 +0000 UTC
Mutable:      true
Reclaimable:  false
Size:         900MiB
Description:  cached mount /tmp/gocache with id "udns-server-gocache"
Type:         exec.cachemount

ID:           udns-old-regular
Created at:   2026-12-21 08:00:00.123456789 +0000 UTC
Mutable:      false
Reclaimable:  true
Size:         800MiB
Description:  cached mount /tmp/gocache from exec /bin/sh -c go test ./... with id "udns-server-gocache"
Type:         regular

ID:           udns-mid-cachemount
Created at:   2026-12-21 09:00:00 +0000 UTC
Mutable:      true
Reclaimable:  true
Size:         600MiB
Description:  cached mount /root/.npm from exec /bin/sh -c npm ci with id "udns-server-npm"
Type:         exec.cachemount

ID:           udns-new-build
Created at:   2026-12-22 10:00:00 +0000 UTC
Mutable:      false
Reclaimable:  true
Size:         500MiB
Description:  mount / from exec /bin/sh -c go build -o /tmp/out/udns-server ./cmd/udns-server
Type:         regular
`

func TestRunPrunesOnlyProjectEntriesRegardlessOfType(t *testing.T) {
	fr := &fakeRunner{duOut: sampleDU}
	var logBuf bytes.Buffer
	// Owned reclaimable total = 800 + 600 + 500 = 1900 MiB; limit = 1536 MiB.
	// Only the oldest owned record (udns-old-regular, 800 MiB) needs to be pruned
	// to bring remaining down to 1100 MiB <= 1536 MiB.
	if err := run([]string{"-limit", "1536", "-builder", "desktop-linux"}, fr, &logBuf); err != nil {
		t.Fatalf("run() error = %v", err)
	}
	if fr.builder != "desktop-linux" {
		t.Fatalf("builder = %q, want desktop-linux", fr.builder)
	}
	if len(fr.prunedIDs) != 1 || fr.prunedIDs[0] != "udns-old-regular" {
		t.Fatalf("prunedIDs = %v, want [udns-old-regular]", fr.prunedIDs)
	}
	if !strings.Contains(logBuf.String(), "pruned 1 udns-server build cache entries") {
		t.Fatalf("unexpected log output: %q", logBuf.String())
	}
}

func TestRunPrunesBothRegularAndCachemountWhenNeeded(t *testing.T) {
	fr := &fakeRunner{duOut: sampleDU}
	var logBuf bytes.Buffer
	// Limit 600 MiB forces pruning udns-old-regular (regular) and udns-mid-cachemount (exec.cachemount),
	// leaving udns-new-build (500 MiB) intact and never touching other-big or udns-not-reclaimable.
	if err := run([]string{"-limit", "600"}, fr, &logBuf); err != nil {
		t.Fatalf("run() error = %v", err)
	}
	want := []string{"udns-old-regular", "udns-mid-cachemount"}
	if len(fr.prunedIDs) != len(want) || fr.prunedIDs[0] != want[0] || fr.prunedIDs[1] != want[1] {
		t.Fatalf("prunedIDs = %v, want %v", fr.prunedIDs, want)
	}
}

func TestRunBelowLimitDoesNothing(t *testing.T) {
	fr := &fakeRunner{duOut: sampleDU}
	var logBuf bytes.Buffer
	if err := run([]string{"-limit", "2048"}, fr, &logBuf); err != nil {
		t.Fatalf("run() error = %v", err)
	}
	if len(fr.prunedIDs) != 0 {
		t.Fatalf("prunedIDs = %v, want none", fr.prunedIDs)
	}
	if logBuf.Len() != 0 {
		t.Fatalf("expected no log output, got %q", logBuf.String())
	}
}

func TestRunErrors(t *testing.T) {
	if err := run([]string{"-limit", "-1"}, &fakeRunner{}, &bytes.Buffer{}); err == nil {
		t.Fatal("expected error for negative limit")
	}
	if err := run(nil, &fakeRunner{duErr: errors.New("boom")}, &bytes.Buffer{}); err == nil {
		t.Fatal("expected error from du")
	}
	if err := run([]string{"-limit", "100"}, &fakeRunner{duOut: sampleDU, pruneErr: errors.New("prune failed")}, &bytes.Buffer{}); err == nil {
		t.Fatal("expected error from pruneID")
	}
}

func TestParseSize(t *testing.T) {
	cases := []struct {
		in   string
		want int64
	}{
		{"0B", 0},
		{"512B", 512},
		{"4.128kB", 4128},
		{"20.14MB", 20140000},
		{"1.5GB", 1500000000},
		{"2KiB", 2048},
		{"1MiB", 1048576},
		{"1.5GiB", 1610612736},
	}
	for _, tc := range cases {
		got, err := parseSize(tc.in)
		if err != nil {
			t.Fatalf("parseSize(%q) error = %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("parseSize(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
	if _, err := parseSize("12XB"); err == nil {
		t.Fatal("expected error for unknown unit")
	}
}
