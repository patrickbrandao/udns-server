package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
)

func buildInfoWith(settings ...debug.BuildSetting) func() (*debug.BuildInfo, bool) {
	return func() (*debug.BuildInfo, bool) {
		return &debug.BuildInfo{Settings: settings}, true
	}
}

func noBuildInfo() (*debug.BuildInfo, bool) { return nil, false }

func TestResolveVersion(t *testing.T) {
	vcs := buildInfoWith(
		debug.BuildSetting{Key: "vcs.revision", Value: "abc123"},
		debug.BuildSetting{Key: "vcs.time", Value: "2026-12-11T10:00:00Z"},
		debug.BuildSetting{Key: "vcs.modified", Value: "false"},
	)
	dirty := buildInfoWith(
		debug.BuildSetting{Key: "vcs.revision", Value: "abc123"},
		debug.BuildSetting{Key: "vcs.modified", Value: "true"},
	)

	tests := []struct {
		name                   string
		ver, rev, built        string
		read                   func() (*debug.BuildInfo, bool)
		wantVer, wantRev, want string
	}{
		{name: "nothing known", read: noBuildInfo, wantVer: "dev", wantRev: unknown, want: unknown},
		{name: "empty build info", read: buildInfoWith(), wantVer: "dev", wantRev: unknown, want: unknown},
		{name: "from vcs", read: vcs, wantVer: "dev", wantRev: "abc123", want: "2026-12-11T10:00:00Z"},
		{name: "dirty tree", read: dirty, wantVer: "dev", wantRev: "abc123-dirty", want: unknown},
		{
			name: "injected values win", ver: "0.0.1", rev: "fff000", built: "2026-12-12T00:00:00Z", read: vcs,
			wantVer: "0.0.1", wantRev: "fff000", want: "2026-12-12T00:00:00Z",
		},
		{name: "injected commit only", rev: "fff000", read: dirty, wantVer: "dev", wantRev: "fff000", want: unknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := resolveVersion(tt.ver, tt.rev, tt.built, tt.read)
			if got.Version != tt.wantVer || got.Commit != tt.wantRev || got.Date != tt.want {
				t.Errorf("got version=%q commit=%q date=%q, want %q %q %q",
					got.Version, got.Commit, got.Date, tt.wantVer, tt.wantRev, tt.want)
			}
			if got.Platform != runtime.GOOS+"/"+runtime.GOARCH {
				t.Errorf("platform = %q", got.Platform)
			}
			if got.Go != runtime.Version() {
				t.Errorf("go = %q", got.Go)
			}
		})
	}
}

func TestRunVersionText(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := runVersion(newSystem(&stdout, &stderr), nil); code != exitOK {
		t.Fatalf("exit code = %d, stderr = %q", code, stderr.String())
	}
	v := currentVersion()
	for _, want := range []string{
		"udns-server " + v.Version + "\n",
		"commit:   " + v.Commit + "\n",
		"date:     " + v.Date + "\n",
		"go:       " + v.Go + "\n",
		"platform: " + v.Platform + "\n",
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("output %q does not contain %q", stdout.String(), want)
		}
	}
}

func TestRunVersionJSON(t *testing.T) {
	for _, flagName := range []string{"--json", "-json"} {
		t.Run(flagName, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := runVersion(newSystem(&stdout, &stderr), []string{flagName}); code != exitOK {
				t.Fatalf("exit code = %d, stderr = %q", code, stderr.String())
			}
			var raw map[string]string
			if err := json.Unmarshal(stdout.Bytes(), &raw); err != nil {
				t.Fatalf("invalid JSON %q: %v", stdout.String(), err)
			}
			for _, key := range []string{"version", "commit", "date", "go", "platform"} {
				if raw[key] == "" {
					t.Errorf("missing %q in %v", key, raw)
				}
			}
			if raw["platform"] != runtime.GOOS+"/"+runtime.GOARCH {
				t.Errorf("platform = %q", raw["platform"])
			}
		})
	}
}

func TestRunVersionUsage(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{name: "help", args: []string{"-h"}, wantCode: exitOK, wantStdout: "Usage: udns-server version"},
		{name: "unknown flag", args: []string{"--bogus"}, wantCode: exitUsage, wantStderr: "bogus"},
		{name: "extra argument", args: []string{"extra"}, wantCode: exitUsage, wantStderr: `unexpected argument "extra"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := runVersion(newSystem(&stdout, &stderr), tt.args)
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d", code, tt.wantCode)
			}
			if !strings.Contains(stdout.String(), tt.wantStdout) {
				t.Errorf("stdout = %q, want %q", stdout.String(), tt.wantStdout)
			}
			if !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Errorf("stderr = %q, want %q", stderr.String(), tt.wantStderr)
			}
		})
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestRunVersionWriteError(t *testing.T) {
	for _, args := range [][]string{nil, {"--json"}} {
		var stderr bytes.Buffer
		if code := runVersion(newSystem(failingWriter{}, &stderr), args); code != exitFailure {
			t.Errorf("args %v: exit code = %d, want %d", args, code, exitFailure)
		}
		if !strings.Contains(stderr.String(), "write failed") {
			t.Errorf("args %v: stderr = %q", args, stderr.String())
		}
	}
}
