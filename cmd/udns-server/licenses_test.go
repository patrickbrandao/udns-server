package main

import (
	"bytes"
	"runtime"
	"strings"
	"testing"
)

func TestRunLicenses(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := runLicenses(newSystem(&stdout, &stderr), nil); code != exitOK {
		t.Fatalf("exit code = %d, stderr = %q", code, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Errorf("unexpected stderr: %q", stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{
		"Licenses and notices of udns-server for linux/" + runtime.GOARCH,
		"Apache-2.0",
		"udns-server",
		"Go ",
		"modernc.org/sqlite",
		"react (npm)",
		"internal/auth/rules/common_passwords.txt",
		"internal/auth/rules/nfc.txt",
		"Unicode-3.0",
		"Text 1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("licenses output does not contain %q", want)
		}
	}
}

func TestRunLicensesUsage(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{name: "help short", args: []string{"-h"}, wantCode: exitOK, wantStdout: "Usage: udns-server licenses\n"},
		{name: "help long", args: []string{"--help"}, wantCode: exitOK, wantStdout: "third-party notices"},
		{name: "unknown flag", args: []string{"--bogus"}, wantCode: exitUsage, wantStderr: "bogus"},
		{name: "extra argument", args: []string{"extra"}, wantCode: exitUsage, wantStderr: `unexpected argument "extra"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := runLicenses(newSystem(&stdout, &stderr), tt.args)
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

func TestRunLicensesWriteError(t *testing.T) {
	var stderr bytes.Buffer
	if code := runLicenses(newSystem(failingWriter{}, &stderr), nil); code != exitFailure {
		t.Errorf("exit code = %d, want %d", code, exitFailure)
	}
	if !strings.Contains(stderr.String(), "write failed") {
		t.Errorf("stderr = %q, want write failed", stderr.String())
	}
}
