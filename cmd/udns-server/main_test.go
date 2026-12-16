package main

import (
	"strings"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/config"
)

func TestRun(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{name: "no arguments", args: nil, wantCode: exitUsage, wantStderr: "Usage: udns-server"},
		{name: "help", args: []string{"help"}, wantCode: exitOK, wantStdout: "Usage: udns-server"},
		{name: "short help flag", args: []string{"-h"}, wantCode: exitOK, wantStdout: "version"},
		{name: "long help flag", args: []string{"--help"}, wantCode: exitOK, wantStdout: "Commands:"},
		{name: "help lists subcommands", args: []string{"help"}, wantCode: exitOK, wantStdout: "  config check "},
		{name: "unknown command", args: []string{"bogus"}, wantCode: exitUsage, wantStderr: `unknown command "bogus"`},
		{name: "version", args: []string{"version"}, wantCode: exitOK, wantStdout: "udns-server "},
		{name: "licenses", args: []string{"licenses"}, wantCode: exitOK, wantStdout: "Licenses and notices of udns-server"},
		{name: "licenses help", args: []string{"licenses", "-h"}, wantCode: exitOK, wantStdout: "Usage: udns-server licenses\n"},
		{name: "group without subcommand", args: []string{"config"}, wantCode: exitUsage, wantStderr: "missing subcommand"},
		{name: "group help", args: []string{"group", "-h"}, wantCode: exitOK, wantStdout: "Usage: udns-server group <subcommand>"},
		{name: "unknown subcommand", args: []string{"config", "show"}, wantCode: exitUsage, wantStderr: `unknown subcommand "show"`},
		{name: "subcommand help", args: []string{"config", "check", "-h"}, wantCode: exitOK, wantStdout: "--config <file>"},
		{name: "serve help", args: []string{"serve", "--help"}, wantCode: exitOK, wantStdout: "Usage: udns-server serve"},
		{name: "serve extra argument", args: []string{"serve", "now"}, wantCode: exitUsage, wantStderr: `unexpected argument "now"`},
		{name: "healthcheck unknown flag", args: []string{"healthcheck", "--bogus"}, wantCode: exitUsage, wantStderr: "bogus"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The signals are the fake ones of newTestEnv: serve, run with the real ones,
			// would leave them changed in the test process (see TestRunBrokenMarker).
			e := newTestEnv(t, nil)
			code := e.within(endLimit, tt.args, func() int { return runSystem(e.sys, tt.args) })
			stdout, stderr := e.stdout, e.stderr
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d (stderr: %q)", code, tt.wantCode, stderr.String())
			}
			if tt.wantStdout == "" && stdout.String() != "" {
				t.Errorf("unexpected stdout: %q", stdout.String())
			}
			if !strings.Contains(stdout.String(), tt.wantStdout) {
				t.Errorf("stdout = %q, want it to contain %q", stdout.String(), tt.wantStdout)
			}
			if tt.wantStderr == "" && stderr.String() != "" {
				t.Errorf("unexpected stderr: %q", stderr.String())
			}
			if !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr.String(), tt.wantStderr)
			}
		})
	}
}

// TestContainerProfile checks that the container profile changes the defaults, and
// that the configuration file still wins over them.
func TestContainerProfile(t *testing.T) {
	e := newTestEnv(t, nil)
	delete(e.vars, "UDNS_DATA_DIR")
	e.sys.profile = config.ProfileContainer
	if code := e.run("config", "check", "--json"); code != exitOK {
		t.Fatalf("exit code %d: %s", code, e.stderr.String())
	}
	res := decodeCheck(t, e.stdout.String())
	if res.File != "" || entry(t, res, "data_dir").Value != "/data" || entry(t, res, "dns.listen").Value != ":2053" {
		t.Errorf("container defaults not applied: %+v", res.Keys[:4])
	}
}
