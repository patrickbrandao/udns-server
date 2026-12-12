package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// unsafeConfigPaths are paths of the configuration file that would forge a line of the
// output, or drive the terminal, if they were shown. "FORGED" and the escape character
// must never appear in any output.
var unsafeConfigPaths = map[string]string{
	"line break": "/etc/udns/config.yaml\nudns-server serve: FORGED",
	"escape":     "/etc/udns/\x1b[2JFORGED.yaml",
	"tab":        "/etc/udns/FORGED\t.yaml",
	"invalid":    "/etc/udns/FORGED\xff.yaml",
}

// assertPathHidden fails when an output shows a refused path, or part of it.
func assertPathHidden(t *testing.T, outputs ...string) {
	t.Helper()
	for _, out := range outputs {
		if strings.Contains(out, "FORGED") || strings.Contains(out, "\x1b") || strings.Contains(out, "\t") ||
			strings.Contains(out, "\xff") {
			t.Errorf("an output shows the refused path: %q", out)
		}
	}
}

// configPathCommands are the commands that read the configuration, with the exit code
// and message of a path refused in --config, and of one refused in UDNS_CONFIG.
var configPathCommands = []struct {
	name    string
	args    []string
	flagMsg string
	envMsg  string
	json    bool
}{
	{"serve", []string{"serve"}, "udns-server serve: --config: " + unsafePathReason + "\nUsage: udns-server serve",
		"udns-server serve: invalid configuration: UDNS_CONFIG: " + unsafePathReason + "\n", false},
	{"config check", []string{"config", "check"},
		"udns-server config check: --config: " + unsafePathReason + "\nUsage: udns-server config check",
		"invalid configuration: UDNS_CONFIG: " + unsafePathReason + "\n", false},
	{"config check --json", []string{"config", "check", "--json"},
		"udns-server config check: --config: " + unsafePathReason + "\nUsage: udns-server config check", "", true},
	{"healthcheck", []string{"healthcheck"},
		"udns-server healthcheck: --config: " + unsafePathReason + "\nUsage: udns-server healthcheck",
		"udns-server healthcheck: invalid configuration: UDNS_CONFIG: " + unsafePathReason + "\n", false},
	{"healthcheck --json", []string{"healthcheck", "--json"},
		"udns-server healthcheck: --config: " + unsafePathReason + "\nUsage: udns-server healthcheck",
		"udns-server healthcheck: invalid configuration: UDNS_CONFIG: " + unsafePathReason + "\n", false},
}

// TestConfigPathControlCharacters reproduces the review of task 020: a path of the
// configuration file with a line break or an escape showed up as it was in the
// messages, in the source of each key and in the warnings. Such a path is refused
// without being shown: as incorrect usage in --config, and as an invalid configuration
// in UDNS_CONFIG (D-0053).
func TestConfigPathControlCharacters(t *testing.T) {
	for pathName, path := range unsafeConfigPaths {
		for _, c := range configPathCommands {
			t.Run(c.name+" --config "+pathName, func(t *testing.T) {
				e := newTestEnv(t, nil)
				code := e.runWithin(append(c.args, "--config", path)...)
				if code != exitUsage || !strings.HasPrefix(e.stderr.String(), c.flagMsg) || e.stdout.String() != "" {
					t.Errorf("exit code %d, stdout %q, stderr %q", code, e.stdout.String(), e.stderr.String())
				}
				assertPathHidden(t, e.stdout.String(), e.stderr.String())
			})

			t.Run(c.name+" UDNS_CONFIG "+pathName, func(t *testing.T) {
				e := newTestEnv(t, map[string]string{"UDNS_CONFIG": path})
				code := e.runWithin(c.args...)
				if code != exitFailure {
					t.Errorf("exit code %d", code)
				}
				if c.json {
					res := decodeCheck(t, e.stdout.String())
					if res.Valid || res.File != "" || len(res.Problems) != 1 || res.Problems[0].Where != "UDNS_CONFIG" ||
						res.Problems[0].Key != "" || res.Problems[0].Message != unsafePathReason || e.stderr.String() != "" {
						t.Errorf("result %+v, stderr %q", res, e.stderr.String())
					}
				} else if e.stderr.String() != c.envMsg || e.stdout.String() != "" {
					t.Errorf("stdout %q, stderr %q, want stderr %q", e.stdout.String(), e.stderr.String(), c.envMsg)
				}
				assertPathHidden(t, e.stdout.String(), e.stderr.String())
			})
		}
	}
}

// TestConfigPathFlagWins checks that UDNS_CONFIG is not refused when --config names
// the file: it is not read, and never shown.
func TestConfigPathFlagWins(t *testing.T) {
	file := filepath.Join(t.TempDir(), "config.yaml")
	writeFile(t, file, "log:\n  level: warn\n")
	e := newTestEnv(t, map[string]string{"UDNS_CONFIG": unsafeConfigPaths["line break"]})
	if code := e.run("config", "check", "--json", "--config", file); code != exitOK {
		t.Fatalf("exit code %d, stderr %q", code, e.stderr.String())
	}
	if res := decodeCheck(t, e.stdout.String()); !res.Valid || res.File != file {
		t.Errorf("result %+v", res)
	}
	assertPathHidden(t, e.stdout.String(), e.stderr.String())
}

// TestUnsafePathMatchesConfig keeps unsafePath in step with the rule that the
// configuration applies to the values of keys that are not secret (D-0053): a path is
// refused exactly when the same text in log.file.dir is refused for its characters.
func TestUnsafePathMatchesConfig(t *testing.T) {
	var runes []rune
	for r := rune(0); r <= 0xa0; r++ {
		runes = append(runes, r)
	}
	runes = append(runes, 0xac, 0xad, 0xae, 0x061c, 0x180d, 0x180e, 0x180f, 0x200a, 0x200b, 0x200c, 0x200d, 0x200e,
		0x200f, 0x2027, 0x2028, 0x2029, 0x202a, 0x202e, 0x202f, 0x205f, 0x2060, 0x2061, 0x2065, 0x2066, 0x2069, 0x206a,
		0xfefe, 0xfeff, 0xff00, 0xfffd, 0x1f600)
	texts := []string{"/x\xffy", "/x\xc3y", "/x\xed\xa0\x80y"} // invalid UTF-8
	for _, r := range runes {
		if r == 0 {
			continue // no environment variable holds NUL
		}
		texts = append(texts, "/x"+string(r)+"y")
	}
	for _, text := range texts {
		e := newTestEnv(t, map[string]string{"UDNS_LOG_FILE_DIR": text})
		code := e.run("config", "check")
		refused := code == exitFailure && strings.Contains(e.stderr.String(), "holds a control character")
		if !refused && code != exitOK {
			t.Errorf("%q: exit code %d, stderr %q", text, code, e.stderr.String())
			continue
		}
		if unsafePath(text) != refused {
			t.Errorf("%q: unsafePath %v, refused by the configuration %v", text, unsafePath(text), refused)
		}
	}
}
