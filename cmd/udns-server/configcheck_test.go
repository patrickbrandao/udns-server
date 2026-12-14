package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"text/tabwriter"

	"github.com/patrickbrandao/udns-server/internal/config"
)

// tableWithTabwriter writes the result as config check did before task 034, aligning
// every line with text/tabwriter. It is the reference of the format.
func tableWithTabwriter(res configCheckResult) string {
	var b strings.Builder
	file := res.File
	if file == "" {
		file = "none (defaults and environment variables only)"
	}
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintf(tw, "Configuration file: %s\nDefaults: %s\n\n", file, profileNames[res.Defaults])
	_, _ = fmt.Fprintf(tw, "KEY\tVALUE\tSOURCE\n")
	for _, e := range res.Keys {
		value := e.Value
		if value == "" {
			value = `""`
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\n", e.Key, value, e.Source)
	}
	_ = tw.Flush()
	if len(res.Warnings) > 0 {
		b.WriteString("\nWarnings:\n")
		for _, w := range res.Warnings {
			b.WriteString("  " + w + "\n")
		}
	}
	b.WriteString("\nThe configuration is valid.\n")
	return b.String()
}

// checkResult loads a configuration as config check does.
func checkResult(t *testing.T, o config.Options) configCheckResult {
	t.Helper()
	cfg, err := config.Load(o)
	if err != nil {
		t.Fatal(err)
	}
	return configCheckResult{Valid: true, File: cfg.Path, Defaults: o.Profile.String(), Warnings: cfg.Warnings(), Keys: cfg.Entries()}
}

func options(path string, profile config.Profile, vars map[string]string) config.Options {
	return config.Options{
		Path:    path,
		Profile: profile,
		LookupEnv: func(k string) (string, bool) {
			v, ok := vars[k]
			return v, ok
		},
		Environ:  func() []string { return nil },
		Hostname: func() (string, error) { return "ns1.example.net", nil },
	}
}

// The text of config check keeps the format of a common configuration: the
// configurations of deploy/, the defaults, and values of up to maxAlignedValue
// characters, some of them not ASCII, align as text/tabwriter aligned them.
func TestConfigCheckTextFormat(t *testing.T) {
	var results []configCheckResult
	for path, profile := range map[string]config.Profile{
		filepath.Join("..", "..", "deploy", "examples", "config.yaml"): config.ProfileHost,
		filepath.Join("..", "..", "deploy", "dev", "config.yaml"):      config.ProfileContainer,
	} {
		results = append(results, checkResult(t, options(path, profile, nil)))
	}
	results = append(results, checkResult(t, options("", config.ProfileHost, nil)))
	// log.file.dir, data_dir followed by "/logs", is maxAlignedValue characters long.
	dataDir := "/srv/é/" + strings.Repeat("d", maxAlignedValue-len("/srv/é/")+1-len("/logs"))
	long := checkResult(t, options("", config.ProfileHost, map[string]string{
		"UDNS_DATA_DIR":          dataDir,
		"UDNS_SYNC_PEERS":        "ns2.example.net:2054,ns3.example.net:2054,ns4.example.net:2054",
		"UDNS_SYNC_GROUP_SECRET": strings.Repeat("ab", 32),
		"UDNS_HTTPS_CERT_FILE":   "/etc/letsencrypt/live/ns1.example.net/fullchain.pem",
		"UDNS_HTTPS_KEY_FILE":    "/etc/letsencrypt/live/ns1.example.net/privkey.pem",
	}))
	results = append(results, long)
	for _, res := range results {
		var b bytes.Buffer
		if err := writeConfigCheck(&b, res); err != nil {
			t.Fatal(err)
		}
		if want := tableWithTabwriter(res); b.String() != want {
			t.Errorf("%q: got\n%s\nwant\n%s", res.File, b.String(), want)
		}
	}
	// The longest value of the last result is maxAlignedValue characters long, and
	// sets the column.
	var b bytes.Buffer
	_ = writeConfigCheck(&b, long)
	if !strings.Contains(b.String(), " "+dataDir+"/logs  default\n") {
		t.Errorf("the widest aligned value is not followed by the gap:\n%s", b.String())
	}
}

// countingWriter counts the bytes and the calls of Write.
type countingWriter struct {
	bytes, writes int
	fail          bool
}

func (w *countingWriter) Write(p []byte) (int, error) {
	if w.fail {
		return 0, errors.New("write failed")
	}
	w.bytes += len(p)
	w.writes++
	return len(p), nil
}

// A value longer than maxAlignedValue is written on its line and leaves the other lines
// as they are: the size of the text, counted in bytes, grows with the size of the
// value, never with the size of the value times the number of keys. The text goes
// through a buffer, written in few calls (task 034).
func TestConfigCheckTextIsProportional(t *testing.T) {
	base := checkResult(t, options("", config.ProfileHost, nil))
	var short countingWriter
	if err := writeConfigCheck(&short, base); err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{maxAlignedValue + 1, 1000, 64 << 10, 1 << 20} {
		res := base
		res.Keys = append([]config.Entry(nil), base.Keys...)
		long := strings.Repeat("x", size)
		for i := range res.Keys {
			if res.Keys[i].Key == "dns.rate_limit_exempt" {
				res.Keys[i].Value = long
			}
		}
		var w countingWriter
		if err := writeConfigCheck(&w, res); err != nil {
			t.Fatal(err)
		}
		// The long value replaces `""` and adds its own bytes, and the gap after it.
		if want := short.bytes + size - len(`""`) - (base.widestValue() - len(`""`)); w.bytes != want {
			t.Errorf("value of %d bytes: %d bytes written, want %d (%d without it)", size, w.bytes, want, short.bytes)
		}
		if limit := w.bytes/4096 + 2; w.writes > limit {
			t.Errorf("value of %d bytes: %d calls of Write, want at most %d", size, w.writes, limit)
		}
	}

	// An error of the output is returned.
	if err := writeConfigCheck(&countingWriter{fail: true}, base); err == nil {
		t.Error("an error of the output is not returned")
	}
}

// widestValue returns the width of the widest value of the result, as written.
func (res configCheckResult) widestValue() int {
	n := len("VALUE")
	for _, e := range res.Keys {
		v := e.Value
		if v == "" {
			v = `""`
		}
		n = max(n, len(v))
	}
	return n
}

// The command reads a valid file of a long list of addresses, and its text output
// grows in proportion to the file: before task 034, a file of 64 KB gave 3.87 MB.
func TestConfigCheckLongListOutput(t *testing.T) {
	dir := t.TempDir()
	var b strings.Builder
	b.WriteString("dns:\n  rate_limit_exempt:\n")
	for i := range 4000 {
		b.WriteString("    - 10." + strconv.Itoa(i/250) + "." + strconv.Itoa(i%250) + ".0/24\n")
	}
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	e := newTestEnv(t, nil)
	if code := e.run("config", "check", "--config", path); code != exitOK {
		t.Fatalf("exit code %d, stderr %q", code, e.stderr.String())
	}
	out := e.stdout.String()
	if !strings.Contains(out, "10.15.249.0/24") || !strings.HasSuffix(out, "\nThe configuration is valid.\n") {
		t.Errorf("output:\n%.2000s", out)
	}
	if limit := b.Len() + 16<<10; len(out) > limit {
		t.Errorf("a file of %d bytes gave %d bytes of output, want at most %d", b.Len(), len(out), limit)
	}
	// The other lines keep the width of the common values.
	for line := range strings.SplitSeq(out, "\n") {
		if !strings.Contains(line, "10.0.0.0/24") && len(line) > 200 {
			t.Errorf("a line of %d bytes: %.200q", len(line), line)
		}
	}
}
