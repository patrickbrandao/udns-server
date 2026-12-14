package main

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/config"
)

// markerFile writes a marker of the image with text, in a folder of its own.
func markerFile(t *testing.T, text string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "marker")
	if err := os.WriteFile(p, []byte(text), 0o400); err != nil {
		t.Fatal(err)
	}
	return p
}

// brokenMarkers returns, by name, markers that are there and are not the one of the image.
func brokenMarkers(t *testing.T) map[string]string {
	t.Helper()
	dir := t.TempDir()
	link := func(name, target string) string {
		p := filepath.Join(dir, name)
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	broken := map[string]string{
		"empty":              markerFile(t, ""),
		"other text":         markerFile(t, "host\n"),
		"no line end":        markerFile(t, "container"),
		"more text":          markerFile(t, "container\ncontainer\n"),
		"folder":             dir,
		"below a file":       filepath.Join(markerFile(t, imageMarkerText), "marker"),
		"link to nothing":    link("nothing", filepath.Join(dir, "missing")),
		"link to the marker": link("marker", markerFile(t, imageMarkerText)),
	}
	locked := markerFile(t, imageMarkerText)
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	if f, err := os.Open(locked); errors.Is(err, fs.ErrPermission) {
		broken["unreadable"] = locked
	} else if err == nil { // the superuser reads it anyway
		_ = f.Close()
	}
	return broken
}

func TestReadProfile(t *testing.T) {
	if p, err := readProfile(filepath.Join(t.TempDir(), "missing")); err != nil || p != config.ProfileHost {
		t.Errorf("without a marker: %v, %v; want the host", p, err)
	}
	if p, err := readProfile(markerFile(t, imageMarkerText)); err != nil || p != config.ProfileContainer {
		t.Errorf("with the marker: %v, %v; want the image", p, err)
	}
	for name, marker := range brokenMarkers(t) {
		if _, err := readProfile(marker); err == nil || !strings.Contains(err.Error(), marker) {
			t.Errorf("%s: error %v, want one that names %s", name, err, marker)
		}
	}
}

// TestImageMarker checks the path and the text that the Dockerfile writes, which nothing of the
// environment changes.
func TestImageMarker(t *testing.T) {
	if got := newSystem(io.Discard, io.Discard).imageMarker; got != "/.udns-server-image" {
		t.Errorf("marker %q", got)
	}
	if imageMarkerText != "container\n" {
		t.Errorf("text %q", imageMarkerText)
	}
}

// TestRunProfileDefaults checks the defaults of specs/016 that differ, on a host and in the
// image, and that a variable still wins over them.
func TestRunProfileDefaults(t *testing.T) {
	keys := []string{"data_dir", "dns.listen", "http.listen", "https.listen"}
	for _, tt := range []struct {
		name, marker, text string
		want               []string
	}{
		{"host", filepath.Join(t.TempDir(), "missing"), "host installation", []string{"/var/lib/udns/server", ":53", ":80", ":443"}},
		{"image", markerFile(t, imageMarkerText), "Docker image", []string{"/data", ":2053", ":2080", ":2443"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			args := []string{"config", "check", "--json"}
			for _, dns := range []string{"", ":5353"} {
				e := newTestEnv(t, nil)
				delete(e.vars, "UDNS_DATA_DIR")
				delete(e.vars, "UDNS_HTTP_LISTEN")
				want := slices.Clone(tt.want)
				if dns != "" {
					e.vars["UDNS_DNS_LISTEN"] = dns
					want[1] = dns
				}
				e.sys.imageMarker = tt.marker
				if code := e.within(endLimit, args, func() int { return runSystem(e.sys, args) }); code != exitOK {
					t.Fatalf("exit code %d: %s", code, e.stderr.String())
				}
				res := decodeCheck(t, e.stdout.String())
				if res.Defaults != tt.name {
					t.Errorf("defaults %q, want %q", res.Defaults, tt.name)
				}
				for i, k := range keys {
					if got := entry(t, res, k).Value; got != want[i] {
						t.Errorf("%s = %v, want %s", k, got, want[i])
					}
				}
			}

			e := newTestEnv(t, nil)
			e.sys.imageMarker = tt.marker
			if code := runSystem(e.sys, args[:2]); code != exitOK || !strings.Contains(e.stdout.String(), "\nDefaults: "+tt.text+"\n") {
				t.Errorf("exit code %d, stderr %q, text:\n%s", code, e.stderr.String(), e.stdout.String())
			}

			// An invalid configuration says it too: it may be why the file was not found.
			e = newTestEnv(t, map[string]string{"UDNS_LOG_LEVEL": "loud"})
			e.sys.imageMarker = tt.marker
			if code := runSystem(e.sys, args); code != exitFailure || decodeCheck(t, e.stdout.String()).Defaults != tt.name {
				t.Errorf("invalid configuration: exit code %d, %s", code, e.stdout.String())
			}
		})
	}
}

// TestRunBrokenMarker runs each command with a marker that is not the one of the image. The
// signals of the system are the fake ones of newTestEnv: the real ones would leave SIGPIPE
// ignored, which every child started by a later test would inherit, and SIGTERM, SIGINT and
// SIGHUP parked in the test process, as the process ends (task 043).
// TestProcessBrokenMarker runs the real process.
func TestRunBrokenMarker(t *testing.T) {
	marker := markerFile(t, "host\n")
	for _, args := range [][]string{{"serve"}, {"healthcheck"}, {"config", "check"}, {"group", "secret"}, {"version"}, {"help"}} {
		e := newTestEnv(t, nil)
		e.sys.imageMarker = marker
		if code := e.within(endLimit, args, func() int { return runSystem(e.sys, args) }); code != exitFailure {
			t.Errorf("%q: exit code = %d, want %d", args, code, exitFailure)
		}
		if !strings.Contains(e.stderr.String(), marker+" has an unexpected content") || e.stdout.String() != "" {
			t.Errorf("%q: stdout %q, stderr %q", args, e.stdout.String(), e.stderr.String())
		}
		want := []string{"ignore broken pipe", "notify SIGTERM,SIGINT", "notify SIGHUP", "notify SIGTERM,SIGINT,SIGHUP",
			"stop SIGTERM,SIGINT", "stop SIGHUP"}
		if events := e.signalEvents(); !slices.Equal(events, want) {
			t.Errorf("%q: signal events %q, want %q", args, events, want)
		}
	}
}
