package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"runtime"
	"runtime/debug"
)

// Build metadata, injected at build time. date is the commit date in UTC, not the build
// date (specs/016), so that the same commit always reports the same date:
//
//	go build -ldflags "-X main.version=0.0.1 -X main.commit=$(git rev-parse HEAD) \
//	  -X main.date=$(TZ=UTC0 git log -1 --date=format-local:%Y-%m-%dT%H:%M:%SZ --format=%cd)" \
//	  ./cmd/udns-server
//
// Without injection, version is "dev", and commit and date come from the VCS data that
// the Go toolchain embeds in the binary (the commit and its date), or are "unknown".
var (
	version = "dev"
	commit  = ""
	date    = ""
)

const unknown = "unknown"

// versionInfo is the output of the version command. The JSON field names are part of
// the command line contract.
type versionInfo struct {
	Version  string `json:"version"`
	Commit   string `json:"commit"`
	Date     string `json:"date"`
	Go       string `json:"go"`
	Platform string `json:"platform"`
}

// currentVersion returns the metadata of the running binary.
func currentVersion() versionInfo {
	return resolveVersion(version, commit, date, debug.ReadBuildInfo)
}

// resolveVersion combines the injected values with the VCS data embedded by the Go
// toolchain. Injected values always win.
func resolveVersion(ver, rev, committed string, readBuildInfo func() (*debug.BuildInfo, bool)) versionInfo {
	if ver == "" {
		ver = "dev"
	}

	if rev == "" || committed == "" {
		vcsRev, vcsTime, modified := vcsSettings(readBuildInfo)
		if rev == "" && vcsRev != "" {
			rev = vcsRev
			if modified {
				rev += "-dirty"
			}
		}
		if committed == "" {
			committed = vcsTime
		}
	}

	if rev == "" {
		rev = unknown
	}
	if committed == "" {
		committed = unknown
	}

	return versionInfo{
		Version:  ver,
		Commit:   rev,
		Date:     committed,
		Go:       runtime.Version(),
		Platform: runtime.GOOS + "/" + runtime.GOARCH,
	}
}

func vcsSettings(readBuildInfo func() (*debug.BuildInfo, bool)) (revision, when string, modified bool) {
	info, ok := readBuildInfo()
	if !ok || info == nil {
		return "", "", false
	}
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			revision = s.Value
		case "vcs.time":
			when = s.Value
		case "vcs.modified":
			modified = s.Value == "true"
		}
	}
	return revision, when, modified
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	asJSON := fs.Bool("json", false, "print the result as JSON")

	usage := func(w io.Writer) {
		printf(w, "Usage: %s version [--json]\n\nShow version, commit and platform.\n\nOptions:\n", programName)
		printf(w, "  --json  print the result as JSON\n")
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usage(stdout)
			return exitOK
		}
		printf(stderr, "%s version: %v\n", programName, err)
		usage(stderr)
		return exitUsage
	}
	if fs.NArg() > 0 {
		printf(stderr, "%s version: unexpected argument %q\n", programName, fs.Arg(0))
		usage(stderr)
		return exitUsage
	}

	if err := writeVersion(stdout, currentVersion(), *asJSON); err != nil {
		printf(stderr, "%s version: %v\n", programName, err)
		return exitFailure
	}
	return exitOK
}

func writeVersion(w io.Writer, v versionInfo, asJSON bool) error {
	if asJSON {
		enc := json.NewEncoder(w)
		return enc.Encode(v)
	}
	_, err := fmt.Fprintf(w, "%s %s\ncommit:   %s\ndate:     %s\ngo:       %s\nplatform: %s\n",
		programName, v.Version, v.Commit, v.Date, v.Go, v.Platform)
	return err
}
