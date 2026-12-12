package main

import (
	"encoding/json"
	"errors"
	"io"
	"text/tabwriter"

	"github.com/patrickbrandao/udns-server/internal/config"
)

// configCheckResult is the output of config check --json. The field names are part of
// the command line contract.
type configCheckResult struct {
	Valid bool `json:"valid"`
	// File is the configuration file that was read, or the one looked for when the
	// configuration is invalid; "" when no file was read.
	File     string          `json:"file"`
	Problems []configProblem `json:"problems"`
	Omitted  int             `json:"omitted"`
	Warnings []string        `json:"warnings"`
	Keys     []config.Entry  `json:"keys"`
}

type configProblem struct {
	Where   string `json:"where"`
	Key     string `json:"key"`
	Message string `json:"message"`
}

func runConfigCheck(sys *system, args []string) int {
	fs := newFlagSet("config check", "[--config <file>] [--json]",
		"Validate the configuration and show every key with its value and source. Secrets are never shown.")
	path := fs.configFlag()
	asJSON := fs.jsonFlag()
	if code, done := fs.parse(sys, args); done {
		return code
	}
	if code, done := fs.checkConfig(sys, *path); done {
		return code
	}

	cfg, opts, err := sys.loadConfig(*path)
	res := configCheckResult{Problems: []configProblem{}, Warnings: []string{}, Keys: []config.Entry{}}
	if err != nil {
		var cerr *config.Error
		if !errors.As(err, &cerr) {
			printf(sys.stderr, "%s config check: %v\n", programName, err)
			return exitFailure
		}
		// A path refused by unsafePath is never shown, not even in --json.
		if file, _ := config.ResolvePath(opts); !unsafePath(file) {
			res.File = file
		}
		res.Omitted = cerr.Omitted
		for _, p := range cerr.Problems {
			res.Problems = append(res.Problems, configProblem{Where: p.Where, Key: p.Key, Message: p.Message})
		}
		if *asJSON {
			return writeJSON(sys, "config check", res, exitFailure)
		}
		printf(sys.stderr, "%v\n", err)
		return exitFailure
	}

	res.Valid = true
	res.File = cfg.Path
	res.Warnings = append(res.Warnings, cfg.Warnings()...)
	res.Keys = cfg.Entries()
	if *asJSON {
		return writeJSON(sys, "config check", res, exitOK)
	}
	if err := writeConfigCheck(sys.stdout, res); err != nil {
		printf(sys.stderr, "%s config check: %v\n", programName, err)
		return exitFailure
	}
	return exitOK
}

// writeConfigCheck writes a valid result as text: the file, a table of the keys, the
// warnings and a last line saying that the configuration is valid.
func writeConfigCheck(w io.Writer, res configCheckResult) error {
	file := res.File
	if file == "" {
		file = "none (defaults and environment variables only)"
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	printf(tw, "Configuration file: %s\n\n", file)
	printf(tw, "KEY\tVALUE\tSOURCE\n")
	for _, e := range res.Keys {
		value := e.Value
		if value == "" {
			value = `""`
		}
		printf(tw, "%s\t%s\t%s\n", e.Key, value, e.Source)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if len(res.Warnings) > 0 {
		printf(w, "\nWarnings:\n")
		for _, warning := range res.Warnings {
			printf(w, "  %s\n", warning)
		}
	}
	_, err := io.WriteString(w, "\nThe configuration is valid.\n")
	return err
}

// writeJSON writes v as one line of JSON and returns code, or exitFailure when the
// output cannot be written.
func writeJSON(sys *system, name string, v any, code int) int {
	if err := json.NewEncoder(sys.stdout).Encode(v); err != nil {
		printf(sys.stderr, "%s %s: %v\n", programName, name, err)
		return exitFailure
	}
	return code
}
