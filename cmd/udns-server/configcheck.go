package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"

	"github.com/patrickbrandao/udns-server/internal/config"
)

// configCheckResult is the output of config check --json. The field names are part of
// the command line contract.
type configCheckResult struct {
	Valid bool `json:"valid"`
	// File is the configuration file that was read, or the one looked for when the
	// configuration is invalid; "" when no file was read.
	File string `json:"file"`
	// Defaults is the set of defaults that applies: "host", or "image" in the Docker image.
	Defaults string          `json:"defaults"`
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
	res := configCheckResult{Defaults: opts.Profile.String(), Problems: []configProblem{}, Warnings: []string{}, Keys: []config.Entry{}}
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

// maxAlignedValue is the widest value, in characters, that sets the width of the
// column of values in the text of config check. A longer value is written whole, with
// its source after it on its line, and leaves the other lines as they are, so that one
// long list cannot pad every line of the table: the output stays in proportion to the
// configuration (task 034). The values of a common configuration, such as paths, URLs
// and short lists, are narrower, and keep the alignment of every line.
const maxAlignedValue = 80

// tableGap is the space between two columns of the table.
const tableGap = 2

// profileNames describes, in the text of config check, the sets of defaults.
var profileNames = map[string]string{
	config.ProfileHost.String():      "host installation",
	config.ProfileContainer.String(): "Docker image",
}

// writeConfigCheck writes a valid result as text: the file, the set of defaults, a table of the keys, the
// warnings and a last line saying that the configuration is valid. The text goes
// through a buffer, written to w at the end.
func writeConfigCheck(w io.Writer, res configCheckResult) error {
	file := res.File
	if file == "" {
		file = "none (defaults and environment variables only)"
	}
	bw := bufio.NewWriter(w)
	printf(bw, "Configuration file: %s\nDefaults: %s\n\n", file, profileNames[res.Defaults])
	rows := make([][3]string, 0, len(res.Keys)+1)
	rows = append(rows, [3]string{"KEY", "VALUE", "SOURCE"})
	for _, e := range res.Keys {
		value := e.Value
		if value == "" {
			value = `""`
		}
		rows = append(rows, [3]string{e.Key, value, e.Source})
	}
	keyWidth, valueWidth := 0, 0
	for _, row := range rows {
		keyWidth = max(keyWidth, utf8.RuneCountInString(row[0]))
		if n := utf8.RuneCountInString(row[1]); n <= maxAlignedValue {
			valueWidth = max(valueWidth, n)
		}
	}
	for _, row := range rows {
		writeCell(bw, row[0], keyWidth)
		writeCell(bw, row[1], valueWidth)
		_, _ = bw.WriteString(row[2])
		_ = bw.WriteByte('\n')
	}
	if len(res.Warnings) > 0 {
		printf(bw, "\nWarnings:\n")
		for _, warning := range res.Warnings {
			printf(bw, "  %s\n", warning)
		}
	}
	_, _ = bw.WriteString("\nThe configuration is valid.\n")
	return bw.Flush()
}

// writeCell writes text and the spaces that take it to width characters, then the gap
// to the next column. Text wider than width gets only the gap.
func writeCell(bw *bufio.Writer, text string, width int) {
	_, _ = bw.WriteString(text)
	pad := max(width-utf8.RuneCountInString(text), 0) + tableGap
	for range pad {
		_ = bw.WriteByte(' ')
	}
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
