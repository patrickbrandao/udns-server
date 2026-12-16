package main

import "io"

func runLicenses(sys *system, args []string) int {
	fs := newFlagSet("licenses", "", "Show the license of udns-server and the third-party notices of this binary.")
	if code, done := fs.parse(sys, args); done {
		return code
	}

	if _, err := io.WriteString(sys.stdout, embeddedLicenses); err != nil {
		printf(sys.stderr, "%s licenses: %v\n", programName, err)
		return exitFailure
	}
	return exitOK
}
