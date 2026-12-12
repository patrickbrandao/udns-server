// Command udns-server is an authoritative-only DNS server.
package main

import (
	"fmt"
	"io"
	"os"
)

// Exit codes shared by every command (specs/016).
const (
	exitOK      = 0
	exitFailure = 1
	exitUsage   = 2
)

const programName = "udns-server"

// command is a subcommand of the udns-server binary.
type command struct {
	name    string
	summary string
	run     func(args []string, stdout, stderr io.Writer) int
}

// commands lists the available subcommands, in the order shown by the usage text.
var commands = []command{
	{name: "version", summary: "show version, commit and platform", run: runVersion},
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run executes the command line and returns the process exit code.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		writeUsage(stderr)
		return exitUsage
	}

	switch args[0] {
	case "help", "-h", "-help", "--help":
		writeUsage(stdout)
		return exitOK
	}

	for _, c := range commands {
		if c.name == args[0] {
			return c.run(args[1:], stdout, stderr)
		}
	}

	printf(stderr, "%s: unknown command %q\n", programName, args[0])
	printf(stderr, "Run '%s help' for usage.\n", programName)
	return exitUsage
}

func writeUsage(w io.Writer) {
	printf(w, "Usage: %s <command> [options]\n\nCommands:\n", programName)
	for _, c := range commands {
		printf(w, "  %-10s %s\n", c.name, c.summary)
	}
	printf(w, "\nRun '%s <command> -h' for the options of a command.\n", programName)
}

// printf writes usage and error messages to a terminal stream. A failed write there
// cannot be reported anywhere else, so the error is ignored on purpose.
func printf(w io.Writer, format string, a ...any) {
	_, _ = fmt.Fprintf(w, format, a...)
}
