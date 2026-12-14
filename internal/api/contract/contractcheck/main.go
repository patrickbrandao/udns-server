// Command contractcheck checks openapi.yaml, the contract of the HTTP API, and whether the JSON that
// the server embeds is the same. `make contract` and `make contract-write` run it.
//
//	contractcheck [-write] openapi.yaml internal/api/openapi.json
package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/patrickbrandao/udns-server/internal/api/contract"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

// run returns 0, 1 when the contract is not right, and 2 when the command is not.
func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("contractcheck", flag.ContinueOnError)
	flags.SetOutput(stderr)
	write := flags.Bool("write", false, "write the JSON file instead of comparing it")
	if err := flags.Parse(args); err != nil || flags.NArg() != 2 {
		_, _ = fmt.Fprintln(stderr, "usage: contractcheck [-write] <openapi.yaml> <openapi.json>")
		return 2
	}
	source, target := flags.Arg(0), flags.Arg(1)
	fail := func(err error) int {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", source, err)
		return 1
	}
	text, err := os.ReadFile(source) //nolint:gosec // G304: the path is an argument of whoever runs the command
	if err != nil {
		return fail(err)
	}
	doc, err := contract.FromYAML(text)
	if err != nil {
		return fail(err)
	}
	c, err := contract.Load(doc)
	if err != nil {
		return fail(err)
	}
	if *write {
		if err := os.WriteFile(target, doc, 0o644); err != nil { //nolint:gosec // G306: a file of the repository, which everybody reads
			return fail(err)
		}
	}
	old, err := os.ReadFile(target) //nolint:gosec // G304: as above
	if err != nil || !bytes.Equal(old, doc) {
		return fail(fmt.Errorf("%s is not the same contract; run make contract-write", target))
	}
	_, _ = fmt.Fprintf(stdout, "contract: %d operations and %d codes of errors\n", len(c.Operations), len(c.Codes))
	return 0
}
