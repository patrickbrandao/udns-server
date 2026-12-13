// Command crash proves that each batch is written whole or not at all when the process dies in
// the middle (specs/007, RF-01; docs/development.md, "Interrupted writes").
//
// It starts another process, which writes batches with internal/store as the product does, kills
// it with SIGKILL at a random moment, checks a copy of what it left and starts the next one over the
// original, many times. Then it says in which points the process really was when it died.
//
// SIGKILL ends the process and not the system: what the process had given to the system is kept,
// whether or not it had reached the disk. So this proves nothing about a power failure.
//
// scripts/check-crash.sh runs it in a container. Nothing here is part of the binary of the product.
package main

import (
	"context"
	crand "crypto/rand"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

// runLimit is for everything, which takes a few minutes when nothing is wrong.
const runLimit = 30 * time.Minute

// writerCommand, as the first argument, makes this program the writer.
const writerCommand = "write"

func main() {
	if len(os.Args) == 3 && os.Args[1] == writerCommand {
		if err := writerMain(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := crash(ctx, os.Args[1:], os.Stdout, writerProcess)
	stop()
	if err != nil {
		fmt.Fprintf(os.Stderr, "crash: FAIL %v\n", err)
		os.Exit(1)
	}
}

// writerProcess returns this program as a writer over dir.
func writerProcess(ctx context.Context, dir string) *exec.Cmd {
	program, err := os.Executable()
	if err != nil {
		program = os.Args[0]
	}
	return exec.CommandContext(ctx, program, writerCommand, dir) //nolint:gosec // G204: this program itself
}

// crash reads the arguments and does everything.
func crash(ctx context.Context, args []string, out io.Writer, newCommand func(context.Context, string) *exec.Cmd) (err error) {
	r := &runner{out: out, newCommand: newCommand, perLife: 15}
	flags := flag.NewFlagSet("crash", flag.ContinueOnError)
	flags.SetOutput(out)
	flags.IntVar(&r.wanted, "n", 600, "how many `interruptions`")
	flags.IntVar(&r.perPoint, "min", 5, "the least `times` for each point and each path of the summary; there are up to twice as many interruptions to get there, and only a path with less fails")
	flags.Uint64Var(&r.seed, "seed", 0, "the `seed` of the steps and of the delays; 0 draws one")
	dir := flags.String("dir", "", "the `folder` for the data folders (default: the one for temporary files)")
	flags.StringVar(&r.keep, "keep", "", "the `folder` that gets the data folder of a failure")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	if r.wanted < 1 || r.perPoint < 0 {
		return fmt.Errorf("-n is %d and -min is %d: there has to be at least one interruption, and the minimum is not negative", r.wanted, r.perPoint)
	}
	for r.seed == 0 {
		var b [8]byte
		_, _ = crand.Read(b[:]) // never fails
		r.seed = binary.BigEndian.Uint64(b[:])
	}
	_, _ = fmt.Fprintf(out, "crash: seed %d (-seed %[1]d repeats the same steps)\n", r.seed)

	ctx, cancel := context.WithTimeoutCause(ctx, runLimit, fmt.Errorf("not done in %v", runLimit))
	defer cancel()
	if r.dir, err = os.MkdirTemp(*dir, "crash-"); err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(r.dir)) }()
	copies, err := os.MkdirTemp("", "crash-copies-")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(copies)) }()
	r.copies = filepath.Join(copies, "data")
	return r.run(ctx)
}
