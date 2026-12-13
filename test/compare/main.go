// Command compare asks our server and other authoritative DNS servers the same questions, about
// the same zones, and fails when an answer of ours is not equivalent and the difference is not in
// the list of acceptedDifferences, or when one of that list is no longer there (specs/005;
// D-0032; docs/development.md, "Comparison with other DNS servers").
//
// It runs in a container that has the other servers (test/compare/Dockerfile), started by
// scripts/check-compare.sh, and writes only in the folder for temporary files. Ours is the code of
// the product, in this process: internal/dns makes the zones, and server.Listen answers. Nothing
// here is part of the binary of the product, and the messages are written and read by wire.go, not
// by internal/dns.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"
)

const (
	// startLimit is for a server to load the zones, in a machine that may be very busy.
	startLimit = 2 * time.Minute
	// runLimit is for everything, which takes less than a minute when nothing is wrong.
	runLimit = 30 * time.Minute
	// shownDifferences is how many differences are printed whole.
	shownDifferences = 10
	shownNames       = 200
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := compare(ctx, "", os.Stdout, daemons, acceptedDifferences)
	stop()
	if err != nil {
		fmt.Fprintf(os.Stderr, "compare: %v\n", err)
		os.Exit(1)
	}
}

// errFailed means that the comparison was done and did not pass.
var errFailed = errors.New("failed: see above")

// compare starts all the servers, with their files in dir (the folder for temporary files when it
// is empty), compares them and says what it found.
func compare(ctx context.Context, dir string, out io.Writer, others []daemon, list []accepted) error {
	ctx, cancel := context.WithTimeoutCause(ctx, runLimit, fmt.Errorf("not done in %v", runLimit))
	defer cancel()
	zones, err := readZones()
	if err != nil {
		return err
	}
	c, stop, err := prepare(ctx, zones)
	if err != nil {
		return err
	}
	defer stop()
	if dir, err = os.MkdirTemp(dir, "compare-"); err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	for i := range others {
		d := &others[i]
		p, err := d.start(ctx, dir, zones)
		if err != nil {
			return fmt.Errorf("%s: %w", d.name, err)
		}
		defer p.stop()
		for j := range zones {
			if err := waitReady(ctx, p.address, zones[j].name, p.done, startLimit); err != nil {
				return fmt.Errorf("%s, zone %s: %w\n%s", p.name, zones[j].name, err, indent(p.log.String()))
			}
		}
		_, _ = fmt.Fprintf(out, "compare: %s: %s\n", p.name, d.versionOf(ctx))
		c.others = append(c.others, target{name: p.name, address: p.address})
	}
	return c.report(ctx, out, list)
}

// prepare starts our servers, with the zones and without any, and makes the questions.
func prepare(ctx context.Context, zones []zone) (c *comparison, stop func(), err error) {
	made, err := buildZones(zones)
	if err != nil {
		return nil, nil, err
	}
	names, err := questionNames(zones, questionFile)
	if err != nil {
		return nil, nil, err
	}
	questions, err := allQuestions(names)
	if err != nil {
		return nil, nil, err
	}
	letters, err := zoneLetters(zones)
	if err != nil {
		return nil, nil, err
	}
	logs := &problems{}
	whole, address, err := listenOurs(ctx, made, logs)
	if err != nil {
		return nil, nil, err
	}
	empty, pending, err := listenOurs(ctx, nil, logs)
	if err != nil {
		_ = whole.Shutdown(ctx)
		return nil, nil, err
	}
	return &comparison{
		ours: target{name: "udns", address: address.String(), pending: pending.String()}, logs: logs,
		names: names, questions: questions, messages: rawMessages(), letters: letters,
		workers: 8, patience: defaultPatience, attempts: defaultAttempts, grace: 2 * time.Second,
	}, func() {
		_ = whole.Shutdown(ctx)
		_ = empty.Shutdown(ctx)
	}, nil
}

// report does the comparison and writes what it found. The error is errFailed when it did not
// pass.
func (c *comparison) report(ctx context.Context, out io.Writer, list []accepted) error {
	say := func(format string, args ...any) { _, _ = fmt.Fprintf(out, "compare: "+format+"\n", args...) }
	start := time.Now()
	r := c.run(ctx)
	if r.failed != nil {
		return fmt.Errorf("the comparison was not done: %w", r.failed)
	}
	v, err := judge(r.differences, list)
	if err != nil {
		return err
	}
	r.broken = append(r.broken, anyRules(c.ours.name, c.names, r.seen)...)
	r.broken = append(r.broken, rowRules(c.ours.name, r.seen)...)
	logged := c.logs.all()

	for i, n := range v.counts {
		a := &list[i]
		say("accepted, %d answers of %v, in %s: %s", n, a.servers, a.fields, a.reason)
	}
	show(out, "in the log of our server, which has nothing to say about these questions", shownNames, logged)
	show(out, "wrong by specs/005, or not a DNS message", shownDifferences, r.broken)
	var unexpected []string
	for _, d := range v.unexpected {
		unexpected = append(unexpected, fmt.Sprintf("%s: differs in %s\n  ours:\n%s  %s:\n%s",
			d.subject, d.fields, indent(d.ours.String()), d.server, indent(d.theirs.String())))
	}
	show(out, "different, by name", shownNames, summary(v.unexpected))
	show(out, "different, and not in the list of accepted differences (test/compare/accepted.go)", shownDifferences, unexpected)
	show(out, "accepted differences that are no longer there: take them out of test/compare/accepted.go", shownNames, v.stale)
	say("%d names, %d questions and %d messages over UDP and TCP, asked to ours and to %d servers in %v",
		len(c.names), len(c.questions), len(c.messages), len(c.others), time.Since(start).Round(time.Second))
	say("%d differences, %d of them accepted, %d new, %d gone; %d answers wrong by themselves; %d lines in our log",
		len(r.differences), len(r.differences)-len(v.unexpected), len(v.unexpected), len(v.stale), len(r.broken), len(logged))
	if len(r.broken)+len(v.unexpected)+len(v.stale)+len(logged) > 0 {
		return errFailed
	}
	return nil
}

func show(out io.Writer, title string, most int, lines []string) {
	for i, line := range lines {
		if i == most {
			_, _ = fmt.Fprintf(out, "... and %d more\n", len(lines)-i)
			return
		}
		if i == 0 {
			_, _ = fmt.Fprintf(out, "\n--- %d %s\n", len(lines), title)
		}
		_, _ = fmt.Fprintln(out, line)
	}
}

// summary returns a line for each name and server, with the types and the modes that differ.
func summary(differences []difference) []string {
	type key struct{ server, name, fields string }
	type cells struct{ types, modes []string }
	found := make(map[key]*cells)
	var order []key
	for _, d := range differences {
		k := key{d.server, d.name, d.fields}
		c := found[k]
		if c == nil {
			c = &cells{}
			found[k] = c
			order = append(order, k)
		}
		if !slices.Contains(c.types, d.typ) {
			c.types = append(c.types, d.typ)
		}
		if !slices.Contains(c.modes, d.mode) {
			c.modes = append(c.modes, d.mode)
		}
	}
	lines := make([]string, len(order))
	for i, k := range order {
		c := found[k]
		lines[i] = fmt.Sprintf("%s: %s: %s: %s over %s", k.server, k.name, k.fields, strings.Join(c.types, " "), strings.Join(c.modes, " "))
	}
	return lines
}
