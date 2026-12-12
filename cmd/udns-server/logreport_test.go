package main

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	ulog "github.com/patrickbrandao/udns-server/internal/log"
)

// wantLostReport builds, from the final counts of a logger, the report that flushLogs
// must write after a shutdown (task 029): the reason why the shutdown gave up, if it
// did, then one line per entry queue with records that did not get in, then one line
// per destination that lost records, with its dropped and failed records apart. No
// count is added to another.
func wantLostReport(st ulog.Stats, gaveUp string) string {
	var b strings.Builder
	if gaveUp != "" {
		fmt.Fprintf(&b, "udns-server serve: the logs were not fully written within 5s (%s)\n", gaveUp)
	}
	if st.General.Dropped > 0 {
		fmt.Fprintf(&b, "udns-server serve: log records lost: queue general: %d not queued\n", st.General.Dropped)
	}
	if st.Security.Dropped > 0 {
		fmt.Fprintf(&b, "udns-server serve: log records lost: queue security: %d not queued\n", st.Security.Dropped)
	}
	for _, d := range st.Destinations {
		if d.Dropped > 0 || d.Failed > 0 {
			fmt.Fprintf(&b, "udns-server serve: log records lost: destination %s: %d dropped, %d failed\n",
				d.Destination, d.Dropped, d.Failed)
		}
	}
	return b.String()
}

// destStats returns the counts of destination d.
func destStats(t *testing.T, st ulog.Stats, d ulog.Destination) ulog.DestinationStats {
	t.Helper()
	for _, ds := range st.Destinations {
		if ds.Destination == d {
			return ds
		}
	}
	t.Fatalf("stats %+v without %s", st, d)
	return ulog.DestinationStats{}
}

// flushTest starts a logger for the destinations of service records, logs n records
// and runs flushLogs. With giveUp, the shutdown has no time left and gives up at once.
// It returns the standard error and the final counts.
func flushTest(t *testing.T, opts ulog.Options, n int, giveUp bool) (string, ulog.Stats) {
	t.Helper()
	e := newTestEnv(t, nil)
	// The report waits for its write, which never blocks here, instead of stderrWait:
	// the test reads the standard error once the report is there (task 035).
	e.sys.stderrWait = startTimeout
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if giveUp {
		cancel()
	}
	opts.Server = "ns1.test"
	opts.File.Dir = filepath.Join(t.TempDir(), "logs")
	logger, err := ulog.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	for i := range n {
		logger.Info("record", ulog.Int("i", i))
	}
	s := &server{sys: e.sys, logger: logger}
	s.flushLogs(ctx)
	return e.stderr.String(), logger.Stats()
}

// TestFlushLogsReport reproduces the review of task 020: the report of the shutdown
// added up the dropped records of every destination, counted a record once per
// destination, and left out the failed records and the records that never got into a
// queue. Now it matches the counts of the logger, destination by destination.
func TestFlushLogsReport(t *testing.T) {
	t.Run("stuck destination", func(t *testing.T) {
		t.Parallel()
		stuck := &blockingWriter{release: make(chan struct{})}
		t.Cleanup(stuck.unblock)
		// A shutdown that has no time left gives up at once: the records still queued
		// for the stuck standard output, and maybe for the file, are dropped.
		stderr, st := flushTest(t, ulog.Options{
			Service: []ulog.Destination{ulog.DestStdout, ulog.DestFile},
			Stdout:  stuck,
		}, 50, true)
		if stdout := destStats(t, st, ulog.DestStdout); stdout.Dropped == 0 {
			t.Fatalf("stats %+v: the stuck standard output dropped nothing", st)
		}
		if want := wantLostReport(st, "context canceled"); stderr != want {
			t.Errorf("stderr:\n%s\nwant:\n%s", stderr, want)
		}
	})

	t.Run("failing destination", func(t *testing.T) {
		t.Parallel()
		stderr, st := flushTest(t, ulog.Options{
			Service: []ulog.Destination{ulog.DestStdout, ulog.DestFile},
			Stdout:  failingWriter{},
		}, 20, false)
		if stdout := destStats(t, st, ulog.DestStdout); stdout.Failed != 20 || stdout.Dropped != 0 {
			t.Fatalf("stats %+v: want 20 records failed on the standard output", st)
		}
		// The shutdown ended in time, and the failed records are still reported.
		want := "udns-server serve: log records lost: destination stdout: 0 dropped, 20 failed\n"
		if stderr != want || wantLostReport(st, "") != want {
			t.Errorf("stderr %q, want %q", stderr, want)
		}
	})

	t.Run("full queue", func(t *testing.T) {
		t.Parallel()
		stuck := &blockingWriter{release: make(chan struct{})}
		t.Cleanup(stuck.unblock)
		stderr, st := flushTest(t, ulog.Options{
			Service:         []ulog.Destination{ulog.DestStdout, ulog.DestFile},
			Stdout:          stuck,
			GeneralCapacity: 1,
			OutputCapacity:  1,
		}, 2000, true)
		t.Logf("stats %+v", st)
		if want := wantLostReport(st, "context canceled"); stderr != want {
			t.Errorf("stderr:\n%s\nwant:\n%s", stderr, want)
		}
	})

	t.Run("nothing lost", func(t *testing.T) {
		t.Parallel()
		out := &syncBuffer{}
		stderr, st := flushTest(t, ulog.Options{
			Service: []ulog.Destination{ulog.DestStdout, ulog.DestFile},
			Stdout:  out,
		}, 20, false)
		if stderr != "" {
			t.Errorf("stderr %q with nothing lost: %+v", stderr, st)
		}
		if n := len(records(t, out.String())); n != 20 {
			t.Errorf("%d records written, want 20", n)
		}
	})
}

// TestLostRecords covers every line of the report, with counts that a real logger
// cannot produce on demand.
func TestLostRecords(t *testing.T) {
	st := ulog.Stats{
		General:  ulog.QueueStats{Dropped: 3},
		Security: ulog.QueueStats{Dropped: 1},
		Destinations: []ulog.DestinationStats{
			{Destination: ulog.DestFile, Written: 9, Dropped: 0, Failed: 4},
			{Destination: ulog.DestSyslog, Written: 13},
			{Destination: ulog.DestSyslogRemote, Failed: 4},
			{Destination: ulog.DestStdout, Dropped: 5, Failed: 2},
		},
	}
	want := []string{
		"queue general: 3 not queued",
		"queue security: 1 not queued",
		"destination file: 0 dropped, 4 failed",
		"destination syslog-remote: 0 dropped, 4 failed",
		"destination stdout: 5 dropped, 2 failed",
	}
	if got := lostRecords(st); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("lostRecords:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if got := lostRecords(ulog.Stats{Destinations: []ulog.DestinationStats{{Destination: ulog.DestStdout, Written: 7}}}); got != nil {
		t.Errorf("lostRecords with nothing lost: %q", got)
	}
}
