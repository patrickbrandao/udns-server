package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"

	"modernc.org/sqlite"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// The writer is the process that gets killed. It opens the store, as the product does, and does
// one command after another. It says where it is in one line for each mark, written at once to a
// pipe: what it wrote is there for the other process to read, also after SIGKILL.
const (
	markStart   = "start"   // before store.Open
	markOpened  = "opened"  // and the identity of the server
	markBegin   = "begin"   // before Commit or Apply
	markCommit  = "commit"  // SQLite is about to confirm a transaction; also during store.Open
	markDone    = "done"    // Commit or Apply returned without an error; the version, and whether the batch was there
	markRefused = "refused" // Commit refused the edit, as it had to
	markChecked = "checked" // the zones in memory match the database
	markClosing = "closing" // before Close
	markClosed  = "closed"
)

// command is what the writer is asked for: a step, a check of the zones in memory, or the end.
type command struct {
	Step  *step `json:",omitempty"`
	Check bool  `json:",omitempty"`
}

// writerMain is the writer as a process: its commands come in the standard input, and the end of
// them, which is also what the end of the other process gives, closes the store.
func writerMain(dir string) error {
	// Ctrl-C goes to the whole group of processes, and it is the other one that ends this one.
	signal.Ignore(os.Interrupt, syscall.SIGTERM)
	sqlite.RegisterConnectionHook(func(conn sqlite.ExecQuerierContext, _ string) error {
		hooks, ok := conn.(sqlite.HookRegisterer)
		if !ok {
			return errors.New("the connection takes no hooks")
		}
		hooks.RegisterCommitHook(func() int32 {
			_, _ = fmt.Fprintln(os.Stdout, markCommit)
			return 0
		})
		return nil
	})
	return write(context.Background(), dir, os.Stdin, os.Stdout)
}

func write(ctx context.Context, dir string, in io.Reader, out io.Writer) error {
	say := func(mark string, args ...any) { _, _ = fmt.Fprintln(out, append([]any{mark}, args...)...) }
	say(markStart)
	s, err := store.Open(ctx, dir)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }() // after an error; otherwise it is closed already
	say(markOpened, s.ServerID())
	commands := json.NewDecoder(in)
	for {
		var c command
		if err := commands.Decode(&c); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return fmt.Errorf("read a command: %w", err)
		}
		if c.Check {
			if err := memoryMatches(ctx, s); err != nil {
				return fmt.Errorf("before the process is killed: %w", err)
			}
			say(markChecked)
			continue
		}
		say(markBegin)
		result, err := c.Step.run(ctx, s)
		if err != nil {
			return err
		}
		if c.Step.Refused != "" {
			say(markRefused)
			continue
		}
		say(markDone, result.Version, result.Known)
	}
	say(markClosing)
	if err := s.Close(); err != nil {
		return err
	}
	say(markClosed)
	return nil
}

// run does a step. The error is nil also when the store refused an edit as it had to.
func (s *step) run(ctx context.Context, db *store.Store) (result store.Result, err error) {
	switch {
	case s.Restore != nil:
		result, err = s.restore(ctx, db)
	case s.Origin == 0:
		result, err = db.Commit(ctx, s.edit())
	default:
		result, err = db.Apply(ctx, s.batch())
	}
	switch {
	case s.Refused != "" && err == nil:
		return result, fmt.Errorf("%s: the store accepted it", s.what())
	case s.Refused != "" && strings.Contains(err.Error(), s.Refused):
		return store.Result{}, nil
	case s.Refused != "":
		return result, fmt.Errorf("%s: the error has no %q: %w", s.what(), s.Refused, err)
	case err != nil:
		return result, fmt.Errorf("%s: %w", s.what(), err)
	}
	return result, nil
}

// restore does a restoration after its preview, as the product does.
func (s *step) restore(ctx context.Context, db *store.Store) (store.Result, error) {
	r := store.Restore{Author: s.Author, Source: s.Source, Zone: store.Key{Kind: store.KindZone, Zone: mustName(s.Restore.Zone)},
		Scope: store.RestoreBatch, Batch: s.Restore.Batch, After: s.Restore.After}
	seen, err := db.PreviewRestore(ctx, r)
	if err != nil {
		return store.Result{}, fmt.Errorf("in the preview: %w", err)
	}
	if len(seen.Changes) != len(s.Changes) {
		return store.Result{}, fmt.Errorf("the preview has %d changes, not %d", len(seen.Changes), len(s.Changes))
	}
	r.Newest = seen.Newest
	done, err := db.Restore(ctx, r)
	return done.Result, err
}

// memoryMatches compares the zones in memory, as the answers use them, with the sets of records
// read now from the database, in both directions: every name and type that the script may use is
// looked up.
func memoryMatches(ctx context.Context, s *store.Store) error {
	zones, err := s.Items(ctx, store.Query{Kind: store.KindZone})
	if err != nil {
		return err
	}
	stored := map[key]string{}
	for i := range zones {
		sets, err := s.Items(ctx, store.Query{Kind: store.KindRRset, Zone: &zones[i].Key.Zone})
		if err != nil {
			return err
		}
		for j := range sets {
			if sets[j].Value.Raw == nil {
				return fmt.Errorf("%s: the set has no value", sets[j].Key)
			}
			if !sets[j].Active {
				continue // it must not be in memory
			}
			stored[keyOf(sets[j].Key)] = textOf(sets[j].Value.Raw.TTL, sets[j].Value.Raw.Data)
		}
	}
	memory := s.Zones()
	found := 0
	for i := range zoneCount {
		zone := zoneKey(i)
		z := memory.Find(mustName(zone.Zone), dns.TypeSOA)
		if exists := slices.ContainsFunc(zones, func(item store.Item) bool { return keyOf(item.Key) == zone }); exists != (z != nil) {
			return fmt.Errorf("zone %s: in the database: %t; in memory: %t", zone.Zone, exists, z != nil)
		}
		if z == nil {
			continue
		}
		for _, k := range possibleSets(zone) {
			text := ""
			if r := z.Lookup(mustName(k.Name), k.Type); r.Kind == dns.Found {
				var data [][]byte
				for record := range r.Set.Records() {
					data = append(data, record.Data)
				}
				text = textOf(r.Set.TTL, data)
				found++
			}
			if text != stored[k] {
				return fmt.Errorf("%s: the zone in memory has %s, and the database %s", k, short(text), short(stored[k]))
			}
		}
	}
	if found != len(stored) {
		return fmt.Errorf("the zones in memory have %d sets, and the database %d", found, len(stored))
	}
	storedGroups, err := s.Items(ctx, store.Query{Kind: store.KindRecordGroup})
	if err != nil {
		return err
	}
	memGroups := s.RecordGroups("")
	if len(memGroups) != len(storedGroups) {
		return fmt.Errorf("memory has %d record groups, and the database %d", len(memGroups), len(storedGroups))
	}
	return nil
}

// possibleSets returns every set that the script may make in a zone.
func possibleSets(zone key) []key {
	out := []key{zone.set("", dns.TypeSOA), zone.set("", dns.TypeNS), zone.set("", dns.TypeCNAME)}
	for i := range namesPerZone {
		for _, t := range setTypes {
			out = append(out, zone.set(fmt.Sprintf("n%d.", i), t))
		}
	}
	for i := range clashNames {
		for _, t := range clashTypes {
			out = append(out, zone.set(fmt.Sprintf("c%d.", i), t))
		}
	}
	return out
}

// textOf writes a set in a form that can be compared: the order of the records means nothing.
func textOf(ttl uint32, data [][]byte) string {
	texts := make([]string, len(data))
	for i, d := range data {
		texts[i] = fmt.Sprintf("%x", d)
	}
	slices.Sort(texts)
	return fmt.Sprint(ttl, " ", strings.Join(texts, " "))
}

// short cuts a text to show it.
func short(text string) string {
	switch {
	case text == "":
		return "nothing"
	case len(text) > 80:
		return fmt.Sprintf("%s... (%d characters)", text[:80], len(text))
	}
	return text
}
