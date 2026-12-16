package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/patrickbrandao/udns-server/internal/store"
)

// setup is a way of signing that the zones are checked with.
type setup struct {
	denial store.Denial
	keys   int
}

func (s setup) String() string { return fmt.Sprintf("%s-%d", s.denial, s.keys) }

// Zones of the folder signed that are not like the others.
const (
	bareZone  = "bare.example."   // it has no DNSSEC
	wrongZone = "signed.example." // the DS record in example. is of another key
	childZone = "child.example."  // the one in example. is put there after the key is made
	cutZone   = "cut.test."       // NS records at a wildcard: see refusals
)

// anchored reports whether the validators are told the keys of a zone. The others they get to from example.
func anchored(name string) bool { return name != bareZone && name != wrongZone && name != childZone }

// signedZones returns the zones of both folders, without the records whose type only another version of the product
// could make.
func signedZones() ([]zone, error) {
	zones, err := readFolder(zoneFiles, "zones")
	if err != nil {
		return nil, err
	}
	more, err := readFolder(signedFiles, "signed")
	if err != nil {
		return nil, err
	}
	zones = append(zones, more...)
	for i := range zones {
		zones[i].lines = slices.DeleteFunc(zones[i].lines, func(l zoneLine) bool { return strings.HasPrefix(l.typ, "TYPE") })
	}
	return zones, nil
}

// prepareSigned puts the zones in the database of a server that is not running, with DNSSEC, and returns
// the signing keys of brokenZone. It changes the DS record of childZone in zones too.
func prepareSigned(ctx context.Context, ours *ourServer, zones []zone, s setup) ([]signingKey, error) {
	var keys []signingKey
	err := ours.change(ctx, func(db *store.Store) error {
		if err := putZones(ctx, db, zones); err != nil {
			return err
		}
		for i := range zones {
			name := zones[i].name
			if name == bareZone {
				continue
			}
			if err := enableIn(ctx, db, name, s); err != nil {
				return err
			}
		}
		childKeys, err := keysOf(ctx, db, childZone)
		if err != nil {
			return err
		}
		ds := dsText(dsOf(childKeys[len(childKeys)-1].zone, childKeys[len(childKeys)-1].dnskey)) // of the old key, if there are two
		if err := putSet(ctx, db, "example.", childZone, "DS", 300, ds); err != nil {
			return err
		}
		for i := range zones {
			for j := range zones[i].lines {
				if l := &zones[i].lines[j]; l.typ == "DS" && zones[i].absolute(l.owner) == childZone {
					l.data = ds
				}
			}
		}
		keys, err = keysOf(ctx, db, brokenZone)
		return err
	})
	return keys, err
}

// enableIn gives DNSSEC to a zone, in one of the ways.
func enableIn(ctx context.Context, db *store.Store, name string, s setup) error {
	if err := step(ctx, db, name, store.EnableDNSSEC, func(c *store.DNSSECChange) { c.Denial = s.denial }); err != nil || s.keys == 1 {
		return err
	}
	if err := step(ctx, db, name, store.ConfirmDS, nil); err != nil {
		return err
	}
	return step(ctx, db, name, store.RollDNSSECKey, nil)
}

// validate checks our server, the program of command, with validators of other projects, and says what it found.
func validate(ctx context.Context, command []string, root string, out io.Writer) error {
	ctx, cancel := context.WithTimeoutCause(ctx, runLimit, fmt.Errorf("not done in %v", runLimit))
	defer cancel()
	start := time.Now()
	for i := range zoneCheckers {
		said, _, err := runTool(ctx, zoneCheckers[i].version...)
		if err != nil {
			return err
		}
		said, _, _ = strings.Cut(strings.TrimSpace(said), "\n")
		_, _ = fmt.Fprintf(out, "validate: %s: %s\n", zoneCheckers[i].name, said)
	}
	dir, err := os.MkdirTemp(root, "validate-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	f := &folders{root: dir}
	// The life of a zone waits most of the time, so the rest is done meanwhile.
	parts := []func(context.Context, io.Writer) error{func(ctx context.Context, out io.Writer) error { return lifecycle(ctx, command, f, out) }}
	parts = append(parts, func(ctx context.Context, out io.Writer) error {
		var failed error
		for _, s := range setups {
			err := s.validate(ctx, command, f, out)
			if errors.Is(err, errFailed) {
				failed = err // and the others still have something to tell
			} else if err != nil {
				return fmt.Errorf("%s: %w", s, err)
			}
		}
		return failed
	})
	said := make([]strings.Builder, len(parts))
	errs := make([]error, len(parts))
	var wg sync.WaitGroup
	for i, part := range parts {
		wg.Go(func() { errs[i] = part(ctx, &said[i]) })
	}
	wg.Wait()
	for i := range said {
		_, _ = io.WriteString(out, said[i].String())
	}
	_, _ = fmt.Fprintf(out, "validate: done in %v\n", time.Since(start).Round(time.Second))
	return errors.Join(errs...)
}

var setups = []setup{{store.DenialNSEC3, 1}, {store.DenialNSEC, 1}, {store.DenialNSEC3, 2}, {store.DenialNSEC, 2}}

// validate checks the zones signed in one way. The error is errFailed when something is wrong with them.
func (s setup) validate(ctx context.Context, command []string, f *folders, out io.Writer) error {
	zones, err := signedZones()
	if err != nil {
		return err
	}
	dir, err := f.next(s.String())
	if err != nil {
		return err
	}
	ours, err := newOurs(ctx, command, dir)
	if err != nil {
		return err
	}
	b := breaker{now: time.Now()}
	if b.keys, err = prepareSigned(ctx, ours, zones, s); err != nil {
		return err
	}
	if err := ours.start(ctx); err != nil {
		return err
	}
	defer ours.stop(syscall.SIGKILL)

	t := &tested{denial: s.denial}
	var anchors []anchor
	var stubs []stub
	files := slices.Clone(zones) // as the other servers get them
	for i := range zones {
		name := zones[i].name
		stubs = append(stubs, stub{zone: name, address: ours.address})
		z, err := collect(ctx, ours.address, &zones[i], name != bareZone)
		if err != nil {
			return err
		}
		if files[i].text, err = z.text(); err != nil {
			return err
		}
		if name == bareZone {
			continue
		}
		if err := z.check(s.keys); err != nil {
			return err
		}
		ds, err := trust(ctx, ours.address, name)
		if err != nil {
			return err
		}
		if len(ds) != s.keys {
			return fmt.Errorf("zone %s has %d keys", name, len(ds))
		}
		if anchored(name) {
			anchors = append(anchors, anchor{name, ds})
		}
		for j := range zoneCheckers {
			c := &zoneCheckers[j]
			said, ok, err := c.check(ctx, dir, z, ds)
			if err != nil {
				return fmt.Errorf("%s: %w", c.name, err)
			}
			var wrong error
			if !ok {
				wrong = errors.New("refused")
			}
			t.add(c.name, kindZone, name, wrong, said)
		}
		if name == brokenZone {
			b.zone = z
			if err := b.plant(ctx, f, ours.address, ds, t); err != nil {
				return err
			}
		}
	}
	if err := online(ctx, f, ours.address, anchors, stubs, t); err != nil {
		return err
	}
	r, err := peers(ctx, f, ours.address, files, s.denial)
	if err != nil {
		return err
	}
	ours.stop(syscall.SIGTERM)

	say := func(format string, args ...any) {
		_, _ = fmt.Fprintf(out, "validate: "+s.String()+": "+format+"\n", args...)
	}
	for _, line := range slices.Concat(t.summary(), r.summary()) {
		say("%s", line)
	}
	stale := r.stale(s.denial)
	show(out, "that the validators do not see as they should", shownNames, t.wrong)
	show(out, "different from another server, and not allowed (test/compare/peers.go)", shownDifferences, r.wrong)
	show(out, "allowed differences that are no longer there: take them out of test/compare/peers.go", shownNames, stale)
	say("%d answers compared with the ones of BIND, Knot and NSD, %d of them different without DNSSEC too; %d new, %d gone; %d wrong for the validators",
		r.answers, r.plain, len(r.wrong), len(stale), len(t.wrong))
	if len(t.wrong)+len(r.wrong)+len(stale) > 0 {
		return errFailed
	}
	return nil
}
