package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// ourServer is the binary of the product, in a process of its own, over a data folder. Its database is changed while it is
// stopped, with internal/store, as the server itself does: so a step of DNSSEC comes together with a process that was
// killed, and needs no account. memory.go goes by the API.
type ourServer struct {
	command []string // the program, and the arguments before serve
	dir     string   // the data folder
	address string   // of DNS, over UDP and TCP
	metrics string
	api     string // of the API over HTTP, or nothing
	log     lockedBuffer

	cmd  *exec.Cmd
	done chan struct{} // closed when the process ends
}

// newOurs returns a server that is not running, with an empty data folder in dir.
func newOurs(ctx context.Context, command []string, dir string) (*ourServer, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &ourServer{command: command, dir: dir}
	for _, address := range []*string{&s.address, &s.metrics} {
		port, err := freePort(ctx, "127.0.0.1")
		if err != nil {
			return nil, err
		}
		*address = net.JoinHostPort("127.0.0.1", port)
	}
	return s, nil
}

// start starts the process and waits until it is ready, which is when its zones are signed, or left to be signed
// apart.
func (s *ourServer) start(ctx context.Context) error {
	args := slices.Concat(s.command[1:], []string{"serve"})
	s.cmd = exec.CommandContext(ctx, s.command[0], args...) //nolint:gosec // G204: the program of the product
	s.cmd.Env = append(os.Environ(), "UDNS_DATA_DIR="+s.dir, "UDNS_DNS_LISTEN="+s.address, "UDNS_METRICS_LISTEN="+s.metrics,
		"UDNS_HTTP_LISTEN="+s.api, "UDNS_HTTPS_LISTEN=", "UDNS_SYNC_LISTEN=", "UDNS_DNS_RATE_LIMIT=0", "UDNS_DNS_RATE_LIMIT_NETWORK=0")
	s.cmd.Stdout, s.cmd.Stderr = &s.log, &s.log
	if err := s.cmd.Start(); err != nil {
		return err
	}
	s.done = make(chan struct{})
	go func(cmd *exec.Cmd, done chan struct{}) {
		_ = cmd.Wait()
		close(done)
	}(s.cmd, s.done)
	deadline := time.Now().Add(startLimit)
	for {
		_, err := s.get(ctx, "/readyz")
		if err == nil {
			return nil
		}
		select {
		case <-s.done:
			return fmt.Errorf("our server ended: %v\n%s", s.cmd.ProcessState, indent(s.log.String()))
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("our server was not ready after %v: %w\n%s", startLimit, err, indent(s.log.String()))
		}
	}
}

// get reads a page of the address of the metrics.
func (s *ourServer) get(ctx context.Context, page string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, defaultPatience)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+s.metrics+page, http.NoBody) //nolint:gosec // G704: an address of this machine
	if err != nil {
		return "", err
	}
	answer, err := http.DefaultClient.Do(r) //nolint:gosec // G704: an address of this machine
	if err != nil {
		return "", err
	}
	defer func() { _ = answer.Body.Close() }()
	text, err := io.ReadAll(answer.Body)
	if err == nil && answer.StatusCode != http.StatusOK {
		err = fmt.Errorf("%s: %s", page, answer.Status)
	}
	return string(text), err
}

// metric returns the value of a metric, written as in the page, with its labels.
func (s *ourServer) metric(ctx context.Context, name string) (float64, error) {
	page, err := s.get(ctx, "/metrics")
	if err != nil {
		return 0, err
	}
	for line := range strings.Lines(page) {
		if text, ok := strings.CutPrefix(line, name+" "); ok {
			return strconv.ParseFloat(strings.TrimSpace(text), 64)
		}
	}
	return 0, fmt.Errorf("no metric %s", name)
}

// waitMetric waits until a metric has a value.
func (s *ourServer) waitMetric(ctx context.Context, name string, want float64, limit time.Duration) error {
	ctx, cancel := context.WithTimeoutCause(ctx, limit, fmt.Errorf("%s was not %v in %v", name, want, limit))
	defer cancel()
	for {
		got, err := s.metric(ctx, name)
		if err == nil && got == want {
			return nil
		}
		select {
		case <-s.done:
			return fmt.Errorf("our server ended while %s was %v: %v\n%s", name, got, s.cmd.ProcessState, indent(s.log.String()))
		case <-ctx.Done():
			return errors.Join(context.Cause(ctx), err)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// stop ends the process with a signal and waits for it. It does nothing when it is not running.
func (s *ourServer) stop(signal syscall.Signal) {
	if s.done == nil {
		return
	}
	_ = s.cmd.Process.Signal(signal) // the error is that it ended before
	<-s.done
	s.done = nil
}

// change opens the database of the server, which must not be running, and changes it.
func (s *ourServer) change(ctx context.Context, f func(db *store.Store) error) (err error) {
	if s.done != nil {
		return errors.New("our server is running")
	}
	var db *store.Store
	// A child process forked by another goroutine can briefly hold the O_CLOEXEC flock
	// descriptor between fork and exec; retry ErrInUse briefly.
	for start := time.Now(); ; time.Sleep(10 * time.Millisecond) {
		db, err = store.Open(ctx, s.dir)
		if !errors.Is(err, store.ErrInUse) || time.Since(start) >= 2*time.Second || ctx.Err() != nil {
			break
		}
	}
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	return f(db)
}

// putZones writes zones that are not there yet, as the product takes them.
func putZones(ctx context.Context, db *store.Store, zones []zone) error {
	for _, z := range zones {
		origin, err := dns.ParseName(z.name)
		if err != nil {
			return err
		}
		sets, err := z.sets()
		if err != nil {
			return fmt.Errorf("zone %s: %w", z.name, err)
		}
		items := []store.EditItem{{Key: store.ZoneKey(origin), Value: store.Value{Data: []byte("{}")}}}
		for j := range sets {
			items = append(items, store.EditItem{Key: store.RRsetKey(origin, sets[j].Name, sets[j].Type), Value: store.Value{RRset: &sets[j]}})
		}
		// cut.test. has an NS record at a wildcard, which local edits now refuse (D-0053) while
		// already-stored or replicated sets stay active with a warning: load it as a replicated batch.
		if z.name == cutZone {
			originID := db.ServerID() ^ 1
			if originID == 0 {
				originID = 1
			}
			now := time.Now().UTC().Truncate(time.Millisecond)
			ver := store.Version{Time: uint64(max(0, now.UnixMilli())), Server: originID}
			changes := make([]store.Change, 0, len(items))
			for j, it := range items {
				op := store.OpPut
				if j == 0 {
					op = store.OpCreate
				}
				changes = append(changes, store.Change{Key: it.Key, Op: op, Value: it.Value, Created: store.Creations{Zone: ver}})
			}
			batch := store.Batch{
				BatchInfo: store.BatchInfo{Origin: originID, Seq: 1, Version: ver, Author: "test", Source: store.SourceCLI, Time: now},
				Changes:   changes,
			}
			if _, err := db.Apply(ctx, batch); err != nil {
				return fmt.Errorf("zone %s: %w", z.name, err)
			}
			continue
		}
		// What the zone needs to be one is in the first sets of each file.
		for len(items) > 0 {
			n := min(len(items), store.MaxBatchItems)
			if _, err := db.Commit(ctx, store.Edit{Author: "test", Source: store.SourceCLI, Items: items[:n]}); err != nil {
				return fmt.Errorf("zone %s: %w", z.name, err)
			}
			items = items[n:]
		}
	}
	return nil
}

// putSet changes a set that is there already.
func putSet(ctx context.Context, db *store.Store, zoneName, name, typ string, ttl uint32, texts ...string) error {
	origin, err := dns.ParseName(zoneName)
	if err != nil {
		return err
	}
	owner, err := dns.ParseName(name)
	if err != nil {
		return err
	}
	t, err := dns.ParseType(typ)
	if err != nil {
		return err
	}
	set, err := dns.ParseRRset(owner, t, ttl, texts, origin)
	if err != nil {
		return err
	}
	key := store.RRsetKey(origin, owner, t)
	now, err := db.Item(ctx, key)
	if err != nil {
		return err
	}
	_, err = db.Commit(ctx, store.Edit{Author: "test", Source: store.SourceCLI, Items: []store.EditItem{
		{Key: key, Base: now.Version, Value: store.Value{RRset: &set}},
	}})
	return err
}

// step takes a step of DNSSEC in a zone, as an administrator.
func step(ctx context.Context, db *store.Store, zoneName string, action store.DNSSECAction, with func(*store.DNSSECChange)) error {
	origin, err := dns.ParseName(zoneName)
	if err != nil {
		return err
	}
	key := store.ZoneKey(origin)
	state, err := db.DNSSEC(key)
	if err != nil {
		return err
	}
	c := store.DNSSECChange{Author: "test", Source: store.SourceCLI, Zone: key, Base: state.Version, Action: action}
	if action == store.EnableDNSSEC || action == store.RollDNSSECKey {
		made, err := dnssec.GenerateKey()
		if err != nil {
			return err
		}
		c.NewKey = store.NewDNSSECKey{Algorithm: dnssec.Algorithm, PublicKey: made.Public().AppendData(nil), Private: made.Secret()}
	}
	if with != nil {
		with(&c)
	}
	if _, err := db.ChangeDNSSEC(ctx, c); err != nil {
		return fmt.Errorf("%s: %s: %w", zoneName, action, err)
	}
	return nil
}

// keysOf returns the keys of a zone, the active or the incoming one first.
func keysOf(ctx context.Context, db *store.Store, zoneName string) ([]signingKey, error) {
	origin, err := dns.ParseName(zoneName)
	if err != nil {
		return nil, err
	}
	key := store.ZoneKey(origin)
	state, err := db.DNSSEC(key)
	if err != nil {
		return nil, err
	}
	var keys []signingKey
	for i := range state.Keys {
		private, err := db.Private(ctx, state.Keys[i].Item(key))
		if err != nil {
			return nil, err
		}
		k, err := newSigningKey(zoneName, bytes.Clone(state.Keys[i].PublicKey), private.Reveal())
		if err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	return keys, nil
}

// folders makes a new folder for each name, inside one that every server may use.
type folders struct {
	mu   sync.Mutex
	root string
	n    int
}

func (f *folders) next(name string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	dir := filepath.Join(f.root, fmt.Sprintf("%02d-%s", f.n, name))
	return dir, os.Mkdir(dir, 0o700)
}
