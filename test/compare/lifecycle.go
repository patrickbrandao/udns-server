package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/patrickbrandao/udns-server/internal/store"
)

// The life of two zones, from before DNSSEC to after it, as resolvers see it. The zone above them is of BIND, which
// signs it with its own programs, and has the DS records that an administrator gives to the registrar. Our server is the
// real process, and it is killed at every step, and in the middle of every wait.
//
// The TTLs are short, so that the waits are. Nothing here needs the machine to be fast: what is late only makes a wait
// longer. But a wait that is longer hides one that the server does too short, and to kill it takes some seconds of each:
// so the TTLs that the waits are for are much more than that. For the same reason the worst case is made, and not left to
// luck: see cycle.

const (
	parentZone = "parent.test."
	soaTTL     = 20 // the DNSKEY records have it too, and it is the largest of the zone
	setTTL     = 5
	// dsTTL is more than soaTTL: so a resolver gets the keys again while it still has the DS record, and keeps them for
	// longer than it.
	dsTTL = 25
	// lifeLimit is for a step, with its wait.
	lifeLimit = 3 * time.Minute
)

// lifeZones are the zones, with the way that each one denies a name.
var lifeZones = map[string]store.Denial{"three." + parentZone: store.DenialNSEC3, "one." + parentZone: store.DenialNSEC}

func lifeNames() []string {
	var names []string
	for n := range lifeZones {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

// lifeCases is what the resolvers ask for all the time, in each zone.
func lifeCases(zoneName string) []proofCase {
	return []proofCase{
		{zone: zoneName, names: "www", typ: typeA, records: true},
		{zone: zoneName, names: "@", typ: typeSOA, records: true},
		{zone: zoneName, names: "any.wild other.wild", typ: typeA, records: true},
		{zone: zoneName, names: "nothing a.b.c", typ: typeA, rcode: nxDomain},
		{zone: zoneName, names: "www", typ: typeTXT},
	}
}

func lifeZone(name string) (zone, error) {
	z := zone{name: name, text: fmt.Sprintf(`@ %d SOA ns admin 1 7200 600 3600000 3
@ %[2]d NS ns
ns %[2]d A 127.0.0.1
www %[2]d A 192.0.2.1
*.wild %[2]d A 192.0.2.2
`, soaTTL, setTTL)}
	var err error
	z.lines, err = readZoneFile(z.text)
	return z, err
}

// above is the server of the zone above.
type above struct {
	*process
	dir    string
	serial uint32
	ds     map[string][]byte // what it has, by zone
}

// startAbove makes a key for the zone above, and starts BIND with it and without any DS record.
func startAbove(ctx context.Context, dir string) (*above, error) {
	a := &above{dir: dir, ds: make(map[string][]byte)}
	if said, ok, err := runTool(ctx, "dnssec-keygen", "-K", dir, "-a", "ECDSAP256SHA256", "-f", "KSK", parentZone); err != nil || !ok {
		return nil, fmt.Errorf("dnssec-keygen: %w\n%s", err, said)
	}
	if err := a.write(ctx); err != nil {
		return nil, err
	}
	port, err := freePort(ctx, "127.0.0.1")
	if err != nil {
		return nil, err
	}
	config := filepath.Join(dir, "named.conf")
	bindServer := daemons[0]
	if err := os.WriteFile(config, []byte(bindServer.config(dir, port, []string{parentZone})), 0o600); err != nil {
		return nil, err
	}
	args := slices.Clone(bindServer.run)
	args[len(args)-1] = config
	if a.process, err = startProcess(ctx, "bind", dir, net.JoinHostPort("127.0.0.1", port), args); err != nil {
		return nil, err
	}
	return a, a.loaded(ctx)
}

// write makes the zone again and signs it.
func (a *above) write(ctx context.Context) error {
	a.serial++
	var s strings.Builder
	fmt.Fprintf(&s, "$ORIGIN %s\n@ %d SOA ns admin %d 7200 600 3600000 4\n@ 60 NS ns\nns 60 A 127.0.0.1\n", parentZone, dsTTL, a.serial)
	for _, n := range lifeNames() {
		fmt.Fprintf(&s, "%s %d NS ns.%[1]s\nns.%[1]s %d A 127.0.0.1\n", n, setTTL, setTTL)
		if ds := a.ds[n]; ds != nil {
			fmt.Fprintf(&s, "%s %d DS %s\n", n, dsTTL, dsText(ds))
		}
	}
	plain := filepath.Join(a.dir, "plain")
	if err := os.WriteFile(plain, []byte(s.String()), 0o600); err != nil {
		return err
	}
	said, ok, err := runTool(ctx, "dnssec-signzone", "-S", "-z", "-K", a.dir, "-d", a.dir, "-3", "-", "-o", parentZone,
		"-f", filepath.Join(a.dir, parentZone+"zone"), plain)
	if err != nil || !ok {
		return fmt.Errorf("dnssec-signzone: %w\n%s", err, said)
	}
	return nil
}

// loaded waits until the server has the zone as it was last written.
func (a *above) loaded(ctx context.Context) error {
	wire, err := packName(parentZone)
	if err != nil {
		return err
	}
	c := newClient(a.address)
	defer c.close()
	for start := time.Now(); time.Since(start) < startLimit; time.Sleep(50 * time.Millisecond) {
		m, err := c.query(ctx, "udp", 1, wire, typeSOA)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil && len(m.sections[answer]) > 0 {
			if r := m.sections[answer][0]; len(r.names) == 2 && binary.BigEndian.Uint32(r.data[r.names[1].end:]) == a.serial {
				return nil
			}
		}
	}
	return fmt.Errorf("the zone above is not loaded:\n%s", indent(a.log.String()))
}

// publish changes the DS records. Nil takes the one of a zone out.
func (a *above) publish(ctx context.Context, ds map[string][]byte) error {
	for n, d := range ds {
		a.ds[n] = d
	}
	if err := a.write(ctx); err != nil {
		return err
	}
	a.signal(syscall.SIGHUP)
	return a.loaded(ctx)
}

// watcher is the resolvers and who asks them, all the time.
type watcher struct {
	resolvers []*resolver // of which put changes some
	questions []lifeQuestion
	// up is held by who asks, and by who stops our server or puts another resolver.
	up sync.RWMutex

	mu      sync.Mutex
	answers int
	secure  int
	wrong   []string
	// last is whether the last answer had the flag AD, by resolver and zone.
	last map[string]bool
}

type lifeQuestion struct {
	c    proofCase
	name []byte
}

// lifeQuestions returns what is asked about both zones.
func lifeQuestions() ([]lifeQuestion, error) {
	var all []lifeQuestion
	for _, z := range lifeNames() {
		for _, c := range lifeCases(z) {
			names, err := c.all()
			if err != nil {
				return nil, err
			}
			for _, n := range names {
				all = append(all, lifeQuestion{c, n})
			}
		}
	}
	return all, nil
}

// watch asks one resolver everything, again and again and in any order, until ctx ends.
func (w *watcher) watch(ctx context.Context, i int) error {
	for ctx.Err() == nil {
		w.up.RLock()
		err := w.ask(ctx, i, w.questions[rand.IntN(len(w.questions))]) //nolint:gosec // G404: any order will do
		w.up.RUnlock()
		if err != nil {
			return err
		}
		rest(ctx, time.Duration(rand.IntN(100*(i+1)))*time.Millisecond) //nolint:gosec // G404: any time will do
	}
	return nil
}

// ask asks one resolver a question and takes note of the answer.
func (w *watcher) ask(ctx context.Context, i int, q lifeQuestion) error {
	m, why, err := w.resolvers[i].ask(ctx, q.name, q.c.typ)
	if err != nil {
		return fmt.Errorf("resolver %d: %w", i, err)
	}
	secure := m.flags&flagAD != 0
	q.c.insecure = !secure // both are right: which one, settle says
	w.mu.Lock()
	defer w.mu.Unlock()
	w.answers++
	if secure {
		w.secure++
	}
	w.last[fmt.Sprint(i, q.c.zone)] = secure
	if err := q.c.judgeMessage(m); err != nil {
		w.wrong = append(w.wrong, fmt.Sprintf("%s resolver %d: %s %s: %v\n%s", time.Now().UTC().Format("15:04:05.000"), i, nameText(q.name), typeText(q.c.typ), err, indent(why)))
	}
	return nil
}

// put puts a resolver that knows nothing yet in the place of another, and asks it everything once.
func (w *watcher) put(ctx context.Context, i int, r *resolver) error {
	w.up.Lock()
	defer w.up.Unlock()
	w.resolvers[i].end()
	w.resolvers[i] = r
	for _, q := range w.questions {
		if err := w.ask(ctx, i, q); err != nil {
			return err
		}
	}
	return nil
}

// all asks every resolver everything once.
func (w *watcher) all(ctx context.Context) error {
	w.up.Lock()
	defer w.up.Unlock()
	for i := range w.resolvers {
		for _, q := range w.questions {
			if err := w.ask(ctx, i, q); err != nil {
				return err
			}
		}
	}
	return nil
}

// rest waits, unless ctx ends before.
func rest(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// settle waits until every resolver says of both zones that they are secure, or that they are not.
func (w *watcher) settle(ctx context.Context, secure bool) error {
	for start := time.Now(); time.Since(start) < lifeLimit; rest(ctx, 100*time.Millisecond) {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		w.mu.Lock()
		count := 0
		for _, s := range w.last {
			if s == secure {
				count++
			}
		}
		w.mu.Unlock()
		if count == len(w.resolvers)*len(lifeZones) {
			return nil
		}
	}
	return fmt.Errorf("not every resolver came to see the zones as secure: %v, in %v", secure, lifeLimit)
}

// life is what lifecycle has in its hands.
type life struct {
	ours  *ourServer
	above *above
	watch *watcher
	// resolver starts one that knows nothing yet. It asks the servers of the zones or, if it is not nil, another resolver.
	caches   []*resolver
	resolver func(ctx context.Context, cache *resolver, tcp bool, more string) (*resolver, error)
	say      func(string, ...any)
	keys     map[string][]signingKey // of each zone, the new one first
	kills    int
}

// down kills our server, does something with its database and starts it again. Nobody asks meanwhile: what is tested is
// what the resolvers get, and not what they do without it.
func (l *life) down(ctx context.Context, do func(db *store.Store) error) error {
	l.watch.up.Lock()
	defer l.watch.up.Unlock()
	l.ours.stop(syscall.SIGKILL)
	l.kills++
	if do != nil {
		if err := l.ours.change(ctx, do); err != nil {
			return err
		}
	}
	return l.ours.start(ctx)
}

// act takes a step in both zones, kills the server in the middle of the wait that follows, and waits until both are in
// the step next, or until they have no DNSSEC when it is empty. When keepData is true, it also keeps a cache of zone
// data populated up to right before the old key is retired and returns it.
func (l *life) act(ctx context.Context, action store.DNSSECAction, next string, keepData bool) (*resolver, error) {
	var kept *resolver
	ok := false
	defer func() {
		if !ok && kept != nil {
			kept.end()
		}
	}()
	if keepData {
		var err error
		if kept, err = l.dataCache(ctx); err != nil {
			return nil, fmt.Errorf("%s: %w", action, err)
		}
	}
	if err := l.down(ctx, func(db *store.Store) error {
		for _, z := range lifeNames() {
			if err := step(ctx, db, z, action, func(c *store.DNSSECChange) {
				c.DSTTL = dsTTL
				c.Denial = lifeZones[z]
			}); err != nil {
				return err
			}
			keys, err := keysOf(ctx, db, z)
			if err != nil {
				return err
			}
			l.keys[z] = keys
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("%s: %w", action, err)
	}
	rest(ctx, 2*time.Second)
	if err := l.down(ctx, nil); err != nil {
		return nil, err
	}
	metric, want := fmt.Sprintf("udns_dnssec_steps{step=%q}", next), float64(len(lifeZones))
	if next == "" {
		metric, want = `udns_dnssec_steps{step="none"}`, 0
		// None of the steps: what waits is there until the end.
		if err := l.ours.waitMetric(ctx, `udns_dnssec_steps{step="wait_ds_ttl"}`, 0, lifeLimit); err != nil {
			return nil, err
		}
	}
	if keepData {
		if err := l.waitWithDataCache(ctx, metric, want, &kept); err != nil {
			return nil, fmt.Errorf("%s: %w", action, err)
		}
		l.caches = append(l.caches, kept)
	} else if err := l.ours.waitMetric(ctx, metric, want, lifeLimit); err != nil {
		return nil, fmt.Errorf("%s: %w", action, err)
	}
	ok = true
	l.say("%s: done", action)
	return kept, nil
}

// waitWithDataCache waits until metric reaches want, refreshing *kept with zone data every two seconds while both
// zones are still waiting to retire the old key.
func (l *life) waitWithDataCache(ctx context.Context, metric string, want float64, kept **resolver) error {
	waitCtx, cancel := context.WithTimeoutCause(ctx, lifeLimit, fmt.Errorf("%s was not %v in %v", metric, want, lifeLimit))
	defer cancel()
	const refreshEvery = 2 * time.Second
	nextRefresh := time.Now()
	stillWaiting := true
	for {
		got, err := l.ours.metric(waitCtx, metric)
		if err == nil && got == want {
			return nil
		}
		if stillWaiting && !time.Now().Before(nextRefresh) {
			wait, werr := l.ours.metric(waitCtx, `udns_dnssec_steps{step="wait_ds_ttl"}`)
			if werr == nil && wait == float64(len(lifeZones)) {
				// Use ctx, not waitCtx: the cache process must outlive waitWithDataCache.
				c, cerr := l.dataCache(ctx)
				if cerr != nil {
					return cerr
				}
				// Confirm that neither zone retired the old key while c was populated.
				after, aerr := l.ours.metric(waitCtx, `udns_dnssec_steps{step="wait_ds_ttl"}`)
				if aerr == nil && after == float64(len(lifeZones)) {
					if *kept != nil {
						(*kept).end()
					}
					*kept = c
				} else {
					c.end()
					stillWaiting = false
				}
				nextRefresh = time.Now().Add(refreshEvery)
			} else if werr == nil {
				stillWaiting = false
			}
		}
		select {
		case <-l.ours.done:
			return fmt.Errorf("our server ended while %s was %v: %v\n%s", metric, got, l.ours.cmd.ProcessState, indent(l.ours.log.String()))
		case <-waitCtx.Done():
			return errors.Join(context.Cause(waitCtx), err)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// published returns the DS record of the first key of each zone.
func (l *life) published() map[string][]byte {
	ds := make(map[string][]byte)
	for z, keys := range l.keys {
		ds[z] = dsOf(keys[0].zone, keys[0].dnskey)
	}
	return ds
}

// hasKeys checks how many DNSKEY records our server has in its answers.
func (l *life) hasKeys(ctx context.Context, n int) error {
	for _, z := range lifeNames() {
		ds, err := trust(ctx, l.ours.address, z)
		if n == 0 && err != nil && strings.Contains(err.Error(), "no DNSKEY record") {
			continue
		}
		if err != nil {
			return err
		}
		if len(ds) != n {
			return fmt.Errorf("%s has %d keys, and not %d", z, len(ds), n)
		}
	}
	return nil
}

// lifecycle enables DNSSEC, changes the key and disables it, with five resolvers that follow everything.
func lifecycle(ctx context.Context, command []string, f *folders, out io.Writer) (err error) {
	start := time.Now()
	l := &life{keys: make(map[string][]signingKey), say: func(format string, args ...any) {
		_, _ = fmt.Fprintf(out, "validate: %4.0fs %s\n", time.Since(start).Seconds(), fmt.Sprintf(format, args...))
	}}
	dir, err := f.next("life")
	if err != nil {
		return err
	}
	if l.ours, err = newOurs(ctx, command, dir); err != nil {
		return err
	}
	if err := l.ours.change(ctx, func(db *store.Store) error {
		for _, n := range lifeNames() {
			z, err := lifeZone(n)
			if err != nil {
				return err
			}
			if err := putZones(ctx, db, []zone{z}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if err := l.ours.start(ctx); err != nil {
		return err
	}
	defer l.ours.stop(syscall.SIGKILL)
	if dir, err = f.next("above"); err != nil {
		return err
	}
	if l.above, err = startAbove(ctx, dir); err != nil {
		return err
	}
	defer l.above.stop()

	ds, err := trust(ctx, l.above.address, parentZone)
	if err != nil {
		return err
	}
	stubs := []stub{{zone: parentZone, address: l.above.address}}
	for _, n := range lifeNames() {
		stubs = append(stubs, stub{zone: n, address: l.ours.address})
	}
	l.resolver = func(ctx context.Context, cache *resolver, tcp bool, more string) (*resolver, error) {
		dir, err := f.next("resolver")
		if err != nil {
			return nil, err
		}
		asks := stubs
		if cache != nil {
			asks = []stub{{zone: parentZone, address: cache.address, cache: true}}
		}
		return startUnbound(ctx, dir, []anchor{{parentZone, ds}}, asks, tcp, more)
	}
	l.watch = &watcher{last: make(map[string]bool)}
	if l.watch.questions, err = lifeQuestions(); err != nil {
		return err
	}
	defer func() {
		for _, r := range slices.Concat(l.watch.resolvers, l.caches) {
			r.end()
		}
	}()
	for i, more := range []string{"", "", "  aggressive-nsec: no\n  qname-minimisation: no\n  harden-below-nxdomain: no\n", "", ""} {
		r, err := l.resolver(ctx, nil, i == 1, more)
		if err != nil {
			return err
		}
		l.watch.resolvers = append(l.watch.resolvers, r)
	}
	ctx, cancel := context.WithCancelCause(ctx)
	watching, stop := context.WithCancel(ctx)
	var wg sync.WaitGroup
	for i := range l.watch.resolvers {
		wg.Go(func() {
			// The last question of each is stopped while it waits.
			if err := l.watch.watch(watching, i); err != nil && watching.Err() == nil {
				cancel(err)
			}
		})
	}
	defer func() {
		stop()
		wg.Wait()
		if cause := context.Cause(ctx); cause != nil && !errors.Is(err, cause) {
			err = errors.Join(err, cause)
		}
		cancel(nil)
	}()
	cycleErr := l.cycle(ctx)
	stop()
	wg.Wait()
	w := l.watch
	l.say("five resolvers had %d answers, %d of them secure, and %d wrong; our server was killed %d times", w.answers, w.secure, len(w.wrong), l.kills)
	show(out, "wrong answers during the life of a zone", shownWrong, w.wrong)
	if cycleErr != nil {
		return cycleErr
	}
	if len(w.wrong) > 0 {
		return errFailed
	}
	return l.control(ctx)
}

// Two of the resolvers are put again at each step, so that they have the worst that one may have then.
const (
	// warmed asks the servers, and got everything right before the DS records change.
	warmed = 3
	// behind asks a cache. A resolver does not check again what it has itself, but does it with what comes from the cache of
	// another, as the one of a provider or of an office, which may be older than what it knows of the zone above.
	behind = 4
)

// cache starts a resolver that checks nothing, and that gets only some records of both zones, right now.
func (l *life) cache(ctx context.Context, types ...uint16) (*resolver, error) {
	r, err := l.resolver(ctx, nil, false, "  module-config: \"iterator\"\n")
	if err != nil {
		return nil, err
	}
	l.caches = append(l.caches, r)
	for _, z := range lifeNames() {
		name, err := packName(z)
		if err != nil {
			return nil, err
		}
		for _, t := range types {
			if m, _, err := r.ask(ctx, name, t); err != nil || m.rcode != noError {
				return nil, fmt.Errorf("the cache has no answer about %s %s: %w", z, typeText(t), err)
			}
		}
	}
	return r, nil
}

// dataCache starts a resolver that checks nothing and gets every zone question, without DNSKEY or DS.
func (l *life) dataCache(ctx context.Context) (*resolver, error) {
	r, err := l.resolver(ctx, nil, false, "  module-config: \"iterator\"\n")
	if err != nil {
		return nil, err
	}
	for _, q := range l.watch.questions {
		m, _, err := r.ask(ctx, q.name, q.c.typ)
		if err != nil {
			r.end()
			return nil, fmt.Errorf("the cache has no answer about %s %s: %w", nameText(q.name), typeText(q.c.typ), err)
		}
		if m.rcode != q.c.rcode {
			r.end()
			return nil, fmt.Errorf("the cache answered %s about %s %s", rcodeText(m.rcode), nameText(q.name), typeText(q.c.typ))
		}
	}
	return r, nil
}

// putBehind puts a resolver that asks a cache, if there is one.
func (l *life) putBehind(ctx context.Context, cache *resolver) error {
	if cache == nil {
		return nil
	}
	r, err := l.resolver(ctx, cache, false, "")
	if err != nil {
		return err
	}
	return l.watch.put(ctx, behind, r)
}

// cycle takes every step. Dedicated caches, behind a fresh resolver, hold:
//
//   - the keys of the zone and what it answered without the new one, when the DS record of it comes;
//   - the old DS record, when the old key or DNSSEC ends;
//   - the data of the zones, kept up to right before the old key is retired, when a change of key ends.
//
// In addition, warmed asks the servers directly right before each DS change (and re-fetches DNSKEY while still
// holding the old DS when DNSSEC ends).
func (l *life) cycle(ctx context.Context) error {
	if err := l.watch.settle(ctx, false); err != nil {
		return err
	}
	var before *resolver // a cache with the records of the zones from before the last change of keys
	for _, s := range []struct {
		action store.DNSSECAction
		next   string
		// publish is what happens at the registrar before the action: nothing, or a DS record there or not there.
		publish string
		keys    int
		secure  bool
		retire  bool // retires the old key after waiting for the DS TTL
	}{
		{action: store.EnableDNSSEC, next: "publish_ds", keys: 1},
		{publish: "new", action: store.ConfirmDS, next: "none", keys: 1, secure: true},
		{action: store.RollDNSSECKey, next: "replace_ds", keys: 2, secure: true},
		{action: store.CancelDNSSEC, next: "none", keys: 2, secure: true},
		{action: store.RollDNSSECKey, next: "replace_ds", keys: 3, secure: true},
		{publish: "new", action: store.ConfirmDS, next: "none", keys: 1, secure: true, retire: true},
		{action: store.DisableDNSSEC, next: "remove_ds", keys: 1, secure: true},
		{publish: "none", action: store.ConfirmDSRemoved, keys: 0},
	} {
		var old *resolver // a cache with the DS records from before
		if s.publish == "" {
			c, err := l.cache(ctx, typeSOA, typeDNSKEY)
			if err != nil {
				return err
			}
			before = c
		} else {
			c, err := l.cache(ctx, typeDS)
			if err != nil {
				return err
			}
			old = c
			r, err := l.resolver(ctx, nil, false, "")
			if err != nil {
				return err
			}
			if err := l.watch.put(ctx, warmed, r); err != nil {
				return err
			}
		}
		switch s.publish {
		case "new":
			if err := l.above.publish(ctx, l.published()); err != nil {
				return err
			}
			if err := l.putBehind(ctx, before); err != nil {
				return err
			}
		case "none":
			none := make(map[string][]byte)
			for z := range lifeZones {
				none[z] = nil
			}
			if err := l.above.publish(ctx, none); err != nil {
				return err
			}
		}
		kept, err := l.act(ctx, s.action, s.next, s.retire)
		if err != nil {
			return err
		}
		if err := l.putBehind(ctx, kept); err != nil {
			return err
		}
		if err := l.putBehind(ctx, old); err != nil {
			return err
		}
		// What is wrong may be so for a short time, and only for some questions.
		if err := l.watch.all(ctx); err != nil {
			return err
		}
		if err := l.hasKeys(ctx, s.keys); err != nil {
			return fmt.Errorf("after %s: %w", s.action, err)
		}
		if err := l.watch.settle(ctx, s.secure); err != nil {
			return fmt.Errorf("after %s: %w", s.action, err)
		}
	}
	return nil
}

// control proves that the resolvers would have told: with a DS record and no key, all of them refuse the zones.
func (l *life) control(ctx context.Context) error {
	wrong := make(map[string][]byte)
	for z := range lifeZones {
		name, err := packName(z)
		if err != nil {
			return err
		}
		wrong[z] = dsOf(name, []byte{1, 1, 3, algorithmP256})
	}
	if err := l.above.publish(ctx, wrong); err != nil {
		return err
	}
	for i, r := range l.watch.resolvers {
		for _, z := range lifeNames() {
			name, err := packName("www." + z)
			if err != nil {
				return err
			}
			for start := time.Now(); ; rest(ctx, 200*time.Millisecond) {
				m, why, err := r.ask(ctx, name, typeA)
				if err != nil {
					return err
				}
				if m.rcode == servFail && strings.Contains(why, "validation failure") {
					break
				}
				if time.Since(start) > lifeLimit {
					return fmt.Errorf("resolver %d does not refuse %s, which has a DS record and no key:\n%s", i, z, indent(m.String()))
				}
			}
		}
	}
	l.say("with a DS record and no key, all of them refuse both zones")
	return nil
}
