package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

// subject is what a server is asked: the name and the type of a question, or the label of a raw
// message, whose type is "message".
type subject struct {
	server, name, typ, mode string
}

func (s subject) String() string {
	return fmt.Sprintf("%s: %s %s over %s", s.server, s.name, s.typ, s.mode)
}

const messageType = "message"

// difference is an answer of ours that is not equivalent to the one of another server.
type difference struct {
	subject
	fields       string // as in differences, with commas
	ours, theirs *message
}

// target is a server that is asked.
type target struct {
	name    string
	address string
	// pending is the address for the questions about the zone without data, when it is not the
	// same.
	pending string
	// six is the address over IPv6. Only ours has one: the answers of the others over IPv4 are
	// enough to compare with.
	six string
}

// comparison has what is asked, and to whom.
type comparison struct {
	ours      target
	logs      *problems
	names     []string
	others    []target
	questions []question
	messages  []rawMessage
	letters   map[string]bool     // the names of the zones, as they are written there
	addresses map[string][]string // the sets of addresses of the zones, as in zoneAddresses
	tally     *tally              // of our server
	theirs    *tally              // of the others
	workers   int
	patience  time.Duration
	// ourPatience is the patience with our server.
	ourPatience time.Duration
	slow        time.Duration // slowAnswer
	attempts    int
	grace       time.Duration // for an answer that should not come
	idle        time.Duration // serverIdle, for the connections of connections.go
}

// result is what a comparison found.
type result struct {
	answers     int // of each server
	differences []difference
	// broken has the answers of ours that are wrong by themselves, and of the others that cannot
	// be read.
	broken []string
	failed error // of the comparison: it was not done whole
	// seen has the answers of ours.
	seen map[subject]*message
}

// job asks something to every server.
type job func(ctx context.Context, w *worker) error

// worker does one job at a time, with its own connections.
type worker struct {
	c       *comparison
	clients map[string]*client
	id      uint16
	out     func(func(*result))
}

// client returns the one for an address of t.
func (w *worker) client(t *target, address string) *client {
	c := w.clients[address]
	if c == nil {
		c = &client{address: address, patience: w.c.patience, attempts: w.c.attempts, slow: w.c.slow, tally: w.c.theirs}
		if t == &w.c.ours {
			c.patience, c.tally = w.c.ourPatience, w.c.tally
		}
		w.clients[address] = c
	}
	return c
}

// plain returns a query that every server answers.
func (w *worker) plain() []byte {
	w.id++
	return (&query{id: w.id, name: []byte("\x03www\x07example\x00"), typ: typeA, class: classIN}).pack()
}

// run does the comparison. It stops at the first server that does not answer a question: one that
// does not work would otherwise take hours.
func (c *comparison) run(ctx context.Context) *result {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		res = &result{seen: make(map[subject]*message)}
	)
	jobs := make(chan job)
	for range c.workers {
		wg.Go(func() {
			w := &worker{c: c, clients: make(map[string]*client), out: func(f func(*result)) {
				mu.Lock()
				defer mu.Unlock()
				f(res)
			}}
			for j := range jobs {
				if err := j(ctx, w); err != nil {
					cancel(err)
				}
			}
			for address, cl := range w.clients {
				if err := cl.finish(ctx, w.plain()); err != nil {
					cancel(fmt.Errorf("the server at %s: %w", address, err))
				}
			}
		})
	}
	// The messages first: they take the longest, because of what is not answered.
	for i := range c.messages {
		for _, network := range []string{"udp", "tcp"} {
			jobs <- c.message(&c.messages[i], network)
		}
	}
	for i := range c.questions {
		if ctx.Err() != nil {
			break
		}
		jobs <- c.question(&c.questions[i])
	}
	close(jobs)
	wg.Wait()
	res.failed = context.Cause(ctx)
	slices.SortStableFunc(res.differences, func(a, b difference) int {
		return strings.Compare(a.String(), b.String())
	})
	for _, text := range c.tally.strays {
		res.broken = append(res.broken, c.ours.name+": "+text)
	}
	if most := allowedSlow + c.theirs.slow; c.tally.slow > most {
		res.broken = append(res.broken, fmt.Sprintf("%s: %d answers took %v or more, and %d is the most: %d, and the %d of the other servers",
			c.ours.name, c.tally.slow, c.slow, most, allowedSlow, c.theirs.slow))
	}
	slices.Sort(res.broken)
	return res
}

func (c *comparison) question(q *question) job {
	return func(ctx context.Context, w *worker) error {
		w.id++
		msg := q.pack(w.id)
		subj := subject{c.ours.name, q.name, typeText(q.typ), q.mode.name}
		askAt := func(t *target, address string) (*message, error) {
			b, err := w.client(t, address).ask(ctx, q.mode.network, msg)
			if err != nil {
				return nil, fmt.Errorf("%s: %s: %w", t.name, q, err)
			}
			m, err := readMessage(b)
			if err != nil {
				w.out(func(r *result) { r.broken = append(r.broken, fmt.Sprintf("%s: %s: %v: %x", t.name, q, err, b)) })
			}
			return m, nil
		}
		ask := func(t *target) (*message, error) {
			if t.pending != "" && isPending(q.name) {
				return askAt(t, t.pending)
			}
			return askAt(t, t.address)
		}
		ours, err := ask(&c.ours)
		if err != nil {
			return err
		}
		if ours != nil && q.typ == typeA && !isPending(q.name) { // one type is enough for the sockets
			six, err := askAt(&c.ours, c.ours.six)
			if err != nil {
				return fmt.Errorf("over IPv6: %w", err)
			}
			if six != nil && (six.size != ours.size || len(differences(ours, six)) > 0) {
				w.out(func(r *result) {
					r.broken = append(r.broken, fmt.Sprintf("%s: %s: not the same over IPv6\n%s  over IPv4:\n%s",
						c.ours.name, q, indent(six.String()), indent(ours.String())))
				})
			}
		}
		if ours != nil {
			wrong := questionRules(q, w.id, ours, c.letters)
			w.out(func(r *result) {
				r.answers++
				r.seen[subj] = ours
				for _, s := range wrong {
					r.broken = append(r.broken, fmt.Sprintf("%s: %s: %s\n%s", c.ours.name, q, s, indent(ours.String())))
				}
			})
		}
		for i := range c.others {
			t := &c.others[i]
			theirs, err := ask(t)
			if err != nil {
				return err
			}
			if ours != nil && theirs != nil {
				subj.server = t.name
				w.compare(subj, ours, theirs)
			}
		}
		return nil
	}
}

func (c *comparison) message(raw *rawMessage, network string) job {
	return func(ctx context.Context, w *worker) error {
		w.id++
		msg := slices.Clone(raw.bytes)
		binary.BigEndian.PutUint16(msg, w.id)
		after := w.plain()
		ask := func(t *target) (*message, error) {
			grace := c.grace
			if t == &c.ours && raw.want != dropped {
				grace = c.ourPatience // the answer is to come: a late one is not a lost one
			}
			b, err := w.client(t, t.address).probe(ctx, network, msg, after, grace)
			if err != nil {
				return nil, fmt.Errorf("%s: message %s: %w", t.name, raw.label, err)
			}
			if b == nil {
				return nil, nil
			}
			m, err := readMessage(b)
			if err != nil {
				w.out(func(r *result) {
					r.broken = append(r.broken, fmt.Sprintf("%s: message %s over %s: %v: %x", t.name, raw.label, network, err, b))
				})
			}
			return m, nil
		}
		ours, err := ask(&c.ours)
		if err != nil {
			return err
		}
		wrong := messageRules(raw, network, ours)
		w.out(func(r *result) {
			r.answers++
			r.seen[subject{c.ours.name, raw.label, messageType, network}] = ours
			for _, s := range wrong {
				r.broken = append(r.broken, fmt.Sprintf("%s: message %s over %s: %s\n%s", c.ours.name, raw.label, network, s, indent(ours.String())))
			}
		})
		for i := range c.others {
			t := &c.others[i]
			theirs, err := ask(t)
			if err != nil {
				return err
			}
			w.compare(subject{t.name, raw.label, messageType, network}, ours, theirs)
		}
		return nil
	}
}

func (w *worker) compare(s subject, ours, theirs *message) {
	if fields := differences(ours, theirs); len(fields) > 0 {
		w.out(func(r *result) {
			r.differences = append(r.differences, difference{s, fieldList(fields), ours, theirs})
		})
	}
}

func indent(s string) string {
	return "    " + strings.ReplaceAll(strings.TrimRight(s, "\n"), "\n", "\n    ") + "\n"
}
