package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"syscall"
	"time"
)

// The machine may be very busy, and then a server answers late: no answer is a difference only
// after all this, and what is waited for never changes what is compared.
const (
	defaultPatience = 5 * time.Second
	defaultAttempts = 6
	// ourPatience is for our server, whose late answers count as lost ones (losses).
	ourPatience = 20 * time.Second
	// serverIdle is when our server closes a connection that asks nothing (specs/005).
	serverIdle = 10 * time.Second
)

// allowedLosses is how many times our server may be asked again, in the whole comparison. Over TCP
// nothing is lost, so one time is a defect: a connection that it closed, or an answer that did not
// come. Over UDP, inside one machine, the one is for a system without memory for the sockets: no run
// without a defect has needed it.
var allowedLosses = map[string]int{"tcp": 0, "udp": 1}

// An answer that takes more than slowAnswer is a slow one. Of ours there may be allowedSlow, two for each
// worker, since all of them wait when the machine stops for a while, and as many more as the other servers
// had together: in a machine that is busy all the time, they are slow too.
const (
	slowAnswer  = 2 * time.Second
	allowedSlow = 16
)

// errLost means that our server was asked again more times than it may be.
var errLost = errors.New("asked again")

// tally counts what the answers do not show, of all the clients of our server, or of all the ones of the
// others. Without it, a server that closes every connection after one answer, that loses some of
// the messages, or that answers twice, would look like any other, because the client asks again
// until it has an answer, and looks for the one of its query.
type tally struct {
	limited bool // of our server: the others may do as they want

	mu      sync.Mutex
	lost    map[string]int // times that a server was asked again, by network
	strays  []string       // the messages that no query waited for
	slow    int
	longest time.Duration
	slowest string // what took the longest
}

// lose counts one more, with its reason, and returns an error when there are too many.
func (t *tally) lose(network string, reason error) error {
	if !t.limited {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.lost == nil {
		t.lost = make(map[string]int)
	}
	t.lost[network]++
	if t.lost[network] <= allowedLosses[network] {
		return nil
	}
	return fmt.Errorf("%w over %s, %d in all, and %d is the most: %w", errLost, network, t.lost[network], allowedLosses[network], reason)
}

// stray counts a message that came and answers nothing that was waited for: the second answer to the same
// query, or one that has another identifier.
func (t *tally) stray(network string, b []byte) {
	if !t.limited {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.strays = append(t.strays, fmt.Sprintf("over %s, a message that no query waited for:\n%s", network, indent(textOf(b))))
}

// waited counts the time that an answer took.
func (t *tally) waited(took, slow time.Duration, network string, b []byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if took >= slow {
		t.slow++
	}
	if took > t.longest {
		t.longest, t.slowest = took, questionOf(b)+" over "+network
	}
}

func (t *tally) of(network string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.lost[network]
}

// textOf returns a message in text, or in hexadecimal when it cannot be read.
func textOf(b []byte) string {
	m, err := readMessage(b)
	if err != nil {
		return fmt.Sprintf("%v: %x", err, b)
	}
	return fmt.Sprintf("identifier %d, %s: %s", m.id, questionOf(b), m)
}

// questionOf returns the name and the type of the question of a message.
func questionOf(b []byte) string {
	m, err := readMessage(b)
	if err != nil || len(m.question) < 5 {
		return "a message without a question"
	}
	end := len(m.question) - 4
	return nameText(m.question[:end]) + " " + typeText(binary.BigEndian.Uint16(m.question[end:]))
}

// formErr is the response code after which our server closes a connection (specs/005).
const formErr = 1

// errNoAnswer means that a server did not answer a query, however many times it was asked.
var errNoAnswer = errors.New("no answer")

// client asks one server, one query at a time.
type client struct {
	address  string
	patience time.Duration
	attempts int
	slow     time.Duration // slowAnswer
	tally    *tally
	udp, tcp net.Conn
	// sent is when the last message went over tcp, or when it was opened, and used is the same for
	// the message before that one.
	used, sent time.Time
	last       []byte // the last answer in the connection over TCP
	buf        []byte
}

// buffer returns room for any message over UDP.
func (c *client) buffer() []byte {
	if c.buf == nil {
		c.buf = make([]byte, 64<<10)
	}
	return c.buf
}

func (c *client) close() {
	for _, conn := range []net.Conn{c.udp, c.tcp} {
		if conn != nil {
			_ = conn.Close()
		}
	}
	c.udp, c.tcp = nil, nil
}

// conn returns the connection of a network, opening it if needed.
func (c *client) conn(ctx context.Context, network string) (net.Conn, error) {
	p := c.slot(network)
	if *p == nil {
		if network == "tcp" {
			now := time.Now()
			c.used, c.sent, c.last = now, now, nil
		}
		d := net.Dialer{Timeout: c.patience}
		conn, err := d.DialContext(ctx, network, c.address)
		if err != nil {
			return nil, err
		}
		*p = conn
	}
	return *p, nil
}

func (c *client) slot(network string) *net.Conn {
	if network == "tcp" {
		return &c.tcp
	}
	return &c.udp
}

// drop closes a connection that is of no more use.
func (c *client) drop(network string) {
	if p := c.slot(network); *p != nil {
		_ = (*p).Close()
		*p = nil
	}
}

func send(conn net.Conn, network string, msg []byte) error {
	if network == "tcp" {
		msg = appendFramed(nil, msg)
	}
	_, err := conn.Write(msg)
	return err
}

// receive returns the next message, or an error when none came until the deadline. Over UDP, it
// goes through buf.
func receive(conn net.Conn, network string, deadline time.Time, buf []byte) ([]byte, error) {
	if err := conn.SetReadDeadline(deadline); err != nil {
		return nil, err
	}
	if network == "udp" {
		n, err := conn.Read(buf)
		return bytes.Clone(buf[:n]), err // of its own size: the comparison keeps what it reads
	}
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(size[:]))
	_, err := io.ReadFull(conn, b)
	return b, err
}

// answers reports whether b has the identifier of the query msg, as the answer to it has.
func answers(b, msg []byte) bool { return len(b) >= 2 && bytes.Equal(b[:2], msg[:2]) }

func isTimeout(err error) bool {
	var timeout net.Error
	return errors.As(err, &timeout) && timeout.Timeout()
}

// ask sends a query and returns its answer. It asks again when nothing comes: over UDP, a message
// may be lost, and a server may close a connection.
func (c *client) ask(ctx context.Context, network string, msg []byte) ([]byte, error) {
	var last error
	for range c.attempts {
		b, err := c.try(ctx, network, msg)
		if err == nil {
			return b, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		last = err
		// The server may have closed the connection because nothing came for too long: the other
		// servers are slow, or this machine stopped for a while. It counts from a moment after
		// c.used, so it closes none before this.
		idle := network == "tcp" && !isTimeout(err) && time.Since(c.used) >= serverIdle
		if !idle {
			if network == "tcp" && !isTimeout(err) && c.last != nil {
				err = fmt.Errorf("%w, in a connection that had this answer before:\n%s", err, indent(textOf(c.last)))
			}
			if err := c.tally.lose(network, err); err != nil {
				return nil, err
			}
		}
		c.drop(network)
	}
	return nil, fmt.Errorf("%w over %s after %d attempts: %w", errNoAnswer, network, c.attempts, last)
}

func (c *client) try(ctx context.Context, network string, msg []byte) ([]byte, error) {
	conn, err := c.conn(ctx, network)
	if err != nil {
		return nil, err
	}
	if network == "tcp" {
		c.used, c.sent = c.sent, time.Now()
	}
	start := time.Now()
	if err := send(conn, network, msg); err != nil {
		return nil, err
	}
	deadline := start.Add(c.patience)
	for {
		b, err := receive(conn, network, deadline, c.buffer())
		if err != nil {
			return nil, err
		}
		if answers(b, msg) {
			c.tally.waited(time.Since(start), c.slow, network, b)
			if network == "tcp" {
				c.last = b
			}
			return b, nil
		}
		c.tally.stray(network, b)
	}
}

// settle asks one more query, which always has an answer, so that a second answer to the one before
// it is seen. It is msg with another identifier.
func (c *client) settle(ctx context.Context, network string, msg []byte) error {
	msg = bytes.Clone(msg)
	msg[0] ^= 0x80
	_, err := c.ask(ctx, network, msg)
	return err
}

// finish settles every connection that is open, and closes them.
func (c *client) finish(ctx context.Context, msg []byte) (err error) {
	for _, network := range []string{"udp", "tcp"} {
		if *c.slot(network) != nil && c.tally.limited && err == nil {
			err = c.settle(ctx, network, msg)
		}
	}
	c.close()
	return err
}

// probe sends a message that a server may not answer, and returns nil when it does not. After it
// goes probe, a query that always has an answer: with that one, the server has seen the message,
// and only then is there a wait for an answer that is late. It is done several times before
// saying that there is none. Our server has to answer both, and only once, or to close the connection
// after FORMERR (specs/005).
func (c *client) probe(ctx context.Context, network string, msg, after []byte, grace time.Duration) ([]byte, error) {
	var last error
	// How many times there was no answer, and how many of them may be of this side: what the server did not read
	// makes its system break the connection, and then the one of this side may throw away an answer that came before.
	seen, broken := 0, 0
	defer c.drop(network) // a server may close a connection, or keep it in a state of its own
	for range c.attempts {
		c.drop(network)
		b, closed, err := c.probeOnce(ctx, network, msg, after, grace)
		switch {
		case b != nil && seen > broken: // the first one was lost, or its answer was
			return b, c.tally.lose(network, errNoAnswer)
		case b != nil && closed && !ends(network, b):
			return b, c.tally.lose(network, fmt.Errorf("the connection was closed after an answer that is not FORMERR: %w", err))
		case b != nil && (closed || !c.tally.limited):
			return b, nil
		case b != nil && ends(network, b):
			return b, c.tally.lose(network, fmt.Errorf("the connection was not closed after FORMERR: %w", err))
		case b != nil && err != nil:
			return b, c.tally.lose(network, fmt.Errorf("the query after the message: %w", err))
		case b != nil:
			return b, c.settle(ctx, network, after)
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case err != nil && !closed:
			last = err
			if err := c.tally.lose(network, err); err != nil {
				return nil, err
			}
			continue
		}
		if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
			broken++
		}
		if seen++; seen-broken == 2 {
			return nil, nil
		}
	}
	if seen > 0 && last == nil {
		return nil, nil
	}
	return nil, fmt.Errorf("%w over %s to the query after it: %w", errNoAnswer, network, last)
}

// ends reports whether b is an answer after which our server closes the connection.
func ends(network string, b []byte) bool {
	return network == "tcp" && len(b) > 3 && b[3]&0xf == formErr
}

// probeOnce returns the answer, if there is one. With closed, the server closed the connection. From our
// server, it waits for both answers, and an error with an answer is of the other one.
func (c *client) probeOnce(ctx context.Context, network string, msg, after []byte, grace time.Duration) (b []byte, closed bool, err error) {
	conn, err := c.conn(ctx, network)
	if err != nil {
		return nil, false, err
	}
	start := time.Now()
	for _, m := range [][]byte{msg, after} {
		if err := send(conn, network, m); err != nil {
			// The server may have closed the connection right after the first message.
			break
		}
	}
	deadline := start.Add(c.patience)
	for waiting := true; ; {
		m, err := receive(conn, network, deadline, c.buffer())
		switch {
		case err == nil && b == nil && answers(m, msg):
			c.tally.waited(time.Since(start), c.slow, network, m)
			if b = m; !c.tally.limited || !waiting && !ends(network, b) {
				return b, false, nil
			}
			deadline = time.Now().Add(c.patience) // for the other answer, or for the end of the connection
		case err == nil && waiting && answers(m, after):
			waiting = false
			switch {
			case b == nil:
				deadline = time.Now().Add(grace)
			case !ends(network, b):
				return b, false, nil
			}
		case err == nil:
			c.tally.stray(network, m)
		case isTimeout(err):
			if waiting || b != nil {
				return b, false, err
			}
			return nil, false, nil
		default:
			return b, network == "tcp", err
		}
	}
}
