package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// The machine may be very busy, and then a server answers late: no answer is a difference only
// after all this, and what is waited for never changes what is compared.
const (
	defaultPatience = 5 * time.Second
	defaultAttempts = 6
)

// errNoAnswer means that a server did not answer a query, however many times it was asked.
var errNoAnswer = errors.New("no answer")

// client asks one server, one query at a time.
type client struct {
	address  string
	patience time.Duration
	attempts int
	udp, tcp net.Conn
	buf      []byte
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
		msg = append(binary.BigEndian.AppendUint16(nil, uint16(len(msg)&0xffff)), msg...)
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

// ask sends a query and returns its answer. It asks again when nothing comes: over UDP, a message
// may be lost.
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
		c.drop(network)
	}
	return nil, fmt.Errorf("%w over %s after %d attempts: %w", errNoAnswer, network, c.attempts, last)
}

func (c *client) try(ctx context.Context, network string, msg []byte) ([]byte, error) {
	conn, err := c.conn(ctx, network)
	if err != nil {
		return nil, err
	}
	if err := send(conn, network, msg); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(c.patience)
	for {
		b, err := receive(conn, network, deadline, c.buffer())
		if err != nil {
			return nil, err
		}
		if answers(b, msg) {
			return b, nil
		}
	}
}

// probe sends a message that a server may not answer, and returns nil when it does not. After it
// goes probe, a query that always has an answer: with that one, the server has seen the message,
// and only then is there a wait for an answer that is late. It is done several times before
// saying that there is none.
func (c *client) probe(ctx context.Context, network string, msg, after []byte, grace time.Duration) ([]byte, error) {
	var last error
	seen := 0
	for range c.attempts {
		c.drop(network) // a server may close a connection, or keep it in a state of its own
		b, closed, err := c.probeOnce(ctx, network, msg, after, grace)
		switch {
		case b != nil:
			return b, nil
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case err != nil && !closed:
			last = err
			continue
		}
		if seen++; seen == 2 {
			return nil, nil
		}
	}
	return nil, fmt.Errorf("%w over %s to the query after it: %w", errNoAnswer, network, last)
}

// probeOnce returns the answer, if there is one. With closed, the server closed the connection.
func (c *client) probeOnce(ctx context.Context, network string, msg, after []byte, grace time.Duration) (b []byte, closed bool, err error) {
	conn, err := c.conn(ctx, network)
	if err != nil {
		return nil, false, err
	}
	for _, m := range [][]byte{msg, after} {
		if err := send(conn, network, m); err != nil {
			// The server may have closed the connection right after the first message.
			break
		}
	}
	deadline := time.Now().Add(c.patience)
	for waiting := true; ; {
		b, err := receive(conn, network, deadline, c.buffer())
		var timeout net.Error
		switch {
		case err == nil && answers(b, msg):
			return b, false, nil
		case err == nil && answers(b, after):
			waiting, deadline = false, time.Now().Add(grace)
		case err == nil:
		case errors.As(err, &timeout) && timeout.Timeout():
			if waiting {
				return nil, false, err
			}
			return nil, false, nil
		default:
			return nil, network == "tcp", err
		}
	}
}
