package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// session is what is sent in one connection over TCP, and what has to come in that same one
// (specs/005, "Tamanho e transporte"; RFC 7766). The client of the rest of the comparison has one
// query at a time, and opens another connection whenever it needs.
type session struct {
	name string
	// batches has how many queries are written at once, each time after the answers to the ones
	// before.
	batches []int
	// malformed is written with the last batch and answered with FORMERR, after which the server
	// closes the connection. Without it, the client closes its side right after the last batch, and
	// then so does the server.
	malformed []byte
}

// sessions has more queries at once than the 16 that the server takes from one connection.
func sessions() []session {
	list := []session{{name: "40 queries, one after the other"}, {name: "64 queries at once, twice", batches: []int{64, 64}}}
	for range 40 {
		list[0].batches = append(list[0].batches, 1)
	}
	for _, raw := range rawMessages() {
		switch raw.label {
		case "bytes-after", "record-in-answer": // refused by the whole message and by the header alone
			list = append(list, session{name: "4 queries and " + raw.label, batches: []int{4}, malformed: raw.bytes})
		}
	}
	return list
}

// errIdle means that the server closed the connection when it may have been for nothing coming. It
// is so when this machine stops for a while, and then the session is done again, or when the server
// does not close it for what it should.
var errIdle = errors.New("the server closed the connection only after being idle")

const sessionAttempts = 2

// connections does the sessions with our server, over IPv4 and IPv6, and returns what is wrong:
// also an answer that is not the one of seen.
func (c *comparison) connections(ctx context.Context, seen map[subject]*message) ([]string, error) {
	var questions []*question
	for i := range c.questions {
		if q := &c.questions[i]; q.mode.network == "tcp" && !isPending(q.name) && q.name != vastQuestion {
			questions = append(questions, q)
		}
	}
	if len(questions) == 0 {
		return nil, errors.New("no question over TCP")
	}
	var broken []string
	for _, s := range sessions() {
		for _, address := range []string{c.ours.address, c.ours.six} {
			wrong, err := []string(nil), errIdle
			for attempt := 0; attempt < sessionAttempts && errors.Is(err, errIdle); attempt++ {
				wrong, err = c.session(ctx, &s, address, questions, seen)
			}
			switch {
			case errors.Is(err, errIdle):
				wrong = append(wrong, err.Error())
			case err != nil:
				return nil, fmt.Errorf("%s: %s, at %s: %w", c.ours.name, s.name, address, err)
			}
			for _, w := range wrong {
				broken = append(broken, fmt.Sprintf("%s: one connection, %s, at %s: %s", c.ours.name, s.name, address, w))
			}
		}
	}
	return broken, nil
}

func (c *comparison) session(ctx context.Context, s *session, address string, questions []*question, seen map[subject]*message) ([]string, error) {
	total := 0
	for _, n := range s.batches {
		total += n
	}
	d := net.Dialer{Timeout: c.ourPatience}
	last := time.Now() // when something was sent
	conn, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	var wrong complaints
	done := 0
	for i, n := range s.batches {
		waiting := make(map[uint16]*question, n)
		var out []byte
		for range n {
			q := questions[done*len(questions)/total]
			done++
			waiting[uint16(done&0xffff)] = q
			out = appendFramed(out, q.pack(uint16(done&0xffff)))
		}
		final := i == len(s.batches)-1
		if final && s.malformed != nil {
			waiting[0] = nil
			out = appendFramed(out, s.malformed)
		}
		before := last
		last = time.Now()
		_, err := conn.Write(out)
		if tcp, ok := conn.(*net.TCPConn); ok && err == nil && final && s.malformed == nil {
			err = tcp.CloseWrite()
		}
		for err == nil && len(waiting) > 0 {
			var b []byte
			if b, err = receive(conn, "tcp", time.Now().Add(c.ourPatience), nil); err == nil {
				c.checkAnswer(&wrong, b, waiting, seen)
			}
		}
		if err != nil {
			if !isTimeout(err) && time.Since(before) >= c.idle {
				return nil, errIdle
			}
			wrong.add(true, "%d answers did not come: %v", len(waiting), err)
			return wrong, nil
		}
	}
	switch b, err := receive(conn, "tcp", time.Now().Add(c.ourPatience), nil); {
	case err == nil:
		wrong.add(true, "one more answer: %x", b)
	case !errors.Is(err, io.EOF):
		wrong.add(true, "the server did not close the connection after the last answer: %v", err)
	case time.Since(last) >= c.idle:
		return nil, errIdle
	}
	return wrong, nil
}

// checkAnswer looks at one answer of a session, and takes its query out of the ones that wait.
func (c *comparison) checkAnswer(wrong *complaints, b []byte, waiting map[uint16]*question, seen map[subject]*message) {
	m, err := readMessage(b)
	if err != nil {
		wrong.add(true, "%v: %x", err, b)
		return
	}
	q, ok := waiting[m.id]
	delete(waiting, m.id)
	switch {
	case !ok:
		wrong.add(true, "identifier %d, which no query that waits has", m.id)
	case q == nil:
		wrong.add(m.rcode != 1, "%s, and not FORMERR, to the malformed message", rcodeText(m.rcode))
	default:
		for _, w := range questionRules(q, m.id, m, c.letters) {
			wrong.add(true, "%s: %s", q, w)
		}
		if before, ok := seen[subject{c.ours.name, q.name, typeText(q.typ), q.mode.name}]; ok {
			fields := differences(before, m)
			wrong.add(len(fields) > 0, "%s: differs from the same query alone in %s", q, fieldList(fields))
		}
	}
}

// appendFramed adds a message with its length, as TCP has it.
func appendFramed(out, msg []byte) []byte {
	return append(binary.BigEndian.AppendUint16(out, uint16(len(msg)&0xffff)), msg...)
}
