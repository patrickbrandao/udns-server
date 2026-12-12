package log

import (
	"bytes"
	"io"
	"sync/atomic"
	"time"
)

// sink writes encoded records to one destination. Its methods, except abort, are
// called only by the goroutine of its output.
//
// A sink counts every record it receives in its counter, exactly once: as written when
// the record reaches the destination, or as failed when it is lost. A buffering sink
// counts its records when it writes the buffer.
type sink interface {
	// write takes one record. The JSON line is r.buf, without a line break. It returns
	// an error when r is lost at once.
	write(r *record) error
	// flush writes buffered data; it is called when the output queue is empty.
	flush() error
	// maintain runs periodic work, such as rotation by age.
	maintain()
	// close flushes and releases the destination.
	close() error
	// abort interrupts a blocked write, where possible. It may be called from any
	// goroutine.
	abort()
	// setCounter sets the counter of the sink.
	setCounter(c *counter)
}

// counter counts the records of a destination and keeps its last error.
type counter struct {
	written, failed atomic.Uint64
	lastErr         atomic.Pointer[string]
	// onError, when not nil, receives every error. Tests use it.
	onError func(error)
}

// ok counts n records that reached the destination.
func (c *counter) ok(n int) {
	if n > 0 {
		c.written.Add(uint64(n))
	}
}

// fail counts n records lost because of err.
func (c *counter) fail(n int, err error) {
	if n > 0 {
		c.failed.Add(uint64(n))
	}
	c.report(err)
}

// report keeps the last error of the destination. A nil error is ignored.
func (c *counter) report(err error) {
	if err == nil {
		return
	}
	msg := err.Error()
	c.lastErr.Store(&msg)
	if c.onError != nil {
		c.onError(err)
	}
}

// part is one part of an output queue, limited in records and in memory.
type part struct {
	ch    chan *record
	bytes atomic.Int64
	limit int64
}

// partLimits are the capacities and memory limits of the two parts of an output queue.
type partLimits struct {
	general, security       int
	generalMem, securityMem int64
}

// recordSize is the memory counted for a record in an output queue. The buffer does
// not change while the record is queued, so the same size is counted in and out.
func recordSize(r *record) int64 { return int64(recordOverhead + cap(r.buf)) }

// output is the queue and goroutine of one destination. Security records have their
// own part of the queue, written first, so that a flood of general records cannot
// push them out.
type output struct {
	dest     Destination
	sink     sink
	sec, gen part
	interval time.Duration
	release  func(*record)

	stop, done chan struct{}
	aborted    atomic.Bool

	counter
	dropped atomic.Uint64
}

func newOutput(d Destination, s sink, lim partLimits, interval time.Duration, release func(*record)) *output {
	o := &output{
		dest:     d,
		sink:     s,
		sec:      part{ch: make(chan *record, lim.security), limit: lim.securityMem},
		gen:      part{ch: make(chan *record, lim.general), limit: lim.generalMem},
		interval: interval,
		release:  release,
		stop:     make(chan struct{}),
		done:     make(chan struct{}),
	}
	s.setCounter(&o.counter)
	return o
}

// enqueue hands r to the output without blocking.
func (o *output) enqueue(r *record, security bool) {
	p := &o.gen
	if security {
		p = &o.sec
	}
	size := recordSize(r)
	if p.bytes.Add(size) > p.limit {
		p.bytes.Add(-size)
		o.dropped.Add(1)
		o.release(r)
		return
	}
	select {
	case p.ch <- r:
	default:
		p.bytes.Add(-size)
		o.dropped.Add(1)
		o.release(r)
	}
}

func (o *output) run() {
	defer close(o.done)
	var tick <-chan time.Time
	if o.interval > 0 {
		t := time.NewTicker(o.interval)
		defer t.Stop()
		tick = t.C
	}
	for {
		select {
		case r := <-o.sec.ch:
			o.handle(r, &o.sec)
			continue
		default:
		}
		select {
		case r := <-o.sec.ch:
			o.handle(r, &o.sec)
		case r := <-o.gen.ch:
			o.handle(r, &o.gen)
		case <-tick:
			o.sink.maintain()
		case <-o.stop:
			o.drain()
			o.report(o.sink.close())
			return
		}
	}
}

// drain writes what is left in the queue, security records first.
func (o *output) drain() {
	for {
		select {
		case r := <-o.sec.ch:
			o.handle(r, &o.sec)
			continue
		default:
		}
		select {
		case r := <-o.sec.ch:
			o.handle(r, &o.sec)
		case r := <-o.gen.ch:
			o.handle(r, &o.gen)
		default:
			return
		}
	}
}

func (o *output) handle(r *record, p *part) {
	p.bytes.Add(-recordSize(r))
	if o.aborted.Load() {
		o.dropped.Add(1)
		o.release(r)
		return
	}
	_ = o.sink.write(r) // the sink counts the record and keeps the error
	o.release(r)
	if len(o.sec.ch) == 0 && len(o.gen.ch) == 0 {
		_ = o.sink.flush()
	}
}

// abort stops writing: the records still queued are counted as dropped.
func (o *output) abort() {
	o.aborted.Store(true)
	o.sink.abort()
}

func (o *output) stats() DestinationStats {
	s := DestinationStats{
		Destination: o.dest,
		Written:     o.written.Load(),
		Dropped:     o.dropped.Load(),
		Failed:      o.failed.Load(),
		Len:         len(o.sec.ch) + len(o.gen.ch),
		Cap:         cap(o.sec.ch) + cap(o.gen.ch),
	}
	if p := o.lastErr.Load(); p != nil {
		s.LastError = *p
	}
	return s
}

// writeBufferSize is the buffer of the file and standard output destinations. A record
// that does not fit is written after the buffer, in a write of its own.
const writeBufferSize = 64 << 10

// writerSink writes one JSON line per record to an io.Writer, such as the standard
// output.
type writerSink struct {
	w       io.Writer
	buf     []byte
	pending int  // records in buf
	broken  bool // the last write stopped inside a line
	c       *counter
}

func newWriterSink(w io.Writer) *writerSink {
	return &writerSink{w: w, c: &counter{}}
}

func (s *writerSink) setCounter(c *counter) { s.c = c }

func (s *writerSink) write(r *record) error {
	if len(s.buf) > 0 && len(s.buf)+len(r.buf)+1 > writeBufferSize {
		_ = s.flush()
	}
	s.buf = append(s.buf, r.buf...)
	s.buf = append(s.buf, '\n')
	s.pending++
	if len(s.buf) >= writeBufferSize {
		return s.flush()
	}
	return nil
}

// flush writes the buffer. On error, the complete lines written count as written and
// the others as failed. A line cut by the error is ended before the next write, so
// that it does not join the next record.
func (s *writerSink) flush() error {
	if len(s.buf) == 0 {
		return nil
	}
	defer func() {
		s.buf = s.buf[:0]
		s.pending = 0
		if cap(s.buf) > writeBufferSize+MaxRecordSize {
			s.buf = nil
		}
	}()
	if s.broken {
		if _, err := s.w.Write([]byte{'\n'}); err != nil {
			s.c.fail(s.pending, err)
			return err
		}
		s.broken = false
	}
	n, err := s.w.Write(s.buf)
	if err == nil {
		s.c.ok(s.pending)
		return nil
	}
	n = min(max(n, 0), len(s.buf))
	keep := bytes.LastIndexByte(s.buf[:n], '\n') + 1
	written := bytes.Count(s.buf[:keep], []byte{'\n'})
	s.broken = keep < n
	s.c.ok(written)
	s.c.fail(s.pending-written, err)
	return err
}

func (s *writerSink) maintain()    {}
func (s *writerSink) close() error { return s.flush() }
func (s *writerSink) abort()       {}
