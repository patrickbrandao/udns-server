package log

import (
	"bytes"
	"io"
	"sync"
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
	// discard releases the destination without writing what is buffered, after a
	// Shutdown that gave up: those records were counted as dropped.
	discard()
	// abort interrupts a blocked write, where possible. It may be called from any
	// goroutine.
	abort()
	// setCounter sets the counter of the sink.
	setCounter(c *counter)
}

// counter counts the records of a destination and keeps its last error.
//
// Once a Shutdown that gave up has settled the destination (frozen), the records it
// had not counted yet are counted as dropped, and later results of the sink are
// ignored: a write that was stuck and ends afterwards changes nothing, so that no
// record is counted twice.
type counter struct {
	mu              sync.Mutex // serializes the counts with the settlement
	frozen          bool
	written, failed atomic.Uint64
	lastErr         atomic.Pointer[string]
	// onError, when not nil, receives every error. Tests use it.
	onError func(error)
}

// ok counts n records that reached the destination.
func (c *counter) ok(n int) {
	if n <= 0 {
		return
	}
	c.mu.Lock()
	if !c.frozen {
		c.written.Add(uint64(n))
	}
	c.mu.Unlock()
}

// fail counts n records lost because of err.
func (c *counter) fail(n int, err error) {
	if n > 0 {
		c.mu.Lock()
		if !c.frozen {
			c.failed.Add(uint64(n))
		}
		c.mu.Unlock()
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

// recordSize is the memory charged for a record in an output queue, as the allocator
// hands it out (memory.go): the structure and the block of its buffer, whose capacity
// setLine keeps equal to the block allocated for it and close to the length of the line.
// The buffer does not change while the record is queued, so the same size is counted in
// and out.
func recordSize(r *record) int64 { return recordMemory + allocSize(cap(r.buf), false) }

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

	counter
	// aborted, busy and settledBusy are guarded by counter.mu. After aborted, the
	// goroutine starts no more work on the sink; busy is set while it works on it.
	// settledBusy records that settle found a write still running, whose records
	// were counted as dropped even if the write ends later.
	aborted, busy, settledBusy bool
	// received counts every record handed to the output, queued or not, once enqueue is
	// done with it: whoever reads n here finds the first n records in the queue, taken by
	// the goroutine or counted as dropped. The exception is a record discarded after a
	// Shutdown that gave up (Logger.abandon): it is counted here and is neither queued nor
	// dropped until settle, which counts it as dropped. Once Shutdown returns, received =
	// written + dropped + failed.
	received atomic.Uint64
	dropped  atomic.Uint64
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

// enqueue hands r to the output without blocking. It counts r in received last, after r is
// in the queue or counted as dropped (task 061).
func (o *output) enqueue(r *record, security bool) {
	p := &o.gen
	if security {
		p = &o.sec
	}
	defer o.received.Add(1)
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
			if o.begin() {
				o.sink.maintain()
				o.end()
			}
		case <-o.stop:
			o.drain()
			if o.begin() {
				o.report(o.sink.close())
				o.end()
			} else {
				o.sink.discard()
			}
			return
		}
	}
}

// begin marks the start of work on the sink. It reports false after abort: the
// goroutine then writes nothing more.
func (o *output) begin() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.aborted {
		return false
	}
	o.busy = true
	return true
}

// end marks the end of work on the sink.
func (o *output) end() {
	o.mu.Lock()
	o.busy = false
	o.mu.Unlock()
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
	if !o.begin() {
		o.release(r) // Shutdown gave up: settle counts the record as dropped
		return
	}
	_ = o.sink.write(r) // the sink counts the record and keeps the error
	o.release(r)
	if len(o.sec.ch) == 0 && len(o.gen.ch) == 0 {
		_ = o.sink.flush()
	}
	o.end()
}

// abort stops writing: the goroutine starts no more work on the sink, and a blocked
// write is interrupted where possible.
func (o *output) abort() {
	o.mu.Lock()
	o.aborted = true
	o.mu.Unlock()
	o.sink.abort()
}

// idle reports whether the goroutine is not working on the sink. After abort, an idle
// output stays idle.
func (o *output) idle() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return !o.busy
}

// settle counts as dropped every record handed to the output and not counted yet, in
// the queue, in the buffer of the sink or in a write still blocked, and freezes the
// counters. It is called after abort, once no record is handed to the output any
// more, so that the counts are final when Shutdown returns.
func (o *output) settle() {
	o.mu.Lock()
	if !o.frozen {
		o.frozen = true
		o.settledBusy = o.busy
		counted := o.written.Load() + o.failed.Load() + o.dropped.Load()
		if n := o.received.Load(); n > counted {
			o.dropped.Add(n - counted)
		}
	}
	o.mu.Unlock()
	// The records still queued are counted: release them, so that the queue is empty.
	for {
		select {
		case r := <-o.sec.ch:
			o.sec.bytes.Add(-recordSize(r))
			o.release(r)
		case r := <-o.gen.ch:
			o.gen.bytes.Add(-recordSize(r))
			o.release(r)
		default:
			return
		}
	}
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

func (s *writerSink) maintain() {}

// close writes the buffer and ends a line cut by a failed write, an earlier one or the
// one made here, so that the output does not end in the middle of a line. It returns
// the first error.
func (s *writerSink) close() error {
	err := s.flush()
	if s.broken {
		if _, werr := s.w.Write([]byte{'\n'}); werr != nil {
			s.c.report(werr)
			if err == nil {
				err = werr
			}
		} else {
			s.broken = false
		}
	}
	return err
}

func (s *writerSink) abort() {}

func (s *writerSink) discard() {
	s.buf = nil
	s.pending = 0
}
