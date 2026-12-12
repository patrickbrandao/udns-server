package log

import (
	"bufio"
	"io"
	"sync/atomic"
	"time"
)

// sink writes encoded records to one destination. Its methods, except abort, are
// called only by the goroutine of its output.
type sink interface {
	// write writes one record. The JSON line is r.buf, without a line break.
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
	// setReport sets the function that receives errors that lose no record.
	setReport(func(error))
}

// output is the queue and goroutine of one destination. Security records have their
// own part of the queue, written first, so that a flood of general records cannot
// push them out.
type output struct {
	dest     Destination
	sink     sink
	sec, gen chan *record
	interval time.Duration
	release  func(*record)

	stop, done chan struct{}
	aborted    atomic.Bool

	written, dropped, failed atomic.Uint64
	lastErr                  atomic.Pointer[string]
}

func newOutput(d Destination, s sink, generalCap, securityCap int, interval time.Duration, release func(*record)) *output {
	o := &output{
		dest:     d,
		sink:     s,
		sec:      make(chan *record, securityCap),
		gen:      make(chan *record, generalCap),
		interval: interval,
		release:  release,
		stop:     make(chan struct{}),
		done:     make(chan struct{}),
	}
	s.setReport(o.report)
	return o
}

// enqueue hands r to the output without blocking.
func (o *output) enqueue(r *record, security bool) {
	ch := o.gen
	if security {
		ch = o.sec
	}
	select {
	case ch <- r:
	default:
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
		case r := <-o.sec:
			o.handle(r)
			continue
		default:
		}
		select {
		case r := <-o.sec:
			o.handle(r)
		case r := <-o.gen:
			o.handle(r)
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
		case r := <-o.sec:
			o.handle(r)
			continue
		default:
		}
		select {
		case r := <-o.sec:
			o.handle(r)
		case r := <-o.gen:
			o.handle(r)
		default:
			return
		}
	}
}

func (o *output) handle(r *record) {
	if o.aborted.Load() {
		o.dropped.Add(1)
		o.release(r)
		return
	}
	err := o.sink.write(r)
	o.release(r)
	if err != nil {
		o.failed.Add(1)
		o.report(err)
	} else {
		o.written.Add(1)
	}
	if len(o.sec) == 0 && len(o.gen) == 0 {
		o.report(o.sink.flush())
	}
}

// report keeps the last error of the destination. A nil error is ignored.
func (o *output) report(err error) {
	if err != nil {
		msg := err.Error()
		o.lastErr.Store(&msg)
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
		Len:         len(o.sec) + len(o.gen),
		Cap:         cap(o.sec) + cap(o.gen),
	}
	if p := o.lastErr.Load(); p != nil {
		s.LastError = *p
	}
	return s
}

// writerSink writes one JSON line per record to an io.Writer, such as the standard
// output.
type writerSink struct {
	w  io.Writer
	bw *bufio.Writer
}

func newWriterSink(w io.Writer) *writerSink {
	return &writerSink{w: w, bw: bufio.NewWriterSize(w, 64<<10)}
}

func (s *writerSink) write(r *record) error {
	_, _ = s.bw.Write(r.buf)
	if err := s.bw.WriteByte('\n'); err != nil {
		// bufio keeps the first error; start again with an empty buffer.
		s.bw.Reset(s.w)
		return err
	}
	return nil
}

func (s *writerSink) flush() error {
	if err := s.bw.Flush(); err != nil {
		s.bw.Reset(s.w)
		return err
	}
	return nil
}

func (s *writerSink) maintain()             {}
func (s *writerSink) close() error          { return s.flush() }
func (s *writerSink) abort()                {}
func (s *writerSink) setReport(func(error)) {}
