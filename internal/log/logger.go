package log

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

// Queue capacities and limits (specs/014).
const (
	// DefaultGeneralCapacity is the capacity of the general queue, in records.
	DefaultGeneralCapacity = 65536
	// DefaultSecurityCapacity is the capacity of the security queue, in records. It is
	// also the capacity of the security part of each output queue.
	DefaultSecurityCapacity = 4096
	// DefaultOutputCapacity is the capacity of the general part of each output queue.
	DefaultOutputCapacity = 8192
	// FlushTimeout is how long the server waits for the queues to drain on shutdown.
	FlushTimeout = 5 * time.Second
	// DefaultFileMaxSize is the default limit for the log files, in bytes.
	DefaultFileMaxSize = 1 << 30
	// DefaultFileMaxAge is the default age limit for the log files.
	DefaultFileMaxAge = 7 * 24 * time.Hour
)

// Memory limits of the queues, in bytes. A queue takes a record only if it fits both
// in the capacity, in records, and in the memory limit; otherwise the record is
// discarded and counted. With every destination stuck and every queue full, the
// records held by the logger take at most
//
//	GeneralQueueMemory + SecurityQueueMemory +
//	destinations × (OutputQueueMemory + OutputSecurityMemory)
//
// that is, 36 MiB with the four destinations in use.
const (
	// GeneralQueueMemory limits the general queue. A record counts its message, its
	// fields with their keys and strings, and a fixed overhead.
	GeneralQueueMemory = 16 << 20
	// SecurityQueueMemory limits the security queue.
	SecurityQueueMemory = 4 << 20
	// OutputQueueMemory limits the general part of each output queue. A record counts
	// its encoded line and a fixed overhead.
	OutputQueueMemory = 2 << 20
	// OutputSecurityMemory limits the security part of each output queue.
	OutputSecurityMemory = 2 << 20
)

// defaultMaintainInterval is how often the file destination checks file age.
const defaultMaintainInterval = time.Minute

// Pooled objects larger than these are not kept for reuse, so that the pools hold
// little memory after a burst of large records.
const (
	maxPooledBuffer = 8 << 10
	maxPooledFields = 32
)

// Memory counted for each record besides its strings and its encoded line: the size of
// the structures and of one Field, rounded up (checked by a test).
const (
	eventOverhead  = 96
	recordOverhead = 80
	fieldSize      = 56
)

// Options configure a Logger. The zero value writes nothing but security records,
// which go to the standard output.
type Options struct {
	// Server is the server name, written in every record (field "server") and used as
	// HOSTNAME by the remote syslog. Empty uses the host name.
	Server string
	// Level is the minimum level of service records. Query, debug and security records
	// are not filtered by level: their types are turned on and off by themselves.
	Level Level

	// Destinations of each record type. An empty list turns the type off.
	Service, Query, Debug []Destination
	// Security lists the destinations of security records. Security records are never
	// turned off: an empty list uses the destinations of service records, and when
	// those are empty too, the standard output (D-0053).
	Security []Destination

	// File configures the file destination.
	File FileOptions
	// Syslog configures the local syslog destination.
	Syslog SyslogOptions
	// Remote configures the remote syslog destination.
	Remote RemoteOptions
	// Stdout is the writer of the standard output destination. Nil uses os.Stdout.
	Stdout io.Writer

	// Now returns the current time. Nil uses time.Now. Tests use a simulated clock.
	Now func() time.Time

	// Queue capacities, in records. Zero uses the defaults above.
	GeneralCapacity, SecurityCapacity, OutputCapacity int

	// maintainInterval overrides defaultMaintainInterval in tests.
	maintainInterval time.Duration
	// holdGeneral, when not nil, keeps the general dispatcher from starting until it is
	// closed. Tests use it to fill the general queue.
	holdGeneral chan struct{}
	// Memory limits; zero uses the constants above. Tests use smaller ones.
	generalMemory, securityMemory, outputMemory, outputSecurityMemory int64
}

// FileOptions configure the file destination.
type FileOptions struct {
	// Dir is the folder of the log files. Required by the file destination.
	Dir string
	// MaxSize limits the bytes kept in all log files together. Zero uses
	// DefaultFileMaxSize.
	MaxSize int64
	// MaxAge is the age after which a rotated file is deleted, counted from its oldest
	// record. Zero uses DefaultFileMaxAge.
	MaxAge time.Duration
}

// SyslogOptions configure the local syslog destination.
type SyslogOptions struct {
	// Path is the syslog socket. Empty tries /dev/log, /var/run/syslog and /var/run/log.
	Path string
}

// RemoteOptions configure the remote syslog destination.
type RemoteOptions struct {
	// Address is the server, as udp://host[:port], tcp://host[:port] or
	// tls://host[:port]. The default port is 514, or 6514 for TLS.
	Address string
	// TLSConfig is the base TLS configuration for tls:// addresses. Nil verifies the
	// server with the system roots. ServerName defaults to the host of Address.
	TLSConfig *tls.Config
}

// Stats is a snapshot of the queue counters, for metrics.
type Stats struct {
	// General and Security are the two entry queues.
	General, Security QueueStats
	// Destinations has one entry per destination in use.
	Destinations []DestinationStats
}

// QueueStats counts the records of an entry queue.
type QueueStats struct {
	// Dropped counts records discarded because the queue was full, in records or in
	// memory, or because the logger was closed.
	Dropped uint64
	// Len and Cap are the records waiting and the capacity.
	Len, Cap int
}

// DestinationStats counts the records of a destination. Once Shutdown returns nil,
// every record handed to the destination is in exactly one of Written, Dropped and
// Failed.
type DestinationStats struct {
	Destination Destination
	// Written counts records that reached the destination: for the file and the
	// standard output, records whose buffer was written without error.
	Written uint64
	// Dropped counts records discarded because the output queue was full, in records
	// or in memory, or because the shutdown deadline passed before they were written.
	Dropped uint64
	// Failed counts records lost because the destination returned an error, was
	// unavailable or reached its limits.
	Failed uint64
	// Len and Cap are the records waiting and the capacity, both parts together.
	Len, Cap int
	// LastError is the last error of the destination, or empty.
	LastError string
}

// event is a record not yet encoded, as queued by Log. It is pooled.
type event struct {
	time   time.Time
	msg    string
	fields []Field
	size   int64 // memory charged to the entry queue
	level  Level
	typ    Type
}

// record is an encoded record. The dispatcher encodes an event into buf and hands the
// record to every output of its type; the last output that writes it returns it to
// the pool.
type record struct {
	time  time.Time
	buf   []byte
	refs  atomic.Int64
	level Level
	typ   Type
}

// queue is an entry queue.
type queue struct {
	ch      chan *event
	bytes   atomic.Int64 // memory charged by the records in ch and by Log calls on their way
	limit   int64
	dropped atomic.Uint64
}

// charge reserves size bytes of the queue memory and returns the amount reserved. A
// record larger than the whole limit is charged as the limit, so that only an empty
// queue takes it.
func (q *queue) charge(size int64) (int64, bool) {
	size = min(size, q.limit)
	if q.bytes.Add(size) > q.limit {
		q.bytes.Add(-size)
		return 0, false
	}
	return size, true
}

// eventSize is the memory counted for a record in an entry queue.
func eventSize(msg string, fields []Field) int64 {
	n := eventOverhead + len(msg) + len(fields)*fieldSize
	for i := range fields {
		n += len(fields[i].Key) + len(fields[i].str)
	}
	return int64(n)
}

// Logger writes records to the queues. Its methods are safe for concurrent use, and
// a nil *Logger discards everything.
type Logger struct {
	server  string
	now     func() time.Time
	level   atomic.Int32
	routes  [numTypes][]*output
	outputs []*output

	general, security queue
	events, records   sync.Pool

	closed       atomic.Bool
	stop         chan struct{}
	dispatched   chan struct{}
	finished     chan struct{}
	shutdownOnce sync.Once
}

// New validates the options, opens the destinations and starts the queues. Network
// destinations connect on the first record, so an unreachable syslog server does not
// stop the server from starting.
func New(opts Options) (*Logger, error) {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Stdout == nil {
		opts.Stdout = os.Stdout
	}
	if opts.Server == "" {
		opts.Server, _ = os.Hostname()
	}
	if len(opts.Security) == 0 {
		opts.Security = opts.Service
	}
	if len(opts.Security) == 0 {
		opts.Security = []Destination{DestStdout}
	}
	if opts.maintainInterval <= 0 {
		opts.maintainInterval = defaultMaintainInterval
	}
	for _, c := range []*int{&opts.GeneralCapacity, &opts.SecurityCapacity, &opts.OutputCapacity} {
		if *c < 0 {
			return nil, errors.New("log: queue capacity must not be negative")
		}
	}
	generalCap := orDefault(opts.GeneralCapacity, DefaultGeneralCapacity)
	securityCap := orDefault(opts.SecurityCapacity, DefaultSecurityCapacity)
	outputCap := orDefault(opts.OutputCapacity, DefaultOutputCapacity)

	l := &Logger{
		server:     opts.Server,
		now:        opts.Now,
		general:    queue{ch: make(chan *event, generalCap), limit: orDefault64(opts.generalMemory, GeneralQueueMemory)},
		security:   queue{ch: make(chan *event, securityCap), limit: orDefault64(opts.securityMemory, SecurityQueueMemory)},
		stop:       make(chan struct{}),
		dispatched: make(chan struct{}),
		finished:   make(chan struct{}),
	}
	l.events.New = func() any { return new(event) }
	l.records.New = func() any { return new(record) }
	l.level.Store(int32(opts.Level))

	limits := partLimits{
		general:     outputCap,
		security:    securityCap,
		generalMem:  orDefault64(opts.outputMemory, OutputQueueMemory),
		securityMem: orDefault64(opts.outputSecurityMemory, OutputSecurityMemory),
	}
	byDest := map[Destination]*output{}
	lists := [numTypes][]Destination{
		TypeService:  opts.Service,
		TypeQuery:    opts.Query,
		TypeDebug:    opts.Debug,
		TypeSecurity: opts.Security,
	}
	for t, list := range lists {
		for _, d := range list {
			o, ok := byDest[d]
			if !ok {
				s, interval, err := newSink(d, &opts)
				if err != nil {
					l.closeOutputs()
					return nil, err
				}
				o = newOutput(d, s, limits, interval, l.release)
				byDest[d] = o
				l.outputs = append(l.outputs, o)
			}
			if !containsOutput(l.routes[t], o) {
				l.routes[t] = append(l.routes[t], o)
			}
		}
	}

	for _, o := range l.outputs {
		go o.run()
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go l.dispatch(&l.general, false, opts.holdGeneral, &wg)
	go l.dispatch(&l.security, true, nil, &wg)
	go func() {
		wg.Wait()
		close(l.dispatched)
	}()
	return l, nil
}

func orDefault(v, def int) int {
	if v == 0 {
		return def
	}
	return v
}

func orDefault64(v, def int64) int64 {
	if v == 0 {
		return def
	}
	return v
}

func containsOutput(list []*output, o *output) bool {
	for _, x := range list {
		if x == o {
			return true
		}
	}
	return false
}

// newSink opens the destination d. It returns the maintenance interval of the sink, or
// zero when it needs none.
func newSink(d Destination, opts *Options) (sink, time.Duration, error) {
	switch d {
	case DestFile:
		s, err := newFileSink(opts.File, opts.Now)
		return s, opts.maintainInterval, err
	case DestSyslog:
		return newLocalSyslogSink(opts.Syslog, opts.Now), 0, nil
	case DestSyslogRemote:
		s, err := newRemoteSyslogSink(opts.Remote, opts.Server, opts.Now)
		return s, 0, err
	case DestStdout:
		return newWriterSink(opts.Stdout), 0, nil
	}
	return nil, 0, fmt.Errorf("log: unknown destination %q", d)
}

// closeOutputs closes sinks opened by a failed New.
func (l *Logger) closeOutputs() {
	for _, o := range l.outputs {
		_ = o.sink.close()
	}
}

// SetLevel changes the minimum level of service records, such as on SIGHUP.
func (l *Logger) SetLevel(level Level) {
	if l != nil {
		l.level.Store(int32(level))
	}
}

// Level returns the minimum level of service records.
func (l *Logger) Level() Level {
	if l == nil {
		return LevelError
	}
	return Level(l.level.Load())
}

// Enabled reports whether a record of this type and level would be written. Callers
// use it to skip building expensive fields.
func (l *Logger) Enabled(t Type, level Level) bool {
	if l == nil || t >= numTypes || len(l.routes[t]) == 0 {
		return false
	}
	return t != TypeService || level >= Level(l.level.Load())
}

// Log queues a record. It never blocks: with the queue full, in records or in memory,
// or after Shutdown, the record is discarded and counted.
func (l *Logger) Log(t Type, level Level, msg string, fields ...Field) {
	if !l.Enabled(t, level) {
		return
	}
	q := &l.general
	if t == TypeSecurity {
		q = &l.security
	}
	if l.closed.Load() {
		q.dropped.Add(1)
		return
	}
	// The charge comes before the second check for Shutdown: the dispatcher drains the
	// queue until nothing is charged, so a record accepted here is never left behind.
	// After Shutdown, the first check keeps new calls from charging the queue.
	size, ok := q.charge(eventSize(msg, fields))
	if !ok {
		q.dropped.Add(1)
		return
	}
	if l.closed.Load() {
		q.bytes.Add(-size)
		q.dropped.Add(1)
		return
	}
	e, _ := l.events.Get().(*event)
	e.time = l.now()
	e.level = level
	e.typ = t
	e.msg = msg
	e.fields = append(e.fields[:0], fields...)
	e.size = size
	select {
	case q.ch <- e:
	default:
		q.bytes.Add(-size)
		q.dropped.Add(1)
		l.putEvent(e)
	}
}

// Debug queues a service record with level debug.
func (l *Logger) Debug(msg string, fields ...Field) { l.Log(TypeService, LevelDebug, msg, fields...) }

// Info queues a service record with level info.
func (l *Logger) Info(msg string, fields ...Field) { l.Log(TypeService, LevelInfo, msg, fields...) }

// Warn queues a service record with level warn.
func (l *Logger) Warn(msg string, fields ...Field) { l.Log(TypeService, LevelWarn, msg, fields...) }

// Error queues a service record with level error.
func (l *Logger) Error(msg string, fields ...Field) { l.Log(TypeService, LevelError, msg, fields...) }

// Security queues a security record, through the security queue.
func (l *Logger) Security(level Level, msg string, fields ...Field) {
	l.Log(TypeSecurity, level, msg, fields...)
}

// dispatch moves records from q to the output queues of their destinations, until
// Shutdown; then it drains q and returns.
func (l *Logger) dispatch(q *queue, security bool, hold chan struct{}, wg *sync.WaitGroup) {
	defer wg.Done()
	var enc encoder
	if hold != nil {
		select {
		case <-hold:
		case <-l.stop:
		}
	}
	for {
		select {
		case e := <-q.ch:
			l.route(&enc, q, e, security)
		case <-l.stop:
			// A Log call that saw no Shutdown may still be on its way to the queue; it
			// has charged the queue, so the queue is done when it is empty and nothing
			// is charged. Log calls never block, so the wait is short.
			for {
				select {
				case e := <-q.ch:
					l.route(&enc, q, e, security)
				default:
					if q.bytes.Load() == 0 {
						return
					}
					runtime.Gosched()
				}
			}
		}
	}
}

// route encodes e and hands it to every output of its type.
func (l *Logger) route(enc *encoder, q *queue, e *event, security bool) {
	outs := l.routes[e.typ]
	r, _ := l.records.Get().(*record)
	r.time, r.level, r.typ = e.time, e.level, e.typ
	r.buf = enc.encode(r.buf[:0], e, l.server, MaxRecordSize)
	q.bytes.Add(-e.size)
	l.putEvent(e)
	r.refs.Store(int64(len(outs)))
	for _, o := range outs {
		o.enqueue(r, security)
	}
}

func (l *Logger) putEvent(e *event) {
	e.msg = ""
	clear(e.fields)
	e.fields = e.fields[:0]
	if cap(e.fields) > maxPooledFields {
		e.fields = nil
	}
	l.events.Put(e)
}

// release is called by each output when it is done with r.
func (l *Logger) release(r *record) {
	if r.refs.Add(-1) == 0 {
		if cap(r.buf) > maxPooledBuffer {
			r.buf = nil
		}
		r.buf = r.buf[:0]
		l.records.Put(r)
	}
}

// Shutdown stops accepting records and drains the queues until they are empty or ctx
// ends, then closes the destinations. The server calls it with FlushTimeout. When ctx
// ends first, the destinations still writing are interrupted where possible, their
// remaining records are counted as dropped, and ctx's error is returned; the
// destinations are still flushed and closed, in the background, as soon as they can.
// Shutdown may be called more than once, also concurrently.
func (l *Logger) Shutdown(ctx context.Context) error {
	if l == nil {
		return nil
	}
	l.shutdownOnce.Do(func() {
		l.closed.Store(true)
		close(l.stop)
		go l.finish()
	})
	select {
	case <-l.finished:
		return nil
	default:
	}
	select {
	case <-l.finished:
		return nil
	case <-ctx.Done():
		l.abort()
		return ctx.Err()
	}
}

// finish waits for the dispatchers, then stops the outputs and waits for them.
func (l *Logger) finish() {
	<-l.dispatched
	for _, o := range l.outputs {
		close(o.stop)
	}
	for _, o := range l.outputs {
		<-o.done
	}
	close(l.finished)
}

func (l *Logger) abort() {
	for _, o := range l.outputs {
		o.abort()
	}
}

// Stats returns the counters of the queues and destinations.
func (l *Logger) Stats() Stats {
	if l == nil {
		return Stats{}
	}
	s := Stats{
		General:  QueueStats{Dropped: l.general.dropped.Load(), Len: len(l.general.ch), Cap: cap(l.general.ch)},
		Security: QueueStats{Dropped: l.security.dropped.Load(), Len: len(l.security.ch), Cap: cap(l.security.ch)},
	}
	for _, d := range destinations {
		for _, o := range l.outputs {
			if o.dest == d {
				s.Destinations = append(s.Destinations, o.stats())
			}
		}
	}
	return s
}
