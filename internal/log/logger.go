package log

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"os"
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

// defaultMaintainInterval is how often the file destination checks file age.
const defaultMaintainInterval = time.Minute

// maxPooledBuffer is the largest encoded buffer kept for reuse.
const maxPooledBuffer = 64 << 10

// Options configure a Logger. The zero value writes nothing.
type Options struct {
	// Server is the server name, written in every record (field "server") and used as
	// HOSTNAME by the remote syslog. Empty uses the host name.
	Server string
	// Level is the minimum level of service records. Query, debug and security records
	// are not filtered by level: their types are turned on and off by themselves.
	Level Level

	// Destinations of each record type. An empty list turns the type off.
	Service, Query, Debug []Destination
	// Security lists the destinations of security records. Nil uses the destinations
	// of service records; an empty non-nil list turns security records off.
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
	// Dropped counts records discarded because the queue was full or the logger was
	// closed.
	Dropped uint64
	// Len and Cap are the records waiting and the capacity.
	Len, Cap int
}

// DestinationStats counts the records of a destination.
type DestinationStats struct {
	Destination Destination
	// Written counts records handed to the destination without error.
	Written uint64
	// Dropped counts records discarded because the output queue was full, or because
	// the shutdown deadline passed before they were written.
	Dropped uint64
	// Failed counts records lost because the destination returned an error or was
	// unavailable.
	Failed uint64
	// Len and Cap are the records waiting and the capacity, both parts together.
	Len, Cap int
	// LastError is the last error of the destination, or empty.
	LastError string
}

// record is one log record. It is pooled: the dispatcher encodes it into buf, and the
// last output that writes it returns it to the pool.
type record struct {
	time   time.Time
	msg    string
	fields []Field
	buf    []byte
	refs   atomic.Int64
	level  Level
	typ    Type
}

type queue struct {
	ch      chan *record
	dropped atomic.Uint64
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
	pool              sync.Pool

	closed       atomic.Bool
	stop         chan struct{}
	dispatched   chan struct{}
	shutdownOnce sync.Once
	stopOutputs  sync.Once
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
	if opts.Security == nil {
		opts.Security = opts.Service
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
		general:    queue{ch: make(chan *record, generalCap)},
		security:   queue{ch: make(chan *record, securityCap)},
		stop:       make(chan struct{}),
		dispatched: make(chan struct{}),
	}
	l.pool.New = func() any { return new(record) }
	l.level.Store(int32(opts.Level))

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
				o = newOutput(d, s, outputCap, securityCap, interval, l.release)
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

// Log queues a record. It never blocks: with the queue full, or after Shutdown, the
// record is discarded and counted.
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
	r, _ := l.pool.Get().(*record)
	r.time = l.now()
	r.level = level
	r.typ = t
	r.msg = msg
	r.fields = append(r.fields[:0], fields...)
	select {
	case q.ch <- r:
	default:
		q.dropped.Add(1)
		l.put(r)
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
	if hold != nil {
		select {
		case <-hold:
		case <-l.stop:
		}
	}
	for {
		select {
		case r := <-q.ch:
			l.route(r, security)
		case <-l.stop:
			for {
				select {
				case r := <-q.ch:
					l.route(r, security)
				default:
					return
				}
			}
		}
	}
}

// route encodes r and hands it to every output of its type.
func (l *Logger) route(r *record, security bool) {
	outs := l.routes[r.typ]
	r.buf = appendJSON(r.buf[:0], r, l.server)
	r.msg = ""
	clear(r.fields)
	r.fields = r.fields[:0]
	r.refs.Store(int64(len(outs)))
	for _, o := range outs {
		o.enqueue(r, security)
	}
}

// release is called by each output when it is done with r.
func (l *Logger) release(r *record) {
	if r.refs.Add(-1) == 0 {
		l.put(r)
	}
}

func (l *Logger) put(r *record) {
	r.msg = ""
	clear(r.fields)
	r.fields = r.fields[:0]
	if cap(r.buf) > maxPooledBuffer {
		r.buf = nil
	}
	r.buf = r.buf[:0]
	l.pool.Put(r)
}

// Shutdown stops accepting records and drains the queues until they are empty or ctx
// ends, then closes the destinations. The server calls it with FlushTimeout. When ctx
// ends first, the destinations still writing are interrupted where possible, their
// remaining records are counted as dropped, and ctx's error is returned.
func (l *Logger) Shutdown(ctx context.Context) error {
	if l == nil {
		return nil
	}
	l.shutdownOnce.Do(func() {
		l.closed.Store(true)
		close(l.stop)
	})
	select {
	case <-l.dispatched:
	case <-ctx.Done():
		l.abort()
		return ctx.Err()
	}
	l.stopOutputs.Do(func() {
		for _, o := range l.outputs {
			close(o.stop)
		}
	})
	for _, o := range l.outputs {
		select {
		case <-o.done:
		case <-ctx.Done():
			l.abort()
			return ctx.Err()
		}
	}
	return nil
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
