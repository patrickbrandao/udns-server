package log

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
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
// that is, 116 MiB with the four destinations in use (64 + 4 + 4 × (8 + 4)).
//
// A record is charged the memory it really holds, as the allocator hands it out
// (memory.go), which is more than its line. Each limit is the capacity of its queue
// times 1 KiB, which holds the whole capacity of typical records: a query or a login with
// the fields of specs/014, with a name of up to 100 characters (D-0053, typical record
// sizing). With larger records the memory fills before the capacity, and the records
// past it are discarded and counted.
const (
	// GeneralQueueMemory limits the general queue. A record is charged its structure,
	// its slice of fields and the block that holds its texts (eventSize).
	GeneralQueueMemory = DefaultGeneralCapacity << 10
	// SecurityQueueMemory limits the security queue, charged as the general queue.
	SecurityQueueMemory = DefaultSecurityCapacity << 10
	// OutputQueueMemory limits the general part of each output queue. A record is
	// charged its structure and the buffer of its encoded line.
	OutputQueueMemory = DefaultOutputCapacity << 10
	// OutputSecurityMemory limits the security part of each output queue.
	OutputSecurityMemory = DefaultSecurityCapacity << 10
)

// defaultMaintainInterval is how often the file destination checks file age.
const defaultMaintainInterval = time.Minute

// abortGrace is how long a Shutdown that gave up waits for a write already under way
// to end, so that its records are counted as they turned out. A write still blocked
// after it counts as dropped.
const abortGrace = 200 * time.Millisecond

// Pooled objects larger than these are not kept for reuse, so that the pools hold
// little memory after a burst of large records.
const (
	maxPooledBuffer = 8 << 10
	maxPooledFields = 32
)

// Memory of the structures, as the allocator hands it out (checked by a test): an
// event, an encoded record, and the size of a Field in a slice of fields.
const (
	eventMemory  = 80
	recordMemory = 64
	fieldSize    = 56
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
	// DNSTAP configures the pure-Go DNSTAP destination (F17, D-0064; valid only for Query).
	DNSTAP DNSTAPOptions
	// Stdout is the writer of the standard output destination. Nil uses os.Stdout.
	Stdout io.Writer

	// Now returns the current time. Nil uses time.Now. Tests use a simulated clock.
	Now func() time.Time

	// Queue capacities, in records. Zero uses the defaults above.
	GeneralCapacity, SecurityCapacity, OutputCapacity int

	// maintainInterval overrides defaultMaintainInterval in tests.
	maintainInterval time.Duration
	// holdGeneral and holdSecurity, when not nil, keep the general or the security
	// dispatcher from starting until they are closed. Tests use them to fill the entry
	// queues.
	holdGeneral, holdSecurity chan struct{}
	// Memory limits; zero uses the constants above. Tests use smaller ones.
	generalMemory, securityMemory, outputMemory, outputSecurityMemory int64
	// syslogTimeout overrides the network deadline of the syslog destinations. Tests
	// that do not test the deadline use a longer one, so that a loaded machine does not
	// fail them.
	syslogTimeout time.Duration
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

// DestinationStats counts the records of a destination. Once Shutdown returns, with or
// without an error, every record handed to the destination is in exactly one of
// Written, Dropped and Failed, and the counts no longer change.
type DestinationStats struct {
	Destination Destination
	// Written counts records that reached the destination: for the file and the
	// standard output, records whose buffer was written without error.
	Written uint64
	// Dropped counts records discarded because the output queue was full, in records
	// or in memory, or because the shutdown deadline passed before they were written:
	// also those then still in the entry queues, in the buffer of the destination or
	// in a write that stayed blocked.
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
	time      time.Time
	msg       string
	fields    []Field
	size      int64 // memory charged to the entry queue
	level     Level
	typ       Type
	truncated bool // fields past MaxFields were left out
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

// charge reserves size bytes of the queue memory, the memory a record holds, and returns
// the amount reserved. A record that does not fit in what is left of the limit is not
// taken, also a record larger than the whole limit: the memory charged never passes the
// limit, and a record never holds more than it is charged.
func (q *queue) charge(size int64) (int64, bool) {
	if q.bytes.Add(size) > q.limit {
		q.bytes.Add(-size)
		return 0, false
	}
	return size, true
}

// textBudget is the most bytes of written text a record keeps: its line is at most
// MaxRecordSize long, and the encoder writes at least one byte for each byte it reads of
// the message, of a key and of the text of a field whose key names no secret, so such text
// past the budget is never written. The margin covers what the encoder may read past the
// limit before it cuts a string (cutMargin) and a character cut at the end of the budget
// (utf8.UTFMax): the line written from the texts kept is the line of the whole texts.
//
// The text of a field whose key names a secret is not written ("[redacted]" is), so it
// takes nothing of the budget: the fields after it keep what they would keep without it
// (fitTexts).
const textBudget = MaxRecordSize + 2*cutMargin + utf8.UTFMax

// fitTexts cuts the texts of a record to what its line can show, and returns the message
// cut and the bytes of text kept, at most textBudget. fields is the slice of the event,
// whose keys and texts are cut in place; the texts are still those of the caller, and
// setTexts copies them, the empty ones too.
//
// A record whose texts take at most textBudget bytes keeps them whole. Otherwise the
// message, then the key and the text of each field, in the order the encoder writes them,
// take what is left of textBudget, and each key that the budget keeps whole, with a text
// to keep, is decided before its text is kept (keyVerdicts.secret): the text of a field
// whose key names a secret is not kept and takes nothing, and the text of a field whose key
// names no secret takes what it keeps. The line is then the line of the whole texts. The
// keys decided are those the budget keeps, so reading them costs at most textBudget bytes
// of keys, whatever the length of the keys.
func fitTexts(msg string, fields []Field, verdicts *keyVerdicts) (string, int) {
	n := len(msg)
	for i := range fields {
		n += len(fields[i].Key) + len(fields[i].str)
	}
	if n <= textBudget {
		return msg, n
	}
	left := textBudget
	msg = msg[:takeText(&left, len(msg))]
	n = len(msg)
	for i := range fields {
		f := &fields[i]
		f.Key = f.Key[:takeText(&left, len(f.Key))]
		n += len(f.Key)
		switch {
		case f.str == "" || left == 0:
			// Nothing to keep, whatever the key; a key cut by the budget always ends here.
			f.str = ""
		case verdicts.secret(f.Key):
			f.str = ""
		default:
			f.str = f.str[:takeText(&left, len(f.str))]
			n += len(f.str)
		}
	}
	return msg, n
}

// leastText is the least text that fitTexts keeps of a record, found without reading its
// keys: the length of its texts when they fit in textBudget, and otherwise at least the
// message and the keys, within textBudget.
func leastText(msg string, fields []Field) int {
	n, keys := len(msg), len(msg)
	for i := range fields {
		n += len(fields[i].Key) + len(fields[i].str)
		keys += len(fields[i].Key)
	}
	if n <= textBudget {
		return n
	}
	return min(keys, textBudget)
}

// takeText takes n bytes, at most, of what is left of the budget, and returns them.
func takeText(left *int, n int) int {
	n = min(n, *left)
	*left -= n
	return n
}

// eventCharge is the memory charged for a record in an entry queue, whose fields are held
// in fields and whose texts take text bytes (fitTexts), as the allocator hands it out
// (memory.go): the event, the block of its slice of fields, by its capacity, not only its
// length (see fitFields), and the block that holds its texts (setTexts).
func eventCharge(fields []Field, text int) int64 {
	return eventMemory + allocSize(cap(fields)*fieldSize, true) + stringSize(text)
}

// setTexts copies msg and the keys and texts of the fields of e, already cut by fitTexts,
// into one block of n bytes that belongs to e, n being their length, and points e to the
// copies: the record holds no memory of the caller, such as the packet that a name is part
// of (D-0053, log record text isolation). The block is built by a strings.Builder, so
// that it is allocated once and the strings are made without copying it again.
func (e *event) setTexts(msg string, n int) {
	if n == 0 {
		// Every text is empty, or there is none; an empty text may still point into the
		// memory of the caller.
		e.msg = ""
		for i := range e.fields {
			e.fields[i].Key, e.fields[i].str = "", ""
		}
		return
	}
	var b strings.Builder
	b.Grow(n)
	b.WriteString(msg)
	for i := range e.fields {
		b.WriteString(e.fields[i].Key)
		b.WriteString(e.fields[i].str)
	}
	text := b.String()
	at := 0
	cut := func(s string) string {
		end := at + len(s)
		s, at = text[at:end], end
		return s
	}
	e.msg = cut(msg)
	for i := range e.fields {
		f := &e.fields[i]
		f.Key = cut(f.Key)
		f.str = cut(f.str)
	}
}

// fitFields copies fields into dst, the slice of a pooled event, and returns it. dst is
// reused only when its capacity is close to len(fields) (fitsCap); otherwise a new slice
// is allocated by append, whose capacity fills its size class. The block of the slice,
// charged by eventSize from its capacity, is then the block the allocator handed out. A
// burst of records with many fields thus leaves no large slices charged as small ones.
func fitFields(dst, fields []Field) []Field {
	if !fitsCap(cap(dst), len(fields), 1) {
		if len(fields) == 0 {
			return nil
		}
		return append([]Field(nil), fields...)
	}
	return append(dst[:0], fields...)
}

// fitsCap reports whether a pooled slice of capacity c may hold n elements: c is at
// least n and at most a quarter, plus slack, above it. A slice allocated by append for
// n elements always fits, so records of a steady size reuse their slices.
func fitsCap(c, n, slack int) bool { return c >= n && c <= n+n/4+slack }

// setLine copies the encoded line into r.buf. The buffer of r is reused only when its
// capacity is close to the line; otherwise a new one is allocated, whose capacity is the
// memory allocated for it. The memory charged for r in an output queue (recordSize) is
// thus the memory r holds, and close to the size of the line, even after a burst of
// large records has left large buffers in the pool.
func (r *record) setLine(line []byte) {
	if !fitsCap(cap(r.buf), len(line), 64) {
		r.buf = append([]byte(nil), line...)
		return
	}
	r.buf = append(r.buf[:0], line...)
}

// Logger writes records to the queues. Its methods are safe for concurrent use, and
// a nil *Logger discards everything.
type Logger struct {
	server       string
	queryFileDir string // non-empty only when DestFile is configured for TypeQuery
	now          func() time.Time
	level        atomic.Int32
	routes       [numTypes][]*output
	outputs      []*output
	dnstap       *dnstapWriter

	general, security queue
	events, records   sync.Pool
	// verdicts holds the verdicts of the redaction found by the dispatchers, which save Log
	// the time of deciding again the keys of large records.
	verdicts *keyVerdicts

	closed       atomic.Bool
	aborted      atomic.Bool // Shutdown gave up: the dispatchers stop routing
	stop         chan struct{}
	dispatched   chan struct{}
	finished     chan struct{}
	shutdownOnce sync.Once
	settleMu     sync.Mutex // held while a Shutdown that gave up settles the counts
	settled      bool
	gaveUp       chan struct{} // closed once the counts are settled
	shutdownErr  error         // the error of the Shutdown that gave up; guarded by settleMu
}

// New validates the options, opens the destinations and starts the queues. The file
// destination opens its files here, and New returns an error, with the path and the
// reason, when the folder or a file cannot be written (D-0053). Network destinations
// connect on the first record, so an unreachable syslog server, or a local syslog
// that is down, does not stop the server from starting. On error, nothing is left
// open or running.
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
		gaveUp:     make(chan struct{}),
	}
	l.verdicts = newKeyVerdicts()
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
			if d == DestDNSTAP {
				if Type(t) != TypeQuery {
					l.closeOutputs()
					return nil, fmt.Errorf("log: destination %q is only valid for query logs", DestDNSTAP)
				}
				if l.dnstap == nil {
					dw, err := newDNSTAPWriter(opts.DNSTAP, opts.Server, outputCap,
						orDefault64(opts.outputMemory, OutputQueueMemory), opts.Now,
						orDefaultDuration(opts.syslogTimeout, dnstapTimeout))
					if err != nil {
						l.closeOutputs()
						return nil, err
					}
					l.dnstap = dw
				}
				continue
			}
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

	if containsDest(opts.Query, DestFile) {
		l.queryFileDir = opts.File.Dir
	}

	for _, o := range l.outputs {
		go o.run()
	}
	if l.dnstap != nil {
		go l.dnstap.run()
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go l.dispatch(&l.general, false, opts.holdGeneral, &wg)
	go l.dispatch(&l.security, true, opts.holdSecurity, &wg)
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

func orDefaultDuration(v, def time.Duration) time.Duration {
	if v <= 0 {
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
		if err != nil {
			return nil, 0, err
		}
		if err := s.start(fileSlots(opts)); err != nil {
			return nil, 0, err
		}
		return s, opts.maintainInterval, nil
	case DestSyslog:
		s := newLocalSyslogSink(opts.Syslog, opts.Now)
		s.timeout = orDefaultDuration(opts.syslogTimeout, s.timeout)
		return s, 0, nil
	case DestSyslogRemote:
		s, err := newRemoteSyslogSink(opts.Remote, opts.Server, opts.Now)
		if err != nil {
			return nil, 0, err
		}
		s.timeout = orDefaultDuration(opts.syslogTimeout, s.timeout)
		return s, 0, nil
	case DestStdout:
		return newWriterSink(opts.Stdout), 0, nil
	}
	return nil, 0, fmt.Errorf("log: unknown destination %q", d)
}

// fileSlots returns the files written by the file destination: one per type whose
// destinations include it.
func fileSlots(opts *Options) [len(fileBases)]bool {
	var slots [len(fileBases)]bool
	for t, list := range [numTypes][]Destination{
		TypeService:  opts.Service,
		TypeQuery:    opts.Query,
		TypeDebug:    opts.Debug,
		TypeSecurity: opts.Security,
	} {
		for _, d := range list {
			if d == DestFile {
				slots[fileSlot(Type(t))] = true
			}
		}
	}
	return slots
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

// DNSTAPEnabled reports whether the pure-Go DNSTAP destination is configured for query logs.
func (l *Logger) DNSTAPEnabled() bool {
	return l != nil && l.dnstap != nil
}

// LogDNSTAP queues one authoritative DNS query/response pair to the DNSTAP destination.
// It never blocks: when the queue is full or after Shutdown, the event is dropped and counted.
func (l *Logger) LogDNSTAP(ev DNSTAPEvent) {
	if l == nil || l.dnstap == nil {
		return
	}
	if l.closed.Load() {
		l.dnstap.dropped.Add(1)
		return
	}
	l.dnstap.enqueue(ev)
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
	truncated := len(fields) > MaxFields
	if truncated {
		fields = fields[:MaxFields]
	}
	// A full queue drops the record before anything is copied. The check is a hint: a
	// record that finds the queue full only at the send below is dropped then, and its
	// copies are left to the collector.
	if len(q.ch) == cap(q.ch) {
		q.dropped.Add(1)
		return
	}
	e, _ := l.events.Get().(*event)
	e.fields = fitFields(e.fields, fields)
	// A record that does not fit in the memory left, even with the least text it may keep,
	// is dropped before its keys are read. This check is a hint too: the charge below
	// decides.
	if q.bytes.Load()+eventCharge(e.fields, leastText(msg, e.fields)) > q.limit {
		q.dropped.Add(1)
		l.putEvent(e)
		return
	}
	msg, text := fitTexts(msg, e.fields, l.verdicts)
	// The charge comes before the second check for Shutdown: the dispatcher drains the
	// queue until nothing is charged, so a record accepted here is never left behind.
	// After Shutdown, the first check keeps new calls from charging the queue. A record
	// that does not fit is dropped before its texts are copied.
	size, ok := q.charge(eventCharge(e.fields, text))
	if !ok {
		q.dropped.Add(1)
		l.putEvent(e)
		return
	}
	if l.closed.Load() {
		q.bytes.Add(-size)
		q.dropped.Add(1)
		l.putEvent(e)
		return
	}
	e.setTexts(msg, text)
	e.time = l.now()
	e.level = level
	e.typ = t
	e.truncated = truncated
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
	enc := encoder{verdicts: l.verdicts}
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
					if l.aborted.Load() {
						l.abandon(q, e)
					} else {
						l.route(&enc, q, e, security)
					}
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
	enc.line = enc.encode(enc.line[:0], e, l.server, MaxRecordSize)
	r.setLine(enc.line)
	q.bytes.Add(-e.size)
	l.putEvent(e)
	r.refs.Store(int64(len(outs)))
	for _, o := range outs {
		o.enqueue(r, security)
	}
}

// abandon discards e after a Shutdown that gave up. It is handed to the outputs of its
// type only to be counted: settle counts it as dropped by each of them.
func (l *Logger) abandon(q *queue, e *event) {
	for _, o := range l.routes[e.typ] {
		o.received.Add(1)
	}
	q.bytes.Add(-e.size)
	l.putEvent(e)
}

func (l *Logger) putEvent(e *event) {
	e.msg = ""
	e.truncated = false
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
// ends, then closes the destinations. The server calls it with FlushTimeout.
//
// When ctx ends first, Shutdown gives up: the destinations stop writing, a blocked
// write is interrupted where possible, and every record not yet written or failed, in
// the entry queues, in the queues and buffers of the destinations or in a write still
// blocked after abortGrace, is counted as dropped before Shutdown returns ctx's error.
// The counts in Stats are then final: a blocked write that ends later changes nothing.
// The destinations are closed in the background, without writing their buffers, as
// soon as they can.
//
// Shutdown may be called more than once, also concurrently. Once a call gave up, every
// call returns the error of that call, at once, also those that were waiting with a
// later deadline: the counts are final and records were discarded.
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
		return l.result()
	case <-l.gaveUp:
		return l.result()
	default:
	}
	select {
	case <-l.finished:
		return l.result()
	case <-l.gaveUp:
		return l.result()
	case <-ctx.Done():
		select {
		case <-l.finished:
			// Everything was written as the context ended.
			return l.result()
		default:
		}
		l.settle(ctx.Err())
		return l.result()
	}
}

// result waits for a concurrent Shutdown that gave up to finish settling, and returns its
// error, or nil when no call gave up.
func (l *Logger) result() error {
	l.settleMu.Lock()
	defer l.settleMu.Unlock()
	return l.shutdownErr
}

// finish waits for the dispatchers, then stops the outputs and waits for them.
func (l *Logger) finish() {
	<-l.dispatched
	for _, o := range l.outputs {
		close(o.stop)
	}
	if l.dnstap != nil {
		close(l.dnstap.stop)
	}
	for _, o := range l.outputs {
		<-o.done
	}
	if l.dnstap != nil {
		<-l.dnstap.done
	}
	close(l.finished)
}

// settle stops the writing and makes the counts final: see Shutdown. It is done once,
// and keeps err, the reason of the first call; concurrent callers wait for it.
func (l *Logger) settle(err error) {
	l.settleMu.Lock()
	defer l.settleMu.Unlock()
	if l.settled {
		return
	}
	l.settled = true
	l.shutdownErr = err
	defer close(l.gaveUp)
	l.aborted.Store(true)
	for _, o := range l.outputs {
		o.abort()
	}
	if l.dnstap != nil {
		l.dnstap.abort()
	}
	// The dispatchers never block: after aborted, they only count what is left in the
	// entry queues. Once they are done, no record reaches an output any more.
	<-l.dispatched
	deadline := time.Now().Add(abortGrace)
	for _, o := range l.outputs {
		for !o.idle() && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
	}
	if l.dnstap != nil {
		for !l.dnstap.idle() && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
	}
	for _, o := range l.outputs {
		o.settle()
	}
	if l.dnstap != nil {
		l.dnstap.settle()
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
	if l.dnstap != nil {
		s.Destinations = append(s.Destinations, l.dnstap.stats())
	}
	return s
}
