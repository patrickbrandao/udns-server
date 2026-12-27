package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/log"
)

const (
	// defaultUDPBatchSize is the default recvmmsg/sendmmsg batch size on Linux (specs/016, F16).
	defaultUDPBatchSize = 64
	// defaultTCPOverloadTimeout is the adaptive idle timeout used when active TCP/DoT connections
	// exceed 50% of the connection limit (specs/005, specs/016, F16).
	defaultTCPOverloadTimeout = 500 * time.Millisecond
	// defaultSlowAcceptPause is the brief pause applied on EMFILE/ENFILE accept errors (F16).
	defaultSlowAcceptPause = 50 * time.Millisecond
)

const (
	// tcpWorkers is the number of goroutines that read and answer the messages of every TCP
	// connection. Reading a message may take 64 KB of stack, and a goroutine keeps what its
	// stack grew to: with a fixed number of them, 1000 hostile connections do not take 64 MB.
	tcpWorkers = 16
	// minUDPReaders is the smallest number of goroutines for each UDP socket.
	minUDPReaders = 4
	// updateWorkers is the number of goroutines dedicated to DNS UPDATE messages so disk writes
	// never stall UDP or TCP query workers.
	updateWorkers = 4
	// updateQueue bounds the number of DNS UPDATE messages waiting for an update worker.
	updateQueue = 64
	// updateQueuePerSource caps in-flight DNS UPDATE messages (queued in l.updates or running
	// in an update worker) from a single source network (/32 IPv4 unmapped, /56 IPv6) so one
	// or two sources cannot starve the global updateQueue.
	updateQueuePerSource = 8
	// dotMaxConcurrentHandshakes caps concurrent DoT TLS handshakes globally so distributed
	// clients cannot saturate CPU with up to conns (1000) simultaneous handshakes.
	dotMaxConcurrentHandshakes = 64
	// dotMaxHandshakesPerSource caps concurrent DoT TLS handshakes from a single source
	// network (/32 IPv4, /56 IPv6) so one or two sources cannot starve global DoT slots.
	dotMaxHandshakesPerSource = 8
	// defaultDoTHandshakeTimeout is the default TLS handshake deadline on DoT connections.
	defaultDoTHandshakeTimeout = 5 * time.Second
	// defaultDoTOverloadHandshakeTimeout is the adaptive DoT TLS handshake deadline applied
	// when concurrent DoT handshakes exceed 50% of dotMaxConcurrentHandshakes.
	defaultDoTOverloadHandshakeTimeout = time.Second
)

// Handler answers a message as Responder.Respond does: the answer is written in buf, whose length
// is its limit, and a Reply without a message sends none. It is called by a fixed number of
// goroutines, so one that waits for something delays the other queries.
type Handler func(buf []byte, q Query) Reply

// Options is what a Listener takes from the configuration (specs/016, specs/018).
type Options struct {
	// Address is the host:port of dns.listen, for both UDP and TCP. Without a host, it is every
	// address of the machine, over IPv4 and IPv6. Empty disables plain UDP and TCP listening.
	Address string
	// DoTAddress is the host:port of dot.listen, for DNS over TLS (RFC 7858). Without a host,
	// it is every address of the machine, over IPv4 and IPv6. Empty disables DoT listening.
	DoTAddress string
	// DoQAddress is the host:port of doq.listen, for DNS over QUIC (RFC 9250, D-0061). Without
	// a host, it is every address of the machine, over IPv4 and IPv6. Empty disables DoQ listening.
	DoQAddress string
	// DoQStreamHandler optionally intercepts DoQ streams (used for XoQ zone transfers in F15).
	DoQStreamHandler DoQStreamHandler
	// TCPStreamHandler optionally intercepts TCP/DoT streams for AXFR/IXFR/XoT zone transfers (F15).
	TCPStreamHandler func(ctx context.Context, w io.Writer, msg []byte, src netip.Addr, tr Transport) bool
	// TLSConfig configures TLS for DoTAddress and DoQAddress. When either is non-empty, TLSConfig
	// must supply a certificate via GetCertificate, Certificates, or GetConfigForClient. The listener
	// clones TLSConfig and enforces MinVersion >= TLS 1.2 + ALPN "dot" for DoT and TLS 1.3 + ALPN
	// "doq" for DoQ (specs/018).
	TLSConfig *tls.Config
	// Handler answers the messages.
	Handler Handler
	// Logger receives the problems of the sockets.
	Logger Logger
	// RateLimit is the number of equal answers to the same network in a second (UDP and DoT).
	// Zero turns the limit off.
	RateLimit int
	// RateLimitNetwork is the number of answers, equal or not, to the same network in a second
	// (UDP and DoT). Zero turns the limit off.
	RateLimitNetwork int
	// RateLimitExempt has the networks without those two limits.
	RateLimitExempt []netip.Prefix
	// ProxyProtocol lists the trusted L4 proxies allowed to prepend PROXY Protocol v1/v2
	// headers on UDP and TCP sockets (D-0056). Never applies to DoT.
	ProxyProtocol []netip.Prefix
	// Firewall optionally enforces pre-compiled edge DNS drop rules before UDP/TCP/DoT/DoQ
	// XFR interception, UPDATE queueing, or rate limiting (D-0056).
	Firewall *Firewall
	// ReusePort enables multiple SO_REUSEPORT UDP sockets per CPU on Linux (F16, D-0063).
	ReusePort bool
	// UDPBatchSize controls recvmmsg/sendmmsg batch size (default 64, F16, D-0063).
	UDPBatchSize int
	// IPFreebind enables IP_FREEBIND/IPV6_FREEBIND on Linux DNS sockets for anycast VIPs (F16).
	IPFreebind bool
	// UDPRcvBuf and UDPSndBuf configure UDP socket buffers in bytes (0 = 2 MiB default, F16).
	UDPRcvBuf int
	UDPSndBuf int
	// TCPFastOpen enables TCP_FASTOPEN on Linux TCP/DoT listening sockets (F16).
	TCPFastOpen bool
	// TCPOverloadTimeout is the adaptive idle timeout when TCP/DoT connections exceed 50% (F16).
	TCPOverloadTimeout time.Duration
}

// tuning has the limits that specs/005 fixes and the clock, which the tests change. A Listener asks for
// the time, and waits, only through now and sleep.
type tuning struct {
	conns                  int           // TCP and DoT connections, of everyone
	perSource              int           // TCP and DoT connections of one source
	pipeline               int           // queries of one connection whose answers were not sent yet
	held                   int           // bytes of the buffers of all connections
	idle                   time.Duration // to receive a whole message, and to send an answer
	overloadIdle           time.Duration // adaptive idle timeout when active conns > 50% (F16)
	slowAccept             time.Duration // brief pause on EMFILE/ENFILE accept errors (F16)
	handshake              time.Duration // to complete a TLS handshake on DoT; zero uses idle
	overloadHandshake      time.Duration // adaptive DoT handshake timeout when dotHandshakeGate > 50%
	dotHandshakes          int           // concurrent DoT TLS handshakes globally; zero uses dotMaxConcurrentHandshakes
	dotHandshakesPerSource int           // concurrent DoT TLS handshakes per source; zero uses dotMaxHandshakesPerSource
	doqStreams             int           // concurrent DoQ stream handlers globally; zero uses doqMaxConcurrentStreams
	doqStreamsPerSource    int           // concurrent DoQ stream handlers per source; zero uses doqMaxStreamsPerSource
	updateWorkers          int           // goroutines dedicated to DNS UPDATE
	updateQueue            int           // queued DNS UPDATE messages
	updateQueuePerSource   int           // in-flight DNS UPDATE messages per source; zero uses updateQueuePerSource
	now                    func() time.Time
	sleep                  func(d time.Duration, stop <-chan struct{}) bool // as the function sleep
}

func defaultTuning() tuning {
	return tuning{
		conns: 1000, perSource: 50, pipeline: 16, held: 8 << 20, idle: 10 * time.Second,
		overloadIdle: defaultTCPOverloadTimeout, slowAccept: defaultSlowAcceptPause,
		handshake: defaultDoTHandshakeTimeout, overloadHandshake: defaultDoTOverloadHandshakeTimeout,
		dotHandshakes: dotMaxConcurrentHandshakes, dotHandshakesPerSource: dotMaxHandshakesPerSource,
		updateWorkers: updateWorkers, updateQueue: updateQueue, updateQueuePerSource: updateQueuePerSource, now: time.Now, sleep: sleep,
	}
}

// doqUpdateJob carries a DoQ DNS UPDATE stream whose msgBuf and stream ownership were
// transferred to an update worker so handleDoQStream can release doqStreamGate immediately.
type doqUpdateJob struct {
	ctx        context.Context
	dc         *doqConn
	stream     *quic.Stream
	msgBuf     *buffer
	msg        []byte
	src        netip.Addr
	port       uint16
	start      time.Time
	preCharged bool
}

// updateJob is a DNS UPDATE message queued for an update worker (over TCP, DoT, UDP, or DoQ).
type updateJob struct {
	tcp job          // used when tcp.conn != nil
	doq doqUpdateJob // used when doq.stream != nil

	udp        datagrams // used when udp != nil
	source     []byte
	from       netip.AddrPort
	addr       netip.Addr
	port       uint16
	msg        []byte
	start      time.Time
	preCharged bool

	release func() // releases the updateQueueGate slot once the worker finishes
}

// updateQueueGate bounds in-flight DNS UPDATE messages per source network (maxPerSource,
// default updateQueuePerSource, grouped with connSource: /32 IPv4 unmapped, /56 IPv6) so one
// or two sources cannot saturate the global updateQueue.
type updateQueueGate struct {
	mu           sync.Mutex
	maxPerSource int
	total        int
	perSource    map[netip.Prefix]int
}

func newUpdateQueueGate(maxPerSource int) *updateQueueGate {
	if maxPerSource <= 0 {
		maxPerSource = updateQueuePerSource
	}
	return &updateQueueGate{
		maxPerSource: maxPerSource,
		perSource:    make(map[netip.Prefix]int),
	}
}

// acquire reserves an update slot for source, returning an idempotent release function and
// true on success, or (nil, false) when the source has reached maxPerSource.
func (g *updateQueueGate) acquire(source netip.Addr) (release func(), ok bool) {
	if g == nil {
		return func() {}, true
	}
	key := connSource(plainAddr(source))
	g.mu.Lock()
	if g.perSource[key] >= g.maxPerSource {
		g.mu.Unlock()
		return nil, false
	}
	g.total++
	g.perSource[key]++
	g.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			g.total--
			if n := g.perSource[key] - 1; n <= 0 {
				delete(g.perSource, key)
			} else {
				g.perSource[key] = n
			}
			g.mu.Unlock()
		})
	}, true
}

// Listener receives queries over UDP, TCP, and DoT and sends their answers (specs/005, specs/018).
// Nothing that comes from the network stops it, nor takes more than a fixed amount of memory,
// goroutines, connections or lines in the log.
type Listener struct {
	handler          Handler
	log              Logger
	tuning           tuning
	limiter          *limiter
	tcpUpdateLimiter *limiter
	dotLimiter       *limiter
	dotHandshakeGate *dotHandshakeGate
	updateGate       *updateQueueGate
	conns            *connTable
	jobs             chan job
	updates          chan updateJob
	dropTally        *tally   // for TCP updates rejected immediately when the update queue is full
	dotDropTally     *tally   // for DoT updates rejected immediately when the update queue is full
	tallies          []*tally // one for each goroutine that answers; they do not change after the start

	udp              []*net.UDPConn
	udpReaders       []int
	udpReusePort     bool
	udpBatchSize     int
	sockOpts         socketOptions
	openUDPFn        func(context.Context, netip.AddrPort, socketOptions) (*net.UDPConn, error) // nil uses openUDPWithOpts
	tcp              []*net.TCPListener
	dot              []*net.TCPListener
	doq              []*quic.Listener
	doqTransports    []*quic.Transport
	doqUDP           []*net.UDPConn
	tlsConfig        *tls.Config
	doqTLSConfig     *tls.Config
	doqLimiter       *limiter
	doqTable         *doqConnTable
	doqStreamGate    *doqStreamGate
	doqStreamHandler DoQStreamHandler
	tcpStreamHandler func(ctx context.Context, w io.Writer, msg []byte, src netip.Addr, tr Transport) bool
	ctx              context.Context
	cancel           context.CancelFunc
	doqWG            sync.WaitGroup
	proxyTrusted     atomic.Pointer[[]netip.Prefix]
	firewall         atomic.Pointer[Firewall]
	addrs            []netip.AddrPort
	dotAddrs         []netip.AddrPort
	doqAddrs         []netip.AddrPort

	stop      sync.Once
	closing   chan struct{} // closed when Shutdown begins
	done      chan struct{} // closed when nothing is running
	producers sync.WaitGroup
	workers   sync.WaitGroup

	panics, udpErrors, acceptErrors, full occasional
}

// Listen opens the sockets and starts to answer. When it fails, nothing is left open. The context
// is only for opening; to stop, call Shutdown.
func Listen(ctx context.Context, o Options) (*Listener, error) {
	return listen(ctx, o, defaultTuning())
}

func prepareDoTConfig(src *tls.Config) (*tls.Config, error) {
	if src == nil || (src.GetCertificate == nil && len(src.Certificates) == 0 && src.GetConfigForClient == nil) {
		return nil, errors.New("DoT listening requires a TLS configuration with a certificate")
	}
	cfg := src.Clone()
	if cfg.MinVersion < tls.VersionTLS12 {
		cfg.MinVersion = tls.VersionTLS12
	}
	if cfg.MaxVersion != 0 && cfg.MaxVersion < cfg.MinVersion {
		if cfg.MaxVersion < tls.VersionTLS12 {
			return nil, errors.New("DoT TLS MaxVersion is below TLS 1.2")
		}
		return nil, errors.New("DoT TLS MaxVersion is below MinVersion")
	}
	if !slices.Contains(cfg.NextProtos, "dot") {
		cfg.NextProtos = append([]string{"dot"}, cfg.NextProtos...)
	}
	return cfg, nil
}

func listen(ctx context.Context, o Options, t tuning) (*Listener, error) {
	if o.Address == "" && o.DoTAddress == "" && o.DoQAddress == "" {
		return nil, errors.New("listening address: missing address")
	}
	var tlsCfg *tls.Config
	if o.DoTAddress != "" {
		var err error
		if tlsCfg, err = prepareDoTConfig(o.TLSConfig); err != nil {
			return nil, err
		}
	}
	var doqTLSCfg *tls.Config
	if o.DoQAddress != "" {
		var err error
		if doqTLSCfg, err = prepareDoQConfig(o.TLSConfig); err != nil {
			return nil, err
		}
	}
	if t.updateWorkers <= 0 {
		t.updateWorkers = updateWorkers
	}
	if t.updateQueue <= 0 {
		t.updateQueue = updateQueue
	}
	if t.updateQueuePerSource <= 0 {
		t.updateQueuePerSource = updateQueuePerSource
	}
	if t.dotHandshakes <= 0 {
		t.dotHandshakes = dotMaxConcurrentHandshakes
	}
	if t.dotHandshakesPerSource <= 0 {
		t.dotHandshakesPerSource = dotMaxHandshakesPerSource
	}
	if o.TCPOverloadTimeout > 0 {
		t.overloadIdle = o.TCPOverloadTimeout
	}
	batchSize := o.UDPBatchSize
	if batchSize <= 0 {
		batchSize = defaultUDPBatchSize
	}
	useReusePort := o.ReusePort && runtime.GOOS == "linux"
	sockOpts := socketOptions{
		reusePort:   useReusePort,
		ipFreebind:  o.IPFreebind,
		udpRcvBuf:   o.UDPRcvBuf,
		udpSndBuf:   o.UDPSndBuf,
		tcpFastOpen: o.TCPFastOpen,
	}
	var tcpUpdateLim *limiter
	if o.Address != "" {
		tcpUpdateLim = newLimiterWithLogger(o.RateLimit, o.RateLimitNetwork, o.RateLimitExempt, t.now, o.Logger)
	}
	var dotLim *limiter
	var dotGate *dotHandshakeGate
	if o.DoTAddress != "" {
		dotLim = newLimiterWithLogger(o.RateLimit, o.RateLimitNetwork, o.RateLimitExempt, t.now, o.Logger)
		dotGate = newDoTHandshakeGate(t.dotHandshakes, t.dotHandshakesPerSource)
	}
	var doqLim *limiter
	var doqTab *doqConnTable
	var doqGate *doqStreamGate
	if o.DoQAddress != "" {
		doqLim = newLimiterWithLogger(o.RateLimit, o.RateLimitNetwork, o.RateLimitExempt, t.now, o.Logger)
		doqTab = newDoQConnTable(t.conns, t.perSource, t.held)
		doqGate = newDoQStreamGate(t.doqStreams, t.doqStreamsPerSource)
	}
	runCtx, runCancel := context.WithCancel(context.WithoutCancel(ctx))
	l := &Listener{
		handler: o.Handler, log: o.Logger, tuning: t,
		limiter:          newLimiterWithLogger(o.RateLimit, o.RateLimitNetwork, o.RateLimitExempt, t.now, o.Logger),
		tcpUpdateLimiter: tcpUpdateLim,
		dotLimiter:       dotLim,
		dotHandshakeGate: dotGate,
		doqLimiter:       doqLim,
		doqTable:         doqTab,
		doqStreamGate:    doqGate,
		doqStreamHandler: o.DoQStreamHandler,
		tcpStreamHandler: o.TCPStreamHandler,
		ctx:              runCtx,
		cancel:           runCancel,
		udpReusePort:     useReusePort,
		udpBatchSize:     batchSize,
		sockOpts:         sockOpts,
		updateGate:       newUpdateQueueGate(t.updateQueuePerSource),
		conns:            newConnTable(t),
		jobs:             make(chan job),
		updates:          make(chan updateJob, t.updateQueue),
		tlsConfig:        tlsCfg,
		doqTLSConfig:     doqTLSCfg,
		closing:          make(chan struct{}),
		done:             make(chan struct{}),
	}
	l.SetProxyProtocol(o.ProxyProtocol)
	l.SetFirewall(o.Firewall)
	if o.Address != "" {
		if err := l.open(ctx, o.Address); err != nil {
			l.cancel()
			l.closeSockets()
			return nil, err
		}
	}
	if o.DoTAddress != "" {
		if err := l.openDoT(ctx, o.DoTAddress); err != nil {
			l.cancel()
			l.closeSockets()
			return nil, err
		}
	}
	if o.DoQAddress != "" {
		if err := l.openDoQ(ctx, o.DoQAddress); err != nil {
			l.cancel()
			l.closeSockets()
			return nil, err
		}
	}
	tuneRuntime(os.Getenv)
	l.dropTally = l.newTally(TCP)
	l.dotDropTally = l.newTally(DoT)
	for range tcpWorkers {
		tcpTally := l.newTally(TCP)
		dotTally := l.newTally(DoT)
		l.workers.Go(func() { l.work(tcpTally, dotTally) })
	}
	for range l.tuning.updateWorkers {
		tcpTally := l.newTally(TCP)
		dotTally := l.newTally(DoT)
		udpTally := l.newTally(UDP)
		doqTally := l.newTally(DoQ)
		l.workers.Go(func() { l.workUpdates(tcpTally, dotTally, udpTally, doqTally) })
	}
	useBatch := runtime.GOOS == "linux" && l.udpBatchSize > 1
	for i, c := range l.udp {
		readers := 1
		if i < len(l.udpReaders) && l.udpReaders[i] > 0 {
			readers = l.udpReaders[i]
		}
		for range readers {
			t := l.newTally(UDP)
			if useBatch {
				l.producers.Go(func() { l.readUDPBatch(c, t) })
			} else {
				l.producers.Go(func() { l.readUDP(c, t) })
			}
		}
	}
	for _, ln := range l.tcp {
		l.producers.Go(func() { l.accept(ln, nil) })
	}
	for _, ln := range l.dot {
		l.producers.Go(func() { l.accept(ln, l.tlsConfig) })
	}
	for _, ql := range l.doq {
		doqTally := l.newTally(DoQ)
		l.producers.Go(func() { l.acceptDoQ(runCtx, ql, doqTally) })
	}
	return l, nil
}

// minProcs is at how many places at least Go runs code at the same time, whatever the processors that the server has:
// one for an answer, one for what else there is to do (see store.Store) and one for the garbage collector. Go gives
// none of them the preference, and looks at the network only each 10 ms while all the places are taken. With
// one more place, it is the system that shares the processor, and it lets who has waited go first.
const minProcs = 3

// gcPercent is the GOGC where there are fewer processors than minProcs: the garbage is collected half as often as by default, and what
// that takes is left for the answers. The limit of memory of Go still holds, and it collects more often when it is near.
const gcPercent = 200

// tuneRuntime prepares Go for fewer processors than minProcs. With more of them it changes nothing, and Go goes on
// following the limit of the container. What the operator chose in the environment stays, and without a limit of memory so
// does the collection of garbage.
func tuneRuntime(getenv func(string) string) {
	if getenv("GOMAXPROCS") != "" || runtime.GOMAXPROCS(0) >= minProcs {
		return
	}
	runtime.GOMAXPROCS(minProcs)
	if getenv("GOGC") == "" && debug.SetMemoryLimit(-1) != math.MaxInt64 {
		debug.SetGCPercent(gcPercent)
	}
}

// resolveListenTarget parses host:port and resolves it into IP addresses (both unspecified
// families when host is empty).
func resolveListenTarget(ctx context.Context, address string) (host string, port uint16, ips []netip.Addr, err error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return "", 0, nil, fmt.Errorf("listening address: %w", err)
	}
	p, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return "", 0, nil, fmt.Errorf("listening address: port: %w", err)
	}
	// Each family has its own sockets, so an IPv4 address never comes as an IPv6 one.
	ips = []netip.Addr{netip.IPv4Unspecified(), netip.IPv6Unspecified()}
	if ip, err := netip.ParseAddr(host); err == nil {
		ips = []netip.Addr{ip} // the resolver would take "::" as both families
	} else if host != "" {
		if ips, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host); err != nil {
			return "", 0, nil, fmt.Errorf("listening address: %w", err)
		}
	}
	return host, uint16(p), ips, nil
}

// open opens a UDP and a TCP socket for each address.
func (l *Listener) open(ctx context.Context, address string) error {
	host, port, ips, err := resolveListenTarget(ctx, address)
	if err != nil {
		return err
	}
	var missing error
	for _, ip := range ips {
		addr := netip.AddrPortFrom(ip.Unmap(), port)
		switch err := l.openAddr(ctx, addr); {
		case err == nil:
			port = l.addrs[0].Port() // the same one for all, when the system chose it
		case host == "" && isNoFamily(err):
			missing = err
		default:
			return err
		}
	}
	if len(l.addrs) == 0 {
		return missing
	}
	if missing != nil && l.log != nil {
		l.log.Log(log.TypeService, log.LevelWarn, "DNS answers over a single IP version, because this machine does not have the other one",
			log.Err(missing))
	}
	return nil
}

// openDoT opens a TCP socket for each DoT address (RFC 7858).
func (l *Listener) openDoT(ctx context.Context, address string) error {
	host, port, ips, err := resolveListenTarget(ctx, address)
	if err != nil {
		return err
	}
	var missing error
	for _, ip := range ips {
		addr := netip.AddrPortFrom(ip.Unmap(), port)
		switch err := l.openDoTAddr(ctx, addr); {
		case err == nil:
			port = l.dotAddrs[0].Port() // the same one for all, when the system chose it
		case host == "" && isNoFamily(err):
			missing = err
		default:
			return err
		}
	}
	if len(l.dotAddrs) == 0 {
		return missing
	}
	if missing != nil && l.log != nil {
		l.log.Log(log.TypeService, log.LevelWarn, "DNS over TLS answers over a single IP version, because this machine does not have the other one",
			log.Err(missing))
	}
	return nil
}

func (l *Listener) openDoTAddr(ctx context.Context, addr netip.AddrPort) error {
	t, err := openTCPWithOpts(ctx, addr, l.tuning.idle, l.sockOpts)
	if err != nil {
		return err
	}
	if a, ok := t.Addr().(*net.TCPAddr); ok {
		addr = netip.AddrPortFrom(addr.Addr(), a.AddrPort().Port())
	}
	l.dot = append(l.dot, t)
	l.dotAddrs = append(l.dotAddrs, addr)
	return nil
}

// isNoFamily reports whether err means that the system does not have IPv4, or IPv6.
func isNoFamily(err error) bool {
	return errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EPROTONOSUPPORT) || errors.Is(err, syscall.EADDRNOTAVAIL)
}

func (l *Listener) openAddr(ctx context.Context, addr netip.AddrPort) error {
	openUDPFn := l.openUDPFn
	if openUDPFn == nil {
		openUDPFn = openUDPWithOpts
	}
	opts := l.sockOpts
	u, err := openUDPFn(ctx, addr, opts)
	if err != nil && opts.reusePort && !isNoFamily(err) {
		opts.reusePort = false
		u, err = openUDPFn(ctx, addr, opts)
	}
	if err != nil {
		return err
	}
	if a, ok := u.LocalAddr().(*net.UDPAddr); ok {
		addr = netip.AddrPortFrom(addr.Addr(), a.AddrPort().Port())
	}
	readersPerAddr := max(minUDPReaders, runtime.GOMAXPROCS(0))
	if opts.reusePort {
		extras := make([]*net.UDPConn, 0, readersPerAddr-1)
		var extraErr error
		for range readersPerAddr - 1 {
			u2, err2 := openUDPFn(ctx, addr, opts)
			if err2 != nil {
				extraErr = err2
				break
			}
			extras = append(extras, u2)
		}
		if extraErr != nil {
			for _, ex := range extras {
				_ = ex.Close()
			}
			if l.log != nil {
				l.log.Log(log.TypeService, log.LevelWarn,
					"SO_REUSEPORT extra UDP sockets unavailable; falling back to shared-socket readers",
					log.String("address", addr.String()), log.Err(extraErr))
			}
			l.udp = append(l.udp, u)
			l.udpReaders = append(l.udpReaders, readersPerAddr)
		} else {
			l.udp = append(l.udp, u)
			l.udpReaders = append(l.udpReaders, 1)
			for _, ex := range extras {
				l.udp = append(l.udp, ex)
				l.udpReaders = append(l.udpReaders, 1)
			}
		}
	} else {
		if l.udpReusePort && l.log != nil {
			l.log.Log(log.TypeService, log.LevelWarn,
				"SO_REUSEPORT unavailable on UDP socket; falling back to shared-socket readers",
				log.String("address", addr.String()))
		}
		l.udp = append(l.udp, u)
		l.udpReaders = append(l.udpReaders, readersPerAddr)
	}
	t, err := openTCPWithOpts(ctx, addr, l.tuning.idle, l.sockOpts)
	if err != nil {
		return err
	}
	l.tcp = append(l.tcp, t)
	l.addrs = append(l.addrs, addr)
	return nil
}

// family returns the suffix of the networks of package net for the version of addr.
func family(addr netip.AddrPort) string {
	if addr.Addr().Is4() {
		return "4"
	}
	return "6"
}

// Addrs returns the addresses that are being listened on, over both UDP and TCP.
func (l *Listener) Addrs() []netip.AddrPort { return append([]netip.AddrPort(nil), l.addrs...) }

// DoTAddrs returns the addresses that are being listened on for DNS over TLS (RFC 7858).
func (l *Listener) DoTAddrs() []netip.AddrPort { return append([]netip.AddrPort(nil), l.dotAddrs...) }

// DoQAddrs returns the addresses that are being listened on for DNS over QUIC (RFC 9250).
func (l *Listener) DoQAddrs() []netip.AddrPort { return append([]netip.AddrPort(nil), l.doqAddrs...) }

// Shutdown stops receiving, sends the answers to the messages that were already received, waits for
// the clients to have them, and closes everything. When ctx ends first, it closes the connections as they are and returns the
// error of ctx; a Handler that is still running is left behind. It can be called more than once.
func (l *Listener) Shutdown(ctx context.Context) error {
	l.stop.Do(func() {
		close(l.closing)
		for _, c := range l.udp {
			_ = c.SetReadDeadline(past) // the answer in progress is still sent
		}
		for _, ln := range l.tcp {
			_ = ln.Close()
		}
		for _, ln := range l.dot {
			_ = ln.Close()
		}
		if l.cancel != nil {
			l.cancel()
		}
		for _, ql := range l.doq {
			_ = ql.Close()
		}
		if l.doqTable != nil {
			l.doqTable.closeAll()
		}
		l.conns.stop()
		go func() {
			l.producers.Wait()
			l.doqWG.Wait()
			close(l.jobs)
			close(l.updates)
			l.workers.Wait()
			l.closeSockets()
			close(l.done)
		}()
	})
	select {
	case <-l.done:
		return nil
	case <-ctx.Done():
	}
	l.closeSockets()
	l.conns.abortAll()
	return ctx.Err()
}

// past is a deadline that makes a blocked read return.
var past = time.Unix(1, 0)

func (l *Listener) closeSockets() {
	for _, c := range l.udp {
		_ = c.Close()
	}
	for _, ln := range l.tcp {
		_ = ln.Close()
	}
	for _, ln := range l.dot {
		_ = ln.Close()
	}
	for _, ql := range l.doq {
		_ = ql.Close()
	}
	for _, tr := range l.doqTransports {
		_ = tr.Close()
	}
	for _, u := range l.doqUDP {
		_ = u.Close()
	}
}

func (l *Listener) isClosing() bool {
	select {
	case <-l.closing:
		return true
	default:
		return false
	}
}

func (l *Listener) runContext() context.Context {
	if l != nil && l.ctx != nil {
		return l.ctx
	}
	return context.Background()
}

// respond calls the handler. If it panics, there is no answer, and the server goes on (specs/005,
// RF-03). The Responder has its own protection, with a better answer.
func (l *Listener) respond(buf []byte, q Query) (reply Reply) {
	defer func() {
		if v := recover(); v != nil {
			reply = Reply{}
			l.report(&l.panics, log.LevelError, "panic while handling a DNS message",
				log.String("panic", fmt.Sprint(v)), log.String("stack", string(debug.Stack())))
		}
	}()
	return l.handler(buf, q)
}

// report writes a record to the log, unless there was one of the same kind a short time ago.
func (l *Listener) report(kind *occasional, level log.Level, msg string, fields ...log.Field) {
	defer func() { _ = recover() }() // it also runs where nothing else would stop a panic
	if n, ok := kind.allow(l.tuning.now()); ok {
		l.log.Log(log.TypeService, level, msg, append(fields, log.Int64("not_logged", n))...)
	}
}

// backoff is how long to wait after an error that may repeat itself at once, such as having no
// file descriptors left: without a pause, it would take a whole CPU.
type backoff time.Duration

const (
	minBackoff = 5 * time.Millisecond
	maxBackoff = time.Second
)

// wait waits, longer each time, and reports whether to go on: not after Shutdown begins.
func (l *Listener) wait(b *backoff) bool {
	*b = min(max(*b*2, backoff(minBackoff)), backoff(maxBackoff))
	return l.tuning.sleep(time.Duration(*b), l.closing)
}

// sleep waits for d, and reports whether stop was still open all that time.
func sleep(d time.Duration, stop <-chan struct{}) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-stop:
		return false
	case <-timer.C:
		return true
	}
}

// datagrams is what readUDP uses of a net.UDPConn.
type datagrams interface {
	ReadMsgUDPAddrPort(b, oob []byte) (n, oobn, flags int, addr netip.AddrPort, err error)
	WriteMsgUDPAddrPort(b, oob []byte, addr netip.AddrPort) (n, oobn int, err error)
}

// SetProxyProtocol atomically updates the trusted L4 proxies allowed to send PROXY Protocol
// v1/v2 headers on UDP and TCP sockets (used on SIGHUP reload, D-0056).
func (l *Listener) SetProxyProtocol(prefixes []netip.Prefix) {
	if len(prefixes) == 0 {
		l.proxyTrusted.Store(nil)
		return
	}
	cp := make([]netip.Prefix, len(prefixes))
	for i, p := range prefixes {
		cp[i] = normalizePrefix(p)
	}
	l.proxyTrusted.Store(&cp)
}

// SetFirewall atomically replaces the edge DNS firewall rules evaluated at the listener
// boundary before XFR dispatch, DNS UPDATE queueing, or rate limiting (used on SIGHUP reload, D-0056).
func (l *Listener) SetFirewall(fw *Firewall) {
	l.firewall.Store(fw)
}

func (l *Listener) matchFirewall(src netip.Addr, msg []byte) bool {
	fw := l.firewall.Load()
	return fw != nil && fw.Match(plainAddr(src), msg)
}

func (l *Listener) isProxyTrusted(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	p := l.proxyTrusted.Load()
	if p == nil {
		return false
	}
	addr = plainAddr(addr)
	for _, pfx := range *p {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// swapDrop removes element i from s in O(1) time by swapping it with the last element and
// shrinking the slice (preserving backing buffers owned by each slot; specs/005, F16, D-0063).
func swapDrop[T any](s []T, i int) []T {
	last := len(s) - 1
	if i != last {
		s[i], s[last] = s[last], s[i]
	}
	return s[:last]
}

type udpBatchSlot struct {
	rxBuf  []byte
	oobBuf []byte
	ansBuf []byte
	trBuf  []byte
	typ    dns.Type
	rcode  dns.RCode
	flags  byte
	start  time.Time
}

// readUDPBatch reads and writes UDP datagrams in batches via Linux recvmmsg/sendmmsg with O(1)
// swapDrop compaction for discarded packets (specs/005, F16, D-0063).
func (l *Listener) readUDPBatch(c *net.UDPConn, t *tally) {
	isV6 := false
	if la, ok := c.LocalAddr().(*net.UDPAddr); ok {
		isV6 = !la.AddrPort().Addr().Unmap().Is4()
	}
	if l.udpBatchSize <= 1 || newUDPBatchConn == nil {
		l.readUDP(c, t)
		return
	}
	bc, ok := newUDPBatchConn(c, isV6)
	if !ok {
		l.readUDP(c, t)
		return
	}
	l.runUDPBatchLoop(c, bc, t, l.udpBatchSize)
}

func (l *Listener) runUDPBatchLoop(raw datagrams, bc udpBatchConn, t *tally, batchSize int) {
	if batchSize <= 0 {
		batchSize = defaultUDPBatchSize
	}
	const rxCap = proxyV2MaxLen + MaxUDPSize + 1
	rxFlat := make([]byte, batchSize*rxCap)
	oobFlat := make([]byte, batchSize*controlLen)
	ansFlat := make([]byte, batchSize*MaxUDPSize)
	trFlat := make([]byte, batchSize*MaxUDPSize)

	msgs := make([]udpBatchMsg, batchSize)
	slots := make([]*udpBatchSlot, batchSize)
	for i := range batchSize {
		slots[i] = &udpBatchSlot{
			rxBuf:  rxFlat[i*rxCap : (i+1)*rxCap : (i+1)*rxCap],
			oobBuf: oobFlat[i*controlLen : (i+1)*controlLen : (i+1)*controlLen],
			ansBuf: ansFlat[i*MaxUDPSize : (i+1)*MaxUDPSize : (i+1)*MaxUDPSize],
			trBuf:  trFlat[i*MaxUDPSize : (i+1)*MaxUDPSize : (i+1)*MaxUDPSize],
		}
		msgs[i] = udpBatchMsg{
			Payload: slots[i].rxBuf,
			OOB:     slots[i].oobBuf,
		}
	}

	var pause backoff
	for {
		n, err := bc.ReadBatch(msgs)
		if err != nil {
			if l.isClosing() {
				return
			}
			t.rxErrors.Add(1)
			l.report(&l.udpErrors, log.LevelError, "cannot receive DNS messages over UDP; trying again", log.Err(err))
			if !l.wait(&pause) {
				return
			}
			continue
		}
		pause = 0
		if n <= 0 {
			continue
		}
		batchStart := l.tuning.now()
		outMsgs := msgs[:n]
		outSlots := slots[:n]

		for i := 0; i < len(outMsgs); {
			m := &outMsgs[i]
			sl := outSlots[i]
			from := m.Addr
			if !from.IsValid() {
				outMsgs = swapDrop(outMsgs, i)
				outSlots = swapDrop(outSlots, i)
				continue
			}
			source, okCtrl := replyControl(m.OOB[:m.NN])
			if !okCtrl {
				outMsgs = swapDrop(outMsgs, i)
				outSlots = swapDrop(outSlots, i)
				continue
			}
			payload := sl.rxBuf[:m.N]
			clientAddr := plainAddr(from.Addr())
			clientPort := from.Port()
			if l.isProxyTrusted(clientAddr) {
				p, client, _, perr := parseProxyDatagram(payload, netip.AddrPortFrom(clientAddr, clientPort))
				if perr != nil {
					outMsgs = swapDrop(outMsgs, i)
					outSlots = swapDrop(outSlots, i)
					continue
				}
				payload = p
				clientAddr = plainAddr(client.Addr())
				clientPort = client.Port()
			}
			q := Query{Message: payload, Source: clientAddr, Port: clientPort, Transport: UDP}
			if l.matchFirewall(q.Source, q.Message) {
				outMsgs = swapDrop(outMsgs, i)
				outSlots = swapDrop(outSlots, i)
				continue
			}
			var reply Reply
			preCharged := false
			if len(payload) <= MaxUDPSize && isUpdateMessage(q.Message) {
				var allowed bool
				preCharged, allowed = l.limiter.preAllow(q.Source)
				if !allowed {
					outMsgs = swapDrop(outMsgs, i)
					outSlots = swapDrop(outSlots, i)
					continue
				}
				if l.enqueueUDPUpdate(raw, source, from, q.Source, q.Port, q.Message, batchStart, preCharged) {
					outMsgs = swapDrop(outMsgs, i)
					outSlots = swapDrop(outSlots, i)
					continue
				}
				reply = bare(sl.ansBuf, q.Message, dns.RCodeServFail)
			} else if len(payload) <= MaxUDPSize {
				reply = l.respond(sl.ansBuf, q)
			} else if _, herr := dns.CheckHeader(q.Message); !errors.Is(herr, dns.ErrResponse) {
				reply = bare(sl.ansBuf, q.Message, dns.RCodeFormErr)
			}
			if reply.Message == nil {
				if preCharged {
					l.limiter.refund(q.Source)
				}
				outMsgs = swapDrop(outMsgs, i)
				outSlots = swapDrop(outSlots, i)
				continue
			}
			switch l.limiter.checkPreCharged(q.Source, &reply, preCharged) {
			case drop:
				outMsgs = swapDrop(outMsgs, i)
				outSlots = swapDrop(outSlots, i)
				continue
			case truncate:
				if reply.Message = truncateReply(sl.trBuf, &reply); reply.Message == nil {
					outMsgs = swapDrop(outMsgs, i)
					outSlots = swapDrop(outSlots, i)
					continue
				}
			}
			m.Payload = reply.Message
			m.OOB = source
			m.N = len(reply.Message)
			m.NN = len(source)
			sl.typ = reply.Type
			sl.rcode = reply.RCode
			sl.flags = msgFlagsByte(reply.Message)
			sl.start = batchStart
			i++
		}

		totalBatch := len(outMsgs)
		for sent := 0; sent < totalBatch; {
			k, werr := bc.WriteBatch(outMsgs[sent:])
			if k > 0 {
				doneAt := l.tuning.now()
				// Amortize batch processing + sendmmsg time across all packets in the batch so
				// udns_dns_answer_seconds reflects true per-answer server latency rather than
				// multiplying batch latency by batch size.
				perPkt := doneAt.Sub(batchStart) / time.Duration(totalBatch)
				for j := sent; j < sent+k; j++ {
					t.add(outSlots[j].typ, outSlots[j].rcode, perPkt)
					t.addFlags(outSlots[j].flags)
				}
				sent += k
			}
			if werr != nil {
				t.txErrors.Add(1)
				// Skip the failing destination packet and continue sending remaining replies.
				if k == 0 {
					sent++
				}
			}
		}

		// Restore rx/oob buffers for the n slots used in this batch.
		for i := range n {
			msgs[i].Payload = slots[i].rxBuf
			msgs[i].OOB = slots[i].oobBuf
			msgs[i].Addr = netip.AddrPort{}
			msgs[i].N = 0
			msgs[i].NN = 0
		}
	}
}

// readUDP answers the messages of a UDP socket, one at a time, and counts the answers in t.
func (l *Listener) readUDP(c datagrams, t *tally) {
	var (
		pause backoff
		// Room for a PROXY Protocol v2 header (up to 536 B) plus a max UDP DNS message (+1 B).
		msg       = make([]byte, proxyV2MaxLen+MaxUDPSize+1)
		control   = make([]byte, controlLen)
		answer    = make([]byte, MaxUDPSize)
		truncated = make([]byte, MaxUDPSize)
	)
	for {
		n, controlN, _, from, err := c.ReadMsgUDPAddrPort(msg, control)
		if err != nil {
			if l.isClosing() {
				return
			}
			t.rxErrors.Add(1)
			l.report(&l.udpErrors, log.LevelError, "cannot receive DNS messages over UDP; trying again", log.Err(err))
			if !l.wait(&pause) {
				return
			}
			continue
		}
		pause = 0
		start := l.tuning.now()
		source, ok := replyControl(control[:controlN])
		if !ok {
			continue
		}
		payload := msg[:n]
		clientAddr := plainAddr(from.Addr())
		clientPort := from.Port()
		if l.isProxyTrusted(clientAddr) {
			p, client, _, perr := parseProxyDatagram(payload, netip.AddrPortFrom(clientAddr, clientPort))
			if perr != nil {
				continue // malformed PROXY header from trusted proxy: drop silently
			}
			payload = p
			clientAddr = plainAddr(client.Addr())
			clientPort = client.Port()
		}
		q := Query{Message: payload, Source: clientAddr, Port: clientPort, Transport: UDP}
		if l.matchFirewall(q.Source, q.Message) {
			continue
		}
		if len(payload) <= MaxUDPSize && isUpdateMessage(q.Message) {
			preCharged, allowed := l.limiter.preAllow(q.Source)
			if !allowed {
				continue
			}
			if !l.enqueueUDPUpdate(c, source, from, q.Source, q.Port, q.Message, start, preCharged) {
				reply := bare(answer, q.Message, dns.RCodeServFail)
				l.sendUDPReply(c, source, from, q.Source, reply, truncated, start, t, preCharged)
			}
			continue
		}
		var reply Reply
		if len(payload) <= MaxUDPSize {
			reply = l.respond(answer, q)
		} else if _, err := dns.CheckHeader(q.Message); !errors.Is(err, dns.ErrResponse) {
			reply = bare(answer, q.Message, dns.RCodeFormErr) // whatever the rest says
		}
		l.sendUDPReply(c, source, from, q.Source, reply, truncated, start, t, false)
	}
}

func (l *Listener) sendUDPReply(c datagrams, source []byte, from netip.AddrPort, addr netip.Addr, reply Reply, truncated []byte, start time.Time, t *tally, preCharged bool) {
	if reply.Message == nil {
		if preCharged {
			l.limiter.refund(addr)
		}
		return
	}
	switch l.limiter.checkPreCharged(addr, &reply, preCharged) {
	case drop:
		return
	case truncate:
		if reply.Message = truncateReply(truncated, &reply); reply.Message == nil {
			return
		}
	}
	// An error is of this client: its address has no route, or a firewall refuses it.
	if _, _, err := c.WriteMsgUDPAddrPort(reply.Message, source, from); err == nil {
		t.add(reply.Type, reply.RCode, l.tuning.now().Sub(start))
		t.addFlags(msgFlagsByte(reply.Message))
	} else {
		t.txErrors.Add(1)
	}
}

// isUpdateMessage reports whether msg is a DNS UPDATE request (QR=0, Opcode=UPDATE).
func isUpdateMessage(msg []byte) bool {
	return len(msg) >= headerLen && msg[2]&0x80 == 0 && dns.Opcode(msg[2]>>3&0xf) == dns.OpcodeUpdate
}

func (l *Listener) enqueueTCPUpdate(j job) bool {
	release, ok := l.updateGate.acquire(j.conn.source)
	if !ok {
		return false
	}
	select {
	case l.updates <- updateJob{tcp: j, release: release}:
		return true
	default:
		release()
		return false
	}
}

func (l *Listener) enqueueUDPUpdate(c datagrams, source []byte, from netip.AddrPort, addr netip.Addr, port uint16, msg []byte, start time.Time, preCharged bool) bool {
	release, ok := l.updateGate.acquire(addr)
	if !ok {
		return false
	}
	job := updateJob{
		udp:        c,
		source:     bytes.Clone(source),
		from:       from,
		addr:       addr,
		port:       port,
		msg:        bytes.Clone(msg),
		start:      start,
		preCharged: preCharged,
		release:    release,
	}
	select {
	case l.updates <- job:
		return true
	default:
		release()
		return false
	}
}

func (l *Listener) enqueueDoQUpdate(u doqUpdateJob) bool {
	if l.isClosing() {
		return false
	}
	release, ok := l.updateGate.acquire(u.src)
	if !ok {
		return false
	}
	select {
	case l.updates <- updateJob{doq: u, release: release}:
		return true
	default:
		release()
		return false
	}
}

// workUpdates processes DNS UPDATE messages off the UDP reader, TCP/DoT query worker, and DoQ
// stream pools so disk writes never stall concurrent DNS queries.
func (l *Listener) workUpdates(tcpTally, dotTally, udpTally, doqTally *tally) {
	buf := make([]byte, dns.MaxMessageLen)
	truncated := make([]byte, MaxUDPSize)
	for u := range l.updates {
		l.runUpdate(buf, truncated, u, tcpTally, dotTally, udpTally, doqTally)
	}
}

func (l *Listener) runUpdate(buf, truncated []byte, u updateJob, tcpTally, dotTally, udpTally, doqTally *tally) {
	if u.release != nil {
		defer u.release()
	}
	if u.tcp.conn != nil {
		l.answerConn(buf, u.tcp, tcpTally, dotTally)
		return
	}
	if u.doq.stream != nil {
		l.runDoQUpdate(buf, u.doq, doqTally)
		return
	}
	reply := l.respond(buf[:MaxUDPSize:MaxUDPSize], Query{Message: u.msg, Source: u.addr, Port: u.port, Transport: UDP})
	l.sendUDPReply(u.udp, u.source, u.from, u.addr, reply, truncated, u.start, udpTally, u.preCharged)
}

// plainAddr returns an address as the limits compare it: an IPv4 one as such, and without the
// interface of a link-local one, which no network has.
func plainAddr(a netip.Addr) netip.Addr { return a.Unmap().WithZone("") }

// truncateAnswer writes in buf the answer msg without its records and with TC, so that the client
// asks again over TCP. It returns nil when msg cannot be read.
func truncateAnswer(buf, msg []byte) []byte {
	return truncateReply(buf, &Reply{Message: msg})
}

// truncateReply writes in buf the answer in r without its records and with TC, so that the client
// asks again over TCP. If the answer carried a TSIG record, the truncated answer is re-signed with
// it (RFC 8945, section 5.3.1), omitting the question if Question + TSIG exceeds buf. It returns
// nil when the message cannot be read.
func truncateReply(buf []byte, r *Reply) []byte {
	var m dns.Message
	if m.Unpack(r.Message) != nil {
		return nil
	}
	var b dns.Builder
	b.Reset(buf, m.Header)
	b.Header.Truncated = true
	ts := r.tsig
	ednsLen := 0
	if m.HasEDNS {
		ednsLen = 11 + len(m.EDNS.Options)
	}
	if ts != nil && ts.Len() > 0 {
		if headerLen+ednsLen+ts.Len() <= len(buf) {
			if b.Reserve(ts.Len()) != nil {
				return nil
			}
		} else {
			ts = nil
		}
	}
	if m.HasEDNS && b.SetEDNS(m.EDNS) != nil {
		return nil
	}
	if m.HasQuestion {
		if err := b.AddQuestion(m.Question); err != nil {
			if !errors.Is(err, dns.ErrNoSpace) || ts == nil {
				return nil
			}
		}
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	if ts != nil && ts.Len() > 0 {
		out, err = ts.Sign(out, r.tsigTime)
		if err != nil {
			return nil
		}
	}
	return out
}
