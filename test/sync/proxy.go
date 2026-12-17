package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// chaosProxy sits between udns-server peers on TCP port 2054, adding deterministic one-way
// propagation latency and symmetric/asymmetric network partitions on demand.
type chaosProxy struct {
	mu           sync.RWMutex
	oneWayDelay  time.Duration
	ipToNode     map[string]string
	nodeGroup    map[string]int // empty means no partition (all nodes connected)
	activeConns  map[*trackedConn]struct{}
	droppedCount atomic.Uint64
	blockedCount atomic.Uint64
	totalConns   atomic.Uint64
}

type trackedConn struct {
	srcIP   string
	dstNode string
	a       net.Conn
	b       net.Conn
}

func (tc *trackedConn) close() {
	_ = tc.a.Close()
	_ = tc.b.Close()
}

type proxyRoute struct {
	listenAddr string
	targetAddr string
	dstNode    string
}

func newChaosProxy() *chaosProxy {
	return &chaosProxy{
		ipToNode:    map[string]string{},
		nodeGroup:   map[string]int{},
		activeConns: map[*trackedConn]struct{}{},
	}
}

func (p *chaosProxy) setLatency(d time.Duration) {
	p.mu.Lock()
	p.oneWayDelay = max(d, 0)
	p.mu.Unlock()
}

func (p *chaosProxy) latency() time.Duration {
	p.mu.RLock()
	d := p.oneWayDelay
	p.mu.RUnlock()
	return d
}

func (p *chaosProxy) setNodes(nodes map[string]string) {
	p.mu.Lock()
	for ip, name := range nodes {
		p.ipToNode[ip] = name
	}
	p.mu.Unlock()
}

func (p *chaosProxy) resolveSourceIP(remoteAddr net.Addr) string {
	host, _, err := net.SplitHostPort(remoteAddr.String())
	if err != nil {
		return remoteAddr.String()
	}
	return host
}

func (p *chaosProxy) allowedIP(srcIP, dstNode string) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if len(p.nodeGroup) == 0 {
		return true
	}
	srcNode := p.ipToNode[srcIP]
	if srcNode == "" {
		srcNode = srcIP
	}
	gSrc, okSrc := p.nodeGroup[srcNode]
	gDst, okDst := p.nodeGroup[dstNode]
	if !okSrc || !okDst {
		return true
	}
	return gSrc == gDst
}

// setPartition assigns each node to a partition group and immediately drops all active TCP
// connections crossing between different groups.
func (p *chaosProxy) setPartition(groups [][]string) int {
	next := make(map[string]int)
	for idx, g := range groups {
		for _, n := range g {
			next[n] = idx + 1
		}
	}
	p.mu.Lock()
	p.nodeGroup = next
	var toDrop []*trackedConn
	for tc := range p.activeConns {
		srcNode := p.ipToNode[tc.srcIP]
		if srcNode == "" {
			srcNode = tc.srcIP
		}
		gSrc, okSrc := next[srcNode]
		gDst, okDst := next[tc.dstNode]
		if okSrc && okDst && gSrc != gDst {
			toDrop = append(toDrop, tc)
		}
	}
	p.mu.Unlock()

	for _, tc := range toDrop {
		tc.close()
		p.droppedCount.Add(1)
	}
	return len(toDrop)
}

func (p *chaosProxy) heal() {
	p.mu.Lock()
	p.nodeGroup = map[string]int{}
	p.mu.Unlock()
}

func (p *chaosProxy) stats() proxyStats {
	p.mu.RLock()
	active := len(p.activeConns)
	delayMS := p.oneWayDelay.Milliseconds()
	partitioned := len(p.nodeGroup) > 0
	p.mu.RUnlock()
	return proxyStats{
		OneWayDelayMS: delayMS,
		Partitioned:   partitioned,
		ActiveConns:   active,
		TotalConns:    p.totalConns.Load(),
		DroppedConns:  p.droppedCount.Load(),
		BlockedConns:  p.blockedCount.Load(),
	}
}

type proxyStats struct {
	OneWayDelayMS int64  `json:"one_way_delay_ms"`
	Partitioned   bool   `json:"partitioned"`
	ActiveConns   int    `json:"active_conns"`
	TotalConns    uint64 `json:"total_conns"`
	DroppedConns  uint64 `json:"dropped_conns"`
	BlockedConns  uint64 `json:"blocked_conns"`
}

func (p *chaosProxy) handleConn(ctx context.Context, client net.Conn, route proxyRoute) {
	srcIP := p.resolveSourceIP(client.RemoteAddr())
	if !p.allowedIP(srcIP, route.dstNode) {
		p.blockedCount.Add(1)
		_ = client.Close()
		return
	}

	dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var d net.Dialer
	upstream, err := d.DialContext(dialCtx, "tcp", route.targetAddr)
	if err != nil {
		_ = client.Close()
		return
	}

	// Re-check partition after dial in case a partition began while dialing.
	if !p.allowedIP(srcIP, route.dstNode) {
		p.blockedCount.Add(1)
		_ = client.Close()
		_ = upstream.Close()
		return
	}

	p.totalConns.Add(1)
	tc := &trackedConn{srcIP: srcIP, dstNode: route.dstNode, a: client, b: upstream}
	p.mu.Lock()
	p.activeConns[tc] = struct{}{}
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.activeConns, tc)
		p.mu.Unlock()
		tc.close()
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		p.pipeDelayed(ctx, upstream, client)
		_ = upstream.Close()
	}()
	go func() {
		defer wg.Done()
		p.pipeDelayed(ctx, client, upstream)
		_ = client.Close()
	}()
	wg.Wait()
}

type delayedChunk struct {
	data      []byte
	deliverAt time.Time
}

// pipeDelayed copies bytes from src to dst preserving FIFO order and injecting the proxy's
// current one-way latency per chunk without accumulating extra delay across bursts.
func (p *chaosProxy) pipeDelayed(ctx context.Context, dst io.Writer, src io.Reader) {
	ch := make(chan delayedChunk, 256)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 32*1024)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				cp := make([]byte, n)
				copy(cp, buf[:n])
				d := p.latency()
				var at time.Time
				if d > 0 {
					at = time.Now().Add(d)
				}
				select {
				case ch <- delayedChunk{data: cp, deliverAt: at}:
				case <-ctx.Done():
					close(ch)
					return
				}
			}
			if err != nil {
				close(ch)
				return
			}
		}
	}()

	for chunk := range ch {
		if !chunk.deliverAt.IsZero() {
			if wait := time.Until(chunk.deliverAt); wait > 0 {
				t := time.NewTimer(wait)
				select {
				case <-t.C:
				case <-ctx.Done():
					t.Stop()
					<-done
					return
				}
			}
		}
		if _, err := dst.Write(chunk.data); err != nil {
			break
		}
	}
	<-done
}

func writeProxyJSON(w http.ResponseWriter, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		http.Error(w, "encode error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}

func (p *chaosProxy) controlHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("/control/stats", func(w http.ResponseWriter, _ *http.Request) {
		writeProxyJSON(w, p.stats())
	})
	mux.HandleFunc("/control/latency", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			OneWayMS int64 `json:"one_way_ms"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.OneWayMS < 0 {
			http.Error(w, "invalid latency body", http.StatusBadRequest)
			return
		}
		p.setLatency(time.Duration(req.OneWayMS) * time.Millisecond)
		writeProxyJSON(w, p.stats())
	})
	mux.HandleFunc("/control/nodes", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Nodes map[string]string `json:"nodes"` // ip -> node name
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid nodes body", http.StatusBadRequest)
			return
		}
		p.setNodes(req.Nodes)
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/control/partition", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Groups [][]string `json:"groups"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid partition body", http.StatusBadRequest)
			return
		}
		dropped := p.setPartition(req.Groups)
		writeProxyJSON(w, struct {
			Dropped int `json:"dropped"`
		}{Dropped: dropped})
	})
	mux.HandleFunc("/control/heal", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		p.heal()
		writeProxyJSON(w, p.stats())
	})
	return mux
}

// parseProxyRoutes parses comma-separated route specs "<node>:<listen_port>=<target_host:port>".
func parseProxyRoutes(spec string) ([]proxyRoute, error) {
	if strings.TrimSpace(spec) == "" {
		return nil, errors.New("empty routes")
	}
	var routes []proxyRoute
	for part := range strings.SplitSeq(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		left, target, ok := strings.Cut(part, "=")
		if !ok || target == "" {
			return nil, fmt.Errorf("invalid route %q: want node:port=host:port", part)
		}
		node, port, ok := strings.Cut(left, ":")
		if !ok || node == "" || port == "" {
			return nil, fmt.Errorf("invalid route %q: want node:port=host:port", part)
		}
		routes = append(routes, proxyRoute{
			listenAddr: ":" + port,
			targetAddr: target,
			dstNode:    node,
		})
	}
	if len(routes) == 0 {
		return nil, errors.New("no valid routes parsed")
	}
	return routes, nil
}

// serveProxy runs all TCP listeners and the HTTP control server until ctx is canceled.
func serveProxy(ctx context.Context, controlAddr string, routes []proxyRoute, initialDelay time.Duration, out io.Writer) error {
	p := newChaosProxy()
	p.setLatency(initialDelay)

	var lc net.ListenConfig
	var listeners []net.Listener
	closeAll := func() {
		for _, ln := range listeners {
			_ = ln.Close()
		}
	}

	var wg sync.WaitGroup
	for _, r := range routes {
		ln, err := lc.Listen(ctx, "tcp", r.listenAddr)
		if err != nil {
			closeAll()
			return fmt.Errorf("listen %s: %w", r.listenAddr, err)
		}
		listeners = append(listeners, ln)
		route := r
		wg.Go(func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go p.handleConn(ctx, conn, route)
			}
		})
	}

	ctrlLn, err := lc.Listen(ctx, "tcp", controlAddr)
	if err != nil {
		closeAll()
		return fmt.Errorf("listen control %s: %w", controlAddr, err)
	}
	srv := &http.Server{
		Handler:           p.controlHandler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		<-ctx.Done()
		closeAll()
		shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	_, _ = fmt.Fprintf(out, "chaos-proxy: control=%s routes=%d delay=%s\n", ctrlLn.Addr().String(), len(routes), initialDelay)
	err = srv.Serve(ctrlLn)
	wg.Wait()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
