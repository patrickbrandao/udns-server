package mcp

import (
	"context"
	"errors"
	"sync"
	"time"

	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	accessQueueCap        = 4096
	accessBatchMax        = 64
	accessFlushDelay      = 25 * time.Millisecond
	accessDropLogInterval = 10 * time.Second
)

type accessBatchRecorder interface {
	RecordAccessBatch(ctx context.Context, entries []store.AccessEntry) error
}

type accessFlushWaiter struct {
	target int64
	ch     chan struct{}
}

type accessRing struct {
	buf   []store.AccessEntry
	head  int
	count int
}

func (r *accessRing) push(e store.AccessEntry, limit int) bool {
	if r.count >= limit {
		return false
	}
	if r.count == len(r.buf) {
		newCap := min(max(len(r.buf)*2, accessBatchMax), limit)
		nb := make([]store.AccessEntry, newCap)
		first := min(r.count, len(r.buf)-r.head)
		copy(nb, r.buf[r.head:r.head+first])
		if first < r.count {
			copy(nb[first:], r.buf[:r.count-first])
		}
		r.buf, r.head = nb, 0
	}
	r.buf[(r.head+r.count)%len(r.buf)] = e
	r.count++
	return true
}

func (r *accessRing) popBatch(dst []store.AccessEntry, maxN int) []store.AccessEntry {
	n := min(r.count, maxN)
	dst = dst[:0]
	for i := range n {
		idx := (r.head + i) % len(r.buf)
		dst = append(dst, r.buf[idx])
		r.buf[idx] = store.AccessEntry{}
	}
	r.head = (r.head + n) % len(r.buf)
	r.count -= n
	if r.count == 0 {
		r.head = 0
	}
	return dst
}

func (r *accessRing) reset() {
	r.buf = nil
	r.head = 0
	r.count = 0
}

type accessLogState struct {
	mu          sync.Mutex
	ring        accessRing
	running     bool
	wake        chan struct{}
	enqueued    int64
	popped      int64
	flushed     int64
	waiters     []accessFlushWaiter
	store       Store
	logger      *ulog.Logger
	dropped     int64
	lastDropLog time.Time
}

func (s *accessLogState) notifyWaitersLocked() {
	if len(s.waiters) == 0 {
		return
	}
	kept := s.waiters[:0]
	for _, w := range s.waiters {
		if w.target <= s.flushed {
			close(w.ch)
			continue
		}
		kept = append(kept, w)
	}
	for i := len(kept); i < len(s.waiters); i++ {
		s.waiters[i] = accessFlushWaiter{}
	}
	s.waiters = kept
}

func (s *Server) wallNow() time.Time {
	if s.now != nil {
		return s.now().UTC()
	}
	return time.Now().UTC()
}

// recordAccess queues an MCP HTTP access record for asynchronous batched persistence in access_log
// without request bodies or credentials (specs/012). Enqueueing is O(1) in memory and never blocks
// or fails the HTTP response.
func (s *Server) recordAccess(r *request, status int) {
	if s.Store == nil {
		return
	}
	ip := "0.0.0.0"
	if r.client.address.IsValid() {
		ip = r.client.address.WithZone("").String()
	}
	s.enqueueAccess(store.AccessEntry{
		Time:    s.wallNow(),
		Account: r.identity.Account.Name,
		IP:      ip,
		Method:  accessMethod(r.http.Method),
		Route:   "/mcp",
		Status:  status,
	})
}

func (s *Server) enqueueAccess(entry store.AccessEntry) {
	st := s.Store
	if st == nil {
		return
	}
	logger := s.Logger
	limit := s.accessCap
	if limit <= 0 {
		limit = accessQueueCap
	}

	var dropLog bool
	var droppedTotal int64
	var wake chan struct{}
	var needWake bool

	s.access.mu.Lock()
	s.access.store = st
	s.access.logger = logger
	if !s.access.ring.push(entry, limit) {
		s.access.dropped++
		now := s.wallNow()
		if s.access.lastDropLog.IsZero() || now.Sub(s.access.lastDropLog) >= accessDropLogInterval || now.Before(s.access.lastDropLog) {
			s.access.lastDropLog = now
			dropLog = true
			droppedTotal = s.access.dropped
		}
		s.access.mu.Unlock()
		if dropLog && logger != nil {
			logger.Warn("MCP access log queue full, dropping entry", ulog.Int64("dropped", droppedTotal))
		}
		return
	}
	s.access.enqueued++
	if s.access.wake == nil {
		s.access.wake = make(chan struct{}, 1)
	}
	wake = s.access.wake
	needWake = s.access.ring.count >= accessBatchMax || len(s.access.waiters) > 0
	if !s.access.running {
		s.access.running = true
		go s.runAccessWorker()
	}
	s.access.mu.Unlock()

	if needWake {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
}

func (s *Server) runAccessWorker() {
	delay := s.accessDelay
	if delay <= 0 {
		delay = accessFlushDelay
	}
	batch := make([]store.AccessEntry, 0, accessBatchMax)
	for {
		s.access.mu.Lock()
		n := s.access.ring.count
		flushing := len(s.access.waiters) > 0
		if n == 0 {
			s.access.running = false
			s.access.ring.reset()
			s.access.notifyWaitersLocked()
			s.access.mu.Unlock()
			return
		}
		wake := s.access.wake
		s.access.mu.Unlock()

		if n < accessBatchMax && !flushing {
			timer := time.NewTimer(delay)
			select {
			case <-timer.C:
			case <-wake:
				timer.Stop()
			}
		}

		s.access.mu.Lock()
		if s.access.ring.count == 0 {
			s.access.running = false
			s.access.ring.reset()
			s.access.notifyWaitersLocked()
			s.access.mu.Unlock()
			return
		}
		batch = s.access.ring.popBatch(batch, accessBatchMax)
		s.access.popped += int64(len(batch))
		endSeq := s.access.popped
		st := s.access.store
		logger := s.access.logger
		s.access.mu.Unlock()

		ctx, cancel := context.WithTimeout(context.Background(), logRecordWait)
		err := persistAccessBatch(ctx, st, batch)
		cancel()
		if err != nil && !errors.Is(err, store.ErrClosed) && logger != nil {
			logger.Warn("failed to record MCP access entry", ulog.Err(err))
		}

		s.access.mu.Lock()
		s.access.flushed = endSeq
		s.access.notifyWaitersLocked()
		if s.access.ring.count == 0 {
			s.access.running = false
			s.access.ring.reset()
			s.access.mu.Unlock()
			return
		}
		s.access.mu.Unlock()
	}
}

func persistAccessBatch(ctx context.Context, st Store, batch []store.AccessEntry) error {
	if br, ok := st.(accessBatchRecorder); ok {
		return br.RecordAccessBatch(ctx, batch)
	}
	var firstErr error
	for _, entry := range batch {
		if _, err := st.RecordAccess(ctx, entry); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// FlushAccess synchronously drains all MCP access_log entries queued before the call (waiting for
// any in-flight batch to finish) or returns early if ctx is canceled.
func (s *Server) FlushAccess(ctx context.Context) {
	if s == nil {
		return
	}
	s.access.mu.Lock()
	target := s.access.enqueued
	if s.access.flushed >= target {
		s.access.mu.Unlock()
		return
	}
	wake := s.access.wake
	if ctx.Err() != nil {
		s.access.mu.Unlock()
		if wake != nil {
			select {
			case wake <- struct{}{}:
			default:
			}
		}
		return
	}
	ch := make(chan struct{})
	s.access.waiters = append(s.access.waiters, accessFlushWaiter{target: target, ch: ch})
	s.access.mu.Unlock()

	if wake != nil {
		select {
		case wake <- struct{}{}:
		default:
		}
	}

	select {
	case <-ch:
	case <-ctx.Done():
		s.access.mu.Lock()
		for i, w := range s.access.waiters {
			if w.ch == ch {
				last := len(s.access.waiters) - 1
				s.access.waiters[i] = s.access.waiters[last]
				s.access.waiters[last] = accessFlushWaiter{}
				s.access.waiters = s.access.waiters[:last]
				break
			}
		}
		s.access.mu.Unlock()
	}
}
