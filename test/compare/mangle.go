package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
)

// mangler stands between a server and who checks it, over UDP and TCP, and changes some of the answers, which then go
// without compression. Without a change they go as they came.
type mangler struct {
	address string
	server  string
	// change changes an answer in place.
	change func(m *message)

	mu     sync.Mutex // also while change runs
	failed error
	close  func()
}

// startMangler listens on a free port for the questions to the server at address.
func startMangler(ctx context.Context, address string, change func(m *message)) (*mangler, error) {
	port, err := freePort(ctx, "127.0.0.1")
	if err != nil {
		return nil, err
	}
	return mangleAt(ctx, net.JoinHostPort("127.0.0.1", port), address, change)
}

// mangleAt listens on an address of its own.
func mangleAt(ctx context.Context, own, address string, change func(m *message)) (*mangler, error) {
	m := &mangler{address: own, server: address, change: change}
	var lc net.ListenConfig
	tcp, err := lc.Listen(ctx, "tcp", m.address)
	if err != nil {
		return nil, err
	}
	udp, err := lc.ListenPacket(ctx, "udp", m.address)
	if err != nil {
		return nil, errors.Join(err, tcp.Close())
	}
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	m.close = sync.OnceFunc(func() {
		cancel()
		_, _ = tcp.Close(), udp.Close() // what waits for them ends
		wg.Wait()
	})
	wg.Go(func() {
		buf := make([]byte, 64<<10)
		for {
			n, from, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			msg := bytes.Clone(buf[:n])
			wg.Go(func() {
				if b := m.answer(ctx, "udp", msg); b != nil {
					_, _ = udp.WriteTo(b, from) // who asks asks again
				}
			})
		}
	})
	wg.Go(func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
			wg.Go(func() {
				defer stop()
				defer func() { _ = conn.Close() }()
				for {
					var size [2]byte
					if _, err := io.ReadFull(conn, size[:]); err != nil {
						return
					}
					msg := make([]byte, int(size[0])<<8|int(size[1]))
					if _, err := io.ReadFull(conn, msg); err != nil {
						return
					}
					if b := m.answer(ctx, "tcp", msg); b == nil || send(conn, "tcp", b) != nil {
						return
					}
				}
			})
		}
	})
	return m, nil
}

// answer asks the server, and returns its answer as changed, or nil when there is none.
func (m *mangler) answer(ctx context.Context, network string, msg []byte) []byte {
	c := newClient(m.server)
	defer c.close()
	b, err := c.ask(ctx, network, msg)
	var read *message
	if err == nil {
		read, err = readMessage(b)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		if ctx.Err() == nil {
			m.failed = errors.Join(m.failed, err)
		}
		return nil
	}
	if m.change == nil {
		return b
	}
	m.change(read)
	b = read.pack()
	if most := 1232; network == "udp" && len(b) > most { // it fitted with compression: the rest goes over TCP
		read.flags |= flagTC
		read.sections = [3][]record{}
		b = read.pack()
	}
	return b
}

// problem returns what went wrong, other than what was asked for.
func (m *mangler) problem() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.failed
}
