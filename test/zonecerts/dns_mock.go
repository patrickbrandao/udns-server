package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

type zoneDelegation struct {
	Zone     string   `json:"zone"`
	NSNames  []string `json:"ns_names"`
	TargetIP string   `json:"target_ip"`
}

type mockDNSServer struct {
	mu          sync.RWMutex
	delegations map[string]zoneDelegation // normalized lower zone with trailing dot -> delegation
	queries     int
}

func newMockDNSServer() *mockDNSServer {
	return &mockDNSServer{
		delegations: make(map[string]zoneDelegation),
	}
}

func (s *mockDNSServer) findDelegation(qname dns.Name) (zoneDelegation, bool) {
	qn := qname.Lower().String()
	s.mu.RLock()
	defer s.mu.RUnlock()
	var (
		best   zoneDelegation
		bestOK bool
	)
	for z, del := range s.delegations {
		if qn == z || strings.HasSuffix(qn, "."+z) {
			if !bestOK || len(z) > len(best.Zone) {
				best = del
				bestOK = true
			}
		}
	}
	return best, bestOK
}

func (s *mockDNSServer) handleWireQuery(ctx context.Context, raw []byte) []byte {
	var q dns.Message
	if err := q.Unpack(raw); err != nil {
		return nil
	}
	s.mu.Lock()
	s.queries++
	s.mu.Unlock()

	del, ok := s.findDelegation(q.Question.Name)

	// Recursive resolver mode (RD=1): forward directly to delegated authoritative server!
	if q.Header.RecursionDesired {
		if !ok {
			return s.buildNXDomain(q, true)
		}
		targetAddr := del.TargetIP
		if _, _, err := net.SplitHostPort(targetAddr); err != nil {
			targetAddr = net.JoinHostPort(targetAddr, "53")
		}
		if fwdResp, err := forwardDNSQuery(ctx, targetAddr, raw); err == nil {
			var fmsg dns.Message
			if len(fwdResp) >= 12 && fmsg.Unpack(fwdResp) == nil {
				out := append([]byte(nil), fwdResp...)
				// Set RA=1 (RFC 1035 §4.1.1 header byte 3, bit 7) on the wire response.
				out[3] |= 0x80
				return out
			}
		}
		return s.buildServFail(q, true)
	}

	// Iterative mode (RD=0): if delegated, return NS referral + glue A records!
	if !ok {
		return s.buildNXDomain(q, false)
	}
	return s.buildReferral(q, del)
}

func (s *mockDNSServer) buildReferral(q dns.Message, del zoneDelegation) []byte {
	var buf [4096]byte
	var b dns.Builder
	b.Reset(buf[:], dns.Header{
		ID:               q.Header.ID,
		Response:         true,
		Authoritative:    false,
		RecursionDesired: q.Header.RecursionDesired,
		RCode:            dns.RCodeNoError,
	})
	if q.HasEDNS {
		_ = b.SetEDNS(dns.EDNS{UDPSize: 1232})
	}
	_ = b.AddQuestion(q.Question)

	zName, err := dns.ParseName(del.Zone)
	if err != nil {
		return s.buildServFail(q, false)
	}
	ip := net.ParseIP(del.TargetIP).To4()
	for _, nsStr := range del.NSNames {
		nsName, err := dns.ParseName(nsStr)
		if err != nil {
			continue
		}
		rdata, err := dns.ParseData(dns.TypeNS, nsName.String(), zName)
		if err != nil {
			continue
		}
		_ = b.AddRecord(dns.SectionAuthority, dns.Record{
			Name:  zName,
			Type:  dns.TypeNS,
			Class: dns.ClassIN,
			TTL:   60,
			Data:  rdata,
		})
		if ip != nil {
			_ = b.AddRecord(dns.SectionAdditional, dns.Record{
				Name:  nsName,
				Type:  dns.TypeA,
				Class: dns.ClassIN,
				TTL:   60,
				Data:  []byte(ip),
			})
		}
	}
	out, _ := b.Finish()
	return append([]byte(nil), out...)
}

func (s *mockDNSServer) buildNXDomain(q dns.Message, ra bool) []byte {
	var buf [1024]byte
	var b dns.Builder
	b.Reset(buf[:], dns.Header{
		ID:                 q.Header.ID,
		Response:           true,
		Authoritative:      !ra,
		RecursionDesired:   q.Header.RecursionDesired,
		RecursionAvailable: ra,
		RCode:              dns.RCodeNXDomain,
	})
	if q.HasEDNS {
		_ = b.SetEDNS(dns.EDNS{UDPSize: 1232})
	}
	_ = b.AddQuestion(q.Question)
	out, _ := b.Finish()
	return append([]byte(nil), out...)
}

func (s *mockDNSServer) buildServFail(q dns.Message, ra bool) []byte {
	var buf [1024]byte
	var b dns.Builder
	b.Reset(buf[:], dns.Header{
		ID:                 q.Header.ID,
		Response:           true,
		RecursionDesired:   q.Header.RecursionDesired,
		RecursionAvailable: ra,
		RCode:              dns.RCodeServFail,
	})
	_ = b.AddQuestion(q.Question)
	out, _ := b.Finish()
	return append([]byte(nil), out...)
}

func forwardDNSQuery(ctx context.Context, target string, query []byte) ([]byte, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", target)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func (s *mockDNSServer) serveControl(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/healthz":
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok\n")
	case "/control/delegate":
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var req zoneDelegation
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Zone == "" || req.TargetIP == "" || len(req.NSNames) == 0 {
			http.Error(w, "invalid delegation payload", http.StatusBadRequest)
			return
		}
		z := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(req.Zone), ".")) + "."
		req.Zone = z
		s.mu.Lock()
		s.delegations[z] = req
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if b, err := json.Marshal(struct {
			Delegated string `json:"delegated"`
		}{Delegated: z}); err == nil {
			_, _ = w.Write(b)
		}
	case "/control/undelegate":
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Zone string `json:"zone"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		z := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(req.Zone), ".")) + "."
		s.mu.Lock()
		delete(s.delegations, z)
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if b, err := json.Marshal(struct {
			Undelegated string `json:"undelegated"`
		}{Undelegated: z}); err == nil {
			_, _ = w.Write(b)
		}
	case "/control/stats":
		s.mu.RLock()
		q := s.queries
		n := len(s.delegations)
		s.mu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		if b, err := json.Marshal(struct {
			Queries     int `json:"queries"`
			Delegations int `json:"delegations"`
		}{Queries: q, Delegations: n}); err == nil {
			_, _ = w.Write(b)
		}
	default:
		http.NotFound(w, r)
	}
}

func serveDNSMock(ctx context.Context, listenAddr, controlAddr string, out io.Writer) error {
	srv := newMockDNSServer()
	var lc net.ListenConfig

	pc, err := lc.ListenPacket(ctx, "udp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen UDP %s: %w", listenAddr, err)
	}
	tcpLn, err := lc.Listen(ctx, "tcp", listenAddr)
	if err != nil {
		_ = pc.Close()
		return fmt.Errorf("listen TCP %s: %w", listenAddr, err)
	}
	ctrlLn, err := lc.Listen(ctx, "tcp", controlAddr)
	if err != nil {
		_ = pc.Close()
		_ = tcpLn.Close()
		return fmt.Errorf("listen control %s: %w", controlAddr, err)
	}
	ctrlHTTP := &http.Server{Handler: http.HandlerFunc(srv.serveControl), ReadHeaderTimeout: 10 * time.Second}

	go func() {
		<-ctx.Done()
		_ = pc.Close()
		_ = tcpLn.Close()
		sCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		_ = ctrlHTTP.Shutdown(sCtx)
	}()

	// UDP loop.
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			reqCopy := append([]byte(nil), buf[:n]...)
			go func(pkt []byte, to net.Addr) {
				if resp := srv.handleWireQuery(ctx, pkt); len(resp) > 0 {
					_, _ = pc.WriteTo(resp, to)
				}
			}(reqCopy, addr)
		}
	}()

	// TCP loop.
	go func() {
		for {
			conn, aerr := tcpLn.Accept()
			if aerr != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				var hdr [2]byte
				if _, rerr := io.ReadFull(c, hdr[:]); rerr != nil {
					return
				}
				ln := int(binary.BigEndian.Uint16(hdr[:]))
				if ln == 0 || ln > 65535 {
					return
				}
				req := make([]byte, ln)
				if _, rerr := io.ReadFull(c, req); rerr != nil {
					return
				}
				if resp := srv.handleWireQuery(ctx, req); len(resp) > 0 {
					var outHdr [2]byte
					binary.BigEndian.PutUint16(outHdr[:], uint16(len(resp))) //nolint:gosec // G115: DNS TCP response <= 4096
					_, _ = c.Write(outHdr[:])
					_, _ = c.Write(resp)
				}
			}(conn)
		}
	}()

	_, _ = fmt.Fprintf(out, "zonecerts: DNS mock listening on udp+tcp://%s (control http://%s)\n", pc.LocalAddr(), ctrlLn.Addr())
	if err := ctrlHTTP.Serve(ctrlLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
