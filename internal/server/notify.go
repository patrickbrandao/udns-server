package server

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func (m *TransferManager) watchStore(ctx context.Context) {
	sub := m.store.Subscribe()
	defer sub.Close()

	// Record initial serials so startup does not spam NOTIFY for unchanged zones.
	m.mu.Lock()
	for _, zi := range m.store.ZoneInfos() {
		if !zi.Kind.IsSecondary() {
			m.lastNotified[plainName(zi.Zone.Lower())] = m.store.ZoneSerial(zi.Zone)
		}
	}
	m.mu.Unlock()

	for {
		select {
		case <-ctx.Done():
			return
		case <-sub.Ready():
			ch := sub.Take()
			if ch.Missed {
				m.scanAllZonesForChanges(ctx)
				continue
			}
			seenZones := make(map[dns.Name]struct{})
			for _, k := range ch.Keys {
				if k.Zone.IsRoot() || k.View != "" {
					continue
				}
				z := k.Zone.Lower()
				if _, dup := seenZones[z]; dup {
					continue
				}
				seenZones[z] = struct{}{}
				m.onZoneChanged(ctx, z)
			}
		}
	}
}

func (m *TransferManager) scanAllZonesForChanges(ctx context.Context) {
	for _, zi := range m.store.ZoneInfos() {
		m.onZoneChanged(ctx, zi.Zone)
	}
}

func (m *TransferManager) onZoneChanged(ctx context.Context, z dns.Name) {
	z = z.Lower()
	zi, ok := m.store.ZoneInfo(store.ZoneKey(z))
	if !ok {
		return
	}
	if zi.Kind.IsSecondary() {
		m.TriggerResync(z)
		return
	}
	if zi.Transfer == nil || (len(zi.Transfer.AlsoNotify) == 0 && !zi.Transfer.NotifyZoneNS) {
		return
	}
	serial := m.store.ZoneSerial(z)
	zKey := plainName(z)
	m.mu.Lock()
	prev := m.lastNotified[zKey]
	if serial == prev {
		m.mu.Unlock()
		return
	}
	m.lastNotified[zKey] = serial
	if t, exists := m.notifyTimers[zKey]; exists {
		t.Stop()
	}
	debounce := m.notifyDebounce
	m.notifyTimers[zKey] = time.AfterFunc(debounce, func() {
		m.mu.Lock()
		delete(m.notifyTimers, zKey)
		m.mu.Unlock()
		select {
		case <-m.stopCh:
			return
		default:
		}
		m.wg.Go(func() {
			_, _ = m.NotifyZone(ctx, z)
		})
	})
	m.mu.Unlock()
}

// NotifyZone sends RFC 1996 DNS NOTIFY messages to all configured targets for zone
// (also_notify plus optional zone NS records when notify_zone_ns is true).
func (m *TransferManager) NotifyZone(ctx context.Context, zone dns.Name) (int, error) {
	if m == nil || m.store == nil {
		return 0, errors.New("transfer manager not configured")
	}
	zone = zone.Lower()
	zi, ok := m.store.ZoneInfo(store.ZoneKey(zone))
	if !ok {
		return 0, store.ErrNotFound
	}
	if zi.Kind.IsSecondary() {
		return 0, fmt.Errorf("zone %s is secondary; NOTIFY applies only to primary/catalog zones", plainName(zone))
	}
	targets := m.collectNotifyTargets(zone, zi.Transfer)
	if len(targets) == 0 {
		m.mu.Lock()
		delete(m.notifyFailed, plainName(zone))
		m.mu.Unlock()
		return 0, nil
	}
	failed := 0
	for _, tgt := range targets {
		if err := m.sendNotifyWithRetry(ctx, zone, tgt); err != nil {
			failed++
			m.recordNotifySent("error")
			if m.log != nil {
				m.log.Log(log.TypeService, log.LevelWarn, "DNS NOTIFY failed",
					log.String("zone", plainName(zone)),
					log.String("target", tgt.Address),
					log.Err(err))
			}
		} else {
			m.recordNotifySent("ok")
		}
	}
	m.mu.Lock()
	if failed > 0 {
		m.notifyFailed[plainName(zone)] = failed
	} else {
		delete(m.notifyFailed, plainName(zone))
	}
	m.mu.Unlock()
	if failed > 0 {
		return len(targets) - failed, fmt.Errorf("%d of %d NOTIFY targets failed", failed, len(targets))
	}
	return len(targets), nil
}

func (m *TransferManager) collectNotifyTargets(zone dns.Name, cfg *store.ZoneTransferConfig) []store.NotifyTarget {
	if cfg == nil {
		return nil
	}
	targets := append([]store.NotifyTarget(nil), cfg.AlsoNotify...)
	if !cfg.NotifyZoneNS {
		return targets
	}
	snap := m.store.ServedSnapshot()
	if snap.Zones == nil {
		return targets
	}
	z := snap.Zones.Find(zone, dns.TypeNS)
	if z == nil || !z.Name().Equal(zone) {
		return targets
	}
	var nsNames []dns.Name
	for i := range z.NumNames() {
		n := z.NameAt(i)
		if !n.Name.Equal(zone) {
			continue
		}
		for j := range n.NumSets() {
			s := n.Set(j)
			if s.Type == dns.TypeNS {
				for r := range s.Records() {
					if nsName, err := dns.ParseWireName(r.Data); err == nil {
						nsNames = append(nsNames, nsName.Lower())
					}
				}
			}
		}
	}
	if len(nsNames) == 0 {
		return targets
	}
	seen := make(map[string]bool, len(targets))
	for _, t := range targets {
		seen[t.Address] = true
	}
	nsSetMap := make(map[dns.Name]bool, len(nsNames))
	for _, nn := range nsNames {
		nsSetMap[nn] = true
	}
	for i := range z.NumNames() {
		n := z.NameAt(i)
		if !nsSetMap[n.Name.Lower()] {
			continue
		}
		for j := range n.NumSets() {
			ipSet := n.Set(j)
			if ipSet.Type != dns.TypeA && ipSet.Type != dns.TypeAAAA {
				continue
			}
			for ipr := range ipSet.Records() {
				if ip, ok := netip.AddrFromSlice(ipr.Data); ok {
					s := ip.Unmap().String()
					if !seen[s] {
						seen[s] = true
						targets = append(targets, store.NotifyTarget{Address: s, Port: 53, Transport: "udp"})
					}
				}
			}
		}
	}
	return targets
}

func (m *TransferManager) sendNotifyWithRetry(ctx context.Context, zone dns.Name, tgt store.NotifyTarget) error {
	var lastErr error
	attempts := len(m.notifyBackoff)
	if attempts == 0 {
		attempts = 1
	}
	for i := range attempts {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		err := m.sendNotifyOnce(ctx, zone, tgt)
		if err == nil {
			return nil
		}
		lastErr = err
		if i+1 >= attempts {
			break
		}
		delay := m.notifyBackoff[i]
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-m.stopCh:
			timer.Stop()
			return errors.New("server shutting down")
		case <-timer.C:
		}
	}
	return lastErr
}

func (m *TransferManager) sendNotifyOnce(ctx context.Context, zone dns.Name, tgt store.NotifyTarget) error {
	transport := tgt.Transport
	if transport == "" {
		transport = "udp"
	}
	port := tgt.Port
	if port <= 0 {
		if transport == "dot" || transport == "doq" {
			port = 853
		} else {
			port = 53
		}
	}
	wire, reqID, tsigKey, reqMAC, err := m.buildNotifyWire(zone, tgt.TSIGKeyName)
	if err != nil {
		return err
	}
	reqCtx, cancel := context.WithTimeout(ctx, min(m.timeout, 10*time.Second))
	defer cancel()

	var respWire []byte
	if transport == "udp" {
		addr := net.JoinHostPort(tgt.Address, strconv.Itoa(port))
		var dialer net.Dialer
		conn, err := dialer.DialContext(reqCtx, "udp", addr)
		if err != nil {
			return err
		}
		defer func() { _ = conn.Close() }()
		if dl, ok := reqCtx.Deadline(); ok {
			_ = conn.SetDeadline(dl)
		}
		if _, err := conn.Write(wire); err != nil {
			return err
		}
		var rbuf [4096]byte
		n, err := conn.Read(rbuf[:])
		if err != nil {
			return err
		}
		respWire = rbuf[:n]
	} else {
		respWire, err = m.exchangeStreamSingle(reqCtx, tgt.Address, port, transport, "", "", wire)
		if err != nil {
			return err
		}
	}

	var resp dns.Message
	if err := resp.Unpack(respWire); err != nil {
		return fmt.Errorf("unpack NOTIFY response: %w", err)
	}
	if !resp.Header.Response || resp.Header.ID != reqID {
		return errors.New("NOTIFY response ID mismatch")
	}
	if tsigKey != nil {
		if _, err := tsigKey.VerifyResponse(respWire, reqMAC, m.now()); err != nil {
			return fmt.Errorf("NOTIFY response TSIG verify: %w", err)
		}
	}
	if resp.Header.RCode != dns.RCodeNoError {
		return fmt.Errorf("NOTIFY rejected with %s", resp.Header.RCode)
	}
	return nil
}

func (m *TransferManager) buildNotifyWire(zone dns.Name, tsigKeyName string) (wire []byte, id uint16, key *dns.TSIGKey, reqMAC []byte, err error) {
	id = randomDNSID()
	var buf [4096]byte
	var b dns.Builder
	b.Reset(buf[:], dns.Header{
		ID:            id,
		Opcode:        dns.OpcodeNotify,
		Authoritative: true,
	})
	if tsigKeyName != "" {
		k, ok := m.lookupTSIGByName(tsigKeyName)
		if !ok {
			return nil, 0, nil, nil, fmt.Errorf("TSIG key %q not found", tsigKeyName)
		}
		key = k
		if err := b.Reserve(k.ReserveLen()); err != nil {
			return nil, 0, nil, nil, err
		}
	}
	if err := b.AddQuestion(dns.Question{Name: zone, Type: dns.TypeSOA, Class: dns.ClassIN}); err != nil {
		return nil, 0, nil, nil, err
	}
	wire, err = b.Finish()
	if err != nil {
		return nil, 0, nil, nil, err
	}
	if key != nil {
		wire, reqMAC, err = key.SignRequest(wire, m.now())
		if err != nil {
			return nil, 0, nil, nil, err
		}
	}
	return append([]byte(nil), wire...), id, key, reqMAC, nil
}

func (m *TransferManager) lookupTSIGByName(name string) (*dns.TSIGKey, bool) {
	if m.keys == nil || strings.TrimSpace(name) == "" {
		return nil, false
	}
	dn, err := dns.ParseName(name)
	if err != nil {
		return nil, false
	}
	k, ok := m.keys.LookupTSIGKey(dn.Lower())
	if !ok || k.Key == nil {
		return nil, false
	}
	if !k.Expires.IsZero() && !m.now().Before(k.Expires) {
		return nil, false
	}
	return k.Key, true
}

func randomDNSID() uint16 {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint16(b[:])
}

// HandleNotify handles incoming RFC 1996 DNS NOTIFY messages for Secondary / SecondaryCatalog zones.
func (m *TransferManager) HandleNotify(_ context.Context, a *answer, q Query, key TSIGKey, hasKey bool) Reply {
	if m == nil || m.store == nil {
		return a.failEDE(dns.RCodeNotImp, dns.EDENotSupported)
	}
	if a.query.HasEDNS && a.query.EDNS.Version != 0 {
		return a.fail(dns.RCodeBadVers)
	}
	if !a.query.HasQuestion || a.query.Question.Class != dns.ClassIN || a.query.Question.Type != dns.TypeSOA {
		return a.fail(dns.RCodeFormErr)
	}
	zname := a.query.Question.Name.Lower()
	zi, ok := m.store.ZoneInfo(store.ZoneKey(zname))
	if !ok || !zi.Kind.IsSecondary() {
		return a.failEDE(dns.RCodeNotAuth, dns.EDENotAuthoritative)
	}
	var keyName dns.Name
	if hasKey && key.Key != nil {
		keyName = key.Key.Name()
	}
	if !matchNotifyACL(zi.Transfer, q.Source, keyName, hasKey && key.Key != nil) {
		return a.failEDE(dns.RCodeRefused, dns.EDEProhibited)
	}
	m.TriggerResync(zname)
	if err := a.begin(dns.RCodeNoError); err != nil {
		return a.fail(dns.RCodeServFail)
	}
	a.b.Header.Authoritative = true
	return a.finish()
}
