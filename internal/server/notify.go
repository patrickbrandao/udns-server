package server

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const maxParallelNotify = 8

type notifyViewKey struct {
	zone string
	view string
}

type notifyViewState struct {
	serial uint32
	newest store.Version
}

func allowTransferViews(cfg *store.ZoneTransferConfig) []string {
	if cfg == nil || len(cfg.AllowTransfer) == 0 {
		return nil
	}
	var views []string
	for _, rule := range cfg.AllowTransfer {
		if rule.View == "" || slices.Contains(views, rule.View) {
			continue
		}
		views = append(views, rule.View)
	}
	return views
}

func (m *TransferManager) transferViewStates(z dns.Name, cfg *store.ZoneTransferConfig) map[string]notifyViewState {
	viewNames := allowTransferViews(cfg)
	if len(viewNames) == 0 {
		return nil
	}
	_, servedViews := m.store.ZoneViews(z)
	if len(servedViews) == 0 {
		return nil
	}
	out := make(map[string]notifyViewState, len(viewNames))
	for _, vr := range servedViews {
		if !slices.Contains(viewNames, vr.Name) || vr.Zone == nil || isWithheld(vr.Zone) {
			continue
		}
		ser, ok := vr.Zone.SOASerial()
		if !ok {
			continue
		}
		var newest store.Version
		if vi, exists := m.store.ViewInfo(z, vr.Name); exists {
			newest = vi.Newest
		}
		out[vr.Name] = notifyViewState{serial: ser, newest: newest}
	}
	return out
}

func (m *TransferManager) watchStore(ctx context.Context) {
	sub := m.store.Subscribe()
	defer sub.Close()

	// Record initial serials so startup does not spam NOTIFY for unchanged zones.
	m.mu.Lock()
	for _, zi := range m.store.ZoneInfos() {
		if !zi.Kind.IsSecondary() {
			zKey := plainName(zi.Zone.Lower())
			m.lastNotified[zKey] = m.store.ZoneSerial(zi.Zone)
			if store.NormalizeZoneKind(zi.Kind) == store.ZoneKindPrimary {
				for vName, vSt := range m.transferViewStates(zi.Zone, zi.Transfer) {
					if m.lastNotifiedViews == nil {
						m.lastNotifiedViews = make(map[notifyViewKey]notifyViewState)
					}
					m.lastNotifiedViews[notifyViewKey{zone: zKey, view: vName}] = vSt
				}
			}
		}
	}
	m.mu.Unlock()

	for {
		select {
		case <-ctx.Done():
			return
		case <-sub.Ready():
			if ctx.Err() != nil {
				return
			}
			ch := sub.Take()
			if ch.Missed {
				m.scanAllZonesForChanges(ctx)
				continue
			}
			seenZones := make(map[dns.Name]struct{})
			for _, k := range ch.Keys {
				if k.Zone.IsRoot() {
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
	m.pruneStaleZones()
	for _, zi := range m.store.ZoneInfos() {
		if ctx.Err() != nil {
			return
		}
		m.onZoneChanged(ctx, zi.Zone)
	}
}

func (m *TransferManager) onZoneChanged(ctx context.Context, z dns.Name) {
	z = z.Lower()
	zKey := plainName(z)
	zi, ok := m.store.ZoneInfo(store.ZoneKey(z))
	if !ok {
		m.pruneZoneState(zKey, false, false)
		return
	}
	if zi.Disabled {
		if zi.Kind.IsSecondary() {
			m.cancelInFlightSecondary(z)
		} else {
			m.mu.Lock()
			if t, exists := m.notifyTimers[zKey]; exists {
				t.Stop()
				delete(m.notifyTimers, zKey)
			}
			m.mu.Unlock()
		}
		return
	}
	m.pruneZoneState(zKey, zi.Kind == store.ZoneKindSecondaryCatalog, !zi.Kind.IsSecondary())
	if zi.Kind.IsSecondary() {
		m.TriggerResync(z)
		return
	}
	if zi.Transfer == nil || (len(zi.Transfer.AlsoNotify) == 0 && !zi.Transfer.NotifyZoneNS) {
		return
	}
	serial := m.store.ZoneSerial(z)
	var viewStates map[string]notifyViewState
	if store.NormalizeZoneKind(zi.Kind) == store.ZoneKindPrimary {
		viewStates = m.transferViewStates(z, zi.Transfer)
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	changed := false
	if serial != m.lastNotified[zKey] {
		m.lastNotified[zKey] = serial
		changed = true
	}
	if len(viewStates) > 0 {
		if m.lastNotifiedViews == nil {
			m.lastNotifiedViews = make(map[notifyViewKey]notifyViewState)
		}
		for vName, vSt := range viewStates {
			vk := notifyViewKey{zone: zKey, view: vName}
			if prev, exists := m.lastNotifiedViews[vk]; !exists || prev != vSt {
				m.lastNotifiedViews[vk] = vSt
				changed = true
			}
		}
	}
	for vk := range m.lastNotifiedViews {
		if vk.zone == zKey {
			if _, keep := viewStates[vk.view]; !keep {
				delete(m.lastNotifiedViews, vk)
			}
		}
	}
	if !changed {
		m.mu.Unlock()
		return
	}
	if t, exists := m.notifyTimers[zKey]; exists {
		t.Stop()
	}
	debounce := m.notifyDebounce
	var timer *time.Timer
	timer = time.AfterFunc(debounce, func() {
		m.mu.Lock()
		if m.notifyTimers[zKey] == timer {
			delete(m.notifyTimers, zKey)
		}
		if m.closed {
			m.mu.Unlock()
			return
		}
		m.wg.Add(1)
		m.mu.Unlock()
		defer m.wg.Done()
		_, _ = m.NotifyZone(ctx, z)
	})
	m.notifyTimers[zKey] = timer
	m.mu.Unlock()
}

// NotifyZone sends RFC 1996 DNS NOTIFY messages to all configured targets for zone
// (also_notify plus optional zone NS records when notify_zone_ns is true).
func (m *TransferManager) NotifyZone(ctx context.Context, zone dns.Name) (int, error) {
	if m == nil || m.store == nil {
		return 0, errors.New("transfer manager not configured")
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return 0, errors.New("transfer manager closed")
	}
	m.wg.Add(1)
	m.mu.Unlock()
	defer m.wg.Done()

	ctx, cancel := m.cancelOnShutdown(ctx)
	defer cancel()
	zone = zone.Lower()
	zKey := plainName(zone)
	zi, ok := m.store.ZoneInfo(store.ZoneKey(zone))
	if !ok {
		m.pruneZoneState(zKey, false, false)
		return 0, store.ErrNotFound
	}
	if zi.Kind.IsSecondary() {
		m.pruneZoneState(zKey, zi.Kind == store.ZoneKindSecondaryCatalog, false)
		return 0, fmt.Errorf("zone %s is secondary; NOTIFY applies only to primary/catalog zones", zKey)
	}
	if zi.Disabled {
		return 0, fmt.Errorf("zone %s is disabled", zKey)
	}
	targets := m.collectNotifyTargets(zone, zi.Transfer)
	if len(targets) == 0 {
		m.mu.Lock()
		delete(m.notifyFailed, zKey)
		m.mu.Unlock()
		return 0, nil
	}
	var failed atomic.Int64
	sendOne := func(tgt store.NotifyTarget) {
		if err := m.sendNotifyWithRetry(ctx, zone, tgt); err != nil {
			failed.Add(1)
			m.recordNotifySent("error")
			if m.log != nil {
				m.log.Log(log.TypeService, log.LevelWarn, "DNS NOTIFY failed",
					log.String("zone", zKey),
					log.String("target", tgt.Address),
					log.Err(err))
			}
		} else {
			m.recordNotifySent("ok")
		}
	}
	if len(targets) == 1 {
		sendOne(targets[0])
	} else {
		sem := make(chan struct{}, min(len(targets), maxParallelNotify))
		var wg sync.WaitGroup
		for _, tgt := range targets {
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				failed.Add(1)
				m.recordNotifySent("error")
				continue
			}
			wg.Add(1)
			go func(tgt store.NotifyTarget) {
				defer wg.Done()
				defer func() { <-sem }()
				sendOne(tgt)
			}(tgt)
		}
		wg.Wait()
	}
	failCount := int(failed.Load())
	stillPrimary := false
	if cur, exists := m.store.ZoneInfo(store.ZoneKey(zone)); exists && !cur.Kind.IsSecondary() {
		stillPrimary = true
	}
	m.mu.Lock()
	if failCount > 0 && stillPrimary {
		m.notifyFailed[zKey] = failCount
	} else {
		delete(m.notifyFailed, zKey)
	}
	m.mu.Unlock()
	if failCount > 0 {
		return len(targets) - failCount, fmt.Errorf("%d of %d NOTIFY targets failed", failCount, len(targets))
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
	var mname dns.Name
	hasMName := false
	if soa, ok := zoneSOA(z); ok {
		mname = soa.MName.Lower()
		hasMName = true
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
						low := nsName.Lower()
						// RFC 1996 §3.1: exclude SOA.MNAME when notifying from zone NS records.
						if hasMName && low.Equal(mname) {
							continue
						}
						nsNames = append(nsNames, low)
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
		stop := context.AfterFunc(reqCtx, func() { _ = conn.Close() })
		defer stop()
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
		respWire, err = m.exchangeStreamSingle(reqCtx, tgt.Address, port, transport, "", "", wire, true)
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
		k, ok := m.lookupTransferTSIG(zone, dns.Name{}, tsigKeyName)
		if !ok {
			return nil, 0, nil, nil, errors.New("TSIG key unavailable for zone")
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

// tsigKeyAllowedForTransfer reports whether k may authenticate zone transfers (AXFR/IXFR/XoT/XoQ),
// EDNS EXPIRE, or DNS NOTIFY for zone (or, for a secondary member managed by a secondary_catalog,
// for ownerCatalog). ACME-only keys and granular DDNS keys with explicit Rules are strictly
// limited to scoped DNS UPDATE operations (specs/013, specs/019).
func tsigKeyAllowedForTransfer(k TSIGKey, zone, ownerCatalog dns.Name) bool {
	if k.Key == nil || k.ACMEOnly || len(k.Rules) > 0 || k.Zone.IsRoot() {
		return false
	}
	if k.Zone.Equal(zone) {
		return true
	}
	return !ownerCatalog.IsRoot() && k.Zone.Equal(ownerCatalog)
}

// ownerCatalogFor returns the validated secondary_catalog zone name managing zi, if zi is a
// catalog-managed secondary zone whose owning secondary_catalog still exists.
func (m *TransferManager) ownerCatalogFor(zi store.ZoneInfo) (dns.Name, bool) {
	if zi.Kind != store.ZoneKindSecondary || zi.Transfer == nil || zi.Transfer.OwnerCatalog == "" {
		return dns.Name{}, false
	}
	catName, err := dns.ParseName(zi.Transfer.OwnerCatalog)
	if err != nil || catName.IsRoot() {
		return dns.Name{}, false
	}
	catName = catName.Lower()
	if m != nil && m.store != nil {
		catInfo, ok := m.store.ZoneInfo(store.ZoneKey(catName))
		if !ok || catInfo.Kind != store.ZoneKindSecondaryCatalog {
			return dns.Name{}, false
		}
	}
	return catName, true
}

func (m *TransferManager) ownerCatalogForZone(zone dns.Name) (dns.Name, bool) {
	if m == nil || m.store == nil {
		return dns.Name{}, false
	}
	zi, ok := m.store.ZoneInfo(store.ZoneKey(zone.Lower()))
	if !ok {
		return dns.Name{}, false
	}
	return m.ownerCatalogFor(zi)
}

func (m *TransferManager) lookupTransferTSIG(zone, ownerCatalog dns.Name, name string) (*dns.TSIGKey, bool) {
	if m.keys == nil || strings.TrimSpace(name) == "" {
		return nil, false
	}
	dn, err := dns.ParseName(name)
	if err != nil {
		return nil, false
	}
	k, ok := m.keys.LookupTSIGKey(dn.Lower())
	if !ok || !tsigKeyAllowedForTransfer(k, zone, ownerCatalog) {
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
	if !ok || !zi.Kind.IsSecondary() || zi.Disabled {
		return a.failEDE(dns.RCodeNotAuth, dns.EDENotAuthoritative)
	}
	var keyName dns.Name
	if hasKey && key.Key != nil {
		ownerCat, _ := m.ownerCatalogFor(zi)
		if !tsigKeyAllowedForTransfer(key, zname, ownerCat) {
			return a.failEDE(dns.RCodeRefused, dns.EDEProhibited)
		}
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
