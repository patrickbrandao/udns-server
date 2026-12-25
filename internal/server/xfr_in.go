package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

type catalogParsedMember struct {
	uniqueID string
	zone     dns.Name
	group    string
}

// TriggerResync requests an immediate asynchronous refresh/resync for a Secondary zone.
func (m *TransferManager) TriggerResync(zone dns.Name) {
	if m == nil {
		return
	}
	z := zone.Lower()
	select {
	case m.resyncCh <- z:
	default:
	}
}

// ResyncNow performs a synchronous refresh/AXFR for a Secondary or SecondaryCatalog zone.
func (m *TransferManager) ResyncNow(ctx context.Context, zone dns.Name) error {
	if m == nil || m.store == nil {
		return errors.New("transfer manager not configured")
	}
	zone = zone.Lower()
	zi, ok := m.store.ZoneInfo(store.ZoneKey(zone))
	if !ok {
		return store.ErrNotFound
	}
	if !zi.Kind.IsSecondary() {
		return fmt.Errorf("zone %s is not a secondary zone", plainName(zone))
	}
	return m.syncSecondaryZone(ctx, zi, true)
}

func (m *TransferManager) runSecondaryLoop(ctx context.Context) {
	// Initial pass shortly after startup to pull any pending secondary zones.
	m.checkAllSecondaries(ctx)

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case z := <-m.resyncCh:
			zi, ok := m.store.ZoneInfo(store.ZoneKey(z))
			if ok && zi.Kind.IsSecondary() {
				m.launchSecondarySync(ctx, zi, false)
			}
		case <-ticker.C:
			m.checkAllSecondaries(ctx)
		}
	}
}

func (m *TransferManager) checkAllSecondaries(ctx context.Context) {
	now := m.now().UTC()
	for _, zi := range m.store.ZoneInfos() {
		if !zi.Kind.IsSecondary() {
			continue
		}
		st, found, err := m.store.SecondaryState(ctx, zi.Zone)
		if err != nil {
			continue
		}
		// Mark expired locally if ExpireAt has passed (specs/019).
		if found && st.State == "active" && !st.ExpireAt.IsZero() && !now.Before(st.ExpireAt) {
			st.State = "expired"
			st.LastError = "zone expired before refresh succeeded"
			_ = m.store.SaveSecondaryStateOnly(ctx, st)
		}
		due := !found || st.State == "pending" || st.NextRefresh.IsZero() || !now.Before(st.NextRefresh)
		if due {
			m.launchSecondarySync(ctx, zi, false)
		}
	}
}

func (m *TransferManager) launchSecondarySync(ctx context.Context, zi store.ZoneInfo, forceAXFR bool) {
	key := plainName(zi.Zone.Lower())
	m.mu.Lock()
	if m.inFlightSec[key] {
		m.resyncPending[key] = true
		m.mu.Unlock()
		return
	}
	m.inFlightSec[key] = true
	m.mu.Unlock()

	m.wg.Go(func() {
		defer func() {
			m.mu.Lock()
			delete(m.inFlightSec, key)
			rerun := m.resyncPending[key]
			if rerun {
				delete(m.resyncPending, key)
			}
			m.mu.Unlock()
			if rerun && ctx.Err() == nil {
				m.TriggerResync(zi.Zone)
			}
		}()
		_ = m.syncSecondaryZone(ctx, zi, forceAXFR)
	})
}

func (m *TransferManager) syncSecondaryZone(ctx context.Context, zi store.ZoneInfo, forceAXFR bool) error {
	if zi.Transfer == nil || len(zi.Transfer.Primaries) == 0 {
		return errors.New("no primaries configured for secondary zone")
	}
	select {
	case m.sem <- struct{}{}:
		defer func() { <-m.sem }()
	case <-ctx.Done():
		return ctx.Err()
	}

	zname := zi.Zone.Lower()
	curSt, hasCur, _ := m.store.SecondaryState(ctx, zname)
	curSets, _ := m.store.SecondaryRRsets(ctx, zname)
	now := m.now().UTC()
	var lastErr error

	for _, ep := range zi.Transfer.Primaries {
		proto := xfrEndpointProto(ep.Transport)
		if hasCur && curSt.State == "active" && curSt.Serial != 0 && !forceAXFR && len(curSets) > 0 {
			// 1. Check upstream SOA with EDNS EXPIRE (RFC 7314).
			upSOA, upExp, hasExp, err := m.queryUpstreamSOA(ctx, zname, ep)
			if err != nil {
				lastErr = err
				continue
			}
			if dns.SerialCompare(upSOA.Serial, curSt.Serial) <= 0 {
				// Already up to date! Refresh timers with [min, max] bounds + [90%, 100%] jitter.
				refreshDur := m.computeRefreshDelay(upSOA.Refresh, zi.Transfer)
				expireDur := m.computeExpireDuration(effectiveExpire(upSOA.Expire, upExp, hasExp), zi.Transfer)
				next := curSt
				next.Zone = zname
				next.State = "active"
				next.LastRefresh = now
				next.LastAttempt = now
				next.NextRefresh = now.Add(refreshDur)
				next.ExpireAt = now.Add(expireDur)
				next.LastError = ""
				if err := m.store.SaveSecondaryStateOnly(ctx, next); err != nil {
					return err
				}
				return nil
			}
			// 2. Upstream serial is newer -> consult IXFR negative cache before trying IXFR (F16, D-0063).
			useIXFR := !m.isIXFRFallbackCached(zname, ep, now)
			newSets, newSOA, xfrExp, hasXfrExp, wasIXFR, err := m.transferZoneFromPrimary(ctx, zname, ep, useIXFR, curSt.Serial, curSets)
			if err != nil && useIXFR && isIXFRRefusalErr(err) {
				// Primary refused IXFR with NOTIMP/FORMERR/REFUSED -> cache negative & fallback to AXFR now.
				m.recordIXFRNegativeCache(zname, ep, now)
				newSets, newSOA, xfrExp, hasXfrExp, wasIXFR, err = m.transferZoneFromPrimary(ctx, zname, ep, false, 0, nil)
				useIXFR = false
			}
			if err != nil {
				reqKind := "axfr"
				if useIXFR {
					reqKind = "ixfr"
				}
				m.recordXFRIn(proto, reqKind, "error")
				lastErr = err
				continue
			}
			xfrType := "axfr"
			if wasIXFR {
				xfrType = "ixfr"
				m.recordIXFRSuccess(zname, ep)
			} else if useIXFR {
				// Primary answered IXFR request with full AXFR: track consecutive fallbacks.
				m.recordIXFRAXFRFallback(zname, ep, now)
			}
			if !hasXfrExp && hasExp {
				xfrExp, hasXfrExp = upExp, true
			}
			if err := m.promoteSecondarySnapshot(ctx, zi, curSt, newSets, newSOA, xfrExp, hasXfrExp, proto, xfrType); err != nil {
				lastErr = err
				continue
			}
			return nil
		}

		// Initial or forced AXFR.
		newSets, newSOA, xfrExp, hasXfrExp, _, err := m.transferZoneFromPrimary(ctx, zname, ep, false, 0, nil)
		if err != nil {
			m.recordXFRIn(proto, "axfr", "error")
			lastErr = err
			continue
		}
		if err := m.promoteSecondarySnapshot(ctx, zi, curSt, newSets, newSOA, xfrExp, hasXfrExp, proto, "axfr"); err != nil {
			lastErr = err
			continue
		}
		return nil
	}

	// All primaries failed: update operational state with bounded+jittered Retry schedule & preserve valid snapshot unless expired.
	retrySec := uint32(60)
	if len(curSets) > 0 {
		if z, _ := dns.NewZone(zname, curSets); z != nil {
			if soa, ok := zoneSOA(z); ok && soa.Retry > 0 {
				retrySec = soa.Retry
			}
		}
	}
	failSt := curSt
	failSt.Zone = zname
	failSt.LastAttempt = now
	failSt.NextRefresh = now.Add(m.computeRetryDelay(retrySec, zi.Transfer))
	if lastErr != nil {
		failSt.LastError = lastErr.Error()
	}
	if failSt.State == "" {
		failSt.State = "error"
	} else if failSt.State == "active" && !failSt.ExpireAt.IsZero() && !now.Before(failSt.ExpireAt) {
		failSt.State = "expired"
	}
	if zi.Transfer != nil {
		failSt.OwnerCatalog = zi.Transfer.OwnerCatalog
		failSt.CatalogUID = zi.Transfer.CatalogUID
	}
	_ = m.store.SaveSecondaryStateOnly(ctx, failSt)
	return lastErr
}

func (m *TransferManager) promoteSecondarySnapshot(
	ctx context.Context,
	zi store.ZoneInfo,
	prevSt store.SecondaryState,
	sets []dns.RRset,
	soa dns.SOA,
	upExp uint32,
	hasUpExp bool,
	proto string,
	xfrType string,
) error {
	zname := zi.Zone.Lower()
	built, _ := dns.NewZone(zname, sets)
	if built == nil {
		m.recordXFRIn(proto, xfrType, "error")
		return fmt.Errorf("invalid transferred zone %s", plainName(zname))
	}

	// ZONEMD validation (RFC 8976, specs/019 RF-08).
	zonemdStatus := "disabled"
	mode := ""
	if zi.Transfer != nil {
		mode = zi.Transfer.ZoneMDValidation
	}
	if mode == "warn" || mode == "enforce" {
		if zerr := dns.VerifyZONEMD(built); zerr != nil {
			zonemdStatus = "invalid: " + zerr.Error()
			if m.log != nil {
				lvl := log.LevelWarn
				if mode == "enforce" {
					lvl = log.LevelError
				}
				m.log.Log(log.TypeService, lvl, "ZONEMD validation failed on secondary zone",
					log.String("zone", plainName(zname)),
					log.String("mode", mode),
					log.Err(zerr))
			}
			if mode == "enforce" {
				m.recordXFRIn(proto, xfrType, "zonemd_error")
				// Record error status without overwriting existing valid snapshot!
				errSt := prevSt
				errSt.Zone = zname
				errSt.LastAttempt = m.now().UTC()
				errSt.LastError = "ZONEMD validation failed: " + zerr.Error()
				errSt.ZoneMDStatus = zonemdStatus
				if errSt.State == "" {
					errSt.State = "error"
				}
				_ = m.store.SaveSecondaryStateOnly(ctx, errSt)
				return fmt.Errorf("ZONEMD validation failed: %w", zerr)
			}
		} else {
			zonemdStatus = "valid"
		}
	}

	now := m.now().UTC()
	refreshDur := m.computeRefreshDelay(soa.Refresh, zi.Transfer)
	expireDur := m.computeExpireDuration(effectiveExpire(soa.Expire, upExp, hasUpExp), zi.Transfer)
	nextSt := store.SecondaryState{
		Zone:         zname,
		Serial:       soa.Serial,
		State:        "active",
		LastRefresh:  now,
		LastAttempt:  now,
		NextRefresh:  now.Add(refreshDur),
		ExpireAt:     now.Add(expireDur),
		LastError:    "",
		ZoneMDStatus: zonemdStatus,
	}
	if zi.Transfer != nil {
		nextSt.OwnerCatalog = zi.Transfer.OwnerCatalog
		nextSt.CatalogUID = zi.Transfer.CatalogUID
	}
	if err := m.store.SaveSecondaryZone(ctx, nextSt, sets); err != nil {
		m.recordXFRIn(proto, xfrType, "error")
		return err
	}
	m.recordXFRIn(proto, xfrType, "ok")

	if zi.Kind == store.ZoneKindSecondaryCatalog {
		m.reconcileCatalog(ctx, zname, zi, sets)
	}
	return nil
}

func effectiveExpire(soaExpire, upstreamExpire uint32, hasUpstreamExpire bool) uint32 {
	if hasUpstreamExpire && upstreamExpire < soaExpire {
		return upstreamExpire
	}
	return soaExpire
}

func clampSOASeconds(soaVal uint32, zoneMin, zoneMax, globalMin, globalMax int) int {
	lo := globalMin
	if zoneMin > 0 {
		lo = zoneMin
	}
	hi := globalMax
	if zoneMax > 0 {
		hi = zoneMax
	}
	if lo > 0 && hi > 0 && lo > hi {
		hi = lo
	}
	v := int(soaVal)
	if lo > 0 && v < lo {
		v = lo
	}
	if hi > 0 && v > hi {
		v = hi
	}
	return v
}

// applySOAJitter scales d uniformly into [90%, 100%] to avoid thundering herd (specs/019, F16, D-0063).
func applySOAJitter(d time.Duration, randFloat func() float64) time.Duration {
	if d <= 0 {
		return 0
	}
	r := 1.0
	if randFloat != nil {
		r = randFloat()
		if r < 0 {
			r = 0
		} else if r >= 1 {
			r = 0.999999
		}
	}
	factor := 0.90 + 0.10*r
	return time.Duration(float64(d) * factor)
}

func (m *TransferManager) computeRefreshDelay(soaRefresh uint32, cfg *store.ZoneTransferConfig) time.Duration {
	zMin, zMax := 0, 0
	if cfg != nil {
		zMin = max(cfg.MinRefresh, cfg.MinimumRefresh)
		zMax = cfg.MaxRefresh
	}
	gMin := m.minRefreshSec
	if gMin <= 0 {
		gMin = defaultMinimumRefresh
	}
	sec := clampSOASeconds(soaRefresh, zMin, zMax, gMin, m.maxRefreshSec)
	return applySOAJitter(time.Duration(sec)*time.Second, m.randFloat)
}

func (m *TransferManager) computeRetryDelay(soaRetry uint32, cfg *store.ZoneTransferConfig) time.Duration {
	zMin, zMax := 0, 0
	if cfg != nil {
		zMin = cfg.MinRetry
		zMax = cfg.MaxRetry
	}
	sec := clampSOASeconds(soaRetry, zMin, zMax, m.minRetrySec, m.maxRetrySec)
	return applySOAJitter(time.Duration(sec)*time.Second, m.randFloat)
}

func (m *TransferManager) computeExpireDuration(soaExpire uint32, cfg *store.ZoneTransferConfig) time.Duration {
	zMin, zMax := 0, 0
	if cfg != nil {
		zMin = cfg.MinExpire
		zMax = cfg.MaxExpire
	}
	sec := clampSOASeconds(soaExpire, zMin, zMax, m.minExpireSec, m.maxExpireSec)
	return time.Duration(sec) * time.Second
}

func makeIXFRNegKey(zone dns.Name, ep store.PrimaryEndpoint) ixfrNegKey {
	tr := ep.Transport
	if tr == "" {
		tr = "tcp"
	}
	port := ep.Port
	if port <= 0 {
		if tr == "dot" || tr == "doq" {
			port = 853
		} else {
			port = 53
		}
	}
	return ixfrNegKey{
		zone:    plainName(zone.Lower()),
		primary: net.JoinHostPort(ep.Address, strconv.Itoa(port)) + "/" + tr,
	}
}

func (m *TransferManager) isIXFRFallbackCached(zone dns.Name, ep store.PrimaryEndpoint, now time.Time) bool {
	if m.ixfrFallbackTTL <= 0 {
		return false
	}
	k := makeIXFRNegKey(zone, ep)
	m.mu.Lock()
	defer m.mu.Unlock()
	exp, ok := m.ixfrNegCache[k]
	if !ok {
		return false
	}
	if !now.Before(exp) {
		delete(m.ixfrNegCache, k)
		return false
	}
	return true
}

// IXFRFallbackCached reports whether (zone, ep) is currently in the IXFR->AXFR negative cache.
func (m *TransferManager) IXFRFallbackCached(zone dns.Name, ep store.PrimaryEndpoint) bool {
	if m == nil {
		return false
	}
	return m.isIXFRFallbackCached(zone, ep, m.now().UTC())
}

func (m *TransferManager) recordIXFRNegativeCache(zone dns.Name, ep store.PrimaryEndpoint, now time.Time) {
	if m.ixfrFallbackTTL <= 0 {
		return
	}
	k := makeIXFRNegKey(zone, ep)
	m.mu.Lock()
	m.ixfrNegCache[k] = now.Add(m.ixfrFallbackTTL)
	delete(m.ixfrAxfrFallbacks, k)
	m.mu.Unlock()
}

func (m *TransferManager) recordIXFRAXFRFallback(zone dns.Name, ep store.PrimaryEndpoint, now time.Time) {
	if m.ixfrFallbackTTL <= 0 {
		return
	}
	k := makeIXFRNegKey(zone, ep)
	m.mu.Lock()
	m.ixfrAxfrFallbacks[k]++
	if m.ixfrAxfrFallbacks[k] >= 2 {
		m.ixfrNegCache[k] = now.Add(m.ixfrFallbackTTL)
		delete(m.ixfrAxfrFallbacks, k)
	}
	m.mu.Unlock()
}

func (m *TransferManager) recordIXFRSuccess(zone dns.Name, ep store.PrimaryEndpoint) {
	k := makeIXFRNegKey(zone, ep)
	m.mu.Lock()
	delete(m.ixfrNegCache, k)
	delete(m.ixfrAxfrFallbacks, k)
	m.mu.Unlock()
}

type xfrRCodeError struct {
	rcode dns.RCode
}

func (e xfrRCodeError) Error() string {
	return fmt.Sprintf("transfer refused/failed with %s", e.rcode)
}

func isIXFRRefusalErr(err error) bool {
	var re xfrRCodeError
	if errors.As(err, &re) {
		return re.rcode == dns.RCodeNotImp || re.rcode == dns.RCodeFormErr || re.rcode == dns.RCodeRefused
	}
	return false
}

func xfrEndpointProto(tr string) string {
	switch tr {
	case "dot":
		return "xot"
	case "doq":
		return "xoq"
	default:
		return "tcp"
	}
}

func (m *TransferManager) queryUpstreamSOA(ctx context.Context, zone dns.Name, ep store.PrimaryEndpoint) (soa dns.SOA, expireSec uint32, hasExpire bool, err error) {
	id := randomDNSID()
	var buf [4096]byte
	var b dns.Builder
	b.Reset(buf[:], dns.Header{ID: id, Opcode: dns.OpcodeQuery})
	var expOpt [4]byte
	expWire := dns.AppendExpireWire(expOpt[:0], false, 0)
	if err := b.SetEDNS(dns.EDNS{UDPSize: MaxUDPSize, Options: expWire}); err != nil {
		return dns.SOA{}, 0, false, err
	}
	var key *dns.TSIGKey
	if ep.TSIGKeyName != "" {
		k, ok := m.lookupTSIGByName(ep.TSIGKeyName)
		if !ok {
			return dns.SOA{}, 0, false, fmt.Errorf("TSIG key %q not found", ep.TSIGKeyName)
		}
		key = k
		if err := b.Reserve(k.ReserveLen()); err != nil {
			return dns.SOA{}, 0, false, err
		}
	}
	if err := b.AddQuestion(dns.Question{Name: zone, Type: dns.TypeSOA, Class: dns.ClassIN}); err != nil {
		return dns.SOA{}, 0, false, err
	}
	wire, err := b.Finish()
	if err != nil {
		return dns.SOA{}, 0, false, err
	}
	var reqMAC []byte
	if key != nil {
		wire, reqMAC, err = key.SignRequest(wire, m.now())
		if err != nil {
			return dns.SOA{}, 0, false, err
		}
	}
	reqCtx, cancel := context.WithTimeout(ctx, m.timeout)
	defer cancel()
	respWire, err := m.exchangeStreamSingle(reqCtx, ep.Address, ep.Port, ep.Transport, ep.SNI, ep.CertSHA256, wire)
	if err != nil {
		return dns.SOA{}, 0, false, err
	}
	var resp dns.Message
	if err := resp.Unpack(respWire); err != nil {
		return dns.SOA{}, 0, false, err
	}
	if !resp.Header.Response || resp.Header.ID != id {
		return dns.SOA{}, 0, false, errors.New("SOA response ID mismatch")
	}
	if key != nil {
		if _, err := key.VerifyResponse(respWire, reqMAC, m.now()); err != nil {
			return dns.SOA{}, 0, false, fmt.Errorf("SOA TSIG verify: %w", err)
		}
	}
	if resp.Header.RCode != dns.RCodeNoError {
		return dns.SOA{}, 0, false, fmt.Errorf("SOA query returned %s", resp.Header.RCode)
	}
	if resp.HasEDNS {
		if expVal, hv, ok, eerr := resp.EDNS.Options.FirstExpire(); eerr == nil && ok && hv {
			expireSec = expVal
			hasExpire = true
		}
	}
	for r := range resp.Records(dns.SectionAnswer) {
		if r.Type == dns.TypeSOA && r.Name.Equal(zone) {
			s, err := dns.ReadSOA(r.Data)
			if err != nil {
				return dns.SOA{}, 0, false, err
			}
			return s, expireSec, hasExpire, nil
		}
	}
	return dns.SOA{}, 0, false, errors.New("SOA response contained no SOA record")
}

func (m *TransferManager) transferZoneFromPrimary(
	ctx context.Context,
	zone dns.Name,
	ep store.PrimaryEndpoint,
	wantIXFR bool,
	currentSerial uint32,
	currentSets []dns.RRset,
) (sets []dns.RRset, soa dns.SOA, expireSec uint32, hasExpire bool, wasIXFR bool, err error) {
	id := randomDNSID()
	var buf [4096]byte
	var b dns.Builder
	b.Reset(buf[:], dns.Header{ID: id, Opcode: dns.OpcodeQuery})
	var expOpt [4]byte
	expWire := dns.AppendExpireWire(expOpt[:0], false, 0)
	if err := b.SetEDNS(dns.EDNS{UDPSize: MaxUDPSize, Options: expWire}); err != nil {
		return nil, dns.SOA{}, 0, false, false, err
	}
	var key *dns.TSIGKey
	if ep.TSIGKeyName != "" {
		k, ok := m.lookupTSIGByName(ep.TSIGKeyName)
		if !ok {
			return nil, dns.SOA{}, 0, false, false, fmt.Errorf("TSIG key %q not found", ep.TSIGKeyName)
		}
		key = k
		if err := b.Reserve(k.ReserveLen()); err != nil {
			return nil, dns.SOA{}, 0, false, false, err
		}
	}
	qtype := dns.TypeAXFR
	if wantIXFR {
		qtype = dns.TypeIXFR
	}
	if err := b.AddQuestion(dns.Question{Name: zone, Type: qtype, Class: dns.ClassIN}); err != nil {
		return nil, dns.SOA{}, 0, false, false, err
	}
	if wantIXFR {
		var curSOARec dns.Record
		for _, s := range currentSets {
			if s.Type == dns.TypeSOA && s.Name.Equal(zone) {
				for r := range s.Records() {
					curSOARec = r
				}
			}
		}
		if len(curSOARec.Data) > 0 {
			if err := b.AddRecord(dns.SectionAuthority, curSOARec); err != nil {
				return nil, dns.SOA{}, 0, false, false, err
			}
		}
	}
	wire, err := b.Finish()
	if err != nil {
		return nil, dns.SOA{}, 0, false, false, err
	}
	var lastMAC []byte
	if key != nil {
		wire, lastMAC, err = key.SignRequest(wire, m.now())
		if err != nil {
			return nil, dns.SOA{}, 0, false, false, err
		}
	}

	reqCtx, cancel := context.WithTimeout(ctx, m.timeout)
	defer cancel()
	var readFrame func() ([]byte, error)
	var closeFn func()
	if ep.Transport == "dot" && m.xotPool != nil {
		var exch *xotExchange
		exch, err = m.xotPool.startExchange(reqCtx, ep.Address, ep.Port, ep.SNI, ep.CertSHA256, wire)
		if err != nil {
			return nil, dns.SOA{}, 0, false, false, err
		}
		id = exch.id
		readFrame = func() ([]byte, error) { return exch.nextFrame(reqCtx) }
		closeFn = exch.close
	} else {
		var rw io.ReadWriter
		rw, closeFn, err = m.dialDNSStream(reqCtx, ep.Address, ep.Port, ep.Transport, ep.SNI, ep.CertSHA256)
		if err != nil {
			return nil, dns.SOA{}, 0, false, false, err
		}
		if err := writeFramedDNS(rw, wire); err != nil {
			closeFn()
			return nil, dns.SOA{}, 0, false, false, err
		}
		if cw, ok := rw.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		readFrame = func() ([]byte, error) { return readFramedDNS(rw) }
	}
	defer closeFn()

	var allRecords []dns.Record
	var totalBytes int64
	var firstSOA dns.SOA
	hasFirstSOA := false
	soaCount := 0
	msgCount := 0
	unsignedRun := 0

	for {
		msgBytes, err := readFrame()
		if err != nil {
			if errors.Is(err, io.EOF) && hasFirstSOA && soaCount >= 2 {
				break
			}
			return nil, dns.SOA{}, 0, false, false, err
		}
		totalBytes += int64(len(msgBytes))
		if totalBytes > m.maxZoneSize {
			return nil, dns.SOA{}, 0, false, false, fmt.Errorf("transfer exceeded transfer.max_zone_size (%d bytes)", m.maxZoneSize)
		}
		var resp dns.Message
		if err := resp.Unpack(msgBytes); err != nil {
			return nil, dns.SOA{}, 0, false, false, err
		}
		if !resp.Header.Response || resp.Header.ID != id {
			return nil, dns.SOA{}, 0, false, false, errors.New("transfer response ID mismatch")
		}
		if key != nil {
			if resp.HasTSIG() {
				lastMAC, err = key.VerifyResponse(msgBytes, lastMAC, m.now())
				if err != nil {
					return nil, dns.SOA{}, 0, false, false, fmt.Errorf("transfer TSIG verify: %w", err)
				}
				unsignedRun = 0
			} else {
				unsignedRun++
				if msgCount == 0 || unsignedRun >= 100 {
					return nil, dns.SOA{}, 0, false, false, errors.New("transfer missing required TSIG signature")
				}
			}
		}
		if resp.Header.RCode != dns.RCodeNoError {
			return nil, dns.SOA{}, 0, false, false, xfrRCodeError{rcode: resp.Header.RCode}
		}
		if msgCount == 0 && resp.HasEDNS {
			if expVal, hv, ok, eerr := resp.EDNS.Options.FirstExpire(); eerr == nil && ok && hv {
				expireSec = expVal
				hasExpire = true
			}
		}
		for r := range resp.Records(dns.SectionAnswer) {
			recCopy := dns.Record{
				Name:  r.Name.Lower(),
				Type:  r.Type,
				Class: r.Class,
				TTL:   r.TTL,
				Data:  bytes.Clone(r.Data),
			}
			allRecords = append(allRecords, recCopy)
			if r.Type == dns.TypeSOA && r.Name.Equal(zone) {
				s, serr := dns.ReadSOA(r.Data)
				if serr != nil {
					return nil, dns.SOA{}, 0, false, false, serr
				}
				if !hasFirstSOA {
					firstSOA = s
					hasFirstSOA = true
				}
				soaCount++
			}
		}
		msgCount++
		// Single SOA IXFR reply means up-to-date.
		if wantIXFR && len(allRecords) == 1 && soaCount == 1 && dns.SerialCompare(firstSOA.Serial, currentSerial) <= 0 {
			if key != nil && unsignedRun > 0 {
				return nil, dns.SOA{}, 0, false, false, errors.New("last transfer message missing TSIG")
			}
			return currentSets, firstSOA, expireSec, hasExpire, true, nil
		}
		// Detect end of transfer: last record is SOA matching firstSOA.Serial (and we have at least 2 SOAs).
		if hasFirstSOA && soaCount >= 2 {
			last := allRecords[len(allRecords)-1]
			if last.Type == dns.TypeSOA && last.Name.Equal(zone) {
				if ls, serr := dns.ReadSOA(last.Data); serr == nil && ls.Serial == firstSOA.Serial {
					// For AXFR: 2 SOAs. For IXFR: 1st SOA = new, 2nd SOA = old (< new), ... last SOA = new!
					// If soaCount == 2 and there are non-SOA records or AXFR, or if soaCount >= 4 (IXFR), we're done!
					isIXFRSeq := wantIXFR && len(allRecords) >= 2 && allRecords[1].Type == dns.TypeSOA && allRecords[1].Name.Equal(zone)
					if !isIXFRSeq || soaCount >= 4 {
						if key != nil && unsignedRun > 0 {
							return nil, dns.SOA{}, 0, false, false, errors.New("last transfer message missing TSIG")
						}
						break
					}
				}
			}
		}
	}

	if !hasFirstSOA || soaCount < 2 {
		return nil, dns.SOA{}, 0, false, false, errors.New("incomplete zone transfer (missing closing SOA)")
	}

	// Determine whether the response is IXFR diff format (second record is old SOA != firstSOA.Serial)
	// or AXFR full zone format (RFC 1995 §2).
	if wantIXFR && len(allRecords) >= 4 && allRecords[1].Type == dns.TypeSOA && allRecords[1].Name.Equal(zone) {
		if secSOA, serr := dns.ReadSOA(allRecords[1].Data); serr == nil && secSOA.Serial != firstSOA.Serial {
			applied, err := applyIXFRStream(zone, currentSets, allRecords)
			if err != nil {
				return nil, dns.SOA{}, 0, false, false, err
			}
			return applied, firstSOA, expireSec, hasExpire, true, nil
		}
	}

	// AXFR format: strip trailing closing SOA and group into RRsets.
	sets, err = groupRecordsToRRsets(allRecords[:len(allRecords)-1])
	if err != nil {
		return nil, dns.SOA{}, 0, false, false, err
	}
	return sets, firstSOA, expireSec, hasExpire, false, nil
}

func applyIXFRStream(zone dns.Name, currentSets []dns.RRset, stream []dns.Record) ([]dns.RRset, error) {
	// stream = [SOA_new, (SOA_old, removed..., SOA_mid, added...)..., SOA_new]
	if len(stream) < 4 {
		return nil, errors.New("malformed IXFR stream")
	}
	type rkey struct {
		name dns.Name
		typ  dns.Type
	}
	type entry struct {
		ttl  uint32
		recs [][]byte
	}
	state := make(map[rkey]*entry, len(currentSets))
	for _, s := range currentSets {
		k := rkey{name: s.Name.Lower(), typ: s.Type}
		e := &entry{ttl: s.TTL}
		for r := range s.Records() {
			e.recs = append(e.recs, bytes.Clone(r.Data))
		}
		state[k] = e
	}

	inner := stream[1 : len(stream)-1]
	i := 0
	for i < len(inner) {
		if inner[i].Type != dns.TypeSOA || !inner[i].Name.Equal(zone) {
			return nil, errors.New("IXFR sequence missing deletion SOA")
		}
		i++ // skip old SOA
		// Deletions until next SOA
		for i < len(inner) && (inner[i].Type != dns.TypeSOA || !inner[i].Name.Equal(zone)) {
			r := inner[i]
			k := rkey{name: r.Name.Lower(), typ: r.Type}
			if e, ok := state[k]; ok {
				canonDel := dns.AppendCanonicalData(nil, r.Type, r.Data)
				kept := e.recs[:0]
				removed := false
				for _, d := range e.recs {
					if !removed && bytes.Equal(dns.AppendCanonicalData(nil, r.Type, d), canonDel) {
						removed = true
						continue
					}
					kept = append(kept, d)
				}
				if len(kept) == 0 {
					delete(state, k)
				} else {
					e.recs = kept
				}
			}
			i++
		}
		if i >= len(inner) || inner[i].Type != dns.TypeSOA || !inner[i].Name.Equal(zone) {
			return nil, errors.New("IXFR sequence missing addition SOA")
		}
		// Update SOA to addition SOA
		addSOA := inner[i]
		state[rkey{name: zone.Lower(), typ: dns.TypeSOA}] = &entry{ttl: addSOA.TTL, recs: [][]byte{bytes.Clone(addSOA.Data)}}
		i++
		// Additions until next SOA (or end of inner)
		for i < len(inner) && (inner[i].Type != dns.TypeSOA || !inner[i].Name.Equal(zone)) {
			r := inner[i]
			k := rkey{name: r.Name.Lower(), typ: r.Type}
			e, ok := state[k]
			if !ok {
				e = &entry{ttl: r.TTL}
				state[k] = e
			}
			e.ttl = r.TTL
			canonAdd := dns.AppendCanonicalData(nil, r.Type, r.Data)
			dup := false
			for _, d := range e.recs {
				if bytes.Equal(dns.AppendCanonicalData(nil, r.Type, d), canonAdd) {
					dup = true
					break
				}
			}
			if !dup {
				e.recs = append(e.recs, bytes.Clone(r.Data))
			}
			i++
		}
	}
	// Ensure final SOA matches stream[0].
	state[rkey{name: zone.Lower(), typ: dns.TypeSOA}] = &entry{ttl: stream[0].TTL, recs: [][]byte{bytes.Clone(stream[0].Data)}}

	out := make([]dns.RRset, 0, len(state))
	for k, e := range state {
		rrs, err := dns.NewRRset(k.name, k.typ, e.ttl, e.recs)
		if err != nil {
			return nil, err
		}
		out = append(out, rrs)
	}
	return out, nil
}

func groupRecordsToRRsets(records []dns.Record) ([]dns.RRset, error) {
	type rkey struct {
		name dns.Name
		typ  dns.Type
	}
	type grp struct {
		ttl  uint32
		data [][]byte
	}
	m := make(map[rkey]*grp, len(records))
	var order []rkey
	for _, r := range records {
		if r.Type == dns.TypeOPT || r.Type == dns.TypeTSIG {
			continue
		}
		k := rkey{name: r.Name.Lower(), typ: r.Type}
		g, ok := m[k]
		if !ok {
			g = &grp{ttl: r.TTL}
			m[k] = g
			order = append(order, k)
		}
		g.data = append(g.data, r.Data)
	}
	out := make([]dns.RRset, 0, len(order))
	for _, k := range order {
		g := m[k]
		rrs, err := dns.NewRRset(k.name, k.typ, g.ttl, g.data)
		if err != nil {
			return nil, err
		}
		out = append(out, rrs)
	}
	return out, nil
}

func (m *TransferManager) dialDNSStream(
	ctx context.Context,
	address string,
	port int,
	transport string,
	sni string,
	certSHA256 string,
) (io.ReadWriter, func(), error) {
	if transport == "" {
		transport = "tcp"
	}
	if port <= 0 {
		if transport == "dot" || transport == "doq" {
			port = 853
		} else {
			port = 53
		}
	}
	hostPort := net.JoinHostPort(address, strconv.Itoa(port))

	switch transport {
	case "tcp":
		var d net.Dialer
		conn, err := d.DialContext(ctx, "tcp", hostPort)
		if err != nil {
			return nil, nil, err
		}
		if dl, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(dl)
		}
		return conn, func() { _ = conn.Close() }, nil

	case "dot":
		tlsCfg := m.buildClientTLSConfig(address, sni, certSHA256, []string{"dot"}, tls.VersionTLS12)
		d := tls.Dialer{Config: tlsCfg}
		conn, err := d.DialContext(ctx, "tcp", hostPort)
		if err != nil {
			return nil, nil, err
		}
		if dl, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(dl)
		}
		return conn, func() { _ = conn.Close() }, nil

	case "doq":
		tlsCfg := m.buildClientTLSConfig(address, sni, certSHA256, []string{"doq"}, tls.VersionTLS13)
		qconn, err := quic.DialAddr(ctx, hostPort, tlsCfg, &quic.Config{
			HandshakeIdleTimeout: 5 * time.Second,
			MaxIdleTimeout:       30 * time.Second,
		})
		if err != nil {
			return nil, nil, err
		}
		stream, err := qconn.OpenStreamSync(ctx)
		if err != nil {
			_ = qconn.CloseWithError(DoQInternalError, "open stream failed")
			return nil, nil, err
		}
		if dl, ok := ctx.Deadline(); ok {
			_ = stream.SetDeadline(dl)
		}
		return &quicStreamRW{Stream: stream}, func() {
			_ = stream.Close()
			_ = qconn.CloseWithError(DoQNoError, "")
		}, nil

	default:
		return nil, nil, fmt.Errorf("unsupported transfer transport %q", transport)
	}
}

type quicStreamRW struct {
	*quic.Stream
}

func (q *quicStreamRW) CloseWrite() error {
	return q.Close()
}

func (m *TransferManager) buildClientTLSConfig(address, sni, certSHA256 string, nextProtos []string, minVer uint16) *tls.Config {
	var cfg *tls.Config
	if m.dialTLSConfig != nil {
		cfg = m.dialTLSConfig.Clone()
	} else {
		cfg = &tls.Config{MinVersion: minVer}
	}
	if cfg.MinVersion < minVer {
		cfg.MinVersion = minVer
	}
	cfg.NextProtos = nextProtos
	if sni != "" {
		cfg.ServerName = sni
	} else if cfg.ServerName == "" {
		cfg.ServerName = address
	}
	pin := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(certSHA256, ":", "")))
	if pin != "" {
		// Pinning explicit leaf SHA-256 fingerprint per specs/019 (D-0062).
		cfg.InsecureSkipVerify = true // #nosec G402 -- verified explicitly against cert_sha256 pin below
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("peer presented no TLS certificate")
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if hex.EncodeToString(sum[:]) != pin {
				return errors.New("peer TLS certificate SHA-256 pin mismatch")
			}
			return nil
		}
	}
	return cfg
}

func (m *TransferManager) exchangeStreamSingle(
	ctx context.Context,
	address string,
	port int,
	transport string,
	sni string,
	certSHA256 string,
	reqWire []byte,
) ([]byte, error) {
	if transport == "dot" && m.xotPool != nil {
		exch, err := m.xotPool.startExchange(ctx, address, port, sni, certSHA256, reqWire)
		if err != nil {
			return nil, err
		}
		defer exch.close()
		return exch.nextFrame(ctx)
	}
	rw, closeFn, err := m.dialDNSStream(ctx, address, port, transport, sni, certSHA256)
	if err != nil {
		return nil, err
	}
	defer closeFn()
	if err := writeFramedDNS(rw, reqWire); err != nil {
		return nil, err
	}
	if cw, ok := rw.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	return readFramedDNS(rw)
}

// reconcileCatalog applies RFC 9432 v2 Catalog Zone Consumer rules to a SecondaryCatalog zone (specs/019 RF-09).
func (m *TransferManager) reconcileCatalog(ctx context.Context, catZone dns.Name, catInfo store.ZoneInfo, sets []dns.RRset) {
	catZone = catZone.Lower()
	catKey := plainName(catZone)

	// 1. Validate version.<cat> TXT == "2" (RFC 9432 §5.1).
	verName, err := dns.ParseRelativeName("version", catZone)
	if err != nil {
		return
	}
	verOK := false
	for _, s := range sets {
		if s.Type == dns.TypeTXT && s.Name.Equal(verName) && s.Len() == 1 {
			for r := range s.Records() {
				if len(r.Data) == 2 && r.Data[0] == 1 && r.Data[1] == '2' {
					verOK = true
				}
			}
		}
	}
	if !verOK {
		if m.log != nil {
			m.log.Log(log.TypeService, log.LevelError, "catalog zone rejected: missing or unsupported RFC 9432 version (must be \"2\")",
				log.String("catalog", catKey))
		}
		return
	}

	// 2. Parse optional coo.<cat> PTR and <uid>.zones.<cat> PTR + group.<uid>.zones.<cat> TXT.
	cooName, _ := dns.ParseRelativeName("coo", catZone)
	zonesSuffix, _ := dns.ParseRelativeName("zones", catZone)
	zonesSuffixStr := "." + zonesSuffix.Lower().String()

	var cooTarget dns.Name
	groups := make(map[string]string)
	desired := make(map[dns.Name]catalogParsedMember)
	seenUID := make(map[string]bool)

	for _, s := range sets {
		lowName := s.Name.Lower().String()
		if s.Type == dns.TypePTR && s.Name.Equal(cooName) && s.Len() == 1 {
			for r := range s.Records() {
				if n, nerr := dns.ParseWireName(r.Data); nerr == nil {
					cooTarget = n.Lower()
				}
			}
			continue
		}
		if s.Type == dns.TypeTXT && strings.HasPrefix(lowName, "group.") && strings.HasSuffix(lowName, zonesSuffixStr) {
			uid := strings.TrimSuffix(strings.TrimPrefix(lowName, "group."), zonesSuffixStr)
			if uid != "" && !strings.Contains(uid, ".") {
				for r := range s.Records() {
					if len(r.Data) >= 1 && int(r.Data[0])+1 <= len(r.Data) {
						groups[uid] = string(r.Data[1 : 1+int(r.Data[0])])
						break
					}
				}
			}
		}
	}
	for _, s := range sets {
		lowName := s.Name.Lower().String()
		if s.Type != dns.TypePTR || !strings.HasSuffix(lowName, zonesSuffixStr) {
			continue
		}
		uid := strings.TrimSuffix(lowName, zonesSuffixStr)
		// Only single-label <unique-id>.zones.<cat> (ignore *.ext.* or nested sublabels).
		if uid == "" || strings.Contains(uid, ".") || seenUID[uid] || s.Len() != 1 {
			continue
		}
		for r := range s.Records() {
			memberName, nerr := dns.ParseWireName(r.Data)
			if nerr != nil || memberName.IsRoot() {
				continue
			}
			memberName = memberName.Lower()
			if _, dup := desired[memberName]; dup {
				continue
			}
			seenUID[uid] = true
			desired[memberName] = catalogParsedMember{
				uniqueID: uid,
				zone:     memberName,
				group:    groups[uid],
			}
		}
	}

	m.mu.Lock()
	m.catalogMembers[catKey] = len(desired)
	if !cooTarget.IsRoot() && cooTarget.String() != "" {
		m.catalogCOO[catKey] = cooTarget
	} else {
		delete(m.catalogCOO, catKey)
	}
	m.catalogList[catKey] = desired
	m.mu.Unlock()

	// 3. Reconcile member secondary zones.
	for memberZone, mem := range desired {
		memberCfg := buildMemberTransferConfig(catInfo.Transfer, catKey, mem.uniqueID, mem.group)
		existing, exists := m.store.ZoneInfo(store.ZoneKey(memberZone))
		if exists {
			if !existing.Kind.IsSecondary() {
				// NEVER overwrite a local Primary or Catalog zone (specs/019 RF-09).
				if m.log != nil {
					m.log.Log(log.TypeService, log.LevelWarn, "catalog member ignored: local primary/catalog zone already exists",
						log.String("catalog", catKey),
						log.String("zone", plainName(memberZone)))
				}
				continue
			}
			owner := ""
			oldUID := ""
			if existing.Transfer != nil {
				owner = existing.Transfer.OwnerCatalog
				oldUID = existing.Transfer.CatalogUID
			}
			if owner != "" && owner != catKey {
				// Check Change of Ownership (RFC 9432 §5.5): does previous owner publish coo -> catZone?
				if !m.catalogHasCOO(owner, catZone) {
					continue
				}
				// Seamless CoO takeover: update OwnerCatalog & CatalogUID without deleting local RRsets!
				_, _ = m.store.SetZoneTransferConfig(ctx, store.ZoneTransferChange{
					Zone:     store.ZoneKey(memberZone),
					Base:     existing.Version,
					Kind:     store.ZoneKindSecondary,
					Transfer: memberCfg,
					Author:   "catalog:" + catKey,
					Source:   store.SourceServer,
				})
				continue
			}
			if owner == catKey {
				uidChanged := oldUID != "" && oldUID != mem.uniqueID
				cfgChanged := !transferConfigEqual(existing.Transfer, memberCfg)
				if uidChanged || cfgChanged {
					_, _ = m.store.SetZoneTransferConfig(ctx, store.ZoneTransferChange{
						Zone:     store.ZoneKey(memberZone),
						Base:     existing.Version,
						Kind:     store.ZoneKindSecondary,
						Transfer: memberCfg,
						Author:   "catalog:" + catKey,
						Source:   store.SourceServer,
					})
				}
				if uidChanged {
					// RFC 9432 §5.6: unique-id change discards old state and forces clean AXFR.
					_ = m.store.DeleteLocalSecondary(ctx, memberZone)
					m.TriggerResync(memberZone)
				}
			}
			continue
		}

		// Provision new Secondary zone owned by this catalog.
		zd := store.ZoneData{
			Kind:     store.ZoneKindSecondary,
			Transfer: memberCfg,
		}
		if _, err := m.store.Commit(ctx, store.Edit{
			Author: "catalog:" + catKey,
			Source: store.SourceServer,
			Items: []store.EditItem{{
				Key:   store.ZoneKey(memberZone),
				Value: store.Value{Data: store.EncodeZoneData(zd)},
			}},
		}); err == nil {
			m.TriggerResync(memberZone)
		}
	}

	// 4. Remove Secondary zones owned by this catalog that were removed from the catalog.
	for _, zi := range m.store.ZoneInfos() {
		if zi.Kind != store.ZoneKindSecondary || zi.Transfer == nil || zi.Transfer.OwnerCatalog != catKey {
			continue
		}
		if _, keep := desired[zi.Zone.Lower()]; keep {
			continue
		}
		// If coo points to another catalog that already tracks this member, skip deletion (CoO handoff).
		if !cooTarget.IsRoot() && m.catalogContainsMember(plainName(cooTarget), zi.Zone.Lower()) {
			continue
		}
		_, _ = m.store.Commit(ctx, store.Edit{
			Author: "catalog:" + catKey,
			Source: store.SourceServer,
			Items: []store.EditItem{{
				Key:  store.ZoneKey(zi.Zone),
				Base: zi.Version,
			}},
		})
		_ = m.store.DeleteLocalSecondary(ctx, zi.Zone)
	}
}

func (m *TransferManager) catalogHasCOO(ownerCatKey string, target dns.Name) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	coo, ok := m.catalogCOO[ownerCatKey]
	return ok && coo.Equal(target)
}

func (m *TransferManager) catalogContainsMember(catKey string, member dns.Name) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	list, ok := m.catalogList[catKey]
	if !ok {
		return false
	}
	_, exists := list[member.Lower()]
	return exists
}

func buildMemberTransferConfig(catCfg *store.ZoneTransferConfig, ownerCatalog, uid, group string) *store.ZoneTransferConfig {
	out := &store.ZoneTransferConfig{
		OwnerCatalog: ownerCatalog,
		CatalogUID:   uid,
	}
	if catCfg != nil {
		out.Primaries = slices.Clone(catCfg.Primaries)
		out.AllowNotify = slices.Clone(catCfg.AllowNotify)
		out.AllowTransfer = slices.Clone(catCfg.AllowTransfer)
		out.ZoneMDValidation = catCfg.ZoneMDValidation
		out.UpdateForwarding = catCfg.UpdateForwarding
		out.MinimumRefresh = catCfg.MinimumRefresh
		out.MinRefresh = catCfg.MinRefresh
		out.MaxRefresh = catCfg.MaxRefresh
		out.MinRetry = catCfg.MinRetry
		out.MaxRetry = catCfg.MaxRetry
		out.MinExpire = catCfg.MinExpire
		out.MaxExpire = catCfg.MaxExpire
		if group != "" && len(catCfg.GroupProfiles) > 0 {
			if prof, ok := catCfg.GroupProfiles[group]; ok {
				if len(prof.Primaries) > 0 {
					out.Primaries = slices.Clone(prof.Primaries)
				}
				if len(prof.AllowNotify) > 0 {
					out.AllowNotify = slices.Clone(prof.AllowNotify)
				}
				if len(prof.AllowTransfer) > 0 {
					out.AllowTransfer = slices.Clone(prof.AllowTransfer)
				}
				if prof.ZoneMDValidation != "" {
					out.ZoneMDValidation = prof.ZoneMDValidation
				}
				if prof.UpdateForwarding != nil {
					out.UpdateForwarding = prof.UpdateForwarding
				}
				if prof.MinimumRefresh > 0 {
					out.MinimumRefresh = prof.MinimumRefresh
				}
				if prof.MinRefresh > 0 {
					out.MinRefresh = prof.MinRefresh
				}
				if prof.MaxRefresh > 0 {
					out.MaxRefresh = prof.MaxRefresh
				}
				if prof.MinRetry > 0 {
					out.MinRetry = prof.MinRetry
				}
				if prof.MaxRetry > 0 {
					out.MaxRetry = prof.MaxRetry
				}
				if prof.MinExpire > 0 {
					out.MinExpire = prof.MinExpire
				}
				if prof.MaxExpire > 0 {
					out.MaxExpire = prof.MaxExpire
				}
			}
		}
	}
	return out
}

func transferConfigEqual(a, b *store.ZoneTransferConfig) bool {
	if a == nil || b == nil {
		return a == b
	}
	return bytes.Equal(store.EncodeZoneData(store.ZoneData{Transfer: a}), store.EncodeZoneData(store.ZoneData{Transfer: b}))
}

// IsSecondaryZone reports whether zone is a hosted Secondary or SecondaryCatalog zone.
func (m *TransferManager) IsSecondaryZone(zone dns.Name) bool {
	if m == nil || m.store == nil {
		return false
	}
	zi, ok := m.store.ZoneInfo(store.ZoneKey(zone.Lower()))
	return ok && zi.Kind.IsSecondary()
}

// ForwardUpdate forwards a raw RFC 2136 DNS UPDATE message for a Secondary zone to its
// configured TargetPrimary over TCP, DoT, or DoQ, returning the exact Primary response (specs/019 RF-07).
func (m *TransferManager) ForwardUpdate(ctx context.Context, a *answer, q Query, r *Responder) Reply {
	zname, zclass, err := dns.ParseUpdateZone(&a.query)
	if err != nil {
		return a.fail(dns.RCodeFormErr)
	}
	if zclass != dns.ClassIN {
		return a.fail(dns.RCodeNotAuth)
	}
	zi, ok := m.store.ZoneInfo(store.ZoneKey(zname.Lower()))
	if !ok || !zi.Kind.IsSecondary() {
		return a.fail(dns.RCodeNotAuth)
	}
	var pol *store.UpdateForwardingPolicy
	if zi.Transfer != nil {
		pol = zi.Transfer.UpdateForwarding
	}
	if pol == nil || !pol.Enabled {
		m.recordUpdateForwarded("refused")
		return a.failEDE(dns.RCodeRefused, dns.EDEProhibited)
	}
	if len(pol.AllowCIDRs) > 0 && !matchCIDRs(pol.AllowCIDRs, q.Source) {
		m.recordUpdateForwarded("refused")
		return a.failEDE(dns.RCodeRefused, dns.EDEProhibited)
	}
	if a.query.HasTSIG() {
		// Verify locally ONLY if the TSIG key exists in our store; otherwise passthrough end-to-end to Primary!
		if rec, _, hasRec := a.query.TSIG(); hasRec && r != nil && r.keys != nil {
			if _, localKnown := r.keys.LookupTSIGKey(rec.Name.Lower()); localKnown {
				ts, _, fail, verr := r.verifyTSIG(&a.query, m.now())
				if errors.Is(verr, dns.ErrFormat) {
					m.recordUpdateForwarded("refused")
					return a.fail(dns.RCodeFormErr)
				}
				if verr != nil {
					a.tsig = ts
					r.logTSIGFailure(q, dns.OpcodeUpdate, &a.query, fail)
					m.recordUpdateForwarded("refused")
					return a.fail(dns.RCodeNotAuth)
				}
			}
		}
	} else if pol.RequireTSIG {
		m.recordUpdateForwarded("refused")
		return a.failEDE(dns.RCodeRefused, dns.EDEProhibited)
	}

	// Resolve target endpoint (explicit TargetPrimary or first configured Primary).
	addr, port, transport, sni, certSHA256, ok := resolveForwardTarget(zi.Transfer, pol)
	if !ok {
		m.recordUpdateForwarded("error")
		return a.failEDE(dns.RCodeServFail, dns.EDENetworkError)
	}

	select {
	case m.sem <- struct{}{}:
		defer func() { <-m.sem }()
	default:
		m.recordUpdateForwarded("error")
		return a.failEDE(dns.RCodeServFail, dns.EDENetworkError)
	}

	timeout := defaultUpdateForwardTimeout
	if pol.TimeoutSeconds > 0 {
		timeout = time.Duration(pol.TimeoutSeconds) * time.Second
	}
	fctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	respWire, err := m.exchangeStreamSingle(fctx, addr, port, transport, sni, certSHA256, q.Message)
	if err != nil {
		m.recordUpdateForwarded("error")
		return a.failEDE(dns.RCodeServFail, dns.EDENetworkError)
	}
	if len(respWire) > len(a.buf) {
		m.recordUpdateForwarded("error")
		return a.failEDE(dns.RCodeServFail, dns.EDENetworkError)
	}
	copy(a.buf, respWire)
	var parsed dns.Message
	rcode := dns.RCodeNoError
	if perr := parsed.Unpack(respWire); perr == nil {
		rcode = parsed.Header.RCode
	}
	if rcode == dns.RCodeNoError {
		m.recordUpdateForwarded("ok")
		// Immediately schedule IXFR refresh so the Secondary reflects the update promptly (specs/019).
		m.TriggerResync(zname.Lower())
	} else {
		m.recordUpdateForwarded("refused")
	}
	return Reply{
		Message: a.buf[:len(respWire)],
		RCode:   rcode,
		Type:    dns.TypeSOA,
		Name:    zname,
	}
}

func resolveForwardTarget(cfg *store.ZoneTransferConfig, pol *store.UpdateForwardingPolicy) (addr string, port int, transport, sni, certSHA256 string, ok bool) {
	transport = pol.Transport
	if pol.TargetPrimary != "" {
		h, pStr, err := net.SplitHostPort(pol.TargetPrimary)
		if err == nil {
			addr = h
			port, _ = strconv.Atoi(pStr)
		} else {
			addr = pol.TargetPrimary
		}
		// Inherit SNI/CertSHA256/transport from matching PrimaryEndpoint if present.
		if cfg != nil {
			for _, ep := range cfg.Primaries {
				if ep.Address == addr && (port == 0 || ep.Port == port) {
					if transport == "" {
						transport = ep.Transport
					}
					if port == 0 {
						port = ep.Port
					}
					sni = ep.SNI
					certSHA256 = ep.CertSHA256
					break
				}
			}
		}
		if transport == "" {
			transport = "tcp"
		}
		return addr, port, transport, sni, certSHA256, true
	}
	if cfg != nil && len(cfg.Primaries) > 0 {
		ep := cfg.Primaries[0]
		if transport == "" {
			transport = ep.Transport
		}
		if transport == "" {
			transport = "tcp"
		}
		return ep.Address, ep.Port, transport, ep.SNI, ep.CertSHA256, true
	}
	return "", 0, "", "", "", false
}
