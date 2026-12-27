package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

type catalogParsedMember struct {
	uniqueID string
	zone     dns.Name
	group    string
}

type zoneMDFailedError struct {
	status string
	err    error
}

func (e zoneMDFailedError) Error() string { return e.err.Error() }
func (e zoneMDFailedError) Unwrap() error { return e.err }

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
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return errors.New("transfer manager closed")
	}
	m.wg.Add(1)
	m.mu.Unlock()
	defer m.wg.Done()

	zone = zone.Lower()
	zi, ok := m.store.ZoneInfo(store.ZoneKey(zone))
	if !ok {
		return store.ErrNotFound
	}
	if !zi.Kind.IsSecondary() {
		return fmt.Errorf("zone %s is not a secondary zone", plainName(zone))
	}
	if zi.Disabled {
		return fmt.Errorf("zone %s is disabled", plainName(zone))
	}

	ctx, stopCancel := m.cancelOnShutdown(ctx)
	defer stopCancel()

	key := plainName(zone)
	for {
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			return errors.New("transfer manager closed")
		}
		if cur := m.inFlightSec[key]; cur != nil {
			waitCh := cur.done
			m.mu.Unlock()
			select {
			case <-waitCh:
				continue
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		syncCtx, syncCancel := context.WithCancel(ctx)
		flight := &secSyncFlight{done: make(chan struct{}), cancel: syncCancel}
		m.inFlightSec[key] = flight
		m.mu.Unlock()

		defer func() {
			syncCancel()
			m.mu.Lock()
			if m.inFlightSec[key] == flight {
				delete(m.inFlightSec, key)
			}
			rerun := m.resyncPending[key] && !m.closed
			delete(m.resyncPending, key)
			m.mu.Unlock()
			close(flight.done)
			if rerun {
				m.TriggerResync(zone)
			}
		}()

		zi, ok = m.store.ZoneInfo(store.ZoneKey(zone))
		if !ok {
			return store.ErrNotFound
		}
		if !zi.Kind.IsSecondary() {
			return fmt.Errorf("zone %s is not a secondary zone", plainName(zone))
		}
		if zi.Disabled {
			return fmt.Errorf("zone %s is disabled", plainName(zone))
		}
		return m.syncSecondaryZone(syncCtx, zi, true)
	}
}

func (m *TransferManager) runSecondaryLoop(ctx context.Context) {
	// Hydrate persisted secondary_catalog member/COO maps before initial checks/refreshes.
	m.hydrateCatalogState(ctx)
	// Initial pass shortly after startup to pull any pending secondary zones.
	m.checkAllSecondaries(ctx)

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case z := <-m.resyncCh:
			if ctx.Err() != nil {
				return
			}
			zi, ok := m.store.ZoneInfo(store.ZoneKey(z))
			if ok && zi.Kind.IsSecondary() && !zi.Disabled {
				m.launchSecondarySync(ctx, zi, false, true)
			}
		case <-ticker.C:
			if ctx.Err() != nil {
				return
			}
			m.checkAllSecondaries(ctx)
		}
	}
}

func (m *TransferManager) checkAllSecondaries(ctx context.Context) {
	now := m.now().UTC()
	for _, zi := range m.store.ZoneInfos() {
		if ctx.Err() != nil {
			return
		}
		if !zi.Kind.IsSecondary() || zi.Disabled {
			continue
		}
		st, found, err := m.store.SecondaryState(ctx, zi.Zone)
		if err != nil {
			continue
		}
		// Mark expired locally if ExpireAt has passed (specs/019).
		if found && st.State == "active" && !st.ExpireAt.IsZero() && !now.Before(st.ExpireAt) {
			target := store.SecondaryState{
				Zone:         zi.Zone,
				ExpectedKind: zi.Kind,
			}
			if zi.Transfer != nil {
				target.OwnerCatalog = zi.Transfer.OwnerCatalog
				target.CatalogUID = zi.Transfer.CatalogUID
			}
			expired, err := m.expireSecondaryIfDue(ctx, target, now, "zone expired before refresh succeeded")
			if errors.Is(err, store.ErrStaleSecondary) {
				continue
			}
			if err == nil && expired {
				st.State = "expired"
			}
		}
		due := !found || st.State == "pending" || st.NextRefresh.IsZero() || !now.Before(st.NextRefresh)
		if due {
			m.launchSecondarySync(ctx, zi, false, false)
		}
	}
}

func (m *TransferManager) cancelInFlightSecondary(zone dns.Name) {
	if m == nil {
		return
	}
	key := plainName(zone.Lower())
	m.mu.Lock()
	flight := m.inFlightSec[key]
	m.mu.Unlock()
	if flight != nil && flight.cancel != nil {
		flight.cancel()
	}
}

func (m *TransferManager) launchSecondarySync(ctx context.Context, zi store.ZoneInfo, forceAXFR, markPending bool) {
	key := plainName(zi.Zone.Lower())
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	if m.inFlightSec[key] != nil {
		if markPending {
			m.resyncPending[key] = true
		}
		m.mu.Unlock()
		return
	}
	syncCtx, syncCancel := context.WithCancel(ctx)
	flight := &secSyncFlight{done: make(chan struct{}), cancel: syncCancel}
	m.inFlightSec[key] = flight
	m.wg.Add(1)
	m.mu.Unlock()

	go func() {
		defer m.wg.Done()
		defer syncCancel()
		defer func() {
			m.mu.Lock()
			if m.inFlightSec[key] == flight {
				delete(m.inFlightSec, key)
			}
			rerun := m.resyncPending[key] && !m.closed
			if m.resyncPending[key] {
				delete(m.resyncPending, key)
			}
			m.mu.Unlock()
			close(flight.done)
			if rerun && ctx.Err() == nil {
				m.TriggerResync(zi.Zone)
			}
		}()
		_ = m.syncSecondaryZone(syncCtx, zi, forceAXFR)
	}()
}

func (m *TransferManager) syncSecondaryZone(ctx context.Context, zi store.ZoneInfo, forceAXFR bool) error {
	if zi.Transfer == nil || len(zi.Transfer.Primaries) == 0 {
		return errors.New("no primaries configured for secondary zone")
	}
	ctx, cancel := m.cancelOnShutdown(ctx)
	defer cancel()
	select {
	case m.sem <- struct{}{}:
		defer func() { <-m.sem }()
	case <-ctx.Done():
		return ctx.Err()
	}

	zname := zi.Zone.Lower()
	curSt, hasCur, _ := m.store.SecondaryState(ctx, zname)
	curZone, _ := m.store.ZoneViews(zname)
	hasCurZone := curZone != nil && curZone.NumSets() > 0
	var curSets []dns.RRset
	curSetsLoaded := false
	var lastErr error
	var lastZoneMDStatus string

	for _, ep := range zi.Transfer.Primaries {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		proto := xfrEndpointProto(ep.Transport)
		if hasCur && curSt.State == "active" && curSt.Serial != 0 && !forceAXFR && hasCurZone {
			// 1. Check upstream SOA with EDNS EXPIRE (RFC 7314).
			upSOA, upExp, hasExp, err := m.queryUpstreamSOA(ctx, zname, ep)
			if err != nil {
				lastErr = err
				continue
			}
			if dns.SerialCompare(upSOA.Serial, curSt.Serial) <= 0 {
				// Already up to date! Refresh timers with [min, max] bounds + [90%, 100%] jitter.
				refreshDur := m.computeRefreshDelay(upSOA.Refresh, zi.Transfer)
				expireDur := m.computeEffectiveExpireDuration(upSOA.Expire, upExp, hasExp, zi.Transfer)
				doneNow := m.now().UTC()
				next := curSt
				next.Zone = zname
				next.State = "active"
				next.LastRefresh = doneNow
				next.LastAttempt = doneNow
				next.NextRefresh = doneNow.Add(refreshDur)
				next.ExpireAt = doneNow.Add(expireDur)
				next.LastError = ""
				next.ExpectedKind = zi.Kind
				if zi.Transfer != nil {
					next.OwnerCatalog = zi.Transfer.OwnerCatalog
					next.CatalogUID = zi.Transfer.CatalogUID
				}
				if err := m.saveSecondaryStateOnly(ctx, next); err != nil {
					return err
				}
				return nil
			}
			// 2. Upstream serial is newer -> consult IXFR negative cache before trying IXFR (F16, D-0063).
			// Load local_secondary_rrset lazily only when IXFR will actually be attempted.
			useIXFR := !m.isIXFRFallbackCached(zname, ep, m.now().UTC())
			var ixfrBase []dns.RRset
			if useIXFR {
				if !curSetsLoaded {
					var rerr error
					curSets, rerr = m.secondaryRRsets(ctx, zname)
					curSetsLoaded = true
					if rerr != nil {
						curSets = nil
					}
				}
				if len(curSets) > 0 {
					ixfrBase = curSets
				} else {
					useIXFR = false
				}
			}
			newSets, newSOA, xfrExp, hasXfrExp, wasIXFR, err := m.transferZoneFromPrimary(ctx, zname, ep, useIXFR, curSt.Serial, ixfrBase)
			if err != nil && useIXFR && isIXFRRefusalErr(err) {
				// Primary refused IXFR with NOTIMP/FORMERR/REFUSED -> cache negative & fallback to AXFR now.
				m.recordIXFRNegativeCache(zname, ep, m.now().UTC())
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
				m.recordIXFRAXFRFallback(zname, ep, m.now().UTC())
			}
			if !hasXfrExp && hasExp {
				xfrExp, hasXfrExp = upExp, true
			}
			if err := m.promoteSecondarySnapshot(ctx, zi, curSt, newSets, newSOA, xfrExp, hasXfrExp, proto, xfrType); err != nil {
				if errors.Is(err, store.ErrStaleSecondary) {
					return err
				}
				var zmdErr zoneMDFailedError
				if errors.As(err, &zmdErr) {
					lastZoneMDStatus = zmdErr.status
				}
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
			if errors.Is(err, store.ErrStaleSecondary) {
				return err
			}
			var zmdErr zoneMDFailedError
			if errors.As(err, &zmdErr) {
				lastZoneMDStatus = zmdErr.status
			}
			lastErr = err
			continue
		}
		return nil
	}

	if ctx.Err() != nil {
		return ctx.Err()
	}

	// All primaries failed: update operational state with bounded+jittered Retry schedule & preserve valid snapshot unless expired.
	retrySec := uint32(60)
	if soa, ok := zoneSOA(curZone); ok && soa.Retry > 0 {
		retrySec = soa.Retry
	}
	doneNow := m.now().UTC()
	failSt := curSt
	failSt.Zone = zname
	failSt.LastAttempt = doneNow
	failSt.NextRefresh = doneNow.Add(m.computeRetryDelay(retrySec, zi.Transfer))
	if lastErr != nil {
		failSt.LastError = lastErr.Error()
	}
	if lastZoneMDStatus != "" {
		failSt.ZoneMDStatus = lastZoneMDStatus
	}
	if failSt.State == "" || failSt.State == "pending" {
		failSt.State = "error"
	} else if failSt.State == "active" && !failSt.ExpireAt.IsZero() && !doneNow.Before(failSt.ExpireAt) {
		failSt.State = "expired"
	}
	failSt.ExpectedKind = zi.Kind
	if zi.Transfer != nil {
		failSt.OwnerCatalog = zi.Transfer.OwnerCatalog
		failSt.CatalogUID = zi.Transfer.CatalogUID
	}
	_ = m.saveSecondaryStateOnly(ctx, failSt)
	return lastErr
}

func (m *TransferManager) secondaryRRsets(ctx context.Context, zone dns.Name) ([]dns.RRset, error) {
	if m.loadSecondaryRRsets != nil {
		return m.loadSecondaryRRsets(ctx, zone)
	}
	return m.store.SecondaryRRsets(ctx, zone)
}

func (m *TransferManager) saveSecondaryZoneBuilt(ctx context.Context, st store.SecondaryState, sets []dns.RRset, built *dns.Zone) error {
	if m.saveSecondaryZoneBuiltFn != nil {
		return m.saveSecondaryZoneBuiltFn(ctx, st, sets, built)
	}
	return m.store.SaveSecondaryZoneBuilt(ctx, st, sets, built)
}

func (m *TransferManager) saveSecondaryStateOnly(ctx context.Context, st store.SecondaryState) error {
	if m.saveSecondaryStateOnlyFn != nil {
		return m.saveSecondaryStateOnlyFn(ctx, st)
	}
	return m.store.SaveSecondaryStateOnly(ctx, st)
}

func (m *TransferManager) expireSecondaryIfDue(ctx context.Context, target store.SecondaryState, now time.Time, lastError string) (bool, error) {
	if m.expireSecondaryIfDueFn != nil {
		return m.expireSecondaryIfDueFn(ctx, target, now, lastError)
	}
	return m.store.ExpireSecondaryIfDue(ctx, target, now, lastError)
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
	built := dnssec.BuildPresigned(zname, sets)
	if built == nil {
		m.recordXFRIn(proto, xfrType, "error")
		return fmt.Errorf("invalid transferred zone %s", plainName(zname))
	}
	if m.maxZoneSize > 0 {
		if est := dnssec.ZoneMemoryBytes(built); est > m.maxZoneSize {
			m.recordXFRIn(proto, xfrType, "error")
			return fmt.Errorf("zone memory footprint (%d bytes) exceeded transfer.max_zone_size (%d bytes)", est, m.maxZoneSize)
		}
	}

	// ZONEMD validation (RFC 8976, specs/019 RF-08). Fail closed on any unknown non-empty mode.
	var zonemdStatus string
	mode := ""
	if zi.Transfer != nil {
		mode = zi.Transfer.ZoneMDValidation
	}
	switch mode {
	case "", "disabled":
		zonemdStatus = "disabled"
	case "warn", "enforce":
		var extraSets []dns.RRset
		if built.Attached() != nil {
			for _, s := range sets {
				if (s.Type == dns.TypeRRSIG || s.Type == dns.TypeNSEC || s.Type == dns.TypeNSEC3) && s.Name.IsSubdomainOf(zname) {
					extraSets = append(extraSets, s)
				}
			}
		}
		if zerr := dns.VerifyZONEMD(built, extraSets...); zerr != nil {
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
				if errSt.State == "" || errSt.State == "pending" {
					errSt.State = "error"
				}
				errSt.ExpectedKind = zi.Kind
				if zi.Transfer != nil {
					errSt.OwnerCatalog = zi.Transfer.OwnerCatalog
					errSt.CatalogUID = zi.Transfer.CatalogUID
				}
				if serr := m.saveSecondaryStateOnly(ctx, errSt); errors.Is(serr, store.ErrStaleSecondary) {
					return serr
				}
				return zoneMDFailedError{
					status: zonemdStatus,
					err:    fmt.Errorf("ZONEMD validation failed: %w", zerr),
				}
			}
		} else {
			zonemdStatus = "valid"
		}
	default:
		zonemdStatus = "invalid: unknown zonemd_validation mode"
		if m.log != nil {
			m.log.Log(log.TypeService, log.LevelError, "ZONEMD validation failed: unknown mode on secondary zone",
				log.String("zone", plainName(zname)),
				log.String("mode", mode))
		}
		m.recordXFRIn(proto, xfrType, "zonemd_error")
		errSt := prevSt
		errSt.Zone = zname
		errSt.LastAttempt = m.now().UTC()
		errSt.LastError = "unknown zonemd_validation mode"
		errSt.ZoneMDStatus = zonemdStatus
		if errSt.State == "" || errSt.State == "pending" {
			errSt.State = "error"
		}
		errSt.ExpectedKind = zi.Kind
		if zi.Transfer != nil {
			errSt.OwnerCatalog = zi.Transfer.OwnerCatalog
			errSt.CatalogUID = zi.Transfer.CatalogUID
		}
		if serr := m.saveSecondaryStateOnly(ctx, errSt); errors.Is(serr, store.ErrStaleSecondary) {
			return serr
		}
		return zoneMDFailedError{
			status: zonemdStatus,
			err:    fmt.Errorf("unknown zonemd_validation mode %q", mode),
		}
	}

	now := m.now().UTC()
	refreshDur := m.computeRefreshDelay(soa.Refresh, zi.Transfer)
	expireDur := m.computeEffectiveExpireDuration(soa.Expire, upExp, hasUpExp, zi.Transfer)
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
		ExpectedKind: zi.Kind,
	}
	if zi.Transfer != nil {
		nextSt.OwnerCatalog = zi.Transfer.OwnerCatalog
		nextSt.CatalogUID = zi.Transfer.CatalogUID
	}
	if cur, exists := m.store.ZoneInfo(store.ZoneKey(zname)); !exists || cur.Kind != zi.Kind || cur.Disabled {
		return store.ErrStaleSecondary
	}
	if err := m.saveSecondaryZoneBuilt(ctx, nextSt, sets, built); err != nil {
		if errors.Is(err, store.ErrStaleSecondary) {
			return err
		}
		m.recordXFRIn(proto, xfrType, "error")
		return err
	}
	m.recordXFRIn(proto, xfrType, "ok")

	if zi.Kind == store.ZoneKindSecondaryCatalog {
		if curZI, ok := m.store.ZoneInfo(store.ZoneKey(zname)); ok && curZI.Kind == store.ZoneKindSecondaryCatalog && !curZI.Disabled {
			m.reconcileCatalog(ctx, zname, curZI, sets)
		}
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

// computeEffectiveExpireDuration applies [min_expire, max_expire] bounds to SOA.Expire first,
// then honors an upstream EDNS EXPIRE timer (RFC 7314 §7.3.2) without raising it back up to
// min_expire so cascading secondaries expire monotonically instead of looping at +min_expire.
func (m *TransferManager) computeEffectiveExpireDuration(soaExpire, upstreamExpire uint32, hasUpstreamExpire bool, cfg *store.ZoneTransferConfig) time.Duration {
	clamped := m.computeExpireDuration(soaExpire, cfg)
	if !hasUpstreamExpire {
		return clamped
	}
	clampedSec := int64(clamped / time.Second)
	var base uint32
	switch {
	case clampedSec <= 0:
		base = 0
	case clampedSec > math.MaxUint32:
		base = math.MaxUint32
	default:
		base = uint32(clampedSec)
	}
	return time.Duration(effectiveExpire(base, upstreamExpire, true)) * time.Second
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
		ownerCat, _ := m.ownerCatalogForZone(zone)
		k, ok := m.lookupTransferTSIG(zone, ownerCat, ep.TSIGKeyName)
		if !ok {
			return dns.SOA{}, 0, false, errors.New("TSIG key unavailable for zone")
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
	respWire, err := m.exchangeStreamSingle(reqCtx, ep.Address, ep.Port, ep.Transport, ep.SNI, ep.CertSHA256, wire, true)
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
		ownerCat, _ := m.ownerCatalogForZone(zone)
		k, ok := m.lookupTransferTSIG(zone, ownerCat, ep.TSIGKeyName)
		if !ok {
			return nil, dns.SOA{}, 0, false, false, errors.New("TSIG key unavailable for zone")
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
	var xotExch *xotExchange
	var readFrame func() ([]byte, error)
	var closeFn func()
	if ep.Transport == "dot" && m.xotPool != nil {
		var exch *xotExchange
		exch, err = m.xotPool.startExchange(reqCtx, ep.Address, ep.Port, ep.SNI, ep.CertSHA256, wire)
		if err != nil {
			return nil, dns.SOA{}, 0, false, false, err
		}
		xotExch = exch
		id = xotExch.id
		readFrame = func() ([]byte, error) { return xotExch.nextFrame(reqCtx) }
		closeFn = func() {
			if xotExch != nil {
				xotExch.close()
			}
		}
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
	var expandedBytes int64
	var firstSOA dns.SOA
	hasFirstSOA := false
	soaCount := 0
	msgCount := 0
	xotRetried := false
	var verifier *dns.TSIGResponseVerifier
	if key != nil {
		verifier = key.NewResponseVerifier(lastMAC)
	}

	isApexSOA := func(r dns.Record) bool {
		return r.Type == dns.TypeSOA && r.Name.Equal(zone)
	}
	isIXFRSeq := func() bool {
		if !wantIXFR || !hasFirstSOA || len(allRecords) < 2 || !isApexSOA(allRecords[0]) || !isApexSOA(allRecords[1]) {
			return false
		}
		secSOA, serr := dns.ReadSOA(allRecords[1].Data)
		return serr == nil && secSOA.Serial != firstSOA.Serial
	}
	isComplete := func() bool {
		if !hasFirstSOA || soaCount < 2 || len(allRecords) < 2 || !isApexSOA(allRecords[0]) {
			return false
		}
		last := allRecords[len(allRecords)-1]
		if !isApexSOA(last) {
			return false
		}
		ls, serr := dns.ReadSOA(last.Data)
		if serr != nil || ls.Serial != firstSOA.Serial {
			return false
		}
		if isIXFRSeq() {
			return soaCount >= 4 && soaCount%2 == 0
		}
		return soaCount == 2
	}

	for {
		msgBytes, err := readFrame()
		if err != nil {
			if msgCount == 0 && xotExch != nil && xotExch.reused && !xotRetried && isXoTFirstFrameRetryErr(err) {
				xotRetried = true
				xotExch.invalidate(err)
				xotExch.close()
				exch2, rerr := m.xotPool.startExchange(reqCtx, ep.Address, ep.Port, ep.SNI, ep.CertSHA256, wire)
				if rerr != nil {
					xotExch = nil
					return nil, dns.SOA{}, 0, false, false, rerr
				}
				xotExch = exch2
				id = xotExch.id
				continue
			}
			if errors.Is(err, io.EOF) && isComplete() {
				if verifier != nil {
					if verr := verifier.Finish(); verr != nil {
						return nil, dns.SOA{}, 0, false, false, fmt.Errorf("last transfer message missing TSIG: %w", verr)
					}
				}
				break
			}
			return nil, dns.SOA{}, 0, false, false, err
		}
		if m.maxZoneSize > 0 && int64(len(msgBytes)) > m.maxZoneSize-totalBytes {
			return nil, dns.SOA{}, 0, false, false, fmt.Errorf("transfer exceeded transfer.max_zone_size (%d bytes)", m.maxZoneSize)
		}
		totalBytes += int64(len(msgBytes))
		var resp dns.Message
		if err := resp.Unpack(msgBytes); err != nil {
			return nil, dns.SOA{}, 0, false, false, err
		}
		if !resp.Header.Response || resp.Header.ID != id {
			return nil, dns.SOA{}, 0, false, false, errors.New("transfer response ID mismatch")
		}
		if verifier != nil {
			if err := verifier.VerifyMessage(&resp, m.now()); err != nil {
				return nil, dns.SOA{}, 0, false, false, fmt.Errorf("transfer TSIG verify: %w", err)
			}
		}
		if resp.Header.RCode != dns.RCodeNoError {
			if verifier != nil {
				if verr := verifier.Finish(); verr != nil {
					return nil, dns.SOA{}, 0, false, false, fmt.Errorf("transfer error response missing TSIG: %w", verr)
				}
			}
			return nil, dns.SOA{}, 0, false, false, xfrRCodeError{rcode: resp.Header.RCode}
		}
		if msgCount == 0 && resp.HasEDNS {
			if expVal, hv, ok, eerr := resp.EDNS.Options.FirstExpire(); eerr == nil && ok && hv {
				expireSec = expVal
				hasExpire = true
			}
		}
		for r := range resp.Records(dns.SectionAnswer) {
			if len(allRecords) == 0 && !isApexSOA(r) {
				return nil, dns.SOA{}, 0, false, false, errors.New("zone transfer did not start with zone apex SOA")
			}
			recSize := expandedRecordBytes(r.Name, len(r.Data))
			if m.maxZoneSize > 0 && recSize > m.maxZoneSize-expandedBytes {
				return nil, dns.SOA{}, 0, false, false, fmt.Errorf("expanded transfer exceeded transfer.max_zone_size (%d bytes)", m.maxZoneSize)
			}
			expandedBytes += recSize
			// resp.Records already allocates a fresh RDATA copy via expandData.
			recCopy := dns.Record{
				Name:  r.Name.Lower(),
				Type:  r.Type,
				Class: r.Class,
				TTL:   r.TTL,
				Data:  r.Data,
			}
			allRecords = append(allRecords, recCopy)
			if isApexSOA(r) {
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
			if verifier != nil {
				if verr := verifier.Finish(); verr != nil {
					return nil, dns.SOA{}, 0, false, false, fmt.Errorf("last transfer message missing TSIG: %w", verr)
				}
			}
			return currentSets, firstSOA, expireSec, hasExpire, true, nil
		}
		// Detect end of transfer: last record is apex SOA matching firstSOA.Serial
		// (AXFR: exactly 2 apex SOAs; IXFR: even apex SOA count >= 4 per RFC 1995).
		if isComplete() {
			if verifier != nil {
				if verr := verifier.Finish(); verr != nil {
					return nil, dns.SOA{}, 0, false, false, fmt.Errorf("last transfer message missing TSIG: %w", verr)
				}
			}
			break
		}
	}

	if !isComplete() {
		return nil, dns.SOA{}, 0, false, false, errors.New("incomplete zone transfer (missing closing SOA)")
	}

	// Determine whether the response is IXFR diff format (second record is old SOA != firstSOA.Serial)
	// or AXFR full zone format (RFC 1995 §2).
	if isIXFRSeq() {
		applied, err := applyIXFRStream(zone, currentSets, allRecords, m.maxZoneSize)
		if err != nil {
			return nil, dns.SOA{}, 0, false, false, err
		}
		return applied, firstSOA, expireSec, hasExpire, true, nil
	}

	// AXFR format: strip trailing closing SOA and group into RRsets.
	sets, err = groupRecordsToRRsets(allRecords[:len(allRecords)-1], m.maxZoneSize)
	if err != nil {
		return nil, dns.SOA{}, 0, false, false, err
	}
	return sets, firstSOA, expireSec, hasExpire, false, nil
}

// xfrRecordOverhead estimates the fixed per-record overhead of a dns.Record struct in memory.
const xfrRecordOverhead = 48

func expandedRecordBytes(name dns.Name, rdataLen int) int64 {
	return int64(name.Len()) + int64(rdataLen) + xfrRecordOverhead
}

func rrsigCoveredType(t dns.Type, rdata []byte) dns.Type {
	if t == dns.TypeRRSIG && len(rdata) >= 2 {
		return dns.Type(binary.BigEndian.Uint16(rdata[:2]))
	}
	return 0
}

func applyIXFRStream(zone dns.Name, currentSets []dns.RRset, stream []dns.Record, maxZoneSize int64) ([]dns.RRset, error) {
	// stream = [SOA_new, (SOA_old, removed..., SOA_mid, added...)..., SOA_new]
	if len(stream) < 4 {
		return nil, errors.New("malformed IXFR stream")
	}
	isApexSOA := func(r dns.Record) bool {
		return r.Type == dns.TypeSOA && r.Name.Equal(zone)
	}
	openRec := stream[0]
	closeRec := stream[len(stream)-1]
	if !isApexSOA(openRec) {
		return nil, errors.New("IXFR stream missing opening apex SOA")
	}
	openSOA, err := dns.ReadSOA(openRec.Data)
	if err != nil {
		return nil, fmt.Errorf("malformed IXFR opening SOA: %w", err)
	}
	if !isApexSOA(closeRec) {
		return nil, errors.New("IXFR stream missing closing apex SOA")
	}
	closeSOA, err := dns.ReadSOA(closeRec.Data)
	if err != nil {
		return nil, fmt.Errorf("malformed IXFR closing SOA: %w", err)
	}
	targetSerial := openSOA.Serial
	if closeSOA.Serial != targetSerial {
		return nil, fmt.Errorf("IXFR closing SOA serial %d does not match opening SOA serial %d", closeSOA.Serial, targetSerial)
	}

	type rkey struct {
		name    dns.Name
		typ     dns.Type
		covered dns.Type // non-zero only for TypeRRSIG (RFC 4034 §3.1)
	}
	type entry struct {
		ttl  uint32
		recs [][]byte
	}
	state := make(map[rkey]*entry, len(currentSets))
	var stateBytes int64
	for _, s := range currentSets {
		owner := s.Name.Lower()
		if s.Type != dns.TypeRRSIG {
			k := rkey{name: owner, typ: s.Type}
			if prev, dup := state[k]; dup {
				for _, d := range prev.recs {
					stateBytes -= expandedRecordBytes(k.name, len(d))
				}
			}
			e := &entry{ttl: s.TTL}
			for r := range s.Records() {
				e.recs = append(e.recs, r.Data)
				stateBytes += expandedRecordBytes(k.name, len(r.Data))
			}
			state[k] = e
			continue
		}
		for r := range s.Records() {
			k := rkey{name: owner, typ: s.Type, covered: rrsigCoveredType(s.Type, r.Data)}
			e, ok := state[k]
			if !ok {
				e = &entry{ttl: s.TTL}
				state[k] = e
			}
			e.recs = append(e.recs, r.Data)
			stateBytes += expandedRecordBytes(k.name, len(r.Data))
		}
	}

	apexKey := rkey{name: zone.Lower(), typ: dns.TypeSOA}
	curSOAEntry, ok := state[apexKey]
	if !ok || len(curSOAEntry.recs) != 1 {
		return nil, errors.New("current zone missing valid apex SOA for IXFR")
	}
	curSOA, err := dns.ReadSOA(curSOAEntry.recs[0])
	if err != nil {
		return nil, fmt.Errorf("invalid current zone SOA for IXFR: %w", err)
	}
	expectedSerial := curSOA.Serial

	replaceApexSOA := func(rec dns.Record) error {
		var oldSize int64
		if prev := state[apexKey]; prev != nil {
			for _, d := range prev.recs {
				oldSize += expandedRecordBytes(apexKey.name, len(d))
			}
		}
		newSize := expandedRecordBytes(apexKey.name, len(rec.Data))
		nextBytes := stateBytes - oldSize
		if maxZoneSize > 0 && newSize > oldSize && newSize > maxZoneSize-nextBytes {
			return fmt.Errorf("IXFR resulting zone exceeded transfer.max_zone_size (%d bytes)", maxZoneSize)
		}
		state[apexKey] = &entry{ttl: rec.TTL, recs: [][]byte{bytes.Clone(rec.Data)}}
		stateBytes = nextBytes + newSize
		return nil
	}

	inner := stream[1 : len(stream)-1]
	i := 0
	steps := 0
	for i < len(inner) {
		if !isApexSOA(inner[i]) {
			return nil, errors.New("IXFR sequence missing deletion SOA")
		}
		delSOA, err := dns.ReadSOA(inner[i].Data)
		if err != nil {
			return nil, fmt.Errorf("malformed IXFR deletion SOA: %w", err)
		}
		if delSOA.Serial != expectedSerial {
			return nil, fmt.Errorf("IXFR deletion SOA serial %d does not match expected %d", delSOA.Serial, expectedSerial)
		}
		i++ // advance past deletion SOA
		// Deletions until next apex SOA
		for i < len(inner) && !isApexSOA(inner[i]) {
			r := inner[i]
			k := rkey{name: r.Name.Lower(), typ: r.Type, covered: rrsigCoveredType(r.Type, r.Data)}
			if e, ok := state[k]; ok {
				canonDel := dns.AppendCanonicalData(nil, r.Type, r.Data)
				kept := e.recs[:0]
				removed := false
				for _, d := range e.recs {
					if !removed && bytes.Equal(dns.AppendCanonicalData(nil, r.Type, d), canonDel) {
						removed = true
						stateBytes -= expandedRecordBytes(k.name, len(d))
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
		if i >= len(inner) || !isApexSOA(inner[i]) {
			return nil, errors.New("IXFR sequence missing addition SOA")
		}
		// Update SOA to addition SOA
		addRec := inner[i]
		addSOA, err := dns.ReadSOA(addRec.Data)
		if err != nil {
			return nil, fmt.Errorf("malformed IXFR addition SOA: %w", err)
		}
		if addSOA.Serial == delSOA.Serial {
			return nil, fmt.Errorf("IXFR addition SOA serial %d equals deletion SOA serial", addSOA.Serial)
		}
		if err := replaceApexSOA(addRec); err != nil {
			return nil, err
		}
		expectedSerial = addSOA.Serial
		steps++
		i++
		// Additions until next apex SOA (or end of inner)
		for i < len(inner) && !isApexSOA(inner[i]) {
			r := inner[i]
			k := rkey{name: r.Name.Lower(), typ: r.Type, covered: rrsigCoveredType(r.Type, r.Data)}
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
				recSize := expandedRecordBytes(k.name, len(r.Data))
				if maxZoneSize > 0 && recSize > maxZoneSize-stateBytes {
					return nil, fmt.Errorf("IXFR resulting zone exceeded transfer.max_zone_size (%d bytes)", maxZoneSize)
				}
				e.recs = append(e.recs, bytes.Clone(r.Data))
				stateBytes += recSize
			}
			i++
		}
	}
	if steps == 0 {
		return nil, errors.New("IXFR stream contained no diff sequences")
	}
	if expectedSerial != targetSerial {
		return nil, fmt.Errorf("IXFR final serial %d does not match target SOA serial %d", expectedSerial, targetSerial)
	}
	// Ensure final SOA matches stream[0].
	if err := replaceApexSOA(openRec); err != nil {
		return nil, err
	}
	if maxZoneSize > 0 && stateBytes > maxZoneSize {
		return nil, fmt.Errorf("IXFR resulting zone exceeded transfer.max_zone_size (%d bytes)", maxZoneSize)
	}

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

func groupRecordsToRRsets(records []dns.Record, maxZoneSize int64) ([]dns.RRset, error) {
	type rkey struct {
		name    dns.Name
		typ     dns.Type
		covered dns.Type // non-zero only for TypeRRSIG (RFC 4034 §3.1)
	}
	type grp struct {
		ttl  uint32
		data [][]byte
	}
	m := make(map[rkey]*grp, len(records))
	var order []rkey
	var totalBytes int64
	for _, r := range records {
		if r.Type == dns.TypeOPT || r.Type == dns.TypeTSIG {
			continue
		}
		recSize := expandedRecordBytes(r.Name, len(r.Data))
		if maxZoneSize > 0 && recSize > maxZoneSize-totalBytes {
			return nil, fmt.Errorf("expanded zone exceeded transfer.max_zone_size (%d bytes)", maxZoneSize)
		}
		totalBytes += recSize
		k := rkey{name: r.Name.Lower(), typ: r.Type, covered: rrsigCoveredType(r.Type, r.Data)}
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
		stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
		if dl, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(dl)
		}
		return conn, func() {
			stop()
			_ = conn.Close()
		}, nil

	case "dot":
		tlsCfg := m.buildClientTLSConfig(address, sni, certSHA256, []string{"dot"}, tls.VersionTLS12)
		d := tls.Dialer{Config: tlsCfg}
		conn, err := d.DialContext(ctx, "tcp", hostPort)
		if err != nil {
			return nil, nil, err
		}
		stop := context.AfterFunc(ctx, func() {
			_ = conn.SetDeadline(time.Unix(0, 0))
			if tc, ok := conn.(*tls.Conn); ok && tc.NetConn() != nil {
				_ = tc.NetConn().Close()
				return
			}
			_ = conn.Close()
		})
		if dl, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(dl)
		}
		return conn, func() {
			stop()
			_ = conn.Close()
		}, nil

	case "doq":
		tlsCfg := m.buildClientTLSConfig(address, sni, certSHA256, []string{"doq"}, tls.VersionTLS13)
		var raddr *net.UDPAddr
		if ip := net.ParseIP(address); ip != nil {
			raddr = &net.UDPAddr{IP: ip, Port: port}
		} else {
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, address)
			if err != nil {
				return nil, nil, err
			}
			if len(ips) == 0 {
				return nil, nil, fmt.Errorf("no IP address found for %s", address)
			}
			raddr = &net.UDPAddr{IP: ips[0].IP, Port: port, Zone: ips[0].Zone}
		}
		network, bindIP := "udp4", net.IPv4zero
		if raddr.IP.To4() == nil {
			network, bindIP = "udp6", net.IPv6zero
		}
		udpConn, err := net.ListenUDP(network, &net.UDPAddr{IP: bindIP})
		if err != nil {
			return nil, nil, err
		}
		tr := &quic.Transport{Conn: udpConn}
		qconn, err := tr.Dial(ctx, raddr, tlsCfg, xoqClientQUICConfig())
		if err != nil {
			_ = tr.Close()
			_ = udpConn.Close()
			return nil, nil, err
		}
		stream, err := qconn.OpenStreamSync(ctx)
		if err != nil {
			_ = qconn.CloseWithError(DoQInternalError, "open stream failed")
			_ = tr.Close()
			_ = udpConn.Close()
			return nil, nil, err
		}
		qrw := &quicStreamRW{Stream: stream}
		stop := context.AfterFunc(ctx, func() {
			qrw.cancel()
			_ = qconn.CloseWithError(DoQNoError, "canceled")
		})
		if dl, ok := ctx.Deadline(); ok {
			_ = stream.SetDeadline(dl)
		}
		return qrw, func() {
			if stop() {
				_ = qrw.CloseWrite()
			}
			_ = qconn.CloseWithError(DoQNoError, "")
			_ = tr.Close()
			_ = udpConn.Close()
		}, nil

	default:
		return nil, nil, fmt.Errorf("unsupported transfer transport %q", transport)
	}
}

// xoqClientQUICConfig returns a bounded QUIC configuration for outbound XoQ transfers
// (RFC 9250). Outbound XoQ only opens a single client-initiated bidirectional stream;
// server-initiated streams are rejected and receive windows are tightly capped.
func xoqClientQUICConfig() *quic.Config {
	return &quic.Config{
		HandshakeIdleTimeout:           5 * time.Second,
		MaxIdleTimeout:                 30 * time.Second,
		MaxIncomingStreams:             -1, // RFC 9250 §4.2: server does not initiate streams
		MaxIncomingUniStreams:          -1, // RFC 9250 uses bidirectional streams only
		InitialStreamReceiveWindow:     64 << 10,
		MaxStreamReceiveWindow:         128 << 10,
		InitialConnectionReceiveWindow: 128 << 10,
		MaxConnectionReceiveWindow:     256 << 10,
	}
}

type quicStreamRW struct {
	*quic.Stream
	closeMu     sync.Mutex
	writeClosed bool
	canceled    bool
}

func (q *quicStreamRW) CloseWrite() error {
	q.closeMu.Lock()
	defer q.closeMu.Unlock()
	if q.canceled {
		return net.ErrClosed
	}
	if q.writeClosed {
		return nil
	}
	q.writeClosed = true
	return q.Close()
}

func (q *quicStreamRW) cancel() {
	q.closeMu.Lock()
	q.canceled = true
	q.CancelRead(quic.StreamErrorCode(DoQNoError))
	q.CancelWrite(quic.StreamErrorCode(DoQNoError))
	q.closeMu.Unlock()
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
	idempotent bool,
) ([]byte, error) {
	if transport == "dot" && m.xotPool != nil {
		for attempt := range 2 {
			exch, err := m.xotPool.startExchangeOpt(ctx, address, port, sni, certSHA256, reqWire, idempotent)
			if err != nil {
				return nil, err
			}
			resp, err := exch.nextFrame(ctx)
			reused := exch.reused
			if err != nil && idempotent && reused && attempt == 0 && isXoTFirstFrameRetryErr(err) {
				exch.invalidate(err)
				exch.close()
				continue
			}
			exch.close()
			return resp, err
		}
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

func parseCatalogZoneSets(catZone dns.Name, sets []dns.RRset) (desired map[dns.Name]catalogParsedMember, cooTarget dns.Name, ok bool) {
	catZone = catZone.Lower()
	// 1. Validate version.<cat> TXT == "2" (RFC 9432 §5.1).
	verName, err := dns.ParseRelativeName("version", catZone)
	if err != nil {
		return nil, dns.Name{}, false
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
		return nil, dns.Name{}, false
	}

	// 2. Parse optional coo.<cat> PTR and <uid>.zones.<cat> PTR + group.<uid>.zones.<cat> TXT.
	cooName, _ := dns.ParseRelativeName("coo", catZone)
	zonesSuffix, _ := dns.ParseRelativeName("zones", catZone)
	zonesSuffixStr := "." + zonesSuffix.Lower().String()

	groups := make(map[string]string)
	desired = make(map[dns.Name]catalogParsedMember)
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
	return desired, cooTarget, true
}

// hydrateCatalogState populates m.catalogCOO, m.catalogList, and m.catalogMembers from local
// SecondaryRRsets of existing secondary_catalog zones on startup so member/COO state survives
// server restarts prior to the next XFR refresh.
func (m *TransferManager) hydrateCatalogState(ctx context.Context) {
	if m == nil || m.store == nil {
		return
	}
	for _, zi := range m.store.ZoneInfos() {
		if ctx.Err() != nil {
			return
		}
		if zi.Kind != store.ZoneKindSecondaryCatalog {
			continue
		}
		catZone := zi.Zone.Lower()
		catKey := plainName(catZone)
		m.mu.Lock()
		_, already := m.catalogList[catKey]
		m.mu.Unlock()
		if already {
			continue
		}
		sets, err := m.secondaryRRsets(ctx, catZone)
		if err != nil || len(sets) == 0 {
			continue
		}
		desired, cooTarget, ok := parseCatalogZoneSets(catZone, sets)
		if !ok {
			continue
		}
		cur, exists := m.store.ZoneInfo(store.ZoneKey(catZone))
		if !exists || cur.Kind != store.ZoneKindSecondaryCatalog {
			continue
		}
		m.mu.Lock()
		if _, already := m.catalogList[catKey]; !already {
			m.catalogMembers[catKey] = len(desired)
			if !cooTarget.IsRoot() && cooTarget.String() != "" {
				m.catalogCOO[catKey] = cooTarget
			} else {
				delete(m.catalogCOO, catKey)
			}
			m.catalogList[catKey] = desired
		}
		m.mu.Unlock()
	}
}

// reconcileCatalog applies RFC 9432 v2 Catalog Zone Consumer rules to a SecondaryCatalog zone (specs/019 RF-09).
func (m *TransferManager) reconcileCatalog(ctx context.Context, catZone dns.Name, catInfo store.ZoneInfo, sets []dns.RRset) {
	catZone = catZone.Lower()
	catKey := plainName(catZone)

	desired, cooTarget, verOK := parseCatalogZoneSets(catZone, sets)
	if !verOK {
		if m.log != nil {
			m.log.Log(log.TypeService, log.LevelError, "catalog zone rejected: missing or unsupported RFC 9432 version (must be \"2\")",
				log.String("catalog", catKey))
		}
		return
	}

	// Re-validate the catalog ZoneInfo before mutating m.catalog* maps or reconciling members.
	curCat, ok := m.store.ZoneInfo(store.ZoneKey(catZone))
	if !ok || curCat.Kind != store.ZoneKindSecondaryCatalog || curCat.Disabled {
		if !ok || curCat.Kind != store.ZoneKindSecondaryCatalog {
			m.pruneZoneState(catKey, false, ok && !curCat.Kind.IsSecondary())
		}
		return
	}
	catInfo = curCat

	m.mu.Lock()
	m.catalogMembers[catKey] = len(desired)
	if !cooTarget.IsRoot() && cooTarget.String() != "" {
		m.catalogCOO[catKey] = cooTarget
	} else {
		delete(m.catalogCOO, catKey)
	}
	m.catalogList[catKey] = desired
	m.mu.Unlock()

	catalogStillActive := func(context.Context) error {
		cur, exists := m.store.ZoneInfo(store.ZoneKey(catZone))
		if !exists || cur.Kind != store.ZoneKindSecondaryCatalog || cur.Disabled {
			return store.ErrStaleSecondary
		}
		return nil
	}
	abortIfCatalogStale := func(err error) bool {
		if !errors.Is(err, store.ErrStaleSecondary) {
			return false
		}
		cur, exists := m.store.ZoneInfo(store.ZoneKey(catZone))
		if !exists || cur.Kind != store.ZoneKindSecondaryCatalog {
			m.pruneZoneState(catKey, false, exists && !cur.Kind.IsSecondary())
		}
		return true
	}

	// 3. Reconcile member secondary zones.
	for memberZone, mem := range desired {
		if memberZone.Equal(catZone) {
			continue
		}
		memberCfg := buildMemberTransferConfig(catInfo.Transfer, catKey, mem.uniqueID, mem.group)
		if err := store.ValidateTransferConfig(store.ZoneKindSecondary, memberCfg); err != nil {
			if m.log != nil {
				m.log.Log(log.TypeService, log.LevelWarn, "catalog member skipped: invalid transfer configuration",
					log.String("catalog", catKey),
					log.String("zone", plainName(memberZone)),
					log.Err(err))
			}
			continue
		}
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
				if _, err := m.store.SetZoneTransferConfig(ctx, store.ZoneTransferChange{
					Zone:     store.ZoneKey(memberZone),
					Base:     existing.Version,
					Kind:     store.ZoneKindSecondary,
					Transfer: memberCfg,
					Author:   "catalog:" + catKey,
					Source:   store.SourceServer,
					Allowed:  catalogStillActive,
				}); err != nil {
					if abortIfCatalogStale(err) {
						return
					}
					if m.log != nil {
						m.log.Log(log.TypeService, log.LevelWarn, "failed to transfer catalog ownership of member zone",
							log.String("catalog", catKey),
							log.String("zone", plainName(memberZone)),
							log.Err(err))
					}
				}
				continue
			}
			if owner == catKey {
				uidChanged := oldUID != "" && oldUID != mem.uniqueID
				cfgChanged := !transferConfigEqual(existing.Transfer, memberCfg)
				if uidChanged || cfgChanged {
					if _, err := m.store.SetZoneTransferConfig(ctx, store.ZoneTransferChange{
						Zone:     store.ZoneKey(memberZone),
						Base:     existing.Version,
						Kind:     store.ZoneKindSecondary,
						Transfer: memberCfg,
						Author:   "catalog:" + catKey,
						Source:   store.SourceServer,
						Allowed:  catalogStillActive,
					}); err != nil {
						if abortIfCatalogStale(err) {
							return
						}
						if m.log != nil {
							m.log.Log(log.TypeService, log.LevelWarn, "failed to update catalog member zone config",
								log.String("catalog", catKey),
								log.String("zone", plainName(memberZone)),
								log.Err(err))
						}
						continue
					}
				}
				if uidChanged {
					// RFC 9432 §5.6: unique-id change cancels any in-flight sync, discards old state, and forces clean AXFR.
					m.cancelInFlightSecondary(memberZone)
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
			Author:  "catalog:" + catKey,
			Source:  store.SourceServer,
			Allowed: catalogStillActive,
			Items: []store.EditItem{{
				Key:   store.ZoneKey(memberZone),
				Value: store.Value{Data: store.EncodeZoneData(zd)},
			}},
		}); err != nil {
			if abortIfCatalogStale(err) {
				return
			}
			if m.log != nil {
				m.log.Log(log.TypeService, log.LevelWarn, "failed to provision catalog member zone",
					log.String("catalog", catKey),
					log.String("zone", plainName(memberZone)),
					log.Err(err))
			}
		} else {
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
		if _, err := m.store.Commit(ctx, store.Edit{
			Author:  "catalog:" + catKey,
			Source:  store.SourceServer,
			Allowed: catalogStillActive,
			Items: []store.EditItem{{
				Key:  store.ZoneKey(zi.Zone),
				Base: zi.Version,
			}},
		}); err != nil {
			if abortIfCatalogStale(err) {
				return
			}
			if m.log != nil {
				m.log.Log(log.TypeService, log.LevelWarn, "failed to remove catalog member zone",
					log.String("catalog", catKey),
					log.String("zone", plainName(zi.Zone)),
					log.Err(err))
			}
			continue
		}
		m.cancelInFlightSecondary(zi.Zone)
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

// IsSecondaryZone reports whether zone is a hosted Secondary zone eligible for Update Forwarding.
// SecondaryCatalog zones are excluded because DNS UPDATE is never forwarded for catalog zones.
func (m *TransferManager) IsSecondaryZone(zone dns.Name) bool {
	if m == nil || m.store == nil {
		return false
	}
	zi, ok := m.store.ZoneInfo(store.ZoneKey(zone.Lower()))
	return ok && zi.Kind == store.ZoneKindSecondary && !zi.Disabled
}

// ZoneKind returns the normalized ZoneKind of a hosted enabled zone, if known.
func (m *TransferManager) ZoneKind(zone dns.Name) (store.ZoneKind, bool) {
	if m == nil || m.store == nil {
		return "", false
	}
	zi, ok := m.store.ZoneInfo(store.ZoneKey(zone.Lower()))
	if !ok || zi.Disabled {
		return "", false
	}
	return store.NormalizeZoneKind(zi.Kind), true
}

func (m *TransferManager) keyAuthorizer(r *Responder) KeyAuthorizer {
	if ka := r.keyAuthorizer(); ka != nil {
		return ka
	}
	if m != nil {
		return m.auth
	}
	return nil
}

func localTSIGKeyStatus(keys TSIGKeys, name dns.Name) (known, waiting bool) {
	if keys == nil {
		return false, false
	}
	if st, ok := keys.(TSIGKeyStatus); ok {
		return st.HasLocalTSIGKey(name)
	}
	if name.IsRoot() {
		return false, false
	}
	_, ok := keys.LookupTSIGKey(name)
	return ok, false
}

func (m *TransferManager) forwardUpdateWaiting(r *Responder) bool {
	if r != nil && r.source != nil && r.source.Zones() == nil {
		return true
	}
	var keys TSIGKeys
	if r != nil && r.keys != nil {
		keys = r.keys
	} else if m != nil {
		keys = m.keys
	}
	if st, ok := keys.(TSIGKeyStatus); ok {
		_, waiting := st.HasLocalTSIGKey(dns.Name{})
		return waiting
	}
	return false
}

// authorizeForwardedKey validates that a locally verified TSIG key is authorized to send the
// parsed RFC 2136 UPDATE for zone before forwarding it to the Primary (specs/013, specs/019).
func (m *TransferManager) authorizeForwardedKey(
	ctx context.Context,
	r *Responder,
	key TSIGKey,
	zone dns.Name,
	msg *dns.Message,
) (dns.RCode, string) {
	if key.Zone.IsRoot() || !key.Zone.Equal(zone) {
		return dns.RCodeRefused, "zone outside key scope"
	}
	upd, err := dns.ParseUpdate(msg)
	if err != nil {
		var ue *dns.UpdateError
		if errors.As(err, &ue) {
			return ue.RCode, "invalid update"
		}
		return dns.RCodeFormErr, "invalid update"
	}
	if !upd.Zone.Equal(zone) {
		return dns.RCodeRefused, "zone outside key scope"
	}
	if rc, reason := checkUpdateACMEScope(key, upd); rc != dns.RCodeNoError {
		return rc, reason
	}
	if rc, reason := checkUpdateKeyRules(key.Rules, upd); rc != dns.RCodeNoError {
		return rc, reason
	}
	if key.ID != "" && m != nil && m.store != nil {
		tk := store.Key{Kind: store.KindTSIGKey, Zone: key.Zone.Lower(), Account: key.Account, ID: key.ID}
		if _, err := m.store.Item(ctx, tk); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return dns.RCodeRefused, "key or account revoked"
			}
			return dns.RCodeServFail, ""
		}
	}
	if keyAuth := m.keyAuthorizer(r); keyAuth != nil {
		scope := auth.Scope{
			Role:     auth.Editor,
			Zones:    []dns.Name{key.Zone.Lower()},
			ACMEOnly: key.ACMEOnly,
			ACMEName: key.ACMEName.Lower(),
		}
		caller := keyAuth.Key(key.Account, scope)
		role, err := caller.Role(ctx, zone)
		if err != nil {
			rc := mapAuthError(err)
			if rc == dns.RCodeRefused {
				return rc, "account unauthorized"
			}
			return rc, ""
		}
		if !role.AtLeast(auth.Editor) {
			return dns.RCodeRefused, "insufficient permission"
		}
		for _, p := range upd.Prerequisites {
			if err := caller.Check(ctx, auth.Request{
				Action: auth.ReadRecords, Zone: zone, Name: p.Name.Lower(), Type: p.Type,
			}); err != nil {
				return scopeAuthRefusal(key, err)
			}
		}
		for _, op := range upd.Updates {
			if err := caller.Check(ctx, auth.Request{
				Action: auth.EditRecords, Zone: zone, Name: op.Name.Lower(), Type: op.Type,
			}); err != nil {
				return scopeAuthRefusal(key, err)
			}
		}
	}
	return dns.RCodeNoError, ""
}

// ForwardUpdate forwards a raw RFC 2136 DNS UPDATE message for a Secondary zone to its
// configured TargetPrimary over TCP, DoT, or DoQ, returning the exact Primary response (specs/019 RF-07).
func (m *TransferManager) ForwardUpdate(ctx context.Context, a *answer, q Query, r *Responder) Reply {
	if m == nil || m.store == nil {
		return a.fail(dns.RCodeNotAuth)
	}
	zname, zclass, err := dns.ParseUpdateZone(&a.query)
	if err != nil {
		return a.fail(dns.RCodeFormErr)
	}
	if zclass != dns.ClassIN {
		return a.fail(dns.RCodeNotAuth)
	}
	zone := zname.Lower()
	zi, ok := m.store.ZoneInfo(store.ZoneKey(zone))
	if !ok || zi.Kind != store.ZoneKindSecondary || zi.Disabled {
		return a.fail(dns.RCodeNotAuth)
	}
	if defZone, _ := m.store.ZoneViews(zone); defZone != nil {
		a.reply.Zone = defZone
	} else if stub, _ := dns.NewZone(zone, nil); stub != nil {
		a.reply.Zone = stub
	}
	if m.forwardUpdateWaiting(r) {
		m.recordUpdateForwarded("error")
		return a.failEDE(dns.RCodeServFail, dns.EDENotReady)
	}
	var pol *store.UpdateForwardingPolicy
	if zi.Transfer != nil {
		pol = zi.Transfer.UpdateForwarding
	}
	if pol == nil || !pol.Enabled {
		m.recordUpdateForwarded("refused")
		return a.failEDE(dns.RCodeRefused, dns.EDEProhibited)
	}
	if len(pol.AllowCIDRs) == 0 && !pol.RequireTSIG {
		m.recordUpdateForwarded("refused")
		return a.failEDE(dns.RCodeRefused, dns.EDEProhibited)
	}
	if len(pol.AllowCIDRs) > 0 && !matchCIDRs(pol.AllowCIDRs, q.Source) {
		m.recordUpdateForwarded("refused")
		return a.failEDE(dns.RCodeRefused, dns.EDEProhibited)
	}
	if a.query.HasTSIG() {
		rec, _, hasRec := a.query.TSIG()
		if !hasRec || !a.query.ValidTSIGFormat() {
			m.recordUpdateForwarded("refused")
			return a.fail(dns.RCodeFormErr)
		}
		mustVerifyLocally := len(pol.AllowCIDRs) == 0
		var keys TSIGKeys
		if r != nil {
			keys = r.keys
		}
		localKnown, waiting := localTSIGKeyStatus(keys, rec.Name.Lower())
		if waiting {
			m.recordUpdateForwarded("error")
			return a.failEDE(dns.RCodeServFail, dns.EDENotReady)
		}
		if mustVerifyLocally || localKnown {
			if r == nil {
				m.recordUpdateForwarded("refused")
				return a.failEDE(dns.RCodeRefused, dns.EDEProhibited)
			}
			a.now = m.now()
			a.reply.tsigBytes = len(q.Message)
			ts, matched, fail, verr := r.verifyTSIG(&a.query, a.now)
			if errors.Is(verr, dns.ErrFormat) {
				m.recordUpdateForwarded("refused")
				return a.fail(dns.RCodeFormErr)
			}
			a.tsig = ts
			if verr != nil {
				r.logTSIGFailure(q, dns.OpcodeUpdate, &a.query, fail)
				m.recordUpdateForwarded("refused")
				return a.fail(dns.RCodeNotAuth)
			}
			authTimeout := defaultUpdateTimeout
			if r.updateTimeout > 0 {
				authTimeout = r.updateTimeout
			}
			actx, acancel := context.WithTimeout(ctx, authTimeout)
			rc, reason := m.authorizeForwardedKey(actx, r, matched, zone, &a.query)
			acancel()
			if rc != dns.RCodeNoError {
				if rc == dns.RCodeServFail {
					m.recordUpdateForwarded("error")
					return a.fail(rc)
				}
				m.recordUpdateForwarded("refused")
				if rc == dns.RCodeRefused {
					keyName := ""
					if matched.Key != nil {
						keyName = plainName(matched.Key.Name())
					}
					r.logUpdateRefused(q, plainName(zone), keyName, rc, reason, true)
					return a.failEDE(dns.RCodeRefused, dns.EDEProhibited)
				}
				return a.fail(rc)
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
	fctx, cancel := m.cancelOnShutdown(ctx)
	defer cancel()
	fctx, tcancel := context.WithTimeout(fctx, timeout)
	defer tcancel()

	// ForwardUpdate is NOT idempotent: never retry on pooled XoT EOF/broken-pipe.
	respWire, err := m.exchangeStreamSingle(fctx, addr, port, transport, sni, certSHA256, q.Message, false)
	if err != nil {
		m.recordUpdateForwarded("error")
		return a.failEDE(dns.RCodeServFail, dns.EDENetworkError)
	}
	if len(respWire) > len(a.buf) {
		m.recordUpdateForwarded("error")
		return a.failEDE(dns.RCodeServFail, dns.EDENetworkError)
	}
	var parsed dns.Message
	if perr := parsed.Unpack(respWire); perr != nil || !parsed.Header.Response || parsed.Header.ID != a.query.Header.ID || parsed.Header.Opcode != dns.OpcodeUpdate {
		m.recordUpdateForwarded("error")
		return a.failEDE(dns.RCodeServFail, dns.EDENetworkError)
	}
	copy(a.buf, respWire)
	rcode := parsed.Header.RCode
	if rcode == dns.RCodeNoError {
		m.recordUpdateForwarded("ok")
		// Immediately schedule IXFR refresh so the Secondary reflects the update promptly (specs/019).
		m.TriggerResync(zname.Lower())
	} else {
		m.recordUpdateForwarded("refused")
	}
	reply := Reply{
		Message:         a.buf[:len(respWire)],
		RCode:           rcode,
		Type:            dns.TypeSOA,
		Zone:            a.reply.Zone,
		Name:            zname,
		tsigBytes:       a.reply.tsigBytes,
		committedUpdate: rcode == dns.RCodeNoError,
	}
	if rcode != dns.RCodeNoError {
		reply.category = rrlError
	}
	return reply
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
