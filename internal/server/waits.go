package server

import (
	"context"
	"errors"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// The steps of DNSSEC wait for the resolvers to forget what they have (specs/006). Each server counts its own
// waits, and only while it runs, with a clock that does not jump: the one of the system may be wrong, or be put
// right in the middle of a wait, and a step taken too early takes the zone away from everyone who checks it.
// What was counted is kept in the database, so a restart goes on from there, and at most counts a
// minute again.

// Group is what a Signer has to know of the other servers of its group (specs/008). Without one, the server is
// alone.
type Group interface {
	// Received reports whether this server has everything that each of the others had made until so long ago.
	Received(ago time.Duration) bool
	// Served returns for how long each of the others has had the key in all its answers of the zone: the
	// shortest of them.
	Served(zone store.Key, key string) time.Duration
	// Published returns for how long each of the others has had the key in the apex DNSKEY RRset of the zone:
	// the shortest of them. Returns 0 when any peer has not confirmed published DNSKEY state (including peers
	// running an older minor version without msgHave.Published, D-0034).
	Published(zone store.Key, key string) time.Duration
	// Unpublished returns for how long each of the others has received since and has NOT had the key in the
	// apex DNSKEY RRset of the zone: the shortest of them. Returns 0 when any peer still publishes the key,
	// has not received since, or has not confirmed published DNSKEY state.
	Unpublished(zone store.Key, key string, since store.Version) time.Duration
}

// publishedCapabilityGroup is optionally implemented by Group (sync.Engine) to report whether any
// active remote peer speaks an older minor version without msgHave.Published (D-0034).
type publishedCapabilityGroup interface {
	HasLegacyPeerWithoutPublished() bool
}

const (
	// spareSigns is for how long a spare key still signs: somebody may have published its DS without saying it.
	spareSigns = store.DefaultDSTTL * time.Second
	// spareKept is for how long a spare key is kept (specs/004).
	spareKept = 30 * 24 * time.Hour
	// saveWaits is how often what was counted is kept in the database.
	saveWaits = time.Minute
)

// waitKey says what is waited for.
type waitKey struct {
	zone store.Key
	id   string
}

// wait is how much of a wait was counted.
type wait struct {
	elapsed, total time.Duration
	// counting is whether the time passes for it, since the last tend.
	counting bool
	// unsaved is true when latched outside count() and not yet persisted by save().
	unsaved bool
}

func keyWait(k *store.DNSSECKey) string { return "key/" + k.ID }

func algSigWait(k *store.DNSSECKey) string { return "algsig/" + k.ID }

func algPubWait(k *store.DNSSECKey) string { return "algpub/" + k.ID }

func algRetireWait(k *store.DNSSECKey) string {
	return "algret/" + k.ID + "/" + strconv.FormatInt(k.DS.At.UnixMilli(), 10)
}

func dsWait(k *store.DNSSECKey) string {
	return "ds/" + k.ID + "/" + strconv.FormatInt(k.DS.At.UnixMilli(), 10)
}

func spareWait(k *store.DNSSECKey) string { return "spare/" + k.ID }

func spareRetireWait(k *store.DNSSECKey) string { return "spareret/" + k.ID }

func dsNoPubWait(k *store.DNSSECKey) string { return "dsnopub/" + k.ID }

func shownWait(k *store.DNSSECKey) string { return "shown/" + k.ID }

func duration(seconds uint32) time.Duration { return time.Duration(seconds) * time.Second }

// propDelay returns D_prop (RFC 6781 / RFC 7583, minimum 60s; specs/006).
func (s *Signer) propDelay() time.Duration {
	if s.tuning.propDelay > 0 {
		return s.tuning.propDelay
	}
	return dnssec.PropagationDelay
}

// spareSignDuration returns how long a spare key keeps signing: at least 24 hours, or the largest
// known DS TTL of the zone if longer.
func spareSignDuration(d *store.DNSSEC) time.Duration {
	limit := spareSigns
	if d != nil {
		for i := range d.Keys {
			limit = max(limit, duration(d.Keys[i].DS.TTL))
		}
	}
	return limit
}

// waitsForZone reports whether the resolvers have to forget the zone from before its key.
func waitsForZone(d *store.DNSSEC) bool {
	return d.Step == store.StepPublishDS || d.Step == store.StepReplaceDS
}

// awaitingFirstDS reports whether no key in d has ever had a DS confirmed (neither DSPublished nor
// DSRemoved): either initial DNSSECAwaitingDS or DNSSECDisabling/StepRemoveDS entered before any
// DS was ever confirmed. While true, concurrent-enable spare keys may have their DS at the
// registrar and remain published and signing without aging spare waits.
func awaitingFirstDS(d *store.DNSSEC) bool {
	if d == nil || len(d.Keys) == 0 {
		return false
	}
	if d.State != store.DNSSECAwaitingDS && (d.State != store.DNSSECDisabling || d.Step != store.StepRemoveDS) {
		return false
	}
	for i := range d.Keys {
		if d.Keys[i].DS.State != "" {
			return false
		}
	}
	return true
}

// zoneDNSKEYTTL returns the maximum effective DNSKEY TTL (SOA TTL capped at dnssec.MaxTTL, or
// remembered SOA TTL) across the default zone, all active named views of the same zone, and any
// extra zone snapshots (such as z.Zone and z.Signed during targetOf before observeServed runs).
func (s *Signer) zoneDNSKEYTTL(zone store.Key, all []store.SecureZone, extra ...*dns.Zone) time.Duration {
	def := defaultZoneKey(zone)
	_, best := s.store.RememberedTTL(def)
	if all == nil {
		all = s.store.SecureZones()
	}
	for i := range all {
		if !all[i].Key.Zone.Equal(def.Zone) {
			continue
		}
		if all[i].Key.View != "" {
			_, rem := s.store.RememberedTTL(all[i].Key)
			best = max(best, rem)
		}
		if all[i].Served != nil {
			best = max(best, duration(min(soaTTL(all[i].Served), dnssec.MaxTTL)))
		}
	}
	for _, z := range extra {
		if z != nil {
			best = max(best, duration(min(soaTTL(z), dnssec.MaxTTL)))
		}
	}
	return best
}

// isSpareWithdrawn reports whether k was already withdrawn from DNSKEY as a different-algorithm
// spare key (tracked persistently in s.waits via spareRetireWait).
func (s *Signer) isSpareWithdrawn(zone store.Key, k *store.DNSSECKey) bool {
	if k == nil {
		return false
	}
	def := defaultZoneKey(zone)
	s.mu.Lock()
	_, ok := s.waits[waitKey{def, spareRetireWait(k)}]
	s.mu.Unlock()
	return ok
}

// hasWait reports whether id is currently tracked in s.waits for zone.
func (s *Signer) hasWait(zone store.Key, id string) bool {
	def := defaultZoneKey(zone)
	s.mu.Lock()
	_, ok := s.waits[waitKey{def, id}]
	s.mu.Unlock()
	return ok
}

// keyActivelyPublishedInSignedViews reports whether k is published in DNSKEY in curSigned or any
// actually-signed served view of the same zone (ignoring unsigned initial snapshots loaded by
// Store.Open before SetSigner, and ignoring withheld snapshots). hasSigned is true iff at least
// one signed view snapshot was present.
func keyActivelyPublishedInSignedViews(zone store.Key, k *store.DNSSECKey, curSigned *dns.Zone, all []store.SecureZone) (published, hasSigned bool) {
	def := defaultZoneKey(zone)
	if curSigned != nil && signedZone(curSigned) != nil {
		hasSigned = true
		if publishesKey(curSigned, k) {
			return true, true
		}
	}
	for i := range all {
		v := &all[i]
		if !v.Key.Zone.Equal(def.Zone) || v.Served == nil || signedZone(v.Served) == nil {
			continue
		}
		hasSigned = true
		if publishesKey(v.Served, k) {
			return true, true
		}
	}
	return false, hasSigned
}

// isDSNoPub reports whether k (a DSRemoved key) was suppressed from DNSKEY publication on this
// server (tracked persistently in s.waits via dsnopub/<id> so restarts after dsWait is persisted
// never start publishing k in DNSKEY without pre-signing).
func (s *Signer) isDSNoPub(zone store.Key, k *store.DNSSECKey) bool {
	if k == nil {
		return false
	}
	return s.hasWait(zone, dsNoPubWait(k))
}

// latchDSNoPub persists the dsnopub/<id> suppression marker for a DSRemoved key suppressed from DNSKEY.
func (s *Signer) latchDSNoPub(zone store.Key, k *store.DNSSECKey) {
	if k == nil {
		return
	}
	def := defaultZoneKey(zone)
	wk := waitKey{def, dsNoPubWait(k)}
	s.mu.Lock()
	if _, known := s.waits[wk]; !known {
		s.waits[wk] = wait{unsaved: true}
	}
	s.mu.Unlock()
}

// latchAlgPub records algPubWait(k) as soon as the incoming DNSKEY is published in Step 1 -> Step 2
// so subsequent edits, remembered-TTL growth, or restarts before the next tend() tick never regress
// back to Step 1 and withdraw the published DNSKEY.
func (s *Signer) latchAlgPub(zone store.Key, k *store.DNSSECKey, total time.Duration) {
	if k == nil {
		return
	}
	def := defaultZoneKey(zone)
	wk := waitKey{def, algPubWait(k)}
	s.mu.Lock()
	if _, known := s.waits[wk]; !known {
		s.waits[wk] = wait{total: total, unsaved: true}
	}
	s.mu.Unlock()
}

// hadPublishedBeforeRestart reports whether this server's persisted wait state shows k was
// already published in DNSKEY prior to a restart (spare/<id> without spareret/<id>, algpub/<id>
// persisted upon entering Step 2, or key/<id> persisted by EnableDNSSEC / same-alg RollDNSSECKey).
// Always false when spareret/<id> is already present, in Step 1 of Algorithm Rollover (only
// algsig/<id> exists), and after ImportSnapshot / reset-group.
func (s *Signer) hadPublishedBeforeRestart(zone store.Key, k *store.DNSSECKey) bool {
	if k == nil {
		return false
	}
	def := defaultZoneKey(zone)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, withdrawn := s.waits[waitKey{def, spareRetireWait(k)}]; withdrawn {
		return false
	}
	if _, ok := s.waits[waitKey{def, spareWait(k)}]; ok {
		return true
	}
	if _, ok := s.waits[waitKey{def, algPubWait(k)}]; ok {
		return true
	}
	if _, ok := s.waits[waitKey{def, keyWait(k)}]; ok {
		return true
	}
	return false
}

// keyPublishedInZoneViews reports whether k is currently published in DNSKEY in curSigned or any
// signed served sibling view of the same zone. When no signed snapshot exists yet (such as during
// Store.Open -> Signer.Start -> SetSigner on process restart), falls back to persisted pre-restart
// publication evidence (spare/<id> or algpub/<id>) so Phase A survives both graceful and unclean
// restarts, while Step 1 crashes and fresh ImportSnapshot / reset-group boots return false.
func (s *Signer) keyPublishedInZoneViews(zone store.Key, k *store.DNSSECKey, curSigned *dns.Zone, all []store.SecureZone) bool {
	if all == nil {
		all = s.store.SecureZones()
	}
	if pub, hasSigned := keyActivelyPublishedInSignedViews(zone, k, curSigned, all); hasSigned {
		return pub
	}
	return s.hadPublishedBeforeRestart(zone, k)
}

// anyViewNotSigned reports whether z or any sibling view of the same zone currently has a signing failure.
func anyViewNotSigned(all []store.SecureZone, z *store.SecureZone) bool {
	if z.NotSigned != nil {
		return true
	}
	for i := range all {
		v := &all[i]
		if v.Key != z.Key && v.Key.Zone.Equal(z.Key.Zone) && v.NotSigned != nil {
			return true
		}
	}
	return false
}

// latchSpareRetire records spareRetireWait(k) with a latched total so subsequent SOA TTL reductions
// or ConfirmDS/ConfirmDSRemoved transitions never shorten the retire window or re-publish k.
// Once counting has started (w.elapsed > 0) and mayExpand is false (outside a P2P peer's possible
// Phase A window and with DNSKEY no longer published), total is never expanded — preventing
// restarts after an SOA TTL increase from resurrecting a spare.
func (s *Signer) latchSpareRetire(zone store.Key, k *store.DNSSECKey, total time.Duration, stillPublished, mayExpand bool) {
	if k == nil {
		return
	}
	def := defaultZoneKey(zone)
	wk := waitKey{def, spareRetireWait(k)}
	s.mu.Lock()
	w, known := s.waits[wk]
	if !known {
		w.total = total
		w.unsaved = true
		s.waits[wk] = w
	} else if total > w.total && (mayExpand || (stillPublished && !w.counting && w.elapsed == 0)) {
		w.total = total
		w.unsaved = true
		s.waits[wk] = w
	}
	s.mu.Unlock()
}

// isClusterWithdrawnOutgoing reports whether k is a non-active DSRemoved key known withdrawn across
// the entire cluster (no peer still publishes k in DNSKEY) or whose private part was permanently
// lost (lost_private recovery, so no server can sign with k), so it may stop signing once any local
// retire wait finishes and be excluded from AlgorithmRollover / algRetireWait.
// On a standalone server (s.group == nil), local spareret/<id> is authoritative; in a P2P group,
// only replicated DSFact.Withdrawn (or PrivateLost) guarantees no peer still publishes k in DNSKEY.
func (s *Signer) isClusterWithdrawnOutgoing(zone store.Key, k *store.DNSSECKey) bool {
	if k == nil || k.DS.State != store.DSRemoved || k.Role == store.KeyActive || k.Role == store.KeyIncoming {
		return false
	}
	if k.DS.Withdrawn || k.PrivateLost {
		return true
	}
	return s.group == nil && s.isSpareWithdrawn(zone, k)
}

// isOutgoingDNSKEYSuppressed reports whether k (a non-active DSRemoved key) must NOT be published
// in DNSKEY on this server without pre-signing. When true and !isClusterWithdrawnOutgoing, this
// server keeps k out of DNSKEY while STILL signing with k through dsWait + algRetireWait so any
// peer still publishing k in DNSKEY keeps valid cross-node RFC 4035 §2.2 signatures.
func (s *Signer) isOutgoingDNSKEYSuppressed(zone store.Key, d *store.DNSSEC, k *store.DNSSECKey, curSigned *dns.Zone, all []store.SecureZone) bool {
	if k == nil || k.DS.State != store.DSRemoved || k.Role == store.KeyActive || k.Role == store.KeyIncoming {
		return false
	}
	if k.DS.Withdrawn || k.PrivateLost || s.isSpareWithdrawn(zone, k) || s.isDSNoPub(zone, k) {
		return true
	}
	if !k.DS.FromSpare {
		return false
	}
	if all == nil {
		all = s.store.SecureZones()
	}
	pubAnyView, hasSigned := keyActivelyPublishedInSignedViews(zone, k, curSigned, all)
	if hasSigned {
		return !pubAnyView
	}
	def := defaultZoneKey(zone)
	return !s.hasWait(def, dsWait(k)) && !s.hadPublishedBeforeRestart(def, k)
}

// spareRetireDone reports whether k has completed its latched TTL_DNSKEY + D_prop signing window
// after DNSKEY withdrawal.
func (s *Signer) spareRetireDone(zone store.Key, k *store.DNSSECKey, all []store.SecureZone, extra ...*dns.Zone) bool {
	def := defaultZoneKey(zone)
	elapsed, known := s.waitProgress(def, spareRetireWait(k))
	want := known
	if want == 0 {
		want = s.zoneDNSKEYTTL(def, all, extra...) + s.propDelay()
	}
	return elapsed >= want
}

func (s *Signer) spareRetireWaitEntry(def store.Key, k *store.DNSSECKey, all []store.SecureZone, z *store.SecureZone, fallbackTotal time.Duration, mayExpand bool) wait {
	pub := anyViewPublishesKey(all, z, k)
	s.mu.Lock()
	old, known := s.waits[waitKey{def, spareRetireWait(k)}]
	s.mu.Unlock()
	total := old.total
	if !known || pub || mayExpand {
		total = max(total, fallbackTotal)
	}
	return wait{total: total, counting: !pub}
}

// isAlgRollover reports whether d is actively rolling across algorithms (excluding outgoing keys
// known withdrawn across the entire cluster before being marked DSRemoved).
func (s *Signer) isAlgRollover(zone store.Key, d *store.DNSSEC) bool {
	if d == nil || d.State != store.DNSSECRolling || len(d.Keys) < 2 {
		return false
	}
	inAlg := d.Keys[0].Algorithm
	for i := range d.Keys[1:] {
		k := &d.Keys[i+1]
		if k.Role == store.KeyOutgoing && k.Algorithm != inAlg && !s.isClusterWithdrawnOutgoing(zone, k) {
			return true
		}
	}
	return false
}

// isAlgRolloverLocked is like isAlgRollover, assuming s.mu is already held and def is the default zone key.
func (s *Signer) isAlgRolloverLocked(def store.Key, d *store.DNSSEC) bool {
	if d == nil || d.State != store.DNSSECRolling || len(d.Keys) < 2 {
		return false
	}
	inAlg := d.Keys[0].Algorithm
	for i := range d.Keys[1:] {
		k := &d.Keys[i+1]
		if k.Role != store.KeyOutgoing || k.Algorithm == inAlg {
			continue
		}
		if k.DS.State == store.DSRemoved {
			if k.DS.Withdrawn || k.PrivateLost {
				continue
			}
			if s.group == nil {
				if _, withdrawn := s.waits[waitKey{def, spareRetireWait(k)}]; withdrawn {
					continue
				}
			}
		}
		return true
	}
	return false
}

// dsWaitTotal returns how long wait_ds_ttl lasts for a key whose DS was confirmed removed.
// During disabling, resolvers may still hold DNSKEY records for the SOA TTL (current or remembered).
// During key/algorithm rollover (RFC 6781 / RFC 7583), I_ret = TTL_DS + D_prop (specs/006).
func (s *Signer) dsWaitTotal(zone store.Key, d *store.DNSSEC, k *store.DNSSECKey, all []store.SecureZone, extra ...*dns.Zone) time.Duration {
	zone = defaultZoneKey(zone)
	fact := k.DS
	if d != nil && d.State == store.DNSSECDisabling {
		return duration(fact.TTL) + max(duration(fact.KeyTTL), s.zoneDNSKEYTTL(zone, all, extra...))
	}
	if d != nil && d.State == store.DNSSECRolling {
		return fact.Lasts() + s.propDelay()
	}
	return fact.Lasts()
}

// algSigDone reports whether step 1 (pre-signing with the new algorithm before publishing its DNSKEY)
// has completed for k across the default zone and every named view on this server and all peers.
func (s *Signer) algSigDone(zone store.Key, d *store.DNSSEC, k *store.DNSSECKey) bool {
	def := defaultZoneKey(zone)
	if s.isShown(def, k) || s.hasWait(def, algPubWait(k)) {
		return true
	}
	elapsed, total := s.waitProgress(def, algSigWait(k))
	want := max(duration(k.ZoneTTL)+s.propDelay(), total)
	if s.group != nil {
		elapsed = min(elapsed, s.group.Served(def, k.ID))
		for _, v := range s.store.SecureZones() {
			if v.Key.View != "" && v.Key.Zone.Equal(def.Zone) {
				elapsed = min(elapsed, s.group.Served(v.Key, k.ID))
			}
		}
	}
	return elapsed >= want
}

// dsRetireReady reports whether step 3 (wait_ds_ttl = TTL_DS + D_prop) has completed for outgoing key k,
// authorizing withdrawal of the old DNSKEY in step 4 of Algorithm Rollover (RFC 6781 §4.1.4).
func (s *Signer) dsRetireReady(zone store.Key, d *store.DNSSEC, k *store.DNSSECKey, all []store.SecureZone, extra ...*dns.Zone) bool {
	def := defaultZoneKey(zone)
	elapsed, known := s.waitProgress(def, dsWait(k))
	total := max(s.dsWaitTotal(def, d, k, all, extra...), known)
	return elapsed >= total
}

// publishesKey reports whether zone's apex DNSKEY RRset contains k.PublicKey.
func publishesKey(zone *dns.Zone, k *store.DNSSECKey) bool {
	if zone == nil || isWithheld(zone) {
		return false
	}
	r := zone.Lookup(zone.Name(), dns.TypeDNSKEY)
	if r.Kind != dns.Found {
		return false
	}
	for rec := range r.Set.Records() {
		if string(rec.Data) == string(k.PublicKey) {
			return true
		}
	}
	return false
}

// allViewsSignWith reports whether z and every other served view (default or named) of the same
// zone in all are currently signed with key k.
func allViewsSignWith(all []store.SecureZone, z *store.SecureZone, k *store.DNSSECKey) bool {
	if !signsWith(z.Served, k) {
		return false
	}
	for i := range all {
		v := &all[i]
		if v.Key != z.Key && v.Key.Zone.Equal(z.Key.Zone) && !signsWith(v.Served, k) {
			return false
		}
	}
	return true
}

// allViewsPublishKey reports whether z and every other served view of the same zone publish k in DNSKEY.
func allViewsPublishKey(all []store.SecureZone, z *store.SecureZone, k *store.DNSSECKey) bool {
	if !publishesKey(z.Served, k) {
		return false
	}
	for i := range all {
		v := &all[i]
		if v.Key != z.Key && v.Key.Zone.Equal(z.Key.Zone) && !publishesKey(v.Served, k) {
			return false
		}
	}
	return true
}

// allViewsUnpublishedKey reports whether z and every other served view of the same zone no longer
// publish k in DNSKEY (while still signing with k during step 4 of Algorithm Rollover).
func allViewsUnpublishedKey(all []store.SecureZone, z *store.SecureZone, k *store.DNSSECKey) bool {
	if publishesKey(z.Served, k) || !signsWith(z.Served, k) {
		return false
	}
	for i := range all {
		v := &all[i]
		if v.Key != z.Key && v.Key.Zone.Equal(z.Key.Zone) && (publishesKey(v.Served, k) || !signsWith(v.Served, k)) {
			return false
		}
	}
	return true
}

// anyViewPublishesKey reports whether z or any sibling view of the same zone currently publishes k in DNSKEY.
func anyViewPublishesKey(all []store.SecureZone, z *store.SecureZone, k *store.DNSSECKey) bool {
	if publishesKey(z.Served, k) {
		return true
	}
	for i := range all {
		v := &all[i]
		if v.Key != z.Key && v.Key.Zone.Equal(z.Key.Zone) && publishesKey(v.Served, k) {
			return true
		}
	}
	return false
}

// hasPublishedNonSpareAlgorithm reports whether d has any non-spare key with algorithm alg
// whose DNSKEY is currently eligible for publication (excluding incoming keys still in
// Step 1 wait_alg_sig, outgoing keys already withdrawn in Step 4 wait_alg_retire, and
// previously withdrawn spares later marked DSRemoved).
func (s *Signer) hasPublishedNonSpareAlgorithm(zone store.Key, d *store.DNSSEC, alg uint8, all []store.SecureZone, extra ...*dns.Zone) bool {
	if d == nil {
		return false
	}
	algRoll := s.isAlgRollover(zone, d)
	for i := range d.Keys {
		k := &d.Keys[i]
		if k.Role == store.KeySpare || k.Algorithm != alg {
			continue
		}
		if s.isOutgoingDNSKEYSuppressed(zone, d, k, nil, all) {
			continue
		}
		if algRoll {
			if d.Step == store.StepReplaceDS && i == 0 && !s.algSigDone(zone, d, k) {
				continue
			}
			if d.Step == store.StepWaitDS && k.Role == store.KeyOutgoing && k.DS.State == store.DSRemoved &&
				k.Algorithm != d.Keys[0].Algorithm && s.dsRetireReady(zone, d, k, all, extra...) {
				continue
			}
		}
		return true
	}
	return false
}

// isDiffAlgSpare reports whether k is a spare key whose algorithm is not currently published
// by any non-spare key (outside awaitingFirstDS). Per RFC 4035 §2.2 / RFC 6781 §4.1.4,
// such a key must never remain published without signing; if its DS was already shown it stays
// published and signing during spareSignDuration, then withdraws DNSKEY first and retains RRSIGs
// through a latched TTL_DNSKEY + D_prop window.
func (s *Signer) isDiffAlgSpare(zone store.Key, d *store.DNSSEC, k *store.DNSSECKey, all []store.SecureZone, extra ...*dns.Zone) bool {
	return k != nil && k.Role == store.KeySpare &&
		!awaitingFirstDS(d) &&
		!s.hasPublishedNonSpareAlgorithm(zone, d, k.Algorithm, all, extra...)
}

// diffAlgSpareNeedsDNSKEY reports whether a different-algorithm spare key k must still keep its
// DNSKEY published (and signing) because its DS may still be cached by resolvers (specs/006).
// Local DS display (isShown) always takes precedence. In a P2P group (s.group != nil), if this
// node already published k (or persisted pre-restart publication evidence without withdrawing k),
// it stays in Phase A through spareSignDuration(d).
func (s *Signer) diffAlgSpareNeedsDNSKEY(zone store.Key, d *store.DNSSEC, k *store.DNSSECKey, currentlyPublished bool) bool {
	if k == nil || k.Role != store.KeySpare || s.isSpareWithdrawn(zone, k) {
		return false
	}
	def := defaultZoneKey(zone)
	if s.waited(def, spareWait(k)) >= spareSignDuration(d) {
		return false
	}
	if s.isShown(def, k) {
		return true
	}
	if s.group != nil && currentlyPublished {
		return true
	}
	return false
}

// peerMayBeInPhaseA reports whether in a P2P group another peer may still be publishing spare k
// in Phase A (so an unpublished peer must cover spareSignDuration + TTL_DNSKEY + D_prop and track
// any SOA TTL increase during Phase A).
func (s *Signer) peerMayBeInPhaseA(zone store.Key, d *store.DNSSEC, k *store.DNSSECKey, curPublished bool) bool {
	return s.group != nil && k != nil && k.Role == store.KeySpare && !curPublished &&
		s.waited(defaultZoneKey(zone), spareWait(k)) < spareSignDuration(d)
}

// spareRetireTotal returns the initial or expanded duration for a different-algorithm spare key k's
// retire wait. In a P2P group while another peer may still be in Phase A, cover
// spareSignDuration(d) + TTL_DNSKEY + D_prop while keeping k unpublished in DNSKEY.
func (s *Signer) spareRetireTotal(zone store.Key, d *store.DNSSEC, k *store.DNSSECKey, baseRetire time.Duration, curPublished bool) time.Duration {
	if s.peerMayBeInPhaseA(zone, d, k, curPublished) {
		return spareSignDuration(d) + baseRetire
	}
	return baseRetire
}

// waitsOf returns what a zone waits for.
//
// For the DS of a key, the time counts from when this server knew that its removal was confirmed. For what the zone
// answered before its new key, it counts while the answers (including all active named views) have it: a zone that
// takes long to sign goes on without it after the request.
func (s *Signer) waitsOf(z *store.SecureZone, all []store.SecureZone) map[string]wait {
	waits := map[string]wait{}
	def := defaultZoneKey(z.Key)
	remZone, _ := s.store.RememberedTTL(def)
	for i := range all {
		if all[i].Key.View != "" && all[i].Key.Zone.Equal(def.Zone) {
			vz, _ := s.store.RememberedTTL(all[i].Key)
			remZone = max(remZone, vz)
		}
	}
	dnskeyTTL := s.zoneDNSKEYTTL(def, all, z.Served)
	prop := s.propDelay()
	algRoll := s.isAlgRollover(def, &z.DNSSEC)
	for i := range z.DNSSEC.Keys {
		k := &z.DNSSEC.Keys[i]
		switch {
		case k.DS.State == store.DSRemoved:
			waits[dsWait(k)] = wait{total: s.dsWaitTotal(z.Key, &z.DNSSEC, k, all, z.Served), counting: true}
			if !k.PrivateLost && (s.isSpareWithdrawn(def, k) || (k.DS.Withdrawn && (anyViewPublishesKey(all, z, k) || s.hadPublishedBeforeRestart(def, k)))) {
				waits[spareRetireWait(k)] = s.spareRetireWaitEntry(def, k, all, z, dnskeyTTL+prop, false)
			}
			if !k.DS.Withdrawn && !k.PrivateLost && s.isOutgoingDNSKEYSuppressed(def, &z.DNSSEC, k, z.Served, all) {
				waits[dsNoPubWait(k)] = wait{}
			}
			if !s.isClusterWithdrawnOutgoing(def, k) && algRoll && k.Role == store.KeyOutgoing && k.Algorithm != z.DNSSEC.Keys[0].Algorithm {
				waits[algRetireWait(k)] = wait{
					total:    dnskeyTTL + prop,
					counting: s.dsRetireReady(def, &z.DNSSEC, k, all, z.Served) && allViewsUnpublishedKey(all, z, k),
				}
			}
		case k.Role == store.KeySpare:
			if awaitingFirstDS(&z.DNSSEC) {
				waits[spareWait(k)] = wait{total: max(spareKept, spareSignDuration(&z.DNSSEC)), counting: false}
				continue
			}
			waits[spareWait(k)] = wait{total: max(spareKept, spareSignDuration(&z.DNSSEC)), counting: true}
			curPub := s.keyPublishedInZoneViews(def, k, z.Served, all)
			if (s.isSpareWithdrawn(def, k) || s.isDiffAlgSpare(def, &z.DNSSEC, k, all, z.Served)) &&
				!s.diffAlgSpareNeedsDNSKEY(def, &z.DNSSEC, k, curPub) {
				retTotal := s.spareRetireTotal(def, &z.DNSSEC, k, dnskeyTTL+prop, curPub)
				mayExpand := s.peerMayBeInPhaseA(def, &z.DNSSEC, k, curPub)
				waits[spareRetireWait(k)] = s.spareRetireWaitEntry(def, k, all, z, retTotal, mayExpand)
			}
		}
	}
	if waitsForZone(&z.DNSSEC) {
		k := &z.DNSSEC.Keys[0]
		if algRoll {
			// RFC 6781 §4.1.4 step 1: pre-sign without publishing new DNSKEY for I_sig = TTL_max + D_prop.
			// Once step 1 has completed (including latched algPubWait across P2P restarts) or any
			// view already publishes the incoming DNSKEY, never inflate sigTotal with later remZone
			// growth or freeze algPubWait counting.
			sigDone := s.algSigDone(def, &z.DNSSEC, k) || anyViewPublishesKey(all, z, k)
			sigTotal := duration(k.ZoneTTL) + prop
			if !sigDone {
				sigTotal = max(sigTotal, remZone+prop)
			}
			waits[algSigWait(k)] = wait{total: sigTotal, counting: allViewsSignWith(all, z, k)}
			// RFC 6781 §4.1.4 step 2: create/persist algPubWait only once step 1 actually completes
			// (or DNSKEY is already published), and preserve an existing algPubWait across P2P
			// restarts where Group.Served resets to 0 in memory before peers reconnect.
			if sigDone {
				pubCounting := allViewsSignWith(all, z, k) && allViewsPublishKey(all, z, k)
				waits[algPubWait(k)] = wait{total: dnskeyTTL + prop, counting: pubCounting}
			}
		} else {
			total := max(duration(k.ZoneTTL), remZone)
			if z.DNSSEC.State == store.DNSSECRolling {
				// RFC 6781 / RFC 7583 CSK double-signature: I_pub = max(TTL_max, TTL_DNSKEY) + D_prop.
				total = max(total, dnskeyTTL) + prop
			}
			waits[keyWait(k)] = wait{total: total, counting: allViewsSignWith(all, z, k)}
		}
	}
	return waits
}

// soaTTL returns the TTL of the SOA record of a zone, which the DNSKEY ones have too.
func soaTTL(zone *dns.Zone) uint32 {
	if soa := zone.Lookup(zone.Name(), dns.TypeSOA); soa.Kind == dns.Found {
		return soa.Set.TTL
	}
	return 0
}

// signsWith reports whether a zone is signed with a key.
func signsWith(zone *dns.Zone, k *store.DNSSECKey) bool {
	z := signedZone(zone)
	return z != nil && slices.ContainsFunc(z.Keys(), func(p dnssec.PublicKey) bool { return string(p.AppendData(nil)) == string(k.PublicKey) })
}

// notice takes note of answers without the key that is, or is to be, the one of the zone: the resolvers have to
// forget them before they get its DS. served is nil when the Signer leaves to the store what they are made from.
func (s *Signer) notice(z *store.ZoneToSign, served *dns.Zone) {
	if served == nil {
		served = z.Signed
	}
	if served == nil {
		served = z.Zone
	}
	if served == nil || len(z.DNSSEC.Keys) == 0 || isWithheld(served) || signsWith(served, &z.DNSSEC.Keys[0]) {
		return
	}
	ttl := uint32(0)
	for i := range served.NumSets() {
		ttl = max(ttl, served.Set(i).TTL)
	}
	def := defaultZoneKey(z.Key)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.uncovered[def] = max(s.uncovered[def], duration(ttl))
}

// waitProgress returns how long this server has waited for something and the largest known total for it.
func (s *Signer) waitProgress(zone store.Key, id string) (elapsed, total time.Duration) {
	zone = defaultZoneKey(zone)
	s.mu.Lock()
	defer s.mu.Unlock()
	w := s.waits[waitKey{zone, id}]
	if w.counting {
		w.elapsed += max(0, s.tuning.running()-s.counted)
	}
	return w.elapsed, w.total
}

// waited returns for how long this server has waited for something, which is zero when it does not know of it.
func (s *Signer) waited(zone store.Key, id string) time.Duration {
	elapsed, _ := s.waitProgress(zone, id)
	return elapsed
}

// isShown reports whether this server has already shown the DS of k.
func (s *Signer) isShown(zone store.Key, k *store.DNSSECKey) bool {
	zone = defaultZoneKey(zone)
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.shown[waitKey{zone, k.ID}]
}

// markShown records in the database and in memory that the DS of k has been shown.
func (s *Signer) markShown(zone store.Key, k *store.DNSSECKey) error {
	zone = defaultZoneKey(zone)
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	key := waitKey{zone, k.ID}
	s.mu.Lock()
	already := s.shown[key]
	s.mu.Unlock()
	if already {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), saveLimit)
	defer cancel()
	if err := s.store.AddWait(ctx, store.Wait{Zone: zone, ID: shownWait(k)}); err != nil {
		return err
	}
	s.mu.Lock()
	s.shown[key] = true
	s.mu.Unlock()
	s.empty = false
	return nil
}

// loadWaits reads what was counted before the server stopped.
func (s *Signer) loadWaits(ctx context.Context) error {
	waits, err := s.store.Waits(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, w := range waits {
		if id, ok := strings.CutPrefix(w.ID, "shown/"); ok {
			s.shown[waitKey{w.Zone, id}] = true
			continue
		}
		s.waits[waitKey{w.Zone, w.ID}] = wait{elapsed: w.Elapsed, total: w.Total}
	}
	s.counted = s.tuning.running()
	return nil
}

// tend counts the time that passed, and takes the steps of DNSSEC that nobody has to ask for: the end of a
// change of key or of DNSSEC, algorithm rollover phase transitions (step 1->2 and step 3->4), and the end of
// the keys that are of no use.
func (s *Signer) tend(ctx context.Context) {
	zones := s.store.SecureZones()
	changed, going := s.count(zones)
	going = going || s.store.HasRememberedTTLs()
	if changed || going && s.tuning.running()-time.Duration(s.saved.Load()) >= saveWaits {
		s.save(ctx)
	}
	var finishedZones map[string]struct{}
	for i := range zones {
		z := &zones[i]
		if z.Key.View == "" {
			if ok, del := s.finishable(z, zones); ok {
				if s.finish(ctx, z, del) {
					if finishedZones == nil {
						finishedZones = make(map[string]struct{})
					}
					finishedZones[z.Key.Zone.Lower().String()] = struct{}{}
				}
				continue
			}
		} else if _, ok := finishedZones[z.Key.Zone.Lower().String()]; ok {
			// ChangeDNSSEC on the default zone already re-signed all views of this zone.
			continue
		}
		def := defaultZoneKey(z.Key)
		// Algorithm Rollover automatic phase transitions (RFC 6781 §4.1.4):
		//  - Step 1 -> Step 2: once pre-sign wait finishes, resign to publish the incoming DNSKEY.
		//  - Step 3 -> Step 4: once DS TTL wait finishes, resign to withdraw the outgoing DNSKEY while keeping its RRSIGs.
		if z.NotSigned == nil && s.isAlgRollover(def, &z.DNSSEC) {
			if z.DNSSEC.Step == store.StepReplaceDS {
				in := &z.DNSSEC.Keys[0]
				if s.algSigDone(def, &z.DNSSEC, in) && !publishesKey(z.Served, in) {
					s.resign(ctx, z.Key)
					continue
				}
			}
			if z.DNSSEC.Step == store.StepWaitDS {
				needRetire := false
				for j := range z.DNSSEC.Keys[1:] {
					old := &z.DNSSEC.Keys[j+1]
					if old.Role == store.KeyOutgoing && old.DS.State == store.DSRemoved &&
						!s.isClusterWithdrawnOutgoing(def, old) &&
						old.Algorithm != z.DNSSEC.Keys[0].Algorithm &&
						s.dsRetireReady(def, &z.DNSSEC, old, zones) && publishesKey(z.Served, old) {
						needRetire = true
						break
					}
				}
				if needRetire {
					s.resign(ctx, z.Key)
					continue
				}
			}
		}
		// A spare key (or previously withdrawn spare marked DSRemoved) that needs DNSKEY withdrawal
		// or has finished its signing window (resign both default zone and named views).
		for j := range z.DNSSEC.Keys {
			k := &z.DNSSEC.Keys[j]
			if z.NotSigned != nil {
				continue
			}
			needResign := false
			switch {
			case k.Role == store.KeySpare:
				curPub := s.keyPublishedInZoneViews(def, k, z.Served, zones)
				if signsWith(z.Served, k) && !s.spareSignsFor(def, &z.DNSSEC, k, curPub, zones) {
					needResign = true
				} else if (s.isSpareWithdrawn(def, k) || s.isDiffAlgSpare(def, &z.DNSSEC, k, zones)) &&
					!s.diffAlgSpareNeedsDNSKEY(def, &z.DNSSEC, k, curPub) && publishesKey(z.Served, k) {
					needResign = true
				}
			case s.isClusterWithdrawnOutgoing(def, k):
				if publishesKey(z.Served, k) || (signsWith(z.Served, k) && (k.PrivateLost || !s.isSpareWithdrawn(def, k) || s.spareRetireDone(def, k, zones))) {
					needResign = true
				}
			case s.isOutgoingDNSKEYSuppressed(def, &z.DNSSEC, k, z.Served, zones):
				if publishesKey(z.Served, k) {
					needResign = true
				}
			}
			if needResign {
				s.resign(ctx, z.Key)
				break
			}
		}
	}
}

// count counts the time since the last call. It reports whether what is in the database is wrong now, because there
// is a new wait, or one that begins again, and whether some wait is still going on.
func (s *Signer) count(zones []store.SecureZone) (changed, going bool) {
	now := s.tuning.running()
	zoneWaits := make([]map[string]wait, len(zones))
	zoneAlgRoll := make([]bool, len(zones))
	for i := range zones {
		if zones[i].Key.View != "" {
			continue
		}
		zoneWaits[i] = s.waitsOf(&zones[i], zones)
		zoneAlgRoll[i] = s.isAlgRollover(zones[i].Key, &zones[i].DNSSEC)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	passed := max(0, now-s.counted)
	s.counted = now
	next := map[waitKey]wait{}
	liveShown := map[waitKey]bool{}
	for i := range zones {
		z := &zones[i]
		if z.Key.View != "" {
			continue
		}
		for j := range z.DNSSEC.Keys {
			sk := waitKey{z.Key, z.DNSSEC.Keys[j].ID}
			if s.shown[sk] {
				liveShown[sk] = true
			}
		}
		algRoll := zoneAlgRoll[i]
		for id, w := range zoneWaits[i] {
			k := waitKey{z.Key, id}
			old, known := s.waits[k]
			w.total = max(w.total, old.total)
			w.elapsed = old.elapsed
			if old.counting {
				w.elapsed += passed
			}
			uncovTarget := ""
			if waitsForZone(&z.DNSSEC) {
				if algRoll {
					if _, done := zoneWaits[i][algPubWait(&z.DNSSEC.Keys[0])]; !done {
						uncovTarget = algSigWait(&z.DNSSEC.Keys[0])
					}
				} else {
					uncovTarget = keyWait(&z.DNSSEC.Keys[0])
				}
			}
			if ttl, again := s.uncovered[z.Key]; again && id == uncovTarget && !s.shown[waitKey{z.Key, z.DNSSEC.Keys[0].ID}] {
				extra := time.Duration(0)
				if z.DNSSEC.State == store.DNSSECRolling {
					extra = s.propDelay()
				}
				w.elapsed, w.total = 0, max(w.total, ttl+extra)
				changed = true
			}
			changed = changed || !known || old.unsaved || w.total != old.total
			going = going || (old.counting || w.counting) && w.elapsed < w.total
			next[k] = w
		}
	}
	// Keep any key marked shown concurrently after zones was snapshotted, as long as it still exists in the store.
	for sk := range s.shown {
		if liveShown[sk] || sk.zone.View != "" {
			continue
		}
		if cur, err := s.store.SecureZone(sk.zone); err == nil && slices.ContainsFunc(cur.DNSSEC.Keys, func(k store.DNSSECKey) bool { return k.ID == sk.id }) {
			liveShown[sk] = true
		}
	}
	// Keep any spareRetireWait or spareWait created concurrently after zones was snapshotted, as long
	// as the key still exists in the store in the corresponding role (protects Phase A and latched
	// retire windows from being erased by a concurrent tend() with a stale SecureZones snapshot).
	for wk, old := range s.waits {
		if _, kept := next[wk]; kept || wk.zone.View != "" {
			continue
		}
		if id, ok := strings.CutPrefix(wk.id, "spareret/"); ok {
			if cur, err := s.store.SecureZone(wk.zone); err == nil && slices.ContainsFunc(cur.DNSSEC.Keys, func(k store.DNSSECKey) bool {
				return k.ID == id && !k.PrivateLost && (k.Role == store.KeySpare || (k.DS.State == store.DSRemoved && k.Role != store.KeyActive && k.Role != store.KeyIncoming))
			}) {
				if old.unsaved {
					changed = true
					old.unsaved = false
				}
				going = going || (old.counting && old.elapsed < old.total)
				next[wk] = old
			}
			continue
		}
		if id, ok := strings.CutPrefix(wk.id, "spare/"); ok {
			if cur, err := s.store.SecureZone(wk.zone); err == nil && slices.ContainsFunc(cur.DNSSEC.Keys, func(k store.DNSSECKey) bool {
				return k.ID == id && k.Role == store.KeySpare
			}) {
				if old.unsaved {
					changed = true
					old.unsaved = false
				}
				going = going || (old.counting && old.elapsed < old.total)
				next[wk] = old
			}
			continue
		}
		if id, ok := strings.CutPrefix(wk.id, "dsnopub/"); ok {
			if cur, err := s.store.SecureZone(wk.zone); err == nil && slices.ContainsFunc(cur.DNSSEC.Keys, func(k store.DNSSECKey) bool {
				return k.ID == id && k.DS.State == store.DSRemoved && k.Role != store.KeyActive && k.Role != store.KeyIncoming
			}) {
				if old.unsaved {
					changed = true
					old.unsaved = false
				}
				next[wk] = old
			}
			continue
		}
		if id, ok := strings.CutPrefix(wk.id, "algpub/"); ok {
			if cur, err := s.store.SecureZone(wk.zone); err == nil &&
				waitsForZone(&cur.DNSSEC) && s.isAlgRolloverLocked(wk.zone, &cur.DNSSEC) &&
				len(cur.DNSSEC.Keys) > 0 && cur.DNSSEC.Keys[0].ID == id {
				if old.unsaved {
					changed = true
					old.unsaved = false
				}
				going = going || (old.counting && old.elapsed < old.total)
				next[wk] = old
			}
		}
	}
	clear(s.uncovered)
	changed = changed || len(next) != len(s.waits) || len(liveShown) != len(s.shown)
	s.waits = next
	s.shown = liveShown
	return changed, going
}

// save keeps in the database what was counted.
func (s *Signer) save(ctx context.Context) {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	s.mu.Lock()
	waits := make([]store.Wait, 0, len(s.waits)+len(s.shown))
	for k, w := range s.waits {
		waits = append(waits, store.Wait{Zone: k.zone, ID: k.id, Elapsed: w.elapsed, Total: w.total})
	}
	for k := range s.shown {
		waits = append(waits, store.Wait{Zone: k.zone, ID: "shown/" + k.id})
	}
	s.mu.Unlock()
	s.saved.Store(int64(s.tuning.running()))
	hasTTLs := s.store.HasRememberedTTLs()
	if len(waits) == 0 && !hasTTLs && s.empty {
		return
	}
	err := s.store.SaveWaits(ctx, waits)
	if ctx.Err() != nil {
		return
	}
	s.empty = err == nil && len(waits) == 0 && !hasTTLs
	s.fail(store.Key{}, "cannot keep in the database for how long the steps of DNSSEC have waited, and a restart would begin them again", err)
}

// fail writes an error of a zone, or of none, in the log, unless it is the same one as the last time. Nil is for
// when there is none any more.
func (s *Signer) fail(zone store.Key, text string, err error) {
	k := waitKey{zone, text}
	s.mu.Lock()
	if err == nil {
		delete(s.failed, k)
		s.mu.Unlock()
		return
	}
	if s.failed[k] == err.Error() {
		s.mu.Unlock()
		return
	}
	s.failed[k] = err.Error()
	s.mu.Unlock()
	fields := []log.Field{log.Err(err)}
	if zone.Kind != "" {
		fields = zoneLogFields(zone, log.Err(err))
	}
	s.log.Log(log.TypeService, log.LevelError, text, fields...)
}

// spareSignsFor reports whether a spare key still has to sign.
// While awaiting the first DS (including disabling/remove_ds entered from awaiting_ds), any of
// the zone's keys may have its DS at the registrar. For a different-algorithm spare (or an already
// withdrawn spare), it signs throughout Phase A (while a DS may be cached) and throughout
// Phase B (until its latched TTL_DNSKEY + D_prop retire wait completes).
func (s *Signer) spareSignsFor(zone store.Key, d *store.DNSSEC, k *store.DNSSECKey, currentlyPublished bool, all []store.SecureZone, extra ...*dns.Zone) bool {
	if awaitingFirstDS(d) {
		return true
	}
	def := defaultZoneKey(zone)
	if s.isSpareWithdrawn(def, k) || s.isDiffAlgSpare(def, d, k, all, extra...) {
		if s.diffAlgSpareNeedsDNSKEY(def, d, k, currentlyPublished) {
			return true
		}
		return !s.spareRetireDone(def, k, all, extra...)
	}
	return s.waited(def, spareWait(k)) < spareSignDuration(d)
}

func (s *Signer) waitStepAt(z *store.SecureZone, run time.Duration) (step Step, left time.Duration, counting bool) {
	def := defaultZoneKey(z.Key)
	algRoll := s.isAlgRollover(def, &z.DNSSEC)
	if waitsForZone(&z.DNSSEC) {
		k := &z.DNSSEC.Keys[0]
		all := s.store.SecureZones()
		waits := s.waitsOf(z, all)
		if algRoll {
			// Step 1: pre-sign wait (wait_alg_sig). Once step 1 has completed and DNSKEY
			// publication has begun (latched in algPubWait, already published in any view, or
			// DS already shown), never regress back to StepWaitAlgSig.
			if !s.isShown(def, k) && !s.hasWait(def, algPubWait(k)) && !anyViewPublishesKey(all, z, k) {
				ws := waits[algSigWait(k)]
				s.mu.Lock()
				known := s.waits[waitKey{def, algSigWait(k)}]
				extra := max(0, run-s.counted)
				ttl, again := s.uncovered[def]
				s.mu.Unlock()
				total, elapsed := max(ws.total, known.total, ttl+s.propDelay()), known.elapsed
				if known.counting {
					elapsed += extra
				}
				if again {
					elapsed = 0
				}
				if s.group != nil {
					elapsed = min(elapsed, s.group.Served(def, k.ID))
					for i := range all {
						if all[i].Key.View != "" && all[i].Key.Zone.Equal(def.Zone) {
							elapsed = min(elapsed, s.group.Served(all[i].Key, k.ID))
						}
					}
				}
				if elapsed < total {
					return StepWaitAlgSig, total - elapsed, ws.counting
				}
			}
			// Step 2: DNSKEY publication wait (wait_zone_ttl)
			wp := waits[algPubWait(k)]
			s.mu.Lock()
			knownPub := s.waits[waitKey{def, algPubWait(k)}]
			extraPub := max(0, run-s.counted)
			s.mu.Unlock()
			pubTotal, pubElapsed := max(wp.total, knownPub.total, s.zoneDNSKEYTTL(def, all, z.Served)+s.propDelay()), knownPub.elapsed
			if knownPub.counting {
				pubElapsed += extraPub
			}
			if s.group != nil {
				pubElapsed = min(pubElapsed, s.group.Published(def, k.ID))
				for i := range all {
					if all[i].Key.View != "" && all[i].Key.Zone.Equal(def.Zone) {
						pubElapsed = min(pubElapsed, s.group.Published(all[i].Key, k.ID))
					}
				}
			}
			if pubElapsed < pubTotal || !wp.counting {
				return StepWaitZone, max(0, pubTotal-pubElapsed), wp.counting
			}
			return Step(z.DNSSEC.Step), 0, true
		}

		w := waits[keyWait(k)]
		s.mu.Lock()
		known := s.waits[waitKey{def, keyWait(k)}]
		extra := max(0, run-s.counted)
		ttl, again := s.uncovered[def]
		s.mu.Unlock()
		extraProp := time.Duration(0)
		if z.DNSSEC.State == store.DNSSECRolling {
			extraProp = s.propDelay()
		}
		total, elapsed := max(w.total, known.total, ttl+extraProp), known.elapsed
		if known.counting {
			elapsed += extra
		}
		if again {
			elapsed = 0
		}
		if s.group != nil {
			elapsed = min(elapsed, s.group.Served(def, k.ID))
			for i := range all {
				if all[i].Key.View != "" && all[i].Key.Zone.Equal(def.Zone) {
					elapsed = min(elapsed, s.group.Served(all[i].Key, k.ID))
				}
			}
		}
		return StepWaitZone, max(0, total-elapsed), w.counting
	}
	if z.DNSSEC.Step == store.StepWaitDS {
		dsLeft := s.leftOfDSAt(z, run)
		if dsLeft > 0 {
			return StepWaitDS, max(0, dsLeft), true
		}
		disablingNotSigned := z.DNSSEC.State == store.DNSSECDisabling && anyViewNotSigned(s.store.SecureZones(), z)
		if algRoll {
			retLeft, retCounting := s.leftOfAlgRetireAt(z, run)
			if !disablingNotSigned {
				if sRetLeft, sRetCounting, has := s.leftOfRemovedSpareRetireAt(z, run); has {
					retLeft = max(retLeft, sRetLeft)
					retCounting = retCounting && sRetCounting
				}
			}
			return StepWaitAlgRetire, max(0, retLeft), retCounting
		}
		if !disablingNotSigned {
			if sRetLeft, sRetCounting, has := s.leftOfRemovedSpareRetireAt(z, run); has && (sRetLeft > 0 || !sRetCounting) {
				return StepWaitAlgRetire, max(0, sRetLeft), sRetCounting
			}
		}
		return StepWaitDS, 0, true
	}
	return Step(z.DNSSEC.Step), 0, true
}

// leftOfDSAt returns for how long the DS of the keys that go away may still count for a resolver at
// monotonic instant run or, below zero, since when none does.
func (s *Signer) leftOfDSAt(z *store.SecureZone, run time.Duration) time.Duration {
	def := defaultZoneKey(z.Key)
	left := time.Duration(math.MinInt64)
	waits := s.waitsOf(z, s.store.SecureZones())
	s.mu.Lock()
	defer s.mu.Unlock()
	extra := max(0, run-s.counted)
	for _, k := range removedKeys(&z.DNSSEC) {
		known := s.waits[waitKey{def, dsWait(k)}]
		elapsed := known.elapsed
		if known.counting {
			elapsed += extra
		}
		left = max(left, max(waits[dsWait(k)].total, known.total)-elapsed)
	}
	return left
}

// leftOfAlgRetireAt returns how long step 4 (retaining old-algorithm signatures after withdrawing the old DNSKEY)
// still has to wait at monotonic instant run across this server and all peers in all views, or <= 0 once finished.
func (s *Signer) leftOfAlgRetireAt(z *store.SecureZone, run time.Duration) (left time.Duration, counting bool) {
	def := defaultZoneKey(z.Key)
	all := s.store.SecureZones()
	waits := s.waitsOf(z, all)
	type retireEntry struct {
		key      *store.DNSSECKey
		w, known wait
	}
	var entries []retireEntry
	inAlg := z.DNSSEC.Keys[0].Algorithm
	s.mu.Lock()
	extra := max(0, run-s.counted)
	for _, k := range removedKeys(&z.DNSSEC) {
		if k.Algorithm == inAlg || k.DS.Withdrawn || k.PrivateLost {
			continue
		}
		if s.group == nil {
			if _, withdrawn := s.waits[waitKey{def, spareRetireWait(k)}]; withdrawn {
				continue
			}
		}
		id := algRetireWait(k)
		entries = append(entries, retireEntry{key: k, w: waits[id], known: s.waits[waitKey{def, id}]})
	}
	s.mu.Unlock()

	if len(entries) == 0 {
		return 0, true
	}
	left = time.Duration(math.MinInt64)
	counting = true
	for _, e := range entries {
		elapsed := e.known.elapsed
		if e.known.counting {
			elapsed += extra
		}
		if s.group != nil {
			elapsed = min(elapsed, s.group.Unpublished(def, e.key.ID, e.key.Version))
			for i := range all {
				if all[i].Key.View != "" && all[i].Key.Zone.Equal(def.Zone) {
					elapsed = min(elapsed, s.group.Unpublished(all[i].Key, e.key.ID, e.key.Version))
				}
			}
		}
		if !e.w.counting {
			counting = false
		}
		left = max(left, max(e.w.total, e.known.total)-elapsed)
	}
	return left, counting
}

// leftOfRemovedSpareRetireAt returns remaining spareRetireWait time across removed keys that were
// already withdrawn as different-algorithm spares prior to ConfirmDS / ConfirmDSRemoved, as well
// as P2P Group.Unpublished time for cluster-withdrawn different-algorithm removed keys even on
// nodes without local spareRetireWait state (e.g. after ImportSnapshot or reset-group).
func (s *Signer) leftOfRemovedSpareRetireAt(z *store.SecureZone, run time.Duration) (left time.Duration, counting, has bool) {
	def := defaultZoneKey(z.Key)
	all := s.store.SecureZones()
	waits := s.waitsOf(z, all)
	type spareEntry struct {
		key      *store.DNSSECKey
		w, known wait
		hasLocal bool
	}
	var entries []spareEntry
	var inAlg uint8
	if len(z.DNSSEC.Keys) > 0 {
		inAlg = z.DNSSEC.Keys[0].Algorithm
	}
	s.mu.Lock()
	extra := max(0, run-s.counted)
	for _, k := range removedKeys(&z.DNSSEC) {
		if k.Role == store.KeyActive || k.Role == store.KeyIncoming || k.PrivateLost {
			continue
		}
		id := spareRetireWait(k)
		known, withdrawn := s.waits[waitKey{def, id}]
		peerWithdrawn := s.group != nil && len(z.DNSSEC.Keys) > 0 && k.DS.Withdrawn && k.Algorithm != inAlg
		if !withdrawn && !peerWithdrawn {
			continue
		}
		entries = append(entries, spareEntry{key: k, w: waits[id], known: known, hasLocal: withdrawn})
	}
	s.mu.Unlock()

	if len(entries) == 0 {
		return 0, true, false
	}
	left = time.Duration(math.MinInt64)
	counting = true
	peerNeed := s.zoneDNSKEYTTL(def, all, z.Served) + s.propDelay()
	for _, e := range entries {
		if e.hasLocal {
			elapsed := e.known.elapsed
			if e.known.counting {
				elapsed += extra
			}
			if !e.w.counting {
				counting = false
			}
			localLeft := max(e.w.total, e.known.total) - elapsed
			left = max(left, localLeft)
		}
		if s.group != nil {
			peerUnpub := s.group.Unpublished(def, e.key.ID, e.key.Version)
			for i := range all {
				if all[i].Key.View != "" && all[i].Key.Zone.Equal(def.Zone) {
					peerUnpub = min(peerUnpub, s.group.Unpublished(all[i].Key, e.key.ID, e.key.Version))
				}
			}
			left = max(left, peerNeed-peerUnpub)
		}
	}
	return left, counting, true
}

// untilOf projects left at monotonic instant run onto wall clock time without jitter between
// consecutive reads while the system clock does not jump.
func (s *Signer) untilOf(run, left time.Duration) time.Time {
	now := s.tuning.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	const drift = 100 * time.Millisecond
	if s.refNow.IsZero() || now.Sub(s.refNow.Add(run-s.refRun)).Abs() >= drift {
		s.refNow, s.refRun = now, run
	}
	return s.refNow.Add(run - s.refRun + left)
}

// removedKeys returns the keys that FinishDNSSEC deletes because their DS was taken out.
func removedKeys(d *store.DNSSEC) (keys []*store.DNSSECKey) {
	for i := range d.Keys {
		if k := &d.Keys[i]; k.DS.State == store.DSRemoved && (i > 0 || d.State == store.DNSSECDisabling) {
			keys = append(keys, k)
		}
	}
	return keys
}

// ended reports whether store.FinishDNSSEC may run: see finishable.
func (s *Signer) ended(z *store.SecureZone) bool {
	ok, _ := s.finishable(z, s.store.SecureZones())
	return ok
}

// finishable reports whether store.FinishDNSSEC may run, and which specific spare keys to delete
// when making room at MaxDNSSECKeys (nil deletes all eligible keys as usual). It deletes keys,
// and nothing brings them back, so what it needs is checked again each time: that the answers are
// signed with the key that stays, and that this server knows all that the others did while it waited.
func (s *Signer) finishable(z *store.SecureZone, all []store.SecureZone) (ok bool, deleteKeys []string) {
	if z.Key.View != "" {
		return false, nil
	}
	d := &z.DNSSEC
	if !d.Allows(store.FinishDNSSEC) {
		return false, nil
	}
	since := time.Duration(math.MaxInt64) // since the last wait ended
	if d.Step == store.StepWaitDS {
		run := s.tuning.running()
		since = -s.leftOfDSAt(z, run)
		if d.State != store.DNSSECDisabling && !allViewsSignWith(all, z, &d.Keys[0]) {
			return false, nil
		}
		if s.isAlgRollover(z.Key, d) {
			retLeft, retCounting := s.leftOfAlgRetireAt(z, run)
			if !retCounting {
				return false, nil
			}
			since = min(since, -retLeft)
		}
		if d.State != store.DNSSECDisabling || !anyViewNotSigned(all, z) {
			if sRetLeft, sRetCounting, has := s.leftOfRemovedSpareRetireAt(z, run); has {
				if !sRetCounting {
					return false, nil
				}
				since = min(since, -sRetLeft)
			}
		}
		return since >= 0 && (s.group == nil || s.group.Received(since)), nil
	}
	allReady := true
	for i := range d.Keys[1:] {
		k := &d.Keys[i+1]
		spareTotal := max(spareKept, spareSignDuration(d))
		since = min(since, s.waited(z.Key, spareWait(k))-spareTotal)
		if s.isSpareWithdrawn(z.Key, k) || s.isDiffAlgSpare(z.Key, d, k, all) {
			if !s.isSpareWithdrawn(z.Key, k) || anyViewPublishesKey(all, z, k) {
				allReady = false
				continue
			}
			elapsed, known := s.waitProgress(z.Key, spareRetireWait(k))
			want := known
			if want == 0 {
				want = s.zoneDNSKEYTTL(z.Key, all) + s.propDelay()
			}
			since = min(since, elapsed-want)
			if s.group != nil && !k.PrivateLost && k.Algorithm != d.Keys[0].Algorithm {
				peerSince := d.PlanVersion()
				if peerSince.IsZero() {
					peerSince = k.Version
				}
				peerNeed := s.zoneDNSKEYTTL(z.Key, all, z.Served) + s.propDelay()
				peerUnpub := s.group.Unpublished(z.Key, k.ID, peerSince)
				for j := range all {
					if all[j].Key.View != "" && all[j].Key.Zone.Equal(z.Key.Zone) {
						peerUnpub = min(peerUnpub, s.group.Unpublished(all[j].Key, k.ID, peerSince))
					}
				}
				since = min(since, peerUnpub-peerNeed)
			}
		}
	}
	if allReady && since >= 0 && (s.group == nil || s.group.Received(since)) {
		return true, nil
	}
	// At the key limit on a standalone server, drop spare keys whose DS was never shown so
	// roll-key is not blocked for 30 days by canceled rolls that never exposed a DS.
	// Different-algorithm spares still finish withdrawing their DNSKEY and their retire signing window first.
	if len(d.Keys) >= store.MaxDNSSECKeys && s.group == nil && allViewsSignWith(all, z, &d.Keys[0]) {
		for i := range d.Keys[1:] {
			k := &d.Keys[i+1]
			if k.Role != store.KeySpare || s.isShown(z.Key, k) {
				continue
			}
			if s.isSpareWithdrawn(z.Key, k) || s.isDiffAlgSpare(z.Key, d, k, all) {
				if anyViewPublishesKey(all, z, k) || !s.spareRetireDone(z.Key, k, all) {
					continue
				}
			}
			deleteKeys = append(deleteKeys, k.ID)
		}
		if len(deleteKeys) > 0 {
			return true, deleteKeys
		}
	}
	return false, nil
}

// finish takes the step that nobody has to ask for and reports whether it succeeded.
func (s *Signer) finish(ctx context.Context, z *store.SecureZone, deleteKeys []string) bool {
	d := &z.DNSSEC
	_, err := s.store.ChangeDNSSEC(ctx, store.DNSSECChange{Source: store.SourceServer, Zone: z.Key, Base: d.Version, Action: store.FinishDNSSEC, DeleteKeys: deleteKeys})
	var conflict *store.ConflictError
	if errors.As(err, &conflict) || errors.Is(err, store.ErrNotFound) || ctx.Err() != nil {
		return false // something changed a moment ago: the next call sees it
	}
	s.fail(z.Key, "cannot end a step of DNSSEC", err)
	if err != nil {
		return false
	}
	s.reconcileZoneDynamics(z.Key)
	text := "the DNSSEC keys that were of no use were deleted"
	switch d.State {
	case store.DNSSECDisabling:
		text = "DNSSEC of a zone ended"
	case store.DNSSECRolling:
		text = "the change of a DNSSEC key ended"
	}
	s.log.Log(log.TypeService, log.LevelInfo, text, log.String("zone", z.Key.Zone.String()))
	return true
}

// resign signs a zone again. When it cannot be, Store.NotSigned has the reason, and report tells it.
func (s *Signer) resign(ctx context.Context, zone store.Key) {
	if _, err := s.store.Resign(ctx, zone); ctx.Err() == nil {
		s.fail(zone, "cannot sign a zone again", err)
	}
}
