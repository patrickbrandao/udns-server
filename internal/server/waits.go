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

// dnskeyTTLOf returns the effective DNSKEY TTL (SOA TTL, capped by dnssec.MaxTTL, or remembered SOA TTL).
func (s *Signer) dnskeyTTLOf(zone store.Key, served *dns.Zone) time.Duration {
	def := defaultZoneKey(zone)
	_, remSOA := s.store.RememberedTTL(def)
	var curSOA uint32
	if served != nil {
		curSOA = min(soaTTL(served), dnssec.MaxTTL)
	}
	return max(duration(curSOA), remSOA)
}

// dsWaitTotal returns how long wait_ds_ttl lasts for a key whose DS was confirmed removed.
// During disabling, resolvers may still hold DNSKEY records for the SOA TTL (current or remembered).
// During key/algorithm rollover (RFC 6781 / RFC 7583), I_ret = TTL_DS + D_prop (specs/006).
func (s *Signer) dsWaitTotal(zone store.Key, d *store.DNSSEC, k *store.DNSSECKey, served *dns.Zone) time.Duration {
	zone = defaultZoneKey(zone)
	fact := k.DS
	if d != nil && d.State == store.DNSSECDisabling {
		_, remSOA := s.store.RememberedTTL(zone)
		var curSOA uint32
		if served != nil {
			curSOA = min(soaTTL(served), dnssec.MaxTTL)
		}
		return duration(fact.TTL) + max(duration(fact.KeyTTL), duration(curSOA), remSOA)
	}
	if d != nil && d.State == store.DNSSECRolling {
		return fact.Lasts() + s.propDelay()
	}
	return fact.Lasts()
}

// algSigDone reports whether step 1 (pre-signing with the new algorithm before publishing its DNSKEY)
// has completed for k.
func (s *Signer) algSigDone(zone store.Key, d *store.DNSSEC, k *store.DNSSECKey) bool {
	def := defaultZoneKey(zone)
	if s.isShown(def, k) {
		return true
	}
	elapsed, total := s.waitProgress(def, algSigWait(k))
	want := max(duration(k.ZoneTTL)+s.propDelay(), total)
	if s.group != nil {
		elapsed = min(elapsed, s.group.Served(def, k.ID))
	}
	return elapsed >= want
}

// dsRetireReady reports whether step 3 (wait_ds_ttl = TTL_DS + D_prop) has completed for outgoing key k,
// authorizing withdrawal of the old DNSKEY in step 4 of Algorithm Rollover (RFC 6781 §4.1.4).
func (s *Signer) dsRetireReady(zone store.Key, d *store.DNSSEC, k *store.DNSSECKey, served *dns.Zone) bool {
	def := defaultZoneKey(zone)
	elapsed, known := s.waitProgress(def, dsWait(k))
	total := max(s.dsWaitTotal(def, d, k, served), known)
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

// waitsOf returns what a zone waits for.
//
// For the DS of a key, the time counts from when this server knew that its removal was confirmed. For what the zone
// answered before its new key, it counts while the answers (including all active named views) have it: a zone that
// takes long to sign goes on without it after the request.
func (s *Signer) waitsOf(z *store.SecureZone, all []store.SecureZone) map[string]wait {
	waits := map[string]wait{}
	def := defaultZoneKey(z.Key)
	remZone, remSOA := s.store.RememberedTTL(def)
	for i := range all {
		if all[i].Key.View != "" && all[i].Key.Zone.Equal(def.Zone) {
			vz, vs := s.store.RememberedTTL(all[i].Key)
			remZone = max(remZone, vz)
			remSOA = max(remSOA, vs)
		}
	}
	dnskeyTTL := max(s.dnskeyTTLOf(def, z.Served), remSOA)
	prop := s.propDelay()
	algRoll := z.DNSSEC.AlgorithmRollover()
	spareTotal := max(spareKept, spareSignDuration(&z.DNSSEC))
	for i := range z.DNSSEC.Keys {
		k := &z.DNSSEC.Keys[i]
		switch {
		case k.DS.State == store.DSRemoved:
			waits[dsWait(k)] = wait{total: s.dsWaitTotal(z.Key, &z.DNSSEC, k, z.Served), counting: true}
			if algRoll && k.Role == store.KeyOutgoing && k.Algorithm != z.DNSSEC.Keys[0].Algorithm {
				waits[algRetireWait(k)] = wait{
					total:    dnskeyTTL + prop,
					counting: s.dsRetireReady(def, &z.DNSSEC, k, z.Served) && allViewsUnpublishedKey(all, z, k),
				}
			}
		case k.Role == store.KeySpare:
			waits[spareWait(k)] = wait{total: spareTotal, counting: true}
		}
	}
	if waitsForZone(&z.DNSSEC) {
		k := &z.DNSSEC.Keys[0]
		if algRoll {
			// RFC 6781 §4.1.4 step 1: pre-sign without publishing new DNSKEY for I_sig = TTL_max + D_prop.
			sigTotal := max(duration(k.ZoneTTL), remZone) + prop
			waits[algSigWait(k)] = wait{total: sigTotal, counting: allViewsSignWith(all, z, k)}
			// RFC 6781 §4.1.4 step 2: publish new DNSKEY and wait I_pub = TTL_DNSKEY + D_prop.
			pubCounting := s.algSigDone(def, &z.DNSSEC, k) && allViewsSignWith(all, z, k) && allViewsPublishKey(all, z, k)
			waits[algPubWait(k)] = wait{total: dnskeyTTL + prop, counting: pubCounting}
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
		if z.NotSigned == nil && z.DNSSEC.AlgorithmRollover() {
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
						old.Algorithm != z.DNSSEC.Keys[0].Algorithm &&
						s.dsRetireReady(def, &z.DNSSEC, old, z.Served) && publishesKey(z.Served, old) {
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
		// A spare key that has signed for long enough (resign both default zone and named views).
		for j := range z.DNSSEC.Keys {
			if k := &z.DNSSEC.Keys[j]; k.Role == store.KeySpare && z.NotSigned == nil && signsWith(z.Served, k) && !s.spareSigns(def, &z.DNSSEC, k) {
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
	for i := range zones {
		if zones[i].Key.View != "" {
			continue
		}
		zoneWaits[i] = s.waitsOf(&zones[i], zones)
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
		algRoll := z.DNSSEC.AlgorithmRollover()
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
					uncovTarget = algSigWait(&z.DNSSEC.Keys[0])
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
			changed = changed || !known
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

// spareSigns reports whether a spare key still has to sign. While the zone waits for its first DS, one of any of
// its keys may be on the way to the registrar.
func (s *Signer) spareSigns(zone store.Key, d *store.DNSSEC, k *store.DNSSECKey) bool {
	if d != nil && d.State == store.DNSSECAwaitingDS {
		return true
	}
	return s.waited(defaultZoneKey(zone), spareWait(k)) < spareSignDuration(d)
}

func (s *Signer) waitStepAt(z *store.SecureZone, run time.Duration) (step Step, left time.Duration, counting bool) {
	def := defaultZoneKey(z.Key)
	algRoll := z.DNSSEC.AlgorithmRollover()
	if waitsForZone(&z.DNSSEC) {
		k := &z.DNSSEC.Keys[0]
		all := s.store.SecureZones()
		waits := s.waitsOf(z, all)
		if algRoll {
			// Step 1: pre-sign wait (wait_alg_sig)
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
			// Step 2: DNSKEY publication wait (wait_zone_ttl)
			wp := waits[algPubWait(k)]
			s.mu.Lock()
			knownPub := s.waits[waitKey{def, algPubWait(k)}]
			extraPub := max(0, run-s.counted)
			s.mu.Unlock()
			pubTotal, pubElapsed := max(wp.total, knownPub.total), knownPub.elapsed
			if knownPub.counting {
				pubElapsed += extraPub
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
		if dsLeft > 0 || !algRoll {
			return StepWaitDS, max(0, dsLeft), true
		}
		retLeft, retCounting := s.leftOfAlgRetireAt(z, run)
		return StepWaitAlgRetire, max(0, retLeft), retCounting
	}
	return Step(z.DNSSEC.Step), 0, true
}

// leftOfDSAt returns for how long the DS of the keys that go away may still count for a resolver at
// monotonic instant run or, below zero, since when none does.
func (s *Signer) leftOfDSAt(z *store.SecureZone, run time.Duration) time.Duration {
	def := defaultZoneKey(z.Key)
	left := time.Duration(math.MinInt64)
	waits := s.waitsOf(z, nil)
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
// still has to wait at monotonic instant run, or <= 0 once finished.
func (s *Signer) leftOfAlgRetireAt(z *store.SecureZone, run time.Duration) (left time.Duration, counting bool) {
	def := defaultZoneKey(z.Key)
	all := s.store.SecureZones()
	waits := s.waitsOf(z, all)
	left = time.Duration(math.MinInt64)
	counting = true
	s.mu.Lock()
	defer s.mu.Unlock()
	extra := max(0, run-s.counted)
	inAlg := z.DNSSEC.Keys[0].Algorithm
	for _, k := range removedKeys(&z.DNSSEC) {
		if k.Algorithm == inAlg {
			continue
		}
		id := algRetireWait(k)
		w := waits[id]
		known := s.waits[waitKey{def, id}]
		elapsed := known.elapsed
		if known.counting {
			elapsed += extra
		}
		if !w.counting {
			counting = false
		}
		left = max(left, max(w.total, known.total)-elapsed)
	}
	if left == time.Duration(math.MinInt64) {
		return 0, true
	}
	return left, counting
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
		if d.AlgorithmRollover() {
			retLeft, retCounting := s.leftOfAlgRetireAt(z, run)
			if !retCounting {
				return false, nil
			}
			since = min(since, -retLeft)
		}
		return since >= 0 && (s.group == nil || s.group.Received(since)), nil
	}
	spareTotal := max(spareKept, spareSignDuration(d))
	for i := range d.Keys[1:] {
		since = min(since, s.waited(z.Key, spareWait(&d.Keys[i+1]))-spareTotal)
	}
	if since >= 0 && (s.group == nil || s.group.Received(since)) {
		return true, nil
	}
	// At the key limit on a standalone server, drop spare keys whose DS was never shown so
	// roll-key is not blocked for 30 days by canceled rolls that never exposed a DS.
	if len(d.Keys) >= store.MaxDNSSECKeys && s.group == nil && allViewsSignWith(all, z, &d.Keys[0]) {
		for i := range d.Keys[1:] {
			if k := &d.Keys[i+1]; k.Role == store.KeySpare && !s.isShown(z.Key, k) {
				deleteKeys = append(deleteKeys, k.ID)
			}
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
