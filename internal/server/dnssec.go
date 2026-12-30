package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// Step is what is missing for the next state of a zone, as the API has it: the ones of store.DNSSECStep,
// StepWaitZone, and the Algorithm Rollover wait steps (RFC 6781 §4.1.4).
type Step string

// Steps.
const (
	StepNone      Step = ""
	StepPublishDS Step = "publish_ds"
	StepReplaceDS Step = "replace_ds"
	StepRemoveDS  Step = "remove_ds"
	// StepWaitAlgSig is step 1 of conservative Algorithm Rollover (RFC 6781 §4.1.4): pre-signing the zone
	// with the new algorithm before publishing its DNSKEY.
	StepWaitAlgSig Step = "wait_alg_sig" //nolint:gosec // G101: it is the name of a step
	// StepWaitZone and StepWaitDS end by themselves: when no resolver has what the zone answered before its new
	// key, so that the DS of it may go to the registrar, and when none has the DS that was taken out.
	StepWaitZone Step = "wait_zone_ttl" //nolint:gosec // G101: it is the name of a step
	StepWaitDS   Step = "wait_ds_ttl"   //nolint:gosec // G101: it is the name of a step
	// StepWaitAlgRetire is step 4 of conservative Algorithm Rollover (RFC 6781 §4.1.4): retaining old-algorithm
	// signatures for TTL_DNSKEY + D_prop after withdrawing the old DNSKEY.
	StepWaitAlgRetire Step = "wait_alg_retire" //nolint:gosec // G101: it is the name of a step
)

// DNSSECStatus is how DNSSEC is in a zone, for whoever administers it.
type DNSSECStatus struct {
	// DNSSEC is the state, the same in every server. For what comes next, use the fields below: they have the
	// waits of this server.
	DNSSEC store.DNSSEC
	Step   Step
	// Left is for how long the current wait step still lasts, and Until when it ends by the clock of this server.
	// Until is zero when there is no wait, or while the time does not pass: the answers do not have the new key yet.
	Left  time.Duration
	Until time.Time
	// Actions are the ones that an administrator can take now.
	Actions []store.DNSSECAction
	// Denial is the one that the answers have, or the one of the zone if they have none. NextDenial is empty unless
	// another one is being prepared.
	Denial, NextDenial store.Denial
	// Keys are the ones of DNSSEC.Keys, in the same order.
	Keys []KeyStatus
	// DS are the records that the registrar has to have now (SHA-256 type 2 and SHA-384 type 4). The ones of a
	// new key are not here before the pre-publication wait ends.
	DS []DSStatus
	// Answers is what the answers are made from, and Err why they are not StateSigned.
	Answers SigningState
	Err     error
	// CappedTTL is the largest stored TTL of the zone above dnssec.MaxTTL (4 days), or zero when
	// none exceeds it or the zone is unsigned.
	CappedTTL uint32
	// PeerPublishedUnsupported is true while an Algorithm Rollover transition (Step 2->3, Step 4->5,
	// or retirement of a different-algorithm spare key) is waiting on a remote peer running an older
	// minor version that omits msgHave.Published (D-0034).
	PeerPublishedUnsupported bool
}

// KeyStatus is what is shown of a key.
type KeyStatus struct {
	ID             string
	Role           store.KeyRole
	Tag            uint16
	Algorithm      uint8
	KeyBits        int
	Created        time.Time
	DNSKEY         []byte // the data of the record
	DS             store.DSFact
	PrivateMissing bool
	PrivateLost    bool
}

// DSStatus is a DS record.
type DSStatus struct {
	Tag  uint16
	Data []byte
	// New is for the one that takes the place of the other in a change of key.
	New bool
}

// WaitError is ErrDNSSECWaiting with the time.
type WaitError struct {
	// Left and Until are the ones of DNSSECStatus.
	Left  time.Duration
	Until time.Time
}

// ErrDNSSECWaiting: the resolvers may still have what the zone answered before its new key, and would refuse it with
// the new DS.
var ErrDNSSECWaiting = errors.New("the resolvers may still have the records from before the new key")

func (e *WaitError) Error() string {
	if e.Until.IsZero() {
		return ErrDNSSECWaiting.Error() + ", which is not in the answers yet"
	}
	return fmt.Sprintf("%v, until %s", ErrDNSSECWaiting, e.Until.UTC().Format(time.RFC3339))
}

func (e *WaitError) Unwrap() error { return ErrDNSSECWaiting }

func isPreDSWait(step Step) bool {
	return step == StepWaitZone || step == StepWaitAlgSig
}

// stepOf returns what is missing in a zone, and the wait of it.
func (s *Signer) stepOf(z *store.SecureZone) (step Step, left time.Duration, until time.Time) {
	step = Step(z.DNSSEC.Step)
	run := s.tuning.running()
	waitStep, left, counting := s.waitStepAt(z, run)
	if waitsForZone(&z.DNSSEC) {
		k := &z.DNSSEC.Keys[0]
		if s.isShown(z.Key, k) {
			// Once the DS has been shown, restarts withhold answers instead of serving unsigned,
			// so the wait does not start again and the DS stays visible.
			return step, 0, time.Time{}
		}
		if left > 0 || !counting {
			step = waitStep
		}
	} else if z.DNSSEC.Step == store.StepWaitDS {
		step = waitStep
	}
	if counting && (step == StepWaitAlgSig || step == StepWaitZone || step == StepWaitDS || step == StepWaitAlgRetire) &&
		(step != StepWaitDS && step != StepWaitAlgRetire || left > 0) {
		until = s.untilOf(run, left)
	}
	return step, left, until
}

// secureZone returns a zone with its DNSSEC state from a single snapshot.
func (s *Signer) secureZone(zone store.Key) (store.SecureZone, error) {
	return s.store.SecureZone(zone)
}

// Status returns how DNSSEC is in a zone. The error is store.ErrNotFound when there is no such zone.
func (s *Signer) Status(zone store.Key) (DNSSECStatus, error) {
	z, err := s.secureZone(zone)
	if err != nil {
		return DNSSECStatus{}, err
	}
	d := &z.DNSSEC
	out := DNSSECStatus{DNSSEC: *d, Denial: d.Denial, Answers: StateUnsigned, Err: z.NotSigned}
	if z.Served != nil {
		out.Step, out.Left, out.Until = s.stepOf(&z)
		signed := signedZone(z.Served)
		switch {
		case isWithheld(z.Served):
			out.Answers = StateWithheld
		case signed != nil && z.NotSigned != nil:
			out.Answers = StateOutdated
		case signed != nil:
			out.Answers = StateSigned
		}
		if signed != nil && denialOf(signed) != d.Denial {
			out.Denial = denialOf(signed)
			if signed.DynamicSigner() == nil {
				out.NextDenial = d.Denial
			}
		}
		if s.group != nil && ((out.Step == StepWaitZone && s.isAlgRollover(z.Key, d)) || out.Step == StepWaitAlgRetire || hasActiveDiffAlgSpare(d)) {
			if pg, ok := s.group.(publishedCapabilityGroup); ok && pg.HasLegacyPeerWithoutPublished() {
				out.PeerPublishedUnsupported = true
			}
		}
	}
	if d.State != store.DNSSECUnsigned && z.Zone != nil {
		for i := range z.Zone.NumNames() {
			for n, j := z.Zone.NameAt(i), 0; j < n.NumSets(); j++ {
				if ttl := n.TTL(j); ttl > dnssec.MaxTTL {
					out.CappedTTL = max(out.CappedTTL, ttl)
				}
			}
		}
	}
	for _, a := range []store.DNSSECAction{store.EnableDNSSEC, store.ConfirmDS, store.RollDNSSECKey, store.CancelDNSSEC, store.DisableDNSSEC,
		store.ConfirmDSRemoved, store.SetDenial} {
		if z.Kind != "" && z.Kind != store.ZoneKindPrimary &&
			(a == store.EnableDNSSEC || a == store.ConfirmDS || a == store.RollDNSSECKey || a == store.SetDenial) {
			continue
		}
		if a == store.RollDNSSECKey && len(d.Keys) >= store.MaxDNSSECKeys {
			continue
		}
		if d.Allows(a) && (a != store.ConfirmDS || !isPreDSWait(out.Step)) {
			out.Actions = append(out.Actions, a)
		}
	}
	for i := range d.Keys {
		k := &d.Keys[i]
		status := KeyStatus{
			ID:             k.ID,
			Role:           k.Role,
			Algorithm:      k.Algorithm,
			Created:        k.Created,
			DNSKEY:         slices.Clone(k.PublicKey),
			DS:             k.DS,
			PrivateMissing: k.PrivateMissing,
			PrivateLost:    k.PrivateLost,
		}
		public, err := dnssec.ParsePublicKey(k.PublicKey)
		if err == nil {
			status.Tag = public.Tag()
			status.Algorithm = public.Algorithm()
			status.KeyBits = public.KeyBits()
			isNew := i == 0 && waitsForZone(d)
			showNew := isNew && !isPreDSWait(out.Step)
			if showNew || !isNew && hasDS(k) && d.State != store.DNSSECDisabling {
				if showNew {
					if err := s.markShown(z.Key, k); err != nil {
						return DNSSECStatus{}, err
					}
				}
				isReplaceNew := d.Step == store.StepReplaceDS && i == 0
				for _, dsData := range public.DSRecords(z.Key.Zone) {
					out.DS = append(out.DS, DSStatus{Tag: public.Tag(), Data: dsData, New: isReplaceNew})
				}
			}
		}
		out.Keys = append(out.Keys, status)
	}
	return out, nil
}

func denialOf(z *dnssec.Zone) store.Denial {
	if z.Denial() == dnssec.NSEC {
		return store.DenialNSEC
	}
	return store.DenialNSEC3
}

// hasActiveDiffAlgSpare reports whether d is in DNSSECActive with at least one different-algorithm
// KeySpare (whose private part was not permanently lost), whose final cleanup requires P2P
// Group.Unpublished coordination (RFC 4035 §2.2 / RFC 6781 §4.1.4).
func hasActiveDiffAlgSpare(d *store.DNSSEC) bool {
	if d == nil || d.State != store.DNSSECActive || len(d.Keys) < 2 {
		return false
	}
	inAlg := d.Keys[0].Algorithm
	for i := range d.Keys[1:] {
		k := &d.Keys[i+1]
		if k.Role == store.KeySpare && !k.PrivateLost && k.Algorithm != inAlg {
			return true
		}
	}
	return false
}

// Change takes a step that an administrator asks for. c has no NewKey: it is made here. The errors are the ones
// of the store, and a *WaitError for a DS that is confirmed too early. store.FinishDNSSEC is not for who asks: it
// is taken when its wait ends.
func (s *Signer) Change(ctx context.Context, c store.DNSSECChange) (store.Result, error) {
	z, err := s.secureZone(c.Zone)
	if err != nil {
		return store.Result{}, err
	}
	if z.Kind != "" && z.Kind != store.ZoneKindPrimary &&
		(c.Action == store.EnableDNSSEC || c.Action == store.ImportDNSSEC ||
			c.Action == store.ConfirmDS || c.Action == store.RollDNSSECKey ||
			c.Action == store.RollImportDNSSEC || c.Action == store.SetDenial) {
		return store.Result{}, fmt.Errorf("%s: DNSSEC %s is not allowed on %s zone: %w", c.Zone, c.Action, z.Kind, store.ErrDNSSECState)
	}
	switch c.Action {
	case store.FinishDNSSEC:
		return store.Result{}, store.ErrDNSSECAction
	case store.EnableDNSSEC, store.RollDNSSECKey:
		var others []dnssec.PublicKey
		for i := range z.DNSSEC.Keys {
			if public, err := dnssec.ParsePublicKey(z.DNSSEC.Keys[i].PublicKey); err == nil {
				others = append(others, public)
			}
		}
		alg := c.Algorithm
		bits := c.KeyBits
		if alg == 0 {
			if c.Action == store.RollDNSSECKey && len(z.DNSSEC.Keys) > 0 && z.DNSSEC.Keys[0].Algorithm != 0 {
				alg = z.DNSSEC.Keys[0].Algorithm
				if bits == 0 && dnssec.IsRSA(alg) {
					if pub, err := dnssec.ParsePublicKey(z.DNSSEC.Keys[0].PublicKey); err == nil {
						bits = pub.KeyBits()
					}
				}
			} else {
				alg = dnssec.Algorithm
			}
		}
		key, err := dnssec.GenerateKeyWithAlgorithm(alg, bits, others...)
		if err != nil {
			return store.Result{}, err
		}
		defer key.Clear()
		privBytes := key.Secret()
		defer clear(privBytes)
		c.NewKey = store.NewDNSSECKey{Algorithm: key.Public().Algorithm(), PublicKey: key.Public().AppendData(nil), Private: store.Private(privBytes)}
	case store.ConfirmDS, store.ConfirmDSRemoved:
		if c.Action == store.ConfirmDS {
			// With another Base, what was read is not what the store has, and it says so.
			if c.Base == z.DNSSEC.Version && z.DNSSEC.Allows(c.Action) && !s.recoveringLostPrivate(&z, c.LostPrivate) {
				if step, left, until := s.stepOf(&z); isPreDSWait(step) {
					return store.Result{}, &WaitError{Left: left, Until: until}
				}
			}
		}
		if !awaitingFirstDS(&z.DNSSEC) {
			all := s.store.SecureZones()
			def := defaultZoneKey(c.Zone)
			for i := range z.DNSSEC.Keys {
				k := &z.DNSSEC.Keys[i]
				if k.Role != store.KeySpare {
					continue
				}
				// Never mark same-algorithm spares (their algorithm is already published & signed
				// by d.Keys[0], and a cached DS for k must continue validating).
				if len(z.DNSSEC.Keys) > 0 && k.Algorithm == z.DNSSEC.Keys[0].Algorithm {
					continue
				}
				withdrawnLocal := s.isSpareWithdrawn(c.Zone, k)
				publishedNow := anyViewPublishesKey(all, &z, k)
				curPub := s.keyPublishedInZoneViews(def, k, z.Served, all)
				phaseAActive := curPub || s.diffAlgSpareNeedsDNSKEY(def, &z.DNSSEC, k, curPub)
				// Only mark FromSpare for unpublished/withdrawn different-algorithm spares
				// (excluding Phase-A spares whose DS may be cached, even if z.Served is currently withheld).
				if (withdrawnLocal || !phaseAActive) && !slices.Contains(c.FromSpareKeys, k.ID) {
					c.FromSpareKeys = append(c.FromSpareKeys, k.ID)
				}
				if !withdrawnLocal || publishedNow {
					continue
				}
				// Only replicate Withdrawn once Phase B (spareRetireDone) has completed — and in a P2P
				// group also Phase A (spareSignDuration) — so peers without local spareret/<id> cannot
				// stop signing or execute FinishDNSSEC before cached DNSKEYs expire.
				if !s.spareRetireDone(c.Zone, k, all) || (s.group != nil && s.waited(def, spareWait(k)) < spareSignDuration(&z.DNSSEC)) {
					continue
				}
				if !slices.Contains(c.WithdrawnKeys, k.ID) {
					c.WithdrawnKeys = append(c.WithdrawnKeys, k.ID)
				}
			}
		}
	}
	res, err := s.store.ChangeDNSSEC(ctx, c)
	if err == nil {
		s.reconcileZoneDynamics(c.Zone)
		// Start counting and persist any new/latched wait right away so wait_until and
		// withdrawn-key markers survive restarts immediately.
		if changed, _ := s.count(s.store.SecureZones()); changed {
			s.save(ctx)
		}
	}
	return res, err
}

// recoveringLostPrivate reports whether ConfirmDS with LostPrivate is recovering a zone whose old
// key lost its private part, making wait_zone_ttl unable to advance (D-0053, task 123).
func (s *Signer) recoveringLostPrivate(z *store.SecureZone, lostPrivate bool) bool {
	if !lostPrivate || len(z.DNSSEC.Keys) < 2 || z.DNSSEC.Keys[0].PrivateMissing || z.DNSSEC.Keys[0].PrivateLost {
		return false
	}
	curZone := z.Served
	if curZone == nil {
		curZone = z.Zone
	}
	return slices.ContainsFunc(z.DNSSEC.Keys[1:], func(k store.DNSSECKey) bool {
		return (k.PrivateMissing || k.PrivateLost) && s.mayHaveDS(z.Key, &z.DNSSEC, &k, curZone)
	})
}
