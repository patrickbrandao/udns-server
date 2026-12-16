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

// Step is what is missing for the next state of a zone, as the API has it: the ones of store.DNSSECStep, and
// StepWaitZone.
type Step string

// Steps.
const (
	StepNone      Step = ""
	StepPublishDS Step = "publish_ds"
	StepReplaceDS Step = "replace_ds"
	StepRemoveDS  Step = "remove_ds"
	// StepWaitZone and StepWaitDS end by themselves: when no resolver has what the zone answered before its new
	// key, so that the DS of it may go to the registrar, and when none has the DS that was taken out.
	StepWaitZone Step = "wait_zone_ttl" //nolint:gosec // G101: it is the name of a step
	StepWaitDS   Step = "wait_ds_ttl"   //nolint:gosec // G101: it is the name of a step
)

// DNSSECStatus is how DNSSEC is in a zone, for whoever administers it.
type DNSSECStatus struct {
	// DNSSEC is the state, the same in every server. For what comes next, use the fields below: they have the
	// waits of this server.
	DNSSEC store.DNSSEC
	Step   Step
	// Left is for how long StepWaitZone or StepWaitDS still lasts, and Until when it ends by the clock of this server. Until is
	// zero when there is no wait, or while the time does not pass: the answers do not have the new key yet.
	Left  time.Duration
	Until time.Time
	// Actions are the ones that an administrator can take now.
	Actions []store.DNSSECAction
	// Denial is the one that the answers have, or the one of the zone if they have none. NextDenial is empty unless
	// another one is being prepared.
	Denial, NextDenial store.Denial
	// Keys are the ones of DNSSEC.Keys, in the same order.
	Keys []KeyStatus
	// DS are the records that the registrar has to have now. The one of a new key is not here before StepWaitZone
	// ends, because a resolver that still has the old keys would refuse the zone.
	DS []DSStatus
	// Answers is what the answers are made from, and Err why they are not StateSigned.
	Answers SigningState
	Err     error
	// CappedTTL is the largest stored TTL of the zone above dnssec.MaxTTL (4 days), or zero when
	// none exceeds it or the zone is unsigned.
	CappedTTL uint32
}

// KeyStatus is what is shown of a key.
type KeyStatus struct {
	Role    store.KeyRole
	Tag     uint16
	Created time.Time
	DNSKEY  []byte // the data of the record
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

// stepOf returns what is missing in a zone, and the wait of it.
func (s *Signer) stepOf(z *store.SecureZone) (step Step, left time.Duration, until time.Time) {
	step = Step(z.DNSSEC.Step)
	run := s.tuning.running()
	left, counting := s.leftAt(z, run)
	if waitsForZone(&z.DNSSEC) {
		k := &z.DNSSEC.Keys[0]
		if s.isShown(z.Key, k) {
			// Once the DS has been shown, restarts withhold answers instead of serving unsigned,
			// so the wait does not start again and the DS stays visible.
			return step, 0, time.Time{}
		}
		if left > 0 || !counting {
			step = StepWaitZone
		}
	}
	if counting && (step == StepWaitZone || step == StepWaitDS) && (step != StepWaitDS || left > 0) {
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
			out.Denial, out.NextDenial = denialOf(signed), d.Denial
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
		if a == store.RollDNSSECKey && len(d.Keys) >= store.MaxDNSSECKeys {
			continue
		}
		if d.Allows(a) && (a != store.ConfirmDS || out.Step != StepWaitZone) {
			out.Actions = append(out.Actions, a)
		}
	}
	for i := range d.Keys {
		k := &d.Keys[i]
		status := KeyStatus{Role: k.Role, Created: k.Created, DNSKEY: slices.Clone(k.PublicKey)}
		public, err := dnssec.ParsePublicKey(k.PublicKey)
		if err == nil {
			status.Tag = public.Tag()
			isNew := i == 0 && waitsForZone(d)
			showNew := isNew && out.Step != StepWaitZone
			if showNew || !isNew && hasDS(k) && d.State != store.DNSSECDisabling {
				if showNew {
					if err := s.markShown(z.Key, k); err != nil {
						return DNSSECStatus{}, err
					}
				}
				out.DS = append(out.DS, DSStatus{Tag: public.Tag(), Data: public.DS(z.Key.Zone), New: d.Step == store.StepReplaceDS && i == 0})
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

// Change takes a step that an administrator asks for. c has no NewKey: it is made here. The errors are the ones
// of the store, and a *WaitError for a DS that is confirmed too early. store.FinishDNSSEC is not for who asks: it
// is taken when its wait ends.
func (s *Signer) Change(ctx context.Context, c store.DNSSECChange) (store.Result, error) {
	z, err := s.secureZone(c.Zone)
	if err != nil {
		return store.Result{}, err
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
		key, err := dnssec.GenerateKey(others...)
		if err != nil {
			return store.Result{}, err
		}
		c.NewKey = store.NewDNSSECKey{Algorithm: dnssec.Algorithm, PublicKey: key.Public().AppendData(nil), Private: store.Private(key.Secret())}
	case store.ConfirmDS:
		// With another Base, what was read is not what the store has, and it says so.
		if c.Base == z.DNSSEC.Version && z.DNSSEC.Allows(c.Action) && !s.recoveringLostPrivate(&z, c.LostPrivate) {
			if step, left, until := s.stepOf(&z); step == StepWaitZone {
				return store.Result{}, &WaitError{Left: left, Until: until}
			}
		}
	}
	res, err := s.store.ChangeDNSSEC(ctx, c)
	if err == nil {
		// Start counting any new wait right away so wait_until is stable from the first answer.
		s.count(s.store.SecureZones())
	}
	return res, err
}

// recoveringLostPrivate reports whether ConfirmDS with LostPrivate is recovering a zone whose old
// key lost its private part, making wait_zone_ttl unable to advance (D-0053, task 123).
func (s *Signer) recoveringLostPrivate(z *store.SecureZone, lostPrivate bool) bool {
	if !lostPrivate || len(z.DNSSEC.Keys) < 2 || z.DNSSEC.Keys[0].PrivateMissing {
		return false
	}
	curZone := z.Served
	if curZone == nil {
		curZone = z.Zone
	}
	return slices.ContainsFunc(z.DNSSEC.Keys[1:], func(k store.DNSSECKey) bool {
		return k.PrivateMissing && s.mayHaveDS(z.Key, &z.DNSSEC, &k, curZone)
	})
}
