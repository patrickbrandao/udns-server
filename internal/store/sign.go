package store

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// Signer makes, of a zone that changed, the one that the answers are made from, with its signatures ready. The
// store calls it for each zone with DNSSEC keys before the zone takes the place of the one in memory, so that
// no query sees a zone half signed. It returns a zone that nobody changes from then on, which may have sets that
// the database does not, such as the DNSKEY one. Store.Zones gives that same zone, and so does ZoneToSign.Signed
// the next time, with whatever the Signer attached to it.
//
// It runs while the batch holds the writing connection: every other edit of the server waits for it. Only
// queries do not. It must not call the store, except ZoneToSign.Private. The store gives up when ctx ends,
// and ignores what comes later: then the Signer may be called again while the first call still runs.
//
// What takes long is made apart, and enters with Store.Resign: the Signer returns ErrSigningApart meanwhile, and
// the edit goes in. With that error, or any other, it may return what the answers are to be made from until then,
// such as the new records signed in the old way. Without a zone, they are made from ZoneToSign.Signed or, if
// there is none, from the zone without signatures.
type Signer func(ctx context.Context, z ZoneToSign) (*dns.Zone, error)

// ZoneToSign is a zone as it will be. Nothing of it may be changed.
type ZoneToSign struct {
	Key Key
	// Zone has the sets of records of the database, without any signature.
	Zone *dns.Zone
	// DNSSEC has the keys, and which denial of existence the zone uses.
	DNSSEC DNSSEC
	// Signed is what the Signer returned last for this zone, and Before its DNSSEC then. Signed is nil when
	// there is nothing: when the server starts, or when the zone did not have DNSSEC.
	Signed *dns.Zone
	Before DNSSEC
	// Changed has the sets that differ between Signed and Zone, the SOA with them when the serial changed.
	// With Whole, any set may differ, and Changed is empty: there is no Signed, the zone was created again, or
	// the Signer failed meanwhile.
	Changed []Key
	Whole   bool
	// Weighted holds pre-compiled weighted round-robin pools (F11, D-0057) in canonical SetID order
	// so the Signer pre-signs each candidate RRset alongside the zone (specs/006).
	Weighted []*dns.WeightedPool
	// HasDynamicSynthesis reports whether this zone/view currently has at least one active
	// dynamic synthesizer ($GENERATE own or paired rule, or Auto-PTR), requiring on-the-fly
	// DNSSEC signing and RFC 4470 minimally covering NSEC (specs/023, D-0072).
	HasDynamicSynthesis bool

	keys *keyring
}

// Private returns the private part of a key of DNSSEC.Keys, as Store.Private does. It is here because a new
// key is not in the database yet while its batch is being written.
func (z *ZoneToSign) Private(id string) (Private, error) {
	i := slices.IndexFunc(z.DNSSEC.Keys, func(k DNSSECKey) bool { return k.ID == id })
	// DNSSEC keys always belong to the default view and are shared across all views of the zone (specs/017).
	k := Key{Kind: KindDNSSECKey, Zone: z.Key.Zone, ID: id}
	switch {
	case i < 0 || z.DNSSEC.Keys[i].sealed == nil && !z.DNSSEC.Keys[i].PrivateMissing:
		return nil, fmt.Errorf("private part of %s: %w", k, ErrNotFound)
	case z.DNSSEC.Keys[i].PrivateMissing:
		return nil, fmt.Errorf("%s: %w", k, ErrPrivateMissing)
	}
	return z.keys.open(k.privateRef(), z.DNSSEC.Keys[i].sealed)
}

// NotSigned is a zone that the Signer did not sign as it is in the database. The answers are made from what
// the Signer returned with the error or, if that is nothing, from what it had returned before, which is older,
// or from the zone without signatures.
type NotSigned struct {
	Zone Key
	Err  error // wraps ErrNotSigned
}

// ErrNotSigned: the Signer failed, or took longer than signLimit. An edit that gives it is refused, and
// changed nothing.
var ErrNotSigned = errors.New("the zone could not be signed")

// ErrSigningApart is for a Signer to return when a zone takes too long to sign while the other edits wait. It is
// no failure: the edit is recorded, and Result.NotSigned and Store.NotSigned have the zone until Resign.
var ErrSigningApart = errors.New("the zone is being signed; the answers change when it is ready")

// signLimit is the longest that the Signer may take with the zones of a batch. It is far more than the edit
// of a few sets needs, and little enough for the other edits of the server to wait.
const signLimit = 10 * time.Second

var (
	errSignLimit = errors.New("the time to sign it is over")
	errNoZone    = errors.New("the signer returned nothing")
)

// sign calls the Signer for the zones of a renewal. With refuse, a zone that had been signed until now and
// cannot be any more is an error, so that the edit that did it is refused. A zone that was like that before
// does not stop its other edits, as the problems of a zone do not: they are the way out.
func (s *Store) sign(ctx context.Context, r *renewal, refuse bool) (failed []NotSigned, err error) {
	// The Signer may take seconds, with pauses of its own: the readings go on meanwhile (see inTurn).
	defer s.outOfTurn()()
	limited, cancel := context.WithTimeoutCause(ctx, s.signLimit, errSignLimit)
	defer cancel()
	for _, z := range r.renewed {
		if z.noResign {
			continue
		}
		err := s.signZone(limited, s.signer, z)
		if ctx.Err() != nil { // it is who asked that gave up
			return nil, fmt.Errorf("undone before the commit: %w", ctx.Err())
		}
		if err == nil {
			continue
		}
		if refuse && !errors.Is(err, ErrSigningApart) && (z.before == nil || z.before.notSigned == nil) {
			return nil, err
		}
		failed = append(failed, NotSigned{Zone: z.key, Err: err})
	}
	return failed, nil
}

// signZone fills z.after. It returns the error that it puts there too.
func (s *Store) signZone(ctx context.Context, signer Signer, z renewedZone) error {
	after := z.after
	if after.head.kind.IsSecondary() {
		return nil
	}
	after.served, after.signed, after.signedAs, after.notSigned = after.zone, false, DNSSEC{}, nil
	if NormalizeZoneKind(after.head.kind) != ZoneKindPrimary {
		return nil
	}
	if signer == nil || len(after.dnssec.Keys) == 0 {
		return nil
	}
	in := ZoneToSign{
		Key:                 z.key,
		Zone:                after.zone,
		DNSSEC:              after.dnssec,
		Whole:               true,
		Weighted:            orderedWeightedPools(after.weighted),
		HasDynamicSynthesis: after.hasDynamicSynthesis(),
		keys:                s.currentKeys(),
	}
	if z.before != nil && z.before.signed {
		in.Signed, in.Before = z.before.served, z.before.signedAs
		dynChanged := z.before.hasDynamicSynthesis() != after.hasDynamicSynthesis()
		if in.Whole = z.whole || dynChanged || z.before.notSigned != nil; !in.Whole {
			in.Changed = z.sets
			soa := RRsetKey(z.key.Zone, z.key.Zone, dns.TypeSOA)
			soa.View = z.key.View
			if after.serial != z.before.serial && !slices.Contains(z.sets, soa) {
				in.Changed = append(slices.Clone(z.sets), soa)
			}
		}
	}
	signed, err := runSigner(ctx, signer, in)
	if err == nil {
		after.served, after.signed, after.signedAs = signed, true, after.dnssec
		return nil
	}
	if in.Signed != nil {
		after.served, after.signed, after.signedAs = in.Signed, true, in.Before
	}
	if signed != nil {
		after.served = signed
	}
	after.notSigned = fmt.Errorf("%s: %w: %w", z.key, ErrNotSigned, err)
	return after.notSigned
}

// runSigner waits for the Signer only until ctx ends, also when the Signer does not look at it. A defect in
// it is an error of the zone, and not the end of the server.
func runSigner(ctx context.Context, signer Signer, z ZoneToSign) (*dns.Zone, error) {
	type result struct {
		zone *dns.Zone
		err  error
	}
	done := make(chan result, 1)
	go func() {
		r := result{err: errNoZone}
		defer func() {
			if p := recover(); p != nil {
				r = result{err: fmt.Errorf("the signer failed: %v", p)}
			}
			done <- r
		}()
		if r.zone, r.err = signer(ctx, z); r.zone == nil && r.err == nil {
			r.err = errNoZone
		}
	}()
	select {
	case r := <-done:
		if ctx.Err() != nil { // what comes late is not used, however little
			return nil, context.Cause(ctx)
		}
		return r.zone, r.err
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
}

// SetSigner signs all the zones with DNSSEC keys, and from then on each one before it takes the place of the
// one in memory. Call it once, before the first answer: until then, Store.Zones has no signatures.
//
// With a Signer:
//   - an edit (Commit, Restore, ChangeDNSSEC) returns after its zones are signed and in the answers. If one
//     cannot be signed in 10 seconds, the edit is refused with ErrNotSigned, and changed nothing. But if the
//     zone was like that before the edit, or is being signed apart (ErrSigningApart), the edit goes in, and
//     Result.NotSigned says so;
//   - Apply always records the batch, so that the servers stay alike, and Result.NotSigned says so.
//
// The zones that could not be signed now are returned, and are in Store.NotSigned until they are. The error
// is of the store, or of ctx, which is the only limit of time: then nothing changed, and there is no Signer.
func (s *Store) SetSigner(ctx context.Context, signer Signer) ([]NotSigned, error) {
	return s.resign(ctx, func(current *zoneCopies) (Signer, []Key) {
		// The small ones first: if the time of the start is not enough for all, the most of them are ready.
		return signer, slices.SortedFunc(maps.Keys(current.zones), func(a, b Key) int {
			return cmp.Or(cmp.Compare(current.zones[a].zone.NumSets(), current.zones[b].zone.NumSets()), a.Zone.Compare(b.Zone), cmp.Compare(a.View, b.View))
		})
	})
}

// Resign calls the Signer again for some zones, although nothing of them changed in the database, and puts all
// of them in the answers at once: to renew signatures, to put in place what was made apart, or to try again
// what failed. ZoneToSign.Changed is empty. The zones that do not exist are left out. The results are the ones
// of SetSigner.
//
// The edits of the server wait for it, so what takes long has to be ready before. It does not use the
// database, and goes on when the database fails.
func (s *Store) Resign(ctx context.Context, zones ...Key) ([]NotSigned, error) {
	return s.resign(ctx, func(*zoneCopies) (Signer, []Key) { return s.signer, zones })
}

func (s *Store) resign(ctx context.Context, what func(*zoneCopies) (Signer, []Key)) (failed []NotSigned, err error) {
	done, err := s.operation()
	if err != nil {
		return nil, err
	}
	defer done()
	// Only who holds the writing connection changes the zones in memory, and the Signer.
	conn, err := s.writer.Conn(ctx)
	if err != nil {
		return nil, dbError("connect to the database", err)
	}
	defer func() { _ = conn.Close() }()
	current := s.copies.Load()
	signer, zones := what(current)
	next := &renewal{current: current, zones: maps.Clone(current.zones), groups: current.groups, changed: true}
	for _, k := range zones {
		k = k.normalized()
		before := current.zones[k]
		if before == nil || NormalizeZoneKind(before.head.kind) != ZoneKindPrimary || next.zones[k] != before { // or it is in the list twice
			continue
		}
		after := *before
		next.zones[k] = &after
		z := renewedZone{key: k, before: before, after: &after}
		next.renewed = append(next.renewed, z)
		err := s.signZone(ctx, signer, z)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			failed = append(failed, NotSigned{Zone: k, Err: err})
		}
	}
	hadSigner := s.signer != nil
	s.signer = signer
	nextCopies := next.copies()
	s.copies.Store(nextCopies)
	if hadSigner {
		s.observeServed(current, nextCopies)
	}
	slices.SortFunc(failed, compareNotSigned)
	return failed, nil
}

func compareNotSigned(a, b NotSigned) int { return compareZones(a.Zone, b.Zone) }

func compareZones(a, b Key) int { return cmp.Or(a.Zone.Compare(b.Zone), cmp.Compare(a.View, b.View)) }

// NotSigned returns the zones that are in the answers as the Signer left them before, or without signatures,
// because it could not sign them since, or has not ended yet (ErrSigningApart): for who operates the server, and
// to try again with Store.Resign.
func (s *Store) NotSigned() (out []NotSigned) {
	for k, c := range s.copies.Load().zones {
		if c.notSigned != nil {
			out = append(out, NotSigned{Zone: k, Err: c.notSigned})
		}
	}
	slices.SortFunc(out, compareNotSigned)
	return out
}
