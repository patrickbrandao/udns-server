package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// ZoneStore is the part of store.Store that a Signer uses.
type ZoneStore interface {
	Source
	SetSigner(ctx context.Context, signer store.Signer) ([]store.NotSigned, error)
	Resign(ctx context.Context, zones ...store.Key) ([]store.NotSigned, error)
	NotSigned() []store.NotSigned
	SecureZones() []store.SecureZone
	SecureZone(zone store.Key) (store.SecureZone, error)
	Waits(ctx context.Context) ([]store.Wait, error)
	AddWait(ctx context.Context, w store.Wait) error
	SaveWaits(ctx context.Context, waits []store.Wait) error
	RememberedTTL(zone store.Key) (zoneLeft, soaLeft time.Duration)
	HasRememberedTTLs() bool
	ChangeDNSSEC(ctx context.Context, c store.DNSSECChange) (store.Result, error)
	LastVersion(ctx context.Context) (store.Version, error)
}

// signerTuning has the limits of a Signer and its clock, which the tests change.
type signerTuning struct {
	// inline is how many signatures of a zone are made while the edit, and all the others, wait. The
	// edit of a thousand sets needs some three thousand. A zone that needs more is signed apart, and so is
	// one that takes longer than wait, which leaves time before the limit of the store.
	inline int
	wait   time.Duration
	// slice is how many are made at a time. After each slice, the processor is left for the queries for
	// as long as it took.
	slice int
	// start is how long the zones may take when the server starts, before it answers: what is left is
	// signed apart (specs/007, RNF-01: the start takes up to 10 seconds).
	start time.Duration
	// check is how often the zones are looked at, repeat how often the same warning is repeated, and tick
	// how often the waits are counted and the signatures that end soon are looked for.
	check, repeat, tick time.Duration
	// now is the clock of the system, and running one that only says how much time passed, and never jumps.
	now       func() time.Time
	running   func() time.Duration
	sleep     func(d time.Duration, stop <-chan struct{}) bool
	propDelay time.Duration // D_prop for RFC 6781/7583 rollover windows (minimum 60s; specs/006)
}

func defaultSignerTuning() signerTuning {
	begin := time.Now()
	return signerTuning{inline: 5000, wait: 5 * time.Second, slice: 16, start: 6 * time.Second, check: time.Minute, repeat: time.Hour,
		tick: 5 * time.Second, now: time.Now, running: func() time.Duration { return time.Since(begin) }, sleep: sleep,
		propDelay: dnssec.PropagationDelay}
}

// Signer signs the zones of a store before they are in the answers (specs/006): all of them when the
// server starts, and then each one that an edit changes, where it makes only the signatures of what
// changed. A zone that takes long is signed apart, a little at a time, while the edits and the
// queries go on.
//
// What the answers have while a zone cannot be signed as it is in the store:
//   - the zone as it was last signed, if it was. When only the way of signing changed, such as by a new
//     key, the edits are there too, signed in the old way;
//   - SERVFAIL, if it never was, and a DS record may be in the zone above. A resolver that checks takes
//     an answer without signatures as forged, and with SERVFAIL it asks another server of the zone;
//   - otherwise, the zone without signatures, which is right for everyone.
type Signer struct {
	store  ZoneStore
	log    Logger
	tuning signerTuning
	memory *memory
	group  Group
	built  time.Time

	cancel context.CancelFunc
	wake   chan struct{} // has room for one
	done   chan struct{}

	mu    sync.Mutex
	until time.Time // of the start, while it lasts
	apart map[store.Key]*apart
	// waiting has the zones that were there when the server started, and have not been signed since.
	waiting map[store.Key]bool
	// waits has what was counted of each wait, until the time counted, shown has the keys whose DS was
	// shown to an administrator, and uncovered the zones that had answers without their key since then,
	// with the largest TTL of these: see waits.go.
	waits     map[waitKey]wait
	shown     map[waitKey]bool
	counted   time.Duration
	uncovered map[store.Key]time.Duration
	// refNow and refRun anchor wall-clock projections of waits so wait_until stays stable while the
	// system clock does not jump.
	refNow  time.Time
	refRun  time.Duration
	renewal *renewal // the one in progress

	saveMu   sync.Mutex // serializes SaveWaits and AddWait against each other
	reportMu sync.Mutex // serializes report
	clockMu  sync.Mutex // serializes checkClock
	renewMu  sync.Mutex // serializes renew

	made  atomic.Uint64 // signatures
	saved atomic.Int64  // nanoseconds of tuning.running when waits were last saved

	// Protected by saveMu.
	empty bool
	// Protected by renewMu.
	nextRenewal time.Duration
	retry       map[store.Key]time.Duration
	// Protected by clockMu.
	clock clockState

	// What was already told in the log: told* and expired are protected by reportMu; failed is protected by mu.
	told        map[store.Key]string
	toldApart   bool
	toldExpired time.Time
	expired     int
	failed      map[waitKey]string // the errors of fail
}

// target is a zone as it has to be signed.
type target struct {
	zone      *dns.Zone // with the sets of dnssec.ApexSets
	config    dnssec.Config
	published []dnssec.PublicKey // keys published in the apex DNSKEY RRset
}

// apart is a zone that is being signed apart, as it was when that began. What is edited meanwhile is signed
// over it in the end, where nearly all the signatures are the same. Only the goroutine of the Signer uses
// signing.
type apart struct {
	key     store.Key
	want    target
	signing *dnssec.Signing // nil before the first slice
	left    int             // signatures
	ready   *dnssec.Zone    // the zone, when it is signed
	pending int64           // memory that it was given, and does not use yet
}

// SignerOptions is what a Signer is made of.
type SignerOptions struct {
	Store  ZoneStore
	Logger Logger
	// Memory is how many bytes the heap may have, with the signatures. Zero is no limit. A zone whose signatures
	// do not fit is not signed, and the edit or the step of DNSSEC that asks for them is refused.
	Memory int64
	// Group is for a server that is not alone.
	Group Group
	// Built is when the program was made, if it is known: no clock that is right is before it.
	Built time.Time
}

// NewSigner returns a Signer, which does nothing before Start.
func NewSigner(o SignerOptions) *Signer { return newSigner(o, defaultSignerTuning()) }

func newSigner(o SignerOptions, t signerTuning) *Signer {
	return &Signer{
		store: o.Store, log: o.Logger, tuning: t, memory: newMemory(o.Memory, t.now), group: o.Group, built: o.Built,
		wake: make(chan struct{}, 1), done: make(chan struct{}),
		apart: map[store.Key]*apart{}, waiting: map[store.Key]bool{}, waits: map[waitKey]wait{}, shown: map[waitKey]bool{}, uncovered: map[store.Key]time.Duration{},
		retry: map[store.Key]time.Duration{}, told: map[store.Key]string{}, failed: map[waitKey]string{},
	}
}

// Start signs the zones of the store, and goes on signing the ones that change until Shutdown. Call it
// once, before the first answer. A zone that cannot be signed is no error: the log says why. ctx is
// only for the start.
func (s *Signer) Start(ctx context.Context) error {
	if err := s.loadWaits(ctx); err != nil {
		return err
	}
	s.checkClock(ctx)
	s.until = s.tuning.now().Add(s.tuning.start)
	if _, err := s.store.SetSigner(ctx, s.sign); err != nil {
		return err
	}
	s.mu.Lock()
	s.until = time.Time{}
	s.mu.Unlock()
	s.report()
	s.tend(ctx) // before the first answer, for what the answers do not have yet
	running, cancel := context.WithCancel(context.WithoutCancel(ctx))
	s.mu.Lock()
	s.cancel = cancel
	s.mu.Unlock()
	go s.run(running)
	return nil
}

// Shutdown stops what is being signed apart, which begins again in the next start. The store still signs
// what is edited. It is a safe no-op if s is nil or Start was not called. It returns the error of ctx if
// it ends first.
func (s *Signer) Shutdown(ctx context.Context) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	cancel := s.cancel
	s.mu.Unlock()
	if cancel == nil {
		return nil
	}
	cancel()
	select {
	case <-s.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// sign is the store.Signer.
func (s *Signer) sign(ctx context.Context, z store.ZoneToSign) (served *dns.Zone, err error) {
	defer func() {
		if v := recover(); v != nil {
			served, err = s.meanwhile(&z), fmt.Errorf("a defect: %v", v)
		}
		s.notice(&z, served)
	}()
	r := s.renewing(z.Key)
	want, err := s.targetOf(&z, &z.DNSSEC)
	if err == nil {
		var signed *dnssec.Zone
		if signed, err = s.signNow(ctx, &z, want, r); err == nil {
			return want.zone.With(signed), nil
		}
	}
	if served := s.signAsBefore(ctx, &z, want, r); served != nil {
		return served, err
	}
	return s.meanwhile(&z), err
}

// meanwhile returns what the answers are made from when the zone is not signed: see Signer. Nil is for
// the store to choose: the zone as it was last signed or, if it never was, without signatures.
func (s *Signer) meanwhile(z *store.ZoneToSign) *dns.Zone {
	if z.Signed == nil && slices.ContainsFunc(z.DNSSEC.Keys, func(k store.DNSSECKey) bool { return s.mayHaveDS(z.Key, &z.DNSSEC, &k, z.Zone) }) {
		return z.Zone.With(withheld{})
	}
	return nil
}

// hasDS reports whether the DS of a key is at the registrar, as far as is known. What another version of
// the program says, and this one does not know, counts as yes.
func hasDS(k *store.DNSSECKey) bool { return k.DS.State != "" && k.DS.State != store.DSRemoved }

// defaultZoneKey returns the key of the default view (View == "") for zone, which owns DNSSEC
// keys, waits, shown state, and ChangeDNSSEC transitions (specs/017).
func defaultZoneKey(k store.Key) store.Key {
	k.View = ""
	return k
}

// zoneLogFields builds log fields for a zone (including its view name when non-empty).
func zoneLogFields(k store.Key, extra ...log.Field) []log.Field {
	fields := make([]log.Field, 0, len(extra)+2)
	fields = append(fields, log.String("zone", k.Zone.String()))
	if k.View != "" {
		fields = append(fields, log.String("view", k.View))
	}
	return append(fields, extra...)
}

// mayHaveDS reports whether a resolver may have the DS of a key: either confirmed published, removed
// for less than its wait (including DNSKEY/SOA TTL while disabling), or already shown by this server
// and not yet confirmed removed.
func (s *Signer) mayHaveDS(zone store.Key, d *store.DNSSEC, k *store.DNSSECKey, curZone *dns.Zone) bool {
	zone = defaultZoneKey(zone)
	if hasDS(k) {
		return true
	}
	if k.DS.State == store.DSRemoved {
		elapsed, known := s.waitProgress(zone, dsWait(k))
		return elapsed < max(s.dsWaitTotal(zone, d, k, curZone), known)
	}
	if !s.isShown(zone, k) {
		return false
	}
	return k.Role != store.KeySpare || s.spareSigns(zone, d, k)
}

// targetOf returns how a zone has to be signed in a state. Every key is published. They all sign, except for
// the spare ones after the time that a DS may be in the resolvers (store.DNSSEC.Keys), and for the ones
// whose private part is not here. Without the one of a key whose DS is published, nothing that the
// others sign would be of use, so it is an error.
func (s *Signer) targetOf(z *store.ZoneToSign, d *store.DNSSEC) (t target, err error) {
	if d.Denial == store.DenialNSEC {
		t.config.Denial = dnssec.NSEC
	}
	var published []dnssec.PublicKey
	var seen []dnssec.PublicKey
	algRoll := d.AlgorithmRollover()
	missing := dnssec.ErrNoKey
	for i := range d.Keys {
		k := &d.Keys[i]
		public, err := dnssec.ParsePublicKey(k.PublicKey)
		if err == nil {
			if slices.Contains(seen, public) {
				continue
			}
			seen = append(seen, public)
			// Determine whether this key should appear in the apex DNSKEY RRset right now.
			// During conservative Algorithm Rollover (RFC 6781 §4.1.4):
			//  - Step 1 (pre-sign): incoming key signs before its DNSKEY is published.
			//  - Step 4 (retire): outgoing key withdraws its DNSKEY while keeping its signatures.
			publish := true
			if algRoll {
				if d.Step == store.StepReplaceDS && i == 0 && !s.algSigDone(z.Key, d, k) {
					publish = false
				}
				if d.Step == store.StepWaitDS && k.Role == store.KeyOutgoing && k.DS.State == store.DSRemoved &&
					k.Algorithm != d.Keys[0].Algorithm && s.dsRetireReady(z.Key, d, k, z.Zone) {
					publish = false
				}
			}
			if publish {
				published = append(published, public)
			}
			if k.Role == store.KeySpare && !s.spareSigns(z.Key, d, k) {
				continue
			}
		}
		var private *dnssec.PrivateKey
		if err == nil {
			private, err = privateKey(z, k, public)
		}
		switch {
		case err == nil:
			t.config.Keys = append(t.config.Keys, private)
		case hasDS(k) || k.DS.State == "" && s.isShown(z.Key, k) && (k.Role != store.KeySpare || s.spareSigns(z.Key, d, k)):
			return target{}, err
		default:
			missing = err
		}
	}
	if len(t.config.Keys) == 0 {
		return target{}, missing
	}
	if len(published) == 0 {
		for _, k := range t.config.Keys {
			published = append(published, k.Public())
		}
	}
	// Cap TTLs to 4 days in signed zones (RFC 6781, section 4.4.2; D-0053); the stored zone keeps its values.
	base := z.Zone.CapTTL(dnssec.MaxTTL)
	// No more than the largest TTL of the zone, which is what the waits of a change of key count.
	sets, err := dnssec.ApexSets(base.Name(), soaTTL(base), t.config.Denial, published...)
	if err != nil {
		return target{}, err
	}
	t.zone = base.WithApexSets(sets...)
	t.published = published
	return t, nil
}

var errOtherPrivate = errors.New("the private part is of another key")

func privateKey(z *store.ZoneToSign, k *store.DNSSECKey, public dnssec.PublicKey) (*dnssec.PrivateKey, error) {
	secret, err := z.Private(k.ID)
	if err != nil {
		return nil, err
	}
	alg := k.Algorithm
	if alg == 0 {
		alg = public.Algorithm()
	}
	rawSecret := secret.Reveal()
	defer clear(rawSecret)
	private, err := dnssec.ParsePrivateKeyWithAlgorithm(alg, rawSecret)
	if err != nil {
		return nil, err
	}
	if private.Public() != public {
		return nil, errOtherPrivate
	}
	return private, nil
}

func publicKeysOf(keys []*dnssec.PrivateKey) []dnssec.PublicKey {
	out := make([]dnssec.PublicKey, len(keys))
	for i, k := range keys {
		out[i] = k.Public()
	}
	return out
}

// signNow signs a zone while its edit waits, or leaves it to be signed apart and returns ErrSigningApart.
func (s *Signer) signNow(ctx context.Context, z *store.ZoneToSign, want target, r *renewal) (*dnssec.Zone, error) {
	var base *dnssec.Zone
	if z.Signed != nil {
		base = signedZone(z.Signed)
	}
	s.mu.Lock()
	until := s.until
	if !until.IsZero() {
		s.waiting[z.Key] = true
	}
	if a := s.apart[z.Key]; a != nil {
		if a.ready == nil {
			s.mu.Unlock()
			return nil, store.ErrSigningApart
		}
		base = a.ready
	}
	s.mu.Unlock()

	starting := !until.IsZero()
	if !starting {
		until = s.tuning.now().Add(s.tuning.wait)
	}
	size := dnssec.SizeOfKeys(want.zone, want.config.Denial, publicKeysOf(want.config.Keys))
	sigBytes := size.AverageSignatureBytes()
	s.memory.makeRoom(editMemory(want.zone, size))
	counted, err := s.reserve(z.Key, want.zone, size, base)
	if err != nil {
		return nil, err
	}
	if base == nil && (starting && !s.tuning.now().Before(until) || !starting && size.Signatures() > s.tuning.inline) {
		s.leave(&apart{key: z.Key, want: want, left: size.Signatures(), pending: size.Memory()})
		return nil, store.ErrSigningApart
	}
	signing, err := dnssec.StartWithPublished(want.zone, want.config, want.published, base)
	if err != nil {
		return nil, err
	}
	// What is made again, such as all the chain when its TTL changes, is there twice until the end.
	if again := int64(signing.Missing()-counted) * sigBytes; again > s.memory.limit/largePart {
		if err := s.request(z.Key, want.zone, size, again, false); err != nil {
			return nil, err
		}
	}
	renewed := r.mark(signing, s.tuning.now(), s.tuning.inline)
	for signing.Missing() > 0 && (starting || signing.Missing() <= s.tuning.inline) && s.tuning.now().Before(until) {
		if err := s.slice(ctx, signing, !starting); err != nil {
			return nil, err
		}
	}
	if left := signing.Missing(); left > 0 {
		s.leave(&apart{key: z.Key, want: want, signing: signing, left: left, pending: int64(left) * sigBytes})
		return nil, store.ErrSigningApart
	}
	signed, err := signing.Finish()
	if err == nil {
		s.mu.Lock()
		delete(s.waiting, z.Key)
		s.mu.Unlock()
		s.memory.keep(z.Key, editMemory(want.zone, size))
		r.done(renewed)
	}
	return signed, err
}

// reserve sees to it that there is memory for a zone to be signed over base, which is nil if it was not signed. It
// returns how many signatures it counted, at least. A zone that is not larger than before, with nothing that is
// known to be new, is always accepted, because it may be what makes room.
func (s *Signer) reserve(k store.Key, zone *dns.Zone, size dnssec.Size, base *dnssec.Zone) (signatures int, err error) {
	var old dnssec.Size
	if base != nil {
		old = base.Size()
	}
	signatures = size.Beyond(old)
	if base != nil && signatures == 0 && size.Memory() <= old.Memory() {
		return 0, nil
	}
	more := int64(signatures) * size.AverageSignatureBytes()
	s.mu.Lock()
	keep := s.waiting[k] || base != nil && more <= s.memory.limit/largePart/4
	s.mu.Unlock()
	return signatures, s.request(k, zone, size, more+max(0, size.Index()-old.Index()), keep)
}

func (s *Signer) request(k store.Key, zone *dns.Zone, size dnssec.Size, more int64, keep bool) error {
	r := request{zone: k, more: more, edit: editMemory(zone, size), keep: keep}
	s.mu.Lock()
	for other, a := range s.apart {
		if other != k {
			r.pending += a.pending
		}
	}
	s.mu.Unlock()
	return s.memory.take(r)
}

// slice makes some signatures. With pause, it then leaves the processor for as long as it took it.
func (s *Signer) slice(ctx context.Context, signing *dnssec.Signing, pause bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	begin, missing := s.tuning.running(), signing.Missing()
	err := signing.Sign(s.tuning.now(), s.tuning.slice)
	s.made.Add(uint64(missing - signing.Missing())) //nolint:gosec // G115: Sign only makes what is missing
	if err == nil && pause && signing.Missing() > 0 && !s.tuning.sleep(s.tuning.running()-begin, ctx.Done()) {
		return ctx.Err()
	}
	return err
}

// signAsBefore signs the zone with the keys and the denial that it was last signed with, when these are
// what changed: so an edit, such as the one for a certificate, does not wait for a large zone to be
// signed in another way. It returns nil when that is not the case, or would take long too.
//
// With a renewal, what is in the answers goes on being renewed for as long as the zone cannot be signed as it is
// now, also when it is the zone from before a large edit.
func (s *Signer) signAsBefore(ctx context.Context, z *store.ZoneToSign, now target, r *renewal) *dns.Zone {
	if z.Signed == nil {
		return nil
	}
	before, err := s.targetOf(z, &z.Before)
	if err != nil {
		return nil
	}
	if !sameTargetConfig(before, now) {
		if served := s.signOver(ctx, z.Signed, before, r); served != nil {
			return served
		}
	}
	if r == nil {
		return nil
	}
	before.zone = signedZone(z.Signed).Zone()
	return s.signOver(ctx, z.Signed, before, r)
}

// signOver signs a zone over the one that is in the answers, or returns nil when that would take long.
func (s *Signer) signOver(ctx context.Context, over *dns.Zone, before target, r *renewal) *dns.Zone {
	signing, err := dnssec.StartWithPublished(before.zone, before.config, before.published, signedZone(over))
	if err != nil || signing.Missing() > s.tuning.inline {
		return nil
	}
	renewed := r.mark(signing, s.tuning.now(), s.tuning.inline)
	for signing.Missing() > 0 {
		if s.slice(ctx, signing, true) != nil {
			return nil
		}
	}
	signed, err := signing.Finish()
	if err != nil {
		return nil
	}
	r.done(renewed)
	return before.zone.With(signed)
}

func sameTargetConfig(a, b target) bool {
	return a.config.Denial == b.config.Denial &&
		slices.EqualFunc(a.config.Keys, b.config.Keys, func(a, b *dnssec.PrivateKey) bool { return a.Public() == b.Public() }) &&
		slices.Equal(a.published, b.published)
}

// leave leaves a zone to be signed apart.
func (s *Signer) leave(a *apart) {
	s.memory.add(-a.pending)
	s.mu.Lock()
	s.apart[a.key] = a
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// run signs the zones that are left and, from time to time, looks at all of them, counts the waits and renews
// signatures.
func (s *Signer) run(ctx context.Context) {
	defer close(s.done)
	defer s.protect(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), saveLimit)
		defer cancel()
		s.count(s.store.SecureZones())
		s.save(ctx)
	}, nil)
	checks, ticks := time.NewTicker(s.tuning.check), time.NewTicker(s.tuning.tick)
	defer checks.Stop()
	defer ticks.Stop()
	renew := false
	for ctx.Err() == nil {
		a := s.next()
		if a != nil {
			s.protect(func() { s.advance(ctx, a) }, a)
		}
		if renew {
			renew = false
			s.protect(func() { renew = s.renew(ctx) }, nil)
		}
		select {
		case <-ctx.Done():
			continue
		case <-checks.C:
			s.protect(func() { s.check(ctx) }, nil)
			continue
		default:
		}
		busy := make(chan struct{})
		if a != nil || renew {
			close(busy)
		}
		select {
		case <-ctx.Done():
		case <-s.wake:
		case <-checks.C:
			s.protect(func() { s.check(ctx) }, nil)
		case <-ticks.C:
			s.protect(func() { s.tend(ctx) }, nil)
			renew = true
		case <-busy:
		}
	}
}

// saveLimit is how long the last record of the waits may take, when the server stops.
const saveLimit = time.Second

// protect keeps a defect in f from ending the server. The zone that it was about, if any, is left as it is
// until check tries it again.
func (s *Signer) protect(f func(), a *apart) {
	defer func() {
		if v := recover(); v != nil {
			if s.log != nil {
				s.log.Log(log.TypeService, log.LevelError, "panic while signing zones", log.String("panic", fmt.Sprint(v)))
			}
			if a != nil {
				s.drop(a)
			}
		}
	}()
	f()
}

// next returns the zone with the fewest signatures left, or nil.
func (s *Signer) next() (next *apart) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.apart {
		if next == nil || a.left < next.left {
			next = a
		}
	}
	return next
}

func (s *Signer) drop(a *apart) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.apart[a.key] == a {
		delete(s.apart, a.key)
	}
}

// advance makes some signatures of a zone and, with the last one, puts it in the answers.
func (s *Signer) advance(ctx context.Context, a *apart) {
	var err error
	if a.signing == nil {
		a.signing, err = dnssec.StartWithPublished(a.want.zone, a.want.config, a.want.published, nil)
	}
	if err == nil && a.signing.Missing() > 0 {
		err = s.slice(ctx, a.signing, true)
	}
	if err != nil {
		if ctx.Err() == nil { // check tells it, and tries again
			s.log.Log(log.TypeService, log.LevelError, "cannot sign a zone", zoneLogFields(a.key, log.Err(err))...)
		}
		s.drop(a)
		return
	}
	left := a.signing.Missing()
	var ready *dnssec.Zone
	if left == 0 {
		if ready, err = a.signing.Finish(); err != nil {
			panic(err) // nothing is missing
		}
		a.signing = nil
	}
	size := dnssec.SizeOfKeys(a.want.zone, a.want.config.Denial, publicKeysOf(a.want.config.Keys))
	pending := int64(left) * size.AverageSignatureBytes()
	s.memory.add(a.pending - pending)
	s.mu.Lock()
	a.left, a.ready, a.pending = left, ready, pending
	s.mu.Unlock()
	if ready == nil {
		return
	}

	// From here on, Sign may put another one in the place of a, when there is again a lot to sign.
	_, err = s.store.Resign(ctx, a.key)
	s.drop(a)
	if err != nil {
		if ctx.Err() == nil {
			s.log.Log(log.TypeService, log.LevelError, "cannot put a signed zone in the answers", zoneLogFields(a.key, log.Err(err))...)
		}
		return
	}
	s.report()
}

// check tries again to sign what could not be signed, and tells what is wrong.
func (s *Signer) check(ctx context.Context) {
	s.checkClock(ctx)
	var again []store.Key
	for _, n := range s.store.NotSigned() {
		s.mu.Lock()
		if s.apart[n.Zone] == nil {
			again = append(again, n.Zone)
		}
		s.mu.Unlock()
	}
	if len(again) > 0 {
		if _, err := s.store.Resign(ctx, again...); err != nil && ctx.Err() == nil {
			s.log.Log(log.TypeService, log.LevelError, "cannot sign the zones again", log.Err(err))
		}
	}
	s.report()
}

// report writes to the log what changed since the last time: each zone that cannot be signed, with the
// reason, and the ones that can again; and that there are zones being signed apart, all in one line, because at
// the start they may be hundreds. Signatures out of their time are told again every hour.
func (s *Signer) report() {
	s.reportMu.Lock()
	defer s.reportMu.Unlock()
	zones, snap, hasSnap, secure := s.servedSnapshot()
	failed := map[store.Key]string{}
	apart, withheld := 0, 0
	notSigned := s.store.NotSigned()
	for _, n := range notSigned {
		state := signingStateOf(findServed(zones, snap, hasSnap, secure, n.Zone))
		if errors.Is(n.Err, store.ErrSigningApart) {
			apart++
			if state == StateWithheld {
				withheld++
			}
			continue
		}
		reason := n.Err.Error()
		failed[n.Zone] = reason
		if s.told[n.Zone] == reason {
			continue
		}
		s.log.Log(log.TypeService, log.LevelError, "a zone is not signed as it should be",
			zoneLogFields(n.Zone, log.String("answers", string(state)), log.Err(n.Err))...)
	}
	for k := range s.told {
		if _, still := failed[k]; !still && findServed(zones, snap, hasSnap, secure, k) != nil {
			s.log.Log(log.TypeService, log.LevelInfo, "a zone is signed as it should be", zoneLogFields(k)...)
		}
	}
	s.told = failed
	s.memory.forget(func(k store.Key) bool {
		zone := findServed(zones, snap, hasSnap, secure, k)
		return zone == nil || zone.Attached() == nil && !slices.ContainsFunc(notSigned, func(n store.NotSigned) bool { return n.Zone == k })
	})
	if apart > 0 && !s.toldApart {
		s.log.Log(log.TypeService, log.LevelInfo, "there are zones that take long to sign, and enter the answers when they are ready",
			log.Int("zones", apart), log.Int("withheld", withheld))
	} else if apart == 0 && s.toldApart {
		s.log.Log(log.TypeService, log.LevelInfo, "the zones that took long to sign are ready")
	}
	s.toldApart = apart > 0

	now := s.tuning.now()
	var first dns.Name
	expired := 0
	eachServed(zones, snap, hasSnap, secure, func(_ store.Key, zone *dns.Zone) {
		if z := signedZone(zone); z != nil && z.TimeLeft(now) == 0 {
			if expired == 0 {
				first = zone.Name()
			}
			expired++
		}
	})
	if expired > 0 && (expired > s.expired || now.Sub(s.toldExpired).Abs() >= s.tuning.repeat) {
		s.log.Log(log.TypeService, log.LevelError, "answers have signatures that are out of their time, and resolvers that check them refuse these "+
			"zones; check the clock of this server", log.Int("zones", expired), log.String("zone", first.String()))
		s.toldExpired = now
	}
	s.expired = expired
}

// SigningState is what the answers of a zone with DNSSEC are made from.
type SigningState string

// States.
const (
	// StateSigned: the zone as it is in the store, signed.
	StateSigned SigningState = "signed"
	// StateOutdated: a signed zone, without the last edits or without the last change of keys or denial.
	StateOutdated SigningState = "outdated"
	// StateUnsigned: the zone without signatures, which is right because no DS record of it was shown or published.
	StateUnsigned SigningState = "unsigned"
	// StateWithheld: none. They are SERVFAIL.
	StateWithheld SigningState = "withheld"
)

func (s *Signer) servedSnapshot() (zones *dns.Zones, snap store.ServedSnapshot, hasSnap bool, secure []store.SecureZone) {
	if vs, ok := s.store.(ViewSource); ok {
		snap = vs.ServedSnapshot()
		zones = snap.Zones
		hasSnap = true
	} else {
		zones = s.store.Zones()
	}
	secure = s.store.SecureZones()
	return zones, snap, hasSnap, secure
}

// findZone returns a default-view zone, or nil if it does not exist.
func findZone(zones *dns.Zones, k store.Key) *dns.Zone {
	if zones == nil {
		return nil
	}
	if zone := zones.Find(k.Zone, dns.TypeSOA); zone != nil && zone.Name().Equal(k.Zone) {
		return zone
	}
	return nil
}

// findServed returns the served zone for k (either the default view or a named view), or nil if it does not exist.
func findServed(zones *dns.Zones, snap store.ServedSnapshot, hasSnap bool, secure []store.SecureZone, k store.Key) *dns.Zone {
	if k.View == "" {
		return findZone(zones, k)
	}
	if hasSnap {
		for _, v := range snap.Views(k.Zone) {
			if v.Name == k.View {
				return v.Zone
			}
		}
		return nil
	}
	for i := range secure {
		if secure[i].Key.View == k.View && secure[i].Key.Zone.Equal(k.Zone) {
			return secure[i].Served
		}
	}
	return nil
}

// eachServed visits every served default zone and active named view from a snapshot.
func eachServed(zones *dns.Zones, snap store.ServedSnapshot, hasSnap bool, secure []store.SecureZone, fn func(key store.Key, zone *dns.Zone)) {
	if zones != nil {
		for zone := range zones.All() {
			fn(store.ZoneKey(zone.Name()), zone)
			if hasSnap {
				for _, v := range snap.Views(zone.Name()) {
					if v.Zone != nil {
						fn(store.ZoneViewKey(zone.Name(), v.Name), v.Zone)
					}
				}
			}
		}
	}
	if !hasSnap {
		for i := range secure {
			if secure[i].Key.View != "" && secure[i].Served != nil {
				fn(secure[i].Key, secure[i].Served)
			}
		}
	}
}

// signingStateOf returns the state of a zone or named view that the store says is not signed.
func signingStateOf(zone *dns.Zone) SigningState {
	switch {
	case zone == nil:
		return StateUnsigned // it was deleted a moment ago
	case isWithheld(zone):
		return StateWithheld
	case signedZone(zone) != nil:
		return StateOutdated
	default:
		return StateUnsigned
	}
}

// SignerStats is how the zones with DNSSEC are now.
type SignerStats struct {
	Zones map[SigningState]int
	// Expired is how many zones have in their answers a signature that is out of its time.
	Expired int
	// Left is for how long all the signatures of all the zones are still good. It only has a meaning when
	// some zone is signed, in StateSigned or StateOutdated.
	Left time.Duration
	// Pending is how many signatures there are to make of the zones that are being signed apart.
	Pending int
	// Made is how many signatures were made since the server started.
	Made uint64
	// Steps is how many zones are in each state of DNSSEC, by what is missing for the next one.
	Steps map[Step]int
	// Wait is the longest wait of a step that has not ended.
	Wait time.Duration
}

// Stats returns how the zones are. It takes little time, whatever their size.
func (s *Signer) Stats() SignerStats {
	stats := SignerStats{Zones: map[SigningState]int{StateSigned: 0, StateOutdated: 0, StateUnsigned: 0, StateWithheld: 0}, Left: dnssec.Validity, Made: s.made.Load(), Steps: map[Step]int{}}
	zones, snap, hasSnap, secure := s.servedSnapshot()
	now := s.tuning.now()
	eachServed(zones, snap, hasSnap, secure, func(_ store.Key, zone *dns.Zone) {
		z := signedZone(zone)
		if z == nil {
			return
		}
		stats.Zones[StateSigned]++
		left := z.TimeLeft(now)
		stats.Left = min(stats.Left, left)
		if left == 0 {
			stats.Expired++
		}
	})
	for _, n := range s.store.NotSigned() {
		state := signingStateOf(findServed(zones, snap, hasSnap, secure, n.Zone))
		stats.Zones[state]++
		if state == StateOutdated {
			stats.Zones[StateSigned]--
		}
	}
	for i := range secure {
		if secure[i].Key.View != "" {
			continue
		}
		step, left, _ := s.stepOf(&secure[i])
		stats.Steps[step]++
		stats.Wait = max(stats.Wait, left)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.apart {
		stats.Pending += a.left
	}
	return stats
}
