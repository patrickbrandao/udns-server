package server

import (
	"bytes"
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

	mu        sync.Mutex
	until     time.Time // of the start, while it lasts
	apart     map[store.Key]*apart
	advancing *apart // entry currently being advanced by run(); never cleared concurrently by leave()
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
	refNow time.Time
	refRun time.Duration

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

	// On-the-fly DNSSEC signing state for zones with dynamic synthesis ($GENERATE / Auto-PTR, D-0072).
	dynamicCfg        DynamicDNSSECConfig
	stopped           bool                        // protected by mu; set by Shutdown before clearing dynamics
	dynamics          map[store.Key]*dynamicEntry // protected by mu
	pendingRetire     []*dnssec.DynamicSigner     // protected by mu; cleared once absent from live snapshot
	dynRetiredSigs    atomic.Uint64
	dynRetiredHits    atomic.Uint64
	dynRetiredLimited atomic.Uint64
}

type storeSubscriber interface {
	Subscribe() *store.Subscription
}

type dynamicEntry struct {
	dyn      *dnssec.DynamicSigner
	zone     atomic.Pointer[dns.Zone]
	seenLive bool
}

// DynamicDNSSECConfig configures on-the-fly DNSSEC signing and RFC 4470 minimally covering NSEC
// proofs for zones with active dynamic synthesis ($GENERATE or Auto-PTR) (specs/023 §4.A, D-0072).
// Zero fields use safe defaults (16384 cache entries, 6h SigTTL, 2000/s global, 50/s per net)
// unless the corresponding *Set flag is true (allowing explicit 0 to disable caching or limiting).
type DynamicDNSSECConfig struct {
	CacheSize         int
	CacheSizeSet      bool
	SigTTL            time.Duration
	GlobalSignRate    int
	GlobalSignRateSet bool
	PerNetSignRate    int
	PerNetSignRateSet bool
}

// spareRetireLatch records a deferred spareRetireWait latch produced by targetOf and applied
// only after signNow succeeds or queues in apart (keeping targetOf pure and rollback-safe).
type spareRetireLatch struct {
	key            *store.DNSSECKey
	total          time.Duration
	stillPublished bool
	mayExpand      bool
}

// algPubLatch records a deferred algPubWait latch produced by targetOf when Step 1 -> Step 2
// publishes the incoming DNSKEY, applied only after signNow succeeds (keeping targetOf pure and
// rollback-safe).
type algPubLatch struct {
	key   *store.DNSSECKey
	pub   dnssec.PublicKey
	total time.Duration
}

// target is a zone as it has to be signed.
type target struct {
	key        store.Key
	zone       *dns.Zone // with the sets of dnssec.ApexSets
	config     dnssec.Config
	published  []dnssec.PublicKey // keys published in the apex DNSKEY RRset
	weighted   []*dns.WeightedPool
	hasDynamic bool
	latches    []spareRetireLatch
	noPubs     []*store.DNSSECKey // DSRemoved keys suppressed from DNSKEY (persisted via dsnopub/<id>)
	algPubs    []algPubLatch      // incoming Algorithm Rollover keys published in DNSKEY (persisted via algpub/<id>)
}

// apart is a zone that is being signed apart, as it was when that began. What is edited meanwhile is signed
// over it in the end, where nearly all the signatures are the same. Only the goroutine of the Signer uses
// signing.
type apart struct {
	key      store.Key
	want     target
	signing  *dnssec.Signing // nil before the first slice
	left     int             // signatures
	ready    *dnssec.Zone    // the zone, when it is signed
	pending  int64           // memory that it was given, and does not use yet
	renewing bool            // true when deferred from a pure signature renewal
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
	// Dynamic configures on-the-fly DNSSEC signing for zones with dynamic synthesis ($GENERATE / Auto-PTR).
	// Zero fields use safe defaults (16384 cache entries, 6h SigTTL, 2000/s global, 50/s per net).
	Dynamic DynamicDNSSECConfig
}

// NewSigner returns a Signer, which does nothing before Start.
func NewSigner(o SignerOptions) *Signer { return newSigner(o, defaultSignerTuning()) }

func newSigner(o SignerOptions, t signerTuning) *Signer {
	return &Signer{
		store: o.Store, log: o.Logger, tuning: t, memory: newMemory(o.Memory, t.now), group: o.Group, built: o.Built,
		dynamicCfg: o.Dynamic,
		wake:       make(chan struct{}, 1), done: make(chan struct{}),
		apart: map[store.Key]*apart{}, waiting: map[store.Key]bool{}, waits: map[waitKey]wait{}, shown: map[waitKey]bool{}, uncovered: map[store.Key]time.Duration{},
		retry: map[store.Key]time.Duration{}, told: map[store.Key]string{}, failed: map[waitKey]string{},
		dynamics: map[store.Key]*dynamicEntry{},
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
	var sub *store.Subscription
	if subber, ok := s.store.(storeSubscriber); ok {
		sub = subber.Subscribe()
	}
	s.mu.Lock()
	s.cancel = cancel
	s.mu.Unlock()
	go s.run(running, sub)
	return nil
}

// Shutdown stops what is being signed apart, zeroes any in-memory on-the-fly DNSSEC private keys
// (D-0064), and waits for the background loop to finish. It is a safe no-op if s is nil or Start
// was not called. It returns the error of ctx if it ends first.
func (s *Signer) Shutdown(ctx context.Context) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	s.stopped = true
	cancel := s.cancel
	s.mu.Unlock()
	if cancel == nil {
		s.clearAllDynamics()
		return nil
	}
	cancel()
	select {
	case <-s.done:
		s.clearAllDynamics()
		return nil
	case <-ctx.Done():
		s.clearAllDynamics()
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
	// Mandatory LRU invalidation on every Sign call for dynamic zones (task 136 note B-3),
	// including when signing is deferred to s.apart or fails back to z.Signed.
	if z.HasDynamicSynthesis && z.Signed != nil {
		if old := signedZone(z.Signed); old != nil && old.DynamicSigner() != nil {
			old.DynamicSigner().Invalidate()
		}
	}
	r := renewalFromContext(ctx, z.Key)
	until := s.tuning.now().Add(s.tuning.wait)
	untilRun := s.tuning.running() + s.tuning.wait
	want, err := s.targetOf(&z, &z.DNSSEC)
	kept := false
	defer func() {
		if !kept {
			clearTarget(want)
		}
	}()
	if err == nil {
		var signed *dnssec.Zone
		signed, kept, err = s.signNow(ctx, &z, want, r, until, untilRun)
		if err == nil || errors.Is(err, store.ErrSigningApart) {
			for _, l := range want.latches {
				s.latchSpareRetire(z.Key, l.key, l.total, l.stillPublished || errors.Is(err, store.ErrSigningApart), l.mayExpand)
			}
			for _, k := range want.noPubs {
				s.latchDSNoPub(z.Key, k)
			}
		}
		if err == nil {
			for _, l := range want.algPubs {
				s.latchAlgPub(z.Key, l.key, l.total)
			}
			return signed.Zone().With(signed), nil
		}
		// If a pure renewal exceeded tuning.wait and was deferred to s.apart (or was already
		// advancing in s.apart), keep z.Signed serving and release the store writer immediately
		// rather than re-signing synchronously in signOver and duplicating work.
		if r != nil && r.deferred.Load() > 0 && errors.Is(err, store.ErrSigningApart) && z.Signed != nil {
			return z.Signed, err
		}
	}
	if served := s.signAsBefore(ctx, &z, want, r, until, untilRun); served != nil {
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
		return elapsed < max(s.dsWaitTotal(zone, d, k, nil, curZone), known)
	}
	if !s.isShown(zone, k) {
		return false
	}
	curPub := s.keyPublishedInZoneViews(zone, k, curZone, nil)
	return k.Role != store.KeySpare || s.spareSignsFor(zone, d, k, curPub, nil, curZone)
}

// targetOf returns how a zone has to be signed in a state. Every key is published. They all sign, except for
// the spare ones after the time that a DS may be in the resolvers (store.DNSSEC.Keys), and for the ones
// whose private part is not here. Without the one of a key whose DS is published, nothing that the
// others sign would be of use, so it is an error. targetOf is pure (it never mutates s.waits).
func (s *Signer) targetOf(z *store.ZoneToSign, d *store.DNSSEC) (t target, err error) {
	t.key = z.Key
	if d.Denial == store.DenialNSEC || z.HasDynamicSynthesis {
		t.config.Denial = dnssec.NSEC
	}
	t.hasDynamic = z.HasDynamicSynthesis
	var published []dnssec.PublicKey
	var seen []dnssec.PublicKey
	algRoll := s.isAlgRollover(z.Key, d)
	allViews := s.store.SecureZones()
	missing := dnssec.ErrNoKey
	for i := range d.Keys {
		k := &d.Keys[i]
		public, err := dnssec.ParsePublicKey(k.PublicKey)
		curPub := s.keyPublishedInZoneViews(z.Key, k, z.Signed, allViews)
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
			skipSign := false
			if algRoll {
				if d.Step == store.StepReplaceDS && i == 0 {
					if !s.algSigDone(z.Key, d, k) {
						publish = false
					} else if !s.hasWait(z.Key, algPubWait(k)) {
						t.algPubs = append(t.algPubs, algPubLatch{
							key:   k,
							pub:   public,
							total: s.zoneDNSKEYTTL(z.Key, allViews, z.Zone, z.Signed) + s.propDelay(),
						})
					}
				}
				if d.Step == store.StepWaitDS && k.Role == store.KeyOutgoing && k.DS.State == store.DSRemoved &&
					!s.isClusterWithdrawnOutgoing(z.Key, k) &&
					k.Algorithm != d.Keys[0].Algorithm && s.dsRetireReady(z.Key, d, k, allViews, z.Zone, z.Signed) {
					publish = false
				}
			}
			switch {
			case k.Role == store.KeySpare:
				if s.isSpareWithdrawn(z.Key, k) || s.isDiffAlgSpare(z.Key, d, k, allViews, z.Zone, z.Signed) {
					if !s.diffAlgSpareNeedsDNSKEY(z.Key, d, k, curPub) {
						// RFC 4035 §2.2 / RFC 6781 §4.1.4: withdraw DNSKEY first while retaining RRSIGs
						// through a latched TTL_DNSKEY + D_prop window.
						publish = false
						baseRetire := s.zoneDNSKEYTTL(z.Key, allViews, z.Zone, z.Signed) + s.propDelay()
						t.latches = append(t.latches, spareRetireLatch{
							key:            k,
							total:          s.spareRetireTotal(z.Key, d, k, baseRetire, curPub),
							stillPublished: false,
							mayExpand:      s.peerMayBeInPhaseA(z.Key, d, k, curPub),
						})
					}
				}
				if !s.spareSignsFor(z.Key, d, k, curPub, allViews, z.Zone, z.Signed) {
					skipSign = true
				}
			case s.isClusterWithdrawnOutgoing(z.Key, k):
				// Known withdrawn across the cluster before ConfirmDS / ConfirmDSRemoved (or private part
				// permanently lost via lost_private recovery): never re-publish its DNSKEY without
				// pre-signing; stop signing immediately if its private part is lost or once any local
				// retire window ends (or immediately if no signed view on this node published k before or now).
				publish = false
				if k.PrivateLost {
					skipSign = true
					break
				}
				pubAnyView, _ := keyActivelyPublishedInSignedViews(z.Key, k, z.Signed, allViews)
				switch {
				case s.isSpareWithdrawn(z.Key, k):
					if s.spareRetireDone(z.Key, k, allViews, z.Zone, z.Signed) {
						skipSign = true
					}
				case pubAnyView || s.hadPublishedBeforeRestart(z.Key, k):
					t.latches = append(t.latches, spareRetireLatch{
						key:            k,
						total:          s.zoneDNSKEYTTL(z.Key, allViews, z.Zone, z.Signed) + s.propDelay(),
						stillPublished: false,
					})
				default:
					skipSign = true
				}
			case s.isOutgoingDNSKEYSuppressed(z.Key, d, k, z.Signed, allViews):
				// Locally unpublished (or FromSpare on a fresh snapshot/reset-group) while !DS.Withdrawn
				// in a P2P group: NEVER publish in DNSKEY without pre-signing (and persist dsnopub/<id>
				// across restarts), while STILL SIGNING so any peer publishing k stays RFC 4035 valid.
				publish = false
				t.noPubs = append(t.noPubs, k)
			}
			if publish {
				published = append(published, public)
			}
			if skipSign {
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
		case hasDS(k) || k.DS.State == "" && s.isShown(z.Key, k) && (k.Role != store.KeySpare || s.spareSignsFor(z.Key, d, k, curPub, allViews, z.Zone, z.Signed)):
			clearTarget(t)
			return target{}, err
		default:
			missing = err
		}
	}
	if len(t.config.Keys) == 0 {
		return target{}, missing
	}
	// RFC 4035 §2.2 invariant: every algorithm in the apex DNSKEY RRset must have at least one
	// signing key producing RRSIGs for the zone. Never re-publish explicitly withdrawn keys if
	// every publishable key lacks its private part.
	signedAlgs := make(map[uint8]bool, len(t.config.Keys))
	for _, sk := range t.config.Keys {
		signedAlgs[sk.Public().Algorithm()] = true
	}
	published = slices.DeleteFunc(published, func(pk dnssec.PublicKey) bool {
		return !signedAlgs[pk.Algorithm()]
	})
	if len(t.algPubs) > 0 {
		t.algPubs = slices.DeleteFunc(t.algPubs, func(l algPubLatch) bool {
			return !slices.Contains(published, l.pub)
		})
	}
	if len(published) == 0 {
		clearTarget(t)
		return target{}, missing
	}
	// Cap TTLs to 4 days in signed zones (RFC 6781, section 4.4.2; D-0053); the stored zone keeps its values.
	base := z.Zone.CapTTL(dnssec.MaxTTL)
	// No more than the largest TTL of the zone, which is what the waits of a change of key count.
	sets, err := dnssec.ApexSets(base.Name(), soaTTL(base), t.config.Denial, published...)
	if err != nil {
		clearTarget(t)
		return target{}, err
	}
	t.zone = base.WithApexSets(sets...)
	t.published = published
	if len(z.Weighted) > 0 {
		t.weighted = make([]*dns.WeightedPool, len(z.Weighted))
		for i, p := range z.Weighted {
			t.weighted[i] = p.CapTTL(dnssec.MaxTTL)
		}
	}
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
		private.Clear()
		return nil, errOtherPrivate
	}
	return private, nil
}

func clearTarget(t target) {
	for _, k := range t.config.Keys {
		k.Clear()
	}
}

func publicKeysOf(keys []*dnssec.PrivateKey) []dnssec.PublicKey {
	out := make([]dnssec.PublicKey, len(keys))
	for i, k := range keys {
		out[i] = k.Public()
	}
	return out
}

// signNow signs a zone while its edit waits, or leaves it to be signed apart and returns ErrSigningApart.
// kept reports whether ownership of want's private keys was transferred to s.apart.
func (s *Signer) signNow(ctx context.Context, z *store.ZoneToSign, want target, r *renewal, until time.Time, untilRun time.Duration) (*dnssec.Zone, bool, error) {
	var base *dnssec.Zone
	if z.Signed != nil {
		base = signedZone(z.Signed)
	}
	s.mu.Lock()
	startUntil := s.until
	if !startUntil.IsZero() {
		s.waiting[z.Key] = true
	}
	if a := s.apart[z.Key]; a != nil {
		if a.ready == nil {
			if a.renewing {
				r.deferWork(max(1, a.left))
			}
			s.mu.Unlock()
			if z.HasDynamicSynthesis && base != nil && base.DynamicSigner() != nil {
				base.DynamicSigner().Invalidate()
			}
			return nil, false, store.ErrSigningApart
		}
		base = a.ready
	}
	s.mu.Unlock()

	starting := !startUntil.IsZero()
	if starting {
		until = startUntil
	}
	size := dnssec.SizeOfKeysWeighted(want.zone, want.config.Denial, publicKeysOf(want.config.Keys), want.weighted)
	sigBytes := size.AverageSignatureBytes()
	s.memory.makeRoom(editMemory(want.zone, size))
	counted, err := s.reserve(z.Key, want.zone, size, base)
	if err != nil {
		return nil, false, err
	}
	if base == nil && (starting && !s.tuning.now().Before(until) || !starting && size.Signatures() > s.tuning.inline) {
		s.leave(&apart{key: z.Key, want: want, left: size.Signatures(), pending: size.Memory()})
		return nil, true, store.ErrSigningApart
	}
	startZone := want.zone
	if base != nil && !z.Whole && len(z.Changed) == 0 && len(want.config.Keys) == len(base.Keys()) {
		// Preserve base's signed apex ZONEMD when zone records did not change so keep(base)
		// retains RRSIG(ZONEMD) until FinishAt recomputes ZONEMD over any newly renewed signatures.
		if oldMD, ok := base.Zone().FindSet(base.Zone().Name(), dns.TypeZONEMD); ok {
			if curMD, hasCur := startZone.FindSet(startZone.Name(), dns.TypeZONEMD); hasCur && curMD.TTL == oldMD.TTL && curMD.Len() == oldMD.Len() {
				startZone = startZone.WithApexSets(oldMD)
			}
		}
	}
	signing, err := dnssec.StartWithOptions(startZone, want.config, dnssec.StartOptions{Published: want.published, Weighted: want.weighted}, base)
	if err != nil {
		return nil, false, err
	}
	// What is made again, such as all the chain when its TTL changes, is there twice until the end.
	if again := int64(signing.Missing()-counted) * sigBytes; again > s.memory.limit/largePart {
		if err := s.request(z.Key, want.zone, size, again, false); err != nil {
			return nil, false, err
		}
	}
	missingBeforeRenew := signing.Missing()
	renewed := r.mark(signing, s.tuning.now(), s.tuning.inline)
	for signing.Missing() > 0 && (starting || signing.Missing() <= s.tuning.inline) && s.tuning.now().Before(until) && (starting || s.tuning.running() < untilRun) {
		if err := s.slice(ctx, signing, !starting); err != nil {
			return nil, false, err
		}
	}
	if left := signing.Missing(); left > 0 {
		pureRenewal := r != nil && base != nil && missingBeforeRenew == 0 && renewed > 0 && len(want.config.Keys) == len(base.Keys())
		if pureRenewal {
			r.deferWork(renewed)
		}
		if z.HasDynamicSynthesis && base != nil && base.DynamicSigner() != nil {
			base.DynamicSigner().Invalidate()
		}
		s.leave(&apart{key: z.Key, want: want, signing: signing, left: left, pending: int64(left) * sigBytes, renewing: pureRenewal})
		return nil, true, store.ErrSigningApart
	}
	signed, err := signing.FinishAt(s.tuning.now())
	if err == nil {
		if z.HasDynamicSynthesis {
			var dyn *dnssec.DynamicSigner
			dyn, err = s.ensureDynamicSigner(z.Key, signed.Zone(), want.config.Keys)
			if err == nil {
				signed = signed.WithDynamicSigner(dyn)
			}
		} else {
			s.deferRetireDynamicKey(z.Key)
		}
	}
	if err == nil {
		s.mu.Lock()
		delete(s.waiting, z.Key)
		s.mu.Unlock()
		s.memory.keep(z.Key, editMemory(want.zone, size))
		r.done(renewed)
	}
	return signed, false, err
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
func (s *Signer) signAsBefore(ctx context.Context, z *store.ZoneToSign, now target, r *renewal, until time.Time, untilRun time.Duration) *dns.Zone {
	if z.Signed == nil {
		return nil
	}
	before, err := s.targetOf(z, &z.Before)
	defer clearTarget(before)
	if err == nil && !sameTargetConfig(before, now) {
		if served := s.signOver(ctx, z.Signed, before, r, until, untilRun); served != nil {
			return served
		}
	}
	if r == nil {
		return nil
	}
	oldSigned := signedZone(z.Signed)
	if oldSigned == nil {
		return nil
	}
	// Align signing/published keys and denial with oldSigned's actual apex DNSKEY/NSEC3PARAM set
	// so rollover phase transitions or KeySpare/outgoing retirement cannot trigger dnssec.ErrApex
	// in signOver while renewing oldSigned.
	aligned, ok := alignTargetToOldSigned(z, before, oldSigned)
	if !ok {
		return nil
	}
	defer clearTarget(aligned)
	return s.signOver(ctx, z.Signed, aligned, r, until, untilRun)
}

// alignTargetToOldSigned derives a fallback renewal target aligned with oldSigned's actual apex
// DNSKEY RRset, denial mode, weighted pools, and available private keys in z.Private. It clears
// transition latches (latches, noPubs, algPubs) because renewing oldSigned never transitions the
// zone's DNSSEC state, and returns (target{}, false) if oldSigned cannot be validly signed with
// the private keys currently available in z.Private.
func alignTargetToOldSigned(z *store.ZoneToSign, base target, oldSigned *dnssec.Zone) (target, bool) {
	if z == nil || oldSigned == nil || oldSigned.Zone() == nil {
		return target{}, false
	}
	oldZone := oldSigned.Zone()
	res := oldZone.Lookup(oldZone.Name(), dns.TypeDNSKEY)
	if res.Kind != dns.Found {
		return target{}, false
	}
	var published []dnssec.PublicKey
	publishedAlgs := make(map[uint8]bool)
	for rec := range res.Set.Records() {
		pk, err := dnssec.ParsePublicKey(rec.Data)
		if err != nil {
			return target{}, false
		}
		if !slices.Contains(published, pk) {
			published = append(published, pk)
		}
		publishedAlgs[pk.Algorithm()] = true
	}
	if len(published) == 0 {
		return target{}, false
	}

	// Collect all candidate keys whose private part is currently available in z.Private,
	// deduplicated by key ID (and by public key).
	seenID := make(map[string]bool, len(z.Before.Keys)+len(z.DNSSEC.Keys))
	byPub := make(map[dnssec.PublicKey]*dnssec.PrivateKey)
	var candidates []*dnssec.PrivateKey
	var returned []*dnssec.PrivateKey
	defer func() {
		for _, c := range candidates {
			if !slices.Contains(returned, c) {
				c.Clear()
			}
		}
	}()
	addCandidates := func(keys []store.DNSSECKey) {
		for i := range keys {
			k := &keys[i]
			if seenID[k.ID] {
				continue
			}
			seenID[k.ID] = true
			pub, err := dnssec.ParsePublicKey(k.PublicKey)
			if err != nil {
				continue
			}
			if _, exists := byPub[pub]; exists {
				continue
			}
			priv, err := privateKey(z, k, pub)
			if err != nil {
				continue
			}
			byPub[pub] = priv
			candidates = append(candidates, priv)
		}
	}
	addCandidates(z.Before.Keys)
	addCandidates(z.DNSSEC.Keys)

	// Never strip signatures of a key that was signing oldSigned and is still DS-backed in z.DNSSEC.
	for _, pk := range oldSigned.Keys() {
		if _, ok := byPub[pk]; ok {
			continue
		}
		pkWire := pk.AppendData(nil)
		if slices.ContainsFunc(z.DNSSEC.Keys, func(k store.DNSSECKey) bool {
			return bytes.Equal(k.PublicKey, pkWire) && hasDS(&k)
		}) {
			return target{}, false
		}
	}

	var signingKeys []*dnssec.PrivateKey
	inSigning := make(map[dnssec.PublicKey]bool)
	signedAlgs := make(map[uint8]bool)
	addSigning := func(priv *dnssec.PrivateKey) {
		pub := priv.Public()
		if inSigning[pub] {
			return
		}
		inSigning[pub] = true
		signedAlgs[pub.Algorithm()] = true
		signingKeys = append(signingKeys, priv)
	}

	// Preserve every key that was already signing oldSigned (in oldSigned.Keys() order so
	// keep() retains all existing signatures and signOver's sameOld check stays exact).
	for _, pk := range oldSigned.Keys() {
		if priv, ok := byPub[pk]; ok {
			addSigning(priv)
		}
	}
	// Guarantee at least one signing key for every algorithm present in oldSigned's apex DNSKEY
	// RRset (RFC 4035 §2.2 / dnssec.checkApex). Prefer keys published in DNSKEY, then
	// base.config.Keys, then any remaining available candidate of that algorithm.
	for _, pk := range published {
		if !signedAlgs[pk.Algorithm()] {
			if priv, ok := byPub[pk]; ok {
				addSigning(priv)
			}
		}
	}
	for _, priv := range base.config.Keys {
		pk := priv.Public()
		if !signedAlgs[pk.Algorithm()] && publishedAlgs[pk.Algorithm()] {
			if live, ok := byPub[pk]; ok {
				addSigning(live)
			}
		}
	}
	for _, priv := range candidates {
		alg := priv.Public().Algorithm()
		if publishedAlgs[alg] && !signedAlgs[alg] {
			addSigning(priv)
		}
	}

	if len(signingKeys) == 0 {
		return target{}, false
	}
	for alg := range publishedAlgs {
		if !signedAlgs[alg] {
			return target{}, false
		}
	}

	returned = signingKeys
	return target{
		key:  z.Key,
		zone: oldZone,
		config: dnssec.Config{
			Denial: oldSigned.Denial(),
			Keys:   signingKeys,
		},
		published:  published,
		weighted:   oldSigned.WeightedPools(),
		hasDynamic: oldSigned.DynamicSigner() != nil,
	}, true
}

// signOver signs a zone over the one that is in the answers, or returns nil when that would take long.
// For renewals, after any structural delta fits within the budget, signatures are renewed in slices
// so partial progress is committed even when the full renewal batch exceeds tuning.wait.
func (s *Signer) signOver(ctx context.Context, over *dns.Zone, before target, r *renewal, until time.Time, untilRun time.Duration) *dns.Zone {
	if !s.tuning.now().Before(until) || s.tuning.running() >= untilRun {
		return nil
	}
	old := signedZone(over)
	signing, err := dnssec.StartWithOptions(before.zone, before.config, dnssec.StartOptions{Published: before.published, Weighted: before.weighted}, old)
	if err != nil || signing.Missing() > s.tuning.inline {
		return nil
	}
	structural := signing.Missing()
	if structural > 0 {
		structUntil, structUntilRun := until, untilRun
		if r != nil && (old == nil || before.zone != old.Zone()) {
			// When renewing, cap structural catch-up to half the remaining wait budget on the
			// first signAsBefore pass (before.zone != old.Zone()) so an unserved medium edit
			// cannot starve fallback renewal of oldSigned.
			now, run := s.tuning.now(), s.tuning.running()
			structUntil = now.Add(max(0, until.Sub(now)) / 2)
			structUntilRun = run + max(0, untilRun-run)/2
		}
		if !s.signMissingUntil(ctx, signing, structUntil, structUntilRun) || signing.Missing() > 0 {
			return nil
		}
	}
	renewed, ok := s.renewOverUntil(ctx, signing, r, s.tuning.inline-structural, until, untilRun)
	if !ok {
		return nil
	}
	sameOld := old != nil &&
		before.zone == old.Zone() &&
		before.config.Denial == old.Denial() &&
		slices.EqualFunc(before.config.Keys, old.Keys(), func(a *dnssec.PrivateKey, b dnssec.PublicKey) bool {
			return a.Public() == b
		}) &&
		slices.EqualFunc(before.weighted, old.WeightedPools(), func(a, b *dns.WeightedPool) bool {
			return a.Equal(b)
		})
	if structural == 0 && renewed == 0 && sameOld {
		if before.hasDynamic && old != nil && old.DynamicSigner() != nil {
			old.DynamicSigner().Invalidate()
		}
		return nil
	}
	if ctx.Err() != nil {
		return nil
	}
	signed, err := signing.FinishAt(s.tuning.now())
	if err != nil {
		return nil
	}
	if before.hasDynamic {
		key := before.key
		if key.Zone.IsRoot() {
			key = store.ZoneKey(signed.Zone().Name())
		}
		dyn, derr := s.ensureDynamicSigner(key, signed.Zone(), before.config.Keys)
		if derr != nil {
			return nil
		}
		signed = signed.WithDynamicSigner(dyn)
	}
	r.done(renewed)
	return signed.Zone().With(signed)
}

// signMissingUntil signs missing signatures in slices while within (until, untilRun), pausing 50%
// between slices only when another slice still fits before the deadline. Returns false on error or
// context cancellation.
func (s *Signer) signMissingUntil(ctx context.Context, signing *dnssec.Signing, until time.Time, untilRun time.Duration) bool {
	for signing.Missing() > 0 && s.tuning.now().Before(until) && s.tuning.running() < untilRun {
		begin := s.tuning.running()
		if s.slice(ctx, signing, false) != nil {
			return false
		}
		if signing.Missing() == 0 {
			break
		}
		cont, ok := s.pauseBefore(ctx, max(0, s.tuning.running()-begin), until, untilRun)
		if !ok {
			return false
		}
		if !cont {
			break
		}
	}
	return true
}

// renewOverUntil marks and signs due signatures incrementally in slices of s.tuning.slice within
// (until, untilRun), keeping signing.Missing() == 0 after every slice so partial progress can be
// committed via FinishAt when the wait budget runs out. Returns (0, false) on error or cancellation.
func (s *Signer) renewOverUntil(ctx context.Context, signing *dnssec.Signing, r *renewal, room int, until time.Time, untilRun time.Duration) (int, bool) {
	if r == nil || room <= 0 {
		return 0, true
	}
	budget := min(r.limit, room)
	renewed := 0
	for renewed < budget && s.tuning.now().Before(until) && s.tuning.running() < untilRun {
		chunk := min(s.tuning.slice, budget-renewed)
		if chunk <= 0 {
			break
		}
		begin := s.tuning.running()
		beforeMark := signing.Missing()
		left := signing.Renew(s.tuning.now(), renewBefore, chunk)
		added := signing.Missing() - beforeMark
		if added == 0 {
			break
		}
		if s.slice(ctx, signing, false) != nil || signing.Missing() > 0 {
			return 0, false
		}
		renewed += added
		if left == 0 || renewed >= budget {
			break
		}
		cont, ok := s.pauseBefore(ctx, max(0, s.tuning.running()-begin), until, untilRun)
		if !ok {
			return 0, false
		}
		if !cont {
			break
		}
	}
	return renewed, true
}

// pauseBefore sleeps for pause if waking up still leaves time before (until, untilRun).
// cont reports whether the loop should continue; ok is false only if sleep was interrupted.
func (s *Signer) pauseBefore(ctx context.Context, pause time.Duration, until time.Time, untilRun time.Duration) (cont, ok bool) {
	now, run := s.tuning.now(), s.tuning.running()
	if !now.Add(pause).Before(until) || run+pause >= untilRun {
		return false, true
	}
	if !s.tuning.sleep(pause, ctx.Done()) {
		return false, false
	}
	return true, true
}

func (s *Signer) isRenewingApart(key store.Key) bool {
	s.mu.Lock()
	a := s.apart[key]
	ok := a != nil && a.renewing
	s.mu.Unlock()
	return ok
}

func sameTargetConfig(a, b target) bool {
	return a.config.Denial == b.config.Denial &&
		a.hasDynamic == b.hasDynamic &&
		slices.EqualFunc(a.config.Keys, b.config.Keys, func(a, b *dnssec.PrivateKey) bool { return a.Public() == b.Public() }) &&
		slices.Equal(a.published, b.published) &&
		slices.EqualFunc(a.weighted, b.weighted, func(x, y *dns.WeightedPool) bool { return x.Equal(y) })
}

// leave leaves a zone to be signed apart.
func (s *Signer) leave(a *apart) {
	s.memory.add(-a.pending)
	s.mu.Lock()
	old := s.apart[a.key]
	s.apart[a.key] = a
	var clearOld *apart
	if old != nil && old != a && old != s.advancing {
		clearOld = old
	}
	s.mu.Unlock()
	if clearOld != nil {
		clearTarget(clearOld.want)
	}
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// run signs the zones that are left and, from time to time, looks at all of them, counts the waits and renews
// signatures.
func (s *Signer) run(ctx context.Context, sub *store.Subscription) {
	defer close(s.done)
	if sub != nil {
		defer sub.Close()
	}
	defer func() {
		s.mu.Lock()
		leftovers := make([]*apart, 0, len(s.apart))
		for k, a := range s.apart {
			leftovers = append(leftovers, a)
			delete(s.apart, k)
		}
		s.mu.Unlock()
		for _, a := range leftovers {
			clearTarget(a.want)
		}
		s.clearAllDynamics()
	}()
	defer s.protect(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), saveLimit)
		defer cancel()
		s.count(s.store.SecureZones())
		s.save(ctx)
	}, nil)
	var subCh <-chan struct{}
	if sub != nil {
		subCh = sub.Ready()
	}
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
		case <-subCh:
			sub.Take()
			s.protect(func() { s.reconcileAllDynamics() }, nil)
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

// next returns the zone with the fewest signatures left, or nil, marking it as actively advancing.
func (s *Signer) next() (next *apart) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.apart {
		if next == nil || a.left < next.left {
			next = a
		}
	}
	s.advancing = next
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
	defer func() {
		s.mu.Lock()
		if s.advancing == a {
			s.advancing = nil
		}
		retired := s.apart[a.key] != a
		s.mu.Unlock()
		if retired {
			clearTarget(a.want)
		}
	}()
	var err error
	if a.signing == nil {
		a.signing, err = dnssec.StartWithOptions(a.want.zone, a.want.config, dnssec.StartOptions{Published: a.want.published, Weighted: a.want.weighted}, nil)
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
		if ready, err = a.signing.FinishAt(s.tuning.now()); err != nil {
			s.log.Log(log.TypeService, log.LevelError, "cannot finish signing a zone", zoneLogFields(a.key, log.Err(err))...)
			s.drop(a)
			return
		}
		a.signing = nil
	}
	size := dnssec.SizeOfKeysWeighted(a.want.zone, a.want.config.Denial, publicKeysOf(a.want.config.Keys), a.want.weighted)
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
	s.reconcileDynamics(zones, snap, hasSnap, secure)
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
	// On-the-fly DNSSEC counters for hybrid dynamic zones ($GENERATE / Auto-PTR, D-0072).
	DynamicSignatures uint64
	DynamicCacheHits  uint64
	DynamicLimited    uint64
}

// Stats returns how the zones are. It takes little time, whatever their size.
func (s *Signer) Stats() SignerStats {
	stats := SignerStats{Zones: map[SigningState]int{StateSigned: 0, StateOutdated: 0, StateUnsigned: 0, StateWithheld: 0}, Left: dnssec.Validity, Made: s.made.Load(), Steps: map[Step]int{}}
	zones, snap, hasSnap, secure := s.servedSnapshot()
	now := s.tuning.now()
	liveDyn := make(map[*dnssec.DynamicSigner]bool)
	eachServed(zones, snap, hasSnap, secure, func(_ store.Key, zone *dns.Zone) {
		z := signedZone(zone)
		if z == nil {
			return
		}
		if ds := z.DynamicSigner(); ds != nil {
			liveDyn[ds] = true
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
	for k, entry := range s.dynamics {
		if entry == nil || entry.dyn == nil {
			delete(s.dynamics, k)
			continue
		}
		if liveDyn[entry.dyn] {
			entry.seenLive = true
		} else if entry.seenLive && s.apart[k] == nil {
			delete(s.dynamics, k)
			s.retireDynamicLocked(entry.dyn)
		}
	}
	s.flushPendingRetireLocked(liveDyn)
	dynSigs := s.dynRetiredSigs.Load()
	dynHits := s.dynRetiredHits.Load()
	dynLimited := s.dynRetiredLimited.Load()
	for _, entry := range s.dynamics {
		ds := entry.dyn.Stats()
		dynSigs += ds.Signatures
		dynHits += ds.CacheHits
		dynLimited += ds.Limited
	}
	for _, dyn := range s.pendingRetire {
		ds := dyn.Stats()
		dynSigs += ds.Signatures
		dynHits += ds.CacheHits
		dynLimited += ds.Limited
	}
	stats.DynamicSignatures = dynSigs
	stats.DynamicCacheHits = dynHits
	stats.DynamicLimited = dynLimited
	return stats
}

// ensureDynamicSigner returns a DynamicSigner matching keys for key, reusing and invalidating
// the existing signer when keys are unchanged (avoiding transient ErrSignerCleared during rule or
// paired-override edits while honoring task 136 note B-3) or creating a new signer and deferring
// Clear() of the old signer into pendingRetire until the store publishes the new snapshot (D-0064).
func (s *Signer) ensureDynamicSigner(key store.Key, zone *dns.Zone, keys []*dnssec.PrivateKey) (*dnssec.DynamicSigner, error) {
	pubKeys := publicKeysOf(keys)
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return nil, dnssec.ErrSignerCleared
	}
	existing := s.dynamics[key]
	if existing != nil && existing.dyn != nil && slices.Equal(existing.dyn.Keys(), pubKeys) {
		existing.zone.Store(zone)
		dyn := existing.dyn
		s.mu.Unlock()
		dyn.Invalidate()
		return dyn, nil
	}
	s.mu.Unlock()

	entry := &dynamicEntry{}
	entry.zone.Store(zone)
	dyn, err := dnssec.NewDynamicSigner(dnssec.DynamicSignerConfig{
		Zone:              key.Zone,
		Keys:              keys,
		SigTTL:            s.dynamicCfg.SigTTL,
		CacheSize:         s.dynamicCfg.CacheSize,
		CacheSizeSet:      s.dynamicCfg.CacheSizeSet,
		GlobalSignRate:    s.dynamicCfg.GlobalSignRate,
		GlobalSignRateSet: s.dynamicCfg.GlobalSignRateSet,
		PerNetSignRate:    s.dynamicCfg.PerNetSignRate,
		PerNetSignRateSet: s.dynamicCfg.PerNetSignRateSet,
		OwnerTypes:        s.makeOwnerTypesFn(key, entry),
		Now:               s.tuning.now,
	})
	if err != nil {
		return nil, err
	}
	entry.dyn = dyn

	s.mu.Lock()
	if s.stopped {
		s.retireDynamicLocked(dyn)
		s.mu.Unlock()
		return nil, dnssec.ErrSignerCleared
	}
	old := s.dynamics[key]
	s.dynamics[key] = entry
	if old != nil && old.dyn != nil {
		s.deferRetireDynamicLocked(old.dyn)
	}
	s.mu.Unlock()
	return dyn, nil
}

func (s *Signer) makeOwnerTypesFn(key store.Key, entry *dynamicEntry) func(dns.Name) []dns.Type {
	return func(owner dns.Name) []dns.Type {
		if vs, ok := s.store.(ViewSource); ok {
			snap := vs.ServedSnapshot()
			if z := snap.ZoneForView(key.Zone, key.View); z != nil {
				return collectAuthoritativeTypes(snap, z, snap.LookupGenerate(key.Zone, key.View), snap.AutoPTR(key.Zone), owner)
			}
		}
		z := entry.zone.Load()
		types, _, _ := zoneOwnerTypes(z, owner)
		return types
	}
}

// retireDynamicLocked zeroes private key material in dyn (D-0064) and folds its atomic
// counters into the monotonic retired totals. Caller must hold s.mu.
func (s *Signer) retireDynamicLocked(dyn *dnssec.DynamicSigner) {
	if dyn == nil {
		return
	}
	dyn.Clear()
	st := dyn.Stats()
	s.dynRetiredSigs.Add(st.Signatures)
	s.dynRetiredHits.Add(st.CacheHits)
	s.dynRetiredLimited.Add(st.Limited)
}

// deferRetireDynamicLocked schedules dyn to be cleared once it is no longer referenced by the
// live served snapshot (preventing ErrSignerCleared during the brief window before store commit).
// Caller must hold s.mu.
func (s *Signer) deferRetireDynamicLocked(dyn *dnssec.DynamicSigner) {
	if dyn == nil || slices.Contains(s.pendingRetire, dyn) {
		return
	}
	s.pendingRetire = append(s.pendingRetire, dyn)
}

// flushPendingRetireLocked clears any signer in pendingRetire that is no longer referenced by
// any live served zone. Caller must hold s.mu.
func (s *Signer) flushPendingRetireLocked(live map[*dnssec.DynamicSigner]bool) {
	if len(s.pendingRetire) == 0 {
		return
	}
	kept := s.pendingRetire[:0]
	for _, dyn := range s.pendingRetire {
		if dyn == nil {
			continue
		}
		if live[dyn] {
			kept = append(kept, dyn)
			continue
		}
		s.retireDynamicLocked(dyn)
	}
	clear(s.pendingRetire[len(kept):])
	s.pendingRetire = kept
}

func (s *Signer) deferRetireDynamicKey(key store.Key) {
	s.mu.Lock()
	old := s.dynamics[key]
	delete(s.dynamics, key)
	if old != nil && old.dyn != nil {
		s.deferRetireDynamicLocked(old.dyn)
	}
	s.mu.Unlock()
}

func (s *Signer) clearAllDynamics() {
	s.mu.Lock()
	for k, entry := range s.dynamics {
		delete(s.dynamics, k)
		if entry != nil && entry.dyn != nil {
			s.retireDynamicLocked(entry.dyn)
		}
	}
	for _, dyn := range s.pendingRetire {
		s.retireDynamicLocked(dyn)
	}
	clear(s.pendingRetire)
	s.pendingRetire = nil
	s.mu.Unlock()
}

func liveDynamicSigners(zones *dns.Zones, snap store.ServedSnapshot, hasSnap bool, secure []store.SecureZone) map[*dnssec.DynamicSigner]bool {
	live := make(map[*dnssec.DynamicSigner]bool)
	eachServed(zones, snap, hasSnap, secure, func(_ store.Key, zone *dns.Zone) {
		if z := signedZone(zone); z != nil {
			if ds := z.DynamicSigner(); ds != nil {
				live[ds] = true
			}
		}
	})
	return live
}

func (s *Signer) reconcileAllDynamics() {
	zones, snap, hasSnap, secure := s.servedSnapshot()
	s.reconcileDynamics(zones, snap, hasSnap, secure)
}

// reconcileDynamics marks currently served DynamicSigners as seenLive and immediately clears
// any previously live DynamicSigner (or deferred pendingRetire signer) no longer in the live snapshot.
func (s *Signer) reconcileDynamics(zones *dns.Zones, snap store.ServedSnapshot, hasSnap bool, secure []store.SecureZone) {
	live := liveDynamicSigners(zones, snap, hasSnap, secure)
	s.mu.Lock()
	for k, entry := range s.dynamics {
		if entry == nil || entry.dyn == nil {
			delete(s.dynamics, k)
			continue
		}
		if live[entry.dyn] {
			entry.seenLive = true
			continue
		}
		if entry.seenLive && s.apart[k] == nil {
			delete(s.dynamics, k)
			s.retireDynamicLocked(entry.dyn)
		}
	}
	s.flushPendingRetireLocked(live)
	s.mu.Unlock()
}

// reconcileZoneDynamics immediately clears any previously live DynamicSigner belonging to zone
// (across default and named views) or pendingRetire signer no longer attached to the live snapshot
// after ChangeDNSSEC.
func (s *Signer) reconcileZoneDynamics(zone store.Key) {
	zones, snap, hasSnap, secure := s.servedSnapshot()
	liveAll := liveDynamicSigners(zones, snap, hasSnap, secure)
	target := zone.Zone.Lower()
	s.mu.Lock()
	for k, entry := range s.dynamics {
		if !k.Zone.Equal(target) {
			continue
		}
		served := findServed(zones, snap, hasSnap, secure, k)
		var live *dnssec.DynamicSigner
		if sz := signedZone(served); sz != nil {
			live = sz.DynamicSigner()
		}
		if entry == nil || entry.dyn == nil {
			delete(s.dynamics, k)
			continue
		}
		if live == entry.dyn {
			entry.seenLive = true
			continue
		}
		if entry.seenLive && s.apart[k] == nil {
			delete(s.dynamics, k)
			s.retireDynamicLocked(entry.dyn)
		}
	}
	s.flushPendingRetireLocked(liveAll)
	s.mu.Unlock()
}
