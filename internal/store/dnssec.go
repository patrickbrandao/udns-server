package store

import (
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
)

// What the zone has of DNSSEC (specs/006) is in several items, so that simultaneous steps in different servers
// leave a state from which the process goes on, and never one without the key that the registrar points to:
//
//   - each key is an item, KindDNSSECKey, and says what was last confirmed of its DS at the registrar. Only a
//     confirmation writes it: a cancellation that did not know of one does not undo it;
//   - what the administrator wants is the item dnssecPlan of KindDNSSEC: which key is to be the one of the zone,
//     and whether DNSSEC is to end. Between two simultaneous wishes, the newest one stays;
//   - the denial of existence is another one, dnssecDenial, so that it does not undo a wish.
//
// The state is worked out from all of them, and is not written anywhere: see DNSSEC.resolve. A zone with keys
// is signed, whatever the rest says. A key is deleted only by FinishDNSSEC, after its DS was confirmed to be out,
// or if it never had one confirmed.
const (
	dnssecPlan   = "plan"
	dnssecDenial = "denial"
)

type planValue struct {
	Key     string    `json:"key"`
	Disable bool      `json:"disable,omitempty"`
	At      time.Time `json:"at"`
}

type denialValue struct {
	Denial Denial `json:"denial"`
}

type keyValue struct {
	Algorithm uint8     `json:"algorithm"`
	PublicKey []byte    `json:"public_key"`
	Created   time.Time `json:"created"`
	ZoneTTL   uint32    `json:"zone_ttl"`
	DS        DSFact    `json:"ds"`
}

// DNSSECState is the state of a zone (specs/006, "Estados da zona").
type DNSSECState string

// States. The zone is signed in all of them but the first one.
const (
	DNSSECUnsigned   DNSSECState = "unsigned"
	DNSSECAwaitingDS DNSSECState = "awaiting_ds"
	DNSSECActive     DNSSECState = "active"
	DNSSECRolling    DNSSECState = "rolling"
	DNSSECDisabling  DNSSECState = "disabling"
)

// DNSSECStep is what is missing for the next state.
type DNSSECStep string

// Steps. The administrator takes the first three at the registrar, and then confirms.
const (
	StepNone      DNSSECStep = ""
	StepPublishDS DNSSECStep = "publish_ds"
	StepReplaceDS DNSSECStep = "replace_ds"
	StepRemoveDS  DNSSECStep = "remove_ds"
	// StepWaitDS ends by itself: FinishDNSSEC, once DNSSEC.NotBefore has passed.
	StepWaitDS DNSSECStep = "wait_ds_ttl" //nolint:gosec // G101: it is the name of a step
)

// Denial is how a zone proves that a name does not exist.
type Denial string

// Denials.
const (
	DenialNSEC3 Denial = "nsec3"
	DenialNSEC  Denial = "nsec"
)

// KeyRole is what a key is in the state of its zone.
type KeyRole string

// Roles.
const (
	KeyActive KeyRole = "active"
	// KeyIncoming and KeyOutgoing are the new key and the old ones during a change of key. Outgoing is also one
	// whose DS may still be somewhere.
	KeyIncoming KeyRole = "incoming"
	KeyOutgoing KeyRole = "outgoing"
	// KeySpare is a key whose DS was never confirmed and that is not wanted: the one of a change of key that was
	// given up, or of the one of two simultaneous steps that lost. A server that does not see the others
	// now may have confirmed its DS.
	KeySpare KeyRole = "spare"
)

// DSState is what was last confirmed of the DS of a key at the registrar.
type DSState string

// States of a DS. The zero value means that nothing was ever confirmed.
const (
	DSPublished DSState = "published"
	DSRemoved   DSState = "removed"
)

// DSFact is a confirmation of the administrator.
type DSFact struct {
	State DSState   `json:"state,omitempty"`
	At    time.Time `json:"at,omitzero"`
	// TTL, when the DS was removed, is for how many seconds the resolvers may still have it.
	TTL uint32 `json:"ttl,omitempty"`
	// KeyTTL, when the DS of every key was removed, is for how many seconds they may still have the DNSKEY records. One
	// that checked them with the DS a moment before it was gone asks for signatures until these are gone too. When
	// another DS takes the place of the old one it does not matter: they have both keys.
	KeyTTL uint32 `json:"key_ttl,omitempty"`
	// Withdrawn, when State is DSRemoved, records that the key was already withdrawn (or never published)
	// across the cluster as a KeySpare — or had its private part permanently discarded via lost_private
	// recovery — when ConfirmDS or ConfirmDSRemoved marked it removed. Replicated so peers (via
	// ApplyBatches, ImportSnapshot, or reset-group) never re-publish it without pre-signing or wait
	// on wait_alg_retire for signatures that can no longer be produced.
	Withdrawn bool `json:"withdrawn,omitempty"`
	// FromSpare, when State is DSRemoved, records that the key was a KeySpare (outside awaitingFirstDS)
	// when ConfirmDS or ConfirmDSRemoved marked it removed. Allows nodes without local wait state
	// (ApplyBatches, ImportSnapshot, reset-group) to avoid publishing it in DNSKEY without pre-signing
	// while still signing with it if a peer may remain in Phase A (!Withdrawn).
	FromSpare bool `json:"from_spare,omitempty"`
}

// Lasts returns for how long, from At, a resolver may act on a DS that was removed.
func (f DSFact) Lasts() time.Duration {
	return time.Duration(f.TTL)*time.Second + time.Duration(f.KeyTTL)*time.Second
}

// DefaultDSTTL is for how many seconds a DS may be in the resolvers when the administrator does not say it.
const DefaultDSTTL = 24 * 60 * 60

// maxSignedTTL is the largest TTL served and signed in a zone with DNSSEC (4 days; D-0053).
const maxSignedTTL uint32 = 4 * 24 * 60 * 60

// MaxDNSSECKeys is how many keys a zone may have: a change of key is refused when there are as many.
const MaxDNSSECKeys = 10

// DNSSEC is the state of a zone. The instants are of the clock of the server where each step was taken. Who
// decides that a wait ended is who calls: the store does not look at the clock.
type DNSSEC struct {
	State DNSSECState
	Step  DNSSECStep
	// NotBefore is when Step may be taken. For StepPublishDS and StepReplaceDS, until then a resolver may have
	// records of the zone from before the new key; for StepWaitDS, the old DS. It is zero in the others.
	NotBefore time.Time
	// Denial is the one to use. Changing to it is up to the Signer.
	Denial Denial // empty when the zone is not signed
	// Keys are all the keys of the zone, the active or the incoming one first. The zone has to be signed with
	// each one that is not KeySpare, and to have its DNSKEY. The spare ones too, at least until the TTL of a DS
	// has passed since Since: their DS may have been published without anybody saying so.
	Keys []DNSSECKey
	// Since is when the administrator last said what is wanted: the start of the last change of key or
	// cancellation, for instance. It is zero when the zone is not signed.
	Since time.Time
	// Version changes with each step, and is what DNSSECChange.Base takes.
	Version Version

	plan, denial Version // of the two items; zero when they do not exist
	disable      bool
}

// PlanVersion returns the HLC version of the dnssec plan item (updated by CancelDNSSEC or a winning RollDNSSECKey).
func (d *DNSSEC) PlanVersion() Version { return d.plan }

// DNSSECKey is a key, without its private part: see Store.Private and ZoneToSign.Private.
type DNSSECKey struct {
	ID        string
	Role      KeyRole
	Algorithm uint8
	PublicKey []byte // the data of its DNSKEY record: what dnssec.PublicKey.AppendData gives
	Created   time.Time
	// ZoneTTL is for how many seconds, from Created, a resolver may have records of the zone without this key.
	ZoneTTL uint32
	DS      DSFact
	// PrivateMissing: the private part has not arrived, and this server cannot sign with the key.
	PrivateMissing bool
	// PrivateLost: the private part was permanently removed (lost_private recovery) and no server
	// can sign with this key.
	PrivateLost bool
	Version     Version

	sealed []byte // the private part, encrypted
}

// Item returns the key of the item, for Store.Private.
// DNSSEC keys belong to the default view and are shared across all views of the zone (specs/017).
func (k *DNSSECKey) Item(zone Key) Key {
	return Key{Kind: KindDNSSECKey, Zone: zone.Zone.Lower(), ID: k.ID}
}

// DNSSEC returns the state of DNSSEC of a zone, as the answers have it. It does not read the database. The
// error is ErrNotFound when there is no such zone.
func (s *Store) DNSSEC(zone Key) (DNSSEC, error) {
	c := s.copies.Load().zones[zone.normalized()]
	if c == nil {
		return DNSSEC{}, fmt.Errorf("%s: %w", zone, ErrNotFound)
	}
	return c.dnssec.public(), nil
}

// ZoneDNSSEC pairs a default-view zone key with its public DNSSEC state (specs/020 §2).
type ZoneDNSSEC struct {
	Zone   Key
	DNSSEC DNSSEC
}

// AllDNSSEC returns the DNSSEC state of every default-view zone that currently has DNSSEC keys,
// sorted canonically by zone name. It does not read the database and never exposes private key bytes.
func (s *Store) AllDNSSEC() []ZoneDNSSEC {
	var out []ZoneDNSSEC
	for k, c := range s.copies.Load().zones {
		if k.View != "" || len(c.dnssec.Keys) == 0 {
			continue
		}
		out = append(out, ZoneDNSSEC{Zone: k, DNSSEC: c.dnssec.public()})
	}
	slices.SortFunc(out, func(a, b ZoneDNSSEC) int { return compareZones(a.Zone, b.Zone) })
	return out
}

// DNSSECKeyPrivate atomically reads the metadata and decrypted private key bytes of keyID in zone
// from a single database read snapshot (specs/020 §2). It returns ErrNotFound if the zone or key
// does not exist, and ErrPrivateMissing if the key's private part has not arrived or was lost.
func (s *Store) DNSSECKeyPrivate(ctx context.Context, zone Key, keyID string) (meta DNSSECKey, priv Private, err error) {
	zone = zone.normalized()
	if _, err := zone.check(); err != nil || zone.Kind != KindZone {
		return DNSSECKey{}, nil, errors.Join(ErrKind, err)
	}
	if zone.View != "" {
		return DNSSECKey{}, nil, errors.Join(ErrKind, ErrViewForbiddenType)
	}
	itemKey := Key{Kind: KindDNSSECKey, Zone: zone.Zone, ID: keyID}
	if _, err := itemKey.check(); err != nil {
		return DNSSECKey{}, nil, err
	}
	err = s.view(ctx, func(t *txn) error {
		_, _, found, err := activeZoneState(t, zone)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("%s: %w", zone, ErrNotFound)
		}
		d, err := loadDNSSEC(t, zone)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(d.Keys, func(k DNSSECKey) bool { return k.ID == keyID })
		if i < 0 {
			return fmt.Errorf("%s: %w", itemKey, ErrNotFound)
		}
		k := d.Keys[i]
		meta = k
		meta.sealed = nil
		if k.PrivateMissing {
			return fmt.Errorf("%s: %w", itemKey, ErrPrivateMissing)
		}
		if len(k.sealed) == 0 {
			return fmt.Errorf("private part of %s was lost: %w", itemKey, ErrPrivateMissing)
		}
		plain, err := s.txnKeys(t).open(itemKey.privateRef(), k.sealed)
		if err != nil {
			return err
		}
		priv = Private(plain)
		return nil
	})
	if err != nil {
		return meta, nil, err
	}
	return meta, priv, nil
}

// public returns a copy without the private parts.
func (d *DNSSEC) public() DNSSEC {
	out := *d
	out.Keys = slices.Clone(d.Keys)
	for i := range out.Keys {
		out.Keys[i].sealed = nil
	}
	return out
}

// loadDNSSEC reads the state of a zone that exists.
func loadDNSSEC(t *txn, zone Key) (d DNSSEC, err error) {
	if _, err := t.get("SELECT created FROM item WHERE kind = ? AND zone = ? AND view = ? AND account = ? AND id = ?",
		zone.itemArgs(), &d.Version); err != nil {
		return DNSSEC{}, err
	}
	var plan planValue
	denial := denialValue{Denial: DenialNSEC3}
	err = t.each("SELECT kind, id, version, value, private, private_missing FROM item WHERE kind IN ('dnssec', 'dnssec-key') AND zone = ? AND view = ?",
		[]any{nameKey(zone.Zone), zone.View}, func(scan func(...any) error) error {
			var kind Kind
			var id string
			var version Version
			var value, private []byte
			var missing bool
			if err := scan(&kind, &id, &version, &value, &private, &missing); err != nil {
				return dbError("read the state of DNSSEC", err)
			}
			d.Version = newer(d.Version, version)
			if value == nil {
				return nil
			}
			// What a server of another version wrote may have more, or may not be read here: what is not read stays
			// with its zero value, and each one has a meaning that takes no key away.
			switch {
			case kind == KindDNSSECKey:
				var k keyValue
				if json.Unmarshal(value, &k) != nil {
					k.DS.State = DSPublished
				}
				d.Keys = append(d.Keys, DNSSECKey{ID: id, Algorithm: k.Algorithm, PublicKey: k.PublicKey, Created: k.Created, ZoneTTL: k.ZoneTTL,
					DS: k.DS, PrivateMissing: missing, PrivateLost: !missing && len(private) == 0, Version: version, sealed: private})
			case id == dnssecPlan:
				d.plan = version
				_ = json.Unmarshal(value, &plan)
			case id == dnssecDenial:
				d.denial = version
				_ = json.Unmarshal(value, &denial)
			}
			return nil
		})
	if err != nil {
		return DNSSEC{}, err
	}
	if denial.Denial == DenialNSEC {
		d.Denial = DenialNSEC
	} else {
		d.Denial = DenialNSEC3
	}
	d.resolve(plan)
	return d, nil
}

func addSeconds(t time.Time, n uint32) time.Time { return t.Add(time.Duration(n) * time.Second) }

// never reports whether nobody ever confirmed the DS of the key. What another version may say of it, and this
// one does not know, counts as published: the key stays.
func (k *DNSSECKey) never() bool { return k.DS.State == "" }

func (k *DNSSECKey) removed() bool { return k.DS.State == DSRemoved }

func (k *DNSSECKey) published() bool { return !k.never() && !k.removed() }

// main returns the key that is, or is to be, the one of the zone, given the one that is wanted. What was
// confirmed at the registrar comes before what is wanted: a key whose DS is out gives its place to one whose DS
// is there.
func (d *DNSSEC) main(wanted string) *DNSSECKey {
	var chosen, published *DNSSECKey
	for i := range d.Keys {
		k := &d.Keys[i]
		if k.ID == wanted {
			chosen = k
		}
		if k.published() && (published == nil || cmp.Or(k.DS.At.Compare(published.DS.At), cmp.Compare(k.ID, published.ID)) > 0) {
			published = k
		}
	}
	if published != nil && (chosen == nil || chosen.removed()) {
		return published
	}
	if chosen == nil { // the item of the plan is not here, or is of a key that is not
		newest := slices.MaxFunc(d.Keys, func(a, b DNSSECKey) int { return cmp.Or(a.Created.Compare(b.Created), cmp.Compare(a.ID, b.ID)) })
		chosen = &d.Keys[slices.IndexFunc(d.Keys, func(k DNSSECKey) bool { return k.ID == newest.ID })]
	}
	return chosen
}

// resolve works out the state, for any combination of keys and plan: two servers that have the same items see
// the same state, and no step that the state asks for takes away the DS, or the key, that the zone needs.
func (d *DNSSEC) resolve(plan planValue) {
	if len(d.Keys) == 0 {
		d.State, d.Denial = DNSSECUnsigned, ""
		return
	}
	d.Since, d.disable = plan.At, plan.Disable
	main := d.main(plan.Key)
	published, in := false, false // a DS of another key is at the registrar, or of any
	var out time.Time             // when the last DS that was removed is out of the resolvers
	others := false               // some other key had its DS removed
	for i := range d.Keys {
		k := &d.Keys[i]
		in = in || !k.removed()
		k.Role = KeyOutgoing
		if k.ID == main.ID {
			k.Role = KeyActive
		} else if k.never() {
			k.Role = KeySpare
		}
		if k.removed() && (d.disable || k.ID != main.ID) {
			others = true
			if end := k.DS.At.Add(k.DS.Lasts()); end.After(out) {
				out = end
			}
		}
		published = published || k.ID != main.ID && k.published()
	}
	switch {
	case d.disable && in:
		d.State, d.Step = DNSSECDisabling, StepRemoveDS
	case d.disable:
		d.State, d.Step, d.NotBefore = DNSSECDisabling, StepWaitDS, out
	case published:
		d.State, d.Step, d.NotBefore = DNSSECRolling, StepReplaceDS, addSeconds(main.Created, main.ZoneTTL)
	case !main.published():
		d.State, d.Step, d.NotBefore = DNSSECAwaitingDS, StepPublishDS, addSeconds(main.Created, main.ZoneTTL)
	case others:
		d.State, d.Step, d.NotBefore = DNSSECRolling, StepWaitDS, out
	default:
		d.State = DNSSECActive
	}
	if d.State == DNSSECRolling {
		main.Role = KeyIncoming
	}
	slices.SortStableFunc(d.Keys, func(a, b DNSSECKey) int {
		return cmp.Or(cmp.Compare(roleOrder[a.Role], roleOrder[b.Role]), b.Created.Compare(a.Created), cmp.Compare(a.ID, b.ID))
	})
}

var roleOrder = map[KeyRole]int{KeyActive: 0, KeyIncoming: 0, KeyOutgoing: 1, KeySpare: 2}

// DNSSECAction is a step that somebody takes.
type DNSSECAction string

// Actions. All but the last one are of an administrator, with the names of the API.
const (
	EnableDNSSEC     DNSSECAction = "enable"
	ImportDNSSEC     DNSSECAction = "import"
	ConfirmDS        DNSSECAction = "confirm-ds"
	RollDNSSECKey    DNSSECAction = "roll-key"
	RollImportDNSSEC DNSSECAction = "roll_import"
	CancelDNSSEC     DNSSECAction = "cancel"
	DisableDNSSEC    DNSSECAction = "disable"
	ConfirmDSRemoved DNSSECAction = "confirm-ds-removed"
	SetDenial        DNSSECAction = "set-denial"
	// FinishDNSSEC deletes what is no longer needed: after a change of key, the old key; after the end of DNSSEC,
	// everything; and in an active zone the spare keys. It is the only one that deletes keys, and nothing brings
	// them back.
	//
	// The caller must have waited until DNSSEC.NotBefore. In a group, it should also have received what every
	// server made until then: one that was apart may have confirmed the DS of a key that this one sees as
	// outgoing or spare. The zone answers well while it waits.
	FinishDNSSEC DNSSECAction = "finish"
)

// AlgorithmRollover reports whether the zone is currently rolling to a key with a different algorithm
// than an outgoing key (RFC 6781 §4.1.4, F12).
func (d *DNSSEC) AlgorithmRollover() bool {
	if d.State != DNSSECRolling || len(d.Keys) < 2 {
		return false
	}
	inAlg := d.Keys[0].Algorithm
	for i := range d.Keys[1:] {
		k := &d.Keys[i+1]
		if k.Role == KeyOutgoing && k.Algorithm != inAlg && !k.DS.Withdrawn && (k.DS.State != DSRemoved || !k.PrivateLost) {
			return true
		}
	}
	return false
}

// Allows reports whether an action applies to the state. It does not look at NotBefore.
func (d *DNSSEC) Allows(action DNSSECAction) bool {
	switch action {
	case EnableDNSSEC, ImportDNSSEC:
		return d.State == DNSSECUnsigned
	case ConfirmDS:
		return d.Step == StepPublishDS || d.Step == StepReplaceDS
	case RollDNSSECKey, RollImportDNSSEC:
		return d.State == DNSSECActive
	case CancelDNSSEC:
		return d.Step == StepRemoveDS || d.Step == StepReplaceDS && d.Keys[0].never()
	case DisableDNSSEC, SetDenial:
		return d.State == DNSSECActive || d.State == DNSSECAwaitingDS
	case ConfirmDSRemoved:
		return d.Step == StepRemoveDS
	case FinishDNSSEC:
		return d.Step == StepWaitDS || d.State == DNSSECActive && d.Keys[len(d.Keys)-1].Role == KeySpare
	}
	return false
}

// DNSSECChange asks for an action on a zone.
type DNSSECChange struct {
	Author string
	Source Source
	Zone   Key
	// Base is DNSSEC.Version as it was read.
	Base   Version
	Action DNSSECAction
	// At is the instant of the action, from which the waits count. Zero is now.
	At time.Time
	// NewKey is only for EnableDNSSEC and RollDNSSECKey. It is not a pointer: fmt would write the bytes of the
	// private part of one in an error about the verb, without asking Private.
	NewKey NewDNSSECKey
	// ImportedKey is a pre-existing private key supplied for ImportDNSSEC and RollImportDNSSEC (specs/020 §2).
	ImportedKey *dnssec.PrivateKey `json:"-"`
	// DSAlreadyPublished, when true with ImportDNSSEC, records the imported key's DS as already published
	// at the registrar so the zone transitions directly to DNSSECActive after pre-signing (specs/020 §2).
	DSAlreadyPublished bool
	// Algorithm and KeyBits are optional key generation parameters used by server.Signer.Change for
	// EnableDNSSEC and RollDNSSECKey (F12, D-0059). Zero selects the default algorithm (13 on enable,
	// or the active key's algorithm on roll-key) and default RSA size (2048).
	Algorithm uint8
	KeyBits   int
	// Denial is for EnableDNSSEC, where empty is DenialNSEC3, and for SetDenial.
	Denial Denial
	// DSTTL is for ConfirmDS and ConfirmDSRemoved: for how many seconds the resolvers may have the DS that was
	// taken out. Zero is DefaultDSTTL.
	DSTTL uint32
	// ZoneTTL is for EnableDNSSEC and RollDNSSECKey: for how many seconds a resolver may have what the zone
	// answered before. The store takes the largest TTL that the zone has now if that is more, or what is left of the
	// one of a set that was changed or deleted before.
	ZoneTTL uint32
	// LostPrivate is for ConfirmDS and ConfirmDSRemoved, which are refused with ErrPrivateMissing while the private
	// part of a key that they concern has not arrived. With it, they go on, and the key has no private part from
	// then on, in any server: only for when no server has it any more.
	LostPrivate bool
	// DeleteKeys, when non-empty in FinishDNSSEC (except when disabling), deletes only these non-active keys.
	DeleteKeys []string
	// WithdrawnKeys, on ConfirmDS or ConfirmDSRemoved, marks those KeySpare IDs with DSFact.Withdrawn
	// (set by server.Signer.Change once a different-algorithm spare has completed withdrawal & retire).
	WithdrawnKeys []string
	// FromSpareKeys, on ConfirmDS or ConfirmDSRemoved, marks those different-algorithm KeySpare IDs
	// that were not published in DNSKEY at confirmation time with DSFact.FromSpare.
	FromSpareKeys []string
	// Allowed is as in Edit.
	Allowed func(context.Context) error `json:"-"`

	keyTTL uint32 // DSFact.KeyTTL
}

// NewDNSSECKey is a key just made. The store gives it an identifier that no other server gives.
type NewDNSSECKey struct {
	Algorithm uint8
	PublicKey []byte  // the data of its DNSKEY record: what dnssec.PublicKey.AppendData gives
	Private   Private // what dnssec.PrivateKey.Secret gives
}

// Errors of ChangeDNSSEC.
var (
	// ErrDNSSECState: the action does not apply to the state of the zone, which is in the text.
	ErrDNSSECState  = errors.New("the action does not apply now")
	ErrDNSSECAction = errors.New("unknown action, or one without what it needs")
	ErrTooManyKeys  = fmt.Errorf("the zone already has %d DNSSEC keys; wait until the old ones are deleted", MaxDNSSECKeys)
	// ErrKeyTagCollision: a DNSSEC key with the same RFC 4034 key tag already exists in the zone.
	ErrKeyTagCollision = errors.New("a DNSSEC key with the same key tag already exists in this zone")
)

// prepareImportedDNSSECKey validates an imported DNSSEC private key against active algorithms (D-0059)
// and RSA bit bounds, returning a NewDNSSECKey and the caller-owned secret buffer to clear after commit.
func prepareImportedDNSSECKey(key *dnssec.PrivateKey) (NewDNSSECKey, []byte, error) {
	if key == nil {
		return NewDNSSECKey{}, nil, ErrDNSSECAction
	}
	pub := key.Public()
	alg := pub.Algorithm()
	if !dnssec.SupportedAlgorithm(alg) {
		return NewDNSSECKey{}, nil, fmt.Errorf("%w: %w", ErrDNSSECAction, dnssec.ErrUnsupportedAlgorithm)
	}
	pubData := pub.AppendData(nil)
	parsedPub, err := dnssec.ParsePublicKey(pubData)
	if err != nil {
		return NewDNSSECKey{}, nil, fmt.Errorf("%w: %w", ErrDNSSECAction, err)
	}
	if dnssec.IsRSA(alg) {
		if _, err := dnssec.ValidateKeyParams(alg, parsedPub.KeyBits()); err != nil {
			return NewDNSSECKey{}, nil, fmt.Errorf("%w: %w", ErrDNSSECAction, err)
		}
	}
	secret := key.Secret()
	parsedPriv, err := dnssec.ParsePrivateKeyWithAlgorithm(alg, secret)
	if err != nil {
		clear(secret)
		return NewDNSSECKey{}, nil, fmt.Errorf("%w: %w", ErrDNSSECAction, err)
	}
	defer parsedPriv.Clear()
	if parsedPriv.Public() != parsedPub {
		clear(secret)
		return NewDNSSECKey{}, nil, fmt.Errorf("%w: %w", ErrDNSSECAction, dnssec.ErrPrivateKey)
	}
	return NewDNSSECKey{Algorithm: alg, PublicKey: pubData, Private: Private(secret)}, secret, nil
}

// dnskeyTag returns the RFC 4034 Appendix B key tag of raw DNSKEY RDATA when valid.
func dnskeyTag(raw []byte) (uint16, bool) {
	if pub, err := dnssec.ParsePublicKey(raw); err == nil {
		return pub.Tag(), true
	}
	if len(raw) >= 5 && binary.BigEndian.Uint16(raw[0:2]) == 257 && raw[2] == 3 && raw[3] != 1 {
		var sum uint32
		for i, b := range raw {
			if i%2 == 0 {
				sum += uint32(b) << 8
			} else {
				sum += uint32(b)
			}
		}
		sum += sum >> 16
		return uint16(sum & 0xffff), true
	}
	return 0, false
}

// ChangeDNSSEC takes a step of DNSSEC in a zone. It is an edit like the others, and its errors are the ones of
// Commit. A *ConflictError has the zone, with the index -1, when Base is not the current version; the caller reads
// Store.DNSSEC again. The others are ErrDNSSECState, ErrDNSSECAction, ErrTooManyKeys, ErrKeyTagCollision and ErrNotFound.
func (s *Store) ChangeDNSSEC(ctx context.Context, c DNSSECChange) (Result, error) {
	zone := c.Zone.normalized()
	if _, err := zone.check(); err != nil || zone.Kind != KindZone {
		return Result{}, errors.Join(ErrKind, err)
	}
	if zone.View != "" {
		return Result{}, errors.Join(ErrKind, ErrViewForbiddenType)
	}
	var importedSecret []byte
	defer func() { clear(importedSecret) }()
	return s.edit(ctx, c.Author, c.Source, false, func(e *editor) ([]EditItem, error) {
		if err := s.permitted(ctx, c.Allowed); err != nil {
			return nil, err
		}
		r, err := e.load(zone)
		if err != nil {
			return nil, err
		}
		if !r.exists(zone) {
			return nil, fmt.Errorf("%s: %w", zone, ErrNotFound)
		}
		zd := ParseZoneData(r.value)
		if kind := NormalizeZoneKind(zd.Kind); kind != ZoneKindPrimary &&
			(c.Action == EnableDNSSEC || c.Action == ImportDNSSEC || c.Action == ConfirmDS ||
				c.Action == RollDNSSECKey || c.Action == RollImportDNSSEC || c.Action == SetDenial) {
			return nil, fmt.Errorf("%s: DNSSEC %s is not allowed on %s zone: %w", zone, c.Action, kind, ErrDNSSECState)
		}
		d, err := loadDNSSEC(e.t, zone)
		if err != nil {
			return nil, err
		}
		if c.Base != d.Version {
			return nil, e.zoneConflict(zone)
		}
		if !d.Allows(c.Action) {
			return nil, fmt.Errorf("%s: %s in the state %s, step %q: %w", zone, c.Action, d.State, d.Step, ErrDNSSECState)
		}
		if c.Action == EnableDNSSEC || c.Action == ImportDNSSEC {
			if zd.AutoPTR != nil && zd.AutoPTR.Enabled {
				return nil, fmt.Errorf("%s: %w", zone, ErrAutoPTRWithDNSSEC)
			}
		}
		if c.Action == RollImportDNSSEC && c.DSAlreadyPublished {
			return nil, fmt.Errorf("%s: ds_already_published is not valid for %s: %w", zone, c.Action, ErrDNSSECAction)
		}
		if c.Action == ImportDNSSEC || c.Action == RollImportDNSSEC {
			nk, secret, err := prepareImportedDNSSECKey(c.ImportedKey)
			if err != nil {
				return nil, err
			}
			importedSecret = secret
			c.NewKey = nk
		}
		if c.At.IsZero() {
			c.At = s.now()
		}
		c.At = c.At.UTC().Truncate(time.Millisecond)
		copies := s.copies.Load()
		zcopy := copies.zones[zone] // the zone is there: nobody else writes now
		records := zcopy.zone
		capTTL := c.Action != EnableDNSSEC && c.Action != ImportDNSSEC // zones with DNSSEC already serve at most maxSignedTTL
		scanMaxTTL := func(z *dns.Zone) {
			if z == nil {
				return
			}
			for i := range z.NumNames() {
				for n, j := z.NameAt(i), 0; j < n.NumSets(); j++ {
					ttl := n.TTL(j)
					if capTTL {
						ttl = min(ttl, maxSignedTTL)
					}
					c.ZoneTTL = max(c.ZoneTTL, ttl)
				}
			}
		}
		remZone, remSOA := s.rememberedZoneTTL(zone.Zone)
		considerZone := func(zc *zoneCopy) {
			if zc == nil {
				return
			}
			scanMaxTTL(zc.zone)
			if zc.served != nil && !isWithheldZone(zc.served) {
				servedMax, servedSOA := servedTTLs(zc.served)
				remZone = max(remZone, time.Duration(servedMax)*time.Second)
				remSOA = max(remSOA, time.Duration(servedSOA)*time.Second)
			}
		}
		considerZone(zcopy)
		for k, vc := range copies.zones {
			if k.View != "" && k.Zone == zone.Zone {
				considerZone(vc)
			}
		}
		switch c.Action {
		case EnableDNSSEC, ImportDNSSEC, RollDNSSECKey, RollImportDNSSEC:
			c.ZoneTTL = max(c.ZoneTTL, ceilSeconds(remZone))
		case ConfirmDSRemoved:
			// The DNSKEY records have the TTL of the SOA one (capped when signed).
			c.keyTTL = ceilSeconds(remSOA)
			if records != nil {
				if soa := records.Lookup(zone.Zone, dns.TypeSOA); soa.Kind == dns.Found {
					c.keyTTL = max(c.keyTTL, min(soa.Set.TTL, maxSignedTTL))
				}
			}
		}
		return d.edit(zone, c, e.version.String())
	})
}

// zoneConflict says that something of a zone changed after it was read.
func (e *editor) zoneConflict(zone Key) error {
	found, err := e.store.listItems(e.t, zone.query())
	if err != nil {
		return err
	}
	return &ConflictError{Items: []Conflict{{Index: -1, Key: zone, Current: &found[0]}}}
}

// edit returns what an action that the state allows changes. id is the identifier of a new key.
//
// Which items each action writes is what makes any two simultaneous ones safe: a wish writes the plan, a
// confirmation writes keys, and only FinishDNSSEC deletes.
func (d *DNSSEC) edit(zone Key, c DNSSECChange, id string) (items []EditItem, err error) {
	var unwritten error
	put := func(kind Kind, id string, base Version, value any, private Private) {
		k := zone
		k.Kind, k.ID = kind, id
		item := EditItem{Key: k, Base: base, Private: private}
		if value != nil {
			data, err := json.Marshal(value)
			item.Value.Data, unwritten = data, errors.Join(unwritten, err)
		}
		items = append(items, item)
	}
	plan := func(key string, disable bool) {
		put(KindDNSSEC, dnssecPlan, d.plan, planValue{Key: key, Disable: disable, At: c.At}, nil)
	}
	denial := func() error {
		if c.Denial != DenialNSEC3 && c.Denial != DenialNSEC {
			return ErrDNSSECAction
		}
		put(KindDNSSEC, dnssecDenial, d.denial, denialValue{c.Denial}, nil)
		return nil
	}
	newKeyWithDS := func(fact DSFact) error {
		if c.NewKey.Algorithm == 0 || len(c.NewKey.PublicKey) == 0 || len(c.NewKey.Private) == 0 {
			return ErrDNSSECAction
		}
		if len(d.Keys) >= MaxDNSSECKeys {
			return ErrTooManyKeys
		}
		if newTag, ok := dnskeyTag(c.NewKey.PublicKey); ok {
			for i := range d.Keys {
				if existingTag, ok := dnskeyTag(d.Keys[i].PublicKey); ok && existingTag == newTag {
					return fmt.Errorf("key tag %d: %w", newTag, ErrKeyTagCollision)
				}
			}
		}
		put(KindDNSSECKey, id, Version{}, keyValue{Algorithm: c.NewKey.Algorithm, PublicKey: c.NewKey.PublicKey, Created: c.At, ZoneTTL: c.ZoneTTL, DS: fact},
			c.NewKey.Private)
		plan(id, false)
		return nil
	}
	ds := func(k *DNSSECKey, fact DSFact) {
		var private Private // the one that it has
		if k.PrivateMissing && c.LostPrivate {
			private = Private{}
		}
		put(KindDNSSECKey, k.ID, k.Version, keyValue{Algorithm: k.Algorithm, PublicKey: k.PublicKey, Created: k.Created, ZoneTTL: k.ZoneTTL, DS: fact}, private)
	}
	removed := DSFact{State: DSRemoved, At: c.At, TTL: cmp.Or(c.DSTTL, DefaultDSTTL)}

	awaitingFirst := (d.State == DNSSECAwaitingDS || (d.State == DNSSECDisabling && d.Step == StepRemoveDS)) &&
		!slices.ContainsFunc(d.Keys, func(k DNSSECKey) bool { return !k.never() })

	switch c.Action {
	case EnableDNSSEC:
		c.Denial = cmp.Or(c.Denial, DenialNSEC3)
		if err := newKeyWithDS(DSFact{}); err != nil {
			return nil, err
		}
		err = denial()
	case ImportDNSSEC:
		c.Denial = cmp.Or(c.Denial, DenialNSEC3)
		var initialDS DSFact
		if c.DSAlreadyPublished {
			initialDS = DSFact{State: DSPublished, At: c.At}
		}
		if err := newKeyWithDS(initialDS); err != nil {
			return nil, err
		}
		err = denial()
	case SetDenial:
		err = denial()
	case RollDNSSECKey, RollImportDNSSEC:
		err = newKeyWithDS(DSFact{})
	case DisableDNSSEC:
		plan(d.Keys[0].ID, true)
	case CancelDNSSEC:
		if d.disable {
			plan(d.Keys[0].ID, false)
			break
		}
		others := DNSSEC{Keys: d.Keys[1:]} // without the incoming key
		plan(others.main("").ID, false)
	case ConfirmDS:
		// The DS of every other key was taken out, also the one of a key that nobody confirmed: it may have been
		// there. The one of the zone is written again even if it was there: another server may have said meanwhile
		// that it was taken out.
		var knownTTL uint32
		for i := range d.Keys {
			knownTTL = max(knownTTL, d.Keys[i].DS.TTL)
		}
		for i := range d.Keys {
			if k := &d.Keys[i]; i == 0 {
				ds(k, DSFact{State: DSPublished, At: c.At, TTL: cmp.Or(c.DSTTL, knownTTL)})
			} else if !k.removed() {
				fact := removed
				if k.Role == KeySpare && !awaitingFirst {
					if slices.Contains(c.WithdrawnKeys, k.ID) {
						fact.FromSpare = true
						fact.Withdrawn = true
					} else if slices.Contains(c.FromSpareKeys, k.ID) {
						fact.FromSpare = true
					}
				}
				if (k.PrivateMissing && c.LostPrivate) || k.PrivateLost {
					fact.Withdrawn = true
				}
				ds(k, fact)
			}
		}
	case ConfirmDSRemoved:
		removed.KeyTTL = c.keyTTL
		for i := range d.Keys {
			if k := &d.Keys[i]; !k.removed() {
				fact := removed
				if k.Role == KeySpare && !awaitingFirst {
					if slices.Contains(c.WithdrawnKeys, k.ID) {
						fact.FromSpare = true
						fact.Withdrawn = true
					} else if slices.Contains(c.FromSpareKeys, k.ID) {
						fact.FromSpare = true
					}
				}
				if (k.PrivateMissing && c.LostPrivate) || k.PrivateLost {
					fact.Withdrawn = true
				}
				ds(k, fact)
			}
		}
	case FinishDNSSEC:
		for i := range d.Keys {
			k := &d.Keys[i]
			if d.disable || i > 0 && (k.removed() || d.State == DNSSECActive) && (len(c.DeleteKeys) == 0 || slices.Contains(c.DeleteKeys, k.ID)) {
				put(KindDNSSECKey, k.ID, k.Version, nil, nil)
			}
		}
		if d.disable {
			if !d.plan.IsZero() {
				put(KindDNSSEC, dnssecPlan, d.plan, nil, nil)
			}
			if !d.denial.IsZero() {
				put(KindDNSSEC, dnssecDenial, d.denial, nil, nil)
			}
		}
	}
	return items, errors.Join(err, unwritten)
}
