package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// Limits of a batch (specs/007).
const (
	MaxBatchItems = 1000
	// MaxBatchSize is the largest size of a batch: of the keys, the new values, the private
	// parts and the previous values of all its changes, in the form the database keeps.
	MaxBatchSize = 1 << 20
	// MaxItemSize is the largest size of the value of an item with its private part. An edit of the
	// item has two of them, the new one and the previous one, and always fits a batch.
	MaxItemSize = 511 << 10
	// MaxWireMessageSize is the maximum size of a UTF-8 JSON message on the sync channel (specs/008).
	MaxWireMessageSize = 4 << 20

	// maxSequence is the last number that JSON carries exactly in every language.
	maxSequence = 1<<53 - 1
)

// Reasons why a batch is not valid, for errors.Is on an *InvalidError. The text is for the user
// of the API. The ones of records are in the package dns.
var (
	ErrNoItems      = errors.New("the batch has no items")
	ErrTooManyItems = fmt.Errorf("the batch has more than %d items", MaxBatchItems)
	ErrBatchSize    = errors.New("the batch is larger than 1 MB; split it into smaller ones")
	ErrItemSize     = errors.New("the item is larger than 511 KB")
	ErrRepeated     = errors.New("the same item is twice in the batch")
	ErrKind         = errors.New("unknown kind of item")
	ErrKeyFields    = errors.New("the identifier has a field that this kind of item does not have")
	ErrText         = errors.New("is empty, too long or has characters that are not accepted")
	ErrOperation    = errors.New("this kind of item does not have this operation")
	ErrHeader       = errors.New("the origin, the sequence, the version or the time is not valid")
	ErrValueKind    = errors.New("the value is not of the kind of the item")
	ErrValueKey     = errors.New("the name or the type of the set is not the one of the item")
	ErrData         = errors.New("the value is not a JSON object")
	ErrRecordSize   = errors.New("the data of a record is longer than 65535 bytes")
	ErrPrivate      = errors.New("this kind of item, or of change, has no private part")
	// ErrPrivateMissing is not only of an edit: see Store.Private.
	ErrPrivateMissing = errors.New("the private part of the item has not arrived from the other servers yet; " +
		"wait for it, or give a new one")

	ErrTypeOfServer = errors.New("records of this type are made by the server")
	ErrNotEditable  = errors.New("records of this type cannot be created")
	// ErrZoneNeeds: an edit creates a zone with its SOA and its NS, and never deletes them.
	ErrZoneNeeds = errors.New("a zone needs a SOA and at least one NS at its top")

	ErrOwnerDeleted = errors.New("the zone or the account of the item is deleted in the same batch")
	ErrNoOwner      = errors.New("the zone or the account of the item does not exist")
	ErrNotExist     = errors.New("the item does not exist")
)

// ItemError says what is wrong with one item of a batch.
type ItemError struct {
	Index int // in the list given, from zero; -1 when the error is of the batch as a whole
	Key   Key
	// Field is the field of the item that is wrong: a field of Key in lower case, "value" or
	// "private". It is empty when the error is not of one field.
	Field string
	// Err is one of the reasons above or an error of the package dns, such as *dns.RecordError,
	// or *dns.Problem, maybe wrapped, when the item is only wrong together with others of the zone.
	Err error
}

// The number in the text begins at 1.
func (e *ItemError) Error() string {
	var b strings.Builder
	if e.Index >= 0 {
		fmt.Fprintf(&b, "item %d: ", e.Index+1)
	}
	if e.Field != "" {
		b.WriteString(e.Field + ": ")
	}
	return b.String() + e.Err.Error()
}

// Unwrap returns the reason.
func (e *ItemError) Unwrap() error { return e.Err }

// InvalidError means that a batch was refused, and nothing of it written, because of its content.
// It has every error found, in the order of the items.
type InvalidError struct{ Items []*ItemError }

func (e *InvalidError) Error() string {
	text := "invalid batch: " + e.Items[0].Error()
	if more := len(e.Items) - 1; more > 0 {
		text += fmt.Sprintf(" (and %d more)", more)
	}
	return text
}

// Unwrap returns the errors of the items.
func (e *InvalidError) Unwrap() []error {
	out := make([]error, len(e.Items))
	for i, item := range e.Items {
		out[i] = item
	}
	return out
}

func invalidBatch(err error) error {
	return &InvalidError{Items: []*ItemError{{Index: -1, Err: err}}}
}

// Source is where a batch came from.
type Source string

// Sources of a batch (specs/007).
const (
	SourceWeb       Source = "web"
	SourceAPI       Source = "api"
	SourceMCP       Source = "mcp"
	SourceDNSUpdate Source = "dns-update"
	SourceCLI       Source = "cli"
	// SourceServer is the server by itself, such as at the end of a wait of DNSSEC. There is no Author.
	SourceServer Source = "server"
)

// A later version of the program may send others.
var sourcePattern = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)

func (s Source) known() bool {
	switch s {
	case SourceWeb, SourceAPI, SourceMCP, SourceDNSUpdate, SourceCLI, SourceServer:
		return true
	}
	return false
}

// Op is what a change does to its item.
type Op string

// Operations. Only zones and accounts are created: the other items exist when they have a value.
const (
	// OpPut sets the value of an item. It does not bring back a zone or an account deleted
	// meanwhile in another server, which would come without its other items.
	OpPut Op = "put"
	// OpCreate creates a zone or an account. When two servers do it at the same time, the items
	// of both stay.
	OpCreate Op = "create"
	// OpRecreate creates a zone or an account that was deleted before, and voids everything that
	// belonged to it, also what arrives later from a server that did not know of the deletion.
	OpRecreate Op = "recreate"
	// OpDelete deletes an item. With a zone or an account goes everything that belongs to it.
	OpDelete Op = "delete"
)

// BatchInfo is what a batch has besides its changes.
type BatchInfo struct {
	Origin ServerID // the server where it was made
	Seq    uint64   // its number among the batches of that server, from 1
	// Version is the one of every item of the batch. No other batch has it.
	Version Version
	Author  string // empty with SourceServer
	Source  Source
	Time    time.Time // of the clock of the origin, in UTC, with milliseconds
}

// Change is what a batch does to one item.
type Change struct {
	Key   Key
	Op    Op
	Value Value // zero in OpDelete
	// Created says on which creation of its zone and of its account the origin made the change. In
	// the creation of one of them, and of what comes with it, it is the version of the batch itself.
	Created Creations
	Private Private
	// PrivateOmitted means that the change has a private part that is not in Private. It is never
	// in the history; in the batches of Store.Batches, it is left out when this server no longer has
	// it, because it knows of a newer change, or never had it. It must go on to the other servers:
	// without it, they would take the item for one without a private part.
	PrivateOmitted bool
	// Previous is the value that the item had in the origin, and PreviousVersion the last version
	// that the origin knew of it, also when that one deleted it, or deleted what it belonged to.
	Previous        Value
	PreviousVersion Version
	// Seen is only in the deletion of a zone: the newest version that the origin knew among
	// everything that changed the content of the zone, as in Item.Newest. Whatever content of the zone
	// is newer was lost without the origin knowing of it, and the history says so. It says nothing of
	// the TSIG keys and the permissions, which are not content.
	Seen Version
}

// knew returns the newest creation of a zone, an account, or a record group that the origin of a
// change that voids it (an OpDelete or an OpRecreate) knew, or a later version: it did not know of
// any creation after it.
func (c *Change) knew() Version {
	if c.Op == OpDelete {
		return newer(newer(c.Created.Zone, c.Created.Account), c.Created.Group)
	}
	return c.PreviousVersion
}

// Batch is a group of changes made together: every server has all of them or none.
type Batch struct {
	BatchInfo
	Changes []Change
}

// preparedChange is a change that was checked, with its values as the database keeps them.
type preparedChange struct {
	Change
	index              int
	value, previous    []byte
	meta, previousMeta string
}

// prepare checks a batch, in itself only: every server has to come to the same answer about a
// batch of another one, whatever it holds. In a batch of another server, it refuses only what
// specs/008 lists for conflict resolution: what cannot be read, sizes, repeated items, an invalid identity,
// sequence or version, and unknown kinds and operations. What the batch would leave in a zone or
// an account is no reason, which would keep the servers apart: a set that this version does not
// accept, for instance, has Value.Rejected. For an edit of this server, it is.
func (s *Store) prepare(b Batch, edit bool) ([]preparedChange, error) {
	switch {
	case len(b.Changes) == 0:
		return nil, invalidBatch(ErrNoItems)
	case len(b.Changes) > MaxBatchItems:
		return nil, invalidBatch(ErrTooManyItems)
	case b.Origin == 0 || b.Version.Server != b.Origin || b.Seq == 0 || b.Seq > maxSequence ||
		b.Version.Time > maxVersionTime || b.Time.UnixMilli() < 0 || b.Time.UnixMilli() > maxVersionTime:
		return nil, invalidBatch(ErrHeader)
	case !plainText(b.Author) && (b.Author != "" || b.Source != SourceServer):
		return nil, invalidBatch(fmt.Errorf("author: %w", ErrText))
	case !sourcePattern.MatchString(string(b.Source)):
		return nil, invalidBatch(fmt.Errorf("source: %w", ErrText))
	}

	var errs itemErrors
	out := make([]preparedChange, len(b.Changes))
	ops := make(map[Key]Op, len(b.Changes))
	size := 0
	for i, c := range b.Changes {
		c.Key = c.Key.normalized()
		p := preparedChange{Change: c, index: i}
		if field, err := s.prepareChange(&p, b.Version, edit); err != nil {
			errs.add(p, field, err)
		} else if _, repeated := ops[c.Key]; repeated {
			errs.add(p, "", ErrRepeated)
		}
		ops[c.Key] = c.Op
		size += changeFixedSize + c.Key.Zone.Len() + c.Key.Name.Len() + len(c.Key.Account) + len(c.Key.ID) +
			len(p.value) + len(p.meta) + len(p.Private) + len(p.previous) + len(p.previousMeta)
		out[i] = p
	}
	if size > MaxBatchSize && !errors.Is(errs.err(), ErrItemSize) { // splitting the batch would not help
		return nil, invalidBatch(ErrBatchSize)
	}
	for _, p := range out {
		if !edit {
			if !p.Created.valid(p.Key, p.Op, b.Version, ops) {
				errs.add(p, "", ErrHeader)
			}
			continue
		}
		ownerDeleted := false
		for _, owner := range p.Key.owners() {
			if ops[owner] == OpDelete {
				ownerDeleted = true
				break
			}
		}
		if !ownerDeleted && p.Key.View != "" && ops[ZoneKey(p.Key.Zone)] == OpDelete {
			if p.Key.Kind == KindRRset || p.Key.Kind == KindGenerateRule || (p.Key.Kind == KindZone && p.Op != OpDelete) {
				ownerDeleted = true
			}
		}
		if ownerDeleted {
			errs.add(p, "", ErrOwnerDeleted)
		}
		if p.Key.Kind == KindZone && p.Key.View == "" && p.Op.creates() {
			if !NormalizeZoneKind(ParseZoneData(p.Value.Data).Kind).IsSecondary() {
				top := p.Key
				top.Kind, top.Name = KindRRset, top.Zone
				soa, ns := top, top
				soa.Type, ns.Type = dns.TypeSOA, dns.TypeNS
				if ops[soa] != OpPut || ops[ns] != OpPut {
					errs.add(p, "", ErrZoneNeeds)
				}
			}
		}
	}
	return out, errs.err()
}

func (op Op) creates() bool { return op == OpCreate || op == OpRecreate }

// valid reports whether a server could have made, in a batch with this version and these
// operations, a change of the item k under the creations c: they are older than the batch, unless
// they are in it.
func (c Creations) valid(k Key, op Op, version Version, ops map[Key]Op) bool {
	one := func(has bool, created Version, owner Key) bool {
		switch {
		case !has:
			return created.IsZero()
		case k == owner && op.creates():
			return created == version
		case created == version:
			return ops[owner].creates()
		default:
			return !created.IsZero() && created.Less(version)
		}
	}
	return one(kinds[k.Kind].zone, c.Zone, k.zoneKey()) &&
		one(kinds[k.Kind].account, c.Account, k.accountKey()) &&
		one(kinds[k.Kind].group, c.Group, k.groupKey())
}

// changeFixedSize stands for the fields of a change that are always there.
const changeFixedSize = 96

// prepareChange checks one change, and fills what the database keeps of it.
func (s *Store) prepareChange(p *preparedChange, version Version, edit bool) (field string, err error) {
	if field, err := p.Key.check(); err != nil {
		return field, err
	}
	fields := kinds[p.Key.Kind]
	switch p.Op {
	case OpPut, OpDelete:
	case OpCreate, OpRecreate:
		if !fields.owner {
			return "", ErrOperation
		}
	default:
		return "", ErrOperation
	}
	if (p.Op == OpDelete) != p.Value.IsZero() {
		return "value", ErrOperation
	}
	if (len(p.Private) > 0 || p.PrivateOmitted) && (p.Op == OpDelete || !fields.private) ||
		len(p.Private) > 0 && p.PrivateOmitted {
		return "private", ErrPrivate
	}
	if !p.PreviousVersion.Less(version) || !p.Seen.Less(version) ||
		!p.Seen.IsZero() && (p.Op != OpDelete || (p.Key.Kind != KindZone && p.Key.Kind != KindRecordGroup)) {
		return "", ErrHeader
	}
	if edit && p.Key.View != "" && p.Key.Kind != KindZone && p.Key.Kind != KindRRset && p.Key.Kind != KindGenerateRule {
		return "view", ErrKeyFields
	}
	if edit && p.Op == OpDelete && p.Key.Kind == KindRRset && p.Key.View == "" && p.Key.Name.Equal(p.Key.Zone) &&
		(p.Key.Type == dns.TypeSOA || p.Key.Type == dns.TypeNS) {
		return "", ErrZoneNeeds
	}
	if edit {
		if p.Value, err = s.edited(p.Key, p.Value); err != nil {
			return fieldOf(err), err
		}
	}
	if p.value, err = p.Value.encode(p.Key); err != nil {
		return "value", err
	}
	if p.meta, err = p.Value.encodeMeta(p.Key); err != nil {
		return "value", err
	}
	if len(p.value)+len(p.meta)+len(p.Private) > MaxItemSize {
		return "value", ErrItemSize
	}
	if p.previous, err = p.Previous.encode(p.Key); err != nil {
		return "previous", err
	}
	if p.previousMeta, err = p.Previous.encodeMeta(p.Key); err != nil {
		return "previous", err
	}
	p.Value, err = s.decodeWithMeta(p.Key, p.value, p.meta)
	return "value", err
}

// fieldOf returns the field of an item that is wrong, given why its value is refused.
func fieldOf(err error) string {
	switch {
	case errors.Is(err, ErrTypeOfServer), errors.Is(err, ErrViewForbiddenType),
		errors.Is(err, dns.ErrSOAPlace), errors.Is(err, dns.ErrApexCNAME), errors.Is(err, dns.ErrRRsetType),
		errors.Is(err, dns.ErrGroupTypeForbidden), errors.Is(err, dns.ErrGroupApexNSForbidden):
		return "type"
	case errors.Is(err, dns.ErrGroupOwner):
		return "name"
	default:
		return "value"
	}
}

// itemErrors gathers the errors of a batch.
type itemErrors []*ItemError

func (e *itemErrors) add(p preparedChange, field string, err error) {
	*e = append(*e, &ItemError{Index: p.index, Key: p.Key, Field: field, Err: err})
}

func (e itemErrors) err() error {
	if len(e) == 0 {
		return nil
	}
	slices.SortStableFunc(e, func(a, b *ItemError) int { return a.Index - b.Index })
	return &InvalidError{Items: e}
}

// Wire encoding for the TLS synchronization channel (specs/008).
// Unlike standard encoding/json on Private (which redacts and refuses to unmarshal), these helpers
// intentionally serialize Created, PrivateOmitted and decrypted Private bytes for peer sync over TLS.

type wireKey struct {
	Kind    Kind   `json:"kind"`
	Zone    string `json:"zone,omitempty"`
	View    string `json:"view,omitempty"`
	Name    string `json:"name,omitempty"`
	Type    uint16 `json:"type,omitempty"`
	Account string `json:"account,omitempty"`
	ID      string `json:"id,omitempty"`
}

type wireCreations struct {
	Zone    string `json:"zone,omitempty"`
	Account string `json:"account,omitempty"`
	Group   string `json:"group,omitempty"`
}

type wireRRset struct {
	TTL  uint32          `json:"ttl"`
	Data [][]byte        `json:"data"`
	Meta json.RawMessage `json:"meta,omitempty"`
}

type wireValue struct {
	RRset *wireRRset      `json:"rrset,omitempty"`
	Data  json.RawMessage `json:"data,omitempty"`
}

type wireChange struct {
	Key             wireKey        `json:"key"`
	Op              Op             `json:"op"`
	Value           *wireValue     `json:"value,omitempty"`
	Created         *wireCreations `json:"created,omitempty"`
	Private         []byte         `json:"private,omitempty"`
	PrivateOmitted  bool           `json:"private_omitted,omitempty"`
	Previous        *wireValue     `json:"previous,omitempty"`
	PreviousVersion string         `json:"previous_version,omitempty"`
	Seen            string         `json:"seen,omitempty"`
}

type wireBatch struct {
	Origin  string       `json:"origin"`
	Seq     uint64       `json:"seq"`
	Version string       `json:"version"`
	Author  string       `json:"author,omitempty"`
	Source  Source       `json:"source"`
	Time    int64        `json:"time"`
	Changes []wireChange `json:"changes"`
}

func toWireName(n dns.Name) string {
	if n.IsRoot() {
		return ""
	}
	return n.String()
}

func fromWireName(s string) (dns.Name, error) {
	if s == "" {
		return dns.Name{}, nil
	}
	return dns.ParseName(s)
}

func toWireVersion(v Version) string {
	if v.IsZero() {
		return ""
	}
	return v.String()
}

func fromWireVersion(s string) (Version, error) {
	if s == "" {
		return Version{}, nil
	}
	return ParseVersion(s)
}

func toWireKey(k Key) wireKey {
	return wireKey{
		Kind:    k.Kind,
		Zone:    toWireName(k.Zone),
		View:    k.View,
		Name:    toWireName(k.Name),
		Type:    uint16(k.Type),
		Account: k.Account,
		ID:      k.ID,
	}
}

func fromWireKey(w wireKey) (Key, error) {
	zone, err := fromWireName(w.Zone)
	if err != nil {
		return Key{}, fmt.Errorf("zone: %w", err)
	}
	name, err := fromWireName(w.Name)
	if err != nil {
		return Key{}, fmt.Errorf("name: %w", err)
	}
	return Key{
		Kind:    w.Kind,
		Zone:    zone,
		View:    w.View,
		Name:    name,
		Type:    dns.Type(w.Type),
		Account: w.Account,
		ID:      w.ID,
	}, nil
}

func toWireCreations(c Creations) *wireCreations {
	if c.Zone.IsZero() && c.Account.IsZero() && c.Group.IsZero() {
		return nil
	}
	return &wireCreations{
		Zone:    toWireVersion(c.Zone),
		Account: toWireVersion(c.Account),
		Group:   toWireVersion(c.Group),
	}
}

func fromWireCreations(w *wireCreations) (Creations, error) {
	if w == nil {
		return Creations{}, nil
	}
	z, err := fromWireVersion(w.Zone)
	if err != nil {
		return Creations{}, fmt.Errorf("zone creation: %w", err)
	}
	a, err := fromWireVersion(w.Account)
	if err != nil {
		return Creations{}, fmt.Errorf("account creation: %w", err)
	}
	g, err := fromWireVersion(w.Group)
	if err != nil {
		return Creations{}, fmt.Errorf("group creation: %w", err)
	}
	return Creations{Zone: z, Account: a, Group: g}, nil
}

func toWireValue(v Value) (*wireValue, error) {
	if v.IsZero() {
		return nil, nil
	}
	if v.Data != nil && (v.Raw != nil || v.RRset != nil || (v.Meta != nil && !v.Meta.IsZero())) {
		return nil, ErrValueKind
	}
	if v.Raw != nil {
		meta := v.Raw.Meta
		if len(meta) == 0 && v.Meta != nil && !v.Meta.IsZero() {
			meta = EncodeRRsetMeta(*v.Meta)
		}
		return &wireValue{RRset: &wireRRset{TTL: v.Raw.TTL, Data: v.Raw.Data, Meta: meta}}, nil
	}
	if v.RRset != nil {
		raw := rawOf(v.RRset)
		var meta json.RawMessage
		if v.Meta != nil && !v.Meta.IsZero() {
			meta = EncodeRRsetMeta(*v.Meta)
		}
		return &wireValue{RRset: &wireRRset{TTL: raw.TTL, Data: raw.Data, Meta: meta}}, nil
	}
	return &wireValue{Data: v.Data}, nil
}

func fromWireValue(w *wireValue) (Value, error) {
	if w == nil {
		return Value{}, nil
	}
	if w.RRset != nil && len(w.Data) > 0 {
		return Value{}, ErrValueKind
	}
	if w.RRset != nil {
		raw := &RawRRset{TTL: w.RRset.TTL, Data: w.RRset.Data}
		var metaPtr *RRsetMeta
		if len(w.RRset.Meta) > 0 {
			compacted, err := compactMetaJSON(w.RRset.Meta)
			if err != nil {
				return Value{}, err
			}
			raw.Meta = json.RawMessage(compacted)
			if m := ParseRRsetMeta(raw.Meta); !m.IsZero() {
				metaPtr = &m
			}
		}
		return Value{Raw: raw, Meta: metaPtr}, nil
	}
	if len(w.Data) > 0 {
		return Value{Data: w.Data}, nil
	}
	return Value{}, ErrData
}

func clearBatchPrivate(b *Batch) {
	for i := range b.Changes {
		clear(b.Changes[i].Private)
		b.Changes[i].Private = nil
	}
}

func clearWireBatchPrivate(wb *wireBatch) {
	for i := range wb.Changes {
		clear(wb.Changes[i].Private)
		wb.Changes[i].Private = nil
	}
}

func toWireBatch(b Batch) (wireBatch, error) {
	wb := wireBatch{
		Origin:  b.Origin.String(),
		Seq:     b.Seq,
		Version: toWireVersion(b.Version),
		Author:  b.Author,
		Source:  b.Source,
		Time:    b.Time.Truncate(time.Millisecond).UTC().UnixMilli(),
		Changes: make([]wireChange, len(b.Changes)),
	}
	for i, c := range b.Changes {
		val, err := toWireValue(c.Value)
		if err != nil {
			clearWireBatchPrivate(&wb)
			return wireBatch{}, fmt.Errorf("change %d value: %w", i, err)
		}
		prev, err := toWireValue(c.Previous)
		if err != nil {
			clearWireBatchPrivate(&wb)
			return wireBatch{}, fmt.Errorf("change %d previous: %w", i, err)
		}
		var priv []byte
		if len(c.Private) > 0 {
			priv = bytes.Clone(c.Private.Reveal())
		}
		wb.Changes[i] = wireChange{
			Key:             toWireKey(c.Key),
			Op:              c.Op,
			Value:           val,
			Created:         toWireCreations(c.Created),
			Private:         priv,
			PrivateOmitted:  c.PrivateOmitted,
			Previous:        prev,
			PreviousVersion: toWireVersion(c.PreviousVersion),
			Seen:            toWireVersion(c.Seen),
		}
	}
	return wb, nil
}

func fromWireBatch(wb wireBatch) (Batch, error) {
	origin, err := ParseServerID(wb.Origin)
	if err != nil {
		return Batch{}, fmt.Errorf("origin: %w", err)
	}
	version, err := fromWireVersion(wb.Version)
	if err != nil {
		return Batch{}, fmt.Errorf("version: %w", err)
	}
	b := Batch{
		BatchInfo: BatchInfo{
			Origin:  origin,
			Seq:     wb.Seq,
			Version: version,
			Author:  wb.Author,
			Source:  wb.Source,
			Time:    time.UnixMilli(wb.Time).UTC(),
		},
		Changes: make([]Change, len(wb.Changes)),
	}
	ok := false
	defer func() {
		if !ok {
			clearBatchPrivate(&b)
		}
	}()
	for i, wc := range wb.Changes {
		k, err := fromWireKey(wc.Key)
		if err != nil {
			return Batch{}, fmt.Errorf("change %d key: %w", i, err)
		}
		val, err := fromWireValue(wc.Value)
		if err != nil {
			return Batch{}, fmt.Errorf("change %d value: %w", i, err)
		}
		prev, err := fromWireValue(wc.Previous)
		if err != nil {
			return Batch{}, fmt.Errorf("change %d previous: %w", i, err)
		}
		created, err := fromWireCreations(wc.Created)
		if err != nil {
			return Batch{}, fmt.Errorf("change %d created: %w", i, err)
		}
		prevVer, err := fromWireVersion(wc.PreviousVersion)
		if err != nil {
			return Batch{}, fmt.Errorf("change %d previous_version: %w", i, err)
		}
		seen, err := fromWireVersion(wc.Seen)
		if err != nil {
			return Batch{}, fmt.Errorf("change %d seen: %w", i, err)
		}
		var priv Private
		if len(wc.Private) > 0 {
			priv = Private(bytes.Clone(wc.Private))
		}
		b.Changes[i] = Change{
			Key:             k,
			Op:              wc.Op,
			Value:           val,
			Created:         created,
			Private:         priv,
			PrivateOmitted:  wc.PrivateOmitted,
			Previous:        prev,
			PreviousVersion: prevVer,
			Seen:            seen,
		}
	}
	ok = true
	return b, nil
}

func checkWireJSON(data []byte) error {
	if len(data) > MaxWireMessageSize {
		return fmt.Errorf("wire message exceeds %d bytes: %w", MaxWireMessageSize, ErrBatchSize)
	}
	if !utf8.Valid(data) {
		return fmt.Errorf("wire message is not valid UTF-8: %w", ErrData)
	}
	return nil
}

// MarshalWireBatch encodes a batch as UTF-8 JSON for transmission over the TLS sync channel,
// explicitly including Created, PrivateOmitted and decrypted Private bytes (specs/008).
// Uses SetEscapeHTML(false) so '<', '>' and '&' in DNS names or JSON metadata do not expand 6x
// and push valid <= 1 MiB batches past MaxWireMessageSize (4 MiB).
func MarshalWireBatch(b Batch) ([]byte, error) {
	wb, err := toWireBatch(b)
	if err != nil {
		return nil, err
	}
	defer clearWireBatchPrivate(&wb)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(wb); err != nil {
		clear(buf.Bytes())
		return nil, err
	}
	out := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	if len(out) > MaxWireMessageSize {
		clear(out)
		return nil, fmt.Errorf("wire batch exceeds %d bytes: %w", MaxWireMessageSize, ErrBatchSize)
	}
	return out, nil
}

// UnmarshalWireBatch decodes a batch produced by MarshalWireBatch.
func UnmarshalWireBatch(data []byte) (Batch, error) {
	if err := checkWireJSON(data); err != nil {
		return Batch{}, err
	}
	var wb wireBatch
	defer clearWireBatchPrivate(&wb)
	if err := json.Unmarshal(data, &wb); err != nil {
		return Batch{}, err
	}
	return fromWireBatch(wb)
}
