package store

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// snapshotChunkBudget is the target estimated wire size for each snapshot chunk emitted by
// ExportSnapshot, kept well below MaxWireMessageSize (4 MB, specs/008).
const snapshotChunkBudget = 1 << 20

// SnapshotChunk is one piece of a full copy of the store (specs/008).
// A complete snapshot is a contiguous sequence numbered from 0: the first chunk has Start set
// (carrying Clock and Received) and the last chunk has End set.
type SnapshotChunk struct {
	Seq   int
	Start bool
	End   bool

	// Clock is the last version seen by the sender (only set when Start is true).
	Clock Version
	// Received is the summary of batches received per origin (only set when Start is true).
	Received map[ServerID]uint64

	Items              []SnapshotItem
	RRsets             []SnapshotRRset
	GroupRRsets        []SnapshotGroupRRset
	Reserve            []SnapshotReserve
	Dropped            []SnapshotDroppedRRset
	DroppedGroupRRsets []SnapshotDroppedGroupRRset
	Batches            []Batch
}

// SnapshotItem is a row of the item table in a snapshot, including tombstones and owner metadata.
type SnapshotItem struct {
	Key            Key
	Version        Version
	Value          Value
	Private        Private
	PrivateMissing bool
	Created        Creations
	Floor          Version // owners (zone, account) only
	OwnerCreated   Version // owners (zone, account) only
	Newest         Version // zones only
}

// SnapshotRRset is a row of the rrset table in a snapshot, including tombstones.
type SnapshotRRset struct {
	Key     Key
	Version Version
	Value   Value
	Created Version
}

// SnapshotGroupRRset is a row of the group_rrset table in a snapshot, including tombstones (specs/021).
type SnapshotGroupRRset struct {
	Key     Key
	Version Version
	Value   Value
	Created Version
}

// SnapshotReserve is a row of the reserve table in a snapshot (specs/007, 008).
type SnapshotReserve struct {
	Key            Key
	Version        Version
	Value          Value
	Private        Private
	PrivateMissing bool
	Created        Creations
}

// SnapshotDroppedRRset is a row of the dropped_rrset table in a snapshot.
type SnapshotDroppedRRset struct {
	Key     Key
	Version Version
	Value   Value
	Created Version
	Dropped Version
}

// SnapshotDroppedGroupRRset is a row of the dropped_group_rrset table in a snapshot (specs/021).
type SnapshotDroppedGroupRRset struct {
	Key     Key
	Version Version
	Value   Value
	Created Version
	Dropped Version
}

// Wire structs for explicit TLS snapshot serialization (specs/008).

type wireSnapshotItem struct {
	Key            wireKey        `json:"key"`
	Version        string         `json:"version,omitempty"`
	Value          *wireValue     `json:"value,omitempty"`
	Private        []byte         `json:"private,omitempty"`
	PrivateMissing bool           `json:"private_missing,omitempty"`
	Created        *wireCreations `json:"created,omitempty"`
	Floor          string         `json:"floor,omitempty"`
	OwnerCreated   string         `json:"owner_created,omitempty"`
	Newest         string         `json:"newest,omitempty"`
}

type wireSnapshotRRset struct {
	Key     wireKey    `json:"key"`
	Version string     `json:"version"`
	Value   *wireValue `json:"value,omitempty"`
	Created string     `json:"created,omitempty"`
}

type wireSnapshotReserve struct {
	Key            wireKey        `json:"key"`
	Version        string         `json:"version"`
	Value          *wireValue     `json:"value,omitempty"`
	Private        []byte         `json:"private,omitempty"`
	PrivateMissing bool           `json:"private_missing,omitempty"`
	Created        *wireCreations `json:"created,omitempty"`
}

type wireSnapshotDropped struct {
	Key     wireKey    `json:"key"`
	Version string     `json:"version"`
	Value   *wireValue `json:"value"`
	Created string     `json:"created,omitempty"`
	Dropped string     `json:"dropped"`
}

type wireSnapshotChunk struct {
	Seq                int                   `json:"seq"`
	Start              bool                  `json:"start,omitempty"`
	End                bool                  `json:"end,omitempty"`
	Clock              string                `json:"clock,omitempty"`
	Received           map[string]uint64     `json:"received,omitempty"`
	Items              []wireSnapshotItem    `json:"items,omitempty"`
	RRsets             []wireSnapshotRRset   `json:"rrsets,omitempty"`
	GroupRRsets        []wireSnapshotRRset   `json:"group_rrsets,omitempty"`
	Reserve            []wireSnapshotReserve `json:"reserve,omitempty"`
	Dropped            []wireSnapshotDropped `json:"dropped,omitempty"`
	DroppedGroupRRsets []wireSnapshotDropped `json:"dropped_group_rrsets,omitempty"`
	Batches            []wireBatch           `json:"batches,omitempty"`
}

// ClearSnapshotChunk wipes decrypted Private buffers inside c in place (D-0064).
func ClearSnapshotChunk(c *SnapshotChunk) {
	if c == nil {
		return
	}
	clearSnapshotChunkPrivate(c)
}

func clearSnapshotChunkPrivate(c *SnapshotChunk) {
	for i := range c.Items {
		clear(c.Items[i].Private)
		c.Items[i].Private = nil
	}
	for i := range c.Reserve {
		clear(c.Reserve[i].Private)
		c.Reserve[i].Private = nil
	}
	for i := range c.Batches {
		clearBatchPrivate(&c.Batches[i])
	}
}

func clearWireSnapshotPrivate(wc *wireSnapshotChunk) {
	for i := range wc.Items {
		clear(wc.Items[i].Private)
		wc.Items[i].Private = nil
	}
	for i := range wc.Reserve {
		clear(wc.Reserve[i].Private)
		wc.Reserve[i].Private = nil
	}
	for i := range wc.Batches {
		clearWireBatchPrivate(&wc.Batches[i])
	}
}

// MarshalWireSnapshot encodes a snapshot chunk as UTF-8 JSON for transmission over the TLS sync
// channel, explicitly carrying Created, PrivateMissing and decrypted Private bytes (specs/008).
func MarshalWireSnapshot(c SnapshotChunk) ([]byte, error) {
	wc := wireSnapshotChunk{
		Seq:   c.Seq,
		Start: c.Start,
		End:   c.End,
		Clock: toWireVersion(c.Clock),
	}
	defer clearWireSnapshotPrivate(&wc)
	if len(c.Received) > 0 {
		wc.Received = make(map[string]uint64, len(c.Received))
		for id, seq := range c.Received {
			wc.Received[id.String()] = seq
		}
	}
	if len(c.Items) > 0 {
		wc.Items = make([]wireSnapshotItem, len(c.Items))
		for i, item := range c.Items {
			val, err := toWireValue(item.Value)
			if err != nil {
				return nil, fmt.Errorf("snapshot item %d: %w", i, err)
			}
			var priv []byte
			if len(item.Private) > 0 {
				priv = bytes.Clone(item.Private.Reveal())
			}
			wc.Items[i] = wireSnapshotItem{
				Key:            toWireKey(item.Key),
				Version:        toWireVersion(item.Version),
				Value:          val,
				Private:        priv,
				PrivateMissing: item.PrivateMissing,
				Created:        toWireCreations(item.Created),
				Floor:          toWireVersion(item.Floor),
				OwnerCreated:   toWireVersion(item.OwnerCreated),
				Newest:         toWireVersion(item.Newest),
			}
		}
	}
	if len(c.RRsets) > 0 {
		wc.RRsets = make([]wireSnapshotRRset, len(c.RRsets))
		for i, set := range c.RRsets {
			val, err := toWireValue(set.Value)
			if err != nil {
				return nil, fmt.Errorf("snapshot rrset %d: %w", i, err)
			}
			wc.RRsets[i] = wireSnapshotRRset{
				Key:     toWireKey(set.Key),
				Version: toWireVersion(set.Version),
				Value:   val,
				Created: toWireVersion(set.Created),
			}
		}
	}
	if len(c.GroupRRsets) > 0 {
		wc.GroupRRsets = make([]wireSnapshotRRset, len(c.GroupRRsets))
		for i, set := range c.GroupRRsets {
			val, err := toWireValue(set.Value)
			if err != nil {
				return nil, fmt.Errorf("snapshot group rrset %d: %w", i, err)
			}
			wc.GroupRRsets[i] = wireSnapshotRRset{
				Key:     toWireKey(set.Key),
				Version: toWireVersion(set.Version),
				Value:   val,
				Created: toWireVersion(set.Created),
			}
		}
	}
	if len(c.Reserve) > 0 {
		wc.Reserve = make([]wireSnapshotReserve, len(c.Reserve))
		for i, res := range c.Reserve {
			val, err := toWireValue(res.Value)
			if err != nil {
				return nil, fmt.Errorf("snapshot reserve %d: %w", i, err)
			}
			var priv []byte
			if len(res.Private) > 0 {
				priv = bytes.Clone(res.Private.Reveal())
			}
			wc.Reserve[i] = wireSnapshotReserve{
				Key:            toWireKey(res.Key),
				Version:        toWireVersion(res.Version),
				Value:          val,
				Private:        priv,
				PrivateMissing: res.PrivateMissing,
				Created:        toWireCreations(res.Created),
			}
		}
	}
	if len(c.Dropped) > 0 {
		wc.Dropped = make([]wireSnapshotDropped, len(c.Dropped))
		for i, d := range c.Dropped {
			val, err := toWireValue(d.Value)
			if err != nil {
				return nil, fmt.Errorf("snapshot dropped %d: %w", i, err)
			}
			wc.Dropped[i] = wireSnapshotDropped{
				Key:     toWireKey(d.Key),
				Version: toWireVersion(d.Version),
				Value:   val,
				Created: toWireVersion(d.Created),
				Dropped: toWireVersion(d.Dropped),
			}
		}
	}
	if len(c.DroppedGroupRRsets) > 0 {
		wc.DroppedGroupRRsets = make([]wireSnapshotDropped, len(c.DroppedGroupRRsets))
		for i, d := range c.DroppedGroupRRsets {
			val, err := toWireValue(d.Value)
			if err != nil {
				return nil, fmt.Errorf("snapshot dropped group rrset %d: %w", i, err)
			}
			wc.DroppedGroupRRsets[i] = wireSnapshotDropped{
				Key:     toWireKey(d.Key),
				Version: toWireVersion(d.Version),
				Value:   val,
				Created: toWireVersion(d.Created),
				Dropped: toWireVersion(d.Dropped),
			}
		}
	}
	if len(c.Batches) > 0 {
		wc.Batches = make([]wireBatch, len(c.Batches))
		for i, b := range c.Batches {
			wb, err := toWireBatch(b)
			if err != nil {
				return nil, fmt.Errorf("snapshot batch %d: %w", i, err)
			}
			wc.Batches[i] = wb
		}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(wc); err != nil {
		return nil, err
	}
	out := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	if len(out) > MaxWireMessageSize {
		clear(out)
		return nil, fmt.Errorf("wire snapshot chunk exceeds %d bytes: %w", MaxWireMessageSize, ErrBatchSize)
	}
	return out, nil
}

// UnmarshalWireSnapshot decodes a snapshot chunk produced by MarshalWireSnapshot.
func UnmarshalWireSnapshot(data []byte) (SnapshotChunk, error) {
	if err := checkWireJSON(data); err != nil {
		return SnapshotChunk{}, err
	}
	var wc wireSnapshotChunk
	defer clearWireSnapshotPrivate(&wc)
	if err := json.Unmarshal(data, &wc); err != nil {
		return SnapshotChunk{}, err
	}
	clock, err := fromWireVersion(wc.Clock)
	if err != nil {
		return SnapshotChunk{}, fmt.Errorf("clock: %w", err)
	}
	out := SnapshotChunk{
		Seq:   wc.Seq,
		Start: wc.Start,
		End:   wc.End,
		Clock: clock,
	}
	ok := false
	defer func() {
		if !ok {
			clearSnapshotChunkPrivate(&out)
		}
	}()
	if len(wc.Received) > 0 {
		out.Received = make(map[ServerID]uint64, len(wc.Received))
		for k, seq := range wc.Received {
			id, err := ParseServerID(k)
			if err != nil {
				return SnapshotChunk{}, fmt.Errorf("received server %q: %w", k, err)
			}
			out.Received[id] = seq
		}
	}
	if len(wc.Items) > 0 {
		out.Items = make([]SnapshotItem, len(wc.Items))
		for i, wi := range wc.Items {
			k, err := fromWireKey(wi.Key)
			if err != nil {
				return SnapshotChunk{}, fmt.Errorf("item %d key: %w", i, err)
			}
			ver, err := fromWireVersion(wi.Version)
			if err != nil {
				return SnapshotChunk{}, fmt.Errorf("item %d version: %w", i, err)
			}
			val, err := fromWireValue(wi.Value)
			if err != nil {
				return SnapshotChunk{}, fmt.Errorf("item %d value: %w", i, err)
			}
			created, err := fromWireCreations(wi.Created)
			if err != nil {
				return SnapshotChunk{}, fmt.Errorf("item %d created: %w", i, err)
			}
			floor, err := fromWireVersion(wi.Floor)
			if err != nil {
				return SnapshotChunk{}, fmt.Errorf("item %d floor: %w", i, err)
			}
			ownerCreated, err := fromWireVersion(wi.OwnerCreated)
			if err != nil {
				return SnapshotChunk{}, fmt.Errorf("item %d owner_created: %w", i, err)
			}
			newest, err := fromWireVersion(wi.Newest)
			if err != nil {
				return SnapshotChunk{}, fmt.Errorf("item %d newest: %w", i, err)
			}
			var priv Private
			if len(wi.Private) > 0 {
				priv = Private(bytes.Clone(wi.Private))
			}
			out.Items[i] = SnapshotItem{
				Key:            k,
				Version:        ver,
				Value:          val,
				Private:        priv,
				PrivateMissing: wi.PrivateMissing,
				Created:        created,
				Floor:          floor,
				OwnerCreated:   ownerCreated,
				Newest:         newest,
			}
		}
	}
	if len(wc.RRsets) > 0 {
		out.RRsets = make([]SnapshotRRset, len(wc.RRsets))
		for i, wr := range wc.RRsets {
			k, err := fromWireKey(wr.Key)
			if err != nil {
				return SnapshotChunk{}, fmt.Errorf("rrset %d key: %w", i, err)
			}
			ver, err := fromWireVersion(wr.Version)
			if err != nil {
				return SnapshotChunk{}, fmt.Errorf("rrset %d version: %w", i, err)
			}
			val, err := fromWireValue(wr.Value)
			if err != nil {
				return SnapshotChunk{}, fmt.Errorf("rrset %d value: %w", i, err)
			}
			created, err := fromWireVersion(wr.Created)
			if err != nil {
				return SnapshotChunk{}, fmt.Errorf("rrset %d created: %w", i, err)
			}
			out.RRsets[i] = SnapshotRRset{
				Key:     k,
				Version: ver,
				Value:   val,
				Created: created,
			}
		}
		wc.RRsets = nil
	}
	if len(wc.GroupRRsets) > 0 {
		out.GroupRRsets = make([]SnapshotGroupRRset, len(wc.GroupRRsets))
		for i, wr := range wc.GroupRRsets {
			k, err := fromWireKey(wr.Key)
			if err != nil {
				return SnapshotChunk{}, fmt.Errorf("group rrset %d key: %w", i, err)
			}
			ver, err := fromWireVersion(wr.Version)
			if err != nil {
				return SnapshotChunk{}, fmt.Errorf("group rrset %d version: %w", i, err)
			}
			val, err := fromWireValue(wr.Value)
			if err != nil {
				return SnapshotChunk{}, fmt.Errorf("group rrset %d value: %w", i, err)
			}
			created, err := fromWireVersion(wr.Created)
			if err != nil {
				return SnapshotChunk{}, fmt.Errorf("group rrset %d created: %w", i, err)
			}
			out.GroupRRsets[i] = SnapshotGroupRRset{
				Key:     k,
				Version: ver,
				Value:   val,
				Created: created,
			}
		}
		wc.GroupRRsets = nil
	}
	if len(wc.Reserve) > 0 {
		out.Reserve = make([]SnapshotReserve, len(wc.Reserve))
		for i, wr := range wc.Reserve {
			k, err := fromWireKey(wr.Key)
			if err != nil {
				return SnapshotChunk{}, fmt.Errorf("reserve %d key: %w", i, err)
			}
			ver, err := fromWireVersion(wr.Version)
			if err != nil {
				return SnapshotChunk{}, fmt.Errorf("reserve %d version: %w", i, err)
			}
			val, err := fromWireValue(wr.Value)
			if err != nil {
				return SnapshotChunk{}, fmt.Errorf("reserve %d value: %w", i, err)
			}
			created, err := fromWireCreations(wr.Created)
			if err != nil {
				return SnapshotChunk{}, fmt.Errorf("reserve %d created: %w", i, err)
			}
			var priv Private
			if len(wr.Private) > 0 {
				priv = Private(bytes.Clone(wr.Private))
			}
			out.Reserve[i] = SnapshotReserve{
				Key:            k,
				Version:        ver,
				Value:          val,
				Private:        priv,
				PrivateMissing: wr.PrivateMissing,
				Created:        created,
			}
		}
	}
	if len(wc.Dropped) > 0 {
		out.Dropped = make([]SnapshotDroppedRRset, len(wc.Dropped))
		for i, wd := range wc.Dropped {
			k, err := fromWireKey(wd.Key)
			if err != nil {
				return SnapshotChunk{}, fmt.Errorf("dropped %d key: %w", i, err)
			}
			ver, err := fromWireVersion(wd.Version)
			if err != nil {
				return SnapshotChunk{}, fmt.Errorf("dropped %d version: %w", i, err)
			}
			val, err := fromWireValue(wd.Value)
			if err != nil {
				return SnapshotChunk{}, fmt.Errorf("dropped %d value: %w", i, err)
			}
			created, err := fromWireVersion(wd.Created)
			if err != nil {
				return SnapshotChunk{}, fmt.Errorf("dropped %d created: %w", i, err)
			}
			dropped, err := fromWireVersion(wd.Dropped)
			if err != nil {
				return SnapshotChunk{}, fmt.Errorf("dropped %d dropped: %w", i, err)
			}
			out.Dropped[i] = SnapshotDroppedRRset{
				Key:     k,
				Version: ver,
				Value:   val,
				Created: created,
				Dropped: dropped,
			}
		}
		wc.Dropped = nil
	}
	if len(wc.DroppedGroupRRsets) > 0 {
		out.DroppedGroupRRsets = make([]SnapshotDroppedGroupRRset, len(wc.DroppedGroupRRsets))
		for i, wd := range wc.DroppedGroupRRsets {
			k, err := fromWireKey(wd.Key)
			if err != nil {
				return SnapshotChunk{}, fmt.Errorf("dropped group rrset %d key: %w", i, err)
			}
			ver, err := fromWireVersion(wd.Version)
			if err != nil {
				return SnapshotChunk{}, fmt.Errorf("dropped group rrset %d version: %w", i, err)
			}
			val, err := fromWireValue(wd.Value)
			if err != nil {
				return SnapshotChunk{}, fmt.Errorf("dropped group rrset %d value: %w", i, err)
			}
			created, err := fromWireVersion(wd.Created)
			if err != nil {
				return SnapshotChunk{}, fmt.Errorf("dropped group rrset %d created: %w", i, err)
			}
			dropped, err := fromWireVersion(wd.Dropped)
			if err != nil {
				return SnapshotChunk{}, fmt.Errorf("dropped group rrset %d dropped: %w", i, err)
			}
			out.DroppedGroupRRsets[i] = SnapshotDroppedGroupRRset{
				Key:     k,
				Version: ver,
				Value:   val,
				Created: created,
				Dropped: dropped,
			}
		}
		wc.DroppedGroupRRsets = nil
	}
	if len(wc.Batches) > 0 {
		out.Batches = make([]Batch, len(wc.Batches))
		for i, wb := range wc.Batches {
			b, err := fromWireBatch(wb)
			if err != nil {
				return SnapshotChunk{}, fmt.Errorf("batch %d: %w", i, err)
			}
			out.Batches[i] = b
		}
	}
	ok = true
	return out, nil
}

func incompatibleKindsForProtocol(maxProtoVersion int) []Kind {
	if maxProtoVersion <= 0 {
		return nil
	}
	var out []Kind
	for k := range kinds {
		if KindMinProtocolVersion(k) > maxProtoVersion {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

// ProtocolSnapshotResult reports filtering metadata computed inside the same read transaction
// as ExportSnapshotForProtocolWithClocks (specs/008, specs/022, D-0034, D-0070).
type ProtocolSnapshotResult struct {
	// Omitted is true when at least one item, reserve, or batch was withheld because it
	// requires a protocol version newer than maxProtoVersion.
	Omitted bool
	// Clocks maps each origin ServerID to the newest protocol-compatible Version present in the
	// store at the snapshot read point (matching Store.ProtocolClocks for maxProtoVersion).
	Clocks map[ServerID]Version
}

// ProtocolClocks returns, for each origin ServerID, the newest Version present across
// synchronized tables whose kind is supported by maxProtoVersion (specs/008, specs/022, D-0034, D-0070).
// When maxProtoVersion <= 0, all kinds are included.
func (s *Store) ProtocolClocks(ctx context.Context, maxProtoVersion int) (map[ServerID]Version, error) {
	incompatKinds := incompatibleKindsForProtocol(maxProtoVersion)
	var clocks map[ServerID]Version
	err := s.view(ctx, func(t *txn) error {
		var err error
		clocks, err = protocolClocksInTxn(t, incompatKinds)
		return err
	})
	return clocks, err
}

func protocolClocksInTxn(t *txn, incompatKinds []Kind) (map[ServerID]Version, error) {
	clocks := map[ServerID]Version{}
	mergeQuery := func(query string, args []any) error {
		return t.each(query, args, func(scan func(...any) error) error {
			var v Version
			if err := scan(&v); err != nil {
				return dbError("protocol clocks", err)
			}
			if v.Server != 0 && clocks[v.Server].Less(v) {
				clocks[v.Server] = v
			}
			return nil
		})
	}

	var kindWhere string
	var kindArgs []any
	if len(incompatKinds) > 0 {
		placeholders := "?" + strings.Repeat(", ?", len(incompatKinds)-1)
		kindWhere = "kind NOT IN (" + placeholders + ") AND "
		kindArgs = make([]any, len(incompatKinds))
		for i, k := range incompatKinds {
			kindArgs[i] = string(k)
		}
	}

	cols := []string{"version", "floor", "created", "newest"}
	if len(incompatKinds) > 0 {
		// Exclude item.newest when filtering out higher-protocol kinds: content-bearing newer
		// kinds (such as KindGenerateRule, proto 4) advance KindZone.newest without producing any
		// compatible state for older peers, which would otherwise trigger redundant snapshots.
		cols = []string{"version", "floor", "created"}
	}
	for _, col := range cols {
		q := "SELECT max(" + col + ") FROM item WHERE " + kindWhere + col + " <> zeroblob(16) GROUP BY substr(" + col + ", 9, 8)"
		if err := mergeQuery(q, kindArgs); err != nil {
			return nil, err
		}
	}
	if err := mergeQuery("SELECT max(version) FROM reserve WHERE "+kindWhere+"version <> zeroblob(16) GROUP BY substr(version, 9, 8)", kindArgs); err != nil {
		return nil, err
	}
	for _, tc := range []struct{ table, col string }{
		{"rrset", "version"},
		{"group_rrset", "version"},
		{"dropped_rrset", "dropped"},
		{"dropped_rrset", "version"},
		{"dropped_group_rrset", "dropped"},
		{"dropped_group_rrset", "version"},
	} {
		q := "SELECT max(" + tc.col + ") FROM " + tc.table + " WHERE " + tc.col + " <> zeroblob(16) GROUP BY substr(" + tc.col + ", 9, 8)"
		if err := mergeQuery(q, nil); err != nil {
			return nil, err
		}
	}
	return clocks, nil
}

// ExportSnapshot streams a consistent snapshot of the entire synchronized store state in chunks
// bounded well below MaxWireMessageSize (4 MB). It runs inside a single read transaction so all
// chunks reflect the exact same point in time while never blocking concurrent writes.
func (s *Store) ExportSnapshot(ctx context.Context, emit func(SnapshotChunk) error) error {
	_, err := s.exportSnapshot(ctx, 0, false, emit)
	return err
}

// ExportSnapshotForProtocol streams a consistent snapshot filtered to items, reserves, and
// history batches understood by peers speaking maxProtoVersion (specs/008, specs/022, D-0034, D-0070).
// When maxProtoVersion <= 0, all items and batches are exported without filtering.
// Legacy KindPermission rows (including deletion tombstones) are always preserved so older peers
// fail closed when permissions are migrated to KindScopedPermission. It returns omitted=true when
// at least one item, reserve, or batch was withheld because it requires a newer protocol version.
func (s *Store) ExportSnapshotForProtocol(ctx context.Context, maxProtoVersion int, emit func(SnapshotChunk) error) (omitted bool, err error) {
	res, err := s.exportSnapshot(ctx, maxProtoVersion, false, emit)
	return res.Omitted, err
}

// ExportSnapshotForProtocolWithClocks behaves like ExportSnapshotForProtocol and additionally
// computes per-origin protocol-compatible clocks inside the exact same read transaction, so sync
// peers can deliver newer compatible state behind withheld higher-protocol batches without
// head-of-line blocking or snapshot resend loops (specs/008, specs/022, D-0034, D-0070).
func (s *Store) ExportSnapshotForProtocolWithClocks(ctx context.Context, maxProtoVersion int, emit func(SnapshotChunk) error) (ProtocolSnapshotResult, error) {
	return s.exportSnapshot(ctx, maxProtoVersion, true, emit)
}

func (s *Store) exportSnapshot(ctx context.Context, maxProtoVersion int, wantClocks bool, emit func(SnapshotChunk) error) (out ProtocolSnapshotResult, err error) {
	if emit == nil {
		return ProtocolSnapshotResult{}, fmt.Errorf("%w: emit callback is nil", ErrSnapshot)
	}
	budget := s.snapshotBudget
	if budget <= 0 {
		budget = snapshotChunkBudget
	}
	incompatKinds := incompatibleKindsForProtocol(maxProtoVersion)
	kindAllowed := func(k Kind) bool {
		return len(incompatKinds) == 0 || KindMinProtocolVersion(k) <= maxProtoVersion
	}
	err = s.view(ctx, func(t *txn) error {
		var clock Version
		if _, err := t.get("SELECT last FROM clock", nil, &clock); err != nil {
			return err
		}
		rec, err := received(t)
		if err != nil {
			return err
		}
		if wantClocks {
			clocks, err := protocolClocksInTxn(t, incompatKinds)
			if err != nil {
				return err
			}
			out.Clocks = clocks
		}

		// When exporting for an older protocol version, cap Received[origin] below the first
		// incompatible batch sequence — or 0 if ANY incompatible item/reserve's specific batch
		// version is no longer present in batch (including partial retention pruning!) — so the
		// peer automatically receives all withheld state via replay or full snapshot once upgraded.
		var incompatMinSeq map[ServerID]uint64
		var prunedIncompatOrigin map[ServerID]bool
		if len(incompatKinds) > 0 {
			incompatMinSeq = map[ServerID]uint64{}
			prunedIncompatOrigin = map[ServerID]bool{}
			presentIncompatBatches := map[Version]struct{}{}
			placeholders := "?" + strings.Repeat(", ?", len(incompatKinds)-1)
			kindArgs := make([]any, len(incompatKinds))
			for i, k := range incompatKinds {
				kindArgs[i] = string(k)
			}
			if err := t.each(
				`SELECT b.origin, b.seq, b.version FROM batch AS b
				 WHERE EXISTS (SELECT 1 FROM change AS c WHERE c.version = b.version AND c.kind IN (`+placeholders+`))`,
				kindArgs,
				func(scan func(...any) error) error {
					var orig ServerID
					var seq uint64
					var ver Version
					if err := scan(&orig, &seq, &ver); err != nil {
						return dbError("export incompatible batches", err)
					}
					presentIncompatBatches[ver] = struct{}{}
					out.Omitted = true
					if cur, ok := incompatMinSeq[orig]; !ok || seq < cur {
						incompatMinSeq[orig] = seq
					}
					return nil
				},
			); err != nil {
				return err
			}
			for orig, minSeq := range incompatMinSeq {
				if rec[orig] >= minSeq && minSeq > 0 {
					rec[orig] = minSeq - 1
				}
			}
			bothArgs := append(slices.Clone(kindArgs), kindArgs...)
			if err := t.each(
				`SELECT version FROM item WHERE kind IN (`+placeholders+`)
				 UNION ALL
				 SELECT version FROM reserve WHERE kind IN (`+placeholders+`)`,
				bothArgs,
				func(scan func(...any) error) error {
					var v Version
					if err := scan(&v); err != nil {
						return dbError("export incompatible items", err)
					}
					out.Omitted = true
					if v.Server != 0 {
						if _, inBatch := presentIncompatBatches[v]; !inBatch {
							prunedIncompatOrigin[v.Server] = true
							if rec[v.Server] > 0 {
								rec[v.Server] = 0
							}
						}
					}
					return nil
				},
			); err != nil {
				return err
			}
		}

		seq := 0
		pending := SnapshotChunk{
			Seq:      0,
			Start:    true,
			Clock:    clock,
			Received: rec,
		}
		size := 128 + len(rec)*40
		hasData := false
		flushedFinal := false
		defer func() {
			if !flushedFinal {
				clearSnapshotChunkPrivate(&pending)
			}
		}()

		flush := func(end bool) error {
			chunk := pending
			chunk.End = end
			back := s.outOfTurn()
			err := emit(chunk)
			back()
			if err != nil {
				return err
			}
			if !end {
				seq++
				pending = SnapshotChunk{Seq: seq}
				size = 64
				hasData = false
			}
			return nil
		}
		makeRoom := func(est int) error {
			if hasData && size+est > budget {
				if err := flush(false); err != nil {
					return err
				}
			}
			size += est
			hasData = true
			return nil
		}

		// Collect default-zone floors so ExportSnapshot never emits orphan named-view rows
		// whose creation precedes their default zone's floor.
		defFloors := map[dns.Name]Version{}
		err = t.each("SELECT zone, floor FROM item WHERE kind = 'zone' AND view = '' AND account = '' AND id = '' AND floor <> zeroblob(16)",
			nil, func(scan func(...any) error) error {
				var z dns.Name
				var f Version
				if err := scan(nameColumn{&z}, &f); err != nil {
					return dbError("export zone floors", err)
				}
				defFloors[z] = f
				return nil
			})
		if err != nil {
			return err
		}

		// 1. Items (live, tombstones, and owner metadata).
		err = t.each(`SELECT kind, zone, view, account, id, version, value, private, private_missing,
			zone_created, account_created, floor, created, newest
			FROM item ORDER BY kind, zone, view, account, id`, nil, func(scan func(...any) error) error {
			var it SnapshotItem
			var val, sealed []byte
			if err := scan(&it.Key.Kind, nameColumn{&it.Key.Zone}, &it.Key.View, &it.Key.Account, &it.Key.ID,
				&it.Version, &val, &sealed, &it.PrivateMissing,
				&it.Created.Zone, &it.Created.Account, &it.Floor, &it.OwnerCreated, &it.Newest); err != nil {
				return dbError("export item", err)
			}
			if !kindAllowed(it.Key.Kind) {
				out.Omitted = true
				return nil
			}
			if kinds[it.Key.Kind].group {
				it.Created.Group, it.Created.Zone = it.Created.Zone, Version{}
			}
			if it.Key.View != "" {
				if df := defFloors[it.Key.Zone]; !df.IsZero() {
					if it.Key.Kind == KindZone {
						if !it.OwnerCreated.IsZero() && it.OwnerCreated.Less(df) {
							it.OwnerCreated = Version{}
						}
						if !it.Version.IsZero() && it.Created.Zone.Less(df) {
							it.Version = Version{}
							it.Created = Creations{}
							val = nil
							sealed = nil
							it.PrivateMissing = false
						}
						if it.Version.IsZero() && it.Floor.IsZero() && it.OwnerCreated.IsZero() && it.Newest.IsZero() {
							return nil
						}
					} else if it.Created.Zone.Less(df) {
						return nil
					}
				}
			}
			if val != nil {
				it.Value = Value{Data: bytes.Clone(val)}
			}
			if sealed != nil {
				plain, err := s.txnKeys(t).open(it.Key.privateRef(), sealed)
				if err != nil {
					return err
				}
				it.Private = Private(plain)
			}
			est := estimateKeyBytes(it.Key) + 320 + estimateValueBytes(it.Value) + base64Bytes(len(it.Private))
			if err := makeRoom(est); err != nil {
				clear(it.Private)
				return err
			}
			pending.Items = append(pending.Items, it)
			return nil
		})
		if err != nil {
			return err
		}

		// 2. RRsets (live and tombstones).
		err = t.each(`SELECT zone, view, name, type, version, value, meta, zone_created
			FROM rrset ORDER BY zone, view, name, type`, nil, func(scan func(...any) error) error {
			it := SnapshotRRset{Key: Key{Kind: KindRRset}}
			var val []byte
			var metaStr string
			if err := scan(nameColumn{&it.Key.Zone}, &it.Key.View, nameColumn{&it.Key.Name}, &it.Key.Type,
				&it.Version, &val, &metaStr, &it.Created); err != nil {
				return dbError("export rrset", err)
			}
			if it.Key.View != "" {
				if df := defFloors[it.Key.Zone]; !df.IsZero() && it.Created.Less(df) {
					return nil
				}
			}
			if val != nil {
				v, err := s.decodeWithMeta(it.Key, bytes.Clone(val), metaStr)
				if err != nil {
					return err
				}
				it.Value = v
			}
			est := estimateKeyBytes(it.Key) + 220 + estimateValueBytes(it.Value)
			if err := makeRoom(est); err != nil {
				return err
			}
			pending.RRsets = append(pending.RRsets, it)
			return nil
		})
		if err != nil {
			return err
		}

		// 2b. Group RRsets (live and tombstones, specs/021).
		err = t.each(`SELECT id, name, type, version, value, group_created
			FROM group_rrset ORDER BY id, name, type`, nil, func(scan func(...any) error) error {
			it := SnapshotGroupRRset{Key: Key{Kind: KindGroupRRset}}
			var val []byte
			if err := scan(&it.Key.ID, nameColumn{&it.Key.Name}, &it.Key.Type,
				&it.Version, &val, &it.Created); err != nil {
				return dbError("export group rrset", err)
			}
			if val != nil {
				it.Value = Value{Data: bytes.Clone(val)}
			}
			est := estimateKeyBytes(it.Key) + 220 + estimateValueBytes(it.Value)
			if err := makeRoom(est); err != nil {
				return err
			}
			pending.GroupRRsets = append(pending.GroupRRsets, it)
			return nil
		})
		if err != nil {
			return err
		}

		// 3. Reserve entries (specs/008:87).
		err = t.each(`SELECT kind, zone, view, name, type, account, id, version, value, meta, private,
			private_missing, zone_created, account_created, group_created
			FROM reserve ORDER BY zone, view, name, type, kind, account, id, version`, nil, func(scan func(...any) error) error {
			var res SnapshotReserve
			var val, sealed []byte
			var metaStr string
			if err := scan(&res.Key.Kind, nameColumn{&res.Key.Zone}, &res.Key.View, nameColumn{&res.Key.Name},
				&res.Key.Type, &res.Key.Account, &res.Key.ID,
				&res.Version, &val, &metaStr, &sealed, &res.PrivateMissing,
				&res.Created.Zone, &res.Created.Account, &res.Created.Group); err != nil {
				return dbError("export reserve", err)
			}
			if !kindAllowed(res.Key.Kind) {
				out.Omitted = true
				return nil
			}
			if res.Key.View != "" {
				if df := defFloors[res.Key.Zone]; !df.IsZero() && res.Created.Zone.Less(df) {
					return nil
				}
			}
			if val != nil {
				v, err := s.decodeWithMeta(res.Key, bytes.Clone(val), metaStr)
				if err != nil {
					return err
				}
				res.Value = v
			}
			if sealed != nil {
				plain, err := s.txnKeys(t).open(res.Key.privateRef(), sealed)
				if err != nil {
					return err
				}
				res.Private = Private(plain)
			}
			est := estimateKeyBytes(res.Key) + 280 + estimateValueBytes(res.Value) + base64Bytes(len(res.Private))
			if err := makeRoom(est); err != nil {
				clear(res.Private)
				return err
			}
			pending.Reserve = append(pending.Reserve, res)
			return nil
		})
		if err != nil {
			return err
		}

		// 4. Dropped RRsets (history of deleted zones).
		err = t.each(`SELECT zone, view, name, type, version, value, meta, zone_created, dropped
			FROM dropped_rrset ORDER BY zone, view, name, type, version`, nil, func(scan func(...any) error) error {
			d := SnapshotDroppedRRset{Key: Key{Kind: KindRRset}}
			var val []byte
			var metaStr string
			if err := scan(nameColumn{&d.Key.Zone}, &d.Key.View, nameColumn{&d.Key.Name}, &d.Key.Type,
				&d.Version, &val, &metaStr, &d.Created, &d.Dropped); err != nil {
				return dbError("export dropped rrset", err)
			}
			v, err := s.decodeWithMeta(d.Key, bytes.Clone(val), metaStr)
			if err != nil {
				return err
			}
			d.Value = v
			est := estimateKeyBytes(d.Key) + 260 + estimateValueBytes(d.Value)
			if err := makeRoom(est); err != nil {
				return err
			}
			pending.Dropped = append(pending.Dropped, d)
			return nil
		})
		if err != nil {
			return err
		}

		// 4b. Dropped Group RRsets (history of deleted record groups, specs/021).
		err = t.each(`SELECT id, name, type, version, value, group_created, dropped
			FROM dropped_group_rrset ORDER BY id, name, type, version`, nil, func(scan func(...any) error) error {
			d := SnapshotDroppedGroupRRset{Key: Key{Kind: KindGroupRRset}}
			var val []byte
			if err := scan(&d.Key.ID, nameColumn{&d.Key.Name}, &d.Key.Type,
				&d.Version, &val, &d.Created, &d.Dropped); err != nil {
				return dbError("export dropped group rrset", err)
			}
			d.Value = Value{Data: bytes.Clone(val)}
			est := estimateKeyBytes(d.Key) + 260 + estimateValueBytes(d.Value)
			if err := makeRoom(est); err != nil {
				return err
			}
			pending.DroppedGroupRRsets = append(pending.DroppedGroupRRsets, d)
			return nil
		})
		if err != nil {
			return err
		}

		// 5. Available history batches (without private parts, which live in item/reserve, and
		// without local displaced marks, per specs/008:88-89), paginated over the primary key
		// index so export memory stays O(1) even with hundreds of thousands of history batches.
		const exportBatchPageSize = 512
		var lastVersion Version
		for {
			infos := make([]BatchInfo, 0, exportBatchPageSize)
			var query string
			var args []any
			if lastVersion.IsZero() {
				query = "SELECT version, origin, seq, author, source, time FROM batch ORDER BY version LIMIT ?"
				args = []any{exportBatchPageSize}
			} else {
				query = "SELECT version, origin, seq, author, source, time FROM batch WHERE version > ? ORDER BY version LIMIT ?"
				args = []any{lastVersion.bytes(), exportBatchPageSize}
			}
			err = t.each(query, args, func(scan func(...any) error) error {
				var info BatchInfo
				var ms int64
				if err := scan(&info.Version, &info.Origin, &info.Seq, &info.Author, &info.Source, &ms); err != nil {
					return dbError("export batch", err)
				}
				info.Time = time.UnixMilli(ms).UTC()
				infos = append(infos, info)
				return nil
			})
			if err != nil {
				return err
			}
			if len(infos) == 0 {
				break
			}
			for _, info := range infos {
				lastVersion = info.Version
				if len(incompatKinds) > 0 {
					if prunedIncompatOrigin[info.Origin] {
						out.Omitted = true
						continue
					}
					if minSeq, ok := incompatMinSeq[info.Origin]; ok && info.Seq >= minSeq {
						out.Omitted = true
						continue
					}
				}
				changes, err := s.readChanges(t, info.Version, "TRUE", nil)
				if err != nil {
					return err
				}
				b := Batch{BatchInfo: info, Changes: changes}
				if len(incompatKinds) > 0 && BatchMinProtocolVersion(b) > maxProtoVersion {
					out.Omitted = true
					continue
				}
				est := estimateBatchBytes(b)
				if err := makeRoom(est); err != nil {
					return err
				}
				pending.Batches = append(pending.Batches, b)
			}
			if len(infos) < exportBatchPageSize {
				break
			}
		}

		if err := flush(true); err != nil {
			return err
		}
		flushedFinal = true
		return nil
	})
	return out, err
}

func base64Bytes(n int) int {
	if n == 0 {
		return 0
	}
	return (n+2)/3*4 + 4
}

func estimateRRsetDataBytes(d []byte) int {
	// Each element in wireRRset.Data encodes as `"",` (3 bytes) when empty, `null,` (5 bytes)
	// when nil, or `"<base64>",` ((len(d)+2)/3*4 + 3 bytes) when non-empty.
	return (len(d)+2)/3*4 + 5
}

func estimateKeyBytes(k Key) int {
	return 96 + 4*k.Zone.Len() + len(k.View) + 4*k.Name.Len() + len(k.Account) + len(k.ID)
}

func estimateValueBytes(v Value) int {
	if v.IsZero() {
		return 0
	}
	if v.Raw != nil {
		n := 40
		for _, d := range v.Raw.Data {
			n += estimateRRsetDataBytes(d)
		}
		if len(v.Raw.Meta) > 0 {
			n += len(v.Raw.Meta) + 12
		} else if v.Meta != nil && !v.Meta.IsZero() {
			n += len(EncodeRRsetMeta(*v.Meta)) + 12
		}
		return n
	}
	if v.RRset != nil {
		n := 40
		for r := range v.RRset.Records() {
			n += estimateRRsetDataBytes(r.Data)
		}
		if v.Meta != nil && !v.Meta.IsZero() {
			n += len(EncodeRRsetMeta(*v.Meta)) + 12
		}
		return n
	}
	return len(v.Data) + 20
}

func estimateBatchBytes(b Batch) int {
	n := 160 + len(b.Author) + len(b.Source)
	for _, c := range b.Changes {
		n += estimateKeyBytes(c.Key) + 220 + estimateValueBytes(c.Value) + estimateValueBytes(c.Previous) + base64Bytes(len(c.Private))
	}
	return n
}

// Prepared snapshot structures validated before entering the write transaction.
// Only owner metadata and compact per-key tracking sets are retained in memory across
// passes; non-owner items, RRsets, reserves, dropped RRsets, and history batches are
// streamed chunk-by-chunk directly into the SQLite transaction to keep RAM O(1 chunk).

type preparedSnapshotItem struct {
	key            Key
	version        Version
	value          []byte
	sealedPrivate  []byte
	privateMissing bool
	created        Creations
	floor          Version
	ownerCreated   Version
	newest         Version
}

type preparedSnapshotReserve struct {
	key            Key
	version        Version
	value          []byte
	meta           string
	sealedPrivate  []byte
	privateMissing bool
	created        Creations
}

type preparedSnapshotBatch struct {
	info    BatchInfo
	changes []preparedChange
}

type preparedSnapshotMeta struct {
	prepKeys       *keyring
	clock          Version
	maxVersion     Version
	received       map[ServerID]uint64
	batchOrigins   map[ServerID]struct{}
	owners         map[Key]preparedSnapshotItem
	ownerReserves  map[Key][]preparedSnapshotReserve
	nonOwnerResCnt map[Key]int
	fullReserve    map[Key]struct{}
}

type snapshotIter func(yield func(SnapshotChunk) error) error

func sliceSnapshotIter(chunks []SnapshotChunk) snapshotIter {
	return func(yield func(SnapshotChunk) error) error {
		for _, c := range chunks {
			if err := yield(c); err != nil {
				return err
			}
		}
		return nil
	}
}

const (
	// defaultMaxSnapshotOwnerBytes caps in-memory owner + ownerReserve metadata retained
	// during prepareSnapshotStream so snapshots up to 4 GiB stay safely inside the 256 MB
	// container limit (specs/007 RNF-01, D-0068).
	defaultMaxSnapshotOwnerBytes int64 = 32 << 20
	// defaultMaxSnapshotTrackEntries caps distinct item/RRset/reserve tracking entries in
	// prepareSnapshotStream (10x the 50,000-record reference scale, ~16-24 MiB RAM).
	defaultMaxSnapshotTrackEntries = 500_000
	// maxAffectedNamesFlush bounds the in-memory affectedNames set during importSnapshotIter;
	// settleName is idempotent, so flushing incrementally preserves exact CNAME precedence.
	maxAffectedNamesFlush = 4096
)

func (s *Store) snapshotOwnerMemLimit() int64 {
	if s.maxSnapshotOwnerBytes > 0 {
		return s.maxSnapshotOwnerBytes
	}
	return defaultMaxSnapshotOwnerBytes
}

func (s *Store) snapshotTrackLimit() int {
	if s.maxSnapshotTrackEntries > 0 {
		return s.maxSnapshotTrackEntries
	}
	return defaultMaxSnapshotTrackEntries
}

func snapshotKeyDigest(k Key) [16]byte {
	h := sha256.New()
	var b [8]byte
	writeBytes := func(p []byte) {
		binary.BigEndian.PutUint64(b[:], uint64(len(p)))
		_, _ = h.Write(b[:])
		_, _ = h.Write(p)
	}
	writeStr := func(s string) {
		binary.BigEndian.PutUint64(b[:], uint64(len(s)))
		_, _ = h.Write(b[:])
		_, _ = h.Write([]byte(s))
	}
	writeStr(string(k.Kind))
	writeBytes(nameKey(k.Zone))
	writeStr(k.View)
	writeBytes(nameKey(k.Name))
	binary.BigEndian.PutUint16(b[:2], uint16(k.Type))
	_, _ = h.Write(b[:2])
	writeStr(k.Account)
	writeStr(k.ID)
	var sum [32]byte
	h.Sum(sum[:0])
	var out [16]byte
	copy(out[:], sum[:16])
	return out
}

func snapshotDisplacedDigest(k Key, v Version) [16]byte {
	kd := snapshotKeyDigest(k)
	h := sha256.New()
	_, _ = h.Write(kd[:])
	_, _ = h.Write(v.bytes())
	var sum [32]byte
	h.Sum(sum[:0])
	var out [16]byte
	copy(out[:], sum[:16])
	return out
}

func encodeSnapshotValueMeta(k Key, v Value) ([]byte, string, error) {
	val, err := v.encode(k)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %s value: %w", ErrSnapshot, k, err)
	}
	meta, err := v.encodeMeta(k)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %s meta: %w", ErrSnapshot, k, err)
	}
	return val, meta, nil
}

func insertDroppedRRset(t *txn, k Key, version Version, val []byte, meta string, created, dropped Version) error {
	_, err := t.exec(`INSERT OR IGNORE INTO dropped_rrset (zone, view, name, type, version, value, meta, zone_created, dropped)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		append(k.rrsetArgs(), version.bytes(), val, meta, created.bytes(), dropped.bytes())...)
	return err
}

func insertDroppedGroupRRset(t *txn, k Key, version Version, val []byte, created, dropped Version) error {
	_, err := t.exec(`INSERT OR IGNORE INTO dropped_group_rrset (id, name, type, version, value, group_created, dropped)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		append(k.groupRRsetArgs(), version.bytes(), val, created.bytes(), dropped.bytes())...)
	return err
}

func validSnapshotCreations(k Key, version Version, c Creations) bool {
	fields := kinds[k.Kind]
	if version.IsZero() {
		return c.Zone.IsZero() && c.Account.IsZero() && c.Group.IsZero()
	}
	if k.hasZoneOwner() {
		if c.Zone.IsZero() || version.Less(c.Zone) {
			return false
		}
	} else if !c.Zone.IsZero() {
		return false
	}
	if fields.account {
		if c.Account.IsZero() || version.Less(c.Account) {
			return false
		}
	} else if !c.Account.IsZero() {
		return false
	}
	if fields.group {
		if c.Group.IsZero() || version.Less(c.Group) {
			return false
		}
	} else if !c.Group.IsZero() {
		return false
	}
	return true
}

func (s *Store) prepareSnapshot(chunks []SnapshotChunk) (*preparedSnapshotMeta, error) {
	return s.prepareSnapshotStream(sliceSnapshotIter(chunks), false, false)
}

func (s *Store) prepareSnapshotStream(iter snapshotIter, backup, newGroup bool) (*preparedSnapshotMeta, error) {
	prepKeys := s.currentKeys()
	meta := &preparedSnapshotMeta{
		prepKeys:       prepKeys,
		received:       map[ServerID]uint64{},
		batchOrigins:   map[ServerID]struct{}{},
		owners:         map[Key]preparedSnapshotItem{},
		ownerReserves:  map[Key][]preparedSnapshotReserve{},
		nonOwnerResCnt: map[Key]int{},
		fullReserve:    map[Key]struct{}{},
	}
	seenItems := map[[16]byte]struct{}{}
	seenRRsets := map[[16]byte]struct{}{}
	seenGroupRRsets := map[[16]byte]struct{}{}
	seenReserve := map[[16]byte]struct{}{}
	resCounts := map[[16]byte]int{}
	ownerMemLimit := s.snapshotOwnerMemLimit()
	trackLimit := s.snapshotTrackLimit()
	var ownerBytes int64
	trackEntries := 0
	chargeOwner := func(n int64) error {
		ownerBytes += n
		if ownerBytes > ownerMemLimit {
			return fmt.Errorf("%w: snapshot owner metadata exceeds memory budget (%d > %d bytes)", ErrSnapshot, ownerBytes, ownerMemLimit)
		}
		return nil
	}
	chargeTrack := func() error {
		trackEntries++
		if trackEntries > trackLimit {
			return fmt.Errorf("%w: snapshot entry count exceeds memory budget (%d > %d)", ErrSnapshot, trackEntries, trackLimit)
		}
		return nil
	}

	trackMax := func(v Version) error {
		if v.Time > maxVersionTime || (!v.IsZero() && v.Server == 0) {
			return fmt.Errorf("%w: invalid version: %w", ErrSnapshot, ErrHeader)
		}
		meta.maxVersion = newer(meta.maxVersion, v)
		return nil
	}

	chunkCount := 0
	sawEnd := false
	endIdx := -1

	err := iter(func(chunk SnapshotChunk) error {
		i := chunkCount
		if sawEnd {
			return fmt.Errorf("%w: chunk %d unexpected end mark", ErrSnapshot, endIdx)
		}
		chunkCount++
		if i == 0 {
			if !chunk.Start {
				return fmt.Errorf("%w: first chunk missing start mark", ErrSnapshot)
			}
			meta.clock = chunk.Clock
			if err := trackMax(meta.clock); err != nil {
				return fmt.Errorf("clock: %w", err)
			}
			for id, seq := range chunk.Received {
				if id == 0 || seq > maxSequence {
					return fmt.Errorf("%w: received summary: %w", ErrSnapshot, ErrHeader)
				}
				meta.received[id] = seq
			}
		} else {
			if chunk.Start {
				return fmt.Errorf("%w: chunk %d unexpected start mark", ErrSnapshot, i)
			}
			if !chunk.Clock.IsZero() || len(chunk.Received) > 0 {
				return fmt.Errorf("%w: chunk %d carries header fields", ErrSnapshot, i)
			}
		}
		if chunk.Seq != i {
			return fmt.Errorf("%w: chunk %d has seq %d", ErrSnapshot, i, chunk.Seq)
		}
		if chunk.End {
			sawEnd = true
			endIdx = i
		}

		for _, it := range chunk.Items {
			k := it.Key.normalized()
			if _, err := k.check(); err != nil || k.Kind == KindRRset || k.Kind == KindGroupRRset {
				return fmt.Errorf("%w: item %s: %w", ErrSnapshot, k, cmp.Or(err, ErrKind))
			}
			for _, v := range []Version{it.Version, it.Created.Zone, it.Created.Account, it.Created.Group, it.Floor, it.OwnerCreated, it.Newest} {
				if err := trackMax(v); err != nil {
					return err
				}
			}
			fields := kinds[k.Kind]
			if fields.owner {
				if it.Version.IsZero() != it.Value.IsZero() {
					return fmt.Errorf("%w: owner %s version/value mismatch: %w", ErrSnapshot, k, ErrHeader)
				}
				if !it.OwnerCreated.IsZero() && (it.OwnerCreated.Less(it.Floor) || it.Version.Less(it.OwnerCreated)) {
					return fmt.Errorf("%w: owner %s invalid creation metadata: %w", ErrSnapshot, k, ErrHeader)
				}
				if (k.Kind == KindZone || k.Kind == KindRecordGroup) && (it.Newest.Less(it.Version) || it.Newest.Less(it.Floor)) {
					return fmt.Errorf("%w: owner %s newest precedes metadata: %w", ErrSnapshot, k, ErrHeader)
				}
			} else {
				if it.Version.IsZero() {
					return fmt.Errorf("%w: item %s has zero version: %w", ErrSnapshot, k, ErrHeader)
				}
				if !it.Floor.IsZero() || !it.OwnerCreated.IsZero() {
					return fmt.Errorf("%w: non-owner item %s has owner metadata: %w", ErrSnapshot, k, ErrHeader)
				}
			}
			if k.Kind != KindZone && k.Kind != KindRecordGroup && !it.Newest.IsZero() {
				return fmt.Errorf("%w: non-zone/group item %s has newest version: %w", ErrSnapshot, k, ErrHeader)
			}
			if !validSnapshotCreations(k, it.Version, it.Created) {
				return fmt.Errorf("%w: item %s invalid creations: %w", ErrSnapshot, k, ErrHeader)
			}
			if (len(it.Private) > 0 || it.PrivateMissing) && (it.Value.IsZero() || !fields.private) ||
				(len(it.Private) > 0 && it.PrivateMissing) {
				return fmt.Errorf("%w: item %s: %w", ErrSnapshot, k, ErrPrivate)
			}
			val, err := it.Value.encode(k)
			if err != nil {
				return fmt.Errorf("%w: item %s value: %w", ErrSnapshot, k, err)
			}
			if len(val)+len(it.Private) > MaxItemSize {
				return fmt.Errorf("%w: item %s: %w", ErrSnapshot, k, ErrItemSize)
			}
			if fields.owner {
				if _, dup := meta.owners[k]; dup {
					return fmt.Errorf("%w: duplicate owner %s", ErrSnapshot, k)
				}
				var sealed []byte
				if len(it.Private) > 0 {
					sealed = prepKeys.seal(k.privateRef(), it.Private.Reveal())
				}
				if err := chargeOwner(int64(len(val)+len(sealed)) + 128); err != nil {
					return err
				}
				meta.owners[k] = preparedSnapshotItem{
					key:            k,
					version:        it.Version,
					value:          val,
					sealedPrivate:  sealed,
					privateMissing: it.PrivateMissing,
					created:        it.Created,
					floor:          it.Floor,
					ownerCreated:   it.OwnerCreated,
					newest:         it.Newest,
				}
			} else {
				kd := snapshotKeyDigest(k)
				if _, dup := seenItems[kd]; dup {
					return fmt.Errorf("%w: duplicate item %s", ErrSnapshot, k)
				}
				if err := chargeTrack(); err != nil {
					return err
				}
				seenItems[kd] = struct{}{}
			}
		}

		for _, rr := range chunk.RRsets {
			k := rr.Key.normalized()
			if k.Kind != KindRRset {
				return fmt.Errorf("%w: rrset %s: %w", ErrSnapshot, k, ErrKind)
			}
			if _, err := k.check(); err != nil {
				return fmt.Errorf("%w: rrset %s: %w", ErrSnapshot, k, err)
			}
			if err := trackMax(rr.Version); err != nil {
				return err
			}
			if err := trackMax(rr.Created); err != nil {
				return err
			}
			if rr.Version.IsZero() {
				return fmt.Errorf("%w: rrset %s has zero version: %w", ErrSnapshot, k, ErrHeader)
			}
			if rr.Created.IsZero() || rr.Version.Less(rr.Created) {
				return fmt.Errorf("%w: rrset %s invalid creation: %w", ErrSnapshot, k, ErrHeader)
			}
			val, rrMeta, err := encodeSnapshotValueMeta(k, rr.Value)
			if err != nil {
				return err
			}
			if len(val)+len(rrMeta) > MaxItemSize {
				return fmt.Errorf("%w: rrset %s: %w", ErrSnapshot, k, ErrItemSize)
			}
			kd := snapshotKeyDigest(k)
			if _, dup := seenRRsets[kd]; dup {
				return fmt.Errorf("%w: duplicate rrset %s", ErrSnapshot, k)
			}
			if err := chargeTrack(); err != nil {
				return err
			}
			seenRRsets[kd] = struct{}{}
		}

		for _, gr := range chunk.GroupRRsets {
			k := gr.Key.normalized()
			if k.Kind != KindGroupRRset {
				return fmt.Errorf("%w: group rrset %s: %w", ErrSnapshot, k, ErrKind)
			}
			if _, err := k.check(); err != nil {
				return fmt.Errorf("%w: group rrset %s: %w", ErrSnapshot, k, err)
			}
			if err := trackMax(gr.Version); err != nil {
				return err
			}
			if err := trackMax(gr.Created); err != nil {
				return err
			}
			if gr.Version.IsZero() {
				return fmt.Errorf("%w: group rrset %s has zero version: %w", ErrSnapshot, k, ErrHeader)
			}
			if gr.Created.IsZero() || gr.Version.Less(gr.Created) {
				return fmt.Errorf("%w: group rrset %s invalid creation: %w", ErrSnapshot, k, ErrHeader)
			}
			val, err := gr.Value.encode(k)
			if err != nil {
				return fmt.Errorf("%w: group rrset %s value: %w", ErrSnapshot, k, err)
			}
			if len(val) > MaxItemSize {
				return fmt.Errorf("%w: group rrset %s: %w", ErrSnapshot, k, ErrItemSize)
			}
			kd := snapshotKeyDigest(k)
			if _, dup := seenGroupRRsets[kd]; dup {
				return fmt.Errorf("%w: duplicate group rrset %s", ErrSnapshot, k)
			}
			if err := chargeTrack(); err != nil {
				return err
			}
			seenGroupRRsets[kd] = struct{}{}
		}

		for _, res := range chunk.Reserve {
			k := res.Key.normalized()
			if _, err := k.check(); err != nil {
				return fmt.Errorf("%w: reserve %s: %w", ErrSnapshot, k, err)
			}
			for _, v := range []Version{res.Version, res.Created.Zone, res.Created.Account, res.Created.Group} {
				if err := trackMax(v); err != nil {
					return err
				}
			}
			if res.Version.IsZero() {
				return fmt.Errorf("%w: reserve %s has zero version: %w", ErrSnapshot, k, ErrHeader)
			}
			fields := kinds[k.Kind]
			if fields.owner && res.Value.IsZero() {
				return fmt.Errorf("%w: owner reserve %s has empty value: %w", ErrSnapshot, k, ErrHeader)
			}
			if !validSnapshotCreations(k, res.Version, res.Created) {
				return fmt.Errorf("%w: reserve %s invalid creations: %w", ErrSnapshot, k, ErrHeader)
			}
			if (len(res.Private) > 0 || res.PrivateMissing) && (res.Value.IsZero() || !fields.private) ||
				(len(res.Private) > 0 && res.PrivateMissing) {
				return fmt.Errorf("%w: reserve %s: %w", ErrSnapshot, k, ErrPrivate)
			}
			val, resMeta, err := encodeSnapshotValueMeta(k, res.Value)
			if err != nil {
				return err
			}
			if len(val)+len(resMeta)+len(res.Private) > MaxItemSize {
				return fmt.Errorf("%w: reserve %s: %w", ErrSnapshot, k, ErrItemSize)
			}
			rk := snapshotDisplacedDigest(k, res.Version)
			if _, dup := seenReserve[rk]; dup {
				return fmt.Errorf("%w: duplicate reserve %s at %s", ErrSnapshot, k, res.Version)
			}
			kd := snapshotKeyDigest(k)
			if resCounts[kd] >= s.maxReserve {
				return fmt.Errorf("%w: reserve %s exceeds %d entries", ErrSnapshot, k, s.maxReserve)
			}
			if err := chargeTrack(); err != nil {
				return err
			}
			seenReserve[rk] = struct{}{}
			resCounts[kd]++
			if backup && newGroup && k.Kind == KindServer {
				continue
			}
			if fields.owner {
				var sealed []byte
				if len(res.Private) > 0 {
					sealed = prepKeys.seal(k.privateRef(), res.Private.Reveal())
				}
				if err := chargeOwner(int64(len(val)+len(resMeta)+len(sealed)) + 128); err != nil {
					return err
				}
				meta.ownerReserves[k] = append(meta.ownerReserves[k], preparedSnapshotReserve{
					key:            k,
					version:        res.Version,
					value:          val,
					meta:           resMeta,
					sealedPrivate:  sealed,
					privateMissing: res.PrivateMissing,
					created:        res.Created,
				})
			} else {
				meta.nonOwnerResCnt[k]++
			}
			if resCounts[kd] >= s.maxReserve {
				meta.fullReserve[k] = struct{}{}
			}
		}

		for _, d := range chunk.Dropped {
			k := d.Key.normalized()
			if k.Kind != KindRRset {
				return fmt.Errorf("%w: dropped %s: %w", ErrSnapshot, k, ErrKind)
			}
			if _, err := k.check(); err != nil {
				return fmt.Errorf("%w: dropped %s: %w", ErrSnapshot, k, err)
			}
			for _, v := range []Version{d.Version, d.Created, d.Dropped} {
				if err := trackMax(v); err != nil {
					return err
				}
			}
			if d.Version.IsZero() || d.Created.IsZero() || d.Dropped.IsZero() || d.Value.IsZero() ||
				d.Version.Less(d.Created) || !d.Version.Less(d.Dropped) {
				return fmt.Errorf("%w: dropped %s invalid fields: %w", ErrSnapshot, k, ErrHeader)
			}
			val, dMeta, err := encodeSnapshotValueMeta(k, d.Value)
			if err != nil {
				return err
			}
			if len(val)+len(dMeta) > MaxItemSize {
				return fmt.Errorf("%w: dropped %s: %w", ErrSnapshot, k, ErrItemSize)
			}
		}

		for _, d := range chunk.DroppedGroupRRsets {
			k := d.Key.normalized()
			if k.Kind != KindGroupRRset {
				return fmt.Errorf("%w: dropped group rrset %s: %w", ErrSnapshot, k, ErrKind)
			}
			if _, err := k.check(); err != nil {
				return fmt.Errorf("%w: dropped group rrset %s: %w", ErrSnapshot, k, err)
			}
			for _, v := range []Version{d.Version, d.Created, d.Dropped} {
				if err := trackMax(v); err != nil {
					return err
				}
			}
			if d.Version.IsZero() || d.Created.IsZero() || d.Dropped.IsZero() || d.Value.IsZero() ||
				d.Version.Less(d.Created) || !d.Version.Less(d.Dropped) {
				return fmt.Errorf("%w: dropped group rrset %s invalid fields: %w", ErrSnapshot, k, ErrHeader)
			}
			val, err := d.Value.encode(k)
			if err != nil {
				return fmt.Errorf("%w: dropped group rrset %s value: %w", ErrSnapshot, k, err)
			}
			if len(val) > MaxItemSize {
				return fmt.Errorf("%w: dropped group rrset %s: %w", ErrSnapshot, k, ErrItemSize)
			}
		}

		for _, b := range chunk.Batches {
			if _, err := s.prepare(b, false); err != nil {
				return fmt.Errorf("%w: batch %d of %s: %w", ErrSnapshot, b.Seq, b.Origin, err)
			}
			if err := trackMax(b.Version); err != nil {
				return err
			}
			meta.batchOrigins[b.Origin] = struct{}{}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if chunkCount == 0 {
		return nil, fmt.Errorf("%w: no chunks", ErrSnapshot)
	}
	if !sawEnd {
		return nil, fmt.Errorf("%w: last chunk missing end mark", ErrSnapshot)
	}
	return meta, nil
}

// ImportSnapshot atomically merges a complete snapshot into the store without regressing newer
// local state, preserves creations, missing-private marks and reserves, marks changes of items with
// full reserves (specs/008:88-89), rebuilds and publishes zones in memory, and marks first_copy_done.
func (s *Store) ImportSnapshot(ctx context.Context, chunks []SnapshotChunk) error {
	return s.importSnapshotIter(ctx, sliceSnapshotIter(chunks), false, false)
}

// ImportSnapshotSpool atomically merges a complete snapshot staged in spool into the store,
// streaming chunks sequentially from the encrypted staging file so memory usage stays bounded
// regardless of snapshot size (specs/008).
func (s *Store) ImportSnapshotSpool(ctx context.Context, spool *SnapshotSpool) error {
	if spool == nil {
		return fmt.Errorf("%w: snapshot spool is nil", ErrSnapshot)
	}
	return s.importSnapshotIter(ctx, spool.Each, false, false)
}

// ImportBackupSnapshot atomically restores a backup snapshot into the store (specs/015).
// The restored server always receives a fresh ServerID that does not collide with any origin in
// the snapshot so sequence numbers are never reused. When newGroup is true (--new-group), any
// previous local data is cleared, group_id is reset to NULL, old KindServer items and local
// operational logs/switches are discarded, and all zones, RRsets, DNSSEC keys/state (preserving
// the same DS), accounts, permissions, tokens, TSIG keys and history from the backup are loaded.
func (s *Store) ImportBackupSnapshot(ctx context.Context, chunks []SnapshotChunk, newGroup bool) error {
	return s.importSnapshotIter(ctx, sliceSnapshotIter(chunks), true, newGroup)
}

// ImportBackupSnapshotSpool atomically restores a backup snapshot staged in spool into
// the store, streaming chunks sequentially from the encrypted staging file so memory usage
// stays bounded regardless of snapshot size (specs/015).
func (s *Store) ImportBackupSnapshotSpool(ctx context.Context, spool *SnapshotSpool, newGroup bool) error {
	if spool == nil {
		return fmt.Errorf("%w: snapshot spool is nil", ErrSnapshot)
	}
	return s.importSnapshotIter(ctx, spool.Each, true, newGroup)
}

func (s *Store) importSnapshotIter(ctx context.Context, iter snapshotIter, backup, newGroup bool) error {
	meta, err := s.prepareSnapshotStream(iter, backup, newGroup)
	if err != nil {
		return err
	}
	return s.update(ctx, func(t *txn) error {
		curKeys := s.txnKeys(t)
		if meta.prepKeys != nil && curKeys != meta.prepKeys {
			if err := reencryptPreparedSnapshot(meta, meta.prepKeys, curKeys); err != nil {
				return err
			}
			meta.prepKeys = curKeys
		}
		now := s.now()
		if !backup && meta.maxVersion.Time > milliseconds(now)+maxAhead {
			return fmt.Errorf("snapshot %s ahead: %w", ahead(meta.maxVersion, now), ErrTooFarAhead)
		}

		selfID := s.ServerID()
		var newID ServerID
		var localSelf originState
		if backup {
			avoid := map[ServerID]struct{}{selfID: {}}
			for id := range meta.received {
				avoid[id] = struct{}{}
			}
			for id := range meta.batchOrigins {
				avoid[id] = struct{}{}
			}
			if !newGroup {
				if err := t.each("SELECT server FROM origin", nil, func(scan func(...any) error) error {
					var id ServerID
					if err := scan(&id); err != nil {
						return err
					}
					avoid[id] = struct{}{}
					return nil
				}); err != nil {
					return err
				}
			}
			newID = drawServerID(avoid)
			selfID = newID
			if newGroup {
				stmts := []string{
					"DELETE FROM item",
					"DELETE FROM rrset",
					"DELETE FROM reserve",
					"DELETE FROM dropped_rrset",
					"DELETE FROM change",
					"DELETE FROM batch",
					"DELETE FROM origin",
					"DELETE FROM dnssec_wait",
					"DELETE FROM audit_log",
					"DELETE FROM access_log",
					"DELETE FROM local_switch",
					"DELETE FROM local_zone_serial",
					"DELETE FROM local_ixfr_diff",
					"DELETE FROM local_secondary_state",
					"DELETE FROM local_secondary_rrset",
					"DELETE FROM group_rrset",
					"DELETE FROM dropped_group_rrset",
					"UPDATE clock SET last = zeroblob(16) WHERE one = 1",
				}
				for _, stmt := range stmts {
					if _, err := t.exec(stmt); err != nil {
						return err
					}
				}
				if _, err := t.exec("UPDATE server SET identity = ?, group_id = NULL, first_copy_done = 1 WHERE one = 1", newID.bytes()); err != nil {
					return err
				}
			} else if _, err := t.exec("UPDATE server SET identity = ? WHERE one = 1", newID.bytes()); err != nil {
				return err
			}
		} else {
			// Detect duplicate server ID / restored old copy against our own origin record.
			localSelf, err = readOrigin(t, selfID)
			if err != nil {
				return err
			}
			if snapSelf := meta.received[selfID]; snapSelf > localSelf.highest {
				return fmt.Errorf("snapshot summary for server %s (%d > %d): %w", selfID, snapSelf, localSelf.highest, ErrDuplicateServerID)
			}
		}

		a := s.newApplier(t, Version{})
		affectedNames := map[Key]struct{}{}
		flushAffectedNames := func() error {
			if len(affectedNames) == 0 {
				return nil
			}
			for _, name := range sortedKeys(affectedNames) {
				if err := a.settleName(name); err != nil {
					return err
				}
			}
			clear(affectedNames)
			return nil
		}
		addName := func(k Key) {
			k.Type = 0
			affectedNames[k] = struct{}{}
		}
		changedDefaultZones := map[dns.Name]bool{}
		changedGroups := map[string]bool{}
		markDefaultChanged := func(k Key) {
			if k.View == "" && kinds[k.Kind].content {
				changedDefaultZones[k.Zone] = true
			} else if kinds[k.Kind].groupContent {
				changedGroups[k.ID] = true
			}
		}
		voidedPromotionKeys := map[Key]struct{}{}

		// Phase 1: merge all owners (default zones & accounts first, then named views) so final floors are known.
		defaultOwnerSet := map[Key]struct{}{}
		viewOwnerSet := map[Key]struct{}{}
		addOwner := func(k Key) {
			if k.Kind == KindZone && k.View != "" {
				viewOwnerSet[k] = struct{}{}
			} else {
				defaultOwnerSet[k] = struct{}{}
			}
		}
		for k := range meta.owners {
			addOwner(k)
		}
		for k := range meta.ownerReserves {
			addOwner(k)
		}
		mergeOwner := func(k Key) error {
			localRow, err := s.loadRowDirect(t, k)
			if err != nil {
				return err
			}
			snapItem, hasSnap := meta.owners[k]
			newFloor := newer(localRow.floor, snapItem.floor)
			effectiveFloor := newFloor
			if k.Kind == KindZone && k.View != "" {
				defRow, err := s.loadRowDirect(t, ZoneKey(k.Zone))
				if err != nil {
					return err
				}
				effectiveFloor = newer(effectiveFloor, defRow.floor)
			}
			newNewest := newer(localRow.newest, snapItem.newest)

			if localRow.floor.Less(effectiveFloor) {
				var collectViews map[Key]struct{}
				if k.Kind == KindZone && k.View == "" {
					collectViews = viewOwnerSet
				}
				if err := s.voidLocalUnderFloor(t, k, effectiveFloor, addName, voidedPromotionKeys, collectViews); err != nil {
					return err
				}
			}

			var newCreated Version
			if !localRow.created.Less(effectiveFloor) {
				newCreated = newer(newCreated, localRow.created)
			}
			if hasSnap && !snapItem.ownerCreated.Less(effectiveFloor) {
				newCreated = newer(newCreated, snapItem.ownerCreated)
			}

			localRes, err := s.loadReserveDirect(t, k)
			if err != nil {
				return err
			}
			candidates := make([]content, 0, 2+len(localRes)+len(meta.ownerReserves[k]))
			if !localRow.version.IsZero() {
				candidates = append(candidates, localRow.content)
			}
			if hasSnap && !snapItem.version.IsZero() {
				candidates = append(candidates, content{
					version: snapItem.version,
					on:      snapItem.created,
					value:   snapItem.value,
					private: snapItem.sealedPrivate,
					missing: snapItem.privateMissing,
				})
			}
			candidates = append(candidates, localRes...)
			for _, sr := range meta.ownerReserves[k] {
				candidates = append(candidates, content{
					version: sr.version,
					on:      sr.created,
					value:   sr.value,
					meta:    sr.meta,
					private: sr.sealedPrivate,
					missing: sr.privateMissing,
				})
			}

			floorCreations := Creations{Account: effectiveFloor}
			switch k.Kind {
			case KindZone:
				floorCreations = Creations{Zone: effectiveFloor}
			case KindRecordGroup:
				floorCreations = Creations{Group: effectiveFloor}
			}
			kept := reduceCandidates(candidates, floorCreations)
			if err := s.replaceReserveDirect(t, k, kept, s.maxReserve); err != nil {
				return err
			}

			merged := &row{floor: newFloor, created: newCreated, newest: newNewest}
			if len(kept) > 0 {
				merged.content = kept[0]
			}
			if k.Kind == KindRecordGroup {
				if localRow.floor != merged.floor || localRow.created != merged.created ||
					!sameSnapshotContent(localRow.content, merged.content) {
					changedGroups[k.ID] = true
				}
			}
			if !merged.version.IsZero() || !merged.floor.IsZero() || !merged.created.IsZero() || !merged.newest.IsZero() {
				if err := a.put(k, merged); err != nil {
					return err
				}
			} else if _, err := t.exec("DELETE FROM item WHERE kind = ? AND zone = ? AND view = ? AND account = ? AND id = ?", k.itemArgs()...); err != nil {
				return err
			}
			return nil
		}
		for _, k := range sortedKeys(defaultOwnerSet) {
			if err := mergeOwner(k); err != nil {
				return err
			}
		}
		for k := range voidedPromotionKeys {
			if k.Kind == KindZone && k.View != "" {
				viewOwnerSet[k] = struct{}{}
			}
		}
		for _, k := range sortedKeys(viewOwnerSet) {
			if err := mergeOwner(k); err != nil {
				return err
			}
		}
		meta.owners = nil
		meta.ownerReserves = nil

		// Phase 2, 4, 5 (streaming): merge non-owner items, RRsets, reserves, dropped RRsets,
		// and history batches one chunk at a time using Phase 1's final owner floors.
		// Reset applier caches so ownersOf reads Phase 1's updated floors from the database.
		a = s.newApplier(t, Version{})
		mergeNonOwner := func(k Key, added []content, capLimit int) error {
			floor, _, err := a.ownersOf(k)
			if err != nil {
				return err
			}
			localRow, err := s.loadRowDirect(t, k)
			if err != nil {
				return err
			}
			localRes, err := s.loadReserveDirect(t, k)
			if err != nil {
				return err
			}
			candidates := make([]content, 0, 1+len(localRes)+len(added))
			if !localRow.version.IsZero() {
				candidates = append(candidates, localRow.content)
			}
			candidates = append(candidates, localRes...)
			candidates = append(candidates, added...)

			kept := reduceCandidates(candidates, floor)
			if err := s.replaceReserveDirect(t, k, kept, capLimit); err != nil {
				return err
			}
			if len(kept) == 0 {
				if localRow.version.IsZero() {
					return nil
				}
				switch k.Kind {
				case KindRRset:
					if _, err := t.exec("DELETE FROM rrset WHERE zone = ? AND view = ? AND name = ? AND type = ?", k.rrsetArgs()...); err != nil {
						return err
					}
					addName(k)
				case KindGroupRRset:
					if _, err := t.exec("DELETE FROM group_rrset WHERE id = ? AND name = ? AND type = ?", k.groupRRsetArgs()...); err != nil {
						return err
					}
					addName(k)
				default:
					if _, err := t.exec("DELETE FROM item WHERE kind = ? AND zone = ? AND view = ? AND account = ? AND id = ?", k.itemArgs()...); err != nil {
						return err
					}
				}
				if localRow.value != nil || (k.Kind != KindRRset && k.Kind != KindGroupRRset) {
					markDefaultChanged(k)
				}
				return nil
			}
			if !localRow.version.IsZero() && sameSnapshotContent(localRow.content, kept[0]) {
				return nil
			}
			if err := a.put(k, &row{content: kept[0]}); err != nil {
				return err
			}
			if k.Kind == KindRRset || k.Kind == KindGroupRRset {
				addName(k)
			}
			if localRow.value != nil || kept[0].value != nil || (k.Kind != KindRRset && k.Kind != KindGroupRRset) {
				markDefaultChanged(k)
			}
			return nil
		}

		err = iter(func(chunk SnapshotChunk) error {
			for _, it := range chunk.Items {
				k := it.Key.normalized()
				if kinds[k.Kind].owner || (backup && newGroup && k.Kind == KindServer) {
					continue
				}
				val, err := it.Value.encode(k)
				if err != nil {
					return fmt.Errorf("%w: item %s value: %w", ErrSnapshot, k, err)
				}
				capLimit := s.maxReserve
				if meta.nonOwnerResCnt[k] > 0 {
					capLimit = math.MaxInt
				}
				cand := snapshotContent(curKeys, k, it.Version, it.Created, val, "", it.Private, it.PrivateMissing)
				if err := mergeNonOwner(k, []content{cand}, capLimit); err != nil {
					return err
				}
			}

			for _, rr := range chunk.RRsets {
				k := rr.Key.normalized()
				val, rrMeta, err := encodeSnapshotValueMeta(k, rr.Value)
				if err != nil {
					return err
				}
				floor, _, err := a.ownersOf(k)
				if err != nil {
					return err
				}
				if val != nil && rr.Created.Less(floor.Zone) && rr.Version.Less(floor.Zone) {
					if err := insertDroppedRRset(t, k, rr.Version, val, rrMeta, rr.Created, floor.Zone); err != nil {
						return err
					}
				}
				capLimit := s.maxReserve
				if meta.nonOwnerResCnt[k] > 0 {
					capLimit = math.MaxInt
				}
				cand := content{
					version: rr.Version,
					on:      Creations{Zone: rr.Created},
					value:   val,
					meta:    rrMeta,
				}
				if err := mergeNonOwner(k, []content{cand}, capLimit); err != nil {
					return err
				}
			}

			for _, gr := range chunk.GroupRRsets {
				k := gr.Key.normalized()
				val, err := gr.Value.encode(k)
				if err != nil {
					return fmt.Errorf("%w: group rrset %s value: %w", ErrSnapshot, k, err)
				}
				floor, _, err := a.ownersOf(k)
				if err != nil {
					return err
				}
				if val != nil && gr.Created.Less(floor.Group) && gr.Version.Less(floor.Group) {
					if err := insertDroppedGroupRRset(t, k, gr.Version, val, gr.Created, floor.Group); err != nil {
						return err
					}
				}
				capLimit := s.maxReserve
				if meta.nonOwnerResCnt[k] > 0 {
					capLimit = math.MaxInt
				}
				cand := content{
					version: gr.Version,
					on:      Creations{Group: gr.Created},
					value:   val,
				}
				if err := mergeNonOwner(k, []content{cand}, capLimit); err != nil {
					return err
				}
			}

			for _, res := range chunk.Reserve {
				k := res.Key.normalized()
				if kinds[k.Kind].owner || (backup && newGroup && k.Kind == KindServer) {
					continue
				}
				val, resMeta, err := encodeSnapshotValueMeta(k, res.Value)
				if err != nil {
					return err
				}
				switch k.Kind {
				case KindRRset:
					floor, _, err := a.ownersOf(k)
					if err != nil {
						return err
					}
					if val != nil && res.Created.Zone.Less(floor.Zone) && res.Version.Less(floor.Zone) {
						if err := insertDroppedRRset(t, k, res.Version, val, resMeta, res.Created.Zone, floor.Zone); err != nil {
							return err
						}
					}
				case KindGroupRRset:
					floor, _, err := a.ownersOf(k)
					if err != nil {
						return err
					}
					if val != nil && res.Created.Group.Less(floor.Group) && res.Version.Less(floor.Group) {
						if err := insertDroppedGroupRRset(t, k, res.Version, val, res.Created.Group, floor.Group); err != nil {
							return err
						}
					}
				}
				cand := snapshotContent(curKeys, k, res.Version, res.Created, val, resMeta, res.Private, res.PrivateMissing)
				if err := mergeNonOwner(k, []content{cand}, math.MaxInt); err != nil {
					return err
				}
			}

			for _, d := range chunk.Dropped {
				k := d.Key.normalized()
				val, dMeta, err := encodeSnapshotValueMeta(k, d.Value)
				if err != nil {
					return err
				}
				if err := insertDroppedRRset(t, k, d.Version, val, dMeta, d.Created, d.Dropped); err != nil {
					return err
				}
			}

			for _, d := range chunk.DroppedGroupRRsets {
				k := d.Key.normalized()
				val, err := d.Value.encode(k)
				if err != nil {
					return fmt.Errorf("%w: dropped group rrset %s value: %w", ErrSnapshot, k, err)
				}
				if err := insertDroppedGroupRRset(t, k, d.Version, val, d.Created, d.Dropped); err != nil {
					return err
				}
			}

			for _, b := range chunk.Batches {
				changes, err := s.prepare(b, false)
				if err != nil {
					return fmt.Errorf("%w: batch %d of %s: %w", ErrSnapshot, b.Seq, b.Origin, err)
				}
				info := b.BatchInfo
				info.Time = info.Time.Truncate(time.Millisecond).UTC()
				if !backup && info.Origin == selfID {
					known, err := localSelf.knows(t, info)
					if errors.Is(err, ErrSequence) || (err == nil && !known) {
						return fmt.Errorf("batch %d of server %s: %w", info.Seq, info.Origin, ErrDuplicateServerID)
					}
					if err != nil {
						return err
					}
				}
				if err := s.mergeSnapshotBatch(t, selfID, preparedSnapshotBatch{info: info, changes: changes}); err != nil {
					return err
				}
			}
			if len(affectedNames) >= maxAffectedNamesFlush {
				if err := flushAffectedNames(); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}

		// Finalize reserve caps and voided-owner promotions for keys that carried snapshot
		// reserves or had their local active row voided during Phase 1.
		finalizeKeys := map[Key]struct{}{}
		for k := range meta.nonOwnerResCnt {
			finalizeKeys[k] = struct{}{}
		}
		for k := range voidedPromotionKeys {
			if !kinds[k.Kind].owner {
				finalizeKeys[k] = struct{}{}
			}
		}
		for _, k := range sortedKeys(finalizeKeys) {
			if err := mergeNonOwner(k, nil, s.maxReserve); err != nil {
				return err
			}
		}
		meta.nonOwnerResCnt = nil

		// Phase 3: recompute CNAME/active state for all remaining touched RRset names.
		if err := flushAffectedNames(); err != nil {
			return err
		}
		for _, ck := range a.changed {
			markDefaultChanged(ck)
		}

		// Phase 6: mark all changes of items with full reserve as displaced (specs/008:88-89),
		// and refill any item whose sender reserve was full but got room after merging a newer floor.
		fullSet := meta.fullReserve
		if fullSet == nil {
			fullSet = map[Key]struct{}{}
		}
		meta.fullReserve = nil
		err = t.each(`SELECT zone, view, name, type, kind, account, id FROM reserve
			GROUP BY zone, view, name, type, kind, account, id HAVING count(*) >= ?`,
			[]any{s.maxReserve}, func(scan func(...any) error) error {
				var k Key
				err := scan(nameColumn{&k.Zone}, &k.View, nameColumn{&k.Name}, &k.Type, &k.Kind, &k.Account, &k.ID)
				fullSet[k] = struct{}{}
				return err
			})
		if err != nil {
			return err
		}
		if len(fullSet) > 0 {
			refiller := s.newApplier(t, Version{})
			for _, k := range sortedKeys(fullSet) {
				if _, err := t.exec("UPDATE change SET displaced = 1"+ofItem+
					" AND NOT (op = 'delete' AND kind IN ('zone', 'account', 'record-group'))", k.changeArgs()...); err != nil {
					return err
				}
				var count int
				if _, err := t.get("SELECT count(*)"+fromReserve, k.changeArgs(), &count); err != nil {
					return err
				}
				if count < s.maxReserve {
					r, err := refiller.load(k)
					if err != nil {
						return err
					}
					if err := refiller.refill(k, r); err != nil {
						return err
					}
					if r.version.IsZero() {
						c, err := refiller.takeReserve(k)
						if err != nil {
							return err
						}
						if !c.version.IsZero() {
							r.content = c
							if err := refiller.put(k, r); err != nil {
								return err
							}
							markDefaultChanged(k)
							switch k.Kind {
							case KindRRset:
								if err := refiller.settleName(Key{Kind: KindRRset, Zone: k.Zone, View: k.View, Name: k.Name}); err != nil {
									return err
								}
							case KindGroupRRset:
								if err := refiller.settleName(Key{Kind: KindGroupRRset, ID: k.ID, Name: k.Name}); err != nil {
									return err
								}
							}
						}
					}
				}
			}
			for _, ck := range refiller.changed {
				markDefaultChanged(ck)
			}
		}

		// Phase 7: advance clock, merge origin summaries, and persist first_copy_done = 1.
		origins := map[ServerID]struct{}{}
		for id := range meta.received {
			origins[id] = struct{}{}
		}
		for id := range meta.batchOrigins {
			origins[id] = struct{}{}
		}
		if !meta.maxVersion.IsZero() {
			if _, err := t.exec("UPDATE clock SET last = max(last, ?)", meta.maxVersion.bytes()); err != nil {
				return err
			}
		}
		for _, srv := range slices.Sorted(maps.Keys(origins)) {
			state, err := readOrigin(t, srv)
			if err != nil {
				return err
			}
			state.have = max(state.have, meta.received[srv])
			for {
				var next bool
				if next, err = t.get("SELECT 1 FROM batch WHERE origin = ? AND seq = ?",
					[]any{srv.bytes(), int64(state.have + 1)}, new(int)); err != nil { //nolint:gosec // G115: at most maxSequence
					return err
				}
				if !next {
					break
				}
				state.have++
			}
			var maxSeq uint64
			if _, err := t.get("SELECT coalesce(max(seq), 0) FROM batch WHERE origin = ?", []any{srv.bytes()}, &maxSeq); err != nil {
				return err
			}
			state.highest = max(state.highest, state.have, maxSeq)
			if _, err := t.exec("INSERT INTO origin (server, have, highest) VALUES (?1, ?2, ?3) "+
				"ON CONFLICT (server) DO UPDATE SET have = ?2, highest = ?3",
				srv.bytes(), int64(state.have), int64(state.highest)); err != nil { //nolint:gosec // G115: at most maxSequence
				return err
			}
		}
		if _, err := t.exec("UPDATE server SET first_copy_done = 1 WHERE one = 1"); err != nil {
			return err
		}
		meta.received = nil
		meta.batchOrigins = nil

		if backup && newGroup && s.hasRRsetMeta {
			if err := migrate0008RRsetMeta(t); err != nil {
				return err
			}
		}

		// Phase 8: reconcile local F15 transfer/secondary tables, rebuild all zones and record
		// groups from database, record dropped TTLs, sign, and publish on commit.
		current := s.copies.Load()
		if err := s.reconcileSnapshotTransferTables(t, current, changedDefaultZones, changedGroups, newGroup); err != nil {
			return err
		}
		loadedZones, loadedGroups, err := s.loadAllZones(t, false)
		if err != nil {
			return err
		}
		loadedCertSummaries, err := s.loadDefaultZoneCertSummaries(t)
		if err != nil {
			return err
		}
		next := &renewal{current: current, zones: loadedZones, groups: loadedGroups, changed: true, groupsChanged: true, rebuild: true}
		keys := slices.SortedFunc(maps.Keys(loadedZones), compareZones)
		for _, k := range keys {
			if loadedZones[k].head.kind.IsSecondary() {
				continue
			}
			next.renewed = append(next.renewed, renewedZone{
				key:    k,
				before: current.zones[k],
				after:  loadedZones[k],
				whole:  true,
			})
		}
		if err := s.recordDroppedTTLs(t, next); err != nil {
			return err
		}
		if _, err := s.sign(ctx, next, false); err != nil {
			return err
		}
		t.confirmed = func() {
			if backup {
				s.setServerID(newID)
				if newGroup {
					s.setGroupID(nil)
				}
			}
			s.firstCopyDone.Store(true)
			s.storeDefaultZoneCertSummaries(loadedCertSummaries)
			s.publishAll(next.copies())
		}
		return nil
	})
}

func sameSnapshotContent(a, b content) bool {
	return a.version == b.version &&
		a.on == b.on &&
		a.missing == b.missing &&
		a.meta == b.meta &&
		(a.value == nil) == (b.value == nil) &&
		bytes.Equal(a.value, b.value) &&
		bytes.Equal(a.private, b.private)
}

func (s *Store) reconcileSnapshotTransferTables(t *txn, current *zoneCopies, changedDefaultZones map[dns.Name]bool, changedGroups map[string]bool, newGroup bool) error {
	if newGroup {
		// newGroup already wiped all 4 F15 local tables cleanly; restored zones start fresh.
		return nil
	}
	items, err := s.listItems(t, Query{Kind: KindZone})
	if err != nil {
		return err
	}
	type afterZone struct {
		item Item
		head zoneHead
	}
	afterZones := make(map[Key]afterZone, len(items))
	for _, it := range items {
		if it.Key.View != "" {
			continue
		}
		h, err := loadHead(t, it.Key)
		if err != nil {
			return err
		}
		afterZones[it.Key] = afterZone{item: it, head: h}
	}

	changedZones := make(map[dns.Name]bool)

	// Clean up F15 local tables for any default zones that disappeared in the snapshot.
	if current != nil {
		for k := range current.zones {
			if k.View != "" {
				continue
			}
			if _, ok := afterZones[k]; !ok {
				if err := deleteLocalSerialAndDiffs(t, k.Zone); err != nil {
					return err
				}
				if err := deleteLocalSecondaryTables(t, k.Zone); err != nil {
					return err
				}
				changedZones[k.Zone] = true
			}
		}
	}

	// Reconcile secondary transitions, collect directly changed zones, and build the
	// reverse alias_of / template dependency graph for transitive propagation.
	dependents := make(map[dns.Name][]dns.Name)
	for k, az := range afterZones {
		var before *zoneCopy
		if current != nil {
			before = current.zones[k]
		}
		if az.head.kind.IsSecondary() {
			uidRotated := before != nil && before.head.kind.IsSecondary() &&
				before.head.ownerCatalog != "" &&
				before.head.ownerCatalog == az.head.ownerCatalog &&
				before.head.catalogUID != "" &&
				az.head.catalogUID != "" &&
				before.head.catalogUID != az.head.catalogUID
			if before == nil || before.head.kind != az.head.kind ||
				before.head.created != az.head.created || before.head.floor != az.head.floor || uidRotated {
				if err := deleteLocalSecondaryTables(t, k.Zone); err != nil {
					return err
				}
				if !uidRotated {
					if err := deleteLocalSerialAndDiffs(t, k.Zone); err != nil {
						return err
					}
				}
			}
			if before != nil && !before.head.kind.IsSecondary() {
				changedZones[k.Zone] = true
			}
			continue
		}

		// Primary or Catalog zone: discard any stale secondary tables from a previous kind.
		if before == nil || before.head.kind.IsSecondary() {
			if err := deleteLocalSecondaryTables(t, k.Zone); err != nil {
				return err
			}
		}

		zd := ParseZoneData([]byte(az.head.rawValue))
		if target := parseOptionalZoneRef(zd.AliasOf); !target.IsRoot() && !target.Equal(k.Zone) {
			dependents[target] = append(dependents[target], k.Zone)
		}
		if target := parseOptionalZoneRef(zd.Template); !target.IsRoot() && !target.Equal(k.Zone) {
			dependents[target] = append(dependents[target], k.Zone)
		}

		groupAffected := false
		if len(changedGroups) > 0 {
			for _, g := range zd.RecordGroups {
				if changedGroups[g] {
					groupAffected = true
					break
				}
			}
			if !groupAffected && before != nil {
				for _, g := range before.recordGroups {
					if changedGroups[g] {
						groupAffected = true
						break
					}
				}
			}
		}

		changed := before == nil || before.head.kind != az.head.kind ||
			before.head.disabled != az.head.disabled ||
			before.head.newest != az.head.newest ||
			before.head.version != az.head.version ||
			before.head.floor != az.head.floor ||
			before.head.created != az.head.created ||
			before.head.rawValue != az.head.rawValue ||
			changedDefaultZones[k.Zone] ||
			groupAffected
		if changed {
			changedZones[k.Zone] = true
		}
	}

	// Transitively propagate changedZones to direct and indirect alias_of / template dependents (c -> b -> a).
	queue := make([]dns.Name, 0, len(changedZones))
	for z := range changedZones {
		queue = append(queue, z)
	}
	for i := 0; i < len(queue); i++ {
		for _, dep := range dependents[queue[i]] {
			if !changedZones[dep] {
				changedZones[dep] = true
				queue = append(queue, dep)
			}
		}
	}

	// Invalidate stale IXFR diffs and advance local_zone_serial for every changed Primary/Catalog zone.
	for k, az := range afterZones {
		if az.head.kind.IsSecondary() || !changedZones[k.Zone] {
			continue
		}
		var before *zoneCopy
		if current != nil {
			before = current.zones[k]
		}
		if err := deleteLocalIXFRDiffs(t, k.Zone); err != nil {
			return err
		}
		var prevSerial uint32
		hasPrev := false
		if before != nil && !before.head.kind.IsSecondary() && before.serial != 0 {
			prevSerial, hasPrev = before.serial, true
		}
		if ls, ok, err := loadLocalSerial(t, k.Zone); err != nil {
			return err
		} else if ok && (!hasPrev || dns.SerialGreater(ls, prevSerial)) {
			prevSerial, hasPrev = ls, true
		}
		nextSerial := az.item.Newest.Serial()
		if hasPrev {
			nextSerial = dns.NextMonotonicSerial(prevSerial, int64(az.item.Newest.Serial()))
		}
		if err := saveLocalSerial(t, k.Zone, nextSerial); err != nil {
			return err
		}
	}
	return nil
}

func snapshotContent(keys *keyring, k Key, version Version, created Creations, value []byte, meta string, priv Private, missing bool) content {
	c := content{
		version: version,
		on:      created,
		value:   value,
		meta:    meta,
		missing: missing,
	}
	if len(priv) > 0 {
		c.private = keys.seal(k.privateRef(), priv.Reveal())
	}
	return c
}

func reencryptPreparedSnapshot(meta *preparedSnapshotMeta, oldKeys, newKeys *keyring) error {
	for k, it := range meta.owners {
		if len(it.sealedPrivate) == 0 {
			continue
		}
		ref := k.privateRef()
		plain, err := oldKeys.open(ref, it.sealedPrivate)
		if err != nil {
			return err
		}
		it.sealedPrivate = newKeys.seal(ref, plain)
		clear(plain)
		meta.owners[k] = it
	}
	for k, list := range meta.ownerReserves {
		ref := k.privateRef()
		for i := range list {
			if len(list[i].sealedPrivate) == 0 {
				continue
			}
			plain, err := oldKeys.open(ref, list[i].sealedPrivate)
			if err != nil {
				return err
			}
			list[i].sealedPrivate = newKeys.seal(ref, plain)
			clear(plain)
		}
	}
	return nil
}

func (s *Store) voidLocalUnderFloor(t *txn, owner Key, newFloor Version, addName func(Key), promote, affectedViews map[Key]struct{}) error {
	floor := newFloor.bytes()
	var scope string
	var args []any
	switch {
	case owner.Kind == KindAccount:
		scope, args = "account = ?", []any{owner.Account}
		if _, err := t.exec("DELETE FROM reserve WHERE account = ? AND account_created < ?", owner.Account, floor); err != nil {
			return err
		}
		if _, err := t.exec("DELETE FROM item WHERE account = ? AND account <> '' AND kind <> 'account' AND account_created < ?",
			owner.Account, floor); err != nil {
			return err
		}
	case owner.Kind == KindRecordGroup:
		scope, args = "kind IN ('record-group', 'group-rrset', 'group-permission') AND id = ?", []any{owner.ID}
		for _, from := range []string{"group_rrset WHERE", "reserve WHERE kind = 'group-rrset' AND"} {
			if _, err := t.exec("INSERT OR IGNORE INTO dropped_group_rrset (id, name, type, version, value, group_created, dropped) "+
				"SELECT id, name, type, version, value, group_created, ?2 FROM "+from+
				" id = ?1 AND group_created < ?2 AND version < ?2 AND value IS NOT NULL", owner.ID, floor); err != nil {
				return err
			}
		}
		if _, err := t.exec("DELETE FROM reserve WHERE "+scope+" AND group_created < ?", owner.ID, floor); err != nil {
			return err
		}
		if _, err := t.exec("DELETE FROM group_rrset WHERE id = ? AND group_created < ?", owner.ID, floor); err != nil {
			return err
		}
		// KindGroupPermission stores its group_created lineage in item.zone_created.
		if _, err := t.exec("DELETE FROM item WHERE kind = 'group-permission' AND id = ? AND zone_created < ?", owner.ID, floor); err != nil {
			return err
		}
		if err := t.each("SELECT DISTINCT name FROM group_rrset WHERE id = ? AND active = 0", []any{owner.ID},
			func(scan func(...any) error) error {
				set := Key{Kind: KindGroupRRset, ID: owner.ID}
				err := scan(nameColumn{&set.Name})
				addName(set)
				return err
			}); err != nil {
			return err
		}
	case owner.View == "":
		zone := nameKey(owner.Zone)
		scope, args = "kind IN ('zone', 'rrset', 'dnssec-key', 'dnssec', 'tsig-key', 'permission', 'scoped-permission', 'generate-rule', 'managed-key', 'managed-key-version', 'zone-cert', 'zone-cert-version') AND zone = ?", []any{zone}
		for _, from := range []string{"rrset WHERE", "reserve WHERE kind = 'rrset' AND"} {
			if _, err := t.exec("INSERT OR IGNORE INTO dropped_rrset (zone, view, name, type, version, value, meta, zone_created, dropped) "+
				"SELECT zone, view, name, type, version, value, meta, zone_created, ?2 FROM "+from+
				" zone = ?1 AND zone_created < ?2 AND version < ?2 AND value IS NOT NULL", zone, floor); err != nil {
				return err
			}
		}
		if _, err := t.exec("DELETE FROM reserve WHERE "+scope+" AND zone_created < ?", zone, floor); err != nil {
			return err
		}
		if _, err := t.exec("DELETE FROM rrset WHERE zone = ? AND zone_created < ?", zone, floor); err != nil {
			return err
		}
		if _, err := t.exec("DELETE FROM item WHERE kind IN ('dnssec-key', 'dnssec', 'tsig-key', 'permission', 'scoped-permission', 'generate-rule', 'managed-key', 'managed-key-version', 'zone-cert', 'zone-cert-version') "+
			"AND zone = ? AND zone_created < ?", zone, floor); err != nil {
			return err
		}
		if err := deleteLocalSerialAndDiffs(t, owner.Zone); err != nil {
			return err
		}
		if err := deleteLocalSecondaryTables(t, owner.Zone); err != nil {
			return err
		}
		if err := t.each("SELECT DISTINCT view, name FROM rrset WHERE zone = ? AND active = 0", []any{zone},
			func(scan func(...any) error) error {
				set := Key{Kind: KindRRset, Zone: owner.Zone}
				err := scan(&set.View, nameColumn{&set.Name})
				addName(set)
				return err
			}); err != nil {
			return err
		}
		if affectedViews != nil {
			if err := t.each("SELECT view FROM item WHERE kind = 'zone' AND zone = ? AND view <> '' AND account = '' AND id = ''",
				[]any{zone}, func(scan func(...any) error) error {
					var view string
					if err := scan(&view); err != nil {
						return err
					}
					affectedViews[ZoneViewKey(owner.Zone, view)] = struct{}{}
					return nil
				}); err != nil {
				return err
			}
		}
	default:
		zone := nameKey(owner.Zone)
		scope, args = "kind IN ('zone', 'rrset', 'dnssec-key', 'dnssec', 'tsig-key', 'permission', 'scoped-permission', 'generate-rule', 'managed-key', 'managed-key-version', 'zone-cert', 'zone-cert-version') AND zone = ? AND view = ?", []any{zone, owner.View}
		for _, from := range []string{"rrset WHERE", "reserve WHERE kind = 'rrset' AND"} {
			if _, err := t.exec("INSERT OR IGNORE INTO dropped_rrset (zone, view, name, type, version, value, meta, zone_created, dropped) "+
				"SELECT zone, view, name, type, version, value, meta, zone_created, ?3 FROM "+from+
				" zone = ?1 AND view = ?2 AND zone_created < ?3 AND version < ?3 AND value IS NOT NULL", zone, owner.View, floor); err != nil {
				return err
			}
		}
		if _, err := t.exec("DELETE FROM reserve WHERE "+scope+" AND zone_created < ?", zone, owner.View, floor); err != nil {
			return err
		}
		if _, err := t.exec("DELETE FROM rrset WHERE zone = ? AND view = ? AND zone_created < ?", zone, owner.View, floor); err != nil {
			return err
		}
		if _, err := t.exec("DELETE FROM item WHERE kind IN ('dnssec-key', 'dnssec', 'tsig-key', 'permission', 'scoped-permission', 'generate-rule', 'managed-key', 'managed-key-version', 'zone-cert', 'zone-cert-version') "+
			"AND zone = ? AND view = ? AND zone_created < ?", zone, owner.View, floor); err != nil {
			return err
		}
		if err := t.each("SELECT DISTINCT name FROM rrset WHERE zone = ? AND view = ? AND active = 0", []any{zone, owner.View},
			func(scan func(...any) error) error {
				set := Key{Kind: KindRRset, Zone: owner.Zone, View: owner.View}
				err := scan(nameColumn{&set.Name})
				addName(set)
				return err
			}); err != nil {
			return err
		}
	}
	return t.each("SELECT DISTINCT zone, view, name, type, kind, account, id FROM reserve WHERE "+scope, args,
		func(scan func(...any) error) error {
			var k Key
			err := scan(nameColumn{&k.Zone}, &k.View, nameColumn{&k.Name}, &k.Type, &k.Kind, &k.Account, &k.ID)
			promote[k] = struct{}{}
			return err
		})
}

func (s *Store) loadRowDirect(t *txn, k Key) (*row, error) {
	r := &row{}
	if k.Kind == KindRRset {
		_, err := t.get("SELECT version, value, meta, zone_created FROM rrset WHERE zone = ? AND view = ? AND name = ? AND type = ?",
			k.rrsetArgs(), &r.version, &r.value, &r.meta, &r.on.Zone)
		return r, err
	}
	if k.Kind == KindGroupRRset {
		_, err := t.get("SELECT version, value, group_created FROM group_rrset WHERE id = ? AND name = ? AND type = ?",
			k.groupRRsetArgs(), &r.version, &r.value, &r.on.Group)
		return r, err
	}
	_, err := t.get("SELECT version, value, private, private_missing, zone_created, account_created, floor, created, newest FROM item "+
		"WHERE kind = ? AND zone = ? AND view = ? AND account = ? AND id = ?",
		k.itemArgs(), &r.version, &r.value, &r.private, &r.missing, &r.on.Zone, &r.on.Account, &r.floor, &r.created, &r.newest)
	if kinds[k.Kind].group {
		r.on.Group, r.on.Zone = r.on.Zone, Version{}
	}
	return r, err
}

func (s *Store) loadReserveDirect(t *txn, k Key) ([]content, error) {
	var out []content
	err := t.each("SELECT "+reserveGroupContentColumns+fromReserve+" ORDER BY version DESC", k.changeArgs(), func(scan func(...any) error) error {
		var c content
		if err := scan(&c.version, &c.value, &c.meta, &c.private, &c.missing, &c.on.Zone, &c.on.Account, &c.on.Group); err != nil {
			return err
		}
		out = append(out, c)
		return nil
	})
	return out, err
}

func (s *Store) replaceReserveDirect(t *txn, k Key, kept []content, capLimit int) error {
	if _, err := t.exec("DELETE"+fromReserve, k.changeArgs()...); err != nil {
		return err
	}
	if len(kept) <= 1 {
		return nil
	}
	res := kept[1:]
	if len(res) > capLimit {
		res = res[:capLimit]
	}
	for _, c := range res {
		if _, err := t.exec("INSERT INTO reserve (zone, view, name, type, kind, account, id, "+reserveGroupContentColumns+") "+
			"VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
			append(k.changeArgs(), c.version.bytes(), c.value, c.meta, c.private, c.missing,
				c.on.Zone.bytes(), c.on.Account.bytes(), c.on.Group.bytes())...); err != nil {
			return err
		}
	}
	return nil
}

// reduceCandidates filters out void entries, merges identical versions (filling missing private parts
// when present), and retains the Pareto frontier of entries under the reserve invariant: entry [0]
// is the newest non-void version, and each subsequent entry may still win if a future deletion voids
// all newer entries without voiding it.
func reduceCandidates(candidates []content, floor Creations) []content {
	byVersion := make(map[Version]content, len(candidates))
	for _, c := range candidates {
		if c.version.IsZero() || c.on.void(floor) {
			continue
		}
		if prev, ok := byVersion[c.version]; ok {
			if len(prev.private) == 0 && len(c.private) > 0 {
				prev.private = c.private
				prev.missing = false
				byVersion[c.version] = prev
			}
			continue
		}
		byVersion[c.version] = c
	}
	if len(byVersion) == 0 {
		return nil
	}
	sorted := make([]content, 0, len(byVersion))
	for _, c := range byVersion {
		sorted = append(sorted, c)
	}
	slices.SortFunc(sorted, func(a, b content) int {
		switch {
		case b.version.Less(a.version):
			return -1
		case a.version.Less(b.version):
			return 1
		default:
			return 0
		}
	})
	kept := make([]content, 0, len(sorted))
	for _, c := range sorted {
		dominated := false
		for _, newerOne := range kept {
			if c.on.within(newerOne.on) {
				dominated = true
				break
			}
		}
		if !dominated {
			kept = append(kept, c)
		}
	}
	return kept
}

func (s *Store) mergeSnapshotBatch(t *txn, selfID ServerID, pb preparedSnapshotBatch) error {
	b := pb.info
	const around = `SELECT (SELECT version FROM batch WHERE origin = ?1 AND seq = ?2),
		(SELECT version FROM batch WHERE origin = ?1 AND seq < ?2 ORDER BY seq DESC LIMIT 1),
		(SELECT version FROM batch WHERE origin = ?1 AND seq > ?2 ORDER BY seq LIMIT 1)`
	var same, before, after []byte
	if _, err := t.get(around, []any{b.Origin.bytes(), int64(b.Seq)}, &same, &before, &after); err != nil { //nolint:gosec // G115: at most maxSequence
		return err
	}
	conflict := (same != nil && versionOf(same) != b.Version) ||
		(same == nil && before != nil && !versionOf(before).Less(b.Version)) ||
		(same == nil && after != nil && !b.Version.Less(versionOf(after)))
	if conflict {
		if b.Origin == selfID {
			return fmt.Errorf("batch %d of server %s: %w", b.Seq, b.Origin, ErrDuplicateServerID)
		}
		return fmt.Errorf("batch %d of server %s: %w", b.Seq, b.Origin, ErrSequence)
	}
	if same != nil {
		return nil
	}
	version := b.Version.bytes()
	if _, err := t.exec("INSERT INTO batch (version, origin, seq, author, source, time) VALUES (?, ?, ?, ?, ?, ?)",
		version, b.Origin.bytes(), int64(b.Seq), b.Author, string(b.Source), b.Time.UnixMilli()); err != nil { //nolint:gosec // G115: at most maxSequence
		return err
	}
	for _, c := range pb.changes {
		args := append([]any{version, c.index, string(c.Op)}, c.Key.changeArgs()...)
		if _, err := t.exec(`INSERT INTO change (version, position, op, zone, view, name, type, kind, account, id,
			value, meta, previous, previous_meta, previous_version, zone_created, account_created, group_created, private, seen)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			append(args, c.value, c.meta, c.previous, c.previousMeta, c.PreviousVersion.bytes(),
				c.Created.Zone.bytes(), c.Created.Account.bytes(), c.Created.Group.bytes(),
				len(c.Private) > 0 || c.PrivateOmitted, c.Seen.bytes())...); err != nil {
			return err
		}
	}
	return nil
}

func sortedKeys(m map[Key]struct{}) []Key {
	out := make([]Key, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.SortFunc(out, func(a, b Key) int {
		return cmp.Or(
			cmp.Compare(a.Kind, b.Kind),
			a.Zone.Compare(b.Zone),
			cmp.Compare(a.View, b.View),
			a.Name.Compare(b.Name),
			cmp.Compare(a.Type, b.Type),
			cmp.Compare(a.Account, b.Account),
			cmp.Compare(a.ID, b.ID),
		)
	})
	return out
}
