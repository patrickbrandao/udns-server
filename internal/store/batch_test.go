package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// A batch that no server makes is refused whole, whatever this server has, and the one that
// comes in its place later goes in.
func TestMalformedBatch(t *testing.T) {
	from, to := newServer(t), newServer(t)
	zone := from.commit(t, newZone(testZone, rr(testZone, "www", dns.TypeA, "192.0.2.1"))...)
	good := from.after(time.Second).commit(t, rr(testZone, "www", dns.TypeA, "192.0.2.2"), rr(testZone, "x", dns.TypeTXT, "x"),
		data(Key{Kind: KindServer, ID: "s1"}, `{}`, ""))
	token := Key{Kind: KindToken, Account: "ana", ID: "t1"}
	set := func(b *Batch) *Change { return &b.Changes[0] }
	for what, test := range map[string]struct {
		damage func(*Batch)
		want   error
	}{
		"no origin":          {func(b *Batch) { b.Origin = 0 }, ErrHeader},
		"version of another": {func(b *Batch) { b.Version.Server++ }, ErrHeader},
		"sequence 0":         {func(b *Batch) { b.Seq = 0 }, ErrHeader},
		"sequence too large": {func(b *Batch) { b.Seq = math.MaxUint64 }, ErrHeader},
		"version after 2106": {func(b *Batch) { b.Version.Time = maxVersionTime + 1 }, ErrHeader},
		"version of 64 bits": {func(b *Batch) { b.Version.Time = math.MaxUint64 }, ErrHeader},
		"no time":            {func(b *Batch) { b.Time = time.Time{} }, ErrHeader},
		"time after 2106":    {func(b *Batch) { b.Time = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC) }, ErrHeader},
		"author":             {func(b *Batch) { b.Author = "\xff" }, ErrText},
		"source":             {func(b *Batch) { b.Source = "a b" }, ErrText},
		"no changes":         {func(b *Batch) { b.Changes = nil }, ErrNoItems},
		"too many changes":   {func(b *Batch) { b.Changes = slices.Repeat(b.Changes, 400) }, ErrTooManyItems},
		"too large": {func(b *Batch) {
			b.Changes = append(b.Changes, Change{Key: token, Op: OpPut, Value: Value{Data: []byte(`{}`)}, Private: make(Private, MaxBatchSize)})
		}, ErrItemSize},
		"too large together": {func(b *Batch) {
			for _, id := range []string{"a", "b", "c"} {
				b.Changes = append(b.Changes, Change{Key: Key{Kind: KindAccount, Account: id}, Op: OpCreate, Value: Value{Data: []byte(`{}`)},
					Created: Creations{Account: b.Version}, Private: make(Private, MaxItemSize-2)})
			}
		}, ErrBatchSize},
		"repeated":                   {func(b *Batch) { b.Changes = append(b.Changes, b.Changes[1]) }, ErrRepeated},
		"kind":                       {func(b *Batch) { set(b).Key.Kind = "x" }, ErrKind},
		"outside the zone":           {func(b *Batch) { set(b).Key.Zone = name("x.com.") }, dns.ErrOutOfZone},
		"operation":                  {func(b *Batch) { set(b).Op = "x" }, ErrOperation},
		"set created":                {func(b *Batch) { set(b).Op = OpCreate }, ErrOperation},
		"put without value":          {func(b *Batch) { set(b).Value = Value{} }, ErrOperation},
		"delete with value":          {func(b *Batch) { set(b).Op = OpDelete }, ErrOperation},
		"other name":                 {func(b *Batch) { set(b).Value = rr(testZone, "y", dns.TypeA, "192.0.2.1").Value }, ErrValueKey},
		"type 0":                     {func(b *Batch) { set(b).Key.Type = 0 }, dns.ErrRRsetType},
		"record of 64 KB":            {func(b *Batch) { set(b).Value.Raw = &RawRRset{Data: [][]byte{make([]byte, 65536)}} }, ErrRecordSize},
		"two kinds of value":         {func(b *Batch) { set(b).Value.Data = []byte(`{}`) }, ErrValueKind},
		"previous value":             {func(b *Batch) { set(b).Previous = Value{Data: []byte(`{}`)} }, ErrValueKind},
		"previous version":           {func(b *Batch) { set(b).PreviousVersion = b.Version }, ErrHeader},
		"private of a set":           {func(b *Batch) { set(b).Private = Private("x") }, ErrPrivate},
		"no creation of the zone":    {func(b *Batch) { set(b).Created = Creations{} }, ErrHeader},
		"creation of no account":     {func(b *Batch) { set(b).Created.Account = zone.Version }, ErrHeader},
		"creation of no zone":        {func(b *Batch) { b.Changes[2].Created.Zone = zone.Version }, ErrHeader},
		"creation after the batch":   {func(b *Batch) { set(b).Created.Zone.Time = b.Version.Time + 1 }, ErrHeader},
		"creation that is not there": {func(b *Batch) { set(b).Created.Zone = b.Version }, ErrHeader},
		"creation older than the zone": {func(b *Batch) {
			b.Changes = append(b.Changes, Change{Key: ZoneKey(name("y.com.")), Op: OpCreate, Value: Value{Data: []byte(`{}`)}, Created: Creations{Zone: zone.Version}})
		}, ErrHeader},
		"no creation of an account": {func(b *Batch) { b.Changes = append(b.Changes, Change{Key: token, Op: OpDelete}) }, ErrHeader},
		"private left out of a set": {func(b *Batch) { set(b).PrivateOmitted = true }, ErrPrivate},
		"private left out of a zone": {func(b *Batch) {
			b.Changes = append(b.Changes, Change{Key: ZoneKey(name(testZone)), Op: OpPut, Value: Value{Data: []byte(`{}`)}, Created: set(b).Created, PrivateOmitted: true})
		}, ErrPrivate},
		"private left out of a permission": {func(b *Batch) {
			b.Changes = append(b.Changes, Change{Key: Key{Kind: KindPermission, Zone: name(testZone), Account: "ana"}, Op: OpPut, Value: Value{Data: []byte(`{}`)},
				Created: Creations{Zone: zone.Version, Account: zone.Version}, PrivateOmitted: true})
		}, ErrPrivate},
		"private left out of a server": {func(b *Batch) { b.Changes[2].PrivateOmitted = true }, ErrPrivate},
		"private of a server":          {func(b *Batch) { b.Changes[2].Private = Private("x") }, ErrPrivate},
		"seen in an edit":              {func(b *Batch) { set(b).Seen = zone.Version }, ErrHeader},
		"seen by who deletes a set": {func(b *Batch) {
			set(b).Op, set(b).Value, set(b).Seen = OpDelete, Value{}, zone.Version
		}, ErrHeader},
		"seen after the deletion": {func(b *Batch) {
			b.Changes = append(b.Changes, Change{Key: ZoneKey(name(testZone)), Op: OpDelete, Created: set(b).Created, Seen: b.Version})
		}, ErrHeader},
		"private left out of a deletion": {func(b *Batch) {
			b.Changes[2].Op, b.Changes[2].Value, b.Changes[2].PrivateOmitted = OpDelete, Value{}, true
		}, ErrPrivate},
		"private and left out": {func(b *Batch) {
			b.Changes = append(b.Changes, Change{Key: Key{Kind: KindAccount, Account: "ana"}, Op: OpCreate, Value: Value{Data: []byte(`{}`)},
				Created: Creations{Account: b.Version}, Private: Private("x"), PrivateOmitted: true})
		}, ErrPrivate},
		"not JSON": {func(b *Batch) { b.Changes[2].Value.Data = []byte("{\"a\":\"\xff\"}") }, ErrData},
	} {
		bad := good
		bad.Changes = slices.Clone(good.Changes)
		test.damage(&bad)
		to.unchanged(t, what, func() {
			_, err := to.Apply(t.Context(), bad)
			var invalid *InvalidError
			if !errors.As(err, &invalid) || !errors.Is(err, test.want) {
				t.Errorf("%s: %v", what, err)
			}
		})
	}
	to.receive(t, good, zone)
	if diff := difference(to.dumped(t), from.dumped(t)); diff != "" {
		t.Errorf("after the good ones: %s", diff)
	}
}

// A server of another version of the program may make sets that this one does not accept. They
// count as any other for what wins, go on as they came, and are used once the program accepts
// them.
func TestOtherVersion(t *testing.T) {
	newer, older := newServer(t), newServer(t)
	noTXT := errors.New("no TXT in this version")
	accept := older.accept
	older.accept = func(k Key, raw RawRRset) (dns.RRset, error) {
		if k.Type == dns.TypeTXT {
			return dns.RRset{}, noTXT
		}
		return accept(k, raw)
	}
	older.commit(t, newZone(testZone, rr(testZone, "www", dns.TypeA, "192.0.2.1"), rr(testZone, "alias", dns.TypeCNAME, "www"))...)
	newer.pull(t, older)
	b := newer.after(time.Second).commit(t, rr(testZone, "www", dns.TypeTXT, "new"), rr(testZone, "alias", dns.TypeCNAME), rr(testZone, "alias", dns.TypeTXT, "new"))
	r := older.receive(t, b)
	if len(r.Rejected) != 2 || !errors.Is(&r.Rejected[0], noTXT) || r.Rejected[0].Key != b.Changes[0].Key || len(r.Changed) != 3 {
		t.Errorf("result: %+v", r)
	}
	if item := older.item(t, b.Changes[0].Key); item.Active || item.Value.RRset != nil || !errors.Is(item.Value.Rejected, noTXT) {
		t.Errorf("a set not accepted is in use: %+v", item)
	}
	older.after(2*time.Second).commit(t, rr(testZone, "x", dns.TypeA, "192.0.2.1"))
	expect(t, "the older version", older.show(t, testZone), "alias.example.com. TXT 1 records (rejected: no TXT in this version); "+
		"www.example.com. 300 A 192.0.2.1; www.example.com. TXT 1 records (rejected: no TXT in this version); x.example.com. 300 A 192.0.2.1")
	zone := ZoneKey(name(testZone))
	if _, sets, err := older.ZoneAt(t.Context(), zone, VersionAt(older.clock)); err != nil || len(sets) != 6 || sets[2].Active || !sets[3].Active {
		t.Errorf("the zone at an instant: %v %v", sets, err)
	}
	if _, err := older.tryCommit(t.Context(), rr(testZone, "x", dns.TypeTXT, "x")); !errors.Is(err, noTXT) {
		t.Errorf("an edit that this version does not accept: %v", err)
	}

	// A third server gets from the older one the same that the newer one made.
	third := newServer(t)
	third.pull(t, older)
	newer.pull(t, older)
	for _, s := range []*server{older, third} {
		if diff := difference(s.dumped(t), newer.dumped(t)); diff != "" {
			t.Error(diff)
		}
	}
	older.accept = accept // the program was updated, and so it started again
	if err := older.loadZones(t.Context()); err != nil {
		t.Fatal(err)
	}
	expect(t, "after the update", older.show(t, testZone), newer.show(t, testZone))

	// What no version accepts is kept too, whatever it is, and takes nothing away from the zone.
	raw := func(k Key, data ...string) Change {
		c := Change{Key: k, Op: OpPut, Value: Value{Raw: &RawRRset{TTL: math.MaxUint32}}}
		for _, d := range data {
			c.Value.Raw.Data = append(c.Value.Raw.Data, []byte(d))
		}
		c.Created = older.created(t, k)
		return c
	}
	top := name(testZone)
	www := name("www." + testZone)
	strange := Batch{BatchInfo: BatchInfo{Origin: 7, Seq: 1, Version: Version{Time: milliseconds(testStart.Add(time.Hour)), Server: 7},
		Author: "x", Source: "some-later-source", Time: testStart}, Changes: []Change{
		raw(RRsetKey(top, top, dns.TypeCNAME), "\x00"), raw(RRsetKey(top, www, dns.TypeA), "xyz"), raw(RRsetKey(top, www, dns.TypeSOA)),
		raw(RRsetKey(top, www, dns.TypeMX), "", "\x00"), raw(RRsetKey(top, www, dns.TypeANY), "x", "x"), raw(RRsetKey(top, www, dns.TypeDNSKEY), "x"),
		raw(RRsetKey(top, name("big."+testZone), dns.TypeTXT), strings.Repeat("x", 65535)),
		raw(RRsetKey(top, top, dns.TypeMX), strings.Repeat("\xff", 40)),
	}}
	before := older.item(t, RRsetKey(top, top, dns.TypeNS))
	rejected := len(strange.Changes)
	// No server makes these two together, but the rule says which one is active: not the CNAME.
	for _, item := range []EditItem{rr(testZone, "tie", dns.TypeCNAME, "www"), rr(testZone, "tie", dns.TypeA, "192.0.2.1")} {
		strange.Changes = append(strange.Changes, Change{Key: item.Key, Op: OpPut, Value: item.Value, Created: older.created(t, item.Key)})
	}
	if r := older.receive(t, strange); len(r.Rejected) != rejected {
		t.Errorf("rejected: %v", r.Rejected)
	}
	tie := name("tie." + testZone)
	if older.item(t, RRsetKey(top, tie, dns.TypeCNAME)).Active || !older.item(t, RRsetKey(top, tie, dns.TypeA)).Active {
		t.Error("the CNAME is active at the same version")
	}
	if after := older.item(t, before.Key); !after.Active || after.Version != before.Version {
		t.Errorf("NS of the zone: %+v", after)
	}
	sent, err := older.Batches(t.Context(), 7, 0, 10)
	if err != nil || len(sent) != 1 {
		t.Fatal(sent, err)
	}
	third.pull(t, older)
	if diff := difference(third.dumped(t), older.dumped(t)); diff != "" {
		t.Error(diff)
	}
	// The user may delete it, and write over it.
	older.after(2*time.Hour).commit(t, rr(testZone, "www", dns.TypeA, "192.0.2.9"), rr(testZone, "@", dns.TypeCNAME), rr(testZone, "www", dns.TypeANY))
	if item := older.item(t, RRsetKey(top, www, dns.TypeA)); !item.Active || item.Value.Rejected != nil {
		t.Errorf("the set written over: %+v", item)
	}
	if _, err := older.Commit(t.Context(), Edit{Author: "ana", Source: SourceWeb, Items: []EditItem{{Key: RRsetKey(top, name("z."+testZone), dns.TypeA),
		Value: sent[0].Changes[1].Value}}}); !errors.Is(err, sent[0].Changes[1].Value.Rejected) {
		t.Errorf("restoring what is not accepted: %v", err)
	}
}

// Two batches with one number, or versions that go back, come from two servers with the same
// identity. The second one is refused, and not mixed with the first.
func TestSequenceUsedTwice(t *testing.T) {
	from, to := newServer(t), newServer(t)
	var batches []Batch
	batches = append(batches, from.commit(t, newZone(testZone)...))
	for i := range 4 {
		batches = append(batches, from.after(time.Second).commit(t, rr(testZone, "www", dns.TypeA, fmt.Sprintf("192.0.2.%d", i))))
	}
	to.receive(t, batches[0], batches[1], batches[4])
	for what, damage := range map[string]func(*Batch){
		"the same number":           func(b *Batch) { b.Seq = 2 },
		"older than the one before": func(b *Batch) { b.Version = batches[1].Version; b.Version.Time-- },
		"the version before":        func(b *Batch) { b.Version = batches[1].Version },
		"newer than the one after":  func(b *Batch) { b.Version = batches[4].Version; b.Version.Time++ },
	} {
		bad := batches[2]
		for i := range bad.Changes {
			bad.Changes[i].PreviousVersion = Version{}
		}
		damage(&bad)
		to.unchanged(t, what, func() {
			if _, err := to.Apply(t.Context(), bad); !errors.Is(err, ErrSequence) {
				t.Errorf("%s: %v", what, err)
			}
		})
	}
	have, err := to.Received(t.Context())
	if err != nil || have[from.ServerID()] != 2 {
		t.Errorf("received with a hole: %v %v", have, err)
	}
	to.receive(t, batches[3], batches[2])
	if have, err = to.Received(t.Context()); err != nil || have[from.ServerID()] != 5 {
		t.Errorf("received without a hole: %v %v", have, err)
	}

}

func TestKnownBatches(t *testing.T) {
	ctx := t.Context()
	from, to, withGap := newServer(t), newServer(t), newServer(t)

	var batches []Batch
	batches = append(batches, from.commit(t, newZone(testZone)...))
	for i := range 4 {
		batches = append(batches, from.after(time.Second).commit(t, rr(testZone, "www", dns.TypeA, fmt.Sprintf("192.0.2.%d", i+1))))
	}
	to.receive(t, batches...)
	withGap.receive(t, batches[0], batches[1], batches[4]) // have=2, highest=5, seq 5 stored

	// Empty input returns (nil, nil).
	if got, err := to.KnownBatches(ctx, nil); err != nil || got != nil {
		t.Fatalf("KnownBatches(nil) = (%v, %v), want (nil, nil)", got, err)
	}

	// Stored batches: exact match vs divergent version vs unknown vs invalid headers.
	divergent2 := batches[1].BatchInfo
	divergent2.Version.Time++
	divergentCounter2 := batches[1].BatchInfo
	divergentCounter2.Version.Counter++
	unknown6 := batches[4].BatchInfo
	unknown6.Seq = 6
	unknown6.Version.Time += 1000
	zeroOrigin := batches[0].BatchInfo
	zeroOrigin.Origin = 0
	zeroSeq := batches[0].BatchInfo
	zeroSeq.Seq = 0
	hugeSeq := batches[0].BatchInfo
	hugeSeq.Seq = maxSequence + 1
	wrongServer := batches[0].BatchInfo
	wrongServer.Version.Server++
	zeroVersion := batches[0].BatchInfo
	zeroVersion.Version = Version{}
	hugeTime := batches[0].BatchInfo
	hugeTime.Version.Time = maxVersionTime + 1

	inputs := []BatchInfo{
		batches[0].BatchInfo,
		batches[1].BatchInfo,
		divergent2,
		divergentCounter2,
		unknown6,
		zeroOrigin,
		zeroSeq,
		hugeSeq,
		wrongServer,
		zeroVersion,
		hugeTime,
	}
	want := []bool{true, true, false, false, false, false, false, false, false, false, false}
	got, err := to.KnownBatches(ctx, inputs)
	if err != nil {
		t.Fatalf("KnownBatches stored: %v", err)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("KnownBatches stored = %v, want %v", got, want)
	}

	// Out-of-order stored batch above origin.have (seq 5 in withGap where have=2).
	divergent5 := batches[4].BatchInfo
	divergent5.Version.Time++
	gapGot, err := withGap.KnownBatches(ctx, []BatchInfo{
		batches[4].BatchInfo, // stored out-of-order match -> true
		divergent5,           // stored out-of-order mismatch -> false
		batches[2].BatchInfo, // missing gap seq 3 -> false
	})
	if err != nil {
		t.Fatalf("KnownBatches gap: %v", err)
	}
	if !slices.Equal(gapGot, []bool{true, false, false}) {
		t.Fatalf("KnownBatches gap = %v, want [true false false]", gapGot)
	}

	// Purged batches: seq 1, seq 3, and seq 5 deleted from batch table while origin.have stays 5.
	mustExec(t, to.Store, "DELETE FROM batch WHERE origin = ? AND seq IN (1, 3, 5)", from.ServerID().bytes())

	// seq 3 sits between stored seq 2 (batches[1]) and stored seq 4 (batches[3]).
	seq3EqBefore := batches[2].BatchInfo
	seq3EqBefore.Version = batches[1].Version
	seq3LtBefore := batches[2].BatchInfo
	seq3LtBefore.Version = batches[1].Version
	seq3LtBefore.Version.Time--
	seq3EqAfter := batches[2].BatchInfo
	seq3EqAfter.Version = batches[3].Version
	seq3GtAfter := batches[2].BatchInfo
	seq3GtAfter.Version = batches[3].Version
	seq3GtAfter.Version.Time++

	// seq 1 sits before stored seq 2 (batches[1]).
	seq1EqAfter := batches[0].BatchInfo
	seq1EqAfter.Version = batches[1].Version
	seq1GtAfter := batches[0].BatchInfo
	seq1GtAfter.Version = batches[1].Version
	seq1GtAfter.Version.Time++

	// seq 5 sits after stored seq 4 (batches[3]), with origin.have == 5.
	seq5EqBefore := batches[4].BatchInfo
	seq5EqBefore.Version = batches[3].Version
	seq5LtBefore := batches[4].BatchInfo
	seq5LtBefore.Version = batches[3].Version
	seq5LtBefore.Version.Time--

	purgedInputs := []BatchInfo{
		batches[2].BatchInfo, // seq 3 original V3 (V2 < V3 < V4) -> true
		seq3EqBefore,         // seq 3 == V2 -> false (ErrSequence)
		seq3LtBefore,         // seq 3 < V2 -> false (ErrSequence)
		seq3EqAfter,          // seq 3 == V4 -> false (ErrSequence)
		seq3GtAfter,          // seq 3 > V4 -> false (ErrSequence)
		batches[0].BatchInfo, // seq 1 original V1 (< V2) -> true
		seq1EqAfter,          // seq 1 == V2 -> false (ErrSequence)
		seq1GtAfter,          // seq 1 > V2 -> false (ErrSequence)
		batches[4].BatchInfo, // seq 5 original V5 (> V4, seq <= have) -> true
		seq5EqBefore,         // seq 5 == V4 -> false (ErrSequence)
		seq5LtBefore,         // seq 5 < V4 -> false (ErrSequence)
		batches[1].BatchInfo, // seq 2 still stored -> true
	}
	purgedWant := []bool{true, false, false, false, false, true, false, false, true, false, false, true}
	purgedGot, err := to.KnownBatches(ctx, purgedInputs)
	if err != nil {
		t.Fatalf("KnownBatches purged: %v", err)
	}
	if !slices.Equal(purgedGot, purgedWant) {
		t.Fatalf("KnownBatches purged = %v, want %v", purgedGot, purgedWant)
	}

	// Zero writer contention: KnownBatches must succeed via s.view while s.writer holds BEGIN IMMEDIATE.
	writerConn, err := to.writer.Conn(ctx)
	if err != nil {
		t.Fatalf("acquire writer conn: %v", err)
	}
	if _, err := writerConn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		_ = writerConn.Close()
		t.Fatalf("BEGIN IMMEDIATE: %v", err)
	}
	readCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	gotDuringWrite, err := to.KnownBatches(readCtx, []BatchInfo{batches[1].BatchInfo, divergent2})
	_, _ = writerConn.ExecContext(ctx, "ROLLBACK")
	_ = writerConn.Close()
	if err != nil {
		t.Fatalf("KnownBatches blocked by active writer transaction: %v", err)
	}
	if !slices.Equal(gotDuringWrite, []bool{true, false}) {
		t.Fatalf("KnownBatches during write = %v, want [true false]", gotDuringWrite)
	}

	// Canceled context fails with context.Canceled.
	canceledCtx, cancelNow := context.WithCancel(ctx)
	cancelNow()
	if _, err := to.KnownBatches(canceledCtx, []BatchInfo{batches[1].BatchInfo}); !errors.Is(err, context.Canceled) {
		t.Fatalf("KnownBatches(canceled) err = %v, want context.Canceled", err)
	}

	// Closed store fails with ErrClosed.
	closedSrv := newServer(t)
	if err := closedSrv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := closedSrv.KnownBatches(ctx, []BatchInfo{batches[1].BatchInfo}); !errors.Is(err, ErrClosed) {
		t.Fatalf("KnownBatches(closed) err = %v, want ErrClosed", err)
	}
}

// Batches with the identity of this server that this one did not make are refused with an error of
// their own, change nothing, and do not stop its edits.
func TestIdentityUsedTwice(t *testing.T) {
	from, to := newServer(t), newServer(t)
	from.commit(t, newZone(testZone)...)
	from.commit(t, rr(testZone, "a", dns.TypeA, "192.0.2.1"))
	to.pull(t, from)
	closeTest(t, from.Store)
	old := &server{clock: testStart.Add(time.Minute)} // a copy of its data folder, put back later
	for s, dir := range map[*server]string{from: from.dir.path, old: copyFiles(t, from.dir.path)} {
		again, err := Open(t.Context(), dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { closeTest(t, again) })
		s.Store = again
		s.now = func() time.Time { return s.clock }
	}
	from.after(time.Second).commit(t, rr(testZone, "b", dns.TypeA, "192.0.2.1"))
	to.pull(t, from)
	batches, err := to.Batches(t.Context(), from.ServerID(), 0, 10)
	if err != nil || len(batches) != 3 {
		t.Fatal(batches, err)
	}
	old.receive(t, batches[:2]...)
	forged := batches[2]
	forged.Seq = maxSequence
	refuses := func(what string, b Batch) {
		t.Helper()
		old.unchanged(t, what, func() {
			if _, err := old.Apply(t.Context(), b); !errors.Is(err, ErrIdentity) || errors.Is(err, ErrSequence) {
				t.Errorf("%s: %v", what, err)
			}
		})
	}
	refuses("a batch that this server no longer has", batches[2])
	refuses("the last number", forged)
	made := old.commit(t, rr(testZone, "c", dns.TypeA, "192.0.2.1"))
	if made.Seq != 3 {
		t.Errorf("batch %d after what the others sent", made.Seq)
	}
	refuses("another batch with the same number", batches[2])
	if _, err := to.Apply(t.Context(), made); !errors.Is(err, ErrSequence) {
		t.Errorf("its batch in another server: %v", err)
	}
	// No number is left: it is not the edit that is wrong.
	mustExec(t, old.Store, "UPDATE origin SET highest = ?", int64(maxSequence))
	_, err = old.tryCommit(t.Context(), rr(testZone, "d", dns.TypeA, "192.0.2.1"))
	var invalid *InvalidError
	if !errors.Is(err, ErrIdentity) || errors.As(err, &invalid) {
		t.Errorf("without numbers: %v", err)
	}
}

// The private parts are in the item and in what goes to the other servers, and nowhere else.
func TestPrivate(t *testing.T) {
	s := newServer(t)
	account := Key{Kind: KindAccount, Account: "ana"}
	key := Key{Kind: KindTSIGKey, Zone: name(testZone), Account: "ana", ID: "k1"}
	first, second, secret := fmt.Sprintf("%x", randomBytes(16)), fmt.Sprintf("%x", randomBytes(16)), string(randomBytes(32))
	created := s.commit(t, append(newZone(testZone), data(account, `{"n":1}`, first), data(key, `{}`, secret))...)
	get := func(k Key) string {
		t.Helper()
		private, err := s.Private(t.Context(), k)
		if err != nil {
			t.Fatal(err)
		}
		return string(private)
	}
	// The private part stays when the edit says nothing of it, and goes with the new batch.
	update := s.commit(t, data(account, `{"n":2}`, ""))
	if got := get(account); got != first || string(update.Changes[0].Private) != first {
		t.Error("the edit of an account lost its private part")
	}
	s.commit(t, data(account, `{"n":3}`, second))
	if get(account) != second || get(key) != secret {
		t.Error("private parts differ from the ones written")
	}

	// What a new server gets no longer has what was replaced, and that makes no difference.
	again, err := s.Batches(t.Context(), s.ServerID(), 0, 10)
	if err != nil || len(again) != 3 {
		t.Fatal(again, err)
	}
	if string(created.Changes[3].Private) != first || len(again[0].Changes[3].Private) != 0 || len(again[1].Changes[0].Private) != 0 ||
		string(again[2].Changes[0].Private) != second || string(again[0].Changes[4].Private) != secret {
		t.Error("private parts of the batches")
	}
	other := newServer(t)
	other.receive(t, again...)
	if diff := difference(other.dumped(t), s.dumped(t)); diff != "" {
		t.Error("the other server is not the same") // without what differs: it is private
	}

	// An empty one that is not nil removes it.
	if _, err := s.Commit(t.Context(), Edit{Author: "ana", Source: SourceCLI, Items: []EditItem{
		{Key: account, Base: s.item(t, account).Version, Value: Value{Data: []byte(`{"n":4}`)}, Private: Private{}}}}); err != nil {
		t.Fatal(err)
	}
	if got := get(account); got != "" {
		t.Error("the private part was not removed")
	}

	// Nothing that can be read in the history, nor printed, has them.
	s.commit(t, data(account, `{"n":5}`, first))
	history, err := s.History(t.Context(), HistoryQuery{Kinds: []Kind{KindAccount}})
	if err != nil || len(history) != 5 {
		t.Fatalf("%d batches: %v", len(history), err)
	}
	tsig, err := s.History(t.Context(), HistoryQuery{Kinds: []Kind{KindTSIGKey}, Zone: name(testZone)})
	if err != nil || len(tsig) != 1 || len(tsig[0].Changes) != 1 || tsig[0].Changes[0].Key != key {
		t.Fatalf("history of the key: %v %v", tsig, err)
	}
	for _, b := range append(history, tsig...) {
		for _, c := range b.Changes {
			if c.Private != nil {
				t.Error("the history has a private part")
			}
		}
	}
	numbers := strings.Trim(fmt.Sprintf("%d", []byte(first)[:4]), "[]")
	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%x", "%q", "%d"} {
		text := fmt.Sprintf(format, created.Changes[3].Private) + fmt.Sprintf(format, created.Changes[3])
		if strings.Contains(text, first) || strings.Contains(text, fmt.Sprintf("%x", first)) || strings.Contains(text, numbers) {
			t.Errorf("%s shows the private part", format)
		}
	}
	for _, private := range []string{first, second, secret} {
		if files := findBytes(t, s.dir.path, []byte(private)); len(files) > 0 {
			t.Errorf("a private part is as it is in %v", files)
		}
	}

	// Deleting the item removes even the encrypted one, also from what goes to other servers.
	s.commit(t, data(account, "", ""))
	if got := queryInt(t, s.Store, "SELECT count(*) FROM item WHERE private IS NOT NULL"); got != 0 {
		t.Errorf("%d private parts left", got)
	}
	for _, k := range []Key{account, key} {
		if _, err := s.Private(t.Context(), k); !errors.Is(err, ErrNotFound) {
			t.Errorf("private part of %s: %v", k, err)
		}
	}
	// One copied to another item does not open.
	s.commit(t, data(account, `{}`, first), data(Key{Kind: KindAccount, Account: "bob"}, `{}`, second))
	mustExec(t, s.Store, "UPDATE item SET private = (SELECT private FROM item WHERE account = 'ana') WHERE account = 'bob'")
	if _, err := s.Private(t.Context(), Key{Kind: KindAccount, Account: "bob"}); !errors.Is(err, ErrSecretDamaged) {
		t.Errorf("private part of another item: %v", err)
	}
}

func historyText(batches []HistoryBatch) string {
	var out []string
	for _, b := range batches {
		text := b.Author + " " + string(b.Source)
		for _, c := range b.Changes {
			text += fmt.Sprintf(" [%s %s", c.Op, c.Key.Kind)
			if c.Key.Kind == KindRRset {
				text += " " + c.Key.Name.String()
			}
			for i, v := range []Value{c.Previous, c.Value} {
				if v.RRset != nil {
					text += []string{" was ", " is "}[i]
					for r := range v.RRset.Records() {
						text += string(dns.AppendData(nil, v.RRset.Type, r.Data))
					}
				}
			}
			if c.Overridden {
				text += " overridden"
			}
			text += "]"
		}
		out = append(out, text)
	}
	return strings.Join(out, "\n")
}

func TestHistory(t *testing.T) {
	a, b := newServer(t), newServer(t)
	www := RRsetKey(name(testZone), name("www."+testZone), dns.TypeA)
	a.commit(t, append(newZone(testZone, rr(testZone, "www", dns.TypeA, "192.0.2.1"))[:3:3], data(Key{Kind: KindAccount, Account: "ana"}, `{}`, ""))...)
	a.after(time.Second).commit(t, rr(testZone, "www", dns.TypeA, "192.0.2.1"), rr(testZone, "x", dns.TypeA, "192.0.2.9"))
	b.pull(t, a)
	a.after(time.Second).commit(t, rr(testZone, "www", dns.TypeA, "192.0.2.2"))
	b.after(5*time.Second).commit(t, rr(testZone, "www", dns.TypeA, "192.0.2.3")) // without knowing
	b.pull(t, a)
	b.commit(t, rr(testZone, "www", dns.TypeA))
	a.pull(t, b)

	const want = `ana web [delete rrset www.example.com. was 192.0.2.3]
ana web [put rrset www.example.com. was 192.0.2.1 is 192.0.2.3]
ana web [put rrset www.example.com. was 192.0.2.1 is 192.0.2.2 overridden]
ana web [put rrset www.example.com. is 192.0.2.1]`
	owner := www.Name
	for _, s := range []*server{a, b} {
		q := HistoryQuery{Kinds: []Kind{KindRRset}, Zone: name(testZone), Name: &owner, Type: dns.TypeA}
		all, err := s.History(t.Context(), q)
		if err != nil {
			t.Fatal(err)
		}
		expect(t, "history of a set", historyText(all), want)
		// By pages.
		var pages []HistoryBatch
		for q.Limit = 3; ; {
			page, err := s.History(t.Context(), q)
			if err != nil {
				t.Fatal(err)
			}
			if len(page) == 0 {
				break
			}
			pages = append(pages, page...)
			q.Before = page[len(page)-1].Version
		}
		expect(t, "by pages", historyText(pages), want)
	}
	// Only the kinds asked for, of the zone asked for.
	zone, err := a.History(t.Context(), HistoryQuery{Kinds: []Kind{KindZone, KindRRset}, Zone: name("Example.COM.")})
	if err != nil || len(zone) != 5 || len(zone[4].Changes) != 3 || zone[4].Time != testStart || zone[4].Seq != 1 || zone[4].Origin != a.ServerID() {
		t.Errorf("history of the zone: %v %v", zone, err)
	}
	if got, err := a.History(t.Context(), HistoryQuery{Kinds: []Kind{KindRRset}, Zone: name("other.com.")}); err != nil || len(got) != 0 {
		t.Errorf("history of another zone: %v %v", got, err)
	}
	if _, err := a.History(t.Context(), HistoryQuery{Zone: name(testZone)}); !errors.Is(err, ErrKind) {
		t.Errorf("history of no kind: %v", err)
	}

	// Restoring is a new batch with the old value.
	restored := a.commit(t, EditItem{Key: www, Value: zone[2].Changes[0].Value})
	expect(t, "restored", a.show(t, testZone), "www.example.com. 300 A 192.0.2.2; x.example.com. 300 A 192.0.2.9")
	if len(restored.Changes) != 1 || restored.Changes[0].PreviousVersion != zone[0].Version {
		t.Errorf("restored: %+v", restored)
	}

	// Who creates the zone again knows of what was there before: nothing more is overridden.
	a.commit(t, data(ZoneKey(name(testZone)), "", ""))
	a.commit(t, newZone(testZone, rr(testZone, "www", dns.TypeA, "192.0.2.5"))...)
	all, err := a.History(t.Context(), HistoryQuery{Kinds: []Kind{KindZone, KindRRset}, Zone: name(testZone)})
	if text := historyText(all); err != nil || strings.Count(text, "overridden") != 1 || !strings.Contains(text, "is 192.0.2.2 overridden") {
		t.Errorf("after the zone was created again: %v\n%s", err, text)
	}
}

// The zone of any version can be read again, also after it is deleted and created again, and
// also when the batches that made it are no longer kept.
func TestZoneAt(t *testing.T) {
	s := newServer(t)
	zone := ZoneKey(name(testZone))
	type moment struct {
		at   Version
		want string
	}
	var moments []moment
	text := func(value Value, sets []Item) string {
		out := []string{string(value.Data)}
		for _, set := range sets {
			if set.Key.Type != dns.TypeSOA && set.Key.Type != dns.TypeNS {
				out = append(out, itemText(set))
			}
		}
		return strings.Join(out, "; ")
	}
	step := func(items ...EditItem) {
		t.Helper()
		b := s.after(time.Second).commit(t, items...)
		want := "gone"
		if item, err := s.Item(t.Context(), zone); err == nil {
			want = string(item.Value.Data)
			if sets := s.show(t, testZone); sets != "" {
				want += "; " + sets
			}
		}
		moments = append(moments, moment{b.Version, want})
	}
	check := func(what string, moments []moment) {
		t.Helper()
		for _, m := range moments {
			value, sets, err := s.ZoneAt(t.Context(), zone, m.at)
			got := text(value, sets)
			switch {
			case errors.Is(err, ErrNotFound):
				got = "gone"
			case err != nil:
				t.Fatal(err)
			case len(sets) < 2:
				t.Errorf("%s: without SOA and NS", what)
			}
			expect(t, what, got, m.want)
		}
	}
	moments = append(moments, moment{VersionAt(s.clock), "gone"})
	step(newZone(testZone, rr(testZone, "www", dns.TypeA, "192.0.2.1"), rr(testZone, "old", dns.TypeA, "192.0.2.7"))...)
	step(rr(testZone, "www", dns.TypeA, "192.0.2.2"))
	old := len(moments)
	step(data(zone, `{"x":1}`, ""), rr(testZone, "www", dns.TypeA), rr(testZone, "txt", dns.TypeTXT, "1"))
	step(rr(testZone, "www", dns.TypeA, "192.0.2.3"))
	step(data(zone, "", ""))
	step(newZone(testZone, rr(testZone, "www", dns.TypeA, "192.0.2.4"))...)
	step(rr(testZone, "www", dns.TypeA, "192.0.2.5"), rr(testZone, "txt", dns.TypeTXT, "2"))
	step(data(zone, "", ""))
	check("with the whole history", moments)

	mustExec(t, s.Store, "DELETE FROM batch WHERE version <= ?", moments[old-1].at.bytes())
	if got := queryInt(t, s.Store, "SELECT count(*) FROM change WHERE version <= ?", moments[old-1].at.bytes()); got != 0 {
		t.Errorf("%d changes without a batch", got)
	}
	check("with the history cut", moments[old-1:])

	if _, _, err := s.ZoneAt(t.Context(), ZoneKey(name("other.com.")), moments[1].at); !errors.Is(err, ErrNotFound) {
		t.Errorf("another zone: %v", err)
	}
	if _, _, err := s.ZoneAt(t.Context(), Key{Kind: KindServer, ID: "x"}, moments[1].at); !errors.Is(err, ErrKind) {
		t.Errorf("not a zone: %v", err)
	}
}

func TestItems(t *testing.T) {
	s := newServer(t)
	var items []EditItem
	for _, zone := range []string{"b.test.", "a.test.", "x.a.test."} {
		items = append(items, newZone(zone, rr(zone, "www", dns.TypeA, "192.0.2.1"), rr(zone, "WWW", dns.TypeTXT, "x"), rr(zone, "a.www", dns.TypeA, "192.0.2.1"))...)
	}
	a, b, ana, bob := name("a.test."), name("b.test."), "ana", "bob"
	for _, k := range []Key{{Kind: KindAccount, Account: ana}, {Kind: KindAccount, Account: bob}, {Kind: KindPermission, Zone: a, Account: ana},
		{Kind: KindPermission, Zone: b, Account: ana}, {Kind: KindPermission, Zone: b, Account: bob}, {Kind: KindToken, Account: ana, ID: "t1"},
		{Kind: KindToken, Account: ana, ID: "t2"}, {Kind: KindServer, ID: "s"}} {
		items = append(items, data(k, `{ "a" : 1 }`, ""))
	}
	items = append(items, EditItem{Key: ZoneViewKey(a, "lan"), Value: Value{Data: []byte(`{"priority":100,"networks":["10.0.0.0/8"]}`)}})
	lanOnly := rr("a.test.", "only-here", dns.TypeA, "192.0.2.1")
	lanOnly.Key.View = "lan"
	items = append(items, lanOnly)
	s.commit(t, items...)

	owner := name("www.a.TEST.")
	for what, test := range map[string]struct {
		q    Query
		want string
	}{
		"zones":                     {Query{Kind: KindZone}, "zone a.test.; zone a.test. view lan; zone x.a.test.; zone b.test."},
		"one zone":                  {Query{Kind: KindZone, Zone: &b}, "zone b.test."},
		"sets":                      {Query{Kind: KindRRset, Zone: &b}, "@ NS; @ SOA; www.b.test. A; www.b.test. TXT; a.www.b.test. A"},
		"sets of a view":            {Query{Kind: KindRRset, Zone: &a, View: "lan", Type: dns.TypeA}, "only-here.a.test. A"},
		"sets of a name":            {Query{Kind: KindRRset, Zone: &a, Name: &owner}, "www.a.test. A; www.a.test. TXT"},
		"sets of a type":            {Query{Kind: KindRRset, Zone: &a, Type: dns.TypeA}, "www.a.test. A; a.www.a.test. A"},
		"permissions":               {Query{Kind: KindPermission}, "permission a.test. ana; permission b.test. ana; permission b.test. bob"},
		"permissions of an account": {Query{Kind: KindPermission, Account: ana}, "permission a.test. ana; permission b.test. ana"},
		"permissions of a zone":     {Query{Kind: KindPermission, Zone: &b}, "permission b.test. ana; permission b.test. bob"},
		"tokens":                    {Query{Kind: KindToken, Account: ana}, "token ana t1; token ana t2"},
		"token":                     {Query{Kind: KindToken, ID: "t2"}, "token ana t2"},
		"servers":                   {Query{Kind: KindServer}, "server s"},
		"TSIG keys":                 {Query{Kind: KindTSIGKey}, ""},
	} {
		for _, limit := range []int{0, 1, 2} {
			var got []string
			q := test.q
			for q.Limit = limit; ; {
				page, err := s.Items(t.Context(), q)
				if err != nil {
					t.Fatal(err)
				}
				for _, item := range page {
					text := item.Key.String()
					if item.Key.Kind == KindRRset {
						text = strings.Replace(item.Key.Name.String(), item.Key.Zone.String(), "@", len(strings.Split(item.Key.Name.String(), "."))&1) + " " + item.Key.Type.String()
						if item.Key.Name != item.Key.Zone {
							text = item.Key.Name.String() + " " + item.Key.Type.String()
						}
					}
					got = append(got, text)
					q.After = &item.Key
					if one, err := s.Item(t.Context(), item.Key); err != nil || one.Version != item.Version || one.Key != item.Key {
						t.Errorf("%s: %v %v", item.Key, one, err)
					}
				}
				if limit == 0 || len(page) < limit {
					break
				}
			}
			expect(t, fmt.Sprintf("%s by %d", what, limit), strings.Join(got, "; "), test.want)
		}
	}
	expect(t, "JSON", string(s.item(t, Key{Kind: KindServer, ID: "s"}).Value.Data), `{"a":1}`)

	if _, err := s.Items(t.Context(), Query{Kind: "x"}); !errors.Is(err, ErrKind) {
		t.Errorf("unknown kind: %v", err)
	}
	if _, err := s.Items(t.Context(), Query{Kind: KindRRset}); !errors.Is(err, ErrKeyFields) {
		t.Errorf("sets of every zone: %v", err)
	}
	bad := Key{Kind: KindServer, ID: "a b"}
	if _, err := s.Item(t.Context(), bad); !errors.Is(err, ErrText) {
		t.Errorf("item of an invalid key: %v", err)
	}
	if _, err := s.Private(t.Context(), bad); !errors.Is(err, ErrText) {
		t.Errorf("private part of an invalid key: %v", err)
	}
}

// A database damaged in a way that SQLite does not notice gives an error, never a wrong value.
func TestDamagedRows(t *testing.T) {
	zone := name(testZone)
	for what, test := range map[string]struct {
		damage string
		read   func(s *server) error
	}{
		"set": {"UPDATE rrset SET value = x'00000001000500'", func(s *server) error {
			_, err := s.Items(t.Context(), Query{Kind: KindRRset, Zone: &zone})
			return err
		}},
		"short set": {"UPDATE rrset SET value = x'00'", func(s *server) error {
			_, err := s.tryCommit(t.Context(), rr(testZone, "x", dns.TypeA, "192.0.2.1"), rr(testZone, "@", dns.TypeNS, "ns2"))
			return err
		}},
		"name of a set": {"UPDATE rrset SET name = x'0000' WHERE type = 2", func(s *server) error {
			_, err := s.Items(t.Context(), Query{Kind: KindRRset, Zone: &zone})
			return err
		}},
		"name of a zone": {"UPDATE item SET zone = x'0000'", func(s *server) error {
			_, err := s.Items(t.Context(), Query{Kind: KindZone})
			return err
		}},
		"history": {"UPDATE change SET value = x'00' WHERE type = 2", func(s *server) error {
			_, err := s.History(t.Context(), HistoryQuery{Kinds: []Kind{KindRRset}, Zone: zone})
			return err
		}},
		"batch to send": {"UPDATE change SET previous = x'00' WHERE type = 2", func(s *server) error {
			_, err := s.Batches(t.Context(), s.ServerID(), 0, 10)
			return err
		}},
		"name in the history": {"UPDATE change SET name = x'0000' WHERE type = 2", func(s *server) error {
			_, err := s.Batches(t.Context(), s.ServerID(), 0, 10)
			return err
		}},
		"zone of the past": {"UPDATE rrset SET value = x'00'; UPDATE change SET value = x'00'", func(s *server) error {
			_, _, err := s.ZoneAt(t.Context(), ZoneKey(zone), VersionAt(s.clock))
			return err
		}},
		"private part": {"UPDATE item SET private = x'00' WHERE kind = 'account'", func(s *server) error {
			_, err := s.tryCommit(t.Context(), data(Key{Kind: KindAccount, Account: "ana"}, `{}`, ""))
			if errors.Is(err, ErrSecretDamaged) {
				return ErrCorrupt
			}
			return err
		}},
	} {
		s := newServer(t)
		s.commit(t, append(newZone(testZone), data(Key{Kind: KindAccount, Account: "ana"}, `{}`, "x"))...)
		mustExec(t, s.Store, test.damage)
		if err := test.read(s); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: %v", what, err)
		}
	}
}

// A database of the first version of the schema, the only one before items, gets them.
func TestItemsMigration(t *testing.T) {
	dir := t.TempDir()
	closeTest(t, openTest(t, dir, 1))
	s, err := Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer closeTest(t, s)
	srv := &server{Store: s, clock: testStart}
	srv.commit(t, newZone(testZone)...)
	if !exists(t, s.dir.path+"/"+copyFile(1)) {
		t.Error("the database was not copied before the migration")
	}
	if got := (pool{s.writer}).run(t, "PRAGMA integrity_check"); got != "ok" {
		t.Error(got)
	}
}

func TestAudit084MarshalWireBatchNoHTMLEscapeExpansion(t *testing.T) {
	// A batch carrying '<', '>' and '&' in DNS names and JSON metadata must not expand 6x
	// via Go's default HTML-escaping json.Marshal and must round-trip faithfully.
	ampLabel := strings.Repeat("&", 50)
	zname, err := dns.ParseName(ampLabel + ".example.")
	if err != nil {
		t.Fatal(err)
	}
	rr, err := dns.ParseRRset(zname, dns.TypeTXT, 300, []string{`"hello"`}, zname)
	if err != nil {
		t.Fatal(err)
	}
	b := Batch{
		BatchInfo: BatchInfo{
			Version: Version{Time: 1_700_000_000_000, Server: 1},
			Origin:  1,
			Seq:     1,
			Author:  "admin",
			Source:  SourceAPI,
			Time:    time.Unix(1_700_000_000, 0).UTC(),
		},
		Changes: []Change{{
			Key:   RRsetKey(zname, zname, dns.TypeTXT),
			Value: Value{RRset: &rr, Meta: &RRsetMeta{Comment: "a < b & c > d"}},
		}},
	}
	raw, err := MarshalWireBatch(b)
	if err != nil {
		t.Fatalf("MarshalWireBatch: %v", err)
	}
	if bytes.Contains(raw, []byte(`\u0026`)) || bytes.Contains(raw, []byte(`\u003c`)) || bytes.Contains(raw, []byte(`\u003e`)) {
		t.Fatalf("MarshalWireBatch escaped HTML characters unexpectedly: %s", raw)
	}
	got, err := UnmarshalWireBatch(raw)
	if err != nil {
		t.Fatalf("UnmarshalWireBatch: %v", err)
	}
	if len(got.Changes) != 1 || got.Changes[0].Value.Meta == nil || got.Changes[0].Value.Meta.Comment != "a < b & c > d" {
		t.Fatalf("round-trip mismatch: %+v", got.Changes)
	}
}
