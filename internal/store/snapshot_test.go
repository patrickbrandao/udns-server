package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// Standard encoding/json on Private must stay redacted and refuse unmarshaling, while
// MarshalWireBatch/UnmarshalWireBatch and MarshalWireSnapshot/UnmarshalWireSnapshot intentionally
// transmit Created, PrivateOmitted and decrypted Private bytes for the TLS sync channel.
func TestWireBatchAndSnapshotSerialization(t *testing.T) {
	s := newServer(t)
	acc := Key{Kind: KindAccount, Account: "alice"}
	tsig := Key{Kind: KindTSIGKey, Zone: name(testZone), Account: "alice", ID: "k1"}
	privAcc := fmt.Sprintf("%x", randomBytes(16))
	privTSIG := fmt.Sprintf("%x", randomBytes(16))

	zBatch := s.commit(t, append(newZone(testZone, rr(testZone, "a\\000b", dns.TypeTXT, "hello")),
		data(acc, `{"role":"admin"}`, privAcc),
		data(tsig, `{"alg":"hmac-sha256"}`, privTSIG))...)
	// Include a deletion of a zone with Seen populated and a change with PrivateOmitted = true.
	delBatch := s.after(time.Second).commit(t, EditItem{Key: ZoneKey(name(testZone))})
	omittedBatch := zBatch
	omittedBatch.Changes = slices.Clone(zBatch.Changes)
	for i := range omittedBatch.Changes {
		if omittedBatch.Changes[i].Key == tsig {
			omittedBatch.Changes[i].Private = nil
			omittedBatch.Changes[i].PrivateOmitted = true
		}
	}

	// Standard encoding/json must NEVER leak raw Private bytes and must refuse to unmarshal Private.
	stdJSON, err := json.Marshal(zBatch)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stdJSON), privAcc) || strings.Contains(string(stdJSON), privTSIG) {
		t.Fatalf("standard json.Marshal leaked secret: %s", stdJSON)
	}
	if !strings.Contains(string(stdJSON), hiddenPrivate) {
		t.Fatalf("standard json.Marshal did not redact Private: %s", stdJSON)
	}
	var stdDecoded Batch
	if err := json.Unmarshal(stdJSON, &stdDecoded); err == nil {
		t.Fatal("standard json.Unmarshal accepted Private, want error")
	}

	// Wire round-trip preserves Created, Private, PrivateOmitted, Previous, PreviousVersion, Seen, escaped names.
	for name, b := range map[string]Batch{
		"create_with_secrets": zBatch,
		"delete_with_seen":    delBatch,
		"private_omitted":     omittedBatch,
	} {
		wire, err := MarshalWireBatch(b)
		if err != nil {
			t.Fatalf("%s MarshalWireBatch: %v", name, err)
		}
		got, err := UnmarshalWireBatch(wire)
		if err != nil {
			t.Fatalf("%s UnmarshalWireBatch: %v", name, err)
		}
		if got.BatchInfo != b.BatchInfo || len(got.Changes) != len(b.Changes) {
			t.Fatalf("%s header mismatch: got %+v, want %+v", name, got.BatchInfo, b.BatchInfo)
		}
		for i := range b.Changes {
			gc, wc := got.Changes[i], b.Changes[i]
			if gc.Key != wc.Key || gc.Op != wc.Op || gc.Created != wc.Created ||
				gc.PrivateOmitted != wc.PrivateOmitted || gc.PreviousVersion != wc.PreviousVersion ||
				gc.Seen != wc.Seen || !bytes.Equal(gc.Private.Reveal(), wc.Private.Reveal()) {
				t.Errorf("%s change %d mismatch:\ngot  %+v (priv=%q)\nwant %+v (priv=%q)",
					name, i, gc, gc.Private.Reveal(), wc, wc.Private.Reveal())
			}
		}
	}

	// Also test root zone (.) round-trip and Value with RRset only (Raw == nil).
	rootZoneBatch := Batch{
		BatchInfo: zBatch.BatchInfo,
		Changes: []Change{{
			Key:     RRsetKey(dns.Name{}, dns.Name{}, dns.TypeNS),
			Op:      OpPut,
			Value:   rr(".", ".", dns.TypeNS, "ns1.root-servers.net.").Value,
			Created: Creations{Zone: zBatch.Version},
		}},
	}
	rootZoneBatch.Changes[0].Value.Raw = nil
	wireRoot, err := MarshalWireBatch(rootZoneBatch)
	if err != nil {
		t.Fatal(err)
	}
	gotRoot, err := UnmarshalWireBatch(wireRoot)
	if err != nil {
		t.Fatal(err)
	}
	if !gotRoot.Changes[0].Key.Zone.IsRoot() || gotRoot.Changes[0].Value.Raw == nil || len(gotRoot.Changes[0].Value.Raw.Data) != 1 {
		t.Errorf("root zone round-trip mismatch: %+v", gotRoot.Changes[0])
	}

	// Wire batch error cases.
	for label, payload := range map[string][]byte{
		"non-utf8":         {0xff, 0xfe},
		"oversized":        bytes.Repeat([]byte(" "), MaxWireMessageSize+1),
		"bad json":         []byte(`{`),
		"bad origin":       []byte(`{"origin":"bad","seq":1,"version":"00000000000000000000000000000001","source":"api","time":1,"changes":[]}`),
		"bad version":      []byte(`{"origin":"0000000000000001","seq":1,"version":"bad","source":"api","time":1,"changes":[]}`),
		"bad key zone":     []byte(`{"origin":"0000000000000001","seq":1,"version":"00000000000000010000000000000001","source":"api","time":1,"changes":[{"key":{"kind":"zone","zone":"a..b"},"op":"put"}]}`),
		"bad key name":     []byte(`{"origin":"0000000000000001","seq":1,"version":"00000000000000010000000000000001","source":"api","time":1,"changes":[{"key":{"kind":"rrset","zone":"example.com.","name":"a..b"},"op":"put"}]}`),
		"both rrset+data":  []byte(`{"origin":"0000000000000001","seq":1,"version":"00000000000000010000000000000001","source":"api","time":1,"changes":[{"key":{"kind":"zone","zone":"example.com."},"op":"put","value":{"rrset":{"ttl":60,"data":[]},"data":{}}}]}`),
		"empty value obj":  []byte(`{"origin":"0000000000000001","seq":1,"version":"00000000000000010000000000000001","source":"api","time":1,"changes":[{"key":{"kind":"zone","zone":"example.com."},"op":"put","value":{}}]}`),
		"bad created zone": []byte(`{"origin":"0000000000000001","seq":1,"version":"00000000000000010000000000000001","source":"api","time":1,"changes":[{"key":{"kind":"zone","zone":"example.com."},"op":"put","created":{"zone":"bad"}}]}`),
		"bad created acc":  []byte(`{"origin":"0000000000000001","seq":1,"version":"00000000000000010000000000000001","source":"api","time":1,"changes":[{"key":{"kind":"account","account":"a"},"op":"put","created":{"account":"bad"}}]}`),
		"bad prev version": []byte(`{"origin":"0000000000000001","seq":1,"version":"00000000000000010000000000000001","source":"api","time":1,"changes":[{"key":{"kind":"zone","zone":"example.com."},"op":"put","previous_version":"bad"}]}`),
		"bad seen":         []byte(`{"origin":"0000000000000001","seq":1,"version":"00000000000000010000000000000001","source":"api","time":1,"changes":[{"key":{"kind":"zone","zone":"example.com."},"op":"delete","seen":"bad"}]}`),
	} {
		if _, err := UnmarshalWireBatch(payload); err == nil {
			t.Errorf("UnmarshalWireBatch(%s) succeeded, want error", label)
		}
	}

	// Bad value on marshal (both Data and Raw set).
	badValBatch := zBatch
	badValBatch.Changes = []Change{{Key: acc, Op: OpPut, Value: Value{Data: []byte(`{}`), Raw: &RawRRset{}}}}
	if _, err := MarshalWireBatch(badValBatch); !errors.Is(err, ErrValueKind) {
		t.Errorf("MarshalWireBatch(both Data+Raw) = %v, want ErrValueKind", err)
	}

	// Standard encoding/json on SnapshotChunk must also redact Private.
	snapChunk := SnapshotChunk{
		Seq:   0,
		Start: true,
		End:   true,
		Items: []SnapshotItem{{Key: acc, Version: zBatch.Version, Value: Value{Data: []byte(`{}`)}, Private: Private(privAcc)}},
	}
	stdSnap, err := json.Marshal(snapChunk)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stdSnap), privAcc) {
		t.Fatalf("standard json.Marshal(SnapshotChunk) leaked secret: %s", stdSnap)
	}
	var stdSnapOut SnapshotChunk
	if err := json.Unmarshal(stdSnap, &stdSnapOut); err == nil {
		t.Fatal("standard json.Unmarshal(SnapshotChunk) accepted Private, want error")
	}

	// Wire snapshot error cases.
	for label, payload := range map[string][]byte{
		"non-utf8":     {0xff},
		"oversized":    bytes.Repeat([]byte(" "), MaxWireMessageSize+1),
		"bad json":     []byte(`{`),
		"bad clock":    []byte(`{"seq":0,"start":true,"end":true,"clock":"bad"}`),
		"bad received": []byte(`{"seq":0,"start":true,"end":true,"received":{"bad":1}}`),
		"bad item":     []byte(`{"seq":0,"start":true,"end":true,"items":[{"key":{"kind":"account","account":"a"},"version":"bad"}]}`),
		"bad rrset":    []byte(`{"seq":0,"start":true,"end":true,"rrsets":[{"key":{"kind":"rrset","zone":"example.com.","name":"a.example.com.","type":1},"version":"bad"}]}`),
		"bad reserve":  []byte(`{"seq":0,"start":true,"end":true,"reserve":[{"key":{"kind":"account","account":"a"},"version":"bad"}]}`),
		"bad dropped":  []byte(`{"seq":0,"start":true,"end":true,"dropped":[{"key":{"kind":"rrset","zone":"example.com.","name":"a.example.com.","type":1},"version":"bad"}]}`),
		"bad batch":    []byte(`{"seq":0,"start":true,"end":true,"batches":[{"origin":"bad"}]}`),
	} {
		if _, err := UnmarshalWireSnapshot(payload); err == nil {
			t.Errorf("UnmarshalWireSnapshot(%s) succeeded, want error", label)
		}
	}
}

func exportWireChunks(t *testing.T, s *Store) []SnapshotChunk {
	t.Helper()
	var wireChunks [][]byte
	if err := s.ExportSnapshot(t.Context(), func(c SnapshotChunk) error {
		b, err := MarshalWireSnapshot(c)
		if err != nil {
			return err
		}
		if len(b) >= MaxWireMessageSize {
			return fmt.Errorf("chunk %d size %d >= %d", c.Seq, len(b), MaxWireMessageSize)
		}
		wireChunks = append(wireChunks, b)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	out := make([]SnapshotChunk, len(wireChunks))
	for i, raw := range wireChunks {
		c, err := UnmarshalWireSnapshot(raw)
		if err != nil {
			t.Fatalf("unmarshal chunk %d: %v", i, err)
		}
		out[i] = c
	}
	return out
}

func TestSnapshotEmptyStore(t *testing.T) {
	ctx := t.Context()
	src, dst := newServer(t), newServer(t)

	if err := src.ExportSnapshot(ctx, nil); !errors.Is(err, ErrSnapshot) {
		t.Fatalf("ExportSnapshot(nil) = %v, want ErrSnapshot", err)
	}

	chunks := exportWireChunks(t, src.Store)
	if len(chunks) != 1 || !chunks[0].Start || !chunks[0].End || chunks[0].Seq != 0 {
		t.Fatalf("empty snapshot chunks = %+v", chunks)
	}
	if dst.FirstCopyDone() {
		t.Fatal("dst FirstCopyDone = true before import")
	}
	if err := dst.ImportSnapshot(ctx, chunks); err != nil {
		t.Fatal(err)
	}
	if !dst.FirstCopyDone() {
		t.Fatal("dst FirstCopyDone = false after empty snapshot import")
	}
	// Verify first_copy_done = 1 is persisted in SQLite across restart.
	dir := dst.dir.path
	closeTest(t, dst.Store)
	reopened, err := Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	dst.Store = reopened
	if !dst.FirstCopyDone() {
		t.Fatal("dst FirstCopyDone = false after reopen following ImportSnapshot")
	}
	if diff := difference(src.dumped(t), dst.dumped(t)); diff != "" {
		t.Fatalf("empty snapshot mismatch:%s", diff)
	}
}

// Complex full snapshot: all 9 item kinds, tombstones, rejected RRsets, CNAME conflicts,
// missing private parts, decrypted/re-encrypted secrets, dropped_rrset, reserve, multi-chunk
// streaming, ZoneAt history, Signer invocation, and subscription Missed notification.
func TestSnapshotFullStateAndMultiChunk(t *testing.T) {
	ctx := t.Context()
	a, b := newServer(t), newServer(t)

	acc := Key{Kind: KindAccount, Account: "alice"}
	tok := Key{Kind: KindToken, Account: "alice", ID: "t1"}
	perm := Key{Kind: KindPermission, Zone: name(testZone), Account: "alice"}
	tsig := Key{Kind: KindTSIGKey, Zone: name(testZone), Account: "alice", ID: "ts1"}
	dkey := Key{Kind: KindDNSSECKey, Zone: name(testZone), ID: "dk1"}
	dplan := Key{Kind: KindDNSSEC, Zone: name(testZone), ID: "plan"}
	srv := Key{Kind: KindServer, ID: "srv1"}
	goneZone := "deleted.example."

	privAcc := fmt.Sprintf("%x", randomBytes(16))
	privTok := fmt.Sprintf("%x", randomBytes(16))
	privTSIG := fmt.Sprintf("%x", randomBytes(16))
	privDNSSEC := fmt.Sprintf("%x", randomBytes(16))

	// Create all 9 item kinds and a second zone to delete (generating dropped_rrset).
	a.commit(t, append(newZone(testZone,
		rr(testZone, "www", dns.TypeA, "192.0.2.1"),
		rr(testZone, "tomb", dns.TypeTXT, "gone-soon")),
		data(acc, `{"role":"admin"}`, privAcc),
		data(tok, `{"scope":"all"}`, privTok),
		data(perm, `{"role":"editor"}`, ""),
		data(tsig, `{"alg":"hmac-sha256"}`, privTSIG),
		data(dkey, `{"algorithm":13}`, privDNSSEC),
		data(dplan, `{"nsec3":true}`, ""),
		data(srv, `{"addresses":["192.0.2.10:2054"]}`, ""))...)
	b.pull(t, a)
	// Concurrent CNAME vs A conflict on clash.example.com.
	a.after(time.Second).commit(t, rr(testZone, "clash", dns.TypeA, "192.0.2.2"))
	bCname := b.after(2*time.Second).commit(t, rr(testZone, "clash", dns.TypeCNAME, "www.example.com."))

	// Delete an RRset (RRset tombstone).
	a.after(time.Second).commit(t, rr(testZone, "tomb", dns.TypeTXT))

	// Create a zone, record its time, then delete it (produces dropped_rrset + zone floor).
	goneCreated := a.after(time.Second).commit(t, newZone(goneZone, rr(goneZone, "old", dns.TypeA, "192.0.2.50"))...)
	a.after(time.Second).commit(t, EditItem{Key: ZoneKey(name(goneZone))})

	// Concurrent creation of a third zone from b to create a reserve entry on a!
	const resZone = "reserve.example."
	a.after(time.Second).commit(t, newZone(resZone, rr(resZone, "r", dns.TypeA, "192.0.2.10"))...)
	b.clock = a.clock.Add(2 * time.Second)
	bRes := b.commit(t, newZone(resZone, rr(resZone, "r", dns.TypeA, "192.0.2.20"))...)
	a.after(5*time.Second).commit(t, rr(resZone, "r", dns.TypeA, "192.0.2.30"))
	a.receive(t, bRes, bCname) // b's r (newer zone_created, older version) lands in a's reserve!

	b.pull(t, a)

	// Add an item with missing private part from b.
	missingTok := Key{Kind: KindToken, Account: "alice", ID: "missing-priv"}
	bMiss := b.after(time.Second).commit(t, data(missingTok, `{"scope":"read"}`, "never-sent-secret"))
	bMiss.Changes[0].Private = nil
	bMiss.Changes[0].PrivateOmitted = true
	a.receive(t, bMiss)

	// Add a rejected RRset from another version (D-0034).
	noTXT := errors.New("no TXT here")
	bFuture := b.after(time.Second).commit(t, rr(testZone, "future", dns.TypeTXT, "future-version"))
	a.accept = func(k Key, raw RawRRset) (dns.RRset, error) {
		if k.Name == name("future."+testZone) {
			return dns.RRset{}, noTXT
		}
		return acceptRRset(k, raw)
	}
	a.receive(t, bFuture)

	// Force small chunk budget so ExportSnapshot produces multiple chunks.
	a.snapshotBudget = 1200

	// Emit error aborts ExportSnapshot cleanly.
	boom := errors.New("network write failed")
	if err := a.ExportSnapshot(ctx, func(SnapshotChunk) error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("ExportSnapshot emit error = %v, want boom", err)
	}

	chunks := exportWireChunks(t, a.Store)
	if len(chunks) < 3 {
		t.Fatalf("expected >= 3 chunks with small budget, got %d", len(chunks))
	}
	for i, c := range chunks {
		if c.Seq != i || c.Start != (i == 0) || c.End != (i == len(chunks)-1) {
			t.Errorf("chunk %d framing wrong: Seq=%d Start=%v End=%v", i, c.Seq, c.Start, c.End)
		}
	}

	// Import into a brand-new server with its own master key, a subscriber, and a DNSSEC signer!
	dst := newServer(t)
	dst.accept = a.accept
	sub := dst.Subscribe()
	defer sub.Close()

	signedZones := map[Key]string{}
	if _, err := dst.SetSigner(ctx, func(_ context.Context, z ZoneToSign) (*dns.Zone, error) {
		priv, err := z.Private("dk1")
		if err != nil {
			return nil, err
		}
		signedZones[z.Key] = string(priv.Reveal())
		return z.Zone, nil
	}); err != nil {
		t.Fatal(err)
	}

	dst.clock = a.clock
	if err := dst.ImportSnapshot(ctx, chunks); err != nil {
		t.Fatal(err)
	}
	if !dst.FirstCopyDone() {
		t.Fatal("FirstCopyDone = false after ImportSnapshot")
	}

	// Subscription notified with Missed = true.
	select {
	case <-sub.Ready():
	default:
		t.Fatal("subscription not notified after ImportSnapshot")
	}
	if ch := sub.Take(); !ch.Missed {
		t.Errorf("subscription Take().Missed = false, want true")
	}

	// Signer saw decrypted DNSSEC key sealed under dst's own master key.
	if got := signedZones[ZoneKey(name(testZone))]; got != privDNSSEC {
		t.Errorf("signer saw DNSSEC private %q, want %q", got, privDNSSEC)
	}

	// Full state comparison between a and dst.
	if diff := difference(a.dumped(t), dst.dumped(t)); diff != "" {
		t.Fatalf("snapshot state mismatch:%s", diff)
	}

	// Verify secrets were re-encrypted under dst's master key (no plaintext secret in dst's folder!).
	for _, privVal := range []string{privAcc, privTok, privTSIG, privDNSSEC} {
		if found := findBytes(t, dst.dir.path, []byte(privVal)); len(found) > 0 {
			t.Errorf("plaintext secret found in dst files: %v", found)
		}
	}
	for k, want := range map[Key]string{
		acc:  privAcc,
		tok:  privTok,
		tsig: privTSIG,
		dkey: privDNSSEC,
	} {
		priv, err := dst.Private(ctx, k)
		if err != nil || string(priv.Reveal()) != want {
			t.Errorf("dst.Private(%s) = (%q, %v), want %q", k, priv.Reveal(), err, want)
		}
	}

	// Missing private mark preserved.
	if _, err := dst.Private(ctx, missingTok); !errors.Is(err, ErrPrivateMissing) {
		t.Errorf("dst.Private(missingTok) = %v, want ErrPrivateMissing", err)
	}
	missItems, missRes, err := dst.CountMissingPrivate(ctx)
	if err != nil || missItems != 1 || missRes != 0 {
		t.Errorf("CountMissingPrivate = (%d, %d, %v), want (1, 0, nil)", missItems, missRes, err)
	}

	// Received summary preserved.
	recA, err := a.Received(ctx)
	if err != nil {
		t.Fatal(err)
	}
	recDst, err := dst.Received(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(recA) != fmt.Sprint(recDst) {
		t.Errorf("Received mismatch: dst=%v, a=%v", recDst, recA)
	}

	// ZoneAt works on deleted zone using imported dropped_rrset!
	_, setsAt, err := dst.ZoneAt(ctx, ZoneKey(name(goneZone)), goneCreated.Version)
	if err != nil {
		t.Fatalf("dst.ZoneAt(goneZone) = %v", err)
	}
	if !slices.ContainsFunc(setsAt, func(it Item) bool { return it.Key.Name == name("old."+goneZone) }) {
		t.Errorf("dst.ZoneAt(goneZone) missing old.%s: %+v", goneZone, setsAt)
	}

	// In-memory DNS zones serve the imported data (and not the deleted zone).
	if dst.Zones().Find(name(testZone), dns.TypeSOA) == nil {
		t.Error("dst.Zones() missing testZone")
	}
	if dst.Zones().Find(name(goneZone), dns.TypeSOA) != nil {
		t.Error("dst.Zones() still serves deleted zone")
	}
}

// Importing a snapshot into a NON-EMPTY diverged server converges without regressing newer items,
// fills missing private parts, preserves local secrets, respects higher floors in both directions,
// and keeps concurrent reserve entries matching batch replay.
func TestSnapshotMergeConvergenceIntoNonEmptyStore(t *testing.T) {
	ctx := t.Context()
	a, b, ref := newServer(t), newServer(t), newServer(t)

	// Shared initial state on a, b, ref.
	acc := Key{Kind: KindAccount, Account: "bob"}
	b0 := a.commit(t, append(newZone(testZone,
		rr(testZone, "newer-on-b", dns.TypeA, "192.0.2.1"),
		rr(testZone, "newer-on-a", dns.TypeA, "192.0.2.1")),
		data(acc, `{"v":1}`, "initial-secret"))...)
	b1 := a.after(time.Second).commit(t, newZone("del-on-a.example.", rr("del-on-a.example.", "x", dns.TypeA, "192.0.2.2"))...)
	b2 := a.after(time.Second).commit(t, newZone("del-on-b.example.", rr("del-on-b.example.", "y", dns.TypeA, "192.0.2.3"))...)
	b.receive(t, b0, b1, b2)
	ref.receive(t, b0, b1, b2)

	// Divergent edits on a and b!
	b.clock = a.clock.Add(2 * time.Second)
	bNewerOnB := b.commit(t, rr(testZone, "newer-on-b", dns.TypeA, "192.0.2.99"))
	bDelOnB := b.after(time.Second).commit(t, EditItem{Key: ZoneKey(name("del-on-b.example."))})
	// Concurrent zone creation on b.
	const dualZone = "dual.example."
	bDual := b.after(time.Second).commit(t, newZone(dualZone, rr(dualZone, "w", dns.TypeA, "192.0.2.41"))...)

	a.clock = b.clock.Add(2 * time.Second)
	aNewerOnA := a.commit(t, rr(testZone, "newer-on-a", dns.TypeA, "192.0.2.88"))
	aDelOnA := a.after(time.Second).commit(t, EditItem{Key: ZoneKey(name("del-on-a.example."))})
	aDual := a.after(time.Second).commit(t, newZone(dualZone, rr(dualZone, "w", dns.TypeA, "192.0.2.42"))...)

	// Missing private part on b for an item whose secret IS on a!
	tokFill := Key{Kind: KindToken, Account: "bob", ID: "fillme"}
	aTok := a.after(time.Second).commit(t, data(tokFill, `{"k":1}`, "recovered-via-snapshot"))
	aTokOmitted := aTok
	aTokOmitted.Changes = slices.Clone(aTok.Changes)
	aTokOmitted.Changes[0].Private = nil
	aTokOmitted.Changes[0].PrivateOmitted = true
	b.receive(t, aTokOmitted) // b has tokFill with private_missing = 1

	// Re-apply all batches onto ref to obtain the exact reference converged state!
	ref.clock = a.clock
	ref.receive(t, bNewerOnB, bDelOnB, bDual, aNewerOnA, aDelOnA, aDual, aTok)

	// Now merge a's snapshot into b (which already has newer-on-b, del-on-b, bDual, and missing private)!
	b.clock = a.clock
	chunks := exportWireChunks(t, a.Store)
	if err := b.ImportSnapshot(ctx, chunks); err != nil {
		t.Fatal(err)
	}

	// b must match ref on EVERY item, RRset, reserve, and private part!
	if diff := difference(b.dumped(t), ref.dumped(t)); diff != "" {
		t.Fatalf("merged snapshot diverged from batch replay:%s", diff)
	}
	priv, err := b.Private(ctx, tokFill)
	if err != nil || string(priv.Reveal()) != "recovered-via-snapshot" {
		t.Errorf("missing private not filled by snapshot: (%q, %v)", priv.Reveal(), err)
	}
	if b.Zones().Find(name("del-on-a.example."), dns.TypeSOA) != nil {
		t.Error("zone deleted in snapshot is still served")
	}
	if b.Zones().Find(name("del-on-b.example."), dns.TypeSOA) != nil {
		t.Error("zone deleted locally was resurrected by older snapshot")
	}
}

// Full-reserve displaced marking per specs/008:88-89: displaced marks are not transmitted in the
// snapshot; receiver marks all changes of items with full reserve so subsequent deletions refill
// the reserve and converge identically to the sender.
func TestSnapshotFullReserveDisplacedRefill(t *testing.T) {
	ctx := t.Context()
	const limit = 2
	sender := newServer(t)
	sender.maxReserve = limit

	// Create 5 distinct concurrent creations of the same zone from 5 separate origins, with
	// descending creations and ascending versions so all 4 older ones compete for reserve (cap 2).
	const z = "crowded.example."
	origins := make([]*server, 5)
	for i := range origins {
		origins[i] = newServer(t)
	}
	var createBatches []Batch
	var rrBatches []Batch
	for i, o := range origins {
		o.clock = testStart.Add(time.Duration(i+1) * time.Minute)
		cb := o.commit(t, newZone(z)...)
		createBatches = append(createBatches, cb)
	}
	// Make RRset edits in REVERSE order of creation time so older-created zones have NEWER versions!
	for i := len(origins) - 1; i >= 0; i-- {
		origins[i].clock = testStart.Add(time.Duration(10+(len(origins)-i)) * time.Minute)
		rb := origins[i].commit(t, rr(z, "x", dns.TypeA, fmt.Sprintf("192.0.2.%d", i+1)))
		rrBatches = append(rrBatches, rb)
	}

	sender.clock = testStart.Add(20 * time.Minute)
	for _, b := range createBatches {
		sender.receive(t, b)
	}
	for _, b := range rrBatches {
		sender.receive(t, b)
	}

	// Confirm sender's reserve for x is full (len == limit) and some changes were displaced.
	xKey := RRsetKey(name(z), name("x."+z), dns.TypeA)
	if got := queryInt(t, sender.Store, "SELECT count(*) FROM reserve WHERE name = ?", nameKey(xKey.Name)); got != limit {
		t.Fatalf("sender reserve count = %d, want %d", got, limit)
	}
	if got := queryInt(t, sender.Store, "SELECT count(*) FROM change WHERE displaced = 1 AND name = ?", nameKey(xKey.Name)); got == 0 {
		t.Fatal("expected displaced changes on sender")
	}

	// Export snapshot from sender and import into fresh receiver (with same maxReserve).
	receiver := newServer(t)
	receiver.maxReserve = limit
	receiver.clock = sender.clock
	chunks := exportWireChunks(t, sender.Store)
	if err := receiver.ImportSnapshot(ctx, chunks); err != nil {
		t.Fatal(err)
	}
	// Per specs/008:88-89, receiver marked all changes of the full-reserve item as displaced!
	if got := queryInt(t, receiver.Store, "SELECT count(*) FROM change WHERE displaced = 1 AND name = ?", nameKey(xKey.Name)); got == 0 {
		t.Fatal("receiver did not mark changes of full-reserve item as displaced")
	}

	// Now delete the zone with a version between creation[2] and creation[3], voiding creations 0..2!
	// Both sender and receiver must refill from displaced changes and arrive at the EXACT same state!
	deleter := newServer(t)
	delVersion := Version{Time: createBatches[3].Version.Time - 1, Server: deleter.ServerID()}
	delBatch := Batch{
		BatchInfo: BatchInfo{
			Origin:  deleter.ServerID(),
			Seq:     1,
			Version: delVersion,
			Author:  "admin",
			Source:  SourceAPI,
			Time:    time.UnixMilli(int64(delVersion.Time)).UTC(), //nolint:gosec // G115: test timestamp
		},
		Changes: []Change{{
			Key:     ZoneKey(name(z)),
			Op:      OpDelete,
			Created: Creations{Zone: createBatches[0].Version},
		}},
	}
	sender.receive(t, delBatch)
	receiver.receive(t, delBatch)

	if diff := difference(sender.dumped(t), receiver.dumped(t)); diff != "" {
		t.Fatalf("after deletion refill, receiver diverged from sender:%s", diff)
	}

	// Also test importing sender's full-reserve snapshot into a receiver that ALREADY had delBatch
	// (so receiver's newer floor voids part of sender's full reserve during ImportSnapshot itself!).
	receiverWithDel := newServer(t)
	receiverWithDel.maxReserve = limit
	receiverWithDel.clock = sender.clock
	receiverWithDel.receive(t, delBatch)
	if err := receiverWithDel.ImportSnapshot(ctx, chunks); err != nil {
		t.Fatal(err)
	}
	if diff := difference(sender.dumped(t), receiverWithDel.dumped(t)); diff != "" {
		t.Fatalf("receiver with pre-existing deletion diverged from sender:%s", diff)
	}
}

func TestSnapshotValidationAndErrors(t *testing.T) {
	ctx := t.Context()
	src, dst := newServer(t), newServer(t)
	b1 := src.commit(t, newZone(testZone)...)
	goodChunks := exportWireChunks(t, src.Store)

	// 1. Duplicate server ID via Received summary > local highest.
	dupSummary := []SnapshotChunk{{
		Seq:      0,
		Start:    true,
		End:      true,
		Received: map[ServerID]uint64{dst.ServerID(): 1},
	}}
	dst.unchanged(t, "dup server id via summary", func() {
		err := dst.ImportSnapshot(ctx, dupSummary)
		if !errors.Is(err, ErrDuplicateServerID) || !errors.Is(err, ErrIdentity) {
			t.Errorf("got %v, want ErrDuplicateServerID", err)
		}
	})

	// 2. Duplicate server ID via batch with dst's own ServerID.
	forgedSelf := b1
	forgedSelf.Changes = slices.Clone(b1.Changes)
	forgedSelf.Origin = dst.ServerID()
	forgedSelf.Seq = 1
	forgedSelf.Version = Version{Time: b1.Version.Time, Server: dst.ServerID()}
	for i := range forgedSelf.Changes {
		forgedSelf.Changes[i].Created.Zone = forgedSelf.Version
	}
	dst.unchanged(t, "dup server id via batch", func() {
		err := dst.ImportSnapshot(ctx, []SnapshotChunk{{
			Seq:     0,
			Start:   true,
			End:     true,
			Batches: []Batch{forgedSelf},
		}})
		if !errors.Is(err, ErrDuplicateServerID) || !errors.Is(err, ErrIdentity) {
			t.Errorf("got %v, want ErrDuplicateServerID", err)
		}
	})

	// 3. Too far ahead (> 24h).
	futureClock := Version{Time: milliseconds(dst.clock) + maxAhead + 60_000, Server: src.ServerID()}
	dst.unchanged(t, "too far ahead", func() {
		err := dst.ImportSnapshot(ctx, []SnapshotChunk{{
			Seq:   0,
			Start: true,
			End:   true,
			Clock: futureClock,
		}})
		if !errors.Is(err, ErrTooFarAhead) {
			t.Errorf("got %v, want ErrTooFarAhead", err)
		}
	})

	// 4. Sequence conflict in batches.
	conflictBatch := b1
	conflictBatch.Changes = slices.Clone(b1.Changes)
	conflictBatch.Version = Version{Time: b1.Version.Time + 5, Server: b1.Origin}
	for i := range conflictBatch.Changes {
		conflictBatch.Changes[i].Created.Zone = conflictBatch.Version
	}
	dst.unchanged(t, "sequence conflict", func() {
		err := dst.ImportSnapshot(ctx, []SnapshotChunk{{
			Seq:     0,
			Start:   true,
			End:     true,
			Batches: []Batch{b1, conflictBatch},
		}})
		if !errors.Is(err, ErrSequence) {
			t.Errorf("got %v, want ErrSequence", err)
		}
	})

	// 5. Framing and structural errors (ErrSnapshot).
	zoneKey := ZoneKey(name(testZone))
	accKey := Key{Kind: KindAccount, Account: "alice"}
	srvKey := Key{Kind: KindServer, ID: "s1"}
	dnssecKey := Key{Kind: KindDNSSEC, Zone: name(testZone), ID: "plan"}
	tokKey := Key{Kind: KindToken, Account: "alice", ID: "t1"}
	permKey := Key{Kind: KindPermission, Zone: name(testZone), Account: "alice"}
	rrKey := RRsetKey(name(testZone), name("a."+testZone), dns.TypeA)
	obj := Value{Data: []byte(`{}`)}
	rawVal := Value{Raw: &RawRRset{TTL: 60, Data: [][]byte{{192, 0, 2, 1}}}}
	v1 := b1.Version
	v2 := Version{Time: v1.Time + 10, Server: v1.Server}
	v3 := Version{Time: v1.Time + 20, Server: v1.Server}
	zeroSrv1 := Version{Time: v1.Time}
	zeroSrv2 := Version{Time: v2.Time}
	zeroSrv3 := Version{Time: v3.Time}

	for label, bad := range map[string][]SnapshotChunk{
		"empty":                  nil,
		"missing start":          {{Seq: 0, End: true}},
		"missing end":            {{Seq: 0, Start: true}},
		"bad seq":                {{Seq: 0, Start: true}, {Seq: 2, End: true}},
		"duplicate start":        {{Seq: 0, Start: true}, {Seq: 1, Start: true, End: true}},
		"early end":              {{Seq: 0, Start: true, End: true}, {Seq: 1, End: true}},
		"header in chunk 1":      {{Seq: 0, Start: true}, {Seq: 1, End: true, Clock: v1}},
		"clock past 2106":        {{Seq: 0, Start: true, End: true, Clock: Version{Time: maxVersionTime + 1, Server: 1}}},
		"clock server zero":      {{Seq: 0, Start: true, End: true, Clock: zeroSrv1}},
		"clock counter srv zero": {{Seq: 0, Start: true, End: true, Clock: Version{Counter: 1}}},
		"received zero origin":   {{Seq: 0, Start: true, End: true, Received: map[ServerID]uint64{0: 1}}},

		// Items: kind, zero version, owner metadata, server==0, creations, owner invariants, private, duplicates.
		"item rrset kind":                 {{Seq: 0, Start: true, End: true, Items: []SnapshotItem{{Key: rrKey, Version: v1}}}},
		"non-owner zero ver":              {{Seq: 0, Start: true, End: true, Items: []SnapshotItem{{Key: srvKey}}}},
		"non-owner floor":                 {{Seq: 0, Start: true, End: true, Items: []SnapshotItem{{Key: srvKey, Version: v1, Value: obj, Floor: v1}}}},
		"non-zone newest":                 {{Seq: 0, Start: true, End: true, Items: []SnapshotItem{{Key: accKey, Version: v1, Value: obj, Created: Creations{Account: v1}, Newest: v1}}}},
		"created before floor":            {{Seq: 0, Start: true, End: true, Items: []SnapshotItem{{Key: accKey, Version: v1, Value: obj, Created: Creations{Account: v1}, Floor: v2, OwnerCreated: v1}}}},
		"item private+missing":            {{Seq: 0, Start: true, End: true, Items: []SnapshotItem{{Key: accKey, Version: v1, Value: obj, Created: Creations{Account: v1}, Private: Private("x"), PrivateMissing: true}}}},
		"dup owner item":                  {{Seq: 0, Start: true, End: true, Items: []SnapshotItem{{Key: accKey, Version: v1, Value: obj, Created: Creations{Account: v1}}, {Key: accKey, Version: v1, Value: obj, Created: Creations{Account: v1}}}}},
		"dup non-owner item":              {{Seq: 0, Start: true, End: true, Items: []SnapshotItem{{Key: srvKey, Version: v1, Value: obj}, {Key: srvKey, Version: v1, Value: obj}}}},
		"item version server zero":        {{Seq: 0, Start: true, End: true, Items: []SnapshotItem{{Key: srvKey, Version: zeroSrv1, Value: obj}}}},
		"item created zone server zero":   {{Seq: 0, Start: true, End: true, Items: []SnapshotItem{{Key: dnssecKey, Version: v2, Value: obj, Created: Creations{Zone: zeroSrv1}}}}},
		"item created acc server zero":    {{Seq: 0, Start: true, End: true, Items: []SnapshotItem{{Key: tokKey, Version: v2, Value: obj, Created: Creations{Account: zeroSrv1}}}}},
		"owner floor server zero":         {{Seq: 0, Start: true, End: true, Items: []SnapshotItem{{Key: accKey, Floor: zeroSrv1}}}},
		"owner created server zero":       {{Seq: 0, Start: true, End: true, Items: []SnapshotItem{{Key: accKey, Version: v2, Value: obj, Created: Creations{Account: v1}, OwnerCreated: zeroSrv1}}}},
		"zone newest server zero":         {{Seq: 0, Start: true, End: true, Items: []SnapshotItem{{Key: zoneKey, Newest: zeroSrv1}}}},
		"item unexpected created.zone":    {{Seq: 0, Start: true, End: true, Items: []SnapshotItem{{Key: srvKey, Version: v1, Value: obj, Created: Creations{Zone: v1}}}}},
		"item unexpected created.account": {{Seq: 0, Start: true, End: true, Items: []SnapshotItem{{Key: srvKey, Version: v1, Value: obj, Created: Creations{Account: v1}}}}},
		"item missing created.zone":       {{Seq: 0, Start: true, End: true, Items: []SnapshotItem{{Key: dnssecKey, Version: v1, Value: obj}}}},
		"item missing created.account":    {{Seq: 0, Start: true, End: true, Items: []SnapshotItem{{Key: tokKey, Version: v1, Value: obj}}}},
		"item created.zone > version":     {{Seq: 0, Start: true, End: true, Items: []SnapshotItem{{Key: dnssecKey, Version: v1, Value: obj, Created: Creations{Zone: v2}}}}},
		"item created.account > version":  {{Seq: 0, Start: true, End: true, Items: []SnapshotItem{{Key: tokKey, Version: v1, Value: obj, Created: Creations{Account: v2}}}}},
		"perm missing account creation":   {{Seq: 0, Start: true, End: true, Items: []SnapshotItem{{Key: permKey, Version: v1, Value: obj, Created: Creations{Zone: v1}}}}},
		"perm missing zone creation":      {{Seq: 0, Start: true, End: true, Items: []SnapshotItem{{Key: permKey, Version: v1, Value: obj, Created: Creations{Account: v1}}}}},
		"deleted owner with created":      {{Seq: 0, Start: true, End: true, Items: []SnapshotItem{{Key: accKey, Floor: v1, Created: Creations{Account: v1}}}}},
		"owner zero ver with value":       {{Seq: 0, Start: true, End: true, Items: []SnapshotItem{{Key: accKey, Value: obj}}}},
		"owner ver with zero value":       {{Seq: 0, Start: true, End: true, Items: []SnapshotItem{{Key: accKey, Version: v1, Created: Creations{Account: v1}}}}},
		"owner created with zero ver":     {{Seq: 0, Start: true, End: true, Items: []SnapshotItem{{Key: accKey, OwnerCreated: v1}}}},
		"owner created with zero value":   {{Seq: 0, Start: true, End: true, Items: []SnapshotItem{{Key: accKey, Version: v1, Created: Creations{Account: v1}, OwnerCreated: v1}}}},
		"owner ver before owner_created":  {{Seq: 0, Start: true, End: true, Items: []SnapshotItem{{Key: accKey, Version: v1, Value: obj, Created: Creations{Account: v1}, OwnerCreated: v2}}}},
		"zone newest before version":      {{Seq: 0, Start: true, End: true, Items: []SnapshotItem{{Key: zoneKey, Version: v2, Value: obj, Created: Creations{Zone: v1}, OwnerCreated: v1, Newest: v1}}}},
		"zone newest before floor":        {{Seq: 0, Start: true, End: true, Items: []SnapshotItem{{Key: zoneKey, Floor: v2, Newest: v1}}}},
		"zone newest before owner_cr":     {{Seq: 0, Start: true, End: true, Items: []SnapshotItem{{Key: zoneKey, Version: v2, Value: obj, Created: Creations{Zone: v2}, OwnerCreated: v2, Newest: v1}}}},

		// RRsets: kind, zero version, server==0, creations, duplicates.
		"rrset wrong kind":          {{Seq: 0, Start: true, End: true, RRsets: []SnapshotRRset{{Key: accKey, Version: v1, Created: v1}}}},
		"rrset zero ver":            {{Seq: 0, Start: true, End: true, RRsets: []SnapshotRRset{{Key: rrKey}}}},
		"rrset version server zero": {{Seq: 0, Start: true, End: true, RRsets: []SnapshotRRset{{Key: rrKey, Version: zeroSrv2, Created: v1}}}},
		"rrset created server zero": {{Seq: 0, Start: true, End: true, RRsets: []SnapshotRRset{{Key: rrKey, Version: v2, Created: zeroSrv1}}}},
		"rrset missing created":     {{Seq: 0, Start: true, End: true, RRsets: []SnapshotRRset{{Key: rrKey, Version: v1, Value: rawVal}}}},
		"rrset created > version":   {{Seq: 0, Start: true, End: true, RRsets: []SnapshotRRset{{Key: rrKey, Version: v1, Created: v2, Value: rawVal}}}},
		"dup rrset":                 {{Seq: 0, Start: true, End: true, RRsets: []SnapshotRRset{{Key: rrKey, Version: v1, Created: v1}, {Key: rrKey, Version: v1, Created: v1}}}},

		// Reserve: zero version, server==0, owner zero value, creations, private, duplicates.
		"reserve zero ver":                   {{Seq: 0, Start: true, End: true, Reserve: []SnapshotReserve{{Key: rrKey}}}},
		"reserve version server zero":        {{Seq: 0, Start: true, End: true, Reserve: []SnapshotReserve{{Key: srvKey, Version: zeroSrv1, Value: obj}}}},
		"reserve created server zero":        {{Seq: 0, Start: true, End: true, Reserve: []SnapshotReserve{{Key: tokKey, Version: v2, Value: obj, Created: Creations{Account: zeroSrv1}}}}},
		"reserve zone zero value":            {{Seq: 0, Start: true, End: true, Reserve: []SnapshotReserve{{Key: zoneKey, Version: v1, Created: Creations{Zone: v1}}}}},
		"reserve account zero value":         {{Seq: 0, Start: true, End: true, Reserve: []SnapshotReserve{{Key: accKey, Version: v1, Created: Creations{Account: v1}}}}},
		"reserve unexpected created.zone":    {{Seq: 0, Start: true, End: true, Reserve: []SnapshotReserve{{Key: srvKey, Version: v1, Value: obj, Created: Creations{Zone: v1}}}}},
		"reserve unexpected created.account": {{Seq: 0, Start: true, End: true, Reserve: []SnapshotReserve{{Key: rrKey, Version: v1, Created: Creations{Zone: v1, Account: v1}}}}},
		"reserve missing created.zone":       {{Seq: 0, Start: true, End: true, Reserve: []SnapshotReserve{{Key: rrKey, Version: v1}}}},
		"reserve missing created.account":    {{Seq: 0, Start: true, End: true, Reserve: []SnapshotReserve{{Key: tokKey, Version: v1, Value: obj}}}},
		"reserve created.zone > version":     {{Seq: 0, Start: true, End: true, Reserve: []SnapshotReserve{{Key: rrKey, Version: v1, Created: Creations{Zone: v2}}}}},
		"reserve created.account > version":  {{Seq: 0, Start: true, End: true, Reserve: []SnapshotReserve{{Key: tokKey, Version: v1, Value: obj, Created: Creations{Account: v2}}}}},
		"reserve bad private":                {{Seq: 0, Start: true, End: true, Reserve: []SnapshotReserve{{Key: rrKey, Version: v1, Created: Creations{Zone: v1}, Private: Private("x")}}}},
		"dup reserve":                        {{Seq: 0, Start: true, End: true, Reserve: []SnapshotReserve{{Key: rrKey, Version: v1, Created: Creations{Zone: v1}}, {Key: rrKey, Version: v1, Created: Creations{Zone: v1}}}}},

		// Dropped: kind, missing fields, server==0, ordering invariants.
		"dropped wrong kind":        {{Seq: 0, Start: true, End: true, Dropped: []SnapshotDroppedRRset{{Key: accKey, Version: v1, Created: v1, Dropped: v2, Value: obj}}}},
		"dropped missing value":     {{Seq: 0, Start: true, End: true, Dropped: []SnapshotDroppedRRset{{Key: rrKey, Version: v2, Created: v1, Dropped: v3}}}},
		"dropped zero created":      {{Seq: 0, Start: true, End: true, Dropped: []SnapshotDroppedRRset{{Key: rrKey, Version: v1, Dropped: v2, Value: rawVal}}}},
		"dropped version == drop":   {{Seq: 0, Start: true, End: true, Dropped: []SnapshotDroppedRRset{{Key: rrKey, Version: v2, Created: v1, Dropped: v2, Value: rawVal}}}},
		"dropped version > drop":    {{Seq: 0, Start: true, End: true, Dropped: []SnapshotDroppedRRset{{Key: rrKey, Version: v3, Created: v1, Dropped: v2, Value: rawVal}}}},
		"dropped created > version": {{Seq: 0, Start: true, End: true, Dropped: []SnapshotDroppedRRset{{Key: rrKey, Version: v1, Created: v2, Dropped: v3, Value: rawVal}}}},
		"dropped created == drop":   {{Seq: 0, Start: true, End: true, Dropped: []SnapshotDroppedRRset{{Key: rrKey, Version: v1, Created: v2, Dropped: v2, Value: rawVal}}}},
		"dropped created > drop":    {{Seq: 0, Start: true, End: true, Dropped: []SnapshotDroppedRRset{{Key: rrKey, Version: v1, Created: v3, Dropped: v2, Value: rawVal}}}},
		"dropped ver server zero":   {{Seq: 0, Start: true, End: true, Dropped: []SnapshotDroppedRRset{{Key: rrKey, Version: zeroSrv2, Created: v1, Dropped: v3, Value: rawVal}}}},
		"dropped cr server zero":    {{Seq: 0, Start: true, End: true, Dropped: []SnapshotDroppedRRset{{Key: rrKey, Version: v2, Created: zeroSrv1, Dropped: v3, Value: rawVal}}}},
		"dropped drop server zero":  {{Seq: 0, Start: true, End: true, Dropped: []SnapshotDroppedRRset{{Key: rrKey, Version: v2, Created: v1, Dropped: zeroSrv3, Value: rawVal}}}},

		// Invalid batch.
		"invalid batch": {{Seq: 0, Start: true, End: true, Batches: []Batch{{BatchInfo: b1.BatchInfo}}}},
	} {
		dst.unchanged(t, label, func() {
			if err := dst.ImportSnapshot(ctx, bad); !errors.Is(err, ErrSnapshot) {
				t.Errorf("%s: got %v, want ErrSnapshot", label, err)
			}
		})
	}

	// 6. Reserve per-key cap (> maxReserve) rejected in a single chunk and across chunks,
	// while exactly maxReserve entries per key across distinct keys is accepted.
	makeReserve := func(k Key, count int) []SnapshotReserve {
		out := make([]SnapshotReserve, count)
		for i := range count {
			ver := Version{Time: v1.Time + uint64(i), Server: v1.Server}
			out[i] = SnapshotReserve{Key: k, Version: ver, Created: Creations{Zone: ver}}
		}
		return out
	}
	overCap := makeReserve(rrKey, dst.maxReserve+1)
	dst.unchanged(t, "reserve over maxReserve in one chunk", func() {
		err := dst.ImportSnapshot(ctx, []SnapshotChunk{{
			Seq:     0,
			Start:   true,
			End:     true,
			Reserve: overCap,
		}})
		if !errors.Is(err, ErrSnapshot) {
			t.Errorf("got %v, want ErrSnapshot", err)
		}
	})
	dst.unchanged(t, "reserve over maxReserve across chunks", func() {
		err := dst.ImportSnapshot(ctx, []SnapshotChunk{
			{Seq: 0, Start: true, Reserve: overCap[:dst.maxReserve]},
			{Seq: 1, End: true, Reserve: overCap[dst.maxReserve:]},
		})
		if !errors.Is(err, ErrSnapshot) {
			t.Errorf("got %v, want ErrSnapshot", err)
		}
	})
	// Boundary: exactly maxReserve entries for two separate keys is accepted by prepareSnapshot.
	rrKey2 := RRsetKey(name(testZone), name("b."+testZone), dns.TypeA)
	atCapChunks := []SnapshotChunk{{
		Seq:     0,
		Start:   true,
		End:     true,
		Reserve: append(makeReserve(rrKey, dst.maxReserve), makeReserve(rrKey2, dst.maxReserve)...),
	}}
	if _, err := dst.prepareSnapshot(atCapChunks); err != nil {
		t.Fatalf("prepareSnapshot at exact maxReserve cap failed: %v", err)
	}

	// Good chunks still import cleanly after all rejected attempts.
	if err := dst.ImportSnapshot(ctx, goodChunks); err != nil {
		t.Fatal(err)
	}
}

// Merging a snapshot with a higher account floor voids local account items and reserve, while
// merging a snapshot into a receiver that already holds local reserve entries (with private parts
// and CNAME inactive sets) preserves convergence and promotes surviving reserve entries.
func TestSnapshotMergeAccountVoidAndLocalReserve(t *testing.T) {
	ctx := t.Context()
	a, b, c, ref := newServer(t), newServer(t), newServer(t), newServer(t)

	acc := Key{Kind: KindAccount, Account: "carol"}
	tok := Key{Kind: KindToken, Account: "carol", ID: "t1"}

	// Two concurrent creations of account "carol" on a and b -> creates a reserve entry for tok with a private part!
	a1 := a.commit(t, data(acc, `{"v":1}`, "acc-priv-a"), data(tok, `{"s":1}`, "tok-priv-a"))
	b.clock = a.clock.Add(time.Second)
	b1 := b.commit(t, data(acc, `{"v":2}`, "acc-priv-b"), data(tok, `{"s":2}`, "tok-priv-b"))
	a2 := a.after(3*time.Second).commit(t, data(tok, `{"s":3}`, "tok-priv-a2"))

	// b receives a1 and a2 so b now has tok (a2) as current and tok (b1, with private) in LOCAL reserve!
	b.clock = a.clock
	b.receive(t, a1, a2)
	if got := queryInt(t, b.Store, "SELECT count(*) FROM reserve WHERE kind = 'token'"); got != 1 {
		t.Fatalf("expected 1 local reserve row on b, got %d", got)
	}

	// Meanwhile c receives a1 and deletes carol at a version between a1 and b1, voiding a1/a2 but NOT b1!
	c.clock = testStart.Add(500 * time.Millisecond)
	c.receive(t, a1)
	cDel := c.commit(t, EditItem{Key: acc})

	// Also test a zone on b with an inactive RRset (CNAME vs A) and a surviving reserve entry when a snapshot
	// voids the older zone creation!
	const vz = "voided.example."
	aZ1 := a.after(time.Second).commit(t, newZone(vz)...)
	c.clock = a.clock.Add(time.Second)
	c.receive(t, aZ1)
	aMA := a.after(time.Second).commit(t, rr(vz, "m", dns.TypeA, "192.0.2.1"))
	cCname := c.after(time.Second).commit(t, rr(vz, "m", dns.TypeCNAME, "other.example."))
	b.clock = c.clock.Add(time.Second)
	bZ2 := b.commit(t, newZone(vz, rr(vz, "m", dns.TypeA, "192.0.2.2"))...)
	aZ1Upd := a.after(5*time.Second).commit(t, rr(vz, "m", dns.TypeA, "192.0.2.3"))
	b.clock = a.clock
	b.receive(t, aZ1, aMA, cCname, aZ1Upd) // b has inactive CNAME AND bZ2 in local reserve!

	// Deleter deletes vz between aZ1 and bZ2 -> voids aZ1/aMA/cCname/aZ1Upd, leaving bZ2 to be promoted from b's local reserve!
	deleter := newServer(t)
	cDelZoneVer := Version{Time: bZ2.Version.Time - 1, Server: deleter.ServerID()}
	cDelZone := Batch{
		BatchInfo: BatchInfo{
			Origin:  deleter.ServerID(),
			Seq:     1,
			Version: cDelZoneVer,
			Author:  "admin",
			Source:  SourceAPI,
			Time:    time.UnixMilli(int64(cDelZoneVer.Time)).UTC(), //nolint:gosec // G115: test timestamp
		},
		Changes: []Change{{
			Key:     ZoneKey(name(vz)),
			Op:      OpDelete,
			Created: Creations{Zone: aZ1.Version},
		}},
	}
	c.clock = a.clock
	c.receive(t, cDelZone)

	// Reference server replays every batch in order.
	ref.clock = a.clock
	ref.receive(t, a1, b1, a2, cDel, aZ1, aMA, cCname, bZ2, aZ1Upd, cDelZone)

	// Export snapshot from c (which has both account floor cDel and zone floor cDelZone) and import into b!
	chunks := exportWireChunks(t, c.Store)
	if err := b.ImportSnapshot(ctx, chunks); err != nil {
		t.Fatal(err)
	}
	if diff := difference(b.dumped(t), ref.dumped(t)); diff != "" {
		t.Fatalf("after voiding local account & zone via snapshot, b diverged from ref:%s", diff)
	}
	// Surviving token from b's local reserve (b1) must be promoted with its private part intact!
	priv, err := b.Private(ctx, tok)
	if err != nil || string(priv.Reveal()) != "tok-priv-b" {
		t.Errorf("promoted token private = (%q, %v), want tok-priv-b", priv.Reveal(), err)
	}
}

// Worst-case rejected RRsets with hundreds of thousands of empty RDATAs (2 bytes each in SQLite,
// 3+ bytes each as JSON `"",`) and JSON values containing HTML-escaped runes must still be chunked
// by ExportSnapshot so every emitted chunk passes MarshalWireSnapshot <= MaxWireMessageSize (4 MB).
func TestSnapshotExportEmptyRDATAWireSize(t *testing.T) {
	ctx := t.Context()
	src, dst := newServer(t), newServer(t)

	zBatch := src.commit(t, append(newZone(testZone),
		data(Key{Kind: KindAccount, Account: "escaped"}, `{"html":"<tag>&\u2028</tag>"}`, "sec"))...)

	// Apply 8 rejected RRsets from another server, each carrying 200,000 empty RDATAs
	// (DB size = 4 + 400,000 = 400,004 bytes <= MaxItemSize; JSON wire size = ~600 KB each,
	// so 8 together would be ~4.8 MB > MaxWireMessageSize if empty RDATAs were underestimated).
	const (
		numSets      = 8
		emptyRecords = 180_000
	)
	emptyData := make([][]byte, emptyRecords)
	for i := range emptyData {
		emptyData[i] = []byte{}
	}
	otherID := ServerID(0xfeedfacecafebeef)
	var seq uint64
	for i := range numSets {
		seq++
		ver := Version{Time: zBatch.Version.Time + seq*1000, Server: otherID}
		k := RRsetKey(name(testZone), name(fmt.Sprintf("empty%d.%s", i, testZone)), dns.Type(65280))
		b := Batch{
			BatchInfo: BatchInfo{
				Origin:  otherID,
				Seq:     seq,
				Version: ver,
				Author:  "peer",
				Source:  SourceAPI,
				Time:    time.UnixMilli(int64(ver.Time)).UTC(), //nolint:gosec // G115: test timestamp
			},
			Changes: []Change{{
				Key:     k,
				Op:      OpPut,
				Value:   Value{Raw: &RawRRset{TTL: 300, Data: emptyData}},
				Created: Creations{Zone: zBatch.Version},
			}},
		}
		src.receive(t, b)
	}
	// Also update one set so a history batch carries both Value and Previous full of empty RDATAs.
	seq++
	updVer := Version{Time: zBatch.Version.Time + seq*1000, Server: otherID}
	firstKey := RRsetKey(name(testZone), name("empty0."+testZone), dns.Type(65280))
	src.receive(t, Batch{
		BatchInfo: BatchInfo{
			Origin:  otherID,
			Seq:     seq,
			Version: updVer,
			Author:  "peer",
			Source:  SourceAPI,
			Time:    time.UnixMilli(int64(updVer.Time)).UTC(), //nolint:gosec // G115: test timestamp
		},
		Changes: []Change{{
			Key:             firstKey,
			Op:              OpPut,
			Value:           Value{Raw: &RawRRset{TTL: 600, Data: emptyData}},
			Previous:        Value{Raw: &RawRRset{TTL: 300, Data: emptyData}},
			PreviousVersion: Version{Time: zBatch.Version.Time + 1000, Server: otherID},
			Created:         Creations{Zone: zBatch.Version},
		}},
	})

	// Export using the default snapshotChunkBudget (1 MB) and verify every chunk <= MaxWireMessageSize.
	var wireChunks [][]byte
	if err := src.ExportSnapshot(ctx, func(c SnapshotChunk) error {
		wire, err := MarshalWireSnapshot(c)
		if err != nil {
			return fmt.Errorf("chunk %d MarshalWireSnapshot: %w", c.Seq, err)
		}
		if len(wire) > MaxWireMessageSize {
			return fmt.Errorf("chunk %d wire size %d exceeds %d", c.Seq, len(wire), MaxWireMessageSize)
		}
		wireChunks = append(wireChunks, wire)
		return nil
	}); err != nil {
		t.Fatalf("ExportSnapshot failed: %v", err)
	}
	if len(wireChunks) < numSets {
		t.Fatalf("expected at least %d chunks for %d large empty-RDATA sets, got %d", numSets, numSets, len(wireChunks))
	}

	decoded := make([]SnapshotChunk, len(wireChunks))
	for i, w := range wireChunks {
		c, err := UnmarshalWireSnapshot(w)
		if err != nil {
			t.Fatalf("UnmarshalWireSnapshot chunk %d: %v", i, err)
		}
		decoded[i] = c
	}
	dst.clock = src.clock
	if err := dst.ImportSnapshot(ctx, decoded); err != nil {
		t.Fatalf("ImportSnapshot failed: %v", err)
	}
	if diff := difference(src.dumped(t), dst.dumped(t)); diff != "" {
		t.Fatalf("imported empty-RDATA snapshot diverged:%s", diff)
	}
}

// Concurrent ExportSnapshot, ImportSnapshot, local Commit writes, sync state calls, and zone reads
// must be race-free under -race and always emit valid, self-consistent snapshots.
func TestSnapshotConcurrentExportImportAndWrites(t *testing.T) {
	ctx := t.Context()

	openReal := func() *Store {
		t.Helper()
		s, err := Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { closeTest(t, s) })
		return s
	}

	s := openReal()
	peerA := openReal()
	peerB := openReal()

	// Seed main store and two peer snapshots with real timestamps.
	if _, err := s.Commit(ctx, Edit{
		Author: "init",
		Source: SourceAPI,
		Items:  append(newZone(testZone, rr(testZone, "base", dns.TypeA, "192.0.2.1")), data(Key{Kind: KindAccount, Account: "alice"}, `{"role":"admin"}`, "secret-a")),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := peerA.Commit(ctx, Edit{
		Author: "peerA",
		Source: SourceAPI,
		Items:  newZone("peera.example.", rr("peera.example.", "a", dns.TypeA, "192.0.2.11")),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := peerB.Commit(ctx, Edit{
		Author: "peerB",
		Source: SourceAPI,
		Items:  append(newZone("peerb.example.", rr("peerb.example.", "b", dns.TypeA, "192.0.2.22")), data(Key{Kind: KindAccount, Account: "bob"}, `{"role":"editor"}`, "secret-b")),
	}); err != nil {
		t.Fatal(err)
	}
	chunksA := exportWireChunks(t, peerA)
	chunksB := exportWireChunks(t, peerB)

	var (
		wg        sync.WaitGroup
		errCh     = make(chan error, 64)
		snapMu    sync.Mutex
		lastSnaps [][]SnapshotChunk
	)
	recordErr := func(err error) {
		if err != nil {
			select {
			case errCh <- err:
			default:
			}
		}
	}

	// 3 concurrent ExportSnapshot readers.
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 6 {
				var got []SnapshotChunk
				err := s.ExportSnapshot(ctx, func(c SnapshotChunk) error {
					wire, err := MarshalWireSnapshot(c)
					if err != nil {
						return err
					}
					dec, err := UnmarshalWireSnapshot(wire)
					if err != nil {
						return err
					}
					got = append(got, dec)
					return nil
				})
				if err != nil {
					recordErr(err)
					return
				}
				snapMu.Lock()
				lastSnaps = append(lastSnaps, got)
				snapMu.Unlock()
			}
		}()
	}

	// 2 concurrent ImportSnapshot writers.
	for _, snap := range [][]SnapshotChunk{chunksA, chunksB} {
		wg.Add(1)
		go func(chunks []SnapshotChunk) {
			defer wg.Done()
			for range 4 {
				if err := s.ImportSnapshot(ctx, chunks); err != nil {
					recordErr(err)
					return
				}
			}
		}(snap)
	}

	// 2 concurrent local Commit writers on disjoint RRsets.
	for worker := range 2 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			var prev Version
			k := RRsetKey(name(testZone), name(fmt.Sprintf("w%d.%s", id, testZone)), dns.TypeA)
			for step := range 5 {
				item := rr(testZone, fmt.Sprintf("w%d", id), dns.TypeA, fmt.Sprintf("192.0.2.%d", 100+id*10+step))
				item.Base = prev
				res, err := s.Commit(ctx, Edit{
					Author: "writer",
					Source: SourceAPI,
					Items:  []EditItem{item},
				})
				if err != nil {
					recordErr(fmt.Errorf("commit %s step %d: %w", k, step, err))
					return
				}
				prev = res.Version
			}
		}(worker)
	}

	// 2 concurrent sync-state & DNS zone readers/writers.
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 10 {
				if _, err := s.InitGroup(ctx, nil); err != nil {
					recordErr(err)
					return
				}
				_, _ = s.GroupID()
				if err := s.MarkFirstCopyDone(ctx); err != nil {
					recordErr(err)
					return
				}
				_ = s.FirstCopyDone()
				_ = s.Zones().Find(name(testZone), dns.TypeSOA)
			}
		}()
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	if !s.FirstCopyDone() {
		t.Fatal("FirstCopyDone = false after concurrent ImportSnapshot/MarkFirstCopyDone")
	}
	if _, ok := s.GroupID(); !ok {
		t.Fatal("GroupID not set after concurrent InitGroup")
	}
	for _, z := range []string{testZone, "peera.example.", "peerb.example."} {
		if s.Zones().Find(name(z), dns.TypeSOA) == nil {
			t.Errorf("zone %s missing after concurrent imports", z)
		}
	}
	// Every exported snapshot must be self-consistent and importable into a fresh store.
	if len(lastSnaps) == 0 {
		t.Fatal("no snapshots exported")
	}
	verifyDst := openReal()
	if err := verifyDst.ImportSnapshot(ctx, lastSnaps[len(lastSnaps)-1]); err != nil {
		t.Fatalf("importing concurrently exported snapshot failed: %v", err)
	}
}
