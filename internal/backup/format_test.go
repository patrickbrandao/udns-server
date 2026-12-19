package backup

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func testKey(t *testing.T, fill byte) []byte {
	t.Helper()
	k := make([]byte, KeySize)
	for i := range k {
		k[i] = fill + byte(i)
	}
	return k
}

func mustName(t *testing.T, s string) dns.Name {
	t.Helper()
	n, err := dns.ParseName(s)
	if err != nil {
		t.Fatalf("ParseName(%q): %v", s, err)
	}
	return n
}

func mustRRset(t *testing.T, name string, typ dns.Type, ttl uint32, text ...string) *dns.RRset {
	t.Helper()
	n := mustName(t, name)
	var datas [][]byte
	for _, tx := range text {
		d, err := dns.ParseData(typ, tx, n)
		if err != nil {
			t.Fatalf("ParseData(%s, %q): %v", typ, tx, err)
		}
		datas = append(datas, d)
	}
	set, err := dns.NewRRset(n, typ, ttl, datas)
	if err != nil {
		t.Fatalf("NewRRset(%s %s): %v", name, typ, err)
	}
	return &set
}

func newPopulatedStore(t *testing.T) (*store.Store, string, []byte) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, dir)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	z := "example.test."
	zk := store.ZoneKey(mustName(t, z))
	soa := mustRRset(t, z, dns.TypeSOA, 3600, "ns1.example.test. hostmaster.example.test. 0 7200 3600 1209600 300")
	ns := mustRRset(t, z, dns.TypeNS, 3600, "ns1.example.test.", "ns2.example.test.")
	www := mustRRset(t, "www."+z, dns.TypeA, 300, "192.0.2.10")
	txt := mustRRset(t, "txt."+z, dns.TypeTXT, 300, `"hello backup"`)

	if _, err := st.Commit(ctx, store.Edit{
		Author: "alice",
		Source: store.SourceCLI,
		Items: []store.EditItem{
			{Key: zk, Value: store.Value{Data: []byte(`{"query_log":{"enabled":true}}`)}},
			{Key: store.RRsetKey(mustName(t, z), mustName(t, z), dns.TypeSOA), Value: store.Value{RRset: soa}},
			{Key: store.RRsetKey(mustName(t, z), mustName(t, z), dns.TypeNS), Value: store.Value{RRset: ns}},
			{Key: store.RRsetKey(mustName(t, z), mustName(t, "www."+z), dns.TypeA), Value: store.Value{RRset: www}},
			{Key: store.RRsetKey(mustName(t, z), mustName(t, "txt."+z), dns.TypeTXT), Value: store.Value{RRset: txt}},
			{Key: store.Key{Kind: store.KindAccount, Account: "alice"}, Value: store.Value{Data: []byte(`{"role":"admin"}`)}, Private: store.Private("super-secret-password-hash-alice")},
			{Key: store.Key{Kind: store.KindPermission, Zone: mustName(t, z), Account: "alice"}, Value: store.Value{Data: []byte(`{"role":"editor"}`)}},
			{Key: store.Key{Kind: store.KindToken, Account: "alice", ID: "tok1"}, Value: store.Value{Data: []byte(`{"name":"ci-token"}`)}, Private: store.Private("super-secret-api-token-value")},
			{Key: store.Key{Kind: store.KindTSIGKey, Zone: mustName(t, z), Account: "alice", ID: "tsig1"}, Value: store.Value{Data: []byte(`{"alg":"hmac-sha256"}`)}, Private: store.Private("super-secret-tsig-key-material")},
			{Key: store.Key{Kind: store.KindServer, ID: st.ServerID().String()}, Value: store.Value{Data: []byte(`{"name":"ns1"}`)}},
		},
	}); err != nil {
		t.Fatalf("seed commit: %v", err)
	}

	// Enable DNSSEC with a real ECDSA P-256 key so we can verify exact DS preservation.
	priv, err := dnssec.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pub := priv.Public()
	dsBefore := pub.DS(mustName(t, z))

	d0, err := st.DNSSEC(zk)
	if err != nil {
		t.Fatalf("DNSSEC: %v", err)
	}
	if _, err := st.ChangeDNSSEC(ctx, store.DNSSECChange{
		Author: "alice",
		Source: store.SourceCLI,
		Zone:   zk,
		Base:   d0.Version,
		Action: store.EnableDNSSEC,
		NewKey: store.NewDNSSECKey{
			Algorithm: dnssec.Algorithm,
			PublicKey: pub.AppendData(nil),
			Private:   store.Private(priv.Secret()),
		},
	}); err != nil {
		t.Fatalf("EnableDNSSEC: %v", err)
	}

	// Add local access/audit logs and switches that must NOT enter backups.
	if _, err := st.RecordAccess(ctx, store.AccessEntry{
		IP: "192.0.2.50", Method: "GET", Route: "/api/zones", Status: 200, Account: "alice",
	}); err != nil {
		t.Fatalf("RecordAccess: %v", err)
	}
	if _, err := st.RecordAudit(ctx, store.AuditEntry{
		Origin: "api", Action: "zone.create", Target: z, Account: "alice",
	}); err != nil {
		t.Fatalf("RecordAudit: %v", err)
	}
	until := time.Now().UTC().Add(time.Hour)
	if _, err := st.SetSwitch(ctx, store.SwitchQueryLog, 0, true, &until); err != nil {
		t.Fatalf("SetSwitch: %v", err)
	}

	return st, dir, dsBefore
}

func TestCreateVerifyAndTamperDetection(t *testing.T) {
	ctx := context.Background()
	st, _, _ := newPopulatedStore(t)
	key := testKey(t, 0x10)
	wrongKey := testKey(t, 0x90)
	now := time.Date(2026, 12, 17, 3, 5, 0, 0, time.UTC)

	data, hdr, err := CreateBytes(ctx, st, "ns1.example.test", key, now)
	if err != nil {
		t.Fatalf("CreateBytes: %v", err)
	}
	if hdr.FormatVersion != FormatVersion {
		t.Fatalf("FormatVersion = %d, want %d", hdr.FormatVersion, FormatVersion)
	}
	if hdr.SchemaVersion != currentSchemaVersion() {
		t.Fatalf("SchemaVersion = %d, want %d", hdr.SchemaVersion, currentSchemaVersion())
	}
	if hdr.ServerName != "ns1.example.test" {
		t.Fatalf("ServerName = %q", hdr.ServerName)
	}

	// Confirm secrets are NOT present in plaintext in the backup file.
	for _, secret := range []string{
		"super-secret-password-hash-alice",
		"super-secret-api-token-value",
		"super-secret-tsig-key-material",
	} {
		if bytes.Contains(data, []byte(secret)) {
			t.Fatalf("encrypted backup contains plaintext secret %q", secret)
		}
	}

	// Verify succeeds on valid data + key.
	info, err := VerifyBytes(data, key)
	if err != nil {
		t.Fatalf("VerifyBytes: %v", err)
	}
	if info.Zones != 1 || info.Accounts != 1 || info.RRsets < 4 || info.Batches < 1 {
		t.Fatalf("unexpected VerifyResult: %+v", info)
	}

	// Wrong key fails authentication immediately.
	if _, err := VerifyBytes(data, wrongKey); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("wrong key err = %v, want ErrAuthFailed", err)
	}
	if _, err := VerifyBytes(data, nil); !errors.Is(err, ErrKeyMissing) {
		t.Fatalf("empty key err = %v, want ErrKeyMissing", err)
	}
	if _, err := VerifyBytes(data, make([]byte, 16)); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("short key err = %v, want ErrInvalidKey", err)
	}

	// 1-bit flip in EVERY region of the file must fail!
	aadLen := fixedHeaderSize + len(hdr.ServerName)
	tamperOffsets := []struct {
		name   string
		offset int
		want   error
	}{
		{"magic", 0, ErrInvalidFormat},
		{"format_version_high", 8, ErrUnsupportedFormat},
		{"created_at_aad", 15, ErrAuthFailed},
		{"nonce", 25, ErrAuthFailed},
		{"server_name_aad", fixedHeaderSize + 1, ErrAuthFailed},
		{"ciphertext_start", aadLen, ErrAuthFailed},
		{"ciphertext_mid", aadLen + (len(data)-aadLen)/2, ErrAuthFailed},
		{"gcm_tag_last_byte", len(data) - 1, ErrAuthFailed},
	}
	for _, tc := range tamperOffsets {
		t.Run("flip_"+tc.name, func(t *testing.T) {
			corrupted := bytes.Clone(data)
			corrupted[tc.offset] ^= 0x01
			_, err := VerifyBytes(corrupted, key)
			if !errors.Is(err, tc.want) {
				t.Fatalf("offset %d (%s): got err %v, want %v", tc.offset, tc.name, err, tc.want)
			}
		})
	}

	// Flipping schema_version downwards (still <= current) must fail AAD auth!
	if cur := currentSchemaVersion(); cur > 1 {
		down := bytes.Clone(data)
		binary.BigEndian.PutUint32(down[10:14], cur-1)
		if _, err := VerifyBytes(down, key); !errors.Is(err, ErrAuthFailed) {
			t.Fatalf("downgraded schema_version err = %v, want ErrAuthFailed", err)
		}
	}

	// Truncated and trailing garbage must fail.
	if _, err := VerifyBytes(data[:len(data)-1], key); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("truncated err = %v, want ErrAuthFailed", err)
	}
	if _, err := VerifyBytes(append(bytes.Clone(data), 0x00), key); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("trailing byte err = %v, want ErrAuthFailed", err)
	}
	if _, err := VerifyBytes(data[:10], key); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("short header err = %v, want ErrInvalidFormat", err)
	}
}

func TestVersionCompatibility(t *testing.T) {
	ctx := context.Background()
	st, _, _ := newPopulatedStore(t)
	key := testKey(t, 0x22)
	now := time.Date(2026, 12, 17, 3, 0, 0, 0, time.UTC)

	var chunks []store.SnapshotChunk
	if err := st.ExportSnapshot(ctx, func(c store.SnapshotChunk) error {
		chunks = append(chunks, c)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Future format version is refused.
	futureFmt, _, err := sealBackup(chunks, FormatVersion+1, currentSchemaVersion(), "ns1", key, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBytes(futureFmt, key); !errors.Is(err, ErrUnsupportedFormat) {
		t.Fatalf("future format err = %v, want ErrUnsupportedFormat", err)
	}

	// Future schema version is refused.
	futureSchema, _, err := sealBackup(chunks, FormatVersion, currentSchemaVersion()+1, "ns1", key, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBytes(futureSchema, key); !errors.Is(err, ErrNewerSchema) {
		t.Fatalf("future schema err = %v, want ErrNewerSchema", err)
	}

	// Older schema version (e.g. schema version 1) is accepted!
	olderSchema, _, err := sealBackup(chunks, FormatVersion, 1, "ns1", key, now)
	if err != nil {
		t.Fatal(err)
	}
	info, err := VerifyBytes(olderSchema, key)
	if err != nil {
		t.Fatalf("older schema VerifyBytes: %v", err)
	}
	if info.SchemaVersion != 1 {
		t.Fatalf("info.SchemaVersion = %d, want 1", info.SchemaVersion)
	}
}

func TestZipBombAndCorruptPayloads(t *testing.T) {
	key := testKey(t, 0x33)

	// Helper to encrypt arbitrary compressed bytes with a valid header+GCM tag.
	sealRaw := func(raw []byte) []byte {
		var nonce [NonceSize]byte
		_, _ = rand.Read(nonce[:])
		hdr := Header{
			FormatVersion: FormatVersion,
			SchemaVersion: currentSchemaVersion(),
			CreatedAt:     time.Now().UTC(),
			Nonce:         nonce,
			ServerName:    "ns1",
		}
		aad, err := encodeHeader(hdr)
		if err != nil {
			t.Fatal(err)
		}
		block, _ := aes.NewCipher(key)
		gcm, _ := cipher.NewGCM(block)
		out := append([]byte(nil), aad...)
		return gcm.Seal(out, nonce[:], raw, aad)
	}

	// 1. Zip bomb: 64 KiB of zeros compressed to ~100 bytes, limit set to 1024 bytes.
	origLimit := maxBackupDecompressedSize
	maxBackupDecompressedSize = 1024
	t.Cleanup(func() { maxBackupDecompressedSize = origLimit })

	var bombBuf bytes.Buffer
	gz := gzip.NewWriter(&bombBuf)
	_, _ = gz.Write(make([]byte, 64<<10))
	_ = gz.Close()

	if _, err := VerifyBytes(sealRaw(bombBuf.Bytes()), key); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("zip bomb err = %v, want ErrPayloadTooLarge", err)
	}

	// 2. Non-gzip payload inside valid GCM.
	if _, err := VerifyBytes(sealRaw([]byte("not gzip data")), key); !errors.Is(err, ErrCorruptPayload) {
		t.Fatalf("non-gzip err = %v, want ErrCorruptPayload", err)
	}

	// 3. Valid gzip containing invalid chunk framings.
	maxBackupDecompressedSize = origLimit
	gzipBytes := func(p []byte) []byte {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		_, _ = w.Write(p)
		_ = w.Close()
		return b.Bytes()
	}

	badPayloads := [][]byte{
		{},                                 // empty
		{0, 0, 0, 0},                       // zero chunks
		{0, 0, 0, 1},                       // missing chunk length
		{0, 0, 0, 1, 0, 0, 0, 50},          // truncated chunk body
		{0, 0, 0, 1, 0, 0, 0, 2, '{', '}'}, // missing start/end markers
	}
	for i, p := range badPayloads {
		if _, err := VerifyBytes(sealRaw(gzipBytes(p)), key); !errors.Is(err, ErrCorruptPayload) {
			t.Errorf("case %d: got err %v, want ErrCorruptPayload", i, err)
		}
	}
}

func TestVerifyFileAndSymlinkRejection(t *testing.T) {
	ctx := context.Background()
	st, _, _ := newPopulatedStore(t)
	key := testKey(t, 0x44)
	dir := t.TempDir()

	data, hdr, err := CreateBytes(ctx, st, "ns1", key, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	p, err := WriteLocal(dir, formatBackupFilename(hdr.CreatedAt, "ns1"), data)
	if err != nil {
		t.Fatal(err)
	}
	info, err := Verify(p, key)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if info.SizeBytes != int64(len(data)) {
		t.Fatalf("SizeBytes = %d, want %d", info.SizeBytes, len(data))
	}

	// Symlink to backup file must be rejected.
	linkPath := filepath.Join(dir, "link.udnsbak")
	if err := os.Symlink(p, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(linkPath, key); !errors.Is(err, ErrSymlink) {
		t.Fatalf("Verify symlink err = %v, want ErrSymlink", err)
	}
	if _, err := readBackupHeader(linkPath); !errors.Is(err, ErrSymlink) {
		t.Fatalf("readBackupHeader symlink err = %v, want ErrSymlink", err)
	}

	// Missing file and directory path fail cleanly.
	if _, err := Verify(filepath.Join(dir, "missing.udnsbak"), key); err == nil {
		t.Fatal("Verify missing file succeeded")
	}
	if _, err := Verify(dir, key); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("Verify directory err = %v, want ErrInvalidFormat", err)
	}

	// File exceeding maxBackupFileSize fails with ErrPayloadTooLarge.
	origFileMax := maxBackupFileSize
	maxBackupFileSize = 32
	t.Cleanup(func() { maxBackupFileSize = origFileMax })
	if _, err := Verify(p, key); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("oversized file err = %v, want ErrPayloadTooLarge", err)
	}
	if _, err := VerifyBytes(data, key); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("oversized bytes err = %v, want ErrPayloadTooLarge", err)
	}
}

func TestFormatEdgeCases(t *testing.T) {
	ctx := context.Background()
	key := testKey(t, 0x45)

	if _, _, err := CreateBytes(ctx, nil, "ns1", key, time.Now()); err == nil {
		t.Fatal("CreateBytes(nil store) succeeded")
	}
	st, _, _ := newPopulatedStore(t)
	if _, _, err := CreateBytes(ctx, st, "ns1", nil, time.Now()); !errors.Is(err, ErrKeyMissing) {
		t.Fatalf("CreateBytes(nil key) = %v", err)
	}

	// Long server name (>255) is safely capped by sealBackup, including multibyte UTF-8 strings.
	longName := string(bytes.Repeat([]byte("a"), 300))
	data, hdr, err := CreateBytes(ctx, st, longName, key, time.Time{})
	if err != nil {
		t.Fatalf("CreateBytes(longName): %v", err)
	}
	if len(hdr.ServerName) != maxServerNameLen {
		t.Fatalf("ServerName len = %d, want %d", len(hdr.ServerName), maxServerNameLen)
	}
	if _, err := VerifyBytes(data, key); err != nil {
		t.Fatalf("VerifyBytes(longName): %v", err)
	}

	for _, tc := range []struct {
		name    string
		input   string
		wantLen int
	}{
		{"2byte_even_boundary", strings.Repeat("é", 130), 254},
		{"2byte_exact_boundary", "a" + strings.Repeat("é", 128), 255},
		{"3byte_cjk", "ab" + strings.Repeat("中", 90), 254},
		{"4byte_emoji", strings.Repeat("🚀", 64), 252},
	} {
		t.Run("multibyte_"+tc.name, func(t *testing.T) {
			mbData, mbHdr, err := CreateBytes(ctx, st, tc.input, key, time.Date(2026, 12, 17, 3, 0, 0, 0, time.UTC))
			if err != nil {
				t.Fatalf("CreateBytes(%s): %v", tc.name, err)
			}
			if !utf8.ValidString(mbHdr.ServerName) {
				t.Fatalf("ServerName is not valid UTF-8: %x", []byte(mbHdr.ServerName))
			}
			if len(mbHdr.ServerName) != tc.wantLen {
				t.Fatalf("ServerName len = %d, want %d", len(mbHdr.ServerName), tc.wantLen)
			}
			info, err := VerifyBytes(mbData, key)
			if err != nil {
				t.Fatalf("VerifyBytes(%s): %v", tc.name, err)
			}
			if info.ServerName != mbHdr.ServerName {
				t.Fatalf("verified ServerName = %q, want %q", info.ServerName, mbHdr.ServerName)
			}
		})
	}

	// encodeHeader validation errors.
	if _, err := encodeHeader(Header{FormatVersion: 0, SchemaVersion: 1}); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("zero format version = %v", err)
	}
	if _, err := encodeHeader(Header{FormatVersion: 1, SchemaVersion: 0}); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("zero schema version = %v", err)
	}
	if _, err := encodeHeader(Header{FormatVersion: 1, SchemaVersion: 1, ServerName: string([]byte{0xff, 0xfe})}); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("invalid utf8 server name = %v", err)
	}

	// parseHeader edge cases: schema=0, truncated server name, invalid utf8 server name.
	h0 := make([]byte, fixedHeaderSize+4)
	copy(h0, headerMagic)
	binary.BigEndian.PutUint16(h0[8:10], FormatVersion)
	binary.BigEndian.PutUint32(h0[10:14], 0)
	if _, _, err := parseHeader(h0, 10); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("schema=0 parseHeader = %v", err)
	}
	binary.BigEndian.PutUint32(h0[10:14], 1)
	binary.BigEndian.PutUint16(h0[34:36], 100) // claims 100 bytes but only 4 remain
	if _, _, err := parseHeader(h0, 10); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("truncated server name = %v", err)
	}
	binary.BigEndian.PutUint16(h0[34:36], 2)
	h0[fixedHeaderSize], h0[fixedHeaderSize+1] = 0xff, 0xfe
	if _, _, err := parseHeader(h0, 10); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("invalid utf8 parseHeader = %v", err)
	}

	// decodeChunks edge cases: trailing bytes, wrong seq, chunk 1 clock, duplicate item/rrset.
	if _, err := encodeChunks(nil); !errors.Is(err, ErrCorruptPayload) {
		t.Fatalf("encodeChunks(nil) = %v", err)
	}
	c0 := store.SnapshotChunk{Seq: 0, Start: true, End: true}
	raw0, err := store.MarshalWireSnapshot(c0)
	if err != nil {
		t.Fatal(err)
	}
	goodFramed, err := encodeChunks([]store.SnapshotChunk{c0})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := decodeChunks(append(bytes.Clone(goodFramed), 'X')); !errors.Is(err, ErrCorruptPayload) {
		t.Fatalf("trailing bytes = %v", err)
	}

	// Chunk 1 carrying Clock must fail.
	c1Bad := store.SnapshotChunk{Seq: 1, End: true, Clock: store.Version{Time: 1, Server: 1}}
	if framed, err := encodeChunks([]store.SnapshotChunk{{Seq: 0, Start: true}, c1Bad}); err == nil {
		if _, _, derr := decodeChunks(framed); !errors.Is(derr, ErrCorruptPayload) {
			t.Fatalf("chunk 1 clock err = %v", derr)
		}
	}
	// Wrong sequence number.
	if framed, err := encodeChunks([]store.SnapshotChunk{{Seq: 2, Start: true, End: true}}); err == nil {
		if _, _, derr := decodeChunks(framed); !errors.Is(derr, ErrCorruptPayload) {
			t.Fatalf("wrong seq err = %v", derr)
		}
	}
	// Duplicate item across chunks.
	dupItem := store.SnapshotItem{Key: store.ZoneKey(mustName(t, "dup.test.")), Version: store.Version{Time: 1, Server: 1}, Value: store.Value{Data: []byte(`{}`)}}
	if framed, err := encodeChunks([]store.SnapshotChunk{
		{Seq: 0, Start: true, Items: []store.SnapshotItem{dupItem}},
		{Seq: 1, End: true, Items: []store.SnapshotItem{dupItem}},
	}); err == nil {
		if _, _, derr := decodeChunks(framed); !errors.Is(derr, ErrCorruptPayload) {
			t.Fatalf("dup item err = %v", derr)
		}
	}
	// Duplicate RRset across chunks.
	dupRR := store.SnapshotRRset{
		Key:     store.RRsetKey(mustName(t, "dup.test."), mustName(t, "dup.test."), dns.TypeA),
		Version: store.Version{Time: 1, Server: 1},
		Created: store.Version{Time: 1, Server: 1},
		Value:   store.Value{RRset: mustRRset(t, "dup.test.", dns.TypeA, 300, "192.0.2.1")},
	}
	if framed, err := encodeChunks([]store.SnapshotChunk{
		{Seq: 0, Start: true, RRsets: []store.SnapshotRRset{dupRR}},
		{Seq: 1, End: true, RRsets: []store.SnapshotRRset{dupRR}},
	}); err == nil {
		if _, _, derr := decodeChunks(framed); !errors.Is(derr, ErrCorruptPayload) {
			t.Fatalf("dup rrset err = %v", derr)
		}
	}
	_ = raw0
}

func TestDecodeChunksRejectsOversizedCountBeforeAllocation(t *testing.T) {
	// Claim maxChunkCount (1 Mi) chunks in a 12-byte payload -> must fail immediately with ErrCorruptPayload.
	hugeCountPayload := make([]byte, 12)
	binary.BigEndian.PutUint32(hugeCountPayload[:4], maxChunkCount)
	if _, _, err := decodeChunks(hugeCountPayload); !errors.Is(err, ErrCorruptPayload) || !strings.Contains(err.Error(), "exceeds remaining payload size") {
		t.Fatalf("huge count on tiny payload err = %v, want ErrCorruptPayload (exceeds remaining payload size)", err)
	}

	// Boundary: count=2 requires at least 2*4 = 8 remaining bytes; 7 remaining bytes must fail
	// with the pre-allocation guard error rather than falling through to per-chunk parsing.
	shortPayload := make([]byte, 4+7)
	binary.BigEndian.PutUint32(shortPayload[:4], 2)
	if _, _, err := decodeChunks(shortPayload); !errors.Is(err, ErrCorruptPayload) || !strings.Contains(err.Error(), "exceeds remaining payload size") {
		t.Fatalf("count=2 with 7 trailing bytes err = %v, want ErrCorruptPayload (exceeds remaining payload size)", err)
	}

	// Exact boundary: count=2 with 8 remaining bytes passes the pre-allocation guard and fails on chunk 0 length.
	exactPayload := make([]byte, 4+8)
	binary.BigEndian.PutUint32(exactPayload[:4], 2)
	if _, _, err := decodeChunks(exactPayload); !errors.Is(err, ErrCorruptPayload) || strings.Contains(err.Error(), "exceeds remaining payload size") {
		t.Fatalf("count=2 with 8 trailing bytes err = %v, want per-chunk ErrCorruptPayload", err)
	}

	// Uint32 max (0xffffffff) must fail with ErrPayloadTooLarge without int overflow.
	maxU32Payload := make([]byte, 12)
	binary.BigEndian.PutUint32(maxU32Payload[:4], 0xffffffff)
	if _, _, err := decodeChunks(maxU32Payload); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("count=0xffffffff err = %v, want ErrPayloadTooLarge", err)
	}
}

func TestBackupStreamingCapsAndReadHeaderRegularFile(t *testing.T) {
	// 1. Default safety caps must be aligned at 128 MiB (matching sync.maxSnapshotBytes).
	if defaultMaxFileSize != 128<<20 {
		t.Fatalf("defaultMaxFileSize = %d, want %d (128 MiB)", defaultMaxFileSize, 128<<20)
	}
	if defaultMaxDecompressedSize != 128<<20 {
		t.Fatalf("defaultMaxDecompressedSize = %d, want %d (128 MiB)", defaultMaxDecompressedSize, 128<<20)
	}
	if maxBackupFileSize != 128<<20 || maxBackupDecompressedSize != 128<<20 {
		t.Fatalf("runtime limits = (%d, %d), want (128 MiB, 128 MiB)", maxBackupFileSize, maxBackupDecompressedSize)
	}

	// 2. Streaming multi-chunk round-trip (encodeChunksTo -> gzip -> AES-GCM -> gzip -> decodeChunksFrom).
	key := testKey(t, 0x71)
	now := time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)
	z1 := mustName(t, "stream1.test.")
	z2 := mustName(t, "stream2.test.")
	chunksIn := []store.SnapshotChunk{
		{
			Seq:   0,
			Start: true,
			Clock: store.Version{Time: 1000, Server: 1},
			Items: []store.SnapshotItem{
				{Key: store.ZoneKey(z1), Version: store.Version{Time: 100, Server: 1}, Value: store.Value{Data: []byte(`{}`)}},
				{Key: store.Key{Kind: store.KindAccount, Account: "bob"}, Version: store.Version{Time: 101, Server: 1}, Value: store.Value{Data: []byte(`{"role":"admin"}`)}},
			},
			RRsets: []store.SnapshotRRset{
				{
					Key:     store.RRsetKey(z1, z1, dns.TypeA),
					Version: store.Version{Time: 102, Server: 1},
					Created: store.Version{Time: 102, Server: 1},
					Value:   store.Value{RRset: mustRRset(t, "stream1.test.", dns.TypeA, 300, "192.0.2.10")},
				},
			},
		},
		{
			Seq: 1,
			End: true,
			Items: []store.SnapshotItem{
				{Key: store.ZoneKey(z2), Version: store.Version{Time: 200, Server: 1}, Value: store.Value{Data: []byte(`{}`)}},
			},
			RRsets: []store.SnapshotRRset{
				{
					Key:     store.RRsetKey(z2, z2, dns.TypeA),
					Version: store.Version{Time: 201, Server: 1},
					Created: store.Version{Time: 201, Server: 1},
					Value:   store.Value{RRset: mustRRset(t, "stream2.test.", dns.TypeA, 300, "192.0.2.20")},
				},
			},
		},
	}

	var streamBuf bytes.Buffer
	if err := encodeChunksTo(&streamBuf, chunksIn); err != nil {
		t.Fatalf("encodeChunksTo: %v", err)
	}
	framed, err := encodeChunks(chunksIn)
	if err != nil {
		t.Fatalf("encodeChunks: %v", err)
	}
	if !bytes.Equal(streamBuf.Bytes(), framed) {
		t.Fatal("encodeChunksTo output differs from encodeChunks")
	}

	sealed, hdr, err := sealBackup(chunksIn, FormatVersion, currentSchemaVersion(), "ns-stream", key, now)
	if err != nil {
		t.Fatalf("sealBackup: %v", err)
	}
	decoded, err := ReadBackupBytes(sealed, key)
	if err != nil {
		t.Fatalf("ReadBackupBytes: %v", err)
	}
	if decoded.Info.ChunkCount != 2 || decoded.Info.Zones != 2 || decoded.Info.Accounts != 1 || decoded.Info.RRsets != 2 {
		t.Fatalf("unexpected decoded summary: %+v", decoded.Info)
	}
	if len(decoded.Chunks) != 2 {
		t.Fatalf("len(decoded.Chunks) = %d, want 2", len(decoded.Chunks))
	}

	// 3. Exact decompressed boundary: limit == len(framed) succeeds; limit == len(framed)-1 (limit+1 bytes) fails with ErrPayloadTooLarge.
	plainLen := int64(len(framed))
	origLimit := maxBackupDecompressedSize
	t.Cleanup(func() { maxBackupDecompressedSize = origLimit })

	maxBackupDecompressedSize = plainLen
	if _, err := VerifyBytes(sealed, key); err != nil {
		t.Fatalf("VerifyBytes at exact decompressed limit (%d bytes): %v", plainLen, err)
	}

	maxBackupDecompressedSize = plainLen - 1
	if _, err := VerifyBytes(sealed, key); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("VerifyBytes at limit+1 (%d > %d): err = %v, want ErrPayloadTooLarge", plainLen, plainLen-1, err)
	}

	// 4. Trailing 1 byte after valid chunks: at limit == plainLen triggers ErrPayloadTooLarge; above limit triggers ErrCorruptPayload.
	sealGzip := func(rawPlain []byte) []byte {
		var gzBuf bytes.Buffer
		w := gzip.NewWriter(&gzBuf)
		if _, err := w.Write(rawPlain); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		var nonce [NonceSize]byte
		_, _ = rand.Read(nonce[:])
		h := Header{
			FormatVersion: FormatVersion,
			SchemaVersion: currentSchemaVersion(),
			CreatedAt:     now,
			Nonce:         nonce,
			ServerName:    "ns-stream",
		}
		aad, err := encodeHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		block, _ := aes.NewCipher(key)
		gcm, _ := cipher.NewGCM(block)
		return gcm.Seal(append([]byte(nil), aad...), nonce[:], gzBuf.Bytes(), aad)
	}
	withTrailing := sealGzip(append(bytes.Clone(framed), 0x42))

	maxBackupDecompressedSize = plainLen
	if _, err := VerifyBytes(withTrailing, key); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("trailing byte exceeding exact limit err = %v, want ErrPayloadTooLarge", err)
	}
	maxBackupDecompressedSize = plainLen + 16
	if _, err := VerifyBytes(withTrailing, key); !errors.Is(err, ErrCorruptPayload) {
		t.Fatalf("trailing byte within limit err = %v, want ErrCorruptPayload", err)
	}
	maxBackupDecompressedSize = origLimit

	// 5. readBackupHeader must reject directories (non-regular files) with ErrInvalidFormat and accept regular files.
	dir := t.TempDir()
	if _, err := readBackupHeader(dir); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("readBackupHeader(dir) err = %v, want ErrInvalidFormat", err)
	}
	filePath, err := WriteLocal(dir, formatBackupFilename(hdr.CreatedAt, "ns-stream"), sealed)
	if err != nil {
		t.Fatalf("WriteLocal: %v", err)
	}
	gotHdr, err := readBackupHeader(filePath)
	if err != nil {
		t.Fatalf("readBackupHeader(regular file): %v", err)
	}
	if gotHdr.ServerName != "ns-stream" || gotHdr.FormatVersion != FormatVersion {
		t.Fatalf("readBackupHeader = %+v, want ServerName=ns-stream FormatVersion=%d", gotHdr, FormatVersion)
	}
}

func TestBackupRejectsFIFOAndSymlinkWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	key := testKey(t, 0x72)

	fifoPath := filepath.Join(dir, "pipe.udnsbak")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}

	regularPath := filepath.Join(dir, "regular.udnsbak")
	if err := os.WriteFile(regularPath, []byte("placeholder"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	linkToRegular := filepath.Join(dir, "link-regular.udnsbak")
	if err := os.Symlink(regularPath, linkToRegular); err != nil {
		t.Fatalf("Symlink(regular): %v", err)
	}

	linkToFIFO := filepath.Join(dir, "link-fifo.udnsbak")
	if err := os.Symlink(fifoPath, linkToFIFO); err != nil {
		t.Fatalf("Symlink(fifo): %v", err)
	}

	cases := []struct {
		name string
		path string
		want error
	}{
		{"fifo", fifoPath, ErrInvalidFormat},
		{"symlink_to_regular", linkToRegular, ErrSymlink},
		{"symlink_to_fifo", linkToFIFO, ErrSymlink},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			check := func(op string, fn func() error) {
				t.Helper()
				done := make(chan error, 1)
				go func() {
					done <- fn()
				}()
				select {
				case err := <-done:
					if !errors.Is(err, tc.want) {
						t.Fatalf("%s(%s) = %v, want %v", op, tc.path, err, tc.want)
					}
				case <-time.After(2 * time.Second):
					t.Fatalf("%s(%s) blocked instead of failing pre-open", op, tc.path)
				}
			}

			check("readBackupFile", func() error {
				_, err := readBackupFile(tc.path)
				return err
			})
			check("Verify", func() error {
				_, err := Verify(tc.path, key)
				return err
			})
			check("readBackupHeader", func() error {
				_, err := readBackupHeader(tc.path)
				return err
			})
		})
	}
}
