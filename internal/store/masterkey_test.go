package store

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
)

func TestMasterKeyRefused(t *testing.T) {
	base := t.TempDir()
	closeTest(t, openTest(t, base, 2))
	good := readFile(t, filepath.Join(base, masterKeyFile))
	text := strings.TrimSpace(string(good))

	content := func(b []byte) func(string) error {
		return func(path string) error { return os.WriteFile(path, b, 0o600) }
	}
	cases := map[string]struct {
		prepare func(path string) error // puts in place what there is instead of the key
		want    error
	}{
		"missing":            {func(string) error { return nil }, ErrKeyMissing},
		"of another server":  {content(hexKey()), ErrKeyMismatch},
		"empty":              {content(nil), ErrKeyInvalid},
		"cut short":          {content(good[:40]), ErrKeyInvalid},
		"not hexadecimal":    {content([]byte("zz" + text[2:] + "\n")), ErrKeyInvalid},
		"other ending":       {content([]byte(text + " ")), ErrKeyInvalid},
		"a folder":           {func(path string) error { return os.Mkdir(path, 0o700) }, ErrKeyInvalid},
		"a link to nothing":  {func(path string) error { return os.Symlink("nothing", path) }, ErrKeyInvalid},
		"a link to the key":  {func(path string) error { return linkToKey(path, good) }, ErrKeyInvalid},
		"without line break": {content([]byte(text)), nil},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			dir := copyFiles(t, base, masterKeyFile)
			keyPath, dbPath := filepath.Join(dir, masterKeyFile), filepath.Join(dir, databaseFile)
			if err := c.prepare(keyPath); err != nil {
				t.Fatal(err)
			}
			// With a migration to apply: a refused key comes before any change.
			s, err := open(t.Context(), dir, testMigrations(3))
			if c.want == nil {
				if err != nil {
					t.Fatal(err)
				}
				closeTest(t, s)
				return
			}
			if !errors.Is(err, c.want) || errors.Is(err, ErrCorrupt) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			for _, secret := range []string{text, text[2:], text[:40]} {
				if strings.Contains(err.Error(), secret) {
					t.Error("the message shows the key")
				}
			}
			if !bytes.Equal(readFile(t, dbPath), readFile(t, filepath.Join(base, databaseFile))) {
				t.Error("the database changed")
			}
			if exists(t, filepath.Join(dir, copyFile(2))) {
				t.Error("the migration started")
			}
			if name == "missing" && exists(t, keyPath) {
				t.Error("a new key took the place of the missing one")
			}
		})
	}
}

func hexKey() []byte { return []byte(hex.EncodeToString(randomBytes(masterKeySize)) + "\n") }

func linkToKey(path string, content []byte) error {
	target := filepath.Join(filepath.Dir(path), "elsewhere")
	if err := os.WriteFile(target, content, 0o600); err != nil {
		return err
	}
	return os.Symlink(target, path)
}

// A damaged check of the key, or identity, is damage, not a wrong key.
func TestDamagedServerRow(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir, 1)
	mustExec(t, s, "UPDATE server SET key_check = randomblob(32)")
	closeTest(t, s)
	if _, err := Open(t.Context(), dir); !errors.Is(err, ErrCorrupt) || errors.Is(err, ErrKeyMismatch) {
		t.Errorf("damaged check: %v", err)
	}
	if err := new(keyring).verify([]byte("short")); !errors.Is(err, ErrCorrupt) {
		t.Errorf("short check: %v", err)
	}
}

// The first start stopped after the key and the schema, before the identity.
func TestFirstStartResumes(t *testing.T) {
	dir := t.TempDir()
	key := hexKey()
	writeFile(t, filepath.Join(dir, masterKeyFile), key)
	writeFile(t, filepath.Join(dir, masterKeyFile+tmpSuffix), []byte("half"))
	s := openTest(t, dir, 1)
	mustExec(t, s, "DELETE FROM server")
	closeTest(t, s)
	s = openTest(t, dir, 1)
	if s.ServerID() == 0 || !bytes.Equal(readFile(t, filepath.Join(dir, masterKeyFile)), key) {
		t.Errorf("identity %v, or the key changed", s.ServerID())
	}
	if exists(t, filepath.Join(dir, masterKeyFile+tmpSuffix)) {
		t.Error("the half written key is still there")
	}
}

// An empty database next to a key is what an interrupted first start leaves, and also what is
// left of a server whose database was lost: it starts, and says so.
func TestKeyWithoutDatabase(t *testing.T) {
	for name, prepare := range map[string]func(path string) error{
		"empty":   func(path string) error { return os.Truncate(path, 0) },
		"missing": os.Remove,
	} {
		dir := t.TempDir()
		s := openTest(t, dir, 1)
		if len(s.Warnings()) != 0 {
			t.Errorf("warnings on a new server: %q", s.Warnings())
		}
		closeTest(t, s)
		if err := prepare(filepath.Join(dir, databaseFile)); err != nil {
			t.Fatal(err)
		}
		s = openTest(t, dir, 1)
		if got := s.Warnings(); len(got) != 1 || !strings.Contains(got[0], "starts without data") {
			t.Errorf("%s: warnings %q", name, got)
		}
		closeTest(t, s)
		s = openTest(t, dir, 1)
		if len(s.Warnings()) != 0 {
			t.Errorf("%s: warnings on the next start: %q", name, s.Warnings())
		}
	}
}

// A refusal changes no file, also when a crash left a write-ahead log, which the last connection that
// can write moves into the database.
func TestRefusedKeyWithLog(t *testing.T) {
	base := t.TempDir()
	s := openTest(t, base, 2)
	mustExec(t, s, "INSERT INTO item (id, value) VALUES (5000, 'in the log')")
	const missing = "missing"
	for name, want := range map[string]error{missing: ErrKeyMissing, "of another server": ErrKeyMismatch} {
		dir := copyFiles(t, base, masterKeyFile, shmFile)
		if name != missing {
			writeFile(t, filepath.Join(dir, masterKeyFile), hexKey())
		}
		before := folderText(t, dir)
		_, err := open(t.Context(), dir, testMigrations(2))
		if !errors.Is(err, want) {
			t.Fatalf("%s: %v", name, err)
		}
		if folderText(t, dir) != before {
			t.Errorf("%s: the files changed", name)
		}
		if !strings.Contains(strings.ToLower(err.Error()), "no data was changed") {
			t.Errorf("%s: %v", name, err)
		}
		writeFile(t, filepath.Join(dir, masterKeyFile), readFile(t, filepath.Join(base, masterKeyFile)))
		if got := queryInt(t, openTest(t, dir, 2), "SELECT count(*) FROM item WHERE id = 5000"); got != 1 {
			t.Errorf("%s: the data changed", name)
		}
	}
}

// On a server without data, what is in the place of the key is refused too, not replaced.
func TestFirstStartWithInvalidKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, masterKeyFile)
	writeFile(t, path, []byte("not a key"))
	if _, err := Open(t.Context(), dir); !errors.Is(err, ErrKeyInvalid) {
		t.Errorf("invalid key: %v", err)
	}
	if string(readFile(t, path)) != "not a key" {
		t.Error("the file was replaced")
	}
	// Nor is a leftover that cannot be removed ignored.
	if err := os.MkdirAll(filepath.Join(dir, masterKeyFile+tmpSuffix, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(t.Context(), dir); !errors.Is(err, ErrIO) {
		t.Errorf("leftover that cannot be removed: %v", err)
	}
}

func TestSecrets(t *testing.T) {
	keys, err := newKeyring(randomBytes(masterKeySize))
	if err != nil {
		t.Fatal(err)
	}
	secret := randomBytes(32)
	ref := secretRef{kind: "tsig-key", id: []string{"ab", "c"}}
	sealed := keys.seal(ref, secret)
	if got, err := keys.open(ref, sealed); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("open: %v", err)
	}
	if bytes.Equal(sealed, keys.seal(ref, secret)) {
		t.Error("the same secret sealed twice is equal: the nonce repeats")
	}
	if got, err := keys.open(ref, keys.seal(ref, nil)); err != nil || len(got) != 0 {
		t.Errorf("empty secret: %v %v", got, err)
	}

	for name, other := range map[string]secretRef{
		"another item":         {kind: "tsig-key", id: []string{"ab", "d"}},
		"another kind":         {kind: "dnssec-key", id: []string{"ab", "c"}},
		"parts cut otherwise":  {kind: "tsig-key", id: []string{"a", "bc"}},
		"parts joined":         {kind: "tsig-key", id: []string{"abc"}},
		"kind joined to parts": {kind: "tsig-keyab", id: []string{"c"}},
	} {
		if _, err := keys.open(other, sealed); !errors.Is(err, ErrSecretDamaged) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for i := range sealed {
		changed := bytes.Clone(sealed)
		changed[i] ^= 1
		if _, err := keys.open(ref, changed); !errors.Is(err, ErrSecretDamaged) {
			t.Errorf("byte %d changed: %v", i, err)
		}
		if _, err := keys.open(ref, sealed[:i]); !errors.Is(err, ErrSecretDamaged) {
			t.Errorf("cut at byte %d: %v", i, err)
		}
	}
	wrong, err := newKeyring(randomBytes(masterKeySize))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrong.open(ref, sealed); !errors.Is(err, ErrSecretDamaged) {
		t.Errorf("another master key: %v", err)
	}
}

// Criterion of specs/007: a copy of the database, without the master key, reveals no secret.
// The files are searched for the bytes of the secrets while the store is open, with its
// write-ahead log, and after it is closed, with the copy made before a migration.
func TestCopyRevealsNoSecret(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir, 2)
	master, err := hex.DecodeString(strings.TrimSpace(string(readFile(t, filepath.Join(dir, masterKeyFile)))))
	if err != nil {
		t.Fatal(err)
	}
	secrets := [][]byte{master}
	for i := range 20 {
		secret := randomBytes(32)
		secrets = append(secrets, secret)
		sealed := s.keys.seal(secretRef{kind: "tsig-key", id: []string{"k"}}, secret)
		mustExec(t, s, "INSERT INTO item (id, value) VALUES (?, ?)", 10000+i, hex.EncodeToString(sealed))
	}
	// The search works: it finds something that is in the clear.
	plain := randomBytes(32)
	mustExec(t, s, "INSERT INTO item (value) VALUES (?)", hex.EncodeToString(plain))

	check := func(when string, wantFiles ...string) {
		t.Helper()
		stolen := copyFiles(t, dir, masterKeyFile)
		for _, name := range wantFiles {
			if !exists(t, filepath.Join(stolen, name)) {
				t.Errorf("%s: %s is not among the files", when, name)
			}
		}
		if len(findBytes(t, stolen, plain)) == 0 {
			t.Errorf("%s: the search does not find data in the clear", when)
		}
		for _, secret := range secrets {
			if found := findBytes(t, stolen, secret); len(found) > 0 {
				t.Errorf("%s: a secret is in %v", when, found)
			}
		}
	}
	check("open", databaseFile, databaseFile+"-wal")
	closeTest(t, s)
	check("closed", databaseFile)
	closeTest(t, openTest(t, dir, 3))
	check("migrated", databaseFile, copyFile(2))
	if _, err := open(t.Context(), copyFiles(t, dir, masterKeyFile), testMigrations(3)); !errors.Is(err, ErrKeyMissing) {
		t.Errorf("the copy opened without the key: %v", err)
	}
}

func TestMasterKeyBufferHygienePreservesReturnedKey(t *testing.T) {
	dir := t.TempDir()
	d, err := openFolder(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.close() }()

	created, err := d.createMasterKey()
	if err != nil {
		t.Fatalf("createMasterKey: %v", err)
	}
	if len(created) != masterKeySize || bytes.Equal(created, make([]byte, masterKeySize)) {
		t.Fatalf("createMasterKey returned empty or zeroed key (len=%d)", len(created))
	}

	readBack, opened, err := d.readMasterKey()
	if err != nil {
		t.Fatalf("readMasterKey: %v", err)
	}
	if opened {
		t.Error("newly created master key reported opened=true")
	}
	if !bytes.Equal(readBack, created) {
		t.Fatal("readMasterKey did not match createMasterKey")
	}

	beforeKeyring := bytes.Clone(readBack)
	kr, err := newKeyring(readBack)
	if err != nil {
		t.Fatalf("newKeyring: %v", err)
	}
	if !bytes.Equal(readBack, beforeKeyring) {
		t.Fatal("newKeyring mutated caller master key slice")
	}
	ref := secretRef{kind: "tsig-key", id: []string{"hygiene"}}
	secret := randomBytes(32)
	got, err := kr.open(ref, kr.seal(ref, secret))
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("keyring seal/open failed after temporary buffer clear: %v", err)
	}

	// Odd-length 63 hex chars + '\n' (64 bytes total) must fail with ErrKeyInvalid and nil key.
	oddHex := append(bytes.Repeat([]byte("a"), 2*masterKeySize-1), '\n')
	writeFile(t, filepath.Join(dir, masterKeyFile), oddHex)
	if k, _, err := d.readMasterKey(); !errors.Is(err, ErrKeyInvalid) || k != nil {
		t.Fatalf("odd-length hex master key = (key=%v, err=%v), want (nil, ErrKeyInvalid)", k, err)
	}

	// Replace failure in createMasterKey clears and returns nil key.
	dir2 := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir2, masterKeyFile, "blocker"), 0o700); err != nil {
		t.Fatal(err)
	}
	d2, err := openFolder(dir2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d2.close() }()
	if k, err := d2.createMasterKey(); !errors.Is(err, ErrIO) || k != nil {
		t.Fatalf("createMasterKey replace failure = (key=%v, err=%v), want (nil, ErrIO)", k, err)
	}
}

func TestUseKeyClearsMasterSlice(t *testing.T) {
	master := randomBytes(masterKeySize)
	s := &Store{}
	if err := s.useKey(master, false); err != nil {
		t.Fatalf("useKey: %v", err)
	}
	if !bytes.Equal(master, make([]byte, masterKeySize)) {
		t.Fatal("useKey did not clear master key slice")
	}
	ref := secretRef{kind: "tsig-key", id: []string{"usekey"}}
	secret := randomBytes(32)
	got, err := s.keys.open(ref, s.keys.seal(ref, secret))
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("keyring seal/open after useKey failed: %v", err)
	}
}

func TestSealLocalAndOpenLocal(t *testing.T) {
	s := newServer(t)

	plainManaged := []byte("udns-test-managed-tls-key-payload")
	plainCSR := []byte("udns-test-pending-csr-key-payload")

	sealedManaged, err := s.SealLocal("tls/managed.key", plainManaged)
	if err != nil {
		t.Fatalf("SealLocal(managed): %v", err)
	}
	sealedCSR, err := s.SealLocal("tls/pending-csr.key", plainCSR)
	if err != nil {
		t.Fatalf("SealLocal(pending-csr): %v", err)
	}
	if bytes.Contains(sealedManaged, plainManaged) {
		t.Fatal("SealLocal returned plaintext")
	}

	gotManaged, err := s.OpenLocal("tls/managed.key", sealedManaged)
	if err != nil || !bytes.Equal(gotManaged, plainManaged) {
		t.Fatalf("OpenLocal(managed) = (%q, %v)", gotManaged, err)
	}
	gotCSR, err := s.OpenLocal("tls/pending-csr.key", sealedCSR)
	if err != nil || !bytes.Equal(gotCSR, plainCSR) {
		t.Fatalf("OpenLocal(pending-csr) = (%q, %v)", gotCSR, err)
	}

	// Cross-purpose open must fail with ErrSecretDamaged (AAD domain separation).
	if _, err := s.OpenLocal("tls/pending-csr.key", sealedManaged); !errors.Is(err, ErrSecretDamaged) {
		t.Errorf("cross-purpose OpenLocal = %v, want ErrSecretDamaged", err)
	}
	// Corrupted blob fails with ErrSecretDamaged.
	tampered := bytes.Clone(sealedManaged)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := s.OpenLocal("tls/managed.key", tampered); !errors.Is(err, ErrSecretDamaged) {
		t.Errorf("tampered OpenLocal = %v, want ErrSecretDamaged", err)
	}
	// Empty purpose fails with ErrInvalidInput.
	if _, err := s.SealLocal("", plainManaged); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("SealLocal empty purpose = %v, want ErrInvalidInput", err)
	}
	if _, err := s.OpenLocal("", sealedManaged); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("OpenLocal empty purpose = %v, want ErrInvalidInput", err)
	}
	// Uninitialized store without keyring fails with ErrKeyMissing.
	emptyStore := &Store{}
	if _, err := emptyStore.SealLocal("tls/managed.key", plainManaged); !errors.Is(err, ErrKeyMissing) {
		t.Errorf("SealLocal nil keys = %v, want ErrKeyMissing", err)
	}
	if _, err := emptyStore.OpenLocal("tls/managed.key", sealedManaged); !errors.Is(err, ErrKeyMissing) {
		t.Errorf("OpenLocal nil keys = %v, want ErrKeyMissing", err)
	}

	// Closed store fails with ErrClosed.
	closeTest(t, s.Store)
	if _, err := s.SealLocal("tls/managed.key", plainManaged); !errors.Is(err, ErrClosed) {
		t.Errorf("SealLocal closed = %v, want ErrClosed", err)
	}
	if _, err := s.OpenLocal("tls/managed.key", sealedManaged); !errors.Is(err, ErrClosed) {
		t.Errorf("OpenLocal closed = %v, want ErrClosed", err)
	}
}

func TestRotateMasterKeyEndToEndAndReopen(t *testing.T) {
	ctx := t.Context()
	a := newServer(t)
	b := newServer(t)
	dir := a.dir.path

	// Populate ALL secret kinds on server a:
	// 1. Account (with password hash private part)
	// 2. Token (with token secret hash)
	// 3. Zone + named view + TSIG key (with TSIG secret)
	// 4. DNSSEC key (real ECDSA P-256 key, with Signer attached)
	// 5. Reserve entry WITH non-NULL encrypted private part (via concurrent account creation from b)
	// 6. Local TLS secrets sealed via SealLocal
	accKey := Key{Kind: KindAccount, Account: "alice"}
	tokKey := Key{Kind: KindToken, Account: "alice", ID: "tok1"}
	tsigKey := Key{Kind: KindTSIGKey, Zone: name(testZone), Account: "alice", ID: "tsig1"}
	accPriv := "hash-alice-v1"
	tokPriv := "token-secret-v1"
	tsigPriv := "tsig-hmac-secret-0123456789abcdef"

	a.commit(t,
		append(newZone(testZone, rr(testZone, "www", dns.TypeA, "192.0.2.10")),
			EditItem{Key: ZoneViewKey(name(testZone), "eu"), Value: Value{Data: []byte(`{"priority":10,"networks":["192.0.2.0/24"]}`)}},
			data(accKey, `{"role":"admin"}`, accPriv),
			data(tokKey, `{"name":"ci-token"}`, tokPriv),
			data(tsigKey, `{"name":"acme","algorithm":"hmac-sha256"}`, tsigPriv),
		)...,
	)

	// Attach real signer and import a real DNSSEC key (DSAlreadyPublished=true).
	if _, err := a.SetSigner(ctx, func(_ context.Context, z ZoneToSign) (*dns.Zone, error) {
		for _, k := range z.DNSSEC.Keys {
			priv, err := z.Private(k.ID)
			if err != nil {
				return nil, err
			}
			parsed, err := dnssec.ParsePrivateKeyWithAlgorithm(k.Algorithm, priv.Reveal())
			clear(priv)
			if err != nil {
				return nil, err
			}
			parsed.Clear()
		}
		return z.Zone, nil
	}); err != nil {
		t.Fatalf("SetSigner: %v", err)
	}
	dnssecKey, err := dnssec.GenerateKeyWithAlgorithm(dnssec.AlgECDSAP256SHA256, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer dnssecKey.Clear()
	dnssecSecret := dnssecKey.Secret()
	defer clear(dnssecSecret)

	d0, err := a.DNSSEC(testZoneKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.ChangeDNSSEC(ctx, DNSSECChange{
		Author: "alice", Source: SourceWeb, Zone: testZoneKey, Base: d0.Version,
		Action: ImportDNSSEC, ImportedKey: dnssecKey, DSAlreadyPublished: true,
	}); err != nil {
		t.Fatalf("ImportDNSSEC: %v", err)
	}
	dBefore, err := a.DNSSEC(testZoneKey)
	if err != nil || len(dBefore.Keys) != 1 {
		t.Fatalf("DNSSEC before rotation = (%+v, %v)", dBefore, err)
	}
	dnssecKeyID := dBefore.Keys[0].ID

	// Create a real reserve entry WITH an encrypted private part on server a:
	// Server a creates "bob" at T0, server b independently creates "bob" at T+1s (newer creation),
	// and server a edits "bob" at T+2s (newer version on older creation); applying b's batch demotes
	// b's competing creation into a's reserve table WITH its encrypted private part.
	bobKey := Key{Kind: KindAccount, Account: "bob"}
	bobReservePriv := "bob-competing-creation-secret"
	bobWinnerPriv := "bob-winner-edited-secret"
	rBob1 := a.commit(t, data(bobKey, `{"role":"editor"}`, "bob-initial-secret"))
	b.after(time.Second).commit(t, data(bobKey, `{"role":"editor"}`, bobReservePriv))
	bobEdit := data(bobKey, `{"role":"admin"}`, bobWinnerPriv)
	bobEdit.Base = rBob1.Version
	a.after(2*time.Second).commit(t, bobEdit)
	bBatches, err := b.Batches(ctx, b.ServerID(), 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, batch := range bBatches {
		if _, err := a.Apply(ctx, batch); err != nil {
			t.Fatal(err)
		}
	}

	reservePrivCount := queryInt(t, a.Store, "SELECT count(*) FROM reserve WHERE private IS NOT NULL")
	if reservePrivCount < 1 {
		t.Fatalf("expected >= 1 encrypted reserve row before rotation, got %d", reservePrivCount)
	}
	itemPrivCount := queryInt(t, a.Store, "SELECT count(*) FROM item WHERE private IS NOT NULL")
	if itemPrivCount != 5 { // alice, bob, tok1, tsig1, dnssec key
		t.Fatalf("item private count = %d, want 5", itemPrivCount)
	}

	// Seal two local TLS secrets under master.key.
	tlsPlain := []byte("managed-tls-private-key-pem-bytes")
	csrPlain := []byte("pending-csr-private-key-pem-bytes")
	tlsSealed, err := a.SealLocal("tls/managed.key", tlsPlain)
	if err != nil {
		t.Fatal(err)
	}
	csrSealed, err := a.SealLocal("tls/pending-csr.key", csrPlain)
	if err != nil {
		t.Fatal(err)
	}

	oldMasterFile := readFile(t, filepath.Join(dir, masterKeyFile))
	oldMasterHex := strings.TrimSpace(string(oldMasterFile))

	statusBefore, err := a.MasterKeyStatus(ctx)
	if err != nil {
		t.Fatalf("MasterKeyStatus(before): %v", err)
	}
	if len(statusBefore.Fingerprint) != 16 {
		t.Fatalf("fingerprint len = %d (%q), want 16 hex chars", len(statusBefore.Fingerprint), statusBefore.Fingerprint)
	}
	if _, err := hex.DecodeString(statusBefore.Fingerprint); err != nil {
		t.Fatalf("fingerprint %q is not valid hex: %v", statusBefore.Fingerprint, err)
	}
	if strings.Contains(oldMasterHex, statusBefore.Fingerprint) {
		t.Fatal("fingerprint must not be derived directly from raw master key")
	}
	if statusBefore.EncryptedSecrets != itemPrivCount+reservePrivCount {
		t.Fatalf("EncryptedSecrets = %d, want %d", statusBefore.EncryptedSecrets, itemPrivCount+reservePrivCount)
	}
	if statusBefore.RotatedAt.IsZero() {
		t.Fatal("RotatedAt is zero")
	}

	// 1. Rotate with auto-generated 32-byte key + two-phase prepare/commit/abort reencryptLocal callback
	// writing real staged files on disk under <data_dir>/tls/.
	tlsDir := filepath.Join(dir, "tls")
	if err := os.MkdirAll(tlsDir, 0o750); err != nil {
		t.Fatal(err)
	}
	managedPath := filepath.Join(tlsDir, "managed.key.enc")
	csrPath := filepath.Join(tlsDir, "pending-csr.key.enc")
	writeFile(t, managedPath, tlsSealed)
	writeFile(t, csrPath, csrSealed)

	makeTwoPhase := func(committed, aborted *bool) func(
		open func(string, []byte) ([]byte, error),
		seal func(string, []byte) ([]byte, error),
	) (func() error, func(), error) {
		return func(
			open func(string, []byte) ([]byte, error),
			seal func(string, []byte) ([]byte, error),
		) (func() error, func(), error) {
			curManaged := readFile(t, managedPath)
			curCSR := readFile(t, csrPath)
			p1, err := open("tls/managed.key", curManaged)
			if err != nil {
				return nil, nil, err
			}
			defer clear(p1)
			s1, err := seal("tls/managed.key", p1)
			if err != nil {
				return nil, nil, err
			}
			p2, err := open("tls/pending-csr.key", curCSR)
			if err != nil {
				return nil, nil, err
			}
			defer clear(p2)
			s2, err := seal("tls/pending-csr.key", p2)
			if err != nil {
				return nil, nil, err
			}
			mTmp := managedPath + tmpSuffix
			cTmp := csrPath + tmpSuffix
			if err := os.WriteFile(mTmp, s1, 0o600); err != nil {
				return nil, nil, err
			}
			if err := os.WriteFile(cTmp, s2, 0o600); err != nil {
				_ = os.Remove(mTmp)
				return nil, nil, err
			}
			commitFn := func() error {
				*committed = true
				if err := os.Rename(mTmp, managedPath); err != nil {
					return err
				}
				return os.Rename(cTmp, csrPath)
			}
			abortFn := func() {
				*aborted = true
				_ = os.Remove(mTmp)
				_ = os.Remove(cTmp)
			}
			return commitFn, abortFn, nil
		}
	}

	var committed1, aborted1 bool
	info1, err := a.RotateMasterKey(ctx, nil, makeTwoPhase(&committed1, &aborted1))
	if err != nil {
		t.Fatalf("RotateMasterKey(random): %v", err)
	}
	if !committed1 || aborted1 {
		t.Fatalf("two-phase callbacks = (committed=%v, aborted=%v), want (true, false)", committed1, aborted1)
	}
	if exists(t, managedPath+tmpSuffix) || exists(t, csrPath+tmpSuffix) {
		t.Fatal("staged local TLS temp files left behind after commit")
	}
	if info1.Fingerprint == statusBefore.Fingerprint || len(info1.Fingerprint) != 16 {
		t.Fatalf("rotated fingerprint = %q (before=%q)", info1.Fingerprint, statusBefore.Fingerprint)
	}
	if info1.EncryptedSecrets != statusBefore.EncryptedSecrets {
		t.Fatalf("rotated EncryptedSecrets = %d, want %d", info1.EncryptedSecrets, statusBefore.EncryptedSecrets)
	}
	if exists(t, filepath.Join(dir, masterKeyFile+tmpSuffix)) {
		t.Fatal("master.key.tmp left behind after rotation")
	}
	fi, err := os.Lstat(filepath.Join(dir, masterKeyFile))
	if err != nil || fi.Mode().Perm() != fileMode {
		t.Fatalf("master.key mode = (%v, %v), want 0600", fi, err)
	}
	rot1MasterFile := readFile(t, filepath.Join(dir, masterKeyFile))
	if bytes.Equal(rot1MasterFile, oldMasterFile) {
		t.Fatal("master.key bytes did not change after rotation")
	}

	// Verify in-memory Signer Resign works immediately after rotation (proves s.copies DNSSEC keys were re-sealed!).
	if failed, err := a.Resign(ctx, testZoneKey, ZoneViewKey(name(testZone), "eu")); err != nil || len(failed) != 0 {
		t.Fatalf("Resign after RotateMasterKey = (%v, %v), want success", failed, err)
	}

	// 2. Rotate again with an explicit 32-byte key (verifying caller slice is preserved and same-key retry fails).
	explicitKey := randomBytes(masterKeySize)
	explicitSnapshot := bytes.Clone(explicitKey)
	var committed2, aborted2 bool
	info2, err := a.RotateMasterKey(ctx, explicitKey, makeTwoPhase(&committed2, &aborted2))
	if err != nil {
		t.Fatalf("RotateMasterKey(explicit): %v", err)
	}
	if !committed2 || aborted2 {
		t.Fatalf("two-phase callbacks #2 = (committed=%v, aborted=%v), want (true, false)", committed2, aborted2)
	}
	if !bytes.Equal(explicitKey, explicitSnapshot) {
		t.Fatal("RotateMasterKey mutated caller newKey slice")
	}
	if info2.Fingerprint == info1.Fingerprint || info2.EncryptedSecrets != statusBefore.EncryptedSecrets {
		t.Fatalf("info2 = %+v, info1 = %+v", info2, info1)
	}
	// Rotating to the exact same key again must fail with ErrKeyInvalid.
	if _, err := a.RotateMasterKey(ctx, explicitKey, nil); !errors.Is(err, ErrKeyInvalid) {
		t.Fatalf("RotateMasterKey(same key) = %v, want ErrKeyInvalid", err)
	}
	newMasterFile := readFile(t, filepath.Join(dir, masterKeyFile))
	reTLS2 := readFile(t, managedPath)
	reCSR2 := readFile(t, csrPath)

	statusAfter, err := a.MasterKeyStatus(ctx)
	if err != nil {
		t.Fatalf("MasterKeyStatus(after): %v", err)
	}
	if statusAfter.Fingerprint != info2.Fingerprint || statusAfter.EncryptedSecrets != info2.EncryptedSecrets {
		t.Fatalf("statusAfter = %+v, want %+v", statusAfter, info2)
	}

	// 3. Close and reopen *Store from disk and verify ALL secrets (items, reserves, local TLS blobs) open intact!
	closeTest(t, a.Store)
	reopened, err := Open(ctx, dir)
	if err != nil {
		t.Fatalf("Open after RotateMasterKey: %v", err)
	}
	stReopen, err := reopened.MasterKeyStatus(ctx)
	if err != nil || stReopen.Fingerprint != info2.Fingerprint || stReopen.EncryptedSecrets != info2.EncryptedSecrets {
		t.Fatalf("reopened MasterKeyStatus = (%+v, %v), want %+v", stReopen, err, info2)
	}
	checkPriv := func(k Key, want string) {
		t.Helper()
		got, err := reopened.Private(ctx, k)
		if err != nil || string(got.Reveal()) != want {
			t.Fatalf("Private(%s) = (%q, %v), want %q", k, string(got.Reveal()), err, want)
		}
	}
	checkPriv(accKey, accPriv)
	checkPriv(bobKey, bobWinnerPriv)
	checkPriv(tokKey, tokPriv)
	checkPriv(tsigKey, tsigPriv)
	metaReopen, dnssecPrivReopen, err := reopened.DNSSECKeyPrivate(ctx, testZoneKey, dnssecKeyID)
	if err != nil || metaReopen.ID != dnssecKeyID || !bytes.Equal(dnssecPrivReopen.Reveal(), dnssecSecret) {
		t.Fatalf("reopened DNSSECKeyPrivate = (%+v, match=%v, err=%v)", metaReopen, bytes.Equal(dnssecPrivReopen.Reveal(), dnssecSecret), err)
	}
	clear(dnssecPrivReopen)

	// Verify reserve private secret opens intact via ExportSnapshot!
	var sawBobReserve bool
	if err := reopened.ExportSnapshot(ctx, func(ch SnapshotChunk) error {
		for _, res := range ch.Reserve {
			if res.Key == bobKey && string(res.Private.Reveal()) == bobReservePriv {
				sawBobReserve = true
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("ExportSnapshot after reopen: %v", err)
	}
	if !sawBobReserve {
		t.Fatal("encrypted reserve row for bob did not open with expected secret after reopen")
	}

	// Verify OpenLocal opens re-encrypted TLS blobs and rejects old-key blobs.
	if got, err := reopened.OpenLocal("tls/managed.key", reTLS2); err != nil || !bytes.Equal(got, tlsPlain) {
		t.Fatalf("reopened OpenLocal(managed) = (%q, %v)", got, err)
	}
	if got, err := reopened.OpenLocal("tls/pending-csr.key", reCSR2); err != nil || !bytes.Equal(got, csrPlain) {
		t.Fatalf("reopened OpenLocal(csr) = (%q, %v)", got, err)
	}
	if _, err := reopened.OpenLocal("tls/managed.key", tlsSealed); !errors.Is(err, ErrSecretDamaged) {
		t.Fatalf("reopened OpenLocal(old blob) = %v, want ErrSecretDamaged", err)
	}
	closeTest(t, reopened)

	// 4. Putting the old master.key back must fail Open with ErrKeyMismatch!
	writeFile(t, filepath.Join(dir, masterKeyFile), oldMasterFile)
	if _, err := Open(ctx, dir); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("Open with old master.key = %v, want ErrKeyMismatch", err)
	}

	// Restoring new master.key opens cleanly again.
	writeFile(t, filepath.Join(dir, masterKeyFile), newMasterFile)
	reopened2, err := Open(ctx, dir)
	if err != nil {
		t.Fatalf("Open with restored new master.key: %v", err)
	}
	closeTest(t, reopened2)
}

func TestRotateMasterKeyErrorsAndRollback(t *testing.T) {
	ctx := t.Context()
	s := newServer(t)
	dir := s.dir.path

	accKey := Key{Kind: KindAccount, Account: "carol"}
	s.commit(t, data(accKey, `{"role":"admin"}`, "carol-secret"))
	localBlob, err := s.SealLocal("tls/managed.key", []byte("tls-key-data"))
	if err != nil {
		t.Fatal(err)
	}
	beforeStatus, err := s.MasterKeyStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	beforeKeyFile := readFile(t, filepath.Join(dir, masterKeyFile))

	// Invalid key lengths refused before touching DB.
	for _, badLen := range []int{1, 16, 31, 33, 64} {
		if _, err := s.RotateMasterKey(ctx, randomBytes(badLen), nil); !errors.Is(err, ErrKeyInvalid) {
			t.Errorf("RotateMasterKey(len=%d) = %v, want ErrKeyInvalid", badLen, err)
		}
	}

	// Callback error rolls back SQLite and deletes master.key.tmp.
	cbErr := errors.New("disk full writing tls file")
	if _, err := s.RotateMasterKey(ctx, nil, func(
		open func(string, []byte) ([]byte, error),
		seal func(string, []byte) ([]byte, error),
	) (func() error, func(), error) {
		// Also check empty purpose validation in callback open/seal.
		if _, err := open("", localBlob); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("callback open('') = %v, want ErrInvalidInput", err)
		}
		if _, err := seal("", []byte("x")); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("callback seal('') = %v, want ErrInvalidInput", err)
		}
		return nil, nil, cbErr
	}); !errors.Is(err, cbErr) {
		t.Fatalf("RotateMasterKey(cbErr) = %v, want %v", err, cbErr)
	}
	if exists(t, filepath.Join(dir, masterKeyFile+tmpSuffix)) {
		t.Fatal("master.key.tmp not cleaned up after callback failure")
	}
	if !bytes.Equal(readFile(t, filepath.Join(dir, masterKeyFile)), beforeKeyFile) {
		t.Fatal("master.key changed after rolled-back rotation")
	}
	afterFailStatus, err := s.MasterKeyStatus(ctx)
	if err != nil || afterFailStatus.Fingerprint != beforeStatus.Fingerprint {
		t.Fatalf("status changed after rollback: got %+v, want %+v (err=%v)", afterFailStatus, beforeStatus, err)
	}
	if got, err := s.Private(ctx, accKey); err != nil || string(got.Reveal()) != "carol-secret" {
		t.Fatalf("account secret damaged after rollback: (%q, %v)", string(got.Reveal()), err)
	}
	if got, err := s.OpenLocal("tls/managed.key", localBlob); err != nil || string(got) != "tls-key-data" {
		t.Fatalf("local secret damaged after rollback: (%q, %v)", string(got), err)
	}

	// Two-phase abort on pre-commit ctx cancellation: reencryptLocal prepares a real staged temp file
	// on disk without overwriting the live file; ctx cancels before SQLite commit -> abort() MUST run,
	// staged temp file is removed, commit() MUST NOT run, live TLS file stays intact under old key,
	// SQLite rolls back, and master.key.tmp is deleted.
	tlsDir := filepath.Join(dir, "tls")
	if err := os.MkdirAll(tlsDir, 0o750); err != nil {
		t.Fatal(err)
	}
	liveTLSPath := filepath.Join(tlsDir, "managed.key.enc")
	stagedTLSPath := liveTLSPath + tmpSuffix
	writeFile(t, liveTLSPath, localBlob)

	var abortCalled, commitCalled bool
	cancelCtx, cancel := context.WithCancel(ctx)
	if _, err := s.RotateMasterKey(cancelCtx, nil, func(
		open func(string, []byte) ([]byte, error),
		seal func(string, []byte) ([]byte, error),
	) (func() error, func(), error) {
		plain, err := open("tls/managed.key", readFile(t, liveTLSPath))
		if err != nil {
			return nil, nil, err
		}
		defer clear(plain)
		sealed, err := seal("tls/managed.key", plain)
		if err != nil {
			return nil, nil, err
		}
		if err := os.WriteFile(stagedTLSPath, sealed, 0o600); err != nil {
			return nil, nil, err
		}
		cancel()
		return func() error {
				commitCalled = true
				return os.Rename(stagedTLSPath, liveTLSPath)
			}, func() {
				abortCalled = true
				_ = os.Remove(stagedTLSPath)
			}, nil
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("RotateMasterKey(canceled in cb) = %v, want context.Canceled", err)
	}
	if !abortCalled || commitCalled {
		t.Fatalf("two-phase on pre-commit cancel = (abort=%v, commit=%v), want (true, false)", abortCalled, commitCalled)
	}
	if exists(t, stagedTLSPath) {
		t.Fatal("staged TLS temp file was not removed by abort()")
	}
	if exists(t, filepath.Join(dir, masterKeyFile+tmpSuffix)) {
		t.Fatal("master.key.tmp left behind after ctx cancel")
	}
	if !bytes.Equal(readFile(t, liveTLSPath), localBlob) {
		t.Fatal("live TLS file was altered despite pre-commit abort")
	}
	if got, err := s.OpenLocal("tls/managed.key", readFile(t, liveTLSPath)); err != nil || string(got) != "tls-key-data" {
		t.Fatalf("live TLS file does not open with old key after abort: (%q, %v)", string(got), err)
	}

	// Stale pre-commit regular master.key.tmp (mismatched key) does not block RotateMasterKey.
	writeFile(t, filepath.Join(dir, masterKeyFile+tmpSuffix), hexKey())
	if _, err := s.RotateMasterKey(ctx, nil, nil); err != nil {
		t.Fatalf("RotateMasterKey with stale pre-commit master.key.tmp: %v", err)
	}
	if exists(t, filepath.Join(dir, masterKeyFile+tmpSuffix)) {
		t.Fatal("master.key.tmp left behind after replacing stale pre-commit residue")
	}
	// Re-seal liveTLSPath under the rotated key so subsequent checks remain consistent.
	localBlob, err = s.SealLocal("tls/managed.key", []byte("tls-key-data"))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, liveTLSPath, localBlob)

	// Post-commit localCommit error surfaces clearly while keeping DB and s.keys on newKeys.
	localCommitErr := errors.New("rename managed.key.enc failed")
	if _, err := s.RotateMasterKey(ctx, nil, func(
		func(string, []byte) ([]byte, error),
		func(string, []byte) ([]byte, error),
	) (func() error, func(), error) {
		return func() error { return localCommitErr }, func() { t.Error("abort must not run after SQLite commit") }, nil
	}); !errors.Is(err, localCommitErr) {
		t.Fatalf("RotateMasterKey(localCommitErr) = %v, want %v", err, localCommitErr)
	}
	if got, err := s.Private(ctx, accKey); err != nil || string(got.Reveal()) != "carol-secret" {
		t.Fatalf("Private after localCommitErr = (%q, %v)", string(got.Reveal()), err)
	}

	// Already-canceled context fails cleanly.
	if _, err := s.RotateMasterKey(cancelCtx, nil, nil); err == nil {
		t.Fatal("RotateMasterKey(already canceled) succeeded unexpectedly")
	}

	// Damaged secret in DB causes ErrSecretDamaged and clean rollback.
	mustExec(t, s.Store, "UPDATE item SET private = x'010203' WHERE kind = 'account' AND account = 'carol'")
	if _, err := s.RotateMasterKey(ctx, nil, nil); !errors.Is(err, ErrSecretDamaged) {
		t.Fatalf("RotateMasterKey(damaged item secret) = %v, want ErrSecretDamaged", err)
	}
	// Restore valid secret for carol, then test damaged reserve secret rollback.
	s.commit(t, EditItem{Key: accKey, Base: s.item(t, accKey).Version, Value: Value{Data: []byte(`{"role":"admin"}`)}, Private: Private("carol-secret-2")})
	mustExec(t, s.Store, `INSERT INTO reserve (zone, view, name, type, kind, account, id, version, private_missing, zone_created, account_created, value, private)
		VALUES (x'', '', x'', 0, 'account', 'carol', '', randomblob(16), 0, zeroblob(16), zeroblob(16), ?, x'010203')`, []byte(`{}`))
	if _, err := s.RotateMasterKey(ctx, nil, nil); !errors.Is(err, ErrSecretDamaged) {
		t.Fatalf("RotateMasterKey(damaged reserve secret) = %v, want ErrSecretDamaged", err)
	}
	mustExec(t, s.Store, "DELETE FROM reserve")

	// Blocker directory at master.key.tmp causes ErrIO and clean rollback.
	tmpBlocker := filepath.Join(dir, masterKeyFile+tmpSuffix)
	if err := os.MkdirAll(filepath.Join(tmpBlocker, "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RotateMasterKey(ctx, nil, nil); !errors.Is(err, ErrIO) {
		t.Fatalf("RotateMasterKey(tmp blocker) = %v, want ErrIO", err)
	}
	if err := os.RemoveAll(tmpBlocker); err != nil {
		t.Fatal(err)
	}

	// Missing server row causes ErrCorrupt.
	mustExec(t, s.Store, "DELETE FROM server")
	if _, err := s.RotateMasterKey(ctx, nil, nil); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("RotateMasterKey(missing server row) = %v, want ErrCorrupt", err)
	}
	mustExec(t, s.Store, "INSERT INTO server (one, identity, key_check) VALUES (1, ?, ?)", s.ServerID().bytes(), s.currentKeys().check[:])

	// Rotation on store with zero DNSSEC zones succeeds cleanly (exercises no-DNSSEC path).
	if _, err := s.RotateMasterKey(ctx, nil, nil); err != nil {
		t.Fatalf("RotateMasterKey(no DNSSEC zones): %v", err)
	}
	beforeKeyFile = readFile(t, filepath.Join(dir, masterKeyFile))

	// Nil keyring returns ErrKeyMissing on MasterKeyStatus and RotateMasterKey.
	savedKeys := s.currentKeys()
	s.keyMu.Lock()
	s.keys = nil
	s.keyMu.Unlock()
	if _, err := s.MasterKeyStatus(ctx); !errors.Is(err, ErrKeyMissing) {
		t.Fatalf("MasterKeyStatus(nil keys) = %v, want ErrKeyMissing", err)
	}
	if _, err := s.RotateMasterKey(ctx, nil, nil); !errors.Is(err, ErrKeyMissing) {
		t.Fatalf("RotateMasterKey(nil keys) = %v, want ErrKeyMissing", err)
	}
	s.keyMu.Lock()
	s.keys = savedKeys
	s.keyMu.Unlock()

	// Test WritesStopped refusal.
	stoppedErr := ErrWritesStopped
	s.stopped.Store(&stoppedErr)
	if _, err := s.RotateMasterKey(ctx, nil, nil); !errors.Is(err, ErrWritesStopped) {
		t.Fatalf("RotateMasterKey(writes stopped) = %v, want ErrWritesStopped", err)
	}
	s.stopped.Store(nil)

	// Missing master.key causes MasterKeyStatus error.
	if err := os.Remove(filepath.Join(dir, masterKeyFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MasterKeyStatus(ctx); !errors.Is(err, ErrIO) {
		t.Fatalf("MasterKeyStatus(missing file) = %v, want ErrIO", err)
	}
	writeFile(t, filepath.Join(dir, masterKeyFile), beforeKeyFile)

	// Direct coverage of reencryptZoneCopies / reencryptDNSSEC edge cases.
	if got, err := reencryptZoneCopies(nil, savedKeys, savedKeys); err != nil || got != nil {
		t.Fatalf("reencryptZoneCopies(nil) = (%v, %v)", got, err)
	}
	badCopies := &zoneCopies{zones: map[Key]*zoneCopy{
		testZoneKey: {dnssec: DNSSEC{Keys: []DNSSECKey{{ID: "k-nil"}, {ID: "k-bad", sealed: []byte{1, 2, 3}}}}},
	}}
	if _, err := reencryptZoneCopies(badCopies, savedKeys, savedKeys); !errors.Is(err, ErrSecretDamaged) {
		t.Fatalf("reencryptZoneCopies(bad dnssec) = %v, want ErrSecretDamaged", err)
	}
	badSignedAs := &zoneCopies{zones: map[Key]*zoneCopy{
		testZoneKey: {signedAs: DNSSEC{Keys: []DNSSECKey{{ID: "k-bad", sealed: []byte{1, 2, 3}}}}},
	}}
	if _, err := reencryptZoneCopies(badSignedAs, savedKeys, savedKeys); !errors.Is(err, ErrSecretDamaged) {
		t.Fatalf("reencryptZoneCopies(bad signedAs) = %v, want ErrSecretDamaged", err)
	}

	// Closed store refuses MasterKeyStatus and RotateMasterKey with ErrClosed.
	closeTest(t, s.Store)
	if _, err := s.MasterKeyStatus(ctx); !errors.Is(err, ErrClosed) {
		t.Errorf("MasterKeyStatus(closed) = %v, want ErrClosed", err)
	}
	if _, err := s.RotateMasterKey(ctx, nil, nil); !errors.Is(err, ErrClosed) {
		t.Errorf("RotateMasterKey(closed) = %v, want ErrClosed", err)
	}
}

func TestRotateMasterKeyConcurrentRace(t *testing.T) {
	ctx := t.Context()
	s := newServer(t)
	accKey := Key{Kind: KindAccount, Account: "race-admin"}
	tokKey := Key{Kind: KindToken, Account: "race-admin", ID: "t0"}
	s.commit(t,
		append(newZone(testZone, rr(testZone, "www", dns.TypeA, "192.0.2.55")),
			data(accKey, `{"role":"admin"}`, "race-pw-hash"),
			data(tokKey, `{"name":"t0"}`, "race-tok-secret"),
		)...,
	)
	k1, err := dnssec.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer k1.Clear()
	d0, _ := s.DNSSEC(testZoneKey)
	if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
		Author: "race-admin", Source: SourceWeb, Zone: testZoneKey, Base: d0.Version,
		Action: ImportDNSSEC, ImportedKey: k1, DSAlreadyPublished: true,
	}); err != nil {
		t.Fatal(err)
	}
	keyID := s.dnssec(t).Keys[0].ID
	if _, err := s.SetSigner(ctx, func(_ context.Context, z ZoneToSign) (*dns.Zone, error) {
		for _, k := range z.DNSSEC.Keys {
			priv, err := z.Private(k.ID)
			if err != nil {
				return nil, err
			}
			clear(priv)
		}
		return z.Zone, nil
	}); err != nil {
		t.Fatal(err)
	}

	var stop atomic.Bool
	errCh := make(chan error, 32)
	reportErr := func(err error) {
		select {
		case errCh <- err:
		default:
		}
	}

	var wg sync.WaitGroup
	// Concurrent DB secret readers (Private, DNSSECKeyPrivate, Batches, ExportSnapshot, MasterKeyStatus).
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				p, err := s.Private(ctx, accKey)
				if err != nil || string(p.Reveal()) != "race-pw-hash" {
					reportErr(fmt.Errorf("Private: %q %w", string(p.Reveal()), err))
					return
				}
				_, dp, err := s.DNSSECKeyPrivate(ctx, testZoneKey, keyID)
				if err != nil || len(dp) == 0 {
					reportErr(fmt.Errorf("DNSSECKeyPrivate: len=%d err=%w", len(dp), err))
					return
				}
				clear(dp)
				if _, err := s.Batches(ctx, s.ServerID(), 0, 10); err != nil {
					reportErr(fmt.Errorf("Batches: %w", err))
					return
				}
				if _, err := s.MasterKeyStatus(ctx); err != nil {
					reportErr(fmt.Errorf("MasterKeyStatus: %w", err))
					return
				}
				if err := s.ExportSnapshot(ctx, func(SnapshotChunk) error { return nil }); err != nil {
					reportErr(fmt.Errorf("ExportSnapshot: %w", err))
					return
				}
			}
		}()
	}
	// Concurrent SealLocal + Commit + Resign writers.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; !stop.Load() && i < 20; i++ {
			if _, err := s.SealLocal("tls/managed.key", []byte("tls-material")); err != nil {
				reportErr(fmt.Errorf("SealLocal: %w", err))
				return
			}
			tk := Key{Kind: KindToken, Account: "race-admin", ID: fmt.Sprintf("rt%d", i)}
			if _, err := s.Commit(ctx, Edit{
				Author: "race-admin", Source: SourceAPI,
				Items: []EditItem{data(tk, `{"name":"rt"}`, fmt.Sprintf("sec-%d", i))},
			}); err != nil {
				reportErr(fmt.Errorf("Commit: %w", err))
				return
			}
			if failed, err := s.Resign(ctx, testZoneKey); err != nil || len(failed) != 0 {
				reportErr(fmt.Errorf("Resign: failed=%v err=%w", failed, err))
				return
			}
		}
	}()

	// Rotate master key 5 times while all readers/writers hammer the store.
	for i := range 5 {
		if _, err := s.RotateMasterKey(ctx, nil, nil); err != nil {
			stop.Store(true)
			wg.Wait()
			t.Fatalf("RotateMasterKey #%d: %v", i+1, err)
		}
	}
	stop.Store(true)
	wg.Wait()

	select {
	case err := <-errCh:
		t.Fatalf("concurrent operation failed during RotateMasterKey: %v", err)
	default:
	}

	// Verify reencryptPreparedSnapshot path cleanly re-seals owner + ownerReserve secrets across a rotation.
	oldKR, err := newKeyring(randomBytes(masterKeySize))
	if err != nil {
		t.Fatal(err)
	}
	newKR, err := newKeyring(randomBytes(masterKeySize))
	if err != nil {
		t.Fatal(err)
	}
	meta := &preparedSnapshotMeta{
		owners: map[Key]preparedSnapshotItem{
			accKey:      {key: accKey, sealedPrivate: oldKR.seal(accKey.privateRef(), []byte("owner-sec"))},
			testZoneKey: {key: testZoneKey},
		},
		ownerReserves: map[Key][]preparedSnapshotReserve{
			accKey: {
				{key: accKey},
				{key: accKey, sealedPrivate: oldKR.seal(accKey.privateRef(), []byte("reserve-sec"))},
			},
		},
	}
	if err := reencryptPreparedSnapshot(meta, oldKR, newKR); err != nil {
		t.Fatalf("reencryptPreparedSnapshot: %v", err)
	}
	if got, err := newKR.open(accKey.privateRef(), meta.owners[accKey].sealedPrivate); err != nil || string(got) != "owner-sec" {
		t.Fatalf("re-sealed owner = (%q, %v)", got, err)
	}
	if got, err := newKR.open(accKey.privateRef(), meta.ownerReserves[accKey][1].sealedPrivate); err != nil || string(got) != "reserve-sec" {
		t.Fatalf("re-sealed owner reserve = (%q, %v)", got, err)
	}
	// Error paths in reencryptPreparedSnapshot.
	badOwnerMeta := &preparedSnapshotMeta{owners: map[Key]preparedSnapshotItem{accKey: {key: accKey, sealedPrivate: []byte{1, 2}}}}
	if err := reencryptPreparedSnapshot(badOwnerMeta, oldKR, newKR); !errors.Is(err, ErrSecretDamaged) {
		t.Fatalf("reencryptPreparedSnapshot(bad owner) = %v, want ErrSecretDamaged", err)
	}
	badResMeta := &preparedSnapshotMeta{ownerReserves: map[Key][]preparedSnapshotReserve{accKey: {{key: accKey, sealedPrivate: []byte{1, 2}}}}}
	if err := reencryptPreparedSnapshot(badResMeta, oldKR, newKR); !errors.Is(err, ErrSecretDamaged) {
		t.Fatalf("reencryptPreparedSnapshot(bad reserve) = %v, want ErrSecretDamaged", err)
	}
}

func TestRotateMasterKeyPostCommitReplaceFailureKeepsReadsCoherent(t *testing.T) {
	ctx := t.Context()
	s := newServer(t)
	dir := s.dir.path

	accKey := Key{Kind: KindAccount, Account: "postcommit"}
	s.commit(t, append(newZone(testZone, rr(testZone, "www", dns.TypeA, "192.0.2.88")),
		data(accKey, `{"role":"admin"}`, "postcommit-secret"))...)
	k1, err := dnssec.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer k1.Clear()
	d0, _ := s.DNSSEC(testZoneKey)
	if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
		Author: "postcommit", Source: SourceWeb, Zone: testZoneKey, Base: d0.Version,
		Action: ImportDNSSEC, ImportedKey: k1, DSAlreadyPublished: true,
	}); err != nil {
		t.Fatal(err)
	}
	keyID := s.dnssec(t).Keys[0].ID
	if _, err := s.SetSigner(ctx, func(_ context.Context, z ZoneToSign) (*dns.Zone, error) {
		for _, k := range z.DNSSEC.Keys {
			priv, err := z.Private(k.ID)
			if err != nil {
				return nil, err
			}
			clear(priv)
		}
		return z.Zone, nil
	}); err != nil {
		t.Fatal(err)
	}

	tlsDir := filepath.Join(dir, "tls")
	if err := os.MkdirAll(tlsDir, 0o750); err != nil {
		t.Fatal(err)
	}
	livePath := filepath.Join(tlsDir, "managed.key.enc")
	stagedPath := livePath + tmpSuffix
	origSealed, err := s.SealLocal("tls/managed.key", []byte("tls-postcommit"))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, livePath, origSealed)

	// Inject a post-commit failure on s.dir.replace(master.key.tmp -> master.key).
	replaceErr := errors.New("simulated EIO renaming master.key")
	s.replaceMasterKey = func(string, string) error { return replaceErr }

	var localCommitted, localAborted bool
	_, err = s.RotateMasterKey(ctx, nil, func(
		open func(string, []byte) ([]byte, error),
		seal func(string, []byte) ([]byte, error),
	) (func() error, func(), error) {
		plain, err := open("tls/managed.key", readFile(t, livePath))
		if err != nil {
			return nil, nil, err
		}
		defer clear(plain)
		sealed, err := seal("tls/managed.key", plain)
		if err != nil {
			return nil, nil, err
		}
		if err := os.WriteFile(stagedPath, sealed, 0o600); err != nil {
			return nil, nil, err
		}
		return func() error {
				localCommitted = true
				return os.Rename(stagedPath, livePath)
			}, func() {
				localAborted = true
				_ = os.Remove(stagedPath)
			}, nil
	})
	if !errors.Is(err, ErrCommitUnknown) || !errors.Is(err, replaceErr) || !strings.Contains(err.Error(), masterKeyFile+tmpSuffix) {
		t.Fatalf("RotateMasterKey(replaceErr) = %v, want ErrCommitUnknown + replaceErr mentioning master.key.tmp", err)
	}
	if !localCommitted || localAborted {
		t.Fatalf("post-commit local callbacks = (committed=%v, aborted=%v), want (true, false)", localCommitted, localAborted)
	}
	// Further writes MUST be stopped until recovery/restart.
	if ws := s.WritesStopped(); !errors.Is(ws, ErrWritesStopped) {
		t.Fatalf("WritesStopped() = %v, want ErrWritesStopped", ws)
	}
	// Active readers (DB secrets, DNSSEC keys, Resign, and OpenLocal) MUST remain coherent with newKeys!
	if got, err := s.Private(ctx, accKey); err != nil || string(got.Reveal()) != "postcommit-secret" {
		t.Fatalf("Private after post-commit replace failure = (%q, %v)", string(got.Reveal()), err)
	}
	if _, dp, err := s.DNSSECKeyPrivate(ctx, testZoneKey, keyID); err != nil || len(dp) == 0 {
		t.Fatalf("DNSSECKeyPrivate after post-commit replace failure = (len=%d, err=%v)", len(dp), err)
	} else {
		clear(dp)
	}
	if failed, err := s.Resign(ctx, testZoneKey); err != nil || len(failed) != 0 {
		t.Fatalf("Resign after post-commit replace failure = (%v, %v)", failed, err)
	}
	if got, err := s.OpenLocal("tls/managed.key", readFile(t, livePath)); err != nil || string(got) != "tls-postcommit" {
		t.Fatalf("OpenLocal after post-commit replace failure = (%q, %v)", string(got), err)
	}

	// master.key.tmp MUST remain preserved on disk even if purgeFiles runs past 24h!
	tmpPath := filepath.Join(dir, masterKeyFile+tmpSuffix)
	if !exists(t, tmpPath) {
		t.Fatal("master.key.tmp was deleted after post-commit replace failure")
	}
	oldMT := s.clock.Add(-48 * time.Hour)
	if err := os.Chtimes(tmpPath, oldMT, oldMT); err != nil {
		t.Fatal(err)
	}
	var rep RetentionReport
	if err := s.purgeFiles(ctx, s.clock, RetentionOptions{TempFiles: DefaultRetentionTempFiles}, &rep); err != nil {
		t.Fatalf("purgeFiles while stopped: %v", err)
	}
	if !exists(t, tmpPath) || rep.TempFiles != 0 {
		t.Fatalf("purgeFiles deleted committed master.key.tmp (exists=%v, temp=%d)", exists(t, tmpPath), rep.TempFiles)
	}

	// Recovering by moving master.key.tmp -> master.key allows a clean reopen with all secrets intact!
	committedKeyBytes := readFile(t, tmpPath)
	closeTest(t, s.Store)
	writeFile(t, filepath.Join(dir, masterKeyFile), committedKeyBytes)
	if err := os.Remove(tmpPath); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(ctx, dir)
	if err != nil {
		t.Fatalf("Open after recovering master.key.tmp: %v", err)
	}
	defer closeTest(t, reopened)
	if got, err := reopened.Private(ctx, accKey); err != nil || string(got.Reveal()) != "postcommit-secret" {
		t.Fatalf("reopened Private = (%q, %v)", string(got.Reveal()), err)
	}
	if got, err := reopened.OpenLocal("tls/managed.key", readFile(t, livePath)); err != nil || string(got) != "tls-postcommit" {
		t.Fatalf("reopened OpenLocal = (%q, %v)", string(got), err)
	}
}

// Regression test for task 131: a reader queued waiting on s.turns (1 vCPU) must not pin a
// SQLite WAL read-mark before obtaining its turn, so WALCheckpoint (and wal_autocheckpoint)
// proceeds unblocked; once it gets its turn, bindViewKeys atomically binds the WAL snapshot
// and active keyring even if RotateMasterKey ran while the reader was queued.
func TestViewWaitingOnTurnDoesNotPinWALCheckpoint(t *testing.T) {
	ctx := t.Context()
	s := newServer(t)
	s.turns = make(chan struct{}, 1)

	accKey := Key{Kind: KindAccount, Account: "wal-turn-user"}
	s.commit(t, append(newZone(testZone, rr(testZone, "a", dns.TypeA, "192.0.2.1")),
		data(accKey, `{"role":"admin"}`, "wal-turn-secret"))...)
	// Wait for endTurn rest (at most maxRest=10ms) to finish before taking the single turn.
	s.turns <- struct{}{}
	released := false
	defer func() {
		if !released {
			<-s.turns
		}
	}()

	type readRes struct {
		priv Private
		err  error
	}
	done := make(chan readRes, 1)
	go func() {
		priv, err := s.Private(ctx, accKey)
		done <- readRes{priv: priv, err: err}
	}()

	// Wait until the reader goroutine has acquired a reader connection and blocked on s.turns.
	deadline := time.Now().Add(2 * time.Second)
	for s.reader.Stats().InUse < 1 {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for queued reader to acquire reader connection")
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(15 * time.Millisecond)

	// Confirm the reader is still queued waiting on s.turns.
	select {
	case r := <-done:
		t.Fatalf("reader completed before turn was released: %+v", r)
	default:
	}

	// RotateMasterKey writes new WAL frames while the reader is STILL queued on s.turns.
	// If the queued reader had pinned a WAL read-mark before acquiring its turn, those new
	// WAL frames would block WALCheckpoint(TRUNCATE) with busy != 0!
	if _, err := s.RotateMasterKey(ctx, nil, nil); err != nil {
		t.Fatalf("RotateMasterKey while reader queued on s.turns: %v", err)
	}
	walPath := filepath.Join(s.dir.path, walFile)
	if info, err := os.Stat(walPath); err != nil || info.Size() == 0 {
		t.Fatalf("expected non-empty WAL after RotateMasterKey before checkpoint: info=%v err=%v", info, err)
	}

	// WALCheckpoint(TRUNCATE) must NOT see busy != 0 while the reader waits on s.turns,
	// and must truncate udns.db-wal to 0 bytes!
	busy, logFrames, checkpointed, err := s.WALCheckpoint(ctx)
	if err != nil {
		t.Fatalf("WALCheckpoint while reader queued on s.turns: %v", err)
	}
	if busy != 0 || checkpointed != logFrames {
		t.Fatalf("WALCheckpoint blocked by queued reader: busy=%d logFrames=%d checkpointed=%d, want busy=0 and checkpointed==logFrames",
			busy, logFrames, checkpointed)
	}
	if info, err := os.Stat(walPath); err == nil && info.Size() != 0 {
		t.Fatalf("udns.db-wal size = %d after TRUNCATE checkpoint while reader queued on s.turns, want 0", info.Size())
	}

	// Release the single turn; the queued reader now binds the post-rotation WAL snapshot + keyring.
	<-s.turns
	released = true

	res := <-done
	if res.err != nil || string(res.priv.Reveal()) != "wal-turn-secret" {
		t.Fatalf("queued reader after RotateMasterKey = (%q, %v), want (%q, nil)", string(res.priv.Reveal()), res.err, "wal-turn-secret")
	}

	// Also stress concurrent readers + RotateMasterKey under cap(s.turns) == 1 (1 vCPU) under -race.
	var stop atomic.Bool
	errCh := make(chan error, 8)
	var wg sync.WaitGroup
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				p, err := s.Private(ctx, accKey)
				if err != nil || string(p.Reveal()) != "wal-turn-secret" {
					select {
					case errCh <- fmt.Errorf("Private(1-turn): %q %w", string(p.Reveal()), err):
					default:
					}
					return
				}
			}
		}()
	}
	for i := range 3 {
		if _, err := s.RotateMasterKey(ctx, nil, nil); err != nil {
			stop.Store(true)
			wg.Wait()
			t.Fatalf("RotateMasterKey(1-turn #%d): %v", i+1, err)
		}
	}
	stop.Store(true)
	wg.Wait()
	select {
	case err := <-errCh:
		t.Fatalf("concurrent reader failed under cap(s.turns)==1: %v", err)
	default:
	}
}
