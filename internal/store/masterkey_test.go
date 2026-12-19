package store

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
