package store

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"time"
)

const (
	masterKeyFile = "master.key"
	masterKeySize = 32

	// localFileSecretKind binds local server-only encrypted files (such as TLS private keys
	// in <data_dir>/tls/managed.key.enc and <data_dir>/tls/pending-csr.key.enc, specs/020 §4)
	// to their distinct AAD domain so ciphertexts cannot be swapped with database items.
	localFileSecretKind = "local-file"

	// The master key is never used directly: each use has a key of its own, derived with a
	// text of its own. Changing a text makes every existing database unreadable.
	infoEncryption = "udns-server encryption v1"
	infoKeyCheck   = "udns-server master key check v1"

	// keyCheckSize is the size of the value that ties a database to its master key: half is
	// derived from the key, half is a digest of the first half.
	keyCheckSize = 32

	// sealedV1 is the first byte of a secret encrypted with AES-256-GCM and the key of
	// infoEncryption: version, nonce (12 bytes), encrypted data, tag (16 bytes).
	sealedV1 = 1
)

// keyring holds what is derived from the master key.
type keyring struct {
	secrets cipher.AEAD
	check   [keyCheckSize]byte
}

func newKeyring(master []byte) (*keyring, error) {
	secretsKey, err := hkdf.Key(sha256.New, master, nil, infoEncryption, 32)
	if err != nil {
		return nil, fmt.Errorf("derive the key of the secrets: %w", err)
	}
	defer clear(secretsKey)
	block, err := aes.NewCipher(secretsKey)
	if err != nil {
		return nil, fmt.Errorf("prepare the cipher of the secrets: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("prepare the cipher of the secrets: %w", err)
	}
	id, err := hkdf.Key(sha256.New, master, nil, infoKeyCheck, keyCheckSize/2)
	if err != nil {
		return nil, fmt.Errorf("derive the check of the master key: %w", err)
	}
	defer clear(id)
	k := &keyring{secrets: aead}
	sum := sha256.Sum256(id)
	copy(k.check[:], id)
	copy(k.check[keyCheckSize/2:], sum[:])
	return k, nil
}

// verify compares the key with the check stored in a database. The digest in the check tells
// a key of another database (ErrKeyMismatch) from a check that was damaged (ErrCorrupt).
func (k *keyring) verify(stored []byte) error {
	if len(stored) != keyCheckSize {
		return fmt.Errorf("%w: the check of the master key has %d bytes, not %d", ErrCorrupt, len(stored), keyCheckSize)
	}
	sum := sha256.Sum256(stored[:keyCheckSize/2])
	if !bytes.Equal(sum[:keyCheckSize/2], stored[keyCheckSize/2:]) {
		return fmt.Errorf("%w: the check of the master key does not match its own digest", ErrCorrupt)
	}
	if !bytes.Equal(stored, k.check[:]) {
		return ErrKeyMismatch
	}
	return nil
}

// secretRef says which item a secret belongs to: its kind ("tsig-key") and the parts of the
// identifier of the item. It is authenticated with the secret, so that an encrypted value
// copied to another item, or to another kind, does not open.
type secretRef struct {
	kind string
	id   []string
}

// additionalData encodes the reference without ambiguity: each part has its length before it.
func (r secretRef) additionalData() []byte {
	out := []byte{sealedV1}
	for _, part := range append([]string{r.kind}, r.id...) {
		out = binary.BigEndian.AppendUint64(out, uint64(len(part)))
		out = append(out, part...)
	}
	return out
}

// seal encrypts a secret of the item ref, for storage in the database. The nonce is random:
// 96 bits are safe for billions of secrets under one key.
func (k *keyring) seal(ref secretRef, secret []byte) []byte {
	nonce := make([]byte, k.secrets.NonceSize())
	_, _ = rand.Read(nonce) // never fails: the program ends if the system has no random source
	return k.secrets.Seal(append([]byte{sealedV1}, nonce...), nonce, secret, ref.additionalData())
}

// open decrypts a secret of the item ref. The master key was checked when the store opened,
// so a failure here is never a wrong key.
func (k *keyring) open(ref secretRef, sealed []byte) ([]byte, error) {
	start := 1 + k.secrets.NonceSize()
	if len(sealed) < start || sealed[0] != sealedV1 {
		return nil, fmt.Errorf("%s: %w: unknown format", ref.kind, ErrSecretDamaged)
	}
	secret, err := k.secrets.Open(nil, sealed[1:start], sealed[start:], ref.additionalData())
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ref.kind, ErrSecretDamaged)
	}
	return secret, nil
}

// readMasterKey reads the master key. The error wraps fs.ErrNotExist only when there is
// nothing with that name. opened says that other users could read the file until now.
func (d *folder) readMasterKey() (key []byte, opened bool, err error) {
	decoded, info, err := d.readMasterKeyFrom(masterKeyFile)
	if err != nil {
		return nil, false, err
	}
	opened, err = d.restrict(masterKeyFile, info)
	if err != nil {
		clear(decoded)
		return nil, false, err
	}
	return decoded, opened, nil
}

// readMasterKeyFrom reads and validates a master key file named name inside d.
// The caller is responsible for clearing the returned key bytes (D-0064).
func (d *folder) readMasterKeyFrom(name string) (key []byte, info fs.FileInfo, err error) {
	const text = 2 * masterKeySize
	info, err = d.root.Lstat(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, nil, err
	case err != nil:
		return nil, nil, fileError("examine the master key", err)
	case !info.Mode().IsRegular():
		return nil, nil, fmt.Errorf("%w: %s is not a regular file", ErrKeyInvalid, name)
	case info.Size() != text && info.Size() != text+1:
		return nil, nil, fmt.Errorf("%w: %s has %d bytes; a key is %d hexadecimal digits and a line feed",
			ErrKeyInvalid, name, info.Size(), text)
	}
	content, err := d.root.ReadFile(name)
	if err != nil {
		return nil, nil, fileError("read the master key", err)
	}
	defer clear(content)
	trimmed := bytes.TrimSuffix(content, []byte("\n"))
	decoded := make([]byte, hex.DecodedLen(len(trimmed)))
	defer func() {
		if err != nil {
			clear(decoded)
			key = nil
		}
	}()
	n, err := hex.Decode(decoded, trimmed)
	if err != nil || n != masterKeySize {
		// The error of the decoder shows a character of the key, so it is left out.
		return nil, nil, fmt.Errorf("%w: %s does not hold %d hexadecimal digits", ErrKeyInvalid, name, text)
	}
	return decoded, info, nil
}

// masterKeyFileMatchesCheck reports whether the regular file name inside d contains a valid
// master key whose derived key_check equals expectedCheck in constant time.
func (d *folder) masterKeyFileMatchesCheck(name string, expectedCheck []byte) bool {
	if len(expectedCheck) != keyCheckSize {
		return false
	}
	key, _, err := d.readMasterKeyFrom(name)
	if err != nil {
		return false
	}
	defer clear(key)
	kr, err := newKeyring(key)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(kr.check[:], expectedCheck) == 1
}

// createMasterKey draws the master key of a new server and returns only after it is safely
// on disk: from then on, the database may hold data that only this key opens.
func (d *folder) createMasterKey() (key []byte, err error) {
	key = make([]byte, masterKeySize)
	_, _ = rand.Read(key) // never fails: the program ends if the system has no random source
	defer func() {
		if err != nil {
			clear(key)
			key = nil
		}
	}()
	encoded := make([]byte, hex.EncodedLen(len(key))+1)
	defer clear(encoded)
	hex.Encode(encoded, key)
	encoded[len(encoded)-1] = '\n'
	const tmp = masterKeyFile + tmpSuffix
	if err = d.create(tmp, encoded); err != nil {
		return nil, err
	}
	return key, d.replace(tmp, masterKeyFile)
}

func localSecretRef(purpose string) secretRef {
	return secretRef{kind: localFileSecretKind, id: []string{purpose}}
}

// fingerprint returns the first 16 lowercase hexadecimal digits of SHA-256(k.check).
// It is derived strictly from the non-secret database verifier and never from the raw key.
func (k *keyring) fingerprint() string {
	sum := sha256.Sum256(k.check[:])
	return hex.EncodeToString(sum[:8])
}

// MasterKeyInfo reports non-sensitive status metadata for the local master key (specs/020 §5).
type MasterKeyInfo struct {
	Fingerprint      string
	RotatedAt        time.Time
	EncryptedSecrets int
}

// SealLocal encrypts a server-local secret (such as a managed TLS private key or pending CSR key)
// under master.key bound to purpose via AES-256-GCM AAD (specs/020 §4).
func (s *Store) SealLocal(purpose string, plain []byte) ([]byte, error) {
	if purpose == "" {
		return nil, fmt.Errorf("seal local secret: empty purpose: %w", ErrInvalidInput)
	}
	done, err := s.operation()
	if err != nil {
		return nil, err
	}
	defer done()
	s.keyMu.RLock()
	defer s.keyMu.RUnlock()
	if s.keys == nil {
		return nil, ErrKeyMissing
	}
	return s.keys.seal(localSecretRef(purpose), plain), nil
}

// OpenLocal decrypts a server-local secret previously sealed with SealLocal for the same purpose.
func (s *Store) OpenLocal(purpose string, sealed []byte) ([]byte, error) {
	if purpose == "" {
		return nil, fmt.Errorf("open local secret: empty purpose: %w", ErrInvalidInput)
	}
	done, err := s.operation()
	if err != nil {
		return nil, err
	}
	defer done()
	s.keyMu.RLock()
	defer s.keyMu.RUnlock()
	if s.keys == nil {
		return nil, ErrKeyMissing
	}
	return s.keys.open(localSecretRef(purpose), sealed)
}

// MasterKeyStatus returns non-sensitive metadata for the local master key: the truncated
// SHA-256 fingerprint of the database verifier, master.key's modification time, and the
// total number of encrypted secret rows across item and reserve (specs/020 §5).
func (s *Store) MasterKeyStatus(ctx context.Context) (MasterKeyInfo, error) {
	var itemCount, reserveCount int
	if err := s.view(ctx, func(t *txn) error {
		if _, err := t.get("SELECT count(*) FROM item WHERE private IS NOT NULL", nil, &itemCount); err != nil {
			return err
		}
		_, err := t.get("SELECT count(*) FROM reserve WHERE private IS NOT NULL", nil, &reserveCount)
		return err
	}); err != nil {
		return MasterKeyInfo{}, err
	}
	done, err := s.operation()
	if err != nil {
		return MasterKeyInfo{}, err
	}
	defer done()
	s.keyMu.RLock()
	keys := s.keys
	fi, statErr := s.dir.root.Lstat(masterKeyFile)
	s.keyMu.RUnlock()
	if keys == nil {
		return MasterKeyInfo{}, ErrKeyMissing
	}
	if statErr != nil {
		return MasterKeyInfo{}, fileError("examine the master key", statErr)
	}
	return MasterKeyInfo{
		Fingerprint:      keys.fingerprint(),
		RotatedAt:        fi.ModTime().UTC(),
		EncryptedSecrets: itemCount + reserveCount,
	}, nil
}

// RotateMasterKey atomically rotates the local master.key under an exclusive database write
// transaction and keyring lock (specs/020 §5, D-0064):
//
//   - If newKey is empty, 32 cryptographic random bytes are generated; otherwise len(newKey)
//     must equal 32 and differ from the current master key (ErrKeyInvalid).
//   - Every encrypted secret in item and reserve is decrypted with the old keyring, re-encrypted
//     under the new keyring (zeroing every plaintext buffer with clear()), updated in-place,
//     and server.key_check is updated to the new verifier.
//   - master.key.tmp is written (mode 0600 + fsync; any stale pre-commit regular master.key.tmp
//     whose key does not match the current database key_check is cleaned up first).
//   - If reencryptLocal is non-nil, it executes a two-phase prepare/commit/abort protocol:
//     reencryptLocal(oldOpen, newSeal) prepares temporary re-encrypted local files without
//     overwriting live files and returns (commit, abort, err).
//   - Important: reencryptLocal (as well as its commit and abort closures) runs while s.keyMu.Lock()
//     and the exclusive SQLite writer transaction are held and is NOT reentrant. It must only use
//     the provided open/seal callbacks and must never call any method on *Store.
//   - If prepare fails, ctx is canceled, or SQLite commit fails, abort() discards any prepared
//     local temporary files, SQLite rolls back cleanly, and master.key.tmp is removed.
//   - Once SQLite commits, s.keys and in-memory sealed DNSSEC copies are swapped atomically to
//     newKeys, master.key.tmp is renamed over master.key (+ directory fsync), and commit()
//     activates the prepared local files. If the post-commit rename fails, s.keys/s.copies and
//     local files stay coherent with the committed database, master.key.tmp is preserved on disk
//     holding the committed key, future writes are stopped (ErrWritesStopped), and ErrCommitUnknown
//     is returned.
func (s *Store) RotateMasterKey(
	ctx context.Context,
	newKey []byte,
	reencryptLocal func(
		open func(purpose string, sealed []byte) ([]byte, error),
		seal func(purpose string, plain []byte) ([]byte, error),
	) (commit func() error, abort func(), err error),
) (MasterKeyInfo, error) {
	if len(newKey) != 0 && len(newKey) != masterKeySize {
		return MasterKeyInfo{}, fmt.Errorf("%w: master key must be %d bytes", ErrKeyInvalid, masterKeySize)
	}
	keyBuf := make([]byte, masterKeySize)
	defer clear(keyBuf)
	generated := len(newKey) == 0
	if generated {
		_, _ = rand.Read(keyBuf) // never fails: the program ends if the system has no random source
	} else {
		copy(keyBuf, newKey)
	}
	newKeys, err := newKeyring(keyBuf)
	if err != nil {
		return MasterKeyInfo{}, err
	}

	done, err := s.operation()
	if err != nil {
		return MasterKeyInfo{}, err
	}
	defer done()

	const tmpName = masterKeyFile + tmpSuffix
	var (
		keyLocked   bool
		tmpCreated  bool
		localCommit func() error
		localAbort  func()
		nextCopies  *zoneCopies
		info        MasterKeyInfo
	)
	defer func() {
		if localAbort != nil {
			localAbort()
		}
		if tmpCreated {
			_ = s.dir.root.Remove(tmpName)
		}
		if keyLocked {
			s.keyMu.Unlock()
		}
	}()

	err = transactWith(ctx, s.writer, s.WritesStopped, func(own context.Context, conn *sql.Conn) (*keyring, *sql.Tx, error) {
		tx, err := conn.BeginTx(own, nil)
		if err != nil {
			return nil, nil, err
		}
		s.keyMu.Lock()
		keyLocked = true
		return s.keys, tx, nil
	}, func(t *txn) error {
		oldKeys := t.keys
		if oldKeys == nil {
			return ErrKeyMissing
		}
		if subtle.ConstantTimeCompare(newKeys.check[:], oldKeys.check[:]) == 1 {
			if !generated {
				return fmt.Errorf("%w: new master key must differ from the current master key", ErrKeyInvalid)
			}
			for subtle.ConstantTimeCompare(newKeys.check[:], oldKeys.check[:]) == 1 {
				_, _ = rand.Read(keyBuf)
				newKeys, err = newKeyring(keyBuf)
				if err != nil {
					return err
				}
			}
		}

		type itemUpdate struct {
			kind    string
			zone    []byte
			view    string
			account string
			id      string
			sealed  []byte
		}
		var itemUpdates []itemUpdate
		if err := t.each("SELECT kind, zone, view, account, id, private FROM item WHERE private IS NOT NULL", nil,
			func(scan func(...any) error) error {
				var kind, view, account, id string
				var zone, sealed []byte
				if err := scan(&kind, &zone, &view, &account, &id, &sealed); err != nil {
					return dbError("read encrypted item", err)
				}
				zoneCopy := bytes.Clone(zone)
				ref := secretRef{kind: kind, id: []string{string(zoneCopy), view, account, id}}
				plain, err := oldKeys.open(ref, sealed)
				if err != nil {
					return err
				}
				reSealed := newKeys.seal(ref, plain)
				clear(plain)
				itemUpdates = append(itemUpdates, itemUpdate{
					kind: kind, zone: zoneCopy, view: view, account: account, id: id, sealed: reSealed,
				})
				return nil
			}); err != nil {
			return err
		}
		for _, u := range itemUpdates {
			if _, err := t.exec("UPDATE item SET private = ? WHERE kind = ? AND zone = ? AND view = ? AND account = ? AND id = ?",
				u.sealed, u.kind, u.zone, u.view, u.account, u.id); err != nil {
				return err
			}
		}

		type reserveUpdate struct {
			zone    []byte
			view    string
			name    []byte
			typ     int64
			kind    string
			account string
			id      string
			version []byte
			sealed  []byte
		}
		var reserveUpdates []reserveUpdate
		if err := t.each("SELECT zone, view, name, type, kind, account, id, version, private FROM reserve WHERE private IS NOT NULL", nil,
			func(scan func(...any) error) error {
				var zone, name, version, sealed []byte
				var view, kind, account, id string
				var typ int64
				if err := scan(&zone, &view, &name, &typ, &kind, &account, &id, &version, &sealed); err != nil {
					return dbError("read encrypted reserve", err)
				}
				zoneCopy := bytes.Clone(zone)
				nameCopy := bytes.Clone(name)
				verCopy := bytes.Clone(version)
				ref := secretRef{kind: kind, id: []string{string(zoneCopy), view, account, id}}
				plain, err := oldKeys.open(ref, sealed)
				if err != nil {
					return err
				}
				reSealed := newKeys.seal(ref, plain)
				clear(plain)
				reserveUpdates = append(reserveUpdates, reserveUpdate{
					zone: zoneCopy, view: view, name: nameCopy, typ: typ,
					kind: kind, account: account, id: id, version: verCopy, sealed: reSealed,
				})
				return nil
			}); err != nil {
			return err
		}
		for _, u := range reserveUpdates {
			if _, err := t.exec(`UPDATE reserve SET private = ?
				WHERE zone = ? AND view = ? AND name = ? AND type = ? AND kind = ? AND account = ? AND id = ? AND version = ?`,
				u.sealed, u.zone, u.view, u.name, u.typ, u.kind, u.account, u.id, u.version); err != nil {
				return err
			}
		}

		res, err := t.exec("UPDATE server SET key_check = ? WHERE one = 1", newKeys.check[:])
		if err != nil {
			return err
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return dbError("update master key check", err)
		}
		if affected != 1 {
			return fmt.Errorf("%w: the server row is missing", ErrCorrupt)
		}

		nextCopies, err = reencryptZoneCopies(s.copies.Load(), oldKeys, newKeys)
		if err != nil {
			return err
		}

		// Clean up any stale pre-commit master.key.tmp leftover (regular file whose key does not
		// match the current active key_check) so rotation is never blocked by an earlier crash.
		if st, statErr := s.dir.root.Lstat(tmpName); statErr == nil && st.Mode().IsRegular() &&
			!s.dir.masterKeyFileMatchesCheck(tmpName, oldKeys.check[:]) {
			if err := s.dir.remove(tmpName); err != nil {
				return err
			}
		}

		encoded := make([]byte, hex.EncodedLen(len(keyBuf))+1)
		defer clear(encoded)
		hex.Encode(encoded, keyBuf)
		encoded[len(encoded)-1] = '\n'
		if err := s.dir.create(tmpName, encoded); err != nil {
			return err
		}
		tmpCreated = true

		if reencryptLocal != nil {
			oldOpen := func(purpose string, sealed []byte) ([]byte, error) {
				if purpose == "" {
					return nil, fmt.Errorf("open local secret: empty purpose: %w", ErrInvalidInput)
				}
				return oldKeys.open(localSecretRef(purpose), sealed)
			}
			newSeal := func(purpose string, plain []byte) ([]byte, error) {
				if purpose == "" {
					return nil, fmt.Errorf("seal local secret: empty purpose: %w", ErrInvalidInput)
				}
				return newKeys.seal(localSecretRef(purpose), plain), nil
			}
			var cbErr error
			localCommit, localAbort, cbErr = reencryptLocal(oldOpen, newSeal)
			if cbErr != nil {
				return cbErr
			}
		}

		info = MasterKeyInfo{
			Fingerprint:      newKeys.fingerprint(),
			EncryptedSecrets: len(itemUpdates) + len(reserveUpdates),
		}
		return nil
	}, func(tx *sql.Tx) error {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("undone before the commit: %w", err)
		}
		if err := s.commit(tx); err != nil {
			return err
		}
		// SQLite has committed under newKeys: disarm abort and update in-memory state immediately
		// so concurrent readers never fail with ErrSecretDamaged against the committed database.
		localAbort = nil
		s.keys = newKeys
		if nextCopies != nil {
			s.copies.Store(nextCopies)
		}

		replaceFn := s.dir.replace
		if s.replaceMasterKey != nil {
			replaceFn = s.replaceMasterKey
		}
		replaceErr := replaceFn(tmpName, masterKeyFile)
		// Whether replace succeeded or failed, never delete master.key.tmp after SQLite commit:
		// on failure it holds the only durable copy of the committed master key.
		tmpCreated = false

		var localErr error
		if localCommit != nil {
			localErr = localCommit()
		}
		if replaceErr != nil {
			postErr := fmt.Errorf("replace %s (committed master key preserved in %s): %w", masterKeyFile, tmpName, replaceErr)
			if localErr != nil {
				postErr = errors.Join(postErr, fmt.Errorf("commit local secrets: %w", localErr))
			}
			stopped := fmt.Errorf("%w; the cause was: %s", ErrWritesStopped, postErr.Error())
			s.stopped.Store(&stopped)
			return fmt.Errorf("%w: %w", ErrCommitUnknown, postErr)
		}
		if localErr != nil {
			return fmt.Errorf("commit local secrets after master key rotation: %w", localErr)
		}

		info.RotatedAt = s.now().UTC()
		if fi, statErr := s.dir.root.Lstat(masterKeyFile); statErr == nil {
			info.RotatedAt = fi.ModTime().UTC()
		}
		return nil
	})
	if err != nil {
		return MasterKeyInfo{}, err
	}
	return info, nil
}

func reencryptZoneCopies(cur *zoneCopies, oldKeys, newKeys *keyring) (*zoneCopies, error) {
	if cur == nil {
		return nil, nil
	}
	hasDNSSEC := false
	for _, c := range cur.zones {
		if len(c.dnssec.Keys) > 0 || len(c.signedAs.Keys) > 0 {
			hasDNSSEC = true
			break
		}
	}
	if !hasDNSSEC {
		return nil, nil
	}
	next := *cur
	next.zones = maps.Clone(cur.zones)
	for k, c := range cur.zones {
		if len(c.dnssec.Keys) == 0 && len(c.signedAs.Keys) == 0 {
			continue
		}
		cp := *c
		var err error
		if cp.dnssec, err = reencryptDNSSEC(k, c.dnssec, oldKeys, newKeys); err != nil {
			return nil, err
		}
		if cp.signedAs, err = reencryptDNSSEC(k, c.signedAs, oldKeys, newKeys); err != nil {
			return nil, err
		}
		next.zones[k] = &cp
	}
	return &next, nil
}

func reencryptDNSSEC(zone Key, d DNSSEC, oldKeys, newKeys *keyring) (DNSSEC, error) {
	if len(d.Keys) == 0 {
		return d, nil
	}
	d.Keys = slices.Clone(d.Keys)
	for i := range d.Keys {
		if len(d.Keys[i].sealed) == 0 {
			continue
		}
		ref := d.Keys[i].Item(zone).privateRef()
		plain, err := oldKeys.open(ref, d.Keys[i].sealed)
		if err != nil {
			return DNSSEC{}, err
		}
		d.Keys[i].sealed = newKeys.seal(ref, plain)
		clear(plain)
	}
	return d, nil
}
