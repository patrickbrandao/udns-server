package store

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
)

const (
	masterKeyFile = "master.key"
	masterKeySize = 32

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
	const text = 2 * masterKeySize
	info, err := d.root.Lstat(masterKeyFile)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, false, err
	case err != nil:
		return nil, false, fileError("examine the master key", err)
	case !info.Mode().IsRegular():
		return nil, false, fmt.Errorf("%w: %s is not a regular file", ErrKeyInvalid, masterKeyFile)
	case info.Size() != text && info.Size() != text+1:
		return nil, false, fmt.Errorf("%w: %s has %d bytes; a key is %d hexadecimal digits and a line feed",
			ErrKeyInvalid, masterKeyFile, info.Size(), text)
	}
	content, err := d.root.ReadFile(masterKeyFile)
	if err != nil {
		return nil, false, fileError("read the master key", err)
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
		return nil, false, fmt.Errorf("%w: %s does not hold %d hexadecimal digits", ErrKeyInvalid, masterKeyFile, text)
	}
	opened, err = d.restrict(masterKeyFile, info)
	return decoded, opened, err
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
