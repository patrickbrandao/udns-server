package cert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

const (
	acmeDirPerm  = 0o700
	acmeFilePerm = 0o600

	accountKeyFile  = "account.key"
	accountMetaFile = "account.json"
	certKeyFile     = "cert.key"
	certChainFile   = "cert.pem"
)

var errSymlink = errors.New("symbolic link is not allowed")

type acmeAccountMeta struct {
	URL       string `json:"url"`
	Directory string `json:"directory"`
	Email     string `json:"email,omitempty"`
}

// acmeStore persists ACME account and certificate files under <data_dir>/acme/
// with 0700 directory and 0600 file permissions, atomic writes, and no symlink following.
type acmeStore struct {
	dir string
}

func newACMEStore(dataDir string) (*acmeStore, error) {
	if dataDir == "" {
		return nil, errors.New("cert: acme requires a data directory")
	}
	dir := filepath.Join(dataDir, "acme")
	s := &acmeStore{dir: dir}
	if err := s.ensureDir(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *acmeStore) ensureDir() error {
	info, err := os.Lstat(s.dir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("cert: stat acme directory: %w", err)
		}
		if err := os.MkdirAll(s.dir, acmeDirPerm); err != nil {
			return fmt.Errorf("cert: create acme directory: %w", err)
		}
		if err := os.Chmod(s.dir, acmeDirPerm); err != nil { //nolint:gosec // G302: s.dir is a directory requiring 0700 for owner traversal
			return fmt.Errorf("cert: chmod acme directory: %w", err)
		}
		info, err = os.Lstat(s.dir)
		if err != nil {
			return fmt.Errorf("cert: stat acme directory: %w", err)
		}
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("cert: acme directory: %w", errSymlink)
	}
	if !info.IsDir() {
		return errors.New("cert: acme path is not a directory")
	}
	// Tighten permissions if wider than 0700.
	if info.Mode().Perm() != acmeDirPerm {
		if err := os.Chmod(s.dir, acmeDirPerm); err != nil { //nolint:gosec // G302: s.dir is a directory requiring 0700 for owner traversal
			return fmt.Errorf("cert: chmod acme directory: %w", err)
		}
	}
	return nil
}

// readSecureFile reads name inside s.dir without following symbolic links.
// It returns (nil, os.ErrNotExist) if the file does not exist.
func (s *acmeStore) readSecureFile(name string) ([]byte, error) {
	if err := s.ensureDir(); err != nil {
		return nil, err
	}
	path := filepath.Join(s.dir, name)
	//nolint:gosec // G304: path is a fixed constant filename inside the validated acme directory
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if info, lerr := os.Lstat(path); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("cert: read %s: %w", name, errSymlink)
		}
		return nil, err
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("cert: stat %s: %w", name, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("cert: %s is not a regular file", name)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, fmt.Errorf("cert: read %s: %w", name, err)
	}
	if len(data) > maxFile {
		return nil, fmt.Errorf("cert: %s exceeds maximum size", name)
	}
	return data, nil
}

// writeSecureFile atomically writes data to name inside s.dir (0600, temp + fsync + rename)
// without following symbolic links.
func (s *acmeStore) writeSecureFile(name string, data []byte) error {
	if err := s.ensureDir(); err != nil {
		return err
	}
	target := filepath.Join(s.dir, name)
	if info, err := os.Lstat(target); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("cert: write %s: %w", name, errSymlink)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("cert: write %s: destination is not a regular file", name)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("cert: lstat %s: %w", name, err)
	}

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return fmt.Errorf("cert: random temp name: %w", err)
	}
	tmpPath := filepath.Join(s.dir, "."+name+".tmp."+hex.EncodeToString(rnd[:]))

	//nolint:gosec // G304: tmpPath is constructed inside the validated acme directory
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, acmeFilePerm)
	if err != nil {
		return fmt.Errorf("cert: create temp file for %s: %w", name, err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := f.Chmod(acmeFilePerm); err != nil {
		_ = f.Close()
		return fmt.Errorf("cert: chmod temp file for %s: %w", name, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("cert: write temp file for %s: %w", name, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("cert: sync temp file for %s: %w", name, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("cert: close temp file for %s: %w", name, err)
	}

	// Re-check target immediately before rename to reject symlinks.
	if info, err := os.Lstat(target); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("cert: write %s: %w", name, errSymlink)
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return fmt.Errorf("cert: rename %s: %w", name, err)
	}
	cleanup = false

	// Fsync directory so the rename is durable.
	if df, err := os.OpenFile(s.dir, os.O_RDONLY|syscall.O_NOFOLLOW, 0); err == nil {
		_ = df.Sync()
		_ = df.Close()
	}
	return nil
}

func (s *acmeStore) loadAccountKey() (*ecdsa.PrivateKey, error) {
	data, err := s.readSecureFile(accountKeyFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return parseECDSAP256PrivateKeyPEM(data)
}

func (s *acmeStore) saveAccountKey(key *ecdsa.PrivateKey) error {
	pemBytes, err := marshalECDSAPrivateKeyPEM(key)
	if err != nil {
		return err
	}
	return s.writeSecureFile(accountKeyFile, pemBytes)
}

func (s *acmeStore) loadAccountMeta() (*acmeAccountMeta, error) {
	data, err := s.readSecureFile(accountMetaFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var meta acmeAccountMeta
	if err := json.Unmarshal(data, &meta); err != nil {
		return nil, fmt.Errorf("cert: decode %s: %w", accountMetaFile, err)
	}
	return &meta, nil
}

func (s *acmeStore) saveAccountMeta(meta acmeAccountMeta) error {
	data, err := json.Marshal(meta)
	if err != nil {
		return fmt.Errorf("cert: encode %s: %w", accountMetaFile, err)
	}
	data = append(data, '\n')
	return s.writeSecureFile(accountMetaFile, data)
}

func (s *acmeStore) loadCertPair() (certPEM, keyPEM []byte, ok bool, err error) {
	certPEM, cerr := s.readSecureFile(certChainFile)
	keyPEM, kerr := s.readSecureFile(certKeyFile)
	if cerr != nil {
		if errors.Is(cerr, os.ErrNotExist) {
			// Still check kerr for security errors like symlink!
			if kerr != nil && !errors.Is(kerr, os.ErrNotExist) {
				return nil, nil, false, kerr
			}
			return nil, nil, false, nil
		}
		return nil, nil, false, cerr
	}
	if kerr != nil {
		if errors.Is(kerr, os.ErrNotExist) {
			return nil, nil, false, nil
		}
		return nil, nil, false, kerr
	}
	return certPEM, keyPEM, true, nil
}

func (s *acmeStore) saveCertPair(certPEM, keyPEM []byte) error {
	if err := s.writeSecureFile(certKeyFile, keyPEM); err != nil {
		return err
	}
	return s.writeSecureFile(certChainFile, certPEM)
}

func marshalECDSAPrivateKeyPEM(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("cert: marshal private key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func parseECDSAP256PrivateKeyPEM(data []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("cert: invalid private key PEM")
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		ec, ok := k.(*ecdsa.PrivateKey)
		if !ok || ec.Curve != elliptic.P256() {
			return nil, errors.New("cert: account key must be ECDSA P-256")
		}
		return ec, nil
	}
	ec, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("cert: parse account key: %w", err)
	}
	if ec.Curve != elliptic.P256() {
		return nil, errors.New("cert: account key must be ECDSA P-256")
	}
	return ec, nil
}
