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

// secureDir manages files in a single private directory with 0700 directory permissions,
// 0600 file permissions, atomic writes (temp + fsync + rename + dir fsync), and strict
// symlink rejection via O_NOFOLLOW and Lstat.
type secureDir struct {
	dir   string
	label string
}

func newSecureDir(dir, label string) (secureDir, error) {
	sd := secureDir{dir: dir, label: label}
	if err := sd.ensureDir(); err != nil {
		return secureDir{}, err
	}
	return sd, nil
}

func (s *secureDir) ensureDir() error {
	info, err := os.Lstat(s.dir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("cert: stat %s directory: %w", s.label, err)
		}
		if err := os.MkdirAll(s.dir, acmeDirPerm); err != nil {
			return fmt.Errorf("cert: create %s directory: %w", s.label, err)
		}
		if err := os.Chmod(s.dir, acmeDirPerm); err != nil { //nolint:gosec // G302: s.dir is a directory requiring 0700 for owner traversal
			return fmt.Errorf("cert: chmod %s directory: %w", s.label, err)
		}
		info, err = os.Lstat(s.dir)
		if err != nil {
			return fmt.Errorf("cert: stat %s directory: %w", s.label, err)
		}
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("cert: %s directory: %w", s.label, errSymlink)
	}
	if !info.IsDir() {
		return fmt.Errorf("cert: %s path is not a directory", s.label)
	}
	// Tighten permissions if wider than 0700.
	if info.Mode().Perm() != acmeDirPerm {
		if err := os.Chmod(s.dir, acmeDirPerm); err != nil { //nolint:gosec // G302: s.dir is a directory requiring 0700 for owner traversal
			return fmt.Errorf("cert: chmod %s directory: %w", s.label, err)
		}
	}
	return nil
}

// statSecureFile checks whether name exists as a regular file inside s.dir without
// following symlinks.
func (s *secureDir) statSecureFile(name string) (bool, error) {
	if err := s.ensureDir(); err != nil {
		return false, err
	}
	path := filepath.Join(s.dir, name)
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("cert: lstat %s: %w", name, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("cert: stat %s: %w", name, errSymlink)
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("cert: %s is not a regular file", name)
	}
	return true, nil
}

// readSecureFile reads name inside s.dir without following symbolic links or blocking on FIFOs.
// It returns (nil, os.ErrNotExist) if the file does not exist.
func (s *secureDir) readSecureFile(name string) ([]byte, error) {
	if err := s.ensureDir(); err != nil {
		return nil, err
	}
	path := filepath.Join(s.dir, name)
	linfo, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("cert: read %s: %w", name, errSymlink)
	}
	if !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("cert: %s is not a regular file", name)
	}
	//nolint:gosec // G304: path is a fixed constant filename inside the validated directory
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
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

// stageSecureFile writes data to a unique 0600 temporary file inside s.dir, fsyncs it,
// and returns two-phase commit/abort closures. commit atomically renames the staged file
// over name (rejecting symlinks) and fsyncs s.dir; abort removes the temporary file.
func (s *secureDir) stageSecureFile(name string, data []byte) (commit func() error, abort func(), err error) {
	if err := s.ensureDir(); err != nil {
		return nil, nil, err
	}
	target := filepath.Join(s.dir, name)
	if info, err := os.Lstat(target); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, nil, fmt.Errorf("cert: write %s: %w", name, errSymlink)
		}
		if !info.Mode().IsRegular() {
			return nil, nil, fmt.Errorf("cert: write %s: destination is not a regular file", name)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, fmt.Errorf("cert: lstat %s: %w", name, err)
	}

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, nil, fmt.Errorf("cert: random temp name: %w", err)
	}
	tmpPath := filepath.Join(s.dir, "."+name+".tmp."+hex.EncodeToString(rnd[:]))

	//nolint:gosec // G304: tmpPath is constructed inside the validated directory
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, acmeFilePerm)
	if err != nil {
		return nil, nil, fmt.Errorf("cert: create temp file for %s: %w", name, err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := f.Chmod(acmeFilePerm); err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("cert: chmod temp file for %s: %w", name, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("cert: write temp file for %s: %w", name, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("cert: sync temp file for %s: %w", name, err)
	}
	if err := f.Close(); err != nil {
		return nil, nil, fmt.Errorf("cert: close temp file for %s: %w", name, err)
	}

	cleanup = false
	done := false
	abort = func() {
		if done {
			return
		}
		done = true
		_ = os.Remove(tmpPath)
	}
	commit = func() error {
		if done {
			return nil
		}
		// Re-check target immediately before rename to reject symlinks or non-regular files.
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
		if err := os.Rename(tmpPath, target); err != nil {
			return fmt.Errorf("cert: rename %s: %w", name, err)
		}
		done = true
		s.syncDir()
		return nil
	}
	return commit, abort, nil
}

// writeSecureFile atomically writes data to name inside s.dir (0600, temp + fsync + rename)
// without following symbolic links.
func (s *secureDir) writeSecureFile(name string, data []byte) error {
	commit, abort, err := s.stageSecureFile(name, data)
	if err != nil {
		return err
	}
	if err := commit(); err != nil {
		abort()
		return err
	}
	return nil
}

// removeSecureFile removes a regular file inside s.dir without following symbolic links.
// Removing a non-existent file returns nil.
func (s *secureDir) removeSecureFile(name string) error {
	if err := s.ensureDir(); err != nil {
		return err
	}
	target := filepath.Join(s.dir, name)
	info, err := os.Lstat(target)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("cert: lstat %s: %w", name, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("cert: remove %s: %w", name, errSymlink)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("cert: remove %s: not a regular file", name)
	}
	if err := os.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("cert: remove %s: %w", name, err)
	}
	s.syncDir()
	return nil
}

func (s *secureDir) syncDir() {
	if df, err := os.OpenFile(s.dir, os.O_RDONLY|syscall.O_NOFOLLOW, 0); err == nil {
		_ = df.Sync()
		_ = df.Close()
	}
}

// acmeStore persists ACME account and certificate files under <data_dir>/acme/
// with 0700 directory and 0600 file permissions, atomic writes, and no symlink following.
type acmeStore struct {
	secureDir
}

func newACMEStore(dataDir string) (*acmeStore, error) {
	if dataDir == "" {
		return nil, errors.New("cert: acme requires a data directory")
	}
	sd, err := newSecureDir(filepath.Join(dataDir, "acme"), "acme")
	if err != nil {
		return nil, err
	}
	return &acmeStore{secureDir: sd}, nil
}

func (s *acmeStore) loadAccountKey() (*ecdsa.PrivateKey, error) {
	data, err := s.readSecureFile(accountKeyFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer clear(data)
	return parseECDSAP256PrivateKeyPEM(data)
}

func (s *acmeStore) saveAccountKey(key *ecdsa.PrivateKey) error {
	pemBytes, err := marshalECDSAPrivateKeyPEM(key)
	if err != nil {
		return err
	}
	defer clear(pemBytes)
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
	defer clear(der)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func parseECDSAP256PrivateKeyPEM(data []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("cert: invalid private key PEM")
	}
	defer clear(block.Bytes)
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
