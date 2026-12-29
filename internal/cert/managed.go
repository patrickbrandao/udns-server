package cert

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dnssec"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
)

const (
	tlsManagedKeyPurpose    = "tls-managed-key"
	tlsPendingCSRKeyPurpose = "tls-pending-csr-key"

	managedCertFile    = "managed.pem"
	managedKeyFile     = "managed.key.enc"
	pendingCSRKeyFile  = "pending-csr.key.enc"
	pendingCSRMetaFile = "pending-csr.json"

	defaultPendingCSRMaxAge = 30 * 24 * time.Hour
	expiringSoonWindow      = 30 * 24 * time.Hour
	maxCertChainLen         = 16
	maxCSRSANs              = 100
	maxMasterKeyRetry       = 4
)

// Sentinel errors returned by Manager and ACME key-management methods.
// None of them ever contain private key material or passphrases.
var (
	ErrNoCertificate       = errors.New("cert: no TLS certificate available")
	ErrNoACMEAccount       = errors.New("cert: no ACME account registered")
	ErrACMENotConfigured   = errors.New("cert: ACME is not configured")
	ErrNoPendingCSR        = errors.New("cert: no pending CSR exists")
	ErrCertificateExpired  = errors.New("cert: certificate is already expired")
	ErrKeyMismatch         = errors.New("cert: private key does not match leaf certificate public key")
	ErrInvalidCertChain    = errors.New("cert: invalid X.509 certificate chain")
	ErrUnsupportedKeyType  = errors.New("cert: unsupported TLS key algorithm")
	ErrInvalidCSRRequest   = errors.New("cert: invalid CSR parameters")
	ErrInvalidExportTarget = errors.New("cert: export target must be \"tls\" or \"acme\"")
)

// LocalSealer encrypts and decrypts server-local secret files under the node's
// master key, bound to a distinct purpose via AES-256-GCM AAD. *store.Store
// implements LocalSealer directly (specs/020 §4).
type LocalSealer interface {
	SealLocal(purpose string, plain []byte) ([]byte, error)
	OpenLocal(purpose string, sealed []byte) ([]byte, error)
}

// ManagerConfig configures a unified TLS certificate Manager (specs/020 §4).
type ManagerConfig struct {
	// DataDir is the server data directory; managed TLS state is persisted under
	// <DataDir>/tls/. When empty, managed certificates and pending CSRs live in memory only.
	DataDir string
	// Sealer encrypts and decrypts managed.key.enc and pending-csr.key.enc under
	// master.key. Required whenever DataDir is non-empty.
	Sealer LocalSealer
	// File is an optional file-backed certificate provider (https.cert_file / https.key_file).
	File *File
	// ACME is an optional ACME certificate provider (https.acme.enabled).
	ACME *ACME
	// Logger optionally receives structured operational logs (never private material).
	Logger *ulog.Logger
	// Now optionally overrides time.Now for deterministic validation tests.
	Now func() time.Time
}

// InstallCertRequest installs a managed TLS certificate chain either with an uploaded
// private key or by completing a pending server-generated CSR (specs/020 §4).
type InstallCertRequest struct {
	// CertPEM contains the leaf certificate PEM followed by any intermediate CA certificates.
	CertPEM []byte
	// KeyPEM contains the private key PEM (PKCS#8, encrypted PKCS#8, SEC1, or PKCS#1).
	// Omit (or set CompleteCSR: true) to match against the server's pending CSR key.
	KeyPEM []byte
	// Passphrase decrypts PKCS#8 "ENCRYPTED PRIVATE KEY" inputs in KeyPEM.
	Passphrase []byte
	// CompleteCSR explicitly selects pending-CSR completion mode; cannot be combined with KeyPEM.
	CompleteCSR bool
	// AllowExpired allows installing an already-expired certificate when explicitly confirmed.
	AllowExpired bool
}

// GenerateCSRRequest configures local private key and PKCS#10 CSR generation (specs/020 §4).
type GenerateCSRRequest struct {
	// CommonName is the CSR Subject CommonName (optional when SANs is non-empty).
	CommonName string
	// SANs lists DNS names (including valid wildcards such as *.example.net) and/or IP addresses.
	SANs []string
	// KeyAlgorithm selects the key type: "ecdsa-p256" (default), "ecdsa-p384",
	// "ed25519", "rsa-2048", "rsa-3072", or "rsa-4096".
	KeyAlgorithm string
}

// PendingCSRInfo holds the non-sensitive public metadata and PEM of a pending CSR.
type PendingCSRInfo struct {
	CommonName   string    `json:"common_name"`
	SANs         []string  `json:"sans"`
	KeyAlgorithm string    `json:"key_algorithm"`
	KeyBits      int       `json:"key_bits"`
	CreatedAt    time.Time `json:"created_at"`
	CSRPEM       string    `json:"csr_pem"`
}

// CSRResult is returned by Manager.GenerateCSR.
type CSRResult struct {
	PendingCSRInfo
}

// TLSInspect describes the public, non-sensitive state of the server's active TLS
// certificate, pending CSR (if any), and ACME configuration/account (specs/020 §4).
type TLSInspect struct {
	Present           bool             `json:"present"`
	Source            string           `json:"source"`
	Subject           string           `json:"subject,omitempty"`
	SANs              []string         `json:"sans,omitempty"`
	Issuer            string           `json:"issuer,omitempty"`
	NotBefore         *time.Time       `json:"not_before,omitempty"`
	NotAfter          *time.Time       `json:"not_after,omitempty"`
	KeyAlgorithm      string           `json:"key_algorithm,omitempty"`
	KeyBits           int              `json:"key_bits,omitempty"`
	SHA256Fingerprint string           `json:"sha256_fingerprint,omitempty"`
	ChainPEM          string           `json:"chain_pem,omitempty"`
	RenewalFailing    bool             `json:"renewal_failing"`
	LastError         string           `json:"last_error,omitempty"`
	LastAttempt       *time.Time       `json:"last_attempt,omitempty"`
	PendingCSR        *PendingCSRInfo  `json:"pending_csr,omitempty"`
	ACME              *ACMEAccountInfo `json:"acme,omitempty"`
}

type managedState struct {
	cert     *tls.Certificate
	chainPEM string
	status   Status
}

type tlsStore struct {
	secureDir
}

func newTLSStore(dataDir string) (*tlsStore, error) {
	sd, err := newSecureDir(filepath.Join(dataDir, "tls"), "tls")
	if err != nil {
		return nil, err
	}
	return &tlsStore{secureDir: sd}, nil
}

// savePair stages both files before renaming so a disk error on either write leaves
// the previously committed pair intact.
func (s *tlsStore) savePair(firstName string, firstData []byte, secondName string, secondData []byte) error {
	c1, a1, err := s.stageSecureFile(firstName, firstData)
	if err != nil {
		return err
	}
	c2, a2, err := s.stageSecureFile(secondName, secondData)
	if err != nil {
		a1()
		return err
	}
	if err := c1(); err != nil {
		a1()
		a2()
		return err
	}
	if err := c2(); err != nil {
		a2()
		return err
	}
	return nil
}

// Manager implements Provider across managed (<data_dir>/tls/), ACME, and PEM-file
// TLS certificates with zero-drop hot-reload, local CSR generation, controlled key
// export, and two-phase master-key re-encryption (specs/020 §4).
type Manager struct {
	store  *tlsStore
	sealer LocalSealer
	file   *File
	acme   *ACME
	logger *ulog.Logger
	nowFn  func() time.Time

	managed    atomic.Pointer[managedState]
	pendingCSR atomic.Pointer[PendingCSRInfo]

	// mu serializes managed/pending-CSR disk mutations and PrepareMasterKeyReencrypt.
	// Methods NEVER invoke m.sealer while holding m.mu so *store.Store.RotateMasterKey
	// (which holds Store.keyMu while calling PrepareMasterKeyReencrypt) cannot deadlock.
	mu       sync.Mutex
	reencGen atomic.Uint64

	// memPendingKeyDER is used only in in-memory mode (store == nil).
	memPendingKeyDER []byte
}

var _ Provider = (*Manager)(nil)

// NewManager creates a Manager, initializes <DataDir>/tls/ when DataDir is non-empty,
// and loads any persisted managed certificate and pending CSR metadata from disk.
func NewManager(cfg ManagerConfig) (*Manager, error) {
	m := &Manager{
		sealer: cfg.Sealer,
		file:   cfg.File,
		acme:   cfg.ACME,
		logger: cfg.Logger,
		nowFn:  cfg.Now,
	}
	if cfg.DataDir != "" {
		if cfg.Sealer == nil {
			return nil, errors.New("cert: managed TLS store requires a LocalSealer")
		}
		st, err := newTLSStore(cfg.DataDir)
		if err != nil {
			return nil, err
		}
		m.store = st
		if err := m.loadPersisted(); err != nil {
			return nil, err
		}
	}
	return m, nil
}

func (m *Manager) now() time.Time {
	if m.nowFn != nil {
		return m.nowFn()
	}
	return time.Now()
}

// File returns the optional file-backed certificate provider wrapped by this Manager.
func (m *Manager) File() *File { return m.file }

// ACME returns the optional ACME certificate provider wrapped by this Manager.
func (m *Manager) ACME() *ACME { return m.acme }

// NextProtos returns the TLS ALPN protocol list, including acme-tls/1 when ACME is configured.
func (m *Manager) NextProtos() []string {
	if m.acme != nil {
		return m.acme.NextProtos()
	}
	return []string{"h2", "http/1.1"}
}

// GetCertificate implements Provider and tls.Config.GetCertificate:
//   - If the client advertises exclusively the "acme-tls/1" ALPN protocol (RFC 8737)
//     and ACME is configured, delegates to ACME so TLS-ALPN-01 challenges keep working
//     even when a managed certificate is active.
//   - Otherwise serves the managed certificate if installed, falling back to ACME then File.
//
// Updates are published via atomic.Pointer so in-flight HTTPS/DoH/DoT/DoQ/XoT/XoQ
// connections are never dropped while new connections immediately receive the new cert.
func (m *Manager) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if hello != nil && len(hello.SupportedProtos) == 1 && hello.SupportedProtos[0] == ALPNProto && m.acme != nil {
		return m.acme.GetCertificate(hello)
	}
	if ms := m.managed.Load(); ms != nil && ms.cert != nil {
		return ms.cert, nil
	}
	if m.acme != nil {
		return m.acme.GetCertificate(hello)
	}
	if m.file != nil {
		return m.file.GetCertificate(hello)
	}
	return nil, ErrNoCertificate
}

// Expires returns the expiration timestamp of the active certificate, or zero if none.
func (m *Manager) Expires() time.Time {
	if ms := m.managed.Load(); ms != nil && ms.cert != nil && ms.cert.Leaf != nil {
		return ms.cert.Leaf.NotAfter
	}
	if m.acme != nil {
		return m.acme.Expires()
	}
	if m.file != nil {
		return m.file.Expires()
	}
	return time.Time{}
}

// Status returns the observable status of the active certificate source.
func (m *Manager) Status() Status {
	if ms := m.managed.Load(); ms != nil {
		return ms.status
	}
	if m.acme != nil {
		return m.acme.Status()
	}
	if m.file != nil {
		return m.file.Status()
	}
	return Status{Source: SourceNone}
}

func (m *Manager) loadPersisted() error {
	// 1. Load managed certificate pair if present.
	certPEM, cerr := m.store.readSecureFile(managedCertFile)
	sealedKey, kerr := m.store.readSecureFile(managedKeyFile)
	if cerr != nil && !errors.Is(cerr, os.ErrNotExist) {
		return cerr
	}
	if kerr != nil && !errors.Is(kerr, os.ErrNotExist) {
		return kerr
	}
	if cerr == nil && kerr == nil {
		keyDER, err := m.sealer.OpenLocal(tlsManagedKeyPurpose, sealedKey)
		if err != nil {
			return fmt.Errorf("cert: decrypt %s: %w", managedKeyFile, err)
		}
		defer clear(keyDER)

		privKey, err := parseStoredTLSPrivateKey(keyDER)
		if err != nil {
			return fmt.Errorf("cert: parse %s: %w", managedKeyFile, err)
		}
		chain, err := parseAndValidateCertChain(certPEM)
		if err != nil {
			clearPrivateKey(privKey)
			return fmt.Errorf("cert: parse %s: %w", managedCertFile, err)
		}
		if err := matchLeafAndPrivateKey(chain.leaf, privKey); err != nil {
			clearPrivateKey(privKey)
			return fmt.Errorf("cert: persisted managed certificate/key mismatch: %w", err)
		}
		m.managed.Store(buildManagedState(chain, privKey, m.now().UTC()))
	} else if (cerr == nil) != (kerr == nil) && m.logger != nil {
		m.logger.Warn("ignoring incomplete managed TLS certificate pair on disk")
	}

	// 2. Load pending CSR metadata if both files exist (check symlinks on both).
	keyExists, kstatErr := m.store.statSecureFile(pendingCSRKeyFile)
	if kstatErr != nil {
		return kstatErr
	}
	metaBytes, merr := m.store.readSecureFile(pendingCSRMetaFile)
	if merr != nil && !errors.Is(merr, os.ErrNotExist) {
		return merr
	}
	if keyExists && merr == nil {
		var info PendingCSRInfo
		if err := json.Unmarshal(metaBytes, &info); err != nil {
			if m.logger != nil {
				m.logger.Warn("ignoring unreadable pending CSR metadata", ulog.String("error", err.Error()))
			}
		} else {
			m.pendingCSR.Store(&info)
		}
	}
	return nil
}

// InstallCertificate validates and installs a managed TLS certificate chain with
// zero-drop hot-reload (specs/020 §4).
//
// In upload mode (KeyPEM provided), it parses and validates the PEM private key
// (PKCS#8, PBES2 encrypted PKCS#8 with Passphrase, SEC1, or PKCS#1) and checks
// cryptographic correspondence with the leaf certificate.
//
// In CSR completion mode (CompleteCSR is true, or KeyPEM is omitted while a pending
// CSR exists), it decrypts pending-csr.key.enc, verifies correspondence with the
// signed leaf certificate, atomically promotes the key to managed.key.enc + managed.pem,
// removes pending-csr.*, and activates the new certificate immediately.
func (m *Manager) InstallCertificate(req InstallCertRequest) (TLSInspect, []string, error) {
	hasKeyPEM := len(bytes.TrimSpace(req.KeyPEM)) > 0
	if req.CompleteCSR && hasKeyPEM {
		return TLSInspect{}, nil, errors.New("cert: cannot provide both key_pem and complete_csr")
	}
	if len(req.KeyPEM) > maxFile {
		return TLSInspect{}, nil, errors.New("cert: private key PEM exceeds maximum size")
	}

	chain, err := parseAndValidateCertChain(req.CertPEM)
	if err != nil {
		return TLSInspect{}, nil, err
	}

	now := m.now().UTC()
	warnings, err := checkCertChainValidity(chain, now, req.AllowExpired)
	if err != nil {
		return TLSInspect{}, nil, err
	}

	completingCSR := req.CompleteCSR || !hasKeyPEM
	if !completingCSR {
		return m.installUploaded(chain, req.KeyPEM, req.Passphrase, now, warnings)
	}
	return m.installCompletedCSR(chain, now, warnings)
}

func (m *Manager) installUploaded(chain parsedCertChain, keyPEM, passphrase []byte, now time.Time, warnings []string) (TLSInspect, []string, error) {
	privKey, err := parseUploadedTLSPrivateKey(keyPEM, passphrase)
	if err != nil {
		return TLSInspect{}, nil, err
	}
	if err := matchLeafAndPrivateKey(chain.leaf, privKey); err != nil {
		clearPrivateKey(privKey)
		return TLSInspect{}, nil, err
	}

	keyDER, err := dnssec.MarshalAnyPrivateKeyPKCS8(privKey)
	if err != nil {
		clearPrivateKey(privKey)
		return TLSInspect{}, nil, fmt.Errorf("cert: encode private key: %w", err)
	}
	defer clear(keyDER)

	newState := buildManagedState(chain, privKey, now)

	if m.store == nil {
		m.mu.Lock()
		m.managed.Store(newState)
		m.mu.Unlock()
		return m.Inspect(), warnings, nil
	}

	for range maxMasterKeyRetry {
		gen := m.reencGen.Load()
		sealed, err := m.sealer.SealLocal(tlsManagedKeyPurpose, keyDER)
		if err != nil {
			clearPrivateKey(privKey)
			return TLSInspect{}, nil, fmt.Errorf("cert: seal managed TLS key: %w", err)
		}
		m.mu.Lock()
		if m.reencGen.Load() != gen {
			m.mu.Unlock()
			continue
		}
		if err := m.store.savePair(managedKeyFile, sealed, managedCertFile, chain.canonicalPEM); err != nil {
			m.mu.Unlock()
			clearPrivateKey(privKey)
			return TLSInspect{}, nil, err
		}
		m.managed.Store(newState)
		m.mu.Unlock()

		if m.logger != nil {
			m.logger.Info("managed TLS certificate installed",
				ulog.String("subject", chain.leaf.Subject.String()),
				ulog.Time("not_after", chain.leaf.NotAfter.UTC()))
		}
		return m.Inspect(), warnings, nil
	}
	clearPrivateKey(privKey)
	return TLSInspect{}, nil, errors.New("cert: concurrent master key rotation prevented sealing TLS key; retry")
}

func (m *Manager) installCompletedCSR(chain parsedCertChain, now time.Time, warnings []string) (TLSInspect, []string, error) {
	if m.store == nil {
		m.mu.Lock()
		if len(m.memPendingKeyDER) == 0 {
			m.mu.Unlock()
			return TLSInspect{}, nil, ErrNoPendingCSR
		}
		keyDER := bytes.Clone(m.memPendingKeyDER)
		m.mu.Unlock()
		defer clear(keyDER)

		privKey, err := parseStoredTLSPrivateKey(keyDER)
		if err != nil {
			return TLSInspect{}, nil, fmt.Errorf("cert: parse pending CSR key: %w", err)
		}
		if err := matchLeafAndPrivateKey(chain.leaf, privKey); err != nil {
			clearPrivateKey(privKey)
			return TLSInspect{}, nil, err
		}
		newState := buildManagedState(chain, privKey, now)

		m.mu.Lock()
		if len(m.memPendingKeyDER) == 0 {
			m.mu.Unlock()
			clearPrivateKey(privKey)
			return TLSInspect{}, nil, ErrNoPendingCSR
		}
		if !bytes.Equal(m.memPendingKeyDER, keyDER) {
			m.mu.Unlock()
			clearPrivateKey(privKey)
			return TLSInspect{}, nil, errors.New("cert: pending CSR changed concurrently; retry")
		}
		m.managed.Store(newState)
		clear(m.memPendingKeyDER)
		m.memPendingKeyDER = nil
		m.pendingCSR.Store(nil)
		m.mu.Unlock()
		return m.Inspect(), warnings, nil
	}

	for range maxMasterKeyRetry {
		m.mu.Lock()
		gen := m.reencGen.Load()
		sealedPending, err := m.store.readSecureFile(pendingCSRKeyFile)
		m.mu.Unlock()
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return TLSInspect{}, nil, ErrNoPendingCSR
			}
			return TLSInspect{}, nil, err
		}

		keyDER, err := m.sealer.OpenLocal(tlsPendingCSRKeyPurpose, sealedPending)
		if err != nil {
			if m.reencGen.Load() != gen {
				continue
			}
			return TLSInspect{}, nil, fmt.Errorf("cert: decrypt pending CSR key: %w", err)
		}

		privKey, err := parseStoredTLSPrivateKey(keyDER)
		if err != nil {
			clear(keyDER)
			return TLSInspect{}, nil, fmt.Errorf("cert: parse pending CSR key: %w", err)
		}
		if err := matchLeafAndPrivateKey(chain.leaf, privKey); err != nil {
			clear(keyDER)
			clearPrivateKey(privKey)
			return TLSInspect{}, nil, err
		}

		sealedManaged, err := m.sealer.SealLocal(tlsManagedKeyPurpose, keyDER)
		clear(keyDER)
		if err != nil {
			clearPrivateKey(privKey)
			return TLSInspect{}, nil, fmt.Errorf("cert: seal managed TLS key: %w", err)
		}

		newState := buildManagedState(chain, privKey, now)

		m.mu.Lock()
		if m.reencGen.Load() != gen {
			m.mu.Unlock()
			clearPrivateKey(privKey)
			continue
		}
		curPending, curErr := m.store.readSecureFile(pendingCSRKeyFile)
		if curErr != nil {
			m.mu.Unlock()
			clearPrivateKey(privKey)
			if errors.Is(curErr, os.ErrNotExist) {
				return TLSInspect{}, nil, ErrNoPendingCSR
			}
			return TLSInspect{}, nil, curErr
		}
		if !bytes.Equal(curPending, sealedPending) {
			m.mu.Unlock()
			clearPrivateKey(privKey)
			return TLSInspect{}, nil, errors.New("cert: pending CSR changed concurrently; retry")
		}

		if err := m.store.savePair(managedKeyFile, sealedManaged, managedCertFile, chain.canonicalPEM); err != nil {
			m.mu.Unlock()
			clearPrivateKey(privKey)
			return TLSInspect{}, nil, err
		}
		m.managed.Store(newState)
		if remErr := m.removePendingCSRLocked(); remErr != nil && m.logger != nil {
			m.logger.Warn("failed to remove pending CSR files after certificate promotion",
				ulog.String("error", remErr.Error()))
		}
		m.pendingCSR.Store(nil)
		m.mu.Unlock()

		if m.logger != nil {
			m.logger.Info("managed TLS certificate installed from pending CSR",
				ulog.String("subject", chain.leaf.Subject.String()),
				ulog.Time("not_after", chain.leaf.NotAfter.UTC()))
		}
		return m.Inspect(), warnings, nil
	}
	return TLSInspect{}, nil, errors.New("cert: concurrent master key rotation prevented completing CSR; retry")
}

// GenerateCSR generates a new private key locally on the server, builds a PKCS#10 CSR
// with CommonName and SANs, persists pending-csr.key.enc (encrypted) and pending-csr.json
// atomically, and returns the public CSR PEM. The private key never leaves the server.
func (m *Manager) GenerateCSR(req GenerateCSRRequest) (CSRResult, error) {
	cn, dnsNames, ipAddrs, normalizedSANs, err := normalizeCSRSubjectAndSANs(req.CommonName, req.SANs)
	if err != nil {
		return CSRResult{}, err
	}
	privKey, algName, keyBits, err := generateTLSPrivateKey(req.KeyAlgorithm)
	if err != nil {
		return CSRResult{}, err
	}
	defer clearPrivateKey(privKey)

	tmpl := &x509.CertificateRequest{
		Subject:     pkix.Name{CommonName: cn},
		DNSNames:    dnsNames,
		IPAddresses: ipAddrs,
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, tmpl, privKey)
	if err != nil {
		return CSRResult{}, fmt.Errorf("cert: create CSR: %w", err)
	}
	csrPEM := string(pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE REQUEST",
		Bytes: csrDER,
	}))

	keyDER, err := dnssec.MarshalAnyPrivateKeyPKCS8(privKey)
	if err != nil {
		return CSRResult{}, fmt.Errorf("cert: marshal CSR private key: %w", err)
	}
	defer clear(keyDER)

	info := PendingCSRInfo{
		CommonName:   cn,
		SANs:         normalizedSANs,
		KeyAlgorithm: algName,
		KeyBits:      keyBits,
		CreatedAt:    m.now().UTC(),
		CSRPEM:       csrPEM,
	}

	if m.store == nil {
		m.mu.Lock()
		clear(m.memPendingKeyDER)
		m.memPendingKeyDER = bytes.Clone(keyDER)
		stored := clonePendingCSR(&info)
		m.pendingCSR.Store(stored)
		m.mu.Unlock()
		return CSRResult{PendingCSRInfo: *clonePendingCSR(&info)}, nil
	}

	metaBytes, err := json.Marshal(info)
	if err != nil {
		return CSRResult{}, fmt.Errorf("cert: encode pending CSR metadata: %w", err)
	}
	metaBytes = append(metaBytes, '\n')

	for range maxMasterKeyRetry {
		gen := m.reencGen.Load()
		sealed, err := m.sealer.SealLocal(tlsPendingCSRKeyPurpose, keyDER)
		if err != nil {
			return CSRResult{}, fmt.Errorf("cert: seal pending CSR key: %w", err)
		}
		m.mu.Lock()
		if m.reencGen.Load() != gen {
			m.mu.Unlock()
			continue
		}
		if err := m.store.savePair(pendingCSRKeyFile, sealed, pendingCSRMetaFile, metaBytes); err != nil {
			m.mu.Unlock()
			return CSRResult{}, err
		}
		m.pendingCSR.Store(clonePendingCSR(&info))
		m.mu.Unlock()

		if m.logger != nil {
			m.logger.Info("generated pending TLS CSR",
				ulog.String("common_name", cn),
				ulog.String("key_algorithm", algName))
		}
		return CSRResult{PendingCSRInfo: *clonePendingCSR(&info)}, nil
	}
	return CSRResult{}, errors.New("cert: concurrent master key rotation prevented sealing CSR key; retry")
}

// CancelCSR securely removes any pending CSR private key and metadata from disk and memory.
func (m *Manager) CancelCSR() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.store != nil {
		if err := m.removePendingCSRLocked(); err != nil {
			return err
		}
	}
	clear(m.memPendingKeyDER)
	m.memPendingKeyDER = nil
	m.pendingCSR.Store(nil)
	return nil
}

func (m *Manager) removePendingCSRLocked() error {
	if m.store == nil {
		return nil
	}
	err1 := m.store.removeSecureFile(pendingCSRKeyFile)
	err2 := m.store.removeSecureFile(pendingCSRMetaFile)
	return errors.Join(err1, err2)
}

// CleanupExpiredPendingCSR removes any pending CSR older than maxAge (default 30 days,
// specs/004, specs/020 §Dados). Returns true if an expired CSR was removed.
func (m *Manager) CleanupExpiredPendingCSR(maxAge time.Duration) (bool, error) {
	if maxAge <= 0 {
		maxAge = defaultPendingCSRMaxAge
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	p := m.pendingCSR.Load()
	if p == nil {
		return false, nil
	}
	if m.now().UTC().Sub(p.CreatedAt) < maxAge {
		return false, nil
	}
	if err := m.removePendingCSRLocked(); err != nil {
		return false, err
	}
	clear(m.memPendingKeyDER)
	m.memPendingKeyDER = nil
	m.pendingCSR.Store(nil)
	return true, nil
}

// Inspect returns the complete non-sensitive public state of the server's active TLS
// certificate, pending CSR, and ACME account (specs/020 §4).
func (m *Manager) Inspect() TLSInspect {
	out := TLSInspect{
		Source: SourceNone,
	}

	if p := m.pendingCSR.Load(); p != nil {
		out.PendingCSR = clonePendingCSR(p)
	}
	if m.acme != nil {
		info := m.acme.AccountInfo()
		out.ACME = &info
	}

	var activeCert *tls.Certificate
	var activeChainPEM string
	var st Status

	ms := m.managed.Load()
	switch {
	case ms != nil:
		activeCert = ms.cert
		activeChainPEM = ms.chainPEM
		st = ms.status
	case m.acme != nil:
		st = m.acme.Status()
		if c, err := m.acme.GetCertificate(nil); err == nil && c != nil {
			activeCert = c
		}
	case m.file != nil:
		st = m.file.Status()
		if c, err := m.file.GetCertificate(nil); err == nil && c != nil {
			activeCert = c
		}
	default:
		return out
	}

	out.Source = st.Source
	out.RenewalFailing = st.RenewalFailing
	out.LastError = st.LastError
	if !st.LastAttempt.IsZero() {
		t := st.LastAttempt.UTC()
		out.LastAttempt = &t
	}

	if activeCert == nil {
		return out
	}

	leaf := activeCert.Leaf
	if leaf == nil && len(activeCert.Certificate) > 0 {
		if parsed, err := x509.ParseCertificate(activeCert.Certificate[0]); err == nil {
			leaf = parsed
		}
	}
	if leaf == nil {
		return out
	}

	out.Present = true
	out.Subject = leaf.Subject.String()
	out.SANs = extractCertSANs(leaf)
	out.Issuer = leaf.Issuer.String()
	nb := leaf.NotBefore.UTC()
	na := leaf.NotAfter.UTC()
	out.NotBefore = &nb
	out.NotAfter = &na
	out.KeyAlgorithm, out.KeyBits = describePublicKey(leaf.PublicKey)
	sum := sha256.Sum256(leaf.Raw)
	out.SHA256Fingerprint = hex.EncodeToString(sum[:])
	if activeChainPEM != "" {
		out.ChainPEM = activeChainPEM
	} else {
		out.ChainPEM = encodeCertChainPEM(activeCert.Certificate)
	}
	return out
}

// ExportPrivateKey exports either the active TLS certificate's private key (target "tls")
// or the ACME account private key (target "acme") in pkcs8_encrypted_pem (default, requiring
// passphrase length >= 12) or pkcs8_pem format. All intermediate buffers are zeroed with
// clear() (specs/020 §4, D-0064, D-0071). Callers must zero the returned slice after use.
func (m *Manager) ExportPrivateKey(target string, format dnssec.ExportFormat, passphrase []byte) ([]byte, error) {
	if format == "" {
		format = dnssec.ExportPKCS8EncryptedPEM
	}
	switch format {
	case dnssec.ExportPKCS8EncryptedPEM, dnssec.ExportPKCS8PEM:
	default:
		return nil, dnssec.ErrUnsupportedFormat
	}

	var keyDER []byte
	var err error
	switch strings.ToLower(strings.TrimSpace(target)) {
	case "tls":
		keyDER, err = m.activeTLSPrivateKeyDER()
	case "acme":
		if m.acme == nil {
			return nil, ErrACMENotConfigured
		}
		keyDER, err = m.acme.ExportAccountKeyDER()
	default:
		return nil, ErrInvalidExportTarget
	}
	if err != nil {
		return nil, err
	}
	defer clear(keyDER)

	switch format {
	case dnssec.ExportPKCS8EncryptedPEM:
		return dnssec.EncryptPKCS8PEM(keyDER, passphrase)
	case dnssec.ExportPKCS8PEM:
		return pem.EncodeToMemory(&pem.Block{
			Type:  "PRIVATE KEY",
			Bytes: keyDER,
		}), nil
	default:
		return nil, dnssec.ErrUnsupportedFormat
	}
}

func (m *Manager) activeTLSPrivateKeyDER() ([]byte, error) {
	if ms := m.managed.Load(); ms != nil && ms.cert != nil && ms.cert.PrivateKey != nil {
		return dnssec.MarshalAnyPrivateKeyPKCS8(ms.cert.PrivateKey)
	}
	if m.acme != nil {
		return m.acme.ExportCertKeyDER()
	}
	if m.file != nil {
		return m.file.ExportPrivateKeyDER()
	}
	return nil, ErrNoCertificate
}

// RenewACME forces an immediate ACME issuance/renewal when ACME is configured.
// If a managed certificate is currently installed, it remains active with precedence
// over ACME until replaced or removed.
func (m *Manager) RenewACME(ctx context.Context) error {
	if m.acme == nil {
		return ErrACMENotConfigured
	}
	return m.acme.RenewNow(ctx)
}

// RollACMEAccountKey performs an RFC 8555 §7.3.5 ACME account key rollover when ACME
// is configured and returns the new RFC 7638 JWK thumbprint.
func (m *Manager) RollACMEAccountKey(ctx context.Context) (string, error) {
	if m.acme == nil {
		return "", ErrACMENotConfigured
	}
	return m.acme.RollAccountKey(ctx)
}

// PrepareMasterKeyReencrypt implements the two-phase local-secret re-encryption callback
// expected by (*store.Store).RotateMasterKey (specs/020 §5, D-0064).
//
// It decrypts tls/managed.key.enc and tls/pending-csr.key.enc (whichever exist on disk)
// using open, re-encrypts them using seal (zeroing every plaintext buffer immediately),
// and stages the new ciphertexts into temporary files without overwriting live files.
// commit atomically renames all staged files and releases the manager mutex; abort
// discards all staged files and releases the manager mutex. Neither PrepareMasterKeyReencrypt
// nor commit/abort ever calls any method on m.sealer (*store.Store).
func (m *Manager) PrepareMasterKeyReencrypt(
	open func(purpose string, sealed []byte) ([]byte, error),
	seal func(purpose string, plain []byte) ([]byte, error),
) (commit func() error, abort func(), err error) {
	if m.store == nil {
		return func() error { return nil }, func() {}, nil
	}
	if open == nil || seal == nil {
		return nil, nil, errors.New("cert: master key re-encryption requires open and seal callbacks")
	}

	m.mu.Lock()
	m.reencGen.Add(1)

	var unlockOnce sync.Once
	unlock := func() {
		unlockOnce.Do(func() {
			m.mu.Unlock()
		})
	}

	type stagedFile struct {
		commit func() error
		abort  func()
	}
	var staged []stagedFile
	abortAll := func() {
		for _, sf := range staged {
			sf.abort()
		}
		unlock()
	}

	targets := []struct {
		file    string
		purpose string
	}{
		{managedKeyFile, tlsManagedKeyPurpose},
		{pendingCSRKeyFile, tlsPendingCSRKeyPurpose},
	}

	for _, t := range targets {
		sealed, rerr := m.store.readSecureFile(t.file)
		if rerr != nil {
			if errors.Is(rerr, os.ErrNotExist) {
				continue
			}
			abortAll()
			return nil, nil, rerr
		}
		plain, oerr := open(t.purpose, sealed)
		if oerr != nil {
			abortAll()
			return nil, nil, fmt.Errorf("cert: open %s for master key rotation: %w", t.file, oerr)
		}
		reSealed, serr := seal(t.purpose, plain)
		clear(plain)
		if serr != nil {
			abortAll()
			return nil, nil, fmt.Errorf("cert: seal %s for master key rotation: %w", t.file, serr)
		}
		cFn, aFn, stageErr := m.store.stageSecureFile(t.file, reSealed)
		if stageErr != nil {
			abortAll()
			return nil, nil, stageErr
		}
		staged = append(staged, stagedFile{commit: cFn, abort: aFn})
	}

	var doneOnce sync.Once
	commit = func() error {
		var cerr error
		doneOnce.Do(func() {
			defer unlock()
			var errs []error
			for _, sf := range staged {
				if err := sf.commit(); err != nil {
					errs = append(errs, err)
					sf.abort()
				}
			}
			cerr = errors.Join(errs...)
		})
		return cerr
	}
	abort = func() {
		doneOnce.Do(func() {
			abortAll()
		})
	}
	return commit, abort, nil
}

// --- Internal helpers ---

type parsedCertChain struct {
	leaf         *x509.Certificate
	certs        []*x509.Certificate
	derList      [][]byte
	canonicalPEM []byte
}

func parseAndValidateCertChain(certPEM []byte) (parsedCertChain, error) {
	if len(certPEM) == 0 {
		return parsedCertChain{}, fmt.Errorf("%w: empty certificate PEM", ErrInvalidCertChain)
	}
	if len(certPEM) > maxFile {
		return parsedCertChain{}, fmt.Errorf("%w: certificate PEM exceeds maximum size", ErrInvalidCertChain)
	}

	var certs []*x509.Certificate
	var derList [][]byte
	var canonical bytes.Buffer

	rest := certPEM
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			if len(bytes.TrimSpace(rest)) > 0 {
				return parsedCertChain{}, fmt.Errorf("%w: trailing non-PEM data", ErrInvalidCertChain)
			}
			break
		}
		if block.Type != "CERTIFICATE" {
			return parsedCertChain{}, fmt.Errorf("%w: unexpected PEM block type %q", ErrInvalidCertChain, block.Type)
		}
		if len(certs) >= maxCertChainLen {
			return parsedCertChain{}, fmt.Errorf("%w: certificate chain exceeds %d certificates", ErrInvalidCertChain, maxCertChainLen)
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return parsedCertChain{}, fmt.Errorf("%w: parse certificate %d: %w", ErrInvalidCertChain, len(certs), err)
		}
		certs = append(certs, c)
		derList = append(derList, c.Raw)
		_ = pem.Encode(&canonical, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	if len(certs) == 0 {
		return parsedCertChain{}, fmt.Errorf("%w: no CERTIFICATE PEM blocks found", ErrInvalidCertChain)
	}

	leaf := certs[0]
	if !leaf.NotAfter.After(leaf.NotBefore) {
		return parsedCertChain{}, fmt.Errorf("%w: leaf certificate validity window is invalid", ErrInvalidCertChain)
	}
	for i := 0; i+1 < len(certs); i++ {
		if err := certs[i].CheckSignatureFrom(certs[i+1]); err != nil {
			return parsedCertChain{}, fmt.Errorf("%w: certificate %d is not signed by chain certificate %d: %w",
				ErrInvalidCertChain, i, i+1, err)
		}
	}

	return parsedCertChain{
		leaf:         leaf,
		certs:        certs,
		derList:      derList,
		canonicalPEM: canonical.Bytes(),
	}, nil
}

func checkCertChainValidity(chain parsedCertChain, now time.Time, allowExpired bool) ([]string, error) {
	var warnings []string
	leaf := chain.leaf

	if now.After(leaf.NotAfter) {
		if !allowExpired {
			return nil, fmt.Errorf("%w (expired at %s)", ErrCertificateExpired, leaf.NotAfter.UTC().Format(time.RFC3339))
		}
		warnings = append(warnings, fmt.Sprintf("certificate is already expired (%s)", leaf.NotAfter.UTC().Format(time.RFC3339)))
	} else if leaf.NotAfter.Sub(now) < expiringSoonWindow {
		warnings = append(warnings, fmt.Sprintf("certificate expires in less than 30 days (%s)", leaf.NotAfter.UTC().Format(time.RFC3339)))
	}

	if now.Before(leaf.NotBefore) {
		warnings = append(warnings, fmt.Sprintf("certificate is not yet valid until %s", leaf.NotBefore.UTC().Format(time.RFC3339)))
	}

	for i := 1; i < len(chain.certs); i++ {
		if now.After(chain.certs[i].NotAfter) {
			warnings = append(warnings, fmt.Sprintf("intermediate certificate %d is expired (%s)", i, chain.certs[i].NotAfter.UTC().Format(time.RFC3339)))
		}
	}
	return warnings, nil
}

func parseUploadedTLSPrivateKey(keyPEM, passphrase []byte) (crypto.PrivateKey, error) {
	privKey, err := dnssec.ParseAnyPrivateKeyPEM(keyPEM, passphrase)
	if err != nil {
		return nil, err
	}
	if err := validateTLSPrivateKeyType(privKey); err != nil {
		clearPrivateKey(privKey)
		return nil, err
	}
	return privKey, nil
}

func parseStoredTLSPrivateKey(raw []byte) (crypto.PrivateKey, error) {
	if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("-----BEGIN ")) {
		return parseUploadedTLSPrivateKey(raw, nil)
	}
	privKey, err := x509.ParsePKCS8PrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("parse PKCS#8 private key: %w", err)
	}
	if err := validateTLSPrivateKeyType(privKey); err != nil {
		clearPrivateKey(privKey)
		return nil, err
	}
	return privKey, nil
}

func validateTLSPrivateKeyType(key crypto.PrivateKey) error {
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		if k == nil || (k.Curve != elliptic.P256() && k.Curve != elliptic.P384()) {
			return fmt.Errorf("%w: ECDSA curve must be P-256 or P-384", ErrUnsupportedKeyType)
		}
		return nil
	case *rsa.PrivateKey:
		if k == nil {
			return ErrUnsupportedKeyType
		}
		bits := k.N.BitLen()
		if bits != 2048 && bits != 3072 && bits != 4096 {
			return fmt.Errorf("%w: RSA key size must be 2048, 3072, or 4096 bits", ErrUnsupportedKeyType)
		}
		return nil
	case ed25519.PrivateKey:
		if len(k) != ed25519.PrivateKeySize {
			return ErrUnsupportedKeyType
		}
		return nil
	default:
		return fmt.Errorf("%w: use ECDSA P-256/P-384, RSA 2048/3072/4096, or Ed25519", ErrUnsupportedKeyType)
	}
}

func matchLeafAndPrivateKey(leaf *x509.Certificate, privKey crypto.PrivateKey) error {
	signer, ok := privKey.(crypto.Signer)
	if !ok {
		return ErrUnsupportedKeyType
	}
	eq, ok := leaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !eq.Equal(signer.Public()) {
		return ErrKeyMismatch
	}
	return nil
}

func buildManagedState(chain parsedCertChain, privKey crypto.PrivateKey, attempt time.Time) *managedState {
	tlsCert := &tls.Certificate{
		Certificate: chain.derList,
		PrivateKey:  privKey,
		Leaf:        chain.leaf,
	}
	st := Status{
		Source:      SourceManaged,
		NotBefore:   chain.leaf.NotBefore.UTC(),
		NotAfter:    chain.leaf.NotAfter.UTC(),
		Issuer:      chain.leaf.Issuer.String(),
		LastAttempt: attempt,
	}
	return &managedState{
		cert:     tlsCert,
		chainPEM: string(chain.canonicalPEM),
		status:   st,
	}
}

func generateTLSPrivateKey(alg string) (key crypto.PrivateKey, canonicalAlg string, bits int, err error) {
	switch strings.ToLower(strings.TrimSpace(alg)) {
	case "", "ecdsa-p256":
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, "", 0, fmt.Errorf("cert: generate ECDSA P-256 key: %w", err)
		}
		return k, "ecdsa-p256", 256, nil
	case "ecdsa-p384":
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return nil, "", 0, fmt.Errorf("cert: generate ECDSA P-384 key: %w", err)
		}
		return k, "ecdsa-p384", 384, nil
	case "ed25519":
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, "", 0, fmt.Errorf("cert: generate Ed25519 key: %w", err)
		}
		return k, "ed25519", 256, nil
	case "rsa-2048":
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, "", 0, fmt.Errorf("cert: generate RSA 2048 key: %w", err)
		}
		return k, "rsa-2048", 2048, nil
	case "rsa-3072":
		k, err := rsa.GenerateKey(rand.Reader, 3072)
		if err != nil {
			return nil, "", 0, fmt.Errorf("cert: generate RSA 3072 key: %w", err)
		}
		return k, "rsa-3072", 3072, nil
	case "rsa-4096":
		k, err := rsa.GenerateKey(rand.Reader, 4096)
		if err != nil {
			return nil, "", 0, fmt.Errorf("cert: generate RSA 4096 key: %w", err)
		}
		return k, "rsa-4096", 4096, nil
	default:
		return nil, "", 0, fmt.Errorf("%w: %q (use ecdsa-p256, ecdsa-p384, ed25519, rsa-2048, rsa-3072, or rsa-4096)", ErrUnsupportedKeyType, alg)
	}
}

func normalizeCSRSubjectAndSANs(rawCN string, rawSANs []string) (cn string, dnsNames []string, ips []net.IP, allSANs []string, err error) {
	cn = strings.TrimSpace(rawCN)
	if len(rawSANs) > maxCSRSANs {
		return "", nil, nil, nil, fmt.Errorf("%w: at most %d SANs are allowed", ErrInvalidCSRRequest, maxCSRSANs)
	}

	seen := make(map[string]bool, len(rawSANs)+1)
	addSAN := func(raw string) (string, error) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return "", fmt.Errorf("%w: empty SAN entry", ErrInvalidCSRRequest)
		}
		if addr, perr := netip.ParseAddr(trimmed); perr == nil {
			if addr.Zone() != "" {
				return "", fmt.Errorf("%w: IP SAN must not include a zone identifier", ErrInvalidCSRRequest)
			}
			addr = addr.Unmap()
			canon := addr.String()
			if !seen[canon] {
				seen[canon] = true
				ips = append(ips, net.IP(addr.AsSlice()))
				allSANs = append(allSANs, canon)
			}
			return canon, nil
		}
		dnsName, derr := normalizeCSRDNSName(trimmed)
		if derr != nil {
			return "", fmt.Errorf("%w: invalid SAN %q: %w", ErrInvalidCSRRequest, trimmed, derr)
		}
		if !seen[dnsName] {
			seen[dnsName] = true
			dnsNames = append(dnsNames, dnsName)
			allSANs = append(allSANs, dnsName)
		}
		return dnsName, nil
	}

	if cn != "" {
		if addr, perr := netip.ParseAddr(cn); perr == nil {
			if addr.Zone() != "" {
				return "", nil, nil, nil, fmt.Errorf("%w: common_name IP must not include a zone identifier", ErrInvalidCSRRequest)
			}
			cn = addr.Unmap().String()
		} else {
			normCN, derr := normalizeCSRDNSName(cn)
			if derr != nil {
				return "", nil, nil, nil, fmt.Errorf("%w: invalid common_name %q: %w", ErrInvalidCSRRequest, cn, derr)
			}
			cn = normCN
		}
	}

	for _, s := range rawSANs {
		if _, err := addSAN(s); err != nil {
			return "", nil, nil, nil, err
		}
	}

	if cn == "" && len(allSANs) == 0 {
		return "", nil, nil, nil, fmt.Errorf("%w: common_name or at least one SAN is required", ErrInvalidCSRRequest)
	}
	if len(allSANs) == 0 {
		if _, err := addSAN(cn); err != nil {
			return "", nil, nil, nil, err
		}
	}
	if cn == "" {
		cn = allSANs[0]
	}
	return cn, dnsNames, ips, allSANs, nil
}

// normalizeCSRDNSName validates a DNS hostname or single-label leading wildcard (*.example.net)
// for a TLS CSR Subject CN or SAN dNSName.
func normalizeCSRDNSName(raw string) (string, error) {
	if raw != strings.TrimSpace(raw) {
		return "", errors.New("must not have leading or trailing whitespace")
	}
	d := strings.TrimSuffix(strings.ToLower(raw), ".")
	if d == "" {
		return "", errors.New("name is empty")
	}
	if len(d) > 253 {
		return "", errors.New("name exceeds 253 characters")
	}
	labels := strings.Split(d, ".")
	startIdx := 0
	if labels[0] == "*" {
		if len(labels) < 3 {
			return "", errors.New("wildcard name must have at least two labels after '*.'")
		}
		startIdx = 1
	}
	for i := startIdx; i < len(labels); i++ {
		label := labels[i]
		if len(label) == 0 || len(label) > 63 {
			return "", errors.New("invalid DNS label length")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("DNS label must not start or end with a hyphen")
		}
		for j := range len(label) {
			if !isDNSLabelChar(label[j]) {
				return "", errors.New("name contains invalid character")
			}
		}
	}
	return d, nil
}

func extractCertSANs(leaf *x509.Certificate) []string {
	if leaf == nil {
		return nil
	}
	sans := make([]string, 0, len(leaf.DNSNames)+len(leaf.IPAddresses))
	seen := make(map[string]bool, len(leaf.DNSNames)+len(leaf.IPAddresses))
	for _, d := range leaf.DNSNames {
		if !seen[d] {
			seen[d] = true
			sans = append(sans, d)
		}
	}
	for _, ip := range leaf.IPAddresses {
		s := ip.String()
		if !seen[s] {
			seen[s] = true
			sans = append(sans, s)
		}
	}
	return sans
}

func describePublicKey(pub crypto.PublicKey) (alg string, bits int) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k == nil || k.Curve == nil {
			return "ecdsa", 0
		}
		switch k.Curve {
		case elliptic.P256():
			return "ecdsa-p256", 256
		case elliptic.P384():
			return "ecdsa-p384", 384
		case elliptic.P521():
			return "ecdsa-p521", 521
		default:
			b := k.Curve.Params().BitSize
			return fmt.Sprintf("ecdsa-p%d", b), b
		}
	case *rsa.PublicKey:
		if k == nil || k.N == nil {
			return "rsa", 0
		}
		b := k.N.BitLen()
		return fmt.Sprintf("rsa-%d", b), b
	case ed25519.PublicKey:
		return "ed25519", 256
	default:
		return "unknown", 0
	}
}

func encodeCertChainPEM(certsDER [][]byte) string {
	var buf bytes.Buffer
	for _, der := range certsDER {
		_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	return buf.String()
}

func clonePendingCSR(p *PendingCSRInfo) *PendingCSRInfo {
	if p == nil {
		return nil
	}
	cp := *p
	cp.SANs = slices.Clone(p.SANs)
	return &cp
}

// clearPrivateKey zeroes secret material held in supported crypto.PrivateKey values (D-0064).
func clearPrivateKey(key crypto.PrivateKey) {
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		if k != nil && k.D != nil { //nolint:staticcheck // SA1019: zeroing discarded ECDSA scalar per D-0064
			clear(k.D.Bits()) //nolint:staticcheck // SA1019: zeroing discarded ECDSA scalar per D-0064
			k.D.SetInt64(0)   //nolint:staticcheck // SA1019: zeroing discarded ECDSA scalar per D-0064
		}
	case *rsa.PrivateKey:
		if k == nil {
			return
		}
		if k.D != nil {
			clear(k.D.Bits())
		}
		for _, p := range k.Primes {
			if p != nil {
				clear(p.Bits())
			}
		}
		if k.Precomputed.Dp != nil {
			clear(k.Precomputed.Dp.Bits())
		}
		if k.Precomputed.Dq != nil {
			clear(k.Precomputed.Dq.Bits())
		}
		if k.Precomputed.Qinv != nil {
			clear(k.Precomputed.Qinv.Bits())
		}
	case ed25519.PrivateKey:
		clear(k)
	case *ed25519.PrivateKey:
		if k != nil {
			clear(*k)
		}
	}
}
