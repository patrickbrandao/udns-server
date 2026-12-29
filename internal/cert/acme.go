package cert

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dnssec"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
)

// ALPNProto is the TLS ALPN protocol identifier for TLS-ALPN-01 (RFC 8737).
const ALPNProto = "acme-tls/1"

const (
	acmeChallengePrefix    = "/.well-known/acme-challenge/"
	maxOrderAuthorizations = 100

	defaultACMECheckInterval = time.Hour
	defaultACMEMinBackoff    = time.Minute
	defaultACMEMaxBackoff    = 6 * time.Hour
)

// oidACMEIdentifier is id-pe-acmeIdentifier (1.3.6.1.5.5.7.1.31) from RFC 8737 §3.
var oidACMEIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 31}

// ChallengePreference selects which ACME challenge type to use.
type ChallengePreference string

const (
	ChallengeAuto      ChallengePreference = ""
	ChallengeHTTP01    ChallengePreference = "http-01"
	ChallengeTLSALPN01 ChallengePreference = "tls-alpn-01"
)

// ACMEConfig configures automatic HTTPS certificate issuance and renewal via ACME
// (RFC 8555, specs/003, specs/016, D-0029, D-0053).
type ACMEConfig struct {
	// Domain is the server's DNS hostname (server.name). Required.
	Domain string
	// Email is an optional contact address for the ACME account.
	Email string
	// Directory is the ACME directory URL; empty uses DefaultACMEDirectory.
	Directory string
	// AcceptTerms must be true to accept the ACME CA's terms of service (specs/003).
	AcceptTerms bool
	// DataDir is the server data directory; ACME state is saved under <DataDir>/acme/.
	DataDir string
	// HTTPPortActive indicates whether the HTTP listener can answer HTTP-01 challenges.
	HTTPPortActive bool
	// HTTPSPortActive indicates whether the HTTPS listener can answer TLS-ALPN-01 challenges.
	HTTPSPortActive bool
	// Challenge optionally pins a single challenge type ("http-01" or "tls-alpn-01").
	Challenge ChallengePreference
	// HTTPClient optionally overrides the HTTP client used to communicate with the ACME CA.
	HTTPClient *http.Client
	// Logger optionally receives structured operational logs.
	Logger *ulog.Logger
	// Now optionally overrides time.Now for deterministic renewal testing.
	Now func() time.Time
	// CheckInterval controls how often Run checks whether renewal is due (default 1h).
	CheckInterval time.Duration
	// MinRetryBackoff and MaxRetryBackoff bound exponential retry backoff after a renewal failure.
	MinRetryBackoff time.Duration
	MaxRetryBackoff time.Duration
	// PollInterval sets the initial polling interval for authorization and order status.
	PollInterval time.Duration
}

// ACMEAccountInfo describes non-sensitive ACME configuration and account metadata (specs/020 §4).
type ACMEAccountInfo struct {
	Enabled              bool   `json:"enabled"`
	Directory            string `json:"directory"`
	AccountURL           string `json:"account_url,omitempty"`
	Email                string `json:"email,omitempty"`
	AccountKeyThumbprint string `json:"account_key_thumbprint,omitempty"`
}

// ACME manages automatic issuance, persistence, serving and renewal of the server's
// HTTPS certificate using RFC 8555 (HTTP-01) and RFC 8737 (TLS-ALPN-01).
type ACME struct {
	domain          string
	email           string
	directory       string
	httpActive      bool
	httpsActive     bool
	challengePref   ChallengePreference
	store           *acmeStore
	client          *acmeClient
	logger          *ulog.Logger
	nowFn           func() time.Time
	checkInterval   time.Duration
	minRetryBackoff time.Duration
	maxRetryBackoff time.Duration

	current atomic.Pointer[tls.Certificate]
	status  atomic.Pointer[Status]

	renewMu    sync.Mutex   // serializes Ensure/RenewNow/RollAccountKey operations
	accountMu  sync.RWMutex // guards accountKey and accountURL for concurrent reads
	accountKey *ecdsa.PrivateKey
	accountURL string

	chalMu     sync.RWMutex
	httpTokens map[string]string           // token -> keyAuthorization
	alpnCerts  map[string]*tls.Certificate // lowercase domain -> ephemeral RFC 8737 cert
}

// NewACME validates cfg, initializes secure persistence under <DataDir>/acme/,
// and loads any persisted account and valid certificate from disk.
func NewACME(cfg ACMEConfig) (*ACME, error) {
	if !cfg.AcceptTerms {
		return nil, errors.New("cert: acme requires accept_terms to be true")
	}
	domain, err := normalizeACMEDomain(cfg.Domain)
	if err != nil {
		return nil, fmt.Errorf("cert: invalid acme domain: %w", err)
	}
	directory := strings.TrimSpace(cfg.Directory)
	if directory == "" {
		directory = DefaultACMEDirectory
	}
	if err := validateACMEURL(directory, false); err != nil {
		return nil, fmt.Errorf("cert: invalid acme directory: %w", err)
	}
	switch cfg.Challenge {
	case ChallengeAuto, ChallengeHTTP01, ChallengeTLSALPN01:
	default:
		return nil, fmt.Errorf("cert: unsupported acme challenge %q", cfg.Challenge)
	}

	store, err := newACMEStore(cfg.DataDir)
	if err != nil {
		return nil, err
	}

	checkInterval := cfg.CheckInterval
	if checkInterval <= 0 {
		checkInterval = defaultACMECheckInterval
	}
	minBackoff := cfg.MinRetryBackoff
	if minBackoff <= 0 {
		minBackoff = defaultACMEMinBackoff
	}
	maxBackoff := cfg.MaxRetryBackoff
	if maxBackoff <= 0 {
		maxBackoff = defaultACMEMaxBackoff
	}
	if maxBackoff < minBackoff {
		maxBackoff = minBackoff
	}

	m := &ACME{
		domain:          domain,
		email:           strings.TrimSpace(cfg.Email),
		directory:       directory,
		httpActive:      cfg.HTTPPortActive,
		httpsActive:     cfg.HTTPSPortActive,
		challengePref:   cfg.Challenge,
		store:           store,
		client:          newACMEClient(directory, cfg.HTTPClient, cfg.PollInterval),
		logger:          cfg.Logger,
		nowFn:           cfg.Now,
		checkInterval:   checkInterval,
		minRetryBackoff: minBackoff,
		maxRetryBackoff: maxBackoff,
		httpTokens:      make(map[string]string),
		alpnCerts:       make(map[string]*tls.Certificate),
	}
	m.status.Store(&Status{Source: SourceACME})

	if err := m.loadPersisted(); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *ACME) now() time.Time {
	if m.nowFn != nil {
		return m.nowFn()
	}
	return time.Now()
}

// Domain returns the normalized DNS domain managed by this ACME manager.
func (m *ACME) Domain() string { return m.domain }

// Directory returns the ACME directory URL in use.
func (m *ACME) Directory() string { return m.directory }

// NextProtos returns the TLS ALPN protocols required for HTTPS plus TLS-ALPN-01.
func (m *ACME) NextProtos() []string {
	return []string{"h2", "http/1.1", ALPNProto}
}

// TLSConfig returns a TLS 1.2+ configuration wired with GetCertificate and acme-tls/1 ALPN.
func (m *ACME) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		NextProtos:     m.NextProtos(),
		GetCertificate: m.GetCertificate,
	}
}

func (m *ACME) loadPersisted() error {
	key, err := m.store.loadAccountKey()
	if err != nil {
		return err
	}
	m.accountKey = key

	meta, err := m.store.loadAccountMeta()
	if err != nil {
		if errors.Is(err, errSymlink) {
			return err
		}
		if m.logger != nil {
			m.logger.Warn("ignoring unreadable ACME account metadata", ulog.String("error", err.Error()))
		}
	} else if meta != nil && meta.Directory == m.directory && meta.URL != "" {
		m.accountURL = meta.URL
	}

	certPEM, keyPEM, ok, err := m.store.loadCertPair()
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	defer clear(keyPEM)

	pair, verr := validateCertChain(certPEM, keyPEM, m.domain, m.now(), false)
	if verr != nil {
		if m.logger != nil {
			m.logger.Warn("ignoring invalid persisted ACME certificate; will re-issue",
				ulog.String("domain", m.domain), ulog.String("error", verr.Error()))
		}
		return nil
	}

	m.current.Store(pair)
	m.recordCertLoaded(pair.Leaf)
	return nil
}

func (m *ACME) recordCertLoaded(leaf *x509.Certificate) {
	st := Status{Source: SourceACME}
	if leaf != nil {
		st.NotBefore = leaf.NotBefore.UTC()
		st.NotAfter = leaf.NotAfter.UTC()
		st.Issuer = leaf.Issuer.String()
	}
	m.status.Store(&st)
}

func (m *ACME) recordRenewalSuccess(attempt time.Time, leaf *x509.Certificate) {
	st := Status{
		Source:         SourceACME,
		RenewalFailing: false,
		LastError:      "",
		LastAttempt:    attempt,
	}
	if leaf != nil {
		st.NotBefore = leaf.NotBefore.UTC()
		st.NotAfter = leaf.NotAfter.UTC()
		st.Issuer = leaf.Issuer.String()
	}
	m.status.Store(&st)
}

func (m *ACME) recordRenewalFailure(attempt time.Time, err error) {
	var st Status
	if prev := m.status.Load(); prev != nil {
		st = *prev
	}
	st.Source = SourceACME
	st.RenewalFailing = true
	st.LastError = err.Error()
	st.LastAttempt = attempt
	m.status.Store(&st)
}

// NeedsRenewal reports whether there is no certificate in use or the active
// certificate has at most one third of its validity period left (specs/003).
func (m *ACME) NeedsRenewal() bool {
	c := m.current.Load()
	if c == nil || c.Leaf == nil {
		return true
	}
	return needsRenewal(c.Leaf, m.now())
}

func needsRenewal(leaf *x509.Certificate, now time.Time) bool {
	if leaf == nil {
		return true
	}
	lifetime := leaf.NotAfter.Sub(leaf.NotBefore)
	if lifetime <= 0 {
		return true
	}
	remaining := leaf.NotAfter.Sub(now)
	return remaining <= lifetime/3
}

// Ensure guarantees that a valid certificate with more than one third of its
// lifetime remaining is loaded. If issuance or renewal is needed and fails, any
// previously active certificate remains in use and Status reports RenewalFailing=true.
func (m *ACME) Ensure(ctx context.Context) error {
	m.renewMu.Lock()
	defer m.renewMu.Unlock()

	if !m.NeedsRenewal() {
		return nil
	}
	return m.issueAndActivateLocked(ctx)
}

// RenewNow forces immediate ACME certificate issuance or renewal regardless of the
// remaining validity window, serialized with Ensure and RollAccountKey. On failure,
// any previously active certificate remains in use.
func (m *ACME) RenewNow(ctx context.Context) error {
	m.renewMu.Lock()
	defer m.renewMu.Unlock()
	return m.issueAndActivateLocked(ctx)
}

func (m *ACME) issueAndActivateLocked(ctx context.Context) error {
	attempt := m.now().UTC()
	pair, err := m.issueCertificate(ctx)
	if err != nil {
		m.recordRenewalFailure(attempt, err)
		if m.logger != nil {
			if m.current.Load() != nil {
				m.logger.Error("ACME certificate renewal failed; keeping current certificate",
					ulog.String("domain", m.domain),
					ulog.String("error", err.Error()))
			} else {
				m.logger.Error("ACME certificate issuance failed",
					ulog.String("domain", m.domain),
					ulog.String("error", err.Error()))
			}
		}
		return err
	}

	m.current.Store(pair)
	m.recordRenewalSuccess(attempt, pair.Leaf)
	if m.logger != nil {
		m.logger.Info("ACME certificate issued",
			ulog.String("domain", m.domain),
			ulog.Time("not_after", pair.Leaf.NotAfter.UTC()))
	}
	return nil
}

// RollAccountKey rotates the ACME account key with the CA using RFC 8555 §7.3.5
// (keyChange with nested JWS). The new account key is persisted to disk and activated
// in memory only after the CA responds with HTTP 200 OK; on any CA error the previous
// account key remains intact. Returns the new RFC 7638 JWK thumbprint.
func (m *ACME) RollAccountKey(ctx context.Context) (string, error) {
	m.renewMu.Lock()
	defer m.renewMu.Unlock()

	m.accountMu.RLock()
	oldKey := m.accountKey
	accURL := m.accountURL
	m.accountMu.RUnlock()

	if oldKey == nil || accURL == "" {
		return "", ErrNoACMEAccount
	}

	dir, err := m.client.fetchDirectory(ctx)
	if err != nil {
		return "", err
	}
	if dir.KeyChange == "" {
		return "", errors.New("cert: ACME directory does not advertise a keyChange endpoint")
	}

	newKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", fmt.Errorf("cert: generate new ACME account key: %w", err)
	}
	newThumbprint, err := jwkThumbprint(&newKey.PublicKey)
	if err != nil {
		clearPrivateKey(newKey)
		return "", err
	}

	if err := m.client.changeAccountKey(ctx, dir, oldKey, newKey, accURL); err != nil {
		clearPrivateKey(newKey)
		return "", err
	}

	if err := m.store.saveAccountKey(newKey); err != nil {
		// CA already accepted newKey; activate it in memory so subsequent calls match CA state,
		// while surfacing the persistence failure to the operator.
		m.accountMu.Lock()
		m.accountKey = newKey
		m.accountMu.Unlock()
		return "", fmt.Errorf("cert: ACME CA accepted keyChange but saving new account key failed: %w", err)
	}

	m.accountMu.Lock()
	m.accountKey = newKey
	m.accountMu.Unlock()

	if m.logger != nil {
		m.logger.Info("ACME account key rolled",
			ulog.String("thumbprint", newThumbprint))
	}
	return newThumbprint, nil
}

// AccountInfo returns non-sensitive ACME configuration and account metadata (specs/020 §4).
func (m *ACME) AccountInfo() ACMEAccountInfo {
	m.accountMu.RLock()
	key := m.accountKey
	accURL := m.accountURL
	m.accountMu.RUnlock()

	info := ACMEAccountInfo{
		Enabled:    true,
		Directory:  m.directory,
		AccountURL: accURL,
		Email:      m.email,
	}
	if key != nil {
		if thumb, err := jwkThumbprint(&key.PublicKey); err == nil {
			info.AccountKeyThumbprint = thumb
		}
	}
	return info
}

// ExportAccountKeyDER serializes the ACME account private key as unencrypted PKCS#8 DER.
// Callers must zero the returned slice with clear() (D-0064).
func (m *ACME) ExportAccountKeyDER() ([]byte, error) {
	m.accountMu.RLock()
	key := m.accountKey
	m.accountMu.RUnlock()
	if key == nil {
		return nil, ErrNoACMEAccount
	}
	return dnssec.MarshalAnyPrivateKeyPKCS8(key)
}

// ExportCertKeyDER serializes the active ACME-issued certificate's private key as
// unencrypted PKCS#8 DER. Callers must zero the returned slice with clear() (D-0064).
func (m *ACME) ExportCertKeyDER() ([]byte, error) {
	c := m.current.Load()
	if c == nil || c.PrivateKey == nil {
		return nil, ErrNoCertificate
	}
	return dnssec.MarshalAnyPrivateKeyPKCS8(c.PrivateKey)
}

// Run monitors the certificate in the background and automatically renews it
// whenever at most one third of its validity remains, applying capped exponential
// backoff on failures while keeping any active certificate in service (specs/003).
// Run blocks until ctx is canceled.
func (m *ACME) Run(ctx context.Context) {
	failures := 0
	for {
		wait := m.checkInterval
		if m.NeedsRenewal() {
			if err := m.Ensure(ctx); err != nil {
				if ctx.Err() != nil {
					return
				}
				wait = retryBackoff(failures, m.minRetryBackoff, m.maxRetryBackoff)
				failures++
			} else {
				failures = 0
				wait = m.checkInterval
			}
		} else {
			failures = 0
		}

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func retryBackoff(failures int, minBackoff, maxBackoff time.Duration) time.Duration {
	if failures <= 0 {
		return minBackoff
	}
	d := minBackoff
	for range failures {
		if d >= maxBackoff/2 {
			return maxBackoff
		}
		d *= 2
	}
	if d > maxBackoff {
		return maxBackoff
	}
	return d
}

func (m *ACME) preferredChallenges() []string {
	switch m.challengePref {
	case ChallengeHTTP01:
		return []string{"http-01"}
	case ChallengeTLSALPN01:
		return []string{"tls-alpn-01"}
	default:
		switch {
		case m.httpActive && m.httpsActive:
			return []string{"http-01", "tls-alpn-01"}
		case m.httpActive:
			return []string{"http-01"}
		case m.httpsActive:
			return []string{"tls-alpn-01"}
		default:
			return []string{"http-01", "tls-alpn-01"}
		}
	}
}

func (m *ACME) ensureAccount(ctx context.Context, dir acmeDirectory) (*ecdsa.PrivateKey, string, error) {
	m.accountMu.RLock()
	key := m.accountKey
	accURL := m.accountURL
	m.accountMu.RUnlock()

	if key == nil {
		var err error
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, "", fmt.Errorf("cert: generate ACME account key: %w", err)
		}
		if err := m.store.saveAccountKey(key); err != nil {
			clearPrivateKey(key)
			return nil, "", err
		}
		m.accountMu.Lock()
		m.accountKey = key
		m.accountMu.Unlock()
	}
	if accURL == "" {
		var err error
		accURL, err = m.client.registerAccount(ctx, dir, key, m.email)
		if err != nil {
			return nil, "", err
		}
		meta := acmeAccountMeta{
			URL:       accURL,
			Directory: m.directory,
			Email:     m.email,
		}
		if err := m.store.saveAccountMeta(meta); err != nil {
			return nil, "", err
		}
		m.accountMu.Lock()
		m.accountURL = accURL
		m.accountMu.Unlock()
	}
	return key, accURL, nil
}

func (m *ACME) issueCertificate(ctx context.Context) (*tls.Certificate, error) {
	dir, err := m.client.fetchDirectory(ctx)
	if err != nil {
		return nil, err
	}
	accKey, kid, err := m.ensureAccount(ctx, dir)
	if err != nil {
		return nil, err
	}

	candidates := m.preferredChallenges()
	var lastErr error
	for i, chalType := range candidates {
		pair, err := m.issueWithChallenge(ctx, dir, accKey, kid, chalType)
		if err == nil {
			return pair, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return nil, err
		}
		if i+1 < len(candidates) && m.logger != nil {
			m.logger.Warn("ACME challenge failed; trying fallback challenge",
				ulog.String("domain", m.domain),
				ulog.String("challenge", chalType),
				ulog.String("next_challenge", candidates[i+1]),
				ulog.String("error", err.Error()))
		}
	}
	return nil, lastErr
}

func (m *ACME) issueWithChallenge(ctx context.Context, dir acmeDirectory, accKey *ecdsa.PrivateKey, kid, chalType string) (*tls.Certificate, error) {
	thumbprint, err := jwkThumbprint(&accKey.PublicKey)
	if err != nil {
		return nil, err
	}

	orderURL, order, err := m.client.createOrder(ctx, dir, accKey, kid, m.domain)
	if err != nil {
		return nil, err
	}
	if len(order.Authorizations) > maxOrderAuthorizations {
		return nil, fmt.Errorf("cert: ACME order returned %d authorizations (max %d)", len(order.Authorizations), maxOrderAuthorizations)
	}

	for _, authzURL := range order.Authorizations {
		if err := m.satisfyAuthorization(ctx, dir, accKey, kid, authzURL, chalType, thumbprint); err != nil {
			return nil, err
		}
	}

	if order.Status == "pending" || order.Status == "processing" {
		order, err = m.client.pollOrder(ctx, dir, accKey, kid, orderURL, "ready", "valid")
		if err != nil {
			return nil, err
		}
	}

	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("cert: generate certificate key: %w", err)
	}
	csrDER, err := createCSR(certKey, m.domain)
	if err != nil {
		return nil, err
	}

	if order.Status != "valid" {
		if order.Finalize == "" {
			return nil, errors.New("cert: ACME order missing finalize URL")
		}
		order, err = m.client.finalizeOrder(ctx, dir, accKey, kid, order.Finalize, csrDER)
		if err != nil {
			return nil, err
		}
		if order.Status != "valid" || order.Certificate == "" {
			order, err = m.client.pollOrder(ctx, dir, accKey, kid, orderURL, "valid")
			if err != nil {
				return nil, err
			}
		}
	}
	if order.Certificate == "" {
		return nil, errors.New("cert: valid ACME order missing certificate URL")
	}

	certPEM, err := m.client.downloadCertificate(ctx, dir, accKey, kid, order.Certificate)
	if err != nil {
		return nil, err
	}
	keyPEM, err := marshalECDSAPrivateKeyPEM(certKey)
	if err != nil {
		return nil, err
	}
	defer clear(keyPEM)

	pair, err := validateCertChain(certPEM, keyPEM, m.domain, m.now(), true)
	if err != nil {
		return nil, fmt.Errorf("cert: validate issued certificate: %w", err)
	}
	if err := m.store.saveCertPair(certPEM, keyPEM); err != nil {
		return nil, err
	}
	return pair, nil
}

func (m *ACME) satisfyAuthorization(ctx context.Context, dir acmeDirectory, accKey *ecdsa.PrivateKey, kid, authzURL, chalType, thumbprint string) error {
	authz, _, err := m.client.getAuthorization(ctx, dir, accKey, kid, authzURL)
	if err != nil {
		return err
	}
	if authz.Status == "valid" {
		return nil
	}
	if authz.Status != "pending" {
		return fmt.Errorf("cert: authorization has unexpected status %q", authz.Status)
	}

	var chosen *acmeChallenge
	for i := range authz.Challenges {
		if authz.Challenges[i].Type == chalType {
			chosen = &authz.Challenges[i]
			break
		}
	}
	if chosen == nil {
		return fmt.Errorf("cert: ACME server did not offer %s challenge", chalType)
	}
	if !validACMEToken(chosen.Token) {
		return errors.New("cert: ACME server returned invalid challenge token")
	}

	keyAuth := chosen.Token + "." + thumbprint
	cleanup, err := m.activateChallenge(chalType, chosen.Token, keyAuth)
	if err != nil {
		return err
	}
	defer cleanup()

	if err := m.client.respondChallenge(ctx, dir, accKey, kid, chosen.URL); err != nil {
		return err
	}
	_, err = m.client.pollAuthorization(ctx, dir, accKey, kid, authzURL)
	return err
}

func (m *ACME) activateChallenge(chalType, token, keyAuth string) (func(), error) {
	switch chalType {
	case "http-01":
		m.chalMu.Lock()
		m.httpTokens[token] = keyAuth
		m.chalMu.Unlock()
		return func() {
			m.chalMu.Lock()
			delete(m.httpTokens, token)
			m.chalMu.Unlock()
		}, nil

	case "tls-alpn-01":
		chalCert, err := buildTLSALPN01Cert(m.domain, keyAuth, m.now())
		if err != nil {
			return nil, err
		}
		m.chalMu.Lock()
		m.alpnCerts[m.domain] = chalCert
		m.chalMu.Unlock()
		return func() {
			m.chalMu.Lock()
			delete(m.alpnCerts, m.domain)
			m.chalMu.Unlock()
		}, nil

	default:
		return nil, fmt.Errorf("cert: unsupported challenge type %q", chalType)
	}
}

// buildTLSALPN01Cert creates an ephemeral self-signed certificate conforming to RFC 8737:
// it carries the server domain in SAN dNSName and the critical id-pe-acmeIdentifier
// extension (1.3.6.1.5.5.7.1.31) containing the DER-encoded OCTET STRING of SHA-256(keyAuth).
func buildTLSALPN01Cert(domain, keyAuth string, now time.Time) (*tls.Certificate, error) {
	digest := sha256.Sum256([]byte(keyAuth))
	extValue, err := asn1.Marshal(digest[:])
	if err != nil {
		return nil, fmt.Errorf("cert: encode acmeIdentifier extension: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("cert: generate TLS-ALPN-01 key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, fmt.Errorf("cert: generate TLS-ALPN-01 serial: %w", err)
	}
	serial.Add(serial, big.NewInt(1))

	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: domain},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{domain},
		ExtraExtensions: []pkix.Extension{{
			Id:       oidACMEIdentifier,
			Critical: true,
			Value:    extValue,
		}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, fmt.Errorf("cert: create TLS-ALPN-01 certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("cert: parse TLS-ALPN-01 certificate: %w", err)
	}
	return &tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        leaf,
	}, nil
}

// HTTPHandler serves active ACME HTTP-01 challenges under /.well-known/acme-challenge/<token>.
func (m *ACME) HTTPHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, acmeChallengePrefix) {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		token := strings.TrimPrefix(r.URL.Path, acmeChallengePrefix)
		if !validACMEToken(token) {
			http.NotFound(w, r)
			return
		}
		m.chalMu.RLock()
		keyAuth, ok := m.httpTokens[token]
		m.chalMu.RUnlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Length", strconv.Itoa(len(keyAuth)))
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(keyAuth))
		}
	})
}

// WrapHTTPHandler routes /.well-known/acme-challenge/ requests to HTTPHandler and
// forwards all other requests to next.
func (m *ACME) WrapHTTPHandler(next http.Handler) http.Handler {
	challengeHandler := m.HTTPHandler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, acmeChallengePrefix) {
			challengeHandler.ServeHTTP(w, r)
			return
		}
		if next != nil {
			next.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	})
}

// GetCertificate implements tls.Config.GetCertificate: when the TLS ClientHello
// advertises exclusively the "acme-tls/1" ALPN protocol (RFC 8737 §3), it serves
// the active ephemeral challenge certificate for hello.ServerName; otherwise it
// serves the current HTTPS certificate.
func (m *ACME) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if hello != nil && len(hello.SupportedProtos) == 1 && hello.SupportedProtos[0] == ALPNProto {
		name := strings.TrimSuffix(strings.ToLower(hello.ServerName), ".")
		m.chalMu.RLock()
		chalCert := m.alpnCerts[name]
		m.chalMu.RUnlock()
		if chalCert == nil {
			return nil, errors.New("cert: no active TLS-ALPN-01 challenge for server name")
		}
		return chalCert, nil
	}
	c := m.current.Load()
	if c == nil {
		return nil, errors.New("cert: no ACME certificate available")
	}
	return c, nil
}

// Expires returns the expiration time of the active certificate, or zero if none is loaded.
func (m *ACME) Expires() time.Time {
	if c := m.current.Load(); c != nil && c.Leaf != nil {
		return c.Leaf.NotAfter
	}
	return time.Time{}
}

// Status returns the observable state of the ACME-managed certificate.
func (m *ACME) Status() Status {
	if st := m.status.Load(); st != nil {
		return *st
	}
	return Status{Source: SourceACME}
}

func createCSR(key *ecdsa.PrivateKey, domain string) ([]byte, error) {
	tmpl := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: domain},
		DNSNames: []string{domain},
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return nil, fmt.Errorf("cert: create CSR: %w", err)
	}
	return der, nil
}

func validateCertChain(certPEM, keyPEM []byte, domain string, now time.Time, requireUnexpired bool) (*tls.Certificate, error) {
	// Verify every certificate block in the chain parses cleanly.
	rest := certPEM
	certCount := 0
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("unexpected PEM block type %q", block.Type)
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return nil, fmt.Errorf("parse chain certificate %d: %w", certCount, err)
		}
		certCount++
	}
	if certCount == 0 {
		return nil, errors.New("certificate chain is empty")
	}

	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	if pair.Leaf == nil {
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return nil, err
		}
		pair.Leaf = leaf
	}
	if err := pair.Leaf.VerifyHostname(domain); err != nil {
		return nil, fmt.Errorf("certificate does not match domain %q: %w", domain, err)
	}
	if !pair.Leaf.NotAfter.After(pair.Leaf.NotBefore) {
		return nil, errors.New("certificate validity window is invalid")
	}
	if requireUnexpired && now.After(pair.Leaf.NotAfter) {
		return nil, errors.New("issued certificate is already expired")
	}
	return &pair, nil
}

func normalizeACMEDomain(raw string) (string, error) {
	if raw != strings.TrimSpace(raw) {
		return "", errors.New("domain must not have leading or trailing whitespace")
	}
	d := strings.TrimSuffix(strings.ToLower(raw), ".")
	if d == "" {
		return "", errors.New("domain is empty")
	}
	if len(d) > 253 {
		return "", errors.New("domain exceeds 253 characters")
	}
	if _, err := netip.ParseAddr(d); err == nil {
		return "", errors.New("domain must be a DNS name, not an IP address")
	}
	if strings.Contains(d, "*") {
		return "", errors.New("wildcard domains are not supported for the server certificate")
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return "", errors.New("domain must be a fully qualified DNS name")
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", errors.New("invalid DNS label length")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("DNS label must not start or end with a hyphen")
		}
		for i := range len(label) {
			if !isDNSLabelChar(label[i]) {
				return "", errors.New("domain contains invalid character")
			}
		}
	}
	tld := labels[len(labels)-1]
	allDigits := true
	for i := range len(tld) {
		if tld[i] < '0' || tld[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return "", errors.New("top-level domain must not be all-numeric")
	}
	return d, nil
}

func validACMEToken(token string) bool {
	if len(token) == 0 || len(token) > 256 {
		return false
	}
	for i := range len(token) {
		if !isBase64URLChar(token[i]) {
			return false
		}
	}
	return true
}

func isDNSLabelChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
}

func isBase64URLChar(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
}
