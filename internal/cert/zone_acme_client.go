package cert

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Sentinel errors returned by ZoneACMEClient.
var (
	// ErrACMEKeyChangeNotSupported is returned without retry when the ACME server
	// responds with HTTP 501 Not Implemented to keyChange (e.g. step-ca Issues #2900/#2906).
	ErrACMEKeyChangeNotSupported = errors.New("cert: ACME provider does not support keyChange")
	// ErrACMERateLimited indicates the ACME CA returned HTTP 429 Too Many Requests
	// or urn:ietf:params:acme:error:rateLimited.
	ErrACMERateLimited = errors.New("cert: ACME rate limit exceeded")
	// ErrACMEAlreadyReplaced indicates an ARI replaces field was rejected because the
	// referenced certificate was already replaced.
	ErrACMEAlreadyReplaced = errors.New("cert: ACME certificate already replaced")
	// ErrACMEKeyReuseRejected indicates the ACME CA rejected reusing a previously used
	// leaf public key (e.g. Google Trust Services CP/CPS §4.6.1).
	ErrACMEKeyReuseRejected = errors.New("cert: ACME CA rejected leaf key reuse")
	// ErrACMEDeferredRetry indicates the CA requested a Retry-After delay longer than
	// the maximum inline wait; callers should persist next_attempt_at instead of sleeping.
	ErrACMEDeferredRetry = errors.New("cert: ACME server requested deferred retry")
)

const (
	acmeErrorAlreadyReplaced = "urn:ietf:params:acme:error:alreadyReplaced"
	acmeErrorAlreadyRevoked  = "urn:ietf:params:acme:error:alreadyRevoked"
	acmeErrorBadPublicKey    = "urn:ietf:params:acme:error:badPublicKey"
	acmeErrorRateLimited     = "urn:ietf:params:acme:error:rateLimited"

	defaultZoneACMETransientRetries  = 3
	defaultZoneACMETransientBackoff  = 500 * time.Millisecond
	defaultZoneACMEMaxInlinePollWait = 15 * time.Second
	maxACMEAlternateChains           = 16
	maxNoncePoolSize                 = 16
)

// RevocationReason represents an RFC 5280 CRLReason code supported by ACME revokeCert (RFC 8555 §7.6).
type RevocationReason string

const (
	RevocationUnspecified          RevocationReason = "unspecified"
	RevocationKeyCompromise        RevocationReason = "keyCompromise"
	RevocationAffiliationChanged   RevocationReason = "affiliationChanged"
	RevocationSuperseded           RevocationReason = "superseded"
	RevocationCessationOfOperation RevocationReason = "cessationOfOperation"
)

// ParseRevocationReason normalizes and maps a revocation reason string to its RFC 5280 numeric code.
// Empty string defaults to RevocationUnspecified (0).
func ParseRevocationReason(raw string) (RevocationReason, int, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "unspecified", "0":
		return RevocationUnspecified, 0, nil
	case "keycompromise", "key_compromise", "1":
		return RevocationKeyCompromise, 1, nil
	case "affiliationchanged", "affiliation_changed", "3":
		return RevocationAffiliationChanged, 3, nil
	case "superseded", "4":
		return RevocationSuperseded, 4, nil
	case "cessationofoperation", "cessation_of_operation", "5":
		return RevocationCessationOfOperation, 5, nil
	default:
		return "", -1, fmt.Errorf("cert: unsupported revocation reason %q", raw)
	}
}

// ACMESubproblem describes one entry in an RFC 8555 §6.7.1 problem document's subproblems list.
type ACMESubproblem struct {
	Type       string          `json:"type,omitempty"`
	Detail     string          `json:"detail,omitempty"`
	Identifier *ACMEIdentifier `json:"identifier,omitempty"`
}

// ACMEProblemError captures an RFC 7807 / RFC 8555 problem response or non-JSON HTTP error
// while preserving the full response body (e.g. Let's Encrypt 429 JWT unpause links)
// and parsed Retry-After duration without performing blocking sleeps.
type ACMEProblemError struct {
	Type        string           `json:"type,omitempty"`
	Detail      string           `json:"detail,omitempty"`
	Status      int              `json:"status,omitempty"`
	Subproblems []ACMESubproblem `json:"subproblems,omitempty"`
	RetryAfter  time.Duration    `json:"-"`
	RawBody     string           `json:"-"`
}

func (e *ACMEProblemError) Error() string {
	if e == nil {
		return "acme error"
	}
	var b strings.Builder
	b.WriteString("acme error")
	if e.Type != "" {
		b.WriteByte(' ')
		b.WriteString(e.Type)
	}
	if e.Status != 0 {
		fmt.Fprintf(&b, " (HTTP %d)", e.Status)
	}
	switch {
	case e.Detail != "":
		b.WriteString(": ")
		b.WriteString(e.Detail)
		if e.Status == http.StatusTooManyRequests && e.RawBody != "" && e.RawBody != e.Detail && !strings.Contains(e.Detail, e.RawBody) {
			b.WriteString(" (body: ")
			b.WriteString(e.RawBody)
			b.WriteByte(')')
		}
	case e.RawBody != "":
		b.WriteString(": ")
		b.WriteString(e.RawBody)
	}
	if len(e.Subproblems) > 0 {
		var parts []string
		for _, sp := range e.Subproblems {
			if sp.Detail != "" {
				parts = append(parts, sp.Detail)
			} else if sp.Type != "" {
				parts = append(parts, sp.Type)
			}
		}
		if len(parts) > 0 {
			b.WriteString(" [")
			b.WriteString(strings.Join(parts, "; "))
			b.WriteByte(']')
		}
	}
	return b.String()
}

// Is implements errors.Is matching against ACME sentinel errors.
func (e *ACMEProblemError) Is(target error) bool {
	if e == nil {
		return false
	}
	switch target {
	case ErrACMEKeyChangeNotSupported:
		return e.Status == http.StatusNotImplemented
	case ErrACMERateLimited:
		return e.Status == http.StatusTooManyRequests || e.Type == acmeErrorRateLimited
	case ErrACMEAlreadyReplaced:
		return e.Type == acmeErrorAlreadyReplaced
	case ErrACMEKeyReuseRejected:
		if e.Type == acmeErrorBadPublicKey {
			return true
		}
		low := strings.ToLower(e.Detail + " " + e.RawBody)
		if strings.Contains(low, "key reuse") ||
			strings.Contains(low, "public key has already been used") ||
			strings.Contains(low, "key already used") ||
			strings.Contains(low, "duplicate public key") ||
			strings.Contains(low, "reuse of key") ||
			strings.Contains(low, "key was previously used") {
			return true
		}
	}
	return false
}

// DeferredRetryError signals that the ACME CA requested a Retry-After wait longer than
// MaxInlinePollWait and the caller should reschedule via next_attempt_at instead of blocking.
type DeferredRetryError struct {
	RetryAfter time.Duration
	OrderURL   string
	Phase      string
	Reason     string
}

func (e *DeferredRetryError) Error() string {
	if e.Reason != "" {
		return fmt.Sprintf("%v (%s; retry after %s)", ErrACMEDeferredRetry, e.Reason, e.RetryAfter)
	}
	return fmt.Sprintf("%v (retry after %s)", ErrACMEDeferredRetry, e.RetryAfter)
}

func (e *DeferredRetryError) Unwrap() error { return ErrACMEDeferredRetry }

// ExtractRetryAfter extracts any Retry-After duration attached to err (from ACMEProblemError
// or DeferredRetryError).
func ExtractRetryAfter(err error) (time.Duration, bool) {
	var defErr *DeferredRetryError
	if errors.As(err, &defErr) && defErr.RetryAfter > 0 {
		return defErr.RetryAfter, true
	}
	var probErr *ACMEProblemError
	if errors.As(err, &probErr) && probErr.RetryAfter > 0 {
		return probErr.RetryAfter, true
	}
	return 0, false
}

// ACMEDirectoryMeta holds known fields of the ACME directory "meta" object.
// Unknown provider extensions are ignored cleanly (specs/025 §5).
type ACMEDirectoryMeta struct {
	TermsOfService          string            `json:"termsOfService,omitempty"`
	Website                 string            `json:"website,omitempty"`
	CAAIdentities           []string          `json:"caaIdentities,omitempty"`
	ExternalAccountRequired bool              `json:"externalAccountRequired,omitempty"`
	Profiles                map[string]string `json:"profiles,omitempty"`
}

// ACMEDirectory holds the parsed ACME v2 directory endpoints and metadata.
type ACMEDirectory struct {
	NewNonce    string            `json:"newNonce"`
	NewAccount  string            `json:"newAccount"`
	NewOrder    string            `json:"newOrder"`
	RevokeCert  string            `json:"revokeCert,omitempty"`
	KeyChange   string            `json:"keyChange,omitempty"`
	RenewalInfo string            `json:"renewalInfo,omitempty"`
	Meta        ACMEDirectoryMeta `json:"meta,omitempty"`
}

// ACMEIdentifier represents an RFC 8555 identifier (e.g. type="dns", value="example.com").
type ACMEIdentifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// ACMEOrder represents an RFC 8555 order object (tolerant of unknown fields).
type ACMEOrder struct {
	Status         string            `json:"status"`
	Expires        string            `json:"expires,omitempty"`
	Identifiers    []ACMEIdentifier  `json:"identifiers,omitempty"`
	Authorizations []string          `json:"authorizations,omitempty"`
	Finalize       string            `json:"finalize,omitempty"`
	Certificate    string            `json:"certificate,omitempty"`
	Profile        string            `json:"profile,omitempty"`
	Replaces       string            `json:"replaces,omitempty"`
	Error          *ACMEProblemError `json:"error,omitempty"`
}

// ACMEChallenge represents an RFC 8555 authorization challenge, including fields for
// dns-01, dns-account-01, and dns-persist-01.
type ACMEChallenge struct {
	Type              string            `json:"type"`
	URL               string            `json:"url"`
	Token             string            `json:"token,omitempty"`
	Status            string            `json:"status,omitempty"`
	Validated         string            `json:"validated,omitempty"`
	IssuerDomainNames []string          `json:"issuer-domain-names,omitempty"`
	Error             *ACMEProblemError `json:"error,omitempty"`
}

// ACMEAuthorization represents an RFC 8555 authorization object.
type ACMEAuthorization struct {
	Status     string          `json:"status"`
	Expires    string          `json:"expires,omitempty"`
	Identifier ACMEIdentifier  `json:"identifier"`
	Challenges []ACMEChallenge `json:"challenges,omitempty"`
	Wildcard   bool            `json:"wildcard,omitempty"`
}

// ACMEAccountResult captures the result of RegisterAccount without depending on account.orders
// (absent in Google Trust Services and SSL.com).
type ACMEAccountResult struct {
	AccountURL string
	Status     string
	Contact    []string
}

// RegisterAccountRequest configures ZoneACMEClient.RegisterAccount.
type RegisterAccountRequest struct {
	AccountKey           *AsymmetricKey
	Email                string
	TermsOfServiceAgreed bool
	EABKID               string
	EABHMACKey           string // base64url-encoded HMAC key
	OnlyReturnExisting   bool
}

// NewOrderRequest configures ZoneACMEClient.CreateOrder.
type NewOrderRequest struct {
	Identifiers []string   // DNS names (e.g. ["example.com", "*.example.com"])
	Profile     string     // optional draft-ietf-acme-profiles name
	Replaces    string     // optional RFC 9773 ARI CertID
	NotBefore   *time.Time // optional pointer (never zero-value)
	NotAfter    *time.Time // optional pointer (never zero-value)
}

// ARIWindow represents the RFC 9773 suggestedWindow object.
type ARIWindow struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// ARIInfo represents a parsed RFC 9773 ACME Renewal Information response.
type ARIInfo struct {
	SuggestedWindow ARIWindow `json:"suggestedWindow"`
	ExplanationURL  string    `json:"explanationURL,omitempty"`
}

// ZoneACMEClientConfig configures a multi-provider ZoneACMEClient.
type ZoneACMEClientConfig struct {
	// DirectoryURL is the ACME directory URL (https://, preserving query strings such as
	// ?chain_attributes=ecc or ?action=enroll). Required.
	DirectoryURL string
	// CABundleFile optionally specifies a PEM CA bundle file for private CAs
	// (step-ca, Vault PKI, EJBCA, Pebble). Always keeps TLS MinVersion >= TLS 1.2.
	CABundleFile string
	// HTTPClient optionally overrides the HTTP client (primarily for tests).
	HTTPClient *http.Client
	// AllowPrivateARIHosts allows loopback/private/link-local ARI hosts in tests.
	// Must remain false in production for anti-SSRF protection.
	AllowPrivateARIHosts bool
	// UserAgent optionally overrides the HTTP User-Agent header.
	UserAgent string
	// MaxTransientRetries controls retries on HTTP 502/504 gateway errors (default 3).
	MaxTransientRetries int
	// TransientBaseBackoff sets the base delay for 502/504 backoff + jitter (default 500ms).
	TransientBaseBackoff time.Duration
	// Now optionally overrides time.Now for deterministic Retry-After HTTP-date parsing.
	Now func() time.Time
}

// ZoneACMEClient is a multi-provider ACME v2 client supporting PQC/classical JWS (RFC 9964),
// EAB HS256, ACME Profiles, ARI (RFC 9773), preferred_chain, keyChange, revokeCert, and
// all provider compatibility rules from specs/025 §5 and specs/acme-providers/*.
type ZoneACMEClient struct {
	directoryURL         string
	origin               acmeOriginKey
	httpClient           *http.Client
	ariHTTPClient        *http.Client
	allowPrivateARIHosts bool
	userAgent            string
	maxTransientRetries  int
	transientBaseBackoff time.Duration
	nowFn                func() time.Time

	nonceMu sync.Mutex
	nonces  []string
}

// NewZoneACMEClient validates cfg and builds a ZoneACMEClient.
func NewZoneACMEClient(cfg ZoneACMEClientConfig) (*ZoneACMEClient, error) {
	dirURL := strings.TrimSpace(cfg.DirectoryURL)
	if err := validateACMEURLWithOrigin(dirURL, true, nil); err != nil {
		return nil, fmt.Errorf("cert: invalid ACME directory URL: %w", err)
	}
	parsedDir, err := url.Parse(dirURL)
	if err != nil {
		return nil, fmt.Errorf("cert: invalid ACME directory URL: %w", err)
	}

	ua := strings.TrimSpace(cfg.UserAgent)
	if ua == "" {
		ua = acmeUserAgent
	}
	maxRetries := cfg.MaxTransientRetries
	if maxRetries <= 0 {
		maxRetries = defaultZoneACMETransientRetries
	}
	baseBackoff := cfg.TransientBaseBackoff
	if baseBackoff <= 0 {
		baseBackoff = defaultZoneACMETransientBackoff
	}

	c := &ZoneACMEClient{
		directoryURL:         dirURL,
		origin:               acmeOriginOfURL(parsedDir),
		allowPrivateARIHosts: cfg.AllowPrivateARIHosts,
		userAgent:            ua,
		maxTransientRetries:  maxRetries,
		transientBaseBackoff: baseBackoff,
		nowFn:                cfg.Now,
	}

	var rootCAs *x509.CertPool
	if strings.TrimSpace(cfg.CABundleFile) != "" {
		pemBytes, err := os.ReadFile(cfg.CABundleFile)
		if err != nil {
			return nil, fmt.Errorf("cert: read ca_bundle_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, errors.New("cert: ca_bundle_file contains no valid PEM certificates")
		}
		rootCAs = pool
	}

	c.httpClient = c.buildHTTPClient(cfg.HTTPClient, rootCAs, c.checkSameOriginRedirect, false)
	c.ariHTTPClient = c.buildHTTPClient(cfg.HTTPClient, rootCAs, c.checkARIRedirect, !cfg.AllowPrivateARIHosts)
	return c, nil
}

func (c *ZoneACMEClient) buildHTTPClient(base *http.Client, rootCAs *x509.CertPool, checkRedir func(*http.Request, []*http.Request) error, antiSSRF bool) *http.Client {
	applyAntiSSRF := func(tr *http.Transport) {
		if !antiSSRF || tr == nil {
			return
		}
		origDial := tr.DialContext
		if origDial == nil {
			baseDialer := &net.Dialer{
				Timeout:   10 * time.Second,
				KeepAlive: 30 * time.Second,
			}
			origDial = baseDialer.DialContext
		}
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			// Requests to the operator-configured ACME directory origin are explicitly trusted
			// (e.g. private corporate CAs with ca_bundle_file or RFC 5737 test networks).
			// Any cross-origin host/port (including cross-origin redirects) undergoes full anti-SSRF filtering.
			if c.isSameOriginHostPort(host, port) {
				return origDial(ctx, network, addr)
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			var allowed []netip.Addr
			for _, ip := range ips {
				if isDisallowedARIAddr(ip) {
					return nil, errors.New("cert: ARI target resolved to a disallowed private/loopback address")
				}
				allowed = append(allowed, ip)
			}
			if len(allowed) == 0 {
				return nil, errors.New("cert: ARI host resolved to no addresses")
			}
			var lastErr error
			for _, ip := range allowed {
				conn, derr := origDial(ctx, network, net.JoinHostPort(ip.String(), port))
				if derr == nil {
					return conn, nil
				}
				lastErr = derr
			}
			return nil, lastErr
		}
	}

	if base == nil {
		tr := defaultACMETransport()
		if rootCAs != nil {
			tlsCfg := tr.TLSClientConfig.Clone()
			tlsCfg.RootCAs = rootCAs
			if tlsCfg.MinVersion < tls.VersionTLS12 {
				tlsCfg.MinVersion = tls.VersionTLS12
			}
			tr.TLSClientConfig = tlsCfg
		}
		applyAntiSSRF(tr)
		return &http.Client{
			Timeout:       30 * time.Second,
			Transport:     tr,
			CheckRedirect: checkRedir,
		}
	}

	clientCopy := *base
	switch {
	case clientCopy.CheckRedirect == nil:
		clientCopy.CheckRedirect = checkRedir
	case checkRedir != nil:
		origCheck := clientCopy.CheckRedirect
		clientCopy.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if err := checkRedir(req, via); err != nil {
				return err
			}
			return origCheck(req, via)
		}
	}
	if clientCopy.Transport == nil {
		tr := defaultACMETransport()
		if rootCAs != nil {
			tlsCfg := tr.TLSClientConfig.Clone()
			tlsCfg.RootCAs = rootCAs
			tr.TLSClientConfig = tlsCfg
		}
		applyAntiSSRF(tr)
		clientCopy.Transport = tr
	} else if tr, ok := clientCopy.Transport.(*http.Transport); ok && tr != nil {
		trCopy := tr.Clone()
		if trCopy.TLSClientConfig == nil {
			trCopy.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		} else {
			tlsCfg := trCopy.TLSClientConfig.Clone()
			if tlsCfg.MinVersion < tls.VersionTLS12 {
				tlsCfg.MinVersion = tls.VersionTLS12
			}
			trCopy.TLSClientConfig = tlsCfg
		}
		if rootCAs != nil {
			trCopy.TLSClientConfig.RootCAs = rootCAs
		}
		applyAntiSSRF(trCopy)
		clientCopy.Transport = trCopy
	}
	return &clientCopy
}

func (c *ZoneACMEClient) now() time.Time {
	if c.nowFn != nil {
		return c.nowFn()
	}
	return time.Now()
}

// DirectoryURL returns the configured ACME directory URL (including any query string).
func (c *ZoneACMEClient) DirectoryURL() string { return c.directoryURL }

func (c *ZoneACMEClient) checkSameOriginRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("cert: stopped after 10 redirects")
	}
	if req == nil || req.URL == nil {
		return errors.New("cert: invalid redirect URL")
	}
	if err := c.validateSameOriginURL(req.URL.String()); err != nil {
		return fmt.Errorf("cert: refused redirect: %w", err)
	}
	return nil
}

func (c *ZoneACMEClient) checkARIRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("cert: stopped after 5 ARI redirects")
	}
	if req == nil || req.URL == nil {
		return errors.New("cert: invalid ARI redirect URL")
	}
	if err := c.validateARIURL(req.URL.String()); err != nil {
		return fmt.Errorf("cert: refused ARI redirect: %w", err)
	}
	return nil
}

func (c *ZoneACMEClient) validateSameOriginURL(raw string) error {
	return validateACMEURLWithOrigin(raw, true, &c.origin)
}

func (c *ZoneACMEClient) isSameOriginHostPort(host, port string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	origHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(c.origin.host), "."))
	if h == "" || origHost == "" || h != origHost {
		return false
	}
	origPort := c.origin.port
	if origPort == "" {
		origPort = "443"
	}
	if port == "" {
		port = "443"
	}
	return port == origPort
}

// validateARIURL validates an ARI renewalInfo endpoint URL. Unlike standard ACME endpoints,
// ARI may live on a distinct trusted HTTPS origin (e.g. ZeroSSL ari.trust-provider.com).
// Same-origin URLs matching the operator-configured ACME directory origin are explicitly trusted;
// any cross-origin URL (including redirects) enforces strict https:// and anti-SSRF checks when
// AllowPrivateARIHosts is false.
func (c *ZoneACMEClient) validateARIURL(raw string) error {
	if err := validateACMEURLWithOrigin(raw, true, nil); err != nil {
		return err
	}
	if c.allowPrivateARIHosts {
		return nil
	}
	if c.validateSameOriginURL(raw) == nil {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("invalid ARI URL")
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return errors.New("ARI host is not a public host")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if isDisallowedARIAddr(addr) {
			return errors.New("ARI IP literal points to a private, loopback, or link-local address")
		}
	}
	return nil
}

var disallowedARIPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "This host on this network" (RFC 1122 / RFC 6890)
	netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT / Shared Address Space (RFC 6598)
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF Protocol Assignments (RFC 6890)
	netip.MustParsePrefix("192.0.2.0/24"),    // Documentation TEST-NET-1 (RFC 5737)
	netip.MustParsePrefix("198.18.0.0/15"),   // Benchmarking (RFC 2544)
	netip.MustParsePrefix("198.51.100.0/24"), // Documentation TEST-NET-2 (RFC 5737)
	netip.MustParsePrefix("203.0.113.0/24"),  // Documentation TEST-NET-3 (RFC 5737)
	netip.MustParsePrefix("240.0.0.0/4"),     // Reserved / Future use (RFC 1112)
	netip.MustParsePrefix("64:ff9b::/96"),    // IPv4/IPv6 Translation (RFC 6052)
	netip.MustParsePrefix("64:ff9b:1::/48"),  // IPv4/IPv6 Translation Local-Use (RFC 8215)
	netip.MustParsePrefix("100::/64"),        // Discard-Only Address Block (RFC 6666)
	netip.MustParsePrefix("2001:db8::/32"),   // Documentation (RFC 3849)
}

func isDisallowedARIAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap()
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		addr.IsInterfaceLocalMulticast() {
		return true
	}
	for _, pfx := range disallowedARIPrefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func (c *ZoneACMEClient) popNonce() string {
	c.nonceMu.Lock()
	defer c.nonceMu.Unlock()
	if len(c.nonces) == 0 {
		return ""
	}
	last := c.nonces[len(c.nonces)-1]
	c.nonces = c.nonces[:len(c.nonces)-1]
	return last
}

func (c *ZoneACMEClient) pushNonce(n string) {
	n = strings.TrimSpace(n)
	if n == "" {
		return
	}
	c.nonceMu.Lock()
	defer c.nonceMu.Unlock()
	if len(c.nonces) >= maxNoncePoolSize {
		c.nonces = c.nonces[1:]
	}
	c.nonces = append(c.nonces, n)
}

func (c *ZoneACMEClient) clearNonces() {
	c.nonceMu.Lock()
	c.nonces = nil
	c.nonceMu.Unlock()
}

// FetchDirectory retrieves and validates the ACME v2 directory JSON (preserving directory
// query strings and ignoring unknown fields such as Boulder's random keys).
func (c *ZoneACMEClient) FetchDirectory(ctx context.Context) (ACMEDirectory, error) {
	statusCode, hdr, body, err := c.doWithTransientRetry(ctx, c.httpClient, func() (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.directoryURL, nil)
		if err != nil {
			return nil, fmt.Errorf("cert: build directory request: %w", err)
		}
		req.Header.Set("User-Agent", c.userAgent)
		req.Header.Set("Accept", "application/json")
		return req, nil
	})
	if err != nil {
		return ACMEDirectory{}, fmt.Errorf("cert: fetch ACME directory: %w", err)
	}
	c.pushNonce(hdr.Get("Replay-Nonce"))

	if statusCode != http.StatusOK {
		return ACMEDirectory{}, c.parseProblem(statusCode, hdr, body)
	}
	var dir ACMEDirectory
	if err := json.Unmarshal(body, &dir); err != nil {
		return ACMEDirectory{}, fmt.Errorf("cert: decode ACME directory: %w", err)
	}
	for name, endpoint := range map[string]string{
		"newNonce":   dir.NewNonce,
		"newAccount": dir.NewAccount,
		"newOrder":   dir.NewOrder,
	} {
		if err := c.validateSameOriginURL(endpoint); err != nil {
			return ACMEDirectory{}, fmt.Errorf("cert: invalid directory %s endpoint: %w", name, err)
		}
	}
	for name, endpoint := range map[string]string{
		"revokeCert": dir.RevokeCert,
		"keyChange":  dir.KeyChange,
	} {
		if endpoint != "" {
			if err := c.validateSameOriginURL(endpoint); err != nil {
				return ACMEDirectory{}, fmt.Errorf("cert: invalid directory %s endpoint: %w", name, err)
			}
		}
	}
	// renewalInfo may use a distinct trusted HTTPS origin (e.g. ZeroSSL ari.trust-provider.com).
	// Validate lazily in FetchRenewalInfo so an unreachable/private renewalInfo never breaks issuance.
	return dir, nil
}

// FetchNonce requests a fresh Replay-Nonce using HEAD (accepting both HTTP 200 and HTTP 204
// per SSL.com / RFC 8555 §7.2), falling back to GET on HTTP 405.
func (c *ZoneACMEClient) FetchNonce(ctx context.Context, newNonceURL string) (string, error) {
	if err := c.validateSameOriginURL(newNonceURL); err != nil {
		return "", fmt.Errorf("cert: invalid ACME newNonce URL: %w", err)
	}
	for _, method := range []string{http.MethodHead, http.MethodGet} {
		statusCode, hdr, body, err := c.doWithTransientRetry(ctx, c.httpClient, func() (*http.Request, error) {
			req, err := http.NewRequestWithContext(ctx, method, newNonceURL, nil)
			if err != nil {
				return nil, fmt.Errorf("cert: build newNonce request: %w", err)
			}
			req.Header.Set("User-Agent", c.userAgent)
			return req, nil
		})
		if err != nil {
			return "", fmt.Errorf("cert: fetch ACME nonce: %w", err)
		}
		if method == http.MethodHead && statusCode == http.StatusMethodNotAllowed {
			continue
		}
		if statusCode != http.StatusOK && statusCode != http.StatusNoContent {
			return "", c.parseProblem(statusCode, hdr, body)
		}
		nonce := strings.TrimSpace(hdr.Get("Replay-Nonce"))
		if nonce == "" {
			return "", errors.New("cert: ACME server omitted Replay-Nonce header")
		}
		return nonce, nil
	}
	return "", errors.New("cert: unable to obtain Replay-Nonce")
}

// doWithTransientRetry executes an HTTP request and retries transient HTTP 502/504 gateway
// responses (such as ZeroSSL Nginx HTML 502/504 pages) using exponential backoff + jitter.
func (c *ZoneACMEClient) doWithTransientRetry(
	ctx context.Context,
	client *http.Client,
	buildReq func() (*http.Request, error),
) (int, http.Header, []byte, error) {
	for attempt := 0; ; attempt++ {
		req, err := buildReq()
		if err != nil {
			return 0, nil, nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, nil, nil, err
		}
		body, readErr := readLimitedBody(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			return 0, nil, nil, readErr
		}

		if (resp.StatusCode == http.StatusBadGateway || resp.StatusCode == http.StatusGatewayTimeout) && attempt < c.maxTransientRetries {
			delay := c.transientDelay(attempt)
			if err := sleepContext(ctx, delay); err != nil {
				return 0, nil, nil, err
			}
			continue
		}
		return resp.StatusCode, resp.Header, body, nil
	}
}

func (c *ZoneACMEClient) transientDelay(attempt int) time.Duration {
	d := c.transientBaseBackoff
	for range attempt {
		d *= 2
		if d > 8*time.Second {
			d = 8 * time.Second
			break
		}
	}
	// Add up to 25% random jitter.
	var b [4]byte
	if _, err := rand.Read(b[:]); err == nil && d >= 4 {
		jitterRange := int64(d / 4)
		if jitterRange > 0 {
			d += time.Duration(int64(binary.BigEndian.Uint32(b[:])) % jitterRange)
		}
	}
	return d
}

// postSigned sends a multi-algorithm JWS-authenticated ACME request, automatically retrying
// urn:ietf:params:acme:error:badNonce up to maxNonceRetries (3) times and transient 502/504
// gateway errors while preserving response bodies on all 4xx responses.
func (c *ZoneACMEClient) postSigned(
	ctx context.Context,
	newNonceURL, targetURL string,
	key *AsymmetricKey,
	kid string,
	payload []byte,
	accept string,
) (acmeResponse, error) {
	if err := c.validateSameOriginURL(targetURL); err != nil {
		return acmeResponse{}, fmt.Errorf("cert: invalid ACME target URL: %w", err)
	}
	if accept == "" {
		accept = "application/json"
	}

	var lastErr error
	for attempt := 0; attempt <= maxNonceRetries; attempt++ {
		nonce := c.popNonce()
		if nonce == "" {
			var err error
			nonce, err = c.FetchNonce(ctx, newNonceURL)
			if err != nil {
				return acmeResponse{}, err
			}
		}

		jwsPayload, err := SignJWS(key, kid, nonce, targetURL, payload)
		if err != nil {
			return acmeResponse{}, err
		}

		statusCode, hdr, body, err := c.doWithTransientRetry(ctx, c.httpClient, func() (*http.Request, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(jwsPayload))
			if err != nil {
				return nil, fmt.Errorf("cert: build ACME request: %w", err)
			}
			req.Header.Set("Content-Type", "application/jose+json")
			req.Header.Set("Accept", accept)
			req.Header.Set("User-Agent", c.userAgent)
			return req, nil
		})
		if err != nil {
			return acmeResponse{}, fmt.Errorf("cert: ACME POST failed: %w", err)
		}

		// Record Replay-Nonce from every response, including 4xx errors (RFC 8555 §6.5).
		c.pushNonce(hdr.Get("Replay-Nonce"))

		if statusCode == http.StatusBadRequest {
			prob := c.parseProblem(statusCode, hdr, body)
			if prob.Type == acmeErrorBadNonce {
				lastErr = prob
				if attempt < maxNonceRetries {
					continue
				}
				c.clearNonces()
				return acmeResponse{}, lastErr
			}
			return acmeResponse{}, prob
		}

		return acmeResponse{
			statusCode: statusCode,
			header:     hdr,
			body:       body,
		}, nil
	}
	return acmeResponse{}, lastErr
}

// RegisterAccount creates or retrieves an ACME account. Whenever EABKID and EABHMACKey are
// configured, EAB HS256 is ALWAYS attached even when dir.Meta.ExternalAccountRequired is false
// (required for SSL.com compatibility, specs/025 §5). Does not depend on account.orders.
func (c *ZoneACMEClient) RegisterAccount(ctx context.Context, dir ACMEDirectory, req RegisterAccountRequest) (ACMEAccountResult, error) {
	if req.AccountKey == nil {
		return ACMEAccountResult{}, ErrInvalidKey
	}
	type newAccountPayload struct {
		TermsOfServiceAgreed   bool            `json:"termsOfServiceAgreed,omitempty"`
		Contact                []string        `json:"contact,omitempty"`
		OnlyReturnExisting     bool            `json:"onlyReturnExisting,omitempty"`
		ExternalAccountBinding json.RawMessage `json:"externalAccountBinding,omitempty"`
	}
	p := newAccountPayload{
		TermsOfServiceAgreed: req.TermsOfServiceAgreed,
		OnlyReturnExisting:   req.OnlyReturnExisting,
	}
	if email := strings.TrimSpace(req.Email); email != "" {
		if strings.HasPrefix(strings.ToLower(email), "mailto:") {
			p.Contact = []string{email}
		} else {
			p.Contact = []string{"mailto:" + email}
		}
	}
	if req.EABKID != "" && req.EABHMACKey != "" && !req.OnlyReturnExisting {
		eabJWS, err := SignJWSEABFromEncoded(req.EABKID, req.EABHMACKey, req.AccountKey, dir.NewAccount)
		if err != nil {
			return ACMEAccountResult{}, fmt.Errorf("cert: sign ACME EAB: %w", err)
		}
		p.ExternalAccountBinding = json.RawMessage(eabJWS)
	}

	payload, err := json.Marshal(p)
	if err != nil {
		return ACMEAccountResult{}, err
	}
	resp, err := c.postSigned(ctx, dir.NewNonce, dir.NewAccount, req.AccountKey, "", payload, "application/json")
	if err != nil {
		return ACMEAccountResult{}, fmt.Errorf("cert: register ACME account: %w", err)
	}
	if resp.statusCode != http.StatusOK && resp.statusCode != http.StatusCreated {
		return ACMEAccountResult{}, c.parseProblem(resp.statusCode, resp.header, resp.body)
	}
	loc := strings.TrimSpace(resp.header.Get("Location"))
	if err := c.validateSameOriginURL(loc); err != nil {
		return ACMEAccountResult{}, fmt.Errorf("cert: invalid ACME account Location: %w", err)
	}
	var acct struct {
		Status  string   `json:"status"`
		Contact []string `json:"contact"`
	}
	_ = json.Unmarshal(resp.body, &acct)
	return ACMEAccountResult{
		AccountURL: loc,
		Status:     acct.Status,
		Contact:    acct.Contact,
	}, nil
}

// KeyChange rotates the ACME account key (RFC 8555 §7.3.5) for any supported JWS key algorithm
// (including classical <-> ML-DSA migration). Returns ErrACMEKeyChangeNotSupported on HTTP 501
// without retrying (step-ca Issues #2900/#2906).
func (c *ZoneACMEClient) KeyChange(ctx context.Context, dir ACMEDirectory, oldKey, newKey *AsymmetricKey, accountURL string) error {
	if dir.KeyChange == "" {
		return ErrACMEKeyChangeNotSupported
	}
	if err := c.validateSameOriginURL(dir.KeyChange); err != nil {
		return fmt.Errorf("cert: invalid ACME keyChange URL: %w", err)
	}
	if oldKey == nil || newKey == nil || accountURL == "" {
		return errors.New("cert: keyChange requires account URL and both old and new keys")
	}
	oldJWK, err := MarshalPublicJWK(oldKey)
	if err != nil {
		return fmt.Errorf("cert: marshal old account JWK: %w", err)
	}
	innerObj := struct {
		Account string          `json:"account"`
		OldKey  json.RawMessage `json:"oldKey"`
	}{
		Account: accountURL,
		OldKey:  json.RawMessage(oldJWK),
	}
	innerPayload, err := json.Marshal(innerObj)
	if err != nil {
		return fmt.Errorf("cert: marshal keyChange payload: %w", err)
	}
	// RFC 8555 §7.3.5: inner JWS carries newKey JWK, url=keyChange, and NO nonce.
	innerJWS, err := SignJWS(newKey, "", "", dir.KeyChange, innerPayload)
	if err != nil {
		return fmt.Errorf("cert: sign inner keyChange JWS: %w", err)
	}
	resp, err := c.postSigned(ctx, dir.NewNonce, dir.KeyChange, oldKey, accountURL, innerJWS, "application/json")
	if err != nil {
		return fmt.Errorf("cert: ACME keyChange failed: %w", err)
	}
	if resp.statusCode == http.StatusNotImplemented {
		prob := c.parseProblem(resp.statusCode, resp.header, resp.body)
		return fmt.Errorf("%w: %w", ErrACMEKeyChangeNotSupported, prob)
	}
	if resp.statusCode != http.StatusOK {
		return c.parseProblem(resp.statusCode, resp.header, resp.body)
	}
	return nil
}

// CreateOrder submits a new ACME order with optional ACME Profile (draft-ietf-acme-profiles)
// and ARI replaces (RFC 9773). Never serializes zero-value notBefore/notAfter timestamps.
// If replaces is rejected with HTTP 401 or urn:ietf:params:acme:error:alreadyReplaced,
// CreateOrder automatically retries once cleanly without replaces (specs/025 §4, §5).
func (c *ZoneACMEClient) CreateOrder(
	ctx context.Context,
	dir ACMEDirectory,
	accountKey *AsymmetricKey,
	accountURL string,
	req NewOrderRequest,
) (string, ACMEOrder, time.Duration, error) {
	if len(req.Identifiers) == 0 {
		return "", ACMEOrder{}, 0, errors.New("cert: ACME order requires at least one identifier")
	}

	orderURL, order, retryAfter, err := c.createOrderOnce(ctx, dir, accountKey, accountURL, req)
	if err != nil && req.Replaces != "" && shouldFallbackWithoutReplaces(err) {
		fallbackReq := req
		fallbackReq.Replaces = ""
		return c.createOrderOnce(ctx, dir, accountKey, accountURL, fallbackReq)
	}
	return orderURL, order, retryAfter, err
}

func shouldFallbackWithoutReplaces(err error) bool {
	if errors.Is(err, ErrACMEAlreadyReplaced) {
		return true
	}
	if errors.Is(err, ErrACMERateLimited) {
		return false
	}
	var prob *ACMEProblemError
	if !errors.As(err, &prob) {
		return false
	}
	if prob.Status == http.StatusTooManyRequests || prob.Status >= 500 {
		return false
	}
	if prob.Status == http.StatusUnauthorized || prob.Status == http.StatusConflict {
		return true
	}
	if prob.Status == http.StatusBadRequest {
		low := strings.ToLower(prob.Detail + " " + prob.RawBody)
		return strings.Contains(low, "already replaced") || strings.Contains(low, "replaces")
	}
	return false
}

func (c *ZoneACMEClient) createOrderOnce(
	ctx context.Context,
	dir ACMEDirectory,
	accountKey *AsymmetricKey,
	accountURL string,
	req NewOrderRequest,
) (string, ACMEOrder, time.Duration, error) {
	type orderPayload struct {
		Identifiers []ACMEIdentifier `json:"identifiers"`
		NotBefore   *time.Time       `json:"notBefore,omitempty"`
		NotAfter    *time.Time       `json:"notAfter,omitempty"`
		Profile     string           `json:"profile,omitempty"`
		Replaces    string           `json:"replaces,omitempty"`
	}
	ids := make([]ACMEIdentifier, 0, len(req.Identifiers))
	for _, d := range req.Identifiers {
		ids = append(ids, ACMEIdentifier{Type: "dns", Value: d})
	}
	p := orderPayload{
		Identifiers: ids,
		Profile:     strings.TrimSpace(req.Profile),
		Replaces:    strings.TrimSpace(req.Replaces),
	}
	if req.NotBefore != nil && !req.NotBefore.IsZero() {
		nb := req.NotBefore.UTC()
		p.NotBefore = &nb
	}
	if req.NotAfter != nil && !req.NotAfter.IsZero() {
		na := req.NotAfter.UTC()
		p.NotAfter = &na
	}

	payload, err := json.Marshal(p)
	if err != nil {
		return "", ACMEOrder{}, 0, err
	}
	resp, err := c.postSigned(ctx, dir.NewNonce, dir.NewOrder, accountKey, accountURL, payload, "application/json")
	if err != nil {
		return "", ACMEOrder{}, 0, fmt.Errorf("cert: create ACME order: %w", err)
	}
	retryAfter := c.parseRetryAfterFull(resp.header.Get("Retry-After"))
	if resp.statusCode != http.StatusCreated && resp.statusCode != http.StatusOK {
		return "", ACMEOrder{}, retryAfter, c.parseProblem(resp.statusCode, resp.header, resp.body)
	}
	loc := strings.TrimSpace(resp.header.Get("Location"))
	if err := c.validateSameOriginURL(loc); err != nil {
		return "", ACMEOrder{}, retryAfter, fmt.Errorf("cert: invalid ACME order Location: %w", err)
	}
	var order ACMEOrder
	if err := json.Unmarshal(resp.body, &order); err != nil {
		return "", ACMEOrder{}, retryAfter, fmt.Errorf("cert: decode ACME order: %w", err)
	}
	return loc, order, retryAfter, nil
}

// GetAuthorization fetches an authorization object via POST-as-GET and returns any Retry-After header.
func (c *ZoneACMEClient) GetAuthorization(
	ctx context.Context,
	dir ACMEDirectory,
	accountKey *AsymmetricKey,
	accountURL, authzURL string,
) (ACMEAuthorization, time.Duration, error) {
	resp, err := c.postSigned(ctx, dir.NewNonce, authzURL, accountKey, accountURL, nil, "application/json")
	if err != nil {
		return ACMEAuthorization{}, 0, fmt.Errorf("cert: fetch authorization: %w", err)
	}
	retryAfter := c.parseRetryAfterFull(resp.header.Get("Retry-After"))
	if resp.statusCode != http.StatusOK {
		return ACMEAuthorization{}, retryAfter, c.parseProblem(resp.statusCode, resp.header, resp.body)
	}
	var authz ACMEAuthorization
	if err := json.Unmarshal(resp.body, &authz); err != nil {
		return ACMEAuthorization{}, retryAfter, fmt.Errorf("cert: decode authorization: %w", err)
	}
	return authz, retryAfter, nil
}

// RespondChallenge notifies the ACME CA that a challenge is ready for validation (RFC 8555 §7.5.1).
// Never retries a failed challenge (GTS divergence: caller creates a fresh order on the next attempt).
func (c *ZoneACMEClient) RespondChallenge(
	ctx context.Context,
	dir ACMEDirectory,
	accountKey *AsymmetricKey,
	accountURL, chalURL string,
) (ACMEChallenge, time.Duration, error) {
	resp, err := c.postSigned(ctx, dir.NewNonce, chalURL, accountKey, accountURL, []byte("{}"), "application/json")
	if err != nil {
		return ACMEChallenge{}, 0, fmt.Errorf("cert: respond to challenge: %w", err)
	}
	retryAfter := c.parseRetryAfterFull(resp.header.Get("Retry-After"))
	if resp.statusCode != http.StatusOK && resp.statusCode != http.StatusAccepted {
		return ACMEChallenge{}, retryAfter, c.parseProblem(resp.statusCode, resp.header, resp.body)
	}
	var chal ACMEChallenge
	_ = json.Unmarshal(resp.body, &chal)
	return chal, retryAfter, nil
}

// FinalizeOrder submits the DER-encoded PKCS#10 CSR to an order's finalize endpoint.
func (c *ZoneACMEClient) FinalizeOrder(
	ctx context.Context,
	dir ACMEDirectory,
	accountKey *AsymmetricKey,
	accountURL, finalizeURL string,
	csrDER []byte,
) (ACMEOrder, time.Duration, error) {
	payload, err := json.Marshal(struct {
		CSR string `json:"csr"`
	}{
		CSR: base64.RawURLEncoding.EncodeToString(csrDER),
	})
	if err != nil {
		return ACMEOrder{}, 0, err
	}
	resp, err := c.postSigned(ctx, dir.NewNonce, finalizeURL, accountKey, accountURL, payload, "application/json")
	if err != nil {
		return ACMEOrder{}, 0, fmt.Errorf("cert: finalize ACME order: %w", err)
	}
	retryAfter := c.parseRetryAfterFull(resp.header.Get("Retry-After"))
	if resp.statusCode != http.StatusOK && resp.statusCode != http.StatusCreated {
		return ACMEOrder{}, retryAfter, c.parseProblem(resp.statusCode, resp.header, resp.body)
	}
	var order ACMEOrder
	if err := json.Unmarshal(resp.body, &order); err != nil {
		return ACMEOrder{}, retryAfter, fmt.Errorf("cert: decode finalized order: %w", err)
	}
	return order, retryAfter, nil
}

// GetOrder fetches the current state of an ACME order via POST-as-GET and returns any Retry-After header.
func (c *ZoneACMEClient) GetOrder(
	ctx context.Context,
	dir ACMEDirectory,
	accountKey *AsymmetricKey,
	accountURL, orderURL string,
) (ACMEOrder, time.Duration, error) {
	resp, err := c.postSigned(ctx, dir.NewNonce, orderURL, accountKey, accountURL, nil, "application/json")
	if err != nil {
		return ACMEOrder{}, 0, fmt.Errorf("cert: fetch ACME order: %w", err)
	}
	retryAfter := c.parseRetryAfterFull(resp.header.Get("Retry-After"))
	if resp.statusCode != http.StatusOK {
		return ACMEOrder{}, retryAfter, c.parseProblem(resp.statusCode, resp.header, resp.body)
	}
	var order ACMEOrder
	if err := json.Unmarshal(resp.body, &order); err != nil {
		return ACMEOrder{}, retryAfter, fmt.Errorf("cert: decode ACME order: %w", err)
	}
	return order, retryAfter, nil
}

// DownloadCertificate downloads the PEM certificate chain from certURL. When preferredChain
// is non-empty and the default chain does not match it, inspects Link: <url>; rel="alternate"
// headers (validating each URL against the directory origin) and returns the first alternate
// chain whose issuer/root matches preferredChain, falling back to the default chain if none match.
func (c *ZoneACMEClient) DownloadCertificate(
	ctx context.Context,
	dir ACMEDirectory,
	accountKey *AsymmetricKey,
	accountURL, certURL, preferredChain string,
) ([]byte, error) {
	resp, err := c.postSigned(ctx, dir.NewNonce, certURL, accountKey, accountURL, nil, "application/pem-certificate-chain")
	if err != nil {
		return nil, fmt.Errorf("cert: download certificate: %w", err)
	}
	if resp.statusCode != http.StatusOK {
		return nil, c.parseProblem(resp.statusCode, resp.header, resp.body)
	}
	defaultChain := resp.body
	preferred := strings.TrimSpace(preferredChain)
	if preferred == "" || chainMatchesPreferred(defaultChain, preferred) {
		return defaultChain, nil
	}

	alternates := parseAlternateLinkURLs(resp.header.Values("Link"))
	for i, altURL := range alternates {
		if i >= maxACMEAlternateChains {
			break
		}
		if err := c.validateSameOriginURL(altURL); err != nil {
			continue
		}
		altResp, err := c.postSigned(ctx, dir.NewNonce, altURL, accountKey, accountURL, nil, "application/pem-certificate-chain")
		if err != nil || altResp.statusCode != http.StatusOK {
			continue
		}
		if chainMatchesPreferred(altResp.body, preferred) {
			return altResp.body, nil
		}
	}
	return defaultChain, nil
}

// FetchRenewalInfo performs an unauthenticated best-effort RFC 9773 ARI GET request to
// <dir.RenewalInfo>/<certID>. Allows a distinct HTTPS origin announced by the trusted
// directory under anti-SSRF protection. Strictly best-effort: HTTP 401/403/404/405/5xx or
// malformed responses return (nil, retryAfter, nil) so issuance/renewal is never blocked.
func (c *ZoneACMEClient) FetchRenewalInfo(ctx context.Context, dir ACMEDirectory, ariCertID string) (*ARIInfo, time.Duration, error) {
	info, retryAfter := c.fetchRenewalInfoBestEffort(ctx, dir, ariCertID)
	return info, retryAfter, nil
}

func isValidARICertID(certID string) bool {
	if certID == "" || strings.Contains(certID, "..") || strings.ContainsAny(certID, "/\\?# \t\r\n") {
		return false
	}
	if certID[0] == '.' || certID[len(certID)-1] == '.' {
		return false
	}
	for i := range len(certID) {
		ch := certID[i]
		isAlpha := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
		isDigit := ch >= '0' && ch <= '9'
		if !isAlpha && !isDigit && ch != '-' && ch != '_' && ch != '.' {
			return false
		}
	}
	return true
}

func (c *ZoneACMEClient) fetchRenewalInfoBestEffort(ctx context.Context, dir ACMEDirectory, ariCertID string) (*ARIInfo, time.Duration) {
	base := strings.TrimSpace(dir.RenewalInfo)
	certID := strings.TrimSpace(ariCertID)
	if base == "" || !isValidARICertID(certID) {
		return nil, 0
	}
	targetURL := strings.TrimRight(base, "/") + "/" + certID
	if err := c.validateARIURL(targetURL); err != nil {
		return nil, 0
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, 0
	}
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("Accept", "application/json")

	resp, err := c.ariHTTPClient.Do(req)
	if err != nil {
		return nil, 0
	}
	body, readErr := readLimitedBody(resp.Body)
	_ = resp.Body.Close()
	retryAfter := c.parseRetryAfterFull(resp.Header.Get("Retry-After"))
	if readErr != nil || resp.StatusCode != http.StatusOK {
		// Best-effort non-fatal on 401/403/404/5xx (e.g. SSL.com AWS API Gateway 403).
		return nil, retryAfter
	}
	var info ARIInfo
	if err := json.Unmarshal(body, &info); err != nil {
		return nil, retryAfter
	}
	if info.SuggestedWindow.Start.IsZero() || info.SuggestedWindow.End.IsZero() {
		return nil, retryAfter
	}
	info.SuggestedWindow.Start = info.SuggestedWindow.Start.UTC()
	info.SuggestedWindow.End = info.SuggestedWindow.End.UTC()
	return &info, retryAfter
}

// RevokeCert revokes a certificate via RFC 8555 §7.6 with an RFC 5280 reason code.
// Signs first with the ACME account key (kid=accountURL); if that fails and certPrivKey is
// provided and supports JWS, falls back automatically to signing with the leaf certificate's
// private key (embedded JWK) for SSL.com compatibility. Treats alreadyRevoked as success.
func (c *ZoneACMEClient) RevokeCert(
	ctx context.Context,
	dir ACMEDirectory,
	accountKey *AsymmetricKey,
	accountURL string,
	certDER []byte,
	certPrivKey *AsymmetricKey,
	reason RevocationReason,
) error {
	if dir.RevokeCert == "" {
		return errors.New("cert: ACME directory does not advertise a revokeCert endpoint")
	}
	if len(certDER) == 0 {
		return errors.New("cert: certificate DER is empty")
	}
	_, reasonCode, err := ParseRevocationReason(string(reason))
	if err != nil {
		return err
	}
	payloadObj := struct {
		Certificate string `json:"certificate"`
		Reason      int    `json:"reason"`
	}{
		Certificate: base64.RawURLEncoding.EncodeToString(certDER),
		Reason:      reasonCode,
	}
	payload, err := json.Marshal(payloadObj)
	if err != nil {
		return err
	}

	var firstErr error
	if accountKey != nil && accountURL != "" {
		resp, err := c.postSigned(ctx, dir.NewNonce, dir.RevokeCert, accountKey, accountURL, payload, "application/json")
		if err == nil && resp.statusCode == http.StatusOK {
			return nil
		}
		if err != nil {
			firstErr = err
		} else {
			firstErr = c.parseProblem(resp.statusCode, resp.header, resp.body)
		}
		if isAlreadyRevokedError(firstErr) {
			return nil
		}
	}

	// Fallback: sign revokeCert using the leaf certificate's private key (embedded JWK)
	// when no account key was supplied or when the CA rejected account authorization
	// (401/403/unauthorized, e.g. SSL.com compatibility; never on 429/5xx/network errors).
	if certPrivKey != nil && (firstErr == nil || shouldFallbackRevokeToLeafKey(firstErr)) {
		if _, jwsErr := JWSAlgorithmForKey(certPrivKey); jwsErr == nil {
			resp, err := c.postSigned(ctx, dir.NewNonce, dir.RevokeCert, certPrivKey, "", payload, "application/json")
			if err == nil && resp.statusCode == http.StatusOK {
				return nil
			}
			var secondErr error
			if err != nil {
				secondErr = err
			} else {
				secondErr = c.parseProblem(resp.statusCode, resp.header, resp.body)
			}
			if isAlreadyRevokedError(secondErr) {
				return nil
			}
			if firstErr != nil {
				return fmt.Errorf("cert: revoke certificate failed with account key (%w) and leaf key (%w)", firstErr, secondErr)
			}
			return fmt.Errorf("cert: revoke certificate: %w", secondErr)
		}
	}
	if firstErr != nil {
		return fmt.Errorf("cert: revoke certificate: %w", firstErr)
	}
	return errors.New("cert: revoke certificate requires account key or JWS-capable leaf key")
}

func shouldFallbackRevokeToLeafKey(err error) bool {
	var prob *ACMEProblemError
	if !errors.As(err, &prob) {
		return false
	}
	return prob.Status == http.StatusUnauthorized ||
		prob.Status == http.StatusForbidden ||
		prob.Type == "urn:ietf:params:acme:error:unauthorized"
}

func isAlreadyRevokedError(err error) bool {
	var prob *ACMEProblemError
	return errors.As(err, &prob) && prob.Type == acmeErrorAlreadyRevoked
}

// ComputeDNS01Record computes the FQDN and TXT value for a standard dns-01 challenge (RFC 8555 §8.4).
func ComputeDNS01Record(domain, token, thumbprint string) (fqdn, txtValue string) {
	base := normalizeChallengeBaseDomain(domain)
	digest := sha256.Sum256([]byte(token + "." + thumbprint))
	return "_acme-challenge." + base + ".", base64.RawURLEncoding.EncodeToString(digest[:])
}

// ComputeDNSAccount01Record computes the FQDN and TXT value for a dns-account-01 challenge
// (draft-ietf-acme-dns-account-challenge / Google Trust Services / EJBCA 9.3+):
// _<base32(SHA-256(accountURL)[:10])>._acme-challenge.<domain>.
func ComputeDNSAccount01Record(domain, token, thumbprint, accountURL string) (fqdn, txtValue string) {
	base := normalizeChallengeBaseDomain(domain)
	accHash := sha256.Sum256([]byte(accountURL))
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	labelHash := strings.ToLower(enc.EncodeToString(accHash[:10]))
	digest := sha256.Sum256([]byte(token + "." + thumbprint))
	return "_" + labelHash + "._acme-challenge." + base + ".", base64.RawURLEncoding.EncodeToString(digest[:])
}

// ComputeDNSPersist01Record computes the FQDN and TXT value for a dns-persist-01 challenge
// (Google Trust Services / Actalis): _validation-persist.<domain> with "issuer; accounturi=..."
// (appending "; policy=wildcard" when wildcard is true).
func ComputeDNSPersist01Record(domain, issuer, accountURL string, wildcard bool) (fqdn, txtValue string) {
	base := normalizeChallengeBaseDomain(domain)
	iss := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(issuer), "."))
	val := fmt.Sprintf("%s; accounturi=%s", iss, strings.TrimSpace(accountURL))
	if wildcard {
		val += "; policy=wildcard"
	}
	return "_validation-persist." + base + ".", val
}

func normalizeChallengeBaseDomain(domain string) string {
	d := strings.ToLower(strings.TrimSpace(domain))
	d = strings.TrimSuffix(d, ".")
	d = strings.TrimPrefix(d, "*.")
	return d
}

// ComputeARICertID computes the RFC 9773 §4.1 ARI CertID (<base64url(AKI)>.<base64url(DERSerial)>)
// from a DER-encoded X.509 certificate. Returns ("", nil) if the certificate has no
// AuthorityKeyIdentifier keyIdentifier extension.
func ComputeARICertID(certDER []byte) (string, error) {
	if len(certDER) == 0 {
		return "", errors.New("cert: empty certificate DER")
	}
	var rawCert struct {
		TBS struct {
			Version      int `asn1:"optional,explicit,default:0,tag:0"`
			SerialNumber asn1.RawValue
			Signature    asn1.RawValue
			Issuer       asn1.RawValue
			Validity     asn1.RawValue
			Subject      asn1.RawValue
			PublicKey    asn1.RawValue
			IssuerUID    asn1.BitString `asn1:"optional,tag:1"`
			SubjectUID   asn1.BitString `asn1:"optional,tag:2"`
			Extensions   []struct {
				ID       asn1.ObjectIdentifier
				Critical bool `asn1:"optional"`
				Value    []byte
			} `asn1:"optional,explicit,tag:3"`
		}
		SignatureAlgorithm asn1.RawValue
		SignatureValue     asn1.BitString
	}
	rest, err := asn1.Unmarshal(certDER, &rawCert)
	if err != nil || len(rest) != 0 {
		return "", errors.New("cert: malformed X.509 certificate DER")
	}
	if rawCert.TBS.SerialNumber.Class != asn1.ClassUniversal || rawCert.TBS.SerialNumber.Tag != asn1.TagInteger || len(rawCert.TBS.SerialNumber.Bytes) == 0 {
		return "", errors.New("cert: missing certificate serial number")
	}

	oidAKI := asn1.ObjectIdentifier{2, 5, 29, 35}
	var aki []byte
	for _, ext := range rawCert.TBS.Extensions {
		if !ext.ID.Equal(oidAKI) {
			continue
		}
		var akiSeq struct {
			KeyID []byte `asn1:"optional,tag:0"`
		}
		if _, err := asn1.Unmarshal(ext.Value, &akiSeq); err == nil && len(akiSeq.KeyID) > 0 {
			aki = akiSeq.KeyID
			break
		}
	}
	if len(aki) == 0 {
		return "", nil
	}
	return base64.RawURLEncoding.EncodeToString(aki) + "." + base64.RawURLEncoding.EncodeToString(rawCert.TBS.SerialNumber.Bytes), nil
}

func (c *ZoneACMEClient) parseProblem(statusCode int, hdr http.Header, body []byte) *ACMEProblemError {
	retryAfter := c.parseRetryAfterFull(hdr.Get("Retry-After"))
	rawText := strings.TrimSpace(string(body))

	var prob ACMEProblemError
	if err := json.Unmarshal(body, &prob); err == nil && (prob.Type != "" || prob.Detail != "" || len(prob.Subproblems) > 0) {
		if prob.Status == 0 {
			prob.Status = statusCode
		}
		prob.RetryAfter = retryAfter
		// Always preserve full body on HTTP 429 (e.g. Let's Encrypt JWT unpause links).
		if statusCode == http.StatusTooManyRequests || prob.Detail == "" {
			prob.RawBody = rawText
		}
		return &prob
	}

	// Non-JSON error body (e.g. Nginx HTML 502/504 or plain text 429).
	detail := http.StatusText(statusCode)
	if statusCode == http.StatusTooManyRequests && rawText != "" {
		detail = rawText
	}
	return &ACMEProblemError{
		Status:     statusCode,
		Detail:     detail,
		RetryAfter: retryAfter,
		RawBody:    rawText,
	}
}

// parseRetryAfterFull parses an RFC 7231 Retry-After header (delta-seconds or HTTP-date)
// without clamping to a short poll wait so callers can distinguish short inline waits from
// long deferred waits (specs/025 §4, §5).
func (c *ZoneACMEClient) parseRetryAfterFull(val string) time.Duration {
	val = strings.TrimSpace(val)
	if val == "" {
		return 0
	}
	if secs, err := strconv.ParseInt(val, 10, 64); err == nil {
		if secs <= 0 {
			return 0
		}
		const maxSecs = int64(365 * 24 * time.Hour / time.Second)
		if secs > maxSecs {
			secs = maxSecs
		}
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(val); err == nil {
		d := t.Sub(c.now())
		if d <= 0 {
			return 0
		}
		return d
	}
	return 0
}

// parseAlternateLinkURLs extracts URLs from RFC 8288 Link headers with rel="alternate",
// properly respecting commas and semicolons inside <...> target URIs and quoted parameter values.
func parseAlternateLinkURLs(headers []string) []string {
	var out []string
	for _, hdr := range headers {
		for _, part := range splitLinkHeaderEntries(hdr) {
			part = strings.TrimSpace(part)
			if !strings.HasPrefix(part, "<") {
				continue
			}
			end := strings.IndexByte(part, '>')
			if end <= 1 {
				continue
			}
			linkURL := strings.TrimSpace(part[1:end])
			params := part[end+1:]
			isAlt := false
			for _, p := range splitQuoted(params, ';') {
				k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
				if !ok {
					continue
				}
				if strings.EqualFold(strings.TrimSpace(k), "rel") {
					v = unquoteLinkParam(strings.TrimSpace(v))
					for _, token := range strings.Fields(v) {
						if strings.EqualFold(token, "alternate") {
							isAlt = true
							break
						}
					}
				}
			}
			if isAlt && linkURL != "" {
				out = append(out, linkURL)
			}
		}
	}
	return out
}

func splitLinkHeaderEntries(s string) []string {
	var parts []string
	start := 0
	inAngle := false
	inQuote := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inQuote {
			switch c {
			case '\\':
				escaped = true
			case '"':
				inQuote = false
			}
			continue
		}
		if inAngle {
			if c == '>' {
				inAngle = false
			}
			continue
		}
		switch c {
		case '<':
			inAngle = true
		case '"':
			inQuote = true
		case ',':
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	parts = append(parts, s[start:])
	return parts
}

func splitQuoted(s string, sep byte) []string {
	var parts []string
	start := 0
	inQuote := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inQuote {
			switch c {
			case '\\':
				escaped = true
			case '"':
				inQuote = false
			}
			continue
		}
		switch c {
		case '"':
			inQuote = true
		case sep:
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	parts = append(parts, s[start:])
	return parts
}

func unquoteLinkParam(v string) string {
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		v = v[1 : len(v)-1]
		var b strings.Builder
		b.Grow(len(v))
		for i := 0; i < len(v); i++ {
			if v[i] == '\\' && i+1 < len(v) {
				i++
			}
			b.WriteByte(v[i])
		}
		return b.String()
	}
	return v
}

// chainMatchesPreferred reports whether the issuer/intermediate/root certificates in pemChain
// match preferred by case-insensitive CommonName or Subject/Issuer substring match.
// The leaf certificate's own Subject (certs[0]) is never matched against preferred so a leaf CN
// cannot spoof a preferred chain match.
func chainMatchesPreferred(pemChain []byte, preferred string) bool {
	needle := strings.ToLower(strings.TrimSpace(preferred))
	if needle == "" {
		return true
	}
	var certs []*x509.Certificate
	rest := pemChain
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return false
	}
	matchName := func(cn, full string) bool {
		return strings.EqualFold(cn, needle) ||
			strings.Contains(strings.ToLower(cn), needle) ||
			strings.Contains(strings.ToLower(full), needle)
	}
	if len(certs) == 1 {
		// Leaf-only bundle: inspect only its Issuer (never Subject).
		return matchName(certs[0].Issuer.CommonName, certs[0].Issuer.String())
	}
	for _, cert := range certs[1:] {
		if matchName(cert.Issuer.CommonName, cert.Issuer.String()) ||
			matchName(cert.Subject.CommonName, cert.Subject.String()) {
			return true
		}
	}
	return false
}
