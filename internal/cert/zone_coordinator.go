package cert

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
	usync "github.com/patrickbrandao/udns-server/internal/sync"
)

// Coordinator sentinel errors.
var (
	ErrNoQuorum             = errors.New("cert: cluster quorum not met for certificate issuance")
	ErrNotElected           = errors.New("cert: this server is not elected for this certificate")
	ErrZoneCertDisabled     = errors.New("cert: zone certificate is disabled or not in ACME mode")
	ErrRecordDeleted        = errors.New("cert: target DNS record no longer exists in default view")
	ErrCAABlocked           = errors.New("cert: local CAA records block certificate issuance")
	ErrDelegationNotReady   = errors.New("cert: zone delegation not ready yet")
	ErrChallengeFailed      = errors.New("cert: ACME DNS challenge validation failed")
	ErrACMEProfileNotActive = errors.New("cert: ACME profile does not have accept_terms enabled")
)

const (
	defaultCoordCheckInterval      = 5 * time.Minute
	defaultCoordReplicationTimeout = 15 * time.Second
	defaultCoordTXTPropagateWait   = 2 * time.Second
	defaultCoordTXTPropagateTries  = 5
	defaultCoordPollInterval       = 2 * time.Second
	defaultCoordMaxPollAttempts    = 30
	defaultChallengeTTL            = uint32(60)
	maxCommitConflictRetries       = 5
	orphanChallengeMarkerPrefix    = "udns-zone-cert-challenge:"
	defaultACMEDirectoryCacheTTL   = 15 * time.Minute
	defaultARIFailureBackoff       = 6 * time.Hour
)

// delegationBackoffSchedule implements specs/025 §4: 30s -> 1m -> 5m -> 15m -> 1h (capped at 6h).
var delegationBackoffSchedule = []time.Duration{
	30 * time.Second,
	1 * time.Minute,
	5 * time.Minute,
	15 * time.Minute,
	1 * time.Hour,
	2 * time.Hour,
	4 * time.Hour,
	6 * time.Hour,
}

// QuorumProvider supplies live cluster peer, quorum, and replication status to ZoneCertCoordinator.
// *sync.Engine satisfies this interface directly.
type QuorumProvider interface {
	QuorumInfo() usync.QuorumStatus
	SyncedPeerIDs() []store.ServerID
	WaitPeerReplication(ctx context.Context, origin store.ServerID, seq uint64) error
}

type protocolAwareQuorumProvider interface {
	SyncedPeerIDsForProtocol(minProto int) []store.ServerID
	WaitPeerReplicationForVersion(ctx context.Context, origin store.ServerID, seq uint64, ver store.Version) error
}

var (
	_ QuorumProvider              = (*usync.Engine)(nil)
	_ protocolAwareQuorumProvider = (*usync.Engine)(nil)
)

// ElectZoneCertServer deterministically selects the responsible server for (zone, certID)
// using rendezvous hashing SHA-256(zone.Lower() || "\x00" || cert_id || "\x00" || server_id)
// across selfID and all active connected+synced peers. The highest 32-byte digest wins.
func ElectZoneCertServer(zone dns.Name, certID string, selfID store.ServerID, syncedPeerIDs []store.ServerID) store.ServerID {
	candidates := make([]store.ServerID, 0, len(syncedPeerIDs)+1)
	if selfID != 0 {
		candidates = append(candidates, selfID)
	}
	for _, id := range syncedPeerIDs {
		if id != 0 && !slices.Contains(candidates, id) {
			candidates = append(candidates, id)
		}
	}
	if len(candidates) == 0 {
		return selfID
	}

	zNorm := zone.Lower().String()
	var (
		bestID     store.ServerID
		bestDigest [32]byte
		hasBest    bool
	)
	for _, sid := range candidates {
		h := sha256.New()
		h.Write([]byte(zNorm))
		h.Write([]byte{0})
		h.Write([]byte(certID))
		h.Write([]byte{0})
		h.Write([]byte(sid.String()))
		var digest [32]byte
		h.Sum(digest[:0])
		if !hasBest {
			bestID = sid
			bestDigest = digest
			hasBest = true
			continue
		}
		cmp := bytes.Compare(digest[:], bestDigest[:])
		if cmp > 0 || (cmp == 0 && sid > bestID) {
			bestID = sid
			bestDigest = digest
		}
	}
	return bestID
}

// ZoneCertCoordinatorConfig configures ZoneCertCoordinator.
type ZoneCertCoordinatorConfig struct {
	Store                *store.Store
	Service              *ZoneCertService
	Quorum               QuorumProvider
	Config               func() config.ZoneCertificatesConfig
	Logger               *ulog.Logger
	Now                  func() time.Time
	CheckInterval        time.Duration
	ReplicationTimeout   time.Duration
	TXTPropagateWait     time.Duration
	TXTPropagateTries    int
	MaxInlinePollWait    time.Duration
	PollInterval         time.Duration
	MaxPollAttempts      int
	NewACMEClient        func(profileName string, profile config.ZoneCertProfileConfig) (*ZoneACMEClient, error)
	NewDelegationChecker func(cfg config.DelegationCheckConfig) (*dns.DelegationChecker, error)
	// Observability hooks for Prometheus metrics (specs/014, specs/025 §Métricas).
	// OnIssuance results: "success", "delegation_waiting", "caa_blocked", "error".
	OnIssuance func(profile, result string)
	// OnDelegationCheck results: "ok", "not_delegated", "error".
	OnDelegationCheck func(mode, result string)
}

type keyedMutex struct {
	mu   sync.Mutex
	refs int
}

type cachedACMEProfile struct {
	directoryURL string
	caBundleFile string
	client       *ZoneACMEClient
	dir          *ACMEDirectory
	dirFetchedAt time.Time
}

// ZoneCertCoordinator orchestrates multi-master P2P issuance, renewal, revocation,
// account key rollover, pre-flight CAA/delegation checks, and orphan TXT cleanup (specs/025 §§4-6).
type ZoneCertCoordinator struct {
	store              *store.Store
	service            *ZoneCertService
	quorum             QuorumProvider
	configFn           func() config.ZoneCertificatesConfig
	logger             *ulog.Logger
	nowFn              func() time.Time
	checkInterval      time.Duration
	replicationTimeout time.Duration
	txtPropagateWait   time.Duration
	txtPropagateTries  int
	maxInlinePollWait  time.Duration
	pollInterval       time.Duration
	maxPollAttempts    int
	dirCacheTTL        time.Duration
	newACMEClientFn    func(profileName string, profile config.ZoneCertProfileConfig) (*ZoneACMEClient, error)
	newDelegationFn    func(cfg config.DelegationCheckConfig) (*dns.DelegationChecker, error)
	onIssuance         func(profile, result string)
	onDelegationCheck  func(mode, result string)

	locksMu   sync.Mutex
	certLocks map[string]*keyedMutex
	acctLocks map[string]*keyedMutex

	clientCacheMu sync.Mutex
	clientCache   map[string]*cachedACMEProfile
}

// NewZoneCertCoordinator validates cfg and builds a ZoneCertCoordinator.
func NewZoneCertCoordinator(cfg ZoneCertCoordinatorConfig) (*ZoneCertCoordinator, error) {
	if cfg.Store == nil {
		return nil, errors.New("cert: ZoneCertCoordinator requires a non-nil store")
	}
	svc := cfg.Service
	if svc == nil {
		var err error
		svc, err = NewZoneCertService(ZoneCertServiceConfig{
			Store:  cfg.Store,
			Config: cfg.Config,
			Now:    cfg.Now,
		})
		if err != nil {
			return nil, err
		}
	}

	checkInterval := cfg.CheckInterval
	if checkInterval <= 0 {
		checkInterval = defaultCoordCheckInterval
	}
	repTimeout := cfg.ReplicationTimeout
	if repTimeout <= 0 {
		repTimeout = defaultCoordReplicationTimeout
	}
	txtWait := cfg.TXTPropagateWait
	if txtWait <= 0 {
		txtWait = defaultCoordTXTPropagateWait
	}
	txtTries := cfg.TXTPropagateTries
	if txtTries <= 0 {
		txtTries = defaultCoordTXTPropagateTries
	}
	maxInline := cfg.MaxInlinePollWait
	if maxInline <= 0 {
		maxInline = defaultZoneACMEMaxInlinePollWait
	}
	pollInt := cfg.PollInterval
	if pollInt <= 0 {
		pollInt = defaultCoordPollInterval
	}
	maxPoll := cfg.MaxPollAttempts
	if maxPoll <= 0 {
		maxPoll = defaultCoordMaxPollAttempts
	}

	return &ZoneCertCoordinator{
		store:              cfg.Store,
		service:            svc,
		quorum:             cfg.Quorum,
		configFn:           cfg.Config,
		logger:             cfg.Logger,
		nowFn:              cfg.Now,
		checkInterval:      checkInterval,
		replicationTimeout: repTimeout,
		txtPropagateWait:   txtWait,
		txtPropagateTries:  txtTries,
		maxInlinePollWait:  maxInline,
		pollInterval:       pollInt,
		maxPollAttempts:    maxPoll,
		dirCacheTTL:        defaultACMEDirectoryCacheTTL,
		newACMEClientFn:    cfg.NewACMEClient,
		newDelegationFn:    cfg.NewDelegationChecker,
		onIssuance:         cfg.OnIssuance,
		onDelegationCheck:  cfg.OnDelegationCheck,
		certLocks:          make(map[string]*keyedMutex),
		acctLocks:          make(map[string]*keyedMutex),
		clientCache:        make(map[string]*cachedACMEProfile),
	}, nil
}

// Service returns the underlying ZoneCertService used by this coordinator.
func (c *ZoneCertCoordinator) Service() *ZoneCertService { return c.service }

func (c *ZoneCertCoordinator) now() time.Time {
	if c.nowFn != nil {
		return c.nowFn().UTC()
	}
	return time.Now().UTC()
}

func (c *ZoneCertCoordinator) cfg() config.ZoneCertificatesConfig {
	if c.configFn != nil {
		return c.configFn()
	}
	return c.service.cfg()
}

func (c *ZoneCertCoordinator) lockCert(zone dns.Name, certID string) func() {
	key := zone.Lower().String() + "\x00" + certID
	c.locksMu.Lock()
	km, ok := c.certLocks[key]
	if !ok {
		km = &keyedMutex{}
		c.certLocks[key] = km
	}
	km.refs++
	c.locksMu.Unlock()

	km.mu.Lock()
	return func() {
		km.mu.Unlock()
		c.locksMu.Lock()
		km.refs--
		if km.refs == 0 {
			delete(c.certLocks, key)
		}
		c.locksMu.Unlock()
	}
}

func (c *ZoneCertCoordinator) lockAccount(profile string) func() {
	c.locksMu.Lock()
	km, ok := c.acctLocks[profile]
	if !ok {
		km = &keyedMutex{}
		c.acctLocks[profile] = km
	}
	km.refs++
	c.locksMu.Unlock()

	km.mu.Lock()
	return func() {
		km.mu.Unlock()
		c.locksMu.Lock()
		km.refs--
		if km.refs == 0 {
			delete(c.acctLocks, profile)
		}
		c.locksMu.Unlock()
	}
}

func (c *ZoneCertCoordinator) emitIssuanceMetric(profile, result string) {
	if c.onIssuance != nil {
		c.onIssuance(profile, result)
	}
}

func (c *ZoneCertCoordinator) emitDelegationMetric(mode, result string) {
	if c.onDelegationCheck != nil {
		c.onDelegationCheck(mode, result)
	}
}

// ElectionStatus describes whether this server is elected and has quorum for (zone, certID).
type ElectionStatus struct {
	SelfID    store.ServerID
	LeaderID  store.ServerID
	IsElected bool
	HasQuorum bool
	Quorum    usync.QuorumStatus
}

// ElectionStatusFor evaluates rendezvous election and cluster quorum for (zone, certID).
func (c *ZoneCertCoordinator) ElectionStatusFor(zone dns.Name, certID string) ElectionStatus {
	if c.quorum == nil {
		selfID := c.store.ServerID()
		qs := usync.QuorumStatus{
			SelfID:          selfID,
			SelfReady:       true,
			ConnectedSynced: 0,
			TotalServers:    1,
			HasQuorum:       true,
		}
		return ElectionStatus{
			SelfID:    selfID,
			LeaderID:  selfID,
			IsElected: true,
			HasQuorum: true,
			Quorum:    qs,
		}
	}
	qs := c.quorum.QuorumInfo()
	var electionPeers []store.ServerID
	if p, ok := c.quorum.(interface {
		SyncedPeerIDsForProtocol(minProto int) []store.ServerID
	}); ok {
		electionPeers = p.SyncedPeerIDsForProtocol(store.KindMinProtocolVersion(store.KindZoneCertificate))
	} else {
		electionPeers = c.quorum.SyncedPeerIDs()
	}
	leader := ElectZoneCertServer(zone, certID, qs.SelfID, electionPeers)
	return ElectionStatus{
		SelfID:    qs.SelfID,
		LeaderID:  leader,
		IsElected: leader == qs.SelfID,
		HasQuorum: qs.HasQuorum,
		Quorum:    qs,
	}
}

// Run cleans up any orphaned challenge TXTs on startup and periodically reconciles all
// enabled ACME zone/record certificates until ctx is canceled.
func (c *ZoneCertCoordinator) Run(ctx context.Context) {
	if removed, err := c.CleanupOrphanChallenges(ctx); err != nil {
		if c.logger != nil {
			c.logger.Warn("zone certificate orphan challenge cleanup failed", ulog.String("error", err.Error()))
		}
	} else if removed > 0 && c.logger != nil {
		c.logger.Info("cleaned up orphaned zone certificate challenge TXT records", ulog.Int("removed", removed))
	}

	// Immediate first pass on startup.
	if err := c.ReconcileAll(ctx); err != nil && ctx.Err() == nil && c.logger != nil {
		c.logger.Warn("zone certificate reconcile pass failed", ulog.String("error", err.Error()))
	}

	ticker := time.NewTicker(c.checkInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := c.ReconcileAll(ctx); err != nil && ctx.Err() == nil && c.logger != nil {
				c.logger.Warn("zone certificate reconcile pass failed", ulog.String("error", err.Error()))
			}
		}
	}
}

// ReconcileAll iterates over all ZoneCertificate items across live zones and reconciles
// every enabled ACME certificate for which this server is elected.
func (c *ZoneCertCoordinator) ReconcileAll(ctx context.Context) error {
	cfg := c.cfg()
	if !cfg.Enabled {
		return nil
	}
	certs, err := c.store.ListZoneCertificates(ctx, nil)
	if err != nil {
		return err
	}
	var firstErr error
	for _, certRec := range certs {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !certRec.Data.Enabled || certRec.Data.Mode != store.ZoneCertModeACME {
			continue
		}
		if err := c.ReconcileOne(ctx, certRec.Zone, certRec.CertID); err != nil {
			if errors.Is(err, ErrNotElected) || errors.Is(err, ErrNoQuorum) ||
				errors.Is(err, ErrDelegationNotReady) || errors.Is(err, ErrCAABlocked) ||
				errors.Is(err, ErrRecordDeleted) || errors.Is(err, ErrACMEDeferredRetry) {
				continue
			}
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// ReconcileOne evaluates election, quorum, renewal window/ARI, CAA, delegation, and executes
// issuance/renewal when due. Non-elected nodes return ErrNotElected without side effects.
func (c *ZoneCertCoordinator) ReconcileOne(ctx context.Context, zone dns.Name, certID string) error {
	return c.reconcile(ctx, zone.Lower(), certID, false, false)
}

// RenewNow forces an immediate pre-flight check and issuance/renewal for (zone, certID),
// bypassing renewal-window and backoff timers while still enforcing quorum when require_quorum is true.
func (c *ZoneCertCoordinator) RenewNow(ctx context.Context, zone dns.Name, certID string) error {
	return c.reconcile(ctx, zone.Lower(), certID, true, false)
}

// RevokeZoneCertRequest configures ZoneCertCoordinator.Revoke.
type RevokeZoneCertRequest struct {
	Reason  string // RFC 5280 reason: unspecified, keyCompromise, affiliationChanged, superseded, cessationOfOperation
	Reissue bool   // Immediately trigger replacement issuance (forcing key rotation on keyCompromise)
	Actor   EditActor
}

// Revoke revokes the active certificate version via ACME revokeCert (signing with the account
// key and falling back to the leaf private key), marks the certificate version as revoked
// (and marks the key version compromised on keyCompromise), and optionally reissues immediately.
func (c *ZoneCertCoordinator) Revoke(ctx context.Context, zone dns.Name, certID string, req RevokeZoneCertRequest) error {
	zone = zone.Lower()
	if certID == "" {
		certID = store.DefaultZoneCertID
	}
	reason, _, err := ParseRevocationReason(req.Reason)
	if err != nil {
		return err
	}
	if !c.cfg().Enabled {
		return ErrACMEProfileNotActive
	}

	unlock := c.lockCert(zone, certID)
	var unlocked bool
	doUnlock := func() {
		if !unlocked {
			unlocked = true
			unlock()
		}
	}
	defer doUnlock()

	certRec, err := c.store.GetZoneCertificate(ctx, zone, certID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ErrZoneCertNotFound
		}
		return err
	}
	if certRec.Data.Mode != store.ZoneCertModeACME {
		return ErrZoneCertDisabled
	}
	if certRec.Data.CurrentVersion == 0 {
		return ErrZoneCertVersionNotFound
	}
	verRec, err := c.store.GetZoneCertificateVersion(ctx, zone, certID, certRec.Data.CurrentVersion)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ErrZoneCertVersionNotFound
		}
		return err
	}
	if verRec.Data.Mode != "" && verRec.Data.Mode != store.ZoneCertModeACME {
		return ErrZoneCertDisabled
	}

	block, _ := pem.Decode([]byte(verRec.Data.CertPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return ErrInvalidCertChain
	}

	profileName := verRec.Data.Profile
	if profileName == "" {
		profileName = certRec.Data.Profile
	}
	profileName, profileCfg, ok := c.service.resolveProfile(profileName)
	if !ok {
		return fmt.Errorf("%w: %q", ErrInvalidProfile, profileName)
	}
	if !profileCfg.AcceptTerms {
		return fmt.Errorf("%w: profile %q", ErrACMEProfileNotActive, profileName)
	}

	client, dir, err := c.getACMEClientAndDirectory(ctx, profileName, profileCfg)
	if err != nil {
		return err
	}

	var leafKey *AsymmetricKey
	keyZone := resolveKeyZone(zone, verRec.Data.KeyZone, verRec.Data.KeyIsGlobal)
	if k, _, kerr := c.service.loadManagedKeyAsymmetric(ctx, keyZone, verRec.Data.KeyID, verRec.Data.KeyVersion); kerr == nil {
		leafKey = k
		defer leafKey.Clear()
	}

	// Hold the account lock while loading the shared ACME account key and submitting revokeCert
	// so concurrent RollAccountKey cannot rotate the account key underneath revocation.
	revokeErr := func() error {
		unlockAcc := c.lockAccount(profileName)
		defer unlockAcc()

		var (
			accKey     *AsymmetricKey
			accountURL string
		)
		if accRec, accKeyLoaded, aerr := c.loadStoredAccount(ctx, profileName, profileCfg.Directory); aerr == nil && accKeyLoaded != nil {
			accKey = accKeyLoaded
			accountURL = accRec.Data.AccountURL
			defer accKey.Clear()
		}
		return client.RevokeCert(ctx, dir, accKey, accountURL, block.Bytes, leafKey, reason)
	}()
	if revokeErr != nil {
		return revokeErr
	}

	now := c.now()
	verData := verRec.Data
	verData.RevokedAt = &now
	verData.RevocationReason = string(reason)
	verItem, err := store.ZoneCertificateVersionEditItem(zone, certID, verRec.CertVersion, verData, verRec.Version)
	if err != nil {
		return err
	}
	items := []store.EditItem{verItem}

	// Mark bound key version compromised when revoking due to keyCompromise.
	if reason == RevocationKeyCompromise && verRec.Data.KeyID != "" && verRec.Data.KeyVersion > 0 {
		if kvRec, kerr := c.store.GetManagedKeyVersion(ctx, keyZone, verRec.Data.KeyID, verRec.Data.KeyVersion); kerr == nil {
			kvData := kvRec.Data
			kvData.Status = store.ManagedKeyStatusCompromised
			kvData.CompromisedAt = &now
			kvItem, err := store.ManagedKeyVersionEditItem(keyZone, verRec.Data.KeyID, kvRec.KeyVersion, kvData, nil, kvRec.Version)
			if err != nil {
				return err
			}
			items = append(items, kvItem)
		}
	}

	author, source := req.Actor.normalized()
	if _, err := c.store.Commit(ctx, store.Edit{
		Author: author,
		Source: source,
		Items:  items,
	}); err != nil {
		return err
	}

	if req.Reissue {
		doUnlock()
		return c.reconcile(ctx, zone, certID, true, reason == RevocationKeyCompromise)
	}
	return nil
}

// RollAccountKey rotates the cluster-shared ACME account key for profileName using
// RFC 8555 §7.3.5 (keyChange) and persists the new encrypted key in KindZoneCertAccount
// only after the CA responds with HTTP 200 OK. Returns the new JWK thumbprint.
func (c *ZoneCertCoordinator) RollAccountKey(ctx context.Context, profileName, newAlgorithm string) (string, error) {
	if !c.cfg().Enabled {
		return "", ErrACMEProfileNotActive
	}
	profileName, profileCfg, ok := c.service.resolveProfile(profileName)
	if !ok {
		return "", fmt.Errorf("%w: %q", ErrInvalidProfile, profileName)
	}
	if !profileCfg.AcceptTerms {
		return "", fmt.Errorf("%w: profile %q", ErrACMEProfileNotActive, profileName)
	}
	unlock := c.lockAccount(profileName)
	defer unlock()

	accRec, oldKey, err := c.loadStoredAccount(ctx, profileName, profileCfg.Directory)
	if err != nil {
		return "", err
	}
	defer oldKey.Clear()

	algName := strings.TrimSpace(newAlgorithm)
	if algName == "" {
		algName = profileCfg.AccountKeyAlgorithm
	}
	alg, err := resolveAccountKeyAlgorithm(algName, profileCfg)
	if err != nil {
		return "", err
	}

	client, dir, err := c.getACMEClientAndDirectory(ctx, profileName, profileCfg)
	if err != nil {
		return "", err
	}

	newKey, err := GenerateAsymmetricKey(alg, GenerateKeyOptions{})
	if err != nil {
		return "", err
	}
	defer newKey.Clear()

	newThumb, err := JWKThumbprint(newKey)
	if err != nil {
		return "", err
	}

	if err := client.KeyChange(ctx, dir, oldKey, newKey, accRec.Data.AccountURL); err != nil {
		return "", err
	}

	pqcFmt := keyStoragePQCFormat(newKey)
	pkcs8DER, err := marshalPrivateKeyPKCS8DER(newKey, pqcFmt)
	if err != nil {
		return "", err
	}
	defer clear(pkcs8DER)
	pkcs8PEM, err := MarshalPrivateKeyPEM(newKey, ExportKeyOptions{PQCFormat: pqcFmt})
	if err != nil {
		return "", err
	}
	defer clear(pkcs8PEM)

	now := c.now()
	accData := accRec.Data
	accData.Algorithm = string(newKey.Algorithm)
	accData.Thumbprint = newThumb
	accData.KeyVersion++
	if accData.KeyVersion == 0 {
		accData.KeyVersion = 1
	}
	accData.UpdatedAt = &now
	accData.KeyRolledAt = &now

	priv := store.ZoneCertAccountPrivate{
		PKCS8DER: pkcs8DER,
		PKCS8PEM: pkcs8PEM,
	}
	defer priv.Clear()

	item, err := store.ZoneCertAccountEditItem(profileName, accData, &priv, accRec.Version)
	if err != nil {
		return "", err
	}
	defer clear(item.Private.Reveal())

	if _, err := c.store.Commit(ctx, store.Edit{
		Source: store.SourceServer,
		Items:  []store.EditItem{item},
	}); err != nil {
		return "", fmt.Errorf("cert: ACME CA accepted keyChange but persisting new account key failed: %w", err)
	}
	return newThumb, nil
}

func (c *ZoneCertCoordinator) reconcile(ctx context.Context, zone dns.Name, certID string, force bool, forceKeyRotate bool) error {
	if !c.cfg().Enabled {
		return ErrACMEProfileNotActive
	}
	if certID == "" {
		certID = store.DefaultZoneCertID
	}
	unlock := c.lockCert(zone, certID)
	defer unlock()

	certRec, err := c.store.GetZoneCertificate(ctx, zone, certID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ErrZoneCertNotFound
		}
		return err
	}
	if !certRec.Data.Enabled || certRec.Data.Mode != store.ZoneCertModeACME {
		return ErrZoneCertDisabled
	}

	// 1. Check zone eligibility and record existence.
	if _, err := c.service.CheckZoneEligible(zone); err != nil {
		return err
	}
	if certRec.Data.Scope == store.ZoneCertScopeRecord && certRec.Data.RecordName != "" {
		exists, err := c.recordExistsInDefaultView(ctx, zone, certRec.Data.RecordName)
		if err != nil {
			return err
		}
		if !exists {
			if certRec.Data.Status != store.ZoneCertStatusPausedRecordDeleted {
				_ = c.updateCertStatus(ctx, zone, certID, func(d *store.ZoneCertificateData) {
					d.Status = store.ZoneCertStatusPausedRecordDeleted
					d.LastError = "target DNS record no longer exists in default view"
					d.LastErrorCode = "record_deleted"
					now := c.now()
					d.LastAttemptAt = &now
					d.UpdatedAt = &now
				})
			}
			return ErrRecordDeleted
		}
	}

	// 2. Check cluster election and quorum.
	cfg := c.cfg()
	election := c.ElectionStatusFor(zone, certID)
	if cfg.RequireQuorum && !election.HasQuorum {
		if c.logger != nil {
			c.logger.Warn("skipping zone certificate issuance: cluster quorum not met",
				ulog.String("zone", zone.String()),
				ulog.String("cert_id", certID),
				ulog.Int("connected_synced", election.Quorum.ConnectedSynced),
				ulog.Int("total_servers", election.Quorum.TotalServers))
		}
		return ErrNoQuorum
	}
	if !cfg.RequireQuorum && !election.HasQuorum && c.logger != nil {
		c.logger.Warn("proceeding with zone certificate issuance without cluster quorum (require_quorum is false)",
			ulog.String("zone", zone.String()),
			ulog.String("cert_id", certID))
	}
	if !force && !election.IsElected {
		return ErrNotElected
	}

	// 3. Resolve profile & check renewal due / backoff / ARI.
	profileName, profileCfg, ok := c.service.resolveProfile(certRec.Data.Profile)
	if !ok {
		err := fmt.Errorf("%w: %q", ErrInvalidProfile, profileName)
		c.recordErrorStatus(ctx, zone, certID, profileName, "invalid_profile", err, 0)
		return err
	}
	if !profileCfg.AcceptTerms {
		err := fmt.Errorf("%w: profile %q", ErrACMEProfileNotActive, profileName)
		c.recordErrorStatus(ctx, zone, certID, profileName, "accept_terms_required", err, 0)
		return err
	}

	now := c.now()
	if !force {
		if certRec.Data.NextAttemptAt != nil && now.Before(*certRec.Data.NextAttemptAt) {
			return nil
		}
		due, err := c.isRenewalDue(ctx, zone, certID, certRec, profileName, profileCfg, now)
		if err != nil {
			return err
		}
		if !due {
			return nil
		}
	}

	// 4. Compute desired SANs.
	sans, err := ComputeDesiredSANs(zone, certRec.Data, cfg.MaxSANsPerCert)
	if err != nil {
		c.recordErrorStatus(ctx, zone, certID, profileName, "invalid_sans", err, 0)
		return err
	}

	// 5. Local CAA pre-flight check (never touches the CA when blocked).
	servedZone := c.store.Zones().Find(zone, dns.TypeSOA)
	if servedZone == nil {
		return ErrZoneNotFound
	}
	var existingAccountURI string
	if accRec, aerr := c.store.GetZoneCertAccount(ctx, profileName); aerr == nil && accRec.Data.Directory == profileCfg.Directory {
		existingAccountURI = accRec.Data.AccountURL
	}
	if caaErr := c.checkLocalCAA(ctx, servedZone, sans, certRec.Data, profileName, profileCfg, existingAccountURI); caaErr != nil {
		backoff := delegationBackoff(certRec.Data.FailureCount)
		nextAt := now.Add(backoff)
		_ = c.updateCertStatus(ctx, zone, certID, func(d *store.ZoneCertificateData) {
			d.Status = store.ZoneCertStatusCAABlocked
			d.LastError = caaErr.Error()
			d.LastErrorCode = "caa_blocked"
			d.FailureCount++
			d.LastAttemptAt = &now
			d.NextAttemptAt = &nextAt
			d.UpdatedAt = &now
		})
		c.emitIssuanceMetric(profileName, "caa_blocked")
		return fmt.Errorf("%w: %w", ErrCAABlocked, caaErr)
	}

	// 6. Delegation probe (never touches the CA when not delegated).
	delCfg := effectiveDelegationConfig(cfg.DelegationCheck, profileCfg.DelegationCheck)
	checker, err := c.makeDelegationChecker(delCfg)
	if err != nil {
		c.recordErrorStatus(ctx, zone, certID, profileName, "delegation_config_error", err, 0)
		return err
	}
	expectedNS := extractZoneApexNS(servedZone)
	delRes, delErr := checker.CheckDelegation(ctx, zone, expectedNS)
	switch {
	case delErr != nil:
		c.emitDelegationMetric(string(checker.Mode()), "error")
	case delRes.Delegated:
		c.emitDelegationMetric(string(checker.Mode()), "ok")
	default:
		c.emitDelegationMetric(string(checker.Mode()), "not_delegated")
	}
	if delErr != nil || !delRes.Delegated {
		reason := delRes.Reason
		if reason == "" && delErr != nil {
			reason = delErr.Error()
		}
		if reason == "" {
			reason = "zone delegation not verified"
		}
		backoff := delegationBackoff(certRec.Data.FailureCount)
		nextAt := now.Add(backoff)
		_ = c.updateCertStatus(ctx, zone, certID, func(d *store.ZoneCertificateData) {
			d.Status = store.ZoneCertStatusWaitingDelegation
			d.LastError = reason
			d.LastErrorCode = "waiting_delegation"
			d.FailureCount++
			d.LastAttemptAt = &now
			d.NextAttemptAt = &nextAt
			d.UpdatedAt = &now
		})
		c.emitIssuanceMetric(profileName, "delegation_waiting")
		return fmt.Errorf("%w: %s", ErrDelegationNotReady, reason)
	}

	// 7. Execute ACME issuance / renewal (with single automatic retry rotating key if CA rejects reuse).
	err = c.executeACMEIssuance(ctx, zone, certID, certRec, sans, profileName, profileCfg, checker, forceKeyRotate)
	if err != nil && errors.Is(err, ErrACMEKeyReuseRejected) && !forceKeyRotate {
		if profileCfg.EffectiveAutoRotateOnCAReject() {
			if c.logger != nil {
				c.logger.Info("ACME CA rejected leaf key reuse; rotating managed key version and retrying",
					ulog.String("zone", zone.String()),
					ulog.String("cert_id", certID),
					ulog.String("profile", profileName))
			}
			// Reload certRec for fresh version before retry.
			if refreshed, rerr := c.store.GetZoneCertificate(ctx, zone, certID); rerr == nil {
				certRec = refreshed
			}
			err = c.executeACMEIssuance(ctx, zone, certID, certRec, sans, profileName, profileCfg, checker, true)
		}
	}
	if err != nil {
		retryAfter, _ := ExtractRetryAfter(err)
		if errors.Is(err, ErrACMEDeferredRetry) {
			c.recordDeferredStatus(ctx, zone, certID, err, retryAfter)
			return err
		}
		code := "acme_error"
		switch {
		case errors.Is(err, ErrACMERateLimited):
			code = "rate_limited"
		case errors.Is(err, ErrACMEKeyReuseRejected):
			code = "key_reuse_rejected"
		case errors.Is(err, ErrChallengeFailed):
			code = "challenge_failed"
		}
		c.recordErrorStatus(ctx, zone, certID, profileName, code, err, retryAfter)
		return err
	}
	c.emitIssuanceMetric(profileName, "success")
	return nil
}

func (c *ZoneCertCoordinator) recordExistsInDefaultView(ctx context.Context, zone dns.Name, recordName string) (bool, error) {
	fqdn := recordName
	if !strings.HasSuffix(fqdn, ".") {
		fqdn += "."
	}
	target, err := dns.ParseName(fqdn)
	if err != nil {
		return false, fmt.Errorf("cert: invalid record name %q: %w", recordName, err)
	}
	z := zone.Lower()
	t := target.Lower()
	items, err := c.store.Items(ctx, store.Query{
		Kind: store.KindRRset,
		Zone: &z,
		View: "",
		Name: &t,
	})
	if err != nil {
		return false, err
	}
	for _, it := range items {
		if it.Active && it.Value.RRset != nil {
			if it.Value.Meta != nil && it.Value.Meta.Disabled {
				continue
			}
			return true, nil
		}
	}
	return false, nil
}

func (c *ZoneCertCoordinator) isRenewalDue(
	ctx context.Context,
	zone dns.Name,
	certID string,
	certRec store.ZoneCertificateRecord,
	profileName string,
	profileCfg config.ZoneCertProfileConfig,
	now time.Time,
) (bool, error) {
	d := certRec.Data
	// Resume an unexpired deferred pending order as soon as NextAttemptAt passes.
	if d.PendingOrderURL != "" && (d.PendingOrderExpiresAt == nil || now.Before(*d.PendingOrderExpiresAt)) {
		return true, nil
	}
	if d.CurrentVersion == 0 || d.NotBefore == nil || d.NotAfter == nil {
		return true, nil
	}
	if d.Status != store.ZoneCertStatusActive {
		return true, nil
	}

	// Best-effort RFC 9773 ARI check with persisted NextARICheckAt backoff on failures or absence.
	if profileCfg.EffectiveARIEnabled() {
		nextARI := d.NextARICheckAt
		if d.ARIWindow != nil && d.ARIWindow.RetryAfter != nil {
			if nextARI == nil || d.ARIWindow.RetryAfter.After(*nextARI) {
				nextARI = d.ARIWindow.RetryAfter
			}
		}
		needARIFetch := nextARI == nil || !now.Before(*nextARI)
		if needARIFetch {
			if verRec, verr := c.store.GetZoneCertificateVersion(ctx, zone, certID, d.CurrentVersion); verr == nil && verRec.Data.ARICertID != "" {
				var (
					ariInfo    *ARIInfo
					retryAfter time.Duration
				)
				if client, dir, derr := c.getACMEClientAndDirectory(ctx, profileName, profileCfg); derr == nil && dir.RenewalInfo != "" {
					ariInfo, retryAfter, _ = client.FetchRenewalInfo(ctx, dir, verRec.Data.ARICertID)
				}
				if retryAfter <= 0 {
					retryAfter = defaultARIFailureBackoff
				}
				nextCheck := now.Add(retryAfter)
				if ariInfo != nil {
					selected := selectARIRenewalTime(zone, certID, ariInfo.SuggestedWindow.Start, ariInfo.SuggestedWindow.End, now)
					win := &store.ZoneCertARIWindow{
						Start:          ariInfo.SuggestedWindow.Start.UTC(),
						End:            ariInfo.SuggestedWindow.End.UTC(),
						ExplanationURL: ariInfo.ExplanationURL,
						SelectedAt:     &selected,
						CertID:         verRec.Data.ARICertID,
						FetchedAt:      &now,
						RetryAfter:     &nextCheck,
					}
					d.ARIWindow = win
					d.NextARICheckAt = &nextCheck
					_ = c.updateCertStatus(ctx, zone, certID, func(cur *store.ZoneCertificateData) {
						cur.ARIWindow = win
						cur.NextARICheckAt = &nextCheck
						cur.UpdatedAt = &now
					})
				} else {
					// Persist backoff so 403/404/5xx or absent renewalInfo does not hammer
					// /directory + /renewalInfo on every 5-minute reconcile pass.
					d.NextARICheckAt = &nextCheck
					_ = c.updateCertStatus(ctx, zone, certID, func(cur *store.ZoneCertificateData) {
						cur.NextARICheckAt = &nextCheck
						cur.UpdatedAt = &now
					})
				}
			}
		}
		if d.ARIWindow != nil && d.ARIWindow.SelectedAt != nil && !now.Before(*d.ARIWindow.SelectedAt) {
			return true, nil
		}
	}

	// Proportional renewal window (default 0.333 of validity) + deterministic jitter.
	lifetime := d.NotAfter.Sub(*d.NotBefore)
	if lifetime <= 0 {
		return true, nil
	}
	frac := c.cfg().RenewBeforeFraction
	if frac <= 0 || frac >= 1 {
		frac = config.DefaultZoneCertRenewBeforeFraction
	}
	renewWindow := time.Duration(float64(lifetime) * frac)
	jitter := deterministicRenewalJitter(zone, certID, renewWindow)
	renewAt := d.NotAfter.Add(-(renewWindow - jitter))
	return !now.Before(renewAt), nil
}

func selectARIRenewalTime(zone dns.Name, certID string, start, end, now time.Time) time.Time {
	if !end.After(start) {
		return start.UTC()
	}
	if !now.Before(end) {
		return now.UTC()
	}
	span := end.Sub(start)
	h := sha256.Sum256([]byte("ari\x00" + zone.Lower().String() + "\x00" + certID + "\x00" + start.UTC().Format(time.RFC3339)))
	randPos := int64(binary.BigEndian.Uint64(h[:8]) >> 1)
	offset := time.Duration(randPos % int64(span))
	sel := start.Add(offset).UTC()
	if sel.Before(now) && !now.After(end) {
		return now.UTC()
	}
	return sel
}

func deterministicRenewalJitter(zone dns.Name, certID string, renewWindow time.Duration) time.Duration {
	maxJitter := renewWindow / 20 // up to 5% of renew window
	if maxJitter <= 0 {
		return 0
	}
	h := sha256.Sum256([]byte("jitter\x00" + zone.Lower().String() + "\x00" + certID))
	randPos := int64(binary.BigEndian.Uint64(h[:8]) >> 1)
	return time.Duration(randPos % int64(maxJitter))
}

func (c *ZoneCertCoordinator) checkLocalCAA(
	ctx context.Context,
	servedZone *dns.Zone,
	sans []string,
	certData store.ZoneCertificateData,
	profileName string,
	profileCfg config.ZoneCertProfileConfig,
	accountURI string,
) error {
	validationMethod := strings.TrimSpace(profileCfg.ChallengeType)
	if validationMethod == "" {
		validationMethod = config.ACMEChallengeDNS01
	}

	caaIdentities := slices.Clone(profileCfg.CAAIdentities)
	dirChecked := false

	for _, san := range sans {
		isWild := strings.HasPrefix(san, "*.")
		targetStr := san
		if !strings.HasSuffix(targetStr, ".") {
			targetStr += "."
		}
		targetName, err := dns.ParseName(targetStr)
		if err != nil {
			return fmt.Errorf("invalid SAN %q for CAA check: %w", san, err)
		}

		req := dns.CAACheckRequest{
			ProviderName:     profileName,
			CAAIdentities:    caaIdentities,
			AccountURI:       accountURI,
			ValidationMethod: validationMethod,
			IncludeApex:      certData.EffectiveIncludeApex(),
		}
		res := dns.EvaluateCAA(servedZone, targetName, isWild, req)
		if res.Allowed {
			continue
		}

		// When profileCfg omits caa_identities, fall back to directory meta.caaIdentities
		// (cached) before concluding caa_blocked. If neither profile nor directory advertises
		// any CAA identities, do not falsely block unless CAA itself universally denies issuance.
		if len(caaIdentities) == 0 {
			if !dirChecked {
				dirChecked = true
				if _, dir, derr := c.getACMEClientAndDirectory(ctx, profileName, profileCfg); derr == nil && len(dir.Meta.CAAIdentities) > 0 {
					caaIdentities = slices.Clone(dir.Meta.CAAIdentities)
				}
			}
			if len(caaIdentities) > 0 {
				req.CAAIdentities = caaIdentities
				res = dns.EvaluateCAA(servedZone, targetName, isWild, req)
				if res.Allowed {
					continue
				}
			} else if !isUniversalCAADeny(res, isWild) {
				continue
			}
		}

		msg := res.Reason
		if len(res.Hints) > 0 {
			msg += " (" + strings.Join(res.Hints, "; ") + ")"
		}
		return errors.New(msg)
	}
	return nil
}

func isUniversalCAADeny(res dns.CAACheckResult, isWildcard bool) bool {
	if strings.Contains(res.Reason, "critical unknown") || strings.Contains(res.Reason, "malformed") {
		return true
	}
	var issueRecs, issueWildRecs []dns.CAARecord
	for _, r := range res.Records {
		switch r.Tag {
		case "issue":
			issueRecs = append(issueRecs, r)
		case "issuewild":
			issueWildRecs = append(issueWildRecs, r)
		}
	}
	relevant := issueRecs
	if isWildcard && len(issueWildRecs) > 0 {
		relevant = issueWildRecs
	}
	if len(relevant) == 0 {
		return false
	}
	// If every governing issue/issuewild record is ";" (deny all CAs), block unconditionally.
	for _, r := range relevant {
		domainPart, _, _ := strings.Cut(strings.TrimSpace(r.Value), ";")
		if strings.TrimSpace(domainPart) != "" {
			return false
		}
	}
	return true
}

func extractZoneApexNS(z *dns.Zone) []dns.Name {
	if z == nil {
		return nil
	}
	res := z.Lookup(z.Name(), dns.TypeNS)
	if res.Kind != dns.Found {
		return nil
	}
	var out []dns.Name
	for rec := range res.Set.Records() {
		if n, err := dns.ParseWireName(rec.Data); err == nil {
			n = n.Lower()
			if !slices.ContainsFunc(out, func(existing dns.Name) bool { return existing.Equal(n) }) {
				out = append(out, n)
			}
		}
	}
	return out
}

func effectiveDelegationConfig(global config.DelegationCheckConfig, override *config.DelegationCheckConfig) config.DelegationCheckConfig {
	out := global
	if override == nil {
		return out
	}
	if override.Mode != "" {
		out.Mode = override.Mode
	}
	if len(override.Resolvers) > 0 {
		out.Resolvers = slices.Clone(override.Resolvers)
	}
	if override.RootHintsFile != "" {
		out.RootHintsFile = override.RootHintsFile
	}
	if override.Timeout > 0 {
		out.Timeout = override.Timeout
	}
	return out
}

func (c *ZoneCertCoordinator) makeDelegationChecker(cfg config.DelegationCheckConfig) (*dns.DelegationChecker, error) {
	if c.newDelegationFn != nil {
		return c.newDelegationFn(cfg)
	}
	mode, err := dns.ParseDelegationMode(cfg.Mode)
	if err != nil {
		return nil, err
	}
	return dns.NewDelegationChecker(dns.DelegationConfig{
		Mode:          mode,
		RootHintsFile: cfg.RootHintsFile,
		Resolvers:     cfg.Resolvers,
		Timeout:       cfg.Timeout,
	})
}

func (c *ZoneCertCoordinator) makeACMEClient(profileName string, profileCfg config.ZoneCertProfileConfig) (*ZoneACMEClient, error) {
	if c.newACMEClientFn != nil {
		return c.newACMEClientFn(profileName, profileCfg)
	}
	return NewZoneACMEClient(ZoneACMEClientConfig{
		DirectoryURL: profileCfg.Directory,
		CABundleFile: profileCfg.CABundleFile,
		Now:          c.nowFn,
	})
}

func (c *ZoneCertCoordinator) getACMEClient(profileName string, profileCfg config.ZoneCertProfileConfig) (*ZoneACMEClient, error) {
	dirURL := strings.TrimSpace(profileCfg.Directory)
	caFile := strings.TrimSpace(profileCfg.CABundleFile)

	c.clientCacheMu.Lock()
	if entry, ok := c.clientCache[profileName]; ok && entry.client != nil &&
		entry.directoryURL == dirURL && entry.caBundleFile == caFile {
		cl := entry.client
		c.clientCacheMu.Unlock()
		return cl, nil
	}
	c.clientCacheMu.Unlock()

	cl, err := c.makeACMEClient(profileName, profileCfg)
	if err != nil {
		return nil, err
	}

	c.clientCacheMu.Lock()
	if entry, ok := c.clientCache[profileName]; ok && entry.client != nil &&
		entry.directoryURL == dirURL && entry.caBundleFile == caFile {
		existing := entry.client
		c.clientCacheMu.Unlock()
		return existing, nil
	}
	c.clientCache[profileName] = &cachedACMEProfile{
		directoryURL: dirURL,
		caBundleFile: caFile,
		client:       cl,
	}
	c.clientCacheMu.Unlock()
	return cl, nil
}

func (c *ZoneCertCoordinator) getACMEClientAndDirectory(
	ctx context.Context,
	profileName string,
	profileCfg config.ZoneCertProfileConfig,
) (*ZoneACMEClient, ACMEDirectory, error) {
	cl, err := c.getACMEClient(profileName, profileCfg)
	if err != nil {
		return nil, ACMEDirectory{}, err
	}

	dirURL := strings.TrimSpace(profileCfg.Directory)
	caFile := strings.TrimSpace(profileCfg.CABundleFile)
	now := c.now()
	ttl := c.dirCacheTTL
	if ttl <= 0 {
		ttl = defaultACMEDirectoryCacheTTL
	}

	c.clientCacheMu.Lock()
	if entry, ok := c.clientCache[profileName]; ok && entry.client == cl &&
		entry.directoryURL == dirURL && entry.caBundleFile == caFile &&
		entry.dir != nil && now.Sub(entry.dirFetchedAt) < ttl {
		dirCopy := *entry.dir
		c.clientCacheMu.Unlock()
		return cl, dirCopy, nil
	}
	c.clientCacheMu.Unlock()

	dir, err := cl.FetchDirectory(ctx)
	if err != nil {
		return nil, ACMEDirectory{}, err
	}

	c.clientCacheMu.Lock()
	if entry, ok := c.clientCache[profileName]; ok && entry.client == cl &&
		entry.directoryURL == dirURL && entry.caBundleFile == caFile {
		dirCopy := dir
		entry.dir = &dirCopy
		entry.dirFetchedAt = c.now()
	}
	c.clientCacheMu.Unlock()
	return cl, dir, nil
}

func resolveAccountKeyAlgorithm(algName string, profileCfg config.ZoneCertProfileConfig) (AsymmetricAlgorithm, error) {
	a := strings.ToLower(strings.TrimSpace(algName))
	if a == "" || a == "auto" {
		if u, err := url.Parse(strings.TrimSpace(profileCfg.Directory)); err == nil {
			host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
			switch {
			case host == "pki.goog" || strings.HasSuffix(host, ".pki.goog"):
				return ResolveAutoAccountAlgorithm("ml-dsa-65"), nil
			case host == "acme-staging-v02.api.letsencrypt.org":
				return ResolveAutoAccountAlgorithm("ml-dsa-44"), nil
			}
		}
		return ResolveAutoAccountAlgorithm(""), nil
	}
	return NormalizeAlgorithmName(a)
}

func (c *ZoneCertCoordinator) loadStoredAccount(ctx context.Context, profileName, directory string) (store.ZoneCertAccountRecord, *AsymmetricKey, error) {
	rec, err := c.store.GetZoneCertAccount(ctx, profileName)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return store.ZoneCertAccountRecord{}, nil, ErrNoACMEAccount
		}
		return store.ZoneCertAccountRecord{}, nil, err
	}
	if rec.Data.Directory != directory || rec.Data.AccountURL == "" {
		return store.ZoneCertAccountRecord{}, nil, ErrNoACMEAccount
	}
	if rec.PrivateMissing {
		return rec, nil, ErrPrivateKeyMissing
	}
	priv, err := c.store.GetZoneCertAccountPrivate(ctx, profileName)
	if err != nil {
		return rec, nil, err
	}
	defer priv.Clear()

	var key *AsymmetricKey
	switch {
	case len(priv.PKCS8PEM) > 0:
		key, err = ParseAsymmetricPrivateKey(priv.PKCS8PEM, nil)
	case len(priv.PKCS8DER) > 0:
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv.PKCS8DER})
		defer clear(pemBytes)
		key, err = ParseAsymmetricPrivateKey(pemBytes, nil)
	default:
		return rec, nil, ErrInvalidKey
	}
	if err != nil {
		return rec, nil, err
	}
	return rec, key, nil
}

func (c *ZoneCertCoordinator) ensureSharedAccount(
	ctx context.Context,
	client *ZoneACMEClient,
	dir ACMEDirectory,
	profileName string,
	profileCfg config.ZoneCertProfileConfig,
) (store.ZoneCertAccountRecord, *AsymmetricKey, error) {
	unlock := c.lockAccount(profileName)
	defer unlock()

	if rec, key, err := c.loadStoredAccount(ctx, profileName, profileCfg.Directory); err == nil {
		return rec, key, nil
	} else if !errors.Is(err, ErrNoACMEAccount) {
		return store.ZoneCertAccountRecord{}, nil, err
	}

	alg, err := resolveAccountKeyAlgorithm(profileCfg.AccountKeyAlgorithm, profileCfg)
	if err != nil {
		return store.ZoneCertAccountRecord{}, nil, err
	}
	accKey, err := GenerateAsymmetricKey(alg, GenerateKeyOptions{})
	if err != nil {
		return store.ZoneCertAccountRecord{}, nil, err
	}

	regRes, err := client.RegisterAccount(ctx, dir, RegisterAccountRequest{
		AccountKey:           accKey,
		Email:                profileCfg.Email,
		TermsOfServiceAgreed: profileCfg.AcceptTerms,
		EABKID:               profileCfg.EABKID,
		EABHMACKey:           profileCfg.EABHMACKey.Reveal(),
	})
	if err != nil {
		accKey.Clear()
		return store.ZoneCertAccountRecord{}, nil, err
	}
	thumb, err := JWKThumbprint(accKey)
	if err != nil {
		accKey.Clear()
		return store.ZoneCertAccountRecord{}, nil, err
	}

	pqcFmt := keyStoragePQCFormat(accKey)
	pkcs8DER, err := marshalPrivateKeyPKCS8DER(accKey, pqcFmt)
	if err != nil {
		accKey.Clear()
		return store.ZoneCertAccountRecord{}, nil, err
	}
	defer clear(pkcs8DER)
	pkcs8PEM, err := MarshalPrivateKeyPEM(accKey, ExportKeyOptions{PQCFormat: pqcFmt})
	if err != nil {
		accKey.Clear()
		return store.ZoneCertAccountRecord{}, nil, err
	}
	defer clear(pkcs8PEM)

	now := c.now()
	var base store.Version
	if prev, perr := c.store.GetZoneCertAccount(ctx, profileName); perr == nil {
		base = prev.Version
	}
	accData := store.ZoneCertAccountData{
		Profile:    profileName,
		Directory:  profileCfg.Directory,
		AccountURL: regRes.AccountURL,
		Email:      profileCfg.Email,
		Algorithm:  string(accKey.Algorithm),
		Thumbprint: thumb,
		EABKeyID:   profileCfg.EABKID,
		KeyVersion: 1,
		CreatedAt:  &now,
		UpdatedAt:  &now,
	}
	priv := store.ZoneCertAccountPrivate{
		PKCS8DER: pkcs8DER,
		PKCS8PEM: pkcs8PEM,
	}
	defer priv.Clear()

	item, err := store.ZoneCertAccountEditItem(profileName, accData, &priv, base)
	if err != nil {
		accKey.Clear()
		return store.ZoneCertAccountRecord{}, nil, err
	}
	defer clear(item.Private.Reveal())

	if _, err := c.store.Commit(ctx, store.Edit{
		Source: store.SourceServer,
		Items:  []store.EditItem{item},
	}); err != nil {
		var conflict *store.ConflictError
		if errors.As(err, &conflict) {
			// Another peer registered the shared account concurrently; use theirs.
			accKey.Clear()
			return c.loadStoredAccount(ctx, profileName, profileCfg.Directory)
		}
		accKey.Clear()
		return store.ZoneCertAccountRecord{}, nil, err
	}

	rec, err := c.store.GetZoneCertAccount(ctx, profileName)
	if err != nil {
		accKey.Clear()
		return store.ZoneCertAccountRecord{}, nil, err
	}
	return rec, accKey, nil
}

func (c *ZoneCertCoordinator) executeACMEIssuance(
	ctx context.Context,
	zone dns.Name,
	certID string,
	certRec store.ZoneCertificateRecord,
	sans []string,
	profileName string,
	profileCfg config.ZoneCertProfileConfig,
	checker *dns.DelegationChecker,
	forceKeyRotate bool,
) error {
	// Mark issuing or renewing.
	now := c.now()
	inProgressStatus := store.ZoneCertStatusIssuing
	if certRec.Data.CurrentVersion > 0 {
		inProgressStatus = store.ZoneCertStatusRenewing
	}
	_ = c.updateCertStatus(ctx, zone, certID, func(d *store.ZoneCertificateData) {
		d.Status = inProgressStatus
		d.LastAttemptAt = &now
		d.UpdatedAt = &now
	})

	client, dir, err := c.getACMEClientAndDirectory(ctx, profileName, profileCfg)
	if err != nil {
		return err
	}

	accRec, accKey, err := c.ensureSharedAccount(ctx, client, dir, profileName, profileCfg)
	if err != nil {
		return err
	}
	defer accKey.Clear()

	thumbprint, err := JWKThumbprint(accKey)
	if err != nil {
		return err
	}

	acmeProfile := strings.TrimSpace(certRec.Data.ACMEProfile)
	if acmeProfile == "" {
		acmeProfile = strings.TrimSpace(profileCfg.ACMEProfile)
	}

	// Attempt to resume an unexpired pending order from a previous DeferredRetryError
	// without opening a duplicate order at the CA.
	if certRec.Data.PendingOrderURL != "" {
		expired := certRec.Data.PendingOrderExpiresAt != nil && !now.Before(*certRec.Data.PendingOrderExpiresAt)
		if forceKeyRotate || expired {
			if certRec.Data.PendingOrderPhase == "challenge" {
				_, _ = c.cleanupCertOrphanChallenges(ctx, zone, certID)
			}
			c.clearPendingOrder(ctx, zone, certID)
		} else {
			resumed, rerr := c.resumePendingOrder(ctx, zone, certID, certRec, sans, profileName, acmeProfile, profileCfg, client, dir, accKey, accRec.Data.AccountURL, thumbprint, checker)
			if resumed {
				return rerr
			}
		}
	}

	// Prepare signing key (reusing official version or staging/reusing compatible vN+1).
	signingKey, keyPlan, err := c.prepareSigningKey(ctx, zone, certID, certRec, profileCfg, forceKeyRotate)
	if err != nil {
		return err
	}
	defer signingKey.Clear()

	// Build ACME order request (optional ACME profile + ARI replaces).
	var replacesID string
	if profileCfg.EffectiveARIEnabled() && certRec.Data.CurrentVersion > 0 {
		if prevVer, perr := c.store.GetZoneCertificateVersion(ctx, zone, certID, certRec.Data.CurrentVersion); perr == nil {
			replacesID = prevVer.Data.ARICertID
		}
	}

	orderURL, order, retryAfter, err := client.CreateOrder(ctx, dir, accKey, accRec.Data.AccountURL, NewOrderRequest{
		Identifiers: sans,
		Profile:     acmeProfile,
		Replaces:    replacesID,
	})
	if err != nil {
		return err
	}
	orderExp := parseOrderExpires(order.Expires, c.now())
	if retryAfter > c.maxInlinePollWait {
		c.persistPendingOrder(ctx, zone, certID, orderURL, "pending", orderExp, keyPlan.keyVersion)
		return &DeferredRetryError{RetryAfter: retryAfter, OrderURL: orderURL, Phase: "pending", Reason: "newOrder Retry-After"}
	}
	if len(order.Authorizations) > maxOrderAuthorizations {
		return fmt.Errorf("cert: ACME order returned %d authorizations (max %d)", len(order.Authorizations), maxOrderAuthorizations)
	}

	// Satisfy pending authorizations if order is not already ready/valid (DigiCert/Sectigo/HARICA pre-validation).
	if order.Status != "ready" && order.Status != "valid" {
		if err := c.satisfyOrderAuthorizations(ctx, zone, certID, client, dir, accKey, accRec.Data.AccountURL, thumbprint, profileCfg, checker, order); err != nil {
			if errors.Is(err, ErrACMEDeferredRetry) {
				phase := deferredRetryPhase(err, "challenge")
				c.persistPendingOrder(ctx, zone, certID, orderURL, phase, orderExp, keyPlan.keyVersion)
			}
			return err
		}
		if order.Status == "pending" || order.Status == "processing" {
			order, err = c.pollOrderUntil(ctx, client, dir, accKey, accRec.Data.AccountURL, orderURL, "ready", "valid")
			if err != nil {
				if errors.Is(err, ErrACMEDeferredRetry) {
					c.persistPendingOrder(ctx, zone, certID, orderURL, "challenge", orderExp, keyPlan.keyVersion)
				}
				return err
			}
		}
	}

	return c.finalizeDownloadAndPromote(ctx, zone, certID, sans, profileName, acmeProfile, profileCfg, client, dir, accKey, accRec.Data.AccountURL, orderURL, order, orderExp, signingKey, keyPlan)
}

func (c *ZoneCertCoordinator) resumePendingOrder(
	ctx context.Context,
	zone dns.Name,
	certID string,
	certRec store.ZoneCertificateRecord,
	sans []string,
	profileName, acmeProfile string,
	profileCfg config.ZoneCertProfileConfig,
	client *ZoneACMEClient,
	dir ACMEDirectory,
	accKey *AsymmetricKey,
	accountURL, thumbprint string,
	checker *dns.DelegationChecker,
) (bool, error) {
	pendingURL := certRec.Data.PendingOrderURL
	pendingPhase := certRec.Data.PendingOrderPhase
	orderExp := certRec.Data.PendingOrderExpiresAt

	order, retryAfter, err := client.GetOrder(ctx, dir, accKey, accountURL, pendingURL)
	if err != nil {
		if errors.Is(err, ErrACMERateLimited) {
			return true, err
		}
		var prob *ACMEProblemError
		if errors.As(err, &prob) && prob.Status >= 400 && prob.Status < 500 {
			// Order no longer exists or is unusable at CA; clear and open a fresh order.
			if pendingPhase == "challenge" {
				_, _ = c.cleanupCertOrphanChallenges(ctx, zone, certID)
			}
			c.clearPendingOrder(ctx, zone, certID)
			return false, nil
		}
		return true, err
	}
	if order.Expires != "" {
		orderExp = parseOrderExpires(order.Expires, c.now())
	}
	if order.Status == "invalid" || !orderMatchesExpected(order, sans, acmeProfile) {
		if pendingPhase == "challenge" {
			_, _ = c.cleanupCertOrphanChallenges(ctx, zone, certID)
		}
		c.clearPendingOrder(ctx, zone, certID)
		return false, nil
	}
	if retryAfter > c.maxInlinePollWait {
		return true, &DeferredRetryError{RetryAfter: retryAfter, OrderURL: pendingURL, Phase: pendingPhase, Reason: "order poll Retry-After"}
	}

	signingKey, keyPlan, err := c.loadPendingSigningKey(ctx, zone, certRec, profileCfg)
	if err != nil {
		if pendingPhase == "challenge" {
			_, _ = c.cleanupCertOrphanChallenges(ctx, zone, certID)
		}
		c.clearPendingOrder(ctx, zone, certID)
		return false, nil
	}
	defer signingKey.Clear()

	switch order.Status {
	case "pending":
		if pendingPhase == "challenge" {
			order, err = c.pollOrderUntil(ctx, client, dir, accKey, accountURL, pendingURL, "ready", "valid")
			if err != nil {
				if errors.Is(err, ErrACMEDeferredRetry) {
					return true, err
				}
				_, _ = c.cleanupCertOrphanChallenges(ctx, zone, certID)
				c.clearPendingOrder(ctx, zone, certID)
				return true, err
			}
			_, _ = c.cleanupCertOrphanChallenges(ctx, zone, certID)
		} else {
			if err := c.satisfyOrderAuthorizations(ctx, zone, certID, client, dir, accKey, accountURL, thumbprint, profileCfg, checker, order); err != nil {
				if errors.Is(err, ErrACMEDeferredRetry) {
					phase := deferredRetryPhase(err, "challenge")
					c.persistPendingOrder(ctx, zone, certID, pendingURL, phase, orderExp, keyPlan.keyVersion)
				} else {
					c.clearPendingOrder(ctx, zone, certID)
				}
				return true, err
			}
			order, err = c.pollOrderUntil(ctx, client, dir, accKey, accountURL, pendingURL, "ready", "valid")
			if err != nil {
				if errors.Is(err, ErrACMEDeferredRetry) {
					c.persistPendingOrder(ctx, zone, certID, pendingURL, "challenge", orderExp, keyPlan.keyVersion)
				} else {
					c.clearPendingOrder(ctx, zone, certID)
				}
				return true, err
			}
		}
	case "processing":
		if pendingPhase == "challenge" {
			_, _ = c.cleanupCertOrphanChallenges(ctx, zone, certID)
		}
		order, err = c.pollOrderUntil(ctx, client, dir, accKey, accountURL, pendingURL, "valid")
		if err != nil {
			if errors.Is(err, ErrACMEDeferredRetry) {
				c.persistPendingOrder(ctx, zone, certID, pendingURL, "finalize", orderExp, keyPlan.keyVersion)
			} else {
				c.clearPendingOrder(ctx, zone, certID)
			}
			return true, err
		}
	case "ready", "valid":
		if pendingPhase == "challenge" {
			_, _ = c.cleanupCertOrphanChallenges(ctx, zone, certID)
		}
	default:
		if pendingPhase == "challenge" {
			_, _ = c.cleanupCertOrphanChallenges(ctx, zone, certID)
		}
		c.clearPendingOrder(ctx, zone, certID)
		return false, nil
	}

	err = c.finalizeDownloadAndPromote(ctx, zone, certID, sans, profileName, acmeProfile, profileCfg, client, dir, accKey, accountURL, pendingURL, order, orderExp, signingKey, keyPlan)
	if err != nil && !errors.Is(err, ErrACMEDeferredRetry) && !errors.Is(err, ErrACMERateLimited) {
		c.clearPendingOrder(ctx, zone, certID)
	}
	return true, err
}

func (c *ZoneCertCoordinator) finalizeDownloadAndPromote(
	ctx context.Context,
	zone dns.Name,
	certID string,
	sans []string,
	profileName, acmeProfile string,
	profileCfg config.ZoneCertProfileConfig,
	client *ZoneACMEClient,
	dir ACMEDirectory,
	accKey *AsymmetricKey,
	accountURL, orderURL string,
	order ACMEOrder,
	orderExp *time.Time,
	signingKey *AsymmetricKey,
	keyPlan signingKeyPlan,
) error {
	if order.Status != "valid" {
		if order.Status == "ready" {
			csrDER, err := CreateAsymmetricCSR(signingKey, CSRRequest{
				DNSNames: sans,
			})
			if err != nil {
				return err
			}
			if order.Finalize == "" {
				return errors.New("cert: ACME order missing finalize URL")
			}
			var retryAfter time.Duration
			order, retryAfter, err = client.FinalizeOrder(ctx, dir, accKey, accountURL, order.Finalize, csrDER)
			if err != nil {
				return err
			}
			if retryAfter > c.maxInlinePollWait {
				c.persistPendingOrder(ctx, zone, certID, orderURL, "finalize", orderExp, keyPlan.keyVersion)
				return &DeferredRetryError{RetryAfter: retryAfter, OrderURL: orderURL, Reason: "finalize Retry-After"}
			}
		}
		if order.Status != "valid" || order.Certificate == "" {
			var err error
			order, err = c.pollOrderUntil(ctx, client, dir, accKey, accountURL, orderURL, "valid")
			if err != nil {
				if errors.Is(err, ErrACMEDeferredRetry) {
					c.persistPendingOrder(ctx, zone, certID, orderURL, "finalize", orderExp, keyPlan.keyVersion)
				}
				return err
			}
		}
	}
	if order.Certificate == "" {
		return errors.New("cert: valid ACME order missing certificate URL")
	}

	certPEM, err := client.DownloadCertificate(ctx, dir, accKey, accountURL, order.Certificate, profileCfg.PreferredChain)
	if err != nil {
		return err
	}

	// Validate X.509 chain + exact public key match against signingKey before atomic promotion.
	parsed, err := parseAndValidateZoneCertChain(certPEM, zone, c.now(), false)
	if err != nil {
		return fmt.Errorf("cert: validate issued certificate chain: %w", err)
	}
	if !PublicKeysMatch(parsed.leafSPKIDER, signingKey.SPKIDER()) {
		return ErrKeyMismatch
	}

	// Atomic promotion of certificate version + staged key version (if rotated) in ONE SQLite commit.
	return c.promoteIssuedCertificate(ctx, zone, certID, profileName, acmeProfile, orderURL, order.Certificate, parsed, signingKey, keyPlan)
}

func (c *ZoneCertCoordinator) loadPendingSigningKey(
	ctx context.Context,
	zone dns.Name,
	certRec store.ZoneCertificateRecord,
	profileCfg config.ZoneCertProfileConfig,
) (*AsymmetricKey, signingKeyPlan, error) {
	if certRec.Data.PendingKeyVersion == 0 {
		return c.prepareSigningKey(ctx, zone, certRec.CertID, certRec, profileCfg, false)
	}
	keyID := certRec.Data.KeyID
	if keyID == "" {
		keyID = store.DefaultManagedKeyID
	}
	keyZone := resolveKeyZone(zone, certRec.Data.KeyZone, certRec.Data.KeyIsGlobal)
	mkRec, err := c.store.GetManagedKey(ctx, keyZone, keyID)
	if err != nil {
		return nil, signingKeyPlan{}, err
	}
	key, verRec, err := c.service.loadManagedKeyAsymmetric(ctx, keyZone, keyID, certRec.Data.PendingKeyVersion)
	if err != nil {
		return nil, signingKeyPlan{}, err
	}
	return key, signingKeyPlan{
		keyZone:        keyZone,
		keyIsGlobal:    certRec.Data.KeyIsGlobal,
		keyID:          keyID,
		keyVersion:     verRec.KeyVersion,
		previousKeyVer: mkRec.Data.CurrentVersion,
		staged:         verRec.Data.Status == store.ManagedKeyStatusStaged,
		rotationReason: verRec.Data.RotationReason,
	}, nil
}

func (c *ZoneCertCoordinator) persistPendingOrder(
	ctx context.Context,
	zone dns.Name,
	certID, orderURL, phase string,
	expiresAt *time.Time,
	keyVersion uint64,
) {
	now := c.now()
	_ = c.updateCertStatus(ctx, zone, certID, func(d *store.ZoneCertificateData) {
		d.PendingOrderURL = orderURL
		d.PendingOrderPhase = phase
		d.PendingOrderExpiresAt = expiresAt
		d.PendingKeyVersion = keyVersion
		d.UpdatedAt = &now
	})
}

func (c *ZoneCertCoordinator) clearPendingOrder(ctx context.Context, zone dns.Name, certID string) {
	now := c.now()
	_ = c.updateCertStatus(ctx, zone, certID, func(d *store.ZoneCertificateData) {
		d.PendingOrderURL = ""
		d.PendingOrderPhase = ""
		d.PendingOrderExpiresAt = nil
		d.PendingKeyVersion = 0
		d.UpdatedAt = &now
	})
}

func parseOrderExpires(raw string, now time.Time) *time.Time {
	raw = strings.TrimSpace(raw)
	if raw != "" {
		if t, err := time.Parse(time.RFC3339, raw); err == nil && !t.IsZero() {
			u := t.UTC()
			return &u
		}
	}
	fallback := now.UTC().Add(24 * time.Hour)
	return &fallback
}

type signingKeyPlan struct {
	keyZone        dns.Name
	keyIsGlobal    bool
	keyID          string
	keyVersion     uint64
	previousKeyVer uint64
	staged         bool
	rotationReason string
}

func (c *ZoneCertCoordinator) prepareSigningKey(
	ctx context.Context,
	zone dns.Name,
	certID string,
	certRec store.ZoneCertificateRecord,
	profileCfg config.ZoneCertProfileConfig,
	forceKeyRotate bool,
) (*AsymmetricKey, signingKeyPlan, error) {
	keyID := certRec.Data.KeyID
	if keyID == "" {
		keyID = store.DefaultManagedKeyID
	}
	keyZone := resolveKeyZone(zone, certRec.Data.KeyZone, certRec.Data.KeyIsGlobal)

	mkRec, err := c.store.GetManagedKey(ctx, keyZone, keyID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, signingKeyPlan{}, ErrManagedKeyNotFound
		}
		return nil, signingKeyPlan{}, err
	}

	curVer := mkRec.Data.CurrentVersion
	curKeyVerRec, err := c.store.GetManagedKeyVersion(ctx, keyZone, keyID, curVer)
	if err != nil {
		return nil, signingKeyPlan{}, err
	}

	shouldRotate := forceKeyRotate ||
		certRec.Data.EffectiveRotateOnRenew() ||
		mkRec.Data.RotateOnRenew ||
		curKeyVerRec.Data.Status == store.ManagedKeyStatusCompromised

	if !shouldRotate {
		key, _, err := c.service.loadManagedKeyAsymmetric(ctx, keyZone, keyID, curVer)
		if err != nil {
			return nil, signingKeyPlan{}, err
		}
		return key, signingKeyPlan{
			keyZone:        keyZone,
			keyIsGlobal:    certRec.Data.KeyIsGlobal,
			keyID:          keyID,
			keyVersion:     curVer,
			previousKeyVer: curVer,
			staged:         false,
		}, nil
	}

	// Reuse an existing compatible staged version to avoid leaking vN+2, vN+3... across retries;
	// retire incompatible staged versions if the desired algorithm changed.
	algHint := mkRec.Data.Algorithm
	if algHint == "" {
		algHint = certRec.Data.KeyAlgorithm
	}
	if algHint == "" {
		algHint = profileCfg.DefaultKeyAlgorithm
	}
	alg, err := c.service.resolveAlgorithmForKey(algHint, profileCfg.PQCLeafSupported)
	if err != nil {
		return nil, signingKeyPlan{}, err
	}
	if err := ensureSigningAlgorithm(alg); err != nil {
		return nil, signingKeyPlan{}, err
	}

	reason := "rotate_on_renew"
	if forceKeyRotate {
		reason = "ca_reject_or_reissue"
	} else if curKeyVerRec.Data.Status == store.ManagedKeyStatusCompromised {
		reason = "key_compromise"
	}

	var incompatibleStaged []store.ManagedKeyVersionRecord
	var maxExistingKey uint64
	existingVers, lerr := c.store.ListManagedKeyVersions(ctx, keyZone, keyID)
	if lerr != nil {
		return nil, signingKeyPlan{}, lerr
	}
	for i := len(existingVers) - 1; i >= 0; i-- {
		v := existingVers[i]
		if v.KeyVersion > maxExistingKey {
			maxExistingKey = v.KeyVersion
		}
		if v.Data.Status != store.ManagedKeyStatusStaged {
			continue
		}
		if strings.EqualFold(v.Data.Algorithm, string(alg)) && !v.PrivateMissing {
			if stagedKey, _, serr := c.service.loadManagedKeyAsymmetric(ctx, keyZone, keyID, v.KeyVersion); serr == nil {
				return stagedKey, signingKeyPlan{
					keyZone:        keyZone,
					keyIsGlobal:    certRec.Data.KeyIsGlobal,
					keyID:          keyID,
					keyVersion:     v.KeyVersion,
					previousKeyVer: curVer,
					staged:         true,
					rotationReason: reason,
				}, nil
			}
		}
		incompatibleStaged = append(incompatibleStaged, v)
	}

	newKey, err := GenerateAsymmetricKey(alg, GenerateKeyOptions{AllowRSA16384Generate: c.service.allowRSA16384()})
	if err != nil {
		return nil, signingKeyPlan{}, err
	}

	nextVer := computeNextVersion(mkRec.Data.NextVersion, mkRec.Data.CurrentVersion, maxExistingKey)

	now := c.now()
	verData, verPriv, err := buildManagedKeyVersionPayloads(keyID, nextVer, newKey, store.ManagedKeyStatusStaged, false, reason, now)
	if err != nil {
		newKey.Clear()
		return nil, signingKeyPlan{}, err
	}
	defer verPriv.Clear()

	verItem, err := store.ManagedKeyVersionEditItem(keyZone, keyID, nextVer, verData, &verPriv, store.Version{})
	if err != nil {
		newKey.Clear()
		return nil, signingKeyPlan{}, err
	}
	defer clear(verItem.Private.Reveal())

	mkData := mkRec.Data
	mkData.NextVersion = nextVer + 1
	mkData.UpdatedAt = &now
	mkItem, err := store.ManagedKeyEditItem(keyZone, keyID, mkData, mkRec.Version)
	if err != nil {
		newKey.Clear()
		return nil, signingKeyPlan{}, err
	}

	items := make([]store.EditItem, 0, len(incompatibleStaged)+2)
	for _, stale := range incompatibleStaged {
		staleData := stale.Data
		staleData.Status = store.ManagedKeyStatusRetired
		staleData.ReplacedAt = &now
		staleItem, serr := store.ManagedKeyVersionEditItem(keyZone, keyID, stale.KeyVersion, staleData, nil, stale.Version)
		if serr != nil {
			newKey.Clear()
			return nil, signingKeyPlan{}, serr
		}
		items = append(items, staleItem)
	}
	items = append(items, verItem, mkItem)

	if _, err := c.store.Commit(ctx, store.Edit{
		Source: store.SourceServer,
		Items:  items,
	}); err != nil {
		newKey.Clear()
		return nil, signingKeyPlan{}, err
	}

	return newKey, signingKeyPlan{
		keyZone:        keyZone,
		keyIsGlobal:    certRec.Data.KeyIsGlobal,
		keyID:          keyID,
		keyVersion:     nextVer,
		previousKeyVer: curVer,
		staged:         true,
		rotationReason: reason,
	}, nil
}

type pendingChallenge struct {
	authzURL    string
	chal        ACMEChallenge
	fqdn        dns.Name
	txtValue    string
	txtRData    []byte
	isPersist01 bool
}

type publishedChallengeTXT struct {
	fqdn     dns.Name
	certID   string
	values   []string
	rdatas   [][]byte
	isPers01 bool
}

func (c *ZoneCertCoordinator) satisfyOrderAuthorizations(
	ctx context.Context,
	zone dns.Name,
	certID string,
	client *ZoneACMEClient,
	dir ACMEDirectory,
	accKey *AsymmetricKey,
	accountURL, thumbprint string,
	profileCfg config.ZoneCertProfileConfig,
	checker *dns.DelegationChecker,
	order ACMEOrder,
) error {
	chalType := strings.ToLower(strings.TrimSpace(profileCfg.ChallengeType))
	if chalType == "" {
		chalType = config.ACMEChallengeDNS01
	}

	var pending []pendingChallenge
	for _, authzURL := range order.Authorizations {
		authz, retryAfter, err := client.GetAuthorization(ctx, dir, accKey, accountURL, authzURL)
		if err != nil {
			return err
		}
		if retryAfter > c.maxInlinePollWait {
			return &DeferredRetryError{RetryAfter: retryAfter, Phase: "pending", Reason: "authorization Retry-After"}
		}
		if authz.Status == "valid" {
			continue
		}
		if authz.Status != "pending" {
			return fmt.Errorf("%w: authorization %s has status %q", ErrChallengeFailed, authz.Identifier.Value, authz.Status)
		}

		chosen := findChallengeByType(authz.Challenges, chalType)
		if chosen == nil {
			return fmt.Errorf("%w: CA did not offer %s challenge for %s", ErrChallengeFailed, chalType, authz.Identifier.Value)
		}

		var fqdnStr, txtVal string
		switch chalType {
		case config.ACMEChallengeDNS01:
			if !validACMEToken(chosen.Token) {
				return fmt.Errorf("%w: invalid dns-01 challenge token", ErrChallengeFailed)
			}
			fqdnStr, txtVal = ComputeDNS01Record(authz.Identifier.Value, chosen.Token, thumbprint)
		case config.ACMEChallengeDNSAccount01:
			if !validACMEToken(chosen.Token) {
				return fmt.Errorf("%w: invalid dns-account-01 challenge token", ErrChallengeFailed)
			}
			fqdnStr, txtVal = ComputeDNSAccount01Record(authz.Identifier.Value, chosen.Token, thumbprint, accountURL)
		case config.ACMEChallengeDNSPersist01:
			issuer := selectPersistIssuer(chosen.IssuerDomainNames, profileCfg.CAAIdentities, dir.Meta.CAAIdentities)
			if issuer == "" {
				return fmt.Errorf("%w: dns-persist-01 requires an issuer domain name", ErrChallengeFailed)
			}
			fqdnStr, txtVal = ComputeDNSPersist01Record(authz.Identifier.Value, issuer, accountURL, authz.Wildcard)
		default:
			return fmt.Errorf("%w: unsupported challenge type %q", ErrChallengeFailed, chalType)
		}

		fqdn, err := dns.ParseName(fqdnStr)
		if err != nil {
			return fmt.Errorf("%w: invalid challenge FQDN %q: %w", ErrChallengeFailed, fqdnStr, err)
		}
		if !fqdn.Lower().IsSubdomainOf(zone.Lower()) {
			return fmt.Errorf("%w: challenge FQDN %s is outside zone %s", ErrChallengeFailed, fqdn, zone)
		}

		pending = append(pending, pendingChallenge{
			authzURL:    authzURL,
			chal:        *chosen,
			fqdn:        fqdn.Lower(),
			txtValue:    txtVal,
			txtRData:    encodeTXTRData(txtVal),
			isPersist01: chalType == config.ACMEChallengeDNSPersist01,
		})
	}

	if len(pending) == 0 {
		return nil
	}

	// Publish ALL challenge TXT values simultaneously in a single atomic SQLite commit,
	// preserving any existing external TXT records at the same owner name.
	published, commitRes, err := c.publishChallengeTXTs(ctx, zone, certID, pending)
	if err != nil {
		return err
	}

	succeeded := false
	keepTXTsForDeferred := false
	defer func() {
		if keepTXTsForDeferred {
			return
		}
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		// Always remove dns-01 and dns-account-01 TXTs; keep dns-persist-01 only on success.
		var toClean []publishedChallengeTXT
		for _, p := range published {
			if p.isPers01 && succeeded {
				continue
			}
			toClean = append(toClean, p)
		}
		if len(toClean) > 0 {
			if cerr := c.cleanupChallengeTXTs(cleanupCtx, zone, toClean); cerr != nil && c.logger != nil {
				c.logger.Warn("failed to clean up ACME challenge TXT records",
					ulog.String("zone", zone.String()),
					ulog.String("error", cerr.Error()))
			}
		}
	}()

	// Wait for replication to connected peers with a strict timeout so rolling upgrades
	// (v5 <-> v4) or slow peers never deadlock issuance.
	if c.quorum != nil && (commitRes.Seq > 0 || !commitRes.Version.IsZero()) {
		repCtx, cancel := context.WithTimeout(ctx, c.replicationTimeout)
		var repErr error
		if p, ok := c.quorum.(interface {
			WaitPeerReplicationForVersion(ctx context.Context, origin store.ServerID, seq uint64, ver store.Version) error
		}); ok {
			repErr = p.WaitPeerReplicationForVersion(repCtx, commitRes.Origin, commitRes.Seq, commitRes.Version)
		} else {
			repErr = c.quorum.WaitPeerReplication(repCtx, commitRes.Origin, commitRes.Seq)
		}
		cancel()
		if repErr != nil && ctx.Err() == nil && c.logger != nil {
			c.logger.Warn("peer replication wait timed out before signaling ACME challenge; proceeding",
				ulog.String("zone", zone.String()),
				ulog.String("error", repErr.Error()))
		}
	}

	// When delegation check is active (iterative/resolvers), confirm TXT visibility via LookupTXT.
	if checker != nil && checker.Mode() != dns.DelegationModeDisabled {
		if err := c.waitForTXTVisibility(ctx, checker, published); err != nil {
			return err
		}
	}

	// Trigger validation for every pending challenge (never re-triggering a failed challenge).
	// If any challenge returns a deferred Retry-After, continue triggering all remaining
	// pending challenges so multi-SAN orders are not left half-triggered before deferring.
	var maxDeferredRetry time.Duration
	for _, pc := range pending {
		_, retryAfter, err := client.RespondChallenge(ctx, dir, accKey, accountURL, pc.chal.URL)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrChallengeFailed, err)
		}
		if retryAfter > c.maxInlinePollWait && retryAfter > maxDeferredRetry {
			maxDeferredRetry = retryAfter
		}
	}
	if maxDeferredRetry > 0 {
		keepTXTsForDeferred = true
		return &DeferredRetryError{RetryAfter: maxDeferredRetry, Phase: "challenge", Reason: "challenge Retry-After"}
	}

	// Poll every pending authorization until valid.
	for _, pc := range pending {
		if err := c.pollAuthorizationUntilValid(ctx, client, dir, accKey, accountURL, pc.authzURL); err != nil {
			if errors.Is(err, ErrACMEDeferredRetry) {
				keepTXTsForDeferred = true
			}
			return err
		}
	}
	succeeded = true
	return nil
}

func findChallengeByType(chals []ACMEChallenge, chalType string) *ACMEChallenge {
	for i := range chals {
		if strings.EqualFold(chals[i].Type, chalType) {
			return &chals[i]
		}
	}
	return nil
}

func selectPersistIssuer(offered, profileCAA, dirCAA []string) string {
	for _, list := range [][]string{offered, profileCAA, dirCAA} {
		for _, id := range list {
			id = strings.TrimSpace(id)
			if id != "" {
				return id
			}
		}
	}
	return ""
}

func (c *ZoneCertCoordinator) publishChallengeTXTs(
	ctx context.Context,
	zone dns.Name,
	certID string,
	pending []pendingChallenge,
) ([]publishedChallengeTXT, store.Result, error) {
	// Group pending TXT values by FQDN preserving insertion order.
	var order []dns.Name
	byFQDN := make(map[string]*publishedChallengeTXT)
	for _, pc := range pending {
		k := pc.fqdn.Lower().String()
		entry, ok := byFQDN[k]
		if !ok {
			entry = &publishedChallengeTXT{
				fqdn:     pc.fqdn.Lower(),
				certID:   certID,
				isPers01: pc.isPersist01,
			}
			byFQDN[k] = entry
			order = append(order, pc.fqdn.Lower())
		}
		if !slices.Contains(entry.values, pc.txtValue) {
			entry.values = append(entry.values, pc.txtValue)
			entry.rdatas = append(entry.rdatas, pc.txtRData)
		}
	}

	for range maxCommitConflictRetries {
		items := make([]store.EditItem, 0, len(order))
		actuallyAdded := make([]publishedChallengeTXT, 0, len(order))

		for _, fqdn := range order {
			entry := byFQDN[fqdn.String()]
			rrKey := store.RRsetKey(zone, fqdn, dns.TypeTXT)

			var (
				base      store.Version
				existing  [][]byte
				ttl       = defaultChallengeTTL
				meta      store.RRsetMeta
				addedVals []string
				addedRaw  [][]byte
			)
			if curItem, err := c.store.Item(ctx, rrKey); err == nil && curItem.Value.RRset != nil {
				base = curItem.Version
				ttl = curItem.Value.RRset.TTL
				if ttl == 0 {
					ttl = defaultChallengeTTL
				}
				if curItem.Value.Meta != nil {
					meta = *curItem.Value.Meta
				}
				for rec := range curItem.Value.RRset.Records() {
					existing = append(existing, bytes.Clone(rec.Data))
				}
			} else if err != nil && !errors.Is(err, store.ErrNotFound) {
				return nil, store.Result{}, err
			}

			merged := slices.Clone(existing)
			for i, rd := range entry.rdatas {
				if !containsBytes(merged, rd) {
					merged = append(merged, rd)
					addedVals = append(addedVals, entry.values[i])
					addedRaw = append(addedRaw, rd)
				}
			}

			if len(addedVals) == 0 {
				continue
			}

			// Track server-owned values keyed by (self server_id, cert_id) in comment marker
			// (for per-certificate deferred cleanup and orphan cleanup on restart without
			// interfering with other certificates or active nodes) while preserving any
			// pre-existing user comment.
			if !entry.isPers01 {
				meta.Comment = appendChallengeMarker(meta.Comment, c.store.ServerID().String(), certID, addedVals)
			}

			rrset, err := dns.NewRRset(fqdn, dns.TypeTXT, ttl, merged)
			if err != nil {
				return nil, store.Result{}, fmt.Errorf("cert: build challenge TXT RRset for %s: %w", fqdn, err)
			}
			var metaPtr *store.RRsetMeta
			if !meta.IsZero() {
				mCopy := meta
				metaPtr = &mCopy
			}
			items = append(items, store.EditItem{
				Key:   rrKey,
				Base:  base,
				Value: store.Value{RRset: &rrset, Meta: metaPtr},
			})
			actuallyAdded = append(actuallyAdded, publishedChallengeTXT{
				fqdn:     fqdn,
				certID:   certID,
				values:   addedVals,
				rdatas:   addedRaw,
				isPers01: entry.isPers01,
			})
		}

		if len(items) == 0 {
			return nil, store.Result{}, nil
		}

		res, err := c.store.Commit(ctx, store.Edit{
			Source: store.SourceServer,
			Items:  items,
		})
		if err != nil {
			var conflict *store.ConflictError
			if errors.As(err, &conflict) {
				continue
			}
			return nil, store.Result{}, err
		}
		return actuallyAdded, res, nil
	}
	return nil, store.Result{}, errors.New("cert: too many conflicts publishing ACME challenge TXT records")
}

func (c *ZoneCertCoordinator) cleanupChallengeTXTs(ctx context.Context, zone dns.Name, published []publishedChallengeTXT) error {
	if len(published) == 0 {
		return nil
	}

	type fqdnCleanup struct {
		fqdn      dns.Name
		rdatas    [][]byte
		byCertID  map[string][]string
		certOrder []string
	}
	var fqdnOrder []dns.Name
	grouped := make(map[string]*fqdnCleanup, len(published))
	for _, p := range published {
		key := p.fqdn.Lower().String()
		g, ok := grouped[key]
		if !ok {
			g = &fqdnCleanup{
				fqdn:     p.fqdn.Lower(),
				byCertID: make(map[string][]string),
			}
			grouped[key] = g
			fqdnOrder = append(fqdnOrder, g.fqdn)
		}
		for _, rd := range p.rdatas {
			if !containsBytes(g.rdatas, rd) {
				g.rdatas = append(g.rdatas, rd)
			}
		}
		if _, exists := g.byCertID[p.certID]; !exists {
			g.certOrder = append(g.certOrder, p.certID)
		}
		for _, v := range p.values {
			if !slices.Contains(g.byCertID[p.certID], v) {
				g.byCertID[p.certID] = append(g.byCertID[p.certID], v)
			}
		}
	}

	selfID := c.store.ServerID().String()
	for range maxCommitConflictRetries {
		var items []store.EditItem
		for _, fqdn := range fqdnOrder {
			grp := grouped[fqdn.String()]
			rrKey := store.RRsetKey(zone, fqdn, dns.TypeTXT)
			curItem, err := c.store.Item(ctx, rrKey)
			if errors.Is(err, store.ErrNotFound) || curItem.Value.RRset == nil {
				continue
			}
			if err != nil {
				return err
			}

			var updatedComment string
			commentChanged := false
			if curItem.Value.Meta != nil {
				updatedComment = curItem.Value.Meta.Comment
				for _, cid := range grp.certOrder {
					updatedComment = removeChallengeMarkerValues(updatedComment, selfID, cid, grp.byCertID[cid])
				}
				commentChanged = updatedComment != curItem.Value.Meta.Comment
			}

			// Do not delete a TXT rdata if another certificate or node marker still owns it.
			var stillReferenced [][]byte
			if updatedComment != "" {
				_, remGroups := splitChallengeMarker(updatedComment)
				for _, rg := range remGroups {
					for _, v := range rg.values {
						rd := encodeTXTRData(v)
						if !containsBytes(stillReferenced, rd) {
							stillReferenced = append(stillReferenced, rd)
						}
					}
				}
			}

			var remaining [][]byte
			removedAny := false
			for rec := range curItem.Value.RRset.Records() {
				if containsBytes(grp.rdatas, rec.Data) && !containsBytes(stillReferenced, rec.Data) {
					removedAny = true
					continue
				}
				remaining = append(remaining, bytes.Clone(rec.Data))
			}
			if !removedAny && !commentChanged {
				continue
			}

			if len(remaining) == 0 {
				// Delete the entire RRset cleanly when no external TXTs remain.
				items = append(items, store.EditItem{
					Key:  rrKey,
					Base: curItem.Version,
				})
				continue
			}

			// Preserve remaining external/other-cert TXTs and strip only the target (server_id, cert_id) marker values.
			var metaPtr *store.RRsetMeta
			if curItem.Value.Meta != nil {
				m := *curItem.Value.Meta
				m.Comment = updatedComment
				if !m.IsZero() {
					metaPtr = &m
				}
			}
			rrset, err := dns.NewRRset(fqdn, dns.TypeTXT, curItem.Value.RRset.TTL, remaining)
			if err != nil {
				return err
			}
			items = append(items, store.EditItem{
				Key:   rrKey,
				Base:  curItem.Version,
				Value: store.Value{RRset: &rrset, Meta: metaPtr},
			})
		}

		if len(items) == 0 {
			return nil
		}
		_, err := c.store.Commit(ctx, store.Edit{
			Source: store.SourceServer,
			Items:  items,
		})
		if err != nil {
			var conflict *store.ConflictError
			if errors.As(err, &conflict) {
				continue
			}
			return err
		}
		return nil
	}
	return errors.New("cert: too many conflicts cleaning up ACME challenge TXT records")
}

// CleanupOrphanChallenges scans all live zones on startup for TXT RRsets left behind by
// interrupted server challenge runs belonging to THIS server (selfID) and removes only
// orphaned TXT values while preserving external TXT records, challenges from other active
// nodes, and challenges belonging to unexpired deferred orders in the "challenge" phase.
func (c *ZoneCertCoordinator) CleanupOrphanChallenges(ctx context.Context) (int, error) {
	zones := c.store.ZoneInfos()
	removedTotal := 0
	for _, zi := range zones {
		if ctx.Err() != nil {
			return removedTotal, ctx.Err()
		}
		if store.NormalizeZoneKind(zi.Kind) != store.ZoneKindPrimary {
			continue
		}
		removed, err := c.cleanupZoneOrphanChallenges(ctx, zi.Zone.Lower())
		removedTotal += removed
		if err != nil {
			return removedTotal, err
		}
	}
	return removedTotal, nil
}

func (c *ZoneCertCoordinator) cleanupZoneOrphanChallenges(ctx context.Context, z dns.Name) (int, error) {
	now := c.now()
	certs, err := c.store.ListZoneCertificates(ctx, &z)
	if err != nil {
		return 0, err
	}
	activeDeferred := make(map[string]struct{})
	for _, certRec := range certs {
		if certRec.Data.PendingOrderURL != "" &&
			certRec.Data.PendingOrderPhase == "challenge" &&
			certRec.Data.PendingOrderExpiresAt != nil &&
			certRec.Data.PendingOrderExpiresAt.After(now) {
			activeDeferred[certRec.CertID] = struct{}{}
		}
	}
	return c.cleanupZoneOrphanChallengesFiltered(ctx, z, func(g challengeMarkerGroup) bool {
		if g.certID != "" {
			if _, keep := activeDeferred[g.certID]; keep {
				return false
			}
		}
		return true
	})
}

func (c *ZoneCertCoordinator) cleanupCertOrphanChallenges(ctx context.Context, z dns.Name, certID string) (int, error) {
	return c.cleanupZoneOrphanChallengesFiltered(ctx, z, func(g challengeMarkerGroup) bool {
		return g.certID == certID
	})
}

func (c *ZoneCertCoordinator) cleanupZoneOrphanChallengesFiltered(
	ctx context.Context,
	z dns.Name,
	shouldClean func(challengeMarkerGroup) bool,
) (int, error) {
	selfID := c.store.ServerID().String()
	items, err := c.store.Items(ctx, store.Query{
		Kind: store.KindRRset,
		Zone: &z,
		View: "",
	})
	if err != nil {
		return 0, err
	}
	var toClean []publishedChallengeTXT
	for _, it := range items {
		if it.Key.Type != dns.TypeTXT || it.Value.RRset == nil || it.Value.Meta == nil {
			continue
		}
		_, groups := splitChallengeMarker(it.Value.Meta.Comment)
		for _, g := range groups {
			if g.serverID != selfID || len(g.values) == 0 || !shouldClean(g) {
				continue
			}
			rdatas := make([][]byte, 0, len(g.values))
			for _, v := range g.values {
				rdatas = append(rdatas, encodeTXTRData(v))
			}
			toClean = append(toClean, publishedChallengeTXT{
				fqdn:   it.Key.Name.Lower(),
				certID: g.certID,
				values: g.values,
				rdatas: rdatas,
			})
		}
	}
	if len(toClean) == 0 {
		return 0, nil
	}
	if err := c.cleanupChallengeTXTs(ctx, z, toClean); err != nil {
		return 0, err
	}
	removed := 0
	for _, p := range toClean {
		removed += len(p.values)
	}
	return removed, nil
}

func (c *ZoneCertCoordinator) waitForTXTVisibility(ctx context.Context, checker *dns.DelegationChecker, published []publishedChallengeTXT) error {
	for attempt := 0; attempt < c.txtPropagateTries; attempt++ {
		allVisible := true
		for _, p := range published {
			found, err := checker.LookupTXT(ctx, p.fqdn)
			if err != nil {
				allVisible = false
				break
			}
			for _, want := range p.values {
				if !slices.Contains(found, want) {
					allVisible = false
					break
				}
			}
			if !allVisible {
				break
			}
		}
		if allVisible {
			return nil
		}
		if attempt+1 < c.txtPropagateTries {
			if err := sleepContext(ctx, c.txtPropagateWait); err != nil {
				return err
			}
		}
	}
	// Best-effort visibility check: log and proceed to let the CA perform authoritative validation.
	if c.logger != nil {
		c.logger.Warn("ACME challenge TXT records not yet confirmed via LookupTXT; proceeding to CA validation")
	}
	return nil
}

func (c *ZoneCertCoordinator) pollAuthorizationUntilValid(
	ctx context.Context,
	client *ZoneACMEClient,
	dir ACMEDirectory,
	accKey *AsymmetricKey,
	accountURL, authzURL string,
) error {
	for attempt := 0; attempt < c.maxPollAttempts; attempt++ {
		authz, retryAfter, err := client.GetAuthorization(ctx, dir, accKey, accountURL, authzURL)
		if err != nil {
			return err
		}
		switch authz.Status {
		case "valid":
			return nil
		case "invalid", "deactivated", "expired", "revoked":
			for _, ch := range authz.Challenges {
				if ch.Error != nil {
					return fmt.Errorf("%w: authorization %s: %w", ErrChallengeFailed, authz.Status, ch.Error)
				}
			}
			return fmt.Errorf("%w: authorization ended with status %q", ErrChallengeFailed, authz.Status)
		case "pending", "processing":
			wait := retryAfter
			if wait <= 0 {
				wait = c.pollInterval
			}
			if wait > c.maxInlinePollWait {
				return &DeferredRetryError{RetryAfter: wait, Phase: "challenge", Reason: "authorization poll Retry-After"}
			}
			if err := sleepContext(ctx, wait); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%w: unexpected authorization status %q", ErrChallengeFailed, authz.Status)
		}
	}
	return fmt.Errorf("%w: timed out waiting for ACME authorization", ErrChallengeFailed)
}

func (c *ZoneCertCoordinator) pollOrderUntil(
	ctx context.Context,
	client *ZoneACMEClient,
	dir ACMEDirectory,
	accKey *AsymmetricKey,
	accountURL, orderURL string,
	wantStatuses ...string,
) (ACMEOrder, error) {
	for attempt := 0; attempt < c.maxPollAttempts; attempt++ {
		order, retryAfter, err := client.GetOrder(ctx, dir, accKey, accountURL, orderURL)
		if err != nil {
			return ACMEOrder{}, err
		}
		if slices.Contains(wantStatuses, order.Status) {
			return order, nil
		}
		switch order.Status {
		case "invalid":
			if order.Error != nil {
				return order, fmt.Errorf("cert: order invalid: %w", order.Error)
			}
			return order, errors.New("cert: ACME order became invalid")
		case "pending", "processing", "ready":
			wait := retryAfter
			if wait <= 0 {
				wait = c.pollInterval
			}
			if wait > c.maxInlinePollWait {
				return order, &DeferredRetryError{RetryAfter: wait, OrderURL: orderURL, Reason: "order poll Retry-After"}
			}
			if err := sleepContext(ctx, wait); err != nil {
				return ACMEOrder{}, err
			}
		default:
			return order, fmt.Errorf("cert: unexpected ACME order status %q", order.Status)
		}
	}
	return ACMEOrder{}, errors.New("cert: timed out waiting for ACME order")
}

func (c *ZoneCertCoordinator) promoteIssuedCertificate(
	ctx context.Context,
	zone dns.Name,
	certID, profileName, acmeProfile, orderURL, certURL string,
	parsed parsedZoneCertChain,
	signingKey *AsymmetricKey,
	plan signingKeyPlan,
) error {
	pqcFmt := keyStoragePQCFormat(signingKey)
	privPEM, err := MarshalPrivateKeyPEM(signingKey, ExportKeyOptions{PQCFormat: pqcFmt})
	if err != nil {
		return err
	}
	defer clear(privPEM)
	pubPEM, err := MarshalPublicKeyPEM(signingKey)
	if err != nil {
		return err
	}

	hashes := ComputeZoneCertHashes(privPEM, pubPEM, parsed.certPEM, parsed.chainPEM, parsed.fullchainPEM)
	etag := FormatETag(hashes.BundleSHA256)
	now := c.now()
	nb := parsed.leaf.NotBefore.UTC()
	na := parsed.leaf.NotAfter.UTC()

	for range maxCommitConflictRetries {
		certRec, err := c.store.GetZoneCertificate(ctx, zone, certID)
		if err != nil {
			return err
		}
		maxExistingCert, err := maxExistingCertVersion(ctx, c.store, zone, certID)
		if err != nil {
			return err
		}
		nextCertVer := computeNextVersion(certRec.Data.NextVersion, certRec.Data.CurrentVersion, maxExistingCert)

		var items []store.EditItem

		// 1. Mark previous certificate version as replaced.
		if certRec.Data.CurrentVersion > 0 {
			if prevCertVer, perr := c.store.GetZoneCertificateVersion(ctx, zone, certID, certRec.Data.CurrentVersion); perr == nil {
				prevData := prevCertVer.Data
				prevData.ReplacedAt = &now
				prevItem, err := store.ZoneCertificateVersionEditItem(zone, certID, prevCertVer.CertVersion, prevData, prevCertVer.Version)
				if err != nil {
					return err
				}
				items = append(items, prevItem)
			}
		}

		// 2. Write new KindZoneCertificateVersion.
		keyZoneStr := ""
		if !plan.keyIsGlobal {
			keyZoneStr = plan.keyZone.String()
		}
		newCertVerData := store.ZoneCertificateVersionData{
			CertID:       certID,
			Version:      nextCertVer,
			Mode:         store.ZoneCertModeACME,
			Profile:      profileName,
			ACMEProfile:  acmeProfile,
			KeyZone:      keyZoneStr,
			KeyIsGlobal:  plan.keyIsGlobal,
			KeyID:        plan.keyID,
			KeyVersion:   plan.keyVersion,
			KeyAlgorithm: string(signingKey.Algorithm),
			SANs:         parsed.sans,
			Issuer:       parsed.leaf.Issuer.String(),
			Subject:      parsed.leaf.Subject.String(),
			Serial:       parsed.serialHex,
			NotBefore:    &nb,
			NotAfter:     &na,
			CertPEM:      string(parsed.certPEM),
			ChainPEM:     string(parsed.chainPEM),
			FullchainPEM: string(parsed.fullchainPEM),
			PublicKeyPEM: string(pubPEM),
			Hashes:       hashes,
			ETag:         etag,
			OrderURL:     orderURL,
			CertURL:      certURL,
			ARICertID:    parsed.ariCertID,
			IssuedAt:     &now,
		}
		newCertVerItem, err := store.ZoneCertificateVersionEditItem(zone, certID, nextCertVer, newCertVerData, store.Version{})
		if err != nil {
			return err
		}
		items = append(items, newCertVerItem)

		// 3. Update KindZoneCertificate to active pointing to M+1 and (key_id, key_version).
		certData := certRec.Data
		certData.Status = store.ZoneCertStatusActive
		certData.CurrentVersion = nextCertVer
		certData.NextVersion = nextCertVer + 1
		certData.KeyZone = keyZoneStr
		certData.KeyIsGlobal = plan.keyIsGlobal
		certData.KeyID = plan.keyID
		certData.KeyVersion = plan.keyVersion
		certData.KeyAlgorithm = string(signingKey.Algorithm)
		certData.SANs = parsed.sans
		certData.Issuer = parsed.leaf.Issuer.String()
		certData.Serial = parsed.serialHex
		certData.NotBefore = &nb
		certData.NotAfter = &na
		certData.Hashes = &hashes
		certData.ETag = etag
		certData.LastError = ""
		certData.LastErrorCode = ""
		certData.FailureCount = 0
		certData.LastAttemptAt = &now
		certData.NextAttemptAt = nil
		certData.ARIWindow = nil
		certData.NextARICheckAt = nil
		certData.PendingOrderURL = ""
		certData.PendingOrderPhase = ""
		certData.PendingOrderExpiresAt = nil
		certData.PendingKeyVersion = 0
		certData.UpdatedAt = &now

		certItem, err := store.ZoneCertificateEditItem(zone, certID, certData, certRec.Version)
		if err != nil {
			return err
		}
		items = append(items, certItem)

		// 4. If a new key version was staged (vN+1), promote it without ever regressing CurrentVersion
		// under concurrency with RotateManagedKey, retiring the actual prior CurrentVersion.
		if plan.staged {
			mkRec, err := c.store.GetManagedKey(ctx, plan.keyZone, plan.keyID)
			if err != nil {
				return err
			}
			stagedVerRec, err := c.store.GetManagedKeyVersion(ctx, plan.keyZone, plan.keyID, plan.keyVersion)
			if err != nil {
				return err
			}
			actualCurrent := mkRec.Data.CurrentVersion
			if plan.keyVersion > actualCurrent {
				stagedData := stagedVerRec.Data
				stagedData.Status = store.ManagedKeyStatusActive
				stagedData.ActivatedAt = &now
				stagedItem, err := store.ManagedKeyVersionEditItem(plan.keyZone, plan.keyID, plan.keyVersion, stagedData, nil, stagedVerRec.Version)
				if err != nil {
					return err
				}
				items = append(items, stagedItem)

				if actualCurrent > 0 {
					if prevKeyVer, perr := c.store.GetManagedKeyVersion(ctx, plan.keyZone, plan.keyID, actualCurrent); perr == nil && prevKeyVer.Data.Status == store.ManagedKeyStatusActive {
						prevData := prevKeyVer.Data
						prevData.Status = store.ManagedKeyStatusRetired
						prevData.ReplacedAt = &now
						prevItem, err := store.ManagedKeyVersionEditItem(plan.keyZone, plan.keyID, actualCurrent, prevData, nil, prevKeyVer.Version)
						if err != nil {
							return err
						}
						items = append(items, prevItem)
					}
				}

				mkData := mkRec.Data
				mkData.Algorithm = string(signingKey.Algorithm)
				mkData.KeyBits = signingKey.info.KeyBits
				mkData.CurrentVersion = plan.keyVersion
				if mkData.NextVersion <= plan.keyVersion {
					mkData.NextVersion = plan.keyVersion + 1
				}
				mkData.LastRotatedAt = &now
				mkData.LastRotationReason = plan.rotationReason
				mkData.UpdatedAt = &now
				mkItem, err := store.ManagedKeyEditItem(plan.keyZone, plan.keyID, mkData, mkRec.Version)
				if err != nil {
					return err
				}
				items = append(items, mkItem)
			} else if stagedVerRec.Data.Status == store.ManagedKeyStatusStaged {
				// Concurrent RotateManagedKey already promoted a newer or equal CurrentVersion.
				// Never regress CurrentVersion; mark the used staged version retired (or active if equal).
				stagedData := stagedVerRec.Data
				stagedData.ActivatedAt = &now
				if plan.keyVersion < actualCurrent {
					stagedData.Status = store.ManagedKeyStatusRetired
					stagedData.ReplacedAt = &now
				} else {
					stagedData.Status = store.ManagedKeyStatusActive
				}
				stagedItem, err := store.ManagedKeyVersionEditItem(plan.keyZone, plan.keyID, plan.keyVersion, stagedData, nil, stagedVerRec.Version)
				if err != nil {
					return err
				}
				items = append(items, stagedItem)
			}
		}

		_, err = c.store.Commit(ctx, store.Edit{
			Source: store.SourceServer,
			Items:  items,
		})
		if err != nil {
			var conflict *store.ConflictError
			if errors.As(err, &conflict) {
				continue
			}
			return err
		}
		return nil
	}
	return errors.New("cert: too many conflicts promoting issued certificate")
}

func deferredRetryPhase(err error, fallback string) string {
	var defErr *DeferredRetryError
	if errors.As(err, &defErr) && defErr.Phase != "" {
		return defErr.Phase
	}
	return fallback
}

func orderMatchesExpected(order ACMEOrder, sans []string, acmeProfile string) bool {
	if order.Profile != "" && acmeProfile != "" && !strings.EqualFold(strings.TrimSpace(order.Profile), strings.TrimSpace(acmeProfile)) {
		return false
	}
	want := make([]string, 0, len(sans))
	for _, s := range sans {
		norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
		if norm != "" && !slices.Contains(want, norm) {
			want = append(want, norm)
		}
	}
	got := make([]string, 0, len(order.Identifiers))
	for _, id := range order.Identifiers {
		if id.Type != "" && !strings.EqualFold(strings.TrimSpace(id.Type), "dns") {
			return false
		}
		norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(id.Value), "."))
		if norm != "" && !slices.Contains(got, norm) {
			got = append(got, norm)
		}
	}
	slices.Sort(want)
	slices.Sort(got)
	return slices.Equal(want, got)
}

func (c *ZoneCertCoordinator) recordDeferredStatus(
	ctx context.Context,
	zone dns.Name,
	certID string,
	cause error,
	retryAfter time.Duration,
) {
	now := c.now()
	delay := retryAfter
	if delay <= 0 {
		delay = c.pollInterval
	}
	nextAt := now.Add(delay)
	_ = c.updateCertStatus(ctx, zone, certID, func(d *store.ZoneCertificateData) {
		if d.CurrentVersion > 0 {
			d.Status = store.ZoneCertStatusRenewing
		} else {
			d.Status = store.ZoneCertStatusIssuing
		}
		d.LastError = cause.Error()
		d.LastErrorCode = "retry_after_deferred"
		d.LastAttemptAt = &now
		d.NextAttemptAt = &nextAt
		d.UpdatedAt = &now
	})
}

func (c *ZoneCertCoordinator) recordErrorStatus(
	ctx context.Context,
	zone dns.Name,
	certID, profileName, code string,
	cause error,
	retryAfter time.Duration,
) {
	now := c.now()
	_ = c.updateCertStatus(ctx, zone, certID, func(d *store.ZoneCertificateData) {
		// Preserve Status: active while the currently issued certificate is still valid
		// (unexpired); transition to error only when no valid unexpired version exists.
		hasValidCert := d.CurrentVersion > 0 && d.NotAfter != nil && now.Before(*d.NotAfter)
		if hasValidCert {
			d.Status = store.ZoneCertStatusActive
		} else {
			d.Status = store.ZoneCertStatusError
		}
		d.LastError = cause.Error()
		d.LastErrorCode = code
		d.FailureCount++
		d.LastAttemptAt = &now
		delay := retryAfter
		if delay <= 0 {
			delay = delegationBackoff(d.FailureCount - 1)
		}
		nextAt := now.Add(delay)
		d.NextAttemptAt = &nextAt
		d.UpdatedAt = &now
	})
	c.emitIssuanceMetric(profileName, "error")
}

func (c *ZoneCertCoordinator) updateCertStatus(
	ctx context.Context,
	zone dns.Name,
	certID string,
	mutate func(*store.ZoneCertificateData),
) error {
	for range maxCommitConflictRetries {
		rec, err := c.store.GetZoneCertificate(ctx, zone, certID)
		if err != nil {
			return err
		}
		data := rec.Data
		mutate(&data)
		item, err := store.ZoneCertificateEditItem(zone, certID, data, rec.Version)
		if err != nil {
			return err
		}
		_, err = c.store.Commit(ctx, store.Edit{
			Source: store.SourceServer,
			Items:  []store.EditItem{item},
		})
		if err != nil {
			var conflict *store.ConflictError
			if errors.As(err, &conflict) {
				continue
			}
			return err
		}
		return nil
	}
	return nil
}

func delegationBackoff(failures int) time.Duration {
	if failures < 0 {
		failures = 0
	}
	if failures >= len(delegationBackoffSchedule) {
		return delegationBackoffSchedule[len(delegationBackoffSchedule)-1]
	}
	return delegationBackoffSchedule[failures]
}

func resolveKeyZone(certZone dns.Name, keyZoneStr string, isGlobal bool) dns.Name {
	if isGlobal {
		return dns.Name{}
	}
	if keyZoneStr != "" {
		if parsed, err := dns.ParseName(keyZoneStr); err == nil {
			return parsed.Lower()
		}
	}
	return certZone.Lower()
}

// encodeTXTRData encodes a string as RFC 1035 §3.3.14 wire-format TXT RDATA
// (one or more length-prefixed <character-string> chunks of at most 255 bytes each).
func encodeTXTRData(s string) []byte {
	b := []byte(s)
	if len(b) == 0 {
		return []byte{0}
	}
	out := make([]byte, 0, len(b)+(len(b)/255)+1)
	for len(b) > 0 {
		n := min(len(b), 255)
		out = append(out, byte(n))
		out = append(out, b[:n]...)
		b = b[n:]
	}
	return out
}

func containsBytes(list [][]byte, target []byte) bool {
	for _, item := range list {
		if bytes.Equal(item, target) {
			return true
		}
	}
	return false
}

// Structured server challenge marker stored inside RRsetMeta.Comment:
//
//	udns-zone-cert-challenge:<server_id>:<cert_id>:<b64>[,<b64>...][;<server_id2>:<cert_id2>:<b64>...]
//
// Legacy markers in the previous <server_id>:<b64>[,<b64>...] format (with empty cert_id)
// are also accepted on read for backwards compatibility.
// Cleanup removes only TXT values owned by the target (server_id, cert_id) without ever
// disturbing external TXTs, other certificates' deferred challenges, other active nodes'
// in-flight challenges, or user comments before or after the marker.
type challengeMarkerGroup struct {
	serverID string
	certID   string
	values   []string
}

func appendChallengeMarker(existingComment, serverID, certID string, vals []string) string {
	userPart, groups := splitChallengeMarker(existingComment)
	var target *challengeMarkerGroup
	for i := range groups {
		if groups[i].serverID == serverID && groups[i].certID == certID {
			target = &groups[i]
			break
		}
	}
	if target == nil {
		groups = append(groups, challengeMarkerGroup{serverID: serverID, certID: certID})
		target = &groups[len(groups)-1]
	}
	for _, v := range vals {
		if !slices.Contains(target.values, v) {
			target.values = append(target.values, v)
		}
	}
	return formatChallengeMarker(userPart, groups)
}

func removeChallengeMarkerValues(existingComment, serverID, certID string, removeVals []string) string {
	userPart, groups := splitChallengeMarker(existingComment)
	var keptGroups []challengeMarkerGroup
	for _, g := range groups {
		if g.serverID != serverID || g.certID != certID {
			if len(g.values) > 0 {
				keptGroups = append(keptGroups, g)
			}
			continue
		}
		var kept []string
		for _, v := range g.values {
			if !slices.Contains(removeVals, v) {
				kept = append(kept, v)
			}
		}
		if len(kept) > 0 {
			keptGroups = append(keptGroups, challengeMarkerGroup{
				serverID: g.serverID,
				certID:   g.certID,
				values:   kept,
			})
		}
	}
	return formatChallengeMarker(userPart, keptGroups)
}

func splitChallengeMarker(comment string) (userPart string, groups []challengeMarkerGroup) {
	rest := comment
	var userChunks []string
	addGroupVal := func(sid, cid, val string) {
		for i := range groups {
			if groups[i].serverID == sid && groups[i].certID == cid {
				if !slices.Contains(groups[i].values, val) {
					groups[i].values = append(groups[i].values, val)
				}
				return
			}
		}
		groups = append(groups, challengeMarkerGroup{serverID: sid, certID: cid, values: []string{val}})
	}

	foundAny := false
	for {
		idx := strings.Index(rest, orphanChallengeMarkerPrefix)
		if idx < 0 {
			break
		}
		foundAny = true
		// Find the end of the marker token (terminates at whitespace or '|').
		payloadStart := idx + len(orphanChallengeMarkerPrefix)
		end := payloadStart
		for end < len(rest) {
			ch := rest[end]
			if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '|' {
				break
			}
			end++
		}
		payload := rest[payloadStart:end]
		for _, entry := range strings.Split(payload, ";") {
			entry = strings.TrimSpace(entry)
			if entry == "" {
				continue
			}
			var sid, cid, valsCSV string
			parts := strings.SplitN(entry, ":", 3)
			switch len(parts) {
			case 1:
				valsCSV = parts[0]
			case 2:
				sid = parts[0]
				valsCSV = parts[1]
			default:
				sid = parts[0]
				cid = parts[1]
				valsCSV = parts[2]
			}
			for _, part := range strings.Split(valsCSV, ",") {
				part = strings.TrimSpace(part)
				if part == "" {
					continue
				}
				if raw, err := base64.RawURLEncoding.DecodeString(part); err == nil && len(raw) > 0 {
					addGroupVal(sid, cid, string(raw))
				}
			}
		}

		// Cleanly excise only the marker token (and one synthetic " | " separator around it)
		// while preserving user text before and after the marker.
		before := rest[:idx]
		after := rest[end:]
		switch {
		case strings.HasSuffix(before, " | ") && strings.HasPrefix(after, " | "):
			userChunks = append(userChunks, strings.TrimSuffix(before, " | "))
			rest = " | " + strings.TrimPrefix(after, " | ")
		case strings.HasSuffix(before, " | "):
			userChunks = append(userChunks, strings.TrimSuffix(before, " | "))
			rest = after
		case before == "" && strings.HasPrefix(after, " | "):
			rest = strings.TrimPrefix(after, " | ")
		case strings.HasSuffix(before, " ") && strings.HasPrefix(after, " "):
			userChunks = append(userChunks, before)
			rest = after[1:]
		default:
			userChunks = append(userChunks, before)
			rest = after
		}
	}
	if !foundAny {
		return comment, nil
	}
	userChunks = append(userChunks, rest)
	userPart = strings.TrimSpace(strings.Join(userChunks, ""))
	return userPart, groups
}

func formatChallengeMarker(userPart string, groups []challengeMarkerGroup) string {
	var encodedGroups []string
	for _, g := range groups {
		if len(g.values) == 0 {
			continue
		}
		enc := make([]string, 0, len(g.values))
		for _, v := range g.values {
			enc = append(enc, base64.RawURLEncoding.EncodeToString([]byte(v)))
		}
		switch {
		case g.serverID != "" && g.certID != "":
			encodedGroups = append(encodedGroups, g.serverID+":"+g.certID+":"+strings.Join(enc, ","))
		case g.serverID != "":
			encodedGroups = append(encodedGroups, g.serverID+":"+strings.Join(enc, ","))
		default:
			encodedGroups = append(encodedGroups, strings.Join(enc, ","))
		}
	}
	if len(encodedGroups) == 0 {
		return userPart
	}
	marker := orphanChallengeMarkerPrefix + strings.Join(encodedGroups, ";")
	if userPart == "" {
		return marker
	}
	return userPart + " | " + marker
}
