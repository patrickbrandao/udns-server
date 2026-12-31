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

var _ QuorumProvider = (*usync.Engine)(nil)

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
	newACMEClientFn    func(profileName string, profile config.ZoneCertProfileConfig) (*ZoneACMEClient, error)
	newDelegationFn    func(cfg config.DelegationCheckConfig) (*dns.DelegationChecker, error)
	onIssuance         func(profile, result string)
	onDelegationCheck  func(mode, result string)

	locksMu   sync.Mutex
	certLocks map[string]*sync.Mutex
	acctLocks map[string]*sync.Mutex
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
		newACMEClientFn:    cfg.NewACMEClient,
		newDelegationFn:    cfg.NewDelegationChecker,
		onIssuance:         cfg.OnIssuance,
		onDelegationCheck:  cfg.OnDelegationCheck,
		certLocks:          make(map[string]*sync.Mutex),
		acctLocks:          make(map[string]*sync.Mutex),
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
	mu, ok := c.certLocks[key]
	if !ok {
		mu = &sync.Mutex{}
		c.certLocks[key] = mu
	}
	c.locksMu.Unlock()
	mu.Lock()
	return mu.Unlock
}

func (c *ZoneCertCoordinator) lockAccount(profile string) func() {
	c.locksMu.Lock()
	mu, ok := c.acctLocks[profile]
	if !ok {
		mu = &sync.Mutex{}
		c.acctLocks[profile] = mu
	}
	c.locksMu.Unlock()
	mu.Lock()
	return mu.Unlock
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
	leader := ElectZoneCertServer(zone, certID, qs.SelfID, c.quorum.SyncedPeerIDs())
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

	client, err := c.makeACMEClient(profileName, profileCfg)
	if err != nil {
		return err
	}
	dir, err := client.FetchDirectory(ctx)
	if err != nil {
		return err
	}

	var (
		accKey     *AsymmetricKey
		accountURL string
	)
	if accRec, accKeyLoaded, aerr := c.loadStoredAccount(ctx, profileName, profileCfg.Directory); aerr == nil && accKeyLoaded != nil {
		accKey = accKeyLoaded
		accountURL = accRec.Data.AccountURL
		defer accKey.Clear()
	}

	var leafKey *AsymmetricKey
	keyZone := resolveKeyZone(zone, verRec.Data.KeyZone, verRec.Data.KeyIsGlobal)
	if k, _, kerr := c.service.loadManagedKeyAsymmetric(ctx, keyZone, verRec.Data.KeyID, verRec.Data.KeyVersion); kerr == nil {
		leafKey = k
		defer leafKey.Clear()
	}

	if err := client.RevokeCert(ctx, dir, accKey, accountURL, block.Bytes, leafKey, reason); err != nil {
		return err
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
	profileName, profileCfg, ok := c.service.resolveProfile(profileName)
	if !ok {
		return "", fmt.Errorf("%w: %q", ErrInvalidProfile, profileName)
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

	client, err := c.makeACMEClient(profileName, profileCfg)
	if err != nil {
		return "", err
	}
	dir, err := client.FetchDirectory(ctx)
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
	if caaErr := c.checkLocalCAA(servedZone, sans, certRec.Data, profileName, profileCfg, existingAccountURI); caaErr != nil {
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
		code := "acme_error"
		switch {
		case errors.Is(err, ErrACMEDeferredRetry):
			code = "retry_after_deferred"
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
	if d.CurrentVersion == 0 || d.NotBefore == nil || d.NotAfter == nil {
		return true, nil
	}
	if d.Status != store.ZoneCertStatusActive {
		return true, nil
	}

	// Best-effort RFC 9773 ARI check.
	if profileCfg.EffectiveARIEnabled() {
		needARIFetch := d.ARIWindow == nil || d.ARIWindow.RetryAfter == nil || !now.Before(*d.ARIWindow.RetryAfter)
		if needARIFetch {
			if verRec, verr := c.store.GetZoneCertificateVersion(ctx, zone, certID, d.CurrentVersion); verr == nil && verRec.Data.ARICertID != "" {
				if client, cerr := c.makeACMEClient(profileName, profileCfg); cerr == nil {
					if dir, derr := client.FetchDirectory(ctx); derr == nil && dir.RenewalInfo != "" {
						ariInfo, retryAfter, _ := client.FetchRenewalInfo(ctx, dir, verRec.Data.ARICertID)
						if ariInfo != nil {
							selected := selectARIRenewalTime(zone, certID, ariInfo.SuggestedWindow.Start, ariInfo.SuggestedWindow.End, now)
							if retryAfter <= 0 {
								retryAfter = 6 * time.Hour
							}
							nextCheck := now.Add(retryAfter)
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
							_ = c.updateCertStatus(ctx, zone, certID, func(cur *store.ZoneCertificateData) {
								cur.ARIWindow = win
								cur.UpdatedAt = &now
							})
						}
					}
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
	servedZone *dns.Zone,
	sans []string,
	certData store.ZoneCertificateData,
	profileName string,
	profileCfg config.ZoneCertProfileConfig,
	accountURI string,
) error {
	req := dns.CAACheckRequest{
		ProviderName:     profileName,
		CAAIdentities:    profileCfg.CAAIdentities,
		AccountURI:       accountURI,
		ValidationMethod: profileCfg.ChallengeType,
		IncludeApex:      certData.EffectiveIncludeApex(),
	}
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
		res := dns.EvaluateCAA(servedZone, targetName, isWild, req)
		if !res.Allowed {
			msg := res.Reason
			if len(res.Hints) > 0 {
				msg += " (" + strings.Join(res.Hints, "; ") + ")"
			}
			return errors.New(msg)
		}
	}
	return nil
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

func resolveAccountKeyAlgorithm(algName string, profileCfg config.ZoneCertProfileConfig) (AsymmetricAlgorithm, error) {
	a := strings.ToLower(strings.TrimSpace(algName))
	if a == "" || a == "auto" {
		if profileCfg.PQCLeafSupported {
			return ResolveAutoAccountAlgorithm("pqc"), nil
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

	client, err := c.makeACMEClient(profileName, profileCfg)
	if err != nil {
		return err
	}
	dir, err := client.FetchDirectory(ctx)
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

	// Prepare signing key (reusing official version or staging vN+1).
	signingKey, keyPlan, err := c.prepareSigningKey(ctx, zone, certID, certRec, profileCfg, forceKeyRotate)
	if err != nil {
		return err
	}
	defer signingKey.Clear()

	// Build ACME order request (optional ACME profile + ARI replaces).
	acmeProfile := strings.TrimSpace(certRec.Data.ACMEProfile)
	if acmeProfile == "" {
		acmeProfile = strings.TrimSpace(profileCfg.ACMEProfile)
	}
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
	if retryAfter > c.maxInlinePollWait {
		return &DeferredRetryError{RetryAfter: retryAfter, OrderURL: orderURL, Reason: "newOrder Retry-After"}
	}
	if len(order.Authorizations) > maxOrderAuthorizations {
		return fmt.Errorf("cert: ACME order returned %d authorizations (max %d)", len(order.Authorizations), maxOrderAuthorizations)
	}

	// Satisfy pending authorizations if order is not already ready/valid (DigiCert/Sectigo/HARICA pre-validation).
	if order.Status != "ready" && order.Status != "valid" {
		if err := c.satisfyOrderAuthorizations(ctx, zone, client, dir, accKey, accRec.Data.AccountURL, thumbprint, profileCfg, checker, order); err != nil {
			return err
		}
		if order.Status == "pending" || order.Status == "processing" {
			order, err = c.pollOrderUntil(ctx, client, dir, accKey, accRec.Data.AccountURL, orderURL, "ready", "valid")
			if err != nil {
				return err
			}
		}
	}

	// Generate PKCS#10 CSR (classical or PQC) and finalize order.
	csrDER, err := CreateAsymmetricCSR(signingKey, CSRRequest{
		DNSNames: sans,
	})
	if err != nil {
		return err
	}

	if order.Status != "valid" {
		if order.Finalize == "" {
			return errors.New("cert: ACME order missing finalize URL")
		}
		order, retryAfter, err = client.FinalizeOrder(ctx, dir, accKey, accRec.Data.AccountURL, order.Finalize, csrDER)
		if err != nil {
			return err
		}
		if retryAfter > c.maxInlinePollWait {
			return &DeferredRetryError{RetryAfter: retryAfter, OrderURL: orderURL, Reason: "finalize Retry-After"}
		}
		if order.Status != "valid" || order.Certificate == "" {
			order, err = c.pollOrderUntil(ctx, client, dir, accKey, accRec.Data.AccountURL, orderURL, "valid")
			if err != nil {
				return err
			}
		}
	}
	if order.Certificate == "" {
		return errors.New("cert: valid ACME order missing certificate URL")
	}

	certPEM, err := client.DownloadCertificate(ctx, dir, accKey, accRec.Data.AccountURL, order.Certificate, profileCfg.PreferredChain)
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

	// Stage vN+1 without activating it until the CA issues and we validate the certificate.
	algHint := certRec.Data.KeyAlgorithm
	if algHint == "" {
		algHint = mkRec.Data.Algorithm
	}
	if algHint == "" {
		algHint = profileCfg.DefaultKeyAlgorithm
	}
	alg, err := c.service.resolveAlgorithmForKey(algHint, profileCfg.PQCLeafSupported)
	if err != nil {
		return nil, signingKeyPlan{}, err
	}
	newKey, err := GenerateAsymmetricKey(alg, GenerateKeyOptions{AllowRSA16384Generate: c.service.allowRSA16384()})
	if err != nil {
		return nil, signingKeyPlan{}, err
	}

	nextVer := mkRec.Data.NextVersion
	if nextVer <= mkRec.Data.CurrentVersion {
		nextVer = mkRec.Data.CurrentVersion + 1
	}
	reason := "rotate_on_renew"
	if forceKeyRotate {
		reason = "ca_reject_or_reissue"
	} else if curKeyVerRec.Data.Status == store.ManagedKeyStatusCompromised {
		reason = "key_compromise"
	}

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

	if _, err := c.store.Commit(ctx, store.Edit{
		Source: store.SourceServer,
		Items:  []store.EditItem{verItem, mkItem},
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
	values   []string
	rdatas   [][]byte
	isPers01 bool
}

func (c *ZoneCertCoordinator) satisfyOrderAuthorizations(
	ctx context.Context,
	zone dns.Name,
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
			return &DeferredRetryError{RetryAfter: retryAfter, Reason: "authorization Retry-After"}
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
	published, commitRes, err := c.publishChallengeTXTs(ctx, zone, pending)
	if err != nil {
		return err
	}

	succeeded := false
	defer func() {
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
	if c.quorum != nil && commitRes.Seq > 0 {
		repCtx, cancel := context.WithTimeout(ctx, c.replicationTimeout)
		repErr := c.quorum.WaitPeerReplication(repCtx, commitRes.Origin, commitRes.Seq)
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
	for _, pc := range pending {
		_, retryAfter, err := client.RespondChallenge(ctx, dir, accKey, accountURL, pc.chal.URL)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrChallengeFailed, err)
		}
		if retryAfter > c.maxInlinePollWait {
			return &DeferredRetryError{RetryAfter: retryAfter, Reason: "challenge Retry-After"}
		}
	}

	// Poll every pending authorization until valid.
	for _, pc := range pending {
		if err := c.pollAuthorizationUntilValid(ctx, client, dir, accKey, accountURL, pc.authzURL); err != nil {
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

			// Track server-owned values in comment marker (for orphan cleanup on restart)
			// while preserving any pre-existing user comment.
			if !entry.isPers01 {
				meta.Comment = appendChallengeMarker(meta.Comment, addedVals)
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
	for range maxCommitConflictRetries {
		var items []store.EditItem
		for _, p := range published {
			rrKey := store.RRsetKey(zone, p.fqdn, dns.TypeTXT)
			curItem, err := c.store.Item(ctx, rrKey)
			if errors.Is(err, store.ErrNotFound) || curItem.Value.RRset == nil {
				continue
			}
			if err != nil {
				return err
			}

			var remaining [][]byte
			removedAny := false
			for rec := range curItem.Value.RRset.Records() {
				if containsBytes(p.rdatas, rec.Data) {
					removedAny = true
					continue
				}
				remaining = append(remaining, bytes.Clone(rec.Data))
			}
			if !removedAny {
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

			// Preserve remaining external TXTs and strip only our marker values from comment.
			var metaPtr *store.RRsetMeta
			if curItem.Value.Meta != nil {
				m := *curItem.Value.Meta
				m.Comment = removeChallengeMarkerValues(m.Comment, p.values)
				if !m.IsZero() {
					metaPtr = &m
				}
			}
			rrset, err := dns.NewRRset(p.fqdn, dns.TypeTXT, curItem.Value.RRset.TTL, remaining)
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
// interrupted server challenge runs (identified by the server challenge marker in RRsetMeta)
// and removes only those server-owned TXT values while preserving any external TXT records.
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
		z := zi.Zone.Lower()
		items, err := c.store.Items(ctx, store.Query{
			Kind: store.KindRRset,
			Zone: &z,
			View: "",
		})
		if err != nil {
			return removedTotal, err
		}
		var toClean []publishedChallengeTXT
		for _, it := range items {
			if it.Key.Type != dns.TypeTXT || it.Value.RRset == nil || it.Value.Meta == nil {
				continue
			}
			vals := parseChallengeMarkerValues(it.Value.Meta.Comment)
			if len(vals) == 0 {
				continue
			}
			rdatas := make([][]byte, 0, len(vals))
			for _, v := range vals {
				rdatas = append(rdatas, encodeTXTRData(v))
			}
			toClean = append(toClean, publishedChallengeTXT{
				fqdn:   it.Key.Name.Lower(),
				values: vals,
				rdatas: rdatas,
			})
		}
		if len(toClean) > 0 {
			if err := c.cleanupChallengeTXTs(ctx, z, toClean); err != nil {
				return removedTotal, err
			}
			for _, p := range toClean {
				removedTotal += len(p.values)
			}
		}
	}
	return removedTotal, nil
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
				return &DeferredRetryError{RetryAfter: wait, Reason: "authorization poll Retry-After"}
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
		nextCertVer := certRec.Data.NextVersion
		if nextCertVer <= certRec.Data.CurrentVersion {
			nextCertVer = certRec.Data.CurrentVersion + 1
		}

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
		certData.UpdatedAt = &now

		certItem, err := store.ZoneCertificateEditItem(zone, certID, certData, certRec.Version)
		if err != nil {
			return err
		}
		items = append(items, certItem)

		// 4. If a new key version was staged (vN+1), promote it and retire vN atomically.
		if plan.staged {
			mkRec, err := c.store.GetManagedKey(ctx, plan.keyZone, plan.keyID)
			if err != nil {
				return err
			}
			stagedVerRec, err := c.store.GetManagedKeyVersion(ctx, plan.keyZone, plan.keyID, plan.keyVersion)
			if err != nil {
				return err
			}
			stagedData := stagedVerRec.Data
			stagedData.Status = store.ManagedKeyStatusActive
			stagedData.ActivatedAt = &now
			stagedItem, err := store.ManagedKeyVersionEditItem(plan.keyZone, plan.keyID, plan.keyVersion, stagedData, nil, stagedVerRec.Version)
			if err != nil {
				return err
			}
			items = append(items, stagedItem)

			if plan.previousKeyVer > 0 && plan.previousKeyVer != plan.keyVersion {
				if prevKeyVer, perr := c.store.GetManagedKeyVersion(ctx, plan.keyZone, plan.keyID, plan.previousKeyVer); perr == nil && prevKeyVer.Data.Status == store.ManagedKeyStatusActive {
					prevData := prevKeyVer.Data
					prevData.Status = store.ManagedKeyStatusRetired
					prevData.ReplacedAt = &now
					prevItem, err := store.ManagedKeyVersionEditItem(plan.keyZone, plan.keyID, plan.previousKeyVer, prevData, nil, prevKeyVer.Version)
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

func (c *ZoneCertCoordinator) recordErrorStatus(
	ctx context.Context,
	zone dns.Name,
	certID, profileName, code string,
	cause error,
	retryAfter time.Duration,
) {
	now := c.now()
	_ = c.updateCertStatus(ctx, zone, certID, func(d *store.ZoneCertificateData) {
		// Preserve active status if a valid unexpired certificate is already in place?
		// Per specs/025 §6, report error status while preserving current_version/artifacts.
		d.Status = store.ZoneCertStatusError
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

// Structured server challenge marker stored inside RRsetMeta.Comment so orphan cleanup
// removes only server-created TXT values without ever disturbing external TXTs or comments.
func appendChallengeMarker(existingComment string, vals []string) string {
	userPart, curVals := splitChallengeMarker(existingComment)
	for _, v := range vals {
		if !slices.Contains(curVals, v) {
			curVals = append(curVals, v)
		}
	}
	return formatChallengeMarker(userPart, curVals)
}

func removeChallengeMarkerValues(existingComment string, removeVals []string) string {
	userPart, curVals := splitChallengeMarker(existingComment)
	var kept []string
	for _, v := range curVals {
		if !slices.Contains(removeVals, v) {
			kept = append(kept, v)
		}
	}
	return formatChallengeMarker(userPart, kept)
}

func parseChallengeMarkerValues(comment string) []string {
	_, vals := splitChallengeMarker(comment)
	return vals
}

func splitChallengeMarker(comment string) (userPart string, vals []string) {
	idx := strings.Index(comment, orphanChallengeMarkerPrefix)
	if idx < 0 {
		return comment, nil
	}
	userPart = strings.TrimRight(comment[:idx], " |")
	encoded := strings.TrimSpace(comment[idx+len(orphanChallengeMarkerPrefix):])
	if encoded == "" {
		return userPart, nil
	}
	for _, part := range strings.Split(encoded, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if raw, err := base64.RawURLEncoding.DecodeString(part); err == nil && len(raw) > 0 {
			vals = append(vals, string(raw))
		}
	}
	return userPart, vals
}

func formatChallengeMarker(userPart string, vals []string) string {
	if len(vals) == 0 {
		return userPart
	}
	enc := make([]string, 0, len(vals))
	for _, v := range vals {
		enc = append(enc, base64.RawURLEncoding.EncodeToString([]byte(v)))
	}
	marker := orphanChallengeMarkerPrefix + strings.Join(enc, ",")
	if userPart == "" {
		return marker
	}
	return userPart + " | " + marker
}
