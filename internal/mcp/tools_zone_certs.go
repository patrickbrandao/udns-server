package mcp

import (
	"cmp"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/cert"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func (s *Server) zoneCertConfig() config.ZoneCertificatesConfig {
	if s.ZoneCertConfig != nil {
		return s.ZoneCertConfig()
	}
	return config.ZoneCertificatesConfig{
		DefaultProfile:         config.DefaultZoneCertProfile,
		DefaultIncludeApex:     true,
		DefaultIncludeWildcard: true,
		DefaultKeyAlgorithm:    "auto",
		RenewBeforeFraction:    0.333,
		MaxSANsPerCert:         25,
		MaxCertsPerZone:        50,
		RequireQuorum:          true,
	}
}

func (s *Server) keysConfig() config.KeysConfig {
	if s.KeysConfig != nil {
		return s.KeysConfig()
	}
	var kc config.KeysConfig
	if s.Auth != nil {
		p := s.Auth.KeyPolicy()
		kc.RequireReauthForDownload = p.RequireReauthForDownload
		kc.RequireEncryptedExport = p.RequireEncryptedExport
		kc.ZoneCertRequireSpecialCapability = p.ZoneCertRequireSpecialCapability
		kc.RequireSpecialTokenCapability = p.RequireSpecialTokenCapability
	}
	return kc
}

func (s *Server) mcpZoneCertPrivateAllowed() bool {
	if s.Auth != nil {
		return s.Auth.MCPZoneCertificatesPrivateKeyAllowed()
	}
	return true
}

func unwrapConcreteStore(st Store) *store.Store {
	if concrete, ok := st.(*store.Store); ok {
		return concrete
	}
	if u, ok := st.(interface{ UnwrapStore() *store.Store }); ok {
		return u.UnwrapStore()
	}
	return nil
}

func (s *Server) zoneCertService() (*cert.ZoneCertService, error) {
	if s.ZoneCertService != nil {
		return s.ZoneCertService, nil
	}
	if s.ZoneCerts != nil && s.ZoneCerts.Service() != nil {
		return s.ZoneCerts.Service(), nil
	}
	s.zoneCertOnce.Do(func() {
		if st := unwrapConcreteStore(s.Store); st != nil {
			svc, err := cert.NewZoneCertService(cert.ZoneCertServiceConfig{
				Store:                 st,
				Config:                s.zoneCertConfig,
				AllowRSA16384Generate: func() bool { return s.keysConfig().AllowRSA16384Generate },
				Now:                   s.now,
			})
			if err == nil {
				s.zoneCertSvc = svc
			}
		}
	})
	if s.zoneCertSvc == nil {
		return nil, newProblem("internal_error", "Zone certificate service is not initialized.")
	}
	return s.zoneCertSvc, nil
}

func (s *Server) isZoneDNS01Enabled(r *request, zone dns.Name) bool {
	rec, err := s.Store.GetZoneCertificate(r, zone, store.DefaultZoneCertID)
	if err != nil {
		return false
	}
	return rec.Data.DNS01Enabled || (rec.Data.Enabled && rec.Data.Mode == store.ZoneCertModeACME)
}

func (s *Server) maybeAutoEnableZoneCert(r *request, zone dns.Name, explicit *bool) {
	cfg := s.zoneCertConfig()
	if !cfg.Enabled {
		return
	}
	enable := cfg.DefaultEnabled
	if explicit != nil {
		enable = *explicit
	}
	if !enable || cert.IsReverseZone(zone) {
		return
	}
	if err := r.caller.CanManageZoneCertificate(r, zone); err != nil {
		if s.Logger != nil {
			s.Logger.Warn("skipping auto-enable zone certificate via MCP: caller lacks manage_certificates",
				ulog.String("zone", nameText(zone)), ulog.Err(err))
		}
		return
	}
	svc, err := s.zoneCertService()
	if err != nil {
		if s.Logger != nil {
			s.Logger.Warn("failed to initialize zone certificate service via MCP",
				ulog.String("zone", nameText(zone)), ulog.Err(err))
		}
		return
	}
	if _, err := svc.ConfigureZoneCertificate(r, zone, cert.ConfigureZoneCertRequest{
		CertID:  store.DefaultZoneCertID,
		Enabled: true,
		Actor:   cert.EditActor{Author: r.identity.Account.Name, Source: store.SourceMCP},
	}); err != nil && s.Logger != nil {
		s.Logger.Warn("failed to auto-enable zone certificate via MCP",
			ulog.String("zone", nameText(zone)), ulog.Err(err))
	}
}

func (s *Server) prevalidateRRsetAutoCertificates(r *request, zone dns.Name, view string, edits []store.RRsetEdit) error {
	if view != "" {
		return nil
	}
	var (
		checkedZone       bool
		zoneInfo          store.ZoneInfo
		isZoneManager     bool
		dns01             bool
		cfg               config.ZoneCertificatesConfig
		svc               *cert.ZoneCertService
		loadedZoneCount   bool
		existingCount     int
		loadedTenantQuota bool
		tenantLimit       int
		tenantCount       int
		newCertIDs        map[string]bool
		activatingCertIDs map[string]bool
	)
	for _, it := range edits {
		meta := it.Meta
		if meta == nil || !meta.SetAutoCertificate {
			continue
		}
		recFQDN := it.Key.Name.Lower()
		if recFQDN.Equal(zone) || strings.HasPrefix(recFQDN.String(), "*.") {
			continue
		}
		if !checkedZone {
			dns01 = s.isZoneDNS01Enabled(r, zone)
			isZoneManager = r.caller.CanManageZoneCertificate(r, zone) == nil
			cfg = s.zoneCertConfig()
			var err error
			svc, err = s.zoneCertService()
			if err != nil {
				return err
			}
			checkedZone = true
		}
		certID := strings.TrimSuffix(recFQDN.String(), ".")
		existing, gerr := s.Store.GetZoneCertificate(r, zone, certID)
		if gerr != nil && !errors.Is(gerr, store.ErrNotFound) {
			return gerr
		}
		if !meta.AutoCertificate {
			if gerr == nil && existing.Data.Enabled {
				if err := r.caller.CanManageRecordCertificate(r, zone, recFQDN, dns01); err != nil {
					return err
				}
			}
			continue
		}
		if err := r.caller.CanManageRecordCertificate(r, zone, recFQDN, dns01); err != nil {
			return err
		}
		var err error
		zoneInfo, err = svc.CheckZoneEligible(zone)
		if err != nil {
			return mapZoneCertError(err)
		}
		if gerr == nil && !isZoneManager && existing.Data.Scope != store.ZoneCertScopeRecord {
			return auth.ErrForbidden
		}

		effectiveKeyID := meta.CertificateKeyID
		if effectiveKeyID == "" && gerr == nil {
			effectiveKeyID = existing.Data.KeyID
		}
		if !isZoneManager {
			if err := s.checkSelfServiceKeyBinding(r, zone, certID, effectiveKeyID, false); err != nil {
				return err
			}
			if err := s.validateSelfServiceExtraSANs(r, zone, meta.CertificateExtraSANs, dns01); err != nil {
				return err
			}
		}
		if effectiveKeyID != "" {
			if !store.ValidManagedKeyID(effectiveKeyID) {
				return invalid("invalid_request", fieldFinding("certificate_key_id", "Must be a valid managed key identifier."))
			}
			if mkRec, mkErr := s.Store.GetManagedKey(r, zone, effectiveKeyID); mkErr == nil {
				alg, aerr := cert.NormalizeAlgorithmName(mkRec.Data.Algorithm)
				if aerr != nil {
					return mapZoneCertError(aerr)
				}
				if info, ok := cert.LookupAlgorithm(alg); !ok || !info.CanSign {
					return mapZoneCertError(fmt.Errorf("%w: algorithm %s cannot sign TLS certificates", cert.ErrUnsupportedAlgorithm, alg))
				}
			}
		}

		profileName := strings.TrimSpace(meta.CertificateProfile)
		if profileName == "" && gerr == nil {
			profileName = existing.Data.Profile
		}
		if profileName == "" {
			profileName = cfg.DefaultProfile
		}
		if profileName == "" {
			profileName = config.DefaultZoneCertProfile
		}
		if len(cfg.Profiles) > 0 {
			if _, ok := cfg.Profiles[profileName]; !ok {
				return mapZoneCertError(fmt.Errorf("%w: %q", cert.ErrInvalidProfile, profileName))
			}
		}

		desiredData := store.ZoneCertificateData{
			CertID:     certID,
			Scope:      store.ZoneCertScopeRecord,
			RecordName: certID,
			ExtraSANs:  meta.CertificateExtraSANs,
		}
		if gerr == nil && !meta.SetCertificateExtraSANs {
			desiredData.ExtraSANs = existing.Data.ExtraSANs
		}
		if _, err := cert.ComputeDesiredSANs(zone, desiredData, cfg.MaxSANsPerCert); err != nil {
			return mapZoneCertError(err)
		}

		isNewCert := errors.Is(gerr, store.ErrNotFound)
		becomesActive := isNewCert || !store.IsActiveZoneCert(existing.Data)

		if isNewCert {
			if !loadedZoneCount {
				existingCount, err = s.Store.CountZoneCertificates(r, zone, false)
				if err != nil {
					return err
				}
				newCertIDs = make(map[string]bool)
				loadedZoneCount = true
			}
			if !newCertIDs[certID] {
				newCertIDs[certID] = true
				maxPerZone := cfg.MaxCertsPerZone
				if maxPerZone <= 0 {
					maxPerZone = config.DefaultZoneCertMaxCertsPerZone
				}
				if existingCount+len(newCertIDs) > maxPerZone {
					return mapZoneCertError(fmt.Errorf("%w: zone %s already has %d certificates (max %d)", cert.ErrZoneCertLimitExceeded, zone, existingCount, maxPerZone))
				}
			}
		}

		if becomesActive && zoneInfo.TenantID != "" {
			if !loadedTenantQuota {
				activatingCertIDs = make(map[string]bool)
				if it, terr := s.Store.Item(r, store.TenantKey(zoneInfo.TenantID)); terr == nil {
					var payload struct {
						Quotas struct {
							MaxZoneCertificates int `json:"max_zone_certificates"`
						} `json:"quotas"`
					}
					if json.Unmarshal(it.Value.Data, &payload) == nil && payload.Quotas.MaxZoneCertificates > 0 {
						tenantLimit = payload.Quotas.MaxZoneCertificates
						tenantCount, err = s.Store.CountTenantZoneCertificates(r, zoneInfo.TenantID, true)
						if err != nil {
							return err
						}
					}
				}
				loadedTenantQuota = true
			}
			if !activatingCertIDs[certID] {
				activatingCertIDs[certID] = true
				if tenantLimit > 0 && tenantCount+len(activatingCertIDs) > tenantLimit {
					return mapZoneCertError(fmt.Errorf("%w: tenant %q has %d active certificates (max %d)", cert.ErrTenantCertQuotaExceeded, zoneInfo.TenantID, tenantCount, tenantLimit))
				}
			}
		}
	}
	return nil
}

func (s *Server) syncRecordCertFromRRset(r *request, zone, owner dns.Name, meta *store.RRsetMetaPatch) error {
	if meta == nil || !meta.SetAutoCertificate {
		return nil
	}
	recFQDN := owner.Lower()
	if recFQDN.Equal(zone) || strings.HasPrefix(recFQDN.String(), "*.") {
		return nil
	}
	dns01 := s.isZoneDNS01Enabled(r, zone)
	if err := r.caller.CanManageRecordCertificate(r, zone, recFQDN, dns01); err != nil {
		if meta.AutoCertificate {
			return err
		}
		return nil
	}
	isZoneManager := r.caller.CanManageZoneCertificate(r, zone) == nil
	svc, err := s.zoneCertService()
	if err != nil {
		return err
	}
	fqdn := strings.TrimSuffix(recFQDN.String(), ".")
	restrictOwner := ""
	if !isZoneManager {
		restrictOwner = fqdn
	}
	existing, gerr := s.Store.GetZoneCertificate(r, zone, fqdn)
	if meta.AutoCertificate {
		if !isZoneManager {
			if err := s.validateSelfServiceExtraSANs(r, zone, meta.CertificateExtraSANs, dns01); err != nil {
				return err
			}
			keyToCheck := meta.CertificateKeyID
			if keyToCheck == "" && gerr == nil {
				keyToCheck = existing.Data.KeyID
			}
			if err := s.checkSelfServiceKeyBinding(r, zone, fqdn, keyToCheck, false); err != nil {
				return err
			}
		}
		if errors.Is(gerr, store.ErrNotFound) {
			_, err := svc.CreateRecordCertificate(r, zone, cert.CreateRecordCertRequest{
				CertID:                   fqdn,
				RecordName:               fqdn,
				Mode:                     store.ZoneCertModeACME,
				Enabled:                  true,
				Profile:                  meta.CertificateProfile,
				ExtraSANs:                meta.CertificateExtraSANs,
				KeyID:                    meta.CertificateKeyID,
				RestrictKeyToOwnerRecord: restrictOwner,
				Actor:                    mcpEditActor(r),
			})
			return mapZoneCertError(err)
		}
		if gerr != nil {
			return gerr
		}
		req := cert.ConfigureZoneCertRequest{
			CertID:                   fqdn,
			Enabled:                  true,
			Profile:                  existing.Data.Profile,
			KeyID:                    existing.Data.KeyID,
			RestrictKeyToOwnerRecord: restrictOwner,
			Actor:                    mcpEditActor(r),
		}
		if meta.SetCertificateProfile && meta.CertificateProfile != "" {
			req.Profile = meta.CertificateProfile
		}
		if meta.SetCertificateKeyID && meta.CertificateKeyID != "" {
			req.KeyID = meta.CertificateKeyID
		}
		if meta.SetCertificateExtraSANs {
			req.ExtraSANs = meta.CertificateExtraSANs
		}
		_, err := svc.ConfigureZoneCertificate(r, zone, req)
		return mapZoneCertError(err)
	}

	// AutoCertificate == false: disable existing record cert if present.
	if gerr == nil && existing.Data.Enabled {
		_, err := svc.ConfigureZoneCertificate(r, zone, cert.ConfigureZoneCertRequest{
			CertID:                   fqdn,
			Enabled:                  false,
			Profile:                  existing.Data.Profile,
			KeyID:                    existing.Data.KeyID,
			RestrictKeyToOwnerRecord: restrictOwner,
			Actor:                    mcpEditActor(r),
		})
		return mapZoneCertError(err)
	}
	return nil
}

func parseOwnerFQDN(raw string) dns.Name {
	if strings.TrimSpace(raw) == "" {
		return dns.Name{}
	}
	n, err := dns.ParseName(raw)
	if err != nil {
		return dns.Name{}
	}
	return n.Lower()
}

func mcpEditActor(r *request) cert.EditActor {
	return cert.EditActor{Author: r.identity.Account.Name, Source: store.SourceMCP}
}

func cloneOrEmptyStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	return slices.Clone(in)
}

func mapZoneCertError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, cert.ErrInvalidSAN), errors.Is(err, cert.ErrSANOutsideZone), errors.Is(err, cert.ErrSANLimitExceeded):
		return invalid("invalid_request", fieldFinding("sans", sentence(err)))
	case errors.Is(err, cert.ErrInvalidProfile):
		return invalid("invalid_request", fieldFinding("profile", sentence(err)))
	case errors.Is(err, cert.ErrUnsupportedAlgorithm), errors.Is(err, cert.ErrCannotSign), errors.Is(err, cert.ErrRSA16384Disallowed):
		return invalid("invalid_request", fieldFinding("algorithm", sentence(err)))
	case errors.Is(err, cert.ErrInvalidKey), errors.Is(err, cert.ErrPQCSeedExpandedDiverg), errors.Is(err, cert.ErrPQCSeedMissing), errors.Is(err, cert.ErrKeyMismatch):
		return invalid("invalid_request", fieldFinding("private_key_pem", sentence(err)))
	case errors.Is(err, cert.ErrInvalidPQCFormat):
		return invalid("invalid_request", fieldFinding("pqc_format", sentence(err)))
	case errors.Is(err, cert.ErrInvalidCSR):
		return invalid("invalid_request", fieldFinding("sans", sentence(err)))
	case errors.Is(err, cert.ErrInvalidCertChain), errors.Is(err, cert.ErrCertificateExpired), errors.Is(err, cert.ErrCertificateNoMatchingKey):
		return invalid("invalid_request", fieldFinding("cert_pem", sentence(err)))
	case errors.Is(err, cert.ErrPassphraseTooShort):
		return invalid("invalid_request", fieldFinding("passphrase", sentence(err)))
	case errors.Is(err, cert.ErrForbidden):
		return auth.ErrForbidden
	default:
		return err
	}
}

// --- Views ---

type zoneCertView struct {
	Zone            string                   `json:"zone"`
	CertID          string                   `json:"cert_id"`
	Scope           string                   `json:"scope"`
	RecordName      *string                  `json:"record_name"`
	Mode            string                   `json:"mode"`
	Enabled         bool                     `json:"enabled"`
	DNS01Enabled    bool                     `json:"dns01_enabled"`
	Profile         *string                  `json:"profile"`
	ACMEProfile     *string                  `json:"acme_profile"`
	IncludeApex     bool                     `json:"include_apex"`
	IncludeWildcard bool                     `json:"include_wildcard"`
	ExtraSANs       []string                 `json:"extra_sans,omitempty"`
	KeyID           *string                  `json:"key_id"`
	KeyIsGlobal     bool                     `json:"key_is_global"`
	KeyVersion      uint64                   `json:"key_version"`
	KeyAlgorithm    *string                  `json:"key_algorithm"`
	RotateOnRenew   bool                     `json:"rotate_on_renew"`
	Status          string                   `json:"status"`
	CurrentVersion  uint64                   `json:"current_version"`
	SANs            []string                 `json:"sans"`
	Issuer          *string                  `json:"issuer"`
	Serial          *string                  `json:"serial"`
	NotBefore       *time.Time               `json:"not_before"`
	NotAfter        *time.Time               `json:"not_after"`
	Hashes          *store.ZoneCertHashes    `json:"hashes"`
	ETag            *string                  `json:"etag"`
	LastError       *string                  `json:"last_error"`
	LastErrorCode   *string                  `json:"last_error_code"`
	FailureCount    int                      `json:"failure_count"`
	LastAttemptAt   *time.Time               `json:"last_attempt_at"`
	NextAttemptAt   *time.Time               `json:"next_attempt_at"`
	ARIWindow       *store.ZoneCertARIWindow `json:"ari_window"`
	CreatedAt       *time.Time               `json:"created_at"`
	UpdatedAt       *time.Time               `json:"updated_at"`
	Version         *string                  `json:"version"`
}

func viewZoneCert(rec store.ZoneCertificateRecord) zoneCertView {
	d := rec.Data
	scope := string(d.Scope)
	if scope == "" {
		scope = string(store.ZoneCertScopeZone)
	}
	mode := string(d.Mode)
	if mode == "" {
		mode = string(store.ZoneCertModeACME)
	}
	status := string(d.Status)
	if status == "" {
		status = string(store.ZoneCertStatusDisabled)
	}
	var verPtr *string
	if !rec.Version.IsZero() {
		vs := rec.Version.String()
		verPtr = &vs
	}
	return zoneCertView{
		Zone:            nameText(rec.Zone),
		CertID:          rec.CertID,
		Scope:           scope,
		RecordName:      nonEmptyStrPtr(d.RecordName),
		Mode:            mode,
		Enabled:         d.Enabled,
		DNS01Enabled:    d.DNS01Enabled,
		Profile:         nonEmptyStrPtr(d.Profile),
		ACMEProfile:     nonEmptyStrPtr(d.ACMEProfile),
		IncludeApex:     d.EffectiveIncludeApex(),
		IncludeWildcard: d.EffectiveIncludeWildcard(),
		ExtraSANs:       slices.Clone(d.ExtraSANs),
		KeyID:           nonEmptyStrPtr(d.KeyID),
		KeyIsGlobal:     d.KeyIsGlobal,
		KeyVersion:      d.KeyVersion,
		KeyAlgorithm:    nonEmptyStrPtr(d.KeyAlgorithm),
		RotateOnRenew:   d.EffectiveRotateOnRenew(),
		Status:          status,
		CurrentVersion:  d.CurrentVersion,
		SANs:            cloneOrEmptyStrings(d.SANs),
		Issuer:          nonEmptyStrPtr(d.Issuer),
		Serial:          nonEmptyStrPtr(d.Serial),
		NotBefore:       d.NotBefore,
		NotAfter:        d.NotAfter,
		Hashes:          d.Hashes,
		ETag:            nonEmptyStrPtr(d.ETag),
		LastError:       nonEmptyStrPtr(d.LastError),
		LastErrorCode:   nonEmptyStrPtr(d.LastErrorCode),
		FailureCount:    d.FailureCount,
		LastAttemptAt:   d.LastAttemptAt,
		NextAttemptAt:   d.NextAttemptAt,
		ARIWindow:       d.ARIWindow,
		CreatedAt:       d.CreatedAt,
		UpdatedAt:       d.UpdatedAt,
		Version:         verPtr,
	}
}

func defaultDisabledZoneCertView(zone dns.Name, cfg config.ZoneCertificatesConfig) zoneCertView {
	zText := nameText(zone)
	apex, wild := cfg.DefaultIncludeApex, cfg.DefaultIncludeWildcard
	if !apex && !wild {
		apex, wild = true, true
	}
	var sans []string
	if apex {
		sans = append(sans, zText)
	}
	if wild {
		sans = append(sans, "*."+zText)
	}
	prof := cfg.DefaultProfile
	if prof == "" {
		prof = config.DefaultZoneCertProfile
	}
	return zoneCertView{
		Zone:            zText,
		CertID:          store.DefaultZoneCertID,
		Scope:           string(store.ZoneCertScopeZone),
		Mode:            string(store.ZoneCertModeACME),
		Enabled:         false,
		DNS01Enabled:    false,
		Profile:         nonEmptyStrPtr(prof),
		IncludeApex:     apex,
		IncludeWildcard: wild,
		RotateOnRenew:   cfg.DefaultRotateOnRenew,
		Status:          string(store.ZoneCertStatusDisabled),
		CurrentVersion:  0,
		SANs:            cloneOrEmptyStrings(sans),
	}
}

type zoneCertVersionSummaryView struct {
	Zone             string               `json:"zone"`
	CertID           string               `json:"cert_id"`
	Version          uint64               `json:"version"`
	Mode             string               `json:"mode"`
	Profile          *string              `json:"profile"`
	ACMEProfile      *string              `json:"acme_profile"`
	KeyID            string               `json:"key_id"`
	KeyIsGlobal      bool                 `json:"key_is_global"`
	KeyVersion       uint64               `json:"key_version"`
	KeyAlgorithm     string               `json:"key_algorithm"`
	SANs             []string             `json:"sans"`
	Issuer           string               `json:"issuer"`
	Serial           string               `json:"serial"`
	NotBefore        *time.Time           `json:"not_before"`
	NotAfter         *time.Time           `json:"not_after"`
	IssuedAt         *time.Time           `json:"issued_at"`
	ReplacedAt       *time.Time           `json:"replaced_at"`
	RevokedAt        *time.Time           `json:"revoked_at"`
	RevocationReason *string              `json:"revocation_reason"`
	Hashes           store.ZoneCertHashes `json:"hashes"`
	ETag             string               `json:"etag"`
}

func viewZoneCertVersionSummary(rec store.ZoneCertificateVersionRecord) zoneCertVersionSummaryView {
	d := rec.Data
	mode := string(d.Mode)
	if mode == "" {
		mode = string(store.ZoneCertModeACME)
	}
	etag := d.ETag
	if etag == "" && d.Hashes.BundleSHA256 != "" {
		etag = cert.FormatETag(d.Hashes.BundleSHA256)
	}
	return zoneCertVersionSummaryView{
		Zone:             nameText(rec.Zone),
		CertID:           rec.CertID,
		Version:          rec.CertVersion,
		Mode:             mode,
		Profile:          nonEmptyStrPtr(d.Profile),
		ACMEProfile:      nonEmptyStrPtr(d.ACMEProfile),
		KeyID:            d.KeyID,
		KeyIsGlobal:      d.KeyIsGlobal,
		KeyVersion:       d.KeyVersion,
		KeyAlgorithm:     d.KeyAlgorithm,
		SANs:             cloneOrEmptyStrings(d.SANs),
		Issuer:           d.Issuer,
		Serial:           d.Serial,
		NotBefore:        d.NotBefore,
		NotAfter:         d.NotAfter,
		IssuedAt:         d.IssuedAt,
		ReplacedAt:       d.ReplacedAt,
		RevokedAt:        d.RevokedAt,
		RevocationReason: nonEmptyStrPtr(d.RevocationReason),
		Hashes:           d.Hashes,
		ETag:             etag,
	}
}

type zoneCertVersionDetailView struct {
	zoneCertVersionSummaryView
	PrivateKey   *string `json:"private_key"`
	PublicKey    string  `json:"public_key"`
	Certificate  string  `json:"certificate"`
	Intermediate string  `json:"intermediate"`
	Fullchain    string  `json:"fullchain"`
	SHA256SUMS   string  `json:"sha256sums"`
}

type managedKeyView struct {
	Zone               *string    `json:"zone"`
	KeyID              string     `json:"key_id"`
	Global             bool       `json:"global"`
	Algorithm          string     `json:"algorithm"`
	KeyBits            int        `json:"key_bits"`
	Usage              string     `json:"usage"`
	Description        string     `json:"description"`
	CurrentVersion     uint64     `json:"current_version"`
	RotateOnRenew      bool       `json:"rotate_on_renew"`
	Bindings           []string   `json:"bindings"`
	OwnerRecord        *string    `json:"owner_record"`
	PublicKeyPEM       *string    `json:"public_key_pem"`
	PublicKeySHA256    *string    `json:"public_key_sha256"`
	CreatedAt          *time.Time `json:"created_at"`
	UpdatedAt          *time.Time `json:"updated_at"`
	LastRotatedAt      *time.Time `json:"last_rotated_at"`
	LastRotationReason *string    `json:"last_rotation_reason"`
	Version            string     `json:"version"`
}

type managedKeyVersionView struct {
	KeyID            string     `json:"key_id"`
	Version          uint64     `json:"version"`
	Algorithm        string     `json:"algorithm"`
	KeyBits          int        `json:"key_bits"`
	Status           string     `json:"status"`
	PublicKeyPEM     string     `json:"public_key_pem"`
	PublicKeySHA256  string     `json:"public_key_sha256"`
	PrivateKeySHA256 string     `json:"private_key_sha256"`
	Imported         bool       `json:"imported"`
	PrivateMissing   bool       `json:"private_missing"`
	RotationReason   *string    `json:"rotation_reason"`
	CreatedAt        *time.Time `json:"created_at"`
	ActivatedAt      *time.Time `json:"activated_at"`
	ReplacedAt       *time.Time `json:"replaced_at"`
	CompromisedAt    *time.Time `json:"compromised_at"`
}

type managedKeyDetailView struct {
	managedKeyView
	Versions []managedKeyVersionView `json:"versions"`
}

type managedKeyPrivateView struct {
	Zone             *string `json:"zone"`
	KeyID            string  `json:"key_id"`
	Version          uint64  `json:"version"`
	Algorithm        string  `json:"algorithm"`
	Format           string  `json:"format"`
	PQCFormat        *string `json:"pqc_format"`
	PrivateKeyPEM    string  `json:"private_key_pem"`
	PublicKeyPEM     string  `json:"public_key_pem"`
	PublicKeySHA256  string  `json:"public_key_sha256"`
	PrivateKeySHA256 string  `json:"private_key_sha256"`
}

type managedKeyCSRView struct {
	Zone       *string  `json:"zone"`
	KeyID      string   `json:"key_id"`
	KeyVersion uint64   `json:"key_version"`
	Algorithm  string   `json:"algorithm"`
	CommonName string   `json:"common_name"`
	SANs       []string `json:"sans"`
	CSRPEM     string   `json:"csr_pem"`
}

type zoneCertAcmeAccountView struct {
	Profile        string     `json:"profile"`
	Directory      string     `json:"directory"`
	AccountURL     *string    `json:"account_url"`
	Email          *string    `json:"email"`
	Algorithm      string     `json:"algorithm"`
	Thumbprint     *string    `json:"thumbprint"`
	KeyVersion     uint64     `json:"key_version"`
	PrivateMissing bool       `json:"private_missing"`
	CreatedAt      *time.Time `json:"created_at"`
	UpdatedAt      *time.Time `json:"updated_at"`
	KeyRolledAt    *time.Time `json:"key_rolled_at"`
}

type zoneCertProfileView struct {
	Name                 string                   `json:"name"`
	Directory            string                   `json:"directory"`
	Email                *string                  `json:"email"`
	AcceptTerms          bool                     `json:"accept_terms"`
	ACMEProfile          *string                  `json:"acme_profile"`
	PreferredChain       *string                  `json:"preferred_chain"`
	ChallengeType        string                   `json:"challenge_type"`
	CAAIdentities        []string                 `json:"caa_identities"`
	AccountKeyAlgorithm  string                   `json:"account_key_algorithm"`
	DefaultKeyAlgorithm  *string                  `json:"default_key_algorithm"`
	PQCLeafSupported     bool                     `json:"pqc_leaf_supported"`
	AutoRotateOnCAReject bool                     `json:"auto_rotate_on_ca_reject"`
	ARIEnabled           bool                     `json:"ari_enabled"`
	EABConfigured        bool                     `json:"eab_configured"`
	Account              *zoneCertAcmeAccountView `json:"account"`
}

type asymmetricAlgorithmView struct {
	Algorithm   string `json:"algorithm"`
	Family      string `json:"family"`
	KeyBits     int    `json:"key_bits"`
	CanSign     bool   `json:"can_sign"`
	PostQuantum bool   `json:"post_quantum"`
	Hybrid      bool   `json:"hybrid"`
	RFC         string `json:"rfc"`
}

func viewManagedKeyVersion(rec store.ManagedKeyVersionRecord) managedKeyVersionView {
	d := rec.Data
	return managedKeyVersionView{
		KeyID:            rec.KeyID,
		Version:          rec.KeyVersion,
		Algorithm:        d.Algorithm,
		KeyBits:          d.KeyBits,
		Status:           string(d.Status),
		PublicKeyPEM:     d.PublicKeyPEM,
		PublicKeySHA256:  d.PublicKeySHA256,
		PrivateKeySHA256: d.PrivateKeySHA256,
		Imported:         d.Imported,
		PrivateMissing:   rec.PrivateMissing,
		RotationReason:   nonEmptyStrPtr(d.RotationReason),
		CreatedAt:        d.CreatedAt,
		ActivatedAt:      d.ActivatedAt,
		ReplacedAt:       d.ReplacedAt,
		CompromisedAt:    d.CompromisedAt,
	}
}

func viewManagedKey(rec store.ManagedKeyRecord, curVer *store.ManagedKeyVersionRecord) managedKeyView {
	var zPtr *string
	if !rec.Zone.IsRoot() {
		z := nameText(rec.Zone)
		zPtr = &z
	}
	v := managedKeyView{
		Zone:               zPtr,
		KeyID:              rec.KeyID,
		Global:             rec.Zone.IsRoot(),
		Algorithm:          rec.Data.Algorithm,
		KeyBits:            rec.Data.KeyBits,
		Usage:              rec.Data.Usage,
		Description:        rec.Data.Description,
		CurrentVersion:     rec.Data.CurrentVersion,
		RotateOnRenew:      rec.Data.RotateOnRenew,
		Bindings:           cloneOrEmptyStrings(rec.Data.Bindings),
		OwnerRecord:        nonEmptyStrPtr(rec.Data.OwnerRecord),
		CreatedAt:          rec.Data.CreatedAt,
		UpdatedAt:          rec.Data.UpdatedAt,
		LastRotatedAt:      rec.Data.LastRotatedAt,
		LastRotationReason: nonEmptyStrPtr(rec.Data.LastRotationReason),
		Version:            rec.Version.String(),
	}
	if curVer != nil {
		v.PublicKeyPEM = nonEmptyStrPtr(curVer.Data.PublicKeyPEM)
		v.PublicKeySHA256 = nonEmptyStrPtr(curVer.Data.PublicKeySHA256)
	}
	return v
}

func viewZoneCertAcmeAccount(rec store.ZoneCertAccountRecord) zoneCertAcmeAccountView {
	d := rec.Data
	return zoneCertAcmeAccountView{
		Profile:        rec.Profile,
		Directory:      d.Directory,
		AccountURL:     nonEmptyStrPtr(d.AccountURL),
		Email:          nonEmptyStrPtr(d.Email),
		Algorithm:      d.Algorithm,
		Thumbprint:     nonEmptyStrPtr(d.Thumbprint),
		KeyVersion:     d.KeyVersion,
		PrivateMissing: rec.PrivateMissing,
		CreatedAt:      d.CreatedAt,
		UpdatedAt:      d.UpdatedAt,
		KeyRolledAt:    d.KeyRolledAt,
	}
}

// --- Auth & Export Helpers ---

func (s *Server) resolveVisibleZone(r *request, rawZone string) (dns.Name, error) {
	zone, err := dns.ParseName(rawZone)
	if err != nil {
		return dns.Name{}, notFound()
	}
	zone = zone.Lower()
	role, err := r.caller.Role(r, zone)
	if err != nil {
		return dns.Name{}, err
	}
	if role == "" {
		return dns.Name{}, notFound()
	}
	if _, err := s.Store.Item(r, store.ZoneKey(zone)); err != nil {
		return dns.Name{}, err
	}
	if role != auth.Administrator {
		views, err := s.Store.ListViews(r, zone)
		if err != nil {
			return dns.Name{}, err
		}
		names := make([]string, len(views))
		for i, v := range views {
			names[i] = v.View
		}
		visible, _, _, _, err := r.caller.ZoneSummary(r, zone, names)
		if err != nil {
			return dns.Name{}, err
		}
		if !visible {
			return dns.Name{}, notFound()
		}
	}
	return zone, nil
}

func (s *Server) checkCanReadCert(r *request, zone dns.Name, rec store.ZoneCertificateRecord) error {
	if r.identity.HasCertificates {
		allowed, err := r.caller.CanReadCertificateScope(r, rec.CertID, parseOwnerFQDN(rec.Data.RecordName))
		if err != nil {
			return err
		}
		if !allowed {
			return auth.ErrForbidden
		}
	}
	if !r.identity.HasRules {
		hasAcctRules, err := r.caller.HasRecordRules(r, zone)
		if err != nil {
			return err
		}
		if !hasAcctRules {
			if vr, verr := r.caller.ViewRole(r, zone, ""); verr != nil {
				return verr
			} else if vr.AtLeast(auth.Viewer) {
				return nil
			}
			return auth.ErrViewAccessDenied
		}
	}
	if rec.Data.Scope == store.ZoneCertScopeRecord {
		recFQDN := parseOwnerFQDN(rec.Data.RecordName)
		if !recFQDN.IsRoot() {
			if err := r.caller.Check(r, auth.Request{Action: auth.ReadRecords, Zone: zone, Name: recFQDN, Type: dns.TypeA}); err == nil {
				return nil
			}
			if err := r.caller.CanManageRecordCertificate(r, zone, recFQDN, s.isZoneDNS01Enabled(r, zone)); err == nil {
				return nil
			}
			if err := r.caller.CanDownloadRecordCertificate(r, zone, recFQDN, rec.CertID, s.isZoneDNS01Enabled(r, zone)); err == nil {
				return nil
			}
		}
		return auth.ErrForbidden
	}
	if err := r.caller.CanManageZoneCertificate(r, zone); err == nil {
		return nil
	}
	if err := r.caller.CanDownloadZoneCertificate(r, zone, rec.CertID); err == nil {
		return nil
	}
	return auth.ErrForbidden
}

func deriveDeletedCertRecord(zone dns.Name, certID string, sans []string) store.ZoneCertificateRecord {
	rec := store.ZoneCertificateRecord{
		Zone:   zone,
		CertID: certID,
		Data: store.ZoneCertificateData{
			CertID: certID,
			Scope:  store.ZoneCertScopeZone,
		},
	}
	if certID == store.DefaultZoneCertID {
		return rec
	}
	zLower := zone.Lower()
	if candidate := parseOwnerFQDN(certID); !candidate.IsRoot() && candidate.IsSubdomainOf(zLower) && !candidate.Equal(zLower) && !strings.HasPrefix(candidate.String(), "*.") {
		rec.Data.Scope = store.ZoneCertScopeRecord
		rec.Data.RecordName = strings.TrimSuffix(candidate.String(), ".")
		return rec
	}
	for _, san := range sans {
		sv := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(san), "."))
		if sv == "" || strings.HasPrefix(sv, "*.") {
			continue
		}
		if candidate := parseOwnerFQDN(sv); !candidate.IsRoot() && candidate.IsSubdomainOf(zLower) && !candidate.Equal(zLower) {
			rec.Data.Scope = store.ZoneCertScopeRecord
			rec.Data.RecordName = sv
			return rec
		}
	}
	return rec
}

func (s *Server) checkCanReadDeletedCertHistory(r *request, zone dns.Name, certID string, sans []string) error {
	return s.checkCanReadCert(r, zone, deriveDeletedCertRecord(zone, certID, sans))
}

func (s *Server) checkCanDownloadDeletedCertHistory(r *request, zone dns.Name, certID string, sans []string) error {
	return s.checkCanDownloadCert(r, zone, deriveDeletedCertRecord(zone, certID, sans))
}

func (s *Server) validateSelfServiceExtraSANs(r *request, zone dns.Name, extraSANs []string, dns01 bool) error {
	for _, raw := range extraSANs {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		if err := r.caller.CanManageRecordCertificate(r, zone, parseOwnerFQDN(raw), dns01); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) checkSelfServiceKeyBinding(r *request, zone dns.Name, recordName, keyID string, keyIsGlobal bool) error {
	if keyIsGlobal {
		return auth.ErrForbidden
	}
	normOwner := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(recordName), "."))
	normKey := strings.ToLower(strings.TrimSpace(keyID))
	if normKey == "" {
		return nil
	}
	if normKey == store.DefaultManagedKeyID {
		return auth.ErrForbidden
	}
	mk, err := s.Store.GetManagedKey(r, zone, normKey)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if normOwner == "" || !strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(mk.Data.OwnerRecord), "."), normOwner) {
		return auth.ErrForbidden
	}
	return nil
}

func (s *Server) canReadZoneManagedKey(r *request, zone dns.Name, rec store.ManagedKeyRecord) error {
	if r.identity.HasCertificates {
		allowed := false
		if ok, err := r.caller.CanReadCertificateScope(r, rec.KeyID, dns.Name{}); err != nil {
			return err
		} else if ok {
			allowed = true
		}
		if !allowed {
			if ownerFQDN := parseOwnerFQDN(rec.Data.OwnerRecord); !ownerFQDN.IsRoot() {
				if ok, err := r.caller.CanReadCertificateScope(r, "", ownerFQDN); err != nil {
					return err
				} else if ok {
					allowed = true
				}
			}
		}
		if !allowed {
			for _, b := range rec.Data.Bindings {
				if ok, err := r.caller.CanReadCertificateScope(r, b, dns.Name{}); err != nil {
					return err
				} else if ok {
					allowed = true
					break
				}
			}
		}
		if !allowed {
			return auth.ErrForbidden
		}
	}
	if !r.identity.HasRules {
		hasAcctRules, err := r.caller.HasRecordRules(r, zone)
		if err != nil {
			return err
		}
		if !hasAcctRules {
			if vr, verr := r.caller.ViewRole(r, zone, ""); verr != nil {
				return verr
			} else if vr.AtLeast(auth.Viewer) {
				return nil
			}
			return auth.ErrViewAccessDenied
		}
	}
	ownerFQDN := parseOwnerFQDN(rec.Data.OwnerRecord)
	if !ownerFQDN.IsRoot() {
		if err := r.caller.CanManageZoneManagedKey(r, zone, rec.KeyID, ownerFQDN, s.isZoneDNS01Enabled(r, zone)); err == nil {
			return nil
		}
		if err := r.caller.CanDownloadZoneManagedKey(r, zone, rec.KeyID, ownerFQDN, s.isZoneDNS01Enabled(r, zone)); err == nil || errors.Is(err, auth.ErrReauthRequired) {
			return nil
		}
	}
	return auth.ErrForbidden
}

func (s *Server) checkCanManageCert(r *request, zone dns.Name, rec store.ZoneCertificateRecord) error {
	if rec.Data.Scope == store.ZoneCertScopeRecord {
		return r.caller.CanManageRecordCertificate(r, zone, parseOwnerFQDN(rec.Data.RecordName), s.isZoneDNS01Enabled(r, zone))
	}
	return r.caller.CanManageZoneCertificate(r, zone)
}

func (s *Server) checkCanDownloadCert(r *request, zone dns.Name, rec store.ZoneCertificateRecord) error {
	if rec.Data.Scope == store.ZoneCertScopeRecord {
		return r.caller.CanDownloadRecordCertificate(r, zone, parseOwnerFQDN(rec.Data.RecordName), rec.CertID, s.isZoneDNS01Enabled(r, zone))
	}
	return r.caller.CanDownloadZoneCertificate(r, zone, rec.CertID)
}

func (s *Server) readMCPExportKeyOptions(f *form) (cert.ExportKeyOptions, string) {
	var opts cert.ExportKeyOptions
	if f.has("pqc_format") {
		pqc := f.word("pqc_format", string(cert.PQCFormatSeed), string(cert.PQCFormatExpanded), string(cert.PQCFormatBoth))
		opts.PQCFormat = cert.PQCKeyFormat(pqc)
	}
	encFlag := f.optionalBool("encrypted")
	passText, _ := f.optionalText("passphrase", maxPassphraseLen)
	requireEnc := s.Auth != nil && s.Auth.RequiresEncryptedExport()
	wantEnc := requireEnc || (encFlag != nil && *encFlag) || passText != ""
	format := "pkcs8_pem"
	if wantEnc {
		format = "pkcs8_encrypted_pem"
		if len(passText) < 12 {
			if requireEnc {
				f.fail("passphrase", "Server policy requires encrypted export; provide a passphrase of at least 12 bytes.")
			} else {
				f.fail("passphrase", "Encrypted export requires a passphrase of at least 12 bytes.")
			}
		} else {
			opts.Encrypted = true
			opts.Passphrase = []byte(passText)
		}
	}
	return opts, format
}

func (s *Server) checkTenantCertQuota(r *request, zone dns.Name) error {
	zi, ok := s.Store.ZoneInfo(store.ZoneKey(zone))
	if !ok || zi.TenantID == "" {
		return nil
	}
	cur, err := s.Store.CountTenantZoneCertificates(r, zi.TenantID, true)
	if err != nil {
		return err
	}
	if err := r.caller.CheckTenantZoneCertificateQuota(r, zone, cur); err != nil {
		return err
	}
	if it, terr := s.Store.Item(r, store.TenantKey(zi.TenantID)); terr == nil {
		var payload struct {
			Quotas struct {
				MaxZoneCertificates int `json:"max_zone_certificates"`
			} `json:"quotas"`
		}
		if json.Unmarshal(it.Value.Data, &payload) == nil && payload.Quotas.MaxZoneCertificates > 0 && cur >= payload.Quotas.MaxZoneCertificates {
			return mapZoneCertError(fmt.Errorf("%w: tenant %q has %d active certificates (max %d)", cert.ErrTenantCertQuotaExceeded, zi.TenantID, cur, payload.Quotas.MaxZoneCertificates))
		}
	}
	return nil
}

func (s *Server) recordMCPDownloadError(artifact string, err error) {
	if err == nil || s.ZoneCertMetrics == nil {
		return
	}
	p := problemOf(err, false)
	st := statuses[p.code]
	if st == 0 {
		st = http.StatusInternalServerError
	}
	s.ZoneCertMetrics.RecordDownload(artifact, st)
}

// =========================================================================
// 1-11: Zone and Record Certificate Tools
// =========================================================================

func (s *Server) toolListZoneCertificates(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone, hasZone := f.optionalText("zone", maxNameText)
	statusFilter, _ := f.optionalText("status", 64)
	if statusFilter != "" && !store.ZoneCertStatus(statusFilter).Valid() {
		f.fail("status", "Must be a valid certificate status.")
	}
	pArgs := readPageArgs(f, defaultPage, maxPage, true)
	if err := f.done(); err != nil {
		return nil, err
	}

	var recs []store.ZoneCertificateRecord
	if hasZone && rawZone != "" {
		zone, err := s.resolveVisibleZone(r, rawZone)
		if err != nil {
			return nil, err
		}
		all, err := s.Store.ListZoneCertificates(r, &zone)
		if err != nil {
			return nil, err
		}
		for _, rec := range all {
			if err := s.checkCanReadCert(r, zone, rec); err != nil {
				continue
			}
			if statusFilter != "" && string(rec.Data.Status) != statusFilter {
				continue
			}
			recs = append(recs, rec)
		}
	} else {
		visZones, err := s.visibleZonesForKeys(r)
		if err != nil {
			return nil, err
		}
		visSet := make(map[string]bool, len(visZones))
		for _, z := range visZones {
			visSet[z.Zone.Lower().String()] = true
		}
		all, err := s.Store.ListZoneCertificates(r, nil)
		if err != nil {
			return nil, err
		}
		for _, rec := range all {
			if !visSet[rec.Zone.Lower().String()] {
				continue
			}
			if err := s.checkCanReadCert(r, rec.Zone.Lower(), rec); err != nil {
				continue
			}
			if statusFilter != "" && string(rec.Data.Status) != statusFilter {
				continue
			}
			recs = append(recs, rec)
		}
	}

	slices.SortFunc(recs, func(a, b store.ZoneCertificateRecord) int {
		if c := cmp.Compare(nameText(a.Zone), nameText(b.Zone)); c != 0 {
			return c
		}
		if a.CertID == store.DefaultZoneCertID && b.CertID != store.DefaultZoneCertID {
			return -1
		}
		if b.CertID == store.DefaultZoneCertID && a.CertID != store.DefaultZoneCertID {
			return 1
		}
		return cmp.Compare(a.CertID, b.CertID)
	})
	return listPaginated(s, recs, pArgs, "mcp-zone-certs", "", func(rec store.ZoneCertificateRecord) string {
		return nameText(rec.Zone) + "/" + rec.CertID
	}, func(rec store.ZoneCertificateRecord) any {
		return viewZoneCert(rec)
	})
}

func (s *Server) toolGetZoneCertificate(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone := f.text("zone", maxNameText)
	certID, hasID := f.optionalText("cert_id", 255)
	if err := f.done(); err != nil {
		return nil, err
	}
	zone, err := s.resolveVisibleZone(r, rawZone)
	if err != nil {
		return nil, err
	}
	if !hasID || certID == "" {
		certID = store.DefaultZoneCertID
	}
	certID = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(certID), "."))
	rec, err := s.Store.GetZoneCertificate(r, zone, certID)
	if errors.Is(err, store.ErrNotFound) {
		if certID == store.DefaultZoneCertID {
			if err := s.checkCanReadCert(r, zone, store.ZoneCertificateRecord{
				Zone: zone, CertID: store.DefaultZoneCertID, Data: store.ZoneCertificateData{Scope: store.ZoneCertScopeZone},
			}); err != nil {
				return nil, err
			}
			return defaultDisabledZoneCertView(zone, s.zoneCertConfig()), nil
		}
		if err := s.checkCanReadCert(r, zone, deriveDeletedCertRecord(zone, certID, nil)); err != nil {
			return nil, err
		}
		return nil, notFound()
	}
	if err != nil {
		return nil, err
	}
	if err := s.checkCanReadCert(r, zone, rec); err != nil {
		return nil, err
	}
	return viewZoneCert(rec), nil
}

func (s *Server) toolConfigureZoneCertificate(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone := f.text("zone", maxNameText)
	certID, hasID := f.optionalText("cert_id", 255)
	enabledPtr := f.optionalBool("enabled")
	dns01Ptr := f.optionalBool("dns01_enabled")
	profile, _ := f.optionalText("profile", 64)
	acmeProfile, _ := f.optionalText("acme_profile", 64)
	incApexPtr := f.optionalBool("include_apex")
	incWildPtr := f.optionalBool("include_wildcard")
	var extraSANs []string
	if f.has("extra_sans") && f.fields["extra_sans"].Kind() != 'n' {
		extraSANs = f.texts("extra_sans", 100)
	}
	keyID, _ := f.optionalText("key_id", 128)
	keyIsGlobalPtr := f.optionalBool("key_is_global")
	keyAlg, _ := f.optionalText("key_algorithm", 64)
	rotPtr := f.optionalBool("rotate_on_renew")
	rawVer, hasVer := f.optionalText("version", 64)
	if err := f.done(); err != nil {
		return nil, err
	}
	if err := s.checkWritesStopped(); err != nil {
		return nil, err
	}
	zone, err := s.resolveVisibleZone(r, rawZone)
	if err != nil {
		return nil, err
	}
	if !hasID || certID == "" {
		certID = store.DefaultZoneCertID
	}
	certID = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(certID), "."))

	existing, gerr := s.Store.GetZoneCertificate(r, zone, certID)
	switch {
	case gerr == nil:
		if err := s.checkCanManageCert(r, zone, existing); err != nil {
			return nil, err
		}
		if !store.IsActiveZoneCert(existing.Data) {
			if err := s.checkTenantCertQuota(r, zone); err != nil {
				return nil, err
			}
		}
		if existing.Data.Scope == store.ZoneCertScopeRecord && dns01Ptr != nil {
			return nil, invalid("invalid_request", fieldFinding("dns01_enabled", "dns01_enabled can only be set on the default zone certificate."))
		}
	case errors.Is(gerr, store.ErrNotFound):
		if certID != store.DefaultZoneCertID {
			if err := s.checkCanManageCert(r, zone, deriveDeletedCertRecord(zone, certID, nil)); err != nil {
				return nil, err
			}
			return nil, notFound()
		}
		if err := r.caller.CanManageZoneCertificate(r, zone); err != nil {
			return nil, err
		}
	default:
		return nil, gerr
	}

	var expectedVer *store.Version
	if hasVer && rawVer != "" {
		if v, verr := store.ParseVersion(rawVer); verr == nil {
			expectedVer = &v
		} else {
			return nil, invalid("invalid_request", fieldFinding("version", "Must be a valid version."))
		}
	}

	svc, err := s.zoneCertService()
	if err != nil {
		return nil, err
	}
	enabled := false
	if enabledPtr != nil {
		enabled = *enabledPtr
	} else if gerr == nil {
		enabled = existing.Data.Enabled
	}
	if enabled && (errors.Is(gerr, store.ErrNotFound) || !store.IsActiveZoneCert(existing.Data)) {
		if err := s.checkTenantCertQuota(r, zone); err != nil {
			return nil, err
		}
	}
	keyIsGlobal := keyIsGlobalPtr != nil && *keyIsGlobalPtr
	var restrictOwner string
	if r.caller.CanManageZoneCertificate(r, zone) != nil {
		if gerr != nil || existing.Data.Scope != store.ZoneCertScopeRecord || strings.TrimSpace(existing.Data.RecordName) == "" {
			return nil, auth.ErrForbidden
		}
		dns01 := s.isZoneDNS01Enabled(r, zone)
		if err := s.validateSelfServiceExtraSANs(r, zone, extraSANs, dns01); err != nil {
			return nil, err
		}
		if err := s.checkSelfServiceKeyBinding(r, zone, existing.Data.RecordName, keyID, keyIsGlobal); err != nil {
			return nil, err
		}
		restrictOwner = existing.Data.RecordName
	} else if keyIsGlobal {
		if err := r.caller.CanManageGlobalManagedKey(r); err != nil {
			return nil, err
		}
	}
	rec, err := svc.ConfigureZoneCertificate(r, zone, cert.ConfigureZoneCertRequest{
		CertID:                   certID,
		Enabled:                  enabled,
		DNS01Enabled:             dns01Ptr,
		Profile:                  profile,
		ACMEProfile:              acmeProfile,
		IncludeApex:              incApexPtr,
		IncludeWildcard:          incWildPtr,
		ExtraSANs:                extraSANs,
		KeyID:                    keyID,
		KeyIsGlobal:              keyIsGlobal,
		KeyAlgorithm:             keyAlg,
		RotateOnRenew:            rotPtr,
		RestrictKeyToOwnerRecord: restrictOwner,
		ExpectedVersion:          expectedVer,
		Actor:                    mcpEditActor(r),
	})
	if err != nil {
		return nil, mapZoneCertError(err)
	}
	s.keySecurityAudit(r, "Zone certificate configured", "zone_certificate", "zone_cert.configure",
		nameText(zone)+"/"+certID, "ok",
		[]ulog.Field{ulog.String("zone", nameText(zone)), ulog.String("cert_id", certID)},
		[]string{"zone=" + nameText(zone), "cert_id=" + certID},
	)
	return viewZoneCert(rec), nil
}

func (s *Server) toolCreateRecordCertificate(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone := f.text("zone", maxNameText)
	recordName := strings.TrimSpace(f.text("record_name", maxNameText))
	certID, _ := f.optionalText("cert_id", 255)
	modeRaw, _ := f.optionalText("mode", 16)
	enabledPtr := f.optionalBool("enabled")
	profile, _ := f.optionalText("profile", 64)
	acmeProfile, _ := f.optionalText("acme_profile", 64)
	var extraSANs []string
	if f.has("extra_sans") && f.fields["extra_sans"].Kind() != 'n' {
		extraSANs = f.texts("extra_sans", 100)
	}
	keyID, _ := f.optionalText("key_id", 128)
	keyIsGlobalPtr := f.optionalBool("key_is_global")
	keyAlg, _ := f.optionalText("key_algorithm", 64)
	rotPtr := f.optionalBool("rotate_on_renew")
	if err := f.done(); err != nil {
		return nil, err
	}
	if err := s.checkWritesStopped(); err != nil {
		return nil, err
	}
	zone, err := s.resolveVisibleZone(r, rawZone)
	if err != nil {
		return nil, err
	}
	recFQDN, perr := dns.ParseName(recordName)
	if perr != nil || recFQDN.IsRoot() {
		return nil, invalid("invalid_request", fieldFinding("record_name", "Must be a valid DNS name within the zone."))
	}
	recFQDN = recFQDN.Lower()
	if !recFQDN.Equal(zone) && !strings.HasSuffix(recFQDN.String(), "."+zone.String()) {
		return nil, invalid("invalid_request", fieldFinding("record_name", "Must be within the zone."))
	}
	dns01 := s.isZoneDNS01Enabled(r, zone)
	if err := r.caller.CanManageRecordCertificate(r, zone, recFQDN, dns01); err != nil {
		return nil, err
	}
	keyIsGlobal := keyIsGlobalPtr != nil && *keyIsGlobalPtr
	var restrictOwner string
	recNorm := strings.TrimSuffix(recFQDN.String(), ".")
	if r.caller.CanManageZoneCertificate(r, zone) != nil {
		if err := s.validateSelfServiceExtraSANs(r, zone, extraSANs, dns01); err != nil {
			return nil, err
		}
		if err := s.checkSelfServiceKeyBinding(r, zone, recNorm, keyID, keyIsGlobal); err != nil {
			return nil, err
		}
		restrictOwner = recNorm
	} else if keyIsGlobal {
		if err := r.caller.CanManageGlobalManagedKey(r); err != nil {
			return nil, err
		}
	}
	if err := s.checkTenantCertQuota(r, zone); err != nil {
		return nil, err
	}
	mode := store.ZoneCertModeACME
	if modeRaw != "" {
		switch store.ZoneCertMode(modeRaw) {
		case store.ZoneCertModeACME, store.ZoneCertModeManual:
			mode = store.ZoneCertMode(modeRaw)
		default:
			return nil, invalid("invalid_request", fieldFinding("mode", "Must be \"acme\" or \"manual\"."))
		}
	}
	enabled := mode == store.ZoneCertModeACME
	if enabledPtr != nil {
		enabled = *enabledPtr
	}
	svc, err := s.zoneCertService()
	if err != nil {
		return nil, err
	}
	rec, err := svc.CreateRecordCertificate(r, zone, cert.CreateRecordCertRequest{
		CertID:                   certID,
		RecordName:               recordName,
		Mode:                     mode,
		Enabled:                  enabled,
		Profile:                  profile,
		ACMEProfile:              acmeProfile,
		ExtraSANs:                extraSANs,
		KeyID:                    keyID,
		KeyIsGlobal:              keyIsGlobal,
		KeyAlgorithm:             keyAlg,
		RotateOnRenew:            rotPtr,
		RestrictKeyToOwnerRecord: restrictOwner,
		Actor:                    mcpEditActor(r),
	})
	if err != nil {
		return nil, mapZoneCertError(err)
	}
	s.keySecurityAudit(r, "Record certificate created", "zone_certificate", "zone_cert.create",
		nameText(zone)+"/"+rec.CertID, "ok",
		[]ulog.Field{ulog.String("zone", nameText(zone)), ulog.String("cert_id", rec.CertID)},
		[]string{"zone=" + nameText(zone), "cert_id=" + rec.CertID},
	)
	return viewZoneCert(rec), nil
}

func (s *Server) toolRenewZoneCertificate(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone := f.text("zone", maxNameText)
	certID, hasID := f.optionalText("cert_id", 255)
	if err := f.done(); err != nil {
		return nil, err
	}
	if err := s.checkWritesStopped(); err != nil {
		return nil, err
	}
	zone, err := s.resolveVisibleZone(r, rawZone)
	if err != nil {
		return nil, err
	}
	if !hasID || certID == "" {
		certID = store.DefaultZoneCertID
	}
	certID = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(certID), "."))
	rec, err := s.Store.GetZoneCertificate(r, zone, certID)
	if errors.Is(err, store.ErrNotFound) {
		if cerr := s.checkCanManageCert(r, zone, deriveDeletedCertRecord(zone, certID, nil)); cerr != nil {
			return nil, cerr
		}
		return nil, notFound()
	}
	if err != nil {
		return nil, err
	}
	if err := s.checkCanManageCert(r, zone, rec); err != nil {
		return nil, err
	}
	if s.ZoneCerts == nil {
		return nil, cert.ErrZoneCertDisabled
	}
	if err := s.ZoneCerts.RenewNow(r, zone, certID); err != nil {
		return nil, mapZoneCertError(err)
	}
	updated, err := s.Store.GetZoneCertificate(r, zone, certID)
	if err != nil {
		return nil, err
	}
	s.keySecurityAudit(r, "Zone certificate renewed", "zone_certificate", "zone_cert.renew",
		nameText(zone)+"/"+certID, "ok",
		[]ulog.Field{ulog.String("zone", nameText(zone)), ulog.String("cert_id", certID)},
		[]string{"zone=" + nameText(zone), "cert_id=" + certID},
	)
	return viewZoneCert(updated), nil
}

func (s *Server) toolRevokeZoneCertificate(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone := f.text("zone", maxNameText)
	certID, hasID := f.optionalText("cert_id", 255)
	reason, _ := f.optionalText("reason", 64)
	reissuePtr := f.optionalBool("reissue")
	if err := f.done(); err != nil {
		return nil, err
	}
	if err := s.checkWritesStopped(); err != nil {
		return nil, err
	}
	zone, err := s.resolveVisibleZone(r, rawZone)
	if err != nil {
		return nil, err
	}
	if !hasID || certID == "" {
		certID = store.DefaultZoneCertID
	}
	certID = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(certID), "."))
	rec, err := s.Store.GetZoneCertificate(r, zone, certID)
	if errors.Is(err, store.ErrNotFound) {
		if cerr := s.checkCanManageCert(r, zone, deriveDeletedCertRecord(zone, certID, nil)); cerr != nil {
			return nil, cerr
		}
		return nil, notFound()
	}
	if err != nil {
		return nil, err
	}
	if err := s.checkCanManageCert(r, zone, rec); err != nil {
		return nil, err
	}
	if reason == "" {
		reason = "unspecified"
	}
	reissue := reissuePtr != nil && *reissuePtr
	if s.ZoneCerts == nil {
		return nil, cert.ErrZoneCertDisabled
	}
	if err := s.ZoneCerts.Revoke(r, zone, certID, cert.RevokeZoneCertRequest{
		Reason:  reason,
		Reissue: reissue,
		Actor:   mcpEditActor(r),
	}); err != nil {
		return nil, mapZoneCertError(err)
	}
	updated, err := s.Store.GetZoneCertificate(r, zone, certID)
	if err != nil {
		return nil, err
	}
	s.keySecurityAudit(r, "Zone certificate revoked", "zone_certificate", "zone_cert.revoke",
		nameText(zone)+"/"+certID, "ok",
		[]ulog.Field{ulog.String("zone", nameText(zone)), ulog.String("cert_id", certID), ulog.String("reason", reason)},
		[]string{"zone=" + nameText(zone), "cert_id=" + certID, "reason=" + reason},
	)
	return viewZoneCert(updated), nil
}

func (s *Server) toolUploadZoneCertificate(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone := f.text("zone", maxNameText)
	certID, hasID := f.optionalText("cert_id", 255)
	certPEM := f.text("cert_pem", maxTLSCertPEMLen)
	chainPEM, _ := f.optionalText("chain_pem", maxTLSCertPEMLen)
	privPEM, _ := f.optionalText("private_key_pem", maxTLSKeyPEMLen)
	pass, _ := f.optionalText("passphrase", maxPassphraseLen)
	keyID, _ := f.optionalText("key_id", 128)
	keyIsGlobalPtr := f.optionalBool("key_is_global")
	if err := f.done(); err != nil {
		return nil, err
	}
	privBytes := []byte(privPEM)
	passBytes := []byte(pass)
	defer clear(privBytes)
	defer clear(passBytes)

	if err := s.checkWritesStopped(); err != nil {
		return nil, err
	}
	zone, err := s.resolveVisibleZone(r, rawZone)
	if err != nil {
		return nil, err
	}
	if !hasID || certID == "" {
		certID = store.DefaultZoneCertID
	}
	certID = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(certID), "."))
	existing, gerr := s.Store.GetZoneCertificate(r, zone, certID)
	var (
		restrictOwner  string
		disallowGlobal bool
		recordName     string
	)
	switch {
	case gerr == nil:
		if err := s.checkCanManageCert(r, zone, existing); err != nil {
			return nil, err
		}
		if !store.IsActiveZoneCert(existing.Data) {
			if err := s.checkTenantCertQuota(r, zone); err != nil {
				return nil, err
			}
		}
	case errors.Is(gerr, store.ErrNotFound):
		if certID == store.DefaultZoneCertID {
			if err := r.caller.CanManageZoneCertificate(r, zone); err != nil {
				return nil, err
			}
		} else {
			if err := r.caller.CanManageRecordCertificate(r, zone, parseOwnerFQDN(certID), s.isZoneDNS01Enabled(r, zone)); err != nil {
				return nil, err
			}
			recordName = certID
		}
		if err := s.checkTenantCertQuota(r, zone); err != nil {
			return nil, err
		}
	default:
		return nil, gerr
	}
	keyIsGlobal := keyIsGlobalPtr != nil && *keyIsGlobalPtr
	if r.caller.CanManageZoneCertificate(r, zone) != nil {
		if certID == store.DefaultZoneCertID {
			return nil, auth.ErrForbidden
		}
		if gerr == nil {
			if existing.Data.Scope != store.ZoneCertScopeRecord || strings.TrimSpace(existing.Data.RecordName) == "" {
				return nil, auth.ErrForbidden
			}
			restrictOwner = existing.Data.RecordName
		} else {
			restrictOwner = certID
		}
		if err := s.checkSelfServiceKeyBinding(r, zone, restrictOwner, keyID, keyIsGlobal); err != nil {
			return nil, err
		}
		disallowGlobal = true
	} else if keyIsGlobal {
		if err := r.caller.CanManageGlobalManagedKey(r); err != nil {
			return nil, err
		}
	}
	svc, err := s.zoneCertService()
	if err != nil {
		return nil, err
	}
	fullCertPEM := certPEM
	if strings.TrimSpace(chainPEM) != "" {
		fullCertPEM = strings.TrimSpace(certPEM) + "\n" + strings.TrimSpace(chainPEM) + "\n"
	}
	rec, _, err := svc.UploadManualCertificate(r, zone, certID, cert.UploadManualCertRequest{
		CertPEM:                       []byte(fullCertPEM),
		PrivateKeyPEM:                 privBytes,
		Passphrase:                    passBytes,
		KeyID:                         keyID,
		KeyIsGlobal:                   keyIsGlobal,
		RecordName:                    recordName,
		RestrictKeyMatchToOwnerRecord: restrictOwner,
		DisallowGlobalKeyMatch:        disallowGlobal,
		Actor:                         mcpEditActor(r),
	})
	if err != nil {
		return nil, mapZoneCertError(err)
	}
	s.keySecurityAudit(r, "Manual zone certificate uploaded", "zone_certificate", "zone_cert.upload",
		nameText(zone)+"/"+certID, "ok",
		[]ulog.Field{ulog.String("zone", nameText(zone)), ulog.String("cert_id", certID)},
		[]string{"zone=" + nameText(zone), "cert_id=" + certID},
	)
	return viewZoneCert(rec), nil
}

func (s *Server) toolDeleteZoneCertificate(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone := f.text("zone", maxNameText)
	certID, hasID := f.optionalText("cert_id", 255)
	keepHistPtr := f.optionalBool("keep_history")
	if err := f.done(); err != nil {
		return nil, err
	}
	if err := s.checkWritesStopped(); err != nil {
		return nil, err
	}
	zone, err := s.resolveVisibleZone(r, rawZone)
	if err != nil {
		return nil, err
	}
	if !hasID || certID == "" {
		certID = store.DefaultZoneCertID
	}
	certID = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(certID), "."))
	rec, err := s.Store.GetZoneCertificate(r, zone, certID)
	if errors.Is(err, store.ErrNotFound) {
		if cerr := s.checkCanManageCert(r, zone, deriveDeletedCertRecord(zone, certID, nil)); cerr != nil {
			return nil, cerr
		}
		return nil, notFound()
	}
	if err != nil {
		return nil, err
	}
	if err := s.checkCanManageCert(r, zone, rec); err != nil {
		return nil, err
	}
	svc, err := s.zoneCertService()
	if err != nil {
		return nil, err
	}
	keepHistory := true
	if keepHistPtr != nil {
		keepHistory = *keepHistPtr
	}
	if err := svc.DeleteZoneCertificate(r, zone, certID, keepHistory, mcpEditActor(r)); err != nil {
		return nil, mapZoneCertError(err)
	}
	s.keySecurityAudit(r, "Zone certificate deleted", "zone_certificate", "zone_cert.delete",
		nameText(zone)+"/"+certID, "ok",
		[]ulog.Field{ulog.String("zone", nameText(zone)), ulog.String("cert_id", certID)},
		[]string{"zone=" + nameText(zone), "cert_id=" + certID},
	)
	return map[string]any{"deleted": true, "zone": nameText(zone), "cert_id": certID, "keep_history": keepHistory}, nil
}

func (s *Server) toolDownloadZoneCertificateBundle(r *request, args jsontext.Value) (out any, retErr error) {
	defer func() {
		if retErr != nil {
			s.recordMCPDownloadError("bundle", retErr)
		}
	}()
	if !s.mcpZoneCertPrivateAllowed() {
		return nil, newProblem("forbidden", "Downloading certificate private keys via MCP is disabled by mcp.zone_certificates_private_key.")
	}
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone := f.text("zone", maxNameText)
	certID, hasID := f.optionalText("cert_id", 255)
	exportOpts, format := s.readMCPExportKeyOptions(f)
	defer clear(exportOpts.Passphrase)
	if err := f.done(); err != nil {
		return nil, err
	}
	zone, err := s.resolveVisibleZone(r, rawZone)
	if err != nil {
		return nil, err
	}
	if !hasID || certID == "" {
		certID = store.DefaultZoneCertID
	}
	certID = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(certID), "."))
	rec, err := s.Store.GetZoneCertificate(r, zone, certID)
	if errors.Is(err, store.ErrNotFound) {
		if cerr := s.checkCanDownloadCert(r, zone, deriveDeletedCertRecord(zone, certID, nil)); cerr != nil {
			return nil, cerr
		}
		return nil, notFound()
	}
	if err != nil {
		return nil, err
	}
	if err := s.checkCanDownloadCert(r, zone, rec); err != nil {
		return nil, err
	}
	svc, err := s.zoneCertService()
	if err != nil {
		return nil, err
	}
	bundle, err := svc.BuildCertificateBundle(r, zone, certID, 0, true, exportOpts)
	if err != nil {
		return nil, mapZoneCertError(err)
	}
	defer bundle.Clear()

	rawJSON, err := json.Marshal(bundle)
	if err != nil {
		return nil, err
	}
	if s.ZoneCertMetrics != nil {
		s.ZoneCertMetrics.RecordDownload("bundle", http.StatusOK)
	}
	s.keySecurityAudit(r, "Zone certificate bundle downloaded", "zone_certificate", "zone_cert.download_bundle",
		nameText(zone)+"/"+certID, "ok",
		[]ulog.Field{ulog.String("zone", nameText(zone)), ulog.String("cert_id", certID), ulog.String("format", format)},
		[]string{"zone=" + nameText(zone), "cert_id=" + certID, "format=" + format},
	)
	return secretRawJSON(rawJSON), nil
}

func (s *Server) toolListZoneCertificateHistory(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone := f.text("zone", maxNameText)
	certID, hasID := f.optionalText("cert_id", 255)
	pArgs := readPageArgs(f, defaultPage, maxPage, true)
	if err := f.done(); err != nil {
		return nil, err
	}
	zone, err := s.resolveVisibleZone(r, rawZone)
	if err != nil {
		return nil, err
	}
	if !hasID || certID == "" {
		certID = store.DefaultZoneCertID
	}
	certID = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(certID), "."))
	versions, err := s.Store.ListZoneCertificateVersions(r, zone, certID)
	if err != nil {
		return nil, err
	}
	if rec, gerr := s.Store.GetZoneCertificate(r, zone, certID); gerr == nil {
		if err := s.checkCanReadCert(r, zone, rec); err != nil {
			return nil, err
		}
	} else if !errors.Is(gerr, store.ErrNotFound) {
		return nil, gerr
	} else {
		var sans []string
		if len(versions) > 0 {
			sans = versions[len(versions)-1].Data.SANs
		}
		if err := s.checkCanReadDeletedCertHistory(r, zone, certID, sans); err != nil {
			return nil, err
		}
	}
	slices.SortFunc(versions, func(a, b store.ZoneCertificateVersionRecord) int {
		return cmp.Compare(b.CertVersion, a.CertVersion)
	})
	return listPaginated(s, versions, pArgs, "mcp-zone-cert-history", "", func(v store.ZoneCertificateVersionRecord) string {
		return fmt.Sprintf("%020d", v.CertVersion)
	}, func(v store.ZoneCertificateVersionRecord) any {
		return viewZoneCertVersionSummary(v)
	})
}

func (s *Server) toolGetZoneCertificateVersion(r *request, args jsontext.Value) (out any, retErr error) {
	incPriv := false
	defer func() {
		if incPriv && retErr != nil {
			s.recordMCPDownloadError("privkey.pem", retErr)
		}
	}()
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone := f.text("zone", maxNameText)
	certID, hasID := f.optionalText("cert_id", 255)
	verNum := f.integer("version", 1<<30, 0)
	incPrivPtr := f.optionalBool("include_private")
	incPriv = incPrivPtr != nil && *incPrivPtr
	var exportOpts cert.ExportKeyOptions
	var format string
	if incPriv {
		exportOpts, format = s.readMCPExportKeyOptions(f)
		defer clear(exportOpts.Passphrase)
	} else {
		f.known["pqc_format"], f.known["encrypted"], f.known["passphrase"] = true, true, true
	}
	if err := f.done(); err != nil {
		return nil, err
	}
	if verNum == 0 {
		return nil, invalid("invalid_request", fieldFinding("version", "Must be a positive version number."))
	}
	if incPriv && !s.mcpZoneCertPrivateAllowed() {
		return nil, newProblem("forbidden", "Downloading certificate private keys via MCP is disabled by mcp.zone_certificates_private_key.")
	}
	zone, err := s.resolveVisibleZone(r, rawZone)
	if err != nil {
		return nil, err
	}
	if !hasID || certID == "" {
		certID = store.DefaultZoneCertID
	}
	certID = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(certID), "."))
	rec, gerr := s.Store.GetZoneCertificate(r, zone, certID)
	verRec, verErr := s.Store.GetZoneCertificateVersion(r, zone, certID, uint64(verNum))
	if verErr != nil && !errors.Is(verErr, store.ErrNotFound) {
		return nil, verErr
	}
	var verSANs []string
	if verErr == nil {
		verSANs = verRec.Data.SANs
	}
	switch {
	case gerr == nil:
		if incPriv {
			if err := s.checkCanDownloadCert(r, zone, rec); err != nil {
				return nil, err
			}
		} else if err := s.checkCanReadCert(r, zone, rec); err != nil {
			return nil, err
		}
	case !errors.Is(gerr, store.ErrNotFound):
		return nil, gerr
	default:
		if incPriv {
			if err := s.checkCanDownloadDeletedCertHistory(r, zone, certID, verSANs); err != nil {
				return nil, err
			}
		} else if err := s.checkCanReadDeletedCertHistory(r, zone, certID, verSANs); err != nil {
			return nil, err
		}
	}
	if errors.Is(verErr, store.ErrNotFound) {
		return nil, notFound()
	}
	svc, err := s.zoneCertService()
	if err != nil {
		return nil, err
	}
	bundle, err := svc.BuildCertificateBundle(r, zone, certID, uint64(verNum), incPriv, exportOpts)
	if err != nil {
		return nil, mapZoneCertError(err)
	}
	defer bundle.Clear()
	detail := zoneCertVersionDetailView{
		zoneCertVersionSummaryView: viewZoneCertVersionSummary(verRec),
		PublicKey:                  bundle.PublicKey,
		Certificate:                bundle.Certificate,
		Intermediate:               bundle.Intermediate,
		Fullchain:                  bundle.Fullchain,
		SHA256SUMS:                 bundle.SHA256SUMS,
	}
	if incPriv {
		p := string(bundle.PrivateKeyPEM)
		detail.PrivateKey = &p
		r.noCache = true
		if s.ZoneCertMetrics != nil {
			s.ZoneCertMetrics.RecordDownload("privkey.pem", http.StatusOK)
		}
		s.keySecurityAudit(r, "Historical zone certificate private key downloaded", "zone_certificate", "zone_cert.download_history_private",
			nameText(zone)+"/"+certID, "ok",
			[]ulog.Field{ulog.String("zone", nameText(zone)), ulog.String("cert_id", certID), ulog.String("format", format)},
			[]string{"zone=" + nameText(zone), "cert_id=" + certID, fmt.Sprintf("version=%d", verNum), "format=" + format},
		)
	}
	return detail, nil
}

// =========================================================================
// 12-20: Managed Asymmetric / PQC Key Vault Tools
// =========================================================================

func (s *Server) resolveManagedKeyScope(r *request, rawZone string, hasZone bool) (dns.Name, bool, error) {
	if !hasZone || strings.TrimSpace(rawZone) == "" {
		return dns.Name{}, true, nil
	}
	z, err := s.resolveVisibleZone(r, rawZone)
	if err != nil {
		return dns.Name{}, false, err
	}
	return z, false, nil
}

func (s *Server) toolListManagedKeys(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone, hasZone := f.optionalText("zone", maxNameText)
	scopeFilter, _ := f.optionalText("scope", 16)
	if scopeFilter != "" && scopeFilter != "zone" && scopeFilter != "global" && scopeFilter != "all" {
		f.fail("scope", "Must be \"zone\", \"global\", or \"all\".")
	}
	pArgs := readPageArgs(f, defaultPage, maxPage, true)
	if err := f.done(); err != nil {
		return nil, err
	}

	var recs []store.ManagedKeyRecord
	if hasZone && rawZone != "" {
		zone, err := s.resolveVisibleZone(r, rawZone)
		if err != nil {
			return nil, err
		}
		all, err := s.Store.ListManagedKeys(r, &zone)
		if err != nil {
			return nil, err
		}
		for _, rec := range all {
			if s.canReadZoneManagedKey(r, zone, rec) != nil {
				continue
			}
			recs = append(recs, rec)
		}
	} else {
		isGlobalAdmin := r.caller.CanManageGlobalManagedKey(r) == nil
		visZones, err := s.visibleZonesForKeys(r)
		if err != nil {
			return nil, err
		}
		visSet := make(map[string]bool, len(visZones))
		for _, z := range visZones {
			visSet[z.Zone.Lower().String()] = true
		}
		all, err := s.Store.ListManagedKeys(r, nil)
		if err != nil {
			return nil, err
		}
		for _, rec := range all {
			if rec.Zone.IsRoot() {
				if !isGlobalAdmin || scopeFilter == "zone" {
					continue
				}
			} else {
				if scopeFilter == "global" || !visSet[rec.Zone.Lower().String()] {
					continue
				}
				if s.canReadZoneManagedKey(r, rec.Zone.Lower(), rec) != nil {
					continue
				}
			}
			recs = append(recs, rec)
		}
	}

	slices.SortFunc(recs, func(a, b store.ManagedKeyRecord) int {
		az, bz := "", ""
		if !a.Zone.IsRoot() {
			az = nameText(a.Zone)
		}
		if !b.Zone.IsRoot() {
			bz = nameText(b.Zone)
		}
		if c := cmp.Compare(az, bz); c != 0 {
			return c
		}
		return cmp.Compare(a.KeyID, b.KeyID)
	})
	return listPaginated(s, recs, pArgs, "mcp-managed-keys", "", func(rec store.ManagedKeyRecord) string {
		if rec.Zone.IsRoot() {
			return "global/" + rec.KeyID
		}
		return nameText(rec.Zone) + "/" + rec.KeyID
	}, func(rec store.ManagedKeyRecord) any {
		var cur *store.ManagedKeyVersionRecord
		if rec.Data.CurrentVersion > 0 {
			if v, verr := s.Store.GetManagedKeyVersion(r, rec.Zone, rec.KeyID, rec.Data.CurrentVersion); verr == nil {
				cur = &v
			}
		}
		return viewManagedKey(rec, cur)
	})
}

func (s *Server) toolGetManagedKey(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone, hasZone := f.optionalText("zone", maxNameText)
	keyID := strings.ToLower(strings.TrimSpace(f.text("key_id", 128)))
	if err := f.done(); err != nil {
		return nil, err
	}
	zone, isGlobal, err := s.resolveManagedKeyScope(r, rawZone, hasZone)
	if err != nil {
		return nil, err
	}
	if isGlobal {
		if err := r.caller.CanManageGlobalManagedKey(r); err != nil {
			return nil, err
		}
	}
	rec, err := s.Store.GetManagedKey(r, zone, keyID)
	if err != nil {
		return nil, err
	}
	if !isGlobal {
		if err := s.canReadZoneManagedKey(r, zone, rec); err != nil {
			return nil, err
		}
	}
	versions, err := s.Store.ListManagedKeyVersions(r, zone, keyID)
	if err != nil {
		return nil, err
	}
	var cur *store.ManagedKeyVersionRecord
	vViews := make([]managedKeyVersionView, 0, len(versions))
	for i := range versions {
		vViews = append(vViews, viewManagedKeyVersion(versions[i]))
		if versions[i].KeyVersion == rec.Data.CurrentVersion {
			cur = &versions[i]
		}
	}
	return managedKeyDetailView{managedKeyView: viewManagedKey(rec, cur), Versions: vViews}, nil
}

func (s *Server) toolCreateManagedKey(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone, hasZone := f.optionalText("zone", maxNameText)
	keyID := strings.ToLower(strings.TrimSpace(f.text("key_id", 128)))
	alg := strings.TrimSpace(f.text("algorithm", 64))
	usage, _ := f.optionalText("usage", 32)
	desc, _ := f.optionalText("description", 500)
	rotPtr := f.optionalBool("rotate_on_renew")
	ownerRec, _ := f.optionalText("owner_record", maxNameText)
	if err := f.done(); err != nil {
		return nil, err
	}
	if err := s.checkWritesStopped(); err != nil {
		return nil, err
	}
	zone, isGlobal, err := s.resolveManagedKeyScope(r, rawZone, hasZone)
	if err != nil {
		return nil, err
	}
	if isGlobal {
		if err := r.caller.CanManageGlobalManagedKey(r); err != nil {
			return nil, err
		}
	} else {
		ownerFQDN := parseOwnerFQDN(ownerRec)
		if err := r.caller.CanManageZoneManagedKey(r, zone, keyID, ownerFQDN, s.isZoneDNS01Enabled(r, zone)); err != nil {
			return nil, err
		}
	}
	svc, err := s.zoneCertService()
	if err != nil {
		return nil, err
	}
	rec, ver, err := svc.CreateManagedKey(r, cert.CreateManagedKeyRequest{
		Zone:          zone,
		KeyID:         keyID,
		Algorithm:     alg,
		Usage:         usage,
		Description:   desc,
		RotateOnRenew: rotPtr != nil && *rotPtr,
		OwnerRecord:   ownerRec,
		Actor:         mcpEditActor(r),
	})
	if err != nil {
		return nil, mapZoneCertError(err)
	}
	target := "global/" + keyID
	if !isGlobal {
		target = nameText(zone) + "/" + keyID
	}
	s.keySecurityAudit(r, "Managed key created", "managed_key", "managed_key.create", target, "ok",
		[]ulog.Field{ulog.String("key_id", keyID), ulog.String("algorithm", rec.Data.Algorithm)},
		[]string{"key_id=" + keyID, "algorithm=" + rec.Data.Algorithm},
	)
	return managedKeyDetailView{
		managedKeyView: viewManagedKey(rec, &ver),
		Versions:       []managedKeyVersionView{viewManagedKeyVersion(ver)},
	}, nil
}

func (s *Server) toolImportManagedKey(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone, hasZone := f.optionalText("zone", maxNameText)
	keyID := strings.ToLower(strings.TrimSpace(f.text("key_id", 128)))
	privPEM := f.text("private_key_pem", maxTLSKeyPEMLen)
	pass, _ := f.optionalText("passphrase", maxPassphraseLen)
	usage, _ := f.optionalText("usage", 32)
	desc, _ := f.optionalText("description", 500)
	rotPtr := f.optionalBool("rotate_on_renew")
	ownerRec, _ := f.optionalText("owner_record", maxNameText)
	if err := f.done(); err != nil {
		return nil, err
	}
	privBytes := []byte(privPEM)
	passBytes := []byte(pass)
	defer clear(privBytes)
	defer clear(passBytes)

	if err := s.checkWritesStopped(); err != nil {
		return nil, err
	}
	zone, isGlobal, err := s.resolveManagedKeyScope(r, rawZone, hasZone)
	if err != nil {
		return nil, err
	}
	if isGlobal {
		if err := r.caller.CanManageGlobalManagedKey(r); err != nil {
			return nil, err
		}
	} else {
		ownerFQDN := parseOwnerFQDN(ownerRec)
		if err := r.caller.CanManageZoneManagedKey(r, zone, keyID, ownerFQDN, s.isZoneDNS01Enabled(r, zone)); err != nil {
			return nil, err
		}
	}
	svc, err := s.zoneCertService()
	if err != nil {
		return nil, err
	}
	rec, ver, err := svc.ImportManagedKey(r, cert.ImportManagedKeyRequest{
		Zone:          zone,
		KeyID:         keyID,
		PrivateKeyPEM: privBytes,
		Passphrase:    passBytes,
		Usage:         usage,
		Description:   desc,
		RotateOnRenew: rotPtr != nil && *rotPtr,
		OwnerRecord:   ownerRec,
		Actor:         mcpEditActor(r),
	})
	if err != nil {
		return nil, mapZoneCertError(err)
	}
	target := "global/" + keyID
	if !isGlobal {
		target = nameText(zone) + "/" + keyID
	}
	s.keySecurityAudit(r, "Managed key imported", "managed_key", "managed_key.import", target, "ok",
		[]ulog.Field{ulog.String("key_id", keyID), ulog.String("algorithm", rec.Data.Algorithm)},
		[]string{"key_id=" + keyID, "algorithm=" + rec.Data.Algorithm},
	)
	return managedKeyDetailView{
		managedKeyView: viewManagedKey(rec, &ver),
		Versions:       []managedKeyVersionView{viewManagedKeyVersion(ver)},
	}, nil
}

func (s *Server) toolRotateManagedKey(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone, hasZone := f.optionalText("zone", maxNameText)
	keyID := strings.ToLower(strings.TrimSpace(f.text("key_id", 128)))
	alg, _ := f.optionalText("algorithm", 64)
	privPEM, _ := f.optionalText("private_key_pem", maxTLSKeyPEMLen)
	pass, _ := f.optionalText("passphrase", maxPassphraseLen)
	reason, _ := f.optionalText("reason", 128)
	if err := f.done(); err != nil {
		return nil, err
	}
	privBytes := []byte(privPEM)
	passBytes := []byte(pass)
	defer clear(privBytes)
	defer clear(passBytes)

	if err := s.checkWritesStopped(); err != nil {
		return nil, err
	}
	zone, isGlobal, err := s.resolveManagedKeyScope(r, rawZone, hasZone)
	if err != nil {
		return nil, err
	}
	if isGlobal {
		if err := r.caller.CanManageGlobalManagedKey(r); err != nil {
			return nil, err
		}
	}
	existing, err := s.Store.GetManagedKey(r, zone, keyID)
	if err != nil {
		return nil, err
	}
	if !isGlobal {
		if err := r.caller.CanManageZoneManagedKey(r, zone, keyID, parseOwnerFQDN(existing.Data.OwnerRecord), s.isZoneDNS01Enabled(r, zone)); err != nil {
			return nil, err
		}
	}
	svc, err := s.zoneCertService()
	if err != nil {
		return nil, err
	}
	rec, ver, err := svc.RotateManagedKey(r, zone, keyID, cert.RotateManagedKeyRequest{
		Algorithm:     alg,
		PrivateKeyPEM: privBytes,
		Passphrase:    passBytes,
		Reason:        reason,
		Actor:         mcpEditActor(r),
	})
	if err != nil {
		return nil, mapZoneCertError(err)
	}
	target := "global/" + keyID
	if !isGlobal {
		target = nameText(zone) + "/" + keyID
	}
	s.keySecurityAudit(r, "Managed key rotated", "managed_key", "managed_key.rotate", target, "ok",
		[]ulog.Field{ulog.String("key_id", keyID), ulog.String("algorithm", rec.Data.Algorithm)},
		[]string{"key_id=" + keyID, fmt.Sprintf("version=%d", ver.KeyVersion)},
	)
	return managedKeyDetailView{
		managedKeyView: viewManagedKey(rec, &ver),
		Versions:       []managedKeyVersionView{viewManagedKeyVersion(ver)},
	}, nil
}

func (s *Server) toolGenerateManagedKeyCSR(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone, hasZone := f.optionalText("zone", maxNameText)
	keyID := strings.ToLower(strings.TrimSpace(f.text("key_id", 128)))
	cn := strings.TrimSpace(f.text("common_name", maxCSRNameLen))
	var sans []string
	if f.has("sans") && f.fields["sans"].Kind() != 'n' {
		sans = f.texts("sans", maxCSRSANs)
	}
	org, _ := f.optionalText("organization", 256)
	country, _ := f.optionalText("country", 8)
	if err := f.done(); err != nil {
		return nil, err
	}
	zone, isGlobal, err := s.resolveManagedKeyScope(r, rawZone, hasZone)
	if err != nil {
		return nil, err
	}
	if isGlobal {
		if err := r.caller.CanManageGlobalManagedKey(r); err != nil {
			return nil, err
		}
	}
	existing, err := s.Store.GetManagedKey(r, zone, keyID)
	if err != nil {
		return nil, err
	}
	if !isGlobal {
		if err := r.caller.CanManageZoneManagedKey(r, zone, keyID, parseOwnerFQDN(existing.Data.OwnerRecord), s.isZoneDNS01Enabled(r, zone)); err != nil {
			return nil, err
		}
	}
	svc, err := s.zoneCertService()
	if err != nil {
		return nil, err
	}
	csrPEM, err := svc.GenerateManagedKeyCSR(r, zone, keyID, 0, cert.GenerateManagedKeyCSRRequest{
		CommonName:   cn,
		SANs:         sans,
		Organization: org,
		Country:      country,
	})
	if err != nil {
		return nil, mapZoneCertError(err)
	}
	var zPtr *string
	if !isGlobal {
		z := nameText(zone)
		zPtr = &z
	}
	return managedKeyCSRView{
		Zone:       zPtr,
		KeyID:      keyID,
		KeyVersion: existing.Data.CurrentVersion,
		Algorithm:  existing.Data.Algorithm,
		CommonName: cn,
		SANs:       cloneOrEmptyStrings(sans),
		CSRPEM:     string(csrPEM),
	}, nil
}

func (s *Server) toolListManagedKeyVersions(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone, hasZone := f.optionalText("zone", maxNameText)
	keyID := strings.ToLower(strings.TrimSpace(f.text("key_id", 128)))
	pArgs := readPageArgs(f, defaultPage, maxPage, true)
	if err := f.done(); err != nil {
		return nil, err
	}
	zone, isGlobal, err := s.resolveManagedKeyScope(r, rawZone, hasZone)
	if err != nil {
		return nil, err
	}
	if isGlobal {
		if err := r.caller.CanManageGlobalManagedKey(r); err != nil {
			return nil, err
		}
	}
	rec, err := s.Store.GetManagedKey(r, zone, keyID)
	if err != nil {
		return nil, err
	}
	if !isGlobal {
		if err := s.canReadZoneManagedKey(r, zone, rec); err != nil {
			return nil, err
		}
	}
	versions, err := s.Store.ListManagedKeyVersions(r, zone, keyID)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(versions, func(a, b store.ManagedKeyVersionRecord) int {
		return cmp.Compare(b.KeyVersion, a.KeyVersion)
	})
	return listPaginated(s, versions, pArgs, "mcp-managed-key-versions", "", func(v store.ManagedKeyVersionRecord) string {
		return fmt.Sprintf("%020d", v.KeyVersion)
	}, func(v store.ManagedKeyVersionRecord) any {
		return viewManagedKeyVersion(v)
	})
}

func (s *Server) toolGetManagedKeyPrivate(r *request, args jsontext.Value) (out any, retErr error) {
	defer func() {
		if retErr != nil {
			s.recordMCPDownloadError("managed_key", retErr)
		}
	}()
	if !s.mcpZoneCertPrivateAllowed() {
		return nil, newProblem("forbidden", "Downloading managed private keys via MCP is disabled by mcp.zone_certificates_private_key.")
	}
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone, hasZone := f.optionalText("zone", maxNameText)
	keyID := strings.ToLower(strings.TrimSpace(f.text("key_id", 128)))
	rawVer, _ := f.optionalText("version", 32)
	exportOpts, format := s.readMCPExportKeyOptions(f)
	defer clear(exportOpts.Passphrase)
	if err := f.done(); err != nil {
		return nil, err
	}
	zone, isGlobal, err := s.resolveManagedKeyScope(r, rawZone, hasZone)
	if err != nil {
		return nil, err
	}
	if isGlobal {
		if err := r.caller.CanDownloadGlobalManagedKey(r); err != nil {
			return nil, err
		}
	}
	rec, err := s.Store.GetManagedKey(r, zone, keyID)
	if err != nil {
		return nil, err
	}
	if !isGlobal {
		if err := r.caller.CanDownloadZoneManagedKey(r, zone, keyID, parseOwnerFQDN(rec.Data.OwnerRecord), s.isZoneDNS01Enabled(r, zone)); err != nil {
			return nil, err
		}
	}
	var keyVer uint64
	if rawVer != "" && !strings.EqualFold(rawVer, "latest") {
		v, verr := strconv.ParseUint(rawVer, 10, 64)
		if verr != nil || v == 0 {
			return nil, invalid("invalid_request", fieldFinding("version", "Must be \"latest\" or a positive integer."))
		}
		keyVer = v
	}
	svc, err := s.zoneCertService()
	if err != nil {
		return nil, err
	}
	privPEM, verRec, err := svc.ExportManagedKeyPrivate(r, zone, keyID, keyVer, exportOpts)
	if err != nil {
		return nil, mapZoneCertError(err)
	}
	defer clear(privPEM)

	var zPtr *string
	target := "global/" + keyID
	if !isGlobal {
		z := nameText(zone)
		zPtr = &z
		target = z + "/" + keyID
	}
	var pqcPtr *string
	if exportOpts.PQCFormat != "" {
		pf := string(exportOpts.PQCFormat)
		pqcPtr = &pf
	}
	if s.ZoneCertMetrics != nil {
		s.ZoneCertMetrics.RecordDownload("managed_key", http.StatusOK)
	}
	s.keySecurityAudit(r, "Managed private key downloaded", "managed_key", "managed_key.download_private", target, "ok",
		[]ulog.Field{ulog.String("key_id", keyID), ulog.String("format", format)},
		[]string{"key_id=" + keyID, fmt.Sprintf("version=%d", verRec.KeyVersion), "format=" + format},
	)
	return managedKeyPrivateView{
		Zone:             zPtr,
		KeyID:            keyID,
		Version:          verRec.KeyVersion,
		Algorithm:        verRec.Data.Algorithm,
		Format:           format,
		PQCFormat:        pqcPtr,
		PrivateKeyPEM:    string(privPEM),
		PublicKeyPEM:     verRec.Data.PublicKeyPEM,
		PublicKeySHA256:  verRec.Data.PublicKeySHA256,
		PrivateKeySHA256: verRec.Data.PrivateKeySHA256,
	}, nil
}

func (s *Server) toolDeleteManagedKey(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone, hasZone := f.optionalText("zone", maxNameText)
	keyID := strings.ToLower(strings.TrimSpace(f.text("key_id", 128)))
	if err := f.done(); err != nil {
		return nil, err
	}
	if err := s.checkWritesStopped(); err != nil {
		return nil, err
	}
	zone, isGlobal, err := s.resolveManagedKeyScope(r, rawZone, hasZone)
	if err != nil {
		return nil, err
	}
	if isGlobal {
		if err := r.caller.CanManageGlobalManagedKey(r); err != nil {
			return nil, err
		}
	}
	existing, err := s.Store.GetManagedKey(r, zone, keyID)
	if err != nil {
		return nil, err
	}
	if !isGlobal {
		if err := r.caller.CanManageZoneManagedKey(r, zone, keyID, parseOwnerFQDN(existing.Data.OwnerRecord), s.isZoneDNS01Enabled(r, zone)); err != nil {
			return nil, err
		}
	}
	svc, err := s.zoneCertService()
	if err != nil {
		return nil, err
	}
	if err := svc.DeleteManagedKey(r, zone, keyID, mcpEditActor(r)); err != nil {
		return nil, mapZoneCertError(err)
	}
	target := "global/" + keyID
	if !isGlobal {
		target = nameText(zone) + "/" + keyID
	}
	s.keySecurityAudit(r, "Managed key deleted", "managed_key", "managed_key.delete", target, "ok",
		[]ulog.Field{ulog.String("key_id", keyID)},
		[]string{"key_id=" + keyID},
	)
	return map[string]any{"deleted": true, "key_id": keyID, "global": isGlobal}, nil
}

// =========================================================================
// 21-22: ACME Profiles & Shared Account Key Roll
// =========================================================================

func (s *Server) toolListACMEProfiles(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	if err := f.done(); err != nil {
		return nil, err
	}
	cfg := s.zoneCertConfig()
	acctMap := make(map[string]zoneCertAcmeAccountView)
	if r.caller.Check(r, auth.Request{Action: auth.ManageZoneCertAccounts}) == nil {
		if accts, aerr := s.Store.ListZoneCertAccounts(r); aerr == nil {
			for _, a := range accts {
				acctMap[a.Profile] = viewZoneCertAcmeAccount(a)
			}
		}
	}
	names := make([]string, 0, len(cfg.Profiles))
	for name := range cfg.Profiles {
		names = append(names, name)
	}
	slices.Sort(names)
	profiles := make([]zoneCertProfileView, 0, len(names))
	for _, name := range names {
		p := cfg.Profiles[name]
		chal := p.ChallengeType
		if chal == "" {
			chal = config.ACMEChallengeDNS01
		}
		accAlg := p.AccountKeyAlgorithm
		if accAlg == "" {
			accAlg = "auto"
		}
		var acctPtr *zoneCertAcmeAccountView
		if av, ok := acctMap[name]; ok {
			cp := av
			acctPtr = &cp
		}
		profiles = append(profiles, zoneCertProfileView{
			Name:                 name,
			Directory:            p.Directory,
			Email:                nonEmptyStrPtr(p.Email),
			AcceptTerms:          p.AcceptTerms,
			ACMEProfile:          nonEmptyStrPtr(p.ACMEProfile),
			PreferredChain:       nonEmptyStrPtr(p.PreferredChain),
			ChallengeType:        chal,
			CAAIdentities:        cloneOrEmptyStrings(p.CAAIdentities),
			AccountKeyAlgorithm:  accAlg,
			DefaultKeyAlgorithm:  nonEmptyStrPtr(p.DefaultKeyAlgorithm),
			PQCLeafSupported:     p.PQCLeafSupported,
			AutoRotateOnCAReject: p.EffectiveAutoRotateOnCAReject(),
			ARIEnabled:           p.EffectiveARIEnabled(),
			EABConfigured:        p.EABKID != "" && p.EABHMACKey.IsSet(),
			Account:              acctPtr,
		})
	}
	algs := cert.ListAlgorithms()
	algViews := make([]asymmetricAlgorithmView, 0, len(algs))
	for _, a := range algs {
		algViews = append(algViews, asymmetricAlgorithmView{
			Algorithm:   string(a.Algorithm),
			Family:      a.Family,
			KeyBits:     a.KeyBits,
			CanSign:     a.CanSign,
			PostQuantum: a.PostQuantum,
			Hybrid:      a.Hybrid,
			RFC:         a.RFC,
		})
	}
	return map[string]any{
		"enabled":         cfg.Enabled,
		"default_enabled": cfg.DefaultEnabled,
		"default_profile": cfg.DefaultProfile,
		"profiles":        profiles,
		"algorithms":      algViews,
	}, nil
}

func (s *Server) toolRollZoneACMEAccountKey(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	profile := strings.ToLower(strings.TrimSpace(f.text("profile", 64)))
	alg, _ := f.optionalText("algorithm", 64)
	if err := f.done(); err != nil {
		return nil, err
	}
	if !store.ValidZoneCertProfileName(profile) {
		return nil, invalid("invalid_request", fieldFinding("profile", "Must be a valid ACME profile name."))
	}
	if err := s.checkWritesStopped(); err != nil {
		return nil, err
	}
	if s.ZoneCerts == nil {
		return nil, cert.ErrACMENotConfigured
	}
	thumb, err := s.ZoneCerts.RollAccountKey(r, profile, alg)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, cert.ErrNoACMEAccount
		}
		return nil, mapZoneCertError(err)
	}
	acct, err := s.Store.GetZoneCertAccount(r, profile)
	if err != nil {
		return nil, err
	}
	s.keySecurityAudit(r, "Zone ACME account key rolled", "zone_certificate", "zone_cert.roll_account_key", profile, "ok",
		[]ulog.Field{ulog.String("profile", profile), ulog.String("thumbprint", thumb)},
		[]string{"profile=" + profile, "thumbprint=" + thumb},
	)
	return map[string]any{
		"profile":    profile,
		"thumbprint": thumb,
		"account":    viewZoneCertAcmeAccount(acct),
	}, nil
}
