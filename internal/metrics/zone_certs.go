package metrics

import (
	"cmp"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// Canonical label values for F23 zone certificate Prometheus metrics (specs/025, specs/014, D-0074).
var zoneCertStatuses = []string{
	"active",
	"waiting_delegation",
	"issuing",
	"renewing",
	"caa_blocked",
	"error",
	"disabled",
	"paused_record_deleted",
}

// ZoneCertCollectorOptions configures optional behavior of ZoneCertCollectorWithOptions
// and ZoneCertMetrics.Collector (specs/014, specs/025, D-0064, D-0074).
type ZoneCertCollectorOptions struct {
	// PerZone emits per-zone {zone="..."} series for udns_zone_certificate_expiry_seconds.
	// Disabled by default to prevent unbounded Prometheus cardinality (specs/014).
	PerZone bool
	// InhibitZero omits zero-valued status gauges and zero-valued counter series to reduce
	// Prometheus cardinality (specs/014, D-0064).
	InhibitZero bool
}

// ZoneCertExpirySample holds the shortest remaining validity in seconds for active
// certificates of a single zone.
type ZoneCertExpirySample struct {
	Zone    string
	Seconds float64
}

// ZoneCertIssuanceSample holds one (profile, result) issuance counter sample.
type ZoneCertIssuanceSample struct {
	Profile string
	Result  string
	Count   uint64
}

// ZoneCertDelegationCheckSample holds one (mode, result) delegation check counter sample.
type ZoneCertDelegationCheckSample struct {
	Mode   string
	Result string
	Count  uint64
}

// ZoneCertDownloadSample holds one (artifact, status) download counter sample.
type ZoneCertDownloadSample struct {
	Artifact string
	Status   string
	Count    uint64
}

// ZoneCertGaugeSnapshot holds point-in-time gauge state for zone and record certificates.
type ZoneCertGaugeSnapshot struct {
	// ByStatus counts certificates by canonical status (active, waiting_delegation, issuing,
	// renewing, caa_blocked, error, disabled, paused_record_deleted).
	ByStatus map[string]int
	// HasMinExpiry indicates whether MinExpirySeconds is valid when ZoneExpiry is empty.
	HasMinExpiry bool
	// MinExpirySeconds is the shortest remaining time until expiration across active certificates.
	MinExpirySeconds float64
	// ZoneExpiry lists the shortest remaining time until expiration per zone (used for PerZone
	// mode and also folded into the global minimum when PerZone is false).
	ZoneExpiry []ZoneCertExpirySample
}

// ZoneCertStats is the complete snapshot rendered by ZoneCertCollectorWithOptions
// (specs/014, specs/025, D-0074).
type ZoneCertStats struct {
	ByStatus         map[string]int
	HasMinExpiry     bool
	MinExpirySeconds float64
	ZoneExpiry       []ZoneCertExpirySample
	Issuance         []ZoneCertIssuanceSample
	DelegationChecks []ZoneCertDelegationCheckSample
	Downloads        []ZoneCertDownloadSample
}

type labelPair struct {
	a, b string
}

// ZoneCertMetrics maintains thread-safe cumulative counters for F23 zone certificate
// issuance, delegation checks, and artifact downloads, and exposes a Prometheus Collector
// combining those counters with live gauge snapshots (specs/014, specs/025, D-0074).
type ZoneCertMetrics struct {
	mu               sync.RWMutex
	issuance         map[labelPair]uint64
	delegationChecks map[labelPair]uint64
	downloads        map[labelPair]uint64
}

// NewZoneCertMetrics returns a new zero-initialized ZoneCertMetrics recorder.
func NewZoneCertMetrics() *ZoneCertMetrics {
	return &ZoneCertMetrics{
		issuance:         make(map[labelPair]uint64),
		delegationChecks: make(map[labelPair]uint64),
		downloads:        make(map[labelPair]uint64),
	}
}

// maxIssuanceSeries caps distinct (profile, result) counter series retained by ZoneCertMetrics
// and emitted by ZoneCertCollectorWithOptions to prevent unbounded Prometheus cardinality.
const maxIssuanceSeries = 256

// RecordIssuance increments udns_zone_certificate_issuance_total{profile,result}.
// Returns false and ignores the sample if profile or result fails strict label validation
// or if the distinct (profile, result) cardinality cap has been reached.
func (m *ZoneCertMetrics) RecordIssuance(profile, result string) bool {
	if m == nil {
		return false
	}
	p, ok := normalizeProfileLabel(profile)
	if !ok || !validIssuanceResult(result) {
		return false
	}
	key := labelPair{p, result}
	m.mu.Lock()
	if _, exists := m.issuance[key]; !exists && len(m.issuance) >= maxIssuanceSeries {
		m.mu.Unlock()
		return false
	}
	m.issuance[key]++
	m.mu.Unlock()
	return true
}

// RecordDelegationCheck increments udns_zone_certificate_delegation_checks_total{mode,result}.
// Returns false and ignores the sample if mode or result fails strict label validation.
func (m *ZoneCertMetrics) RecordDelegationCheck(mode, result string) bool {
	if m == nil {
		return false
	}
	if !validDelegationMode(mode) || !validDelegationResult(result) {
		return false
	}
	m.mu.Lock()
	m.delegationChecks[labelPair{mode, result}]++
	m.mu.Unlock()
	return true
}

// RecordDownload increments udns_zone_certificate_downloads_total{artifact,status}
// (including 304 Not Modified responses). Returns false and ignores the sample if artifact
// or statusCode fails strict validation.
func (m *ZoneCertMetrics) RecordDownload(artifact string, statusCode int) bool {
	if m == nil {
		return false
	}
	if !validDownloadArtifact(artifact) || statusCode < 100 || statusCode > 599 {
		return false
	}
	status := strconv.Itoa(statusCode)
	m.mu.Lock()
	m.downloads[labelPair{artifact, status}]++
	m.mu.Unlock()
	return true
}

// Snapshot returns a deterministic ZoneCertStats combining the recorded counters with
// the optional gauges callback.
func (m *ZoneCertMetrics) Snapshot(gauges func() ZoneCertGaugeSnapshot) ZoneCertStats {
	var out ZoneCertStats
	if gauges != nil {
		g := gauges()
		out.ByStatus = g.ByStatus
		out.HasMinExpiry = g.HasMinExpiry
		out.MinExpirySeconds = g.MinExpirySeconds
		out.ZoneExpiry = g.ZoneExpiry
	}
	if m == nil {
		return out
	}
	m.mu.RLock()
	for k, v := range m.issuance {
		out.Issuance = append(out.Issuance, ZoneCertIssuanceSample{Profile: k.a, Result: k.b, Count: v})
	}
	for k, v := range m.delegationChecks {
		out.DelegationChecks = append(out.DelegationChecks, ZoneCertDelegationCheckSample{Mode: k.a, Result: k.b, Count: v})
	}
	for k, v := range m.downloads {
		out.Downloads = append(out.Downloads, ZoneCertDownloadSample{Artifact: k.a, Status: k.b, Count: v})
	}
	m.mu.RUnlock()
	return out
}

// Collector returns a Prometheus Collector backed by m's counters and the optional gauges callback.
func (m *ZoneCertMetrics) Collector(gauges func() ZoneCertGaugeSnapshot, opts ZoneCertCollectorOptions) Collector {
	return ZoneCertCollectorWithOptions(func() ZoneCertStats {
		return m.Snapshot(gauges)
	}, opts)
}

// ZoneCertCollector writes the five F23 Prometheus metric families for automatic zone and
// per-record certificates using default options (specs/014, specs/025, D-0074).
func ZoneCertCollector(stats func() ZoneCertStats) Collector {
	return ZoneCertCollectorWithOptions(stats, ZoneCertCollectorOptions{})
}

// ZoneCertCollectorWithOptions writes the five F23 Prometheus metric families with optional
// per-zone expiry labels and zero-series inhibition (specs/014, specs/025, D-0064, D-0074).
func ZoneCertCollectorWithOptions(stats func() ZoneCertStats, opts ZoneCertCollectorOptions) Collector {
	return CollectorFunc(func(w *Writer) {
		if stats == nil {
			return
		}
		s := stats()

		// 1. udns_zone_certificates_total{status=...} (gauge)
		w.Family("udns_zone_certificates_total",
			"Zone and record certificates managed by the server, by operational status.", Gauge)
		for _, status := range zoneCertStatuses {
			count := 0
			if s.ByStatus != nil {
				count = s.ByStatus[status]
			}
			if count < 0 {
				count = 0
			}
			if opts.InhibitZero && count == 0 {
				continue
			}
			w.Sample(float64(count), L("status", status))
		}

		// 2. udns_zone_certificate_expiry_seconds (gauge; global or per-zone)
		perZone := make(map[string]float64, len(s.ZoneExpiry))
		haveGlobal := false
		globalMin := 0.0
		if s.HasMinExpiry && !math.IsNaN(s.MinExpirySeconds) && !math.IsInf(s.MinExpirySeconds, 0) {
			haveGlobal = true
			globalMin = s.MinExpirySeconds
		}
		for _, z := range s.ZoneExpiry {
			if math.IsNaN(z.Seconds) || math.IsInf(z.Seconds, 0) {
				continue
			}
			zoneLabel := normalizeZoneLabel(z.Zone)
			if zoneLabel != "" {
				if prev, ok := perZone[zoneLabel]; !ok || z.Seconds < prev {
					perZone[zoneLabel] = z.Seconds
				}
			}
			if !haveGlobal || z.Seconds < globalMin {
				haveGlobal = true
				globalMin = z.Seconds
			}
		}
		if opts.PerZone {
			if len(perZone) > 0 {
				w.Family("udns_zone_certificate_expiry_seconds",
					"Shortest time remaining in seconds until expiration among active certificates of each zone.", Gauge)
				zones := make([]string, 0, len(perZone))
				for z := range perZone {
					zones = append(zones, z)
				}
				slices.Sort(zones)
				for _, z := range zones {
					w.Sample(perZone[z], L("zone", z))
				}
			}
		} else if haveGlobal {
			w.Family("udns_zone_certificate_expiry_seconds",
				"Shortest time remaining in seconds until expiration across all active zone and record certificates.", Gauge)
			w.Sample(globalMin)
		}

		// 3. udns_zone_certificate_issuance_total{profile=...,result=...} (counter)
		w.Family("udns_zone_certificate_issuance_total",
			"Zone and record certificate issuance and renewal attempts, by ACME profile and result.", Counter)
		issAgg := make(map[labelPair]uint64, min(len(s.Issuance), maxIssuanceSeries))
		for _, sample := range s.Issuance {
			p, ok := normalizeProfileLabel(sample.Profile)
			if !ok || !validIssuanceResult(sample.Result) {
				continue
			}
			k := labelPair{p, sample.Result}
			if _, exists := issAgg[k]; !exists && len(issAgg) >= maxIssuanceSeries {
				continue
			}
			issAgg[k] += sample.Count
		}
		for _, k := range sortedPairs(issAgg) {
			v := issAgg[k]
			if opts.InhibitZero && v == 0 {
				continue
			}
			w.Sample(float64(v), L("profile", k.a), L("result", k.b))
		}

		// 4. udns_zone_certificate_delegation_checks_total{mode=...,result=...} (counter)
		w.Family("udns_zone_certificate_delegation_checks_total",
			"Pre-flight DNS delegation checks performed before ACME orders, by resolver mode and result.", Counter)
		delAgg := make(map[labelPair]uint64, len(s.DelegationChecks))
		for _, sample := range s.DelegationChecks {
			if !validDelegationMode(sample.Mode) || !validDelegationResult(sample.Result) {
				continue
			}
			delAgg[labelPair{sample.Mode, sample.Result}] += sample.Count
		}
		for _, k := range sortedPairs(delAgg) {
			v := delAgg[k]
			if opts.InhibitZero && v == 0 {
				continue
			}
			w.Sample(float64(v), L("mode", k.a), L("result", k.b))
		}

		// 5. udns_zone_certificate_downloads_total{artifact=...,status=...} (counter)
		w.Family("udns_zone_certificate_downloads_total",
			"Zone and record certificate artifact downloads, by artifact name and HTTP status code.", Counter)
		dlAgg := make(map[labelPair]uint64, len(s.Downloads))
		for _, sample := range s.Downloads {
			if !validDownloadArtifact(sample.Artifact) || !validDownloadStatus(sample.Status) {
				continue
			}
			dlAgg[labelPair{sample.Artifact, sample.Status}] += sample.Count
		}
		for _, k := range sortedPairs(dlAgg) {
			v := dlAgg[k]
			if opts.InhibitZero && v == 0 {
				continue
			}
			w.Sample(float64(v), L("artifact", k.a), L("status", k.b))
		}
	})
}

func sortedPairs(m map[labelPair]uint64) []labelPair {
	keys := make([]labelPair, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(x, y labelPair) int {
		return cmp.Or(cmp.Compare(x.a, y.a), cmp.Compare(x.b, y.b))
	})
	return keys
}

func normalizeProfileLabel(raw string) (string, bool) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return "", false
	}
	p := strings.ToLower(raw)
	if len(p) > 63 {
		return "", false
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		isAlnum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if i == 0 && !isAlnum {
			return "", false
		}
		if !isAlnum && c != '-' && c != '_' {
			return "", false
		}
	}
	return p, true
}

func normalizeZoneLabel(raw string) string {
	z := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if z == "" || len(z) > 255 {
		return ""
	}
	return z
}

func validIssuanceResult(result string) bool {
	switch result {
	case "success", "delegation_waiting", "caa_blocked", "error":
		return true
	}
	return false
}

func validDelegationMode(mode string) bool {
	return mode == "iterative" || mode == "resolvers"
}

func validDelegationResult(result string) bool {
	switch result {
	case "ok", "not_delegated", "error":
		return true
	}
	return false
}

func validDownloadArtifact(artifact string) bool {
	switch artifact {
	case "privkey.pem", "pubkey.pem", "cert.pem", "chain.pem", "fullchain.pem",
		"SHA256SUMS", "bundle", "managed_key":
		return true
	}
	return false
}

func validDownloadStatus(status string) bool {
	if len(status) != 3 {
		return false
	}
	code, err := strconv.Atoi(status)
	return err == nil && code >= 100 && code <= 599
}
