package mcp

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/patrickbrandao/udns-server/internal/api"
	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/cert"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/server"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const memoryAdvice = "Give the server more memory, use NSEC instead of NSEC3 if the zone has it, or make the zone smaller."

var statuses = map[string]int{
	"malformed_request":            http.StatusBadRequest,
	"invalid_cursor":               http.StatusBadRequest,
	"authentication_required":      http.StatusUnauthorized,
	"invalid_token":                http.StatusUnauthorized,
	"forbidden":                    http.StatusForbidden,
	"view_access_denied":           http.StatusForbidden,
	"zone_suffix_forbidden":        http.StatusForbidden,
	"credential_not_accepted":      http.StatusForbidden,
	"insecure_connection":          http.StatusForbidden,
	"not_found":                    http.StatusNotFound,
	"method_not_allowed":           http.StatusMethodNotAllowed,
	"zone_exists":                  http.StatusConflict,
	"name_in_use":                  http.StatusConflict,
	"limit_reached":                http.StatusConflict,
	"dnssec_wrong_state":           http.StatusConflict,
	"dnssec_waiting":               http.StatusConflict,
	"not_enough_memory":            http.StatusConflict,
	"secret_missing":               http.StatusConflict,
	"zone_read_only":               http.StatusConflict,
	"group_in_use":                 http.StatusConflict,
	"duplicate_record_group":       http.StatusConflict,
	"quota_exceeded":               http.StatusConflict,
	"tenant_in_use":                http.StatusConflict,
	"key_tag_collision":            http.StatusConflict,
	"read_only_secret_source":      http.StatusConflict,
	"tls_not_configured":           http.StatusConflict,
	"acme_not_configured":          http.StatusConflict,
	"no_pending_csr":               http.StatusConflict,
	"zone_certificate_ineligible":  http.StatusConflict,
	"zone_certificate_disabled":    http.StatusConflict,
	"key_in_use":                   http.StatusConflict,
	"caa_blocked":                  http.StatusConflict,
	"delegation_not_ready":         http.StatusConflict,
	"cluster_quorum_not_met":       http.StatusConflict,
	"acme_operation_not_supported": http.StatusConflict,
	"version_conflict":             http.StatusPreconditionFailed,
	"body_too_large":               http.StatusRequestEntityTooLarge,
	"unsupported_media_type":       http.StatusUnsupportedMediaType,
	"invalid_request":              http.StatusUnprocessableEntity,
	"invalid_zone":                 http.StatusUnprocessableEntity,
	"group_apex_ns_forbidden":      http.StatusUnprocessableEntity,
	"group_merge_singleton":        http.StatusUnprocessableEntity,
	"too_many_record_groups":       http.StatusUnprocessableEntity,
	"invalid_regex":                http.StatusUnprocessableEntity,
	"version_required":             http.StatusPreconditionRequired,
	"rate_limited":                 http.StatusTooManyRequests,
	"internal_error":               http.StatusInternalServerError,
	"result_unknown":               http.StatusInternalServerError,
	"not_ready":                    http.StatusServiceUnavailable,
	"overloaded":                   http.StatusServiceUnavailable,
	"storage_unavailable":          http.StatusServiceUnavailable,
	"storage_full":                 http.StatusServiceUnavailable,
	"writes_stopped":               http.StatusServiceUnavailable,
}

type problem struct {
	code, detail string
	extra        map[string]any
	wait         time.Duration
	allow        string
	cause        error
}

func (p *problem) Error() string { return p.code + ": " + p.detail }
func (p *problem) Unwrap() error { return p.cause }

func newProblem(code, detail string) *problem { return &problem{code: code, detail: detail} }
func malformed(detail string) *problem        { return newProblem("malformed_request", detail) }

func notFound() *problem {
	return newProblem("not_found", "This does not exist, or your account does not see it.")
}

func zoneReadOnlyProblem(kind store.ZoneKind) *problem {
	if kind.IsSecondary() {
		return newProblem("zone_read_only", "This secondary zone is read-only and cannot be edited directly.")
	}
	return newProblem("zone_read_only", "Catalog zones are managed via catalog-members and cannot be edited directly.")
}

func noData() *problem {
	p := newProblem("not_ready", "This server has no data yet: it waits for the first copy from the other servers of the group.")
	p.wait = 10 * time.Second
	return p
}

// httpBody formats a transport-level RFC 9457 error body.
func (p *problem) httpBody() map[string]any {
	status := statuses[p.code]
	if status == 0 {
		status = http.StatusInternalServerError
	}
	out := map[string]any{
		"type":   "about:blank",
		"title":  http.StatusText(status),
		"status": status,
		"code":   p.code,
		"detail": p.detail,
	}
	for name, v := range p.extra {
		out[name] = v
	}
	return out
}

// toolBody formats a structured error body returned inside a tools/call result with isError: true.
func (p *problem) toolBody() map[string]any {
	out := map[string]any{
		"code":   p.code,
		"detail": p.detail,
	}
	for name, v := range p.extra {
		out[name] = v
	}
	return out
}

type finding struct {
	Index  *int    `json:"index"`
	Field  *string `json:"field"`
	Name   *string `json:"name"`
	Type   *string `json:"type"`
	Detail string  `json:"detail"`
}

const maxFindings = 1000

func invalid(code string, findings ...finding) *problem {
	p := newProblem(code, "Some values are not accepted.")
	if len(findings) == 1 {
		p.detail = findings[0].Detail
	}
	p.extra = map[string]any{"errors": findings[:min(len(findings), maxFindings)]}
	return p
}

func fieldFinding(field, detail string) finding { return finding{Field: &field, Detail: detail} }

func conflict(what string, current any) *problem {
	p := newProblem("version_conflict", "The "+what+" changed after it was read.")
	if current == nil {
		p.detail = "The " + what + " does not exist any more."
	}
	p.extra = map[string]any{"current": current}
	return p
}

func sentence(err error) string {
	text := err.Error()
	first, size := utf8.DecodeRuneInString(text)
	return strings.TrimSuffix(string(unicode.ToUpper(first))+text[size:], ".") + "."
}

func problemOf(err error, write bool) *problem {
	if p, ok := errors.AsType[*problem](err); ok {
		return p
	}
	if fe, ok := errors.AsType[*auth.FieldError](err); ok {
		p := invalid("invalid_request", fieldFinding(fe.Field, sentence(fe)))
		p.cause = err
		return p
	}
	if inUse, ok := errors.AsType[*store.GroupInUseError](err); ok {
		limit := min(len(inUse.Zones), maxFindings)
		zones := make([]groupZoneRefView, 0, limit)
		for _, ref := range inUse.Zones[:limit] {
			zones = append(zones, groupZoneRefView{Zone: nameText(ref.Zone), View: nonEmptyStrPtr(ref.View)})
		}
		p := &problem{
			code:   "group_in_use",
			detail: sentence(store.ErrGroupInUse),
			extra:  map[string]any{"zone_count": inUse.TotalZones, "zones": zones},
			cause:  err,
		}
		return p
	}
	if errors.Is(err, dns.ErrGroupApexNSForbidden) {
		p := invalid("group_apex_ns_forbidden", fieldFinding("type", sentence(dns.ErrGroupApexNSForbidden)))
		p.cause = err
		return p
	}
	if errors.Is(err, dns.ErrGroupMergeSingleton) {
		p := invalid("group_merge_singleton", fieldFinding("merge", sentence(dns.ErrGroupMergeSingleton)))
		p.cause = err
		return p
	}
	if errors.Is(err, store.ErrGenerateLimit) {
		p := invalid("limit_reached", finding{Detail: sentence(store.ErrGenerateLimit)})
		p.cause = err
		return p
	}
	if errors.Is(err, cert.ErrZoneCertLimitExceeded) {
		p := invalid("limit_reached", finding{Detail: sentence(err)})
		p.cause = err
		return p
	}
	if errors.Is(err, cert.ErrManagedKeyExists) {
		p := invalid("name_in_use", fieldFinding("key_id", "A managed key with this key_id already exists."))
		p.cause = err
		return p
	}
	if errors.Is(err, cert.ErrZoneCertExists) {
		p := invalid("name_in_use", fieldFinding("cert_id", "A certificate with this cert_id already exists in this zone."))
		p.cause = err
		return p
	}
	if errors.Is(err, store.ErrTooManyRecordGroups) {
		p := invalid("too_many_record_groups", fieldFinding("record_groups", sentence(store.ErrTooManyRecordGroups)))
		p.cause = err
		return p
	}
	if errors.Is(err, dnssec.ErrZoneName) {
		p := invalid("invalid_request", fieldFinding("denial",
			"NSEC3 cannot sign a zone whose name exceeds 222 bytes. Use denial \"nsec\" instead."))
		p.cause = err
		return p
	}
	if errors.Is(err, store.ErrDuplicateRecordGroup) {
		p := invalid("duplicate_record_group", fieldFinding("record_groups", sentence(store.ErrDuplicateRecordGroup)))
		p.cause = err
		return p
	}
	if errors.Is(err, store.ErrInvalidRegex) {
		return &problem{code: "invalid_regex", detail: "The regular expression is not valid RE2 syntax.", cause: err}
	}
	for _, c := range []struct {
		err          error
		code, detail string
	}{
		{store.ErrCommitUnknown, "result_unknown", "The disk failed while the change was being confirmed. Look whether it " +
			"is there after the server restarts; until then, no change is accepted."},
		{server.ErrNoMemory, "not_enough_memory", "The signatures of the zone do not fit in the memory of this server with this change, so nothing " +
			"changed. " + memoryAdvice},
		{store.ErrNotSigned, "overloaded", "The zone could not be signed with this change in time, so nothing changed. Try again in a " +
			"few seconds. If it goes on, the log of the server has the cause."},
		{auth.ErrUnauthenticated, "invalid_token", "The token is not valid."},
		{auth.ErrViewAccessDenied, "view_access_denied", "Your account does not have access to the default view of this zone. Specify an accessible named view."},
		{auth.ErrZoneSuffixForbidden, "zone_suffix_forbidden", "This zone name is not allowed by the tenant's permitted zone suffixes."},
		{auth.ErrQuotaExceeded, "quota_exceeded", "This operation would exceed the tenant's configured quota."},
		{auth.ErrTenantInUse, "tenant_in_use", "The tenant is still referenced by zones, record groups, or members."},
		{store.ErrKeyTagCollision, "key_tag_collision", "A DNSSEC key with the same key tag already exists in this zone."},
		{api.ErrReadOnlySecretSource, "read_only_secret_source", "This operational secret comes from a read-only source and must be updated externally."},
		{cert.ErrNoCertificate, "tls_not_configured", "No TLS certificate is configured or installed on this server."},
		{cert.ErrACMENotConfigured, "acme_not_configured", "ACME automatic certificate management is not configured on this server."},
		{cert.ErrNoACMEAccount, "acme_not_configured", "No ACME account is registered on this server."},
		{cert.ErrACMEProfileNotActive, "acme_not_configured", "The configured ACME profile does not have accept_terms enabled."},
		{cert.ErrNoPendingCSR, "no_pending_csr", "There is no pending CSR on this server."},
		{cert.ErrZoneNotFound, "not_found", notFound().detail},
		{cert.ErrManagedKeyNotFound, "not_found", notFound().detail},
		{cert.ErrZoneCertNotFound, "not_found", notFound().detail},
		{cert.ErrZoneCertVersionNotFound, "not_found", notFound().detail},
		{cert.ErrZoneNotEligible, "zone_certificate_ineligible", "This zone is not eligible for certificates (must be an active direct primary zone)."},
		{cert.ErrZoneCertDisabled, "zone_certificate_disabled", "This certificate is disabled or not in ACME mode."},
		{cert.ErrManagedKeyInUse, "key_in_use", "This managed key is still referenced by a certificate or retained certificate version."},
		{cert.ErrCAABlocked, "caa_blocked", "Local CAA records on the zone block issuance by the configured ACME profile."},
		{cert.ErrDelegationNotReady, "delegation_not_ready", "Public DNS delegation for this zone is not ready yet."},
		{cert.ErrNoQuorum, "cluster_quorum_not_met", "Cluster quorum is required for certificate issuance and is not currently met."},
		{cert.ErrACMEKeyChangeNotSupported, "acme_operation_not_supported", "The configured ACME provider does not support keyChange."},
		{cert.ErrPrivateKeyMissing, "secret_missing", "The private key material has not arrived from the other servers yet. Wait, or import a new key."},
		{cert.ErrTenantCertQuotaExceeded, "quota_exceeded", "This change would exceed the tenant's max_zone_certificates quota."},
		{auth.ErrForbidden, "forbidden", "Your role does not allow this."},
		{auth.ErrNotFound, "not_found", notFound().detail},
		{store.ErrNotFound, "not_found", notFound().detail},
		{store.ErrPrivateMissing, "secret_missing", "The secret part of this item has not arrived from the other servers yet. " +
			"Wait, or give a new one."},
		{store.ErrZoneReadOnly, "zone_read_only", "This zone is read-only and cannot be edited directly."},
		{store.ErrAliasReadOnly, "zone_read_only", "An alias zone cannot have record groups attached."},
	} {
		if errors.Is(err, c.err) {
			return &problem{code: c.code, detail: c.detail, cause: err}
		}
	}
	switch p := storageProblem(err); {
	case p == nil:
		return &problem{code: "internal_error", detail: "The server failed. Its log has the cause.", cause: err}
	case !write && (p.code == "writes_stopped" || p.code == "storage_full"):
		return &problem{code: "storage_unavailable", detail: "The database could not be read.", cause: err}
	default:
		p.cause = err
		return p
	}
}

func storageProblem(err error) *problem {
	for _, c := range []struct {
		err          error
		code, detail string
	}{
		{store.ErrWritesStopped, "writes_stopped", "The database accepts no change until the server restarts."},
		{store.ErrFull, "storage_full", "There is no space left on the disk of the server."},
		{store.ErrIO, "storage_unavailable", "The database could not be read or written."},
		{store.ErrCorrupt, "storage_unavailable", "The database could not be read or written."},
		{store.ErrSecretDamaged, "storage_unavailable", "The database could not be read or written."},
		{store.ErrClock, "storage_unavailable", "The clock of a server is wrong, and no change can be recorded."},
		{store.ErrIdentity, "storage_unavailable", "This server cannot record changes. Its log has the cause."},
		{store.ErrClosed, "not_ready", "The server is stopping."},
		{context.Canceled, "not_ready", "The request was interrupted."},
		{context.DeadlineExceeded, "overloaded", "The server took too long. Try again in a few seconds."},
	} {
		if errors.Is(err, c.err) {
			return newProblem(c.code, c.detail)
		}
	}
	return nil
}
