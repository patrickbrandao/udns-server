package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/cert"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/server"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// statuses has the codes of the errors, as x-problem-codes of the contract.
var statuses = map[string]int{
	"malformed_request":            http.StatusBadRequest,
	"invalid_cursor":               http.StatusBadRequest,
	"authentication_required":      http.StatusUnauthorized,
	"invalid_token":                http.StatusUnauthorized,
	"invalid_credentials":          http.StatusUnauthorized,
	"wrong_account":                http.StatusUnauthorized,
	"forbidden":                    http.StatusForbidden,
	"credential_not_accepted":      http.StatusForbidden,
	"password_change_required":     http.StatusForbidden,
	"forged_request":               http.StatusForbidden,
	"insecure_connection":          http.StatusForbidden,
	"view_access_denied":           http.StatusForbidden,
	"zone_suffix_forbidden":        http.StatusForbidden,
	"reauth_required":              http.StatusForbidden,
	"not_found":                    http.StatusNotFound,
	"route_not_found":              http.StatusNotFound,
	"method_not_allowed":           http.StatusMethodNotAllowed,
	"zone_exists":                  http.StatusConflict,
	"user_exists":                  http.StatusConflict,
	"name_in_use":                  http.StatusConflict,
	"limit_reached":                http.StatusConflict,
	"last_administrator":           http.StatusConflict,
	"own_server":                   http.StatusConflict,
	"dnssec_wrong_state":           http.StatusConflict,
	"dnssec_waiting":               http.StatusConflict,
	"not_enough_memory":            http.StatusConflict,
	"secret_missing":               http.StatusConflict,
	"log_unavailable":              http.StatusConflict,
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
	"too_many_attempts":            http.StatusTooManyRequests,
	"internal_error":               http.StatusInternalServerError,
	"result_unknown":               http.StatusInternalServerError,
	"not_ready":                    http.StatusServiceUnavailable,
	"overloaded":                   http.StatusServiceUnavailable,
	"storage_unavailable":          http.StatusServiceUnavailable,
	"storage_full":                 http.StatusServiceUnavailable,
	"writes_stopped":               http.StatusServiceUnavailable,
}

// problem is an error as the client gets it (RFC 9457). No text of a request goes in it: it may be a password
// in the wrong field.
type problem struct {
	code, detail string
	// extra has the other fields that the code has in the contract.
	extra map[string]any
	// wait goes in Retry-After, which every 429 and 503 has: at least a second.
	wait  time.Duration
	allow string // for a method that the path does not have
	// cause is what the log says of a failure of the server.
	cause error
}

func (p *problem) Error() string { return p.code + ": " + p.detail }

func (p *problem) Unwrap() error { return p.cause }

func newProblem(code, detail string) *problem { return &problem{code: code, detail: detail} }

func malformed(detail string) *problem { return newProblem("malformed_request", detail) }

func notFound() *problem {
	return newProblem("not_found", "This does not exist, or your account does not see it.")
}

// body returns the object of the answer.
func (p *problem) body() map[string]any {
	status := statuses[p.code]
	out := map[string]any{
		"type": "about:blank", "title": http.StatusText(status), "status": status, "code": p.code, "detail": p.detail,
	}
	for name, v := range p.extra {
		out[name] = v
	}
	return out
}

// finding is one thing that is wrong in a request.
type finding struct {
	Index  *int    `json:"index"`
	Field  *string `json:"field"`
	Name   *string `json:"name"`
	Type   *string `json:"type"`
	Detail string  `json:"detail"`
}

// maxFindings is how many an answer has at most.
const maxFindings = 1000

// invalid returns the problem of values that are not accepted.
func invalid(code string, findings ...finding) *problem {
	p := newProblem(code, "Some values are not accepted.")
	if len(findings) == 1 {
		p.detail = findings[0].Detail
	}
	p.extra = map[string]any{"errors": findings[:min(len(findings), maxFindings)]}
	return p
}

func fieldFinding(field, detail string) finding { return finding{Field: &field, Detail: detail} }

// conflict returns the problem of an item that changed after it was read, with the item as it is now.
func conflict(what string, current any) *problem {
	p := newProblem("version_conflict", "The "+what+" changed after it was read.")
	if current == nil {
		p.detail = "The " + what + " does not exist any more."
	}
	p.extra = map[string]any{"current": current}
	return p
}

// sentence writes the text of an error as the one of a person.
func sentence(err error) string {
	text := err.Error()
	first, size := utf8.DecodeRuneInString(text)
	return strings.TrimSuffix(string(unicode.ToUpper(first))+text[size:], ".") + "."
}

// problemOf returns what the client gets for an error. write says that the request may change something.
func problemOf(err error, write bool) *problem {
	if p, ok := errors.AsType[*problem](err); ok {
		return p
	}
	if e, ok := errors.AsType[*auth.FieldError](err); ok {
		return fieldProblem(e)
	}
	if e, ok := errors.AsType[*auth.WaitError](err); ok {
		p := newProblem("too_many_attempts", "Too many failed attempts. Wait before trying again.")
		p.wait = e.RetryAfter
		return p
	}
	if errors.Is(err, store.ErrCommitUnknown) {
		return &problem{
			code: "result_unknown",
			detail: "The disk failed while the change was being confirmed. Look whether it " +
				"is there after the server restarts; until then, no change is accepted.",
			cause: err,
		}
	}
	if errors.Is(err, dnssec.ErrZoneName) {
		p := invalid("invalid_request", fieldFinding("denial",
			"NSEC3 cannot sign a zone whose name exceeds 222 bytes. Use denial \"nsec\" instead."))
		p.cause = err
		return p
	}
	if e, ok := errors.AsType[*store.GroupInUseError](err); ok {
		limit := min(len(e.Zones), maxFindings)
		zones := make([]groupZoneRefView, 0, limit)
		for _, k := range e.Zones[:limit] {
			zones = append(zones, groupZoneRefView{Zone: nameText(k.Zone), View: nonEmptyStrPtr(k.View)})
		}
		p := newProblem("group_in_use", sentence(store.ErrGroupInUse))
		p.extra = map[string]any{"zone_count": e.TotalZones, "zones": zones}
		p.cause = err
		return p
	}
	if errors.Is(err, dns.ErrGroupApexNSForbidden) {
		p := invalid("group_apex_ns_forbidden", fieldFinding("type", sentence(err)))
		p.cause = err
		return p
	}
	if errors.Is(err, dns.ErrGroupMergeSingleton) {
		p := invalid("group_merge_singleton", fieldFinding("merge", sentence(err)))
		p.cause = err
		return p
	}
	if errors.Is(err, store.ErrTooManyRecordGroups) {
		p := invalid("too_many_record_groups", fieldFinding("record_groups", sentence(err)))
		p.cause = err
		return p
	}
	if errors.Is(err, store.ErrDuplicateRecordGroup) {
		p := invalid("duplicate_record_group", fieldFinding("record_groups", sentence(err)))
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
	if errors.Is(err, store.ErrAliasReadOnly) {
		return &problem{code: "zone_read_only", detail: sentence(err), cause: err}
	}
	if errors.Is(err, store.ErrInvalidRegex) {
		return &problem{code: "invalid_regex", detail: "The regular expression is not valid RE2 syntax.", cause: err}
	}
	for _, c := range []struct {
		err          error
		code, detail string
	}{
		// It comes inside the next one, and does not pass by itself.
		{server.ErrNoMemory, "not_enough_memory", "The signatures of the zone do not fit in the memory of this server with this change, so nothing " +
			"changed. " + memoryAdvice},
		// Before what may have made it fail.
		{store.ErrNotSigned, "overloaded", "The zone could not be signed with this change in time, so nothing changed. Try again in a " +
			"few seconds. If it goes on, the log of the server has the cause."},
		{auth.ErrUnauthenticated, "authentication_required", "Your session has ended. Sign in again."},
		{auth.ErrPasswordChange, "password_change_required", "Change your temporary password first."},
		{auth.ErrReauthRequired, "reauth_required", "Recent password confirmation is required. Reauthenticate with your current password first."},
		{auth.ErrViewAccessDenied, "view_access_denied", "Your account or token only has access to specific named views of this zone, not its default view."},
		{auth.ErrZoneSuffixForbidden, "zone_suffix_forbidden", "The zone name does not match any allowed suffix configured on this tenant."},
		{auth.ErrQuotaExceeded, "quota_exceeded", "This change would exceed a resource quota configured on the tenant."},
		{auth.ErrTenantInUse, "tenant_in_use", "The tenant still has assigned zones, record groups, or members."},
		{store.ErrKeyTagCollision, "key_tag_collision", "A DNSSEC key with the same key tag already exists in this zone."},
		{ErrReadOnlySecretSource, "read_only_secret_source", "This operational secret comes from a read-only source and must be updated externally."},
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
		{auth.ErrCredentials, "invalid_credentials", "The user name or the password is wrong."},
		{auth.ErrLastAdministrator, "last_administrator", sentence(auth.ErrLastAdministrator)},
		{auth.ErrBusy, "overloaded", "Too many passwords are being checked. Try again in a few seconds."},
		{store.ErrPrivateMissing, "secret_missing", "The secret part of this item has not arrived from the other servers yet. " +
			"Wait, or give a new one."},
		{store.ErrZoneReadOnly, "zone_read_only", "This zone is read-only and cannot be edited directly."},
		{store.ErrInvalidCursor, "invalid_cursor", "The cursor is not of this list. Read it from the start."},
		{ulog.ErrInvalidCursor, "invalid_cursor", "The cursor is not of this list. Read it from the start."},
		{ulog.ErrQueryLogUnavailable, "log_unavailable", "The queries are not logged to a file of this server, so the API cannot read them."},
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

// fieldProblem returns the problem of a value that package auth refused.
func fieldProblem(e *auth.FieldError) *problem {
	f := fieldFinding(e.Field, sentence(e.Err))
	if e.Index >= 0 {
		f.Index = &e.Index
	}
	code := "invalid_request"
	if errors.Is(e.Err, auth.ErrExists) {
		code = "name_in_use"
		if e.Field == "username" {
			code = "user_exists"
		}
		f.Detail = "This name is already in use."
	}
	return invalid(code, f)
}
