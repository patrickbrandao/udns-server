package api

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/auth/rules"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// tenantQuotasView is the schema TenantQuotas of the contract (F19).
type tenantQuotasView struct {
	MaxZones            int `json:"max_zones"`
	MaxRRsets           int `json:"max_rrsets"`
	MaxRecordGroups     int `json:"max_record_groups"`
	MaxViewsPerZone     int `json:"max_views_per_zone"`
	MaxZoneCertificates int `json:"max_zone_certificates"`
}

// tenantView is the schema Tenant of the contract (F19).
type tenantView struct {
	Slug                string           `json:"slug"`
	Name                string           `json:"name"`
	Description         string           `json:"description"`
	Quotas              tenantQuotasView `json:"quotas"`
	AllowedZoneSuffixes []string         `json:"allowed_zone_suffixes"`
	ZoneCount           int              `json:"zone_count"`
	RRsetCount          int              `json:"rrset_count"`
	RecordGroupCount    int              `json:"record_group_count"`
	MemberCount         int              `json:"member_count"`
	CreatedAt           time.Time        `json:"created_at"`
	Version             string           `json:"version"`
}

// tenantMemberView is the schema TenantMember of the contract (F19).
type tenantMemberView struct {
	Tenant   string `json:"tenant"`
	Username string `json:"username"`
	Role     string `json:"role"`
	Version  string `json:"version"`
}

func (a *API) viewTenant(r *request, t auth.Tenant) tenantView {
	zones, rrsets, groups := a.Store.TenantResourceCounts(t.Slug)
	members, _ := a.Auth.TenantMemberCount(r, t.Slug)
	suffixes := slices.Clone(t.AllowedZoneSuffixes)
	if suffixes == nil {
		suffixes = []string{}
	}
	created := t.Created
	if created.IsZero() {
		created = instantOf(t.Version)
	}
	return tenantView{
		Slug:        t.Slug,
		Name:        t.Name,
		Description: t.Description,
		Quotas: tenantQuotasView{
			MaxZones:            t.Quotas.MaxZones,
			MaxRRsets:           t.Quotas.MaxRRsets,
			MaxRecordGroups:     t.Quotas.MaxRecordGroups,
			MaxViewsPerZone:     t.Quotas.MaxViewsPerZone,
			MaxZoneCertificates: t.Quotas.MaxZoneCertificates,
		},
		AllowedZoneSuffixes: suffixes,
		ZoneCount:           zones,
		RRsetCount:          rrsets,
		RecordGroupCount:    groups,
		MemberCount:         members,
		CreatedAt:           created.UTC(),
		Version:             t.Version.String(),
	}
}

func viewTenantMember(m auth.TenantMember) any {
	return tenantMemberView{
		Tenant:   m.Tenant,
		Username: m.Account,
		Role:     string(m.Role),
		Version:  m.Version.String(),
	}
}

func tenantOf(r *request) (string, error) {
	slug := r.params[0]
	if !store.ValidTenantSlug(slug) {
		return "", notFound()
	}
	return slug, nil
}

func tenantMemberOf(r *request) (slug, username string, err error) {
	slug, err = tenantOf(r)
	if err != nil {
		return "", "", err
	}
	username = r.params[1]
	if rules.AccountName(username) != nil {
		return "", "", notFound()
	}
	return slug, username, nil
}

func readQuotaInt(sub *form, field string) int {
	v := sub.fields[field]
	if v.Kind() != '0' {
		sub.fail(field, "Must be a non-negative whole number.")
		return 0
	}
	var n int64
	if err := json.Unmarshal(v, &n); err != nil || n < 0 || n > 1<<30 {
		sub.fail(field, "Must be a non-negative whole number.")
		return 0
	}
	return int(n)
}

func readTenantInput(f *form, needSlug bool) auth.TenantInput {
	var in auth.TenantInput
	if needSlug {
		before := len(f.findings)
		in.Slug = f.text("slug", 63)
		if len(f.findings) == before && !store.ValidTenantSlug(in.Slug) {
			f.fail("slug", "%s", sentence(auth.ErrTenantSlug))
		}
	}
	in.Name = f.text("name", 128)
	if f.has("description") {
		in.Description = f.text("description", 500)
	}
	if f.has("quotas") {
		raw := f.fields["quotas"]
		if raw.Kind() != '{' {
			f.fail("quotas", "Must be an object.")
		} else {
			fields, err := readJSONObject(raw, maxObjectFields, false)
			if err != nil {
				f.fail("quotas", "Must be a valid JSON object.")
			} else {
				sub := &form{what: "quotas", fields: fields, known: map[string]bool{}}
				if sub.has("max_zones") {
					in.Quotas.MaxZones = readQuotaInt(sub, "max_zones")
				}
				if sub.has("max_rrsets") {
					in.Quotas.MaxRRsets = readQuotaInt(sub, "max_rrsets")
				}
				if sub.has("max_record_groups") {
					in.Quotas.MaxRecordGroups = readQuotaInt(sub, "max_record_groups")
				}
				if sub.has("max_views_per_zone") {
					in.Quotas.MaxViewsPerZone = readQuotaInt(sub, "max_views_per_zone")
				}
				if sub.has("max_zone_certificates") {
					in.Quotas.MaxZoneCertificates = readQuotaInt(sub, "max_zone_certificates")
				}
				for _, fd := range sub.all() {
					f.fail("quotas", "%s", fd.Detail)
				}
			}
		}
	}
	if f.has("allowed_zone_suffixes") && f.fields["allowed_zone_suffixes"].Kind() != 'n' {
		raw := f.optionalTexts("allowed_zone_suffixes", auth.MaxTenantAllowedSuffixes)
		for i, item := range raw {
			if !item.ok {
				continue
			}
			n, ok := readName(item.value)
			if !ok {
				f.item("allowed_zone_suffixes", i, sentence(auth.ErrZoneSuffix))
				continue
			}
			in.AllowedZoneSuffixes = append(in.AllowedZoneSuffixes, nameText(n))
		}
	}
	return in
}

func (a *API) listTenants(r *request) (reply, error) {
	if r.identity.HasRules {
		return reply{}, newProblem("forbidden", "A token restricted by granular rules cannot perform this operation.")
	}
	tenants, err := a.Auth.Tenants(r, r.caller)
	if err != nil {
		return reply{}, err
	}
	return listPage(r, tenants, func(t auth.Tenant) string { return t.Slug }, func(t auth.Tenant) any {
		return a.viewTenant(r, t)
	})
}

func (a *API) createTenant(r *request) (reply, error) {
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	in := readTenantInput(f, true)
	if err := f.done(); err != nil {
		return reply{}, err
	}
	t, err := a.Auth.CreateTenant(r, r.caller, in)
	if err != nil {
		return reply{}, err
	}
	a.security(r, ulog.LevelInfo, "tenant created", ulog.String("tenant", t.Slug))
	a.audit(r, "tenant.create", t.Slug, fmt.Sprintf("max_zones=%d max_rrsets=%d max_groups=%d max_views=%d",
		t.Quotas.MaxZones, t.Quotas.MaxRRsets, t.Quotas.MaxRecordGroups, t.Quotas.MaxViewsPerZone))
	return reply{status: http.StatusCreated, body: a.viewTenant(r, t), version: t.Version}, nil
}

func (a *API) getTenant(r *request) (reply, error) {
	slug, err := tenantOf(r)
	if err != nil {
		return reply{}, err
	}
	t, _, err := a.Auth.Tenant(r, r.caller, slug)
	if err != nil {
		return reply{}, err
	}
	return reply{body: a.viewTenant(r, t), version: t.Version}, nil
}

func (a *API) changedTenant(r *request, slug string, err error) error {
	if _, ok := errors.AsType[*store.ConflictError](err); !ok {
		return err
	}
	cur, _, terr := a.Auth.Tenant(r, r.caller, slug)
	if terr != nil {
		return terr
	}
	return conflict("tenant", a.viewTenant(r, cur))
}

func (a *API) updateTenant(r *request) (reply, error) {
	slug, err := tenantOf(r)
	if err != nil {
		return reply{}, err
	}
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	in := readTenantInput(f, false)
	if err := f.done(); err != nil {
		return reply{}, err
	}
	t, err := a.Auth.UpdateTenant(r, r.caller, slug, r.base, in)
	if err != nil {
		return reply{}, a.changedTenant(r, slug, err)
	}
	a.security(r, ulog.LevelInfo, "tenant updated", ulog.String("tenant", t.Slug))
	a.audit(r, "tenant.update", t.Slug, fmt.Sprintf("max_zones=%d max_rrsets=%d max_groups=%d max_views=%d",
		t.Quotas.MaxZones, t.Quotas.MaxRRsets, t.Quotas.MaxRecordGroups, t.Quotas.MaxViewsPerZone))
	return reply{body: a.viewTenant(r, t), version: t.Version}, nil
}

func (a *API) deleteTenant(r *request) (reply, error) {
	slug, err := tenantOf(r)
	if err != nil {
		return reply{}, err
	}
	forcePtr, err := r.flag("force")
	if err != nil {
		return reply{}, err
	}
	force := forcePtr != nil && *forcePtr
	if err := a.Auth.DeleteTenant(r, r.caller, slug, r.base, force); err != nil {
		return reply{}, a.changedTenant(r, slug, err)
	}
	a.security(r, ulog.LevelInfo, "tenant deleted", ulog.String("tenant", slug), ulog.Bool("force", force))
	a.audit(r, "tenant.delete", slug, fmt.Sprintf("force=%t", force))
	return reply{status: http.StatusNoContent}, nil
}

func (a *API) listTenantMembers(r *request) (reply, error) {
	slug, err := tenantOf(r)
	if err != nil {
		return reply{}, err
	}
	members, err := a.Auth.TenantMembers(r, r.caller, slug)
	if err != nil {
		return reply{}, err
	}
	return listPage(r, members, func(m auth.TenantMember) string { return m.Account }, viewTenantMember)
}

func (a *API) getTenantMember(r *request) (reply, error) {
	slug, username, err := tenantMemberOf(r)
	if err != nil {
		return reply{}, err
	}
	m, err := a.Auth.TenantMember(r, r.caller, slug, username)
	if err != nil {
		return reply{}, err
	}
	return reply{body: viewTenantMember(m), version: m.Version}, nil
}

func (a *API) changedTenantMember(r *request, slug, username string, err error) error {
	if _, ok := errors.AsType[*store.ConflictError](err); !ok {
		return err
	}
	cur, merr := a.Auth.TenantMember(r, r.caller, slug, username)
	if errors.Is(merr, auth.ErrNotFound) {
		return conflict("membership", nil)
	}
	if merr != nil {
		return merr
	}
	return conflict("membership", viewTenantMember(cur))
}

func (a *API) setTenantMember(r *request) (reply, error) {
	slug, username, err := tenantMemberOf(r)
	if err != nil {
		return reply{}, err
	}
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	role := f.word("role", string(auth.TenantViewer), string(auth.TenantEditor), string(auth.TenantAdmin))
	if err := f.done(); err != nil {
		return reply{}, err
	}
	m, err := a.Auth.SetTenantMember(r, r.caller, slug, username, auth.TenantRole(role), r.base)
	if err != nil {
		return reply{}, a.changedTenantMember(r, slug, username, err)
	}
	a.security(r, ulog.LevelInfo, "tenant member updated", ulog.String("tenant", slug), ulog.String("user", rules.Fold(username)), ulog.String("role", role))
	a.audit(r, "tenant_member.set", slug+"/"+rules.Fold(username), role)
	return reply{body: viewTenantMember(m), version: m.Version}, nil
}

func (a *API) deleteTenantMember(r *request) (reply, error) {
	slug, username, err := tenantMemberOf(r)
	if err != nil {
		return reply{}, err
	}
	if err := a.Auth.DeleteTenantMember(r, r.caller, slug, username, r.base); err != nil {
		return reply{}, a.changedTenantMember(r, slug, username, err)
	}
	a.security(r, ulog.LevelInfo, "tenant member removed", ulog.String("tenant", slug), ulog.String("user", rules.Fold(username)))
	a.audit(r, "tenant_member.delete", slug+"/"+rules.Fold(username), "")
	return reply{status: http.StatusNoContent}, nil
}
