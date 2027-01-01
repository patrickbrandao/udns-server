package api

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/auth/rules"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// user is the schema User of the contract.
type user struct {
	account
	Active       bool       `json:"active"`
	CreatedAt    time.Time  `json:"created_at"`
	LastSignInAt *time.Time `json:"last_sign_in_at"`
	Version      string     `json:"version"`
}

func (a *API) viewUserFor(r *request, acc auth.Account) (user, error) {
	u := user{viewAccount(acc), acc.Active, acc.Created.UTC(), instantOrNull(acc.LastSignIn), acc.Version.String()}
	if r != nil && r.caller != nil {
		tenants, err := a.Auth.AccountTenants(r, r.caller, acc.Name)
		if err != nil {
			if !errors.Is(err, auth.ErrNotFound) && !errors.Is(err, auth.ErrForbidden) {
				return user{}, err
			}
		} else {
			u.Tenants = meTenantViews(tenants)
		}
	}
	return u, nil
}

func instantOrNull(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	t = t.UTC()
	return &t
}

func (a *API) listUsers(r *request) (reply, error) {
	accounts, err := a.Auth.Accounts(r, r.caller)
	if err != nil {
		return reply{}, err
	}
	var failed error
	page, err := listPage(r, accounts, func(acc auth.Account) string { return acc.Name }, func(acc auth.Account) any {
		if failed != nil {
			return user{}
		}
		u, uerr := a.viewUserFor(r, acc)
		failed = errors.Join(failed, uerr)
		return u
	})
	return page, errors.Join(failed, err)
}

func (a *API) getUser(r *request) (reply, error) {
	name, err := userOf(r)
	if err != nil {
		return reply{}, err
	}
	found, err := a.Auth.Account(r, r.caller, name)
	if err != nil {
		return reply{}, err
	}
	body, err := a.viewUserFor(r, found)
	if err != nil {
		return reply{}, err
	}
	return reply{body: body, version: found.Version}, nil
}

// userOf returns the name of the account of the path. What no account can have is not found, and not corrected:
// package auth takes the spaces around a name away, for who signs in.
func userOf(r *request) (string, error) {
	name := r.params[0]
	if rules.AccountName(name) != nil {
		return "", notFound()
	}
	return name, nil
}

// email returns an address, or "" for null.
func (f *form) email() (email string) {
	f.orNull("email", func() {
		email = f.text("email", maxTyped)
		if string(f.fields["email"]) == `""` { // for package auth, it is no address
			f.fail("email", "%s", sentence(auth.ErrEmail))
		}
	})
	return email
}

func (a *API) createUser(r *request) (reply, error) {
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	n := auth.NewAccount{Name: f.text("username", maxTyped), Email: f.email(), Administrator: f.boolean("administrator"),
		Password: config.NewSecret(f.text("password", maxTyped))}
	if err := f.done(); err != nil {
		return reply{}, err
	}
	if err := rules.AccountName(n.Name); err != nil {
		return reply{}, invalid("invalid_request", fieldFinding("username", sentence(err)))
	}
	created, err := a.Auth.CreateAccount(r, r.caller, n)
	if err != nil {
		return reply{}, err
	}
	a.security(r, ulog.LevelInfo, "account created", ulog.String("user", created.Name), ulog.Bool("administrator", created.Administrator))
	a.audit(r, "user.create", created.Name, fmt.Sprintf("administrator=%t", created.Administrator))
	body, err := a.viewUserFor(r, created)
	if err != nil {
		return reply{}, err
	}
	return reply{status: http.StatusCreated, body: body, version: created.Version}, nil
}

func (a *API) updateUser(r *request) (reply, error) {
	name, err := userOf(r)
	if err != nil {
		return reply{}, err
	}
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	var change auth.AccountChange
	var what []ulog.Field
	var auditParts []string
	if f.has("email") {
		email := f.email()
		change.Email = &email
		what = append(what, ulog.Bool("email_changed", true))
		auditParts = append(auditParts, "email")
	}
	if f.has("administrator") {
		administrator := f.boolean("administrator")
		change.Administrator = &administrator
		what = append(what, ulog.Bool("administrator", administrator))
		auditParts = append(auditParts, fmt.Sprintf("administrator=%t", administrator))
	}
	if f.has("active") {
		active := f.boolean("active")
		change.Active = &active
		what = append(what, ulog.Bool("active", active))
		auditParts = append(auditParts, fmt.Sprintf("active=%t", active))
	}
	if f.has("password") {
		password := config.NewSecret(f.text("password", maxTyped))
		change.Password = &password
		what = append(what, ulog.Bool("reset", true))
		auditParts = append(auditParts, "password_reset")
	}
	if err := f.done(); err != nil {
		return reply{}, err
	}
	if len(what) == 0 {
		return reply{}, invalid("invalid_request", finding{Detail: "Send at least one field to change."})
	}
	changed, err := a.Auth.UpdateAccount(r, r.caller, name, r.base, change)
	if err != nil {
		return reply{}, a.changedUser(r, name, err)
	}
	a.security(r, ulog.LevelInfo, "account changed", append(what, ulog.String("user", changed.Name))...)
	a.audit(r, "user.update", changed.Name, strings.Join(auditParts, ", "))
	body, err := a.viewUserFor(r, changed)
	if err != nil {
		return reply{}, err
	}
	return reply{body: body, version: changed.Version}, nil
}

// changedUser gives to the error of a conflict the account as it is now.
func (a *API) changedUser(r *request, name string, err error) error {
	if _, ok := errors.AsType[*store.ConflictError](err); !ok {
		return err
	}
	current, err := a.Auth.Account(r, r.caller, name)
	if err != nil {
		return err
	}
	body, err := a.viewUserFor(r, current)
	if err != nil {
		return err
	}
	return conflict("account", body)
}

func (a *API) deleteUser(r *request) (reply, error) {
	name, err := userOf(r)
	if err != nil {
		return reply{}, err
	}
	if err := a.Auth.DeleteAccount(r, r.caller, name, r.base); err != nil {
		return reply{}, a.changedUser(r, name, err)
	}
	a.security(r, ulog.LevelInfo, "account deleted", ulog.String("user", rules.Fold(name)))
	a.audit(r, "user.delete", rules.Fold(name), "")
	return reply{status: http.StatusNoContent}, nil
}

// viewPermissionEntry is the schema ViewPermission of the contract (F19).
type viewPermissionEntry struct {
	View string `json:"view"`
	Role string `json:"role"`
}

// permission is the schema Permission of the contract.
type permission struct {
	Zone         string                `json:"zone"`
	Role         string                `json:"role"`
	ViewsMode    string                `json:"views_mode"`
	Views        []viewPermissionEntry `json:"views"`
	Capabilities *zoneCapabilitiesView `json:"capabilities"`
	RecordRules  []ruleView            `json:"record_rules"`
	Version      string                `json:"version"`
}

func viewPermission(p auth.Permission) any {
	mode := p.ViewsMode
	if mode == "" {
		mode = auth.ViewsModeAll
	}
	views := make([]viewPermissionEntry, 0, len(p.Views))
	for vk, vr := range p.Views {
		role := string(vr)
		if role == "" {
			role = string(auth.None)
		}
		views = append(views, viewPermissionEntry{View: vk, Role: role})
	}
	slices.SortFunc(views, func(a, b viewPermissionEntry) int {
		if a.View == auth.DefaultViewKey && b.View != auth.DefaultViewKey {
			return -1
		}
		if b.View == auth.DefaultViewKey && a.View != auth.DefaultViewKey {
			return 1
		}
		return strings.Compare(a.View, b.View)
	})
	recRules := viewRules(p.RecordRules)
	if recRules == nil {
		recRules = []ruleView{}
	}
	role := string(p.Role)
	if role == "" {
		role = string(auth.None)
	}
	return permission{
		Zone:         nameText(p.Zone),
		Role:         role,
		ViewsMode:    mode,
		Views:        views,
		Capabilities: viewCapabilities(p.Capabilities),
		RecordRules:  recRules,
		Version:      p.Version.String(),
	}
}

func (a *API) listPermissions(r *request) (reply, error) {
	name, err := userOf(r)
	if err != nil {
		return reply{}, err
	}
	permissions, err := a.Auth.Permissions(r, r.caller, name)
	if err != nil {
		return reply{}, err
	}
	return listPage(r, permissions, func(p auth.Permission) string { return nameKey(p.Zone) }, viewPermission)
}

func (a *API) getPermission(r *request) (reply, error) {
	name, zone, err := permissionOf(r)
	if err != nil {
		return reply{}, err
	}
	p, err := a.Auth.Permission(r, r.caller, name, zone)
	if err != nil {
		return reply{}, err
	}
	return reply{body: viewPermission(p), version: p.Version}, nil
}

// permissionOf returns the account and the zone of the path.
func permissionOf(r *request) (name string, zone dns.Name, err error) {
	name, err = userOf(r)
	if err != nil {
		return "", dns.Name{}, err
	}
	zone, err = dns.ParseName(r.params[1])
	if err != nil {
		return "", dns.Name{}, notFound()
	}
	return name, zone.Lower(), nil
}

func parseCapabilitiesInput(f *form, role auth.Role) *auth.ZoneCapabilities {
	if !f.has("capabilities") || f.fields["capabilities"].Kind() == 'n' {
		return nil
	}
	raw := f.fields["capabilities"]
	if raw.Kind() != '{' {
		f.fail("capabilities", "Must be an object or null.")
		return nil
	}
	fields, err := readJSONObject(raw, maxObjectFields, false)
	if err != nil {
		f.fail("capabilities", "Must be a valid JSON object.")
		return nil
	}
	sub := &form{what: "capabilities", fields: fields, known: map[string]bool{}}
	caps := auth.DefaultZoneCapabilities(role)
	if sub.has("manage_dnssec") {
		caps.ManageDNSSEC = sub.boolean("manage_dnssec")
	}
	if sub.has("manage_views") {
		caps.ManageViews = sub.boolean("manage_views")
	}
	if sub.has("manage_transfers") {
		caps.ManageTransfers = sub.boolean("manage_transfers")
	}
	if sub.has("manage_tsig") {
		caps.ManageTSIG = sub.boolean("manage_tsig")
	}
	if sub.has("manage_groups_binding") {
		caps.ManageGroupsBinding = sub.boolean("manage_groups_binding")
	}
	if sub.has("manage_generate") {
		caps.ManageGenerate = sub.boolean("manage_generate")
	}
	if sub.has("manage_options") {
		caps.ManageOptions = sub.boolean("manage_options")
	}
	if sub.has("manage_certificates") {
		caps.ManageCertificates = sub.boolean("manage_certificates")
	}
	if sub.has("download_certificates") {
		caps.DownloadCertificates = sub.boolean("download_certificates")
	}
	for _, fd := range sub.all() {
		f.fail("capabilities", "%s", fd.Detail)
	}
	return &caps
}

func parsePermissionViewsInput(f *form) map[string]auth.Role {
	if !f.has("views") || f.fields["views"].Kind() == 'n' {
		return nil
	}
	objs := f.objects("views", 65)
	out := make(map[string]auth.Role, len(objs))
	for i, obj := range objs {
		idx := i
		beforeV := len(obj.findings)
		vk := obj.text("view", 63)
		if len(obj.findings) == beforeV && vk != auth.DefaultViewKey && !store.ValidViewName(vk) {
			obj.fail("view", "%s", sentence(auth.ErrViewName))
		}
		vr := obj.word("role", string(auth.None), string(auth.Viewer), string(auth.Editor))
		for _, fd := range obj.all() {
			fd.Index = &idx
			f.findings = append(f.findings, fd)
		}
		if len(obj.findings) == 0 {
			if _, dup := out[vk]; dup {
				fd := fieldFinding("views", "Duplicate view entry.")
				fd.Index = &idx
				f.findings = append(f.findings, fd)
				continue
			}
			out[vk] = auth.Role(vr)
		}
	}
	return out
}

func (a *API) putPermission(r *request) (reply, error) {
	name, zone, err := permissionOf(r)
	if err != nil {
		return reply{}, err
	}
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	roleStr := f.word("role", string(auth.None), string(auth.Viewer), string(auth.Editor), string(auth.ZoneAdmin))
	role := auth.Role(roleStr)
	viewsMode := auth.ViewsModeAll
	if f.has("views_mode") {
		viewsMode = f.word("views_mode", auth.ViewsModeAll, auth.ViewsModeExplicit)
	}
	viewsMap := parsePermissionViewsInput(f)
	caps := parseCapabilitiesInput(f, role)
	recRules := readRulesField(f, "record_rules", false, &zone)
	if err := f.done(); err != nil {
		return reply{}, err
	}
	input := auth.PermissionInput{
		Role:         role,
		ViewsMode:    viewsMode,
		Views:        viewsMap,
		Capabilities: caps,
		RecordRules:  recRules,
	}
	p, err := a.Auth.SetZonePermission(r, r.caller, name, zone, input, r.base)
	if errors.Is(err, auth.ErrNoZone) {
		return reply{}, notFound()
	}
	if err != nil {
		return reply{}, a.changedPermission(r, name, zone, err)
	}
	detail := roleStr + " in " + nameText(zone)
	if viewsMode == auth.ViewsModeExplicit {
		detail += " (views_mode=explicit)"
	}
	a.security(r, ulog.LevelInfo, "permission given", ulog.String("user", rules.Fold(name)), ulog.String("zone", nameText(zone)), ulog.String("role", roleStr))
	a.audit(r, "permission.set", rules.Fold(name), detail)
	return reply{body: viewPermission(p), version: p.Version}, nil
}

// changedPermission gives to the error of a conflict the permission as it is now, or none.
func (a *API) changedPermission(r *request, name string, zone dns.Name, err error) error {
	if _, ok := errors.AsType[*store.ConflictError](err); !ok {
		return err
	}
	current, perr := a.Auth.Permission(r, r.caller, name, zone)
	if errors.Is(perr, auth.ErrNotFound) {
		return conflict("permission", nil)
	}
	if perr != nil {
		return perr
	}
	return conflict("permission", viewPermission(current))
}

func (a *API) deletePermission(r *request) (reply, error) {
	name, zone, err := permissionOf(r)
	if err != nil {
		return reply{}, err
	}
	if err := a.Auth.DeletePermission(r, r.caller, name, zone, r.base); err != nil {
		return reply{}, a.changedPermission(r, name, zone, err)
	}
	a.security(r, ulog.LevelInfo, "permission taken away", ulog.String("user", rules.Fold(name)), ulog.String("zone", nameText(zone)))
	a.audit(r, "permission.delete", rules.Fold(name), nameText(zone))
	return reply{status: http.StatusNoContent}, nil
}

// groupPermissionView is the schema GroupPermission of the contract (F19).
type groupPermissionView struct {
	Group   string `json:"group"`
	Role    string `json:"role"`
	Version string `json:"version"`
}

func viewGroupPermission(gp auth.GroupPermission) any {
	return groupPermissionView{Group: gp.Group, Role: string(gp.Role), Version: gp.Version.String()}
}

func groupPermissionOf(r *request) (name, group string, err error) {
	name, err = userOf(r)
	if err != nil {
		return "", "", err
	}
	group = r.params[1]
	if !dns.ValidRecordGroupName(group) {
		return "", "", notFound()
	}
	return name, group, nil
}

func (a *API) listGroupPermissions(r *request) (reply, error) {
	name, err := userOf(r)
	if err != nil {
		return reply{}, err
	}
	perms, err := a.Auth.GroupPermissions(r, r.caller, name)
	if err != nil {
		return reply{}, err
	}
	return listPage(r, perms, func(p auth.GroupPermission) string { return p.Group }, viewGroupPermission)
}

func (a *API) getGroupPermission(r *request) (reply, error) {
	name, group, err := groupPermissionOf(r)
	if err != nil {
		return reply{}, err
	}
	gp, err := a.Auth.GroupPermission(r, r.caller, name, group)
	if err != nil {
		return reply{}, err
	}
	return reply{body: viewGroupPermission(gp), version: gp.Version}, nil
}

func (a *API) changedGroupPermission(r *request, name, group string, err error) error {
	if _, ok := errors.AsType[*store.ConflictError](err); !ok {
		return err
	}
	cur, perr := a.Auth.GroupPermission(r, r.caller, name, group)
	if errors.Is(perr, auth.ErrNotFound) {
		return conflict("permission", nil)
	}
	if perr != nil {
		return perr
	}
	return conflict("permission", viewGroupPermission(cur))
}

func (a *API) setGroupPermission(r *request) (reply, error) {
	name, group, err := groupPermissionOf(r)
	if err != nil {
		return reply{}, err
	}
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	role := f.word("role", string(auth.GroupViewer), string(auth.GroupEditor), string(auth.GroupAdmin))
	if err := f.done(); err != nil {
		return reply{}, err
	}
	gp, err := a.Auth.SetGroupPermission(r, r.caller, name, group, auth.GroupRole(role), r.base)
	if errors.Is(err, auth.ErrNoGroup) {
		return reply{}, notFound()
	}
	if err != nil {
		return reply{}, a.changedGroupPermission(r, name, group, err)
	}
	a.security(r, ulog.LevelInfo, "record group permission given", ulog.String("user", rules.Fold(name)), ulog.String("group", group), ulog.String("role", role))
	a.audit(r, "group_permission.set", rules.Fold(name), role+" on "+group)
	return reply{body: viewGroupPermission(gp), version: gp.Version}, nil
}

func (a *API) deleteGroupPermission(r *request) (reply, error) {
	name, group, err := groupPermissionOf(r)
	if err != nil {
		return reply{}, err
	}
	if err := a.Auth.DeleteGroupPermission(r, r.caller, name, group, r.base); err != nil {
		return reply{}, a.changedGroupPermission(r, name, group, err)
	}
	a.security(r, ulog.LevelInfo, "record group permission taken away", ulog.String("user", rules.Fold(name)), ulog.String("group", group))
	a.audit(r, "group_permission.delete", rules.Fold(name), group)
	return reply{status: http.StatusNoContent}, nil
}
