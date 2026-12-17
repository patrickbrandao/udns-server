package api

import (
	"errors"
	"fmt"
	"net/http"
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

func viewUser(a auth.Account) any {
	return user{viewAccount(a), a.Active, a.Created.UTC(), instantOrNull(a.LastSignIn), a.Version.String()}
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
	return listPage(r, accounts, func(a auth.Account) string { return a.Name }, viewUser)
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
	return reply{body: viewUser(found), version: found.Version}, nil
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
	return reply{status: http.StatusCreated, body: viewUser(created), version: created.Version}, nil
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
	return reply{body: viewUser(changed), version: changed.Version}, nil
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
	return conflict("account", viewUser(current))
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

// permission is the schema Permission of the contract.
type permission struct {
	Zone    string `json:"zone"`
	Role    string `json:"role"`
	Version string `json:"version"`
}

func viewPermission(p auth.Permission) any {
	return permission{nameText(p.Zone), string(p.Role), p.Version.String()}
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

func (a *API) putPermission(r *request) (reply, error) {
	name, zone, err := permissionOf(r)
	if err != nil {
		return reply{}, err
	}
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	role := f.word("role", string(auth.Editor), string(auth.Viewer))
	if err := f.done(); err != nil {
		return reply{}, err
	}
	p, err := a.Auth.SetPermission(r, r.caller, name, zone, auth.Role(role), r.base)
	if errors.Is(err, auth.ErrNoZone) {
		return reply{}, notFound()
	}
	if err != nil {
		return reply{}, a.changedPermission(r, name, zone, err)
	}
	a.security(r, ulog.LevelInfo, "permission given", ulog.String("user", rules.Fold(name)), ulog.String("zone", nameText(zone)), ulog.String("role", role))
	a.audit(r, "permission.set", rules.Fold(name), role+" in "+nameText(zone))
	return reply{body: viewPermission(p), version: p.Version}, nil
}

// changedPermission gives to the error of a conflict the permission as it is now, or none.
func (a *API) changedPermission(r *request, name string, zone dns.Name, err error) error {
	if _, ok := errors.AsType[*store.ConflictError](err); !ok {
		return err
	}
	permissions, err := a.Auth.Permissions(r, r.caller, name)
	if err != nil {
		return err
	}
	for _, p := range permissions {
		if p.Zone.Equal(zone) {
			return conflict("permission", viewPermission(p))
		}
	}
	return conflict("permission", nil)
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
