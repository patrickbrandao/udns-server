package api

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// tokenView is the schema Token of the contract.
type tokenView struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Role       string     `json:"role"`
	Zones      []string   `json:"zones"` // null is all of them
	ACMEOnly   bool       `json:"acme_only"`
	ACMEName   *string    `json:"acme_name"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  *time.Time `json:"expires_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	Version    string     `json:"version"`
}

func viewToken(t auth.Token) any {
	v := tokenView{ID: t.ID, Name: t.Name, Role: string(t.Scope.Role), ACMEOnly: t.Scope.ACMEOnly, CreatedAt: t.Created.UTC(),
		ExpiresAt: instantOrNull(t.Expires), LastUsedAt: instantOrNull(t.LastUsed), Version: t.Version.String()}
	if !t.Scope.AllZones {
		v.Zones = make([]string, 0, len(t.Scope.Zones))
		for _, zone := range t.Scope.Zones {
			v.Zones = append(v.Zones, nameText(zone))
		}
	}
	if t.Scope.ACMEOnly && !t.Scope.ACMEName.IsRoot() {
		name := nameText(t.Scope.ACMEName)
		v.ACMEName = &name
	}
	return v
}

func (a *API) listTokens(r *request) (reply, error) {
	tokens, err := a.Auth.Tokens(r, r.caller)
	if err != nil {
		return reply{}, err
	}
	// A name has no character below the space, so this is the order of the names, and then of the identifiers.
	return listPage(r, tokens, func(t auth.Token) string { return t.Name + "\x00" + t.ID }, viewToken)
}

// maxNameText is the longest text of a name: 255 bytes, all of them escaped.
const maxNameText = 1010

// readName reads the text of a complete name. The root stands for no name at all in package auth.
func readName(text string) (dns.Name, bool) {
	n, err := dns.ParseName(text)
	return n, err == nil && !n.IsRoot() && len(text) <= maxNameText
}

func (a *API) createToken(r *request) (reply, error) {
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	n := auth.NewToken{Name: f.text("name", maxTyped)}
	n.Scope.Role = auth.Role(f.word("role", string(auth.Administrator), string(auth.Editor), string(auth.Viewer)))
	n.Scope.AllZones = f.orNull("zones", func() {
		for i, text := range f.texts("zones", maxPage) {
			zone, ok := readName(text)
			if !ok {
				f.item("zones", i, sentence(auth.ErrNoZone))
			}
			n.Scope.Zones = append(n.Scope.Zones, zone)
		}
	})
	n.Scope.ACMEOnly = f.boolean("acme_only")
	f.orNull("acme_name", func() {
		var ok bool
		if n.Scope.ACMEName, ok = readName(f.text("acme_name", maxNameText)); !ok {
			f.fail("acme_name", "Must be a complete name, or null.")
		} else if !n.Scope.ACMEOnly {
			f.fail("acme_name", "Only goes with acme_only.")
		}
	})
	if n.Scope.ACMEOnly && n.Scope.Role != auth.Editor && n.Scope.Role != "" {
		f.fail("role", "A token restricted to ACME challenges has the role editor.")
	}
	f.orNull("expires_at", func() { n.Expires = f.instant("expires_at") })
	if err := f.done(); err != nil {
		return reply{}, err
	}
	t, value, err := a.Auth.CreateToken(r, r.caller, n)
	if errors.Is(err, auth.ErrTokenLimit) {
		return reply{}, invalid("limit_reached", finding{Detail: sentence(err)})
	}
	if err != nil {
		return reply{}, err
	}
	a.security(r, ulog.LevelInfo, "token created", ulog.String("id", t.ID), ulog.String("label", t.Name), ulog.String("role", string(t.Scope.Role)))
	a.audit(r, "token.create", t.ID, fmt.Sprintf("name=%s role=%s acme_only=%t", t.Name, t.Scope.Role, t.Scope.ACMEOnly))
	return reply{status: http.StatusCreated, body: map[string]any{"token": viewToken(t), "secret": value.Reveal()}}, nil
}

func (a *API) deleteToken(r *request) (reply, error) {
	id := r.params[0]
	err := a.Auth.DeleteToken(r, r.caller, id, r.base)
	if _, ok := errors.AsType[*store.ConflictError](err); ok {
		tokens, err := a.Auth.Tokens(r, r.caller)
		if err != nil {
			return reply{}, err
		}
		for _, t := range tokens {
			if t.ID == id {
				return reply{}, conflict("token", viewToken(t))
			}
		}
		return reply{}, notFound()
	}
	if err != nil {
		return reply{}, err
	}
	a.security(r, ulog.LevelInfo, "token deleted", ulog.String("id", id))
	a.audit(r, "token.delete", id, "")
	return reply{status: http.StatusNoContent}, nil
}
