package api

import (
	"errors"
	"net/http"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/config"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
)

// maxTyped is the most characters of a name or of a password in a request: well over the ones of an account, so that
// what is too long gets the answer of what is wrong.
const maxTyped = 1000

// account is the schema Account of the contract.
type account struct {
	Username           string  `json:"username"`
	Email              *string `json:"email"`
	Administrator      bool    `json:"administrator"`
	MustChangePassword bool    `json:"must_change_password"`
}

func viewAccount(a auth.Account) account {
	return account{a.Name, orNull(a.Email), a.Administrator, a.MustChangePassword}
}

// orNull returns nil for an empty text.
func orNull(text string) *string {
	if text == "" {
		return nil
	}
	return &text
}

// security writes a record of the security log, which names who did something, from where, and to what.
func (a *API) security(r *request, level ulog.Level, msg string, fields ...ulog.Field) {
	fields = append(fields, ulog.IP("client", r.client.address))
	if name := r.identity.Account.Name; name != "" {
		fields = append(fields, ulog.String("by", name))
	}
	a.Logger.Security(level, msg, fields...)
}

func cookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: sessionCookie, Value: value, Path: "/", MaxAge: maxAge, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
}

func (a *API) signIn(r *request) (reply, error) {
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	username, password := f.text("username", maxTyped), f.text("password", maxTyped)
	if err := f.done(); err != nil {
		return reply{}, err
	}
	if a.waiting() {
		return reply{}, noData()
	}
	s, err := a.Auth.Login(r, username, config.NewSecret(password), r.client.address)
	if err != nil {
		a.refusedPassword(r, "sign in refused", err)
		return reply{}, err
	}
	// The browser replaces the cookie, and nobody could use the session before it any more.
	if kind, value := credentialOf(r.http); kind == session {
		a.Auth.EndSession(value)
	}
	r.accessAccount = s.Account.Name
	a.security(r, ulog.LevelInfo, "signed in", ulog.String("user", s.Account.Name))
	return reply{body: viewAccount(s.Account), cookie: cookie(s.Value.Reveal(), int(a.SessionMax.Seconds()))}, nil
}

// refusedPassword records a password that was not accepted. What was typed as the name is there only when it is the one
// of an account: otherwise it may be a password, in the wrong field.
func (a *API) refusedPassword(r *request, msg string, err error) {
	if e, ok := errors.AsType[*auth.LoginError](err); ok {
		user := ulog.String("user", e.Account)
		if e.Account == "" {
			user = ulog.Bool("unknown_user", true)
		}
		a.security(r, ulog.LevelWarn, msg, ulog.String("reason", "wrong credentials"), user)
	} else if _, ok := errors.AsType[*auth.WaitError](err); ok {
		a.security(r, ulog.LevelWarn, msg, ulog.String("reason", "too many failed attempts"))
	}
}

func (a *API) signOut(r *request) (reply, error) {
	for _, c := range r.http.CookiesNamed(sessionCookie) {
		a.Auth.EndSession(config.NewSecret(c.Value))
	}
	return reply{status: http.StatusNoContent, cookie: cookie("", -1)}, nil
}

func getMe(r *request) (reply, error) { return reply{body: viewAccount(r.identity.Account)}, nil }

func (a *API) changeOwnPassword(r *request) (reply, error) {
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	current, password := f.text("current_password", maxTyped), f.text("new_password", maxTyped)
	if err := f.done(); err != nil {
		return reply{}, err
	}
	_, value := credentialOf(r.http)
	changed, err := a.Auth.ChangePassword(r, value, r.client.address, config.NewSecret(current), config.NewSecret(password))
	if err != nil {
		a.refusedPassword(r, "password change refused", err)
		if e, ok := errors.AsType[*auth.FieldError](err); ok {
			switch e.Field {
			case "current":
				return reply{}, invalid("invalid_request", fieldFinding("current_password", sentence(auth.ErrPasswordWrong)))
			case "password":
				return reply{}, invalid("invalid_request", fieldFinding("new_password", sentence(e.Err)))
			}
		}
		return reply{}, err
	}
	a.security(r, ulog.LevelInfo, "password changed", ulog.String("user", changed.Name))
	a.audit(r, "password.change", changed.Name, "own password changed")
	return reply{body: viewAccount(changed)}, nil
}
