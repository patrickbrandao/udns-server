package auth

import (
	"errors"
	"fmt"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth/rules"
)

// Errors of this package, for errors.Is. The errors of the store come as they are, wrapped or not:
// *store.ConflictError when the item changed after it was read, store.ErrCommitUnknown and the others
// of Store.Commit.
var (
	// ErrCredentials is the only answer to a login that fails because of what was typed, whether the
	// account exists or not.
	ErrCredentials = errors.New("the user name or the password is wrong")
	// ErrUnauthenticated: the session or the token does not exist, or no longer counts.
	ErrUnauthenticated = errors.New("sign in again, or use a valid token")
	// ErrPasswordChange: until the password is changed, the session is good for nothing else.
	ErrPasswordChange = errors.New("change the password first")
	// ErrForbidden: the caller may see the thing, and may not do this with it.
	ErrForbidden = errors.New("this account or token may not do this")
	// ErrNotFound: there is no such thing, or the caller may not know that it exists.
	ErrNotFound = errors.New("not found, or not visible to this account")
	// ErrBusy: too many passwords are waiting to be checked. Nothing was checked nor counted.
	ErrBusy = errors.New("too many passwords are being checked; try again in a few seconds")
	// ErrLastAdministrator protects the last active administrator.
	ErrLastAdministrator = errors.New("this is the last active administrator; make another account an administrator first")
	// ErrExists: the name is taken.
	ErrExists = errors.New("already exists")
)

// Reasons of a FieldError.
var (
	ErrPasswordLength = rules.ErrPasswordLength
	ErrPasswordName   = rules.ErrPasswordName
	ErrPasswordCommon = rules.ErrPasswordCommon
	ErrPasswordSame   = errors.New("choose a password different from the current one")
	ErrPasswordWrong  = errors.New("the current password is wrong")
	ErrPasswordOwn    = errors.New("change your own password in your account, with the current one")
	ErrAccountName    = rules.ErrAccountName
	ErrTokenName      = fmt.Errorf("a name has from 1 to %d visible characters", maxTokenName)
	ErrEmail          = errors.New("this is not an e-mail address")
	ErrRole           = errors.New("unknown role")
	ErrRoleAbove      = errors.New("a token cannot do more than its account in these zones")
	ErrZones          = errors.New("choose at least one zone, or all of them")
	ErrNoZone         = errors.New("there is no such zone, or it is not visible to this account")
	ErrACMEName       = errors.New("the name is in none of the zones of the token")
	ErrRulesWithACME  = errors.New("cannot be combined with acme_only")
	ErrTooManyRules   = fmt.Errorf("a token has at most %d rules", MaxRules)
	ErrRulePattern    = errors.New("must be a complete DNS name or a wildcard such as *.sub.example.com")
	ErrRuleTypes      = fmt.Errorf("must have from 1 to %d DNS record types", MaxRuleTypes)
	ErrRuleZone       = errors.New("the pattern is in none of the zones of the token")
	ErrExpired        = errors.New("the expiration is in the past")
	ErrTokenLimit     = fmt.Errorf("an account has at most %d tokens; delete one first", maxTokens)
)

// FieldError says which of the values given is not accepted, and why.
type FieldError struct {
	Field string // username, email, password, current, name, role, zones, zone, acme_name, expires_at
	Err   error
	// Index is the place in the list given, for zones; -1 when the error is not of one item of a list.
	Index int
}

func (e *FieldError) Error() string { return e.Field + ": " + e.Err.Error() }

// Unwrap returns the reason.
func (e *FieldError) Unwrap() error { return e.Err }

func field(name string, err error) error {
	if err == nil {
		return nil
	}
	return &FieldError{Field: name, Err: err, Index: -1}
}

// WaitError means that there were too many failures, and that nothing is checked until RetryAfter
// goes by. It says nothing of the account, which may not exist.
type WaitError struct{ RetryAfter time.Duration }

func (e *WaitError) Error() string { return "too many failed attempts; wait before trying again" }

// LoginError is a login that failed, or a wrong current password. Its text is always the one of
// ErrCredentials.
type LoginError struct {
	// Account is the name of the account, if it exists, for the security log only: the answer to the
	// client must never depend on it. When it is empty, do not log what was typed: people type their
	// passwords in the wrong field.
	Account string
}

func (e *LoginError) Error() string { return ErrCredentials.Error() }

// Unwrap returns ErrCredentials.
func (e *LoginError) Unwrap() error { return ErrCredentials }
