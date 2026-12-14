// Package rules says which user names and which new passwords are accepted (specs/010). It is apart from
// package auth so that the configuration, which auth uses, applies the same rules to the first
// administrator.
package rules

import (
	_ "embed"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Limits, in characters.
const (
	MinPassword    = 12
	MaxPassword    = 128
	MaxAccountName = 64
)

// Reasons to refuse a name or a password.
var (
	ErrPasswordLength = fmt.Errorf("a password has from %d to %d characters", MinPassword, MaxPassword)
	ErrPasswordName   = errors.New("the password must not contain the user name")
	ErrPasswordCommon = errors.New("this password is too common")
	ErrAccountName    = fmt.Errorf("a user name has up to %d letters, digits and the characters . _ - @ +, "+
		"and begins with a letter or a digit", MaxAccountName)
)

// commonPasswords has one password in each line, in lower case, all of them of 12 characters or
// more. They are the ones among the 500,000 most common passwords of the list
// Passwords/Common-Credentials/xato-net-10-million-passwords-1000000.txt of SecLists
// (github.com/danielmiessler/SecLists, commit 5a98e2e46bb1d30269853325e3c10e3b9f37b785, MIT license,
// in common_passwords.LICENSE.txt), less the few that look like an e-mail address.
//
//go:embed common_passwords.txt
var commonPasswords string

// PasswordLength returns how many characters a password has, in its normal form (see NFC): the ones that MinPassword and
// MaxPassword are about.
func PasswordLength(password string) int { return utf8.RuneCountInString(NFC(password)) }

// Password applies the rules to a new password of an account, in its normal form (see NFC).
func Password(username, password string) error {
	password = NFC(password)
	lower := NFC(strings.ToLower(password))
	switch n := PasswordLength(password); {
	case n < MinPassword || n > MaxPassword:
		return ErrPasswordLength
	case strings.Contains(lower, Fold(username)):
		return ErrPasswordName
	case strings.Contains("\n"+commonPasswords, "\n"+lower+"\n"):
		return ErrPasswordCommon
	}
	return nil
}

// Fold returns a user name as it is kept: in lower case, in the normal form (see NFC) and without spaces around it. The normal
// form comes also before the lower case: the one of U+0130, the capital I with a dot, is an i without any mark, and the one of
// the same letter typed apart would keep the dot.
func Fold(typed string) string { return NFC(strings.ToLower(NFC(strings.TrimSpace(typed)))) }

// AccountName accepts letters and digits of any script. What cannot be seen is refused, so that a name
// cannot pass for another one with more characters.
func AccountName(name string) error {
	name = NFC(name)
	if n := utf8.RuneCountInString(name); n == 0 || n > MaxAccountName || !utf8.ValidString(name) {
		return ErrAccountName
	}
	for i, r := range name {
		if !unicode.In(r, unicode.L, unicode.N) && (i == 0 || !unicode.Is(unicode.M, r) && !strings.ContainsRune("._-@+", r)) ||
			Invisible(r) {
			return ErrAccountName
		}
	}
	return nil
}

// Invisible reports whether Unicode leaves a letter, a mark or a symbol out of what is shown, or shows it as a blank: the
// Braille pattern without dots and the null notehead.
func Invisible(r rune) bool {
	return r == 0x2800 || r == 0x1d159 || unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}
