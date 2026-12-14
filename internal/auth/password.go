package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"fmt"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"

	"github.com/patrickbrandao/udns-server/internal/config"
)

const (
	minPassword = 12 // characters (specs/010)
	maxPassword = 128

	maxAccountName = 64
)

// commonPasswords has one password in each line, in lower case, all of them of 12 characters or
// more. They are the ones among the 500,000 most common passwords of the list
// Passwords/Common-Credentials/xato-net-10-million-passwords-1000000.txt of SecLists
// (github.com/danielmiessler/SecLists, commit 5a98e2e46bb1d30269853325e3c10e3b9f37b785, MIT license,
// in common_passwords.LICENSE.txt), less the few that look like an e-mail address.
//
//go:embed common_passwords.txt
var commonPasswords string

// checkPassword applies the rules of specs/010 to a new password.
func checkPassword(username string, password config.Secret) error {
	text := password.Reveal()
	lower := strings.ToLower(text)
	switch n := utf8.RuneCountInString(text); {
	case n < minPassword || n > maxPassword:
		return ErrPasswordLength
	case strings.Contains(lower, username):
		return ErrPasswordName
	case strings.Contains("\n"+commonPasswords, "\n"+lower+"\n"):
		return ErrPasswordCommon
	}
	return nil
}

// accountName returns a user name as it is kept: in lower case, and without spaces around it.
func accountName(typed string) string { return strings.ToLower(strings.TrimSpace(typed)) }

// checkAccountName accepts letters and digits of any script. What cannot be seen is refused, so that
// a name cannot pass for another one with more characters.
func checkAccountName(name string) error {
	if n := utf8.RuneCountInString(name); n == 0 || n > maxAccountName || !utf8.ValidString(name) {
		return ErrAccountName
	}
	for i, r := range name {
		if !unicode.In(r, unicode.L, unicode.N) && (i == 0 || !unicode.Is(unicode.M, r) && !strings.ContainsRune("._-@+", r)) ||
			invisible(r) {
			return ErrAccountName
		}
	}
	return nil
}

// checkTokenName accepts a text that can be seen, in one line.
func checkTokenName(name string) error {
	n := utf8.RuneCountInString(name)
	if n == 0 || n > maxTokenName || !utf8.ValidString(name) || strings.TrimSpace(name) != name ||
		strings.ContainsFunc(name, func(r rune) bool { return r != ' ' && !unicode.IsGraphic(r) || invisible(r) }) {
		return ErrTokenName
	}
	return nil
}

// invisible reports whether Unicode leaves a letter, a mark or a symbol out of what is shown.
func invisible(r rune) bool {
	return unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

// checkEmail only refuses what cannot be an address: whether it is one, only a message would tell.
func checkEmail(email string) error {
	at := strings.LastIndexByte(email, '@')
	if at < 1 || at == len(email)-1 || len(email) > 254 || !utf8.ValidString(email) ||
		strings.ContainsFunc(email, func(r rune) bool { return unicode.IsSpace(r) || !unicode.IsGraphic(r) || invisible(r) }) {
		return ErrEmail
	}
	return nil
}

// params are the costs of Argon2id. The ones of a password are kept with its hash, so that these may
// change later: the old hashes go on, with theirs.
type params struct {
	memory, time uint32 // in KiB, and passes
	threads      uint8
}

// currentParams are the second option of the OWASP Password Storage Cheat Sheet, which takes all
// of them for equivalent: the container has 256 MB for everything and one processor (specs/003), and
// the recommendations of RFC 9106, of 64 MiB and of 2 GiB, do not fit. docs/accounts.md has the times.
var currentParams = params{memory: 19 << 10, time: 2, threads: 1}

// maxParams are the largest costs accepted in a hash, which may come from a server of another
// version: no hash makes this one run out of memory.
var maxParams = params{memory: 64 << 10, time: 8, threads: 4}

const (
	saltSize = 16
	hashSize = 32
)

// kdf is argon2.IDKey. Tests count its calls and use a faster one.
type kdf func(password, salt []byte, p params) []byte

func argon2id(password, salt []byte, p params) []byte {
	return argon2.IDKey(password, salt, p.time, p.memory, p.threads, hashSize)
}

// verifier is what is kept of a password.
type verifier struct {
	params
	salt, hash []byte
}

func newVerifier(derive kdf, password config.Secret) *verifier {
	v := &verifier{params: currentParams, salt: random(saltSize)}
	v.hash = derive([]byte(password.Reveal()), v.salt, v.params)
	return v
}

// decoy returns a verifier that no password matches, and that takes the same time as the others.
func decoy() *verifier {
	return &verifier{params: currentParams, salt: random(saltSize), hash: random(hashSize)}
}

func (v *verifier) matches(derive kdf, password config.Secret) bool {
	return subtle.ConstantTimeCompare(derive([]byte(password.Reveal()), v.salt, v.params), v.hash) == 1
}

const verifierFormat = "$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s"

// encode returns the verifier in the usual text form of Argon2.
func (v *verifier) encode() string {
	b64 := base64.RawStdEncoding
	return fmt.Sprintf(verifierFormat, argon2.Version, v.memory, v.time, v.threads, b64.EncodeToString(v.salt), b64.EncodeToString(v.hash))
}

// parseVerifier reads what encode writes. It returns nil for anything else: nobody signs in with it.
func parseVerifier(text string) *verifier {
	parts := strings.Split(text, "$")
	if len(parts) != 6 {
		return nil
	}
	v := &verifier{}
	var err error
	if v.salt, err = base64.RawStdEncoding.DecodeString(parts[4]); err != nil {
		return nil
	}
	if v.hash, err = base64.RawStdEncoding.DecodeString(parts[5]); err != nil {
		return nil
	}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &v.memory, &v.time, &v.threads); err != nil {
		return nil
	}
	if len(v.salt) < saltSize || len(v.hash) != hashSize || v.time < 1 || v.time > maxParams.time || v.memory > maxParams.memory ||
		v.threads < 1 || v.threads > maxParams.threads || v.encode() != text {
		return nil
	}
	return v
}

func random(size int) []byte {
	b := make([]byte, size)
	_, _ = rand.Read(b) // never fails: the program ends if the system has no random source
	return b
}

const (
	// queueSize is how many passwords may wait to be checked, with the one being checked.
	queueSize = 32
	// maxRest is the longest pause of a gate, for when the process was stopped meanwhile.
	maxRest = time.Second
)

// gate lets one Argon2id run at a time: it takes 19 MiB and a whole processor, and the server may
// have one. After each, it rests for as long as it took: half of the processor is always
// left to DNS, whatever comes to the login. Otherwise the container would use its share of processor
// up, and the system would stop all of it, DNS too, for tens of milliseconds (docs/accounts.md).
type gate struct {
	slot chan struct{}
	used atomic.Int32
}

func newGate() *gate { return &gate{slot: make(chan struct{}, 1)} }

// run runs work in its turn, or returns ErrBusy at once when the queue is full. If ctx ends first,
// work does not run.
func (g *gate) run(ctx context.Context, work func()) error {
	defer g.used.Add(-1)
	if g.used.Add(1) > queueSize {
		return ErrBusy
	}
	select {
	case g.slot <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	start := time.Now()
	defer func() { time.AfterFunc(min(time.Since(start), maxRest), func() { <-g.slot }) }()
	if err := ctx.Err(); err != nil {
		return err
	}
	work()
	return nil
}
