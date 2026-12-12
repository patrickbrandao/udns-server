package log

import (
	"strings"
	"unicode/utf8"
)

// redacted replaces the value of a field whose key names a secret.
const redacted = "[redacted]"

// Redaction is by key name: a secret put in a field with an innocent name, such as value,
// header, url or error, is written as it is. It is a safety net; callers must not log
// secrets at all (specs/004).
//
// Keys are split into words before they are compared with the lists below: words are
// separated by any character other than a letter or a digit, and by a change of case. A
// change of case after an acronym is read in two ways, and the key is a secret when
// either reading makes it one: "APIKey" is "api" and "key", or "apik" and "ey"; "APIkey"
// is "ap" and "ikey", or "api" and "key"; "privateKey" is "private" and "key" in both.
// In the second reading, a lone "s" after an acronym stays with it ("IDs"). Words are
// compared in lower case, without the digits at their end ("key1" is "key").
var (
	// secretWords are words that name a secret wherever they are in the key, such as
	// pw, user_pw, auth_header or token_value.
	secretWords = []string{
		"password", "passwords", "passwd", "passphrase", "passcode", "pwd", "pw", "pass", "secret",
		"secrets", "token", "tokens", "authorization", "auth", "bearer", "cookie", "cookies",
		"session", "sessions", "sessionid", "sid", "csrf", "xsrf", "credential", "credentials",
		"cred", "creds", "jwt", "otp", "totp", "pin", "psk", "pem", "hmac", "private", "seed",
	}
	// secretEndings name a secret at the end of a word, such as in accesstoken or
	// clientsecret.
	secretEndings = []string{
		"token", "tokens", "secret", "secrets", "cookie", "cookies", "bearer", "authorization",
		"csrf", "xsrf", "sessionid", "credentials",
	}
	// secretParts name a secret anywhere in a word, such as in userpassword.
	secretParts = []string{"password", "passwd", "passphrase", "privatekey", "secretkey", "credential"}
	// A word that ends in key or keys names a secret: key, keys, apikey, tsigkey,
	// privkey, s3key, apikeys. keyExceptions are the words ending so that name no secret.
	keyExceptions = []string{
		"dnskey", "cdnskey", "monkey", "donkey", "turkey", "jockey", "hockey", "whiskey", "lackey",
		"hotkey", "turnkey",
	}
	// codeWords make a following word "code" or "codes" a secret, as a separate word
	// (recovery_code) or in the same one (otpcode). "code" alone, and rcode, are not
	// secrets.
	codeWords = []string{
		"recovery", "invite", "invitation", "reset", "verification", "verify", "confirmation",
		"activation", "otp", "mfa", "login", "security", "backup", "access", "pairing",
	}
	// flagWords, as the first word, make the key a flag about a secret, such as
	// has_password, not the secret itself.
	flagWords = []string{"has", "is"}
	// aboutWords, as the last word, make the key a fact about a secret, not the secret
	// itself, such as key_id, key_tag, key_file, key_algorithm, auth_method,
	// token_expires, token_last_used, password_set or private_ip. Two exceptions stay
	// secrets: session_id (and session_ids), since a session ID is the secret, and "set"
	// after a word that ends in key or keys (key_set), since it may be a set of keys.
	aboutWords = []string{
		"id", "ids", "tag", "tags", "name", "names", "count", "changed", "age", "days",
		"file", "files", "algorithm", "type", "kind", "size", "bits", "state", "created", "usage",
		"method", "result", "failed", "ok", "zone", "expires", "expiry", "expired", "scope", "used",
		"set", "version", "ip", "ipv4", "ipv6", "through",
	}
)

// maxSecretKey is the most letters and digits of a key compared with the lists above. A
// longer key is treated as a secret: no real key is that long.
const maxSecretKey = 128

// isSecretKey reports whether key names a secret, in either reading of its words (see
// secretWords).
func isSecretKey(key string) bool {
	for _, acronyms := range [...]bool{true, false} {
		words, ok := keyWords(key, acronyms)
		if !ok || secretByWords(words) {
			return true
		}
	}
	return false
}

// keyWords splits key into words, in lower case. With acronyms, a word ends before an
// upper case letter that starts a word after an acronym ("APIKey" is "api", "key");
// without, a word ends after an acronym of two letters or more followed by a lower case
// letter ("APIkey" is "api", "key"). In both, a word ends before an upper case letter that
// follows a lower case letter or a digit. It reports false when the key has more than
// maxSecretKey letters and digits.
func keyWords(key string, acronyms bool) ([]string, bool) {
	var buf [maxSecretKey]byte
	var words []string
	n, start, upperRun := 0, 0, 0
	end := func() {
		if n > start {
			words = append(words, string(buf[start:n]))
			start = n
		}
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		upper, lower := isUpper(c), isLower(c)
		if !upper && !lower && !isDigit(c) && c < utf8.RuneSelf {
			end()
			upperRun = 0
			continue
		}
		if n > start {
			prev := key[i-1]
			nextLower := i+1 < len(key) && isLower(key[i+1])
			switch {
			case upper && (isLower(prev) || isDigit(prev)):
				end()
			case upper && acronyms && isUpper(prev) && nextLower:
				end()
			case lower && !acronyms && upperRun >= 2 && (c != 's' || nextLower):
				end()
			}
		}
		if upper {
			upperRun++
			c += 'a' - 'A'
		} else {
			upperRun = 0
		}
		if n == len(buf) {
			return nil, false
		}
		buf[n] = c
		n++
	}
	end()
	return words, true
}

// secretByWords reports whether the words of a key name a secret: one of them is a
// secret word, or a code word followed by "code", unless the first word is one of
// flagWords or the last one of aboutWords, with the exceptions of aboutWords.
func secretByWords(words []string) bool {
	secret := false
	for i, w := range words {
		w = trimDigits(w)
		if isSecretWord(w) || i > 0 && isSecretPair(trimDigits(words[i-1]), w) {
			secret = true
			break
		}
	}
	if !secret {
		return false
	}
	last := words[len(words)-1]
	if len(words) >= 2 {
		prev, l := trimDigits(words[len(words)-2]), trimDigits(last)
		if isSecretPair(prev, l) || prev == "session" && (l == "id" || l == "ids") ||
			l == "set" && isKeyWord(prev) {
			return true
		}
	}
	first := words[0]
	if contains(flagWords, first) || contains(flagWords, trimDigits(first)) {
		return false
	}
	return !contains(aboutWords, last) && !contains(aboutWords, trimDigits(last))
}

// isSecretWord reports whether a word, in lower case and without its last digits, names
// a secret.
func isSecretWord(w string) bool {
	if w == "" {
		return false
	}
	if contains(secretWords, w) || isKeyWord(w) || isCodeWord(w) {
		return true
	}
	for _, s := range secretEndings {
		if strings.HasSuffix(w, s) {
			return true
		}
	}
	for _, s := range secretParts {
		if strings.Contains(w, s) {
			return true
		}
	}
	return false
}

// isKeyWord reports whether w ends in key or keys and is not one of keyExceptions.
func isKeyWord(w string) bool {
	if strings.HasSuffix(w, "keys") {
		w = w[:len(w)-1]
	}
	return strings.HasSuffix(w, "key") && !contains(keyExceptions, w)
}

// isCodeWord reports whether w is a code word followed by code or codes, in one word.
func isCodeWord(w string) bool {
	if strings.HasSuffix(w, "codes") {
		w = w[:len(w)-1]
	}
	prefix, ok := strings.CutSuffix(w, "code")
	return ok && contains(codeWords, prefix)
}

// isSecretPair reports whether the word w, after the word prev, names a secret: "code"
// or "codes" after a code word.
func isSecretPair(prev, w string) bool {
	return (w == "code" || w == "codes") && contains(codeWords, prev)
}

func trimDigits(w string) string { return strings.TrimRight(w, "0123456789") }

func isUpper(c byte) bool { return 'A' <= c && c <= 'Z' }

func isLower(c byte) bool { return 'a' <= c && c <= 'z' }

func isDigit(c byte) bool { return '0' <= c && c <= '9' }

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
