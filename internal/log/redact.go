package log

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// redacted replaces the value of a field whose key names a secret.
const redacted = "[redacted]"

// Redaction is by key name: a secret put in a field with an innocent name, such as value,
// header, url or error, is written as it is. It is a safety net; callers must not log
// secrets at all (specs/004). When in doubt, a name is redacted.
//
// Keys are split into words before they are compared with the lists below: words are
// separated by any character that is not a letter or a digit (Unicode), and by a change of
// case. The key is read in three ways, and it is a secret when any reading makes it one:
//
//   - a change of case after an acronym ends the acronym before its last letter: "APIKey"
//     is "api" and "key", and "APIkey" is "ap" and "ikey";
//   - it ends the acronym after its last letter: "APIkey" is "api" and "key";
//   - case is ignored: "pASSWORD" is "password".
//
// In the first two, a word also ends before an upper case letter that follows a lower case
// letter or a digit ("privateKey" is "private" and "key"), and a lone "s" after an acronym
// stays with it ("IDs", "keyIDs"). Words are compared in lower case, without the digits at
// their end ("key1" is "key").
//
// A word made of words of the lists, without a separator, is read as those words:
// "passhash" is "pass" and "hash", "keypath" is "key" and "path" (splitGlued); when two
// splits have the fewest words, the key is read with each ("tokensid" is "tokens" and "id",
// or "token" and "sid"). A word that cannot be split so is compared whole, by its ending and
// by its parts ("clientsecret").
var (
	// secretWords are words that name a secret wherever they are in the key, such as
	// pw, user_pw, auth_header or token_value.
	secretWords = []string{
		"password", "passwords", "passwd", "passphrase", "passcode", "pwd", "pw", "pass", "secret",
		"secrets", "token", "tokens", "authorization", "auth", "bearer", "cookie", "cookies",
		"session", "sessions", "sessionid", "sid", "csrf", "xsrf", "credential", "credentials",
		"cred", "creds", "jwt", "otp", "totp", "pin", "psk", "pem", "hmac", "private", "seed",
		"proof", "proofs",
	}
	// secretEndings name a secret at the end of a word that cannot be split into words of the
	// lists, such as in accesstoken, clientsecret or eabhmac.
	secretEndings = []string{
		"token", "tokens", "secret", "secrets", "cookie", "cookies", "bearer", "authorization",
		"csrf", "xsrf", "sessionid", "credentials", "hmac", "proof", "proofs",
	}
	// secretParts name a secret anywhere in a word that cannot be split into words of the
	// lists, such as in userpassword.
	secretParts = []string{"password", "passwd", "passphrase", "privatekey", "secretkey", "credential"}
	// A word that ends in key or keys names a secret: key, keys, apikey, tsigkey,
	// privkey, s3key, apikeys. keyExceptions are the words ending so that name no secret.
	keyExceptions = []string{
		"dnskey", "cdnskey", "monkey", "donkey", "turkey", "jockey", "hockey", "whiskey", "lackey",
		"hotkey", "turnkey",
	}
	// codeWords make a following word "code" or "codes" a secret (recovery_code,
	// otpcode). "code" alone, and rcode, are not secrets.
	codeWords = []string{
		"recovery", "invite", "invitation", "reset", "verification", "verify", "confirmation",
		"activation", "otp", "mfa", "login", "security", "backup", "access", "pairing",
	}
	// flagWords, as the first word, make the key a flag about a secret, such as
	// has_password, not the secret itself, unless the last word is one of valueWords
	// (has_secret_value, is_token).
	flagWords = []string{"has", "is"}
	// valueWords, as the last word, say that the key holds the value itself, even after
	// one of flagWords.
	valueWords = []string{
		"value", "values", "data", "hash", "hashes", "bytes", "material", "pem", "prefix", "pair",
		"hex", "b64", "base64", "plain", "raw", "token", "tokens",
	}
	// aboutWords, as the last word, make the key a fact about a secret, not the secret
	// itself, such as key_id, key_file, auth_method, token_expires or private_ip.
	// session_id and session_ids stay secrets, since a session ID is the secret, and so
	// does "set" after a word that ends in key or keys (key_set, is_secret_key_set), since it
	// may be a set of keys.
	aboutWords = []string{
		"id", "ids", "tag", "tags", "name", "names", "count", "changed", "age", "days",
		"file", "files", "algorithm", "type", "kind", "size", "bits", "created", "usage",
		"method", "failed", "ok", "zone", "expires", "expiry", "expired", "scope",
		"version", "ip", "ipv4", "ipv6", "through",
	}
	// keyAboutWords are facts about a key only after a word that ends in key or keys
	// (key_state, api_key_state): after other secret words, such as in token_state or
	// session_state, they may hold the secret.
	keyAboutWords = []string{"state"}
	// aboutPairs are a word and a last word that make the key a fact about a secret: the
	// last word is a fact only after that word (password_set, but token_set may be the
	// token itself).
	aboutPairs = []string{"password set", "passwords set", "passwd set", "passphrase set", "last used", "auth result"}
	// visibleNames are whole names that are no secret, though they have a secret word:
	// facts about a key, public keys, names of keys in a map or a store, and facts about
	// tokens, sessions, passwords, cookies and private addresses. Only the whole name is
	// visible, in any form (key_path, keyPath, KEYPATH, key_path1): a word before or after it
	// makes another name, redacted when it has a secret word (master_key_path, key_hash_value,
	// s3_keys).
	visibleNames = []string{
		"key path", "key dir", "key length", "key len", "key alg", "key algo", "key ttl", "key flags",
		"key status", "key role", "key error", "key fingerprint", "key digest", "key hash",
		"public key", "pub key", "public key pem", "dns key",
		"config key", "unknown key", "duplicate key", "missing key", "object key", "s3 key",
		"backup object key", "cache key", "rate limit key",
		"token zones", "token role", "token owner", "token user", "auth user", "auth scheme", "session user",
		"tokens left", "token bucket",
		"secret rotated", "secret rotation", "session timeout", "session ttl", "session start", "session max",
		"session idle", "sessions active", "active sessions", "password policy", "password length",
		"password min length", "password attempts", "recovery codes left", "cookie domain", "cookie path",
		"private network", "private address", "private addr",
	}
	// joinWords only help to split words without a separator: adminpass is admin and
	// pass, ratelimitkey is rate, limit and key.
	joinWords = []string{"admin", "rate", "key", "keys", "code", "codes", "last"}
)

// visibleWords are the words of each of visibleNames.
var visibleWords = func() [][]string {
	out := make([][]string, len(visibleNames))
	for i, name := range visibleNames {
		out[i] = strings.Fields(name)
	}
	return out
}()

// maxSecretKey is the most letters and digits of a key compared with the lists above. A
// longer key is treated as a secret: no real key is that long.
const maxSecretKey = 128

// keyReading is a way of splitting a key into words (see secretWords).
type keyReading uint8

const (
	splitAcronyms keyReading = iota // "APIKey" is "api", "key"
	joinAcronyms                    // "APIkey" is "api", "key"
	ignoreCase                      // "pASSWORD" is "password"
)

// isSecretKey reports whether key names a secret, in any reading of its words.
func isSecretKey(key string) bool {
	for _, r := range [...]keyReading{splitAcronyms, joinAcronyms, ignoreCase} {
		words, ok := keyWords(key, r)
		if !ok {
			return true
		}
		// A glued word may have two splits with the fewest words, such as tokensid, which
		// is tokens and id, or token and sid: the key is read with each.
		long := splitGlued(words, true)
		if secretByWords(long) {
			return true
		}
		if short := splitGlued(words, false); !slices.Equal(short, long) && secretByWords(short) {
			return true
		}
	}
	return false
}

// keyWords splits key into words, in lower case, as the reading r says. It reports false
// when the key has more than maxSecretKey letters and digits.
func keyWords(key string, r keyReading) ([]string, bool) {
	var buf [maxSecretKey * utf8.UTFMax]byte
	var words []string
	n, start, letters, upperRun := 0, 0, 0, 0
	end := func() {
		if n > start {
			words = append(words, string(buf[start:n]))
			start = n
		}
	}
	prev := rune(-1)
	for i := 0; i < len(key); {
		c, size := utf8.DecodeRuneInString(key[i:])
		i += size
		if !unicode.IsLetter(c) && !unicode.IsDigit(c) {
			end()
			upperRun, prev = 0, -1
			continue
		}
		upper, lower := unicode.IsUpper(c), unicode.IsLower(c)
		if n > start && r != ignoreCase {
			nextLower, loneS := nextRunes(key[i:])
			switch {
			case upper && (unicode.IsLower(prev) || unicode.IsDigit(prev)):
				end()
			case upper && r == splitAcronyms && unicode.IsUpper(prev) && nextLower && !loneS:
				end()
			case lower && r == joinAcronyms && upperRun >= 2 && (c != 's' || nextLower):
				end()
			}
		}
		prev = c
		if upper {
			upperRun++
			c = unicode.ToLower(c)
		} else {
			upperRun = 0
		}
		if letters++; letters > maxSecretKey {
			return nil, false
		}
		n += utf8.EncodeRune(buf[n:], c)
	}
	end()
	return words, true
}

// nextRunes describes the rest of a key after a letter: whether its next rune is a lower
// case letter, and whether it is a lone "s", one not followed by a lower case letter,
// which stays with an acronym ("IDs").
func nextRunes(rest string) (nextLower, loneS bool) {
	if rest == "" {
		return false, false
	}
	next, size := utf8.DecodeRuneInString(rest)
	after, _ := utf8.DecodeRuneInString(rest[size:])
	return unicode.IsLower(next), next == 's' && (len(rest) == size || !unicode.IsLower(after))
}

// splitWords holds every word of the lists, to split words without a separator, and the
// lengths of the shortest and the longest.
var splitWords, minSplitWord, maxSplitWord = func() (map[string]bool, int, int) {
	m := map[string]bool{}
	shortest, longest := maxSecretKey, 0
	add := func(w string) {
		m[w] = true
		shortest, longest = min(shortest, len(w)), max(longest, len(w))
	}
	for _, list := range [][]string{
		secretWords, keyExceptions, codeWords, flagWords, valueWords, aboutWords, keyAboutWords, joinWords,
	} {
		for _, w := range list {
			add(w)
		}
	}
	for _, list := range [][]string{aboutPairs, visibleNames} {
		for _, p := range list {
			for _, w := range strings.Fields(p) {
				if strings.Trim(w, "abcdefghijklmnopqrstuvwxyz") == "" {
					add(w)
				}
			}
		}
	}
	return m, shortest, longest
}()

// splitGlued replaces each word that is made of two or more words of the lists, without
// a separator, with those words, in the split with the fewest words and, among those, the
// longest or the shortest first words (splitWord). Digits at the end of a word are left
// out; a word with other digits or letters outside a to z is not split.
func splitGlued(words []string, longFirst bool) []string {
	var out []string
	for i, w := range words {
		parts := splitWord(trimDigits(w), longFirst)
		if parts == nil {
			if out != nil {
				out = append(out, w)
			}
			continue
		}
		if out == nil {
			out = append(make([]string, 0, len(words)+len(parts)), words[:i]...)
		}
		out = append(out, parts...)
	}
	if out == nil {
		return words
	}
	return out
}

// splitWord returns the words of the lists that make w, in the split with the fewest
// words and, among those, the longest first words, or the shortest when longFirst is false;
// or nil when w is itself a word of the lists, or one of keyExceptions with or without a
// final "s" (dnskeys), or cannot be split.
func splitWord(w string, longFirst bool) []string {
	n := len(w)
	if n < 2*minSplitWord || n > maxSecretKey || splitWords[w] || contains(keyExceptions, strings.TrimSuffix(w, "s")) {
		return nil
	}
	for i := range n {
		if !isLower(w[i]) {
			return nil
		}
	}
	// fewest[i] is the fewest words that make w[i:], or -1; longest[i] and shortest[i] end
	// the longest and the shortest first word of the splits with that many words.
	var fewest, longest, shortest [maxSecretKey + 1]int
	for i := n - 1; i >= 0; i-- {
		fewest[i] = -1
		for l := min(maxSplitWord, n-i); l >= minSplitWord; l-- {
			f := fewest[i+l]
			if f < 0 || !splitWords[w[i:i+l]] {
				continue
			}
			switch {
			case fewest[i] < 0 || f+1 < fewest[i]:
				fewest[i], longest[i], shortest[i] = f+1, i+l, i+l
			case f+1 == fewest[i]:
				shortest[i] = i + l
			}
		}
	}
	if fewest[0] < 2 {
		return nil
	}
	next := &longest
	if !longFirst {
		next = &shortest
	}
	parts := make([]string, 0, fewest[0])
	for i := 0; i < n; i = next[i] {
		parts = append(parts, w[i:next[i]])
	}
	return parts
}

// secretByWords reports whether the words of a key name a secret: one of them is a secret
// word, or a code word followed by "code", unless the key is one of visibleNames, a flag or
// a fact about the secret (flagWords, aboutWords).
func secretByWords(words []string) bool {
	secret := false
	for i, w := range words {
		b := trimDigits(w)
		if isSecretWord(b) || i > 0 && isSecretPair(trimDigits(words[i-1]), b) {
			secret = true
			break
		}
	}
	if !secret || isVisibleName(words) {
		return false
	}
	last, lastBase := words[len(words)-1], trimDigits(words[len(words)-1])
	prev := ""
	if len(words) >= 2 {
		prev = trimDigits(words[len(words)-2])
		if isSecretPair(prev, lastBase) || prev == "session" && (lastBase == "id" || lastBase == "ids") ||
			lastBase == "set" && isKeyWord(prev) {
			return true
		}
	}
	if contains(flagWords, trimDigits(words[0])) && !contains(valueWords, lastBase) {
		return false
	}
	return !isAbout(prev, last) && !isAbout(prev, lastBase)
}

// isVisibleName reports whether words, each with or without the digits at its end, are the
// words of one of visibleNames.
func isVisibleName(words []string) bool {
	for _, name := range visibleWords {
		if len(name) != len(words) {
			continue
		}
		same := true
		for i, w := range words {
			if w != name[i] && trimDigits(w) != name[i] {
				same = false
				break
			}
		}
		if same {
			return true
		}
	}
	return false
}

// isAbout reports whether last, the last word of a key, after prev, makes the key a fact
// about a secret.
func isAbout(prev, last string) bool {
	return contains(aboutWords, last) || contains(keyAboutWords, last) && isKeyWord(prev) ||
		contains(aboutPairs, prev+" "+last)
}

// isSecretWord reports whether a word, in lower case and without its last digits, names
// a secret.
func isSecretWord(w string) bool {
	if w == "" {
		return false
	}
	if contains(secretWords, w) || isKeyWord(w) {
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

// isSecretPair reports whether the word w, after the word prev, names a secret: "code"
// or "codes" after a code word.
func isSecretPair(prev, w string) bool {
	return (w == "code" || w == "codes") && contains(codeWords, prev)
}

func trimDigits(w string) string { return strings.TrimRight(w, "0123456789") }

func isLower(c byte) bool { return 'a' <= c && c <= 'z' }

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
