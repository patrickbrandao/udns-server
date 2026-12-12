package log

import (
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

// aboutPairWords are the two words of each of aboutPairs.
var aboutPairWords = func() [][2]string {
	out := make([][2]string, len(aboutPairs))
	for i, pair := range aboutPairs {
		first, last, _ := strings.Cut(pair, " ")
		out[i] = [2]string{first, last}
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

// isSecretKey reports whether key names a secret, in any reading of its words. It reads the
// key once, whatever its length, and allocates nothing: its scratch is on the stack, so that
// Log can decide the keys of a record before it copies their values (fitTexts). It is not
// inlined: its scratch, about 12 KiB, is on the stack only while it runs, not in the frame
// of its callers, which find most keys in a cache (encoder.isSecret, keyVerdicts.secret).
//
//go:noinline
func isSecretKey(key string) bool {
	var s keyScan
	return s.secret(key)
}

// keyScan is the scratch of isSecretKey. The words of a key are spans of low, which holds
// its letters and digits in lower case, so that reading a key makes no string.
type keyScan struct {
	low     [maxSecretKey * utf8.UTFMax]byte
	letters [maxSecretKey]keyLetter
	count   int  // letters and digits of the key, in letters
	upper   bool // some letter of the key is upper case
	// words are the words of a reading; long and short, the words after splitGlued, with the
	// longest or the shortest first words.
	words, long, short wordList
	// fewest, longest and shortest are the table of splitWord.
	fewest, longest, shortest [maxSecretKey + 1]int
}

// keyLetter is a letter or a digit of a key: what it is, whether a separator comes before
// it, and where it ends in low.
type keyLetter struct {
	end                    int
	upper, lower, digit    bool
	lowerS, afterSeparator bool // lowerS: the letter is "s"
}

// span is a word: low[start:end].
type span struct{ start, end int }

// wordList is a list of words, at most one per letter or digit.
type wordList struct {
	words [maxSecretKey]span
	n     int
}

func (l *wordList) add(w span) {
	l.words[l.n] = w
	l.n++
}

// secret is isSecretKey.
func (s *keyScan) secret(key string) bool {
	if !s.scan(key) {
		return true
	}
	for _, r := range [...]keyReading{splitAcronyms, joinAcronyms, ignoreCase} {
		differ := s.readWords(r)
		if s.secretByWords(&s.long) || differ && s.secretByWords(&s.short) {
			return true
		}
		if !s.upper {
			// The readings differ only around upper case letters: without one, they all
			// give the words of the first.
			break
		}
	}
	return false
}

// readWords puts into s.long and s.short the words of the key in the reading r, after
// splitGlued, and reports whether they differ. A glued word may have two splits with the
// fewest words, such as tokensid, which is tokens and id, or token and sid: the key is read
// with each.
func (s *keyScan) readWords(r keyReading) (differ bool) {
	s.keyWords(r)
	s.splitGlued(&s.words, true, &s.long)
	s.splitGlued(&s.words, false, &s.short)
	return !s.sameWords(&s.short, &s.long)
}

// scan reads the letters and digits of key into s, the upper case letters in lower case. Any
// other character is a separator, and invalid UTF-8 too. It reports false when the key has
// more than maxSecretKey letters and digits.
func (s *keyScan) scan(key string) bool {
	s.count, s.upper = 0, false
	n, separator := 0, false
	for i := 0; i < len(key); {
		c, size := rune(key[i]), 1
		if c >= utf8.RuneSelf {
			c, size = utf8.DecodeRuneInString(key[i:])
		}
		i += size
		if !unicode.IsLetter(c) && !unicode.IsDigit(c) {
			separator = true
			continue
		}
		if s.count == maxSecretKey {
			return false
		}
		upper := unicode.IsUpper(c)
		l := &s.letters[s.count]
		*l = keyLetter{
			upper: upper, lower: unicode.IsLower(c), digit: unicode.IsDigit(c),
			lowerS: c == 's', afterSeparator: separator,
		}
		if upper {
			c = unicode.ToLower(c)
			s.upper = true
		}
		n += utf8.EncodeRune(s.low[n:], c)
		l.end = n
		s.count++
		separator = false
	}
	return true
}

// keyWords splits the letters of the key into s.words, as the reading r says.
func (s *keyScan) keyWords(r keyReading) {
	s.words.n = 0
	start, end, upperRun := 0, 0, 0
	for j := range s.count {
		l := &s.letters[j]
		if l.afterSeparator {
			if end > start {
				s.words.add(span{start, end})
				start = end
			}
			upperRun = 0
		}
		if end > start && r != ignoreCase {
			// The letter before this one, with no separator between them.
			prev := &s.letters[j-1]
			nextLower, loneS := s.nextLetters(j)
			split := false
			switch {
			case l.upper && (prev.lower || prev.digit):
				split = true
			case l.upper && r == splitAcronyms && prev.upper && nextLower && !loneS:
				split = true
			case l.lower && r == joinAcronyms && upperRun >= 2 && (!l.lowerS || nextLower):
				split = true
			}
			if split {
				s.words.add(span{start, end})
				start = end
			}
		}
		if l.upper {
			upperRun++
		} else {
			upperRun = 0
		}
		end = l.end
	}
	if end > start {
		s.words.add(span{start, end})
	}
}

// nextLetters describes what follows the j-th letter in the key: whether it is a lower case
// letter, and whether it is a lone "s", one not followed by a lower case letter, which stays
// with an acronym ("IDs"). A separator, or the end of the key, is neither.
func (s *keyScan) nextLetters(j int) (nextLower, loneS bool) {
	if j+1 >= s.count || s.letters[j+1].afterSeparator {
		return false, false
	}
	next := &s.letters[j+1]
	loneS = next.lowerS && (j+2 >= s.count || s.letters[j+2].afterSeparator || !s.letters[j+2].lower)
	return next.lower, loneS
}

// word returns the bytes of w.
func (s *keyScan) word(w span) []byte { return s.low[w.start:w.end] }

// trimDigits returns w without the digits at its end.
func (s *keyScan) trimDigits(w span) span {
	for w.end > w.start && '0' <= s.low[w.end-1] && s.low[w.end-1] <= '9' {
		w.end--
	}
	return w
}

// base returns the bytes of w without the digits at its end.
func (s *keyScan) base(w span) []byte { return s.word(s.trimDigits(w)) }

// splitGlued puts into out the words of in, each word that is made of two or more words of
// the lists, without a separator, replaced with those words, in the split with the fewest
// words and, among those, the longest or the shortest first words (splitWord). Digits at the
// end of a word are left out of its split; a word with other digits or letters outside a to
// z is not split.
func (s *keyScan) splitGlued(in *wordList, longFirst bool, out *wordList) {
	out.n = 0
	for _, w := range in.words[:in.n] {
		if !s.splitWord(s.trimDigits(w), longFirst, out) {
			out.add(w)
		}
	}
}

// splitWord adds to out the words of the lists that make w, in the split with the fewest
// words and, among those, the longest first words, or the shortest when longFirst is false.
// It adds nothing and reports false when w is itself a word of the lists, or one of
// keyExceptions with or without a final "s" (dnskeys), or cannot be split.
func (s *keyScan) splitWord(w span, longFirst bool, out *wordList) bool {
	b := s.word(w)
	n := len(b)
	if n < 2*minSplitWord || n > maxSecretKey || splitWords[string(b)] {
		return false
	}
	if hasWord(keyExceptions, trimS(b)) {
		return false
	}
	for _, c := range b {
		if !isLower(c) {
			return false
		}
	}
	// fewest[i] is the fewest words that make b[i:], or -1; longest[i] and shortest[i] end
	// the longest and the shortest first word of the splits with that many words.
	fewest, longest, shortest := &s.fewest, &s.longest, &s.shortest
	fewest[n] = 0
	for i := n - 1; i >= 0; i-- {
		fewest[i] = -1
		for l := min(maxSplitWord, n-i); l >= minSplitWord; l-- {
			f := fewest[i+l]
			if f < 0 || !splitWords[string(b[i:i+l])] {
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
		return false
	}
	next := longest
	if !longFirst {
		next = shortest
	}
	for i := 0; i < n; i = next[i] {
		out.add(span{w.start + i, w.start + next[i]})
	}
	return true
}

// sameWords reports whether a and b hold the same words.
func (s *keyScan) sameWords(a, b *wordList) bool {
	if a.n != b.n {
		return false
	}
	for i := range a.n {
		if string(s.word(a.words[i])) != string(s.word(b.words[i])) {
			return false
		}
	}
	return true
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

// secretByWords reports whether the words of a key name a secret: one of them is a secret
// word, or a code word followed by "code", unless the key is one of visibleNames, a flag or
// a fact about the secret (flagWords, aboutWords).
func (s *keyScan) secretByWords(l *wordList) bool {
	words := l.words[:l.n]
	secret := false
	for i, w := range words {
		b := s.base(w)
		if isSecretWord(b) || i > 0 && isSecretPair(s.base(words[i-1]), b) {
			secret = true
			break
		}
	}
	if !secret || s.isVisibleName(words) {
		return false
	}
	last, lastBase := s.word(words[len(words)-1]), s.base(words[len(words)-1])
	var prev []byte
	if len(words) >= 2 {
		prev = s.base(words[len(words)-2])
		if isSecretPair(prev, lastBase) || string(prev) == "session" && (string(lastBase) == "id" || string(lastBase) == "ids") ||
			string(lastBase) == "set" && isKeyWord(prev) {
			return true
		}
	}
	if hasWord(flagWords, s.base(words[0])) && !hasWord(valueWords, lastBase) {
		return false
	}
	return !isAbout(prev, last) && !isAbout(prev, lastBase)
}

// isVisibleName reports whether words, each with or without the digits at its end, are the
// words of one of visibleNames.
func (s *keyScan) isVisibleName(words []span) bool {
	for _, name := range visibleWords {
		if len(name) != len(words) {
			continue
		}
		same := true
		for i, w := range words {
			if string(s.word(w)) != name[i] && string(s.base(w)) != name[i] {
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
func isAbout(prev, last []byte) bool {
	if hasWord(aboutWords, last) || hasWord(keyAboutWords, last) && isKeyWord(prev) {
		return true
	}
	for _, pair := range aboutPairWords {
		if string(prev) == pair[0] && string(last) == pair[1] {
			return true
		}
	}
	return false
}

// isSecretWord reports whether a word, in lower case and without its last digits, names
// a secret.
func isSecretWord(w []byte) bool {
	if len(w) == 0 {
		return false
	}
	if hasWord(secretWords, w) || isKeyWord(w) {
		return true
	}
	for _, e := range secretEndings {
		if hasSuffix(w, e) {
			return true
		}
	}
	for _, p := range secretParts {
		if hasPart(w, p) {
			return true
		}
	}
	return false
}

// isKeyWord reports whether w ends in key or keys and is not one of keyExceptions.
func isKeyWord(w []byte) bool {
	if hasSuffix(w, "keys") {
		w = w[:len(w)-1]
	}
	return hasSuffix(w, "key") && !hasWord(keyExceptions, w)
}

// isSecretPair reports whether the word w, after the word prev, names a secret: "code"
// or "codes" after a code word.
func isSecretPair(prev, w []byte) bool {
	return (string(w) == "code" || string(w) == "codes") && hasWord(codeWords, prev)
}

func isLower(c byte) bool { return 'a' <= c && c <= 'z' }

// trimS returns w without one final "s".
func trimS(w []byte) []byte {
	if n := len(w); n > 0 && w[n-1] == 's' {
		return w[:n-1]
	}
	return w
}

// hasWord reports whether w is one of list.
func hasWord(list []string, w []byte) bool {
	for _, x := range list {
		if string(w) == x {
			return true
		}
	}
	return false
}

// hasSuffix reports whether w ends in suffix.
func hasSuffix(w []byte, suffix string) bool {
	return len(w) >= len(suffix) && string(w[len(w)-len(suffix):]) == suffix
}

// hasPart reports whether part is in w.
func hasPart(w []byte, part string) bool {
	for i := 0; i+len(part) <= len(w); i++ {
		if string(w[i:i+len(part)]) == part {
			return true
		}
	}
	return false
}
