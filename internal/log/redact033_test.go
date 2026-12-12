package log

import (
	"slices"
	"strings"
	"testing"
)

// nameForms returns a name of words in the forms a caller may write it: snake, kebab,
// glued, camelCase, PascalCase and upper case, with and without a separator.
func nameForms(words []string) []string {
	title := func(w string) string { return strings.ToUpper(w[:1]) + w[1:] }
	camel, pascal := words[0], title(words[0])
	for _, w := range words[1:] {
		camel += title(w)
		pascal += title(w)
	}
	snake := strings.Join(words, "_")
	return []string{
		snake, strings.Join(words, "-"), strings.Join(words, ""), camel, pascal,
		strings.ToUpper(snake), strings.ToUpper(strings.Join(words, "")),
	}
}

// splitNames returns the words of names written in snake case.
func splitNames(names ...string) [][]string {
	var out [][]string
	for _, n := range names {
		out = append(out, strings.Split(n, "_"))
	}
	return out
}

// TestSecretNamesOfReview033 checks the names of the review of task 033, in every form of
// nameForms. Redacted: names that start with a secret word glued to a word that holds its
// value; last words that may hold the secret after some secret words (token_set, but
// password_set stays a fact); flags whose name ends in a word that holds a value; the proof
// of the group secret (D-0012). Visible: facts about keys, public keys, names of keys that
// are no secret, and facts about tokens, sessions, passwords, cookies and private
// addresses.
func TestSecretNamesOfReview033(t *testing.T) {
	secret := map[string][][]string{
		"secret word first": splitNames("pass_hash", "pw_hash", "pwd_hash", "admin_pass", "key_pem", "key_material",
			"key_data", "key_bytes", "key_value", "secret_value", "token_value", "token_hash", "token_prefix",
			"eab_hmac", "key_pair", "auth_code"),
		"last word that may hold the secret": splitNames("token_set", "secret_set", "session_set", "cookie_set",
			"password_used", "token_used", "key_used", "token_result", "key_result", "secret_result",
			"password_result", "session_state", "token_state", "auth_state"),
		"flag of a value":  splitNames("has_secret_value", "is_token"),
		"proof":            splitNames("proof", "channel_proof"),
		"still redacted":   splitNames("key", "challenge_token", "key_authorization"),
		"code after words": splitNames("pairing_code", "verify_code", "recovery_codes"),
	}
	visible := map[string][][]string{
		"facts about a key": splitNames("key_path", "key_dir", "key_length", "key_len", "key_alg", "key_algo",
			"key_ttl", "key_flags", "key_status", "key_role", "key_error", "key_fingerprint", "key_digest",
			"key_hash", "key_files"),
		"public key": splitNames("public_key", "pubkey", "public_key_pem", "dns_key"),
		"names of keys": splitNames("config_key", "unknown_key", "duplicate_key", "missing_key", "object_key",
			"backup_object_key", "cache_key", "rate_limit_key", "s3_key"),
		"tokens and accounts": splitNames("token_zones", "token_role", "token_owner", "token_user", "auth_user",
			"auth_scheme", "session_user", "tokens_left", "token_bucket"),
		"other facts": splitNames("secret_rotated", "secret_rotation", "session_timeout", "session_ttl",
			"session_start", "session_max", "session_idle", "sessions_active", "active_sessions", "password_policy",
			"password_length", "password_min_length", "password_attempts", "recovery_codes_left", "cookie_domain",
			"cookie_path", "private_network", "private_address", "private_addr"),
		"visible by decision":   splitNames("tsig_mac", "nsec3_salt", "ds_digest", "nonce"),
		"words that end in key": splitNames("turnkey", "lackey"),
	}
	for group, names := range secret {
		for _, words := range names {
			for _, key := range nameForms(words) {
				if !isSecretKey(key) {
					t.Errorf("%s: isSecretKey(%q) = false, want true", group, key)
				}
			}
		}
	}
	// s3key is a secret since the review of task 024 (TestSecretNamesOfReview024): s3_key,
	// with a separator, is the name of an object, but the forms that glue the two words
	// stay redacted.
	glued := map[string]bool{"s3key": true, "s3Key": true, "S3Key": true, "S3KEY": true}
	for group, names := range visible {
		for _, words := range names {
			for _, key := range nameForms(words) {
				if isSecretKey(key) != glued[key] {
					t.Errorf("%s: isSecretKey(%q) = %v, want %v", group, key, !glued[key], glued[key])
				}
			}
		}
	}
	for _, key := range []string{"DNSKey", "dnsKey", "DNSKEY"} {
		if isSecretKey(key) {
			t.Errorf("isSecretKey(%q) = true, want false", key)
		}
	}
}

// TestSecretNamesInAnyCaseAndScript checks that names are compared in any case, also
// alternating, and that only letters and digits, in any script, are part of a word: any
// other character, such as a zero width space, separates words.
func TestSecretNamesInAnyCaseAndScript(t *testing.T) {
	for _, key := range []string{
		"pASSWORD", "PaSsWoRd", "sECRET", "tOKEN", "aPI_kEY",
		"pass\u200bword", "\u200bpassword", "token\u00a0value", "senha\u2028token", "ключ_password",
		"Ünïcode_secret", "ÉTAT_TOKEN", "étatToken", "has1_secret_value", "pass\xffword", "is_secret_key_set",
	} {
		if !isSecretKey(key) {
			t.Errorf("isSecretKey(%q) = false, want true", key)
		}
	}
	for _, key := range []string{
		// The digits of a flag word or of the last word are left out, as in any word.
		"has1_password", "key_id2", "is2_secret",
		// A lone "s" after an acronym stays with it.
		"keyIDs", "tokenIDs",
		// Letters of other scripts are part of the word.
		"tokén", "passé", "keyé",
	} {
		if isSecretKey(key) {
			t.Errorf("isSecretKey(%q) = true, want false", key)
		}
	}
}

// splitWordOf returns the words of the lists that make w, as splitWord splits it, or nil.
func splitWordOf(w string, longFirst bool) []string {
	var s keyScan
	n := copy(s.low[:], w)
	var out wordList
	if !s.splitWord(span{0, n}, longFirst, &out) {
		return nil
	}
	parts := make([]string, out.n)
	for i, p := range out.words[:out.n] {
		parts[i] = string(s.word(p))
	}
	return parts
}

// TestGluedWordsWithTwoSplits checks the split of a glued word: the fewest words, and among
// splits with as many words, the longest first words or the shortest. A key is read with
// both: tokensid is tokens and id, a fact, or token and sid, a secret, and is redacted.
func TestGluedWordsWithTwoSplits(t *testing.T) {
	for _, c := range []struct {
		word        string
		long, short []string
	}{
		{"tokensid", []string{"tokens", "id"}, []string{"token", "sid"}},
		{"sessionsid", []string{"sessions", "id"}, []string{"session", "sid"}},
		{"passhash", []string{"pass", "hash"}, []string{"pass", "hash"}},
		{"recoverycodesleft", []string{"recovery", "codes", "left"}, []string{"recovery", "codes", "left"}},
	} {
		if got := splitWordOf(c.word, true); !slices.Equal(got, c.long) {
			t.Errorf("splitWord(%q, longest first) = %q, want %q", c.word, got, c.long)
		}
		if got := splitWordOf(c.word, false); !slices.Equal(got, c.short) {
			t.Errorf("splitWord(%q, shortest first) = %q, want %q", c.word, got, c.short)
		}
	}
	for _, w := range []string{"password", "dnskeys", "monkeys", "a", "pass1hash", "zzzz"} {
		if got := splitWordOf(w, true); got != nil {
			t.Errorf("splitWord(%q) = %q, want nil", w, got)
		}
	}
	for _, key := range []string{"tokensid", "sessionsid", "keysid", "secretsid", "credsid", "TOKENSID"} {
		if !isSecretKey(key) {
			t.Errorf("isSecretKey(%q) = false, want true", key)
		}
	}
	for _, key := range []string{"tokens_id", "keys_id", "zones_id", "token_id"} {
		if isSecretKey(key) {
			t.Errorf("isSecretKey(%q) = true, want false", key)
		}
	}
}

// TestSecretNamesOfReview042 checks the names of the review of task 042, in every form of
// nameForms: the visible names are whole names, so a word before or after one makes a name
// that is redacted when it has a secret word. Redacted: hashes and fingerprints of secret
// keys, starts and rests of secrets, facts about secrets that are not visible names, names
// of keys in a map that are not visible names, plurals, and proofs.
func TestSecretNamesOfReview042(t *testing.T) {
	secret := splitNames(
		// Hashes and fingerprints of secret keys, and starts and rests of secrets.
		"api_key_hash", "secret_key_hash", "private_key_hash", "private_key_digest", "master_key_hash",
		"backup_key_hash", "tsig_key_hash", "api_key_fingerprint", "keys_hash", "key_hash_value", "token_start",
		"secret_start", "password_start", "api_key_start", "key_start", "cookie_start", "jwt_start", "otp_start",
		"seed_start", "token_left", "password_left", "api_key_left",
		// Facts about secrets that are not visible names.
		"password_error", "token_path", "secret_user", "master_key_path", "udns_admin_password_path",
		"udns_master_key_path", "session_id_length", "group_secret_status", "group_secret_rotated",
		"admin_password_path", "old_password_length", "key_owner", "key_user", "api_key_path", "password_min",
		"password_max", "token_value_length", "recovery_code_length", "udns_key_path", "x_key_path", "http_key_path",
		"key_path_secret", "token_role_value",
		// Names of keys in a map that are not visible names, and plurals.
		"the_config_key", "api_config_key", "encryption_object_key", "s3_object_key", "config_keys", "s3_keys",
		"public_keys", "pub_keys", "public_keys_pem", "pubkey_pem", "dnskey_pem", "rate_limit_keys",
		// Proofs.
		"proofs", "proof_value", "group_proof", "waterproof",
	)
	// The forms with a separator or a change of case: a glued word with a word that is not in
	// the lists, such as apikeyhash or masterkeypath, is compared whole, as before task 042.
	for _, words := range secret {
		for i, key := range nameForms(words) {
			if glued := i == 2 || i == 6; (!glued || len(words) == 1) && !isSecretKey(key) {
				t.Errorf("isSecretKey(%q) = false, want true", key)
			}
		}
	}
	// Glued forms of names visible with separators, read as those names since a glued word
	// is split (task 042): has_password, is_secret, password_changed, password_set,
	// private_key_file, private_key_id and has_key.
	for _, key := range []string{"haspassword", "issecret", "passwordchanged", "passwordset", "privatekeyfile", "privatekeyid", "haskey"} {
		if isSecretKey(key) {
			t.Errorf("isSecretKey(%q) = true, want false", key)
		}
	}
}
