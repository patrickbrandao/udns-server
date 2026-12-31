package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v4"
)

// rawZoneCertProfile stores the parsed YAML values of one zone_certificates.profiles.<name>
// mapping before apply and validation.
type rawZoneCertProfile struct {
	where                string
	fields               map[string]value
	hasDelegationCheck   bool
	delegationCheckWhere string
	delegationFields     map[string]value
}

// validZoneCertProfileName reports whether s is a valid profile slug:
// lowercase letters, digits, hyphens and underscores, 1 to 63 bytes,
// starting and ending with a lowercase letter or digit.
func validZoneCertProfileName(s string) bool {
	if len(s) == 0 || len(s) > 63 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		alnum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if !alnum && ((c != '-' && c != '_') || i == 0 || i == len(s)-1) {
			return false
		}
	}
	return true
}

func checkZoneCertProfileName(s string) (string, error) {
	if !validZoneCertProfileName(s) {
		return "", errors.New("invalid profile name; use 1 to 63 lowercase letters, digits, hyphens and underscores, starting and ending with a letter or digit")
	}
	return s, nil
}

func checkDelegationCheckMode(s string) (string, error) {
	switch m := strings.ToLower(s); m {
	case DelegationCheckIterative, DelegationCheckResolvers, DelegationCheckDisabled:
		return m, nil
	}
	return "", errors.New("unknown delegation_check.mode; use iterative, resolvers or disabled")
}

func checkChallengeType(s string) (string, error) {
	switch t := strings.ToLower(s); t {
	case ACMEChallengeDNS01, ACMEChallengeDNSAccount01, ACMEChallengeDNSPersist01:
		return t, nil
	}
	return "", errors.New("unknown challenge_type; use dns-01, dns-account-01 or dns-persist-01")
}

var validAccountKeyAlgorithms = map[string]string{
	"auto":       "auto",
	"ml-dsa-44":  "ml-dsa-44",
	"ml-dsa-65":  "ml-dsa-65",
	"ml-dsa-87":  "ml-dsa-87",
	"ecdsa-p384": "ecdsa-p384",
	"ecdsa-p256": "ecdsa-p256",
	"rsa":        "rsa-4096",
	"rsa-2048":   "rsa-2048",
	"rsa-3072":   "rsa-3072",
	"rsa-4096":   "rsa-4096",
	"ed25519":    "ed25519",
}

func checkAccountKeyAlgorithm(s string) (string, error) {
	if canon, ok := validAccountKeyAlgorithms[strings.ToLower(s)]; ok {
		return canon, nil
	}
	return "", errors.New("unknown account_key_algorithm; use auto, ml-dsa-44, ml-dsa-65, ml-dsa-87, ecdsa-p384, ecdsa-p256, rsa-2048, rsa-3072, rsa-4096 or ed25519")
}

var validLeafSigningAlgorithms = map[string]string{
	"auto":       "auto",
	"rsa":        "rsa-4096",
	"rsa-2048":   "rsa-2048",
	"rsa-3072":   "rsa-3072",
	"rsa-4096":   "rsa-4096",
	"rsa-8192":   "rsa-8192",
	"rsa-16384":  "rsa-16384",
	"ecdsa-p224": "ecdsa-p224",
	"ecdsa-p256": "ecdsa-p256",
	"ecdsa-p384": "ecdsa-p384",
	"ecdsa-p521": "ecdsa-p521",
	"ed25519":    "ed25519",
	"ed448":      "ed448",
	"ml-dsa-44":  "ml-dsa-44",
	"ml-dsa-65":  "ml-dsa-65",
	"ml-dsa-87":  "ml-dsa-87",
	// 12 Pure SLH-DSA variants (RFC 9909).
	"slh-dsa-sha2-128s":  "slh-dsa-sha2-128s",
	"slh-dsa-sha2-128f":  "slh-dsa-sha2-128f",
	"slh-dsa-sha2-192s":  "slh-dsa-sha2-192s",
	"slh-dsa-sha2-192f":  "slh-dsa-sha2-192f",
	"slh-dsa-sha2-256s":  "slh-dsa-sha2-256s",
	"slh-dsa-sha2-256f":  "slh-dsa-sha2-256f",
	"slh-dsa-shake-128s": "slh-dsa-shake-128s",
	"slh-dsa-shake-128f": "slh-dsa-shake-128f",
	"slh-dsa-shake-192s": "slh-dsa-shake-192s",
	"slh-dsa-shake-192f": "slh-dsa-shake-192f",
	"slh-dsa-shake-256s": "slh-dsa-shake-256s",
	"slh-dsa-shake-256f": "slh-dsa-shake-256f",
	// 18 Composite ML-DSA combinations (RFC 10073).
	"mldsa44-rsa2048-pss-sha256":           "mldsa44-rsa2048-pss-sha256",
	"mldsa44-rsa2048-pkcs15-sha256":        "mldsa44-rsa2048-pkcs15-sha256",
	"mldsa44-ed25519-sha512":               "mldsa44-ed25519-sha512",
	"mldsa44-ecdsa-p256-sha256":            "mldsa44-ecdsa-p256-sha256",
	"mldsa65-rsa3072-pss-sha512":           "mldsa65-rsa3072-pss-sha512",
	"mldsa65-rsa3072-pkcs15-sha512":        "mldsa65-rsa3072-pkcs15-sha512",
	"mldsa65-rsa4096-pss-sha512":           "mldsa65-rsa4096-pss-sha512",
	"mldsa65-rsa4096-pkcs15-sha512":        "mldsa65-rsa4096-pkcs15-sha512",
	"mldsa65-ecdsa-p256-sha512":            "mldsa65-ecdsa-p256-sha512",
	"mldsa65-ecdsa-p384-sha512":            "mldsa65-ecdsa-p384-sha512",
	"mldsa65-ecdsa-brainpoolp256r1-sha512": "mldsa65-ecdsa-brainpoolp256r1-sha512",
	"mldsa65-ed25519-sha512":               "mldsa65-ed25519-sha512",
	"mldsa87-ecdsa-p384-sha512":            "mldsa87-ecdsa-p384-sha512",
	"mldsa87-ecdsa-brainpoolp384r1-sha512": "mldsa87-ecdsa-brainpoolp384r1-sha512",
	"mldsa87-ed448-shake256":               "mldsa87-ed448-shake256",
	"mldsa87-rsa3072-pss-sha512":           "mldsa87-rsa3072-pss-sha512",
	"mldsa87-rsa4096-pss-sha512":           "mldsa87-rsa4096-pss-sha512",
	"mldsa87-ecdsa-p521-sha512":            "mldsa87-ecdsa-p521-sha512",
}

func checkZoneCertLeafAlgorithm(s string) (string, error) {
	if canon, ok := validLeafSigningAlgorithms[strings.ToLower(s)]; ok {
		return canon, nil
	}
	return "", errors.New("unknown key algorithm; use auto or a supported signing algorithm such as ecdsa-p384, rsa-4096, ml-dsa-65, slh-dsa-* or composite mldsa*")
}

// parseACMEProfileURL validates a zone certificate ACME directory URL.
// Per specs/025 §5, ACME profile directory URLs must use https://, have a non-empty host,
// contain no credentials or fragment, and may preserve query strings (such as
// ?chain_attributes=ecc or ?action=enroll). Errors never repeat the URL.
func parseACMEProfileURL(s string) (string, error) {
	const use = "; use an absolute https:// URL, such as https://acme-v02.api.letsencrypt.org/directory"
	u, err := url.Parse(s)
	switch {
	case err != nil:
		return "", errors.New("invalid URL: it does not parse" + use)
	case !strings.EqualFold(u.Scheme, "https"):
		return "", errors.New("ACME profile directory URL must use https://" + use)
	case u.Hostname() == "":
		return "", errors.New("invalid URL: the host is missing" + use)
	}
	if u.User != nil {
		return "", errURLCredentials
	}
	if strings.ContainsRune(s, '#') {
		return "", errors.New("the URL must not contain a fragment (the part after \"#\")")
	}
	return s, nil
}

func checkNoSpacesOrControl(s, what string) error {
	for _, r := range s {
		if r <= ' ' || r == 0x7f {
			return fmt.Errorf("%s contains spaces or control characters", what)
		}
	}
	return nil
}

// checkEABHMACKey validates that s is a non-empty base64url-encoded EAB HMAC key
// (accepting unpadded or properly padded base64url). Errors never echo s (D-0053).
func checkEABHMACKey(s string) error {
	if err := checkNoSpacesOrControl(s, "the EAB HMAC key"); err != nil {
		return err
	}
	var (
		raw []byte
		err error
	)
	if strings.ContainsRune(s, '=') {
		raw, err = base64.URLEncoding.Strict().DecodeString(s)
	} else {
		raw, err = base64.RawURLEncoding.Strict().DecodeString(s)
	}
	clear(raw)
	if err != nil || len(raw) == 0 {
		return errors.New("the EAB HMAC key must be valid base64url")
	}
	return nil
}

func checkCAAIdentities(items []string) ([]string, error) {
	out := make([]string, 0, len(items))
	for _, s := range items {
		d := strings.ToLower(strings.TrimSuffix(s, "."))
		if !validHostname(d) {
			return nil, &itemError{index: len(out), err: errors.New("invalid CAA identity domain; use a domain name such as letsencrypt.org")}
		}
		if first := slices.Index(out, d); first >= 0 {
			return nil, &itemError{index: len(out), err: fmt.Errorf("the CAA identity repeats item %d", first+1)}
		}
		out = append(out, d)
	}
	return out, nil
}

// walkZoneCertProfiles parses the YAML mapping under zone_certificates.profiles.
func (l *loader) walkZoneCertProfiles(path string, n *yaml.Node) {
	const section = "zone_certificates.profiles"
	if bareTag(n) {
		l.problem(position(path, n), section, "%s", errTagMismatch)
		return
	}
	if n.Kind != yaml.MappingNode {
		if nullWithValue(n) {
			l.problem(position(path, n), section, "%s", errNullWithValue)
			return
		}
		l.problem(position(path, n), section, "must be a mapping of profile names")
		return
	}
	if l.zoneCertProfiles == nil {
		l.zoneCertProfiles = map[string]*rawZoneCertProfile{}
	}
	seen := map[string]*yaml.Node{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if k.Kind != yaml.ScalarNode || (k.Style&yaml.TaggedStyle != 0 && k.Tag != "!!str") || bareTag(k) {
			l.problem(position(path, k), section, "profile names must be plain names")
			continue
		}
		name := k.Value
		if !validZoneCertProfileName(name) {
			// Never repeat the invalid name, which may hold a misplaced secret (D-0053).
			l.problem(position(path, k), section, "invalid profile name; use 1 to 63 lowercase letters, digits, hyphens and underscores, starting and ending with a letter or digit")
			continue
		}
		profileKey := section + "." + name
		if prev, ok := seen[name]; ok {
			l.problem(position(path, k), profileKey, "defined twice; the first is at line %d", prev.Line)
			continue
		}
		seen[name] = k
		if !l.checkTag(path, section, v, "!!map", "!!null") {
			continue
		}
		if v.Kind == yaml.ScalarNode && v.Tag == "!!null" && !nullWithValue(v) {
			l.zoneCertProfiles[name] = &rawZoneCertProfile{
				where:            position(path, k),
				fields:           map[string]value{},
				delegationFields: map[string]value{},
			}
			continue
		}
		if v.Kind != yaml.MappingNode {
			if nullWithValue(v) {
				l.problem(position(path, v), section, "%s", errNullWithValue)
			} else {
				l.problem(position(path, v), section, "each profile entry must be a mapping of keys")
			}
			continue
		}
		raw := &rawZoneCertProfile{
			where:            position(path, k),
			fields:           map[string]value{},
			delegationFields: map[string]value{},
		}
		l.zoneCertProfiles[name] = raw
		l.walkZoneCertProfile(path, profileKey, raw, v)
	}
}

type profileFieldSpec struct {
	secret bool
	list   bool
	tag    string
}

var zoneCertProfileFieldSpecs = map[string]profileFieldSpec{
	"directory":                {},
	"email":                    {},
	"accept_terms":             {tag: "!!bool"},
	"eab_kid":                  {},
	"eab_hmac_key":             {secret: true},
	"ca_bundle_file":           {},
	"acme_profile":             {},
	"preferred_chain":          {},
	"challenge_type":           {},
	"caa_identities":           {list: true},
	"account_key_algorithm":    {},
	"default_key_algorithm":    {},
	"auto_rotate_on_ca_reject": {tag: "!!bool"},
	"ari_enabled":              {tag: "!!bool"},
	"pqc_leaf_supported":       {tag: "!!bool"},
}

var zoneCertDelegationFieldSpecs = map[string]profileFieldSpec{
	"mode":            {},
	"resolvers":       {list: true},
	"root_hints_file": {},
	"timeout":         {},
}

func (l *loader) walkZoneCertProfile(path, profileKey string, raw *rawZoneCertProfile, n *yaml.Node) {
	if bareTag(n) {
		l.problem(position(path, n), profileKey, "%s", errTagMismatch)
		return
	}
	if n.Kind != yaml.MappingNode {
		if nullWithValue(n) {
			l.problem(position(path, n), profileKey, "%s", errNullWithValue)
			return
		}
		l.problem(position(path, n), profileKey, "must be a mapping of keys")
		return
	}
	seen := map[string]*yaml.Node{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if k.Kind != yaml.ScalarNode || (k.Style&yaml.TaggedStyle != 0 && k.Tag != "!!str") || bareTag(k) {
			l.problem(position(path, k), profileKey, "keys must be plain names")
			continue
		}
		sub := k.Value
		fullKey := profileKey + "." + sub
		if sub == "delegation_check" {
			if prev, ok := seen[sub]; ok {
				l.problem(position(path, k), fullKey, "defined twice; the first is at line %d", prev.Line)
				continue
			}
			seen[sub] = k
			if !l.checkTag(path, fullKey, v, "!!map", "!!null") {
				continue
			}
			if v.Kind == yaml.ScalarNode && v.Tag == "!!null" && !nullWithValue(v) {
				continue
			}
			raw.hasDelegationCheck = true
			raw.delegationCheckWhere = position(path, k)
			l.walkZoneCertDelegation(path, fullKey, raw, v)
			continue
		}

		canonical := sub
		isFileForm := false
		if sub == "eab_hmac_key"+fileSuffix {
			canonical = "eab_hmac_key"
			isFileForm = true
		}
		spec, ok := zoneCertProfileFieldSpecs[canonical]
		if !ok {
			l.unknownKey(position(path, k), profileKey, strings.Contains(sub, "."))
			continue
		}
		if prev, dup := seen[sub]; dup {
			l.problem(position(path, k), fullKey, "defined twice; the first is at line %d", prev.Line)
			continue
		}
		seen[sub] = k
		l.readProfileFieldValue(path, fullKey, profileKey+"."+canonical, canonical, isFileForm, spec, k, v, raw.fields)
	}
}

func (l *loader) walkZoneCertDelegation(path, delKey string, raw *rawZoneCertProfile, n *yaml.Node) {
	if bareTag(n) {
		l.problem(position(path, n), delKey, "%s", errTagMismatch)
		return
	}
	if n.Kind != yaml.MappingNode {
		if nullWithValue(n) {
			l.problem(position(path, n), delKey, "%s", errNullWithValue)
			return
		}
		l.problem(position(path, n), delKey, "must be a mapping of keys")
		return
	}
	seen := map[string]*yaml.Node{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if k.Kind != yaml.ScalarNode || (k.Style&yaml.TaggedStyle != 0 && k.Tag != "!!str") || bareTag(k) {
			l.problem(position(path, k), delKey, "keys must be plain names")
			continue
		}
		sub := k.Value
		fullKey := delKey + "." + sub
		spec, ok := zoneCertDelegationFieldSpecs[sub]
		if !ok {
			l.unknownKey(position(path, k), delKey, strings.Contains(sub, "."))
			continue
		}
		if prev, dup := seen[sub]; dup {
			l.problem(position(path, k), fullKey, "defined twice; the first is at line %d", prev.Line)
			continue
		}
		seen[sub] = k
		l.readProfileFieldValue(path, fullKey, fullKey, sub, false, spec, k, v, raw.delegationFields)
	}
}

func (l *loader) readProfileFieldValue(
	path, fullKey, canonicalFullKey, canonical string,
	isFileForm bool,
	spec profileFieldSpec,
	k, v *yaml.Node,
	dst map[string]value,
) {
	where := position(path, k)
	if v.Kind == yaml.AliasNode || v.Anchor != "" {
		l.problem(where, fullKey, "anchors and aliases are not supported")
		return
	}
	if prev, ok := dst[canonical]; ok {
		l.problem(where, canonicalFullKey, "the secret is defined twice, as %s and as %s; use only one (the other is at %s)",
			canonicalFullKey, canonicalFullKey+fileSuffix, prev.where)
		return
	}

	val := value{where: where}
	switch {
	case spec.list && !isFileForm && v.Kind == yaml.SequenceNode:
		if !l.checkTag(path, fullKey, v, "!!seq") {
			return
		}
		val.items = []string{}
		for _, item := range v.Content {
			if item.Kind != yaml.ScalarNode || item.Anchor != "" {
				l.problem(position(path, item), fullKey, "list items must be single values")
				return
			}
			if !l.oneLine(path, fullKey, v, item) || !l.checkTag(path, fullKey, item, "!!str") {
				return
			}
			val.items = append(val.items, item.Value)
			val.itemWhere = append(val.itemWhere, position(path, item))
		}
	case v.Kind == yaml.ScalarNode:
		if !l.oneLine(path, fullKey, k, v) {
			return
		}
		allowed := []string{"!!str", "!!null"}
		if !isFileForm && spec.tag != "" {
			allowed = append(allowed, spec.tag)
		}
		if !l.checkTag(path, fullKey, v, allowed...) {
			return
		}
		if nullWithValue(v) {
			l.problem(position(path, v), fullKey, "%s", errNullWithValue)
			return
		}
		if v.Tag != "!!null" {
			val.text = v.Value
		}
		if spec.list {
			val.items = splitList(val.text)
		}
	default:
		l.problem(where, fullKey, "expected a single value, not a list or a mapping")
		return
	}

	if spec.secret {
		if isFileForm {
			if val.text == "" {
				return
			}
			p := val.text
			if !filepath.IsAbs(p) {
				p = filepath.Join(filepath.Dir(path), p)
			}
			val.secretFile = p
			val.fileForm = fullKey
		} else if val.text != "" {
			l.fileHasSecret = true
		}
	}
	dst[canonical] = val
}

func (l *loader) applyZoneCertProfiles() {
	profiles := make(map[string]ZoneCertProfileConfig, len(l.zoneCertProfiles)+1)
	names := make([]string, 0, len(l.zoneCertProfiles))
	for name := range l.zoneCertProfiles {
		names = append(names, name)
	}
	slices.Sort(names)
	l.cfg.explicitProfiles = names

	for _, name := range names {
		raw := l.zoneCertProfiles[name]
		prefix := "zone_certificates.profiles." + name
		var p ZoneCertProfileConfig
		caaExplicit := false

		for _, fieldName := range []string{
			"directory", "email", "accept_terms", "eab_kid", "eab_hmac_key",
			"ca_bundle_file", "acme_profile", "preferred_chain", "challenge_type",
			"caa_identities", "account_key_algorithm", "default_key_algorithm",
			"auto_rotate_on_ca_reject", "ari_enabled", "pqc_leaf_supported",
		} {
			v, ok := raw.fields[fieldName]
			if !ok {
				continue
			}
			fullKey := prefix + "." + fieldName
			spec := zoneCertProfileFieldSpecs[fieldName]
			if !spec.secret {
				if where, bad := unsafeValue(v); bad {
					l.problem(where, fullKey, "%s", errUnsafeText)
					continue
				}
			}
			if v.secretFile != "" {
				given := v.text
				if given == "" {
					given = v.secretFile
				}
				if unsafeText(given) {
					l.problem(v.where, fullKey, "the path of the secret file named by %s %s", v.fileForm, errUnsafePath)
					continue
				}
				text, err := l.readSecretFile(v.secretFile, v.fileForm)
				if err != nil {
					l.problem(v.where, fullKey, "%v", err)
					continue
				}
				v.text = text
			}

			var err error
			switch fieldName {
			case "directory":
				if v.text != "" {
					p.Directory, err = parseACMEProfileURL(v.text)
				}
			case "email":
				if v.text != "" {
					p.Email, err = parseEmail(v.text)
				}
			case "accept_terms":
				p.AcceptTerms, err = parseBool(v.text)
			case "eab_kid":
				if v.text != "" {
					if err = checkNoSpacesOrControl(v.text, "eab_kid"); err == nil {
						p.EABKID = v.text
					}
				}
			case "eab_hmac_key":
				if v.text != "" {
					if err = checkEABHMACKey(v.text); err == nil {
						p.EABHMACKey = NewSecret(v.text)
					}
				}
			case "ca_bundle_file":
				if v.text != "" {
					p.CABundleFile, err = cleanPath(v.text)
				}
			case "acme_profile":
				if v.text != "" {
					if len(v.text) > 128 {
						err = errors.New("acme_profile must be at most 128 bytes")
					} else if err = checkNoSpacesOrControl(v.text, "acme_profile"); err == nil {
						p.ACMEProfile = v.text
					}
				}
			case "preferred_chain":
				if v.text != "" {
					if len(v.text) > 256 {
						err = errors.New("preferred_chain must be at most 256 bytes")
					} else {
						p.PreferredChain = v.text
					}
				}
			case "challenge_type":
				if v.text != "" {
					p.ChallengeType, err = checkChallengeType(v.text)
				}
			case "caa_identities":
				caaExplicit = true
				p.CAAIdentities, err = checkCAAIdentities(v.items)
			case "account_key_algorithm":
				if v.text != "" {
					p.AccountKeyAlgorithm, err = checkAccountKeyAlgorithm(v.text)
				}
			case "default_key_algorithm":
				if v.text != "" {
					p.DefaultKeyAlgorithm, err = checkZoneCertLeafAlgorithm(v.text)
				}
			case "auto_rotate_on_ca_reject":
				var b bool
				if b, err = parseBool(v.text); err == nil {
					p.AutoRotateOnCAReject = &b
				}
			case "ari_enabled":
				var b bool
				if b, err = parseBool(v.text); err == nil {
					p.ARIEnabled = &b
				}
			case "pqc_leaf_supported":
				p.PQCLeafSupported, err = parseBool(v.text)
			}
			if err != nil {
				where := v.where
				var ie *itemError
				if errors.As(err, &ie) && ie.index < len(v.itemWhere) {
					where = v.itemWhere[ie.index]
				}
				l.problem(where, fullKey, "%v", err)
				continue
			}
			l.cfg.sources[fullKey] = "file " + v.where
		}

		if raw.hasDelegationCheck {
			dc := &DelegationCheckConfig{}
			delPrefix := prefix + ".delegation_check"
			for _, fieldName := range []string{"mode", "resolvers", "root_hints_file", "timeout"} {
				v, ok := raw.delegationFields[fieldName]
				if !ok {
					continue
				}
				fullKey := delPrefix + "." + fieldName
				if where, bad := unsafeValue(v); bad {
					l.problem(where, fullKey, "%s", errUnsafeText)
					continue
				}
				var err error
				switch fieldName {
				case "mode":
					if v.text != "" {
						dc.Mode, err = checkDelegationCheckMode(v.text)
					}
				case "resolvers":
					dc.Resolvers, _, err = checkRemotes(v.items)
				case "root_hints_file":
					if v.text != "" {
						dc.RootHintsFile, err = cleanPath(v.text)
					}
				case "timeout":
					if v.text != "" {
						dc.Timeout, err = parseDurationRange(v.text, MinDelegationCheckTimeout, MaxDelegationCheckTimeout)
					}
				}
				if err != nil {
					where := v.where
					var ie *itemError
					if errors.As(err, &ie) && ie.index < len(v.itemWhere) {
						where = v.itemWhere[ie.index]
					}
					l.problem(where, fullKey, "%v", err)
					continue
				}
				l.cfg.sources[fullKey] = "file " + v.where
			}
			p.DelegationCheck = dc
		}

		// Fill defaults for omitted profile fields (specs/025 §5).
		if name == DefaultZoneCertProfile {
			if p.Directory == "" {
				p.Directory = DefaultZoneCertDirectory
			}
			if !caaExplicit && len(p.CAAIdentities) == 0 {
				p.CAAIdentities = []string{"letsencrypt.org"}
			}
		}
		if p.ChallengeType == "" {
			p.ChallengeType = ACMEChallengeDNS01
		}
		if p.AccountKeyAlgorithm == "" {
			p.AccountKeyAlgorithm = "auto"
		}
		if p.AutoRotateOnCAReject == nil {
			b := true
			p.AutoRotateOnCAReject = &b
		}
		if p.ARIEnabled == nil {
			b := true
			p.ARIEnabled = &b
		}
		profiles[name] = p
	}

	// Pre-populate the default letsencrypt profile when not overridden (specs/025 §5).
	if _, ok := profiles[DefaultZoneCertProfile]; !ok {
		autoRotate := true
		ariEnabled := true
		profiles[DefaultZoneCertProfile] = ZoneCertProfileConfig{
			Directory:            DefaultZoneCertDirectory,
			ChallengeType:        ACMEChallengeDNS01,
			CAAIdentities:        []string{"letsencrypt.org"},
			AccountKeyAlgorithm:  "auto",
			AutoRotateOnCAReject: &autoRotate,
			ARIEnabled:           &ariEnabled,
		}
	}
	l.cfg.ZoneCertificates.Profiles = profiles
}

func (l *loader) validateZoneCertificates() {
	zc := l.cfg.ZoneCertificates

	// Global delegation_check cross-field validation.
	if zc.DelegationCheck.Mode == DelegationCheckResolvers && len(zc.DelegationCheck.Resolvers) == 0 {
		l.combination("delegation_check.resolvers must not be empty when delegation_check.mode is \"resolvers\"",
			[]string{"zone_certificates.delegation_check.mode", "zone_certificates.delegation_check.resolvers"})
	}

	// Per-profile validation (sorted order for deterministic errors).
	names := make([]string, 0, len(zc.Profiles))
	for name := range zc.Profiles {
		names = append(names, name)
	}
	slices.Sort(names)

	for _, name := range names {
		p := zc.Profiles[name]
		prefix := "zone_certificates.profiles." + name
		isExplicit := slices.Contains(l.cfg.explicitProfiles, name)

		if p.Directory == "" {
			where := l.where(prefix + ".directory")
			if raw, ok := l.zoneCertProfiles[name]; ok && where == "" {
				where = raw.where
			}
			l.problem(where, prefix+".directory", "is required; set an https:// ACME directory URL")
		} else if _, err := parseACMEProfileURL(p.Directory); err != nil {
			l.problem(l.where(prefix+".directory"), prefix+".directory", "%v", err)
		}

		if (p.EABKID != "") != p.EABHMACKey.IsSet() {
			l.combination("set both eab_kid and eab_hmac_key, or neither",
				[]string{prefix + ".eab_kid", prefix + ".eab_hmac_key"})
		}

		if p.DelegationCheck != nil && p.DelegationCheck.Mode == DelegationCheckResolvers && len(p.DelegationCheck.Resolvers) == 0 {
			l.combination("delegation_check.resolvers must not be empty when delegation_check.mode is \"resolvers\"",
				[]string{prefix + ".delegation_check.mode", prefix + ".delegation_check.resolvers"})
		}

		if zc.Enabled && (isExplicit || name == zc.DefaultProfile) && !p.AcceptTerms {
			keys := []string{"zone_certificates.enabled", prefix + ".accept_terms"}
			l.combination("ACME profile requires accepting the terms of service of the issuer; set accept_terms to true after reading them", keys)
		}
	}

	if zc.Enabled {
		if _, ok := zc.Profiles[zc.DefaultProfile]; !ok {
			l.combination("default_profile does not match any configured profile under zone_certificates.profiles",
				[]string{"zone_certificates.enabled", "zone_certificates.default_profile"})
		}
	}
}

func (c *Config) zoneCertProfileEntries() []Entry {
	if len(c.explicitProfiles) == 0 {
		return nil
	}
	var out []Entry
	for _, name := range c.explicitProfiles {
		p, ok := c.ZoneCertificates.Profiles[name]
		if !ok {
			continue
		}
		prefix := "zone_certificates.profiles." + name
		add := func(sub, val string, secret bool) {
			k := prefix + "." + sub
			src := c.sources[k]
			if src == "" {
				src = "default"
			}
			out = append(out, Entry{
				Key:    k,
				Value:  val,
				Source: src,
				Secret: secret,
			})
		}
		add("directory", p.Directory, false)
		add("email", p.Email, false)
		add("accept_terms", strconv.FormatBool(p.AcceptTerms), false)
		add("eab_kid", p.EABKID, false)
		add("eab_hmac_key", p.EABHMACKey.String(), true)
		add("ca_bundle_file", p.CABundleFile, false)
		add("acme_profile", p.ACMEProfile, false)
		add("preferred_chain", p.PreferredChain, false)
		add("challenge_type", p.ChallengeType, false)
		add("caa_identities", strings.Join(p.CAAIdentities, ","), false)
		add("account_key_algorithm", p.AccountKeyAlgorithm, false)
		add("default_key_algorithm", p.DefaultKeyAlgorithm, false)
		add("auto_rotate_on_ca_reject", strconv.FormatBool(p.EffectiveAutoRotateOnCAReject()), false)
		add("ari_enabled", strconv.FormatBool(p.EffectiveARIEnabled()), false)
		add("pqc_leaf_supported", strconv.FormatBool(p.PQCLeafSupported), false)
		if p.DelegationCheck != nil {
			add("delegation_check.mode", p.DelegationCheck.Mode, false)
			add("delegation_check.resolvers", strings.Join(p.DelegationCheck.Resolvers, ","), false)
			add("delegation_check.root_hints_file", p.DelegationCheck.RootHintsFile, false)
			if p.DelegationCheck.Timeout > 0 {
				add("delegation_check.timeout", formatDuration(p.DelegationCheck.Timeout), false)
			} else {
				add("delegation_check.timeout", "", false)
			}
		}
	}
	return out
}

func zoneCertProfilesRestartRequired(running, next *Config) []string {
	seen := map[string]bool{}
	var names []string
	for k := range running.ZoneCertificates.Profiles {
		seen[k] = true
		names = append(names, k)
	}
	for k := range next.ZoneCertificates.Profiles {
		if !seen[k] {
			names = append(names, k)
		}
	}
	slices.Sort(names)

	var changed []string
	for _, name := range names {
		rp, rok := running.ZoneCertificates.Profiles[name]
		np, nok := next.ZoneCertificates.Profiles[name]
		if rok != nok || !zoneCertProfileEqual(rp, np) {
			changed = append(changed, "zone_certificates.profiles."+name)
		}
	}
	return changed
}

func zoneCertProfileEqual(a, b ZoneCertProfileConfig) bool {
	if a.Directory != b.Directory ||
		a.Email != b.Email ||
		a.AcceptTerms != b.AcceptTerms ||
		a.EABKID != b.EABKID ||
		!a.EABHMACKey.Equal(b.EABHMACKey) ||
		a.CABundleFile != b.CABundleFile ||
		a.ACMEProfile != b.ACMEProfile ||
		a.PreferredChain != b.PreferredChain ||
		a.ChallengeType != b.ChallengeType ||
		!slices.Equal(a.CAAIdentities, b.CAAIdentities) ||
		a.AccountKeyAlgorithm != b.AccountKeyAlgorithm ||
		a.DefaultKeyAlgorithm != b.DefaultKeyAlgorithm ||
		a.EffectiveAutoRotateOnCAReject() != b.EffectiveAutoRotateOnCAReject() ||
		a.EffectiveARIEnabled() != b.EffectiveARIEnabled() ||
		a.PQCLeafSupported != b.PQCLeafSupported {
		return false
	}
	if (a.DelegationCheck == nil) != (b.DelegationCheck == nil) {
		return false
	}
	if a.DelegationCheck != nil {
		if a.DelegationCheck.Mode != b.DelegationCheck.Mode ||
			!slices.Equal(a.DelegationCheck.Resolvers, b.DelegationCheck.Resolvers) ||
			a.DelegationCheck.RootHintsFile != b.DelegationCheck.RootHintsFile ||
			a.DelegationCheck.Timeout != b.DelegationCheck.Timeout {
			return false
		}
	}
	return true
}
