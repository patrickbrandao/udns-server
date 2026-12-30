package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	// maxTSIGKeys is the maximum number of TSIG keys in a zone (openapi.yaml, docs/api.md).
	maxTSIGKeys = 100
	// maxTSIGLabel is the maximum length of a DNS label (RFC 1035, KeyLabel in openapi.yaml).
	maxTSIGLabel = 63
	// maxTSIGSecretBytes bounds imported TSIG secret length.
	maxTSIGSecretBytes = 1024
	// maxTSIGSecretB64Len bounds the Base64 secret string accepted in requests.
	maxTSIGSecretB64Len = 2048
	// maxTSIGBindConfLen bounds the BIND key stanza string accepted in requests.
	maxTSIGBindConfLen = 8192

	tsigAlgoSHA256 = "hmac-sha256"
	tsigAlgoSHA512 = "hmac-sha512"
)

// tsigLabelPattern matches KeyLabel in openapi.yaml.
var tsigLabelPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

// TSIGRuleData is the persisted JSON form of one granular DNS UPDATE rule (F11, D-0057).
type TSIGRuleData struct {
	Pattern string   `json:"pattern"`
	Types   []string `json:"types"`
}

// TSIGKeyData is the public JSON stored in store.KindTSIGKey items (Value.Data).
// The raw TSIG secret bytes are stored separately in store.EditItem.Private (encrypted at rest).
type TSIGKeyData struct {
	Name      string         `json:"name"`
	Algorithm string         `json:"algorithm"`
	ACMEOnly  bool           `json:"acme_only"`
	ACMEName  string         `json:"acme_name,omitempty"`
	Rules     []TSIGRuleData `json:"rules,omitempty"`
	CreatedAt time.Time      `json:"created_at"`
	ExpiresAt *time.Time     `json:"expires_at,omitempty"`
}

// tsigKeyView is the schema TsigKey of the contract. It never contains the secret.
type tsigKeyView struct {
	ID                    string     `json:"id"`
	Name                  string     `json:"name"`
	KeyName               string     `json:"key_name"`
	Algorithm             string     `json:"algorithm"`
	Owner                 string     `json:"owner"`
	ACMEOnly              bool       `json:"acme_only"`
	ACMEName              *string    `json:"acme_name"`
	Rules                 []ruleView `json:"rules,omitempty"`
	AllowTransferEligible bool       `json:"allow_transfer_eligible"`
	PrivateStatus         string     `json:"private_status"`
	CreatedAt             time.Time  `json:"created_at"`
	ExpiresAt             *time.Time `json:"expires_at"`
	Version               string     `json:"version"`
}

func decodeTSIGKeyData(raw json.RawMessage) TSIGKeyData {
	var d TSIGKeyData
	_ = json.Unmarshal(raw, &d)
	return d
}

// decodeTSIGKeyDataStrict decodes a KindTSIGKey payload rejecting any unknown fields
// so keys carrying future restrictions from newer versions fail closed (D-0034).
func decodeTSIGKeyDataStrict(raw json.RawMessage) (TSIGKeyData, bool) {
	var d TSIGKeyData
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return TSIGKeyData{}, false
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return TSIGKeyData{}, false
	}
	return d, true
}

func viewTSIGKey(zone dns.Name, item store.Item, now time.Time) tsigKeyView {
	d := decodeTSIGKeyData(item.Value.Data)
	created := d.CreatedAt
	if created.IsZero() {
		created = instantOf(item.Version)
	}
	privateStatus := "present"
	if item.PrivateMissing {
		privateStatus = "missing"
	}
	transferEligible := !d.ACMEOnly && len(d.Rules) == 0 && (d.ExpiresAt == nil || now.Before(*d.ExpiresAt))
	v := tsigKeyView{
		ID:                    item.Key.ID,
		Name:                  d.Name,
		KeyName:               d.Name + "." + nameText(zone),
		Algorithm:             d.Algorithm,
		Owner:                 item.Key.Account,
		ACMEOnly:              d.ACMEOnly,
		AllowTransferEligible: transferEligible,
		PrivateStatus:         privateStatus,
		CreatedAt:             created.UTC(),
		Version:               item.Version.String(),
	}
	if d.ACMEOnly && d.ACMEName != "" {
		if parsed, err := dns.ParseName(d.ACMEName); err == nil && !parsed.IsRoot() {
			text := nameText(parsed)
			v.ACMEName = &text
		}
	}
	if len(d.Rules) > 0 {
		v.Rules = make([]ruleView, len(d.Rules))
		for i, r := range d.Rules {
			v.Rules[i] = ruleView{Pattern: r.Pattern, Types: slices.Clone(r.Types)}
		}
	}
	if d.ExpiresAt != nil {
		v.ExpiresAt = instantOrNull(*d.ExpiresAt)
	}
	return v
}

func tsigSortKey(k tsigKeyView) string { return k.Name + "\x00" + k.ID }

func (a *API) notifyTSIGChange(ctx context.Context) {
	if a.OnTSIGChange != nil {
		a.OnTSIGChange(ctx)
	}
}

// ValidateTSIGSecret checks RFC 8945 §8 minimum and maximum raw secret byte lengths for algorithm.
// Returned error messages never include any secret material.
func ValidateTSIGSecret(algorithm string, raw []byte) error {
	var minBytes int
	switch algorithm {
	case tsigAlgoSHA256:
		minBytes = 32
	case tsigAlgoSHA512:
		minBytes = 64
	default:
		return errors.New("unsupported TSIG algorithm; must be hmac-sha256 or hmac-sha512")
	}
	if len(raw) < minBytes {
		return fmt.Errorf("TSIG secret for %s must be at least %d bytes (RFC 8945 §8)", algorithm, minBytes)
	}
	if len(raw) > maxTSIGSecretBytes {
		return fmt.Errorf("TSIG secret must be at most %d bytes", maxTSIGSecretBytes)
	}
	return nil
}

// DecodeTSIGSecretBase64 decodes a Base64 TSIG secret and validates its byte length against algorithm.
// Callers must invoke clear() on the returned slice after use (D-0064).
func DecodeTSIGSecretBase64(algorithm, b64 string) ([]byte, error) {
	trimmed := strings.TrimSpace(b64)
	if trimmed == "" {
		return nil, errors.New("TSIG secret must not be empty")
	}
	raw, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		clear(raw)
		return nil, errors.New("TSIG secret must be valid standard Base64")
	}
	if err := ValidateTSIGSecret(algorithm, raw); err != nil {
		clear(raw)
		return nil, err
	}
	return raw, nil
}

// FormatTSIGBindConf renders a BIND 9 named.conf TSIG key stanza.
func FormatTSIGBindConf(keyName, algorithm string, secret []byte) string {
	fqdn := strings.TrimSuffix(strings.ToLower(keyName), ".") + "."
	b64 := base64.StdEncoding.EncodeToString(secret)
	return fmt.Sprintf("key %q {\n\talgorithm %s;\n\tsecret %q;\n};\n", fqdn, algorithm, b64)
}

// ParseTSIGBindConf parses a BIND 9 `key "<name>" { algorithm <alg>; secret "<b64>"; };` stanza,
// validates the key label against zone, validates the algorithm and RFC 8945 §8 secret length,
// and returns the key label, canonical algorithm, and raw secret bytes. Callers must clear(secret) (D-0064).
func ParseTSIGBindConf(raw []byte, zone dns.Name) (label, algorithm string, secret []byte, err error) {
	if len(raw) == 0 || len(raw) > maxTSIGBindConfLen {
		return "", "", nil, errors.New("invalid BIND key configuration")
	}
	tokens, terr := tokenizeBindConf(raw)
	defer func() {
		for i := range tokens {
			clear(tokens[i])
		}
	}()
	if terr != nil || len(tokens) < 8 {
		return "", "", nil, errors.New("invalid BIND key syntax; expected key \"<name>\" { algorithm <alg>; secret \"<b64>\"; };")
	}
	if !strings.EqualFold(string(tokens[0]), "key") {
		return "", "", nil, errors.New("BIND key configuration must start with key")
	}
	rawName := string(tokens[1])
	if string(tokens[2]) != "{" {
		return "", "", nil, errors.New("expected '{' after key name")
	}
	// Expect closing "}" followed by optional ";" at end of input.
	endIdx := len(tokens) - 1
	if string(tokens[endIdx]) == ";" {
		endIdx--
	}
	if endIdx < 3 || string(tokens[endIdx]) != "}" {
		return "", "", nil, errors.New("expected closing '};' in BIND key block")
	}

	var parsedAlg string
	var secretB64 []byte
	defer clear(secretB64)

	for i := 3; i < endIdx; {
		if i+2 >= endIdx {
			return "", "", nil, errors.New("incomplete statement in BIND key block")
		}
		stmt := strings.ToLower(string(tokens[i]))
		val := tokens[i+1]
		semi := string(tokens[i+2])
		if semi != ";" {
			return "", "", nil, errors.New("expected ';' after statement in BIND key block")
		}
		switch stmt {
		case "algorithm":
			if parsedAlg != "" {
				return "", "", nil, errors.New("duplicate algorithm directive in BIND key block")
			}
			algNorm := normalizeTSIGAlgorithm(string(val))
			if algNorm == "" {
				return "", "", nil, errors.New("unsupported TSIG algorithm in BIND key block; use hmac-sha256 or hmac-sha512")
			}
			parsedAlg = algNorm
		case "secret":
			if len(secretB64) > 0 {
				return "", "", nil, errors.New("duplicate secret directive in BIND key block")
			}
			secretB64 = bytes.Clone(val)
		default:
			return "", "", nil, errors.New("unsupported directive in BIND key block; only algorithm and secret are allowed")
		}
		i += 3
	}
	if parsedAlg == "" || len(secretB64) == 0 {
		return "", "", nil, errors.New("BIND key block must specify both algorithm and secret")
	}

	label, lerr := parseTSIGBindKeyLabel(rawName, zone)
	if lerr != nil {
		return "", "", nil, lerr
	}
	decoded, derr := DecodeTSIGSecretBase64(parsedAlg, string(secretB64))
	if derr != nil {
		return "", "", nil, derr
	}
	return label, parsedAlg, decoded, nil
}

func normalizeTSIGAlgorithm(raw string) string {
	s := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	switch s {
	case tsigAlgoSHA256, "hmac-sha256.sig-alg.reg.int":
		return tsigAlgoSHA256
	case tsigAlgoSHA512, "hmac-sha512.sig-alg.reg.int":
		return tsigAlgoSHA512
	default:
		return ""
	}
}

func parseTSIGBindKeyLabel(rawName string, zone dns.Name) (string, error) {
	cleaned := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawName)), ".")
	if cleaned == "" {
		return "", errors.New("key name in BIND block must not be empty")
	}
	if !strings.Contains(cleaned, ".") {
		if len(cleaned) > maxTSIGLabel || !tsigLabelPattern.MatchString(cleaned) {
			return "", errors.New("key label in BIND block must be a valid DNS label")
		}
		if _, err := dns.ParseName(cleaned + "." + zone.String()); err != nil {
			return "", errors.New("full TSIG key name is too long for DNS")
		}
		return cleaned, nil
	}
	full, err := dns.ParseName(cleaned)
	if err != nil || full.NumLabels() < 2 {
		return "", errors.New("key name in BIND block must be a valid DNS name in this zone")
	}
	full = full.Lower()
	if !full.Parent().Equal(zone.Lower()) {
		return "", errors.New("key name in BIND block must be a direct child label of this zone")
	}
	lbl := strings.TrimSuffix(full.String(), "."+zone.Lower().String())
	if len(lbl) > maxTSIGLabel || !tsigLabelPattern.MatchString(lbl) {
		return "", errors.New("key label in BIND block must be a DNS label of lowercase letters, digits and hyphens")
	}
	return lbl, nil
}

func tokenizeBindConf(src []byte) ([][]byte, error) {
	var tokens [][]byte
	i, n := 0, len(src)
	for i < n {
		c := src[i]
		// Whitespace.
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			i++
			continue
		}
		// Line comments: # or //.
		if c == '#' || (c == '/' && i+1 < n && src[i+1] == '/') {
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}
		// Block comments: /* ... */.
		if c == '/' && i+1 < n && src[i+1] == '*' {
			i += 2
			closed := false
			for i+1 < n {
				if src[i] == '*' && src[i+1] == '/' {
					i += 2
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, errors.New("unterminated comment")
			}
			continue
		}
		// Single-character punctuation.
		if c == '{' || c == '}' || c == ';' {
			tokens = append(tokens, []byte{c})
			i++
			continue
		}
		// Quoted string.
		if c == '"' || c == '\'' {
			quote := c
			i++
			start := i
			for i < n && src[i] != quote {
				if src[i] == '\n' || src[i] == '\r' {
					return nil, errors.New("unterminated quoted string")
				}
				i++
			}
			if i >= n {
				return nil, errors.New("unterminated quoted string")
			}
			tokens = append(tokens, bytes.Clone(src[start:i]))
			i++
			continue
		}
		// Unquoted word.
		start := i
		for i < n && src[i] != ' ' && src[i] != '\t' && src[i] != '\n' && src[i] != '\r' &&
			src[i] != '{' && src[i] != '}' && src[i] != ';' && src[i] != '"' && src[i] != '\'' && src[i] != '#' {
			i++
		}
		tokens = append(tokens, bytes.Clone(src[start:i]))
	}
	return tokens, nil
}

func (a *API) listTSIGKeys(r *request) (reply, error) {
	zone := r.zone
	items, err := a.Store.Items(r, store.Query{Kind: store.KindTSIGKey, Zone: &zone})
	if err != nil {
		return reply{}, err
	}
	now := a.now().UTC()
	keys := make([]tsigKeyView, 0, len(items))
	for _, item := range items {
		keys = append(keys, viewTSIGKey(zone, item, now))
	}
	slices.SortFunc(keys, func(x, y tsigKeyView) int {
		return strings.Compare(tsigSortKey(x), tsigSortKey(y))
	})
	return listPage(r, keys, tsigSortKey, func(k tsigKeyView) any { return k })
}

func newTSIGKeyID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func newTSIGSecret(algorithm string) []byte {
	size := 32
	if algorithm == tsigAlgoSHA512 {
		size = 64
	}
	b := make([]byte, size)
	_, _ = rand.Read(b)
	return b
}

func readTSIGScopeFields(f *form, zone dns.Name, now time.Time) (acmeOnly bool, acmeName dns.Name, rules []auth.Rule, expiresAt *time.Time) {
	acmeOnly = f.boolean("acme_only")
	f.orNull("acme_name", func() {
		before := len(f.findings)
		text := f.text("acme_name", maxNameText)
		if len(f.findings) != before {
			return
		}
		n, ok := readName(text)
		switch {
		case !ok:
			f.fail("acme_name", "Must be a complete name, or null.")
		case !acmeOnly:
			f.fail("acme_name", "Only goes with acme_only.")
		case !n.IsSubdomainOf(zone):
			f.fail("acme_name", "The name is not in this zone.")
		default:
			acmeName = n.Lower()
		}
	})
	rules = readRules(f, acmeOnly, &zone)
	f.orNull("expires_at", func() {
		before := len(f.findings)
		t := f.instant("expires_at")
		if len(f.findings) != before {
			return
		}
		t = t.UTC().Truncate(time.Millisecond)
		if !now.Before(t) {
			f.fail("expires_at", "The expiration is in the past.")
			return
		}
		expiresAt = &t
	})
	return acmeOnly, acmeName, rules, expiresAt
}

func encodeTSIGRules(rules []auth.Rule) []TSIGRuleData {
	if len(rules) == 0 {
		return nil
	}
	out := make([]TSIGRuleData, len(rules))
	for i, rule := range rules {
		types := make([]string, len(rule.Types))
		for j, t := range rule.Types {
			types[j] = t.String()
		}
		out[i] = TSIGRuleData{Pattern: rule.Pattern, Types: types}
	}
	return out
}

func (a *API) createTSIGKey(r *request) (reply, error) {
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}

	hasBindConf := f.has("bind_conf") && f.fields["bind_conf"].Kind() != 'n'
	var bindConfText string
	if hasBindConf {
		bindConfText = f.text("bind_conf", maxTSIGBindConfLen)
	}
	hasSecret := f.has("secret") && f.fields["secret"].Kind() != 'n'
	var secretText string
	if hasSecret {
		secretText = f.text("secret", maxTSIGSecretB64Len)
	}
	if hasBindConf || hasSecret {
		r.keyAction = "tsig_key.import"
	}
	if hasBindConf && hasSecret {
		f.fail("bind_conf", "Cannot be combined with secret.")
	}

	var name string
	hasName := f.has("name")
	if hasName || !hasBindConf {
		before := len(f.findings)
		name = f.text("name", maxTSIGLabel)
		if len(f.findings) == before {
			if !tsigLabelPattern.MatchString(name) {
				f.fail("name", "Must be a DNS label of lowercase letters, digits and hyphens, without leading or trailing hyphen.")
			} else if _, err := dns.ParseName(name + "." + r.zone.String()); err != nil {
				f.fail("name", "The full key name is too long for DNS.")
			}
		}
	}
	var algorithm string
	hasAlg := f.has("algorithm")
	if hasAlg || !hasBindConf {
		algorithm = f.word("algorithm", tsigAlgoSHA256, tsigAlgoSHA512)
	}

	now := a.now().UTC().Truncate(time.Millisecond)
	acmeOnly, acmeName, rules, expiresAt := readTSIGScopeFields(f, r.zone, now)
	if err := f.done(); err != nil {
		return reply{}, err
	}

	var secret []byte
	imported := false
	switch {
	case hasBindConf:
		bindBuf := []byte(bindConfText)
		defer clear(bindBuf)
		parsedLabel, parsedAlg, parsedSecret, perr := ParseTSIGBindConf(bindBuf, r.zone)
		if perr != nil {
			return reply{}, invalid("invalid_request", fieldFinding("bind_conf", sentence(perr)))
		}
		if hasName && name != parsedLabel {
			clear(parsedSecret)
			return reply{}, invalid("invalid_request", fieldFinding("bind_conf", "Key name in bind_conf does not match name."))
		}
		if hasAlg && algorithm != parsedAlg {
			clear(parsedSecret)
			return reply{}, invalid("invalid_request", fieldFinding("bind_conf", "Algorithm in bind_conf does not match algorithm."))
		}
		name = parsedLabel
		algorithm = parsedAlg
		secret = parsedSecret
		imported = true
	case hasSecret:
		decoded, derr := DecodeTSIGSecretBase64(algorithm, secretText)
		if derr != nil {
			return reply{}, invalid("invalid_request", fieldFinding("secret", sentence(derr)))
		}
		secret = decoded
		imported = true
	default:
		secret = newTSIGSecret(algorithm)
	}
	defer clear(secret)

	data := TSIGKeyData{
		Name:      name,
		Algorithm: algorithm,
		ACMEOnly:  acmeOnly,
		Rules:     encodeTSIGRules(rules),
		CreatedAt: now,
		ExpiresAt: expiresAt,
	}
	if acmeOnly && !acmeName.IsRoot() {
		data.ACMEName = acmeName.String()
	}
	encodedData, err := json.Marshal(data)
	if err != nil {
		return reply{}, err
	}

	id := newTSIGKeyID()
	key := store.Key{
		Kind:    store.KindTSIGKey,
		Zone:    r.zone,
		Account: r.identity.Account.Name,
		ID:      id,
	}
	edit := r.caller.Edit(store.EditItem{
		Key:     key,
		Value:   store.Value{Data: encodedData},
		Private: store.Private(secret),
	})
	checkAccess := edit.Allowed
	zone := r.zone
	edit.Allowed = func(ctx context.Context) error {
		if err := checkAccess(ctx); err != nil {
			return err
		}
		existing, err := a.Store.Items(ctx, store.Query{Kind: store.KindTSIGKey, Zone: &zone})
		if err != nil {
			return err
		}
		if len(existing) >= maxTSIGKeys {
			return invalid("limit_reached", finding{Detail: "A zone can have at most 100 TSIG keys."})
		}
		for _, item := range existing {
			if decodeTSIGKeyData(item.Value.Data).Name == name {
				return invalid("name_in_use", fieldFinding("name", "This name is already in use."))
			}
		}
		return nil
	}

	result, err := a.Store.Commit(r, edit)
	if errors.Is(err, store.ErrNoOwner) {
		return reply{}, notFound()
	}
	if err != nil {
		return reply{}, err
	}
	a.notifyTSIGChange(r)

	view := viewTSIGKey(zone, store.Item{
		Key:     key,
		Version: result.Version,
		Value:   store.Value{Data: encodedData},
	}, now)
	action := "tsig_key.create"
	msg := "TSIG key created"
	if imported {
		action = "tsig_key.import"
		msg = "TSIG key imported"
	}
	a.keySecurityAudit(r, msg, "tsig", action, name+"."+nameText(zone), "ok",
		[]ulog.Field{
			ulog.String("zone", nameText(zone)),
			ulog.String("id", id),
			ulog.String("label", name),
			ulog.String("algorithm", algorithm),
			ulog.Bool("acme_only", acmeOnly),
			ulog.Bool("imported", imported),
		},
		[]string{
			"id=" + id,
			"algorithm=" + algorithm,
			fmt.Sprintf("acme_only=%t", acmeOnly),
			fmt.Sprintf("rules=%d", len(data.Rules)),
			fmt.Sprintf("imported=%t", imported),
		},
	)
	return reply{
		status:  http.StatusCreated,
		noCache: true,
		body: map[string]any{
			"tsig_key": view,
			"secret":   base64.StdEncoding.EncodeToString(secret),
		},
	}, nil
}

func (a *API) updateTSIGKey(r *request) (reply, error) {
	id := r.params[1]
	if !isVersion(id) {
		return reply{}, notFound()
	}
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	now := a.now().UTC().Truncate(time.Millisecond)
	acmeOnly, acmeName, rules, expiresAt := readTSIGScopeFields(f, r.zone, now)
	if err := f.done(); err != nil {
		return reply{}, err
	}

	zone := r.zone
	items, err := a.Store.Items(r, store.Query{Kind: store.KindTSIGKey, Zone: &zone, ID: id})
	if err != nil {
		return reply{}, err
	}
	if len(items) == 0 {
		return reply{}, notFound()
	}
	item := items[0]
	prev := decodeTSIGKeyData(item.Value.Data)
	updated := TSIGKeyData{
		Name:      prev.Name,
		Algorithm: prev.Algorithm,
		ACMEOnly:  acmeOnly,
		Rules:     encodeTSIGRules(rules),
		CreatedAt: prev.CreatedAt,
		ExpiresAt: expiresAt,
	}
	if updated.CreatedAt.IsZero() {
		updated.CreatedAt = instantOf(item.Version)
	}
	if acmeOnly && !acmeName.IsRoot() {
		updated.ACMEName = acmeName.String()
	}
	encodedData, err := json.Marshal(updated)
	if err != nil {
		return reply{}, err
	}

	result, err := a.Store.Commit(r, r.caller.Edit(store.EditItem{
		Key:   item.Key,
		Base:  r.base,
		Value: store.Value{Data: encodedData},
	}))
	if changed, ok := errors.AsType[*store.ConflictError](err); ok {
		if len(changed.Items) == 0 || changed.Items[0].Current == nil {
			return reply{}, notFound()
		}
		return reply{}, conflict("key", viewTSIGKey(zone, *changed.Items[0].Current, now))
	}
	if errors.Is(err, store.ErrNotExist) {
		return reply{}, notFound()
	}
	if err != nil {
		return reply{}, err
	}
	a.notifyTSIGChange(r)

	view := viewTSIGKey(zone, store.Item{
		Key:     item.Key,
		Version: result.Version,
		Value:   store.Value{Data: encodedData},
	}, now)
	a.keySecurityAudit(r, "TSIG key updated", "tsig", "tsig_key.update", prev.Name+"."+nameText(zone), "ok",
		[]ulog.Field{
			ulog.String("zone", nameText(zone)),
			ulog.String("id", id),
			ulog.String("label", prev.Name),
			ulog.Bool("acme_only", acmeOnly),
			ulog.Bool("allow_transfer_eligible", view.AllowTransferEligible),
		},
		[]string{
			"id=" + id,
			fmt.Sprintf("acme_only=%t", acmeOnly),
			fmt.Sprintf("rules=%d", len(updated.Rules)),
			fmt.Sprintf("allow_transfer_eligible=%t", view.AllowTransferEligible),
		},
	)
	return reply{body: view, version: result.Version}, nil
}

func (a *API) rotateTSIGKey(r *request) (reply, error) {
	id := r.params[1]
	if !isVersion(id) {
		return reply{}, notFound()
	}
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	hasSecretField := f.has("secret")
	hasBindField := f.has("bind_conf")
	if !hasSecretField && !hasBindField {
		f.fail("secret", "Provide secret (or null to generate) or bind_conf.")
	}
	var secretText, bindConfText string
	hasSecretVal := hasSecretField && f.fields["secret"].Kind() != 'n'
	hasBindVal := hasBindField && f.fields["bind_conf"].Kind() != 'n'
	if hasSecretVal {
		secretText = f.text("secret", maxTSIGSecretB64Len)
	}
	if hasBindVal {
		bindConfText = f.text("bind_conf", maxTSIGBindConfLen)
	}
	if hasSecretVal && hasBindVal {
		f.fail("bind_conf", "Cannot be combined with secret.")
	}
	if err := f.done(); err != nil {
		return reply{}, err
	}

	zone := r.zone
	items, err := a.Store.Items(r, store.Query{Kind: store.KindTSIGKey, Zone: &zone, ID: id})
	if err != nil {
		return reply{}, err
	}
	if len(items) == 0 {
		return reply{}, notFound()
	}
	item := items[0]
	meta := decodeTSIGKeyData(item.Value.Data)

	var newSecret []byte
	imported := false
	switch {
	case hasBindVal:
		bindBuf := []byte(bindConfText)
		defer clear(bindBuf)
		parsedLabel, parsedAlg, parsedSecret, perr := ParseTSIGBindConf(bindBuf, zone)
		if perr != nil {
			return reply{}, invalid("invalid_request", fieldFinding("bind_conf", sentence(perr)))
		}
		if parsedLabel != meta.Name {
			clear(parsedSecret)
			return reply{}, invalid("invalid_request", fieldFinding("bind_conf", "Key name in bind_conf does not match this TSIG key."))
		}
		if parsedAlg != meta.Algorithm {
			clear(parsedSecret)
			return reply{}, invalid("invalid_request", fieldFinding("bind_conf", "Algorithm in bind_conf does not match this TSIG key."))
		}
		newSecret = parsedSecret
		imported = true
	case hasSecretVal:
		decoded, derr := DecodeTSIGSecretBase64(meta.Algorithm, secretText)
		if derr != nil {
			return reply{}, invalid("invalid_request", fieldFinding("secret", sentence(derr)))
		}
		newSecret = decoded
		imported = true
	default:
		newSecret = newTSIGSecret(meta.Algorithm)
	}
	defer clear(newSecret)

	now := a.now().UTC()
	result, err := a.Store.Commit(r, r.caller.Edit(store.EditItem{
		Key:     item.Key,
		Base:    r.base,
		Value:   item.Value,
		Private: store.Private(newSecret),
	}))
	if changed, ok := errors.AsType[*store.ConflictError](err); ok {
		if len(changed.Items) == 0 || changed.Items[0].Current == nil {
			return reply{}, notFound()
		}
		return reply{}, conflict("key", viewTSIGKey(zone, *changed.Items[0].Current, now))
	}
	if errors.Is(err, store.ErrNotExist) {
		return reply{}, notFound()
	}
	if err != nil {
		return reply{}, err
	}
	a.notifyTSIGChange(r)

	view := viewTSIGKey(zone, store.Item{
		Key:     item.Key,
		Version: result.Version,
		Value:   item.Value,
	}, now)
	a.keySecurityAudit(r, "TSIG key rotated", "tsig", "tsig_key.rotate", meta.Name+"."+nameText(zone), "ok",
		[]ulog.Field{
			ulog.String("zone", nameText(zone)),
			ulog.String("id", id),
			ulog.String("label", meta.Name),
			ulog.String("algorithm", meta.Algorithm),
			ulog.Bool("imported", imported),
		},
		[]string{
			"id=" + id,
			"algorithm=" + meta.Algorithm,
			fmt.Sprintf("imported=%t", imported),
		},
	)
	return reply{
		version: result.Version,
		noCache: true,
		body: map[string]any{
			"tsig_key": view,
			"secret":   base64.StdEncoding.EncodeToString(newSecret),
		},
	}, nil
}

// tsigExportView is the schema TsigKeyExportResponse of the contract.
type tsigExportView struct {
	ID        string  `json:"id"`
	Name      string  `json:"name"`
	KeyName   string  `json:"key_name"`
	Zone      string  `json:"zone"`
	Algorithm string  `json:"algorithm"`
	Format    string  `json:"format"`
	Secret    *string `json:"secret"`
	BindConf  *string `json:"bind_conf"`
}

func (a *API) exportTSIGKey(r *request) (reply, error) {
	id := r.params[1]
	if !isVersion(id) {
		return reply{}, notFound()
	}
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	format := f.word("format", "base64", "bind_conf")
	if err := f.done(); err != nil {
		return reply{}, err
	}
	r.keyID = id
	r.keyFormat = format
	if err := r.caller.Check(r, auth.Request{Action: auth.ExportTSIGKey, Zone: r.zone}); err != nil {
		return reply{}, err
	}

	zone := r.zone
	items, err := a.Store.Items(r, store.Query{Kind: store.KindTSIGKey, Zone: &zone, ID: id})
	if err != nil {
		return reply{}, err
	}
	if len(items) == 0 {
		return reply{}, notFound()
	}
	item := items[0]
	if item.PrivateMissing {
		return reply{}, store.ErrPrivateMissing
	}
	priv, err := a.Store.Private(r, item.Key)
	defer clear(priv)
	if err != nil {
		return reply{}, err
	}

	meta := decodeTSIGKeyData(item.Value.Data)
	zoneName := nameText(zone)
	keyName := meta.Name + "." + zoneName
	out := tsigExportView{
		ID:        id,
		Name:      meta.Name,
		KeyName:   keyName,
		Zone:      zoneName,
		Algorithm: meta.Algorithm,
		Format:    format,
	}
	if format == "bind_conf" {
		conf := FormatTSIGBindConf(keyName, meta.Algorithm, priv.Reveal())
		out.BindConf = &conf
	} else {
		b64 := base64.StdEncoding.EncodeToString(priv.Reveal())
		out.Secret = &b64
	}

	a.keySecurityAudit(r, "TSIG key exported", "tsig", "tsig_key.export", keyName, "ok",
		[]ulog.Field{
			ulog.String("zone", zoneName),
			ulog.String("id", id),
			ulog.String("label", meta.Name),
			ulog.String("format", format),
		},
		[]string{
			"id=" + id,
			"format=" + format,
		},
	)
	return reply{body: out, noCache: true}, nil
}

func (a *API) deleteTSIGKey(r *request) (reply, error) {
	id := r.params[1]
	if !isVersion(id) {
		return reply{}, notFound()
	}
	zone := r.zone
	items, err := a.Store.Items(r, store.Query{Kind: store.KindTSIGKey, Zone: &zone, ID: id})
	if err != nil {
		return reply{}, err
	}
	if len(items) == 0 {
		return reply{}, notFound()
	}
	item := items[0]
	now := a.now().UTC()
	_, err = a.Store.Commit(r, r.caller.Edit(store.EditItem{Key: item.Key, Base: r.base}))
	if changed, ok := errors.AsType[*store.ConflictError](err); ok {
		if len(changed.Items) == 0 || changed.Items[0].Current == nil {
			return reply{}, notFound()
		}
		return reply{}, conflict("key", viewTSIGKey(zone, *changed.Items[0].Current, now))
	}
	if errors.Is(err, store.ErrNotExist) {
		return reply{}, notFound()
	}
	if err != nil {
		return reply{}, err
	}
	a.notifyTSIGChange(r)
	a.keySecurityAudit(r, "TSIG key deleted", "tsig", "tsig_key.delete", nameText(zone), "ok",
		[]ulog.Field{
			ulog.String("zone", nameText(zone)),
			ulog.String("id", id),
		},
		[]string{"id=" + id},
	)
	return reply{status: http.StatusNoContent}, nil
}
