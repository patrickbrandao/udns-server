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

	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	// maxTSIGKeys is the maximum number of TSIG keys in a zone (openapi.yaml, docs/api.md).
	maxTSIGKeys = 100
	// maxTSIGLabel is the maximum length of a DNS label (RFC 1035, KeyLabel in openapi.yaml).
	maxTSIGLabel = 63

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
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	KeyName   string     `json:"key_name"`
	Algorithm string     `json:"algorithm"`
	Owner     string     `json:"owner"`
	ACMEOnly  bool       `json:"acme_only"`
	ACMEName  *string    `json:"acme_name"`
	Rules     []ruleView `json:"rules,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at"`
	Version   string     `json:"version"`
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

func viewTSIGKey(zone dns.Name, item store.Item) tsigKeyView {
	d := decodeTSIGKeyData(item.Value.Data)
	created := d.CreatedAt
	if created.IsZero() {
		created = instantOf(item.Version)
	}
	v := tsigKeyView{
		ID:        item.Key.ID,
		Name:      d.Name,
		KeyName:   d.Name + "." + nameText(zone),
		Algorithm: d.Algorithm,
		Owner:     item.Key.Account,
		ACMEOnly:  d.ACMEOnly,
		CreatedAt: created.UTC(),
		Version:   item.Version.String(),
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

func (a *API) listTSIGKeys(r *request) (reply, error) {
	zone := r.zone
	items, err := a.Store.Items(r, store.Query{Kind: store.KindTSIGKey, Zone: &zone})
	if err != nil {
		return reply{}, err
	}
	keys := make([]tsigKeyView, 0, len(items))
	for _, item := range items {
		keys = append(keys, viewTSIGKey(zone, item))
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

func (a *API) createTSIGKey(r *request) (reply, error) {
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	before := len(f.findings)
	name := f.text("name", maxTSIGLabel)
	if len(f.findings) == before {
		if !tsigLabelPattern.MatchString(name) {
			f.fail("name", "Must be a DNS label of lowercase letters, digits and hyphens, without leading or trailing hyphen.")
		} else if _, err := dns.ParseName(name + "." + r.zone.String()); err != nil {
			f.fail("name", "The full key name is too long for DNS.")
		}
	}
	algorithm := f.word("algorithm", tsigAlgoSHA256, tsigAlgoSHA512)
	acmeOnly := f.boolean("acme_only")
	var acmeName dns.Name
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
		case !n.IsSubdomainOf(r.zone):
			f.fail("acme_name", "The name is not in this zone.")
		default:
			acmeName = n.Lower()
		}
	})
	rules := readRules(f, acmeOnly, &r.zone)
	now := a.now().UTC().Truncate(time.Millisecond)
	var expiresAt *time.Time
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
	if err := f.done(); err != nil {
		return reply{}, err
	}

	data := TSIGKeyData{
		Name:      name,
		Algorithm: algorithm,
		ACMEOnly:  acmeOnly,
		CreatedAt: now,
		ExpiresAt: expiresAt,
	}
	if acmeOnly && !acmeName.IsRoot() {
		data.ACMEName = acmeName.String()
	}
	if len(rules) > 0 {
		data.Rules = make([]TSIGRuleData, len(rules))
		for i, rule := range rules {
			types := make([]string, len(rule.Types))
			for j, t := range rule.Types {
				types[j] = t.String()
			}
			data.Rules[i] = TSIGRuleData{Pattern: rule.Pattern, Types: types}
		}
	}
	encodedData, err := json.Marshal(data)
	if err != nil {
		return reply{}, err
	}

	id := newTSIGKeyID()
	secret := newTSIGSecret(algorithm)
	defer clear(secret)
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

	view := viewTSIGKey(zone, store.Item{
		Key:     key,
		Version: result.Version,
		Value:   store.Value{Data: encodedData},
	})
	a.security(r, ulog.LevelInfo, "TSIG key created",
		ulog.String("zone", nameText(zone)),
		ulog.String("id", id),
		ulog.String("label", name),
		ulog.String("algorithm", algorithm),
		ulog.Bool("acme_only", acmeOnly),
	)
	a.audit(r, "tsig_key.create", name+"."+nameText(zone), fmt.Sprintf("id=%s algorithm=%s acme_only=%t rules=%d", id, algorithm, acmeOnly, len(data.Rules)))
	return reply{
		status: http.StatusCreated,
		body: map[string]any{
			"tsig_key": view,
			"secret":   base64.StdEncoding.EncodeToString(secret),
		},
	}, nil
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
	_, err = a.Store.Commit(r, r.caller.Edit(store.EditItem{Key: item.Key, Base: r.base}))
	if changed, ok := errors.AsType[*store.ConflictError](err); ok {
		if len(changed.Items) == 0 || changed.Items[0].Current == nil {
			return reply{}, notFound()
		}
		return reply{}, conflict("key", viewTSIGKey(zone, *changed.Items[0].Current))
	}
	if errors.Is(err, store.ErrNotExist) {
		return reply{}, notFound()
	}
	if err != nil {
		return reply{}, err
	}
	a.security(r, ulog.LevelInfo, "TSIG key deleted",
		ulog.String("zone", nameText(zone)),
		ulog.String("id", id),
	)
	a.audit(r, "tsig_key.delete", nameText(zone), "id="+id)
	return reply{status: http.StatusNoContent}, nil
}
