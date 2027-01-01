package api

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// ruleView is the schema UpdateRule of the contract (F11, D-0057).
type ruleView struct {
	Pattern string   `json:"pattern"`
	Types   []string `json:"types"`
}

func viewRules(rules []auth.Rule) []ruleView {
	if len(rules) == 0 {
		return nil
	}
	out := make([]ruleView, len(rules))
	for i, r := range rules {
		types := make([]string, len(r.Types))
		for j, t := range r.Types {
			types[j] = t.String()
		}
		out[i] = ruleView{Pattern: r.Pattern, Types: types}
	}
	return out
}

// readRules reads and validates the optional granular rules field of NewToken or NewTsigKey (F11, D-0057).
func readRules(f *form, acmeOnly bool, singleZone *dns.Name) []auth.Rule {
	return readRulesField(f, "rules", acmeOnly, singleZone)
}

// readRulesField reads and validates an optional array of UpdateRuleInput from fieldName.
// When singleZone is non-nil, every rule pattern must fall within that zone.
func readRulesField(f *form, fieldName string, acmeOnly bool, singleZone *dns.Name) []auth.Rule {
	if !f.has(fieldName) {
		return nil
	}
	if f.fields[fieldName].Kind() == 'n' {
		return nil
	}
	ruleForms := f.objects(fieldName, auth.MaxRules)
	if acmeOnly {
		f.fail(fieldName, "Cannot be combined with acme_only.")
		return nil
	}
	out := make([]auth.Rule, 0, len(ruleForms))
	for i, rf := range ruleForms {
		idx := i
		beforePat := len(rf.findings)
		rawPat := rf.text("pattern", maxNameText)
		var canon string
		if len(rf.findings) == beforePat {
			var base dns.Name
			var err error
			canon, base, _, err = auth.ParseRulePattern(rawPat)
			switch {
			case err != nil:
				rf.fail("pattern", "Must be a complete DNS name or a wildcard such as *.sub.example.com.")
			case singleZone != nil && !base.IsSubdomainOf(*singleZone):
				rf.fail("pattern", "The pattern is not in this zone.")
			}
		}
		beforeTypes := len(rf.findings)
		rawTypes := rf.texts("types", auth.MaxRuleTypes)
		var parsedTypes []dns.Type
		if len(rf.findings) == beforeTypes {
			for _, rawType := range rawTypes {
				t, wrong := readType(rawType)
				switch {
				case wrong != "":
					rf.fail("types", "%s", wrong)
				case !auth.ValidRuleType(t):
					rf.fail("types", "Must be a DNS record type, not a meta-type.")
				default:
					if !slices.Contains(parsedTypes, t) {
						parsedTypes = append(parsedTypes, t)
					}
				}
			}
		}
		for _, found := range rf.all() {
			found.Index = &idx
			f.findings = append(f.findings, found)
		}
		if len(rf.findings) == 0 && canon != "" && len(parsedTypes) > 0 {
			out = append(out, auth.Rule{Pattern: canon, Types: parsedTypes})
		}
	}
	return out
}

// tokenZoneViewsView is the schema TokenZoneViews of the contract (F19).
type tokenZoneViewsView struct {
	Zone  string   `json:"zone"`
	Views []string `json:"views"`
}

// tokenView is the schema Token of the contract.
type tokenView struct {
	ID                       string               `json:"id"`
	Name                     string               `json:"name"`
	Role                     string               `json:"role"`
	Zones                    []string             `json:"zones"` // null is all of them
	Views                    []tokenZoneViewsView `json:"views,omitempty"`
	AllRecordGroups          bool                 `json:"all_record_groups,omitempty"`
	RecordGroups             []string             `json:"record_groups,omitempty"`
	Capabilities             []string             `json:"capabilities,omitempty"`
	ACMEOnly                 bool                 `json:"acme_only"`
	ACMEName                 *string              `json:"acme_name"`
	Rules                    []ruleView           `json:"rules,omitempty"`
	ManageKeys               bool                 `json:"manage_keys"`
	ExportPrivateKeys        bool                 `json:"export_private_keys"`
	DownloadZoneCertificates bool                 `json:"download_zone_certificates"`
	Certificates             []string             `json:"certificates,omitempty"`
	CreatedAt                time.Time            `json:"created_at"`
	ExpiresAt                *time.Time           `json:"expires_at"`
	LastUsedAt               *time.Time           `json:"last_used_at"`
	Version                  string               `json:"version"`
}

func viewToken(t auth.Token) any {
	v := tokenView{
		ID:                       t.ID,
		Name:                     t.Name,
		Role:                     string(t.Scope.Role),
		AllRecordGroups:          t.Scope.AllRecordGroups,
		ACMEOnly:                 t.Scope.ACMEOnly,
		Rules:                    viewRules(t.Scope.Rules),
		ManageKeys:               t.Scope.ManageKeys,
		ExportPrivateKeys:        t.Scope.ExportPrivateKeys,
		DownloadZoneCertificates: t.Scope.DownloadZoneCertificates,
		CreatedAt:                t.Created.UTC(),
		ExpiresAt:                instantOrNull(t.Expires),
		LastUsedAt:               instantOrNull(t.LastUsed),
		Version:                  t.Version.String(),
	}
	if !t.Scope.AllZones {
		v.Zones = make([]string, 0, len(t.Scope.Zones))
		for _, zone := range t.Scope.Zones {
			v.Zones = append(v.Zones, nameText(zone))
		}
	}
	if len(t.Scope.Views) > 0 {
		v.Views = make([]tokenZoneViewsView, 0, len(t.Scope.Views))
		for z, vs := range t.Scope.Views {
			sorted := slices.Clone(vs)
			slices.Sort(sorted)
			v.Views = append(v.Views, tokenZoneViewsView{Zone: nameText(z), Views: sorted})
		}
		slices.SortFunc(v.Views, func(a, b tokenZoneViewsView) int {
			return strings.Compare(a.Zone, b.Zone)
		})
	}
	if len(t.Scope.RecordGroups) > 0 {
		v.RecordGroups = slices.Clone(t.Scope.RecordGroups)
	}
	if len(t.Scope.Capabilities) > 0 {
		v.Capabilities = slices.Clone(t.Scope.Capabilities)
	}
	if len(t.Scope.Certificates) > 0 {
		v.Certificates = slices.Clone(t.Scope.Certificates)
	}
	if t.Scope.ACMEOnly && !t.Scope.ACMEName.IsRoot() {
		name := nameText(t.Scope.ACMEName)
		v.ACMEName = &name
	}
	return v
}

func (a *API) listTokens(r *request) (reply, error) {
	tokens, err := a.Auth.Tokens(r, r.caller)
	if err != nil {
		return reply{}, err
	}
	// A name has no character below the space, so this is the order of the names, and then of the identifiers.
	return listPage(r, tokens, func(t auth.Token) string { return t.Name + "\x00" + t.ID }, viewToken)
}

// maxNameText is the longest text of a name: 255 bytes, all of them escaped.
const maxNameText = 1010

// readName reads the text of a complete name. The root stands for no name at all in package auth.
func readName(text string) (dns.Name, bool) {
	n, err := dns.ParseName(text)
	return n, err == nil && !n.IsRoot() && len(text) <= maxNameText
}

func (a *API) createToken(r *request) (reply, error) {
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	n := auth.NewToken{Name: f.text("name", maxTyped)}
	n.Scope.Role = auth.Role(f.word("role", string(auth.Administrator), string(auth.ZoneAdmin), string(auth.Editor), string(auth.Viewer)))
	n.Scope.AllZones = f.orNull("zones", func() {
		raw := f.optionalTexts("zones", maxPage)
		for i, item := range raw {
			if !item.ok {
				continue
			}
			zone, ok := readName(item.value)
			if !ok {
				f.item("zones", i, sentence(auth.ErrNoZone))
			}
			n.Scope.Zones = append(n.Scope.Zones, zone)
		}
	})
	if f.has("views") && f.fields["views"].Kind() != 'n' {
		objs := f.objects("views", maxPage)
		n.Scope.Views = make(map[dns.Name][]string, len(objs))
		for i, obj := range objs {
			idx := i
			var z dns.Name
			beforeZ := len(obj.findings)
			if rawZ := obj.text("zone", maxNameText); len(obj.findings) == beforeZ {
				var ok bool
				if z, ok = readName(rawZ); !ok {
					obj.fail("zone", "%s", sentence(auth.ErrNoZone))
				}
			}
			beforeV := len(obj.findings)
			rawViews := obj.texts("views", 33)
			var parsedViews []string
			if len(obj.findings) == beforeV {
				for _, vk := range rawViews {
					if vk != auth.DefaultViewKey && !store.ValidViewName(vk) {
						obj.fail("views", "%s", sentence(auth.ErrViewName))
					} else if !slices.Contains(parsedViews, vk) {
						parsedViews = append(parsedViews, vk)
					}
				}
			}
			for _, fd := range obj.all() {
				fd.Index = &idx
				f.findings = append(f.findings, fd)
			}
			if len(obj.findings) == 0 && !z.IsRoot() {
				zl := z.Lower()
				if _, dup := n.Scope.Views[zl]; dup {
					fd := fieldFinding("views", "Duplicate zone entry in views.")
					fd.Index = &idx
					f.findings = append(f.findings, fd)
					continue
				}
				n.Scope.Views[zl] = parsedViews
			}
		}
	}
	if f.has("all_record_groups") {
		n.Scope.AllRecordGroups = f.boolean("all_record_groups")
	}
	if f.has("record_groups") && f.fields["record_groups"].Kind() != 'n' {
		raw := f.optionalTexts("record_groups", maxPage)
		n.Scope.RecordGroups = make([]string, 0, len(raw))
		for i, item := range raw {
			if !item.ok {
				continue
			}
			if !dns.ValidRecordGroupName(item.value) {
				f.item("record_groups", i, sentence(auth.ErrGroupName))
				continue
			}
			if !slices.Contains(n.Scope.RecordGroups, item.value) {
				n.Scope.RecordGroups = append(n.Scope.RecordGroups, item.value)
			}
		}
	}
	if f.has("capabilities") && f.fields["capabilities"].Kind() != 'n' {
		raw := f.optionalTexts("capabilities", 32)
		for i, item := range raw {
			if !item.ok {
				continue
			}
			if !auth.ValidCapabilityName(item.value) {
				f.item("capabilities", i, sentence(auth.ErrCapability))
				continue
			}
			if !slices.Contains(n.Scope.Capabilities, item.value) {
				n.Scope.Capabilities = append(n.Scope.Capabilities, item.value)
			}
		}
	}
	n.Scope.ACMEOnly = f.boolean("acme_only")
	f.orNull("acme_name", func() {
		var ok bool
		if n.Scope.ACMEName, ok = readName(f.text("acme_name", maxNameText)); !ok {
			f.fail("acme_name", "Must be a complete name, or null.")
		} else if !n.Scope.ACMEOnly {
			f.fail("acme_name", "Only goes with acme_only.")
		}
	})
	if n.Scope.ACMEOnly && n.Scope.Role != auth.Editor && n.Scope.Role != "" {
		f.fail("role", "A token restricted to ACME challenges has the role editor.")
	}
	n.Scope.Rules = readRules(f, n.Scope.ACMEOnly, nil)
	if f.has("manage_keys") {
		n.Scope.ManageKeys = f.boolean("manage_keys")
	}
	if f.has("export_private_keys") {
		n.Scope.ExportPrivateKeys = f.boolean("export_private_keys")
	}
	if f.has("download_zone_certificates") {
		n.Scope.DownloadZoneCertificates = f.boolean("download_zone_certificates")
	}
	if f.has("certificates") && f.fields["certificates"].Kind() != 'n' {
		raw := f.optionalTexts("certificates", auth.MaxTokenCertificates)
		for _, item := range raw {
			if !item.ok {
				continue
			}
			n.Scope.Certificates = append(n.Scope.Certificates, item.value)
		}
	}
	f.orNull("expires_at", func() {
		before := len(f.findings)
		n.Expires = f.instant("expires_at")
		if len(f.findings) == before && n.Expires.IsZero() {
			f.fail("expires_at", "%s", sentence(auth.ErrExpired))
		}
	})
	if err := f.done(); err != nil {
		return reply{}, err
	}
	t, value, err := a.Auth.CreateToken(r, r.caller, n)
	if errors.Is(err, auth.ErrTokenLimit) {
		return reply{}, invalid("limit_reached", finding{Detail: sentence(err)})
	}
	if err != nil {
		return reply{}, err
	}
	a.security(r, ulog.LevelInfo, "token created", ulog.String("id", t.ID), ulog.String("label", t.Name), ulog.String("role", string(t.Scope.Role)),
		ulog.Bool("manage_keys", t.Scope.ManageKeys), ulog.Bool("export_private_keys", t.Scope.ExportPrivateKeys))
	a.audit(r, "token.create", t.ID, fmt.Sprintf("name=%s role=%s acme_only=%t rules=%d views=%d groups=%d manage_keys=%t export_private_keys=%t",
		t.Name, t.Scope.Role, t.Scope.ACMEOnly, len(t.Scope.Rules), len(t.Scope.Views), len(t.Scope.RecordGroups), t.Scope.ManageKeys, t.Scope.ExportPrivateKeys))
	return reply{status: http.StatusCreated, body: map[string]any{"token": viewToken(t), "secret": value.Reveal()}, noCache: true}, nil
}

func (a *API) deleteToken(r *request) (reply, error) {
	id := r.params[0]
	err := a.Auth.DeleteToken(r, r.caller, id, r.base)
	if _, ok := errors.AsType[*store.ConflictError](err); ok {
		tokens, err := a.Auth.Tokens(r, r.caller)
		if err != nil {
			return reply{}, err
		}
		for _, t := range tokens {
			if t.ID == id {
				return reply{}, conflict("token", viewToken(t))
			}
		}
		return reply{}, notFound()
	}
	if err != nil {
		return reply{}, err
	}
	a.security(r, ulog.LevelInfo, "token deleted", ulog.String("id", id))
	a.audit(r, "token.delete", id, "")
	return reply{status: http.StatusNoContent}, nil
}
