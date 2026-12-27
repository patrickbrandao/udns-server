package config

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func checkUnixSocketPath(s string) (string, error) {
	if !filepath.IsAbs(s) {
		return "", errors.New("unix socket path must be absolute")
	}
	return filepath.Clean(s), nil
}

func firewallListField(key, env string, p func(*Config) *[]string) field {
	return field{
		key: key, env: env, list: true, def: constant(""),
		setList: func(c *Config, items []string) error {
			out := make([]string, 0, len(items))
			for _, raw := range items {
				norm, err := ValidateFirewallRule(raw)
				if err != nil {
					return &itemError{index: len(out), err: err}
				}
				out = append(out, norm)
			}
			*p(c) = out
			return nil
		},
		show: func(c *Config) string { return strings.Join(*p(c), ",") },
	}
}

// ValidateFirewallRule validates and normalizes a single dns.firewall rule string
// (D-0056). A rule consists of one or more space-separated clauses:
//   - cidr:<ip/prefix>
//   - qtype:<TYPE>
//   - qname:<domain|*.domain>
func ValidateFirewallRule(raw string) (string, error) {
	parts := strings.Fields(raw)
	if len(parts) == 0 {
		return "", errors.New("firewall rule must have at least one clause (cidr:, qtype:, or qname:)")
	}
	var hasCIDR, hasQType, hasQName bool
	norm := make([]string, 0, len(parts))
	for _, part := range parts {
		k, v, ok := strings.Cut(part, ":")
		if !ok || v == "" {
			return "", errors.New("invalid firewall clause; use cidr:<prefix>, qtype:<TYPE>, or qname:<name>")
		}
		switch strings.ToLower(k) {
		case "cidr":
			if hasCIDR {
				return "", errors.New("firewall rule cannot have more than one cidr: clause")
			}
			pfx, err := parsePrefix(v)
			if err != nil {
				return "", fmt.Errorf("invalid firewall cidr: %w", err)
			}
			hasCIDR = true
			norm = append(norm, "cidr:"+pfx.String())
		case "qtype":
			if hasQType {
				return "", errors.New("firewall rule cannot have more than one qtype: clause")
			}
			t, err := dns.ParseType(v)
			if err != nil {
				return "", errors.New("invalid firewall qtype")
			}
			hasQType = true
			norm = append(norm, "qtype:"+t.String())
		case "qname":
			if hasQName {
				return "", errors.New("firewall rule cannot have more than one qname: clause")
			}
			wild := false
			check := v
			if strings.HasPrefix(v, "*.") {
				wild = true
				check = v[2:]
			}
			n, err := dns.ParseName(check)
			if err != nil {
				return "", fmt.Errorf("invalid firewall qname: %w", err)
			}
			if wild && n.IsRoot() {
				return "", errors.New("invalid firewall qname: wildcard cannot target root")
			}
			hasQName = true
			if n.IsRoot() {
				norm = append(norm, "qname:.")
			} else {
				canon := strings.TrimSuffix(n.Lower().String(), ".")
				if wild {
					norm = append(norm, "qname:*."+canon)
				} else {
					norm = append(norm, "qname:"+canon)
				}
			}
		default:
			return "", errors.New("unknown firewall clause; use cidr, qtype, or qname")
		}
	}
	return strings.Join(norm, " "), nil
}
