package config

import (
	"strings"
	"testing"
)

func TestValidateFirewallRuleRootAndWildcard(t *testing.T) {
	// Root wildcards must be rejected (E3a.10 / O-19).
	for _, bad := range []string{
		"qname:*.",
		"qname:*..",
		"qname:*...",
		"qtype:ANY qname:*..",
		"cidr:203.0.113.0/24 qname:*.",
	} {
		if norm, err := ValidateFirewallRule(bad); err == nil {
			t.Errorf("ValidateFirewallRule(%q) = %q, nil; want error", bad, norm)
		}
	}

	// Exact root match must be preserved and round-trip cleanly.
	cases := []struct {
		in   string
		want string
	}{
		{"qname:.", "qname:."},
		{"qtype:NS qname:.", "qtype:NS qname:."},
		{"qname:Example.COM.", "qname:example.com"},
		{"qname:*.Bad.Example.", "qname:*.bad.example"},
	}
	for _, tc := range cases {
		got, err := ValidateFirewallRule(tc.in)
		if err != nil {
			t.Errorf("ValidateFirewallRule(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ValidateFirewallRule(%q) = %q, want %q", tc.in, got, tc.want)
		}
		// Normalized rule must remain valid if re-validated.
		got2, err := ValidateFirewallRule(got)
		if err != nil || got2 != got {
			t.Errorf("ValidateFirewallRule round-trip(%q) = (%q, %v), want (%q, nil)", got, got2, err, got)
		}
	}

	// Error message for root wildcard should clearly identify root wildcard rejection.
	if _, err := ValidateFirewallRule("qname:*.."); err == nil || !strings.Contains(err.Error(), "root") {
		t.Errorf("ValidateFirewallRule(qname:*..) err = %v, want root wildcard error", err)
	}
}
