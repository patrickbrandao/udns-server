package server

import (
	"testing"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func TestF11GranularUpdateKeyRules(t *testing.T) {
	rules := []UpdateRule{
		{Pattern: "home.example.com.", Types: []dns.Type{dns.TypeA, dns.TypeAAAA}},
		{Pattern: "*.dyn.example.com", Types: []dns.Type{dns.TypeA}},
	}
	allowed := &dns.Update{
		Zone: name(t, "example.com."),
		Updates: []dns.UpdateOp{
			{Kind: dns.UpdateAdd, Name: name(t, "home.example.com."), Type: dns.TypeA},
			{Kind: dns.UpdateAdd, Name: name(t, "box.dyn.example.com."), Type: dns.TypeA},
		},
	}
	if rc, reason := checkUpdateKeyRules(rules, allowed); rc != dns.RCodeNoError {
		t.Fatalf("allowed ops refused: %s (%s)", rc, reason)
	}

	// Wrong type for exact pattern.
	wrongType := &dns.Update{
		Zone:    name(t, "example.com."),
		Updates: []dns.UpdateOp{{Kind: dns.UpdateAdd, Name: name(t, "home.example.com."), Type: dns.TypeTXT}},
	}
	if rc, _ := checkUpdateKeyRules(rules, wrongType); rc != dns.RCodeRefused {
		t.Fatalf("wrong type: got %s, want REFUSED", rc)
	}

	// Wrong name outside patterns.
	wrongName := &dns.Update{
		Zone:    name(t, "example.com."),
		Updates: []dns.UpdateOp{{Kind: dns.UpdateAdd, Name: name(t, "other.example.com."), Type: dns.TypeA}},
	}
	if rc, _ := checkUpdateKeyRules(rules, wrongName); rc != dns.RCodeRefused {
		t.Fatalf("wrong name: got %s, want REFUSED", rc)
	}

	// DeleteAll forbidden when granular rules are active.
	delAll := &dns.Update{
		Zone:    name(t, "example.com."),
		Updates: []dns.UpdateOp{{Kind: dns.UpdateDeleteAll, Name: name(t, "home.example.com.")}},
	}
	if rc, _ := checkUpdateKeyRules(rules, delAll); rc != dns.RCodeRefused {
		t.Fatalf("DeleteAll: got %s, want REFUSED", rc)
	}

	// Prerequisites matching both pattern and allowed RRtype are permitted.
	allowedPrereq := &dns.Update{
		Zone: name(t, "example.com."),
		Prerequisites: []dns.Prerequisite{
			{Kind: dns.PrereqRRsetExists, Name: name(t, "home.example.com."), Type: dns.TypeA},
			{Kind: dns.PrereqRRsetNotExists, Name: name(t, "home.example.com."), Type: dns.TypeAAAA},
			{Kind: dns.PrereqRRsetMatch, Name: name(t, "box.dyn.example.com."), Type: dns.TypeA, Data: []byte{192, 0, 2, 1}},
		},
		Updates: []dns.UpdateOp{{Kind: dns.UpdateAdd, Name: name(t, "home.example.com."), Type: dns.TypeA}},
	}
	if rc, reason := checkUpdateKeyRules(rules, allowedPrereq); rc != dns.RCodeNoError {
		t.Fatalf("allowed prerequisites refused: %s (%s)", rc, reason)
	}

	// Prerequisites targeting forbidden name, forbidden type, or ANY/meta types MUST be refused.
	forbiddenPrereqs := []struct {
		label string
		p     dns.Prerequisite
	}{
		{"name outside rules (ANY A)", dns.Prerequisite{Kind: dns.PrereqRRsetExists, Name: name(t, "secret.example.com."), Type: dns.TypeA}},
		{"name outside rules (IN TXT)", dns.Prerequisite{Kind: dns.PrereqRRsetMatch, Name: name(t, "secret.example.com."), Type: dns.TypeTXT, Data: []byte{1, 'x'}}},
		{"type outside rules on allowed name (ANY TXT)", dns.Prerequisite{Kind: dns.PrereqRRsetExists, Name: name(t, "home.example.com."), Type: dns.TypeTXT}},
		{"type outside rules on allowed name (IN TXT)", dns.Prerequisite{Kind: dns.PrereqRRsetMatch, Name: name(t, "home.example.com."), Type: dns.TypeTXT, Data: []byte{1, 'x'}}},
		{"ANY ANY on forbidden name", dns.Prerequisite{Kind: dns.PrereqNameExists, Name: name(t, "secret.example.com."), Type: dns.TypeANY}},
		{"NONE ANY on forbidden name", dns.Prerequisite{Kind: dns.PrereqNameNotExists, Name: name(t, "secret.example.com."), Type: dns.TypeANY}},
		{"ANY ANY on allowed name", dns.Prerequisite{Kind: dns.PrereqNameExists, Name: name(t, "home.example.com."), Type: dns.TypeANY}},
		{"NONE ANY on allowed name", dns.Prerequisite{Kind: dns.PrereqNameNotExists, Name: name(t, "home.example.com."), Type: dns.TypeANY}},
	}
	for _, tc := range forbiddenPrereqs {
		u := &dns.Update{
			Zone:          name(t, "example.com."),
			Prerequisites: []dns.Prerequisite{tc.p},
		}
		if rc, _ := checkUpdateKeyRules(rules, u); rc != dns.RCodeRefused {
			t.Errorf("forbidden prerequisite %s: got %s, want REFUSED", tc.label, rc)
		}
	}
}
