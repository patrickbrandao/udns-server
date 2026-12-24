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
}
