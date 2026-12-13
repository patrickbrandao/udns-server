package web

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// TestContactNames proves that the names that the interface makes from the contact of a zone
// (src/dns/mailbox.ts, tested with the same file) are, for the server, the same contact: the
// first label is the part before the last "@", byte by byte.
func TestContactNames(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("testdata/contacts.json")
	if err != nil {
		t.Fatal(err)
	}
	var contacts []struct{ Address, Name string }
	if err := json.Unmarshal(data, &contacts); err != nil {
		t.Fatal(err)
	}
	if len(contacts) == 0 {
		t.Fatal("no contacts")
	}
	for _, c := range contacts {
		name, err := dns.ParseName(c.Name)
		if err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		at := strings.LastIndex(c.Address, "@")
		wire := name.AppendWire(nil)
		if local := string(wire[1 : 1+int(wire[0])]); local != c.Address[:at] {
			t.Errorf("%s: the first label is %q, want %q", c.Name, local, c.Address[:at])
		}
		if domain := name.Parent().String(); domain != c.Address[at+1:]+"." {
			t.Errorf("%s: the domain is %s, want %s.", c.Name, domain, c.Address[at+1:])
		}
		if got := name.String(); got != c.Name {
			t.Errorf("the server writes %s as %s", c.Name, got)
		}
	}
}
