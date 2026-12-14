package store

import (
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func TestWaits(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	expectWaits := func(want []Wait) {
		t.Helper()
		got, err := s.Waits(t.Context())
		slices.SortFunc(got, func(a, b Wait) int { return compareZones(a.Zone, b.Zone) })
		if err != nil || len(got) != len(want) || len(want) > 0 && !reflect.DeepEqual(got, want) {
			t.Errorf("got %+v, %v\nwant %+v", got, err, want)
		}
	}
	expectWaits(nil)
	inView := testZoneKey
	inView.View = "office"
	waits := []Wait{
		{Zone: testZoneKey, ID: "key/1", Elapsed: 90 * time.Second, Total: 2 * time.Hour},
		{Zone: inView, ID: "key/1", Elapsed: 0, Total: 1500 * time.Millisecond},
	}
	if err := s.SaveWaits(t.Context(), waits); err != nil {
		t.Fatal(err)
	}
	expectWaits(waits)
	waits = waits[1:]
	if err := s.SaveWaits(t.Context(), waits); err != nil {
		t.Fatal(err)
	}
	closeTest(t, s)
	if s, err = Open(t.Context(), dir); err != nil {
		t.Fatal(err)
	}
	expectWaits(waits)
	// All of them, or none.
	if err := s.SaveWaits(t.Context(), []Wait{{Zone: testZoneKey, ID: "a"}, {Zone: testZoneKey, ID: "a"}}); err == nil {
		t.Error("the same one twice")
	}
	expectWaits(waits)
	if batches, err := s.Batches(t.Context(), s.ServerID(), 0, 10); err != nil || len(batches) > 0 {
		t.Errorf("batches: %v, %v", batches, err)
	}
	closeTest(t, s)
	if _, err := s.Waits(t.Context()); !errors.Is(err, ErrClosed) {
		t.Errorf("closed: %v", err)
	}
	if _, err := s.LastVersion(t.Context()); !errors.Is(err, ErrClosed) {
		t.Errorf("closed: %v", err)
	}
}

func TestSecureZones(t *testing.T) {
	s := newServer(t)
	if v, err := s.LastVersion(t.Context()); err != nil || !v.IsZero() {
		t.Errorf("last version: %v, %v", v, err)
	}
	s.commit(t, newZone(testZone)...)
	if got := s.SecureZones(); len(got) > 0 {
		t.Errorf("without keys: %+v", got)
	}
	s.step(t, EnableDNSSEC)
	got := s.SecureZones()
	if len(got) != 1 || got[0].Key != testZoneKey || got[0].Zone == nil || got[0].Served != got[0].Zone || got[0].NotSigned != nil ||
		len(got[0].DNSSEC.Keys) != 1 || got[0].DNSSEC.Keys[0].sealed != nil || got[0].DNSSEC.State != DNSSECAwaitingDS {
		t.Errorf("%+v", got)
	}
	if v, err := s.LastVersion(t.Context()); err != nil || v != got[0].DNSSEC.Version {
		t.Errorf("last version: %v, %v", v, err)
	}
	s.step(t, DisableDNSSEC, ConfirmDSRemoved)
	if _, err := s.tryStep(t, FinishDNSSEC, func(c *DNSSECChange) { c.Author, c.Source = "", SourceServer }); err != nil {
		t.Fatal(err)
	}
	history, err := s.History(t.Context(), HistoryQuery{Kinds: []Kind{KindDNSSECKey}, Zone: testZoneKey.Zone, Limit: 1})
	if err != nil || len(history) != 1 || history[0].Source != SourceServer || history[0].Author != "" {
		t.Errorf("history: %+v, %v", history, err)
	}
	// Another server takes it too. Nobody else goes without a name.
	batches, err := s.Batches(t.Context(), s.ServerID(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	other := newServer(t)
	for _, b := range batches {
		if _, err := other.Apply(t.Context(), b); err != nil {
			t.Errorf("batch %d: %v", b.Seq, err)
		}
	}
	if _, err := s.tryStep(t, EnableDNSSEC, func(c *DNSSECChange) { c.Author = "" }); err == nil {
		t.Error("a step of nobody")
	}
}

// TestRememberedTTL has what the resolvers may have of a zone from before its new key, also of what is not there any more.
func TestRememberedTTL(t *testing.T) {
	for _, test := range []struct {
		what   string
		change func(*testing.T, *server)
		after  time.Duration
		want   uint32
	}{
		{"nothing", func(*testing.T, *server) {}, 0, 300},
		{"a lower TTL", func(t *testing.T, s *server) { s.setTTL(t, 86400); s.after(time.Hour).setTTL(t, 60) }, time.Hour, 86400 - 3600},
		{"long ago", func(t *testing.T, s *server) { s.setTTL(t, 86400); s.setTTL(t, 60) }, 25 * time.Hour, 300},
		{"a set that went away", func(t *testing.T, s *server) { s.setTTL(t, 7200); s.setTTL(t, 0) }, 10 * time.Minute, 6600},
		{"a higher TTL", func(t *testing.T, s *server) { s.setTTL(t, 400); s.setTTL(t, 500) }, 10 * time.Second, 500},
		{"a zone made again", func(t *testing.T, s *server) {
			s.setTTL(t, 7200)
			s.commit(t, EditItem{Key: testZoneKey})
			s.commit(t, newZone(testZone)...)
		}, 10 * time.Minute, 6600},
		{"a clock that went back", func(t *testing.T, s *server) { s.setTTL(t, 7200); s.setTTL(t, 60) }, -48 * time.Hour, 7200},
	} {
		s := newServer(t)
		s.commit(t, newZone(testZone)...)
		test.change(t, s)
		s.after(test.after).step(t, EnableDNSSEC)
		if got := s.dnssec(t).Keys[0].ZoneTTL; got != test.want {
			t.Errorf("%s: %d seconds, want %d", test.what, got, test.want)
		}
	}
}

// setTTL gives a TTL to a set of the test zone, or deletes it.
func (s *server) setTTL(t *testing.T, ttl uint32) {
	t.Helper()
	k := RRsetKey(testZoneKey.Zone, name("remembered."+testZone), dns.TypeA)
	item := EditItem{Key: k}
	if ttl > 0 {
		set, err := dns.NewRRset(k.Name, dns.TypeA, ttl, [][]byte{{192, 0, 2, byte(ttl & 0xff)}})
		if err != nil {
			t.Fatal(err)
		}
		item.Value.RRset = &set
	}
	s.commit(t, item)
}

// TestRememberedKeys has the TTL of the SOA, which the DNSKEY records have, made lower right before the end of DNSSEC.
func TestRememberedKeys(t *testing.T) {
	s := newServer(t)
	s.commit(t, newZone(testZone)...)
	s.step(t, EnableDNSSEC)
	s.setTTL(t, 86400) // of another set, which does not count
	s.setTTL(t, 60)
	soa := rr(testZone, "@", dns.TypeSOA, "ns1 admin 77 3600 600 604800 300")
	soa.Value.RRset.TTL = 7200
	s.commit(t, soa)
	soa.Value.RRset.TTL = 60
	s.commit(t, soa)
	s.after(10*time.Minute).step(t, DisableDNSSEC, ConfirmDSRemoved)
	if fact := s.dnssec(t).Keys[0].DS; fact.KeyTTL != 6600 || fact.Lasts() != 24*time.Hour+6600*time.Second {
		t.Errorf("%+v", fact)
	}
}
