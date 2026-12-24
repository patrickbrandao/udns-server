package dnssec

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// all returns the signatures of the zone.
func (z *Zone) all() (list []Signature) {
	for i := range z.signatures.at {
		list = append(list, z.signatures.get(i))
	}
	return list
}

// times returns when each signature of the zone ends.
func (z *Zone) times() (list []time.Time) {
	for _, s := range z.all() {
		list = append(list, time.Unix(int64(binary.BigEndian.Uint32(s.data[expirationAt:])), 0).UTC())
	}
	return list
}

// TestTimes has the times of RFC 4034, section 3.1.5: in 32 bits, which have no more room for the sign
// from 2038 on, and start again in 2106.
func TestTimes(t *testing.T) {
	for _, now := range []time.Time{
		testNow,
		time.Unix(1<<31, 0), time.Unix(1<<31-1, 0), time.Unix(1<<31-1000000, 0),
		time.Unix(1<<32, 0), time.Unix(1<<32-1, 0), time.Unix(1<<32-1000000, 0), time.Unix(1<<32+1800, 0),
		time.Unix(1<<32+1<<31, 0), time.Unix(0, 0), time.Unix(10, 500),
	} {
		name := mustName(t, "example")
		config := Config{NSEC, []*PrivateKey{testKey(t, 1)}}
		z, _ := signAll(t, newZone(t, name, setsOf(t, name, soaLine), config), config, nil, now)
		for _, c := range []struct {
			after time.Duration
			want  time.Duration
		}{
			{0, 14 * 24 * time.Hour},
			{time.Second, 14*24*time.Hour - time.Second},
			{-time.Hour, 14*24*time.Hour + time.Hour},
			{-time.Hour - time.Second, 0},
			{-365 * 24 * time.Hour, 0},
			{14*24*time.Hour - time.Second, time.Second},
			{14 * 24 * time.Hour, 0},
			{14*24*time.Hour + time.Second, 0},
			{60 * 365 * 24 * time.Hour, 0},
		} {
			at := now.Add(c.after)
			if got := z.all()[0].TimeLeft(at); got != c.want {
				t.Errorf("signed at %s: %s is left %s later, want %s", now.UTC(), got, c.after, c.want)
			}
			if got := z.TimeLeft(at); got != min(c.want, Validity) {
				t.Errorf("signed at %s: the zone has %s left %s later, want %s", now.UTC(), got, c.after, c.want)
			}
			// The last second is good for who checks, and TimeLeft is already zero.
			good := c.want > 0 || c.after == Validity
			if err := validator(z, at).Records(z.records(t)); (err == nil) != good {
				t.Errorf("signed at %s: %v %s later", now.UTC(), err, c.after)
			}
		}
	}
	if left := new(Signature).TimeLeft(time.Unix(0, 0)); left != 0 {
		t.Errorf("no signature has %s left", left)
	}
}

func TestSignInParts(t *testing.T) {
	for _, d := range denials() {
		name := mustName(t, "example.com")
		config := Config{d, []*PrivateKey{testKey(t, 1), testKey(t, 2)}}
		zone := newZone(t, name, setsOf(t, name, hardZone), config)
		s, err := Start(zone, config, nil)
		must(t, err)
		total := s.Missing()
		must(t, s.Sign(testNow, 0))
		if s.Missing() != total {
			t.Errorf("%d missing, want %d", s.Missing(), total)
		}
		for done := 7; done < total; done += 7 {
			must(t, s.Sign(testNow, 7))
			if s.Missing() != total-done {
				t.Fatalf("%d missing, want %d", s.Missing(), total-done)
			}
			if _, err := s.Finish(); !errors.Is(err, ErrUnfinished) {
				t.Fatalf("Finish: %v", err)
			}
		}
		must(t, s.Sign(testNow, 7))
		z, err := s.Finish()
		must(t, err)
		checkZone(t, z, testNow)

		// What is left after Finish cannot change the zone.
		before := z.all()
		must(t, s.Sign(testNow.Add(time.Hour), 1000))
		s.Renew(testNow.Add(time.Hour), Validity, 1000)
		if err := s.Sign(testNow.Add(time.Hour), 1000); err != nil || !slices.EqualFunc(before, z.all(), func(a, b Signature) bool { return bytes.Equal(a.data, b.data) }) {
			t.Errorf("the zone changed after Finish: %v", err)
		}
	}
}

// TestRestart changes a zone while it is being signed.
func TestRestart(t *testing.T) {
	name := mustName(t, "example")
	config := Config{NSEC, []*PrivateKey{testKey(t, 1)}}
	lines := soaLine + "a A 192.0.2.1\nb A 192.0.2.1\nc A 192.0.2.1\n"
	s, err := Start(newZone(t, name, setsOf(t, name, lines), config), config, nil)
	must(t, err)
	must(t, s.Sign(testNow, 4)) // SOA, DNSKEY, a and b
	s, err = s.Restart(newZone(t, name, setsOf(t, name, soaLine+"a A 192.0.2.2\nb A 192.0.2.1\nc A 192.0.2.1\n"), config), config)
	must(t, err)
	if s.Missing() != 1+1+4 { // a, c and the chain
		t.Errorf("%d missing, want 6", s.Missing())
	}
	must(t, s.Sign(testNow, 100))
	z, err := s.Finish()
	must(t, err)
	checkZone(t, z, testNow)
}

// TestKeepSignatures counts what has to be signed after each kind of change.
func TestKeepSignatures(t *testing.T) {
	name := mustName(t, "example")
	a, b := testKey(t, 1), testKey(t, 2)
	lines := "a A 192.0.2.1\nb A 192.0.2.1\nc.d A 192.0.2.1\ne NS ns\nns.e A 192.0.2.1\n"
	const signed = 2 + 3 // SOA, DNSKEY, a, b, c.d
	one := map[Denial]Config{NSEC3: {NSEC3, []*PrivateKey{a}}, NSEC: {NSEC, []*PrivateKey{a}}}
	links := map[Denial]int{NSEC3: 6, NSEC: 5}
	sets := map[Denial]int{NSEC3: signed + 1, NSEC: signed}
	soa2 := "@ SOA ns1 admin 2 7200 600 3600000 60\n"
	for _, d := range denials() {
		all := sets[d] + links[d]
		first, made := signAll(t, newZone(t, name, setsOf(t, name, soaLine+lines), one[d]), one[d], nil, testNow)
		if made != all {
			t.Errorf("%s: %d signatures, want %d", d, made, all)
		}
		later := testNow.Add(time.Hour)
		for _, c := range []struct {
			what   string
			lines  string
			config Config
			want   int
		}{
			{"nothing", soaLine + lines, one[d], 0},
			{"the serial", soa2 + lines, one[d], 1},
			{"the minimum of the SOA, which is the TTL of the chain", "@ SOA ns1 admin 2 7200 600 3600000 61\n" + lines, one[d], 1 + links[d]},
			{"the data of a set", soaLine + "a A 192.0.2.2\nb A 192.0.2.1\nc.d A 192.0.2.1\ne NS ns\n", one[d], 1},
			{"the TTL of a set", soaLine + "a 60 A 192.0.2.1\nb A 192.0.2.1\nc.d A 192.0.2.1\ne NS ns\n", one[d], 1},
			{"the NS records of a delegation", soaLine + "a A 192.0.2.1\nb A 192.0.2.1\nc.d A 192.0.2.1\ne NS other\n", one[d], 0},
			{"a new type", soaLine + lines + "a AAAA ::1\n", one[d], 2},
			{"a new name", soaLine + lines + "c A 192.0.2.1\n", one[d], 3},
			{"one name less", soaLine + "b A 192.0.2.1\nc.d A 192.0.2.1\ne NS ns\n", one[d], 1},
			{"case of the names", soaLine + "A A 192.0.2.1\nB A 192.0.2.1\nC.D A 192.0.2.1\nE NS ns\n", one[d], 0},
			{"another key", soaLine + lines, Config{d, []*PrivateKey{b}}, all},
		} {
			zone := newZone(t, name, setsOf(t, name, c.lines), c.config)
			z, made := signAll(t, zone, c.config, first, later)
			if made != c.want {
				t.Errorf("%s, %s: %d signatures, want %d", d, c.what, made, c.want)
			}
			checkZone(t, z, later)
		}
		if n := len(slices.Compact(first.times())); n != 1 {
			t.Errorf("%s: the first zone has signatures of %d times", d, n)
		}

		// A change of key: both sign, and then only the new one does. The DNSKEY set changes each time.
		both := Config{d, []*PrivateKey{a, b}}
		second, made := signAll(t, newZone(t, name, setsOf(t, name, soaLine+lines), both), both, first, later)
		if want := all + 1; made != want {
			t.Errorf("%s: %d signatures with two keys, want %d", d, made, want)
		}
		checkZone(t, second, later)
		last := Config{d, []*PrivateKey{b}}
		third, made := signAll(t, newZone(t, name, setsOf(t, name, soaLine+lines), last), last, second, later)
		if made != 1 || len(third.all()) != all {
			t.Errorf("%s: %d of %d signatures without the first key, want 1 of %d", d, made, len(third.all()), all)
		}
		checkZone(t, third, later)

		// The same zone, with a key that does not sign any more but is still published.
		z, made := signAll(t, second.zone, last, second, later)
		if made != 0 {
			t.Errorf("%s: %d signatures for the same zone with a key less", d, made)
		}
		checkZone(t, z, later)

		// The other kind of chain. NSEC3 has one more set.
		other := one[1-d]
		z, made = signAll(t, newZone(t, name, setsOf(t, name, soaLine+lines), other), other, first, later)
		if want := links[1-d] + max(0, sets[1-d]-sets[d]); made != want {
			t.Errorf("from %s to the other: %d signatures, want %d", d, made, want)
		}
		checkZone(t, z, later)
	}

	// Both of these zones have the name b.a.example and the next one, with the same NSEC record, which is
	// not of the same zone.
	const pair = "b.a.example. A 192.0.2.1\nc.a.example. A 192.0.2.1\nd.a.example. A 192.0.2.1\n"
	parent := signedZone(t, "example", soaLine+pair, one[NSEC])
	child := mustName(t, "a.example")
	z, made := signAll(t, newZone(t, child, setsOf(t, child, soaLine+pair), one[NSEC]), one[NSEC], parent, testNow)
	if made != len(z.all()) {
		t.Errorf("%d of %d signatures for a zone below", made, len(z.all()))
	}
	checkZone(t, z, testNow)

	other := mustName(t, "example.org")
	z = signedZone(t, "example", soaLine, one[NSEC])
	if _, made := signAll(t, newZone(t, other, setsOf(t, other, soaLine), one[NSEC]), one[NSEC], z, testNow); made != 3 {
		t.Errorf("%d signatures for another zone, want 3", made)
	}
}

// TestRenew signs a zone at three times, and renews it in parts.
func TestRenew(t *testing.T) {
	const day = 24 * time.Hour
	name := mustName(t, "example")
	config := Config{NSEC3, []*PrivateKey{testKey(t, 1)}}
	zone := newZone(t, name, setsOf(t, name, soaLine+"a A 192.0.2.1\nb A 192.0.2.1\nc A 192.0.2.1\n"), config)
	s, err := Start(zone, config, nil)
	must(t, err)
	must(t, s.Sign(testNow.Add(2*day), 4))
	must(t, s.Sign(testNow, 3))
	must(t, s.Sign(testNow.Add(day), 3))
	first, err := s.Finish()
	must(t, err)

	now := testNow.Add(8*day + time.Hour)
	if left := first.TimeLeft(now); left != 6*day-time.Hour {
		t.Errorf("%s left", left)
	}
	s, err = Start(zone, config, first)
	must(t, err)
	if s.Missing() != 0 {
		t.Errorf("%d missing", s.Missing())
	}
	for _, c := range []struct {
		within time.Duration
		limit  int
		left   int
		want   time.Duration // how long the zone is good for then
	}{
		{5 * day, 10, 0, 6*day - time.Hour},      // none of them
		{6 * day, 0, 3, 6*day - time.Hour},       // none of the three that end first
		{8 * day, 2, 8, 6*day - time.Hour},       // two of them, although others come before in the zone
		{8 * day, 2, 6, 7*day - time.Hour},       // the last of them, and one of the next
		{8 * day, 2, 4, 8*day - time.Hour},       // the rest of these
		{8 * day, 100, 0, Validity},              // all
		{Validity, 1, 0, Validity},               // none again
		{Validity + time.Second, 1, 9, Validity}, // all
	} {
		left := s.Renew(now, c.within, c.limit)
		if s.Missing() > 0 {
			if _, err := s.Finish(); !errors.Is(err, ErrUnfinished) {
				t.Errorf("Finish with %d signatures missing: %v", s.Missing(), err)
			}
		}
		must(t, s.Sign(now, c.limit))
		good := Validity
		for _, sig := range s.z.all() {
			good = min(good, sig.TimeLeft(now))
		}
		if left != c.left || good != c.want {
			t.Errorf("Renew(%s, %d): %d left and %s, want %d and %s", c.within, c.limit, left, good, c.left, c.want)
		}
	}
	z, err := s.Finish()
	must(t, err)
	checkZone(t, z, now)
	if z.TimeLeft(now) != Validity {
		t.Errorf("the new zone has %s left", z.TimeLeft(now))
	}
	if first.TimeLeft(now) != 6*day-time.Hour {
		t.Error("the zone from before changed")
	}

	// The clock goes back: what is not good yet is the first to be made again.
	before := testNow.Add(-365 * day)
	s, err = Start(zone, config, z)
	must(t, err)
	if left := s.Renew(before, 7*day, 100); left != 0 || s.Missing() != 10 {
		t.Errorf("%d left and %d missing", left, s.Missing())
	}
	must(t, s.Sign(before, 100))
	z, err = s.Finish()
	must(t, err)
	checkZone(t, z, before)
}

// TestSignErrors has a key that stops working.
func TestSignErrors(t *testing.T) {
	failure := errors.New("no random numbers")
	k := *testKey(t, 1)
	works, sign := 3, k.sign
	k.sign = func(data []byte) ([]byte, error) {
		if works--; works < 0 {
			return nil, failure
		}
		return sign(data)
	}
	name := mustName(t, "example")
	config := Config{NSEC, []*PrivateKey{&k}}
	s, err := Start(newZone(t, name, setsOf(t, name, soaLine+"a A 192.0.2.1\n"), config), config, nil)
	must(t, err)
	if err := s.Sign(testNow, 100); !errors.Is(err, failure) || s.Missing() != 2 {
		t.Errorf("%v, %d missing, want 2", err, s.Missing())
	}
	works = 2
	must(t, s.Sign(testNow, 100))
	works = 1
	s.Renew(testNow.Add(Validity), time.Second, 100)
	if err := s.Sign(testNow.Add(Validity), 100); s.Missing() != 4 || !errors.Is(err, failure) {
		t.Errorf("Renew: %d missing, %v", s.Missing(), err)
	}
	if _, err := s.Finish(); !errors.Is(err, ErrUnfinished) {
		t.Errorf("Finish: %v", err)
	}
}

// TestZoneWithoutSOA has a zone that two edits at the same time left without a SOA. Its records are still
// signed, and the chain has a TTL of zero.
func TestZoneWithoutSOA(t *testing.T) {
	z := signedZone(t, "example", "@ NS ns.example.net.\n*.a A 192.0.2.1\n", Config{NSEC3, []*PrivateKey{testKey(t, 1)}})
	if ttl := z.Link(0).TTL(); ttl != 0 {
		t.Errorf("TTL %d", ttl)
	}
	if kind := checkAnswer(t, z, mustName(t, "b.a.example"), dns.TypeA); kind != "positive" {
		t.Errorf("the answer is %q", kind)
	}
	if got := z.Keys(); len(got) != 1 || got[0] != testKey(t, 1).Public() || z.Zone() != z.zone {
		t.Errorf("keys %v", got)
	}
}

// TestShared edits a zone many times: the signatures that stay are there only once, and the ones that are
// out of use do not pile up.
func TestShared(t *testing.T) {
	name := mustName(t, "example")
	config := Config{NSEC3, []*PrivateKey{testKey(t, 1)}}
	lines := ""
	for i := range 700 {
		lines += fmt.Sprintf("h%d A 192.0.2.1\n", i)
	}
	fixed := setsOf(t, name, lines)
	zone := func(i int) *dns.Zone {
		top := fmt.Sprintf("@ SOA ns1 admin %d 7200 600 3600000 60\n", i)
		return newZone(t, name, append(setsOf(t, name, top+fmt.Sprintf("new A 192.0.2.%d\n", i&255)), fixed...), config)
	}
	z, all := signAll(t, zone(0), config, nil, testNow)
	for i := range 300 {
		next, made := signAll(t, zone(1+i), config, z, testNow.Add(time.Duration(i)*time.Minute))
		if made != 2 {
			t.Fatalf("edit %d made %d signatures", i, made)
		}
		shared, kept := 0, 0
		entrySize := 2 + signatureLen
		for _, b := range next.signatures.blocks {
			kept += len(b) / entrySize
			if slices.ContainsFunc(z.signatures.blocks, func(o []byte) bool { return len(o) > 0 && len(b) > 0 && &o[0] == &b[0] }) {
				shared += len(b) / entrySize
			}
		}
		if shared < all-blockLen || kept > all*4/3 {
			t.Fatalf("edit %d: %d signatures in memory and %d of them shared, of %d", i, kept, shared, all)
		}
		z = next
	}
	checkZone(t, z, testNow.Add(5*time.Hour))
	// Half of the zone changes at once.
	config.Denial = NSEC
	next, _ := signAll(t, newZone(t, name, append(setsOf(t, name, soaLine), fixed...), config), config, z, testNow)
	checkZone(t, next, testNow.Add(5*time.Hour))
}

// TestConcurrentReads uses a zone while the next one is made from it, for the race detector.
func TestConcurrentReads(t *testing.T) {
	name := mustName(t, "example.com")
	config := Config{NSEC3, []*PrivateKey{testKey(t, 1)}}
	zone := newZone(t, name, setsOf(t, name, hardZone), config)
	z, _ := signAll(t, zone, config, nil, testNow)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range z.NumLinks() {
			l, _ := z.Find(z.zone.NameAt(i % z.zone.NumNames()).Name)
			l.AppendData(l.Signatures().At(0).AppendData(nil, name))
		}
	}()
	s, err := Start(zone, config, z)
	must(t, err)
	s.Renew(testNow.Add(24*time.Hour), Validity, 1000)
	if err := s.Sign(testNow.Add(24*time.Hour), 1000); err != nil {
		t.Error(err)
	}
	<-done
}
