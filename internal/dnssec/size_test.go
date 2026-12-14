package dnssec

import (
	"fmt"
	"runtime"
	"testing"
)

// TestSize compares what SizeOf says before a zone is signed with what it is then.
func TestSize(t *testing.T) {
	name := mustName(t, "example.com")
	a, b := testKey(t, 1), testKey(t, 2)
	for _, d := range denials() {
		one, two := Config{d, []*PrivateKey{a}}, Config{d, []*PrivateKey{a, b}}
		var before *Zone
		for i, lines := range []string{hardZone, soaLine, soaLine + "a.b.c.d A 192.0.2.1\nx.b.c.d A 192.0.2.1\n", "a A 192.0.2.1\n"} {
			zone := newZone(t, name, setsOf(t, name, lines), one)
			size := SizeOf(zone, d, 1)
			z, made := signAll(t, zone, one, nil, testNow)
			if size != z.Size() || size.Signatures() != made || size.Beyond(Size{}) != made {
				t.Errorf("%s, zone %d: %+v, want %+v and %d signatures", d, i, size, z.Size(), made)
			}
			// With another key, only the signatures of it are new.
			zone = newZone(t, name, setsOf(t, name, lines), one)
			size = SizeOf(zone, d, 2)
			if got := size.Beyond(z.Size()); got != made {
				t.Errorf("%s, zone %d, with another key: %d signatures more, want %d", d, i, got, made)
			}
			zone = newZone(t, name, setsOf(t, name, lines), two)
			z, _ = signAll(t, zone, two, z, testNow)
			if size := SizeOf(zone, d, 2); size != z.Size() || size.Signatures() != 2*made {
				t.Errorf("%s, zone %d, with two keys: %+v, want %+v", d, i, size, z.Size())
			}
			// Nothing of the chain serves for the other denial.
			other := SizeOf(zone, 1-d, 2)
			if got, want := other.Beyond(z.Size()), other.Signatures()-2*min(other.Sets, size.Sets); got != want {
				t.Errorf("%s, zone %d, to the other denial: %d signatures more, want %d", d, i, got, want)
			}
			before = z
		}
		runtime.KeepAlive(before)

		// The memory that is said is the one that is taken.
		lines := soaLine
		for i := range 3000 {
			lines += fmt.Sprintf("%d.a%d A 192.0.2.1\n", i, i)
		}
		zone := newZone(t, name, setsOf(t, name, lines), one)
		start := heap()
		z, _ := signAll(t, zone, one, nil, testNow)
		taken := int64(heap() - start) //nolint:gosec // G115: a few hundred KB
		if said := z.Size().Memory(); taken > said*11/10 || taken < said*9/10 {
			t.Errorf("%s: %d bytes, and it took %d", d, said, taken)
		}
		runtime.KeepAlive(z)
		runtime.KeepAlive(zone)
	}
}
