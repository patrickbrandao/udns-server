package dns

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func TestAudit100VerifyZONEMDDuplicateSchemeAlg(t *testing.T) {
	origin := mustName(t, "example.com.")
	soa, err := ParseRRset(origin, TypeSOA, 3600, []string{"ns1 admin 2026122701 3600 600 86400 300"}, origin)
	must(t, err)
	ns, err := ParseRRset(origin, TypeNS, 3600, []string{"ns1.example.com."}, origin)
	must(t, err)
	a, err := ParseRRset(mustName(t, "ns1.example.com."), TypeA, 3600, []string{"192.0.2.1"}, origin)
	must(t, err)

	baseZone, _ := NewZone(origin, []RRset{soa, ns, a})
	valid384, err := ComputeZONEMD(baseZone, ZONEMDSchemeSimple, ZONEMDHashSHA384)
	must(t, err)
	valid512, err := ComputeZONEMD(baseZone, ZONEMDSchemeSimple, ZONEMDHashSHA512)
	must(t, err)

	corrupt384 := bytes.Clone(valid384)
	corrupt384[len(corrupt384)-1] ^= 0xff

	staleSerial384 := bytes.Clone(valid384)
	binary.BigEndian.PutUint32(staleSerial384[0:4], 2026122700)

	corrupt512 := bytes.Clone(valid512)
	corrupt512[len(corrupt512)-1] ^= 0xff

	t.Run("duplicate (1,1) fails even when one digest matches", func(t *testing.T) {
		zmd, err := NewRRset(origin, TypeZONEMD, 3600, [][]byte{valid384, corrupt384})
		must(t, err)
		z, _ := NewZone(origin, []RRset{soa, ns, a, zmd})
		if err := VerifyZONEMD(z); !errors.Is(err, ErrZONEMDMismatch) {
			t.Fatalf("VerifyZONEMD(duplicate 1,1) = %v, want ErrZONEMDMismatch", err)
		}
	})

	t.Run("duplicate (1,1) with stale serial sibling still fails", func(t *testing.T) {
		zmd, err := NewRRset(origin, TypeZONEMD, 3600, [][]byte{valid384, staleSerial384})
		must(t, err)
		z, _ := NewZone(origin, []RRset{soa, ns, a, zmd})
		if err := VerifyZONEMD(z); !errors.Is(err, ErrZONEMDMismatch) {
			t.Fatalf("VerifyZONEMD(duplicate 1,1 with stale serial) = %v, want ErrZONEMDMismatch", err)
		}
	})

	t.Run("duplicate (1,1) plus unique valid (1,2) validates via (1,2)", func(t *testing.T) {
		zmd, err := NewRRset(origin, TypeZONEMD, 3600, [][]byte{valid384, corrupt384, valid512})
		must(t, err)
		z, _ := NewZone(origin, []RRset{soa, ns, a, zmd})
		if err := VerifyZONEMD(z); err != nil {
			t.Fatalf("VerifyZONEMD(duplicate 1,1 + unique valid 1,2) = %v, want nil", err)
		}
	})

	t.Run("duplicate (1,1) plus unique invalid (1,2) fails", func(t *testing.T) {
		zmd, err := NewRRset(origin, TypeZONEMD, 3600, [][]byte{valid384, corrupt384, corrupt512})
		must(t, err)
		z, _ := NewZone(origin, []RRset{soa, ns, a, zmd})
		if err := VerifyZONEMD(z); !errors.Is(err, ErrZONEMDMismatch) {
			t.Fatalf("VerifyZONEMD(duplicate 1,1 + unique invalid 1,2) = %v, want ErrZONEMDMismatch", err)
		}
	})
}
