package dnssec

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func TestGenerateKey(t *testing.T) {
	a, err := GenerateKey()
	must(t, err)
	b, err := GenerateKey(a.Public())
	must(t, err)
	if a.Public() == b.Public() || a.Public().Tag() == b.Public().Tag() {
		t.Error("two keys are the same")
	}
	again, err := ParsePrivateKey(a.Secret())
	must(t, err)
	if again.Public() != a.Public() || !bytes.Equal(again.Secret(), a.Secret()) {
		t.Error("the key that was stored is another")
	}
	public, err := ParsePublicKey(a.Public().AppendData(nil))
	must(t, err)
	if public != a.Public() {
		t.Error("the public key that was read is another")
	}
}

// TestGenerateKeyTag makes the first keys have a tag that is in use.
func TestGenerateKeyTag(t *testing.T) {
	ecdsaKey := func(n byte) *ecdsa.PrivateKey {
		k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), testKey(t, n).Secret())
		must(t, err)
		return k
	}
	list := []*ecdsa.PrivateKey{ecdsaKey(1), ecdsaKey(2), ecdsaKey(3)}
	k, err := generateKey([]PublicKey{testKey(t, 2).Public(), testKey(t, 1).Public()}, func() (*ecdsa.PrivateKey, error) {
		k := list[0]
		list = list[1:]
		return k, nil
	})
	must(t, err)
	if k.Public() != testKey(t, 3).Public() {
		t.Errorf("the key is %s", k)
	}
	failure := errors.New("no random numbers")
	if _, err := generateKey(nil, func() (*ecdsa.PrivateKey, error) { return nil, failure }); !errors.Is(err, failure) {
		t.Errorf("error %v", err)
	}
	if _, err := generateKey(nil, func() (*ecdsa.PrivateKey, error) { return &ecdsa.PrivateKey{}, nil }); !errors.Is(err, ErrPrivateKey) {
		t.Errorf("error %v with an empty key", err)
	}
}

func TestParseKeyErrors(t *testing.T) {
	order, err := hex.DecodeString("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551") // of the curve: one above the last key
	must(t, err)
	secret := testKey(t, 1).Secret()
	for what, secret := range map[string][]byte{
		"none": nil, "short": secret[1:], "long": append([]byte{0}, secret...), "zero": make([]byte, 32), "too large": order,
	} {
		if _, err := ParsePrivateKey(secret); !errors.Is(err, ErrPrivateKey) {
			t.Errorf("%s private key: %v", what, err)
		}
	}
	good := testKey(t, 1).Public().AppendData(nil)
	change := func(at int, b byte) []byte {
		data := bytes.Clone(good)
		data[at] = b
		return data
	}
	for what, data := range map[string][]byte{
		"none": nil, "short": good[:len(good)-1], "long": append(bytes.Clone(good), 0), "another algorithm": change(3, 8),
		"another protocol": change(2, 2), "of a zone, without SEP": change(1, 0), "revoked": change(1, 0x81),
		"not a point of the curve": change(10, good[10]^1), "zeros": append(bytes.Clone(good[:4]), make([]byte, 64)...),
	} {
		if _, err := ParsePublicKey(data); !errors.Is(err, ErrPublicKey) {
			t.Errorf("public key, %s: %v", what, err)
		}
	}
}

// TestKeyCopies changes what was given to the package and what came from it.
func TestKeyCopies(t *testing.T) {
	secret := testKey(t, 1).Secret()
	k, err := ParsePrivateKey(secret)
	must(t, err)
	clear(secret)
	clear(k.Secret())
	if !bytes.Equal(k.Secret(), testKey(t, 1).Secret()) {
		t.Error("the secret changed")
	}
	z := signedZone(t, "example", soaLine, Config{Keys: []*PrivateKey{k}})
	checkZone(t, z, testNow)
	z.Keys()[0] = PublicKey{}
	if z.Keys()[0] != k.Public() {
		t.Error("the keys of the zone changed")
	}
}

// TestSecretIsNotShown looks for the secret in all that fmt and JSON write of what has it.
func TestSecretIsNotShown(t *testing.T) {
	k, err := GenerateKey()
	must(t, err)
	secret := k.Secret()
	name := mustName(t, "example")
	config := Config{Keys: []*PrivateKey{k}}
	signing, err := Start(newZone(t, name, setsOf(t, name, soaLine), config), config, nil)
	must(t, err)
	must(t, signing.Sign(testNow, 2))
	type holder struct {
		Key     PrivateKey
		Pointer *PrivateKey
		key     PrivateKey
		pointer *PrivateKey
		list    []*PrivateKey
		byName  map[string]PrivateKey
		any     any
	}
	var texts []string
	for _, v := range []any{
		k, *k, config, &config, signing, *signing, []*PrivateKey{k}, map[PublicKey]*PrivateKey{k.Public(): k},
		holder{*k, k, *k, k, []*PrivateKey{k}, map[string]PrivateKey{"k": *k}, k},
	} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "% x", "%d", "%o", "%b", "%c", "%U", "%t"} {
			texts = append(texts, fmt.Sprintf(verb, v))
		}
		if j, err := json.Marshal(v); err == nil {
			texts = append(texts, string(j))
		}
	}
	if _, err := ParsePrivateKey(append(secret, 1)); err != nil {
		texts = append(texts, err.Error())
	}
	part := secret[8:16]
	forms := []string{
		string(part), hex.EncodeToString(part), strings.ToUpper(hex.EncodeToString(part)), fmt.Sprintf("% x", part),
		strings.Trim(fmt.Sprintf("%d", part), "[]"), strings.Trim(fmt.Sprintf("%o", part), "[]"), strings.Trim(fmt.Sprintf("%b", part), "[]"),
		strings.Trim(fmt.Sprintf("%#v", part), "[]byte{}"), strings.Trim(fmt.Sprintf("%U", part), "[]"),
		base64.StdEncoding.EncodeToString(secret)[:24], new(big.Int).SetBytes(secret).String(), // as the field of the key in crypto/ecdsa
	}
	found := func(text string) bool {
		for _, form := range forms {
			if strings.Contains(text, form) {
				return true
			}
		}
		return false
	}
	for _, text := range texts {
		if found(text) {
			t.Fatalf("the secret is in %q", text)
		}
	}
	// The same search finds it where it is shown.
	if !found(fmt.Sprintf("%v", struct{ b []byte }{secret})) {
		t.Error("the search does not find a secret that is shown")
	}
	if got, want := fmt.Sprintf("%v %s %#v", k, *k, k), fmt.Sprintf("%[1]s %[1]s %[1]s", k.Public()); got != want {
		t.Errorf("the key is written as %q, want %q", got, want)
	}
}

// FuzzParseKeys reads keys as they come from the database.
func FuzzParseKeys(f *testing.F) {
	k := testKey(f, 1)
	f.Add(k.Secret())
	f.Add(k.Public().AppendData(nil))
	f.Fuzz(func(t *testing.T, data []byte) {
		before := bytes.Clone(data)
		if k, err := ParsePrivateKey(data); err == nil && !bytes.Equal(k.Secret(), data) {
			t.Errorf("private key %x, read as %x", data, k.Secret())
		}
		if k, err := ParsePublicKey(data); err == nil {
			if !bytes.Equal(k.AppendData(nil), data) {
				t.Errorf("public key %x, read as %x", data, k.AppendData(nil))
			}
			must(t, dns.ValidateData(dns.TypeDNSKEY, data))
			must(t, dns.ValidateData(dns.TypeDS, k.DS(dns.Name{})))
		}
		if !bytes.Equal(before, data) {
			t.Error("the data changed")
		}
	})
}

func TestPrivateKeyClearAndSecretHygiene(t *testing.T) {
	// Safe on nil and zero-value PrivateKey.
	var nilKey *PrivateKey
	nilKey.Clear()
	(&PrivateKey{}).Clear()

	allZero := func(b []byte) bool {
		for _, v := range b {
			if v != 0 {
				return false
			}
		}
		return true
	}

	cases := []struct {
		name string
		alg  uint8
		bits int
	}{
		{"ECDSA-P256", AlgECDSAP256SHA256, 0},
		{"ECDSA-P384", AlgECDSAP384SHA384, 0},
		{"ED25519", AlgED25519, 0},
		{"ED448", AlgED448, 0},
		{"RSASHA256", AlgRSASHA256, 2048},
		{"RSASHA512", AlgRSASHA512, 2048},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k, err := GenerateKeyWithAlgorithm(tc.alg, tc.bits)
			must(t, err)
			before := k.Secret()
			if len(before) == 0 || allZero(before) {
				t.Fatalf("secret before Clear() unexpectedly empty/zero")
			}
			k.Clear()
			after := k.Secret()
			if len(after) != len(before) || !allZero(after) {
				t.Fatalf("secret after Clear() not zeroed: len=%d", len(after))
			}
			// Idempotent second call must not panic, and signing must fail with ErrPrivateKey.
			k.Clear()
			if !allZero(k.Secret()) {
				t.Fatal("secret not zero after second Clear()")
			}
			if _, err := k.sign([]byte("test")); !errors.Is(err, ErrPrivateKey) {
				t.Fatalf("sign after Clear() = %v, want ErrPrivateKey", err)
			}
		})
	}

	// Verify generateKeyWith calls Clear() on keys discarded due to key-tag collision.
	t.Run("tag_collision_clears_discarded_keys", func(t *testing.T) {
		k1, err := ParsePrivateKey(testKey(t, 1).Secret())
		must(t, err)
		k2, err := ParsePrivateKey(testKey(t, 2).Secret())
		must(t, err)
		k3, err := ParsePrivateKey(testKey(t, 3).Secret())
		must(t, err)
		seq := []*PrivateKey{k1, k2, k3}
		idx := 0
		got, err := generateKeyWith([]PublicKey{k1.Public(), k2.Public()}, func() (*PrivateKey, error) {
			k := seq[idx]
			idx++
			return k, nil
		})
		must(t, err)
		if got != k3 {
			t.Fatalf("got key %s, want %s", got, k3)
		}
		if !allZero(k1.Secret()) || !allZero(k2.Secret()) {
			t.Fatal("discarded colliding keys were not cleared")
		}
		if allZero(k3.Secret()) {
			t.Fatal("returned key was unexpectedly cleared")
		}
		k3.Clear()
	})
}
