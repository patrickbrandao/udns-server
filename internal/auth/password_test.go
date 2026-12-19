package auth

import (
	"testing"
)

func TestParseVerifierMemoryMinimum(t *testing.T) {
	t.Parallel()

	salt := random(saltSize)
	hash := random(hashSize)

	for _, tc := range []struct {
		name    string
		memory  uint32
		threads uint8
		wantOK  bool
	}{
		{name: "zero memory", memory: 0, threads: 1, wantOK: false},
		{name: "below 8*p for p=1", memory: 7, threads: 1, wantOK: false},
		{name: "exact 8*p for p=1", memory: 8, threads: 1, wantOK: true},
		{name: "below 8*p for p=2", memory: 15, threads: 2, wantOK: false},
		{name: "exact 8*p for p=2", memory: 16, threads: 2, wantOK: true},
		{name: "below 8*p for p=4", memory: 31, threads: 4, wantOK: false},
		{name: "exact 8*p for p=4", memory: 32, threads: 4, wantOK: true},
		{name: "above max memory", memory: maxParams.memory + 1, threads: 1, wantOK: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			v := &verifier{
				params: params{memory: tc.memory, time: 1, threads: tc.threads},
				salt:   salt,
				hash:   hash,
			}
			got := parseVerifier(v.encode())
			if (got != nil) != tc.wantOK {
				t.Fatalf("parseVerifier(m=%d,p=%d) = %v, wantOK=%t", tc.memory, tc.threads, got != nil, tc.wantOK)
			}
		})
	}
}
