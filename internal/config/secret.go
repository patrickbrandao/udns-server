package config

import (
	"crypto/subtle"
	"fmt"
	"io"
	"log/slog"
)

// Redacted is what a set Secret shows in place of its value.
const Redacted = "[redacted]"

// Secret holds a secret configuration value. Printing it with fmt, encoding it as
// JSON or text, or logging it with log/slog shows Redacted, never the value. Only
// Reveal returns the value.
//
// The value sits behind a pointer to a string. fmt calls the methods of Secret
// only when it can reach them; inside an unexported field, such as a Config kept in
// a private field of another struct, it prints the fields by reflection instead,
// and it prints a pointer to a string as an address, with every verb, never the
// string it points to.
type Secret struct {
	v *string
}

// NewSecret returns a Secret holding value.
func NewSecret(value string) Secret {
	if value == "" {
		return Secret{}
	}
	return Secret{v: &value}
}

// Reveal returns the secret value. Call it only where the value is used, never to
// show or log it.
func (s Secret) Reveal() string {
	if s.v == nil {
		return ""
	}
	return *s.v
}

// IsSet reports whether the secret has a value.
func (s Secret) IsSet() bool {
	return s.v != nil
}

// Equal reports, in constant time, whether two secrets hold the same value.
func (s Secret) Equal(other Secret) bool {
	return subtle.ConstantTimeCompare([]byte(s.Reveal()), []byte(other.Reveal())) == 1
}

// String returns Redacted for a set secret and "" otherwise.
func (s Secret) String() string {
	if s.IsSet() {
		return Redacted
	}
	return ""
}

// GoString redacts the value for the %#v verb.
func (s Secret) GoString() string {
	return fmt.Sprintf("config.Secret(%q)", s.String())
}

// Format redacts the value for every fmt verb.
func (s Secret) Format(f fmt.State, verb rune) {
	if verb == 'v' && f.Flag('#') {
		_, _ = io.WriteString(f, s.GoString())
		return
	}
	_, _ = io.WriteString(f, s.String())
}

// MarshalText redacts the value in JSON, YAML and other text encodings.
func (s Secret) MarshalText() ([]byte, error) {
	return []byte(s.String()), nil
}

// LogValue redacts the value in log/slog records.
func (s Secret) LogValue() slog.Value {
	return slog.StringValue(s.String())
}
