package config_test

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/config"
)

// wrapper keeps the configuration by value in an unexported field, as another
// package would.
type wrapper struct {
	cfg config.Config
}

func TestSecretInAnotherPackage(t *testing.T) {
	const value = "0123456789abcdef0123456789abcdef-external"
	w := wrapper{}
	w.cfg.Sync.GroupSecret = config.NewSecret(value)
	w.cfg.Backup.S3.SecretKey = config.NewSecret(value)

	var out []string
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		out = append(out, fmt.Sprintf(verb, w), fmt.Sprintf(verb, &w))
	}
	var buf bytes.Buffer
	slog.New(slog.NewTextHandler(&buf, nil)).Info("x", "w", w)
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("x", "w", w)
	out = append(out, buf.String())

	hexValue := fmt.Sprintf("%x", value)
	for _, s := range out {
		if strings.Contains(s, value) || strings.Contains(s, hexValue) {
			t.Errorf("the secret is shown: %s", s)
		}
	}
	if w.cfg.Sync.GroupSecret.Reveal() != value {
		t.Error("Reveal")
	}
}
