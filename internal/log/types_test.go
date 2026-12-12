package log

import (
	"context"
	"reflect"
	"testing"
	"time"
)

func contextWithTimeout(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}

func TestParseLevel(t *testing.T) {
	for _, tt := range []struct {
		in   string
		want Level
	}{
		{"debug", LevelDebug}, {"INFO", LevelInfo}, {" warn ", LevelWarn}, {"warning", LevelWarn}, {"error", LevelError},
	} {
		got, err := ParseLevel(tt.in)
		if err != nil || got != tt.want {
			t.Errorf("ParseLevel(%q) = %v, %v; want %v", tt.in, got, err, tt.want)
		}
		if got.String() == "" {
			t.Errorf("empty name for %v", got)
		}
	}
	if _, err := ParseLevel("verbose"); err == nil {
		t.Error("ParseLevel accepted an unknown level")
	}
	if s := Level(9).String(); s != "level(9)" {
		t.Errorf("String() = %q", s)
	}
}

func TestTypeString(t *testing.T) {
	want := map[Type]string{TypeService: "service", TypeQuery: "query", TypeDebug: "debug", TypeSecurity: "security", Type(9): "type(9)"}
	for typ, name := range want {
		if typ.String() != name {
			t.Errorf("%d.String() = %q, want %q", typ, typ.String(), name)
		}
	}
}

func TestParseDestinations(t *testing.T) {
	got, err := ParseDestinations(" stdout, FILE,syslog-remote,,stdout,syslog")
	if err != nil {
		t.Fatal(err)
	}
	want := []Destination{DestStdout, DestFile, DestSyslogRemote, DestSyslog}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if got, err := ParseDestinations(""); err != nil || len(got) != 0 {
		t.Errorf("empty list = %v, %v", got, err)
	}
	if _, err := ParseDestinations("stdout,journal"); err == nil {
		t.Error("accepted an unknown destination")
	}
}
