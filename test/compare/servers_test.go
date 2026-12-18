package main

import (
	"strings"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/log"
)

func TestProblemsLogIgnoresSecurity(t *testing.T) {
	t.Parallel()

	p := &problems{}
	p.Log(log.TypeSecurity, log.LevelWarn, "dns update without tsig", log.String("zone", "example."))
	p.Log(log.TypeSecurity, log.LevelError, "tsig authentication failed")

	if got := p.all(); len(got) != 0 {
		t.Fatalf("expected TypeSecurity logs to be ignored, got %v", got)
	}

	p.Log(log.TypeService, log.LevelError, "listener read failed", log.String("op", "udp"))
	p.Log(log.TypeQuery, log.LevelInfo, "unexpected query log")
	p.Log(log.TypeDebug, log.LevelDebug, "unexpected debug log")

	got := p.all()
	if len(got) != 3 {
		t.Fatalf("expected 3 recorded lines for non-security log types, got %d: %v", len(got), got)
	}
	if !strings.Contains(got[0], "error listener read failed") || !strings.Contains(got[0], "op=") {
		t.Errorf("unexpected service log line: %q", got[0])
	}
	if !strings.Contains(got[1], "info unexpected query log") {
		t.Errorf("unexpected query log line: %q", got[1])
	}
	if !strings.Contains(got[2], "debug unexpected debug log") {
		t.Errorf("unexpected debug log line: %q", got[2])
	}
}
