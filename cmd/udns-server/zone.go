package main

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

type zoneActionRequest struct {
	Zone string `json:"zone"`
}

type zoneActionResult struct {
	Zone   string `json:"zone"`
	Action string `json:"action"`
	Sent   int    `json:"sent,omitempty"`
	Serial uint32 `json:"serial,omitempty"`
	State  string `json:"state,omitempty"`
	Error  string `json:"error,omitempty"`
}

func (s *server) handleZoneResyncLocal(ctx context.Context, rawZone string) zoneActionResult {
	res := zoneActionResult{Zone: strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawZone)), "."), Action: "resync"}
	z, err := dns.ParseName(rawZone)
	if err != nil || z.IsRoot() {
		res.Error = "invalid zone name"
		return res
	}
	if s.transfers == nil {
		res.Error = "transfer manager is not active on this server"
		return res
	}
	if err := s.transfers.ResyncNow(ctx, z); err != nil {
		res.Error = err.Error()
		return res
	}
	if st, ok, err := s.db.SecondaryState(ctx, z); err == nil && ok {
		res.Serial = st.Serial
		res.State = st.State
	}
	_, _ = s.db.RecordAudit(ctx, store.AuditEntry{
		Origin: string(store.SourceCLI),
		Action: "zone.resync",
		Target: res.Zone,
		Detail: fmt.Sprintf("serial=%d state=%s", res.Serial, res.State),
	})
	return res
}

func (s *server) handleZoneNotifyLocal(ctx context.Context, rawZone string) zoneActionResult {
	res := zoneActionResult{Zone: strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawZone)), "."), Action: "notify"}
	z, err := dns.ParseName(rawZone)
	if err != nil || z.IsRoot() {
		res.Error = "invalid zone name"
		return res
	}
	if s.transfers == nil {
		res.Error = "transfer manager is not active on this server"
		return res
	}
	sent, err := s.transfers.NotifyZone(ctx, z)
	res.Sent = sent
	if err != nil {
		res.Error = err.Error()
		return res
	}
	_, _ = s.db.RecordAudit(ctx, store.AuditEntry{
		Origin: string(store.SourceCLI),
		Action: "zone.notify",
		Target: res.Zone,
		Detail: fmt.Sprintf("sent=%d", sent),
	})
	return res
}

func runZoneResync(sys *system, args []string) int {
	return runZoneAction(sys, args, "zone resync", localZoneResync,
		"Trigger an immediate refresh/AXFR for a secondary or secondary_catalog zone on the running server.")
}

func runZoneNotify(sys *system, args []string) int {
	return runZoneAction(sys, args, "zone notify", localZoneNotify,
		"Send a manual DNS NOTIFY (RFC 1996) for a primary or catalog zone from the running server.")
}

func runZoneAction(sys *system, args []string, cmdName, endpoint, summary string) int {
	fs := newFlagSet(cmdName, "[--config <file>] [--json] <zone>", summary)
	fs.argument = "<zone>"
	path := fs.configFlag()
	asJSON := fs.jsonFlag()
	if code, done := fs.parse(sys, args); done {
		return code
	}
	if code, done := fs.checkConfig(sys, *path); done {
		return code
	}
	cfg, _, err := sys.loadConfig(*path)
	if err != nil {
		printf(sys.stderr, "%s %s: %v\n", programName, cmdName, err)
		return exitFailure
	}
	ctx, cancel := context.WithTimeout(context.Background(), localTime)
	defer cancel()

	var res zoneActionResult
	if askErr := localDoJSON(ctx, filepath.Join(cfg.DataDir, localSocket), http.MethodPost, endpoint,
		zoneActionRequest{Zone: fs.value}, &res); askErr != nil {
		res = zoneActionResult{
			Zone:   fs.value,
			Action: strings.TrimPrefix(cmdName, "zone "),
			Error:  fmt.Sprintf("cannot reach running server over local socket: %v", askErr),
		}
	}
	if *asJSON {
		code := exitOK
		if res.Error != "" {
			code = exitFailure
		}
		return writeJSON(sys, cmdName, res, code)
	}
	if res.Error != "" {
		printf(sys.stderr, "%s %s: %s\n", programName, cmdName, res.Error)
		return exitFailure
	}
	if endpoint == localZoneNotify {
		printf(sys.stdout, "%s: sent NOTIFY to %d target(s)\n", res.Zone, res.Sent)
	} else {
		printf(sys.stdout, "%s: resynchronized (serial %d, state %s)\n", res.Zone, res.Serial, res.State)
	}
	return exitOK
}
