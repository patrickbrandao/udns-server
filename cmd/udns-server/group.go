package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// groupSecretBytes is the number of random bytes of a group secret.
const groupSecretBytes = 32

// groupSecretResult is the output of group secret --json. The field name is part of the
// command line contract.
type groupSecretResult struct {
	Secret string `json:"secret"`
}

// newGroupSecret returns groupSecretBytes random bytes from r, as 64 lowercase
// hexadecimal digits: one line, safe in YAML, in variables and in the shell, and
// longer than the 32 characters that sync.group_secret requires.
func newGroupSecret(r io.Reader) (string, error) {
	b := make([]byte, groupSecretBytes)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func runGroupSecret(sys *system, args []string) int {
	fs := newFlagSet("group secret", "[--json]",
		"Generate a new group secret: 32 random bytes, printed as 64 hexadecimal digits.\n"+
			"Set the same value as sync.group_secret on every server of the group.")
	asJSON := fs.jsonFlag()
	if code, done := fs.parse(sys, args); done {
		return code
	}

	secret, err := newGroupSecret(rand.Reader)
	if err != nil {
		printf(sys.stderr, "%s group secret: cannot read random bytes: %v\n", programName, err)
		return exitFailure
	}
	if *asJSON {
		return writeJSON(sys, "group secret", groupSecretResult{Secret: secret}, exitOK)
	}
	if _, err := io.WriteString(sys.stdout, secret+"\n"); err != nil {
		printf(sys.stderr, "%s group secret: %v\n", programName, err)
		return exitFailure
	}
	return exitOK
}

// Local IPC & JSON output structures for udns-server group list|show|create|delete|attach|detach.

type cliRecordGroupItem struct {
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Disabled    bool      `json:"disabled"`
	AllowApexNS bool      `json:"allow_apex_ns"`
	RRsetCount  int       `json:"rrset_count"`
	ZoneCount   int       `json:"zone_count"`
	Version     string    `json:"version"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type cliGroupRRsetItem struct {
	Name     string   `json:"name"`
	Type     string   `json:"type"`
	TTL      uint32   `json:"ttl"`
	Records  []string `json:"records"`
	Merge    bool     `json:"merge"`
	Disabled bool     `json:"disabled"`
	Comment  string   `json:"comment,omitempty"`
}

type cliGroupZoneRef struct {
	Zone     string `json:"zone"`
	View     string `json:"view,omitempty"`
	Position int    `json:"position"`
}

type groupListRequest struct {
	Search string `json:"search,omitempty"`
}

type groupListResult struct {
	Items []cliRecordGroupItem `json:"items"`
	Error string               `json:"error,omitempty"`
}

type groupShowRequest struct {
	Name string `json:"name"`
}

type groupShowResult struct {
	Group  *cliRecordGroupItem `json:"group,omitempty"`
	RRsets []cliGroupRRsetItem `json:"rrsets,omitempty"`
	Zones  []cliGroupZoneRef   `json:"zones,omitempty"`
	Error  string              `json:"error,omitempty"`
}

type groupCreateRequest struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Disabled    bool   `json:"disabled,omitempty"`
	AllowApexNS bool   `json:"allow_apex_ns,omitempty"`
}

type groupCreateResult struct {
	Group *cliRecordGroupItem `json:"group,omitempty"`
	Error string              `json:"error,omitempty"`
}

type groupDeleteRequest struct {
	Name  string `json:"name"`
	Force bool   `json:"force,omitempty"`
}

type groupDeleteResult struct {
	Name    string `json:"name,omitempty"`
	Deleted bool   `json:"deleted"`
	Force   bool   `json:"force,omitempty"`
	Error   string `json:"error,omitempty"`
}

type groupAttachRequest struct {
	Group    string `json:"group"`
	Zone     string `json:"zone"`
	View     string `json:"view,omitempty"`
	Position *int   `json:"position,omitempty"`
}

type groupDetachRequest struct {
	Group       string `json:"group"`
	Zone        string `json:"zone"`
	View        string `json:"view,omitempty"`
	Materialize bool   `json:"materialize,omitempty"`
}

type groupLinkResult struct {
	Group        string   `json:"group,omitempty"`
	Zone         string   `json:"zone,omitempty"`
	View         string   `json:"view,omitempty"`
	RecordGroups []string `json:"record_groups,omitempty"`
	Materialized bool     `json:"materialized,omitempty"`
	Error        string   `json:"error,omitempty"`
}

func toCLIRecordGroupItem(g store.RecordGroupInfo) cliRecordGroupItem {
	createdAt := g.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.UnixMilli(int64(g.Version.Time)).UTC() //nolint:gosec // G115: HLC time uses 48 bits
	}
	updatedAt := g.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = time.UnixMilli(int64(g.Version.Time)).UTC() //nolint:gosec // G115: HLC time uses 48 bits
	}
	return cliRecordGroupItem{
		Name:        g.Name,
		Description: g.Description,
		Disabled:    g.Disabled,
		AllowApexNS: g.AllowApexNS,
		RRsetCount:  g.RRsetsCount,
		ZoneCount:   g.ZonesCount,
		Version:     g.Version.String(),
		CreatedAt:   createdAt.UTC(),
		UpdatedAt:   updatedAt.UTC(),
	}
}

func listRecordGroupsLocal(db database, req groupListRequest) groupListResult {
	groups := db.RecordGroups(strings.ToLower(strings.TrimSpace(req.Search)))
	items := make([]cliRecordGroupItem, 0, len(groups))
	for _, g := range groups {
		items = append(items, toCLIRecordGroupItem(g))
	}
	return groupListResult{Items: items}
}

func showRecordGroupLocal(ctx context.Context, db database, req groupShowRequest) groupShowResult {
	name := strings.TrimSpace(req.Name)
	if !dns.ValidRecordGroupName(name) {
		return groupShowResult{Error: fmt.Sprintf("record group %q not found", name)}
	}
	g, ok := db.RecordGroup(name)
	if !ok {
		return groupShowResult{Error: fmt.Sprintf("record group %q not found", name)}
	}
	sets, err := db.GroupRRsets(ctx, name, "", 0)
	if err != nil {
		return groupShowResult{Error: err.Error()}
	}
	rrsets := make([]cliGroupRRsetItem, 0, len(sets))
	for _, s := range sets {
		rrsets = append(rrsets, cliGroupRRsetItem{
			Name:     s.Owner,
			Type:     s.Type.String(),
			TTL:      s.TTL,
			Records:  slices.Clone(s.Records),
			Merge:    s.Meta.Merge,
			Disabled: s.Meta.Disabled,
			Comment:  s.Meta.Comment,
		})
	}
	linked := db.GroupZones(name)
	zones := make([]cliGroupZoneRef, 0, len(linked))
	for _, ref := range linked {
		zones = append(zones, cliGroupZoneRef{
			Zone:     strings.TrimSuffix(ref.Zone.Lower().String(), "."),
			View:     ref.View,
			Position: ref.Position,
		})
	}
	item := toCLIRecordGroupItem(g)
	return groupShowResult{Group: &item, RRsets: rrsets, Zones: zones}
}

func createRecordGroupLocal(ctx context.Context, db database, logger *ulog.Logger, req groupCreateRequest) groupCreateResult {
	name := strings.TrimSpace(req.Name)
	if !dns.ValidRecordGroupName(name) {
		return groupCreateResult{Error: dns.ErrGroupName.Error()}
	}
	if _, err := db.CreateRecordGroup(ctx, store.CreateRecordGroupRequest{
		Author:      localOperator,
		Source:      store.SourceCLI,
		Name:        name,
		Description: req.Description,
		Disabled:    req.Disabled,
		AllowApexNS: req.AllowApexNS,
	}); err != nil {
		if _, ok := errors.AsType[*store.ConflictError](err); ok {
			return groupCreateResult{Error: fmt.Sprintf("record group %q already exists", name)}
		}
		return groupCreateResult{Error: err.Error()}
	}
	g, _ := db.RecordGroup(name)
	_, _ = db.RecordAudit(ctx, store.AuditEntry{
		Origin: string(store.SourceCLI),
		Action: "record_group.create",
		Target: name,
		Detail: fmt.Sprintf("disabled=%t allow_apex_ns=%t", req.Disabled, req.AllowApexNS),
	})
	if logger != nil {
		logger.Security(ulog.LevelInfo, "record group created by local operator", ulog.String("group", name))
	}
	item := toCLIRecordGroupItem(g)
	return groupCreateResult{Group: &item}
}

func deleteRecordGroupLocal(ctx context.Context, db database, logger *ulog.Logger, req groupDeleteRequest) groupDeleteResult {
	name := strings.TrimSpace(req.Name)
	if !dns.ValidRecordGroupName(name) {
		return groupDeleteResult{Error: fmt.Sprintf("record group %q not found", name)}
	}
	g, ok := db.RecordGroup(name)
	if !ok {
		return groupDeleteResult{Error: fmt.Sprintf("record group %q not found", name)}
	}
	if _, err := db.DeleteRecordGroup(ctx, store.DeleteRecordGroupRequest{
		Author: localOperator,
		Source: store.SourceCLI,
		Name:   name,
		Base:   g.Version,
		Force:  req.Force,
	}); err != nil {
		if inUse, ok := errors.AsType[*store.GroupInUseError](err); ok {
			return groupDeleteResult{Error: fmt.Sprintf("record group %q is attached to %d zone(s)/view(s); detach first or pass --force", name, inUse.TotalZones)}
		}
		return groupDeleteResult{Error: err.Error()}
	}
	_, _ = db.RecordAudit(ctx, store.AuditEntry{
		Origin: string(store.SourceCLI),
		Action: "record_group.delete",
		Target: name,
		Detail: fmt.Sprintf("force=%t", req.Force),
	})
	if logger != nil {
		logger.Security(ulog.LevelInfo, "record group deleted by local operator", ulog.String("group", name), ulog.Bool("force", req.Force))
	}
	return groupDeleteResult{Name: name, Deleted: true, Force: req.Force}
}

func attachRecordGroupLocal(ctx context.Context, db database, logger *ulog.Logger, req groupAttachRequest) groupLinkResult {
	group := strings.TrimSpace(req.Group)
	if !dns.ValidRecordGroupName(group) {
		return groupLinkResult{Error: dns.ErrGroupName.Error()}
	}
	zn, err := dns.ParseName(strings.TrimSpace(req.Zone))
	if err != nil || zn.IsRoot() {
		return groupLinkResult{Error: fmt.Sprintf("invalid zone name %q", req.Zone)}
	}
	zn = zn.Lower()
	view := strings.TrimSpace(req.View)
	if view != "" && !store.ValidViewName(view) {
		return groupLinkResult{Error: fmt.Sprintf("invalid view name %q", view)}
	}
	if _, err := db.AttachRecordGroup(ctx, store.AttachGroupRequest{
		Author:   localOperator,
		Source:   store.SourceCLI,
		Group:    group,
		Targets:  []store.GroupTarget{{Zone: zn, View: view}},
		Position: req.Position,
	}); err != nil {
		return groupLinkResult{Error: err.Error()}
	}
	zoneText := strings.TrimSuffix(zn.String(), ".")
	groups := currentTargetRecordGroups(db, zn, view)
	_, _ = db.RecordAudit(ctx, store.AuditEntry{
		Origin: string(store.SourceCLI),
		Action: "record_group.attach",
		Target: group,
		Detail: fmt.Sprintf("zone=%s view=%s", zoneText, view),
	})
	if logger != nil {
		logger.Security(ulog.LevelInfo, "record group attached by local operator", ulog.String("group", group), ulog.String("zone", zoneText), ulog.String("view", view))
	}
	return groupLinkResult{Group: group, Zone: zoneText, View: view, RecordGroups: groups}
}

func detachRecordGroupLocal(ctx context.Context, db database, logger *ulog.Logger, req groupDetachRequest) groupLinkResult {
	group := strings.TrimSpace(req.Group)
	if !dns.ValidRecordGroupName(group) {
		return groupLinkResult{Error: dns.ErrGroupName.Error()}
	}
	zn, err := dns.ParseName(strings.TrimSpace(req.Zone))
	if err != nil || zn.IsRoot() {
		return groupLinkResult{Error: fmt.Sprintf("invalid zone name %q", req.Zone)}
	}
	zn = zn.Lower()
	view := strings.TrimSpace(req.View)
	if view != "" && !store.ValidViewName(view) {
		return groupLinkResult{Error: fmt.Sprintf("invalid view name %q", view)}
	}
	if _, err := db.DetachRecordGroup(ctx, store.DetachGroupRequest{
		Author:      localOperator,
		Source:      store.SourceCLI,
		Group:       group,
		Targets:     []store.GroupTarget{{Zone: zn, View: view}},
		Materialize: req.Materialize,
	}); err != nil {
		return groupLinkResult{Error: err.Error()}
	}
	zoneText := strings.TrimSuffix(zn.String(), ".")
	groups := currentTargetRecordGroups(db, zn, view)
	_, _ = db.RecordAudit(ctx, store.AuditEntry{
		Origin: string(store.SourceCLI),
		Action: "record_group.detach",
		Target: group,
		Detail: fmt.Sprintf("zone=%s view=%s materialize=%t", zoneText, view, req.Materialize),
	})
	if logger != nil {
		logger.Security(ulog.LevelInfo, "record group detached by local operator", ulog.String("group", group), ulog.String("zone", zoneText), ulog.String("view", view), ulog.Bool("materialize", req.Materialize))
	}
	return groupLinkResult{Group: group, Zone: zoneText, View: view, RecordGroups: groups, Materialized: req.Materialize}
}

func currentTargetRecordGroups(db database, zone dns.Name, view string) []string {
	if view == "" {
		if zi, ok := db.ZoneInfo(store.ZoneKey(zone)); ok {
			return slices.Clone(zi.RecordGroups)
		}
		return nil
	}
	if vi, ok := db.ViewInfo(zone, view); ok {
		return slices.Clone(vi.RecordGroups)
	}
	return nil
}

// groupDoLocalOrOffline attempts the request over udns.sock and falls back cleanly to
// offline database access when no server is running.
func groupDoLocalOrOffline[Req any, Res any](
	sys *system,
	cmdName string,
	dir string,
	socketPath string,
	req Req,
	offlineFn func(ctx context.Context, db database, req Req) Res,
	errRes func(msg string) Res,
) Res {
	ctx, cancel := context.WithTimeout(context.Background(), localTime)
	defer cancel()
	var res Res
	askErr := localDoJSON(ctx, filepath.Join(dir, localSocket), http.MethodPost, socketPath, req, &res)
	if askErr == nil {
		return res
	}
	if !isSocketUnavailable(askErr) {
		return errRes(fmt.Sprintf("the server did not answer in its data folder: %v", askErr))
	}
	db, errMsg := sys.openOfflineDatabase(ctx, dir, askErr)
	if errMsg != "" {
		return errRes(errMsg)
	}
	res = offlineFn(ctx, db, req)
	if err := db.Close(); err != nil {
		printf(sys.stderr, "%s %s: the database was not closed well: %v\n", programName, cmdName, err)
	}
	return res
}

// parseTwoPositional parses flags interspersed with exactly two required positional arguments.
func parseTwoPositional(fs *flagSet, sys *system, args []string, firstLabel, secondLabel string) (first, second string, code int, done bool) {
	var pos []string
	rest := args
	for {
		err := fs.Parse(rest)
		if errors.Is(err, flag.ErrHelp) {
			fs.usage(sys.stdout)
			return "", "", exitOK, true
		}
		if err != nil {
			code, done = fs.fail(sys, fmt.Sprintf("%s %s: %v\n", programName, fs.name, err))
			return "", "", code, done
		}
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	switch {
	case len(pos) < 1:
		code, done = fs.fail(sys, fmt.Sprintf("%s %s: %s is missing\n", programName, fs.name, firstLabel))
		return "", "", code, done
	case len(pos) < 2:
		code, done = fs.fail(sys, fmt.Sprintf("%s %s: %s is missing\n", programName, fs.name, secondLabel))
		return "", "", code, done
	case len(pos) > 2:
		code, done = fs.fail(sys, fmt.Sprintf("%s %s: unexpected argument %q\n", programName, fs.name, pos[2]))
		return "", "", code, done
	}
	return pos[0], pos[1], exitOK, false
}

func runGroupList(sys *system, args []string) int {
	fs := newFlagSet("group list", "[--config <file>] [--search <text>] [--json]",
		"List reusable record groups with their record and linked-zone counts.")
	path := fs.configFlag()
	fs.option("--search <text>", "filter groups whose name or description contains this text")
	search := fs.String("search", "", "filter groups")
	asJSON := fs.jsonFlag()
	if code, done := fs.parse(sys, args); done {
		return code
	}
	if code, done := fs.checkConfig(sys, *path); done {
		return code
	}
	cfg, _, err := sys.loadConfig(*path)
	if err != nil {
		printf(sys.stderr, "%s group list: %v\n", programName, err)
		return exitFailure
	}
	res := groupDoLocalOrOffline(sys, "group list", cfg.DataDir, localGroupList,
		groupListRequest{Search: *search},
		func(_ context.Context, db database, req groupListRequest) groupListResult {
			return listRecordGroupsLocal(db, req)
		},
		func(msg string) groupListResult { return groupListResult{Error: msg} },
	)
	if *asJSON {
		code := exitOK
		if res.Error != "" {
			code = exitFailure
		}
		return writeJSON(sys, "group list", res, code)
	}
	if res.Error != "" {
		printf(sys.stderr, "%s group list: %s\n", programName, res.Error)
		return exitFailure
	}
	if len(res.Items) == 0 {
		printf(sys.stdout, "No record groups found.\n")
		return exitOK
	}
	printf(sys.stdout, "%-24s %-8s %-8s %-8s %s\n", "NAME", "STATUS", "RRSETS", "ZONES", "DESCRIPTION")
	for _, g := range res.Items {
		status := "active"
		if g.Disabled {
			status = "disabled"
		}
		printf(sys.stdout, "%-24s %-8s %-8d %-8d %s\n", g.Name, status, g.RRsetCount, g.ZoneCount, g.Description)
	}
	return exitOK
}

func runGroupShow(sys *system, args []string) int {
	fs := newFlagSet("group show", "[--config <file>] [--json] <name>",
		"Show metadata, record sets and linked zones/views of a reusable record group.")
	fs.argument = "<name>"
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
		printf(sys.stderr, "%s group show: %v\n", programName, err)
		return exitFailure
	}
	res := groupDoLocalOrOffline(sys, "group show", cfg.DataDir, localGroupShow,
		groupShowRequest{Name: fs.value},
		showRecordGroupLocal,
		func(msg string) groupShowResult { return groupShowResult{Error: msg} },
	)
	if *asJSON {
		code := exitOK
		if res.Error != "" {
			code = exitFailure
		}
		return writeJSON(sys, "group show", res, code)
	}
	if res.Error != "" {
		printf(sys.stderr, "%s group show: %s\n", programName, res.Error)
		return exitFailure
	}
	g := res.Group
	printf(sys.stdout, "Name:          %s\n", g.Name)
	if g.Description != "" {
		printf(sys.stdout, "Description:   %s\n", g.Description)
	}
	printf(sys.stdout, "Disabled:      %t\n", g.Disabled)
	printf(sys.stdout, "Allow apex NS: %t\n", g.AllowApexNS)
	printf(sys.stdout, "RRsets:        %d\n", g.RRsetCount)
	printf(sys.stdout, "Linked zones:  %d\n", g.ZoneCount)
	if len(res.RRsets) > 0 {
		printf(sys.stdout, "\nRecords:\n")
		for _, rr := range res.RRsets {
			flags := ""
			if rr.Merge {
				flags += " [merge]"
			}
			if rr.Disabled {
				flags += " [disabled]"
			}
			printf(sys.stdout, "  %-20s %d %-6s %s%s\n", rr.Name, rr.TTL, rr.Type, strings.Join(rr.Records, ", "), flags)
		}
	}
	if len(res.Zones) > 0 {
		printf(sys.stdout, "\nLinked targets:\n")
		for _, z := range res.Zones {
			if z.View != "" {
				printf(sys.stdout, "  %s (view: %s, position: %d)\n", z.Zone, z.View, z.Position)
			} else {
				printf(sys.stdout, "  %s (position: %d)\n", z.Zone, z.Position)
			}
		}
	}
	return exitOK
}

func runGroupCreate(sys *system, args []string) int {
	fs := newFlagSet("group create", "[--config <file>] [--description <text>] [--disabled] [--allow-apex-ns] [--json] <name>",
		"Create a new reusable record group.")
	fs.argument = "<name>"
	path := fs.configFlag()
	fs.option("--description <text>", "optional description (up to 500 bytes)")
	desc := fs.String("description", "", "optional description")
	fs.option("--disabled", "create the group in disabled state")
	disabled := fs.Bool("disabled", false, "create disabled")
	fs.option("--allow-apex-ns", "allow apex (@) NS record sets in this group")
	allowApexNS := fs.Bool("allow-apex-ns", false, "allow apex NS")
	asJSON := fs.jsonFlag()
	if code, done := fs.parse(sys, args); done {
		return code
	}
	if code, done := fs.checkConfig(sys, *path); done {
		return code
	}
	cfg, _, err := sys.loadConfig(*path)
	if err != nil {
		printf(sys.stderr, "%s group create: %v\n", programName, err)
		return exitFailure
	}
	res := groupDoLocalOrOffline(sys, "group create", cfg.DataDir, localGroupCreate,
		groupCreateRequest{
			Name:        fs.value,
			Description: *desc,
			Disabled:    *disabled,
			AllowApexNS: *allowApexNS,
		},
		func(ctx context.Context, db database, req groupCreateRequest) groupCreateResult {
			return createRecordGroupLocal(ctx, db, nil, req)
		},
		func(msg string) groupCreateResult { return groupCreateResult{Error: msg} },
	)
	if *asJSON {
		code := exitOK
		if res.Error != "" {
			code = exitFailure
		}
		return writeJSON(sys, "group create", res, code)
	}
	if res.Error != "" {
		printf(sys.stderr, "%s group create: %s\n", programName, res.Error)
		return exitFailure
	}
	printf(sys.stdout, "Record group %s created.\n", res.Group.Name)
	return exitOK
}

func runGroupDelete(sys *system, args []string) int {
	fs := newFlagSet("group delete", "[--config <file>] [--force] [--json] <name>",
		"Delete a reusable record group. Refuses if attached to any zone/view unless --force is set.")
	fs.argument = "<name>"
	path := fs.configFlag()
	fs.option("--force", "detach the group from all linked zones and views before deleting it")
	force := fs.Bool("force", false, "force delete")
	asJSON := fs.jsonFlag()
	if code, done := fs.parse(sys, args); done {
		return code
	}
	if code, done := fs.checkConfig(sys, *path); done {
		return code
	}
	cfg, _, err := sys.loadConfig(*path)
	if err != nil {
		printf(sys.stderr, "%s group delete: %v\n", programName, err)
		return exitFailure
	}
	res := groupDoLocalOrOffline(sys, "group delete", cfg.DataDir, localGroupDelete,
		groupDeleteRequest{Name: fs.value, Force: *force},
		func(ctx context.Context, db database, req groupDeleteRequest) groupDeleteResult {
			return deleteRecordGroupLocal(ctx, db, nil, req)
		},
		func(msg string) groupDeleteResult { return groupDeleteResult{Error: msg} },
	)
	if *asJSON {
		code := exitOK
		if res.Error != "" {
			code = exitFailure
		}
		return writeJSON(sys, "group delete", res, code)
	}
	if res.Error != "" {
		printf(sys.stderr, "%s group delete: %s\n", programName, res.Error)
		return exitFailure
	}
	printf(sys.stdout, "Record group %s deleted.\n", res.Name)
	return exitOK
}

func runGroupAttach(sys *system, args []string) int {
	fs := newFlagSet("group attach", "[--config <file>] [--view <view>] [--position <n>] [--json] <group> <zone>",
		"Attach a reusable record group to a primary zone or named view.")
	path := fs.configFlag()
	fs.option("--view <view>", "optional named view identifier (omit for default view)")
	view := fs.String("view", "", "named view")
	fs.option("--position <n>", fmt.Sprintf("optional 0-based priority index (0..%d)", dns.MaxRecordGroupsPerTarget-1))
	position := fs.Int("position", -1, "priority position")
	asJSON := fs.jsonFlag()
	group, zone, code, done := parseTwoPositional(fs, sys, args, "<group>", "<zone>")
	if done {
		return code
	}
	if code, done := fs.checkConfig(sys, *path); done {
		return code
	}
	var posPtr *int
	hasPos := false
	fs.Visit(func(fl *flag.Flag) {
		if fl.Name == "position" {
			hasPos = true
		}
	})
	if hasPos {
		if *position < 0 || *position >= dns.MaxRecordGroupsPerTarget {
			c, _ := fs.fail(sys, fmt.Sprintf("%s group attach: --position must be between 0 and %d\n", programName, dns.MaxRecordGroupsPerTarget-1))
			return c
		}
		p := *position
		posPtr = &p
	}
	cfg, _, err := sys.loadConfig(*path)
	if err != nil {
		printf(sys.stderr, "%s group attach: %v\n", programName, err)
		return exitFailure
	}
	res := groupDoLocalOrOffline(sys, "group attach", cfg.DataDir, localGroupAttach,
		groupAttachRequest{Group: group, Zone: zone, View: *view, Position: posPtr},
		func(ctx context.Context, db database, req groupAttachRequest) groupLinkResult {
			return attachRecordGroupLocal(ctx, db, nil, req)
		},
		func(msg string) groupLinkResult { return groupLinkResult{Error: msg} },
	)
	if *asJSON {
		exitCode := exitOK
		if res.Error != "" {
			exitCode = exitFailure
		}
		return writeJSON(sys, "group attach", res, exitCode)
	}
	if res.Error != "" {
		printf(sys.stderr, "%s group attach: %s\n", programName, res.Error)
		return exitFailure
	}
	if res.View != "" {
		printf(sys.stdout, "Attached record group %s to %s (view %s): %s\n", res.Group, res.Zone, res.View, strings.Join(res.RecordGroups, ", "))
	} else {
		printf(sys.stdout, "Attached record group %s to %s: %s\n", res.Group, res.Zone, strings.Join(res.RecordGroups, ", "))
	}
	return exitOK
}

func runGroupDetach(sys *system, args []string) int {
	fs := newFlagSet("group detach", "[--config <file>] [--view <view>] [--materialize] [--json] <group> <zone>",
		"Detach a reusable record group from a primary zone or named view.")
	path := fs.configFlag()
	fs.option("--view <view>", "optional named view identifier (omit for default view)")
	view := fs.String("view", "", "named view")
	fs.option("--materialize", "copy effective records from the group into the zone/view own records atomically")
	materialize := fs.Bool("materialize", false, "materialize records")
	asJSON := fs.jsonFlag()
	group, zone, code, done := parseTwoPositional(fs, sys, args, "<group>", "<zone>")
	if done {
		return code
	}
	if code, done := fs.checkConfig(sys, *path); done {
		return code
	}
	cfg, _, err := sys.loadConfig(*path)
	if err != nil {
		printf(sys.stderr, "%s group detach: %v\n", programName, err)
		return exitFailure
	}
	res := groupDoLocalOrOffline(sys, "group detach", cfg.DataDir, localGroupDetach,
		groupDetachRequest{Group: group, Zone: zone, View: *view, Materialize: *materialize},
		func(ctx context.Context, db database, req groupDetachRequest) groupLinkResult {
			return detachRecordGroupLocal(ctx, db, nil, req)
		},
		func(msg string) groupLinkResult { return groupLinkResult{Error: msg} },
	)
	if *asJSON {
		exitCode := exitOK
		if res.Error != "" {
			exitCode = exitFailure
		}
		return writeJSON(sys, "group detach", res, exitCode)
	}
	if res.Error != "" {
		printf(sys.stderr, "%s group detach: %s\n", programName, res.Error)
		return exitFailure
	}
	if res.Materialized {
		printf(sys.stdout, "Detached record group %s from %s (records materialized).\n", res.Group, res.Zone)
	} else {
		printf(sys.stdout, "Detached record group %s from %s.\n", res.Group, res.Zone)
	}
	return exitOK
}
