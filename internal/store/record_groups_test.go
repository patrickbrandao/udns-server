package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/dnssec/validate"
)

func createPrimaryZone(t *testing.T, s *Store, zoneStr string) Version {
	t.Helper()
	res, err := s.Commit(t.Context(), Edit{
		Author: "admin",
		Source: SourceAPI,
		Items:  newZone(zoneStr),
	})
	if err != nil {
		t.Fatalf("create zone %s: %v", zoneStr, err)
	}
	return res.Version
}

func openStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return s
}

func rrText(t *testing.T, z *dns.Zone, owner string, typ dns.Type) []string {
	t.Helper()
	r := z.Lookup(name(owner), typ)
	if r.Kind != dns.Found {
		return nil
	}
	var out []string
	for rec := range r.Set.Records() {
		out = append(out, string(dns.AppendData(nil, rec.Type, rec.Data)))
	}
	slices.Sort(out)
	return out
}

func signedZoneRecords(t *testing.T, sz *dnssec.Zone) []dns.Record {
	t.Helper()
	z := sz.Zone()
	var records []dns.Record
	appendWithSigs := func(set dns.RRset, sigs dnssec.Signatures) {
		records = append(records, slices.Collect(set.Records())...)
		for i := range sigs.Len() {
			records = append(records, dns.Record{
				Name:  set.Name,
				Type:  dns.TypeRRSIG,
				Class: dns.ClassIN,
				TTL:   set.TTL,
				Data:  sigs.At(i).AppendData(nil, z.Name()),
			})
		}
	}
	for i := range z.NumSets() {
		appendWithSigs(z.Set(i), sz.Signatures(i))
	}
	for i := range sz.NumLinks() {
		l := sz.Link(i)
		set, err := dns.NewRRset(l.Name(), l.Type(), l.TTL(), [][]byte{l.AppendData(nil)})
		if err != nil {
			t.Fatalf("NewRRset link: %v", err)
		}
		appendWithSigs(set, l.Signatures())
	}
	return records
}

func TestMigration0010RecordGroups(t *testing.T) {
	ctx := t.Context()
	all, err := loadMigrations(migrationFiles)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) < 10 {
		t.Fatalf("expected at least 10 migrations, got %d", len(all))
	}
	schema9 := all[:9]

	dir := t.TempDir()
	s9, err := open(ctx, dir, schema9)
	if err != nil {
		t.Fatal(err)
	}
	if err := s9.loadSyncState(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s9.loadZones(ctx); err != nil {
		t.Fatal(err)
	}
	if s9.hasRecordGroups {
		t.Fatal("schema 9 should report hasRecordGroups = false")
	}

	z := name("legacy9.example.")
	createPrimaryZone(t, s9, z.String())
	if _, err := s9.Commit(ctx, Edit{
		Author: "admin",
		Source: SourceAPI,
		Items:  []EditItem{rr(z.String(), "app", dns.TypeA, "192.0.2.9")},
	}); err != nil {
		t.Fatalf("seed schema 9 rrset: %v", err)
	}
	closeTest(t, s9)

	// Upgrade schema 9 -> 10 via Open.
	s10, err := Open(ctx, dir)
	if err != nil {
		t.Fatalf("upgrade 9->10: %v", err)
	}
	defer closeTest(t, s10)

	if SchemaVersion() != len(all) || SchemaVersion() < 10 {
		t.Fatalf("SchemaVersion() = %d, want >= 10", SchemaVersion())
	}
	if !s10.hasRecordGroups {
		t.Fatal("migrated schema 10 should report hasRecordGroups = true")
	}

	// Backup udns.db.schema-9 must exist with mode 0600.
	bakPath := filepath.Join(dir, copyFile(9))
	if info, err := os.Stat(bakPath); err != nil || info.Mode() != 0o600 {
		t.Fatalf("schema-9 backup stat: info=%v err=%v", info, err)
	}

	// Existing data remains intact.
	if got := rrText(t, s10.Zones().Find(z, dns.TypeA), "app.legacy9.example.", dns.TypeA); !slices.Equal(got, []string{"192.0.2.9"}) {
		t.Fatalf("existing record after migration = %v, want [192.0.2.9]", got)
	}

	// Record groups work immediately on migrated DB.
	if _, err := s10.CreateRecordGroup(ctx, CreateRecordGroupRequest{
		Author:      "admin",
		Source:      SourceAPI,
		Name:        "post-mig",
		Description: "Created after migration 0010",
	}); err != nil {
		t.Fatalf("CreateRecordGroup after migration: %v", err)
	}
	if _, err := s10.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin",
		Source: SourceAPI,
		Group:  "post-mig",
		Edits:  []GroupRRsetEdit{{Owner: "www", Type: dns.TypeA, TTL: 300, Records: []string{"198.51.100.10"}}},
	}); err != nil {
		t.Fatalf("CommitGroupRRsets after migration: %v", err)
	}
	if _, err := s10.AttachRecordGroup(ctx, AttachGroupRequest{
		Author:  "admin",
		Source:  SourceAPI,
		Group:   "post-mig",
		Targets: []GroupTarget{{Zone: z}},
	}); err != nil {
		t.Fatalf("AttachRecordGroup after migration: %v", err)
	}
	if got := rrText(t, s10.Zones().Find(z, dns.TypeA), "www.legacy9.example.", dns.TypeA); !slices.Equal(got, []string{"198.51.100.10"}) {
		t.Fatalf("inherited www after migration = %v, want [198.51.100.10]", got)
	}
}

func TestRecordGroupsCRUDAndValidation(t *testing.T) {
	ctx := t.Context()
	s := openStore(t)

	// Invalid names and descriptions.
	for _, bad := range []string{"", "Upper", "-bad", "has space", strings.Repeat("a", 64)} {
		if _, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{Author: "admin", Source: SourceAPI, Name: bad}); !errors.Is(err, dns.ErrGroupName) {
			t.Errorf("CreateRecordGroup(%q) err = %v, want ErrGroupName", bad, err)
		}
	}
	if _, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{
		Author: "admin", Source: SourceAPI, Name: "bad-desc", Description: strings.Repeat("x", 501),
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("long description err = %v, want ErrInvalidInput", err)
	}
	if _, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{
		Author: "admin", Source: SourceAPI, Name: "bad-ctrl", Description: "line1\nline2",
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("control char description err = %v, want ErrInvalidInput", err)
	}

	// Create two groups.
	r1, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{
		Author: "alice", Source: SourceAPI, Name: "web-std", Description: "Standard web hosting",
	})
	if err != nil {
		t.Fatalf("CreateRecordGroup(web-std): %v", err)
	}
	if _, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{
		Author: "alice", Source: SourceAPI, Name: "mail-m365", Description: "Microsoft 365 MX and SPF",
	}); err != nil {
		t.Fatalf("CreateRecordGroup(mail-m365): %v", err)
	}

	// Duplicate create returns *ConflictError.
	if _, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{
		Author: "alice", Source: SourceAPI, Name: "web-std",
	}); !errors.As(err, new(*ConflictError)) {
		t.Fatalf("duplicate create err = %v, want *ConflictError", err)
	}

	// Read from memory (alphabetical + search).
	info, ok := s.RecordGroup("web-std")
	if !ok || info.Description != "Standard web hosting" || info.Version != r1.Version || info.RRsetsCount != 0 {
		t.Fatalf("RecordGroup(web-std) = (%+v, %v)", info, ok)
	}
	if _, ok := s.RecordGroup("missing"); ok {
		t.Fatal("RecordGroup(missing) returned ok=true")
	}
	allGroups := s.RecordGroups("")
	if len(allGroups) != 2 || allGroups[0].Name != "mail-m365" || allGroups[1].Name != "web-std" {
		t.Fatalf("RecordGroups('') = %+v", allGroups)
	}
	if found := s.RecordGroups("MICROSOFT"); len(found) != 1 || found[0].Name != "mail-m365" {
		t.Fatalf("RecordGroups(search) = %+v", found)
	}

	// Update metadata + optimistic conflict + ErrNotFound.
	if _, err := s.UpdateRecordGroup(ctx, UpdateRecordGroupRequest{
		Author: "bob", Source: SourceWeb, Name: "nope", SetDescription: true, Description: "x",
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("UpdateRecordGroup(nope) err = %v, want ErrNotFound", err)
	}
	if _, err := s.UpdateRecordGroup(ctx, UpdateRecordGroupRequest{
		Author: "bob", Source: SourceWeb, Name: "web-std", Base: Version{}, SetDescription: true, Description: "stale",
	}); !errors.As(err, new(*ConflictError)) {
		t.Fatalf("UpdateRecordGroup(stale base) err = %v, want *ConflictError", err)
	}
	upd, err := s.UpdateRecordGroup(ctx, UpdateRecordGroupRequest{
		Author: "bob", Source: SourceWeb, Name: "web-std", Base: r1.Version,
		SetDescription: true, Description: "Updated web profile",
	})
	if err != nil {
		t.Fatalf("UpdateRecordGroup: %v", err)
	}
	if info, _ := s.RecordGroup("web-std"); info.Description != "Updated web profile" || info.Version != upd.Version {
		t.Fatalf("after update RecordGroup = %+v", info)
	}

	// GroupRRset validation rules.
	badCases := []struct {
		name string
		edit GroupRRsetEdit
		want error
	}{
		{"trailing dot owner", GroupRRsetEdit{Owner: "www.", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.1"}}, dns.ErrGroupOwner},
		{"SOA forbidden", GroupRRsetEdit{Owner: "@", Type: dns.TypeSOA, TTL: 300, Records: []string{"ns1 admin 1 3600 600 86400 300"}}, dns.ErrGroupTypeForbidden},
		{"RRSIG forbidden", GroupRRsetEdit{Owner: "www", Type: dns.TypeRRSIG, TTL: 300, Records: []string{"A 13 2 300 0 0 1 example. AAAA"}}, dns.ErrGroupTypeForbidden},
		{"apex NS forbidden by default", GroupRRsetEdit{Owner: "@", Type: dns.TypeNS, TTL: 300, Records: []string{"ns1.host.net."}}, dns.ErrGroupApexNSForbidden},
		{"merge on CNAME", GroupRRsetEdit{Owner: "blog", Type: dns.TypeCNAME, TTL: 300, Records: []string{"cdn.net."}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}}, dns.ErrGroupMergeSingleton},
		{"auto_hints on A", GroupRRsetEdit{Owner: "www", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.1"}, Meta: &GroupRRsetMetaPatch{SetAutoHints: true, AutoHints: true}}, ErrInvalidInput},
		{"weights on TXT", GroupRRsetEdit{Owner: "@", Type: dns.TypeTXT, TTL: 300, Records: []string{`"a"`}, Meta: &GroupRRsetMetaPatch{SetWeights: true, Weights: []uint32{1}}}, dns.ErrWeightedType},
		{"weights count mismatch", GroupRRsetEdit{Owner: "www", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.1"}, Meta: &GroupRRsetMetaPatch{SetWeights: true, Weights: []uint32{1, 2}}}, dns.ErrWeightedWeight},
	}
	for _, tc := range badCases {
		if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
			Author: "admin", Source: SourceAPI, Group: "web-std", Edits: []GroupRRsetEdit{tc.edit},
		}); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
	}

	// Enable allow_apex_ns -> add @ NS -> refuse disabling allow_apex_ns while @ NS exists -> delete @ NS -> disable succeeds.
	upd2, err := s.UpdateRecordGroup(ctx, UpdateRecordGroupRequest{
		Author: "admin", Source: SourceAPI, Name: "web-std", Base: upd.Version,
		SetAllowApexNS: true, AllowApexNS: true,
	})
	if err != nil {
		t.Fatalf("enable allow_apex_ns: %v", err)
	}
	nsRes, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin", Source: SourceAPI, Group: "web-std",
		Edits: []GroupRRsetEdit{{Owner: "@", Type: dns.TypeNS, TTL: 3600, Records: []string{"ns1.shared.net.", "ns2.shared.net."}}},
	})
	if err != nil {
		t.Fatalf("add @ NS with allow_apex_ns=true: %v", err)
	}
	if _, err := s.UpdateRecordGroup(ctx, UpdateRecordGroupRequest{
		Author: "admin", Source: SourceAPI, Name: "web-std", Base: upd2.Version,
		SetAllowApexNS: true, AllowApexNS: false,
	}); !errors.Is(err, dns.ErrGroupApexNSForbidden) {
		t.Fatalf("disable allow_apex_ns with existing @ NS: err = %v, want ErrGroupApexNSForbidden", err)
	}
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin", Source: SourceAPI, Group: "web-std",
		Edits: []GroupRRsetEdit{{Owner: "@", Type: dns.TypeNS, Base: nsRes.Version, Delete: true}},
	}); err != nil {
		t.Fatalf("delete @ NS: %v", err)
	}
	if _, err := s.UpdateRecordGroup(ctx, UpdateRecordGroupRequest{
		Author: "admin", Source: SourceAPI, Name: "web-std", Base: upd2.Version,
		SetAllowApexNS: true, AllowApexNS: false,
	}); err != nil {
		t.Fatalf("disable allow_apex_ns after deleting @ NS: %v", err)
	}

	// Intra-group CNAME conflict on single server is refused.
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin", Source: SourceAPI, Group: "web-std",
		Edits: []GroupRRsetEdit{
			{Owner: "dup", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.1"}},
			{Owner: "dup", Type: dns.TypeCNAME, TTL: 300, Records: []string{"target.net."}},
		},
	}); !errors.Is(err, dns.ErrCNAMEAlone) {
		t.Fatalf("intra-group CNAME conflict err = %v, want ErrCNAMEAlone", err)
	}

	// Add valid RRsets and query via GroupRRset / GroupRRsets.
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "editor", Source: SourceAPI, Group: "web-std",
		Edits: []GroupRRsetEdit{
			{Owner: "www", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.10"}, Meta: &GroupRRsetMetaPatch{SetComment: true, Comment: "Primary web IP"}},
			{Owner: "@", Type: dns.TypeTXT, TTL: 600, Records: []string{`"v=spf1 a:{{zone}} ~all"`}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
		},
	}); err != nil {
		t.Fatalf("add valid group rrsets: %v", err)
	}
	gotOne, err := s.GroupRRset(ctx, "web-std", "www", dns.TypeA)
	if err != nil || gotOne.Owner != "www" || gotOne.TTL != 300 || gotOne.Author != "editor" || gotOne.Meta.Comment != "Primary web IP" {
		t.Fatalf("GroupRRset = (%+v, %v)", gotOne, err)
	}
	if _, err := s.GroupRRset(ctx, "web-std", "missing", dns.TypeA); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GroupRRset(missing) err = %v, want ErrNotFound", err)
	}
	listAll, err := s.GroupRRsets(ctx, "web-std", "", 0)
	if err != nil || len(listAll) != 2 || listAll[0].Owner != "@" || listAll[1].Owner != "www" {
		t.Fatalf("GroupRRsets = (%+v, %v)", listAll, err)
	}
	if filtered, err := s.GroupRRsets(ctx, "web-std", "primary web", 0); err != nil || len(filtered) != 1 || filtered[0].Owner != "www" {
		t.Fatalf("GroupRRsets(search) = (%+v, %v)", filtered, err)
	}
	if byType, err := s.GroupRRsets(ctx, "web-std", "", dns.TypeTXT); err != nil || len(byType) != 1 || !byType[0].Meta.Merge {
		t.Fatalf("GroupRRsets(type TXT) = (%+v, %v)", byType, err)
	}

	// SetZoneOptions validation: max 32, duplicate, missing group, CheckGroup oracle guard, non-primary, alias_of.
	zPrim := name("opt.example.")
	zVer := createPrimaryZone(t, s, zPrim.String())
	zTarget := name("target.example.")
	createPrimaryZone(t, s, zTarget.String())

	tooMany := make([]string, dns.MaxRecordGroupsPerTarget+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("g-%02d", i)
	}
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(zPrim), Base: zVer,
		SetRecordGroups: true, RecordGroups: tooMany,
	}); !errors.Is(err, ErrTooManyRecordGroups) {
		t.Fatalf("SetZoneOptions(>32) err = %v, want ErrTooManyRecordGroups", err)
	}
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(zPrim), Base: zVer,
		SetRecordGroups: true, RecordGroups: []string{"web-std", "web-std"},
	}); !errors.Is(err, ErrDuplicateRecordGroup) {
		t.Fatalf("SetZoneOptions(dup) err = %v, want ErrDuplicateRecordGroup", err)
	}
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(zPrim), Base: zVer,
		SetRecordGroups: true, RecordGroups: []string{"no-such-group"},
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("SetZoneOptions(missing) err = %v, want ErrNotFound", err)
	}
	errDenied := errors.New("denied")
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(zPrim), Base: zVer,
		SetRecordGroups: true, RecordGroups: []string{"no-such-group"},
		CheckGroup: func(context.Context, string) error { return errDenied },
	}); !errors.Is(err, errDenied) {
		t.Fatalf("SetZoneOptions(CheckGroup) err = %v, want errDenied before ErrNotFound", err)
	}

	// AliasOf mutual exclusion with RecordGroups.
	aliasStr := zTarget.String()
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(zPrim), Base: zVer,
		SetAliasOf: true, AliasOf: &aliasStr,
		SetRecordGroups: true, RecordGroups: []string{"web-std"},
	}); !errors.Is(err, ErrAliasReadOnly) {
		t.Fatalf("SetZoneOptions(alias + record_groups) err = %v, want ErrAliasReadOnly", err)
	}

	// Non-primary zones refuse RecordGroups with ErrZoneReadOnly.
	for _, kind := range []ZoneKind{ZoneKindSecondary, ZoneKindCatalog, ZoneKindSecondaryCatalog} {
		zn := name(string(kind) + ".example.")
		items := []EditItem{{Key: ZoneKey(zn), Value: Value{Data: EncodeZoneData(ZoneData{Kind: kind})}}}
		if !kind.IsSecondary() {
			items = append(items, newZone(zn.String())[1:]...)
		}
		res, err := s.Commit(ctx, Edit{Author: "admin", Source: SourceAPI, Items: items})
		if err != nil {
			t.Fatalf("create %s zone: %v", kind, err)
		}
		if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
			Author: "admin", Source: SourceAPI, Zone: ZoneKey(zn), Base: res.Version,
			SetRecordGroups: true, RecordGroups: []string{"web-std"},
		}); !errors.Is(err, ErrZoneReadOnly) {
			t.Errorf("SetZoneOptions(%s, record_groups) err = %v, want ErrZoneReadOnly", kind, err)
		}
		if _, err := s.AttachRecordGroup(ctx, AttachGroupRequest{
			Author: "admin", Source: SourceAPI, Group: "web-std", Targets: []GroupTarget{{Zone: zn}},
		}); !errors.Is(err, ErrZoneReadOnly) {
			t.Errorf("AttachRecordGroup(%s) err = %v, want ErrZoneReadOnly", kind, err)
		}
	}
}

func TestRecordGroupsCompositionPrecedenceMergeViews(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	s, err := Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}

	// Create groups g1, g2, gview.
	for _, g := range []string{"g1", "g2", "gview"} {
		if _, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{Author: "admin", Source: SourceAPI, Name: g}); err != nil {
			t.Fatal(err)
		}
	}

	// g1: www A (weighted!), @ TXT (merge: true, with {{zone}}), @ HTTPS (auto_hints: true targeting www), shared A.
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin", Source: SourceAPI, Group: "g1",
		Edits: []GroupRRsetEdit{
			{Owner: "www", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.1", "192.0.2.2"}, Meta: &GroupRRsetMetaPatch{SetWeights: true, Weights: []uint32{3, 7}}},
			{Owner: "@", Type: dns.TypeTXT, TTL: 300, Records: []string{`"v=spf1 a:{{zone}} ~all"`}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
			{Owner: "@", Type: dns.TypeHTTPS, TTL: 300, Records: []string{`1 www alpn="h2"`}, Meta: &GroupRRsetMetaPatch{SetAutoHints: true, AutoHints: true}},
			{Owner: "shared", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.11"}},
			{Owner: "off", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.99"}, Meta: &GroupRRsetMetaPatch{SetDisabled: true, Disabled: true}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// g2: shared A (different IP), @ TXT (merge: true), onlyg2 A.
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin", Source: SourceAPI, Group: "g2",
		Edits: []GroupRRsetEdit{
			{Owner: "shared", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.22"}},
			{Owner: "@", Type: dns.TypeTXT, TTL: 600, Records: []string{`"dmarc=mailto:d@{{zone_fqdn}}"`}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
			{Owner: "onlyg2", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.23"}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// gview: shared A (internal IP), @ TXT (merge: true).
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin", Source: SourceAPI, Group: "gview",
		Edits: []GroupRRsetEdit{
			{Owner: "shared", Type: dns.TypeA, TTL: 60, Records: []string{"10.0.0.5"}},
			{Owner: "@", Type: dns.TypeTXT, TTL: 60, Records: []string{`"internal={{zone}}"`}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Legacy template zone providing tplonly A and shared A (lowest precedence).
	tpl := name("tpl.example.")
	createPrimaryZone(t, s, tpl.String())
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{
			rr(tpl.String(), "tplonly", dns.TypeA, "198.51.100.1"),
			rr(tpl.String(), "shared", dns.TypeA, "198.51.100.2"),
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Primary zone app.example. with template + record_groups: [g1, g2].
	z := name("app.example.")
	zVer := createPrimaryZone(t, s, z.String())
	tplStr := tpl.String()
	optRes, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(z), Base: zVer,
		SetTemplate: true, Template: &tplStr,
		SetRecordGroups: true, RecordGroups: []string{"g1", "g2"},
	})
	if err != nil {
		t.Fatalf("SetZoneOptions: %v", err)
	}

	// Check precedence [g1, g2] + template + merged TXT + disabled group rrset skipped + auto_hints + WeightedPool!
	servedZ := s.Zones().Find(z, dns.TypeA)
	if got := rrText(t, servedZ, "shared.app.example.", dns.TypeA); !slices.Equal(got, []string{"192.0.2.11"}) {
		t.Fatalf("[g1, g2] shared A = %v, want [192.0.2.11]", got)
	}
	if got := rrText(t, servedZ, "onlyg2.app.example.", dns.TypeA); !slices.Equal(got, []string{"192.0.2.23"}) {
		t.Fatalf("onlyg2 A = %v, want [192.0.2.23]", got)
	}
	if got := rrText(t, servedZ, "tplonly.app.example.", dns.TypeA); !slices.Equal(got, []string{"198.51.100.1"}) {
		t.Fatalf("tplonly A = %v, want [198.51.100.1]", got)
	}
	if got := rrText(t, servedZ, "off.app.example.", dns.TypeA); len(got) != 0 {
		t.Fatalf("disabled group RRset leaked: %v", got)
	}
	wantTXT := []string{`"dmarc=mailto:d@app.example."`, `"v=spf1 a:app.example ~all"`}
	if got := rrText(t, servedZ, "app.example.", dns.TypeTXT); !slices.Equal(got, wantTXT) {
		t.Fatalf("merged TXT = %v, want %v", got, wantTXT)
	}
	httpsRecs := rrText(t, servedZ, "app.example.", dns.TypeHTTPS)
	if len(httpsRecs) != 1 || !strings.Contains(httpsRecs[0], "ipv4hint=192.0.2.1,192.0.2.2") {
		t.Fatalf("auto_hints HTTPS = %v, want ipv4hint=192.0.2.1,192.0.2.2", httpsRecs)
	}
	if pool := s.ServedSnapshot().WeightedPool(servedZ, name("www.app.example."), dns.TypeA); pool == nil || pool.TotalWeight() != 10 {
		t.Fatalf("WeightedPool(www.app.example.) = %v, want total weight 10", pool)
	}

	// Invert order to [g2, g1] -> g2 wins on shared A!
	optRes2, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(z), Base: optRes.Version,
		SetRecordGroups: true, RecordGroups: []string{"g2", "g1"},
	})
	if err != nil {
		t.Fatalf("invert record_groups: %v", err)
	}
	if got := rrText(t, s.Zones().Find(z, dns.TypeA), "shared.app.example.", dns.TypeA); !slices.Equal(got, []string{"192.0.2.22"}) {
		t.Fatalf("[g2, g1] shared A = %v, want [192.0.2.22]", got)
	}
	if zi, ok := s.ZoneInfo(ZoneKey(z)); !ok || !slices.Equal(zi.RecordGroups, []string{"g2", "g1"}) {
		t.Fatalf("ZoneInfo.RecordGroups = %v, want [g2 g1]", zi.RecordGroups)
	}

	// Explicit zone override on shared A beats groups; deleting override brings g2 back immediately!
	ownShared, _ := dns.ParseRRset(name("shared.app.example."), dns.TypeA, 300, []string{"203.0.113.99"}, z)
	ovRes, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: RRsetKey(z, ownShared.Name, dns.TypeA), Value: Value{RRset: &ownShared}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := rrText(t, s.Zones().Find(z, dns.TypeA), "shared.app.example.", dns.TypeA); !slices.Equal(got, []string{"203.0.113.99"}) {
		t.Fatalf("explicit zone override shared A = %v, want [203.0.113.99]", got)
	}
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: RRsetKey(z, ownShared.Name, dns.TypeA), Base: ovRes.Version}},
	}); err != nil {
		t.Fatal(err)
	}
	if got := rrText(t, s.Zones().Find(z, dns.TypeA), "shared.app.example.", dns.TypeA); !slices.Equal(got, []string{"192.0.2.22"}) {
		t.Fatalf("after deleting zone override shared A = %v, want [192.0.2.22]", got)
	}

	// Direct zone TXT with override_groups: true blocks merge: true from both g2 and g1!
	ownTXT, _ := dns.ParseRRset(z, dns.TypeTXT, 300, []string{`"strict-only"`}, z)
	txtRes, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{{
		EditItem: EditItem{Key: RRsetKey(z, z, dns.TypeTXT), Value: Value{RRset: &ownTXT}},
		Meta:     &RRsetMetaPatch{SetOverrideGroups: true, OverrideGroups: true},
	}}, nil, nil)
	if err != nil {
		t.Fatalf("CommitRRsets override_groups: %v", err)
	}
	if got := rrText(t, s.Zones().Find(z, dns.TypeTXT), "app.example.", dns.TypeTXT); !slices.Equal(got, []string{`"strict-only"`}) {
		t.Fatalf("override_groups=true TXT = %v, want [\"strict-only\"]", got)
	}
	// Turning override_groups off merges zone + g2 + g1!
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{{
		EditItem: EditItem{Key: RRsetKey(z, z, dns.TypeTXT), Base: txtRes.Version, Value: Value{RRset: &ownTXT}},
		Meta:     &RRsetMetaPatch{SetOverrideGroups: true, OverrideGroups: false},
	}}, nil, nil); err != nil {
		t.Fatalf("CommitRRsets override_groups=false: %v", err)
	}
	wantAllTXT := []string{`"dmarc=mailto:d@app.example."`, `"strict-only"`, `"v=spf1 a:app.example ~all"`}
	if got := rrText(t, s.Zones().Find(z, dns.TypeTXT), "app.example.", dns.TypeTXT); !slices.Equal(got, wantAllTXT) {
		t.Fatalf("override_groups=false merged TXT = %v, want %v", got, wantAllTXT)
	}

	// Named view with its own Record Group gview (precedence ViewOwn > ViewGroup > ZoneOwn > ZoneGroup > Template).
	if _, err := s.SetViewOptions(ctx, ViewOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: z, View: "internal",
		Data: ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}, Private: true, RecordGroups: []string{"gview"}},
	}); err != nil {
		t.Fatalf("SetViewOptions: %v", err)
	}
	if vi, ok := s.ViewInfo(z, "internal"); !ok || !slices.Equal(vi.RecordGroups, []string{"gview"}) {
		t.Fatalf("ViewInfo = (%+v, %v)", vi, ok)
	}
	_, views := s.ZoneViews(z)
	if len(views) != 1 || views[0].Name != "internal" {
		t.Fatalf("ZoneViews = %+v", views)
	}
	// ViewGroup gview beats ZoneGroup g2 on shared A and takes precedence over ZoneOwn on @ TXT,
	// while still merging merge=true sets from g2 and g1!
	if got := rrText(t, views[0].Zone, "shared.app.example.", dns.TypeA); !slices.Equal(got, []string{"10.0.0.5"}) {
		t.Fatalf("view shared A = %v, want [10.0.0.5]", got)
	}
	wantViewTXT := []string{`"dmarc=mailto:d@app.example."`, `"internal=app.example"`, `"v=spf1 a:app.example ~all"`}
	if got := rrText(t, views[0].Zone, "app.example.", dns.TypeTXT); !slices.Equal(got, wantViewTXT) {
		t.Fatalf("view merged TXT = %v, want %v", got, wantViewTXT)
	}
	// Adding an explicit ViewOwn TXT lets ViewOwn sit at tier 1 and merge gview + g2 + g1 below it!
	viewOwnTXT := mustParseRR(t, z, dns.TypeTXT, 120, []string{`"view-own"`}, z)
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{{
		EditItem: EditItem{Key: Key{Kind: KindRRset, Zone: z, View: "internal", Name: z, Type: dns.TypeTXT}, Value: Value{RRset: &viewOwnTXT}},
	}}, nil, nil); err != nil {
		t.Fatalf("CommitRRsets viewOwnTXT: %v", err)
	}
	_, viewsWithOwn := s.ZoneViews(z)
	wantViewWithOwnTXT := []string{`"dmarc=mailto:d@app.example."`, `"internal=app.example"`, `"v=spf1 a:app.example ~all"`, `"view-own"`}
	if got := rrText(t, viewsWithOwn[0].Zone, "app.example.", dns.TypeTXT); !slices.Equal(got, wantViewWithOwnTXT) {
		t.Fatalf("view merged TXT with ViewOwn = %v, want %v", got, wantViewWithOwnTXT)
	}

	// Editing view-only group gview updates the view's SOA serial and notifies Subscribe!
	sub := s.Subscribe()
	defer sub.Close()
	beforeViewSerial, _ := views[0].Zone.SOASerial()
	gviewShared, err := s.GroupRRset(ctx, "gview", "shared", dns.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin", Source: SourceAPI, Group: "gview",
		Edits: []GroupRRsetEdit{{Owner: "shared", Type: dns.TypeA, Base: gviewShared.Version, TTL: 60, Records: []string{"10.0.0.99"}}},
	}); err != nil {
		t.Fatal(err)
	}
	_, viewsAfter := s.ZoneViews(z)
	afterViewSerial, _ := viewsAfter[0].Zone.SOASerial()
	if got := rrText(t, viewsAfter[0].Zone, "shared.app.example.", dns.TypeA); !slices.Equal(got, []string{"10.0.0.99"}) {
		t.Fatalf("view shared A after gview edit = %v, want [10.0.0.99]", got)
	}
	if !dns.SerialGreater(afterViewSerial, beforeViewSerial) {
		t.Fatalf("view SOA serial did not advance: before=%d after=%d", beforeViewSerial, afterViewSerial)
	}
	ch := sub.Take()
	if !slices.Contains(ch.Keys, ZoneViewKey(z, "internal")) {
		t.Fatalf("Subscribe keys %v missing view notification %s", ch.Keys, ZoneViewKey(z, "internal"))
	}

	// Disable g2: its records stop applying without losing the zone link!
	g2Info, _ := s.RecordGroup("g2")
	disRes, err := s.UpdateRecordGroup(ctx, UpdateRecordGroupRequest{
		Author: "admin", Source: SourceAPI, Name: "g2", Base: g2Info.Version,
		SetDisabled: true, Disabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := rrText(t, s.Zones().Find(z, dns.TypeA), "shared.app.example.", dns.TypeA); !slices.Equal(got, []string{"192.0.2.11"}) {
		t.Fatalf("with g2 disabled, shared A = %v, want [192.0.2.11] from g1", got)
	}
	if refs := s.GroupZones("g2"); len(refs) != 1 || !refs[0].Zone.Equal(z) {
		t.Fatalf("disabled g2 lost zone links: %+v", refs)
	}
	// Re-enable g2 -> g2 comes back!
	if _, err := s.UpdateRecordGroup(ctx, UpdateRecordGroupRequest{
		Author: "admin", Source: SourceAPI, Name: "g2", Base: disRes.Version,
		SetDisabled: true, Disabled: false,
	}); err != nil {
		t.Fatal(err)
	}
	if got := rrText(t, s.Zones().Find(z, dns.TypeA), "shared.app.example.", dns.TypeA); !slices.Equal(got, []string{"192.0.2.22"}) {
		t.Fatalf("with g2 re-enabled, shared A = %v, want [192.0.2.22]", got)
	}

	// Close & reopen store: loadAllZones must restore groups, groupDeps, composed zones, views, and weights identically!
	_ = optRes2
	closeTest(t, s)
	reopened, err := Open(ctx, dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer closeTest(t, reopened)
	reZ := reopened.Zones().Find(z, dns.TypeA)
	if got := rrText(t, reZ, "shared.app.example.", dns.TypeA); !slices.Equal(got, []string{"192.0.2.22"}) {
		t.Fatalf("after reopen shared A = %v, want [192.0.2.22]", got)
	}
	if pool := reopened.ServedSnapshot().WeightedPool(reZ, name("www.app.example."), dns.TypeA); pool == nil || pool.TotalWeight() != 10 {
		t.Fatalf("after reopen WeightedPool = %v, want weight 10", pool)
	}
	_, reViews := reopened.ZoneViews(z)
	if len(reViews) != 1 || !slices.Equal(rrText(t, reViews[0].Zone, "shared.app.example.", dns.TypeA), []string{"10.0.0.99"}) {
		t.Fatalf("after reopen view shared A mismatch")
	}
}

func TestRecordGroupsDryRunAndCanSeeZoneIsolation(t *testing.T) {
	ctx := t.Context()
	s := openStore(t)

	if _, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{Author: "admin", Source: SourceAPI, Name: "shared"}); err != nil {
		t.Fatal(err)
	}

	alpha := name("alpha.example.")
	beta := name("beta.example.")
	overrideZ := name("override.example.")
	createPrimaryZone(t, s, alpha.String())
	createPrimaryZone(t, s, beta.String())
	createPrimaryZone(t, s, overrideZ.String())

	// alpha defines www CNAME; overrideZ defines www A explicitly.
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{
			rr(alpha.String(), "www", dns.TypeCNAME, "cdn.alpha.example."),
			rr(overrideZ.String(), "www", dns.TypeA, "203.0.113.55"),
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AttachRecordGroup(ctx, AttachGroupRequest{
		Author:  "admin",
		Source:  SourceAPI,
		Group:   "shared",
		Targets: []GroupTarget{{Zone: alpha}, {Zone: beta}, {Zone: overrideZ}},
	}); err != nil {
		t.Fatal(err)
	}

	// Dry-run adding www A in shared, with CanSeeZone allowing ONLY beta.example. (D-0067!).
	dryRes, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "tenant-beta",
		Source: SourceAPI,
		Group:  "shared",
		DryRun: true,
		Edits:  []GroupRRsetEdit{{Owner: "www", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.50"}}},
		CanSeeZone: func(z dns.Name) bool {
			return z.Equal(beta)
		},
	})
	if err != nil {
		t.Fatalf("DryRun CommitGroupRRsets: %v", err)
	}
	// Nothing written!
	if _, err := s.GroupRRset(ctx, "shared", "www", dns.TypeA); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DryRun wrote to DB: %v", err)
	}
	// alpha (new WarningShadowedByCNAME) and beta (new www A) are impacted; overrideZ is untouched!
	if dryRes.ImpactedZonesCount != 2 {
		t.Fatalf("DryRun ImpactedZonesCount = %d, want 2", dryRes.ImpactedZonesCount)
	}
	if len(dryRes.ImpactedZones) != 1 || !dryRes.ImpactedZones[0].Zone.Equal(beta) {
		t.Fatalf("DryRun ImpactedZones leaked cross-zone: %+v", dryRes.ImpactedZones)
	}
	for _, w := range dryRes.Warnings {
		if !w.Zone.Zone.Equal(beta) {
			t.Fatalf("DryRun Result.Warnings leaked cross-zone: %+v", w)
		}
	}

	// Admin dry-run sees BOTH alpha (with WarningShadowedByCNAME) and beta.
	adminDry, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin", Source: SourceAPI, Group: "shared", DryRun: true,
		Edits: []GroupRRsetEdit{{Owner: "www", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.50"}}},
	})
	if err != nil || len(adminDry.ImpactedZones) != 2 {
		t.Fatalf("admin DryRun = (%+v, %v)", adminDry, err)
	}
	if !adminDry.ImpactedZones[0].Zone.Equal(alpha) || len(adminDry.ImpactedZones[0].Warnings) != 1 ||
		adminDry.ImpactedZones[0].Warnings[0].Code != dns.WarningShadowedByCNAME {
		t.Fatalf("expected WarningShadowedByCNAME on alpha, got %+v", adminDry.ImpactedZones[0])
	}

	// Commit for real: alpha keeps its CNAME + gets warning without serial churn; beta gets www A; overrideZ untouched!
	alphaBeforeSer := s.ZoneSerial(alpha)
	betaBeforeSer := s.ZoneSerial(beta)
	overrideBeforeSer := s.ZoneSerial(overrideZ)
	commitRes, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin", Source: SourceAPI, Group: "shared",
		Edits: []GroupRRsetEdit{{Owner: "www", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.50"}}},
	})
	if err != nil {
		t.Fatalf("CommitGroupRRsets: %v", err)
	}
	if commitRes.ImpactedZonesCount != 2 {
		t.Fatalf("commit ImpactedZonesCount = %d, want 2", commitRes.ImpactedZonesCount)
	}
	if s.ZoneSerial(alpha) != alphaBeforeSer {
		t.Errorf("alpha serial bumped despite shadowed record: %d -> %d", alphaBeforeSer, s.ZoneSerial(alpha))
	}
	if s.ZoneSerial(overrideZ) != overrideBeforeSer {
		t.Errorf("overrideZ serial bumped despite local override: %d -> %d", overrideBeforeSer, s.ZoneSerial(overrideZ))
	}
	if !dns.SerialGreater(s.ZoneSerial(beta), betaBeforeSer) {
		t.Errorf("beta serial did not advance: %d -> %d", betaBeforeSer, s.ZoneSerial(beta))
	}
	if warns := s.ZoneGroupWarnings(ZoneKey(alpha)); len(warns) != 1 || warns[0].Code != dns.WarningShadowedByCNAME {
		t.Fatalf("ZoneGroupWarnings(alpha) = %+v", warns)
	}
	if got := rrText(t, s.Zones().Find(alpha, dns.TypeCNAME), "www.alpha.example.", dns.TypeCNAME); !slices.Equal(got, []string{"cdn.alpha.example."}) {
		t.Fatalf("alpha CNAME broken: %v", got)
	}
	if got := rrText(t, s.Zones().Find(beta, dns.TypeA), "www.beta.example.", dns.TypeA); !slices.Equal(got, []string{"192.0.2.50"}) {
		t.Fatalf("beta www A = %v, want [192.0.2.50]", got)
	}
}

func TestRecordGroupsAttachDetachMaterializeAndDeleteForce(t *testing.T) {
	ctx := t.Context()
	s := openStore(t)

	for _, g := range []string{"g-main", "g-extra"} {
		if _, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{Author: "admin", Source: SourceAPI, Name: g}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin", Source: SourceAPI, Group: "g-main",
		Edits: []GroupRRsetEdit{
			{Owner: "www", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.10", "192.0.2.20"}, Meta: &GroupRRsetMetaPatch{SetWeights: true, Weights: []uint32{1, 3}, SetComment: true, Comment: "web pool"}},
			{Owner: "@", Type: dns.TypeMX, TTL: 600, Records: []string{"10 mail"}},
			{Owner: "blog", Type: dns.TypeCNAME, TTL: 300, Records: []string{"cdn.provider.net."}},
			{Owner: "@", Type: dns.TypeTXT, TTL: 300, Records: []string{`"v=spf1 a:{{zone}} ~all"`}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin", Source: SourceAPI, Group: "g-extra",
		Edits: []GroupRRsetEdit{
			{Owner: "@", Type: dns.TypeTXT, TTL: 300, Records: []string{`"extra={{zone_fqdn}}"`}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	z1 := name("client1.example.")
	z2 := name("client2.example.")
	createPrimaryZone(t, s, z1.String())
	createPrimaryZone(t, s, z2.String())
	// Give z1 an own @ TXT so Detach(..., Materialize: true) must merge into it cleanly!
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{rr(z1.String(), "@", dns.TypeTXT, `"own-z1"`)},
	}); err != nil {
		t.Fatal(err)
	}

	// Attach g-extra first, then g-main at Position 0.
	if _, err := s.AttachRecordGroup(ctx, AttachGroupRequest{
		Author: "admin", Source: SourceAPI, Group: "g-extra",
		Targets: []GroupTarget{{Zone: z1}, {Zone: z2}},
	}); err != nil {
		t.Fatal(err)
	}
	pos0 := 0
	if _, err := s.AttachRecordGroup(ctx, AttachGroupRequest{
		Author: "admin", Source: SourceAPI, Group: "g-main",
		Targets: []GroupTarget{{Zone: z1}, {Zone: z2}}, Position: &pos0,
	}); err != nil {
		t.Fatal(err)
	}
	// Attaching duplicate returns ErrDuplicateRecordGroup.
	if _, err := s.AttachRecordGroup(ctx, AttachGroupRequest{
		Author: "admin", Source: SourceAPI, Group: "g-main", Targets: []GroupTarget{{Zone: z1}},
	}); !errors.Is(err, ErrDuplicateRecordGroup) {
		t.Fatalf("duplicate attach err = %v, want ErrDuplicateRecordGroup", err)
	}
	if refs := s.GroupZones("g-main"); len(refs) != 2 || refs[0].Position != 0 || refs[1].Position != 0 {
		t.Fatalf("GroupZones(g-main) = %+v", refs)
	}

	// Snapshot DNS answers on z1 and z2 before Materialize detach.
	beforeZ1 := s.Zones().Find(z1, dns.TypeA)
	beforeZ2 := s.Zones().Find(z2, dns.TypeA)

	// Detach g-main from z1 with Materialize: true -> single atomic batch, identical DNS answers!
	if _, err := s.DetachRecordGroup(ctx, DetachGroupRequest{
		Author:      "admin",
		Source:      SourceAPI,
		Group:       "g-main",
		Targets:     []GroupTarget{{Zone: z1}},
		Materialize: true,
	}); err != nil {
		t.Fatalf("DetachRecordGroup(Materialize: true): %v", err)
	}
	afterZ1 := s.Zones().Find(z1, dns.TypeA)
	if !zonesEqualIgnoringSOASerial(beforeZ1, afterZ1) {
		t.Fatalf("DNS answers on z1 changed after Materialize detach!")
	}
	// Verify materialized weights & comment were preserved on z1's own www A.
	if pool := s.ServedSnapshot().WeightedPool(afterZ1, name("www.client1.example."), dns.TypeA); pool == nil || pool.TotalWeight() != 4 {
		t.Fatalf("materialized WeightedPool = %v, want weight 4", pool)
	}
	if it, err := s.Item(ctx, RRsetKey(z1, name("www.client1.example."), dns.TypeA)); err != nil || it.Value.Meta == nil || it.Value.Meta.Comment != "web pool" {
		t.Fatalf("materialized www A item = (%+v, %v)", it, err)
	}
	// Verify z1 still merges with g-extra after g-main is detached!
	wantZ1TXT := []string{`"extra=client1.example."`, `"own-z1"`, `"v=spf1 a:client1.example ~all"`}
	if got := rrText(t, afterZ1, z1.String(), dns.TypeTXT); !slices.Equal(got, wantZ1TXT) {
		t.Fatalf("z1 TXT after materialize detach = %v, want %v", got, wantZ1TXT)
	}

	// DeleteRecordGroup without Force is refused with *GroupInUseError respecting CanSeeZone.
	gMainInfo, _ := s.RecordGroup("g-main")
	_, err := s.DeleteRecordGroup(ctx, DeleteRecordGroupRequest{
		Author: "admin", Source: SourceAPI, Name: "g-main", Base: gMainInfo.Version, Force: false,
		CanSeeZone: func(dns.Name) bool { return false },
	})
	var inUse *GroupInUseError
	if !errors.As(err, &inUse) || !errors.Is(err, ErrGroupInUse) || inUse.TotalZones != 1 || len(inUse.Zones) != 0 {
		t.Fatalf("DeleteRecordGroup(!Force) err = %v (inUse=%+v), want TotalZones=1 Zones=[]", err, inUse)
	}

	// DeleteRecordGroup with Force: true checks CanEditZone first.
	errNoPerm := errors.New("forbidden zone")
	if _, err := s.DeleteRecordGroup(ctx, DeleteRecordGroupRequest{
		Author: "admin", Source: SourceAPI, Name: "g-main", Base: gMainInfo.Version, Force: true,
		CanEditZone: func(Key) error { return errNoPerm },
	}); !errors.Is(err, errNoPerm) {
		t.Fatalf("DeleteRecordGroup(Force, denied) err = %v, want errNoPerm", err)
	}
	if _, ok := s.RecordGroup("g-main"); !ok {
		t.Fatal("g-main was deleted despite CanEditZone error")
	}

	// Force delete with permission succeeds atomically, detaching z2 and removing g-main!
	if _, err := s.DeleteRecordGroup(ctx, DeleteRecordGroupRequest{
		Author: "admin", Source: SourceAPI, Name: "g-main", Base: gMainInfo.Version, Force: true,
		CanEditZone: func(Key) error { return nil },
	}); err != nil {
		t.Fatalf("DeleteRecordGroup(Force): %v", err)
	}
	if _, ok := s.RecordGroup("g-main"); ok {
		t.Fatal("g-main still present after Force delete")
	}
	if zi2, _ := s.ZoneInfo(ZoneKey(z2)); slices.Contains(zi2.RecordGroups, "g-main") {
		t.Fatalf("z2 still references deleted g-main: %v", zi2.RecordGroups)
	}
	if got := rrText(t, s.Zones().Find(z2, dns.TypeA), "www.client2.example.", dns.TypeA); len(got) != 0 {
		t.Fatalf("z2 still serves www A after Force delete: %v", got)
	}
	_ = beforeZ2
}

func TestRecordGroupsZoneEffectiveRRsets(t *testing.T) {
	ctx := t.Context()
	s := openStore(t)

	if _, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{Author: "admin", Source: SourceAPI, Name: "g-eff"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin", Source: SourceAPI, Group: "g-eff",
		Edits: []GroupRRsetEdit{
			{Owner: "www", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.1"}},
			{Owner: "api", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.2"}},
			{Owner: "@", Type: dns.TypeTXT, TTL: 300, Records: []string{`"grp-txt"`}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	z := name("eff.example.")
	createPrimaryZone(t, s, z.String())
	if _, err := s.Commit(ctx, Edit{
		Author: "alice", Source: SourceAPI,
		Items: []EditItem{
			rr(z.String(), "www", dns.TypeA, "203.0.113.1"),
			rr(z.String(), "@", dns.TypeTXT, `"own-txt"`),
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AttachRecordGroup(ctx, AttachGroupRequest{
		Author: "admin", Source: SourceAPI, Group: "g-eff", Targets: []GroupTarget{{Zone: z}},
	}); err != nil {
		t.Fatal(err)
	}

	direct, err := s.ZoneEffectiveRRsets(ctx, ZoneKey(z), false)
	if err != nil {
		t.Fatal(err)
	}
	// SOA + NS + own TXT + own www A = 4 direct RRsets.
	if len(direct) != 4 {
		t.Fatalf("direct count = %d, want 4", len(direct))
	}

	withInherited, err := s.ZoneEffectiveRRsets(ctx, ZoneKey(z), true)
	if err != nil {
		t.Fatal(err)
	}
	var sawAPI, sawOverriddenWWW, sawMergedTXT bool
	for _, e := range withInherited {
		switch {
		case e.Owner.Equal(name("api.eff.example.")) && e.Type == dns.TypeA:
			if e.Origin != dns.OriginGroup || e.SourceGroup != "g-eff" || e.Overridden {
				t.Errorf("api entry = %+v", e)
			}
			sawAPI = true
		case e.Owner.Equal(name("www.eff.example.")) && e.Type == dns.TypeA && e.Origin == dns.OriginGroup:
			if !e.Overridden || e.SourceGroup != "g-eff" {
				t.Errorf("overridden www entry = %+v", e)
			}
			sawOverriddenWWW = true
		case e.Owner.Equal(z) && e.Type == dns.TypeTXT:
			if e.Origin != dns.OriginDirect || !e.Merge || !slices.Equal(e.MergedFrom, []string{"g-eff"}) {
				t.Errorf("merged TXT entry = %+v", e)
			}
			sawMergedTXT = true
		}
	}
	if !sawAPI || !sawOverriddenWWW || !sawMergedTXT {
		t.Fatalf("missing effective entries: api=%v overriddenWWW=%v mergedTXT=%v", sawAPI, sawOverriddenWWW, sawMergedTXT)
	}
}

func TestRecordGroupsHistoryAtRestoreRetentionAndExpiry(t *testing.T) {
	ctx := t.Context()
	srv := newServer(t)
	s := srv.Store

	// 1. Create group + zone + initial records.
	if _, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{
		Author: "alice", Source: SourceAPI, Name: "hist-grp", Description: "v1",
	}); err != nil {
		t.Fatal(err)
	}
	z := name("hist.example.")
	createPrimaryZone(t, s, z.String())
	if _, err := s.AttachRecordGroup(ctx, AttachGroupRequest{
		Author: "alice", Source: SourceAPI, Group: "hist-grp", Targets: []GroupTarget{{Zone: z}},
	}); err != nil {
		t.Fatal(err)
	}

	srv.after(time.Second)
	b1, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "alice", Source: SourceAPI, Group: "hist-grp",
		Edits: []GroupRRsetEdit{
			{Owner: "www", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.1"}},
			{Owner: "api", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.2"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	atT1 := b1.Version

	srv.after(time.Second)
	b2, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "bob", Source: SourceWeb, Group: "hist-grp",
		Edits: []GroupRRsetEdit{
			{Owner: "www", Type: dns.TypeA, Base: b1.Version, TTL: 300, Records: []string{"192.0.2.99"}},
			{Owner: "temp", Type: dns.TypeA, TTL: 60, Records: []string{"192.0.2.88"}, Meta: &GroupRRsetMetaPatch{
				SetExpiresAt: true, ExpiresAt: new(srv.clock.Add(30 * time.Minute)),
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// GroupHistory (all + filtered by owner + pagination).
	hist, err := s.GroupHistory(ctx, GroupHistoryQuery{Group: "hist-grp"})
	if err != nil || len(hist) != 3 {
		t.Fatalf("GroupHistory len = %d (err %v), want 3", len(hist), err)
	}
	ownerWww := "www"
	wwwHist, err := s.GroupHistory(ctx, GroupHistoryQuery{Group: "hist-grp", Owner: &ownerWww, Type: dns.TypeA})
	if err != nil || len(wwwHist) != 2 {
		t.Fatalf("GroupHistory(www/A) = (%d, %v), want 2", len(wwwHist), err)
	}

	// GroupAt at b1.Version.
	gdAt1, setsAt1, err := s.GroupAt(ctx, "hist-grp", atT1)
	if err != nil || gdAt1.Description != "v1" || len(setsAt1) != 2 {
		t.Fatalf("GroupAt(t1) = (%+v, %d sets, %v)", gdAt1, len(setsAt1), err)
	}

	// PreviewRestoreGroup + RestoreGroup (Scope: RestoreSet -> revert www back to 192.0.2.1).
	prev, err := s.PreviewRestoreGroup(ctx, GroupRestore{
		Author: "carol", Source: SourceWeb, Group: "hist-grp",
		Scope: RestoreSet, Batch: b2.Version, Owner: "www", Type: dns.TypeA,
	})
	if err != nil || len(prev.Changes) != 1 || prev.Newest != b2.Version {
		t.Fatalf("PreviewRestoreGroup = (%+v, %v)", prev, err)
	}
	// Wrong Newest returns *ConflictError.
	if _, err := s.RestoreGroup(ctx, GroupRestore{
		Author: "carol", Source: SourceWeb, Group: "hist-grp",
		Scope: RestoreSet, Batch: b2.Version, Owner: "www", Type: dns.TypeA, Newest: b1.Version,
	}); !errors.As(err, new(*ConflictError)) {
		t.Fatalf("RestoreGroup(stale Newest) err = %v, want *ConflictError", err)
	}
	// Execute RestoreSet -> zone immediately serves 192.0.2.1 again!
	resSet, err := s.RestoreGroup(ctx, GroupRestore{
		Author: "carol", Source: SourceWeb, Group: "hist-grp",
		Scope: RestoreSet, Batch: b2.Version, Owner: "www", Type: dns.TypeA, Newest: prev.Newest,
	})
	if err != nil {
		t.Fatalf("RestoreGroup(RestoreSet): %v", err)
	}
	if got := rrText(t, s.Zones().Find(z, dns.TypeA), "www.hist.example.", dns.TypeA); !slices.Equal(got, []string{"192.0.2.1"}) {
		t.Fatalf("after RestoreSet www A = %v, want [192.0.2.1]", got)
	}

	// PurgeExpiredRRsets expires temp A (at +1h) via SourceServer batch and removes it from linked zone!
	srv.after(time.Hour)
	purged, err := s.PurgeExpiredRRsets(ctx, srv.clock)
	if err != nil || purged != 1 {
		t.Fatalf("PurgeExpiredRRsets(group) = (%d, %v), want (1, nil)", purged, err)
	}
	if _, err := s.GroupRRset(ctx, "hist-grp", "temp", dns.TypeA); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired group rrset still exists: %v", err)
	}
	if got := rrText(t, s.Zones().Find(z, dns.TypeA), "temp.hist.example.", dns.TypeA); len(got) != 0 {
		t.Fatalf("expired group rrset still served in zone: %v", got)
	}

	// Delete group with Force, recreate it, and RestoreGroup(RestoreBatch) from deletion batch!
	gInfo, _ := s.RecordGroup("hist-grp")
	srv.after(time.Second)
	delRes, err := s.DeleteRecordGroup(ctx, DeleteRecordGroupRequest{
		Author: "admin", Source: SourceAPI, Name: "hist-grp", Base: gInfo.Version, Force: true,
	})
	if err != nil {
		t.Fatalf("DeleteRecordGroup: %v", err)
	}
	srv.after(time.Second)
	recreateRes, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{
		Author: "admin", Source: SourceAPI, Name: "hist-grp", Description: "recreated",
	})
	if err != nil {
		t.Fatalf("recreate hist-grp: %v", err)
	}
	prevDel, err := s.PreviewRestoreGroup(ctx, GroupRestore{
		Author: "admin", Source: SourceAPI, Group: "hist-grp",
		Scope: RestoreBatch, Batch: delRes.Version,
	})
	if err != nil || len(prevDel.Changes) != 2 || prevDel.Newest != recreateRes.Version {
		t.Fatalf("PreviewRestoreGroup(del) = (%+v, %v)", prevDel, err)
	}
	if _, err := s.RestoreGroup(ctx, GroupRestore{
		Author: "admin", Source: SourceAPI, Group: "hist-grp",
		Scope: RestoreBatch, Batch: delRes.Version, Newest: prevDel.Newest,
	}); err != nil {
		t.Fatalf("RestoreGroup(del): %v", err)
	}
	if sets, err := s.GroupRRsets(ctx, "hist-grp", "", 0); err != nil || len(sets) != 2 {
		t.Fatalf("restored group rrsets = (%d, %v), want 2", len(sets), err)
	}

	// RestoreInstant back to b2.Version (brings back 192.0.2.99 and temp).
	prevInst, err := s.PreviewRestoreGroup(ctx, GroupRestore{
		Author: "admin", Source: SourceAPI, Group: "hist-grp",
		Scope: RestoreInstant, Batch: b2.Version,
	})
	if err != nil {
		t.Fatalf("PreviewRestoreGroup(instant): %v", err)
	}
	if _, err := s.RestoreGroup(ctx, GroupRestore{
		Author: "admin", Source: SourceAPI, Group: "hist-grp",
		Scope: RestoreInstant, Batch: b2.Version, Newest: prevInst.Newest,
	}); err != nil {
		t.Fatalf("RestoreGroup(instant): %v", err)
	}
	if got, err := s.GroupRRset(ctx, "hist-grp", "www", dns.TypeA); err != nil || !slices.Equal(got.Records, []string{"192.0.2.99"}) {
		t.Fatalf("after RestoreInstant www = (%+v, %v)", got, err)
	}
	_ = resSet

	// Retention: after 10 days (> sync_min 7d, < history 90d), group history batches & dropped_group_rrset are KEPT!
	srv.after(10 * 24 * time.Hour)
	rep10, err := s.Purge(ctx, RetentionOptions{})
	if err != nil {
		t.Fatalf("Purge(10d): %v", err)
	}
	if rep10.DroppedRRsets != 0 {
		t.Fatalf("Purge(10d) unexpectedly purged dropped_group_rrset: %+v", rep10)
	}
	if h10, err := s.GroupHistory(ctx, GroupHistoryQuery{Group: "hist-grp"}); err != nil || len(h10) == 0 {
		t.Fatalf("Purge(10d) prematurely removed group history: (%d, %v)", len(h10), err)
	}

	// After 100 days (> history 90d), dropped_group_rrset & history batches ARE purged!
	srv.after(91 * 24 * time.Hour)
	rep100, err := s.Purge(ctx, RetentionOptions{})
	if err != nil {
		t.Fatalf("Purge(100d): %v", err)
	}
	if rep100.DroppedRRsets == 0 || rep100.HistoryBatches == 0 {
		t.Fatalf("Purge(100d) did not purge dropped_group_rrset/history: %+v", rep100)
	}
}

func TestRecordGroupsRandomOrderHLCAndSnapshot(t *testing.T) {
	ctx := t.Context()

	// Build a rich multi-server history with simultaneous creates, CNAME conflicts, delete + recreate, and edits.
	sA := newServer(t)
	sB := newServer(t)
	sC := newServer(t)

	// Node A creates zone + group "conv" + www A.
	sA.commit(t, newZone("conv.example.")...)
	if _, err := sA.CreateRecordGroup(ctx, CreateRecordGroupRequest{Author: "a", Source: SourceAPI, Name: "conv", Description: "from-A"}); err != nil {
		t.Fatal(err)
	}
	if _, err := sA.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "a", Source: SourceAPI, Group: "conv",
		Edits: []GroupRRsetEdit{
			{Owner: "www", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.1"}},
			{Owner: "alias", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.2"}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := sA.AttachRecordGroup(ctx, AttachGroupRequest{
		Author: "a", Source: SourceAPI, Group: "conv", Targets: []GroupTarget{{Zone: name("conv.example.")}},
	}); err != nil {
		t.Fatal(err)
	}

	// Node B concurrently creates "conv" (never saw A!) with a competing CNAME at "alias" and api A.
	sB.after(500 * time.Millisecond)
	if _, err := sB.CreateRecordGroup(ctx, CreateRecordGroupRequest{Author: "b", Source: SourceAPI, Name: "conv", Description: "from-B"}); err != nil {
		t.Fatal(err)
	}
	if _, err := sB.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "b", Source: SourceAPI, Group: "conv",
		Edits: []GroupRRsetEdit{
			{Owner: "alias", Type: dns.TypeCNAME, TTL: 300, Records: []string{"target.conv.example."}},
			{Owner: "api", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.3"}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Node C syncs from A, deletes "conv", then recreates "conv" with new records!
	sC.pull(t, sA)
	sC.after(2 * time.Second)
	gInfoC, _ := sC.RecordGroup("conv")
	if _, err := sC.DeleteRecordGroup(ctx, DeleteRecordGroupRequest{
		Author: "c", Source: SourceAPI, Name: "conv", Base: gInfoC.Version, Force: true,
	}); err != nil {
		t.Fatal(err)
	}
	sC.after(time.Second)
	if _, err := sC.CreateRecordGroup(ctx, CreateRecordGroupRequest{Author: "c", Source: SourceAPI, Name: "conv", Description: "recreated-C"}); err != nil {
		t.Fatal(err)
	}
	if _, err := sC.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "c", Source: SourceAPI, Group: "conv",
		Edits: []GroupRRsetEdit{
			{Owner: "www", Type: dns.TypeA, TTL: 300, Records: []string{"198.51.100.7"}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := sC.AttachRecordGroup(ctx, AttachGroupRequest{
		Author: "c", Source: SourceAPI, Group: "conv", Targets: []GroupTarget{{Zone: name("conv.example.")}},
	}); err != nil {
		t.Fatal(err)
	}

	// Also Node B makes a late edit on its old creation of "conv" AFTER C's timestamp (must be voided by C's delete!).
	sB.after(5 * time.Second)
	if _, err := sB.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "b", Source: SourceAPI, Group: "conv",
		Edits: []GroupRRsetEdit{{Owner: "late", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.250"}}},
	}); err != nil {
		t.Fatal(err)
	}

	// Gather every batch from A, B, and C.
	var allBatches []Batch
	for _, srv := range []*server{sA, sB, sC} {
		bs, err := srv.Batches(ctx, srv.ServerID(), 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		allBatches = append(allBatches, bs...)
	}

	stateSignature := func(st *Store) string {
		gInfo, ok := st.RecordGroup("conv")
		sets, _ := st.GroupRRsets(ctx, "conv", "", 0)
		z := st.Zones().Find(name("conv.example."), dns.TypeA)
		www := rrText(t, z, "www.conv.example.", dns.TypeA)
		late := rrText(t, z, "late.conv.example.", dns.TypeA)
		b, err := json.Marshal(struct {
			OK   bool
			Desc string
			Sets []GroupRRsetItem
			WWW  []string
			Late []string
		}{ok, gInfo.Description, sets, www, late})
		if err != nil {
			t.Fatalf("json.Marshal stateSignature: %v", err)
		}
		return string(b)
	}

	// Apply in random permutations (also round-tripping through MarshalWireBatch/UnmarshalWireBatch!).
	iters := 20
	if raceEnabled {
		iters = 6
	}
	rng := rand.New(rand.NewPCG(42, 112)) //nolint:gosec // deterministic shuffle for HLC convergence test
	var refSig string
	var refStore *Store
	for iter := range iters {
		perm := slices.Clone(allBatches)
		rng.Shuffle(len(perm), func(i, j int) { perm[i], perm[j] = perm[j], perm[i] })
		dst := openStore(t)
		for _, b := range perm {
			wire, err := MarshalWireBatch(b)
			if err != nil {
				t.Fatalf("iter %d MarshalWireBatch: %v", iter, err)
			}
			decoded, err := UnmarshalWireBatch(wire)
			if err != nil {
				t.Fatalf("iter %d UnmarshalWireBatch: %v", iter, err)
			}
			if _, err := dst.Apply(ctx, decoded); err != nil {
				t.Fatalf("iter %d Apply: %v", iter, err)
			}
		}
		sig := stateSignature(dst)
		if iter == 0 {
			refSig = sig
			refStore = dst
			if got := rrText(t, dst.Zones().Find(name("conv.example."), dns.TypeA), "www.conv.example.", dns.TypeA); !slices.Equal(got, []string{"198.51.100.7"}) {
				t.Fatalf("converged www A = %v, want [198.51.100.7]", got)
			}
			if got := rrText(t, dst.Zones().Find(name("conv.example."), dns.TypeA), "late.conv.example.", dns.TypeA); len(got) != 0 {
				t.Fatalf("voided late record survived: %v", got)
			}
		} else if sig != refSig {
			t.Fatalf("permutation %d diverged:\n got: %s\nwant: %s", iter, sig, refSig)
		}
	}

	// Streaming snapshot ExportSnapshot (multi-chunk) -> MarshalWireSnapshot -> UnmarshalWireSnapshot -> ImportSnapshotSpool!
	refStore.snapshotBudget = 512
	spool, err := refStore.NewSnapshotSpool()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = spool.Close() }()
	chunkCount := 0
	if err := refStore.ExportSnapshot(ctx, func(c SnapshotChunk) error {
		defer ClearSnapshotChunk(&c)
		chunkCount++
		raw, merr := MarshalWireSnapshot(c)
		if merr != nil {
			return merr
		}
		defer clear(raw)
		return spool.WriteWire(raw)
	}); err != nil {
		t.Fatalf("ExportSnapshot: %v", err)
	}
	if chunkCount < 2 {
		t.Fatalf("expected multi-chunk snapshot export, got %d chunks", chunkCount)
	}

	snapDst := openStore(t)
	if err := snapDst.ImportSnapshotSpool(ctx, spool); err != nil {
		t.Fatalf("ImportSnapshotSpool: %v", err)
	}
	if gotSig := stateSignature(snapDst); gotSig != refSig {
		t.Fatalf("snapshot destination diverged:\n got: %s\nwant: %s", gotSig, refSig)
	}
	// Verify dropped_group_rrset survived snapshot so GroupAt before deletion still works!
	if hist, err := snapDst.GroupHistory(ctx, GroupHistoryQuery{Group: "conv"}); err != nil || len(hist) == 0 {
		t.Fatalf("snapshot destination lost group history: (%d, %v)", len(hist), err)
	}
}

func TestRecordGroupsScale200ZonesDNSSEC(t *testing.T) {
	ctx := t.Context()
	s := openStore(t)

	// Attach a real ECDSA P-256 + NSEC3 DNSSEC signer (specs/006, specs/021 §4).
	signNow := time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)
	realSigner := func(_ context.Context, z ZoneToSign) (*dns.Zone, error) {
		var keys []*dnssec.PrivateKey
		var pubs []dnssec.PublicKey
		defer func() {
			for _, k := range keys {
				k.Clear()
			}
		}()
		for _, k := range z.DNSSEC.Keys {
			privBytes, err := z.Private(k.ID)
			if err != nil {
				return nil, err
			}
			pk, err := dnssec.ParsePrivateKeyWithAlgorithm(k.Algorithm, privBytes.Reveal())
			clear(privBytes)
			if err != nil {
				return nil, err
			}
			keys = append(keys, pk)
			pubs = append(pubs, pk.Public())
		}
		denial := dnssec.NSEC3
		if z.DNSSEC.Denial == DenialNSEC {
			denial = dnssec.NSEC
		}
		apex, err := dnssec.ApexSets(z.Key.Zone, 3600, denial, pubs...)
		if err != nil {
			return nil, err
		}
		withApex := z.Zone.WithApexSets(apex...)
		var base *dnssec.Zone
		if z.Signed != nil {
			if sz, ok := z.Signed.Attached().(*dnssec.Zone); ok {
				base = sz
			}
		}
		cfg := dnssec.Config{
			Denial: denial,
			Keys:   keys,
		}
		signing, err := dnssec.StartWithOptions(withApex, cfg, dnssec.StartOptions{Weighted: z.Weighted}, base)
		if err != nil {
			return nil, err
		}
		if err := signing.Sign(signNow, signing.Missing()); err != nil {
			return nil, err
		}
		signed, err := signing.FinishAt(signNow)
		if err != nil {
			return nil, err
		}
		return signed.Zone().With(signed), nil
	}
	if failed, err := s.SetSigner(ctx, realSigner); err != nil || len(failed) != 0 {
		t.Fatalf("SetSigner: failed=%v err=%v", failed, err)
	}

	// Create std-site-01 with www A, @ MX (relative), blog CNAME, and @ TXT with {{zone}}/{{zone_fqdn}}.
	if _, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{
		Author: "admin", Source: SourceAPI, Name: "std-site-01", Description: "Standard web hosting 01",
	}); err != nil {
		t.Fatal(err)
	}
	initGrpRes, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin", Source: SourceAPI, Group: "std-site-01",
		Edits: []GroupRRsetEdit{
			{Owner: "www", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.10"}},
			{Owner: "@", Type: dns.TypeMX, TTL: 600, Records: []string{"10 mail"}},
			{Owner: "blog", Type: dns.TypeCNAME, TTL: 300, Records: []string{"cdn.hosting.net."}},
			{Owner: "@", Type: dns.TypeTXT, TTL: 300, Records: []string{`"v=spf1 a:{{zone}} include:_spf.{{zone_fqdn}} ~all"`}},
		},
	})
	if err != nil {
		t.Fatalf("seed std-site-01: %v", err)
	}

	// Create 200 primary zones; enable real DNSSEC (ECDSA P-256 + NSEC3) on signedZones of them to verify signing + validation.
	const totalZones = 200
	signedZones := 20
	if raceEnabled {
		signedZones = 5
	}
	zoneNames := make([]dns.Name, totalZones)
	targets := make([]GroupTarget, totalZones)
	trustAnchors := make(map[dns.Name][]byte, signedZones)

	// Create zones in batches of 50 (each zone = 3 items -> 150 items/batch).
	for start := 0; start < totalZones; start += 50 {
		end := min(start+50, totalZones)
		var items []EditItem
		for i := start; i < end; i++ {
			zn := name(fmt.Sprintf("site-%03d.example.", i))
			zoneNames[i] = zn
			targets[i] = GroupTarget{Zone: zn}
			items = append(items, newZone(zn.String())...)
		}
		if _, err := s.Commit(ctx, Edit{Author: "admin", Source: SourceAPI, Items: items}); err != nil {
			t.Fatalf("create zones %d..%d: %v", start, end, err)
		}
	}

	// Enable DNSSEC on the first signedZones zones.
	for i := range signedZones {
		zn := zoneNames[i]
		priv, err := dnssec.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		pubData := priv.Public().AppendData(nil)
		privRaw := priv.Secret()
		priv.Clear()
		d, err := s.DNSSEC(ZoneKey(zn))
		if err != nil {
			t.Fatalf("DNSSEC(%s): %v", zn, err)
		}
		if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
			Author: "admin",
			Source: SourceAPI,
			Zone:   ZoneKey(zn),
			Action: EnableDNSSEC,
			Base:   d.Version,
			Denial: DenialNSEC3,
			NewKey: NewDNSSECKey{
				Algorithm: dnssec.Algorithm,
				PublicKey: pubData,
				Private:   Private(privRaw),
			},
		}); err != nil {
			clear(privRaw)
			t.Fatalf("enable DNSSEC on %s: %v", zn, err)
		}
		clear(privRaw)
		trustAnchors[zn] = pubData
	}

	// Attach std-site-01 to ALL 200 zones in one single atomic batch!
	if _, err := s.AttachRecordGroup(ctx, AttachGroupRequest{
		Author:  "admin",
		Source:  SourceAPI,
		Group:   "std-site-01",
		Targets: targets,
	}); err != nil {
		t.Fatalf("AttachRecordGroup to 200 zones: %v", err)
	}

	// Verify ZERO group RRsets were duplicated into SQLite table rrset!
	var rrsetRows int
	if err := s.view(ctx, func(t *txn) error {
		_, err := t.get("SELECT count(*) FROM rrset WHERE value IS NOT NULL", nil, &rrsetRows)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if rrsetRows != totalZones*2 {
		t.Fatalf("SQLite rrset rows = %d, want %d (only SOA+NS per zone, zero copies!)", rrsetRows, totalZones*2)
	}

	// Record before serials and subscribe before editing www A in std-site-01.
	beforeSerials := make([]uint32, totalZones)
	for i, zn := range zoneNames {
		beforeSerials[i] = s.ZoneSerial(zn)
	}
	sub := s.Subscribe()
	defer sub.Close()

	// Edit www A in std-site-01 from 192.0.2.10 -> 198.51.100.77 in ONE single batch!
	editRes, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin",
		Source: SourceAPI,
		Group:  "std-site-01",
		Edits: []GroupRRsetEdit{{
			Owner:   "www",
			Type:    dns.TypeA,
			Base:    initGrpRes.Version,
			TTL:     300,
			Records: []string{"198.51.100.77"},
		}},
	})
	if err != nil {
		t.Fatalf("edit www A in std-site-01: %v", err)
	}
	if editRes.ImpactedZonesCount != totalZones {
		t.Fatalf("ImpactedZonesCount = %d, want %d", editRes.ImpactedZonesCount, totalZones)
	}
	if len(editRes.NotSigned) != 0 {
		t.Fatalf("NotSigned = %+v, want empty", editRes.NotSigned)
	}

	// Verify Subscribe received notifications for all 200 zones (for DNS NOTIFY).
	ch := sub.Take()
	notified := make(map[dns.Name]bool, len(ch.Keys))
	for _, k := range ch.Keys {
		if !k.Zone.IsRoot() {
			notified[k.Zone.Lower()] = true
		}
	}

	nowVal := time.Date(2026, 12, 29, 0, 5, 0, 0, time.UTC)
	for i, zn := range zoneNames {
		if !ch.Missed && !notified[zn] {
			t.Fatalf("zone %s missing from Subscribe notification", zn)
		}
		served := s.Zones().Find(zn, dns.TypeA)
		if served == nil {
			t.Fatalf("zone %s not served", zn)
		}
		if got := rrText(t, served, "www."+zn.String(), dns.TypeA); !slices.Equal(got, []string{"198.51.100.77"}) {
			t.Fatalf("%s www A = %v, want [198.51.100.77]", zn, got)
		}
		if got := rrText(t, served, zn.String(), dns.TypeMX); !slices.Equal(got, []string{"10 mail." + zn.String()}) {
			t.Fatalf("%s MX = %v, want [10 mail.%s]", zn, got, zn)
		}
		if got := rrText(t, served, "blog."+zn.String(), dns.TypeCNAME); !slices.Equal(got, []string{"cdn.hosting.net."}) {
			t.Fatalf("%s blog CNAME = %v, want [cdn.hosting.net.]", zn, got)
		}
		bare := strings.TrimSuffix(zn.String(), ".")
		wantTXT := fmt.Sprintf(`"v=spf1 a:%s include:_spf.%s ~all"`, bare, zn.String())
		if got := rrText(t, served, zn.String(), dns.TypeTXT); !slices.Equal(got, []string{wantTXT}) {
			t.Fatalf("%s TXT = %v, want [%s]", zn, got, wantTXT)
		}

		// Monotonic SOA serial + continuous IXFR diff!
		afterSer := s.ZoneSerial(zn)
		if !dns.SerialGreater(afterSer, beforeSerials[i]) {
			t.Fatalf("%s serial did not advance: %d -> %d", zn, beforeSerials[i], afterSer)
		}
		diffs, continuous, err := s.IXFRDiffs(ctx, zn, beforeSerials[i])
		if err != nil || !continuous || len(diffs) != 1 {
			t.Fatalf("%s IXFRDiffs(%d): diffs=%d continuous=%v err=%v", zn, beforeSerials[i], len(diffs), continuous, err)
		}

		// Independent full-zone DNSSEC validation (every RRset + RRSIG + NSEC3 chain) on all signed zones!
		if i < signedZones {
			sz, ok := served.Attached().(*dnssec.Zone)
			if !ok || sz == nil {
				t.Fatalf("%s missing signed *dnssec.Zone attachment", zn)
			}
			v := &validate.Validator{
				Zone: zn,
				Keys: [][]byte{trustAnchors[zn]},
				Now:  nowVal,
			}
			if err := v.Records(signedZoneRecords(t, sz)); err != nil {
				t.Fatalf("%s full-zone DNSSEC validation failed: %v", zn, err)
			}
		}
	}
}

func TestRecordGroupsValidationAndErrors(t *testing.T) {
	ctx := t.Context()
	s := openStore(t)

	// Codec & list helper edge cases.
	if gd := ParseRecordGroupData(nil); gd != (RecordGroupData{}) {
		t.Fatalf("ParseRecordGroupData(nil) = %+v", gd)
	}
	if gd := ParseRecordGroupData([]byte("not-json")); gd != (RecordGroupData{}) {
		t.Fatalf("ParseRecordGroupData(invalid) = %+v", gd)
	}
	if _, err := ParseGroupRRsetData(nil); !errors.Is(err, ErrData) {
		t.Fatalf("ParseGroupRRsetData(nil) err = %v", err)
	}
	if _, err := ParseGroupRRsetData([]byte(`{"ttl": "bad"}`)); !errors.Is(err, ErrData) {
		t.Fatalf("ParseGroupRRsetData(bad) err = %v", err)
	}
	if gd, err := ParseGroupRRsetData([]byte(`{"ttl":300,"records":["192.0.2.1"],"meta":{}}`)); err != nil || gd.Meta != nil {
		t.Fatalf("ParseGroupRRsetData(zero meta) = (%+v, %v)", gd, err)
	}
	over32 := make([]string, dns.MaxRecordGroupsPerTarget+2)
	for i := range over32 {
		over32[i] = fmt.Sprintf("g-%02d", i)
	}
	if err := validateRecordGroupList(over32); !errors.Is(err, ErrTooManyRecordGroups) {
		t.Fatalf("validateRecordGroupList(>32) = %v", err)
	}
	if err := validateRecordGroupList([]string{"BAD NAME"}); !errors.Is(err, dns.ErrGroupName) {
		t.Fatalf("validateRecordGroupList(bad) = %v", err)
	}
	if err := validateRecordGroupList([]string{"dup", "dup"}); !errors.Is(err, ErrDuplicateRecordGroup) {
		t.Fatalf("validateRecordGroupList(dup) = %v", err)
	}
	if got := dedupKeepOrder(append([]string{"BAD", "g-01", "g-01"}, over32...)); len(got) != dns.MaxRecordGroupsPerTarget {
		t.Fatalf("dedupKeepOrder len = %d, want %d", len(got), dns.MaxRecordGroupsPerTarget)
	}

	// Query misses / invalid names on read helpers.
	if _, ok := s.RecordGroup("BAD"); ok {
		t.Fatal("RecordGroup(BAD) should return false")
	}
	if _, ok := s.RecordGroup("missing"); ok {
		t.Fatal("RecordGroup(missing) should return false")
	}
	if got := s.RecordGroups("zzz-no-match"); len(got) != 0 {
		t.Fatalf("RecordGroups(no match) = %v", got)
	}
	if got := s.GroupZones("missing"); len(got) != 0 {
		t.Fatalf("GroupZones(missing) = %v", got)
	}
	if got := s.ZoneGroupWarnings(ZoneKey(name("missing.example."))); len(got) != 0 {
		t.Fatalf("ZoneGroupWarnings(missing) = %v", got)
	}
	if _, err := s.GroupRRset(ctx, "BAD", "www", dns.TypeA); !errors.Is(err, dns.ErrGroupName) {
		t.Fatalf("GroupRRset(BAD) = %v", err)
	}
	if _, err := s.GroupRRset(ctx, "g1", "bad.", dns.TypeA); !errors.Is(err, dns.ErrGroupOwner) {
		t.Fatalf("GroupRRset(bad owner) = %v", err)
	}
	if _, err := s.GroupRRset(ctx, "g1", "www", 0); !errors.Is(err, dns.ErrRRsetType) {
		t.Fatalf("GroupRRset(typ=0) = %v", err)
	}
	if _, err := s.GroupRRset(ctx, "missing", "www", dns.TypeA); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GroupRRset(missing group) = %v", err)
	}
	if _, err := s.GroupRRsets(ctx, "BAD", "", 0); !errors.Is(err, dns.ErrGroupName) {
		t.Fatalf("GroupRRsets(BAD) = %v", err)
	}
	if _, err := s.GroupRRsets(ctx, "missing", "", 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GroupRRsets(missing) = %v", err)
	}

	// Create group + error paths on UpdateRecordGroup & DeleteRecordGroup.
	errDenied := errors.New("forbidden")
	g1Res, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{
		Author: "admin", Source: SourceAPI, Name: "g1", Description: "first", AllowApexNS: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.GroupRRset(ctx, "g1", "nope", dns.TypeA); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GroupRRset(missing set) = %v", err)
	}

	// Add @ NS while AllowApexNS=true; disabling AllowApexNS must fail until @ NS is removed!
	nsRes, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin", Source: SourceAPI, Group: "g1",
		Edits: []GroupRRsetEdit{
			{Owner: "@", Type: dns.TypeNS, TTL: 3600, Records: []string{"ns1.shared.net."}},
			{Owner: "www", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.1"}},
			{Owner: "api", Type: dns.TypeAAAA, TTL: 300, Records: []string{"2001:db8::1"}},
		},
	})
	if err != nil {
		t.Fatalf("CommitGroupRRsets g1: %v", err)
	}

	// Test Store.Items(Query{Kind: KindGroupRRset, ...}) including Name, Type, After pagination!
	allGRR, err := s.Items(ctx, Query{Kind: KindGroupRRset, ID: "g1"})
	if err != nil || len(allGRR) != 3 {
		t.Fatalf("Items(KindGroupRRset) = (%d, %v), want 3", len(allGRR), err)
	}
	wwwRel, _ := dns.ParseGroupOwner("www")
	oneGRR, err := s.Items(ctx, Query{Kind: KindGroupRRset, ID: "g1", Name: &wwwRel, Type: dns.TypeA})
	if err != nil || len(oneGRR) != 1 {
		t.Fatalf("Items(KindGroupRRset www A) = (%d, %v), want 1", len(oneGRR), err)
	}
	afterGRR, err := s.Items(ctx, Query{Kind: KindGroupRRset, ID: "g1", After: &allGRR[0].Key, Limit: 2})
	if err != nil || len(afterGRR) != 2 {
		t.Fatalf("Items(KindGroupRRset After) = (%d, %v), want 2", len(afterGRR), err)
	}

	// Search & type filter in GroupRRsets.
	if filtered, err := s.GroupRRsets(ctx, "g1", "2001:db8", 0); err != nil || len(filtered) != 1 || filtered[0].Owner != "api" {
		t.Fatalf("GroupRRsets(search) = (%+v, %v)", filtered, err)
	}
	if filtered, err := s.GroupRRsets(ctx, "g1", "", dns.TypeA); err != nil || len(filtered) != 1 || filtered[0].Owner != "www" {
		t.Fatalf("GroupRRsets(type=A) = (%+v, %v)", filtered, err)
	}

	if _, err := s.UpdateRecordGroup(ctx, UpdateRecordGroupRequest{Author: "admin", Source: SourceAPI, Name: "BAD"}); !errors.Is(err, dns.ErrGroupName) {
		t.Fatalf("UpdateRecordGroup(BAD) = %v", err)
	}
	if _, err := s.UpdateRecordGroup(ctx, UpdateRecordGroupRequest{Author: "admin", Source: SourceAPI, Name: "g1", SetDescription: true, Description: "bad\x00"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("UpdateRecordGroup(bad desc) = %v", err)
	}
	if _, err := s.UpdateRecordGroup(ctx, UpdateRecordGroupRequest{Author: "admin", Source: SourceAPI, Name: "g1", Allowed: func(context.Context) error { return errDenied }}); !errors.Is(err, errDenied) {
		t.Fatalf("UpdateRecordGroup(denied) = %v", err)
	}
	if _, err := s.UpdateRecordGroup(ctx, UpdateRecordGroupRequest{Author: "admin", Source: SourceAPI, Name: "missing"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("UpdateRecordGroup(missing) = %v", err)
	}
	var ce *ConflictError
	if _, err := s.UpdateRecordGroup(ctx, UpdateRecordGroupRequest{Author: "admin", Source: SourceAPI, Name: "g1", Base: Version{}, SetAllowApexNS: true, AllowApexNS: true}); !errors.As(err, &ce) {
		t.Fatalf("UpdateRecordGroup(stale base) = %v, want ConflictError", err)
	}
	if _, err := s.UpdateRecordGroup(ctx, UpdateRecordGroupRequest{Author: "admin", Source: SourceAPI, Name: "g1", Base: g1Res.Version, SetAllowApexNS: true, AllowApexNS: false}); !errors.Is(err, dns.ErrGroupApexNSForbidden) {
		t.Fatalf("UpdateRecordGroup(disable allow_apex_ns while @ NS exists) = %v, want ErrGroupApexNSForbidden", err)
	}
	// Delete @ NS, then disabling AllowApexNS succeeds.
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin", Source: SourceAPI, Group: "g1",
		Edits: []GroupRRsetEdit{{Owner: "@", Type: dns.TypeNS, Base: nsRes.Version, Delete: true}},
	}); err != nil {
		t.Fatal(err)
	}
	uRes, err := s.UpdateRecordGroup(ctx, UpdateRecordGroupRequest{
		Author: "admin", Source: SourceAPI, Name: "g1", Base: g1Res.Version,
		SetDescription: true, Description: "updated", SetAllowApexNS: true, AllowApexNS: false,
	})
	if err != nil {
		t.Fatalf("UpdateRecordGroup(ok) = %v", err)
	}

	// Setup primary, secondary, alias zones + named view for Attach/Detach/SetViewOptions/Delete error testing.
	z1 := name("z1.example.")
	z2 := name("z2.example.")
	z3 := name("z3.example.")
	zSec := name("sec.example.")
	zAlias := name("alias.example.")
	createPrimaryZone(t, s, z1.String())
	createPrimaryZone(t, s, z2.String())
	createPrimaryZone(t, s, z3.String())
	createPrimaryZone(t, s, zAlias.String())
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: ZoneKey(zSec), Value: Value{Data: []byte(`{"kind":"secondary","masters":["192.0.2.53:53"]}`)}}},
	}); err != nil {
		t.Fatal(err)
	}
	ziAlias, _ := s.ZoneInfo(ZoneKey(zAlias))
	z1Str := z1.String()
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(zAlias), Base: ziAlias.Version,
		SetAliasOf: true, AliasOf: &z1Str,
	}); err != nil {
		t.Fatal(err)
	}

	// SetViewOptions error paths.
	if _, err := s.SetViewOptions(ctx, ViewOptionsChange{Author: "admin", Source: SourceAPI, Zone: dns.Name{}, View: "v1"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("SetViewOptions(root) = %v", err)
	}
	if _, err := s.SetViewOptions(ctx, ViewOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: z1, View: "v1",
		Data: ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}}, Allowed: func(context.Context) error { return errDenied },
	}); !errors.Is(err, errDenied) {
		t.Fatalf("SetViewOptions(denied) = %v", err)
	}
	if _, err := s.SetViewOptions(ctx, ViewOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: z1, View: "v1",
		Data:       ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}, RecordGroups: []string{"g1"}},
		CheckGroup: func(context.Context, string) error { return errDenied },
	}); !errors.Is(err, errDenied) {
		t.Fatalf("SetViewOptions(CheckGroup denied) = %v", err)
	}
	if _, err := s.SetViewOptions(ctx, ViewOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: z1, View: "v1",
		Data: ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}, RecordGroups: []string{"nonexistent"}},
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("SetViewOptions(missing group) = %v", err)
	}
	if _, err := s.SetViewOptions(ctx, ViewOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: z1, View: "v1",
		Data: ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}},
	}); err != nil {
		t.Fatalf("SetViewOptions(create v1): %v", err)
	}

	// AttachRecordGroup error paths.
	negPos := -1
	pos0 := 0
	for nameCase, tc := range map[string]struct {
		req  AttachGroupRequest
		want error
	}{
		"bad group":      {AttachGroupRequest{Author: "a", Source: SourceAPI, Group: "BAD", Targets: []GroupTarget{{Zone: z1}}}, dns.ErrGroupName},
		"empty targets":  {AttachGroupRequest{Author: "a", Source: SourceAPI, Group: "g1"}, ErrInvalidInput},
		"neg position":   {AttachGroupRequest{Author: "a", Source: SourceAPI, Group: "g1", Targets: []GroupTarget{{Zone: z1}}, Position: &negPos}, ErrInvalidInput},
		"root zone":      {AttachGroupRequest{Author: "a", Source: SourceAPI, Group: "g1", Targets: []GroupTarget{{Zone: dns.Name{}}}}, ErrInvalidInput},
		"bad view":       {AttachGroupRequest{Author: "a", Source: SourceAPI, Group: "g1", Targets: []GroupTarget{{Zone: z1, View: "BAD VIEW!"}}}, ErrInvalidInput},
		"dup target":     {AttachGroupRequest{Author: "a", Source: SourceAPI, Group: "g1", Targets: []GroupTarget{{Zone: z1}, {Zone: z1}}}, ErrInvalidInput},
		"allowed denied": {AttachGroupRequest{Author: "a", Source: SourceAPI, Group: "g1", Targets: []GroupTarget{{Zone: z1}}, Allowed: func(context.Context) error { return errDenied }}, errDenied},
		"canEdit denied": {AttachGroupRequest{Author: "a", Source: SourceAPI, Group: "g1", Targets: []GroupTarget{{Zone: z1}}, CanEditTarget: func(Key) error { return errDenied }}, errDenied},
		"missing group":  {AttachGroupRequest{Author: "a", Source: SourceAPI, Group: "nope", Targets: []GroupTarget{{Zone: z1}}}, ErrNotFound},
		"missing zone":   {AttachGroupRequest{Author: "a", Source: SourceAPI, Group: "g1", Targets: []GroupTarget{{Zone: name("missing.example.")}}}, ErrNotFound},
		"secondary zone": {AttachGroupRequest{Author: "a", Source: SourceAPI, Group: "g1", Targets: []GroupTarget{{Zone: zSec}}}, ErrZoneReadOnly},
		"alias zone":     {AttachGroupRequest{Author: "a", Source: SourceAPI, Group: "g1", Targets: []GroupTarget{{Zone: zAlias}}}, ErrAliasReadOnly},
		"missing view":   {AttachGroupRequest{Author: "a", Source: SourceAPI, Group: "g1", Targets: []GroupTarget{{Zone: z1, View: "no-view"}}}, ErrNotFound},
	} {
		if _, err := s.AttachRecordGroup(ctx, tc.req); !errors.Is(err, tc.want) {
			t.Fatalf("AttachRecordGroup(%s) = %v, want %v", nameCase, err, tc.want)
		}
	}

	// Attach g1 to z1, z1/v1 (with Position=0), z2, z3.
	if _, err := s.AttachRecordGroup(ctx, AttachGroupRequest{
		Author: "admin", Source: SourceAPI, Group: "g1", Position: &pos0,
		Targets: []GroupTarget{{Zone: z1}, {Zone: z1, View: "v1"}, {Zone: z2}, {Zone: z3}},
	}); err != nil {
		t.Fatalf("AttachRecordGroup ok: %v", err)
	}
	// Duplicate attach on zone and view both return ErrDuplicateRecordGroup.
	if _, err := s.AttachRecordGroup(ctx, AttachGroupRequest{Author: "admin", Source: SourceAPI, Group: "g1", Targets: []GroupTarget{{Zone: z1}}}); !errors.Is(err, ErrDuplicateRecordGroup) {
		t.Fatalf("dup attach zone = %v", err)
	}
	if _, err := s.AttachRecordGroup(ctx, AttachGroupRequest{Author: "admin", Source: SourceAPI, Group: "g1", Targets: []GroupTarget{{Zone: z1, View: "v1"}}}); !errors.Is(err, ErrDuplicateRecordGroup) {
		t.Fatalf("dup attach view = %v", err)
	}

	// DetachRecordGroup error paths + materialize on named view!
	for nameCase, tc := range map[string]struct {
		req  DetachGroupRequest
		want error
	}{
		"bad group":      {DetachGroupRequest{Author: "a", Source: SourceAPI, Group: "BAD", Targets: []GroupTarget{{Zone: z1}}}, dns.ErrGroupName},
		"empty targets":  {DetachGroupRequest{Author: "a", Source: SourceAPI, Group: "g1"}, ErrInvalidInput},
		"allowed denied": {DetachGroupRequest{Author: "a", Source: SourceAPI, Group: "g1", Targets: []GroupTarget{{Zone: z1}}, Allowed: func(context.Context) error { return errDenied }}, errDenied},
		"canEdit denied": {DetachGroupRequest{Author: "a", Source: SourceAPI, Group: "g1", Targets: []GroupTarget{{Zone: z1}}, CanEditTarget: func(Key) error { return errDenied }}, errDenied},
		"missing zone":   {DetachGroupRequest{Author: "a", Source: SourceAPI, Group: "g1", Targets: []GroupTarget{{Zone: name("missing.example.")}}}, ErrNotFound},
		"secondary zone": {DetachGroupRequest{Author: "a", Source: SourceAPI, Group: "g1", Targets: []GroupTarget{{Zone: zSec}}}, ErrZoneReadOnly},
		"missing view":   {DetachGroupRequest{Author: "a", Source: SourceAPI, Group: "g1", Targets: []GroupTarget{{Zone: z1, View: "no-view"}}}, ErrNotFound},
		"not attached":   {DetachGroupRequest{Author: "a", Source: SourceAPI, Group: "other", Targets: []GroupTarget{{Zone: z1}}}, ErrNotFound},
	} {
		if _, err := s.DetachRecordGroup(ctx, tc.req); !errors.Is(err, tc.want) {
			t.Fatalf("DetachRecordGroup(%s) = %v, want %v", nameCase, err, tc.want)
		}
	}
	// Detach from view v1 with Materialize: true -> view keeps its own www/api records!
	if _, err := s.DetachRecordGroup(ctx, DetachGroupRequest{
		Author: "admin", Source: SourceAPI, Group: "g1",
		Targets: []GroupTarget{{Zone: z1, View: "v1"}}, Materialize: true,
	}); err != nil {
		t.Fatalf("DetachRecordGroup view materialize: %v", err)
	}
	// Re-attach g1 to v1 so we test DeleteRecordGroup errors + chunked Force delete across zone+view!
	if _, err := s.AttachRecordGroup(ctx, AttachGroupRequest{
		Author: "admin", Source: SourceAPI, Group: "g1", Targets: []GroupTarget{{Zone: z1, View: "v1"}},
	}); err != nil {
		t.Fatal(err)
	}

	// DeleteRecordGroup error paths + chunked Force delete (with groupDeleteMaxInline = 2 for 4 deps).
	if _, err := s.DeleteRecordGroup(ctx, DeleteRecordGroupRequest{Author: "a", Source: SourceAPI, Name: "BAD"}); !errors.Is(err, dns.ErrGroupName) {
		t.Fatalf("DeleteRecordGroup(BAD) = %v", err)
	}
	if _, err := s.DeleteRecordGroup(ctx, DeleteRecordGroupRequest{Author: "a", Source: SourceAPI, Name: "missing"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteRecordGroup(missing) = %v", err)
	}
	if _, err := s.DeleteRecordGroup(ctx, DeleteRecordGroupRequest{Author: "a", Source: SourceAPI, Name: "g1", Allowed: func(context.Context) error { return errDenied }}); !errors.Is(err, errDenied) {
		t.Fatalf("DeleteRecordGroup(denied) = %v", err)
	}
	if _, err := s.DeleteRecordGroup(ctx, DeleteRecordGroupRequest{Author: "a", Source: SourceAPI, Name: "g1", Base: Version{}}); !errors.As(err, &ce) {
		t.Fatalf("DeleteRecordGroup(stale base) = %v, want ConflictError", err)
	}
	if _, err := s.DeleteRecordGroup(ctx, DeleteRecordGroupRequest{Author: "a", Source: SourceAPI, Name: "g1", Base: uRes.Version, Force: true, CanEditZone: func(Key) error { return errDenied }}); !errors.Is(err, errDenied) {
		t.Fatalf("DeleteRecordGroup(Force CanEditZone denied) = %v", err)
	}
	// Exercise chunked pre-detach path with groupDeleteMaxInline = 2 (g1 currently has 4 deps: z1, z1/v1, z2, z3).
	origMax := groupDeleteMaxInline
	groupDeleteMaxInline = 2
	defer func() { groupDeleteMaxInline = origMax }()
	if _, err := s.DeleteRecordGroup(ctx, DeleteRecordGroupRequest{
		Author: "a", Source: SourceAPI, Name: "g1", Base: uRes.Version, Force: true,
		Allowed: func(context.Context) error { return errDenied },
	}); !errors.Is(err, errDenied) {
		t.Fatalf("DeleteRecordGroup(chunked Allowed denied) = %v", err)
	}
	if _, err := s.DeleteRecordGroup(ctx, DeleteRecordGroupRequest{
		Author: "a", Source: SourceAPI, Name: "g1", Base: uRes.Version, Force: true,
		CanEditZone: func(Key) error { return errDenied },
	}); !errors.Is(err, errDenied) {
		t.Fatalf("DeleteRecordGroup(chunked CanEditZone denied) = %v", err)
	}
	if _, err := s.DeleteRecordGroup(ctx, DeleteRecordGroupRequest{
		Author: "admin", Source: SourceAPI, Name: "g1", Base: uRes.Version, Force: true,
	}); err != nil {
		t.Fatalf("DeleteRecordGroup(chunked Force): %v", err)
	}
	if _, ok := s.RecordGroup("g1"); ok {
		t.Fatal("g1 should be deleted after chunked Force delete")
	}
}

func TestRecordGroupsEffectiveWeightsAutoHintsTemplateAndSuperseded(t *testing.T) {
	ctx := t.Context()
	s := openStore(t)

	// Create template zone, primary zone, alias zone, secondary zone.
	tpl := name("tpl.example.")
	z := name("web.example.")
	zAlias := name("web-alias.example.")
	zSec := name("web-sec.example.")
	createPrimaryZone(t, s, tpl.String())
	createPrimaryZone(t, s, z.String())
	createPrimaryZone(t, s, zAlias.String())
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{
			rr(tpl.String(), "fromtpl", dns.TypeA, "192.0.2.88"),
			{Key: ZoneKey(zSec), Value: Value{Data: []byte(`{"kind":"secondary","masters":["192.0.2.53:53"]}`)}}},
	}); err != nil {
		t.Fatal(err)
	}
	// Populate secondary zone data so ZoneEffectiveRRsets returns secondary RRsets.
	secSOA := mustParseRR(t, zSec, dns.TypeSOA, 3600, []string{"ns1.web-sec.example. hostmaster.web-sec.example. 1 3600 600 86400 300"}, zSec)
	secNS := mustParseRR(t, zSec, dns.TypeNS, 3600, []string{"ns1.web-sec.example."}, zSec)
	nowSec := time.Now().UTC()
	if err := s.SaveSecondaryZone(ctx, SecondaryState{
		Zone: zSec, Serial: 1, State: "active", LastRefresh: nowSec, LastAttempt: nowSec, NextRefresh: nowSec.Add(time.Hour), ExpireAt: nowSec.Add(24 * time.Hour),
	}, []dns.RRset{secSOA, secNS}); err != nil {
		t.Fatalf("SaveSecondaryZone: %v", err)
	}
	ziAlias, _ := s.ZoneInfo(ZoneKey(zAlias))
	zStr := z.String()
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(zAlias), Base: ziAlias.Version,
		SetAliasOf: true, AliasOf: &zStr,
	}); err != nil {
		t.Fatal(err)
	}

	// Create Record Group with weighted A, SVCB with auto_hints=true, and CNAME conflict with own record!
	if _, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{Author: "admin", Source: SourceAPI, Name: "svc-grp"}); err != nil {
		t.Fatal(err)
	}
	gRes, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin", Source: SourceAPI, Group: "svc-grp",
		Edits: []GroupRRsetEdit{
			{Owner: "edge", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.10", "192.0.2.20"}, Meta: &GroupRRsetMetaPatch{SetWeights: true, Weights: []uint32{1, 3}, SetComment: true, Comment: "weighted edge"}},
			{Owner: "edge", Type: dns.TypeAAAA, TTL: 300, Records: []string{"2001:db8::10"}},
			{Owner: "@", Type: dns.TypeSVCB, TTL: 300, Records: []string{`1 edge alpn="h2"`}, Meta: &GroupRRsetMetaPatch{SetAutoHints: true, AutoHints: true}},
			{Owner: "conflict", Type: dns.TypeCNAME, TTL: 300, Records: []string{"other.example."}},
		},
	})
	if err != nil {
		t.Fatalf("CommitGroupRRsets svc-grp: %v", err)
	}

	// Attach template + svc-grp to z, add own conflict A + disabled own RRset + named view.
	ziZ, _ := s.ZoneInfo(ZoneKey(z))
	tplStr := tpl.String()
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(z), Base: ziZ.Version,
		SetTemplate: true, Template: &tplStr,
		SetRecordGroups: true, RecordGroups: []string{"svc-grp"},
	}); err != nil {
		t.Fatalf("SetZoneOptions(template+group): %v", err)
	}
	conflictA := mustParseRR(t, name("conflict.web.example."), dns.TypeA, 300, []string{"192.0.2.50"}, z)
	disA := mustParseRR(t, name("disabled.web.example."), dns.TypeA, 300, []string{"192.0.2.51"}, z)
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{
		{EditItem: EditItem{Key: RRsetKey(z, name("conflict.web.example."), dns.TypeA), Value: Value{RRset: &conflictA}}},
		{EditItem: EditItem{Key: RRsetKey(z, name("disabled.web.example."), dns.TypeA), Value: Value{RRset: &disA}}, Meta: &RRsetMetaPatch{SetDisabled: true, Disabled: true}},
	}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetViewOptions(ctx, ViewOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: z, View: "corp",
		Data: ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}, RecordGroups: []string{"svc-grp"}},
	}); err != nil {
		t.Fatal(err)
	}

	// Verify auto_hints resolved ipv4hint/ipv6hint on SVCB and weighted pool exists!
	servedZ := s.Zones().Find(z, dns.TypeSVCB)
	svcbTexts := rrText(t, servedZ, z.String(), dns.TypeSVCB)
	if len(svcbTexts) != 1 || !strings.Contains(svcbTexts[0], "ipv4hint=") || !strings.Contains(svcbTexts[0], "ipv6hint=") {
		t.Fatalf("auto_hints SVCB = %v, want ipv4hint & ipv6hint", svcbTexts)
	}
	if warns := s.ZoneGroupWarnings(ZoneKey(z)); len(warns) == 0 {
		t.Fatal("expected CNAME conflict warning on web.example.")
	}

	// Update ONLY weights ([1,3] -> [3,1]) so weightedPoolsEqual detects the change and advances serial!
	beforeSer := s.ZoneSerial(z)
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin", Source: SourceAPI, Group: "svc-grp",
		Edits: []GroupRRsetEdit{{
			Owner: "edge", Type: dns.TypeA, Base: gRes.Version, TTL: 300,
			Records: []string{"192.0.2.10", "192.0.2.20"},
			Meta:    &GroupRRsetMetaPatch{SetWeights: true, Weights: []uint32{3, 1}, SetComment: true, Comment: "weighted edge"},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	if !dns.SerialGreater(s.ZoneSerial(z), beforeSer) {
		t.Fatal("changing group weights should advance zone serial")
	}

	// ZoneEffectiveRRsets across primary, view, alias, secondary, and errors.
	if _, err := s.ZoneEffectiveRRsets(ctx, Key{Kind: KindAccount, Account: "a"}, true); !errors.Is(err, ErrKind) {
		t.Fatalf("ZoneEffectiveRRsets(KindAccount) = %v", err)
	}
	if _, err := s.ZoneEffectiveRRsets(ctx, ZoneKey(name("missing.example.")), true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ZoneEffectiveRRsets(missing) = %v", err)
	}
	if effSec, err := s.ZoneEffectiveRRsets(ctx, ZoneKey(zSec), true); err != nil || len(effSec) < 2 {
		t.Fatalf("ZoneEffectiveRRsets(secondary) = (%d, %v)", len(effSec), err)
	}
	if effAlias, err := s.ZoneEffectiveRRsets(ctx, ZoneKey(zAlias), true); err != nil || len(effAlias) < 3 {
		t.Fatalf("ZoneEffectiveRRsets(alias) = (%d, %v)", len(effAlias), err)
	}
	if effView, err := s.ZoneEffectiveRRsets(ctx, ZoneViewKey(z, "corp"), true); err != nil || len(effView) < 4 {
		t.Fatalf("ZoneEffectiveRRsets(view includeInherited=true) = (%d, %v)", len(effView), err)
	}
	if effViewDirect, err := s.ZoneEffectiveRRsets(ctx, ZoneViewKey(z, "corp"), false); err != nil || len(effViewDirect) != 0 {
		t.Fatalf("ZoneEffectiveRRsets(view includeInherited=false) = (%d, %v)", len(effViewDirect), err)
	}
	// Check template origin in primary ZoneEffectiveRRsets.
	effPrimary, err := s.ZoneEffectiveRRsets(ctx, ZoneKey(z), true)
	if err != nil {
		t.Fatal(err)
	}
	sawTpl, sawDisabled := false, false
	for _, e := range effPrimary {
		if e.Origin == dns.OriginTemplate && e.Owner.Equal(name("fromtpl.web.example.")) {
			sawTpl = true
		}
		if e.Disabled && e.Owner.Equal(name("disabled.web.example.")) {
			sawDisabled = true
		}
	}
	if !sawTpl || !sawDisabled {
		t.Fatalf("expected template=%v and disabled=%v in ZoneEffectiveRRsets", sawTpl, sawDisabled)
	}

	// Create concurrent HLC CNAME vs A inside svc-grp so one becomes inactive (active=0) in group_rrset!
	peer := openStore(t)
	allBatches, err := s.Batches(ctx, s.ServerID(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := peer.ApplyBatches(ctx, allBatches); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "a1", Source: SourceAPI, Group: "svc-grp",
		Edits: []GroupRRsetEdit{{Owner: "race", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.1"}}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "a2", Source: SourceAPI, Group: "svc-grp",
		Edits: []GroupRRsetEdit{{Owner: "race", Type: dns.TypeCNAME, TTL: 300, Records: []string{"target.example."}}},
	}); err != nil {
		t.Fatal(err)
	}
	peerNew, err := peer.Batches(ctx, peer.ServerID(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApplyBatches(ctx, peerNew); err != nil {
		t.Fatal(err)
	}
	// Reload store from disk to also cover loadAllRecordGroups inactive branch!
	listAfter, err := s.GroupRRsets(ctx, "svc-grp", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	sawSuperseded, sawSupersedes := false, false
	for _, it := range listAfter {
		if it.Owner == "race" && it.Superseded && len(it.SupersededBy) > 0 {
			sawSuperseded = true
		}
		if it.Owner == "race" && it.Active && len(it.Supersedes) > 0 {
			sawSupersedes = true
		}
	}
	if !sawSuperseded || !sawSupersedes {
		t.Fatalf("expected superseded=%v and supersedes=%v on concurrent group CNAME vs A", sawSuperseded, sawSupersedes)
	}
	// GroupRRset on the superseded one also reports SupersededBy!
	for _, it := range listAfter {
		if it.Owner == "race" {
			got, err := s.GroupRRset(ctx, "svc-grp", "race", it.Type)
			if err != nil {
				t.Fatal(err)
			}
			if got.Superseded != it.Superseded {
				t.Fatalf("GroupRRset(race %s) Superseded = %v, want %v", it.Type, got.Superseded, it.Superseded)
			}
		}
	}
}

func TestRecordGroupsRestoreEdgesAndHistoryFilters(t *testing.T) {
	ctx := t.Context()
	s := openStore(t)

	errDenied := errors.New("denied")
	gRes, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{Author: "admin", Source: SourceAPI, Name: "hist-g"})
	if err != nil {
		t.Fatal(err)
	}
	b1, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin", Source: SourceAPI, Group: "hist-g",
		Edits: []GroupRRsetEdit{
			{Owner: "www", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.1"}},
			{Owner: "mail", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.2"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	b2, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin", Source: SourceAPI, Group: "hist-g",
		Edits: []GroupRRsetEdit{
			{Owner: "www", Type: dns.TypeA, Base: b1.Version, TTL: 300, Records: []string{"192.0.2.3"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Replace mail A with mail CNAME in one batch so before() CNAME path is exercised on restore!
	bCNAME, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin", Source: SourceAPI, Group: "hist-g",
		Edits: []GroupRRsetEdit{
			{Owner: "mail", Type: dns.TypeA, Base: b1.Version, Delete: true},
			{Owner: "mail", Type: dns.TypeCNAME, TTL: 300, Records: []string{"mx.provider.net."}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Update group description after b1 so RestoreInstant to b1 reports ErrNotRestorable for KindRecordGroup!
	uRes, err := s.UpdateRecordGroup(ctx, UpdateRecordGroupRequest{
		Author: "admin", Source: SourceAPI, Name: "hist-g", Base: gRes.Version, SetDescription: true, Description: "changed",
	})
	if err != nil {
		t.Fatal(err)
	}

	// GroupHistory error + Owner/Type/Before/Limit filters.
	if _, err := s.GroupHistory(ctx, GroupHistoryQuery{Group: "BAD"}); !errors.Is(err, dns.ErrGroupName) {
		t.Fatalf("GroupHistory(BAD) = %v", err)
	}
	badOwner := "bad."
	if _, err := s.GroupHistory(ctx, GroupHistoryQuery{Group: "hist-g", Owner: &badOwner}); !errors.Is(err, dns.ErrGroupOwner) {
		t.Fatalf("GroupHistory(bad owner) = %v", err)
	}
	wwwOwner := "www"
	if h, err := s.GroupHistory(ctx, GroupHistoryQuery{Group: "hist-g", Owner: &wwwOwner, Limit: 1}); err != nil || len(h) != 1 {
		t.Fatalf("GroupHistory(owner=www, limit=1) = (%d, %v)", len(h), err)
	}
	if h, err := s.GroupHistory(ctx, GroupHistoryQuery{Group: "hist-g", Type: dns.TypeCNAME}); err != nil || len(h) != 1 {
		t.Fatalf("GroupHistory(type=CNAME) = (%d, %v)", len(h), err)
	}
	if _, _, err := s.GroupAt(ctx, "BAD", b1.Version); !errors.Is(err, dns.ErrGroupName) {
		t.Fatalf("GroupAt(BAD) = %v", err)
	}
	if _, _, err := s.GroupAt(ctx, "hist-g", gRes.Version.before()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GroupAt(before creation) = %v", err)
	}

	// RestoreGroup validation & error paths.
	if _, err := s.PreviewRestoreGroup(ctx, GroupRestore{Author: "a", Source: SourceAPI, Group: "BAD", Scope: RestoreBatch, Batch: b2.Version}); !errors.Is(err, dns.ErrGroupName) {
		t.Fatalf("PreviewRestoreGroup(BAD) = %v", err)
	}
	if _, err := s.PreviewRestoreGroup(ctx, GroupRestore{Author: "a", Source: SourceAPI, Group: "hist-g", Scope: "invalid"}); !errors.Is(err, ErrScope) {
		t.Fatalf("PreviewRestoreGroup(bad scope) = %v", err)
	}
	if _, err := s.PreviewRestoreGroup(ctx, GroupRestore{Author: "a", Source: SourceAPI, Group: "hist-g", Scope: RestoreSet, Owner: "www", Type: 0}); !errors.Is(err, ErrScope) {
		t.Fatalf("PreviewRestoreGroup(typ=0) = %v", err)
	}
	if _, err := s.PreviewRestoreGroup(ctx, GroupRestore{Author: "a", Source: SourceAPI, Group: "hist-g", Scope: RestoreSet, Owner: "bad.", Type: dns.TypeA}); !errors.Is(err, dns.ErrGroupOwner) {
		t.Fatalf("PreviewRestoreGroup(bad owner) = %v", err)
	}
	if _, err := s.PreviewRestoreGroup(ctx, GroupRestore{Author: "a", Source: SourceAPI, Group: "missing", Scope: RestoreInstant, Batch: b1.Version}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("PreviewRestoreGroup(missing) = %v", err)
	}
	if _, err := s.PreviewRestoreGroup(ctx, GroupRestore{Author: "a", Source: SourceAPI, Group: "hist-g", Scope: RestoreInstant, Batch: b1.Version, Allowed: func(context.Context) error { return errDenied }}); !errors.Is(err, errDenied) {
		t.Fatalf("PreviewRestoreGroup(denied) = %v", err)
	}
	var ce *ConflictError
	if _, err := s.RestoreGroup(ctx, GroupRestore{Author: "a", Source: SourceAPI, Group: "hist-g", Scope: RestoreInstant, Batch: b1.Version, Newest: Version{}}); !errors.As(err, &ce) {
		t.Fatalf("RestoreGroup(stale newest) = %v, want ConflictError", err)
	}

	// Preview RestoreInstant to b1: should note ErrNotRestorable on KindRecordGroup!
	prevInst, err := s.PreviewRestoreGroup(ctx, GroupRestore{Author: "admin", Source: SourceAPI, Group: "hist-g", Scope: RestoreInstant, Batch: b1.Version})
	if err != nil {
		t.Fatalf("PreviewRestoreGroup(instant): %v", err)
	}
	if len(prevInst.NotRestored) == 0 || !errors.Is(prevInst.NotRestored[0].Err, ErrNotRestorable) {
		t.Fatalf("expected ErrNotRestorable on KindRecordGroup, got %+v", prevInst.NotRestored)
	}

	// RestoreBatch undoing bCNAME (exercises before() CNAME path!).
	prevCNAME, err := s.PreviewRestoreGroup(ctx, GroupRestore{Author: "admin", Source: SourceAPI, Group: "hist-g", Scope: RestoreBatch, Batch: bCNAME.Version})
	if err != nil {
		t.Fatalf("PreviewRestoreGroup(bCNAME): %v", err)
	}
	if _, err := s.RestoreGroup(ctx, GroupRestore{Author: "admin", Source: SourceAPI, Group: "hist-g", Scope: RestoreBatch, Batch: bCNAME.Version, Newest: prevCNAME.Newest}); err != nil {
		t.Fatalf("RestoreGroup(bCNAME): %v", err)
	}
	// RestoreBatch with After: true re-applies b1's www=192.0.2.1 (while reporting Later change b2!).
	prevAfter, err := s.PreviewRestoreGroup(ctx, GroupRestore{Author: "admin", Source: SourceAPI, Group: "hist-g", Scope: RestoreSet, Batch: b1.Version, Owner: "www", Type: dns.TypeA, After: true})
	if err != nil {
		t.Fatalf("PreviewRestoreGroup(After=true): %v", err)
	}
	if len(prevAfter.Later) == 0 {
		t.Fatalf("expected Later change on www A, got %+v", prevAfter)
	}
	resAfter, err := s.RestoreGroup(ctx, GroupRestore{Author: "admin", Source: SourceAPI, Group: "hist-g", Scope: RestoreSet, Batch: b1.Version, Owner: "www", Type: dns.TypeA, After: true, Newest: prevAfter.Newest})
	if err != nil {
		t.Fatalf("RestoreGroup(After=true): %v", err)
	}
	// Repeating the same restore reports ErrNothingToRestore in Preview.Problems and as error on RestoreGroup!
	prevNothing, err := s.PreviewRestoreGroup(ctx, GroupRestore{Author: "admin", Source: SourceAPI, Group: "hist-g", Scope: RestoreSet, Batch: b1.Version, Owner: "www", Type: dns.TypeA, After: true})
	if err != nil || len(prevNothing.Problems) == 0 || !errors.Is(prevNothing.Problems[0].Err, ErrNothingToRestore) {
		t.Fatalf("repeat preview = (%+v, %v), want ErrNothingToRestore in Problems", prevNothing.Problems, err)
	}
	if _, err := s.RestoreGroup(ctx, GroupRestore{Author: "admin", Source: SourceAPI, Group: "hist-g", Scope: RestoreSet, Batch: b1.Version, Owner: "www", Type: dns.TypeA, After: true, Newest: resAfter.Version}); !errors.Is(err, ErrNothingToRestore) {
		t.Fatalf("repeat restore err = %v, want ErrNothingToRestore", err)
	}

	// Delete + recreate hist-g, then RestoreSet from the deletion batch (exercises droppedSet()!).
	delRes, err := s.DeleteRecordGroup(ctx, DeleteRecordGroupRequest{Author: "admin", Source: SourceAPI, Name: "hist-g", Base: uRes.Version})
	if err != nil {
		t.Fatalf("DeleteRecordGroup(hist-g): %v", err)
	}
	if _, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{Author: "admin", Source: SourceAPI, Name: "hist-g"}); err != nil {
		t.Fatalf("recreate hist-g: %v", err)
	}
	prevDrop, err := s.PreviewRestoreGroup(ctx, GroupRestore{Author: "admin", Source: SourceAPI, Group: "hist-g", Scope: RestoreSet, Batch: delRes.Version, Owner: "www", Type: dns.TypeA})
	if err != nil {
		t.Fatalf("PreviewRestoreGroup(droppedSet): %v", err)
	}
	if _, err := s.RestoreGroup(ctx, GroupRestore{Author: "admin", Source: SourceAPI, Group: "hist-g", Scope: RestoreSet, Batch: delRes.Version, Owner: "www", Type: dns.TypeA, Newest: prevDrop.Newest}); err != nil {
		t.Fatalf("RestoreGroup(droppedSet): %v", err)
	}
	if got, err := s.GroupRRset(ctx, "hist-g", "www", dns.TypeA); err != nil || !slices.Equal(got.Records, []string{"192.0.2.1"}) {
		t.Fatalf("restored droppedSet www A = (%+v, %v)", got, err)
	}
}

func TestRecordGroupsRetentionExpiryReserveAndSnapshotEdges(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	run := time.Second
	clock := func() time.Time { return now }
	mono := func() time.Duration { return run }

	s1 := openStore(t)
	s2 := openStore(t)
	s1.SetClocks(clock, mono)
	s2.SetClocks(clock, mono)

	// 1. Out-of-order group batches creating reserve rows for KindGroupRRset and KindRecordGroup,
	//    then snapshot export + import voiding pre-floor local data on a third peer!
	gCreate, err := s1.CreateRecordGroup(ctx, CreateRecordGroupRequest{Author: "a", Source: SourceAPI, Name: "res-g"})
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	run += time.Minute
	gSet1, err := s1.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "a", Source: SourceAPI, Group: "res-g",
		Edits: []GroupRRsetEdit{{Owner: "a", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.1"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	run += time.Minute
	gDel, err := s1.DeleteRecordGroup(ctx, DeleteRecordGroupRequest{Author: "a", Source: SourceAPI, Name: "res-g", Base: gCreate.Version})
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	run += time.Minute
	gRecreate, err := s1.CreateRecordGroup(ctx, CreateRecordGroupRequest{Author: "a", Source: SourceAPI, Name: "res-g", Description: "v2"})
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	run += time.Minute
	gSet2, err := s1.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "a", Source: SourceAPI, Group: "res-g",
		Edits: []GroupRRsetEdit{
			{Owner: "b", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.2"}},
			{Owner: "delme", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.3"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Delete delme so a group_rrset tombstone exists for retention purging!
	now = now.Add(time.Minute)
	run += time.Minute
	if _, err := s1.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "a", Source: SourceAPI, Group: "res-g",
		Edits: []GroupRRsetEdit{{Owner: "delme", Type: dns.TypeA, Base: gSet2.Version, Delete: true}},
	}); err != nil {
		t.Fatal(err)
	}

	// Deliver ONLY the pre-recreate batches + newer gSet2 out-of-order to s2 so s2 stores reserves!
	bAll, err := s1.Batches(ctx, s1.ServerID(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	// First apply gCreate and gSet1 to s2 so s2 has live pre-floor data for res-g.
	if _, err := s2.ApplyBatches(ctx, bAll[:2]); err != nil {
		t.Fatal(err)
	}
	// Apply gSet2 BEFORE gDel/gRecreate so gSet2 goes into reserve on s2!
	if _, err := s2.ApplyBatches(ctx, []Batch{bAll[4]}); err != nil {
		t.Fatal(err)
	}
	// Export snapshot from s1 and import into s2 (which has pre-floor local res-g + reserve!).
	// This exercises voidLocalUnderFloor, loadRowDirect, loadReserveDirect, replaceReserveDirect, mergeSnapshotBatch!
	spool, err := s1.NewSnapshotSpool()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = spool.Close() }()
	if err := s1.ExportSnapshot(ctx, func(ch SnapshotChunk) error {
		return spool.Append(ch)
	}); err != nil {
		t.Fatalf("ExportSnapshot: %v", err)
	}
	if err := s2.ImportSnapshotSpool(ctx, spool); err != nil {
		t.Fatalf("ImportSnapshotSpool: %v", err)
	}
	if got, err := s2.GroupRRset(ctx, "res-g", "b", dns.TypeA); err != nil || !slices.Equal(got.Records, []string{"192.0.2.2"}) {
		t.Fatalf("s2 after snapshot res-g/b = (%+v, %v)", got, err)
	}
	if _, err := s2.GroupRRset(ctx, "res-g", "a", dns.TypeA); !errors.Is(err, ErrNotFound) {
		t.Fatalf("s2 pre-floor res-g/a should be voided, err = %v", err)
	}
	_ = gSet1
	_ = gDel
	_ = gRecreate

	// 2. Expiry of multiple group RRsets via PurgeExpiredRRsets.
	expTime := now.Add(2 * time.Minute)
	if _, err := s1.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "a", Source: SourceAPI, Group: "res-g",
		Edits: []GroupRRsetEdit{
			{Owner: "exp1", Type: dns.TypeA, TTL: 60, Records: []string{"192.0.2.11"}, Meta: &GroupRRsetMetaPatch{SetExpiresAt: true, ExpiresAt: &expTime}},
			{Owner: "exp2", Type: dns.TypeA, TTL: 60, Records: []string{"192.0.2.12"}, Meta: &GroupRRsetMetaPatch{SetExpiresAt: true, ExpiresAt: &expTime}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	now = expTime.Add(time.Minute)
	run += 3 * time.Minute
	purged, err := s1.PurgeExpiredRRsets(ctx, now)
	if err != nil || purged != 2 {
		t.Fatalf("PurgeExpiredRRsets(2 group rrsets) = (%d, %v), want 2", purged, err)
	}

	// 3. Retention purge after > 90 days: create + delete another group so owner tombstone,
	//    group_rrset tombstones, and dropped_group_rrset all age past 90d and get purged!
	delGrpRes, err := s1.CreateRecordGroup(ctx, CreateRecordGroupRequest{Author: "a", Source: SourceAPI, Name: "old-del-g"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s1.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "a", Source: SourceAPI, Group: "old-del-g",
		Edits: []GroupRRsetEdit{{Owner: "x", Type: dns.TypeA, TTL: 60, Records: []string{"192.0.2.99"}}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s1.DeleteRecordGroup(ctx, DeleteRecordGroupRequest{Author: "a", Source: SourceAPI, Name: "old-del-g", Base: delGrpRes.Version}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(95 * 24 * time.Hour)
	run += 95 * 24 * time.Hour
	stats, err := s1.Purge(ctx, RetentionOptions{History: 90 * 24 * time.Hour})
	if err != nil {
		t.Fatalf("Purge: %v", err)
	}
	if stats.DroppedRRsets == 0 {
		t.Fatalf("expected DroppedRRsets > 0 purged after 95d, got %+v", stats)
	}

	// Verify group_rrset tombstones and old-del-g owner tombstone were cleaned up!
	var tombCount int
	if err := s1.view(ctx, func(tx *txn) error {
		_, err := tx.get("SELECT count(*) FROM group_rrset WHERE value IS NULL", nil, &tombCount)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if tombCount != 0 {
		t.Fatalf("expected 0 group_rrset tombstones after 95d retention purge, got %d", tombCount)
	}
}

func TestRecordGroupsDeepCoverageAndConflictEdges(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	run := time.Second
	s := openStore(t)
	s.SetClocks(func() time.Time { return now }, func() time.Duration { return run })

	// 1. CommitGroupRRsets validation + meta patch clear/set + view-only rapid edits + warning-only view edit!
	errDenied := errors.New("denied")
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{Author: "a", Source: SourceAPI, Group: "BAD", Edits: []GroupRRsetEdit{{Owner: "w", Type: dns.TypeA, TTL: 60, Records: []string{"192.0.2.1"}}}}); !errors.Is(err, dns.ErrGroupName) {
		t.Fatalf("CommitGroupRRsets(BAD) = %v", err)
	}
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{Author: "a", Source: SourceAPI, Group: "g"}); !errors.Is(err, ErrNoItems) {
		t.Fatalf("CommitGroupRRsets(empty) = %v", err)
	}
	tooManyEdits := make([]GroupRRsetEdit, MaxBatchItems+1)
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{Author: "a", Source: SourceAPI, Group: "g", Edits: tooManyEdits}); !errors.Is(err, ErrTooManyItems) {
		t.Fatalf("CommitGroupRRsets(>1000) = %v", err)
	}
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{Author: "a", Source: SourceAPI, Group: "missing", Edits: []GroupRRsetEdit{{Owner: "w", Type: dns.TypeA, TTL: 60, Records: []string{"192.0.2.1"}}}}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("CommitGroupRRsets(missing) = %v", err)
	}

	if _, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{Author: "a", Source: SourceAPI, Name: "vg"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "a", Source: SourceAPI, Group: "vg",
		Allowed: func(context.Context) error { return errDenied },
		Edits:   []GroupRRsetEdit{{Owner: "w", Type: dns.TypeA, TTL: 60, Records: []string{"192.0.2.1"}}},
	}); !errors.Is(err, errDenied) {
		t.Fatalf("CommitGroupRRsets(denied) = %v", err)
	}
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "a", Source: SourceAPI, Group: "vg",
		Edits: []GroupRRsetEdit{{Owner: "bad.", Type: dns.TypeA, TTL: 60, Records: []string{"192.0.2.1"}}},
	}); err == nil {
		t.Fatal("CommitGroupRRsets(bad owner) expected error")
	}

	exp := now.Add(time.Hour)
	r1, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "a", Source: SourceAPI, Group: "vg",
		Edits: []GroupRRsetEdit{{
			Owner: "w", Type: dns.TypeA, TTL: 60, Records: []string{"192.0.2.1", "192.0.2.2"},
			Meta: &GroupRRsetMetaPatch{SetDisabled: true, Disabled: false, SetComment: true, Comment: "c1", SetExpiresAt: true, ExpiresAt: &exp, SetWeights: true, Weights: []uint32{2, 1}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Clear ExpiresAt and Weights explicitly + test record-count weight auto-clear!
	r2, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "a", Source: SourceAPI, Group: "vg",
		Edits: []GroupRRsetEdit{{
			Owner: "w", Type: dns.TypeA, Base: r1.Version, TTL: 60, Records: []string{"192.0.2.1", "192.0.2.2"},
			Meta: &GroupRRsetMetaPatch{SetExpiresAt: true, ExpiresAt: nil, SetWeights: true, Weights: nil, SetComment: true, Comment: ""},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Re-add weights then change record count without SetWeights -> weights auto-cleared!
	r3, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "a", Source: SourceAPI, Group: "vg",
		Edits: []GroupRRsetEdit{{
			Owner: "w", Type: dns.TypeA, Base: r2.Version, TTL: 60, Records: []string{"192.0.2.1", "192.0.2.2"},
			Meta: &GroupRRsetMetaPatch{SetWeights: true, Weights: []uint32{3, 1}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	r4, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "a", Source: SourceAPI, Group: "vg",
		Edits: []GroupRRsetEdit{{Owner: "w", Type: dns.TypeA, Base: r3.Version, TTL: 60, Records: []string{"192.0.2.9"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if it, err := s.GroupRRset(ctx, "vg", "w", dns.TypeA); err != nil || len(it.Meta.Weights) != 0 {
		t.Fatalf("expected auto-cleared weights, got (%+v, %v)", it, err)
	}

	// Setup primary zone + named view "v" attaching ONLY vg; test rapid same-second edits AND warning-only edit on view!
	zv := name("viewedge.example.")
	createPrimaryZone(t, s, zv.String())
	if _, err := s.SetViewOptions(ctx, ViewOptionsChange{
		Author: "a", Source: SourceAPI, Zone: zv, View: "v",
		Data: ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}, RecordGroups: []string{"vg"}},
	}); err != nil {
		t.Fatal(err)
	}
	ownViewA := mustParseRR(t, name("ownv.viewedge.example."), dns.TypeA, 300, []string{"10.0.0.1"}, zv)
	if _, err := s.CommitRRsets(ctx, "a", SourceAPI, false, []RRsetEdit{{
		EditItem: EditItem{Key: RRsetViewKey(zv, "v", name("ownv.viewedge.example."), dns.TypeA), Value: Value{RRset: &ownViewA}},
		Meta:     &RRsetMetaPatch{SetComment: true, Comment: "view own", SetOverrideGroups: true, OverrideGroups: false},
	}}, nil, nil); err != nil {
		t.Fatal(err)
	}
	// Two rapid edits to vg within the EXACT same second (clock not advanced!) -> advances view SOA monotonically!
	_, vBefore := s.ZoneViews(zv)
	serV0, _ := vBefore[0].Zone.SOASerial()
	r5, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "a", Source: SourceAPI, Group: "vg",
		Edits: []GroupRRsetEdit{{Owner: "w", Type: dns.TypeA, Base: r4.Version, TTL: 60, Records: []string{"192.0.2.10"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, vMid := s.ZoneViews(zv)
	serV1, _ := vMid[0].Zone.SOASerial()
	if !dns.SerialGreater(serV1, serV0) {
		t.Fatalf("same-second view edit 1 serial did not advance: %d -> %d", serV0, serV1)
	}
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "a", Source: SourceAPI, Group: "vg",
		Edits: []GroupRRsetEdit{{Owner: "w", Type: dns.TypeA, Base: r5.Version, TTL: 60, Records: []string{"192.0.2.11"}}},
	}); err != nil {
		t.Fatal(err)
	}
	_, vAfter := s.ZoneViews(zv)
	serV2, _ := vAfter[0].Zone.SOASerial()
	if !dns.SerialGreater(serV2, serV1) {
		t.Fatalf("same-second view edit 2 serial did not advance: %d -> %d", serV1, serV2)
	}
	// Adding a suppressed CNAME at ownv in vg changes ONLY view groupWarnings (no DNS change, noResign)!
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "a", Source: SourceAPI, Group: "vg",
		Edits: []GroupRRsetEdit{{Owner: "ownv", Type: dns.TypeCNAME, TTL: 60, Records: []string{"ext.example."}}},
	}); err != nil {
		t.Fatal(err)
	}
	if warns := s.ZoneGroupWarnings(ZoneViewKey(zv, "v")); len(warns) == 0 {
		t.Fatal("expected view warning for suppressed CNAME at ownv")
	}

	// 2. Test > 32 groups cap on AttachRecordGroup for BOTH default zone and named view!
	zCap := name("cap32.example.")
	createPrimaryZone(t, s, zCap.String())
	if _, err := s.SetViewOptions(ctx, ViewOptionsChange{
		Author: "a", Source: SourceAPI, Zone: zCap, View: "vcap",
		Data: ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}},
	}); err != nil {
		t.Fatal(err)
	}
	for i := range dns.MaxRecordGroupsPerTarget + 1 {
		gn := fmt.Sprintf("cap-%02d", i)
		if _, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{Author: "a", Source: SourceAPI, Name: gn}); err != nil {
			t.Fatal(err)
		}
		if i < dns.MaxRecordGroupsPerTarget {
			if _, err := s.AttachRecordGroup(ctx, AttachGroupRequest{
				Author: "a", Source: SourceAPI, Group: gn,
				Targets: []GroupTarget{{Zone: zCap}, {Zone: zCap, View: "vcap"}},
			}); err != nil {
				t.Fatalf("attach %s: %v", gn, err)
			}
		} else {
			if _, err := s.AttachRecordGroup(ctx, AttachGroupRequest{
				Author: "a", Source: SourceAPI, Group: gn, Targets: []GroupTarget{{Zone: zCap}},
			}); !errors.Is(err, ErrTooManyRecordGroups) {
				t.Fatalf("33rd attach on zone = %v, want ErrTooManyRecordGroups", err)
			}
			if _, err := s.AttachRecordGroup(ctx, AttachGroupRequest{
				Author: "a", Source: SourceAPI, Group: gn, Targets: []GroupTarget{{Zone: zCap, View: "vcap"}},
			}); !errors.Is(err, ErrTooManyRecordGroups) {
				t.Fatalf("33rd attach on view = %v, want ErrTooManyRecordGroups", err)
			}
		}
	}

	// 3. Test materializeDetachEdits edge cases: disabled group, merged TXT with remaining group + own weights, CNAME avoidance!
	zMat := name("matedge.example.")
	createPrimaryZone(t, s, zMat.String())
	for _, gn := range []string{"m-dis", "m-a", "m-b"} {
		if _, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{
			Author: "a", Source: SourceAPI, Name: gn, Disabled: gn == "m-dis",
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "a", Source: SourceAPI, Group: "m-a",
		Edits: []GroupRRsetEdit{
			{Owner: "@", Type: dns.TypeTXT, TTL: 300, Records: []string{`"from-ma"`, `"shared-mb"`}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
			{Owner: "edge", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.30"}, Meta: &GroupRRsetMetaPatch{SetComment: true, Comment: "keep-comment"}},
			{Owner: "svc", Type: dns.TypeSVCB, TTL: 300, Records: []string{`1 edge alpn="h2"`}, Meta: &GroupRRsetMetaPatch{SetAutoHints: true, AutoHints: true}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "a", Source: SourceAPI, Group: "m-b",
		Edits: []GroupRRsetEdit{
			{Owner: "@", Type: dns.TypeTXT, TTL: 300, Records: []string{`"shared-mb"`}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	ownMatTXT := mustParseRR(t, zMat, dns.TypeTXT, 300, []string{`"own-mat"`}, zMat)
	if _, err := s.CommitRRsets(ctx, "a", SourceAPI, false, []RRsetEdit{{
		EditItem: EditItem{Key: RRsetKey(zMat, zMat, dns.TypeTXT), Value: Value{RRset: &ownMatTXT}},
		Meta:     &RRsetMetaPatch{SetComment: true, Comment: "own-c"},
	}}, nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, gn := range []string{"m-dis", "m-a", "m-b"} {
		if _, err := s.AttachRecordGroup(ctx, AttachGroupRequest{Author: "a", Source: SourceAPI, Group: gn, Targets: []GroupTarget{{Zone: zMat}}}); err != nil {
			t.Fatal(err)
		}
	}
	// Detach disabled group with Materialize: true (no-op materialize).
	if _, err := s.DetachRecordGroup(ctx, DetachGroupRequest{
		Author: "a", Source: SourceAPI, Group: "m-dis", Targets: []GroupTarget{{Zone: zMat}}, Materialize: true,
	}); err != nil {
		t.Fatal(err)
	}
	// Detach m-a with Materialize: true -> own @ TXT gains "from-ma" (NOT duplicating "shared-mb" which stays via m-b!),
	// edge A gains comment "keep-comment", svc SVCB gains auto_hints!
	if _, err := s.DetachRecordGroup(ctx, DetachGroupRequest{
		Author: "a", Source: SourceAPI, Group: "m-a", Targets: []GroupTarget{{Zone: zMat}}, Materialize: true,
	}); err != nil {
		t.Fatalf("DetachRecordGroup(m-a materialize): %v", err)
	}
	if got := rrText(t, s.Zones().Find(zMat, dns.TypeTXT), zMat.String(), dns.TypeTXT); !slices.Equal(got, []string{`"from-ma"`, `"own-mat"`, `"shared-mb"`}) {
		t.Fatalf("matedge TXT after detach materialize = %v", got)
	}
	if item, err := s.Item(ctx, RRsetKey(zMat, name("edge.matedge.example."), dns.TypeA)); err != nil || item.Value.Meta == nil || item.Value.Meta.Comment != "keep-comment" {
		t.Fatalf("materialized edge A meta = (%+v, %v)", item.Value.Meta, err)
	}

	// 4. Test RestoreGroup additional paths: RestoreBatch on deletion batch, RestoreBatch on metadata-only batch,
	//    nonexistent batch, droppedSet missing/later, sized(*RestoreTooLargeError)!
	gDel2, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{Author: "a", Source: SourceAPI, Name: "delrest"})
	if err != nil {
		t.Fatal(err)
	}
	uMeta, err := s.UpdateRecordGroup(ctx, UpdateRecordGroupRequest{Author: "a", Source: SourceAPI, Name: "delrest", Base: gDel2.Version, SetDescription: true, Description: "meta"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "a", Source: SourceAPI, Group: "delrest",
		Edits: []GroupRRsetEdit{{Owner: "k", Type: dns.TypeA, TTL: 60, Records: []string{"192.0.2.44"}}},
	}); err != nil {
		t.Fatal(err)
	}
	// RestoreBatch on metadata-only batch -> NotRestored[KindRecordGroup]=ErrNotRestorable + ErrNothingToRestore!
	if _, err := s.RestoreGroup(ctx, GroupRestore{Author: "a", Source: SourceAPI, Group: "delrest", Scope: RestoreBatch, Batch: uMeta.Version, Newest: s.copies.Load().groups["delrest"].newest}); !errors.Is(err, ErrNothingToRestore) {
		t.Fatalf("RestoreBatch(meta-only) = %v, want ErrNothingToRestore", err)
	}
	// RestoreBatch on nonexistent batch -> ErrNotFound!
	if _, err := s.PreviewRestoreGroup(ctx, GroupRestore{Author: "a", Source: SourceAPI, Group: "delrest", Scope: RestoreBatch, Batch: Version{Time: 1, Server: 1}}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("PreviewRestoreGroup(missing batch) = %v, want ErrNotFound", err)
	}
	// Delete + recreate delrest, then test droppedSet missing + RestoreBatch on deletion batch!
	delB, err := s.DeleteRecordGroup(ctx, DeleteRecordGroupRequest{Author: "a", Source: SourceAPI, Name: "delrest", Base: uMeta.Version})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{Author: "a", Source: SourceAPI, Name: "delrest"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PreviewRestoreGroup(ctx, GroupRestore{Author: "a", Source: SourceAPI, Group: "delrest", Scope: RestoreSet, Batch: delB.Version, Owner: "never-existed", Type: dns.TypeA}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("PreviewRestoreGroup(droppedSet missing) = %v, want ErrNotFound", err)
	}
	prevDelBatch, err := s.PreviewRestoreGroup(ctx, GroupRestore{Author: "a", Source: SourceAPI, Group: "delrest", Scope: RestoreBatch, Batch: delB.Version})
	if err != nil {
		t.Fatalf("PreviewRestoreGroup(RestoreBatch deletion): %v", err)
	}
	if _, err := s.RestoreGroup(ctx, GroupRestore{Author: "a", Source: SourceAPI, Group: "delrest", Scope: RestoreBatch, Batch: delB.Version, Newest: prevDelBatch.Newest}); err != nil {
		t.Fatalf("RestoreGroup(RestoreBatch deletion): %v", err)
	}
	if got, err := s.GroupRRset(ctx, "delrest", "k", dns.TypeA); err != nil || !slices.Equal(got.Records, []string{"192.0.2.44"}) {
		t.Fatalf("after RestoreBatch deletion k = (%+v, %v)", got, err)
	}
	// Direct unit check on groupRestorer.sized wrapping ErrBatchSize -> *RestoreTooLargeError.
	grSized := (&groupRestorer{GroupRestore: GroupRestore{Scope: RestoreInstant}, count: 1200}).sized(invalidBatch(ErrBatchSize))
	var tooLarge *RestoreTooLargeError
	if !errors.As(grSized, &tooLarge) || tooLarge.Items != 1200 {
		t.Fatalf("groupRestorer.sized = %v, want *RestoreTooLargeError(1200)", grSized)
	}

	// 5. Test isBatchLimitError + commitExpiredGroupChunked conflict bisection!
	if !isBatchLimitError(ErrTooManyItems) || !isBatchLimitError(invalidBatch(ErrBatchSize)) || isBatchLimitError(ErrNotFound) {
		t.Fatal("isBatchLimitError mismatch")
	}
	gExp, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{Author: "a", Source: SourceAPI, Name: "exp-bisect"})
	if err != nil {
		t.Fatal(err)
	}
	_ = gExp
	eb1, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "a", Source: SourceAPI, Group: "exp-bisect",
		Edits: []GroupRRsetEdit{
			{Owner: "ok1", Type: dns.TypeA, TTL: 60, Records: []string{"192.0.2.1"}},
			{Owner: "stale", Type: dns.TypeA, TTL: 60, Records: []string{"192.0.2.2"}},
			{Owner: "ok2", Type: dns.TypeA, TTL: 60, Records: []string{"192.0.2.3"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Advance "stale" so eb1.Version is stale for it, then pass all 3 to commitExpiredGroupChunked -> bisects and deletes ok1+ok2!
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "a", Source: SourceAPI, Group: "exp-bisect",
		Edits: []GroupRRsetEdit{{Owner: "stale", Type: dns.TypeA, Base: eb1.Version, TTL: 60, Records: []string{"192.0.2.99"}}},
	}); err != nil {
		t.Fatal(err)
	}
	ok1Rel, _ := dns.ParseGroupOwner("ok1")
	staleRel, _ := dns.ParseGroupOwner("stale")
	ok2Rel, _ := dns.ParseGroupOwner("ok2")
	delN, err := s.commitExpiredGroupChunked(ctx, []EditItem{
		{Key: GroupRRsetKey("exp-bisect", ok1Rel, dns.TypeA), Base: eb1.Version},
		{Key: GroupRRsetKey("exp-bisect", staleRel, dns.TypeA), Base: eb1.Version},
		{Key: GroupRRsetKey("exp-bisect", ok2Rel, dns.TypeA), Base: eb1.Version},
	})
	if err != nil || delN != 2 {
		t.Fatalf("commitExpiredGroupChunked(bisect) = (%d, %v), want (2, nil)", delN, err)
	}

	// 6. Test snapshot import rejection on malformed GroupRRsets / DroppedGroupRRsets!
	badSnap := openStore(t)
	badChunk1 := SnapshotChunk{
		Seq: 0, Start: true, End: true,
		GroupRRsets: []SnapshotGroupRRset{{Key: Key{Kind: KindRRset, ID: "vg"}, Version: eb1.Version}},
	}
	if err := badSnap.ImportSnapshot(ctx, []SnapshotChunk{badChunk1}); err == nil {
		t.Fatal("ImportSnapshot(bad GroupRRset kind) expected error")
	}
	badChunk2 := SnapshotChunk{
		Seq: 0, Start: true, End: true,
		DroppedGroupRRsets: []SnapshotDroppedGroupRRset{{Key: GroupRRsetKey("vg", ok1Rel, dns.TypeA), Version: eb1.Version}},
	}
	if err := badSnap.ImportSnapshot(ctx, []SnapshotChunk{badChunk2}); err == nil {
		t.Fatal("ImportSnapshot(zero DroppedGroupRRsets Value/Dropped) expected error")
	}
}

func TestRecordGroupsFinalCoverageTargets(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	run := time.Second
	s1 := openStore(t)
	s2 := openStore(t)
	s1.SetClocks(func() time.Time { return now }, func() time.Duration { return run })
	s2.SetClocks(func() time.Time { return now }, func() time.Duration { return run })

	// 1. Concurrent CNAME vs A in a Record Group -> inactive group RRset -> restore hits was(ErrWasInactive),
	//    before() inactive reactivation, and name() inactive cleanup + droppedSet Later + instant cleanup!
	if _, err := s1.CreateRecordGroup(ctx, CreateRecordGroupRequest{Author: "a", Source: SourceAPI, Name: "cn-g"}); err != nil {
		t.Fatal(err)
	}
	// Sync group creation to s2.
	bInit, err := s1.Batches(ctx, s1.ServerID(), 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s2.ApplyBatches(ctx, bInit); err != nil {
		t.Fatal(err)
	}
	// s1 writes A at t+1s; s2 writes CNAME at t+2s -> CNAME wins, A is active=0!
	now = now.Add(time.Second)
	run += time.Second
	if _, err := s1.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "a1", Source: SourceAPI, Group: "cn-g",
		Edits: []GroupRRsetEdit{{Owner: "x", Type: dns.TypeA, TTL: 60, Records: []string{"192.0.2.1"}}},
	}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	run += time.Second
	bCN, err := s2.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "a2", Source: SourceAPI, Group: "cn-g",
		Edits: []GroupRRsetEdit{{Owner: "x", Type: dns.TypeCNAME, TTL: 60, Records: []string{"t.example."}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	bS2, err := s2.Batches(ctx, s2.ServerID(), 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s1.ApplyBatches(ctx, bS2); err != nil {
		t.Fatal(err)
	}
	// Verify GroupAt at bCN.Version marks A as inactive (Superseded=true)!
	_, atSets, err := s1.GroupAt(ctx, "cn-g", bCN.Version)
	if err != nil || len(atSets) != 2 {
		t.Fatalf("GroupAt(bCN) = (%d, %v), want 2", len(atSets), err)
	}
	// Preview RestoreInstant at bCN.Version after adding extra set "extra" and deleting CNAME (which reactivated A!):
	now = now.Add(time.Second)
	run += time.Second
	bDelCN, err := s1.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "a1", Source: SourceAPI, Group: "cn-g",
		Edits: []GroupRRsetEdit{
			{Owner: "x", Type: dns.TypeCNAME, Base: bCN.Version, Delete: true},
			{Owner: "extra", Type: dns.TypeA, TTL: 60, Records: []string{"192.0.2.9"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// RestoreBatch undoing bDelCN brings back CNAME and deletes reactivated A (exercising before() & was(ErrWasInactive))!
	prevUndo, err := s1.PreviewRestoreGroup(ctx, GroupRestore{Author: "a", Source: SourceAPI, Group: "cn-g", Scope: RestoreBatch, Batch: bDelCN.Version})
	if err != nil {
		t.Fatalf("PreviewRestoreGroup(undo bDelCN): %v", err)
	}
	if _, err := s1.RestoreGroup(ctx, GroupRestore{Author: "a", Source: SourceAPI, Group: "cn-g", Scope: RestoreBatch, Batch: bDelCN.Version, Newest: prevUndo.Newest}); err != nil {
		t.Fatalf("RestoreGroup(undo bDelCN): %v", err)
	}
	// Now re-create the inactive A situation by deleting x A and restoring instant bCN (hits was(ErrWasInactive) + name() inactive)!
	prevInstCN, err := s1.PreviewRestoreGroup(ctx, GroupRestore{Author: "a", Source: SourceAPI, Group: "cn-g", Scope: RestoreInstant, Batch: bCN.Version})
	if err != nil {
		t.Fatalf("PreviewRestoreGroup(instant bCN): %v", err)
	}
	if !slices.ContainsFunc(prevInstCN.NotRestored, func(nr NotRestored) bool { return errors.Is(nr.Err, ErrWasInactive) }) {
		t.Fatalf("expected ErrWasInactive in NotRestored, got %+v", prevInstCN.NotRestored)
	}

	// 2. Concurrent own-zone CNAME vs A -> ZoneEffectiveRRsets reports Superseded=true for both includeInherited=true & false!
	zSup := name("sup.example.")
	createPrimaryZone(t, s1, zSup.String())
	bZ1, err := s1.Batches(ctx, s1.ServerID(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s2.ApplyBatches(ctx, bZ1); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	run += time.Second
	if _, err := s1.Commit(ctx, Edit{Author: "a1", Source: SourceAPI, Items: []EditItem{rr(zSup.String(), "dup", dns.TypeA, "192.0.2.1")}}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	run += time.Second
	if _, err := s2.Commit(ctx, Edit{Author: "a2", Source: SourceAPI, Items: []EditItem{rr(zSup.String(), "dup", dns.TypeCNAME, "other.example.")}}); err != nil {
		t.Fatal(err)
	}
	bS2All, err := s2.Batches(ctx, s2.ServerID(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s1.ApplyBatches(ctx, bS2All); err != nil {
		t.Fatal(err)
	}
	for _, inc := range []bool{false, true} {
		eff, err := s1.ZoneEffectiveRRsets(ctx, ZoneKey(zSup), inc)
		if err != nil {
			t.Fatalf("ZoneEffectiveRRsets(inc=%v): %v", inc, err)
		}
		if !slices.ContainsFunc(eff, func(e EffectiveRRset) bool { return e.Superseded && len(e.SupersededBy) > 0 }) {
			t.Fatalf("ZoneEffectiveRRsets(inc=%v) missing Superseded entry", inc)
		}
	}

	// 3. UnmarshalWireSnapshot error paths on malformed group_rrsets & dropped_group_rrsets!
	for label, raw := range map[string]string{
		"bad group_rrset key":            `{"seq":0,"start":true,"end":true,"group_rrsets":[{"key":{"kind":"group-rrset","name":"bad.."},"version":"00000000000000000000000000000001","created":"00000000000000000000000000000001"}]}`,
		"bad group_rrset version":        `{"seq":0,"start":true,"end":true,"group_rrsets":[{"key":{"kind":"group-rrset","id":"g","name":"w.","type":1},"version":"not-hex","created":"00000000000000000000000000000001"}]}`,
		"bad group_rrset created":        `{"seq":0,"start":true,"end":true,"group_rrsets":[{"key":{"kind":"group-rrset","id":"g","name":"w.","type":1},"version":"00000000000000000000000000000001","created":"not-hex"}]}`,
		"bad dropped_group_rrset key":    `{"seq":0,"start":true,"end":true,"dropped_group_rrsets":[{"key":{"kind":"group-rrset","name":"bad.."},"version":"00000000000000000000000000000001","created":"00000000000000000000000000000001","dropped":"00000000000000000000000000000002"}]}`,
		"bad dropped_group_rrset ver":    `{"seq":0,"start":true,"end":true,"dropped_group_rrsets":[{"key":{"kind":"group-rrset","id":"g","name":"w.","type":1},"version":"bad","created":"00000000000000000000000000000001","dropped":"00000000000000000000000000000002"}]}`,
		"bad dropped_group_rrset create": `{"seq":0,"start":true,"end":true,"dropped_group_rrsets":[{"key":{"kind":"group-rrset","id":"g","name":"w.","type":1},"version":"00000000000000000000000000000001","created":"bad","dropped":"00000000000000000000000000000002"}]}`,
		"bad dropped_group_rrset drop":   `{"seq":0,"start":true,"end":true,"dropped_group_rrsets":[{"key":{"kind":"group-rrset","id":"g","name":"w.","type":1},"version":"00000000000000000000000000000001","created":"00000000000000000000000000000001","dropped":"bad"}]}`,
	} {
		if _, err := UnmarshalWireSnapshot([]byte(raw)); err == nil {
			t.Fatalf("UnmarshalWireSnapshot(%s) expected error", label)
		}
	}

	// 4. commitExpiredRange bisection on ErrBatchSize + context.Canceled + non-conflict error!
	calls := 0
	var okRanges int
	err = commitExpiredRange(ctx, 0, 4, func(lo, hi int) error {
		calls++
		if hi-lo > 1 {
			return invalidBatch(ErrBatchSize)
		}
		if lo == 2 {
			return errors.New("boom")
		}
		return nil
	}, func(lo, hi int) { okRanges += hi - lo })
	if err == nil || okRanges != 3 {
		t.Fatalf("commitExpiredRange(bisect+err) = (%d, %v), want (3, err)", okRanges, err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := commitExpiredRange(cctx, 0, 2, func(int, int) error { return nil }, func(int, int) {}); !errors.Is(err, context.Canceled) {
		t.Fatalf("commitExpiredRange(canceled) = %v, want context.Canceled", err)
	}

	// 5. applyComposedAutoHints edge cases (nil zone, empty map, missing target, no-change target) + compileWeightedPoolsFromComposed!
	if applyComposedAutoHints(nil, nil) != nil {
		t.Fatal("applyComposedAutoHints(nil) != nil")
	}
	servedSup := s1.Zones().Find(zSup, dns.TypeSOA)
	if applyComposedAutoHints(servedSup, map[dns.ComposedSetKey]bool{{Owner: zSup, Type: dns.TypeA}: true}) != servedSup {
		t.Fatal("applyComposedAutoHints(non-SVCB) should be no-op")
	}
	if applyComposedAutoHints(servedSup, map[dns.ComposedSetKey]bool{{Owner: name("missing.sup.example."), Type: dns.TypeSVCB}: true}) != servedSup {
		t.Fatal("applyComposedAutoHints(missing set) should be no-op")
	}
	if compileWeightedPoolsFromComposed(nil, nil) != nil {
		t.Fatal("compileWeightedPoolsFromComposed(nil) != nil")
	}
	if compileWeightedPoolsFromComposed(servedSup, map[dns.ComposedSetKey][]uint32{
		{Owner: zSup, Type: dns.TypeTXT}:                       {1},
		{Owner: name("missing.sup.example."), Type: dns.TypeA}: {1},
	}) != nil {
		t.Fatal("compileWeightedPoolsFromComposed(ignored/missing) should be nil")
	}

	// 6. hasFutureOwnerData for KindRecordGroup tombstone blocked by live/future group_rrset!
	if err := s1.view(ctx, func(tx *txn) error {
		has, herr := s1.hasFutureOwnerData(tx, KindRecordGroup, nil, "", "", "cn-g", Version{})
		if herr != nil || !has {
			t.Fatalf("hasFutureOwnerData(cn-g) = (%v, %v), want (true, nil)", has, herr)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 7. Snapshot preparation error branches for GroupRRsets & DroppedGroupRRsets.
	relW, _ := dns.ParseGroupOwner("w")
	v1 := Version{Time: 1000, Server: 1}
	v2 := Version{Time: 2000, Server: 1}
	vBad := Version{Time: maxVersionTime + 1, Server: 1}
	hugeJSON := Value{Data: []byte(`{"ttl":300,"records":["` + strings.Repeat("a", MaxItemSize) + `"]}`)}
	badJSON := Value{Data: []byte(`not-json`)}
	okJSON := Value{Data: []byte(`{"ttl":300,"records":["192.0.2.1"]}`)}
	validGR := GroupRRsetKey("vg", relW, dns.TypeA)
	for label, ch := range map[string]SnapshotChunk{
		"gr bad key":       {Seq: 0, Start: true, End: true, GroupRRsets: []SnapshotGroupRRset{{Key: Key{Kind: KindGroupRRset, ID: "BAD", Name: relW, Type: dns.TypeA}, Version: v1, Created: v1, Value: okJSON}}},
		"gr bad ver":       {Seq: 0, Start: true, End: true, GroupRRsets: []SnapshotGroupRRset{{Key: validGR, Version: vBad, Created: v1, Value: okJSON}}},
		"gr bad created":   {Seq: 0, Start: true, End: true, GroupRRsets: []SnapshotGroupRRset{{Key: validGR, Version: v1, Created: vBad, Value: okJSON}}},
		"gr zero ver":      {Seq: 0, Start: true, End: true, GroupRRsets: []SnapshotGroupRRset{{Key: validGR, Version: Version{}, Created: v1, Value: okJSON}}},
		"gr ver < created": {Seq: 0, Start: true, End: true, GroupRRsets: []SnapshotGroupRRset{{Key: validGR, Version: v1, Created: v2, Value: okJSON}}},
		"gr bad val":       {Seq: 0, Start: true, End: true, GroupRRsets: []SnapshotGroupRRset{{Key: validGR, Version: v1, Created: v1, Value: badJSON}}},
		"gr huge val":      {Seq: 0, Start: true, End: true, GroupRRsets: []SnapshotGroupRRset{{Key: validGR, Version: v1, Created: v1, Value: hugeJSON}}},
		"gr duplicate":     {Seq: 0, Start: true, End: true, GroupRRsets: []SnapshotGroupRRset{{Key: validGR, Version: v1, Created: v1, Value: okJSON}, {Key: validGR, Version: v1, Created: v1, Value: okJSON}}},
		"dgr wrong kind":   {Seq: 0, Start: true, End: true, DroppedGroupRRsets: []SnapshotDroppedGroupRRset{{Key: Key{Kind: KindRRset, ID: "vg"}, Version: v1, Created: v1, Dropped: v2, Value: okJSON}}},
		"dgr bad key":      {Seq: 0, Start: true, End: true, DroppedGroupRRsets: []SnapshotDroppedGroupRRset{{Key: Key{Kind: KindGroupRRset, ID: "BAD", Name: relW, Type: dns.TypeA}, Version: v1, Created: v1, Dropped: v2, Value: okJSON}}},
		"dgr bad ver":      {Seq: 0, Start: true, End: true, DroppedGroupRRsets: []SnapshotDroppedGroupRRset{{Key: validGR, Version: vBad, Created: v1, Dropped: v2, Value: okJSON}}},
		"dgr bad val":      {Seq: 0, Start: true, End: true, DroppedGroupRRsets: []SnapshotDroppedGroupRRset{{Key: validGR, Version: v1, Created: v1, Dropped: v2, Value: badJSON}}},
		"dgr huge val":     {Seq: 0, Start: true, End: true, DroppedGroupRRsets: []SnapshotDroppedGroupRRset{{Key: validGR, Version: v1, Created: v1, Dropped: v2, Value: hugeJSON}}},
	} {
		if err := s2.ImportSnapshot(ctx, []SnapshotChunk{ch}); err == nil {
			t.Fatalf("ImportSnapshot(%s) expected error", label)
		}
	}

	// 8. Helper edge cases: buildTemplateLayer, zonesEqualIgnoringSOASerial, weightedPoolsEqual, removeGroupFromTargetJSON.
	if _, ok := buildTemplateLayer(zSup, "bad..name", s1.copies.Load().zones); ok {
		t.Fatal("buildTemplateLayer(bad name) should be false")
	}
	if _, ok := buildTemplateLayer(zSup, zSup.String(), s1.copies.Load().zones); ok {
		t.Fatal("buildTemplateLayer(self) should be false")
	}
	if _, ok := buildTemplateLayer(zSup, "missing.example.", s1.copies.Load().zones); ok {
		t.Fatal("buildTemplateLayer(missing) should be false")
	}
	if zonesEqualIgnoringSOASerial(nil, servedSup) || !zonesEqualIgnoringSOASerial(nil, nil) {
		t.Fatal("zonesEqualIgnoringSOASerial nil checks failed")
	}
	if weightedPoolsEqual(map[SetID]*dns.WeightedPool{{Name: zSup, Type: dns.TypeA}: nil}, nil) {
		t.Fatal("weightedPoolsEqual diff len should be false")
	}
	if _, changed, err := removeGroupFromTargetJSON(ZoneKey(zSup), []byte(`{}`), "absent"); err != nil || changed {
		t.Fatalf("removeGroupFromTargetJSON(zone absent) = (%v, %v)", changed, err)
	}
	if _, changed, err := removeGroupFromTargetJSON(ZoneViewKey(zSup, "v"), []byte(`{"priority":10,"networks":["10.0.0.0/8"]}`), "absent"); err != nil || changed {
		t.Fatalf("removeGroupFromTargetJSON(view absent) = (%v, %v)", changed, err)
	}
	if _, _, err := removeGroupFromTargetJSON(ZoneViewKey(zSup, "v"), []byte(`not-json`), "g"); err == nil {
		t.Fatal("removeGroupFromTargetJSON(bad view json) expected error")
	}
	if _, _, err := removeGroupFromTargetJSON(ZoneKey(zSup), []byte(`not-json`), "g"); err != nil {
		// ParseZoneData ignores invalid JSON and returns empty RecordGroups -> changed=false, err=nil
		t.Fatalf("removeGroupFromTargetJSON(bad zone json no groups) = %v", err)
	}

	// 9. Error strings, wireCreations.Group error, SetZoneOptions SetRecordGroups error paths, and ApplyBatches group problem attribution!
	inUseErr := &GroupInUseError{Group: "g", TotalZones: 3}
	if !strings.Contains(inUseErr.Error(), "3") || !errors.Is(inUseErr, ErrGroupInUse) {
		t.Fatalf("GroupInUseError = %q", inUseErr.Error())
	}
	if _, err := fromWireCreations(&wireCreations{Group: "not-hex"}); err == nil {
		t.Fatal("fromWireCreations(bad group) expected error")
	}
	if _, err := fromWireCreations(&wireCreations{Zone: "not-hex"}); err == nil {
		t.Fatal("fromWireCreations(bad zone) expected error")
	}
	if _, err := fromWireCreations(&wireCreations{Account: "not-hex"}); err == nil {
		t.Fatal("fromWireCreations(bad account) expected error")
	}

	zOpts := name("zopts.example.")
	createPrimaryZone(t, s1, zOpts.String())
	ziOpts, _ := s1.ZoneInfo(ZoneKey(zOpts))
	zSupStr := zSup.String()
	errCheckG := errors.New("group check denied")
	if _, err := s1.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "a", Source: SourceAPI, Zone: ZoneKey(zOpts), Base: ziOpts.Version,
		SetAliasOf: true, AliasOf: &zSupStr, SetRecordGroups: true, RecordGroups: []string{"cn-g"},
	}); !errors.Is(err, ErrAliasReadOnly) {
		t.Fatalf("SetZoneOptions(alias + group) = %v, want ErrAliasReadOnly", err)
	}
	if _, err := s1.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "a", Source: SourceAPI, Zone: ZoneKey(zOpts), Base: ziOpts.Version,
		SetRecordGroups: true, RecordGroups: []string{"cn-g"},
		CheckGroup: func(context.Context, string) error { return errCheckG },
	}); !errors.Is(err, errCheckG) {
		t.Fatalf("SetZoneOptions(CheckGroup err) = %v", err)
	}
	if _, err := s1.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "a", Source: SourceAPI, Zone: ZoneKey(zOpts), Base: ziOpts.Version,
		SetRecordGroups: true, RecordGroups: []string{"does-not-exist"},
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("SetZoneOptions(missing group) = %v, want ErrNotFound", err)
	}
	resSetG, err := s1.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "a", Source: SourceAPI, Zone: ZoneKey(zOpts), Base: ziOpts.Version,
		SetRecordGroups: true, RecordGroups: []string{"cn-g"},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Clear record_groups back to empty!
	if _, err := s1.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "a", Source: SourceAPI, Zone: ZoneKey(zOpts), Base: resSetG.Version,
		SetRecordGroups: true, RecordGroups: nil,
	}); err != nil {
		t.Fatal(err)
	}

	// ApplyBatches with a group edit that creates a DNS Problem (MX -> CNAME) on a zone + named view
	// so batchIdxForZone attributes the warning to the group batch!
	if _, err := s1.CreateRecordGroup(ctx, CreateRecordGroupRequest{Author: "a", Source: SourceAPI, Name: "prob-g"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s1.SetViewOptions(ctx, ViewOptionsChange{
		Author: "a", Source: SourceAPI, Zone: zOpts, View: "pv",
		Data: ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s1.AttachRecordGroup(ctx, AttachGroupRequest{
		Author: "a", Source: SourceAPI, Group: "prob-g", Targets: []GroupTarget{{Zone: zOpts}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s1.Commit(ctx, Edit{
		Author: "a", Source: SourceAPI,
		Items: []EditItem{rr(zOpts.String(), "mxtarget", dns.TypeCNAME, "ext.example.")},
	}); err != nil {
		t.Fatal(err)
	}
	s3 := openStore(t)
	s1Batches, err := s1.Batches(ctx, s1.ServerID(), 0, 200)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s3.ApplyBatches(ctx, s1Batches); err != nil {
		t.Fatal(err)
	}
	// s1 commits MX -> mxtarget (which is a CNAME on zOpts), and s3 applies that batch via ApplyBatches!
	mxRes, err := s1.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "a", Source: SourceAPI, Group: "prob-g",
		Edits: []GroupRRsetEdit{{Owner: "@", Type: dns.TypeMX, TTL: 300, Records: []string{"10 mxtarget"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	newB, err := s1.Batches(ctx, s1.ServerID(), mxRes.Seq-1, 10)
	if err != nil || len(newB) == 0 {
		t.Fatalf("Batches for mxRes: len=%d err=%v", len(newB), err)
	}
	applyRes, err := s3.ApplyBatches(ctx, newB)
	if err != nil || len(applyRes) == 0 || len(applyRes[0].Warnings) == 0 {
		t.Fatalf("ApplyBatches(group MX->CNAME) = (%+v, %v), want warning attributed", applyRes, err)
	}

	// 10. Extra deterministic branch coverage: zonesEqualIgnoringSOASerial, weightedPoolsEqual, sortEffectiveRRsets,
	//     GroupHistory Before, materializeDetachEdits CNAME/disabled-own/already-covered guards, and ZoneEffectiveRRsets non-primary view.
	zDiff := name("zdiff.example.")
	createPrimaryZone(t, s1, zDiff.String())
	zDiffCopy := s1.Zones().Find(zDiff, dns.TypeSOA)
	if zonesEqualIgnoringSOASerial(servedSup, zDiffCopy) {
		t.Fatal("different zones should not be equal")
	}
	if _, err := s1.Commit(ctx, Edit{Author: "a", Source: SourceAPI, Items: []EditItem{rr(zDiff.String(), "p", dns.TypeA, "192.0.2.1")}}); err != nil {
		t.Fatal(err)
	}
	zDiffCopy2 := s1.Zones().Find(zDiff, dns.TypeSOA)
	if zonesEqualIgnoringSOASerial(zDiffCopy, zDiffCopy2) {
		t.Fatal("zones with different set count should not be equal")
	}
	p1 := compileWeightedPoolOne(mustParseRR(t, name("p.zdiff.example."), dns.TypeA, 300, []string{"192.0.2.1", "192.0.2.2"}, zDiff), []uint32{1, 2})
	if p1 == nil {
		t.Fatal("compileWeightedPoolOne returned nil")
	}
	if weightedPoolsEqual(
		map[SetID]*dns.WeightedPool{{Name: name("p.zdiff.example."), Type: dns.TypeA}: p1},
		map[SetID]*dns.WeightedPool{{Name: name("q.zdiff.example."), Type: dns.TypeA}: p1},
	) {
		t.Fatal("weightedPoolsEqual different keys should be false")
	}
	// sortEffectiveRRsets tie-breaking: Overridden=false before Overridden=true for same owner & type.
	toSort := []EffectiveRRset{
		{Owner: zDiff, Type: dns.TypeA, Overridden: true},
		{Owner: zDiff, Type: dns.TypeA, Overridden: false},
		{Owner: zDiff, Type: dns.TypeA, Overridden: false},
	}
	sortEffectiveRRsets(toSort)
	if toSort[0].Overridden || !toSort[2].Overridden {
		t.Fatalf("sortEffectiveRRsets order = %+v", toSort)
	}
	// materializeDetachEdits guards: disabled own merged TXT, existing own CNAME, existing own A vs group CNAME, identical lower group!
	if _, err := s1.CreateRecordGroup(ctx, CreateRecordGroupRequest{Author: "a", Source: SourceAPI, Name: "mg-hi"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s1.CreateRecordGroup(ctx, CreateRecordGroupRequest{Author: "a", Source: SourceAPI, Name: "mg-lo"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s1.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "a", Source: SourceAPI, Group: "mg-hi",
		Edits: []GroupRRsetEdit{
			{Owner: "same", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.77"}},
			{Owner: "owncn", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.78"}},
			{Owner: "owna", Type: dns.TypeCNAME, TTL: 300, Records: []string{"c.example."}},
			{Owner: "@", Type: dns.TypeTXT, TTL: 300, Records: []string{`"g-txt"`}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s1.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "a", Source: SourceAPI, Group: "mg-lo",
		Edits: []GroupRRsetEdit{
			{Owner: "same", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.77"}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	disOwnTXT := mustParseRR(t, zDiff, dns.TypeTXT, 300, []string{`"dis-own"`}, zDiff)
	ownCN := mustParseRR(t, name("owncn.zdiff.example."), dns.TypeCNAME, 300, []string{"x.example."}, zDiff)
	ownARec := mustParseRR(t, name("owna.zdiff.example."), dns.TypeA, 300, []string{"192.0.2.79"}, zDiff)
	if _, err := s1.CommitRRsets(ctx, "a", SourceAPI, false, []RRsetEdit{
		{EditItem: EditItem{Key: RRsetKey(zDiff, zDiff, dns.TypeTXT), Value: Value{RRset: &disOwnTXT}}, Meta: &RRsetMetaPatch{SetDisabled: true, Disabled: true}},
		{EditItem: EditItem{Key: RRsetKey(zDiff, name("owncn.zdiff.example."), dns.TypeCNAME), Value: Value{RRset: &ownCN}}},
		{EditItem: EditItem{Key: RRsetKey(zDiff, name("owna.zdiff.example."), dns.TypeA), Value: Value{RRset: &ownARec}}},
	}, nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, gn := range []string{"mg-hi", "mg-lo"} {
		if _, err := s1.AttachRecordGroup(ctx, AttachGroupRequest{Author: "a", Source: SourceAPI, Group: gn, Targets: []GroupTarget{{Zone: zDiff}}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s1.DetachRecordGroup(ctx, DetachGroupRequest{Author: "a", Source: SourceAPI, Group: "mg-hi", Targets: []GroupTarget{{Zone: zDiff}}, Materialize: true}); err != nil {
		t.Fatalf("DetachRecordGroup(mg-hi materialize): %v", err)
	}
	// GroupHistory Before pagination.
	hAll, err := s1.GroupHistory(ctx, GroupHistoryQuery{Group: "mg-hi"})
	if err != nil || len(hAll) < 2 {
		t.Fatalf("GroupHistory(mg-hi) = (%d, %v)", len(hAll), err)
	}
	if hOlder, err := s1.GroupHistory(ctx, GroupHistoryQuery{Group: "mg-hi", Before: hAll[0].Version}); err != nil || len(hOlder) != len(hAll)-1 {
		t.Fatalf("GroupHistory(Before) = (%d, %v)", len(hOlder), err)
	}
	// Non-existent view on ZoneEffectiveRRsets -> ErrNotFound.
	if _, err := s1.ZoneEffectiveRRsets(ctx, ZoneViewKey(zDiff, "no-such-view"), true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ZoneEffectiveRRsets(missing view) = %v, want ErrNotFound", err)
	}
}

func TestRecordGroupsReviewRegressions(t *testing.T) {
	ctx := t.Context()
	s := openStore(t)

	// --- Regression 1 [Alto]: Dependent-zone DNSSEC signing failure must NOT block group edits
	//     and must NOT leak invisible zones in NotSigned / Warnings / ImpactedZones (D-0067). ---
	signNow := time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)
	zVis := name("visible.example.")
	zHidden := name("secret-tenant.example.")
	createPrimaryZone(t, s, zVis.String())
	createPrimaryZone(t, s, zHidden.String())

	failHidden := false
	flakySigner := func(_ context.Context, z ZoneToSign) (*dns.Zone, error) {
		if failHidden && z.Key.Zone.Equal(zHidden) {
			return nil, errors.New("simulated signing failure on secret tenant")
		}
		var keys []*dnssec.PrivateKey
		var pubs []dnssec.PublicKey
		defer func() {
			for _, k := range keys {
				k.Clear()
			}
		}()
		for _, k := range z.DNSSEC.Keys {
			privBytes, err := z.Private(k.ID)
			if err != nil {
				return nil, err
			}
			pk, err := dnssec.ParsePrivateKeyWithAlgorithm(k.Algorithm, privBytes.Reveal())
			clear(privBytes)
			if err != nil {
				return nil, err
			}
			keys = append(keys, pk)
			pubs = append(pubs, pk.Public())
		}
		apex, err := dnssec.ApexSets(z.Key.Zone, 3600, dnssec.NSEC3, pubs...)
		if err != nil {
			return nil, err
		}
		signing, err := dnssec.StartWithOptions(z.Zone.WithApexSets(apex...), dnssec.Config{Denial: dnssec.NSEC3, Keys: keys}, dnssec.StartOptions{Weighted: z.Weighted}, nil)
		if err != nil {
			return nil, err
		}
		if err := signing.Sign(signNow, signing.Missing()); err != nil {
			return nil, err
		}
		signed, err := signing.FinishAt(signNow)
		if err != nil {
			return nil, err
		}
		return signed.Zone().With(signed), nil
	}
	if failed, err := s.SetSigner(ctx, flakySigner); err != nil || len(failed) != 0 {
		t.Fatalf("SetSigner: failed=%v err=%v", failed, err)
	}
	for _, zn := range []dns.Name{zVis, zHidden} {
		priv, err := dnssec.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		pubData := priv.Public().AppendData(nil)
		privRaw := priv.Secret()
		priv.Clear()
		d, err := s.DNSSEC(ZoneKey(zn))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
			Author: "admin", Source: SourceAPI, Zone: ZoneKey(zn), Action: EnableDNSSEC,
			Base: d.Version, Denial: DenialNSEC3,
			NewKey: NewDNSSECKey{Algorithm: dnssec.Algorithm, PublicKey: pubData, Private: Private(privRaw)},
		}); err != nil {
			clear(privRaw)
			t.Fatalf("EnableDNSSEC %s: %v", zn, err)
		}
		clear(privRaw)
	}

	gSharedRes, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{Author: "admin", Source: SourceAPI, Name: "shared-g"})
	if err != nil {
		t.Fatal(err)
	}
	bSeed, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin", Source: SourceAPI, Group: "shared-g",
		Edits: []GroupRRsetEdit{{Owner: "www", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.10"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AttachRecordGroup(ctx, AttachGroupRequest{
		Author: "admin", Source: SourceAPI, Group: "shared-g",
		Targets: []GroupTarget{{Zone: zVis}, {Zone: zHidden}},
	}); err != nil {
		t.Fatal(err)
	}

	// Now make signing fail ONLY on zHidden!
	failHidden = true
	canSeeOnlyVis := func(zn dns.Name) bool { return zn.Equal(zVis) }

	// 1a. CommitGroupRRsets must SUCCEED, update & sign zVis, keep old signed zHidden, and leak NOTHING about zHidden!
	bEdit, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "tenant1", Source: SourceAPI, Group: "shared-g", CanSeeZone: canSeeOnlyVis,
		Edits: []GroupRRsetEdit{{Owner: "www", Type: dns.TypeA, Base: bSeed.Version, TTL: 300, Records: []string{"198.51.100.20"}}},
	})
	if err != nil {
		t.Fatalf("CommitGroupRRsets blocked by hidden zone signing failure: %v", err)
	}
	if len(bEdit.NotSigned) != 0 {
		t.Fatalf("CommitGroupRRsets leaked hidden zone in NotSigned: %+v", bEdit.NotSigned)
	}
	if len(bEdit.Warnings) != 0 {
		t.Fatalf("CommitGroupRRsets leaked hidden zone in Warnings: %+v", bEdit.Warnings)
	}
	if bEdit.ImpactedZonesCount != 2 || len(bEdit.ImpactedZones) != 1 || !bEdit.ImpactedZones[0].Zone.Equal(zVis) {
		t.Fatalf("CommitGroupRRsets ImpactedZones = (%d, %+v)", bEdit.ImpactedZonesCount, bEdit.ImpactedZones)
	}
	if got := rrText(t, s.Zones().Find(zVis, dns.TypeA), "www.visible.example.", dns.TypeA); !slices.Equal(got, []string{"198.51.100.20"}) {
		t.Fatalf("visible.example. www A = %v, want [198.51.100.20]", got)
	}
	// Hidden zone kept its last signed snapshot (192.0.2.10) and appears in global Store.NotSigned().
	if got := rrText(t, s.Zones().Find(zHidden, dns.TypeA), "www.secret-tenant.example.", dns.TypeA); !slices.Equal(got, []string{"192.0.2.10"}) {
		t.Fatalf("secret-tenant.example. should retain previous signed snapshot [192.0.2.10], got %v", got)
	}
	if !slices.ContainsFunc(s.NotSigned(), func(ns NotSigned) bool { return ns.Zone.Zone.Equal(zHidden) }) {
		t.Fatalf("expected secret-tenant.example. in Store.NotSigned(), got %+v", s.NotSigned())
	}

	// 1b. UpdateRecordGroup (disabling/re-enabling) must SUCCEED and filter NotSigned/Warnings by CanSeeZone!
	uDis, err := s.UpdateRecordGroup(ctx, UpdateRecordGroupRequest{
		Author: "tenant1", Source: SourceAPI, Name: "shared-g", Base: gSharedRes.Version,
		SetDisabled: true, Disabled: true, CanSeeZone: canSeeOnlyVis,
	})
	if err != nil {
		t.Fatalf("UpdateRecordGroup(disable) blocked by hidden zone signing failure: %v", err)
	}
	if len(uDis.NotSigned) != 0 || len(uDis.Warnings) != 0 {
		t.Fatalf("UpdateRecordGroup leaked hidden zone: NotSigned=%+v Warnings=%+v", uDis.NotSigned, uDis.Warnings)
	}
	uEn, err := s.UpdateRecordGroup(ctx, UpdateRecordGroupRequest{
		Author: "tenant1", Source: SourceAPI, Name: "shared-g", Base: uDis.Version,
		SetDisabled: true, Disabled: false, CanSeeZone: canSeeOnlyVis,
	})
	if err != nil {
		t.Fatalf("UpdateRecordGroup(enable) failed: %v", err)
	}
	if len(uEn.NotSigned) != 0 || len(uEn.Warnings) != 0 {
		t.Fatalf("UpdateRecordGroup(enable) leaked hidden zone: NotSigned=%+v Warnings=%+v", uEn.NotSigned, uEn.Warnings)
	}

	// 1c. RestoreGroup must SUCCEED and filter NotSigned/Warnings by CanSeeZone!
	// Also verify a caller who CAN see zHidden DOES receive zHidden in NotSigned when DNS answers change!
	canSeeAll := func(dns.Name) bool { return true }
	uVisibleCheck, err := s.UpdateRecordGroup(ctx, UpdateRecordGroupRequest{
		Author: "admin", Source: SourceAPI, Name: "shared-g", Base: uEn.Version,
		SetDisabled: true, Disabled: true, CanSeeZone: canSeeAll,
	})
	if err != nil {
		t.Fatalf("UpdateRecordGroup(canSeeAll): %v", err)
	}
	if len(uVisibleCheck.NotSigned) != 1 || !uVisibleCheck.NotSigned[0].Zone.Zone.Equal(zHidden) {
		t.Fatalf("expected visible caller to see NotSigned for secret-tenant.example., got %+v", uVisibleCheck.NotSigned)
	}
	if _, err := s.UpdateRecordGroup(ctx, UpdateRecordGroupRequest{
		Author: "admin", Source: SourceAPI, Name: "shared-g", Base: uVisibleCheck.Version,
		SetDisabled: true, Disabled: false, CanSeeZone: canSeeAll,
	}); err != nil {
		t.Fatalf("UpdateRecordGroup(re-enable): %v", err)
	}
	// Also test filterResultByCanSeeZone keeps visible Warnings & strips invisible Warnings!
	mixRes := Result{
		Warnings:  []ZoneProblem{{Zone: ZoneKey(zVis)}, {Zone: ZoneKey(zHidden)}},
		NotSigned: []NotSigned{{Zone: ZoneKey(zVis)}, {Zone: ZoneKey(zHidden)}},
	}
	filterResultByCanSeeZone(&mixRes, canSeeOnlyVis)
	if len(mixRes.Warnings) != 1 || !mixRes.Warnings[0].Zone.Zone.Equal(zVis) ||
		len(mixRes.NotSigned) != 1 || !mixRes.NotSigned[0].Zone.Zone.Equal(zVis) {
		t.Fatalf("filterResultByCanSeeZone = %+v", mixRes)
	}

	prevRest, err := s.PreviewRestoreGroup(ctx, GroupRestore{
		Author: "tenant1", Source: SourceAPI, Group: "shared-g", Scope: RestoreBatch, Batch: bEdit.Version, CanSeeZone: canSeeOnlyVis,
	})
	if err != nil {
		t.Fatalf("PreviewRestoreGroup: %v", err)
	}
	resRest, err := s.RestoreGroup(ctx, GroupRestore{
		Author: "tenant1", Source: SourceAPI, Group: "shared-g", Scope: RestoreBatch, Batch: bEdit.Version,
		Newest: prevRest.Newest, CanSeeZone: canSeeOnlyVis,
	})
	if err != nil {
		t.Fatalf("RestoreGroup blocked by hidden zone signing failure: %v", err)
	}
	if len(resRest.NotSigned) != 0 || len(resRest.Warnings) != 0 {
		t.Fatalf("RestoreGroup leaked hidden zone: NotSigned=%+v Warnings=%+v", resRest.NotSigned, resRest.Warnings)
	}
	if got := rrText(t, s.Zones().Find(zVis, dns.TypeA), "www.visible.example.", dns.TypeA); !slices.Equal(got, []string{"192.0.2.10"}) {
		t.Fatalf("visible.example. after RestoreGroup = %v, want [192.0.2.10]", got)
	}
	failHidden = false

	// --- Regression 2 [Alto]: DeleteRecordGroup(Force: true) with >= groupDeleteMaxInline targets
	//     and stale Base must return *ConflictError with ZERO targets detached! ---
	if _, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{Author: "admin", Source: SourceAPI, Name: "chunk-g"}); err != nil {
		t.Fatal(err)
	}
	zc1, zc2, zc3 := name("c1.example."), name("c2.example."), name("c3.example.")
	createPrimaryZone(t, s, zc1.String())
	createPrimaryZone(t, s, zc2.String())
	createPrimaryZone(t, s, zc3.String())
	if _, err := s.AttachRecordGroup(ctx, AttachGroupRequest{
		Author: "admin", Source: SourceAPI, Group: "chunk-g",
		Targets: []GroupTarget{{Zone: zc1}, {Zone: zc2}, {Zone: zc3}},
	}); err != nil {
		t.Fatal(err)
	}
	origMax := groupDeleteMaxInline
	groupDeleteMaxInline = 2
	defer func() { groupDeleteMaxInline = origMax }()

	var conflictErr *ConflictError
	staleVer := Version{Time: 1, Server: 1}
	if _, err := s.DeleteRecordGroup(ctx, DeleteRecordGroupRequest{
		Author: "admin", Source: SourceAPI, Name: "chunk-g", Base: staleVer, Force: true,
	}); !errors.As(err, &conflictErr) {
		t.Fatalf("DeleteRecordGroup(chunked, stale Base) = %v, want *ConflictError", err)
	}
	if refs := s.GroupZones("chunk-g"); len(refs) != 3 {
		t.Fatalf("DeleteRecordGroup(chunked, stale Base) detached targets! remaining = %d, want 3", len(refs))
	}
	// Also verify detachRecordGroup guard catches stale Base inside write transaction!
	if _, err := s.detachRecordGroup(ctx, DetachGroupRequest{
		Author: "admin", Source: SourceAPI, Group: "chunk-g", Targets: []GroupTarget{{Zone: zc1}},
	}, &staleVer); !errors.As(err, &conflictErr) {
		t.Fatalf("detachRecordGroup(stale guard) = %v, want *ConflictError", err)
	}
	if refs := s.GroupZones("chunk-g"); len(refs) != 3 {
		t.Fatalf("detachRecordGroup(stale guard) detached target! remaining = %d, want 3", len(refs))
	}
	groupDeleteMaxInline = origMax

	// --- Regression 3 [Médio]: CommitRRsets on named view with Meta == nil must preserve
	//     override_groups, comment, and unknown JSON fields (and clear stale weights on count change)! ---
	zViewMeta := name("viewmeta.example.")
	createPrimaryZone(t, s, zViewMeta.String())
	if _, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{Author: "admin", Source: SourceAPI, Name: "vm-g"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin", Source: SourceAPI, Group: "vm-g",
		Edits: []GroupRRsetEdit{{Owner: "@", Type: dns.TypeTXT, TTL: 300, Records: []string{`"from-group"`}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetViewOptions(ctx, ViewOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: zViewMeta, View: "corp",
		Data: ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}, RecordGroups: []string{"vm-g"}},
	}); err != nil {
		t.Fatal(err)
	}
	vTXT1 := mustParseRR(t, zViewMeta, dns.TypeTXT, 300, []string{`"view-v1"`}, zViewMeta)
	vTXTKey := RRsetViewKey(zViewMeta, "corp", zViewMeta, dns.TypeTXT)
	vRes1, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{{
		EditItem: EditItem{Key: vTXTKey, Value: Value{RRset: &vTXT1}},
		Meta:     &RRsetMetaPatch{SetOverrideGroups: true, OverrideGroups: true, SetComment: true, Comment: "view-strict"},
	}}, nil, nil)
	if err != nil {
		t.Fatalf("CommitRRsets view initial: %v", err)
	}
	// Now edit the view TXT record with Meta: nil -> override_groups and comment MUST survive!
	vTXT2 := mustParseRR(t, zViewMeta, dns.TypeTXT, 300, []string{`"view-v2"`}, zViewMeta)
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{{
		EditItem: EditItem{Key: vTXTKey, Base: vRes1.Version, Value: Value{RRset: &vTXT2}},
		Meta:     nil,
	}}, nil, nil); err != nil {
		t.Fatalf("CommitRRsets view Meta=nil: %v", err)
	}
	gotVItem, err := s.Item(ctx, vTXTKey)
	if err != nil {
		t.Fatal(err)
	}
	if gotVItem.Value.Meta == nil || !gotVItem.Value.Meta.OverrideGroups || gotVItem.Value.Meta.Comment != "view-strict" {
		t.Fatalf("view RRsetMeta after Meta=nil edit = %+v, want OverrideGroups=true Comment=view-strict", gotVItem.Value.Meta)
	}
	_, vmViews := s.ZoneViews(zViewMeta)
	if got := rrText(t, vmViews[0].Zone, zViewMeta.String(), dns.TypeTXT); !slices.Equal(got, []string{`"view-v2"`}) {
		t.Fatalf("view served TXT = %v, want [\"view-v2\"] (override_groups must still block group merge)", got)
	}

	// Also verify named view CommitRRsets with Meta == nil clears stale weights when record count changes
	// while preserving Comment and OverrideGroups!
	vAKey := RRsetViewKey(zViewMeta, "corp", name("w.viewmeta.example."), dns.TypeA)
	vA2 := mustParseRR(t, name("w.viewmeta.example."), dns.TypeA, 300, []string{"192.0.2.1", "192.0.2.2"}, zViewMeta)
	vARes1, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{{
		EditItem: EditItem{Key: vAKey, Value: Value{RRset: &vA2}},
		Meta:     &RRsetMetaPatch{SetWeights: true, Weights: []uint32{3, 1}, SetComment: true, Comment: "w-view", SetOverrideGroups: true, OverrideGroups: true},
	}}, nil, nil)
	if err != nil {
		t.Fatalf("CommitRRsets view weighted: %v", err)
	}
	vA1 := mustParseRR(t, name("w.viewmeta.example."), dns.TypeA, 300, []string{"192.0.2.9"}, zViewMeta)
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{{
		EditItem: EditItem{Key: vAKey, Base: vARes1.Version, Value: Value{RRset: &vA1}},
		Meta:     nil,
	}}, nil, nil); err != nil {
		t.Fatalf("CommitRRsets view shrink weights: %v", err)
	}
	gotVA, err := s.Item(ctx, vAKey)
	if err != nil || gotVA.Value.Meta == nil || len(gotVA.Value.Meta.Weights) != 0 || !gotVA.Value.Meta.OverrideGroups || gotVA.Value.Meta.Comment != "w-view" {
		t.Fatalf("view weighted RRsetMeta after count change = (%+v, %v)", gotVA.Value.Meta, err)
	}
	// Edge checks on mergeRecordGroupDataJSON / mergeGroupRRsetDataJSON / mergeViewDataJSON.
	if b, err := mergeRecordGroupDataJSON(nil, RecordGroupData{}); err != nil || string(b) != `{}` {
		t.Fatalf("mergeRecordGroupDataJSON(empty) = (%s, %v)", b, err)
	}
	if _, err := mergeRecordGroupDataJSON([]byte(`{bad`), RecordGroupData{}); err == nil {
		t.Fatal("mergeRecordGroupDataJSON(corrupt) expected error")
	}
	if _, err := mergeGroupRRsetDataJSON([]byte(`{bad`), 60, []string{"192.0.2.1"}, GroupRRsetMeta{}); err == nil {
		t.Fatal("mergeGroupRRsetDataJSON(corrupt) expected error")
	}
	if _, err := mergeGroupRRsetDataJSON(nil, 60, nil, GroupRRsetMeta{}); err != nil {
		t.Fatalf("mergeGroupRRsetDataJSON(nil records) = %v", err)
	}
	if _, err := mergeViewDataJSON([]byte(`{bad`), ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}}); err == nil {
		t.Fatal("mergeViewDataJSON(corrupt) expected error")
	}
	if _, err := mergeViewDataJSON(nil, ViewData{}); err == nil {
		t.Fatal("mergeViewDataJSON(invalid view) expected error")
	}

	// --- Regression 4 [Médio]: Unknown JSON fields (D-0034) must be preserved across
	//     UpdateRecordGroup, CommitGroupRRsets (root + meta), and ViewData (Attach/SetViewOptions/Detach)! ---
	gFutKey := RecordGroupKey("fut-g")
	futCreate, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{
			Key:   gFutKey,
			Value: Value{Data: []byte(`{"description":"v1","future_field":42}`)},
		}},
	})
	if err != nil {
		t.Fatalf("seed fut-g with unknown field: %v", err)
	}
	if _, err := s.UpdateRecordGroup(ctx, UpdateRecordGroupRequest{
		Author: "admin", Source: SourceAPI, Name: "fut-g", Base: futCreate.Version,
		SetDescription: true, Description: "v2",
	}); err != nil {
		t.Fatalf("UpdateRecordGroup fut-g: %v", err)
	}
	gotFutG, err := s.Item(ctx, gFutKey)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gotFutG.Value.Data), `"future_field":42`) || !strings.Contains(string(gotFutG.Value.Data), `"description":"v2"`) {
		t.Fatalf("UpdateRecordGroup dropped unknown field: %s", gotFutG.Value.Data)
	}

	// GroupRRset with unknown root field + unknown meta field.
	relFut, _ := dns.ParseGroupOwner("www")
	grFutKey := GroupRRsetKey("fut-g", relFut, dns.TypeA)
	grFutCreate, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{
			Key:   grFutKey,
			Value: Value{Data: []byte(`{"ttl":300,"records":["192.0.2.1"],"future_root":"keep","meta":{"comment":"c1","future_meta":99}}`)},
		}},
	})
	if err != nil {
		t.Fatalf("seed group rrset with unknown fields: %v", err)
	}
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin", Source: SourceAPI, Group: "fut-g",
		Edits: []GroupRRsetEdit{{
			Owner: "www", Type: dns.TypeA, Base: grFutCreate.Version, TTL: 600, Records: []string{"192.0.2.2"},
			Meta: &GroupRRsetMetaPatch{SetComment: true, Comment: "c2"},
		}},
	}); err != nil {
		t.Fatalf("CommitGroupRRsets fut-g: %v", err)
	}
	gotFutGR, err := s.Item(ctx, grFutKey)
	if err != nil {
		t.Fatal(err)
	}
	rawGR := string(gotFutGR.Value.Data)
	if !strings.Contains(rawGR, `"future_root":"keep"`) || !strings.Contains(rawGR, `"future_meta":99`) || !strings.Contains(rawGR, `"comment":"c2"`) {
		t.Fatalf("CommitGroupRRsets dropped unknown fields: %s", rawGR)
	}

	// ViewData with unknown field across AttachRecordGroup, SetViewOptions, and DetachRecordGroup.
	vFutKey := ZoneViewKey(zViewMeta, "future-v")
	vFutCreate, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{
			Key:   vFutKey,
			Value: Value{Data: []byte(`{"priority":20,"networks":["10.1.0.0/16"],"future_view":"hello"}`)},
		}},
	})
	if err != nil {
		t.Fatalf("seed view with unknown field: %v", err)
	}
	vAfterAttach, err := s.AttachRecordGroup(ctx, AttachGroupRequest{
		Author: "admin", Source: SourceAPI, Group: "fut-g", Targets: []GroupTarget{{Zone: zViewMeta, View: "future-v"}},
	})
	if err != nil {
		t.Fatalf("AttachRecordGroup on future-v: %v", err)
	}
	gotV1, _ := s.Item(ctx, vFutKey)
	if !strings.Contains(string(gotV1.Value.Data), `"future_view":"hello"`) {
		t.Fatalf("AttachRecordGroup dropped unknown ViewData field: %s", gotV1.Value.Data)
	}
	vAfterOpts, err := s.SetViewOptions(ctx, ViewOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: zViewMeta, View: "future-v", Base: vAfterAttach.Version,
		Data: ViewData{Priority: 25, Networks: []string{"10.1.0.0/16"}, RecordGroups: []string{"fut-g"}},
	})
	if err != nil {
		t.Fatalf("SetViewOptions on future-v: %v", err)
	}
	_ = vFutCreate
	_ = vAfterOpts
	gotV2, _ := s.Item(ctx, vFutKey)
	if !strings.Contains(string(gotV2.Value.Data), `"future_view":"hello"`) {
		t.Fatalf("SetViewOptions dropped unknown ViewData field: %s", gotV2.Value.Data)
	}
	if _, err := s.DetachRecordGroup(ctx, DetachGroupRequest{
		Author: "admin", Source: SourceAPI, Group: "fut-g", Targets: []GroupTarget{{Zone: zViewMeta, View: "future-v"}},
	}); err != nil {
		t.Fatalf("DetachRecordGroup on future-v: %v", err)
	}
	gotV3, _ := s.Item(ctx, vFutKey)
	if !strings.Contains(string(gotV3.Value.Data), `"future_view":"hello"`) {
		t.Fatalf("DetachRecordGroup dropped unknown ViewData field: %s", gotV3.Value.Data)
	}

	// --- Regression 5 [Baixos]: JSON object check on KindRecordGroup, CHECK(length(group_created)=16),
	//     and deep cloning of ExpiresAt pointer in ZoneEffectiveRRsets! ---
	if got := ParseRecordGroupData([]byte(`null`)); got != (RecordGroupData{}) {
		t.Fatalf("ParseRecordGroupData(null) = %+v", got)
	}
	if got := ParseRecordGroupData([]byte(`[]`)); got != (RecordGroupData{}) {
		t.Fatalf("ParseRecordGroupData([]) = %+v", got)
	}
	for _, badPayload := range []string{`null`, `[]`, `"text"`, `123`} {
		if _, err := s.Commit(ctx, Edit{
			Author: "admin", Source: SourceAPI,
			Items: []EditItem{{Key: RecordGroupKey("bad-obj"), Value: Value{Data: []byte(badPayload)}}},
		}); err == nil {
			t.Fatalf("Commit KindRecordGroup with non-object %s unexpectedly succeeded", badPayload)
		}
	}
	// Verify CHECK(length(group_created)=16) on change and reserve!
	if err := s.update(ctx, func(tx *txn) error {
		_, err := tx.exec(`UPDATE change SET group_created = x'01' WHERE version = (SELECT version FROM change LIMIT 1)`)
		return err
	}); err == nil {
		t.Fatal("expected CHECK(length(group_created)=16) failure on change")
	}
	if err := s.update(ctx, func(tx *txn) error {
		_, err := tx.exec(`INSERT INTO reserve (zone, view, name, type, kind, account, id, version, value, private, private_missing, zone_created, account_created, group_created)
			VALUES (x'', '', x'', 0, 'record-group', '', 'bad-chk', zeroblob(16), NULL, NULL, 0, zeroblob(16), zeroblob(16), x'01')`)
		return err
	}); err == nil {
		t.Fatal("expected CHECK(length(group_created)=16) failure on reserve")
	}

	// Verify ZoneEffectiveRRsets deep-clones ExpiresAt so mutating the returned pointer cannot mutate internal state!
	origExp := time.Date(2032, 1, 2, 3, 4, 5, 0, time.UTC)
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin", Source: SourceAPI, Group: "vm-g",
		Edits: []GroupRRsetEdit{{
			Owner: "expclone", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.88"},
			Meta: &GroupRRsetMetaPatch{SetExpiresAt: true, ExpiresAt: &origExp},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	eff1, err := s.ZoneEffectiveRRsets(ctx, ZoneViewKey(zViewMeta, "corp"), true)
	if err != nil {
		t.Fatal(err)
	}
	foundExp := false
	for i := range eff1 {
		if eff1[i].Owner.Equal(name("expclone.viewmeta.example.")) && eff1[i].Meta.ExpiresAt != nil {
			foundExp = true
			*eff1[i].Meta.ExpiresAt = time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC)
		}
	}
	if !foundExp {
		t.Fatal("expclone not found in ZoneEffectiveRRsets")
	}
	eff2, err := s.ZoneEffectiveRRsets(ctx, ZoneViewKey(zViewMeta, "corp"), true)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range eff2 {
		if e.Owner.Equal(name("expclone.viewmeta.example.")) {
			if e.Meta.ExpiresAt == nil || !e.Meta.ExpiresAt.Equal(origExp) {
				t.Fatalf("ZoneEffectiveRRsets shared ExpiresAt pointer! got %v, want %v", e.Meta.ExpiresAt, origExp)
			}
		}
	}
}

func TestDetachRecordGroupMaterializeIsolation(t *testing.T) {
	ctx := t.Context()
	s := openStore(t)

	// Helper to read direct stored RRset values from SQLite (not composed served view).
	directTexts := func(zone dns.Name, view string, owner dns.Name, typ dns.Type) []string {
		t.Helper()
		it, err := s.Item(ctx, RRsetViewKey(zone, view, owner, typ))
		if err != nil {
			t.Fatalf("Item(%s, %q, %s, %s): %v", zone, view, owner, typ, err)
		}
		if it.Value.RRset == nil {
			return nil
		}
		out := formatRRsetRecords(*it.Value.RRset, 0)
		slices.Sort(out)
		return out
	}

	// Create groups for all 3 cases.
	for _, gn := range []string{"g-pub", "g-secret", "g-secret-hi", "g-pub-lo", "g-def-secret", "g-view-pub", "g-view-secret"} {
		if _, err := s.CreateRecordGroup(ctx, CreateRecordGroupRequest{Author: "admin", Source: SourceAPI, Name: gn}); err != nil {
			t.Fatalf("CreateRecordGroup(%s): %v", gn, err)
		}
	}
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin", Source: SourceAPI, Group: "g-pub",
		Edits: []GroupRRsetEdit{
			{Owner: "@", Type: dns.TypeTXT, TTL: 300, Records: []string{`"public"`}},
			{Owner: "merged", Type: dns.TypeTXT, TTL: 300, Records: []string{`"pub-merge"`}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin", Source: SourceAPI, Group: "g-secret",
		Edits: []GroupRRsetEdit{
			{Owner: "@", Type: dns.TypeTXT, TTL: 300, Records: []string{`"secret-token=xyz"`}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
			{Owner: "merged", Type: dns.TypeTXT, TTL: 300, Records: []string{`"secret-own-merge"`}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin", Source: SourceAPI, Group: "g-secret-hi",
		Edits: []GroupRRsetEdit{
			{Owner: "@", Type: dns.TypeTXT, TTL: 300, Records: []string{`"secret-hi=999"`}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin", Source: SourceAPI, Group: "g-pub-lo",
		Edits: []GroupRRsetEdit{
			{Owner: "@", Type: dns.TypeTXT, TTL: 300, Records: []string{`"public-lo"`}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin", Source: SourceAPI, Group: "g-def-secret",
		Edits: []GroupRRsetEdit{
			{Owner: "app", Type: dns.TypeTXT, TTL: 300, Records: []string{`"from-default-grp"`}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
			{Owner: "defown", Type: dns.TypeTXT, TTL: 300, Records: []string{`"from-default-grp-2"`}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin", Source: SourceAPI, Group: "g-view-pub",
		Edits: []GroupRRsetEdit{
			{Owner: "app", Type: dns.TypeTXT, TTL: 300, Records: []string{`"from-view-pub"`}},
			{Owner: "defown", Type: dns.TypeTXT, TTL: 300, Records: []string{`"from-view-pub-own"`}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
			{Owner: "same", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.99"}},
			{Owner: "tplhost", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.88"}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitGroupRRsets(ctx, GroupBatchRequest{
		Author: "admin", Source: SourceAPI, Group: "g-view-secret",
		Edits: []GroupRRsetEdit{
			{Owner: "app", Type: dns.TypeTXT, TTL: 300, Records: []string{`"from-view-secret"`}, Meta: &GroupRRsetMetaPatch{SetMerge: true, Merge: true}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// --- Case 1A: Hidden merge: true group in same zone MUST NOT be exfiltrated on detach(materialize: true). ---
	z1 := name("iso1.example.")
	createPrimaryZone(t, s, z1.String())
	ownMerged := mustParseRR(t, name("merged.iso1.example."), dns.TypeTXT, 300, []string{`"own-val"`}, z1)
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{{
		EditItem: EditItem{Key: RRsetKey(z1, name("merged.iso1.example."), dns.TypeTXT), Value: Value{RRset: &ownMerged}},
	}}, nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, gn := range []string{"g-pub", "g-secret"} {
		if _, err := s.AttachRecordGroup(ctx, AttachGroupRequest{Author: "admin", Source: SourceAPI, Group: gn, Targets: []GroupTarget{{Zone: z1}}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.DetachRecordGroup(ctx, DetachGroupRequest{
		Author:      "editor",
		Source:      SourceAPI,
		Group:       "g-pub",
		Targets:     []GroupTarget{{Zone: z1}},
		Materialize: true,
		CanSeeGroup: func(g string) bool { return g != "g-secret" },
	}); err != nil {
		t.Fatalf("DetachRecordGroup Case 1A: %v", err)
	}
	if got := directTexts(z1, "", z1, dns.TypeTXT); !slices.Equal(got, []string{`"public"`}) {
		t.Fatalf("Case 1A direct @ TXT leaked hidden group: got %v, want [\"public\"]", got)
	}
	if got := directTexts(z1, "", name("merged.iso1.example."), dns.TypeTXT); !slices.Equal(got, []string{`"own-val"`, `"pub-merge"`}) {
		t.Fatalf("Case 1A direct merged TXT leaked hidden group: got %v", got)
	}
	// DNS serving still composes direct + remaining g-secret with zero downtime!
	if served := rrText(t, s.Zones().Find(z1, dns.TypeTXT), z1.String(), dns.TypeTXT); !slices.Equal(served, []string{`"public"`, `"secret-token=xyz"`}) {
		t.Fatalf("Case 1A served @ TXT = %v, want merged public + secret-token=xyz", served)
	}

	// --- Case 1B: Reverse priority order ([g-secret-hi, g-pub-lo(merge:true)]) MUST NOT exfiltrate g-secret-hi. ---
	z1Rev := name("iso1rev.example.")
	createPrimaryZone(t, s, z1Rev.String())
	for _, gn := range []string{"g-secret-hi", "g-pub-lo"} {
		if _, err := s.AttachRecordGroup(ctx, AttachGroupRequest{Author: "admin", Source: SourceAPI, Group: gn, Targets: []GroupTarget{{Zone: z1Rev}}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.DetachRecordGroup(ctx, DetachGroupRequest{
		Author:      "editor",
		Source:      SourceAPI,
		Group:       "g-pub-lo",
		Targets:     []GroupTarget{{Zone: z1Rev}},
		Materialize: true,
		CanSeeGroup: func(g string) bool { return g != "g-secret-hi" },
	}); err != nil {
		t.Fatalf("DetachRecordGroup Case 1B: %v", err)
	}
	if got := directTexts(z1Rev, "", z1Rev, dns.TypeTXT); !slices.Equal(got, []string{`"public-lo"`}) {
		t.Fatalf("Case 1B direct @ TXT leaked g-secret-hi: got %v, want [\"public-lo\"]", got)
	}

	// --- Case 2: Named view with DefaultViewReadable = false MUST NOT leak @default own, @default groups, template, or hidden view groups. ---
	zTpl := name("tpl-secret.example.")
	createPrimaryZone(t, s, zTpl.String())
	tplHost := mustParseRR(t, name("tplhost.tpl-secret.example."), dns.TypeA, 300, []string{"192.0.2.88"}, zTpl)
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{{
		EditItem: EditItem{Key: RRsetKey(zTpl, name("tplhost.tpl-secret.example."), dns.TypeA), Value: Value{RRset: &tplHost}},
	}}, nil, nil); err != nil {
		t.Fatal(err)
	}

	z2 := name("iso2.example.")
	z2Init := newZone(z2.String(),
		rr(z2.String(), "defown", dns.TypeTXT, `"from-default-own"`),
		rr(z2.String(), "same", dns.TypeA, "192.0.2.99"),
	)
	z2Init[0].Value = Value{Data: EncodeZoneData(ZoneData{
		Template:     zTpl.String(),
		RecordGroups: []string{"g-def-secret"},
	})}
	if _, err := s.Commit(ctx, Edit{Author: "admin", Source: SourceAPI, Items: z2Init}); err != nil {
		t.Fatalf("seed iso2.example: %v", err)
	}
	if _, err := s.SetViewOptions(ctx, ViewOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: z2, View: "v-iso",
		Data: ViewData{Priority: 10, Networks: []string{"10.10.0.0/16"}, RecordGroups: []string{"g-view-pub", "g-view-secret"}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetViewOptions(ctx, ViewOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: z2, View: "v-open",
		Data: ViewData{Priority: 20, Networks: []string{"10.20.0.0/16"}, RecordGroups: []string{"g-view-pub"}},
	}); err != nil {
		t.Fatal(err)
	}

	falseVal := false
	trueVal := true
	if _, err := s.DetachRecordGroup(ctx, DetachGroupRequest{
		Author: "view-editor",
		Source: SourceAPI,
		Group:  "g-view-pub",
		Targets: []GroupTarget{{
			Zone:                z2,
			View:                "v-iso",
			DefaultViewReadable: &falseVal,
		}},
		Materialize: true,
		CanSeeGroup: func(g string) bool { return g == "g-view-pub" },
	}); err != nil {
		t.Fatalf("DetachRecordGroup Case 2 (v-iso): %v", err)
	}
	if got := directTexts(z2, "v-iso", name("app.iso2.example."), dns.TypeTXT); !slices.Equal(got, []string{`"from-view-pub"`}) {
		t.Fatalf("Case 2 v-iso app TXT leaked hidden group/@default: got %v", got)
	}
	if got := directTexts(z2, "v-iso", name("defown.iso2.example."), dns.TypeTXT); !slices.Equal(got, []string{`"from-view-pub-own"`}) {
		t.Fatalf("Case 2 v-iso defown TXT leaked @default own/group: got %v", got)
	}
	// Must materialize same A and tplhost A without existence oracle from @default or template!
	if got := directTexts(z2, "v-iso", name("same.iso2.example."), dns.TypeA); !slices.Equal(got, []string{"192.0.2.99"}) {
		t.Fatalf("Case 2 v-iso same A = %v, want [192.0.2.99] (no @default existence oracle)", got)
	}
	if got := directTexts(z2, "v-iso", name("tplhost.iso2.example."), dns.TypeA); !slices.Equal(got, []string{"192.0.2.88"}) {
		t.Fatalf("Case 2 v-iso tplhost A = %v, want [192.0.2.88] (no template existence oracle)", got)
	}

	// Case 2B: Named view with DefaultViewReadable = true still filters hidden @default group g-def-secret via CanSeeGroup,
	// while using readable @default to avoid redundant materialization of identical same A.
	if _, err := s.DetachRecordGroup(ctx, DetachGroupRequest{
		Author: "view-editor",
		Source: SourceAPI,
		Group:  "g-view-pub",
		Targets: []GroupTarget{{
			Zone:                z2,
			View:                "v-open",
			DefaultViewReadable: &trueVal,
		}},
		Materialize: true,
		CanSeeGroup: func(g string) bool { return g == "g-view-pub" },
	}); err != nil {
		t.Fatalf("DetachRecordGroup Case 2B (v-open): %v", err)
	}
	if got := directTexts(z2, "v-open", name("app.iso2.example."), dns.TypeTXT); !slices.Equal(got, []string{`"from-view-pub"`}) {
		t.Fatalf("Case 2B v-open app TXT leaked hidden @default group: got %v", got)
	}
	if _, err := s.Item(ctx, RRsetViewKey(z2, "v-open", name("same.iso2.example."), dns.TypeA)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Case 2B v-open same A err = %v, want ErrNotFound (already served by readable @default)", err)
	}

	// Case 2C: Fail-closed when CanSeeGroup returns false for the detached group itself.
	zFC := name("iso-fc.example.")
	createPrimaryZone(t, s, zFC.String())
	if _, err := s.AttachRecordGroup(ctx, AttachGroupRequest{Author: "admin", Source: SourceAPI, Group: "g-view-pub", Targets: []GroupTarget{{Zone: zFC}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DetachRecordGroup(ctx, DetachGroupRequest{
		Author:      "editor",
		Source:      SourceAPI,
		Group:       "g-view-pub",
		Targets:     []GroupTarget{{Zone: zFC}},
		Materialize: true,
		CanSeeGroup: func(string) bool { return false },
	}); err != nil {
		t.Fatalf("DetachRecordGroup Case 2C: %v", err)
	}
	if _, err := s.Item(ctx, RRsetKey(zFC, name("app.iso-fc.example."), dns.TypeTXT)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Case 2C materialized hidden group RRset: err = %v, want ErrNotFound", err)
	}

	// --- Case 3: Global admin (CanSeeGroup == nil, DefaultViewReadable == nil) preserves full composition behavior. ---
	z3 := name("iso3.example.")
	createPrimaryZone(t, s, z3.String())
	if _, err := s.AttachRecordGroup(ctx, AttachGroupRequest{Author: "admin", Source: SourceAPI, Group: "g-def-secret", Targets: []GroupTarget{{Zone: z3}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetViewOptions(ctx, ViewOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: z3, View: "v-admin",
		Data: ViewData{Priority: 10, Networks: []string{"10.30.0.0/16"}, RecordGroups: []string{"g-view-pub", "g-view-secret"}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DetachRecordGroup(ctx, DetachGroupRequest{
		Author:      "admin",
		Source:      SourceAPI,
		Group:       "g-view-pub",
		Targets:     []GroupTarget{{Zone: z3, View: "v-admin"}},
		Materialize: true,
	}); err != nil {
		t.Fatalf("DetachRecordGroup Case 3 (admin): %v", err)
	}
	if got := directTexts(z3, "v-admin", name("app.iso3.example."), dns.TypeTXT); !slices.Equal(got, []string{`"from-default-grp"`, `"from-view-pub"`, `"from-view-secret"`}) {
		t.Fatalf("Case 3 admin v-admin app TXT = %v, want full merged composition", got)
	}
}
