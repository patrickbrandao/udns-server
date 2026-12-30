package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	seedModeMain  = "main"
	seedModeCap50 = "cap50"

	defaultBulkZones    = 500
	defaultHostsPerZone = 97 // 1 SOA + 2 NS + 97 hosts = 100 records/zone -> 50,000 records across 500 bulk zones
	seedDefaultTTL      = 300

	cap50ZoneCount  = 65
	cap50HostCount  = 65
	cap50GroupCount = 60

	zonePrimary    = "z000.example.com"
	zoneOverride   = "z001.example.com"
	zoneGroup3     = "z002.example.com"
	zoneSubHosted  = "api.z000.example.com"
	zoneReverse    = "100.51.198.in-addr.arpa"
	zoneTenantB    = "tenant-b.example.net"
	zoneRulesC     = "rules-c.example.org"
	zoneTenantAExt = "tenant-a-only.navtest"
	zoneDisabled   = "z499.example.org"

	groupStdSite     = "std-site-01"
	groupPrivateA    = "private-a-group"
	groupHiddenMerge = "hidden-merge-group"
	groupCap50       = "cap-grp"

	totalMainGroups = 30
	totalMainZones  = 505 // 500 bulk + 5 dedicated zones (subzone, reverse, tenantB, rulesC, tenantAExt)

	fwdGenRuleID = "fwd-gen-pair-id"
)

type seedOptions struct {
	dir          string
	mode         string
	bulkZones    int
	hostsPerZone int
	out          io.Writer
}

func bulkZoneName(i int) string {
	switch {
	case i < 300:
		return fmt.Sprintf("z%03d.example.com", i)
	case i < 400:
		return fmt.Sprintf("z%03d.example.net", i)
	default:
		return fmt.Sprintf("z%03d.example.org", i)
	}
}

func mustParseName(s string) dns.Name {
	if s[len(s)-1] != '.' {
		s += "."
	}
	n, err := dns.ParseName(s)
	if err != nil {
		panic(fmt.Sprintf("invalid DNS name %q: %v", s, err))
	}
	return n
}

func seedDatabase(ctx context.Context, opts seedOptions) error {
	start := time.Now()
	db, err := store.Open(ctx, opts.dir)
	if err != nil {
		return fmt.Errorf("open store %s: %w", opts.dir, err)
	}
	defer func() { _ = db.Close() }()

	switch opts.mode {
	case seedModeMain:
		nz := opts.bulkZones
		if nz <= 0 {
			nz = defaultBulkZones
		}
		nh := opts.hostsPerZone
		if nh <= 0 {
			nh = defaultHostsPerZone
		}
		totalZones, totalRecords, err := seedMainDataset(ctx, db, nz, nh)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(opts.out, "navigation: seeded main dataset (%d zones, %d records, %d groups) in %s\n",
			totalZones, totalRecords, totalMainGroups, time.Since(start).Round(time.Millisecond))
		return nil

	case seedModeCap50:
		if err := seedCap50Dataset(ctx, db, cap50ZoneCount, cap50HostCount, cap50GroupCount); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(opts.out, "navigation: seeded cap50 dataset (%d zones, %d rrsets on c00.cap.test, %d group rrsets) in %s\n",
			cap50ZoneCount, cap50HostCount+2, cap50GroupCount, time.Since(start).Round(time.Millisecond))
		return nil

	default:
		return fmt.Errorf("unknown seed mode %q (want %s or %s)", opts.mode, seedModeMain, seedModeCap50)
	}
}

func commitInChunks(ctx context.Context, db *store.Store, items []store.EditItem) error {
	for len(items) > 0 {
		n := min(len(items), store.MaxBatchItems)
		if _, err := db.Commit(ctx, store.Edit{
			Author: "nav-seed",
			Source: store.SourceCLI,
			Items:  items[:n],
		}); err != nil {
			return err
		}
		items = items[n:]
	}
	return nil
}

func buildZoneApexItems(origin dns.Name, disabled bool) ([]store.EditItem, error) {
	zd := store.ZoneData{Disabled: disabled}
	rawZone, err := json.Marshal(zd)
	if err != nil {
		return nil, err
	}
	soa, err := dns.ParseRRset(origin, dns.TypeSOA, seedDefaultTTL, []string{
		"ns1.nav.example. hostmaster.nav.example. 1 3600 600 86400 60",
	}, origin)
	if err != nil {
		return nil, err
	}
	ns, err := dns.ParseRRset(origin, dns.TypeNS, seedDefaultTTL, []string{
		"ns1.nav.example.", "ns2.nav.example.",
	}, origin)
	if err != nil {
		return nil, err
	}
	return []store.EditItem{
		{Key: store.ZoneKey(origin), Value: store.Value{Data: rawZone}},
		{Key: store.RRsetKey(origin, origin, dns.TypeSOA), Value: store.Value{RRset: &soa}},
		{Key: store.RRsetKey(origin, origin, dns.TypeNS), Value: store.Value{RRset: &ns}},
	}, nil
}

func rrsetItem(origin dns.Name, view, rel string, typ dns.Type, val string) (store.EditItem, error) {
	owner, err := dns.ParseRelativeName(rel, origin)
	if err != nil {
		return store.EditItem{}, err
	}
	set, err := dns.ParseRRset(owner, typ, seedDefaultTTL, []string{val}, origin)
	if err != nil {
		return store.EditItem{}, err
	}
	if view != "" {
		return store.EditItem{Key: store.RRsetViewKey(origin, view, owner, typ), Value: store.Value{RRset: &set}}, nil
	}
	return store.EditItem{Key: store.RRsetKey(origin, owner, typ), Value: store.Value{RRset: &set}}, nil
}

func seedMainDataset(ctx context.Context, db *store.Store, numBulk, numHosts int) (int, int, error) {
	totalZones := 0
	totalRecords := 0

	// 1. Seed 500 bulk primary zones across .com (300), .net (100), .org (100) in batched chunks
	// of 1000 items (10 zones per SQLite commit) -> 50,000+ records in ~2 seconds!
	var pending []store.EditItem
	flushPending := func() error {
		if len(pending) == 0 {
			return nil
		}
		err := commitInChunks(ctx, db, pending)
		pending = pending[:0]
		return err
	}

	for z := range numBulk {
		zName := bulkZoneName(z)
		origin := mustParseName(zName)
		disabled := zName == zoneDisabled
		apex, err := buildZoneApexItems(origin, disabled)
		if err != nil {
			return 0, 0, fmt.Errorf("apex %s: %w", zName, err)
		}
		pending = append(pending, apex...)
		totalZones++
		totalRecords += 3 // 1 SOA + 2 NS

		// Reserve 6 slots on z000.example.com for dedicated multi-label / search / override records.
		bulkHostCount := numHosts
		if z == 0 && bulkHostCount > 6 {
			bulkHostCount = numHosts - 6
		}
		for i := range bulkHostCount {
			rel := fmt.Sprintf("h%05d", i)
			typ := dns.TypeA
			val := fmt.Sprintf("192.0.%d.%d", (z+i/250)%250+1, (i%250)+1)
			switch i % 4 {
			case 1:
				typ = dns.TypeAAAA
				val = fmt.Sprintf("2001:db8:%x::%x", z+1, i+1)
			case 2:
				typ = dns.TypeTXT
				val = fmt.Sprintf(`"v=nav zone=%d host=%d"`, z, i)
			case 3:
				typ = dns.TypeMX
				val = fmt.Sprintf("10 mail%d.%s.", i%4, zName)
			}
			it, err := rrsetItem(origin, "", rel, typ, val)
			if err != nil {
				return 0, 0, err
			}
			pending = append(pending, it)
			totalRecords++
		}
		if len(pending) >= store.MaxBatchItems {
			if err := flushPending(); err != nil {
				return 0, 0, err
			}
		}
	}
	if err := flushPending(); err != nil {
		return 0, 0, err
	}

	// 2. Seed dedicated zones: hosted subzone, reverse zone, Tenant B zone, Zone C (record_rules),
	// and Tenant A exclusive TLD zone (.navtest).
	dedicated := []struct {
		name string
		recs []struct {
			rel string
			typ dns.Type
			val string
		}
	}{
		{
			name: zoneSubHosted,
			recs: []struct {
				rel string
				typ dns.Type
				val string
			}{
				{"edge", dns.TypeA, "192.0.2.210"},
			},
		},
		{
			name: zoneReverse,
			recs: []struct {
				rel string
				typ dns.Type
				val string
			}{
				{"42", dns.TypePTR, "host42." + zoneTenantB + "."},
			},
		},
		{
			name: zoneTenantB,
			recs: []struct {
				rel string
				typ dns.Type
				val string
			}{
				{"def-secret", dns.TypeA, "192.0.2.111"},
			},
		},
		{
			name: zoneRulesC,
			recs: []struct {
				rel string
				typ dns.Type
				val string
			}{
				{"ok.allowed", dns.TypeA, "192.0.2.81"},
				{"secret.denied", dns.TypeA, "192.0.2.82"},
				{"other", dns.TypeA, "192.0.2.83"},
			},
		},
		{
			name: zoneTenantAExt,
			recs: []struct {
				rel string
				typ dns.Type
				val string
			}{
				{"secret-a", dns.TypeA, "192.0.2.91"},
			},
		},
	}
	for _, dz := range dedicated {
		origin := mustParseName(dz.name)
		apex, err := buildZoneApexItems(origin, false)
		if err != nil {
			return 0, 0, err
		}
		items := append([]store.EditItem(nil), apex...)
		totalZones++
		totalRecords += 3
		for _, r := range dz.recs {
			it, err := rrsetItem(origin, "", r.rel, r.typ, r.val)
			if err != nil {
				return 0, 0, err
			}
			items = append(items, it)
			totalRecords++
		}
		if err := commitInChunks(ctx, db, items); err != nil {
			return 0, 0, fmt.Errorf("seed dedicated zone %s: %w", dz.name, err)
		}
	}

	// 3. Seed special records on z000.example.com (nested k8s tree, staging IP, MixedCase TXT,
	// explicit $GENERATE override dyn-5, disabled-host) and override on z001.example.com.
	z0 := mustParseName(zonePrimary)
	specialZ0 := []struct {
		rel string
		typ dns.Type
		val string
	}{
		{"app.prod.k8s", dns.TypeA, "192.0.2.200"},
		{"svc.prod.k8s", dns.TypeAAAA, "2001:db8:cafe::1"},
		{"web-01.staging", dns.TypeA, "198.51.100.42"},
		{"case-rec", dns.TypeTXT, `"MixedCaseValue"`},
		{"dyn-5", dns.TypeA, "192.0.2.254"},
	}
	var specItems []store.EditItem
	for _, r := range specialZ0 {
		it, err := rrsetItem(z0, "", r.rel, r.typ, r.val)
		if err != nil {
			return 0, 0, err
		}
		specItems = append(specItems, it)
		totalRecords++
	}
	// Explicit zone override of std-site-01's "cdn" record on z001.example.com.
	if numBulk >= 2 {
		z1 := mustParseName(zoneOverride)
		it, err := rrsetItem(z1, "", "cdn", dns.TypeA, "203.0.113.55")
		if err != nil {
			return 0, 0, err
		}
		specItems = append(specItems, it)
		totalRecords++
	}
	if err := commitInChunks(ctx, db, specItems); err != nil {
		return 0, 0, err
	}

	// Seed disabled-host on z000.example.com with Disabled=true metadata.
	disItem, err := rrsetItem(z0, "", "disabled-host", dns.TypeA, "192.0.2.250")
	if err != nil {
		return 0, 0, err
	}
	if _, err := db.CommitRRsets(ctx, "nav-seed", store.SourceCLI, false, []store.RRsetEdit{{
		EditItem: disItem,
		Meta:     &store.RRsetMetaPatch{SetDisabled: true, Disabled: true},
	}}, nil, nil); err != nil {
		return 0, 0, fmt.Errorf("seed disabled-host: %w", err)
	}
	totalRecords++

	// 4. Seed named views ("internal", "eu") on z000.example.com and tenant-b.example.net.
	for _, vz := range []struct {
		zone  string
		views []struct {
			name, cidr, owner, ip string
			prio                  int
		}
	}{
		{
			zone: zonePrimary,
			views: []struct {
				name, cidr, owner, ip string
				prio                  int
			}{
				{"internal", "10.0.0.0/8", "int-only", "10.10.0.1", 10},
				{"eu", "198.51.100.0/24", "eu-only", "198.51.100.201", 20},
			},
		},
		{
			zone: zoneTenantB,
			views: []struct {
				name, cidr, owner, ip string
				prio                  int
			}{
				{"internal", "10.0.0.0/8", "tb-int", "10.20.0.10", 10},
				{"eu", "198.51.100.0/24", "tb-eu-hidden", "198.51.100.222", 20},
			},
		},
	} {
		zn := mustParseName(vz.zone)
		var vItems []store.EditItem
		for _, v := range vz.views {
			vd, err := store.EncodeViewData(store.ViewData{Priority: v.prio, Networks: []string{v.cidr}})
			if err != nil {
				return 0, 0, err
			}
			vItems = append(vItems, store.EditItem{
				Key:   store.ZoneViewKey(zn, v.name),
				Value: store.Value{Data: vd},
			})
		}
		if err := commitInChunks(ctx, db, vItems); err != nil {
			return 0, 0, err
		}
		var vrItems []store.EditItem
		for _, v := range vz.views {
			it, err := rrsetItem(zn, v.name, v.owner, dns.TypeA, v.ip)
			if err != nil {
				return 0, 0, err
			}
			vrItems = append(vrItems, it)
			totalRecords++
		}
		if err := commitInChunks(ctx, db, vrItems); err != nil {
			return 0, 0, err
		}
	}

	// 5. Seed Record Groups (30 total: std-site-01, private-a-group, hidden-merge-group, grp-00..grp-26).
	if err := seedMainRecordGroups(ctx, db, numBulk); err != nil {
		return 0, 0, err
	}

	// 6. Seed $GENERATE rules on z000.example.com (@default range + CIDR linked_pair + internal view).
	meta := store.GenerateWriteMeta{Author: "nav-seed", Source: store.SourceCLI}
	if _, _, err := db.CreateGenerateRule(ctx, z0, "", store.GenerateRule{
		Mode:  dns.GenerateModeRange,
		Start: 1, Stop: 20, Step: 1,
		LHS: "dyn-$", TTL: 300, Type: "A", RHS: "192.0.2.$",
	}, meta); err != nil {
		return 0, 0, fmt.Errorf("create range generate rule: %w", err)
	}
	if _, _, err := db.CreateGenerateRule(ctx, z0, "", store.GenerateRule{
		ID:         fwdGenRuleID,
		Mode:       dns.GenerateModeCIDR,
		CIDR:       "198.51.100.128/29",
		TTL:        300,
		Type:       "A",
		Template:   "pool-{ip}",
		LinkedPair: true,
		LinkedZone: zoneReverse + ".",
	}, meta); err != nil {
		return 0, 0, fmt.Errorf("create linked_pair CIDR generate rule: %w", err)
	}
	if _, _, err := db.CreateGenerateRule(ctx, z0, "internal", store.GenerateRule{
		Mode:  dns.GenerateModeRange,
		Start: 1, Stop: 5, Step: 1,
		LHS: "intgen-$", TTL: 300, Type: "A", RHS: "10.10.1.$",
	}, meta); err != nil {
		return 0, 0, fmt.Errorf("create view generate rule: %w", err)
	}

	return totalZones, totalRecords, nil
}

func seedMainRecordGroups(ctx context.Context, db *store.Store, numBulk int) error {
	// std-site-01: 34 RRsets (cdn, mail, grp-disabled, shared-txt[merge], g00..g29).
	if _, err := db.CreateRecordGroup(ctx, store.CreateRecordGroupRequest{
		Author: "nav-seed", Source: store.SourceCLI, Name: groupStdSite, Description: "Standard site records",
	}); err != nil {
		return err
	}
	stdEdits := []store.GroupRRsetEdit{
		{Owner: "cdn", Type: dns.TypeA, TTL: 300, Records: []string{"203.0.113.10"}},
		{Owner: "mail", Type: dns.TypeMX, TTL: 300, Records: []string{"10 mail.nav.example."}},
		{
			Owner: "grp-disabled", Type: dns.TypeA, TTL: 300, Records: []string{"203.0.113.99"},
			Meta: &store.GroupRRsetMetaPatch{SetDisabled: true, Disabled: true},
		},
		{
			Owner: "shared-txt", Type: dns.TypeTXT, TTL: 300, Records: []string{`"from-std-site-01"`},
			Meta: &store.GroupRRsetMetaPatch{SetMerge: true, Merge: true},
		},
	}
	for i := range 30 {
		stdEdits = append(stdEdits, store.GroupRRsetEdit{
			Owner:   fmt.Sprintf("g%02d", i),
			Type:    dns.TypeA,
			TTL:     300,
			Records: []string{fmt.Sprintf("203.0.113.%d", 100+i)},
		})
	}
	if _, err := db.CommitGroupRRsets(ctx, store.GroupBatchRequest{
		Author: "nav-seed", Source: store.SourceCLI, Group: groupStdSite, Edits: stdEdits,
	}); err != nil {
		return err
	}
	stdTargets := []store.GroupTarget{
		{Zone: mustParseName(zonePrimary)},
		{Zone: mustParseName(zoneTenantB), View: "internal"},
	}
	if numBulk >= 2 {
		stdTargets = append(stdTargets, store.GroupTarget{Zone: mustParseName(zoneOverride)})
	}
	if numBulk >= 3 {
		stdTargets = append(stdTargets, store.GroupTarget{Zone: mustParseName(zoneGroup3)})
	}
	if _, err := db.AttachRecordGroup(ctx, store.AttachGroupRequest{
		Author: "nav-seed", Source: store.SourceCLI, Group: groupStdSite, Targets: stdTargets,
	}); err != nil {
		return err
	}

	// private-a-group: Tenant A exclusive group (NEVER visible to Tenant B).
	if _, err := db.CreateRecordGroup(ctx, store.CreateRecordGroupRequest{
		Author: "nav-seed", Source: store.SourceCLI, Name: groupPrivateA, Description: "Tenant A private group",
	}); err != nil {
		return err
	}
	if _, err := db.CommitGroupRRsets(ctx, store.GroupBatchRequest{
		Author: "nav-seed", Source: store.SourceCLI, Group: groupPrivateA,
		Edits: []store.GroupRRsetEdit{
			{Owner: "secret-grp-rec", Type: dns.TypeA, TTL: 300, Records: []string{"203.0.113.200"}},
		},
	}); err != nil {
		return err
	}
	if _, err := db.AttachRecordGroup(ctx, store.AttachGroupRequest{
		Author: "nav-seed", Source: store.SourceCLI, Group: groupPrivateA,
		Targets: []store.GroupTarget{
			{Zone: mustParseName(zonePrimary)},
			{Zone: mustParseName(zoneTenantAExt)},
		},
	}); err != nil {
		return err
	}

	// hidden-merge-group: attached to (tenant-b.example.net, internal) alongside std-site-01 to prove
	// D-0067 merged_from redaction (Tenant B sees std-site-01 in merged_from, NEVER hidden-merge-group).
	if _, err := db.CreateRecordGroup(ctx, store.CreateRecordGroupRequest{
		Author: "nav-seed", Source: store.SourceCLI, Name: groupHiddenMerge, Description: "Hidden merge group for D-0067",
	}); err != nil {
		return err
	}
	if _, err := db.CommitGroupRRsets(ctx, store.GroupBatchRequest{
		Author: "nav-seed", Source: store.SourceCLI, Group: groupHiddenMerge,
		Edits: []store.GroupRRsetEdit{
			{
				Owner: "shared-txt", Type: dns.TypeTXT, TTL: 300, Records: []string{`"from-hidden-merge"`},
				Meta: &store.GroupRRsetMetaPatch{SetMerge: true, Merge: true},
			},
		},
	}); err != nil {
		return err
	}
	if _, err := db.AttachRecordGroup(ctx, store.AttachGroupRequest{
		Author: "nav-seed", Source: store.SourceCLI, Group: groupHiddenMerge,
		Targets: []store.GroupTarget{{Zone: mustParseName(zoneTenantB), View: "internal"}},
	}); err != nil {
		return err
	}

	// Additional 27 lightweight groups so GET /api/v1/record-groups has 30 groups total (2 pages at per_page=25).
	for i := range totalMainGroups - 3 {
		if _, err := db.CreateRecordGroup(ctx, store.CreateRecordGroupRequest{
			Author: "nav-seed", Source: store.SourceCLI, Name: fmt.Sprintf("grp-%02d", i), Description: "Pagination test group",
		}); err != nil {
			return err
		}
	}
	return nil
}

func seedCap50Dataset(ctx context.Context, db *store.Store, nZones, nHosts, nGroupRecs int) error {
	var pending []store.EditItem
	for i := range nZones {
		zName := fmt.Sprintf("c%02d.cap.test", i)
		origin := mustParseName(zName)
		apex, err := buildZoneApexItems(origin, false)
		if err != nil {
			return err
		}
		pending = append(pending, apex...)
		if i == 0 {
			for h := range nHosts {
				it, err := rrsetItem(origin, "", fmt.Sprintf("r%02d", h), dns.TypeA, fmt.Sprintf("192.0.2.%d", (h%250)+1))
				if err != nil {
					return err
				}
				pending = append(pending, it)
			}
		}
	}
	if err := commitInChunks(ctx, db, pending); err != nil {
		return err
	}
	if _, err := db.CreateRecordGroup(ctx, store.CreateRecordGroupRequest{
		Author: "nav-seed", Source: store.SourceCLI, Name: groupCap50, Description: "Cap50 pagination group",
	}); err != nil {
		return err
	}
	edits := make([]store.GroupRRsetEdit, 0, nGroupRecs)
	for i := range nGroupRecs {
		edits = append(edits, store.GroupRRsetEdit{
			Owner:   fmt.Sprintf("gr%02d", i),
			Type:    dns.TypeA,
			TTL:     300,
			Records: []string{fmt.Sprintf("198.51.100.%d", (i%250)+1)},
		})
	}
	_, err := db.CommitGroupRRsets(ctx, store.GroupBatchRequest{
		Author: "nav-seed", Source: store.SourceCLI, Group: groupCap50, Edits: edits,
	})
	return err
}
