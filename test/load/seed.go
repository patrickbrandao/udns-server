package main

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	modeZones500 = "zones500"
	modeZone49k  = "zone49k"

	zones500Count  = 500
	zones500Hosts  = 97 // 1 SOA + 2 NS records + 97 host records = 100 records per zone -> 50,000 records total
	zone49kSets    = 49_000
	zone49kHosts   = zone49kSets - 2 // SOA + NS + 48,998 A sets = 49,000 sets
	loginUserCount = 8
	seedDefaultTTL = 300
)

func zone500Name(i int) string {
	return fmt.Sprintf("z%03d.load.example.", i)
}

const zone49kName = "big.load.example."

// seedOptions configures offline database seeding for load tests.
type seedOptions struct {
	dir       string
	mode      string
	adminPass string
	loginPass string
	// Override counts for fast unit tests; zero uses production scale defaults.
	numZones int
	numHosts int
	logins   int
	out      io.Writer
}

// seedDatabase populates a fresh udns-server data directory with signed zones (DNSSEC NSEC3)
// and accounts with permanent passwords.
func seedDatabase(ctx context.Context, opts seedOptions) error {
	start := time.Now()
	db, err := store.Open(ctx, opts.dir)
	if err != nil {
		return fmt.Errorf("open store %s: %w", opts.dir, err)
	}
	defer func() { _ = db.Close() }()

	if err := seedAccounts(ctx, db, opts); err != nil {
		return err
	}

	switch opts.mode {
	case modeZones500:
		nz := opts.numZones
		if nz <= 0 {
			nz = zones500Count
		}
		nh := opts.numHosts
		if nh <= 0 {
			nh = zones500Hosts
		}
		if err := seedManyZones(ctx, db, nz, nh); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(opts.out, "load: seeded %s (%d signed zones, %d records) in %s\n",
			opts.mode, nz, nz*(nh+3), time.Since(start).Round(time.Millisecond))
	case modeZone49k:
		nh := opts.numHosts
		if nh <= 0 {
			nh = zone49kHosts
		}
		if err := seedSingleLargeZone(ctx, db, zone49kName, nh); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(opts.out, "load: seeded %s (1 signed zone, %d sets) in %s\n",
			opts.mode, nh+2, time.Since(start).Round(time.Millisecond))
	default:
		return fmt.Errorf("unknown seed mode %q (want %s or %s)", opts.mode, modeZones500, modeZone49k)
	}
	return nil
}

func seedAccounts(ctx context.Context, db *store.Store, opts seedOptions) error {
	mgr := auth.New(db, auth.Options{SessionIdle: time.Hour, SessionMax: 24 * time.Hour})
	defer mgr.Close()

	tempAdminPass := config.NewSecret("temp-seed-bootstrap-pass-2026")
	permAdminPass := config.NewSecret(opts.adminPass)
	if _, err := mgr.CreateFirstAdministrator(ctx, "admin", tempAdminPass); err != nil {
		return fmt.Errorf("create first admin: %w", err)
	}
	sess, err := mgr.Login(ctx, "admin", tempAdminPass, loopbackAddr())
	if err != nil {
		return fmt.Errorf("admin bootstrap login: %w", err)
	}
	caller, err := mgr.Session(ctx, sess.Value)
	if err != nil {
		return fmt.Errorf("admin session: %w", err)
	}
	if _, err := mgr.ChangePassword(ctx, sess.Value, loopbackAddr(), tempAdminPass, permAdminPass); err != nil {
		return fmt.Errorf("set permanent admin password: %w", err)
	}

	nLogins := opts.logins
	if nLogins <= 0 {
		nLogins = loginUserCount
	}
	loginSecret := config.NewSecret(opts.loginPass)
	for i := range nLogins {
		u := fmt.Sprintf("loaduser%d", i)
		if _, err := mgr.CreateAccount(ctx, caller, auth.NewAccount{
			Name:     u,
			Email:    u + "@load.example",
			Password: loginSecret,
		}); err != nil {
			return fmt.Errorf("create %s: %w", u, err)
		}
	}
	return nil
}

func seedManyZones(ctx context.Context, db *store.Store, numZones, numHosts int) error {
	for z := range numZones {
		name := zone500Name(z)
		origin, err := dns.ParseName(name)
		if err != nil {
			return err
		}
		items, err := buildZoneItems(origin, z, numHosts, true)
		if err != nil {
			return fmt.Errorf("build zone %s: %w", name, err)
		}
		if err := commitInChunks(ctx, db, items); err != nil {
			return fmt.Errorf("commit zone %s: %w", name, err)
		}
		if err := enableZoneDNSSEC(ctx, db, origin); err != nil {
			return fmt.Errorf("enable DNSSEC %s: %w", name, err)
		}
	}
	return nil
}

func seedSingleLargeZone(ctx context.Context, db *store.Store, name string, numHosts int) error {
	origin, err := dns.ParseName(name)
	if err != nil {
		return err
	}
	items, err := buildZoneItems(origin, 0, numHosts, false)
	if err != nil {
		return fmt.Errorf("build zone %s: %w", name, err)
	}
	if err := commitInChunks(ctx, db, items); err != nil {
		return fmt.Errorf("commit zone %s: %w", name, err)
	}
	return enableZoneDNSSEC(ctx, db, origin)
}

func buildZoneItems(origin dns.Name, zoneIdx, numHosts int, mixedTypes bool) ([]store.EditItem, error) {
	items := make([]store.EditItem, 0, numHosts+3)
	items = append(items, store.EditItem{
		Key:   store.ZoneKey(origin),
		Value: store.Value{Data: []byte("{}")},
	})
	soa, err := dns.ParseRRset(origin, dns.TypeSOA, seedDefaultTTL, []string{
		"ns1.load.example. hostmaster.load.example. 1 3600 600 86400 60",
	}, origin)
	if err != nil {
		return nil, err
	}
	items = append(items, store.EditItem{
		Key:   store.RRsetKey(origin, origin, dns.TypeSOA),
		Value: store.Value{RRset: &soa},
	})
	nsRecords := []string{"ns1.load.example.", "ns2.load.example."}
	if !mixedTypes {
		nsRecords = []string{"ns1.load.example."}
	}
	ns, err := dns.ParseRRset(origin, dns.TypeNS, seedDefaultTTL, nsRecords, origin)
	if err != nil {
		return nil, err
	}
	items = append(items, store.EditItem{
		Key:   store.RRsetKey(origin, origin, dns.TypeNS),
		Value: store.Value{RRset: &ns},
	})

	originText := origin.String()
	for i := range numHosts {
		owner, err := dns.ParseName(fmt.Sprintf("h%05d.%s", i, originText))
		if err != nil {
			return nil, err
		}
		typ := dns.TypeA
		val := fmt.Sprintf("192.0.%d.%d", (zoneIdx+i/250)%250+1, (i%250)+1)
		if mixedTypes {
			switch i % 4 {
			case 1:
				typ = dns.TypeAAAA
				val = fmt.Sprintf("2001:db8:%x::%x", zoneIdx+1, i+1)
			case 2:
				typ = dns.TypeTXT
				val = fmt.Sprintf(`"v=load zone=%d host=%d"`, zoneIdx, i)
			case 3:
				typ = dns.TypeMX
				val = fmt.Sprintf("10 mail%d.%s", i%4, originText)
			}
		}
		set, err := dns.ParseRRset(owner, typ, seedDefaultTTL, []string{val}, origin)
		if err != nil {
			return nil, err
		}
		items = append(items, store.EditItem{
			Key:   store.RRsetKey(origin, owner, typ),
			Value: store.Value{RRset: &set},
		})
	}
	return items, nil
}

func commitInChunks(ctx context.Context, db *store.Store, items []store.EditItem) error {
	for len(items) > 0 {
		n := min(len(items), store.MaxBatchItems)
		if _, err := db.Commit(ctx, store.Edit{
			Author: "load-seed",
			Source: store.SourceCLI,
			Items:  items[:n],
		}); err != nil {
			return err
		}
		items = items[n:]
	}
	return nil
}

func enableZoneDNSSEC(ctx context.Context, db *store.Store, origin dns.Name) error {
	key := store.ZoneKey(origin)
	st, err := db.DNSSEC(key)
	if err != nil {
		return err
	}
	made, err := dnssec.GenerateKey()
	if err != nil {
		return err
	}
	_, err = db.ChangeDNSSEC(ctx, store.DNSSECChange{
		Author: "load-seed",
		Source: store.SourceCLI,
		Zone:   key,
		Base:   st.Version,
		Action: store.EnableDNSSEC,
		Denial: store.DenialNSEC3,
		NewKey: store.NewDNSSECKey{
			Algorithm: dnssec.Algorithm,
			PublicKey: made.Public().AppendData(nil),
			Private:   made.Secret(),
		},
	})
	return err
}
