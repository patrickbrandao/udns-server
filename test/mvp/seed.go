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
	mvpDefaultZones = 500
	mvpDefaultHosts = 97 // 1 SOA + 2 NS + 97 host records = 100 records/zone => 50,000 records
	mvpDefaultTTL   = 300
)

func mvpZoneName(i int) string {
	return fmt.Sprintf("z%03d.mvp.example.", i)
}

type seedOptions struct {
	dir       string
	numZones  int
	numHosts  int
	adminUser string
	adminPass string
	out       io.Writer
}

// seedScaleDatabase populates a fresh udns-server data directory with signed zones (NSEC3 DNSSEC)
// and an administrator account whose password is already permanent.
func seedScaleDatabase(ctx context.Context, opts seedOptions) error {
	start := time.Now()
	if opts.numZones <= 0 {
		opts.numZones = mvpDefaultZones
	}
	if opts.numHosts <= 0 {
		opts.numHosts = mvpDefaultHosts
	}
	if opts.adminUser == "" {
		opts.adminUser = "admin"
	}

	db, err := store.Open(ctx, opts.dir)
	if err != nil {
		return fmt.Errorf("open store %s: %w", opts.dir, err)
	}
	defer func() { _ = db.Close() }()

	if err := seedAdminAccount(ctx, db, opts.adminUser, opts.adminPass); err != nil {
		return err
	}

	for z := range opts.numZones {
		name := mvpZoneName(z)
		origin, err := dns.ParseName(name)
		if err != nil {
			return err
		}
		items, err := buildMVPZoneItems(origin, z, opts.numHosts)
		if err != nil {
			return fmt.Errorf("build zone %s: %w", name, err)
		}
		if err := commitItemsInChunks(ctx, db, items); err != nil {
			return fmt.Errorf("commit zone %s: %w", name, err)
		}
		if err := enableMVPZoneDNSSEC(ctx, db, origin); err != nil {
			return fmt.Errorf("enable DNSSEC %s: %w", name, err)
		}
	}

	_, _ = fmt.Fprintf(opts.out, "mvp: seeded %d signed zones (%d records) in %s\n",
		opts.numZones, opts.numZones*(opts.numHosts+3), time.Since(start).Round(time.Millisecond))
	return nil
}

func seedAdminAccount(ctx context.Context, db *store.Store, user, pass string) error {
	mgr := auth.New(db, auth.Options{SessionIdle: time.Hour, SessionMax: 24 * time.Hour})
	defer mgr.Close()

	tempPass := config.NewSecret("mvp-temp-seed-bootstrap-2026")
	permPass := config.NewSecret(pass)
	if _, err := mgr.CreateFirstAdministrator(ctx, user, tempPass); err != nil {
		return fmt.Errorf("create first admin: %w", err)
	}
	sess, err := mgr.Login(ctx, user, tempPass, loopbackAddr())
	if err != nil {
		return fmt.Errorf("bootstrap admin login: %w", err)
	}
	if _, err := mgr.ChangePassword(ctx, sess.Value, loopbackAddr(), tempPass, permPass); err != nil {
		return fmt.Errorf("set permanent admin password: %w", err)
	}
	return nil
}

func buildMVPZoneItems(origin dns.Name, zoneIdx, numHosts int) ([]store.EditItem, error) {
	items := make([]store.EditItem, 0, numHosts+3)
	items = append(items, store.EditItem{
		Key:   store.ZoneKey(origin),
		Value: store.Value{Data: []byte("{}")},
	})
	soa, err := dns.ParseRRset(origin, dns.TypeSOA, mvpDefaultTTL, []string{
		"ns1.mvp.example. hostmaster.mvp.example. 1 3600 600 86400 60",
	}, origin)
	if err != nil {
		return nil, err
	}
	items = append(items, store.EditItem{
		Key:   store.RRsetKey(origin, origin, dns.TypeSOA),
		Value: store.Value{RRset: &soa},
	})
	ns, err := dns.ParseRRset(origin, dns.TypeNS, mvpDefaultTTL, []string{
		"ns1.mvp.example.", "ns2.mvp.example.",
	}, origin)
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
		switch i % 4 {
		case 1:
			typ = dns.TypeAAAA
			val = fmt.Sprintf("2001:db8:%x::%x", zoneIdx+1, i+1)
		case 2:
			typ = dns.TypeTXT
			val = fmt.Sprintf(`"v=mvp zone=%d host=%d"`, zoneIdx, i)
		case 3:
			typ = dns.TypeMX
			val = fmt.Sprintf("10 mail%d.%s", i%4, originText)
		}
		set, err := dns.ParseRRset(owner, typ, mvpDefaultTTL, []string{val}, origin)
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

func commitItemsInChunks(ctx context.Context, db *store.Store, items []store.EditItem) error {
	for len(items) > 0 {
		n := min(len(items), store.MaxBatchItems)
		if _, err := db.Commit(ctx, store.Edit{
			Author: "mvp-seed",
			Source: store.SourceCLI,
			Items:  items[:n],
		}); err != nil {
			return err
		}
		items = items[n:]
	}
	return nil
}

func enableMVPZoneDNSSEC(ctx context.Context, db *store.Store, origin dns.Name) error {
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
		Author: "mvp-seed",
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
