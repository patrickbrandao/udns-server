package store

import (
	"context"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// RRsetMetaKey returns the canonical map key used in ZoneData.RRsetMeta ("<owner>/<TYPE>").
func RRsetMetaKey(name dns.Name, typ dns.Type) string {
	return name.Lower().String() + "/" + typ.String()
}

// PurgeExpiredRRsets scans all zones for RRsets whose RRsetMeta.ExpiresAt is at or before now,
// and removes them via a normal synchronized Commit batch (recording them in history so they
// remain restorable, per D-0057 and specs/004). Returns the number of expired RRsets removed.
func (s *Store) PurgeExpiredRRsets(ctx context.Context, now time.Time) (int, error) {
	removed := 0
	for _, zi := range s.ZoneInfos() {
		zoneItem, err := s.Item(ctx, ZoneKey(zi.Zone))
		if err != nil || zoneItem.Value.IsZero() {
			continue
		}
		zd := ParseZoneData(zoneItem.Value.Data)
		if len(zd.RRsetMeta) == 0 {
			continue
		}
		var expiredKeys []string
		for k, meta := range zd.RRsetMeta {
			if meta.ExpiresAt != nil && !now.Before(*meta.ExpiresAt) {
				expiredKeys = append(expiredKeys, k)
			}
		}
		if len(expiredKeys) == 0 {
			continue
		}
		var edits []EditItem
		for _, mk := range expiredKeys {
			ownerStr, typStr, ok := strings.Cut(mk, "/")
			if !ok {
				delete(zd.RRsetMeta, mk)
				continue
			}
			owner, err1 := dns.ParseName(ownerStr)
			typ, err2 := dns.ParseType(typStr)
			delete(zd.RRsetMeta, mk)
			if err1 != nil || err2 != nil {
				continue
			}
			rrKey := RRsetKey(zi.Zone, owner, typ)
			rrItem, err := s.Item(ctx, rrKey)
			if err == nil && !rrItem.Value.IsZero() {
				edits = append(edits, EditItem{Key: rrKey, Base: rrItem.Version})
				removed++
			}
		}
		edits = append(edits, EditItem{
			Key:   ZoneKey(zi.Zone),
			Base:  zoneItem.Version,
			Value: Value{Data: EncodeZoneData(zd)},
		})
		if _, err := s.Commit(ctx, Edit{
			Author: "expiry",
			Source: SourceCLI,
			Items:  edits,
		}); err != nil {
			return removed, err
		}
	}
	return removed, nil
}
