package main

import (
	"context"
	"database/sql"
	"encoding/binary"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/patrickbrandao/udns-server/internal/store"
)

// The product answers from a part of what it keeps. The rest, such as the changes in reserve and the
// version of the last deletion of a zone, only shows later, when some batch needs it: so the tables
// are compared with the model too, row by row.

// table is a table with items, as the migrations of internal/store make it.
type table struct {
	name    string
	key     string // the columns for key: kind, zone, name, type, account and id
	many    bool   // it has many rows of one item, each with a version
	columns []string
}

var tables = []table{
	{"item", "kind, zone, x'', 0, account, id", false,
		[]string{"version", "value", "private_missing", "private IS NOT NULL", "zone_created", "account_created", "floor", "created", "newest"}},
	{"rrset", "'rrset', zone, name, type, '', ''", false, []string{"version", "value", "zone_created", "active"}},
	{"group_rrset", "'group-rrset', x'', name, type, '', id", false, []string{"version", "value", "group_created", "active"}},
	{"reserve", "kind, zone, name, type, account, id", true,
		[]string{"value", "private_missing", "private IS NOT NULL", "zone_created", "account_created", "group_created"}},
	{"dropped_rrset", "'rrset', zone, name, type, '', ''", true, []string{"value", "zone_created", "dropped"}},
	{"dropped_group_rrset", "'group-rrset', x'', name, type, '', id", true, []string{"value", "group_created", "dropped"}},
}

// marks reads the changes of the history with the mark of checkDisplaced.
var marks = table{"change", "kind, zone, name, type, account, id", true, []string{"displaced"}}

// rowID says which row of a table it is. The version is empty when an item has only one row.
type rowID struct {
	table   string
	key     key
	version string
}

func (r rowID) String() string {
	if r.version == "" {
		return r.key.String()
	}
	return r.key.String() + " with version " + r.version
}

// rows returns every row that the tables have to have, with the text of each column.
func (m *model) rows() map[rowID][]string {
	out := maps.Clone(m.dropped)
	flag := func(b bool) string {
		if b {
			return "1"
		}
		return "0"
	}
	itemParts := func(k key, f *fact) []string {
		zoneCreated := f.Created.Zone
		if k.Kind == store.KindRecordGroup {
			// KindRecordGroup has no zone lineage; its own group_created lineage is stored in item.zone_created.
			zoneCreated = f.Created.Group
		}
		return []string{f.Value.stored(), flag(f.missing), flag(f.Value.Private != nil && !f.missing), zoneCreated.String(), f.Created.Account.String()}
	}
	reserveParts := func(f *fact) []string {
		return []string{f.Value.stored(), flag(f.missing), flag(f.Value.Private != nil && !f.missing), f.Created.Zone.String(), f.Created.Account.String(), f.Created.Group.String()}
	}
	items := map[key]bool{}
	for k := range m.facts {
		f := m.current(k)
		switch k.Kind {
		case store.KindRRset:
			out[rowID{"rrset", k, ""}] = []string{f.version.String(), f.Value.stored(), f.Created.Zone.String(), flag(m.active(k))}
		case store.KindGroupRRset:
			out[rowID{"group_rrset", k, ""}] = []string{f.version.String(), f.Value.stored(), f.Created.Group.String(), flag(m.active(k))}
		default:
			items[k] = true
		}
		for _, f := range m.reserve(k) {
			out[rowID{"reserve", k, f.version.String()}] = reserveParts(&f)
		}
	}
	// A zone, an account, or a record group has a row as soon as something is known of it.
	for k := range m.floor {
		items[k] = true
	}
	for zone := range m.newest {
		items[key{Kind: store.KindZone, Zone: zone}] = true
	}
	for grp := range m.newestGroup {
		items[key{Kind: store.KindRecordGroup, ID: grp}] = true
	}
	for k := range items {
		f := m.current(k)
		if f == nil {
			f = &fact{change: &change{}}
		}
		row := append([]string{f.version.String()}, itemParts(k, f)...)
		newest := store.Version{}
		switch k.Kind {
		case store.KindZone:
			newest = m.newest[k.Zone]
		case store.KindRecordGroup:
			newest = m.newestGroup[k.ID]
		}
		out[rowID{"item", k, ""}] = append(row, m.floor[k].String(), m.created[k].String(), newest.String())
	}
	return out
}

// stored returns a value as a column has it: JSON, or the TTL and each record after its length.
func (v *value) stored() string {
	if v.Data == nil {
		return v.Object
	}
	out := binary.BigEndian.AppendUint32(nil, v.TTL)
	for _, d := range v.Data {
		out = binary.BigEndian.AppendUint16(out, uint16(len(d))) //nolint:gosec // G115: the script makes short ones
		out = append(out, d...)
	}
	return string(out)
}

// compareTables compares the tables with the model, in both directions.
func compareTables(ctx context.Context, db *sql.DB, m *model) error {
	want := m.rows()
	var wrong []string
	for _, t := range tables {
		got, err := t.read(ctx, db)
		if err != nil {
			return fmt.Errorf("read the table %s: %w", t.name, err)
		}
		for id, columns := range got {
			expected, ok := want[id]
			if !ok {
				wrong = append(wrong, fmt.Sprintf("the table %s has %s, which should not be there", t.name, id))
			}
			for i := range expected {
				if columns[i] != expected[i] {
					wrong = append(wrong, fmt.Sprintf("the table %s has another %s for %s: %s, not %s",
						t.name, t.columns[i], id, shown(columns[i]), shown(expected[i])))
					break
				}
			}
		}
		for id := range want {
			if _, ok := got[id]; !ok && id.table == t.name {
				wrong = append(wrong, fmt.Sprintf("the table %s does not have %s", t.name, id))
			}
		}
	}
	if len(wrong) == 0 {
		return nil
	}
	slices.Sort(wrong)
	return fmt.Errorf("%s (differences in the tables: %d)", wrong[0], len(wrong))
}

// shown writes the text of a column for a message.
func shown(text string) string {
	if strings.IndexFunc(text, func(r rune) bool { return r < ' ' || r > '~' }) >= 0 {
		text = fmt.Sprintf("%x", text)
	}
	return short(text)
}

func (t *table) read(ctx context.Context, db *sql.DB) (map[rowID][]string, error) {
	version := "x''"
	if t.many {
		version = "version"
	}
	// The names are constants of this file.
	rows, err := db.QueryContext(ctx, "SELECT "+t.key+", "+version+", "+strings.Join(t.columns, ", ")+" FROM "+t.name) //nolint:gosec // G202: see above
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[rowID][]string{}
	for rows.Next() {
		id := rowID{table: t.name}
		var zone, name, version []byte
		columns := make([]sql.RawBytes, len(t.columns))
		dest := []any{&id.key.Kind, &zone, &name, &id.key.Type, &id.key.Account, &id.key.ID, &version}
		for i := range columns {
			dest = append(dest, &columns[i])
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		id.key.Zone, id.key.Name, id.version = nameOf(zone), nameOf(name), fmt.Sprintf("%x", version)
		texts := make([]string, len(columns))
		for i, name := range t.columns {
			switch name {
			case "value", "private_missing", "private IS NOT NULL", "active", "displaced":
				texts[i] = string(columns[i])
			default: // a version
				texts[i] = fmt.Sprintf("%x", []byte(columns[i]))
			}
		}
		out[id] = texts
	}
	return out, rows.Err()
}

// nameOf reads a name as the tables have it: its labels from the last to the first, each ended by a
// zero byte.
func nameOf(b []byte) string {
	labels := strings.Split(string(b), "\x00")
	slices.Reverse(labels)
	return strings.Join(labels[1:], ".") + strings.Repeat(".", min(1, len(b)))
}

func compareDisplaced(ctx context.Context, db *sql.DB, m *model) error {
	rows, err := marks.read(ctx, db)
	if err != nil {
		return fmt.Errorf("read the table change: %w", err)
	}
	maps.DeleteFunc(rows, func(_ rowID, columns []string) bool { return columns[0] == "0" })
	marked := map[rowID]bool{}
	for id := range rows {
		marked[id] = true
	}
	return m.checkDisplaced(marked)
}

// compareOrigins compares what counts as received from each server: the summary, and the number of the
// last batch.
func compareOrigins(ctx context.Context, db *sql.DB, m *model) error {
	rows, err := db.QueryContext(ctx, "SELECT server, have, highest FROM origin")
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	found := 0
	for rows.Next() {
		var origin store.ServerID
		var have, highest uint64
		if err := rows.Scan(&origin, &have, &highest); err != nil {
			return err
		}
		found++
		if h, l := m.summary(origin); h != have || l != highest {
			return fmt.Errorf("of server %s, the batches up to %d count as received and the last one is %d, not %d and %d", origin, have, highest, h, l)
		}
	}
	if err := rows.Err(); err != nil || found == len(m.received) {
		return err
	}
	return fmt.Errorf("there are batches of %d servers, not of %d", found, len(m.received))
}

// compareMissing compares, through the store, the private parts in reserve and the batches that this
// server would ask the other ones for again.
func compareMissing(ctx context.Context, s *store.Store, m *model) error {
	const limit = 1000
	got, err := s.MissingPrivate(ctx, store.Version{}, limit)
	if err != nil {
		return err
	}
	if want := m.waiting(); !slices.Equal(got, want) {
		return fmt.Errorf("the batches with a private part still to come are %v, not %v", got, want)
	}
	for _, k := range slices.SortedFunc(maps.Keys(m.facts), compareKeys) { // the same one first each time
		for _, f := range m.reserve(k) {
			if f.Value.Private == nil || f.missing {
				continue
			}
			b, err := s.BatchWithPrivate(ctx, f.version)
			if err != nil {
				return fmt.Errorf("%s, in reserve: %w", k, err)
			}
			if i := slices.IndexFunc(b.Changes, func(c store.Change) bool { return keyOf(c.Key) == k }); i < 0 ||
				string(b.Changes[i].Private.Reveal()) != string(f.Value.Private) {
				return fmt.Errorf("%s, with version %s, in reserve, has another private part", k, f.version)
			}
		}
	}
	return nil
}
