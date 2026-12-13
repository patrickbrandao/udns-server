package main

import (
	"embed"
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// The zones that every server has: zones/<name>.zone, in the format of RFC 1035, section 5, with
// one record for each line. The other servers read the files themselves.
//
//go:embed zones
var zoneFiles embed.FS

const zoneSuffix = ".zone"

// pendingZone is a zone that the other servers have in their configuration without a file, and
// what our server gets when it does not have its first whole copy yet.
const pendingZone = "pending.test."

// zoneLine is a record of a zone file.
type zoneLine struct {
	owner, typ, data string
	ttl              uint32
}

// readZoneFile returns the records of a zone file, as text.
func readZoneFile(text string) ([]zoneLine, error) {
	var lines []zoneLine
	number := 0
	for line := range strings.Lines(text) {
		number++
		line = strings.TrimSpace(line)
		if line == "" || line[0] == ';' {
			continue
		}
		f := strings.SplitN(line, " ", 4)
		if len(f) < 4 {
			return nil, fmt.Errorf("line %d: an owner, a TTL, a type and data are needed", number)
		}
		ttl, err := strconv.ParseUint(f[1], 10, 32)
		if err != nil {
			return nil, fmt.Errorf("line %d: TTL: %w", number, err)
		}
		lines = append(lines, zoneLine{owner: f[0], typ: f[2], data: f[3], ttl: uint32(ttl)})
	}
	return lines, nil
}

// zone is a zone of the comparison.
type zone struct {
	name  string // with a dot at the end
	lines []zoneLine
}

// absolute returns the whole name of an owner of the zone.
func (z *zone) absolute(owner string) string {
	switch {
	case owner == "@":
		return z.name
	case strings.HasSuffix(owner, "."):
		return owner
	default:
		return owner + "." + z.name
	}
}

// readZones reads the embedded zone files.
func readZones() ([]zone, error) {
	entries, err := zoneFiles.ReadDir("zones")
	if err != nil {
		return nil, err
	}
	var zones []zone
	for _, e := range entries {
		text, err := zoneFiles.ReadFile(path.Join("zones", e.Name()))
		if err != nil {
			return nil, err
		}
		name, ok := strings.CutSuffix(e.Name(), zoneSuffix)
		if !ok {
			return nil, fmt.Errorf("zones/%s: not the name of a zone file", e.Name())
		}
		lines, err := readZoneFile(string(text))
		if err != nil {
			return nil, fmt.Errorf("zones/%s: %w", e.Name(), err)
		}
		zones = append(zones, zone{name: name + ".", lines: lines})
	}
	return zones, nil
}

// build makes the zone as the product does.
func (z *zone) build() (*dns.Zone, error) {
	origin, err := dns.ParseName(z.name)
	if err != nil {
		return nil, err
	}
	type key struct{ owner, typ string }
	type set struct {
		ttl   uint32
		texts []string
	}
	sets := make(map[key]*set)
	var order []key
	for _, l := range z.lines {
		k := key{l.owner, l.typ}
		s := sets[k]
		if s == nil {
			s = &set{ttl: l.ttl}
			sets[k] = s
			order = append(order, k)
		}
		if s.ttl != l.ttl {
			return nil, fmt.Errorf("%s %s: more than one TTL in a set", l.owner, l.typ)
		}
		s.texts = append(s.texts, l.data)
	}
	rrsets := make([]dns.RRset, 0, len(order))
	for _, k := range order {
		owner, err := dns.ParseRelativeName(k.owner, origin)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", k.owner, err)
		}
		typ, err := dns.ParseType(k.typ)
		if err != nil {
			return nil, fmt.Errorf("%s %s: %w", k.owner, k.typ, err)
		}
		s, err := dns.ParseRRset(owner, typ, sets[k].ttl, sets[k].texts, origin)
		if err != nil {
			return nil, fmt.Errorf("%s %s: %w", k.owner, k.typ, err)
		}
		rrsets = append(rrsets, s)
	}
	made, problems := dns.NewZone(origin, rrsets)
	for i := range problems {
		if !problems[i].Warning {
			return nil, &problems[i]
		}
	}
	return made, nil
}

// buildZones makes all the zones as the product does.
func buildZones(zones []zone) (*dns.Zones, error) {
	var made []*dns.Zone
	var errs []error
	for i := range zones {
		z, err := zones[i].build()
		if err != nil {
			errs = append(errs, fmt.Errorf("zone %s: %w", zones[i].name, err))
			continue
		}
		made = append(made, z)
	}
	return dns.NewZones(made), errors.Join(errs...)
}

// zoneNames returns the names that exist in the zones: the owners of the records and the names
// above them, up to the one of the zone.
func zoneNames(zones []zone) []string {
	var names []string
	for i := range zones {
		z := &zones[i]
		for _, l := range z.lines {
			for name := z.absolute(l.owner); ; {
				if slices.Contains(names, name) {
					break
				}
				names = append(names, name)
				if name == z.name {
					break
				}
				name = parentName(name)
			}
		}
	}
	return names
}

// parentName returns the name without its first label. A dot inside a label has a backslash.
func parentName(name string) string {
	for i := 0; i < len(name); i++ {
		switch name[i] {
		case '\\':
			i++
		case '.':
			if i+1 == len(name) {
				return "."
			}
			return name[i+1:]
		}
	}
	return "."
}
