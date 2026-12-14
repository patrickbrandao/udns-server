package main

import (
	"embed"
	"errors"
	"fmt"
	"net/netip"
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

// The zones that only validate has.
//
//go:embed signed
var signedFiles embed.FS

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
	text  string // the file
	lines []zoneLine
}

// absolute returns the whole name of an owner of the zone.
func (z *zone) absolute(owner string) string {
	switch {
	case owner == "@":
		return z.name
	case strings.HasSuffix(owner, ".") && !strings.HasSuffix(owner, `\.`):
		return owner
	default:
		return owner + "." + z.name
	}
}

// readZones reads the zones that every server has.
func readZones() ([]zone, error) {
	zones, err := readFolder(zoneFiles, "zones")
	if err != nil {
		return nil, err
	}
	vast := zone{name: vastZone, text: vastText()}
	if vast.lines, err = readZoneFile(vast.text); err != nil {
		return nil, err
	}
	return append([]zone{vast}, zones...), nil
}

// readFolder reads the zone files of an embedded folder.
func readFolder(files embed.FS, folder string) ([]zone, error) {
	entries, err := files.ReadDir(folder)
	if err != nil {
		return nil, err
	}
	var zones []zone
	for _, e := range entries {
		text, err := files.ReadFile(path.Join(folder, e.Name()))
		if err != nil {
			return nil, err
		}
		name, ok := strings.CutSuffix(e.Name(), zoneSuffix)
		if !ok {
			return nil, fmt.Errorf("%s/%s: not the name of a zone file", folder, e.Name())
		}
		zones = append(zones, zone{name: name + ".", text: string(text)})
	}
	for i := range zones {
		z := &zones[i]
		if z.lines, err = readZoneFile(z.text); err != nil {
			return nil, fmt.Errorf("zone %s: %w", z.name, err)
		}
	}
	return zones, nil
}

// vastZone is a zone with a delegation whose addresses take more than the 64 KB of a message over
// TCP: the first three sets and the last one fit, and the fourth does not. It is made here, instead
// of having a file with thousands of lines that are all alike. Only vastQuestion is about it.
const (
	vastZone     = "vast.test."
	vastQuestion = "www.sub." + vastZone
	vastSets     = 4
	vastSet      = 740 // addresses, for close to the 32 KB of a set (specs/005)
)

func vastText() string {
	var s strings.Builder
	s.WriteString("@ 3600 SOA ns.other.test. admin.other.test. 1 7200 600 3600000 60\n@ 3600 NS ns.other.test.\n")
	for n := range vastSets + 1 {
		fmt.Fprintf(&s, "sub 300 NS n%d.sub\n", n)
	}
	for n := range vastSets {
		for i := range vastSet {
			fmt.Fprintf(&s, "n%d.sub 300 AAAA 2001:db8:%x::%x\n", n, n+1, i+1)
		}
	}
	fmt.Fprintf(&s, "n%d.sub 300 A 192.0.2.120\n", vastSets)
	return s.String()
}

// build makes the zone as the product does.
func (z *zone) build() (*dns.Zone, error) {
	origin, err := dns.ParseName(z.name)
	if err != nil {
		return nil, err
	}
	rrsets, err := z.sets()
	if err != nil {
		return nil, err
	}
	made, problems := dns.NewZone(origin, rrsets)
	for i := range problems {
		if !problems[i].Warning {
			return nil, &problems[i]
		}
	}
	return made, nil
}

// sets returns the sets of records of the zone as the product reads them.
func (z *zone) sets() ([]dns.RRset, error) {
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
	return rrsets, nil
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

// setKey returns what is the same for the records of a set, whatever the case of the name.
func setKey(name []byte, typ uint16) string { return fmt.Sprintf("%x %d", lowerASCII(name), typ) }

// zoneAddresses returns the sets of addresses of the zones, as recordKeys and by setKey. They are
// read from the text without internal/dns, as an answer has to have them.
func zoneAddresses(zones []zone) (map[string][]string, error) {
	records := make(map[string][]record)
	for i := range zones {
		for _, l := range zones[i].lines {
			typ := uint16(typeA)
			if l.typ == "AAAA" {
				typ = typeAAAA
			} else if l.typ != "A" {
				continue
			}
			name, err := packName(zones[i].absolute(l.owner))
			if err != nil {
				return nil, err
			}
			a, err := netip.ParseAddr(l.data)
			if err != nil {
				return nil, fmt.Errorf("zone %s: %w", zones[i].name, err)
			}
			key := setKey(name, typ)
			records[key] = append(records[key], record{name: name, typ: typ, class: classIN, ttl: l.ttl, data: a.AsSlice()})
		}
	}
	sets := make(map[string][]string, len(records))
	for key, set := range records {
		sets[key] = recordKeys(set, true)
	}
	return sets, nil
}

// zoneNames returns the names that exist in the zones: the owners of the records and the names
// above them, up to the one of the zone. The ones of vastZone are left out.
func zoneNames(zones []zone) []string {
	var names []string
	for i := range zones {
		z := &zones[i]
		if z.name == vastZone {
			continue
		}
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
