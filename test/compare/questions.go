package main

import (
	_ "embed"
	"fmt"
	"slices"
	"strings"
)

//go:embed questions.txt
var questionFile string

// typeNames has the types that are asked for: the ones that users can edit, some that the server
// makes, a number without a name and ANY.
var typeNames = []struct {
	number uint16
	name   string
}{
	{typeA, "A"}, {typeAAAA, "AAAA"}, {257, "CAA"}, {typeCNAME, "CNAME"}, {typeDS, "DS"}, {typeHTTPS, "HTTPS"},
	{typeMX, "MX"}, {typeNS, "NS"}, {typePTR, "PTR"}, {typeSOA, "SOA"}, {typeSRV, "SRV"}, {44, "SSHFP"},
	{typeSVCB, "SVCB"}, {52, "TLSA"}, {typeTXT, "TXT"}, {typeRRSIG, "RRSIG"}, {typeNSEC, "NSEC"}, {typeDNSKEY, "DNSKEY"},
	{65400, "TYPE65400"}, {typeANY, "ANY"},
}

func typeText(t uint16) string {
	for _, n := range typeNames {
		if n.number == t {
			return n.name
		}
	}
	switch t {
	case typeNSEC3:
		return "NSEC3"
	case typeNSEC3PARAM:
		return "NSEC3PARAM"
	}
	return fmt.Sprintf("TYPE%d", t)
}

// mode is how a question is asked.
type mode struct {
	name    string
	network string
	flags   uint16
	edns    bool
	size    uint16 // of UDP, that the client takes
	do      bool
	most    int // bytes that the answer may have (specs/005, "Tamanho e transporte")
}

var modes = []mode{
	{name: "udp", network: "udp", flags: flagRD, most: 512},
	{name: "edns", network: "udp", flags: flagRD, edns: true, size: 4096, do: true, most: 1232},
	{name: "edns-900", network: "udp", edns: true, size: 900, most: 900},
	{name: "tcp", network: "tcp", edns: true, size: 1232, most: 65535},
	{name: "tcp-do", network: "tcp", flags: flagRD, edns: true, size: 4096, do: true, most: 65535},
}

// question is a question in one mode.
type question struct {
	name string
	wire []byte
	typ  uint16
	mode *mode
}

func (q *question) String() string {
	return fmt.Sprintf("%s %s over %s", q.name, typeText(q.typ), q.mode.name)
}

func (q *question) pack(id uint16) []byte {
	m := q.mode
	out := query{
		id: id, flags: m.flags, name: q.wire, typ: q.typ, class: classIN, hasEDNS: m.edns, size: m.size, do: m.do,
	}
	return out.pack()
}

// questionNames returns all the names that are asked for: the ones of the zones, then the ones of
// questions.txt, which must not be among them.
func questionNames(zones []zone, file string) ([]string, error) {
	names := zoneNames(zones)
	for line := range strings.Lines(file) {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == ';' {
			continue
		}
		if slices.Contains(names, line) {
			return nil, fmt.Errorf("questions.txt: %s is there twice, or a name of the zones", line)
		}
		names = append(names, line)
	}
	return names, nil
}

// allQuestions returns each name with each type in each mode, and then vastQuestion, whose answer is
// too long to be asked for with every type.
func allQuestions(names []string) ([]question, error) {
	var questions []question
	for _, name := range names {
		wire, err := packName(name)
		if err != nil {
			return nil, err
		}
		for _, t := range typeNames {
			for i := range modes {
				questions = append(questions, question{name: name, wire: wire, typ: t.number, mode: &modes[i]})
			}
		}
	}
	wire, err := packName(vastQuestion)
	if err != nil {
		return nil, err
	}
	for i := range modes {
		questions = append(questions, question{name: vastQuestion, wire: wire, typ: typeA, mode: &modes[i]})
	}
	return questions, nil
}

// isPending reports whether a question is for the server without data.
func isPending(name string) bool {
	return name == pendingZone || strings.HasSuffix(name, "."+pendingZone)
}
