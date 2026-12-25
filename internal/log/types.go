package log

import (
	"fmt"
	"strings"
)

// Level is the severity of a record.
type Level int32

// Levels, from the least to the most severe.
const (
	LevelDebug Level = iota - 1
	LevelInfo
	LevelWarn
	LevelError
)

// String returns the name used in the JSON field "level" and in the configuration.
func (l Level) String() string {
	switch l {
	case LevelDebug:
		return "debug"
	case LevelInfo:
		return "info"
	case LevelWarn:
		return "warn"
	case LevelError:
		return "error"
	}
	return fmt.Sprintf("level(%d)", int32(l))
}

// ParseLevel parses a level name: debug, info, warn or error.
func ParseLevel(s string) (Level, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return LevelDebug, nil
	case "info":
		return LevelInfo, nil
	case "warn", "warning":
		return LevelWarn, nil
	case "error":
		return LevelError, nil
	}
	return 0, fmt.Errorf("unknown log level %q: use debug, info, warn or error", s)
}

// Type is the kind of a record. It selects the queue, the destinations and the file.
type Type uint8

// Record types. Security records use the security queue; the others use the general
// queue.
const (
	TypeService Type = iota
	TypeQuery
	TypeDebug
	TypeSecurity
	numTypes
)

// String returns the name used in the JSON field "type".
func (t Type) String() string {
	switch t {
	case TypeService:
		return "service"
	case TypeQuery:
		return "query"
	case TypeDebug:
		return "debug"
	case TypeSecurity:
		return "security"
	}
	return fmt.Sprintf("type(%d)", uint8(t))
}

// Destination names where records of a type are written.
type Destination string

// Destinations, with the names used by the configuration (specs/016).
const (
	DestFile         Destination = "file"
	DestSyslog       Destination = "syslog"
	DestSyslogRemote Destination = "syslog-remote"
	DestStdout       Destination = "stdout"
	// DestDNSTAP sends binary DNSTAP (fstrm + Protobuf) frames; valid only for TypeQuery (F17, D-0064).
	DestDNSTAP Destination = "dnstap"
)

// destinations lists the four JSON text destinations, in the order used by Stats.
var destinations = []Destination{DestFile, DestSyslog, DestSyslogRemote, DestStdout}

// ParseDestination parses a destination name: file, syslog, syslog-remote, stdout or dnstap.
func ParseDestination(s string) (Destination, error) {
	d := Destination(strings.ToLower(strings.TrimSpace(s)))
	if d == DestDNSTAP {
		return d, nil
	}
	for _, known := range destinations {
		if d == known {
			return d, nil
		}
	}
	return "", fmt.Errorf("unknown log destination %q: use file, syslog, syslog-remote, stdout or dnstap", s)
}

// ParseDestinations parses a comma-separated list of destinations, as accepted by the
// environment variables of specs/016. Repeated names are kept once. An empty string
// gives an empty list, which turns the log type off.
func ParseDestinations(s string) ([]Destination, error) {
	var list []Destination
	for part := range strings.SplitSeq(s, ",") {
		if strings.TrimSpace(part) == "" {
			continue
		}
		d, err := ParseDestination(part)
		if err != nil {
			return nil, err
		}
		if !containsDest(list, d) {
			list = append(list, d)
		}
	}
	return list, nil
}

func containsDest(list []Destination, d Destination) bool {
	for _, x := range list {
		if x == d {
			return true
		}
	}
	return false
}
