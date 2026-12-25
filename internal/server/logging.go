package server

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

const (
	// maxDebugSectionBytes bounds each formatted DNS section in DebugMessage so debug
	// logging stays bounded well within the 64 KiB log record cap (specs/014, D-0053)
	// and resists name-compression expansion attacks.
	maxDebugSectionBytes = 8 << 10
	// maxDebugRecords bounds how many records are decoded per section in debug output.
	maxDebugRecords = 64
	// maxDebugTruncatedMarker is appended when a section hits maxDebugSectionBytes or maxDebugRecords.
	debugTruncatedMarker = "; ... (truncated)"
)

// QueryLogEvent carries the structured fields of a handled DNS message for query logging
// (specs/014:49). When ResponderOptions.CaptureDNSTAPWire is true, QueryTime, ResponseTime,
// QueryWire, and ResponseWire are also populated for DNSTAP export (F17, D-0064).
type QueryLogEvent struct {
	Source       netip.Addr
	Port         uint16
	Transport    Transport
	Zone         string // hosted zone name (lowercase, without trailing dot except "."), or empty when none answered
	Name         string // queried domain name (without trailing dot except "."), or empty when there was no question
	Type         dns.Type
	RCode        dns.RCode
	Size         int // bytes of the response message
	Duration     time.Duration
	View         string       // matched view name, or empty for the default view (specs/017)
	ECS          netip.Prefix // privacy-truncated ECS prefix (max /24 IPv4, /56 IPv6) when ecs_enabled (specs/014, D-0060)
	QueryTime    time.Time
	ResponseTime time.Time
	QueryWire    []byte
	ResponseWire []byte
}

// DebugMessage is a decoded, secret-free textual summary of one DNS wire message
// (request or response) emitted when debug logging is active (specs/014:64).
// Any TSIG record is summarized by key name, algorithm, fudge, and error code only;
// MAC bytes and shared secrets are never included.
type DebugMessage struct {
	ID              uint16
	Opcode          dns.Opcode
	RCode           dns.RCode
	Flags           string // space-separated active header flags (QR, AA, TC, RD, RA, AD, CD)
	Question        string // decoded question (or zone section for UPDATE), empty if none
	AnswerCount     int
	AuthorityCount  int
	AdditionalCount int
	Answers         string // decoded answer (or prerequisite) records
	Authority       string // decoded authority (or update) records
	Additional      string // decoded additional records (OPT/TSIG summarized without MAC/secret)
	TSIGKey         string // TSIG key name only, never MAC or secret material
	Size            int
}

// DebugEvent carries the decoded DNS request and response for one handled message
// when debug mode is active (specs/014:64).
type DebugEvent struct {
	Source    netip.Addr
	Port      uint16
	Transport Transport
	Request   DebugMessage
	Response  DebugMessage
	HasReply  bool // false when the request was dropped without a reply
}

// SetLogging dynamically updates whether global DNS query logging and DNS debug logging
// are active without restarting the server (specs/014). Per-zone query logging continues
// to be evaluated by ResponderOptions.ZoneQueryLog.
func (r *Responder) SetLogging(globalQueryLog, debug bool) {
	r.globalQueryLog.Store(globalQueryLog)
	r.debugLog.Store(debug)
}

// Logging returns the current dynamic global query-log and debug flags.
func (r *Responder) Logging() (globalQueryLog, debug bool) {
	return r.globalQueryLog.Load(), r.debugLog.Load()
}

// emitQueryLog evaluates whether the handled message should be recorded in the query log
// and invokes OnQueryLog with all specs/014:49 fields. It allocates nothing when neither
// global nor per-zone logging matches.
func (r *Responder) emitQueryLog(q Query, m *dns.Message, reply Reply, start time.Time) {
	if reply.Message == nil {
		return
	}
	defer func() { _ = recover() }()
	if !r.globalQueryLog.Load() {
		if reply.Zone == nil || r.zoneQueryLog == nil || !r.zoneQueryLog(reply.Zone.Name()) {
			return
		}
	}
	var zoneName string
	if reply.Zone != nil {
		zoneName = plainName(reply.Zone.Name())
	}
	var qName string
	qType := reply.Type
	if m.HasQuestion {
		qName = plainName(m.Question.Name)
		qType = m.Question.Type
	}
	end := r.now()
	dur := end.Sub(start)
	if dur < 0 {
		dur = 0
	}
	ev := QueryLogEvent{
		Source:    q.Source,
		Port:      q.Port,
		Transport: q.Transport,
		Zone:      zoneName,
		Name:      qName,
		Type:      qType,
		RCode:     reply.RCode,
		Size:      len(reply.Message),
		Duration:  dur,
		View:      reply.View,
		ECS:       reply.ECS,
	}
	if r.captureDNSTAPWire {
		ev.QueryTime = start
		ev.ResponseTime = end
		ev.QueryWire = bytes.Clone(q.Message)
		ev.ResponseWire = bytes.Clone(reply.Message)
	}
	r.onQueryLog(ev)
}

// emitDebug decodes the request and response into a secret-free DebugEvent and invokes OnDebug.
func (r *Responder) emitDebug(q Query, reply Reply, skipReqRecords bool) {
	defer func() { _ = recover() }()
	ev := DebugEvent{
		Source:    q.Source,
		Port:      q.Port,
		Transport: q.Transport,
		Request:   decodeDebugMessage(q.Message, skipReqRecords),
		HasReply:  reply.Message != nil,
	}
	if ev.HasReply {
		ev.Response = decodeDebugMessage(reply.Message, false)
	}
	r.onDebug(ev)
}

// decodeDebugMessage decodes a wire DNS message into a secret-free DebugMessage using only
// internal/dns (D-0024). TSIG MAC bytes are never read or emitted.
func decodeDebugMessage(raw []byte, skipCommonRecords bool) DebugMessage {
	out := DebugMessage{Size: len(raw)}
	if len(raw) < headerLen {
		return out
	}
	out.AnswerCount = int(binary.BigEndian.Uint16(raw[6:8]))
	out.AuthorityCount = int(binary.BigEndian.Uint16(raw[8:10]))
	out.AdditionalCount = int(binary.BigEndian.Uint16(raw[10:12]))

	var msg dns.Message
	unpacked := msg.Unpack(raw) == nil

	out.ID = msg.Header.ID
	out.Opcode = msg.Header.Opcode
	out.RCode = msg.Header.RCode
	out.Flags = formatHeaderFlags(msg.Header)

	if msg.HasQuestion {
		q := msg.Question
		out.Question = q.Name.String() + " " + q.Class.String() + " " + q.Type.String()
	}

	if unpacked && !skipCommonRecords {
		out.Answers = formatDebugSection(&msg, dns.SectionAnswer)
		out.Authority = formatDebugSection(&msg, dns.SectionAuthority)
	}

	var addBuf strings.Builder
	if unpacked && !skipCommonRecords {
		writeDebugSection(&addBuf, &msg, dns.SectionAdditional)
	}
	if msg.HasEDNS {
		appendDebugItem(&addBuf, formatDebugEDNS(msg.EDNS))
	}
	if unpacked && msg.HasTSIG() {
		if tsigRec, _, ok := msg.TSIG(); ok {
			keyName := plainName(tsigRec.Name)
			out.TSIGKey = keyName
			appendDebugItem(&addBuf, formatDebugTSIG(keyName, tsigRec.Data))
		}
	}
	out.Additional = addBuf.String()
	return out
}

func formatHeaderFlags(h dns.Header) string {
	var b strings.Builder
	add := func(set bool, flag string) {
		if !set {
			return
		}
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(flag)
	}
	add(h.Response, "QR")
	add(h.Authoritative, "AA")
	add(h.Truncated, "TC")
	add(h.RecursionDesired, "RD")
	add(h.RecursionAvailable, "RA")
	add(h.AuthenticData, "AD")
	add(h.CheckingDisabled, "CD")
	return b.String()
}

func formatDebugSection(msg *dns.Message, s dns.Section) string {
	if msg.Len(s) == 0 {
		return ""
	}
	var b strings.Builder
	writeDebugSection(&b, msg, s)
	return b.String()
}

func writeDebugSection(b *strings.Builder, msg *dns.Message, s dns.Section) {
	if msg.Len(s) == 0 {
		return
	}
	var rdataBuf []byte
	count := 0
	for rec := range msg.Records(s) {
		if count >= maxDebugRecords {
			b.WriteString(debugTruncatedMarker)
			return
		}
		// Defense in depth: Message.Records already excludes OPT and TSIG,
		// but never serialize TSIG RDATA even if encountered.
		if rec.Type == dns.TypeTSIG {
			continue
		}
		entry := formatDebugRecord(rec, &rdataBuf)
		if b.Len() > 0 && b.Len()+2+len(entry) > maxDebugSectionBytes {
			b.WriteString(debugTruncatedMarker)
			return
		}
		if b.Len() == 0 && len(entry) > maxDebugSectionBytes {
			b.WriteString(entry[:maxDebugSectionBytes])
			b.WriteString(debugTruncatedMarker)
			return
		}
		appendDebugItem(b, entry)
		count++
	}
}

func formatDebugRecord(rec dns.Record, rdataBuf *[]byte) string {
	var b strings.Builder
	b.WriteString(rec.Name.String())
	b.WriteByte(' ')
	b.WriteString(strconv.FormatUint(uint64(rec.TTL), 10))
	b.WriteByte(' ')
	b.WriteString(rec.Class.String())
	b.WriteByte(' ')
	b.WriteString(rec.Type.String())
	if len(rec.Data) > 0 {
		b.WriteByte(' ')
		*rdataBuf = dns.AppendData((*rdataBuf)[:0], rec.Type, rec.Data)
		b.Write(*rdataBuf)
	}
	return b.String()
}

func formatDebugEDNS(e dns.EDNS) string {
	var b strings.Builder
	b.WriteString("OPT udp=")
	b.WriteString(strconv.FormatUint(uint64(e.UDPSize), 10))
	b.WriteString(" ver=")
	b.WriteString(strconv.FormatUint(uint64(e.Version), 10))
	if e.DO {
		b.WriteString(" do=true")
	} else {
		b.WriteString(" do=false")
	}
	return b.String()
}

// formatDebugTSIG formats non-sensitive TSIG metadata (key name, algorithm, fudge, error)
// and explicitly redacts the MAC without ever reading or copying MAC bytes.
func formatDebugTSIG(keyName string, rdata []byte) string {
	var b strings.Builder
	b.WriteString("TSIG key=")
	b.WriteString(keyName)
	if alg, fudge, tsigErr, ok := parseTSIGMeta(rdata); ok {
		b.WriteString(" alg=")
		b.WriteString(alg)
		b.WriteString(" fudge=")
		b.WriteString(strconv.FormatUint(uint64(fudge), 10))
		if tsigErr != 0 {
			b.WriteString(" err=")
			b.WriteString(tsigErrorName(tsigErr))
		}
	}
	b.WriteString(" mac=[redacted]")
	return b.String()
}

// parseTSIGMeta reads non-sensitive TSIG RDATA metadata (RFC 8945 section 4.2),
// skipping the MAC bytes completely.
func parseTSIGMeta(data []byte) (alg string, fudge uint16, tsigErr uint16, ok bool) {
	alg, off, ok := readUncompressedWireName(data)
	if !ok || len(data)-off < 16 {
		return "", 0, 0, false
	}
	rest := data[off:]
	fudge = binary.BigEndian.Uint16(rest[6:8])
	macSize := int(binary.BigEndian.Uint16(rest[8:10]))
	if macSize > len(rest)-16 {
		return "", 0, 0, false
	}
	afterMAC := rest[10+macSize:]
	tsigErr = binary.BigEndian.Uint16(afterMAC[2:4])
	otherLen := int(binary.BigEndian.Uint16(afterMAC[4:6]))
	if otherLen != len(afterMAC)-6 {
		return "", 0, 0, false
	}
	return alg, fudge, tsigErr, true
}

// readUncompressedWireName reads an uncompressed DNS name from wire bytes and returns
// its plain text form (without trailing dot except ".") and the offset after the root label.
func readUncompressedWireName(data []byte) (name string, next int, ok bool) {
	var b strings.Builder
	off := 0
	for {
		if off >= len(data) || off >= dns.MaxNameLen {
			return "", 0, false
		}
		l := int(data[off])
		off++
		if l == 0 {
			if b.Len() == 0 {
				return ".", off, true
			}
			return b.String(), off, true
		}
		if l > dns.MaxLabelLen || off+l > len(data) {
			return "", 0, false
		}
		if b.Len() > 0 {
			b.WriteByte('.')
		}
		for _, c := range data[off : off+l] {
			if c >= '!' && c <= '~' && c != '\\' && c != '.' {
				b.WriteByte(c)
			} else {
				b.WriteByte('\\')
				b.WriteByte('0' + c/100)
				b.WriteByte('0' + c/10%10)
				b.WriteByte('0' + c%10)
			}
		}
		off += l
	}
}

func tsigErrorName(code uint16) string {
	switch dns.TSIGError(code) {
	case dns.TSIGBadSig:
		return "BADSIG"
	case dns.TSIGBadKey:
		return "BADKEY"
	case dns.TSIGBadTime:
		return "BADTIME"
	default:
		return strconv.FormatUint(uint64(code), 10)
	}
}

func appendDebugItem(b *strings.Builder, item string) {
	if item == "" {
		return
	}
	if b.Len() > 0 {
		b.WriteString("; ")
	}
	b.WriteString(item)
}

func plainName(n dns.Name) string {
	s := n.String()
	if s == "." {
		return s
	}
	return strings.TrimSuffix(s, ".")
}
