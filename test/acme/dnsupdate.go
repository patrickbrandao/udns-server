package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

type updateRecordSpec struct {
	Name  string
	Type  dns.Type
	Class dns.Class
	TTL   uint32
	Text  string // presentation format RDATA (empty for ClassANY deletes)
}

type tsigSignOptions struct {
	KeyName   string
	Algorithm dns.TSIGAlgorithm
	Secret    []byte
	SignTime  time.Time
	Fudge     uint16
	TamperMAC bool
}

// buildDNSUpdate constructs a wire-format RFC 2136 DNS UPDATE message using internal/dns,
// optionally signed with RFC 8945 TSIG.
func buildDNSUpdate(id uint16, zoneStr string, ops []updateRecordSpec, tsig *tsigSignOptions) ([]byte, error) {
	zone, err := dns.ParseName(zoneStr)
	if err != nil {
		return nil, fmt.Errorf("parse zone %q: %w", zoneStr, err)
	}
	buf := make([]byte, 4096)
	var b dns.Builder
	b.Reset(buf, dns.Header{
		ID:     id,
		Opcode: dns.OpcodeUpdate,
	})
	if err := b.AddQuestion(dns.Question{Name: zone, Type: dns.TypeSOA, Class: dns.ClassIN}); err != nil {
		return nil, err
	}
	for _, op := range ops {
		name, err := dns.ParseName(op.Name)
		if err != nil {
			return nil, fmt.Errorf("parse update name %q: %w", op.Name, err)
		}
		var rdata []byte
		if op.Text != "" {
			rdata, err = dns.ParseData(op.Type, op.Text, zone)
			if err != nil {
				return nil, fmt.Errorf("parse RDATA %q for %s: %w", op.Text, op.Type, err)
			}
		}
		rec := dns.Record{
			Name:  name,
			Type:  op.Type,
			Class: op.Class,
			TTL:   op.TTL,
			Data:  rdata,
		}
		if err := b.AddRecord(dns.SectionAuthority, rec); err != nil {
			return nil, fmt.Errorf("add update record %s: %w", op.Name, err)
		}
	}
	wire, err := b.Finish()
	if err != nil {
		return nil, err
	}
	// Make an owned copy before appending TSIG.
	msg := append([]byte(nil), wire...)
	if tsig == nil {
		return msg, nil
	}
	return signTSIGRequest(msg, *tsig)
}

func signTSIGRequest(msg []byte, opts tsigSignOptions) ([]byte, error) {
	if len(msg) < 12 {
		return nil, errors.New("DNS message shorter than header")
	}
	keyName, err := dns.ParseName(opts.KeyName)
	if err != nil {
		return nil, fmt.Errorf("parse TSIG key name %q: %w", opts.KeyName, err)
	}
	var algName dns.Name
	var newHash func() hash.Hash
	switch opts.Algorithm {
	case dns.TSIGHMACSHA256:
		algName, err = dns.ParseName("hmac-sha256.")
		newHash = sha256.New
	case dns.TSIGHMACSHA512:
		algName, err = dns.ParseName("hmac-sha512.")
		newHash = sha512.New
	default:
		return nil, fmt.Errorf("unsupported TSIG algorithm %v", opts.Algorithm)
	}
	if err != nil {
		return nil, err
	}
	fudge := opts.Fudge
	if fudge == 0 {
		fudge = 300
	}
	signUnix := uint64(max(opts.SignTime.Unix(), 0))
	msgID := binary.BigEndian.Uint16(msg[0:2])
	additional := binary.BigEndian.Uint16(msg[10:12])

	// RFC 8945 section 4.3 digest input.
	h := hmac.New(newHash, opts.Secret)
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], msgID)
	copy(hdr[2:10], msg[2:10])
	binary.BigEndian.PutUint16(hdr[10:12], additional)
	_, _ = h.Write(hdr[:])
	_, _ = h.Write(msg[12:])

	var vars []byte
	vars = keyName.Lower().AppendWire(vars)
	vars = binary.BigEndian.AppendUint16(vars, uint16(dns.ClassANY))
	vars = binary.BigEndian.AppendUint32(vars, 0) // TTL
	vars = algName.Lower().AppendWire(vars)
	vars = appendUint48(vars, signUnix)
	vars = binary.BigEndian.AppendUint16(vars, fudge)
	vars = binary.BigEndian.AppendUint16(vars, 0) // error = 0
	vars = binary.BigEndian.AppendUint16(vars, 0) // other len = 0
	_, _ = h.Write(vars)

	mac := h.Sum(nil)
	if opts.TamperMAC && len(mac) > 0 {
		mac[0] ^= 0x01
	}

	var rdata []byte
	rdata = algName.AppendWire(rdata)
	rdata = appendUint48(rdata, signUnix)
	rdata = binary.BigEndian.AppendUint16(rdata, fudge)
	rdata = binary.BigEndian.AppendUint16(rdata, uint16(len(mac)&0xffff))
	rdata = append(rdata, mac...)
	rdata = binary.BigEndian.AppendUint16(rdata, msgID)
	rdata = binary.BigEndian.AppendUint16(rdata, 0) // error
	rdata = binary.BigEndian.AppendUint16(rdata, 0) // other len

	return dns.AppendRecord(msg, dns.Record{
		Name:  keyName,
		Type:  dns.TypeTSIG,
		Class: dns.ClassANY,
		TTL:   0,
		Data:  rdata,
	})
}

func appendUint48(b []byte, v uint64) []byte {
	b = binary.BigEndian.AppendUint16(b, uint16((v>>32)&0xffff))
	return binary.BigEndian.AppendUint32(b, uint32(v&0xffffffff))
}

type dnsUpdateReply struct {
	RCode     dns.RCode
	HasTSIG   bool
	TSIGError dns.TSIGError
}

func sendDNSUpdate(ctx context.Context, network, addr string, wire []byte) (dnsUpdateReply, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return dnsUpdateReply{}, err
	}
	defer func() { _ = conn.Close() }()
	deadline := time.Now().Add(5 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	var respRaw []byte
	if network == "tcp" {
		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(wire)&0xffff))
		if _, err := conn.Write(lenBuf[:]); err != nil {
			return dnsUpdateReply{}, err
		}
		if _, err := conn.Write(wire); err != nil {
			return dnsUpdateReply{}, err
		}
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return dnsUpdateReply{}, err
		}
		respRaw = make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
		if _, err := io.ReadFull(conn, respRaw); err != nil {
			return dnsUpdateReply{}, err
		}
	} else {
		if _, err := conn.Write(wire); err != nil {
			return dnsUpdateReply{}, err
		}
		var buf [4096]byte
		n, err := conn.Read(buf[:])
		if err != nil {
			return dnsUpdateReply{}, err
		}
		respRaw = buf[:n]
	}

	var msg dns.Message
	if err := msg.Unpack(respRaw); err != nil {
		return dnsUpdateReply{}, fmt.Errorf("unpack response: %w", err)
	}
	rep := dnsUpdateReply{RCode: msg.Header.RCode, HasTSIG: msg.HasTSIG()}
	if rec, _, ok := msg.TSIG(); ok {
		rep.TSIGError = parseTSIGErrorFromRDATA(rec.Data)
	}
	return rep, nil
}

// parseTSIGErrorFromRDATA extracts the 16-bit TSIG Error field from an RFC 8945 TSIG RDATA.
func parseTSIGErrorFromRDATA(data []byte) dns.TSIGError {
	// Skip uncompressed algorithm wire name.
	pos := 0
	for pos < len(data) {
		l := int(data[pos])
		pos++
		if l == 0 {
			break
		}
		pos += l
	}
	// After algorithm: time(6) + fudge(2) + macLen(2) + mac(macLen) + origID(2) + error(2) + otherLen(2).
	if pos+10 > len(data) {
		return 0
	}
	macLen := int(binary.BigEndian.Uint16(data[pos+8 : pos+10]))
	errOff := pos + 10 + macLen + 2
	if errOff+2 > len(data) {
		return 0
	}
	return dns.TSIGError(binary.BigEndian.Uint16(data[errOff : errOff+2]))
}
