package sync

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"

	"github.com/patrickbrandao/udns-server/internal/store"
)

// Wire message types (specs/008).
const (
	msgTypeAuth     = "auth"
	msgTypeHello    = "hello"
	msgTypeHave     = "have"
	msgTypeBatch    = "batch"
	msgTypeSnapshot = "snapshot"
	msgTypePing     = "ping"
	msgTypeError    = "error"
)

// Wire error codes carried in msgError.
const (
	errCodeAuthRequired        = "auth_required"
	errCodeAuthFailed          = "auth_failed"
	errCodeInvalidHello        = "invalid_hello"
	errCodeIncompatibleVersion = "incompatible_version"
	errCodeWrongGroup          = "wrong_group"
	errCodeDuplicateIdentity   = "duplicate_identity"
	errCodeServerRemoved       = "server_removed"
	errCodeDuplicateConnection = "duplicate_connection"
	errCodeProtocolError       = "protocol_error"
	errCodeSlowPeer            = "slow_peer"
)

const (
	// maxAuthFrameSize caps pre-authentication wire frames read before group_secret
	// verification so unauthenticated peers cannot trigger large heap allocations.
	maxAuthFrameSize = 4096
)

var (
	errFrameEmpty       = errors.New("empty wire frame")
	errFrameTooLarge    = errors.New("wire frame exceeds size limit")
	errFrameNotUTF8     = errors.New("wire frame is not valid UTF-8")
	errFrameMissingType = errors.New("wire message missing type")
)

type wireEnvelope struct {
	Type string          `json:"type"`
	Body json.RawMessage `json:"body,omitempty"`
}

type msgAuth struct {
	MAC     []byte `json:"mac"`
	MACPrev []byte `json:"mac_prev,omitempty"`
}

type msgHello struct {
	ProtocolMin int      `json:"protocol_min"`
	ProtocolMax int      `json:"protocol_max"`
	GroupID     []byte   `json:"group_id,omitempty"`
	ServerID    string   `json:"server_id"`
	InstanceID  []byte   `json:"instance_id,omitempty"`
	ServerName  string   `json:"server_name,omitempty"`
	Addresses   []string `json:"addresses,omitempty"`
	Software    string   `json:"software,omitempty"`
	TimeMS      int64    `json:"time_ms"`
	Waiting     bool     `json:"waiting,omitempty"`
}

type servedKey struct {
	Zone string `json:"zone"`
	View string `json:"view,omitempty"`
	Key  string `json:"key"`
}

type msgHave struct {
	Summary        map[string]uint64 `json:"summary"`
	MissingPrivate []string          `json:"missing_private,omitempty"`
	Served         []servedKey       `json:"served,omitempty"`
	Published      *[]servedKey      `json:"published,omitempty"`
	State          State             `json:"state,omitempty"`
	Waiting        bool              `json:"waiting,omitempty"`
}

type msgPing struct {
	TimeMS  int64 `json:"time_ms"`
	EchoMS  int64 `json:"echo_ms,omitempty"`
	IsReply bool  `json:"reply,omitempty"`
}

type msgError struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// encodeFrame builds a 4-byte big-endian length-prefixed UTF-8 JSON message.
// It disables HTML escaping so pre-encoded wire batches and snapshots (which may contain
// '<', '>', or '&') do not expand beyond the 4 MiB wire message limit.
func encodeFrame(msgType string, body any) ([]byte, error) {
	var raw json.RawMessage
	switch v := body.(type) {
	case nil:
	case json.RawMessage:
		raw = v
	case []byte:
		raw = json.RawMessage(v)
	default:
		var bb bytes.Buffer
		enc := json.NewEncoder(&bb)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(v); err != nil {
			return nil, err
		}
		raw = bytes.TrimSuffix(bb.Bytes(), []byte{'\n'})
	}
	var buf bytes.Buffer
	buf.Grow(4 + len(msgType) + len(raw) + 32)
	var hdr [4]byte
	buf.Write(hdr[:])
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(wireEnvelope{Type: msgType, Body: raw}); err != nil {
		clear(buf.Bytes())
		return nil, err
	}
	frame := buf.Bytes()
	if len(frame) > 4 && frame[len(frame)-1] == '\n' {
		frame = frame[:len(frame)-1]
	}
	payloadLen := len(frame) - 4
	if payloadLen == 0 {
		clear(frame)
		return nil, errFrameEmpty
	}
	if payloadLen > store.MaxWireMessageSize {
		clear(frame)
		return nil, fmt.Errorf("%w: %d bytes", errFrameTooLarge, payloadLen)
	}
	binary.BigEndian.PutUint32(frame[:4], uint32(payloadLen)) //nolint:gosec // G115: payloadLen <= 4 MiB
	return frame, nil
}

// readFrame reads and validates a single length-prefixed UTF-8 JSON envelope
// up to store.MaxWireMessageSize bytes.
func readFrame(r io.Reader) (wireEnvelope, int, error) {
	return readFrameMax(r, store.MaxWireMessageSize)
}

// readFrameMax reads and validates a single length-prefixed UTF-8 JSON envelope
// whose payload size does not exceed maxSize bytes (further capped at store.MaxWireMessageSize).
// The size bound is enforced before allocating the payload buffer.
func readFrameMax(r io.Reader, maxSize uint32) (wireEnvelope, int, error) {
	if maxSize > store.MaxWireMessageSize {
		maxSize = store.MaxWireMessageSize
	}
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return wireEnvelope{}, 0, err
	}
	size := binary.BigEndian.Uint32(hdr[:])
	if size == 0 {
		return wireEnvelope{}, 0, errFrameEmpty
	}
	if size > maxSize {
		return wireEnvelope{}, 0, fmt.Errorf("%w: %d bytes (limit %d)", errFrameTooLarge, size, maxSize)
	}
	buf := make([]byte, size)
	defer clear(buf)
	if _, err := io.ReadFull(r, buf); err != nil {
		return wireEnvelope{}, 0, err
	}
	if !utf8.Valid(buf) {
		return wireEnvelope{}, 0, errFrameNotUTF8
	}
	var env wireEnvelope
	if err := json.Unmarshal(buf, &env); err != nil {
		return wireEnvelope{}, 0, fmt.Errorf("decode wire envelope: %w", err)
	}
	if env.Type == "" {
		return wireEnvelope{}, 0, errFrameMissingType
	}
	return env, int(size), nil
}

// writeAll writes the complete slice to w.
func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

// negotiateVersion returns the highest protocol version supported by both peers,
// or errWrongVersion when the ranges do not overlap (specs/008:121-124).
func negotiateVersion(localMin, localMax, peerMin, peerMax int) (int, error) {
	if peerMin <= 0 || peerMax < peerMin || localMin <= 0 || localMax < localMin {
		return 0, errWrongVersion
	}
	low := max(localMin, peerMin)
	high := min(localMax, peerMax)
	if high < low {
		return 0, fmt.Errorf("%w: local %d-%d, peer %d-%d", errWrongVersion, localMin, localMax, peerMin, peerMax)
	}
	return high, nil
}
