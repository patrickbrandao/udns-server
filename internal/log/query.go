package log

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	// DefaultQueryPageLimit is the default number of entries returned by ReadQueryLog.
	DefaultQueryPageLimit = 100
	// MaxQueryPageLimit is the maximum number of entries returned per page (openapi.yaml).
	MaxQueryPageLimit = 1000

	queryReadChunkSize = 64 << 10
	maxQueryCursorLen  = 128
)

var (
	// ErrQueryLogUnavailable indicates that query logs are not written to files, so they
	// cannot be read by the server (API responds 409 log_unavailable; openapi.yaml:2198-2209).
	ErrQueryLogUnavailable = errors.New("query log file destination is not configured")
	// ErrInvalidCursor indicates a malformed or tampered query-log pagination cursor.
	ErrInvalidCursor = errors.New("invalid query log cursor")
	// ErrInvalidLimit indicates a negative page size.
	ErrInvalidLimit = errors.New("invalid query log limit")
)

// QueryRecord holds the structured fields of a DNS query log record (specs/014:49).
type QueryRecord struct {
	Client     netip.Addr
	Port       uint16
	Transport  string // udp, tcp, dot, doh
	Zone       string // empty when no hosted zone answered
	Name       string
	Type       string // DNS RR type name, e.g. A, AAAA, TXT (written as "qtype" in JSON log lines)
	Rcode      string // e.g. NOERROR, NXDOMAIN, SERVFAIL
	Size       int    // bytes of the answer
	DurationUS int64  // microseconds to answer
	View       string // empty for default view
	ECS        string // optional privacy-truncated client subnet prefix (max /24 IPv4, /56 IPv6; D-0060)
}

// nullableString returns a string field or a JSON null field when s is empty.
func nullableString(key, s string) Field {
	if s == "" {
		return Field{Key: key, kind: kindNull}
	}
	return String(key, s)
}

// LogQuery queues a structured DNS query record with all fields specified by specs/014:49.
// Because "type" is a reserved envelope key ("type":"query"), the queried RR type is logged
// under "qtype" and mapped back to QueryEntry.Type by ReadQueryLog.
func (l *Logger) LogQuery(q QueryRecord) {
	if !l.Enabled(TypeQuery, LevelInfo) {
		return
	}
	var fieldsBuf [11]Field
	fields := append(fieldsBuf[:0],
		IP("client", q.Client),
		Int("port", int(q.Port)),
		String("transport", q.Transport),
		nullableString("zone", q.Zone),
		String("name", q.Name),
		String("qtype", q.Type),
		String("rcode", q.Rcode),
		Int("size", q.Size),
		Int64("duration_us", q.DurationUS),
		nullableString("view", q.View),
	)
	if q.ECS != "" {
		fields = append(fields, String("ecs", q.ECS))
	}
	l.Log(TypeQuery, LevelInfo, "query", fields...)
}

// QueryLogDir returns the folder containing query.log files when the file destination is
// configured for query logs, or ErrQueryLogUnavailable otherwise.
func (l *Logger) QueryLogDir() (string, error) {
	if l == nil || l.queryFileDir == "" {
		return "", ErrQueryLogUnavailable
	}
	return l.queryFileDir, nil
}

// QueryEntry matches the QueryEntry schema in openapi.yaml (newest-to-oldest query log reader).
type QueryEntry struct {
	Time       time.Time `json:"time"`
	Server     string    `json:"server"`
	Client     string    `json:"client"`
	Port       int       `json:"port"`
	Transport  string    `json:"transport"`
	Zone       *string   `json:"zone"`
	Name       string    `json:"name"`
	Type       string    `json:"type"`
	Rcode      string    `json:"rcode"`
	Size       int       `json:"size"`
	DurationUS int64     `json:"duration_us"`
	View       *string   `json:"view"`
	ECS        *string   `json:"ecs,omitempty"`
}

// QueryFilter selects a page of logged DNS queries from newest to oldest.
type QueryFilter struct {
	Zone   string // optional: only queries answered by this zone (case-insensitive, trailing dot ignored)
	Cursor string // opaque cursor from previous QueryPage.NextCursor
	Limit  int    // <= 0 uses DefaultQueryPageLimit (negative returns ErrInvalidLimit); capped at MaxQueryPageLimit
}

// QueryPage is one page of logged DNS queries.
type QueryPage struct {
	Items      []QueryEntry
	NextCursor string
}

// ReadQueries reads logged queries from the file destination configured on this logger,
// from newest to oldest. Returns ErrQueryLogUnavailable when log.query does not write to files.
func (l *Logger) ReadQueries(filter QueryFilter) (QueryPage, error) {
	return l.ReadQueriesContext(context.Background(), filter)
}

// ReadQueriesContext is like ReadQueries but stops promptly when ctx is canceled or its
// deadline expires, returning ctx.Err().
func (l *Logger) ReadQueriesContext(ctx context.Context, filter QueryFilter) (QueryPage, error) {
	dir, err := l.QueryLogDir()
	if err != nil {
		return QueryPage{}, err
	}
	return ReadQueryLogContext(ctx, dir, filter)
}

type queryFile struct {
	path   string
	active bool
	start  time.Time
	suffix int
}

type queryCursor struct {
	fileStartNS int64
	active      bool
	suffix      int
	offset      int64
}

func encodeQueryCursor(c queryCursor) string {
	kind := "r"
	if c.active {
		kind = "a"
	}
	raw := fmt.Sprintf("q1:%s:%d:%d:%d", kind, c.fileStartNS, c.suffix, c.offset)
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

func decodeQueryCursor(s string) (queryCursor, bool, error) {
	if s == "" {
		return queryCursor{}, false, nil
	}
	if len(s) > maxQueryCursorLen {
		return queryCursor{}, false, ErrInvalidCursor
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return queryCursor{}, false, ErrInvalidCursor
	}
	parts := strings.Split(string(raw), ":")
	if len(parts) != 5 || parts[0] != "q1" {
		return queryCursor{}, false, ErrInvalidCursor
	}
	var c queryCursor
	switch parts[1] {
	case "a":
		c.active = true
	case "r":
		c.active = false
	default:
		return queryCursor{}, false, ErrInvalidCursor
	}
	if c.fileStartNS, err = strconv.ParseInt(parts[2], 10, 64); err != nil {
		return queryCursor{}, false, ErrInvalidCursor
	}
	if c.suffix, err = strconv.Atoi(parts[3]); err != nil || c.suffix < 0 {
		return queryCursor{}, false, ErrInvalidCursor
	}
	if c.offset, err = strconv.ParseInt(parts[4], 10, 64); err != nil || c.offset < 0 {
		return queryCursor{}, false, ErrInvalidCursor
	}
	if encodeQueryCursor(c) != s {
		return queryCursor{}, false, ErrInvalidCursor
	}
	return c, true, nil
}

// ReadQueryLog reads query.log (active + rotated files) inside dir from newest to oldest,
// supporting optional zone filtering and opaque reverse pagination.
// Symbolic links are never followed. Returns ErrQueryLogUnavailable if dir is empty.
func ReadQueryLog(dir string, filter QueryFilter) (QueryPage, error) {
	return ReadQueryLogContext(context.Background(), dir, filter)
}

// ReadQueryLogContext is like ReadQueryLog but stops promptly when ctx is canceled or its
// deadline expires, returning ctx.Err().
func ReadQueryLogContext(ctx context.Context, dir string, filter QueryFilter) (QueryPage, error) {
	if dir == "" {
		return QueryPage{}, ErrQueryLogUnavailable
	}
	if filter.Limit < 0 {
		return QueryPage{}, ErrInvalidLimit
	}
	if err := contextErr(ctx); err != nil {
		return QueryPage{}, err
	}
	limit := filter.Limit
	if limit == 0 {
		limit = DefaultQueryPageLimit
	} else if limit > MaxQueryPageLimit {
		limit = MaxQueryPageLimit
	}
	cur, hasCursor, err := decodeQueryCursor(filter.Cursor)
	if err != nil {
		return QueryPage{}, err
	}
	wantZone := normalizeZoneFilter(filter.Zone)

	files, err := listQueryFiles(dir)
	if err != nil {
		return QueryPage{}, err
	}

	type locatedEntry struct {
		entry  QueryEntry
		cursor queryCursor
	}
	var found []locatedEntry
	activeMatched := false

	for _, qf := range files {
		if err := contextErr(ctx); err != nil {
			return QueryPage{}, err
		}
		fileStartNS := qf.start.UTC().UnixNano()
		var endOffset int64 = -1 // read full file
		if hasCursor {
			if fileStartNS > cur.fileStartNS {
				continue
			}
			if fileStartNS == cur.fileStartNS {
				if cur.active {
					if qf.active {
						activeMatched = true
						endOffset = cur.offset
					} else if !activeMatched {
						// Active file rotated into this rotated file between pages.
						activeMatched = true
						endOffset = cur.offset
					}
				} else {
					if qf.active || qf.suffix > cur.suffix {
						continue
					}
					if qf.suffix == cur.suffix {
						endOffset = cur.offset
					}
				}
			}
		}

		f, err := openLogFile(qf.path, os.O_RDONLY|syscall.O_NONBLOCK)
		if err != nil {
			// Skip vanished, unreadable, or symlink files without aborting the page.
			continue
		}
		info, statErr := f.Stat()
		if statErr != nil || !info.Mode().IsRegular() {
			_ = f.Close()
			continue
		}
		size := info.Size()
		if endOffset < 0 || endOffset > size {
			endOffset = size
		}
		if endOffset == 0 {
			_ = f.Close()
			continue
		}

		readErr := readLinesReverse(ctx, f, endOffset, func(line []byte, lineStart int64) bool {
			entry, ok := parseQueryLogLine(line)
			if !ok {
				return true
			}
			if wantZone != "" {
				if entry.Zone == nil || normalizeZoneFilter(*entry.Zone) != wantZone {
					return true
				}
			}
			found = append(found, locatedEntry{
				entry: entry,
				cursor: queryCursor{
					fileStartNS: fileStartNS,
					active:      qf.active,
					suffix:      qf.suffix,
					offset:      lineStart,
				},
			})
			return len(found) <= limit
		})
		_ = f.Close()
		if readErr != nil {
			return QueryPage{}, readErr
		}
		if len(found) > limit {
			break
		}
	}

	page := QueryPage{}
	if len(found) > limit {
		page.NextCursor = encodeQueryCursor(found[limit-1].cursor)
		found = found[:limit]
	}
	if len(found) > 0 {
		page.Items = make([]QueryEntry, len(found))
		for i := range found {
			page.Items[i] = found[i].entry
		}
	}
	return page, nil
}

func normalizeZoneFilter(z string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(z), "."))
}

func listQueryFiles(dir string) ([]queryFile, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read query log folder: %w", err)
	}
	var active *queryFile
	var rotated []queryFile
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		name := e.Name()
		if name == "query.log" {
			path := filepath.Join(dir, name)
			info, err := e.Info()
			if err != nil || info.Size() == 0 {
				continue
			}
			start := firstRecordTime(path, info.ModTime().UTC())
			active = &queryFile{path: path, active: true, start: start, suffix: 0}
			continue
		}
		base, start, suffix, ok := parseRotatedNameWithSuffix(name)
		if !ok || base != "query" {
			continue
		}
		rotated = append(rotated, queryFile{
			path:   filepath.Join(dir, name),
			active: false,
			start:  start.UTC().Truncate(time.Microsecond),
			suffix: suffix,
		})
	}
	slices.SortFunc(rotated, func(a, b queryFile) int {
		if !a.start.Equal(b.start) {
			if a.start.After(b.start) {
				return -1
			}
			return 1
		}
		if a.suffix != b.suffix {
			if a.suffix > b.suffix {
				return -1
			}
			return 1
		}
		return strings.Compare(b.path, a.path)
	})
	var out []queryFile
	if active != nil {
		out = append(out, *active)
	}
	out = append(out, rotated...)
	return out, nil
}

func parseRotatedNameWithSuffix(name string) (string, time.Time, int, bool) {
	for _, b := range fileBases {
		rest, ok := strings.CutPrefix(name, b+"-")
		if !ok {
			continue
		}
		rest, ok = strings.CutSuffix(rest, ".log")
		if !ok || len(rest) < len(rotatedLayout) {
			return "", time.Time{}, 0, false
		}
		suffix := 0
		if extra := rest[len(rotatedLayout):]; extra != "" {
			n, ok := strings.CutPrefix(extra, "-")
			v, err := strconv.ParseUint(n, 10, 31)
			if !ok || err != nil {
				return "", time.Time{}, 0, false
			}
			suffix = int(v)
		}
		t, err := time.Parse(rotatedLayout, rest[:len(rotatedLayout)])
		return b, t, suffix, err == nil
	}
	return "", time.Time{}, 0, false
}

func contextErr(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	return ctx.Err()
}

// readLinesReverse scans lines in [0, endOffset) from the end of f toward byte 0,
// invoking fn(line, lineStartOffset) for each non-empty line until fn returns false,
// ctx is canceled, or byte 0 is reached.
func readLinesReverse(ctx context.Context, f *os.File, endOffset int64, fn func(line []byte, lineStart int64) bool) error {
	const maxLineBuf = MaxRecordSize + 4096
	buf := make([]byte, queryReadChunkSize)
	pos := endOffset
	var carry []byte

	for pos > 0 {
		if err := contextErr(ctx); err != nil {
			return err
		}
		chunk := min(int64(len(buf)), pos)
		pos -= chunk
		n, err := f.ReadAt(buf[:chunk], pos)
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if int64(n) < chunk {
			// Concurrent truncation broke continuity with the higher block; drop stale carry.
			carry = nil
		}
		if n == 0 {
			continue
		}
		// Combine current chunk with any partial line carried from the higher block.
		data := make([]byte, n+len(carry))
		copy(data, buf[:n])
		copy(data[n:], carry)

		// Process complete lines from the end backwards.
		lineEnd := len(data)
		for i := len(data) - 1; i >= 0; i-- {
			if data[i] != '\n' {
				continue
			}
			if err := contextErr(ctx); err != nil {
				return err
			}
			line := trimCR(data[i+1 : lineEnd])
			if len(line) > 0 {
				lineStart := pos + int64(i+1)
				if !fn(line, lineStart) {
					return nil
				}
			}
			lineEnd = i
		}
		// Remaining prefix data[:lineEnd] continues into the earlier chunk (or is line 0 if pos == 0).
		if lineEnd > maxLineBuf {
			// Discard impossibly oversized corrupt line so memory stays bounded.
			carry = nil
		} else {
			carry = append(carry[:0], data[:lineEnd]...)
		}
	}
	if len(carry) > 0 {
		if err := contextErr(ctx); err != nil {
			return err
		}
		line := trimCR(carry)
		if len(line) > 0 {
			fn(line, 0)
		}
	}
	return nil
}

func trimCR(b []byte) []byte {
	return bytes.TrimSuffix(b, []byte{'\r'})
}

type rawQueryLine struct {
	Time       string   `json:"time"`
	Type       string   `json:"type"`
	Server     string   `json:"server"`
	Client     string   `json:"client"`
	Source     string   `json:"source"` // legacy fallback
	Port       int      `json:"port"`
	Transport  string   `json:"transport"`
	Zone       *string  `json:"zone"`
	Name       string   `json:"name"`
	QType      string   `json:"qtype"`
	AltType    string   `json:"_type"`
	Rcode      string   `json:"rcode"`
	Size       int      `json:"size"`
	DurationUS *int64   `json:"duration_us"`
	DurationMS *float64 `json:"duration_ms"`
	View       *string  `json:"view"`
	ECS        *string  `json:"ecs"`
}

func parseQueryLogLine(line []byte) (QueryEntry, bool) {
	var raw rawQueryLine
	if err := json.Unmarshal(line, &raw); err != nil {
		return QueryEntry{}, false
	}
	if raw.Type != "query" {
		return QueryEntry{}, false
	}
	ts, err := time.Parse(time.RFC3339Nano, raw.Time)
	if err != nil {
		return QueryEntry{}, false
	}
	client := raw.Client
	if client == "" {
		client = raw.Source
	}
	qtype := raw.QType
	if qtype == "" {
		qtype = raw.AltType
	}
	var durUS int64
	switch {
	case raw.DurationUS != nil:
		durUS = *raw.DurationUS
	case raw.DurationMS != nil:
		durUS = int64(*raw.DurationMS * 1000)
	}
	var zone *string
	if raw.Zone != nil && *raw.Zone != "" {
		z := *raw.Zone
		zone = &z
	}
	var view *string
	if raw.View != nil && *raw.View != "" {
		v := *raw.View
		view = &v
	}
	var ecs *string
	if raw.ECS != nil && *raw.ECS != "" {
		e := *raw.ECS
		ecs = &e
	}
	return QueryEntry{
		Time:       ts.UTC(),
		Server:     raw.Server,
		Client:     client,
		Port:       raw.Port,
		Transport:  raw.Transport,
		Zone:       zone,
		Name:       raw.Name,
		Type:       qtype,
		Rcode:      raw.Rcode,
		Size:       raw.Size,
		DurationUS: durUS,
		View:       view,
		ECS:        ecs,
	}, true
}
