package api

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

const (
	defaultPage = 100
	maxPage     = 1000
	// pageSize ends a page before its limit, when its items are large.
	pageSize = 1 << 20
	// markSize is how much of the digest of a list its cursors have.
	markSize = 8
)

// pageQuery are the parameters of every list.
var pageQuery = []string{"cursor", "limit"}

// page is a part of a list.
type page struct {
	Items      []json.RawMessage `json:"items"`
	NextCursor *string           `json:"next_cursor"`
}

// listPage returns the page of a list that the request asks for. The list is in the order of the keys of its
// items, which are unique, compared byte by byte: a page goes on after the last key of the one before, whatever
// was created or deleted meanwhile.
func listPage[T any](r *request, items []T, key func(T) string, view func(T) any) (reply, error) {
	limit, last, err := r.pageOf()
	if err != nil {
		return reply{}, err
	}
	start, found := slices.BinarySearchFunc(items, last, func(item T, last string) int { return strings.Compare(key(item), last) })
	if found {
		start++
	}
	out, size := page{Items: []json.RawMessage{}}, 0
	for i, item := range items[start:] {
		if i == limit || size >= pageSize {
			next := r.cursor(key(items[start+i-1]))
			out.NextCursor = &next
			break
		}
		data, err := json.Marshal(view(item))
		if err != nil {
			return reply{}, err
		}
		size += len(data)
		out.Items = append(out.Items, data)
	}
	return reply{body: out}, nil
}

// pageOf returns the limit of the page, and the key that it comes after; "" is the start.
func (r *request) pageOf() (limit int, last string, err error) {
	limit = defaultPage
	if r.query.Has("limit") {
		text := r.query.Get("limit")
		limit, err = strconv.Atoi(text)
		if err != nil || limit < 1 || limit > maxPage || text != strconv.Itoa(limit) {
			return 0, "", malformed("limit must be from 1 to 1000.")
		}
	}
	if !r.query.Has("cursor") {
		return limit, "", nil
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(r.query.Get("cursor"))
	if err != nil || len(data) <= markSize || string(data[:markSize]) != r.listMark() {
		return 0, "", newProblem("invalid_cursor", "The cursor is not of this list. Read it from the start.")
	}
	return limit, string(data[markSize:]), nil
}

func (r *request) cursor(key string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(r.listMark() + key))
}

// listMark tells a list, with its filters, from the others.
func (r *request) listMark() string {
	filters := url.Values{}
	for name, values := range r.query {
		if name != "cursor" && name != "limit" {
			filters[name] = values
		}
	}
	h := sha256.New()
	for _, text := range append([]string{r.route.method, r.route.path, filters.Encode()}, r.params...) {
		_, _ = h.Write([]byte(strconv.Itoa(len(text)) + ":" + text)) // a hash never fails
	}
	return string(h.Sum(nil)[:markSize])
}

// nameKey returns a key whose order, byte by byte, is the canonical one of the names (RFC 4034, section 6.1): the
// labels from the last one to the first. It has at most 510 bytes, which fit a cursor.
func nameKey(n dns.Name) string {
	var labels []string
	for wire := string(n.Lower().AppendWire(nil)); len(wire) > 1; wire = wire[1+int(wire[0]):] {
		labels = append(labels, wire[1:][:wire[0]])
	}
	var key strings.Builder
	for _, label := range slices.Backward(labels) {
		for i := range len(label) {
			// Zero ends a label, so that the shorter one comes first.
			if c := label[i]; c <= 1 {
				key.WriteByte(1)
				key.WriteByte(c + 1)
			} else {
				key.WriteByte(c)
			}
		}
		key.WriteByte(0)
	}
	return key.String()
}

// nameText writes a name as the contract says: in lower case, and without the final dot.
func nameText(n dns.Name) string {
	if n.IsRoot() {
		return "."
	}
	return strings.TrimSuffix(n.Lower().String(), ".")
}
