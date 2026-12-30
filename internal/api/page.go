package api

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

const (
	defaultPage   = 100
	maxPage       = 1000
	maxPageNumber = 1000000
	// pageSize ends a page before its limit, when its items are large.
	pageSize = 1 << 20
	// markSize is how much of the digest of a list its cursors have.
	markSize = 8
)

// pageQuery are the parameters of every cursor-only list.
var pageQuery = []string{"cursor", "limit"}

// pageQueryExtended are the parameters of F22 lists supporting numbered pagination, all mode, and cursor pagination.
var pageQueryExtended = []string{"page", "per_page", "cursor", "limit"}

// page is a part of a cursor-only list.
type page struct {
	Items      []json.RawMessage `json:"items"`
	NextCursor *string           `json:"next_cursor"`
}

// paginatedPage is a part of an F22 list supporting cursor, numbered, and all pagination modes (specs/024 §1).
type paginatedPage struct {
	Items      []json.RawMessage `json:"items"`
	NextCursor *string           `json:"next_cursor"`
	TotalCount int               `json:"total_count"`
	Page       *int              `json:"page,omitempty"`
	PerPage    *int              `json:"per_page,omitempty"`
	TotalPages *int              `json:"total_pages,omitempty"`
	Truncated  bool              `json:"truncated"`
}

type pageSpec struct {
	limit     int
	all       bool
	numbered  bool
	hasCursor bool
	page      int
	last      string
}

func calcTotalPages(totalCount, perPage int) int {
	if totalCount <= 0 || perPage <= 0 {
		return 0
	}
	return (totalCount + perPage - 1) / perPage
}

func parsePageSizeParam(name, text string, maxLimit int, allowAll bool) (val int, isAll bool, err error) {
	if allowAll && text == "all" {
		return 0, true, nil
	}
	n, err := strconv.Atoi(text)
	if err != nil || n < 1 || n > maxLimit || text != strconv.Itoa(n) {
		if allowAll {
			return 0, false, malformed(fmt.Sprintf("%s must be from 1 to %d or all.", name, maxLimit))
		}
		return 0, false, malformed(fmt.Sprintf("%s must be from 1 to %d.", name, maxLimit))
	}
	return n, false, nil
}

// paginatedPageOf parses page, per_page, cursor, and limit parameters with strict mutual-exclusion
// and conflict checks (specs/024 §1).
func (r *request) paginatedPageOf(defaultLimit, maxLimit int, allowAll bool) (pageSpec, error) {
	hasPage := r.query.Has("page")
	hasPerPage := r.query.Has("per_page")
	hasCursor := r.query.Has("cursor")
	hasLimit := r.query.Has("limit")

	if hasPage && hasCursor {
		return pageSpec{}, malformed("page and cursor cannot be used together.")
	}

	pageNum := 1
	if hasPage {
		text := r.query.Get("page")
		n, err := strconv.Atoi(text)
		if err != nil || n < 1 || n > maxPageNumber || text != strconv.Itoa(n) {
			return pageSpec{}, malformed(fmt.Sprintf("page must be from 1 to %d.", maxPageNumber))
		}
		pageNum = n
	}

	var limitVal, perPageVal int
	var limitAll, perPageAll bool
	var err error
	if hasLimit {
		if limitVal, limitAll, err = parsePageSizeParam("limit", r.query.Get("limit"), maxLimit, allowAll); err != nil {
			return pageSpec{}, err
		}
	}
	if hasPerPage {
		if perPageVal, perPageAll, err = parsePageSizeParam("per_page", r.query.Get("per_page"), maxLimit, allowAll); err != nil {
			return pageSpec{}, err
		}
	}
	if hasLimit && hasPerPage && (limitAll != perPageAll || limitVal != perPageVal) {
		return pageSpec{}, malformed("limit and per_page cannot disagree.")
	}

	isAll := false
	limit := defaultLimit
	switch {
	case hasPerPage:
		isAll, limit = perPageAll, perPageVal
	case hasLimit:
		isAll, limit = limitAll, limitVal
	}

	if isAll && hasCursor {
		return pageSpec{}, malformed("cursor cannot be used when limit or per_page is all.")
	}
	if isAll && hasPage && pageNum > 1 {
		return pageSpec{}, malformed("page must be 1 when limit or per_page is all.")
	}

	var last string
	if hasCursor {
		data, err := base64.RawURLEncoding.Strict().DecodeString(r.query.Get("cursor"))
		if err != nil || len(data) <= markSize || string(data[:markSize]) != r.listMark() {
			return pageSpec{}, newProblem("invalid_cursor", "The cursor is not of this list. Read it from the start.")
		}
		last = string(data[markSize:])
	}

	return pageSpec{
		limit:     limit,
		all:       isAll,
		numbered:  hasPage || (hasPerPage && !hasCursor),
		hasCursor: hasCursor,
		page:      pageNum,
		last:      last,
	}, nil
}

// listPaginated returns a slice of items using cursor, numbered, or all pagination modes (specs/024 §1).
// In all mode, up to a.maxAllItems() items are returned without the 1 MiB pageSize cutoff, setting
// truncated=true when total_count exceeds the configured ceiling.
func listPaginated[T any](a *API, r *request, items []T, key func(T) string, view func(T) any) (reply, error) {
	spec, err := r.paginatedPageOf(defaultPage, maxPage, true)
	if err != nil {
		return reply{}, err
	}
	totalCount := len(items)
	out := paginatedPage{Items: []json.RawMessage{}, TotalCount: totalCount}

	switch {
	case spec.all:
		capLimit := a.maxAllItems()
		take := min(totalCount, capLimit)
		out.Truncated = totalCount > capLimit
		out.Items = make([]json.RawMessage, 0, take)
		for _, item := range items[:take] {
			data, err := json.Marshal(view(item))
			if err != nil {
				return reply{}, err
			}
			out.Items = append(out.Items, data)
		}
		p1 := 1
		pp := len(out.Items)
		tp := 0
		if totalCount > 0 {
			tp = 1
		}
		out.Page, out.PerPage, out.TotalPages = &p1, &pp, &tp
		return reply{body: out}, nil

	case spec.numbered:
		p := spec.page
		pp := spec.limit
		tp := calcTotalPages(totalCount, pp)
		out.Page, out.PerPage, out.TotalPages = &p, &pp, &tp
		if spec.page-1 <= totalCount/spec.limit {
			offset := (spec.page - 1) * spec.limit
			if offset < totalCount {
				end := min(offset+spec.limit, totalCount)
				out.Items = make([]json.RawMessage, 0, end-offset)
				for _, item := range items[offset:end] {
					data, err := json.Marshal(view(item))
					if err != nil {
						return reply{}, err
					}
					out.Items = append(out.Items, data)
				}
				if end < totalCount && len(out.Items) > 0 {
					next := r.cursor(key(items[end-1]))
					out.NextCursor = &next
				}
			}
		}
		return reply{body: out}, nil

	default:
		start := 0
		if spec.hasCursor {
			var found bool
			start, found = slices.BinarySearchFunc(items, spec.last, func(item T, last string) int { return strings.Compare(key(item), last) })
			if found {
				start++
			}
		}
		size := 0
		cutBySize := false
		for i, item := range items[start:] {
			if i == spec.limit || size >= pageSize {
				if i < spec.limit && size >= pageSize {
					cutBySize = true
				}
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
		if !spec.hasCursor && !cutBySize {
			p1 := 1
			pp := spec.limit
			tp := calcTotalPages(totalCount, pp)
			out.Page, out.PerPage, out.TotalPages = &p1, &pp, &tp
		}
		return reply{body: out}, nil
	}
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
		if name != "cursor" && name != "limit" && name != "page" && name != "per_page" {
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
