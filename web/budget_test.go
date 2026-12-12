package web

import (
	"net/http"
	"regexp"
	"testing"
)

// firstLoadBudget is the most the first access may transfer, compressed (specs/011, RNF-01).
const firstLoadBudget = 500 * 1000

var linkedFile = regexp.MustCompile(`(?:src|href)="(/[^"]+)"`)

// TestFirstLoadBudget sums the compressed size of index.html and of every file it links,
// as served by Handler. It runs only when the interface is built.
func TestFirstLoadBudget(t *testing.T) {
	t.Parallel()
	if !Built() {
		t.Skip("web/dist not built")
	}
	h := Handler()
	gzip := map[string]string{"Accept-Encoding": "gzip"}

	index := get(t, h, "/", gzip)
	total := index.Body.Len()
	html := string(decoded(t, index))
	for _, m := range linkedFile.FindAllStringSubmatch(html, -1) {
		rec := get(t, h, m[1], gzip)
		if rec.Code != http.StatusOK {
			t.Errorf("%s: status %d", m[1], rec.Code)
		}
		t.Logf("%s: %d bytes", m[1], rec.Body.Len())
		total += rec.Body.Len()
	}
	t.Logf("first access: %d bytes compressed (budget %d)", total, firstLoadBudget)
	if total > firstLoadBudget {
		t.Errorf("first access transfers %d bytes compressed, above the budget of %d", total, firstLoadBudget)
	}
}
