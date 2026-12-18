package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestSite: the API has /api and everything below it, however it is written, and answers what it does not know with
// a problem; the page has the rest.
func TestSite(t *testing.T) {
	t.Parallel()
	x := newTester(t)
	site := Site(x.API, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }))
	for path, want := range map[string]int{
		"/api/v1/openapi.json": 200, "/api/v1/zones": 401,
		"/api": 404, "/api/": 404, "/api/v1": 404, "/api/v1/": 404, "/api/v1/nothing": 404, "/api/v2/zones": 404, "/api/index.html": 404,
		"/api/assets/index.js": 404, "//api/v1/zones": 404, "/x/../api/v1/zones": 404, "/./api": 404, "/%61pi/v1/zones": 404,
		"/api%2Fv1%2Fzones": 404, "/api/../zones": 404, "/api/%2e%2e/zones": 404,
		"/": 418, "/zones": 418, "/zones/api": 418, "/zones/api/v1": 418, "/apis": 418, "/api.example": 418, "/assets/api/x.js": 418,
	} {
		ask := func(method string) *httptest.ResponseRecorder {
			rec := httptest.NewRecorder()
			r := httptest.NewRequestWithContext(t.Context(), method, "http://127.0.0.1"+path, http.NoBody)
			r.RemoteAddr = "127.0.0.1:1234"
			site.ServeHTTP(rec, r)
			x.clock = x.clock.Add(time.Second)
			return rec
		}
		get := ask(http.MethodGet)
		if get.Code != want {
			t.Errorf("GET %s: %d, want %d", path, get.Code, want)
		}
		if kind := get.Header().Get("Content-Type"); (want == 401 || want == 404) && kind != "application/problem+json" {
			t.Errorf("GET %s: Content-Type %q", path, kind)
		}
		if post := ask(http.MethodPost); (post.Code == http.StatusTeapot) != (want == http.StatusTeapot) {
			t.Errorf("POST %s: %d", path, post.Code)
		}
	}

	// /dns-query goes to page when DoH is disabled, and to the API when enabled.
	// Unclean variants that normalize to /dns-query go to the API (which answers 404 problem+json)
	// rather than falling through to the web interface.
	askDoH := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1"+path, http.NoBody)
		r.RemoteAddr = "127.0.0.1:1234"
		site.ServeHTTP(rec, r)
		x.clock = x.clock.Add(time.Second)
		return rec
	}
	if rec := askDoH("/dns-query"); rec.Code != http.StatusTeapot {
		t.Errorf("GET /dns-query with DoH disabled: got %d, want 418", rec.Code)
	}
	x.DoH = &recordingDoH{}
	if rec := askDoH("/dns-query"); rec.Code != http.StatusBadRequest {
		t.Errorf("GET /dns-query without ?dns when DoH enabled: got %d, want 400", rec.Code)
	}
	for _, unclean := range []string{"/dns-query/", "//dns-query", "/x/../dns-query", "/./dns-query", "/%64ns-query"} {
		rec := askDoH(unclean)
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s with DoH enabled: got %d, want 404", unclean, rec.Code)
		}
		if kind := rec.Header().Get("Content-Type"); kind != "application/problem+json" {
			t.Errorf("GET %s with DoH enabled: Content-Type %q, want application/problem+json", unclean, kind)
		}
	}
	if rec := askDoH("/dns-query/x"); rec.Code != http.StatusTeapot {
		t.Errorf("GET /dns-query/x with DoH enabled: got %d, want 418", rec.Code)
	}
}
