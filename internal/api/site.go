package api

import (
	"net/http"
	"path"
	"strings"
)

// Site answers everything that arrives at the HTTP and HTTPS services: the API at /api and below it,
// RFC 8484 DNS over HTTPS at /dns-query when enabled on the API handler, and the web interface,
// which is page, at every other address. An address that is /api or /dns-query only once it is cleaned,
// such as //api/v1, /x/../api, //dns-query or /x/../dns-query, goes to the API too, which does not know
// it: whoever asks for the API or DoH never gets a page.
func Site(api, page http.Handler) http.Handler {
	doh, hasDoH := api.(interface{ DoHEnabled() bool })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cleaned := path.Clean("/" + r.URL.Path)
		if hasDoH && doh.DoHEnabled() && (r.URL.EscapedPath() == dohPath || cleaned == dohPath) {
			api.ServeHTTP(w, r)
			return
		}
		if ofAPI(r.URL.Path) || ofAPI(cleaned) {
			api.ServeHTTP(w, r)
			return
		}
		page.ServeHTTP(w, r)
	})
}

func ofAPI(path string) bool { return path == "/api" || strings.HasPrefix(path, "/api/") }
