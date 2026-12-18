package api

import (
	"net/http"
	"path"
	"strings"
)

// Site answers everything that arrives at the HTTP and HTTPS services: the API at /api and below it,
// RFC 8484 DNS over HTTPS at /dns-query when enabled on the API handler, and the web interface,
// which is page, at every other address. An address that is /api only once it is cleaned, such as
// //api/v1 or /x/../api, goes to the API too, which does not know it: whoever asks for the API never gets a page.
func Site(api, page http.Handler) http.Handler {
	doh, hasDoH := api.(interface{ DoHEnabled() bool })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hasDoH && doh.DoHEnabled() && r.URL.EscapedPath() == dohPath {
			api.ServeHTTP(w, r)
			return
		}
		if ofAPI(r.URL.Path) || ofAPI(path.Clean("/"+r.URL.Path)) {
			api.ServeHTTP(w, r)
			return
		}
		page.ServeHTTP(w, r)
	})
}

func ofAPI(path string) bool { return path == "/api" || strings.HasPrefix(path, "/api/") }
