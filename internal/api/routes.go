package api

import (
	"net/http"
	"strings"

	"github.com/patrickbrandao/udns-server/internal/auth"
)

// allRoutes returns the operations that this version has. The ones that it does not have yet are in the list pending,
// in the tests: their paths answer as the ones that do not exist.
func (a *API) allRoutes() []route {
	const get, post, put, patch, del = http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete
	const admin = auth.Administrator
	routes := []route{
		{method: get, path: "/openapi.json", credentials: noCredential, handle: getContract},

		{method: post, path: "/session", credentials: noCredential, signIn: true, body: maxSignIn, handle: a.signIn},
		{method: del, path: "/session", credentials: noCredential, handle: a.signOut},
		{method: get, path: "/me", temporary: true, handle: getMe},
		{method: put, path: "/me/password", credentials: sessionOnly, temporary: true, body: maxSignIn, handle: a.changeOwnPassword},

		{method: get, path: "/status", quiet: true, handle: a.getStatus},

		{method: get, path: "/tokens", credentials: sessionOnly, query: pageQuery, handle: a.listTokens},
		{method: post, path: "/tokens", credentials: sessionOnly, body: maxBody, handle: a.createToken},
		{method: del, path: "/tokens/{token}", credentials: sessionOnly, version: needsVersion, handle: a.deleteToken},

		{method: get, path: "/users", role: admin, query: pageQuery, handle: a.listUsers},
		{method: post, path: "/users", role: admin, body: maxBody, handle: a.createUser},
		{method: get, path: "/users/{user}", role: admin, handle: a.getUser},
		{method: patch, path: "/users/{user}", role: admin, version: needsVersion, body: maxBody, handle: a.updateUser},
		{method: del, path: "/users/{user}", role: admin, version: needsVersion, handle: a.deleteUser},
		{method: get, path: "/users/{user}/permissions", role: admin, query: pageQuery, handle: a.listPermissions},
		{method: put, path: "/users/{user}/permissions/{zone}", role: admin, version: versionOrNew, body: maxBody, handle: a.putPermission},
		{method: del, path: "/users/{user}/permissions/{zone}", role: admin, version: needsVersion, handle: a.deletePermission},
	}
	for i := range routes {
		routes[i].segments = strings.Split(routes[i].path[1:], "/")
	}
	return routes
}

func getContract(*request) (reply, error) { return reply{body: contractJSON}, nil }
