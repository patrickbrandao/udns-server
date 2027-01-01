package api

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/api/contract"
)

// specRoutes is the table of specs/009, with the role written there (— is none, qualquer is any) and the
// methods that a route without one in the table needs. The routes added to it are at the end.
const specRoutes = `
POST /session none
DELETE /session none
GET /me any
PUT /me/password any
GET /zones viewer
POST /zones administrator
DELETE /zones/{zone} administrator
GET /zones/{zone} viewer
GET /zones/{zone}/rrsets viewer
PUT /zones/{zone}/rrsets/{name}/{type} editor
DELETE /zones/{zone}/rrsets/{name}/{type} editor
POST /zones/{zone}/batches editor
GET /zones/{zone}/history viewer
POST /zones/{zone}/restore editor
GET /zones/{zone}/dnssec viewer
POST /zones/{zone}/dnssec/{action} administrator
PUT /zones/{zone}/query-log administrator
PUT /zones/{zone}/ecs administrator
PUT /zones/{zone}/options administrator
PUT /zones/{zone}/transfer administrator
GET /zones/{zone}/transfer-status viewer
POST /zones/{zone}/resync administrator
POST /zones/{zone}/notify administrator
GET /zones/{zone}/catalog-members viewer
POST /zones/{zone}/catalog-members editor
DELETE /zones/{zone}/catalog-members/{member} editor
GET /zones/{zone}/tsig-keys editor
POST /zones/{zone}/tsig-keys editor
DELETE /zones/{zone}/tsig-keys/{key} editor
GET /tokens any
POST /tokens any
DELETE /tokens/{token} any
GET /users administrator
POST /users administrator
GET /users/{user} administrator
PATCH /users/{user} administrator
DELETE /users/{user} administrator
GET /users/{user}/permissions administrator
GET /users/{user}/permissions/{zone} administrator
PUT /users/{user}/permissions/{zone} administrator
DELETE /users/{user}/permissions/{zone} administrator
GET /users/{user}/group-permissions administrator
GET /users/{user}/group-permissions/{group} administrator
PUT /users/{user}/group-permissions/{group} administrator
DELETE /users/{user}/group-permissions/{group} administrator
GET /tenants viewer
POST /tenants administrator
GET /tenants/{tenant} viewer
PUT /tenants/{tenant} administrator
DELETE /tenants/{tenant} administrator
GET /tenants/{tenant}/members administrator
GET /tenants/{tenant}/members/{user} administrator
PUT /tenants/{tenant}/members/{user} administrator
DELETE /tenants/{tenant}/members/{user} administrator
GET /servers administrator
DELETE /servers/{server} administrator
GET /debug administrator
PUT /debug administrator
GET /audit administrator
GET /access-log administrator
GET /openapi.json none
GET /status any
GET /zones/{zone}/rrsets/{name}/{type} viewer
GET /query-log administrator
PUT /query-log administrator
GET /query-log/entries administrator
GET /query-log/export administrator
GET /zones/{zone}/views viewer
POST /zones/{zone}/views administrator
GET /zones/{zone}/views/{view} viewer
PUT /zones/{zone}/views/{view} administrator
DELETE /zones/{zone}/views/{view} administrator
POST /zones/{zone}/import editor
GET /zones/{zone}/export viewer
POST /zones/{zone}/clone administrator
POST /tools/tlsa-from-pem any
GET /record-groups viewer
POST /record-groups administrator
GET /record-groups/{group} viewer
PUT /record-groups/{group} administrator
DELETE /record-groups/{group} administrator
GET /record-groups/{group}/rrsets viewer
PUT /record-groups/{group}/rrsets/{name}/{type} administrator
DELETE /record-groups/{group}/rrsets/{name}/{type} administrator
POST /record-groups/{group}/batches administrator
GET /record-groups/{group}/zones viewer
POST /record-groups/{group}/attach editor
POST /record-groups/{group}/detach editor
GET /record-groups/{group}/history viewer
POST /record-groups/{group}/restore administrator
POST /session/reauthenticate any
POST /zones/{zone}/dnssec/keys/import administrator
POST /zones/{zone}/dnssec/keys/{key}/export administrator
PUT /zones/{zone}/tsig-keys/{key} editor
POST /zones/{zone}/tsig-keys/{key}/rotate editor
POST /zones/{zone}/tsig-keys/{key}/export editor
GET /keys viewer
GET /keys/dnssec viewer
GET /keys/tsig viewer
GET /keys/tls administrator
PUT /keys/tls/certificate administrator
POST /keys/tls/csr administrator
DELETE /keys/tls/csr administrator
POST /keys/tls/export administrator
POST /keys/tls/acme/renew administrator
POST /keys/tls/acme/roll-account-key administrator
GET /keys/system administrator
POST /keys/system/generate-secret administrator
POST /keys/system/rotate-master-key administrator
GET /zones/{zone}/generate viewer
POST /zones/{zone}/generate administrator
POST /zones/{zone}/generate/preview viewer
PUT /zones/{zone}/generate/{id} administrator
DELETE /zones/{zone}/generate/{id} administrator
GET /tree viewer
GET /tree/zone/{zone} viewer
GET /tree/group/{group} viewer
GET /search/records viewer
GET /zones/{zone}/certificate viewer
DELETE /zones/{zone}/certificate administrator
GET /zones/{zone}/certificate/bundle administrator
GET /zones/{zone}/certificate/files/{file} viewer
PUT /zones/{zone}/certificate/config administrator
POST /zones/{zone}/certificate/renew administrator
POST /zones/{zone}/certificate/revoke administrator
PUT /zones/{zone}/certificate/upload administrator
GET /zones/{zone}/certificate/history viewer
GET /zones/{zone}/certificate/history/{version} viewer
GET /zones/{zone}/certificates viewer
POST /zones/{zone}/certificates administrator
GET /zones/{zone}/certificates/{cert} viewer
PUT /zones/{zone}/certificates/{cert} administrator
DELETE /zones/{zone}/certificates/{cert} administrator
GET /zones/{zone}/certificates/{cert}/bundle administrator
GET /zones/{zone}/certificates/{cert}/files/{file} viewer
POST /zones/{zone}/certificates/{cert}/renew administrator
POST /zones/{zone}/certificates/{cert}/revoke administrator
PUT /zones/{zone}/certificates/{cert}/upload administrator
GET /zones/{zone}/certificates/{cert}/history viewer
GET /zones/{zone}/certificates/{cert}/history/{version} viewer
GET /zones/{zone}/keys viewer
POST /zones/{zone}/keys administrator
GET /zones/{zone}/keys/{key} viewer
PUT /zones/{zone}/keys/{key} administrator
DELETE /zones/{zone}/keys/{key} administrator
POST /zones/{zone}/keys/{key}/rotate administrator
GET /zones/{zone}/keys/{key}/versions viewer
GET /zones/{zone}/keys/{key}/versions/{version}/private administrator
POST /zones/{zone}/keys/{key}/versions/{version}/export administrator
POST /zones/{zone}/keys/{key}/csr administrator
GET /keys/zone-certificates viewer
GET /keys/zone-certificates/profiles viewer
POST /keys/zone-certificates/accounts/{profile}/roll-key administrator
GET /keys/managed viewer
POST /keys/managed administrator
GET /keys/managed/{key} administrator
PUT /keys/managed/{key} administrator
DELETE /keys/managed/{key} administrator
POST /keys/managed/{key}/rotate administrator
GET /keys/managed/{key}/versions administrator
GET /keys/managed/{key}/versions/{version}/private administrator
POST /keys/managed/{key}/versions/{version}/export administrator
POST /keys/managed/{key}/csr administrator
`

func TestContractHasTheRoutesOfTheSpec(t *testing.T) {
	c, err := contract.Load(Contract())
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, len(c.Operations))
	for i, o := range c.Operations {
		got[i] = fmt.Sprintf("%s %s %s", o.Method, o.Path, o.MinimumRole)
	}
	want := strings.Split(strings.TrimSpace(specRoutes), "\n")
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// Examples never have the name or the address of somebody (RFC 2606, RFC 5737 and RFC 3849).
func TestContractHasOnlyReservedNames(t *testing.T) {
	text := string(Contract())
	for _, address := range regexp.MustCompile(`\b\d{1,3}(\.\d{1,3}){3}\b`).FindAllString(text, -1) {
		if !regexp.MustCompile(`^(192\.0\.2|198\.51\.100|203\.0\.113|25\.2\.0)\.`).MatchString(address) {
			t.Errorf("the address %s is not reserved for examples", address)
		}
	}
	for _, name := range regexp.MustCompile(`(?i)\b([a-z0-9-]+)\.(com|net|org|io|dev|br)\b`).FindAllString(text, -1) {
		if !strings.HasPrefix(strings.ToLower(name), "example.") {
			t.Errorf("the name %s is not reserved for examples", name)
		}
	}
	for _, address := range regexp.MustCompile(`\b[0-9a-f]{1,4}(:[0-9a-f]{0,4}){2,7}`).FindAllString(text, -1) {
		if !strings.HasPrefix(address, "2001:db8:") && !regexp.MustCompile(`^\d\d:\d\d:\d\d$`).MatchString(address) {
			t.Errorf("the address %s is not reserved for examples", address)
		}
	}
}
