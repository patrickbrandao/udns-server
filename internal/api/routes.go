package api

import (
	"net/http"
	"strings"

	"github.com/patrickbrandao/udns-server/internal/auth"
)

// allRoutes returns all 163 operations of the contract.
func (a *API) allRoutes() []route {
	const get, post, put, patch, del = http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete
	const admin = auth.Administrator
	routes := []route{
		{method: get, path: "/openapi.json", credentials: noCredential, handle: getContract},

		{method: post, path: "/session", credentials: noCredential, signIn: true, body: maxSignIn, handle: a.signIn},
		{method: del, path: "/session", credentials: noCredential, handle: a.signOut},
		{method: post, path: "/session/reauthenticate", credentials: sessionOnly, signIn: true, body: maxSignIn, handle: a.reauthenticateSession},
		{method: get, path: "/me", temporary: true, handle: a.getMe},
		{method: put, path: "/me/password", credentials: sessionOnly, temporary: true, body: maxSignIn, handle: a.changeOwnPassword},

		{method: get, path: "/status", quiet: true, handle: a.getStatus},
		{method: post, path: "/tools/tlsa-from-pem", body: maxTLSABody, handle: a.tlsaFromPEM},

		{method: get, path: "/zones", role: auth.Viewer, credentials: anyCredential, query: listsExtended("search", "query_log", "fields"), handle: a.listZones},
		{method: post, path: "/zones", role: admin, tenantAdminAllowed: true, body: maxBody, handle: a.createZones},
		{method: get, path: "/zones/{zone}", role: auth.Viewer, credentials: anyCredential, handle: a.getZone},
		{method: del, path: "/zones/{zone}", role: admin, action: auth.ManageZone, version: needsVersion, handle: a.deleteZone},
		{method: post, path: "/zones/{zone}/import", role: auth.Editor, query: []string{"dry_run", "view"}, body: maxBody, handle: a.importZone},
		{method: get, path: "/zones/{zone}/export", role: auth.Viewer, query: []string{"view"}, handle: a.exportZone},
		{method: post, path: "/zones/{zone}/clone", role: admin, action: auth.ManageZone, body: maxBody, handle: a.cloneZone},
		{method: get, path: "/zones/{zone}/views", role: auth.Viewer, handle: a.listViews},
		{method: post, path: "/zones/{zone}/views", role: admin, action: auth.ManageViews, body: maxBody, handle: a.createView},
		{method: get, path: "/zones/{zone}/views/{view}", role: auth.Viewer, handle: a.getView},
		{method: put, path: "/zones/{zone}/views/{view}", role: admin, action: auth.ManageViews, version: needsVersion, body: maxBody, handle: a.putView},
		{method: del, path: "/zones/{zone}/views/{view}", role: admin, action: auth.ManageViews, version: needsVersion, handle: a.deleteView},
		{method: get, path: "/zones/{zone}/generate", role: auth.Viewer, query: []string{"view"}, handle: a.listGenerateRules},
		{method: post, path: "/zones/{zone}/generate", role: admin, action: auth.ManageGenerate, query: []string{"view", "dry_run"}, body: maxBody, handle: a.createGenerateRule},
		{method: post, path: "/zones/{zone}/generate/preview", role: auth.Viewer, query: []string{"view"}, body: maxBody, handle: a.previewGenerateRule},
		{method: put, path: "/zones/{zone}/generate/{id}", role: admin, action: auth.ManageGenerate, query: []string{"view"}, version: needsVersion, body: maxBody, handle: a.updateGenerateRule},
		{method: del, path: "/zones/{zone}/generate/{id}", role: admin, action: auth.ManageGenerate, query: []string{"view"}, version: optionalVersion, handle: a.deleteGenerateRule},
		{method: get, path: "/zones/{zone}/rrsets", role: auth.Viewer, credentials: anyCredential,
			query: listsExtended("name", "type", "search", "active", "view", "include_inherited"), handle: a.listRRsets},
		{method: get, path: "/zones/{zone}/rrsets/{name}/{type}", role: auth.Viewer, credentials: anyCredential,
			query: []string{"view"}, handle: a.getRRset},
		{method: put, path: "/zones/{zone}/rrsets/{name}/{type}", role: auth.Editor, credentials: anyCredential,
			query: []string{"view"}, version: versionOrNew, body: maxBody, handle: a.putRRset},
		{method: del, path: "/zones/{zone}/rrsets/{name}/{type}", role: auth.Editor, credentials: anyCredential,
			query: []string{"view"}, version: needsVersion, handle: a.deleteRRset},
		{method: post, path: "/zones/{zone}/batches", role: auth.Editor, credentials: anyCredential,
			query: []string{"dry_run", "view"}, body: maxBody, handle: a.createBatch},
		{method: get, path: "/zones/{zone}/history", role: auth.Viewer, query: lists("name", "type", "view"), handle: a.listHistory},
		{method: post, path: "/zones/{zone}/restore", role: auth.Editor, query: []string{"dry_run", "view"}, version: unlessDryRun,
			body: maxBody, handle: a.restoreZone},
		{method: get, path: "/zones/{zone}/dnssec", role: auth.Viewer, handle: a.getDNSSEC},
		{method: post, path: "/zones/{zone}/dnssec/{action}", role: admin, action: auth.ManageDNSSEC, version: needsVersion, body: maxBody, handle: a.actOnDNSSEC},
		{method: post, path: "/zones/{zone}/dnssec/keys/import", role: admin, action: auth.ManageDNSSECKeys, version: needsVersion, body: maxBody, handle: a.importDNSSECKey},
		{method: post, path: "/zones/{zone}/dnssec/keys/{key}/export", role: admin, action: auth.ExportDNSSECKey, body: maxSignIn, handle: a.exportDNSSECKey},
		{method: put, path: "/zones/{zone}/query-log", role: admin, action: auth.ManageOptions, version: needsVersion, body: maxBody, handle: a.setZoneQueryLog},
		{method: put, path: "/zones/{zone}/ecs", role: admin, action: auth.ManageOptions, version: needsVersion, body: maxBody, handle: a.setZoneECS},
		{method: put, path: "/zones/{zone}/options", role: admin, action: auth.ManageOptions, version: needsVersion, body: maxBody, handle: a.setZoneOptions},
		{method: put, path: "/zones/{zone}/transfer", role: admin, action: auth.ManageTransfers, version: needsVersion, body: maxBody, handle: a.setZoneTransfer},
		{method: get, path: "/zones/{zone}/transfer-status", role: auth.Viewer, handle: a.getZoneTransferStatus},
		{method: post, path: "/zones/{zone}/resync", role: admin, action: auth.ManageTransfers, handle: a.resyncZone},
		{method: post, path: "/zones/{zone}/notify", role: admin, action: auth.ManageTransfers, handle: a.notifyZone},
		{method: get, path: "/zones/{zone}/catalog-members", role: auth.Viewer, handle: a.listCatalogMembers},
		{method: post, path: "/zones/{zone}/catalog-members", role: auth.Editor, version: needsVersion, body: maxBody, handle: a.addCatalogMember},
		{method: del, path: "/zones/{zone}/catalog-members/{member}", role: auth.Editor, version: needsVersion, handle: a.deleteCatalogMember},
		{method: get, path: "/zones/{zone}/tsig-keys", role: auth.Editor, action: auth.ReadTSIGKeys, query: pageQuery, handle: a.listTSIGKeys},
		{method: post, path: "/zones/{zone}/tsig-keys", role: auth.Editor, action: auth.ManageTSIGKeys, body: maxBody, handle: a.createTSIGKey},
		{method: put, path: "/zones/{zone}/tsig-keys/{key}", role: auth.Editor, action: auth.ManageTSIGKeys, version: needsVersion, body: maxBody, handle: a.updateTSIGKey},
		{method: del, path: "/zones/{zone}/tsig-keys/{key}", role: auth.Editor, action: auth.ManageTSIGKeys, version: needsVersion, handle: a.deleteTSIGKey},
		{method: post, path: "/zones/{zone}/tsig-keys/{key}/rotate", role: auth.Editor, action: auth.ManageTSIGKeys, version: needsVersion, body: maxSignIn, handle: a.rotateTSIGKey},
		{method: post, path: "/zones/{zone}/tsig-keys/{key}/export", role: auth.Editor, action: auth.ExportTSIGKey, body: maxSignIn, handle: a.exportTSIGKey},

		{method: get, path: "/tokens", credentials: sessionOnly, query: pageQuery, handle: a.listTokens},
		{method: post, path: "/tokens", credentials: sessionOnly, body: maxSignIn, handle: a.createToken},
		{method: del, path: "/tokens/{token}", credentials: sessionOnly, version: needsVersion, handle: a.deleteToken},

		{method: get, path: "/users", role: admin, query: pageQuery, handle: a.listUsers},
		{method: post, path: "/users", role: admin, credentials: sessionOnly, body: maxBody, handle: a.createUser},
		{method: get, path: "/users/{user}", role: admin, handle: a.getUser},
		{method: patch, path: "/users/{user}", role: admin, credentials: sessionOnly, version: needsVersion, body: maxBody, handle: a.updateUser},
		{method: del, path: "/users/{user}", role: admin, credentials: sessionOnly, version: needsVersion, handle: a.deleteUser},
		{method: get, path: "/users/{user}/permissions", role: admin, tenantAdminAllowed: true, query: pageQuery, handle: a.listPermissions},
		{method: get, path: "/users/{user}/permissions/{zone}", role: admin, tenantAdminAllowed: true, handle: a.getPermission},
		{method: put, path: "/users/{user}/permissions/{zone}", role: admin, tenantAdminAllowed: true, credentials: sessionOnly, version: versionOrNew,
			body: maxBody, handle: a.putPermission},
		{method: del, path: "/users/{user}/permissions/{zone}", role: admin, tenantAdminAllowed: true, credentials: sessionOnly, version: needsVersion, handle: a.deletePermission},
		{method: get, path: "/users/{user}/group-permissions", role: admin, tenantAdminAllowed: true, query: pageQuery, handle: a.listGroupPermissions},
		{method: get, path: "/users/{user}/group-permissions/{group}", role: admin, tenantAdminAllowed: true, handle: a.getGroupPermission},
		{method: put, path: "/users/{user}/group-permissions/{group}", role: admin, tenantAdminAllowed: true, credentials: sessionOnly, version: versionOrNew,
			body: maxBody, handle: a.setGroupPermission},
		{method: del, path: "/users/{user}/group-permissions/{group}", role: admin, tenantAdminAllowed: true, credentials: sessionOnly, version: needsVersion, handle: a.deleteGroupPermission},

		{method: get, path: "/tenants", role: auth.Viewer, query: pageQuery, handle: a.listTenants},
		{method: post, path: "/tenants", role: admin, credentials: sessionOnly, body: maxBody, handle: a.createTenant},
		{method: get, path: "/tenants/{tenant}", role: auth.Viewer, handle: a.getTenant},
		{method: put, path: "/tenants/{tenant}", role: admin, credentials: sessionOnly, version: needsVersion, body: maxBody, handle: a.updateTenant},
		{method: del, path: "/tenants/{tenant}", role: admin, credentials: sessionOnly, query: []string{"force"}, version: needsVersion, handle: a.deleteTenant},
		{method: get, path: "/tenants/{tenant}/members", role: admin, tenantAdminAllowed: true, query: pageQuery, handle: a.listTenantMembers},
		{method: get, path: "/tenants/{tenant}/members/{user}", role: admin, tenantAdminAllowed: true, handle: a.getTenantMember},
		{method: put, path: "/tenants/{tenant}/members/{user}", role: admin, tenantAdminAllowed: true, credentials: sessionOnly, version: versionOrNew,
			body: maxBody, handle: a.setTenantMember},
		{method: del, path: "/tenants/{tenant}/members/{user}", role: admin, tenantAdminAllowed: true, credentials: sessionOnly, version: needsVersion, handle: a.deleteTenantMember},

		{method: get, path: "/servers", role: admin, query: pageQuery, handle: a.listServers},
		{method: del, path: "/servers/{server}", role: admin, version: needsVersion, handle: a.removeServer},

		{method: get, path: "/query-log", role: admin, handle: a.getQueryLog},
		{method: put, path: "/query-log", role: admin, version: needsVersion, body: maxBody, handle: a.setQueryLog},
		{method: get, path: "/query-log/entries", role: admin, query: lists("zone"), handle: a.listQueries},
		{method: get, path: "/query-log/export", role: admin,
			query: []string{"format", "zone", "name", "type", "rcode", "transport", "since", "until", "limit"}, handle: a.exportQueries},
		{method: get, path: "/debug", role: admin, handle: a.getDebug},
		{method: put, path: "/debug", role: admin, version: needsVersion, body: maxBody, handle: a.setDebug},
		{method: get, path: "/audit", role: admin, query: lists("account"), handle: a.listAudit},
		{method: get, path: "/access-log", role: admin, query: lists("account"), handle: a.listAccesses},

		{method: get, path: "/record-groups", role: auth.Viewer, query: listsExtended("search"), handle: a.listRecordGroups},
		{method: post, path: "/record-groups", role: admin, tenantAdminAllowed: true, body: maxBody, handle: a.createRecordGroup},
		{method: get, path: "/record-groups/{group}", role: auth.Viewer, action: auth.ReadRecordGroup, handle: a.getRecordGroup},
		{method: put, path: "/record-groups/{group}", role: admin, action: auth.ManageRecordGroup, version: needsVersion, body: maxBody, handle: a.updateRecordGroup},
		{method: del, path: "/record-groups/{group}", role: admin, action: auth.ManageRecordGroup, query: []string{"force"}, version: needsVersion, handle: a.deleteRecordGroup},
		{method: get, path: "/record-groups/{group}/rrsets", role: auth.Viewer, action: auth.ReadRecordGroup, query: listsExtended("search", "type"), handle: a.listGroupRRsets},
		{method: put, path: "/record-groups/{group}/rrsets/{name}/{type}", role: admin, action: auth.EditRecordGroup, version: versionOrNew, body: maxBody, handle: a.putGroupRRset},
		{method: del, path: "/record-groups/{group}/rrsets/{name}/{type}", role: admin, action: auth.EditRecordGroup, version: needsVersion, handle: a.deleteGroupRRset},
		{method: post, path: "/record-groups/{group}/batches", role: admin, action: auth.EditRecordGroup, query: []string{"dry_run"}, body: maxBody, handle: a.createGroupBatch},
		{method: get, path: "/record-groups/{group}/zones", role: auth.Viewer, action: auth.ReadRecordGroup, query: pageQuery, handle: a.listGroupZones},
		{method: post, path: "/record-groups/{group}/attach", role: auth.Editor, action: auth.ReadRecordGroup, body: maxBody, handle: a.attachRecordGroup},
		{method: post, path: "/record-groups/{group}/detach", role: auth.Editor, action: auth.ReadRecordGroup, body: maxBody, handle: a.detachRecordGroup},
		{method: get, path: "/record-groups/{group}/history", role: auth.Viewer, action: auth.ReadRecordGroup, query: lists("name", "type"), handle: a.listGroupHistory},
		{method: post, path: "/record-groups/{group}/restore", role: admin, action: auth.EditRecordGroup, query: []string{"dry_run"}, version: unlessDryRun, body: maxBody, handle: a.restoreRecordGroup},

		{method: get, path: "/keys", role: auth.Viewer, handle: a.getKeysSummary},
		{method: get, path: "/keys/dnssec", role: auth.Viewer, query: lists("zone"), handle: a.listAllDNSSECKeys},
		{method: get, path: "/keys/tsig", role: auth.Viewer, query: lists("zone"), handle: a.listAllTSIGKeys},
		{method: get, path: "/keys/tls", role: admin, action: auth.ReadServerTLS, handle: a.getTLSStatus},
		{method: put, path: "/keys/tls/certificate", role: admin, action: auth.ManageServerTLS, body: maxBody, handle: a.installTLSCertificate},
		{method: post, path: "/keys/tls/csr", role: admin, action: auth.ManageServerTLS, body: maxSignIn, handle: a.generateTLSCSR},
		{method: del, path: "/keys/tls/csr", role: admin, action: auth.ManageServerTLS, handle: a.cancelTLSCSR},
		{method: post, path: "/keys/tls/export", role: admin, action: auth.ExportTLSKey, body: maxSignIn, handle: a.exportTLSKey},
		{method: post, path: "/keys/tls/acme/renew", role: admin, action: auth.ManageServerTLS, handle: a.renewACMECertificate},
		{method: post, path: "/keys/tls/acme/roll-account-key", role: admin, action: auth.ManageServerTLS, handle: a.rollACMEAccountKey},
		{method: get, path: "/keys/system", role: admin, action: auth.ReadSystemKeys, handle: a.getSystemKeysStatus},
		{method: post, path: "/keys/system/generate-secret", role: admin, action: auth.ManageSystemKeys, handle: a.generateSystemSecret},
		{method: post, path: "/keys/system/rotate-master-key", role: admin, action: auth.RotateMasterKey, body: maxSignIn, handle: a.rotateMasterKey},

		// Zone certificates (primary shortcut + full collection, F23).
		{method: get, path: "/zones/{zone}/certificate", role: auth.Viewer, handle: a.getZoneCertificate},
		{method: del, path: "/zones/{zone}/certificate", role: admin, handlerAuth: true, query: []string{"keep_history"}, version: optionalVersion, handle: a.deleteZoneCertificate},
		{method: get, path: "/zones/{zone}/certificate/bundle", role: admin, handlerAuth: true, query: []string{"encrypted", "pqc_format"}, handle: a.getZoneCertificateBundle},
		{method: get, path: "/zones/{zone}/certificate/files/{file}", role: auth.Viewer, query: []string{"encrypted", "pqc_format"}, handle: a.getZoneCertificateFile},
		{method: put, path: "/zones/{zone}/certificate/config", role: admin, handlerAuth: true, version: optionalVersion, body: maxBody, handle: a.configureZoneCertificate},
		{method: post, path: "/zones/{zone}/certificate/renew", role: admin, handlerAuth: true, handle: a.renewZoneCertificate},
		{method: post, path: "/zones/{zone}/certificate/revoke", role: admin, handlerAuth: true, body: maxBody, handle: a.revokeZoneCertificate},
		{method: put, path: "/zones/{zone}/certificate/upload", role: admin, handlerAuth: true, version: optionalVersion, body: maxBody, handle: a.uploadZoneCertificate},
		{method: get, path: "/zones/{zone}/certificate/history", role: auth.Viewer, query: listsExtended(), handle: a.listZoneCertificateHistory},
		{method: get, path: "/zones/{zone}/certificate/history/{version}", role: auth.Viewer, query: []string{"include_private", "encrypted", "pqc_format"}, handle: a.getZoneCertificateVersion},

		{method: get, path: "/zones/{zone}/certificates", role: auth.Viewer, rulesAllowed: true, query: listsExtended(), handle: a.listZoneCertificates},
		{method: post, path: "/zones/{zone}/certificates", role: admin, handlerAuth: true, rulesAllowed: true, body: maxBody, handle: a.createRecordCertificate},
		{method: get, path: "/zones/{zone}/certificates/{cert}", role: auth.Viewer, rulesAllowed: true, handle: a.getZoneCertificateById},
		{method: put, path: "/zones/{zone}/certificates/{cert}", role: admin, handlerAuth: true, rulesAllowed: true, version: optionalVersion, body: maxBody, handle: a.updateZoneCertificateById},
		{method: del, path: "/zones/{zone}/certificates/{cert}", role: admin, handlerAuth: true, rulesAllowed: true, query: []string{"keep_history"}, version: optionalVersion, handle: a.deleteZoneCertificateById},
		{method: get, path: "/zones/{zone}/certificates/{cert}/bundle", role: admin, handlerAuth: true, rulesAllowed: true, query: []string{"encrypted", "pqc_format"}, handle: a.getZoneCertificateBundleById},
		{method: get, path: "/zones/{zone}/certificates/{cert}/files/{file}", role: auth.Viewer, rulesAllowed: true, query: []string{"encrypted", "pqc_format"}, handle: a.getZoneCertificateFileById},
		{method: post, path: "/zones/{zone}/certificates/{cert}/renew", role: admin, handlerAuth: true, rulesAllowed: true, handle: a.renewZoneCertificateById},
		{method: post, path: "/zones/{zone}/certificates/{cert}/revoke", role: admin, handlerAuth: true, rulesAllowed: true, body: maxBody, handle: a.revokeZoneCertificateById},
		{method: put, path: "/zones/{zone}/certificates/{cert}/upload", role: admin, handlerAuth: true, rulesAllowed: true, version: optionalVersion, body: maxBody, handle: a.uploadZoneCertificateById},
		{method: get, path: "/zones/{zone}/certificates/{cert}/history", role: auth.Viewer, rulesAllowed: true, query: listsExtended(), handle: a.listZoneCertificateHistoryById},
		{method: get, path: "/zones/{zone}/certificates/{cert}/history/{version}", role: auth.Viewer, rulesAllowed: true, query: []string{"include_private", "encrypted", "pqc_format"}, handle: a.getZoneCertificateVersionById},

		// Zone managed asymmetric/PQC keys (F23).
		{method: get, path: "/zones/{zone}/keys", role: auth.Viewer, rulesAllowed: true, query: listsExtended(), handle: a.listZoneManagedKeys},
		{method: post, path: "/zones/{zone}/keys", role: admin, handlerAuth: true, rulesAllowed: true, body: maxBody, handle: a.createZoneManagedKey},
		{method: get, path: "/zones/{zone}/keys/{key}", role: auth.Viewer, rulesAllowed: true, handle: a.getZoneManagedKey},
		{method: put, path: "/zones/{zone}/keys/{key}", role: admin, handlerAuth: true, rulesAllowed: true, version: optionalVersion, body: maxBody, handle: a.updateZoneManagedKey},
		{method: del, path: "/zones/{zone}/keys/{key}", role: admin, handlerAuth: true, rulesAllowed: true, version: optionalVersion, handle: a.deleteZoneManagedKey},
		{method: post, path: "/zones/{zone}/keys/{key}/rotate", role: admin, handlerAuth: true, rulesAllowed: true, body: maxBody, handle: a.rotateZoneManagedKey},
		{method: get, path: "/zones/{zone}/keys/{key}/versions", role: auth.Viewer, rulesAllowed: true, query: listsExtended(), handle: a.listZoneManagedKeyVersions},
		{method: get, path: "/zones/{zone}/keys/{key}/versions/{version}/private", role: admin, handlerAuth: true, rulesAllowed: true, query: []string{"pqc_format", "encrypted"}, handle: a.getZoneManagedKeyPrivate},
		{method: post, path: "/zones/{zone}/keys/{key}/versions/{version}/export", role: admin, handlerAuth: true, rulesAllowed: true, body: maxBody, handle: a.exportZoneManagedKey},
		{method: post, path: "/zones/{zone}/keys/{key}/csr", role: admin, handlerAuth: true, rulesAllowed: true, body: maxBody, handle: a.generateZoneManagedKeyCsr},

		// Global zone certificates inventory, ACME profiles, and global managed keys (F23).
		{method: get, path: "/keys/zone-certificates", role: auth.Viewer, query: listsExtended("zone", "status"), handle: a.listAllZoneCertificates},
		{method: get, path: "/keys/zone-certificates/profiles", role: auth.Viewer, handle: a.listZoneCertProfiles},
		{method: post, path: "/keys/zone-certificates/accounts/{profile}/roll-key", role: admin, action: auth.ManageZoneCertAccounts, body: maxBody, handle: a.rollZoneAcmeAccountKey},
		{method: get, path: "/keys/managed", role: auth.Viewer, query: listsExtended("zone", "scope"), handle: a.listAllManagedKeys},
		{method: post, path: "/keys/managed", role: admin, action: auth.ManageZoneCertAccounts, body: maxBody, handle: a.createGlobalManagedKey},
		{method: get, path: "/keys/managed/{key}", role: admin, action: auth.ManageZoneCertAccounts, handle: a.getGlobalManagedKey},
		{method: put, path: "/keys/managed/{key}", role: admin, action: auth.ManageZoneCertAccounts, version: optionalVersion, body: maxBody, handle: a.updateGlobalManagedKey},
		{method: del, path: "/keys/managed/{key}", role: admin, action: auth.ManageZoneCertAccounts, version: optionalVersion, handle: a.deleteGlobalManagedKey},
		{method: post, path: "/keys/managed/{key}/rotate", role: admin, action: auth.ManageZoneCertAccounts, body: maxBody, handle: a.rotateGlobalManagedKey},
		{method: get, path: "/keys/managed/{key}/versions", role: admin, action: auth.ManageZoneCertAccounts, query: listsExtended(), handle: a.listGlobalManagedKeyVersions},
		{method: get, path: "/keys/managed/{key}/versions/{version}/private", role: admin, action: auth.ManageZoneCertAccounts, query: []string{"pqc_format", "encrypted"}, handle: a.getGlobalManagedKeyPrivate},
		{method: post, path: "/keys/managed/{key}/versions/{version}/export", role: admin, action: auth.ManageZoneCertAccounts, body: maxBody, handle: a.exportGlobalManagedKey},
		{method: post, path: "/keys/managed/{key}/csr", role: admin, action: auth.ManageZoneCertAccounts, body: maxBody, handle: a.generateGlobalManagedKeyCsr},

		{method: get, path: "/tree", role: auth.Viewer, query: []string{"include_disabled"}, handle: a.getDomainTree},
		{method: get, path: "/tree/zone/{zone}", role: auth.Viewer, query: lists("view", "prefix", "depth", "include_inherited", "include_disabled"), handle: a.getZoneTree},
		{method: get, path: "/tree/group/{group}", role: auth.Viewer, action: auth.ReadRecordGroup, query: lists("include_disabled"), handle: a.getGroupTree},
		{method: get, path: "/search/records", role: auth.Viewer, query: listsExtended("q", "match", "scope", "type", "zone", "view", "source", "include_disabled"), handle: a.searchRecords},
	}
	for i := range routes {
		routes[i].segments = strings.Split(routes[i].path[1:], "/")
	}
	return routes
}

func getContract(*request) (reply, error) { return reply{body: contractJSON}, nil }

// lists returns the parameters of a cursor-only list with filters.
func lists(filters ...string) []string { return append(filters, pageQuery...) }

// listsExtended returns the parameters of an F22 list supporting page, per_page, cursor, and limit.
func listsExtended(filters ...string) []string { return append(filters, pageQueryExtended...) }
