# Changelog

All notable changes to this project are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/). Versioning: [SemVer](https://semver.org/).

## [Unreleased]

## [0.20.0] - 2027-01-01

### Added

- **Add F23 internal iterative DNS delegation resolver and local RFC 8659 CAA evaluator (`internal/dns`, `docs/dns.md`):**
  implemented zero-dependency iterative root-to-zone delegation verification (with embedded IANA root hints, optional
  `root_hints_file`, configured recursive `resolvers` mode, anti-loop/bailiwick/TCP-fallback hardening) and strict
  RFC 8659 local CAA evaluation (exact `issue` / `issuewild` / `validationmethods=dns-01` matching and critical unknown
  tag rejection) without any external DNS library (`D-0024`) (tasks `154`, `157`).
- **Add F23 managed-key and zone-certificate storage, P2P `v5 ↔ v4` synchronization, and 5-year retention (`internal/store`, `internal/sync`, `internal/backup`, `docs/storage.md`, `docs/sync.md`):**
  added `KindManagedKey`, `KindManagedKeyVersion`, `KindZoneCertificate`, `KindZoneCertificateVersion`, and
  `KindZoneCertAccount` with `master.key`-sealed private material, on-demand SQLite zone/tenant quota counters,
  `v5` P2P replication backward-compatible with `v4` (`D-0034`, filtering `v5` election peers and avoiding `v4`
  `WaitPeerReplication` stalls), encrypted backup reference tracking, and `retention.certificates` (default `5y`,
  range `90d`–`30y`, never purging active versions or key versions referenced by retained certificates) (tasks `155`, `158`, `173`).
- **Add F23 configuration schema and full classical + Post-Quantum asymmetric cryptography suite (`internal/config`, `internal/cert`, `deploy/examples/config.yaml`, `docs/configuration.md`):**
  implemented zero-dependency native key generation, PKCS#8 import/export (`seed`/`expanded`/`both` PQC encoding with
  OpenSSL 3.5+ interop), PKCS#10 CSR signing, and PBES2 encryption covering ML-DSA (FIPS 204 / RFC 9881), SLH-DSA
  (FIPS 205 / RFC 9909), ML-KEM (FIPS 203 / RFC 9935) + X-Wing, all 18 Composite ML-DSA hybrid algorithms (RFC 10073),
  ECDSA (`P-224`–`P-521`), Brainpool, RSA (`2048`–`16384`), Ed25519/Ed448, and X25519/X448 (RFC 9964), plus `keys.*`,
  `zone_certificates.*`, `mcp.zone_certificates_private_key`, and `retention.certificates` config with EAB Base64URL
  validation (tasks `156`, `159`).
- **Add F23 multi-provider ACME DNS-01 client, managed key service, and cluster coordinator (`internal/cert`):**
  implemented `ZoneCertService` and `ZoneCertCoordinator` with multi-provider ACME v2 profiles (optional EAB, custom CA
  bundle, ARI RFC 9773 renewal windows, RFC 8555 §7.3.5 `keyChange`, revocation), deterministic rendezvous leader
  election, cluster quorum checks, `_acme-challenge` TXT lifecycle and peer replication waits, per-record self-service,
  manual certificate upload with keyless vault matching, staged key lifecycle, and monotonic version advancement across
  preserved history (tasks `160`, `163`, `164`, `170`).
- **Add F23 certificate RBAC permissions, configurable key policy, and Prometheus metrics (`internal/auth`, `internal/metrics`, `docs/accounts.md`, `docs/metrics.md`):**
  added `manage_certificates` / `download_certificates` zone capabilities (preserving `v0.19.x` `KindScopedPermission`
  JSON compatibility), `download_zone_certificates` and `certificates` token scopes, per-record self-service
  authorization under `dns01_enabled` and `record_rules`, `max_zone_certificates` tenant quota enforcement, unified
  `KeyPolicy` (`keys.*` / `mcp.zone_certificates_private_key`), and `udns_zone_certificates_*` Prometheus metrics
  (tasks `161`, `162`).
- **Add F23 HTTP API (`163` operations / `64` problem codes), 22 MCP tools (`73` total), `udns-server cert` CLI, `serve` wiring, OpenAPI, and documentation (`openapi.yaml`, `internal/api/`, `internal/mcp/`, `cmd/udns-server/`, `test/roles/matrix.go`, `docs/`):**
  (1) expanded `openapi.yaml` and `internal/api/openapi.json` with 45 new operations (`163` total) and 7 new RFC 9457
  problem codes (`64` total: `zone_certificate_ineligible`, `zone_certificate_disabled`, `key_in_use`, `caa_blocked`,
  `delegation_not_ready`, `cluster_quorum_not_met`, `acme_operation_not_supported`) covering primary zone certificates
  (`/zones/{zone}/certificate*`), per-record certificates (`/zones/{zone}/certificates*`), zone and global managed
  asymmetric/PQC keys (`/zones/{zone}/keys*`, `/keys/managed*`), global certificate inventory and ACME profiles
  (`/keys/zone-certificates*`, `/keys/zone-certificates/accounts/{profile}/roll-key`), `ETag`/`If-None-Match` (`304`),
  configurable private-key download/export policy (`keys.require_reauth_for_download`, `keys.require_encrypted_export`,
  `keys.zone_cert_require_special_capability`, `keys.require_special_token_capability`), `POST /zones` `auto_certificate`,
  RRset `auto_certificate` auto-linking, `manage_certificates`/`download_certificates` capabilities, tenant
  `max_zone_certificates` quota, and `download_zone_certificates`/`certificates` token scopes;
  (2) implemented 22 new MCP tools in `internal/mcp/` (`73` total across the catalog) with `DestructiveHint` on
  `revoke_zone_certificate`, `delete_zone_certificate`, `delete_managed_key`, and `roll_zone_acme_account_key`, honoring
  `mcp.zone_certificates_private_key`, `origin="mcp"` audit logging, and private-buffer zeroization (`D-0064`);
  (3) wired `auth.KeyPolicyFromConfig`, `retention.certificates`, `ZoneCertMetrics`/`ZoneCertCollector`,
  `ZoneCertService`, `ZoneCertCoordinator`, and local socket `/cert/status` + `/cert/renew` in `cmd/udns-server/`,
  and added `udns-server cert pull|status|renew` (with `If-None-Match`/`304`, 6-file SHA-256 + `SHA256SUMS` +
  public/private key verification, atomic `0600`/`0644` writes, `--reload-cmd` before `.udns-etag` persistence, and
  `--watch`) plus Bash/Zsh completions;
  (4) added [docs/zone-certificates.md](docs/zone-certificates.md) and updated `docs/{README,configuration,api,cli,mcp,metrics}.md` (tasks `165`, `168`, `175`).
- **Add F23 Web UI Zone Certificate tab, PQC Managed Keys vault, and configurable key policy UX (`web/`, `docs/web-interface.md`):**
  added `/zones/:zone/certificate` (`CertificatePage.tsx`) for primary wildcard and per-record certificates, ACME
  configuration, manual upload, version history, and artifact downloads; expanded `/keys` (`KeysLayout.tsx`,
  `ZoneCertificatesPage.tsx`, `ManagedKeysPage.tsx`) with Global Zone Certificates inventory, ACME profile account
  rollover, and Zone/Global Managed Keys vault supporting all classical and PQC algorithms (generate, import, rotate,
  PKCS#10 CSR, plaintext/encrypted/PQC format download); added `auto_certificate` integration in zone creation and RRset
  editor, `manage_certificates`/`download_certificates` permissions, `max_zone_certificates` tenant quota, and
  `download_zone_certificates`/`certificates` token scopes respecting `GET /me` `policy` flags (tasks `166`, `169`).
- **Add F23 E2E `make zone-certs` suite and extend `make mcp` (`73` tools) and `make sync` (`v5 ↔ v4`) (`test/zonecerts/`, `test/mcp/`, `test/sync/`, `scripts/`, `Makefile`, `docs/development.md`):**
  registered `zone-certs` in `CHECK_FULL_STEPS` covering live 3-node cluster ACME DNS-01 issuance, simultaneous TXT
  cleanup, automatic rendezvous leader election, iterative delegation + CAA enforcement, ARI renewal, PQC key formats
  and OpenSSL interop, `udns-server cert pull` + `304` + `--reload-cmd`, RBAC/self-service isolation, and zero secret
  leaks across logs and metrics; extended `make mcp` to `73` tools and `make sync` to `v5 ↔ v4` rolling upgrade
  (tasks `167`, `171`).

### Performance & Security Hardening (Post-F23 4-Front Independent Audit)

- **Lock-free default zone certificate summary index (`internal/store`, `internal/api`):**
  added `(*Store).DefaultZoneCertSummary(zone)` backed by an atomic sparse copy-on-write map outside `zoneCopies`
  (`0 allocs/op`, `0` SQLite turns, `nil` when empty), reducing `GET /api/v1/zones?limit=50` median latency by 19×
  (`38.0 ms → 2.0 ms`, `make load` `zones500-1g-mixed` `api_read_ratio=61.98 <= 65.00`) while keeping DNS hot-path
  memory completely untouched (tasks `177`, `178`).
- **4-front blind independent audit remediation (`4/4` fronts clean — `0` Critical / `0` High / `0` Medium):**
  guarded `Revoke`/`RollAccountKey`/`reconcile` for disabled/manual certificates, enforced RFC 10073 `ECPrivateKey`
  without `publicKey [1]`, multi-SAN `DeferredRetryError` handling and `"pending"` phase resumption, `_<hash>._acme-challenge.<domain>.`
  `dns-account-01` format, cross-origin ARI anti-SSRF hardening, protocol-aware `v5` election & `v4` replication wait,
  inactive-to-active `max_zone_certificates` quota checks, `cert_id` `403`/`404` anti-oracle alignment, `.udns-etag`
  persistence strictly after `--reload-cmd`, `useListPagination`/`PaginationBar` on F23 Web tables, and dual-mode
  `D-0074` default + hardened verification in `make keys` (tasks `172`–`180`).

## [0.19.1] - 2026-12-30

### Security

- **Block cross-group and cross-view exfiltration in `DetachRecordGroup` with `materialize: true` (`internal/store`):**
  added `CanSeeGroup` on `DetachGroupRequest` and per-target `DefaultViewReadable` on `GroupTarget`, isolating named
  views when `@default` is unreadable (`buildIsolatedViewLayers`) and filtering hidden groups before composing
  materialized detach edits (`filterVisibleGroups`, fail-closed when the detached group is invisible) (task `151`).
- **Deny tenant-admin permission and member reads for restricted API tokens (`internal/auth`):**
  introduced `canActAsTenantAdmin()` and enforced `!isRestrictedToken()` across `checkUserPermAccess`,
  `checkTenantMemberAccess`, `ManageRecordGroup`, and `CheckTenantGroupCreate`, preventing zone-, group-, view-,
  capability-, or rule-restricted `tenant_admin` tokens from enumerating out-of-scope tenant permissions or members
  (task `152`).
- **Harden multi-tenant Record Group isolation, `@default` transfer-status gating, private-key failure auditing, and MCP destructive-tool authz ordering (`internal/api/`, `internal/mcp/`, `test/roles/matrix.go`):**
  (1) wired caller-scoped `CanSeeGroup` (omitted only for unrestricted global administrators) and per-target
  `DefaultViewReadable` (`CheckView(..., "", auth.Viewer) == nil`) into `DetachRecordGroup` with `materialize: true`
  in both the HTTP API (`POST /record-groups/{group}/detach`) and MCP (`detach_record_group`), preventing cross-group
  `merge: true` and unreadable `@default` exfiltration;
  (2) filtered `impacted_zones[].warnings[]` in `viewGroupBatchResult` across both HTTP API (`PUT /record-groups/{g}/rrsets/...`,
  `POST /record-groups/{g}/batches`) and MCP (`apply_group_changes`) by `w.SourceGroup == "" || caller.CanSeeGroup(w.SourceGroup)`;
  (3) enforced `@default` view `Viewer` access (`403 view_access_denied` when `@default == none`) in
  `GET /zones/{zone}/transfer-status` and updated the `activeOperations` comment in `test/roles/matrix.go` to `(118/118)`;
  (4) recorded `TypeSecurity` (`level=warn`) and persistent `audit_log` events (`result=denied` / `result=error`) on
  authorization denials and handler failures across all private-key lifecycle and export operations in both HTTP API
  and MCP without logging any secret material, passphrases, PEMs, or tokens (`specs/020 §6.4`);
  (5) reordered MCP `delete_record_group` and `delete_zone` to enforce authorization and anti-oracle resource visibility
  before validating `version`, `confirm`/`confirm_zone`, or `writes_stopped` (task `153`).

## [0.19.0] - 2026-12-30

### Added

- **Add F22 `api.max_all_items` configuration key (`internal/config`, `deploy/examples/config.yaml`, `docs/configuration.md`):**
  added `api.max_all_items` / `UDNS_API_MAX_ALL_ITEMS` (default `10000`, valid range `1..100000`, optional `api:` block
  preserving backward compatibility `D-0034`) to bound full-list (`per_page=all` / `limit=all`) API and MCP responses
  (task `145`).
- **Add F22 zero-baseline-RAM in-memory cross-zone `SearchRecords` and lazy `ZoneTreeBranch` engine (`internal/store`, `docs/storage.md`):**
  implemented `Store.SearchRecords` (supporting `auto`, `exact`, `substring`, `wildcard`, and linear Go RE2 `regex`
  with `ErrInvalidRegex`, `name`/`value`/`both` scopes, `direct`/`group`/`generate` attribution without duplicates,
  O(1) `$GENERATE` synthesis on FQDNs and IPs, on-demand SQLite hydration for disabled/inactive sets, UTF-8 rune query
  validation `1..255` runes, and pre-count `CanSeeRecord` filtering for `record_rules`, `views_mode: "explicit"`
  isolation, and `D-0067` redaction) and `Store.ZoneTreeBranch` (lazy right-to-left label hierarchy with cursor
  pagination, `TotalRRsetCount`, and pre-node `CanSeeRecord` filtering), executing cross-zone searches over 500 zones /
  50,000 records in 0.2–4.2 ms with zero additional idle memory (tasks `146`, `150`).
- **Add F22 numbered pagination / `all` mode, lazy `/tree*` domain navigation, global RE2 `/search/records`, 2 MCP tools (`51` total), and OpenAPI contract (`internal/api/`, `internal/mcp/`, `cmd/udns-server/`, `openapi.yaml`, `test/roles/matrix.go`, `web/src/api/`, `docs/api.md`, `docs/mcp.md`):**
  (1) extended `openapi.yaml` to `118` operations and `57` RFC 9457 problem codes (adding `422 invalid_regex` across
  `openapi.yaml`, `internal/api/problem.go`, `internal/mcp/problem.go`, and `web/src/api/problem-codes.json`), added
  numbered pagination (`page`, `per_page`, `total_count`, `total_pages`, `truncated`) and `all` mode (`per_page=all` /
  `limit=all`, capped by `api.max_all_items` default `10000` and bypassing the 1 MiB cursor split while preserving 100%
  `cursor`/`limit`/`next_cursor` backward compatibility) to `GET /zones` (plus `?fields=compact|full`),
  `GET /zones/{zone}/rrsets`, `GET /record-groups`, and `GET /record-groups/{group}/rrsets`, implemented lazy
  multi-tenant-isolated `GET /tree`, `GET /tree/zone/{zone}`, and `GET /tree/group/{group}`, and implemented global
  cross-zone/cross-group `GET /search/records` (`auto`/`exact`/`substring`/`wildcard`/RE2 `regex`, `name`/`value`/`both`
  scope, `all`/`direct`/`group`/`generate` source, 2 s timeout, 5,000-match cap, pre-count `record_rules`, zero-oracle
  out-of-scope filtering, and `D-0067` rule ID sanitization);
  (2) expanded the MCP server (`internal/mcp`) to `51` tools (`disabled=35`, `lifecycle=48`, `full=51`) by adding
  `get_domain_tree` and `search_records` and upgrading `list_zones` and `list_records` with `page`/`per_page`/`limit: "all"`
  and `fields: "compact"`, wiring `cfg.API.MaxAllItems` into both `api.API` and `mcp.Server` in `cmd/udns-server/api.go`;
  (3) synchronized `internal/api/openapi.json` and `web/src/api/{contract.ts,problem-codes.json,types.ts,problem.ts,shapes.ts,shapes.test.ts}`,
  expanded `test/roles/matrix.go` to `118/118` operations with live F22 multi-tenant navigation and zero-oracle search
  checks, and updated `docs/api.md` and `docs/mcp.md` (task `147`).
- **Add F22 Web UI `All`-mode virtualized pagination, lazy WAI-ARIA Domain Tree (`/tree`), global header/page search (`/search`), and deep-link highlighting (`web/`, `docs/web-interface.md`):**
  added configurable `25`/`50`/`100`/`250`/`500`/`1000`/`All` pagination (`PaginationBar.tsx`, `useListPagination.ts`),
  dependency-free CSP-safe row virtualization (`VirtualList.tsx`) for `All` mode, allowlisted UI-only `localStorage`
  preferences (`preferences.ts` + ESLint guard), and URL `?page=&per_page=` sync on Zones (`?fields=compact` +
  **List | Tree** toggle), Records, Record Groups, and Group Records; added lazy WAI-ARIA `role="tree"` Domain Tree
  (`/tree`, keyboard navigation, TLDs → zones/subzones → visible views → hosts/records + Record groups, split-pane /
  360 px breadcrumb, quick filter, abort-safe collapse); added global header search (`/` and `Ctrl+K`/`Cmd+K`) with
  debounced abort-safe suggestions and `/search` page with deep-link highlighting (`?highlight=<rel>:<type>` on
  `RecordsPage`/`GroupRecordsPage` and `?rule=<id>&test=<fqdn>` on `GeneratePage`); verified `TestFirstLoadBudget`
  (`282.2 KB` <= `500 KB` gzip), Vitest (`38/38` files, `86.1%`, 0 WCAG 2.2 AA `axe` violations), and Chrome real-server
  browser tests (`102` light + `102` dark states, `No problems found.`) (task `148`).
- **Add F22 E2E `make navigation` suite and update `make mcp` to `51` tools (`test/navigation/`, `test/mcp/`, `scripts/`, `Makefile`, `docs/development.md`, `docs/performance.md`):**
  registered `navigation` in `CHECK_FULL_STEPS` validating `505` zones / `50,027` records in a hardened `1 CPU / 256 MiB`
  container (`per_page=all&fields=compact`, `25..1000/all`, `UDNS_API_MAX_ALL_ITEMS=50` truncation, lazy `/tree*`,
  cross-zone RE2/wildcard/FQDN/value search at `p99 = 10.63 ms <= 150 ms`, `cgroup memory.peak = 183.3 MiB`, full
  multi-tenant / `views_mode: "explicit"` / `record_rules` / `D-0067` / `acme_only` isolation, and 0 leaks across 48
  secret canaries), and expanded `make mcp` to `51` tools (`384` role-matrix checks) (task `149`).

## [0.18.0] - 2026-12-30

### Added

- **Add F21 dynamic DNSSEC and XFR expansion configuration keys (`internal/config`, `deploy/examples/config.yaml`, `docs/configuration.md`):**
  added `dnssec.dynamic_cache_size` (default `16384`, range `0..262144`), `dnssec.dynamic_sig_ttl` (default `6h`, range
  `1h..24h`), `dnssec.dynamic_sign_rate` (default `2000`, range `0..1000000`), `dnssec.dynamic_sign_rate_per_net`
  (default `50`, range `0..1000000`), and `transfer.max_xfr_expand` (default `4096`, range `0..65536`), with matching
  `UDNS_*` environment variables and `config check` validation (task `135`).
- **Add F21 O(1) `$GENERATE` compiler, BIND parity, and on-the-fly RFC 4470 DNSSEC engine (`internal/dns`, `internal/dnssec`, `docs/dns.md`, `docs/dnssec.md`):**
  implemented zero-materialization O(1) `$GENERATE` compilation for full BIND syntax (`start-stop[/step]`,
  `${offset,width,base}` for `d`/`o`/`x`/`X`/`n`/`N` with exact BIND 9 character-width nibble parity, and `$$`) and
  IPv4/IPv6 CIDR blocks (`{ip}`, `{ip-dash}`, `{ip-dot}`, `{ip-hex}`, `{oct1}`..`{oct4}`, `{nibble}`), bidirectional
  forward ↔ reverse `linked_pair` with strict O(1) invertibility checking (`ErrGenerateNotInvertible`), RFC 8020 ENT
  synthesis, BIND `ImportZoneWithOptions` (`dynamic` default and `expand` capped at 4,096) and `FormatGenerateDirective`
  export, `FuzzParseAndSynthesizeGenerate`, plus on-the-fly DNSSEC signing (`internal/dnssec/dynamic.go`) with
  Minimally Covering NSEC (RFC 4470 / White Lies) and RFC 8198 real `OwnerTypes` bitmaps, 64-shard LRU cache,
  global + `/24`/`/56` anti-*water-torture* rate limiter, CSK and Algorithm Rollover support, `PrivateKey.Clear()`
  zeroing (`D-0064`), and `FuzzMinimalNSEC` (tasks `134`, `141`).
- **Add F21 `KindGenerateRule` storage, P2P `v4` sync, compiled paired snapshot, and `Auto-PTR` + DNSSEC enablement (`internal/store`, `internal/sync`, `internal/backup`, `docs/storage.md`, `docs/sync.md`):**
  added `KindGenerateRule` (`generate-rule`, up to 128 rules per zone/view, cascade delete/restore/backup), raised P2P
  protocol version to `4` (`PreviousProtocolVersion = 3`, `MinProtocolVersion = 2`) for seamless rolling upgrades across
  `v0.15.0`–`v0.18.0` (`D-0034`), added lock-free `ServedSnapshot.LookupGenerate` and cross-zone paired SOA/IXFR
  recompilation, lifted the `Auto-PTR` + DNSSEC ban (`D-0072`), and added operational warnings for dynamic zones
  (task `136`).
- **Add F21 authoritative `$GENERATE` lookup precedence, on-the-fly RFC 4470 serving, `expand_in_xfr` AXFR, and dynamic DNSSEC metrics (`internal/server`, `internal/metrics`, `docs/metrics.md`, `docs/transfers.md`):**
  wired exact `specs/023` §3 lookup precedence (explicit / referral / DNAME / CNAME > `override_mode: rrtype|owner` >
  `suppress_paired_override` > `$GENERATE` by `(Priority, ID)` > paired rule > `Auto-PTR` > wildcard + ENT RFC 8020),
  hybrid pre-signed explicit + on-the-fly RFC 4470 `DO=1` signing with immediate LRU invalidation, deferred key
  retirement and *water-torture* `SERVFAIL` + EDE `Other`, `expand_in_xfr` AXFR expansion (with override deduplication
  and chunked DNSSEC signing), and `udns_dnssec_dynamic_{signatures,cache_hits,limited}_total` Prometheus counters
  (task `137`).
- **Add F21 `$GENERATE` HTTP API, 5 MCP tools (`49` total), CLI `zone generate`, OpenAPI contract, role matrix, and server wiring (`internal/api/`, `internal/mcp/`, `cmd/udns-server/`, `openapi.yaml`, `test/roles/matrix.go`, `web/src/api/`, `docs/`):**
  (1) extended `openapi.yaml` to 114 operations and 56 problem codes by adding `GET /zones/{zone}/generate`,
  `POST /zones/{zone}/generate` (structured `range`/`cidr` or raw BIND `directive`, `dry_run` 5-first/5-last samples,
  `linked_pair` anti-oracle `404 not_found` check, and 128-rule `409 limit_reached`), `PUT /zones/{zone}/generate/{id}`
  (`If-Match` required), `DELETE /zones/{zone}/generate/{id}` (`If-Match` optional), and
  `POST /zones/{zone}/generate/preview` (live lookup precedence simulation across explicit, `$GENERATE`, `auto_ptr`,
  wildcard, ENT, NXDOMAIN, overrides, paired preview, and unsaved candidate rules), mapped boundary RDATA/name errors to
  `422 invalid_request`, added `generate_mode` (`dynamic`|`expand`) and `generate_rules` to `POST /zones/{zone}/import`,
  exported active `$GENERATE` directives in `GET /zones/{zone}/export`, exposed `D-0067`-sanitized
  `generate_rule_count` and `generate_warnings` on `Zone`/`View`, removed the obsolete `ErrAutoPTRWithDNSSEC` rejection
  (`D-0072`), and synchronized `internal/api/openapi.json` and `web/src/api/contract.ts`/`shapes.ts`;
  (2) expanded the MCP server (`internal/mcp`) to 49 tools with `list_generate_rules`, `create_generate_rule`,
  `update_generate_rule`, `delete_generate_rule` (enforcing `confirm_zone` after authorization per `specs/012`), and
  `preview_generate_rule` (plus `generate_mode` on `import_zone` and `$GENERATE` export on `export_zone`), gating write
  tools on `manage_generate`, enforcing `views_mode: "explicit"` and `D-0067` sanitization, and recording
  `origin="mcp"`;
  (3) added CLI `udns-server zone generate list|add|delete|preview` (online over `udns.sock` and offline fallback, plus
  bash/zsh completions), updated `zone import`/`export`/`check`/`mem` for BIND `$GENERATE` directives, wired
  `dnssec.dynamic_*` into `SignerOptions.Dynamic`, `transfer.max_xfr_expand` into `TransferOptions`, and exposed
  `udns_dnssec_dynamic_*` metrics on `/metrics`;
  (4) expanded `test/roles/matrix.go` to 114/114 operations with F21 multi-tenant assertions (`manage_generate`,
  `views_mode: "explicit"`, `linked_pair` `404` anti-oracle, and `D-0067` sanitization) and updated English docs
  (`docs/api.md`, `docs/mcp.md`, `docs/cli.md`) (tasks `138`, `142`, `143`).
- **Add F21 Web UI **Generate ($GENERATE)** zone tab, Live Preview, IP/FQDN simulator, BIND `generate_mode`, and `Auto-PTR` + DNSSEC UI (`web/`, `docs/web-interface.md`):**
  added `/zones/:zone/generate` (`GeneratePage.tsx`) with BIND syntax ↔ CIDR block form, auto-link zone selector with
  full zone pagination, abort-safe Live Preview (5 first + 5 last samples on both sides), view-isolated *"Test IP or
  FQDN"* simulator with 1-click *"Create explicit override"* (and pending-draft protection on `RecordsPage.tsx`),
  compact active-rule banner on `RecordsPage`, `generate_mode` (`dynamic`/`expand`) on BIND import, `Auto-PTR` + DNSSEC
  RFC 4470 notice on `SettingsPage`/`DnssecPage`, `412 version_conflict` handling including `current: null`, Vitest +
  `axe` coverage (`86.4%`, 0 violations), `TestFirstLoadBudget` (`262.6 KB` <= `500 KB` gzip), and Chrome real-server
  browser tests (task `139`).
- **Add F21 E2E `make generate` suite and update `make mcp` (`49` tools) and `make sync` (`v3 ↔ v4`) (`test/generate/`, `test/mcp/`, `test/sync/`, `scripts/`, `Makefile`, `docs/development.md`, `docs/performance.md`):**
  registered `generate` in `CHECK_FULL_STEPS` verifying 66 byte-for-byte BIND 9.20 `named-checkzone -D` comparisons,
  bidirectional `linked_pair` + `suppress_paired_override` + `sync_ptr`, IPv6 `/64` O(1) at 11.5k QPS within 256 MiB
  RAM, 82 `unbound` (`AD=1`) + 82 BIND `delv +vtrace` RFC 4470 DNSSEC proofs (including ENT, wildcards, `Auto-PTR`,
  Ed25519, CSK rollover, and Algorithm Rollover Step 1), *water torture* rate-limiting, BIND import/export + signed AXFR
  (`dnssec-verify -z`), real `v0.17.0 (v3) <-> v0.18.0 (v4)` P2P rolling upgrade, and 0 leaks across 66 secret canaries;
  updated `make mcp` (`49` tools, `346` matrix checks) and `make sync` (`v3 <-> v4`) (task `140`).

## [0.17.0] - 2026-12-30

### Added

- **Add F20 PEM/PKCS#8 encrypted and BIND v1.3 DNSSEC private key codec (`internal/dnssec`, `docs/dnssec.md`):**
  implemented `ImportPrivateKey`/`ExportPrivateKey` and `EncryptPKCS8PEM`/`DecryptPKCS8PEM` (PBES2 PBKDF2-HMAC-SHA256
  210,000 iterations + AES-256-GCM with 16-byte tag, plus AES-CBC OpenSSL interop) covering all six `D-0059` active
  algorithms (`8`, `10`, `13`, `14`, `15`, `16` including Ed448 RFC 8410 OID `1.3.101.113`), PEM PKCS#8/SEC1/PKCS#1
  and BIND v1.3 formats, anti-CPU-DoS RSA DER/BIND pre-validation, buffer zeroing (`D-0064`), and `FuzzImportPrivateKey`
  (task `124`).
- **Add F20 DNSSEC key import, atomic `master.key` rotation, local TLS sealing, and 30-day pending CSR purge (`internal/store`, `internal/backup`, `docs/storage.md`):**
  implemented `ImportDNSSEC` (`ds_already_published: true|false`), `RollImportDNSSEC`, `ErrKeyTagCollision`, `AllDNSSEC`,
  `DNSSECKeyPrivate`, `SealLocal`/`OpenLocal`, `MasterKeyStatus`, two-phase atomic `RotateMasterKey` with local TLS file
  re-encryption (`prepare`/`commit`/`abort`) and post-commit rename safety, and 30-day non-symlink `pending-csr.key.enc`
  daily retention purge (task `125`).
- **Add F20 managed TLS/CSR zero-drop hot-reload, ACME RFC 8555 §7.3.5 `keyChange`, and `mcp.key_management` config (`internal/cert`, `internal/config`, `deploy/examples/config.yaml`, `docs/configuration.md`, `docs/dot-doh.md`):**
  added `cert.Manager` (`atomic.Pointer` zero-drop hot-reload with ALPN `acme-tls/1` delegation, `secureDir` anti-symlink/FIFO
  storage under `<data_dir>/tls/`, PEM upload and `GenerateCSR`/`CompleteCSR`/`CancelCSR`, SHA-256 fingerprint inspection,
  controlled private key export with `clearPrivateKey`, two-phase master-key re-encryption), ACME `RenewNow` and RFC 8555
  §7.3.5 `RollAccountKey`, and `mcp.key_management` / `UDNS_MCP_KEY_MANAGEMENT` (`disabled` | `lifecycle` default | `full`)
  (task `126`).
- **Add F20 opt-in token key capabilities, 5-minute session re-authentication, and 10 key authorization actions (`internal/auth`, `docs/accounts.md`):**
  added `Scope.ManageKeys` and `Scope.ExportPrivateKeys` (both defaulting to `false`, preserving `D-0053`/`D-0034`),
  `Manager.Reauthenticate` (`ReauthWindow = 5m`, `ErrReauthRequired`), and 10 key control/export actions enforcing
  anti-oracle ordering and multi-tenant isolation including `@default >= Editor` for TSIG keys (task `127`).
- **Add F20 private key management HTTP API, 20 MCP key tools, managed TLS/system wiring, and OpenAPI contract (`internal/server/dnssec.go`, `internal/api/`, `internal/mcp/`, `internal/config/`, `cmd/udns-server/`, `openapi.yaml`, `test/roles/matrix.go`, `web/src/api/`, `docs/`):**
  (1) extended `openapi.yaml` to 109 operations and 56 RFC 9457 problem codes (19 new routes: `POST /session/reauthenticate`,
  `POST /zones/{zone}/dnssec/keys/import`, `POST /zones/{zone}/dnssec/keys/{key}/export`, `PUT /zones/{zone}/tsig-keys/{key}`,
  `POST /zones/{zone}/tsig-keys/{key}/rotate`, `POST /zones/{zone}/tsig-keys/{key}/export`, `GET /keys`, `GET /keys/dnssec`,
  `GET /keys/tsig`, `GET /keys/tls`, `PUT /keys/tls/certificate`, `POST /keys/tls/csr`, `DELETE /keys/tls/csr`,
  `POST /keys/tls/export`, `POST /keys/tls/acme/renew`, `POST /keys/tls/acme/roll-account-key`, `GET /keys/system`,
  `POST /keys/system/generate-secret`, and `POST /keys/system/rotate-master-key`; 6 new error codes: `reauth_required`,
  `key_tag_collision`, `read_only_secret_source`, `tls_not_configured`, `acme_not_configured`, `no_pending_csr`; opt-in
  token capabilities `manage_keys` and `export_private_keys` defaulting to `false`; `id`/`private_status` on DNSSEC keys
  and `allow_transfer_eligible`/`private_status` + `secret`/`bind_conf` import on TSIG keys), regenerated
  `internal/api/openapi.json`, `web/src/api/contract.ts`, and `web/src/api/problem-codes.json`, and updated
  `internal/api` with strict `D-0053`/`D-0071` opt-in token gating, 5-minute session reauthentication, multi-tenant
  isolation, `Cache-Control: no-store` + `Pragma: no-cache`, temporary secret buffer `clear()`, and `security` audit
  logging with zero secret leakage;
  (2) expanded the MCP server (`internal/mcp`) to 44 tools by adding all 20 F20 key management tools across DNSSEC, TSIG,
  TLS/ACME, and local system keys, enforcing `mcp.key_management` (`disabled` | `lifecycle` default | `full`),
  `DestructiveHint: true` with explicit `confirm_target`, opt-in token flags, and `security` audit logging;
  (3) wired unified `*cert.Manager` across HTTPS, DoH (H1/H2/H3), DoT, DoQ, XoT, and XoQ in `cmd/udns-server` for
  zero-drop managed/CSR/ACME/file hot-reload and persisted managed TLS auto-start (including DoT/DoQ config validation),
  daily 30-day pending CSR cleanup, `SystemKeysProvider` (`backup.key` verifier fingerprint, `sync.group_secret` status,
  24-hour backup recency), atomic `master.key` + `managed.key.enc` re-encryption, immediate `OnTSIGChange` cache refresh,
  and `mcp.key_management` configuration;
  (4) expanded `test/roles/matrix.go` to 100% live coverage across all 109 OpenAPI operations and 18 actors (including
  reauthenticated sessions, un-reauthenticated `403 reauth_required` checks, and `manage_keys` / `export_private_keys`
  tokens) and updated English documentation (`docs/api.md`, `docs/mcp.md`, `docs/dnssec.md`, `docs/acme.md`) (task `128`).
- **Add F20 unified Keys Web UI, DNSSEC/TSIG import/export/rotate, Server TLS/CSR/ACME, System Keys, session re-authentication, and opt-in token key capabilities (`web/`, `docs/web-interface.md`):**
  added the top-level **Keys** section (`/keys` with fail-closed tabs **DNSSEC Keys**, **TSIG Keys**, **Server TLS & ACME**,
  and **System Keys**), in-memory session re-authentication (`ReauthDialog`), one-click SHA-256 fingerprint copy (XoT/XoQ),
  PEM upload / server-side CSR generate-complete-cancel / ACME renew and account key roll, 32-byte secret generator and
  atomic `master.key` rotation, DNSSEC/TSIG zone page import/export/edit-scope/rotate actions with live `412` `If-Match`
  resync, opt-in `manage_keys`/`export_private_keys` token checkboxes defaulting to unchecked, full Vitest + `axe` WCAG 2.2 AA
  coverage (`88.5%`, `252,105 B` gzip <= 500 KB), real Google Chrome flows (`88` states), and `docs/web-interface.md`
  (task `129`).
- **Add F20 `make keys` E2E verification suite and expand `make mcp` to 44 tools (`test/keys`, `test/mcp`, `scripts/check-keys.sh`, `scripts/check-mcp.sh`, `Makefile`, `docs/development.md`):**
  registered `make keys` in `CHECK_FULL_STEPS` proving BIND v1.3 `dnssec-keygen` import across all 5 required algorithms
  (`8`, `13`, `14`, `15`, `16`) with P2P sync and independent `unbound`/`delv` validation, controlled private key export
  and `D-0053`/multi-tenant isolation, TSIG rotate + live RFC 2136 UPDATE, zero-drop TLS/CSR hot-reload across HTTPS,
  DoH, DoT, and DoQ, Pebble ACME `renew` and RFC 8555 §7.3.5 `keyChange`, atomic `rotate-master-key` surviving container
  restart on the same volume, and 0 secret leaks across 21 log files / 148 canaries; expanded `make mcp` across all 44
  tools and `mcp.key_management` modes (`disabled`, `lifecycle`, `full`) (task `130`).

## [0.16.0] - 2026-12-29

### Added

- **Expose effective caller roles on `RecordGroup`/`View` and `User.tenants` in `/api/v1` (`internal/auth`, `internal/api`, `openapi.yaml`, `web/src/api`):**
  added optional `RecordGroup.role` (`GroupRole`), `View.role` (`DefaultViewRole`, mapping `administrator -> zone_admin`),
  and Global Admin `User.tenants` backed by `Auth.AccountTenants` with strict restricted-token refusal and anti-oracle
  isolation (task `120`).
- **Add F19 multi-tenancy web UI, granular zone/view/group permissions matrix, Tenants pages, extended token scopes, and strict view/capability isolation (`web/`, `docs/web-interface.md`):**
  (1) extended `web/src/api/client.ts` and the simulated mock server (`web/src/mock/`) with all 14 new multi-tenancy
  and granular permission endpoints (`getPermission`, `setPermission` with `views_mode`/`views`/`capabilities`/`record_rules`,
  `listGroupPermissions`, `getGroupPermission`, `setGroupPermission`, `deleteGroupPermission`, `listTenants`,
  `createTenant`, `getTenant`, `updateTenant`, `deleteTenant` with `force`, `listTenantMembers`, `getTenantMember`,
  `setTenantMember`, `deleteTenantMember`) plus optional `tenant_id` on zone/group creation and updates, optional `?view=`
  on history/restore/import/export, and extended API token scopes (`views`, `all_record_groups`, `record_groups`,
  `capabilities`);
  (2) redesigned `UserPage` with three accessible sections — **Zone & view permissions** (expandable per-zone matrix
  supporting `none`/`viewer`/`editor`/`zone_admin`, `All views` vs `Specific views` for `@default` and named views,
  granular capability checkboxes, and `record_rules`), **Record group permissions** (`viewer`/`editor`/`group_admin`),
  and **Tenants** (displaying `user.tenants` with add/change/remove membership actions);
  (3) added the **Tenants** navigation entry and `/tenants` + `/tenants/:tenant` pages for Global Administrators and
  tenant members (quotas, `allowed_zone_suffixes`, slug-confirmed deletion with `409 tenant_in_use` and force member
  removal, member role management and delegated member permissions dialog for `tenant_admin` without exposing external
  accounts per `D-0070`, and read-only tenant detail without `/members` requests for `tenant_viewer`/`tenant_editor`);
  (4) updated `AccountPage` token creation and listing with optional per-zone `views`, `all_record_groups`/`record_groups`,
  `capabilities` (blocking whole-zone capabilities other than `manage_groups_binding` when explicit views are set), and
  `rules`;
  (5) enforced strict visual isolation across `ZonesPage`, `NewZonePage`, `NewReverseZonePage`, `ZoneLayout`,
  `RecordsPage`, `ViewsPage`, `DnssecPage`, `TransfersPage`, `TsigKeysPage`, `HistoryPage`, `SettingsPage`, and
  `pages/groups/*`: auto-opening the first permitted named view and omitting **Default** when `default_view_role` is
  `null`, respecting `view.role` and `group.role`, gating all controls by `zone.capabilities`, and allowing `tenant_admin`
  to create zones/record groups in administered tenants;
  (6) fixed a pre-existing async assertion race in `web/src/pages/groups/groups.test.tsx`, added comprehensive Vitest +
  `axe` tests (`web/src/pages/multitenancy.test.tsx`), updated real-browser checks (`web/scripts/browser/`), and
  documented all screens in `docs/web-interface.md` (task `118`).
- **Add F19 multi-tenancy and real `v0.15.0 <-> v0.16.0` fail-closed P2P rolling-upgrade E2E (`make multitenancy`), and update MCP, record-groups, and sync E2E suites (`test/multitenancy`, `scripts/check-multitenancy.sh`, `test/mcp`, `test/groups`, `test/sync`, `Makefile`, `docs/development.md`, `docs/performance.md`):**
  (1) added the `make multitenancy` (`CHECK_FULL_STEPS`) containerized E2E suite proving the complete Phase F19 HTTP API
  and MCP multi-tenant matrix (`views_mode: "explicit"` single-view isolation with `404` on hidden views, `403
  view_access_denied` on `@default`, zero `@default` inheritance/history leakage, anti-hijack `403` without
  `manage_views`, and `zone_admin`; explicit `KindGroupPermission` roles `none`/`viewer`/`editor`/`group_admin` plus
  restricted Global Admin token zero-leak checks; Tenants, `max_zones`/`max_record_groups`/`max_views_per_zone` quotas,
  `allowed_zone_suffixes`, delegated permissions, and `D-0070` `tenant_admin` global-account/cross-tenant boundaries;
  extended token scopes `views`, `record_groups: []`, and `capabilities`) and a real 2-node P2P rolling upgrade
  (`v0.16.0` ↔ `tmsoftbrasil/udns-server:0.15.0`, with an offline fallback built from git tag `v0.15.0`) proving
  fail-closed `404` on `v0.15.0` behind `v3` writes with continuous DNS replication, `0` `invalid_batches`, in-place
  volume upgrade to `v0.16.0`, full `v3` convergence clearing `incompatible_version`, `cgroup memory.peak <= 256 MiB`,
  and `0` secret leaks;
  (2) updated `test/mcp/` (`make mcp`) to exercise all 24 MCP tools (adding `list_views`), explicit `KindGroupPermission`
  provisioning, `scoped_admin` group hiding, and an explicit single-view `view_editor` actor (`148` matrix checks);
  (3) updated `test/groups/` (`make groups`) for F19 fail-closed `KindGroupPermission` enforcement and `test/sync/`
  (`make sync`) for dynamic `PreviousProtocolVersion <-> ProtocolVersion` (`v2 <-> v3`) wire handshakes (task `119`).

### Fixed

- **Eliminate O(N²) view scanning and per-RRset auth lock contention on large zone listings (`internal/store`, `internal/api`):**
  indexed named views per zone (`allViews`) in `zoneCopies` for O(1) `Store.ListViews`, avoided empty view/map
  allocations in `zoneOf`/`listZones`/`findZone`, and hoisted `HasRecordRules`/`ViewRole` checks out of per-RRset loops
  in `r.pick`, `listRRsets`, `viewResult`, and `exportZone` (restoring `zones500-1g-mixed` `api_read_ratio` to `54.19`,
  tasks `122` and `123`).
- **Scope zone history without `?view=` to `@default` when accessible (`internal/api/history.go`, `internal/mcp/tools_history.go`):**
  prevented `GET /zones/{zone}/history` and MCP `get_history` without an explicit `view` parameter from mixing named-view
  batches into default-view history for callers with `@default` access, restoring parity with `POST /zones/{zone}/restore`
  and `ViewQuery` while preserving named-view-only history filtering when `@default == none` (task `121`).
- **Add F19 multi-tenancy authorization engine, HTTP API, OpenAPI contract, and MCP `list_views` (`internal/auth`, `internal/api`, `internal/mcp`, `openapi.yaml`, `test/roles`, `web/src/api`, `docs/`):**
  (1) extended `internal/auth` with granular per-zone roles (`none`, `viewer`, `editor`, `zone_admin`, `administrator`),
  customizable `ZoneCapabilities` (`manage_dnssec`, `manage_views`, `manage_transfers`, `manage_tsig`,
  `manage_groups_binding`, `manage_generate`, `manage_options`), account-level `record_rules`, per-view permissions
  (`views_mode: "all"|"explicit"` with `@default` and fail-closed absent views, `ErrViewAccessDenied` vs `ErrNotFound`
  anti-oracle), segregated fail-closed rolling-upgrade persistence (`KindPermission` revoked in a v2 batch before
  writing `KindScopedPermission`, `D-0034`, `D-0070`), explicit per-group permissions (`KindGroupPermission`:
  `viewer`/`editor`/`group_admin`, ending implicit zone-to-group access), Tenants and Tenant Members (`KindTenant`,
  `KindTenantMember`: `tenant_viewer`/`tenant_editor`/`tenant_admin` with strict `D-0070` boundaries preventing global
  account mutations, resource quotas `ErrQuotaExceeded`, `allowed_zone_suffixes` `ErrZoneSuffixForbidden`, and
  `ErrTenantInUse`), effective union with explicit-view/rule overrides, and extended token scopes (`views`,
  `all_record_groups`, `record_groups`, `capabilities` with forward-compatible preservation of unknown capabilities);
  (2) extended `openapi.yaml` to 90 operations and 50 problem codes (adding 14 endpoints for granular zone permissions,
  group permissions, tenants, and tenant members plus `view_access_denied`, `zone_suffix_forbidden`, `quota_exceeded`,
  and `tenant_in_use`, `?view=` on history/restore/import/export, and multi-tenant fields on `/me`, `/zones`,
  `/record-groups`, and `/tokens`), regenerated `internal/api/openapi.json`, `web/src/api/contract.ts`, and
  `web/src/api/problem-codes.json`, updated `internal/api` with zero default-view leakage (`ZoneViewRRsetCount`,
  `ZoneEffectiveRRsetsWithOptions`, `HistoryQuery.AllowedView`), granular capability guards, and `audit_log` entries,
  and updated `test/roles/matrix.go` to 100% live coverage across all 90 operations;
  (3) added the 24th static MCP tool `list_views` and enforced the full multi-tenant zone/view/group/tenant/quota model
  across all 24 tools and `tools/list` in `internal/mcp` (task `117`).
- **Add F19 multi-tenancy storage kinds, strict view/history isolation, backup support, and fail-closed P2P sync (`internal/store`, `internal/sync`, `internal/backup`, `docs/storage.md`, `docs/sync.md`):**
  (1) added four versioned synchronized item kinds in the existing `item` table without a new SQLite migration:
  `KindScopedPermission` (`scoped-permission`, owned by zone and account, forbidding non-empty `Key.View`),
  `KindGroupPermission` (`group-permission`, owned by account and record group, mapping `group_created` to
  `item.zone_created` so deleting or recreating either owner voids it across live edits, HLC reserves, snapshots, and
  retention), `KindTenant` (`tenant`, validated by `ValidTenantSlug` `^[a-z0-9][a-z0-9_-]{0,62}$`), and
  `KindTenantMember` (`tenant-member`, owned by account), with key constructors (`ScopedPermissionKey`,
  `GroupPermissionKey`, `TenantKey`, `TenantMemberKey`) and strict UTF-8 JSON object / no-`Private` validation;
  (2) added additive `TenantID` (`tenant_id,omitempty`, `D-0034`) to `ZoneData`/`ZoneInfo`/`ZoneOptionsChange` and
  `RecordGroupData`/`RecordGroupInfo`/`CreateRecordGroupRequest`/`UpdateRecordGroupRequest` preserving unknown JSON
  keys, plus lock-free in-memory `TenantResourceCounts` and `ZoneViewRRsetCount`;
  (3) added `EffectiveRRsetOptions` and `ZoneEffectiveRRsetsWithOptions` enforcing strict named-view isolation when
  `IncludeDefaultView == false` (never leaking default-view records, default-view groups, or templates) and optional
  `CanSeeGroup` filtering, while keeping `ZoneEffectiveRRsets` retrocompatible;
  (4) added `HistoryQuery.AllowedView` filtering per-change views across all views of a zone and omitting empty batches
  completely while paginating until `Limit` visible batches are collected;
  (5) bumped P2P sync wire protocol to `ProtocolVersion = 3` (`PreviousProtocolVersion = 2`, `D-0034`, `D-0070`) with
  `KindMinProtocolVersion`, `BatchMinProtocolVersion`, `ProtocolClocks`, and `ExportSnapshotForProtocol` /
  `ExportSnapshotForProtocolWithClocks` so `v0.15.0` (`v2`) peers apply legacy `KindPermission` revocations and DNS
  edits immediately (fail-closed, even behind or inside a mixed `v3` batch via loop-free filtered snapshots) while
  withholding `v3` multi-tenant batches/items with an `incompatible_version` warning, zero `invalid_batches`, and
  partial-pruning-safe `Received` capping until upgrade, then converging automatically on `v3`;
  (6) added full `Create`/`Verify`/`RestoreNewGroup` support (`VerifyResult.Tenants`) and regression tests in
  `internal/backup` (task `116`).

## [0.15.0] - 2026-12-29

### Added

- **Add DNS Record Group composition, placeholder expansion, and merge engine (`internal/dns`, `docs/dns.md`):**
  implemented `ValidRecordGroupName`, `ParseGroupOwner`/`FormatGroupOwner`/`ResolveGroupOwner`, linear single-pass
  `ExpandGroupPlaceholders` (`{{zone}}`, `{{zone_fqdn}}`, and backslash escapes `\{{zone}}`/`\{{zone_fqdn}}`),
  `ValidateGroupRRset`/`CompileGroupRRset` (forbidding `SOA`, non-editable types, `@ NS` without `allow_apex_ns`,
  and `merge: true` on singletons `CNAME`/`DNAME`/`SOA`), and `ComposeZoneLayers` (strict 5-layer precedence
  `view_own > view_groups > zone_own > zone_groups > template`, canonical deduplicating `merge: true` with 32 KB cap,
  `override_groups: true`, bidirectional CNAME exclusivity warnings, per-zone dependent error isolation, and fuzz
  targets `FuzzExpandGroupPlaceholders`/`FuzzComposeZoneLayers`) with zero external DNS libraries (`D-0024`,
  `D-0069`) (task `111`).
- **Add Record Groups Web UI and Zone/Views integration (`web/`, `docs/web-interface.md`):**
  (1) extended `web/src/api` (`client.ts`, `shapes.ts`, `problem.ts`, `types.ts`) with full support for all 14
  `/record-groups*` endpoints, `getRRset` (`GET /zones/{zone}/rrsets/{name}/{type}`), `include_inherited` on `rrsets`,
  `override_groups` on `putRRset`/`saveBatch`, `record_groups` on zones and views, `GroupInUseProblem`
  (`zone_count`/`zones`) parsing, and English messages for the 5 Record Group problem codes (`group_in_use`,
  `duplicate_record_group`, `group_apex_ns_forbidden`, `group_merge_singleton`, `too_many_record_groups`);
  (2) added the **Record groups** navigation entry (`/record-groups`) with searchable list, record/zone counts,
  `Disabled`/`Allow apex NS` badges, and administrator-only creation, plus `/record-groups/:group` tabs **Records**
  (relative owners, `{{zone}}`/`{{zone_fqdn}}` hints, `merge` flag disabled on `CNAME`/`DNAME`/`SOA`, full metadata,
  `dry_run` impact preview with `impacted_zones_count` and visible zone warnings, and `412` conflict resolution),
  **Linked zones** (D-0067 tenant-filtered list, server-side zone search and bulk `attach` with optional view/position,
  and bulk `detach` with `materialize: true`), **History** (timeline, diff, and impact-previewed restore), and
  **Settings** (concurrent-safe `useEdits` metadata updates and exact-name deletion handling `409 group_in_use` with
  explicit `Force detach and delete`);
  (3) integrated Record Groups into Zone **Settings** (add, reorder, detach with materialization, and `group_warnings`),
  **Views** (display/edit/reorder per-view `record_groups` up to 32 and `group_warnings`), and **Records**
  (`Show inherited` toggle with graceful `403` fallback, `Origin` filter `All`/`Direct`/`Inherited`, XSS/Bidi-safe
  `<Data />` provenance badges `Group: <name>`/`Template`/`Default view`/`Merged`/`Overridden`/`Overrides groups`,
  safe editing of merged direct RRsets without materializing group values, one-click **Override locally**, and
  `override_groups` in `RecordDialog`);
  (4) updated the simulated server (`web/src/mock/`), Vitest unit/accessibility/XSS/contract tests, and Google Chrome
  E2E suites (`web/scripts/browser/` including real-server and simulated light/dark 360px/1280px runs) (task `114`).
- **Add F18 Record Groups E2E verification (`make groups`), MCP 23-tool E2E suite, and schema-10 crash parity (`test/groups`, `scripts/check-groups.sh`, `test/mcp`, `test/crash`, `Makefile`, `docs/development.md`):**
  (1) added the `make groups` (`CHECK_FULL_STEPS`) Docker E2E suite proving `std-site-01` across 200 zones (20
  DNSSEC-signed across `NSEC3` and `NSEC` plus 180 unsigned) in a 3-node synchronized P2P cluster (1 CPU / 256 MB
  each), single-batch `www A` propagation with SOA serial advancement and independent BIND `delv` + NLnet Labs
  `unbound` DNSSEC validation, precedence (`zone > g1 > g2 > template`), `merge: true` deduplication,
  `override_groups: true`, reordering `[g1, g2]` → `[g2, g1]`, non-blocking cross-zone `CNAME` conflict without
  cross-tenant leaks (`D-0067`), zero-downtime `detach` with `materialize: true`, `cgroup memory.peak <= 256 MiB`, and
  zero secret leaks;
  (2) updated `test/mcp/` (`make mcp`) to exercise all 23 MCP tools (including all 11 record-group tools with
  `origin="mcp"` history, `confirm` guards, and `include_inherited`/`override_groups`) and the full 5-role × 23-tool
  matrix with `D-0067` cross-tenant non-leakage;
  (3) extended `test/crash/` (`make crash`) with full schema-10 modeling (`group_rrset`, `dropped_group_rrset`,
  `reserve.group_created`, and `KindRecordGroup` lineage/newest/dropped/reserve invariants and defect tests) (task `115`).
- **Add Record Groups HTTP API, OpenAPI contract, authorization, MCP tools, and CLI subcommands (`openapi.yaml`, `internal/auth`, `internal/api`, `internal/mcp`, `cmd/udns-server`, `test/roles`, `web/src/api`, `docs/`):**
  (1) added `ReadRecordGroup`, `EditRecordGroup`, `ManageRecordGroup`, `HasAnyZoneRole`, and `CanSeeZone` to
  `internal/auth` (prepared for F19 multi-tenancy) while blocking zero-zone accounts, `acme_only` tokens, and granular
  `rules` tokens from record groups;
  (2) extended `openapi.yaml` to 76 operations and 46 problem codes (adding `group_in_use`, `duplicate_record_group`,
  `group_apex_ns_forbidden`, `group_merge_singleton`, `too_many_record_groups`, all 14 `/record-groups*` routes,
  `record_groups`/`group_warnings` on zones and views, `?include_inherited=true|false` on `GET /zones/{zone}/rrsets`,
  and `override_groups` on RRset/batch edits), regenerated `internal/api/openapi.json`, `web/src/api/contract.ts`, and
  `web/src/api/problem-codes.json`, and updated `test/roles/matrix.go` to 100% live coverage across all 76 operations;
  (3) implemented all 14 HTTP handlers in `internal/api` with optimistic concurrency (`ETag`/`If-Match`), `dry_run`,
  `materialize`, strict cross-tenant `CanSeeZone` filtering (`D-0067`), and `audit_log` entries;
  (4) added all 11 static MCP tools (`list_record_groups`, `get_record_group`, `create_record_group`,
  `update_record_group`, `delete_record_group` with `DestructiveHint` and `confirm`, `list_group_records`,
  `apply_group_changes`, `attach_record_group`, `detach_record_group`, `get_group_history`, `restore_group`) plus
  `include_inherited` on `list_records` and `override_groups` on `apply_changes` in `internal/mcp` (23 tools total)
  with full role-matrix tests;
  (5) extended `udns-server group` CLI with `list`, `show`, `create`, `delete`, `attach`, and `detach` (online via
  `udns.sock` and offline DB fallback, preserving `group secret`), `trackedDatabase` edit metrics, bash/zsh completion,
  and end-to-end live DNS + DNSSEC + NOTIFY integration tests (task `113`).
- **Add Record Groups storage, SQLite migration 0010, reactive compilation, P2P sync, and encrypted backup/restore (`internal/store`, `internal/sync`, `internal/backup`, `docs/`):**
  added schema migration `0010_record_groups.sql` (`group_rrset`, `dropped_group_rrset`, `group_created` lineage column
  on `change`/`reserve`, and partial index `change_by_group`), new synchronized item kinds `KindRecordGroup` and
  `KindGroupRRset`, `RRsetMeta.OverrideGroups`, ordered `RecordGroups` lists (up to 32) on primary `ZoneData` and
  `ViewData`, reactive in-memory zone/view composition (`groupDeps` reverse index, `dns.ComposeZoneLayers`,
  `auto_hints`, weighted pools, unsigned `ZONEMD`, monotonic SOA serials, IXFR diffs, DNSSEC re-signing, and
  `Subscribe` notifications without duplicating RRsets in SQLite or retaining per-zone composed entries in RAM),
  high-level CRUD, `CommitGroupRRsets` (with `DryRun` and `CanSeeZone` tenant isolation), `AttachRecordGroup`,
  `DetachRecordGroup` (with atomic `Materialize`), `DeleteRecordGroup` (with `ErrGroupInUse` and `Force`),
  `SetViewOptions`, `ZoneEffectiveRRsets`, `GroupHistory`/`GroupAt`/`RestoreGroup`/`PreviewRestoreGroup`, automatic
  expiry of `expires_at` group RRsets, 90-day retention cleanup, additive `D-0034`-compatible streaming P2P snapshots,
  and encrypted backup/verify/restore support (task `112`).

## [0.14.0] - 2026-12-27

### Added

- **Add Web UI screens for F9 query-log export, F15 transfers & Catalog Zones, and F16 SOA timer bounds (`web/`):**
  (1) added NDJSON/CSV query-log export form (`GET /api/v1/query-log/export`) with filter controls and Blob download on
  `QueriesPage`;
  (2) added zone `kind` creation (`primary`, `secondary`, `catalog`, `secondary_catalog`) on `NewZonePage` and `Disabled`
  / kind badges on `ZonesPage`;
  (3) added the `/zones/:zone/transfers` tab (`TransfersPage`) with Transfer Status (`Resync now`, `Send NOTIFY`),
  Transfer Configuration (`allow_transfer`, `also_notify`, `notify_zone_ns`, `primaries`, `allow_notify`,
  `zonemd_validation`, `update_forwarding`, F16 SOA timer bounds `min/max_refresh/retry/expire`, and `group_profiles`
  with `412` conflict handling and unsaved-change tracking), and Catalog Members (`coo`, add/remove) for catalog zones,
  plus simulated mock server support and Chrome E2E browser flows (task `097`).

### Fixed

- **Handle `NotifyResult.error` and disabled-zone transfer actions in Web UI and align final `D-0052` polish (`web/`, `internal/server`, `internal/api`, `specs/005`, `docs/transfers.md`, `deploy/`):**
  rendered `NotifyResult.error` as a danger alert via `<Data>` (instead of a false success toast) and disabled
  `Send NOTIFY` / `Resync now` controls on `disabled: true` zones across `TransfersPage`, `SettingsPage`, and the
  simulated mock server; fixed the TSIG hint class in `NewZonePage`, excluded disabled zones from
  `TransferManager.ZoneKind`, bounded `NotifyResult.error` to 1024 runes and skipped `zone.notify` audit logging
  on error in `internal/api/transfers.go`, and aligned `specs/005`, `docs/transfers.md`, and
  `deploy/examples/config.yaml` (task `110`).
- **Enforce `disabled: true` across `TransferManager` and resolve final `D-0052` polish (`internal/server`, `internal/api`, `internal/dns`, `web/`, `specs/019`, `docs/dns.md`):**
  stopped disabled zones (`disabled: true`) from forwarding `DNS UPDATE` (`IsSecondaryZone`/`ForwardUpdate`),
  pulling/reconciling `secondary` and `secondary_catalog` zones (`ResyncNow`, `runSecondaryLoop`,
  `checkAllSecondaries`, `promoteSecondarySnapshot`, `reconcileCatalog`, `HandleNotify`, `POST /resync`),
  sending outgoing `DNS NOTIFY` (`onZoneChanged`, `NotifyZone`), and answering `AXFR`/`IXFR`/`EDNS EXPIRE` (now
  returning `REFUSED` + `EDE NotAuthoritative` with `result="refused"`, matching `AllowCatalogSOA`); also rejected
  `IPSECKEY` `algorithm != 0` with an empty public key (RFC 4025 §2.6), truncated `TransferStatus.last_error`
  (`<= 1024`) and `addCatalogMember` error details (`<= 2000`) to match OpenAPI limits, corrected the `pvd`
  SVCB/HTTPS parameter description in `docs/dns.md`, marked the exported BIND zone textarea `readOnly` in
  `SettingsPage`, and updated the draft TTL tooltip in `RecordsPage` (task `109`).
- **Fix orphan named-view isolation on non-primary zones and final `D-0052` audit polish (`internal/store`, `internal/api`, `cmd/udns-server`, `docs/`, `test/roles/`):**
  ignored and pruned named views whenever their parent default zone is not `primary` across `newZoneCopies`,
  `loadAllZones`, `Store.renew`, `ViewInfo`, and `ListViews` (closing stale view/DNSSEC override leakage after
  concurrent `OpCreate` `primary + view` vs `secondary`/`catalog`/`secondary_catalog` via `Apply`, `ImportSnapshot`,
  and database reopen); mapped `BuildCatalogRRsets` DNS name length overflows (`version.`, `coo.`, `group.<uid>.zones.`)
  to `store.ErrInvalidInput` / HTTP `422 invalid_request`, returned `404 not_found` for unknown DNSSEC actions before
  the `zone_read_only` guard, preserved `Private` in `createView`/`putView` fallback metadata, bounded local DNSTAP TLS
  PEM reads to regular files <= 1 MiB (`readRegularPEMFile`), updated the F16 SVCB/HTTPS parameter table in
  `docs/dns.md`, and aligned `docs/cli.md` and `test/roles/matrix.go` comments (task `108`).
- **Fix Secondary `kind`/`OpCreate` transition cleanup, Web `setAfter` Weighted RR realignment, and `check-selftest` parity (`internal/store`, `internal/dns`, `internal/server`, `internal/api`, `web/`, `test/check/`, `docs/`):**
  (1) cleared `local_secondary_*` and rebuilt `zoneCopy.served` on `secondary_catalog` ↔ `secondary` transitions and
  concurrent winning `OpCreate` updates (`Store.renew` and `reconcileSnapshotTransferTables`), recompiled `autoPTR`
  when DNSSEC is disabled over an existing `auto_ptr.enabled` zone, rejected trailing bytes on `IPSECKEY` `algorithm=0`
  (RFC 4025 §2.6), returned `FORMERR` on malformed `EDNS EXPIRE` in `HandleStreamTransfer`, and aligned `openapi.yaml`
  descriptions for F11 `rules` tokens (task `105`);
  (2) canonically realigned `weights` to server-ordered `A`/`AAAA` records in `setAfter` (and mirrored canonical IP
  ordering + `AlignWeights` in the mock server) so post-save optimistic state and concurrent `settle`/`rebase` never
  invert Weighted Round Robin weights, and preserved edited `cooInput` across `412` conflicts in `TransfersPage`
  (task `106`);
  (3) updated all 14 drifted mutation patterns across `test/check/selftest.sh`, `selftest-containers.sh`, and
  `selftest-compare.sh` (verified live) and aligned `docs/` DoQ/F11/port-2853 descriptions and `test/roles/matrix.go`
  comments (task `107`).
- **Fix follow-up `D-0052` audit findings in F11 `auto_hints` read scope, Weighted RR alignment, Secondary/DNSSEC/DNSTAP guards, and Web conflict safety (`internal/*`, `cmd/`, `web/`, `docs/`, `deploy/`, `scripts/`):**
  (1) enforced `auth.ReadRecords` checks on resolved `SVCB`/`HTTPS` `auto_hints` targets (`A` and `AAAA`) for
  rule-scoped/`acme_only` tokens in `Store.CommitRRsets`, API, and MCP (including `dry_run=true`, `disabled` zones,
  `template`/`alias_of`, and inherited `auto_hints: true`) via `dns.SVCBHintTargets`; populated `ExpectedKind` across
  all `syncSecondaryZone`/`promoteSecondarySnapshot` writes, refused transfers of expired Secondary zones with
  `SERVFAIL` + `EDEExpired` in `resolveTransferZone`, emitted pending wildcard NSEC/NSEC3 proofs on `DNAME` `YXDOMAIN`
  (`finishAliases`), decoded RFC 1035 escapes in DNSTAP `encodeDNSZoneWire`, enabled strict JSON decoding
  (`DisallowUnknownFields`) on `KindTSIGKey` (`D-0034`), and aligned docs/examples/`check-roles.sh` (task `103`);
  (2) preserved positional `weights` in `RecordDialog` and `drafts.ts` (`diffMeta`/`rebaseDraft`/`isThere`) whenever
  `A`/`AAAA` record values or order change so Weighted Round Robin weights are always re-aligned by the server,
  included preserved `group_profiles` fields in `TransfersPage` `412` conflict detection, and added inline `Auto-PTR`
  TTL validation plus `prefix`/`separator` `<Data>` display in `SettingsPage` (task `104`).
- **Fix second-pass `D-0052` audit findings across store, backup, DNS/server, API, MCP, metrics, CLI, docs, and Web UI (`internal/*`, `cmd/`, `web/`, `specs/`, `docs/`, `deploy/`, `test/mcp/`):**
  (1) propagated `alias_of`/`template` target changes (edits, disable/enable, kind changes, deletions) transitively in
  `reconcileSnapshotTransferTables` to invalidate `local_ixfr_diff` and advance dependent SOA serials, added atomic CAS
  `Store.ExpireSecondaryIfDue` used by `checkAllSecondaries`, filtered inactive/disabled RRsets in `otherAutoHints`, and
  preserved `.s3-pending.json` until scheduled `WriteLocal` succeeds (task `099`);
  (2) set `committedUpdate` and `Reply.Zone` in `ForwardUpdate` so RRL never drops/truncates/429s committed forwarded
  UPDATEs and per-zone query logs/DNSTAP record them, rejected granular F11 `rules` TSIG keys in transfer/NOTIFY/EXPIRE/Catalog
  authorization (`tsigKeyAllowedForTransfer` and `validateTransferTSIGKeys`), enforced `effectiveIdle`/shutdown deadlines
  before pre-ACL XoT/DoT replies, awaited `readLoop` (`readDone`) and tracked `ownConn` in `xotConnPool.closeAll`,
  restricted RFC 7314 `EDNS EXPIRE` to authoritative apex `SOA` `NOERROR` replies, ignored duplicate `(scheme, hashAlg)`
  `ZONEMD` records per RFC 8976 §3.4, preserved PROXY Protocol client ports on UDP `DNS UPDATE`, and triggered automatic
  `NOTIFY` on named-view changes exposed in `allow_transfer` (tasks `100`–`101`);
  (3) restricted `HasRules` tokens to the default view in API (`?view=`) and MCP (`list_records`/`apply_changes`),
  redacted out-of-scope/extra-edit findings in `findingOf`, added `wait_alg_sig`/`wait_alg_retire` to `udns_dnssec_steps`,
  tracked `SetZoneTransferConfig`/`SetCatalogMembers` in `udns_edits_total`/`udns_conflicts_total`, rejected zero
  `expires_at` in MCP `apply_changes` and empty `zone` in `POST /catalog-members`, fixed `completion bash|zsh` flags
  (`--hours`, `backup restore`, `healthcheck --timeout`, `group secret --json`), and aligned `specs/004`, `docs/`,
  `deploy/examples/config.yaml`, and MCP E2E 12-tool coverage (task `101`);
  (4) rendered F11 `rules` in `AccountPage`/`TsigKeysPage`, preserved edited fields across `412` resyncs and sibling
  actions in `SettingsPage`, `TransfersPage`, and `ViewsPage` (`useEdits`), wrapped `auto_ptr.suffix`/conflict echoes and
  `ImportZoneWarning.type` (`Untrusted`/`isFree`) in `<Data>`, surfaced legacy `minimum_refresh`, deferred Blob URL
  revocation in `QueriesPage`, tracked raw `dirty` drafts and non-empty ACLs/TSIG scope in `TransfersPage`/`mock`,
  enforced UTC `Z` `<= 40`-char `expires_at` in `RecordDialog`, and rendered `<Time>` + F10/F11 metadata diffs in
  `RecordsPage`/`ReviewDialog` (task `102`).
- **Fix final audit (`D-0052`) sync race, escaped-dot RBAC bypass, `auto_hints` disclosure, and Web transfer safety (`internal/sync`, `internal/auth`, `internal/api`, `internal/mcp`, `internal/server`, `web/`):**
  (1) deep-cloned deferred batches (and `Change.Private` buffers) under `e.mu.RLock()` in `retryDeferredBatches` so
  concurrent `deferAheadBatch` replacements cannot race or zero in-flight secret material;
  (2) switched `internal/auth.matchesAnyRule` from string suffix matching to wire-level `dns.Name` comparisons via
  `ParseRulePattern`, closing escaped-dot sibling RBAC bypasses (`evil\.dyn.example.com` vs `*.dyn.example.com`);
  (3) filtered `KindRRset` entries in API and MCP `viewResult` through `r.sees(...)` so rule-scoped tokens cannot
  observe out-of-scope sibling `SVCB`/`HTTPS` `auto_hints` changes (including during `dry_run=true`);
  (4) preserved `group_profiles` XoT/XoQ transport, TSIG, TLS pinning, ACL, `update_forwarding`, and `minimum_refresh`
  fields across `TransfersPage` saves, removed the `D-0067`-disallowed TSIG input from `NewZonePage` (mirroring `D-0067`
  in the mock server), and closed DoQ/XoQ `quic.Transport` instances and XoT `readLoop` goroutines cleanly on shutdown
  (task `098`).
- **Fix Web UI `O-21` conflict/editing bugs, polling/request timeouts, and UI/CSS contrast/expiry edge cases (`web/`):**
  Added `currentZone(error)` and `60 s` default request timeout in `client.ts`, prevented overlapping `/status` polls in
  `StatusProvider`, added `412` diffs/resync/custom `report_channel` validation/`importResult.warnings` in `SettingsPage`,
  fixed `CAA > 255 B` and empty/multi-string `TXT` quoting in `records.ts`, fixed `PasswordPage`, `SignOutPage`, and
  `ViewsPage` conflict/state handling, unified `beforeunload` in `UnsavedProvider`, improved toast focus/hover contrast
  in `styles.css`, and enforced 4-digit year validation (`1000..9999`, `max="9999-12-31"`) in `expiry.ts`, `AccountPage`,
  and `TsigKeysPage` (task `096`).
- **Harden `ImportZone`, wire `AutoPTR`/`UpdateSVCBHints`, `RecomputeZONEMD`, `DNAME` cuts, and `PrivateKey.Clear()` (`internal/dns`, `internal/dnssec`):**
  (1) tightened `parseBINDCommentMeta` to structured `disabled` prefixes, switched `accEntry` deduplication to O(1)
  canonical keys, fixed Azure empty `targetResource`, Technitium structured `rData` (`DS`/`TLSA`/`SSHFP`/`SVCB`/`HTTPS`/`URI`/`NAPTR`),
  Cloudflare `SVCB`/`HTTPS` target FQDNs, and `parseBINDTTL` overflow checks;
  (2) pre-compiled `AutoPTR` wire templates for zero-string-alloc hot-path PTR synthesis and rewrote `UpdateSVCBHints`
  directly over RFC 9460 SvcParams wire format;
  (3) deduplicated `(scheme, hashAlg)` pairs in `RecomputeZONEMD`, fixed `Zone.setCuts` and `dnssec.isCutBoundary` for
  `DNAME` boundaries, and added `(*dnssec.PrivateKey).Clear()` (`D-0064`) (task `091`).
- **Harden `store`, `sync`, `server`, `metrics`, `config`, `backup`, and `cert` (`internal/*`):**
  (1) supported `Store.SetDetails` on Secondary zones, preserved unknown future JSON fields (`D-0034`) in
  `SetZoneTransferConfig`/`SetCatalogMembers`, eliminated `SaveWaits`/`ResetIdentityForNewGroup` TTL races, and guarded
  stale secondary writes with `ErrStaleSecondary`;
  (2) bounded `local_ixfr_diff` per zone (`64` diffs / `16 MiB`), split `IXFRDiffs` into metadata-first queries,
  hardened `CatalogZone` `unique_id`/`group` validation and SOA preservation, fixed `alias_of`/`template` dependent
  publication and SOA serials, and added `access_log` FIFO safety cap (`1,000,000` rows), orphan `.udns-restore-*`
  cleanup, chunked `purgeDatabase` with `incremental_vacuum`, persistent `backups/.s3-pending.json` retry queue, cloned
  ACME HTTP transport, and `D-0064` secret zeroing;
  (3) preserved `"invalid: ..."` `ZoneMDStatus` on Secondary `enforce` rejection, made `UpdateRule` fail-closed on empty
  `Types`, excluded `SOA.MNAME` from `notify_zone_ns` and bounded parallel `NotifyZone`/`ResyncNow`, hydrated catalog
  state on startup, hardened XoT pool timeouts/retries, fixed RRL `NoData` classification, DoQ UDP options/backoff,
  `SO_REUSEPORT` fallback, firewall root-wildcard rejection, aggregate `TransferCollector` cardinality, context-scoped
  `Signer` renewal, `PrivateKey.Clear()` lifecycle, and `AutoPTR` on unsigned named views (tasks `092`–`093`).
- **Wire F11 granular `rules`, CLI/MCP parity, auth-failure log rate-limiting, and OpenAPI fixes (`internal/api`, `internal/auth`, `internal/mcp`, `cmd/udns-server`, `openapi.yaml`):**
  (1) added online/offline `udns-server zone mem`, deferred `sd_notify READY=1` while `Waiting=true`, streamed online
  `zone export` over `udns.sock` without the `4 MiB` truncation cap, added `--timeout` to `zone resync`/`notify`, and
  updated `serve --help` SIGHUP keys;
  (2) wired F11 granular `rules` across `internal/auth`, `POST /tokens`, `POST /zones/{zone}/tsig-keys`, `tsigKeyLookup`,
  MCP, `openapi.yaml`, and `web/src/api/{contract,shapes}.ts`; added MCP `PeerPublishedUnsupported`, `transfer`, `_meta`,
  and F6 `view` support;
  (3) fixed per-`kind` `itemsPerZone` batch limits, rate-limited `refusedPassword` `TypeSecurity` logs with `not_logged`,
  and aligned OpenAPI limits (`tlsa-from-pem`, `Index.maximum`, `409 not_enough_memory`, DNS name `maxLength: 1010`, and
  `/query-log/export` trailing-dot/`type`/`ecs` parity) (task `094`).
- **Update `0.13.0` deployment/docs pins, ignore rules, retention specs, and Makefile/scripts quoting (`deploy/`, `docs/`, `specs/`, `Makefile`, `scripts/`):**
  Updated `0.3.12`→`0.13.0` examples and docs (`README.md`, `docs/*`, `deploy/*`), fixed Traefik `acme.json` init
  capabilities/order, added `*.secret`/`*.password`/`*.udnsbak` to `.gitignore`/`.dockerignore`/`dockerignore_want_test.go`,
  updated `specs/004`, `specs/016`, and `specs/017`, and hardened shell quoting and NUL-delimited `gofmt` in `Makefile`
  and `scripts/check-{tests,secrets}.sh` (task `095`).
- **Harden P2P sync, snapshot spooling, and expired-RRset purge (`internal/store`, `internal/sync`):**
  (1) disabled HTML escaping (`SetEscapeHTML(false)`) in `MarshalWireBatch` and `EncodeRRsetMeta` so `<`, `>`, and `&`
  in DNS names or metadata do not expand 6x and exceed `MaxWireMessageSize` (`V08`/`C20`, task `084`);
  (2) bounded concurrent inbound P2P `SnapshotSpool`s (1 per peer and 2 globally) and made `applyLoop` discard queued
  spools when `protocolFailure` is set (`V14a`, task `085`);
  (3) added explicit RAM budgets (`32 MiB` owner metadata, `500k` tracking entries with 128-bit digests) in
  `prepareSnapshotStream` and incremental `affectedNames` flushing in `importSnapshotIter` (`V14b`, task `086`);
  (4) closed connections and preserved exponential backoff on `sendHave`/`pushNeeded` failures (`V16`, task `087`),
  stopped `advancePeerHave` from advancing `caughtUpAt` without a fresh `msgHave` (`V41a`, task `088`), and closed
  connections on transient local `Store.Apply` errors so reconnect retries without leaving permanent sequence gaps
  (`V41b`, task `089`);
  (5) chunked `PurgeExpiredRRsets` with adaptive bisection on `ErrTooManyItems`/`ErrBatchSize` and per-zone error
  isolation (`V38`/`C22`, task `090`).
- **Fix EDNS `report_channel`/UDP 512 B budget, RFC 7314 `EDNS EXPIRE` clamping, and IXFR snapshot race (`internal/dns`, `internal/server`):**
  (1) expanded `Builder.ednsInline` and `answer.begin` option scratch to `320 B`, accounted for `Question` wire length
  before attaching optional EDNS options, and cleared response option flags in `answer.recovered` (`V34`/`M15`, task
  `076`);
  (2) applied `[min_expire, max_expire]` clamping to `SOA.Expire` before applying upstream `EDNS EXPIRE` so cascading
  secondaries expire monotonically instead of clamping back to `min_expire: 1h` (`V35`/`M11`, task `077`);
  (3) validated/truncated `IXFRDiffs` to `curSOA`'s exact serial in `buildIXFRRecords`, falling back to AXFR when a
  concurrent write advances past the streamed `ServedSnapshot` (`V36`/`M18`, task `078`).
- **Fix query-log rotation pagination precision, prompt `SIGTERM` maintenance cancellation, and DNSTAP shutdown accounting (`internal/log`, `cmd/udns-server`):**
  (1) aligned `fileSink` active-file `start` and rotated query-log timestamps to microsecond precision (`timeLayout`) so
  `ReadQueryLogContext` never skips rotated files across pagination boundaries (`V20`, task `079`);
  (2) ran `purgeExpiredRRsets` and `checkSwitchExpiry` asynchronously under a single-flight cancelable wait context
  with explicit DB timeout so `SIGTERM` arms the shutdown watchdog immediately (`V22`, task `080`);
  (3) added an `ingressMu` happens-before barrier and separate post-close `rejected` counter in `dnstapWriter` so
  `LogDNSTAP` cannot race past `Shutdown` and `settle()` accounting stays exact (`V42`, task `081`).
- **Fix Web UI editable-field corruption and F10/F11 metadata preservation (`web/`):**
  (1) stopped using `plain()` for editable inputs/comparisons in `RecordDialog`, `SettingsPage`, `RecordsPage`, and
  `drafts.ts`, eliminating bidi `\u2068...\u2069` / `[U+0020]` corruption of UTF-8 comments and options (`V43a`/`M07`,
  task `082`);
  (2) preserved F10/F11 record metadata (`disabled`, `comment`, `expires_at`, `auto_hints`, `sync_ptr`, `weights`)
  across `null` clears, `isThere` retries, concurrent `settle()`, undo during `sending`, and `412` conflict rebasing
  (`V43b`/`M08`, task `083`).
- **Clarify multi-node vs standalone migration rollback guidance in `ErrNewerSchema` and `docs/storage.md` (`internal/store`, `D-0066`):**
  Updated `ErrNewerSchema` and storage documentation to instruct multi-node group rollbacks to rejoin cleanly with a
  fresh `ServerID` (removing the old identity from peers, zero lost edits via `D-0034`) and restrict restoring
  `udns.db.schema-<n>` to standalone servers or full simultaneous group rollbacks, preventing `ServerID`/sequence reuse
  after schema migrations (task `039` part a).

- **Fix startup data race on `s.db` interface between `EditsCollector` (`/metrics`) and `openDatabase` (`cmd/udns-server`):**
  Moved `metrics.EditsCollector(s.editStats)` registration from `startMetrics` to `openDatabase` immediately after
  assigning `s.db`, establishing happens-before synchronization via `Registry.mu` so concurrent Prometheus scrapes
  during startup can no longer race or torn-read `s.db`.
- **Fix `SecondaryStatusFor` zone-hierarchy lookups and disabled secondary responses (`internal/store`, `internal/server`):**
  Fixed three secondary zone hierarchy and state bugs:
  (1) omitted `disabled: true` secondary zones from `secStatus` in `newZoneCopies` so disabled secondaries return
  `REFUSED` (`EDENotAuthoritative`) or fall back to an active parent zone instead of `SERVFAIL`;
  (2) added exact-match `ServedSnapshot.SecondaryStatus(zone)` and used it for active-zone expiry checks in `Responder`
  as well as `TransferManager.Stats` and `EDNSExpireSeconds` so an expired/disabled parent secondary never takes down an
  active child primary (or leaks `ExpireAt` into child zones);
  (3) checked `SecondaryStatusFor(q.Name)` whenever a secondary subzone is deeper than `defZone`, returning `SERVFAIL`
  (`EDENotReady`/`EDEExpired`) instead of cacheable parent `NXDOMAIN`, while preserving RFC 4035 §3.1.4.1 parent `DS`
  delegation answers and task `065` `CatalogZone` handling.
- **Migrate pre-0008 `rrset_meta` backups on `RestoreNewGroup` and preserve legacy `RRsetMeta` in `RestoreZone` and `SyncPTR` (`internal/store`, `internal/backup`):**
  Fixed three pre-0008 `rrset_meta` transition gaps from task `035` (`DEC-P05`):
  (1) ran `migrate0008RRsetMeta(t)` inside `importSnapshotIter` when `backup && newGroup && s.hasRRsetMeta` (without
  running on P2P snapshots, preserving `D-0034`) so pre-0008 backups restored via `--new-group` migrate cleanly to
  per-RRset `rrset.meta` (`specs/015:47`);
  (2) detected structural legacy `"rrset_meta"` stripping in `commitExistingZoneDiff`, forcing `rrset.meta` backfill
  for unchanged RRsets and ordering the `KindZone` strip after RRset groups on multi-batch restores so `disabled: true`
  RRsets are never re-enabled;
  (3) preserved legacy `PTR` metadata from `legacyZoneRRsetMeta` in `buildSyncPTREdits` when `ptrRow.meta == ""` while
  still respecting explicit `"{}"` clears.
- **Neutralize CSV formula injection (CWE-1236) and stop query-log export pagination past `since` (`internal/api`):**
  Hardened `GET /api/v1/query-log/export`:
  (1) added `csvSafe` prefixing `'` to CSV cells beginning with `=`, `+`, `-`, `@`, `\t`, `\r`, or `\n` (including
  leading spaces before formula triggers) across all text columns in `format=csv` while preserving literal values in
  `format=ndjson`;
  (2) stopped reverse pagination in `exportQueries` once timestamps pass `since - 5s` (`exportSinceSkew`, evaluated
  before other field filters so combined filters also terminate early) while preserving out-of-order entries within the
  5-second enqueue jitter window.
- **Eliminate `sync_ptr` cross-tenant reverse-zone existence and PTR-target oracles (`internal/store`, `internal/api`, `internal/mcp`):**
  Fixed cross-tenant information disclosure where `sync_ptr: true` (including `dry_run=true`) returned `404` when a
  reverse zone existed outside the caller's visibility vs `200 OK` when unhosted, and read/matched PTR targets before
  checking permissions on deletion:
  (1) added `store.ErrSkipPTR` and translated `auth.ErrNotFound` in API and MCP `checkPTR` callbacks so invisible
  reverse zones are silently skipped (indistinguishable from unhosted IPs) while visible read-only callers (`Viewer` /
  `acme_only`) still receive `403`;
  (2) moved `checkPTR` ahead of `ed.load(ptrKey)` on PTR removal/replacement so target contents are never inspected
  before authorization;
  (3) skipped `disabled: true` reverse zones in `findHostedReverseZone` (`specs/009`, `docs/api.md`, `docs/mcp.md`,
  `docs/dns.md`).
- **Reject empty and zero-instant `expires_at` values in `POST /api/v1/tokens` and `form.instant` (`internal/api`):**
  Fixed fail-open expiration validation where `"expires_at": ""` or `"0001-01-01T00:00:00Z"` silently created a
  non-expiring API token: rejected empty strings in `form.instant` (avoiding duplicate findings when `f.text` already
  failed), rejected `IsZero()` instants in `createToken` with `422 invalid_request` (`auth.ErrExpired`), and aligned
  TSIG key `"0001-01-01T00:00:00Z"` handling while preserving `"expires_at": null` for permanent tokens per
  `openapi.yaml`.
- **Enforce `CNAME` exclusivity in `ApplyZoneTemplate` and prevent cross-zone blocking and FQDN leaks on `template`/`alias_of` edits (`internal/dns`, `internal/store`, `internal/api`, `internal/mcp`):**
  Fixed three coupled issues when zones link to a parent via `template` or `alias_of`:
  (1) updated `dns.ApplyZoneTemplate` to enforce RFC 1034 §3.6.2 `CNAME` exclusivity with child records taking
  precedence in both directions (respecting `besideCNAME`);
  (2) decoupled `blamer.blame()` in `internal/store/edit.go` using `editedZones` so problems arising only in dependent
  zones during direct edits to the parent zone degrade to warnings (`D-0017`) instead of blocking parent edits/ACME
  with `422 invalid_zone`, while keeping strict validation on direct child edits and `PUT /zones/{child}/options`
  (also mapping `*store.InvalidError` in `setZoneOptions` to `422 invalid_request`);
  (3) filtered cross-zone `result.Problems` and sanitized cross-zone findings in API and MCP (`otherZone`) so responses
  and `dry_run` never leak FQDNs of other tenants' dependent zones (`docs/dns.md`).
- **Align `Signer.signAsBefore` renewal target with `oldSigned` apex keys to prevent `ErrApex` renewal starvation (`internal/server`):**
  Fixed permanent DNSSEC renewal starvation on outdated signed zones (`StateOutdated` with pending `apart` edits) when
  an Algorithm Rollover transitioned Step 1→2 or a different-algorithm `KeySpare` expired while `oldSigned` still served
  the previous apex `DNSKEY` set: added `alignTargetToOldSigned` to align `published` keys, `config.Keys`, and
  `config.Denial` with `oldSigned.Zone()` using available private keys from `z.Private` (clearing transition latches and
  returning cleanly when a required private key is absent) while preserving incremental sliced renewal (`037`) and
  write-lock isolation (`016`).
- **Fix incremental NSEC3 chain corruption on wildcard `NS` cuts and `nodeLinks` reuse on `Delegated` glue swaps (`internal/dnssec`):**
  Fixed two bugs in incremental NSEC3 layout patching (`patchLayoutIncremental` / `patchLayout`):
  (1) added `isCutBoundary` to fall back to `patchLayout` when adding or removing a non-apex wildcard `NS` record so
  all `>= 2` descendants update their NSEC3 presence instead of leaving missing or phantom links (`BOGUS`);
  (2) guarded reuse of `old.chain.nodeLinks` on `sameStructure` (in `patchLayoutIncremental`, verifying `oi == ni` and
  `FirstSet`) and `sameNodes` (in `patchLayout`) so swapping `Delegated` glues while keeping `NumNames()` unchanged
  rebuilds `nodeLinks` accurately.
- **O(log D) binary search and apex cache for NSEC3 Opt-Out closest-encloser proofs (`internal/dnssec`, `internal/server`):**
  Mitigated >14× CPU amplification (~19,328 SHA-1 hashes per UDP packet) in `proveClosestEncloser` on deep NSEC3
  Opt-Out / ENT secondary zones while preserving `MaxPresignedNSEC3Iterations = 150` (`DEC-P07`): exposed `HasOptOut()`
  on `proofZone`, cached the NSEC3 apex hash position (`apexPos`) in `BuildPresigned` for 0-hash apex lookups, reused
  already-computed `startNextPos` from `proveNegative`/`proveDelegation`, short-circuited non-Opt-Out chains after the
  first parent step, and replaced linear `O(D)` ancestor climbing with zero-allocation stack-backed `O(log D)` binary
  search preserving `hiPos` (`<= 10` `FindProof` calls even at 120 labels).
- **P2P `Group.Unpublished` coordination for different-algorithm `KeySpare` cleanup (`internal/store`, `internal/sync`, `internal/server`):**
  Fixed `FinishDNSSEC` deleting a different-algorithm `KeySpare` (from a canceled Algorithm Rollover or concurrent
  conflict) while a restarted peer was still publishing it in `DNSKEY` (RFC 4035 §2.2): exposed `store.DNSSEC.PlanVersion()`,
  monitored active different-algorithm `KeySpare` keys in `Engine.collectRemovedKeyMonitors` and `Engine.hasAlgorithmRollover`,
  gated `Signer.finishable` on `Group.Unpublished >= TTL_DNSKEY + D_prop` across default and all named views, and
  surfaced `PeerPublishedUnsupported` / `WarningIncompatibleVersion` (`D-0034`) when a legacy peer omits `msgHave.Published`
  (`specs/006`).
- **Restrict Catalog Producer (`kind: catalog`) DNS queries to `allow_transfer`-authorized apex `SOA` and randomize new member IDs (`internal/store`, `internal/server`, `cmd/udns-server`):**
  Stopped Catalog Producer zones from answering unauthenticated public DNS queries (which exposed `version`, `coo`, and
  member domain hashes bypassing `allow_transfer`):
  (1) separated active `ZoneKindCatalog` zones out of public `snap.Zones` into a dedicated `ServedSnapshot.CatalogZone`
  index (preserved in `renewal.copies()` and accounted for in `zone mem` and `udns_zone_memory_bytes`), with
  `TransferManager.resolveTransferZone` falling back to `CatalogZone` for authorized AXFR/IXFR/XoT/XoQ;
  (2) restricted regular DNS queries against `catalog` zones in `Responder` to exact-apex `SOA` queries from
  origins/TSIG keys/transports authorized by `allow_transfer` (preserving `EDNS EXPIRE`, TSIG signing, and RFC 9432
  Consumer refresh), returning `REFUSED` (`EDENotAuthoritative`) to all other queries while preserving task `053`
  `REFUSED` on `DNS UPDATE`;
  (3) added `store.NewCatalogMemberID()` (`crypto/rand`, 64-bit hex) for newly added catalog members without an
  explicit `unique_id` while keeping existing persisted member IDs stable (`specs/019`, `docs/transfers.md`).
- **Enforce `transfer.timeout` and shutdown/context cancellation across outbound TCP, XoT, and DoQ transfers (`internal/server`):**
  Fixed outbound TCP and XoT transfers ignoring `transfer.timeout` and `ctx` (and `lockedFrameWriter` extending a
  hardcoded `30s` deadline on every frame), which allowed a single slowloris XoT connection to pin all 16 `m.sem`
  slots indefinitely: implemented total-deadline tracking (`SetWriteDeadline`) on `lockedFrameWriter` (never extending
  per frame and clearing the underlying socket deadline before releasing `writeMu` for safe XoT multiplexing), applied
  `m.timeout` and `m.cancelOnShutdown(ctx)` across all transports in `HandleStreamTransfer` (with synchronized
  `context.AfterFunc` write wakeup), checked `ctx.Err()` in `streamRecords`, and passed a cancelable listener context
  in `tcp.go` instead of `context.Background()`.
- **Per-account `4 MiB` HTTP request body sub-limit across sessions and tokens in API and MCP (`internal/api`, `internal/mcp`):**
  Closed the `perKey` bypass from task `042` where a single low-privilege `viewer` account could open multiple sessions
  or API tokens from one IP to exhaust all `16 MiB` of `a.bodies` or `s.bodies`: added domain-separated `accountKey`
  (`k[0] = 1`) and keyed authenticated request body budgets by `r.identity.Account.Name` while preserving per-credential
  `20 req/s` rate limiting (`specs/009:32`) and per-network `a.anonymous` budgets (`specs/009`, `docs/api.md`,
  `docs/mcp.md`).
- **Fair busy-connection preemption and adaptive overload write deadlines on HTTP/1.1, HTTP/2, and HTTP/3 listeners (`internal/api`):**
  Fixed global lockout of Web, API, MCP, and DoH from 4 IPs holding 256/256 `connections` / `quicConnections` slots
  with `busy > 0` via slow reads of public assets, `/api/v1/openapi.json`, or `404` responses:
  (1) added `preemptBusyLocked` to both TCP (`connections`) and QUIC (`quicConnections`) tables so under full
  saturation with zero quiet connections, a new origin fairly preempts the oldest busy connection belonging to the
  highest-count untrusted multi-connection peer (`untrusted[peer] > 1 && > incoming`), while never preempting busy
  trusted proxies and preventing H2/H3 stream-churn (`1 -> 2 -> 1`) from refreshing connection age;
  (2) added an adaptive `overloadWriteTime = 5s` write deadline (via `overloadWriteWriter` + `http.ResponseController`)
  whenever listener occupancy exceeds 50%, covering Web static assets, API, and MCP without weakening shorter/aborted
  DoH deadlines or HTTP/1.1 keep-alive resets (`specs/009`, `specs/018`, `docs/api.md`, `docs/dot-doh.md`).
- **Streaming O(1)-RAM JSON sanitization in `SanitizeDebugBody` and rate/body budget retention through `recordDebug` (`internal/log`, `internal/api`):**
  Fixed ~100× RAM amplification (OOM in 256 MB containers while debug mode is enabled) when `SanitizeDebugBody` decoded
  up to `1 MiB` JSON payloads into duplicated `any` trees after `a.bodies` and `a.rate` had already been released:
  replaced full-tree decoding with a streaming `encoding/json/jsontext` decoder/encoder bounded to `MaxDebugBody`, using
  `SkipValue()` for secret keys (including oversized `"pem"` fields and nested containers) while preserving all task
  `045` redaction and malformed-JSON fallback guarantees; deferred releasing `a.rate` (`activeRequests`) and
  `a.bodies`/`a.anonymous` in `API.ServeHTTP` until after `a.write` and `a.recordDebug` complete.
- **Bounded DoQ scratch pool eliminating legitimate-client self-eviction under slow connections (`internal/server`):**
  Fixed a DoQ regression from task `043` where pre-reserving `64 KiB` on the requesting connection's `dc.held` before
  releasing `msgBuf` caused legitimate queries (`66,561 B`) to outrank 127 slow attackers (`65,537 B`) and self-evict
  (and dropped benign traffic past 126 concurrent streams): replaced per-connection `64 KiB` pre-reservation with a
  table-owned pool of up to `16` (`tcpWorkers`) `64 KiB` scratch buffers accounted solely against global `doqTable.held`
  (never `dc.held`), sizing per-connection `ansBuf` to the actual framed reply length and releasing scratch before
  `writeDoQFrame`; adjusted `doqStreamGate.isHighLoad()` to trigger at `>= 128` streams (`specs/018`, `docs/dot-doh.md`).
- **Streaming backup creation, verification, and restoration within the 256 MB memory budget (`internal/backup`, `internal/store`):**
  Eliminated 3×–5× heap spikes and pre-limit OOM-kills during `backup create`, `backup verify`, `backup restore --zone`,
  and `backup restore --new-group` while preserving the `128 MiB` archive cap (`specs/015:27`, task `017`), binary
  compatibility with `FormatVersion = 1`, and secret wiping (`D-0064`):
  (1) streamed `CreateBytes` through an ephemeral `0600` AES-256-GCM `store.SnapshotSpool`, aborting `ExportSnapshot`
  immediately with `ErrPayloadTooLarge` as soon as the decompressed stream exceeds `128 MiB`, compressing via
  `SnapshotSpool.EachWire` into a capped non-doubling buffer (`cappedBuffer`), and sealing in-place with AES-256-GCM;
  (2) pre-allocated `readBackupFile` without `io.ReadAll` doubling and decrypted file-backed backups in-place while
  keeping caller slices immutable in `VerifyBytes`/`ReadBackupBytes`;
  (3) added streaming chunk validation (`decodeChunksStream` with compact SHA-256 key digests and secret wiping on
  success/error/panic) so `Verify` holds O(1) chunks, `RestoreZone` retains only the target zone's records, and
  `RestoreNewGroup` validates zero-write before staging wire frames into `Store.ImportBackupSnapshotSpool`
  (`specs/004`, `specs/015`, `docs/backup.md`).
- **Two-phase outbound P2P snapshot staging decoupling SQLite `s.reader` and WAL checkpoints from TCP backpressure (`internal/store`, `internal/sync`):**
  Fixed `s.reader` pool exhaustion (4 connections) and unbounded SQLite WAL growth when slow peers or 4 simultaneous
  peers pulled full snapshots from a 5-node cluster:
  (1) added `SnapshotSpool.EachWire` (wiping decrypted frames on return or panic per `D-0064`), startup cleanup of
  undecryptable orphan `snapshot-<32hex>.tmp` files in `data_dir/tmp/`, and `Store.WALCheckpoint` (guarded by
  `WritesStopped`);
  (2) split `peerConn.sendSnapshot` into Phase 1 (bounded by `outboundExportSem` of capacity `2`, exporting from SQLite
  into an ephemeral `0600` AES-256-GCM `SnapshotSpool` and releasing `s.reader` and the WAL read-mark before any
  network I/O) and Phase 2 (streaming wire frames via `spool.EachWire` under `enqueueSnapshot` backpressure while
  preserving dedicated control headroom and never blocking healthy peers behind slow peers per `specs/008 RF-06`);
  (3) hardened `peerConn.close()` to close `rawConn` before `tlsConn.Close()` so stalled Phase-2 connections abort
  promptly without waiting up to `ReadTimeout` (`specs/004`, `specs/008`, `docs/sync.md`).
- **Secondary scheduler retry loop, post-dial timer anchoring, and `"pending"` failure state transition (`internal/server`):**
  Fixed an infinite retry loop saturating all `m.sem` transfer slots when a secondary sync took `>= 1 s` (such as timing
  out against an unreachable primary): added `markPending bool` to `launchSecondarySync` so the 1 Hz `checkAllSecondaries`
  ticker never sets `resyncPending` for in-flight zones while external `TriggerResync` events (`NOTIFY`, `ForwardUpdate`,
  config changes, API) still coalesce cleanly; recaptured `doneNow := m.now().UTC()` after dial/transfer in both
  up-to-date SOA and failure paths so `SOA.Retry`/`SOA.Refresh` intervals are not shortened by dial latency; and
  transitioned persisted `"pending"` state to `"error"` on sync/ZONEMD failure so `checkAllSecondaries` obeys
  `NextRefresh`.
- **Algorithm Rollover Step 1→2 persistent latch preventing `DNSKEY` withdrawal on P2P restart or remembered-TTL growth (`internal/server`):**
  Fixed a DNSSEC `BOGUS` regression during Algorithm Rollover Steps 2–3 where restarting a P2P peer (with `Group.Served`
  reset to `0` and local `isShown == false`) or adding/removing a high-TTL RRset (`remZone` growth) caused `algSigDone`
  and `waitStepAt` to regress back to `StepWaitAlgSig` and withdraw the already-published incoming `DNSKEY`: treated
  persisted `algpub/<id>` (`algPubWait`) as an irreversible Step 1→2 latch in `algSigDone`, `waitsOf`, `count`, and
  `waitStepAt`, stopped inflating `algSigWait` with `remZone` once Step 1 completes, and added an immediate pure
  `algPubLatch` in `targetOf`/`sign` applied upon successful signing before the next `tend()` tick while preserving all
  `009`, `036`, and `048` invariants (`specs/006`).
- **Complete `ZoneKind` enforcement for `catalog`, `secondary`, and `secondary_catalog` zones across DNS UPDATE, DNSSEC, Store, API, MCP, CLI, and Web UI (`internal/server`, `internal/store`, `internal/api`, `internal/mcp`, `cmd/udns-server`, `web`):**
  Closed the `ZoneKind` privilege-escalation gap where a Catalog Producer (`kind: catalog`) accepted `DNS UPDATE`
  (including with a transfer TSIG key scoped to the catalog zone per `DEC-P02`), local DNSSEC activation, and direct
  RRset/view/restore/import/routing mutations:
  (1) rejected `DNS UPDATE` against any non-`primary` zone with `REFUSED` in `respondUpdate` and `storeUpdater`
  (both snapshot load and write-turn `Allowed`) without modifying records or sending `NOTIFY`, while preserving
  `UpdateForwarding` on `secondary` and `NOTAUTH` on `secondary_catalog`;
  (2) blocked `EnableDNSSEC`, `ConfirmDS`, `RollDNSSECKey`, and `SetDenial` on non-`primary` zones across
  `Store.ChangeDNSSEC`, `Signer.Status`, `Signer.Change`, `Store.signZone`/`resign`, `API.actOnDNSSEC`, and Web UI
  `DnssecPage` (while retaining cleanup actions `disable`/`cancel`/`confirm-ds-removed` for any legacy signed
  non-`primary` zone and loading `c.dnssec` on secondary zones so `GET /dnssec` reports `state: "unsigned"`);
  (3) enforced `ZoneKindPrimary` in `Store.SetZoneOptions` (`alias_of`/`template`/`auto_ptr`), `Store.restore`,
  `Store.CommitRRsets`, `findHostedReverseZone`, `PurgeExpiredRRsets`, `API.requireWritableZone`/`importZone`,
  MCP `apply_changes`/`import_zone`/`restore` (mapping `zone_read_only` to HTTP `409`), CLI `zone import`, and Web UI
  (`ZoneLayout`, `SettingsPage`, `DnssecPage`), while keeping `/tsig-keys` (`DEC-P02`), `/catalog-members`, `/transfer`,
  `/notify`, `/resync`, `/export`, `/clone`, non-routing `/options`, `/query-log`, and zone deletion operational
  (`specs/019`, `docs/transfers.md`, `openapi.yaml`).
- **Active HTTP I/O cancellation and global draining cap on `dohGate` preemption (`internal/api`):**
  Fixed unbounded memory growth (OOM in 256 MB containers) when slow DoH requests were preempted in `dohGate`:
  added a synchronized per-request `http.ResponseController` wrapper (`dohIO`) so preempting an active DoH slot
  immediately expires its HTTP read and write deadlines across HTTP/1.1, HTTP/2, and HTTP/3 without racing keep-alive
  reuse or re-arming a `5s` write deadline on evicted `503` replies; added a global draining cap (`dohMaxDraining = 16`,
  keeping `total + totalDraining <= 80` within the `8 MiB` budget) and included `totalDraining` in `overloadedFlag`;
  and rejected `GET /dns-query` requests with `Content-Length > 0` (`400 Bad Request`) before acquiring or preempting
  `dohGate` (`specs/018`, `docs/dot-doh.md`).
- **UDP batch slab isolation and bounded capacity in `Builder.AddSignatures` (`internal/dns`, `internal/dnssec`, `internal/server`):**
  Fixed cross-client UDP response corruption on Linux `recvmmsg`/`sendmmsg` batches where a truncated DNSSEC `RRSIG` in
  `Builder.AddSignatures` wrote past `len(b.buf)` into the adjacent client's `ansFlat` slice after `swapDrop` permuted
  slot order: enforced three-index capacity bounds (`[:n:n]`) in `Builder.Reset`, `Builder.AddSignatures`
  (`b.buf[b.pos:b.pos:b.pos+b.free()]`), all four UDP batch slabs (`rxFlat`, `oobFlat`, `ansFlat`, `trFlat`),
  `runUpdate`, `respondContext`, `bare`, and `signatureStore.get` while preserving zero-allocation fast paths.
- **P2P multi-view coordination for DNSSEC Algorithm Rollover transitions (RFC 6781 §4.1.4 / RFC 4035 §2.2) with `D-0034` rolling-upgrade compatibility (`internal/store`, `internal/sync`, `internal/server`, `internal/api`):**
  Fixed all three Algorithm Rollover P2P transitions so named-view lag, mid-rollover peer restarts, or peer pauses during
  `wait_ds_ttl` can no longer expose a new DS or delete an outgoing key prematurely:
  (1) updated `Signer.algSigDone` (Step 1→2) to require `Group.Served >= TTL_max + D_prop` across the default zone and
  every named view;
  (2) added the additive optional `Published *[]servedKey` (`json:"published,omitempty"`) field to `msgHave` populated
  from the served apex `DNSKEY` RRset of every signed view (including outdated signed zones still answering with an old
  `DNSKEY`), added `Store.BatchOriginSeq`, and implemented `Engine.Published`, `Engine.Unpublished`, and
  `Engine.HasLegacyPeerWithoutPublished` with disconnect pause/resume tracking (preserving task `242`), synchronization
  gating past the DS-removal batch version and `!waiting`, and automatic cache/tracker pruning;
  (3) extended `server.Group` and enforced `Group.Published >= TTL_DNSKEY + D_prop` in Step 2→3 (`waitStepAt`) and
  `Group.Unpublished >= TTL_DNSKEY + D_prop` in Step 4→5 (`leftOfAlgRetireAt`, `leftOfRemovedSpareRetireAt`,
  `finishable`) across default and all named views while preserving task `009` invariant `15i` and task `048`
  `lost_private` recovery; and
  (4) preserved `D-0034` rolling-upgrade compatibility: previous-minor peers omitting `"published"` sync normally with no
  false warnings outside Algorithm Rollover, while safely holding Step 2→3 and Step 4→5 with `incompatible_version`
  warnings on `/status` and `/servers` and a DNSSEC warning on `/zones/{zone}/dnssec` until all peers upgrade
  (`specs/006`, `specs/008`, `specs/004`, `docs/dnssec.md`, `docs/sync.md`).
- **Full DNSSEC serving, RFC 5155 §7.2.8 isolation, Opt-Out proofs, and per-covered-type `RRSIG` TTL preservation for `secondary` zones (`internal/dnssec`, `internal/store`, `internal/server`, `internal/dns`, `internal/api`, `internal/mcp`, `cmd/udns-server`):**
  Fixed DNSSEC-signed `secondary` zones answering 100% without `RRSIG`, `NSEC`/`NSEC3`, or `DS` (failing `BOGUS` on
  all validating resolvers), `NSEC3` owner hashes polluting `dns.Zone.Lookup`, and `RRSIG` TTL collapse/32 KiB overflow:
  (1) added schema migration `0009_secondary_rrsig.sql` (extending `local_secondary_rrset` PK to
  `(zone, owner, rrtype, covered_type)` with transactional backfill splitting legacy collapsed `RRSIG` rows) and updated
  `groupRecordsToRRsets`, `applyIXFRStream`, and `SaveSecondaryZoneBuilt` to key `RRSIG` sets by `(owner, covered_type)`
  (RFC 4034 §3.1), preserving distinct wire TTLs and independent 32 KiB RRset budgets across restarts, IXFR updates,
  BIND exports (API/MCP/CLI), and outbound AXFR re-exports to tertiaries;
  (2) added immutable `*dnssec.PresignedZone` (`dnssec.BuildPresigned`, zero overhead on unsigned secondaries) separating
  `RRSIG`, `NSEC`, and `NSEC3` out of the main `dns.Zone` tree so `<hash>.<zone>` queries obey RFC 5155 §7.2.8
  (`NXDOMAIN` or wildcard expansion instead of `NOERROR/NODATA`), indexing `RRSIG`s in O(1) by base set position, and
  supporting `NSEC` and `NSEC3` chains with arbitrary salt, capped iterations (`<= 150`, RFC 9276 §3.2), and Opt-Out
  (RFC 5155 §7.2); and
  (3) integrated `proofZone` into `internal/server/proof.go` and `respond.go` (covering positive answers, additional
  records, `NXDOMAIN`, `NODATA`, ENT, wildcard expansion/NODATA, signed `DS` referrals, unsigned NSEC/NSEC3/Opt-Out
  referrals, and `QTYPE=RRSIG`/`NSEC`/`NSEC3`/`ANY`), preserved exact `RRSIG`/`NSEC`/`NSEC3` wire TTLs in
  `buildAXFRRecords`, accounted for `*dnssec.PresignedZone` memory in `dnssec.ZoneMemoryBytes` and `transfer.max_zone_size`,
  and included transferred DNSSEC sets in `dns.VerifyZONEMD` during `promoteSecondarySnapshot` (`specs/007`, `specs/019`,
  `docs/transfers.md`).
- **Streaming encrypted disk-staged P2P snapshots, bounded queue byte budgets, and protocol-failure backoff (`internal/store`, `internal/sync`, `internal/api`, `internal/mcp`, `web`):**
  Removed the 128 MiB / 1,024-chunk in-memory cap that permanently blocked new or lagging nodes from joining/recovering
  when 90 days of history pushed a P2P snapshot past 128 MiB (while keeping `internal/backup/`'s 128 MiB cap per
  `specs/015` and preserving 100% `D-0034` wire compatibility, task `014` F15/SOA invariants, and task `035` per-RRset
  `meta`):
  (1) added `store.SnapshotSpool` (`Store.NewSnapshotSpool` / `Store.ImportSnapshotSpool`) staging incoming P2P snapshot
  chunks in a private `0600` file under `data_dir/tmp/` encrypted per frame with an ephemeral in-memory AES-256-GCM key
  (wiped and unlinked immediately on completion, error, or disconnect, never writing plaintext `Private` keys to disk
  per `D-0035`/`D-0064`), and refactored `ExportSnapshot` (paginated `batch` cursor) and `ImportSnapshot`/`ImportSnapshotSpool`
  into two-pass chunk-by-chunk streaming inside one atomic SQLite transaction so RAM stays O(1 chunk) inside the 256 MB
  container;
  (2) raised the P2P disk-staged safety cap to 65,536 chunks / 4 GiB and enforced 8 MiB aggregate byte caps with
  backpressure on per-peer `out` and `applyCh` queues; and
  (3) preserved exponential backoff in `runDialLoop` across protocol/snapshot/removal failures (resetting only after a
  connection makes real progress without protocol failure), logged receiver snapshot rejections/failures at error level,
  and surfaced the operational `snapshot_failed` warning in `Engine.Status().Warnings`, `GET /api/v1/status`,
  `GET /api/v1/servers`, MCP, and the web status banner (auto-cleared on subsequent snapshot import or peer convergence)
  (`specs/008`, `specs/004`, `docs/sync.md`, `openapi.yaml`).
- **Migrated per-RRset metadata (`disabled`, `comment`, `expires_at`, `auto_hints`, `weights`) from `KindZone` to `KindRRset` (`internal/store`, `internal/server`, `internal/api`, `internal/mcp`, `internal/backup`, `cmd/udns-server`):**
  Restored `D-0008` per-RRset synchronization granularity and eliminated all six downstream regressions of storing
  `RRsetMeta` in the single LWW `KindZone` JSON blob while preserving all F8/F10/F11 features and `D-0034` rolling-upgrade
  wire compatibility:
  (1) added schema migration `0008_rrset_meta.sql` (adding `meta` to `rrset`, `dropped_rrset`, `reserve`, `change`, plus
  `previous_meta` on `change` and partial index `rrset_meta`) with transactional data backfill migrating legacy
  `ZoneData.RRsetMeta` entries to `rrset.meta` and stripping `"rrset_meta"` from `KindZone`;
  (2) extended `store.Value` (`Value.Meta *RRsetMeta`), `store.RawRRset` (`RawRRset.Meta json.RawMessage`), and
  `wireRRset` (`meta,omitempty`) so per-RRset metadata travels with `KindRRset` across P2P batches, snapshots, backups,
  history, and reserves — omitting `"meta"` when empty, preserving unknown future fields (`D-0034`), and keeping read-time
  fallback for legacy `ZoneData.RRsetMeta` arriving from previous-minor peers (with explicit `"{}"` clear markers when a
  newer node clears metadata over a legacy zone map);
  (3) refactored `CommitRRsets`, `PurgeExpiredRRsets`, `SetDetails`, `exportZone`, `cloneZone`, and `backup/restore.go`
  to read and write per-RRset metadata exclusively on `KindRRset` without ever touching `KindZone`, keeping
  `Zone.version` unchanged on record edits (eliminating spurious `412 version_conflict` on zone option/transfer/delete
  endpoints), restoring full 1,000-RRset atomic batch/import capacity, and removing the 511 KiB aggregate metadata cap
  (supporting >5,000 annotated RRsets per zone);
  (4) updated `internal/server/update.go` and `internal/store/restore.go` so RFC 2136 prerequisites (`YXDOMAIN`,
  `YXRRSET`, `NXDOMAIN`, `NXRRSET`) treat `disabled` RRsets as absent, RFC 2136 deletes/adds leave no phantom metadata,
  and `Store.Restore` atomically restores or clears per-RRset metadata alongside RRset records; and
  (5) updated `internal/store/zones.go` (`loadZone`, `loadViewZone`, `patchZone`) to maintain `disabled` sets and
  `WeightedPool` maps incrementally on single-RRset edits without triggering full zone reload, full DNSSEC re-signing,
  or IXFR chain breaks (`specs/004`, `specs/007`, `specs/008`, `docs/storage.md`).
- **Resolved permanent `wait_alg_retire` deadlock after `ConfirmDS(lost_private=true)` during Algorithm Rollover (`internal/store`, `internal/server`):**
  Prevented zones recovered via `lost_private: true` during a cross-algorithm key rollover (or with a missing-private
  different-algorithm `KeySpare` in a P2P group) from stalling forever in `wait_alg_retire` waiting for signatures from
  a discarded key, while preserving task `009` invariant `15i` (Phase-A `KeySpare` keys whose private part still exists
  never receive `Withdrawn`):
  (1) added `DNSSECKey.PrivateLost` (derived in `loadDNSSEC` as `!missing && len(private) == 0` and preserved across
  `public()` and view copies) to distinguish permanently discarded keys from keys still awaiting private-part sync
  (`PrivateMissing`), and updated `DNSSEC.edit` to stamp replicated `DSFact.Withdrawn = true` only on keys whose
  private part is discarded (`k.PrivateMissing && c.LostPrivate`) or already `PrivateLost`;
  (2) updated `DNSSEC.AlgorithmRollover`, `Signer.isClusterWithdrawnOutgoing`, `Signer.isOutgoingDNSKEYSuppressed`,
  `Signer.leftOfAlgRetireAt`, `Signer.leftOfRemovedSpareRetireAt`, `Signer.waitsOf`, `Signer.targetOf`, `Signer.tend`,
  and `Signer.count` to treat `PrivateLost` `DSRemoved` outgoing keys as withdrawn so they complete `FinishDNSSEC`
  strictly after `wait_ds_ttl` (`TTL_DS + D_prop`) — automatically unsticking legacy zones already persisted on disk
  with `DSRemoved`, `Withdrawn: false`, and `PrivateLost: true` (`specs/006`, `specs/004`, `docs/dnssec.md`).
- **Isolated `DNS UPDATE` queueing and strict `doqTable.held` response-buffer accounting in DoQ (`internal/server`):**
  Closed two DoQ resource-isolation gaps while preserving all protections from tasks `003`, `004`, `029`, `254`, and
  `259`:
  (1) routed `DNS UPDATE` messages received on DoQ streams through `l.updateGate` (`8` in-flight per `/32` IPv4 or
  `/56` IPv6 source) and `l.updates` (`64` global queue / `4` `updateWorkers`), transferring `msgBuf` and stream
  ownership to the worker and releasing `doqStreamGate` immediately upon enqueueing so `DNS UPDATE` bursts never
  saturate DoQ query slots or multiply SQLite contention; when the per-source gate or global queue is full (or shutdown
  has begun), `handleDoQStream` replies immediately with a 14-byte framed `SERVFAIL` (honoring `doqLimiter.postAllow`
  and DoQ metrics) while committed `NOERROR` updates (`Reply.committedUpdate`) remain exempt from post-commit drops;
  (2) eliminated `getDoHBuffer()` usage from `internal/server/doq.go`, accounting DoQ query response buffers directly
  inside `doqTable.held` (`<= 8 MiB`) via `l.doqTable.take(dc, lengthLen+dns.MaxMessageLen)` with in-place framing and
  `doqTable.compact` downsizing small replies into smaller buffer classes before blocking `stream.Write` calls (and
  serializing tight unit-test budgets `< 65537 B` through a single table-owned scratch buffer) (`specs/018`,
  `docs/dot-doh.md`).
- **Incremental per-key body memory budgets, tighter small-route caps, and 5 s `POST /session` read deadline (`internal/api`, `internal/mcp`):**
  Eliminated renewable 30 s global write/MCP/sign-in lockouts caused by pre-reserving `Content-Length` (or `1 MiB` when
  unknown) in shared body budgets before bytes arrive, while preserving all HTTP/1.1, HTTP/2, and HTTP/3
  `ResponseController` read/write deadlines from task `006`:
  (1) replaced atomic pre-reservation in `budget` (`internal/api/limits.go`, `internal/mcp/limits.go`) with mutex-guarded
  incremental `add(rateKey, n)` / `release(rateKey, n)` accounting (deleting zeroed keys on release) and per-key caps:
  `16 MiB` global / `4 MiB` per credential for authenticated API (`a.bodies`) and MCP (`s.bodies`), and `4 MiB` global
  / `64 KiB` per client address or IPv6 `/56` for unauthenticated API (`a.anonymous`);
  (2) updated `API.readBody` and `mcp.Server.readBody` to read bodies in `16 KiB` chunks and charge only bytes actually
  read (keeping early `413 body_too_large` rejection when `Content-Length` exceeds the route limit and guaranteeing full
  budget release on timeout, oversized chunked body, read error, or handler return); and
  (3) applied a shorter `5 s` read deadline (`signInReadTime`) to `POST /api/v1/session` and tightened body limits on
  small `viewer`-accessible routes (`POST /tools/tlsa-from-pem` to `128 KiB`, `POST /tokens` to `32 KiB`) (`specs/009`).
- **Fair preemption, pre-gate validation, and adaptive timeouts in DoT (`dotHandshakeGate`) and DoH (`dohGate`) (`internal/server`, `internal/api`):**
  Eliminated global DoT and DoH lockout by 8 source networks (or a single IPv6 `/48`) holding 64 silent/slow slots for
  10 s while preserving all CPU/memory caps (`64` global / `8` per `/32` IPv4 or `/56` IPv6, `dohGate` held through
  `w.Write` with `dohWriteTimeout = 5s`, and HTTP/1.1–HTTP/3 `ResponseController` deadlines):
  (1) DoT now waits for the 5-byte TLS handshake record header (`0x16 0x03 ...`, `1..16384` bytes) inside `connTable`
  (replayed via `prefixConn`) before acquiring `dotHandshakeGate`, keeping silent 0-byte TCP connections and non-TLS
  payloads out of the handshake gate; sets an explicit `5s` default handshake timeout that adapts to `1s` above 50%
  gate load (`> 32`) or `500ms` when `connTable` is overloaded; and adds FIFO fair preemption in `dotHandshakeGate`
  so a brand-new source (`perSource == 0`) preempts and aborts the oldest pending handshake from a source holding
  `> 1` slot (outside `g.mu`, with idempotent release);
  (2) DoH now validates `POST` headers (`Content-Type`, `Content-Encoding`, `Content-Length <= 65535`) and decodes
  `GET` `?dns=` before acquiring `dohGate`; enforces an adaptive `3s` body read deadline dropping to `500ms` above 50%
  gate load (`> 32`); and adds race-free FIFO fair preemption in `dohGate` where a brand-new source (`perSource == 0`
  and `draining == 0`) preempts the oldest active slot from a source holding `> 1` active slot, cancels its request
  context outside `g.mu`, and tracks the evicted request in `draining` until its handler exits so evicted attackers
  cannot multiply slow-body readers past `8` per source (`specs/018`).
- **Incremental partial-progress DNSSEC signature renewal in `signOver` (`internal/server`):**
  Eliminated all-or-nothing renewal starvation (`BOGUS` expiration) when DNSSEC signature renewals fall back to
  `signOver` (e.g. `ErrNoMemory`, `ErrPrivateMissing` on an isolated peer, or a non-renewal edit/rollover parked in
  `s.apart`) and a full renewal batch (`400` normal / `2500` urgent) exceeds `tuning.wait` (`5s`) with slow keys such
  as RSA-4096 or Ed448. `signOver` now finishes any pending structural delta first (capped to half the remaining
  budget during renewals so an unserved medium edit cannot starve fallback renewal of the served zone), then marks
  and signs due signatures in `tuning.slice` (`16`) increments with deadline-aware 50% pauses so `signing.Missing()`
  is always `0` when the `tuning.wait` budget is reached and all completed slices are committed via `FinishAt` and
  recorded in `r.done(renewed)`, preserving both task `016` guarantees (deferred pure renewals in `s.apart` and
  strict `tuning.wait` bounds on `signOver`) (`specs/006`, `D-0059`).
- **RFC 7871 §7.3.1 ECS cache-poisoning fix, private-after-public `SCOPE`, and IPv4-mapped IPv6 view CIDR normalization (`internal/server`, `internal/store`, `internal/api`):**
  Fixed three split-horizon and ECS view bugs while preserving `D-0060` privacy truncation (`/24` IPv4, `/56` IPv6):
  (1) capped public ECS CIDR and MMDB matching at `maxPriv` (`24` IPv4 / `56` IPv6) rather than `effLen` in
  `Responder.respond`, so a query with a shorter `SOURCE PREFIX-LENGTH` (e.g. `/16`) whose truncated address falls
  inside a public view narrower than `SOURCE` (`effLen < prefixLen <= maxPriv`, such as `/24` CIDR or `/20` MMDB) now
  matches that public view and returns `SCOPE = prefixLen > SOURCE` per RFC 7871 §7.3.1 instead of serving the
  default/broader view with `SCOPE = prefixLen` and poisoning the ignored view's cache — while keeping views narrower
  than `maxPriv` (`/25` IPv4, `/64` IPv6) ineligible for ECS matching under `D-0060`;
  (2) computed `scope = defaultECSScope(views[:i], ...)` when a `private: true` view matches below higher-priority
  public views (CIDR or GeoIP) so private responses never return `SCOPE = 0` over higher-priority public views while
  still never leaking private-view granularity and continuing to return `SCOPE = 0` when no public view sits above; and
  (3) added `store.NormalizeViewPrefix` and applied it in `internal/store/views.go` (`normalizeViewData`, covering
  writes, sync, snapshots, and legacy SQLite loads) and `internal/api/views.go` (`readViewInput`) so IPv4-mapped IPv6
  CIDRs (`::ffff:x.x.x.x/N` with `96 <= N <= 128`) are canonically normalized to IPv4 (`x.x.x.x/(N-96)`) while keeping
  broader IPv6 prefixes (`N < 96`) intact (`specs/017`).
- **Enforced `transfer.max_zone_size` on uncompressed AXFR/IXFR payloads, cumulative IXFR state, and promoted zone memory (`internal/server`, `internal/store`, `internal/dns`):**
  Closed ~50× DNS-compression memory amplification and unbounded cumulative IXFR growth on Secondary inbound transfers:
  (1) tracked uncompressed record footprint (`name.Len() + len(rdata) + 48`) while streaming `resp.Records` in
  `transferZoneFromPrimary` (and removed redundant `bytes.Clone(r.Data)` after verifying `expandData` already allocates
  independent copies), aborting immediately before reading subsequent frames when `expandedBytes > max_zone_size` while
  keeping the wire-byte check; (2) enforced `max_zone_size` cumulatively across deletions, SOA transitions, and
  additions in `applyIXFRStream` (and in `groupRecordsToRRsets`), rejecting IXFR deltas whose resulting zone exceeds
  the limit without disturbing the previously active snapshot while allowing replacement deltas that stay within the
  cap; (3) validated `built.EstimatedBytes() <= max_zone_size` in `promoteSecondarySnapshot` (optimizing
  `dns.Zone.EstimatedBytes` to sum `s.data` directly with zero allocations); and (4) added `Store.SaveSecondaryZoneBuilt`
  so `promoteSecondarySnapshot` reuses the already-built and ZONEMD-validated `*dns.Zone` atomically inside `s.update`,
  eliminating duplicate `dns.NewZone` construction (`specs/019`).
- **Strict TSIG verification, key-scope enforcement, and `secondary_catalog` refusal in `ForwardUpdate` (`internal/dns`, `internal/server`, `cmd/udns-server`):**
  Hardened RFC 2136 Secondary Update Forwarding to close unauthenticated `require_tsig: true` relaying, expired/revoked
  local key passthrough, missing key-scope checks, and `secondary_catalog` forwarding:
  (1) restricted `IsSecondaryZone` and `ForwardUpdate` strictly to `store.ZoneKindSecondary` (refusing `DNS UPDATE`
  against `secondary_catalog` zones while preserving `update_forwarding` inheritance for provisioned `secondary`
  members); (2) added `dns.Message.ValidTSIGFormat` to strictly validate RFC 8945 §4.2 TSIG syntax (`Class=ANY`,
  `TTL=0`, uncompressed algorithm, well-formed RDATA, `Error=0`, non-empty MAC) before any verification or passthrough,
  returning `FORMERR` without dialing the Primary or consuming `m.sem`; (3) mandated local TSIG verification whenever
  `allow_cidrs` is empty (preventing unauthenticated passthrough of unknown keys while preserving end-to-end passthrough
  for external keys when `allow_cidrs` authorizes the client); (4) added optional `server.TSIGKeyStatus` implemented by
  `tsigKeyLookup` (lock-free, zero SQLite reads) so expired, private-missing, or revoked local TSIG keys are never
  passed through (`NOTAUTH`/`BADKEY`) and nodes in `Waiting` fail closed with `SERVFAIL` + EDE `NotReady`; and
  (5) captured the verified `matched` key (with proper `a.now`, `a.tsig`, and `a.reply.tsigBytes`) and enforced zone
  ownership, active `Editor` account authorization (`Auth` wired into `Responder` and `TransferManager`), live key
  existence, `acme_only`/`acme_name`, and granular `rules` (including RFC 2136 prerequisites in `checkUpdateKeyRules`,
  blocking `ANY`/meta and out-of-rule name/type probes across both Primary updates and Update Forwarding) over
  `dns.ParseUpdate` before forwarding (`specs/013`, `specs/019`).
- **Immediate TSIG key revocation and cross-zone / `acme_only` transfer enforcement (`cmd/udns-server`, `internal/api`, `internal/server`):**
  Injected `*auth.Manager` (`server.KeyAuthorizer`) into `tsigKeyLookup` and added `store.KindPermission` to
  `tsigKeysChanged` so deactivating an account (`active: false`), demoting an administrator, or revoking/downgrading a
  zone `Editor` permission immediately removes the account's TSIG keys from the in-memory snapshot (via both local
  commits and P2P store subscriptions) while keeping `LookupTSIGKey` strictly lock-free with zero SQLite reads and
  preserving the previous snapshot on transient auth-read DB errors. Enforced zone ownership and `!ACMEOnly` in
  `internal/server` across outbound and inbound `NOTIFY`, `AXFR`/`IXFR`/`XoT`/`XoQ`, UDP `IXFR`, `EDNS EXPIRE`, and
  Secondary `SOA`/`AXFR`/`IXFR` (preserving legitimate inheritance of non-ACME keys from an existing `owner_catalog`
  `secondary_catalog` zone for catalog-managed `secondary` members), returning generic `"TSIG key unavailable for zone"`
  without dialing on outbound failures and `REFUSED` (`EDEProhibited`) on unauthorized inbound keys. Validated all
  transfer TSIG key references in `PUT /api/v1/zones/{zone}/transfer` and `POST /api/v1/zones` (including
  `group_profiles`) strictly against the zone's own non-ACME keys (and existing `owner_catalog` keys without creating
  an oracle for zone-scoped tokens) (`specs/013`, `specs/019`).
- **RFC 1995 inbound IXFR termination, XoT SOA-only fallback, EOF truncation, and diff continuity validation (`internal/server`):**
  Fixed four inbound transfer framing and diff-application bugs in `transferZoneFromPrimary` and `applyIXFRStream`:
  (1) required even apex `SOA` counts (`soaCount >= 4 && soaCount%2 == 0`) for IXFR completion so multi-step (`k >= 2`)
  IXFR streams split right after the `(2k+1)`-th apex `SOA` no longer terminate prematurely and drop final additions;
  (2) checked `secSOA.Serial != firstSOA.Serial` in `isIXFRSeq()` so SOA-only AXFR fallbacks (`[SOA(n), SOA(n)]`)
  terminate immediately over persistent multiplexed XoT connections instead of hanging until timeout; (3) required full
  stream completion (`isComplete()`) before accepting `io.EOF` (while preserving RFC 8945 `verifier.Finish()` TSIG
  validation) so mid-IXFR EOF truncations are rejected instead of promoting a corrupted zone; and (4) enforced opening
  and closing apex `SOA` serial equality, initial base serial matching `currentSets`, continuous per-step
  `delSOA.Serial == expectedSerial` and `addSOA.Serial != delSOA.Serial` transitions, and final serial matching the
  opening `SOA` in `applyIXFRStream` (`specs/019`).
- **Bounded `TransferManager.Shutdown` with immediate I/O cancellation and WaitGroup safety (`internal/server`, `cmd/udns-server`):**
  Added `TransferManager.Shutdown(ctx)` and wired it into `server.listeners` in `cmd/udns-server/parts.go` so zone
  transfer shutdown honors the 2 s `listenersTimeout` before `s.db.Close()` instead of blocking on 10 s–30 s I/O
  timeouts and triggering the 9.5 s watchdog `os.Exit(1)`. Tracked active contexts in `TransferManager` so
  `Shutdown()` synchronously cancels background loops started with `context.WithoutCancel(ctx)` as well as in-flight
  `NotifyZone`, `syncSecondaryZone`, `ResyncNow`, and `ForwardUpdate` calls; registered `context.AfterFunc` hooks on
  UDP `sendNotifyOnce` and TCP/DoT/DoQ `dialDNSStream` (closing underlying TLS `NetConn` on DoT and using
  `CancelRead`/`CancelWrite` + `CloseWithError` on QUIC streams); and guarded `m.closed` and `m.wg.Add` under `m.mu`
  across `Start`, `onZoneChanged`/`notifyTimers`, and `launchSecondarySync` to prevent `sync.WaitGroup` data races
  and panics (`specs/016`, `specs/019`).
- **Synchronized `backup.Scheduler` shutdown and key-zeroing state (`internal/backup`):** Protected
  `Scheduler.hasKey` updates in `Close()` under `s.mu` (preserving the `runMu` -> `mu` lock hierarchy), guarded
  `Enabled()` and `Run()` key-presence checks under `s.mu.RLock()`, and moved the `Create()`/`runOnceLocked()`
  missing-key check (`len(s.key) == 0`) inside `s.runMu` before calling `CreateBytes`. Eliminates data races and
  TOCTOU windows during concurrent shutdown (`SIGTERM`/`SIGINT` with in-flight `/status` or CLI `backup create`
  requests), returns `ErrKeyMissing` without recording spurious local backup failures after `Close()`, and preserves
  F17 `clear(s.key)` secret zeroing (`D-0064`).
- **Atomic `http.unix_socket` creation, active-socket protection, and UDS config validation (`cmd/udns-server`, `internal/config`):**
  Hardened `serveAPIUnix` to create the socket inside a private `0700` temporary directory (`os.MkdirTemp` with
  automatic short-prefix fallback near the `sun_path` limit), apply `0600` and `SetUnlinkOnClose(false)`, capture
  its `FileInfo` before moving it atomically via `os.Rename`, refuse non-socket paths (including symlinks) without
  echoing `sockPath` in errors, probe existing sockets via `DialContext` to avoid clobbering active listeners (only
  replacing clearly stale sockets), strip paths from `*os.LinkError` in `server.reason`, and remove `sockPath` on
  shutdown only when `os.SameFile` confirms the inode still belongs to the process. Updated `servingKeys`,
  `validateServices`, and `validateDoH` so `http.unix_socket` is accepted as a standalone serving endpoint and as a
  DoH transport (`specs/004`, `specs/016`, `D-0056`).
- **Debug log redaction, sanitize-before-truncate, and `readLinesReverse` truncation safety (`internal/api`, `internal/log`):**
  Added `/me` and `/tools/tlsa-from-pem` to `isSensitiveDebugRoute` so account emails (PII) and PEM payloads always
  log `"[redacted]"` in `debug.log`; moved the 16 KiB (`MaxDebugBody`) UTF-8-safe truncation inside
  `SanitizeDebugBody` after full JSON sanitization (bounded at 1 MiB raw input) so payloads > 16 KiB never bypass
  key-based redaction; hardened `sanitizePlainText` to redact JSON-style `"<secret_key>": <value>` pairs (via
  `isSecretKey`, including malformed/truncated JSON) and truncated `-----BEGIN ... PRIVATE KEY-----` blocks without
  `-----END`; and fixed `readLinesReverse` in `internal/log/query.go` to respect the byte count `n` returned by
  `f.ReadAt`, clear `carry` on short reads (`int64(n) < chunk`), and skip `n == 0` chunks so concurrent `query.log`
  truncation cannot emit duplicate or corrupted lines (`specs/004`, `specs/014`).
- **Per-source TCP connection limit enforcement behind `dns.proxy_protocol` (`internal/server`):** Added
  `conn.trackedSource` and `connTable.rekey` so plain TCP connections admitted from trusted L4 proxies atomically
  transfer their per-source accounting from the proxy peer to the real client prefix (`/32` IPv4 unmapped or `/56`
  IPv6) immediately after `readProxyStream`, refusing connections over `perSource` (`50`, incrementing
  `udns_dns_tcp_connections_refused_total`) while still allowing multiple distinct clients to exceed `50` aggregate
  connections through the same proxy and ensuring DoT connections never inherit `dns.proxy_protocol` exemption
  (`specs/005`, `D-0056`).
- **Global anti-flood rate limit on DNS RRL transition logs (`internal/server`):** Bounded `limiter.logTransition`
  with a thread-safe `logTokenBucket` (burst `16`, sustained refill `2/s`) and atomic `logSup` suppression counter
  reported via `not_logged`, preventing spoofed UDP source-network floods from saturating `service.log`/`stdout` and
  rotating away shared `TypeSecurity` records (`D-0053`, `specs/005`, `specs/014`).
- **Third-party duplicate-identity detection in P2P batch filtering (`internal/store`, `internal/sync`):** Added
  read-only `Store.KnownBatches` (single `s.view` transaction reusing `originState.knows` without acquiring `s.writer`)
  and wired it into `Engine.filterUnknownBatches` so third-party batches with `Seq <= localHave[Origin]` are only
  skipped when their `Version` matches the stored batch or remains strictly monotonic across purged neighbors,
  forwarding conflicting sequences to `Store.ApplyBatches` to raise `ErrSequence` and `WarningDuplicateIdentity` while
  preserving task 168 private-part re-delivery.
- **O(1) secondary state lookups and lazy `local_secondary_rrset` loading (`internal/store`, `internal/server`):**
  Split `loadLocalSecondary` into `loadLocalSecondaryState` (reading only the single `local_secondary_state` row) and
  `loadLocalSecondaryRRsets` so `Store.SecondaryState` no longer scans, JSON-unmarshals, and validates all transferred
  RRsets on every 1 Hz `checkAllSecondaries` tick, on `GET /api/v1/zones/{zone}/transfer-status`, or in `zone resync`.
  Updated `syncSecondaryZone` to read the in-memory zone via `Store.ZoneViews` for active-snapshot checks and
  `SOA.Retry` error fallbacks (covering both `secondary` and `secondary_catalog` zones) and to load
  `Store.SecondaryRRsets` lazily only after confirming an upstream SOA serial advance when attempting IXFR.
- **Bounded streaming JSON decoding and pre-auth/pre-hold guards (`internal/mcp`, `internal/api`):**
  Moved `apply_changes` (`changes`) and `import_zone` (`content`) payload expansion in MCP — and `importZone` (`content`)
  in the HTTP API — behind zone access/role checks, secondary-zone refusal, and `hold` (`maxLarge = 4`) concurrency
  gating (refreshing `role` after `hold` in `import_zone` and marking deferred fields in `form.known` on early returns
  so missing-`zone` errors never emit spurious unknown-field findings). Rewrote `(*form).objects`, `(*form).texts`,
  `(*form).optionalTexts`, RRset `weights`, and transfer configuration (`parseTransferConfigJSON`) decoding to stream
  via `encoding/json/jsontext.Decoder` and abort immediately when any array exceeds its contract bound, and capped JSON
  object member counts (`maxObjectFields = 64`) in streaming validation and decoding across `readForm`, `objects`,
  `parseAutoPTRForm`, and MCP JSON-RPC `dispatch`, preventing ~13×–115× memory amplification (~1 MiB bodies expanding
  to tens or hundreds of MiB) and OOM in 256 MB containers.
- **Bounded QUIC receive windows and stream limits on HTTP/3, DoQ, and XoQ (`internal/api`, `internal/server`):**
  Tightened `quic.Config` to prevent unauthenticated remote OOM via out-of-order QUIC `STREAM` frames and unbounded
  unidirectional streams in 256 MB containers: HTTP/3 now enforces `MaxIncomingStreams: 20`,
  `MaxIncomingUniStreams: 8`, fixed `64 KiB` stream and `128 KiB` connection receive windows (aligned with HTTP/2);
  DoQ enforces `16 KiB`→`68 KiB` stream and `32 KiB`→`128 KiB` connection receive windows with an `8 MiB` global
  `AllowConnectionWindowIncrease` cap while preserving `100` bidirectional streams and `60s` idle timeout; and outbound
  XoQ client dials reject server-initiated streams (`-1`) with `64 KiB`→`128 KiB` stream and `128 KiB`→`256 KiB`
  connection receive windows.
- **Cross-zone isolation on `PUT /api/v1/zones/{zone}/options` (`internal/api`, `internal/store`):** Require
  `ReadRecords` permission on the target zone and every zone along its transitive `alias_of`/`template` chain before
  validating existence, state, or cycles (returning `404 not_found` when any referenced zone is out of scope or the
  target does not exist, without creating an existence or cycle oracle), reject non-`primary` (`catalog`, `secondary`,
  `secondary_catalog`) and `disabled` target zones in both `validateZoneOptionRefs` and `applyAliasOrTemplate`, and
  re-materialize dependent zones immediately when a target zone is disabled, re-enabled, deleted, or transitioned away
  from `primary`.

## [0.13.0] - 2026-12-25

Phase **F17 (`D-0064`)**: pure-Go zero-dependency DNSTAP export (`fstrm` + Protobuf wire), optimized Prometheus
metrics (`metrics.inhibit_zero` + operational counters and zone memory gauge), operational CLI commands
(`zone check`, `zone mem`, `completion bash|zsh`), pure-Go `sd_notify` readiness integration for systemd
(`Type=notify`), and explicit in-memory secret buffer zeroing (`clear()`).

### Added

- **Pure-Go DNSTAP export (`specs/004`, `specs/014`, `specs/016`, `D-0064`):**
  - Added `dnstap` as an additional destination exclusively for `log.query`, governed strictly by `D-0038` on-demand
    query-log controls (off by default, 72h cap globally, optional continuous opt-in per zone, non-blocking bounded
    output queue with drop accounting in `udns_log_destination_dropped_total{destination="dnstap"}`).
  - Emits `AUTH_QUERY` and `AUTH_RESPONSE` messages over `unix://...`, `tcp://...`, or `tls://...` (with optional
    custom CA and mTLS client certificates via `log.dnstap.tls_ca_file`, `log.dnstap.tls_cert_file`,
    `log.dnstap.tls_key_file`, plus `log.dnstap.identity`).
  - Frame Streams (`fstrm`) bidirectional framing and Protobuf wire encoding implemented in 100% pure Go with zero new
    external dependencies (`CGO_ENABLED=0`).
- **Prometheus metrics optimization & operational counters (`specs/014`, `specs/016`):**
  - Added `metrics.inhibit_zero` (`UDNS_METRICS_INHIBIT_ZERO`, default `false`) to omit zero-valued series from
    sparsely used transports and counters to reduce Prometheus cardinality.
  - Added `udns_answers_without_aa_total`, `udns_responses_truncated_total`, `udns_socket_rx_errors_total`,
    `udns_socket_tx_errors_total`, and `udns_zone_memory_bytes`.
- **Operational CLI & systemd readiness (`specs/003`, `specs/006`, `specs/016`):**
  - Added `udns-server zone check <file>` for offline validation of BIND and cloud JSON zone files.
  - Added `udns-server zone mem <zone|file>` for offline and database zone + DNSSEC memory estimation.
  - Added `udns-server completion bash|zsh` shell completion script generation.
  - Implemented pure-Go `sd_notify` (`READY=1` / `STOPPING=1` over `NOTIFY_SOCKET` without `libsystemd`) and updated
    `deploy/systemd/udns-server.service` to `Type=notify`.
- **In-memory secret hygiene (`specs/003`, `specs/006`, `specs/007`):**
  - Added explicit `clear()` zeroing of temporary `[]byte` buffers holding DNSSEC private keys, TSIG secrets,
    `master.key`, `backup.key`, and decrypted backup snapshot chunks immediately after use.

## [0.12.0] - 2026-12-25

Phase **F16 (`D-0063`)**: DNS protocol RFCs (EDNS Zone Version, DNS Error Reporting, EDNS Padding, 2024–2025 RRtypes
and SVCB SvcParams, `confine-to-zone`), Linux data-plane and TCP resilience (`SO_REUSEPORT`, `recvmmsg`/`sendmmsg`
batching with O(1) `swap_drop`, socket PMTU/FREEBIND/TFO hardening, coalesced `writev`, adaptive overload timeout,
`slowaccept`), semantic RRL with EWMA and state-transition logging, internal engine optimizations (O(1) wildcard
pointer, dense-ID name compression with atomic rollback, incremental NSEC3 coverage), and XFR refinements (bounded SOA
timers with jitter, IXFR→AXFR negative cache, and XoT pipelining/multiplexing).

### Added

- **XFR refinements (`specs/019`, `D-0063`):**
  - Configurable `[min, max]` SOA timer bounds (`transfer.min_refresh`/`max_refresh`/`min_retry`/`max_retry`/`min_expire`/`max_expire`
    globally and per zone) with `[90%, 100%]` jitter to prevent thundering-herd refresh storms.
  - In-memory IXFR→AXFR negative cache (`transfer.ixfr_fallback_ttl`, default `24h`) per `(zone, primary)` after IXFR
    refusal (`NOTIMP`/`REFUSED`/`FORMERR`) or two consecutive AXFR fallbacks.
  - Full client and server XoT (RFC 9103 §7) pipelining and multiplexing of concurrent SOA/AXFR/IXFR exchanges over
    persistent shared TLS connections with singleflight dial coalescing.
- **DNS protocol & RFCs (`specs/005`, `specs/018`):**
  - **EDNS Zone Version (RFC 9660, option code `19`):** O(1) authoritative `(labelCount, 0, soaSerial)` reporting,
    omitted on non-authoritative referrals, returning `FORMERR` on non-empty query options.
  - **DNS Error Reporting / Report Channel (RFC 9567, option code `18`):** Opt-in global `dns.report_channel` (SIGHUP
    hot-reloadable) plus per-zone override/disable via `PUT /api/v1/zones/{zone}/options`, MCP, and Web UI.
  - **EDNS(0) Padding (RFC 7830 / RFC 8467, option code `12`):** 468-byte block padding applied exclusively on encrypted
    transports (DoT, DoH, DoH/H3, and DoQ), never on plain UDP or TCP.
  - **2024–2025 RRtypes & SVCB SvcParams:** Added wire, text, and validation support for `DSYNC` (`66`, RFC 9859),
    `HHIT` (`67`), `BRID` (`68`, RFC 9886), `NXNAME` (`128`, RFC 9824 in NSEC bitmaps), and IANA SvcParams `dohpath`,
    `ohttp`, `tls-supported-groups`, `docpath`, `pvd`, and `oots` in `SVCB`/`HTTPS`.
  - **Zone isolation (`confine-to-zone`):** Opt-in local zone isolation (`dns.confine_to_zone`, SIGHUP hot-reloadable,
    with per-zone override via `PUT /api/v1/zones/{zone}/options`, MCP, and Web UI).
- **Linux data plane, socket hardening & TCP resilience (`100%` pure Go, `CGO_ENABLED=0`):**
  - `SO_REUSEPORT` (`dns.reuseport`) multi-socket UDP listeners and Linux `recvmmsg`/`sendmmsg` batching
    (`dns.udp_batch_size`, default `64`) with O(1) `swap_drop` compaction.
  - UDP PMTU discovery hardening (`IP_PMTUDISC_OMIT` fallback `IP_PMTUDISC_DONT` on IPv4; `IPV6_MTU_DISCOVER` +
    `IPV6_USE_MIN_MTU` on IPv6), `dns.ip_freebind`, configurable `dns.udp_rcvbuf`/`dns.udp_sndbuf` (2 MiB default),
    `dns.tcp_fastopen`, and coalesced `writev` (`net.Buffers`) on TCP/DoT.
  - Adaptive TCP/DoT idle timeout (`dns.tcp_overload_timeout`, default `500ms`) above 50% of the connection limit and
    `slowaccept` pause on `EMFILE`/`ENFILE`.
- **Semantic RRL & internal engine optimizations (`specs/005`, `specs/006`):**
  - 9-category semantic RRL (`nxdomain`, `error`, `referral`, `any`, `rrsig`, `wildcard`, `nodata`, `dnskey`,
    `positive`) aggregating `nxdomain`/`nodata`/`error` at zone apex (*water torture* mitigation), fixed-point EWMA
    smoothing inside the bounded `< 2 MB` table, and logging exclusively on `block`/`unblock` transitions.
  - O(1) wildcard child pointer per domain node, O(1) dense-ID name compression with LIFO undo rollback on UDP
    truncation (pooled `CompressTable` for large zones), and incremental NSEC3 coverage pre-compilation on point edits.

## [0.11.1] - 2026-12-24

### Fixed

- **API over HTTP/3 (`internal/api`):** Accept bodyless requests (`GET`, `DELETE`, and bodyless `POST` routes) when
  served over HTTP/3 (`quic-go/http3`, RFC 9114), where requests without a `Content-Length` header arrive with
  `ContentLength == -1` and an empty stream; probe 1 byte instead of rejecting `ContentLength != 0`, preserving
  `400 Bad Request` rejection whenever any body bytes are actually sent. This fixes the web administration UI when
  browsers upgrade to HTTP/3 via `Alt-Svc`.

## [0.11.0] - 2026-12-24

Cumulative release delivering phases **F12 (`0.8.0`), F13 (`0.9.0`), F14 (`0.10.0`), and F15 (`0.11.0`)**:
extended DNSSEC algorithms and formal RFC 6781/7583 CSK algorithm rollover (`D-0059`), EDNS Client Subnet RFC 7871
(`D-0060`), native QUIC transports DoH over HTTP/3 and DoQ (`D-0061`), and Primary/Secondary zone transfers (AXFR, IXFR,
XoT, XoQ, DNS NOTIFY, EDNS EXPIRE, ZONEMD), Update Forwarding, and RFC 9432 v2 Catalog Zones (`D-0062`).

### Added

- **F12 (`0.8.0`) — Extended DNSSEC algorithms and formal RFC 6781/7583 CSK rollover (`D-0059`, `specs/006`):**
  - Added support for DNSSEC algorithms `8` (`RSASHA256`, 2048/3072/4096 bits), `10` (`RSASHA512`, 2048/3072/4096 bits),
    `13` (`ECDSAP256SHA256`, default), `14` (`ECDSAP384SHA384`), `15` (`ED25519`), and `16` (`ED448` via
    `github.com/cloudflare/circl/sign/ed448`), generating both SHA-256 (type 2) and SHA-384 (type 4) DS records.
  - Refused obsolete RFC 8624 algorithms (`1`, `5`, `7`) and RSA keys below 2048 bits across signing, API, and validation.
  - Formalized RFC 6781 / RFC 7583 rollover timing with propagation delay `D_prop` (minimum 60 s) and implemented five-step
    conservative Algorithm Rollover (RFC 6781 §4.1.4: `wait_alg_sig` -> `wait_zone_ttl` -> `replace_ds` -> `wait_ds_ttl`
    -> `wait_alg_retire` -> cleanup) preserving `D-0014` CSK semantics.
  - Updated OpenAPI contract (`openapi.yaml` + `internal/api/openapi.json`), MCP `get_dnssec`, Web UI (`DnssecPage`),
    and independent validator coverage for all six algorithms and both DS digest types.
- **F13 (`0.9.0`) — EDNS Client Subnet RFC 7871 (`D-0060`, `specs/017`, `specs/004`, `specs/005`, `specs/014`):**
  - Implemented zero-allocation parsing and serialization of EDNS(0) option code `8` (ECS) in `internal/dns` and inline
    EDNS option serialization in `dns.Builder`, returning `FORMERR` on malformed ECS options.
  - Added per-zone opt-in (`ecs_enabled`, default `false`, via `PUT /api/v1/zones/{zone}/ecs`) and per-view `private`
    flag (`private: true` views strictly evaluate transport source IP and never ECS, returning `SCOPE=0`).
  - Added privacy truncation (max `/24` IPv4, `/56` IPv6) prior to view selection and logging, MMDB prefix-length
    lookup (`CountryPrefix`) for RFC 7871 `SCOPE PREFIX-LENGTH`, `SOURCE=0` -> `SCOPE=0` echoing, conditional `ecs`
    query-log field (and CSV/NDJSON export), MCP `ecs_enabled`, and Web UI controls (`SettingsPage`, `ViewsPage`,
    `QueriesPage`).
- **F14 (`0.10.0`) — Native QUIC transports: DoH over HTTP/3 and DoQ (`D-0061`, `specs/018`, `specs/003`, `specs/016`):**
  - Added `github.com/quic-go/quic-go` exclusively as QUIC/HTTP/3 transport layer (keeping DNS protocol 100% in-house, `D-0024`),
    updating the dependency allowlist (`deps_test.go`) and embedded third-party license notices.
  - Implemented DoH over HTTP/3 (RFC 8484 + RFC 9114) at `/dns-query` on the UDP port of `https.listen` with `Alt-Svc`
    announcement, `doh.http3` (`UDNS_DOH_HTTP3`, default `true`), TLS 1.3, 0-RTT disabled, and live cert hot-reload.
  - Implemented DoQ (RFC 9250) on `doq.listen` (`UDNS_DOQ_LISTEN`, UDP, ALPN `doq`, `:853` / `:2853` in image) with
    2-byte length framing per bidirectional stream, `IdleTimeout = 60s`, `100` concurrent streams/conn, connection and
    rate limits, live cert hot-reload without dropping active sessions, and 0-RTT disabled.
  - Exposed `doq` and `doh-h3` transports in query logs, `/query-log/export`, OpenAPI contract, Web UI, Prometheus
    metrics (`udns_dns_answers_total`, `udns_dns_answer_seconds`), `Dockerfile`, and `deploy/` examples.
- **F15 (`0.11.0`) — Primary/Secondary zone transfers, Update Forwarding, and Catalog Zones (`D-0062`, `specs/019`, `specs/007`, `specs/004`, `specs/013`, `specs/016`):**
  - Enforced strictly monotonic SOA serials (`max(unix_sec, previous_serial + 1)` mod 2³², RFC 1982) for `primary` and
    `catalog` zones, with local IXFR diff history (`local_ixfr_diff`) retained for `max(Refresh+Retry+300s, retention.ixfr_min)`
    and local non-replicated Secondary storage (`local_secondary_state`, `local_secondary_rrset`).
  - Implemented Primary outbound transfers: AXFR (RFC 5936), IXFR (RFC 1995) with diff condensation and automatic AXFR
    fallback, XoT (RFC 9103, TCP/TLS 853 ALPN `dot`), XoQ (RFC 9250, UDP/QUIC 853 ALPN `doq`), RFC 8945 §5.3.1 chained
    TSIG signing, secure-by-default `REFUSED` without `allow_transfer`, and debounced DNS NOTIFY (RFC 1996) with
    exponential backoff retries.
  - Implemented Secondary inbound engine: P2P-replicated configuration with per-node independent transfers and timers
    (`Refresh`, `Retry`, `Expire`), authorized NOTIFY handling, EDNS EXPIRE (RFC 7314) client and server, ZONEMD
    validation (RFC 8976, `disabled`/`warn`/`enforce`), `409 zone_read_only` protection on direct edits, and opt-in
    RFC 2136 Update Forwarding over TCP/DoT/DoQ (with local or passthrough TSIG and immediate IXFR refresh on `NOERROR`).
  - Implemented RFC 9432 v2 Catalog Zones as Producer (`kind: catalog`) and Consumer (`kind: secondary_catalog`) with
    `version="2"`, `<unique-id>.zones` PTR, `group`, `coo`, and strict local Primary protection.
  - Added API routes (`/zones/{zone}/transfer`, `/transfer-status`, `/resync`, `/notify`, `/catalog-members`), CLI
    commands (`zone resync`, `zone notify`), Prometheus metrics (`udns_xfr_out_total`, `udns_xfr_in_total`,
    `udns_notify_sent_total`, `udns_secondary_expire_seconds`, `udns_catalog_members`, `udns_update_forwarded_total`),
    Web UI controls, configuration keys (`transfer.*`, `retention.ixfr_min`), and documentation (`docs/transfers.md`).

## [0.3.12] - 2026-12-22

Public release preparation, official Docker Hub container registry migration (`D-0027`, `D-0050`), automatic Docker
build cache bounding for local verification (`P-06`), and live two-node real-domain validation (`D-0051`).

### Changed

- **Official Docker image registry (`D-0027`, `D-0050`, `specs/003`, `Makefile`, `docs/`, `deploy/examples/`):**
  - Migrated the official multi-architecture container image (`linux/amd64` and `linux/arm64`) from
    `ghcr.io/patrickbrandao/udns-server` to Docker Hub **`tmsoftbrasil/udns-server`** (published with both the version
    tag `:<version>` and `:latest`), updating `Makefile`, `.env`, `docs/docker.md`, `docs/development.md`,
    `deploy/examples/{direct,host-network,traefik}`, and container example checks (`test/containers/`).
- **Automatic Docker build cache pruning during verification (`Dockerfile`, `test/check/dockercache/`, `scripts/`):**
  - Tagged `Dockerfile` cache mounts with explicit project IDs (`id=udns-server-npm`, `id=udns-server-gocache`).
  - Added `test/check/dockercache` and `scripts/check-docker-cache.sh`, invoked by `scripts/check-steps.sh`, to keep
    reclaimable Docker build cache records demonstrably belonging to `udns-server` within `1.5 GiB` (`1536 MiB`),
    handling both `exec.cachemount` and `regular` record types without touching other projects' cache entries.
- **Governance and documentation (`specs/decisions/`, `docs/development.md`, `tasks/PENDENCIAS.md`):**
  - Repository published as public on GitHub (`D-0049`), local-only verification confirmed permanently (`D-0033`),
    artifact signing deferred to pre-`v1.0.0` (`P-02`), and examples updated to `0.3.12`.

## [0.3.11] - 2026-12-19

Post-F7 Audit Cycle (`D-0052`) Round 12 hardening and conformance release — verified end-to-end with idle-host
`make check-full` (all 39 steps and 21/21 fuzz targets passed, 7,636 fuzz corpus inputs; `make mvp` encrypted backup
under `10,902 QPS` at `225.2 MiB` cgroup `memory.peak`; `make views` `11,185 QPS`, `99.91% <= 5 ms`, cgroup
`memory.peak` `43.6 MiB`, `28` secrets / `0` leaks).

### Fixed

- **DNS `UPDATE` post-commit `NOERROR` preservation (`internal/server/`):**
  - Marked committed `NOERROR` replies from `respondUpdate` with `Reply.committedUpdate = true`, ensuring
    `limiter.postAllow`, `limiter.checkPreCharged`, and `limiter.check` never drop, truncate (`TC=1`), close TCP/DoT
    connections, or return HTTP `429` after a valid TSIG-signed `UPDATE` has already been committed to SQLite
    (`specs/013`), while still charging the full TSIG cost (`tsigCost`) to the per-network bucket so subsequent excess
    requests are blocked by `preAllow` before committing.
- **DoH concurrency & slow-write protection (`internal/api/`):**
  - Held the `dohGate` concurrency slot (`8` per `/32` IPv4 or `/56` IPv6 network, `64` globally) through HTTP response
    writing and enforced a dedicated `5s` write deadline (`dohWriteTimeout`) via `http.ResponseController.SetWriteDeadline`
    (cleared on `defer` for keep-alive reuse), preventing HTTP/2 `INITIAL_WINDOW_SIZE=0` stream/memory amplification and
    bounding slow readers without saturating the shared HTTP connection pool.
- **Private wire buffer zeroing & safe file opens (`internal/store/`, `internal/sync/`, `internal/geoip/`, `internal/backup/`, `internal/cert/`):**
  - Added `defer clearWireSnapshotPrivate` in `UnmarshalWireSnapshot` (cloning transferred `Private` bytes), moved
    `defer clearWireBatchPrivate` ahead of `json.Unmarshal`, cleared partial `Private` slices on decode errors, and
    zeroed temporary serialized wire slices in `internal/sync/peer.go`.
  - Added `os.SameFile` post-open verification in `cert.readFile` (preserving Let's Encrypt symlinks) and `geoip.Open`,
    and pre-open `os.Lstat` + `O_NOFOLLOW` + `f.Stat().IsRegular()` + `os.SameFile` in `backup.openRegularNoFollow` to
    reject FIFOs and symlinks immediately without blocking.
- **Metrics, retention spec & documentation (`internal/metrics/`, `specs/004`, `docs/`, `deploy/`):**
  - Updated `udns_dns_limited_answers_total` `HELP` and `docs/metrics.md` to include `TCP UPDATE` under `action="dropped"`,
    clarified plain TCP `QUERY` vs `UPDATE`, `dns.rate_limit_exempt` across all four limiters, `updateQueuePerSource`,
    and DoH write deadlines in `docs/dns.md` and `docs/dot-doh.md`, added the TSIG replay tracker row to
    `specs/004-dados-e-retencao.md`, recorded `v0.3.10` metrics in `docs/performance.md`, documented
    `make licenses-write` in `docs/development.md`, and updated examples to `0.3.11`.

## [0.3.10] - 2026-12-19

Post-F7 Audit Cycle (`D-0052`) Round 11 hardening and conformance release — verified end-to-end with idle-host
`make check-full` (all 39 steps and 21/21 fuzz targets passed, 7,579 fuzz corpus inputs; `make mvp` encrypted backup
under `10,855 QPS` at `236.9 MiB` cgroup `memory.peak`; `make views` `11,186 QPS`, `99.93% <= 5 ms`, cgroup
`memory.peak` `39.3 MiB`, `28` secrets / `0` leaks).

### Fixed

- **DNS `UPDATE` pre-enqueue rate limiting, per-source queue isolation & DNSSEC `tend()` (`internal/server/`):**
  - Added a per-source `updateQueueGate` (`8` queued `UPDATE`s per `/32` IPv4 unmapped or `/56` IPv6 network out of
    `64` global `l.updates` slots) with idempotent `sync.Once` cleanup and zero map leaks, preventing 1–2 origins from
    starving legitimate ACME DNS-01 updates.
  - Enforced rate-limit `preAllow` before enqueueing `UPDATE` messages on UDP (prior to `bytes.Clone`), DoT, and plain
    TCP (via a dedicated `tcpUpdateLimiter` accounting for `tsigCost` without rate-limiting plain TCP `QUERY` traffic),
    included `tcpUpdateLimiter.dropped` in `Listener.Stats().AnswersDropped`, and replaced single `finishedZone` with a
    `finishedZones` set in `Signer.tend()` to avoid redundant named-view re-signing.
- **Sync deferred local error handling, clock-skew cleanup & private-byte zeroing (`internal/sync/`, `internal/store/`, `internal/log/`):**
  - Added `store.ErrCommitUnknown` to `isTransientDeferredApplyError` and restricted `handleDeferredApplyError` to blame
    and disconnect peers only on peer/protocol errors (`store.ErrDuplicateServerID`, `store.ErrIdentity`,
    `store.ErrSequence`, `*store.InvalidError`), retaining batches and keeping healthy peer connections open on local
    store errors (`store.ErrCorrupt`, etc.).
  - Cleared `WarningClockSkew` on both the original and overwriting peer when `deferAheadBatch` updates `peerID` during
    an unlocked retry, zeroed temporary `Private.Reveal()` copies after JSON serialization in `internal/store/batch.go`
    and `snapshot.go`, and applied `sanitizePlainText` in `LogDebugDNS` when debug logging is active.
- **MCP internal error logging, DoH gate release, cert file check & docs (`internal/mcp/`, `internal/api/`, `internal/cert/`, `cmd/udns-server/`, `docs/`, `deploy/`):**
  - Recorded `toolErrCause` and `toolErrStatus` in both `handleToolsCall` (including JSON encoding failures) and
    `handleToolsList` (`allowedTools` failures), logging internal `5xx` MCP failures at `LevelError` with both `code`
    and `error` cause so server logs match the client-facing problem details.
  - Released the `dohGate` concurrency slot immediately after `RespondDoH` returns (prior to `w.Write(reply)`), validated
    `os.Stat(path).Mode().IsRegular()` in `cert.readFile` while preserving symlink atomic swaps, removed the duplicate
    `Warn` log in `geoipHolder.Reload`, documented the `licenses` step in `docs/development.md`, recorded `v0.3.9`
    metrics in `docs/performance.md`, clarified `docs/dot-doh.md` and `docs/backup.md`, and updated examples to `0.3.10`.

## [0.3.9] - 2026-12-19

Post-F7 Audit Cycle (`D-0052`) Round 10 hardening and conformance release — verified end-to-end with idle-host
`make check-full` (all 39 steps and 21/21 fuzz targets passed, 7,478 fuzz corpus inputs; `make mvp` encrypted backup
under `10,867 QPS` at `221.7 MiB` cgroup `memory.peak`; `make views` `11,186 QPS`, `99.93% <= 5 ms`, cgroup
`memory.peak` `43.1 MiB`, `28` secrets / `0` leaks).

### Fixed

- **Multi-master sync deferred retries, peer removal safety & debug token redaction (`internal/sync/`, `internal/log/`):**
  - Updated `retryDeferredBatches` (`internal/sync/engine.go`) to retain deferred batches across transient store/context
    errors (`store.ErrFull`, `store.ErrIO`, `store.ErrWritesStopped`, `context.DeadlineExceeded`, `context.Canceled`)
    instead of silently dropping them, and to increment `invalidBatches`, log warnings/security events, record
    `WarningDuplicateIdentity` when applicable, and close the active peer connection outside `e.mu` on definitive
    protocol/security errors (`store.ErrDuplicateServerID`, `store.ErrIdentity`, `store.ErrSequence`, `*store.InvalidError`).
  - Restricted `isPeerRemoved` (`internal/sync/engine.go`) to treat only `errors.Is(err, store.ErrNotFound)` as a missing
    server record, failing safe (`false`) on transient read errors so healthy peers are never marked removed.
  - Redacted literal `udns_<id>_<secret>` tokens in `sanitizePlainText` (`internal/log/debug.go`) when HTTP debug
    logging is active without affecting normal text or snake_case identifiers.
- **DoT per-source handshake isolation & HTTP listener IPv6 `/56` peer grouping (`internal/server/`, `internal/api/`):**
  - Replaced the global-only `dotHandshakeSem` in `internal/server/` with `dotHandshakeGate`, enforcing both `8`
    concurrent TLS handshakes per source network (`/32` IPv4 unmapped, `/56` IPv6) and `64` globally with idempotent
    cleanup and zero leaks.
  - Grouped `connections.peers` in `internal/api/listen.go` by `netip.Prefix` (`/32` IPv4 unmapped, `/56` IPv6) with
    nil-safe `RemoteAddr()` handling while keeping trusted proxy checks on the exact remote address, and short-circuited
    non-`/api/v1/` paths in `API.find()`.
- **GeoIP path reload resilience, MCP tool error logging & docs (`cmd/udns-server/`, `internal/mcp/`, `docs/`, `deploy/`):**
  - Updated `geoipHolder.Reload` (`cmd/udns-server/geoip.go`) to reuse the existing watcher via `SetFile(newFile)` on
    `SIGHUP` path changes, preserving the last valid MMDB database if the new path is missing or corrupt.
  - Logged the tool error `code` in `internal/mcp` request logs whenever a tool call returns `isError: true`.
  - Clarified `udns_tls_cert_renewal_failing` absence in `docs/metrics.md` and per-item `version` in `docs/mcp.md`,
    recorded `v0.3.8` verification metrics in `docs/performance.md`, and updated documentation and deploy examples to
    `0.3.9`.

## [0.3.8] - 2026-12-19

Post-F7 Audit Cycle (`D-0052`) Round 9 hardening and conformance release — verified end-to-end with idle-host
`make check-full` (all 39 steps and 21/21 fuzz targets passed, 7,425 fuzz corpus inputs; `make mvp` encrypted backup
under `10,845 QPS` dropped cgroup `memory.peak` from `256.0 MiB` to `235.7 MiB`; `make views` `11,181 QPS`,
`99.96% <= 5 ms`, cgroup `memory.peak` `43.4 MiB`, `28` secrets / `0` leaks).

### Fixed

- **DNSSEC multi-view wait tracking & DoT pre-parse rate/handshake protection (`internal/server/`):**
  - Updated `Signer.leftAt` (`internal/server/waits.go`) to check `s.group.Served(...)` across the default view **and**
    all named views of the zone on remote peers before finishing `wait_zone_ttl` (`specs/006`).
  - Unified DoT and DoH rate limiting around `preAllow` / `refund` / `postAllow` in `Listener.answerConn` (`tcp.go`,
    `listen.go`, `respond.go`), rejecting rate-limited DoT queries and TSIG-signed `DNS UPDATE` messages before
    `Unpack`, HMAC verification, SQLite commits, or logging.
  - Added a dedicated `64`-slot `dotHandshakeSem` concurrency cap for DoT TLS handshakes in `Listener.admit` without
    evicting established connections or affecting plain TCP.
- **Sync per-source handshake isolation & streaming backup memory reduction (`internal/sync/`, `internal/backup/`, `internal/store/`):**
  - Replaced global-only `handshakeSem` in `sync.listen` with `handshakeGate` enforcing both `8` concurrent handshakes
    per source network (`/32` IPv4 unmapped, `/56` IPv6) and `64` globally, unconditionally paused `p.served` in
    `attachConn`, capped indexed `hello.Addresses` at `20`, preserved active `WarningClockSkew` across
    `retryDeferredBatches`, and removed temporary migration files on `syncFile` failure in `copyDatabase`.
  - Streamed `encodeChunksTo` / `decodeChunksFrom` directly through `gzip.Writer` / `gzip.NewReader` in
    `internal/backup/format.go` (eliminating the full uncompressed `plain` copy in RAM), aligned `defaultMaxFileSize`
    and `defaultMaxDecompressedSize` to `128 MiB`, and added post-open `IsRegular()` validation in `readBackupHeader`.
- **Operations & documentation polish (`cmd/udns-server/`, `internal/api/`, `Dockerfile`, `docs/`, `deploy/`):**
  - Allowed `checkSwitchExpiry` to persist expired `query_log` / `debug` switches in SQLite even when `s.responder == nil`,
    elevated non-`ErrClosed` `RecordAccessBatch` failures in `internal/api/logs.go` to `Warn`, recorded `v0.3.7`
    verification metrics in `docs/performance.md`, clarified `healthcheck` socket fallback and `Dockerfile` ports, and
    updated examples to `0.3.8`.

## [0.3.7] - 2026-12-19

Post-F7 Audit Cycle (`D-0052`) Round 8 hardening and conformance release — verified end-to-end with idle-host
`make check-full` (all 39 steps and 21/21 fuzz targets passed, 7,375 fuzz corpus inputs; `make views` 11,184 QPS,
99.96% <= 5 ms, cgroup memory.peak 43.3 MiB, 28 secrets / 0 leaks).

### Fixed

- **DNSSEC peer served-time tracking & data-layer hygiene (`internal/sync/`, `internal/store/`, `internal/log/`, `internal/geoip/`):**
  - Paused and accumulated `Engine.Served` per-peer key durations across peer disconnects (`detachConn` and connection replacement in `attachConn`), ensuring offline/partitioned periods are never counted toward DNSSEC wait durations after reconnection (`specs/006`).
  - Added `defer clear(master)` in `(*Store).useKey`, replaced string-matching in `isPreAuthFrameError` with sentinel `errFrameMissingType`, removed raw `%q` address echoing from `parseRemoteAddress` errors in `internal/log/syslog.go`, and validated `os.Stat(path).Mode().IsRegular()` before `os.Open` in `geoip.Open` to avoid blocking on FIFOs while preserving symlink atomic swaps.
- **API, auth, metrics, OpenAPI & documentation polish (`cmd/udns-server/`, `internal/api/`, `internal/auth/`, `internal/mcp/`, `internal/metrics/`, `openapi.yaml`, `README.md`, `docs/`, `deploy/`):**
  - Logged warnings on errors in `firstCopyDone` and `initLoggingSwitches` (keeping fail-closed startup switches), restricted `Connection: close` in `writeDoHError` to HTTP/1.1 requests (`ProtoMajor == 1`), enforced the Argon2id minimum memory bound (`memory >= 8 * threads`) in `parseVerifier`, added `"geoip_unavailable"` to `knownWarningCodes` in API and MCP, and generalized TLS certificate metric `HELP` descriptions for HTTPS/DoT.
  - Corrected `README.md` DoT summary to `TLS 1.2+`, quoted `"about:blank"` in `openapi.yaml` for YAML 1.1 compatibility, recorded `v0.3.6` performance verification in `docs/performance.md`, and updated documentation and deploy examples to `0.3.7`.

## [0.3.6] - 2026-12-19

Post-F7 Audit Cycle (`D-0052`) Round 6 hardening and conformance release — verified end-to-end with idle-host
`make check-full` (all 39 steps and 21/21 fuzz targets passed, 7,314 fuzz corpus inputs; `make views` 11,186 QPS,
99.94% <= 5 ms, cgroup memory.peak 41.4 MiB, 28 secrets / 0 leaks).

### Fixed

- **DoH per-source concurrency & read deadline, HTTP error log throttling, startup switch expiry, and `createZones` write-lock auth (`internal/api/`, `cmd/udns-server/`, `openapi.yaml`, `docs/`, `deploy/`):**
  - Replaced global-only `dohSlots` with `dohGate` enforcing both `8` concurrent DoH requests per client network (`/32` IPv4, `/56` IPv6) and `64` globally, applying a short read deadline (`dohRequestTime`) around DoH body reads (restored for HTTP/1.1 keep-alive), closing connections on `GET /dns-query` with an unexpected body (`400` + `Connection: close`), and returning `Retry-After: 1` on `503` context timeout/cancellation.
  - Added a `64`-burst / `16/s` token-bucket rate limiter to `httpErrorLog.Write` for `LevelWarn` messages while preserving TLS handshake probe logs at `LevelDebug`.
  - Updated `initLoggingSwitches` so expired `query_log` and `debug` switches start disabled immediately while `checkSwitchExpiry` persists `enabled = false` in SQLite.
  - Re-checked `auth.ManageServer` and `auth.CreateZone` inside `Store.Commit`'s `Allowed` callback in `createZones`.
  - Eliminated a background `watch()` test race in `TestTSIGKeyCacheZeroDBReadsAndDynamicUpdates` via deterministic `onWatchRefresh` synchronization (`50/50` `-race` passes).
  - Quoted IPv6 CIDR examples in `openapi.yaml`, recorded `v0.3.5` verification metrics in `docs/performance.md`, updated `docs/logging.md`, `docs/dot-doh.md`, and `docs/development.md`, and updated version examples to `0.3.6`.
- **Sync pre-auth listener throttling, `RemoteAddr` safety, `master.key` buffer hygiene, and DNSSEC signer panic recovery (`internal/sync/`, `internal/store/`, `internal/server/`):**
  - Rate-limited `acceptLoop` handshake-limit warnings in `internal/sync/engine.go` through the shared `preAuthLog` token bucket (`64`-burst / `16/s`), guarded all `RemoteAddr()` calls with nil-safe `remoteAddrString`, and counted invalid pre-auth framing errors (`errFrameEmpty`, `errFrameNotUTF8`, malformed envelopes) in `authFailures`.
  - Cleared temporary master-key / hex buffers with `defer clear(...)` in `internal/store/masterkey.go` without mutating returned key slices.
  - Guarded `s.log != nil` inside `Signer.protect` panic recovery (`internal/server/signer.go`).

## [0.3.5] - 2026-12-19

Post-F7 Audit Cycle (`D-0052`) Round 5 hardening and conformance release — verified end-to-end with idle-host
`make check-full` (all 39 steps and 21/21 fuzz targets passed, 7,247 fuzz corpus inputs; `make views` 11,185 QPS,
99.95% <= 5 ms, cgroup memory.peak 43.8 MiB, 28 secrets / 0 leaks).

### Fixed

- **Pre-authentication sync handshake & security log hardening (`internal/sync/`, `internal/server/`):**
  - Added `readFrameMax` with a strict `4096`-byte pre-authentication frame limit (`maxAuthFrameSize`) in
    `internal/sync/protocol.go` and `internal/sync/peer.go` before `verifyAuth`, preventing unauthenticated
    clients from forcing multi-megabyte heap allocations on `sync.listen`.
  - Added a dedicated `64`-burst / `16/s` token-bucket rate limiter (`preAuthLog`) for pre-authentication
    handshake security logs in `internal/sync/engine.go` and `internal/sync/peer.go`, preserving 100% of
    `authFailures` counts and immediate connection closures.
  - Added isolated `64`-burst / `16/s` token-bucket rate limiters (`unsignedUpdateRefusedLog` and
    `authUpdateRefusedLog`) in `internal/server/respond.go` for `logUpdateRefused`, preventing unauthenticated
    UDP/TCP `DNS UPDATE` floods from saturating `service.log` or suppressing authenticated TSIG refusal logs.
- **S3, sync peer tracking, API, MCP & TSIG resilience (`internal/backup/`, `internal/sync/`, `internal/log/`, `internal/api/`, `internal/mcp/`, `cmd/udns-server/`):**
  - Checked HTTP status before reading `16 MiB` in `ListObjectsV2` (capping non-200 error bodies at `64 KiB` via
    `s3StatusError`) and returned an explicit error when `IsTruncated=true` with an empty `NextContinuationToken`.
  - Kept `recordIncompatibleVersion` from creating unbounded `e.peers` entries for unknown `ServerID`s, tracking
    them in bounded `incompatAddrs` instead.
  - Added `(*Logger).ReadQueriesContext` and wired `r.Context()` through `QueryLogReader.ReadQueriesContext` for
    `GET /api/v1/query-log/entries`.
  - Enforced exact `/mcp` raw path matching in `internal/mcp/mcp.go` (returning `404 not_found` JSON for
    `/mcp/...`, `//mcp`, `/a/../mcp`, `/%6dcp` without leaking SPA HTML).
  - Closed HTTP/1.1 connections (`Connection: close` and `SetReadDeadline`) on DoH `503 Service Unavailable`
    responses in `internal/api/doh.go`, added exponential backoff (`250ms` to `30s`) and duplicate-warning
    suppression to `tsigKeyLookup.watch`, and checked `acme_only` token scope before returning `422` validation
    errors in `createBatch`.
- **Documentation & deploy examples (`docs/`, `deploy/`, `README.md`):**
  - Documented `v0.3.4` verification metrics in `docs/performance.md`, documented DoH concurrency `503` and
    `DNS UPDATE` queue behavior in `docs/dot-doh.md`, clarified `https://` for `https.acme.directory` and
    `log.service: []` security log fallback to `stdout`, and updated deploy/documentation examples to `0.3.5`.

## [0.3.4] - 2026-12-18

Post-F7 Audit Cycle (`D-0052`) Round 4 hardening and conformance release — verified end-to-end with idle-host
`make check-full` (all 39 steps and 21/21 fuzz targets passed, 7,176 fuzz corpus inputs).

### Fixed

- **DoH concurrency, rate-limiting & TSIG security log protection (`internal/api/`, `internal/server/`):**
  - Added a `64`-slot DoH concurrency/buffer semaphore (`<= 8 MiB` in-flight wire budget) in `internal/api/doh.go`
    before reading request bodies, returning `503 Service Unavailable` with `Retry-After: 1` when saturated.
  - Pre-checked `dohLimiter` in `Responder.RespondDoH` before `respondContext` (`Unpack`, HMAC-SHA-512, DNSSEC,
    query/debug log), bounded concurrent DoH `OpcodeUpdate` executions (`4` workers / `64` queue returning
    `SERVFAIL` on saturation), and added a `64`-burst / `16/s` token-bucket rate limiter to `logTSIGFailure`.
- **Backup restoration, S3, sync & logging robustness (`internal/backup/`, `internal/sync/`, `internal/log/`):**
  - Grouped `commitExistingZoneDiff` by `(view, ownerName)` (preserving cross-view `CNAME` inheritance exclusivity)
    and split large diffs into `OpDelete`-then-`OpPut` chunks so `backup restore --zone` never fails with
    `store.ErrBatchSize` on `> 1 MiB` multi-view owners.
  - Fixed a real map data race in `peerConn.handleHave` (`internal/sync/peer.go:514`) by cloning `parsed` into
    `c.peerHave` before passing `parsed` to `engine.recordPeerHave`.
  - Re-checked `targetHasStoreData` after acquiring the directory lock in `RestoreNewGroup`, rejected `master.key`
    files `> 1 MiB` in `copyExistingFile`, capped initial `decodeChunks` slice pre-allocation to `min(count, 1024)`,
    enforced `16 MiB` response truncation detection and a `100,000`-object cap in `ListObjectsV2`, cleaned
    `incompatAddrs` via `addrToPeer` on peer removal without recording arbitrary `peerIDStr`, and added
    context-aware `ReadQueryLogContext`.
- **TSIG cache resilience, ACME validation, CLI & docs (`cmd/udns-server/`, `internal/config/`, `internal/auth/`, `internal/api/`, `docs/`, `deploy/`):**
  - Preserved the previous in-memory TSIG snapshot on transient `l.db.Private` errors in `tsigKeyLookup.Refresh`
    with timed retry in `watch`, required `https://` for `https.acme.directory` in `config check`, aligned
    `localReadyz` with `BodyWritesStopped`, rejected malformed token IDs before SHA-256 hashing in `Manager.Token`,
    cloned slices in `SetTrustedProxies`, tracked switch versions in `checkSwitchExpiry`, and aligned documentation
    and deploy examples to `0.3.4`.

## [0.3.3] - 2026-12-18

Post-F7 Audit Cycle (`D-0052`) Round 3 hardening and conformance release — verified end-to-end with idle-host
`make check-full` (all 39 steps and 21/21 fuzz targets passed, 7,110 fuzz corpus inputs).

### Fixed

- **Zero-SQLite DNS hot path for TSIG queries (`cmd/udns-server/`):**
  - Replaced SQLite reads inside `tsigKeyLookup.LookupTSIGKey` with a lock-free in-memory `atomic.Pointer` snapshot
    of active decrypted TSIG keys refreshed on startup, `Store.Subscribe`, `Commit`, `Restore`, and `FirstCopyDone`
    (`specs/001:15` RF-03).
- **API & MCP authorization and throughput (`internal/api/`, `internal/mcp/`, `cmd/udns-server/`):**
  - Enforced `auth.ManageServer` in `GET /api/v1/status` so scoped `viewer`, `editor`, and zone-limited
    `administrator` tokens issued by administrator accounts never receive global `missing_secrets` or server warnings
    (`D-0053`).
  - Converted MCP `access_log` persistence to an asynchronous batched ring buffer (`4096` entries, batches of `64` or
    `25 ms` via `RecordAccessBatch`, `FlushAccess` on shutdown and before `GET /api/v1/access-log`), keeping
    `activeRequests` held through `recordAccess` on all methods.
  - Hardened `checkSwitchExpiry` with transient DB retry and `Enabled: false` notification, normalized `/dns-query`
    in `internal/api/site.go` via `path.Clean`, guarded negative indices in `creationProblem`, and serialized empty
    MCP conflict arrays as `[]`.
- **Multi-master sync, retention, backup & ACME hardening (`internal/sync/`, `internal/store/`, `internal/backup/`, `internal/cert/`):**
  - Preserved paginated `PeerMissingPrivate` (> 256 versions) across full rotation cycles up to `8192` entries per
    peer, reset `snapshotSent` after convergence on long-lived connections, cleared external listeners in `abortStart`,
    and capped `incompatAddrs` at `100`.
  - Protected future out-of-order recreations (`created >= floor`) for default zones, named views, and accounts in
    `purgeItemTombstones` and `purgeReserves`, and applied the HLC timestamp floor to `batch` retention.
  - Hardened S3 XML key validation (`ObjectPrefix` + no `..`), pre-allocation size validation in `decodeChunks`,
    `master.key` rollback on DB rename failure in `RestoreNewGroup`, and ACME `Retry-After` overflow clamping,
    authorization count cap (`100`), and same-origin URL/redirect enforcement.
- **Verification & docs (`docs/performance.md`, `deploy/systemd/udns-server.service`, `test/views/`, `scripts/`):**
  - Expanded `make views` `C-05` secret scan to check all 7 server `master.key` files and `main_boot` across
    `/data/logs` and `docker logs` (28 named secrets, 0 leaks), updated `docs/performance.md` and the `systemd` unit
    port comment (`853`).

## [0.3.2] - 2026-12-18

Post-F7 Audit Cycle (`D-0052`) Round 2 hardening and conformance release — verified end-to-end with idle-host
`make check-full` (all 39 steps and 21/21 fuzz targets passed).

### Fixed

- **Multi-master sync & retention (`internal/sync/`, `internal/store/`, `cmd/udns-server/`):**
  - Fixed intra-page and page-boundary sequence gap handling in `peerConn.pushNeeded` (`internal/sync/peer.go`),
    triggering snapshot transfer on retention holes and stopping before out-of-order batches above `localHave`
    without advancing `sentSeq` past the gap.
  - Exposed `(*sync.Engine).PeerMissingPrivate()` and wired it to `store.RetentionOptions.ProtectedBatches` in
    `cmd/udns-server/f4.go` so batches still requested by connected peers in `MissingPrivate` are never purged early.
  - Hardened `versionConfirmedAll` in `internal/store/retention.go` to bound already-purged non-zone-history batches
    against the next remaining batch sequence or `origin.highest` instead of assuming `oldestSeq - 1`.
- **CLI audit logging & MCP parity (`cmd/udns-server/`, `internal/mcp/`):**
  - Recorded `account.reset_password` in `audit_log` for both online (`udns.sock`) and offline
    `udns-server admin reset-password` invocations (`specs/010:78-79`), without logging temporary passwords or hashes.
  - Recorded `backup.create` in `audit_log` for both online and offline manual `udns-server backup create` invocations.
  - Handled `dnssec.ErrZoneName` in MCP `notSignedText` (`internal/mcp/tools_ops.go`) matching the HTTP API message.
  - Persisted expired switch deactivation in `checkSwitchExpiry` and replaced fixed sleep polling in `f4_test.go`.
- **Test stability, E2E secret scanning & documentation (`internal/server/`, `cmd/udns-server/`, `test/views/`, `scripts/`, `docs/`, `deploy/`):**
  - Eliminated UDP/TCP and metrics ephemeral port collision flakes in `internal/server/listen_test.go`
    (`TestListenErrors`) and `cmd/udns-server/parts_test.go` (`TestServeOpenFailures`).
  - Expanded `make views` secret scanning (`C-05`) across both `/data/logs` and `docker logs` of all suite containers
    against all rotated passwords and secrets.
  - Polished `docs/sync.md`, `docs/logs.md`, `docs/configuration.md`, `docs/docker.md`, `docs/mcp.md`, `docs/cli.md`,
    `docs/development.md`, `docs/performance.md`, `README.md`, and `deploy/examples/` for `0.3.2`.

## [0.3.1] - 2026-12-18

Post-F7 Audit Cycle (`D-0052`) Round 1 hardening and conformance release — verified end-to-end with idle-host
`make check-full` (all 39 steps passed) and 1-hour continuous fuzzing (21/21 targets, 169.1M executions, 0 crashes).

### Fixed

- **HTTP API & MCP security/auditability (`internal/api/`, `internal/mcp/`, `internal/config/`):**
  - Restricted `GET /api/v1/status` operational warnings (`backup_failed`, `geoip_unavailable`, `sync_group`,
    `missing_secrets`, `sync_errors`, `no_administrator`) to administrators with sanitized messages (`specs/009`).
  - Fixed inverted `query_log` filter and included `query_log` in MCP `list_zones` and `get_zone` responses; wired
    automatic `access_log` and `audit_log` recording for MCP requests (`specs/012`, `specs/014`).
  - Enabled ACME HTTPS validation when `dot.listen` is configured even if `https.listen` is empty (`specs/018`).
  - Mapped `dnssec.ErrZoneName` to HTTP `422 invalid_record` and guarded `nil` TLS config in `internal/api/listen.go`.
- **DNS security logging & shutdown (`internal/server/`):**
  - Emitted TSIG verification failures, DNS UPDATE policy/auth refusals (`LevelWarn`), and applied DNS UPDATEs
    (`LevelInfo`) to `log.TypeSecurity` without leaking secrets, MACs, or record payloads (`specs/014:26`).
  - Added nil-safe synchronization guard in `Signer.Shutdown` before `Start`.
- **Storage, backup & sync retention (`internal/store/`, `internal/backup/`, `internal/sync/`, `cmd/udns-server/`):**
  - Preserved named zone views and view overrides during `backup restore --zone` (`RestoreZone`).
  - Replaced `PeerConfirmed` TOCTOU synthesis in `cmd/udns-server/f4.go` with direct `(*sync.Engine).PeerConfirmed()`
    including peers in `StatePartial`.
  - Sanitized S3 error bodies respecting UTF-8 rune boundaries and stripping C0/bidi control characters.
  - Extended 24-hour `purgeFiles` orphan temp-file cleanup (`.*.tmp.*`) to `acme/`, `backups/`, and `profiles/`.
  - Raised snapshot chunk ceiling (`maxSnapshotChunks = 1024`) and progressively freed chunk RAM during receive.
- **Container & documentation (`Dockerfile`, `deploy/`, `docs/`):**
  - Declared `2853/tcp` (DoT) in `Dockerfile` `EXPOSE` (`specs/003:29`) and aligned `deploy/examples/` to `0.3.0`
    and hardened `traefik` IPC/msgqueue limits.
  - Updated `docs/` (`api.md`, `logs.md`, `logging.md`, `storage.md`, `web-interface.md`, `performance.md`,
    `development.md`, `cli.md`, `README.md`) to remove stale pre-F6/F7 references, fix broken anchors, document
    LGPD/Marco Civil retention responsibilities, and record `v0.3.0` benchmark metrics.
- **Verification & test stability (`cmd/udns-server/`, `internal/cert/`, `internal/server/`, `test/`, `web/`):**
  - Added end-to-end tests for encrypted backup under reference DNS load (`specs/015:61`), forced API+sync failure
    DNS isolation (`specs/001:90`), cross-suite E2E log secret scanning, and automated file-ownership validation
    (`specs/002:156`).
  - Eliminated timing/port flakes in `internal/cert/cert_test.go`, `test/views/`, `test/roles/`,
    `web/src/pages/zone/views.test.tsx`, and `cmd/udns-server/sync_test.go` (`TestServeReloadSyncSecrets`), and
    updated `test/compare` and `FuzzRespond` (with committed regression seed) to ignore expected `log.TypeSecurity`
    events while preserving strict failure on `log.TypeService`.

## [0.3.0] - 2026-12-18

Phase F7 — DNS over TLS (RFC 7858) and DNS over HTTPS (RFC 8484), developed in parallel with Phase F6 (`0.2.0`) per
`specs/PLAN.md` and verified end-to-end with `make check-full`.

### Added

- Configuration keys `dot.listen` (`UDNS_DOT_LISTEN`, default `""`, restart-required, requires TLS certificate) and
  `doh.enabled` (`UDNS_DOH_ENABLED`, default `false`, restart-required, requires HTTP or HTTPS listener) in
  `internal/config/`, `deploy/examples/config.yaml`, and `docs/configuration.md`.
- DNS-over-TLS listener (`internal/server/`): RFC 7858 TLS 1.2+ with ALPN `"dot"`, asynchronous TLS handshake,
  shared TCP/DoT connection table and limits, dedicated per-source DoT rate limiter isolated from UDP spoofing,
  dynamic `GetCertificate` rotation without dropping active DoT connections (`specs/018`), and support for running
  DoT even with `https.listen` disabled (without exposing TLS-ALPN-01 challenge certs on the DoT port).
- DNS-over-HTTPS endpoint (`internal/api/doh.go`, `internal/server/respond.go`): RFC 8484 `GET /dns-query?dns=<base64url>`
  and `POST /dns-query` (`application/dns-message`) mounted outside `/api/v1` without auth or `access_log`, strict
  RFC 8484/9110 validation (`400`/`403`/`405`/`406`/`413`/`415`/`429`), plain-HTTP refusal outside loopback and
  trusted HTTPS reverse proxies, real client IP propagation behind `http.trusted_proxies` for rate-limiting and
  view selection, `Cache-Control` from minimum response TTL, and `docs/dot-doh.md`.
- Transport observability (`cmd/udns-server/`, `internal/metrics/dns.go`, `docs/metrics.md`, `docs/cli.md`):
  `"dot"` and `"doh"` transports reported in `query.log` and in `/metrics` (`udns_dns_answers_total` and
  `udns_dns_answer_seconds` via `server.MergeStats`).
- Phase F7 end-to-end verification step (`make dot-doh`, `test/dotdoh/`, `scripts/check-dotdoh.sh`, integrated into
  `make check-full`): two independent DNS clients (BIND 9 `dig` and Knot `kdig`) querying UDP, TCP, DoT, DoH `POST`,
  and DoH `GET` (including DNSSEC, `REFUSED`, TLS 1.1 rejection, plain-HTTP `403`, trusted-proxy `X-Forwarded-For`
  view selection), zero-drop live certificate rotation across persistent DoT and HTTPS/DoH connections, rate and
  connection limits, `query.log`, and `/metrics`.

## [0.2.0] - 2026-12-18

Phase F6 — Views by client IP network and GeoIP country (`specs/017`), developed in parallel with Phase F7 (`0.3.0`)
per `specs/PLAN.md` and verified end-to-end with `make check-full`.

### Added

- Pure-Go MaxMind DB v2 reader and live file watcher (`internal/geoip/`, zero external dependencies per `D-0024`):
  supports IPv4/IPv6 and IPv4-in-IPv6 trees (24/28/32-bit records), `country.iso_code` with `registered_country.iso_code`
  fallback, zero allocations in `Country(ip)`, non-blocking startup on missing/corrupt files, atomic live reload
  (polling and `SIGHUP`) preserving the last valid database on corruption, and `FuzzParseMMDB` (1.35M+ executions,
  0 B retained).
- Configuration key `geoip.file` (`UDNS_GEOIP_FILE`, default `""`, reloadable via `SIGHUP`, including path changes
  and unloading) wired through `config.RestartRequired` in `cmd/udns-server/`.
- Schema-free named zone views in `internal/store/` (100% compatible with `0.1.0` databases without migration):
  up to 32 named views per zone (`priority` `1..10000`, ASCII name tie-breaking, CIDR networks and ISO 3166-1 alpha-2
  countries), override-only RRset storage (forbidding `SOA` and managed DNSSEC records) merged over the default view,
  lock-free `ServedSnapshot`/`ViewRule.Match` (0 allocs/op), multi-node sync and snapshot/retention convergence
  without orphan-view resurrection, and shared DNSSEC key/DS signing across default and all named views.
- DNS view selection and multi-view DNSSEC signing (`internal/server/`): single atomic snapshot lookup with lazy
  GeoIP evaluation (0 extra allocs, 371–495 ns/op with 5 views + GeoIP + DNSSEC), `QueryLogEvent.View`, `Signer`
  signing/renewing/rolling keys for default and all named views while gating `DS`/waits on `allViewsSignWith`.
- HTTP API and CLI status for views (`openapi.yaml`, `internal/api/`, `cmd/udns-server/`, `test/roles/matrix.go`,
  `docs/views.md`, `docs/api.md`, `docs/README.md`): `GET/POST /api/v1/zones/{zone}/views`,
  `GET/PUT/DELETE /api/v1/zones/{zone}/views/{view}` (`ETag`/`If-Match`, RBAC, `acme_only` refused), optional
  `?view=` on RRset and batch routes, `status.geoip`, and administrator-only sanitized `geoip_unavailable` warning
  in `GET /api/v1/status` and `udns-server status`.
- Web interface support for named zone views (`web/`, `docs/web-interface.md`): `/zones/:zone/views` CRUD with
  priority/ASCII ordering, read-only viewer mode, GeoIP unavailable warning (`ViewsPage` and `StatusBanner`),
  `?view=` selector in `RecordsPage` with history/link unsaved-change protection and in-flight save-epoch isolation,
  and real Chrome verification (`68` light + `68` dark states).
- Phase F6 end-to-end verification step (`make views`, `test/views/`, `scripts/check-views.sh`, integrated into
  `make check-full`): `0.1.0` database upgrade without data loss, 5 named views per zone (IP + country, NSEC3 and
  NSEC), 168 independent cryptographic DNSSEC proofs (`delv` and `unbound`) across all views against the same DS
  (including `NXDOMAIN`/`NODATA`), live MMDB reload and `geoip_unavailable`, 3-node sync with divergent local MMDBs,
  and `RNF-01` load verification (1 CPU / 256 MB, 40 signed zones × 5 views, 11,185 QPS, `>= 99.9% <= 5 ms`,
  `cgroup memory.peak <= 46 MiB`).

## [0.1.0] - 2026-12-17

First complete MVP release (`D-0007`), verified at full reference scale (5 synchronized servers, 500 DNSSEC-signed zones,
50,000 records, 10,000+ QPS/server within 1 CPU and 256 MB RAM per container), 1-hour continuous fuzzing (20 targets,
163M+ executions), zero-downtime rolling upgrades, and end-to-end defensive HTTP security testing.

### Added

- Phase F5 MVP verification step (`make mvp`, `test/mvp/`, `scripts/check-mvp.sh`, integrated into `make check-full`):
  proves the full `D-0007` MVP target in Docker containers (5 servers × 500 DNSSEC-signed zones × 50,000 records at
  10,998–11,000 QPS/server with 99.99–100% <= 5 ms processing, concurrent API reads/writes, 4-peer propagation <= 1 s,
  and node failure/recovery convergence within 256 MB RAM), 3-node rolling upgrades with zero lost DNS queries
  (`specs/003`), and live HTTP security / page-vs-API/MCP separation tests (12 unusual paths direct and behind a reverse
  proxy, 64-connection per-IP ceiling, >32 KiB body limit, slow-drip header timeout, forged proxy header refusal, and
  web/API burst under continuous DNS load).
- Automated validation of all production Docker Compose examples (`deploy/examples/{direct,traefik,host-network}/`) and
  the `systemd` unit (`deploy/systemd/udns-server.service`) in `make containers` and unit tests (`test/containers/`),
  enforcing resource limits on every service, read-only root, zero literal secrets, `D-0053` non-`UDNS_` Compose
  variables, POSIX message queue isolation, image prefix, and loopback-only metrics in `host-network` mode.
- Production deployment templates and installation guide (`deploy/systemd/`, `deploy/examples/{direct,traefik,host-network}/`,
  `docs/installation.md`): hardened unprivileged `systemd` unit (`udns` user, `CAP_NET_BIND_SERVICE` only, strict
  filesystem isolation, `MemoryMax=256M`, `MemorySwapMax=0`, `TasksMax=256`, `LimitNOFILE=4096:8192`) and three
  production Docker Compose examples (direct HTTPS with published ports, behind a pinned Traefik reverse proxy with
  `UDNS_TRUSTED_PROXIES`, and Linux `network_mode: host` preserving DNS client source IPs), all enforcing full resource
  limits on every service and `${VAR:?message}` for secrets; updated `docs/docker.md`, `docs/README.md` and `README.md`
  for the `0.1.0` MVP.

## [0.0.5] - 2026-12-17

### Added

- Asynchronous batched `access_log` persistence (`Store.RecordAccessBatch` + lazy bounded ring buffer with
  read-your-own-writes `FlushAccess` on `GET /api/v1/access-log` and graceful `SIGTERM` shutdown) and lock-free TTL
  caching of the `debug` switch in `internal/api`, restoring API read latency (`p50=1.94 ms` in `zones500-1g-mixed`).
- Phase F4 containerized end-to-end verification steps in `make check-full` (`test/backup`, `test/mcp`,
  `test/retention`, `test/crash`, `scripts/check-backup.sh`, `scripts/check-mcp.sh`, `scripts/check-retention.sh`,
  `Makefile`, `docs/development.md`): `make backup` verifies encrypted local + S3 backups against pinned multi-arch
  VersityGW, independent AWS SigV4 download and zero-write rejection of 1-bit tampered / wrong-key backups, full
  `--new-group` restoration without the old `master.key` (new `ServerID`, identical DNSSEC DS records for NSEC3/NSEC
  zones, working accounts/tokens/TSIG, and a fresh empty 2nd node syncing), `--zone` restoration after deletion, and
  server self-ACME HTTPS issuance against Pebble via both HTTP-01 and TLS-ALPN-01; `make mcp` exercises an independent
  Streamable HTTP JSON-RPC 2.0 MCP client across transport/auth refusals, all 10 tools with `origin="mcp"` history,
  prompt-injection TXT isolation, and the full role matrix (`viewer`, `editor`, `scoped_admin`, `global_admin`,
  `acme_only`); `make retention` proves every `specs/004` retention period (including S3 30-day rotation on VersityGW),
  restart-safe `query-log`/`debug` auto-expiry, stuck log destinations (FIFO + non-reading TCP syslog) with zero
  security-log loss under DNS flood, and zero secret leaks across all logs in debug mode; and `test/crash` now verifies
  migration `0006` (`audit_log`, `access_log`, `local_switch`).
- Phase F4 server integration and full CLI (`cmd/udns-server/`, `deploy/examples/config.yaml`, `docs/cli.md`,
  `docs/logs.md`, `docs/configuration.md`): mounted `internal/mcp` at `/mcp` alongside `/api` and the web interface
  (with `SIGHUP` trusted-proxy reload); integrated `internal/cert` ACME HTTPS issuance/renewal (HTTP-01 on `http.listen`
  and TLS-ALPN-01 on `https.listen`) and automatic file-backed certificate reload via `cert.File.Watch` with `/status`
  warnings and `metrics.CertCollector`; wired DNS query logging (global timed and synchronized per-zone) and secret-free
  DNS/API debug mode with startup restoration and automatic deadline expiration; started `store.RetentionScheduler` and
  `backup.Scheduler` in `serve` with `metrics.EditsCollector`, `metrics.CertCollector`, and `metrics.BackupCollector`;
  expanded the `<data_dir>/udns.sock` (`0600`) administration socket and implemented the full CLI (`status`,
  `server remove`, `query-log on|off`, `debug on|off`, `backup create|list|verify|restore`, and socket-first
  `healthcheck` with `/readyz` fallback).
- Web interface (phase F4, `web/`, `docs/web-interface.md`): connected all remaining F4 operational screens and controls
  to the real API and removed all `future` feature flags so zero screens remain hidden from administrators; enabled the
  **Logs** section (`Query logging and debug`, `Logged queries`, `Audit`, `Access`) backed by `/query-log`,
  `/query-log/entries`, `/debug`, `/audit`, and `/access-log`; added the **Logged queries** tab with zone filtering,
  cursor pagination, IPv6/duration formatting, and clear operator guidance on `409 log_unavailable` when query logs go
  to stdout or syslog; enabled per-zone **Query logging** in zone **Settings** (`PUT /zones/{zone}/query-log`, 1–72 h or
  indefinite) and the **Change it** link in `ZoneLayout`; updated the status banner to state IP recording and deadlines
  for query logging and debug mode alongside operational warnings (`backup_disabled`, `backup_failed`,
  `certificate_not_renewed`); and extended `web/scripts/browser/real.mjs` and Vitest/axe-core tests to verify all F4
  flows against the real `udns-server` binary.
- Encrypted local and S3-compatible backups, daily scheduler, and restoration (`internal/backup`, `docs/backup.md`):
  exports consistent store snapshots via `store.ExportSnapshot` (excluding sessions, access logs, `master.key`, group
  secret, and local configuration), compresses with gzip and encrypts with AES-256-GCM using the 32-byte `backup.key`
  and authenticated fixed binary header AAD (format version, SQLite schema version, UTC timestamp, nonce, server name);
  provides zero-write `Verify` rejecting tampered files, wrong keys, zip bombs, and future format/schema versions while
  accepting older schemas; writes local backups atomically (`0700`/`0600`, `O_EXCL|O_NOFOLLOW`) with `backup.local.keep`
  rotation; implements a zero-dependency path-style S3 client with AWS Signature Version 4 (`PutObject`, `GetObject`,
  `DeleteObject`, paginated `ListObjectsV2`, `<prefix>/<server_name>/` layout, and `backup.s3.max_age` retention);
  schedules daily UTC backups with random jitter up to 30 minutes and exponential S3 upload retries until the next
  scheduled run with status warnings and `udns_backup_*` metrics; and supports full `--new-group` restoration (fresh
  `master.key`, new `ServerID`, unset `group_id`, identical DNSSEC DS records, `--force` guard) and `--zone` live
  restoration as new `SourceCLI` edits.
- Phase F4 HTTP API routes and full 43/43 role matrix (`internal/api`, `test/roles/matrix.go`, `docs/api.md`):
  implemented `PUT /zones/{zone}/query-log` (plus live `zone.query_log` state and `?query_log` filtering on `GET /zones`
  and `GET /zones/{zone}`), `GET`/`PUT /query-log`, `GET /query-log/entries` (with `409 log_unavailable` when query logs
  do not target files), `GET`/`PUT /debug`, `GET /audit`, and `GET /access-log`; added automatic secret-free `access_log`
  recording for API requests, automatic `audit_log` recording for administrative mutations, sanitized API debug logging
  via `Logger.LogDebugAPI` when debug mode is active, `GET /status` live `query_log`/`debug` switch reporting and
  optional backup/certificate status warnings (`backup_disabled`, `backup_failed`, `certificate_not_renewed`), and moved
  all 8 F4 operations into the active role matrix (`43` active operations × `12` actors = `516` checks, `0` pending).
- Self-ACME HTTPS certificate management (`internal/cert`) implementing RFC 8555 (ES256 JWS, `POST-as-GET`, `badNonce`
  retry, HTTP-01 via `/.well-known/acme-challenge/<token>`) and RFC 8737 (TLS-ALPN-01 `"acme-tls/1"` with critical
  `id-pe-acmeIdentifier` extension) using the Go standard library only, secure `0700`/`0600` atomic symlink-safe
  persistence under `<data_dir>/acme/`, automatic renewal at one-third remaining validity with capped retry backoff that
  preserves the active certificate on failure, automatic periodic reload for file-backed certificates, and observable
  certificate `Status()`.
- Phase F4 Prometheus metric collectors (`internal/metrics`, `docs/metrics.md`) for edits by source
  (`udns_edits_total{source}`), conflicts (`udns_conflicts_total`), inactive RRsets (`udns_inactive_rrsets`), HTTPS TLS
  certificate expiration and renewal health (`udns_tls_cert_not_after_timestamp_seconds`,
  `udns_tls_cert_renewal_failing`), and local/S3 backups (`udns_backup_last_success_timestamp_seconds`,
  `udns_backup_last_size_bytes`, `udns_backup_failures_total`).
- HTTP MCP server (`internal/mcp`, `docs/mcp.md`): Streamable HTTP JSON-RPC 2.0 handler for `/mcp` (protocol
  `2025-03-26`, negotiating `2024-11-05`) with strict Bearer API token authentication (refusing web session cookies,
  Basic credentials, and unencrypted HTTP outside loopback/trusted HTTPS proxies), dynamic per-token tool visibility
  across all 10 tools (`list_zones`, `get_zone`, `list_records`, `apply_changes`, `get_history`, `restore`,
  `create_zone`, `delete_zone` with `destructiveHint: true` and exact `confirm_zone` + `version` checks, `get_dnssec`
  without private keys, and `get_servers` via `SyncProvider`), transaction-level permission re-verification,
  `store.SourceMCP` (`"mcp"`) history origin, prompt-injection isolation for TXT data, and full role-matrix test
  coverage.
- Phase F4 storage retention, operational logs and query-log reading (`internal/store`, `internal/log`, migration `0006`):
  added local-only `audit_log`, `access_log` and `local_switch` (`query_log`, `debug`) persistence with optimistic
  version checks and restart-safe deadline expiration, synchronized per-zone `query_log` state on `KindZone`, backup
  restore identity/group reset helpers (`ImportBackupSnapshot`, `ResetIdentityForNewGroup`), the daily startup-jittered
  local retention purge covering every period of `specs/004` without propagating deletions or following symlinks,
  structured `LogQuery` / `LogDebug` helpers with secret sanitization, and a reverse-paginated `query.log` reader
  covering active and rotated files.

## [0.0.4] - 2026-12-17

Multi-server synchronization, history and ACME DNS-01 (phase F3): independent servers now form a synchronized
multi-master group over TLS 1.3 with shared-secret proof, support RFC 2136 DNS UPDATE with TSIG alongside API tokens
for ACME DNS-01, and expose live cluster status, servers, and TSIG keys in the API and web interface. MCP, full CLI,
self-ACME HTTPS certificates, query logging, and backup/retention come in 0.0.5 (phase F4). The binaries are not signed.

### Added

- Multi-master synchronization engine (`internal/sync`) and storage primitives (`internal/store`, migration `0005`):
  TLS 1.3 (`MinVersion: tls.VersionTLS13`) with mutual HMAC-SHA-256 over TLS 1.3 `ExportKeyingMaterial` and peer role
  (`D-0011`, `D-0012`), 4-byte length-prefixed UTF-8 JSON framing (4 MiB limit), protocol version negotiation (current
  and previous minor), group identity verification and initial-copy adoption, automatic peer discovery and simultaneous
  connection tie-breaking, incremental batch exchange, bounded per-connection missing-private resends, full snapshot
  export/import, `server.Group` DNSSEC coordination, zero-downtime `group_secret` / `group_secret_previous` rotation,
  and slow-peer isolation.
- RFC 2136 / RFC 3007 DNS UPDATE and RFC 8945 TSIG authentication (`internal/dns`, `internal/server`) written in-project
  without external DNS libraries (`D-0024`), supporting TSIG on both `QUERY` and `UPDATE`, asynchronous update execution
  outside the TCP query workers, bounded replay protection, UDP rate-limit weighting for TSIG verification, and
  `acme_only` key scope enforcement.
- Phase F3 HTTP API routes (`openapi.yaml`, `internal/api`, `test/roles`): `GET`/`POST`/`DELETE /zones/{zone}/tsig-keys`,
  `GET`/`DELETE /servers`, live synchronization status via `SyncProvider` on `GET /status` and `GET /servers`, and
  DNSSEC `lost_private` recovery on `confirm-ds` / `confirm-ds-removed` (`35` active operations × `12` actors = `420`
  role-matrix checks).
- `make check-full` adds two phase F3 containerized end-to-end verification steps: `sync` (`test/sync`,
  `scripts/check-sync.sh`) proves 5-server propagation under 100 ms simulated one-way latency (99% <= 1 s), network
  partitions, random `SIGKILL` crashes/restarts and full `snapshot` recovery convergence (RRsets, DNSSEC, history),
  slow/stalled peer isolation, zero-downtime `SIGHUP` group-secret rotation on 3 servers (<= 5 s disconnect),
  bidirectional minor-version compatibility, and D-0012 channel security attacks (TLS < 1.3, pre-auth, wrong secret,
  cross-session HMAC replay, role reflection, active MITM against both wire and real `sync.Engine`, removed server, and
  > 4 MiB / malformed frames); `acme` (`test/acme`, `scripts/check-acme.sh`) runs a real Pebble ACME CA querying `ns2`
  while two independent ACME clients — Certbot via the HTTP API (`acme_only` token) and `lego` via RFC 2136 DNS UPDATE
  (`acme_only` TSIG key) — issue verified wildcard+apex certificates via `ns1`, alongside mandatory negative scope,
  replay, clock-skew, and tampered MAC tests.
- `udns-server serve` wires the multi-master TLS 1.3 synchronization engine (`internal/sync`), live DNS UPDATE + TSIG
  key lookup (`internal/server`, `internal/auth`), DNSSEC group coordination (`SignerOptions.Group`), live `/status` and
  `/servers` synchronization state, Prometheus `udns_sync_*` metrics at `/metrics`, persistent `first_copy_done` waiting
  state across restarts, and zero-downtime `sync.group_secret` / `sync.group_secret_previous` rotation on `SIGHUP`.
- The development cluster (`deploy/dev/docker-compose.yml`) and container checks (`make containers`) now run a real
  3-node synchronized group (`udns1` starts the group; `udns2` and `udns3` join by initial copy and propagate DNS edits).
- Added [Synchronization](docs/sync.md) and [ACME DNS-01 and DNS UPDATE](docs/acme.md) guides (covering API tokens,
  TSIG keys, `nsupdate`, Certbot, `acme.sh`, `lego`, and single-server targeting), and updated `docs/docker.md`,
  `docs/api.md`, `docs/cli.md`, `docs/configuration.md`, and `docs/metrics.md`.
- Web interface (phase F3): **Servers** (administrators) and **TSIG keys** (zone editors and administrators) are enabled
  in the menus and connected to the real API, leaving only F4 screens and controls (query logging, debug mode, audit and
  access logs) hidden until their routes arrive; the status banner links administrators to **Servers** and uses accurate
  zero/singular/plural phrasing for isolated peers and missing secrets; the stale `_acme-challenge` warning adapts its
  wording for viewers and plural counts; DNSSEC `confirm-ds` and `confirm-ds-removed` offer explicit `lost_private`
  recovery after a `secret_missing` refusal; and the real browser test (`web/scripts/browser/real.mjs`) covers both F2
  and F3 screens and error flows.

## [0.0.3] - 2026-12-16

Authoritative server (phase F2): a complete standalone authoritative DNS server with DNSSEC (ECDSA P-256, NSEC3/NSEC,
automatic signing, renewal and key rollover), HTTP/HTTPS API (OpenAPI 3.1), accounts, roles, tokens, embedded web
interface, and automatic third-party license notices. Multi-server synchronization and DNS UPDATE come in 0.0.4. The
binaries are not signed.

### Added

- `make check-full` adds two end-to-end containerized verification steps: `roles` (`test/roles`, `scripts/check-roles.sh`)
  runs the real server behind a real reverse proxy in a 1 CPU / 256 MB container to verify published-port HTTP login
  refusal, `%2F` and `%5C047` URLs behind proxy, every active route in `openapi.yaml` across all roles, tokens, and
  `X-UDNS-Account` (failing on any unmapped route), and 100 simultaneous logins under the automatic memory limit; `load`
  (`test/load`, `scripts/check-load.sh`) measures 10,000+ signed DNS queries/s with concurrent API reads, writes, and
  logins across 500 signed zones (50,000 records) in 1 CPU / 1 GB and 1 CPU / 256 MB containers and a single 49,000-set
  signed zone in 1 CPU / 256 MB, calibrated against an in-run machine reference to catch 2× response-time regressions
  without external-load false positives. Results are recorded in `docs/performance.md`.
- The web interface connects every F2 screen (zones, reverse zones, records, DNSSEC, history and restoration, accounts
  and tokens) to the real API: **Review** simulates record batches (`dry_run`) before saving with problems and warnings
  beside each change; restoration shows dry-run warnings; DNSSEC shows warnings, both `new` and `current` DS records
  during `replace_ds`, waiting-not-started states (`wait_until` / `available_at` null), and `not_enough_memory`; history
  handles server-origin entries with empty authors; sign-in warns and refuses to send credentials over insecure HTTP
  (`window.isSecureContext` false); F3 and F4 screens are hidden from the menus until their API exists; and the real
  browser test (`web/scripts/browser/real.mjs`) runs against the `udns-server` binary directly for every F2 screen and
  role.
- Third-party license notices are collected automatically for everything that enters the Linux amd64 and arm64 binaries
  (Go standard library, Go modules, embedded data files including the password list and NFC table, and npm packages
  bundled into the web interface), embedded in the binary (`udns-server licenses`) and shipped at `/LICENSES` in the
  Docker image; `make check` (`licenses` step) refuses unknown or Apache-2.0-incompatible licenses.
- The web interface is inside the binary and the image: `udns-server serve` delivers it at `/` of `http.listen` and
  `https.listen`, with the API at `/api`. Over HTTP the page opens and the sign-in is refused, except from the machine
  itself. The server sends no `Strict-Transport-Security`. `docs/web-interface.md` says how to open it.
- The web interface talks to the API of the server, in place of simulated data: signing in, the password, accounts,
  permissions, API tokens and the state of the server, with its warnings, work. A change made while another save is in
  progress is no longer lost. `npm run dev` shows every screen with simulated data.
- DNSSEC through the HTTP API: the state of a zone, with the DS for the registrar, what is missing and until when the server
  waits, and the steps to enable it, change the key, disable it and choose between NSEC3 and NSEC. The signatures only go
  away after somebody confirms that the DS was removed, and its wait. A change whose signatures do not fit in the memory of the
  server is refused with a code of its own, `not_enough_memory`, also in the edits of records. See `docs/dnssec.md`.
- Answers with DNSSEC: with the flag `DO`, every answer of a zone with keys has its signatures, and the proof of what does
  not exist, with NSEC3 or NSEC. The signatures are made when the server starts and at each edit, only for what changed. A
  zone that takes long is signed apart, while the edits and the queries go on, and one that has a DS record and is not
  signed yet answers `SERVFAIL`. The log and `/metrics` say when a zone is not signed as it should be, and when a
  signature is out of its time.
- The signatures are renewed by each server, 7 days before their end and a little at a time. The waits of enabling DNSSEC, changing
  the key and disabling it are counted in each server, whatever its clock says, and go on after a restart. A change of key ends by
  itself, and keys that are of no use are deleted after 30 days. The log warns of a clock that cannot be right. See
  `docs/dnssec.md`.
- Zones and records through the HTTP API: list, search, create and delete zones, read and change sets of records, one by one
  or up to 1000 in a batch that is written whole or not at all, read the history and restore from it. Batches and
  restorations have a dry run. An edit of something that changed after it was read is refused, with the current value.
- A zone whose signatures do not fit in the memory of the server is not signed, and what would need them is refused with the
  reason: enabling DNSSEC, a new key, the other kind of proof of what does not exist, or a large edit. Before, the system
  ended the process, again at each start, with all the other zones. `docs/dns.md` says how much each zone needs.
- `udns-server serve` answers the first routes of the HTTP API, on `http.listen` and, with `https.cert_file` and
  `https.key_file`, on `https.listen`: sign-in and session, the password of the account, status, accounts, permissions and
  tokens. Passwords, sessions and tokens are refused over HTTP, except from the machine itself and from the proxies of
  `http.trusted_proxies`. A new certificate, or a new list of proxies, needs no restart. `docs/api.md` has the limits.
- `udns-server admin reset-password <account>` gives an account a temporary password, with the server running or stopped.
- `/metrics` has the answers of the API, the connections of each HTTP service and the end of the certificate.
- The log and `GET /status` say when there is no active administrator.
- The DNS service counts the answers that it sends, by transport, type and response code, and how long they take.
  `/metrics` shows them; `docs/dns.md` says what the times include and what they cost.
- Contract of the HTTP API, `openapi.yaml`: every route, field, limit and error code, with examples and the least role
  of each route. `docs/api.md` explains it, and `make check` verifies it (step `contract`).
- `udns-server serve` opens the database and answers DNS queries from its zones on `dns.listen`, over UDP and TCP. It is
  ready once the zones are in memory and the ports are open, finishes the answers in progress when it
  stops, and does not start, with the reason, when the database or the port cannot be opened. `dns.rate_limit_network`
  sets the limit of all the answers to a network. `/metrics` has the connections and the answers held back, and
  `/readyz`, `/metrics` and the log say when a disk error has stopped the changes. A metrics endpoint that stops by itself
  no longer ends the server.
- `config check`, also with `--json`, and the `started` record say which set of defaults applies: the one of a host or
  the one of the Docker image.
- DNSSEC: keys of ECDSA P-256 with SHA-256, DS records, signatures good for 14 days, and proof of
  what a zone does not have with NSEC3 or NSEC. An edit makes only the signatures of what changed, a zone can be
  signed and renewed in parts, and two keys can sign at the same time while one takes the place of the other.
  `docs/dns.md` has the rules, the time and the memory.
- Accounts, passwords, web sessions, API tokens and permissions, not used by `serve` yet: an administrator for everything,
  and editors and viewers for each zone; passwords kept with Argon2id, checked one at a time so that no number of logins
  takes the memory or the processor away from DNS; limits of failed logins by account and by address; tokens limited by
  role, zones, ACME challenges and expiration. What changes in any server of the group counts at the next use.
  `docs/accounts.md` has the rules.
- Storage, not used by `serve` yet: records restored from the history, by set, by batch or the whole zone at an instant,
  in a new batch and after a preview that says what changes and what does not come back; a preview of any other edit;
  the DNSSEC state of each zone, which steps taken at the same time in two servers never leave without the key that the
  registrar points to; and a step that signs a zone before it takes the place of the one in the answers.
- The web interface saves what was asked for, and only that. Saving an account no longer brings back what another
  administrator had just changed in it, such as a role that was taken away. A change of records that is undone, discarded or
  typed back while it is being saved is no longer lost. Every change refused because somebody else came first shows the
  current value or offers to read it, without loading the page again.
- The web interface no longer locks when the session ends during a save: it asks for the password first, and then the
  changes are there to be saved. A change made right after a save starts from what was saved, and no longer brings the
  value before it back. Who loses the role in a zone stops being offered to change it, and still sees what was typed. When
  another account signs in in another tab, the page asks for its own password again before it sends anything else.

### Changed

- `make validate` now keeps a cache of zone data populated up to right before the old key is retired during a key roll
  and places a fresh validating `unbound` behind it, requires one signature per zone key on every signed set and chain
  record, checks that NSEC and NSEC3 TTLs match `min(SOA TTL, minimum)` (RFC 9077), and prints wrong lifecycle answers
  even when the cycle stops on an error.
- DNSSEC: once a DS record is shown, the server records that in its local database and treats the key as possibly published
  across restarts (answering `SERVFAIL` instead of unsigned when signatures are not ready, keeping the DS visible without
  restarting the wait, and requiring DS removal when disabling). Remembered TTLs now count only running time from when this
  server's answers actually changed, so apart signing, out-of-memory delays, system clock jumps, and late batches from peers
  cannot shorten waits. In signed zones, TTLs above 4 days are served and signed as 4 days with a warning while keeping the
  stored value. Spare keys keep signing for the greater of 24 hours and the last known DS TTL. `Signer.Change` allows
  confirming a new DS with `LostPrivate` when the old key lost its private part. `Status` reads served zone and DNSSEC
  state from a single snapshot, keeps `wait_until` stable between ticks, returns null instants when `wait_ds_ttl` has
  elapsed while waiting for the new key's signatures, and hides `roll-key` with a warning at 10 keys (cleaning unshown
  spares early on a standalone server). Local edits creating or modifying NS records at a wildcard are now refused, while
  already-stored or replicated ones remain active with a warning.
- Restoring a deleted zone with more than 1000 sets (or more than 1 MB) now works in parts via the `rrset` scope on
  the deletion batch, even after older history batches have expired while the sets remain in `dropped_rrset`, and the
  oversized-restoration error for a deletion batch suggests restoring `one set at a time`.
- Version-conflict checks in batch edits no longer read value blobs from SQLite before confirming there are no
  conflicts, and cap full `Conflict.Current.Value` loading to 1 MB per batch (keeping key and current version for any
  further conflicts).
- `make fuzz` now measures retained memory for both repeated and distinct inputs, with a limit of 48 bytes per
  additional execution. `make compare` allows two seconds of scheduling tolerance for the 10-second TCP idle timeout
  and exercises partial queries that arrive one byte at a time.
- `make crash` requires at least one interruption during a write or its commit. It checks CNAME conflicts after zone
  deletion, CNAME records at the zone apex, and replay of a previously restored batch.
- `image-test` retries a failed build with a content-specific context when Docker may have used files from another
  working tree, including failures before the test stage starts.
- A server with `sync.peers` that waits for the first copy of the data of its group says so everywhere, until the copy is
  complete: DNS queries get `SERVFAIL` in place of `REFUSED`, `/readyz` answers 503, `udns_ready` is 0, `healthcheck` fails and
  the API answers `not_ready`. This version does not synchronize yet, so that wait has no end. A server with data never
  waits, also when it reaches no other one, and neither does the server of a new group, whose API no longer answers `not_ready`
  while it has no accounts.
- When the folder or a file of the logs cannot be written, the message of `serve` names the key, `log.file.dir`, besides the
  path.
- An edit, and its dry run, make again only the names that they change and the ones that depend on them, and not the whole zone: in
  a zone of 50,000 sets, some 2 ms of the processor and not 27. The history of batches with records of several types is found in
  a third of the time.
- With one or two processors, the DNS answers no longer wait for the requests of the API, the edits and the renewal of the
  signatures: the server runs at least three things at the same time (`GOMAXPROCS`), and the transactions of the database leave two
  of them free, and part of the time too. `docs/performance.md` has the measures.
- Local verification: `image-test` compares the files that the tests saw with the ones of the working tree, since Docker
  could keep a file of another one, and can run more than once at the same time in one working tree.

### Fixed

- `GET /zones/{zone}/history` now caps each page at about 128 KB or 500 changes (and reads at most 64 KB chunks per
  database transaction, always returning at least one complete batch and returning `next_cursor` for the rest), preventing
  history reads over 1,000-set batches in large zones from monopolizing the database and pushing API read/write tail
  latencies past their targets.
- Docker: building the image from a Linux checkout created under `umask 077` (mode `0600` files and `0700` folders) no
  longer fails with `permission denied` in the unprivileged `test` stage; `deploy/dev/README.md` documents the per-file
  `chmod 0644 deploy/dev/config.yaml` needed for the read-only bind mount under `umask 077` without changing account or
  directory permissions.

### Security

- `scripts/check-folder.sh` now refuses a group-writable folder with a private group when `ls` does not report access
  control lists with `+` (such as BusyBox), refuses when `getent` fails instead of ignoring its exit code in a pipeline,
  and preserves trailing newlines in the folder name. `scripts/release.sh` ignores `..` and symbolic links in
  `interface.at` and skips an unreadable `interface.at` instead of blocking later runs.
- The web interface sends the expected account name in `X-UDNS-Account` on every session request, and the server refuses
  with 401 `wrong_account` without changing anything if the session belongs to another account (optional for other clients,
  ignored with tokens, never a credential). Changes in one browser tab can no longer be saved under another account that
  signed in while the tab was loading or whose sign-in response was lost after setting the cookie.
- The permission is checked again when a change is written. Before, a change that was waiting when the account was
  deactivated, or lost its role, its session or its token, still went in.
- A token, of any role, no longer creates, changes or deletes accounts and permissions, nor resets passwords: that takes a
  session. The contract says the same of TSIG keys. A token that leaked could leave an administrator behind.
- An administrator changes the own password only with the current one, and not in the page of the account. A session left
  open is still enough to create another administrator, which can reset any password: `docs/accounts.md` says so.
- One account takes at most 8 of the 32 places of the queue of logins. Before, anybody with an account could fill it from 7
  networks, and keep everybody else out.
- A request made at the same time as a change of the own password no longer ends the session that made the change.
- User names and passwords are the same whether the keyboard writes an accent as a part of the letter or apart from it.
  `admin.password` is counted in the same way, and a name with the capital `İ` is the same one however it is typed.
- A token needs a name that can be seen: the blank pattern of Braille is not one.
- Each start of the server warns in the log when `admin.username` and `admin.password` are still set and there already is an
  administrator.
- A token only for ACME challenges is no longer told the name and the type of another set of the zone, when a change of a
  challenge is refused because of it.
- `docs/api.md` warns of a proxy in the machine of the server that sends no forwarding header: its clients look like the
  machine itself, and their passwords are accepted over HTTP.

## [0.0.2] - 2026-12-14

### Added

- Storage engine, not used by `serve` yet: an SQLite database in the data folder, with each confirmed transaction on
  disk, numbered migrations with a copy made before them, secrets encrypted with a local master key, and a single
  process per data folder. After an input/output error while a change is being confirmed, its result is reported as
  unknown and writes are refused until the server restarts; reads go on.
- Storage of zones, sets of records, accounts, permissions, tokens, keys and servers, not used by `serve` yet: changes in
  batches written whole or not at all, a version for each item that a wrong clock does not break, refusal of an edit
  over an old version with the current values, history with the previous values and without any secret, zones as they
  were at any instant of it, and the same result in every server whatever the order in which batches arrive. What is done
  on a zone or an account that another server has deleted has no effect on a new one of the same name. A key or the hash
  of a password that is still on the way from another server is known to be missing, and no edit loses it. A batch more
  than 24 hours ahead of the clock waits. `docs/storage.md` has the rules.
- Zones in memory made from the database, not used by `serve` yet: each change is in the answers whole or not at all,
  right after it is on disk. An edit is refused only for the problems that it makes in the zone; the ones left by
  simultaneous edits of other servers are returned as warnings.
- Storage, not used by `serve` yet: a database whose header has an unknown version of the file format is refused at the
  start, and not at the first change; a change whose time is over stops waiting for another program that holds the
  database; and the refusal of a deletion that would bring back inactive records says so, and how to delete them too.
- Storage, not used by `serve` yet: a private part that no server has any more holds back no other change, and the store
  says how many items wait for one; the result of a batch says which zones and accounts it took away without its server
  knowing of them, and the history marks the sets lost in that way; the changes kept in reserve for each item have a
  limit. After a crash, a damaged `udns.db` whose damaged part is whole in `udns.db-wal` is recovered, and a refusal
  leaves both files as they were.
- Storage, not used by `serve` yet: the server refuses to start when it cannot write its database, instead of failing at
  the first change, and says when the disk is full at the start after a crash. The history no longer marks as lost the
  TSIG keys and permissions that the deletion of their zone knew of.
- Reading and writing of DNS messages, with name compression, EDNS(0), records of unknown types and truncation to a
  size limit. The server does not answer queries yet.
- Records in text and in binary, with checks that say which field is wrong and why: SOA, NS, A, AAAA, CNAME, MX, TXT,
  PTR, SRV, CAA, DS, TLSA, SSHFP, SVCB, HTTPS and the DNSSEC types that the server makes. `docs/dns.md` has the format
  of each one.
- `ech` (Encrypted ClientHello, RFC 9848) in SVCB and HTTPS records, in Base64. Parameters in an alias, with priority 0,
  are refused.
- Verification and signing of messages with TSIG (RFC 8945), with `hmac-sha256` and `hmac-sha512` and a tolerance of 300
  seconds between clocks. The answer to a truncated signature is truncated to the same length, as the clients of BIND
  9.20 require. No operation uses it yet.
- Web interface: prototype of every screen (sign-in, zones, records, reverse zones, DNSSEC, history, accounts, tokens,
  TSIG keys, servers and logs) with simulated data and a permanent notice that says so; it changes nothing in the server.
- Web interface: a page that the role does not open shows "Page not found"; every form asks before losing what was typed;
  the notices stay on the screen when the page scrolls, also on phones; a session that ended is no longer shown as a
  server that does not answer; a temporary password can be seen while it is typed.
- Web interface: the contact of a zone is typed and shown as an address, also when the SOA record is edited. A dot before
  the `@` is escaped in the record, as RFC 1035 asks: `first.last@example.net` is `first\.last.example.net.`. An address
  that does not fit in a DNS name is refused, with the reason, and so is a name server with an `@`. The name that goes
  into the record appears while the contact is typed, also when a zone is created, and a contact that nobody touches
  stays as it was when another field of the record changes.
- Web interface: characters that cannot be seen, or that turn a text around, appear with their codes in every name,
  record and message, so that a name cannot pass for another; copying still gives the exact text. Going back in the
  browser asks before losing what was typed. All the notices at the top fit on a small phone. An answer that is not from
  the API, such as a page of a proxy, is explained. The focus returns to the button after a token or a key is shown.
- Web interface: an incomplete or malformed answer of the API is explained in the page, without losing the menu or what
  was typed, and so is a page that cannot be shown. An error always has a text, a very long one is cut, and a refusal
  for too many attempts says when to try again. On very short screens, as with the page enlarged to 400%, the notices
  and the pending changes scroll with the page. A sign-in never leads to the pages that end the session or ask for it
  again, and more characters that cannot be seen appear with their codes.
- Web interface: the notices and the pending changes stay on the screen only when they leave enough of it to the page,
  whatever its width and height, and never cover what the keyboard reaches. When they scroll with the page, the bar of
  pending changes and the review say that the server is isolated or late. A message in the corner no longer covers "Save
  changes". A change that the server accepted with an answer that cannot be read is no longer shown as not made, and a
  token or a key whose secret was lost in that way says so.
- Web interface: a change without an answer (the connection fell, a proxy answered 502 or 504, or the answer cannot be
  read) is said to be possibly made, and never made or not made. What was typed stays, and another attempt does not save
  over what is there: changes already saved leave the pending ones, and each reverse zone has its own result. The review
  of the changes always says that the server is isolated or late, also when it covers the notices, and a new notice is
  brought to the screen when another one is open.
- Web interface: the review of the changes keeps the state of the server on the screen while it scrolls, and a screen
  reader says when it changes. Only an error with a code of the contract says that nothing was saved, and a redirection
  of a proxy is never followed. The form of a token or of a key whose answer was lost says whether it is on the list. A
  filter no longer loses letters typed while a long list is drawn, and a change that was never sent is no longer said
  to be already saved.
- Protection against DNS messages made to take long to read: a limit of work proportional to the length of the message,
  which no message that follows the RFCs reaches, however its names are compressed, and a check of the header that
  refuses early the queries that no client sends. `docs/dns.md` has the rules.
- Answers from zones in memory, not used by `serve` yet: wildcards, delegations with their addresses, aliases, negative
  answers and truncation, without DNSSEC; and the checks of a zone as a whole, which tell what refuses an edit from what
  is only a warning. `docs/dns.md` has both lists.
- Listening for DNS queries over UDP and TCP, on IPv4 and IPv6, not used by `serve` yet: answers leave from the address
  that was asked, connections take several queries at a time, and there are limits for equal answers to the same
  network, for connections (1000, and 50 for each source), for their time without use (10 seconds) and for their memory.
  `docs/dns.md` has all of them.
- Limit of 200 answers over UDP in a second to the same network, whatever the names, besides the one of equal answers. A
  TCP connection counts in its limits until the client has received its answers, and without file descriptors left the
  one that has been longest without use gives its place. `0.0.0.0` and `[::]` listen over their own IP version only, and
  queries to the broadcast address of a subnet are ignored.

### Changed

- Local verification: what `make check` and the `pre-push` hook build is kept in `.cache/check-cache/` of the main
  working tree and in the Docker volume `udns-server-check-cache-<uid>`, each with a limit of 4 GiB, instead of growing
  in `HOME` and `TMPDIR` with every commit. The volume `udns-server-check-gocache-<uid>` of earlier versions is no
  longer used and can be removed. The output of the hook also hides bytes outside valid UTF-8 and every invisible
  character.
- `make dist` compiles everything in folders of its own, empty at the start and removed at the end, and takes the Go
  modules only from files that match `go.sum`: nothing old or changed in a cache reaches the binaries of a version.
- Answers from zones in memory: a delegation whose addresses do not fit even over TCP is answered with its servers and
  the addresses that fit, with `TC`, and no longer without records; the `SERVFAIL` after a defect has the question and the
  OPT record; and names with thousands of types, chains of aliases and long names take much less time.
- `make check-full` gives the signed zones of the server to `dnssec-verify`, `kzonecheck`, `ldns-verify-zone`, `delv` and
  `unbound`, with and without defects, and follows with five resolvers a zone that gets DNSSEC, changes its key and ends
  it, while the server is killed at each step (step `validate`).
- `make check-full` compares the answers of the server with the ones of BIND, Knot and NSD, and runs every fuzz target for
  15 minutes in all. `docs/development.md` has each difference that is accepted, with its reason.
- `make check-full` kills a process that writes to the database with `SIGKILL`, at least 600 times at random moments, and
  checks after each one that every batch is whole or absent, and that no confirmed one was lost.
- The same test also sends batches again, out of order and without their private parts, and edits that have to be refused,
  and compares what the database keeps for later batches: changes in reserve, deletions and the sets of deleted zones.
- A large delegation over TCP has every set of addresses that fits, also after one that does not. On Linux, a connection
  whose client never closes its side is forgotten 10 seconds after the server closed it, instead of 60.
- `make check-full` notices a server that has to be asked again, closes a connection too soon or too late, or sends an
  answer of a byte more or less than each limit, over IPv4 and IPv6; and a fuzz target whose processes take more than
  1 GiB of memory.
- It also notices a server that answers twice or takes long to answer, `DO` missing over TCP, and a fuzz target that keeps
  a little memory at each execution; and it compares, after each interrupted write, the source, the time and the previous
  values in the history, permissions, TSIG keys, servers of the group, sets without effect and a full reserve. Long
  fuzzing refuses to run with a Go cache that is not the one of the verification, instead of removing files there.
- `make image` compiles the binaries as `make dist` does, outside the build cache of Docker, and prints the SHA-256 of
  each one, read back from the image. No variable of the environment changes the binaries of `make dist` and `make image`
  any more: only the ones that `make check` keeps reach them. The folder that a killed run left in `.cache/` is removed
  by the next one.
- The Docker image has the same binary as the release, with the sums of `SHA256SUMS`, for amd64 and arm64
  (`docs/docker.md` says how to check it). Its defaults come from the file `/.udns-server-image`, which only the image
  has, and no longer from `-X main.profile=container`, which does nothing now: an image of your own that copies only the
  binary has the defaults of a host. With another content in that file, every command fails with a message that names it.
- `make dist` and `make image` never run a Go toolchain already extracted in the module cache, which nothing checks, and
  take nothing from an npm workspace in a folder above the repository. `make image` runs the tests of the image every
  time, gives the image its name only after it reads the binaries back, and leaves no image when it fails. Both work in
  a folder with spaces in its name.
- Local verification: the tests inside the image build have the limit of 30 minutes of `make check`; a package whose
  tests take more than 5 minutes is named in a warning; and a test that skips fails `store-norace` too.
- `make image` of a version stops when `dist/` has no `SHA256SUMS`, or when it lacks the sum of a binary, and reads both
  forms of that file. `make crash` leaves nothing in the build cache of Docker.
- `make dist` and `make image` calculate the name of every Git object of the commit and of its history again, and stop when
  one has another content or is missing, as in a shallow clone. They run no program named in the configuration of Git,
  nor any `node` or module from a `node_modules` in a folder above the repository.
- `make check` passes when `TMPDIR` has two slashes together, or when a script adds one to a `TMPDIR` that ends in one, as
  on macOS.
- `make dist` and `make image` build the web interface only in a folder where no other user can put a `node_modules`, also
  during the build, nor in one above it: with a shared `TMPDIR` such as `/tmp`, and nowhere else to build, they stop and ask
  for another one. They also refuse a `core.worktree` that names another repository and an output folder that Git does not
  ignore, however it is written, tell a partial clone and a history that `git fsck` refuses from a missing object, and
  leave nothing after `Ctrl+\`.

## [0.0.1] - 2026-12-13

Foundation (phase F0): the server starts, reads its configuration, writes logs and stops. It does not answer DNS
queries yet. The binaries are not signed.

### Added

- Initial specifications, decisions and plan.
- `udns-server version` command, showing version, commit and platform as text or JSON (`--json`).
- Web interface skeleton, embedded in the binary: navigation, light and dark themes, overview and "page not found".
- Configuration from a YAML file and `UDNS_*` variables, with secrets from files and validation that says where
  and why; commented example in `deploy/examples/config.yaml`.
- Local verification with `make check` (format, lint, tests with coverage minimums, vulnerability and secret scans,
  Linux builds) and a `pre-push` hook that runs it.
- JSON logs through in-memory queues that never block, to files with rotation by size and age, local syslog,
  remote syslog (RFC 5424 over UDP, TCP or TLS) and standard output.
- `udns-server serve`, which starts the server in the foreground, stops within 10 seconds on `SIGTERM` or `SIGINT`
  and reloads the log level on `SIGHUP`; `config check`, `group secret` and `healthcheck` commands; `/healthz`,
  `/readyz` and Prometheus `/metrics` with process and log queue metrics.
- Docker image for Linux amd64 and arm64 (`scratch` base, user 10001, health check by `udns-server healthcheck`),
  built after `go vet` and the Go tests pass, and a development group of three servers with `docker compose up`.
- `make check-full` builds the image and starts the development group under a Compose project of its own, and proves
  by running them the container limits of specs/003 and the F0 exit criterion; `make dev-up` and `make dev-down`
  start and stop the development group; `make dist` and `make image` build the artifacts of a version.

### Changed

- Local verification: Go tests and coverage also on Linux in Docker (now required), lint and compilation of every
  package for Linux amd64 and arm64, `go mod tidy` and first-load budget checks, a narrower secrets allowlist, a
  `pre-push` hook that checks exactly the pushed commits, and `make check-full` with imported vulnerable packages and
  the browser test.
- Local verification: `make check` refuses `-i`, `-n`, `-t`, `-q` and `-e` and prints its success line only when every
  step passed, the hook ignores `MAKEFLAGS` of the shell, an inline allow comment of gitleaks no longer silences a
  finding, and two new steps fail a Go file that no checked platform builds and a test that fails in the test stage
  of the image; `test/check/selftest.sh` runs chosen cases (`--list`).
- Local verification: `make check` fails a file that Git ignores in the source folders and a Go test that skips
  without an entry in `scripts/test-skips.txt`, and the Linux tests get a full tmpfs for the disk-full test;
  `make check-full` checks the container limits and the health check against the values of specs/003, the test stage
  under the binary and the exact files of the build context; `make dist` and `make image` build only a commit of
  `origin/main` (`RELEASE_REHEARSAL=1` for a rehearsal) and warn without its tag.
- Docker: loading the build context takes about a second instead of 10 to 20 seconds with `web/node_modules`:
  `.dockerignore` leaves out the folders of dependencies, caches and Git before its other patterns. The context has
  the same files as before.
- Local verification: `make check` also refuses `-o`, `--eval`, any variable on the command line or in `MAKEFLAGS`
  (outside `make dist`, `make image` and the development group), a forged `MAKECMDGOALS` and `TOOLS_DIR`; its steps
  and the `pre-push` hook run with only a listed set of environment variables (no `GOFLAGS`, `NODE_OPTIONS`,
  `npm_config_*` or `GIT_*`), and the hook takes the tools from `.tools/` of the working tree; `-O` of GNU make 4 is
  accepted.
- Local verification: `make check` fails a package whose tests never run (a `TestMain` without `m.Run`) and any tool
  folder or output file left in the source folders (only `.DS_Store` passes); the test stage of the image, the
  timing of the health check and the speed block of `.dockerignore` are checked against values written in the
  tests; a release rehearsal (`RELEASE_REHEARSAL=1`) is marked `<version>-rehearsal` and written to
  `dist/rehearsal/`.
- Local verification: `make check` checks the whole `Dockerfile` against its instructions written in the tests, and
  refuses what Docker and the tests could read differently (parser directives, `SHELL`, `ONBUILD`, heredocs, a
  continuation followed by a blank line or a comment or in the middle of a word, quotes and backslashes in the paths
  of `COPY` and `ADD`, tabs and control characters); `make check-full` requires every Go test file in the build
  context and an `ok` from every package with tests in the test stage of the image, and takes the lines of the speed
  block of `.dockerignore` in any order.
- Local verification: `make check` and `make check-full` run their steps while `make` reads the `Makefile`, so no
  option that skips recipes can end them with success; variables of the guard of the `Makefile` are refused too, and
  `-o` is found in the whole command line; the `pre-push` hook starts again with a clean environment, ignores
  `GIT_WORK_TREE`, `GIT_CONFIG_*`, `SHELLOPTS` and exported shell functions, compares the clean copy with the commit,
  and runs the `Makefile` and scripts of the commit, never those of the working tree.
- Local verification: `make check` checks every pattern of `.dockerignore` against the ones written in the tests, so
  that no pattern leaves Go test files out of the test stage of the image unseen, and refuses any other
  `*.dockerignore` in the root of the repository, which Docker would read instead; a comment such as
  `# VERSION=dev is the default` is refused only at the top of the `Dockerfile`, where Docker reads directives.
- Local verification: an exception added to `.dockerignore` and to `wantDockerignore`, anywhere in the file, passes
  `make check` with no other change; a parser directive of the `Dockerfile` with a space outside ASCII after the `#`,
  which Docker reads, is refused.
- Local verification: `make check` fails, naming what is missing, when `.dockerignore` and the tests no longer keep a
  family of secrets, keys, certificates, databases, backups or logs, `.git` or `tmp/` out of the build context.
- Local verification: `make hooks` stores the absolute path of `.githooks/` of the main working tree, for all its
  worktrees, so a push with `GIT_DIR` or `--git-dir` from another folder no longer skips the `pre-push` hook (run
  `make hooks` again in existing clones); the hook checks every commit that the remote does not have, oldest first,
  not only the last one; a `go.work` that Git ignores no longer reaches the check; a failing case of
  `test/check/selftest.sh` keeps its whole output in a file.
- Local verification: `make check` runs from start to end on a Linux machine too, and a Go file that only macOS builds
  (`*_darwin.go`, `//go:build !linux`) is refused on macOS too.
- Local verification: the `pre-push` hook blocks a push whose source (`HEAD`, a branch, an expression) changed during
  the check, since over HTTP Git would send the new commit unchecked (push by hash: `git push origin <hash>:main`);
  it reads a source with spaces correctly, asks the remote for its `main` instead of trusting `<remote>/main`, shows
  no control character of a commit or ref, and no longer suggests to rewrite a published commit; `make hooks` works in
  a folder with spaces in its name.

### Fixed

- Configuration: errors never repeat URL credentials, named pipes and devices are refused without blocking, empty
  variables count as not set, files readable by the group warn, and error output is limited in size.
- Configuration: an empty `UDNS_*_LISTEN` variable turns that service off, as an empty address in the file does;
  other empty variables still count as not set.
- Configuration: a value that spans more than one line of the file is refused in every key, so that a quote left
  open can no longer swallow the administrator password into a valid path; values of keys that are not secret
  cannot hold control characters, and invalid names of unknown `UDNS_*` variables are no longer shown. YAML syntax
  errors name a tab in the indentation and point to the quote left open, and problems follow the order of the file.
- Configuration: turning off the DNS, HTTP, HTTPS and synchronization addresses together is an error; an empty
  `dns.listen`, an empty `sync.listen` with `sync.peers`, and an empty `https.listen` with certificate files warn.
- Web interface: the page is sent with `Cache-Control: no-store`, since it carries a new nonce in each response, and
  the nonce goes in at an exact marker in the page.
- Configuration: YAML errors never repeat text of the file, such as an unquoted secret read as a tag or an alias;
  `https.acme.directory` and `backup.s3.endpoint` refuse a query or fragment; URL errors show at most the scheme and
  host; an explicit `!!null` tag with a value is refused.
- Logs: records lost by a failed write count as failed, without cut lines on a full disk; file limits hold when
  rotation fails; long records are cut with a `truncated` mark, also to fit UDP syslog; queues are limited in memory;
  shutdown accounts for every record; security records are never turned off; more secret names are redacted and
  field names are unique.
- `serve`: the shutdown ends on time even with the standard output and the standard error stuck in the same pipe;
  `SIGPIPE` is ignored, so a log reader that goes away no longer ends the server; `SIGHUP` reports a changed secret,
  by name, among the keys that need a restart; metric label values with invalid UTF-8 no longer break `/metrics`.
- Docker: the service user can read `/etc` again, so the CA certificates, `/etc/resolv.conf` and `/etc/hosts` work
  and names of other servers resolve; the containers have no writable `/dev/shm` (`--ipc none`); files that Git
  ignores stay out of the build context; the Compose-only variables of `.env` are now `DEV_*`, so
  `udns-server config check` accepts the `.env` file.
- Configuration: errors and warnings never repeat a value from the file or a variable, of any key, nor the name of
  an unknown key, nor the path of a `_file` form; they name the key or section, the line and column or the variable,
  the list item and the reason, so a secret swallowed by a quote left open is never shown.
- Logs: the server does not start when a log file or the log folder cannot be written, and says which and why; a
  shutdown that runs out of time counts every record left behind as dropped; each log queue holds its full capacity
  of records of up to 1 KiB (general 64 MiB, security 4 MiB, per destination 8 and 4 MiB).
- `serve`: a failed start waits up to 5 seconds for a slow standard error, so its message is no longer lost, and an
  incorrect option no longer leaves the process stuck on a standard error that nobody reads; `SIGHUP` no longer
  lists every key, secrets included, as needing a restart when only their lines moved in the file; `healthcheck`
  errors name `metrics.listen` without its value.
- Docker: `/dev/mqueue` is no longer writable in the containers (read-only tmpfs and `--ulimit msgqueue=0`); keys,
  certificates, credentials files (`.netrc`, `credentials.json`, `htpasswd`, SSH keys, `*.token` and others) and
  `.grill/` stay out of Git and of the build context, in any folder.
- Logs: a record counts the memory it really holds, so a burst of large records no longer makes the queues drop
  security records early; a record keeps at most 64 fields; field names are redacted word by word (`auth`, `jwt`,
  `token_value` are hidden, `dnskey`, `key_id`, `has_password` are not); query and debug records never delete service
  log files; a log file older than `log.file.max_age` that cannot be rotated is emptied; a line cut on the standard
  output is ended at shutdown.
- `serve`: the report of lost log records at the end lists, without adding them up, the records that never got into
  each queue and, per destination, those dropped and those failed, and it appears whenever a record was lost;
  `SIGHUP` no longer ends the process during a failed start; a failed start with both outputs stuck ends in about
  5.7 seconds instead of 11. A configuration path with a control character, in `--config` or `UDNS_CONFIG`, is
  refused without being shown. With an invalid build profile, every command ends with code 1 even when nobody reads
  the standard error. The restart warning of `SIGHUP` lists the keys that changed in the log field `settings`
  (was `keys`).
- Configuration: a value written on the line below its key, even after a comment, and a list item below its `-` are
  refused, so that the line below can no longer become the value; a long list on one line is checked in linear time
  again (a 1 MiB file loads in well under a second); a UTF-32 file is named as such.
- Docker: the containers can no longer create System V shared memory, message queues or semaphores (IPC limits of 0
  in `sysctls` and `--sysctl`); names of keys, certificates, credentials, `.env` files, databases and backups are
  kept out of Git and of the build context in any case (`ID_RSA`, `X.KEY`), with more names (`*.ppk`, `*.pk8`,
  `*.pkcs12`, `*.jceks`, `*.ovpn`, `kubeconfig`, `.dockercfg`, `secrets.yaml`, `credentials.yaml`, copies such as
  `id_rsa.old` and `x.key.bak`); Git also ignores `.env` in subfolders and `*.sqlite` files, as the build already did.
- Logs: a log file is never opened through a symbolic link: a link in place of a log file stops the start, without
  changing the link or its target, while the log folder may still be a link; a rotated link is deleted, never its
  target; the empty `.write-check-*` files left by a server killed at start are deleted at the next start; fields
  named `keys` or `api_keys` are redacted.
- Docker: the image builds again; its tests also read `deploy/dev/config.yaml`, now the second file of `deploy/` let
  into the build context, and only into the build stages.
- Configuration: a file that starts with two byte order marks is refused, so that YAML no longer drops the first
  character of each line and turns commented lines, a password among them, into keys; any U+FEFF but a single one
  at the start is refused, with its line and column, in the configuration file and in secret files, whose single
  leading mark is now dropped. `config check` aligns its table on values of up to 80 characters and writes through a
  buffer, so a long list no longer pads every line (a 64 KB file gave 2.3 MB of text, now 51 KB).
- Logs: a record is charged the memory the allocator really hands out for it, so a full queue never holds more than
  its limit; each queue holds its full capacity of typical records (a line of up to 450 bytes with up to 10 fields),
  and larger records are dropped and counted when the memory fills; more secret names are redacted (`privkey`,
  `tsigkey`, `APIkey`, `key1`, `pem`, `pw`, `recovery_code`), and names that only describe a secret are shown
  (`key_file`, `key_algorithm`, `auth_method`, `token_expires`, `private_ip`); a line cut by the last write on the
  standard output is ended.
- Docker and Git: more copies of secrets and data stay out of Git and of the build context, in any case: database
  copies (`udns.db.1`, `udns.db-20261212`, `x.sqlite.old`, `x.db.gz`), certificate and key store copies
  (`x.crt.old`, `x.jks.old`, `x.kdbx.old`), DNSSEC private keys of BIND (`*.private`), editor copies (`*~`, `*.swp`),
  `.envrc`, `.env-*`, `*.env` and `*backup*` archives. In `cmd/`, `internal/` and `web/src/`, code files named like
  a key (`id_rsa.go`, `x.pem.ts`) and the code files of folders named `secrets` or `logs` (`web/src/pages/logs/`) are
  no longer ignored and reach the build. `make dev-up` and `make dev-down` are the documented way to run the
  development group.
- Signals and configuration: `SIGTERM` or `SIGINT` during the start of `serve` now ends every wait of the start, such
  as the lookup of a host name in `metrics.listen` on a DNS server that does not answer (19 s after the signal
  before, now at once), and the server ends with exit code 0; a shutdown request has a channel of its own and is no
  longer lost behind a burst of `SIGHUP`, which now merge into one reload; the text on `SIGHUP` now says that it ends
  the process in the first milliseconds, before `serve` subscribes to it. A value of a key that is not secret, and
  the path of the configuration file, no longer accept invisible characters (U+FEFF, U+200B to U+200D, U+2060,
  U+00AD, U+180E), also from a variable or an escape; a character that YAML does not allow is placed on the right
  line with any line break; the tag `!` and a `%YAML` directive other than `1.1` get messages of their own.
- Logs: the start deletes only empty `.write-check-` files left by an interrupted folder check, so a file with that
  prefix and content stays; a symbolic link put in place of a log file while it is open is rotated as a link, counted
  with its own size and deleted at the next cleanup, never its target; the log package builds only where
  `O_NOFOLLOW` exists, instead of following links elsewhere.
- Docker: the image builds again; the tests of the logs read `docs/logging.md`, now the only file of `docs/` let
  into the build context, and only into the build stages.
- Docker and Git: rotated and compressed copies of logs, profiles, tokens, dumps and SQL files (`service.log.1`,
  `service.log.gz`, `cpu.prof.1`, `x.token.old`, `x.dump.1`, `x.sql.zst`), `*backup*` archives in any format
  (`backup.tar`, `backup.tar.xz`, `backup.7z`), `.env_*`, `env.local`, `secrets.json`, `*.pkcs8` and the Emacs copies
  `#x#` and `.#x` stay out of Git and of the build context, in any case; the code files of a folder named like a
  secret (`internal/dd.key/`) now stay out of the build too, as Git already ignored them; and a folder left out only
  by the global ignore file or `.git/info/exclude` no longer comes back in `cmd/`, `internal/` and `web/src/`, except
  inside folders named `secrets` or `logs`.
- Docker and Git: logs rotated with a date (`service.log-20261212`), copies of heap snapshots (`x.heapsnapshot.1`),
  `*.sql` compressed with zip, 7z or lz4, copies of databases with an underscore (`udns.db_old`), encrypted files
  (`*.enc`, `*.age`, `*.gpg`, such as `backup.enc`) and `*backup*.asc` stay out of Git and of the build context, in
  any case; Git now ignores `.vscode/` and the local files of `.claude/` in every folder, as the build already did.
- Signals and configuration: a real failure of the start of `serve`, such as a metrics address in use, now ends
  with exit code 1, its message and its record even when `SIGTERM` or `SIGINT` came first (exit code 0 and nothing
  written before), and its message is written to a standard error that takes it; `serve -h` with a stuck standard
  output now ends on `SIGTERM` or `SIGINT`; a second signal no longer ends the process by the signal. A value that is
  not secret, the path of the configuration file and the path of a secret file now refuse every code point
  ignorable by default (format characters, variation selectors, Hangul fillers, tags); the tag `!` is refused on
  every node; a `%YAML` directive after the start of the document gets a message of its own.
- Logs: a record copies its message, field names and texts into memory of its own, so a name taken from a larger
  buffer, such as a DNS packet, no longer keeps the whole buffer in the queue; each queue holds its full capacity
  of typical queries (names of up to 100 characters) and logins; the zone of an IP address is escaped; a rotated
  file that cannot be deleted no longer keeps the others past `log.file.max_age`; more secret names are redacted
  (`passhash`, `keypair`, `token_set`, `is_token`, `proof`, `pASSWORD`, `pass` and `word` split by an invisible
  character), and facts about keys, tokens and sessions are shown (`key_path`, `key_hash`, `public_key`,
  `config_key`, `token_role`, `session_timeout`, `password_policy`).
- Logs: a long value of a field whose name is a secret, such as an `Authorization` header, no longer pushes the
  fields after it out of the line without the `truncated` mark, and is no longer copied once the name is known; the
  names shown although they have a secret word are whole names only (`key_path` and `public_key`, but not
  `master_key_path`, `api_key_hash`, `token_start`, `password_error` or `UDNS_KEY_PATH`), and `proofs` and glued
  names with two readings, such as `tokensid`, are redacted.
- Logs: the value of a field whose name is a secret is no longer copied in a record of more than 64 KiB of text even
  the first time, nor when the name is long, so such a record keeps at most 64 KiB; a record is never charged more
  than the memory limit of its queue; a record that cannot fit is dropped before its names are read.
- `serve`: a `SIGHUP` sent right after `SIGTERM` or `SIGINT` no longer reloads the configuration before the
  shutdown, and a reading that the shutdown request overtakes is dropped; `config check`: a `%YAML` directive without
  the `---` line after it, or just after `---`, gets a message of its own.
- `serve`: a `SIGHUP` that raises the log level from `debug` or `info` to `warn` or `error` logs `configuration
  reloaded` again: the record, always `info`, is written before the new level applies, or after it when only the new
  level lets `info` through; with both levels at `warn` or `error`, a reload applied leaves no record.
