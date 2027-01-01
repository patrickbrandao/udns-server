# MCP server

`udns-server` exposes an HTTP Model Context Protocol (MCP) endpoint at `/mcp` so AI agents can inspect and manage DNS
zones using the same rules, optimistic concurrency checks, and permissions as the HTTP API ([API](api.md)).

## Transport and protocol

- **Endpoint:** `POST /mcp` (Streamable HTTP over JSON-RPC 2.0)
- **Protocol version:** `2025-03-26` (also negotiates `2024-11-05` during `initialize`)
- **Supported JSON-RPC methods:** `initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`
- **Content type:** `application/json` (UTF-8, uncompressed, up to 1 MiB; in-flight body memory budget of 16 MiB global / 4 MiB per account charged incrementally as bytes arrive)
- **Rate limit:** 20 requests per second and 20 concurrent requests per token (or per client address / IPv6 `/56` when unauthenticated)
- **Non-POST methods:** refused with HTTP `405 Method Not Allowed` (`Allow: POST`)

Every write committed through `/mcp` is recorded in the zone history with origin `mcp`. All `/mcp` requests (including
refused authentication attempts) are recorded in the local `access_log`, and zone creation or deletion is recorded in
`audit_log` with origin `mcp`.

## Authentication and transport security

The MCP endpoint accepts **only API tokens** via `Authorization: Bearer <token>`:

- Web session cookies (`__Host-udns-session`) and HTTP `Basic` / password credentials are always refused (`403 credential_not_accepted`).
- Requests over unencrypted HTTP are refused (`403 insecure_connection`) before inspecting credentials, except from loopback without proxy forwarding headers or through a trusted proxy listed in `http.trusted_proxies` that reports `X-Forwarded-Proto: https`.
- Permissions are checked when the request arrives and re-checked inside the storage write transaction right before committing.
- If the server is still waiting for its first group synchronization copy, authenticated calls return HTTP `503` with `not_ready`. If database writes are stopped after a disk commit error, write tools return HTTP `200 OK` with an MCP tool error result (`isError: true`, `code: "writes_stopped"`), while read tools and `dry_run` continue working.

## Tool catalog and dynamic visibility

`tools/list` returns **only** the tools the authenticated token is allowed to invoke:

| Tool | Function | Minimum role | Notes |
|---|---|---|---|
| `list_zones` | List accessible zones with search, `fields` (`full` default or `compact`), cursor or numbered pagination (`page`, `per_page`, `limit` integer or `"all"`), `total_count`, `total_pages`, `truncated`, `tenant_id`, `default_view_role`, `accessible_views`, `capabilities`, `generate_rule_count`, `generate_warnings`, and options (`disabled`, `alias_of`, `template`, `auto_ptr`, `record_groups`, `group_warnings`) | `viewer` | Available to `acme_only` and granular `rules` tokens; `page` and `cursor` are mutually exclusive; `"all"` mode respects `api.max_all_items` (default 10,000) with `truncated: true` when exceeded; when `default_view_role` is `null`, `rrset_count` sums only `accessible_views` and hides default-view data |
| `get_zone` | Read zone metadata, `tenant_id`, `default_view_role`, `accessible_views`, `capabilities`, `generate_rule_count`, `generate_warnings`, options (`record_groups`, `group_warnings`), serial, `version`, and `content_version` | `viewer` | Available to `acme_only` and granular `rules` tokens |
| `list_views` | List named views of a zone accessible to the token (`name`, `priority`, `networks`, `countries`, `private`, visible `record_groups`, `generate_rule_count`, `generate_warnings`, and effective `role`) | `viewer` | Lists only views with role `>= viewer` (zero oracle); available to granular `rules` tokens with explicit `views`, unavailable to `acme_only` |
| `list_records` | List RRsets with `name`, `type`, `search`, `active`, `view`, `include_inherited`, cursor or numbered pagination (`page`, `per_page`, `limit` integer or `"all"`), `total_count`, `total_pages`, `truncated`, and metadata (`disabled`, `comment`, `expires_at`, `auto_hints`, `weights`, `override_groups`) | `viewer` | Enforces per-view roles (`view_access_denied` on `@default` when denied, `not_found` on hidden named views); `page` and `cursor` are mutually exclusive; `"all"` mode respects `api.max_all_items` without the 1 MiB page cutoff; `include_inherited: true` never leaks default-view records when `@default` is denied and hides unauthorized groups; `acme_only` and rules-only tokens operate only on the default view |
| `apply_changes` | Atomic batch of `put` / `delete` changes in `changes[]` (supporting `view`, `disabled`, `comment`, `expires_at`, `auto_hints`, `sync_ptr`, `weights`, `override_groups`, and per-item `version` or `null` to create) with optional `dry_run` | `editor` | Enforces per-view roles (`view_access_denied`/`not_found`), account/token `record_rules`, and tenant `max_rrsets` (`quota_exceeded`); `acme_only` tokens may only edit `_acme-challenge` TXT sets; `sync_ptr` skips reverse zones outside scope or with `@default` denied |
| `import_zone` | Import records into a primary zone (or optional `view`) from BIND or cloud JSON (`auto`, `bind`, `route53`, `cloudflare`, `gcp`, `azure`, `technitium`), preserving `disabled` and `comment` metadata, with optional `generate_mode` (`dynamic` default or `expand`), `overwrite`, and `dry_run` | `editor` (+ `manage_generate` for dynamic `$GENERATE`) | Enforces per-view `editor` role and tenant `max_rrsets`; importing `$GENERATE` directives with `generate_mode: "dynamic"` also requires `manage_generate`; secondary zones are read-only |
| `export_zone` | Export active (and disabled) records plus active `$GENERATE` directives of a primary/secondary zone (or optional `view`) as an RFC 1035 BIND zone file | `viewer` | Enforces per-view `viewer` role and account `record_rules` |
| `get_history` | Read zone change history with optional `view` filter (excludes TSIG keys, permissions, and hidden views) | `viewer` | Filters out changes in hidden views (and hides zone/DNSSEC changes when `@default` is denied) |
| `restore` | Restore an `rrset`, `batch`, or `instant` from history for the default zone or an optional `view`, with `version` or `dry_run` | `editor` | Enforces per-view `editor` role and tenant `max_rrsets` |
| `create_zone` | Create a new zone with initial SOA and NS records (optional `tenant_id`) | Global `administrator` or `tenant_admin` | For `tenant_admin`, requires `tenant_id` of their tenant and enforces `allowed_zone_suffixes` (`zone_suffix_forbidden`) and `max_zones`/`max_rrsets` (`quota_exceeded`) |
| `delete_zone` | Permanently delete a zone | Global `administrator` or `tenant_admin` | Annotated `destructiveHint: true`; requires `version` and `confirm_zone` matching the exact zone name; `tenant_admin` can only delete zones of their own tenant (`not_found` elsewhere) |
| `get_dnssec` | Read DNSSEC state, public keys, DS records, and warnings | `viewer` | Not available to `acme_only` or granular `rules` tokens; private keys are never returned |
| `get_servers` | List group servers and live synchronization status | Global `administrator` | Requires an all-zones Global Administrator token (hidden from `tenant_admin`) |
| `list_record_groups` | List reusable record groups visible to the token with optional `search`, `cursor`, and `limit` | `group_viewer` | Strictly filtered to groups granted via `KindGroupPermission`, tenant membership, or Global Admin (`zone_count` counts only visible targets) |
| `get_record_group` | Read metadata, `tenant_id`, counts, versions, and visible linked zones/views of a record group | `group_viewer` | Returns `not_found` without group permission; `zones` and `zone_count` include only `(zone, view)` targets visible to the token (`D-0067`) |
| `create_record_group` | Create a reusable record group (`name`, optional `description`, `disabled`, `allow_apex_ns`, `tenant_id`) | Global `administrator` or `tenant_admin` | Enforces tenant `max_record_groups` quota (`quota_exceeded`) for `tenant_admin` |
| `update_record_group` | Update record group metadata (`description`, `disabled`, `allow_apex_ns`) with optimistic `version` | `group_admin` | Available to `group_admin`, `tenant_admin` (own tenant), and Global Administrator |
| `delete_record_group` | Permanently delete a record group (optional `force: true` to detach first) | `group_admin` | Annotated `destructiveHint: true`; requires `version` and `confirm` matching the exact group `name` |
| `list_group_records` | List RRsets stored in a record group with optional `search`, `type`, `cursor`, and `limit` | `group_viewer` | Returns `not_found` without group permission |
| `apply_group_changes` | Atomic batch of `put` / `delete` group RRset edits with optional `dry_run: true` and linked-zone impact preview | `group_editor` | Available to `group_editor`, `group_admin`, `tenant_admin`, and Global Administrator; enforces tenant `max_rrsets` and filters `impacted_zones` by `(zone, view)` visibility |
| `attach_record_group` | Attach a record group to one or more primary zones/views (optional `position` `0..31`) | `group_viewer` + `manage_groups_binding` | Checks `ReadRecordGroup` on the group and `ManageGroupsBinding` per `(zone, view)` target |
| `detach_record_group` | Detach a record group from one or more primary zones/views (optional `materialize: true`) | `group_viewer` + `manage_groups_binding` | Checks `ReadRecordGroup` on the group and `ManageGroupsBinding` per `(zone, view)` target; `materialize: true` copies effective records atomically |
| `get_group_history` | Read change history of a record group (`record_name`, `type`, `cursor`, `limit`) | `group_viewer` | Returns `not_found` without group permission |
| `restore_group` | Restore an `rrset`, `batch`, or `instant` of a record group with `version` or `dry_run: true` | `group_editor` | Available to `group_editor`, `group_admin`, `tenant_admin`, and Global Administrator; enforces tenant `max_rrsets` |
| `list_dnssec_keys` | List DNSSEC keys across visible zones (optional `zone`, `cursor`, `limit`) | `viewer` | Public metadata only (`id`, `key_tag`, `algorithm`, `key_bits`, `role`, `ds_state`, `private_status`); never returns private keys |
| `manage_dnssec` | Execute a DNSSEC lifecycle action (`enable`, `confirm-ds`, `roll-key`, `cancel`, `disable`, `confirm-ds-removed`, `set-denial`) | `manage_dnssec` + `manage_keys` | Requires `mcp.key_management: lifecycle\|full`, `version`, and `confirm_target` matching the zone name; `destructiveHint: true` |
| `import_dnssec_key` | Import an existing DNSSEC CSK private key (PEM or BIND v1.3 `.private`) with `mode: import\|roll_import` | `manage_dnssec` + `manage_keys` | Requires `mcp.key_management: lifecycle\|full`, `version`, and `confirm_target` matching the zone name; `destructiveHint: true` |
| `export_dnssec_key` | Export a DNSSEC private key (`pkcs8_encrypted_pem`, `pkcs8_pem`, or `bind_private`) | `manage_dnssec` + `export_private_keys` | Hidden and refused (`403`) unless `mcp.key_management: full`; requires `confirm_target` matching the zone name; `destructiveHint: true`; `Cache-Control: no-store` |
| `list_tsig_keys` | List TSIG keys across authorized zones (optional `zone`, `cursor`, `limit`) | `manage_tsig` | Public metadata including `allow_transfer_eligible` and `private_status`; never returns secrets |
| `create_tsig_key` | Generate a new TSIG key (`hmac-sha256` or `hmac-sha512`) and return its secret once | `manage_tsig` + `manage_keys` | Requires `mcp.key_management: lifecycle\|full` and `confirm_target` matching the zone name; `destructiveHint: true`; `Cache-Control: no-store` |
| `import_tsig_key` | Import an existing TSIG key from Base64 `secret` or BIND `bind_conf` stanza | `manage_tsig` + `manage_keys` | Enforces RFC 8945 §8 minimum sizes; requires `mcp.key_management: lifecycle\|full` and `confirm_target` matching the zone name; `destructiveHint: true` |
| `update_tsig_key` | Update TSIG key scope (`expires_at`, `acme_only`, `acme_name`, `rules`) with optimistic `version` | `manage_tsig` + `manage_keys` | Refreshes in-memory TSIG cache immediately; requires `mcp.key_management: lifecycle\|full` and `confirm_target` matching `key_id`; `destructiveHint: true` |
| `rotate_tsig_key` | Atomically replace a TSIG key secret (generated or imported) with optimistic `version` | `manage_tsig` + `manage_keys` | Refreshes TSIG cache and returns the new secret once (`Cache-Control: no-store`); requires `confirm_target` matching `key_id`; `destructiveHint: true` |
| `delete_tsig_key` | Revoke and delete a TSIG key with optimistic `version` | `manage_tsig` + `manage_keys` | Requires `mcp.key_management: lifecycle\|full` and `confirm_target` matching `key_id`; `destructiveHint: true` |
| `export_tsig_key` | Export a TSIG key secret (`base64` or `bind_conf`) | `manage_tsig` + `export_private_keys` | Hidden and refused (`403`) unless `mcp.key_management: full`; requires `confirm_target` matching `key_id`; `destructiveHint: true`; `Cache-Control: no-store` |
| `get_tls_status` | Read server TLS certificate metadata, chain PEM, pending CSR, and ACME account status | Global `administrator` | Unrestricted Global Administrator token only (hidden from `tenant_admin` and zone-scoped tokens) |
| `install_tls_certificate` | Install a managed TLS certificate + private key PEM or complete a pending CSR (`complete_csr: true`) | Global `administrator` + `manage_keys` | Hot-reloads HTTPS, DoH, DoT, DoQ, XoT, and XoQ with zero drops; requires `confirm_target: "tls"`; `destructiveHint: true` |
| `generate_tls_csr` | Generate a server-side TLS private key and PKCS#10 CSR | Global `administrator` + `manage_keys` | Requires `mcp.key_management: lifecycle\|full` and `confirm_target: "tls"`; `destructiveHint: true` |
| `export_tls_key` | Export the server TLS (`target: "tls"`) or ACME account (`target: "acme"`) private key | Global `administrator` + `export_private_keys` | Hidden and refused (`403`) unless `mcp.key_management: full`; requires `confirm_target` matching `target`; `destructiveHint: true`; `Cache-Control: no-store` |
| `renew_acme_certificate` | Trigger immediate ACME certificate issuance or renewal | Global `administrator` + `manage_keys` | Requires `mcp.key_management: lifecycle\|full` and `confirm_target: "acme"`; `destructiveHint: true` |
| `roll_acme_account_key` | Roll the ACME account private key via RFC 8555 §7.3.5 `keyChange` | Global `administrator` + `manage_keys` | Requires `mcp.key_management: lifecycle\|full` and `confirm_target: "acme"`; `destructiveHint: true` |
| `get_system_keys_status` | Read non-sensitive metadata for `master.key`, `backup.key`, and `sync.group_secret` | Global `administrator` | Never returns raw values of `backup.key` or `sync.group_secret` |
| `generate_secret` | Generate 32 random cryptographic bytes (hex + Base64) once for `backup.key` or `sync.group_secret` | Global `administrator` + `manage_keys` | Never stored or logged; requires `confirm_target: "system"`; `destructiveHint: true`; `Cache-Control: no-store` |
| `rotate_master_key` | Atomically rotate local `master.key` and re-encrypt SQLite and managed TLS secrets | Global `administrator` + `manage_keys` | Requires `confirm: true`, recent backup (or `force: true`), and `confirm_target: "master.key"`; `destructiveHint: true` |
| `list_generate_rules` | List own and inherited paired `$GENERATE` rules and operational warnings for a zone or view | `viewer` | Enforces `views_mode: "explicit"` (`view_access_denied`/`not_found`); applies `D-0067` sanitization on `source_zone`/`source_view`/`linked_zone` and warnings for out-of-scope paired zones |
| `create_generate_rule` | Create or dry-run a dynamic `$GENERATE` rule (structured `range`/`cidr` or raw BIND `directive`) | `editor` + `manage_generate` | Shown in `tools/list` only when the token has `manage_generate` on at least one zone; enforces `CheckLinkedZone` (`not_found` anti-oracle) for `linked_pair: true`; records origin `mcp` |
| `update_generate_rule` | Update an existing own `$GENERATE` rule with optimistic concurrency (`version` required) | `editor` + `manage_generate` | Requires `version` (`version_required` / `version_conflict`); enforces paired zone authorization when `linked_pair: true`; records origin `mcp` |
| `delete_generate_rule` | Delete an own `$GENERATE` rule (optional `version` check) | `editor` + `manage_generate` | Annotated `destructiveHint: true`; requires `confirm_zone` matching the exact zone name; enforces per-view `editor` + `manage_generate`; records origin `mcp` |
| `preview_generate_rule` | Simulate runtime lookup precedence (`explicit`, `generate`, `auto_ptr`, `wildcard`, `ent`, `nxdomain`) and paired synthesis for `qname`/`ip` (plus optional unsaved `candidate`) | `viewer` | Read-only simulation against the live `ServedSnapshot`; omits `paired_preview` when the paired zone/view is outside token scope (`D-0067`) |
| `get_domain_tree` | Read the lazy hierarchical domain tree: root TLD grouping + visible record groups (when neither `zone` nor `group` is passed), a `zone` branch (with optional `view`, `prefix`, `depth` `1..4`, `include_inherited`, `include_disabled`, `limit`, `cursor`), or a `group` branch (with optional `include_disabled`, `limit`, `cursor`, and visible `linked_zones`) | `viewer` / `group_viewer` | Refuses simultaneous `zone` and `group`; enforces multi-tenant, `views_mode: "explicit"` (`view_access_denied` / `not_found`), account `record_rules`, and `D-0067` isolation; unavailable to `acme_only` and granular `rules` tokens |
| `search_records` | Search DNS records globally across authorized zones, views, and record groups (`q`, `match: auto\|exact\|substring\|wildcard\|regex`, `scope: name\|value\|both`, optional `type`, `zone`, `view`, `source: all\|direct\|group\|generate`, `include_disabled`, `page`/`per_page` `1..500`, `cursor`/`limit`) | `viewer` / `group_viewer` | Zero-oracle on out-of-scope `zone`/`view` filters (`items: []`, `total_count: 0`); 2-second timeout and 5,000-match cap (`truncated: true`); returns `invalid_regex` for invalid RE2 patterns without echoing input; unavailable to `acme_only` and granular `rules` tokens |
| `list_zone_certificates` | List zone and per-record TLS certificates for one `zone` or across all visible zones (optional `status`, numbered/cursor/`all` pagination) | `viewer` | Public metadata and SHA-256 hashes only; available to granular `rules` tokens when `dns01_enabled` or `certificates` allowlist is active |
| `get_zone_certificate` | Inspect status, SANs, validity, ARI window, ETag, and SHA-256 hashes of a zone (`default`) or record certificate | `viewer` | No private key material |
| `configure_zone_certificate` | Configure automatic ACME or manual certificate settings (`enabled`, `dns01_enabled`, `profile`, `acme_profile`, `include_apex`, `include_wildcard`, `extra_sans`, `key_id`, `key_algorithm`, `rotate_on_renew`) | `manage_certificates` (or record editor with `dns01_enabled`) | Records audit entry with origin `mcp` |
| `create_record_certificate` | Create a dedicated TLS certificate scoped to a specific DNS record (`record_name`, `mode: acme\|manual`, optional key/profile/extra SANs) | `manage_certificates` (or record editor with `dns01_enabled`) | Enforces tenant `max_zone_certificates` quota (`quota_exceeded`) and `record_rules` |
| `renew_zone_certificate` | Trigger immediate delegation check, ACME issuance, or renewal for a zone or record certificate | `manage_certificates` (or record editor with `dns01_enabled`) | Honors CAA, delegation check, and cluster quorum |
| `revoke_zone_certificate` | Revoke the active certificate version (`reason`, optional `reissue: true`) | `manage_certificates` (or record editor with `dns01_enabled`) | Annotated `destructiveHint: true` |
| `upload_zone_certificate` | Upload a manual certificate PEM (plus optional `chain_pem` and `private_key_pem`/`passphrase` or match an existing vault `key_id`) | `manage_certificates` (or record editor with `dns01_enabled`) | Supports 1+ year external certificates; clears temporary key buffers |
| `delete_zone_certificate` | Delete a zone or record certificate configuration (`keep_history` default `true`) | `manage_certificates` (or record editor with `dns01_enabled`) | Annotated `destructiveHint: true` |
| `download_zone_certificate_bundle` | Download active certificate bundle including `private_key`, `public_key`, `certificate`, `intermediate`, `fullchain`, `sha256sums`, `hashes`, and `etag` | `download_certificates` (or admin/zone_admin/record editor per `keys.*` policy) | Hidden and refused (`403`) when `mcp.zone_certificates_private_key: false`; plaintext PKCS#8 by default unless `keys.require_encrypted_export: true`; `Cache-Control: no-store`, `Pragma: no-cache`, security audit |
| `list_zone_certificate_history` | List all retained active and historical certificate versions, newest first | `viewer` | Retained for `retention.certificates` (default `5y`) |
| `get_zone_certificate_version` | Retrieve a specific certificate version (and optional matching private key when `include_private: true`) | `viewer` (`download_certificates` for `include_private: true`) | Refuses `include_private: true` when `mcp.zone_certificates_private_key: false` |
| `list_managed_keys` | List managed classical and PQC keys in a `zone` or across visible zones and global scope (`scope: all\|zone\|global`) | `viewer` | Public SPKI metadata and bindings only (no private material) |
| `get_managed_key` | Inspect a zone or global managed key, its SPKI PEM, bindings, and version history | `viewer` (Global Admin for global keys) | Omit `zone` for global administrator keys |
| `create_managed_key` | Generate a new classical or PQC managed key (`ml-dsa-*`, `slh-dsa-*`, `ml-kem-*`, Composite ML-DSA, `rsa-*`, `ecdsa-*`, `ed25519`/`ed448`, `x25519`/`x448`) | `manage_certificates` (Global Admin for global keys) | Supports optional `owner_record` for per-record self-service |
| `import_managed_key` | Import an existing plaintext or encrypted PKCS#8 private key into the zone or global vault | `manage_certificates` (Global Admin for global keys) | Clears temporary input buffers |
| `rotate_managed_key` | Generate or import a new official version (`vN+1`) of an existing managed key while retaining history | `manage_certificates` (Global Admin for global keys) | Supports algorithm upgrade on rotation |
| `generate_managed_key_csr` | Generate a PKCS#10 CSR signed by a managed key (classical or PQC) | `manage_certificates` (Global Admin for global keys) | Ideal for external/commercial CA purchase |
| `list_managed_key_versions` | List all retained versions of a managed key, newest first | `viewer` (Global Admin for global keys) | Public metadata and SHA-256 fingerprints only |
| `get_managed_key_private` | Download the private key PEM of a managed key version (or `"latest"`), with optional `pqc_format: seed\|expanded\|both` | `download_certificates` (Global Admin for global keys) | Hidden and refused (`403`) when `mcp.zone_certificates_private_key: false`; plaintext PKCS#8 by default unless `keys.require_encrypted_export: true`; `Cache-Control: no-store`, `Pragma: no-cache`, security audit |
| `delete_managed_key` | Delete an unbound managed key (refused with `key_in_use` if referenced by a certificate) | `manage_certificates` (Global Admin for global keys) | Annotated `destructiveHint: true` |
| `list_acme_profiles` | List configured ACME provider profiles (without EAB secrets), shared account status, and supported asymmetric/PQC algorithms | `viewer` | Static algorithm capabilities + live account status |
| `roll_zone_acme_account_key` | Roll a shared ACME provider profile account key via RFC 8555 `keyChange` | Global `administrator` | Annotated `destructiveHint: true` |

### Key management policy (`mcp.key_management`) and security boundaries

- **Server-level gate (`mcp.key_management`):** controls exposure and execution of the 16 write and export key tools independently of token flags:
  - `disabled`: hides all 16 write and export key tools from `tools/list` and refuses direct calls with `403 forbidden` (the 4 read-only inventory/status tools remain available filtered by role).
  - `lifecycle` *(default)*: exposes the 13 lifecycle/write key tools only to tokens with `manage_keys: true` and compatible role/capability (no view restriction); **never** exposes `export_dnssec_key`, `export_tsig_key`, or `export_tls_key` in `tools/list` and refuses direct calls with `403 forbidden`.
  - `full`: additionally exposes `export_dnssec_key`, `export_tsig_key`, and `export_tls_key` only to tokens with `export_private_keys: true` and compatible role/capability.
- **Zone certificates & managed keys private-key gate (`mcp.zone_certificates_private_key`):** defaults to `true` so
  authorized tokens can automate certificate delivery (`download_zone_certificate_bundle`, `get_managed_key_private`,
  and `get_zone_certificate_version` with `include_private: true`) without interactive passphrases (unless
  `keys.require_encrypted_export: true`). Setting `mcp.zone_certificates_private_key: false` hides those private-key
  tools from `tools/list` and refuses direct calls with `403 forbidden`.
- **No access-management tools:** Accounts, passwords, API tokens, permissions, and server removal remain excluded from MCP so a compromised or prompt-injected agent cannot escalate or persist its own access. Tokens created without `manage_keys: true` remain completely blocked from all key-mutation and key-export tools (`D-0053`, `D-0071`).
- **Scoped administrator tokens:** An administrator token restricted to a zone list cannot invoke `create_zone`, `delete_zone`, `get_servers`, TLS/ACME tools, or system key tools; those tools are hidden from `tools/list` and refused if called directly.
- **Tool and default-view isolation for restricted tokens:** Tokens with `acme_only: true` are restricted to the four zone and record tools (`list_zones`, `get_zone`, `list_records`, `apply_changes`) on the default view. Tokens with granular `rules` (F11) can access those zone/record tools (plus `list_views` when explicit `views` are configured) and, when `dns01_enabled` or a `certificates` allowlist applies, the F23 self-service certificate and managed key tools strictly scoped to records matching `record_rules`, `Scope.Rules`, and `Scope.Certificates` (never the zone-wide `default` certificate or `default`/unowned managed keys). Supplying `view` to `list_records` or `apply_changes` without explicit `views` is refused (`credential_not_accepted` for `acme_only`, `forbidden` for `rules`) before checking whether the named view exists, preventing access to or enumeration of named and `private` views.
- **Destructive confirmation & secret hygiene:** `delete_zone` (`confirm_zone`), `delete_generate_rule` (`confirm_zone`), `delete_record_group` (`confirm`), and all 16 write/export key tools (`confirm_target`) declare `annotations.destructiveHint: true` and refuse execution unless the confirmation field matches the exact target. All key responses returning secret material set `Cache-Control: no-store` and `Pragma: no-cache`, clear temporary secret buffers, record a `security` audit event (`credential: "mcp"` with token ID and client IP), and never log private keys, TSIG secrets, passphrases, or generated secrets.
- **Data isolation against prompt injection:** Tool names, descriptions, and JSON schemas in `tools/list` are static and never incorporate zone or record contents. Malicious text inside TXT records is always returned strictly as structured data in `tools/call` responses.

## Example client configuration

Create a dedicated API token scoped to the minimum role and zones the agent needs (see [Accounts and access](accounts.md)), then configure your MCP client to connect over HTTPS:

```json
{
  "mcpServers": {
    "udns": {
      "type": "http",
      "url": "https://dns.example.net/mcp",
      "headers": {
        "Authorization": "Bearer udns_YOUR_TOKEN_HERE"
      }
    }
  }
}
```
