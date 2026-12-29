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
| `list_zones` | List accessible zones with search, pagination, `tenant_id`, `default_view_role`, `accessible_views`, `capabilities`, and options (`disabled`, `alias_of`, `template`, `auto_ptr`, `record_groups`, `group_warnings`) | `viewer` | Available to `acme_only` and granular `rules` tokens; when `default_view_role` is `null`, `rrset_count` sums only `accessible_views` and hides default-view data |
| `get_zone` | Read zone metadata, `tenant_id`, `default_view_role`, `accessible_views`, `capabilities`, options (`record_groups`, `group_warnings`), serial, `version`, and `content_version` | `viewer` | Available to `acme_only` and granular `rules` tokens |
| `list_views` | List named views of a zone accessible to the token (`name`, `priority`, `networks`, `countries`, `private`, visible `record_groups`, and effective `role`) | `viewer` | Lists only views with role `>= viewer` (zero oracle); available to granular `rules` tokens with explicit `views`, unavailable to `acme_only` |
| `list_records` | List RRsets with `name`, `type`, `search`, `active`, `view`, `include_inherited`, `cursor`, `limit`, and metadata (`disabled`, `comment`, `expires_at`, `auto_hints`, `weights`, `override_groups`) | `viewer` | Enforces per-view roles (`view_access_denied` on `@default` when denied, `not_found` on hidden named views); `include_inherited: true` never leaks default-view records when `@default` is denied and hides unauthorized groups; `acme_only` and rules-only tokens operate only on the default view |
| `apply_changes` | Atomic batch of `put` / `delete` changes in `changes[]` (supporting `view`, `disabled`, `comment`, `expires_at`, `auto_hints`, `sync_ptr`, `weights`, `override_groups`, and per-item `version` or `null` to create) with optional `dry_run` | `editor` | Enforces per-view roles (`view_access_denied`/`not_found`), account/token `record_rules`, and tenant `max_rrsets` (`quota_exceeded`); `acme_only` tokens may only edit `_acme-challenge` TXT sets; `sync_ptr` skips reverse zones outside scope or with `@default` denied |
| `import_zone` | Import records into a primary zone (or optional `view`) from BIND or cloud JSON (`auto`, `bind`, `route53`, `cloudflare`, `gcp`, `azure`, `technitium`), preserving `disabled` and `comment` metadata, with optional `overwrite` and `dry_run` | `editor` | Enforces per-view `editor` role and tenant `max_rrsets`; secondary zones are read-only |
| `export_zone` | Export active (and disabled) records of a primary/secondary zone (or optional `view`) as an RFC 1035 BIND zone file | `viewer` | Enforces per-view `viewer` role and account `record_rules` |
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

### Security boundaries

- **No access-management or DNSSEC-key tools:** Accounts, passwords, API tokens, permissions, TSIG keys, server removal, and DNSSEC key activation/rollover/disabling are intentionally excluded from MCP so a compromised or prompt-injected agent cannot escalate or persist its own access.
- **Scoped administrator tokens:** An administrator token restricted to a zone list cannot invoke `create_zone`, `delete_zone`, or `get_servers`; those tools are hidden from `tools/list` and refused if called directly. Requiring a global all-zones administrator token (`zones: null`) plus `confirm_zone` for `delete_zone` is an intentional extra safeguard for AI clients (whereas `DELETE /api/v1/zones/{zone}` in the HTTP API accepts a zone-scoped administrator).
- **Tool and default-view isolation for restricted tokens:** Tokens with `acme_only: true` or granular `rules` (F11) are restricted to the four zone and record tools (`list_zones`, `get_zone`, `list_records`, `apply_changes`) and can only operate on the default view; supplying `view` to `list_records` or `apply_changes` is refused (`credential_not_accepted` for `acme_only`, `forbidden` for `rules`) before checking whether the named view exists, preventing access to or enumeration of named and `private` views.
- **Destructive confirmation:** `delete_zone` (`confirm_zone`) and `delete_record_group` (`confirm`) declare `annotations.destructiveHint: true` and refuse deletion unless the confirmation field exactly matches the target name and `version` matches the current version.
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
