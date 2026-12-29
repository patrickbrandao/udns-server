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
| `list_zones` | List accessible zones with search, pagination, and options (`disabled`, `alias_of`, `template`, `auto_ptr`, `record_groups`, `group_warnings`) | `viewer` | Available to `acme_only` and granular `rules` tokens |
| `get_zone` | Read zone metadata, options (`record_groups`, `group_warnings`), serial, `version`, and `content_version` | `viewer` | Available to `acme_only` and granular `rules` tokens |
| `list_records` | List RRsets with `name`, `type`, `search`, `active`, `view`, `include_inherited`, `cursor`, `limit`, and metadata (`disabled`, `comment`, `expires_at`, `auto_hints`, `weights`, `override_groups`) | `viewer` | `acme_only` tokens see only their allowed `_acme-challenge` TXT sets; tokens with granular `rules` see only matching sets; both operate only on the default view and are refused if `view` or `include_inherited: true` is passed |
| `apply_changes` | Atomic batch of `put` / `delete` changes in `changes[]` (supporting `view`, `disabled`, `comment`, `expires_at`, `auto_hints`, `sync_ptr`, `weights`, `override_groups`, and per-item `version` or `null` to create) with optional `dry_run` | `editor` | `acme_only` tokens may only edit `_acme-challenge` TXT sets within their scope; tokens with granular `rules` may only edit matching sets (and `auto_hints` targets must be readable for both `A` and `AAAA`); both operate only on the default view (`view` is refused with `credential_not_accepted` / `forbidden` before checking view existence); `sync_ptr` only targets active primary reverse zones, silently skips reverse zones outside the token's scope (indistinguishable from unhosted reverse zones), and returns `forbidden` when the caller sees the reverse zone without edit permission |
| `import_zone` | Import records from BIND or cloud JSON (`auto`, `bind`, `route53`, `cloudflare`, `gcp`, `azure`, `technitium`), preserving `disabled` and `comment` metadata, with optional `overwrite` and `dry_run` | `editor` | Not available to `acme_only` or granular `rules` tokens; secondary zones are read-only |
| `export_zone` | Export active (and disabled) records of a primary or secondary zone as an RFC 1035 BIND zone file | `viewer` | Not available to `acme_only` or granular `rules` tokens |
| `get_history` | Read zone change history (excludes TSIG keys and permissions) | `viewer` | Not available to `acme_only` or granular `rules` tokens; pre-recreation history is administrator-only |
| `restore` | Restore an `rrset`, `batch`, or `instant` from history with `version` or `dry_run` | `editor` | Not available to `acme_only` or granular `rules` tokens |
| `create_zone` | Create a new zone with initial SOA and NS records | Global `administrator` | Requires an all-zones administrator token |
| `delete_zone` | Permanently delete a zone | Global `administrator` | Annotated `destructiveHint: true`; requires an all-zones administrator token (`zones: null`), `version`, and `confirm_zone` matching the exact zone name |
| `get_dnssec` | Read DNSSEC state, public keys, DS records, and warnings | `viewer` | Not available to `acme_only` or granular `rules` tokens; private keys are never returned |
| `get_servers` | List group servers and live synchronization status | Global `administrator` | Requires an all-zones administrator token |
| `list_record_groups` | List reusable record groups with optional `search`, `cursor`, and `limit` | `viewer` | Requires access to at least one zone; not available to `acme_only` or granular `rules` tokens |
| `get_record_group` | Read metadata, counts, versions, and visible linked zones of a record group | `viewer` | Linked `zones` list is filtered strictly to zones visible to the token (`D-0067`) |
| `create_record_group` | Create a reusable record group (`name`, optional `description`, `disabled`, `allow_apex_ns`) | Global `administrator` | Requires an all-zones administrator token |
| `update_record_group` | Update record group metadata (`description`, `disabled`, `allow_apex_ns`) with optimistic `version` | Global `administrator` | Requires an all-zones administrator token |
| `delete_record_group` | Permanently delete a record group (optional `force: true` to detach first) | Global `administrator` | Annotated `destructiveHint: true`; requires an all-zones administrator token, `version`, and `confirm` matching the exact group `name` |
| `list_group_records` | List RRsets stored in a record group with optional `search`, `type`, `cursor`, and `limit` | `viewer` | Not available to `acme_only` or granular `rules` tokens |
| `apply_group_changes` | Atomic batch of `put` / `delete` group RRset edits with optional `dry_run: true` and linked-zone impact preview | Global `administrator` | Requires an all-zones administrator token; `impacted_zones` and warnings are filtered by caller visibility |
| `attach_record_group` | Attach a record group to one or more primary zones/views (optional `position` `0..31`) | `editor` | Checks `EditRecords` per target (`not_found` on invisible zones, `forbidden` on read-only zones) |
| `detach_record_group` | Detach a record group from one or more primary zones/views (optional `materialize: true`) | `editor` | Checks `EditRecords` per target; `materialize: true` copies effective records atomically |
| `get_group_history` | Read change history of a record group (`record_name`, `type`, `cursor`, `limit`) | `viewer` | Not available to `acme_only` or granular `rules` tokens |
| `restore_group` | Restore an `rrset`, `batch`, or `instant` of a record group with `version` or `dry_run: true` | Global `administrator` | Requires an all-zones administrator token |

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
