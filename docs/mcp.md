# MCP server

`udns-server` exposes an HTTP Model Context Protocol (MCP) endpoint at `/mcp` so AI agents can inspect and manage DNS
zones using the same rules, optimistic concurrency checks, and permissions as the HTTP API ([API](api.md)).

## Transport and protocol

- **Endpoint:** `POST /mcp` (Streamable HTTP over JSON-RPC 2.0)
- **Protocol version:** `2025-03-26` (also negotiates `2024-11-05` during `initialize`)
- **Supported JSON-RPC methods:** `initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`
- **Content type:** `application/json` (UTF-8, uncompressed, up to 1 MiB)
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
| `list_zones` | List accessible zones with search and pagination | `viewer` | Available to `acme_only` tokens |
| `get_zone` | Read zone metadata, serial, `version`, and `content_version` | `viewer` | Available to `acme_only` tokens |
| `list_records` | List RRsets with `name`, `type`, `search`, `active`, `cursor`, `limit` | `viewer` | `acme_only` tokens see only their allowed `_acme-challenge` TXT sets |
| `apply_changes` | Atomic batch of `put` / `delete` changes in `changes[]` (each item carrying its own `version`, or `null` to create) with optional `dry_run` | `editor` | `acme_only` tokens may only edit `_acme-challenge` TXT sets within their scope; any out-of-scope item fails the whole batch |
| `get_history` | Read zone change history (excludes TSIG keys and permissions) | `viewer` | Not available to `acme_only` tokens; pre-recreation history is administrator-only |
| `restore` | Restore an `rrset`, `batch`, or `instant` from history with `version` or `dry_run` | `editor` | Not available to `acme_only` tokens |
| `create_zone` | Create a new zone with initial SOA and NS records | Global `administrator` | Requires an all-zones administrator token |
| `delete_zone` | Permanently delete a zone | Global `administrator` | Annotated `destructiveHint: true`; requires an all-zones administrator token (`zones: null`), `version`, and `confirm_zone` matching the exact zone name |
| `get_dnssec` | Read DNSSEC state, public keys, DS records, and warnings | `viewer` | Not available to `acme_only` tokens; private keys are never returned |
| `get_servers` | List group servers and live synchronization status | Global `administrator` | Requires an all-zones administrator token |

### Security boundaries

- **No access-management or DNSSEC-key tools:** Accounts, passwords, API tokens, permissions, TSIG keys, server removal, and DNSSEC key activation/rollover/disabling are intentionally excluded from MCP so a compromised or prompt-injected agent cannot escalate or persist its own access.
- **Scoped administrator tokens:** An administrator token restricted to a zone list cannot invoke `create_zone`, `delete_zone`, or `get_servers`; those tools are hidden from `tools/list` and refused if called directly. Requiring a global all-zones administrator token (`zones: null`) plus `confirm_zone` for `delete_zone` is an intentional extra safeguard for AI clients (whereas `DELETE /api/v1/zones/{zone}` in the HTTP API accepts a zone-scoped administrator).
- **Destructive confirmation:** `delete_zone` declares `annotations.destructiveHint: true` and refuses deletion unless `confirm_zone` exactly matches the target zone name and `version` matches the current zone version.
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
