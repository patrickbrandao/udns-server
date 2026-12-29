# Views and GeoIP

A **view** is a variant of a zone served only to queries from matching client IP networks or countries. Every zone always has a **default view**, and may optionally define up to 32 named views.

Named views and their record overrides are stored in SQLite and synchronized across all servers in the group just like regular records. Databases created before views were enabled continue working without migration or data loss.

## How a view is chosen

When a DNS query arrives (over UDP, TCP, DoT, DoH, or DoQ) for a hosted zone:

1. Named views of the zone are evaluated in ascending order of `priority` (`1` to `10000`). Ties break alphabetically by view `name`.
2. A view may list CIDR `networks`, ISO 3166-1 alpha-2 `countries`, or both. Matching **either** one network prefix **or** one country code selects that view.
3. The **first** matching view wins.
4. If no named view matches, the server answers from the **default view**.

### What a view contains

A named view stores **only the record sets that differ** from the default view; every other name and record type is inherited from the default view.

- Adding or updating a record set in a view overrides that `(name, type)` for clients matched by the view.
- Deleting a record set from a view removes the override, so that `(name, type)` falls back to the default view again.
- `SOA` and server-managed DNSSEC types (`DNSKEY`, `RRSIG`, `NSEC`, `NSEC3`, `NSEC3PARAM`) cannot be overridden in a named view; they always come from the default zone.
- Each named view is merged over the default view and validated as a complete DNS zone.

## Client IP and EDNS Client Subnet (RFC 7871)

By default, view matching uses the **source IP address of the DNS query**:

- Over UDP, TCP, DoT, and DoQ, this is the IP address that connected to `udns-server` — almost always the recursive resolver (such as an ISP resolver or public DNS resolver), **not** the end user's device.
- Over DoH behind a trusted reverse proxy (`http.trusted_proxies`), this is the client IP reported by the proxy in `X-Forwarded-For` (see [DoT and DoH](dot-doh.md)).

### Optional EDNS Client Subnet (ECS)

Administrators can opt in to **EDNS Client Subnet (RFC 7871)** per zone (`PUT /api/v1/zones/{zone}/ecs` with `{"enabled": true}`; default `false`):

- **Privacy truncation:** Incoming ECS prefixes are truncated to at most `/24` for IPv4 and `/56` for IPv6 before view matching and before logging.
- **Private split-horizon protection:** Views marked `private: true` **never** evaluate ECS — they are always matched strictly against the transport source IP, preventing external resolvers from spoofing internal views via ECS. When a private view matches, the server never leaks the private view's own network or country granularity via `SCOPE`, returning the shortest distinguishing prefix across any higher-priority public views (or `SCOPE PREFIX-LENGTH = 0` when no higher-priority public view sits above it).
- **SCOPE calculation:** Public views compute `SCOPE PREFIX-LENGTH` according to RFC 7871 §7.3.1, capped at the `/24` (IPv4) / `/56` (IPv6) privacy ceiling (`max_priv`): CIDR rules and MMDB entries narrower than `max_priv` (`/25`–`/32` IPv4 or `/57`–`/128` IPv6) never match via ECS (preventing privacy truncation from falsely matching a narrower subnet), while still contributing to `SCOPE` up to `/24` or `/56`; when the truncated ECS address falls inside a public view narrower than `SOURCE` (`SOURCE < prefix_len <= max_priv`), that public view matches and returns `SCOPE >= prefix_len` (`SCOPE > SOURCE`, per RFC 7871 §7.3.1) rather than poisoning its cache with a lower-priority or default-view answer; a matched public view combines its matched CIDR or MMDB prefix length with the shortest prefix distinguishing it from all higher-priority public views (`max`); and default-view fallback computes the shortest distinguishing prefix across all public views (including unmapped MMDB tree depths). When a query sends `SOURCE PREFIX-LENGTH = 0`, ECS is not applied and the server echoes `SCOPE = 0`.
- **RRL and DNSSEC:** Response Rate Limiting always counts strictly the transport source IP (never ECS). DNSSEC remains pre-signed per view with the zone's single CSK.
- **Query logging:** When query logging and zone ECS are both active and a query carries a non-zero ECS option, the truncated prefix is recorded in the conditional `ecs` field of `query.log`.

ASN, city, and latency routing remain out of scope.

## GeoIP database (MMDB)

Country matching requires a local MaxMind DB (`.mmdb`) country database supplied by the operator. `udns-server` does not bundle or download any GeoIP database; it reads the file directly in pure Go with no external dependencies.

Configure the path in `config.yaml` or via environment variable:

```yaml
geoip:
  file: /etc/udns/server/GeoLite2-Country.mmdb
```

```sh
UDNS_GEOIP_FILE=/data/GeoLite2-Country.mmdb
```

Behavior:

- **Automatic reload and `SIGHUP`:** `udns-server` watches the file for changes and reloads it atomically in memory when replaced on disk, as well as immediately on `SIGHUP`.
- **Resilience:** A missing or corrupt file never prevents the server from starting. If a reload fails while a previous valid database is loaded, the previous database remains active and a warning is logged.
- **Per-server local file:** The GeoIP database is local to each server and is not replicated across the group. If two servers in the same group have different versions of the `.mmdb` file, they may answer differently for country-based views until both files match.
- **When unavailable:** If no valid GeoIP database is loaded, country conditions never match (network conditions in the same or other views still work, and unmatched queries fall back to the default view). `GET /api/v1/status` reports `geoip: { configured, loaded, updated_at }` and emits the `geoip_unavailable` warning to administrators whenever at least one active view across any zone has country conditions.

## DNSSEC with views

When DNSSEC is enabled on a zone, every named view is signed with the **same zone key and DS record** as the default view:

- There is no separate DNSKEY or DS per view; validating resolvers verify answers from any view against the single DS published at the registrar.
- Each view gets its own complete NSEC or NSEC3 denial-of-existence chain matching the merged names and types of that view, so both positive and negative (NXDOMAIN / NODATA) answers validate cleanly.

## Limits and naming rules

| Rule | Value |
|---|---|
| View name | `[a-z0-9][a-z0-9_-]{0,62}`, never `default` |
| Named views per zone | up to `32` |
| `priority` | integer `1` to `10000` (lower wins) |
| `networks` per view | up to `1000` IPv4 or IPv6 CIDR prefixes (IPv4-mapped IPv6 prefixes `::ffff:x.x.x.x/96`–`/128` are canonically normalized to IPv4) |
| `countries` per view | up to `256` ISO 3166-1 alpha-2 codes |
| Conditions | at least one network or country required |

## Managing views through the API

View management and per-view record access support granular multi-tenant permissions (`specs/022`, `D-0070`):

- **View definitions (`POST/PUT/DELETE /zones/{zone}/views*`):** require the `manage_views` capability (enabled by default for Global Administrators, `tenant_admin`, and `zone_admin`, or opted in explicitly on an `editor`). An account that only has `editor` on a specific view (without `manage_views`) can edit records and record-group bindings inside that view, but **cannot** create, delete, or change `priority`, `networks`, `countries`, or `private` on any view (`403 forbidden`), preventing traffic hijacking between views.
- **Per-view visibility (`views_mode: "explicit"`):** `GET /zones/{zone}/views` returns only views where the caller has at least `viewer`; accessing a hidden named view (`GET /views/{view}` or `?view={view}`) always answers `404 not_found` (zero oracle).
- **Default-view isolation (`@default: "none"`):** when an account has `none` on `@default` and access to one or more named views, requests targeting the default view answer `403 view_access_denied`, `GET /zones` sums `rrset_count` strictly across accessible views, `GET /rrsets?view=<name>&include_inherited=true` never leaks records or record groups inherited from the default view, and `GET /history` omits batches from hidden views, `@default`, and DNSSEC.
- **Restricted tokens:** tokens with `acme_only: true` are refused with `403 credential_not_accepted` on all view routes and `?view=`; tokens with granular `rules` without explicit `views` are refused with `403 forbidden`. Tokens with an explicit `views` map can only read/edit their permitted views.

Create a view for an internal network:

```sh
curl -X POST https://ns1.example.net/api/v1/zones/example.com/views \
  -H "Authorization: Bearer $UDNS_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{
    "name": "internal",
    "priority": 10,
    "networks": ["192.0.2.0/24", "2001:db8::/32"],
    "countries": []
  }'
```

Create a record override in that view:

```sh
curl -X PUT 'https://ns1.example.net/api/v1/zones/example.com/rrsets/app/A?view=internal' \
  -H "Authorization: Bearer $UDNS_TOKEN" \
  -H 'Content-Type: application/json' \
  -H 'If-None-Match: *' \
  -d '{"ttl": 60, "records": ["192.0.2.10"]}'
```

List only the overrides stored in the view:

```sh
curl -H "Authorization: Bearer $UDNS_TOKEN" \
  'https://ns1.example.net/api/v1/zones/example.com/rrsets?view=internal'
```

Update or delete a view using its `ETag` version in `If-Match`:

```sh
curl -X PUT https://ns1.example.net/api/v1/zones/example.com/views/internal \
  -H "Authorization: Bearer $UDNS_TOKEN" \
  -H 'Content-Type: application/json' \
  -H 'If-Match: "019c14182c00000000a1b2c3d4e5f607"' \
  -d '{"priority": 5, "networks": ["192.0.2.0/24"], "countries": ["BR"]}'

curl -X DELETE https://ns1.example.net/api/v1/zones/example.com/views/internal \
  -H "Authorization: Bearer $UDNS_TOKEN" \
  -H 'If-Match: "019c14182e00000000a1b2c3d4e5f607"'
```

All view lifecycle actions are recorded in the audit log (`view.create`, `view.update`, `view.delete`). See [API](api.md#views) for full route and error details.
