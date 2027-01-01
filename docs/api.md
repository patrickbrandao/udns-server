# API

The HTTP API administers everything that the [web interface](web-interface.md) does, which has no other way in. Its
contract is [`openapi.yaml`](../openapi.yaml), in OpenAPI 3.1: every route, field, limit and error is there, with
examples. A running server gives the contract of its own version, in JSON, at `/api/v1/openapi.json`, without a
credential.

## Where it listens

The API is on `http.listen`, optionally on a local Unix domain socket (`http.unix_socket`, `0600`), and, with a
certificate, on `https.listen`:

| Installation | Configuration |
|---|---|
| HTTPS in the server itself | `https.cert_file` and `https.key_file` (checked every minute and immediately on `SIGHUP`; a new certificate needs no restart, and a wrong one leaves the one in use), or automatic ACME with `https.acme.enabled: true` and `https.acme.accept_terms: true` (HTTP-01 on `http.listen` and/or TLS-ALPN-01 on `https.listen`) |
| Behind a reverse proxy | `http.trusted_proxies` with the addresses of the proxy, which sends `X-Forwarded-For` and `X-Forwarded-Proto` (or `http.unix_socket` for a local reverse proxy over a Unix domain socket) |
| HTTP only | for the machine itself |

**Passwords, sessions and tokens need a connection that nobody can read.** Over HTTP they are refused with 403 and the
code `insecure_connection`, before anything is checked, except from the machine itself (a loopback address without
`X-Forwarded-*`) and from a proxy of the list that says that its client used HTTPS. A token that was sent like this has
crossed the network in the open: delete it.

The address of the client, which the limits, the log and the failed logins use, is the one of the connection. From a
proxy of the list, it is the last address of `X-Forwarded-For` that is not of another proxy of the list. What comes from
anybody else in these headers is ignored, and what cannot be read in them counts as the proxy itself, over HTTP.

Two cases of a proxy in the machine of the server:

> **A proxy in the same machine has to send a forwarding header.** One that sends none of them makes every client look like
> the machine itself: passwords, sessions and tokens are then accepted over HTTP, also from a client that reached the proxy
> over HTTP. Make it send `X-Forwarded-For` and `X-Forwarded-Proto`, and put its address in `http.trusted_proxies`.

With `127.0.0.1` in `http.trusted_proxies`, whatever comes from it is taken for the proxy: a request made in the machine
itself, such as with `curl http://127.0.0.1`, is refused with `insecure_connection` unless it has
`X-Forwarded-Proto: https`. Use HTTPS there.

In Docker, a connection to a published port reaches the server from the address of the Docker network, and not from the
machine itself. Use HTTPS or a proxy there too.

## The first request

Create a token in **Your account**, in the web interface, and send it in `Authorization`:

```sh
curl -H "Authorization: Bearer $UDNS_TOKEN" https://ns1.example.net/api/v1/zones
```

- A token may have a role lower than the one of its account, a list of zones and an end. It never does more than its
  account can do at that moment.
- A token restricted to ACME challenges reads the zones of its list and changes only the TXT records of the challenge
  ([routes](#what-each-route-asks-for) with `x-acme-token`).
- A token does not change who has access: creating, changing and deleting accounts, permissions and tokens, and
  changing passwords, take a session. With a token, the answer is 403 with `credential_not_accepted`. Reading accounts,
  permissions and TSIG keys takes a token too. Key-management operations for `specs/020` keys (DNSSEC key import, TSIG
  create/import/update/rotate/delete, managed server TLS/ACME, local system keys, and all write key tools in MCP including
  `manage_dnssec`) require an explicit opt-in `manage_keys: true` flag on API tokens by default (controlled by
  `keys.require_special_token_capability: true`, configurable); private key export (`POST .../export`) additionally
  requires `export_private_keys: true` on tokens under `keys.require_special_token_capability: true`, and requires recent
  web-session password confirmation (`POST /session/reauthenticate`, valid for 5 minutes; `403 reauth_required`
  otherwise) only when `keys.require_reauth_for_download: true` (default `false`; `POST /keys/system/rotate-master-key`
  always requires reauthentication on web sessions).
- The limit is 20 requests per second for each token or session. Beyond it the answer is 429, with the seconds to wait
  in `Retry-After`. Without a credential it is for each address, or for each /56 network in IPv6.

The browser uses a session instead: `POST /session` gives the cookie `__Host-udns-session`. Requests with the cookie
that change something need the header `X-UDNS-Request: web`, which a page of another site cannot send, and so do signing
in and signing out, with a cookie or without one. A request with a session may also send `X-UDNS-Account` with the user
name that the page expects the session to belong to (percent-encoded in UTF-8 when it has non-ASCII characters, compared
in NFC and lower case as in sign-in): if the session belongs to another account, the server refuses with 401 and
`wrong_account`, without changing anything. The header is optional, ignored with a token, and never counts as a
credential. When a request has a token and a cookie, only the token counts.

## Names and values

- The name of a record set is relative to its zone: `www`, or `@` for the zone itself. The other names are complete.
- Inside the data of a record, as in `MX` or `CNAME`, a complete name **ends in a dot**: `10 mail.example.com.`.
  Without it, the name is relative to the zone, as in a zone file. Answers always have the dot. [DNS protocol](dns.md)
  has the format of each type.
- The name servers and the contact of a new zone need the final dot. The contact is the mailbox as a name:
  `first.last@example.net` is written `first\.last.example.net.`. The rest of the SOA record has usual values, and can
  be changed as any other set.
- Types are in capital letters: `AAAA`, and not `aaaa`.
- A `TXT` with spaces needs quotes: `"v=spf1 -all"`. Without them it is several strings, which are read together without
  the spaces; the answer has a warning.
- The slash of a zone such as `0/25.2.0.192.in-addr.arpa` goes in the address as `%2F`. Behind a proxy that refuses
  it, use `%5C047`, the same slash in the escape of DNS.
- The server sets the serial of the SOA record. The one that you send is ignored, and it is 0 in the history and in what
  an edit changed.
- Instants are in UTC: `2026-01-31T12:00:00Z`.
- A field without a value is `null`, and is never left out. A field or a parameter that the contract does not have is
  refused, so a typing mistake is never ignored.

## Changing without overwriting others

Every item has a `version`. Read the item, and send its version back with the change:

```sh
curl -X PUT https://ns1.example.net/api/v1/zones/example.com/rrsets/www/A \
  -H "Authorization: Bearer $UDNS_TOKEN" -H 'Content-Type: application/json' \
  -H 'If-Match: "019c14182c00000000a1b2c3d4e5f607"' \
  -d '{"ttl": 300, "records": ["192.0.2.1"]}'
```

| To | Send | If somebody was first |
|---|---|---|
| change or delete an item | `If-Match` with its version, in quotes (the header `ETag` of the answer) | 412, with the current value in `current` |
| create a record set or a permission with `PUT` | `If-None-Match: *` | 412, with the value that exists in `current` |
| change several record sets at once | in each change of `POST /zones/{zone}/batches`, its `version`, or `null` for a new set | 412, with the list `conflicts`; nothing is written |
| restore | `If-Match` with the `content_version` that the dry run gave | 412, with the zone in `current` |

Without a version the answer is 428. A zone has two versions: `version` is of the zone itself, and `content_version`
changes with anything in it.

`dry_run=true`, in batches and restorations, writes nothing and says what would change and, in `problems`, what the zone
would have wrong, which refuses the change. What is wrong in the request itself is an error also here. The result of a
change also has `warnings`, which refuse nothing.

A set that is not in the answers of the DNS has `active: false`, with the reason: another one took its place in a
simultaneous edit of two servers, or this version of the server does not accept it.
[Storage](storage.md#changes-versions-and-batches) explains both.

### Views

Named views serve different answers for a zone depending on client IP networks or GeoIP countries (see [Views and GeoIP](views.md)):

- `GET /zones/{zone}/views` lists **exclusively** the named views of the zone in which the caller holds at least `viewer` ordered by `(priority ASC, name ASC)` (never exposing hidden views or hidden record groups).
- `POST /zones/{zone}/views` creates a named view (`name`, `priority` `1..10000`, `networks` and/or `countries`; requires `manage_views` capability and respects tenant `max_views_per_zone` quota). Returns `201 Created` with `ETag`, `409 name_in_use` if the name exists, `409 quota_exceeded` on tenant quota breach, or `409 limit_reached` at 32 views.
- `GET /zones/{zone}/views/{view}` returns one named view and its `ETag` (`404 not_found` if hidden from the caller).
- `PUT /zones/{zone}/views/{view}` updates `priority`, `networks`, `countries`, `private`, and/or `record_groups` with `If-Match` (`412 version_conflict` with `current` if changed; requires `manage_views`).
- `DELETE /zones/{zone}/views/{view}` deletes the view and all of its record overrides with `If-Match` (requires `manage_views`).
- Record, history, restore, import, and export routes (`GET /zones/{zone}/rrsets`, `GET/PUT/DELETE /zones/{zone}/rrsets/{name}/{type}`, `POST /zones/{zone}/batches`, `GET /zones/{zone}/history`, `POST /zones/{zone}/restore`, `POST /zones/{zone}/import`, `GET /zones/{zone}/export`) accept an optional `?view=<name>` query parameter. Omitting `view` operates on the default view (answering `403 view_access_denied` when the caller has `none` on `@default` but can see at least one named view); requesting a hidden named view answers `404 not_found`. Overriding `SOA` or DNSSEC record types in a named view is refused with `422 invalid_request`.
- Tokens restricted to ACME challenges (`acme_only`) are refused with `403 credential_not_accepted` on all `/views` routes and whenever `?view=` is passed; tokens restricted by granular `rules` (F11) without explicit `views` operate only on the default view and are refused with `403 forbidden` on all `/views` routes and whenever `?view=` is passed (before checking view existence, preventing enumeration of named or `private` views).
- `GET /status` always includes `geoip` (`{ configured, loaded, updated_at }`) and emits the `geoip_unavailable` warning to administrators when at least one zone has a country-based view while no GeoIP database is loaded.

### Multi-tenancy, granular permissions, and tenants

The contract (`openapi.yaml`, 163 operations and 64 problem codes) exposes granular zone/view permissions, per-group permissions, optional Tenants (`specs/022`, `D-0070`), unified private key management (`specs/020`, `D-0071`), dynamic `$GENERATE` synthesis (`specs/023`, `D-0072`), scalable domain tree navigation, numbered pagination / `all` mode, and global RE2 search (`specs/024`), and automatic zone/record TLS certificates with a managed asymmetric and Post-Quantum Cryptography (PQC) key vault (`specs/025`, `D-0074`):

- **Zone & view permissions:** `GET /users/{user}/permissions`, `GET /users/{user}/permissions/{zone}`, `PUT /users/{user}/permissions/{zone}`, and `DELETE /users/{user}/permissions/{zone}` manage `role` (`none`, `viewer`, `editor`, `zone_admin`), `views_mode` (`all` or `explicit`), `views` (`[{view, role}]`), `capabilities`, and `record_rules`. Accessible to Global Administrators and to `tenant_admin` callers exclusively for accounts and zones within their own tenant.
- **Record group permissions:** `GET /users/{user}/group-permissions`, `GET /users/{user}/group-permissions/{group}`, `PUT /users/{user}/group-permissions/{group}`, and `DELETE /users/{user}/group-permissions/{group}` manage `viewer`, `editor`, and `group_admin` roles per record group.
- **Tenants & members:** `GET /tenants`, `POST /tenants`, `GET /tenants/{tenant}`, `PUT /tenants/{tenant}`, `DELETE /tenants/{tenant}` (optional `?force=true` removes members when no zones or record groups are assigned, otherwise `409 tenant_in_use`), plus `GET /tenants/{tenant}/members`, `GET /tenants/{tenant}/members/{user}`, `PUT /tenants/{tenant}/members/{user}`, and `DELETE /tenants/{tenant}/members/{user}` (`tenant_viewer`, `tenant_editor`, `tenant_admin`).
- **Session & zone metadata:** `GET /me` includes `tenants` and `accessible_group_count`; `GET /zones` and `GET /zones/{zone}` include `tenant_id`, `default_view_role`, `accessible_views`, and effective `capabilities` (when `default_view_role` is `null`, `rrset_count` sums only the caller's `accessible_views` and never exposes default-view counts, stale challenges, or default-view groups); `POST /zones` and `POST /record-groups` accept optional `tenant_id` and allow `tenant_admin` creation within tenant quotas (`409 quota_exceeded`) and `allowed_zone_suffixes` (`403 zone_suffix_forbidden`); `PUT /zones/{zone}/options` and `PUT /record-groups/{group}` allow Global Administrators to reassign `tenant_id`.
- **Extended token scopes:** `POST /tokens` accepts optional `views` (`[{zone, views}]`), `all_record_groups`, `record_groups`, `capabilities`, `role: "zone_admin"`, empty `zones: []` (for group-only tokens), and opt-in key capabilities `manage_keys` and `export_private_keys` (both `false` by default).
- **New problem codes:** `view_access_denied` (`403`), `zone_suffix_forbidden` (`403`), `quota_exceeded` (`409`), and `tenant_in_use` (`409`).

### Record groups

Reusable Record Groups (`specs/021`, `D-0069`) store normalized sets of relative DNS records (`@`, `www`, `_dmarc`, `*`) once and compose them dynamically into up to 32 ordered groups per primary zone or named view (with `{{zone}}` and `{{zone_fqdn}}` placeholder expansion, optional multi-value `merge: true`, and per-RRset `override_groups: true`):

- `GET /record-groups` lists reusable record groups (`search`, `cursor`, `limit`) strictly filtered to groups the caller has explicit permission to view (via `KindGroupPermission`, tenant membership, or Global Administrator).
- `POST /record-groups` creates a record group (`name`, optional `description`, `disabled`, `allow_apex_ns`, `tenant_id`; global `administrator` or `tenant_admin` within `max_record_groups`, returns `201 Created` with `ETag`, `409 name_in_use`, or `409 quota_exceeded`).
- `GET /record-groups/{group}` returns metadata, `tenant_id`, `rrset_count`, `inactive_rrset_count`, caller-visible `zone_count`, `version`, `content_version`, and `ETag` (`group_viewer` minimum; `404 not_found` without permission).
- `PUT /record-groups/{group}` updates `description`, `disabled`, `allow_apex_ns`, and (Global Admin only) `tenant_id` with `If-Match` (`412 version_conflict` with `current`; `group_admin`, `tenant_admin`, or global `administrator`).
- `DELETE /record-groups/{group}` deletes a group with `If-Match` (`group_admin`, `tenant_admin`, or global `administrator`). Refuses with `409 group_in_use` (returning `zone_count` and visible linked `zones`) when attached unless `?force=true` is passed to detach from all linked zones/views atomically.
- `GET /record-groups/{group}/rrsets`, `PUT /record-groups/{group}/rrsets/{name}/{type}`, `DELETE /record-groups/{group}/rrsets/{name}/{type}`, and `POST /record-groups/{group}/batches` (supporting `?dry_run=true`) manage group RRsets (`group_editor` minimum for writes; `SOA` is forbidden; apex `@` `NS` requires `allow_apex_ns: true`, otherwise `422 group_apex_ns_forbidden`; `merge: true` on `CNAME`/`DNAME`/`SOA` returns `422 group_merge_singleton`). Batch and single-RRset responses report `impacted_zones_count` and filter `impacted_zones` and warnings strictly to zones/views visible to the caller (`D-0067`).
- `GET /record-groups/{group}/zones` lists linked zones and named views filtered strictly to `(zone, view)` targets visible to the caller (`group_viewer`).
- `POST /record-groups/{group}/attach` and `POST /record-groups/{group}/detach` attach (with optional `position` `0..31`) or detach (with optional `materialize: true` to copy effective records into each target's own RRsets atomically) one or more primary zones/views (`group_viewer` on the group plus `manage_groups_binding` on each target; returns `404 not_found` for invisible groups/zones/views, `403 forbidden` for read-only targets, `403 view_access_denied` when `@default` is denied, `409 zone_read_only` for secondary/catalog/alias zones, `409 duplicate_record_group` on duplicates, `422 too_many_record_groups` above 32).
- `GET /record-groups/{group}/history` and `POST /record-groups/{group}/restore` (with `?dry_run=true` and `If-Match` against `content_version`) expose full group history and point-in-time restoration.
- `GET /zones/{zone}` and `GET/POST/PUT /zones/{zone}/views*` expose `record_groups`, `group_warnings`, `generate_rule_count`, and `generate_warnings`; `PUT /zones/{zone}/options` and `POST/PUT /zones/{zone}/views*` accept `record_groups` (preserving existing `record_groups` on `PUT /zones/{zone}/views/{view}` when omitted); `GET /zones/{zone}/rrsets?include_inherited=true` returns composed direct, inherited, merged, and overridden records with `origin`, `source_group`, `merged_from`, `overridden`, `merge`, and `override_groups` (default `false` for backward compatibility; refused for `acme_only` and granular `rules` tokens); `PUT /zones/{zone}/rrsets/{name}/{type}` and `POST /zones/{zone}/batches` accept `override_groups: true`.

### Dynamic `$GENERATE` rules

Dynamic `$GENERATE` rules (`specs/023`, `D-0072`) synthesize forward (`A`, `AAAA`, `CNAME`, `NS`, `TXT`, `DNAME`) and reverse (`PTR`) answers in O(1) without expanding ranges into SQLite, supporting BIND `$GENERATE` range syntax (`mode: "range"`), CIDR templates (`mode: "cidr"` for IPv4 and IPv6), optional bidirectional forward↔reverse pairing (`linked_pair: true`), on-the-fly DNSSEC signing (including coexistence with legacy `auto_ptr`), and strict explicit-record precedence:

- `GET /zones/{zone}/generate` (optional `?view=`) lists own rules and inherited paired rules (`inherited_pair: true`) together with operational `warnings` (requires `viewer` on the zone/view, respecting `views_mode: "explicit"`). Under `D-0067` cross-tenant isolation, `source_zone`, `source_view`, `linked_zone`, `linked_view`, `version`, and foreign warning identifiers are omitted whenever the caller lacks read access to the source or target zone/view.
- `POST /zones/{zone}/generate` (optional `?view=` or body `view`, optional `?dry_run=true` or body `dry_run: true`) creates a rule (up to 128 per zone/view; `409 limit_reached` when full) from either structured fields or a raw BIND `directive: "$GENERATE ..."` line. Requires `editor` on the zone/view plus the `manage_generate` capability (`administrator`, `zone_admin`, `tenant_admin`, or `editor` with `manage_generate: true`). When `linked_pair: true`, also requires `editor` + `manage_generate` on the paired zone/view (`404 not_found` anti-oracle when missing or out of scope). With `dry_run: true`, validates without writing and returns the first 5 and last 5 synthesized samples on both sides (`samples` and `paired_samples`).
- `PUT /zones/{zone}/generate/{id}` (optional `?view=`, `If-Match` required) updates an own rule with optimistic concurrency (`412 version_conflict` with `current`; requires `editor` + `manage_generate`, and paired zone access when `linked_pair: true`).
- `DELETE /zones/{zone}/generate/{id}` (optional `?view=`, `If-Match` optional) deletes an own rule (`204 No Content`; requires `editor` + `manage_generate`).
- `POST /zones/{zone}/generate/preview` (optional `?view=`) simulates exact runtime lookup precedence against the live zone/view snapshot for a `qname` and/or `ip` (plus optional `type` and optional unsaved `candidate` rule), reporting `source` (`explicit`, `generate`, `auto_ptr`, `wildcard`, `ent`, `nxdomain`), `rrsets`, `matched_rule_id`, `inherited_pair`, `override_active`, `paired_override_suppressed`, and `paired_preview` (omitted when the paired zone/view is out of scope).
- **BIND import & export:** `POST /zones/{zone}/import` accepts `generate_mode: "dynamic"` (default; commits `$GENERATE` directives atomically as dynamic rules and requires `manage_generate`) or `"expand"` (expands up to 4096 static records) and returns `generate_rules`. `GET /zones/{zone}/export` emits active own `$GENERATE` directives alongside explicit RRsets.
- **`auto_ptr` + DNSSEC:** `auto_ptr` may be enabled and updated on DNSSEC-signed reverse zones (answers are signed on-the-fly with LRU caching); operational warnings appear in `generate_warnings`.

### Domain tree navigation and global search

Lazy domain tree routes and global cross-zone record search (`specs/024`) let operators and clients navigate large deployments without downloading entire zones up front:

- **`GET /tree`** (optional `?include_disabled=true|false`): returns the lazy virtual TLD hierarchy (`tlds[]`, grouping reverse zones under `in-addr.arpa` / `ip6.arpa` and forward zones under their rightmost label, nesting hosted `subzones[]` under their visible parent zone up to 5 levels) together with visible `record_groups[]`, `total_zones`, and `total_groups`. Empty TLDs, hidden zones/views, and hidden record groups are omitted completely, and `zone_count` on each record group counts only `(zone, view)` targets visible to the caller. Refused for `acme_only` tokens (`403 credential_not_accepted`) and granular `rules` tokens (`403 forbidden`).
- **`GET /tree/zone/{zone}`** (optional `?view=`, `?prefix=`, `?depth=1..4`, `?include_inherited=true|false`, `?include_disabled=true|false`, `?limit=1..1000`, `?cursor=`): returns caller-visible `views[]`, `linked_groups[]`, `generate_rule_count`, and the lazy subdomain `branch` (`children[]` up to depth 4, `records[]`, `total_children`, `next_cursor`) for a zone or named view. Returns `404 not_found` for hidden or missing zones/views and `403 view_access_denied` when `@default` is denied (`views_mode: "explicit"`), enforcing account-level `record_rules` and `D-0067` isolation.
- **`GET /tree/group/{group}`** (optional `?include_disabled=true|false`, `?limit=1..1000`, `?cursor=`): returns group metadata, paginated `records[]` (`total_records`, `next_cursor`), and caller-visible `linked_zones[]` for a record group (`404 not_found` when missing or unauthorized).
- **`GET /search/records`**: searches DNS records across all authorized zones, views, and record groups with `q` (`1..255` UTF-8 characters), `match` (`auto` default, `exact`, `substring`, `wildcard`, or RE2 `regex`), `scope` (`name` default, `value`, or `both`), and optional filters `type`, `zone`, `view` (`@default` or named view), `source` (`all` default, `direct`, `group`, or `generate`), `include_disabled` (`true` default or `false`), plus pagination (`page`/`per_page` `1..500`, default `50`, or `cursor`/`limit` mutually exclusive with `page`). Authorized `(zone, view)` pairs and record groups are pre-filtered before execution, so filtering by an out-of-scope or non-existent `zone` or `view` returns `200 OK` with `items: []` and `total_count: 0` (zero oracle). Matches are capped at `5,000` (`truncated: true`) with a 2-second execution timeout, apply `D-0067` rule ID sanitization, and return `422 invalid_regex` for invalid RE2 patterns without echoing the input. Refused for `acme_only` (`403 credential_not_accepted`) and granular `rules` tokens (`403 forbidden`).

### History and restoration

`GET /zones/{zone}/history` has who changed what, from where and when, with the values before and after. A change with
`applied: false` lost to another one. TSIG keys and permissions are not there. If the zone was deleted and created
again, only administrators see what is from before it.

To restore, ask for a dry run first, read it, and send its `content_version` in `If-Match`:

```sh
curl -X POST 'https://ns1.example.net/api/v1/zones/example.com/restore?dry_run=true' \
  -H "Authorization: Bearer $UDNS_TOKEN" -H 'Content-Type: application/json' \
  -d '{"scope": "batch", "batch": "019c14182c00000000a1b2c3d4e5f607"}'
```

The warnings say which later changes it takes away, and what does not come back: keys, permissions and settings stay as
they are. [Restoring](storage.md#restoring) has the rules.

### DNSSEC

`GET /zones/{zone}/dnssec` has the state, the keys (including `id`, `key_tag`, `algorithm`, `key_bits`, `state`, and
`private_status`), the DS for the registrar, what is missing (`next_step`), until when the server waits, and the actions
that apply now. `POST /zones/{zone}/dnssec/{action}` takes one of them, with the `version` of the state in `If-Match`,
and requires `manage_dnssec` (web session or API token, preserving backward compatibility with pre-F20 tokens).

- `POST /zones/{zone}/dnssec/keys/import` (with `If-Match`) imports an existing DNSSEC CSK private key in PEM (PKCS#8,
  PBES2 encrypted PKCS#8 with `passphrase`, SEC1, or PKCS#1) or BIND v1.3 `.private` format (algorithms `8`, `10`, `13`,
  `14`, `15`, `16`; RSA `2048`/`3072`/`4096`) for initial migration (`mode: "import"`, optional
  `ds_already_published: true` and `denial`) or zero-downtime rollover (`mode: "roll_import"`). Requires `manage_dnssec`
  plus `manage_keys: true` on API tokens when `keys.require_special_token_capability: true` (default). Rejects `key_tag` collisions with `409 key_tag_collision`.
- `POST /zones/{zone}/dnssec/keys/{key}/export` exports a zone's DNSSEC private key in `pkcs8_pem` (plaintext default
  when `keys.require_encrypted_export: false`), `pkcs8_encrypted_pem` (required with a passphrase of at least 12
  characters when `keys.require_encrypted_export: true`), or `bind_private` (`.private` + `.key`). Requires
  `manage_dnssec`, plus `export_private_keys: true` on API tokens when `keys.require_special_token_capability: true`
  (default) and recent web-session password confirmation (`POST /session/reauthenticate`, `403 reauth_required`
  otherwise) when `keys.require_reauth_for_download: true` (default `false`). Returns `Cache-Control: no-store` and
  `Pragma: no-cache`, and records a `security` audit event without logging private key material.

[DNSSEC](dnssec.md#with-the-api) has the whole process.

### TSIG keys

`GET /zones/{zone}/tsig-keys` lists the keys of a zone in the order of their names (editor or administrator, with a
session or a non-ACME token) and never includes secrets; each item includes `allow_transfer_eligible` and
`private_status`. Creating/importing (`POST /zones/{zone}/tsig-keys`), updating scope (`PUT /zones/{zone}/tsig-keys/{key}`
with `If-Match`), rotating the secret (`POST /zones/{zone}/tsig-keys/{key}/rotate` with `If-Match`), and deleting
(`DELETE /zones/{zone}/tsig-keys/{key}` with `If-Match`) require `manage_tsig` (web session or API token with
`manage_keys: true`).

- **Generate or import:** `POST /zones/{zone}/tsig-keys` generates a random secret by default (32 bytes for
  `hmac-sha256`, 64 bytes for `hmac-sha512`), or imports an existing key via Base64 `secret` or a BIND `key "..." { ... };`
  stanza in `bind_conf` (enforcing RFC 8945 §8 minimum sizes: `>= 32 B` for `hmac-sha256`, `>= 64 B` for `hmac-sha512`;
  `secret` and `bind_conf` are mutually exclusive). Responses returning secrets always set `Cache-Control: no-store` and
  `Pragma: no-cache`.
- **Update scope and rotate:** `PUT /zones/{zone}/tsig-keys/{key}` updates `expires_at`, `acme_only`, `acme_name`, and
  `rules` atomically and refreshes the in-memory TSIG cache immediately (`D-0067`). `POST /zones/{zone}/tsig-keys/{key}/rotate`
  atomically replaces the secret (generated when `secret` is `null`, or imported via `secret` / `bind_conf`), refreshes
  the TSIG cache, and returns the new secret once.
- **Controlled export:** `POST /zones/{zone}/tsig-keys/{key}/export` exports a key's secret as `base64` (default) or a
  BIND `bind_conf` stanza. Requires `manage_tsig`, plus `export_private_keys: true` on API tokens when
  `keys.require_special_token_capability: true` (default) and recent web-session reauthentication (`403 reauth_required`)
  when `keys.require_reauth_for_download: true` (default `false`), sets `Cache-Control: no-store` and
  `Pragma: no-cache`, and records a `security` audit event.

Key names are single DNS labels unique within the zone (409 `name_in_use`, at most 100 keys per zone with 409 `limit_reached`);
the full DNS UPDATE key name is `<name>.<zone>`. Setting `acme_only: true` restricts the key to `_acme-challenge` TXT records,
optionally narrowed to `acme_name` within the zone, and prevents the key from being used for zone transfers (`AXFR`/`IXFR`/`XoT`/`XoQ`),
`EDNS EXPIRE`, or `DNS NOTIFY`; setting granular `rules` (F11) likewise restricts the key to DNS UPDATE records matching its rules
and prevents its use for zone transfers, `EDNS EXPIRE`, or `DNS NOTIFY`. `POST /zones` refuses any TSIG key references (`D-0067`) —
create the zone first, create an unrestricted TSIG key (`acme_only: false` and without `rules`), and then attach it via
`PUT /zones/{zone}/transfer`. `PUT /zones/{zone}/transfer` only accepts unrestricted TSIG keys (`acme_only: false` and without
`rules`) belonging to the target zone (or, for catalog-managed `secondary` zones, to their existing `owner_catalog`
`secondary_catalog` zone), returning `422 invalid_request` without revealing keys of other zones. Deactivating a key's owner
account or revoking/downgrading its `Editor` permission on the zone immediately invalidates the key across all DNS operations.
See [ACME DNS-01 and DNS UPDATE](acme.md) and [Zone transfers](transfers.md) for client examples.

### Private key management (`/keys`) and session reauthentication

Unified private key management (`specs/020`, `D-0071`) adds inventory, server TLS/ACME, local system key operations, and
session reauthentication:

- **Reauthentication (`POST /session/reauthenticate`):** confirms the active web session's current password and grants a
  5-minute window (`reauthenticated_until`) always required before `master.key` rotation and required before private key
  downloads/exports (`POST .../export`, `.../bundle`, `.../files/privkey.pem`, `.../private`) when
  `keys.require_reauth_for_download: true` (default `false`; `403 reauth_required` otherwise). The password is never
  logged or echoed.
- **Scoped inventories:**
  - `GET /keys`: aggregate counts and non-sensitive status for DNSSEC and TSIG keys across zones visible to the caller;
    `tls` and `system` sections are populated only for unrestricted Global Administrators (`null` otherwise).
  - `GET /keys/dnssec`: paginated global DNSSEC key inventory filtered strictly to visible zones (optional `?zone=`).
  - `GET /keys/tsig`: paginated global TSIG key inventory filtered strictly to zones where the caller holds `manage_tsig`
    access (optional `?zone=`, never includes secrets).
- **Server TLS and ACME (`/keys/tls*`, unrestricted Global Administrator only):**
  - `GET /keys/tls`: reports active certificate source (`managed`, `acme`, `file`, `none`), subject, SANs, issuer,
    validity, key algorithm/bits, SHA-256 fingerprint, chain PEM, pending CSR metadata, and ACME account status.
  - `PUT /keys/tls/certificate`: installs a managed PEM certificate + private key (unencrypted or PBES2 encrypted with
    `passphrase`), or completes an active server-generated CSR (`complete_csr: true`), persisting under `<data_dir>/tls/`
    encrypted with `master.key` and hot-reloading HTTPS, DoH (HTTP/1.1, HTTP/2, HTTP/3), DoT, DoQ, XoT, and XoQ with
    zero dropped connections (`manage_keys: true` required on tokens).
  - `POST /keys/tls/csr` and `DELETE /keys/tls/csr`: generate or cancel a pending server-side TLS private key and PKCS#10
    CSR (`ecdsa-p256`, `ecdsa-p384`, `ed25519`, `rsa-2048`, `rsa-3072`, `rsa-4096`; pending keys expire automatically
    after 30 days in daily retention cleanup).
  - `POST /keys/tls/export`: exports the server TLS (`target: "tls"`) or ACME account (`target: "acme"`) private key in
    `pkcs8_pem` (plaintext default when `keys.require_encrypted_export: false`) or `pkcs8_encrypted_pem` (required with
    a passphrase of at least 12 characters when `keys.require_encrypted_export: true`). Requires `export_private_keys: true`
    on API tokens when `keys.require_special_token_capability: true` (default) and recent web-session reauthentication
    when `keys.require_reauth_for_download: true` (default `false`); sets `Cache-Control: no-store` and `Pragma: no-cache`.
  - `POST /keys/tls/acme/renew` and `POST /keys/tls/acme/roll-account-key`: trigger immediate ACME certificate renewal or
    RFC 8555 §7.3.5 `keyChange` account key rollover (`409 acme_not_configured` when ACME is not enabled).
- **Local system keys (`/keys/system*`, unrestricted Global Administrator only):**
  - `GET /keys/system`: reports non-sensitive metadata for `master.key` (fingerprint, rotation timestamp, encrypted secret
    count, 24-hour backup recency), `backup.key` (`configured`, `source`, truncated SHA-256 verifier fingerprint), and
    `sync.group_secret` (`configured`, `source`, `has_previous`, current vs previous peer counts, `writable: false`). Raw
    values of `backup.key` and `sync.group_secret` are never returned.
  - `POST /keys/system/generate-secret`: generates 32 cryptographic random bytes once in hexadecimal and Base64 for use
    as `backup.key` or `sync.group_secret` (`Cache-Control: no-store`, `Pragma: no-cache`, never stored or logged).
  - `POST /keys/system/rotate-master-key`: requires `confirm: true`, a recent backup within 24 hours (or `force: true`),
    and recent web-session reauthentication or a Global Admin token (`manage_keys: true` required when
    `keys.require_special_token_capability: true`, default). Atomically re-encrypts all
    SQLite private secrets and `<data_dir>/tls/*.key.enc` files under a new random or supplied (`new_key`, 64 hex)
    `master.key` with fsync + rename and zeroes the previous key in memory (`409 read_only_secret_source` if read-only).
- **New problem codes:** `reauth_required` (`403`), `key_tag_collision` (`409`), `read_only_secret_source` (`409`),
  `tls_not_configured` (`409`), `acme_not_configured` (`409`), and `no_pending_csr` (`409`). All key mutations and
  exports record a `security` audit event and never log private key material, passphrases, or secrets.

### Zone certificates and managed asymmetric / PQC keys (F23)

See [Zone certificates and PQC managed keys](zone-certificates.md) for architecture, algorithm suite, and CLI pull
workflows. The OpenAPI contract (`163` operations, `64` problem codes) exposes:

- **Primary zone certificate shortcut (`/zones/{zone}/certificate*`):**
  - `GET /zones/{zone}/certificate` (metadata, status, SANs, SHA-256 hashes, ARI window, ETag; supports `If-None-Match` -> `304`)
  - `GET /zones/{zone}/certificate/bundle` (complete JSON bundle with `private_key`, `public_key`, `certificate`, `intermediate`, `fullchain`, `sha256sums`, `hashes`, `etag`; `If-None-Match` -> `304`; `Cache-Control: no-store`, `Pragma: no-cache`; optional `?pqc_format=seed|expanded|both`, `?encrypted=true` + `X-UDNS-Export-Passphrase`)
  - `GET /zones/{zone}/certificate/files/{file}` (raw artifact download for `privkey.pem`, `pubkey.pem`, `cert.pem`, `chain.pem`, `fullchain.pem`, `SHA256SUMS`; `If-None-Match` -> `304`)
  - `PUT /zones/{zone}/certificate/config`, `POST /zones/{zone}/certificate/renew`, `POST /zones/{zone}/certificate/revoke`, `PUT /zones/{zone}/certificate/upload`, `DELETE /zones/{zone}/certificate` (`?keep_history=true|false`), `GET /zones/{zone}/certificate/history`, and `GET /zones/{zone}/certificate/history/{version}` (`?include_private=true`)
- **Multi-certificate collection & per-record self-service (`/zones/{zone}/certificates*`):**
  - `GET /zones/{zone}/certificates`, `POST /zones/{zone}/certificates` (create `scope: "record"` certificate), and all per-ID equivalents under `/zones/{zone}/certificates/{cert}*` (`GET`, `PUT`, `DELETE`, `/bundle`, `/files/{file}`, `/renew`, `/revoke`, `/upload`, `/history`, `/history/{version}`).
  - `POST /zones` accepts optional `auto_certificate: boolean`; `GET /zones` and `GET /zones/{zone}` report `dns01_enabled` and `certificate_status`.
  - RRset writes (`PUT /zones/{zone}/rrsets/{name}/{type}`, `POST /zones/{zone}/batches`) accept `auto_certificate`, `certificate_key_id`, `certificate_profile`, and `certificate_extra_sans` in the `@default` view.
- **Managed asymmetric / PQC key vault (`/zones/{zone}/keys*` and `/keys/managed*`):**
  - `GET/POST /zones/{zone}/keys`, `GET/PUT/DELETE /zones/{zone}/keys/{key}`, `POST /zones/{zone}/keys/{key}/rotate`, `GET /zones/{zone}/keys/{key}/versions`, `GET /zones/{zone}/keys/{key}/versions/{version}/private`, `POST /zones/{zone}/keys/{key}/versions/{version}/export`, and `POST /zones/{zone}/keys/{key}/csr`.
  - Global administrator equivalents under `/keys/managed` and `/keys/managed/{key}*`.
- **Global inventory, ACME profiles & shared account rollover:**
  - `GET /keys/zone-certificates` (global scope-filtered inventory + shared ACME account status)
  - `GET /keys/zone-certificates/profiles` (configured ACME profiles without EAB secrets, supported asymmetric/PQC algorithm table, and non-secret key download policy)
  - `POST /keys/zone-certificates/accounts/{profile}/roll-key` (Global Administrator RFC 8555 `keyChange`)
- **Configurable key policy & extended RBAC/quotas:**
  - `GET /me` and `GET /keys` expose non-secret `policy` (`require_reauth_for_download`, `require_encrypted_export`, `zone_certificates_enabled`, `zone_certificates_default_enabled`, `allow_rsa_16384_generate`).
  - Default private key export format for DNSSEC, TLS, zone certificates, and managed keys is plaintext `pkcs8_pem` unless `keys.require_encrypted_export: true` is configured; reauthentication is enforced only when `keys.require_reauth_for_download: true`.
  - Scoped permissions support `manage_certificates` and `download_certificates`; tenants support `quotas.max_zone_certificates`; API tokens support `download_zone_certificates` and `certificates` allowlists.
  - Added 7 problem codes: `zone_certificate_ineligible` (`409`), `zone_certificate_disabled` (`409`), `key_in_use` (`409`), `caa_blocked` (`409`), `delegation_not_ready` (`409`), `cluster_quorum_not_met` (`409`), and `acme_operation_not_supported` (`409`).

### Servers

`GET /servers` lists the servers registered in the group in the order of their names (administrator, session or non-ACME
token), merging the persisted membership with live synchronization state (`self`, `state`, `connected`, `last_confirmed_at`,
`pending_batches`, `lag_ms`, and `warnings`). `DELETE /servers/{server}` removes another server from the group with `If-Match`
(returning 412 with the current server if it changed). Asking a server to remove itself is refused with 409 `own_server`.
See [Synchronization](sync.md) for states, metrics and secret rotation.

### Query logging, debug mode, audit and access log

All operational logging routes require an administrator (session or non-ACME administrator token):

- **Per-zone query logging** (`PUT /zones/{zone}/query-log`): enables or disables synchronized DNS query logging for a
  zone across the group, for 1 to 72 hours (`hours: 1..72`) or indefinitely (`hours: null`). Send the zone `version` in
  `If-Match`. `GET /zones` (`?query_log=true|false`) and `GET /zones/{zone}` report the effective `query_log` state
  (`enabled`, `until`).
- **Server-wide query logging** (`GET /query-log`, `PUT /query-log`) and **debug mode** (`GET /debug`, `PUT /debug`):
  local to this server, with optimistic `ETag`/`If-Match` version checks (412 `version_conflict` with the current state
  when changed). Turning either switch on requires `hours` between `1` and `72`; turning it off requires `hours: null`.
  When debug mode is active, the API emits sanitized request and response debug records without passwords, cookies,
  tokens, or secret bodies. Both switches are also reported in `GET /status` alongside `geoip` status and operational
  warnings (`backup_disabled`, `backup_failed`, `certificate_not_renewed`, `geoip_unavailable`).
- **Logged queries** (`GET /query-log/entries`): reads DNS query log files on this server from newest to oldest with
  optional `zone`, `cursor`, and `limit` filters. Answers 409 `log_unavailable` when `log.query` does not write to files.
- **Export logged queries** (`GET /query-log/export`): exports DNS query log entries in NDJSON (`format=ndjson`, default)
  or CSV (`format=csv`), with optional `zone`, `name`, `type`, `rcode`, `transport`, `since`, `until`, and `limit`
  (1–1000) filters. Answers 409 `log_unavailable` when `log.query` does not write to files.
- **Audit and access logs** (`GET /audit`, `GET /access-log`): list local administrative audit records (accounts,
  passwords, permissions, tokens, TSIG keys, zones, DNSSEC, servers, query-log, and debug changes) and HTTP API access
  records (method, parameterized route, account or `null`, resolved client IP, and HTTP status, without bodies or web UI
  assets) from newest to oldest with optional `account`, `cursor`, and `limit` filters.

## Errors

Errors follow RFC 9457 (`application/problem+json`). Programs decide by `code`; `detail` is for people, and may
change:

```json
{
  "type": "about:blank",
  "title": "Unprocessable Entity",
  "status": 422,
  "code": "invalid_request",
  "detail": "One value is not accepted.",
  "errors": [{ "index": null, "field": "ttl", "name": null, "type": null, "detail": "The TTL must be 2147483647 or less." }]
}
```

The codes are a closed list, `x-problem-codes` in the contract, with the status, the meaning and the other fields of
each one. Three rules are worth knowing:

- **An error with a `code` means that nothing was done**, with one exception, `result_unknown`.
- A zone that your account, or your token, does not see gets the same answer as one that does not exist.
- A change is checked again in its turn to be written. If you lost the permission while it waited, it gets the same 401, 403
  or 404 as if you had lost it before, and nothing is written.
- No error repeats the password, the token or the secret that you sent.

Two errors of DNSSEC do not go away by repeating the request at once:

- `dnssec_waiting`: the action applies from `available_at` on, or that is `null` while the wait has not begun.
- `not_enough_memory`: the signatures of the zone, with the change, do not fit in the
  [memory of the server](dns.md#when-the-memory-is-not-enough). Give it more memory, use NSEC instead of NSEC3 or make the zone smaller. The
  log of the server has the numbers. A dry run signs nothing, so it does not say it.

### When you do not know whether a change was made

It happens with the code `result_unknown` (status 500: the disk failed while the change was being confirmed), and when
no answer comes: the connection broke, the time ended, or a proxy answered by itself, without a `code`. The API never
answers 502 nor 504: these come from whoever is in the middle. After `result_unknown`, the server refuses changes with
`writes_stopped` until it restarts, and then the change is there, whole, or not at all.

Read the item again, or repeat the same request:

| Request | What repeating it does |
|---|---|
| with `If-Match` or a `version` | 412 if the first one worked: `current` has the new value |
| `PUT` with `If-None-Match: *` | 412 if the first one worked. If somebody deleted the item meanwhile, it is created again |
| `DELETE` | 404 if the first one worked |
| `POST /zones`, `POST /users` | 409 (`zone_exists`, `user_exists`) if the first one worked |
| `POST /tokens`, `POST` of a TSIG key | 409 (`name_in_use`) if the first one worked. Its secret is lost: delete it and create another one |
| `POST /zones/{zone}/views`, `POST /record-groups` | 409 (`name_in_use`) if the first one worked |
| `POST /zones/{zone}/dnssec/{action}` | 412 if the first one worked: `current` has the new state |
| `PUT /me/password` | 422 in the field `current_password` if the first one worked |

## Lists

A list has `items` and `next_cursor`. Send the cursor back, with the same filters, to get the next page:

```sh
curl -H "Authorization: Bearer $UDNS_TOKEN" 'https://ns1.example.net/api/v1/zones/example.com/rrsets?limit=1000&cursor=...'
```

- Pages have 100 items, or `limit`, up to 1000. In legacy cursor mode, a page ends before that at about 1 MB, or in zone
  history at about 128 KB or 500 changes (always at least one complete batch). **Only `next_cursor: null` is the end.**
- `GET /zones` (which also accepts `?fields=compact|full`), `GET /zones/{zone}/rrsets`, `GET /record-groups`, and
  `GET /record-groups/{group}/rrsets` additionally support numbered pagination (`page` >= 1 and `per_page` `1..1000`)
  and `all` mode (`per_page=all` or `limit=all`), returning `total_count`, `page`, `per_page`, `total_pages`, and
  `truncated` alongside `next_cursor`. `page` and `cursor` are mutually exclusive (`400 malformed_request`). In `all`
  mode the 1 MB page split is bypassed and up to `api.max_all_items` items are returned (default `10000`, configurable
  `1000..100000`), setting `truncated: true` when `total_count` exceeds the configured cap.
- Pages are not of one instant: what changes between two of them may be missing, but nothing else is, and nothing comes
  twice.
- Filters compare the whole value, without regard to the case of letters. Only `search` finds a part of a name.

## Limits

| What | Limit |
|---|---|
| body of a request | 1 MB; 128 KB in `POST /tools/tlsa-from-pem`; 32 KB in `POST /session`, `PUT /me/password` and `POST /tokens` |
| in-flight body memory budget | 16 MB global / 4 MB per account (authenticated) and 4 MB global / 64 KB per source (unauthenticated), charged incrementally as bytes arrive |
| headers of a request | 16 KB |
| time to send the headers, and the whole request | 10 and 30 seconds (5 seconds for the body of `POST /session`) |
| time for the answer | 50 seconds |
| time until the client has the whole answer | 60 seconds, from the headers of the request (reduced to 5 seconds when the listener exceeds 50% of its connection limit); then it is cut |
| connection without a request | 60 seconds |
| connections to each service | 256, and 64 per client prefix (/32 IPv4 or /56 IPv6), except a proxy of the list. At 256, a new one takes the place of the oldest quiet connection, or—when all are busy—fairly preempts the oldest active connection of the untrusted peer with the highest count (strictly above 1 and above the incoming peer's count; trusted proxies are never preempted while busy); at 64, it is refused |
| requests at the same time | 20 for each token, session or address |
| requests | 20 per second for each token or session, or for each address without a credential |
| items in a page | 1000, or about 1 MB in cursor mode (zone history: about 128 KB or 500 changes, always at least one complete batch); up to `api.max_all_items` (default 10,000, max 100,000) in `per_page=all` / `limit=all` mode; up to 500 per page (5,000 total matches, 2 s timeout) in `GET /search/records` |
| lists of sets, histories, batches and restorations at the same time | 4 in the whole server; the others wait |
| `conflicts` of a batch that was refused | the first ones, up to about 1 MB |
| changes in a batch, and in a restoration | 1000 |
| zones created at once | 256 (up to 250 for `catalog` zones, which create 4 items per zone within the 1000-item batch limit) |
| tokens of an account, TSIG keys of a zone | 100 |
| named views of a zone | 32 (up to 1000 networks and 256 countries per view) |
| record groups per zone or named view | 32 |
| dynamic `$GENERATE` rules per zone or named view | 128 |
| query logging of the server, debug mode | up to 72 hours |

## How long it takes

The goal is 99% of the reads in up to 100 ms, and of the changes in up to 300 ms, with 500 zones and 50,000 records,
in a container with one processor and 256 MB while answering 1000 DNS queries per second. Each edit patches only what
changed in memory, so even a single zone of 50,000 sets meets the goal: in three 30-second rounds, 99% of the reads took
17.1 to 19.1 ms and 99% of the changes took 21.3 to 25.7 ms. To change many sets of a large zone, send one batch rather
than one request per set. [Performance](performance.md) has the full measurements and the benchmark commands.

## What each route asks for

These fields of the contract are for programs, such as the tests that check every route with every role:

| Field | In | Meaning |
|---|---|---|
| `x-minimum-role` | operation | the least role: `none` (no credential), `any` (any account), `viewer`, `editor` or `administrator` |
| `security` | operation | `session`, `token` or both; empty with the role `none` |
| `x-acme-token` | operation | a token restricted to ACME challenges may use it |
| `x-temporary-password` | operation | open to a session that still has to change its temporary password |
| `x-renews-session` | operation | `false` when it does not count as use of the session |
| `x-shows-secret` | operation | the answer has a secret, shown only once (`Cache-Control: no-store`, `Pragma: no-cache`) |
| `x-manage-keys` | operation | API tokens require opt-in `manage_keys: true` (`403 forbidden` otherwise) |
| `x-export-private-keys` | operation | API tokens require opt-in `export_private_keys: true` (`403 forbidden` otherwise) |
| `x-reauth-required` | operation | web sessions require recent password confirmation via `POST /session/reauthenticate` (`403 reauth_required` otherwise) |
| `x-phase` | operation | phase of the plan that brings it |
| `x-codes` | response | the codes that the error may have |
| `x-problem-codes` | contract | the list of codes; `done: unknown` marks the one that does not mean that nothing was done |
| `x-free-text` | schema | any text: whoever shows it must not trust it |
| `x-secret` | schema | never logged, and never repeated in an answer |

In a path that starts with `/zones/{zone}`, the role is the one in that zone. In the others, `administrator` is an
administrator, or a token of one with that role and without a list of zones. `GET /zones` is open to any account,
which gets only the zones that it sees. Cross-zone references in `PUT /zones/{zone}/options` (`alias_of` and
`template`) also require read access (`ReadRecords`) on the target zone and every zone along its transitive
`alias_of`/`template` chain — answering `404 not_found` when any referenced zone is outside the credential's scope or
the target does not exist, without revealing existence or cycles — and only accept active (`disabled: false`) `primary`
target zones. Similarly, `sync_ptr: true` on `A`/`AAAA` edits (`PUT /zones/{zone}/rrsets/{name}/{type}` and
`POST /zones/{zone}/batches`) only targets active (`disabled: false`), non-alias `primary` reverse zones: reverse zones
outside the caller's scope are silently skipped without reading or modifying them (indistinguishable from an unhosted
reverse zone), while a caller that can see the reverse zone without edit permission (such as a `viewer`) receives
`403 forbidden` before any existing `PTR` record is inspected.

## Changing the contract

The contract is public: routes, fields and codes change only with the approval that the
[specifications](../specs/002-organizacao-do-trabalho.md) ask for. After a change to `openapi.yaml`:

```sh
make contract-write
```

It checks the file and writes `internal/api/openapi.json`, which the server embeds; commit both. `make check` does the
same check in the step `contract`, and fails when the two files differ. Each error has the place and the reason.

The checker (`internal/api/contract`) accepts only what it checks, and refuses any other keyword: a rule that nobody
checks would be a promise that nobody keeps.

- **YAML:** one document, without anchors, repeated keys, dates or fractions without quotes.
- **References:** `$ref` to `#/components/...` of the same file, and only `description` beside it. Nothing may be left
  without use.
- **JSON Schema:** `type` (one, or a list of one and `null`), `enum`, `const` (a text), `default`, `oneOf`, `allOf`
  (only to add fields to an object), `properties`, `required`, `additionalProperties` (`true` or `false`), `items`,
  `pattern`, `format` (only `date-time`, in UTC) and the limits `minLength`, `maxLength`, `minimum`, `maximum`,
  `minItems`, `maxItems` and `minProperties`.
- **Every value has a limit:** texts have `maxLength` and one of `enum`, `const`, `format`, `pattern` and
  `x-free-text`; numbers have `minimum` and `maximum`; lists have `maxItems`.
- **Requests** refuse unknown fields (`additionalProperties: false`). **Answers** do not say so in the contract, so
  that a later version may add fields, but the tests refuse a field that the contract does not have.
- **Operations:** the answers that each kind needs (401 and 403 with a credential, 404 with a parameter in the path,
  412 and 428 with `If-Match`, 413, 415 and 422 with a body, and 400, 429, 500 and 503 always), the headers of each
  one, and one answer of success. A `DELETE` answers 204.
- **Examples:** every body has at least one, which follows its schema. An error has a code of its own answer.

Tests of the API use the same package against the real answers: `Contract.Find` gives the operation of a request,
`Contract.Check` compares the answer with the contract, and `Operation.Refusal` says what each role must get.
