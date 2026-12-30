# Web interface

The web interface is the main way for people to administer udns-server. It is compiled into the binary and uses only
the public API under `/api/v1`. It loads nothing from third parties: no fonts, CDNs or telemetry.

The light and dark themes follow the preference of the operating system. Times appear in the time zone of the browser,
with UTC beside them.

## Opening it

Open the address of any server of the group in the browser: `https://ns1.example.net/`. The interface is at `/` of the
HTTP and HTTPS services, and the API that it uses is at `/api/v1`, with the same [ways of
listening](api.md#where-it-listens):

| Installation | Address |
|---|---|
| HTTPS in the server itself, with a certificate | the one of `https.listen` |
| Ports redirected, as Docker does | the port of the host that leads to `https.listen` (2443 in the image) |
| Behind a reverse proxy | the one of the proxy, over HTTPS |

Over HTTP to another machine the page opens, and **the sign-in screen warns and refuses to send the password** when the
browser is not in a secure context (`window.isSecureContext` is false). The server also refuses unencrypted sign-in
requests as a second barrier. The only exception is a browser on the machine of the server itself, at
`http://127.0.0.1/`; a port published by Docker is not one, since the server sees the address of the Docker network.
The server never sends a browser from HTTP to HTTPS: it does not know at which port, or through which proxy, its HTTPS
is seen.

No configuration turns off only the interface. An empty `http.listen` or `https.listen` turns off that service, with the
API in it.

## Trying it with simulated data

To see every screen without a server, run `npm ci` and `npm run dev` in `web/`. Nothing you see there is real, nothing
you change reaches a DNS server, and reloading the page starts again. A yellow notice says so at the top of every page.
The simulated data is not part of the binary.

The sign-in page lists the simulated accounts: `admin` (administrator), `editor` (edits some zones), `viewer` (only
reads), `acme-admin` (`tenant_admin` of the `acme` tenant), `acme-viewer` (`tenant_viewer` of `acme`), and `newcomer`
(first access, must change the password). All use the password `prototype-only`, which opens nothing outside the
prototype.

**Prototype controls**, in the yellow notice, bring up what a real server shows only now and then: slow or failing
answers, empty lists, a delayed or isolated server, a warning of the server, somebody else changing the same records
before your next save, an answer that is lost after the change is made, the end of the DNSSEC waiting periods and the
end of your session.

## Screens

| Screen | Who sees it | What it does |
|---|---|---|
| Sign in, change password | everybody | the first access requires a new password; when a session ends, the page asks for the password again and keeps what you typed, unless you choose another account |
| Zones | everybody, only their zones | search, configurable pagination (`25`–`1000` or virtualized `All` via `fields=compact`, persisted in `localStorage` and synchronized with `?page=&per_page=`), **List \| Tree** switcher, zone kind (`primary`, `secondary`, `catalog`, `secondary_catalog`), disabled state, tenant badge, view-scoped badge, DNSSEC state, inactive records; global administrators and `tenant_admin` accounts create zones (with optional or required tenant selection subject to `allowed_zone_suffixes` and quotas) |
| Domain tree (`/tree`) | everybody, only their zones, views and record groups | lazy hierarchical explorer (`GET /api/v1/tree`, `/tree/zone/{zone}`, `/tree/group/{group}`) grouping **DNS Domains** (TLDs → hosted zones and nested subzones → accessible views, skipping the view layer when only the default view is accessible → hierarchical subdomains/hosts → own, `Group`, and `$GENERATE` entries + `Linked record groups`) and **Record groups** (`Records` + visible `Linked domains`), quick filter, responsive split pane / stacked breadcrumb (`>= 360px`), and full WAI-ARIA `role="tree"` keyboard navigation |
| Search records (`/search` & header bar) | everybody, scoped strictly to visible resources | global header search box available on every authenticated screen with `/` and `Ctrl+K` / `Cmd+K` shortcuts, debounced instant suggestions (cancelling in-flight requests via `AbortController`), and dedicated `/search` screen supporting `Auto`, `Exact FQDN`, `Substring`, `Wildcard`, and linear RE2 `Regex` (`422 invalid_regex`), `Name`/`Value`/`Both` scope, `Type`/`Zone`/`View`/`Source`/`Include disabled` filters, numbered pagination (`25`–`500`), origin badges (`Direct`, `Group: <name>`, `$GENERATE`), and highlighted deep-linking to zone records, group records, and `$GENERATE` rules |
| New reverse zone | global administrators and `tenant_admin` | creates the zones that cover a block such as `192.0.2.0/23` (optionally or automatically assigned to a tenant); explains the delegation of blocks smaller than /24 (RFC 2317) |
| Records | everybody; editors of the active view change them | filter by name, type and origin (`All` / `Direct` / `Inherited`), **Show inherited** toggle (with graceful fallback for restricted tokens), view selector when the zone has named views (automatically opens the first permitted view and omits **Default** when `default_view_role` is `null`), per-view editability (`view.role`), compact `$GENERATE` banner when dynamic rules are active, inherited badges (`Group: <name>`, `Template`, `Default view`, `Merged`, `Overridden`) and one-click **Override locally** (also deep-linked from the `$GENERATE` simulator), safe editing of merged direct records without materializing group values, a form for each record type or text, record metadata (`disabled`, `comment`, `expires_at`, `auto_hints`, `sync_ptr`, `weights`, `override_groups`), read-only notice on `secondary`/`catalog`/`secondary_catalog` zones, several changes saved together |
| Generate (`$GENERATE`) (`/zones/:zone/generate`) | everybody on `primary` zones; editors of the active view with `manage_generate` create/edit/delete rules | dynamic O(1) `$GENERATE` rules without populating the zone ([023](../specs/023-generate-dinamico-direto-e-reverso.md), `D-0072`), view-scoped (`?view=` and `views_mode: "explicit"`), own rules + read-only inherited paired rules (with D-0067 cross-tenant redaction), **BIND syntax** (structured `range` or raw `$GENERATE` directive) ↔ **CIDR block** switcher, bidirectional **Auto-link forward/reverse zone** (`linked_pair`, paginated across all visible primary zones, `suppress_paired_override` enabled by default), `override_mode` (`rrtype` / `owner`), `expand_in_xfr`, **Live preview** (`POST ?dry_run=true`, first 5 + last 5 samples on both sides), optimistic concurrency (`If-Match` / `412` resync inside the open edit modal), and quick **"Test IP or FQDN"** lookup precedence simulator with 1-click **Create explicit override** |
| Views | everybody; accounts with `manage_views` change them | lists only the views visible to the caller; named views by IP network (CIDR) and country code, evaluation priority, `private` split-horizon toggle (ignores ECS), per-view ordered `record_groups` (up to 32, gated by `manage_groups_binding`) and `group_warnings`, zone ECS opt-in status, GeoIP warning and links to each view's record overrides |
| DNSSEC | everybody; accounts with `manage_dnssec` change it | state, DS to copy, guided key change (including algorithm selection and conservative algorithm rollover across `ECDSAP256SHA256`, `ECDSAP384SHA384`, `ED25519`, `ED448`, `RSASHA256` and `RSASHA512`), private key status (`present` / `missing` / `lost`), key import (PEM PKCS#8 / encrypted PKCS#8 / SEC1 / PKCS#1 or BIND v1.3 `.private`, initial zero-downtime `ds_already_published` migration or `roll_import`), reauth-gated private key export (`pkcs8_encrypted_pem` default with passphrase >= 12 chars, `pkcs8_pem`, or `bind_private`), on-the-fly RFC 4470 DNSSEC notice and warnings when `$GENERATE` or `Auto-PTR` is active (`D-0072`), and deactivation |
| Transfers (`/zones/:zone/transfers`) | everybody; accounts with `manage_transfers` configure transfers, send `NOTIFY` and resync; catalog editors manage catalog members | transfer status, `allow_transfer` / `also_notify` / `allow_notify` ACLs, primaries, `ZONEMD` validation, update forwarding, SOA timer bounds, Catalog Producer members/groups/`coo`, and `secondary_catalog` `group_profiles` |
| History | everybody; editors of the active view compare and restore | optional view filter (`?view=`, auto-scoped when `default_view_role` is `null`), who changed what and by which means, comparison with now, restoration of a set, a batch or the whole zone |
| TSIG keys | accounts with `manage_tsig` | keys for DNS UPDATE and zone transfers, with generated or imported (`Base64` / BIND `key` stanza) secrets, scope editing (`PUT` with `If-Match`), secret rotation (`POST /rotate`), reauth-gated secret export (`base64` / `bind_conf`), transfer eligibility (`allow_transfer_eligible`), and `private_status`; created and rotated secrets appear once |
| Keys (`/keys`, `/keys/tsig`, `/keys/tls`, `/keys/system`) | everybody (only tabs permitted by the account's role and zones are shown; fail-closed) | unified private key console ([020](../specs/020-gestao-de-chaves-privadas.md), `D-0071`): **DNSSEC Keys** global inventory with import and reauth-gated export; **TSIG Keys** global inventory with create/import, edit scope, rotate, reauth-gated export, and delete; **Server TLS & ACME** (Global Admin only) showing active certificate metadata, 1-click SHA-256 fingerprint copy for XoT/XoQ pinning, PEM cert+key hot-reload upload, 1-click server-side CSR generation / completion / cancellation, ACME certificate renewal and RFC 8555 account key roll, and reauth-gated TLS/ACME private key export; **System Keys** (Global Admin only) showing non-sensitive fingerprints and status for `master.key`, `backup.key`, and `sync.group_secret`, one-time 32-byte secret generator, and reauth-gated atomic `master.key` rotation |
| Settings of a zone | `zone_admin`, global administrators, and accounts with `manage_options` | disabled state, query logging, ECS opt-in, ordered `record_groups` (gated by `manage_groups_binding`, add, reorder, detach with optional materialization and `group_warnings`), `confine_to_zone`, `report_channel`, routing options (`alias_of`, `template`, `auto_ptr` including on DNSSEC-signed reverse zones via RFC 4470 on-the-fly signing), Global-Admin-only tenant assignment (`tenant_id`), view-aware zone import/export (`?view=`, with BIND `generate_mode: "dynamic"` vs `"expand"`), clone and deletion (Global Admin or `tenant_admin` of the zone's tenant), which asks for the name of the zone |
| Record groups (`/record-groups`, `/record-groups/:group`) | global administrators, `tenant_admin`, and accounts with explicit group permissions (`viewer` / `editor` / `group_admin`) | searchable list with tenant/role badges, record/zone counts and `Disabled`/`Allow apex NS` badges; global administrators and `tenant_admin` create groups; group detail tabs **Records** (`editor`/`group_admin` edit: relative owners, `{{zone}}`/`{{zone_fqdn}}`, `merge`, metadata and dry-run impact preview), **Linked zones** (attach/detach on zones with `manage_groups_binding`, with `materialize`), **History** (diff and impact-previewed restore for `editor`/`group_admin`) and **Settings** (`group_admin` metadata, Global-Admin-only tenant assignment, and name-confirmed delete with `409 group_in_use` / `force`) |
| Tenants (`/tenants`, `/tenants/:tenant`) | global administrators and tenant members (`tenant_viewer` / `tenant_editor` / `tenant_admin`) | list of tenants with slug, name, usage, quotas (`max_zones`, `max_rrsets`, `max_record_groups`, `max_views_per_zone`) and `allowed_zone_suffixes`; global administrators create/edit/delete tenants (slug-confirmed, handling `409 tenant_in_use` with **Force remove members and delete** when no zones or record groups remain) and add existing accounts; `tenant_admin` manages roles, removes existing non-global members and opens the member **Permissions…** dialog for tenant zones and record groups without seeing or creating external accounts; all tenant members see assigned zones and record groups |
| Your account | everybody | password, tenant memberships and API tokens with optional `acme_only` preset or granular scopes (per-zone `views` including `@default`, `all_record_groups` / `record_groups`, opt-in `capabilities` blocking whole-zone capabilities except `manage_groups_binding` when explicit views are set, `rules`, and explicit opt-in private key scopes `manage_keys` and `export_private_keys`, unchecked by default and blocked when `acme_only`, views, or rules are active); a token appears once |
| Accounts (`/users`, `/users/:user`) | global administrators | accounts, password reset, deactivation, and a three-section permission view: **Zone & view permissions** (expandable per-zone matrix with `none`/`viewer`/`editor`/`zone_admin`, `All views` vs `Specific views` for `@default` and named views, granular capability checkboxes, and `record_rules`), **Record group permissions** (`viewer`/`editor`/`group_admin`), and **Tenants** (view/add/change/remove tenant memberships) |
| Servers | administrators | state, delay, connection and warnings of each server; retirement |
| Logs | administrators | server and per-zone query logging, logged queries (with ECS display, filtered NDJSON/CSV export, and a clear notice when query logs do not target files), debug mode, audit and access logs |

A page that your role does not open, or a zone that you cannot see, shows no data and no action: only that it was not
found. This keeps the screens clear; what protects the data is the API, which checks each request.

The state of the server appears at the top of every page when there is something to say: it does not answer, it is
isolated, or its data is late. Administrators also see whether query logging or debug mode is on (including that IP
addresses are recorded and until when), whether secrets of other servers have not arrived yet, and what the server warns
of, such as automatic backups being disabled or failing, an HTTPS certificate that was not renewed, or a missing GeoIP
database when country views are configured (`geoip_unavailable`). What is
only for administrators is folded in one line when there is another notice, so that all of them fit on a small phone:
**Details** opens it, also with the keyboard.

The notices, and the bar of pending changes at the bottom, stay on the screen when the page scrolls, as long as they
leave to the page at least 40% of the height of the screen, and never less than 192 pixels (more with larger letters).
When they would leave less, as on a small phone with several notices and a change that waits, or on a page enlarged to
400%, they scroll with the page: the notices are at its top and the bar is at its end. There the bar says in one line
that the server is isolated or that its data is late. The review of the changes before they are saved, which covers the
notices on a narrow screen, always says it: the line stays on the screen while a long review scrolls, also beside
**Save**, and a screen reader says what changes in it. A notice that comes while you have something open in the others
is brought to the screen.

### When something goes wrong

An error appears in the page, beside what it is about, and what you typed stays in the form. That is also so for an
answer that is not what the interface asked for, such as the page of a proxy or a list without its items. An error text
longer than 1000 characters is cut, and of a long list of errors only the first 100 appear, with how many are left. When
the server refuses because there were too many requests, the message says when to try again, if the server told it.

A change may be made although its answer never comes: the connection falls, a proxy answers that the server did not (502
or 504) or sends the request to another address, what comes cannot be read, or the disk of the server fails just as the
change is confirmed. Then the page says that it may have been done, and not that it was or that it was not. Only an
error whose code is in the contract of the API as one that did nothing, or a browser without any connection, says that
nothing was done. What you typed stays, and you do not have to reload the page:

- **Try again.** The server refuses a change to something that is not as you read it, so what was already done is not
  done over what is there. Records that are already as you sent them leave the pending changes, and the page says that
  they were already saved. If somebody else changed them meanwhile, you see both values.
- **Read what is there now**, where the page offers it, or close the question: the page reads it again. It is there
  also when a change is refused because somebody else changed or deleted the same thing: read it, and try again.
- A zone or an account that was created is refused as one that already exists. Several reverse zones are created
  together, or none is: when the server says that all of them exist, the page knows that the first attempt created them.
- The secret of an API token or of a TSIG key created in that way is lost. The form says whether the token or the key is
  on the list, without being closed, and **Read what is there now** looks again. Create another one with another name,
  and then remove the one that is there.

If a page cannot be shown at all, the menu, the notices and the pending changes of the zone stay, and **Try again**
draws it once more.

### Names that look like others

A name may have characters that cannot be seen, or that turn around the text after them, and so look like the name of
something else. The interface writes their codes in the middle of the text, as in `ad[U+200B]min`, and keeps the
direction of each text apart from the sentence where it appears. A field says it too, while you type or after you paste.
Accents, emoji and names in Arabic, Hebrew or any other script appear as usual. Selecting a text and copying it gives
the text as it is, without the codes.

Some names that hide nothing get a code too, because they have a character that can also be used for a disguise: the
narrow space of French (`U+202F`), the sign that separates vowels in Mongolian (`U+180E`) and the vowels of Khmer that
are never drawn (`U+17B4` and `U+17B5`), for example. The code changes nothing in the name.

Where the interface can only use plain text, such as the title of the window or what a screen reader says, a name that
writes a code with ordinary letters, as `[U+200B]`, appears with `[U+005B]` in the place of its bracket. So it is not
taken for a name that has the character.

Letters that look the same in different scripts, such as the Latin and the Cyrillic "a", are not told apart.

### Leaving with something not saved

Closing a form, leaving a page, discarding pending changes or choosing another account asks first, and lists what would
be lost. It asks only when there is something typed or changed, and also when you go back in the browser. Closing the
tab or reloading the page shows the question of the browser itself. Searches, filters and the names typed to confirm a
deletion are not asked about.

### Two people in the same account

**Save**, in the page of an account, sends only the fields that you changed. The others follow the server: when another
administrator changes one of them, it changes on your page too, and saving yours does not bring the old one back. When
both change the same field, nothing is saved: yours stays in the field, with **Current value on the server** beside it,
and **Save** again puts yours there.

### When your role changes

When you lose the role of administrator, or the one that you have in a zone, the interface stops offering what you cannot
do anymore as soon as it knows, without loading the page again. It knows with the first thing that the server refuses,
and then reads your account and the zone again. What you typed is not sent, and does not go away in silence:

- if you can still read the zone, the pending changes and the open form stay, without what would save them, for you to
  copy;
- if you cannot see the zone anymore, the page says that it was not found, and shows below the changes that were not
  saved, until you leave it;
- if the page is not for your new role, the page that takes its place lists what was lost.

### When the session ends

The page asks for the password over what you were doing, and everything comes back as it was after it: the open form with
what you typed and the focus where it was, or the review of the changes that could not be saved. Nothing is saved by
itself: press **Save** again. Only one window is there at a time, and the one that asks for the password comes before any
other.

All the tabs of a browser have the same session. Every request with a session tells the server, in `X-UDNS-Account`,
which account the page belongs to, and the tabs also notify one another when someone signs in. If another account signs
in in another tab—even while this tab is still loading or when the other sign-in loses its answer after the cookie is
stored—the server refuses the request with `wrong_account` without changing anything, and the page asks for the password
of its own account again, so that what you typed as one is not sent as the other. **Use another account** asks
first about what would be lost. If an administrator gave you another password meanwhile, you have to change it before
anything else: what was not saved is lost, and the page says what it was.

### Changing records

Changes wait on the screen, marked in the list, until you press **Save changes**. All of them are saved as one batch, or
none is. Opening **Review** simulates the batch on the server (`dry_run=true`) before saving, showing validation
problems and warnings beside each change and disabling **Save** while problems exist. If somebody changed the same
records after you read them, nothing is saved and each conflict shows your value beside the current one: keep the
current value, use yours or edit it (if a large batch has many conflicts, the first ones appear and saving again
checks the rest). The pending changes of a zone stay while you move between its sections. What you change while a save
is in progress waits for the next one, and starts from what was saved.

Going back while a save is in progress does not stop it, whether you undo the change, discard everything or type the
earlier value again. The bar says **Undone while it was being saved**. If the save works, the way back waits as one
more change, marked **Back to what it was**: save it to have the earlier value again, or undo it to keep the new one.
If the save is refused, there is nothing to go back from, and nothing waits. When a save ends
without an answer, see [When something goes wrong](#when-something-goes-wrong).

A name without a final dot is inside the zone, as in zone files. The form shows the full name that it means.

The contact of a zone is typed as an address, and the form shows the name that goes into the SOA record. A field that
you do not touch is saved exactly as it was, even if the form would not accept it now.

A record set marked **Inactive** is stored but not answered: two servers accepted incompatible records at the same name,
such as CNAME and A, and the newest one won. Deleting the winner makes the other active again, and the interface says so
before you save.

The history shows the changes that did not take effect too, marked **Not applied**: **Restore this value** brings back
what one of them wrote. A restoration that would leave the zone invalid says why, and cannot be confirmed. In the
history the serial of the SOA record is always 0, because each server sets its own.

A block of addresses that needs several reverse zones creates all of them or none. If some already exist, the page says
which, and offers to create only the others.

### Managing views

The **Views** tab of a zone lists its named views in evaluation order (ascending `priority`, then `name`), showing CIDR
networks, ISO 3166-1 alpha-2 country codes, whether each view is `private` (split-horizon, ignoring EDNS Client Subnet
even when ECS opt-in is enabled for the zone), the number of overridden record sets (and inactive overrides, if any),
and a direct **Records** link to edit that view's overrides. Viewers can read views and inspect their overrides; editors
and administrators can create, edit (with optimistic concurrency via `If-Match`) and delete views. Deleting a view
removes the view and its record overrides without affecting the default view. See [Views and GeoIP](views.md) for
matching rules, ECS privacy truncation, and the resolver source-IP limitation.

When a zone has any view with country conditions and the server has no valid GeoIP MMDB database loaded, the **Views**
page shows a **GeoIP database unavailable** warning explaining that country conditions will not match until `geoip.file`
is configured and loaded (network conditions continue working). Administrators also see the `geoip_unavailable` warning
in the server status banner.

When a zone has named views (or when `?view=<name>` is in the address), the **Records** screen shows a **View**
selector (`Default` plus every named view in priority order). Switching views asks before discarding any unsaved
changes. Inside a named view, only overridden record sets are listed and saved by default (unless **Show inherited** is
enabled or the view has attached record groups); `SOA` and managed DNSSEC records cannot be overridden in the form. If
`?view=` names a view that does not exist, the page offers to switch back to the Default view or open the **Views** tab.

### Managing record groups

The **Record groups** screen (`/record-groups`) lists reusable Record Groups visible to accounts with zone access,
showing record set counts, linked zone counts and `Disabled` / `Allow apex NS` badges. Administrators can create groups
and open every tab of `/record-groups/:group`:

- **Records**: edit relative record sets (`@`, `www`, `*`, `_dmarc`) in atomic batches using the same record form as
  zones, with guidance for relative targets and `{{zone}}` / `{{zone_fqdn}}` placeholders, `Merge with higher-precedence
  records` (`merge`, disabled on singleton types `CNAME`/`DNAME`/`SOA`), and full metadata (`disabled`, `comment`,
  `expires_at`, `auto_hints`, `weights`). **Preview impact** simulates the batch (`dry_run=true`) before saving and
  shows the total count of impacted zones and views together with per-zone composition warnings only for zones visible
  to the account (`D-0067`).
- **Linked zones**: inspect visible zones and named views attached to the group; editors and administrators can bulk
  attach the group to multiple editable primary zones (with optional view and 0-based position) and bulk detach with the
  **Materialize records into target zones** (`materialize=true`) option to copy effective records into direct zone
  RRsets atomically.
- **History**: inspect the timeline and restore a single set, a batch or an instant with dry-run impact preview.
- **Settings** (administrators only): edit `description`, `disabled` and `allow_apex_ns` with optimistic concurrency
  (`If-Match`), or delete the group by typing its exact name (with a `409 group_in_use` warning and explicit **Force
  detach and delete** option when zones or views are still attached).

Inside a zone's **Settings** (for primary non-alias zones) and **Views** screens, operators can attach, reorder
(**Move up** / **Move down**) and detach `record_groups` (up to 32) and inspect `group_warnings`. On the zone's
**Records** screen, **Show inherited** (`include_inherited=true`) displays direct and inherited records together with an
**Origin** filter (`All`, `Direct`, `Inherited`), badges (`Group: <name>`, `Template`, `Default view`, `Merged`,
`Overridden`, `Overrides groups`), graceful fallback when a restricted token cannot read inherited entries, safe editing
of merged direct RRsets (fetching only the stored direct values via `GET /zones/{zone}/rrsets/{name}/{type}` so group
records are never materialized accidentally), one-click **Override locally** to open a pre-filled local override form,
and the **Override groups (block group merge)** option on direct record sets.

### Managing dynamic `$GENERATE` rules

The **Generate (`$GENERATE`)** tab (`/zones/:zone/generate`, visible on `primary` zones for every reader of the zone or
view) manages O(1) dynamic record synthesis without populating the zone's RRset table ([023](../specs/023-generate-dinamico-direto-e-reverso.md),
`D-0072`). Creating, editing, and deleting rules requires both `editor` access on the active view and the
`manage_generate` zone capability:

- **Rules list & inherited pairs**: shows own rules sorted by `(priority, id)` followed by read-only active paired rules
  inherited from complementary primary zones (`Inherited pair`), plus operational warnings (`generate_warnings`). When
  the source zone of an inherited rule is outside the caller's read scope, its identity and metadata are omitted
  (`D-0067`).
- **Create / Edit modal**: switches between **BIND syntax** (structured `start`/`stop`/`step`/`lhs`/`type`/`ttl`/`rhs`
  fields or a raw `$GENERATE ...` directive supporting `${offset,width,base}` and `$$`) and **CIDR block** (IPv4/IPv6
  prefix with hostname template and separator). Enabling **Auto-link forward/reverse zone** (`linked_pair`) offers all
  visible active primary zones (paginated beyond 100 zones) or automatic inference, with **Suppress paired synthesis on
  explicit override** (`suppress_paired_override`) enabled by default for FCrDNS consistency. **Preview samples** calls
  `POST /zones/{zone}/generate?dry_run=true` to show the first 5 and last 5 synthesized entries on both primary and
  paired zones, total range size, and operational warnings without writing any records. Editing uses `If-Match`; on
  `412 version_conflict`, clicking **Read what is there now** refreshes `If-Match` inside the open modal while preserving
  typed changes.
- **Test IP or FQDN simulator**: calls `POST /zones/{zone}/generate/preview` to show whether `$GENERATE`, `Auto-PTR`,
  an explicit override, a wildcard, an empty non-terminal (`ENT`), or `NXDOMAIN` answers, together with the paired
  zone's simulated response when visible. For editors of the active view, answers coming from `$GENERATE` or `Auto-PTR`
  offer a one-click **Create explicit override** button that opens the zone's **Records** screen with `RecordDialog`
  pre-filled for that owner and record type.
- **Records banner, BIND import, and DNSSEC**: when a zone or view has active `$GENERATE` rules, **Records** shows a
  compact banner linking to **Generate (`$GENERATE`)** without polluting the RRsets table. **Settings** lets operators
  choose `Generate directive handling` (`Dynamic rules (default)` vs `Expand into static records (up to 4,096)`) when
  importing BIND files and allows enabling `Auto-PTR` on DNSSEC-signed reverse zones with an RFC 4470 on-the-fly signing
  note (also shown on **DNSSEC**).

### Managing private keys and session reauthentication

The **Keys** section (`/keys`) unifies private key management across the server (`specs/020`, `D-0071`), showing only
the tabs the signed-in account is authorized to open:

- **DNSSEC Keys (`/keys`)**: lists public DNSSEC key metadata across all zones visible to the account (zone link, key
  tag, algorithm and bit size, role, DS state, private key availability `present`/`missing`/`lost`, and creation time).
  Accounts with `manage_dnssec` can import existing keys (PEM PKCS#8, encrypted PKCS#8, SEC1, PKCS#1, or BIND v1.3
  `.private`, supporting zero-downtime `ds_already_published` initial migration and `roll_import`) and export private
  keys (`pkcs8_encrypted_pem` default with a passphrase of at least 12 characters, `pkcs8_pem`, or `bind_private`).
- **TSIG Keys (`/keys/tsig`)**: visible only to accounts with `manage_tsig` on at least one zone (and global
  administrators); supports generating or importing (`Base64` or BIND `key` stanza) TSIG keys, editing scope and
  expiration (`If-Match`), rotating secrets atomically, exporting (`base64` or `bind_conf`), and revoking keys.
- **Server TLS & ACME (`/keys/tls`, Global Administrator only)**: inspects the node's active TLS certificate (used by
  HTTPS, DoH, DoT, DoQ, XoT, and XoQ) with one-click copy of its SHA-256 fingerprint for XoT/XoQ `cert_sha256` pinning,
  installs uploaded/pasted PEM certificate chains and private keys with zero-drop hot-reload, generates server-side
  PKCS#10 CSRs (so the private key never leaves the node) with complete/cancel flows, triggers ACME certificate renewal
  and RFC 8555 `keyChange` account key rotation, and exports TLS or ACME private keys.
- **System Keys (`/keys/system`, Global Administrator only)**: displays non-sensitive fingerprints and status for
  `master.key`, `backup.key`, and `sync.group_secret` (raw operational secrets are never exposed), provides a one-time
  32-byte cryptographic secret generator (hex and Base64), and triggers atomic local `master.key` re-encryption
  (requiring explicit confirmation and `force` when no backup within 24 hours is found).

Sensitive operations (exporting DNSSEC, TSIG, TLS, or ACME private keys and rotating `master.key`) require recent
password confirmation (`POST /session/reauthenticate`, valid for 5 minutes in memory only). Passwords, passphrases, and
exported secrets are cleared immediately from form state upon submission or dialog dismissal and are never written to
browser storage, URLs, or console logs.

### Navigation, pagination, Domain Tree, and global search

The interface provides four navigation features designed for installations with hundreds of zones and tens of thousands
of records ([024](../specs/024-navegacao-arvore-paginacao-e-busca-global.md), `D-0073`):

- **Configurable pagination and virtualized `All` mode**: **Zones**, **Records**, and **Record groups** replace
  cursor-only loading with a pagination bar offering **Items per page** choices (`25`, `50`, `100`, `250`, `500`, `1000`,
  and `All`), exact total counts, `First`/`Previous`/page-number/`Next`/`Last` controls, and a truncation warning if
  `per_page=all` reaches the server's `api.max_all_items` ceiling. **Zones** uses `?fields=compact`, and selecting `All`
  enables lightweight window virtualization so large tables stay responsive without adding third-party dependencies. The
  selected page size per screen (`udns.perPage.zones`, `udns.perPage.records`, `udns.perPage.groups`) and the
  **List | Tree** preference (`udns.zonesView`) are the only display preferences stored in `localStorage`; page and
  filter parameters stay synchronized with the URL (`?page=&per_page=`).
- **Domain Tree (`/tree`)**: reachable from the **List | Tree** switcher on **Zones** or directly at `/tree`, loading
  branches lazily via `GET /api/v1/tree`, `GET /api/v1/tree/zone/{zone}` (including *"Load more children"* pagination on
  large zones), and `GET /api/v1/tree/group/{group}`, aborting in-flight requests whenever a branch is collapsed. The
  tree organizes **DNS Domains** (TLDs → hosted zones and nested subzones → accessible views, skipping the views layer
  when only the default view is accessible → hierarchical hosts → records, linked record groups, and `$GENERATE`
  indicators) alongside **Record groups** (`Records` and caller-visible `Linked domains`). Wide screens show a split
  tree + inspector layout with **Open full view**; narrow screens (`>= 360px`) stack cleanly with a path breadcrumb. Full
  WAI-ARIA TreeView keyboard navigation (`ArrowDown`, `ArrowUp`, `ArrowRight`, `ArrowLeft`, `Home`, `End`, `Enter`,
  `Space`) and a quick tree filter are supported.
- **Global search (header bar and `/search`)**: every authenticated screen includes a header search input focused with
  `/` (outside text inputs) or `Ctrl+K` / `Cmd+K`, showing debounced instant suggestions (with `AbortController`
  cancellation) and linking to `/search?q=...`. The dedicated `/search` screen supports `Auto` (automatic `/regex/` and
  `*`/`?` wildcard detection), `Exact FQDN`, `Substring`, `Wildcard`, and linear Go RE2 `Regex` (displaying clear
  `422 invalid_regex` feedback), `Name`/`Value`/`Both` scope, `Type`/`Zone`/`View`/`Source`/`Include disabled` filters,
  and numbered pagination (`25`–`500`).
- **Highlighted deep-linking**: clicking a search or tree result navigates directly to
  `/zones/<zone>?view=<view>&highlight=<name>:<type>`, `/record-groups/<group>?highlight=<name>:<type>` (auto-locating
  off-page entries, highlighting the row, preserving pending drafts, and offering one-click **Open editor** or
  **Override locally**), or `/zones/<zone>/generate?view=<view>&rule=<id>&test=<fqdn>` (highlighting the matching rule
  and auto-running the lookup simulator ready for **Create explicit override**).

## Building the interface

The interface is a React and TypeScript application in the `web/` folder of the repository. Building it needs the
Node.js LTS release listed in `web/.nvmrc`; the server itself does not need Node.js at run time.

```console
$ cd web
$ npm ci
$ npm run build
$ cd ..
$ go build ./cmd/udns-server
```

`npm run build` writes the compiled files to `web/dist/`, and the Go build embeds them in the binary. A binary built
without `web/dist/` still works: the DNS server and the API are not affected, and the interface address shows a page
that explains how to build it.

## Development

| Command | What it does |
|---|---|
| `npm run dev` | development server with live reload and simulated data |
| `npm run dev:server` | the same with a real server: API calls go to `http://127.0.0.1:2080` |
| `npm run lint` | ESLint |
| `npm run format:check` | Prettier, without changing files (`npm run format` fixes them) |
| `npm run typecheck` | TypeScript type check |
| `npm test` | unit tests |
| `npm run test:coverage` | unit tests with coverage, failing below 70% |
| `npm run build` | type check and production build into `web/dist/` |
| `npm run test:browser` | build, then try the interface in Google Chrome, with a real server and with simulated data |

`npm run test:browser` needs Go and Google Chrome; set `CHROME_PATH` to use another Chrome or Chromium executable.
It serves the interface with the real Go handler, through the small program in `web/scripts/serve`, which is
checked by `make check` like the rest of the code and is not part of the `udns-server` binary.

Part of it tries the interface that the server delivers (`web/scripts/browser/real.mjs`). It compiles `udns-server` and
starts the binary directly on a free port of `127.0.0.1` (delivering the embedded `web/dist/` interface and the API
together), with a data folder of its own that is deleted at the end: every screen of `specs/011` in its main flow and
an error flow (first access and password change, zones and deletion, reverse zones including partial overlap and
classless blocks, records with dry-run validation and version conflicts, DNSSEC including `ip6.arpa` warnings and
`lost_private` recovery, TSIG keys, views with GeoIP unavailable warnings, 412 edit conflicts and view-scoped record
overrides, record groups with dry-run impact previews, attachments, local overrides and `409 group_in_use` force
deletion, servers, history and restoration, per-zone and server query logging, logged queries
including `409 log_unavailable`, debug mode with version conflicts, audit and access logs, operational status warnings,
accounts, permissions and API tokens), the role matrix for administrators, editors and viewers, two administrators
changing the same account, changes undone while being saved, a change made right after another save before the list is
read again, a session that ends in the middle of a save, two tabs where another account signs in while a tab loads or
loses its login answer, somebody who loses the role in the zone with changes pending, a session ended by a restart and a
session whose time is over. It also checks that every administrator screen is visible in the menus, that the session is
in a cookie that no script reads, and that nothing else stays in the browser.

The rest tries every screen with simulated data, which is another build, in `web/node_modules/.cache/simulated`.
It opens every address of `web/src/routes.tsx` as an administrator, an editor, a reader and an editor in a zone that
they only read, in the light and dark themes, at 1280 and 360 pixels of width, and once more with nobody signed in. It
also follows the main flows, with some of their errors. It fails on:

- a content security policy violation, a console error or a request to another origin;
- an accessibility violation found by axe-core, including color contrast, or a control smaller than 24 by 24 pixels;
- horizontal scrolling, or two windows on the page at the same time;
- notices and a bar of pending changes that leave the screen when there is room for them, or that stay when there is
  not, tried on eight screens from 320 by 200 to 360 by 800 pixels, or a message in the corner over that bar;
- a review of 12 changes that does not show the state of the server when it opens, and at each press of Tab until the
  focus gets to **Save**, tried on seven screens from 360 by 400 to 1280 by 800 pixels, or a new notice that comes out
  of the screen because another one is open;
- a control that the Tab key does not reach, whose focus cannot be seen, or that something covers while it has it;
- a time without UTC beside it;
- an action that is missing for who has it, or that the API would refuse to who sees it;
- an address that, with nobody signed in, shows anything other than the sign-in page.

It does not replace trying a new screen with a screen reader. It takes a few minutes and is not part of `npm run
test:coverage`. To run only some flows, run it once to have both builds, and then pass part of the name: `node
scripts/browser-test.mjs dnssec`, or `"real server"` for the one with the real server. `CPU_THROTTLE=6` makes the pages
run six times slower, as on a busy machine: nothing may fail because of it.

A new page needs two declarations: who may open it, in `web/src/routes.tsx`, without which nobody sees it; and what it
offers to each person, in `web/scripts/browser/screens.mjs`, without which the browser test fails.

In the unit tests, `paste` of `web/src/test/render.tsx` fills a field at once. Typing key by key draws the page again at
each one, which takes most of the time of a long test on a busy machine: keep it for tests about typing. `findBy` and
`waitFor` give up after 120 steps of 50 ms that the process had the time to take, and not by the clock: 6 seconds alone
on the machine, and longer when it is busy. `web/src/test/setup.ts` says why.

### Text from other people

Every text of the API that somebody else may have chosen, such as a name, a record or an error message, has the type
`Untrusted` of `web/src/untrusted.ts`, which is not a string. Putting it in the page, in an attribute or in a sentence
is an error of types, or of lint in a template or when it is added to a string. The ways out are:

| Use | For |
|---|---|
| `<Data value={name} />` | the page: isolates the direction and marks what cannot be seen |
| `plain(name)` | where only a string fits: `aria-label`, the title of the window, an option of a list |
| `raw(name)` | comparing and sending back to the API |
| `keyOf(name)` | the `key` of an element or of a request: a string of plain ASCII, different for each text |
| `addressPart(name)` | one part of an address, already escaped |
| ``joined`${name} and ${other}` `` | a longer text with names in it, which is `Untrusted` too |
| `exact(name)` | the clipboard, the value of a field and the rules of DNS, which take only a string |

`raw` gives the type `Raw`, which is neither a string nor something that React draws. A variable, another name in the
import, `.trim()`, a condition or a sum do not change that: each of them is refused by the types or by ESLint.
`JSON.stringify` and `String.raw` of a value with such a text in it give `Raw` too, `Object.values` and
`Object.entries` keep the type of what is inside, and ESLint refuses `String` written as an argument of another
function, as in `map(String)`, or given another name with `const`, and the windows of the browser, as `alert`. `exact`
gives a string, which nothing keeps off the page, so only the files listed in `web/eslint.config.js` may import it.
`web/src/forms.test.ts` has the forms that are refused and the ones that are accepted.

These rules find mistakes; they do not stop who goes around them on purpose. Nothing refuses a text that goes through:

- a type assertion, or a value of type `any` or `unknown`, also as JSON: `JSON.stringify(x as unknown)` is a string;
- `String` called in another way, as `String.call(null, name)` or `globalThis.String(name)`;
- `String` handed on in another way than by its name alone: in a condition, as `map(on ? String : String)`, with a
  type assertion, as `map(String as (value: unknown) => string)`, as a property of an object, as `{ text: String }`,
  or as the default value of a parameter, as `(text = String) => text(name)`;
- a function of the language or of a library that takes any value and gives a string, as `Array.prototype.join.call`,
  or that shows it outside the page, as `console.log`.

The generated types have `Untrusted` for every text of an answer, unless its format or its pattern in the contract
leaves only printable ASCII in. In a request they have `Sent`: a string or `Raw`. What comes from the address of the
page is a string for the compiler: show it with `<Data>` too.

ESLint also refuses every way of reading a text as HTML, such as `innerHTML`, `srcdoc` or `dangerouslySetInnerHTML`, and
of running it as code: `eval` and `new Function`.

### Answers of the API

The types of the API are in `web/src/api/contract.ts`, which a Go test writes from `openapi.yaml`. It fails when they
are not the same, and so does `make check`. The file is never edited by hand. After a change to the contract, and `make
contract-write`, this writes it, with the list of the error codes:

```console
$ go test ./web -run Contract -update-contract
```

A field that leaves the contract, or changes, then stops the compilation wherever the interface uses it.
`web/src/api/types.ts` adds the little that is only of the interface.

The type of an answer is only a promise until somebody checks it. `web/src/api/shapes.ts` has one check for each type,
and it is the only place that has them. Every function of `web/src/api/client.ts` names the
check of its answer. One that does not pass it, such as `null`, a list without `items` or an empty answer where a list
is expected, becomes the error `foreign_answer`. A request that is not a `GET` and changes nothing says so with
`harmless`; every other one is a change, and its error says in `uncertain` whether it may have been made. That is so for
every answer that is not a problem of the API that did nothing: no answer, a redirection, which is never followed, and
an error whose `code` is not in the contract, comes with another status than there, or is `result_unknown`. A page shows
the error of a change with `<ChangeError>`, which needs to know how to find out what became of it, and
`web/src/changes.test.tsx` tries every change of `client.ts` without an answer: a new one fails there until it is added.

The codes are in `web/src/api/problem-codes.json`, with the status of each one and what became of the request. They come
from `x-problem-codes`, in `openapi.yaml`, in the same way as the types.

The compiler refuses a check that forgets a field. An instant is accepted only as RFC 3339 writes it, with its time
zone, as in `2026-12-13T10:00:00Z` or `2026-12-13T07:00:00.5-03:00`, whatever else the browser would understand. What
the interface does not know, besides the fields that it needs, is ignored.

An error that escapes while a page is drawn stays inside the frame: see `contained` in `web/src/routes.tsx`.

### Forms over data that somebody else may change

A form that shows what the server has and sends it back uses `useEdits` (`web/src/hooks/useEdits.ts`). It keeps only
what the person changed: the rest follows each new reading. `changes` has the fields to send, and `isDisputed` says where
to show the current value beside what was typed. The pending changes of a zone (`web/src/pages/zone/drafts.ts`) follow
the same idea. Both compare a change with what was sent, and not with what was read before, while a save has no certain
answer. Their tests try 1500 random sequences of edits, with the answers at any moment: a failure says the seed and the
steps.

A refusal with the code `version_conflict` may bring the item as it is now, in `current`: `currentUser(error)` gives the
account. Where a page has no use for it, `<ChangeError onRead={…}>` offers to read the item again.

### What was saved and what was read

The answer to a change is the truth until something newer is read, and a reading is as old as the moment in which it
began. `moment()` (`web/src/hooks/moment.ts`) puts both in order:

- `replace`, of `useResource`, puts the answer of a change on the page and gives up the reading in progress. `drop` only
  gives it up, for a change without an answer.
- A list is read again after a save, which may take long or fail. `current`, of `drafts.ts`, puts over a list what the
  saves that ended after it began to be read told of its sets. Use it wherever the sets of a zone are shown: a change that
  starts from an old value undoes the save before it.

### Windows

Every window is a `<Dialog>` (`web/src/ui/Dialog.tsx`), and never anything else: two of them at the same time make each
other unreachable. `web/src/ui/dialogs.ts` shows only one, by the order of its `layer` and then by who came last. The others
wait for it to close, with what they have. A page opens its own without looking at the others.

A page that the account loses while something is typed in it gives its place to another, which says what was lost:
`useLost` (`web/src/ui/unsaved.ts`) has the list, from what `useUnsaved` registered.

### Simulated data

The screens call only the functions of `web/src/api/client.ts`, one for each route of the API. They all go through
`web/src/api/transport.ts`, which is `fetch`. There are two entry points. `web/src/main.tsx` is the interface that the
server delivers. `web/src/simulated.tsx` takes its place only when Vite runs with `--mode simulated`: it puts
`web/src/mock/` in the place of `fetch`, an API in memory that follows the permissions, versions and errors of the
contract, and hands its notice and the list of accounts to the pages. Only this entry point and the tests may import
`web/src/mock/` or change the transport: ESLint refuses it anywhere else, as it does `import.meta` and the files of the
tests. `web/simulated_test.go` looks for a text of each file of `web/src/mock/` in `web/dist/`, and fails if one is
there: a new file needs its own.

ESLint refuses `localStorage` everywhere outside the audited display-only preference helper (`web/src/ui/preferences.ts`,
which stores only `per_page` and `List | Tree` choices under `udns.*` keys), and refuses `sessionStorage`, `indexedDB`,
`caches` and `document.cookie` everywhere. Every unit test fails at its end if anything outside those display-only
preference keys was kept in the browser.

The unit tests run with the simulated data. `web/src/test/contract.ts` checks every answer that it gives, and every
request that it accepts, against the contract, with the same rules that `internal/api/contract` has for the real server:
the test where one of them is wrong fails at its end.

Every request that changes something carries the header `X-UDNS-Request: web`, which a page of another site cannot add,
as a protection against forged requests. The real and the simulated API refuse a change without it.

## How the server delivers it

- Every response carries a content security policy that allows scripts, styles, images, fonts and connections only
  from the same origin, and forbids framing the interface in other sites. Inline styles are allowed only with a
  random nonce that changes in every response of the page (`index.html`); the interface's components use it for the
  few `<style>` elements they create. For this reason the page itself has no `ETag`, is sent in full on each
  visit, and is marked `Cache-Control: no-store`, so that no browser or proxy keeps a copy of it.
- The server writes the nonce in place of a fixed marker in the `<meta name="csp-nonce">` element of
  `web/index.html` (and of the page shown when the interface was not built). Keep that element as written: the Go
  tests fail if the marker is missing, repeated or inside a comment, instead of letting the page go out without a
  nonce.
- Files under `/assets/` have the hash of their content in the name and are cached by the browser for one year. The
  other files are revalidated on each use.
- Text files are sent compressed with gzip when the browser accepts it. The first access transfers less than 500 KB
  compressed.
- Any address that is not a file opens the interface, which shows the page or its own "page not found". Addresses
  under `/api` never return the interface: the API answers them, and what it does not know is a problem in JSON. There
  is no list of the files of a folder, and a file that is missing under `/assets/` is an error 404, which no cache keeps.
- The server sends no `Strict-Transport-Security` (HSTS). A browser that got it would refuse HTTP at every port of that
  name, for months, also after you turn HTTPS off in the server or lose its certificate, and nothing in the server could
  undo it. If your HTTPS is there to stay, add the header in the reverse proxy.
- The files are in the memory of the server, also compressed: less than 1 MB. The log and the counter of answers of the
  API do not have the files of the interface, only the requests that it makes to the API.

## Accessibility

The interface aims at level AA of WCAG 2.2 and works from 360 pixels of width. Every page starts with a "Skip to
content" link. After moving to another page, the keyboard focus goes to the heading of the new page, so that screen
readers announce it. Dialogs keep the focus inside them, close with Escape and give the focus back to what opened them,
also when one takes the place of another, or to the heading when that is gone. The ones that show a secret once close
only with their button, and the one of a session that ended does not close with Escape. States always have words, never
only a color. On narrow screens each row of a table becomes a card.

Data, such as the text of a TXT record, is always shown as text and never as HTML.

It needs Chrome or Edge 112, Firefox 116, Safari 17 or a later version of them.

The interface stores only non-sensitive display preferences (`per_page` per list and `List | Tree` view mode) in
`localStorage`: never tokens, credentials, or zone data. The tabs tell each other the name of the account that signs in,
through a `BroadcastChannel`, which keeps nothing.
