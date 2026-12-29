# Accounts and access

Several people may use one installation, and each one sees only the zones that an administrator gave to them.
Accounts, permissions and tokens are the same in every server of the group. Sessions and the count of failed logins
are of each server.

## Roles

A **Global Administrator** has unrestricted access to the whole server (global accounts, P2P cluster, backups, global logs,
system keys, and every zone, view, record group, and tenant). For every other account, access is **denied by default**
(*fail-closed*) and granted explicitly across three dimensions (`specs/022`, `D-0070`):

### Zone permissions, capabilities, and views

Each `(account, zone)` permission defines:

- **Base zone role (`role`):** `viewer`, `editor`, `zone_admin`, or `none` (when the account only accesses specific named views).
- **Per-zone capabilities (`capabilities`, for `editor` and `zone_admin`):**
  - `manage_dnssec` — enable/disable DNSSEC, roll keys, confirm DS, change NSEC/NSEC3 on the zone.
  - `manage_views` — create, update (`priority`, `networks`, `countries`, `private`), and delete named views of the zone.
  - `manage_transfers` — configure `allow_transfer`, `also_notify`, `primaries`, `allow_notify`, `zonemd_validation`, `update_forwarding`, and trigger `resync`/`notify`.
  - `manage_tsig` — create, list, and delete TSIG keys of the zone.
  - `manage_groups_binding` — attach, reorder, and detach record groups on the zone (also requires at least `viewer` on the group).
  - `manage_generate` — manage `$GENERATE` rules on the zone.
  - `manage_options` — change `disabled`, `alias_of`, `template`, `auto_ptr`, `ecs_enabled`, `confine_to_zone`, `report_channel`, and `query_log`.
  - Defaults: `zone_admin` enables all seven capabilities; `editor` enables `manage_tsig` and `manage_groups_binding`; `viewer` and `none` enable none. Individual flags may be customized on `editor` and `zone_admin`.
- **Account-level record rules (`record_rules`):** optional `(pattern, types)` rules (same syntax as F11 token/TSIG rules) restricting which records within the zone the account can read and edit.
- **View mode (`views_mode`):**
  - `all` (legacy compatible default): the zone `role` applies to the default view (`@default`) and all named views.
  - `explicit`: specifies a list of `(view, role)` entries (`@default` or named view -> `none`, `viewer`, or `editor`). Any unlisted view — including future views — evaluates to `none` (*fail-closed*).
  - **Fail-closed rolling upgrade storage (`D-0034`, `D-0070`):** simple `views_mode: "all"` `viewer`/`editor` permissions with default capabilities and no `record_rules` remain in `KindPermission`; any explicit view restriction, `zone_admin`/`none` role, custom capability, or `record_rules` first revokes any legacy `KindPermission` and persists `KindScopedPermission`, so older `v0.15.0` peers immediately fail closed (`404`) until upgraded.

| Action | Global Admin | Tenant Admin (own tenant) | Zone Admin | Editor | Viewer |
|---|---|---|---|---|---|
| See records and history | yes | yes | yes | yes | yes |
| Change records and restore | yes | yes | yes | yes | no |
| Manage TSIG keys (session, or token with `manage_keys`) | yes | yes | yes | yes (default) | no |
| Bind record groups | yes | yes | yes | yes (default) | no |
| Manage views, DNSSEC, transfers, options | yes | yes | yes | opt-in capability | no |
| Export DNSSEC / TSIG private keys (recent password or `export_private_keys`) | yes | yes | per zone capability | TSIG only (default) | no |
| Manage server TLS/ACME and system keys | yes | no | no | no | no |
| Create and delete zones | yes | yes (within quotas & suffixes) | no | no | no |
| Manage tenant members & tenant zone/group permissions | yes | yes (existing non-admin accounts in own tenant) | no | no | no |
| Create/edit/delete global accounts, tenants, servers, audit | yes | no | no | no | no |

### Record group permissions

Each `(account, group)` permission (`KindGroupPermission`) grants an independent role:

- absent (`none`): invisible (`404 not_found`); zone access alone never grants implicit access to a record group.
- `viewer`: read group metadata, RRsets, history, and visible linked zones; attach/detach on zones where the caller holds `manage_groups_binding`.
- `editor`: also edit group RRsets, apply batches, and restore group history.
- `group_admin`: also update group metadata (`description`, `disabled`, `allow_apex_ns`) and delete the group.

### Tenants

An optional **Tenant** (`KindTenant`, slug `^[a-z0-9][a-z0-9_-]{0,62}$`) groups zones (`tenant_id`), record groups (`tenant_id`), members (`KindTenantMember` with `tenant_viewer`, `tenant_editor`, or `tenant_admin`), optional resource quotas (`max_zones`, `max_rrsets`, `max_record_groups`, `max_views_per_zone`, where `0` means unlimited), and optional `allowed_zone_suffixes`.

- A `tenant_admin` can create and delete zones and record groups inside their own tenant (within configured quotas and allowed zone suffixes), manage views/DNSSEC/TSIG/transfers/options on their tenant's zones, and assign tenant memberships and zone/group permissions exclusively to **existing non-administrator accounts** within their own tenant.
- A `tenant_admin` can **never** create, edit, deactivate, or delete global accounts, modify Global Administrators, manage tenants themselves, or access resources outside their tenant (`403`/`404`).
- Effective permissions are the union of direct account permissions and inherited tenant roles (`tenant_viewer` -> `viewer`/`group_viewer`, `tenant_editor` -> `editor`/`group_editor`, `tenant_admin` -> `zone_admin`/`group_admin`), except that a direct `views_mode: "explicit"` or `record_rules` restriction on a zone strictly narrows access.

A zone, named view, or record group without a permission does not exist for who asks: the answer is the same as for one that is not there (`404 not_found`). When an account can see named views of a zone but has `none` on `@default`, default-view requests answer `403 view_access_denied`.

Everything is checked at each use. A permission taken away, an account deactivated or deleted, a token deleted or
expired stop counting at once, in the middle of a session too. What another server of the group does counts here as
soon as it arrives. A server that is apart from the others does not know, and goes on with what it has.

A change is checked twice: when it arrives, and in its turn to be written, when nothing else is written. A permission
that is taken away while the change waits is gone for it too: it is refused as usual, and nothing of it is written.

Accounts, permissions, tenants, tokens, and passwords change only from a session or from the command line. A regular
token [only reads them](#tokens) and cannot manage or export private keys unless created with explicit opt-in key
capabilities (`manage_keys` / `export_private_keys`).

The last active administrator cannot be deleted, deactivated or made something else. Only who has a password that this
server can check counts as another one.

## User names

Up to 64 letters, digits and the characters `. _ - @ +`, beginning with a letter or a digit. Letters of any script are
accepted, and characters that cannot be seen are not. Upper and lower case are the same: names are kept in lower case.
A name never changes.

A letter with an accent is the same letter whether the keyboard sends one character or two, in names and in passwords:
both are put in the form NFC of Unicode 17 before they are counted, kept or compared. The data of Unicode has its
license in `internal/auth/rules/nfc.LICENSE.txt`.

`admin.username` and `admin.password` follow the same rules, which `udns-server config check` applies.

## Passwords

- From 12 to 128 characters, any of them.
- Without the user name, in any case.
- Not one of the common passwords that the server carries: the 7,184 with 12 characters or more among the 500,000 most
  common of the list of ten million published by Mark Burnett, as it is in
  [SecLists](https://github.com/danielmiessler/SecLists) (MIT license, in
  `internal/auth/rules/common_passwords.LICENSE.txt`).
- A password given by an administrator, or by the command line, is temporary: until it is changed, the session is good
  for nothing else. The new one has to be different.
- Changing the password ends all the other sessions of the account, and an administrator who resets it ends all of
  them. The tokens stay. To stop everything at once, deactivate the account: its tokens count again if it is
  activated.
- Changing the own password always takes the current one, also for an administrator. This only keeps who finds a session
  open from changing it there: an open session of an administrator is enough to create another administrator, and that one
  resets any password. Sign out before leaving the browser.

There is no second factor: who has the password of an account has its zones, and with the one of an administrator, all
of them. Use a password manager and a different password for each site.

### When the password of an administrator is lost

In the machine of any server of the group, as the user of the server:

```sh
udns-server admin reset-password alice
```

It shows a temporary password and ends the sessions of the account, with the server running or stopped. See
[Command line](cli.md#admin-reset-password).

## Failed logins

| Failures | Of | Wait |
|---|---|---|
| 5 in 15 minutes | the same account and the same address | 15 minutes after the last one |
| 50 in 1 hour | the same address, whatever the accounts | 1 hour after the last one |

- An IPv6 address counts as its /56 network, which is what one client usually gets.
- A wrong current password, when changing the password or confirming recent password re-authentication, counts as a
  failed login.
- A success does not erase the failures before it.
- The answer is the same, and takes the same time, for an account that does not exist, a wrong password and an account
  that is not active. During the wait, nothing is checked, not even a right password.
- The counts are in the memory of the process, and go away with it.

Behind a reverse proxy that is not in `http.trusted_proxies`, all the clients have the address of the proxy: 50
failures of anybody keep everybody out for an hour. Set it.

## Cost of a password

Passwords are kept as Argon2id with 19 MiB, 2 passes and 1 thread, one of the options that the [OWASP Password Storage
Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) gives as equivalent.
The ones of RFC 9106 take 64 MiB or 2 GiB, which do not fit in the 256 MB of the container. Each hash carries its
costs, so that a later version may raise them without resetting any password.

A login cannot take the server down, nor the answers of DNS with it:

- one password is checked at a time, in a queue of 32, of which 8 of the same address and 8 of the same account, also
  with the right password. Beyond that, the server refuses at once, without checking anything, and asks to try again;
- after each one, the queue stops for as long as it took. Half of one processor is always left.

Measured in a container with 1 processor and 256 MB, on an Apple M2. The second time is with other work on the machine:

| | |
|---|---|
| One password | 25 to 95 ms |
| 100 logins at the same time, of many accounts | 32 checked in 1.7 to 4.4 s, 68 refused at once |
| Memory of 100 logins, over what the process had | 40 MiB; the limit is 64 MiB, and a test checks it |
| Sources and accounts that failed, at the most (32,768 of each) | 12 MiB |
| Each check of a permission | 0.1 to 0.3 µs; with a token, 0.3 to 0.6 µs |
| Reading 2,000 accounts, 2,000 permissions and 2,000 tokens again after a change | 25 to 85 ms |

The pause matters. With another load that took 40% of the processor, in pieces of 1 ms, 99% of them ended in:

| Passwords being checked | 99% of the pieces |
|---|---|
| none | 3 to 5 ms |
| all the time, without the pause | 41 ms |
| all the time, with the pause | 2 ms |

The 40 MiB are of a process that has little else in memory. Go lets the memory grow to twice what is in use before it
cleans: with 80 MB in use, the 100 logins took the container to 241 MiB of the 256, and to 183 MiB with
`GOMEMLIMIT=160MiB`, in the same time. So the server sets this limit by itself, to five eighths of the memory that the
container, or the systemd unit, may use: 160 MiB of 256. `GOMEMLIMIT` in the environment comes first. The record
`started` of the log has the value, in `memory_limit_bytes`. The signatures of DNSSEC [are counted](dns.md#when-the-memory-is-not-enough)
against it.

Who has no account needs some 1,500 networks to keep the queue full, and the logins of the others out: 50 failures an
hour each, at 20 passwords a second. A right password is no failure, so who has an account needs no such number, and that
is what the limit of each account is for: one account, from any number of networks, leaves 24 of the 32 places to the
others. Four accounts together can still fill the queue, from four networks: deactivate them. The sessions and the tokens
in use go on, and so does DNS. Keep the HTTP port closed to who does not need it.

## Sessions

A session ends after 30 minutes without use (`auth.session_idle`) and 24 hours after the login (`auth.session_max`).
What a page asks for by itself is no use. It is good only in the server where it began, and ends when that server
restarts. An account has at most 100 in each server: one more ends the one that was used the longest time ago.

Sensitive key operations from a web session — exporting DNSSEC, TSIG, or server TLS/ACME private keys, and rotating
`master.key` — require an explicit **recent password confirmation** within a 5-minute window (`ReauthWindow`). A new
login starts without recent confirmation so an unattended browser session cannot export private keys or rotate
`master.key` until the current password is confirmed again. Changing the password clears recent confirmation on the
current session and ends all other sessions of the account. Failed password confirmations apply the same rate limits
and constant-time Argon2id queue as logins.

The last login of an account, and the last use of a token, are also of each server, and only since it started.

## Tokens

A token belongs to an account, and always applies the **intersection** (lowest role and narrowest scope) of the account's effective permissions and the token's `scope`:

- a `role` (`viewer`, `editor`, `zone_admin`, or `administrator`);
- `zones`: explicit list of zones, `null` for all zones of the account, or `[]` for group-only tokens;
- optional `views`: per-zone list of allowed views (including `"@default"`), restricting the token to specific views even when the account can access others;
- optional `all_record_groups: true` or `record_groups: [...]`: restricts which reusable record groups the token can access (when omitted, a token with `zones: null` inherits the account's record groups, while a zone-scoped token has no record group access unless explicitly granted);
- optional `capabilities`: opt-in subset of per-zone capabilities (`manage_dnssec`, `manage_views`, `manage_transfers`, `manage_tsig`, `manage_groups_binding`, `manage_generate`, `manage_options`);
- optional `manage_keys: true` (default `false`): explicit opt-in capability authorizing key lifecycle operations
  (DNSSEC key import/lifecycle, TSIG key create/import/update/rotate/delete, server TLS/ACME installation and renewal,
  system secret generation, and `master.key` rotation) within the account's role, zone capabilities, and scope;
- optional `export_private_keys: true` (default `false`): explicit opt-in capability authorizing export of private key
  material (DNSSEC, TSIG, and server TLS/ACME) within the account's role, zone capabilities, and scope. Even a Global
  Administrator token cannot export private keys without `export_private_keys: true`;
- optionally, only TXT records whose first label is `_acme-challenge`, also below one name alone. Such a token reads and
  changes only these records: the list of a zone has the ones that it reaches, and no other. Of its zones it also sees what
  is about the whole zone, such as the number of sets, the serial and the state of DNSSEC;
- optionally (mutually exclusive with `_acme-challenge`), granular `rules` (F11) restricting record reads and edits to
  matching `(pattern, types)` entries (default view only unless paired with explicit `views`);
- optionally, an expiration.

`manage_keys` and `export_private_keys` cannot be combined with `acme_only`, granular `rules`, or explicit `views`.
Server-wide TLS/ACME and system key actions further require an unrestricted Global Administrator token (role
`administrator`, `zones: null`, and no `views`, `rules`, `acme_only`, `capabilities`, or `record_groups` restrictions).
When both flags are omitted (`false`), tokens remain backward-compatible with older peers and keep the default
restriction against key operations (`D-0053`, amended by `D-0071`).

The value appears once, when the token is created: `udns_`, 16 digits that identify the token, `_` and 64 random
digits. The servers keep only its SHA-256. If a token leaks, the first digits say which one to delete.

A token does not change who has access, whatever its role: it cannot create, list or delete tokens, create, change or
delete accounts, permissions, or tenants, nor change a password. One that leaked would leave behind what goes on after
it was deleted. A token of an administrator for all the zones reads the accounts and does the rest that the account does
(except key lifecycle/export unless explicitly granted `manage_keys` / `export_private_keys`): prefer a lower role and
a list of zones.

An account has at most 100 tokens, each with its own name.

A token with a restriction that this version of the program does not know, made in a newer server, is refused here.

## First administrator

On a server with `sync.new_group`, `admin.username` and `admin.password` create the first administrator when there is
no active one. The password is temporary. Remove both keys after the first access: while they are there, with an active
administrator in the group, each start of the server says so in the log, as a warning, also without `sync.new_group`.

An account that already has that name is not changed.

While there is no active administrator, the server says so in the log when it starts, and in `GET /status`.

## A group without administrators

Servers that are apart from each other cannot know what the others do: each one may take a different administrator
away, and both follow the rule of the last one. When they connect again, both changes count, in all of them, and
nobody is left to administer the group. DNS, the editors and the viewers go on.

The way out, in one server:

1. Set `sync.new_group: true`, and `admin.username` and `admin.password` with a name that **no account has**. In a
   server that has data, `sync.new_group` does nothing else.
2. Restart it. The account is created, and goes to the other servers.
3. Sign in, give the role back to who had it, and remove the three keys.

To avoid it, make changes of administrators with all the servers connected.

In the same way, two changes of one account made in servers that are apart do not mix: the newest one stays whole. A
new password may so be lost to a change of e-mail made elsewhere at the same time, and the old one counts again: look
at the history after a separation.
