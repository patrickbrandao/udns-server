# Storage

Each server keeps everything that must survive a restart in one SQLite database, in its data folder (`data_dir`). There
is no external database. DNS answers come from memory and never read it.

`udns-server serve` opens the database when it starts, and does not start without it: the message says the
reason. The [API](api.md), the [web interface](web-interface.md), the [CLI](cli.md), [DNS UPDATE](acme.md)
and [MCP](mcp.md) change what is in it, including zones, named [views](views.md), records, DNSSEC keys,
accounts and group membership.

## Files

| File in the data folder | Content |
|---|---|
| `udns.db` | the database |
| `udns.db-wal`, `udns.db-shm` | latest changes, not yet in `udns.db`, and their index; part of the database while the server runs and after a crash, gone after a clean stop |
| `master.key` | master key: 64 hexadecimal digits and a line feed |
| `udns.sock` | local administration socket for [CLI](cli.md) commands (`status`, `healthcheck`, `admin reset-password`, `server remove`, `query-log`, `debug`, `backup create`, `backup restore --zone`, `zone import`, `zone export`, `zone mem`, `zone resync`, `zone notify`), only while the server runs; not part of a backup |
| `udns.db.schema-<n>` | copy of the database made before a migration from schema version `n` |
| `tls/managed.pem`, `tls/managed.key.enc` | server-local managed TLS certificate chain and private key encrypted under `master.key` (`SealLocal`/`OpenLocal`); vital until replaced or removed |
| `tls/pending-csr.key.enc`, `tls/pending-csr.json` | server-local pending CSR private key (encrypted under `master.key`) and CSR metadata; removed on completion/cancellation or after 30 days by the daily purge |

All of them belong to the service user, with mode 0600. When the server starts and finds one of them open to other
users, it sets the mode to 0600 and reports a warning. `udns.db` and `master.key` may not be symbolic links; the data
folder itself may be one.

The data folder must be on a local file system. Network file systems often lack the locks and the shared memory files
that SQLite needs, and the server refuses to start when it notices that.

The server must be able to write these files and the folder. If it cannot write `udns.db`, `udns.db-wal` or
`udns.db-shm`, it refuses to start, says which one and why (`permission denied`, for instance), and changes nothing.
The exception is a read-only file that is also open to other users, with mode 0444 for instance: as above, the server
sets its mode to 0600, reports the warning and starts.

## Durability

A change is confirmed only after it is on disk: the database uses the write-ahead log of SQLite with
`synchronous=FULL`, one `fsync` per confirmed transaction. A crash, a `SIGKILL` or a power failure leaves each
transaction whole or absent, and confirmed ones are kept, as long as the disk honors `fsync`.

When the disk is full, the change is refused with an error and nothing of it is kept, what was confirmed stays readable,
and writing works again once there is space, without a restart. A migration whose copy does not fit is refused before it
changes the database.

When the server cannot start because SQLite could not use a file, the store tries to write a small file in the data
folder, removes it, and adds the error of the system, if there is one. `no space left for the database` then means that
the disk, or the quota of the user, is full: after a crash, even reading needs 32 KB for the index of the log. Free some
space and start the server again: nothing was lost.

When the disk fails while a change is being confirmed (an input/output error, also in the `fsync`), nobody can tell
whether the change is on disk:

- the error says `the result of the write is unknown until the server restarts`;
- from then on the server refuses every write with `the database accepts no writes until the server restarts`, followed
  by the cause. These writes change nothing;
- reading goes on and does not show the change, and DNS queries are still answered;
- within about a second, the log has an `error` record, `the database stopped taking changes`, with the cause; `/readyz`
  says `writes stopped`, still with the code 200; and the metric `udns_database_writes_stopped` is 1.

Check the disk and the system log, then restart the server. After the restart the change is there whole or not at all:
look before making it again.

## Changes, versions and batches

Every change, from any interface, is made in a batch: from 1 to 1000 items and at most 1 MB, counting the previous
values. An item alone has at most 511 KB (including any optional per-RRset metadata and private part), so that an edit
of it always fits. All of a batch is written, or nothing. Each item has a version of its own: a zone (or named
[view](views.md)), a set of records with the same name and type (per view, together with its optional `disabled`,
`comment`, `expires_at`, `auto_hints`, `weights` and `override_groups` metadata), a reusable record group
(`record-group`, schema version 10) and its relative record sets (`group-rrset` in `group_rrset`, with deleted-group
history in `dropped_group_rrset` and `group_created` lineage), an account, a permission (`permission`), a granular
zone/view permission (`scoped-permission`, with view rules inside its JSON payload and both zone and account owners),
a record-group permission (`group-permission`, owned by both its account and record group — storing its `group_created`
lineage in `item.zone_created` so deleting or recreating either owner voids it automatically), a tenant (`tenant`,
keyed by slug `^[a-z0-9][a-z0-9_-]{0,62}$`), a tenant membership (`tenant-member`, owned by its account), a dynamic
`$GENERATE` rule (`generate-rule`, keyed by zone, view, and rule ID, up to 128 per zone/view, `content: true`), a
token, a key, a server. Primary zones (`ZoneData`) and record groups (`RecordGroupData`) also carry an additive optional
`tenant_id` slug (`D-0034`), with lock-free in-memory resource quota counting (`TenantResourceCounts`) and per-view
own-RRset counting (`ZoneViewRRsetCount`). For named views where the caller has no access to `@default`,
`ZoneEffectiveRRsetsWithOptions` (`IncludeDefaultView: false`, optional `CanSeeGroup`) composes strictly the view's own
RRsets and visible view-attached groups without leaking default-view records, groups, or templates, and
`HistoryQuery.AllowedView` filters individual changes and completely omits batches with zero visible changes.
Because per-RRset metadata lives on its own `KindRRset` item (`rrset.meta`, schema version 8) rather than inside
`KindZone`, concurrent edits to different records or zone options never overwrite each other, record edits never change
`Zone.version`, batches and zone imports keep the full 1000-RRset capacity, zones with thousands of annotated records
never hit the 511 KB item cap, history restores and `DNS UPDATE` never leave phantom metadata behind, and single-record
changes keep incremental zone patching and IXFR diff chains intact. Existing databases migrate legacy
`ZoneData.RRsetMeta` entries automatically on startup, and peers running the previous minor release remain
wire-compatible during rolling upgrades.

Reusable record groups are stored once in SQLite (`item` + `group_rrset`) and referenced by ordered name lists
(`record_groups`, up to 32 per primary zone and 32 per named view) without duplicating RRsets into each zone. Editing a
record group writes a single HLC batch; the store consults an in-memory reverse dependency index (`group -> zones/views`),
recompiles all affected zones and named views in strict precedence order (`view own > view groups > zone own > zone
groups > legacy template`), re-resolves `auto_hints` and weighted round-robin pools, advances monotonic SOA serials,
records IXFR diffs, re-signs DNSSEC-enabled zones, and triggers `DNS NOTIFY`. Expired group RRsets (`expires_at`) are
removed automatically by the server expiry loop, generating normal synchronized batches and recompiling linked zones.

Dynamic `$GENERATE` rules (`KindGenerateRule`, specs/023, `D-0072`) are stored as compact JSON items (~200–500 bytes
each, up to 128 per `(zone, view)`) without materializing their synthesized ranges into SQLite or the zone RRset tree.
On startup and on every edit, the store pre-compiles own rules sorted by `(priority, id)` together with active
bidirectional paired rules (`linked_pair: true`) inherited from other enabled primary zones into the immutable
lock-free `ServedSnapshot` (`LookupGenerate` and `ZoneForView`, zero allocations on the hot path). Creating, updating,
or deleting a `linked_pair` rule recompiles the complementary zone's snapshot atomically; if the target zone is later
deleted, disabled, or changes `kind`, paired synthesis is suspended silently with an operational warning on the source
rule without affecting the source zone. Both `$GENERATE` rules and `Auto-PTR` may coexist with DNSSEC (`D-0072`):
`ZoneToSign.HasDynamicSynthesis` signals the signer whenever a zone/view has at least one active own/paired `$GENERATE`
rule or `Auto-PTR`, triggering on-the-fly DNSSEC signer updates/invalidation (including cross-zone cache invalidation
when `suppress_paired_override: true` overrides change on a paired zone). Operational warnings are exposed via
`ZoneInfo.GenerateWarnings`, `ViewInfo.GenerateWarnings`, and `Store.GenerateWarnings` (covering RSA keys with dynamic
synthesis, NSEC3 fallback to RFC 4470 dynamic NSEC, `allow_transfer` expansion advisories, and unavailable paired target
zones).

A version is the time of the change, a counter and the identity of the server that made it, and it is always newer than
any version that this server has seen. So a server whose clock is wrong does not make later changes be ignored, but keep
the clocks right with NTP: signatures depend on them.

| Version of a batch received, against the clock of this server | What happens |
|---|---|
| up to 10 seconds ahead, or behind | it is applied |
| more than 10 seconds ahead | it is applied and reported |
| more than 24 hours ahead | it waits, and is reported: `the batch is more than 24 hours ahead of the clock of this server` |

While a batch waits, the next ones made in the same server wait too, and the ones of the other servers do not. A batch of
any server may have to wait, also of one whose clock is right: a version is newer than any other that its server has
seen, so that the server that takes a version from a clock far ahead gives its next changes a later one. Look for the
wrong clock in the whole group, and not only in the server of the batch that waits.

Nothing is lost: correct the clock that is wrong. If it is the one of this server, the batches go in as soon as it is
right. If it is the one of the other server, what that server made meanwhile has a wrong version that no correction
changes: if it is years ahead, remove that server from the group and let it start again without data, as a new one.

An edit says which version of each item it was made over. If one of them changed meanwhile, the whole edit is refused,
with the current values (up to 1 MB of values per batch; any further conflicts still carry their key and current version).

One edit is written at a time. Before that, in its turn, the server asks again whether its author may make it: see
[Accounts and access](accounts.md#roles). What another server already accepted is not asked again here.

When servers change the same item apart from each other, the newest version stays in all of them, whatever the order in
which the changes arrive. The other rules follow from this one:

- **Deleting a zone or an account** deletes what belongs to it. Each change says on which creation of the zone and of
  the account it was made, so what a server does on the old one without knowing of the deletion, however late, has no
  effect: it does not bring a deleted zone back, and a token made for a deleted account is worth nothing in a new
  account of the same name.
- **A deletion newer than a new creation** deletes it too, also when the server that made the deletion did not know that
  the zone or the account had been created again.
- **Creating it again** starts from nothing. If two servers do it at the same time, the newest of the two new ones stays,
  whole, and the other one goes.
- In both cases, the result of the batch says, in a server that had what was lost, which zone or account it was and which
  batch had created it, and the [history](#history) marks it: what was lost can be restored from there.
- **Two servers that create the same zone at the same time**, when it was never deleted: the sets of both stay. The same
  goes for accounts.
- **A CNAME and other types at the same name**, created in different servers: the CNAME stays active if it is newer
  than all the others; if not, it is the one that becomes inactive. Inactive sets are kept, and come back when the
  active one is deleted. A single server refuses to create this.
- **A set that this version of the program does not accept**, made by a server of another version, is kept and sent on
  as it came. It is inactive here, with the reason, until a version that accepts it starts. See
  [below](#sets-that-are-not-accepted).

A change that lost is kept in reserve while a deletion that has not arrived yet could void the one that won, and not it.
Servers that work well need at most one for each server that changed the item. The limit is 256 for each item; beyond it
the oldest ones leave, the result of the batch or of the edit says which item it was, and nothing is refused. They come
back from the batches kept once there is room. It means that a server of the group has a defect: the author and the
origin in the history of the item tell which one.

In Primary and Catalog zones, the serial of the SOA record is monotonic: `max(unix_seconds, previous_serial + 1)`
modulo 2^32 (RFC 1982 arithmetic), so rapid edits within the same second still advance the serial and it never goes
back even after the zone is deleted and created again; the serial typed in the record is ignored. In Secondary and
Secondary Catalog zones, the SOA serial comes directly from the upstream Primary.

Names are kept in lower case.

### Private parts on the way

The keys, the hashes of passwords and tokens, and the e-mail addresses go from server to server in the batches, but each
server only keeps the ones of the current version of each item. So a server that passes on an old batch of another one
may not have them any more. The batch then says that they were left out, and the server that receives it knows that the
item has a private part that has not arrived: it does not use the item to sign or to authenticate, and refuses to edit
it, unless the edit gives a new private part or deletes the item:

```
the private part of the item has not arrived from the other servers yet; wait for it, or give a new one
```

This ends by itself as soon as the newer version of the item arrives, or the same batch from a server that still has the
private part. The server asks for these batches again, apart from what it tells the others that it has received: a
private part that does not come holds back no other change. The store says how many items wait, and in which batches.

If it lasts while all the servers are connected, no server has it any more, as when the only one that had it is lost:
an administrator ends it by giving a new one. A change in reserve may wait for its private part too. It is counted apart,
because there is nothing to edit in it.

### Two servers with one identity

The error `another server has batches with the identity of this one` means that two servers run with the same identity,
or that the data folder of this one is an old copy put back by hand. The server goes on answering and taking edits, but
the others refuse what it does. Stop it, move its data folder away and let it start again without data: it gets a new
identity, and the data from the other servers. Never copy a data folder to make another server.

## Zones in memory

The server reads all the zones when it starts, checks them and keeps them in memory, ready for the answers. Queries read
them without waiting for anything, and go on when the database fails.

Each batch takes their place whole, also when it changes several zones, right after the database confirms it: no query
sees a part of it. When the database refuses a batch, or its result is unknown, the zones in memory stay as they were.

The memory also has what the lists of the API need of each zone: its versions, how many sets it has, and which ones are
inactive or are ACME challenges. So the server finds the sets of a page without reading the whole zone from the disk.

An edit makes again only the names that it changes and the ones that depend on them: the names below a delegation that comes
or goes, and the records that lead to a name whose addresses are no longer the same. The rest of the zone is shared with the
one from before, which the queries in progress go on reading. A batch of another server, a restoration and a dry run are made
in the same way. The whole zone is made again, with the same result, when a batch changes more than a quarter of its names, when the
zone gains or loses its SOA, and from time to time, so that what was replaced leaves the memory.

Measured with 50,000 sets of records, without DNSSEC, in a container with one processor and 256 MB, on an Apple M2 busy with
other work (a load of 4 to 5 for 8 processors), with 300 edits of one set, one after another:

| | 500 zones of 100 sets | 1 zone of 50,000 sets | 1 zone of 50,000 sets, all with a warning |
|---|---|---|---|
| Start | 0.1 s | 0.1 s | 0.1 s |
| Memory of the process after it | 45 MB | 44 MB | 54 MB |
| An edit of one set, from the request to the answers: median | 5.5 ms | 7.3 ms | 9.1 ms |
| The same: 99% of them | 14 ms | 14 ms | 24 ms |
| Largest memory of the container during the edits | 74 MB | 88 MB | 126 MB |

[performance.md](performance.md) has the same with lists and queries at the same time.

### In-memory domain tree and cross-zone search

Cross-zone record search (`Store.SearchRecords`) and lazy right-to-left domain tree expansion (`Store.ZoneTreeBranch`)
operate directly on the existing lock-free in-memory zone snapshot and pre-compiled `$GENERATE` index without keeping
extra search indexes in RAM at rest or touching the DNS query hot path (`D-0073`):

- Active zone records, attached record-group provenance (`origin`, `source_group`, `merged_from`, `overridden`), record
  group definitions, and O(1) `$GENERATE` synthesis (for concrete FQDNs and IPv4/IPv6 addresses, respecting explicit
  override precedence, `suppress_paired_override`, and `D-0067` opaque `paired-<hash>` redaction for cross-tenant
  inherited rules) are evaluated entirely in memory with zero SQLite reads.
- Disabled and inactive direct RRsets (and rare cross-boundary group merges) are hydrated on demand in a single
  read-only SQLite transaction only when matching candidates exist or fall on the paginated tree slice.
- Regular expressions and wildcards compile exclusively with Go's linear-time RE2 engine (`ErrInvalidRegex` on
  malformed or non-RE2 patterns), enforcing strict multi-tenant scope and named-view isolation (`DefaultViewReadable:
  false` never leaks records or groups inherited from `@default`), deterministic ordering, `MaxResults` truncation
  (default `5000`), and periodic context-cancellation checks.

### Problems of a zone

An edit is checked against the zone that it would leave, with the rules of [dns.md](dns.md#checks-of-a-zone), and
refused only for the problems that it makes itself. The zone may already have others, left by edits made at the same time
in different servers: an MX to a name that became an alias, for instance. They do not stop other edits, such as the
renewal of a certificate. They come back with the result of each edit of the zone, as warnings, until someone repairs
them. A new warning of `dns.md` comes back once, with the edit that caused it.

An edit may cause a problem in a set that it does not touch. Deleting the records of a name may bring back an alias that
had lost to them, where an MX leads: that edit is refused too. So is the deletion of an alias that brings back an MX that
leads to another alias. The error is of the deletion, and says which records would come back and why they cannot:

```
item 1: name: the deletion would bring back the inactive CNAME records of this name; delete them in the same edit, or
solve this first: example.com. MX exchange mail.example.com.: the name is an alias (CNAME) in this zone; use the name
that the alias leads to
```

To get rid of both, delete both in the same edit.

### Sets that are not accepted

A set made by a newer version of the program, with something that this one does not know, is not used in the answers of
this server: to who asks for it, it does not exist. When the server starts, it gives one warning for each zone that has
such sets. When one arrives from another server, the store returns it in the result of `Apply`, and the
[synchronization](sync.md) engine logs the warning.

If that set is the SOA or the NS of the zone, the zone goes on answering with its other records, because another server
of the group may not be within reach:

- without the SOA, what does not exist gets `SERVFAIL`, and so does a question for the SOA. The resolver then tries
  another server, and keeps no false answer;
- without the NS, a question for it gets an answer without records.

Edits of the zone are accepted, with a warning. The way out is to update the program of this server. Writing the set over
also works, but it replaces the set in every server.

### Signatures before the answers

A zone with DNSSEC keys is signed before it takes the place of the one in memory. No query sees a zone half signed, and
an edit is confirmed only once its signatures are in the answers. The exception is an edit that needs more signatures than
can be made while the other edits wait, such as a large import, or a new key in a large zone: it is confirmed at once, and
the zone is signed apart. [DNSSEC](dns.md#while-a-zone-is-not-signed-as-it-should-be) says what the answers have until
then.

When the zones of an edit cannot be signed within 10 seconds, the edit is refused with `the zone could not be signed`,
and neither the database nor the memory changes. Two cases go in all the same, with the failure in the result:

- a batch of another server, because all of them have to come to the same data;
- an edit of a zone that already could not be signed before, because the edit may be what repairs it.

The answers then go on with the zone as it was last signed. If it never was, they have no signatures or, when a DS record
may be at the registrar, they are `SERVFAIL`. The next edit of the zone signs it whole, and the server tries again every
minute.

## DNSSEC state

The store keeps the keys of each zone, what was last confirmed of the DS of each key at the registrar, what the
administrator wants, and the kind of denial of existence. The state comes from all of them, and is the same in every
server that has the same batches. A zone that has keys is signed, whatever the state.

| State | Next step |
|---|---|
| `unsigned` | none: the zone has no keys |
| `awaiting_ds` | `publish_ds`: publish the DS at the registrar |
| `active` | none |
| `rolling` | `replace_ds`: replace the DS of the old key, then `wait_ds_ttl` (for algorithm rollovers: `wait_alg_sig`, `replace_ds`, `wait_ds_ttl`, then `wait_alg_retire`) |
| `disabling` | `remove_ds`: remove the DS at the registrar; then `wait_ds_ttl` |

The state says from when each step may be taken: once the resolvers have forgotten what the zone answered before the new
key, or, in `wait_ds_ttl`, the old DS. Without another value, a DS counts as forgotten after 24 hours; at the end of
DNSSEC, the DNSKEY records that were checked with it have to be forgotten too. The store keeps
the instants, and does not take the steps by itself: [dnssec.md](dnssec.md#waits) says who does, and when. What each server
counted of its waits — including which DS records have been shown and the remaining decay of higher TTLs that this server
previously served — is in its own database, in the table `dnssec_wait`, and does not go to the others.

Two steps taken at the same time in different servers leave one of the states above, the same in all of them:

| In one server | In another one | What stays |
|---|---|---|
| enable | enable | both keys sign; the newest one is the one of the zone, and the other one is spare |
| change the key | change the key | the same, over the key whose DS is published |
| change the key | disable | what was asked for last; the key whose DS is published stays |
| confirm the new DS | cancel the change of key, or disable | the confirmation counts, whichever came first: the key whose DS is published is not deleted |
| confirm that the DS was removed | cancel the end of DNSSEC | the zone stays signed, and waits for its DS again |
| choose NSEC or NSEC3 | anything else | both |

A spare key is one that is not wanted and whose DS nobody confirmed. It is kept, and is deleted at the end of the next
change, or [after 30 days](dnssec.md#keys-that-are-of-no-use). Keys are deleted only at the end of a wait, after the DS was confirmed to be out, or when they are spare. A zone
has at most 10 keys: a change of key is refused above that.

A confirmation is refused while the [private part](#private-parts-on-the-way) of a key that it concerns is on the way,
unless the administrator says that no server has it any more.

## History

The batches kept are the history: who made each change, where from, when, the value before and the one after. A change
that lost to one made elsewhere at the same time is marked, also when that one is the deletion, or the new creation, of
its zone, record group or account. The deletion of a zone or record group says what was the newest change of its content
(the zone itself, its sets of records, its DNSSEC keys and their state; or the record group and its group RRsets) that
its server knew, and the content that is newer than that is marked. An older change
that had not reached that server either is not: the history cannot tell it from the ones that it knew. Nor can it for
TSIG keys and permissions, which are not content and so have no such mark: if a zone was deleted while other servers
were apart, look in the history for the ones made in them. They are marked when the zone or the account that they were
made in was created without that server knowing of it, or deleted before. [Restoring](#restoring) is a new change with
an old value, so the history is never rewritten. The sets of a deleted zone (`dropped_rrset`) and deleted record group
(`dropped_group_rrset`) are kept too, to show or restore them as they were.

Keys, hashes of passwords and tokens, and e-mail addresses are never in the history, not even encrypted: they are only
in the item, encrypted with the master key, and go away with it. They cannot be restored from the history.

The daily retention routine removes expired history entries locally on each server without propagating deletions to other
servers (see [Retention and local operational logs](#retention-and-local-operational-logs)).

### Restoring

The records of a zone or record group can be restored from the history: one set of a batch, all the ones that a batch
changed, or the whole zone or record group as it was at an instant. Of a batch, the values are the ones from before it
or, for what lost to another change, the ones that it wrote. The result is one new batch, checked as any other edit,
and restoring that batch in turn undoes it (for record groups, restoring also recompiles and re-signs all linked zones).

- **A preview comes first.** It does the same and then undoes it: it says what would change, and what is wrong with it.
  The restoration is refused if anything of the zone changed since the preview, so that nobody writes what nobody saw.
- **Changes made after the batch are lost.** The preview has the sets that changed after it. The restoration of an
  instant takes away everything that came later.
- **Only records and `$GENERATE` rules come back,** as the zone had them in its answers. Keys, secrets, permissions and
  settings stay as they are now, and the result lists them, with the sets that were [inactive](#changes-versions-and-batches)
  then. Both `Store.Restore` (batch and instant scopes) and `backup restore --new-group` / `--zone` preserve
  `$GENERATE` rules across the default view and named views.
- **A deleted zone has to be created again first.** Then restore the batch that deleted it, or an instant before it.
  If the deleted zone had more than 1000 sets (or more than 1 MB), restore individual sets from the deletion batch
  (scope `rrset`) until the rest fits in one batch; this works even after older history batches have expired, as long
  as the deleted sets remain kept for the history. Its DNSSEC keys do not come back: if the DS is still at the
  registrar, remove it there before the zone answers.
- **It has to fit one batch.** Above 1000 sets or 1 MB nothing is written, and the error says how many sets there are
  and which smaller scope works (`one set at a time` for a deletion batch, `one batch at a time` for an instant):

  ```
  the restoration would change 1200 sets of records: the batch has more than 1000 items; restore smaller parts, such as
  one set at a time
  ```

- **A state with problems does not come back.** Simultaneous edits of different servers may have left the zone with
  [problems](#problems-of-a-zone) that no edit may make: the restoration is refused, with the reason for each item.

Any other edit can have a preview too.

## One process per data folder

A second server on the same data folder is refused with `the data folder is in use by another udns-server process`, also
when it runs in another container that mounts the same volume. The lock is held on the folder by the operating system
and ends with the process, even after `SIGKILL`: there is no lock file to delete.

Copy the database by hand only with the server stopped, and take `udns.db-wal` along if it is there.

## Start after a crash

A crash leaves `udns.db-wal`, with the last changes. The next start recovers the database from both files, and only then
looks at what is wrong with it: damage in a part of `udns.db` that the log has whole does no harm. When the database is
refused for its header, its schema or its master key, both files stay as they were: `udns.db-wal` is only moved into
`udns.db` after these checks.

If `udns.db` is missing or empty and `udns.db-wal` is there, the server refuses to start, rather than start without data.

## Master key

Secrets in the database (DNSSEC and TSIG keys, hashes of passwords and tokens) and server-local managed TLS private
keys (`tls/managed.key.enc`, `tls/pending-csr.key.enc`, sealed via `SealLocal` / `OpenLocal`) are encrypted with
AES-256-GCM and a key derived from `master.key`, which is drawn on the first start. A copy of the database or `tls/`
folder without `master.key` reveals none of them; the database still shows non-secret metadata such as zones and account
names.

Each encrypted secret is tied to its item (or local file purpose via AAD): copied to another item or purpose, it does
not open.

### Status and atomic rotation

`Store.MasterKeyStatus` reports non-sensitive metadata about the active master key:

- `Fingerprint`: the first 16 lowercase hexadecimal digits of `SHA-256(key_check)`, derived solely from the database
  verifier and never from the raw key bytes;
- `RotatedAt`: the UTC modification time of `master.key` on disk;
- `EncryptedSecrets`: the total number of rows with `private IS NOT NULL` across the `item` and `reserve` tables.

`Store.RotateMasterKey` rotates `master.key` locally and atomically without blocking DNS queries:

1. Accepts a caller-supplied 32-byte key (rejecting invalid sizes or the current key with `ErrKeyInvalid`) or generates
   32 random bytes with `crypto/rand`.
2. Inside an exclusive SQLite write transaction and keyring lock, decrypts every encrypted secret in `item` and
   `reserve` with the old key, re-encrypts it with the new key (immediately zeroing each plaintext buffer with `clear()`),
   and updates `server.key_check`.
3. Writes `master.key.tmp` (mode `0600` + `fsync`, removing any stale pre-commit leftover whose key does not match the
   current `server.key_check`), runs the optional two-phase local re-encryption callback (`prepare` -> `commit` /
   `abort`) to stage re-encrypted `tls/managed.key.enc` and `tls/pending-csr.key.enc` temporary files without
   overwriting live files, commits the SQLite transaction, swaps the active keyring and in-memory sealed DNSSEC copies,
   atomically renames `master.key.tmp` over `master.key` (plus directory `fsync`), invokes `commit()` to activate the
   prepared local files, and clears all temporary key buffers (`D-0064`). Any error or cancellation before SQLite
   commit calls `abort()` to discard staged local temporary files, rolls back SQLite cleanly, and removes
   `master.key.tmp`. If the post-commit rename of `master.key.tmp` fails, in-memory state and local files remain
   coherent with the committed database, `master.key.tmp` is preserved on disk holding the committed key, and further
   writes are stopped (`ErrWritesStopped`) until recovery.

Keep an up-to-date backup of `master.key` apart from copies of the database (and refresh that copy after every
rotation): without it, the secrets are lost. On startup, the server never replaces the key of a database that has data.
It refuses to start, changes neither `udns.db` nor `udns.db-wal`, and says which case it is.

| Message | What to do |
|---|---|
| `the master key is missing` | restore the `master.key` that goes with this database |
| `the master key is not the one of this database` | the key is valid, but of another server, and the database is not damaged: restore the right key |
| `the master key file is not valid` | the file is cut short, is not hexadecimal or is not a regular file: restore it |
| `the database is damaged` | the problem is in the database, not in the key. Before restoring it, check the disk: see below |

`the database is damaged` also appears when the disk fails to read the file, and then the file itself may be good. Look
for input/output errors in the system log, and check the disk. If it is failing, stop the server and move the data
folder, with `udns.db-wal` if it is there, to another disk. Restore the database only if the message goes on with a disk
that works, or if the file cannot be read whole any more.

When `master.key` is there and `udns.db` is missing or empty, the server starts without data, keeps the key and reports a
warning. An interrupted first start leaves the folder like that, and so does the loss of the database: in this case, stop
the server and restore the database.

## Migrations

The schema of the database has a version. On start, a newer program applies the missing migrations, each in a
transaction of its own: an interruption leaves the database before or after a migration, never in the middle, and the
next start goes on from there.

Before the first one, the server copies the database to `udns.db.schema-<n>`, where `n` is the version it had. When the
migrations succeed, two copies are kept: this one and, of the others, the one with the highest `n`. The dates of the files
do not matter.

An older program refuses a database of a newer version (`ErrNewerSchema`). How to roll back depends on whether the
server belongs to a synchronized multi-node group (`D-0066`):

### Roll back one server in a multi-node group (recommended)

**Do not** restore `udns.db.schema-<n>` on a single member of an active multi-node group. The pre-migration copy keeps
the previous `ServerID` and sequence counters (`origin.highest`), while the upgraded binary already replicated at least
one newer batch (including its automatic `Software` registration batch) to peers; reusing the same `ServerID` and
sequence numbers causes `ErrSequence` / `duplicate_identity` warnings and loses post-rollback edits.

Instead, rejoin the server cleanly (neighboring minor versions synchronize in both directions per `D-0034`):

1. Stop the server.
2. Remove `udns.db`, `udns.db-wal` and `udns.db-shm` (or switch to a clean data folder while keeping your configuration
   and `sync.group_secret`).
3. On a healthy peer (via Web UI, API or CLI), remove the old server identity from the group list.
4. Start the older program. It draws a fresh `ServerID`, enters `waiting`, and receives the up-to-date snapshot from
   healthy peers with **zero lost edits**.

### Roll back a standalone server (or the entire group simultaneously)

Only when running a **single standalone server** (no peers) or when rolling back **every server in the group at the
same time** before any peer keeps newer batches (if only one node survives to form a new group, restore an encrypted
backup with `backup restore --new-group` instead so it gets a fresh `ServerID`):

1. Stop the server.
2. Move `udns.db`, `udns.db-wal` and `udns.db-shm` out of the data folder. Leaving `udns.db-wal` behind would mix changes
   of the newer database into the restored one.
3. Copy `udns.db.schema-<n>` to `udns.db`, owned by the service user. Keep `master.key` as it is.
4. Start the older program. Changes made after the migration are not in the copy.

## Retention and local operational logs

In addition to synchronized DNS and access data, the database keeps local-only tables that are never synchronized across peers:

- `audit_log` (schema version 6): administrative and security actions on accounts, keys, zones and servers (reverse-paginated, filterable by account, kept for 1 year by default via `retention.audit`).
- `access_log` (schema version 6): HTTP API and MCP request records without request bodies (reverse-paginated, filterable by account, kept for 1 year by default via `retention.access` or up to a fixed FIFO safety cap of `1,000,000` rows, whichever comes first).
- `local_switch` (schema version 6): server-local switches (`query_log` and `debug`) with optimistic versions and mandatory deadlines up to 72 hours. Because the deadline is persisted, a timed switch turns itself off automatically even after a process restart.
- `local_zone_serial` (schema version 7): strictly monotonic local SOA serial per `primary` and `catalog` zone.
- `local_ixfr_diff` (schema version 7): local IXFR diff history per `primary` and `catalog` zone, pruned after `max(SOA.Refresh + SOA.Retry + 300s, retention.ixfr_min)`.
- `local_secondary_state` (schema version 7): local operational state and SOA timers (`serial`, `state`, `last_refresh`, `last_attempt`, `next_refresh`, `expire_at`, `last_error`, `zonemd_status`, `owner_catalog`, `catalog_uid`) for `secondary` and `secondary_catalog` zones.
- `local_secondary_rrset` (schema version 7; updated in schema version 9 to key by `(zone, owner, rrtype, covered_type)` so `RRSIG` sets preserve distinct per-covered-type TTLs and 32 KiB budgets): local transferred RRsets for `secondary` and `secondary_catalog` zones.

Per-zone query logging (`query_log_enabled` and optional `query_log_until`) is stored inside the synchronized zone item (`KindZone`), so turning it on or off for a zone replicates across the group while still expiring automatically by the local clock when a deadline is set.

Local tables (`audit_log`, `access_log`, `local_switch`, `dnssec_wait`, `local_zone_serial`, `local_ixfr_diff`, `local_secondary_state`, `local_secondary_rrset`) are never synchronized and are excluded from snapshots and backups. When restoring a backup into a new group (`--new-group`), the store assigns a fresh server identity, clears the group identity, removes old server records and local operational logs, and preserves all zones, records, DNSSEC keys (keeping the same DS), accounts, permissions, tokens and TSIG keys.

### Daily purge

Each server runs a local retention purge once per day at a startup-drawn random time of day. Purging never creates synchronization batches or deletes data on other servers:

| Data | Default retention | Notes |
|---|---|---|
| Zone and record group history batches | 90 days (`retention.history`) | Preserved while any active peer in `KindServer` has not confirmed them or while requested via `MissingPrivate` |
| Dropped RRsets of deleted zones and record groups | 90 days after deletion (`retention.history`) | Local history tables `dropped_rrset` and `dropped_group_rrset` |
| `_acme-challenge` TXT history changes | 7 days (`retention.acme_history`) | Removed from history after peer confirmation and `retention.sync_min`; live records stay |
| Audit log (`audit_log`) | 365 days (`retention.audit`) | Local only |
| Access log (`access_log`) | 365 days (`retention.access`) or `1,000,000` rows (FIFO) | Local only; fixed `1,000,000`-row safety cap purges oldest rows first |
| Local IXFR diff history (`local_ixfr_diff`) | `max(SOA.Refresh + SOA.Retry + 300s, retention.ixfr_min)` (`retention.ixfr_min` default `24h`) | Local only |
| Sync batches, deletion markers (tombstones) and reserves | 7 days (`retention.sync_min`) | Only removed after all active peers in `KindServer` confirm (and reserves never outlive their owner's deletion marker) |
| Diagnostic profiles (`profiles/`) | 7 days (`retention.profiles`) | Regular files only; symbolic links are never followed |
| Pending TLS CSR files (`tls/pending-csr.key.enc`, `tls/pending-csr.json`) | 30 days (fixed, `PendingCSRMaxAge`) | Regular files only (`now - mtime > 30d`); symbolic links are never followed; `tls/managed.pem` and `tls/managed.key.enc` are vital and never purged |
| Temporary files (`tmp/`, `profiles/`, `acme/`, `backups/`, `tls/` and `data_dir` root; `*.tmp` and `.*.tmp.*`) | 24 hours (fixed) | Regular files only; symbolic links are never followed; `master.key.tmp` is preserved whenever writes are stopped or its key matches `server.key_check` |
