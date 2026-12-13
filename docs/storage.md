# Storage

Each server keeps everything that must survive a restart in one SQLite database, in its data folder (`data_dir`). There
is no external database. DNS answers come from memory and never read it.

This page describes the storage engine. `udns-server serve` does not open the database yet: it will once zones are
answered from it.

## Files

| File in the data folder | Content |
|---|---|
| `udns.db` | the database |
| `udns.db-wal`, `udns.db-shm` | latest changes, not yet in `udns.db`, and their index; part of the database while the server runs and after a crash, gone after a clean stop |
| `master.key` | master key: 64 hexadecimal digits and a line feed |
| `udns.db.schema-<n>` | copy of the database made before a migration from schema version `n` |

All of them belong to the service user, with mode 0600. When the server starts and finds one of them open to other
users, it sets the mode to 0600 and reports a warning. `udns.db` and `master.key` may not be symbolic links; the data
folder itself may be one.

The data folder must be on a local file system. Network file systems often lack the locks and the shared memory files
that SQLite needs, and the server refuses to start when it notices that.

## Durability

A change is confirmed only after it is on disk: the database uses the write-ahead log of SQLite with
`synchronous=FULL`, one `fsync` per confirmed transaction. A crash, a `SIGKILL` or a power failure leaves each
transaction whole or absent, and confirmed ones are kept, as long as the disk honors `fsync`.

When the disk is full, the change is refused with an error and nothing of it is kept, what was confirmed stays readable,
and writing works again once there is space, without a restart. A migration whose copy does not fit is refused before it
changes the database.

When the disk fails while a change is being confirmed (an input/output error, also in the `fsync`), nobody can tell
whether the change is on disk:

- the error says `the result of the write is unknown until the server restarts`;
- from then on the server refuses every write with `the database accepts no writes until the server restarts`, followed
  by the cause. These writes change nothing;
- reading goes on and does not show the change.

Check the disk and the system log, then restart the server. After the restart the change is there whole or not at all:
look before making it again.

## One process per data folder

A second server on the same data folder is refused with `the data folder is in use by another udns-server process`, also
when it runs in another container that mounts the same volume. The lock is held on the folder by the operating system
and ends with the process, even after `SIGKILL`: there is no lock file to delete.

Copy the database by hand only with the server stopped, and take `udns.db-wal` along if it is there.

## Master key

Secrets in the database (DNSSEC and TSIG keys) are encrypted with AES-256-GCM and a key derived from `master.key`,
which is drawn on the first start. A copy of the database without `master.key` reveals none of them; it does show
everything else, such as zones and account names.

Each encrypted secret is tied to its item: copied to another item, it does not open.

Keep a copy of `master.key` apart from the copies of the database: without it, the secrets are lost. The server never
replaces the key of a database that has data. It refuses to start, changes no data, and says which case it is. The file
`udns.db` may still change: if `udns.db-wal` is there, its content is moved into it.

| Message | What to do |
|---|---|
| `the master key is missing` | restore the `master.key` that goes with this database |
| `the master key is not the one of this database` | the key is valid, but of another server, and the database is not damaged: restore the right key |
| `the master key file is not valid` | the file is cut short, is not hexadecimal or is not a regular file: restore it |
| `the database is damaged` | the problem is in the database, not in the key: restore the database |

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

An older program refuses a database of a newer version. To go back to it:

1. Stop the server.
2. Move `udns.db`, `udns.db-wal` and `udns.db-shm` out of the data folder. Leaving `udns.db-wal` behind would mix changes
   of the newer database into the restored one.
3. Copy `udns.db.schema-<n>` to `udns.db`, owned by the service user. Keep `master.key` as it is.
4. Start the older program. Changes made after the migration are not in the copy.
