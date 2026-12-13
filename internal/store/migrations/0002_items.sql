-- Items, the batches that change them, and what each server has received (specs/007, 008).
--
-- A version is 16 bytes, big endian: milliseconds since 1970 (6), counter (2) and identity of
-- the server that made it (8). So the order of the bytes is the order of the versions. Sixteen
-- zero bytes are "never".
--
-- The name of a zone or of a record is stored as its labels in lower case, from the last to the
-- first, each ended by a zero byte: the order of the bytes is the canonical order of DNSSEC, and
-- the names below another one are together, right after it. The root is empty.

-- The last version seen, from this server or from any other. It never goes back.
CREATE TABLE clock (
    one INTEGER PRIMARY KEY CHECK (one = 1),
    last BLOB NOT NULL CHECK (length(last) = 16)
) STRICT;
INSERT INTO clock (one, last) VALUES (1, zeroblob(16));

-- What was received from each server: every batch from 1 to have, and none above highest.
CREATE TABLE origin (
    server BLOB PRIMARY KEY CHECK (length(server) = 8),
    have INTEGER NOT NULL,
    highest INTEGER NOT NULL,
    CHECK (0 <= have AND have <= highest)
) STRICT, WITHOUT ROWID;

-- Batches of every server, to send again and as history.
CREATE TABLE batch (
    version BLOB PRIMARY KEY CHECK (length(version) = 16),
    origin BLOB NOT NULL CHECK (length(origin) = 8),
    seq INTEGER NOT NULL,
    author TEXT NOT NULL,
    source TEXT NOT NULL,
    -- Clock of the origin, in milliseconds since 1970. The one in the version may be ahead.
    time INTEGER NOT NULL,
    UNIQUE (origin, seq)
) STRICT, WITHOUT ROWID;

-- The creations of an item, in the tables below: zone_created and account_created are the versions
-- of the creation of the zone and of the account that the item belongs to, or is, as the server
-- that made the change knew them; never, for the kinds without one. A change is void when one of
-- them is older than the floor of that zone or account.

-- The changes of each batch. The private part of an item is never here, not even encrypted: it
-- is only in the item, and goes away with it.
CREATE TABLE change (
    version BLOB NOT NULL REFERENCES batch (version) ON DELETE CASCADE,
    position INTEGER NOT NULL,
    op TEXT NOT NULL,
    kind TEXT NOT NULL,
    -- Identifiers of the item; the ones that its kind does not have are empty, and type is 0.
    zone BLOB NOT NULL,
    view TEXT NOT NULL,
    name BLOB NOT NULL,
    type INTEGER NOT NULL,
    account TEXT NOT NULL,
    id TEXT NOT NULL,
    -- The new value and the one before, as the origin knew it. NULL: the item does not exist.
    value BLOB,
    previous BLOB,
    previous_version BLOB NOT NULL CHECK (length(previous_version) = 16),
    zone_created BLOB NOT NULL CHECK (length(zone_created) = 16),
    account_created BLOB NOT NULL CHECK (length(account_created) = 16),
    -- 1: the change has a private part, whether or not this server has or had it.
    private INTEGER NOT NULL CHECK (private IN (0, 1)),
    -- In the deletion of a zone: the newest change of its content that the origin knew, which tells
    -- what was lost without it knowing. Never, in the others.
    seen BLOB NOT NULL CHECK (length(seen) = 16),
    -- 1: the change had no room in the table reserve, and may have to come back to it. Only of this
    -- server, and never in what it sends: which ones have the mark depends on the order of the batches.
    displaced INTEGER NOT NULL DEFAULT 0 CHECK (displaced IN (0, 1)),
    PRIMARY KEY (version, position)
) STRICT, WITHOUT ROWID;
CREATE INDEX change_by_zone ON change (zone, view, version, kind);
CREATE INDEX change_by_item ON change (zone, view, name, type, kind, account, id, version);
CREATE INDEX change_displaced ON change (zone, view, name, type, kind, account, id, version) WHERE displaced = 1;

-- Sets of records. They may be here before their zone, when they arrive first.
CREATE TABLE rrset (
    zone BLOB NOT NULL,
    view TEXT NOT NULL,
    name BLOB NOT NULL,
    type INTEGER NOT NULL,
    version BLOB NOT NULL CHECK (length(version) = 16),
    -- NULL: deleted. The row stays, so that an older version that arrives later is ignored.
    value BLOB,
    zone_created BLOB NOT NULL CHECK (length(zone_created) = 16),
    -- 0: the set lost to an incompatible one of the same name (D-0017).
    active INTEGER NOT NULL CHECK (active IN (0, 1)),
    PRIMARY KEY (zone, view, name, type)
) STRICT, WITHOUT ROWID;

-- Sets that the deletion of their zone took away, for the history: they may be older than every
-- batch kept. Which ones are here depends on the order in which the batches came: a set that comes
-- after the deletion is only in its batch. Store.ZoneAt uses both, and so does not depend on it.
CREATE TABLE dropped_rrset (
    zone BLOB NOT NULL,
    view TEXT NOT NULL,
    name BLOB NOT NULL,
    type INTEGER NOT NULL,
    version BLOB NOT NULL CHECK (length(version) = 16),
    value BLOB NOT NULL,
    zone_created BLOB NOT NULL CHECK (length(zone_created) = 16),
    -- Version of the deletion.
    dropped BLOB NOT NULL CHECK (length(dropped) = 16),
    PRIMARY KEY (zone, view, name, type, version)
) STRICT, WITHOUT ROWID;

-- All the other items: zones, accounts, permissions, tokens, TSIG and DNSSEC keys, servers.
CREATE TABLE item (
    kind TEXT NOT NULL,
    zone BLOB NOT NULL,
    view TEXT NOT NULL,
    account TEXT NOT NULL,
    id TEXT NOT NULL,
    version BLOB NOT NULL CHECK (length(version) = 16),
    -- JSON. NULL: deleted, or, in a zone or an account, not known yet.
    value BLOB,
    -- What must never be in the history (keys, hashes of passwords), encrypted with the master key.
    private BLOB,
    -- 1: there is a private part that did not come, because who sent the batch had a newer version
    -- already. It comes with that version, or in the same batch from another server.
    private_missing INTEGER NOT NULL CHECK (private_missing IN (0, 1)),
    zone_created BLOB NOT NULL CHECK (length(zone_created) = 16),
    account_created BLOB NOT NULL CHECK (length(account_created) = 16),
    -- Only for zones and accounts, which have other items: the version of the last deletion, or of
    -- a creation after one. It voids every creation before it, and what was made under them.
    floor BLOB NOT NULL CHECK (length(floor) = 16),
    -- Version of the last creation, or never if the zone or the account does not exist.
    created BLOB NOT NULL CHECK (length(created) = 16),
    -- Only for zones: the newest version among everything that changed its content. It gives the
    -- serial of the SOA record, so it never goes back.
    newest BLOB NOT NULL CHECK (length(newest) = 16),
    PRIMARY KEY (kind, zone, view, account, id)
) STRICT, WITHOUT ROWID;
CREATE INDEX item_by_account ON item (account, kind) WHERE account <> '';
CREATE INDEX item_missing ON item (version) WHERE private_missing = 1;

-- Changes that lost to a newer one of the same item, which a deletion that did not arrive yet may
-- void without voiding them: they were made under a newer creation of the zone or of the account.
-- Then the newest one of them takes the place of the item. It takes two creations of the same zone
-- or account in different servers for one to be here.
CREATE TABLE reserve (
    -- The same columns of the table change.
    kind TEXT NOT NULL,
    zone BLOB NOT NULL,
    view TEXT NOT NULL,
    name BLOB NOT NULL,
    type INTEGER NOT NULL,
    account TEXT NOT NULL,
    id TEXT NOT NULL,
    -- The same columns of the table item.
    version BLOB NOT NULL CHECK (length(version) = 16),
    private_missing INTEGER NOT NULL CHECK (private_missing IN (0, 1)),
    zone_created BLOB NOT NULL CHECK (length(zone_created) = 16),
    account_created BLOB NOT NULL CHECK (length(account_created) = 16),
    -- Last, because they may be large: what is before them is read without going through them.
    value BLOB,
    private BLOB,
    PRIMARY KEY (zone, view, name, type, kind, account, id, version)
) STRICT, WITHOUT ROWID;
CREATE INDEX reserve_missing ON reserve (version) WHERE private_missing = 1;
