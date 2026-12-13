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
    PRIMARY KEY (version, position)
) STRICT, WITHOUT ROWID;
CREATE INDEX change_by_zone ON change (zone, view, version, kind);
CREATE INDEX change_by_item ON change (zone, view, name, type, kind, account, id, version);

-- Sets of records. They may be here before their zone, when they arrive first.
CREATE TABLE rrset (
    zone BLOB NOT NULL,
    view TEXT NOT NULL,
    name BLOB NOT NULL,
    type INTEGER NOT NULL,
    version BLOB NOT NULL CHECK (length(version) = 16),
    -- NULL: deleted. The row stays, so that an older version that arrives later is ignored.
    value BLOB,
    -- 0: the set lost to an incompatible one of the same name (D-0017).
    active INTEGER NOT NULL CHECK (active IN (0, 1)),
    PRIMARY KEY (zone, view, name, type)
) STRICT, WITHOUT ROWID;
-- NS, MX and SRV, whose targets may not have a CNAME.
CREATE INDEX rrset_with_target ON rrset (zone, view) WHERE type IN (2, 15, 33);

-- Sets that the deletion of their zone took away, for the history.
CREATE TABLE dropped_rrset (
    zone BLOB NOT NULL,
    view TEXT NOT NULL,
    name BLOB NOT NULL,
    type INTEGER NOT NULL,
    version BLOB NOT NULL CHECK (length(version) = 16),
    value BLOB NOT NULL,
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
    -- Only for zones and accounts, which have other items. What belongs to them and is older than
    -- floor is void: it is the version of the last deletion, or of a creation after one.
    floor BLOB NOT NULL CHECK (length(floor) = 16),
    -- Version of the last creation, or never if the zone or the account does not exist.
    created BLOB NOT NULL CHECK (length(created) = 16),
    -- Only for zones: the newest version among everything that changed its content. It gives the
    -- serial of the SOA record, so it never goes back.
    newest BLOB NOT NULL CHECK (length(newest) = 16),
    PRIMARY KEY (kind, zone, view, account, id)
) STRICT, WITHOUT ROWID;
CREATE INDEX item_by_account ON item (account, kind) WHERE account <> '';
