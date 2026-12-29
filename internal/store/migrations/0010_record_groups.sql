-- Reusable Record Groups (specs/021, specs/007, D-0069).
--
-- KindRecordGroup metadata rows live in table item (kind = 'record-group', id = group_name,
-- with owner floor/created/newest tracking). KindGroupRRset rows live in group_rrset, with
-- dropped_group_rrset preserving sets of deleted groups for history and restoration.

CREATE TABLE group_rrset (
    id TEXT NOT NULL,
    name BLOB NOT NULL,
    type INTEGER NOT NULL,
    version BLOB NOT NULL CHECK (length(version) = 16),
    value BLOB,
    group_created BLOB NOT NULL CHECK (length(group_created) = 16),
    active INTEGER NOT NULL CHECK (active IN (0, 1)),
    PRIMARY KEY (id, name, type)
) STRICT, WITHOUT ROWID;

CREATE TABLE dropped_group_rrset (
    id TEXT NOT NULL,
    name BLOB NOT NULL,
    type INTEGER NOT NULL,
    version BLOB NOT NULL CHECK (length(version) = 16),
    value BLOB NOT NULL,
    group_created BLOB NOT NULL CHECK (length(group_created) = 16),
    dropped BLOB NOT NULL CHECK (length(dropped) = 16),
    PRIMARY KEY (id, name, type, version)
) STRICT, WITHOUT ROWID;

ALTER TABLE change ADD COLUMN group_created BLOB NOT NULL DEFAULT X'00000000000000000000000000000000' CHECK (length(group_created) = 16);
ALTER TABLE reserve ADD COLUMN group_created BLOB NOT NULL DEFAULT X'00000000000000000000000000000000' CHECK (length(group_created) = 16);

CREATE INDEX change_by_group ON change (id, version, kind) WHERE kind IN ('record-group', 'group-rrset');
