-- Local monotonic SOA serials, IXFR diff history, and Secondary zone data/state (specs/004, 007, 019, D-0062).
-- Strictly local per node: never synchronized via HLC P2P.

CREATE TABLE local_zone_serial (
    zone BLOB PRIMARY KEY,
    serial INTEGER NOT NULL CHECK (serial >= 0 AND serial <= 4294967295)
) STRICT, WITHOUT ROWID;

CREATE TABLE local_ixfr_diff (
    id INTEGER PRIMARY KEY,
    zone BLOB NOT NULL,
    from_serial INTEGER NOT NULL CHECK (from_serial >= 0 AND from_serial <= 4294967295),
    to_serial INTEGER NOT NULL CHECK (to_serial >= 0 AND to_serial <= 4294967295),
    created_ms INTEGER NOT NULL,
    refresh_sec INTEGER NOT NULL CHECK (refresh_sec >= 0),
    retry_sec INTEGER NOT NULL CHECK (retry_sec >= 0),
    removed BLOB NOT NULL,
    added BLOB NOT NULL
) STRICT;
CREATE INDEX local_ixfr_diff_by_zone ON local_ixfr_diff (zone, id);
CREATE INDEX local_ixfr_diff_by_time ON local_ixfr_diff (created_ms);

CREATE TABLE local_secondary_state (
    zone BLOB PRIMARY KEY,
    serial INTEGER NOT NULL CHECK (serial >= 0 AND serial <= 4294967295),
    state TEXT NOT NULL CHECK (state IN ('pending', 'active', 'expired', 'error')),
    last_refresh_ms INTEGER NOT NULL,
    last_attempt_ms INTEGER NOT NULL,
    next_refresh_ms INTEGER NOT NULL,
    expire_at_ms INTEGER NOT NULL,
    last_error TEXT NOT NULL,
    zonemd_status TEXT NOT NULL,
    owner_catalog TEXT NOT NULL,
    catalog_uid TEXT NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE local_secondary_rrset (
    zone BLOB NOT NULL,
    owner BLOB NOT NULL,
    rrtype INTEGER NOT NULL CHECK (rrtype >= 1 AND rrtype <= 65535),
    ttl INTEGER NOT NULL CHECK (ttl >= 0 AND ttl <= 2147483647),
    rdata BLOB NOT NULL,
    PRIMARY KEY (zone, owner, rrtype)
) STRICT, WITHOUT ROWID;
