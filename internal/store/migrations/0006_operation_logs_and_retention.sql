-- Local operational logs (audit and API access) and local switches (query_log, debug).
-- Local only: never synchronized and never included in snapshots or backups (specs/004, 014, 015).

CREATE TABLE audit_log (
    id INTEGER PRIMARY KEY,
    -- Event time, in nanoseconds since 1970 UTC.
    time INTEGER NOT NULL,
    account TEXT NOT NULL,
    ip TEXT NOT NULL,
    origin TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    detail TEXT NOT NULL
) STRICT;
CREATE INDEX audit_log_by_account ON audit_log (account, id DESC) WHERE account <> '';
CREATE INDEX audit_log_by_time ON audit_log (time);

CREATE TABLE access_log (
    id INTEGER PRIMARY KEY,
    -- Request time, in nanoseconds since 1970 UTC.
    time INTEGER NOT NULL,
    account TEXT NOT NULL,
    ip TEXT NOT NULL,
    method TEXT NOT NULL,
    route TEXT NOT NULL,
    status INTEGER NOT NULL
) STRICT;
CREATE INDEX access_log_by_account ON access_log (account, id DESC) WHERE account <> '';
CREATE INDEX access_log_by_time ON access_log (time);

CREATE TABLE local_switch (
    name TEXT PRIMARY KEY CHECK (name IN ('query_log', 'debug')),
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    -- Expiration time in nanoseconds since 1970 UTC, or NULL when off / no end.
    until INTEGER,
    version INTEGER NOT NULL CHECK (version >= 0)
) STRICT, WITHOUT ROWID;
