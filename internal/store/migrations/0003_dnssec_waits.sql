-- For how long this server has waited for each step of DNSSEC (specs/006). Local: never synchronized, because
-- each server counts its own waits. The rows of a zone that has no more waits go away.
CREATE TABLE dnssec_wait (
    zone BLOB NOT NULL,
    view TEXT NOT NULL,
    -- What is waited for. Only the program that writes it reads it.
    id TEXT NOT NULL,
    -- Milliseconds that the server has counted while it ran, and how many are needed.
    elapsed INTEGER NOT NULL CHECK (elapsed >= 0),
    total INTEGER NOT NULL CHECK (total >= 0),
    PRIMARY KEY (zone, view, id)
) STRICT, WITHOUT ROWID;
