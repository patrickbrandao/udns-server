-- What this server is. Local: never synchronized.
--
-- The program reads this table before it applies any migration, to check the master key of a
-- database of any earlier version: no later migration may rename it or these columns.
CREATE TABLE server (
    -- A single row.
    one INTEGER PRIMARY KEY CHECK (one = 1),
    -- Identity of the server, drawn on the first start: 64 bits, big endian, so that the
    -- order of the bytes is the order of the number (specs/007, version ordering).
    identity BLOB NOT NULL CHECK (length(identity) = 8),
    -- Check of the master key. It does not reveal the key.
    key_check BLOB NOT NULL CHECK (length(key_check) = 32)
) STRICT;
