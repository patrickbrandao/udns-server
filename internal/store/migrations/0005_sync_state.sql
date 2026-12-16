-- Group identity and first-copy completion flag. Local: never synchronized (specs/004, 008).
-- Rebuild server using only the 0001 columns so upgrading from any earlier schema works cleanly.
CREATE TABLE server_new (
    one INTEGER PRIMARY KEY CHECK (one = 1),
    identity BLOB NOT NULL CHECK (length(identity) = 8),
    key_check BLOB NOT NULL CHECK (length(key_check) = 32),
    group_id BLOB CHECK (group_id IS NULL OR length(group_id) = 16),
    first_copy_done INTEGER NOT NULL DEFAULT 0 CHECK (first_copy_done IN (0, 1))
) STRICT;

INSERT INTO server_new (one, identity, key_check, first_copy_done)
SELECT one, identity, key_check,
    CASE
        WHEN EXISTS (SELECT 1 FROM batch LIMIT 1)
          OR EXISTS (SELECT 1 FROM item LIMIT 1)
          OR EXISTS (SELECT 1 FROM rrset LIMIT 1)
        THEN 1
        ELSE 0
    END
FROM server;

DROP TABLE server;
ALTER TABLE server_new RENAME TO server;
