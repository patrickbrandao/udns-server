-- Add covered_type to local_secondary_rrset primary key so RRSIG RRsets at the same owner
-- preserve distinct per-covered-type TTLs and 32 KiB RRset budgets (RFC 4034 §3.1, specs/007, 019).

CREATE TABLE local_secondary_rrset_new (
    zone BLOB NOT NULL,
    owner BLOB NOT NULL,
    rrtype INTEGER NOT NULL CHECK (rrtype >= 1 AND rrtype <= 65535),
    covered_type INTEGER NOT NULL DEFAULT 0 CHECK (covered_type >= 0 AND covered_type <= 65535),
    ttl INTEGER NOT NULL CHECK (ttl >= 0 AND ttl <= 2147483647),
    rdata BLOB NOT NULL,
    PRIMARY KEY (zone, owner, rrtype, covered_type)
) STRICT, WITHOUT ROWID;

INSERT INTO local_secondary_rrset_new (zone, owner, rrtype, covered_type, ttl, rdata)
SELECT zone, owner, rrtype, 0, ttl, rdata
FROM local_secondary_rrset;

DROP TABLE local_secondary_rrset;
ALTER TABLE local_secondary_rrset_new RENAME TO local_secondary_rrset;
