# DNS protocol

The server has its own implementation of the DNS protocol. It does not answer queries yet: this page describes how
messages are read and written, and grows with each feature.

## Messages that are read

| Message | What happens |
|---|---|
| Shorter than the 12-byte header | dropped: there is nothing to answer |
| Response (`QR` flag) | dropped: an answer to it could start a loop between two servers |
| Query with records that only other messages have | `FORMERR`, without reading the rest |
| Malformed after the header | `FORMERR` |
| Operation that the server does not support | `NOTIMP`, whatever the rest of the message looks like |
| EDNS version other than 0 | `BADVERS` |

A message is malformed when, for example:

- it ends before what it declares, or has bytes left after the last record;
- it has more than one question (RFC 9619);
- a name is longer than 255 bytes, a label is longer than 63, or a compression pointer does not point back to a
  name that ends before the one being read, or a name goes through more than 127 pointers;
- it has more than one OPT record, or one outside the additional section or whose name is not a single zero byte, or
  EDNS options that are cut;
- it has a TSIG record that is not the last one;
- its compressed names are made to take long to read: see below.

A query is also malformed, from its header alone, when it has an answer, more than one record in the authority section
(an IXFR has one) or more than two in the additional section (OPT and TSIG).

EDNS options that the server does not know are ignored. A UDP size below 512 bytes counts as 512. A TTL above
2147483647 counts as zero (RFC 2181).

### Limit of work for each message

A compressed name may take 2 bytes of a message and more than 250 steps to read, each step being a label or a pointer.
The server reads all the names of a message in at most one and a half steps for each byte of the message, whatever the
message has, and answers `FORMERR` to one that needs more.

Messages from DNS software do not get there. A name that repeats the end of another one, or all of it, takes a single
step for the repeated part, so a message takes less than half a step for each byte, with any number of records, names
of any length and as much compression as possible. Only a message whose pointers lead to places with no name of a
record, question or known type of data can reach the limit, and nearly all of it has to be such pointers.

## Messages that are written

- A record is written whole or left out. When a record of the answer or of the authority does not fit, the answer
  has the `TC` flag, and the client repeats the query over TCP. A record of the additional section that does not fit
  is left out without `TC`, unless the answer is of no use without it (RFC 2181, section 9).
- The answer to a query with EDNS always has its OPT record, also when it is cut.
- Names are compressed, except in the data of the types where RFC 3597 does not allow it. The letters of a name keep
  their case: a name is only compressed with another one written the same way.

## Signed messages (TSIG)

A client signs a message with a secret that it shares with the server, in a TSIG record at the end of the message (RFC
8945). The server verifies the signature before it looks at the records of the message, and signs its answer with the
same key. No operation uses it yet: DNS UPDATE will require it.

| Setting | Value |
|---|---|
| Algorithms | `hmac-sha256` (default) and `hmac-sha512`; each key has one |
| Secret | at least 32 bytes for `hmac-sha256` and 64 for `hmac-sha512` |
| Clock | the time of the client and of the server differ by up to 300 seconds, or less if the client asks for it (`fudge`) |
| Truncated signature | accepted from half of its length on: 16 bytes for `hmac-sha256` and 32 for `hmac-sha512`; the answer always has a whole one |

Names of keys and of algorithms ignore the case of letters.

| Problem | Answer | TSIG record of the answer |
|---|---|---|
| Unknown key, unknown algorithm, or a key used with another algorithm | `NOTAUTH` | `BADKEY`, not signed |
| Signature that does not match | `NOTAUTH` | `BADSIG`, not signed |
| Time too far from the one of the server | `NOTAUTH` | `BADTIME`, signed, with the time of the server |
| TSIG record that is malformed or not the last one, or signature shorter than half | `FORMERR` | none |

`dig` and `nsupdate` show `BADTIME` as "clocks are unsynchronized": synchronize the clock of the client. `hmac-md5`,
`hmac-sha1` and the other algorithms are not accepted, so `BADKEY` can also mean that the client uses the wrong one.

## Names in text

A name is written as labels separated by dots, with an optional dot at the end: `www.example.com` and
`www.example.com.` are the same name, always complete. A single dot is the root. Case is kept, and ignored when names
are compared (RFC 4343).

| Character | How it is written |
|---|---|
| `"`, `(`, `)`, `;`, `@`, `\`, or a dot that is part of a label | after a backslash: `\.`, `\@` |
| Space, control character or byte outside ASCII | `\DDD`, its value in three decimal digits: `\032` |

In the data of a record, names follow the rule of zone files instead: without a dot at the end, a name is relative to
the zone, so `mail` in the zone `example.com` is `mail.example.com.`, and `mail.example.com` is
`mail.example.com.example.com.`. A single `@` is the zone itself. Data is always shown with complete names.

A `$` is accepted as it is, and shown as `\$`. An internationalized name is written in its ASCII form (`xn--...`).

## Types without a name

A type, a class or the data of a record that the server has no name for is written as in RFC 3597: `TYPE731`,
`CLASS32`, and the data as `\#`, its length in bytes and its bytes in hexadecimal, such as `\# 4 0a000001`.

The data of a known type can be given in that form too: it is checked, and shown, as the type.

## Data of records in text

The data of a record is written as in a zone file, with its fields separated by spaces. These are the types that can be
edited:

| Type | Fields | Example |
|---|---|---|
| A | IPv4 address | `192.0.2.1` |
| AAAA | IPv6 address | `2001:db8::1` |
| CAA | flags (0, or 128 for critical), tag, value | `0 issue "ca.example.net"` |
| CNAME | target | `www.example.net.` |
| DS | key tag, algorithm, digest type, digest in hexadecimal | `60485 13 2 d4b7...` |
| HTTPS, SVCB | priority (0 for an alias), target, parameters | `1 . alpn="h2,h3" ipv4hint=192.0.2.1` |
| MX | preference, mail server | `10 mail.example.net.` |
| NS | name server | `ns1.example.net.` |
| PTR | target | `host.example.net.` |
| SOA | primary server, mailbox, serial, refresh, retry, expire, minimum | `ns1.example.net. admin.example.net. 1 7200 600 3600000 60` |
| SRV | priority, weight, port, target | `0 5 5060 sip.example.net.` |
| SSHFP | algorithm, fingerprint type, fingerprint in hexadecimal | `4 2 9a7d...` |
| TLSA | usage, selector, matching type, data in hexadecimal | `3 1 1 0b9f...` |
| TXT | one or more strings | `"v=spf1 mx -all"` |

DNSKEY, RRSIG, NSEC, NSEC3 and NSEC3PARAM have a text form too, but only the server makes them.

### Strings

- Put a string in quotes when it has spaces, semicolons or parentheses. Without quotes, each word is a string of its
  own, and who reads a TXT record joins its strings without a space between them: `v=spf1 mx -all` would become
  `v=spf1mx-all`.
- A string has up to 255 bytes. A longer value, such as a DKIM key, is split into several: `"first part" "second part"`.
- Inside a string, `"` and `\` are written as `\"` and `\\`, and any other byte may be written as `\DDD`, in decimal.
  Text outside ASCII is accepted, stored in UTF-8 and shown as `\DDD`. Control characters need the escape.
- The data may go over several lines only inside parentheses, as registrars show DS records.
- Comments are refused, not ignored: a semicolon out of quotes is nearly always part of the value.

### Parameters of SVCB and HTTPS

| Parameter | Value |
|---|---|
| `mandatory` | list of parameters that the client has to know; each one must be in the record |
| `alpn` | list of protocols; a comma inside a name is written as `\\,` in quotes |
| `no-default-alpn` | none; needs `alpn` too |
| `port` | number from 0 to 65535 |
| `ipv4hint`, `ipv6hint` | list of addresses |
| `ech` | keys of Encrypted ClientHello (RFC 9848): the ECHConfigList that the TLS server gives, in Base64, without spaces or escapes |
| `key` and a number, such as `key65280` | any bytes, written as a string |

Items of a list are separated by commas. The parameters may come in any order, each one once, and are stored and shown
in the order of their numbers. A parameter that is not in the table, such as `dohpath`, is written with its number:
`key7`.

A record with priority 0 is an alias and has no parameters: clients ignore them (RFC 9460), so they are refused instead
of being stored without effect.

Of `ech`, only the lengths are checked: that the list is whole, and each configuration in it. Nothing tells whether the
servers have the key: with a wrong one, clients may fail to connect.

### Checks

Besides the format of each field, the server refuses:

- a digest or fingerprint whose length does not match its type, when the type is known: SHA-1, SHA-256, SHA-384 or
  SHA-512;
- an `ech` that is cut, or that has a configuration without the list around it, and parameters in an alias;
- a CAA flag other than 0 and 128 (RFC 8659), and a DNSKEY protocol other than 3 (RFC 4034);
- a name compressed inside the data.

An error says the record, the field and the reason, and does not repeat what was typed:
`record 2: MX preference: must be a number from 0 to 65535`.

## Sets of records

The records with the same name and type form a set, with a single TTL from 0 to 2147483647. A set:

- has at least one record, and only one for CNAME and SOA;
- has no duplicates: `MAIL.example.com.` and `mail.example.com.` are the same target, except in SVCB and HTTPS, whose
  data is compared byte by byte (RFC 3597);
- has up to 32 KB, counting for each record its name, 10 bytes and its data, without compression;
- is stored in the canonical order of DNSSEC, not in the order in which it was typed.
