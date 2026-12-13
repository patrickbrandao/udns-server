# DNS protocol

The server has its own implementation of the DNS protocol. It does not answer queries yet: this page describes how
messages are read and written, and grows with each feature.

## Messages that are read

| Message | What happens |
|---|---|
| Shorter than the 12-byte header | dropped: there is nothing to answer |
| Malformed after the header | `FORMERR` |
| Operation that the server does not support | `NOTIMP`, whatever the rest of the message looks like |
| EDNS version other than 0 | `BADVERS` |

A message is malformed when, for example:

- it ends before what it declares, or has bytes left after the last record;
- it has more than one question (RFC 9619);
- a name is longer than 255 bytes, a label is longer than 63, or a compression pointer does not point back to a
  name that ends before the one being read, or a name goes through more than 127 pointers;
- it has more than one OPT record, or one outside the additional section, or EDNS options that are cut;
- it has a TSIG record that is not the last one.

EDNS options that the server does not know are ignored. A UDP size below 512 bytes counts as 512. A TTL above
2147483647 counts as zero (RFC 2181).

## Messages that are written

- A record is written whole or left out. When a record of the answer or of the authority does not fit, the answer
  has the `TC` flag, and the client repeats the query over TCP. A record of the additional section that does not fit
  is left out without `TC`, unless the answer is of no use without it (RFC 2181, section 9).
- The answer to a query with EDNS always has its OPT record, also when it is cut.
- Names are compressed, except in the data of the types where RFC 3597 does not allow it. The letters of a name keep
  their case: a name is only compressed with another one written the same way.

## Names in text

A name is written as labels separated by dots, with an optional dot at the end: `www.example.com` and
`www.example.com.` are the same name, always complete. A single dot is the root. Case is kept, and ignored when names
are compared (RFC 4343).

| Character | How it is written |
|---|---|
| `"`, `(`, `)`, `;`, `@`, `\`, or a dot that is part of a label | after a backslash: `\.`, `\@` |
| Space, control character or byte outside ASCII | `\DDD`, its value in three decimal digits: `\032` |

A `$` is accepted as it is, and shown as `\$`. An internationalized name is written in its ASCII form (`xn--...`).

## Types without a name

A type, a class or the data of a record that the server has no name for is written as in RFC 3597: `TYPE731`,
`CLASS32`, and the data as `\#`, its length in bytes and its bytes in hexadecimal, such as `\# 4 0a000001`.
