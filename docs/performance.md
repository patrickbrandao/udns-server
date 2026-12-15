# Performance

What the server takes while a large zone is edited, listed and queried at the same time, in the smallest machine that it is
made for: one processor and 256 MB. [storage.md](storage.md#zones-in-memory) has the cost of an edit alone, and
[dns.md](dns.md#time-and-memory) the one of DNSSEC.

| For 99% of them | Goal |
|---|---|
| Answers to DNS queries, without the network | 5 ms |
| Reads through the API | 100 ms |
| Changes through the API, until they are in the answers | 300 ms |

## Edits, lists and queries at the same time

Measured with the real server over HTTP and UDP, without DNSSEC, in a container with one processor (`--cpus 1`) and 256 MB,
on an Apple M2 that was busy with other work (load of 4 to 5 for 8 processors). Four clients read (lists, searches, sets and
histories) and two change (one set, or batches of 20, also in a dry run), some 75 and 27 requests per second in all, while
another sends 1000 DNS queries per second. Each column has three rounds of 30 seconds in a row:

| | Queries only (no API) | 1 zone of 50,000 sets (with API) |
|---|---|---|
| Answers to DNS queries, 99% | 0.20, 0.21, 0.21 ms | 0.17, 0.19, 0.22 ms |
| Answers to DNS queries, median | 0.08, 0.07, 0.08 ms | 0.06, 0.06, 0.06 ms |
| Reads through the API, 99% | — | 19.1, 17.3, 17.1 ms |
| Reads through the API, median | — | 4.9, 4.7, 5.1 ms |
| Changes through the API, 99% | — | 22.1, 25.7, 21.3 ms |
| Changes through the API, median | — | 4.4, 3.2, 5.0 ms |
| Of the machine, 99% | 0.33, 0.33, 0.33 ms | 0.31, 0.31, 0.32 ms |
| Largest memory of the process (`VmHWM`) | 68 MB | 79 MB |
| Largest memory of the container (`memory.peak`) | 76 MB | 115 MB |

The machine counts too: its other work delays everything. "Of the machine" is how late a program that does nothing but sleep
for 1 ms wakes up, in the same rounds, in a container of its own without limits.

## Where the time went

With a whole zone made again at each edit, the server used all of its processor. But an edit that takes 2 ms does not
solve it alone: the answers also waited for the reads.

- **The edits.** Each one took 27 ms of the processor, also in a dry run. Now it takes 2 ms, and a batch of 20 sets 3.5 ms: see
  [storage.md](storage.md#zones-in-memory).
- **The limit of the container.** With `--cpus 1`, the server may use 100 ms of processor in each 100 ms. Two threads at the same
  time use that up in 50 ms, and the system then stops all of the server until the next 100 ms, the queries too. That
  happened in nearly all of them. With less to do, it is rare.
- **Who goes first.** Go runs as many things at the same time as `GOMAXPROCS` says: two in this container, and one in a
  machine with one processor. None has the preference, and while all the places are taken an answer waits up to 10 ms for each
  thing that is ahead of it. So the server raises `GOMAXPROCS` to 3 when it is less, and the transactions of the database
  leave two of the places: one for the answers and one for the garbage collector. With `GOMAXPROCS` in the environment, the
  server keeps that value.
- **One transaction after another.** Where that leaves only one transaction at a time, which is up to 3 processors, the next
  one also waits for as long as the last one took, at most 10 ms. So the transactions do not use up the limit of the
  container by themselves. The waiting ones are all served, in turn, and one that comes alone does not wait.
- **The garbage collector** took some 13% of what is used, in bursts. With fewer than 3 processors and a limit of memory, which the
  server sets by itself in a container, it now runs half as often (`GOGC=200`). `GOGC` in the environment comes first.

## While signatures are renewed

With 4 signed zones of 50,000 addresses, which have 400,000 signatures, in the same container, with a query with `DO` every
millisecond for 30 seconds:

| | Nothing to renew | Renewal, spread | Renewal that cannot wait |
|---|---|---|---|
| Signatures made in 30 s | 0 | 400 | 154,605 (~5,150/s) |
| Answers to DNS queries, median | 0.06 ms | 0.06 ms | 0.06 ms |
| Answers to DNS queries, 99% | 1.21 ms | 0.83 ms | 0.50 ms |
| Of the machine, 99% | 1.68 ms | 0.77 ms | 0.47 ms |

[dnssec.md](dnssec.md#renewal-of-the-signatures) says when each kind of renewal happens.

## Measuring again

The cost of each request in a large zone, and of each edit in memory, without the network:

```sh
go test ./internal/api -run '^$' -bench LargeZone -benchtime 20x -cpu 1
go test ./internal/dns -run '^$' -bench 'Patch|NewZone' -benchtime 20x -cpu 1
```

Compare `cpu-ms/op`, which what else the machine does changes much less than the time of the clock.
