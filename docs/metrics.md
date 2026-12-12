# Metrics and health

Each server answers three paths on the `metrics.listen` address (`127.0.0.1:2055` by default):

| Path | Answer |
|---|---|
| `/healthz` | `200 ok` while the process is running |
| `/readyz` | `200 ready` when the server is ready to answer, `503 not ready` otherwise |
| `/metrics` | metrics in the Prometheus text format |

Only `GET` and `HEAD` are accepted; other methods get `405`, and other paths `404`. The endpoint has no
authentication: keep it on the loopback address, or restrict it in the firewall. The server warns at start when
`metrics.listen` is reachable from other machines. An empty `metrics.listen` turns the endpoint off, and with it
`udns-server healthcheck`.

The server is ready once it has started, and stops being ready as soon as it begins to shut down. Later versions will
also wait for the DNS service to answer with a complete copy of the zones.

`udns-server healthcheck` asks `/readyz` and exits with 0 or 1; see [Command line](cli.md#healthcheck).

## Scraping

```yaml
scrape_configs:
  - job_name: udns
    static_configs:
      - targets: ["127.0.0.1:2055"]
```

## Metrics

Every name starts with `udns_`. Counters end in `_total` and only grow while the process runs. Label values are
always valid UTF-8, as the format requires: each byte that is not, such as in a value taken from an error, is shown
as U+FFFD (`�`).

### Process

| Metric | Type | Content |
|---|---|---|
| `udns_build_info{version,commit,go}` | gauge | always 1; the labels identify the binary |
| `udns_ready` | gauge | 1 when `/readyz` answers ready, 0 otherwise |
| `udns_process_start_time_seconds` | gauge | start time, in seconds since the Unix epoch |
| `udns_process_cpu_seconds_total` | counter | user and system CPU time, in seconds |
| `udns_process_resident_memory_bytes` | gauge | resident memory, in bytes (Linux only) |
| `udns_process_open_fds` | gauge | open file descriptors (Linux only) |
| `udns_process_max_fds` | gauge | limit of open file descriptors |
| `udns_go_goroutines` | gauge | goroutines |
| `udns_go_memory_bytes` | gauge | memory mapped by the Go runtime, in bytes |
| `udns_go_heap_objects_bytes` | gauge | memory of live and not yet freed heap objects, in bytes |
| `udns_go_gc_cycles_total` | counter | completed garbage collection cycles |

### Logs

The queues and destinations are described in [Logging](logging.md). `queue` is `general` or `security`;
`destination` is `file`, `syslog`, `syslog-remote` or `stdout`, for the destinations in use.

| Metric | Type | Content |
|---|---|---|
| `udns_log_queue_dropped_total{queue}` | counter | records dropped because the queue was full, or after shutdown began |
| `udns_log_queue_records{queue}` | gauge | records waiting in the queue |
| `udns_log_queue_capacity_records{queue}` | gauge | capacity of the queue |
| `udns_log_destination_written_total{destination}` | counter | records written |
| `udns_log_destination_dropped_total{destination}` | counter | records dropped because the destination queue was full, or because the shutdown limit passed |
| `udns_log_destination_failed_total{destination}` | counter | records lost because the destination failed or was unreachable |
| `udns_log_destination_queue_records{destination}` | gauge | records waiting in the destination queue |
| `udns_log_destination_queue_capacity_records{destination}` | gauge | capacity of the destination queue |

A growing `dropped` or `failed` count means that a destination is too slow or unreachable.

Metrics for DNS queries, synchronization, edits, signatures, the certificate and backups are added with each of those
parts.
