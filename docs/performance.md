# Performance

What the server takes while signed zones are queried at 10,000+ queries per second and edited, listed, and signed into at
the same time, in containers with one processor and 1 GB (the reference of `specs/000`, RNF-02 and RNF-03) and with one
processor and 256 MB (the container limit of `specs/003`). [storage.md](storage.md#zones-in-memory) has the cost of an
edit alone, and [dns.md](dns.md#time-and-memory) the one of DNSSEC.

| For 99% of them | Goal | Spec |
|---|---|---|
| Throughput per server (1 vCPU, 1 GB RAM; also verified at 256 MB) | ≥ 10,000 DNS queries/s | `specs/000` RNF-01 / `specs/003` |
| Answers to DNS queries, without the network | ≤ 5 ms | `specs/000` RNF-02 |
| Reads through the API | ≤ 100 ms | `specs/000` RNF-03 |
| Changes through the API, until they are in the answers | ≤ 300 ms | `specs/000` RNF-03 |
| Multi-master propagation across peers (200 ms RTT) | ≤ 1 s | `specs/008` RNF-01 / `D-0005` |
| Encrypted backup generation at reference scale | Meets all DNS goals, ≤ 256 MiB | `specs/015` |
| Split-horizon views (5 views/zone + GeoIP MMDB) | ≥ 10,000 DNS queries/s, ≤ 5 ms | `specs/017` RNF-01 |
| Reusable record groups (500 linked zones, reactive compile) | ≤ 256 MiB RAM, zero hot-path overhead | `specs/021` RNF-01 |
| Multi-tenancy & `v0.15.0 ↔ v0.16.0` fail-closed rolling upgrade | ≤ 256 MiB RAM, `0` leaks, `0` invalid batches | `specs/022` / `D-0034` / `D-0070` |
| Private key management (BIND import, zero-drop TLS/CSR, ACME `keyChange`, `rotate-master-key`) | ≤ 256 MiB RAM, `0` dropped connections, `0` leaks | `specs/020` / `D-0071` |
| Dynamic `$GENERATE` & on-the-fly RFC 4470 DNSSEC (IPv6 `/64` O(1), *water torture*, `v3 ↔ v4`) | ≥ 10,000 DNS queries/s, ≤ 5 ms, ≤ 256 MiB RAM, `0` leaks | `specs/023` / `D-0072` |
| Global record search across 500 zones / 50,000 records (RE2 linear, no ReDoS) | ≤ 150 ms p99, ≤ 256 MiB RAM, `0` leaks | `specs/024` RNF-02 / `D-0073` |
| Automatic zone/record TLS certificates, PQC vault & P2P `v5` (`v0.19.1 ↔ v0.20.0`) | Zero hot-path overhead, ≤ 256 MiB RAM, `0` leaks, `0` invalid batches | `specs/025` RNF-01 / `D-0074` |

## Phase F23 automatic zone/record certificates, PQC vault, and P2P `v5` E2E verification (`v0.19.1` baseline / `v0.20.0`)

Measured on Phase F23 (`task 167`, hardened in `task 171`, macOS `Darwin 27.2.0 arm64`, Docker Engine `linux/aarch64`, Go `go1.27.5`,
`2027-01-01`) in read-only, non-root `1 CPU / 256 MB` containers (`specs/003`), including real rolling-upgrade
verification against the `tmsoftbrasil/udns-server:0.19.1` (`v4`) release baseline:

| Suite | Workload & container limits | Measured result (`v0.19.1 ↔ v0.20.0` F23) |
|---|---|---|
| `make zone-certs` (`specs/025`, `D-0034`, `D-0074`) | 3-node P2P `v5` cluster (`1 CPU / 256 MB` each) + strict-policy node + in-network HTTPS ACME CA (`ca_bundle_file`, EAB `HS256`, ACME Profiles, ARI RFC 9773, `keyChange` w/ `oldKey` verification, `revokeCert`, PQC ML-DSA RFC 9881/9964) + DNS root/TLD/resolver mock (`root_hints_file`, `RA=1` wire bit): DNSSEC simultaneous sibling 2-TXT issuance (`3` TXTs in `acme.zctest`, `2` TXTs in `pqc.zctest`) + external TXT preservation/cleanup + PQC cleanup/`PublicKeysMatch` + per-record `mail.<zone>`, iterative vs `resolvers` delegation & ZeroSSL `sectigo.com` CAA (`0` CA calls), real automatic periodic rendezvous election (`elect.zctest`, no `POST /renew`, `1` ACME order, `0` peer duplicates) + `require_quorum` (`1/3` `409 cluster_quorum_not_met` vs `2/3` `200`) + non-elected `ETag`/`304`, real `tmsoftbrasil/udns-server:0.19.1 (v4) ↔ v5` rolling upgrade, manual upload (`400d` vault-match + `7d` imported), `rotate_on_renew` `false`/`true`, 7 PQC/classical vault algorithms + PKCS#10 CSR (`422` on `ml-kem-768`) + distinct RFC 9881 `seed`/`expanded`/`both`, `90d`/`5y`/`30y` retention, multi-tenant (`record_rules` REST create/renew/download) + both relaxed & strict modes of all 5 `keys.*`/`mcp.*` controls, real CLI `udns-server cert pull` (`--once`/`--watch`), and zero-leak scan across all 6 containers + exported `audit`/`access-log`/`history`/`metrics` | Passed in `5m54s` (all 7 scenarios + `v0.19.1 ↔ v5` rolling upgrade); DNSSEC `RRSIG` verified (`5`), simultaneous 2-TXT pairs (`6`: `acme=3` TXTs, `pqc=2` TXTs), EAB `HS256` (`2`), `profile=classic`, ARI (`1` GET, `2` `replaces`, `v2+`), `keyChange` (`1`), `revokeCert` (`1`, `reasons=[1]`), PQC ML-DSA (`1` account + `1` leaf, `PublicKeysMatch` + cleanup); `0` CA calls during `waiting_delegation`/`caa_blocked`; automatic periodic rendezvous election (`elect.zctest`, `elected=ns2`) opened `1` ACME order with `0` peer duplicates; `1/3` no-quorum refused `409 cluster_quorum_not_met` while downloads stayed `200`; `v0.19.1 → v5` in-place volume upgrade converged 100% with `0` `invalid_batches`; `cgroup memory.peak` = `140.6 MiB` (`ns1`), `34.8 MiB` (`ns2`), `32.7 MiB` (`ns3`), `56.9 MiB` (`strict`), `86.9 MiB` (`rollnew`), `31.2 MiB` (`rollold v5`); `77` files scanned against `69` secret canaries (incl. `master.key` raw/hex/base64) + PEM markers with `0` leaks |
| `make mcp` (`specs/012`, `specs/020`–`025`) | Independent Streamable HTTP JSON-RPC 2.0 client across all 73 tools (24 core + 2 F22 navigation + 20 F20 key management + 5 F21 `$GENERATE` + 22 F23 zone-cert/PQC managed-key tools), `mcp.key_management` (`disabled=57`, `export_only=60`, `lifecycle=70`, `full=73`), `mcp.zone_certificates_private_key` (`true=73` vs `false=71`), `record_rules` self-service + `download_zone_certificates` viewer, prompt-injection invariance, and 10 token roles | Passed in `50 s`; all `73` tools verified with `origin="mcp"` in history and `audit_log`, prompt-injection byte-for-byte unchanged, `516` role-matrix checks passed (`0` failures), `0` audit secret leaks |
| `make sync` (`specs/008`, `D-0012`, `D-0034`) | 5-node mesh behind 100 ms one-way latency proxy (200 ms RTT), chaos + 6 `SIGKILL` cycles + snapshot recovery, slow-peer drop, `SIGHUP` secret rotation, bidirectional `v4 ↔ v5` compatibility (with `v5` PQC managed key replication & anti-HOL withholding), and `D-0012` channel attacks | Passed; all-4-peers propagation (`n=200`): `p50=242 ms`, `p95=329 ms`, `p99=359 ms`, `max=374 ms`, `100.00% ≤ 1 s`; `SIGHUP` rotation `max_disconnect=0 s`; bidirectional `v4 ↔ v5` + `v5` PQC key withholding verified with `0` `invalid_batches` (`v99` refused with `incompatible_version`) |

## Phase F22 advanced navigation, tree, pagination, and global search E2E verification (`v0.19.0`)

Measured on Phase F22 (`task 149`, macOS `Darwin 27.2.0 arm64`, Docker Engine `linux/aarch64`, Go `go1.27.5`,
`2026-12-30`) in read-only, non-root `1 CPU / 256 MB` containers (`specs/003`):

| Suite | Workload & container limits | Measured result (`v0.19.0` F22) |
|---|---|---|
| `make navigation` (`specs/024`, `D-0073`) | `505` primary zones / `50,027` records (`30` record groups, hosted subzone `api.z000.example.com`, views `internal`/`eu`, `$GENERATE` range + `linked_pair` with explicit override, disabled zone/records) in `1 CPU / 256 MB` + second container with `UDNS_API_MAX_ALL_ITEMS=50`: `All` + `fields=compact`, `25`/`50`/`100`/`250`/`500`/`1000`/`all` pagination, lazy `/tree*` (`131`-sibling cursor pagination + `k8s -> prod -> app`), global RE2/wildcard/FQDN/value/group/`$GENERATE` search, `200`-query RNF-02 benchmark (`40` × 5 classes), multi-tenant `views_mode="explicit"`/`record_rules`/`D-0067`/`acme_only`/zero-oracle isolation, and zero-leak log scan | Passed in `13 s`; all `505` zones returned in 1 `per_page=all&fields=compact` call (`truncated=false`); `UDNS_API_MAX_ALL_ITEMS=50` truncated cleanly (`50/65`, `truncated=true`); RNF-02 search benchmark over `505` zones / `50,027` records: `exact_fqdn` `p50=2.55 ms / p99=4.33 ms`, `substring` `p50=5.02 ms / p99=5.77 ms`, `wildcard` `p50=6.66 ms / p99=7.96 ms`, `regex_re2` `p50=6.40 ms / p99=7.06 ms`, `value_ip` `p50=9.20 ms / p99=14.09 ms`, **overall (`n=200`) `p50=6.27 ms / p95=9.52 ms / p99=10.63 ms / max=14.09 ms`** (goal `≤ 150 ms`); `cgroup memory.peak` = `183.3 MiB` (`main`), `89.2 MiB` (`cap50`); `12` log files scanned against `48` secret canaries with `0` leaks |
| `make mcp` (`specs/012`, `specs/020`–`024`) | Independent Streamable HTTP JSON-RPC 2.0 client across all 51 tools (24 core + 2 F22 navigation [`get_domain_tree`, `search_records`] + 20 key management + 5 `$GENERATE` tools), `mcp.key_management` (`disabled=35`, `export_only=38`, `lifecycle=48`, `full=51`), `list_zones`/`list_records` pagination & `limit="all"`, prompt-injection invariance, and 10 token roles (7 regular + 3 key-capable) | Passed in `37 s`; all `51` tools verified with `origin="mcp"` in history and `audit_log`, prompt-injection byte-for-byte unchanged, `384` role-matrix checks passed (`0` failures) |

## Phase F21 dynamic `$GENERATE` and RFC 4470 DNSSEC E2E verification (`v0.18.0`)

Measured on Phase F21 (`task 140`, macOS `Darwin 27.2.0 arm64`, Docker Engine `linux/arm64`, Go `go1.27.5`,
`2026-12-30`) in read-only, non-root `1 CPU / 256 MB` containers (`specs/003`):

| Suite | Workload & container limits | Measured result (`v0.18.0` F21) |
|---|---|---|
| `make generate` (`specs/023`, `D-0034`, `D-0072`) | Real BIND 9.20 `named-checkzone -D` parity (10 directives across `d`/`o`/`x`/`X`/`n`/`N`/offsets/width/step/`$$`), bidirectional `linked_pair` + `suppress_paired_override` + `sync_ptr`, IPv6 `/64` CIDR O(1) benchmark (unsigned + DNSSEC warm-LRU `DO=1`), independent NLnet Labs `unbound` (`AD=1`) + BIND `delv +vtrace` validation on `ns1`/`ns2` (IPv4/IPv6 `/64`/nibble ENT/wildcards/`Auto-PTR`/Ed25519/CSK rollover `13→13`/Algorithm Rollover `13→15` Step 1), *water torture* rate-limit flood, BIND import/export + signed `expand_in_xfr` AXFR (`dnssec-verify -z`), real `v0.17.0 (v3) ↔ v0.18.0 (v4)` P2P rolling upgrade, and zero-leak scan | Passed in `40 s`; `66` exact BIND 9.20 record comparisons (`0` synthetic RRsets stored); IPv6 `/64` unsigned = **`11,498 qps`** (`99.99% ≤ 5 ms`, `server_p99_upper=0.05 ms`), DNSSEC warm-LRU `DO=1` = **`11,497 qps`** (`99.94% ≤ 5 ms`, `server_p99_upper=0.10 ms`, `69,000` LRU hits, `0` errors); `82` `unbound` `AD=1` + `82` `delv +vtrace` DNSSEC proofs passed; *water torture* (`1,600` flood): `1,583` rate-limited (`SERVFAIL` + EDE `Other`), `120/120` pre-signed & `120/120` LRU-cached `NOERROR`; signed AXFR (`90` RRs) passed `dnssec-verify -z`; `v0.17.0 ↔ v0.18.0` in-place upgrade converged (`0` `invalid_batches`); `cgroup memory.peak` = `85.4 MiB` (`ns1`), `58.1 MiB` (`ns2`), `90.6 MiB` (`wt`), `83.7 MiB` (`rollnew`), `41.2 / 32.7 MiB` (`rollold v0.17.0 / v0.18.0`); `35` log files scanned against `66` secret canaries with `0` leaks |
| `make mcp` (`specs/012`, `specs/020`, `specs/021`, `specs/022`, `specs/023`) | Independent Streamable HTTP JSON-RPC 2.0 client across all 49 tools (24 core + 20 key management + 5 `$GENERATE` tools), `mcp.key_management` (`disabled=33`, `lifecycle=46`, `full=49`), `manage_generate`/`manage_keys`/`export_private_keys` scopes, prompt-injection invariance, and 10 token roles (7 regular + 3 key-capable) | Passed in `33 s`; all `49` tools verified with `origin="mcp"` in history and `audit_log`, prompt-injection byte-for-byte unchanged, `346` role-matrix checks passed (`0` failures) |
| `make sync` (`specs/008`, `D-0012`, `D-0034`) | 5-node mesh behind 100 ms one-way latency proxy (200 ms RTT), chaos + 6 `SIGKILL` cycles + snapshot recovery, slow-peer drop, `SIGHUP` secret rotation, bidirectional `v3 ↔ v4` compatibility, and `D-0012` channel attacks | Passed in `41 s`; all-4-peers propagation (`n=200`): `p50=143 ms`, `p95=156 ms`, `p99=159 ms`, `max=165 ms`, `100.00% ≤ 1 s`; `SIGHUP` rotation `max_disconnect=0 s`; bidirectional `v3 ↔ v4` verified (`v99` refused with `incompatible_version`) |

## Phase F20 private key management E2E verification (`v0.17.0`)

Measured on Phase F20 (`task 130`, macOS `Darwin 27.2.0 arm64`, Docker Engine `linux/arm64`, Go `go1.27.5`,
`2026-12-29`) in read-only, non-root `1 CPU / 256 MB` containers (`specs/003`):

| Suite | Workload & container limits | Measured result (`v0.17.0` F20) |
|---|---|---|
| `make keys` (`specs/020`, `D-0053`, `D-0071`) | BIND v1.3 `dnssec-keygen` import across all 5 algorithms (`8`, `13`, `14`, `15` via MCP, `16`) + P2P sync + `unbound`/`delv` validation, export hygiene, `D-0053`/multi-tenant isolation, TSIG rotate + live RFC 2136 UPDATE, zero-drop TLS/CSR hot-reload across HTTPS/DoH/DoT/DoQ, Pebble ACME `renew` + RFC 8555 §7.3.5 `keyChange`, atomic `rotate-master-key` surviving `docker stop`/`start` on same volume, and zero-leak log scan | Passed in `28 s`; `30` `unbound` + `30` `delv` pre-restart and `18` `unbound` + `18` `delv` post-restart DNSSEC proofs passed; zero-drop TLS/CSR hot-reload proven across HTTPS, DoH, DoT, and DoQ; `19` secrets re-encrypted across restart; `cgroup memory.peak` = `129.2 MiB` (`ns1` pre-restart), `51.8 MiB` (`ns1` post-restart), `81.4 MiB` (`ns2`), `74.5 MiB` (`acme1`); `21` log files scanned against `148` secret canaries with `0` leaks |
| `make mcp` (`specs/012`, `specs/020`, `specs/021`, `specs/022`) | Independent Streamable HTTP JSON-RPC 2.0 client across all 44 tools (24 core + 20 key management tools), `mcp.key_management` (`disabled=28`, `lifecycle=41`, `full=44`), `manage_keys`/`export_private_keys` scopes, prompt-injection invariance, and 9 token roles | Passed in `32 s`; all `44` tools verified with `origin="mcp"` in paginated `audit_log`, prompt-injection byte-for-byte unchanged, `259` role-matrix checks passed (`0` failures) |
| Web bundle & real Chrome (`specs/011`, `specs/020`) | Full Keys Web UI (4 tabs, import/export/rotate, CSR/TLS/ACME, system keys, re-auth, opt-in token scopes) | First access `252,105 B` gzip (budget `500,000 B`); Vitest `1,629` tests (`88.5%` statements, `0` WCAG 2.2 AA `axe` violations); real Google Chrome `88` states inspected (`No problems found.`) |

## Phase F19 multi-tenancy and rolling-upgrade E2E verification (`v0.16.0`)

Measured on Phase F19 (`task 119`, macOS `Darwin 27.2.0 arm64`, Docker Engine `linux/arm64`, Go `go1.27.5`,
`2026-12-29`) in read-only, non-root `1 CPU / 256 MB` containers (`specs/003`):

| Suite | Workload & container limits | Measured result (`v0.16.0` F19) |
|---|---|---|
| `make multitenancy` (`specs/022`, `D-0034`, `D-0070`) | Part 1 HTTP+MCP multi-tenant matrix (`1a` view isolation, `1b` `KindGroupPermission`, `1c` tenants/quotas/`tenant_admin`, `1d` extended tokens) + Part 2 real 2-node P2P rolling upgrade (`ns-new` `v0.16.0` ↔ `ns-old` `tmsoftbrasil/udns-server:0.15.0` → in-place upgrade to `v0.16.0` on same volume) | Passed in `15 s`; fail-closed `404` proven on `v0.15.0` for `alice` and `bob` behind `v3` tenant `t1` with continuous DNS replication and `0` `invalid_batches`; 100% `v3` convergence and `incompatible_version` cleared after upgrade; `cgroup memory.peak` = `145.2 MiB` (`mt`), `97.6 MiB` (`ns-old v0.15.0`), `114.0 MiB` (`ns-new`), `90.2 MiB` (`ns-old v0.16.0`); `14` secrets scanned across `4` logs with `0` leaks |
| `make mcp` (`specs/012`, `specs/021`, `specs/022`) | Independent Streamable HTTP JSON-RPC 2.0 client across all 24 tools (including `list_views` and 11 record-group tools) and 6 token roles (`viewer`, `editor`, `scoped_admin`, `global_admin`, `view_editor`, `acme_only`) | Passed in `16 s`; all `24` tools verified with `origin="mcp"`, prompt-injection isolation verified, `148` role-matrix checks passed (`0` failures) |
| `make groups` (`specs/021`, `specs/022`, `D-0067`) | 3-node P2P cluster (`1 CPU / 256 MB` each), `std-site-01` attached to 200 zones (20 DNSSEC-signed `NSEC3`/`NSEC`), precedence, `D-0067` + `KindGroupPermission` isolation, zero-downtime `materialize: true` detach | Passed in `39 s`; single-batch `www A` edit propagated to 200 zones × 3 nodes in `181 ms`; `1,260` `unbound` + `315` `delv` DNSSEC validations passed; `193` continuous `DO=1` detach probes with `0` failures; `cgroup memory.peak` = `138.6 / 54.7 / 54.4 MiB`; `0` secret leaks |
| `make sync` (`specs/008`, `D-0012`, `D-0034`) | 5-node mesh behind 100 ms one-way latency proxy (200 ms RTT), chaos + 6 `SIGKILL` cycles + snapshot recovery, slow-peer drop, `SIGHUP` secret rotation, bidirectional `v2 <-> v3` compatibility, and `D-0012` channel attacks | Passed in `39 s`; all-4-peers propagation (`n=200`): `p50=134 ms`, `p95=150 ms`, `p99=154 ms`, `max=156 ms`, `100.00% ≤ 1 s`; `SIGHUP` rotation `max_disconnect=0 s`; bidirectional `v2 <-> v3` verified (`v99` refused with `incompatible_version`) |
| `make roles` (`specs/009`, `specs/010`, `specs/022`) | 1 CPU / 256 MB behind HTTPS reverse proxy: 90 active `openapi.yaml` operations × 12 actors + 100 simultaneous logins under DNS load | Passed in `47 s`; `1,080` live matrix checks (`0` pending routes); 100 logins: `33` checked, `67` shed `503 overloaded`, `0` other (`1.148 s`), `227` DNS queries (`0` errors, `p99=1.578 ms`); `VmHWM=141.8 MiB`, `cgroup memory.peak=164.9 MiB` |

## Version `0.3.10` post-F7 verification (`1a7d458` / `dabe726`)

Post-F7 audit Round 11 verification on `v0.3.10` (Apple M4 Pro, macOS `Darwin 27.2.0 arm64`, Docker Engine
`linux/aarch64`, Go `go1.27.5`, idle host, `2026-12-19`):

| Verification | Commit | Workload | Measured result (`v0.3.10`) |
|---|---|---|---|
| Full `make check-full` | `1a7d458` | All `39/39` steps (unit/integration, browser, containers, `compare`, `validate`, `crash`, `roles`, `load`, `sync`, `acme`, `backup`, `mcp`, `retention`, `mvp`, `views`, `dot-doh`, and `21/21` `fuzz` targets) | `39/39` steps passed in `43m17s` (`0` failures); `21/21` fuzz targets passed with `0` failures and `7,579` corpus entries; first access `180,680 B`, web coverage `97.1%` |
| `make mvp` (backup under load, `specs/015`) | `1a7d458` | 1 CPU / 256 MB, 500 signed zones / 50k records, `udns-server backup create` + `backup verify` during `≥ 10,000 QPS` `DO=1` load | Encrypted backup under `10,855 QPS` with `cgroup memory.peak=236.9 MiB` |
| `make views` (`specs/017` RNF-01 / `C-05`) | `1a7d458` | 1 CPU / 256 MB, 40 signed `NSEC3` zones × 5 named views + live MMDB lookups and full secret leak scan (all `7` server `master.key` files + `main_boot`) | `11,186 qps`, `99.93% ≤ 5 ms`, `cgroup memory.peak=39.3 MiB`, `28` secrets checked with `0` leaks |
| Release `make check` | `dabe726` | Full `make check` suite on `v0.3.10` release preparation | All steps passed (`0` failures); bit-for-bit reproducible `linux/amd64` and `linux/arm64` artifacts published |

## Version `0.3.9` post-F7 verification (`b103534` / `e57d687`)

Post-F7 audit Round 10 verification on `v0.3.9` (Apple M4 Pro, macOS `Darwin 27.2.0 arm64`, Docker Engine
`linux/aarch64`, Go `go1.27.5`, idle host, `2026-12-19`):

| Verification | Commit | Workload | Measured result (`v0.3.9`) |
|---|---|---|---|
| Full `make check-full` | `b103534` | All `39/39` steps (unit/integration, browser, containers, `compare`, `validate`, `crash`, `roles`, `load`, `sync`, `acme`, `backup`, `mcp`, `retention`, `mvp`, `views`, `dot-doh`, and `21/21` `fuzz` targets) | `39/39` steps passed in `43m16s` (`0` failures); `21/21` fuzz targets passed with `0` failures and `7,478` corpus entries; first access `180,680 B`, web coverage `97.1%` |
| `make mvp` (backup under load, `specs/015`) | `b103534` | 1 CPU / 256 MB, 500 signed zones / 50k records, `udns-server backup create` + `backup verify` during `≥ 10,000 QPS` `DO=1` load | Encrypted backup under `10,867 QPS` with `cgroup memory.peak=221.7 MiB` (down from `235.7 MiB` in `v0.3.8`) |
| `make views` (`specs/017` RNF-01 / `C-05`) | `b103534` | 1 CPU / 256 MB, 40 signed `NSEC3` zones × 5 named views + live MMDB lookups and full secret leak scan (all `7` server `master.key` files + `main_boot`) | `11,186 qps`, `99.93% ≤ 5 ms`, `cgroup memory.peak=43.1 MiB`, `28` secrets checked with `0` leaks |
| Release `make check` | `e57d687` | Full `make check` suite on `v0.3.9` release preparation | All steps passed (`0` failures); bit-for-bit reproducible `linux/amd64` and `linux/arm64` artifacts published |

## Version `0.3.8` post-F7 verification (`789ab01` / `71d0912`)

Post-F7 audit Round 9 verification on `v0.3.8` (Apple M4 Pro, macOS `Darwin 27.2.0 arm64`, Docker Engine
`linux/aarch64`, Go `go1.27.5`, idle host, `2026-12-19`):

| Verification | Commit | Workload | Measured result (`v0.3.8`) |
|---|---|---|---|
| Full `make check-full` | `789ab01` | All `39/39` steps (unit/integration, browser, containers, `compare`, `validate`, `crash`, `roles`, `load`, `sync`, `acme`, `backup`, `mcp`, `retention`, `mvp`, `views`, `dot-doh`, and `21/21` `fuzz` targets) | `39/39` steps passed in `44m09s` (`0` failures); `21/21` fuzz targets passed with `0` failures and `7,425` corpus entries |
| `make mvp` (backup under load, `specs/015`) | `789ab01` | 1 CPU / 256 MB, 500 signed zones / 50k records, `udns-server backup create` + `backup verify` during `≥ 10,000 QPS` `DO=1` load (after streaming gzip backup in task `246`) | Encrypted backup under `10,845 QPS` with `cgroup memory.peak=235.7 MiB` (down from `256.0 MiB` in `v0.3.7`) |
| `make views` (`specs/017` RNF-01 / `C-05`) | `789ab01` | 1 CPU / 256 MB, 40 signed `NSEC3` zones × 5 named views + live MMDB lookups and full secret leak scan (all `7` server `master.key` files + `main_boot`) | `11,181 qps`, `99.96% ≤ 5 ms`, `cgroup memory.peak=43.4 MiB`, `28` secrets checked with `0` leaks |
| Release `make check` | `71d0912` | Full `make check` suite on `v0.3.8` release preparation | All steps passed (`0` failures); bit-for-bit reproducible `linux/amd64` and `linux/arm64` artifacts published |

## Version `0.3.7` post-F7 verification (`48d22d1` / `23a35e3`)

Post-F7 audit Round 8 verification on `v0.3.7` (Apple M4 Pro, macOS `Darwin 27.2.0 arm64`, Docker Engine
`linux/aarch64`, Go `go1.27.5`, idle host, `2026-12-19`):

| Verification | Commit | Workload | Measured result (`v0.3.7`) |
|---|---|---|---|
| Full `make check-full` | `48d22d1` | All `39/39` steps (unit/integration, browser, containers, `compare`, `validate`, `crash`, `roles`, `load`, `sync`, `acme`, `backup`, `mcp`, `retention`, `mvp`, `views`, `dot-doh`, and `21/21` `fuzz` targets) | `39/39` steps passed in `43m17s` (`0` failures); `21/21` fuzz targets passed with `0` failures and `7,375` corpus entries |
| `make views` (`specs/017` RNF-01 / `C-05`) | `48d22d1` | 1 CPU / 256 MB, 40 signed `NSEC3` zones × 5 named views + live MMDB lookups and full secret leak scan (all `7` server `master.key` files + `main_boot`) | `11,184 qps`, `99.96% ≤ 5 ms`, `cgroup memory.peak=43.3 MiB`, `28` secrets checked with `0` leaks |
| Release `make check` | `23a35e3` | Full `make check` suite on `v0.3.7` release preparation | All steps passed (`0` failures) |

## Version `0.3.6` post-F7 verification (`e03e4c9` / `026c17d`)

Post-F7 audit Round 6 verification on `v0.3.6` (Apple M4 Pro, macOS `Darwin 27.2.0 arm64`, Docker Engine
`linux/aarch64`, Go `go1.27.5`, idle host, `2026-12-19`):

| Verification | Commit | Workload | Measured result (`v0.3.6`) |
|---|---|---|---|
| Full `make check-full` | `e03e4c9` | All `39/39` steps (unit/integration, browser, containers, `compare`, `validate`, `crash`, `roles`, `load`, `sync`, `acme`, `backup`, `mcp`, `retention`, `mvp`, `views`, `dot-doh`, and `21/21` `fuzz` targets) | `39/39` steps passed in `43m04s` (`0` failures); `21/21` fuzz targets passed with `0` failures and `7,314` corpus entries |
| `make views` (`specs/017` RNF-01 / `C-05`) | `e03e4c9` | 1 CPU / 256 MB, 40 signed `NSEC3` zones × 5 named views + live MMDB lookups and full secret leak scan (all `7` server `master.key` files + `main_boot`) | `11,186 qps`, `99.94% ≤ 5 ms`, `cgroup memory.peak=41.4 MiB`, `28` secrets checked with `0` leaks |
| Release `make check` | `026c17d` | Full `make check` suite on `v0.3.6` release preparation | All steps passed (`0` failures) |

## Version `0.3.5` post-F7 verification (`c5633f8` / `1a61bff`)

Post-F7 audit Round 5 verification on `v0.3.5` (Apple M4 Pro, macOS `Darwin 27.2.0 arm64`, Docker Engine
`linux/aarch64`, Go `go1.27.5`, idle host, `2026-12-19`):

| Verification | Commit | Workload | Measured result (`v0.3.5`) |
|---|---|---|---|
| Full `make check-full` | `c5633f8` | All `39/39` steps (unit/integration, browser, containers, `compare`, `validate`, `crash`, `roles`, `load`, `sync`, `acme`, `backup`, `mcp`, `retention`, `mvp`, `views`, `dot-doh`, and `21/21` `fuzz` targets) | `39/39` steps passed in `43m07s` (`0` failures); `21/21` fuzz targets passed with `0` failures and `7,247` corpus entries |
| `make views` (`specs/017` RNF-01 / `C-05`) | `c5633f8` | 1 CPU / 256 MB, 40 signed `NSEC3` zones × 5 named views + live MMDB lookups and full secret leak scan (all `7` server `master.key` files + `main_boot`) | `11,185 qps`, `99.95% ≤ 5 ms`, `cgroup memory.peak=43.8 MiB`, `28` secrets checked with `0` leaks |
| Release `make check` | `1a61bff` | Full `make check` suite on `v0.3.5` release preparation | All steps passed (`0` failures) |

## Version `0.3.4` post-F7 verification (`dbe32be` / `9198946`)

Post-F7 audit Round 4 verification on `v0.3.4` (Apple M4 Pro, macOS `Darwin 27.2.0 arm64`, Docker Engine
`linux/aarch64`, Go `go1.27.5`, idle host, `2026-12-18`):

| Verification | Commit | Workload | Measured result (`v0.3.4`) |
|---|---|---|---|
| Full `make check-full` | `dbe32be` | All `39/39` steps (unit/integration, browser, containers, `compare`, `validate`, `crash`, `roles`, `load`, `sync`, `acme`, `backup`, `mcp`, `retention`, `mvp`, `views`, `dot-doh`, and `21/21` `fuzz` targets) | `39/39` steps passed in `43m06s` (`0` failures); `21/21` fuzz targets passed with `0` failures and `7,176` corpus entries |
| `make views` (`specs/017` RNF-01 / `C-05`) | `dbe32be` | 1 CPU / 256 MB, 40 signed `NSEC3` zones × 5 named views + live MMDB lookups and full secret leak scan (all `7` server `master.key` files + `main_boot`) | `11,186 qps`, `99.94% ≤ 5 ms`, `cgroup memory.peak=41.4 MiB`, `28` secrets checked with `0` leaks |
| Release `make check` | `9198946` | Full `make check` suite on `v0.3.4` release preparation | All steps passed (`0` failures) |

## Version `0.3.3` post-F7 verification (`6faf709` / `89fa33f`)

Post-F7 audit Round 3 verification on `v0.3.3` (Apple M4 Pro, macOS `Darwin 27.2.0 arm64`, Docker Engine
`linux/aarch64`, Go `go1.27.5`, idle host, `2026-12-18`):

| Verification | Commit | Workload | Measured result (`v0.3.3`) |
|---|---|---|---|
| Full `make check-full` | `6faf709` | All `39/39` steps (unit/integration, browser, containers, `compare`, `validate`, `crash`, `roles`, `load`, `sync`, `acme`, `backup`, `mcp`, `retention`, `mvp`, `views`, `dot-doh`, and `21/21` `fuzz` targets) | `39/39` steps passed in `42m59s` (`0` failures); `21/21` fuzz targets passed with `0` failures and `7,110` corpus entries |
| `make views` (`specs/017` RNF-01 / `C-05`) | `6faf709` | 1 CPU / 256 MB, 40 signed `NSEC3` zones × 5 named views + live MMDB lookups and full secret leak scan (all `7` server `master.key` files + `main_boot`) | `11,185 qps`, `99.94% ≤ 5 ms`, `cgroup memory.peak=43.4 MiB`, `28` secrets checked with `0` leaks |
| Release `make check` | `89fa33f` | Full `make check` suite on `v0.3.3` release preparation | All steps passed (`0` failures) |

## Version `0.3.2` post-F7 verification (`3af9b74` / `7c97c26`)

Post-F7 audit Round 2 verification on `v0.3.2` (Apple M4 Pro, macOS `Darwin 27.2.0 arm64`, Docker Engine
`linux/aarch64`, Go `go1.27.5`, idle host, `2026-12-18`):

| Verification | Commit | Workload | Measured result (`v0.3.2`) |
|---|---|---|---|
| Full `make check-full` | `3af9b74` | All `39/39` steps (unit/integration, browser, containers, `compare`, `validate`, `crash`, `roles`, `load`, `sync`, `acme`, `backup`, `mcp`, `retention`, `mvp`, `views`, `dot-doh`, and `21/21` `fuzz` targets) | `39/39` steps passed in `42m24s` (`0` failures); `21/21` fuzz targets passed with `0` failures and `7,044` corpus entries |
| Follow-up `make check` | `49a337c` / `7c97c26` | Full `make check` suite after `TestServeOpenFailures` stabilization and `v0.3.2` release preparation | All steps passed (`0` failures) |

## Version `0.3.1` post-F7 verification (`b3dd8f8`)

Post-F7 audit Round 1 verification on `v0.3.1` (`b3dd8f8`, Apple M4 Pro, macOS `Darwin 27.2.0 arm64`, Docker Engine
`linux/aarch64`, Go `go1.27.5`, idle host, `2026-12-18`):

| Verification | Workload | Measured result (`v0.3.1`) |
|---|---|---|
| Full `make check-full` | All `39/39` steps (unit/integration, browser, containers, `compare`, `validate`, `crash`, `roles`, `load`, `sync`, `acme`, `backup`, `mcp`, `retention`, `mvp`, `views`, `dot-doh`, and `21/21` `fuzz` targets) | `39/39` steps passed in `42m39s` (`0` failures); `make views` (`specs/017` RNF-01): `11,185 qps`, `99.95% ≤ 5 ms`, `cgroup memory.peak=45.1 MiB`, `0` errors |
| 1-hour continuous fuzzing (`specs/005`) | `21/21` fuzz targets × `342 s` each | `169,088,035` total executions (`FuzzParseMMDB`: `9.50M`; `FuzzRespond`: `3.51M`), `6,882` corpus entries, `0` failures, crashes, or memory leaks |

## Version `0.3.0` measured results (`make check-full`)

Measured on `v0.3.0` (`925be2f` / `make check-full` + `make mvp` backup-under-load run) with the real `udns-server`
binary in read-only, non-root Linux Docker containers (`--cpus 1`, `--memory` equal to `--memory-swap`, automatic
`GOMEMLIMIT` and `GOGC=200`):

- **Machine:** Apple M4 Pro, macOS `Darwin 27.2.0 arm64`, Docker Engine `linux/aarch64` (12 CPUs, 8 GB), Go `go1.27.5`
  (`2026-12-18`).

### Reference scale with DNSSEC (`make load`)

| Metric (`v0.3.0`) | 500 signed zones, 50k records, DNS only (1 CPU / 1 GB) | 500 signed zones, 50k records, mixed DNS + API + logins (1 CPU / 1 GB) | 500 signed zones, 50k records, mixed DNS + API + logins (1 CPU / 256 MB) | 1 signed zone, 49k sets, mixed DNS + API + logins (1 CPU / 256 MB) |
|---|---|---|---|---|
| DNS throughput (qps) | 10,799 | 10,799 | 10,799 | 10,800 |
| DNS server processing, mean (µs) | 11.2 | 12.2 | 12.0 | 12.5 |
| DNS server processing, 99% (ms) | 0.10 | 0.10 | 0.10 | 0.10 |
| DNS server answers ≤ 5 ms (%) | 100.00% | 100.00% | 100.00% | 100.00% |
| DNS client RTT, 99% (ms) | 0.25 | 0.25 | 0.26 | 0.25 |
| API reads, median / 99% (ms) | — | 2.52 / 10.14 (`n=396`) | 2.54 / 9.18 (`n=396`) | 2.71 / 35.92 (`n=396`) |
| API writes, median / 99% (ms) | — | 4.79 / 14.74 (`n=78`, 26 DNS verified) | 5.05 / 13.09 (`n=78`, 26 DNS verified) | 15.30 / 58.17 (`n=78`, 26 DNS verified) |
| Concurrent logins, median (ms) | — | 17.0 (`n=17`) | 17.0 (`n=17`) | 17.6 (`n=17`) |
| In-run reference `ref_unit` (µs) | 46.7 | 47.3 | 47.6 | 47.6 |
| Normalized DNS ratio (`mean / ref`) | 0.24 | 0.26 | 0.25 | 0.26 |
| Machine sleep jitter, 99% (ms) | 1.00 | 1.06 | 1.13 | 1.17 |
| Process peak memory (`VmHWM`, MiB) | *(shared container)* | 200.1 | 178.1 | 179.2 |
| Container peak memory (`memory.peak`, MiB) | *(shared container)* | 201.0 | 178.2 | 229.1 |

Zero DNS errors, zero `SERVFAIL`, zero missing `RRSIG`, zero API errors, and zero OOM kills across all four scenarios.

### 5-node MVP cluster, backup under load, sync, views, DoT/DoH and fuzzing (`v0.3.0`)

| Suite / Requirement | Workload & container limits | Measured result (`v0.3.0`) |
|---|---|---|
| `make roles` (login burst) | 100 simultaneous logins + concurrent `DO=1` DNS on 1 CPU / 256 MB behind HTTPS proxy | `33` Argon2id verified, `67` shed with `503 overloaded`, `0` other (`1.192 s`); `237` DNS queries (`0` errors, client p99 `0.99 ms`); `VmHWM=123.9 MiB`, `memory.peak=136.8 MiB` |
| `make mvp` (5-node full mesh, `D-0007`) | 5 × (1 CPU / 256 MB), 500 signed zones / 50k records per node | Per-node: `10,998–11,000 qps`, server mean `27.7–37.1 µs`, p99 `0.234–0.271 ms`, `99.99–100.00% ≤ 5 ms`; simultaneous 5-node: `12,273–12,499 qps`, API reads p99 `13.42–58.58 ms`, writes p99 `15.11–150.41 ms`, 4-peer propagation `100.00% ≤ 1 s` (p99 `35.6–210.2 ms`); `ns5` kill + convergence in `2.65–3.00 s` (`0` errors); `memory.peak` `122.0–256.0 MiB` (`0` OOM) |
| `make mvp` (backup under load, `specs/015`) | `udns-server backup create --json` + `backup verify` on `ns1` (500 signed zones / 50k records, 1 CPU / 256 MB) **during** ≥ 10,000 QPS `DO=1` load | `10,694 qps` (`64,701` queries in `6.05 s`), server mean `58.3 µs`, server p99 `0.500 ms`, `99.99% ≤ 5 ms`, client p99 `0.94 ms`, `0` errors/`SERVFAIL`/missing `RRSIG`; encrypted backup `861,474 bytes` created in `< 1 s` and verified (`valid=true`, `500` zones, `49,600` RRsets, `1,118` batches); `VmHWM=206.4 MiB`, `memory.peak=256.0 MiB` (`0` OOM) |
| `make sync` (RNF-04 / `D-0005`) | 5 servers behind TCP proxy adding 100 ms one-way latency (200 ms RTT), 200 concurrent edits | All-4-peers propagation: `p50=131 ms`, `p95=147 ms`, `p99=154 ms`, `max=158 ms`, `100.00% ≤ 1 s`; per-peer (`n=800`): `p50=126 ms`, `p99=149 ms`; `SIGHUP` secret rotation `max_disconnect=0 s` |
| `make views` (`specs/017` RNF-01) | 1 CPU / 256 MB, 40 signed `NSEC3` zones × 5 named views (`240` trees) + live MMDB lookups across 6 source IPs | `11,185 qps` (`89,496` `DO=1` queries), `99.93% ≤ 5 ms`, server p99 upper bound `0.50 ms`, `0` errors/`SERVFAIL`/missing `RRSIG`; `cgroup memory.peak=45.5 MiB` |
| `make dot-doh` (`specs/018`) | Real BIND `dig` + Knot `kdig` over UDP/TCP/DoT/DoH (GET & POST), trusted proxy views, live `SIGHUP` cert rotation, rate & connection limits | `0` dropped queries across persistent DoT and HTTPS/DoH connections during live cert rotation (`1001 -> 2002`); DoT rate limit (`5/15` answered, UDP isolated), DoH `429` (`20/25` with `Retry-After`), DoT per-source connection ceiling (`6/6` excess refused) |
| `make fuzz` (`specs/005`) | 21/21 fuzz targets (`90 s` each in `make check-full`, 2 concurrent) | `21/21` passed (`6,084` corpus inputs kept), heap growth `0–3 bytes/exec` (limit `48 bytes/exec`), peak RSS `61–543 MiB` (limit `1,024 MiB`) |

## Earlier multi-round baseline (`make load`, 3 consecutive rounds)

Measured with the real `udns-server` binary over UDP (`DO=1`, signed answers with `RRSIG` and `NSEC3`) and HTTP in
read-only, unprivileged Docker containers (`--cpus 1`, `--memory` equal to `--memory-swap`, automatic `GOMEMLIMIT` and
`GOGC=200`). All four scenarios ran in **three consecutive rounds** of `make load` (each round runs a 2 s warmup followed
by a 10 s measurement window at ~10,800 target queries/s, with 4 API readers at ~40 reads/s, 2 API writers at ~8 writes/s
mixing single `PUT`, 5-set batches, and dry-run batches with live DNS readback, and concurrent Argon2id logins):

- **Machine:** Apple M2 (8 cores, 24 GB RAM), macOS `Darwin 27.2.0 arm64`, Docker Engine `linux/aarch64` (8 CPUs, 16 GB),
  Go `go1.27.5`, idle host (`2026-12-16`).
- **In-run reference:** during every measurement window, a companion probe measures (a) `ref_unit` — the median time of a
  fixed deterministic pure-Go CPU and cache kernel (binary searches in a 50,000-entry sorted table + SHA-256 + byte copies),
  and (b) `machine_p99` — the 99th-percentile wake-up lateness of a 1 ms sleep. Comparing server processing times against
  `ref_unit` prevents false positives on slower or busier hosts while catching a real 2× regression in server response time.

| Metric (3 consecutive rounds) | 500 signed zones, 50k records, DNS only (1 CPU / 1 GB) | 500 signed zones, 50k records, mixed DNS + API + logins (1 CPU / 1 GB) | 500 signed zones, 50k records, mixed DNS + API + logins (1 CPU / 256 MB) | 1 signed zone, 49k sets, mixed DNS + API + logins (1 CPU / 256 MB) |
|---|---|---|---|---|
| DNS throughput (qps) | 10,748; 10,799; 10,799 | 10,800; 10,800; 10,798 | 10,799; 10,799; 10,799 | 10,769; 10,798; 10,799 |
| DNS server processing, mean (µs) | 34.9; 16.1; 15.4 | 14.3; 14.2; 13.9 | 13.6; 14.2; 13.9 | 12.7; 11.4; 11.5 |
| DNS server processing, 99% (ms) | 0.32; 0.17; 0.16 | 0.14; 0.13; 0.13 | 0.13; 0.14; 0.14 | 0.15; 0.10; 0.09 |
| DNS server answers ≤ 5 ms (%) | 99.95%; 100.00%; 100.00% | 100.00%; 100.00%; 100.00% | 100.00%; 100.00%; 100.00% | 100.00%; 100.00%; 99.99% |
| DNS client RTT, 99% (ms) | 0.84; 0.31; 0.30 | 0.30; 0.29; 0.29 | 0.29; 0.30; 0.29 | 0.32; 0.25; 0.30 |
| API reads, median (ms) | — | 2.28; 2.46; 2.42 | 2.34; 2.32; 2.28 | 3.07; 3.10; 2.86 |
| API reads, 99% (ms) | — | 11.28; 11.83; 12.70 | 12.26; 12.77; 15.20 | 47.99; 43.52; 43.10 |
| API writes, median (ms) | — | 6.26; 6.47; 6.16 | 5.98; 6.36; 6.54 | 24.85; 26.42; 22.77 |
| API writes, 99% (ms) | — | 25.30; 22.44; 24.66 | 23.24; 22.71; 23.27 | 85.92; 80.25; 70.98 |
| Concurrent logins, median (ms) | — | 34.6; 34.6; 37.4 | 31.7; 34.9; 34.0 | 32.0; 29.4; 29.9 |
| In-run reference `ref_unit` (µs) | 102.0; 66.4; 60.7 | 63.4; 61.4; 57.8 | 58.0; 59.6; 58.1 | 54.0; 52.8; 52.5 |
| Normalized DNS ratio (`mean / ref`) | 0.34; 0.24; 0.25 | 0.23; 0.23; 0.24 | 0.24; 0.24; 0.24 | 0.24; 0.22; 0.22 |
| Machine sleep jitter, 99% (ms) | 1.37; 1.26; 1.24 | 1.24; 1.16; 1.14 | 1.23; 1.15; 1.18 | 1.04; 1.02; 1.08 |
| Process peak memory (`VmHWM`, MiB) | *(shared container)* | 169.8; 188.1; 189.5 | 166.0; 163.9; 163.8 | 158.8; 151.9; 178.4 |
| Container peak memory (`memory.peak`, MiB) | *(shared container)* | 161.2; 206.5; 191.4 | 168.7; 156.0; 155.0 | 194.1; 172.8; 230.1 |

Zero DNS errors, zero `SERVFAIL`, zero missing `RRSIG`, zero API errors, and zero container OOM kills across all rounds.

### Simultaneous logins under the automatic memory limit (`make roles`)

In the same three consecutive rounds (`make roles`, 1 CPU / 256 MB container with automatic `GOMEMLIMIT` and `GOGC=200`,
behind a real HTTPS reverse proxy), 100 simultaneous `POST /api/v1/session` requests from distinct client IPs ran while
continuous `DO=1` DNS queries hit the server:

- **Login burst (3 rounds):** `32` passwords verified by Argon2id, `68` shed immediately with `503 overloaded`, `0` other
  responses, completing in `1.624 s`, `1.555 s`, `1.545 s`.
- **Concurrent DNS probe:** `322`, `307`, `308` queries with `0` errors and client p99 `2.33 ms`, `0.16 ms`, `0.77 ms`.
- **Server peak memory (`256 MB` limit):** `VmHWM` `113.7`, `113.5`, `113.2 MiB`; cgroup `memory.peak` `129.0`, `129.8`,
  `128.2 MiB` (`OOMKilled=false`).

## Edits, lists and queries at the same time (unsigned baseline)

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

Run the full containerized end-to-end suites (part of `make check-full`, Docker required):

```sh
make roles
make load
make sync
make mcp
make mvp
make views
make dot-doh
make groups
make multitenancy
make keys
make generate
make navigation
make zone-certs
```

The cost of each request in a large zone, and of each edit in memory, without the network:

```sh
go test ./internal/api -run '^$' -bench LargeZone -benchtime 20x -cpu 1
go test ./internal/dns -run '^$' -bench 'Patch|NewZone' -benchtime 20x -cpu 1
```

Compare `cpu-ms/op`, which what else the machine does changes much less than the time of the clock.
