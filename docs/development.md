# Development checks

Every change is verified locally before it reaches `main`. There is no CI service: one command runs every check, and
a Git hook runs it on every commit of a push before it is sent.

## Requirements

macOS or Linux, with:

- Go, at the version in `go.mod` (an older Go downloads it on its own through `GOTOOLCHAIN=auto`)
- Node.js and npm, at the version in `web/.nvmrc`
- Docker, running, with BuildKit (`docker buildx`): `make check` runs the Go tests on Linux in a container and builds
  the test stage of the image, and `make check-full` builds the image, starts the development group, runs other DNS
  servers and kills processes that write. Without Docker the check fails; it is never skipped. On Linux, your user must
  reach the Docker engine (the `docker` group, or root)
- Google Chrome, for `make check-full` (or `CHROME_PATH` pointing to Chrome or Chromium)
- Git and network access: Go modules, npm packages, the Linux test image (first use only) and the vulnerability
  databases are downloaded; the `image-test` step also downloads, when the build cache of Docker is cold, the base
  images of the `Dockerfile`, and runs `go mod download` and `npm ci` inside the build; the `compare` and
  `validate` steps of `make check-full` download then the packages of the other DNS servers and of the validators (about
  60 MB for `compare`, from `snapshot.debian.org`)

## Commands

| Command | What it does |
|---|---|
| `make tools` | Installs the pinned tools into `.tools/` and the `web/` dependencies, inside the repository (each Git worktree has its own `.tools/`) |
| `make hooks` | Enables `.githooks/` for the repository and all its worktrees: `pre-push` runs `make check` on every commit that the remote does not have and blocks the push if one fails. Once per clone, and again after moving the repository to another folder ([below](#the-pre-push-hook)) |
| `make check` | Runs every check below; required before sending a change to `main` |
| `make check-full` | `make check` plus the long tests; run at the end of each phase and before each release |
| `make check-selftest` | Proves that each check fails on the defect it must catch, and that the hook blocks the push |
| `make dev-up` | Builds the image and starts the development group of `deploy/dev` (three servers), waiting until they are healthy |
| `make dev-down` | Stops the development group and removes its containers and network; `make dev-down DATA=1` also removes its data volumes |
| `make dist VERSION=0.x.y` | Writes the release binaries for Linux amd64 and arm64 and `SHA256SUMS` to `dist/`, from a commit of `origin/main` |
| `make image VERSION=0.x.y` | Builds the release image for Linux amd64 and arm64, from a commit of `origin/main`, and loads it into the local image store, without publishing it |
| `make contract-write` | Checks `openapi.yaml`, the contract of the [API](api.md#changing-the-contract), and writes `internal/api/openapi.json`, which the server embeds |
| `make licenses-write` | Checks every Go, embedded, and npm license that enters the Linux amd64 and arm64 binaries, and writes `cmd/udns-server/licenses/linux_amd64.txt` and `cmd/udns-server/licenses/linux_arm64.txt` ([scripts/licenses/README.md](../scripts/licenses/README.md)) |
| `make fmt-fix` | Formats the Go files with gofmt |
| `make clean` | Removes `bin/` and `.cache/check/`, not [the caches](#the-caches-of-the-verification) |

`make check` installs missing tools by itself, so `make tools` is optional. The tools are always those of `.tools/` in
the working tree: `TOOLS_DIR` is refused (see below). `make check-selftest` works on a scratch copy, in a folder under
`TMPDIR`, and never changes the repository; all its cases take well over an hour, and much more on a loaded
machine. A case that fails prints the steps and the tests that failed (`FAIL
[step]`, `--- FAIL`, `panic`) and the last lines of the output, and keeps the whole output in a file that it names, in
a folder `udns-selftest-logs.<random>` under `TMPDIR` (or `/tmp`), which it never removes. The selftest passes only
when it reaches its end: if it stops before (a syntax error, also from a change to the script while it runs), it fails
with `stopped before the last case`. To run some of them: `sh test/check/selftest.sh --list` lists the cases, with
what each proves, and `sh test/check/selftest.sh fmt hook-pass` runs only those, in the order of the list (the case
`baseline`, a whole `make check` on the unchanged copy, runs only when named). The cases for the `containers` step
also run alone, in about a minute: `sh test/check/selftest-containers.sh`; and so do the ones for `compare`,
`validate`, `crash` and `fuzz`, in more than an hour: `sh test/check/selftest-compare.sh`, or with a word of their names
to run only some.
The cases `release-*` build the web interface, as `make dist` and `make image` do, and need a `TMPDIR` where no other user
writes ([below](#artifacts-of-a-version)): on Linux, set it to a folder of yours, since `/tmp` does not serve.

## What `make check` runs

The steps run in this order and stop at the first failure, with a line `FAIL [step] reason`. The line
`check: all steps passed` is printed only when every step passed: `scripts/check-steps.sh` runs the steps as goals of
a new `make`, while the first one reads the `Makefile`, without the options and variables of the first one and with
only some variables of the environment ([below](#what-may-change-the-steps)).

All the output of the steps goes to the standard error, and nothing to the standard output: the steps run while `make`
reads the `Makefile`, which takes their standard output for itself. To keep it in a file: `make check 2>check.log`, or
`make check 2>&1 | tee check.log` (the exit code is then the one of `tee`, so look for the line
`check: all steps passed`).

| Step | Checks |
|---|---|
| `fmt` | gofmt on every Go file that Git would version |
| `tidy` | `go mod tidy -diff`: `go.mod` and `go.sum` must already be tidy |
| `orphans` | every Go file that Git would version is built by one of the Linux platforms that the other steps build: amd64 and arm64, with their tests, with and without the race tag. A file that none of them builds, such as one behind `//go:build integration` or `!linux`, or named `*_freebsd.go` or `*_darwin.go`, would never be compiled, linted or tested on a Linux machine; the step lists it. See below |
| `ignored` | no file that Git ignores is in `cmd/`, `internal/`, `web/src/` or `test/`, other than `.DS_Store`: `git add -A` would leave it out without a word. See below |
| `contract` | `openapi.yaml`, the contract of the API: syntax, references, codes of errors, examples against their schemas and the rules that every route follows; and `internal/api/openapi.json`, which the server embeds, has the same content. See [API](api.md#changing-the-contract) |
| `web-format` | `npm run format:check` (Prettier) |
| `web-lint` | `npm run lint` (ESLint) |
| `web-types` | `npm run typecheck` (tsc) |
| `web-build` | `npm run build`, output in `web/dist/`, embedded by the Go package `web` |
| `web-budget` | `TestFirstLoadBudget` must run and pass: at most 500 KB compressed on the first access (specs/011, RNF-01). A skipped test fails the step |
| `licenses` | third-party licenses and notices of every Go package, embedded file, and npm module that enters the `linux/amd64` and `linux/arm64` binaries: every component must use an accepted Apache-2.0-compatible license and match `cmd/udns-server/licenses/linux_amd64.txt` and `cmd/udns-server/licenses/linux_arm64.txt`. See [scripts/licenses/README.md](../scripts/licenses/README.md) |
| `compile` | `go build ./...` and `go vet ./...` for Linux amd64 and arm64: every package compiles, including those that no `main` imports, and so do the tests |
| `lint` | golangci-lint, configured in `.golangci.yml`, three times: for this machine, for Linux amd64 and for Linux arm64. A file built only on Linux (`*_linux.go`, `//go:build linux`) is linted too. Runs with `--allow-parallel-runners`, so another worktree linting at the same time does not fail the step |
| `test` | `go test -race -shuffle=on -count=1` on every package, with a coverage profile, on this machine and, at the same time, on Linux in a container. Fails as `[test]` (this machine) or `[test-linux]`, also when a test skips without an entry for that run in `scripts/test-skips.txt` and when a package with test files runs no test. A test that never ends is stopped after 30 minutes (`test_timeout` in `scripts/check-tests.sh`), and the output has its name and where it waits: the limit of Go, 10 minutes for each package, was too close on a machine that runs several checks. A package that takes longer than 5 minutes (`test_slow`) is named in a warning, and nothing fails: if it takes as long with nothing else running, its tests grew. See below |
| `coverage` | minimum coverage per package, measured on Linux: 90% or 70%, see below |
| `image-test` | `docker build --target test`: `go vet` and the Go tests run inside the image build, with only the files of the build context (`.dockerignore`). A test that reads a file the context leaves out passes in `test` and fails here, as it would fail `make image` and `make dev-up`. It fails too when the files that the tests saw are not the ones of this working tree. No image is created; see [below](#the-test-stage-of-the-image) |
| `web-test` | `npm run test:coverage`, then at least 70% of statements in `web/coverage/coverage-summary.json` |
| `vuln` | govulncheck: known vulnerabilities in code paths that the project calls |
| `web-audit` | `npm audit`: a vulnerability of any severity fails |
| `secrets` | gitleaks on the files that Git would version and on the Git history of `HEAD` |
| `build` | binaries for Linux amd64 and arm64 in `bin/linux-amd64/` and `bin/linux-arm64/` |

The `web-*` steps run only when `web/package.json` exists. The npm dependencies are installed with
`npm ci --ignore-scripts`: no install script of a dependency runs.

`make check-full` runs the steps of `make check`, prints `check: all steps passed`, then runs:

| Step | Checks |
|---|---|
| `vuln-full` | `govulncheck -scan package`: a known vulnerability in any imported package fails, even when the code does not reach it (D-0053) |
| `store-norace` | the tests of `internal/store` without `-race`, on this machine: without it, the ones with random or exhaustive orders try many more of them. With the report of the step `test`: a test that skips without an entry fails the step, and a slow package is named |
| `web-browser` | `npm run test:browser` in `web/`: the built interface in Google Chrome (content security policy, accessibility, layout, keyboard) |
| `containers` | Builds the image and starts the three servers of `deploy/dev`, then proves the limits of specs/003 and the exit criterion of phase F0 by running them; see below |
| `compare` | Asks our server and BIND, Knot and NSD the same questions, about the same zones: a difference that the list does not explain fails, and so does one of the list that is no longer there ([below](#comparison-with-other-dns-servers)) |
| `validate` | Gives our signed zones, over the network, to validators of three other projects: each has to approve them, and to refuse the same zones with one defect ([below](#validators-of-dnssec)) |
| `crash` | Kills a process that writes batches, hundreds of times, at random moments: each batch has to be whole or absent after the restart ([below](#interrupted-writes)) |
| `roles` | Runs the real server in a 1 CPU / 256 MB container behind a real reverse proxy and checks published-port HTTP refusal, `%2F` URLs behind proxy, every route of `openapi.yaml` across all roles and credentials, `X-UDNS-Account`, and 100 simultaneous logins ([below](#end-to-end-role-matrix-and-load)) |
| `load` | Runs the real server in 1 CPU / 1 GB and 1 CPU / 256 MB containers with 500 signed zones (50,000 records) and 1 signed zone (49,000 sets) at 10,000+ qps with concurrent API reads, edits and logins, calibrated against an in-run machine reference ([Performance](performance.md)) |
| `sync` | Runs 5 real servers behind a TCP latency/partition proxy (100 ms simulated latency, 99% <= 1 s propagation), chaos with partitions, `SIGKILL` and full snapshot recovery, slow-peer isolation, zero-downtime `SIGHUP` secret rotation on 3 servers, minor version compatibility and D-0012 channel security proofs ([below](#synchronization-chaos-and-acme-dns-01)) |
| `acme` | Runs a 2-node synchronized group and Pebble ACME CA querying `ns2` while two independent clients (Certbot via HTTP API `acme_only` token and `lego` via RFC 2136 DNS UPDATE + `acme_only` TSIG) issue verified certificates via `ns1`, plus negative scope/replay/clock/MAC tests ([below](#synchronization-chaos-and-acme-dns-01)) |
| `backup` | Runs VersityGW (S3), Pebble ACME CA and `udns-server` containers to verify local+S3 encrypted backups, tamper/wrong-key zero-write rejection, full `--new-group` restoration without old `master.key` (same DS records + empty 2nd node sync), `--zone` restoration, and self-ACME HTTPS via HTTP-01 and TLS-ALPN-01 ([below](#backup-mcp-and-retention-e2e)) |
| `mcp` | Runs an independent Streamable HTTP JSON-RPC 2.0 MCP client against `udns-server` across all 3 `mcp.key_management` modes (`disabled`, `lifecycle`, `full`) verifying auth/transport refusals, all 51 tools (24 core/view/record-group tools + 2 F22 navigation tools + 20 F20 private-key tools + 5 F21 `$GENERATE` tools) with `origin="mcp"`, prompt-injection TXT isolation, and the full role + capability matrix ([below](#backup-mcp-and-retention-e2e)) |
| `retention` | Verifies every `specs/004` retention period (including 30d S3 rotation on VersityGW), timed `query-log`/`debug` auto-expiry across real process restart, stuck log destinations (FIFO + non-reading TCP syslog) with zero security-log loss under DNS flood, and zero secret leaks in debug mode ([below](#backup-mcp-and-retention-e2e)) |
| `mvp` | Proves the Phase F5 MVP exit criteria end-to-end: 5 synchronized 1 CPU / 256 MB servers with 500 DNSSEC-signed zones (50,000 records) at 10,000+ qps/server (`DO=1`, >= 99% <= 5 ms), concurrent API reads/writes + <= 1 s 4-peer propagation in 99% and crash/recovery convergence; 3-node rolling upgrade with 0 lost DNS queries; and defensive HTTP security / page-vs-API separation ([below](#mvp-scale-rolling-upgrade-and-http-security)) |
| `views` | Proves Phase F6 (Views & GeoIP) end-to-end: `0.1.0` SQLite upgrade without data loss, 5 named views/zone (CIDR, MMDB country, mixed, priority/name ties) across `NSEC3` and `NSEC` independently validated by BIND `delv` and NLnet Labs `unbound` with the same default-zone DS anchor, live atomic MMDB reload + corrupt MMDB resilience + no-GeoIP warnings, 3-node sync with independent MMDBs, and `RNF-01` load (>= 10,000 qps `DO=1`, >= 99% <= 5 ms in 1 CPU / 256 MB) ([below](#views-geoip-dot-and-doh-e2e)) |
| `dot-doh` | Proves Phase F7 (DoT & DoH) end-to-end: two independent clients (BIND `dig` and Knot `kdig`) over UDP, TCP, DoT, DoH `POST` and DoH `GET` (identical signed answers + `REFUSED`), TLS 1.1 rejection, plain-HTTP `403`, DoH behind trusted TLS proxy with CIDR and MMDB views via `X-Forwarded-For`, live cert rotation without dropping persistent DoT/HTTPS connections, rate/connection limits, `query.log`, and `/metrics` ([below](#views-geoip-dot-and-doh-e2e)) |
| `groups` | Proves Phase F18 (Reusable Record Groups) end-to-end: `std-site-01` attached to 200 zones (20 DNSSEC-signed across `NSEC3` and `NSEC`) in a 3-node P2P cluster (1 CPU / 256 MB each), single-batch `www A` propagation with SOA serial advancement and independent BIND `delv` + NLnet Labs `unbound` validation, precedence (`zone > g1 > g2 > template`), `merge: true` deduplication, `override_groups: true`, reordering `[g1, g2] -> [g2, g1]`, non-blocking cross-zone `CNAME` conflict without cross-tenant leaks (`D-0067`), and zero-downtime `detach` with `materialize: true` ([below](#record-groups-e2e)) |
| `multitenancy` | Proves Phase F19 (Multi-tenancy & Granular Permissions) end-to-end: full HTTP API + MCP multi-tenant matrix (explicit single-view isolation, anti-hijack, `KindGroupPermission`, tenants/quotas/`tenant_admin`, extended token scopes) and real `v0.15.0 <-> v0.16.0` fail-closed P2P rolling upgrade with `v3` convergence ([below](#multi-tenancy-and-rolling-upgrade-e2e)) |
| `keys` | Proves Phase F20 (Private Key Management) end-to-end: BIND `dnssec-keygen` v1.3 import across all 5 algorithms (13, 14, 15 via MCP, 16, 8) + encrypted PKCS#8 + P2P sync + `delv`/`unbound` validation, controlled export with `reauthenticate`, strict `D-0053` & multi-tenant isolation, TSIG `bind_conf`/Base64/`If-Match`/`rotate` + live RFC 2136, TLS upload/CSR zero-drop hot-reload across HTTPS/DoH/DoT/DoQ + Pebble ACME `renew`/`keyChange`, atomic `rotate-master-key` across container restart, and mandatory zero-leak log scan ([below](#private-key-management-e2e)) |
| `generate` | Proves Phase F21 (Dynamic `$GENERATE` & On-the-Fly RFC 4470 DNSSEC) end-to-end: real BIND 9.20 `named-checkzone -D` parity (`d`/`o`/`x`/`X`/`n`/`N`/offset/width/step/`$$`), bidirectional `linked_pair` with `suppress_paired_override` & `sync_ptr`, O(1) IPv6 `/64` <= 256 MB RAM & >= 10,000 QPS (>= 99% <= 5 ms), independent NLnet Labs `unbound` (`AD=1`) + BIND `delv +vtrace` validation on `ns1`/`ns2` (positives, overrides, NXDOMAIN, NODATA, ENT, wildcards, `Auto-PTR`, CSK & algorithm rollovers), *water torture* rate limiting vs pre-signed/LRU answers, BIND import/export + `expand_in_xfr` AXFR (incl. `dnssec-verify`), real `v0.17.0 (v3) <-> v0.18.0 (v4)` P2P rolling upgrade, and zero-leak log scan ([below](#dynamic-generate-and-rfc-4470-dnssec-e2e)) |
| `navigation` | Proves Phase F22 (Advanced Navigation: All-mode listing, configurable pagination, lazy Domain Tree `/tree*`, global RE2 search `/search/records` <= 150 ms p99) end-to-end in `1 CPU / 256 MB` containers: 505 primary zones / 50,000+ records in 1 `All` + `fields=compact` call, `25`/`50`/`100`/`250`/`500`/`1000`/`all` + `UDNS_API_MAX_ALL_ITEMS=50` truncation + cursor compatibility, lazy `/tree*` with hosted subzone nesting and >50-sibling cursor pagination, global RE2/wildcard/FQDN/value/group/`$GENERATE` search with zero-dup overrides and linear ReDoS <= 150 ms p99, multi-tenant `views_mode="explicit"`/`record_rules`/`D-0067`/`acme_only` 403/zero-oracle isolation, and zero-leak log scan ([below](#advanced-navigation-tree-pagination-and-global-search-e2e)) |
| `fuzz` | Runs every fuzz target of the repository, for 15 minutes in all, looking for an input that breaks one ([below](#long-fuzzing)) |

and prints `check-full: all steps passed`.

### What may change the steps

Nothing from outside may make `make check` or `make check-full` say they passed without running their steps on the
files of the repository: no variable of the shell, of the command line of `make`, of `MAKEFLAGS` or of Git, and no
option of `make` (D-0053). Two parts of the `Makefile` see to it.

First, `make check` and `make check-full` run their steps while `make` reads the `Makefile`, before any target. A line
of the guard at the top of the `Makefile`, written as fixed text, starts `scripts/check-steps.sh` through
`scripts/check-env.sh`: the steps run in a new `make`, with fixed arguments and only the environment variables listed
below, and the `Makefile` reads one answer from that script. Without the answer (a step failed, or the steps could not
run), `make` stops there with an error and an exit code other than 0. So an option or a variable that keeps `make`
from running recipes (`-n`, `-t`, `-q`, `-o`, `-i`, `SHELL=/usr/bin/true`) cannot turn a failing step into success:
the steps already ran, and failed, before any recipe. The lines `check: all steps passed` and
`check-full: all steps passed` come from `scripts/check-steps.sh`, after every step of the group passed.

Second, before anything runs, `make` refuses, naming what it refused:

- for every target, `help` included, any variable set on the command line, in `MAKEFLAGS` (`VAR=value`) or by `--eval`
  (`make check CHECK_STEPS=`, `make check SHELL=/usr/bin/true`, `make check ROOT=...`, `make check GO=...`), including
  the variables of the guard itself. Only `VERSION`, `RELEASE_REHEARSAL`, `IMAGE`, `IMAGE_PLATFORMS` and `DATA` are
  taken, and only when every goal is one of `help`, `dist`, `image`, `dev-up` and `dev-down`;
- for every target, `help` included, the options `-e` (`--environment-overrides`) and `--eval` (`-E`, GNU make 4;
  make 3.81, the one of macOS, does not know it), also when they come from `MAKEFLAGS` or `GNUMAKEFLAGS` in the
  environment, and `MAKECMDGOALS` set in the environment;
- for every target but `help`, the options `-i` (`--ignore-errors`), `-n` (`--dry-run`), `-t` (`--touch`), `-q`
  (`--question`) and `-o` (`--old-file`, `--assume-old`, which marks a target as done: `make -o fmt fmt` would run
  nothing), also when they come from `MAKEFLAGS` or `GNUMAKEFLAGS` in the environment. So `make -n check` prints the
  refusal, not a simulation. `-o` is found in the whole command line of `make`, which `scripts/check-make-args.sh`
  reads (`/proc` on Linux, `ps` on macOS) without splitting it into arguments: any word that starts with `-o`, or with
  a group of letters ending in `o` such as `-ko`, and any `--old-file`, `--assume-old` or prefix of them counts, even
  inside a value (`make -I " -o" fmt` is refused too; write the value another way). The `MAKEFLAGS`, `GNUMAKEFLAGS`
  and `MFLAGS` that `make` started with come from `/proc` on Linux and from `ps -E` on macOS (proved with the make of
  macOS, GNU make 3.81). `make check` and `make check-full` do not depend on this: their steps run before any target,
  which `-o` could skip;
- for every target but `help`, `MAKE` and `TOOLS_DIR` set in the environment, and a non-empty `MAKEFILES`.

The guard decides with what `make` itself provides: built-in functions, the origin of each variable (which no
assignment can fake) and fixed text. Each variable it then uses is set with `override` right before use, and the
variables that could have been set before it, by the command line, `--eval` or `-e`, were refused already. The other
variables of the `Makefile` are set with `:=` or `=`, which the environment does not replace without `-e`. `IMAGE`
and `IMAGE_PLATFORMS` (set with `?=`) and `VERSION`, `RELEASE_REHEARSAL` and `DATA` (not set) also take a value from
the environment, and only `make dist`, `make image` and `make dev-down` read them. `-k`, `-s`, `-j`, `-w`, `-B`, `-r`,
`-R`, `-d`, `-I`, `-W` and, with GNU make 4, `-O` (`--output-sync`) are accepted and change nothing: the steps run in
the new `make` without them, and still stop at the first failure.

`scripts/check-env.sh` keeps only these environment variables, each because it says where things are or how to reach
the network and cannot make a step pass without running it:

| Variables | Why they are kept |
|---|---|
| `PATH`, `HOME`, `TMPDIR`, `USER`, `LOGNAME`, `TERM` | the programs, the home folder (Docker context, caches), temporary files, the user, the output |
| `DOCKER_HOST`, `DOCKER_CONTEXT`, `DOCKER_CERT_PATH`, `DOCKER_TLS_VERIFY` | which Docker engine runs the Linux tests and the image build, and how to reach it |
| `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` (also in lower case), `GOPROXY` | how to reach the network: TLS is still verified with the system roots, and `go.sum` and the checksum database still verify every module |
| `CHROME_PATH` | the browser of `web-browser` (`make check-full`) |

`GOENV=off` is added, so the `go env -w` file is not read either, and `GOWORK=off`, so a `go.work` file in a folder
above is not either: one at the root of the repository, which Git ignores, would otherwise reach the clean copy of the
hook. Every other variable is dropped: `GOFLAGS` (with
`-skip=` or `-exec=`, the tests of this machine would not run and `go test` would still say `ok`), `GOROOT`,
`GOTOOLCHAIN`, `GOPATH`, `GOCACHE`, `CGO_ENABLED`, `NODE_OPTIONS`, `npm_config_*` (`script-shell` would run every npm
script with another program), `GIT_DIR` and the rest of `GIT_*` (which would point the steps at another repository),
`DOCKER_CONFIG`, `BUILDX_*`, `COMPOSE_*`, `SSL_CERT_*`, `NODE_EXTRA_CA_CERTS`, `UDNS_*`, `MAKEFLAGS` and the rest of
`make`, and `SHELLOPTS` and `BASH_FUNC_*` (options and functions that bash, the `/bin/sh` of macOS, reads from the
environment). The Go modules are those of the default folder in `HOME`, and the build cache is one that only the verification
uses ([below](#the-caches-of-the-verification)). The script itself starts with the environment of whoever
runs `make`, so it uses only what no variable can replace there: `set`, `exec`, parameter expansion and
`/usr/bin/env` by its full path.

### The caches of the verification

What the steps build is kept for the next run, in caches that only the verification uses, with a limit. Nothing of it
goes to the caches of `HOME` or to `TMPDIR`.

| Cache | Where | Limit |
|---|---|---|
| Go build cache and golangci-lint | `.cache/check-cache/` of the main working tree, ignored by Git | 4096 MiB (`limit` in `scripts/check-cache.sh`), plus about 40 MiB in `tool/`, for building the program that keeps the limit |
| Go build cache of the Linux tests | the Docker volume `udns-server-check-cache-<uid>` | 4096 MiB (`volume_limit` in `scripts/check-tests.sh`) |
| Inputs that the long fuzzing found | `.cache/check-cache/fuzz/` of the main working tree | for each target, 2000 files and 4 MiB (`keep_files` and `keep_bytes` in `scripts/check-fuzz.sh`); the ones of a target that is gone are removed after 90 days, and anything else in the folder at the next run |
| Compiled form of npm and of the web tools (Node.js) | none: the `Makefile` sets `NODE_DISABLE_COMPILE_CACHE=1` | none is kept |

`scripts/check-cache.sh` runs the steps of `make check`, and each step that runs alone (`make lint`), with this cache.
All the working trees share it, and so do the clean copies of the pre-push hook, which get a link to it, and runs at
the same time:

- Every build runs with `-trimpath` (in `GOFLAGS`). Without it, the key of each package of the project holds the path
  of its folder, and the hook, which checks each commit in a folder with a new name, wrote all of them again for each
  commit: 119 MB for the code of phase F0, and 14 MB of Node.js. With it, the same files in another folder use the same
  entries.
- The go command deletes only what nothing used for five days. So `test/check/gocache`, which starts the steps,
  measures the cache first. Above the limit, it starts another folder (`go-2`, `go-3`...) with the entries used last, up
  to half of the limit, as hard links, and removes the old one when no run uses it: each run holds a lock on its folder
  until it ends, also when it is killed. While checks run, the cache can be above the limit by what they write, and by
  the old folder until the last of them leaves it; the next run after them brings it back.
- A `go-<n>` that is not a folder, and anything in it that is neither a folder nor a regular file, such as a symbolic
  link, stops the check with its name: what is behind a link would have no limit. So does a name that only differs in
  case, such as `Go-2`, on a disk where it is the same as `go-2`. `.cache/check-cache` itself may be a link. The same
  holds for `fuzz/`, which needs no lock: nothing there is used in place, since each run works on a copy, and an input
  that is missing or incomplete is only an input less.
- A cache never replaces a test: the tests run with `-count=1` and `-shuffle=on`, so `go test` runs all of them every
  time. What is reused is the compilation of the same source, and the result of `go vet` and golangci-lint for a package
  whose files and dependencies did not change. Neither keeps a failure as a success.

Since paths are trimmed, `runtime.Caller` gives `github.com/patrickbrandao/udns-server/internal/x/x_test.go`, not a path
on the disk: a test that needs a file names it relative to the folder of its package, where `go test` runs it.

To start over, when no check runs: `rm -rf .cache/check-cache` in the main working tree, and
`docker volume rm udns-server-check-cache-<uid>`. The next run builds everything again. `make tools` keeps using the
caches of `HOME`: the tools have the same key in every working tree.

**The build cache of Docker is bounded for this project.** Docker shares one build cache across all projects on the
machine, so `Dockerfile` tags its cache mounts with `id=udns-server-npm` and `id=udns-server-gocache`. At the end of
each `make check` and `make check-full` group, `scripts/check-docker-cache.sh` runs `test/check/dockercache`, which
inspects `docker buildx du --verbose`, sums only reclaimable records whose description carries an unmistakable
`udns-server` marker (regardless of whether Docker classifies them as `exec.cachemount` or `regular`), and prunes the
oldest ones by explicit `id=<ID>` filter only when their combined size exceeds 1.5 GiB (1536 MiB). Records belonging to
other projects are never touched. Two steps also avoid adding to it:

- `crash` makes its image with `docker import`, without a build, since each run compiles another program.
- `image-test` always gives the build context under the same folder name, a link in a folder of each run. Docker keeps a
  copy of the context for each name, and the clean copies of the hook have a new one each time. Only when that copy has a
  file of another tree does it use a second name ([below](#the-test-stage-of-the-image)).

To run the go command by hand with this cache, instead of filling the one of `HOME`, put the script before it:

```sh
sh scripts/check-cache.sh go test ./internal/dns/
```

**An old folder that stays.** Every process that a check started holds the lock, also one that was left behind when the
check was killed, such as a test that never ends. While it lives, its `go-<n>` is not removed, and takes up to the limit
again. To see who holds it, with the number of the old folder, in the main working tree:

```sh
lsof .cache/check-cache/go-1
```

Each line is a process, with its number under `PID`. Look at what it is (`ps -o pid,ppid,lstart,command -p <pid>`): one
of a check that still runs needs the folder; one that was left behind can be ended with `kill <pid>`, and the next run
removes the folder. For the Docker volume, the containers that use it are in
`docker ps --filter volume=udns-server-check-cache-<uid>`; the one left behind goes away with `docker rm -f <name>`.

**What earlier versions left.** Until these caches existed, the checks wrote to places that nothing of the verification
cleans now. All of it can be made again, but other projects use the first three too, and their next build is slower:

| What | How to remove it |
|---|---|
| Go build cache of `HOME` (`~/Library/Caches/go-build` on macOS, `~/.cache/go-build` on Linux) | `go clean -cache` |
| golangci-lint (`~/Library/Caches/golangci-lint`, or `~/.cache/golangci-lint`) | `rm -rf` of that folder |
| Node.js (`node-compile-cache` in `TMPDIR`, or in `/tmp`) | `rm -rf "${TMPDIR:-/tmp}/node-compile-cache"` |
| The old Docker volume, only of this project | `docker volume rm udns-server-check-gocache-$(id -u)` |

#### What the check does not cover

These are equivalent to not running the verification, and are outside what it covers (D-0053, local verification
boundary; D-0033 keeps verification 100% local by decision of the maintainer):

- `git push --no-verify`, and `core.hooksPath` naming another folder, also when set through `GIT_CONFIG_*`, `git -c`
  or the `config.worktree` of one worktree, which replaces the setting in that worktree only (`make hooks` notices it
  only in the worktree where it runs);
- `git send-pack`, which runs no hook;
- `make -f other.mk check`, and a `GNUmakefile` that is not versioned (`make` reads it instead of the `Makefile`);
- a fake program in `PATH`;
- configuration files in `HOME`: `~/.npmrc`, `~/.gitconfig`, `~/.docker`;
- a deliberate change to the files that the verification uses and that do not come from the commit: the installed
  `.githooks/pre-push`, which is the one of the main working tree ([below](#the-pre-push-hook)), and `.tools/`;
- a deliberate change to [the caches](#the-caches-of-the-verification): the go command checks only the size of what it
  kept, not the content. Whoever can write to `.cache/check-cache/`, or to the Docker volume
  `udns-server-check-cache-<uid>`, changes what the steps compile, test and lint, for every working tree and for the
  hook, without any file of the repository changing. The same holds for the build cache of Docker, for `image-test`.
  The binaries of `make dist` and of `make image` come from neither ([below](#artifacts-of-a-version));
- `-v` (`--version`) and, with GNU make 4, `-h` (`--help`), on the command line or in `MAKEFLAGS`: `make` handles them
  before it reads any makefile, so the `Makefile` never sees them. It prints its version or its usage and ends with
  exit code 0, without the line `check: all steps passed` (the pre-push hook requires the line, and starts `make`
  without `MAKEFLAGS`);
- text that `--eval` or a `MAKEFILES` file prints: it comes out before the refusal, which then ends `make` with an
  error.

A commit that removes a step from the list is not a change from outside: only
`make check-selftest` notices it.

### Go files built by no checked platform

`scripts/check-go-files.sh` lists, with `go list ./...`, the Go files of every package and of its tests for each
platform that the steps build on every machine: `linux/amd64` and `linux/arm64` without cgo (`compile`, `lint`,
`build`), and Linux on the architecture of this machine with cgo and the race tag (the Linux tests, in a container on
the architecture of the Docker engine). A Go file that Git would version and that is in none of these lists fails the
step, which says whether only this machine builds it, a build constraint excludes it everywhere or `go list ./...` does
not see its folder (`testdata`, names starting with `.` or `_`, a nested module).

A file that only macOS builds (`*_darwin.go`, or the `*_other.go` behind `//go:build !linux` that often goes with a
`*_linux.go`) fails on macOS too, although the local lint and tests build it there: on a Linux machine no step would,
and the product runs only on Linux (D-0027). When code for Linux has to compile on macOS for the local tests, put what
the other systems do in a file without a build constraint, and let the `*_linux.go` file replace it: in
`test/containers/probe`, `ipc.go` says that the checks did not run unless `ipc_linux.go` set them.

The script holds a short list of exceptions: files that no checked platform builds, each with its reason, accepted
only until the task that removes them is done. Today the list is empty. An exception that is no longer needed (the file is built
or gone) also fails the step, so the list only shrinks.

### Files that Git ignores in the source folders

`scripts/check-ignored.sh` lists, by name only (it never reads a file), the files that Git ignores in `cmd/`,
`internal/`, `web/src/` and `test/`. Git ignores the names of secrets, data, logs and the like everywhere, and inside
a `logs/` or `secrets/` folder of the source folders it versions only code files ([Docker](docker.md#building)): a
fixture such as `web/src/pages/logs/fixtures.json`, a test certificate in `testdata/` or a golden file `query.out` is
left out by `git add -A` without a word, and the commit lacks it. The step prints each such file with the line of the
ignore file that matches it (`git check-ignore -v`, which also reads your global ignore file and
`.git/info/exclude`) and fails. Only `.DS_Store`, which the Finder of macOS writes into any folder it shows, passes.
`make check` writes no output into these folders (its output goes to `.cache/check/`, `bin/`, `web/node_modules/`,
`web/dist/` and `web/coverage/`), so a tool folder or an output name fails at any depth: `internal/z/coverage/server.key`,
`internal/w/.cache/id_rsa`, `internal/y/node_modules/x/x.go`, `internal/x/prod.test`, `internal/x/coverage.out` and an
editor copy such as `cmd/x/server.pem~` or `.x.go.swp`. Delete them, or move them out of the repository.

The pre-push hook runs `make check` in a clean copy of the commit, where no ignored file exists, so there the step
always passes: it catches the file in your working tree, where it is, when you run `make check` before committing.

### Skipped tests

A skipped test checks nothing, so the `test` step fails when a test skips without an entry for that run in
`scripts/test-skips.txt`. Both runs use `go test -json`; when they finish, `test/check/testreport` prints each output
as `go test` prints it without `-v` (the result line of each package and the whole output of what failed), then lists
the skipped tests with their messages, marked `known` or `UNKNOWN`. The tests run once: the list comes from the same
run. An entry is a line `<runs> <package> <test> <reason>`:

- `<runs>`: `darwin` or `linux` for the run on this machine (its GOOS), `container` for the Linux container, several
  separated by commas, or `root`, which allows the skip when the tests run as root and never requires it;
- `<package>`: relative to the module, such as `internal/log`;
- `<reason>`: why the test cannot run there.

An entry that names a run where its test did not skip (it ran, or it is gone) also fails the step: the list only
shrinks. The step prints what to add or remove.

A package with test files that passes without running a single test checks nothing either, so it fails the step and
is listed as `NO TESTS <package>`: a `TestMain` that exits without calling `m.Run`, or a package whose test files hold
only benchmarks. `go test` prints `ok` for such a package; `testreport` sees that no test of it started.

With the race detector and atomic coverage, the ordering and concurrency tests in `internal/store` spend most of their
time in SQLite transactions (`store.transact`), which can stretch to several minutes of wall time during `make check`
when local and Linux runs compete for CPU. In one Linux container run of `./internal/store` alone under load, the suite
took 127 seconds of wall time, led by `TestSimultaneousDNSSEC` (35.26 s), `TestRestoreTooLarge` (10.48 s), and
`TestEveryOrder` (8.56 s). The CPU profile recorded 106.84 seconds of samples: `store.transact` accounted for 72.56 s
(67.9% cumulative), preparing SQLite statements (`modernc.org/sqlite/lib._sqlite3Prepare`) for 36.56 s (34.2%),
executing statements (`Xsqlite3_step`) for 27.88 s (26.1%), and Go pointer checks (`runtime.checkptrBase`, implicitly
enabled by `-race` over the pure-Go ccgo SQLite pointer arithmetic) for 34.09 s (31.9% cumulative, 21.21 s flat). These
figures include work in callees and can overlap. To profile a run, use
`go test -race -covermode=atomic -count=1 -cpuprofile=cpu.out -o store.test ./internal/store` and
`go tool pprof -top -cum store.test cpu.out`.

### The test stage of the image

`scripts/check-image.sh` builds the stage `test` of the `Dockerfile` with the builder of the current Docker context. It
creates no image: what the build gives is a list, in a folder of the run, with the SHA-256 of the files that the tests
saw. Nothing prunes the build cache of Docker, where the result stays. The build output is kept in
`.cache/check/image-test.log` when the step ends, and printed when the build fails. When the build context and the
`Dockerfile` are the same as in an earlier build that passed, the stage comes from the cache and the tests do not run
again (about 5 seconds); after a change to the Go code or the tests they run again (about a minute on a loaded
machine). `make image` asks for them every time, and fails when the output has no result of a test.

**The files of this working tree, and not of another one.** Docker keeps a copy of the build context for each name of its
folder, and asks again only for a file whose path, size, date or mode changed. All the working trees share one name, so a
file with another content and everything else equal would stay as it was in the other tree. The step compares the list
of the build with the files here, also when the tests fail:

- when they are the same, the result is the one of this working tree;
- when they are not, it says so and builds once more, with a name that has the sum of these files: that copy never had
  another content, and the same files always have the same name, so it adds one copy of the context (5 MB today) to the
  build cache for each content where this happens;
- when the build stops before it has the list, as with a `go.mod` of the other tree that cannot be read, it also builds
  once more, with a name that has the sum of every file that Git lists here;
- when tests failed, the list comes from a second build, and Docker may have got other files in between. The first build
  prints the sum of its own list, and if it is not the same, or is not there, it also builds once more;
- when they are still not, a file changed during the step, which fails; and so it does, with the cause, when the sums
  cannot be calculated, in the second build or here.

The link to the working tree, the list and the output are in a folder of each run, `.cache/check/image-test.<random>/`,
removed at the end: runs at the same time in one working tree do not touch each other, and the log is the one of the
last to end.

### The containers step

`scripts/check-containers.sh` runs `TestContainers` of `test/containers` with `CHECK_CONTAINERS=1` (`go test ./...`
skips it). The step fails if any item fails for any service:

| Part | Checks |
|---|---|
| Static | The `Dockerfile` has no parser directive (`# escape=`, `# syntax=`, `# check=` or any comment of that shape at the top of the file, where Docker reads them: the first lines, up to the first one that has not that shape; a space outside ASCII after the `#`, such as U+00A0, counts as a space, as it does for Docker), `SHELL`, `ONBUILD`, heredoc, continuation followed by a blank line or a comment, backslash at the end of a line without a space before it, quote or backslash in the paths of `COPY` and `ADD`, tab, control character, or character outside ASCII outside comments; its instructions are exactly those of `wantDockerfile` (`test/containers/dockerfile_want_test.go`), line by line and spaces included (only comments and blank lines between instructions may differ); every base image of the `Dockerfile` is pinned by digest; the stage `test` is exactly `FROM source AS test`, `USER 10001:10001` and the `RUN` of `go vet ./... && go test -count=1 -timeout=30m ./...` written in the test (no `-run`, `-short`, `-skip`, `-list`, package list, `\|\| true`, `;` or `echo`), the stage `source` copies `cmd/`, `internal/` and `web/`, and no instruction sets `GOFLAGS` or `GOENV` or runs `go env -w`; every `COPY` of the last stage to the binary or its folder comes from a stage built on top of the stage `test` with no `COPY` or `ADD` after it, and the binary is the last thing written there; the last stage has one `HEALTHCHECK`, `CMD ["/usr/local/bin/udns-server", "healthcheck"]`, with `--interval=10s --timeout=5s --start-period=10s --start-interval=1s --retries=3`; each line of the speed block of `.dockerignore` (the paragraph after the allowlist: `**/node_modules`, `**/.cache`, `**/.git`, in any order) has its folder line (`**/node_modules/**`) after the last exception with a wildcard, and the allowlist paragraph holds only `*` and exceptions; no secret has a value in `.env`; the `DEV_*` limits of `.env` are the values of specs/003; every secret variable of the Compose files is `${VAR:?message}`, and without each of the three secrets `docker compose config` fails and names it; `docker compose config` gives every service the limits of specs/003 (1 CPU, 256 MB equal to the memory with swap, 256 processes, 4096 and 8192 open files), no health check other than the one of specs/003 and no other timing, a read-only root, user `10001:10001`, `cap_drop: [ALL]`, `no-new-privileges`, `ipc: none`, tmpfs `/run` and `/tmp` with `noexec,nosuid,nodev`, the `local` log driver with 3 files of 10 MB, and ports only on `127.0.0.1`, above 1024 |
| Build context | In a copy of the repository, files that Git ignores (keys, certificates, `.env.local`, databases, `logs/`, `.grill/`, `.netrc`, SSH keys and others, also in upper case and with a suffix such as `.old`) and files that Git versions (`x.md`, `x.yaml`) are planted in `cmd/`, `internal/`, `internal/config/`, `web/`, `web/src/`, `docs/`, `docs/sub/`, `deploy/`, `deploy/dev/` and `deploy/examples/`; files that an exception of `.dockerignore` would let back in (`id_rsa.pub`, `bait.go`, `x.key.go`, also deeper) are planted in `node_modules/`, `.cache/` and `.git/` of `cmd/`, `internal/`, `web/` and `web/src/`, and in `web/dist/` and `web/coverage/`. The whole build context is exported to a folder (`docker buildx build --output type=local` of a Dockerfile that only copies it, no image) and the `source` stage of the `Dockerfile` is listed: no file that Git ignores, and none of those folders, may reach either, and outside `cmd/`, `internal/` and `web/` both must hold exactly `go.mod`, `go.sum`, `deploy/dev/config.yaml`, `deploy/examples/config.yaml` and `docs/logging.md`; both hold every Go test file that Git lists in `cmd/`, `internal/` and `web/` |
| Test stage | The stage `test` is built again without the build cache of that stage (`docker buildx build --target test --no-cache-filter test --output type=cacheonly`, no image): every package of `cmd/`, `internal/` and `web/` that has tests for Linux (`go list`) prints `ok`, with no `[no tests to run]` and no `[no test files]`. The step image-test of `make check` does not see these lines when the stage comes from the cache |
| Image | `Config.User` is `10001:10001` and `Config.Healthcheck` runs `udns-server healthcheck` with the timing above; `docker export` shows no shell, no program other than the binary, the binary `0555` and owned by root, and `/data` owned by the service user; `udns-server config check` with `--env-file .env` accepts the environment |
| Running group | The three servers become `healthy` within 30 seconds of their start; `docker inspect` shows the limits of specs/003 and the options in `HostConfig`, the health check of specs/003 with the timing above in `Config.Healthcheck` and ports only on `127.0.0.1`, above 1024 |
| Process | From a helper container in the PID namespace of each server, `/proc/1/status` has Uid and Gid 10001, no capabilities (`CapEff`, `CapPrm`, `CapBnd`) and `NoNewPrivs` 1, the root is mounted `ro`, and `/proc/1/limits` has a hard limit of 8192 open files and a soft limit of 4096, or of 8191: the Go runtime raises the soft limit of a Go program to the hard limit minus one when it starts, so the hard limit is the one in force |
| Probe | `test/containers/probe`, a static Go program of the tests, runs as the service `udns2`, with its options and in the network of the group (`docker compose run --no-deps --entrypoint /probe udns2 scan udns1 udns3`). It walks the file system and tries to create a file in every folder and to open every file for writing: only `/data`, `/run` and `/tmp` may accept, not `/dev/shm`, `/dev/mqueue` or `/data/config.yaml`; a POSIX message queue cannot be created, nor System V shared memory, message queues or semaphores; a copy of the probe cannot run from `/run` or `/tmp`; `/etc` and the binary are owned by root and not writable; the CA certificates are read and are exactly what `x509.SystemCertPool` loads; `/etc/resolv.conf` and `/etc/hosts` are read; the other servers resolve; the cgroup limits seen by the process (`cpu.max`, `memory.max`, `memory.swap.max`, `pids.max`) and the open files of `/proc/self/limits` (as for the server) are the values of specs/003 |
| Web interface | The page of the image is the interface, and not the one that says that it was not built, at the HTTP port that Docker publishes, over HTTPS and from a proxy of `http.trusted_proxies`, with its files; what is unknown under `/api` is a problem in JSON; the administrator signs in over HTTPS and from that proxy, and is refused over HTTP, also with a forged `X-Forwarded-Proto` |
| Exit criterion of F0 | Each server writes the line `started`, with the configuration file it read, to the standard output and to `/data/logs/service.log`; `docker compose stop` ends each one less than 10 seconds after SIGTERM, with exit code 0 and no SIGKILL. The times are printed |

The values of specs/003 (the limits, the log driver and the health check) are written in the test, not read from
`.env` or the Compose files, which are what it checks: raising a limit in `.env` fails the step. So are the whole
`Dockerfile` (`wantDockerfile`), the stage `test`, the timing of the health check, the names of the speed block of
`.dockerignore` and the files that may reach the build context outside `cmd/`, `internal/` and `web/`
(`contextOutside`): a deliberate change to one of them changes the test in the same commit, and the failure says
which variable of `test/containers/checks_test.go` to change. Whoever changes the `Dockerfile` updates
`wantDockerfile` in the same commit, so the change shows in the review of the delivery (D-0053, Dockerfile
verification boundary). `make check` already runs these static checks on the `Dockerfile` and the
`.dockerignore` of the repository (`TestRepositoryFiles`).

`make check` also compares the patterns of `.dockerignore` with `wantDockerignore`
(`test/containers/dockerignore_want_test.go`), line by line, in the same order and with the same spaces: a pattern that
leaves out Go test files (`**/*_test.go`, `internal/log/*_test.go`) would keep them from the test stage of the image,
which would still pass. To change `.dockerignore`:

1. Change the pattern in `.dockerignore`, and the same line, at the same place, in `wantDockerignore`, in the same
   commit: the failure of `TestRepositoryFiles` names each line that differs. This includes the exception of a test
   file named like a secret, at the end of the file. Comments and blank lines are free, but only a line that starts
   with `#` in the first column is a comment for Docker.
2. A name added to the speed block (`**/dist`, with its folder line `**/dist/**` after the last exception with a
   wildcard) also changes `speedBaitFolders` in `test/containers/checks_test.go`; a file let in from outside `cmd/`,
   `internal/` and `web/` also changes `contextOutside` there.
3. Run `make containers`, which checks what reaches the build context; `make check` does not.

Taking a protection out needs more than these steps, on purpose: the tests also hold what the file must keep leaving
out, and the failure names what is missing.

- `TestBaits` holds the names that the speed block must have: `node_modules`, `.cache` and `.git`. It is a minimum: a
  new name does not change it.
- `TestWantDockerignore` reads `wantDockerignore` as Docker does, and tries examples of each family of files that must
  stay out: local configuration (`.env`), secrets and credentials, private keys, certificates, databases, dumps and
  backups, logs (these in lower and upper case) and `.git` in `cmd/`, `internal/` and `web/`, also as folders with code
  files in them, both directly in those folders and one folder deeper; `.env.local`, `master.key`, `data/`,
  `volumes/`, `backups/`, `.git/` and `tmp/` in the root; and the `.env.local` of `web/` and `deploy/dev/`. A family
  taken out fails it, and so does an exception for one of those paths or too wide (`!tmp`, `!cmd/**/*.key`); the
  exception of a test file in `testdata/`, by its full path, does not. The examples (`protectedSources` and
  `protectedPaths` in `test/containers/checks_test.go`) stand for each family and are not a second copy of the list: a
  new pattern needs none, and removing a less common name of a family (`*.pk8`) shows only in the review of
  `wantDockerignore`. It refuses a pattern that it may not read as Docker does: one with `\`, `{`, `|`, `}` or `^`,
  with `**` next to other text in a name, or with anything but letters, digits, `_`, `.` and ranges such as `a-z`
  between brackets.

No other file with exclusions may be in the root of the repository, versioned or not: Docker reads
`Dockerfile.dockerignore` instead of `.dockerignore`. `TestRepositoryFiles` refuses any name that ends in
`.dockerignore`, and a `.dockerignore` that is a link.

In `make check`, only `TestRepositoryFiles` reads the `.dockerignore` of the repository. The tests of its fixed form
and of the speed block use a text of their own (`sampleDockerignore`), and no test expects a pattern at a given place,
so that a pattern, a name or the exception of a test file added to it never needs more than the steps above.

The step uses its own names, so it never touches a development group that is running, nor another run of the step:
the Compose project `udnscheck<random>`, the image `udns-server-check:<project>`, ports on `127.0.0.1` chosen by
Docker, secrets generated for the run in a temporary folder outside the repository, and the probe binary under
`.cache/containers/`. The images it runs are local: `docker run`, `docker create` and `docker compose up` and `run`
use `--pull never`, so a missing image fails at once instead of being looked up in a registry. When it ends, also
after a failure or Ctrl-C, it removes the containers, network, volumes, images and files it created, and
`.cache/containers/` when no other run uses it, and fails if anything is left. It never prunes the build cache or
anything else of Docker. A run with a warm build cache takes under a minute.

### Comparison with other DNS servers

`make compare` runs `test/compare`, a program for the tests only (D-0032): nothing of `test/` is part of the binary or
of the image of the product, and no DNS library is used anywhere. `scripts/check-compare.sh` builds it, with an image
that has BIND, Knot and NSD, and runs everything in one container without a network. It takes about one minute,
and the first build of the image about one more. At the end it removes the container and the image; the next build
comes from the cache of Docker, which it never prunes.

- **The same zones for all.** `test/compare/zones/` has them, one record in each line: the program makes ours from them
  with `internal/dns`, and gives the same files to the other servers. They have what each row of the table of answers of
  specs/005 needs, plus the zone of RFC 4592. A zone without data yet exists only in ours.
- **Ours is the code of the product:** `server.Listen` and `server.NewResponder`, in the process of the program, over real
  sockets. The limit of equal answers is off, as in the others, and any line in its log fails.
- **What is asked:** every name of the zones and the ones in `questions.txt`, with 20 types, in 5 ways: UDP without
  EDNS, UDP with EDNS of 4096 and of 900 bytes, TCP, and TCP with EDNS and `DO`. Then the messages of `messages.go`,
  which are not ordinary questions (other operations and classes, malformed ones), over UDP and TCP. Ours is also
  asked for type A over IPv6 (`::1`), and the answer has to be the one over IPv4. One zone has no file, `vast.test`,
  whose delegation has more addresses than a message over TCP takes: `zone.go` makes it.
- **What is compared:** whether there is an answer, the response code, each flag, the question, EDNS, and the records of
  each section as a set, with their TTL and data; the order only where it means something (aliases); and the case of the
  letters. An answer is in our favor only if it is equal, or if `accepted.go` has that very question.

A defect of `internal/dns` cannot hide on both sides. The messages are written and read by `wire.go`, which imports
nothing of the project and is tested with bytes written by hand; it expands compressed names only where the RFCs allow
them, so a name compressed where it must not be is a difference. What `internal/dns` reads from the zone files is
compared with what three other programs read from them. And `rules.go` checks our answers against specs/005 alone, for
what the others do in another way: ANY, letters, truncation, the rows of the table, answers with exactly the bytes of
each limit and with one more, and the additional section, where each set has to be whole, the one that the server has,
and of a name that the answer leads to.

**Our server has to answer the first time, once, and soon.** The client asks again when nothing comes, and leaves out a
message that answers nothing that it waits for, which would hide a server that loses messages, closes connections or
answers twice. So `ask.go` counts, for ours:

- each time that it is asked again: none over TCP, and one over UDP in the whole run (`allowedLosses`), which no run
  without a defect has needed. Over TCP, the message shows the answer that came before the connection was closed;
- each message that no query waited for: there may be none;
- the answers that take 2 seconds or more: up to 16 in the whole run, plus as many as the other servers had together
  (`allowedSlow`), since in a busy machine they are slow too. One that takes 20 seconds counts as lost. The summary has
  the longest wait of ours and of the others, and for which question.

A connection without use has to be closed after 10 seconds, and not before: one with nothing sent, one after an answer,
one with a part of a query, and two that send a byte of a query at each second, which gives them no more time, over IPv4
and IPv6, while the questions go on. It may be closed up to 2 seconds late (`closeTolerance` in `connections.go`),
counted in steps of a quarter of a second: when the machine stops for a while, our server stops with it, and that counts
as one step. Three consecutive runs under load reported maximum closure times of 10.002, 10.002 and 10.001
seconds. Then `connections.go` sends many queries in one connection, one after the other and all at once, over IPv4
and IPv6: every answer has to come in it, and the server has to close it after `FORMERR`, and when the client has closed
its side.

#### Accepted differences

`test/compare/accepted.go` has each one, with its reason, the servers, names, types and ways of asking, the fields that
differ, and a test of how they do. It is valid only for that: the same difference at another name fails, and so does
another difference at the same name, and one of the list that no longer happens. In short:

| Difference | Servers | Why ours is right |
|---|---|---|
| Chain of more than 8 CNAME: ours stops at 8, with NOERROR | BIND and NSD go further; Knot stops at 5 | specs/005; the client goes on from the last one (RFC 1034, section 5.2.2, sets no number) |
| Loop of CNAME: NOERROR with the aliases | BIND: SERVFAIL | specs/005, as Knot and NSD |
| Alias to a name in another zone of the same server: only the alias | NSD adds the target or the SOA of its zone; Knot the delegation, or NXDOMAIN when there is none | specs/005: only what is in the zone; the client trusts nothing else (RFC 2181, section 5.4.1) |
| RRSIG and NSEC of a name that is an alias: the name has none | NSD answers with the alias, and follows it | RFC 4035, section 2.5: they are beside the CNAME; as BIND and Knot |
| Name covered by a wildcard that only has names below it: NOERROR without data | BIND: NXDOMAIN | RFC 4592, sections 2.2.2 and 3.3.1 |
| Delegation to a server that is in the zone and outside the delegation: with its addresses | BIND leaves them out | The addresses are there; only those inside are required (RFC 9471, section 2) |
| Delegation whose addresses do not fit: `TC`, without any record | BIND and NSD send a part without `TC` | RFC 9471, section 3.1; without records in specs/005, so as not to amplify |
| Delegation whose addresses do not fit over TCP either: the sets that fit, with `TC` | BIND sends the same without `TC`; NSD a part of a set, without `TC` | specs/005; RFC 9471, section 3.1, and RFC 2181, section 5 |
| DS of a zone that is here and that the zone above does not delegate: the zone itself says that there is none | BIND and Knot: NXDOMAIN; NSD: the SOA of the zone above | It is our choice, for a case that RFC 4035, section 3.1.4.1, does not tell: NXDOMAIN would deny a zone that exists |
| DS of a zone without data yet: SERVFAIL | BIND: REFUSED | specs/005 |
| Which addresses go along with MX, SRV, SVCB and HTTPS | All | Optional data: ours adds what fits (RFC 1035, section 3.3.9; RFC 2782; RFC 9460, section 4.1); BIND has a limit of 13 names; NSD is set to add none |
| ANY: the set with the shortest data, without addresses | BIND has all the sets; Knot and NSD choose another | RFC 8482, section 4.1, and specs/005 |
| Case of the letters of some names | All | It means nothing (RFC 4343, section 4); ours repeats the ones of the question |
| AXFR and IXFR: REFUSED | NOTAUTH, or NOTIMP over UDP | specs/005: there are no transfers |
| NOTIFY and unknown operations: NOTIMP, with the question | BIND and Knot have NOTIFY; BIND and NSD leave the question out | specs/005 |
| UPDATE without TSIG: REFUSED, with the zone section | BIND answers REFUSED too; Knot answers NOTAUTH; NSD answers NOTIMP without the question | specs/013 |
| Unknown operation whose message cannot be read: NOTIMP, with `RD` as in the query | BIND and Knot: FORMERR, or no answer; BIND leaves `RD` out | RFC 8906, section 3.1.4, and RFC 1035, section 4.1.1 |
| Classes other than IN: REFUSED | BIND has CH, and FORMERR for ANY; Knot and NSD answer ANY from IN | specs/005 |
| Types OPT, TKEY, TSIG, MAILB, MAILA and 0 in a question: types that the name does not have | BIND: FORMERR, or NOTIMP for MAILB and MAILA; Knot: NOTIMP for 0 | No RFC asks for an error; as the other two in each case |
| `CD` is not copied | BIND copies it | RFC 4035, section 3.1.6 |
| Response code in a query: ignored | NSD: FORMERR | It has no meaning there (RFC 1035, section 4.1.1) |
| Malformed EDNS: FORMERR with an OPT record | BIND, Knot and NSD leave out the record; Knot takes one with a name | RFC 6891, sections 6.1.2 and 7 |
| UDP size of 1 in EDNS: it counts as 512 | Knot: FORMERR | RFC 6891, section 6.2.3 |
| Name that goes through 127 pointers is read, and through 128 is malformed | BIND refuses both, and Knot takes both | specs/005: no RFC has a number |
| `DO` copied in the answer with BADVERS | NSD does not copy it | RFC 3225, section 3 |
| Records that a query should not have, bytes after the end, nothing after the header, messages over UDP above 1232 bytes: FORMERR | Each takes some of them, or does not answer | specs/005, and [what is read](dns.md#messages-that-are-read) |

To change something:

- **A new difference.** First find out which one is right, in the RFC and in specs/005. If ours is wrong, open a task for
  the role of the code. If it is right, add an entry to `accepted.go` for those questions only, with the reason, and a
  row here when it is of another kind.
- **An accepted difference that is gone:** take its questions out of the list.
- **A zone or a question more:** a line in `zones/` or in `questions.txt`.
- **Other versions of the servers:** the instant and the versions in `test/compare/Dockerfile`, as written there. The
  image is made of packages of Debian, since the official image of BIND 9.20 is only for amd64 and NSD has none. The
  base image is pinned by digest, and the packages come from the archive of Debian at a fixed instant, so the servers
  are the same whenever it is built.

### Validators of DNSSEC

`make validate` runs `udns-server serve` with signed zones, in a container without a network, and programs of other
projects that check DNSSEC. It takes about three to six minutes depending on machine load, most of it for the waits of
the last part, and has to end in 30. The image is the one of `compare` with the validators added.
`test/compare/validate.go` is where it begins.

| Part | What it does |
|---|---|
| Whole zones | Puts each zone together from the answers, by the chain, checks that every signed set and chain record has one signature per zone key and that NSEC/NSEC3 TTLs match `min(SOA TTL, minimum)` (RFC 9077), and gives it to `dnssec-verify` (BIND), `kzonecheck` (Knot) and `ldns-verify-zone` |
| Answers | Asks `delv` (BIND) and `unbound` for data, names that do not exist, types that do not exist, wildcards and delegations, over UDP and TCP |
| Defects | Changes one thing between the server and the validators, such as a signature, a proof, a name of the chain, a date or the DS, and signs the rest again: each has to be refused, for that reason |
| Other servers | BIND, Knot and NSD get the zones that ours signed, and have to send the same signatures and proofs |
| The life of a zone | Five `unbound` ask all the time while two zones get DNSSEC, give up a change of key, make one and end DNSSEC. The server is killed at each step and in the middle of each wait. Dedicated caches behind a fresh `unbound` hold the pre-change keys and SOA before a new DS is published, the old DS before the old key or DNSSEC is removed, and zone data cached up to right before the old key is retired; another resolver is warmed before each DS change (and re-fetches `DNSKEY` while still holding the old DS during deactivation). No answer may be refused |

All but the last are done four times: with NSEC3 and NSEC, with one key and during a change of key. The zones are the
ones of `compare`, plus `test/compare/signed/`.

- **What a validator does not look for** is not asked of it: `dnssec-verify` and `kzonecheck` do not look at the DS, and
  `ldns-verify-zone` not at the types in the chain (`defects.go`). None of the three sees a signature of a wildcard that
  says the wrong number of labels: only the answers show it.
- **What a validator refuses without a defect of ours** is in `refusals` (`online.go`): NS records at a wildcard, which they
  take for a delegation, and the order that `kzonecheck` gives to names with bytes zero. The differences from the other
  servers are in `allowedDifferences` (`peers.go`). One that is no longer there fails.
- **Memory:** `sh scripts/check-cache.sh sh scripts/check-validate.sh .cache/check --memory` proves what
  [dns.md](dns.md#when-the-memory-is-not-enough) says of a reverse zone of 50,000 addresses, in containers of 256, 384 and 640
  MB. It is not part of `make check-full`. Run it after a change to how much memory the signatures take.

### Interrupted writes

`make crash` runs `test/crash`, a program for the tests only: nothing of it is part of the binary or of the image of the
product. `scripts/check-crash.sh` builds it and runs it in one container without a network, with the data folders in a
volume, as in the product. It takes from one to four minutes, downloads nothing, and removes the container, its
volume and the image at the end.

The program starts another process, which opens a data folder and writes batches with `internal/store`, as the product
does. It kills that process with `SIGKILL`, checks what is left, and starts the next one over the same folder, at least
600 times. After 15 interruptions it goes on with a new folder; one in five begins with a full reserve, and half of the
others with a database of schema version 1, which the first start has to copy and migrate.

- **What is written:** edits of this server and batches of four others; sets of records of several zones at once, large
  batches; zones, DNSSEC and TSIG keys, accounts, tokens and permissions created, deleted and created again; servers of
  the group; and restorations, of what the sets of a zone had before a batch or of what the batch wrote, each one after
  its preview, which has to find as many changes as the program does. Names with a `CNAME` are not restored here. The
  process also closes the store and opens it again. The batches of the other servers include:
  - changes that lose to later ones, and batches that arrive after a later one of the same server;
  - the same zone or account created in two servers that did not know of each other, changed in a third one, and deleted
    in a fourth one, in any order: the changes that lost stay in reserve until the deletion comes;
  - deletions and new creations of a zone, and of an account, with changes in reserve, which are void from then on;
  - a CNAME with other sets at the same name, of which only the CNAME or the others are in use, also when what was in
    use goes away with the zone that had it, and the rest comes back;
  - a CNAME at the top of a zone, which is kept and never in use;
  - batches without a private part, and the same ones with it;
  - batches that are there already: old ones, and, after each interruption, the one that was being written.
- **The full reserve:** an item keeps at most 256 changes in reserve, and the ones that do not fit are marked in the
  history, to come back when a deletion makes room. The folders that begin like that go on with more changes of that item
  and with those deletions (`crowd.go`).
- **What is refused:** edits with right changes and a wrong one at the end, which must leave nothing behind. Only the
  ones whose last item belongs to a zone that does not exist are refused after a part of them was written.
- **What counts as confirmed:** the process says where it is through a pipe, and says that a batch is done only after
  `Commit` or `Apply` returned without an error. One that is done without any transaction committed fails the run, and so
  does a process that says nothing for 3 minutes.
- **What is checked after each interruption,** in a copy, so that the next process starts over what the interruption
  left: the store opens, with the same identity; each confirmed batch is in the history; the batch in progress is
  there whole or not at all; the items, their versions, values and private parts are the ones that the batches give,
  worked out by the program itself and not by the product (`test/crash/model.go`, from specs/007 and specs/008); the
  tables have exactly the rows that the same rules give, also what only a later batch would show: the changes in
  reserve, the private parts still to arrive, the last deletion of each zone and account, and the sets of deleted
  zones; the last version seen is the one of the newest batch, so it did not go back; the zones in memory have exactly
  what the database has; and `PRAGMA integrity_check` and `foreign_key_check` find nothing. The running process
  compares its zones in memory with the database too, now and then.
- **What is compared of the history:** of a batch, the server, the number, the version, the author, the source and the
  time; of each change, in order, the operation, the item, the value, whether it has a private part, the creations of
  the zone and the account, the previous value and version, and, in the deletion of a zone, the newest version seen of
  it. The mark of the changes that did not fit the reserve has to be in all the ones that would be in a larger one, and
  in none that is in the reserve or counts. The program does not know the clock of an edit of this server when the version
  does not have it: then the time may be up to 10 minutes from when the edit was asked for.
- **Where the process died:** the moment is drawn, and where it fell is measured afterwards: from the last thing that
  the process said, from the write-ahead log, from the state of the checkpoint and of the index of the log in
  `udns.db-shm`, and, during a start, from the copy of the database and the version of the schema. The summary has how
  many interruptions fell in each point, and how many times each of the paths above was taken, with one line for each
  reason of a refusal.
- **How many of each:** at least 5. In the second half of the run, the interruptions look for the points that have less,
  and the run goes on up to twice as many interruptions until all have them. After that, a path with less than 5 fails
  the run, because the script alone decides it. A point does not, because it depends on how the machine shares its time:
  the summary has a line `NOTE` for it, and for the interruptions that left a part of a transaction in the log. But a
  run without any interruption from the beginning of a write to its confirmation fails, since it proves nothing. Three
  points that last for a moment are not looked for: the recovery of the log, the end of a migration, and the end of the
  close.
- **The seed** is in the first line. `-seed` makes the same batches again, in the same order; the moments of the
  interruptions depend on the machine too. For 2000 interruptions:
  `sh scripts/check-cache.sh sh scripts/check-crash.sh .cache/check -n 2000`. On this machine, without Docker:
  `sh scripts/check-cache.sh go run ./test/crash`, with the same options.

`SIGKILL` ends the process, not the system: what the process had already written stays, whether it was on the disk or
only in the memory of the system. So this is about the death of the process, at the moments that each run reaches, and
says nothing about a power failure, which depends on each `fsync` and on the disk: a store that never called `fsync`
passes too (tried, with `synchronous=OFF`).

### Long fuzzing

`make fuzz` runs `scripts/check-fuzz.sh`, which finds every `Fuzz*` function of the repository, without a list to keep:
the ones that `go test -list` shows must be the ones in the source, so one that this machine does not build fails the
step. In `make check` these functions run only with their seeds and with the inputs in `testdata/fuzz/`.

- **For how long:** 900 seconds in all (`FUZZ_SECONDS := 900` pinned in the `Makefile` — the Makefile guard intentionally
  refuses overriding `FUZZ_SECONDS` via `make` arguments or environment so `make check-full` cannot be shortened), shared
  equally, with two targets at a time. It is what `make check-full`, which a person waits for, can take; what makes up for
  it is that each run starts from what the ones before found. Each target has one worker, and never less than 90 seconds,
  since the go command takes 60 to give up on an input that never ends: from 21 targets on, the step takes longer. For the
  full 1-hour (`3600` s) fuzzing run without a failure required by `specs/005` before a release, invoke `check-fuzz.sh`
  directly (optionally appending specific target names at the end to run only those):

  ```sh
  sh scripts/check-cache.sh sh scripts/check-fuzz.sh .cache/check 3600
  ```
- **What is versioned:** for each target, a few small inputs in `testdata/fuzz/<target>/` of its package, chosen because
  together they reach code that the seeds in the source do not. Every `go test` runs them.
- **What is kept:** what each run found, in `.cache/check-cache/fuzz/`, with a limit
  ([above](#the-caches-of-the-verification)). Removing it loses nothing but time.
- **What fails:** an input that breaks the target, or that never ends. A target without any progress in its last 30
  seconds fails too, since the go command says that it passed when the time is over while an input is running.
- **Memory that is kept:** after the time of each target, all its inputs run again in a single process, at least 1000
  executions and then three times as many, and the heap in use at the end of both is compared, with the profile of
  memory of Go. Then it does the same with 1000 and 3000 inputs that the target never had, each one once: what is kept
  for each name or address, as in a map, does not grow with the same inputs. `test/check/newinputs` makes them from the
  ones that the target has: other letters and digits in the same places, so that a query is still one, about another
  name. The heap may not grow by more than 48 bytes for each execution more (`max_kept` in the script), and the line of
  each target reports both numbers. Across three full runs, the maxima were 10 bytes for repeated inputs and 18 bytes
  for distinct inputs. Memory that has a limit of its own counts too, if it is not reached
  in the first 1000 executions; no target has any now. While the target is fuzzed this cannot be seen, because the go
  command starts its process again at each new input, and what it kept goes away with it. Only what the inputs reach,
  and what Go allocates, is seen.
- **Memory that is taken:** a target whose processes take more than 1024 MiB together (`max_memory`) fails: an input
  takes too much, or it keeps a lot, and specs/005 asks for a limit. Its worker is ended in a way that makes the go
  command save the input that was running, as any other that fails; when it was making another input smaller, it does
  not, and the target goes on until the next time, up to 5 (`max_over`). The line of each target has the most that it
  took: from 60 to 430 MiB on macOS in the time of `make check-full`, and up to 470 in the one of an hour. The larger
  part is of the fuzzing itself, and does not depend on how busy the machine is. It is measured every half a second,
  and more often above a quarter of the limit, with `/proc` on Linux and `footprint` on macOS; without a measure, the
  target fails. A target that takes memory very fast goes over the limit by what it takes between two measures, which
  is more in a busy machine.

### Tests on Linux

The product runs only on Linux, so the Go tests also run there, in a container of the image `GO_LINUX_IMAGE` set in
the `Makefile` (the official `golang` image at the Go version of `go.mod`, pinned by digest, with gcc for the race
detector). The container:

- runs on the native architecture of the Docker engine (`linux/arm64` on Apple silicon, `linux/amd64` on most PCs);
  the other architecture is covered by the `compile` and `lint` steps;
- mounts the repository read-only and the local Go module cache read-only, with `GOPROXY=off` and no network: the
  tests never download anything;
- keeps the Go build cache in the Docker volume `udns-server-check-cache-<uid>`, with a limit
  ([above](#the-caches-of-the-verification)), so later runs are fast;
- runs as an unprivileged user (your uid and gid), so tests of file permissions behave as in production;
- mounts a tmpfs of 1 MiB on `/udns-full` and names it in `UDNS_TEST_FULL_DIR`, for the tests that fill a file system
  (`TestFileDiskFull` of `internal/log`); only the test binary of `internal/log` gets it (`scripts/test-exec.sh` tells
  the package by the folder that `go test` runs it in, not by the name of the binary, which is also `log.test` for
  any other package named `log`); on this machine the variable is not set and the test skips, which
  `scripts/test-skips.txt` allows.

The image is downloaded on first use. If Docker is not running, the step fails with
`FAIL [test-linux] Docker is not running`.

### Coverage

The minimum is 90% in `internal/dns`, `internal/dnssec`, `internal/server`, `internal/store`, `internal/sync` and
`internal/auth`, including their subpackages, and 70% in every other package. It is measured on Linux: every file
that Linux builds counts with its Linux coverage. A file that Linux does not build (such as `*_darwin.go`) fails the
step `orphans` before, on macOS and on Linux. As a second barrier, for an exception in that step, such a file would
count with its coverage on this machine, and the table would say `linux+local` for its package. A package without tests counts as 0% covered, so a package whose files all build only on Linux cannot escape
the minimum. A package without statements, such as one with only constants, is skipped.

## The pre-push hook

`make hooks` (`scripts/install-hooks.sh`) sets `core.hooksPath`, in the configuration of the repository, to the absolute
path of the `.githooks/` of the main working tree (the folder that holds `.git/`), from whichever working tree it runs:

- a relative path would depend on the folder from which Git runs the hook. With `GIT_DIR` or `--git-dir` that is the
  current folder, so a push from a subfolder, or from outside the repository, would find no hook and go through
  without a check and without a word;
- linked worktrees (`git worktree add`) share the configuration, so one `make hooks` covers all of them, those that
  exist and the next ones, and removing any of them changes nothing. All of them run the hook of the main working
  tree, as it is checked out there: update it (`git pull`) to get a new version of the hook. With a commit checked
  out there that has no `.githooks/pre-push`, Git sends from every worktree without a check and without a word; with a
  changed hook there, every worktree runs the changed one. So keep the main working tree on `main`. The scripts and
  the `Makefile` of the check are always those of each pushed commit;
- after moving the repository to another folder, run `make hooks` again: the stored path would name nothing, and Git
  would send without the hook. A copy of the repository (`cp -R`) keeps the path of the original and runs its hook,
  which looks for the commits in the original and blocks those that only the copy has: run `make hooks` in the copy
  too. To see what is stored: `git config core.hooksPath`;
- in a folder with spaces or a quote in its name, only `make hooks`, `make tidy`, `make orphans` and `make ignored` were
  verified. The other targets, `make check` included, were not: keep the repository in a folder without them.

Push by hash, and do not worry about what else happens in the repository during the check:

```sh
git push origin "$(git rev-parse HEAD)":main
```

Over HTTP, the case of GitHub, Git resolves the source of the push again after the hook: with `git push origin
HEAD:main`, a commit made while `make check` ran would be sent without a check. So the hook resolves each source again
before each `make check` and as its last act, and blocks the push when `HEAD`, the branch or the expression no longer
names the checked commit, whatever the remote: push again. Between the end of the hook and the program of Git that
talks to the remote there is still an instant that no hook can cover; a push by hash does not have it, since a hash
always names the same commit.

Every commit that the remote does not have is checked, not only the last one: from the oldest to the newest, parents
first, each once per push, stopping at the first that fails, which the message names. A later commit that repairs a
broken one does not make up for it: put the repair in the broken commit (`git commit --amend`, `git rebase`). A push of
several commits takes one `make check` for each.

Before each push, the hook:

1. starts itself again with only the environment variables of `scripts/check-env.sh` (the list is repeated in the
   hook, and `make check-selftest` compares the two), before any other command. Its first line, `#!/bin/sh -p`,
   makes bash, the `/bin/sh` of macOS, ignore functions exported in the environment and `SHELLOPTS` (`noexec` would
   run nothing and let the push through). So `GIT_DIR`, `GIT_WORK_TREE`, `GIT_CONFIG_*`, `MAKEFLAGS`, `MAKEFILES`,
   `MAKE`, `TOOLS_DIR`, `GOFLAGS`, `NODE_OPTIONS` and any other variable of the shell of the push change nothing;
2. takes the repository from its own location (the folder above `.githooks/`), and runs Git without the system and
   global configuration, without `core.attributesFile` and the attributes of the system and of `HOME`, without hooks
   or fsmonitor, and without replaced objects (`git replace`) or grafts, which could hide a commit;
3. asks the remote for its `main` (`git ls-remote`), when the push has a tag or a branch other than `main`:
   `<remote>/main` of your repository may be old, changed, or of another remote, so it takes no part. If someone else
   sent commits to it, their objects are fetched, and no ref of yours changes. This is the only step that reads your
   Git configuration, for the credentials; besides the variables of step 1, it takes only `SSH_AUTH_SOCK`. With
   credentials that only a variable gives (`GIT_SSH_COMMAND`, `GIT_ASKPASS`), put them in the configuration
   (`core.sshCommand`, `credential.helper`): without an answer, the push is blocked;
4. lists the commits that the remote does not have, as in the table below, and checks out each one in a clean
   temporary copy under `.cache/` (a shared clone, which reuses the objects of the repository), then compares every
   file of the copy with the commit (`git ls-tree`): the same names, the same contents (`git hash-object
   --no-filters`), the same executable bit, and no other file. A difference blocks the push;
5. links `.tools` in the copy to `.tools/` of the working tree from which you push, so the tools never come from the
   environment nor from the commit (a commit that versions `.tools` is blocked), and runs `make check` there: the
   `Makefile` and the scripts of the copy, that is, of the commit, never those of the working tree. A link
   `.cache/check-cache` gives the copy [the cache of the verification](#the-caches-of-the-verification) (a commit that
   versions `.cache` is blocked);
6. blocks the push unless `make check` ends with success and prints `check: all steps passed`.

What the hook shows, with the output of `make check`, has a `?` in the place of some characters, since titles, refs and
file names come from the commits: the control characters (C0, NUL included, but tab and newline; DEL; C1), each byte
that is not part of a character in valid UTF-8, the characters that Unicode calls default ignorable, which are
invisible or change the direction of the text (`Default_Ignorable_Code_Point`, such as U+00AD, U+061C, U+200B, U+202E,
U+3164, U+FE0F and U+FEFF), the line separators U+2028 and U+2029, U+FFF9 to U+FFFB and the whole range U+E0000 to
U+EFFFF. Every other character is shown, also one that looks like a space or like another letter.

So uncommitted changes and untracked files never make a push pass, not even a changed `scripts/check-env.sh` or
`Makefile`: a commit that only compiles with a file you forgot to add is blocked. `git push origin other:main` checks
`other`, not `HEAD`. The hook adds to `make check` the time of a fresh `npm ci` in the copy: measured between 3 and 26
seconds with the npm cache already filled (7 and 48 seconds for the same install in `make tools`), more on a loaded
machine. The build context of the `image-test` step is also sent again from the copy. The copy and the tools
are in the working tree that holds the current folder (a linked worktree uses its own `.cache/` and `.tools/`), or in
the main one when the push comes from outside (`GIT_DIR`).

| Pushed ref | What the hook does |
|---|---|
| `main`, updated | `make check` on each commit that is not in the history of the `main` that the remote reports. Commits that the remote has in another branch are checked again, since a tag on any commit of `main` counts as checked |
| another branch, created or updated | `make check` on each commit that is neither in the history of what the remote reports for that branch nor in the `main` that the remote has now, and always on the commit that the branch points to |
| a ref whose commit in the remote is not here | blocks for `main` (run `git fetch`); for another branch or a tag, which only a forced push gets this far, checks every commit that is not in the `main` of the remote |
| `main`, rewritten (forced push) | blocks: the history of `main` is never rewritten |
| `main`, deleted | blocks |
| another branch, deleted | allows |
| a tag on a commit already in the `main` of the remote | allows without a new check: the commit was checked when it was sent to `main` |
| any other tag | `make check` on each commit that is neither in the `main` of the remote nor in what the remote reports for that tag |
| a tag, deleted | allows |
| anything else (notes, other namespaces) | blocks |
| any ref, from a shallow clone that lacks part of those commits | blocks: run `git fetch --unshallow` |

### The first push of main

A remote without `main` has nothing that counts as checked, so the hook checks every commit of the history. With the
history of this project, that push cannot pass: the first commits are older than `make check`, so the first of them
already fails. `git fetch` does not help, since there is nothing to fetch, and the published history of `main` is never
rewritten to make it pass. The hook has no exception for this. To have the project in another remote, create it there
from the existing one, with the fork or import function of the platform. From then on the remote has `main`, and the hook
checks only the new commits.

Never skip the hook with `git push --no-verify`: a change that fails `make check` must not reach `main`.

## Development group

`make dev-up` builds the image and starts `udns1`, `udns2` and `udns3` of [deploy/dev](../deploy/dev/README.md),
waiting until the three are healthy. Compose reads `.env` and `.env.local` (`COMPOSE_ENV_FILES=.env,.env.local`).
When `.env.local` does not exist, `make dev-up` creates it with test secrets generated on your machine, readable only
by you (mode 0600); it never prints them. The Compose project, image and tag come from `COMPOSE_PROJECT_NAME`,
`DEV_IMAGE` and `DEV_IMAGE_TAG` in `.env`, and the ports from the `DEV*_PORT` variables; a variable set in the shell
takes precedence. `make dev-down` removes the containers and the network and keeps the data;
`make dev-down DATA=1` also removes the data volumes.

## Artifacts of a version

Each phase ends with a version 0.x.y (D-0050). `make dist VERSION=0.20.0` writes to `dist/` (ignored by Git):

- `udns-server_0.20.0_linux_amd64` and `udns-server_0.20.0_linux_arm64`, static (`CGO_ENABLED=0`), built with
  `-trimpath -buildvcs=false`, the Go toolchain of `go.mod` and
  `-ldflags "-s -w -buildid= -X main.version=... -X main.commit=... -X main.date=..."`, the date being the commit date
  in UTC ([command line](cli.md));
- `SHA256SUMS`, checked with `sha256sum -c SHA256SUMS`.

`make image VERSION=0.20.0` builds `tmsoftbrasil/udns-server:0.20.0` for Linux amd64 and arm64 with the same
version, commit and date, and loads it into the local image store. `IMAGE` changes the name and `IMAGE_PLATFORMS` the
platforms (`linux/amd64`, `linux/arm64` or both; a multi-platform load needs the containerd image store of Docker,
otherwise set one platform). It ends with the SHA-256 of the binary of each platform, read back from the image that was
loaded, by its name in `SHA256SUMS`.

The image gets its name only after that. Until then it is `udns-release:<process>.<random>`, and a run that fails
removes it: no image with the name of the version is new, and the one that had the name before stays as it was.

| Step of `make image` | What it uses |
|---|---|
| The tests: the stage `test` of the `Dockerfile`, as in `image-test`, but every time, also when the same files passed before and in a rehearsal | an empty Go build cache, which Docker then keeps for its next builds; nothing that the tests compile goes further |
| The binaries | compiled with the command of `make dist`, outside Docker: the same files |
| The image: the last stage of the `Dockerfile`, with those binaries in the place of the stage `build` | the pinned base image, without the build cache of Docker |

The image has the files of `make dist`, with the sums of `SHA256SUMS` (D-0027): the defaults of the image come from a
file that only the image has ([Docker image defaults](cli.md#docker-image-defaults)). Run `make dist` first: `make image`
compiles the binaries again, compares them with the `SHA256SUMS` of that version in `dist/` (`dist/rehearsal/` for a
rehearsal), and stops before the image when a sum is another one, as when `dist/` is of another commit, or when the file
has not the sum of one of them. It reads both forms of the file, `<sum>  <name>` and `<sum> *<name>`. Without the file, a
version stops before the tests; a rehearsal goes on and says so, and the sums are yours to compare. Only the binary is the same each time: the image has the time when
its layers were made, so its digest changes in every run, also on the same commit. To compare an image with the release,
or with another image, use the sum of the binary, not the digest. To check an image that is already published, see
[Checking the binary](docker.md#checking-the-binary).

`docker build` from a clone of the repository makes the same files too, at the same commit and with the same `VERSION`,
`COMMIT` and `DATE`, as long as the build cache of Docker is sound: it compiles with the Go build cache that Docker
keeps there, where `image-test` writes too. It builds the web interface with `npm run build`, on Linux, and `make dist`
calls the same programs by their paths, on your machine: the files are the same.
`sh test/check/selftest.sh release-image release-image-failure release-defaults` proves it, for both platforms.

Neither command uses a shared cache, so that an old or changed entry of one never reaches a version. They compile
everything, the standard library included, in folders of their own in `.cache/`, empty at the start and removed at the
end; it takes a minute or more for that. The Go modules come from the zip files that the module cache of `HOME`
downloaded, when they are there, and the go command checks each one against `go.sum`: a changed one ends the command
with `checksum mismatch`. The extracted folders of that cache, which nothing checks again, are not used. The npm packages of the web
interface are downloaded again in each run, and npm uses neither its cache in `HOME` nor `~/.npmrc`. A
`package.json` with `workspaces`, in a folder above the repository, changes nothing: neither npm nor Vite looks at it.

**The commit.** Git trusts what it finds in `.git/objects`: a file put there with another content, under the name of the
right one, passes `git status` and reaches a copy of the commit. So the copy is made by a fetch into an empty repository,
in which Git calculates the name of every object from its content: the files, the folders, the commit and its whole
history. When one is missing or has another content, the command stops and says `cannot copy the commit`; `git fsck --full`
shows which. It stops there too, and the message says what to do, for:

- a shallow clone: run `git fetch --unshallow`;
- a partial clone (`git clone --filter`): run `git fetch --refetch --no-filter`;
- an object that has the content of its name and that `git fsck` refuses, such as a commit without the address of its
  author: no version is built from that history.

`refs/replace` and `info/grafts` do not count, so neither puts a commit in `origin/main`. The ref `origin/main` itself is
the one of the repository, as last fetched. The working tree must be the one of `scripts/release.sh`: with a
`core.worktree` that names another one, or called from another repository, the command stops.

**The configuration of Git.** A `.gitconfig`, or the `.git/config` of the repository, may name programs that Git runs:
`core.fsmonitor` in `git status`, filters, `gpg.program`, hooks. None runs here: the commands that could run one use the
configuration of the copy, which has nothing of the others but the list of ignored files. So the files of the working
tree are compared as they are, without filters and without changing line ends.

**The folder of the web interface.** Node.js takes modules from the `node_modules` of every folder above the one where it
works, and `npm run` takes programs from there, `node` included. So the interface is built only in a folder that has no
`node_modules` above it and where no other user can make one, now or during the build: the folder and each one above it
belong to you or to root, and nobody else writes in them. `sh scripts/check-folder.sh <folder>` tells. The group may write
only when it is your private one, as many Linux systems give to each user, and `ls` marks access control lists with `+`
(GNU coreutils; BusyBox `ls` does not, so an ACL giving write to another user would hide behind the group bits, and such a
folder is refused). The sticky bit of `/tmp` does not help: others
cannot remove your files there, and can create theirs.

The first folder that serves is used, and the output says why one does not:

1. the folder of the run, in `.cache/`;
2. `udns-release.<process>.<random>` in `TMPDIR` (or `/tmp`), removed at the end.

When neither serves, the command stops and asks for another `TMPDIR`. On Linux this happens with a `node_modules` in your
home folder, or with the repository below `/tmp`: name a folder outside both, such as one that root makes with
`install -d -m 700 -o <user> /var/lib/udns-build`. `/run/user/<uid>` serves too when it has some hundreds of MB free.

TypeScript and Vite are called by their paths, and not by `npm run`: a change to the script `build` of `web/package.json`
also changes `scripts/release.sh`, which otherwise stops. Node.js and npm themselves are the ones of `PATH`: whoever
publishes a version answers for them, as for the Go installed, and for the programs that run as the same user.

**The Go toolchain.** When the Go installed is not at the version of `go.mod`, the go command gets that version and
checks it against the checksum database, which needs the network. One that is already extracted in the module cache of
`HOME` (`golang.org/toolchain@...`) does not run, since nothing checks it again. When the Go installed is at that version,
or `PATH` has a program named after it, such as `go1.27.5`, that one is used as it is: nothing checks its files. Whoever
publishes a version answers for the Go installed on the machine.

**The environment.** Only the variables listed in `scripts/check-env.sh`, the ones that `make check` keeps, reach these
commands, and `RELEASE_REHEARSAL`. Any other is dropped without a message: `GOAMD64`, `GOARM64`, `GOFIPS140`,
`GOEXPERIMENT` or `NODE_ENV` would change the binaries, and `GOMODCACHE`, `GOCACHE` or `DOCKER_CONFIG` name other
folders. The same holds for `sh scripts/release.sh`: no argument written by mistake, or copied, skips it. It is no barrier
against whoever runs the script and wants to skip it, with an `exec` that gives it the number of its own process: the same
person can change the script.

**A run that was killed** (`kill -9`) leaves its folder, `.cache/release.<process>.<random>`, with hundreds of MB. The
next run in the same working tree removes it, with the image that the run had not finished and the folder where it was
building the interface, also when `TMPDIR` is another one by then, and leaves alone the ones of a run still going. One that
ends by `Ctrl+C`, `Ctrl+\`, `SIGTERM` or a closed terminal removes them itself. A folder named `.cache/release.<random>`, of an earlier form of the script, says nothing of its
owner and stays: when no `make dist` runs, `chmod -R u+w` and `rm -rf` remove it.

Both refuse a version outside `0.x.y`, a working tree with uncommitted changes or untracked files, and a `HEAD` that
is not in `origin/main` (as last fetched: run `git fetch origin` first): a version is built only from a commit already
sent to `main`, which the pre-push hook checked. For a local rehearsal, `RELEASE_REHEARSAL=1` builds any commit and
the output says `REHEARSAL` (any other value is refused); such artifacts are never published and cannot be taken for a
version: they carry the version `0.20.0-rehearsal`, in the binary (`udns-server version`) and in their names
(`udns-server_0.20.0-rehearsal_linux_amd64`, the image `...:0.20.0-rehearsal`), and `make dist` writes them to
`dist/rehearsal/`, leaving the artifacts of a version in `dist/` as they were. When `HEAD` has no tag
`v<version>`, both warn and go on. They build from a clean copy of `HEAD`, so ignored files of the working tree never
take part. The web interface is built from that copy, with `web/package-lock.json`, and goes inside the binaries: a
`web/dist/` of the working tree does not. Two runs on the same commit give identical binaries. An output folder inside
the repository, however it is written, must be one that Git ignores, as `dist/` is.

Nothing is published and the image name is never looked up in a registry (only the pinned base images of the
`Dockerfile` may be downloaded): the tag, the release and the push of the image are separate steps.
To look at the image of `make image`, use only commands that read the local image store, such as
`docker image inspect tmsoftbrasil/udns-server:0.20.0` or
`docker run --rm --pull=never tmsoftbrasil/udns-server:0.20.0 version`. `docker buildx imagetools inspect`,
`docker pull` and a `docker run` without `--pull=never` look the name up in the registry.

## End-to-end role matrix and load

`make roles` (`scripts/check-roles.sh`, `test/roles`) starts the real `udns-server` binary in a read-only, non-root
1 CPU / 256 MB container behind a separate real HTTP/HTTPS reverse proxy container on a dedicated Docker bridge network.
It verifies published Docker HTTP port login refusal (plain and with forged `X-Forwarded-Proto`), all transport modes,
`%2F` and `%5C047` reverse-zone URLs behind the proxy, every active operation from `openapi.yaml` across all roles and
credentials (failing immediately if a new route in `openapi.yaml` has no row in the matrix), `X-UDNS-Account` and CSRF
enforcement, and 100 simultaneous logins under the automatic memory limit with concurrent DNS queries.

`make load` (`scripts/check-load.sh`, `test/load`) runs the real `udns-server` binary in 1 CPU / 1 GB and 1 CPU / 256 MB
containers with 500 DNSSEC-signed zones (50,000 records) and a single DNSSEC-signed zone of 49,000 sets at 10,000+
queries/s with concurrent API reads, edits, and logins. Each scenario records the machine details and calibrates against
an in-run CPU/cache and scheduling-jitter reference measured during the same window, avoiding false positives from
external machine slowness while failing on a 2× response-time regression. See [Performance](performance.md).

## Synchronization chaos and ACME DNS-01

`make sync` (`scripts/check-sync.sh`, `test/sync`) runs real `udns-server` containers behind a programmable TCP latency
and partition proxy on an isolated Docker bridge network:

1. **Propagation SLA (specs/008 RNF-01, D-0005):** 5 servers with 100 ms simulated one-way latency (200 ms RTT) and
   concurrent edits on all 5; measures per-peer and all-4-peers propagation (p50/p95/p99/max) and fails unless at least
   99% of edits become visible on all other peers in <= 1 s.
2. **Chaos and convergence (specs/008):** enables DNSSEC, splits the group (`{ns1,ns2}` vs `{ns3,ns4,ns5}`), creates
   conflicting LWW and CNAME-vs-A writes, runs random `SIGKILL` crashes and restarts, heals the partition, joins a fresh
   6th server (`ns6`) that recovers via full `snapshot` (`udns_sync_snapshots_received_total >= 1`), verifies exact
   convergence of RRsets, DNS answers (`DO=1`), DNSSEC keys and history across all 6 nodes, and removes `ns6` via API.
3. **Slow/stalled peer isolation (specs/008):** attaches an authenticated peer that stops reading its TCP socket while
   bursting large batches on `ns1`; verifies local write latency does not stall, `udns_sync_slow_peer_drops_total`
   increases, and healthy peers continue replicating.
4. **Zero-downtime secret rotation (specs/008):** rotates `sync.group_secret` across 3 real servers via `SIGHUP`
   (`group_secret` + `group_secret_previous`, then removing `group_secret_previous`), monitoring connectivity every
   100 ms to confirm max disconnect <= 5 s and verifying that the retired secret is refused afterward.
5. **Protocol version compatibility (specs/008):** runs a real `internal/sync` engine speaking only the previous minor
   protocol version against `ns1` to verify bidirectional replication, and confirms an incompatible version (`99`) is
   rejected with `incompatible_version` and surfaced in `GET /api/v1/status`.
6. **Channel security proof (D-0012):** tests against the real `ns1` server that TLS < 1.3, pre-auth messages, wrong
   secrets, cross-session replayed HMACs, role reflection, active TLS 1.3 MITM with an attacker certificate, removed
   server identities, and malformed or > 4 MiB frames are all rejected without disrupting server health.

`make acme` (`scripts/check-acme.sh`, `test/acme`) starts a 2-node synchronized `udns-server` group (`ns1`, `ns2`) and a
real Pebble ACME CA configured with `-dnsserver` pointing exclusively to `ns2:2053`, while both independent ACME clients
write `_acme-challenge` TXT records exclusively to `ns1`:

1. **Client 1 — Certbot (HTTP API):** issues a real certificate for `api.acme.example` and `*.api.acme.example` using
   an `acme_only` API token via `--manual-auth-hook` / `--manual-cleanup-hook`, verified against Pebble's issuer root CA
   (`/roots/0`) and confirming challenge cleanup on both `ns1` and `ns2`.
2. **Client 2 — `lego` (RFC 2136 DNS UPDATE + TSIG):** issues a real certificate for `tsig.acme.example` and
   `*.tsig.acme.example` using an `acme_only` HMAC-SHA-256 TSIG key, verified against Pebble's issuer root CA and
   confirming challenge cleanup.
3. **Negative tests (specs/013):** proves that both the `acme_only` API token and `acme_only` TSIG key refuse every
   name/type outside `_acme-challenge` TXT under `acme_name`, and that unsigned, replayed (UDP and TCP), out-of-window
   (`-360s` / `+360s`), and MAC-tampered DNS UPDATE messages are refused.

## Backup, MCP and retention E2E

`make backup` (`scripts/check-backup.sh`, `test/backup`) runs real `udns-server` containers alongside VersityGW (S3)
and Pebble ACME CA on an isolated Docker bridge network:

1. **Encrypted local + S3 backup (`specs/015`):** provisions NSEC3 and NSEC DNSSEC-signed zones, TSIG keys, accounts
   and API tokens on `orig1`; runs `backup create`, `backup list`, `backup verify` and verifies Prometheus backup metrics.
2. **Independent S3 download and tamper/wrong-key proofs (`specs/015:60`):** downloads the encrypted object directly
   from VersityGW via independent AWS SigV4, confirms zero plaintext leakage, flips 1 bit in ciphertext and in header
   AAD, and verifies that tampered files and wrong keys are rejected before any disk write.
3. **Full `--new-group` restoration (`specs/015:59`):** restores into a fresh `new1` volume using only the S3 backup
   and `backup.key` (no old `master.key`), checks the `--force` guard, confirms a new `ServerID`, identical DNSSEC DS
   records and signed DNS answers, working accounts/tokens/TSIG, and joins an empty 2nd node (`new2`) that synchronizes.
4. **Single-zone `--zone` restoration (`specs/015:42`):** deletes `nsec.backup.test`, confirms `REFUSED` on both nodes,
   restores it via `backup restore --zone`, and verifies recovery and group propagation to `new2`.
5. **Server self-ACME HTTPS (`specs/003:93-95`):** provisions DNS records for `http01.selfacme.test` and
   `alpn01.selfacme.test` and proves real HTTPS certificate issuance against Pebble via both **HTTP-01** and
   **TLS-ALPN-01**, validating both served TLS chains against Pebble's root CA (`/roots/0`) and healthy cert metrics.

`make mcp` (`scripts/check-mcp.sh`, `test/mcp`) runs an independent Streamable HTTP JSON-RPC 2.0 MCP client (not
importing `internal/mcp`) against a 3-node synchronized `udns-server` group covering all 3 `mcp.key_management` modes
(`disabled`, `lifecycle` default, and `full`):

1. **Transport & auth security (`specs/012:21`):** refuses anonymous requests, web session cookies, HTTP Basic auth,
   revoked tokens, unencrypted HTTP (`403 insecure_connection`), and `GET /mcp` (`405`).
2. **Protocol & all 51 tools (`specs/012`, `specs/020`, `specs/021`, `specs/022`, `specs/023`, `specs/024`, `D-0071`,
   `D-0072`, `D-0073`):** exercises `initialize` (`2025-03-26` and `2024-11-05`), `notifications/initialized`, `ping`,
   `tools/list`, and `tools/call` across all 51 tools (13 zone/view/server tools including `list_views`, 11 reusable
   record-group tools, 2 F22 navigation tools [`get_domain_tree`, `search_records`], 20 F20 private-key tools, and 5 F21
   `$GENERATE` tools: `list_generate_rules`, `create_generate_rule`, `update_generate_rule`, `delete_generate_rule`,
   `preview_generate_rule`), verifying numbered pagination and `limit="all"` with `total_count` in `list_zones` and
   `list_records`, `origin="mcp"` in REST zone/group history and `audit_log`, `confirm_zone`/`confirm`/`confirm_target`
   guards, `DestructiveHint=true`, `Cache-Control: no-store` + `Pragma: no-cache` on secret responses, and zero secret
   leakage in `audit_log`.
3. **Key management policy & token capability gates (`specs/020` §6, `specs/023`, `specs/024`):** verifies `disabled`
   exposes 35 tools and forbids all 16 lifecycle/export key tools, `lifecycle` (default) exposes 48 tools for
   `manage_keys: true` tokens while hiding/forbidding all 3 `export_*` tools even with `export_private_keys: true`, and
   `full` exposes 35/38/48/51 tools strictly according to `manage_keys` and `export_private_keys`.
4. **Prompt-injection isolation (`specs/012:51`):** writes an adversarial TXT payload and proves `tools/list` stays
   byte-for-byte identical across both `lifecycle` and `full` modes while `list_records` returns the TXT text strictly
   as data.
5. **Complete role matrix (`specs/010`, `specs/012:50`, `specs/020`, `specs/021`, `specs/022`, `specs/023`,
   `specs/024`):** verifies exact `tools/list` visibility and every `tools/call` across 7 regular roles (`viewer`,
   `editor`, `editor_generate`, `scoped_admin`, `global_admin`, `view_editor`, `acme_only`) × 51 tools (proving `D-0053`
   blocks regular tokens on all 16 write/export key tools, `manage_generate` gates `$GENERATE` mutations, and
   `acme_only` is refused on `get_domain_tree` and `search_records`) plus 3 key-capable roles (`editor_full`,
   `scoped_admin_full`, `view_editor_full`) with explicit `KindGroupPermission`, explicit single-view isolation, and
   anti-oracle cross-zone isolation (`D-0067`, `D-0070`, `D-0073`).

`make retention` (`scripts/check-retention.sh`, `test/retention`) verifies `specs/004` and `specs/014` in Linux
containers:

1. **Retention periods (`specs/004`):** proves local purge of zone history (90d), `dropped_rrset` (90d), `_acme-challenge`
   history (7d), audit (1y), access (1y), `sync_min` (7d batches, tombstones, reserves — preserved while unconfirmed and
   purged once confirmed), local backups (`keep=7`), S3 backups (30d on VersityGW), profiles (7d), temp files (24h), and
   log file rotation by size and age (7d).
2. **Restart-safe timed switches (`specs/014:97`):** rejects `--hours 73`, verifies `query-log` and `debug` survive a
   real container restart (`docker stop` / `docker start`) and automatically disable at their persisted deadline.
3. **Stuck log destinations (`specs/014:94-95`):** stalls `query.log` (FIFO without reader) and `syslog-remote`
   (non-reading TCP server) under an 80,000-query DNS flood while firing 20 security events; confirms fast DNS latency,
   counted drops in `/metrics`, `0` security-queue drops, 20/20 security entries on healthy `stdout`, and clean `SIGTERM`
   shutdown within 10 seconds.
4. **Zero secret leak scan (`specs/004:94`, `specs/014:96`):** exercises logins, user creation, API token (REST + MCP),
   TSIG key + DNS UPDATE, DNSSEC enable, backup create, and `config check` under debug mode and scans `stdout`,
   `service.log`, `query.log`, `debug.log`, `config check`, `audit_log`, and `access_log` for all secrets, `master.key`,
   and DNSSEC private keys.

## MVP scale, rolling upgrade and HTTP security

`make mvp` (`scripts/check-mvp.sh`, `test/mvp`) proves the Phase F5 MVP exit criteria (`specs/PLAN.md`, `D-0007`,
`specs/003:163`, and `P-08`) against real read-only, non-root `udns-server` Docker containers:

1. **Full MVP scale (`D-0007`, `specs/PLAN.md:86-87`, `specs/015:61`):** starts 5 synchronized servers in full mesh under
   `specs/003` limits (1 CPU, 256 MB RAM, read-only root, non-root UID 10001), seeds 500 DNSSEC-signed zones (50,000
   records) on `ns1` and replicates them to all 5 nodes via snapshot; verifies >= 10,000 queries/s (`DO=1`) per server
   across all 5 nodes with >= 99% server processing <= 5 ms, 0 `SERVFAIL`, 0 errors and 0 missing `RRSIG`; runs a
   simultaneous 5-node DNS window with concurrent API reads (p99 <= 100 ms), writes (p99 <= 300 ms) and 4-peer
   propagation (<= 1 s in >= 99%); runs `udns-server backup create --json` on `ns1` **during** a >= 10,000 QPS (`DO=1`)
   DNS window, verifies the encrypted backup (`udns-server backup verify --json`) covering all 500 zones and 49,500+
   RRsets while maintaining >= 99% <= 5 ms, 0 errors, and `cgroup memory.peak <= 256 MiB`; then kills `ns5`
   (`docker kill`), continues DNS queries and API mutations on `ns1..ns4`, restarts `ns5`, confirms exact convergence of
   all 500 signed zones and mutations across all 5 nodes, and scans all container logs and backup outputs for zero leaked
   secrets (`specs/004:96`).
2. **Rolling upgrade without lost DNS queries (`specs/003:163`):** runs a 3-node synchronized group with a DNSSEC-signed
   zone under continuous DNS `DO=1` failover traffic and periodic API writes while stopping (`SIGTERM`, exit code 0 in
   <= 10 s) and restarting one server at a time, waiting for `/readyz == 200` and `synchronized` state before advancing;
   asserts 0 failed/lost DNS queries across the entire window and exact final convergence.
3. **Defensive HTTP security and page-vs-API/MCP separation (`P-08`):** exercises `udns-server` directly (HTTP/HTTPS
   and published Docker HTTP port) and behind a real HTTP/HTTPS reverse proxy on the Docker network:
   - unusual normalized/encoded paths (`/api`, `/api/`, `/./api/v1/status`, `/x/../api/v1/status`, `/%61pi/v1/status`,
     `//api/v1/status`, `/api/v1/zones/..%2f..%2fstatus`, `/api/v1/nonexistent`, `/./mcp`, `/x/../mcp`): 0 HTML leaks,
     0 auth bypasses, and shared per-IP rate limiting;
   - connection and abuse limits: 64-connection per-IP ceiling refuses excess connections from IP A without affecting
     IP B, `POST /api/v1/session` > 32 KiB returns `413 body_too_large`, slow-drip header connections close at
     `ReadHeaderTimeout`, and static `/` + API bursts leave DNS at 0 errors and `cgroup memory.peak` <= 256 MiB;
   - forged proxy headers and insecure transport: plain-HTTP credentials, forged `X-Forwarded-Proto: https` from
     untrusted IPs, mixed `X-Forwarded-Proto` via HTTP proxy, and rotating spoofed/multiple `X-Forwarded-For` headers
     are all rejected safely.

## Views, GeoIP, DoT and DoH E2E

`make views` (`scripts/check-views.sh`, `test/views`) proves Phase F6 (`specs/017`) end-to-end against real
`udns-server` Docker containers and pinned Debian Trixie (`20261201T000000Z`) validator containers (`delv` 9.20.30 and
`unbound` 1.26.2):

1. **Upgrade from `0.1.0` without data loss (`specs/017:42`):** seeds a SQLite database matching schema `0006` (`0`
   views) with a DNSSEC-signed `NSEC3` zone, records, `admin` and `viewer` accounts, a persistent API token, and a TSIG
   key; boots the current binary over it, verifies 100% preservation (including identical DS records), adds named views
   and overrides, restarts, and verifies everything survives.
2. **5 views per zone (CIDR + MMDB country) and independent DNSSEC validation (`specs/017:13-16, 20-28, 41`):**
   generates real MaxMind DB v2 `.mmdb` files in Go (no internet downloads, `D-0044`), provisions `NSEC3` and `NSEC`
   signed zones each with 5 named views (CIDR network, country, mixed OR, priority/name tie-breaking), and queries from
   6 containers with distinct Docker source IPs using UDP/TCP, **BIND `delv`**, and **NLnet Labs `unbound`** with the
   **same default-zone DS trust anchor** — validating positive overrides, inherited records, wildcards, `NXDOMAIN`,
   cross-view `NXDOMAIN`, and `NODATA` across the default view and all 5 named views, plus `"view"` in `query.log`.
3. **Live MMDB reload and no-GeoIP mode (`specs/017:26`):** atomically swaps `.mmdb` (`BR` -> `DE`) + `SIGHUP` without
   restarting and proves live view switching; swaps in corrupt bytes and proves the last valid database is preserved;
   boots a server with a missing `geoip.file` and confirms fallback to default, `geoip.loaded=false`, admin-only
   `geoip_unavailable` (hidden from `viewer`, no filesystem path leaked), and matching `udns-server status --json`.
4. **3-node multi-master sync with distinct local MMDBs (`specs/017:28, 37`):** replicates views and overrides across 3
   servers where `ns1`/`ns3` and `ns2` carry different local `.mmdb` files, confirming the same client IP receives
   different views per node and live edits/deletions converge.
5. **Performance `RNF-01` with 5 views/zone (`specs/017:16`):** runs a `1 CPU / 256 MB` (no swap) container with signed
   `NSEC3` zones having 5 named views each + real MMDB lookups across 6 loopback source IPs at `>= 10,000 QPS` (`DO=1`),
   proving `>= 99% <= 5 ms` server processing, `0` errors/SERVFAIL/missing `RRSIG`, and `cgroup memory.peak <= 256 MiB`.

`make dot-doh` (`scripts/check-dotdoh.sh`, `test/dotdoh`) proves Phase F7 (`specs/018`) end-to-end against real
`udns-server` containers and **two independent DNS clients** (`bind9-dnsutils=1:9.20.30-1~deb13u1` `dig` and
`knot-dnsutils=3.4.6-2` `kdig`, pinned in `test/dotdoh/Dockerfile`):

1. **DoT (RFC 7858) and DoH (RFC 8484 GET/POST) with two independent clients (`specs/018:12-13, 18-20, 35`):** both
   `dig` and `kdig` (validating certificates against the test CA) query the same signed zone over UDP, TCP, DoT, DoH
   `POST`, and DoH `GET`, proving identical signed answers (`+dnssec`) and `REFUSED` for unhosted zones; proves TLS 1.1
   rejection on DoT and HTTPS/DoH ports and HTTP `403` refusal on plain HTTP `/dns-query` (direct and forged
   `X-Forwarded-Proto`).
2. **DoH behind trusted TLS reverse proxy + views via `X-Forwarded-For` (`specs/018:20-21`):** runs a TLS reverse proxy
   listed in `http.trusted_proxies` and proves both `dig` and `kdig` (`POST` and `GET`) select CIDR (`net-corp`), MMDB
   country (`geo-br`), and default views according to `X-Forwarded-For`, while forged `X-Forwarded-For` on direct HTTPS
   is ignored.
3. **Zero-drop live certificate rotation (`specs/018:36`):** keeps persistent DoT and keep-alive HTTPS/DoH connections
   open across atomic `cert.pem`/`key.pem` replacement (serial `1001` -> `2002`) + `SIGHUP`, proving new DoT and
   HTTPS/DoH connections immediately negotiate serial `2002` while the existing connections keep answering subsequent
   queries with `0` errors and no reconnect.
4. **Rate/connection limits, `query.log` and `/metrics` (`specs/018:22, 31`):** verifies DoT per-source rate limiting
   isolated from UDP, DoH HTTP `429` with `Retry-After`, DoT per-source connection limit (`50`), `query.log` entries
   with `"transport":"dot"`/`"doh"` and `"view"`, and `/metrics` counters/histograms for `dot` and `doh`.

## Record groups E2E

`make groups` (`scripts/check-groups.sh`, `test/groups`) proves Phase F18 (`specs/021`, `D-0069`) end-to-end against a
real 3-node synchronized P2P cluster of `udns-server` containers (`1 CPU / 256 MB` each, read-only, non-root) and
pinned Debian Trixie (`20261201T000000Z`) independent DNSSEC validators (`delv` 9.20.30 and `unbound` 1.26.2 in
`test/groups/Dockerfile`):

1. **200 zones + DNSSEC in P2P (`specs/021`):** creates `std-site-01` (`www A`, relative `@ MX`, absolute
   `blog CNAME`, `@ TXT` with `{{zone}}`, and `_dmarc TXT` with `{{zone}}`, escaped literal `\{{zone}}`, and
   `{{zone_fqdn}}`), attaches it to 200 zones (20 DNSSEC-signed across `NSEC3` and `NSEC` plus 180 unsigned) in a
   single batch, verifies all 5 expanded RRsets across all 200 zones × 3 P2P nodes, edits `www A` in a single batch on
   `ns1`, and verifies propagation to all 200 zones × 3 P2P nodes with SOA serial advancement and independent `delv`
   and `unbound` DNSSEC validation using real DS trust anchors.
2. **Precedence, `merge: true`, `override_groups: true`, and reordering (`specs/021` §3):** verifies explicit zone
   override without duplication and immediate group restoration on delete, `zone > g1 > g2 > template`, reordering
   `[g1, g2]` → `[g2, g1]`, `merge: true` summation and deduplication across groups and zone, and complete replacement
   by `override_groups: true`.
3. **Cross-zone CNAME conflict and tenant isolation (`D-0067`):** verifies adding `promo CNAME` to a shared group
   while `tenant-b.example` holds an explicit `promo A` succeeds without blocking the edit, warns
   `cname_conflict_suppressed` only on `tenant-b.example`, never leaks `tenant-b.example` to a `tenant-a.example`-only
   user on `GET /record-groups/{group}/zones` or `dry_run`, and rejects deleting an attached group with `409 group_in_use`.
4. **Zero-downtime `detach` with `materialize: true` (`specs/021` §5):** runs continuous `DO=1` DNS probes across all 3
   nodes while detaching `std-site-01` from signed `z001.groups.test` with `materialize: true`, proving `0` failed
   probes, full materialization of all 5 RRsets, isolation from subsequent group edits, `cgroup memory.peak <= 256 MiB`,
   and `0` leaked secrets across container logs.

## Multi-tenancy and rolling upgrade E2E

`make multitenancy` (`scripts/check-multitenancy.sh`, `test/multitenancy`) proves Phase F19 (`specs/022`, `D-0034`,
`D-0070`) end-to-end against real read-only, non-root `udns-server` containers (`1 CPU / 256 MB` each):

1. **Full multi-tenant HTTP API + MCP matrix (`v0.16.0`):**
   - **Strict single-view isolation (`views_mode: "explicit"`):** proves a view-only editor (`@default: none`,
     `internal: editor`, `external: none`) edits `internal` on HTTP and MCP (`200`), receives `404 not_found` on
     `external`, receives `403 view_access_denied` on `@default` across RRsets, batches, export, import, restore, and
     MCP, sees only `internal` in `/views` and MCP `list_views`, sees zero inherited `@default` records on
     `?view=internal&include_inherited=true`, sees filtered history, and receives `403 forbidden` when trying to modify
     `networks`/`priority`/`countries`/`private` or create/delete views without `manage_views`, plus `zone_admin`
     delegation.
   - **Record-group permissions (`KindGroupPermission`):** proves `none` receives `404 not_found` across all HTTP and
     MCP group endpoints, `viewer` attaches `std-site-01` to its own zone while receiving `403` on edits and zero
     cross-tenant zone leakage (`D-0067`), `editor` edits records without metadata/delete rights, `group_admin` updates
     and deletes groups, and a restricted Global Admin token never leaks out-of-scope zones or views.
   - **Tenants, quotas, and `tenant_admin` (`D-0070`):** enforces `max_zones`, `max_record_groups`, and
     `max_views_per_zone` (`409 quota_exceeded`), `allowed_zone_suffixes` (`403 zone_suffix_forbidden`), delegated
     within-tenant zone/view/group permissions, `403` on global user creation, `404` on outsiders, Global Admin, and
     other tenants' resources, and hides/refuses MCP `get_servers`.
   - **Extended token scopes (`views`, `record_groups`, `capabilities`):** proves view-scoped tokens on HTTP and MCP
     (with `manage_views` blocked), `record_groups: []` hiding and blocking group tools in MCP, and capability-restricted
     tokens.
2. **Real P2P rolling upgrade `v0.15.0 <-> v0.16.0` (`D-0034`, `D-0070`):** runs a real 2-node synchronized cluster
   (`ns-new` on `v0.16.0` + `ns-old` on `tmsoftbrasil/udns-server:0.15.0`, with an offline reproducible fallback built
   from git tag `v0.15.0`), confirming legacy `KindPermission` works on both nodes, creating `v3` tenant `t1` before
   restricting `alice` to `views_mode: "explicit"` and creating `bob` directly with `views_mode: "explicit"` +
   `KindGroupPermission`, proving **fail-closed `404 not_found`** for both `alice` and `bob` on `ns-old` (`v0.15.0`)
   with zero head-of-line blocking (normal `www A` DNS edits keep replicating with `0` `invalid_batches`), then upgrading
   `ns-old` in place on the **same data volume** to `v0.16.0` and proving `v3` convergence (`synchronized`, `0 pending`,
   `incompatible_version` cleared, `KindScopedPermission`/`KindTenant`/`KindGroupPermission` active, bidirectional sync),
   `cgroup memory.peak <= 256 MiB`, and `0` leaked secrets across all container logs.

## Private key management E2E

`make keys` (`scripts/check-keys.sh`, `test/keys`) proves Phase F20 (`specs/020`, `D-0071`) end-to-end against real
read-only, non-root `udns-server` containers (`1 CPU / 256 MB` each), pinned BIND 9.20 (`dnssec-keygen`,
`dnssec-dsfromkey`, `delv`) + NLnet Labs `unbound` (1.26.2) in `test/keys/Dockerfile`, and a real Pebble ACME CA:

1. **BIND `dnssec-keygen` v1.3 import across all 5 algorithms + P2P sync (`specs/020` §2):** generates real BIND v1.3
   CSK key pairs for ECDSA P-256 (alg 13), ECDSA P-384 (alg 14), Ed25519 (alg 15, imported via MCP `import_dnssec_key`),
   Ed448 (alg 16), and RSA 2048 (alg 8), plus a PBES2 encrypted PKCS#8 PEM import (wrong passphrase `422`, valid
   passphrase `201`), imports with `ds_already_published: true`, verifies exact `key_tag` and SHA-256/SHA-384 `DS`
   parity with `dnssec-dsfromkey`, replicates via P2P to `ns2`, and validates all signed zones independently on both
   `ns1` and `ns2` with BIND `delv +vtrace` and NLnet Labs `unbound` (`AD=1`).
2. **Controlled export & hygiene (`specs/020` §2–§4, §6):** proves `403 reauth_required` on DNSSEC/TSIG/TLS export and
   `rotate-master-key` before `POST /session/reauthenticate`, verifies export in `pkcs8_encrypted_pem`, `pkcs8_pem`, and
   `bind_private` with `Cache-Control: no-store` and `Pragma: no-cache`, verifies `export_private_keys` token gating,
   and proves `mcp.key_management: lifecycle` (`ns2`) hides and refuses `export_*` while `full` (`ns1`) allows them.
3. **Strict `D-0053` regression & multi-tenant isolation (`specs/020` §6, `D-0067`):** proves Global Admin and Editor
   tokens without `manage_keys: true` receive `403` across API key-write routes and all 16 MCP write/export key tools
   (including `manage_dnssec`), while `@default: none` and other-tenant accounts receive zero foreign keys and `404`
   anti-oracle refusals.
4. **Complete TSIG lifecycle + live RFC 2136 (`specs/020` §3):** imports keys via `bind_conf` (HMAC-SHA256) and Base64
   (HMAC-SHA512), enforces `If-Match` on `PUT` scope updates (restricting to a granular rule verified live), rotates
   the secret (`POST /rotate`) proving the retired secret is refused (`NOTAUTH`) while the new secret authenticates live
   RFC 2136 DNS UPDATE and replicates to `ns2`, and exports in `base64` and `bind_conf`.
5. **Zero-drop TLS upload & CSR hot-reload across HTTPS/DoH/DoT/DoQ + Pebble ACME `keyChange` (`specs/020` §4):**
   keeps persistent HTTPS, DoH, DoT, and DoQ (RFC 9250 QUIC) connections open across both `PUT /keys/tls/certificate`
   (encrypted PEM upload) and `POST /keys/tls/csr` → test-CA signing → `complete_csr: true`, proving `0` dropped
   connections while new handshakes on all 4 transports immediately serve the new SHA-256 fingerprint; against Pebble
   ACME CA, proves `POST /keys/tls/acme/renew`, RFC 8555 §7.3.5 `POST /keys/tls/acme/roll-account-key` (`keyChange`
   rotating `account_key_thumbprint`), subsequent renewal via MCP `renew_acme_certificate`, and ACME account key export.
6. **Atomic `rotate-master-key` across container stop/start (`specs/020` §5):** calls `generate-secret` and
   `POST /keys/system/rotate-master-key` (`force: true`), verifies the new `master.key` fingerprint and on-disk key
   change, runs `docker stop` (exit 0) and `docker start` on the **same data volume**, and proves all 6 DNSSEC zones
   (`delv` + `unbound`), the rotated TSIG key (live RFC 2136), and the managed TLS certificate (`tls/managed.key.enc`
   across HTTPS/DoH/DoT/DoQ) remain 100% intact.
7. **Mandatory zero-leak log scan (`specs/020` `RF-04`):** with `debug` and `query-log` enabled on all servers, scans
   container stdout/stderr, `service.log`, `query.log`, `debug.log`, `audit_log`, and `access_log` across `ns1`, `ns2`,
   and `acme1` against all private keys, TSIG secrets, passphrases, passwords, generated secrets, bearer tokens, and
   old/new `master.key` files, proving `0` leaks, full `security` audit trail coverage, and `cgroup memory.peak <= 256 MiB`.

## Dynamic `$GENERATE` and RFC 4470 DNSSEC E2E

`make generate` (`scripts/check-generate.sh`, `test/generate`) proves Phase F21 (`specs/023`, `D-0072`) end-to-end
against real read-only, non-root `udns-server` containers (`1 CPU / 256 MB` each) and pinned Debian Trixie
(`20261201T000000Z`) BIND 9.20 (`named-checkzone`, `dnssec-verify`, `delv`, `dig`) + NLnet Labs `unbound` (1.26.2) in
`test/generate/Dockerfile`:

1. **Real BIND 9.20 `named-checkzone -D` parity (`specs/023` §2):** imports a BIND zone with 10 `$GENERATE` directives
   covering `${offset,width,base}` (`d`, `o`, `x`, `X`, `n`, `N`, positive/negative offsets, character-width padding
   including `${0,5,n}`, `${0,7,n}`, `${0,7,N}`, `${0,8,n}v6dot`, step, optional TTL/class, and literal `$$`) in
   `generate_mode: "dynamic"` (proving `0` synthetic RRsets materialized in SQLite), replicates to `ns2`, and verifies
   100% byte-for-byte parity against real BIND `named-checkzone -D` across all expanded records on both `ns1` and `ns2`.
2. **Bidirectional `linked_pair` + `suppress_paired_override` + `sync_ptr` (`specs/023` §3):** creates 1 IPv4 reverse
   `$GENERATE` rule (`1-254`, `linked_pair: true`, `suppress_paired_override: true`), confirms `0` materialized RRsets
   in SQLite, queries synthesized `PTR` and paired `A` on `ns1`/`ns2`, creates an explicit `PTR` override proving zero
   duplication and automatic `NXDOMAIN` suppression of the paired forward name, deletes the override proving instant
   restoration, and verifies `sync_ptr: true` on an explicit `A` record.
3. **IPv6 `/64` CIDR linked in O(1) (`specs/023` §4, RNF-01):** provisions a single `cidr` rule covering a full `/64`
   (`2^64` addresses) with `linked_pair: true`, queries arbitrary `PTR`/`AAAA` addresses, verifies `0` materialized
   RRsets and `cgroup memory.peak <= 256 MiB`, and benchmarks `>= 10,000 QPS` (`>= 99% <= 5 ms`, `0` errors) for both
   unsigned and DNSSEC-signed (warm LRU `DO=1`) IPv6 `/64` queries.
4. **Independent RFC 4470 DNSSEC validation (`specs/023` §5, `D-0072`):** enables DNSSEC across IPv4 `linked_pair`
   (including explicit `*` wildcard and explicit override), IPv6 `/64` `linked_pair` (including RFC 8020 multi-label
   nibble ENT), `Auto-PTR` + DNSSEC, Ed25519 (alg 15) `$GENERATE`, active CSK rollover (`13 -> 13` validating both old
   and new DS anchors), and Algorithm Rollover (`13 -> 15` Step 1 dual-RRSIG emission), proving **both** NLnet Labs
   `unbound` (`AD=1`) and BIND 9 `delv +vtrace` validate every positive, override, `NXDOMAIN`, `NODATA`, ENT, and
   wildcard proof on both `ns1` and P2P-replicated `ns2`.
5. ***Water torture* resilience (`specs/023` §5):** floods random nonexistent subdomains against a signed `$GENERATE` zone
   configured with `dnssec.dynamic_sign_rate` and `dnssec.dynamic_sign_rate_per_net`, proving
   `udns_dnssec_dynamic_limited_total` fires (`SERVFAIL` + EDE `Other`) while concurrent pre-signed and LRU-cached
   dynamic queries keep answering `NOERROR` with valid `RRSIG`s and `cgroup memory.peak <= 256 MiB`.
6. **BIND import/export, `expand_in_xfr` AXFR, `v0.17.0 (v3) <-> v0.18.0 (v4)` P2P rolling upgrade, and zero-leak scan
   (`specs/023` §6–§7, `D-0034`):** proves round-trip BIND export (`generate_mode=dynamic` & `expand`), outbound AXFR
   with `expand_in_xfr: true` (both unsigned and DNSSEC-signed omitting explicit overrides, verified end-to-end by BIND
   `dnssec-verify -z`), real 2-node P2P rolling upgrade `v0.17.0 (v3) <-> v0.18.0 (v4)` (proving zero head-of-line
   blocking, `0` `invalid_batches`, `incompatible_version` reporting, and full `v4` convergence after in-place volume
   upgrade), and zero leaked secrets across all container stdout/stderr and log files.

## Advanced navigation, tree, pagination, and global search E2E

`make navigation` (`scripts/check-navigation.sh`, `test/navigation`) proves Phase F22 (`specs/024`, `D-0073`)
end-to-end against real read-only, non-root `udns-server` Docker containers (`1 CPU / 256 MB` each):

1. **505 primary zones / 50,000+ records `All` mode, configurable pagination & `api.max_all_items` (`specs/024` §1):**
   seeds 505 primary zones (`50,027` records across `.com`, `.net`, `.org`, `.in-addr.arpa`, and `.navtest`, hosted
   subzone `api.z000.example.com`, 30 record groups including `std-site-01`, named views `internal`/`eu`, `$GENERATE`
   range and `linked_pair` CIDR rules with explicit override, and disabled zone/records); verifies
   `GET /api/v1/zones?per_page=all&fields=compact` returns all 505 zones in 1 call (`total_count=505`,
   `truncated=false`), verifies numbered pagination (`25`, `50`, `100`, `250`, `500`, `1000`, `all`) across `/zones`,
   `/zones/{zone}/rrsets`, `/record-groups`, and `/record-groups/{group}/rrsets`, verifies `400 malformed_request` on
   simultaneous `page` + `cursor` and invalid bounds, verifies cursor backward compatibility, and verifies on a second
   lightweight container configured with `UDNS_API_MAX_ALL_ITEMS=50` that `per_page=all` / `limit=all` returns 50 items
   with `truncated=true` and the exact `total_count`.
2. **Lazy Domain Tree (`/api/v1/tree`, `/api/v1/tree/zone/{zone}`, `/api/v1/tree/group/{group}`; `specs/024` §2):**
   proves virtual TLD grouping with 0 empty TLDs, hosted subzone nesting (`api.z000.example.com` under
   `z000.example.com`), `include_disabled=false` filtering, cursor pagination across 131 root siblings (`limit=25`),
   lazy multi-level expansion (`k8s` -> `prod.k8s` -> `app.prod.k8s`), direct vs `std-site-01` inherited vs view vs
   `$GENERATE` metadata, and `/api/v1/tree/group/std-site-01` paginated records + linked zones.
3. **Global Search `/api/v1/search/records` & RNF-02 benchmark (`<= 150 ms p99`; `specs/024` §3):** verifies `auto`
   (exact FQDN prioritized at index 0, `/regex/`, wildcard), `exact`, `substring`, `wildcard`, `regex` (RE2
   case-insensitive and `(?-i)` case-sensitive), `scope` (`name`, `value`, `both`), combinable filters (`type`, `zone`,
   `view`, `source`: `direct`/`group`/`generate`, `include_disabled`), group records + `overridden: true`, `$GENERATE`
   zero-duplication on explicit override (`dyn-5`), `422 invalid_regex` with zero input reflection, linear-time RE2
   execution on catastrophic PCRE backtracking patterns (`(a+)+$`), and runs a 200-query benchmark across all 505 zones
   / 50,027 records in `1 CPU / 256 MB` enforcing `p99 <= 150 ms` per class and overall plus `cgroup memory.peak <= 256 MiB`.
4. **Multi-tenant isolation, `D-0067`, `acme_only`, zero-oracle & zero-leak scan (`specs/024` RF-05, `specs/022`):**
   provisions Tenant B (`views_mode="explicit"` `@default == none` / `internal == viewer`, `record_rules` on Zone C,
   reverse-only access on `100.51.198.in-addr.arpa`, `GroupViewer` on `std-site-01`, no access to `private-a-group` or
   `hidden-merge-group`) and an `acme_only` token; proves zero leakage of Tenant A zones/TLDs/views/groups/records across
   `/zones?per_page=all`, `/tree*`, and `/search/records` (including `*` and `.*`), zero-oracle `200 total_count: 0` on
   foreign FQDNs/zones/views, `D-0067` redaction of `linked_zones`, `merged_from`, and inherited `linked_pair`
   `generate_rule_id` (`paired-*`), `403` for `acme_only`, and scans all container stdout/stderr, `service.log`,
   `debug.log`, `audit_log`, and `access_log` files against all runtime passwords, cookies, tokens, TLS key, and
   `master.key` files with `0` leaks.

## Pinned tools

The versions are set at the top of the `Makefile`. Changing one makes the next run install it.

| Tool | Version |
|---|---|
| golangci-lint | v2.16.0 |
| govulncheck | v1.11.0 |
| gitleaks | v8.30.1 |
| Linux test image | `golang:1.27.5-trixie`, pinned by digest |
| BIND, Knot and NSD (`compare`) | 9.20.30, 3.4.6 and 4.12.0, the packages of Debian 13 in `test/compare/Dockerfile`, on an image pinned by digest |
| unbound and ldns (`validate`) | 1.26.2 and 1.8.4, the packages of Debian 13 in the same file. The other validators are the ones of BIND and Knot |
| BIND `dig`/`delv`/`dnssec-keygen`/`named-checkzone`/`dnssec-verify`, Knot `kdig` and `unbound` (`views`, `dot-doh`, `groups`, `keys`, `generate`) | 9.20.30, 3.4.6 and 1.26.2, pinned Debian 13 snapshot `20261201T000000Z` packages in `test/views/Dockerfile`, `test/dotdoh/Dockerfile`, `test/groups/Dockerfile`, `test/keys/Dockerfile`, and `test/generate/Dockerfile` |
| Pebble, Certbot and `lego` (`acme`, `backup`, `keys`) | `v2.10.3`, `5.12.0` and `v5.10.3`, multi-arch images pinned by digest in `scripts/check-acme.sh`, `scripts/check-backup.sh`, and `scripts/check-keys.sh` |
| VersityGW (`backup`, `retention`) | `v1.12.0`, multi-arch S3-compatible server image pinned by digest in `scripts/check-backup.sh` and `scripts/check-retention.sh` |

gofmt comes with the Go toolchain of `go.mod`. Prettier, ESLint, TypeScript, the test runner and playwright-core are
pinned in `web/package-lock.json`.

## When a step fails

- **fmt:** run `make fmt-fix`.
- **tidy:** run `go mod tidy` and commit `go.mod` and `go.sum`.
- **web-budget:** reduce what the first page loads; if the step says the test did not run, `web/dist` was not built
  or the test was changed to skip.
- **compile:** the message names the platform; reproduce with `GOOS=linux GOARCH=arm64 go vet ./...`.
- **lint:** fix the code. When a finding is wrong, silence that line with `//nolint:<linter> // <reason>`; a directive
  without a linter name or a reason is itself reported. Only one exception is configured: gosec rules on file paths
  and permissions (G301, G302, G304, G306) in `_test.go` files (D-0053).
- **test-linux:** start Docker if it is not running. A test that fails only on Linux usually depends on the operating
  system; run it alone with the `docker run` line of `scripts/check-tests.sh`.
- **coverage:** add tests. The table printed by the step shows the coverage and the minimum of each package.
- **vuln**, **vuln-full** or **web-audit:** update the affected dependency.
- **web-browser:** install Google Chrome or set `CHROME_PATH`; otherwise, the output lists each problem found.
- **containers:** each line of the failing part names the service and the item. To run the step alone:
  `make containers`.
- **compare:** each difference shows both answers, and the summary has a line for each name. See
  [Accepted differences](#accepted-differences). To run the step alone: `make compare`.
- **validate:** each line has the validator, the kind of answer and what it said. To run the step alone: `make validate`.
- **crash:** the message says which batch, and what was expected. When it has two lines, the one of the database is
  often nearer to the cause. The data folder, as the killed process left it, is in
  `.cache/check/crash-failure.<random>` until `make clean`: open a copy of it. `stopped before the end` is no failure of
  the product: the run was interrupted, or took more than 30 minutes, and there is no folder. The seed repeats the
  batches, not the moment: run it a few times, or with a larger `-n`. To run the step alone: `make crash`. See
  [Interrupted writes](#interrupted-writes).
- **roles:** fails when a route added to `openapi.yaml` has no row in `activeOperations` (in `test/roles/matrix.go`),
  when any role, token, `X-UDNS-Account`, proxy, `%2F`, or published-port refusal disagrees with the contract, or when
  the 256 MB container fails 100 simultaneous logins. To run the step alone: `make roles`.
- **load:** prints the machine details, per-scenario metrics, per-endpoint API breakdown, and the in-run machine
  reference (`ref_unit` and `machine_p99`). Fails on throughput below 10,000 qps, server DNS processing p99 above 5 ms,
  API read p99 above 100 ms, API write p99 above 300 ms, any DNS/API error or `SERVFAIL`, container OOM, or a 2× response
  time regression relative to `ref_unit`. To run the step alone: `make load`. See [Performance](performance.md).
- **sync:** prints propagation percentiles (p50/p95/p99/max), chaos convergence and snapshot recovery counts, slow-peer
  write latencies and drop counter, secret-rotation max disconnect time, minor-version compatibility results, and D-0012
  security proof results. To run the step alone: `make sync`.
- **acme:** prints Certbot (API) and `lego` (DNS UPDATE + TSIG) issuance, X.509 verification against Pebble's root CA,
  challenge cleanup verification, and negative security checks. To run the step alone: `make acme`.
- **backup:** prints S3 backup create/list/verify, tamper/wrong-key zero-write rejection, `--new-group` restoration
  (new `ServerID`, identical DS records and `new2` sync), `--zone` recovery, and Pebble HTTP-01 / TLS-ALPN-01 self-ACME
  HTTPS verification. To run the step alone: `make backup`.
- **mcp:** prints transport/auth refusal checks, all 51 tool calls across all 3 `mcp.key_management` modes (`disabled`,
  `lifecycle`, `full`) and token capability flags (`manage_keys`, `export_private_keys`, `manage_generate`), F22
  pagination/`get_domain_tree`/`search_records`, `origin="mcp"` history and audit verification, prompt-injection TXT
  isolation, and the 7 regular + 3 key-capable role matrix × 51 tools plus `D-0053`/`D-0067`/`D-0070`/`D-0071`/`D-0072`/
  `D-0073` isolation checks. To run the step alone: `make mcp`.
- **retention:** prints all `specs/004` purge counts, restart-safe `query-log`/`debug` auto-expiry, stuck-log DNS flood
  p99 latency and security-log preservation, and the zero-leak debug log scan. To run the step alone: `make retention`.
- **mvp:** prints per-node and simultaneous 5-node scale metrics (QPS, server p99, API p99, 4-peer propagation
  percentiles, concurrent encrypted backup under >= 10,000 QPS load, outage/convergence, `cgroup memory.peak`, and zero
  secret-leak scan results), 3-node rolling-upgrade failover/loss counts, and all `P-08` HTTP security checks. To run the
  step alone: `make mvp`.
- **views:** prints `0.1.0` upgrade verification, per-view `delv`/`unbound` validation counts across `NSEC3` and `NSEC`,
  live MMDB reload/corruption resilience, no-GeoIP status checks, 3-node distinct-MMDB sync results, and `RNF-01`
  5-view QPS/p99/`cgroup memory.peak`. To run the step alone: `make views`.
- **dot-doh:** prints `dig`/`kdig` equivalence across UDP/TCP/DoT/DoH GET+POST, TLS 1.1 and plain-HTTP refusals,
  trusted-proxy `X-Forwarded-For` view selection, zero-drop live certificate rotation (`1001` -> `2002`), `/metrics`,
  `query.log`, and DoT/DoH rate and connection limits. To run the step alone: `make dot-doh`.
- **groups:** prints 200-zone P2P record-group provisioning and propagation times, `delv`/`unbound` DNSSEC validation
  counts before/after edits and post-detach, precedence/`merge:true`/`override_groups:true`/reordering checks, `D-0067`
  CNAME conflict isolation, zero-downtime `materialize:true` probe counts, `cgroup memory.peak`, and zero-leak log scan
  results. To run the step alone: `make groups`.
- **multitenancy:** prints Part 1 multi-tenant HTTP+MCP matrix results (1a view isolation, 1b group permissions, 1c
  tenants/quotas/`tenant_admin`, 1d extended token scopes), Part 2 real `v0.15.0 <-> v0.16.0` fail-closed P2P rolling
  upgrade and in-place volume upgrade convergence, `cgroup memory.peak`, and zero-leak log scan results. To run the
  step alone: `make multitenancy`.
- **keys:** prints all 7 Phase F20 scenarios (5-algorithm BIND `dnssec-keygen` import + `delv`/`unbound` validation on
  `ns1`/`ns2`, reauth & controlled export hygiene, `D-0053` + multi-tenant isolation, TSIG lifecycle + live RFC 2136,
  zero-drop TLS upload/CSR hot-reload across HTTPS/DoH/DoT/DoQ + Pebble ACME `renew`/`keyChange`, atomic
  `rotate-master-key` across `docker stop`/`start`, `cgroup memory.peak`, and mandatory zero-leak log scan). To run the
  step alone: `make keys`.
- **generate:** prints all 6 Phase F21 scenarios (BIND 9.20 `named-checkzone -D` parity, `linked_pair` +
  `suppress_paired_override` + `sync_ptr`, IPv6 `/64` O(1) <= 256 MiB & >= 10,000 QPS benchmark, independent Unbound +
  BIND `delv +vtrace` RFC 4470 DNSSEC validation on `ns1`/`ns2` incl. `Auto-PTR` and CSK/algorithm rollovers, *water
  torture* rate limiting vs pre-signed/LRU answers, BIND import/export + `expand_in_xfr` AXFR `dnssec-verify`, real
  `v0.17.0 (v3) <-> v0.18.0 (v4)` P2P rolling upgrade, `cgroup memory.peak`, and zero-leak log scan). To run the step
  alone: `make generate`.
- **navigation:** prints all 4 Phase F22 scenarios (505-zone `All`+`compact` listing, `25`/`50`/`100`/`250`/`500`/`1000`/`all`
  pagination + `UDNS_API_MAX_ALL_ITEMS=50` truncation, lazy `/tree*` with hosted subzone nesting and sibling cursor
  pagination, global RE2/wildcard/FQDN/value/group/`$GENERATE` search with zero-dup overrides, 422 no-echo, linear ReDoS
  and `<= 150 ms p99` RNF-02 benchmark over 505 zones / 50k+ records, multi-tenant `views_mode="explicit"`/`record_rules`/
  `D-0067`/`acme_only` 403/zero-oracle isolation, `cgroup memory.peak`, and zero-leak log scan). To run the step alone:
  `make navigation`.
- **fuzz:** the output shows the input, which is now a file in `testdata/fuzz/<target>/` of the package: `go test` fails
  with it until the code is fixed. Commit the file together with the fix. If nothing ran at the end, run that target
  for longer, as the message says, so that the go command finds which input it is. When it keeps memory, the output has the
  functions whose memory grew.
- **ignored:** if the file must be versioned, add an exception with its full path at the end of `.gitignore` (with
  a leading slash) and of `.dockerignore` ([Docker](docker.md#building)), and add the line of `.dockerignore` to
  `wantDockerignore` ([The containers step](#the-containers-step)); inside a folder that Git ignores an exception
  does not work, so rename the folder. Otherwise move the file out of the repository or delete it.
- **contract:** each line has the place in `openapi.yaml` and what is wrong there. When the last line asks for it, run
  `make contract-write` and commit `internal/api/openapi.json` too. See [API](api.md#changing-the-contract).
- **test** or **test-linux**, with `UNKNOWN` skipped tests: make the test run there; when it cannot, add an entry to
  `scripts/test-skips.txt` with the reason. For an entry whose test did not skip, remove the run from the entry.
- **orphans:** build the file for Linux, or remove it. A file meant for another system has no place in the repository:
  the product runs only on Linux (D-0027). See [above](#go-files-built-by-no-checked-platform) for a `*_linux.go` file
  whose package must also compile on macOS.
- **image-test:** the output of the build is printed. A test that passes in `test` and fails here usually reads a file
  that `.dockerignore` or the `COPY` lines of the `Dockerfile` leave out: read it from `testdata/` in its package, or
  add the file to the build context in the task that changes those files. When the message is about the SHA-256 of the
  files, the tests may have passed, but nothing says on which files
  ([above](#the-test-stage-of-the-image)): when a file changed during the step, run it again.
- **secrets:** remove the secret from the file and replace it, since it may already have leaked. If the finding is a
  false positive, add the fingerprint printed by gitleaks to `.gitleaksignore` (a common file, changed only by a task
  that lists it). An inline allow comment of gitleaks silences nothing: the scans run with `--ignore-gitleaks-allow`.

### Fake keys in tests

Prefer fake keys that gitleaks does not report at all: short or low-entropy values, such as `test-secret-1` or a
repeated character, or values computed in the test (`bytes.Repeat`, `strings.Repeat`, or counting bytes generated
with a loop). `scripts/gitleaks.toml` allows only the fake keys that the tests already had, and only where they are:
the rule `generic-api-key`, files ending in `_test.go`, and each value matched whole. A real key that contains a
counting sequence (`0123456789abcdef`, `fedcba9876543210`, `AAECAwQF…`), or any token of another rule, is reported
everywhere.
