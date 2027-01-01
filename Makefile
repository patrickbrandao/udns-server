# Local verification of udns-server (specs/002, "Verificação"; D-0033), development group
# and artifacts of a version (specs/003; D-0050).
#
#   make tools       install the pinned tools into .tools/ (nothing outside the repository)
#   make contract-write  write internal/api/openapi.json after a change to openapi.yaml
#   make licenses-write  write cmd/udns-server/licenses/ after a dependency or data change
#   make hooks       enable the Git hooks in .githooks/ of the main working tree, for all the
#                    worktrees (pre-push runs `make check` on every commit that the remote
#                    does not have, in a clean copy; scripts/install-hooks.sh)
#   make check       everything that must pass before sending to main
#   make check-full  check plus the long tests: vulnerable imported packages, the browser
#                    test, the containers, and later comparison, long fuzzing, load and
#                    network faults
#   make dev-up      start the development group of deploy/dev (make dev-down stops it)
#   make dist VERSION=0.x.y   binaries for Linux amd64 and arm64 and SHA256SUMS in dist/
#   make image VERSION=0.x.y  the Docker image for Linux amd64 and arm64, not published
#
# `make check` runs, in order, and stops at the first failing step with a line
# "FAIL [step] ...". It prints "check: all steps passed" only when every step passed
# (scripts/check-steps.sh runs the steps in a new make, while this one reads this file, without
# the options and variables of this one and with only the environment variables of
# scripts/check-env.sh; see the guard below):
#
#   fmt          gofmt on every Go file Git would version
#   tidy         go mod tidy -diff: go.mod and go.sum must be tidy
#   orphans      every Go file Git would version is built for a checked Linux platform
#                (linux/amd64 and linux/arm64, with the tests, and Linux with the race tag);
#                a file that only this machine builds fails; see scripts/check-go-files.sh
#   ignored      no file that Git ignores in cmd/, internal/, web/src/ or test/, except
#                .DS_Store: git add -A would leave it out without a word; see
#                scripts/check-ignored.sh (always passes in the clean copy of the hook)
#   contract     openapi.yaml: syntax, references, codes of errors, examples against their
#                schemas and the rules of specs/009, and internal/api/openapi.json, which the
#                server embeds, has the same content (internal/api/contract)
#   web-format   npm run format:check   (Prettier)            only if web/package.json exists
#   web-lint     npm run lint           (ESLint)              only if web/package.json exists
#   web-types    npm run typecheck      (tsc --noEmit)        only if web/package.json exists
#   web-build    npm run build, output in web/dist/           only if web/package.json exists;
#                before the Go steps, since the Go package web/ embeds web/dist/
#   web-budget   TestFirstLoadBudget must run and pass: 500 KB compressed on the first
#                access (specs/011, RNF-01); a skip fails  only if web/package.json exists
#   licenses     licenses and notices of everything that enters the Linux amd64 and arm64
#                binaries (Go, standard library, embedded data and web/dist), refusing any
#                unknown or incompatible license (scripts/licenses)
#   compile      go build and go vet on every package, tests included, for each platform
#                of BUILD_PLATFORMS (Linux amd64 and arm64)
#   lint         golangci-lint, configured in .golangci.yml, for this machine and for each
#                platform of BUILD_PLATFORMS
#   test         go test -race on every package, with a coverage profile, on this machine
#                and, at the same time, on Linux in a Docker container (GO_LINUX_IMAGE);
#                Docker must be running. Fails as [test] or [test-linux], also when a test
#                skips without an entry for that run in scripts/test-skips.txt, and when a
#                package with test files runs no test
#   coverage     minimum per package, measured on Linux: 90% for internal/{dns,dnssec,server,
#                store,sync,auth}, 70% for the rest. A file that Linux does not build fails
#                [orphans] before; the local run would measure it, as a second barrier
#   image-test   docker build --target test: go vet and the tests inside the image build,
#                with only the files of the build context; no image is created
#                (scripts/check-image.sh). Docker must be running
#   web-test     npm run test:coverage, then at least 70% of statements in
#                web/coverage/coverage-summary.json (istanbul "json-summary")
#   vuln         govulncheck: vulnerable symbols that the code reaches
#   web-audit    npm audit (any severity fails)                only if web/package.json exists
#   secrets      gitleaks on the files Git would version and on the Git history
#   build        Linux amd64 and arm64 binaries in bin/
#
# `make check-full` runs the steps of `make check`, then:
#
#   vuln-full    govulncheck -scan package: known vulnerabilities in any imported package,
#                reached or not (D-0053)
#   store-norace the tests of internal/store without -race: the ones with random or exhaustive
#                orders are larger in this mode, and each run starts from other seeds; with the
#                report of the step test, so that a test that skips fails
#   web-browser  npm run test:browser in web/: the built interface in Google Chrome
#                (CHROME_PATH selects another Chrome or Chromium)
#   containers   builds the image and starts the three servers of deploy/dev under a
#                Compose project of its own, then checks the limits of specs/003 and the
#                exit criterion of F0 (test/containers); Docker must be running
#   compare      asks our server and BIND, Knot and NSD the same questions about the same zones,
#                in a container, and fails on any difference that is not explained in
#                test/compare/accepted.go, or that is no longer there (specs/005; D-0032);
#                Docker must be running
#   validate     gives signed zones, answered by the binary of the server, to programs of other
#                projects that check DNSSEC, compares the signed answers with the ones of BIND, Knot
#                and NSD, and follows a zone with five resolvers from before DNSSEC to after it, in
#                a container without a network (specs/006); Docker must be running
#   crash        kills a process that writes batches with SIGKILL, 600 times or more, at random
#                moments, in a container, and fails when a batch is not whole or absent after the
#                restart (specs/007; test/crash); Docker must be running
#   roles        runs the server behind a real reverse proxy in a 1 CPU / 256 MB container and
#                checks the published HTTP port refusal, %2F behind proxy, the full role matrix
#                from openapi.yaml (a new route without a row fails), X-UDNS-Account and 100
#                simultaneous logins (specs/003, specs/009, specs/010; test/roles); Docker must
#                be running
#   load         runs the server in 1 CPU / 1 GB and 1 CPU / 256 MB containers with 500 signed
#                zones (50,000 records) and 1 signed zone (49,000 sets) at 10,000+ qps with
#                concurrent API reads, writes and logins, comparing against an in-run machine
#                reference (specs/000, specs/003, specs/009; test/load); Docker must be running
#   sync         runs 5 real servers behind a TCP latency/partition proxy (100 ms simulated latency,
#                99% <= 1 s propagation), chaos with partitions, SIGKILL and snapshot recovery,
#                slow-peer isolation, zero-downtime SIGHUP secret rotation on 3 servers, minor
#                version compatibility and D-0012 channel security proofs (specs/008; test/sync);
#                Docker must be running
#   acme         runs a 2-node synchronized group and Pebble ACME CA querying ns2 while Certbot
#                (HTTP API acme_only token) and lego (RFC 2136 DNS UPDATE + acme_only TSIG) obtain
#                verified certificates via ns1, plus mandatory negative security tests (specs/013;
#                test/acme); Docker must be running
#   backup       runs a real S3-compatible server (VersityGW), Pebble ACME CA and udns-server
#                containers to verify encrypted local+S3 backups, tamper/wrong-key zero-write
#                rejection, full --new-group restoration (without old master.key, preserving DS
#                records and joining an empty 2nd node), --zone restoration, and self-ACME HTTPS
#                issuance via both HTTP-01 and TLS-ALPN-01 (specs/003, specs/015; test/backup);
#                Docker must be running
#   mcp          runs an independent Streamable HTTP JSON-RPC 2.0 MCP client against udns-server
#                across all 3 mcp.key_management modes (disabled, lifecycle, full) and
#                mcp.zone_certificates_private_key (true/false) to verify transport/auth refusals,
#                all 73 tools (24 core/view/record-group + 2 F22 navigation + 20 F20 private-key +
#                5 F21 $GENERATE + 22 F23 zone-certificate & PQC managed-key tools) with
#                origin="mcp" history/audit, prompt-injection TXT isolation, and the complete
#                role + key-capability + F23 self-service matrix (specs/010, specs/012,
#                specs/020-025; test/mcp); Docker must be running
#   retention    verifies every specs/004 retention period (including S3 30d rotation against
#                VersityGW), timed query-log/debug auto-expiry across real process restart,
#                stuck log destinations (FIFO + non-reading TCP syslog) with zero lost security
#                records under DNS flood, and zero secret leaks across all logs in debug mode
#                (specs/004, specs/014; test/retention); Docker must be running
#   mvp          proves the Phase F5 MVP exit criteria end-to-end: 5 synchronized servers x 500
#                DNSSEC-signed zones x 50,000 records x 10,000+ QPS/server (DO=1, >= 99% <= 5 ms)
#                with concurrent API reads/writes, <= 1 s 4-peer propagation in 99% and full-scale
#                crash/recovery convergence; 3-node rolling upgrade with 0 lost DNS queries; and
#                defensive HTTP security / page-vs-API separation (specs/PLAN.md, D-0007,
#                specs/003; test/mvp); Docker must be running
#   views        proves Phase F6 (Views & GeoIP) end-to-end: v0.1.0 SQLite upgrade without data
#                loss, 5 named views/zone (CIDR + MMDB country + mixed + priority/name ties) across
#                NSEC3 and NSEC validated by BIND delv & NLnet Labs unbound with the same default-zone
#                DS anchor, live atomic MMDB reload + corrupt MMDB resilience + no-GeoIP status
#                warnings, 3-node sync with distinct local MMDBs, and RNF-01 benchmark (1 CPU / 256 MB,
#                >= 10,000 QPS DO=1, >= 99% <= 5 ms) (specs/017; test/views); Docker must be running
#   dot-doh      proves Phase F7 (DoT & DoH) end-to-end: two independent clients (BIND dig + Knot
#                kdig) across UDP, TCP, DoT, DoH POST and DoH GET (signed answers + REFUSED), TLS 1.1
#                rejection, plain-HTTP 403 refusal, DoH behind trusted TLS proxy with CIDR & MMDB
#                views via X-Forwarded-For, live certificate rotation without dropping persistent
#                DoT/HTTPS connections, rate/connection limits, query.log and /metrics
#                (specs/018; test/dotdoh); Docker must be running
#   groups       proves Phase F18 (Reusable Record Groups) end-to-end: std-site-01 attached to 200
#                zones (20 DNSSEC-signed across NSEC3 & NSEC) in a 3-node P2P cluster (1 CPU / 256 MB),
#                single-batch edit propagation with SOA serial advance and independent BIND delv +
#                NLnet Labs unbound validation, precedence/merge:true/override_groups:true/reordering,
#                non-blocking cross-zone CNAME conflict without cross-tenant leaks (D-0067), and
#                zero-downtime detach with materialize:true (specs/021, D-0069; test/groups);
#                Docker must be running
#   multitenancy proves Phase F19 (Multi-tenancy & Granular Permissions) end-to-end: complete
#                multi-tenant HTTP API + MCP matrix (explicit single-view isolation, anti-hijack,
#                record-group permissions, tenants/quotas/tenant_admin, extended token scopes) and
#                real v0.15.0 <-> v0.16.0 fail-closed P2P rolling upgrade & v3 convergence
#                (specs/022, D-0034, D-0070; test/multitenancy); Docker must be running
#   keys         proves Phase F20 (Private Key Management) end-to-end: BIND dnssec-keygen v1.3
#                import across all 5 algorithms (13, 14, 15, 16, 8) + encrypted PKCS#8 + P2P sync
#                + delv/unbound validation, reauth & controlled export (3 formats), D-0053 &
#                multi-tenant isolation, TSIG bind_conf/Base64/If-Match/rotate + live RFC 2136,
#                TLS upload & CSR zero-drop hot-reload across HTTPS/DoH/DoT/DoQ + Pebble ACME
#                renew/keyChange, atomic rotate-master-key across container stop/start, and
#                mandatory zero-leak log scan (specs/020, D-0071; test/keys); Docker must be running
#   generate     proves Phase F21 (Dynamic $GENERATE & On-the-Fly RFC 4470 DNSSEC) end-to-end:
#                real BIND named-checkzone -D parity (d/o/x/X/n/N/offset/width/step/$$), linked_pair
#                with suppress_paired_override & sync_ptr, O(1) IPv6 /64 <= 256 MB RAM & >= 10k QPS
#                (>= 99% <= 5 ms), independent Unbound (AD=1) + BIND delv +vtrace validation on ns1
#                & ns2 (incl. Auto-PTR, wildcards, ENT, CSK & algorithm rollovers), water-torture
#                rate limiting vs pre-signed/LRU answers, BIND import/export + expand_in_xfr AXFR
#                (incl. dnssec-verify), real v0.17.0 (v3) <-> v0.18.0 (v4) P2P rolling upgrade, and
#                zero-leak log scan (specs/023, D-0072; test/generate); Docker must be running
#   navigation   proves Phase F22 (Advanced Navigation: All-mode listing, configurable pagination,
#                lazy Domain Tree /tree*, global RE2 search /search/records <= 150 ms p99) end-to-end
#                in 1 CPU / 256 MB containers: 505 primary zones / 50,000+ records in 1 All+compact
#                call, 25/50/100/250/500/1000/all + UDNS_API_MAX_ALL_ITEMS=50 truncation + cursor
#                compat, lazy /tree* with hosted subzone nesting and >50-sibling cursor pagination,
#                global RE2/wildcard/FQDN/value/group/$GENERATE search with zero-dup overrides and
#                linear ReDoS <= 150 ms p99, multi-tenant views_mode="explicit"/record_rules/D-0067/
#                acme_only 403/zero-oracle isolation, and zero-leak log scan (specs/024, D-0073;
#                test/navigation); Docker must be running
#   zone-certs   proves Phase F23 (Automatic Zone/Record TLS Certificates & PQC Managed Key Vault)
#                end-to-end in 1 CPU / 256 MB containers: [zone, *.zone] 2 simultaneous TXTs in
#                DNSSEC zone + external TXT preservation/cleanup + EAB HS256 + ACME Profiles +
#                ARI RFC 9773 + keyChange + revokeCert + PQC ML-DSA RFC 9881/9964 + per-record
#                cert, iterative (root_hints_file) vs resolvers delegation & CAA ZeroSSL sectigo.com
#                with 0 CA calls, 3-node P2P v5 cluster election/quorum/ETag-304 + real v0.19.1 (v4)
#                <-> v5 rolling upgrade, manual upload/rotate_on_renew/7 PQC vault algs/retention
#                90d-5y-30y, multi-tenant & both modes of keys.*/mcp.* controls, CLI `cert pull`
#                (--once/--watch), and zero-leak scan (specs/025, D-0074; test/zonecerts); Docker
#                must be running
#   fuzz         runs every fuzz target of the repository, FUZZ_SECONDS in all, and fails on an
#                input that breaks one or that never ends (scripts/check-fuzz.sh)
#
# Scripts that web/package.json must define, used above: format:check, lint, typecheck,
# test:coverage, build and test:browser. Dependencies are installed with
# `npm ci --ignore-scripts` when node_modules is missing or older than package-lock.json:
# no install script of a dependency runs.
#
# The network: govulncheck and npm audit query their vulnerability databases; make tools,
# web-deps and the first run download Go modules and npm packages; test downloads
# GO_LINUX_IMAGE the first time (the Linux tests themselves run without network); and
# image-test, with a cold build cache, downloads the base images of the Dockerfile and runs
# go mod download and npm ci inside the build; compare and validate, with a cold build cache, download the
# base image and the packages of test/compare/Dockerfile.
#
# Nothing from outside may make check or check-full say they passed without running their
# steps on the files of the repository (tasks 031, 046 and 052; D-0053, "Limite da verificação
# local"). Two parts, below:
#
#   1. Before any target, while make reads this file, check and check-full run their steps:
#      the line $(shell ...) of the guard starts scripts/check-steps.sh, by fixed text, through
#      scripts/check-env.sh, in a new make that gets only fixed arguments and the environment
#      variables of scripts/check-env.sh. When the answer of that script is missing, make
#      stops there with an error. So an option or a variable that keeps make from running
#      recipes (-n, -t, -q, -o, -i, SHELL...) cannot turn a failing step into an exit code 0:
#      the steps already ran, and failed, before any recipe.
#   2. Refused, naming what was refused, before anything runs:
#      for every target, help included:
#      - any variable set on the command line, in MAKEFLAGS (VAR=value) or by --eval, and every
#        variable under -e (make check CHECK_STEPS=, SHELL=/usr/bin/true, ROOT=..., GO=...),
#        except VERSION, RELEASE_REHEARSAL, IMAGE, IMAGE_PLATFORMS and DATA when every goal is
#        one of help, dist, image, dev-up and dev-down;
#      - the options -e (--environment-overrides) and --eval (-E), and MAKECMDGOALS set in the
#        environment;
#      for every target but help:
#      - the options -i (--ignore-errors), -n (--dry-run, --just-print, --recon), -t (--touch),
#        -q (--question) and -o (--old-file, --assume-old);
#      - MAKE and TOOLS_DIR set in the environment, and a non-empty MAKEFILES.
#      The options are refused also through MAKEFLAGS or GNUMAKEFLAGS.
#
# The guard reads only make itself until the scan of the variables: built-in functions, the
# origin of each variable (which no assignment can fake) and fixed text. Every variable it
# uses afterwards is set with override right before use, which nothing from outside replaces
# (a value set earlier by the command line, --eval or -e was refused by the scan). The other
# variables of this file are set with := or =, which the environment does not replace without
# -e, and -e is refused; IMAGE and IMAGE_PLATFORMS (?=) and VERSION, RELEASE_REHEARSAL and DATA
# (never set here) take the environment too, and only dist, image and dev-down read them.
# Harmless options (-k, -s, -j, -w, -B, -r, -R, -O, -d, -I, -W...) are accepted; the steps of
# check and check-full run in the new make without them.

# --- What may change the steps (tasks 031, 046 and 052) --------------------------------------
# Nothing above this block may set a variable: the scan below takes any variable whose origin
# is "override" for one set by --eval.

# .VARIABLES lists every variable; --eval='undefine .VARIABLES' would hide them all.
ifneq ($(origin .VARIABLES),default)
$(error .VARIABLES is set ($(origin .VARIABLES)): only make sets it. Run make without it)
endif
# The goals come from the command line of make only: MAKECMDGOALS=help, set in the
# environment or on the command line, would make make check look like make help.
ifeq ($(filter default undefined,$(origin MAKECMDGOALS)),)
$(error MAKECMDGOALS is set ($(origin MAKECMDGOALS)): unset it; make takes the goals from its command line)
endif
# GNU make 4 reads --eval (-E) before this file, and marks it here.
ifneq ($(origin -*-eval-flags-*-),undefined)
$(error make --eval is refused: it runs text from the command line before this Makefile. Run the target without it (look for it in MAKEFLAGS and GNUMAKEFLAGS too))
endif
# The names of the loops below: set from outside, the loop would hide them from itself.
ifneq ($(origin udns_guard_variable)$(origin udns_guard_list),undefinedundefined)
$(error udns_guard_variable or udns_guard_list is set: these names belong to the guard of this Makefile. Run make without them)
endif
# -e: the environment replaces the values of this file; make marks such a variable as
# "environment override" (MAKEFLAGS, MFLAGS, MAKELEVEL, or any other set here).
$(foreach udns_guard_list,$(subst $() ,|,$(strip $(foreach udns_guard_variable,$(.VARIABLES),$(if $(findstring environment override,$(origin $(udns_guard_variable))),$(udns_guard_variable))))),$(error make -e is refused ($(subst |, ,$(udns_guard_list)) from the environment): -e lets the environment replace pinned values. Run the target without it (look for it in MAKEFLAGS and GNUMAKEFLAGS too)))
# Variables set on the command line, in MAKEFLAGS (VAR=value) or by --eval (override).
$(foreach udns_guard_list,$(subst $() ,|,$(strip $(sort $(filter-out $(if $(filter-out help dist image dev-up dev-down,$(MAKECMDGOALS)),,VERSION RELEASE_REHEARSAL IMAGE IMAGE_PLATFORMS DATA),$(foreach udns_guard_variable,$(.VARIABLES),$(if $(filter command override,$(origin $(udns_guard_variable))),$(udns_guard_variable))))))),$(error $(subst |, ,$(udns_guard_list)): set on the command line, in MAKEFLAGS or by --eval, which is refused: these variables would change what the steps run. Run the target without them (only dist, image, dev-up and dev-down take VERSION, RELEASE_REHEARSAL, IMAGE, IMAGE_PLATFORMS and DATA)))
# make sets MAKEFLAGS itself, from its options; anything else was refused above.
ifneq ($(origin MAKEFLAGS),file)
$(error MAKEFLAGS is $(origin MAKEFLAGS): make sets it from its options. Run make without setting it)
endif

# From here on, every variable of the guard is set with override right before use.
override SHELL := /bin/sh
override .SHELLFLAGS := -c
override .DEFAULT_GOAL := help

# GNU make (3.81 and 4.x) puts its single-letter options in MAKEFLAGS as a word of letters
# ("ik"), and turns long options into letters (--ignore-errors is i). As getopt reads them,
# after a letter that takes a value (C f I o W E j l O) the rest of the word is the value
# ("-Otarget", "-Iinc"), or the next word when nothing follows a letter whose value is
# required (make 3.81 writes "I inc"). Long options left as they are, and variables (X=1,
# after "--"), are the other words. With -e, MAKEFLAGS from the environment is kept as
# written, so the long names (or a prefix of them, which make accepts) are refused as written.
override make_letters := a b c d e f g h i j k l m n o p q r s t u v w x y z \
	A B C D E F G H I J K L M N O P Q R S T U V W X Y Z
override make_rm_letters = $(if $(2),$(call make_rm_letters,$(subst $(firstword $(2)),,$(1)),$(wordlist 2,99,$(2))),$(1))
override make_required_letters := C f I o W E
# make_parts <word>: the word without its dash, cut before each letter that takes a value,
# after a leading @ ("-kIinc" gives "@k Iinc"; "-Otarget" gives "@ Otarget").
override make_parts = $(subst :, ,@$(subst O,:O,$(subst l,:l,$(subst j,:j,$(subst E,:E,$(subst W,:W,$(subst o,:o,$(subst I,:I,$(subst f,:f,$(subst C,:C,$(patsubst -%,%,$(1))))))))))))
override make_is_option = $(if $(findstring =,$(1)),,$(if $(filter --%,$(1)),,1))
# make_word_letters <word>: the option letters of one word (none for a value or a variable).
override make_word_letters = $(if $(call make_is_option,$(1)),$(foreach p,$(patsubst @%,%,$(firstword $(call make_parts,$(1)))), \
	$(if $(call make_rm_letters,$(p),$(make_letters)),,$(p))))
# make_takes_next <word>: 1 when the next word is the value of the last letter of this one.
override make_takes_next = $(if $(call make_is_option,$(1)),$(if $(filter 2,$(words $(call make_parts,$(1)))), \
	$(if $(filter $(make_required_letters),$(word 2,$(call make_parts,$(1)))),1)))
# make_option_letters <words>,<skip the first word>: every option letter, up to "--".
override make_option_letters = $(if $(filter-out --,$(firstword $(1))),$(if $(2),,$(call make_word_letters,$(firstword $(1)))) \
	$(call make_option_letters,$(wordlist 2,$(words $(1)),$(1)),$(if $(2),,$(call make_takes_next,$(firstword $(1))))))
override make_long_refused := --ignore-errors --dry-run --just-print --recon --touch --question \
	--environment-overrides --eval
override MAKE_OPTION_LETTERS := $(strip $(call make_option_letters,$(MAKEFLAGS),))
override MAKE_REFUSED := $(strip $(foreach o,i n t q e,$(if $(findstring $(o),$(MAKE_OPTION_LETTERS)),-$(o))) \
	$(foreach w,$(filter-out --,$(filter --%,$(MAKEFLAGS))), \
		$(if $(filter $(firstword $(subst =, ,$(w)))%,$(make_long_refused)),$(firstword $(subst =, ,$(w))))))

# Goals other than help: the options of make and the variables of the environment below.
ifneq ($(filter-out help,$(or $(MAKECMDGOALS),help)),)
ifneq ($(MAKE_REFUSED),)
$(error make $(MAKE_REFUSED) is refused: -i ignores failing steps; -n, -t and -q run nothing; -e and --eval let the environment or the command line replace pinned values. Run the target without it (look for it in MAKEFLAGS and GNUMAKEFLAGS too))
endif
ifneq ($(origin MAKE),default)
$(error MAKE is set ($(origin MAKE)) to $(MAKE): unset it; the steps run the make that reads this Makefile)
endif
ifneq ($(strip $(MAKEFILES)),)
$(error MAKEFILES is set to $(MAKEFILES): unset it; no other makefile may change the steps)
endif
ifneq ($(origin TOOLS_DIR),undefined)
$(error TOOLS_DIR is set ($(origin TOOLS_DIR)): unset it; the tools are always those of .tools/ in the repository, installed by make tools)
endif
# The scripts of the guard are named by fixed text, from the folder of this Makefile.
ifeq ($(wildcard scripts/check-env.sh scripts/check-steps.sh scripts/check-make-args.sh),)
$(error run make from the folder of this Makefile (or with make -C <folder>): the guard runs scripts/ of that folder)
endif
# -o never reaches MAKEFLAGS: scripts/check-make-args.sh reads the command line of this make.
override MAKE_OLD_FILE := $(shell exec /bin/sh scripts/check-env.sh /bin/sh scripts/check-make-args.sh "$$PPID" "$${MAKEFLAGS-}" "$${GNUMAKEFLAGS-}" "$${MFLAGS-}")
ifeq ($(MAKE_OLD_FILE),-o)
$(error make -o (--old-file, --assume-old) is refused: it marks a target as done, so the target runs nothing. Run the target without it (look for it in MAKEFLAGS and GNUMAKEFLAGS too; a value that starts a word with -o, such as make -I " -o", is refused as well: write it without that word))
endif
ifneq ($(MAKE_OLD_FILE),none)
$(error the command line of make could not be read (scripts/check-make-args.sh said "$(MAKE_OLD_FILE)"), so -o (--old-file), which runs nothing, could not be excluded)
endif
endif

# The steps of check and check-full, in order. Load and network faults join CHECK_FULL_STEPS in
# the phases that create them (specs/PLAN.md).
override CHECK_STEPS := fmt tidy orphans ignored contract web-format web-lint web-types web-build web-budget licenses compile lint \
	test coverage image-test web-test vuln web-audit secrets build
override CHECK_FULL_STEPS := vuln-full store-norace web-browser containers compare validate crash roles load sync acme backup mcp retention mvp views dot-doh groups multitenancy keys generate navigation zone-certs fuzz

# check and check-full run their steps here, while make reads this file (see above). The
# lines "check: all steps passed" and "check-full: all steps passed" come from
# scripts/check-steps.sh, after every step of the group passed; its answer, on the
# descriptor 3, is the only thing this line reads.
ifneq ($(filter check check-full,$(MAKECMDGOALS)),)
override MAKE_CHECK_ANSWER := $(shell exec /bin/sh scripts/check-env.sh /bin/sh scripts/check-steps.sh '$(MAKE)' check '$(CHECK_STEPS)' $(if $(filter check-full,$(MAKECMDGOALS)),check-full '$(CHECK_FULL_STEPS)') 3>&1 1>&2)
ifneq ($(MAKE_CHECK_ANSWER),udns-check-steps-passed)
$(error $(if $(filter check-full,$(MAKECMDGOALS)),check-full,check) failed: a step failed (FAIL [step] above), or the steps could not run)
endif
endif

# An environment variable must not add folders where make looks for files.
VPATH :=

# Fixed: an environment variable must not replace the programs that the steps run.
GO   := go
NPM  := npm
NODE := node

ROOT      := $(CURDIR)
TOOLS_DIR := $(ROOT)/.tools
CACHE_DIR := $(ROOT)/.cache/check
BIN_DIR   := $(ROOT)/bin
WEB_DIR   := $(ROOT)/web

# The caches of the steps (task 069; docs/development.md, "The caches of the verification").
# CACHED runs a command with the Go cache of the verification, in .cache/check-cache/ of the main
# working tree, which has a limit; every recipe that builds, loads or lints packages uses it.
# make tools does not: the tools are the same in every working tree, and stay in the cache of HOME.
# Node.js would keep the compiled form of npm and of the web tools in TMPDIR for each path that
# they ever had, with no limit. The path is relative to the folder of this file, where the recipes
# start: the name of that folder may have spaces.
CACHED := sh scripts/check-cache.sh
export NODE_DISABLE_COMPILE_CACHE := 1
# With it, the cd of a recipe or of a script could go to another folder.
unexport CDPATH

# Pinned tool versions. Changing a version makes `make tools` install it again.
GOLANGCI_LINT_VERSION := v2.16.0
GOVULNCHECK_VERSION   := v1.11.0
GITLEAKS_VERSION      := v8.30.1

GOLANGCI_LINT := $(TOOLS_DIR)/golangci-lint-$(GOLANGCI_LINT_VERSION)/golangci-lint
GOVULNCHECK   := $(TOOLS_DIR)/govulncheck-$(GOVULNCHECK_VERSION)/govulncheck
GITLEAKS      := $(TOOLS_DIR)/gitleaks-$(GITLEAKS_VERSION)/gitleaks
TOOLS         := $(GOLANGCI_LINT) $(GOVULNCHECK) $(GITLEAKS)

BUILD_PLATFORMS := linux/amd64 linux/arm64

# Image of the Linux tests: the Go of go.mod (scripts/check-tests.sh checks it) on Debian,
# with gcc for the race detector. The digest pins the multi-platform index, so amd64 and
# arm64 hosts get the same build.
GO_LINUX_IMAGE := golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c

# The web steps run only when the interface project exists.
HAS_WEB := $(wildcard $(WEB_DIR)/package.json)

# banner prints the name of a step; fail prints the failing step and a hint, then stops.
# Arguments must not contain commas or double quotes.
banner = printf '\n==> %s\n' '$(1)'
fail   = { printf '\nFAIL [%s] %s\n' "$(1)" "$(2)" >&2; exit 1; }

# go_files lists the Go files Git would version (tracked or new, not ignored, not deleted),
# separated by NUL bytes for safe consumption by xargs -0.
go_files = git ls-files -z --cached --others --exclude-standard -- '*.go' | \
	xargs -0 sh -c 'for f do [ -f "$$f" ] && printf "%s\000" "$$f"; done; exit 0' sh

# The steps of check run one at a time, in the listed order, even with make -j.
.NOTPARALLEL:

.PHONY: help tools hooks check check-full check-selftest clean store-norace containers compare validate crash roles load sync acme backup mcp retention mvp views dot-doh groups multitenancy keys generate navigation zone-certs fuzz \
	dist image dev-up dev-down fmt fmt-fix tidy orphans ignored contract contract-write licenses licenses-write compile lint test coverage image-test vuln vuln-full secrets build \
	web-deps web-format web-lint web-types web-build web-budget web-test web-audit web-browser

help:
	@printf '%s\n' \
		'make tools           install the pinned tools into .tools/' \
		'make hooks           enable the pre-push hook (make check on every commit of a push)' \
		'make check           full local verification, required before sending to main' \
		'make check-full      check plus the long tests (end of each phase)' \
		'make check-selftest  prove that make check and the hook fail on known defects' \
		'make dev-up          start the development group (three servers in Docker)' \
		'make dev-down        stop it; make dev-down DATA=1 also removes its data volumes' \
		'make dist VERSION=0.x.y   release binaries and SHA256SUMS in dist/' \
		'make image VERSION=0.x.y  release image for IMAGE_PLATFORMS, not published' \
		'make fmt-fix         format the Go files with gofmt' \
		'make licenses-write  regenerate cmd/udns-server/licenses/ after a dependency change' \
		'make clean           remove build and coverage output'

# --- Tools ---------------------------------------------------------------------------

tools: $(TOOLS)
	@if [ -n "$(HAS_WEB)" ]; then $(MAKE) --no-print-directory web-deps; fi
	@printf 'tools: installed in %s\n' '$(subst ','\'',$(TOOLS_DIR))'

$(GOLANGCI_LINT):
	GOBIN='$(subst ','\'',$(@D))' $(GO) install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)

$(GOVULNCHECK):
	GOBIN='$(subst ','\'',$(@D))' $(GO) install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)

$(GITLEAKS):
	GOBIN='$(subst ','\'',$(@D))' $(GO) install github.com/zricethezav/gitleaks/v8@$(GITLEAKS_VERSION)

# Quoted: the folder of the repository may have spaces in its name.
hooks:
	@sh '$(subst ','\'',$(ROOT))/scripts/check-env.sh' /bin/sh '$(subst ','\'',$(ROOT))/scripts/install-hooks.sh'

# --- Verification --------------------------------------------------------------------

# The steps of check and check-full ran while make read this file (the guard at the top),
# and printed "check: all steps passed" and "check-full: all steps passed". These recipes
# only stop a check or check-full that make would reach without that run.
check check-full:
	@$(if $(filter udns-check-steps-passed,$(MAKE_CHECK_ANSWER)),:,$(error $@: its steps did not run; run make $@ as a goal))

# Proves, on a scratch copy of the repository, that each defect class makes
# `make check` or `make check-full` fail and that the pre-push hook blocks the push.
# Slow: up to one `make check` per case.
check-selftest: $(TOOLS)
	@sh '$(subst ','\'',$(ROOT))/test/check/selftest.sh'

fmt:
	@$(call banner,fmt: gofmt)
	@git ls-files --error-unmatch Makefile >/dev/null 2>&1 || \
		$(call fail,fmt,git cannot list the files of the repository so no file would be checked)
	@gofmt="$$($(GO) env GOROOT)/bin/gofmt"; \
		out="$$($(go_files) | xargs -0 sh -c 'gofmt=$$1; shift; [ "$$#" -eq 0 ] && exit 0; "$$gofmt" -l -- "$$@"' sh "$$gofmt")" || \
			$(call fail,fmt,gofmt could not parse the files above); \
		if [ -n "$$out" ]; then \
			printf '%s\n' "$$out"; \
			$(call fail,fmt,the Go files above are not formatted; run make fmt-fix); \
		fi

fmt-fix:
	@gofmt="$$($(GO) env GOROOT)/bin/gofmt"; \
		$(go_files) | xargs -0 sh -c 'gofmt=$$1; shift; [ "$$#" -eq 0 ] && exit 0; "$$gofmt" -w -- "$$@"' sh "$$gofmt"

tidy:
	@$(call banner,tidy: go mod tidy -diff)
	@$(CACHED) $(GO) mod tidy -diff || $(call fail,tidy,go.mod or go.sum is not tidy (diff above); run go mod tidy)

orphans:
	@$(call banner,orphans: every Go file is built for a checked platform)
	@$(CACHED) sh scripts/check-go-files.sh || \
		$(call fail,orphans,the Go files above are built by no checked platform or an exception is stale)

ignored:
	@$(call banner,ignored: no file that Git ignores in the source folders)
	@sh scripts/check-ignored.sh || \
		$(call fail,ignored,files that Git ignores are in the source folders (above); version them with an exception or move them out)

contract:
	@$(call banner,contract: openapi.yaml and the JSON that the server embeds)
	@$(CACHED) $(GO) run ./internal/api/contract/contractcheck openapi.yaml internal/api/openapi.json || \
		$(call fail,contract,the contract of the API is not right (above); see docs/api.md)

# Checks openapi.yaml and writes the JSON that the server embeds.
contract-write:
	@$(CACHED) $(GO) run ./internal/api/contract/contractcheck -write openapi.yaml internal/api/openapi.json

licenses: web-deps
	@$(call banner,licenses: third-party licenses and notices)
	@$(CACHED) sh scripts/check-licenses.sh check || \
		$(call fail,licenses,third-party licenses check failed (above); see scripts/licenses/README.md)

# Collects the notices of everything that enters the binary and writes cmd/udns-server/licenses/.
licenses-write: web-build
	@$(CACHED) sh scripts/check-licenses.sh write

# go build compiles every package, not only those that a main package imports; go vet
# type-checks the tests too. Both for each target platform, whatever this machine is.
compile:
	@$(call banner,compile: go build and go vet for $(BUILD_PLATFORMS))
	@for p in $(BUILD_PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; \
		echo "compile: $$os/$$arch"; \
		{ CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch $(CACHED) $(GO) build ./... && \
			CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch $(CACHED) $(GO) vet ./...; } || \
			$(call fail,compile,packages or tests do not compile for $$os/$$arch); \
	done

# The local run covers the files for this machine; each platform run covers the files
# that build only there (such as *_linux.go). --allow-parallel-runners: by default
# golangci-lint refuses to start while another instance holds $TMPDIR/golangci-lint.lock,
# which fails the step when another worktree lints at the same time; the flag only skips
# that lock, and what is checked stays the same.
LINT_RUN := $(CACHED) '$(subst ','\'',$(GOLANGCI_LINT))' run --allow-parallel-runners

lint: $(GOLANGCI_LINT)
	@$(call banner,lint: golangci-lint $(GOLANGCI_LINT_VERSION) for this machine and $(BUILD_PLATFORMS))
	@echo "lint: $$($(GO) env GOOS)/$$($(GO) env GOARCH) (this machine)"; \
		$(LINT_RUN) ./... || $(call fail,lint,golangci-lint reported the problems above on this machine)
	@here="$$($(GO) env GOOS)/$$($(GO) env GOARCH)"; \
	for p in $(BUILD_PLATFORMS); do \
		[ "$$p" = "$$here" ] && continue; \
		os=$${p%/*}; arch=$${p#*/}; \
		echo "lint: $$os/$$arch"; \
		GOOS=$$os GOARCH=$$arch $(LINT_RUN) ./... || \
			$(call fail,lint,golangci-lint reported the problems above for $$os/$$arch); \
	done

test:
	@$(call banner,test: go test -race on this machine and on Linux)
	@$(CACHED) sh '$(subst ','\'',$(ROOT))/scripts/check-tests.sh' '$(subst ','\'',$(CACHE_DIR))' '$(GO_LINUX_IMAGE)'

# The race detector makes SQLite many times slower, so the tests of internal/store try fewer orders
# and steps with it (raceEnabled); here they try all of them, on this machine. The step image-test
# also runs them in this mode, on Linux, but not when the build cache of Docker has its result.
store-norace:
	@$(call banner,store-norace: go test of internal/store without -race)
	@$(CACHED) sh '$(subst ','\'',$(ROOT))/scripts/check-tests.sh' '$(subst ','\'',$(CACHE_DIR))' norace internal/store

coverage:
	@$(call banner,coverage: minimum per package)
	@sh '$(subst ','\'',$(ROOT))/scripts/check-coverage.sh' "$$($(GO) list -m)" \
		'$(subst ','\'',$(CACHE_DIR))/coverage-linux.out' '$(subst ','\'',$(CACHE_DIR))/coverage-local.out' || \
		$(call fail,coverage,coverage below the minimum of specs/002)

# A test that reads a file outside the build context fails here, not in the step test.
image-test:
	@$(call banner,image-test: docker build --target test)
	@sh '$(subst ','\'',$(ROOT))/scripts/check-image.sh' '$(subst ','\'',$(CACHE_DIR))' || \
		$(call fail,image-test,the test stage of the image failed; see the output above)

vuln: $(GOVULNCHECK)
	@$(call banner,vuln: govulncheck $(GOVULNCHECK_VERSION))
	@$(CACHED) '$(subst ','\'',$(GOVULNCHECK))' ./... || $(call fail,vuln,govulncheck found known vulnerabilities or could not run)

# Builds the image of deploy/dev, starts the three servers under a Compose project of its
# own and checks, by running them, the limits of specs/003 and the exit criterion of F0.
# Removes what it created, also on failure or Ctrl-C. See scripts/check-containers.sh.
containers:
	@$(call banner,containers: limits of the containers and exit criterion of F0)
	@$(CACHED) sh '$(subst ','\'',$(ROOT))/scripts/check-containers.sh' '$(subst ','\'',$(CACHE_DIR))' || \
		$(call fail,containers,the containers do not meet specs/003 or the F0 exit criterion; see the output above)

# Nothing of it enters the product (D-0032). See scripts/check-compare.sh.
compare:
	@$(call banner,compare: our answers and the ones of BIND Knot and NSD)
	@$(CACHED) sh '$(subst ','\'',$(ROOT))/scripts/check-compare.sh' '$(subst ','\'',$(CACHE_DIR))' || \
		$(call fail,compare,an answer is not equivalent to the other servers or the comparison could not run; see the output above)

# Nothing of it enters the product. See scripts/check-validate.sh, also for the cases of memory.
validate:
	@$(call banner,validate: signed zones and validators of other projects)
	@$(CACHED) sh '$(subst ','\'',$(ROOT))/scripts/check-validate.sh' '$(subst ','\'',$(CACHE_DIR))' || \
		$(call fail,validate,a validator does not see the signed zones as it should or the step could not run; see the output above)

# Nothing of it enters the product. See scripts/check-crash.sh.
crash:
	@$(call banner,crash: writes interrupted by SIGKILL)
	@$(CACHED) sh '$(subst ','\'',$(ROOT))/scripts/check-crash.sh' '$(subst ','\'',$(CACHE_DIR))' || \
		$(call fail,crash,an interrupted write left something wrong or the interruptions could not be made; see the output above)

# Nothing of it enters the product. See scripts/check-roles.sh.
roles:
	@$(call banner,roles: role matrix from openapi.yaml and proxy security over the network)
	@$(CACHED) sh '$(subst ','\'',$(ROOT))/scripts/check-roles.sh' '$(subst ','\'',$(CACHE_DIR))' || \
		$(call fail,roles,the role matrix proxy security or simultaneous logins check failed; see the output above)

# Nothing of it enters the product. See scripts/check-load.sh.
load:
	@$(call banner,load: DNS and API performance at reference scale in Docker containers)
	@$(CACHED) sh '$(subst ','\'',$(ROOT))/scripts/check-load.sh' '$(subst ','\'',$(CACHE_DIR))' || \
		$(call fail,load,performance or scale goals failed; see the output above)

# Nothing of it enters the product. See scripts/check-sync.sh.
sync:
	@$(call banner,sync: multi-master propagation chaos secret rotation compatibility and D-0012 security)
	@$(CACHED) sh '$(subst ','\'',$(ROOT))/scripts/check-sync.sh' '$(subst ','\'',$(CACHE_DIR))' || \
		$(call fail,sync,synchronization propagation chaos or channel security checks failed; see the output above)

# Nothing of it enters the product. See scripts/check-acme.sh.
acme:
	@$(call banner,acme: Pebble DNS-01 issuance with Certbot and lego plus negative security tests)
	@$(CACHED) sh '$(subst ','\'',$(ROOT))/scripts/check-acme.sh' '$(subst ','\'',$(CACHE_DIR))' || \
		$(call fail,acme,ACME DNS-01 issuance or negative security checks failed; see the output above)

# Nothing of it enters the product. See scripts/check-backup.sh.
backup:
	@$(call banner,backup: encrypted S3 backups full/zone restoration and self-ACME HTTPS issuance)
	@$(CACHED) sh '$(subst ','\'',$(ROOT))/scripts/check-backup.sh' '$(subst ','\'',$(CACHE_DIR))' || \
		$(call fail,backup,backup S3 restoration or self-ACME HTTPS checks failed; see the output above)

# Nothing of it enters the product. See scripts/check-mcp.sh.
mcp:
	@$(call banner,mcp: independent Streamable HTTP MCP client all 73 tools 3 key modes zone-cert privacy and role matrix)
	@$(CACHED) sh '$(subst ','\'',$(ROOT))/scripts/check-mcp.sh' '$(subst ','\'',$(CACHE_DIR))' || \
		$(call fail,mcp,MCP protocol tools or role matrix checks failed; see the output above)

# Nothing of it enters the product. See scripts/check-retention.sh.
retention:
	@$(call banner,retention: specs/004 periods switch restart stuck logs and debug leak scan)
	@$(CACHED) sh '$(subst ','\'',$(ROOT))/scripts/check-retention.sh' '$(subst ','\'',$(CACHE_DIR))' || \
		$(call fail,retention,retention periods switch expiry stuck logs or leak scan failed; see the output above)

# Nothing of it enters the product. See scripts/check-mvp.sh.
mvp:
	@$(call banner,mvp: 5-node full MVP scale rolling upgrade and defensive HTTP security)
	@$(CACHED) sh '$(subst ','\'',$(ROOT))/scripts/check-mvp.sh' '$(subst ','\'',$(CACHE_DIR))' || \
		$(call fail,mvp,MVP scale rolling upgrade or HTTP security checks failed; see the output above)

# Nothing of it enters the product. See scripts/check-views.sh.
views:
	@$(call banner,views: v0.1.0 upgrade 5 views DNSSEC delv/unbound live MMDB reload 3-node sync and RNF-01)
	@$(CACHED) sh '$(subst ','\'',$(ROOT))/scripts/check-views.sh' '$(subst ','\'',$(CACHE_DIR))' || \
		$(call fail,views,views GeoIP DNSSEC multi-node sync or RNF-01 checks failed; see the output above)

# Nothing of it enters the product. See scripts/check-dotdoh.sh.
dot-doh:
	@$(call banner,dot-doh: BIND dig and Knot kdig DoT/DoH proxy views live cert rotation limits and metrics)
	@$(CACHED) sh '$(subst ','\'',$(ROOT))/scripts/check-dotdoh.sh' '$(subst ','\'',$(CACHE_DIR))' || \
		$(call fail,dot-doh,DoT DoH proxy views certificate rotation limits or observability checks failed; see the output above)

# Nothing of it enters the product. See scripts/check-groups.sh.
groups:
	@$(call banner,groups: 200-zone P2P record groups DNSSEC delv/unbound precedence D-0067 isolation and materialize)
	@$(CACHED) sh '$(subst ','\'',$(ROOT))/scripts/check-groups.sh' '$(subst ','\'',$(CACHE_DIR))' || \
		$(call fail,groups,record groups 200-zone P2P DNSSEC precedence isolation or materialize checks failed; see the output above)

# Nothing of it enters the product. See scripts/check-multitenancy.sh.
multitenancy:
	@$(call banner,multitenancy: F19 HTTP+MCP multi-tenant matrix and real v0.15.0 <-> v0.16.0 fail-closed P2P rolling upgrade)
	@$(CACHED) sh '$(subst ','\'',$(ROOT))/scripts/check-multitenancy.sh' '$(subst ','\'',$(CACHE_DIR))' || \
		$(call fail,multitenancy,multi-tenancy matrix or v0.15.0->v0.16.0 fail-closed P2P rolling upgrade failed; see the output above)

# Nothing of it enters the product. See scripts/check-keys.sh.
keys:
	@$(call banner,keys: F20 BIND 5-alg import zero-drop TLS/DoQ/ACME keyChange master-key rotation and zero-leak scan)
	@$(CACHED) sh '$(subst ','\'',$(ROOT))/scripts/check-keys.sh' '$(subst ','\'',$(CACHE_DIR))' || \
		$(call fail,keys,F20 private key management E2E suite failed; see the output above)

# Nothing of it enters the product. See scripts/check-generate.sh.
generate:
	@$(call banner,generate: F21 BIND parity linked_pair IPv6 /64 O(1) RFC 4470 Unbound/delv water-torture XFR and v3-v4 sync)
	@$(CACHED) sh '$(subst ','\'',$(ROOT))/scripts/check-generate.sh' '$(subst ','\'',$(CACHE_DIR))' || \
		$(call fail,generate,F21 dynamic GENERATE and RFC 4470 DNSSEC E2E suite failed; see the output above)

# Nothing of it enters the product. See scripts/check-navigation.sh.
navigation:
	@$(call banner,navigation: F22 500-zone All pagination lazy /tree global RE2 search <= 150ms p99 isolation and zero-leak)
	@$(CACHED) sh '$(subst ','\'',$(ROOT))/scripts/check-navigation.sh' '$(subst ','\'',$(CACHE_DIR))' || \
		$(call fail,navigation,F22 advanced navigation pagination tree search or isolation E2E suite failed; see the output above)

# Nothing of it enters the product. See scripts/check-zone-certs.sh.
zone-certs:
	@$(call banner,zone-certs: F23 ACME DNS-01 PQC ML-DSA iterative delegation 3-node P2P v5 rolling v4-v5 cert pull and zero-leak)
	@$(CACHED) sh '$(subst ','\'',$(ROOT))/scripts/check-zone-certs.sh' '$(subst ','\'',$(CACHE_DIR))' || \
		$(call fail,zone-certs,F23 zone certificates PQC vault P2P v5 cert pull or zero-leak E2E suite failed; see the output above)

# Fixed here, for all the targets together: see "Long fuzzing" in docs/development.md for why it is
# this long, and for how to run it longer.
FUZZ_SECONDS := 900

fuzz:
	@$(call banner,fuzz: every fuzz target for $(FUZZ_SECONDS) seconds in all)
	@$(CACHED) sh '$(subst ','\'',$(ROOT))/scripts/check-fuzz.sh' '$(subst ','\'',$(CACHE_DIR))' $(FUZZ_SECONDS) || \
		$(call fail,fuzz,a fuzz target failed; commit the input that it wrote together with the fix)

# D-0053: check-full also fails for a vulnerable package that is only imported.
vuln-full: $(GOVULNCHECK)
	@$(call banner,vuln-full: govulncheck $(GOVULNCHECK_VERSION) -scan package)
	@$(CACHED) '$(subst ','\'',$(GOVULNCHECK))' -scan package ./... || \
		$(call fail,vuln-full,an imported package has known vulnerabilities or govulncheck could not run)

secrets: $(GITLEAKS)
	@$(call banner,secrets: gitleaks $(GITLEAKS_VERSION))
	@sh '$(subst ','\'',$(ROOT))/scripts/check-secrets.sh' '$(subst ','\'',$(GITLEAKS))' || $(call fail,secrets,possible secret found or scan failed)

build:
	@$(call banner,build: $(BUILD_PLATFORMS))
	@for p in $(BUILD_PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; \
		echo "build: $$os/$$arch"; \
		mkdir -p -- '$(subst ','\'',$(BIN_DIR))/'$$os-$$arch; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch $(CACHED) $(GO) build -trimpath -o '$(subst ','\'',$(BIN_DIR))/'$$os-$$arch/ ./... || \
			$(call fail,build,compilation failed for $$os/$$arch); \
	done

clean:
	rm -rf -- '$(subst ','\'',$(CACHE_DIR))' '$(subst ','\'',$(BIN_DIR))'

# --- Web interface (only when web/package.json exists) -------------------------------

web-deps:
	@if [ -n "$(HAS_WEB)" ]; then \
		if [ ! -f '$(subst ','\'',$(WEB_DIR))/node_modules/.package-lock.json' ] || \
			[ '$(subst ','\'',$(WEB_DIR))/package-lock.json' -nt '$(subst ','\'',$(WEB_DIR))/node_modules/.package-lock.json' ]; then \
			$(call banner,web-deps: npm ci --ignore-scripts); \
			cd -- '$(subst ','\'',$(WEB_DIR))' && $(NPM) ci --ignore-scripts --prefer-offline --no-audit || \
				$(call fail,web-deps,npm ci failed); \
		fi; \
	fi

web-format: web-deps
	@if [ -n "$(HAS_WEB)" ]; then \
		$(call banner,web-format: npm run format:check); \
		cd -- '$(subst ','\'',$(WEB_DIR))' && $(NPM) run format:check || \
			$(call fail,web-format,files not formatted by Prettier; run npm run format in web/); \
	fi

web-lint: web-deps
	@if [ -n "$(HAS_WEB)" ]; then \
		$(call banner,web-lint: npm run lint); \
		cd -- '$(subst ','\'',$(WEB_DIR))' && $(NPM) run lint || $(call fail,web-lint,ESLint reported the problems above); \
	fi

web-types: web-deps
	@if [ -n "$(HAS_WEB)" ]; then \
		$(call banner,web-types: npm run typecheck); \
		cd -- '$(subst ','\'',$(WEB_DIR))' && $(NPM) run typecheck || $(call fail,web-types,tsc reported type errors); \
	fi

web-build: web-deps
	@if [ -n "$(HAS_WEB)" ]; then \
		$(call banner,web-build: npm run build); \
		cd -- '$(subst ','\'',$(WEB_DIR))' && $(NPM) run build || $(call fail,web-build,interface build failed); \
	fi

# The budget test skips itself when web/dist is missing; here, after web-build, a skip
# means that the budget was not checked, and fails.
web-budget:
	@if [ -n "$(HAS_WEB)" ]; then \
		$(call banner,web-budget: TestFirstLoadBudget); \
		rc=0; out="$$($(CACHED) $(GO) test -count=1 -v -run '^TestFirstLoadBudget$$' ./web 2>&1)" || rc=$$?; \
		printf '%s\n' "$$out"; \
		[ "$$rc" -eq 0 ] || $(call fail,web-budget,TestFirstLoadBudget failed; see the output above); \
		printf '%s\n' "$$out" | grep -q -- '--- PASS: TestFirstLoadBudget' || \
			$(call fail,web-budget,TestFirstLoadBudget did not run (skipped or missing) so the first-access budget was not checked); \
	fi

web-test: web-deps
	@if [ -n "$(HAS_WEB)" ]; then \
		$(call banner,web-test: npm run test:coverage); \
		rm -f -- '$(subst ','\'',$(WEB_DIR))/coverage/coverage-summary.json'; \
		(cd -- '$(subst ','\'',$(WEB_DIR))' && $(NPM) run test:coverage) || $(call fail,web-test,interface tests failed); \
		$(NODE) '$(subst ','\'',$(ROOT))/scripts/check-web-coverage.mjs' '$(subst ','\'',$(WEB_DIR))/coverage/coverage-summary.json' || \
			$(call fail,web-test,interface coverage below the minimum of specs/002); \
	fi

web-audit: web-deps
	@if [ -n "$(HAS_WEB)" ]; then \
		$(call banner,web-audit: npm audit); \
		cd -- '$(subst ','\'',$(WEB_DIR))' && $(NPM) audit --audit-level=low || \
			$(call fail,web-audit,npm audit found known vulnerabilities or could not run); \
	fi

# Needs Google Chrome, or CHROME_PATH pointing to Chrome or Chromium. Without them the
# step fails: it is never skipped.
web-browser: web-deps
	@if [ -n "$(HAS_WEB)" ]; then \
		$(call banner,web-browser: npm run test:browser); \
		cd -- '$(subst ','\'',$(WEB_DIR))' && $(NPM) run test:browser || \
			$(call fail,web-browser,the browser test failed (it needs Google Chrome or CHROME_PATH); see the output above); \
	fi

# --- Development group (deploy/dev) ---------------------------------------------------

# Compose reads .env and .env.local; dev-up creates .env.local with test secrets when it
# does not exist (mode 0600, values never printed). See scripts/dev-group.sh.
dev-up:
	@sh '$(subst ','\'',$(ROOT))/scripts/dev-group.sh' up

dev-down:
	@sh '$(subst ','\'',$(ROOT))/scripts/dev-group.sh' down $(if $(DATA),data,)

# --- Artifacts of a version (D-0050) ----------------------------------------------------

# Built from a clean copy of HEAD, without any shared cache and with only the environment variables
# of scripts/check-env.sh (scripts/release.sh). The working tree must have no changes and HEAD must
# be in origin/main (RELEASE_REHEARSAL=1 builds anyway, for a local rehearsal, and says so: the
# version becomes <version>-rehearsal and dist writes to dist/rehearsal/).
# Nothing is published and the image name is never looked up in a registry (only the pinned
# base images may be downloaded): the tag, the release and the push of the image are done by
# hand. Quoted: the folder of the repository may have spaces in its name.
IMAGE           ?= tmsoftbrasil/udns-server
IMAGE_PLATFORMS ?= linux/amd64,linux/arm64

dist:
	@$(call banner,dist: binaries of version $(VERSION) for Linux amd64 and arm64)
	@RELEASE_REHEARSAL='$(RELEASE_REHEARSAL)' sh '$(subst ','\'',$(ROOT))/scripts/release.sh' dist '$(subst ','\'',$(VERSION))' dist

image:
	@$(call banner,image: $(IMAGE):$(VERSION) for $(IMAGE_PLATFORMS))
	@RELEASE_REHEARSAL='$(RELEASE_REHEARSAL)' sh '$(subst ','\'',$(ROOT))/scripts/release.sh' image '$(subst ','\'',$(VERSION))' \
		'$(subst ','\'',$(IMAGE))' '$(subst ','\'',$(IMAGE_PLATFORMS))'
