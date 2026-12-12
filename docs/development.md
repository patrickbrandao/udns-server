# Development checks

Every change is verified locally before it reaches `main`. There is no CI service: one command runs every check, and
a Git hook runs it on the pushed commits before each push.

## Requirements

- Go, at the version in `go.mod` (an older Go downloads it on its own through `GOTOOLCHAIN=auto`)
- Node.js and npm, once the web interface exists in `web/`
- Docker, running: `make check` runs the Go tests on Linux in a container. Without Docker the check fails; it is never
  skipped
- Google Chrome, for `make check-full` (or `CHROME_PATH` pointing to Chrome or Chromium)
- Git and network access: Go modules, npm packages, the Linux test image (first use only) and the vulnerability
  databases are downloaded

## Commands

| Command | What it does |
|---|---|
| `make tools` | Installs the pinned tools into `.tools/` and the `web/` dependencies, inside the repository |
| `make hooks` | Enables `.githooks/`: `pre-push` runs `make check` on the pushed commits and blocks the push if it fails |
| `make check` | Runs every check below; required before sending a change to `main` |
| `make check-full` | `make check` plus the long tests; run at the end of each phase and before each release |
| `make check-selftest` | Proves that each check fails on the defect it must catch, and that the hook blocks the push |
| `make fmt-fix` | Formats the Go files with gofmt |
| `make clean` | Removes `bin/` and `.cache/check/` |

`make check` installs missing tools by itself, so `make tools` is optional. `make check-selftest` works on a scratch
copy and never changes the repository.

## What `make check` runs

The steps run in this order and stop at the first failure, with a line `FAIL [step] reason`.

| Step | Checks |
|---|---|
| `fmt` | gofmt on every Go file that Git would version |
| `tidy` | `go mod tidy -diff`: `go.mod` and `go.sum` must already be tidy |
| `web-format` | `npm run format:check` (Prettier) |
| `web-lint` | `npm run lint` (ESLint) |
| `web-types` | `npm run typecheck` (tsc) |
| `web-build` | `npm run build`, output in `web/dist/`, embedded by the Go package `web` |
| `web-budget` | `TestFirstLoadBudget` must run and pass: at most 500 KB compressed on the first access (specs/011, RNF-01). A skipped test fails the step |
| `compile` | `go build ./...` and `go vet ./...` for Linux amd64 and arm64: every package compiles, including those that no `main` imports, and so do the tests |
| `lint` | golangci-lint, configured in `.golangci.yml`, three times: for this machine, for Linux amd64 and for Linux arm64. A file built only on Linux (`*_linux.go`, `//go:build linux`) is linted too |
| `test` | `go test -race -shuffle=on` on every package, with a coverage profile, on this machine and, at the same time, on Linux in a container. Fails as `[test]` (this machine) or `[test-linux]` |
| `coverage` | minimum coverage per package, measured on Linux: 90% or 70%, see below |
| `web-test` | `npm run test:coverage`, then at least 70% of statements in `web/coverage/coverage-summary.json` |
| `vuln` | govulncheck: known vulnerabilities in code paths that the project calls |
| `web-audit` | `npm audit`: a vulnerability of any severity fails |
| `secrets` | gitleaks on the files that Git would version and on the Git history of `HEAD` |
| `build` | binaries for Linux amd64 and arm64 in `bin/linux-amd64/` and `bin/linux-arm64/` |

The `web-*` steps run only when `web/package.json` exists. The npm dependencies are installed with
`npm ci --ignore-scripts`: no install script of a dependency runs.

`make check-full` runs `make check`, then:

| Step | Checks |
|---|---|
| `vuln-full` | `govulncheck -scan package`: a known vulnerability in any imported package fails, even when the code does not reach it (D-0053) |
| `web-browser` | `npm run test:browser` in `web/`: the built interface in Google Chrome (content security policy, accessibility, layout, keyboard) |

Comparison with other DNS servers, long fuzzing, load and network faults join `make check-full` in later phases.

### Tests on Linux

The product runs only on Linux, so the Go tests also run there, in a container of the image `GO_LINUX_IMAGE` set in
the `Makefile` (the official `golang` image at the Go version of `go.mod`, pinned by digest, with gcc for the race
detector). The container:

- runs on the native architecture of the Docker engine (`linux/arm64` on Apple silicon, `linux/amd64` on most PCs);
  the other architecture is covered by the `compile` and `lint` steps;
- mounts the repository read-only and the local Go module cache read-only, with `GOPROXY=off` and no network: the
  tests never download anything;
- keeps the Go build cache in the Docker volume `udns-server-check-gocache-<uid>`, so later runs are fast;
- runs as an unprivileged user (your uid and gid), so tests of file permissions behave as in production.

The image is downloaded on first use. If Docker is not running, the step fails with
`FAIL [test-linux] Docker is not running`.

### Coverage

The minimum is 90% in `internal/dns`, `internal/dnssec`, `internal/server`, `internal/store`, `internal/sync` and
`internal/auth`, including their subpackages, and 70% in every other package. It is measured on Linux: every file
that Linux builds counts with its Linux coverage, and a file that Linux does not build (such as `*_darwin.go`) counts
with its coverage on this machine. The table printed by the step says `linux+local` for packages that have such
files. A package without tests counts as 0% covered, so a package whose files all build only on Linux cannot escape
the minimum. A package without statements, such as one with only constants, is skipped.

## The pre-push hook

`make hooks` sets `core.hooksPath` to `.githooks`. Before each push, the hook:

1. checks out each pushed commit in a clean temporary copy (a shared clone, which reuses the objects of the
   repository, the tools in `.tools/`, the Go caches and the npm cache);
2. runs `make check` there, on the commit alone, and blocks the push if it fails.

So uncommitted changes and untracked files never make a push pass: a commit that only compiles with a file you forgot
to add is blocked. `git push origin other:main` checks `other`, not `HEAD`. The hook adds the time of a fresh
`npm ci` (a few seconds) to `make check`.

| Pushed ref | What the hook does |
|---|---|
| a branch, created or updated | `make check` on the commit, once per distinct commit |
| `main`, rewritten (forced push) | blocks: the history of `main` is never rewritten |
| `main`, deleted | blocks |
| another branch, deleted | allows |
| a tag on a commit already in `<remote>/main` | allows without a new check: the commit was checked when it was sent to `main` |
| any other tag | `make check` on the tagged commit |
| a tag, deleted | allows |
| anything else (notes, other namespaces) | blocks |

Never skip the hook with `git push --no-verify`: a change that fails `make check` must not reach `main`.

## Pinned tools

The versions are set at the top of the `Makefile`. Changing one makes the next run install it.

| Tool | Version |
|---|---|
| golangci-lint | v2.16.0 |
| govulncheck | v1.11.0 |
| gitleaks | v8.30.1 |
| Linux test image | `golang:1.27.5-trixie`, pinned by digest |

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
- **secrets:** remove the secret from the file and replace it, since it may already have leaked. If the finding is a
  false positive, add the fingerprint printed by gitleaks to `.gitleaksignore` (a common file), or mark the line with
  a `gitleaks:allow` comment.

### Fake keys in tests

Prefer fake keys that gitleaks does not report at all: short or low-entropy values, such as `test-secret-1` or a
repeated character, or values computed in the test (`bytes.Repeat`, `strings.Repeat`, or counting bytes generated
with a loop). `scripts/gitleaks.toml` allows only the fake keys that the tests already had, and only where they are:
the rule `generic-api-key`, files ending in `_test.go`, and each value matched whole. A real key that contains a
counting sequence (`0123456789abcdef`, `fedcba9876543210`, `AAECAwQF…`), or any token of another rule, is reported
everywhere.
