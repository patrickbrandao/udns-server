# Development checks

Every change is verified locally before it reaches `main`. There is no CI service: one command runs every check, and
a Git hook runs it before each push.

## Requirements

- Go, at the version in `go.mod` (an older Go downloads it on its own through `GOTOOLCHAIN=auto`)
- Node.js and npm, once the web interface exists in `web/`
- Git and network access: Go modules, npm packages and the vulnerability databases are downloaded

## Commands

| Command | What it does |
|---|---|
| `make tools` | Installs the pinned tools into `.tools/` and the `web/` dependencies, inside the repository |
| `make hooks` | Enables `.githooks/`: `pre-push` runs `make check` and blocks the push if it fails |
| `make check` | Runs every check below; required before sending a change to `main` |
| `make check-full` | `make check` plus the long tests; run at the end of each phase and before each release |
| `make check-selftest` | Proves that `make check` fails for each kind of defect and that the hook blocks the push |
| `make fmt-fix` | Formats the Go files with gofmt |
| `make clean` | Removes `bin/` and `.cache/check/` |

`make check` installs missing tools by itself, so `make tools` is optional. The long tests of `make check-full` are
comparison with other DNS servers, long fuzzing, load and network faults; later phases add them. `make check-selftest`
works on a scratch copy and never changes the repository.

## What `make check` runs

The steps run in this order and stop at the first failure, with a line `FAIL [step] reason`.

| Step | Checks |
|---|---|
| `fmt` | gofmt on every Go file that Git would version |
| `web-format` | `npm run format:check` (Prettier) |
| `lint` | golangci-lint, configured in `.golangci.yml` |
| `web-lint` | `npm run lint` (ESLint) |
| `web-types` | `npm run typecheck` (tsc) |
| `web-build` | `npm run build`, output in `web/dist/`, embedded by the Go package `web` |
| `test` | `go test -race -shuffle=on` on every package, with a coverage profile |
| `coverage` | minimum coverage per package: 90% or 70%, see below |
| `web-test` | `npm run test:coverage`, then at least 70% of statements in `web/coverage/coverage-summary.json` |
| `vuln` | govulncheck: known vulnerabilities in code paths that the project calls |
| `web-audit` | `npm audit`: a vulnerability of any severity fails |
| `secrets` | gitleaks on the files that Git would version and on the Git history of `HEAD` |
| `build` | binaries for Linux amd64 and arm64 in `bin/linux-amd64/` and `bin/linux-arm64/` |

The `web-*` steps run only when `web/package.json` exists.

The coverage minimum is 90% in `internal/dns`, `internal/dnssec`, `internal/server`, `internal/store`, `internal/sync`
and `internal/auth`, including their subpackages, and 70% in every other package. A package without tests counts as 0%
covered. A package without statements, such as one with only constants, is
skipped.

## Pinned tools

The versions are set at the top of the `Makefile`. Changing one makes the next run install it.

| Tool | Version |
|---|---|
| golangci-lint | v2.16.0 |
| govulncheck | v1.11.0 |
| gitleaks | v8.30.1 |

gofmt comes with the Go toolchain of `go.mod`. Prettier, ESLint, TypeScript and the test runner are pinned in
`web/package-lock.json`.

## When a step fails

- **fmt:** run `make fmt-fix`.
- **lint:** fix the code. When a finding is wrong, silence that line with `//nolint:<linter> // <reason>`; a directive
  without a linter name or a reason is itself reported.
- **coverage:** add tests. The table printed by the step shows the coverage and the minimum of each package.
- **vuln** or **web-audit:** update the affected dependency.
- **secrets:** remove the secret from the file and replace it, since it may already have leaked. If the finding is a
  false positive, add the fingerprint printed by gitleaks to `.gitleaksignore`, or mark the line with a
  `gitleaks:allow` comment. Test vectors made of counting bytes (`000102…`, `0123456789abcdef`, `AAECAwQF…`) are
  allowed by `scripts/gitleaks.toml`; prefer them for fake keys in tests.

The hook can be skipped with `git push --no-verify`. Don't: a change that fails `make check` must not reach `main`.
