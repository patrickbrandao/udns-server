# Third-party licenses and notices

`scripts/licenses` collects every license and notice of everything that actually enters the `udns-server` binary for
each release platform (`linux/amd64` and `linux/arm64`), and refuses anything that has no known license or uses a
license incompatible with Apache-2.0.

## What is collected

- The license of `udns-server` itself (`LICENSE`).
- Every Go package linked into `./cmd/udns-server` for `linux/amd64` and `linux/arm64` (`go list -deps -json`),
  including the Go standard library, its `vendor/` modules and third-party Go modules.
- Third-party data embedded in the binary: every embedded file outside `web/dist/` and `cmd/udns-server/licenses/`
  must either have `<name>.LICENSE.txt` beside it (such as `internal/auth/rules/common_passwords.LICENSE.txt` and
  `internal/auth/rules/nfc.LICENSE.txt`) or be listed as project-owned in `ours` (`rules.go`).
- Every npm module that actually reaches `web/dist/` (`bundle.mjs` builds the interface in memory with Vite and
  verifies the SHA-256 of every file in `web/dist/`).
- License files (`LICENSE`, `COPYING`, `NOTICE`, `PATENTS`, ...) and notices in the comments of compiled source files.

## Commands

- `make licenses` (run automatically as part of `make check`): verifies that every component has an accepted license
  and that `cmd/udns-server/licenses/linux_amd64.txt` and `cmd/udns-server/licenses/linux_arm64.txt` match what enters
  the binary.
- `make licenses-write`: regenerates `cmd/udns-server/licenses/linux_amd64.txt` and
  `cmd/udns-server/licenses/linux_arm64.txt` after updating dependencies or embedded files. Review the diff and commit
  the updated files.

## Rules

- `rules.go` defines `accepted` (licenses compatible with Apache-2.0), `reviewed` (files or notices with extra text or
  omissions reviewed by a human, pinned by SHA-256 where needed) and `ours` (embedded files created by this project).
- Unused entries in `reviewed` or `ours` fail the check so stale exceptions are removed automatically.
- `texts/` holds the canonical license texts used to recognize license files and notices.
