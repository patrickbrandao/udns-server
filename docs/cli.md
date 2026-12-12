# Command line

The `udns-server` binary holds the server and its command line tools.

```text
udns-server <command> [options]
```

Every command prints text by default, or JSON with `--json` where supported. Exit codes:

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | failure |
| 2 | incorrect usage, such as an unknown command or option |

Run `udns-server help` for the list of commands, and `udns-server <command> -h` for the options of one.

## version

Shows the version, the commit, the commit date, the Go version and the platform of the binary. The date is the date
of the commit the binary was built from, in UTC, so the same commit always reports the same date.

```console
$ udns-server version
udns-server 0.0.1
commit:   4f2c1d0e9b8a7f6e5d4c3b2a1f0e9d8c7b6a5f4e
date:     2026-12-11T12:00:00Z
go:       go1.27.5
platform: linux/amd64
```

With `--json`, the same fields are printed as one line of JSON, shown here indented:

```json
{
  "version": "0.0.1",
  "commit": "4f2c1d0e9b8a7f6e5d4c3b2a1f0e9d8c7b6a5f4e",
  "date": "2026-12-11T12:00:00Z",
  "go": "go1.27.5",
  "platform": "linux/amd64"
}
```

A binary built without release metadata reports version `dev`. Its commit and date come from the Git data recorded
by the Go toolchain: the commit, with `-dirty` appended when the working tree had changes, and the commit date. Without
Git data, both are `unknown`.

## Building from source

Requires the Go version in `go.mod`. Binaries are static and built without cgo:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o bin/udns-server ./cmd/udns-server
```

Release builds inject the version, the commit and the commit date in UTC:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath \
  -ldflags "-s -w -X main.version=0.0.1 -X main.commit=$(git rev-parse HEAD) \
    -X main.date=$(TZ=UTC0 git log -1 --date=format-local:%Y-%m-%dT%H:%M:%SZ --format=%cd)" \
  -o bin/udns-server ./cmd/udns-server
```
