#!/bin/sh
# Step [licenses] of `make check` and `make licenses-write` (task 132).
#
# Usage:
#   scripts/check-licenses.sh check
#   scripts/check-licenses.sh write
#
# Collects every license and notice of what enters the Linux amd64 and arm64 binaries
# (Go standard library, Go modules, embedded data files and npm packages bundled into
# web/dist) and compares them with cmd/udns-server/licenses/linux_<arch>.txt (check)
# or regenerates those files (write). Fails if any dependency has no known license or
# has a license incompatible with Apache-2.0.
set -eu

case $#:${1-} in
1:check | 1:write) mode=$1 ;;
*)
	echo "usage: $0 check|write" >&2
	exit 2
	;;
esac

case $0 in
*/*) root=$(cd "${0%/*}/.." && pwd -P) ;;
*) root=$(cd .. && pwd -P) ;;
esac
cd "$root"

if [ ! -d "$root/web/dist" ]; then
	echo "licenses: web/dist is missing; run make web-build first" >&2
	exit 1
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'rm -rf "$work"; exit 130' INT TERM

node "$root/scripts/licenses/bundle.mjs" "$root/web" "$work/bundle.json"
go run ./scripts/licenses "$mode" "$work/bundle.json"
