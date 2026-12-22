#!/bin/sh
# Keeps the Docker build cache records that demonstrably belong to udns-server
# within 1.5 GiB (P-06 / task 110). Runs at the end of each `make check` /
# `make check-full` group from scripts/check-steps.sh.
set -eu

unset CDPATH

# In MiB (1.5 GiB). See "The caches of the verification" in docs/development.md.
limit=1536

case $0 in
*/*) root=$(cd "${0%/*}/.." && pwd -P) ;;
*) root=$(cd .. && pwd -P) ;;
esac

if ! command -v docker >/dev/null 2>&1; then
	exit 0
fi

cache=$(sh "$root/scripts/check-cache.sh" -dir)
out=$root/.cache/check
mkdir -p "$out"
(cd "$root" && GOOS='' GOARCH='' GOFLAGS='' CGO_ENABLED=0 GOCACHE="$cache/tool" \
	go build -trimpath -buildvcs=false -o "$out/dockercache" ./test/check/dockercache) || {
	echo "check-docker-cache: test/check/dockercache does not build" >&2
	exit 1
}
exec "$out/dockercache" -limit "$limit"
