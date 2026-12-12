#!/bin/sh
# Step [containers] of `make check-full`: proves, by running them, the limits of the
# containers (specs/003, "Em contêiner") and the exit criterion of phase F0 (specs/PLAN.md).
#
# Usage: scripts/check-containers.sh <output dir>
#
# Runs TestContainers of test/containers, compiled once into <output dir>, with
# CHECK_CONTAINERS=1. The test builds the image and starts the three servers of deploy/dev
# under its own Compose project (udnscheck<random>), image (udns-server-check:<project>)
# and ports chosen by Docker, so it never touches a development group that is running.
# It removes everything it created when it ends, also after a failure or Ctrl-C.
# Docker must be running.
set -eu

if [ "$#" -ne 1 ]; then
	echo "usage: $0 <output dir>" >&2
	exit 2
fi
out=$1

root=$(git rev-parse --show-toplevel)
cd "$root"
mkdir -p "$out"
bin=$out/containers.test

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
	echo "containers: Docker is not running (docker info failed)" >&2
	exit 1
fi

go test -c -o "$bin" ./test/containers || exit 1

# A test that does not exist would make the run pass without checking anything.
if [ "$("$bin" -test.list '^TestContainers$')" != TestContainers ]; then
	echo "containers: TestContainers not found in test/containers" >&2
	exit 1
fi

# The test stops itself after 30 minutes and cleans up; the timeout of the binary, which
# would skip the cleanup, is longer. The working directory of a test binary is its
# package folder.
cd "$root/test/containers"
CHECK_CONTAINERS=1 "$bin" -test.run '^TestContainers$' -test.v -test.count=1 -test.timeout 40m
