#!/bin/sh
# Step [image-test] of `make check` (task 031): builds the stage `test` of the Dockerfile,
# which runs go vet and the Go tests inside the image build, with only the files of the
# build context (.dockerignore). A test that reads a file the context leaves out passes on
# this machine and in the Linux container of the step [test], which see the whole
# repository, and fails here, as it would fail `make image` and `make dev-up`.
#
# Usage: scripts/check-image.sh <output dir>
#
# The build uses the builder of the current Docker context, as scripts/release.sh does, and
# exports nothing (--output type=cacheonly): no image is created, so nothing is named,
# nothing is left behind and runs of other worktrees at the same time never collide. Only
# the build cache of Docker keeps the layers, shared by every build; nothing here prunes it.
# Its output goes to <output dir>/image-test.log and is printed when the build fails.
# Docker must be running: without it the step fails, it is never skipped.
set -eu

if [ "$#" -ne 1 ]; then
	echo "usage: $0 <output dir>" >&2
	exit 2
fi
out=$1

root=$(git rev-parse --show-toplevel)
cd "$root"
mkdir -p "$out"
log=$out/image-test.log
rm -f "$log"

if ! command -v docker >/dev/null 2>&1; then
	echo "image-test: docker not found: install Docker; make check builds the test stage of the image" >&2
	exit 1
fi
if ! docker info >/dev/null 2>&1; then
	echo "image-test: Docker is not running (docker info failed): start Docker and run make check again" >&2
	exit 1
fi
builder=$(docker context show)

echo "image-test: docker build --target test with the builder $builder (output in $log)"
start=$(date +%s)
if ! docker buildx build --builder "$builder" --target test --output type=cacheonly \
	--progress plain --file "$root/Dockerfile" "$root" >"$log" 2>&1; then
	cat "$log"
	echo "" >&2
	echo "image-test: the test stage of the image failed (output above). A test that passes in the step [test]" \
		"and fails here usually reads a file that .dockerignore or the COPY lines of the Dockerfile leave out" >&2
	exit 1
fi
# The result lines of go test, from the build output. When the build context and the
# Dockerfile are the same as in an earlier build that passed, the stage comes from the
# build cache and the tests do not run again.
results=$(grep -E '^#[0-9]+ [0-9.]+ (ok|---|FAIL|PASS)' "$log" || true)
if [ -n "$results" ]; then
	printf '%s\n' "$results" | sed 's/^#[0-9]* [0-9.]* /  /'
	echo "image-test: the test stage was built in $(($(date +%s) - start)) s"
else
	echo "image-test: the test stage passed, from the build cache: the same files passed before ($(($(date +%s) - start)) s)"
fi
