#!/bin/sh
# Artifacts of a version (specs/003, "Versões"; D-0050). Nothing is published here.
#
# Usage:
#   scripts/release.sh dist  <version> <output dir>
#   scripts/release.sh image <version> <image name> <platforms>
#
# dist writes <output dir>/udns-server_<version>_linux_amd64, ..._linux_arm64 and
# SHA256SUMS. image builds <image name>:<version> for the platforms (comma-separated, such
# as linux/amd64,linux/arm64) with docker buildx and loads it into the local image store.
#
# Both refuse a version outside 0.x.y and a working tree with uncommitted changes or
# untracked files, and build from a clean copy of HEAD (a shared clone under .cache/), so
# that ignored files of the working tree (go.work, web/dist, .env.local) never take part.
# The binaries carry the version, the commit and the commit date in UTC (docs/cli.md):
#
#   -ldflags "-s -w -buildid= -X main.version=<version> -X main.commit=<commit> -X main.date=<date>"
#
# They are static (CGO_ENABLED=0), built with -trimpath and with the Go toolchain of go.mod,
# so two runs on the same commit give identical files. The image gets the same values as
# build arguments of the Dockerfile.
set -eu

usage() {
	echo "usage: $0 dist <version> <output dir> | $0 image <version> <image name> <platforms>" >&2
	exit 2
}

[ "$#" -eq 3 ] || [ "$#" -eq 4 ] || usage
mode=$1
version=$2

fail() {
	printf '%s: %s\n' "$mode" "$1" >&2
	exit 1
}

case $mode in
dist) [ "$#" -eq 3 ] || usage ;;
image) [ "$#" -eq 4 ] || usage ;;
*) usage ;;
esac

# 0.x.y, without leading zeros (SemVer); 1.0.0 is created only on request (D-0050).
if ! printf '%s\n' "$version" | grep -Eq '^0\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'; then
	fail "VERSION=$version is not of the form 0.x.y (for example VERSION=0.0.1)"
fi

root=$(git rev-parse --show-toplevel)
cd "$root"
dirty=$(git status --porcelain --untracked-files=normal)
if [ -n "$dirty" ]; then
	printf '%s\n' "$dirty" >&2
	fail "the working tree has uncommitted changes or untracked files (above); commit or remove them first"
fi

commit=$(git rev-parse HEAD)
date=$(TZ=UTC0 git log -1 --date=format-local:%Y-%m-%dT%H:%M:%SZ --format=%cd HEAD)
gomod=$(sed -n 's/^go \([0-9][0-9.]*\)$/\1/p' go.mod)
[ -n "$gomod" ] || fail "go.mod has no go line"

mkdir -p "$root/.cache"
work=$(mktemp -d "$root/.cache/release.XXXXXX")
cleanup() {
	chmod -R u+w "$work" 2>/dev/null || true
	rm -rf "$work"
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT TERM

src=$work/src
git clone -q --shared --no-checkout "$(git rev-parse --path-format=absolute --git-common-dir)" "$src"
git -C "$src" checkout -q --detach "$commit"

echo "$mode: version $version, commit $commit, date $date"

if [ "$mode" = image ]; then
	image=$3
	platforms=$4
	# The builder of the current Docker context (docker driver) loads the result into the
	# local image store; a multi-platform load needs the containerd image store.
	builder=$(docker context show)
	docker buildx build --builder "$builder" --platform "$platforms" \
		--build-arg VERSION="$version" --build-arg COMMIT="$commit" --build-arg DATE="$date" \
		-t "$image:$version" --load "$src" ||
		fail "docker buildx build failed; for one platform only, set IMAGE_PLATFORMS=linux/amd64 or linux/arm64"
	echo "$mode: built $image:$version for $platforms (not published)"
	exit 0
fi

out=$3
case $out in
/*) ;;
*) out=$root/$out ;;
esac

# The interface is embedded in the binary: build it in the copy, from package-lock.json,
# without install scripts.
echo "$mode: building the web interface"
(cd "$src/web" && npm ci --ignore-scripts --prefer-offline --no-audit --no-fund >/dev/null && npm run build >/dev/null) ||
	fail "the web interface did not build"
[ -f "$src/web/dist/index.html" ] || fail "web/dist/index.html is missing after npm run build"

mkdir -p "$work/out"
for arch in amd64 arm64; do
	name=udns-server_${version}_linux_$arch
	echo "$mode: building $name"
	(cd "$src" && env CGO_ENABLED=0 GOOS=linux GOARCH="$arch" GOTOOLCHAIN="go$gomod" GOFLAGS=-mod=readonly GOWORK=off \
		go build -trimpath \
		-ldflags "-s -w -buildid= -X main.version=$version -X main.commit=$commit -X main.date=$date" \
		-o "$work/out/$name" ./cmd/udns-server) || fail "compilation failed for linux/$arch"
done

if command -v sha256sum >/dev/null 2>&1; then
	sum="sha256sum"
else
	sum="shasum -a 256"
fi
(cd "$work/out" && $sum udns-server_"${version}"_linux_amd64 udns-server_"${version}"_linux_arm64 >SHA256SUMS) ||
	fail "could not compute the SHA-256 sums"

mkdir -p "$out"
rm -f "$out/SHA256SUMS" "$out/udns-server_${version}_linux_amd64" "$out/udns-server_${version}_linux_arm64"
mv "$work/out/udns-server_${version}_linux_amd64" "$work/out/udns-server_${version}_linux_arm64" \
	"$work/out/SHA256SUMS" "$out/"
echo "$mode: written to $out:"
sed 's/^/  /' "$out/SHA256SUMS"
