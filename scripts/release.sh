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
# Both refuse a version outside 0.x.y, a working tree with uncommitted changes or untracked
# files, and a HEAD that is not in origin/main (task 039): a version is built only from a
# commit already sent to main, which the pre-push hook checked. RELEASE_REHEARSAL=1 lifts
# the last rule for a local rehearsal, and the output says so; such artifacts are never
# published, and cannot be taken for a version (task 049): the version they carry, and so
# their names, is <version>-rehearsal (udns-server_0.0.1-rehearsal_linux_amd64, the image
# <image name>:0.0.1-rehearsal), and dist writes them to <output dir>/rehearsal/, never over
# the artifacts of a version. Without a tag v<version> on HEAD, both warn and go on. They
# build from a clean copy of HEAD (a shared clone under .cache/), so that ignored files of the
# working tree (go.work, web/dist, .env.local) never take part. Nothing here looks the image
# name up in a registry (only the pinned base images of the Dockerfile may be downloaded):
# image loads the result into the local image store only.
# The binaries carry the version, the commit and the commit date in UTC (docs/cli.md):
#
#   -ldflags "-s -w -buildid= -X main.version=<version> -X main.commit=<commit> -X main.date=<date>"
#
# They are static (CGO_ENABLED=0), built with -trimpath and with the Go toolchain of go.mod,
# so two runs on the same commit give identical files. The image gets the same values as
# build arguments of the Dockerfile.
#
# dist takes nothing from a shared cache (task 094): an entry that is old, or that someone changed,
# must never reach a version, and the go command checks only the size of what it keeps. It compiles
# everything, the standard library too, in folders of its own under .cache/release.<random>/, empty
# at the start and removed at the end. The Go modules come from the module cache as the zip files
# that it downloaded, when they are there, and the go command checks each one against go.sum.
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

# Only a commit of origin/main is released. origin/main is the last fetched state: run git
# fetch origin first.
rehearsal=""
case ${RELEASE_REHEARSAL:-} in
"") ;;
1) rehearsal=1 ;;
*) fail "RELEASE_REHEARSAL=${RELEASE_REHEARSAL} must be 1 or unset" ;;
esac
if [ -n "$rehearsal" ]; then
	echo "$mode: REHEARSAL: HEAD ($commit) is built whether or not it is in origin/main, because RELEASE_REHEARSAL=1;" \
		"the artifacts carry the version $version-rehearsal. Never publish them"
elif git rev-parse --verify --quiet refs/remotes/origin/main >/dev/null &&
	git merge-base --is-ancestor "$commit" refs/remotes/origin/main; then
	echo "$mode: HEAD ($commit) is in origin/main"
else
	fail "HEAD ($commit) is not in origin/main (or origin/main is unknown): a version is built only from a commit already sent to main. Run git fetch origin and check out a commit of main; for a local rehearsal whose artifacts are never published, set RELEASE_REHEARSAL=1"
fi
if ! git tag --points-at "$commit" | grep -qxF "v$version"; then
	echo "$mode: warning: HEAD has no tag v$version; create it on this commit before publishing (D-0050)" >&2
fi
# The version written into the artifacts and their names.
built=$version${rehearsal:+-rehearsal}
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

echo "$mode: version $built, commit $commit, date $date"

if [ "$mode" = image ]; then
	image=$3
	platforms=$4
	# The builder of the current Docker context (docker driver) loads the result into the
	# local image store; a multi-platform load needs the containerd image store.
	builder=$(docker context show)
	docker buildx build --builder "$builder" --platform "$platforms" \
		--build-arg VERSION="$built" --build-arg COMMIT="$commit" --build-arg DATE="$date" \
		-t "$image:$built" --load "$src" ||
		fail "docker buildx build failed; for one platform only, set IMAGE_PLATFORMS=linux/amd64 or linux/arm64"
	echo "$mode: built $image:$built for $platforms, in the local image store only (not published)${rehearsal:+; REHEARSAL, never publish it}"
	exit 0
fi

out=$3
case $out in
/*) ;;
*) out=$root/$out ;;
esac
if [ -n "$rehearsal" ]; then
	out=$out/rehearsal
fi
# Inside the repository, the output must be ignored by Git (dist/ is): otherwise the next run
# would find untracked files and refuse to build.
case $out in
"$root"/*)
	git check-ignore -q -- "${out#"$root"/}/SHA256SUMS" ||
		fail "the output folder ${out#"$root"/} is not ignored by Git; write the artifacts to dist/ or outside the repository"
	;;
esac

# The caches of this run only. A GOPROXY separates its items with commas and bars, and is a URL.
mkdir "$work/go-build" "$work/go-mod" "$work/npm"
downloaded=$(go env GOMODCACHE)/cache/download
proxy=file://$(printf '%s' "$downloaded" | sed 's/%/%25/g; s/ /%20/g; s/,/%2C/g; s/|/%7C/g; s/#/%23/g; s/?/%3F/g'),$(go env GOPROXY)

# go_release <arch> <arguments...>: the go command on the copy, with those caches. GOENV=off and the
# empty GOCACHEPROG: neither go env -w nor the environment names another cache.
go_release() {
	arch=$1
	shift
	(cd "$src" && env CGO_ENABLED=0 GOOS=linux GOARCH="$arch" GOTOOLCHAIN="go$gomod" GOFLAGS=-mod=readonly GOWORK=off \
		GOENV=off GOCACHEPROG='' GOCACHE="$work/go-build" GOMODCACHE="$work/go-mod" GOPROXY="$proxy" go "$@")
}

# The package web embeds web/dist. When the binary imports it, the interface is built in the
# copy first, from package-lock.json, without install scripts; otherwise the build would be
# lost work (today cmd/udns-server does not import it).
module=$(go_release amd64 list -m) || fail "go list -m failed"
deps=$(go_release amd64 list -deps ./cmd/udns-server) || fail "go list -deps ./cmd/udns-server failed"
if printf '%s\n' "$deps" | grep -qxF "$module/web"; then
	echo "$mode: the binary imports $module/web: building the web interface"
	(cd "$src/web" && export NODE_DISABLE_COMPILE_CACHE=1 &&
		npm ci --ignore-scripts --cache "$work/npm" --no-audit --no-fund >/dev/null && npm run build >/dev/null) ||
		fail "the web interface did not build"
	[ -f "$src/web/dist/index.html" ] || fail "web/dist/index.html is missing after npm run build"
else
	echo "$mode: the binary does not import $module/web: the web interface is not built"
fi

mkdir -p "$work/out"
for arch in amd64 arm64; do
	name=udns-server_${built}_linux_$arch
	echo "$mode: building $name"
	go_release "$arch" build -trimpath \
		-ldflags "-s -w -buildid= -X main.version=$built -X main.commit=$commit -X main.date=$date" \
		-o "$work/out/$name" ./cmd/udns-server || fail "compilation failed for linux/$arch"
done

if command -v sha256sum >/dev/null 2>&1; then
	sum="sha256sum"
else
	sum="shasum -a 256"
fi
(cd "$work/out" && $sum udns-server_"${built}"_linux_amd64 udns-server_"${built}"_linux_arm64 >SHA256SUMS) ||
	fail "could not compute the SHA-256 sums"

mkdir -p "$out"
rm -f "$out/SHA256SUMS" "$out/udns-server_${built}_linux_amd64" "$out/udns-server_${built}_linux_arm64"
mv "$work/out/udns-server_${built}_linux_amd64" "$work/out/udns-server_${built}_linux_arm64" \
	"$work/out/SHA256SUMS" "$out/"
echo "$mode: written to $out${rehearsal:+ (REHEARSAL: never publish these files)}:"
sed 's/^/  /' "$out/SHA256SUMS"
