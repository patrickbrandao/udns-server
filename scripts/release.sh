#!/bin/sh
# Artifacts of a version (specs/003, "Versões"; D-0050). Nothing is published here.
#
# Usage:
#   scripts/release.sh dist  <version> <output dir>
#   scripts/release.sh image <version> <image name> <platforms>
#
# dist writes <output dir>/udns-server_<version>_linux_amd64, ..._linux_arm64 and
# SHA256SUMS. image builds <image name>:<version> for the platforms (linux/amd64, linux/arm64 or
# both, separated by a comma) with docker buildx and loads it into the local image store.
#
# Both refuse a version outside 0.x.y, a working tree with uncommitted changes or untracked
# files, and a HEAD that is not in origin/main (task 039): a version is built only from a
# commit already sent to main, which the pre-push hook checked. RELEASE_REHEARSAL=1 lifts
# the last rule for a local rehearsal, and the output says so; such artifacts are never
# published, and cannot be taken for a version (task 049): the version they carry, and so
# their names, is <version>-rehearsal (udns-server_0.0.1-rehearsal_linux_amd64, the image
# <image name>:0.0.1-rehearsal), and dist writes them to <output dir>/rehearsal/, never over
# the artifacts of a version. Without a tag v<version> on HEAD, both warn and go on. They
# build from a clean copy of HEAD (a repository of its own under .cache/), so that ignored files of the
# working tree (go.work, web/dist, .env.local) never take part. Nothing here looks the image
# name up in a registry (only the pinned base images of the Dockerfile may be downloaded):
# image loads the result into the local image store only.
# The binaries carry the version, the commit and the commit date in UTC (docs/cli.md):
#
#   -ldflags "-s -w -buildid= -X main.version=<version> -X main.commit=<commit> -X main.date=<date>"
#
# They are static (CGO_ENABLED=0), built with -trimpath and with the Go toolchain of go.mod,
# so two runs on the same commit give identical files.
#
# Both compile with the same command, here, and take nothing from a shared cache (tasks 094 and
# 098): an entry that is old, or that someone changed, must never reach a version, and the go
# command checks only the size of what it keeps. They compile everything, the standard library too, in folders of
# their own under .cache/release.<process>.<random>/, empty at the start and removed at the end. The
# Go modules come from the module cache as the zip files that it downloaded, when they are there, and
# the go command checks each one against go.sum.
#
# Every Git object of the commit has its hash calculated again on the way to the copy, and the Git
# commands that could run a program named in a configuration do not read the one of the repository nor of
# the user (task 115): see "The copy", below. Node.js looks for modules in the node_modules of every
# folder above: the interface is built where there is none and where no other user can make one (task 116).
#
# The image has the same binaries as dist (D-0027), with the sums of SHA256SUMS: a file of the image
# tells them to use its defaults (D-0053). The image is the last stage of the Dockerfile, in which
# the stage build, which would compile with the build cache of Docker, gives place to the binaries
# compiled here. Its tests run before, every time, and each binary is read back from the image that
# was loaded. Until then, the image has a name of this run only, udns-release:<process>.<random>: one
# that is not right never takes the name of the version, nor the place of the one that has it. The sums
# of these binaries must be the ones that SHA256SUMS has in dist/: for a version, run dist first. A
# rehearsal without that file goes on, and says so.
#
# Nothing of the environment but the variables of scripts/check-env.sh and RELEASE_REHEARSAL gets
# here (task 098): GOAMD64, GOARM64, GOFIPS140, GOEXPERIMENT, NODE_ENV and others would change the
# binaries without a word. As in that script, only special built-ins run before that. The first
# argument tells the second start from the first. It has the number of the process, which exec keeps,
# so no argument written by mistake, or copied, skips this. Whoever wants to skip it can: a shell that
# writes its own number there and then gives its place to this script (exec) keeps its environment, as
# does whoever changes this file.
case ${1-} in
"--clean-environment=$$") shift ;;
*)
	case $0 in
	*/*) ;;
	*) exec /bin/sh "./$0" "$@" ;;
	esac
	exec /bin/sh "${0%/*}/check-env.sh" /usr/bin/env "RELEASE_REHEARSAL=${RELEASE_REHEARSAL-}" \
		/bin/sh "$0" "--clean-environment=$$" "$@"
	;;
esac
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

arches="amd64 arm64"
case $mode in
dist) [ "$#" -eq 3 ] || usage ;;
image) [ "$#" -eq 4 ] || usage ;;
*) usage ;;
esac
if [ "$mode" = image ]; then
	image=$3
	platforms=$4
	# Both go into a JSON file, below.
	case $image in
	"" | *[!A-Za-z0-9._:/-]*) fail "IMAGE=$image is not the name of an image" ;;
	esac
	arches=
	for p in $(printf '%s' "$platforms" | tr ',' ' '); do
		case $p in
		linux/amd64 | linux/arm64) arches="$arches ${p#linux/}" ;;
		*) fail "IMAGE_PLATFORMS=$platforms: only linux/amd64 and linux/arm64, separated by a comma (D-0027)" ;;
		esac
	done
	[ -n "$arches" ] || fail "IMAGE_PLATFORMS is empty: set linux/amd64, linux/arm64 or both, separated by a comma"
fi

# 0.x.y, without leading zeros (SemVer); 1.0.0 is created only on request (D-0050).
if ! printf '%s\n' "$version" | grep -Eq '^0\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'; then
	fail "VERSION=$version is not of the form 0.x.y (for example VERSION=0.0.1)"
fi

# The repository of the user. rev-parse and config run no program, whatever the configuration says.
# Every other Git command here works on the copy, with the configuration of git_clean.
# real_path: the current folder, without links and, on macOS, with its name as it is on the disk, which
# the pwd of the shell does not give.
real_path() {
	env pwd -P
}
root=$(git rev-parse --show-toplevel) || fail "this is not a working tree of Git (message above)"
root=$(cd "$root" && real_path) || fail "cannot enter the working tree that Git names (message above)"
# Another one when core.worktree, in the configuration of the repository, names it, or when the script is
# called from another repository: the version would be the one of that repository.
tree=$(cd "${0%/*}/.." && real_path)
[ "$root" = "$tree" ] ||
	fail "Git says that the working tree is $root, and this script is the one of $tree: run it from its own repository, and see git config --show-origin core.worktree"
cd "$root"
commit=$(git rev-parse --verify HEAD)
main=$(git rev-parse --verify --quiet refs/remotes/origin/main) || main=
tag=$(git rev-parse --verify --quiet "refs/tags/v$version") || tag=
user_objects=$(git rev-parse --path-format=absolute --git-path objects)
user_index=$(git rev-parse --path-format=absolute --git-path index)
user_exclude=$(git rev-parse --path-format=absolute --git-path info/exclude)
user_ignore=$(git config --type=path --get core.excludesFile) || user_ignore=
shallow=$(git rev-parse --is-shallow-repository)
partial=$(git config --get-regexp '^(extensions\.partialclone|remote\..*\.promisor)$') || partial=

# Only a commit of origin/main is released. origin/main is the last fetched state: run git
# fetch origin first.
rehearsal=""
case ${RELEASE_REHEARSAL:-} in
"") ;;
1) rehearsal=1 ;;
*) fail "RELEASE_REHEARSAL=${RELEASE_REHEARSAL} must be 1 or unset" ;;
esac

# owner_runs <process>: true when that process is a run of this script. The number alone may be, by
# now, the one of any other program.
owner_runs() {
	case $(ps -ww -o args= -p "$1" 2>/dev/null) in
	*release.sh*) return 0 ;;
	esac
	return 1
}

# The module cache is read-only.
remove_folder() {
	chmod -R u+w "$1" 2>/dev/null || true
	rm -rf "$1" 2>/dev/null || true
}

# remove_interface <folder of a run>: the folder where that run built the interface, when it was not in its
# own. The run wrote it down, since the next one may have another TMPDIR.
remove_interface() {
	[ -f "$1/interface.at" ] || return 0
	built_in=$(cat "$1/interface.at")
	case $built_in in
	/*/udns-release."${1##*/release.}") ;;
	*) return 0 ;;
	esac
	if [ -d "$built_in" ] && [ ! -L "$built_in" ]; then
		remove_folder "$built_in"
	fi
}

# remove_unchecked <process>.<random>: the image of that run that has not the name of a version, and
# the container that read it, which comes with a volume for /data.
remove_unchecked() {
	docker rm -f -v "udns-release.$1" >/dev/null 2>&1 || true
	docker image rm "udns-release:$1" >/dev/null 2>&1 || true
}

# A run ended by kill -9 leaves its folder, with hundreds of MB. Its name says whose it is, from the
# moment it exists, so the one of a run still going is never touched. A ps that does not show even
# this run proves nothing about the others.
mkdir -p "$root/.cache"
if owner_runs "$$"; then
	for old in "$root"/.cache/release.*.*; do
		owner=${old##*/release.}
		owner=${owner%%.*}
		case $owner in
		"" | *[!0-9]*) continue ;;
		esac
		if [ ! -d "$old" ] || [ -L "$old" ] || owner_runs "$owner"; then
			continue
		fi
		echo "$mode: removing $old, left by a run that did not end by itself"
		remove_interface "$old"
		remove_folder "$old"
		remove_unchecked "${old##*/release.}"
	done
fi

work=$(mktemp -d "$root/.cache/release.$$.XXXXXX")
run=${work##*/release.}
unchecked=
cleanup() {
	if [ -n "$unchecked" ]; then
		remove_unchecked "$run"
	fi
	remove_interface "$work"
	remove_folder "$work"
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT TERM
trap 'cleanup; exit 129' HUP
trap 'cleanup; exit 131' QUIT

# --- The copy ---
# Git without the configuration of the user and of the system, whose filters, attributes and line
# ends would change the files of the copy, and whose programs would run (core.fsmonitor, hooks,
# pager.<command>, gpg.program). The repositories below are new: their configuration has nothing of the
# one of the user.
git_settings="GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ATTR_NOSYSTEM=1"
git_clean() {
	# shellcheck disable=SC2086 # One word for each variable.
	env $git_settings git --no-pager -c core.hooksPath=/dev/null -c core.attributesFile=/dev/null "$@"
}

# copy_commit: the commit, with its history, in $src. Git trusts the objects of a repository: it does
# not calculate the hash of a file or of a tree that it reads there, nor in a copy that borrows them or
# takes their files (clone --shared, clone of a folder). A fetch does: the side that receives gets the
# contents without their names, gives each one its hash, and fails when one that the commit, a tree or
# the history names did not come. The side that sends is a repository that has only the objects of the
# user, and no refs/replace, info/grafts, shallow or configuration, which would change the history. The
# commit of origin/main and the tag come too, so that the rules below read nothing else.
src=$work/src
copy_commit() {
	git_clean init -q --bare -b main --template= "$work/sender" &&
		mkdir -p "$work/sender/objects/info" &&
		printf '%s\n' "$user_objects" >"$work/sender/objects/info/alternates" &&
		git_clean -C "$work/sender" update-ref refs/release/commit "$commit" || return 1
	if [ -z "$rehearsal" ] && [ -n "$main" ]; then
		git_clean -C "$work/sender" update-ref refs/release/main "$main" || return 1
	fi
	if [ -n "$tag" ]; then
		git_clean -C "$work/sender" update-ref refs/release/tag "$tag" || return 1
	fi
	git_clean init -q -b main --template= "$src" &&
		git_clean -C "$src" -c transfer.fsckObjects=true fetch -q --no-tags --no-auto-maintenance \
			--no-write-fetch-head "$work/sender" 'refs/release/*:refs/release/*' &&
		git_clean -C "$src" checkout -q --detach "$commit"
}
copied=1
copy_commit 2>"$work/copy.log" || copied=
cat "$work/copy.log" >&2
if [ -z "$copied" ]; then
	# The words of git fsck, which the fetch runs on each object: the name of the object and the one of the rule.
	if grep -Eq '^error: object [0-9a-f]+: [A-Za-z]+: |fsck error' "$work/copy.log"; then
		why="an object has the content of its name, but git fsck refuses what it says (message above). No version is built from such a history"
	elif [ "$shallow" = true ]; then
		why="this is a shallow clone, which has not the whole history. Run git fetch --unshallow"
	elif [ -n "$partial" ]; then
		why="this is a partial clone (git clone --filter), which has not every object. Run git fetch --refetch --no-filter, or use a whole clone"
	else
		why="an object is missing in the repository, or its content is not the one of its name (message above). Run git fsck --full"
	fi
	fail "cannot copy the commit $commit and its history: $why"
fi

# git_tree <arguments...>: Git on the working tree, with a copy of its index, compared with the copy of
# the commit. Only the lists of ignored files are the ones of the user.
git_tree() {
	(
		export GIT_DIR="$src/.git" GIT_WORK_TREE="$root" GIT_INDEX_FILE="$src/.git/index.tree"
		if [ -n "$user_ignore" ]; then
			git_clean -c core.excludesFile="$user_ignore" "$@"
		else
			git_clean "$@"
		fi
	)
}
mkdir -p "$src/.git/info"
[ ! -f "$user_exclude" ] || cp "$user_exclude" "$src/.git/info/exclude"
[ ! -f "$user_index" ] || cp "$user_index" "$src/.git/index.tree"
# With core.splitIndex, the index is in two files.
for shared in "${user_index%/*}"/sharedindex.*; do
	[ ! -f "$shared" ] || cp "$shared" "$src/.git/"
done
# A submodule has a configuration of its own, so Git does not look for changes in one. Without renames:
# Git would read the content of files that are in the index only.
dirty=$(git_tree status --porcelain --untracked-files=normal --ignore-submodules=dirty --no-renames)
if [ -n "$dirty" ]; then
	printf '%s\n' "$dirty" >&2
	fail "the working tree has uncommitted changes or untracked files (above); commit or remove them first"
fi

if [ -n "$rehearsal" ]; then
	echo "$mode: REHEARSAL: HEAD ($commit) is built whether or not it is in origin/main, because RELEASE_REHEARSAL=1;" \
		"the artifacts carry the version $version-rehearsal. Never publish them"
elif [ -n "$main" ] && git_clean -C "$src" merge-base --is-ancestor "$commit" "$main"; then
	echo "$mode: HEAD ($commit) is in origin/main"
else
	fail "HEAD ($commit) is not in origin/main (or origin/main is unknown): a version is built only from a commit already sent to main. Run git fetch origin and check out a commit of main; for a local rehearsal whose artifacts are never published, set RELEASE_REHEARSAL=1"
fi
if [ -z "$tag" ]; then
	echo "$mode: warning: HEAD has no tag v$version; create it on this commit before publishing (D-0050)" >&2
elif ! tagged=$(git_clean -C "$src" rev-parse --verify --quiet "$tag^{commit}" 2>/dev/null); then
	echo "$mode: warning: HEAD has no tag v$version: the one that exists names no commit. Never publish this with it (D-0050)" >&2
elif [ "$tagged" != "$commit" ]; then
	echo "$mode: warning: HEAD has no tag v$version: the one that exists names another commit, $tagged. Never publish this with it (D-0050)" >&2
fi

# The version written into the artifacts and their names.
built=$version${rehearsal:+-rehearsal}
date=$(TZ=UTC0 git_clean -C "$src" log -1 --date=format-local:%Y-%m-%dT%H:%M:%SZ --format=%cd "$commit")
gomod=$(sed -n 's/^go \([0-9][0-9.]*\)$/\1/p' "$src/go.mod")
[ -n "$gomod" ] || fail "go.mod has no go line"

echo "$mode: version $built, commit $commit, date $date"

if command -v sha256sum >/dev/null 2>&1; then
	sum="sha256sum"
else
	sum="shasum -a 256"
fi

# user_go <variable>: what the go command of the user says of it. With the toolchain installed, and
# outside the repository: when go.mod has another version, the go command would run the one that it
# extracted to the module cache some day, which nothing checks again.
user_go() {
	(cd / && env GOTOOLCHAIN=local go env "$1") ||
		fail "go env $1 failed (exit code $?): check the Go installed on this machine, with go version"
}

# The caches of this run only. A GOPROXY separates its items with commas and bars, and is a URL.
mkdir "$work/go-build" "$work/go-mod" "$work/npm" "$work/out"
downloaded=$(user_go GOMODCACHE)
downloaded=$downloaded/cache/download
user_proxy=$(user_go GOPROXY)
proxy=file://$(printf '%s' "$downloaded" | sed 's/%/%25/g; s/ /%20/g; s/,/%2C/g; s/|/%7C/g; s/#/%23/g; s/?/%3F/g'),$user_proxy

# go_release <arch> <arguments...>: the go command on the copy, with those caches.
go_release() {
	arch=$1
	shift
	# shellcheck disable=SC2086 # As above.
	(cd "$src" && env $git_settings CGO_ENABLED=0 GOOS=linux GOARCH="$arch" GOTOOLCHAIN="go$gomod" GOFLAGS=-mod=readonly \
		GOCACHE="$work/go-build" GOMODCACHE="$work/go-mod" GOPROXY="$proxy" go "$@")
}

# in_interface <program> <arguments...>: npm or node on the interface, in $web, with a cache of this run for
# npm and without the .npmrc of the user and of the system. HOME is a folder of this run: Node.js also
# looks for modules in .node_modules and .node_libraries there.
in_interface() {
	(cd "$web" && env HOME="$work/npm" NODE_DISABLE_COMPILE_CACHE=1 npm_config_cache="$work/npm/cache" \
		npm_config_userconfig="$work/npm/user" npm_config_globalconfig="$work/npm/global" "$@" >/dev/null)
}

# compile <arch>: the binary of the version, in $work/out. The stage build of the Dockerfile has the
# same command. -buildvcs=false: that stage has no Git data to write into the binary, which has the
# commit and its date anyway.
compile() {
	echo "$mode: compiling the binary for linux/$1"
	go_release "$1" build -trimpath -buildvcs=false \
		-ldflags "-s -w -buildid= -X main.version=$built -X main.commit=$commit -X main.date=$date" \
		-o "$work/out/$(binary_name "$1")" ./cmd/udns-server || fail "compilation failed for linux/$1"
}

# binary_name <arch>: the name of the binary in a release.
binary_name() {
	printf 'udns-server_%s_linux_%s' "$built" "$1"
}

# sum_of <file>
sum_of() {
	$sum "$1" | cut -d ' ' -f 1
}

# sum_in <SHA256SUMS> <name>: the sum that the file has for the name, in either form of sha256sum and
# shasum, "<sum>  <name>" and, for a file read as binary, "<sum> *<name>". False without exactly one line.
sum_in() {
	awk -v name="$2" '
		substr($0, 65) == "  " name || substr($0, 65) == " *" name { found++; sum = substr($0, 1, 64) }
		END { if (found != 1 || sum !~ /^[0-9a-f]+$/) exit 1; print sum }' "$1"
}

# modules_above <folder>: the first node_modules in this folder or in one above it, or nothing. Node.js,
# TypeScript and Vite take from there the modules that web/node_modules has not.
modules_above() {
	above=$1
	while :; do
		if [ -e "$above/node_modules" ] || [ -L "$above/node_modules" ]; then
			printf '%s' "$above/node_modules"
			return
		fi
		[ -n "$above" ] || return 0
		above=${above%/*}
	done
}

# interface_place: makes the folder where the interface is built, $place: in .cache/ or, when that one
# does not serve, in the folder of temporary files. No other user can write there nor in a folder above,
# so none can put a node_modules there later: that there is none now is true until the end.
interface_place() {
	for base in "$work" "${TMPDIR:-/tmp}"; do
		# Without links, as everything below sees it: who can change a link is not checked.
		at=$(cd "$base" && real_path) || fail "cannot enter the folder $base"
		if others=$(sh "$src/scripts/check-folder.sh" "$at"); then
			found=$(modules_above "$at")
			if [ -z "$found" ]; then
				place=$at/interface
				if [ "$base" != "$work" ]; then
					place=$at/udns-release.$run
					echo "$mode: building the web interface in $place"
					# For remove_interface, before the folder exists.
					printf '%s\n' "$place" >"$work/interface.at"
				fi
				mkdir -m 700 "$place" || fail "cannot make the folder $place"
				return
			fi
			others="there is $found, where Node.js would look for modules"
		fi
		echo "$mode: the web interface is not built in $at: $others"
	done
	fail "there is no folder to build the web interface in: set TMPDIR to a folder with no node_modules, and where no other user writes, which must hold for the folders above too (docs/development.md)"
}

# build_interface: the package web embeds web/dist. When the binary imports it, the interface is
# built in the copy first, from package-lock.json, without install scripts; otherwise the build would
# be lost work (today cmd/udns-server does not import it).
build_interface() {
	module=$(go_release amd64 list -m) || fail "go list -m failed"
	deps=$(go_release amd64 list -deps ./cmd/udns-server) || fail "go list -deps ./cmd/udns-server failed"
	if printf '%s\n' "$deps" | grep -qxF "$module/web"; then
		echo "$mode: the binary imports $module/web: building the web interface"
		# In a folder of its own: the interface needs nothing of the rest of the repository.
		interface_place
		web=$place/web
		cp -R "$src/web" "$web"
		# Vite runs the PostCSS configuration of the folders above, up to the root of a workspace. With
		# this file, the root is here.
		: >"$web/pnpm-workspace.yaml"
		# The script build of package.json, without npm run, which would take programs, node included, from
		# the node_modules/.bin of every folder above before the ones of PATH.
		in_interface node -e 'const s = require("./package.json").scripts;
			process.exit(s.build === "tsc --noEmit && vite build" && !s.prebuild && !s.postbuild ? 0 : 1)' ||
			fail "the script build of web/package.json is not \"tsc --noEmit && vite build\" alone, which is what scripts/release.sh runs: change both"
		# --no-workspaces: a package.json in a folder above, also outside the repository, could take this one
		# as a workspace, and npm would install what that one and its package-lock.json ask for. Only the
		# command line turns that off.
		in_interface npm --no-workspaces ci --ignore-scripts --no-audit --no-fund &&
			in_interface node node_modules/.bin/tsc --noEmit &&
			in_interface node node_modules/.bin/vite build ||
			fail "the web interface did not build"
		[ -f "$web/dist/index.html" ] || fail "web/dist/index.html is missing after the build"
		# Only this user and root could have made one.
		found=$(modules_above "$place")
		[ -z "$found" ] || fail "$found appeared while the interface was being built"
		rm -rf "$src/web/dist"
		cp -R "$web/dist" "$src/web/dist"
	else
		echo "$mode: the binary does not import $module/web: the web interface is not built"
	fi
}

if [ "$mode" = image ]; then
	# The builder of the current Docker context (docker driver) loads the result into the
	# local image store; a multi-platform load needs the containerd image store.
	builder=$(docker context show) || fail "docker context show failed"
	# What is missing in SHA256SUMS is known before the tests, which take minutes.
	sums=dist${rehearsal:+/rehearsal}/SHA256SUMS
	missing_sum="$sums has not exactly one line with the sum of"
	have_sums=
	if [ -f "$sums" ]; then
		have_sums=1
		for arch in $arches; do
			sum_in "$sums" "$(binary_name "$arch")" >/dev/null || fail "$missing_sum $(binary_name "$arch"): run make dist for this version first"
		done
	elif [ -n "$rehearsal" ]; then
		echo "$mode: there is no $sums: compare the sums below with the ones of make dist"
	else
		fail "there is no $sums: run make dist for this version first, so that the image has the same binaries"
	fi
	# No tests, no image: the stage test of the Dockerfile, on the copy, also when the same files passed
	# before. What it compiles stays in the build cache of Docker.
	(cd "$src" && sh scripts/check-image.sh "$work/test" always) || fail "the tests of the image failed"
	build_interface
	for arch in $arches; do
		compile "$arch"
	done
	# Before the image is made: one version never has two sets of binaries.
	if [ -n "$have_sums" ]; then
		for arch in $arches; do
			name=$(binary_name "$arch")
			listed=$(sum_in "$sums" "$name") || fail "$missing_sum $name"
			[ "$listed" = "$(sum_of "$work/out/$name")" ] ||
				fail "$sums has another sum for $name, as from another commit: run make dist again on this one"
		done
	fi
	mkdir "$work/out/data"
	# The target binaries takes the name of the stage build of the Dockerfile, which then does not
	# run. no-cache: the CA certificates come from the pinned base image, and not from a layer kept
	# by an earlier build.
	# shellcheck disable=SC2086 # One word for each architecture.
	platforms_json=$(printf '"linux/%s", ' $arches)
	platforms_json=${platforms_json%, }
	cat >"$work/bake.json" <<EOF
{
  "target": {
    "binaries": {
      "context": "out",
      "dockerfile-inline": "FROM scratch\nARG TARGETARCH\nCOPY udns-server_${built}_linux_\$TARGETARCH /tmp/out/udns-server\nCOPY data /tmp/out/data\n",
      "platforms": [$platforms_json],
      "no-cache": true
    },
    "image": {
      "context": "src",
      "contexts": {"build": "target:binaries"},
      "args": {"VERSION": "$built", "COMMIT": "$commit", "DATE": "$date"},
      "platforms": [$platforms_json],
      "tags": ["udns-release:$run"],
      "no-cache": true
    }
  }
}
EOF
	unchecked=udns-release:$run
	(cd "$work" && docker buildx bake --builder "$builder" --load --file bake.json image) ||
		fail "docker buildx bake failed; for one platform only, set IMAGE_PLATFORMS=linux/amd64 or linux/arm64"
	# What the image has, and not what it should have.
	for arch in $arches; do
		docker create --platform "linux/$arch" --pull never --name "udns-release.$run" "$unchecked" >/dev/null &&
			docker cp -q "udns-release.$run:/usr/local/bin/udns-server" "$work/loaded.$arch" ||
			fail "cannot read the binary of the image for linux/$arch; $image:$built was not made"
		docker rm -v "udns-release.$run" >/dev/null || fail "cannot remove the container udns-release.$run"
		cmp -s "$work/out/$(binary_name "$arch")" "$work/loaded.$arch" ||
			fail "the image has, for linux/$arch, another binary than the one compiled here; $image:$built was not made"
	done
	docker tag "$unchecked" "$image:$built" || fail "cannot name the image $image:$built"
	docker image rm "$unchecked" >/dev/null || fail "cannot remove the name $unchecked of the image $image:$built"
	unchecked=
	echo "$mode: built $image:$built for $platforms, in the local image store only (not published)${rehearsal:+; REHEARSAL, never publish it}"
	echo "$mode: SHA-256 of /usr/local/bin/udns-server in the image, by its name in SHA256SUMS:"
	for arch in $arches; do
		printf '  %s  %s\n' "$(sum_of "$work/loaded.$arch")" "$(binary_name "$arch")"
	done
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
# Without links nor //, as $root is: the part that exists, and the rest after it, which dist will make.
given=$out
rest=
while [ ! -e "$out" ] && [ ! -L "$out" ]; do
	rest=/${out##*/}$rest
	out=${out%/*}
	[ -n "$out" ] || out=/
done
case $rest/ in
*/../*) fail "the output folder $given has .. after a folder that does not exist" ;;
esac
exists=$(cd "$out" && real_path) || fail "the output folder $given cannot be made: $out is not a folder that this user can enter"
out=${exists%/}$(printf '%s' "$rest" | tr -s /)
out=${out%/}
# Inside the repository, the output must be ignored by Git (dist/ is): otherwise the next run
# would find untracked files and refuse to build.
case $out in
"$root") fail "the output folder is the repository itself; write the artifacts to dist/ or outside the repository" ;;
"$root"/*)
	git_tree check-ignore -q -- "${out#"$root"/}/SHA256SUMS" ||
		fail "the output folder ${out#"$root"/} is not ignored by Git; write the artifacts to dist/ or outside the repository"
	;;
esac

build_interface
for arch in $arches; do
	compile "$arch"
done

(cd "$work/out" && $sum udns-server_"${built}"_linux_amd64 udns-server_"${built}"_linux_arm64 >SHA256SUMS) ||
	fail "could not compute the SHA-256 sums"

mkdir -p "$out"
rm -f "$out/SHA256SUMS" "$out/udns-server_${built}_linux_amd64" "$out/udns-server_${built}_linux_arm64"
mv "$work/out/udns-server_${built}_linux_amd64" "$work/out/udns-server_${built}_linux_arm64" \
	"$work/out/SHA256SUMS" "$out/"
echo "$mode: written to $out${rehearsal:+ (REHEARSAL: never publish these files)}:"
sed 's/^/  /' "$out/SHA256SUMS"
