#!/bin/sh
# Step [image-test] of `make check` (task 031): builds the stage `test` of the Dockerfile,
# which runs go vet and the Go tests inside the image build, with only the files of the
# build context (.dockerignore). A test that reads a file the context leaves out passes on
# this machine and in the Linux container of the step [test], which see the whole
# repository, and fails here, as it would fail `make image` and `make dev-up`.
#
# Usage: scripts/check-image.sh <output dir> [always]
#
# With always, as scripts/release.sh asks for the image of a version, the stage runs even when the
# build cache of Docker has its result, and must show the result of a test. Docker then gives it an
# empty Go build cache, which is also the one of the builds after it: nothing that an earlier build
# left there takes part, and the next one compiles more.
#
# The build uses the builder of the current Docker context, as scripts/release.sh does, and creates no
# image: it only writes the sums below to a folder of this run. Only the build cache of Docker keeps
# the layers, shared by every build, also of other projects; nothing here removes any.
#
# Docker keeps a copy of the build context too, one for each name of its folder, and asks only for the
# files whose path, size, date or mode are not the ones of the copy. Here the name is always the same,
# the one of a link to the repository: the folder of a working tree, or of the copy that the pre-push
# hook makes, has another name each time (task 110). So the copy may have a file of another tree with
# another content, and the tests would say nothing about this one (task 114). Each build gives the
# SHA-256 of the files that its tests saw, which must be the ones of the files here. When they are not,
# the build is made again under a name that has the sum of those files: a copy with that name never had
# another content, and the same files never make a second one. So it is too when the build fails before it
# has the sums, as with an old file that does not compile in the interface. Without the sums then, the step fails.
#
# A build that fails gives no files, so another one has to give the sums, and the copy may have changed in
# between: the tests of another tree would count as the ones of this one. The first one prints the sum of its
# list too, and only the same list counts.
#
# The link, the Dockerfile with the stages of the sums and the output are in a folder of this run, so
# runs at the same time never collide, also in one working tree, and nothing left there is ever used.
# When it ends, the output goes to <output dir>/image-test.log; it is printed when the build fails.
# Docker must be running: without it the step fails, it is never skipped.
set -eu

again=
case $#:${2-} in
1:) ;;
2:always) again="--no-cache-filter test,image-test-passed" ;;
*)
	echo "usage: $0 <output dir> [always]" >&2
	exit 2
	;;
esac
out=$1

root=$(git rev-parse --show-toplevel)
cd "$root"
mkdir -p "$out"
out=$(cd "$out" && pwd -P)
if ! command -v docker >/dev/null 2>&1; then
	echo "image-test: docker not found: install Docker; make check builds the test stage of the image" >&2
	exit 1
fi
if ! docker info >/dev/null 2>&1; then
	echo "image-test: Docker is not running (docker info failed): start Docker and run make check again" >&2
	exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then
	sum="sha256sum"
else
	sum="shasum -a 256"
fi
builder=$(docker context show)

work=$(mktemp -d "$out/image-test.XXXXXX")
log=$work/image-test.log
clean() {
	[ ! -f "$log" ] || mv -f "$log" "$out/image-test.log"
	rm -rf "$work"
}
trap clean EXIT
trap 'trap - EXIT; clean; exit 130' HUP INT TERM # dash does not run the one of EXIT when a signal ends it

fail() {
	printf '\nimage-test: %s\n' "$1" >&2
	exit 1
}

# With a name of this run, and the .dockerignore beside it, which Docker then reads instead of the one
# of the context: it keeps copies of these two as well.
dockerfile=Dockerfile.${work##*.}
cp .dockerignore "$work/$dockerfile.dockerignore"
# web/dist is made by the stage web, and never comes from here.
{
	cat Dockerfile
	cat <<'EOF'

FROM source AS image-test-sums
RUN find . -path ./web/dist -prune -o -type f -exec sha256sum {} + >/image-test.sums \
    && LC_ALL=C sort -k 2 -o /image-test.sums /image-test.sums
FROM image-test-sums AS image-test-seen
RUN sha256sum </image-test.sums | sed 's/ .*//; s/^/image-test: these files have the sum /'
FROM scratch AS image-test-files
COPY --from=image-test-sums /image-test.sums /
FROM image-test-files AS image-test-passed
COPY --from=image-test-seen /image-test.sums /
COPY --from=test /src/go.mod /
EOF
} >"$work/$dockerfile"

# build <stage> <output> [<argument>...]: leaves the sums in $work/files. In $work, since a comma in the
# name of the folder would end the value of dest.
build() (
	stage=$1
	output=$2
	shift 2
	cd "$work" || exit 1
	rm -rf files
	docker buildx build --builder "$builder" --target "$stage" "$@" --provenance=false --output type=local,dest=files \
		--progress plain --file "$dockerfile" "$context" >"$output" 2>&1
)

# sum_of <file>: its SHA-256.
sum_of() {
	# shellcheck disable=SC2086 # sum is a command and its arguments.
	id=$($sum "$1" | cut -c 1-64)
	case $id in
	*[!0-9a-f]* | "") fail "cannot calculate the SHA-256 of $1: $sum gave \"$id\"" ;;
	esac
	echo "$id"
}

# same_files: true when the files of the build are the ones of the repository. Leaves the sums of the
# latter in $work/here. The names come from the build: the list of files that .dockerignore lets in.
same_files() {
	list=$work/files/image-test.sums
	[ -s "$list" ] || fail "the build gave no sums of its files: nothing says that the tests ran on the files of this working tree"
	cut -c 67- "$list" >"$work/lines"
	tr '\n' '\0' <"$work/lines" >"$work/names"
	# shellcheck disable=SC2086 # sum is a command and its arguments.
	xargs -0 $sum <"$work/names" >"$work/here" 2>"$work/error" ||
		fail "cannot calculate the SHA-256 of the files of this working tree, so nothing says that the tests ran on them: $(head -n 3 "$work/error")"
	cmp -s "$list" "$work/here"
}

echo "image-test: docker build --target test with the builder $builder (output in $out/image-test.log when it ends)"
start=$(date +%s)
context=udns-server-context
for attempt in 1 2; do
	ln -s "$root" "$work/$context"
	named=$work/here
	passed=1
	# shellcheck disable=SC2086 # again holds two words, or none.
	build image-test-passed "$log" --no-cache-filter image-test-seen $again || passed=
	# The sums come with a build that passes only. A failure may be of the files of another tree too.
	if [ -z "$passed" ] && ! build image-test-files "$work/sums.log"; then
		error=$(grep -m 1 '^ERROR' "$work/sums.log" || true)
		if [ "$attempt" -eq 2 ]; then
			cat "$log"
			fail "the test stage of the image failed (output above), and the SHA-256 of its files could not be calculated either: $error"
		fi
		why="the build fails before the tests, which may be for a file of another tree that Docker kept ($error)"
		# Which files are in the build is not known: the name has the sum of all the ones of the repository.
		git ls-files -z --cached --others --exclude-standard >"$work/tracked"
		# A removed file can still be in the index. Every file that exists must be hashed successfully.
		xargs -0 sh -c 'for f do [ ! -e "$f" ] || printf "%s\0" "./$f"; done' sh <"$work/tracked" >"$work/names"
		named=$work/all
		# shellcheck disable=SC2086 # sum is a command and its arguments.
		xargs -0 $sum <"$work/names" >"$named" 2>"$work/error" ||
			fail "cannot calculate the SHA-256 of the files of this working tree: $(head -n 3 "$work/error")"
	elif ! same_files; then
		others=$(diff "$work/files/image-test.sums" "$work/here" | sed -n 's/^> .\{66\}//p')
		others="$(printf '%s\n' "$others" | grep -c .) file(s), such as $(printf '%s\n' "$others" | head -n 1)"
		[ "$attempt" -eq 1 ] || fail "the build and this working tree still have another content in $others: it changed while the step ran. Run the step again"
		why="the build has another content in $others: Docker kept the one of another tree, with the same size and date, or it changed here meanwhile"
	elif [ -n "$passed" ] || [ "$attempt" -eq 2 ] || # the second name is only of these files
		[ "$(sed -n 's/^#[0-9]* [0-9.]* image-test: these files have the sum //p' "$log")" = "$(sum_of "$work/files/image-test.sums")" ]; then
		break
	else
		why="the tests failed, and the files that they saw may not be the ones that Docker has now, which are the ones of this working tree"
	fi
	context=udns-server-context-$(sum_of "$named")
	echo "image-test: $why. Building again as $context"
done
if [ -z "$passed" ]; then
	cat "$log"
	fail "the test stage of the image failed (output above). A test that passes in the step [test] and fails here usually reads a file that .dockerignore or the COPY lines of the Dockerfile leave out"
fi
# The result lines of go test, from the build output. When the build context and the
# Dockerfile are the same as in an earlier build that passed, the stage comes from the
# build cache and the tests do not run again, unless always asks for it.
results=$(grep -E '^#[0-9]+ [0-9.]+ (ok|---|FAIL|PASS)' "$log" || true)
if [ -n "$results" ]; then
	printf '%s\n' "$results" | sed 's/^#[0-9]* [0-9.]* /  /'
	echo "image-test: the test stage was built in $(($(date +%s) - start)) s"
elif [ -n "$again" ]; then
	cat "$log"
	fail "the test stage of the image passed without the result of any test (output above)"
else
	echo "image-test: the test stage passed, from the build cache: the same files passed before ($(($(date +%s) - start)) s)"
fi
