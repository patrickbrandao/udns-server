#!/bin/sh
# Proves that the step [containers] of `make check-full` (tasks 022, 039, 046, 049, 055 and 068) fails,
# naming the defect, when a limit or a protection of the containers is removed or changed, and
# when the test itself leaves a volume behind.
#
# Usage: sh test/check/selftest-containers.sh   (also run by make check-selftest)
#
# Works on a scratch copy of the files Git would version, in a folder under TMPDIR (or
# /tmp), so the repository is never touched. Each case starts from a clean copy, injects one defect and runs
# `make containers`, which must stop with "FAIL [containers]" and name the defect. The
# step passing on the unchanged repository is proven by `make check-full` itself. Needs
# Go, Git and Docker running; each case takes from a few seconds (static checks) to about a
# minute (image build).
#
# The Dockerfile is pinned as a whole (wantDockerfile in test/containers/dockerfile_want_test.go,
# task 055), so any change to it fails the fixed form. A case that proves another check of the
# Dockerfile makes the same change in wantDockerfile too (edit_both, insert_both, replace_both),
# as a deliberate change would, so that only that check can catch it; a case that proves the
# fixed form changes the Dockerfile only.
#
# A case that fails keeps the whole output of its run in a file, named in the message, in a
# folder udns-selftest-containers-logs.<random> under TMPDIR (or /tmp).
#
# SELFTEST_KEEP=1 keeps the scratch copy.
# The cases write lines of a Dockerfile, where a backslash at the end and $ are text.
# shellcheck disable=SC1003,SC2016
set -eu

root=$(git rev-parse --show-toplevel)
# mktemp -d without a template ignores TMPDIR on macOS.
work=$(mktemp -d "${TMPDIR:-/tmp}/udns-selftest-containers.XXXXXX")
keep=${SELFTEST_KEEP:-}
cleanup() {
	if [ -n "$keep" ]; then
		echo "selftest-containers: scratch copy kept in $work"
	else
		chmod -R u+w "$work" 2>/dev/null || true
		rm -rf "$work"
	fi
}
finished=
on_exit() {
	rc=$?
	cleanup
	# After a syntax error (also from a change to this file while it runs) sh exits with
	# status 0 without running the cases after it: only reaching the end passes.
	if [ "$rc" -eq 0 ] && [ -z "$finished" ]; then
		echo "selftest-containers: stopped before the last case" >&2
		exit 1
	fi
}
trap on_exit EXIT
trap 'cleanup; exit 130' INT TERM

copy=$work/repo
mkdir -p "$copy"
echo "selftest-containers: copying the repository to $copy"
cd "$root"
# The list is written to a file first, so that a failure of git stops the script.
git ls-files -z --cached --others --exclude-standard >"$work/files"
xargs -0 sh -c 'for f do [ -f "$f" ] && printf "%s\n" "$f"; done; exit 0' sh <"$work/files" >"$work/list"
[ -s "$work/list" ] || {
	echo "selftest-containers: git listed no file" >&2
	exit 1
}
while IFS= read -r f; do
	mkdir -p "$copy/$(dirname "$f")"
	cp -p "$f" "$copy/$f"
done <"$work/list"

cd "$copy"
git init -q -b main
# The Go cache of the verification, so that no case starts by building every package again.
mkdir .cache
ln -s "$(sh "$root/scripts/check-cache.sh" sh -c 'dirname "$GOCACHE"')" .cache/check-cache
git config user.name "selftest"
git config user.email "selftest@example.invalid"
git config commit.gpgsign false
git add -A
git commit -q -m "selftest baseline"
base=$(git rev-parse HEAD)

failures=0
log=$work/containers.log
logs_dir=

# save_log keeps the whole output of the last run in a file that stays, and says where.
save_log() {
	[ -n "$logs_dir" ] || logs_dir=$(mktemp -d "${TMPDIR:-/tmp}/udns-selftest-containers-logs.XXXXXX")
	cp "$log" "$logs_dir/$failures.log"
	echo "    whole output: $logs_dir/$failures.log"
}

reset_copy() {
	git reset -q --hard "$base"
	git clean -q -fdx -e .cache
}

# expect_fail <case> <text>: make containers must fail at [containers] and its output must
# contain <text> (a fixed string).
expect_fail() {
	name=$1
	text=$2
	if make --no-print-directory containers >"$log" 2>&1; then
		echo "selftest-containers: FAIL $name: make containers passed"
		failures=$((failures + 1))
		save_log
	elif ! grep -q '^FAIL \[containers\]' "$log" || ! grep -qF -- "$text" "$log"; then
		echo "selftest-containers: FAIL $name: make containers failed, but not at [containers] with \"$text\"; last lines:"
		tail -n 25 "$log" | sed 's/^/    | /'
		failures=$((failures + 1))
		save_log
	else
		echo "selftest-containers: ok   $name:"
		grep -F -- "$text" "$log" | head -n 3 | cut -c1-200 | sed 's/^/    | /'
	fi
	reset_copy
}

# edit <file> <sed expression> changes a file of the copy, and fails the case when nothing
# changed.
edit() {
	cp "$1" "$work/before"
	sed "$2" "$work/before" >"$1"
	if cmp -s "$1" "$work/before"; then
		echo "selftest-containers: the expression $2 did not change $1" >&2
		exit 1
	fi
}

# insert_after <file> <line> <text...>: adds the lines of text after the first line equal to
# <line>, and fails the case when that line is missing.
insert_after() {
	file=$1
	line=$2
	shift 2
	cp "$file" "$work/before"
	# Each line of text is printed on its own; awk -v would reject a newline in a value.
	awk -v line="$line" -v n="$#" '
		BEGIN { for (i = 1; i <= n; i++) text[i] = ARGV[i + 1]; ARGC = 2 }
		{ print }
		!done && $0 == line { for (i = 1; i <= n; i++) print text[i]; done = 1 }' "$work/before" "$@" >"$file"
	if cmp -s "$file" "$work/before"; then
		echo "selftest-containers: the line \"$line\" is not in $file" >&2
		exit 1
	fi
}

# replace_line <file> <line> <text...>: replaces the first line equal to <line> with the lines of
# text, and fails the case when that line is missing.
replace_line() {
	file=$1
	line=$2
	shift 2
	cp "$file" "$work/before"
	# The line comes as an argument too: awk -v would read the backslash at its end as an escape.
	awk '
		BEGIN { line = ARGV[2]; n = ARGC - 3; for (i = 1; i <= n; i++) text[i] = ARGV[i + 2]; ARGC = 2 }
		!done && $0 == line { for (i = 1; i <= n; i++) print text[i]; done = 1; next }
		{ print }' "$work/before" "$line" "$@" >"$file"
	if cmp -s "$file" "$work/before"; then
		echo "selftest-containers: the line \"$line\" is not in $file" >&2
		exit 1
	fi
}

# prepend <file> <line>: adds a line at the top of a file.
prepend() {
	cp "$1" "$work/before"
	{ printf '%s\n' "$2"; cat "$work/before"; } >"$1"
}

# crlf <file> <line>: ends the first line equal to <line> with a carriage return.
crlf() {
	cp "$1" "$work/before"
	awk -v line="$2" '!done && $0 == line { printf "%s\r\n", $0; done = 1; next } { print }' "$work/before" >"$1"
	if cmp -s "$1" "$work/before"; then
		echo "selftest-containers: the line \"$2\" is not in $1" >&2
		exit 1
	fi
}

want=test/containers/dockerfile_want_test.go

# The same change in the Dockerfile and in wantDockerfile.
edit_both() {
	edit Dockerfile "$1"
	edit "$want" "$1"
}
insert_both() {
	insert_after Dockerfile "$@"
	insert_after "$want" "$@"
}
replace_both() {
	replace_line Dockerfile "$@"
	replace_line "$want" "$@"
}

compose=deploy/dev/docker-compose.yml

edit "$compose" '/pids_limit:/d'
expect_fail "pids_limit removed from Compose" "pids_limit"

edit "$compose" '/memswap_limit:/d'
expect_fail "memswap_limit removed from Compose (swap allowed)" "memswap_limit"

edit "$compose" '/^  ipc: none/d'
expect_fail "ipc: none removed from Compose" 'ipc = ""'

edit "$compose" 's|/tmp:rw,noexec,nosuid,nodev|/tmp:rw,nosuid,nodev|'
expect_fail "noexec removed from the tmpfs on /tmp" "tmpfs /tmp"

# The Compose files publish the ports on ${DEV_BIND}, set in .env.
edit .env 's|^DEV_BIND=127.0.0.1|DEV_BIND=0.0.0.0|'
expect_fail "ports published on every address" 'want 127.0.0.1'

edit .env 's|^# UDNS_ADMIN_PASSWORD=$|UDNS_ADMIN_PASSWORD=selftest-password|'
expect_fail "a secret with a value in .env" "UDNS_ADMIN_PASSWORD has a value"

# ${UDNS_BACKUP_KEY} is text for sed, not a shell expansion.
edit "$compose" 's|UDNS_BACKUP_KEY: \${UDNS_BACKUP_KEY:?[^}]*}|UDNS_BACKUP_KEY: ${UDNS_BACKUP_KEY}|'
expect_fail "a secret without \${VAR:?message} in Compose" "a secret must be"

edit .dockerignore '/^\*\*\/\*\.\[kK\]\[eE\]\[yY\]$/d'
expect_fail "*.key removed from .dockerignore" "bait.key is ignored by Git but reached the build context"

edit_both 's|--chown=0:0 --chmod=0555 /tmp/out/udns-server|--chown=10001:10001 --chmod=0755 /tmp/out/udns-server|'
expect_fail "binary owned by the service user and writable" "/usr/local/bin/udns-server is 0755 owned by 10001:10001"

# --- Task 039: the values of specs/003 are fixed in the test, not read from what it checks ---

edit_both 's|CMD \["/usr/local/bin/udns-server", "healthcheck"\]|CMD ["/usr/local/bin/udns-server", "version"]|'
expect_fail "HEALTHCHECK of the Dockerfile runs udns-server version" 'Dockerfile health check = ["CMD" "/usr/local/bin/udns-server" "version"]'

insert_after "$compose" '  stop_grace_period: 10s' '  healthcheck:' '    test: ["CMD", "/usr/local/bin/udns-server", "version"]'
expect_fail "a health check in Compose runs udns-server version" 'Compose health check = ["CMD" "/usr/local/bin/udns-server" "version"]'

edit .env 's|^DEV_CPUS=1$|DEV_CPUS=4|;s|^DEV_MEM_LIMIT=256m$|DEV_MEM_LIMIT=2g|;s|^DEV_PIDS_LIMIT=256$|DEV_PIDS_LIMIT=4096|;s|^DEV_NOFILE_SOFT=4096$|DEV_NOFILE_SOFT=65536|;s|^DEV_NOFILE_HARD=8192$|DEV_NOFILE_HARD=1048576|'
expect_fail "every limit of .env raised (4 CPUs, 2 GB, 4096 processes, nofile 65536/1048576)" "DEV_CPUS = 4, want 1 (specs/003)"

edit_both 's|^FROM test AS build$|FROM source AS build|'
expect_fail "the binary built without the test stage" "which is not built on top of the stage test"

edit .dockerignore 's|^!docs/logging.md$|!docs|'
expect_fail "all of docs/ in the build context" "docs/x.md reached the build context"

# --- Task 049: the stage test pinned, the second copy of the binary, the speed block of
# .dockerignore and the timing of the health check ---

edit_both "s|go test -count=1 -timeout=30m ./...|go test -count=1 -timeout=30m -run '^\$' ./...|"
expect_fail "the stage test runs go test -run '^\$' (no test)" "the stage test is"

edit_both 's#go test -count=1 -timeout=30m \./\.\.\.$#go test -count=1 -timeout=30m ./... || true#'
expect_fail "the stage test ends with || true" "the stage test is"

edit_both 's#go vet \./\.\.\. && go test -count=1 -timeout=30m \./\.\.\.$#go vet ./... \&\& go test -count=1 -timeout=30m ./cmd/...#'
expect_fail "the stage test tests ./cmd/... only" "the stage test is"

insert_both 'FROM deps AS source' 'ENV GOFLAGS=-run=^$'
expect_fail "GOFLAGS=-run=^\$ set in the stage source" "GOFLAGS is not allowed in the Dockerfile"

insert_both 'COPY --from=build --chown=0:0 --chmod=0555 /tmp/out/udns-server /usr/local/bin/udns-server' \
	'COPY --from=source /src/go.mod /usr/local/bin/'
expect_fail "a second COPY to the folder of the binary, from the stage source" "comes from the stage source"

insert_after .dockerignore '**/.git' 'web/dist'
expect_fail "web/dist added to the speed block of .dockerignore" "has web/dist, but no line web/dist/**"

edit .dockerignore '/^\*\*\/node_modules\/\*\*$/d'
expect_fail "the folder line of node_modules removed from .dockerignore" "has **/node_modules, but no line **/node_modules/**"

# Every line of .git: the static check sees no speed line without its folder line, and only the
# baits planted in .git folders catch it.
edit .dockerignore '/^\*\*\/\.git\(\/\*\*\)\{0,1\}$/d'
expect_fail "every .git line removed from .dockerignore" "cmd/.git/bait.go reached the build context"

edit_both 's|HEALTHCHECK --interval=10s |HEALTHCHECK --interval=8760h |'
expect_fail "HEALTHCHECK --interval=8760h" "Dockerfile health check timing: interval 8760h0m0s"

insert_after "$compose" '  stop_grace_period: 10s' '  healthcheck:' '    retries: 1000000'
expect_fail "healthcheck retries: 1000000 in Compose" 'Compose healthcheck retries = "1000000", want 3'

# --- Task 055: the whole Dockerfile in a fixed form, what Docker and the test could read
# differently, and the test files of the build context and of the stage test ---

# The fixed form: the Dockerfile changed, wantDockerfile not.
source_last='COPY --from=web /src/web/dist/ web/dist/'
insert_after Dockerfile "$source_last" "RUN find /src -name '*_test.go' -delete"
expect_fail "the stage source deletes the test files (fixed form)" \
	"found \"RUN find /src -name '*_test.go' -delete\", which wantDockerfile does not have"

insert_after Dockerfile "$source_last" 'ARG A=GOFL' 'ARG B=AGS' 'ENV ${A}${B}=-run=^$'
expect_fail "GOFLAGS set through two ARG (fixed form)" 'found "ENV ${A}${B}=-run=^$", which wantDockerfile does not have'

insert_after Dockerfile "$source_last" "RUN mkdir -p /tmp/.config/go && printf 'GOFL%s=-run=^\$\\n' AGS > /tmp/.config/go/env"
expect_fail "GOFLAGS written to the go env file by a RUN (fixed form)" "> /tmp/.config/go/env\", which wantDockerfile does not have"

insert_after Dockerfile "$source_last" 'RUN mv /usr/local/go/bin/go /usr/local/go/bin/go.real && ln -s /bin/true /usr/local/go/bin/go'
expect_fail "go replaced by another program (fixed form)" 'ln -s /bin/true /usr/local/go/bin/go", which wantDockerfile does not have'

edit Dockerfile 's|^    GOOS=\$TARGETOS GOARCH=|    sed -i s/unknown/untested/ cmd/udns-server/main.go; GOOS=$TARGETOS GOARCH=|'
expect_fail "the RUN of the stage build edits the code (fixed form)" 'line 90: found "RUN --mount=type=cache'

edit Dockerfile 's|^COPY --from=build --chown=0:0 --chmod=0555 |COPY --from=test --chown=0:0 --chmod=0555 |'
expect_fail "the binary copied from another stage (fixed form)" 'line 117: found "COPY --from=test --chown=0:0 --chmod=0555'

# What Docker and the test could read differently: refused even with wantDockerfile changed too.
replace_both 'USER 10001:10001' 'USER 10001:10001 \' ''
expect_fail "USER, a continuation and a blank line before the RUN of the stage test" "continues on line 76, which is blank"

replace_both '    go vet ./... && go test -count=1 -timeout=30m ./...' '    go vet ./... && go test -count=1 -timeout=30m ./... \' '# \' '    || true'
expect_fail "a comment inside the RUN of the stage test" "continues on line 78, which is a comment"

insert_both 'FROM deps AS source' 'ENV GO\' 'FLAGS=-run=^$'
expect_fail "ENV GO\\ and FLAGS=-run=^\$ on the next line" "ends with \\ without a space before it"

insert_both 'FROM deps AS source' 'SHELL ["/bin/true"]'
insert_both 'FROM test AS build' 'SHELL ["/bin/sh", "-c"]'
expect_fail "SHELL [\"/bin/true\"] in the stage source" "SHELL is not allowed in the Dockerfile"

insert_both "$source_last" "ONBUILD RUN find /src -name '*_test.go' -delete"
expect_fail "ONBUILD in the stage source" "ONBUILD is not allowed in the Dockerfile"

replace_both 'RUN --mount=type=cache,id=udns-server-gocache,target=/tmp/gocache,uid=10001,gid=10001 \' \
	'RUN --mount=type=cache,id=udns-server-gocache,target=/tmp/gocache,uid=10001,gid=10001 <<EOF'
replace_both '    go vet ./... && go test -count=1 -timeout=30m ./...' 'go vet ./... && go test -count=1 -timeout=30m ./... || true' 'EOF'
expect_fail "a heredoc in the stage test" "a heredoc (<<) is not allowed"

prepend Dockerfile '# escape=`'
expect_fail "# escape=\` at the top of the Dockerfile" 'line 1, "# escape=`", looks like a parser directive'

prepend Dockerfile '# check=skip=all'
expect_fail "# check=skip=all at the top of the Dockerfile" 'line 1, "# check=skip=all", looks like a parser directive'

bin_copy='COPY --from=build --chown=0:0 --chmod=0555 /tmp/out/udns-server /usr/local/bin/udns-server'
insert_both "$bin_copy" 'COPY --from=source /src/go.mod "/usr/local/bin/udns-server"'
expect_fail "a second copy to the binary, with the destination in quotes" "has quotes or backslashes in the paths of COPY/ADD"

insert_both "$bin_copy" 'COPY --from=source /src/go.mod /usr/local/bin/udns-serve\r'
expect_fail "a second copy to the binary, with a backslash and r at the end of the destination" \
	"udns-serve\\r has quotes or backslashes"

crlf Dockerfile 'CMD ["serve"]'
expect_fail "a carriage return at the end of a line" 'has the control character "\r"'

replace_both '    go vet ./... && go test -count=1 -timeout=30m ./...' "    go vet ./... && go test -count=1 -timeout=30m ./...$(printf '\t')#x"
expect_fail "a tab in the RUN of the stage test" "has a tab"

# The test files reach the build context and the stage test runs them.
printf '%s\n' '**/*_test.go' >>.dockerignore
expect_fail "**/*_test.go at the end of .dockerignore" "the build context lacks"

insert_both "$source_last" "RUN mkdir -p /tmp/.config/go && printf 'GOFL%s=-run=^\$\\n' AGS > /tmp/.config/go/env"
expect_fail "GOFLAGS=-run=^\$ in the go env file, with wantDockerfile changed too (the stage test runs no test)" \
	"[no tests to run]\" for github.com/patrickbrandao/udns-server/cmd/udns-server: its tests compiled and none ran"

# --- Task 068: what the test itself leaves in Docker ---

edit test/containers/run_test.go 's|"rm", "-f", "-v", name)|"rm", "-f", name)|'
expect_fail "the test removes a container without its anonymous volume" "the cleanup removes what was left: volume "

if [ "$failures" -ne 0 ]; then
	echo "selftest-containers: $failures case(s) failed"
	exit 1
fi
finished=1
echo "selftest-containers: all cases passed"
