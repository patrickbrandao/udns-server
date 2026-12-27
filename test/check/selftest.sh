#!/bin/sh
# Proves that `make check` and `make check-full` fail, with a clear message, for each
# defect class they must catch (tasks 002, 010, 022, 031, 039, 046, 049, 052, 060, 065, 067, 069, 098, 104, 107, 110, 111, 114, 115, 116, 119, 143 and 153), and that
# the pre-push hook checks exactly the pushed commits. The cases of the containers step are in
# test/check/selftest-containers.sh, and the ones of the steps compare, crash and fuzz in
# test/check/selftest-compare.sh; both also run alone.
#
# Usage:
#   make check-selftest                     every case, in order (the default)
#   sh test/check/selftest.sh               the same
#   sh test/check/selftest.sh --list        the names of the cases, with what each proves
#   sh test/check/selftest.sh <case>...     only these cases, in the order of --list
#
# Works on a scratch copy of the files Git would version, in a folder under TMPDIR (or /tmp),
# so the repository is never touched. The copy uses the tools of .tools/ in the repository
# (a link .tools, which Git of the copy ignores); TOOLS_DIR is refused, as make refuses it.
# Each case starts from a clean copy, injects one defect and expects the check to stop with
# "FAIL [<step>]"; when it does not, the case prints the steps and the tests that failed
# (FAIL [...], --- FAIL, panic) and the last lines, and keeps the whole output of the run in a
# file of the folder udns-selftest-logs.<random> under TMPDIR (or /tmp), named in the message
# and never removed. The case baseline proves that make check
# passes on the unchanged copy; when cases are chosen, it runs only if it is named. Needs
# what make check needs (Go, Node.js, Docker running, network) plus Google Chrome (or
# CHROME_PATH) for the browser case. The vulnerability cases download an old
# golang.org/x/crypto into the Go module cache. Slow: some cases run a whole make check or
# make check-full; all of them take about 50 minutes on an idle machine, and well over an
# hour on a loaded one (83 minutes measured).
#
# The cases release-* build the web interface, as make dist and make image do, and need a TMPDIR where
# no other user writes, nor in the folders above, which /tmp is not: on Linux, set it to a folder of
# yours, with no node_modules in it nor above.
#
# SELFTEST_KEEP=1 keeps the scratch copy.
set -eu

# name|what the case proves. The order is the order of the runs.
case_table='baseline|make check passes on the unchanged copy
fmt|a file not formatted by gofmt fails [fmt]
tidy|go.mod not tidy fails [tidy]
orphan-tag|a file behind //go:build integration, with compile and lint errors, fails [orphans]
orphan-os|a *_freebsd.go file in a folder of its own fails [orphans]
orphan-other|a file for every system but Linux (//go:build !linux), next to its *_linux.go, fails [orphans] on macOS, which builds it, as on Linux
orphan-stale|an exception of scripts/check-go-files.sh that is no longer needed fails [orphans]
ignored|a file that Git ignores in web/src/pages/logs/ fails [ignored]; with an exception by path the step passes; tool folders and output names at any depth (coverage/, .cache/, node_modules/, *.test, coverage.out, *~) fail too, .DS_Store passes
contract|a broken reference, a code of error out of the list, an example that does not follow its schema, an unknown keyword and a YAML that cannot be read in openapi.yaml fail [contract], and so does an internal/api/openapi.json that is not the same contract; make contract-write makes the last one pass
compile-arm64|a compilation error only on linux/arm64 fails [compile]
lint|an unchecked error fails [lint]
lint-linux|the same defect in a file built only on Linux fails [lint]
lint-exceptions|errorlint, gosec G101 in a test and gosec G304 in internal/config are reported
test|a failing test fails [test]
test-linux|a test that fails only on Linux fails [test-linux]
test-skip|a test that skips without an entry in scripts/test-skips.txt fails [test]
test-skip-linux|a test that skips only on Linux, without an entry, fails [test-linux]
test-skip-stale|an entry of scripts/test-skips.txt whose test does not skip fails [test]
test-no-tests|a package whose TestMain exits 0 without calling m.Run fails [test]
test-stuck|a test that never ends is stopped at the limit of scripts/check-tests.sh and fails [test], with its name and where it waits
test-norace|in make store-norace, a test of internal/store that skips without an entry, and one that fails, fail [store-norace]; a package that takes longer than the time of reference is named, and nothing fails
test-exec|scripts/test-exec.sh gives UDNS_TEST_FULL_DIR to the tests of internal/log only, not to those of another package named log
docker-down|Docker not running fails [test-linux]
coverage|83% in a package that needs 90% fails [coverage]
coverage-linux-file|a file built only on Linux, without tests, fails [coverage]
coverage-linux-package|a package built only on Linux, without tests, fails [coverage]
image-context|a test that reads a file outside the build context fails [image-test]
image-content|with files of the same path, size, date and mode in two working trees, and another content, which Docker does not ask for again, image-test tells each one its own result, whichever passes, and finds the ones of every folder; the context has the same folder name in both, and the second build, under a name made from the content, happens only then; a file of the other tree that stops the build before the tests, or tests that failed on its files when Docker has the right ones by the time of the sums, do not fail this one
image-runs|three runs of image-test at the same time in one working tree pass, each with its own link and its output whole; a folder where the link used to be is not what is built; without the sums of the files, here or in the build, or with other ones twice, the step fails and says why; a run that gets SIGHUP leaves no folder, also with dash
budget|the first-access budget test skipped fails [web-budget]
npm-scripts|make web-deps never runs an install script of npm
vuln|a reached known vulnerability fails [vuln]
vuln-imported|a vulnerable imported package passes make check and fails [vuln-full]
make-options|make -i, -n, -t, -q, -e (also in MAKEFLAGS or GNUMAKEFLAGS), MAKE and MAKEFILES never print the success line; -k stops at the first failure; with make 4, -O and -I are accepted
make-variables|variables on the command line, in MAKEFLAGS or by --eval (CHECK_STEPS, ROOT, SHELL, GO...) and a forged MAKECMDGOALS never print the success line
make-guard-variables|every variable that the Makefile sets or reads, the variables of its guard included (the list comes from the Makefile), set on the command line or in MAKEFLAGS, never prints the success line
make-old-file|make -o (also --old-file, --assume-old, after an argument that ends in a space, in MAKEFLAGS or GNUMAKEFLAGS) is refused; with the refusal of -o undone, make -o check check still fails, since the steps run before any target
tools-dir|TOOLS_DIR in the environment or on the command line is refused
check-env|npm_config_script_shell, NODE_OPTIONS, GIT_DIR and GOFLAGS in the environment do not reach the steps
release-main|make dist refuses a HEAD outside origin/main, builds it with RELEASE_REHEARSAL=1 and warns without the tag v<version>; a rehearsal carries the version <version>-rehearsal and goes to dist/rehearsal/
release-cache|a changed entry in the Go build cache and a changed module in the module cache, both proved to reach a binary built with them, do not reach the binaries of make dist, which are the same each time; a changed zip file of a module fails
release-toolchain|with a Go older than the one of go.mod, make dist and make image do not run the toolchain that is extracted in the module cache, where one was planted and proved to run; the binaries are the same
release-environment|GOAMD64, GOARM64, GOFIPS140, GOEXPERIMENT, GOFLAGS, NODE_ENV, the .npmrc and the Git configuration of HOME, and an npm workspace in a folder above do not change the binaries of make dist, with the web interface in them; npm writes nothing to the cache of the user, and no argument of scripts/release.sh skips the cleaning of the environment
release-objects|make dist refuses a commit when a file, a tree or the commit itself has another content under its name in the objects of Git, loose, in a pack or in a folder that the repository borrows from, the first two proved to reach a shared clone, and a commit that git fsck refuses, with a message of its own; in a partial clone, what the message says to run repairs it; refs/replace, info/grafts and a changed shallow file do not put a commit in origin/main
release-git-programs|no program named in the configuration of Git of HOME or of the repository (core.fsmonitor, filters, gpg.program and others), in its hooks or in the configuration of a submodule runs in make dist, each proved to run with git status, git log or git checkout
release-node|a node and modules planted in node_modules of a folder above the repository and in HOME, proved to run in a build of the interface, do not run in make dist, which gives the same binaries; when the folder of temporary files has one above it too, make dist says so and stops
release-shared|a node and a module that another process puts in a folder above the interface while make dist builds it, proved to run in a build there, do not run: make dist does not build in a folder where other users write, nor below one, takes the one of temporary files (and removes its folder there at the end) or, when that one is shared too, stops; the folder of the interface is closed to others; a node_modules that appears in a folder of the user stops make dist, and its node does not run; scripts/check-folder.sh tells the folders where others write by the mode, the group, its members and failing getent, the owner of the folder above, links, trailing newlines, BusyBox ls without +, and the access control list on macOS and Linux
release-paths|make dist refuses a core.worktree that names another repository, and to run from another one; an output folder inside the repository that Git does not ignore, written with //, through a link or as the repository itself, one with .. after a folder that does not exist and one below a file or a broken link; and it says what is wrong with a tag that names a tree or another commit
release-leftovers|make dist removes the folders and the images of runs that were killed (including the interface folder recorded in interface.at), and nothing else: the ones of a run still going stay, which then ends with the right binaries, and so do a link, folders named by a tampered interface.at (other name, .., or link) and, when ps shows nothing, every folder; an unreadable interface.at does not block later runs; a run that gets SIGTERM, SIGINT, SIGHUP or SIGQUIT leaves nothing, and one whose go command fails says so
release-image|changed entries in the build cache of Docker, proved to reach the image of docker build for both architectures, do not reach the one of make image, where Docker compiles nothing and takes no layer of an earlier build; its binaries have the sums that it prints, the same each time and with GOAMD64 and the others in the environment; they are the ones of SHA256SUMS of make dist and of docker build for both architectures, and make image refuses a SHA256SUMS that has others, also for a version, and, before the tests, one without the sum of a binary, one with two lines for it and, for a version, none
release-image-failure|make image gives no image, and leaves the one of the same name as it was, when a test of the image fails, also when the same files passed before, when the output has no result of a test, and when the binary read back from the image is another one
release-spaces|make dist and make image work in a folder with spaces and a quote in its name
release-defaults|the binary of make dist uses the defaults of the image in the image, whatever the entry point, and the ones of a host outside it; only root can write the marker of the image, and a marker with another content, or that is not a regular file, stops every command with a clear message
cdpath|with CDPATH exported, make tidy and scripts/check-cache.sh work
folder-with-spaces|in a folder with spaces and a quote in its name, tidy, orphans and ignored pass, and tidy fails for a go.mod that is not tidy
secret|a GitHub token fails [secrets]
secret-history|a token committed and then deleted fails [secrets]
allowlist|the allowlist of scripts/gitleaks.toml stays narrow
allow-comment|a gitleaks:allow comment does not silence a finding, in the files or in the history
listing-failure|a failing git ls-files fails scripts/check-secrets.sh and scripts/check-ignored.sh instead of checking no file
browser|an inline script blocked by the content security policy fails [web-browser]
hook-pass|the hook lets a passing commit through, even with MAKEFLAGS=-i in the shell
hook-failing-head|the hook blocks a failing HEAD
hook-untracked|the hook blocks a commit that only passes with an untracked file
hook-not-head|the hook blocks a broken commit that is not HEAD (bad:main)
hook-tag-unchecked|the hook checks a tag on a commit that is not in the main of the remote, also when origin/main of this repository was changed to have it
hook-tag-in-main|the hook lets a tag on a commit already in main through without a new check
hook-rewrite|the hook blocks a forced push that rewrites main; for a push to a URL, the message does not name <url>/main, which does not exist
hook-delete-main|the hook blocks deleting main
hook-delete-branch|the hook lets deleting another branch through
hook-make-options|the hook clears MAKEFLAGS, MAKE and MAKEFILES of the shell
hook-tools-dir|the hook blocks a commit with a lint finding pushed with TOOLS_DIR naming tools that always pass, and a commit that versions .tools
hook-success-line|the hook blocks a commit whose make check ends without its success line
hook-install|make hooks, also from a linked worktree, stores the absolute path of .githooks/ of the main working tree, and the hook still runs after that worktree is removed; it works in a folder with spaces and a quote in its name
hook-git-dir|the hook blocks a commit with a gofmt defect pushed with GIT_DIR or --git-dir from a subfolder and from outside the repository, and from a subfolder; a passing commit goes through from the root, a subfolder, a linked worktree and with GIT_DIR from outside
hook-every-commit|the hook blocks a gofmt defect followed by the commit that repairs it, and names the first; it checks every commit that the remote lacks, parents first and once per push, in new, updated, forced and merged branches, tags and pushes to a URL, with refs/replace, with grafts and in a shallow clone; what the remote has comes from the remote, never from an origin/main changed here, and the commit of a branch is always checked; a remote that the hook cannot ask blocks
hook-source-name|the hook takes the last three words of a line for the hash and the ref: a source whose text looks like a deletion is checked and blocked, an honest one with spaces goes through, a line out of the format blocks
hook-source-moved|over HTTP, where Git resolves the source again after the hook, the hook blocks HEAD, a branch and an expression that another command changed during the check, also from a linked worktree, and a tag; it blocks a source that changed even with no commit to check; a push by hash goes through
hook-output|no control character, written or raw, no invisible character, none that changes the direction of the text and no byte outside valid UTF-8 reaches the output, from a title, a ref or the output of make check
hook-first-push|the first push of a main whose first commit has no make check is blocked, and the message never suggests to rewrite a published commit
hook-go-work|a go.work file that Git ignores, at the root of the working tree, does not reach the clean copy: the push goes through
hook-environment|the hook blocks a commit with a gofmt defect pushed with GIT_WORK_TREE naming a tree whose scripts only print the success line, with GIT_CONFIG_* adding a filter that formats Go files on checkout, and (run by hand, as Git runs it) with SHELLOPTS=noexec and functions in the environment
hook-working-tree|the hook blocks a commit with a gofmt defect while scripts/check-env.sh, scripts/check-steps.sh or the Makefile of the working tree, changed and not committed, only print the success line; it also blocks from a linked worktree
hook-copy|the hook blocks a commit whose clean copy differs from it (.gitattributes asking for CRLF line ends), and a commit that versions .cache, where the copy gets the link to the cache of the verification
cache-growth|make check writes nothing to the Go, golangci-lint and Node.js caches of HOME and TMPDIR; a second run on the same files, in another working tree and by the hook, adds at most 100 MB to the cache of the project
cache-defect|with the caches full of the passing results of a package, a new defect in its tests, on Linux only, in lint and in go vet fails, and fails again when run again
cache-limit|a cache above its limit starts again with at most half of it, on this machine and in the Docker volume, and the tests still pass
hook-env-list|the hook keeps the same environment variables as scripts/check-env.sh
containers|the cases of test/check/selftest-containers.sh
compare-fuzz|the cases of test/check/selftest-compare.sh'

all_cases=$(printf '%s\n' "$case_table" | cut -d'|' -f1)

usage() {
	echo "usage: $0 [--list | <case>...]" >&2
	exit 2
}

selected=""
if [ "$#" -gt 0 ]; then
	case $1 in
	--list)
		[ "$#" -eq 1 ] || usage
		printf '%s\n' "$case_table" | awk -F'|' '{ printf "%-24s %s\n", $1, $2 }'
		exit 0
		;;
	-h | --help) usage ;;
	esac
	for c in "$@"; do
		if ! printf '%s\n' "$all_cases" | grep -qxF -- "$c"; then
			echo "selftest: unknown case $c; see $0 --list" >&2
			exit 2
		fi
	done
	selected=" $* "
fi

# selected_case <name>: true when the case runs.
selected_case() {
	[ -z "$selected" ] && return 0
	case $selected in
	*" $1 "*) return 0 ;;
	esac
	return 1
}

# make check-selftest runs this script from make: its options and variables stay out of
# the cases, which set them only where a case needs them.
unset MAKEFLAGS MFLAGS GNUMAKEFLAGS MAKEFILES MAKEOVERRIDES MAKELEVEL MAKE

if [ -n "${TOOLS_DIR+set}" ]; then
	echo "selftest: TOOLS_DIR is set: unset it; make refuses it, and the cases use the tools of .tools/ in the repository" >&2
	exit 2
fi

root=$(git rev-parse --show-toplevel)
tools_dir=$root/.tools
mkdir -p "$tools_dir"
gitleaks=$tools_dir/gitleaks-$(sed -n 's/^GITLEAKS_VERSION *:= *//p' "$root/Makefile")/gitleaks

# mktemp -d without a template ignores TMPDIR on macOS.
work=$(mktemp -d "${TMPDIR:-/tmp}/udns-selftest.XXXXXX")
keep=${SELFTEST_KEEP:-}
http_pid=
cache_volume=
held_pids=
release_image=
release_cache_id=
leftover_runs=
kill_held() {
	for p in $held_pids; do
		kill -9 "$p" 2>/dev/null || true
	done
	held_pids=
}
cleanup() {
	kill_held
	remove_leftover_runs
	release_image_cleanup
	if [ -n "$cache_volume" ]; then
		docker volume rm -f "$cache_volume" >/dev/null 2>&1 || true
	fi
	if [ -n "$http_pid" ]; then
		kill "$http_pid" 2>/dev/null || true
		http_pid=
	fi
	if [ -n "$keep" ]; then
		echo "selftest: scratch copy kept in $work"
	else
		chmod -R u+w "$work" 2>/dev/null || true
		rm -rf "$work"
	fi
}
# What the cases of the image left in Docker: their images, the ones that lost their name to another
# of the case included, and what is in the cache of their Dockerfile. The empty cache goes away with the limit of Docker: nothing here prunes it.
release_image_cleanup() {
	if [ -n "$release_cache_id" ]; then
		in_release_cache 'rm -rf /tmp/gocache/*' >/dev/null 2>&1 ||
			echo "selftest: the build cache $release_cache_id of Docker was not emptied" >&2
		release_cache_id=
	fi
	if [ -n "$release_image" ]; then
		docker image rm "$release_image:plain" "$release_image:0.0.1-rehearsal" "$release_image:0.0.1" >/dev/null 2>&1 || true
		nameless=$(images_of_the_case)
		# shellcheck disable=SC2086 # One word for each image.
		[ -z "$nameless" ] || docker image rm -f $nameless >/dev/null 2>&1 || true
		release_image=
	fi
}
finished=
on_exit() {
	rc=$?
	cleanup
	# After a syntax error (also from a change to this file while it runs) sh may exit with
	# status 0 without running the cases after it: only reaching the end passes.
	if [ -z "$finished" ]; then
		echo "selftest: stopped before the last case" >&2
		[ "$rc" -ne 0 ] || rc=1
	fi
	exit "$rc"
}
trap on_exit EXIT

copy=$work/repo
mkdir -p "$copy"

echo "selftest: copying the repository to $copy"
cd "$root"
# The list is written to a file first, so that a failure of git stops the script.
git ls-files -z --cached --others --exclude-standard >"$work/files"
xargs -0 sh -c 'for f do [ -f "$f" ] && printf "%s\n" "$f"; done; exit 0' sh <"$work/files" >"$work/list"
[ -s "$work/list" ] || {
	echo "selftest: git listed no file" >&2
	exit 1
}
while IFS= read -r f; do
	mkdir -p "$copy/$(dirname "$f")"
	cp -p "$f" "$copy/$f"
done <"$work/list"

cd "$copy"
git init -q -b main
# The tools of the repository, as the pre-push hook links them into its copy.
ln -s "$tools_dir" .tools
printf '/.tools\n' >>.git/info/exclude
# The Go cache of the verification (scripts/check-cache.sh), as the hook links it: the cases run
# with it full, and what they add stays under its limit.
shared_cache=$(sh "$root/scripts/check-cache.sh" sh -c 'dirname "$GOCACHE"')
mkdir .cache
ln -s "$shared_cache" .cache/check-cache
git config user.name "selftest"
git config user.email "selftest@example.invalid"
git config commit.gpgsign false
git config tag.gpgsign false
git add -A
git commit -q -m "selftest baseline"
base=$(git rev-parse HEAD)

failures=0
log=$work/check.log
: >"$log"
current_case=start
logs_dir=
saved_log=

# run_target <target> runs make <target> in the copy, with the repository tools.
run_target() {
	make --no-print-directory "$1" >"$log" 2>&1
}

reset_copy() {
	git checkout -q main 2>/dev/null || true
	git reset -q --hard "$base"
	git clean -q -fd
}

ok() {
	printf 'selftest: ok   %s\n' "$1"
}

bad() {
	printf 'selftest: FAIL %s\n' "$1"
	failures=$((failures + 1))
	save_log
}

# save_log keeps the whole output of the last run in a file that stays after the selftest, once
# per run, and says where: a step that fails by chance may not fail again.
save_log() {
	[ -s "$log" ] || return 0
	if [ -n "$saved_log" ] && cmp -s "$log" "$saved_log"; then
		return 0
	fi
	[ -n "$logs_dir" ] || logs_dir=$(mktemp -d "${TMPDIR:-/tmp}/udns-selftest-logs.XXXXXX")
	logs_count=$((${logs_count:-0} + 1))
	saved_log=$logs_dir/$current_case-$logs_count.log
	cp "$log" "$saved_log"
	echo "    whole output of the last run: $saved_log"
}

# show_log prints, from the output of the last run, the steps and the tests that failed (a
# failing test is named in its --- FAIL line, which the last lines may not reach), then the
# last lines.
show_log() {
	save_log
	if grep -qE '^FAIL \[|^ *--- FAIL|^FAIL[[:space:]]|^panic:' "$log"; then
		echo "    failed steps and tests:"
		grep -E '^FAIL \[|^ *--- FAIL|^FAIL[[:space:]]|^panic:' "$log" | head -n 40 | cut -c1-200 | sed 's/^/    | /'
	fi
	echo "    last lines:"
	tail -n 25 "$log" | cut -c1-200 | sed 's/^/    | /'
}

# expect_fail_in <target> <case> <step> [<text>]: make <target> must fail at the given
# step and, when <text> is given, its output must contain <text> (a basic regex).
expect_fail_in() {
	target=$1
	name=$2
	step=$3
	text=${4:-}
	if run_target "$target"; then
		bad "$name: make $target passed, expected FAIL [$step]"
		show_log
	elif ! grep -q "^FAIL \[$step\]" "$log"; then
		bad "$name: make $target failed, but not at [$step]"
		show_log
	elif [ -n "$text" ] && ! grep -q -- "$text" "$log"; then
		bad "$name: make $target failed at [$step], but the output lacks \"$text\""
		show_log
	else
		ok "$name: make $target failed at [$step]:"
		if [ -n "$text" ]; then
			grep -m 3 -- "$text" "$log" | cut -c1-200 | sed 's/^/    | /'
		fi
		grep -B 3 "^FAIL \[$step\]" "$log" | cut -c1-200 | sed 's/^/    | /'
	fi
	reset_copy
}

expect_fail() {
	expect_fail_in check "$@"
}

# rand <n> prints n random letters and digits.
rand() {
	LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c "$1"
}

# randhex <n> prints n random hexadecimal digits.
randhex() {
	LC_ALL=C tr -dc '0-9a-f' </dev/urandom | head -c "$1"
}

# github_token prints a token of the GitHub rule of gitleaks, made at run time, so that no
# secret is stored in the repository.
github_token() {
	printf 'ghp_%s' "$(rand 36)"
}

# The comment that gitleaks would read as "allow this line", built at run time so that the
# repository never holds it.
allow_comment="gitleaks"":allow"

zz_doc() {
	mkdir -p internal/zzselftest
	cat >internal/zzselftest/doc.go <<'EOF'
// Package zzselftest holds defects injected by test/check/selftest.sh.
package zzselftest
EOF
}

zz_failing_test() {
	mkdir -p internal/zzselftest
	cat >internal/zzselftest/zz_test.go <<'EOF'
package zzselftest

import "testing"

func TestDeliberateFailure(t *testing.T) {
	t.Fatal("selftest: deliberate failure")
}
EOF
}

# --- Baseline ---------------------------------------------------------------------------
case_baseline() {
	echo "selftest: baseline, make check must pass on the unchanged copy"
	if ! run_target check; then
		echo "selftest: the baseline fails; fix make check first."
		show_log
		exit 1
	fi
	if ! grep -qx 'check: all steps passed' "$log"; then
		echo "selftest: the baseline passed without the line \"check: all steps passed\""
		show_log
		exit 1
	fi
	ok "baseline passes"
}

# --- Formatting -----------------------------------------------------------------------
case_fmt() {
	mkdir -p internal/zzselftest
	printf 'package zzselftest\n\n// F is badly formatted.\nfunc   F( ) int { return 1 }\n' >internal/zzselftest/fmt.go
	expect_fail "formatting" fmt
}

# --- go.mod not tidy (task 010, item 10) -------------------------------------------------
case_tidy() {
	# The module still imports go.yaml.in/yaml/v4, whose requirement is removed.
	sed '/go.yaml.in\/yaml\/v4/d' go.mod >go.mod.new && mv go.mod.new go.mod
	expect_fail "go.mod not tidy" tidy
}

# --- Go files built by no checked platform (task 031, item 3) ---------------------------
# The file compiles nowhere (undefinedSymbol) and has a lint finding (errcheck), but no
# step builds it: only [orphans] sees it.
case_orphan_tag() {
	zz_doc
	cat >internal/zzselftest/integration.go <<'EOF'
//go:build integration

package zzselftest

import "os"

// Broken does not compile and ignores the error of os.Remove.
func Broken() int {
	os.Remove("x")
	return undefinedSymbol
}
EOF
	expect_fail "file behind //go:build integration" orphans "internal/zzselftest/integration.go (a build constraint"
}

case_orphan_os() {
	mkdir -p internal/zzfreebsd
	cat >internal/zzfreebsd/sock_freebsd.go <<'EOF'
// Package zzfreebsd holds defects injected by test/check/selftest.sh.
package zzfreebsd

// Broken does not compile.
func Broken() int { return undefinedSymbol }
EOF
	expect_fail "*_freebsd.go in a folder of its own" orphans "internal/zzfreebsd/sock_freebsd.go"
}

# The usual pair: without the step, the file for the other systems passes make check on macOS,
# where the local lint and tests build it, and nothing checks it on a Linux machine (task 065).
case_orphan_other() {
	zz_doc
	cat >internal/zzselftest/sock_linux.go <<'EOF'
package zzselftest

// System names the system of the sockets.
func System() string { return "linux" }
EOF
	cat >internal/zzselftest/sock_other.go <<'EOF'
//go:build !linux

package zzselftest

// System names the system of the sockets.
func System() string { return "other" }
EOF
	if [ "$(go env GOOS)" = linux ]; then
		reason="a build constraint excludes it"
	else
		reason="only this machine, "
	fi
	expect_fail "file behind //go:build !linux" orphans "internal/zzselftest/sock_other.go ($reason"
}

case_orphan_stale() {
	# internal/zzselftest/doc.go is built on every platform: an exception for it is not
	# needed.
	zz_doc
	awk '{ print } /^exceptions=.$/ { print "internal/zzselftest/doc.go" }' \
		scripts/check-go-files.sh >scripts/check-go-files.sh.new
	mv scripts/check-go-files.sh.new scripts/check-go-files.sh
	if ! grep -qx 'internal/zzselftest/doc.go' scripts/check-go-files.sh; then
		bad "stale exception: could not add an exception to scripts/check-go-files.sh"
		reset_copy
		return
	fi
	expect_fail "stale exception" orphans "no longer needed"
}

# --- A file that Git ignores in a source folder (task 039, item 9) -----------------------
# Inside web/src/, a logs/ folder versions only code files: a fixture next to them is left out
# by git add -A without a word. The step names it; with an exception by path in .gitignore
# and .dockerignore (docs/docker.md), it passes.
case_ignored() {
	fixture=web/src/pages/logs/fixtures.json
	mkdir -p "$(dirname "$fixture")"
	printf '{"selftest": true}\n' >"$fixture"
	if ! git check-ignore -q -- "$fixture"; then
		bad "ignored file: $fixture is not ignored by Git, so it proves nothing"
		rm -rf "$(dirname "$fixture")"
		reset_copy
		return
	fi
	expect_fail "file that Git ignores in web/src/pages/logs" ignored "$fixture"
	mkdir -p "$(dirname "$fixture")"
	printf '{"selftest": true}\n' >"$fixture"
	printf '!/%s\n' "$fixture" >>.gitignore
	printf '!%s\n' "$fixture" >>.dockerignore
	if git check-ignore -q -- "$fixture"; then
		bad "ignored file: the exception at the end of .gitignore did not version $fixture"
	elif run_target ignored && grep -q 'no file that Git ignores' "$log"; then
		ok "ignored file: with an exception by path, make ignored passes"
	else
		bad "ignored file: make ignored failed with the exception by path"
		show_log
	fi
	# git clean in reset_copy keeps ignored files: the fixture would fail the next cases.
	rm -rf "$(dirname "$fixture")"
	reset_copy
	if [ -n "$(git ls-files --others --ignored --exclude-standard -- web/src)" ]; then
		echo "selftest: case ignored left ignored files in web/src of the copy" >&2
		exit 1
	fi

	# Task 049: a tool folder or an output name is no pass at any depth. Each of these was
	# accepted before; make check writes none of them into the source folders.
	tool_files="internal/z/coverage/server.key internal/x/prod.test internal/x/coverage.out internal/w/.cache/id_rsa
internal/y/node_modules/evil/evil.go cmd/x/server.pem~"
	for f in $tool_files; do
		mkdir -p "$(dirname "$f")"
		printf 'selftest\n' >"$f"
		if ! git check-ignore -q -- "$f"; then
			bad "ignored file: $f is not ignored by Git, so it proves nothing"
		fi
	done
	if run_target ignored; then
		bad "ignored file: make ignored passed with tool folders and output names in internal/ and cmd/"
	else
		missing=""
		for f in $tool_files; do
			grep -qF "  $f " "$log" || missing="$missing $f"
		done
		if [ -n "$missing" ]; then
			bad "ignored file: make ignored failed without naming$missing"
			show_log
		else
			ok "ignored file: tool folders and output names fail at any depth:"
			grep -F '    (' "$log" | cut -c1-160 | sed 's/^/    | /'
		fi
	fi
	rm -rf internal/z internal/x internal/w internal/y cmd/x
	# .DS_Store, which the Finder of macOS writes in any folder, passes.
	mkdir -p internal/zzselftest
	printf 'selftest\n' >internal/zzselftest/.DS_Store
	if run_target ignored && grep -q 'no file that Git ignores' "$log"; then
		ok "ignored file: .DS_Store passes"
	else
		bad "ignored file: make ignored failed with a .DS_Store"
		show_log
	fi
	rm -rf internal/zzselftest
	reset_copy
	if [ -n "$(git ls-files --others --ignored --exclude-standard -- cmd internal web/src test)" ]; then
		echo "selftest: case ignored left ignored files in the source folders of the copy" >&2
		exit 1
	fi
}

# --- The contract of the API (task 119) ---------------------------------------------------
# contract_defect <label> <sed expression> <text>: the expression must change openapi.yaml, and
# make check must stop at [contract] with the text.
contract_defect() {
	sed "$2" openapi.yaml >openapi.yaml.new
	mv openapi.yaml.new openapi.yaml
	if git diff --quiet -- openapi.yaml; then
		bad "contract, $1: the change was not made in openapi.yaml, so it proves nothing"
		return
	fi
	expect_fail_in contract "contract, $1" contract "$3"
}

case_contract() {
	sed 's|schemas/ZonePage"|schemas/ZonePages"|' openapi.yaml >openapi.yaml.new
	mv openapi.yaml.new openapi.yaml
	expect_fail "contract, broken reference" contract 'schemas/ZonePages" leads nowhere'
	contract_defect "code out of the list" 's|x-codes: \[zone_exists\]|x-codes: [zone_is_there]|' \
		'the code zone_is_there is not in x-problem-codes'
	contract_defect "invalid example" 's|serial: 1769860800|serial: soon|' 'serial: is string, and not integer'
	contract_defect "unknown keyword" 's|^      maxLength: 64$|      maxLenght: 64|' 'the keyword maxLenght is not one of those'
	contract_defect "YAML that cannot be read" 's|^openapi: 3.1.0$|openapi: [|' 'cannot be read'
	contract_defect "stale openapi.json" 's|title: udns-server API|title: Another API|' 'run make contract-write'

	sed 's|title: udns-server API|title: Another API|' openapi.yaml >openapi.yaml.new
	mv openapi.yaml.new openapi.yaml
	if run_target contract-write && run_target contract && grep -q 'Another API' internal/api/openapi.json; then
		ok "contract: after make contract-write, make contract passes"
	else
		bad "contract: make contract-write did not make make contract pass"
		show_log
	fi
	reset_copy
}

# --- Compilation error only on linux/arm64, in a package that no main imports (item 2) --
case_compile_arm64() {
	zz_doc
	cat >internal/zzselftest/arm64.go <<'EOF'
//go:build linux && arm64

package zzselftest

// Broken does not compile.
func Broken() int { return undefinedSymbol }
EOF
	expect_fail "compilation error only on linux/arm64" compile "linux/arm64"
}

# --- Lint: an unchecked error (errcheck) ----------------------------------------------
case_lint() {
	mkdir -p internal/zzselftest
	cat >internal/zzselftest/lint.go <<'EOF'
// Package zzselftest holds defects injected by test/check/selftest.sh.
package zzselftest

import "os"

// Remove ignores the error of os.Remove.
func Remove(name string) {
	os.Remove(name)
}
EOF
	expect_fail "lint" lint
}

# --- Lint: the same defect in a file built only on Linux (item 4) ----------------------
case_lint_linux() {
	mkdir -p internal/dns/sock
	cat >internal/dns/sock/doc.go <<'EOF'
// Package sock holds defects injected by test/check/selftest.sh.
package sock
EOF
	cat >internal/dns/sock/sock_linux.go <<'EOF'
//go:build linux

package sock

import "os"

// Remove ignores the error of os.Remove.
func Remove(name string) {
	os.Remove(name)
}
EOF
	# On a Linux machine, the lint of this machine catches it; elsewhere, the lint for Linux.
	if [ "$(go env GOOS)" = linux ]; then where="on this machine"; else where="for linux/"; fi
	expect_fail "lint of a file built only on Linux" lint "$where"
}

# --- Lint: the exceptions removed by task 010 stay removed (item 6) ---------------------
# errorlint (%v on an error), gosec G101 in a test and gosec G304 in internal/config.
case_lint_exceptions() {
	mkdir -p internal/zzselftest internal/config
	cat >internal/zzselftest/errorf.go <<'EOF'
// Package zzselftest holds defects injected by test/check/selftest.sh.
package zzselftest

import "fmt"

// Wrap hides err from errors.Is and errors.As.
func Wrap(err error) error {
	return fmt.Errorf("wrap: %v", err)
}
EOF
	# The value is random, so that gosec finds enough entropy and the repository holds none.
	printf 'package zzselftest\n\nimport "testing"\n\nconst adminPassword = "%s"\n\nfunc TestCred(t *testing.T) {\n\tif adminPassword == "" {\n\t\tt.Fatal("empty")\n\t}\n}\n' \
		"$(rand 32)" >internal/zzselftest/cred_test.go
	cat >internal/config/zzselftest.go <<'EOF'
package config

import "os"

// zzRead reads a file named by a variable.
func zzRead(name string) ([]byte, error) {
	return os.ReadFile(name)
}
EOF
	if run_target check; then
		bad "lint exceptions: make check passed, expected FAIL [lint]"
	elif grep -q "^FAIL \[lint\]" "$log" && grep -q "(errorlint)" "$log" &&
		grep -q "G101" "$log" && grep -q "G304" "$log"; then
		ok "lint exceptions: errorlint, gosec G101 in a test and gosec G304 in internal/config are reported:"
		grep -E "\(errorlint\)|G101|G304" "$log" | sort -u | cut -c1-200 | sed 's/^/    | /'
	else
		bad "lint exceptions: not every finding was reported at [lint]"
		show_log
	fi
	reset_copy
}

# --- Failing test ---------------------------------------------------------------------
case_test() {
	zz_failing_test
	expect_fail "test" test
}

# --- A test that fails only on Linux (item 4) ------------------------------------------
case_test_linux() {
	zz_doc
	cat >internal/zzselftest/zz_linux_test.go <<'EOF'
package zzselftest

import "testing"

func TestDeliberateFailureOnLinux(t *testing.T) {
	t.Fatal("selftest: deliberate failure on Linux")
}
EOF
	expect_fail "test that fails only on Linux" test-linux "deliberate failure on Linux"
}

# --- Skipped tests (task 039, item 12) -------------------------------------------------------
# A skipped test checks nothing: it fails the step unless scripts/test-skips.txt has an entry
# for that run, and an entry whose test does not skip fails too.
case_test_skip() {
	mkdir -p internal/zzselftest
	cat >internal/zzselftest/zz_test.go <<'EOF'
package zzselftest

import "testing"

func TestDeliberateSkip(t *testing.T) {
	t.Skip("selftest: deliberate skip")
}
EOF
	expect_fail "test skipped on this machine" test "UNKNOWN internal/zzselftest TestDeliberateSkip"
}

case_test_skip_linux() {
	mkdir -p internal/zzselftest
	cat >internal/zzselftest/zz_test.go <<'EOF'
package zzselftest

import (
	"runtime"
	"testing"
)

func TestSkipOnLinux(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("selftest: deliberate skip on Linux")
	}
}
EOF
	# On a Linux machine, the run on this machine skips it too.
	if [ "$(go env GOOS)" = linux ]; then step=test; else step=test-linux; fi
	expect_fail "test skipped only on Linux" "$step" "UNKNOWN internal/zzselftest TestSkipOnLinux"
}

case_test_skip_stale() {
	mkdir -p internal/zzselftest
	cat >internal/zzselftest/zz_test.go <<'EOF'
package zzselftest

import "testing"

func TestRuns(t *testing.T) {}
EOF
	printf '%s internal/zzselftest TestRuns selftest: an entry whose test runs\n' "$(go env GOOS)" >>scripts/test-skips.txt
	expect_fail "entry of scripts/test-skips.txt whose test does not skip" test "internal/zzselftest TestRuns"
}

# --- A package that runs no test (task 049, item 4) ----------------------------------------
# A TestMain that exits 0 without calling m.Run: go test prints ok and no test starts.
case_test_no_tests() {
	zz_doc
	cat >internal/zzselftest/zz_test.go <<'EOF'
package zzselftest

import (
	"os"
	"testing"
)

func TestMain(m *testing.M) { os.Exit(0) }

func TestNeverRuns(t *testing.T) {
	t.Fatal("selftest: this test never runs")
}
EOF
	expect_fail "TestMain that exits without m.Run" test "NO TESTS internal/zzselftest"
}

# --- A test that never ends (task 103) --------------------------------------------------------
# The limit is long, so that a loaded machine does not fail good tests. Here it is 20 seconds, and
# only the package of this test runs: the others would reach the limit too, and the ones that start
# processes would leave them behind.
case_test_stuck() {
	mkdir -p internal/zzselftest
	cat >internal/zzselftest/zz_test.go <<'EOF'
package zzselftest

import "testing"

func TestDeliberatelyStuck(t *testing.T) {
	zzWait(make(chan int))
}

func zzWait(c chan int) { <-c }
EOF
	sed -e 's/^test_timeout=.*/test_timeout=20s/' -e 's/^test_slow=.*/test_slow=10s/' -e '/go test -json /s|\./\.\.\.|./internal/zzselftest|' \
		scripts/check-tests.sh >"$work/changed"
	if ! grep -q '^test_timeout=20s$' "$work/changed" || ! grep -q '^test_slow=10s$' "$work/changed" ||
		[ "$(grep -c 'go test -json .* \./internal/zzselftest' "$work/changed")" -ne 2 ]; then
		bad "test that never ends: scripts/check-tests.sh changed, and this case could not set its limit and its package"
		reset_copy
		return
	fi
	cp "$work/changed" scripts/check-tests.sh
	if run_target check; then
		bad "test that never ends: make check passed, expected FAIL [test]"
		show_log
	elif grep -q "^FAIL \[test\]" "$log" && grep -q "^panic: test timed out after 20s" "$log" &&
		grep -q "TestDeliberatelyStuck (" "$log" && grep -q "zzselftest\.zzWait(" "$log"; then
		ok "test that never ends: make check failed at [test], with the name of the test and its stack:"
		grep -E "^FAIL \[test\]|TestDeliberatelyStuck \(|zzselftest\.zzWait\(" "$log" | sort -u | cut -c1-200 | sed 's/^/    | /'
	else
		bad "test that never ends: the output lacks FAIL [test], the name of the test or its stack"
		show_log
	fi
	if [ "$(grep -c '^testreport: warning: the tests of internal/zzselftest took 2.* more than 10s;' "$log")" -eq 2 ]; then
		ok "package that takes longer than test_slow: both runs name it, with its time"
	else
		bad "package that takes longer than test_slow: the two runs do not name it"
		show_log
	fi
	reset_copy
}

# --- The tests without the race detector (task 107) -------------------------------------------
# One quick test in the place of the ones of internal/store, which are not what is proved here.
case_test_norace() {
	norace_test() {
		git rm -q -f 'internal/store/*_test.go'
		printf 'package store\n\nimport "testing"\n\nfunc TestZZ(t *testing.T) {%s}\n' "$1" >internal/store/zz_test.go
	}
	norace_test ''
	sed 's/^test_slow=.*/test_slow=1ns/' scripts/check-tests.sh >"$work/changed"
	cp "$work/changed" scripts/check-tests.sh
	if run_target store-norace && grep -q '^ok .*/internal/store' "$log" &&
		grep -q '^testreport: warning: the tests of internal/store took ' "$log"; then
		ok "store-norace: a package that takes longer than test_slow is named, and nothing fails:"
		grep '^testreport: warning' "$log" | sed 's/^/    | /'
	else
		bad "store-norace: the step failed, or did not name a package that takes longer than test_slow"
		show_log
	fi
	reset_copy
	# The limit of time of the script, and not the one of go test, reaches the tests.
	norace_test ' t.Fatal("selftest: the limit is", flag.Lookup("test.timeout").Value) '
	sed 's/^import "testing"$/import (\n"flag"\n"testing"\n)/' internal/store/zz_test.go >"$work/changed"
	cp "$work/changed" internal/store/zz_test.go
	sed 's/^test_timeout=.*/test_timeout=77m/' scripts/check-tests.sh >"$work/changed"
	cp "$work/changed" scripts/check-tests.sh
	expect_fail_in store-norace "limit of time without the race detector" store-norace "selftest: the limit is 1h17m0s"
	norace_test ' t.Skip("selftest: deliberate skip") '
	expect_fail_in store-norace "test skipped without the race detector" store-norace "UNKNOWN internal/store TestZZ"
	norace_test ' t.Fatal("selftest: deliberate failure") '
	expect_fail_in store-norace "test that fails without the race detector" store-norace "deliberate failure"
}

# --- The variable of the full file system goes to internal/log only (task 049, item 5) --------
# scripts/test-exec.sh runs in the folder of the package, as go test -exec runs it. A test
# binary of cmd/zzselftest/log is also named log.test, and must not get the variable.
case_test_exec() {
	mkdir -p cmd/zzselftest/log
	printf '#!/bin/sh\nprintf "UDNS_TEST_FULL_DIR=%%s\\n" "${UDNS_TEST_FULL_DIR:-}"\n' >"$work/log.test"
	chmod +x "$work/log.test"
	got_log=$(cd internal/log && env -u UDNS_TEST_FULL_DIR sh ../../scripts/test-exec.sh "$work/log.test")
	got_other=$(cd cmd/zzselftest/log && env -u UDNS_TEST_FULL_DIR sh ../../../scripts/test-exec.sh "$work/log.test")
	if [ "$got_log" != "UDNS_TEST_FULL_DIR=/udns-full" ]; then
		bad "test-exec: the tests of internal/log got \"$got_log\", want UDNS_TEST_FULL_DIR=/udns-full"
	elif [ "$got_other" != "UDNS_TEST_FULL_DIR=" ]; then
		bad "test-exec: the tests of cmd/zzselftest/log got \"$got_other\", want no UDNS_TEST_FULL_DIR"
	else
		ok "test-exec: internal/log gets $got_log; cmd/zzselftest/log, whose binary is also log.test, gets none"
	fi
	rm -f "$work/log.test"
	reset_copy
}

# --- Docker not running (item 4): the Linux tests fail, they are not skipped -----------
case_docker_down() {
	# In a subshell: a variable set before a function call outlives the call in sh.
	if (
		DOCKER_HOST=unix:///nonexistent/docker.sock
		export DOCKER_HOST
		run_target check
	); then
		bad "Docker not running: make check passed, expected FAIL [test-linux]"
	elif grep -q "^FAIL \[test-linux\] Docker is not running" "$log"; then
		ok "Docker not running: make check failed at [test-linux]:"
		grep "^FAIL \[test-linux\]" "$log" | sed 's/^/    | /'
	else
		bad "Docker not running: make check did not fail with the expected message"
		show_log
	fi
	reset_copy
}

# --- Coverage: 83% in a package that needs 90% ------------------------------------------
# internal/dns/... needs 90%; 5 of 6 statements are covered. The same code would pass
# the 70% minimum of other packages.
case_coverage() {
	mkdir -p internal/dns/zzselftest
	cat >internal/dns/zzselftest/class.go <<'EOF'
// Package zzselftest holds defects injected by test/check/selftest.sh.
package zzselftest

// Class returns a label for n.
func Class(n int) string {
	switch n {
	case 1:
		return "a"
	case 2:
		return "b"
	case 3:
		return "c"
	case 4:
		return "d"
	}
	return "e"
}
EOF
	cat >internal/dns/zzselftest/class_test.go <<'EOF'
package zzselftest

import "testing"

func TestClass(t *testing.T) {
	for n, want := range map[int]string{1: "a", 2: "b", 3: "c", 4: "d"} {
		if got := Class(n); got != want {
			t.Errorf("Class(%d) = %q, want %q", n, got, want)
		}
	}
}
EOF
	expect_fail "coverage" coverage
}

# --- Coverage: a file built only on Linux, without tests (item 4) ----------------------
# On this machine the package is 100% covered; on Linux, sock_linux.go adds statements
# that no test runs.
case_coverage_linux_file() {
	mkdir -p internal/dns/sock
	cat >internal/dns/sock/sock.go <<'EOF'
// Package sock holds defects injected by test/check/selftest.sh.
package sock

// Double returns 2n.
func Double(n int) int { return 2 * n }
EOF
	cat >internal/dns/sock/sock_test.go <<'EOF'
package sock

import "testing"

func TestDouble(t *testing.T) {
	if Double(2) != 4 {
		t.Fatal("Double(2) != 4")
	}
}
EOF
	cat >internal/dns/sock/sock_linux.go <<'EOF'
//go:build linux

package sock

// Kind returns a label for n.
func Kind(n int) string {
	if n > 0 {
		return "positive"
	}
	if n < 0 {
		return "negative"
	}
	return "zero"
}
EOF
	expect_fail "coverage of a file built only on Linux" coverage "internal/dns/sock.*below minimum"
}

# --- Coverage: a package whose files all build only on Linux, without tests (item 4) ---
case_coverage_linux_package() {
	mkdir -p internal/zzlinux
	cat >internal/zzlinux/only_linux.go <<'EOF'
//go:build linux

// Package zzlinux holds defects injected by test/check/selftest.sh.
package zzlinux

// Kind returns a label for n.
func Kind(n int) string {
	if n > 0 {
		return "positive"
	}
	return "other"
}
EOF
	expect_fail "coverage of a package built only on Linux" coverage "internal/zzlinux.*below minimum"
}

# --- A test that reads a file outside the build context (task 031, addition) -------------
# The case of commit 2bc626b: the test passes on this machine and in the Linux container,
# which see the whole repository, and fails in the test stage of the image, whose context
# (.dockerignore) leaves README.md out.
case_image_context() {
	zz_doc
	cat >internal/zzselftest/readme_test.go <<'EOF'
package zzselftest

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadsOutsideTheBuildContext(t *testing.T) {
	if _, err := os.ReadFile(filepath.Join("..", "..", "README.md")); err != nil {
		t.Fatal(err)
	}
}
EOF
	expect_fail "test that reads a file outside the build context" image-test "README.md"
}

# --- The content that the image tests (task 114) ---------------------------------------------------
# zz_image_test <content> <file>: a test that passes only when the content is "right". Any two are of the
# same size.
zz_image_test() {
	printf '%s\n' 'package zzselftest' '' 'import "testing"' '' 'func TestContent(t *testing.T) {' \
		"	if content := \"$1\"; content != \"right\" {" '		t.Fatal("selftest: the content is " + content)' '	}' '}' >"$2"
}

# context_docker <folder>: a docker that writes the last argument of each build, the context, and the
# folder that it is, to <folder>/contexts, runs <folder>/before before it, and whose result goes through
# <folder>/after.
context_docker() {
	mkdir -p "$1/bin"
	: >"$1/contexts"
	printf ':\n' >"$1/after"
	printf ':\n' >"$1/before"
	cat >"$1/bin/docker" <<EOF
#!/bin/sh
real="$(command -v docker)"
[ "\$1" = buildx ] || exec "\$real" "\$@"
for last; do :; done
echo "\$(cd "\$last" && pwd -P) \$(cd "\$(dirname "\$last")" && pwd -P)/\$(basename "\$last")" >>"$1/contexts"
. "$1/before"
"\$real" "\$@" || exit
. "$1/after"
EOF
	chmod +x "$1/bin/docker"
}

# twin_of_here: the same files in another working tree, $twin.
twin_of_here() {
	rm -rf "$twin"
	mkdir "$twin"
	git ls-files -z --cached --others --exclude-standard | tar --null -T - -cf - | tar xpf - -C "$twin"
	git -C "$twin" init -q -b main
}

case_image_content() {
	echo "selftest: image-test, files of two working trees that Docker cannot tell apart"
	lab=$work/lab
	here=$(pwd -P)
	twin=$(cd "$work" && pwd -P)/twin
	context_docker "$lab"
	quick_dockerfile
	zz=internal/zzselftest/zz_test.go
	# Files that no test looks at, in the other folders of the build: the list has to have them too.
	mkdir -p cmd/zzselftest
	printf '// Package zzselftest is here.\npackage zzselftest\n' >cmd/zzselftest/doc.go
	printf '// It is here.\npackage web\n' >web/zzselftest.go
	for second in wrong right; do
		[ "$second" = right ] && first=wrong || first=right
		# The run of another working tree of this machine, between the two, would have its files sent again:
		# then nothing was proved, and the pair is made again.
		for try in 1 2 3; do
			zz_image_test "$first" "$zz"
			twin_of_here
			zz_image_test "$second" "$twin/$zz"
			touch -r "$zz" "$twin/$zz"
			for f in cmd/zzselftest/doc.go web/zzselftest.go; do
				touch "$f" # another date than in the try before
				sed 's/is here/is away/' "$f" >"$twin/$f"
				touch -r "$f" "$twin/$f"
			done
			: >"$lab/contexts"
			first_passed=1
			run_target image-test || first_passed=
			first_text=$(grep -o 'selftest: the content is [a-z]*' "$log" | head -n 1)
			first_again=$(grep -c 'Building again as' "$log" || true)
			second_passed=1
			(cd "$twin" && PATH="$lab/bin:$PATH" && run_target image-test) || second_passed=
			second_text=$(grep -o 'selftest: the content is [a-z]*' "$log" | head -n 1)
			! grep -q 'Building again as udns-server-context-' "$log" || break
		done
		[ "$first" = right ] && want='1///selftest: the content is wrong' || want='/selftest: the content is wrong/1/'
		if [ "$first_passed/$first_text/$second_passed/$second_text" != "$want" ]; then
			bad "image content: with $first kept and $second here, image-test gave \"$first_passed/$first_text/$second_passed/$second_text\", want \"$want\""
			show_log
		elif [ "$first_again" -ne 0 ] || ! grep -q 'the build has another content in 3 file(s), such as ./cmd/zzselftest/doc.go: ' "$log"; then
			bad "image content: in $try tries, Docker did not keep the $first content of three files for another working tree, so it proves nothing, or the first run built twice ($first_again)"
			show_log
		else
			ok "image content: with $first kept and $second here, each working tree has its own result:"
			grep 'Building again as' "$log" | cut -c1-330 | sed 's/^/    | /'
		fi
		[ "$second" = wrong ] || continue
		# The same files again: no other name.
		names=$(sed 's/.*\///' "$lab/contexts" | sort -u | tr '\n' ' ')
		(cd "$twin" && PATH="$lab/bin:$PATH" && run_target image-test) || true
		if [ "$(sed 's/.*\///' "$lab/contexts" | sort -u | tr '\n' ' ')" = "$names" ] &&
			echo "$names" | grep -Eq '^udns-server-context udns-server-context-[0-9a-f]{64} $' && [ "$(sed 's/ .*//' "$lab/contexts" | sort -u)" = "$twin" ]; then
			ok "image content: the second run in the same working tree makes no copy with another name"
		else
			bad "image content: the contexts of the two runs are not the ones of $twin, with one name and another from the content:"
			sort -u "$lab/contexts" | sed 's/^/    | /'
		fi
	done

	# Another run gives Docker the files of this tree after the tests that failed and before the sums: a new date
	# does it here.
	for try in 1 2 3; do
		zz_image_test wrong "$zz"
		twin_of_here
		zz_image_test right "$twin/$zz"
		touch -r "$zz" "$twin/$zz"
		run_target image-test || true
		printf 'case "$*" in *" image-test-files "*) touch "%s" ;; esac\n' "$twin/$zz" >"$lab/before"
		passed=1
		(cd "$twin" && PATH="$lab/bin:$PATH" && run_target image-test) || passed=
		printf ':\n' >"$lab/before"
		! grep -q 'the files that they saw may not be the ones' "$log" || break
	done
	if [ -n "$passed" ] && grep -q 'the files that they saw may not be the ones' "$log"; then
		ok "image content: tests that failed on the files of another tree, whose sums come after Docker has the right ones, do not count:"
		grep 'Building again as' "$log" | cut -c1-330 | sed 's/^/    | /'
	else
		bad "image content: in $try tries, image-test took for its own the failure of the tests of another tree, or Docker did not keep them"
		show_log
	fi

	# A file of another tree with which nothing builds, and so there are no sums either.
	zz_image_test right "$zz"
	for try in 1 2 3; do
		touch go.mod
		twin_of_here
		sed 's/^module /modulo /' go.mod >"$twin/go.mod"
		touch -r go.mod "$twin/go.mod"
		broken=1
		(cd "$twin" && sh scripts/check-image.sh .cache/check) >"$log" 2>&1 || broken=
		if [ -n "$broken" ] || ! grep -q 'of its files could not be calculated either: ERROR' "$log"; then
			bad "image content: a build that stops before the tests, under both names, did not fail, or did not say why"
			show_log
		fi
		passed=1
		run_target image-test || passed=
		! grep -q 'the build fails before the tests' "$log" || break
	done
	if [ -n "$passed" ] && grep -q 'the build fails before the tests' "$log"; then
		ok "image content: a file of another tree that stops the build before the tests does not fail this one:"
		grep 'Building again as' "$log" | cut -c1-330 | sed 's/^/    | /'
	else
		bad "image content: in $try tries, a file of another tree that stops the build before the tests failed this one, or Docker did not keep it"
		show_log
	fi
	touch go.mod # do not leave go.mod with the date of the broken copy in Docker's cache
	release_image_cleanup
	rm -rf "$lab" "$twin"
	reset_copy
}

case_image_runs() {
	echo "selftest: image-test, runs at the same time and sums that fail"
	lab=$work/lab
	here=$(pwd -P)
	context_docker "$lab"
	quick_dockerfile
	zz=internal/zzselftest/zz_test.go

	# Where the link used to be, a folder with files that fail.
	zz_image_test wrong "$zz"
	old=.cache/check/udns-server-context
	rm -rf "$old"
	mkdir -p "$old"
	git ls-files -z --cached --others --exclude-standard | tar --null -T - -cf - | tar xpf - -C "$old"
	zz_image_test right "$zz"
	if run_target image-test; then
		ok "image runs: a folder in the place of the link is not what is built"
	else
		bad "image runs: with a folder in the place of the link, image-test did not test the working tree"
		show_log
	fi
	rm -rf "$old"

	runs=
	for n in 1 2 3; do
		PATH="$lab/bin:$PATH" make --no-print-directory image-test >"$lab/run-$n" 2>&1 &
		runs="$runs $!"
	done
	failed=0
	for p in $runs; do
		wait "$p" || failed=$((failed + 1))
	done
	cat "$lab"/run-? >"$log"
	if [ "$failed" -ne 0 ] || [ "$(grep -c 'image-test: the test stage ' "$log")" -ne 3 ]; then
		bad "image runs: $failed of three runs at the same time failed"
		show_log
	elif [ "$(sort -u "$lab/contexts" | wc -l)" -ne 3 ] || [ "$(sed 's/ .*//' "$lab/contexts" | sort -u)" != "$here" ] ||
		[ "$(sed 's/.*\///' "$lab/contexts" | sort -u)" != udns-server-context ]; then
		bad "image runs: the three runs do not have three links to $here, each in a folder of its own, all with the same name:"
		sed 's/^/    | /' "$lab/contexts"
	elif [ -n "$(find .cache/check -name 'image-test.*' ! -name image-test.log)" ] || [ "$(grep -c ' \[internal\] load build definition from ' .cache/check/image-test.log)" -ne 1 ] ||
		! grep -q 'exporting to client directory' .cache/check/image-test.log; then
		bad "image runs: the runs left a folder in .cache/check/, or not the whole output of one of them"
		find .cache/check -name 'image-test*' | sed 's/^/    | /'
	else
		ok "image runs: three runs at the same time in one working tree pass, with three links and one name"
	fi

	# refused_content <name> <message>: image-test fails with the message.
	refused_content() {
		if (PATH="$lab/bin:$PATH" && run_target image-test) || ! grep -q "$2" "$log" || grep -q 'the test stage passed' "$log"; then
			bad "image runs: image-test did not refuse $1"
			show_log
		else
			ok "image runs: image-test refuses $1:"
			grep -m 1 "$2" "$log" | cut -c1-250 | sed 's/^/    | /'
		fi
	}
	printf ': >files/image-test.sums\n' >"$lab/after"
	refused_content "a build without sums" 'the build gave no sums of its files'
	printf 'sed "1s/^......../00000000/" files/image-test.sums >changed && mv changed files/image-test.sums\n' >"$lab/after"
	refused_content "a build that has other sums twice" 'still have another content in 1 file(s), such as ./'
	printf ':\n' >"$lab/after"
	for program in sha256sum shasum; do
		printf '#!/bin/sh\necho "selftest: no sums today" >&2\nexit 1\n' >"$lab/bin/$program"
		chmod +x "$lab/bin/$program"
	done
	refused_content "a machine that cannot calculate them" 'cannot calculate the SHA-256 of the files of this working tree.*selftest: no sums today'
	release_image_cleanup

	# A terminal that closes. dash, the sh of Debian and Ubuntu, runs no trap of EXIT then; macOS has it too.
	cat >"$lab/bin/docker" <<EOF
#!/bin/sh
[ "\$1" = buildx ] || exit 0
if [ ! -e "$lab/built" ]; then
	: >"$lab/built"
	: >"$lab/building"
	while [ -e "$lab/building" ]; do sleep 0.1; done
fi
exit 1
EOF
	for shell in sh dash; do
		command -v "$shell" >/dev/null 2>&1 || continue
		rm -rf "$lab/out" "$lab/built" "$lab/building"
		# A backgrounded runner (or nohup) may ignore SIGHUP, which a non-interactive shell cannot trap.
		perl -e '$SIG{HUP} = "DEFAULT"; exec @ARGV' env PATH="$lab/bin:$PATH" "$shell" scripts/check-image.sh "$lab/out" >"$log" 2>&1 &
		held_pids=$!
		waited=0
		while [ ! -e "$lab/building" ] && kill -0 "$held_pids" 2>/dev/null && [ "$waited" -lt 600 ]; do
			sleep 0.1
			waited=$((waited + 1))
		done
		was=$(find "$lab/out" -name 'image-test.??????' | wc -l | tr -d ' ')
		kill -s HUP "$held_pids" 2>/dev/null || true
		rm -f "$lab/building"
		wait "$held_pids" 2>/dev/null || true
		held_pids=
		if [ "$was" -eq 1 ] && [ -z "$(find "$lab/out" -name 'image-test.??????')" ]; then
			ok "image runs: with $shell, a run that gets SIGHUP leaves no folder"
		else
			bad "image runs: with $shell, a run that got SIGHUP left its folder, or it had none before ($was)"
		fi
	done
	rm -rf "$lab"
	reset_copy
}

# --- Budget of the first access not checked (item 8) ------------------------------------
# The budget test skips itself when the interface is built: it never runs.
case_budget() {
	sed 's/if !Built() {/if Built() {/' web/budget_test.go >web/budget_test.go.new && mv web/budget_test.go.new web/budget_test.go
	expect_fail "first-access budget skipped" web-budget "did not run"
}

# --- npm install scripts never run (item 9) ---------------------------------------------
# A postinstall script in web/package.json would create a file; make check installs the
# dependencies with --ignore-scripts.
case_npm_scripts() {
	rm -rf web/node_modules
	node -e '
const fs = require("fs");
const pkg = JSON.parse(fs.readFileSync("web/package.json", "utf8"));
pkg.scripts.postinstall = "node -e \"require(\x27fs\x27).writeFileSync(\x27postinstall-ran\x27, \x27\x27)\"";
fs.writeFileSync("web/package.json", JSON.stringify(pkg, null, 2) + "\n");
'
	if ! grep -q '"postinstall"' web/package.json; then
		bad "npm install scripts: could not add a postinstall script to web/package.json"
	elif ! run_target web-deps; then
		bad "npm install scripts: make web-deps failed"
		show_log
	elif [ -e web/postinstall-ran ]; then
		bad "npm install scripts: make web-deps ran the postinstall script"
	elif ! grep -q "npm ci --ignore-scripts" "$log"; then
		bad "npm install scripts: make web-deps did not run npm ci --ignore-scripts; output:"
		sed 's/^/    | /' "$log"
	else
		ok "npm install scripts: make web-deps installed the dependencies without running postinstall"
	fi
	reset_copy
}

# --- Known vulnerability, reached ---------------------------------------------------------
# golang.org/x/crypto (allowed by D-0024) v0.30.0 has known vulnerabilities in
# ssh.NewServerConn (GO-2024-3321 and others), reached here from an exported function.
case_vuln() {
	mkdir -p internal/zzselftest
	cat >internal/zzselftest/vuln.go <<'EOF'
// Package zzselftest holds defects injected by test/check/selftest.sh.
package zzselftest

import (
	"errors"
	"net"

	"golang.org/x/crypto/ssh"
)

// Accept runs an SSH server handshake on c.
func Accept(c net.Conn, cfg *ssh.ServerConfig) error {
	if c == nil {
		return errors.New("no connection")
	}
	if cfg == nil {
		return errors.New("no configuration")
	}
	if cfg.ServerVersion == "" {
		return errors.New("no server version")
	}
	_, _, _, err := ssh.NewServerConn(c, cfg)
	return err
}
EOF
	cat >internal/zzselftest/vuln_test.go <<'EOF'
package zzselftest

import (
	"net"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestAcceptRejectsMissingInput(t *testing.T) {
	c, s := net.Pipe()
	defer func() { _ = c.Close() }()
	defer func() { _ = s.Close() }()
	if Accept(nil, &ssh.ServerConfig{}) == nil {
		t.Error("nil connection accepted")
	}
	if Accept(c, nil) == nil {
		t.Error("nil configuration accepted")
	}
	if Accept(c, &ssh.ServerConfig{}) == nil {
		t.Error("empty server version accepted")
	}
}
EOF
	if ! { go get golang.org/x/crypto@v0.30.0 && go mod tidy; } >"$log" 2>&1; then
		bad "known vulnerability: could not download golang.org/x/crypto@v0.30.0:"
		sed 's/^/    | /' "$log"
		reset_copy
	else
		expect_fail "known vulnerability" vuln
	fi
}

# --- Known vulnerability in an imported package, not reached (item 5) -------------------
# make check passes (no vulnerable symbol is reached); make check-full fails.
case_vuln_imported() {
	mkdir -p internal/zzselftest
	cat >internal/zzselftest/vuln.go <<'EOF'
// Package zzselftest holds defects injected by test/check/selftest.sh.
package zzselftest

import "golang.org/x/crypto/ssh"

// Algorithm returns the name of an SSH key algorithm.
func Algorithm() string {
	return ssh.KeyAlgoED25519
}
EOF
	cat >internal/zzselftest/vuln_test.go <<'EOF'
package zzselftest

import "testing"

func TestAlgorithm(t *testing.T) {
	if Algorithm() == "" {
		t.Error("empty algorithm")
	}
}
EOF
	if ! { go get golang.org/x/crypto@v0.30.0 && go mod tidy; } >"$log" 2>&1; then
		bad "vulnerable imported package: could not download golang.org/x/crypto@v0.30.0:"
		sed 's/^/    | /' "$log"
		reset_copy
	else
		# Reaching vuln-full means that every step of make check passed, vuln included.
		expect_fail_in check-full "vulnerable imported package (make check passes)" vuln-full "check: all steps passed"
	fi
}

# --- Options of make that skip steps or ignore failures (task 031, item 1) ----------------
# With a file not formatted by gofmt, the first step fails. No option may turn that into
# the line "check: all steps passed" or an exit code 0. -i, -n, -t, -q and -e are refused
# before any step runs; -k is accepted and changes nothing.
case_make_options() {
	mkdir -p internal/zzselftest
	printf 'package zzselftest\n\n// F is badly formatted.\nfunc   F( ) int { return 1 }\n' >internal/zzselftest/fmt.go
	# Each line: <expected: refused or fail-fmt>|<variable>|<its value>|<make arguments>
	while IFS='|' read -r want var value args; do
		[ -n "$want" ] || continue
		if [ -n "$var" ]; then
			assign="$var=$value"
			label="$assign make $args"
		else
			assign="SELFTEST_NONE="
			label="make $args"
		fi
		rc=0
		# shellcheck disable=SC2086 # args holds several words.
		env "$assign" make --no-print-directory $args >"$log" 2>&1 || rc=$?
		if [ "$rc" -eq 0 ]; then
			bad "make options, $label: exit code 0"
		elif grep -q 'all steps passed' "$log"; then
			bad "make options, $label: printed a success line"
			show_log
		elif [ "$want" = refused ] && ! grep -qE 'is refused|MAKE is set|MAKEFILES is set' "$log"; then
			bad "make options, $label: failed, but was not refused"
			show_log
		elif [ "$want" = fail-fmt ] && ! grep -q '^FAIL \[fmt\]' "$log"; then
			bad "make options, $label: failed, but not at [fmt]"
			show_log
		elif [ "$want" = fail-fmt ] && grep -q '^==> tidy' "$log"; then
			bad "make options, $label: went on after [fmt] failed"
		else
			ok "make options, $label: exit code $rc, no success line ($(grep -m 1 -E 'is refused|is set|^FAIL \[' "$log" | cut -c1-90))"
		fi
	done <<EOF
refused|MAKEFLAGS|-i|check
refused|MAKEFLAGS|i|check
refused|MAKEFLAGS|--ignore-errors|check
refused|MAKEFLAGS|-n|check
refused|MAKEFLAGS|-t|check
refused|MAKEFLAGS|-q|check
refused|MAKEFLAGS|-e|check
refused|MAKEFLAGS|-k -e|check
refused|MAKEFLAGS|--environment-overrides --ignore-errors|check
refused|||-i check
refused|||--ignore-errors check
refused|||-n check
refused|||--dry-run check
refused|||-t check
refused|||-q check
refused|||-e check
refused|||-i check-full
refused|||-i fmt
refused|||-i containers
refused|||-i image-test
refused|||-i dist VERSION=0.0.1
refused|||-i image VERSION=0.0.1
refused|MAKE|/usr/bin/true|check
refused|MAKEFILES|selftest.mk|check
fail-fmt|||-k check
fail-fmt|MAKEFLAGS|-k|check
fail-fmt|MAKEFLAGS|-s -k -j4|check
EOF
	# GNU make 4 reads GNUMAKEFLAGS (refused there); 3.81 ignores it (the check runs and
	# fails at [fmt]). Either way: no success line and no exit code 0.
	rc=0
	GNUMAKEFLAGS=--ignore-errors make --no-print-directory check >"$log" 2>&1 || rc=$?
	if [ "$rc" -eq 0 ] || grep -q 'all steps passed' "$log"; then
		bad "make options, GNUMAKEFLAGS=--ignore-errors make check: passed or printed a success line"
	elif grep -qE 'is refused|^FAIL \[fmt\]' "$log"; then
		ok "make options, GNUMAKEFLAGS=--ignore-errors make check: exit code $rc, no success line"
	else
		bad "make options, GNUMAKEFLAGS=--ignore-errors make check: unexpected output"
		show_log
	fi
	# GNU make 4 writes -O and -I with their value in one word of MAKEFLAGS ("-Otarget",
	# "-Iinc"); they are accepted and the check runs (make 3.81 has no -O).
	if make_4; then
		for args in "-O check" "--output-sync=target check" "-Oline check" "-I inc check" "-k -Orecurse check"; do
			# shellcheck disable=SC2086 # args holds several words.
			no_success "make options, make $args" '^FAIL \[fmt\]' make --no-print-directory $args
		done
	fi
	reset_copy
}

# --- What changes the steps of make check (task 046, items 1 to 4) -------------------------
# no_success <label> <text> <command...>: the command, run in the copy, must end with an exit
# code other than 0, without a success line, and with <text> (an extended regex) in its output.
no_success() {
	label=$1
	want=$2
	shift 2
	rc=0
	"$@" >"$log" 2>&1 || rc=$?
	if [ "$rc" -eq 0 ]; then
		bad "$label: exit code 0"
		show_log
	elif grep -q 'all steps passed' "$log"; then
		bad "$label: printed a success line"
		show_log
	elif ! grep -qE -- "$want" "$log"; then
		bad "$label: exit code $rc, but the output lacks \"$want\""
		show_log
	else
		ok "$label: exit code $rc, no success line ($(grep -m 1 -E -- "$want" "$log" | cut -c1-110))"
	fi
}

# make_4: true when make is GNU make 4 or later.
make_4() {
	make --version 2>/dev/null | head -n 1 | grep -q 'GNU Make [4-9]'
}

plant_fmt() {
	mkdir -p internal/zzselftest
	printf 'package zzselftest\n\n// F is badly formatted.\nfunc   F( ) int { return 1 }\n' >internal/zzselftest/fmt.go
}

# fake_tools makes $work/faketools: golangci-lint, govulncheck and gitleaks, at the paths of
# the Makefile, which do nothing and exit 0.
fake_tools() {
	faketools=$work/faketools
	rm -rf "$faketools"
	for tool in golangci-lint:GOLANGCI_LINT govulncheck:GOVULNCHECK gitleaks:GITLEAKS; do
		name=${tool%%:*}
		version=$(sed -n "s/^${tool#*:}_VERSION *:= *//p" Makefile)
		mkdir -p "$faketools/$name-$version"
		printf '#!/bin/sh\nexit 0\n' >"$faketools/$name-$version/$name"
		chmod +x "$faketools/$name-$version/$name"
	done
}

# plant_lint_and_secret: an unchecked error (errcheck) and a GitHub token.
plant_lint_and_secret() {
	mkdir -p internal/zzselftest deploy
	cat >internal/zzselftest/lint.go <<'EOF'
// Package zzselftest holds defects injected by test/check/selftest.sh.
package zzselftest

import "os"

// Remove ignores the error of os.Remove.
func Remove(name string) {
	os.Remove(name)
}
EOF
	printf 'GITHUB_TOKEN=%s\n' "$(github_token)" >deploy/selftest-secret.conf
}

# With a file not formatted by gofmt, the first step fails. A variable that replaced the list
# of steps, the scripts, the make or the shell of the steps would turn that into a success.
case_make_variables() {
	plant_fmt
	fake=$work/fake
	rm -rf "$fake"
	mkdir -p "$fake/scripts"
	printf '#!/bin/sh\nexit 0\n' >"$fake/true-make"
	chmod +x "$fake/true-make"
	printf '#!/bin/sh\necho "check: all steps passed"\n' >"$fake/scripts/check-steps.sh"
	refused='set on the command line, in MAKEFLAGS or by --eval, which is refused'
	no_success "variables, make check CHECK_STEPS=" "CHECK_STEPS: $refused" \
		make --no-print-directory check CHECK_STEPS=
	no_success "variables, make check CHECK_STEPS=tidy" "CHECK_STEPS: $refused" \
		make --no-print-directory check CHECK_STEPS=tidy
	no_success "variables, MAKEFLAGS='CHECK_STEPS=' make check" "CHECK_STEPS: $refused" \
		env MAKEFLAGS=CHECK_STEPS= make --no-print-directory check
	no_success "variables, MAKEFLAGS='-- CHECK_STEPS=tidy' make check" "CHECK_STEPS: $refused" \
		env "MAKEFLAGS=-- CHECK_STEPS=tidy" make --no-print-directory check
	no_success "variables, make check-full CHECK_STEPS= CHECK_FULL_STEPS=" "CHECK_FULL_STEPS CHECK_STEPS: $refused" \
		make --no-print-directory check-full CHECK_STEPS= CHECK_FULL_STEPS=
	no_success "variables, make check MAKE_PROGRAM=<a script that exits 0>" "MAKE_PROGRAM: $refused" \
		make --no-print-directory check MAKE_PROGRAM="$fake/true-make"
	no_success "variables, make check ROOT=<a folder with a fake check-steps.sh>" "ROOT: $refused" \
		make --no-print-directory check ROOT="$fake"
	no_success "variables, make check SHELL=/usr/bin/true" "SHELL: $refused" \
		make --no-print-directory check SHELL=/usr/bin/true
	no_success "variables, make check GO=true" "GO: $refused" make --no-print-directory check GO=true
	no_success "variables, make fmt GO=true" "GO: $refused" make --no-print-directory fmt GO=true
	no_success "variables, make check VERSION=0.0.1" "VERSION: $refused" make --no-print-directory check VERSION=0.0.1
	no_success "variables, make dist VERSION=0.0.1 GO=true" "GO: $refused" \
		make --no-print-directory dist VERSION=0.0.1 GO=true
	no_success "variables, make check MAKECMDGOALS=help -i" "MAKECMDGOALS is set \(command line\)" \
		make --no-print-directory check MAKECMDGOALS=help -i
	no_success "variables, MAKECMDGOALS=help make -i check" "MAKECMDGOALS is set \(environment\)" \
		env MAKECMDGOALS=help make --no-print-directory -i check
	# GNU make 4 reads .SHELLFLAGS from the environment; the Makefile sets it (3.81 has none).
	no_success "variables, .SHELLFLAGS='-c exit 0;' make check" '^FAIL \[fmt\]' \
		env '.SHELLFLAGS=-c exit 0;' make --no-print-directory check
	if make_4; then
		no_success "variables, MAKEFLAGS='--eval=override\\ CHECK_STEPS:=' make check" "make --eval is refused" \
			env 'MAKEFLAGS=--eval=override\ CHECK_STEPS:=' make --no-print-directory check
		no_success "variables, make --eval='override CHECK_STEPS:=' check" "make --eval is refused" \
			make --no-print-directory '--eval=override CHECK_STEPS:=' check
		no_success "variables, make -E 'CHECK_STEPS:=' check" "make --eval is refused" \
			make --no-print-directory -E 'CHECK_STEPS:=' check
	fi
	rm -rf "$fake"
	reset_copy
}

# make leaves -o out of MAKEFLAGS; scripts/check-make-args.sh reads the command line of make.
case_make_old_file() {
	plant_fmt
	refused='make -o \(--old-file, --assume-old\) is refused'
	for args in "-o check check" "-o check-full check-full" "-ko check check" "-sko check check" "-o fmt check" \
		"--old-file=check check" "--old-file check check" "--assume-old=check check" "--old=check check" \
		"-o fmt fmt" "-kofmt fmt" "--ol=fmt fmt"; do
		# shellcheck disable=SC2086 # args holds several words.
		no_success "old file, make $args" "$refused" make --no-print-directory $args
	done
	# An argument that ends in a space before -o (task 052): ps on macOS joins the arguments
	# with spaces, so the line is searched as a whole.
	no_success "old file, make '-I ' -o fmt fmt" "$refused" make --no-print-directory "-I " -o fmt fmt
	no_success "old file, make '-W ' -o fmt fmt" "$refused" make --no-print-directory "-W " -o fmt fmt
	no_success "old file, make -I ' ' -o fmt fmt" "$refused" make --no-print-directory -I " " -o fmt fmt
	no_success "old file, make '-I ' -o check check" "$refused" make --no-print-directory "-I " -o check check
	# make 3.81 ignores -o in MAKEFLAGS (the check runs and stops at [fmt]); make 4 reads it.
	for var in MAKEFLAGS GNUMAKEFLAGS; do
		for value in "-o check" "o check" "-k -o check"; do
			no_success "old file, $var='$value' make check" 'make -o \(--old-file|^FAIL \[fmt\]' \
				env "$var=$value" make --no-print-directory check
		done
		no_success "old file, $var='o fmt' make fmt" "$refused" env "$var=o fmt" make --no-print-directory fmt
	done
	# -O and -Onone are not -o.
	if make_4; then
		no_success "old file, make -Onone check" '^FAIL \[fmt\]' make --no-print-directory -Onone check
	fi
	# A script that says nothing (missing, broken or replaced) excludes nothing: refused.
	printf '#!/bin/sh\nexit 0\n' >scripts/check-make-args.sh
	no_success "old file, scripts/check-make-args.sh that prints nothing, make -o check check" \
		'command line of make could not be read' make --no-print-directory -o check check
	# With the refusal of -o undone, check still runs its steps: they run while make reads the
	# Makefile, before any target that -o could mark as done.
	printf '#!/bin/sh\necho none\n' >scripts/check-make-args.sh
	no_success "old file, scripts/check-make-args.sh that always says none, make -o check check" '^FAIL \[fmt\]' \
		make --no-print-directory -o check check
	no_success "old file, scripts/check-make-args.sh that always says none, make '-I ' -o check-full check-full" \
		'^FAIL \[fmt\]' make --no-print-directory "-I " -o check-full check-full
	reset_copy
}

# --- Every variable of the Makefile (task 052, item 1) ---------------------------------------
# guard_variables prints every variable that the Makefile sets or reads, those of its guard
# included, taken from the Makefile itself (a new variable joins the list on its own), and the
# special variables of make.
guard_variables() {
	{
		sed -n 's/^\(override  *\)\{0,1\}\([A-Za-z_.][A-Za-z0-9_.-]*\) *[:?+]\{0,1\}=.*/\2/p' Makefile
		grep -oE '\$\([A-Za-z_.][A-Za-z0-9_.-]*\)' Makefile | sed 's/^..//; s/.$//'
		grep -oE '\$\(origin [A-Za-z_.][A-Za-z0-9_.-]*\)' Makefile | sed 's/^..origin //; s/.$//'
		grep -oE '\$\(foreach [A-Za-z_][A-Za-z0-9_]*,' Makefile | sed 's/^..foreach //; s/,$//'
		printf '%s\n' SHELL .SHELLFLAGS .RECIPEPREFIX .DEFAULT_GOAL .VARIABLES MAKE MAKEFLAGS MFLAGS GNUMAKEFLAGS \
			MAKEFILES MAKEFILE_LIST MAKECMDGOALS MAKEOVERRIDES MAKELEVEL MAKE_RESTARTS CURDIR VPATH 1 2
	} | grep -vxE '[0-9]*[@<^+*?%]?|if|or|and|call|foreach|filter|filter-out|subst|patsubst|strip|sort|word|words|wordlist|firstword|lastword|dir|notdir|wildcard|shell|error|warning|info|origin|value|eval|findstring|basename|suffix|addprefix|addsuffix|join|realpath|abspath|flavor' |
		sort -u
}

# With a file not formatted by gofmt, each variable set on the command line or in MAKEFLAGS
# must be refused, and never print the success line.
case_make_guard_variables() {
	plant_fmt
	list=$(guard_variables)
	count=$(printf '%s\n' "$list" | grep -c .)
	# The list must hold the variables of the guard and those that decide what runs.
	for name in CHECK_STEPS CHECK_FULL_STEPS MAKE_CHECK_ANSWER MAKE_OLD_FILE MAKE_REFUSED MAKE_OPTION_LETTERS \
		make_option_letters udns_guard_variable udns_guard_list ROOT GO SHELL; do
		if ! printf '%s\n' "$list" | grep -qxF "$name"; then
			bad "guard variables: $name is missing from the list taken from the Makefile"
		fi
	done
	echo "selftest: guard variables: $count variables, each on the command line and in MAKEFLAGS"
	failed=0
	for name in $list; do
		for form in command makeflags; do
			rc=0
			if [ "$form" = command ]; then
				make --no-print-directory check "$name=x" >"$log" 2>&1 || rc=$?
			else
				env "MAKEFLAGS=$name=x" make --no-print-directory check >"$log" 2>&1 || rc=$?
			fi
			if [ "$rc" -eq 0 ] || grep -q 'all steps passed' "$log" ||
				! grep -qE 'set on the command line, in MAKEFLAGS or by --eval, which is refused|is set \(command line\)|belong to the guard' "$log"; then
				bad "guard variables, $name=x ($form): exit code $rc, not refused"
				show_log
				failed=$((failed + 1))
			fi
		done
	done
	if [ "$failed" -eq 0 ]; then
		ok "guard variables: all $count variables refused on the command line and in MAKEFLAGS, no success line"
	fi
	reset_copy
}

# --- TOOLS_DIR (task 046, item 2) ----------------------------------------------------------
# Tools that always pass, with a lint finding and a token planted: refused before any step.
case_tools_dir() {
	fake_tools
	plant_lint_and_secret
	no_success "tools, TOOLS_DIR=<tools that always pass> make check" 'TOOLS_DIR is set \(environment\)' \
		env TOOLS_DIR="$faketools" make --no-print-directory check
	no_success "tools, make check TOOLS_DIR=<tools that always pass>" 'TOOLS_DIR: set on the command line' \
		make --no-print-directory check TOOLS_DIR="$faketools"
	no_success "tools, TOOLS_DIR=<tools that always pass> make lint" 'TOOLS_DIR is set \(environment\)' \
		env TOOLS_DIR="$faketools" make --no-print-directory lint
	rm -rf "$faketools"
	reset_copy
}

# --- The environment of the steps (task 046, item 1) ---------------------------------------
# Each variable would make a step pass without checking anything; scripts/check-env.sh keeps
# it out of the make of the steps.
case_check_env() {
	# npm_config_script_shell=true runs every npm script with true; a NODE_OPTIONS preload that
	# exits 0 ends npm itself with success. A file not formatted by Prettier must still fail.
	exit0=$work/exit0.cjs
	printf 'process.exit(0);\n' >"$exit0"
	printf 'export const zzSelftest   =  1\n' >web/src/zzselftest.ts
	for assign in "npm_config_script_shell=$(command -v true)" "NODE_OPTIONS=--require=$exit0"; do
		no_success "environment, $assign make check" '^FAIL \[web-format\]' \
			env "$assign" make --no-print-directory check
	done
	rm -f "$exit0"
	reset_copy
	# GIT_DIR and GIT_WORK_TREE naming a clean clone would make the steps check the clone.
	plant_fmt
	clean=$work/clean
	rm -rf "$clean"
	git clone -q "$copy" "$clean"
	no_success "environment, GIT_DIR=<a clean clone> GIT_WORK_TREE=<it> make check" '^FAIL \[fmt\]' \
		env GIT_DIR="$clean/.git" GIT_WORK_TREE="$clean" make --no-print-directory check
	chmod -R u+w "$clean" 2>/dev/null || true
	rm -rf "$clean"
	reset_copy
	# GOFLAGS=-skip=<test> runs every test but that one on this machine. A test that fails only
	# outside Linux passes in the Linux run, so nothing else would fail. On a Linux machine the
	# local run is Linux too, and the test passes there as well: nothing to prove.
	if [ "$(go env GOOS)" = linux ]; then
		echo "selftest: note: environment, GOFLAGS=-skip is not checked on a Linux machine"
		return
	fi
	mkdir -p internal/zzselftest
	cat >internal/zzselftest/zz_test.go <<'EOF'
package zzselftest

import (
	"runtime"
	"testing"
)

func TestZzFailsOutsideLinux(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Fatal("selftest: fails outside Linux")
	}
}
EOF
	no_success "environment, GOFLAGS=-skip=^TestZzFailsOutsideLinux\$ make check" '^FAIL \[test\]' \
		env 'GOFLAGS=-skip=^TestZzFailsOutsideLinux$' make --no-print-directory check
	reset_copy
}

# ignored_by_git <case> <file>: true, after reporting the case as failed, when Git ignores
# <file>. The scans read only the files Git would version, so a secret planted in an
# ignored file would make the case pass without proving anything.
ignored_by_git() {
	if git check-ignore -q -- "$2"; then
		bad "$1: $2 is ignored by Git, so it proves nothing; choose a name that Git versions"
		reset_copy
		return 0
	fi
	return 1
}

# --- Artifacts of a version only from origin/main (task 039, item 4) ------------------------
# release_dist <expected exit: 0 or fail> [VAR=value...]: make dist VERSION=0.0.1 in the copy;
# false when the exit code is not the expected one.
release_dist() {
	want=$1
	shift
	rc=0
	env "$@" make --no-print-directory dist VERSION=0.0.1 >"$log" 2>&1 || rc=$?
	if [ "$want" = 0 ]; then
		[ "$rc" -eq 0 ]
	else
		[ "$rc" -ne 0 ]
	fi
}

# sums_names <file>: the file names of a SHA256SUMS file, on one line.
sums_names() {
	awk '{ printf "%s ", $2 }' "$1"
}

# rehearsal_artifacts: true when dist/rehearsal/ holds the binaries of a rehearsal, named and
# built with the version 0.0.1-rehearsal, and their sums check.
rehearsal_artifacts() {
	[ -s dist/rehearsal/SHA256SUMS ] &&
		[ "$(sums_names dist/rehearsal/SHA256SUMS)" = "udns-server_0.0.1-rehearsal_linux_amd64 udns-server_0.0.1-rehearsal_linux_arm64 " ] &&
		(cd dist/rehearsal && sums_check SHA256SUMS) &&
		LC_ALL=C grep -qa -- '0\.0\.1-rehearsal' dist/rehearsal/udns-server_0.0.1-rehearsal_linux_amd64
}

# sums_check <file>: checks a SHA256SUMS file in the current folder.
sums_check() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum -c "$1" >/dev/null
	else
		shasum -a 256 -c "$1" >/dev/null
	fi
}

case_release_main() {
	hook_setup
	echo "selftest: release, make dist builds only a commit of origin/main"
	rm -rf dist
	git commit -q --allow-empty -m "selftest: commit outside origin/main"
	if ! release_dist fail SELFTEST_NONE= || ! grep -q 'is not in origin/main' "$log" || [ -e dist ]; then
		bad "release: make dist did not refuse a HEAD outside origin/main"
		show_log
	else
		ok "release: make dist refuses a HEAD outside origin/main"
	fi
	if ! release_dist fail RELEASE_REHEARSAL=yes || ! grep -q 'must be 1 or unset' "$log"; then
		bad "release: RELEASE_REHEARSAL=yes was not refused"
		show_log
	else
		ok "release: RELEASE_REHEARSAL=yes is refused"
	fi
	if ! release_dist 0 RELEASE_REHEARSAL=1 || ! grep -q 'REHEARSAL: HEAD' "$log" ||
		! grep -q 'warning: HEAD has no tag v0.0.1' "$log" || ! has_text 'assets/index-' dist/rehearsal/udns-server_* ||
		! rehearsal_artifacts || [ -e dist/SHA256SUMS ]; then
		bad "release: make dist RELEASE_REHEARSAL=1 did not build marked artifacts in dist/rehearsal/ with the rehearsal and tag warnings"
		show_log
	else
		ok "release: RELEASE_REHEARSAL=1 builds and says so, the missing tag is warned, and the artifacts carry 0.0.1-rehearsal in dist/rehearsal/:"
		grep -E 'REHEARSAL|warning:|web interface' "$log" | cut -c1-160 | sed 's/^/    | /'
		sed 's/^/    | /' dist/rehearsal/SHA256SUMS
	fi
	git reset -q --hard "$base"
	rm -rf dist
	git tag -d v0.0.1 >/dev/null 2>&1 || true
	git tag v0.0.1 "$base"
	if ! release_dist 0 SELFTEST_NONE= || ! grep -q 'is in origin/main' "$log" || grep -qE 'warning:|REHEARSAL' "$log" ||
		[ "$(sums_names dist/SHA256SUMS)" != "udns-server_0.0.1_linux_amd64 udns-server_0.0.1_linux_arm64 " ] ||
		[ -e dist/rehearsal ]; then
		bad "release: make dist on a tagged commit of origin/main did not build cleanly"
		show_log
	else
		ok "release: make dist builds a tagged commit of origin/main without warnings"
	fi
	# A rehearsal of that same commit never touches the artifacts of the version.
	cp dist/SHA256SUMS "$work/sums-version"
	if ! release_dist 0 RELEASE_REHEARSAL=1 || ! rehearsal_artifacts || ! cmp -s dist/SHA256SUMS "$work/sums-version" ||
		cmp -s dist/rehearsal/SHA256SUMS "$work/sums-version"; then
		bad "release: a rehearsal of a commit of origin/main touched dist/ or built the same files as the version"
		show_log
	else
		ok "release: a rehearsal of a commit of origin/main goes to dist/rehearsal/, with other files, and leaves dist/ as it was"
	fi
	git tag -d v0.0.1 >/dev/null 2>&1 || true
	rm -rf dist
	reset_copy
}

# --- The binaries of a version take nothing from a shared cache (task 094) --------------------
# has_text <text> <file...>: true when each file has the text.
has_text() {
	text=$1
	shift
	for f in "$@"; do
		LC_ALL=C grep -qaF -- "$text" "$f" || return 1
	done
}

# rehearsal_is_clean <name> [VAR=value...]: a rehearsal whose files are those of $work/sums-clean
# and that leaves no folder behind.
rehearsal_is_clean() {
	name=$1
	shift
	rm -rf dist
	if ! release_dist 0 RELEASE_REHEARSAL=1 "$@"; then
		bad "release, $name: make dist failed"
		show_log
	elif ! cmp -s dist/rehearsal/SHA256SUMS "$work/sums-clean"; then
		bad "release, $name: make dist built other binaries"
		diff "$work/sums-clean" dist/rehearsal/SHA256SUMS | sed 's/^/    | /'
	elif ! has_text selftest-text-clean dist/rehearsal/udns-server_*; then
		bad "release, $name: the binaries have not the text of the source"
	elif [ -n "$(find .cache -maxdepth 1 -name 'release.*')" ]; then
		bad "release, $name: make dist left its folder in .cache/"
	else
		ok "release, $name: make dist built the same binaries, with nothing of the caches"
	fi
}

# text_in_the_binary: commits a text that reaches the binary.
text_in_the_binary() {
	mkdir -p internal/zzselftest
	# A variable: the text stays in the archive of its own package, which the cache keeps. $Id$ is for
	# the attribute ident of Git, which needs no configuration to change it.
	# shellcheck disable=SC2016
	printf 'package zzselftest\n\n// Text is in the binary.\nvar Text = "selftest-text-clean $Id$"\n' >internal/zzselftest/text.go
	printf 'package main\n\nimport (\n\t"os"\n\n\t"%s/internal/zzselftest"\n)\n\nfunc init() {\n\tif len(os.Args) == 0 {\n\t\tprintln(zzselftest.Text)\n\t}\n}\n' \
		"$(go list -m)" >cmd/udns-server/zzselftest.go
	git add -A
	git commit -q -m "selftest: a text in the binary $(rand 8)"
	release_commit=$(git rev-parse HEAD)
}

# The variables of the review of task 094, each of which changed the binaries of a version, and others.
changing_variables="GOAMD64=v3 GOARM64=v8.2 GOFIPS140=latest GOEXPERIMENT=arenas GOFLAGS=-tags=zzselftest NODE_ENV=development"

# The caches are of the case: nothing is planted in the ones of the verification or of the user. They
# are where a HOME of the case has them, since no variable that names a cache reaches make dist.
case_release_cache() {
	echo "selftest: release, changed entries in the caches do not reach the binaries"
	rm -rf dist
	# As the go command writes it: TMPDIR may end in a slash.
	lab=$(cd "$work" && pwd -P)/planted
	mkdir -p "$lab/home"
	text_in_the_binary

	if ! release_dist 0 RELEASE_REHEARSAL=1; then
		bad "release, caches: make dist failed"
		show_log
		reset_copy
		return
	fi
	cp dist/rehearsal/SHA256SUMS "$work/sums-clean"
	rehearsal_is_clean "second run"

	# planted_build <build cache> <output>: what make dist would do with the caches of the case.
	ln -s home/go/pkg/mod "$lab/mod"
	mkdir -p "$lab/home/go/pkg/mod"
	home_build=$(env -i PATH="$PATH" HOME="$lab/home" GOTOOLCHAIN=local sh -c 'cd / && go env GOCACHE')
	from=file://$(go env GOMODCACHE)/cache/download,$(go env GOPROXY)
	planted_build() {
		env CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOFLAGS=-mod=readonly GOWORK=off GOPROXY="$from" \
			GOCACHE="$1" GOMODCACHE="$lab/mod" go build -trimpath -ldflags "-s -w -buildid=" -o "$lab/$2" ./cmd/udns-server >"$log" 2>&1
	}

	# The same size: the go command checks nothing else.
	planted_build "$home_build" clean-binary || show_log
	entries=$(LC_ALL=C grep -rlaF selftest-text-clean "$home_build" | grep -- '-d$' || true)
	for f in $entries; do
		chmod u+w "$f"
		LC_ALL=C perl -pi -e 's/selftest-text-clean/selftest-text-dirty/g' "$f"
	done
	if [ -z "$entries" ] || ! planted_build "$home_build" dirty-binary || ! has_text selftest-text-dirty "$lab/dirty-binary"; then
		bad "release, build cache: the changed entry does not reach a build that uses the cache, so it proves nothing"
		show_log
	else
		rehearsal_is_clean "changed entry in the build cache" HOME="$lab/home" GOCACHE="$home_build"
	fi

	# A file more in the folder of a module, which the go command does not check again.
	dep=$(env CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOPROXY="$from" GOCACHE="$home_build" GOMODCACHE="$lab/mod" \
		go list -deps -f '{{with .Module}}{{if not .Main}}{{$.Name}} {{$.Dir}}{{end}}{{end}}' ./cmd/udns-server | grep . | tail -n 1)
	case $dep in
	*" $lab/mod/"*)
		chmod u+w "${dep#* }"
		printf 'package %s\n\nvar zzselftest = "selftest-module-dirty"\n\nfunc init() {\n\tif len(zzselftest) == 0 {\n\t\tpanic(zzselftest)\n\t}\n}\n' \
			"${dep%% *}" >"${dep#* }/zzselftest.go"
		;;
	esac
	if ! planted_build "$lab/build-module" dirty-module || ! has_text selftest-module-dirty "$lab/dirty-module"; then
		bad "release, module cache: the changed module ($dep) does not reach a build that uses the cache, so it proves nothing"
		show_log
	else
		rehearsal_is_clean "changed module in the module cache" HOME="$lab/home" GOMODCACHE="$lab/mod"
	fi

	# go.sum has the sum of the files in the zip file, so one of them has to change, not only a byte.
	cat >"$lab/add.go" <<'EOF'
package main

import (
	"archive/zip"
	"io"
	"os"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

// Writes a copy of the zip file, with one more file beside the first one.
func main() {
	in, err := zip.OpenReader(os.Args[1])
	must(err)
	file, err := os.Create(os.Args[2])
	must(err)
	out := zip.NewWriter(file)
	for _, f := range in.File {
		must(out.Copy(f))
	}
	w, err := out.Create(in.File[0].Name + ".selftest.txt")
	must(err)
	_, err = io.WriteString(w, "selftest")
	must(err)
	must(out.Close())
	must(file.Close())
}
EOF
	# The package may be in a folder of its module, after the version.
	zip=${dep#* "$lab"/mod/}
	zip_version=${zip##*@}
	zip=$lab/mod/cache/download/${zip%@*}/@v/${zip_version%%/*}.zip
	if ! sh scripts/check-cache.sh go run "$lab/add.go" "$zip" "$lab/changed.zip" >"$log" 2>&1 ||
		! mv -f "$lab/changed.zip" "$zip"; then
		bad "release, module cache: the zip file of the module was not changed, so it proves nothing"
		show_log
	fi
	rm -rf dist
	if ! release_dist fail RELEASE_REHEARSAL=1 HOME="$lab/home" || ! grep -q 'checksum mismatch' "$log" || [ -e dist ]; then
		bad "release, module cache: make dist did not refuse a changed zip file"
		show_log
	else
		ok "release, module cache: make dist refuses a changed zip file:"
		grep -m 1 'checksum mismatch' "$log" | cut -c1-160 | sed 's/^/    | /'
	fi
	chmod -R u+w "$lab"
	rm -rf "$lab" dist
	reset_copy
}

# --- The toolchain of a version (task 107) -------------------------------------------------------
# With a Go older than the one of go.mod, the go command runs the one that it extracted to the module
# cache before, and looks only at a file beside it that has its sum.
case_release_toolchain() {
	echo "selftest: release, a toolchain planted in the module cache"
	lab=$(cd "$work" && pwd -P)/lab
	mkdir -p "$lab/home"
	ln -s "$HOME/.docker" "$lab/home/.docker"
	wanted=$(sed -n 's/^go \([0-9][0-9.]*\)$/\1/p' go.mod)
	from=file://$(go env GOMODCACHE)/cache/download,$(go env GOPROXY)
	# Any version before the one of go.mod.
	older=$(cd / && env GOMODCACHE="$lab/older" GOPROXY="$from" GOTOOLCHAIN=go1.27.4 go env GOROOT)/bin
	planted=$(cd / && env PATH="$older:$PATH" GOMODCACHE="$lab/home/go/pkg/mod" GOPROXY="$from" GOTOOLCHAIN="go$wanted" go env GOROOT)
	case $planted in
	"$lab"/*) ;;
	*)
		bad "release, toolchain: go$wanted was not extracted to the module cache of the case, but is in $planted"
		chmod -R u+w "$lab"
		rm -rf "$lab"
		return
		;;
	esac
	chmod -R u+w "$planted/bin"
	mv "$planted/bin/go" "$planted/bin/go.real"
	printf '#!/bin/sh\necho "$*" >>"%s"\nexec "%s" "$@"\n' "$lab/ran" "$planted/bin/go.real" >"$planted/bin/go"
	chmod +x "$planted/bin/go"

	release_image=udns-selftest-image-$$
	quick_dockerfile
	text_in_the_binary
	rm -rf dist
	if ! release_dist 0 RELEASE_REHEARSAL=1; then
		bad "release, toolchain: make dist failed"
		show_log
	fi
	cp dist/rehearsal/SHA256SUMS "$work/sums-clean"
	env PATH="$older:$PATH" HOME="$lab/home" go env GOMODCACHE >"$log" 2>&1 || true
	if [ ! -s "$lab/ran" ]; then
		bad "release, toolchain: the go command does not run the planted toolchain, so it proves nothing"
		show_log
	fi
	rm -f "$lab/ran"
	rehearsal_is_clean "Go older than go.mod" PATH="$older:$PATH" HOME="$lab/home" GOPROXY="$from"
	if ! native_image PATH="$older:$PATH" HOME="$lab/home" GOPROXY="$from"; then
		bad "release, toolchain: make image failed with a Go older than go.mod"
		show_log
	fi
	if [ -e "$lab/ran" ]; then
		bad "release, toolchain: make dist or make image ran the planted toolchain:"
		sort -u "$lab/ran" | sed 's/^/    | go /'
	else
		ok "release, toolchain: neither make dist nor make image ran the planted toolchain"
	fi
	release_image_cleanup
	chmod -R u+w "$lab"
	rm -rf "$lab" dist
	reset_copy
}

# --- The environment and the npm cache of a version (task 098) ---------------------------------
case_release_environment() {
	echo "selftest: release, the environment does not change the binaries"
	rm -rf dist
	lab=$work/lab
	mkdir -p "$lab/home/go/pkg"
	ln -s "$(go env GOMODCACHE)" "$lab/home/go/pkg/mod"
	text_in_the_binary
	if ! release_dist 0 RELEASE_REHEARSAL=1 || ! grep -q 'building the web interface' "$log" ||
		! has_text 'assets/index-' dist/rehearsal/udns-server_*; then
		bad "release, environment: make dist did not build binaries with the web interface"
		show_log
		rm -rf "$lab" dist
		reset_copy
		return
	fi
	cp dist/rehearsal/SHA256SUMS "$work/sums-clean"
	# No argument says that the environment is clean.
	for argument in --clean-environment --clean-environment=1; do
		rc=0
		env RELEASE_REHEARSAL=1 GOAMD64=v3 sh scripts/release.sh "$argument" dist 0.0.1 "$lab/out" >"$log" 2>&1 || rc=$?
		if [ "$rc" -eq 2 ] && grep -q '^usage: ' "$log" && [ ! -e "$lab/out" ]; then
			ok "release, environment: scripts/release.sh refuses the argument $argument"
		else
			bad "release, environment: scripts/release.sh takes the argument $argument"
			show_log
		fi
	done

	# A filter of the configuration, and an attribute that needs none.
	mkdir -p "$lab/home/.config/git"
	printf '[filter "zz"]\n\tsmudge = sed s/selftest-text-clean/selftest-text-dirty/\n\tclean = cat\n' >"$lab/home/.gitconfig"
	printf '*.go filter=zz ident\n' >"$lab/home/.config/git/attributes"
	env -i PATH="$PATH" HOME="$lab/home" git clone -q --shared "$copy" "$lab/clone" >"$log" 2>&1 || show_log
	# shellcheck disable=SC2016
	if ! has_text 'selftest-text-dirty $Id: ' "$lab/clone/internal/zzselftest/text.go"; then
		bad "release, environment: the Git configuration of the case does not change a copy, so it proves nothing"
	fi
	rm -rf "${lab:?}/clone"

	# A workspace above the repository, which takes the interface of the copy of make dist, with another
	# lock file and code that Vite would run.
	printf '{"name":"above","private":true,"workspaces":["repo/.cache/*/interface/web"],"dependencies":{"react":"18.0.0"}}\n' >"$work/package.json"
	printf '{"name":"above","lockfileVersion":3,"requires":true,"packages":{}}\n' >"$work/package-lock.json"
	printf 'require("fs").writeFileSync("%s", "");\nmodule.exports = { plugins: [] };\n' "$work/postcss-ran" >"$work/postcss.config.cjs"
	mkdir -p .cache/selftest/interface/web
	cp web/package.json .cache/selftest/interface/web/
	if [ "$(cd .cache/selftest/interface/web && env -i PATH="$PATH" HOME="$lab/home" npm prefix 2>/dev/null)" != "$(cd "$work" && pwd -P)" ]; then
		bad "release, environment: npm does not see the workspace of the case, so it proves nothing"
	fi
	rm -rf .cache/selftest "${lab:?}/home/.npm"

	# npm without the settings of make dist writes to the cache that this file names.
	printf 'cache=%s\nnode-options=--no-such-option\n' "$lab/npm-of-the-user" >"$lab/home/.npmrc"
	(cd web && env -i PATH="$PATH" HOME="$lab/home" npm pkg get name >/dev/null 2>&1) || true
	if [ ! -d "$lab/npm-of-the-user" ]; then
		bad "release, environment: npm does not use the cache of the .npmrc of the case, so it proves nothing"
	fi
	rm -rf "$lab/npm-of-the-user"
	# shellcheck disable=SC2086 # One word for each variable.
	rehearsal_is_clean "$changing_variables, .npmrc and .gitconfig in HOME, and a workspace above" HOME="$lab/home" $changing_variables
	if [ -e "$work/postcss-ran" ] || [ -e "$work/node_modules" ]; then
		bad "release, environment: the build used the workspace above the repository"
	else
		ok "release, environment: the build used nothing of the workspace above the repository"
	fi
	rm -rf "${work:?}/package.json" "${work:?}/package-lock.json" "${work:?}/postcss.config.cjs" "${work:?}/postcss-ran" "${work:?}/node_modules"
	found=$(find "$lab" -mindepth 1 -maxdepth 2 \( -name .npm -o -name npm-of-the-user \))
	if [ -n "$found" ]; then
		bad "release, environment: npm wrote to the cache of the user: $found"
	else
		ok "release, environment: npm wrote nothing to the cache of the user"
	fi
	rm -rf "$lab" dist
	reset_copy
}

# --- The objects of a version have the content of their names (task 115) -------------------------
# plant_object <name> <other name> <loose | pack | alternates>: in the repository of the current folder,
# whose objects are all loose, the first object gets the content of the second, which keeps its own.
plant_object() {
	loose=.git/objects/$(printf '%s' "$1" | sed 's,^..,&/,')
	other=.git/objects/$(printf '%s' "$2" | sed 's,^..,&/,')
	chmod u+w "$loose"
	case $3 in
	pack)
		# A pack with the second only, whose index gives it the name of the first: the header, the count
		# for each first byte, the name, 8 bytes, the sum of the pack and the one of the index.
		rm -f "$loose"
		sum=$(printf '%s\n' "$2" | git pack-objects -q "$lab/pack")
		chmod u+w "$lab/pack-$sum.idx"
		perl -MDigest::SHA=sha1 -0777 -pi -e 'BEGIN { $name = pack("H*", shift) }
			$_ = substr($_, 0, 8) . pack("N*", map { $_ >= ord($name) ? 1 : 0 } 0 .. 255) . $name . substr($_, 1052, 28);
			$_ .= sha1($_)' "$1" "$lab/pack-$sum.idx"
		mkdir -p .git/objects/pack
		mv "$lab/pack-$sum".* .git/objects/pack/
		;;
	alternates)
		cp "$other" "$loose"
		mv .git/objects "$lab/borrowed-objects"
		mkdir -p .git/objects/info .git/objects/pack
		printf '%s\n' "$lab/borrowed-objects" >.git/objects/info/alternates
		;;
	*) cp "$other" "$loose" ;;
	esac
}

# repository_of_the_case: a repository of its own in $lab/repo, with loose objects only, and goes there.
# It has another commit, $other_commit, whose binary has a planted text, and HEAD is the one before it.
repository_of_the_case() {
	cd "$copy"
	rm -rf "$lab/repo" "$lab/borrowed-objects" "$lab/shared"
	# Git would pack the objects in the background, after a commit, with the right content.
	git clone -q --no-hardlinks -c maintenance.auto=false -c gc.auto=0 "$copy" "$lab/repo"
	cd "$lab/repo"
	git checkout -q --detach "$base"
	mkdir "$lab/packs"
	find .git/objects/pack -name '*.pack' -exec mv {} "$lab/packs/" \;
	rm -rf .git/objects/pack
	for f in "$lab"/packs/*.pack; do
		[ ! -f "$f" ] || git unpack-objects -q <"$f"
	done
	rm -rf "$lab/packs"
	printf '\nvar planted = "selftest-text-planted"\n\nfunc init() {\n\tif len(planted) == 0 {\n\t\tpanic(planted)\n\t}\n}\n' >>cmd/udns-server/main.go
	git -c user.name=selftest -c user.email=selftest@example.invalid commit -q -a -m "selftest: planted"
	other_commit=$(git rev-parse HEAD)
	git reset -q --hard "$base"
}

case_release_objects() {
	echo "selftest: release, objects of Git with another content"
	lab=$(cd "$work" && pwd -P)/lab
	mkdir -p "$lab"
	for store in loose pack alternates; do
		for object in :cmd/udns-server/main.go :cmd/udns-server ''; do
			name="objects, $store, ${object:-the commit}"
			repository_of_the_case
			plant_object "$(git rev-parse "$base$object")" "$(git rev-parse "$other_commit$object")" "$store"
			# Git refuses a changed commit by itself in some commands, and not in others.
			if [ -n "$object" ] && { [ -n "$(git status --porcelain)" ] || ! git clone -q --shared . "$lab/shared" >"$log" 2>&1 ||
				! has_text selftest-text-planted "$lab/shared/cmd/udns-server/main.go"; }; then
				bad "release, $name: the other content does not reach a shared clone, so it proves nothing"
				show_log
			elif ! release_dist fail RELEASE_REHEARSAL=1 || ! grep -q 'cannot copy the commit' "$log" || [ -e dist ] ||
				[ -n "$(find .cache -maxdepth 1 -name 'release.*')" ]; then
				bad "release, $name: make dist did not refuse another content"
				show_log
			else
				ok "release, $name: make dist refuses another content:"
				grep -m 1 '^fatal: \|^error: ' "$log" | cut -c1-160 | sed 's/^/    | /'
			fi
		done
	done

	# HEAD and origin/main come after the same commit, and the first two say that HEAD is the parent of the other.
	for how in replace grafts shallow; do
		repository_of_the_case
		main_commit=$(git -c user.name=selftest -c user.email=selftest@example.invalid commit-tree -p "$base" -m "selftest: main" "$base^{tree}")
		git update-ref refs/remotes/origin/main "$main_commit"
		git reset -q --hard "$other_commit"
		expected='is not in origin/main'
		case $how in
		replace) git replace --graft "$main_commit" "$other_commit" ;;
		grafts) printf '%s %s\n' "$main_commit" "$other_commit" >.git/info/grafts ;;
		shallow)
			# The parent of HEAD is gone, as in a shallow clone.
			printf '%s\n' "$other_commit" >.git/shallow
			git update-ref -d refs/remotes/origin/main
			rm -f ".git/objects/$(printf '%s' "$base" | sed 's,^..,&/,')"
			expected='git fetch --unshallow'
			;;
		esac
		if [ "$how" != shallow ] && ! git merge-base --is-ancestor HEAD refs/remotes/origin/main 2>"$log"; then
			bad "release, $how: Git does not see HEAD in origin/main, so it proves nothing"
		elif ! release_dist fail RELEASE_REHEARSAL= || ! grep -q "$expected" "$log" || [ -e dist ]; then
			bad "release, $how: make dist did not refuse a HEAD outside origin/main"
			show_log
		else
			ok "release, $how: make dist refuses a HEAD outside origin/main"
		fi
	done

	# The content of its name, and not what Git writes: an author without an address.
	repository_of_the_case
	git cat-file commit HEAD | sed 's/^author .*/author selftest 1700000000 +0000/' >"$lab/refused"
	git reset -q --hard "$(git hash-object -t commit -w --stdin --literally <"$lab/refused")"
	if ! git clone -q --no-local . "$lab/shared" >"$log" 2>&1; then
		bad "release, fsck: Git does not copy the commit by itself, so it proves nothing"
		show_log
	elif ! release_dist fail RELEASE_REHEARSAL=1 || ! grep -q 'but git fsck refuses what it says' "$log" || [ -e dist ]; then
		bad "release, fsck: make dist did not refuse a commit that git fsck refuses, or did not say so"
		show_log
	else
		ok "release, fsck: make dist refuses a commit that git fsck refuses, and says so"
	fi

	# Without the file that only the history has. The second run stops later, at the output folder.
	repository_of_the_case
	git config uploadpack.allowFilter true
	git reset -q --hard "$other_commit"
	git clone -q --filter=blob:none "file://$lab/repo" "$lab/partial" >"$log" 2>&1 || show_log
	cd "$lab/partial"
	if ! release_dist fail RELEASE_REHEARSAL=1 || ! grep -q 'Run git fetch --refetch --no-filter' "$log" || [ -e dist ]; then
		bad "release, partial clone: make dist did not refuse it, or did not say what it is"
		show_log
	elif ! git fetch -q --refetch --no-filter >"$log" 2>&1 || release_to zzselftest-out ||
		! grep -q 'is not ignored by Git' "$log"; then
		bad "release, partial clone: what make dist says to run does not repair it"
		show_log
	else
		ok "release, partial clone: make dist refuses it, and what it says to run repairs it"
	fi
	cd "$copy"
	chmod -R u+w "$lab"
	rm -rf "$lab"
	reset_copy
}

# --- The folders and the tag of a version (task 116) ----------------------------------------------
# release_to <output folder>: scripts/release.sh, for a rehearsal.
release_to() {
	RELEASE_REHEARSAL=1 sh scripts/release.sh dist 0.0.1 "$1" >"$log" 2>&1
}

# refused_path <name> <message>: the last run stopped with that message and wrote nothing.
refused_path() {
	if grep -qF "$2" "$log" && [ ! -e dist ] && [ ! -e "$lab/other/dist" ] && [ ! -e zzselftest-out ] &&
		[ ! -e SHA256SUMS ] && [ ! -e rehearsal ]; then
		ok "release, $1: make dist refuses it:"
		grep -F "$2" "$log" | cut -c1-160 | sed 's/^/    | /'
	else
		bad "release, $1: make dist did not refuse it, or not with the right message"
		show_log
	fi
}

case_release_paths() {
	echo "selftest: release, the working tree, the output folder and the tag"
	lab=$(cd "$work" && pwd -P)/lab
	here=$(pwd -P)
	rm -rf dist
	mkdir -p "$lab/elsewhere"
	git clone -q --shared "$copy" "$lab/other"
	git -C "$lab/other" -c user.name=selftest -c user.email=selftest@example.invalid commit -q --allow-empty -m "selftest: another repository"
	other_commit=$(git -C "$lab/other" rev-parse HEAD)
	ln -s "$here" "$lab/link"

	another="Git says that the working tree is $lab/other, and this script is the one of $here"
	git config core.worktree "$lab/other"
	if [ "$(git rev-parse --show-toplevel)" != "$lab/other" ]; then
		bad "release, core.worktree: Git does not follow it, so it proves nothing"
	fi
	release_to dist || true
	refused_path "core.worktree" "$another"
	git config --unset core.worktree
	(cd "$lab/other" && RELEASE_REHEARSAL=1 sh "$here/scripts/release.sh" dist 0.0.1 dist >"$log" 2>&1) || true
	refused_path "called from another repository" "$another"

	for path in zzselftest-out "$here//zzselftest-out" "$lab/link/zzselftest-out" "$lab/elsewhere/..//link/zzselftest-out/more/"; do
		release_to "$path" || true
		refused_path "output folder $path" "dist: the output folder zzselftest-out"
	done
	release_to dist/zz/../../zzselftest-out || true
	refused_path "output folder with .. after one that does not exist" "has .. after a folder that does not exist"
	for path in README.md/zz "$lab/nowhere/zz"; do
		ln -sf "$lab/none" "$lab/nowhere"
		release_to "$path" || true
		refused_path "output folder $path" "${path%/zz} is not a folder that this user can enter"
	done
	# Of a version, which must be in origin/main: a rehearsal has a folder of its own there.
	main_before=$(git rev-parse --verify --quiet refs/remotes/origin/main || true)
	git update-ref refs/remotes/origin/main HEAD
	sh scripts/release.sh dist 0.0.1 "$lab/link" >"$log" 2>&1 || true
	refused_path "output folder of a version, the repository itself" "the output folder is the repository itself"
	if [ -n "$main_before" ]; then
		git update-ref refs/remotes/origin/main "$main_before"
	else
		git update-ref -d refs/remotes/origin/main
	fi

	# The warning about the tag comes before the output folder, which ends the run.
	git fetch -q --no-tags "$lab/other" HEAD
	git tag -d v0.0.1 >/dev/null 2>&1 || true
	for tagged in "$(git rev-parse 'HEAD^{tree}')" "$other_commit"; do
		git tag v0.0.1 "$tagged"
		expected="the one that exists names another commit, $tagged"
		[ "$tagged" = "$other_commit" ] || expected='the one that exists names no commit'
		release_to zzselftest-out || true
		if grep -qF "warning: HEAD has no tag v0.0.1: $expected" "$log" && ! grep -qE '^(error|fatal):' "$log"; then
			ok "release, tag: $expected"
		else
			bad "release, tag: make dist does not say that $expected, or shows an error of Git"
			show_log
		fi
		git tag -d v0.0.1 >/dev/null
	done

	if release_to "$lab/link//dist/more/" && [ -s dist/more/rehearsal/SHA256SUMS ]; then
		ok "release, output folder: one that Git ignores serves, written with // and through a link"
	else
		bad "release, output folder: one that Git ignores does not serve"
		show_log
	fi
	rm -rf "$lab" dist
	reset_copy
}

# --- No program of the configuration of Git runs (task 115) ---------------------------------------
case_release_git_programs() {
	echo "selftest: release, programs named in the configuration of Git"
	lab=$(cd "$work" && pwd -P)/lab
	mkdir -p "$lab/home/go/pkg" "$lab/hooks"
	ln -s "$(go env GOMODCACHE)" "$lab/home/go/pkg/mod"
	text_in_the_binary
	# A signature, for gpg.program: log.showSignature looks only at commits that have one.
	git cat-file commit HEAD | sed '/^committer /a\
gpgsig -----BEGIN PGP SIGNATURE-----\
\ \
\ selftest\
\ -----END PGP SIGNATURE-----
' >"$lab/signed"
	git reset -q --hard "$(git hash-object -t commit -w "$lab/signed")"
	main_before=$(git rev-parse --verify --quiet refs/remotes/origin/main || true)
	git update-ref refs/remotes/origin/main HEAD
	# A case before this one may have run make hooks, whose core.hooksPath, in the configuration of the
	# repository, would win over the one of HOME. It comes back at the end.
	cp .git/config "$lab/config-before"
	git config --local --unset-all core.hooksPath || [ "$?" -eq 5 ]

	# Each one says its name and the first argument, and fails. Not the hooks: one would stop git checkout.
	printf '#!/bin/sh\necho "${0##*/} $1" >>"%s"\nexit 1\n' "$lab/ran" >"$lab/program"
	chmod +x "$lab/program"
	for hook in post-index-change post-checkout reference-transaction pre-auto-gc; do
		sed 's/^exit 1$/exit 0/' "$lab/program" >"$lab/hooks/$hook"
		chmod +x "$lab/hooks/$hook"
	done
	cat >"$lab/config" <<EOF
[core]
	fsmonitor = $lab/program fsmonitor
	hooksPath = $lab/hooks
	attributesFile = $lab/attributes
	pager = $lab/program pager
	sshCommand = $lab/program ssh
	alternateRefsCommand = $lab/program alternate
	askPass = $lab/program
[filter "zz"]
	clean = $lab/program clean
	smudge = $lab/program smudge
[diff]
	external = $lab/program diff
[gpg]
	program = $lab/program
[log]
	showSignature = true
[uploadpack]
	packObjectsHook = $lab/program pack
[credential]
	helper = $lab/program credential
EOF
	printf '*.md filter=zz\n' >"$lab/attributes"
	for where in HOME repository; do
		: >"$lab/ran"
		if [ "$where" = HOME ]; then
			cp "$lab/config" "$lab/home/.gitconfig"
		else
			rm -f "$lab/home/.gitconfig"
			cat "$lab/config" >>.git/config
			mkdir -p .git/info
			cp "$lab/attributes" .git/info/attributes
		fi
		# Git reads the content of a file whose time is another one.
		touch -t 200001010000 README.md
		# As scripts/release.sh did.
		HOME="$lab/home" git status --porcelain >"$log" 2>&1 || true
		HOME="$lab/home" git log -1 --format=%cd >>"$log" 2>&1 || true
		HOME="$lab/home" git checkout -q --detach HEAD >>"$log" 2>&1 || true
		for each in 'program fsmonitor' 'program clean' 'program --' 'post-checkout '; do
			if ! grep -q "^$each" "$lab/ran"; then
				bad "release, programs in $where: \"$each\" does not run with Git, so it proves nothing; what ran:"
				sort "$lab/ran" | uniq -c | cut -c1-120 | sed 's/^/    | /'
			fi
		done
		HOME=$lab/nowhere git checkout -q main >/dev/null 2>&1 || true
		touch -t 200001010000 README.md
		rm -rf dist "$lab/ran"
		if ! release_dist 0 RELEASE_REHEARSAL= HOME="$lab/home" || ! has_text selftest-text-clean dist/udns-server_*; then
			bad "release, programs in $where: make dist failed"
			show_log
		elif [ -e "$lab/ran" ]; then
			bad "release, programs in $where: make dist ran programs of the configuration of Git:"
			sort "$lab/ran" | uniq -c | cut -c1-120 | sed 's/^/    | /'
		else
			ok "release, programs in $where: make dist ran none"
		fi
	done
	cp "$lab/config-before" .git/config
	rm -f .git/info/attributes

	# A submodule has a configuration of its own.
	git init -q zzselftest-module
	git -C zzselftest-module -c user.name=selftest -c user.email=selftest@example.invalid commit -q --allow-empty -m selftest
	git -C zzselftest-module config core.fsmonitor "$lab/program module"
	git -c advice.addEmbeddedRepo=false add zzselftest-module
	git status --porcelain >/dev/null 2>&1 || true
	if [ ! -e "$lab/ran" ]; then
		bad "release, programs of a submodule: git status runs none, so it proves nothing"
	fi
	rm -f "$lab/ran"
	if ! release_dist fail RELEASE_REHEARSAL=1 || ! grep -q '^A  zzselftest-module$' "$log" || [ -e "$lab/ran" ]; then
		bad "release, programs of a submodule: make dist ran one, or did not refuse the change"
		show_log
	else
		ok "release, programs of a submodule: make dist runs none, and refuses the change"
	fi
	rm -rf zzselftest-module
	if [ -n "$main_before" ]; then
		git update-ref refs/remotes/origin/main "$main_before"
	else
		git update-ref -d refs/remotes/origin/main
	fi
	rm -rf "$lab" dist
	reset_copy
}

# --- Node.js of a folder above (task 115) ---------------------------------------------------------
# interface_that_looks_above: a commit whose vite.config.ts takes two modules that are not in
# web/node_modules.
interface_that_looks_above() {
	# The packages of the interface have such optional modules, which Node.js looks for in every folder above.
	cat >web/zzselftest.config.ts <<'EOF'
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
for (const name of ["zzselftest-above", "zzselftest-home"]) {
  try {
    require(name);
  } catch {
    // Not there.
  }
}
EOF
	printf 'import "./zzselftest.config";\n' | cat - web/vite.config.ts >"$work/changed"
	cp "$work/changed" web/vite.config.ts
	text_in_the_binary
}

# private_work: true when no other user writes in the folders of the selftest, which make dist needs for
# the interface.
private_work() {
	for f in "$work" "${TMPDIR:-/tmp}"; do
		if ! sh scripts/check-folder.sh "$f" >"$log"; then
			bad "$current_case: $(cat "$log"): set TMPDIR to a folder of yours (see the start of this script)"
			return 1
		fi
	done
}

case_release_node() {
	echo "selftest: release, programs and modules of Node.js in folders above"
	rm -rf dist
	lab=$(cd "$work" && pwd -P)/lab
	above=$(cd "$work" && pwd -P)/node_modules
	mkdir -p "$lab/home/go/pkg" "$lab/home/.node_modules/zzselftest-home"
	ln -s "$(go env GOMODCACHE)" "$lab/home/go/pkg/mod"
	interface_that_looks_above
	if ! release_dist 0 RELEASE_REHEARSAL=1 HOME="$lab/home" || grep -q 'where Node.js would look' "$log" ||
		! has_text 'assets/index-' dist/rehearsal/udns-server_*; then
		bad "release, node: make dist did not build binaries with the web interface, in .cache/"
		show_log
	fi
	cp dist/rehearsal/SHA256SUMS "$work/sums-clean" || : >"$work/sums-clean"

	mkdir -p "$above/.bin" "$above/zzselftest-above"
	printf '#!/bin/sh\necho "node $1" >>"%s"\nexec "%s" "$@"\n' "$lab/ran" "$(command -v node)" >"$above/.bin/node"
	chmod +x "$above/.bin/node"
	for module in "$above/zzselftest-above" "$lab/home/.node_modules/zzselftest-home"; do
		printf 'require("fs").appendFileSync("%s", "module %s\\n");\n' "$lab/ran" "${module##*/}" >"$module/index.js"
	done
	# As scripts/release.sh did, in a folder of .cache/.
	mkdir -p .cache/selftest
	cp -R web .cache/selftest/web
	(cd .cache/selftest/web && npm ci --ignore-scripts --no-audit --no-fund && HOME="$lab/home" npm run build) >"$log" 2>&1 || show_log
	rm -rf .cache/selftest
	for each in 'node .*/tsc' 'node .*/vite' 'module zzselftest-above' 'module zzselftest-home'; do
		grep -q "^$each" "$lab/ran" || bad "release, node: \"$each\" does not run in a build of the interface, so it proves nothing"
	done
	rm -f "$lab/ran"
	rehearsal_is_clean "node and modules in a folder above and in HOME" HOME="$lab/home"
	if [ -e "$lab/ran" ] || ! grep -qF "there is $above, where" "$log"; then
		bad "release, node: make dist ran what is in a folder above or in HOME, or did not say that it is there:"
		[ ! -e "$lab/ran" ] || sed 's/^/    | /' "$lab/ran"
	else
		ok "release, node: make dist ran nothing of the folder above, nor of HOME"
	fi
	built_in=$(sed -n 's/^dist: building the web interface in //p' "$log")
	if [ -z "$built_in" ] || [ -e "$built_in" ] ||
		[ -n "$(find "${TMPDIR:-/tmp}/" -maxdepth 1 -name "udns-release.*" -newer "$above/.bin/node" 2>/dev/null)" ]; then
		bad "release, node: make dist did not build in TMPDIR or left its folder there ($built_in)"
		if [ -n "$built_in" ] && [ -e "$built_in" ]; then
			chmod -R u+w "$built_in" 2>/dev/null || true
			rm -rf "$built_in" 2>/dev/null || true
		fi
	fi
	mkdir "$lab/tmp"
	rm -rf dist
	if ! release_dist fail RELEASE_REHEARSAL=1 HOME="$lab/home" TMPDIR="$lab/tmp" || ! grep -q 'set TMPDIR to a folder' "$log" ||
		[ -e dist ] || [ -e "$lab/ran" ] || [ -n "$(find "$lab/tmp" -mindepth 1)" ]; then
		bad "release, node: make dist did not refuse a folder of temporary files with a node_modules above"
		show_log
	else
		ok "release, node: make dist refuses a folder of temporary files with a node_modules above"
	fi
	rm -rf "$above" "$lab" dist
	reset_copy
}

# --- The interface in a folder where others write (task 116) ---------------------------------------
# plant_node <folder> [node]: puts in the node_modules of that folder a node that says that it ran and,
# without the second argument, a module that does too.
plant_node() {
	mkdir -p "$1/node_modules/.bin"
	printf '#!/bin/sh\necho "node $1" >>"%s"\nexec "%s" "$@"\n' "$lab/ran" "$(command -v node)" >"$1/node_modules/.bin/node"
	chmod +x "$1/node_modules/.bin/node"
	[ -z "${2:-}" ] || return 0
	mkdir -p "$1/node_modules/zzselftest-above"
	printf 'require("fs").appendFileSync("%s", "module\\n");\n' "$lab/ran" >"$1/node_modules/zzselftest-above/index.js"
}

# folder_is <private | shared> <name> <folder> [<reason>]: what scripts/check-folder.sh says of it.
folder_is() {
	rc=0
	sh scripts/check-folder.sh "$3" >"$log" 2>&1 || rc=$?
	if { [ "$1" = private ] && [ "$rc" -eq 0 ] && [ ! -s "$log" ]; } ||
		{ [ "$1" = shared ] && [ "$rc" -eq 1 ] && grep -q '^others can write in ' "$log" &&
			{ [ -z "${4:-}" ] || grep -qF -- "$4" "$log"; }; }; then
		ok "release, folder: $2: $1"
	else
		bad "release, folder: scripts/check-folder.sh does not say that it is $1: $2"
		show_log
	fi
}

# folder_is_path <private | shared> <name> <path prefix> <folder> [<reason>]: folder_is with PATH prefixed.
folder_is_path() {
	rc=0
	env PATH="$3:$PATH" sh scripts/check-folder.sh "$4" >"$log" 2>&1 || rc=$?
	if { [ "$1" = private ] && [ "$rc" -eq 0 ] && [ ! -s "$log" ]; } ||
		{ [ "$1" = shared ] && [ "$rc" -eq 1 ] && grep -q '^others can write in ' "$log" &&
			{ [ -z "${5:-}" ] || grep -qF -- "$5" "$log"; }; }; then
		ok "release, folder: $2: $1"
	else
		bad "release, folder: scripts/check-folder.sh does not say that it is $1: $2"
		show_log
	fi
}

# ls_shows_acl: same check as scripts/check-folder.sh (GNU coreutils ls marks ACLs with +).
ls_shows_acl() {
	ls_version=$(ls --version 2>/dev/null) || return 1
	case $ls_version in
	*"GNU coreutils"*) return 0 ;;
	esac
	return 1
}

# folders_that_others_write: scripts/check-folder.sh alone.
folders_that_others_write() {
	mkdir -p "$lab/folder/below"
	chmod 700 "$lab/folder/below"
	ln -s "$lab/folder/below" "$lab/link"
	for mode in 700 755 711; do
		chmod "$mode" "$lab/folder"
		folder_is private "mode $mode of the folder above" "$lab/folder/below"
	done
	for mode in 1777 777 757 703; do
		chmod "$mode" "$lab/folder"
		folder_is shared "mode $mode of the folder above" "$lab/folder/below"
	done
	folder_is shared "mode 703 of the folder above, through a link" "$lab/link"
	# Trailing newline in the folder name must not be stripped by pwd -P (task 143).
	nl='
'
	mkdir -p "$lab/nl" "$lab/nl$nl"
	chmod 700 "$lab/nl"
	chmod 777 "$lab/nl$nl"
	folder_is shared "folder ending in a newline (777) next to a 700 folder" "$lab/nl$nl"
	chmod 777 "$lab/nl"
	chmod 700 "$lab/nl$nl"
	folder_is private "folder ending in a newline (700) next to a 777 folder" "$lab/nl$nl"
	rm -rf "$lab/nl" "$lab/nl$nl"
	# A new folder of macOS has the group of the one above, not the one of the user.
	chgrp "$(id -g)" "$lab/folder"
	chmod 770 "$lab/folder"
	if command -v getent >/dev/null 2>&1 && [ "$(id -gn)" = "$(id -un)" ] && ls_shows_acl; then
		folder_is private "mode 770, for the private group of the user" "$lab/folder"
	else
		folder_is shared "mode 770, without a verifiable private group and GNU ls" "$lab/folder"
	fi
	# Private group members, failing getent, Linux ACL (+), and BusyBox ls without + (task 143).
	real_id=$(command -v id)
	real_ls=$(command -v ls)
	me_uid=$(id -u)
	me_user=$(id -un)
	me_gid=$(id -g)
	fakes=$lab/fakes
	mkdir -p "$fakes/id-private" "$fakes/ls-gnu" "$fakes/ls-plus" "$fakes/ls-busybox" \
		"$fakes/getent-ok" "$fakes/getent-member" "$fakes/getent-passwd" \
		"$fakes/getent-group-fail" "$fakes/getent-passwd-fail"
	cat >"$fakes/id-private/id" <<EOF
#!/bin/sh
if [ "\${1:-}" = "-gn" ]; then
	printf '%s\n' "$me_user"
	exit 0
fi
exec "$real_id" "\$@"
EOF
	cat >"$fakes/ls-gnu/ls" <<EOF
#!/bin/sh
if [ "\${1:-}" = "--version" ]; then
	echo "ls (GNU coreutils) 9.7"
	exit 0
fi
exec "$real_ls" "\$@"
EOF
	cat >"$fakes/ls-plus/ls" <<EOF
#!/bin/sh
if [ "\${1:-}" = "--version" ]; then
	echo "ls (GNU coreutils) 9.7"
	exit 0
fi
"$real_ls" "\$@" | sed 's/^\(d.........\)[^ ]*/\1+/'
EOF
	cat >"$fakes/ls-busybox/ls" <<EOF
#!/bin/sh
if [ "\${1:-}" = "--version" ]; then
	echo "ls: unrecognized option: version" >&2
	exit 1
fi
"$real_ls" "\$@" | sed 's/^\(d.........\)[^ ]*/\1/'
EOF
	cat >"$fakes/getent-ok/getent" <<EOF
#!/bin/sh
case \${1:-} in
group) printf '%s:x:%s:\n' "$me_user" "$me_gid" ;;
passwd) printf '%s:x:%s:%s::/tmp:/bin/sh\n' "$me_user" "$me_uid" "$me_gid" ;;
*) exit 2 ;;
esac
EOF
	cat >"$fakes/getent-member/getent" <<EOF
#!/bin/sh
case \${1:-} in
group) printf '%s:x:%s:other\n' "$me_user" "$me_gid" ;;
passwd) printf '%s:x:%s:%s::/tmp:/bin/sh\n' "$me_user" "$me_uid" "$me_gid" ;;
*) exit 2 ;;
esac
EOF
	cat >"$fakes/getent-passwd/getent" <<EOF
#!/bin/sh
case \${1:-} in
group) printf '%s:x:%s:\n' "$me_user" "$me_gid" ;;
passwd)
	printf '%s:x:%s:%s::/tmp:/bin/sh\n' "$me_user" "$me_uid" "$me_gid"
	printf 'other:x:54321:%s::/tmp:/bin/sh\n' "$me_gid"
	;;
*) exit 2 ;;
esac
EOF
	cat >"$fakes/getent-group-fail/getent" <<EOF
#!/bin/sh
case \${1:-} in
group) exit 2 ;;
passwd) printf '%s:x:%s:%s::/tmp:/bin/sh\n' "$me_user" "$me_uid" "$me_gid" ;;
*) exit 2 ;;
esac
EOF
	cat >"$fakes/getent-passwd-fail/getent" <<EOF
#!/bin/sh
case \${1:-} in
group) printf '%s:x:%s:\n' "$me_user" "$me_gid" ;;
passwd) exit 2 ;;
*) exit 2 ;;
esac
EOF
	chmod +x "$fakes"/*/*
	folder_is_path private "mode 770, private group alone with GNU ls" \
		"$fakes/id-private:$fakes/ls-gnu:$fakes/getent-ok" "$lab/folder/below"
	folder_is_path shared "mode 770, another member in getent group" \
		"$fakes/id-private:$fakes/ls-gnu:$fakes/getent-member" "$lab/folder/below" "for the group number"
	folder_is_path shared "mode 770, another user in getent passwd with same primary group" \
		"$fakes/id-private:$fakes/ls-gnu:$fakes/getent-passwd" "$lab/folder/below" "for the group number"
	folder_is_path shared "mode 770, failing getent group" \
		"$fakes/id-private:$fakes/ls-gnu:$fakes/getent-group-fail" "$lab/folder/below" "for the group number"
	folder_is_path shared "mode 770, failing getent passwd" \
		"$fakes/id-private:$fakes/ls-gnu:$fakes/getent-passwd-fail" "$lab/folder/below" "for the group number"
	folder_is_path shared "mode 770, private group with Linux ACL (+)" \
		"$fakes/id-private:$fakes/ls-plus:$fakes/getent-ok" "$lab/folder/below" "with an access control list"
	folder_is_path shared "mode 770, private group with BusyBox ls (no +)" \
		"$fakes/id-private:$fakes/ls-busybox:$fakes/getent-ok" "$lab/folder/below" "ls does not tell"
	if [ "$(uname -s)" = Linux ]; then
		chmod 700 "$lab/folder"
		acl_set=
		if command -v setfacl >/dev/null 2>&1 && setfacl -m u:54321:rwx "$lab/folder" 2>/dev/null; then
			acl_set=setfacl
		elif command -v python3 >/dev/null 2>&1 && python3 -c '
import os, struct, sys
acl = struct.pack("<I", 2)
for tag, perm, ident in [(1, 7, 0xffffffff), (2, 7, 54321), (4, 0, 0xffffffff), (16, 7, 0xffffffff), (32, 0, 0xffffffff)]:
    acl += struct.pack("<HHI", tag, perm, ident)
os.setxattr(sys.argv[1], "system.posix_acl_access", acl)
' "$lab/folder" 2>/dev/null; then
			acl_set=python3
		fi
		if [ -n "$acl_set" ]; then
			acl_mode=$(ls -ldn "$lab/folder/.")
			if ls_shows_acl; then
				case $acl_mode in
				drwxrwx---+*)
					folder_is_path shared "real Linux POSIX ACL on private-group folder, GNU ls" \
						"$fakes/id-private:$fakes/getent-ok" "$lab/folder/below" "with an access control list"
					folder_is_path shared "real Linux POSIX ACL on private-group folder, BusyBox ls" \
						"$fakes/id-private:$fakes/ls-busybox:$fakes/getent-ok" "$lab/folder/below" "ls does not tell"
					;;
				*)
					bad "release, folder: real Linux POSIX ACL did not produce drwxrwx---+ in ls -ldn ($acl_mode)"
					;;
				esac
			else
				case $acl_mode in
				drwxrwx---+*)
					folder_is_path shared "real Linux POSIX ACL on private-group folder, non-GNU ls with +" \
						"$fakes/id-private:$fakes/getent-ok" "$lab/folder/below" "with an access control list"
					;;
				drwxrwx---*)
					folder_is_path shared "real Linux POSIX ACL on private-group folder, non-GNU ls without +" \
						"$fakes/id-private:$fakes/getent-ok" "$lab/folder/below" "ls does not tell"
					;;
				*)
					bad "release, folder: real Linux POSIX ACL did not produce drwxrwx--- in ls -ldn ($acl_mode)"
					;;
				esac
			fi
			if [ "$acl_set" = setfacl ]; then
				setfacl -b "$lab/folder"
			else
				python3 -c 'import os, sys; os.removexattr(sys.argv[1], "system.posix_acl_access")' "$lab/folder"
			fi
		fi
		chmod 770 "$lab/folder"
	fi
	rm -rf "$fakes"
	# Root may give it to any group, and any other user only to one of its own.
	for group in $(id -G) 54321; do
		if [ "$group" != "$(id -g)" ] && chgrp "$group" "$lab/folder" 2>/dev/null; then
			folder_is shared "mode 770, for another group" "$lab/folder"
			break
		fi
	done
	chmod 755 "$lab/folder"
	if [ "$(id -u)" -eq 0 ]; then
		chown 54321 "$lab/folder"
		folder_is shared "the folder above of another user" "$lab/folder/below"
		chown 0 "$lab/folder"
	fi
	if [ "$(uname -s)" = Darwin ]; then
		/bin/chmod +a "everyone allow add_subdirectory" "$lab/folder"
		folder_is shared "mode 755 of the folder above, with an access control list" "$lab/folder/below"
		/bin/chmod -N "$lab/folder"
		/bin/chmod +a "everyone deny delete" "$lab/folder"
		folder_is private "mode 755 of the folder above, with a list that only forbids" "$lab/folder/below"
		/bin/chmod -N "$lab/folder"
	fi
}

case_release_shared() {
	echo "selftest: release, the interface in a folder where others write"
	rm -rf dist
	above=$(cd "$work" && pwd -P)
	lab=$above/lab
	mkdir -p "$lab/bin" "$lab/shared" "$lab/planted"
	chmod 1777 "$lab/shared"
	folders_that_others_write

	# The other process. It acts at the same moment in every run: when npm has ended, before anything else
	# of the interface runs. It also writes down the mode of the folder of the interface.
	cat >"$lab/bin/npm" <<EOF
#!/bin/sh
"$(command -v npm)" "\$@" || exit
ls -ld .. >>"$lab/place"
while read -r folder; do
	cp -R "$lab/planted/node_modules" "\$folder/node_modules" || exit
done <"$lab/targets"
EOF
	chmod +x "$lab/bin/npm"
	: >"$lab/targets"
	plant_node "$lab/planted"
	interface_that_looks_above
	# So that a folder made without a mode is open to others.
	umask_before=$(umask)
	umask 022
	if ! release_dist 0 RELEASE_REHEARSAL=1 PATH="$lab/bin:$PATH" || ! has_text 'assets/index-' dist/rehearsal/udns-server_* ||
		grep -q 'is not built in' "$log"; then
		bad "release, shared: make dist did not build binaries with the web interface, in .cache/"
		show_log
	fi
	cp dist/rehearsal/SHA256SUMS "$work/sums-clean" || : >"$work/sums-clean"

	# As scripts/release.sh did, below a folder that has no node_modules when the build begins.
	mkdir -p "$lab/shared/build"
	cp -R web "$lab/shared/build/web"
	printf '%s\n' "$lab/shared" >"$lab/targets"
	(cd "$lab/shared/build/web" && sh "$lab/bin/npm" ci --ignore-scripts --no-audit --no-fund && npm run build) >"$log" 2>&1 || show_log
	for each in 'node .*/tsc' 'node .*/vite' 'module'; do
		grep -q "^$each" "$lab/ran" || bad "release, shared: \"$each\" does not run in a build below that folder, so it proves nothing"
	done
	rm -rf "$lab/shared/build" "$lab/shared/node_modules" "$lab/ran"

	# The repository below a folder where others write: the folder of temporary files serves.
	chmod 1777 "$above"
	: >"$lab/place"
	printf '%s\n' "$above" >"$lab/targets"
	rehearsal_is_clean "the repository below a folder where others write" PATH="$lab/bin:$PATH"
	if [ -e "$lab/ran" ] || [ ! -e "$above/node_modules" ] || ! grep -qF "others can write in $above (mode drwxrwxrwt" "$log" ||
		! grep -q 'building the web interface in .*/udns-release\.' "$log"; then
		bad "release, shared: make dist ran what was put above the repository, or did not say where it builds:"
		[ ! -e "$lab/ran" ] || sed 's/^/    | /' "$lab/ran"
		show_log
	else
		ok "release, shared: make dist ran nothing of what was put above the repository during the build"
	fi
	built_in=$(sed -n 's/^dist: building the web interface in //p' "$log")
	if [ -z "$built_in" ] || [ -e "$built_in" ]; then
		bad "release, shared: make dist did not clean up its interface folder in TMPDIR ($built_in)"
		if [ -n "$built_in" ] && [ -e "$built_in" ]; then
			chmod -R u+w "$built_in" 2>/dev/null || true
			rm -rf "$built_in" 2>/dev/null || true
		fi
	fi
	if [ "$(grep -c '^drwx------' "$lab/place")" -eq 1 ] && [ "$(wc -l <"$lab/place")" -eq 1 ]; then
		ok "release, shared: the folder of the interface is closed to other users"
	else
		bad "release, shared: the folder of the interface is not closed to other users:"
		sed 's/^/    | /' "$lab/place"
	fi
	rm -rf "$above/node_modules" dist

	# And when that one is shared too, there is nowhere.
	printf '%s\n' "$above" "$lab/shared" >"$lab/targets"
	if ! release_dist fail RELEASE_REHEARSAL=1 PATH="$lab/bin:$PATH" TMPDIR="$lab/shared" || [ -e "$lab/ran" ] || [ -e dist ] ||
		! grep -qF "others can write in $lab/shared (mode drwxrwxrwt" "$log" || ! grep -q 'set TMPDIR to a folder' "$log" ||
		[ -n "$(find "$lab/shared" -mindepth 1 -maxdepth 1 -name 'udns-release.*')" ]; then
		bad "release, shared: make dist did not refuse a folder of temporary files where others write"
		show_log
	else
		ok "release, shared: make dist refuses a folder of temporary files where others write"
	fi
	chmod 700 "$above"
	rm -rf "$above/node_modules" "$lab/shared/node_modules" "$lab/ran" dist

	# In a folder of this user, only a program of this user can do it, and make dist notices it at the end.
	# With the node only: the module would run.
	rm -rf "$lab/planted"
	plant_node "$lab/planted" node
	printf '%s\n' "$above" >"$lab/targets"
	if ! release_dist fail RELEASE_REHEARSAL=1 PATH="$lab/bin:$PATH" || [ -e dist ] ||
		! grep -qF "$above/node_modules appeared while the interface was being built" "$log"; then
		bad "release, shared: make dist did not notice a node_modules that appeared during the build"
		show_log
	elif [ -e "$lab/ran" ]; then
		bad "release, shared: make dist ran the node that appeared during the build:"
		sed 's/^/    | /' "$lab/ran"
	else
		ok "release, shared: make dist stops when a node_modules appears during the build, and does not run its node"
	fi
	umask "$umask_before"
	rm -rf "$above/node_modules" "$lab" dist
	reset_copy
}

# --- What a killed run leaves (task 098) -------------------------------------------------------
# held_release <name>: starts a release.sh that waits, with its folder made, while $lab/<name>.hold
# is there. Its process goes to held_pid and the one of the program that waits to $lab/<name>.waits.
held_release() {
	mkdir -p "$lab/$1"
	: >"$lab/$1.hold"
	cat >"$lab/$1/go" <<EOF
#!/bin/sh
echo \$\$ >"$lab/$1.waits.new" && mv "$lab/$1.waits.new" "$lab/$1.waits"
while [ -e "$lab/$1.hold" ]; do sleep 1; done
PATH=\${PATH#*:}
exec go "\$@"
EOF
	chmod +x "$lab/$1/go"
	# The shell starts a process in the background with SIGINT and SIGQUIT ignored, and nohup or a
	# non-interactive runner may ignore SIGHUP too, which no script can change back.
	perl -e '$SIG{HUP} = $SIG{INT} = $SIG{QUIT} = "DEFAULT"; exec @ARGV' env PATH="$lab/$1:$PATH" RELEASE_REHEARSAL=1 \
		sh scripts/release.sh dist 0.0.1 "$lab/out-$1" >"$lab/$1.log" 2>&1 &
	held_pid=$!
	held_pids="$held_pids $held_pid"
	while [ ! -e "$lab/$1.waits" ]; do
		if ! kill -0 "$held_pid" 2>/dev/null; then
			cp "$lab/$1.log" "$log"
			bad "release, leftovers: the run $1 ended before its folder"
			show_log
			return 1
		fi
		sleep 1
	done
}

# sweeping_run [<folder>]: a release.sh that removes what others left and then fails at once, for lack
# of go. The programs of that folder come first.
sweeping_run() {
	env PATH="${1:+$1:}$lab/no-go:$PATH" RELEASE_REHEARSAL=1 sh scripts/release.sh dist 0.0.1 "$lab/out-none" >"$log" 2>&1 || true
}

# folders_of <process>...: true when each of these runs has its folder.
folders_of() {
	for p in "$@"; do
		[ -d "$(echo .cache/release."$p".*)" ] || return 1
	done
}

# image_of_the_run <process>: an image and a container with the names that this run of make image would
# give them, and the folder where it would build the interface, in another TMPDIR than the one of the next
# run.
image_of_the_run() {
	of_the_run=$(echo .cache/release."$1".*)
	of_the_run=${of_the_run##*/release.}
	leftover_runs="$leftover_runs $of_the_run"
	tar -cf - -C "$lab" no-go | docker import - "udns-release:$of_the_run" >/dev/null
	docker create --pull never --name "udns-release.$of_the_run" "udns-release:$of_the_run" /none >/dev/null
	mkdir -p "$lab/tmp/udns-release.$of_the_run"
	printf '%s\n' "$lab/tmp/udns-release.$of_the_run" >".cache/release.$of_the_run/interface.at"
}

# has_image_of_the_run <process>.<random>: 0 with the three, 1 with none of them, 2 with some.
has_image_of_the_run() {
	found=0
	! docker image inspect "udns-release:$1" >/dev/null 2>&1 || found=$((found + 1))
	! docker container inspect "udns-release.$1" >/dev/null 2>&1 || found=$((found + 1))
	[ ! -d "$lab/tmp/udns-release.$1" ] || found=$((found + 1))
	case $found in
	3) return 0 ;;
	0) return 1 ;;
	esac
	return 2
}

remove_leftover_runs() {
	for r in $leftover_runs; do
		docker rm -f -v "udns-release.$r" >/dev/null 2>&1 || true
		docker image rm "udns-release:$r" >/dev/null 2>&1 || true
	done
	leftover_runs=
}

# leftovers_end: ends the case, also in the middle of it, with runs that wait.
leftovers_end() {
	kill_held
	for f in "$lab"/*.waits; do
		[ ! -e "$f" ] || kill -9 "$(cat "$f")" 2>/dev/null || true
	done
	wait 2>/dev/null || true
	remove_leftover_runs
	for f in .cache/release.*; do
		if [ -L "$f" ]; then
			rm -f "$f"
		elif [ -d "$f" ]; then
			chmod -R u+w "$f"
			rm -rf "$f"
		fi
	done
	if [ -n "${real_tmp_if:-}" ] && [ -e "$real_tmp_if" ]; then
		chmod -R u+w "$real_tmp_if" 2>/dev/null || true
		rm -rf "$real_tmp_if" 2>/dev/null || true
	fi
	real_tmp_if=
	rm -rf "$work/node_modules"
	chmod -R u+w "$lab" 2>/dev/null || true
	rm -rf "$lab" dist
	reset_copy
}

case_release_leftovers() {
	echo "selftest: release, the folders of killed runs"
	rm -rf dist
	lab=$work/lab
	mkdir -p "$lab/no-go" "$lab/no-ps"
	printf '#!/bin/sh\nexit 1\n' >"$lab/no-go/go"
	printf '#!/bin/sh\nexit 1\n' >"$lab/no-ps/ps"
	chmod +x "$lab/no-go/go" "$lab/no-ps/ps"
	if ! release_dist 0 RELEASE_REHEARSAL=1; then
		bad "release, leftovers: make dist failed"
		show_log
		leftovers_end
		return
	fi
	cp dist/rehearsal/SHA256SUMS "$work/sums-clean"

	if ! held_release killed; then
		leftovers_end
		return
	fi
	killed=$held_pid
	if ! held_release alive; then
		leftovers_end
		return
	fi
	alive=$held_pid
	# Without the folders, nothing below means anything.
	sweeping_run
	if ! folders_of "$killed" "$alive"; then
		bad "release, leftovers: the folder of a run still going was removed"
		show_log
		leftovers_end
		return
	fi
	ok "release, leftovers: the folders of two runs still going stay"
	if grep -q '^dist: go env GOMODCACHE failed' "$log"; then
		ok "release, leftovers: a go command that fails is named"
	else
		bad "release, leftovers: make dist does not say that the go command failed"
		show_log
	fi
	sweeping_run "$lab/no-ps"
	if ! folders_of "$killed" "$alive"; then
		bad "release, leftovers: with a ps that shows nothing, the folder of a run still going was removed"
		show_log
		leftovers_end
		return
	fi
	ok "release, leftovers: they stay with a ps that shows nothing"
	image_of_the_run "$killed"
	killed_run=$of_the_run
	image_of_the_run "$alive"
	alive_run=$of_the_run

	kill -9 "$killed" "$(cat "$lab/killed.waits")"
	wait "$killed" 2>/dev/null || true
	rm -f "$lab/killed.waits"
	# As the module cache: folders that cannot be written.
	left=$(echo .cache/release."$killed".*)
	mkdir "$left/read-only"
	: >"$left/read-only/file"
	chmod a-w "$left/read-only"
	# A number that another program has by now, a name without a number, and a link.
	sleep 600 &
	other=$!
	held_pids="$held_pids $other"
	mkdir ".cache/release.$other.reused" .cache/release.no.number "$lab/target"
	chmod a-w "$lab/target"
	ln -s "$lab/target" ".cache/release.$killed.link"
	sweeping_run
	if [ -d "$left" ] || [ -d ".cache/release.$other.reused" ] || ! grep -qF "/$left, left by" "$log"; then
		bad "release, leftovers: the folder of a killed run is still there"
		find .cache -maxdepth 1 -name 'release.*' | sed 's/^/    | /'
		show_log
	elif ! folders_of "$alive" || [ ! -d .cache/release.no.number ]; then
		bad "release, leftovers: more than the folders of killed runs was removed"
		find .cache -maxdepth 1 -name 'release.*' | sed 's/^/    | /'
		show_log
		leftovers_end
		return
	elif [ ! -L ".cache/release.$killed.link" ] || [ ! -d "$lab/target" ] || [ -n "$(find "$lab/target" -perm -200)" ]; then
		bad "release, leftovers: a link, or the folder that it names, was changed"
	else
		ok "release, leftovers: the folder of a run ended by kill -9 is removed; the one of a run still going, a link and the folder that it names stay"
	fi
	rc=0
	has_image_of_the_run "$killed_run" || rc=$?
	if [ "$rc" -ne 1 ]; then
		bad "release, leftovers: the image, the container or the folder of temporary files of a killed run is still there"
		show_log
	elif ! has_image_of_the_run "$alive_run"; then
		bad "release, leftovers: the image, the container or the folder of temporary files of a run still going was removed"
	else
		ok "release, leftovers: the image, the container and the folder of temporary files of the killed run are removed, and the ones of the run still going stay"
	fi
	rm -rf .cache/release.no.number ".cache/release.${killed:?}.link"
	kill "$other" 2>/dev/null || true
	wait "$other" 2>/dev/null || true

	# Tampered or unreadable interface.at (tasks 143 and 153): another name, another run, .., target link, interface.at link, and mode 000.
	mkdir -p "$lab/keep-other" "$lab/tmp/udns-release.$killed.someoneelse" \
		"$lab/tmp/udns-release.$killed.dotdot1" "$lab/tmp/keep-dotdot" \
		"$lab/tmp/sub" "$lab/tmp/udns-release.$killed.dotdot2" \
		"$lab/keep-link" "$lab/tmp/udns-release.$killed.atlink" \
		"$lab/tmp/udns-release.$killed.unreadable" \
		".cache/release.$killed.badname" ".cache/release.$killed.otherrun" \
		".cache/release.$killed.dotdot1" ".cache/release.$killed.dotdot2" \
		".cache/release.$killed.iflink" ".cache/release.$killed.atlink" \
		".cache/release.$killed.unreadable"
	chmod a-w "$lab/keep-link"
	ln -s "$lab/keep-link" "$lab/tmp/udns-release.$killed.iflink"
	printf '%s\n' "$lab/tmp/udns-release.$killed.atlink" >"$lab/atlink-target"
	ln -s "$lab/atlink-target" ".cache/release.$killed.atlink/interface.at"
	printf '%s\n' "$lab/keep-other" >".cache/release.$killed.badname/interface.at"
	printf '%s\n' "$lab/tmp/udns-release.$killed.someoneelse" >".cache/release.$killed.otherrun/interface.at"
	printf '%s\n' "$lab/tmp/udns-release.$killed.dotdot1/../keep-dotdot" >".cache/release.$killed.dotdot1/interface.at"
	printf '%s\n' "$lab/tmp/sub/../udns-release.$killed.dotdot2" >".cache/release.$killed.dotdot2/interface.at"
	printf '%s\n' "$lab/tmp/udns-release.$killed.iflink" >".cache/release.$killed.iflink/interface.at"
	printf '%s\n' "$lab/tmp/udns-release.$killed.unreadable" >".cache/release.$killed.unreadable/interface.at"
	chmod 000 ".cache/release.$killed.unreadable/interface.at"
	sweeping_run
	if [ -d ".cache/release.$killed.badname" ] || [ -d ".cache/release.$killed.otherrun" ] ||
		[ -d ".cache/release.$killed.dotdot1" ] || [ -d ".cache/release.$killed.dotdot2" ] ||
		[ -d ".cache/release.$killed.iflink" ] || [ -d ".cache/release.$killed.atlink" ] ||
		[ -d ".cache/release.$killed.unreadable" ] ||
		! grep -q '^dist: go env GOMODCACHE failed' "$log"; then
		bad "release, leftovers: a tampered or unreadable interface.at blocked the sweep"
		show_log
	elif [ ! -d "$lab/keep-other" ] || [ ! -d "$lab/tmp/udns-release.$killed.someoneelse" ] ||
		[ ! -d "$lab/tmp/keep-dotdot" ] || [ ! -d "$lab/tmp/udns-release.$killed.dotdot2" ] ||
		[ ! -L "$lab/tmp/udns-release.$killed.iflink" ] || [ ! -d "$lab/keep-link" ] ||
		[ -n "$(find "$lab/keep-link" -perm -200)" ] ||
		[ ! -d "$lab/tmp/udns-release.$killed.atlink" ] || [ ! -f "$lab/atlink-target" ]; then
		bad "release, leftovers: remove_interface touched a folder named by a tampered interface.at (other name, .., target link or interface.at link)"
	else
		ok "release, leftovers: tampered interface.at (other name, .., target link, interface.at link) removes nothing, and unreadable interface.at does not block later runs"
	fi
	chmod u+w "$lab/keep-link"
	rm -rf "$lab/keep-other" "$lab/tmp/udns-release.$killed.someoneelse" \
		"$lab/tmp/udns-release.$killed.dotdot1" "$lab/tmp/keep-dotdot" \
		"$lab/tmp/sub" "$lab/tmp/udns-release.$killed.dotdot2" \
		"$lab/tmp/udns-release.$killed.iflink" "$lab/keep-link" \
		"$lab/tmp/udns-release.$killed.atlink" "$lab/atlink-target" \
		"$lab/tmp/udns-release.$killed.unreadable"
	# Even as root (where chmod 000 is still readable), a failing cat on interface.at must not block later runs.
	mkdir -p "$lab/bad-cat" ".cache/release.$killed.catfail"
	real_cat=$(command -v cat)
	cat >"$lab/bad-cat/cat" <<EOF
#!/bin/sh
case \${1:-} in
*/interface.at) exit 1 ;;
esac
exec "$real_cat" "\$@"
EOF
	chmod +x "$lab/bad-cat/cat"
	printf '%s\n' "$lab/tmp/udns-release.$killed.catfail" >".cache/release.$killed.catfail/interface.at"
	sweeping_run "$lab/bad-cat"
	if [ -d ".cache/release.$killed.catfail" ] || ! grep -q '^dist: go env GOMODCACHE failed' "$log"; then
		bad "release, leftovers: a failing cat on interface.at blocked the sweep"
		show_log
	else
		ok "release, leftovers: a failing cat on interface.at does not block later runs"
	fi

	# Real release.sh writing interface.at when building the interface in TMPDIR, killed and swept (task 143).
	real_tmp_if=
	mkdir -p "$work/node_modules" "$lab/hold-npm" "$lab/other-tmp"
	: >"$lab/tmpbuild.hold"
	cat >"$lab/hold-npm/npm" <<EOF
#!/bin/sh
echo \$\$ >"$lab/tmpbuild.waits.new" && mv "$lab/tmpbuild.waits.new" "$lab/tmpbuild.waits"
while [ -e "$lab/tmpbuild.hold" ]; do sleep 1; done
exit 1
EOF
	chmod +x "$lab/hold-npm/npm"
	env PATH="$lab/hold-npm:$PATH" RELEASE_REHEARSAL=1 \
		sh scripts/release.sh dist 0.0.1 "$lab/out-tmpbuild" >"$lab/tmpbuild.log" 2>&1 &
	tmpbuild_pid=$!
	held_pids="$held_pids $tmpbuild_pid"
	while [ ! -e "$lab/tmpbuild.waits" ]; do
		if ! kill -0 "$tmpbuild_pid" 2>/dev/null; then
			cp "$lab/tmpbuild.log" "$log"
			bad "release, leftovers: the run building the interface in TMPDIR ended early"
			show_log
			break
		fi
		sleep 1
	done
	real_tmp_if=$(sed -n 's/^dist: building the web interface in //p' "$lab/tmpbuild.log")
	left_tmpbuild=$(echo .cache/release."$tmpbuild_pid".*)
	if [ -n "$real_tmp_if" ] && [ -d "$real_tmp_if" ] && [ -d "$left_tmpbuild" ]; then
		kill -9 "$tmpbuild_pid" "$(cat "$lab/tmpbuild.waits")" 2>/dev/null || true
		wait "$tmpbuild_pid" 2>/dev/null || true
		rm -f "$lab/tmpbuild.waits" "$lab/tmpbuild.hold"
		TMPDIR="$lab/other-tmp" sweeping_run
		if [ -e "$real_tmp_if" ] || [ -d "$left_tmpbuild" ]; then
			bad "release, leftovers: a killed run's interface folder in TMPDIR was not removed via interface.at ($real_tmp_if)"
			show_log
		else
			ok "release, leftovers: a killed run writes interface.at and the next run removes its TMPDIR folder even with another TMPDIR"
		fi
	else
		cp "$lab/tmpbuild.log" "$log"
		bad "release, leftovers: release.sh did not create its interface folder in TMPDIR"
		show_log
	fi
	if [ -n "$real_tmp_if" ] && [ -e "$real_tmp_if" ]; then
		chmod -R u+w "$real_tmp_if" 2>/dev/null || true
		rm -rf "$real_tmp_if" 2>/dev/null || true
	fi
	real_tmp_if=
	rm -rf "$work/node_modules"

	rm -f "$lab/alive.hold"
	rc=0
	wait "$alive" || rc=$?
	rm -f "$lab/alive.waits"
	if [ "$rc" -ne 0 ] || ! cmp -s "$lab/out-alive/rehearsal/SHA256SUMS" "$work/sums-clean"; then
		cp "$lab/alive.log" "$log"
		bad "release, leftovers: the run that was going all the time did not end with the right binaries (exit code $rc)"
		show_log
	elif [ -n "$(find .cache -maxdepth 1 -name 'release.*')" ]; then
		bad "release, leftovers: something is left in .cache/"
	else
		ok "release, leftovers: the run that was going all the time ended with the right binaries"
	fi

	# The shell runs the trap when the program that it waits for ends.
	for signal in TERM INT HUP QUIT; do
		case $signal in
		HUP) expected=129 ;;
		QUIT) expected=131 ;;
		*) expected=130 ;;
		esac
		if ! held_release "$signal"; then
			leftovers_end
			return
		fi
		image_of_the_run "$held_pid"
		kill -s "$signal" "$held_pid"
		rm -f "$lab/$signal.hold"
		rc=0
		wait "$held_pid" 2>/dev/null || rc=$?
		if [ "$rc" -ne "$expected" ] || folders_of "$held_pid" || [ -d "$lab/tmp/udns-release.$of_the_run" ]; then
			cp "$lab/$signal.log" "$log"
			bad "release, leftovers: a run that got SIG$signal left its folder, or did not end with the exit code $expected ($rc)"
			show_log
		else
			ok "release, leftovers: a run that got SIG$signal leaves no folder"
		fi
	done
	held_pids=
	leftovers_end
}

# --- The image of a version takes nothing from the build cache of Docker (task 098) -------------
# in_release_cache <command>: runs it where the Go build cache of the case is. With the id and
# random letters in the command too: Docker does not look at the id to tell whether it already ran.
in_release_cache() {
	printf 'FROM %s\nRUN --mount=type=cache,id=%s,target=/tmp/gocache : %s %s; %s\n' \
		"$(sed -n 's/^ARG GO_IMAGE=//p' "$copy/Dockerfile")" "$release_cache_id" "$release_cache_id" "$(rand 8)" "$1" |
		docker buildx build --builder "$(docker context show)" --progress plain --output type=cacheonly -
}

# image_file <tag> <architecture> <path> <file>: takes a file out of the image of the case.
image_file() {
	docker create --platform "linux/$2" --pull never --name "$release_image" "$release_image:$1" >/dev/null &&
		docker cp -q "$release_image:$3" "$4"
	rc=$?
	docker rm -f -v "$release_image" >/dev/null 2>&1 || true
	return "$rc"
}

# image_binary <tag> <architecture> <file>
image_binary() {
	image_file "$1" "$2" /usr/local/bin/udns-server "$3"
}

# images_of_the_case: the images of the last commit of text_in_the_binary, with any name or none.
images_of_the_case() {
	[ -z "${release_commit:-}" ] ||
		docker image ls -a -q --no-trunc --filter "label=org.opencontainers.image.revision=$release_commit" | sort -u
}

# native_image [VAR=value...]: make image for the architecture of Docker only.
native_image() {
	env RELEASE_REHEARSAL=1 "$@" make --no-print-directory image VERSION=0.0.1 IMAGE="$release_image" \
		IMAGE_PLATFORMS="linux/$(docker version --format '{{.Server.Arch}}')" >"$log" 2>&1
}

# quick_dockerfile: changes the Dockerfile of the copy, before text_in_the_binary, for a case that
# proves something else than the tests of the product.
#   - It names a cache of the case: nothing is planted in the one that the other builds use. Root
#     compiles: Docker makes a cache with an owner from a folder, and another one, empty, when a build
#     without its cache (make containers) makes that folder again.
#   - Its tests give place to a build, which fills that cache as they would, and to one test.
#   - The files of the runtime root have one that no other build makes again.
quick_dockerfile() {
	release_cache_id=udns-selftest-image-$$-$(rand 8)
	sed "s/type=cache,id=udns-server-gocache,target=\/tmp\/gocache,uid=10001,gid=10001/type=cache,id=$release_cache_id,target=\/tmp\/gocache/
		/^FROM source AS test/,/^FROM test/{/^USER/d;}
		s/go vet .* && go test .*/go build -trimpath -o \/dev\/null .\/cmd\/udns-server \&\& go test -count=1 .\/internal\/zzselftest/
		s/^RUN echo container /RUN mkdir \/rootfs \&\& cat \/proc\/sys\/kernel\/random\/uuid >\/rootfs\/zzselftest \&\& echo container /" Dockerfile >"$work/changed"
	if [ "$(grep -c "id=$release_cache_id,target=/tmp/gocache " "$work/changed")" -ne "$(grep -c 'target=/tmp/gocache' Dockerfile)" ] ||
		! grep -q 'go test -count=1 ./internal/zzselftest$' "$work/changed" || ! grep -q '/uuid >/rootfs/zzselftest ' "$work/changed"; then
		echo "selftest: $current_case: the Dockerfile has not the lines that this case changes" >&2
		exit 1
	fi
	cp "$work/changed" Dockerfile
	mkdir -p internal/zzselftest
	cat >internal/zzselftest/zz_test.go <<'EOF'
package zzselftest

import "testing"

func TestOfTheImage(t *testing.T) {}
EOF
}

# image_is_clean <name> [VAR=value...]: make image gives binaries with the clean text and the sums
# that it prints; those go to $work/image-sums, as SHA256SUMS has them.
image_is_clean() {
	name=$1
	shift
	if ! env RELEASE_REHEARSAL=1 "$@" make --no-print-directory image VERSION=0.0.1 IMAGE="$release_image" >"$log" 2>&1; then
		bad "release image, $name: make image failed"
		show_log
		return
	fi
	sed -n 's/^  \([0-9a-f]\{64\}  udns-server_0\.0\.1-rehearsal_linux_a[a-z0-9]*\)$/\1/p' "$log" >"$work/image-sums"
	for arch in amd64 arm64; do
		if ! image_binary 0.0.1-rehearsal "$arch" "$lab/$arch" || ! has_text selftest-text-clean "$lab/$arch" ||
			! has_text 0.0.1-rehearsal "$lab/$arch"; then
			bad "release image, $name: the binary for $arch has not the text of the source"
			return
		fi
		printf '%s  udns-server_0.0.1-rehearsal_linux_%s\n' "$( (sha256sum "$lab/$arch" 2>/dev/null || shasum -a 256 "$lab/$arch") | cut -d ' ' -f 1)" "$arch"
	done >"$lab/sums"
	if ! cmp -s "$lab/sums" "$work/image-sums"; then
		bad "release image, $name: the binaries of the image have not the sums that make image printed"
	elif [ -n "$(find .cache -maxdepth 1 -name 'release.*')" ]; then
		bad "release image, $name: make image left its folder in .cache/"
	else
		ok "release image, $name: the binaries have the text of the source and the sums that make image printed:"
		sed 's/^/    | /' "$work/image-sums"
	fi
}

case_release_image() {
	echo "selftest: release, changed entries in the build cache of Docker do not reach the image"
	lab=$work/lab
	mkdir -p "$lab"
	release_image=udns-selftest-image-$$
	quick_dockerfile
	text_in_the_binary

	# plain_build <date>: docker build, with the version and the commit that make image gives.
	plain_build() {
		docker buildx build --builder "$(docker context show)" --progress plain --load --platform linux/amd64,linux/arm64 \
			--build-arg VERSION=0.0.1-rehearsal --build-arg COMMIT="$(git rev-parse HEAD)" --build-arg DATE="$1" \
			-t "$release_image:plain" . >"$log" 2>&1
	}
	if ! release_dist 0 RELEASE_REHEARSAL=1 || ! rehearsal_artifacts; then
		bad "release image: make dist failed"
		show_log
	fi
	# Never with the date of the version before make image: Docker would keep the layer with the right
	# binaries, and give it to a make image that compiled there.
	if ! plain_build 2000-01-01T00:00:00Z; then
		bad "release image: docker build failed before anything was changed"
		show_log
	fi
	if ! in_release_cache "grep -rlaF selftest-text-clean /tmp/gocache | grep -- '-d\$' | xargs perl -pi -e s/selftest-text-clean/selftest-text-dirty/g && grep -rqaF selftest-text-dirty /tmp/gocache" \
		>"$log" 2>&1; then
		bad "release image: no entry of the build cache was changed"
		show_log
	fi
	# Another date, so that it compiles again.
	if ! plain_build 2001-01-01T00:00:00Z ||
		! image_binary plain amd64 "$lab/plain-amd64" || ! has_text selftest-text-dirty "$lab/plain-amd64" ||
		! image_binary plain arm64 "$lab/plain-arm64" || ! has_text selftest-text-dirty "$lab/plain-arm64" ||
		! image_file plain arm64 /zzselftest "$lab/plain-root"; then
		bad "release image: the changed entries do not reach the images of docker build, so they prove nothing"
		show_log
	else
		ok "release image: the changed entries reach the images of docker build, for both architectures"
		image_is_clean "changed entries in the build cache"
		if grep -q 'go build' "$log" || ! grep -q 'COPY --from=build ' "$log"; then
			bad "release image: Docker compiled, or the output of make image does not show its steps"
			show_log
		else
			ok "release image: Docker compiled nothing"
		fi
		if image_file 0.0.1-rehearsal arm64 /zzselftest "$lab/root" && ! cmp -s "$lab/root" "$lab/plain-root"; then
			ok "release image: the files of the root are not from the layer of an earlier build"
		else
			bad "release image: the files of the root are from the layer of an earlier build"
		fi
		if cmp -s dist/rehearsal/SHA256SUMS "$work/image-sums" && ! grep -q 'there is no dist/rehearsal/SHA256SUMS' "$log"; then
			ok "release image: the sums are the ones of SHA256SUMS of make dist"
		else
			bad "release image: the binaries are not the ones of make dist"
			sed 's/^/    | /' dist/rehearsal/SHA256SUMS
		fi
		cp "$work/image-sums" "$work/image-sums-clean"
		# The other form of the file, for the second run.
		sed 's/  / */' dist/rehearsal/SHA256SUMS >"$lab/sums-binary"
		cp "$lab/sums-binary" dist/rehearsal/SHA256SUMS
		# shellcheck disable=SC2086 # One word for each variable.
		image_is_clean "second run, with $changing_variables" $changing_variables
		if [ -s "$work/image-sums" ] && cmp -s "$work/image-sums" "$work/image-sums-clean"; then
			ok "release image: the two runs gave the same binaries"
		else
			bad "release image: the two runs gave different binaries"
		fi
		# With the cache empty, docker build makes the same files.
		if ! in_release_cache 'rm -rf /tmp/gocache/*' >"$log" 2>&1 ||
			! plain_build "$(TZ=UTC0 git log -1 --date=format-local:%Y-%m-%dT%H:%M:%SZ --format=%cd)"; then
			bad "release image: docker build failed with its cache empty"
			show_log
		fi
		for arch in amd64 arm64; do
			if image_binary plain "$arch" "$lab/plain-$arch" && cmp -s "$lab/plain-$arch" "$lab/$arch"; then
				ok "release image: the binary for $arch is the one that docker build makes with its cache empty"
			else
				bad "release image: the binary for $arch is not the one of docker build; scripts/release.sh and the stage build of the Dockerfile do not compile in the same way"
			fi
		done
	fi
	docker image rm "$release_image:0.0.1-rehearsal" >/dev/null 2>&1 || true
	# refused_sums <name> <when> <message> [VAR=value...]: make image stops with the message, before the
	# image and, when <when> is early, before the tests, which take minutes; with late, after them.
	refused_sums() {
		name=$1
		when=$2
		message=$3
		shift 3
		if env "$@" make --no-print-directory image VERSION=0.0.1 IMAGE="$release_image" >"$log" 2>&1 ||
			! grep -qF "$message" "$log" || docker image inspect "$release_image:0.0.1" >/dev/null 2>&1 ||
			docker image inspect "$release_image:0.0.1-rehearsal" >/dev/null 2>&1; then
			bad "release image: make image did not refuse, before the image, $name"
			show_log
			# Not seen by the next one.
			docker image rm "$release_image:0.0.1" "$release_image:0.0.1-rehearsal" >/dev/null 2>&1 || true
		elif [ "$when" = early ] && grep -q '^image-test: ' "$log" || { [ "$when" = late ] && ! grep -q '^image-test: ' "$log"; }; then
			bad "release image: make image refuses $name, but not where it should, which is $when"
			show_log
		else
			ok "release image: make image refuses $name, and makes no image"
		fi
	}
	# As the one of another commit, for one architecture only, in each form of the file.
	cp dist/rehearsal/SHA256SUMS "$lab/sums-right"
	for form in '  ' ' *'; do
		sed "s/ [ *]/$form/; /_arm64\$/s/^......../00000000/" "$lab/sums-right" >dist/rehearsal/SHA256SUMS
		refused_sums "a SHA256SUMS that has another binary (\"<sum>$form<name>\")" late \
			'SHA256SUMS has another sum for udns-server_0.0.1-rehearsal_linux_arm64' RELEASE_REHEARSAL=1
	done
	sed '/_arm64$/d' "$lab/sums-right" >dist/rehearsal/SHA256SUMS
	refused_sums "a SHA256SUMS without one of the binaries" early \
		'SHA256SUMS has not exactly one line with the sum of udns-server_0.0.1-rehearsal_linux_arm64' RELEASE_REHEARSAL=1
	# Twice, with the right sum, and the first line of the file.
	for arch in arm64 amd64; do
		{
			cat "$lab/sums-right"
			grep "_$arch\$" "$lab/sums-right"
		} >dist/rehearsal/SHA256SUMS
		refused_sums "a SHA256SUMS with two lines for $arch" early \
			"SHA256SUMS has not exactly one line with the sum of udns-server_0.0.1-rehearsal_linux_$arch" RELEASE_REHEARSAL=1
	done
	# A version, and not a rehearsal, whose commit is in main. dist/ has only the file of the rehearsal.
	main_before=$(git rev-parse --verify --quiet refs/remotes/origin/main || true)
	git update-ref refs/remotes/origin/main HEAD
	refused_sums "a version without the SHA256SUMS of make dist" early 'there is no dist/SHA256SUMS' RELEASE_REHEARSAL=
	# The binaries of the rehearsal have other sums, since they carry another version.
	sed 's/-rehearsal//' "$lab/sums-right" >dist/SHA256SUMS
	refused_sums "a version whose SHA256SUMS has other binaries" late \
		'dist/SHA256SUMS has another sum for udns-server_0.0.1_linux_' RELEASE_REHEARSAL=
	if [ -n "$main_before" ]; then
		git update-ref refs/remotes/origin/main "$main_before"
	else
		git update-ref -d refs/remotes/origin/main
	fi
	release_image_cleanup
	rm -rf "$lab" dist
	reset_copy
}

# --- A make image that fails leaves no image (task 107) --------------------------------------------
case_release_image_failure() {
	echo "selftest: release, a make image that fails leaves no image"
	lab=$work/lab
	mkdir -p "$lab/bin"
	release_image=udns-selftest-image-$$
	quick_dockerfile
	text_in_the_binary
	if ! native_image || [ "$(images_of_the_case | wc -l)" -ne 1 ]; then
		bad "release image, failure: make image failed, or made more than one image"
		show_log
		release_image_cleanup
		rm -rf "$lab"
		reset_copy
		return
	fi
	before=$(docker image inspect --format '{{.Id}}' "$release_image:0.0.1-rehearsal")

	# A docker that gives another binary than the one of the image, and writes down the volumes, with no
	# name, that came with the containers.
	cat >"$lab/bin/docker" <<EOF
#!/bin/sh
real="$(command -v docker)"
case \$1 in
create)
	id=\$("\$real" "\$@") || exit
	echo "\$id"
	"\$real" inspect --format '{{range .Mounts}}{{println .Name}}{{end}}' "\$id" >>"$lab/volumes"
	;;
cp)
	"\$real" "\$@" || exit
	for last; do :; done
	chmod u+w "\$last"
	echo x >>"\$last"
	;;
*) exec "\$real" "\$@" ;;
esac
EOF
	chmod +x "$lab/bin/docker"
	if native_image PATH="$lab/bin:$PATH" || ! grep -q 'another binary than the one compiled here' "$log"; then
		bad "release image, failure: make image did not notice another binary in the image"
		show_log
	elif [ "$(docker image inspect --format '{{.Id}}' "$release_image:0.0.1-rehearsal")" != "$before" ] ||
		[ "$(images_of_the_case | wc -l)" -ne 1 ]; then
		bad "release image, failure: with another binary in the image, make image left it, or changed the one of before"
		docker image ls -a --no-trunc --filter "label=org.opencontainers.image.revision=$release_commit" | sed 's/^/    | /'
	else
		ok "release image, failure: with another binary in the image, make image leaves none, and the one of before stays:"
		grep 'another binary than' "$log" | sed 's/^/    | /'
	fi

	kept=$(grep . "$lab/volumes" | while read -r v; do docker volume ls -q --filter "name=$v"; done)
	if ! grep -q . "$lab/volumes" || [ -n "$kept" ]; then
		bad "release image, failure: make image left the volume of its container, or the case did not see it: $kept"
	else
		ok "release image, failure: make image leaves no volume"
	fi

	# A test that passes once, with a file in the Go build cache of the case, and whose result Docker
	# keeps. When the stage runs again, as in make image, Docker gives it an empty cache, and it fails.
	docker image rm "$release_image:0.0.1-rehearsal" >/dev/null 2>&1 || true
	cat >internal/zzselftest/zz_test.go <<'EOF'
package zzselftest

import (
	"os"
	"testing"
)

func TestOfTheImage(t *testing.T) {
	if _, err := os.Stat("/tmp/gocache/zzselftest-passes"); err != nil {
		t.Fatal("selftest: deliberate failure in the image")
	}
}
EOF
	text_in_the_binary
	if ! in_release_cache ': >/tmp/gocache/zzselftest-passes' >"$log" 2>&1 || ! run_target image-test ||
		! run_target image-test || ! grep -q 'the test stage passed, from the build cache' "$log"; then
		bad "release image, failure: Docker does not keep the result of the test that passed, so it proves nothing"
		show_log
	fi
	if native_image || ! grep -q 'deliberate failure in the image' "$log" || ! grep -q 'the tests of the image failed' "$log"; then
		bad "release image, failure: make image passed with a test that fails, or failed in another way"
		show_log
	elif [ -n "$(images_of_the_case)" ]; then
		bad "release image, failure: make image made an image with a test that fails"
	else
		ok "release image, failure: with a test that fails, and that passed before with the same files, there is no image"
	fi

	# A stage that passes without running a test.
	sed 's/ && go test -count=1 .*/ \&\& true/' Dockerfile >"$work/changed"
	cp "$work/changed" Dockerfile
	text_in_the_binary
	if grep -q 'go test' Dockerfile; then
		bad "release image, failure: the stage test still runs tests, so it proves nothing"
	elif native_image || ! grep -q 'passed without the result of any test' "$log" || [ -n "$(images_of_the_case)" ]; then
		bad "release image, failure: make image did not refuse a stage test that shows no result"
		show_log
	else
		ok "release image, failure: with a stage test that shows no result, there is no image"
	fi
	release_image_cleanup
	rm -rf "$lab"
	reset_copy
}

# --- A version in a folder with spaces in its name (task 107) ---------------------------------------
case_release_spaces() {
	echo "selftest: release, a folder with spaces and a quote in its name"
	odd="$work/it's another folder"
	release_image=udns-selftest-image-$$
	quick_dockerfile
	text_in_the_binary
	git clone -q --shared "$copy" "$odd"
	if RELEASE_REHEARSAL=1 make --no-print-directory -C "$odd" dist VERSION=0.0.1 >"$log" 2>&1 &&
		(cd "$odd" && rehearsal_artifacts); then
		ok "release, folder with spaces: make dist passes"
	else
		bad "release, folder with spaces: make dist fails"
		show_log
	fi
	if (cd "$odd" && native_image) && docker image inspect "$release_image:0.0.1-rehearsal" >/dev/null 2>&1 &&
		grep -qF "$(grep "_$(docker version --format '{{.Server.Arch}}')\$" "$odd/dist/rehearsal/SHA256SUMS")" "$log"; then
		ok "release, folder with spaces: make image passes, with the sum of make dist"
	else
		bad "release, folder with spaces: make image fails"
		show_log
	fi
	release_image_cleanup
	rm -rf "${work:?}/it's another folder"
	reset_copy
}

# --- The defaults of the image, with the binary of a host installation (task 104) ---------------
# config_of <docker run arguments...>: the four defaults that differ, on one line; false when the
# command fails. Its output is in $log.
config_of() {
	docker run --rm --pull=never --name "$release_image" "$@" >"$log" 2>&1 || return 1
	awk '$1 ~ /^(data_dir|dns.listen|http.listen|https.listen)$/ { printf "%s ", $2 }' "$log"
}

# broken_marker <name> <path>: every command of the image fails with that marker.
broken_marker() {
	for command in "config check" healthcheck serve version; do
		rc=0
		# shellcheck disable=SC2086 # The subcommand is another word.
		docker run --rm --pull=never --name "$release_image" -v "$2:/.udns-server-image:ro" \
			"$release_image:0.0.1-rehearsal" $command >"$log" 2>&1 || rc=$?
		if [ "$rc" -ne 1 ] || ! grep -q 'cannot tell whether this is the Docker image: /.udns-server-image ' "$log"; then
			bad "release defaults, $1: $command does not stop with a clear message (exit code $rc)"
			show_log
			return
		fi
	done
	ok "release defaults, $1: every command stops:"
	sed 's/^/    | /' "$log" | cut -c1-200
}

case_release_defaults() {
	echo "selftest: release, the same binary in the image and on a host"
	lab=$(cd "$work" && pwd -P)/lab
	mkdir -p "$lab"
	printf 'host\n' >"$lab/text"
	chmod 0444 "$lab/text"
	release_image=udns-selftest-image-$$
	rm -rf dist
	native=$(docker version --format '{{.Server.Arch}}')
	if ! release_dist 0 RELEASE_REHEARSAL=1 ||
		! RELEASE_REHEARSAL=1 make --no-print-directory image VERSION=0.0.1 IMAGE="$release_image" \
			IMAGE_PLATFORMS="linux/$native" >"$log" 2>&1; then
		bad "release defaults: make dist or make image failed"
		show_log
		release_image_cleanup
		rm -rf "$lab" dist
		reset_copy
		return
	fi
	image=$release_image:0.0.1-rehearsal
	binary=$(pwd -P)/dist/rehearsal/udns-server_0.0.1-rehearsal_linux_$native
	in_image="/data :2053 :2080 :2443 "
	on_host="/var/lib/udns/server :53 :80 :443 "
	go_image=$(sed -n 's/^GO_LINUX_IMAGE *:= *//p' Makefile)
	if [ "$(config_of "$image" config check)" = "$in_image" ] &&
		[ "$(config_of --entrypoint /usr/local/bin/udns-server "$image" config check)" = "$in_image" ] &&
		[ "$(config_of -v "$binary:/elsewhere:ro" --entrypoint /elsewhere "$image" config check)" = "$in_image" ]; then
		ok "release defaults: in the image, $in_image, whatever the entry point"
	else
		bad "release defaults: the image has not its defaults"
		show_log
	fi
	if [ "$(config_of --user 10001:10001 -v "$binary:/usr/local/bin/udns-server:ro" "$go_image" udns-server config check)" = "$on_host" ]; then
		ok "release defaults: the same binary, outside the image, $on_host"
	else
		bad "release defaults: the binary of make dist has not the defaults of a host"
		show_log
	fi
	docker create --pull never --name "$release_image" "$image" >/dev/null
	docker cp "$release_image:/.udns-server-image" - >"$lab/marker.tar" || true
	docker rm -f -v "$release_image" >/dev/null 2>&1 || true
	if tar --numeric-owner -tvf "$lab/marker.tar" | grep -Eq '^-r--r--r--[^0-9]+([0-9]+ +)?0[ /]+0 '; then
		ok "release defaults: the marker belongs to root, and nobody else writes to it"
	else
		bad "release defaults: the marker is not a file of root, with mode 0444"
		tar --numeric-owner -tvf "$lab/marker.tar" | sed 's/^/    | /'
	fi
	broken_marker "another content" "$lab/text"
	broken_marker "not a regular file" /dev/null
	release_image_cleanup
	rm -rf "$lab" dist
	reset_copy
}

# --- CDPATH (task 098) -------------------------------------------------------------------------
case_cdpath() {
	echo "selftest: CDPATH"
	mkdir -p "$work/elsewhere/scripts"
	if ! CDPATH="$work/elsewhere" make --no-print-directory tidy >"$log" 2>&1; then
		bad "CDPATH: make tidy fails"
		show_log
	elif ! CDPATH="$work/elsewhere" sh scripts/check-cache.sh true >"$log" 2>&1; then
		bad "CDPATH: scripts/check-cache.sh fails"
		show_log
	else
		ok "CDPATH, make tidy and scripts/check-cache.sh work"
	fi
	rm -rf "$work/elsewhere"
}

# --- A folder with spaces in its name (task 094) -------------------------------------------
case_folder_with_spaces() {
	echo "selftest: a folder with spaces and a quote in its name"
	odd="$work/it's another folder"
	git clone -q --shared "$copy" "$odd"
	mkdir -p "$odd/.cache"
	ln -s "$shared_cache" "$odd/.cache/check-cache"
	for step in tidy orphans ignored; do
		if make --no-print-directory -C "$odd" "$step" >"$log" 2>&1; then
			ok "folder with spaces, make $step passes"
		else
			bad "folder with spaces, make $step fails on the unchanged copy"
			show_log
		fi
	done
	sed '/go.yaml.in\/yaml\/v4/d' go.mod >"$odd/go.mod"
	no_success "folder with spaces, go.mod that is not tidy" '^diff current/go.mod' make --no-print-directory -C "$odd" tidy
	rm -rf "$odd"
}

# --- Secret ---------------------------------------------------------------------------
case_secret() {
	ignored_by_git "secret" deploy/selftest-secret.conf && return
	mkdir -p deploy
	printf 'GITHUB_TOKEN=%s\n' "$(github_token)" >deploy/selftest-secret.conf
	expect_fail "secret" secrets
}

# --- Secret in the history only: committed, then deleted -------------------------------
case_secret_history() {
	ignored_by_git "secret in the history" deploy/selftest-secret.conf && return
	mkdir -p deploy
	printf 'GITHUB_TOKEN=%s\n' "$(github_token)" >deploy/selftest-secret.conf
	git add deploy/selftest-secret.conf
	git commit -q -m "selftest: add a secret"
	git rm -q deploy/selftest-secret.conf
	git commit -q -m "selftest: delete the secret"
	expect_fail "secret in the history" secrets
}

# expect_leak <case> <rule> <file> <content>: scripts/check-secrets.sh (the step
# [secrets] of make check) must report <file> with the rule <rule>.
expect_leak() {
	name=$1
	rule=$2
	file=$3
	ignored_by_git "$name" "$file" && return
	mkdir -p "$(dirname "$file")"
	printf '%s\n' "$4" >"$file"
	if sh scripts/check-secrets.sh "$gitleaks" >"$log" 2>&1; then
		bad "$name: gitleaks did not report $file"
	elif grep -q "RuleID:[[:space:]]*$rule" "$log"; then
		ok "$name: reported by the rule $rule"
	else
		bad "$name: gitleaks failed, but not with the rule $rule"
		show_log
	fi
	reset_copy
}

# --- The allowlist of scripts/gitleaks.toml is narrow (item 1) ---------------------------
# Each token contains, or is, one of the test vectors of the allowlist and must still be
# reported. The values are built at run time, so the repository holds no secret.
case_allowlist() {
	count=0123456789abcdef
	back=fedcba9876543210
	b64=AAECAwQFBgcICQoL
	expect_leak "allowlist, GitHub token starting with $count" github-pat deploy/token.conf \
		"GITHUB_TOKEN=ghp_$count$(rand 20)"
	pem="OPENSSH PRIVATE KEY"
	expect_leak "allowlist, OpenSSH private key with $count in a line" private-key deploy/id_selftest \
		"$(printf -- '-----BEGIN %s-----\nb3BlbnNzaC1rZXktdjEAAAAA%s%s\n%s\n-----END %s-----' \
			"$pem" "$count" "$(rand 40)" "$(rand 70)" "$pem")"
	expect_leak "allowlist, hex key ending with $back" generic-api-key deploy/hex.conf \
		"secret_key = \"$(randhex 32)$back\""
	expect_leak "allowlist, base64 key starting with $b64" generic-api-key deploy/b64.yaml \
		"api_secret = \"$b64$(rand 24)\""
	expect_leak "allowlist, password ending with $back" generic-api-key deploy/password.yaml \
		"password = \"Prod-$(rand 12)-$back\""
	expect_leak "allowlist, test file, value longer than the allowed one" generic-api-key internal/zzselftest/key_test.go \
		"$(printf 'package zzselftest\n\nconst apiKey = "%s%s-%s"' "$back" "$back" "$(rand 16)")"
	expect_leak "allowlist, allowed value outside a test file" generic-api-key internal/zzselftest/key.go \
		"$(printf 'package zzselftest\n\nconst apiKey = "%s%s-previous"' "$back" "$back")"
}

# --- A gitleaks:allow comment silences nothing (task 031, item 2) -------------------------
case_allow_comment() {
	expect_leak "allow comment, GitHub token in a file" github-pat deploy/token.conf \
		"GITHUB_TOKEN=$(github_token) # $allow_comment"
	expect_leak "allow comment, generic key in a Go test" generic-api-key internal/zzselftest/key_test.go \
		"$(printf 'package zzselftest\n\nconst apiKey = "%s%s" // %s' "$(randhex 16)" "$(rand 16)" "$allow_comment")"
	# In the history only: committed with the comment, then deleted.
	ignored_by_git "allow comment, token in the history" deploy/selftest-secret.conf && return
	mkdir -p deploy
	printf 'GITHUB_TOKEN=%s # %s\n' "$(github_token)" "$allow_comment" >deploy/selftest-secret.conf
	git add deploy/selftest-secret.conf
	git commit -q -m "selftest: add a secret marked to be allowed"
	git rm -q deploy/selftest-secret.conf
	git commit -q -m "selftest: delete the secret"
	if sh scripts/check-secrets.sh "$gitleaks" >"$log" 2>&1; then
		bad "allow comment, token in the history: gitleaks did not report it"
	elif sed -n '/scanning the Git history/,$p' "$log" | grep -q "RuleID:[[:space:]]*github-pat"; then
		ok "allow comment, token in the history: reported by the rule github-pat in the scan of the history"
	else
		bad "allow comment, token in the history: not reported by the scan of the history"
		show_log
	fi
	reset_copy
}

# --- A failing git listing fails the scans (task 039, item 7) -----------------------------
# With a corrupt index, git ls-files fails. A scan that read the files through a pipe would
# see no file and pass.
case_listing_failure() {
	printf 'not an index\n' >"$work/bad-index"
	for script in check-secrets.sh check-ignored.sh; do
		if [ "$script" = check-secrets.sh ]; then set -- "$gitleaks"; else set --; fi
		if GIT_INDEX_FILE="$work/bad-index" sh "scripts/$script" "$@" >"$log" 2>&1; then
			bad "listing failure: scripts/$script passed with a corrupt index"
		elif grep -q 'git ls-files failed' "$log"; then
			ok "listing failure: scripts/$script fails when git ls-files fails"
		else
			bad "listing failure: scripts/$script failed, but not because of git ls-files"
			show_log
		fi
	done
	rm -f "$work/bad-index"
	reset_copy
}

# --- Browser test (item 7) ---------------------------------------------------------------
# An inline script, which the content security policy blocks, fails the browser test only.
# Written as Prettier formats it, so that make check passes and only the browser sees it.
case_browser() {
	awk '/^  <\/head>/ { print "    <script>"; print "      document.title = \"selftest\";"; print "    </script>" } { print }' \
		web/index.html >web/index.html.new && mv web/index.html.new web/index.html
	expect_fail_in check-full "browser test" web-browser "CSP violation"
}

# --- pre-push hook (item 3) ---------------------------------------------------------------
# Every hook case starts with the remote main at the baseline commit, as origin/main.
hook_ready=""
hook_setup() {
	if [ -z "$hook_ready" ]; then
		git init -q --bare "$work/remote.git"
		git remote add origin "$work/remote.git"
		make --no-print-directory hooks >/dev/null
		hook_ready=1
	fi
	git --git-dir="$work/remote.git" fetch -q "$copy" "+$base:refs/heads/main"
	git fetch -q origin
}

# Variables (VAR=value words) and options of git set for the next pushes, read by push.
push_env=""
git_options=""

# push <push arguments...>: git push, with its output in $log.
push() {
	# shellcheck disable=SC2086 # push_env and git_options hold zero or more words.
	env $push_env git $git_options push "$@" >"$log" 2>&1
}

remote_main() {
	git --git-dir="$work/remote.git" rev-parse --verify --quiet refs/heads/main || echo none
}

# expect_blocked <case> <text> <push arguments...>: the push must fail, with <text> in the
# output, and leave the remote main unchanged.
expect_blocked() {
	name=$1
	text=$2
	shift 2
	before=$(remote_main)
	if push "$@"; then
		bad "hook, $name: the push went through"
	elif [ "$(remote_main)" != "$before" ]; then
		bad "hook, $name: the push failed, but the remote main changed"
	elif ! grep -q "push blocked" "$log" || ! grep -q -- "$text" "$log"; then
		bad "hook, $name: the push failed, but not as expected"
		show_log
	else
		ok "hook, $name: push blocked, remote unchanged:"
		grep -E "^FAIL \[|^pre-push:|is refused" "$log" | cut -c1-200 | sed 's/^/    | /'
	fi
}

# expect_through <case> <commits> <push arguments...>: the push must go through, after make
# check on exactly <commits> (hashes separated by spaces), in this order.
expect_through() {
	name=$1
	want=$2
	shift 2
	if ! push "$@"; then
		bad "hook, $name: the push did not go through"
		show_log
		return
	fi
	got=$(sed -n 's/^pre-push: running make check on \([0-9a-f]*\) .*/\1/p' "$log" | tr '\n' ' ')
	if [ "${got% }" != "$want" ]; then
		bad "hook, $name: the push went through after checking \"${got% }\", expected \"$want\""
		show_log
	else
		ok "hook, $name: pushed, after make check on $(printf '%s\n' "$want" | wc -w | tr -d ' ') commit(s), in order"
	fi
}

# bad_branch creates the branch bad: a failing test and a secret, on top of the baseline.
bad_branch() {
	git branch -q -D bad 2>/dev/null || true
	git checkout -q -b bad "$base"
	zz_failing_test
	mkdir -p deploy
	printf 'GITHUB_TOKEN=%s\n' "$(github_token)" >deploy/selftest-secret.conf
	git add -A
	git commit -q -m "selftest: failing test and secret"
	git checkout -q main
}

case_hook_pass() {
	hook_setup
	echo "selftest: hook, a push with a passing check must go through (MAKEFLAGS=-i in the shell)"
	git commit -q --allow-empty -m "selftest: passing commit"
	head=$(git rev-parse HEAD)
	if MAKEFLAGS=-i git push -q origin HEAD:main >"$log" 2>&1 && [ "$(remote_main)" = "$head" ] &&
		grep -q "clean copy of the commit" "$log" && grep -qx 'check: all steps passed' "$log"; then
		ok "hook lets a passing push through, after make check on a clean copy"
	else
		bad "hook blocked a push whose check passes"
		show_log
	fi
	reset_copy
}

case_hook_failing_head() {
	hook_setup
	echo "selftest: hook, a failing HEAD must be blocked"
	zz_failing_test
	git add -A
	git commit -q -m "selftest: failing test"
	expect_blocked "failing HEAD" "FAIL \[test\]" origin HEAD:main
	reset_copy
}

case_hook_untracked() {
	hook_setup
	echo "selftest: hook, a commit that depends on an untracked file must be blocked"
	# The working tree passes (helper is defined in b.go), but the commit alone does not compile.
	mkdir -p internal/zzselftest
	cat >internal/zzselftest/a.go <<'EOF'
// Package zzselftest holds defects injected by test/check/selftest.sh.
package zzselftest

// A calls a helper that is not committed.
func A() int { return helper() }
EOF
	cat >internal/zzselftest/a_test.go <<'EOF'
package zzselftest

import "testing"

func TestA(t *testing.T) {
	if A() != 1 {
		t.Fatal("A() != 1")
	}
}
EOF
	cat >internal/zzselftest/b.go <<'EOF'
package zzselftest

func helper() int { return 1 }
EOF
	git add internal/zzselftest/a.go internal/zzselftest/a_test.go
	git commit -q -m "selftest: commit without b.go"
	expect_blocked "commit that depends on an untracked file" "FAIL \[compile\]" origin HEAD:main
	reset_copy
}

case_hook_not_head() {
	hook_setup
	echo "selftest: hook, pushing a broken commit that is not HEAD must be blocked"
	bad_branch
	expect_blocked "broken commit that is not HEAD (bad:main)" "FAIL \[" origin bad:main
	reset_copy
}

case_hook_tag_unchecked() {
	hook_setup
	echo "selftest: hook, a tag on a commit that is not in main must be checked"
	bad_branch
	git tag -d selftest-bad >/dev/null 2>&1 || true
	git tag selftest-bad bad
	expect_blocked "tag on an unchecked commit" "FAIL \[" origin selftest-bad
	if git --git-dir="$work/remote.git" rev-parse --verify --quiet refs/tags/selftest-bad >/dev/null; then
		bad "hook, tag on an unchecked commit: the tag reached the remote"
	fi
	git update-ref refs/remotes/origin/main bad
	expect_blocked "tag on an unchecked commit that origin/main has only here" "FAIL \[" origin selftest-bad
	git fetch -q origin
	reset_copy
}

case_hook_tag_in_main() {
	hook_setup
	echo "selftest: hook, a tag on a commit already in main goes through without a new check"
	git tag -d v0.0.0-selftest >/dev/null 2>&1 || true
	git tag v0.0.0-selftest "$base"
	if git push origin v0.0.0-selftest >"$log" 2>&1 &&
		git --git-dir="$work/remote.git" rev-parse --verify --quiet refs/tags/v0.0.0-selftest >/dev/null &&
		grep -q "already in main of origin" "$log" && ! grep -q "running make check" "$log"; then
		ok "hook, tag on a commit already in main: pushed without a new check"
	else
		bad "hook, tag on a commit already in main: unexpected result"
		show_log
	fi
	reset_copy
}

case_hook_rewrite() {
	hook_setup
	echo "selftest: hook, rewriting main must be blocked"
	orphan=$(git commit-tree "$base^{tree}" -m "selftest: rewritten history")
	expect_blocked "forced push that rewrites main" "run git fetch origin and rebase on origin/main instead" \
		--force origin "$orphan:refs/heads/main"
	expect_blocked "forced push that rewrites main, to a URL" \
		"run git fetch $work/remote.git main and rebase on FETCH_HEAD instead" \
		--force "$work/remote.git" "$orphan:refs/heads/main"
	reset_copy
}

case_hook_delete_main() {
	hook_setup
	echo "selftest: hook, deleting main must be blocked"
	expect_blocked "deleting main" "deleting refs/heads/main" origin :main
	reset_copy
}

case_hook_delete_branch() {
	hook_setup
	echo "selftest: hook, deleting another branch goes through"
	git --git-dir="$work/remote.git" update-ref refs/heads/selftest-other "$base"
	if git push origin :selftest-other >"$log" 2>&1 &&
		! git --git-dir="$work/remote.git" rev-parse --verify --quiet refs/heads/selftest-other >/dev/null; then
		ok "hook, deleting another branch: allowed"
	else
		bad "hook, deleting another branch: unexpected result"
		show_log
	fi
	reset_copy
}

# --- The hook and the options of make in the shell (task 031, item 1) ---------------------
# Pushed with MAKEFLAGS=-i, MAKE and MAKEFILES set: the hook clears them, so make check runs
# as usual and stops at [fmt]. Kept, MAKEFLAGS=-i would be refused by the Makefile and
# MAKEFILES would name a missing file; either way the output would lack FAIL [fmt].
case_hook_make_options() {
	hook_setup
	echo "selftest: hook, MAKEFLAGS=-i, MAKE and MAKEFILES in the shell are cleared"
	mkdir -p internal/zzselftest
	printf 'package zzselftest\n\n// F is badly formatted.\nfunc   F( ) int { return 1 }\n' >internal/zzselftest/fmt.go
	git add -A
	git commit -q -m "selftest: file not formatted"
	push_env="MAKEFLAGS=-i MAKE=/usr/bin/true MAKEFILES=selftest-missing.mk GNUMAKEFLAGS=-i"
	expect_blocked "make options in the shell" "FAIL \[fmt\]" origin HEAD:main
	push_env=""
	if grep -qE 'is refused|selftest-missing.mk' "$log"; then
		bad "hook, make options in the shell: the hook kept a variable of make"
		show_log
	fi
	reset_copy
}

# --- The hook and TOOLS_DIR in the shell (task 046, item 2) --------------------------------
# Pushed with TOOLS_DIR naming tools that always pass: the hook runs make check with only the
# variables of scripts/check-env.sh and the tools of .tools/, so the real golangci-lint
# reports the finding. Kept, TOOLS_DIR would be refused by the Makefile, without FAIL [lint].
case_hook_tools_dir() {
	hook_setup
	echo "selftest: hook, TOOLS_DIR in the shell is not used"
	fake_tools
	plant_lint_and_secret
	git add -A
	git commit -q -m "selftest: lint finding and token"
	push_env="TOOLS_DIR=$faketools"
	expect_blocked "TOOLS_DIR naming tools that always pass" "FAIL \[lint\]" origin HEAD:main
	push_env=""
	if grep -q 'TOOLS_DIR' "$log"; then
		bad "hook, TOOLS_DIR in the shell: TOOLS_DIR reached make check"
		show_log
	fi
	reset_copy
	# A commit that versions .tools/ with the tools that always pass, and the lint finding.
	# Made with a separate index: .tools of the copy is the link to the repository tools.
	index=$work/tools-index
	rm -f "$index"
	GIT_INDEX_FILE=$index git read-tree HEAD
	for tool in "$faketools"/*/*; do
		blob=$(git hash-object -w "$tool")
		GIT_INDEX_FILE=$index git update-index --add --cacheinfo "100755,$blob,.tools/${tool#"$faketools"/}"
	done
	# With its test, the lint finding is the only defect: tools that always pass would let
	# the commit through.
	plant_lint_and_secret
	printf 'package zzselftest\n\nimport "testing"\n\nfunc TestRemove(t *testing.T) { Remove(t.TempDir() + "/x") }\n' \
		>internal/zzselftest/lint_test.go
	for f in lint.go lint_test.go; do
		blob=$(git hash-object -w "internal/zzselftest/$f")
		GIT_INDEX_FILE=$index git update-index --add --cacheinfo "100644,$blob,internal/zzselftest/$f"
	done
	tree=$(GIT_INDEX_FILE=$index git write-tree)
	commit=$(git commit-tree "$tree" -p HEAD -m "selftest: tools in .tools and a lint finding")
	rm -f "$index"
	expect_blocked "commit that versions .tools" "versions .tools" origin "$commit:refs/heads/main"
	rm -rf "$faketools"
	reset_copy
}

# --- The hook needs the success line (task 031, item 1) -----------------------------------
# A commit whose make check ends with exit code 0 but without "check: all steps passed".
case_hook_success_line() {
	hook_setup
	echo "selftest: hook, make check without its success line must be blocked"
	# The steps run while make reads the Makefile; without that run, the recipe of check
	# says something else and ends with success.
	awk '/^ifneq \(\$\(filter check check-full,\$\(MAKECMDGOALS\)\),\)$/ { sub(/check check-full/, "selftest-none") }
		/^check check-full:$/ { print; getline; print "\t@echo selftest: no step ran"; next } { print }' \
		Makefile >Makefile.new && mv Makefile.new Makefile
	if ! grep -q 'selftest: no step ran' Makefile || ! grep -q 'selftest-none' Makefile; then
		bad "hook, success line: could not change the recipe of check"
		reset_copy
		return
	fi
	git add -A
	git commit -q -m "selftest: check that runs no step"
	expect_blocked "make check without its success line" "without its line" origin HEAD:main
	reset_copy
}

# --- The hook that Git finds (task 060, item 1) ----------------------------------------------
case_hook_install() {
	hook_setup
	echo "selftest: hook, make hooks stores the absolute path of the main working tree"
	main_hooks=$(pwd -P)/.githooks
	linked=$work/linked
	plant_fmt
	git add -A
	git commit -q -m "selftest: file not formatted"
	git worktree add -q --detach "$linked" HEAD
	for from in "$copy" "$linked"; do
		git config core.hooksPath .githooks
		if ! make --no-print-directory -C "$from" hooks >"$log" 2>&1; then
			bad "hook, make hooks in $from failed"
			show_log
		elif [ "$(git config --get-all core.hooksPath)" != "$main_hooks" ]; then
			bad "hook, make hooks in $from stored \"$(git config --get-all core.hooksPath)\", not $main_hooks"
		else
			ok "hook, make hooks in ${from#"$work"/} stores the absolute path of .githooks/ of the main working tree"
		fi
	done
	git worktree remove --force "$linked"
	expect_blocked "after the removal of the worktree that ran make hooks" "FAIL \[fmt\]" origin HEAD:main
	# A main working tree without the hook: make hooks must not store a path that names nothing.
	mv .githooks/pre-push "$work/saved-hook"
	if make --no-print-directory hooks >"$log" 2>&1; then
		bad "hook, make hooks passed without .githooks/pre-push in the main working tree"
	elif grep -q 'missing or not executable' "$log"; then
		ok "hook, make hooks refuses a main working tree without .githooks/pre-push"
	else
		bad "hook, make hooks without .githooks/pre-push: unexpected output"
		show_log
	fi
	mv "$work/saved-hook" .githooks/pre-push
	# A folder with spaces and a quote in its name (task 067).
	odd="$work/it's a folder"
	git init -q "$odd"
	cp -R Makefile scripts .githooks "$odd/"
	if make --no-print-directory -C "$odd" hooks >"$log" 2>&1 &&
		[ "$(git -C "$odd" config --get-all core.hooksPath)" = "$(cd "$odd" && pwd -P)/.githooks" ]; then
		ok "hook, make hooks in a folder with spaces and a quote in its name"
	else
		bad "hook, make hooks in a folder with spaces and a quote in its name failed"
		show_log
	fi
	rm -rf "$odd"
	reset_copy
}

# With GIT_DIR or --git-dir, Git takes the current folder as the working tree and runs the hook
# from there: a relative core.hooksPath would name nothing outside the root, and the push would
# go through without a check.
case_hook_git_dir() {
	hook_setup
	echo "selftest: hook, GIT_DIR and --git-dir from a subfolder and from outside the repository"
	plant_fmt
	git add -A
	git commit -q -m "selftest: file not formatted"
	outside=$work/outside
	mkdir -p "$outside"
	# Each line: <folder>|<variables>|<options of git>
	while IFS='|' read -r folder push_env git_options; do
		# A form that goes through must not leave the next one with nothing to send.
		cd "$copy"
		hook_setup
		cd "$folder"
		label=$(printf '%s' "${push_env:+$push_env }git ${git_options:+$git_options }push" | sed "s|$work/||g")
		expect_blocked "$label, from ${folder#"$work"/}" "FAIL \[fmt\]" origin HEAD:main
	done <<EOF
$copy/internal||
$copy/internal|GIT_DIR=$copy/.git|
$copy/internal|GIT_DIR=../.git|
$copy/internal||--git-dir=$copy/.git
$outside|GIT_DIR=$copy/.git|
$outside||--git-dir=$copy/.git
$outside|GIT_DIR=$copy/.git GIT_WORK_TREE=$outside|
$copy||--git-dir=.git
EOF
	push_env=""
	git_options=""
	cd "$copy"
	reset_copy
	# Passing commits, from each place. Their Makefile only prints the success line, so each
	# push takes a second; hook-pass proves a whole make check.
	stub_base
	linked=$work/linked
	git worktree add -q --detach "$linked" HEAD
	ln -s "$tools_dir" "$linked/.tools"
	for folder in "$copy" "$copy/internal" "$linked" "$outside"; do
		cd "$folder"
		[ "$folder" != "$outside" ] || push_env=GIT_DIR=$copy/.git
		commit=$(git --git-dir="$copy/.git" commit-tree "$stub^{tree}" -p "$(remote_main)" -m "selftest: passing commit")
		expect_through "passing commit, ${push_env:+with GIT_DIR, }from ${folder#"$work"/}" "$commit" origin "$commit:refs/heads/main"
		# The copy is made in the working tree of the push, which has the tools.
		top=$(cd "$folder" && pwd -P)
		case $folder in
		"$linked") ;;
		*) top=$(cd "$copy" && pwd -P) ;;
		esac
		if ! grep -qF "in a clean copy of the commit ($top/.cache/" "$log"; then
			bad "hook, push from ${folder#"$work"/}: the copy is not in $top/.cache/"
			show_log
		fi
	done
	push_env=""
	cd "$copy"
	git worktree remove --force "$linked"
	rmdir "$outside"
	reset_copy
}

# stub_base makes the commit stub, on top of the baseline, and sends it to the remote main: its
# Makefile has a check that only looks for a file named broken. The hook runs the Makefile of
# each commit, so the pushes of the cases below take a second per commit. It also runs the
# program meanwhile of the scratch folder, when there is one: another command, during the check.
stub_base() {
	cat >Makefile <<EOF
check:
	@test ! -x '$work/meanwhile' || '$work/meanwhile'
	@test ! -e broken || { echo 'FAIL [stub] the file broken exists'; exit 1; }
	@echo 'check: all steps passed'
EOF
	git add Makefile
	git commit -q -m "selftest: check that only looks for a file"
	stub=$(git rev-parse HEAD)
	git --git-dir="$work/remote.git" fetch -q "$copy" "+$stub:refs/heads/main"
	git fetch -q origin
}

# stub_commit <parents> <message> [broken]: prints a new commit on the parents (hashes separated
# by spaces), with the tree of stub, plus the file broken when asked.
stub_commit() {
	tree="$stub^{tree}"
	if [ -n "${3:-}" ]; then
		tree=$({
			git ls-tree "$stub"
			printf '100644 blob %s\tbroken\n' "$(git hash-object -w --stdin </dev/null)"
		} | git mktree)
	fi
	parents=""
	for p in $1; do
		parents="$parents -p $p"
	done
	# shellcheck disable=SC2086 # parents holds several words.
	git commit-tree "$tree" $parents -m "$2"
}

# --- Every commit that the remote lacks (task 060, item 2) -----------------------------------
case_hook_every_commit() {
	hook_setup
	echo "selftest: hook, every commit that the remote does not have is checked"
	# With the real make check: the tip passes, and the commit before it does not.
	plant_fmt
	git add -A
	git commit -q -m "selftest: file not formatted"
	broken=$(git rev-parse HEAD)
	git rm -q internal/zzselftest/fmt.go
	git commit -q -m "selftest: repair the format"
	expect_blocked "gofmt defect followed by its repair" \
		"make check failed on $broken (selftest: file not formatted), commit 1 of 2" origin HEAD:main
	reset_copy

	# The graph of the commits, with stub commits. Each block starts with the remote main at stub.
	stub_base
	a=$(stub_commit "$stub" "a")
	b=$(stub_commit "$a" "b")
	c=$(stub_commit "$b" "c")
	broken=$(stub_commit "$a" "broken" broken)
	fixed=$(stub_commit "$broken" "fixed")
	expect_blocked "new branch, broken commit in the middle" "failed on $broken" origin "$fixed:refs/heads/x"
	if grep -q "running make check on $fixed" "$log" || ! grep -q "running make check on $a" "$log"; then
		bad "hook, new branch: the checks did not go from the oldest commit to the first that fails"
		show_log
	fi
	merge=$(stub_commit "$b $fixed" "merge")
	expect_blocked "merge that brings a broken commit" "failed on $broken" origin "$merge:refs/heads/main"
	git tag -f selftest-chain "$fixed" >/dev/null
	expect_blocked "tag over a broken commit" "failed on $broken" origin selftest-chain
	git tag -d selftest-chain >/dev/null
	# With the replacement, the parent of fixed would be a, and broken would not be listed.
	git replace "$fixed" "$(stub_commit "$a" "replacement")"
	expect_blocked "broken commit hidden by git replace" "failed on $broken" origin "$fixed:refs/heads/main"
	git replace -d "$fixed" >/dev/null
	printf '%s %s\n' "$fixed" "$a" >.git/info/grafts
	expect_blocked "broken commit hidden by .git/info/grafts" "failed on $broken" origin "$fixed:refs/heads/main"
	rm -f .git/info/grafts
	expect_through "two refs and a deleted one, each commit once" "$a $b $c" \
		origin "$b:refs/heads/x" "$c:refs/heads/main" :refs/heads/selftest-none
	d=$(stub_commit "$c" "d")
	expect_through "branch updated, only what it lacks" "$d" origin "$d:refs/heads/x"
	git --git-dir="$work/remote.git" update-ref -d refs/heads/x

	# origin/main of this repository, changed by hand or of another remote, proves nothing
	# (task 067): it has the broken commit and its repair, and the remote does not.
	stub_base_again
	git update-ref refs/remotes/origin/main "$fixed"
	expect_blocked "main, with origin/main changed here" "failed on $broken" origin "$fixed:refs/heads/main"
	expect_blocked "branch, with origin/main changed here" "failed on $broken" origin "$fixed:refs/heads/x"
	expect_blocked "branch on a commit that origin/main has only here" "failed on $broken" origin "$broken:refs/heads/x"
	expect_blocked "tag, with origin/main changed here" "failed on $broken" origin "$fixed:refs/tags/selftest-t"
	git fetch -q origin
	# The commit that a branch points to is checked, whatever the remote has.
	expect_through "new branch on the main of the remote" "$stub" origin "$stub:refs/heads/x"
	git --git-dir="$work/remote.git" fetch -q "$copy" "+$fixed:refs/heads/x"
	expect_blocked "branch moved back to a broken commit that the remote has" "failed on $broken" \
		--force origin "$broken:refs/heads/x"
	git --git-dir="$work/remote.git" update-ref -d refs/heads/x
	# The push works, with a program that only the shell of the push names; the hook, which does
	# not take it, cannot ask for main, and does not guess.
	printf '#!/bin/sh\nfor command do :; done\nexec sh -c "$command"\n' >"$work/fake-ssh"
	chmod +x "$work/fake-ssh"
	push_env="GIT_SSH_COMMAND=$work/fake-ssh GIT_SSH_VARIANT=simple"
	expect_blocked "branch for a remote that the hook cannot ask" "cannot ask ssh://selftest.invalid" \
		"ssh://selftest.invalid$work/remote.git" "$b:refs/heads/x"
	expect_through "main for a remote that the hook does not need to ask" "$a $b" \
		"ssh://selftest.invalid$work/remote.git" "$b:refs/heads/main"
	push_env=""

	# The remote has the broken commit in another branch: main checks it all the same.
	stub_base_again
	git --git-dir="$work/remote.git" fetch -q "$copy" "+$fixed:refs/heads/x"
	git fetch -q origin
	expect_blocked "branch of the remote sent to main" "failed on $broken" origin "$fixed:refs/heads/main"
	# A forced push of a branch whose commit in the remote is not here: all since main.
	other=$work/other
	git clone -q "$work/remote.git" "$other"
	strange=$(git -C "$other" -c user.name=selftest -c user.email=selftest@example.invalid \
		commit-tree "$stub^{tree}" -p "$stub" -m "never fetched")
	git -C "$other" push -q origin "+$strange:refs/heads/x"
	expect_blocked "forced push over a commit that is not here" "failed on $broken" --force origin "$fixed:refs/heads/x"
	expect_through "forced push over a commit that is not here, passing commits" "$a $b" --force origin "$b:refs/heads/x"
	git -C "$other" push -q origin "+$strange:refs/heads/main"
	# A tag compares with the main that the remote has now, fetched or not.
	rm -f .git/FETCH_HEAD
	expect_through "tag on a commit of main, with a main that is not here" "" origin "$stub:refs/tags/selftest-t"
	if [ -e .git/FETCH_HEAD ]; then
		bad "hook, tag with a main that is not here: the hook wrote FETCH_HEAD, which belongs to the fetches of the user"
	fi
	if [ "$(git rev-parse refs/remotes/origin/main)" != "$stub" ]; then
		bad "hook, tag with a main that is not here: the hook changed origin/main of this repository"
	fi
	git --git-dir="$work/remote.git" update-ref -d refs/tags/selftest-t
	strange=$(git -C "$other" -c user.name=selftest -c user.email=selftest@example.invalid \
		commit-tree "$stub^{tree}" -p "$stub" -m "never fetched either")
	git -C "$other" push -q origin "+$strange:refs/heads/main"
	expect_blocked "forced push of main over a commit that is not here" "which is not here; run git fetch" \
		--force origin "$b:refs/heads/main"
	expect_blocked "forced push of main to a URL, over a commit that is not here" \
		"run git fetch $work/remote.git main and rebase on FETCH_HEAD" --force "$work/remote.git" "$b:refs/heads/main"
	git --git-dir="$work/remote.git" update-ref -d refs/heads/x
	git update-ref -d refs/remotes/origin/x
	stub_base_again

	# A URL instead of the name of the remote: the main of the remote with this URL counts.
	expect_blocked "push to a URL" "failed on $broken" "$work/remote.git" "$fixed:refs/heads/x"
	expect_through "push to a URL, passing commits" "$a $b" "$work/remote.git" "$b:refs/heads/x"
	git --git-dir="$work/remote.git" update-ref -d refs/heads/x

	# A shallow clone does not know the commits before the cut.
	git branch -f selftest-fixed "$fixed"
	git -c protocol.file.allow=always clone -q --depth 1 -b selftest-fixed "file://$copy" "$work/shallow"
	git -C "$work/shallow" remote add target "$work/remote.git"
	mkdir -p "$work/shallow/.githooks"
	cp "$copy/.githooks/pre-push" "$work/shallow/.githooks/pre-push"
	git -C "$work/shallow" config core.hooksPath "$work/shallow/.githooks"
	cd "$work/shallow"
	expect_blocked "shallow clone" "the history here stops at $fixed" target "$fixed:refs/heads/x"
	cd "$copy"
	git branch -q -D selftest-fixed
	rm -rf "$work/shallow" "$other"
	reset_copy
}

# stub_base_again puts the remote main back at the commit stub.
stub_base_again() {
	git --git-dir="$work/remote.git" fetch -q "$copy" "+$stub:refs/heads/main"
	git fetch -q origin
}

# --- The source of the push (task 067, items 1 and 9) ----------------------------------------
# The source is text that git push was given, spaces included. Read word by word, this one, the
# title of the broken commit, would look like a ref to delete.
case_hook_source_name() {
	hook_setup
	echo "selftest: hook, a source with spaces does not change what is checked"
	stub_base
	zero=0000000000000000000000000000000000000000
	title="x $zero refs/heads/zz y"
	broken=$(stub_commit "$stub" "$title" broken)
	expect_blocked "source that looks like a deletion" "failed on $broken" \
		origin "$broken^{/$title}:refs/heads/main"
	git commit -q --allow-empty -m "selftest: passing commit"
	expect_through "honest source with spaces" "$(git rev-parse HEAD)" \
		origin 'HEAD@{0 minutes ago}:refs/heads/main'
	a=$(stub_commit "$stub" "a")
	space=" "
	while IFS= read -r line; do
		rc=0
		printf '%s\n' "$line" | .githooks/pre-push origin "$work/remote.git" >"$log" 2>&1 || rc=$?
		if [ "$rc" -ne 0 ] && grep -q 'push blocked' "$log" && ! grep -q 'running make check' "$log"; then
			ok "hook, line out of the format: blocked: $line"
		else
			bad "hook, line out of the format: exit code $rc, not blocked before the checks: $line"
			show_log
		fi
	done <<EOF
$a refs/heads/x $zero
refs/heads/a $a refs/heads/x
refs/heads/a $a refs/heads/x $zero$space
refs/heads/a $a refs/heads/x 0
refs/heads/a HEAD refs/heads/x $zero
refs/heads/a $zero refs/heads/x $stub
 $a refs/heads/x $zero

EOF
	reset_copy
}

# http_remote serves the bare remote over HTTP on 127.0.0.1, with the CGI program of Git
# (git http-backend), and sets http_url. Only the local machine reaches it, and only while the
# case runs.
http_remote() {
	mkdir -p "$work/httpd"
	printf 'module httpd\n\ngo 1.25\n' >"$work/httpd/go.mod"
	cat >"$work/httpd/main.go" <<'EOF'
// Command httpd <folder of git-http-backend> <folder of the repositories> <file for the URL>.
package main

import (
	"log"
	"net"
	"net/http"
	"net/http/cgi"
	"os"
)

func main() {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	h := &cgi.Handler{
		Path: os.Args[1] + "/git-http-backend",
		Env:  []string{"GIT_PROJECT_ROOT=" + os.Args[2], "GIT_HTTP_EXPORT_ALL=1"},
	}
	if err := os.WriteFile(os.Args[3]+".new", []byte("http://"+l.Addr().String()+"\n"), 0o600); err != nil {
		log.Fatal(err)
	}
	if err := os.Rename(os.Args[3]+".new", os.Args[3]); err != nil {
		log.Fatal(err)
	}
	log.Fatal(http.Serve(l, h))
}
EOF
	(cd "$work/httpd" && GOWORK=off GOFLAGS='' go build -o httpd .) >"$log" 2>&1 || return 1
	git --git-dir="$work/remote.git" config http.receivepack true
	rm -f "$work/httpd/url"
	"$work/httpd/httpd" "$(git --exec-path)" "$work" "$work/httpd/url" >"$work/httpd/log" 2>&1 &
	http_pid=$!
	tries=0
	while [ ! -s "$work/httpd/url" ]; do
		tries=$((tries + 1))
		[ "$tries" -le 100 ] || return 1
		sleep 0.1
	done
	http_url=$(cat "$work/httpd/url")/remote.git
}

# move_during_check <git dir>: puts HEAD of that git dir, HEAD of the main working tree and the
# branch selftest-moved at the commit a, and makes another command move the first and the last,
# during the next check, to a commit that nobody checked.
move_during_check() {
	git --git-dir="$1" update-ref --no-deref HEAD "$a"
	git --git-dir="$copy/.git" update-ref --no-deref HEAD "$a"
	git update-ref refs/heads/selftest-moved "$a"
	printf '#!/bin/sh\ngit --git-dir="%s" update-ref --no-deref HEAD %s\ngit --git-dir="%s" update-ref refs/heads/selftest-moved %s\n' \
		"$1" "$later" "$1" "$later" >"$work/meanwhile"
	chmod +x "$work/meanwhile"
}

# moved <folder> <git dir> <label> <remote> <source>: a push from the folder, whose source
# changes during the check, must be blocked.
moved() {
	move_during_check "$2"
	cd "$1"
	expect_blocked "$3 changed during the check" "now names $later" "$4" "$5:refs/heads/main"
	if ! grep -q "running make check on $a" "$log"; then
		bad "hook, $3: blocked before the check, not for the change during it"
	fi
	cd "$copy"
}

case_hook_source_moved() {
	hook_setup
	echo "selftest: hook, a source that another command changes during the check"
	stub_base
	a=$(stub_commit "$stub" "a")
	later=$(stub_commit "$a" "later, never checked" broken)
	git checkout -q --detach "$a"
	if ! http_remote; then
		bad "hook, source changed during the check: no HTTP server for the remote"
		show_log
		git checkout -q main
		reset_copy
		return
	fi
	push_env="no_proxy=127.0.0.1 NO_PROXY=127.0.0.1"
	# Without the protection, the commit that nobody checked is the one that arrives.
	mkdir -p "$work/plain-hooks"
	printf '#!/bin/sh\nexec git --git-dir="%s" update-ref --no-deref HEAD %s\n' "$copy/.git" "$later" \
		>"$work/plain-hooks/pre-push"
	chmod +x "$work/plain-hooks/pre-push"
	git_options="-c core.hooksPath=$work/plain-hooks"
	push "$http_url" HEAD:refs/heads/main || true
	git_options=""
	if [ "$(remote_main)" = "$later" ]; then
		ok "hook, over HTTP Git resolves the source again after the hook: the cases below prove something"
	else
		bad "hook, over HTTP Git did not resolve the source again after the hook, so the cases below prove nothing"
		show_log
	fi
	stub_base_again
	linked=$work/linked
	git worktree add -q --detach "$linked" "$a"
	linked_dir=$(git -C "$linked" rev-parse --absolute-git-dir)
	outside=$work/outside
	mkdir -p "$outside"
	moved "$copy" "$copy/.git" "HEAD, over HTTP," "$http_url" HEAD
	moved "$copy" "$copy/.git" "a branch, over HTTP," "$http_url" selftest-moved
	moved "$copy" "$copy/.git" "an expression, over HTTP," "$http_url" 'HEAD@{0 minutes ago}'
	moved "$copy" "$copy/.git" "HEAD, with a local remote," origin HEAD
	moved "$linked" "$linked_dir" "HEAD of a linked worktree, over HTTP," "$http_url" HEAD
	git tag -f selftest-moved "$a" >/dev/null
	printf '#!/bin/sh\ngit --git-dir="%s" update-ref refs/tags/selftest-moved %s\n' "$copy/.git" "$later" >"$work/meanwhile"
	expect_blocked "a tag, over HTTP, changed during the check" "refs/tags/selftest-moved now names $later" \
		"$http_url" refs/tags/selftest-moved
	if ! grep -q "running make check on $a" "$log"; then
		bad "hook, a tag, over HTTP: blocked before the check, not for the change during it"
	fi
	if git --git-dir="$work/remote.git" rev-parse --verify --quiet refs/tags/selftest-moved >/dev/null; then
		bad "hook, a tag, over HTTP: the tag reached the remote"
	fi
	# With no commit to check, a source that changed blocks all the same: here a tag that named a
	# commit of main when Git started the hook, which runs by its path, with the refs on its input.
	rc=0
	printf 'refs/tags/selftest-moved %s refs/tags/selftest-moved 0000000000000000000000000000000000000000\n' "$stub" |
		.githooks/pre-push origin "$work/remote.git" >"$log" 2>&1 || rc=$?
	if [ "$rc" -ne 0 ] && grep -q "push blocked: refs/tags/selftest-moved now names $later" "$log" &&
		! grep -q 'running make check' "$log"; then
		ok "hook, source changed with no commit to check: push blocked"
	else
		bad "hook, source changed with no commit to check: exit code $rc, not blocked for the change"
		show_log
	fi
	git tag -d selftest-moved >/dev/null
	push_env="$push_env GIT_DIR=$linked_dir"
	moved "$outside" "$linked_dir" "HEAD of a linked worktree, with GIT_DIR from outside," "$http_url" HEAD
	push_env="no_proxy=127.0.0.1 NO_PROXY=127.0.0.1"
	# By hash there is nothing to resolve again.
	move_during_check "$copy/.git"
	expect_through "push by hash over HTTP, while HEAD changes" "$a" "$http_url" "$a:refs/heads/main"
	if [ "$(git rev-parse HEAD)" != "$later" ]; then
		bad "hook, push by hash: HEAD did not change during the check, so it proves nothing"
	fi
	if [ "$(remote_main)" != "$a" ]; then
		bad "hook, push by hash over HTTP: the remote main is $(remote_main), not $a"
	fi
	push_env=""
	kill "$http_pid" 2>/dev/null || true
	wait "$http_pid" 2>/dev/null || true
	http_pid=
	rm -f "$work/meanwhile"
	rm -rf "$work/httpd" "$work/plain-hooks"
	rmdir "$outside"
	git worktree remove --force "$linked"
	git checkout -q -f main
	git branch -q -D selftest-moved
	reset_copy
}

# --- What the hook shows (task 067, item 2) --------------------------------------------------
# clean_output <label> <text>: the output of the last push has the text, and no control
# character nor one that changes the direction of the text (file: $log).
clean_output() {
	if LC_ALL=C grep -q -e "$(printf '[\001-\010\013-\037\177]')" -e "$(printf '\302[\200-\237]')" \
		-e "$(printf '\342\200[\252-\256]')" -e "$(printf '\342\201[\246-\251]')" "$log" ||
		! LC_ALL=C tr -d '\000' <"$log" | cmp -s - "$log"; then
		bad "hook, $1: a control character reached the output"
		LC_ALL=C od -c "$log" | head -n 40 | sed 's/^/    | /'
	elif ! grep -qF -- "$2" "$log"; then
		bad "hook, $1: the output lacks \"$2\""
		show_log
	else
		ok "hook, $1: no control character in the output, which shows $2"
	fi
}

case_hook_output() {
	hook_setup
	echo "selftest: hook, nothing from a commit or a ref controls the terminal"
	stub_base
	# Written with a backslash: echo of /bin/sh would turn them into the characters.
	written='esc \033[31mRED\033[0m bel \007 \c end'
	broken=$(stub_commit "$stub" "$written" broken)
	expect_blocked "title with escapes written in it" "failed on $broken" origin "$broken:refs/heads/main"
	clean_output "title with escapes written in it" "($written)"
	# The characters themselves: ESC, BEL, CR, C1 CSI, U+202E, U+2066.
	raw=$(printf 'raw \033[31m \007 \r c1 \302\233 rlo \342\200\256 lri \342\201\246 \303\251 end')
	broken=$(stub_commit "$stub" "$raw" broken)
	expect_blocked "title with control characters" "failed on $broken" origin "$broken:refs/heads/main"
	clean_output "title with control characters" "$(printf 'c1 ? rlo ? lri ? \303\251 end')"
	# One of each other kind: the first and the last of the ranges of characters, and a lone byte.
	# U+EFFFD is the last one that Git takes as valid in a title.
	shown=0
	while read -r name bytes; do
		broken=$(stub_commit "$stub" "$(printf '%b' "<$bytes>")" broken)
		push origin "$broken:refs/heads/main" || true
		if LC_ALL=C grep -qE "make check on $broken \(<[?]+>\)" "$log"; then
			shown=$((shown + 1))
		else
			bad "hook, title with $name: shown as it is"
			grep -m 1 "make check on $broken" "$log" | LC_ALL=C od -c | sed 's/^/    | /'
		fi
	done <<'EOF'
U+00AD \0302\0255
U+034F \0315\0217
U+061C \0330\0234
U+115F \0341\0205\0237
U+1160 \0341\0205\0240
U+17B4 \0341\0236\0264
U+180B \0341\0240\0213
U+180E \0341\0240\0216
U+200B \0342\0200\0213
U+200F \0342\0200\0217
U+2028 \0342\0200\0250
U+2060 \0342\0201\0240
U+206F \0342\0201\0257
U+3164 \0343\0205\0244
U+FE00 \0357\0270\0200
U+FE0F \0357\0270\0217
U+FEFF \0357\0273\0277
U+FFA0 \0357\0276\0240
U+FFF9 \0357\0277\0271
U+FFFB \0357\0277\0273
U+1BCA0 \0360\0233\0262\0240
U+1D173 \0360\0235\0205\0263
U+E0001 \0363\0240\0200\0201
U+E1000 \0363\0241\0200\0200
U+EFFFD \0363\0257\0277\0275
0x9B \0233
EOF
	ok "hook, $shown titles with one character each that a terminal does not show as it is: ? in its place"
	# A ref: Git shows its name too, so only the lines of the hook count.
	ref=$(printf 'refs/tags/a\342\200\256b')
	if ! push origin "$stub:$ref"; then
		bad "hook, ref with U+202E: the push did not go through"
		show_log
	fi
	grep '^pre-push:' "$log" >"$work/hook-lines" || true
	mv "$work/hook-lines" "$log"
	clean_output "ref with U+202E" "refs/tags/a?b"
	git --git-dir="$work/remote.git" update-ref -d "$ref"
	# The output of make check, which prints what the files of the commit hold.
	printf '\t@printf "made \\033[31m \\302\\233 by the commit\\n"\n' >>Makefile
	printf '\t@printf "lone <\\233> <\\342\\200> <\\355\\240\\200> <\\000> <\\303\\251>\\n"; exit 1\n' >>Makefile
	git add Makefile
	git commit -q -m "selftest: check that prints control characters"
	expect_blocked "output of make check" "make check failed on" origin HEAD:main
	clean_output "output of make check" "made ?[31m ? by the commit"
	clean_output "bytes outside valid UTF-8, and NUL" "$(printf 'lone <?> <??> <???> <?> <\303\251>')"
	reset_copy
}

# --- The first push of main (task 067, item 4) -----------------------------------------------
# A history whose first commit has no make check, as the one of this repository.
case_hook_first_push() {
	hook_setup
	echo "selftest: hook, the first push of main to a remote without main"
	stub_base
	first=$(git commit-tree "$(git mktree </dev/null)" -m "first, without make check")
	second=$(stub_commit "$first" "second")
	empty=$work/empty.git
	git init -q --bare "$empty"
	for published in no yes; do
		if [ "$published" = yes ]; then
			git update-ref refs/remotes/origin/main "$second"
			want="already in origin/main, and a published main is never rewritten"
		else
			want="never a commit that is already in the main of a remote"
		fi
		expect_blocked "first push of main, published: $published" "$want" "$empty" "$second:refs/heads/main"
		if ! grep -q "has no main to compare with, so every commit of the history is checked" "$log"; then
			bad "hook, first push of main: the output does not say that the whole history is checked"
			show_log
		fi
		if [ "$published" = yes ] && grep -qE 'amend|git rebase' "$log"; then
			bad "hook, first push of main: the message suggests to rewrite a published commit"
			show_log
		fi
	done
	if [ -n "$(git --git-dir="$empty" for-each-ref)" ]; then
		bad "hook, first push of main: a ref reached the remote"
	fi
	rm -rf "$empty"
	git fetch -q origin
	reset_copy
}

# --- go.work that Git ignores (task 060, item 5) ----------------------------------------------
# The go command looks for go.work in every folder above: the one at the root of the working
# tree would make it refuse the module of the clean copy, in .cache/. The commit keeps only
# the step that builds the packages, so the push takes seconds.
case_hook_go_work() {
	hook_setup
	echo "selftest: hook, a go.work that Git ignores does not reach the clean copy"
	printf 'go %s\n\nuse .\n' "$(sed -n 's/^go //p' go.mod)" >go.work
	if ! git check-ignore -q go.work; then
		bad "hook, go.work: Git does not ignore it, so it proves nothing"
	fi
	mkdir -p .cache/selftest-module
	printf 'module selftest\n\ngo 1.25\n' >.cache/selftest-module/go.mod
	printf 'package selftest\n' >.cache/selftest-module/x.go
	if (cd .cache/selftest-module && env -u GOWORK go list ./...) >"$log" 2>&1; then
		bad "hook, go.work: the go command accepts a module in .cache/ with it, so it proves nothing"
	fi
	rm -rf .cache/selftest-module
	awk '/^override CHECK_STEPS := / { print "override CHECK_STEPS := compile"; skip = 1 }
		!skip { print }
		skip && !/\\$/ { skip = 0 }' Makefile >Makefile.new && mv Makefile.new Makefile
	if [ "$(sed -n 's/^override CHECK_STEPS := //p' Makefile)" != compile ]; then
		bad "hook, go.work: could not change the steps of check"
	fi
	git add Makefile
	git commit -q -m "selftest: only the step that builds the packages"
	expect_through "go.work at the root, ignored by Git" "$(git rev-parse HEAD)" origin HEAD:main
	rm -f go.work go.work.sum
	reset_copy
}

# --- The hook and the environment of the push (task 052, items 2 and 3) --------------------
# A commit with a gofmt defect. GIT_WORK_TREE names a tree whose scripts only print the
# success line; GIT_CONFIG_* add a filter that formats the Go files on checkout. The hook
# starts again with a clean environment and finds the repository from its own location, so
# make check runs on the commit and stops at [fmt].
print_success_script() {
	printf '#!/bin/sh\necho "check: all steps passed"\nexit 0\n'
}

case_hook_environment() {
	hook_setup
	echo "selftest: hook, the environment of the push does not reach the check"
	plant_fmt
	git add -A
	git commit -q -m "selftest: file not formatted"
	fake=$work/fake-tree
	rm -rf "$fake"
	mkdir -p "$fake/scripts"
	print_success_script >"$fake/scripts/check-env.sh"
	print_success_script >"$fake/scripts/check-steps.sh"
	print_success_script >"$fake/Makefile"
	push_env="GIT_WORK_TREE=$fake"
	expect_blocked "GIT_WORK_TREE naming a tree whose scripts print the success line" "FAIL \[fmt\]" origin HEAD:main
	printf '*.go filter=selftest\n' >"$work/attributes"
	# gofmt by its full path: it may not be in PATH, and a filter that cannot run changes nothing.
	push_env="GIT_CONFIG_COUNT=3 GIT_CONFIG_KEY_0=core.attributesFile GIT_CONFIG_VALUE_0=$work/attributes"
	push_env="$push_env GIT_CONFIG_KEY_1=filter.selftest.smudge GIT_CONFIG_VALUE_1=$(go env GOROOT)/bin/gofmt"
	push_env="$push_env GIT_CONFIG_KEY_2=filter.selftest.clean GIT_CONFIG_VALUE_2=cat"
	# These variables must format the file in a checkout that takes them, or the push below
	# would be blocked without them too.
	# shellcheck disable=SC2086 # push_env holds several assignments.
	env $push_env git clone -q "$copy" "$work/filtered" >"$log" 2>&1 || true
	if ! grep -qx 'func F() int { return 1 }' "$work/filtered/internal/zzselftest/fmt.go"; then
		bad "hook, GIT_CONFIG_*: the filter does not format the Go files on checkout, so it proves nothing"
		show_log
	fi
	rm -rf "$work/filtered"
	expect_blocked "GIT_CONFIG_* adding a filter that formats Go files on checkout" "FAIL \[fmt\]" origin HEAD:main
	push_env=""
	# SHELLOPTS=noexec would make bash, the /bin/sh of macOS, run nothing and end with success;
	# it also breaks git push itself there (its local transport runs sh), so the hook runs as
	# Git runs it: by its path, with the refs on its input.
	rc=0
	printf 'refs/heads/main %s refs/heads/main %s\n' "$(git rev-parse HEAD)" "$(remote_main)" |
		env SHELLOPTS=noexec 'BASH_FUNC_make%%=() { echo "check: all steps passed"; }' \
			'BASH_FUNC_env%%=() { echo "check: all steps passed"; }' \
			.githooks/pre-push origin "$work/remote.git" >"$log" 2>&1 || rc=$?
	if [ "$rc" -eq 0 ] || ! grep -q '^FAIL \[fmt\]' "$log" || ! grep -q 'push blocked' "$log"; then
		bad "hook, SHELLOPTS=noexec and functions in the environment: exit code $rc, not blocked at [fmt]"
		show_log
	else
		ok "hook, SHELLOPTS=noexec and functions in the environment: blocked at [fmt] (exit code $rc)"
	fi
	rm -rf "$fake" "$work/attributes"
	reset_copy
}

# --- The hook and the working tree (task 052, item 2) ----------------------------------------
# The hook runs the Makefile and the scripts of the commit: changed in the working tree and
# not committed, they change nothing. The same from a linked worktree, which
# runs the hook of the main working tree.
case_hook_working_tree() {
	hook_setup
	echo "selftest: hook, uncommitted scripts of the working tree do not take part"
	plant_fmt
	git add -A
	git commit -q -m "selftest: file not formatted"
	for f in scripts/check-env.sh scripts/check-steps.sh Makefile; do
		cp "$f" "$work/saved"
		print_success_script >"$f"
		expect_blocked "uncommitted $f that prints the success line" "FAIL \[fmt\]" origin HEAD:main
		cp "$work/saved" "$f"
	done
	linked=$work/linked
	git worktree add -q --detach "$linked" HEAD
	ln -s "$tools_dir" "$linked/.tools"
	cd "$linked"
	expect_blocked "from a linked worktree" "FAIL \[fmt\]" origin HEAD:main
	cd "$copy"
	git worktree remove --force "$linked"
	rm -f "$work/saved"
	reset_copy
}

# --- The clean copy is the commit (task 052, item 2) -----------------------------------------
# .gitattributes asking for CRLF line ends: checkout writes the Go files with CR, so the copy
# is not the commit, and the hook blocks before make check.
case_hook_copy() {
	hook_setup
	echo "selftest: hook, a copy that differs from the commit is blocked"
	printf '*.go text eol=crlf\n' >.gitattributes
	git add .gitattributes
	git commit -q -m "selftest: CRLF line ends on checkout"
	expect_blocked "a copy that differs from the commit (CRLF)" "is not the commit" origin HEAD:main
	if grep -q 'running make check' "$log" && grep -q '^==> fmt' "$log"; then
		bad "hook, copy that differs: make check ran before the comparison"
	fi
	reset_copy
	mkdir .cache/selftest
	printf 'x\n' >.cache/selftest/x
	git add -f .cache/selftest/x
	git commit -q -m "selftest: versions .cache"
	expect_blocked "commit that versions .cache" "versions .cache" origin HEAD:main
	reset_copy
}

# --- The caches of the verification (task 069) ------------------------------------------------
# own_cache gives the copy an empty cache of its own; link_shared_cache gives the link back.
own_cache() {
	rm .cache/check-cache
	mkdir .cache/check-cache
}

link_shared_cache() {
	rm -rf .cache/check-cache
	ln -s "$shared_cache" .cache/check-cache
}

mib_of() {
	du -sk "$1" | awk '{ print int($1 / 1024) }'
}

# With HOME and TMPDIR of their own, to see all that a check writes there. What it needs of HOME
# comes as links: the Go modules, the Docker context and the npm cache, whose content does not
# depend on the folder of the working tree.
case_cache_growth() {
	hook_setup
	echo "selftest: caches, what a second check of the same files adds"
	own_cache
	lab=$work/lab
	mkdir -p "$lab/home/go/pkg" "$lab/tmp"
	ln -s "$(go env GOMODCACHE)" "$lab/home/go/pkg/mod"
	for f in .docker .npm; do
		[ ! -e "$HOME/$f" ] || ln -s "$HOME/$f" "$lab/home/$f"
	done
	linked=$work/linked
	git worktree add -q --detach "$linked" HEAD
	ln -s "$tools_dir" "$linked/.tools"
	git commit -q --allow-empty -m "selftest: the same files"
	last=0
	for where in first worktree hook; do
		rc=0
		case $where in
		first) env HOME="$lab/home" TMPDIR="$lab/tmp" make --no-print-directory check >"$log" 2>&1 || rc=$? ;;
		worktree) env HOME="$lab/home" TMPDIR="$lab/tmp" make --no-print-directory -C "$linked" check >"$log" 2>&1 || rc=$? ;;
		hook) env HOME="$lab/home" TMPDIR="$lab/tmp" git push origin HEAD:main >"$log" 2>&1 || rc=$? ;;
		esac
		if [ "$rc" -ne 0 ] || ! grep -qx 'check: all steps passed' "$log"; then
			bad "caches, make check ($where): exit code $rc"
			show_log
			break
		fi
		now=$(mib_of .cache/check-cache)
		if [ "$last" -ne 0 ] && [ $((now - last)) -gt 100 ]; then
			bad "caches, make check ($where) on the same files: the cache of the project went from $last to $now MiB"
		else
			ok "caches, make check ($where): the cache of the project went from $last to $now MiB"
		fi
		last=$now
		found=$(find "$lab" \( -name go-build -o -name golangci-lint -o -name node-compile-cache \) -prune -print)
		if [ -n "$found" ] || [ "$(mib_of "$lab")" -gt 1 ]; then
			bad "caches, make check ($where) wrote $(mib_of "$lab") MiB to HOME and TMPDIR: $found"
			find "$lab" -type f | head -n 20 | sed 's/^/    | /'
		fi
	done
	git worktree remove --force "$linked"
	rm -rf "$lab"
	link_shared_cache
	reset_copy
}

# The steps pass, so the caches hold the results of the package; then it gets a defect, and the
# same steps must fail, and fail again: a failure is not kept as a result either.
case_cache_defect() {
	echo "selftest: caches, a new defect fails with the caches full"
	zz_doc
	zz_test_of 't.Log("selftest: passes")'
	# web-build: without web/dist, the tests of web/ skip, and the step fails for it.
	if ! make --no-print-directory web-build compile lint test >"$log" 2>&1; then
		bad "caches, package without a defect: the steps fail, so nothing below would prove anything"
		show_log
		reset_copy
		return
	fi
	if [ "$(go env GOOS)" = linux ]; then
		linux_step="test"
	else
		linux_step=test-linux
	fi
	for n in 1 2; do
		zz_test_of 't.Fatal("selftest: deliberate failure")'
		no_success "caches, failing test, run $n" '^FAIL \[test\]' make --no-print-directory test
		zz_test_of 'if runtime.GOOS == "linux" { t.Fatal("selftest: fails on Linux") }'
		no_success "caches, test that fails on Linux, run $n" "^FAIL \[$linux_step\]" make --no-print-directory test
		zz_test_of 't.Log("selftest: passes")'
		printf '\nimport "os"\n\n// Remove ignores the error of os.Remove.\nfunc Remove(name string) {\n\tos.Remove(name)\n}\n' \
			>>internal/zzselftest/doc.go
		no_success "caches, unchecked error, run $n" '\(errcheck\)' make --no-print-directory lint
		zz_doc
		printf '\nimport "fmt"\n\n// Print has a verb without a value.\nfunc Print() { fmt.Printf("%%d\\n") }\n' \
			>>internal/zzselftest/doc.go
		no_success "caches, go vet, run $n" '^FAIL \[compile\]' make --no-print-directory compile
		zz_doc
	done
	reset_copy
}

# zz_test_of <statement>: a test of the package zzselftest with that statement.
zz_test_of() {
	printf 'package zzselftest\n\nimport (\n\t"runtime"\n\t"testing"\n)\n\nfunc TestZz(t *testing.T) {\n\tt.Log(runtime.GOOS)\n\t%s\n}\n' \
		"$1" >internal/zzselftest/zz_test.go
}

# The limits of the scripts, lowered, with a cache and a volume of their own.
case_cache_limit() {
	echo "selftest: caches, the limit"
	own_cache
	cache_volume=udns-selftest-cache-$$
	sed 's/^limit=.*/limit=200/' scripts/check-cache.sh >"$work/changed"
	cp "$work/changed" scripts/check-cache.sh
	sed "s/^volume=.*/volume=$cache_volume/; s/^volume_limit=.*/volume_limit=100/" scripts/check-tests.sh >"$work/changed"
	cp "$work/changed" scripts/check-tests.sh
	rm "$work/changed"
	image=$(sed -n 's/^GO_LINUX_IMAGE := //p' Makefile)
	for n in 1 2; do
		if ! make --no-print-directory web-build test >"$log" 2>&1; then
			bad "caches, limit: run $n of the tests fails"
			show_log
		fi
	done
	# The limit holds when a command starts.
	sh scripts/check-cache.sh true >"$log" 2>&1
	names=$(ls .cache/check-cache | tr '\n' ' ')
	size=$(mib_of "$(sh scripts/check-cache.sh sh -c 'echo "$GOCACHE"')")
	case $names in
	"go-1 "* | *"go-"*"go-"*) bad "caches, limit of 200 MiB: the cache holds $names, want one folder after go-1" ;;
	*)
		# The half is filled as far as entries fit, and du also counts the folders: 4 KiB each on Linux.
		if [ "$size" -gt 105 ]; then
			bad "caches, limit of 200 MiB: the cache started again with $size MiB, more than half"
		else
			ok "caches, above 200 MiB the cache started again with $size MiB, and the tests pass ($names)"
		fi
		;;
	esac
	names=$(docker run --rm --pull=never --network none -v "$cache_volume:/gocache:ro" "$image" ls /gocache | tr '\n' ' ')
	case $names in
	"go-1 "* | *"go-"*"go-"* | "") bad "caches, limit of 100 MiB in the volume: it holds $names, want one folder after go-1" ;;
	*) ok "caches, above 100 MiB the cache in the volume started again, and the tests pass ($names)" ;;
	esac
	docker volume rm "$cache_volume" >/dev/null
	cache_volume=
	link_shared_cache
	reset_copy
}

# --- The hook keeps the variables of scripts/check-env.sh (task 052, item 2) -----------------
env_list() {
	{
		sed -n 's/.*\${\([A-Za-z_][A-Za-z0-9_]*\)+"\1=\$\1"}.*/\1/p' "$1"
		# The fixed ones (GOENV=off), on the line of the command that runs.
		sed -n 's/^[[:space:]]*\(GO[A-Z]*=off .*\)/\1/p' "$1" | tr ' ' '\n' | grep '^GO[A-Z]*=off$'
	} | sort
}

case_hook_env_list() {
	a=$(env_list scripts/check-env.sh)
	b=$(env_list .githooks/pre-push)
	if [ -z "$a" ] || [ "$a" != "$b" ]; then
		bad "hook, environment: the variables of .githooks/pre-push differ from those of scripts/check-env.sh"
		printf '%s\n' "$a" >"$work/env-a"
		printf '%s\n' "$b" >"$work/env-b"
		diff "$work/env-a" "$work/env-b" | sed 's/^/    | /'
	else
		ok "hook, environment: .githooks/pre-push keeps the same $(printf '%s\n' "$a" | wc -l | tr -d ' ') variables as scripts/check-env.sh"
	fi
}

# --- Containers step of make check-full (task 022) -----------------------------------------
# Its cases work on a scratch copy of their own; see test/check/selftest-containers.sh.
case_containers() {
	echo "selftest: containers step"
	if ! sh "$root/test/check/selftest-containers.sh"; then
		bad "containers step: see the cases above"
	fi
}

# --- Steps compare, crash and fuzz of make check-full (tasks 079 and 080) -------------------
# Also on a scratch copy of their own; see test/check/selftest-compare.sh.
case_compare_fuzz() {
	echo "selftest: compare, crash and fuzz steps"
	if ! sh "$root/test/check/selftest-compare.sh"; then
		bad "compare, crash and fuzz steps: see the cases above"
	fi
}

ran=0
for c in $all_cases; do
	if selected_case "$c"; then
		current_case=$c
		: >"$log"
		ran=$((ran + 1))
		case $c in
		release-*) private_work || continue ;;
		esac
		"case_$(printf '%s' "$c" | tr '-' '_')"
	fi
done

if [ "$failures" -ne 0 ]; then
	echo "selftest: $failures check(s) failed in $ran case(s)${logs_dir:+; whole outputs in $logs_dir}"
	finished=1
	exit 1
fi
finished=1
echo "selftest: all $ran case(s) passed"
