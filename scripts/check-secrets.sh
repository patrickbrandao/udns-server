#!/bin/sh
# Searches for secrets with gitleaks (specs/002, "Verificação"; specs/003, "Segredos").
#
# Usage: scripts/check-secrets.sh <gitleaks binary>
#
# Two scans, both with the default gitleaks rules and the allowlist in scripts/gitleaks.toml:
#   1. the files that Git would version: tracked and untracked files, except those
#      ignored by .gitignore (node_modules, .tools, tmp/ and local secrets stay out);
#   2. the Git history of HEAD, so a secret committed and later deleted is still reported.
# A false positive is silenced by adding its fingerprint to .gitleaksignore (a common
# file, changed only by a task that lists it). A "gitleaks:allow" comment on a line does
# not silence anything (--ignore-gitleaks-allow, task 031): it would hide a finding of any
# rule, in any file, without review.
set -eu

if [ "$#" -ne 1 ]; then
	echo "usage: $0 <gitleaks binary>" >&2
	exit 2
fi
gitleaks=$1
case $gitleaks in
/*) ;;
*) gitleaks=$PWD/$gitleaks ;;
esac
if [ ! -x "$gitleaks" ]; then
	echo "secrets: $gitleaks not found; run 'make tools'" >&2
	exit 1
fi

root=$(git rev-parse --show-toplevel)
cd "$root"

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

# Copy the files Git would version into a scratch directory, keeping their paths.
# Tracked files deleted from the working tree are skipped. The list is written to a file
# first, so that a failure of git fails the step instead of scanning nothing (task 039).
if ! git ls-files -z --cached --others --exclude-standard >"$work/ls"; then
	echo "secrets: git ls-files failed" >&2
	exit 1
fi
xargs -0 sh -c 'for f do [ -f "$f" ] && [ ! -L "$f" ] && printf "%s\n" "$f"; done; exit 0' sh <"$work/ls" >"$work/list"
if [ ! -s "$work/list" ]; then
	echo "secrets: git listed no file to scan" >&2
	exit 1
fi
while IFS= read -r f; do
	mkdir -p -- "$work/files/$(dirname -- "$f")"
	cp -p -- "$f" "$work/files/$f" || exit 1
done <"$work/list"

ignore_file=""
if [ -f "$root/.gitleaksignore" ]; then
	ignore_file=$root/.gitleaksignore
fi

# gitleaks exits with leak_exit when it finds a secret, and with 1 on any other error.
leak_exit=3
leaks=0

# Default rules plus a narrow allowlist for the fake keys of the Go tests.
config=$root/scripts/gitleaks.toml

# scan <description> <gitleaks arguments...>
scan() {
	echo "secrets: scanning $1"
	shift
	rc=0
	if [ -n "$ignore_file" ]; then
		"$gitleaks" "$@" --config "$config" --no-banner --no-color --verbose --redact --log-level warn \
			--ignore-gitleaks-allow --exit-code "$leak_exit" --gitleaks-ignore-path "$ignore_file" || rc=$?
	else
		"$gitleaks" "$@" --config "$config" --no-banner --no-color --verbose --redact --log-level warn \
			--ignore-gitleaks-allow --exit-code "$leak_exit" || rc=$?
	fi
	case $rc in
	0) ;;
	"$leak_exit") leaks=1 ;;
	*)
		echo "secrets: gitleaks failed with exit code $rc" >&2
		exit 1
		;;
	esac
}

# Scanning from inside the copy keeps the reported paths relative to the repository.
cd "$work/files"
scan "the working tree" dir .
cd "$root"
if git rev-parse --verify --quiet HEAD >/dev/null; then
	# Only the history of HEAD: other branches and worktrees of the same repository hold
	# work of other tasks, checked when that work is rebased and sent.
	scan "the Git history of HEAD" git --log-opts=HEAD "$root"
fi

if [ "$leaks" -ne 0 ]; then
	echo "secrets: gitleaks found possible secrets (values redacted above);" \
		"remove them, or add a false positive's fingerprint to .gitleaksignore" >&2
	exit 1
fi
echo "secrets: no leaks found"
