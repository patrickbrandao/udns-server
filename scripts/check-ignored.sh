#!/bin/sh
# Step [ignored] of `make check` (task 039): no file that Git ignores may sit in the source
# folders cmd/, internal/, web/src/ and test/, except .DS_Store (see known below). Git ignores
# names of secrets, data, logs and the like everywhere (.gitignore; specs/003, "Arquivos fora
# do Git"), and inside a logs/ or secrets/ folder of the source folders it versions only code
# files: a fixture such as web/src/pages/logs/fixtures.json, internal/x/testdata/server.crt
# or a golden file query.out is left out by `git add -A` without a word, and the commit lacks
# it. A test that reads it passes here and fails in the clean copy of the pre-push hook; one
# that does not read it never notices.
#
# Usage: scripts/check-ignored.sh
#
# Only the names are read, never the content. For each file it prints the path and the line
# of the ignore file that matches it (git check-ignore -v). The fix: an exception with the
# full path at the end of .gitignore and .dockerignore (docs/docker.md), or moving the file
# out of the repository.
#
# The pre-push hook runs make check in a clean copy of the commit, where no ignored file
# exists: there the step always passes. It catches the file in the working tree, where it is.
set -eu

if [ "$#" -ne 0 ]; then
	echo "usage: $0" >&2
	exit 2
fi

root=$(git rev-parse --show-toplevel)
cd "$root"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

dirs="cmd internal web/src test"

# Every ignored file, also inside an ignored folder. Written to a file first, so that a
# failure of git fails the step.
# shellcheck disable=SC2086 # dirs holds several paths.
if ! git ls-files -z --others --ignored --exclude-standard -- $dirs >"$work/ls"; then
	echo "ignored: git ls-files failed" >&2
	exit 1
fi

# known <path>: true only for the ignored files that may sit in the source folders:
#   - .DS_Store, the folder data that the Finder of macOS writes into any folder it shows: a
#     fixed name, which no test reads;
#   - the exact paths of generated_paths, where a step of make check writes its output.
# Nothing else passes, at any depth (task 049): make check writes no coverage/, .cache/ or
# node_modules/ folder and no *.test, coverage.out or editor copy (*~, *.swp) into these
# folders (its output goes to .cache/check/, bin/, web/node_modules/, web/dist/ and
# web/coverage/, all outside them), and accepting such a name anywhere would hide a fixture or
# a secret in it: internal/z/coverage/server.key, cmd/x/server.pem~.
generated_paths=""
known() {
	case ${1##*/} in
	.DS_Store) return 0 ;;
	esac
	for g in $generated_paths; do
		case $1 in
		"$g" | "$g"/*) return 0 ;;
		esac
	done
	return 1
}

: >"$work/found"
tr '\0' '\n' <"$work/ls" | while IFS= read -r p; do
	[ -n "$p" ] || continue
	if ! known "$p"; then
		printf '%s\n' "$p" >>"$work/found"
	fi
done

if [ ! -s "$work/found" ]; then
	echo "ignored: no file that Git ignores in $dirs, other than .DS_Store"
	exit 0
fi

echo "ignored: these paths in $dirs are ignored by Git, so git add -A leaves them out without a word" \
	"and the commit lacks them (each with the line of the ignore file that matches it):" >&2
while IFS= read -r p; do
	why=$(git check-ignore -v -- "$p" 2>/dev/null | cut -f1 || true)
	printf '  %s    (%s)\n' "$p" "${why:-no matching line reported}" >&2
done <"$work/found"
echo "ignored: if a file must be versioned, add an exception with its full path at the end of .gitignore" \
	"(with a leading slash) and at the end of .dockerignore, as docs/docker.md says (\"A test that needs a file" \
	"with one of these names\"); an exception does not work inside a folder that Git ignores, so rename such a" \
	"folder. Otherwise move the file out of the repository (tmp/ holds local material) or delete it: no tool output" \
	"(coverage/, .cache/, node_modules/, *.test, coverage.out, editor copies such as *~ or *.swp) belongs in these folders" >&2
exit 1
