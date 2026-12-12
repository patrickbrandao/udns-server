#!/bin/sh
# Step [ignored] of `make check` (task 039): no file that Git ignores may sit in the source
# folders cmd/, internal/, web/src/ and test/, except the output of known tools. Git ignores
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

# generated <name>: the name of a folder or file that a known tool writes, which is never
# meant to be versioned: dependencies and caches, Go test binaries, coverage and profiles,
# and copies of editors and of the operating system.
generated_dir() {
	case $1 in
	node_modules | .cache | .idea | .vscode | coverage) return 0 ;;
	esac
	return 1
}
generated_file() {
	case $1 in
	*.test | *.prof | *.pprof | coverage.out | coverage.html | coverage.txt | *.tsbuildinfo) return 0 ;;
	.DS_Store | Thumbs.db | *~ | \#*\# | .\#* | *.swp | *.swo) return 0 ;;
	esac
	return 1
}

# known <path>: true when a folder of the path, or the file, is generated output.
known() {
	rest=$1
	while :; do
		part=${rest%%/*}
		if [ "$part" = "$rest" ]; then
			generated_file "$part"
			return
		fi
		generated_dir "$part" && return 0
		rest=${rest#*/}
	done
}

: >"$work/found"
tr '\0' '\n' <"$work/ls" | while IFS= read -r p; do
	[ -n "$p" ] || continue
	if ! known "$p"; then
		printf '%s\n' "$p" >>"$work/found"
	fi
done

if [ ! -s "$work/found" ]; then
	echo "ignored: no file that Git ignores in $dirs, other than the output of known tools"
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
	"folder. Otherwise move the file out of the repository (tmp/ holds local material) or delete it" >&2
exit 1
