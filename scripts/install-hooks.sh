#!/bin/sh
# Enables the Git hooks of .githooks/ (make hooks; task 060):
#
#   sh scripts/check-env.sh sh scripts/install-hooks.sh
#
# Stores in core.hooksPath the absolute path of the .githooks/ of the main working tree:
#   - absolute, because Git resolves a relative path from the folder where it runs the hook.
#     With GIT_DIR or --git-dir that is the current folder: outside the root there is no
#     .githooks/ in it, and Git sends without running the hook and without a word;
#   - of the main working tree, because the setting is in .git/config, which every linked
#     worktree shares: the path of a linked worktree would name nothing once it is removed. So
#     this script does the same from any working tree.
#
# The hook checks the pushed commit with the scripts of that commit, whatever the main working
# tree has checked out; only the hook itself comes from there: with a commit checked out there
# that has no hook, or another one, that is what every worktree runs. Run make hooks again after
# moving or copying the repository to another folder.
set -eu

die() {
	printf 'hooks: %s\n' "$1" >&2
	exit 1
}

case $0 in
*/*) root=$(cd "${0%/*}/.." && pwd -P) ;;
*) root=$(cd .. && pwd -P) ;;
esac

common=$(git -C "$root" rev-parse --path-format=absolute --git-common-dir) || die "$root is not a Git repository"
common=$(cd "$common" && pwd -P)
case $common in
*/.git) main=${common%/.git} ;;
*) die "the repository ($common) has no main working tree with a .git folder, so no .githooks/ to point to: nothing changed" ;;
esac
hook=$main/.githooks/pre-push
if [ ! -f "$hook" ] || [ ! -x "$hook" ]; then
	die "$hook is missing or not executable, and Git would run no hook: check out main in $main, then run make hooks again (nothing changed)"
fi

git -C "$root" config --local --replace-all core.hooksPath "$main/.githooks"

# Another file (config.worktree) may replace the setting.
now=$(git -C "$root" config --type=path --get core.hooksPath || printf none)
if [ "$now" != "$main/.githooks" ]; then
	git -C "$root" config --show-origin --get-all core.hooksPath >&2 || true
	die "core.hooksPath is $now and not $main/.githooks: remove the other setting above, then run make hooks again"
fi

printf 'hooks: enabled from %s, for this repository and all its worktrees (pre-push runs make check on every commit that the remote does not have; never bypass it)\n' "$main/.githooks"
if ! cmp -s "$hook" "$root/.githooks/pre-push"; then
	printf 'hooks: note: %s differs from the one of %s; update %s (git pull) to use the new one\n' "$hook" "$root" "$main"
fi
