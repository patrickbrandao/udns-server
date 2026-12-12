#!/bin/sh
# Proves that `make check` fails, with a clear message, for each defect class required by
# task 002 (formatting, lint, test, coverage, known vulnerability and secret), and that the
# pre-push hook blocks a push when the check fails.
#
# Usage: make check-selftest   (or: sh test/check/selftest.sh)
#
# Works on a scratch copy of the files Git would version, so the repository is never
# touched. Each case starts from a clean copy, injects one defect and expects
# `make check` to stop with "FAIL [<step>]". The vulnerability case downloads an old
# golang.org/x/crypto into the Go module cache. Needs network access, like make check.
set -eu

root=$(git rev-parse --show-toplevel)
tools_dir=${TOOLS_DIR:-$root/.tools}

work=$(mktemp -d)
keep=${SELFTEST_KEEP:-}
cleanup() {
	if [ -n "$keep" ]; then
		echo "selftest: scratch copy kept in $work"
	else
		chmod -R u+w "$work" 2>/dev/null || true
		rm -rf "$work"
	fi
}
trap cleanup EXIT

copy=$work/repo
mkdir -p "$copy"

echo "selftest: copying the repository to $copy"
cd "$root"
git ls-files -z --cached --others --exclude-standard |
	xargs -0 sh -c 'for f do [ -f "$f" ] && printf "%s\n" "$f"; done; exit 0' sh |
	while IFS= read -r f; do
		mkdir -p "$copy/$(dirname "$f")"
		cp -p "$f" "$copy/$f"
	done

cd "$copy"
git init -q -b main
git config user.name "selftest"
git config user.email "selftest@example.invalid"
git config commit.gpgsign false
git add -A
git commit -q -m "selftest baseline"
base=$(git rev-parse HEAD)

failures=0
log=$work/check.log

# run_check runs make check in the copy, with the repository tools, and returns its status.
run_check() {
	make --no-print-directory TOOLS_DIR="$tools_dir" check >"$log" 2>&1
}

reset_copy() {
	git reset -q --hard "$base"
	git clean -q -fd
}

# expect_fail <case> <step>: make check must fail at the given step.
expect_fail() {
	name=$1
	step=$2
	if run_check; then
		echo "selftest: FAIL $name: make check passed, expected FAIL [$step]"
		failures=$((failures + 1))
	elif grep -q "^FAIL \[$step\]" "$log"; then
		echo "selftest: ok   $name: make check failed at [$step]:"
		grep -B 6 "^FAIL \[$step\]" "$log" | sed 's/^/    | /'
	else
		echo "selftest: FAIL $name: make check failed, but not at [$step]; last lines:"
		tail -n 20 "$log" | sed 's/^/    | /'
		failures=$((failures + 1))
	fi
	reset_copy
}

echo "selftest: baseline, make check must pass on the unchanged copy"
if ! run_check; then
	echo "selftest: the baseline fails; fix make check first. Last lines:"
	tail -n 30 "$log" | sed 's/^/    | /'
	exit 1
fi
echo "selftest: ok   baseline passes"

# --- Formatting -----------------------------------------------------------------------
mkdir -p internal/zzselftest
printf 'package zzselftest\n\n// F is badly formatted.\nfunc   F( ) int { return 1 }\n' >internal/zzselftest/fmt.go
expect_fail "formatting" fmt

# --- Lint: an unchecked error (errcheck) ----------------------------------------------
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

# --- Failing test ---------------------------------------------------------------------
mkdir -p internal/zzselftest
cat >internal/zzselftest/zz_test.go <<'EOF'
package zzselftest

import "testing"

func TestDeliberateFailure(t *testing.T) {
	t.Fatal("selftest: deliberate failure")
}
EOF
expect_fail "test" test

# --- Coverage: 83% in a package that needs 90% ------------------------------------------
# internal/dns/... needs 90%; 5 of 6 statements are covered. The same code would pass
# the 70% minimum of other packages.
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

# --- Known vulnerability --------------------------------------------------------------
# golang.org/x/crypto (allowed by D-0024) v0.30.0 has known vulnerabilities in
# ssh.NewServerConn (GO-2024-3321 and others), reached here from an exported function.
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
if ! go get golang.org/x/crypto@v0.30.0 >"$log" 2>&1; then
	echo "selftest: FAIL known vulnerability: could not download golang.org/x/crypto@v0.30.0:"
	sed 's/^/    | /' "$log"
	failures=$((failures + 1))
	reset_copy
else
	expect_fail "known vulnerability" vuln
fi

# --- Secret ---------------------------------------------------------------------------
# The token is generated at run time, so no secret is stored in the repository.
token="ghp_$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 36)"
mkdir -p deploy
printf 'GITHUB_TOKEN=%s\n' "$token" >deploy/selftest.env
expect_fail "secret" secrets

# --- Secret in the history only: committed, then deleted -------------------------------
mkdir -p deploy
printf 'GITHUB_TOKEN=%s\n' "$token" >deploy/selftest.env
git add deploy/selftest.env
git commit -q -m "selftest: add a secret"
git rm -q deploy/selftest.env
git commit -q -m "selftest: delete the secret"
expect_fail "secret in the history" secrets

# --- pre-push hook --------------------------------------------------------------------
export TOOLS_DIR="$tools_dir"
git init -q --bare "$work/remote.git"
git remote add origin "$work/remote.git"
make --no-print-directory hooks >/dev/null

echo "selftest: hook, a push with a passing check must go through"
if git push -q origin HEAD:main >"$log" 2>&1; then
	echo "selftest: ok   hook lets a passing push through"
else
	echo "selftest: FAIL hook blocked a push whose check passes; last lines:"
	tail -n 20 "$log" | sed 's/^/    | /'
	failures=$((failures + 1))
fi
before=$(git --git-dir="$work/remote.git" rev-parse main 2>/dev/null || echo none)

echo "selftest: hook, a push with a failing check must be blocked"
mkdir -p internal/zzselftest
cat >internal/zzselftest/zz_test.go <<'EOF'
package zzselftest

import "testing"

func TestDeliberateFailure(t *testing.T) {
	t.Fatal("selftest: deliberate failure")
}
EOF
git add -A
git commit -q -m "selftest: failing test"
if git push origin HEAD:main >"$log" 2>&1; then
	echo "selftest: FAIL hook let a push with a failing check through"
	failures=$((failures + 1))
else
	after=$(git --git-dir="$work/remote.git" rev-parse main 2>/dev/null || echo none)
	if [ "$before" = "$after" ] && grep -q "push blocked" "$log"; then
		echo "selftest: ok   hook blocked the push; the remote is unchanged:"
		grep -E "^FAIL \[|^pre-push:|failed to push" "$log" | sed 's/^/    | /'
	else
		echo "selftest: FAIL push was rejected, but not by the hook; last lines:"
		tail -n 20 "$log" | sed 's/^/    | /'
		failures=$((failures + 1))
	fi
fi

if [ "$failures" -ne 0 ]; then
	echo "selftest: $failures case(s) failed"
	exit 1
fi
echo "selftest: all cases passed"
