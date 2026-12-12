#!/bin/sh
# Proves that `make check` and `make check-full` fail, with a clear message, for each
# defect class they must catch (tasks 002, 010 and 022), and that the pre-push hook checks
# exactly the pushed commits. The cases of the containers step are in
# test/check/selftest-containers.sh, which also runs alone.
#
# Usage: make check-selftest   (or: sh test/check/selftest.sh)
#
# Works on a scratch copy of the files Git would version, so the repository is never
# touched. Each case starts from a clean copy, injects one defect and expects the check
# to stop with "FAIL [<step>]". Needs what make check needs (Go, Node.js, Docker running,
# network) plus Google Chrome (or CHROME_PATH) for the browser case. The vulnerability
# cases download an old golang.org/x/crypto into the Go module cache. Slow: some cases run
# a whole make check or make check-full.
#
# SELFTEST_KEEP=1 keeps the scratch copy.
set -eu

root=$(git rev-parse --show-toplevel)
tools_dir=${TOOLS_DIR:-$root/.tools}
gitleaks=$tools_dir/gitleaks-$(sed -n 's/^GITLEAKS_VERSION *:= *//p' "$root/Makefile")/gitleaks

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
git config tag.gpgsign false
git add -A
git commit -q -m "selftest baseline"
base=$(git rev-parse HEAD)

failures=0
log=$work/check.log

# run_target <target> runs make <target> in the copy, with the repository tools.
run_target() {
	make --no-print-directory TOOLS_DIR="$tools_dir" "$1" >"$log" 2>&1
}

reset_copy() {
	git checkout -q main 2>/dev/null || true
	git reset -q --hard "$base"
	git clean -q -fd
}

ok() {
	echo "selftest: ok   $1"
}

bad() {
	echo "selftest: FAIL $1"
	failures=$((failures + 1))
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
	elif ! grep -q "^FAIL \[$step\]" "$log"; then
		bad "$name: make $target failed, but not at [$step]; last lines:"
		tail -n 25 "$log" | sed 's/^/    | /'
	elif [ -n "$text" ] && ! grep -q -- "$text" "$log"; then
		bad "$name: make $target failed at [$step], but the output lacks \"$text\"; last lines:"
		tail -n 25 "$log" | sed 's/^/    | /'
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

echo "selftest: baseline, make check must pass on the unchanged copy"
if ! run_target check; then
	echo "selftest: the baseline fails; fix make check first. Last lines:"
	tail -n 30 "$log" | sed 's/^/    | /'
	exit 1
fi
ok "baseline passes"

# --- Formatting -----------------------------------------------------------------------
mkdir -p internal/zzselftest
printf 'package zzselftest\n\n// F is badly formatted.\nfunc   F( ) int { return 1 }\n' >internal/zzselftest/fmt.go
expect_fail "formatting" fmt

# --- go.mod not tidy (task 010, item 10) -------------------------------------------------
# The module still imports go.yaml.in/yaml/v4, whose requirement is removed.
sed '/go.yaml.in\/yaml\/v4/d' go.mod >go.mod.new && mv go.mod.new go.mod
expect_fail "go.mod not tidy" tidy

# --- Compilation error only on linux/arm64, in a package that no main imports (item 2) --
mkdir -p internal/zzselftest
cat >internal/zzselftest/doc.go <<'EOF'
// Package zzselftest holds defects injected by test/check/selftest.sh.
package zzselftest
EOF
cat >internal/zzselftest/arm64.go <<'EOF'
//go:build linux && arm64

package zzselftest

// Broken does not compile.
func Broken() int { return undefinedSymbol }
EOF
expect_fail "compilation error only on linux/arm64" compile "linux/arm64"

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

# --- Lint: the same defect in a file built only on Linux (item 4) ----------------------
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

# --- Lint: the exceptions removed by task 010 stay removed (item 6) ---------------------
# errorlint (%v on an error), gosec G101 in a test and gosec G304 in internal/config.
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
	bad "lint exceptions: not every finding was reported at [lint]; last lines:"
	tail -n 25 "$log" | sed 's/^/    | /'
fi
reset_copy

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

# --- A test that fails only on Linux (item 4) ------------------------------------------
mkdir -p internal/zzselftest
cat >internal/zzselftest/doc.go <<'EOF'
// Package zzselftest holds defects injected by test/check/selftest.sh.
package zzselftest
EOF
cat >internal/zzselftest/zz_linux_test.go <<'EOF'
package zzselftest

import "testing"

func TestDeliberateFailureOnLinux(t *testing.T) {
	t.Fatal("selftest: deliberate failure on Linux")
}
EOF
expect_fail "test that fails only on Linux" test-linux "deliberate failure on Linux"

# --- Docker not running (item 4): the Linux tests fail, they are not skipped -----------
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
	bad "Docker not running: make check did not fail with the expected message; last lines:"
	tail -n 20 "$log" | sed 's/^/    | /'
fi
reset_copy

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

# --- Coverage: a file built only on Linux, without tests (item 4) ----------------------
# On this machine the package is 100% covered; on Linux, sock_linux.go adds statements
# that no test runs.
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

# --- Coverage: a package whose files all build only on Linux, without tests (item 4) ---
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

# --- Budget of the first access not checked (item 8) ------------------------------------
# The budget test skips itself when the interface is built: it never runs.
sed 's/if !Built() {/if Built() {/' web/budget_test.go >web/budget_test.go.new && mv web/budget_test.go.new web/budget_test.go
expect_fail "first-access budget skipped" web-budget "did not run"

# --- npm install scripts never run (item 9) ---------------------------------------------
# A postinstall script in web/package.json would create a file; make check installs the
# dependencies with --ignore-scripts.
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
	bad "npm install scripts: make web-deps failed; last lines:"
	tail -n 20 "$log" | sed 's/^/    | /'
elif [ -e web/postinstall-ran ]; then
	bad "npm install scripts: make web-deps ran the postinstall script"
elif ! grep -q "npm ci --ignore-scripts" "$log"; then
	bad "npm install scripts: make web-deps did not run npm ci --ignore-scripts; output:"
	sed 's/^/    | /' "$log"
else
	ok "npm install scripts: make web-deps installed the dependencies without running postinstall"
fi
reset_copy

# --- Known vulnerability, reached ---------------------------------------------------------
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
if ! { go get golang.org/x/crypto@v0.30.0 && go mod tidy; } >"$log" 2>&1; then
	bad "known vulnerability: could not download golang.org/x/crypto@v0.30.0:"
	sed 's/^/    | /' "$log"
	reset_copy
else
	expect_fail "known vulnerability" vuln
fi

# --- Known vulnerability in an imported package, not reached (item 5) -------------------
# make check passes (no vulnerable symbol is reached); make check-full fails.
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

# --- Secret ---------------------------------------------------------------------------
# The token is generated at run time, so no secret is stored in the repository.
token="ghp_$(rand 36)"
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

# --- The allowlist of scripts/gitleaks.toml is narrow (item 1) ---------------------------
# Each token contains, or is, one of the test vectors of the allowlist and must still be
# reported. The values are built at run time, so the repository holds no secret. Each
# case runs scripts/check-secrets.sh directly (the step [secrets] of make check).
# expect_leak <case> <rule> <file> <content>
expect_leak() {
	name=$1
	rule=$2
	file=$3
	mkdir -p "$(dirname "$file")"
	printf '%s\n' "$4" >"$file"
	if sh scripts/check-secrets.sh "$gitleaks" >"$log" 2>&1; then
		bad "allowlist, $name: gitleaks did not report $file"
	elif grep -q "RuleID:[[:space:]]*$rule" "$log"; then
		ok "allowlist, $name: reported by the rule $rule"
	else
		bad "allowlist, $name: gitleaks failed, but not with the rule $rule; last lines:"
		tail -n 20 "$log" | sed 's/^/    | /'
	fi
	reset_copy
}
count=0123456789abcdef
back=fedcba9876543210
b64=AAECAwQFBgcICQoL
expect_leak "GitHub token starting with $count" github-pat deploy/token.env \
	"GITHUB_TOKEN=ghp_$count$(rand 20)"
pem="OPENSSH PRIVATE KEY"
expect_leak "OpenSSH private key with $count in a line" private-key deploy/id_selftest \
	"$(printf -- '-----BEGIN %s-----\nb3BlbnNzaC1rZXktdjEAAAAA%s%s\n%s\n-----END %s-----' \
		"$pem" "$count" "$(rand 40)" "$(rand 70)" "$pem")"
expect_leak "hex key ending with $back" generic-api-key deploy/hex.env \
	"secret_key = \"$(randhex 32)$back\""
expect_leak "base64 key starting with $b64" generic-api-key deploy/b64.yaml \
	"api_secret = \"$b64$(rand 24)\""
expect_leak "password ending with $back" generic-api-key deploy/password.yaml \
	"password = \"Prod-$(rand 12)-$back\""
expect_leak "test file, value longer than the allowed one" generic-api-key internal/zzselftest/key_test.go \
	"$(printf 'package zzselftest\n\nconst apiKey = "%s%s-%s"' "$back" "$back" "$(rand 16)")"
expect_leak "allowed value outside a test file" generic-api-key internal/zzselftest/key.go \
	"$(printf 'package zzselftest\n\nconst apiKey = "%s%s-previous"' "$back" "$back")"

# --- Browser test (item 7) ---------------------------------------------------------------
# An inline script, which the content security policy blocks, fails the browser test only.
# Written as Prettier formats it, so that make check passes and only the browser sees it.
awk '/^  <\/head>/ { print "    <script>"; print "      document.title = \"selftest\";"; print "    </script>" } { print }' \
	web/index.html >web/index.html.new && mv web/index.html.new web/index.html
expect_fail_in check-full "browser test" web-browser "CSP violation"

# --- pre-push hook (item 3) ---------------------------------------------------------------
export TOOLS_DIR="$tools_dir"
git init -q --bare "$work/remote.git"
git remote add origin "$work/remote.git"
make --no-print-directory hooks >/dev/null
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
	if git push "$@" >"$log" 2>&1; then
		bad "hook, $name: the push went through"
	elif [ "$(remote_main)" != "$before" ]; then
		bad "hook, $name: the push failed, but the remote main changed"
	elif ! grep -q "push blocked" "$log" || ! grep -q -- "$text" "$log"; then
		bad "hook, $name: the push failed, but not as expected; last lines:"
		tail -n 20 "$log" | sed 's/^/    | /'
	else
		ok "hook, $name: push blocked, remote unchanged:"
		grep -E "^FAIL \[|^pre-push:" "$log" | cut -c1-200 | sed 's/^/    | /'
	fi
}

echo "selftest: hook, a push with a passing check must go through"
if git push -q origin HEAD:main >"$log" 2>&1 && [ "$(remote_main)" = "$base" ] &&
	grep -q "clean copy of the commit" "$log"; then
	ok "hook lets a passing push through, after make check on a clean copy"
else
	bad "hook blocked a push whose check passes; last lines:"
	tail -n 20 "$log" | sed 's/^/    | /'
fi
git fetch -q origin

echo "selftest: hook, a failing HEAD must be blocked"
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
expect_blocked "failing HEAD" "FAIL \[test\]" origin HEAD:main
reset_copy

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

echo "selftest: hook, pushing a broken commit that is not HEAD must be blocked"
git checkout -q -b bad
mkdir -p internal/zzselftest deploy
cat >internal/zzselftest/zz_test.go <<'EOF'
package zzselftest

import "testing"

func TestDeliberateFailure(t *testing.T) {
	t.Fatal("selftest: deliberate failure")
}
EOF
printf 'GITHUB_TOKEN=%s\n' "$token" >deploy/selftest.env
git add -A
git commit -q -m "selftest: failing test and secret"
git checkout -q main
expect_blocked "broken commit that is not HEAD (bad:main)" "FAIL \[" origin bad:main

echo "selftest: hook, a tag on a commit that is not in main must be checked"
git tag selftest-bad bad
expect_blocked "tag on an unchecked commit" "FAIL \[" origin selftest-bad
if git --git-dir="$work/remote.git" rev-parse --verify --quiet refs/tags/selftest-bad >/dev/null; then
	bad "hook, tag on an unchecked commit: the tag reached the remote"
fi

echo "selftest: hook, a tag on a commit already in main goes through without a new check"
git tag v0.0.0-selftest "$base"
if git push origin v0.0.0-selftest >"$log" 2>&1 &&
	git --git-dir="$work/remote.git" rev-parse --verify --quiet refs/tags/v0.0.0-selftest >/dev/null &&
	grep -q "already in origin/main" "$log" && ! grep -q "running make check" "$log"; then
	ok "hook, tag on a commit already in main: pushed without a new check"
else
	bad "hook, tag on a commit already in main: unexpected result; last lines:"
	tail -n 20 "$log" | sed 's/^/    | /'
fi

echo "selftest: hook, rewriting or deleting main must be blocked"
orphan=$(git commit-tree "$base^{tree}" -m "selftest: rewritten history")
expect_blocked "forced push that rewrites main" "rewrites the history" --force origin "$orphan:refs/heads/main"
expect_blocked "deleting main" "deleting refs/heads/main" origin :main

echo "selftest: hook, deleting another branch goes through"
git --git-dir="$work/remote.git" update-ref refs/heads/selftest-other "$base"
if git push origin :selftest-other >"$log" 2>&1 &&
	! git --git-dir="$work/remote.git" rev-parse --verify --quiet refs/heads/selftest-other >/dev/null; then
	ok "hook, deleting another branch: allowed"
else
	bad "hook, deleting another branch: unexpected result; last lines:"
	tail -n 20 "$log" | sed 's/^/    | /'
fi
reset_copy

# --- Containers step of make check-full (task 022) -----------------------------------------
# Its cases work on a scratch copy of their own; see test/check/selftest-containers.sh.
echo "selftest: containers step"
if ! sh "$root/test/check/selftest-containers.sh"; then
	bad "containers step: see the cases above"
fi

if [ "$failures" -ne 0 ]; then
	echo "selftest: $failures case(s) failed"
	exit 1
fi
echo "selftest: all cases passed"
