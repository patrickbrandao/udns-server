#!/bin/sh
# Runs a command with only the environment variables that `make check` needs (task 046):
#
#   sh scripts/check-env.sh <command> [arguments...]
#
# Used by scripts/check-steps.sh, for the make that runs the steps of `make check` and
# `make check-full`, and by the pre-push hook, for its `make check`. Every other variable of
# the environment is dropped, so none can change what a step runs or make it pass without
# running: GOFLAGS (-skip=... or -exec=... runs no test and go test still says ok; -tags=...),
# GOENV, GOROOT, GOTOOLCHAIN, GOPATH, GOMODCACHE and GOCACHE (the default caches in HOME are
# used), GOVULNDB, CGO_ENABLED, NODE_OPTIONS, npm_config_* (script-shell, dry-run...),
# GITLEAKS_*, GOLANGCI_LINT_*, DOCKER_CONFIG and BUILDX_* (CLI plugins and builders),
# COMPOSE_*, GIT_* (another repository or index), SSL_CERT_*, NODE_EXTRA_CA_CERTS, UDNS_*,
# MAKEFLAGS and the rest of make, TOOLS_DIR and any other.
#
# Kept, when set, because they only say where things are or how to reach the network, and
# none can make a step pass without running it:
#   PATH, HOME, TMPDIR, USER, LOGNAME, TERM   the programs, the home folder (Docker context,
#                                             caches), temporary files, the user, the output
#   DOCKER_HOST, DOCKER_CONTEXT,              which Docker engine runs the Linux tests and the
#   DOCKER_CERT_PATH, DOCKER_TLS_VERIFY       image build, and how to reach it
#   HTTP_PROXY, HTTPS_PROXY, NO_PROXY (also   how to reach the network; TLS is still verified
#   in lower case), GOPROXY                   with the system roots, and go.sum and the
#                                             checksum database still verify every module
#   CHROME_PATH                               the browser of the step web-browser (check-full)
# GOENV=off is added: the go env file of the user (go env -w) is not read either, so it
# cannot set GOFLAGS. The settings of the Go toolchain itself ($GOROOT/go.env) still apply.
#
# A fake program in PATH, or configuration files in HOME (~/.docker, ~/.npmrc, the Git
# configuration), are not checked: like `make -f other.mk`, they are outside what this
# verification covers.
set -eu

if [ "$#" -lt 1 ]; then
	echo "usage: $0 <command> [arguments...]" >&2
	exit 2
fi

keep="PATH HOME TMPDIR USER LOGNAME TERM DOCKER_HOST DOCKER_CONTEXT DOCKER_CERT_PATH DOCKER_TLS_VERIFY
HTTP_PROXY HTTPS_PROXY NO_PROXY http_proxy https_proxy no_proxy GOPROXY CHROME_PATH"

for name in $keep; do
	if eval "[ -n \"\${$name+set}\" ]"; then
		eval "value=\$$name"
		set -- "$name=$value" "$@"
	fi
done
exec env -i GOENV=off "$@"
