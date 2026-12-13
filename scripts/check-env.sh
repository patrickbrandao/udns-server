#!/bin/sh
# Runs a command with only the environment variables that `make check` needs (tasks 046 and
# 052):
#
#   sh scripts/check-env.sh <command> [arguments...]
#
# Used by the Makefile, for scripts/check-steps.sh (the make that runs the steps of
# `make check` and `make check-full`) and for scripts/check-make-args.sh. Every other variable
# of the environment is dropped, so none can change what a step runs or make it pass without
# running: GOFLAGS (-skip=... or -exec=... runs no test and go test still says ok; -tags=...),
# GOENV, GOROOT, GOTOOLCHAIN, GOPATH, GOMODCACHE and GOCACHE (the modules are in the
# default folder of HOME, and scripts/check-cache.sh chooses the build cache), GOVULNDB,
# CGO_ENABLED, NODE_OPTIONS, npm_config_* (script-shell, dry-run...), GITLEAKS_*,
# GOLANGCI_LINT_*, DOCKER_CONFIG and BUILDX_* (CLI plugins and builders), COMPOSE_*,
# GIT_* (another repository, index or configuration), SSL_CERT_*,
# NODE_EXTRA_CA_CERTS, UDNS_*, MAKEFLAGS and the rest of make, TOOLS_DIR, SHELLOPTS and
# BASH_FUNC_* (options and functions that bash, the /bin/sh of macOS, reads from the
# environment) and any other.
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
# GOWORK=off is added: the go command looks for a go.work file in every folder above, and one
# that Git ignores, at the root of the repository, would reach the clean copy of the pre-push
# hook, in .cache/ (task 060). The module uses no workspace (D-0053).
# The pre-push hook keeps the same list (a case of test/check/selftest.sh compares them).
#
# This script starts with the environment of whoever runs make, so it uses only what no
# variable of that environment can replace: the special built-ins set, exec and exit (bash
# never takes a function for them), parameter expansion, and /usr/bin/env by its full path
# (a function exported as BASH_FUNC_env%% would replace a plain `env`). A variable that stops
# the shell from running anything (SHELLOPTS=noexec) makes it run nothing at all, and the
# Makefile then refuses the missing answer.
#
# A fake program in PATH, or configuration files in HOME (~/.docker, ~/.npmrc, the Git
# configuration), are not checked: like `make -f other.mk`, they are outside what this
# verification covers (D-0053).
set -eu

case $# in
0)
	echo "usage: $0 <command> [arguments...]" >&2
	exit 2
	;;
esac

exec /usr/bin/env -i \
	${PATH+"PATH=$PATH"} \
	${HOME+"HOME=$HOME"} \
	${TMPDIR+"TMPDIR=$TMPDIR"} \
	${USER+"USER=$USER"} \
	${LOGNAME+"LOGNAME=$LOGNAME"} \
	${TERM+"TERM=$TERM"} \
	${DOCKER_HOST+"DOCKER_HOST=$DOCKER_HOST"} \
	${DOCKER_CONTEXT+"DOCKER_CONTEXT=$DOCKER_CONTEXT"} \
	${DOCKER_CERT_PATH+"DOCKER_CERT_PATH=$DOCKER_CERT_PATH"} \
	${DOCKER_TLS_VERIFY+"DOCKER_TLS_VERIFY=$DOCKER_TLS_VERIFY"} \
	${HTTP_PROXY+"HTTP_PROXY=$HTTP_PROXY"} \
	${HTTPS_PROXY+"HTTPS_PROXY=$HTTPS_PROXY"} \
	${NO_PROXY+"NO_PROXY=$NO_PROXY"} \
	${http_proxy+"http_proxy=$http_proxy"} \
	${https_proxy+"https_proxy=$https_proxy"} \
	${no_proxy+"no_proxy=$no_proxy"} \
	${GOPROXY+"GOPROXY=$GOPROXY"} \
	${CHROME_PATH+"CHROME_PATH=$CHROME_PATH"} \
	GOENV=off GOWORK=off "$@"
