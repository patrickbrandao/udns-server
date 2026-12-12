# Local verification of udns-server (specs/002, "Verificação"; D-0033).
#
#   make tools       install the pinned tools into .tools/ (nothing outside the repository)
#   make hooks       enable the Git hooks in .githooks/ (pre-push runs `make check`)
#   make check       everything that must pass before sending to main
#   make check-full  check plus comparison, long fuzzing, load and network faults (later phases)
#
# `make check` runs, in order, and stops at the first failing step with a line
# "FAIL [step] ...":
#
#   fmt          gofmt on every Go file Git would version
#   web-format   npm run format:check   (Prettier)            only if web/package.json exists
#   lint         golangci-lint, configured in .golangci.yml
#   web-lint     npm run lint           (ESLint)              only if web/package.json exists
#   web-types    npm run typecheck      (tsc --noEmit)        only if web/package.json exists
#   web-build    npm run build, output in web/dist/           only if web/package.json exists;
#                before the Go steps, since the Go package web/ embeds web/dist/
#   test         go test -race on every package, with a coverage profile
#   coverage     minimum per package: 90% for internal/{dns,dnssec,server,store,sync,auth}, 70% for the rest
#   web-test     npm run test:coverage, then at least 70% of statements in
#                web/coverage/coverage-summary.json (istanbul "json-summary")
#   vuln         govulncheck on every package
#   web-audit    npm audit (any severity fails)                only if web/package.json exists
#   secrets      gitleaks on the files Git would version and on the Git history
#   build        Linux amd64 and arm64 binaries in bin/
#
# Scripts that web/package.json must define, used above: format:check, lint, typecheck,
# test:coverage and build. Dependencies are installed with `npm ci` when node_modules is
# missing or older than package-lock.json. npm ci runs with install scripts enabled: the
# postinstall of web/ writes web/node_modules/go.mod, which keeps Go files shipped inside
# npm packages out of `./...`.
#
# govulncheck and npm audit query their vulnerability databases over the network.

SHELL := /bin/sh
.DEFAULT_GOAL := help

GO   ?= go
NPM  ?= npm
NODE ?= node

ROOT      := $(CURDIR)
TOOLS_DIR ?= $(ROOT)/.tools
CACHE_DIR := $(ROOT)/.cache/check
BIN_DIR   := $(ROOT)/bin
WEB_DIR   := $(ROOT)/web

# Pinned tool versions. Changing a version makes `make tools` install it again.
GOLANGCI_LINT_VERSION := v2.16.0
GOVULNCHECK_VERSION   := v1.11.0
GITLEAKS_VERSION      := v8.30.1

GOLANGCI_LINT := $(TOOLS_DIR)/golangci-lint-$(GOLANGCI_LINT_VERSION)/golangci-lint
GOVULNCHECK   := $(TOOLS_DIR)/govulncheck-$(GOVULNCHECK_VERSION)/govulncheck
GITLEAKS      := $(TOOLS_DIR)/gitleaks-$(GITLEAKS_VERSION)/gitleaks
TOOLS         := $(GOLANGCI_LINT) $(GOVULNCHECK) $(GITLEAKS)

BUILD_PLATFORMS := linux/amd64 linux/arm64
COVER_PROFILE   := $(CACHE_DIR)/coverage.out

# The web steps run only when the interface project exists.
HAS_WEB := $(wildcard $(WEB_DIR)/package.json)

# banner prints the name of a step; fail prints the failing step and a hint, then stops.
# Arguments must not contain commas or double quotes.
banner = printf '\n==> %s\n' '$(1)'
fail   = { printf '\nFAIL [%s] %s\n' "$(1)" "$(2)" >&2; exit 1; }

# go_files lists the Go files Git would version (tracked or new, not ignored, not deleted).
go_files = git ls-files -z --cached --others --exclude-standard -- '*.go' | \
	xargs -0 sh -c 'for f do [ -f "$$f" ] && printf "%s\n" "$$f"; done; exit 0' sh

# The steps of check run one at a time, in the listed order, even with make -j.
.NOTPARALLEL:

.PHONY: help tools hooks check check-full check-selftest clean \
	fmt fmt-fix lint test coverage vuln secrets build \
	web-deps web-format web-lint web-types web-test web-audit web-build

help:
	@printf '%s\n' \
		'make tools           install the pinned tools into .tools/' \
		'make hooks           enable the pre-push hook (runs make check)' \
		'make check           full local verification, required before sending to main' \
		'make check-full      check plus the long tests (end of each phase)' \
		'make check-selftest  prove that make check and the hook fail on known defects' \
		'make fmt-fix         format the Go files with gofmt' \
		'make clean           remove build and coverage output'

# --- Tools ---------------------------------------------------------------------------

tools: $(TOOLS)
	@if [ -n "$(HAS_WEB)" ]; then $(MAKE) --no-print-directory web-deps; fi
	@echo "tools: installed in $(TOOLS_DIR)"

$(GOLANGCI_LINT):
	GOBIN=$(@D) $(GO) install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)

$(GOVULNCHECK):
	GOBIN=$(@D) $(GO) install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)

$(GITLEAKS):
	GOBIN=$(@D) $(GO) install github.com/zricethezav/gitleaks/v8@$(GITLEAKS_VERSION)

hooks:
	@git config core.hooksPath .githooks
	@echo "hooks: enabled from .githooks/ (pre-push runs make check; bypass only with git push --no-verify)"

# --- Verification --------------------------------------------------------------------

check: fmt web-format lint web-lint web-types web-build test coverage web-test vuln web-audit secrets build
	@printf '\ncheck: all steps passed\n'

# Comparison with other DNS servers, long fuzzing, load and network faults join this
# target in the phases that create them (specs/PLAN.md).
check-full: check
	@printf '\ncheck-full: all steps passed\n'

# Proves, on a scratch copy of the repository, that each defect class makes
# `make check` fail and that the pre-push hook blocks the push. Slow: about one
# `make check` per case.
check-selftest: $(TOOLS)
	@sh $(ROOT)/test/check/selftest.sh

fmt:
	@$(call banner,fmt: gofmt)
	@gofmt="$$($(GO) env GOROOT)/bin/gofmt"; \
		files="$$($(go_files))"; \
		[ -z "$$files" ] && exit 0; \
		out="$$(printf '%s\n' "$$files" | xargs "$$gofmt" -l)" || $(call fail,fmt,gofmt could not parse the files above); \
		if [ -n "$$out" ]; then \
			printf '%s\n' "$$out"; \
			$(call fail,fmt,the Go files above are not formatted; run make fmt-fix); \
		fi

fmt-fix:
	@gofmt="$$($(GO) env GOROOT)/bin/gofmt"; $(go_files) | xargs "$$gofmt" -w

lint: $(GOLANGCI_LINT)
	@$(call banner,lint: golangci-lint $(GOLANGCI_LINT_VERSION))
	@$(GOLANGCI_LINT) run ./... || $(call fail,lint,golangci-lint reported the problems above)

test:
	@$(call banner,test: go test -race)
	@mkdir -p $(CACHE_DIR)
	@rm -f $(COVER_PROFILE)
	@$(GO) test -race -shuffle=on -covermode=atomic -coverprofile=$(COVER_PROFILE) ./... || \
		$(call fail,test,tests failed; see the output above)

coverage:
	@$(call banner,coverage: minimum per package)
	@sh $(ROOT)/scripts/check-coverage.sh $(COVER_PROFILE) "$$($(GO) list -m)" || \
		$(call fail,coverage,coverage below the minimum of specs/002)

vuln: $(GOVULNCHECK)
	@$(call banner,vuln: govulncheck $(GOVULNCHECK_VERSION))
	@$(GOVULNCHECK) ./... || $(call fail,vuln,govulncheck found known vulnerabilities or could not run)

secrets: $(GITLEAKS)
	@$(call banner,secrets: gitleaks $(GITLEAKS_VERSION))
	@sh $(ROOT)/scripts/check-secrets.sh $(GITLEAKS) || $(call fail,secrets,possible secret found or scan failed)

build:
	@$(call banner,build: $(BUILD_PLATFORMS))
	@for p in $(BUILD_PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; \
		echo "build: $$os/$$arch"; \
		mkdir -p $(BIN_DIR)/$$os-$$arch; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch $(GO) build -trimpath -o $(BIN_DIR)/$$os-$$arch/ ./... || \
			$(call fail,build,compilation failed for $$os/$$arch); \
	done

clean:
	rm -rf $(CACHE_DIR) $(BIN_DIR)

# --- Web interface (only when web/package.json exists) -------------------------------

web-deps:
	@if [ -n "$(HAS_WEB)" ]; then \
		if [ ! -f $(WEB_DIR)/node_modules/.package-lock.json ] || \
			[ $(WEB_DIR)/package-lock.json -nt $(WEB_DIR)/node_modules/.package-lock.json ]; then \
			$(call banner,web-deps: npm ci); \
			cd $(WEB_DIR) && $(NPM) ci || $(call fail,web-deps,npm ci failed); \
		fi; \
	fi

web-format: web-deps
	@if [ -n "$(HAS_WEB)" ]; then \
		$(call banner,web-format: npm run format:check); \
		cd $(WEB_DIR) && $(NPM) run format:check || \
			$(call fail,web-format,files not formatted by Prettier; run npm run format in web/); \
	fi

web-lint: web-deps
	@if [ -n "$(HAS_WEB)" ]; then \
		$(call banner,web-lint: npm run lint); \
		cd $(WEB_DIR) && $(NPM) run lint || $(call fail,web-lint,ESLint reported the problems above); \
	fi

web-types: web-deps
	@if [ -n "$(HAS_WEB)" ]; then \
		$(call banner,web-types: npm run typecheck); \
		cd $(WEB_DIR) && $(NPM) run typecheck || $(call fail,web-types,tsc reported type errors); \
	fi

web-test: web-deps
	@if [ -n "$(HAS_WEB)" ]; then \
		$(call banner,web-test: npm run test:coverage); \
		rm -f $(WEB_DIR)/coverage/coverage-summary.json; \
		(cd $(WEB_DIR) && $(NPM) run test:coverage) || $(call fail,web-test,interface tests failed); \
		$(NODE) $(ROOT)/scripts/check-web-coverage.mjs $(WEB_DIR)/coverage/coverage-summary.json || \
			$(call fail,web-test,interface coverage below the minimum of specs/002); \
	fi

web-audit: web-deps
	@if [ -n "$(HAS_WEB)" ]; then \
		$(call banner,web-audit: npm audit); \
		cd $(WEB_DIR) && $(NPM) audit --audit-level=low || \
			$(call fail,web-audit,npm audit found known vulnerabilities or could not run); \
	fi

web-build: web-deps
	@if [ -n "$(HAS_WEB)" ]; then \
		$(call banner,web-build: npm run build); \
		cd $(WEB_DIR) && $(NPM) run build || $(call fail,web-build,interface build failed); \
	fi
