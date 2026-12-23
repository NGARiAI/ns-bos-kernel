# Developer entry points. The CI workflow calls these same targets, so a green
# `make ci` here means the same checks pass on GitHub.
#
#   make check   fast loop: lint and tests
#   make ci      the CI checks on this Python (needs bubblewrap and network)

SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c

VENV         ?= .venv
PYTHON       ?= $(VENV)/bin/python
SRC          := core/kernel core/console scripts tests setup.py conftest.py
RUNTIME_LOCK := core/kernel/requirements.txt
CONSOLE_LOCK := core/console/requirements.txt
# The console's web UI: sources, lock and the directory its build fills.
UI_DIR       := ui/console
UI_LOCK      := $(UI_DIR)/package-lock.json
UI_OUT       := packaging/console-ui
# The console's own venv: its tests start the console process with this
# interpreter, which holds the console lock and nothing of the kernel's.
CONSOLE_VENV ?= .venv-console
FIPS_PYTHON  ?= $(PYTHON)
CONSOLE_ENV  := NGARI_CONSOLE_PYTHON=$(abspath $(CONSOLE_VENV))/bin/python NGARI_REQUIRE_CONSOLE_VENV=1
DEV_LOCK     := core/kernel/requirements-dev.txt
# The browser tests use the Chromium build Playwright pins, kept in a directory
# of its own (no system-wide install). PW_ARGS=--with-deps also installs the
# OS libraries that Chromium needs (apt, root or sudo); CI sets it.
PW_BROWSERS  ?= $(or $(XDG_CACHE_HOME),$(HOME)/.cache)/ngari-playwright
PW_ARGS      ?=
PW_UNVERIFIED ?=
# What the install leaves (x86_64 Linux), recorded on first download from
# cdn.playwright.dev: one SHA-256 over every file of the headless shell tree
# (sorted by path, byte order) and the SHA-256 of the ffmpeg program, for the
# revisions the locked Playwright pins. A Playwright update that moves a
# revision fails the check until they are recorded again (CI.md, Browser
# tests). PW_UNVERIFIED=1 runs on a machine that has no recorded values.
PW_SHELL_REV         := 1255
PW_FFMPEG_REV        := 1013
PW_SHELL_TREE_SHA256 := 10cb984f0c3c429716e30b61ccb0637f50bc80563e38a626a2d1f2dd0fe04af1
PW_FFMPEG_SHA256     := e829f7f8c497178109f4a388247b778a86637bf075d7bba5834c797a9d61a269
COV_FLOOR    ?= 92
OFFLINE_KIT_OUT ?= dist/offline-kit
BIN          := $(if $(findstring /,$(PYTHON)),$(dir $(PYTHON)),)
ZIZMOR_FLAGS ?= --offline
# The semgrep engine is not in the locks (CI.md, Semgrep). `make semgrep` runs
# one that is installed, with its network features off.
SEMGREP      ?= semgrep
SEMGREP_ENV  := SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0

# actionlint is a Go binary, so it is fetched from the release page and
# checked against the published sha256 (Linux only).
ACTIONLINT_VERSION      := 1.7.12
ACTIONLINT_SHA256_amd64 := 8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8
ACTIONLINT_SHA256_arm64 := 325e971b6ba9bfa504672e29be93c24981eeb1c07576d730e9f7c8805afff0c6
GO_ARCH                 := $(shell uname -m | sed -e 's/x86_64/amd64/' -e 's/aarch64/arm64/')
ACTIONLINT              := .tools/actionlint-$(ACTIONLINT_VERSION)

# The test files that skip unless they run as root: they make cgroups, set the
# append-only flag, give files to other users and run processes as them.
ROOT_TESTS := \
    tests/test_api_service.py \
    tests/test_audit_append_only.py \
    tests/test_audit_export.py \
    tests/test_console_api.py \
    tests/test_console_api_load.py \
    tests/test_console_process.py \
    tests/test_console_unit.py \
    tests/test_gateway_proxy.py \
    tests/test_gateway_service.py \
    tests/test_inference.py \
    tests/test_offline_kit.py \
    tests/test_passphrase_provider.py \
    tests/test_posture.py \
    tests/test_recovery.py \
    tests/test_sandbox_boundary.py \
    tests/test_sandbox_run_limits.py \
    tests/test_sandbox_run_module.py \
    tests/test_tpm_first_start.py

# Locally, targets build .venv from the hash-pinned locks on first use. CI
# passes PYTHON=python after installing the same locks itself.
ifeq ($(PYTHON),$(VENV)/bin/python)
ENV := $(VENV)/.locked
endif

.DEFAULT_GOAL := help
.PHONY: help ui ui-check ui-audit venv console-venv test-console-fips browser browser-verify check lint lint-workflows lint-shell fmt test test-root cov test-sandbox bandit semgrep audit sbom sbom-check \
	build repro smoke verify-release offline-kit offline-kit-e2e trace controls walkthrough ci lock lock-console lock-dev clean

help: ## List the targets
	@awk -F':.*## ' '/^[a-zA-Z_-]+:.*## /{printf "  %-13s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

$(VENV)/.locked: $(RUNTIME_LOCK) $(DEV_LOCK)
	python3 -m venv $(VENV)
	$(VENV)/bin/python -m pip install --quiet --disable-pip-version-check \
	    --require-hashes -r $(RUNTIME_LOCK) -r $(DEV_LOCK)
	@touch $@

venv: $(VENV)/.locked ## Create .venv from the hash-pinned locks

# The venv is made again when its lock is newer than its stamp or when the
# stamp names another interpreter than the system python3.
console-venv: ## Create .venv-console from the console's lock (wheels only)
	@want="$$(python3 -c 'import sys; print(sys.version)')"; \
	if [ ! -f $(CONSOLE_VENV)/.locked ] || [ "$$(cat $(CONSOLE_VENV)/.python 2>/dev/null)" != "$$want" ] \
	    || [ $(CONSOLE_LOCK) -nt $(CONSOLE_VENV)/.locked ]; then \
	  set -e; \
	  python3 -m venv --clear $(CONSOLE_VENV); \
	  $(CONSOLE_VENV)/bin/python -m pip install --quiet --disable-pip-version-check \
	      --require-hashes --only-binary :all: -r $(CONSOLE_LOCK); \
	  printf '%s\n' "$$want" > $(CONSOLE_VENV)/.python; \
	  touch $(CONSOLE_VENV)/.locked; \
	fi

check: lint test ## Lint and run the tests

lint: $(ENV) ## ruff check and format check
	$(PYTHON) -m ruff check $(SRC)
	$(PYTHON) -m ruff format --check $(SRC)

$(ACTIONLINT):
	mkdir -p .tools
	curl -fsSL -o .tools/actionlint.tar.gz https://github.com/rhysd/actionlint/releases/download/v$(ACTIONLINT_VERSION)/actionlint_$(ACTIONLINT_VERSION)_linux_$(GO_ARCH).tar.gz
	echo "$(ACTIONLINT_SHA256_$(GO_ARCH))  .tools/actionlint.tar.gz" | sha256sum -c -
	tar -xzf .tools/actionlint.tar.gz -C .tools actionlint
	mv .tools/actionlint $@
	rm -f .tools/actionlint.tar.gz

lint-shell: ## shellcheck on the shell scripts (needs shellcheck)
	shellcheck -S style install.sh

lint-workflows: $(ENV) $(ACTIONLINT) ## actionlint and zizmor on .github/workflows (Linux)
	$(ACTIONLINT)
	$(BIN)zizmor $(ZIZMOR_FLAGS) .github/workflows

fmt: $(ENV) ## Apply ruff formatting
	$(PYTHON) -m ruff format $(SRC)

test: $(ENV) console-venv ## Full test suite
	$(CONSOLE_ENV) $(PYTHON) -m pytest tests -q

# FIPS_ENV names a shell file that sets the provider variables. It is read in
# a subshell for this target only, with FIPS_PYTHON as the interpreter, and a
# test that finds no provider then fails instead of skipping.
test-console-fips: $(ENV) console-venv ## The console under the FIPS provider (skips unless OPENSSL_CONF and OPENSSL_MODULES name one; with FIPS_ENV=file a skip is a failure)
ifdef FIPS_ENV
	( . $(abspath $(FIPS_ENV)) && NGARI_REQUIRE_FIPS_ENV=1 $(CONSOLE_ENV) $(FIPS_PYTHON) -m pytest tests/test_console_fips.py -q -rs )
else
	$(CONSOLE_ENV) $(PYTHON) -m pytest tests/test_console_fips.py -q -rs
endif

# test-root builds nothing: it uses the console venv that `make cov` or
# `make console-venv` built as the user, and needs it. Root makes no file in
# the checkout: pytest's cache is off (-p no:cacheprovider) and bytecode goes
# to a prefix that cannot be written (PYTHONDONTWRITEBYTECODE would set
# sys.dont_write_bytecode, which a test of the offline kit's installer expects
# to find unset).
test-root: ## The tests that need root (cgroups, the append-only flag, other users' files and processes); run as root
	@[ "$$(id -u)" = 0 ] || { \
	    echo "test-root runs as root, for example: sudo make test-root PYTHON=$(PYTHON); the effective uid is $$(id -u)" >&2; exit 1; }
	NGARI_REQUIRE_BWRAP=1 NGARI_REQUIRE_TPM_SIM=1 NGARI_REQUIRE_PKCS11_SIM=1 PYTHONPYCACHEPREFIX=/dev/null \
	    $(CONSOLE_ENV) $(PYTHON) -m pytest -p no:cacheprovider $(ROOT_TESTS) -q -rs

# The tests skip without a browser; here a missing one fails. A `make test` or
# `make cov` run that has PLAYWRIGHT_BROWSERS_PATH set to a directory holding
# the installed build runs these tests too. Only the headless shell is
# installed: the tests launch nothing else.
browser: $(ENV) console-venv ## Install Chromium's headless shell under PW_BROWSERS, check its hashes, run the console browser tests
	PLAYWRIGHT_BROWSERS_PATH=$(abspath $(PW_BROWSERS)) $(PYTHON) -m playwright install $(PW_ARGS) --only-shell chromium
	$(MAKE) --no-print-directory browser-verify
	PW_UNVERIFIED=$(PW_UNVERIFIED) PLAYWRIGHT_BROWSERS_PATH=$(abspath $(PW_BROWSERS)) NGARI_REQUIRE_BROWSER=1 $(CONSOLE_ENV) \
	    $(PYTHON) -m pytest tests/test_console_browser.py -q

browser-verify: ## Check the installed browser files against the recorded SHA-256 values (x86_64 Linux; PW_UNVERIFIED=1 skips elsewhere)
	@$(PYTHON) -c 'import json, os, sys, playwright; \
	found = {b["name"]: b["revision"] for b in json.load(open(os.path.join(os.path.dirname(playwright.__file__), "driver", "package", "browsers.json")))["browsers"]}; \
	want = {"chromium-headless-shell": sys.argv[1], "ffmpeg": sys.argv[2]}; \
	bad = {k: (found.get(k), v) for k, v in want.items() if found.get(k) != v}; \
	sys.exit(f"Playwright pins other revisions than the recorded ones: {bad}" if bad else 0)' $(PW_SHELL_REV) $(PW_FFMPEG_REV)
	@if [ "$$(uname -m)" != x86_64 ]; then \
	  [ "$(PW_UNVERIFIED)" = 1 ] && { echo "no hashes recorded for $$(uname -m); not checked"; exit 0; }; \
	  echo "no hashes recorded for $$(uname -m); PW_UNVERIFIED=1 runs without the check"; exit 1; \
	fi; \
	d=$(abspath $(PW_BROWSERS)); \
	tree=$$(cd "$$d/chromium_headless_shell-$(PW_SHELL_REV)" && find chrome-headless-shell-linux64 -type f -print0 \
	    | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1); \
	[ "$$tree" = "$(PW_SHELL_TREE_SHA256)" ] || { echo "headless shell tree $$tree is not the recorded one"; exit 1; }; \
	echo "$(PW_FFMPEG_SHA256)  $$d/ffmpeg-$(PW_FFMPEG_REV)/ffmpeg-linux" | sha256sum --strict -c -

cov: $(ENV) console-venv ## Full test suite with a coverage report and a minimum (core/kernel; the console process runs in a child process)
	$(CONSOLE_ENV) $(PYTHON) -m pytest tests -q --cov=core/kernel \
	    --cov-report=term-missing:skip-covered --cov-fail-under=$(COV_FLOOR)

test-sandbox: $(ENV) ## Isolation tests; fail instead of skip if bubblewrap is unusable
	NGARI_REQUIRE_BWRAP=1 $(PYTHON) -m pytest tests/test_sandbox.py -q

zero-egress: $(ENV) ## Run the kernel on the host and in a network namespace with no network; it must stay home
	$(PYTHON) scripts/zero_egress.py --require-namespace

walkthrough: $(ENV) ## The whole story on this machine, one line a step; needs SoftHSM and bubblewrap (WORKDIR=dir)
	$(PYTHON) scripts/walkthrough.py $(if $(WORKDIR),--workdir "$(WORKDIR)")

crash-points: $(ENV) ## Stop every key command at each durable step; the store must start after
	NGARI_CRASH_POINTS=1 $(PYTHON) -m pytest tests/test_crash_points.py -q

bandit: $(ENV) ## Static security analysis
	$(PYTHON) -m bandit -q -r core/kernel core/console scripts -ll

semgrep: ## The project's own semgrep rules, with a semgrep you installed (not in make ci)
	@command -v $(SEMGREP) >/dev/null || { \
	    echo "semgrep is not installed. CI.md (Semgrep) says why the locks leave it out."; exit 2; }
	$(SEMGREP_ENV) $(SEMGREP) test .semgrep
	$(SEMGREP_ENV) $(SEMGREP) scan --config .semgrep/kernel.yml --metrics=off \
	    --disable-version-check --error core/kernel scripts

# The console's lock is audited on its own: it is installed in a venv of its
# own, so it may pin a package at another version than the kernel's lock does.
audit: $(ENV) ## Known-vulnerability scan of the runtime, console and dev locks (network)
	$(PYTHON) -m pip_audit -r $(RUNTIME_LOCK) -r $(DEV_LOCK)
	$(PYTHON) -m pip_audit -r $(CONSOLE_LOCK)

sbom: $(ENV) ## Regenerate sbom/ns-bos-kernel.spdx.json, sbom/ns-bos-console.spdx.json and sbom/ns-bos-console-ui.spdx.json
	$(PYTHON) scripts/sbom.py
	$(PYTHON) scripts/sbom.py --requirements $(CONSOLE_LOCK) --output sbom/ns-bos-console.spdx.json --name ns-bos-console
	$(PYTHON) scripts/sbom.py --npm-lock $(UI_LOCK) --output sbom/ns-bos-console-ui.spdx.json --name ns-bos-console-ui

sbom-check: $(ENV) ## Check that the runtime and console locks are fully pinned with hashes
	$(PYTHON) scripts/sbom.py --verify-requirements
	$(PYTHON) scripts/sbom.py --verify-requirements --requirements $(CONSOLE_LOCK)
	$(PYTHON) scripts/sbom.py --verify-requirements --npm-lock $(UI_LOCK)

# Node is not part of the Python checks: put it on PATH (and point
# npm_config_cache at a cache directory) before these three targets.
ui: ## Install the UI's packages from the lock (npm ci, no install scripts) and build into packaging/console-ui
	cd $(UI_DIR) && npm ci --ignore-scripts && npm run build

# The scratch directory is a fixed one under build/, emptied through Python.
UI_SCRATCH   := build/ui-check
UI_EMPTY     = python3 -c 'import shutil, sys; shutil.rmtree(sys.argv[1], ignore_errors=True)' $(UI_SCRATCH)

ui-check: ## Build the UI into build/ui-check and compare it with packaging/console-ui byte for byte (needs Node 22 or later)
	@command -v node >/dev/null 2>&1 && command -v npm >/dev/null 2>&1 && \
	node -e 'process.exit(Number(process.versions.node.split(".")[0]) >= 22 ? 0 : 1)' || { \
	  echo "ui-check needs node and npm on PATH, Node 22 or later. Install them, then run make ui to rebuild packaging/console-ui and make ui-check to compare it." >&2; exit 1; }
	@$(UI_EMPTY)
	@status=0; \
	( cd $(UI_DIR) && npm ci --ignore-scripts && NSBOS_UI_OUT="$(abspath $(UI_SCRATCH))" npm run build ) && \
	diff -r $(UI_SCRATCH) $(UI_OUT) || status=$$?; \
	$(UI_EMPTY); \
	if [ $$status -eq 0 ]; then echo "packaging/console-ui is what the sources build"; else echo "packaging/console-ui differs from what the sources build: run make ui and commit the result" >&2; fi; \
	exit $$status

ui-audit: ## Known-vulnerability scan of the UI's packages (network)
	cd $(UI_DIR) && npm audit --audit-level=low

build: $(ENV) ## Wheel, source tarball, SBOM and SHA256SUMS in dist/ (clean tree)
	rm -rf dist
	$(PYTHON) scripts/release.py build --outdir dist $(if $(ALLOW_DIRTY),--allow-dirty)

repro: $(ENV) ## Build the wheel twice and compare hashes
	$(PYTHON) scripts/release.py repro

smoke: $(ENV) ## Install a wheel in a fresh venv and start ns-bos (network; WHEEL=path)
	$(PYTHON) scripts/smoke_wheel.py $(WHEEL)

trace: ## Regenerate docs/validation/TRACE.md (Part 11) and CMMC_TRACE.md (CMMC Levels 1-3)
	$(PYTHON) scripts/trace.py
	$(PYTHON) scripts/cmmc_trace.py

offline-kit: $(ENV) ## Kit to install with no network: wheels, checksums, installer (network; RELEASE_DIR=dir KEY=file.pub ALLOW_DIRTY=1)
	rm -rf $(OFFLINE_KIT_OUT)
	$(PYTHON) scripts/offline_kit.py build --outdir $(OFFLINE_KIT_OUT) \
	    $(if $(RELEASE_DIR),--release-dir "$(RELEASE_DIR)") $(if $(KEY),--key "$(KEY)") \
	    $(if $(ALLOW_DIRTY),--allow-dirty)

offline-kit-e2e: $(ENV) ## Build a kit and install it with the network cut (needs network to build the kit)
	NGARI_OFFLINE_KIT=1 NGARI_REQUIRE_NETNS=1 $(PYTHON) -m pytest tests/test_offline_kit_e2e.py -q

controls: ## Regenerate docs/NIST_800_171.md, the SP 800-171 control map
	$(PYTHON) scripts/controls.py

verify-release: ## Check a downloaded release against its signed SHA256SUMS (DIR=path KEY=file.pub VERSION=X.Y.Z)
	$(if $(KEY),,$(error KEY= the release public key file is required))
	python3 scripts/release.py verify --dir "$(or $(DIR),.)" --key "$(KEY)" $(if $(VERSION),--version "$(VERSION)")

ci: export NGARI_REQUIRE_NODE := 1
ci: lint lint-shell lint-workflows ui-check cov test-console-fips test-sandbox crash-points zero-egress offline-kit-e2e bandit audit sbom-check repro smoke ## The CI checks, on this Python (not make build)

# Both locks are compiled for Python 3.10 and up, not for the Python that
# runs uv, so a package only an older supported Python needs is pinned too.
lock: ## Regenerate the runtime lock (needs uv); run make sbom after
	uv pip compile --universal --python-version 3.10 --generate-hashes \
	    --custom-compile-command "make lock" core/kernel/requirements.in -o $(RUNTIME_LOCK)

# A release is in the lock only when it is two weeks old: set LOCK_BEFORE to
# the day 14 days back (UTC date).
LOCK_BEFORE ?= $(shell date -u -d '14 days ago' +%Y-%m-%dT00:00:00Z)

lock-console: ## Regenerate the console's lock (needs uv); only releases 14 days old or older; run make sbom after
	uv pip compile --universal --python-version 3.10 --generate-hashes \
	    --exclude-newer $(LOCK_BEFORE) \
	    --custom-compile-command "make lock-console" core/console/requirements.in -o $(CONSOLE_LOCK)

# Extras stay in the names: pip older than 23.3, which Python 3.10 brings,
# does not match a requirement with an extra to a pin without one.
lock-dev: ## Regenerate the dev tool lock (needs uv); only releases 14 days old or older
	uv pip compile --universal --python-version 3.10 --generate-hashes --no-header \
	    --exclude-newer $(LOCK_BEFORE) --no-strip-extras -c $(RUNTIME_LOCK) core/kernel/requirements-dev.in -o $(DEV_LOCK)

clean: ## Remove build output
	rm -rf $(CONSOLE_VENV) dist build core/kernel/build ns_bos.egg-info core/ns_bos.egg-info
