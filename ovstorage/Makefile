# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Repo-wide make targets. The pure-cargo gates call `cargo` (and the cargo
# subcommand tools) directly against the single flat workspace. Everything
# outside cargo — C-header regeneration, third-party notices, source/skill/doc
# lints, packaging, wheels, release archives, and version management — is
# driven by the per-command Python scripts in `tools/ovtasks/`. CI invokes
# `make verify`.

# The python.org Windows installer ships `python.exe` only -- `python3` is a
# Unix convention and resolves to nothing there, so every ovtasks target dies
# with "The system cannot find the file specified" before running. `?=` still
# lets either default be overridden (`make PYTHON=py ...`).
ifeq ($(OS),Windows_NT)
PYTHON ?= python
else
PYTHON ?= python3
endif
OV := $(PYTHON) tools/ovtasks

.PHONY: verify help validate-skills lint-public-docs lint-public-page-descriptions lint-source-headers lint-abi-mint-chokepoint lint-layer-ownership lint-bridge-gil \
        lint-comment-hygiene lint-auth-test-root lint-auth-root-delegation lint-no-keyring-dependency \
          lint-content-cache-proxy lint-win32-file-primitives lint-thread-chokepoint lint-error-log-sites lint-ci-cache-keys lint-ci-budget lint-ci-cargo-network verify-cargo-retry test-windows-selection test-c-source test-byte-cache-protocol lint-broker-proto-breaking \
        regenerate-headers verify-headers-clean \
        c-source-examples c-source-clang-types c-source-cxx17 regenerate-third-party-notices verify-third-party-notices-clean autofix \
        fmt fmt-check fmt-toml fmt-toml-check cargo-deny cargo-machete \
        clippy doc test test-ci python-test-env test-python test-python-rust \
        test-integration test-integration-live test-integration-live-content-cache \
        test-integration-python test-integration-python-live test-integration-python-live-content-cache \
        content-cache-proxy-up content-cache-proxy-down \
        test-hub-live \
        bench bench-build bench-plugins perf-live perf-smoke \
        build-test-plugins install-tools build dist dist-wheel release-archive \
        tsan-toolchain tsan-plugins test-tsan-plugins

help:
	@echo "Available targets:"
	@echo "  verify                 — non-test gate: skills + public-doc lint + source notices + ABI mint chokepoint + Layer ownership + headers + Rust/TOML format checks + cargo-deny + cargo-machete + clippy + doc"
	@echo "  validate-skills        — validate publication frontmatter on repo-root agent skills"
	@echo "  lint-public-docs       — fail if any markdown link in docs/public/ escapes the public surface"
	@echo "  lint-public-page-descriptions — fail if a docs/public/ page has no usable description for the docs site"
	@echo "  lint-source-headers    — fail if active source files lack SPDX/copyright notices"
	@echo "  lint-abi-mint-chokepoint — fail if an async plugin slot completes outside the ABI mint chokepoint"
	@echo "  lint-layer-ownership  — fail if the Layer ownership registry drifts from Rust"
	@echo "  lint-bridge-gil          — fail if the Python bridge attaches to the interpreter outside its gate"
	@echo "  lint-comment-hygiene   — fail if a code comment cites a GitHub issue number"
	@echo "  lint-win32-file-primitives — fail if C/C++ source deletes, renames or creates a name with a direct Win32 call instead of the transient-hold retry"
	@echo "  lint-thread-chokepoint — fail if the C runtime starts a thread or submits to a system pool outside ovc_thread_create, which counts its threads"
	@echo "  lint-error-log-sites   — fail if ovstorage logs at Error at a site not on the reviewed list; a failure returned to the caller logs at Warning at most"
	@echo "  lint-auth-test-root    — fail if a test recipe stops pinning OVSTORAGE_AUTH_DIR away from \$$HOME"
	@echo "  lint-auth-root-delegation — fail if a host resolves the auth directory outside the shared resolver"
	@echo "  lint-no-keyring-dependency — fail if the keyring crate returns to the dependency graph"
	@echo "  lint-content-cache-proxy — fail if the vendored content-cache proxy, its compose file, the Make defaults, and the harness variables disagree"
	@echo "  lint-ci-budget         — fail if a workflow job has no timeout-minutes, a workflow's ci-budget job does not wait for every other job, or a workflow sets cancel-in-progress"
	@echo "  lint-ci-cargo-network  — fail if a workflow that runs cargo does not set cargo's network policy (CARGO_NET_RETRY, CARGO_HTTP_MULTIPLEXING) in its top-level env, or a job, step or action sets it elsewhere"
	@echo "  verify-cargo-retry     — fail if the pinned cargo does not retry a refused registry connection (CARGO_NET_RETRY would have no effect)"
	@echo "  lint-ci-cache-keys     — fail if a CI cargo cache step bypasses .github/actions/cargo-cache, names a build definition no job saves, or runs before ensure-rustup"
	@echo "  lint-broker-proto-breaking — fail if the broker proto breaks against BROKER_PROTO_AGAINST (default: merge base with origin/main); needs buf"
	@echo "  regenerate-headers     — rewrite checked-in C headers from Rust (cbindgen CLI)"
	@echo "  autofix                — apply verify's mechanical fixes in place (cargo update for cargo-deny advisories/yanks, notices, rustfmt, taplo, headers); non-zero with a report when a finding needs a person"
	@echo "  verify-headers-clean   — fail if regenerated headers differ"
	@echo "  c-source-examples      — verify, build, and run the standalone pure-C C/C++ examples"
	@echo "  c-source-clang-types   — clang (CLANG, >= 16) syntax-checks the C sources with MSVC's type-mismatch errors"
	@echo "  c-source-cxx17         — build and run the C++17 wrapper contract without cargo on a GCC- or Clang-compatible Unix toolchain (CC/CXX from the environment; MSVC is covered by cargo test instead; CXX17_PLUGIN_DIR=<dir> adds the plugin leg, <dir> holding exactly the core, http and test_abi plugin libraries (.so or .dylib); CXX17_SANITIZE=address,undefined sanitizes the -fno-exceptions run; the two-copy symbol check runs on Linux only)"
	@echo "  regenerate-third-party-notices       — rewrite the Cargo dependency table in THIRD_PARTY_NOTICES.md"
	@echo "  verify-third-party-notices-clean     — fail if the Cargo dependency table is stale"
	@echo "  fmt                    — cargo fmt: format Rust code in place across the workspace"
	@echo "  fmt-check              — cargo fmt --check: fail if Rust code is unformatted"
	@echo "  fmt-toml               — taplo fmt: format every TOML file in place"
	@echo "  fmt-toml-check         — taplo fmt --check: fail if any TOML is unformatted"
	@echo "  cargo-deny             — cargo deny check (license/advisories/bans/sources)"
	@echo "  cargo-machete          — cargo machete: fail on unused dependencies"
	@echo "  clippy                 — cargo clippy --workspace, -D warnings"
	@echo "  doc                    — cargo doc --workspace --document-private-items, -D on all three rustdoc link lints"
	@echo "  test                   — cargo test --workspace (pre-builds test plugins to skip nested-cargo)"
	@echo "  test-ci                — cargo test --workspace for hosted CI"
	@echo "  test-windows-selection — the Windows CI selection: every workspace target with a Windows-specific test that the Windows job runs no other way"
	@echo "  test-c-source          — the C source implementation's cc-test contracts (the OVSTORAGE_REQUIRE_* switches come from the environment)"
	@echo "  test-byte-cache-protocol — the byte cache's lock, rename and crash-recovery protocol, crash tests included (test-seams)"
	@echo "  python-test-env        — create target/python-test-venv and install the extension into it (shared by every Python gate)"
	@echo "  test-python-rust       — run the binding Rust unit tests against CPython"
	@echo "  test-python            — build/install the Python extension and run its pytest + stubtest gate"
	@echo "  test-integration       — app-level integration suite, hermetic: file backend required, cloud backends forbidden"
	@echo "  test-integration-live  — app-level integration suite against live cloud backends (sources LIVE_ENV_SCRIPT)"
	@echo "  test-integration-python  — Python leg of the app-level integration suite, hermetic"
	@echo "  test-integration-python-live — Python leg against live cloud backends (sources LIVE_ENV_SCRIPT)"
	@echo "  test-hub-live          — hub_cache live tier against a real hub: reuses one on 14093 or launches one (OVSTORAGE_HUB_LIVE_EXE or a sibling omni-hub checkout)"
	@echo "  content-cache-proxy-up — build and run the local usd-content-cache stand-in on 127.0.0.1:8080 (plain) and :8443 (self-signed TLS); OVSTORAGE_CONTENT_CACHE_PROXY_{PLAIN,TLS}_PORT move the loopback ports"
	@echo "  content-cache-proxy-down — remove that proxy container"
	@echo "  test-integration-live-content-cache — test-integration-live with storage-origin reads routed through that proxy (CONTENT_CACHE_PROXY_URL / _TLS_VERIFY override)"
	@echo "  test-integration-python-live-content-cache — the Python leg, same route"
	@echo "  bench                  — criterion micro-benchmarks (every [[bench]] target in the workspace)"
	@echo "  bench-build            — build the criterion micro-benchmarks without running them"
	@echo "  perf-live              — live read-perf harness against cloud backends (sources LIVE_ENV_SCRIPT)"
	@echo "  perf-smoke             — read-perf harness, hermetic smoke run (file backend; plus emulators when configured)"
	@echo "  build-test-plugins     — stage cdylib plugins under target/test-plugins/ for the OVSTORAGE_*_OVERRIDE env vars"
	@echo "  tsan-toolchain         — install the date-pinned nightly (with rust-src) the ThreadSanitizer plugin build uses"
	@echo "  tsan-plugins           — build the core, cache and azure plugins with -Zsanitizer=thread into target/tsan/plugins/"
	@echo "  test-tsan-plugins      — tsan-plugins + the plugin crates' Rust tests and a TSan-built C host round trip, all instrumented"
	@echo "  install-tools          — cargo install taplo-cli, cargo-deny, cargo-machete, maturin, cbindgen; pip install tooling deps"
	@echo "  build                  — cargo build --workspace"
	@echo "  dist                   — build all + assemble dist/ at the repo root"
	@echo "  dist-wheel             — dist + build Python wheel into dist/wheels/ via maturin"
	@echo "  release-archive        — full dist + tar.gz/zip at dist/ovstorage-vX.Y.Z-<platform>; PLATFORM=<name> overrides auto-detect"

# --- Composite gate ---------------------------------------------------------
verify: validate-skills lint-public-docs lint-public-page-descriptions lint-source-headers lint-abi-mint-chokepoint lint-layer-ownership lint-bridge-gil \
        lint-comment-hygiene lint-auth-test-root lint-auth-root-delegation lint-no-keyring-dependency \
          lint-content-cache-proxy lint-win32-file-primitives lint-thread-chokepoint lint-error-log-sites lint-ci-cache-keys lint-ci-budget lint-ci-cargo-network \
        verify-cargo-retry \
        verify-third-party-notices-clean \
        verify-headers-clean fmt-check fmt-toml-check cargo-deny cargo-machete clippy doc

# --- Non-cargo tasks (Python tooling) ---------------------------------------
validate-skills:
	$(OV)/validate_skills.py

lint-public-docs:
	$(OV)/lint_public_docs.py

lint-public-page-descriptions:
	$(OV)/lint_public_page_descriptions.py

lint-source-headers:
	$(OV)/lint_source_headers.py

lint-abi-mint-chokepoint:
	$(OV)/lint_abi_mint_chokepoint.py

lint-layer-ownership:
	$(OV)/lint_layer_ownership.py

lint-bridge-gil:
	$(OV)/lint_bridge_gil.py

lint-comment-hygiene:
	$(OV)/lint_comment_hygiene.py

lint-win32-file-primitives:
	$(OV)/lint_win32_file_primitives.py

lint-thread-chokepoint:
	$(OV)/lint_thread_chokepoint.py

lint-error-log-sites:
	$(OV)/lint_error_log_sites.py

lint-auth-test-root:
	$(OV)/lint_auth_test_root.py

lint-auth-root-delegation:
	$(OV)/lint_auth_root_delegation.py

lint-no-keyring-dependency:
	$(OV)/lint_no_keyring_dependency.py

lint-content-cache-proxy:
	$(OV)/content_cache_proxy.py verify

lint-ci-cache-keys:
	$(OV)/lint_ci_cache_keys.py

lint-ci-budget:
	$(OV)/lint_ci_budget.py

lint-ci-cargo-network:
	$(OV)/lint_ci_cargo_network.py

verify-cargo-retry:
	$(OV)/verify_cargo_retry.py

# The Windows CI test selection, run by the `c-source-windows` job of both
# verify.yml and release-candidate.yml: every workspace target (lib, bin or
# integration test) that compiles a Windows-specific test and that no other
# make target of that job runs, derived from the tests themselves
# (tools/ovtasks/_windows_test_selection.py). It stages the test plugins once,
# runs the targets in one `cargo test` with OVSTORAGE_REQUIRE_TEST_PLUGINS=1,
# and on Windows fails unless the run reports every Windows-specific test it
# selected. The repository's selection lint fails if this recipe or either
# job's call to it changes, or if a Windows-specific test sits in a target no
# make target of the job runs.
test-windows-selection:
	$(OV)/test_windows_selection.py

# The C source implementation's cc-test contracts. The caller sets the
# OVSTORAGE_REQUIRE_* switches its platform can honour (CPP20, TEST_PLUGINS,
# SANITIZERS, and TSAN where a ThreadSanitizer exists), so each CI job turns
# a missing prerequisite into a failure instead of a skip. The host report
# first records the runner, OS build, temp volume and (on Windows) Defender
# state that a file-hold failure in the contracts is read against.
test-c-source:
	$(OV)/host_report.py
	cargo test -p ovstorage-c-source-cc-test

# The byte cache's cross-process protocols -- the process sentinels, the
# staging dirs' `.owner` locks, the publication markers and the recovery that
# reads all three -- lean on file-system semantics that differ on Windows.
# LockFileEx locks are mandatory and per handle where flock is advisory and
# per open file description, and a delete or rename follows the share modes of
# every other open handle, so the Linux `test` job alone leaves the Windows
# half of each protocol unproven; both workflows' `c-source-windows` jobs run
# this target. The race tests are unit tests and run either way; `test-seams`
# adds the real crash in `tests/crash_publication.rs`, which needs the
# pre-commit hook. A blocking LockFileEx never times out, so the CI step that
# calls this target carries the timeout the tests cannot give themselves.
test-byte-cache-protocol:
	cargo test -p ovstorage-cache --features test-seams

# `buf breaking` over the broker protocol, against the same directory at the
# BROKER_PROTO_AGAINST revision. The baseline is extracted with `git archive`
# into target/, one directory per commit, so no buf git input or clone depth is
# involved. CI passes the pull request's base commit; locally it defaults to
# the merge base with origin/main. Not part of `verify`: it needs buf and the
# baseline's history. The rules are in
# ovstorage-remote/ovstorage-broker-protocol/README.md.
BROKER_PROTO_DIR := ovstorage-remote/ovstorage-broker-protocol/proto
lint-broker-proto-breaking:
	@against="$$(git rev-parse --verify "$${BROKER_PROTO_AGAINST:-$$(git merge-base HEAD origin/main)}^{commit}")" && \
	base="target/broker-proto-baseline/$$against" && mkdir -p "$$base" && \
	git archive "$$against" -- $(BROKER_PROTO_DIR) | tar -x -C "$$base" && \
	echo "buf breaking $(BROKER_PROTO_DIR) against $$against" && \
	buf breaking $(BROKER_PROTO_DIR) --against "$$base/$(BROKER_PROTO_DIR)"

regenerate-headers:
	$(OV)/regenerate_headers.py

verify-headers-clean:
	$(OV)/verify_headers_clean.py

c-source-examples:
	$(OV)/c_source_examples.py

# gcc accepts an enum-returning function assigned to a uint32_t-returning
# pointer, which MSVC rejects as C4133; clang's strict function-pointer error
# catches it. Syntax only, over every tracked C TU, once as it is and once per
# OVC_* switch it or a header it includes tests (tools/ovtasks/_c_type_parity.py).
c-source-clang-types:
	$(OV)/c_type_parity.py

# The cargo harness refuses a compiler below the C++20 floor, so a C++17-only
# GCC- or Clang-compatible Unix toolchain (CC/CXX from the environment, e.g.
# CC=gcc-11 CXX=g++-11) gets the C++17 wrapper's contract, its
# -fno-exceptions -fno-rtti build and the two-copy symbol check from the
# cargo-free script; the script speaks GCC-style flags, so MSVC's C++17
# coverage comes from `cargo test` in the c-source-windows job instead. CXX17_PLUGIN_DIR=<dir>
# adds the router(file, http) leg; <dir> holds exactly the core, http and
# test_abi plugin libraries (the CI step links them out of target/debug,
# since the leg asserts two loaded and one refused by policy), and the
# script pins OVSTORAGE_AUTH_DIR and NO_PROXY itself. The two-copy check (--cross-copy) is ELF-only, so it runs
# on Linux; other hosts get the contract and the -fno-exceptions build.
# CXX17_SANITIZE=address,undefined puts the -fno-exceptions run under ASan,
# UBSan and (where ASan carries it) LSan, as CI's GCC 11 step does; it is
# off by default because the script's detect_leaks=1 is fatal where
# LeakSanitizer is unavailable, such as macOS.
CXX17_STANDALONE := bash ovstorage-core/ovstorage-c-source-cc-test/cxx17_standalone.sh
CXX17_PLUGIN_ARGS = $(if $(CXX17_PLUGIN_DIR),--plugins "$(CXX17_PLUGIN_DIR)")
CXX17_CROSS_COPY = $(if $(filter Linux,$(shell uname -s)),--cross-copy)
CXX17_SANITIZE_ARGS = $(if $(CXX17_SANITIZE),--sanitize "$(CXX17_SANITIZE)")
c-source-cxx17:
	$(CXX17_STANDALONE) --out "$(CURDIR)/target/c-source-cxx17" --run $(CXX17_CROSS_COPY) $(CXX17_PLUGIN_ARGS) -- --isolated-env
	$(CXX17_STANDALONE) --out "$(CURDIR)/target/c-source-cxx17-noexcept" --no-exceptions $(CXX17_SANITIZE_ARGS) --run $(CXX17_PLUGIN_ARGS) -- --isolated-env

regenerate-third-party-notices:
	$(OV)/regenerate_third_party_notices.py

verify-third-party-notices-clean:
	$(OV)/verify_third_party_notices_clean.py

# The mechanical half of `verify`: `cargo update -p` for each cargo-deny
# advisory or yanked crate, then the notices, rustfmt, taplo and header
# regenerators, then a re-check of those gates. Builds nothing. Exits non-zero,
# with a report, when a finding needs a decision (a breaking upgrade or a
# reasoned deny.toml ignore). AUTOFIX_REPORT / AUTOFIX_TITLE name files for the
# Markdown report and a one-line title; .github/workflows/verify-autofix.yml
# uses them for its pull request.
autofix:
	$(OV)/autofix.py $(if $(AUTOFIX_REPORT),--report "$(AUTOFIX_REPORT)") $(if $(AUTOFIX_TITLE),--title "$(AUTOFIX_TITLE)")

build-test-plugins:
	$(OV)/build_test_plugins.py

dist:
	$(OV)/dist.py

dist-wheel:
	$(OV)/dist.py --release --wheel

# --- Pure-cargo gates (driven directly against the single workspace) --------
fmt:
	cargo fmt --all

fmt-check:
	cargo fmt --all --check

fmt-toml:
	taplo fmt

fmt-toml-check:
	taplo fmt --check

cargo-deny:
	# No explicit --config: <cwd>/deny.toml is the default. `--offline` on the
	# root command is the spelling of cargo-deny 0.20.0 and later (0.19 had
	# `check --disable-fetch`), so cargo-deny is pinned to 0.22.3 wherever it
	# is installed (`install-tools`, the workflows).
	#
	# The advisory database and the locked crates are fetched as their own
	# step, retried, so a transient network failure does not fail the check
	# and a lasting one is reported as what it is. The check then reads the
	# database just fetched. `--offline` also keeps cargo itself off the
	# network, which is why the fetch step downloads the crates too.
	$(OV)/fetch_advisory_db.py
	cargo deny --all-features --offline check

cargo-machete:
	cargo-machete $(CURDIR)

# Clippy compiles the tests but never loads their plugins. Give the build
# scripts the same paths as make test so they skip nested Cargo builds.
clippy:
	$(TEST_FIXTURE_ENV) cargo clippy --workspace --all-targets --all-features --locked -- -D warnings

# `--document-private-items` is what makes the link lints reach private items.
# Without it rustdoc never renders a private item and never resolves its
# intra-doc links, so a broken link on one passes the gate and rots.
#
# `private_intra_doc_links` is denied alongside the other two because the
# published docs are built WITHOUT the flag: a public item whose docs link to a
# private one renders a dead link there. Such a reference is written as plain
# code formatting instead.
doc:
	RUSTDOCFLAGS="-D rustdoc::broken_intra_doc_links \
	  -D rustdoc::private_intra_doc_links \
	  -D rustdoc::redundant_explicit_links" DOCS_RS=1 \
	  cargo doc --workspace --no-deps --all-features --locked \
	    --document-private-items

build:
	cargo build --workspace

# Pre-build the test plugins once so the test build.rs files short-circuit
# their nested-cargo paths. Tests then dlopen the staged libraries via the
# OVSTORAGE_*_OVERRIDE env vars. With the flattened workspace this is a single
# `cargo build -p ...` against the one target/ dir.
TEST_PLUGIN_DIR := $(CURDIR)/target/test-plugins
# Use the staging task's platform naming, including .dylib on macOS. Resolve
# lazily so unrelated targets do not require a Python subprocess.
TEST_PLUGIN_PATTERN = $(eval TEST_PLUGIN_PATTERN := $(shell $(PYTHON) -c 'import sys; sys.path.insert(0, "tools/ovtasks"); from _repo import dll_filename; print(dll_filename("%"))'))$(TEST_PLUGIN_PATTERN)
test-plugin = $(if $(strip $(TEST_PLUGIN_PATTERN)),$(TEST_PLUGIN_DIR)/$(subst %,$(1),$(TEST_PLUGIN_PATTERN)),$(error Cannot determine test plugin filenames; check PYTHON=$(PYTHON)))
# `build-test-plugins` pre-builds the cdylibs (including the ABI-v2 mini layer)
# into the profile dir, so OVSTORAGE_REQUIRE_TEST_PLUGINS turns a missing plugin
# into a hard error: the dlopen-backed mixed-layer and Stack plugin tests fail
# loud in CI instead of skipping vacuously.
#
# The `NO_PROXY` rule keeps the suite independent of the developer's or
# runner's ambient proxy environment: HTTP clients honor `HTTP_PROXY` /
# `HTTPS_PROXY` process-wide, so on a host that exports them the many tests
# expecting requests to reach a loopback mock server instead reach the
# corporate proxy and fail their hit assertions.
#
# All three parts are load-bearing. hyper-util's matcher — shared by reqwest
# and by the AWS Smithy connector — parses each `NO_PROXY` entry as an IP
# address, a CIDR network, or (failing both) a domain rule, and then consults
# only the matching list for a given host. `*` is the bypass-everything
# *domain* rule and never applies to an IP-literal host, so `NO_PROXY=*` alone
# leaves `http://127.0.0.1:<port>` mock endpoints proxied; the two default
# routes cover the IP side.
#
# The proxy characterization tests deliberately clear every proxy variable —
# `NO_PROXY` included — before spawning their child, so they still exercise the
# real routing.
NO_PROXY_ALL := *,0.0.0.0/0,::/0

# The auth substrate's default root is a real per-user directory, so a harness
# that resolves the default reaches the credentials the developer signed in
# with. Pinning it here covers what a per-harness `tempdir()` cannot: the CLI
# and MCP integration tests spawn a binary that initialises auth at startup,
# and a child process inherits this but cannot inherit an in-process
# `set_var`. Harnesses that pass an explicit directory still win over it; this
# is the floor, not the isolation.
TEST_AUTH_ROOT := $(CURDIR)/target/test-auth-root

TEST_FIXTURE_ENV = \
  OVSTORAGE_EXAMPLE_PLUGIN_RUST_SO_OVERRIDE="$(call test-plugin,ovstorage_plugin_example_rust)" \
  OVSTORAGE_BROKER_TEST_PLUGIN_DIR_OVERRIDE="$(TEST_PLUGIN_DIR)/broker" \
  OVSTORAGE_REST_TEST_PLUGIN_DIR_OVERRIDE="$(TEST_PLUGIN_DIR)/rest"

TEST_ENV = \
  NO_PROXY='$(NO_PROXY_ALL)' \
  no_proxy='$(NO_PROXY_ALL)' \
  OVSTORAGE_AUTH_DIR="$(TEST_AUTH_ROOT)" \
  $(TEST_FIXTURE_ENV) \
  OVSTORAGE_HTTP_PLUGIN_SO_OVERRIDE="$(call test-plugin,ovstorage_plugin_http)" \
  OVSTORAGE_S3_PLUGIN_SO_OVERRIDE="$(call test-plugin,ovstorage_plugin_s3)" \
  OVSTORAGE_AZURE_PLUGIN_SO_OVERRIDE="$(call test-plugin,ovstorage_plugin_azure)" \
  OVSTORAGE_GCS_PLUGIN_SO_OVERRIDE="$(call test-plugin,ovstorage_plugin_gcs)" \
  OVSTORAGE_HUGGINGFACE_PLUGIN_SO_OVERRIDE="$(call test-plugin,ovstorage_plugin_huggingface)" \
  OVSTORAGE_OPENDAL_PLUGIN_SO_OVERRIDE="$(call test-plugin,ovstorage_plugin_opendal)" \
  OVSTORAGE_NUCLEUS_PLUGIN_SO_OVERRIDE="$(call test-plugin,ovstorage_plugin_nucleus)" \
  OVSTORAGE_REQUIRE_TEST_PLUGINS=1

# `cargo test --workspace` includes `ovstorage-integration-tests`, whose
# cases connect to whatever backends the *ambient shell* has credentials for. On
# a developer machine that has sourced the live env, a plain `make test` would
# silently do live cloud I/O against shared fixture buckets — slow, chargeable,
# and mutating storage nobody asked it to touch. So the workspace gate pins the
# same hermetic guard pair `test-integration` uses (defined below with the rest
# of the integration knobs): `file` must connect, azure/s3/gcs/huggingface,
# huggingface-public-bucket, huggingface-write and huggingface-bucket must
# not, and an ambient credential (or, for the two anonymous Hugging Face read
# targets, huggingface and huggingface-public-bucket, the fixture variable
# alone) is a hard failure rather than an invisible mode switch. The
# huggingface-write target counts as configured only when a repository, a run
# branch and a token are all present; the branch variable is set by the live
# prelude and by nothing else, so a shell that merely exports the repository
# does not trip the guard. The huggingface-bucket target follows the same rule
# with a run prefix in the branch's place: it counts as configured only when a
# bucket, a run prefix and a token are all present, and the run prefix is set
# by the live prelude and by nothing else, so a shell that exports the bucket
# name and a token does not trip the guard.
# `test-integration-live` deliberately does NOT take this — it reads
# OVSTORAGE_REQUIRE_LIVE_BACKENDS from the caller instead.
test: build-test-plugins
	$(INTEGRATION_GUARD_ENV) $(TEST_ENV) cargo test --workspace

# Single workspace, single target/ dir — the former per-workspace `cargo clean`
# loop (a disk-pressure workaround for five duplicated dep graphs) is gone.
test-ci: build-test-plugins
	$(if $(wildcard .github/check_cli_cache.py),$(PYTHON) .github/check_cli_cache.py)
	$(INTEGRATION_GUARD_ENV) $(TEST_ENV) cargo test --workspace

# The venv path carries the interpreter's full `major.minor.micro`. Creation is
# guarded by `test -x $(PYTHON_TEST_VENV)/bin/python`, so an untagged path is
# reused by whatever interpreter happens to have built it first: `make
# test-python PYTHON=python3.12` after a 3.10 run would report a green 3.12
# result from a 3.10 interpreter. Tagging means a different interpreter builds
# its own venv instead of inheriting one.
#
# The patch level is part of that identity rather than decoration: a minor-only
# tag would let a venv built by 3.13.7 answer a 3.13.8 request, so the suite
# would run on an interpreter nobody chose. That matters more here than in most
# projects, because 3.13.7 and 3.13.8 differ in how CPython handles a forbidden
# interpreter attach -- abort on the older, blocked thread on the newer -- so
# "which patch release ran" is a real variable for this crate rather than noise.
#
# `PYTHON_TEST_EXPECT` is the second half of the control, for callers that know
# which interpreter they asked for -- a CI matrix leg passes its own version and
# the recipe fails if the venv disagrees. The tag alone cannot catch a venv
# whose directory name and contents have drifted apart.
#
# The tag is deferred (`=`, not `:=`) so no `make` invocation launches a Python
# subprocess unless a recipe needs the path, and memoized on first use so the
# recipe's dozen references resolve one interpreter once rather than re-probing
# a `PYTHON` that could change underneath them.
#
# A caller that names the variable at all meant to assert something, so an empty
# value is a mistake rather than a way to opt out. `PYTHON_TEST_EXPECT=$(PY_VER)`
# with `PY_VER` unset expands to empty, and treating that as "no expectation
# given" would skip the check and report green -- the same outcome as a guard
# that never worked, reached from the caller CI actually is. `origin` separates
# "not passed" from "passed as empty"; only the first skips.
#
# The snapshot is what makes that guarantee hold rather than merely look right.
# A command-line variable is recursive, so `$(PYTHON_TEST_EXPECT)` is a fresh
# expansion at every mention: the check below can inspect one result while the
# recipe uses another, and a value carrying `$(eval ...)` differs between the
# two on purpose. `:=` expands it exactly once, here, so the value that is
# validated is the identical string the recipe exports and Python compares.
#
# `override` because a command-line assignment outranks a makefile one, and
# every name the recipe reads has to derive from `PYTHON_TEST_EXPECT` rather
# than be settable beside it. Without it `make test-python PYTHON_TEST_EXPECT=
# 3.13 PYTHON_TEST_EXPECT_SNAPSHOT=3.10` checks 3.10 while the invocation names
# 3.13 -- an internal name is not private just because callers have no reason to
# know it.
override PYTHON_TEST_EXPECT_SNAPSHOT := $(PYTHON_TEST_EXPECT)
ifneq ($(origin PYTHON_TEST_EXPECT),undefined)
ifeq ($(strip $(PYTHON_TEST_EXPECT_SNAPSHOT)),)
$(error PYTHON_TEST_EXPECT was given but is empty; pass a version like 3.13, or leave it unset entirely)
endif
endif
PYTHON_TEST_TAG = $(eval PYTHON_TEST_TAG := $(shell $(PYTHON) -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])'))$(PYTHON_TEST_TAG)
PYTHON_TEST_VENV = $(CURDIR)/target/python-test-venv-$(PYTHON_TEST_TAG)
PYTHON_TEST_PIP = $(PYTHON_TEST_VENV)/bin/python -m pip
PYTHON_TEST_MATURIN = $(PYTHON_TEST_VENV)/bin/maturin
PYTHON_TEST_PYTEST = $(PYTHON_TEST_VENV)/bin/python -m pytest
PYTHON_CRATE_DIR := $(CURDIR)/ovstorage-core/ovstorage-python

# Shared prerequisite of every Python gate (`test-python` and both integration
# legs): one venv holding one `maturin develop --features test-probes` build of
# the extension. Factored out because three targets need it and each of them is
# reachable on its own from a clean tree — CI runs `test-python` and
# `test-integration-python` in different jobs, and `test-integration-python-live`
# in a third — so the setup cannot live in any one of them. Running two of them
# in the same invocation still builds the extension once: make honors a phony
# prerequisite at most once per run.
#
# `maturin develop` installs the pyproject `[dependency-groups]` dev group via
# `pip install --group`, which needs pip >= 25.1; CI runner images can ship an
# older pip, so upgrade the venv's pip before building.
#
# `override` is what keeps the two names from drifting apart. The empty-value
# guard above protects `PYTHON_TEST_EXPECT`, but the recipe consults
# `OVSTORAGE_EXPECT_PYTHON`, and a command-line assignment outranks a plain
# target-specific one -- so `make test-python PYTHON_TEST_EXPECT=3.13
# OVSTORAGE_EXPECT_PYTHON=` empties the variable the check actually reads while
# the guarded one still says 3.13, and the gate goes green having asserted
# nothing. With `override` the recipe always sees the snapshot, which is the
# only value any guard has inspected.
test-python: export override OVSTORAGE_EXPECT_PYTHON := $(PYTHON_TEST_EXPECT_SNAPSHOT)
python-test-env: build-test-plugins
	@test -n "$(PYTHON_TEST_TAG)" || { \
	  echo "make test-python: PYTHON=$(PYTHON) is not runnable, so the venv path has no interpreter tag"; \
	  exit 1; \
	}
	@# Which interpreter ran is the first thing anyone reading a failed CI leg
	@# needs, and it is otherwise nowhere in the log.
	@echo "test-python: interpreter $(PYTHON) is $(PYTHON_TEST_TAG), venv $(PYTHON_TEST_VENV)"
	@# The assertion is opt-in, so the log has to distinguish "asserted 3.13 and
	@# matched" from "asserted nothing" -- otherwise a leg that stopped naming a
	@# version reads exactly like one that passed. A caller can stop naming it by
	@# misspelling the knob, since `make` accepts any unknown variable assignment
	@# without complaint, or by losing the argument from the workflow step.
	@#
	@# Read from the environment for the same reason the comparison below is:
	@# substituting the value into this line would let it forge log lines, and
	@# would make the banner a second reading of the expectation rather than the
	@# one the check uses. `:-` supplies the unset text in the shell, so the
	@# printed string and the compared string are the same variable.
	@echo "test-python: expectation $${OVSTORAGE_EXPECT_PYTHON:-<none supplied; interpreter not asserted>}"
	test -x $(PYTHON_TEST_VENV)/bin/python || $(PYTHON) -m venv $(PYTHON_TEST_VENV)
	@# Compares as many version fields as the caller supplied, so a matrix
	@# The expectation is asserted by `tests/conftest.py`, at collection time,
	@# rather than by a check on this line. The recipe can only interrogate
	@# whichever interpreter it names, and every variable naming one --
	@# `PYTHON`, `PYTHON_TEST_VENV`, `PYTHON_TEST_PYTEST` -- is settable from the
	@# command line, so a recipe-level check and the suite it vouches for can be
	@# made two different processes. Asserted from inside the run, the process
	@# doing the checking is the process being checked, and no build variable can
	@# separate them. The line above reports the expectation; `conftest.py`
	@# enforces it.
	$(PYTHON_TEST_PIP) install --upgrade pip
	$(PYTHON_TEST_PIP) install -r $(PYTHON_CRATE_DIR)/requirements-dev.txt maturin
	cargo build -p ovstorage-plugin-services-client --example services_client_overload_fixture
	cd $(PYTHON_CRATE_DIR) && VIRTUAL_ENV=$(PYTHON_TEST_VENV) $(PYTHON_TEST_MATURIN) develop --features test-probes

# Exercise the installed extension, including async tests and mypy.stubtest.
# conftest.py honors OVSTORAGE_REQUIRE_TEST_PLUGINS by checking the test cdylib
# before collection, so missing plugin coverage fails directly rather than
# skipping or otherwise turning vacuously green.
test-python: python-test-env
	cd $(PYTHON_CRATE_DIR) && NO_PROXY='$(NO_PROXY_ALL)' no_proxy='$(NO_PROXY_ALL)' OVSTORAGE_AUTH_DIR=$(TEST_AUTH_ROOT) OVSTORAGE_REQUIRE_TEST_PLUGINS=1 $(PYTHON_TEST_PYTEST) tests

# Standalone bridge unit tests; no wheel or plugin staging is needed.
test-python-rust:
	PYO3_PYTHON=$(PYTHON) OVSTORAGE_AUTH_DIR=$(TEST_AUTH_ROOT) cargo test -p ovstorage-python --features no-extension-module-link

# --- App-level integration suite --------------------------------------------
# `ovstorage-integration-tests` drives the shipped Stack/Layer API the way an
# application does: build the default stack, dlopen the staged plugin cdylibs,
# register one connection per backend, and operate by address. One scenario
# contract, run from Rust (`--test live`) and from Python (tests/python).
#
# Backend selection is environment-driven, so both directions of "wrong
# environment" have to be errors rather than a quietly smaller run:
#
# - OVSTORAGE_REQUIRE_HERMETIC_BACKENDS — a listed local/emulator backend that
#   is not configured fails the run instead of skipping. The default local run
#   requires only file; CI overrides the list after starting its emulators.
# - OVSTORAGE_REQUIRE_LIVE_BACKENDS — the corresponding guard for live cloud
#   fixtures. It is intentionally independent of the hermetic guard.
# - OVSTORAGE_FORBID_LIVE_BACKENDS — a listed live cloud fixture that IS
#   configured fails the run. Emulator targets of the same backend kind remain
#   allowed. This keeps `test-integration` hermetic on a developer machine that
#   already exports cloud credentials in its shell.
INTEGRATION_PACKAGE := ovstorage-integration-tests
INTEGRATION_PYTHON_TESTS := $(CURDIR)/ovstorage-integration-tests/tests/python

# Guard env for the hermetic legs — `test` and `test-ci` above included, since
# `cargo test --workspace` sweeps this package in. The live legs have their own
# targets (`test-integration-live`, `test-integration-python-live`) and do not
# reference this variable at all. Use those targets to reach live backends;
# command-line overrides remain available for harness development.
INTEGRATION_HERMETIC_REQUIRE ?= file
INTEGRATION_GUARD_ENV := \
  OVSTORAGE_REQUIRE_LIVE_BACKENDS= \
  OVSTORAGE_REQUIRE_HERMETIC_BACKENDS=$(INTEGRATION_HERMETIC_REQUIRE) \
  OVSTORAGE_FORBID_LIVE_BACKENDS=azure,s3,gcs,huggingface,huggingface-public-bucket,huggingface-write,huggingface-bucket

# `--nocapture`: the suite prints one line per scenario/backend, including the
# visible skip lines. Capturing them makes a run that exercised nothing look
# identical to a run that exercised everything.
#
# `--test cpp` alongside `--test live`: the C++ leg runs the same matrix as
# `live` through the C++20 wrapper over a Rust->C++ handoff, and naming only
# `live` here would leave it running nowhere but a bare `cargo test`. It skips
# visibly, per case, when `build-test-plugins` could not build its driver.
#
# The C++ leg is Unix-only BY DESIGN, not by accident: `tests/cpp.rs` locates
# its driver as `libovsx_cloud_cpp_driver.{so,dylib}` and dlopens it directly,
# with no `.dll` name, no import-library link step, and no PATH/DLL-directory
# staging for the transitive dependencies a Windows load would need. So on
# Windows every C++ case fails the `OVSTORAGE_REQUIRE_TEST_PLUGINS=1` assertion
# instead of running. The Rust and Python legs are portable; only this one is
# gated, which is why the integration jobs in CI are Linux-only. Adding Windows
# is a driver-packaging effort (DLL naming plus dependent-DLL staging), not a
# runner change.
#
# `--test content_cache_exclusions`: audits the *loaded* plugin descriptors for
# the content-cache opt-in keys. It only means something against the staged
# cdylibs (the host gates `[ovstorage.content_cache]` connection defaults on
# those descriptors), so it belongs with the two legs that run against them.
INTEGRATION_TEST_TARGETS := --test live --test cpp --test content_cache_exclusions

test-integration: build-test-plugins
	$(INTEGRATION_GUARD_ENV) $(TEST_ENV) \
	  cargo test -p $(INTEGRATION_PACKAGE) $(INTEGRATION_TEST_TARGETS) -- --nocapture

# Live counterpart: same suite, no FORBID guard, and OVSTORAGE_REQUIRE_LIVE_BACKENDS
# comes from the caller's environment (CI sets it from a secret; locally you
# pick which backends must be present). The credential script is `source`d into
# one bash invocation because make gives each recipe line its own shell, and
# `/bin/sh` cannot source it.
#
# Set OVSTORAGE_LIVE_AUTO_ENV=0 when the credentials are already exported in
# your shell (or supplied by CI) and the script should not run at all. When
# every required selector is anonymous (huggingface, huggingface-public-bucket
# or both), the prelude skips the mapper on its own: sourcing it would export
# the other clouds' fixtures
# and credentials and take them live in a run nobody asked to touch them. To
# combine an anonymous selector with credentialed ones, just name both — any
# azure, s3, gcs, huggingface-write or huggingface-bucket selector brings the
# mapper back; to force-source it for an hf-only run, source it in your shell
# first. A run that skips the mapper leaves what an earlier sourcing exported
# as it is, the mapper's Hugging Face token included, and that token fits
# the mapper's scratch repository and bucket alone. Neither anonymous target
# reads a token variable, so such a token is not sent on their requests.
#
# For the same reason the mapper is asked for the targets the run names and
# no others: the prelude sources it with OVSTORAGE_LIVE_ENV_ONLY set to the
# mapped labels of the selectors, comma-separated and without their access
# suffixes, for example `huggingface-bucket` or `azure,huggingface-write`. A
# mapper exports its Azure, S3 and GCS fixtures only when that list names one
# of those three, so a run of the Hugging Face write targets needs none of
# their secrets and takes none of their fixtures live, and it asks for no
# credential of a target the list leaves out. A run that names neither
# Hugging Face write target gets no Hugging Face handling: the prelude reads
# no Hugging Face token file and judges no Hugging Face token, and the mapper
# only takes back what an earlier sourcing of it exported for those targets,
# so its token never outlives a later sourcing. Azure, S3 and GCS are
# narrowed as one group: naming one of them brings the fixtures and the
# required secrets of all three. The two Hugging Face write targets are narrowed one by
# one: a run that names one of them is given that target's fixture name and
# not the other's. The variable is set for the sourcing alone. A mapper
# sourced by hand sees it unset and serves everything. The suite still runs
# every target the environment resolves, so cloud credentials already
# exported in the calling shell go live either way.
#
# `huggingface-write` brings the mapper in. The mapper may supply the token,
# as OVSTORAGE_HUGGINGFACE_WRITE_TOKEN, and the repository, as
# OVSTORAGE_HUGGINGFACE_WRITE_REPO_ID. It never sets HF_TOKEN, which is the
# caller's own variable. A value the caller exported wins over the mapper's:
# the token, as
# OVSTORAGE_HUGGINGFACE_WRITE_TOKEN or as a file named by
# OVSTORAGE_HUGGINGFACE_WRITE_TOKEN_FILE, and the repository. HF_TOKEN is the
# last fallback for the token, and the mapper supplies its token for its own
# scratch repository only: beside a repository the caller named it supplies
# none, so the caller's HF_TOKEN is the one that is sent there. The mapper
# names its scratch repository beside HF_TOKEN as it does beside a write
# token, so a run it has no token for still goes to that repository on the
# caller's HF_TOKEN; under a mapper that names no repository, or with none,
# the caller exports the repository too. A mapper sourced again takes back
# the token it exported before it decides, so its token is never left beside
# a repository or a token file the caller named afterwards. With
# OVSTORAGE_LIVE_AUTO_ENV=0 no mapper runs and the environment is used as it
# is, a token an earlier sourcing left in it included. A mapper that has no
# token for this target says nothing and fails nothing.
# So with the selector named and no token from the caller or the mapper, the
# prelude stops before a branch is made or a test runs, and its message
# repeats where the mapper looked and what to do about it. That target writes
# only to a branch made for the run. When the selector is named and
# OVSTORAGE_HUGGINGFACE_WRITE_BRANCH is unset, the prelude creates one from
# `main`, prints its name, exports it, and deletes it when the shell exits,
# whether the suite passed, failed or was interrupted from the terminal. One
# `make` invocation therefore uses one branch. A failed delete is a warning
# and never changes the exit status. A branch that was left, by a failed
# delete or by a shell that was killed outright, is deleted by name with
# `huggingface_live_branch.py delete <name>`; the name is the first line the
# prelude printed. A later run also sweeps it, but only once the branch is six
# hours old and only under a token that may list the repository's branches,
# which the token of a CI job may not. A caller that exports the branch
# variable owns that branch, and the prelude neither creates nor deletes it.
# The stale sweep of another run still deletes such a branch once a generated
# name is six hours old, unless the branch was created under a label that
# starts with `keep.` (OVSTORAGE_HUGGINGFACE_WRITE_BRANCH_LABEL) or has a name
# outside the generated scheme. This block does not depend on
# OVSTORAGE_LIVE_AUTO_ENV, which governs the credential mapper only.
#
# `huggingface-bucket` brings the mapper in too. The bucket is named in
# OVSTORAGE_HUGGINGFACE_BUCKET, by the caller or else by the mapper. The token
# is OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN, a file named by
# OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN_FILE, either form of the write target's
# token, which is where the mapper's token arrives, or HF_TOKEN, tried in
# that order; with the selector named and none of them set the prelude stops
# before anything is sent, with the same message. The bucket's token file is
# read into its variable before the mapper is sourced, in a run that names
# either Hugging Face write target, so a mapper judges the bucket by that
# variable alone and, in a run of this target that has it, asks for nothing.
# A bucket token, or a bucket token file, that holds no usable token stops
# such a run there: the bucket would otherwise be sent the write target's
# token. A token variable that is set and empty counts as not set. A bucket has
# no branch, so that target writes only under a key prefix made for the run.
# When the selector is named and OVSTORAGE_HUGGINGFACE_BUCKET_RUN_PREFIX is
# unset, the prelude mints one, which creates nothing in the bucket, prints
# it, exports it, and deletes whatever is still under it when the shell exits,
# whether the suite passed, failed or was interrupted from the terminal. A
# failed delete is a warning and never changes the exit status. Neither does
# what the delete finds, but a suite that passed deletes every object it
# wrote, so objects found under the prefix of a passing run are reported in a
# `warning:` line: without it a scenario that stopped cleaning up would stay
# unseen, because this delete removes what it left. Objects that
# were left, by a failed delete or by a shell that was killed outright, are
# deleted by prefix with `huggingface_live_bucket.py delete <prefix>`; the
# prefix is on the line the prelude printed. A later run also sweeps a prefix
# of the generated scheme once it is six hours old. A caller that exports the
# run prefix owns it: the prelude neither mints nor deletes, and the suite's
# own per-object cleanup is what removes the run's objects. The stale sweep
# of another run still empties such a prefix once a generated name is six
# hours old, unless it was minted under a label that starts with `keep.`
# (OVSTORAGE_HUGGINGFACE_BUCKET_RUN_LABEL) or has a name outside the generated
# scheme.
#
# Private staging checkouts carry this credential mapper, while the public
# source tree excludes it. A missing script is therefore normal for a public
# consumer: the prelude prints a notice and uses the caller's exported
# credentials. Set this hook explicitly to select another trusted mapper.
LIVE_ENV_SCRIPT ?= $(CURDIR)/tools/vault/local_env.sh

# Every label a live selector may name, the script that owns the run branch
# of `huggingface-write`, and the script that owns the run prefix of
# `huggingface-bucket`. The mapper script serves every label but the two
# anonymous ones, `huggingface` and `huggingface-public-bucket`.
LIVE_CLOUD_LABELS := azure|s3|gcs|huggingface|huggingface-write|huggingface-bucket|huggingface-public-bucket
LIVE_BRANCH_SCRIPT = $(OV)/huggingface_live_branch.py
LIVE_BUCKET_SCRIPT = $(OV)/huggingface_live_bucket.py

# The credential prelude both live targets share. It is a variable rather than
# a target because `source` only affects the shell that runs it: the sourcing
# and the test command have to be one `bash -c`, and make gives each recipe
# line its own shell (`/bin/sh`, which has no `source`). `$$` survives make
# expansion as a single `$` for that shell. Backslash-newlines collapse to
# spaces inside a variable assignment, so this expands to one shell line.
#
# The recipes wrap the prelude in single quotes, so the text below uses none
# that are not paired within one word. The branch name and the run prefix in
# the trap are expanded when the trap is set, and the scripts only ever print
# names made of lowercase letters, digits, `.`, `-` and `/`.
#
# A shell keeps one EXIT trap, so the branch block and the bucket block build
# one handler in `live_exit`, each adding its own delete, and the trap is set
# again as soon as each resource exists: a failure in the bucket block still
# deletes the branch the branch block made.
#
# The `|| echo` after each delete is what keeps cleanup from failing a run.
# The prelude runs under `set -e`, and there a failing command in an EXIT trap
# becomes the exit status of the shell, so a refused delete would turn a green
# suite red. With it the trap always ends 0 and the shell exits with the
# status of the suite.
#
# The handler of the bucket block first keeps that status in `live_status`,
# before any delete replaces `$?`, and hands it to the run-prefix script,
# which warns when a suite that passed left objects under its prefix.
#
# `live_token_hint` records what became of the credential mapper, for the
# message of a Hugging Face write selector that ends up with no token: the
# mapper reads that token as an optional entry and prints nothing itself.
# A mapper that looked and found none says where it looked in the shell
# variable `ovstorage_huggingface_token_missing`, which it does not export;
# the message repeats that text, so the place is named by the mapper and not
# by this file. It is a location and never a token.
#
# `live_selectors` is the list the suite will read, split the way the suite
# splits it: the whole value at every comma, each item without the white
# space around it, empty items dropped. The white space is the ASCII kind,
# judged in a subshell that takes the C locale. The suite also drops other
# white space, and its two legs do not agree on which, so a selector that
# still holds a character outside printable ASCII stops the run with status
# 2. Every selector the suite sees is therefore one this prelude judged, on
# whichever line of the value it stands.
#
# `live_env_only` is what the mapper is narrowed to: the label of every
# selector the mapper serves, in the order the selectors name them. A
# selector of a Hugging Face write target or of the public bucket with a
# suffix its target does not have, such as `huggingface-bucket:hns`, a
# mistyped `huggingface-bucket:version` or
# `huggingface-public-bucket:versioned`, stops the run with status 2 before
# anything else. So does an item the suite
# would refuse, a label it does not have or a suffix that is not `:default`,
# `:versioned` or `:hns`: the mapper is never sourced, and no branch made,
# for a list the suite cannot run. `file` is a selector of the suite and
# names no live target, so it is passed over. With nothing in the list the
# mapper is not sourced.
#
# `live_token` is the one place a token is judged. A token is usable when,
# with the ASCII white space around it dropped, it is not empty and holds
# printable ASCII characters alone, no space among them, which is the form
# of a Hugging Face token; the mapper and the scripts that make the run
# branch and the run prefix keep the same rule. The function takes the name
# of a token variable and, optionally, the name of the variable that names
# its token file, which is read when the token variable is empty. A usable
# token is exported without the white space around it, so the suite sends
# the bytes those scripts send. A variable that is set, or a file that is
# named, and holds no usable token stops the run there with status 2, by the
# name of the variable, before a branch is created or a prefix minted and
# whatever other token is set: a blank line with a carriage return, a
# non-breaking space or a token with a space inside it is never passed over
# for the next token in the order. A file that is named and cannot be read
# stops the run the same way. The file is read once, up to a NUL byte or its
# end, and one that holds a NUL byte holds no usable token, as for the
# scripts; the space put before what was read keeps an empty file from
# counting as a variable that is not set. The value is judged in a subshell
# that takes the C locale, in which the two character classes are ASCII, so
# the locale of the recipe is not changed; a value that passed holds no
# other white space than the ASCII around it, which is what is then removed.
# A shell trace is paused for the
# function: `set -x` would print the token, and outside this function the
# prelude only asks whether a token variable is set, in a form whose trace
# shows no value. The trace is paused the same way while a mapper is
# sourced, because its commands hold credentials.
LIVE_ENV_PRELUDE = set -euo pipefail; \
  shopt -u nocasematch; \
  live_cloud_selector=; \
  live_branch_selector=; \
  live_bucket_selector=; \
  live_exit=; \
  live_token_hint=; \
  live_env_only=; \
  live_selectors="$$(LC_ALL=C; \
    live_rest="$${OVSTORAGE_REQUIRE_LIVE_BACKENDS:-},"; \
    while [ -n "$$live_rest" ]; do \
      selector="$${live_rest%%,*}"; \
      live_rest="$${live_rest\#*,}"; \
      selector="$${selector\#"$${selector%%[![:space:]]*}"}"; \
      selector="$${selector%"$${selector\#\#*[![:space:]]}"}"; \
      case "$$selector" in \
        ("") ;; \
        (*[![:graph:]]*) printf "OVSTORAGE_REQUIRE_LIVE_BACKENDS holds %q, a selector with a character that is not printable ASCII, or with white space inside it. Name the targets with commas between them\n" "$$selector" >&2; exit 2;; \
        (*) printf "%s," "$$selector";; \
      esac; \
    done)"; \
  IFS=',' read -ra live_required_selectors <<< "$$live_selectors"; \
  for selector in "$${live_required_selectors[@]+"$${live_required_selectors[@]}"}"; do \
    case "$$selector" in \
      (huggingface-write | huggingface-write:default | huggingface-write:versioned) live_branch_selector="$$selector";; \
      (huggingface-bucket | huggingface-bucket:default) live_bucket_selector="$$selector";; \
      (huggingface-public-bucket | huggingface-public-bucket:default) ;; \
      (huggingface-write:* | huggingface-bucket:* | huggingface-public-bucket:*) echo "OVSTORAGE_REQUIRE_LIVE_BACKENDS names $$selector, a form that target does not have: huggingface-write takes :default or :versioned, huggingface-bucket takes :default, and huggingface-public-bucket takes :default" >&2; exit 2;; \
      (file | file:default | file:versioned | file:hns) continue;; \
      (*) [[ "$$selector" =~ ^($(LIVE_CLOUD_LABELS))(:(default|versioned|hns))?$$ ]] || { echo "OVSTORAGE_REQUIRE_LIVE_BACKENDS names $$selector, which is no selector of the suite: a selector is file, azure, s3, gcs, huggingface, huggingface-public-bucket, huggingface-write or huggingface-bucket, optionally followed by :default, :versioned or :hns" >&2; exit 2; };; \
    esac; \
    live_cloud_selector="$$selector"; \
    case "$${selector%%:*}" in \
      (huggingface | huggingface-public-bucket) ;; \
      (*) live_env_only="$${live_env_only:+$$live_env_only,}$${selector%%:*}";; \
    esac; \
  done; \
  live_token() { \
    local live_what="$$1" live_value live_trace=; \
    case "$$-" in (*x*) live_trace=1; set +x;; esac; \
    live_value="$${!1:-}"; \
    if [ -z "$$live_value" ] && [ -n "$${2:-}" ] && [ -n "$${!2:-}" ]; then \
      live_what="the file named by $$2"; \
      if [ ! -r "$${!2}" ] || [ -d "$${!2}" ]; then \
        echo "$$2 names a file that cannot be read. Name a file that holds the token, or unset the variable; no other token is tried in its place" >&2; \
        exit 2; \
      fi; \
      if IFS= read -r -d "" live_value < "$${!2}"; then live_value=; fi; \
      live_value=" $$live_value"; \
    fi; \
    if (LC_ALL=C; [[ "$$live_value" =~ ^[[:space:]]*[[:graph:]]+[[:space:]]*$$ ]]); then \
      export "$$1=$${live_value//[[:space:]]/}"; \
    elif [ -n "$$live_value" ]; then \
      echo "$$live_what holds no usable token: a token is printable ASCII characters with no space among them. Put the token there, or unset the variable; no other token is tried in its place" >&2; \
      exit 2; \
    fi; \
    if [ -n "$$live_trace" ]; then set -x; fi; \
  }; \
  if [ -z "$$live_cloud_selector" ]; then \
    echo "OVSTORAGE_REQUIRE_LIVE_BACKENDS must name at least one live cloud target (azure, s3, gcs, huggingface, huggingface-public-bucket, huggingface-write, or huggingface-bucket, optionally followed by :default, :versioned, or :hns)" >&2; \
    exit 2; \
  fi; \
  if [ -n "$$live_bucket_selector" ] && [ -n "$${OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN_WITHHELD:-}" ]; then \
    echo "the Hugging Face bucket token was withheld: $$OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN_WITHHELD" >&2; \
    exit 2; \
  fi; \
  if [ -n "$$live_branch_selector$$live_bucket_selector" ]; then \
    live_token OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN_FILE; \
  fi; \
  if [ "$${OVSTORAGE_LIVE_AUTO_ENV:-1}" = "0" ]; then \
    echo "OVSTORAGE_LIVE_AUTO_ENV=0: using the credentials already in the environment"; \
    live_token_hint="OVSTORAGE_LIVE_AUTO_ENV=0 kept the credential mapper from running"; \
  elif [ -z "$$live_env_only" ]; then \
    echo "OVSTORAGE_REQUIRE_LIVE_BACKENDS names no target the credential mapper serves; skipping the credential mapper"; \
  elif [ -r "$(LIVE_ENV_SCRIPT)" ]; then \
    case "$$-" in (*x*) live_trace=1; set +x;; (*) live_trace=;; esac; \
    OVSTORAGE_LIVE_ENV_ONLY="$$live_env_only" source "$(LIVE_ENV_SCRIPT)"; \
    if [ -n "$$live_trace" ]; then set -x; fi; \
    live_token_hint="the credential mapper supplied none: $${ovstorage_huggingface_token_missing:-$(LIVE_ENV_SCRIPT) does not say where it looked}"; \
  else \
    echo "no credential script at $(LIVE_ENV_SCRIPT); using the credentials already in the environment"; \
    live_token_hint="there is no credential mapper at $(LIVE_ENV_SCRIPT)"; \
  fi; \
  if [ -n "$$live_branch_selector" ]; then \
    live_token OVSTORAGE_HUGGINGFACE_WRITE_TOKEN OVSTORAGE_HUGGINGFACE_WRITE_TOKEN_FILE; \
    if [ -z "$${OVSTORAGE_HUGGINGFACE_WRITE_TOKEN:+set}" ]; then \
      live_token HF_TOKEN; \
    fi; \
    if [ -z "$${OVSTORAGE_HUGGINGFACE_WRITE_TOKEN:+set}$${HF_TOKEN:+set}" ]; then \
      echo "huggingface-write is named and no Hugging Face token is set: $$live_token_hint. Or set OVSTORAGE_HUGGINGFACE_WRITE_TOKEN, OVSTORAGE_HUGGINGFACE_WRITE_TOKEN_FILE or HF_TOKEN" >&2; \
      exit 2; \
    fi; \
    if [ -z "$${OVSTORAGE_HUGGINGFACE_WRITE_BRANCH:-}" ]; then \
      OVSTORAGE_HUGGINGFACE_WRITE_BRANCH="$$($(LIVE_BRANCH_SCRIPT) create)"; \
      export OVSTORAGE_HUGGINGFACE_WRITE_BRANCH; \
      live_exit="$(LIVE_BRANCH_SCRIPT) delete $$OVSTORAGE_HUGGINGFACE_WRITE_BRANCH || echo \"warning: the Hugging Face run branch $$OVSTORAGE_HUGGINGFACE_WRITE_BRANCH was not deleted; delete it with: $(LIVE_BRANCH_SCRIPT) delete $$OVSTORAGE_HUGGINGFACE_WRITE_BRANCH\" >&2"; \
      trap "$$live_exit" EXIT; \
      echo "Hugging Face run branch: $$OVSTORAGE_HUGGINGFACE_WRITE_BRANCH" >&2; \
    fi; \
  fi; \
  if [ -n "$$live_bucket_selector" ]; then \
    live_token OVSTORAGE_HUGGINGFACE_WRITE_TOKEN; \
    if [ -z "$${OVSTORAGE_HUGGINGFACE_WRITE_TOKEN:+set}" ]; then \
      live_token OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN OVSTORAGE_HUGGINGFACE_WRITE_TOKEN_FILE; \
    fi; \
    if [ -z "$${OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN:+set}$${OVSTORAGE_HUGGINGFACE_WRITE_TOKEN:+set}" ]; then \
      live_token HF_TOKEN; \
    fi; \
    if [ -z "$${OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN:+set}$${OVSTORAGE_HUGGINGFACE_WRITE_TOKEN:+set}$${HF_TOKEN:+set}" ]; then \
      echo "huggingface-bucket is named and no Hugging Face token is set: $$live_token_hint. Or set OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN, OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN_FILE, OVSTORAGE_HUGGINGFACE_WRITE_TOKEN, OVSTORAGE_HUGGINGFACE_WRITE_TOKEN_FILE or HF_TOKEN" >&2; \
      exit 2; \
    fi; \
    if [ -z "$${OVSTORAGE_HUGGINGFACE_BUCKET_RUN_PREFIX:-}" ]; then \
      OVSTORAGE_HUGGINGFACE_BUCKET_RUN_PREFIX="$$($(LIVE_BUCKET_SCRIPT) new)"; \
      export OVSTORAGE_HUGGINGFACE_BUCKET_RUN_PREFIX; \
      live_exit="$${live_exit:+$$live_exit; }$(LIVE_BUCKET_SCRIPT) delete --suite-status \$$live_status $$OVSTORAGE_HUGGINGFACE_BUCKET_RUN_PREFIX || echo \"warning: objects may be left under the Hugging Face bucket run prefix $$OVSTORAGE_HUGGINGFACE_BUCKET_RUN_PREFIX; delete them with: $(LIVE_BUCKET_SCRIPT) delete $$OVSTORAGE_HUGGINGFACE_BUCKET_RUN_PREFIX\" >&2"; \
      trap "live_status=\$$?; $$live_exit" EXIT; \
      echo "Hugging Face bucket run prefix: $$OVSTORAGE_HUGGINGFACE_BUCKET_RUN_PREFIX" >&2; \
    fi; \
  fi

# The last command is the http plugin's own live read: the `resolve/` URL of
# the project's public Hugging Face fixture's LFS file, at a pinned commit,
# read anonymously through an http connection that sets nothing but
# `root_url`. It runs, and cannot skip, whenever `huggingface` is among the
# required targets; otherwise it skips.
test-integration-live: build-test-plugins
	bash -c '$(LIVE_ENV_PRELUDE); \
	  OVSTORAGE_REQUIRE_HERMETIC_BACKENDS= OVSTORAGE_FORBID_LIVE_BACKENDS= \
	    $(TEST_ENV) cargo test -p $(INTEGRATION_PACKAGE) $(INTEGRATION_TEST_TARGETS) -- --nocapture; \
	  $(TEST_ENV) cargo test -p ovstorage-plugin-http --test public_redirect_live -- --nocapture'

# The hub_cache live tier is connect-only, so this launches (or reuses) a
# real hub for it — the one behavior a fixture cannot vouch for is the real
# daemon's wire.
test-hub-live:
	$(OV)/hub_live.py test

# Python leg, hermetic: the same guard pair as `test-integration`, applied to
# the same scenario contract through the binding. OVSTORAGE_PLUGIN_DIR points
# pytest at the same staged cdylibs the Rust leg dlopens.
test-integration-python: python-test-env
	$(INTEGRATION_GUARD_ENV) OVSTORAGE_PLUGIN_DIR=$(TEST_PLUGIN_DIR) \
	  $(PYTHON_TEST_PYTEST) $(INTEGRATION_PYTHON_TESTS)

# Live counterpart of the Python leg, standing in the same relation to
# `test-integration-python` that `test-integration-live` does to
# `test-integration`: no FORBID guard, OVSTORAGE_REQUIRE_LIVE_BACKENDS supplied
# by the caller (CI sets it on the job; locally you pick), and the same
# LIVE_ENV_SCRIPT sourcing. Without this target the Python scenarios only ever
# ran against `file`, so every Python-side cloud path — the whole reason the
# scenario contract is cross-binding — went unexercised.
#
# OVSTORAGE_REQUIRE_TEST_PLUGINS=1 matters more here than in the hermetic leg:
# the cloud backends are reached through the staged plugin cdylibs, so a
# staging regression would otherwise leave every cloud target unconfigured, and
# unconfigured targets are exactly what REQUIRE turns into a failure. Setting
# it makes the diagnosis "the plugins are missing" rather than "azure did not
# connect".
test-integration-python-live: python-test-env
	bash -c '$(LIVE_ENV_PRELUDE); \
	  OVSTORAGE_REQUIRE_HERMETIC_BACKENDS= OVSTORAGE_FORBID_LIVE_BACKENDS= \
	    OVSTORAGE_PLUGIN_DIR=$(TEST_PLUGIN_DIR) OVSTORAGE_REQUIRE_TEST_PLUGINS=1 \
	    $(PYTHON_TEST_PYTEST) $(INTEGRATION_PYTHON_TESTS)'

# --- Content-cache proxy (usd-content-cache stand-in) -----------------------
# The nginx forward proxy storage-core's CI runs its suite through, built from
# the vendored source in tools/docker/content-cache-proxy (its README names the
# upstream release it mirrors). `content-cache-proxy-up` builds the image, runs
# it with its 8080 (plain) and 8443 (TLS, certificate minted at container
# start) listeners published on loopback, and waits until an absolute-form
# request through each comes back stamped X-Cache-Status.
# `content-cache-proxy-down` removes the container.
#
# The listeners inside the container are fixed by the vendored nginx.conf; the
# loopback ports they are published on are not. `?=` so that
# `OVSTORAGE_CONTENT_CACHE_PROXY_TLS_PORT=18443 make content-cache-proxy-up`
# (or the same name in the environment) moves the proxy off a port another
# daemon owns, and the probe URL below follows. The python task reads the same
# two names, hence the export: what the recipe publishes and what the suite is
# pointed at cannot disagree. `make lint-content-cache-proxy` checks these
# spellings.
OVSTORAGE_CONTENT_CACHE_PROXY_PLAIN_PORT ?= 8080
OVSTORAGE_CONTENT_CACHE_PROXY_TLS_PORT ?= 8443
# An override exported as the EMPTY string is "unset" to the python task, which
# then publishes the default port; `?=` would keep the empty value and point the
# probe URL below at `https://127.0.0.1:`, so empty resolves to the default here too.
ifeq ($(strip $(OVSTORAGE_CONTENT_CACHE_PROXY_PLAIN_PORT)),)
OVSTORAGE_CONTENT_CACHE_PROXY_PLAIN_PORT := 8080
endif
ifeq ($(strip $(OVSTORAGE_CONTENT_CACHE_PROXY_TLS_PORT)),)
OVSTORAGE_CONTENT_CACHE_PROXY_TLS_PORT := 8443
endif
export OVSTORAGE_CONTENT_CACHE_PROXY_PLAIN_PORT OVSTORAGE_CONTENT_CACHE_PROXY_TLS_PORT

# The two `*-content-cache` targets run the ordinary live targets with the
# suite's content-cache variables pointed at that proxy. `?=` so a command-line
# assignment wins: `CONTENT_CACHE_PROXY_URL=http://127.0.0.1:8080
# CONTENT_CACHE_PROXY_TLS_VERIFY=true` selects the plain listener. Verification
# is off by default because the certificate cannot be pinned ahead of time.
#
# The values are target-specific and exported, so they reach the recipe shell
# of the target and the sub-make it runs, and nothing else: a plain
# `test-integration-live` in the same tree stays direct. A sub-make rather than
# the live target as a prerequisite is what guarantees the probe runs first: a
# proxy that is not up would otherwise surface minutes later as one connect
# error per cloud target instead of one line naming the fix.
CONTENT_CACHE_PROXY_URL ?= https://127.0.0.1:$(OVSTORAGE_CONTENT_CACHE_PROXY_TLS_PORT)
CONTENT_CACHE_PROXY_TLS_VERIFY ?= false

content-cache-proxy-up:
	$(OV)/content_cache_proxy.py start

content-cache-proxy-down:
	$(OV)/content_cache_proxy.py stop

test-integration-live-content-cache test-integration-python-live-content-cache: export OVSTORAGE_CONTENT_CACHE_URL := $(CONTENT_CACHE_PROXY_URL)
test-integration-live-content-cache test-integration-python-live-content-cache: export OVSTORAGE_CONTENT_CACHE_TLS_VERIFY := $(CONTENT_CACHE_PROXY_TLS_VERIFY)

test-integration-live-content-cache:
	$(OV)/content_cache_proxy.py probe --url "$(CONTENT_CACHE_PROXY_URL)"
	$(MAKE) test-integration-live

test-integration-python-live-content-cache:
	$(OV)/content_cache_proxy.py probe --url "$(CONTENT_CACHE_PROXY_URL)"
	$(MAKE) test-integration-python-live

# --- Performance ------------------------------------------------------------
# The stack-latency launcher loads three release plugin cdylibs. Set
# OVSTORAGE_PERF_STACK_LATENCY_OUTPUT to write its JSON report and a sibling
# Markdown table. Relative paths resolve against the workspace root.
# Run cargo commands sequentially because `ovstorage`'s build script runs
# a nested cargo build.
#
# `--bench '*'` selects the `[[bench]]` targets only, so only the packages
# that declare one and their dependencies are built. Without it `cargo bench`
# also builds every other workspace library and binary as a libtest
# benchmark in the `bench` profile (release, thin LTO). The measurement time
# and sample count of each bench are set in its source.
BENCH_SELECTION = --workspace --bench '*'

bench-build:
	cargo bench $(BENCH_SELECTION) --no-run

# Match the optimized bench binary with the release plugins Kit ships.
# Core supplies alias and router, HTTP supplies redirect_follower, and cache
# supplies byte_cache. The C runtime provides the file layer directly.
bench-plugins:
	cargo build --release -p ovstorage-plugin-core-abi -p ovstorage-plugin-http-abi -p ovstorage-plugin-cache-abi

bench: bench-plugins
	cargo bench $(BENCH_SELECTION)

# Live read-perf harness: the perf counterpart of `test-integration-live`,
# sharing its credential prelude and guard semantics (REQUIRE comes from the
# caller, FORBID cleared). Dev profile on purpose: the staged plugin cdylibs
# it dlopens are dev-profile, and keeping both sides of the ABI on one profile
# makes runs comparable with each other, which is all trend tracking needs.
# OVSTORAGE_PERF_OUTPUT (optional) names the JSON report path.
perf-live: build-test-plugins
	bash -c '$(LIVE_ENV_PRELUDE); \
	  OVSTORAGE_REQUIRE_HERMETIC_BACKENDS= OVSTORAGE_FORBID_LIVE_BACKENDS= \
	    $(TEST_ENV) cargo run -p ovstorage-perf --bin ovstorage-perf-live -- --profile nightly'

# Hermetic smoke of the same binary: live backends forbidden by the same
# guard pair `test-integration` pins, so it can run on any machine (and in
# credential-free CI) to prove the harness has not rotted. It measures every
# hermetic backend the environment configures: file only by default, file
# plus the Azurite/fake-GCS emulators where CI (or a developer) exports their
# endpoints.
perf-smoke: build-test-plugins
	$(INTEGRATION_GUARD_ENV) $(TEST_ENV) \
	  cargo run -p ovstorage-perf --bin ovstorage-perf-live -- --profile smoke

# --- ThreadSanitizer plugin build (opt-in, Linux, pinned nightly) ----------
# Instrumented builds of the core, cache and azure cdylibs for hosts that run
# their own ThreadSanitizer matrix: without instrumentation every Rust atomic
# and Tokio hand-off looks like a race to the host's TSan runtime. The nightly
# pin, the separate `target/tsan/` tree and the runtime a host links are
# explained in tools/ovtasks/_tsan_plugins.py. None of this is part of `verify`
# or `test`; the `tsan-plugins` CI job runs `test-tsan-plugins`.
tsan-toolchain:
	$(OV)/tsan_plugins.py toolchain

tsan-plugins:
	$(OV)/tsan_plugins.py build

# The same proxy bypass and auth-root pin as `test`: the plugin crates' tests
# talk to loopback mock servers, and nothing here should reach the
# developer's own credential store.
test-tsan-plugins:
	NO_PROXY='$(NO_PROXY_ALL)' no_proxy='$(NO_PROXY_ALL)' \
	  OVSTORAGE_AUTH_DIR=$(TEST_AUTH_ROOT) $(OV)/tsan_plugins.py test

install-tools:
	# test_advisory_db.py also keeps cargo-deny in step with its recipe.
	cargo install taplo-cli --version 0.9.3 --locked --features lsp
	cargo install cargo-deny --version 0.22.3 --locked
	cargo install cargo-machete --version 0.9.2 --locked
	cargo install maturin --version 1.16.0 --locked
	cargo install cbindgen --version 0.29.4 --locked
	$(PYTHON) -m pip install -r tools/requirements-dev.txt

PLATFORM ?= auto
release-archive:
	$(OV)/release_archive.py --platform $(PLATFORM)
