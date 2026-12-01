#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
# shellcheck shell=bash
#
# scripts/ci/gates/checks_standalone.sh -- The independently registered first-party checker gates.
#
# SOURCED, NEVER EXECUTED. scripts/ci.sh sources every file in this directory
# and is the only entry point; RA8_GATE_REGISTRY -- the single list of what
# gates exist -- stays there too. These files hold gate BODIES only, so there
# is still exactly one home for a gate's definition and exactly one command
# for a workflow to call (`just quality::local::gate <name>`). Adding a second
# registry here would recreate the drift the single-definition rule exists to
# prevent.
#
# Split out of checks.sh, which had reached 1046 lines against the 1000-line
# cap that _pcc_size_caps enforces. The seam is the responsibility line that
# was already there: checks.sh owns the AGGREGATE pre-commit-checks gate and
# the _pcc_* suites it dispatches, and this file owns every gate that is
# registered and invoked on its own. Nothing about the architecture changes;
# gate bodies are looked up by name at call time, so the file a body lives in
# is invisible to ci.sh and to the workflow.
#
# The suites stayed in checks.sh deliberately rather than moving here: two
# checkers, python_lock_policy_uv_cache.py and hil_cache_repair_rules.py, read
# scripts/ci/gates/checks.sh by path and parse _pcc_python_authority and  # PATHREF-OK: historical/cross-repo reference
# _pcc_repository_structure out of its text. Moving those would have broken
# both.
#
# Gates in this file: shebangs, tier-imports,
# entry-points, pinout-freshness, font-coverage, bench-lock, annotations,
# tests-readme, disambig-readmes,
# arch-caps, arch-compiles, measured-counts,
# hil-eil-parity

# --- shebangs -------------------------------------------------------------
# Every first-party shell path has an explicit typed authority: portable Bash
# or POSIX sh uses an env shebang, while security boundaries use fixed
# `/bin/bash -p`. Protected entries also bind the combined four-line preamble
# (shebang, SPDX, copyright, exact security rationale), reviewed executable
# mode, and complete outer privileged-body wrapper. Scope includes untracked
# files, so a brand-new script is judged immediately. --selftest runs first in
# both directions, so a collapsed authority cannot pass as clean.
gate_shebangs() (
  set -e
  python3 scripts/checks/check_shebangs.py --selftest
  python3 scripts/checks/check_shebangs.py
)
