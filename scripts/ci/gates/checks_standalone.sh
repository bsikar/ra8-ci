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
# Gate bodies are looked up by name at call time, so the file a body lives in
# is invisible to ci.sh.
#
# Gates in this file: shebangs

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
