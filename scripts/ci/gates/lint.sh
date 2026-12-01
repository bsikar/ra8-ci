#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
# shellcheck shell=bash
#
# scripts/ci/gates/lint.sh -- Language linters, plus the gate asserting every code file is claimed.
#
# SOURCED, NEVER EXECUTED. scripts/ci.sh sources every file in this directory
# and is the only entry point; RA8_GATE_REGISTRY -- the single list of what
# gates exist -- stays there too. These files hold gate BODIES only, so there
# is still exactly one home for a gate's definition and exactly one command
# for a workflow to call (`just quality::local::gate <name>`). Adding a second
# registry here would recreate the drift the single-definition rule exists to
# prevent.
#
# Gates in this file: lint-py-shell, lint-go, lint-zig, zig-abi-policy, lint-rust, lint-cmake,
# lint-yaml, lint-just, lint-ld, lint-asm, lint-devcontainer

# --- lint-py-shell --------------------------------------------------------
# --require: fail (never skip) when a tool is missing. These gates fail on ANY
# finding -- there is no grandfathering.
gate_lint_py_shell() (
  set -e
  # Pinned-version guard. --selftest proves the version comparator fires
  # in both directions, then require_tool_versions asserts the three tools this
  # gate resolves are the pinned builds -- not the shellcheck 0.9.0 / shfmt
  # 3.6.0 a non-login PATH used to reach, and not an absent ruff. use_pinned_
  # tool_path in run_one_gate has already made the resolution deterministic; this
  # makes a wrong version fail loudly rather than lint under the wrong tool.
  python3 scripts/checks/check_tool_versions.py --selftest
  require_tool_versions ruff shellcheck shfmt
  # --selftest runs FIRST and asserts the configured rule set really enforces
  # what it advertises: a deliberately non-conforming fixture must trip every
  # rule family named in EXPECTED_CODES, and a legal-but-tricky one must stay
  # silent. A retired checker is why -- `check_ruff.py` hardcoded its target list, so seven
  # first-party files (host tooling and the HIL fixture generators) were never
  # linted at all while the gate reported a clean tree. Scope is derived from
  # `git ls-files` now, and gutting the select list turns the selftest red
  # instead of turning the tree green.
  python3 scripts/checks/check_ruff.py --selftest
  python3 scripts/checks/check_ruff.py --require
  # --selftest FIRST, then the tree. It asserts the shell checker still fires on
  # every class it claims to enforce (a relaxed severity or a dropped opt-in
  # check turns one of those green) and still stays quiet on the tricky-but-
  # correct forms this tree uses. Without it, "0 findings" is indistinguishable
  # from "checked nothing".
  python3 scripts/checks/check_shell.py --selftest
  python3 scripts/checks/check_shell.py --require
  # The narrow, first-party form of ShellCheck's SC2310. That opt-in check is
  # unsatisfiable here -- measured 90 findings, and the only two source forms
  # it ACCEPTS are worse than the ones it rejects: `set +e; fn; rc=$?; set -e`
  # (which it passes, and which still lets a brace-bodied callee run past a
  # failure) and a bare subshell (which aborts the parent). Adopting it would
  # mean ~90 disables. This fires only where a first-party function whose body
  # has two or more failable commands is invoked with its status masked, which
  # is the shape that once reduced this whole gate suite to "did each gate's
  # LAST command succeed". --selftest first, both directions, as ever.
  python3 scripts/checks/check_errexit_masking.py --selftest
  python3 scripts/checks/check_errexit_masking.py
)

# --- lint-go --------------------------------------------------------------
# `go vet` is the linter and staticcheck the deeper static analysis, both from
# the Go toolchain pinned by GO_VERSION in .devcontainer/Dockerfile. Formatting
# (gofmt) is enforced by the format gate, never here. check_go.py derives its
# scope from `git ls-files`, so a new module is covered the day it lands.
# --selftest first, both directions, as ever: an emptied tool or a collapsed
# scope turns the selftest red instead of turning the tree green.
gate_lint_go() (
  set -e
  require_cmd go "the lint-go gate needs the pinned Go toolchain (.devcontainer/Dockerfile GO_VERSION)"
  require_tool_versions go
  python3 scripts/checks/check_go.py --selftest
  python3 scripts/checks/check_go.py --require
)

# --- lint-zig -------------------------------------------------------------
# `zig fmt --ast-check --check` verifies formatting and AST correctness over all
# first-party Zig files. check_zig.py derives its scope from `git ls-files`.
# --selftest-lint first, both directions, as ever. Native test execution and
# its probes remain exclusively in test-zig.
gate_lint_zig() (
  set -e
  require_cmd zig "the lint-zig gate needs the Zig toolchain"
  require_tool_versions zig
  python3 scripts/checks/check_zig.py --selftest-lint
  python3 scripts/checks/check_zig.py --require --lint
)
# --- lint-yaml ------------------------------------------------------------
# yamllint covers structure and style for every tracked YAML file (Ansible,
# the fleet declaration, configs). There are no GitHub Actions workflows any
# more, so actionlint is gone.
gate_lint_yaml() (
  set -e
  require_cmd yamllint "run 'just setup-python'"
  require_tool_versions yamllint
  python3 scripts/checks/lint_targets.py --selftest

  # Scope comes from lint_targets.py -- see the note in gate_lint_cmake.
  local files=()
  while IFS= read -r line; do
    [[ -n "$line" ]] && files+=("$line")
  done < <(python3 scripts/checks/lint_targets.py yaml)
  if [[ ${#files[@]} -eq 0 ]]; then
    echo "ERROR: no YAML files found; refusing to report success." >&2
    return 1
  fi
  echo "lint-yaml: ${#files[@]} files"

  /bin/bash -p scripts/checks/lint_selftest.sh --selftest yaml

  yamllint --strict "${files[@]}"
  # Prove the extends-override path works: a 600-column line the base rule
  # rejects must pass under the relaxed derived config.
  local wide_line_file
  wide_line_file="$(mktemp "${TMPDIR:-/tmp}/ra8ci-lint-yaml-wide.XXXXXX.yml")"
  trap 'rm -f "$wide_line_file"' EXIT
  printf -- '---\nkey: "%s"\n' "$(printf '%0.sA' $(seq 600))" > "$wide_line_file"
  yamllint --strict \
    -d '{extends: .yamllint.yaml, rules: {line-length: {max: 1000, level: error}}}' \
    "$wide_line_file"
)

# --- lint-just ------------------------------------------------------------
# Validates Just structure plus every literal first-party command reference.
_lint_justfiles() {
  python3 scripts/checks/check_justfiles.py --selftest
  python3 scripts/checks/check_justfiles.py --check
}

_lint_just_references() {
  python3 scripts/checks/check_just_references.py --selftest
  python3 scripts/checks/check_just_references.py
}

_lint_just_navigation() {
  python3 scripts/checks/check_just_navigation.py --selftest
  python3 scripts/checks/check_just_navigation.py
}

_lint_just_help_format() {
  python3 scripts/checks/check_just_help_format.py --selftest
  python3 scripts/checks/check_just_help_format.py
}

gate_lint_just() (
  set -e
  ci_run_all \
    justfiles _lint_justfiles \
    just-references _lint_just_references \
    just-navigation _lint_just_navigation \
    just-help-format _lint_just_help_format
)
# --- lint-devcontainer ----------------------------------------------------
# .devcontainer/Dockerfile and pyproject.toml own the tool versions CI resolves, so a defect in
# it changes what every other gate runs -- and it was linted by nothing until
# the lint-coverage audit. hadolint found DL4006 on its first run: eight `curl | tar` pipelines
# under `/bin/sh -c`, where a failed download still reported success and built
# an image with the pinned tool absent. The zshrc is checked with `zsh -n`,
# which is the only real option: ShellCheck refuses zsh, and running it as
# --shell=bash reports errors that are not errors on the file's own
# `${(%):-%n}` and `plugins=(...)`.
gate_lint_devcontainer() (
  set -e
  require_cmd hadolint \
    "https://github.com/hadolint/hadolint/releases (pinned to 2.14.0)"
  require_cmd zsh "apt-get install zsh (already in the devcontainer image)"
  require_tool_versions hadolint
  python3 scripts/checks/check_devcontainer.py --selftest
  python3 scripts/checks/check_devcontainer.py
)
