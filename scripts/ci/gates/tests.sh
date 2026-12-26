#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
# --- test-go --------------------------------------------------------------
gate_test_go() (
  set -e
  require_cmd go "the test-go gate needs the pinned Go toolchain (infra/images/manifest.json toolchains.go.version)"
  # tools/ra8-ci-adapter unit tests clear the 85.0% statement coverage floor.
  python3 scripts/checks/check_go.py --test --coverage --floor 85.0 --require
)

