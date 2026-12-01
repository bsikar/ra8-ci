#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
# --- test-go --------------------------------------------------------------
gate_test_go() (
  set -e
  require_cmd go "the test-go gate needs the pinned Go toolchain (.devcontainer/Dockerfile GO_VERSION)"
  # tools/benchci-adapter currently measures 6.5% statement coverage
  # (Proxmox/OpenBao integration adapter); ratchet upward under RA8CI-229.
  python3 scripts/checks/check_go.py --test --coverage --floor 6.0 --require
)

# --- test-zig -------------------------------------------------------------
gate_test_zig() (
  set -e
  require_cmd zig "the test-zig gate needs the Zig toolchain"
  require_tool_versions zig
  # clang-18 is deliberately NOT required here. The requirement came over from
  # ra8-firmware's tree, where reg_gen's generated C23 header contract compiled
  # against the pinned host compiler. This tree has no reg_gen consumer and
  # check_zig.py never shells out to a C compiler; the zig toolchain compiles
  # everything this gate runs. A reg_gen port adds its own require_cmd.
  python3 scripts/checks/check_zig.py --selftest-test
  python3 scripts/checks/check_zig.py --require --test
)
