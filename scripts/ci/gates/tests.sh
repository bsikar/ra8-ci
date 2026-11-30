# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
# --- test-go --------------------------------------------------------------
gate_test_go() (
  set -e
  require_cmd go "the test-go gate needs the pinned Go toolchain (.devcontainer/Dockerfile GO_VERSION)"
  python3 scripts/checks/check_go.py --test --coverage --require
)

# --- test-zig -------------------------------------------------------------
gate_test_zig() (
  set -e
  require_cmd zig "the test-zig gate needs the Zig toolchain"
  require_tool_versions zig
  require_cmd clang-18 "reg_gen's generated C23 header contract uses the pinned host compiler"
  python3 scripts/checks/check_zig.py --selftest-test
  python3 scripts/checks/check_zig.py --require --test
)
