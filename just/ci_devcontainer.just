# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie

set working-directory := ".."

default:
    @echo "QUALITY & CI (DEVCONTAINER) - Formatters, Linters, Static Analysis & Testing"
    @echo "These commands run against your working tree in the pinned Linux devcontainer."
    @echo ""
    @echo "COMMANDS:"
    @echo "  just quality::devcontainer::gate <name>   Run a specific CI gate by name"
    @echo "  just quality::devcontainer::lint-go       Lint Go sources"
    @echo "  just quality::devcontainer::format-go     Format Go sources"
    @echo "  just quality::devcontainer::test-go       Test Go sources"
    @echo "  just quality::devcontainer::lint-zig      Lint Zig sources"
    @echo "  just quality::devcontainer::format-zig    Format Zig sources"
    @echo "  just quality::devcontainer::test-zig      Test Zig sources"

# Run one registered CI gate against the current working tree. This deliberately
# differs from the full `just ci` suite, which snapshots committed HEAD.
gate name:
    bash scripts/ci/devcontainer_run.sh -- just quality::local::gate "{{ name }}"

lint-go:
    bash scripts/ci/devcontainer_run.sh -- just quality::local::lint-go

format-go:
    bash scripts/ci/devcontainer_run.sh -- just quality::local::format-go

test-go:
    bash scripts/ci/devcontainer_run.sh -- just quality::local::test-go

lint-zig:
    bash scripts/ci/devcontainer_run.sh -- just quality::local::lint-zig

format-zig:
    bash scripts/ci/devcontainer_run.sh -- just quality::local::format-zig

test-zig:
    bash scripts/ci/devcontainer_run.sh -- just quality::local::test-zig
