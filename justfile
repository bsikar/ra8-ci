# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
#
# Root justfile for ra8ci.

mod infra 'just/infra.just'

# Show help menu
default:
    @echo "ra8ci - Control plane for CI, the lab, and the board"
    @echo ""
    @echo "COMMANDS:"
    @echo "  just infra::list    List declared fleet hosts in infra/fleet.yml"
    @echo "  just check          Run every repository check (Go and Python)"
    @echo "  just setup-python   Create .venv from uv.lock"
    @echo ""
    @echo "Run 'just --list' or 'just infra' for available commands."

# Run report-only staleness report of pinned vs latest upstream versions
staleness *args:
    go -C tools/ra8ci run . staleness {{ args }}

# Create or update .venv from uv.lock (the dev and infra dependency groups)
setup-python:
    uv sync --locked

# Run every repository check: Go format, vet and tests, then the Python checks (Linux)
check: setup-python check-go check-scripts

# Go: gofmt must be clean, vet for linux/windows/darwin, then the test suite
check-go:
    #!/usr/bin/env bash
    set -euo pipefail
    cd tools/ra8ci
    unformatted="$(gofmt -l .)"
    if [ -n "$unformatted" ]; then
        printf 'gofmt needed:\n%s\n' "$unformatted" >&2
        exit 1
    fi
    for os in linux windows darwin; do
        GOOS="$os" go vet ./...
    done
    go test -count=1 ./...

# Python checks: each proves itself with --selftest, then scans the tree
check-scripts:
    #!/usr/bin/env bash
    set -euo pipefail
    for check in check_file_size check_line_citations check_shebangs check_ruff; do
        python3 "scripts/checks/${check}.py" --selftest
        python3 "scripts/checks/${check}.py"
    done
    .venv/bin/python3 -B -I infra/network/fg_bringup.py --selftest
