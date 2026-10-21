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
    @echo ""
    @echo "Run 'just --list' or 'just infra' for available commands."

# Run report-only staleness report of pinned vs latest upstream versions
staleness *args:
    go -C tools/ra8ci run . staleness {{ args }}
