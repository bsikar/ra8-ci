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
