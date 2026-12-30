# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie

set working-directory := ".."

default:
    @echo "QUALITY & CI - Formatters, Linters, Static Analysis & Testing"
    @echo ""
    @echo "SUBMODULES:"
    @echo "  just quality::local         Run tools NATIVELY on your host machine"
    @echo "  just quality::remote        Run one gate in a remote worktree"
    @echo "  just quality::gate          CI Gate metadata and operations"
    @echo ""
    @echo "CI WORKFLOW DRIVERS:"
    @echo "  just quality::run           Run full CI gate suite"
    @echo "  just quality::fast          Run fast local CI gates"
    @echo "  just quality::native        Run the full native CI gate suite"
    @echo "  just quality::native_fast   Run the fast native CI gate suite"

mod local 'ci_local.just'
mod remote 'ci_remote.just'
mod gate 'ci_gate.just'

run:
    bash -p scripts/ci.sh

fast:
    bash -p scripts/ci.sh --fast

native:
    bash -p scripts/ci.sh --native

native_fast:
    /bin/bash -p scripts/ci.sh --native --fast
