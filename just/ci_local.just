# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie

set working-directory := ".."

default:
    @echo "QUALITY & CI (LOCAL) - Formatters, Linters, Static Analysis & Testing"
    @echo "These commands run NATIVELY on your host machine."
    @echo ""
    @echo "COMMANDS:"
    @echo "  just quality::local::gate <name>     Run a specific CI gate natively by name"
    @echo "  just quality::local::lint-go         Lint Go sources"
    @echo "  just quality::local::format-go       Format Go sources"
    @echo "  just quality::local::test-go         Test Go sources"

test-go:
    "{{ just_executable() }}" quality::local::gate test-go

lint-go:
    "{{ just_executable() }}" quality::local::gate lint-go

format-go:
    #!/usr/bin/env bash
    set -euo pipefail
    mapfile -t files < <(python3 scripts/checks/check_go.py --list-files)
    ((${#files[@]} > 0))
    gofmt -w "${files[@]}"

# Run a specific CI gate natively by name
gate name:
    #!/usr/bin/env bash
    set -euo pipefail
    gate={{ quote(name) }}
    [[ "$gate" =~ ^[a-z0-9-]+$ ]] || { echo "invalid gate name: $gate" >&2; exit 2; }
    /bin/bash -p scripts/ci.sh --gate "{{ name }}"
