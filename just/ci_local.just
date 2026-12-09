# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie

set working-directory := ".."

default:
    @echo "QUALITY & CI (LOCAL) - Formatters, Linters, Static Analysis & Testing"
    @echo "These commands run NATIVELY on your host machine."
    @echo ""
    @echo "COMMANDS:"
    @echo "  just quality::local::gate <name>     Run a specific CI gate natively by name"
    @echo "  just quality::local::ascii           Check ASCII encoding across files"
    @echo "  just quality::local::final_newline   Verify every first-party source file ends in a newline"
    @echo "  just quality::local::version         Verify @since version annotations"
    @echo "  just quality::local::lint-go         Lint Go sources"
    @echo "  just quality::local::format-go       Format Go sources"
    @echo "  just quality::local::test-go         Test Go sources"
    @echo "  just quality::local::lint-zig        Lint Zig sources"
    @echo "  just quality::local::format-zig      Format Zig sources"
    @echo "  just quality::local::test-zig        Test Zig sources"

# Check file encodings for non-ASCII characters
ascii:
    "{{ just_executable() }}" _engine-run ascii

# Verify @since version tags
version:
    "{{ just_executable() }}" _engine-run since

# Verify every first-party source file ends in a newline
final_newline:
    "{{ just_executable() }}" _engine-run final-newline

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

lint-zig:
    "{{ just_executable() }}" quality::local::gate lint-zig

format-zig:
    python3 scripts/checks/check_zig.py --require --format

test-zig:
    "{{ just_executable() }}" quality::local::gate test-zig

# Run a specific CI gate natively by name
gate name:
    #!/usr/bin/env bash
    set -euo pipefail
    /bin/bash -p scripts/ci.sh --gate "{{ name }}"
