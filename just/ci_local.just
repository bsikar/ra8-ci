# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie

set working-directory := ".."

default:
    @echo "QUALITY & CI (LOCAL) - Formatters, Linters, Static Analysis & Testing"
    @echo "These commands run NATIVELY on your host machine."
    @echo ""
    @echo "COMMANDS:"
    @echo "  just quality::local::gate <name>                  Run a specific CI gate natively by name"
    @echo "  just quality::local::format                       Auto-format source code in place"
    @echo "  just quality::local::check                        Verify formatting without modifying files"
    @echo "  just quality::local::test                         Run host unit test suite"
    @echo "  just quality::local::fuzz [seconds] [runs]        Smoke-run every libFuzzer harness"
    @echo "  just quality::local::stack_usage                  Build firmware and enforce stack budgets"
    @echo "  just quality::local::sbom                         Regenerate the committed CycloneDX SBOM"
    @echo "  just quality::local::sbom_check                   Verify the committed CycloneDX SBOM"
    @echo "  just quality::local::vela_check                   Verify the generated Vela model header"
    @echo "  just quality::local::vela_regen                   Regenerate the fake Vela model header"
    @echo "  just quality::local::vela_compile <tflite> [out]  Compile a TFLite model with Vela"
    @echo "  just quality::local::ascii                        Check ASCII encoding across files"
    @echo "  just quality::local::final_newline                Verify every first-party source file ends in a newline"
    @echo "  just quality::local::version                      Verify @since version annotations"
    @echo "  just quality::local::test-go                      Run Go tests through the CI gate"
    @echo "  just quality::local::format-c                     Format C sources"
    @echo "  just quality::local::test-c                       Test C sources"
    @echo "  just quality::local::lint-go                      Lint Go sources"
    @echo "  just quality::local::format-go                    Format Go sources"
    @echo "  just quality::local::lint-rust                    Lint Rust sources"
    @echo "  just quality::local::format-rust                  Format Rust sources"
    @echo "  just quality::local::test-rust                    Test Rust sources"
    @echo "  just quality::local::lint-zig                     Lint Zig sources"
    @echo "  just quality::local::format-zig                   Format Zig sources"
    @echo "  just quality::local::test-zig                     Test Zig sources"

# Run every first-party formatter in place: C (clang-format), Go (gofmt),
# Python (ruff format), shell (shfmt), CMake (cmake-format), justfiles.
# Each language's scope is the same seam its CI gate reads, so nothing is

# formatted here that CI does not also check.
format:
    bash scripts/checks/format_tree.sh

format-c:
    bash scripts/checks/format_code.sh

test-c:
    "{{ just_executable() }}" quality::local::gate unit-tests

# Verify every language is formatted without modifying files
check:
    bash scripts/checks/format_tree.sh --check

# Check file encodings for non-ASCII characters
ascii:
    "{{ just_executable() }}" _engine-run ascii

# Verify @since version tags
version:
    "{{ just_executable() }}" _engine-run since

# Verify every first-party source file ends in a newline
final_newline:
    "{{ just_executable() }}" _engine-run final-newline

# Run host unit tests
test ubsan="0":
    #!/usr/bin/env bash
    set -euo pipefail
    if [ "{{ ubsan }}" = "1" ]; then
        bash tests/build_tests.sh --ubsan
        bash tests/run_tests.sh --ubsan
    else
        bash tests/build_tests.sh
        bash tests/run_tests.sh
    fi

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

lint-rust:
    "{{ just_executable() }}" quality::local::gate lint-rust

format-rust:
    python3 scripts/checks/check_rust.py --require --format

test-rust:
    "{{ just_executable() }}" quality::local::gate test-rust

lint-zig:
    "{{ just_executable() }}" quality::local::gate lint-zig

format-zig:
    python3 scripts/checks/check_zig.py --require --format

test-zig:
    "{{ just_executable() }}" quality::local::gate test-zig

# Smoke-run every registered libFuzzer harness with the former local defaults.
fuzz seconds="30" runs="10000" cc="" cxx="":
    #!/usr/bin/env bash
    set -euo pipefail
    bash scripts/checks/run_fuzz.sh --selftest  # PATHREF-OK: sibling repo
    CC="{{ cc }}" CXX="{{ cxx }}" FUZZ_RUNS="{{ runs }}" \
        bash scripts/checks/run_fuzz.sh --all "{{ seconds }}"  # PATHREF-OK: sibling repo

# Build every firmware app before reading the emitted .su files. Keeping both

# phases on registered gates preserves their toolchain and non-vacuity checks.
stack_usage:
    "{{ just_executable() }}" quality::local::gate build-cross
    "{{ just_executable() }}" quality::local::gate stack-usage

# Regenerate or verify the committed third-party CycloneDX inventory.
sbom:
    python3 scripts/gen/gen_sbom.py  # PATHREF-OK: sibling repo

sbom_check:
    /bin/bash -p scripts/ci.sh --gate sbom

# Verify, regenerate, or compile an Arm Ethos-U Vela model artifact.
vela_check:
    python3 tools/vela/src/vela_gen.py check tools/vela/models/npu_addk_fake.json tools/vela/generated/ra8_npu_model_addk_fake.h

vela_regen:
    python3 tools/vela/src/vela_gen.py emit tools/vela/models/npu_addk_fake.json -o tools/vela/generated/ra8_npu_model_addk_fake.h

vela_compile tflite out="build/vela":
    python3 tools/vela/src/vela_gen.py compile "{{ tflite }}" -o "{{ out }}"

# Run a specific CI gate natively by name
gate name:
    #!/usr/bin/env bash
    set -euo pipefail
    /bin/bash -p scripts/ci.sh --gate "{{ name }}"
