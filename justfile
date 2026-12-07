# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
#
# Root justfile for ra8ci.

mod infra 'just/infra.just'
mod quality 'just/ci.just'
mod hil 'just/hil.just'
mod workspace 'just/ws.just'

benchci_revision := "7a893111186a9da38d5fb9fdf63467910f856d17"

# Show help menu
default:
    @echo "ra8ci - Control plane for CI, the lab, and the board"
    @echo ""
    @echo "COMMANDS:"
    @echo "  just infra                              Fleet infrastructure and Ansible management (run for its menu)"
    @echo "  just quality                            Quality & CI suite overview"
    @echo "  just hil                                HIL bench operations"
    @echo "  just workspace                          Agent workspaces & CI status"
    @echo "  just infra::list                        List declared fleet hosts in infra/fleet.yml"
    @echo "  just check                              Run every repository check (Go and Python)"
    @echo "  just check-go                           Go: gofmt clean, vet for linux/windows/darwin, then tests"
    @echo "  just check-adapter                      Test the Proxmox adapter against the pinned source"
    @echo "  just check-scripts                      Run every Python check with its selftest, then scan the tree"
    @echo "  just ci                                 Run the full CI gate suite (the pinned-container entry)"
    @echo "  just engine-build <checkout> <output>   Build the pinned hosted engine"
    @echo "  just adapter-build <checkout> <output>  Build the pinned Proxmox controller"
    @echo "  just check-integration                  Run the store integration tests (needs podman)"
    @echo "  just setup-python                       Create .venv from uv.lock"
    @echo "  just setup-ansible                      Install pinned Ansible Galaxy collections"
    @echo "  just catalog-regen                      Regenerate catalog/tasks.json + digest, validate, print review checklist"
    @echo "  just staleness                          Report pinned vs latest upstream tool versions"
    @echo ""
    @echo "Run 'just --list' for the machine-readable recipe list."

# Run the full CI gate suite. The disposable lab guest and the devcontainer
# image documentation both enter the suite through this recipe.
ci *args:
    bash -p scripts/ci.sh {{ args }}

# Run report-only staleness report of pinned vs latest upstream versions
staleness *args:
    "{{ just_executable() }}" _engine-run staleness {{ args }}

# Build the reviewed hosted engine from a private local clone (Linux).
engine-build checkout output:
    "{{ just_executable() }}" _with-engine {{ quote(checkout) }} env CGO_ENABLED=0 go build -trimpath -o "$(realpath -m -- {{ quote(output) }})" .

# Build the RA8 controller with its Proxmox adapter and the pinned engine.
adapter-build checkout output:
    "{{ just_executable() }}" _with-adapter {{ quote(checkout) }} build -trimpath -o "$(realpath -m -- {{ quote(output) }})" ./benchci

[positional-arguments]
_with-adapter checkout action *args:
    #!/usr/bin/env bash
    set -euo pipefail
    "{{ just_executable() }}" _with-engine "$1" bash -euc '
        adapter="$1"
        shift
        temp="$(mktemp -d)"
        cleanup() {
            rm -f -- "$temp/adapter.mod" "$temp/adapter.sum"
            rmdir "$temp"
        }
        trap cleanup EXIT
        cp -- "$adapter/go.mod" "$temp/adapter.mod"
        cp -- "$adapter/go.sum" "$temp/adapter.sum"
        go -C "$adapter" mod edit -modfile="$temp/adapter.mod" -replace "github.com/bsikar/benchci=$PWD"
        action="$1"
        shift
        CGO_ENABLED=0 go -C "$adapter" "$action" -modfile="$temp/adapter.mod" -mod=readonly "$@"
    ' _ "$PWD/tools/benchci-adapter" "${@:2}"

# Run a command in a clean copy of the pinned source.
[positional-arguments]
_with-engine checkout +command:
    #!/usr/bin/env bash
    set -euo pipefail
    checkout="$(realpath -- {{ quote(checkout) }})"
    revision={{ quote(benchci_revision) }}
    if ! git -C "$checkout" cat-file -e "$revision^{commit}"; then
        printf 'BenchCI checkout lacks pinned commit %s\n' "$revision" >&2
        exit 1
    fi
    temp="$(mktemp -d)"
    cleanup() {
        if [ -d "$temp/source" ]; then
            git -C "$checkout" worktree remove "$temp/source"
        fi
        rmdir "$temp"
    }
    trap cleanup EXIT
    git -C "$checkout" worktree add --quiet --detach "$temp/source" "$revision"
    (
        cd "$temp/source"
        export GOWORK=off
        shift
        "$@"
    )

[positional-arguments]
_engine-run +args:
    #!/usr/bin/env bash
    set -euo pipefail
    export BENCHCI_CATALOG_FILE="${BENCHCI_CATALOG_FILE:-$PWD/catalog/tasks.json}"
    export BENCHCI_CATALOG_SHA256="${BENCHCI_CATALOG_SHA256:-$(cat "$PWD/catalog/sha256.txt")}"
    "{{ just_executable() }}" _with-engine "${BENCHCI_SOURCE_DIR:-../benchci}" go run . "$@"

# Re-pin the external catalog after edits and validate it with the engine.
catalog-regen:
    #!/usr/bin/env bash
    set -euo pipefail
    export BENCHCI_CATALOG_FILE="$PWD/catalog/tasks.json"
    BENCHCI_CATALOG_SHA256="$(go run scripts/catalog/canonical_digest.go "$BENCHCI_CATALOG_FILE")"
    export BENCHCI_CATALOG_SHA256
    if [ -n "${RA8CI_ENGINE:-}" ]; then
        tasks="$("$RA8CI_ENGINE" tasks)"
    else
        tasks="$(just _engine-run tasks)"
    fi
    printf '%s\n' "$BENCHCI_CATALOG_SHA256" > catalog/sha256.txt
    printf 'manifest validates: %s tasks at digest %s\n' "$(wc -l <<<"$tasks")" "$BENCHCI_CATALOG_SHA256"
    python3 scripts/catalog/review_checklist.py

# Create or update .venv from uv.lock (the dev and infra dependency groups)
setup-python:
    uv sync --locked

# Install exact Ansible Galaxy collections into .ansible/collections (Linux/macOS)
setup-ansible:
    /bin/bash -p scripts/dev/setup_ansible.sh

# Run every repository check: Go format, vet and tests, then the Python checks (Linux)
check: setup-python check-go check-adapter check-scripts

# Go: gofmt must be clean, vet for linux/windows/darwin, then the test suite
check-go:
    #!/usr/bin/env bash
    set -euo pipefail
    "{{ just_executable() }}" _with-engine "${BENCHCI_SOURCE_DIR:-../benchci}" bash -euc '
    unformatted="$(gofmt -l .)"
    if [ -n "$unformatted" ]; then
        printf "gofmt needed:\n%s\n" "$unformatted" >&2
        exit 1
    fi
    for os in linux windows darwin; do
        GOOS="$os" go vet ./...
    done
    go test -count=1 ./...
    go build -o /dev/null .
    '

# Test the adapter using the same pinned source used for its release.
check-adapter:
    "{{ just_executable() }}" _with-adapter "${BENCHCI_SOURCE_DIR:-../benchci}" test -count=1 ./...

# Python checks: each proves itself with --selftest, then scans the tree
check-scripts:
    #!/usr/bin/env bash
    set -euo pipefail
    for check in check_file_size check_line_citations check_shebangs check_ruff; do
        python3 "scripts/checks/${check}.py" --selftest
        python3 "scripts/checks/${check}.py"
    done
    .venv/bin/python3 -B -I infra/network/fg_bringup.py --selftest
    .venv/bin/python3 -B scripts/checks/check_fleet_declaration.py --selftest
    .venv/bin/python3 -B scripts/checks/check_fleet_declaration.py
    .venv/bin/python3 -B scripts/checks/check_hil_privilege_boundary.py --selftest
    .venv/bin/python3 -B scripts/checks/check_hil_privilege_boundary.py
    python3 -B scripts/dev/proxmox_lab_manage.py --selftest
    python3 -B scripts/dev/proxmox_lab_orphans.py --selftest
    RA8_TOFU_GUEST_VM_ID= /bin/bash -p infra/terraform/lab-guest.sh linux --selftest
    RA8_TOFU_GUEST_VM_ID= /bin/bash -p infra/terraform/lab-guest.sh windows --selftest
    python3 -B infra/proxmox/plane/ra8ci_plane_state_selftest.py
    python3 -B infra/proxmox/plane/ra8ci_plane_locking_selftest.py
    python3 -B infra/terraform/service_runtime_selftest.py --source . --scratch "$(mktemp -d)"
    python3 -B infra/terraform/service_import_selftest.py --source . --scratch "$(mktemp -d)"
    python3 -B -O infra/terraform/service_import_selftest.py --source . --scratch "$(mktemp -d)"
    python3 -B -I infra/terraform/proxmox_token_expiry.py --selftest
    python3 -B -I infra/network/tailscale_route_guard.py --selftest
    python3 -B -I infra/bench/custodian_preflight.py --selftest
    python3 -B -I infra/bench/custodian_sign_neutral.py --selftest
    python3 -B -I infra/bench/post_run_check.py --selftest
    python3 -B -I scripts/dev/fleet_mutation_lock.py --selftest
    python3 -B -I infra/proxmox/plane/ra8ci_plane_firewall.py --selftest
    python3 -B -I infra/proxmox/cache/lab_artifact_server.py --selftest
    python3 -B -I infra/proxmox/cache/lab_cache_prune.py --selftest
    python3 -B -I infra/proxmox/cache/ra8ci_cache_firewall.py --selftest
    /bin/bash -p scripts/dev/prepare_proxmox_lab_windows_template.sh --selftest
    python3 -B -I scripts/dev/bootstrap_uv.py --selftest
    python3 -B -I scripts/dev/verify_locked_environment.py --selftest
    .venv/bin/python3 -B scripts/checks/check_ansible_collections.py --selftest
    /bin/bash -p scripts/dev/setup_ansible.sh --selftest
    .venv/bin/python3 -B scripts/dev/fleet.py selftest

# Store integration tests against a throwaway loopback Postgres in podman (Linux)
check-integration:
    #!/usr/bin/env bash
    set -euo pipefail
    name="ra8ci-itest-$$"
    podman run -d --rm --name "$name" -p 127.0.0.1::5432 \
        -e POSTGRES_PASSWORD=itest -e POSTGRES_DB=ra8ci_test \
        docker.io/library/postgres:17-alpine >/dev/null
    trap 'podman rm -f "$name" >/dev/null' EXIT
    for _ in $(seq 60); do
        if podman exec "$name" pg_isready -U postgres -d ra8ci_test >/dev/null 2>&1; then
            break
        fi
        sleep 1
    done
    podman exec "$name" pg_isready -U postgres -d ra8ci_test
    port="$(podman port "$name" 5432/tcp | head -n1)"
    port="${port##*:}"
    export RA8CI_TEST_PG_DSN="postgres://postgres:itest@127.0.0.1:${port}/ra8ci_test?sslmode=disable"
    "{{ just_executable() }}" _with-engine "${BENCHCI_SOURCE_DIR:-../benchci}" go test -count=1 -tags integration ./...
