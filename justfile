# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
#
# Root justfile for ra8ci.

mod infra 'just/infra.just'

benchci_revision := "56e1dca1ee877c4ba124ec3d033cb9ca590bdcdb"

# Show help menu
default:
    @echo "ra8ci - Control plane for CI, the lab, and the board"
    @echo ""
    @echo "COMMANDS:"
    @echo "  just infra::list    List declared fleet hosts in infra/fleet.yml"
    @echo "  just check          Run every repository check (Go and Python)"
    @echo "  just engine-source <archive>  Export standalone BenchCI source"
    @echo "  just engine-build <checkout> <output>  Build the pinned hosted engine"
    @echo "  just check-integration  Run the store integration tests (needs podman)"
    @echo "  just setup-python   Create .venv from uv.lock"
    @echo "  just setup-ansible  Install pinned Ansible Galaxy collections"
    @echo ""
    @echo "Run 'just --list' or 'just infra' for available commands."

# Run report-only staleness report of pinned vs latest upstream versions
staleness *args:
    go -C tools/ra8ci run . staleness {{ args }}

# Export production Go source and licensing from the committed tree.
engine-source archive:
    git archive --format=tar --output={{ quote(archive) }} HEAD LICENSE tools/ra8ci ':(exclude)tools/ra8ci/catalog' ':(exclude)tools/ra8ci/internal/staleness/pins.json' ':(exclude,glob)tools/ra8ci/**/*_test.go' ':(exclude,glob)tools/ra8ci/**/*.golden'

# Build the reviewed hosted engine from a private local clone (Linux).
engine-build checkout output:
    #!/usr/bin/env bash
    set -euo pipefail
    checkout="$(realpath -- {{ quote(checkout) }})"
    output="$(realpath -m -- {{ quote(output) }})"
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
    git -C "$checkout" worktree add --detach "$temp/source" "$revision"
    GOWORK=off CGO_ENABLED=0 go -C "$temp/source/tools/ra8ci" build \
        -trimpath -tags externalcatalog -o "$output" .

# Create or update .venv from uv.lock (the dev and infra dependency groups)
setup-python:
    uv sync --locked

# Install exact Ansible Galaxy collections into .ansible/collections (Linux/macOS)
setup-ansible:
    /bin/bash -p scripts/dev/setup_ansible.sh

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
    go build -tags externalcatalog -o /dev/null .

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
    python3 -B infra/proxmox/plane/ra8ci_plane_state_selftest.py
    python3 -B infra/proxmox/plane/ra8ci_plane_locking_selftest.py
    python3 -B infra/terraform/service_runtime_selftest.py --source . --scratch "$(mktemp -d)"
    python3 -B infra/terraform/service_import_selftest.py --source . --scratch "$(mktemp -d)"
    python3 -B -O infra/terraform/service_import_selftest.py --source . --scratch "$(mktemp -d)"
    python3 -B -I infra/terraform/proxmox_token_expiry.py --selftest
    python3 -B -I infra/network/tailscale_route_guard.py --selftest
    python3 -B -I infra/bench/custodian_preflight.py --selftest
    python3 -B -I infra/bench/custodian_sign_neutral.py --selftest
    python3 -B -I scripts/dev/fleet_mutation_lock.py --selftest
    python3 -B -I infra/proxmox/plane/ra8ci_plane_firewall.py --selftest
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
    cd tools/ra8ci
    go test -count=1 -tags integration ./...
