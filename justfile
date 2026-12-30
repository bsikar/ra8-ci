# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
#
# Root justfile for ra8-ci.

mod infra 'just/infra.just'
mod quality 'just/ci.just'
mod hil 'just/hil.just'
mod workspace 'just/ws.just'

# Show help menu
default:
    @echo "ra8-ci - Control plane for CI, the lab, and the board"
    @echo ""
    @echo "COMMANDS:"
    @echo "  just infra                    Fleet infrastructure and Ansible management (run for its menu)"
    @echo "  just quality                  Quality & CI suite overview"
    @echo "  just hil                      HIL bench operations"
    @echo "  just workspace                Agent workspaces & CI status"
    @echo "  just infra::list              List declared fleet hosts in infra/fleet.yml"
    @echo "  just check                    Run every repository check (Go and Python)"
    @echo "  just check-go                 Go: gofmt clean, vet for linux/windows/darwin, then tests"
    @echo "  just check-adapter            Test all provider adapters (Azure, GCP, Proxmox, Hyper-V) against engine/"
    @echo "  just check-scripts            Run every Python check with its selftest, then scan the tree"
    @echo "  just ci                       Run the full CI gate suite"
    @echo "  just engine-build <output>    Build the unified ra8-ci engine binary"
    @echo "  just adapter-build <output>   Build the ra8-ci controller with all provider adapters"
    @echo "  just check-integration        Run the store integration tests (needs podman)"
    @echo "  just setup-python             Create .venv from uv.lock"
    @echo "  just setup-ansible            Install pinned Ansible Galaxy collections"
    @echo "  just staleness                Report pinned vs latest upstream tool versions"
    @echo ""
    @echo "Run 'just --list' for the machine-readable recipe list."

# Run the full CI gate suite. The disposable lab guest and local runs both
# enter the suite through this recipe.
ci *args:
    bash -p scripts/ci.sh {{ args }}

# Run report-only staleness report of pinned vs latest upstream versions
staleness *args:
    "{{ just_executable() }}" _engine-run staleness {{ args }}

# Build the unified ra8-ci engine binary cleanly (Linux/host).
engine-build output:
    cd engine && GOWORK=off CGO_ENABLED=0 go build -trimpath -o "$(realpath -m -- {{ quote(output) }})" .

# Build the ra8-ci controller with its provider adapters (Azure, GCP, Proxmox, Hyper-V) cleanly (Linux/host).
adapter-build output:
    cd tools/ra8-ci-adapter && GOWORK=off CGO_ENABLED=0 go build -trimpath -mod=readonly -o "$(realpath -m -- {{ quote(output) }})" ./ra8-ci

[positional-arguments]
_engine-run +args:
    #!/usr/bin/env bash
    set -euo pipefail
    export RA8_CI_CATALOG_FILE="${RA8_CI_CATALOG_FILE:-$PWD/catalog/tasks.json}"
    export RA8_CI_CATALOG_SHA256="${RA8_CI_CATALOG_SHA256:-$(cat "$PWD/catalog/sha256.txt")}"
    exec go -C "$PWD/engine" run . "$@"

# Create or update .venv from uv.lock (the dev and infra dependency groups)
setup-python:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ "$(uname -s)" = "Linux" ] && [ -x /usr/bin/python3 ]; then
        exec uv sync --locked --python /usr/bin/python3
    fi
    exec uv sync --locked

# Install exact Ansible Galaxy collections into .ansible/collections (Linux/macOS)
setup-ansible:
    /bin/bash -p scripts/dev/setup_ansible.sh

# Run every repository check: Go format, vet and tests, then the Python checks (Linux)
check: setup-python check-go check-adapter check-scripts

# Go: gofmt must be clean, vet for linux/windows/darwin, then the test suite
check-go:
    #!/usr/bin/env bash
    set -euo pipefail
    cd engine
    export GOWORK=off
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

# Test all provider adapters (Azure, GCP, Proxmox, Hyper-V) cleanly against local engine/.
check-adapter:
    #!/usr/bin/env bash
    set -euo pipefail
    cd tools/ra8-ci-adapter
    export GOWORK=off
    unformatted="$(gofmt -l .)"
    if [ -n "$unformatted" ]; then
        printf "gofmt needed:\n%s\n" "$unformatted" >&2
        exit 1
    fi
    go vet -mod=readonly ./...
    go test -mod=readonly -count=1 ./...

# Python checks: each proves itself with --selftest, then scans the tree
check-scripts:
    #!/usr/bin/env bash
    set -euo pipefail
    for check in check_file_size check_line_citations check_shebangs check_ruff check_errexit_masking check_no_ai_attribution; do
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
    /bin/bash -p scripts/dev/prepare_proxmox_lab_windows_template.sh --selftest
    /bin/bash -p scripts/ci/zig_seed_cache.sh --selftest
    /bin/bash -p scripts/ci/hoisted_plan.sh --selftest
    python3 -B -I scripts/ci/check_diamond_pins.py --selftest
    bash scripts/dev/ra8-dev.sh --selftest
    python3 -B -I scripts/dev/bootstrap_uv.py --selftest
    python3 -B -I scripts/dev/verify_locked_environment.py --selftest
    .venv/bin/python3 -B scripts/checks/check_ansible_collections.py --selftest
    /bin/bash -p scripts/dev/setup_ansible.sh --selftest
    .venv/bin/python3 -B scripts/dev/fleet.py selftest
    python3 -B infra/images/manifest_check.py --selftest
    python3 -B infra/images/manifest_check.py
    python3 -B infra/images/rebuild_candidates.py --selftest
    python3 -B infra/images/canary_gate.py --selftest
    python3 -B infra/images/gc_images.py --selftest
    python3 -B scripts/dev/verify_4tier_soak.py --selftest
    python3 -B infra/gcp/killswitch/main_selftest.py
    python3 -B infra/ansible/roles/dev_box/files/ra8-hil-runner-idle-stop.py --selftest
    python3 -B infra/terraform/lab-guest-policy.py --selftest
    python3 -B infra/k8s/mcp/verify_mcp_hosting.py --selftest
    python3 -B infra/k8s/mcp/verify_mcp_hosting.py
    python3 -B scripts/checks/test_hil_privileged.py --selftest
    python3 -B scripts/checks/check_powershell.py --selftest
    python3 -B scripts/checks/check_powershell.py
    python3 -B scripts/checks/run_selftests.py --selftest
    python3 -B scripts/checks/run_selftests.py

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
        if podman exec "$name" pg_isready -h 127.0.0.1 -U postgres -d ra8ci_test >/dev/null 2>&1; then
            break
        fi
        sleep 1
    done
    podman exec "$name" pg_isready -h 127.0.0.1 -U postgres -d ra8ci_test
    port="$(podman port "$name" 5432/tcp | head -n1)"
    port="${port##*:}"
    export RA8_CI_TEST_PG_DSN="postgres://postgres:itest@127.0.0.1:${port}/ra8ci_test?sslmode=disable"
    GOWORK=off go -C engine test -count=1 -tags integration ./...
