# Self-Hosting `ra8-ci` on a Single Linux Server

This guide walks through deploying `ra8-ci` on a single Linux host using
PostgreSQL 17 and the built-in `container` runner driver (`podman` or `docker`),
with **no Proxmox, k3s, OpenBao, FortiGate, or physical HIL hardware required**.

For the task-catalog and authorization contract see
[`engine/docs/INTEGRATION.md`](../engine/docs/INTEGRATION.md). For an optional
multi-tier home-lab reference architecture (Azure, GCP Spot, Proxmox, Hyper-V,
HIL bench) see [`INFRASTRUCTURE.md`](INFRASTRUCTURE.md) and
[`CI_FLEET.md`](CI_FLEET.md).

---

## 1. Prerequisites

- Linux host (`x86_64` or `arm64`) with Go `1.27.1`, `just`, and `podman` (or `docker`)
- PostgreSQL 17 (native package or container)
- TLS certificates from a private CA for server + client mTLS

## 2. Build the Binary

Build the full binary (includes the built-in `container` driver plus all
optional cloud/hypervisor adapters):

```sh
just adapter-build ./ra8-ci
# Or install directly via Go:
go install github.com/bsikar/ra8-ci/tools/ra8-ci-adapter/ra8-ci@latest
```

> **Note:** Building directly inside `engine/` (`go build .`) produces a smaller
> `engine` binary containing only the built-in `container` provider (no Azure,
> GCP, Proxmox, or Hyper-V adapters).

## 3. Initialize Your Project Catalog

Inside your target Git repository:

```sh
ra8-ci init      # scaffolds .ra8-ci/tasks.json, sha256.txt, deployment.yaml, controller.example.json
ra8-ci doctor    # verifies checkout, catalog digest pin, and tooling
ra8-ci tasks     # lists reviewed tasks
ra8-ci smoke     # runs the scaffolded smoke task locally
```

## 4. Provision PostgreSQL & Migrate

Create a database and role (or start a loopback PostgreSQL 17 container) and run
all 39 schema migrations:

```sh
export RA8_CI_MIGRATION_DATABASE_URL="postgres://ra8ci_migrate:<password>@127.0.0.1:5432/ra8ci?sslmode=disable"
ra8-ci db migrate
```

## 5. Minimal `deployment.yaml` & Server Startup

Board access is deny-by-default. Supply an empty `board_repositories` map when
not attaching physical HIL hardware:

```yaml
# /etc/ra8-ci/deployment.yaml
version: 1
board_repositories: {}
```

Start the mTLS control-plane server:

```sh
export RA8_CI_CATALOG_FILE="/path/to/repo/.ra8-ci/tasks.json"
export RA8_CI_CATALOG_SHA256="$(cat /path/to/repo/.ra8-ci/sha256.txt)"
export RA8_CI_DEPLOYMENT_FILE="/etc/ra8-ci/deployment.yaml"
export RA8_CI_DATABASE_URL="postgres://ra8ci_service:<password>@127.0.0.1:5432/ra8ci?sslmode=disable"
export RA8_CI_LISTEN_ADDR="127.0.0.1:8443"
export RA8_CI_TLS_CERT="/etc/ra8-ci/certs/server.crt"
export RA8_CI_TLS_KEY="/etc/ra8-ci/certs/server.key"
export RA8_CI_CLIENT_CA="/etc/ra8-ci/certs/ca.crt"
export RA8_CI_TERRAFORM_STATE_KEY_FILE="/etc/ra8-ci/state.key"

ra8-ci server
```

## 6. Ephemeral Runners with the Built-In `container` Driver

Configure a scale-set controller pointing at `"provider": "container"` (no cloud
accounts or OpenTofu needed):

```json
{
  "provider": "container",
  "provider_config": {
    "runtime": "podman",
    "image": "docker.io/library/debian:bookworm-slim",
    "network": "none",
    "allowed_slots": ["slot-1", "slot-2"],
    "cpus": 2,
    "memory_mb": 2048
  }
}
```

## 7. Optional: Read-Only Fleet Dashboard Without Kubernetes

The control-plane server serves the read-only Fleet Console at `/dashboard/`
over mTLS. To access it without k3s/Traefik, place a loopback reverse proxy
(Nginx or Caddy) in front of `127.0.0.1:8443` presenting an authorized observer
client certificate registered in PostgreSQL `api_principals` and `api_grants`.
See [`infra/k8s/dashboard/README.md`](../infra/k8s/dashboard/README.md) for the
observer grant model and Traefik reference config.
