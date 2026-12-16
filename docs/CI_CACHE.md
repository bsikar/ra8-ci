# Shared Remote Zig Build & Artifact Cache (`ra8-ci-cache`)

The `ra8-ci` shared remote Zig build and artifact cache cuts ephemeral VM CI turnaround from ~30m cold builds toward a `<5m` warm-cache target across `bsikar/ra8-firmware` and `bsikar/ra8-emulator` while preserving strict per-repository isolation and fail-open resilience.

---

## 1. Architecture

```
  Ephemeral Runner VM (Linux / Windows)
  ├─ ZIG_GLOBAL_CACHE_DIR (/home/ra8ci/.cache/zig or C:\ProgramData\ra8\zig-cache)
  ├─ Pre-job:  ra8-ci cache prefetch  (fail-open, SHA-256 verified)
  └─ Post-job: ra8-ci cache sync      (fail-open, content-addressed upload)
          │
          ├── Proxmox (vmbr19): http://10.250.19.1:8080/zig-cache/ ─▶ Nginx ─▶ 127.0.0.1:8082
          └── Azure / GCP / Hyper-V: controller SSH reverse tunnel (-R)  ───▶ 127.0.0.1:8082
                                                                                │
                                                                                ▼
                                                                   ra8-ci cache-server
                                                                   (engine/internal/cache)
                                                                      │       │       │
                                                           ┌──────────┘       │       └──────────┐
                                                           ▼                  ▼                  ▼
                                                    Local POSIX         MinIO / S3          Azure Blob
                                                (/srv/ra8ci-data)   (SeaweedFS :3900)    (SharedKey/SAS)
```

### Core Components

- **Cache Engine (`engine/internal/cache/`)**: Content-addressed blob store (`repos/<owner>/<repo>/blobs/<sha256[0:2]>/<sha256>`) and logical key manifests (`repos/<owner>/<repo>/manifests/<key>.json`) with HTTP `GET`/`HEAD`/`PUT`/`DELETE` handlers and live metrics.
- **CLI Subcommands (`engine/internal/cli/cache_cli.go`)**:
  - `ra8-ci cache-server`: Runs the cache HTTP(S) server, periodic 15-minute LRU/TTL pruning, and atomic JSON metrics snapshot export (`RA8_CI_CACHE_METRICS_FILE`).
  - `ra8-ci cache prefetch` / `ra8-ci cache sync`: Cross-platform (Linux & Windows) deterministic `.tar.gz` pack/unpack helpers that sync `ZIG_GLOBAL_CACHE_DIR` fail-open.
  - `ra8-ci cache get|put|metrics|mint-token`: Operator utilities for manual artifact inspection and scoped token minting.
- **Systemd & Ansible Support**:
  - `infra/proxmox/cache/ra8-ci-cache.service` & `ra8-ci-cache.env.example`
  - `infra/ansible/ra8ci-service/cache-unit.yml`, `templates/ra8-ci-cache.service.j2`, `templates/ra8-ci-cache.env.j2`, and optional `"cache"` blocks in `templates/controller-*.json.j2`
  - `infra/ansible/roles/lab_cache/templates/nginx-lab-cache.conf.j2` (`/zig-cache/` reverse proxy on `pve1` `vmbr19`)
- **Dashboard Telemetry (`engine/internal/dashboard/`)**: Exposes `cache` (hit-rate %, hits/misses, download/upload bandwidth, storage utilization, evictions, corrupt-object count, and per-repo breakdown) in `/dashboard/api/overview` and renders a summary card in the fleet UI.

---

## 2. Cache Sizing & Eviction Policy

### Quotas and Retention

| Parameter | Environment Variable | Default | Notes |
| --- | --- | --- | --- |
| Aggregate Storage Cap | `RA8_CI_CACHE_MAX_BYTES` | `21474836480` (20 GiB) | Global LRU ceiling across all repositories |
| Per-Repository Cap | `RA8_CI_CACHE_MAX_REPO_BYTES` | `0` (disabled) | Optional per-repo sub-quota within global cap |
| Max Single Object | `RA8_CI_CACHE_MAX_OBJECT_BYTES` | `536870912` (512 MiB) | Streaming `PUT` and `GET` limit |
| Idle Object TTL | `RA8_CI_CACHE_TTL` | `336h` (14 days) | Objects unaccessed past TTL are evicted on prune |

### Recommended Sizing

- A compressed `ZIG_GLOBAL_CACHE_DIR` (`p/`, `b/`, `z/`, `o/`, excluding `tmp/` and `*.lock`) typically measures **150–450 MiB** per platform (`linux/amd64` and `windows/amd64`) across `ra8-firmware` and `ra8-emulator`.
- A **20 GiB** aggregate quota retains **40–100** recent branch/dependency generations across both repositories with headroom for concurrent PRs.
- Keep `RA8_CI_CACHE_MAX_BYTES` at `<= 50%` of free space on `/srv/ra8ci-data` (or the dedicated SeaweedFS/MinIO cache bucket) so Postgres WAL and Terraform state storage are never starved.

### Bounded LRU Eviction

1. **Startup Index**: `NewStore` enumerates existing objects under `repos/` from the active backend (`local`, `s3`, or `azure-blob`) and reconstructs the in-memory `container/list` LRU order from modification/access timestamps.
2. **Hit-Time Promotion**: Every verified `GET`, `HEAD`, or deduplicated `PUT` updates the blob's access timestamp (`Touch` via `os.Chtimes` on local POSIX) and moves it to the front (MRU) of the LRU list.
3. **Write-Time & Periodic Pruning**: When a `PUT` causes `MaxRepoBytes` or `MaxTotalBytes` to be exceeded, `planEvictionsLocked` evicts tail (LRU) entries (never evicting the object currently being committed), deletes them from the backend, and removes any dangling manifests referencing evicted SHA-256 digests. A background ticker also runs `Store.Prune` every 15 minutes to enforce `RA8_CI_CACHE_TTL`.

---

## 3. Security Model & Fail-Open Resilience

### Per-Repository Isolation & Scoped Tokens

- Every cache route is scoped by `/v1/cache/{owner}/{repo}/...` (`ValidateRepo` rejects path traversal, `..`, and malformed segments).
- Authentication uses HMAC-SHA256 bearer tokens (`SignToken` / `VerifyToken` in `engine/internal/cache/token.go`) signed with an owner-only base64 key (`RA8_CI_CACHE_KEY_FILE`, `0400` or `0600`).
- Each `TokenClaims` payload binds:
  - `res`: Runner VM reservation ID
  - `repo`: Exact `owner/repo` slug (`*` is permitted only for `metrics` scope)
  - `scope`: `read`, `readwrite`, or `metrics`
  - `exp`: Short-lived expiration (3 hours for ephemeral runner VMs)
- A token minted for `bsikar/ra8-firmware` cannot read or write `bsikar/ra8-emulator` (`403 Forbidden`).
- Setting `"read_only_prs": true` in controller configuration mints `ScopeRead` tokens for pull-request refs while reserving `ScopeReadWrite` for `dev`/`main` builds, preventing untrusted PR branches from overwriting shared branch cache manifests.

### End-to-End Integrity Verification

- **On `PUT`**: `Store.PutBlob` streams uploads through a SHA-256 hasher bounded by `MaxObjectBytes` before committing to the backend; mismatched digests return `400 Bad Request` (`ErrDigestMismatch`).
- **On Server `GET`**: `Store.GetBlob` streams from the backend through a SHA-256 hasher into a temporary file before returning `200 OK`. If stored bytes are corrupt or tampered, the server deletes the corrupt object, increments `corrupt_objects`, raises a `cache_integrity` alert on the dashboard, and returns `404 Not Found`.
- **On Client Unpack**: `Client.GetBlobToFile` and `UnpackArchiveVerified` verify the downloaded archive SHA-256 against the manifest's `blob_sha256` before extracting. `safeArchiveTarget` rejects path traversal (`..`), absolute paths, NUL bytes, and non-regular/symlink entries.

### Fail-Open Guarantee

Remote caching is strictly an optimization and never a single point of failure:

- If `ra8-ci-cache.service` is stopped, unreachable, times out (`prefetch_timeout_seconds`, default `45s`), returns HTTP `5xx`, or serves a corrupt/tampered object, `PrefetchZigCache` and `SyncZigCache` discard any staging files, preserve the existing `ZIG_GLOBAL_CACHE_DIR`, emit a warning to stderr, and return exit code `0` (`SyncResult.FailOpen = true`).
- `ra8-ci` controller bootstrap (`configureLinuxCacheHook`, `configureWindowsCacheHook`) is likewise fail-open: tunnel or prefetch failures log a warning and proceed to start the ephemeral JIT runner cleanly.

---

## 4. Warm-Cache Configuration (`ra8-firmware` & `ra8-emulator`)

### Cache Key Derivation

`ResolveZigManifestKeys` derives two manifest keys per repository and target:

1. **Primary Key**: `zig-<scope>-<os>-<arch>-<zigver>-<sha16>`, where `<sha16>` hashes `OS`, `Arch`, `ZigVersion`, `Scope`, and all `build.zig` / `build.zig.zon` files in the workspace.
2. **Fallback Key**: `zig-<scope>-<os>-<arch>-<zigver>-latest`, used automatically when a PR modifies `build.zig` or `build.zig.zon` so unchanged dependency packages (`p/`) and stdlib objects (`z/`, `o/`) are still warm-restored before `zig build` runs.

### Repository Tuning Notes

- **`bsikar/ra8-firmware` (`test-suites` shards 1..4, `host-builds`, `build-examples-pr`)**:
  - Ephemeral VMs export `ZIG_GLOBAL_CACHE_DIR=/home/ra8ci/.cache/zig` via `jit.env` and `/etc/profile.d/ra8-toolchains.sh`.
  - Pre-warming `ZIG_GLOBAL_CACHE_DIR` before the runner accepts a job avoids repeating upstream `zig fetch` package downloads and Zig stdlib/compiler-rt/libc compilation on every shard (`test-suites` 1..4 all reuse the shared `linux-amd64-0.17.0` cache archive).
  - Keep `ZIG_GLOBAL_CACHE_DIR` distinct from per-workspace `.zig-cache`; the cache client excludes `tmp/` and `*.lock` files to prevent stale lock contention.
- **`bsikar/ra8-emulator` (`emulator-lint`, `emulator-suites`, `emulator-debug-conformance`, `emulator-provisioning`, `emulator-windows`)**:
  - Linux image setup (`infra/azure/images/setup_linux_image.sh`, `infra/gcp/images/setup_linux_image.sh`, `infra/hyperv/bake-ci-toolchain.sh`) pre-creates `/home/ra8ci/.cache/zig` and exports `ZIG_GLOBAL_CACHE_DIR`.
  - Windows image setup (`infra/azure/images/setup_windows_image.ps1`) sets machine `ZIG_GLOBAL_CACHE_DIR=C:\ProgramData\ra8\zig-cache`, and `startWindowsJITRunner` pre-warms it via `ra8-ci.exe cache prefetch` before launching `C:\ra8-ci-runner\run.cmd`.

---

## 5. Deployment & Verification

### Enabling on `ra8ci-plane` via Ansible

Set in the private Ansible inventory/vars when converging `infra/ansible/ra8ci-service/site.yml`:

```yaml
ra8_ci_cache_enabled: true
ra8_ci_cache_listen_addr: "127.0.0.1:8082"
ra8_ci_cache_backend: "local" # or "s3" for SeaweedFS/MinIO
ra8_ci_cache_dir: "/srv/ra8ci-data/cache"
ra8_ci_cache_max_bytes: 21474836480
ra8_ci_cache_key_b64: "<32+ random bytes base64 from OpenBao>"
ra8_ci_cache_server_url: "http://127.0.0.1:8082" # reverse-tunneled for Azure/GCP/Hyper-V
```

### Checking Live Status & Metrics

- Systemd unit: `systemctl status ra8-ci-cache.service`
- Dashboard API: `GET /dashboard/api/overview` (inspect `.cache` and `.alerts`)
- Local CLI smoke check:

```bash
ra8-ci cache metrics --url http://127.0.0.1:8082 --token-file /run/ra8-ci-cache/metrics.token
```
