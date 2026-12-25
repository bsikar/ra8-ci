# Shared Remote Zig Build & Artifact Cache (`ra8-ci-cache`)

The `ra8-ci` shared remote Zig build and artifact cache implements a **Tier-Local 3-Layer `zstd` (level 3) Cache** (RFC 0002 section 5.2 / `RA8CI-376`) across all ephemeral CI runner tiers (Azure, GCP, Proxmox, and Hyper-V) without relying on GitHub Actions cache quotas or reverse-tunneling gigabytes of build objects across a residential WAN link.

---

## 1. Tier-Local 3-Layer Architecture

Each CI tier talks to a local cache backing store to keep network latency sub-second and residential WAN usage near zero:

- **Tier 1 (Azure ephemeral VMs):** `ra8-ci-cache` backed by **Azure Blob Storage LRS** (`backend=azure-blob`, `infra/terraform/environments/azure-lab/cache_storage.tf`) in the primary Azure region. Controllers point Azure VMs at a direct HTTPS endpoint (`use_reverse_tunnel: false`) and mint short-lived (3-hour) HMAC-SHA256 repo-scoped tokens (`read_only_prs: true`).
- **Tier 2 (Proxmox) & Tier 3 (Hyper-V):** Local LAN `ra8-ci-cache` backed by NVMe filesystem (`backend=local`) or `ra8ci-state` MinIO/SeaweedFS S3 (`backend=s3`).

### Four Cache Layers

| Layer | Storage / Endpoint | Contents | Access Policy |
|---|---|---|---|
| **Layer 0 (VM Seed)** | Baked `/opt/ra8/zig-seed-cache` -> hardlinked (`cp -al` / `os.Link`) into `$ZIG_GLOBAL_CACHE_DIR` at boot (`0 B` network) | Zig `0.17.0` `std` & `compiler-rt` for `thumb-freestanding-eabihf` (`cortex_m85`, `cortex_m33`) and `x86_64-linux-gnu` (`baseline`) | Baked read-only in golden images; skipped during Layer 3 delta uploads |
| **Layer 1 (Immutable Packages)** | `/v1/cache/shared/zig-pkg/<zig_pkg_hash>.tar.zst` | Immutable Zig package dependency trees (`p/<pkg_hash>`) compressed with `zstd` level 3 | Cross-repo read (`ScopeRead` or `ScopeReadWrite`), `ScopeReadWrite`-only publish, immutable write-once (`409 Conflict` on digest mismatch) |
| **Layer 2 (Harness & Tool Artifacts)** | `/v1/cache/<owner>/<repo>/artifacts/<name>/<content_key>.zst` | Prebuilt `ra8_eil.zst`, `ra8_ci_tools.zst`, `ra8_verify.zst` binaries | Strict `owner/repo` isolation; `ScopeRead` can fetch, `ScopeReadWrite` can publish |
| **Layer 3 (CAS Object Deltas)** | `POST /v1/cache/<owner>/<repo>/blobs/missing` + `/v1/cache/<owner>/<repo>/blobs/<sha256>` + SchemaVersion 2 manifest | Fine-grained `zstd` level-3 CAS blobs for `o/`, `h/`, `b/`, `z/` scoped by job family (`arm-m85`, `arm-m33`, `host-tests`, `eil-harness`) | Strict `owner/repo` isolation; PRs read-only when `read_only_prs: true` |

### HTTP API Routes

| Route | Auth Scope | Purpose |
|---|---|---|
| `GET /health/live` | Public | Liveness probe |
| `GET /v1/cache/metrics` | `metrics` (or loopback when `allow-unauth-local`) | Live hit/miss/bandwidth/storage/corrupt JSON telemetry |
| `POST /v1/cache/prune` | `metrics` (or loopback when `allow-unauth-local`) | Trigger immediate TTL & LRU quota enforcement |
| `GET/HEAD /v1/cache/shared/zig-pkg/{pkg}` | Any repo `read` or `readwrite` | Fetch or probe Layer-1 immutable `.tar.zst` Zig package |
| `PUT /v1/cache/shared/zig-pkg/{pkg}` | Any repo `readwrite` | Publish Layer-1 immutable `.tar.zst` package (`409` if different bytes already exist) |
| `GET/HEAD /v1/cache/{owner}/{repo}/artifacts/{name}/{key}` | Repo `read` or `readwrite` | Fetch or probe Layer-2 compiled harness/tool artifact |
| `PUT /v1/cache/{owner}/{repo}/artifacts/{name}/{key}` | Repo `readwrite` | Publish Layer-2 compiled harness/tool artifact |
| `POST /v1/cache/{owner}/{repo}/blobs/missing` | Repo `read` or `readwrite` | Batch probe up to `10,000` SHA-256 digests (`{"digests":[...]}` -> `{"missing":[...],"present":[...]}`) |
| `GET/HEAD /v1/cache/{owner}/{repo}/blobs/{sha256}` | Repo `read` or `readwrite` | Fetch or probe a single SHA-256 CAS blob |
| `PUT /v1/cache/{owner}/{repo}/blobs/{sha256}` | Repo `readwrite` | Upload a SHA-256-verified CAS blob |
| `GET /v1/cache/{owner}/{repo}/manifests/{key}` | Repo `read` or `readwrite` | Lookup v1 (tarball) or v2 (`cas-delta-zstd-v1`) logical manifest |
| `PUT/DELETE /v1/cache/{owner}/{repo}/manifests/{key}` | Repo `readwrite` | Commit or delete logical manifest (requires all referenced blobs present) |

---

## 2. Storage Sizing & Eviction

### Recommended Sizing

- Layer 0 eliminates `std` and `compiler-rt` compilation from both cold VMs and remote cache transfers (`0 B` network).
- Warm Layer-3 delta syncs typically transfer **1-15 MiB** of `zstd` (level 3) object deltas per job family instead of monolithic `150-450 MiB` tarballs.
- A **20 GiB** aggregate quota (`RA8_CI_CACHE_MAX_BYTES=21474836480`) retains dozens of active branch and job-family generations across repositories with ample headroom.
- Keep `RA8_CI_CACHE_MAX_BYTES` at `<= 50%` of free disk space on local NVMe backing hosts so Postgres WAL and state storage are never starved.

### Bounded LRU Eviction

- `Store` tracks every Layer-1 shared package, Layer-2 artifact, and Layer-3 CAS blob in an in-memory LRU index rebuilt from the configured backend (`local`, `s3`, or `azure-blob`) at startup.
- On every `PUT` (and every 15 minutes via the maintenance loop), objects exceeding `RA8_CI_CACHE_TTL` (default `336h` / 14 days) or exceeding `RA8_CI_CACHE_MAX_BYTES` / `RA8_CI_CACHE_MAX_REPO_BYTES` are evicted oldest-first along with `.meta.json` sidecars and any dangling v1/v2 manifests referencing evicted blobs.

---

## 3. Security, Integrity & Fail-Open Design

### HMAC-SHA256 Repo-Scoped Authentication

- Tokens are minted with a shared base64 HMAC-SHA256 signing key (`>= 32` random bytes, mode `0400`/`0600` at `RA8_CI_CACHE_KEY_FILE`).
- Each `TokenClaims` payload binds `res` (reservation ID), `repo` (`owner/repo`, or `*` for `metrics` only), `scope` (`read`, `readwrite`, `metrics`), and `exp` (3-hour lifetime on ephemeral runners).
- Cross-repository access to Layer-2 artifacts, Layer-3 blobs, and manifests is denied with `403 Forbidden`.
- Layer-1 shared packages (`p/`) allow cross-repo reads (`ScopeRead`/`ScopeReadWrite`) because Zig `--system` verifies cryptographic package hashes, while restricting writes strictly to `ScopeReadWrite` and enforcing write-once immutability (`409 Conflict`).
- Setting `"read_only_prs": true` mints `ScopeRead` tokens for pull requests so untrusted PR branches cannot publish shared packages, overwrite artifacts, or mutate branch manifests.

### End-to-End SHA-256 Verification

- **On `PUT`:** Server streams uploads through a SHA-256 hasher bounded by `MaxObjectBytes` before committing; mismatched digests return `400 Bad Request`.
- **On `GET`:** Server verifies stored bytes against path digest (Layer 3) or `.meta.json` digest (Layers 1 & 2) before streaming `200 OK`. Tampered or corrupt objects are deleted immediately, `corrupt_objects` is incremented, and `404 Not Found` is returned.
- **On Client Unpack / Decompress:** Client verifies compressed SHA-256 and uncompressed `raw_sha256` before atomic rename, rejecting path traversal (`..`), absolute paths, NUL bytes, and symlinks.

### Fail-Open Guarantee

Remote caching is strictly an optimization and never a build failure mode:

- Offline cache servers, timeouts, `403` write denials on read-only PRs, or corrupt remote objects discard staging files, preserve the existing `ZIG_GLOBAL_CACHE_DIR` (including Layer-0 seeded files), log a warning, and return exit code `0` (`SyncResult.FailOpen = true`; pass `--strict` to fail in diagnostic checks).

---

## 4. CLI Usage & Job Families

### Layer 0 — VM Seed Baking & Boot Hardlinking

- Golden image build (`setup_linux_image.sh`, `bake-ci-toolchain.sh`, `bake_proxmox_lab_template.sh`):
  ```bash
  scripts/ci/zig_seed_cache.sh bake --seed-dir /opt/ra8/zig-seed-cache
  ```
- Runner boot hardlink (`0 B` network; also invoked automatically by `ra8-ci cache prefetch --seed-dir /opt/ra8/zig-seed-cache`):
  ```bash
  ra8-ci cache seed --seed-dir /opt/ra8/zig-seed-cache --cache-dir "$ZIG_GLOBAL_CACHE_DIR"
  ```

### Layer 1 & Layer 2 — Packages and Compiled Harness/Tool Artifacts

```bash
# Publish / fetch compiled harness or CI tool binary with zstd level-3 compression
ra8-ci cache artifact-put --repo bsikar/ra8-firmware --name ra8_eil --key "${CONTENT_KEY}.zst" --file zig-out/bin/ra8_eil --compress
ra8-ci cache artifact-get --repo bsikar/ra8-firmware --name ra8_eil --key "${CONTENT_KEY}.zst" --out zig-out/bin/ra8_eil --decompress --executable

# Publish / fetch shared immutable Zig package archive
ra8-ci cache pkg-put --pkg "$ZIG_PKG_HASH" --file "${ZIG_PKG_HASH}.tar.zst"
ra8-ci cache pkg-get --pkg "$ZIG_PKG_HASH" --out "${ZIG_PKG_HASH}.tar.zst"
```

### Layer 3 — Scoped Job-Family Delta Sync

Pass `--job-family` (or `RA8_CI_CACHE_JOB_FAMILY`) to isolate object sets per workload (`arm-m85`, `arm-m33`, `host-tests`, `eil-harness`):

```bash
ra8-ci cache prefetch --repo bsikar/ra8-firmware --job-family arm-m85 --seed-dir /opt/ra8/zig-seed-cache --cache-dir "$ZIG_GLOBAL_CACHE_DIR"
ra8-ci cache sync     --repo bsikar/ra8-firmware --job-family arm-m85 --seed-dir /opt/ra8/zig-seed-cache --cache-dir "$ZIG_GLOBAL_CACHE_DIR"
```

---

## 5. Deployment Configuration Examples

### Tier 1 — Azure Blob Storage LRS (`backend=azure-blob`)

Provision the optional private LRS storage account and container with OpenTofu (`infra/terraform/environments/azure-lab/cache_storage.tf`, setting `enable_ci_cache_storage = true`), then configure `ra8-ci-cache`:

```yaml
ra8_ci_cache_enabled: true
ra8_ci_cache_backend: "azure-blob"
ra8_ci_cache_azure_endpoint: "https://<storage-account>.blob.core.windows.net"
ra8_ci_cache_azure_container: "ra8-ci-cache"
ra8_ci_cache_azure_prefix: "tier1"
ra8_ci_cache_azure_account_name: "<storage-account>"
ra8_ci_cache_azure_account_key: "<secret-from-openbao>"
ra8_ci_cache_read_only_prs: true
```

### Tier 2/3 — Local NVMe or MinIO/SeaweedFS S3 (`backend=local` / `backend=s3`)

```yaml
ra8_ci_cache_enabled: true
ra8_ci_cache_listen_addr: "127.0.0.1:8082"
ra8_ci_cache_backend: "s3" # or "local"
ra8_ci_cache_s3_endpoint: "http://127.0.0.1:3900"
ra8_ci_cache_s3_bucket: "ra8ci-zig-cache"
ra8_ci_cache_s3_use_path_style: true
ra8_ci_cache_read_only_prs: true
```

### Checking Live Status & Metrics

```bash
ra8-ci cache metrics --url http://127.0.0.1:8082 --token-file /run/ra8-ci-cache/metrics.token
```
