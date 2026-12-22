# Proxmox Lab Cache Services

This directory holds the host-side services backing `/emu-cache/` behind Nginx
on the Proxmox host (`<cache-host>:8080`, reachable only from ephemeral CI VMs
on `vmbr19`), plus the shared remote Zig build & artifact cache unit:

- `lab_artifact_server.py` -> `/usr/local/libexec/ra8-lab-artifact-server.py`
  (`ra8-lab-artifact-server.service`). Loopback HTTP backend on
  `127.0.0.1:8081` implementing `/emu-cache/<key>.bin|.sha256` with staged
  atomic PUT/MOVE, sidecar digest verification, and hit-time LRU updates.
- `lab_cache_prune.py` -> `/usr/local/libexec/ra8-lab-cache-prune.py`
  (`ra8-lab-cache-prune.service` + `.timer`). Periodic bounded-quota LRU
  cleanup on `/emu-cache/` (default 4 GiB quota).
- `ra8-ci-cache.service` & `ra8-ci-cache.env.example` -> systemd unit for
  `ra8-ci cache-server` (content-addressed Zig build & artifact cache with
  HMAC-SHA256 repo-isolated auth, bounded LRU eviction, and local/MinIO/S3/Azure
  Blob backing store). See `docs/CI_CACHE.md` for full deployment and sizing notes.
