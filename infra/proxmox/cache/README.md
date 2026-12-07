# Lab artifact server, LRU cache pruning, and HIL TLS ingress guard

`infra/proxmox/cache/` holds the Proxmox host services backing `/emu-cache/`
and `/hil-artifacts/` behind Nginx:

- `lab_artifact_server.py` -> `/usr/local/libexec/ra8-lab-artifact-server.py`
  (`ra8-lab-artifact-server.service`, loopback `127.0.0.1:8081`). Provides
  atomic staging-and-rename uploads, SHA-256 sidecar verification, hit-time LRU
  recency stamp updates for `/emu-cache/<commit>-<arch>-<zig_ver>-<flags_hash>.bin`,
  and `/hil-artifacts/<run_id>/<sha>/<board>/<file>` handoff.
- `lab_cache_prune.py` -> `/usr/local/libexec/ra8-lab-cache-prune.py`
  (`ra8-lab-cache-prune.service` + `ra8-lab-cache-prune.timer`, every 15m).
  Enforces a bounded LRU quota on `/emu-cache/` (default 4 GiB) and TTL + LRU
  quota cleanup on `/hil-artifacts/` (default 24h TTL, 2 GiB quota).
- `ra8ci_cache_firewall.py` -> `/usr/local/sbin/ra8ci_cache_firewall.py`
  (`ra8ci-cache-firewall.service`). Owns `table inet ra8ci_cache` from a
  root-owned `0600` `/etc/ra8ci/cache-network.env` (never committed):

```sh
LAN_IF=vmbr1
LAN_IP=<host LAN address>
HIL_TLS_PORT=8444
HIL_READ_CLIENTS=<Tailscale subnet-router LAN address>
CACHE_PORT=8080
APT_PORT=3142
CACHE_LAN_CLIENTS=<controller LAN address>
```

The HIL bench reaches `/hil-artifacts/` read-only over HTTPS+mTLS on
`HIL_TLS_PORT` (`GET`/`HEAD` only, `limit_except GET HEAD { deny all; }`,
`X-RA8-Read-Only: 1`), while ephemeral runners on the isolated lab bridge
upload and fetch over HTTP on `:8080`.
