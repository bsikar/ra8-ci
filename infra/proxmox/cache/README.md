# Proxmox Lab Cache Services

This directory holds the systemd unit and example environment for the
authenticated Go `ra8-ci cache-server` (`engine/internal/cache/`) running on
`127.0.0.1:8082` behind Nginx `/zig-cache/` or controller SSH reverse tunnels.

All build caches—shared Zig packages (Layer 1), compiled emulator/tool
artifacts (Layer 2), and repo-isolated CAS blobs/manifests (Layer 3)—are served
exclusively by `ra8-ci cache-server` with HMAC-SHA256 bearer tokens. The legacy
unauthenticated Python `/emu-cache/` server (`lab_artifact_server.py`) has been
retired.
