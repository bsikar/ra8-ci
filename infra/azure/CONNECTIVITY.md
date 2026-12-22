# Azure Runner Lab Connectivity Design

Zero-fixed-cost connectivity design between `ra8ci-plane` (Proxmox control plane
VM) and ephemeral Azure CI runners across all 8 US regions.

## Traffic Flows Required

1. **SSH bootstrap (`ra8ci-plane` -> Azure runner `22/TCP`)**:
   - The `ra8-ci` controller invokes `PrepareGuestSSH` (`labsupply.GuestSSHTarget`)
     and `sshGuestBootstrapper` to upload `ra8-ci` / `actions-runner`, write
     `/run/ra8-ci-jit/jit.env`, and start `ra8-ci-jit-runner.service`.
   - Applies identically to Linux (`cloud-init`/OpenSSH) and Windows Server 2025
     (OpenSSH Server on `22/TCP`).
2. **GitHub Actions + toolchain egress (Azure runner -> Internet `443/TCP`)**:
   - Ephemeral runners pull jobs from GitHub Actions, fetch crates/Zig/apt
     packages, and stream job logs.
3. **HIL ELF artifact upload (Azure runner -> `ra8ci-plane:8445`, `RA8_CI_HIL_ARTIFACTS_URL`)**:
   - `github_controller_bootstrap.go` mints a short-lived HMAC-SHA256 upload
     token (`/run/ra8-ci-hil/upload.token`) and installs `/etc/ra8-ci/hil-upload-ca.crt`
     **only** for allowlisted `main` workflow refs (never PR/`dev` runs).
   - The runner uploads ELF binaries over TLS to `RA8_CI_HIL_ARTIFACTS_URL`
     (`https://<endpoint>:8445`) so the local HIL bench can pull and flash them.

## Current Proxmox Plane Constraints

`infra/proxmox/plane/ra8ci_plane_firewall.py` isolates `ra8ci-plane` on its
dedicated bridge (`PLANE_BRIDGE`, `10.250.x.x`):

- Outbound from `PLANE_BRIDGE` currently permits **only** `udp/{53,123}`,
  `tcp/{53,80,443}`, and explicit `PLANE_EGRESS_ENDPOINTS` (`ip:port`).
- Outbound to all private/CGNAT ranges (`10.0.0.0/8`, `172.16.0.0/12`,
  `192.168.0.0/16`, `100.64.0.0/10`, `169.254.0.0/16`) is dropped.
- Port `8445` (`PLANE_HIL_UPLOAD_PORT`) is currently reachable only from the
  local Proxmox runner bridge (`PLANE_RUNNER_BRIDGE`), with no WAN DNAT rule.
- `ra8ci-plane` is not currently enrolled in the tailnet (`tailscale status`
  shows only `dev`, `k3s-pve`, `pi5-star`, and operator endpoints).

## Zero-Fixed-Cost Connectivity Options

To avoid Azure NAT Gateways (`~$32/mo` fixed per region) and Azure VPN Gateways
(`~$27+/mo` fixed), all connectivity uses either per-VM dynamic Standard Public
IPs (`~$0.005/hr` only while a VM is live, `DeleteOption=Delete`) or an
ephemeral Tailscale/Headscale overlay (`$0/mo`).

### Path A: Direct Per-VM Public IP + Locked-Down NSG (Immediate)

1. **Runner VNet / NSG (`nsg-ra8ci-runners-<region>`)**:
   - Priority `100` (`AllowLabSSH`): allow `22/TCP` inbound **only** from the
     lab public egress CIDR (`<LAB_EGRESS_IP>/32`, passed at runtime to
     `bootstrap_regions.sh --ssh-source-cidrs`).
   - Priority `4000` (`DenyInternetInbound`): deny all other inbound traffic from
     `Internet` (blocks `22/TCP` from the world, `3389/TCP` RDP, `5985/5986` WinRM).
   - Standard dynamic Public IP is attached to the VM NIC with
     `DeleteOption=Delete` so outbound `443/TCP` works without a NAT Gateway and
     the PIP is deleted atomically with the VM.
2. **Enabling `ra8ci-plane` -> Azure `22/TCP` SSH bootstrap**:
   - Add an outbound `tcp dport 22` rule (excluding `PRIVATE_RANGES`) to
     `infra/proxmox/plane/ra8ci_plane_firewall.py` on `PLANE_BRIDGE -> LAN_IF`,
     **or** route controller SSH through a restricted `ProxyJump` / SSH bastion
     over `PLANE_EGRESS_ENDPOINTS` if `PLANE_BRIDGE` must stay `443`-only.
3. **Enabling `RA8_CI_HIL_ARTIFACTS_URL` (`8445/TCP`)**:
   - **Recommended zero-router-forward pattern (SSH reverse tunnel)**: during
     `PrepareGuestSSH` / Linux `main` bootstrap, open a bound reverse port forward
     (`ssh -R 127.0.0.1:8445:<PLANE_IP>:8445`) or serve `RA8_CI_HIL_ARTIFACTS_URL=https://127.0.0.1:8445`
     with the plane server cert carrying a SAN for `127.0.0.1` (or `plane.ra8ci.internal`
     mapped in `/etc/hosts`), OR
   - **WAN DNAT pattern**: forward external `8445/TCP` on the edge router ->
     Proxmox `LAN_IP:8445` -> `ra8ci_plane_firewall.py` DNAT to `PLANE_IP:8445`.
     Because `HILUploadHandler` already enforces TLS + HMAC-SHA256 bearer tokens
     bound to `(reservation_id, workflow_run_id, commit_sha, workflow_ref)`,
     unauthenticated callers are rejected with `401` and audited as
     `unverified-hil-uploader`.

### Path B: Ephemeral Tailscale Overlay (Zero Open Inbound Ports)

For environments where the lab's residential/ISP IP changes frequently or no
inbound NSG SSH rule is desired:

1. Re-run `bootstrap_regions.sh --ssh-source-cidrs none` so NSGs deny **all**
   `Internet` inbound (`22/TCP` closed everywhere).
2. Runner cloud-init / CustomData runs `tailscale up --ephemeral --auth-key=<key>`
   using a short-lived tagged ephemeral auth key (`tag:ra8ci-ephemeral`).
   Ephemeral nodes auto-deregister from the control server upon VM teardown.
3. Permit `ra8ci-plane` to join the tailnet (allow Tailscale UDP `41641`, HTTPS
   control plane `443`, and `100.64.0.0/10` on `PLANE_BRIDGE` in
   `ra8ci_plane_firewall.py`), with Headscale ACLs restricting `tag:ra8ci-ephemeral`
   to **only**:
   - inbound `22/TCP` from `ra8ci-plane`
   - outbound `8445/TCP` to `ra8ci-plane` (blocking `k3s-pve`, `pi5-star`, `dev`,
     and all LAN subnets).
4. Note that Azure runners still retain a per-VM dynamic PIP (`DeleteOption=Delete`)
   or Azure default outbound access so Tailscale DERP/coordination and GitHub
   `443/TCP` egress work without a NAT Gateway.

## Secret and Inventory Hygiene

- Never commit the live lab egress IP, Tailscale auth keys, or SP secrets to
  Git. Pass `--ssh-source-cidrs` dynamically when running `bootstrap_regions.sh`.
- Store Azure SP credentials strictly at `/home/bsikar/.config/ra8-ci/azure-sp.json`
  with mode `0600`.
- Controller configs live at `/etc/ra8-ci/controller-<scale-set>-<provider>.json`
  (`-proxmox.json`, `-azure.json`, `-azure-students.json`, `-gcp.json`, mode
  `0600`), with `RA8_CI_CONTROLLER_CONFIG_FILE` in
  `/etc/ra8-ci/controller-<scale-set>.env` and `fallback_config_file` always
  pointing directly at explicit provider-suffixed files via
  [`switch_provider.sh`](switch_provider.sh).
