# Azure Runner Lab Connectivity Design

Zero-fixed-cost connectivity design between `ra8ci-plane` (Proxmox control
plane VM) and ephemeral Azure CI runners across all provisioned regions.

## Traffic Flows Required

1. **SSH bootstrap (`ra8ci-plane` -> Azure runner `22/TCP`):**
   `PrepareGuestSSH` (`labsupply.GuestSSHTarget`) and `sshGuestBootstrapper`
   upload `ra8-ci` / `actions-runner`, write `/run/ra8-ci-jit/jit.env`, and
   start the JIT runner on both Linux (`cloud-init`/OpenSSH) and Windows Server
   2025 (`OpenSSH.Server`).
2. **GitHub Actions + toolchain egress (Azure runner -> Internet `443/TCP`):**
   Pulls jobs, fetches packages, and streams logs.
3. **HIL ELF artifact upload (Azure runner -> `ra8ci-plane:8445`, `RA8_CI_HIL_ARTIFACTS_URL`):**
   `github_controller_bootstrap.go` mints a short-lived HMAC-SHA256 upload
   token (`/run/ra8-ci-hil/upload.token`) and installs
   `/etc/ra8-ci/hil-upload-ca.crt` **only** for allowlisted `main` workflow
   refs (never PR/`dev`), uploading ELFs over TLS to `10.250.20.10:8445`.

## Plane Firewall Constraints

`ra8ci-plane` sits behind `ra8ci_plane_firewall.py` on its isolated bridge
(`PLANE_BRIDGE`; see [`infra/proxmox/plane/README.md`](../proxmox/plane/README.md)):
outbound permits `udp/{53,123}`, `tcp/{53,80,443}`, and explicit
`PLANE_EGRESS_ENDPOINTS` while dropping all private/CGNAT ranges, and `:8445`
is not exposed on WAN.

## Zero-Fixed-Cost Connectivity Options

To avoid Azure NAT Gateways (`~$32/mo`/region) and VPN Gateways (`~$27+/mo`),
runners use per-VM dynamic Standard Public IPs (`~$0.005/hr` only while live,
`DeleteOption=Delete`) or an ephemeral Tailscale overlay (`$0/mo`).

### Path A: Direct Per-VM Public IP + Locked-Down NSG (Default)

1. **Runner VNet / NSG (`nsg-ra8ci-runners-<region>`):**
   - Priority `100` (`AllowLabSSH`): allow `22/TCP` inbound **only** from
     `<LAB_EGRESS_IP>/32` (`bootstrap_regions.sh --ssh-source-cidrs`, kept in
     sync at runtime by `RA8CI-279`).
   - Priority `4000` (`DenyInternetInbound`): deny all other inbound traffic
     (blocks world `22`, `3389` RDP, `5985/5986` WinRM).
   - Standard dynamic PIP (`DeleteOption=Delete`) enables outbound `443/TCP`
     without a NAT Gateway and deletes atomically with the VM.
2. **`ra8ci-plane` -> Azure `22/TCP` SSH bootstrap:** permit outbound
   `tcp dport 22` (excluding private ranges) in `ra8ci_plane_firewall.py` or
   route through a restricted `ProxyJump` over `PLANE_EGRESS_ENDPOINTS`.
3. **HIL upload (`8445/TCP`) & Zig cache (`8082/TCP`):**
   - **Recommended (SSH reverse tunnel, zero router forwards):** during
     bootstrap, `github_controller_bootstrap.go` binds `10.250.20.10/32` on
     guest `lo` and opens `ssh -R 10.250.20.10:8445:10.250.20.10:8445` (and
     `-R` for `:8082` Zig cache).
   - **Alternative (WAN DNAT):** forward external `8445/TCP` -> Proxmox
     `LAN_IP:8445` -> `PLANE_IP:8445`; `HILUploadHandler` enforces TLS +
     HMAC-SHA256 tokens bound to `(reservation_id, workflow_run_id, commit_sha,
     workflow_ref)` and audits unauthorized callers as `unverified-hil-uploader`.

### Path B: Ephemeral Tailscale Overlay (Zero Open Inbound Ports)

1. Run `bootstrap_regions.sh --ssh-source-cidrs none` so NSGs deny all inbound
   internet traffic.
2. Guest cloud-init / CustomData runs `tailscale up --ephemeral --auth-key=<key>`
   (`tag:ra8ci-ephemeral`), auto-deregistering on teardown.
3. Allow Tailscale UDP `41641`, `443/TCP`, and `100.64.0.0/10` on
   `PLANE_BRIDGE`, with Headscale ACLs restricting `tag:ra8ci-ephemeral` strictly
   to inbound `22/TCP` from `ra8ci-plane` and outbound `8445/TCP` to
   `ra8ci-plane` (blocking `k3s-pve`, `star`, `dev`, and LAN subnets).

## Secret and Inventory Hygiene

- Never commit lab egress IPs, Tailscale auth keys, or SP secrets.
- Store Azure SP credentials at mode `0600` (`/etc/ra8-ci/azure-sp.json` on
  `ra8ci-plane`, `/home/bsikar/.config/ra8-ci/azure-sp.json` on operator hosts).
- Provider-suffixed controller configs and `switch_provider.sh` conventions live
  in [`infra/ansible/ra8ci-service/README.md`](../ansible/ra8ci-service/README.md#provider-suffixed-controllers--azure-burst-deployment).
