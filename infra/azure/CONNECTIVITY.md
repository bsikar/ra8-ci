# Azure Runner Lab Connectivity Design

Zero-fixed-cost connectivity design between `ra8ci-plane` (Proxmox control
plane VM) and ephemeral Azure CI runners across all provisioned regions.

## Security Boundary: Remote Cloud Runners Are EIL-Only (No HIL / No Tailscale)

- Remote cloud ephemeral VMs (Azure, GCP, AWS) **never** deploy Tailscale or
  Headscale and **never** receive HIL artifact upload tokens or reverse tunnels
  to `ra8ci-plane:8445`.
- `ra8-ci` enforces this in both config validation (`hil_artifact_upload` is
  forbidden on cloud providers) and hybrid routing: HIL-publishing jobs (for
  example `eil-ek-ra8d2`, `eil-fpb-ra8e1`, `eil-fpb-ra4t1` on `main`) skip
  cloud primaries and dispatch directly to on-prem Tier 2 Proxmox (`pve1`),
  which reaches `ra8ci-plane:8445` directly over the isolated lab bridge.
- Remote cloud runners handle EIL, host builds, and non-HIL test suites only.

## Traffic Flows Required

1. **SSH bootstrap (`ra8ci-plane` -> Azure runner `22/TCP`):**
   `PrepareGuestSSH` (`labsupply.GuestSSHTarget`) and `sshGuestBootstrapper`
   upload `ra8-ci` / `actions-runner`, write `/run/ra8-ci-jit/jit.env`, and
   start the JIT runner on both Linux (`cloud-init`/OpenSSH) and Windows Server
   2025 (`OpenSSH.Server`).
2. **GitHub Actions + toolchain egress (Azure runner -> Internet `443/TCP`):**
   Pulls jobs, fetches packages, and streams logs.

## Plane Firewall Constraints

`ra8ci-plane` sits behind `ra8ci_plane_firewall.py` on its isolated bridge
(`PLANE_BRIDGE`; see [`infra/proxmox/plane/README.md`](../proxmox/plane/README.md)):
outbound permits `udp/{53,123}`, `tcp/{53,80,443}`, and explicit
`PLANE_EGRESS_ENDPOINTS` while dropping all private/CGNAT ranges, and `:8445`
is never exposed on WAN.

## Zero-Fixed-Cost Connectivity (Direct Per-VM Public IP + Locked-Down NSG)

To avoid Azure NAT Gateways (`~$32/mo`/region), Standard Load Balancer outbound
rules (`~$18/mo`/region), and VPN Gateways (`~$27+/mo`), cloud runners use
per-VM dynamic Standard Public IPs (`~$0.005/hr` only while live,
`DeleteOption=Delete`):

1. **Runner VNet / NSG (`nsg-ra8ci-runners-<region>`):**
   - Priority `100` (`AllowLabSSH`): allow `22/TCP` inbound **only** from
     `<LAB_EGRESS_IP>/32` (`bootstrap_regions.sh --ssh-source-cidrs`, kept in
     sync at runtime by `RA8CI-279`).
   - Priority `4000` (`DenyInternetInbound`): deny all other inbound traffic
     (blocks world `22`, `3389` RDP, `5985/5986` WinRM).
   - Standard dynamic PIP (`DeleteOption=Delete`) enables outbound `443/TCP`
     when `defaultOutboundAccess` is disabled on the subnet and deletes
     atomically with the VM.
2. **Regional Public IP quota failover:** subscriptions such as Azure for
   Students cap Public IPs per region (for example 3 PIPs/region). The Azure
   adapter classifies `PublicIPCountLimitReached` as a regional quota error so
   a PIP-full region enters cooldown, fails over across configured regions, and
   overflows cleanly to Tier 2 Proxmox if all Azure regions are full.
3. **`ra8ci-plane` -> Azure `22/TCP` SSH bootstrap:** permit outbound
   `tcp dport 22` (excluding private ranges) in `ra8ci_plane_firewall.py` or
   route through a restricted `ProxyJump` over `PLANE_EGRESS_ENDPOINTS`.

## Secret and Inventory Hygiene

- Never commit lab egress IPs or SP secrets.
- Store Azure SP credentials at mode `0600` (`/etc/ra8-ci/azure-sp.json` on
  `ra8ci-plane`, `~/.config/ra8-ci/azure-sp.json` on operator hosts).
- Provider-suffixed controller configs and `switch_provider.sh` conventions live
  in [`infra/ansible/ra8ci-service/README.md`](../ansible/ra8ci-service/README.md#provider-suffixed-controllers--azure-burst-deployment).
