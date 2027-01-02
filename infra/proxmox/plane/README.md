# ra8ci plane network on the Proxmox host

![RA8 CI Physical HIL Bench, Branch Isolation & Artifact Handoff](../../../docs/diagrams/hil_bench_artifacts.svg)

The plane VM and OpenTofu state store share an internal Proxmox bridge.
The examples below use documentation-only addresses.

- Use `bridge.interfaces.example` to prepare a private bridge declaration
  outside Git. Install that declaration as `/etc/network/interfaces.d/ra8ci-plane`.
- `ra8ci_plane_firewall.py` goes to `/usr/local/sbin/` (root, 0755). It owns one
  nftables table, `inet ra8ci_plane`, and replaces it atomically.
- `ra8ci-plane-firewall.service` goes to `/etc/systemd/system/`.

Site addresses live only in `/etc/ra8-ci/plane-network.env` (root, 0600), never in
this repository:

```sh
PLANE_BRIDGE=vmbr3999
PLANE_SUBNET=198.51.100.0/24
PLANE_IP=198.51.100.10
PLANE_PORT=8443
LAN_IF=vmbr1
LAN_IP=<host LAN address>
PUBLIC_PORT=8443
API_CLIENTS=<controller address> <Tailscale subnet-router LAN address>
CONTROLLER_IP=<controller address>
CONTROLLER_PORTS=22 9000
PLANE_RUNNER_BRIDGE=vmbr19
PLANE_HIL_UPLOAD_PORT=8445
```

What the table allows: the listed clients reach the plane API through
`LAN_IP:PUBLIC_PORT`; the controller reaches the plane subnet on
`CONTROLLER_PORTS` (SSH bootstrap, the state store); the plane subnet reaches the
internet for DNS, NTP, HTTP and HTTPS only. Everything else from or to the bridge,
including any private range and the host itself, is dropped. When `PLANE_RUNNER_BRIDGE` and
`PLANE_HIL_UPLOAD_PORT` (default `8445`) are set together, local ephemeral
runners may upload HIL ELF artifacts to `PLANE_IP:PLANE_HIL_UPLOAD_PORT`
(production endpoint `<plane-ip>:8445`). Remote cloud burst runners (Azure, GCP, AWS) are EIL-only: `ra8-ci`
forbids `hil_artifact_upload` on remote cloud providers, never opens WAN or
cloud tunnels to `:8445`, and routes HIL-publishing jobs directly to on-prem
Proxmox (`vmbr19` -> `<plane-ip>:8445`). See
[`infra/azure/CONNECTIVITY.md`](../../azure/CONNECTIVITY.md) and
[`infra/terraform/environments/gcp-burst/README.md`](../../terraform/environments/gcp-burst/README.md)
for cloud boundary details.

```sh
python3 -I ra8ci_plane_firewall.py --selftest   # offline; as root also asks nft -c
ra8ci_plane_firewall.py check                    # validate the real file with nft -c
systemctl enable --now ra8ci-plane-firewall.service
ra8ci_plane_firewall.py status
```

Rollback: `systemctl disable --now ra8ci-plane-firewall.service` (removes the
table), bring down the configured plane bridge, and remove the installed files.
