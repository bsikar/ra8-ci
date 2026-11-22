# ra8ci plane network on the Proxmox host

Internal bridge and firewall for the ra8ci plane (RA8FW-1063): the plane VM and
its OpenTofu state store sit on `vmbr20` (10.250.20.0/24, host 10.250.20.1).

- `vmbr20.interfaces` goes to `/etc/network/interfaces.d/ra8ci-plane`.
- `ra8ci_plane_firewall.py` goes to `/usr/local/sbin/` (root, 0755). It owns one
  nftables table, `inet ra8ci_plane`, and replaces it atomically.
- `ra8ci-plane-firewall.service` goes to `/etc/systemd/system/`.

Site addresses live only in `/etc/ra8ci/plane-network.env` (root, 0600), never in
this repository:

```sh
PLANE_BRIDGE=vmbr20
PLANE_SUBNET=10.250.20.0/24
PLANE_IP=10.250.20.10
PLANE_PORT=8443
LAN_IF=vmbr1
LAN_IP=<host LAN address>
PUBLIC_PORT=8443
API_CLIENTS=<controller address> <Tailscale subnet-router LAN address>
CONTROLLER_IP=<controller address>
CONTROLLER_PORTS=22 9000
```

What the table allows: the listed clients reach the plane API through
`LAN_IP:PUBLIC_PORT`; the controller reaches the plane subnet on
`CONTROLLER_PORTS` (SSH bootstrap, the state store); the plane subnet reaches the
internet for DNS, NTP, HTTP and HTTPS only. Everything else from or to the bridge,
including any private range and the host itself, is dropped.

```sh
python3 -I ra8ci_plane_firewall.py --selftest   # offline; as root also asks nft -c
ra8ci_plane_firewall.py check                    # validate the real file with nft -c
systemctl enable --now ra8ci-plane-firewall.service
ra8ci_plane_firewall.py status
```

Rollback: `systemctl disable --now ra8ci-plane-firewall.service` (removes the
table), `ifdown vmbr20`, delete the three installed files and the env file.
