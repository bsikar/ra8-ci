#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Guard the ra8ci plane's private bridge on the Proxmox host (RA8FW-1063).

The plane (ra8ci server + PostgreSQL) and its OpenTofu state store live on
their own bridge. This tool owns exactly one nftables table and nothing else:

* only the reviewed clients reach the plane's mTLS API, through one forwarded
  port on the host's LAN address;
* the controller may also reach the plane subnet for SSH bootstrap and the
  state store, and nothing else may;
* the plane subnet reaches the internet for DNS, NTP, SSH, HTTP and HTTPS only, never a
  private range, the Proxmox API, host SSH or storage;
* the host itself refuses everything arriving from the plane bridge.

Site addresses are never in the repository. They come from a root-owned
0600 environment file on the host (default /etc/ra8-ci/plane-network.env).
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

TABLE = "ra8ci_plane"
DEFAULT_ENV = Path("/etc/ra8-ci/plane-network.env")
NFT = "/usr/sbin/nft"
NFT_TIMEOUT_SECONDS = 30
NFT_TIMEOUT_RC = 124
PRIVATE_RANGES = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "169.254.0.0/16",
)
REQUIRED = (
    "PLANE_BRIDGE",
    "PLANE_SUBNET",
    "PLANE_IP",
    "PLANE_PORT",
    "LAN_IF",
    "LAN_IP",
    "PUBLIC_PORT",
    "API_CLIENTS",
    "CONTROLLER_IP",
    "CONTROLLER_PORTS",
)
MIN_PORT = 1
MAX_PORT = 65535
IFACE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
DEFAULT_HIL_UPLOAD_IP = "198.51.100.10"
DEFAULT_HIL_UPLOAD_PORT = 8445


class ConfigError(ValueError):
    """The environment file does not describe a safe plane network."""


def _port(name: str, value: str) -> int:
    try:
        port = int(value)
    except ValueError as exc:
        message = f"{name} is not a TCP port"
        raise ConfigError(message) from exc
    if not MIN_PORT <= port <= MAX_PORT:
        message = f"{name} is not a TCP port"
        raise ConfigError(message)
    return port


def _endpoints(
    value: str, *, env_name: str = "PLANE_EGRESS_ENDPOINTS", default_port: int | None = None
) -> list[tuple[ipaddress._BaseAddress, int]]:
    items: list[tuple[ipaddress._BaseAddress, int]] = []
    for raw_item in value.split():
        if ":" in raw_item:
            host, _, port_str = raw_item.rpartition(":")
            if not host or not port_str:
                message = f"{env_name} entry {raw_item!r} must be ip:port"
                raise ConfigError(message)
            port = _port(env_name, port_str)
        elif default_port is not None:
            host = raw_item
            port = default_port
        else:
            message = f"{env_name} entry {raw_item!r} must be ip:port"
            raise ConfigError(message)
        items.append((ipaddress.ip_address(host), port))
    return items


def load(path: Path) -> dict[str, object]:
    """Read and validate the private environment file."""
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        message = f"{path} must be a regular file owned by the caller with mode 0600"
        raise ConfigError(message)
    raw: dict[str, str] = {}
    for raw_line in path.read_text().splitlines():
        line = raw_line.strip()
        if line and not line.startswith("#"):
            key, _, value = line.partition("=")
            raw[key.strip()] = value.strip().strip('"')
    missing = [key for key in REQUIRED if not raw.get(key)]
    if missing:
        message = f"missing settings: {', '.join(missing)}"
        raise ConfigError(message)
    subnet = ipaddress.ip_network(raw["PLANE_SUBNET"])
    plane_ip = ipaddress.ip_address(raw["PLANE_IP"])
    if plane_ip not in subnet:
        message = "PLANE_IP is outside PLANE_SUBNET"
        raise ConfigError(message)
    runner_bridge = raw.get("PLANE_RUNNER_BRIDGE", "")
    hil_upload_port_raw = raw.get("PLANE_HIL_UPLOAD_PORT", "")
    if bool(runner_bridge) != bool(hil_upload_port_raw):
        message = "PLANE_RUNNER_BRIDGE and PLANE_HIL_UPLOAD_PORT must be configured together"
        raise ConfigError(message)
    if runner_bridge and not IFACE_RE.fullmatch(runner_bridge):
        message = "PLANE_RUNNER_BRIDGE is not a valid interface name"
        raise ConfigError(message)
    if runner_bridge == raw["PLANE_BRIDGE"]:
        message = "PLANE_RUNNER_BRIDGE must differ from PLANE_BRIDGE"
        raise ConfigError(message)
    clients = [ipaddress.ip_address(item) for item in raw["API_CLIENTS"].split()]
    return {
        "bridge": raw["PLANE_BRIDGE"],
        "subnet": subnet,
        "plane_ip": plane_ip,
        "plane_port": _port("PLANE_PORT", raw["PLANE_PORT"]),
        "lan_if": raw["LAN_IF"],
        "lan_ip": ipaddress.ip_address(raw["LAN_IP"]),
        "public_port": _port("PUBLIC_PORT", raw["PUBLIC_PORT"]),
        "clients": clients,
        "controller": ipaddress.ip_address(raw["CONTROLLER_IP"]),
        "controller_ports": [
            _port("CONTROLLER_PORTS", item) for item in raw["CONTROLLER_PORTS"].split()
        ],
        "host_ssh_port": (
            _port("PLANE_HOST_SSH_PORT", raw["PLANE_HOST_SSH_PORT"])
            if raw.get("PLANE_HOST_SSH_PORT")
            else None
        ),
        "egress_endpoints": (
            (
                _endpoints(raw["PLANE_EGRESS_ENDPOINTS"])
                if raw.get("PLANE_EGRESS_ENDPOINTS")
                else []
            )
            + (
                _endpoints(
                    raw["PLANE_HYPERV_SSH_ENDPOINTS"],
                    env_name="PLANE_HYPERV_SSH_ENDPOINTS",
                    default_port=22,
                )
                if raw.get("PLANE_HYPERV_SSH_ENDPOINTS")
                else []
            )
        ),
        "runner_bridge": raw.get("PLANE_RUNNER_BRIDGE", ""),
        "hil_upload_port": (
            _port("PLANE_HIL_UPLOAD_PORT", raw["PLANE_HIL_UPLOAD_PORT"])
            if raw.get("PLANE_HIL_UPLOAD_PORT")
            else None
        ),
    }


def render(cfg: dict[str, object]) -> str:
    """Return the nftables script that atomically replaces the plane table."""
    clients = ", ".join(str(item) for item in cfg["clients"])
    controller_ports = ", ".join(str(item) for item in cfg["controller_ports"])
    private = ", ".join(PRIVATE_RANGES)
    bridge, lan_if = cfg["bridge"], cfg["lan_if"]
    plane = f"{cfg['plane_ip']}:{cfg['plane_port']}"
    to_api = f"ct status dnat ip daddr {cfg['plane_ip']} tcp dport {cfg['plane_port']}"
    from_controller = (
        f"ip saddr {cfg['controller']} ip daddr {cfg['subnet']} tcp dport {{ {controller_ports} }}"
    )
    forward_in = f"ip daddr {cfg['lan_ip']} ip saddr {{ {clients} }} tcp dport {cfg['public_port']}"
    host_ssh_rule = (
        f'        iifname "{bridge}" ip saddr {cfg["plane_ip"]} '
        f'tcp dport {cfg["host_ssh_port"]} accept\n'
        if cfg["host_ssh_port"] is not None
        else ""
    )
    runner_upload_rule = (
        f'        iifname "{cfg["runner_bridge"]}" oifname "{bridge}" '
        f'ip daddr {cfg["plane_ip"]} tcp dport {cfg["hil_upload_port"]} accept\n'
        if cfg.get("runner_bridge") and cfg.get("hil_upload_port") is not None
        else ""
    )
    public_udp_rule = (
        f'iifname "{bridge}" oifname "{lan_if}" '
        "meta nfproto ipv4 udp dport { 53, 123 } accept"
    )
    public_tcp_rule = (
        f'iifname "{bridge}" oifname "{lan_if}" '
        "meta nfproto ipv4 tcp dport { 22, 53, 80, 443 } accept"
    )
    egress_rules = "".join(
        f'        iifname "{bridge}" oifname "{lan_if}" ip saddr {cfg["plane_ip"]} '
        f'ip daddr {ip} tcp dport {port} accept\n'
        for ip, port in cfg["egress_endpoints"]
    )
    return f"""table inet {TABLE}
delete table inet {TABLE}
table inet {TABLE} {{
    chain input {{
        type filter hook input priority -10; policy accept;
        iifname "{bridge}" meta nfproto ipv6 drop
        iifname "{bridge}" ct state established,related accept
{host_ssh_rule}        iifname "{bridge}" drop
    }}
    chain forward {{
        type filter hook forward priority -10; policy accept;
        iifname "{bridge}" meta nfproto ipv6 drop
        oifname "{bridge}" meta nfproto ipv6 drop
        ct state established,related accept
        iifname "{bridge}" oifname "{bridge}" accept
{egress_rules}        iifname "{bridge}" ip daddr {{ {private} }} drop
        {public_udp_rule}
        {public_tcp_rule}
        iifname "{bridge}" drop
        oifname "{bridge}" {to_api} accept
        oifname "{bridge}" {from_controller} accept
{runner_upload_rule}        oifname "{bridge}" drop
    }}
    chain prerouting {{
        type nat hook prerouting priority dstnat; policy accept;
        iifname "{lan_if}" {forward_in} dnat ip to {plane}
    }}
    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr {cfg["subnet"]} oifname "{lan_if}" masquerade
    }}
}}
"""


def nft(args: list[str], script: str | None = None) -> subprocess.CompletedProcess[str]:
    """Run nft with a fixed absolute path, bounded timeout, and no shell."""
    argv = [NFT, *args]
    try:
        return subprocess.run(  # noqa: S603 -- fixed absolute nft path, arguments built here
            argv,
            input=script,
            text=True,
            capture_output=True,
            check=False,
            timeout=NFT_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return subprocess.CompletedProcess(
            args=argv, returncode=NFT_TIMEOUT_RC, stdout="", stderr=str(exc)
        )


def _selftest_hil_upload() -> list[str]:
    """Verify the HIL artifact upload rule for the configured HIL upload endpoint."""
    failures: list[str] = []
    base = (
        "PLANE_BRIDGE=vmbr3999\nPLANE_SUBNET=198.51.100.0/24\n"
        f"PLANE_IP={DEFAULT_HIL_UPLOAD_IP}\nPLANE_PORT=8443\n"
        "LAN_IF=vmbr1\nLAN_IP=192.0.2.5\nPUBLIC_PORT=8443\n"
        "API_CLIENTS=192.0.2.20 192.0.2.30\n"
        "CONTROLLER_IP=192.0.2.20\nCONTROLLER_PORTS=22 9000\n"
    )
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "plane-hil.env"
        path.write_text(
            f"{base}PLANE_RUNNER_BRIDGE=vmbr19\nPLANE_HIL_UPLOAD_PORT={DEFAULT_HIL_UPLOAD_PORT}\n"
        )
        path.chmod(0o600)
        rules = render(load(path))
        hil_rule = (
            'iifname "vmbr19" oifname "vmbr3999" '
            f"ip daddr {DEFAULT_HIL_UPLOAD_IP} tcp dport {DEFAULT_HIL_UPLOAD_PORT} accept"
        )
        inbound_drop = 'oifname "vmbr3999" drop'
        if hil_rule not in rules:
            failures.append(f"missing HIL upload rule: {hil_rule}")
        elif inbound_drop not in rules or rules.index(hil_rule) > rules.index(inbound_drop):
            failures.append("HIL upload rule must precede inbound plane bridge drop rule")
        for label, extra in (
            ("PLANE_RUNNER_BRIDGE without port", "PLANE_RUNNER_BRIDGE=vmbr19\n"),
            (
                "PLANE_HIL_UPLOAD_PORT without bridge",
                f"PLANE_HIL_UPLOAD_PORT={DEFAULT_HIL_UPLOAD_PORT}\n",
            ),
        ):
            path.write_text(base + extra)
            path.chmod(0o600)
            try:
                load(path)
                failures.append(f"accepted incomplete HIL config ({label})")
            except ConfigError:
                pass
    return failures


def selftest() -> int:
    """Render synthetic and HIL upload plane fixtures and check the rules' shape."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "plane-network.env"
        path.write_text(
            "PLANE_BRIDGE=vmbr3999\nPLANE_SUBNET=198.51.100.0/24\n"
            "PLANE_IP=198.51.100.10\nPLANE_PORT=8443\n"
            "LAN_IF=vmbr1\nLAN_IP=192.0.2.5\nPUBLIC_PORT=8443\n"
            "API_CLIENTS=192.0.2.20 192.0.2.30\n"
            "CONTROLLER_IP=192.0.2.20\nCONTROLLER_PORTS=22 9000\n"
            "PLANE_HOST_SSH_PORT=22222\n"
            "PLANE_EGRESS_ENDPOINTS=192.0.2.20:32200\n"
            "PLANE_HYPERV_SSH_ENDPOINTS=192.0.2.40 192.0.2.41:2222\n"
        )
        path.chmod(0o600)
        rules = render(load(path))
        path.chmod(0o644)
        try:
            load(path)
            failures = ["a group-readable environment file was accepted"]
        except ConfigError:
            failures = []
    expect = [
        f"delete table inet {TABLE}",
        'iifname "vmbr3999" drop',
        "dnat ip to 198.51.100.10:8443",
        "ip saddr { 192.0.2.20, 192.0.2.30 } tcp dport 8443",
        'oifname "vmbr3999" drop',
        "tcp dport { 22, 9000 } accept",
        "ip saddr 198.51.100.10 tcp dport 22222 accept",
        (
            'iifname "vmbr3999" oifname "vmbr1" ip saddr 198.51.100.10 '
            'ip daddr 192.0.2.20 tcp dport 32200 accept'
        ),
        (
            'iifname "vmbr3999" oifname "vmbr1" ip saddr 198.51.100.10 '
            'ip daddr 192.0.2.40 tcp dport 22 accept'
        ),
        (
            'iifname "vmbr3999" oifname "vmbr1" ip saddr 198.51.100.10 '
            'ip daddr 192.0.2.41 tcp dport 2222 accept'
        ),
        'iifname "vmbr3999" meta nfproto ipv6 drop',
        'oifname "vmbr3999" meta nfproto ipv6 drop',
        (
            'iifname "vmbr3999" oifname "vmbr1" '
            "meta nfproto ipv4 udp dport { 53, 123 } accept"
        ),
        (
            'iifname "vmbr3999" oifname "vmbr1" '
            "meta nfproto ipv4 tcp dport { 22, 53, 80, 443 } accept"
        ),
        "masquerade",
    ]
    failures += [f"missing rule: {item}" for item in expect if item not in rules]
    private_drop = f'iifname "vmbr3999" ip daddr {{ {", ".join(PRIVATE_RANGES)} }} drop'
    ipv6_drop = 'iifname "vmbr3999" meta nfproto ipv6 drop'
    public_udp = (
        'iifname "vmbr3999" oifname "vmbr1" '
        "meta nfproto ipv4 udp dport { 53, 123 } accept"
    )
    public_tcp = (
        'iifname "vmbr3999" oifname "vmbr1" '
        "meta nfproto ipv4 tcp dport { 22, 53, 80, 443 } accept"
    )
    if private_drop not in rules or public_tcp not in rules or public_udp not in rules:
        failures.append("missing private drop or IPv4-scoped public allow rule")
    elif rules.index(private_drop) > rules.index(public_tcp):
        failures.append("public TCP rule must follow PRIVATE_RANGES drop rule")
    if ipv6_drop not in rules or rules.index(ipv6_drop) > rules.index(public_udp):
        failures.append("IPv6 drop rule must precede public UDP/TCP allow rules")
    if 'oifname "vmbr1" udp dport' in rules or 'oifname "vmbr1" tcp dport' in rules:
        failures.append("public UDP/TCP allow rules must be scoped to meta nfproto ipv4")
    failures += _selftest_hil_upload()
    try:
        _port("PLANE_PORT", "not-a-port")
        failures.append("accepted non-numeric port")
    except ConfigError:
        pass
    with patch.object(
        subprocess,
        "run",
        side_effect=subprocess.TimeoutExpired([NFT, "-c"], NFT_TIMEOUT_SECONDS),
    ):
        timed = nft(["-c"])
        if timed.returncode != NFT_TIMEOUT_RC or not timed.stderr:
            failures.append("nft timeout must return non-zero CompletedProcess with diagnostic")
    if Path(NFT).exists() and os.geteuid() == 0:
        check = nft(["-c", "-f", "-"], rules)
        if check.returncode != 0:
            failures.append(f"nft -c refused the ruleset: {check.stderr.strip()}")
    for failure in failures:
        print(f"selftest: {failure}", file=sys.stderr)
    if failures:
        return 1
    print("ra8ci_plane_firewall.py --selftest: PASS")
    return 0


def main() -> int:
    """Render, apply, remove or report the plane table."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "command", nargs="?", choices=["render", "check", "apply", "remove", "status"]
    )
    parser.add_argument("--env", type=Path, default=DEFAULT_ENV)
    parser.add_argument("--selftest", action="store_true")
    args = parser.parse_args()
    if args.selftest:
        return selftest()
    if args.command is None:
        parser.error("a command is required")
    if args.command == "remove":
        result = nft(["delete", "table", "inet", TABLE])
        return 0 if result.returncode == 0 or "No such file" in result.stderr else 1
    if args.command == "status":
        return nft(["list", "table", "inet", TABLE]).returncode
    rules = render(load(args.env))
    if args.command == "render":
        print(rules, end="")
        return 0
    result = nft(["-c", "-f", "-"] if args.command == "check" else ["-f", "-"], rules)
    if result.returncode != 0:
        print(result.stderr.strip(), file=sys.stderr)
    return result.returncode


if __name__ == "__main__":
    sys.exit(main())
