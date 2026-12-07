#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Restrict Proxmox host LAN ingress to the read-only HIL artifact TLS port.

This tool owns exactly one nftables table (`inet ra8ci_cache`) and leaves
`ra8ci_plane` and ephemeral `ra8_lab_ci_*` tables untouched:

* Only approved HIL read clients (e.g. the Tailscale subnet router serving the
  physical HIL bench) may reach `LAN_IP:HIL_TLS_PORT` over `LAN_IF`.
* Optionally, if `CACHE_LAN_CLIENTS` is declared, only those LAN addresses may
  reach `CACHE_PORT` / `APT_PORT` over `LAN_IF` (while ephemeral runner bridges
  remain governed by their per-run `ra8_lab_ci_*` tables).

Site addresses never live in Git; they come from a root-owned 0600 file
(`/etc/ra8ci/cache-network.env` by default).
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

TABLE = "ra8ci_cache"
DEFAULT_ENV = Path("/etc/ra8ci/cache-network.env")
NFT = "/usr/sbin/nft"
REQUIRED = ("LAN_IF", "LAN_IP", "HIL_TLS_PORT", "HIL_READ_CLIENTS")
MIN_PORT = 1
MAX_PORT = 65535


class ConfigError(ValueError):
    """The cache network environment file is incomplete or unsafe."""


def _port(name: str, value: str) -> int:
    port = int(value)
    if not MIN_PORT <= port <= MAX_PORT:
        msg = f"{name} is not a valid TCP port"
        raise ConfigError(msg)
    return port


def _ip_list(name: str, value: str) -> list[ipaddress._BaseAddress]:
    items = [ipaddress.ip_address(item) for item in value.split()]
    if not items:
        msg = f"{name} must list at least one IP address"
        raise ConfigError(msg)
    return items


def load(path: Path) -> dict[str, object]:
    """Read and validate the private 0600 cache firewall environment file."""
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        msg = f"{path} must be a regular file owned by the caller with mode 0600"
        raise ConfigError(msg)
    raw: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if line and not line.startswith("#"):
            key, _, value = line.partition("=")
            raw[key.strip()] = value.strip().strip('"')
    missing = [key for key in REQUIRED if not raw.get(key)]
    if missing:
        msg = f"missing settings: {', '.join(missing)}"
        raise ConfigError(msg)
    cache_ports: list[int] = []
    if raw.get("CACHE_PORT"):
        cache_ports.append(_port("CACHE_PORT", raw["CACHE_PORT"]))
    if raw.get("APT_PORT"):
        cache_ports.append(_port("APT_PORT", raw["APT_PORT"]))
    cache_clients = (
        _ip_list("CACHE_LAN_CLIENTS", raw["CACHE_LAN_CLIENTS"])
        if raw.get("CACHE_LAN_CLIENTS")
        else []
    )
    if cache_clients and not cache_ports:
        msg = "CACHE_LAN_CLIENTS requires CACHE_PORT or APT_PORT"
        raise ConfigError(msg)
    return {
        "lan_if": raw["LAN_IF"],
        "lan_ip": ipaddress.ip_address(raw["LAN_IP"]),
        "hil_tls_port": _port("HIL_TLS_PORT", raw["HIL_TLS_PORT"]),
        "hil_read_clients": _ip_list("HIL_READ_CLIENTS", raw["HIL_READ_CLIENTS"]),
        "cache_ports": cache_ports,
        "cache_lan_clients": cache_clients,
    }


def render(cfg: dict[str, object]) -> str:
    """Render the atomic `inet ra8ci_cache` nftables ruleset."""
    lan_if = cfg["lan_if"]
    lan_ip = cfg["lan_ip"]
    hil_port = cfg["hil_tls_port"]
    hil_clients = ", ".join(str(item) for item in cfg["hil_read_clients"])
    hil_match = f'iifname "{lan_if}" ip daddr {lan_ip} tcp dport {hil_port}'
    lan_cache_rules = ""
    if cfg["cache_lan_clients"]:
        ports = ", ".join(str(p) for p in cfg["cache_ports"])
        clients = ", ".join(str(item) for item in cfg["cache_lan_clients"])
        lan_cache_rules = (
            f'        iifname "{lan_if}" ip daddr {lan_ip} tcp dport {{ {ports} }} '
            f"ip saddr {{ {clients} }} accept\n"
            f'        iifname "{lan_if}" ip daddr {lan_ip} tcp dport {{ {ports} }} drop\n'
        )
    return f"""table inet {TABLE}
delete table inet {TABLE}
table inet {TABLE} {{
    chain input {{
        type filter hook input priority -5; policy accept;
        {hil_match} ip saddr {{ {hil_clients} }} accept
        {hil_match} drop
{lan_cache_rules}    }}
}}
"""


def nft(args: list[str], script: str | None = None) -> subprocess.CompletedProcess[str]:
    """Run nft with a fixed absolute path and no shell."""
    return subprocess.run(  # noqa: S603 -- fixed absolute nft path, arguments built here
        [NFT, *args], input=script, text=True, capture_output=True, check=False
    )


def selftest() -> int:
    """Validate parsing, mode enforcement, and nft rule rendering offline."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "cache-network.env"
        path.write_text(
            "LAN_IF=vmbr1\nLAN_IP=192.0.2.5\nHIL_TLS_PORT=8444\n"
            "HIL_READ_CLIENTS=192.0.2.20\n"
            "CACHE_PORT=8080\nAPT_PORT=3142\nCACHE_LAN_CLIENTS=192.0.2.30\n",
            encoding="utf-8",
        )
        path.chmod(0o644)
        try:
            load(path)
        except ConfigError:
            pass
        else:
            msg = "expected ConfigError for world-readable env file"
            raise AssertionError(msg)
        path.chmod(0o600)
        script = render(load(path))
    for needle in (
        f"table inet {TABLE}",
        'iifname "vmbr1" ip daddr 192.0.2.5 tcp dport 8444 ip saddr { 192.0.2.20 } accept',
        'iifname "vmbr1" ip daddr 192.0.2.5 tcp dport 8444 drop',
        "tcp dport { 8080, 3142 } ip saddr { 192.0.2.30 } accept",
    ):
        if needle not in script:
            msg = f"missing expected rule: {needle}"
            raise AssertionError(msg)
    if os.geteuid() == 0 and Path(NFT).is_file():
        probe = nft(["-c", "-f", "-"], script)
        if probe.returncode != 0:
            msg = f"nft -c failed: {probe.stderr}"
            raise RuntimeError(msg)
    print("ra8ci_cache_firewall.py --selftest: PASS")
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for cache firewall check/apply/remove/status/selftest."""
    parser = argparse.ArgumentParser(description="Manage the ra8ci cache nftables table")
    parser.add_argument("action", nargs="?", choices=("check", "apply", "remove", "status"))
    parser.add_argument("--env", type=Path, default=DEFAULT_ENV)
    parser.add_argument("--selftest", action="store_true")
    args = parser.parse_args(argv)
    if args.selftest:
        return selftest()
    if args.action is None:
        parser.error("action or --selftest is required")
    if args.action == "status":
        res = nft(["list", "table", "inet", TABLE])
        sys.stdout.write(res.stdout)
        return res.returncode
    if args.action == "remove":
        res = nft(["delete", "table", "inet", TABLE])
        if res.returncode != 0 and "No such file or directory" not in res.stderr:
            sys.stderr.write(res.stderr)
            return res.returncode
        return 0
    script = render(load(args.env))
    nft_args = ["-c", "-f", "-"] if args.action == "check" else ["-f", "-"]
    res = nft(nft_args, script)
    if res.returncode != 0:
        sys.stderr.write(res.stderr)
    return res.returncode


if __name__ == "__main__":
    raise SystemExit(main())
