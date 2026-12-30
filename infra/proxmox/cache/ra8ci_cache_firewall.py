#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Guard the Proxmox lab cache services with a dedicated nftables table.

Restricts apt-cacher-ng (3142) and Nginx artifact cache (8080) to the declared
isolated lab-runner bridge and IPv4 subnet while dropping all IPv6 traffic on
that bridge and refusing external/LAN access to cache ports and internal
loopback-only cache backends (8082).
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

TABLE = "ra8ci_cache"
DEFAULT_ENV = Path("/etc/ra8-ci/cache-network.env")
NFT = "/usr/sbin/nft"
NFT_TIMEOUT_SECONDS = 30
NFT_TIMEOUT_RC = 124
MIN_PORT = 1
MAX_PORT = 65535
IPV4_VERSION = 4
IFACE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
DEFAULT_ALLOWED_PORTS = (3142, 8080)
DEFAULT_PROTECTED_PORTS = (3142, 8080, 8082)


class ConfigError(ValueError):
    """The environment file does not describe a safe lab cache network."""


def _port(name: str, value: str) -> int:
    try:
        port = int(value)
    except ValueError as exc:
        msg = f"{name} is not a TCP port"
        raise ConfigError(msg) from exc
    if not MIN_PORT <= port <= MAX_PORT:
        msg = f"{name} is not a TCP port"
        raise ConfigError(msg)
    return port


def _ports(name: str, value: str, default: tuple[int, ...]) -> list[int]:
    if not value.strip():
        return list(default)
    return sorted({_port(name, item) for item in value.split()})


def load(path: Path) -> dict[str, object]:
    """Read and validate the root-owned 0400/0600 cache firewall env file."""
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        msg = f"{path} must be a regular file owned by the caller with mode 0600 or 0400"
        raise ConfigError(msg)
    raw: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if line and not line.startswith("#"):
            key, _, value = line.partition("=")
            raw[key.strip()] = value.strip().strip('"')
    bridge = raw.get("CACHE_BRIDGE", "")
    subnet_raw = raw.get("CACHE_SUBNET", "")
    if not bridge or not subnet_raw:
        msg = "missing settings: CACHE_BRIDGE and CACHE_SUBNET are required"
        raise ConfigError(msg)
    if not IFACE_RE.fullmatch(bridge):
        msg = "CACHE_BRIDGE is not a valid interface name"
        raise ConfigError(msg)
    subnet = ipaddress.ip_network(subnet_raw)
    if subnet.version != IPV4_VERSION:
        msg = "CACHE_SUBNET must be an IPv4 CIDR"
        raise ConfigError(msg)
    allowed_ports = _ports(
        "CACHE_ALLOWED_PORTS", raw.get("CACHE_ALLOWED_PORTS", ""), DEFAULT_ALLOWED_PORTS
    )
    protected_ports = sorted(
        set(allowed_ports)
        | set(
            _ports(
                "CACHE_PROTECTED_PORTS",
                raw.get("CACHE_PROTECTED_PORTS", ""),
                DEFAULT_PROTECTED_PORTS,
            )
        )
    )
    return {
        "bridge": bridge,
        "subnet": subnet,
        "allowed_ports": allowed_ports,
        "protected_ports": protected_ports,
    }


def render(cfg: dict[str, object]) -> str:
    """Return the nftables script that atomically replaces the cache table."""
    bridge = str(cfg["bridge"])
    subnet = str(cfg["subnet"])
    allowed_ports = ", ".join(str(p) for p in cfg["allowed_ports"])  # type: ignore[union-attr]
    protected_ports = ", ".join(  # type: ignore[union-attr]
        str(p) for p in cfg["protected_ports"]
    )
    allow_rule = (
        f'iifname "{bridge}" meta nfproto ipv4 ip saddr {subnet} '
        f"tcp dport {{ {allowed_ports} }} accept"
    )
    return f"""table inet {TABLE}
delete table inet {TABLE}
table inet {TABLE} {{
    chain input {{
        type filter hook input priority -10; policy accept;
        iifname "lo" accept
        iifname "{bridge}" meta nfproto ipv6 drop
        {allow_rule}
        tcp dport {{ {protected_ports} }} drop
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


def selftest() -> int:
    """Render synthetic cache firewall config and verify fail-closed properties."""
    failures: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "cache-network.env"
        path.write_text(
            "CACHE_BRIDGE=vmbr19\nCACHE_SUBNET=172.31.19.0/24\n"
            "CACHE_ALLOWED_PORTS=3142 8080\nCACHE_PROTECTED_PORTS=3142 8080 8082\n",
            encoding="utf-8",
        )
        path.chmod(0o600)
        rules = render(load(path))
        path.chmod(0o644)
        try:
            load(path)
            failures.append("accepted group/world-readable cache-network.env")
        except ConfigError:
            pass
    ipv6_drop = 'iifname "vmbr19" meta nfproto ipv6 drop'
    allow_rule = (
        'iifname "vmbr19" meta nfproto ipv4 ip saddr 172.31.19.0/24 '
        "tcp dport { 3142, 8080 } accept"
    )
    drop_rule = "tcp dport { 3142, 8080, 8082 } drop"
    expect = [
        f"delete table inet {TABLE}",
        'iifname "lo" accept',
        ipv6_drop,
        allow_rule,
        drop_rule,
    ]
    failures += [f"missing rule: {item}" for item in expect if item not in rules]
    if (
        ipv6_drop in rules
        and allow_rule in rules
        and rules.index(ipv6_drop) > rules.index(allow_rule)
    ):
        failures.append("IPv6 drop must precede IPv4 allow rule")
    if (
        allow_rule in rules
        and drop_rule in rules
        and rules.index(allow_rule) > rules.index(drop_rule)
    ):
        failures.append("bridge allow rule must precede catch-all port drop")
    try:
        _port("CACHE_ALLOWED_PORTS", "bad-port")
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
    print("ra8ci_cache_firewall.py --selftest: PASS")
    return 0


def main() -> int:
    """Render, check, apply, remove, or report the cache firewall table."""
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
