# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Native HIL listener mapping and validation for the fleet declaration.

The native listener belongs to a ``dev_box`` but is not scalable runner
capacity. Keeping its registration identity and remote-bench relationship in
this focused module prevents that distinction from bloating the fleet's
capacity-arithmetic model while preserving one declarative front door.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections.abc import Sequence
from ipaddress import IPv4Interface
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

_GITHUB_REPO_URL_RE = re.compile(
    r"https://github\.com/[A-Za-z0-9][A-Za-z0-9-]{0,98}/[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}"
)

DEV_RUNNER_AUTHORITY = {
    "dev_box_hil_runner_bench_home": "/var/lib/ra8-hil-client",
    "dev_box_hil_runner_bench_user": "ra8-hil",
    "dev_box_hil_runner_env_file": "/etc/ra8/hil-runner.env",
    "dev_box_hil_runner_group": "ra8-hil",
    "dev_box_hil_runner_home": "/var/lib/ra8-hil-runner",
    "dev_box_hil_runner_root": "/opt/ra8-hil-runner",
    "dev_box_hil_runner_service": "ra8-hil-runner.service",
    "dev_box_hil_runner_sha256": "04cf0be1aff4c3ec3554466c39124ca250e3effd8873bb7e8d68535aa9505d5d",
    "dev_box_hil_runner_user": "ra8-hil",
    "dev_box_hil_runner_version": "2.336.0",
    "dev_box_hil_runner_work_dir": "_work",
}
BENCH_AUTHORITY = {
    "hil_bench_arm_gcc_dumpversion": "15.2.1",
    "hil_bench_arm_gcc_prefix": "/opt/arm-gnu-toolchain-15.2",
    "hil_bench_arm_gcc_release": "15.2.rel1",
    "hil_bench_arm_gcc_sha256_aarch64": (
        "d061559d814b205ed30c5b7c577c03317ec447ca51cd5a159d26b12a5bbeb20c"
    ),
    "hil_bench_jlink_speed": 1000,
    "hil_bench_lock_dir": "/var/lib/ra8-bench",
    "hil_bench_python_context": "/opt/ra8-hil-python-context",
    "hil_bench_python_marker": "/opt/ra8-hil-python/.ra8-lock-sha256",
    "hil_bench_python_venv": "/opt/ra8-hil-python",
    "hil_bench_ref": "dev",
    "hil_bench_uv_cache": "/opt/ra8-uv-cache",
}


def board_policy(interface: dict[str, Any]) -> dict[str, Any]:
    """Return the canonical installed helper policy declaration."""
    return {
        "board_iface": interface["name"],
        "mac": interface["mac"],
        "phc_index": interface["phc_index"],
        "sysfs_device": interface["sysfs_device"],
        "test_address": interface["test_address"],
        "version": 1,
    }


def policy_digest(interface: dict[str, Any]) -> str:
    """Hash the canonical fleet-owned helper policy."""
    payload = json.dumps(board_policy(interface), sort_keys=True, separators=(",", ":")) + "\n"
    return hashlib.sha256(payload.encode()).hexdigest()


def runner_vars(data: dict[str, Any], host: dict[str, Any]) -> dict[str, Any]:
    """Map one declared native HIL listener onto the ``dev_box`` role.

    Args:
        data: Complete fleet declaration, including the referenced bench host.
        host: Candidate dev-box host.

    Returns:
        Fleet-owned ``dev_box_hil_runner_*`` values, empty for a host without
        a native HIL listener.
    """
    if host.get("class") == "hil_bench":
        interface = host["board_interface"]
        agent = host.get("board_agent")
        agent_vars = {}
        if agent:
            agent_vars = {
                "hil_bench_board_agent_enabled": True,
                "hil_bench_custodian_enabled": True,
                "hil_bench_board_id": agent["id"],
                "hil_bench_server_url": agent["url"],
                "hil_bench_custodian_jlink_serial": agent["probe_serial"],
            }
        return {
            **BENCH_AUTHORITY,
            **agent_vars,
            "hil_bench_arm_gcc_url": (
                "https://developer.arm.com/-/media/Files/downloads/gnu/15.2.rel1/binrel/"
                "arm-gnu-toolchain-15.2.rel1-aarch64-arm-none-eabi.tar.xz"
            ),
            "hil_bench_repo_dir": f"/home/{host['connect']['user']}/ra8-firmware",
            "hil_bench_eth_iface": interface["name"],
            "hil_bench_eth_mac": interface["mac"],
            "hil_bench_eth_sysfs_device": interface["sysfs_device"],
            "hil_bench_eth_phc_index": interface["phc_index"],
        }
    declared = host.get("hil_runner")
    if not declared:
        return {}
    bench = declared["bench"]
    bench_name = str(bench["host"])
    bench_host = data["hosts"][bench_name]
    bench_address = str(bench_host["connect"]["address"])
    interface = bench_host["board_interface"]
    bench_names = [bench_name, *[str(alias) for alias in bench.get("aliases", [])]]
    if bench_address not in bench_names:
        bench_names.append(bench_address)
    return {
        **DEV_RUNNER_AUTHORITY,
        "dev_box_hil_runner_install_stamp": "2.336.0-isolated-v1",
        "dev_box_hil_runner_url": (
            "https://github.com/actions/runner/releases/download/v2.336.0/"
            "actions-runner-linux-x64-2.336.0.tar.gz"
        ),
        "dev_box_hil_runner_name": declared["name"],
        "dev_box_hil_runner_repo_url": declared["repository"],
        "dev_box_hil_runner_labels": ",".join(declared["labels"]),
        "dev_box_hil_runner_bench_alias": bench_name,
        "dev_box_hil_runner_bench_address": bench_address,
        "dev_box_hil_runner_bench_repo_dir": (
            f"/home/{bench_host['connect']['user']}/ra8-firmware"
        ),
        "dev_box_hil_runner_bench_names": bench_names,
        "dev_box_hil_runner_bench_iface": interface["name"],
        "dev_box_hil_runner_bench_mac": interface["mac"],
        "dev_box_hil_runner_bench_sysfs_device": interface["sysfs_device"],
        "dev_box_hil_runner_bench_phc_index": interface["phc_index"],
        "dev_box_hil_runner_bench_policy_sha256": policy_digest(interface),
        "dev_box_hil_runner_bench_test_address": interface["test_address"],
    }


def _is_test_address(value: object) -> bool:
    """Accept a canonical host address on a private, isolated IPv4 /24."""
    if not isinstance(value, str):
        return False
    try:
        address = IPv4Interface(value)
    except ValueError:
        return False
    expected_prefix = 24
    return (
        str(address) == value
        and address.network.prefixlen == expected_prefix
        and address.network.is_private
        and not (address.ip.is_loopback or address.ip.is_link_local or address.ip.is_reserved)
        and address.ip not in {address.network.network_address, address.network.broadcast_address}
    )


def _check_board_interface(name: str, host: dict[str, Any]) -> list[str]:
    """Validate one permanent board-interface identity."""
    interface = host.get("board_interface")
    keys = {"name", "mac", "sysfs_device", "phc_index", "test_address"}
    if not isinstance(interface, dict) or set(interface) != keys:
        return [f"{name}: board_interface requires exactly {sorted(keys)}"]
    iface = interface["name"]
    mac = interface["mac"]
    device = interface["sysfs_device"]
    phc = interface["phc_index"]
    problems = []
    if not isinstance(iface, str) or re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,14}", iface) is None:
        problems.append(f"{name}: board_interface.name is not a physical interface spelling")
    if not isinstance(mac, str) or re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", mac) is None:
        problems.append(f"{name}: board_interface.mac is not canonical lowercase Ethernet")
    if (
        not isinstance(device, str)
        or not device.startswith("/sys/devices/")
        or device.startswith("/sys/devices/virtual/")
        or ".." in Path(device).parts
        or re.fullmatch(r"/[A-Za-z0-9_.:/-]+", device) is None
    ):
        problems.append(f"{name}: board_interface.sysfs_device is not canonical /sys/devices")
    if phc is not None and (type(phc) is not int or phc < 0):
        problems.append(
            f"{name}: board_interface.phc_index must be null or a non-negative integer"
        )
    if not _is_test_address(interface["test_address"]):
        problems.append(f"{name}: board_interface.test_address must be a private IPv4 /24 host")
    return problems


def _check_board_agent(name: str, agent: object) -> list[str]:
    """Validate the optional operator-owned board agent mapping."""
    if agent is None:
        return []
    keys = {"id", "url", "probe_serial"}
    if not isinstance(agent, dict) or set(agent) != keys:
        return [f"{name}: board_agent must contain exactly {sorted(keys)}"]
    board_id, url, serial = (agent[key] for key in ("id", "url", "probe_serial"))
    problems = []
    if not isinstance(board_id, str) or re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", board_id
    ) is None:
        problems.append(f"{name}: board_agent.id is invalid")
    if not isinstance(serial, str) or not serial.isascii() or not serial.isdecimal():
        problems.append(f"{name}: board_agent.probe_serial must be a quoted decimal serial")
    try:
        endpoint = urlsplit(url) if isinstance(url, str) else None
        valid_url = (
            endpoint is not None
            and endpoint.scheme == "https"
            and endpoint.hostname is not None
            and endpoint.username is None
            and endpoint.path in {"", "/"}
            and not endpoint.query
            and not endpoint.fragment
            and endpoint.port != 0
            and not any(char.isspace() for char in url)
        )
    except ValueError:
        valid_url = False
    if not valid_url:
        problems.append(f"{name}: board_agent.url must be an HTTPS origin")
    return problems


def _check_identity(name: str, declared: dict[str, Any]) -> list[str]:
    """Validate a native listener's registration identity."""
    bad = [
        f"{name}: hil_runner.{key} must be a non-empty string"
        for key in ("name", "repository")
        if not isinstance(declared.get(key), str) or not declared[key].strip()
    ]
    labels = declared.get("labels")
    if (
        not isinstance(labels, list)
        or not labels
        or any(not isinstance(label, str) or not label.strip() for label in labels)
    ):
        bad.append(f"{name}: hil_runner.labels must be a non-empty list of strings")
    elif len(labels) != len(set(labels)):
        bad.append(f"{name}: hil_runner.labels contains a duplicate")
    elif "self-hosted" in labels:
        bad.append(
            f"{name}: hil_runner.labels declares the implicit 'self-hosted' label; "
            "list only the listener's custom labels"
        )

    repository = declared.get("repository")
    if (
        isinstance(repository, str)
        and repository.strip()
        and _GITHUB_REPO_URL_RE.fullmatch(repository) is None
    ):
        bad.append(f"{name}: hil_runner.repository must be an https://github.com owner/repo URL")
    return bad


def _check_bench(name: str, bench: object, hosts: dict[str, Any]) -> list[str]:
    """Validate the declared relationship to one instrument host."""
    if not isinstance(bench, dict):
        return [f"{name}: hil_runner.bench must be a mapping"]

    bad = []
    bench_name = bench.get("host")
    if not isinstance(bench_name, str) or not bench_name:
        bad.append(f"{name}: hil_runner.bench.host must name a declared hil_bench host")
    elif bench_name not in hosts:
        bad.append(f"{name}: hil_runner.bench.host '{bench_name}' is not declared")
    elif hosts[bench_name].get("class") != "hil_bench":
        bad.append(
            f"{name}: hil_runner.bench.host '{bench_name}' has class "
            f"{hosts[bench_name].get('class')}, not hil_bench"
        )
    aliases = bench.get("aliases", [])
    if not isinstance(aliases, list) or any(
        not isinstance(alias, str) or not alias.strip() for alias in aliases
    ):
        bad.append(f"{name}: hil_runner.bench.aliases must be a list of non-empty strings")
    elif len(aliases) != len(set(aliases)):
        bad.append(f"{name}: hil_runner.bench.aliases contains a duplicate")
    return bad


def check_runner(name: str, host: dict[str, Any], hosts: dict[str, Any]) -> list[str]:
    """Validate one optional native HIL listener and its bench relation.

    Args:
        name: Fleet host name carrying the declaration.
        host: That host's declaration.
        hosts: Complete host mapping used to resolve the bench reference.

    Returns:
        One message per invalid listener field or bench relationship.
    """
    if host["class"] == "hil_bench":
        return _check_board_interface(name, host) + _check_board_agent(
            name, host.get("board_agent")
        )
    if "board_agent" in host:
        return [f"{name}: board_agent is supported only on class hil_bench"]
    declared = host.get("hil_runner")
    if declared is None:
        return []
    if host["class"] != "dev_box":
        return [f"{name}: hil_runner is supported only on class dev_box"]
    if not isinstance(declared, dict):
        return [f"{name}: hil_runner must be a mapping"]
    return _check_identity(name, declared) + _check_bench(name, declared.get("bench"), hosts)


def check_uniqueness(hosts: dict[str, Any]) -> list[str]:
    """Reject duplicate native listener registrations.

    Args:
        hosts: Complete fleet host mapping.

    Returns:
        One message per duplicated registration name.
    """
    problems = []
    for key in ("name",):
        owners: dict[str, str] = {}
        for host_name, host in hosts.items():
            declared = host.get("hil_runner")
            if not isinstance(declared, dict) or not isinstance(declared.get(key), str):
                continue
            value = declared[key]
            if value in owners:
                problems.append(
                    f"{host_name}: hil_runner.{key} '{value}' is already owned by {owners[value]}"
                )
            else:
                owners[value] = host_name
    return problems


def _selftest_hosts() -> dict[str, Any]:
    """Build a minimal valid bench + dev_box HIL fixture."""
    priv_test_addr = f"{10}.{250}.{1}.{2}/24"
    return {
        "bench": {
            "class": "hil_bench",
            "connect": {"address": "bench.example.test", "user": "pi"},
            "board_interface": {
                "name": "eth1",
                "mac": "02:00:00:00:00:01",
                "sysfs_device": "/sys/devices/platform/usb1/net/eth1",
                "phc_index": 0,
                "test_address": priv_test_addr,
            },
            "board_agent": {
                "id": "bench-ra8d2",
                "url": "https://ci.example.test",
                "probe_serial": "123456789",
            },
        },
        "devbox": {
            "class": "dev_box",
            "connect": {"address": "dev.example.test", "user": "ops"},
            "hil_runner": {
                "name": "bench-hil",
                "repository": "https://github.com/org/repo",
                "labels": ["hil-ek-ra8d2"],
                "bench": {"host": "bench", "aliases": ["bench-alias"]},
            },
        },
    }


def _selftest_negative_cases(hosts: dict[str, Any]) -> list[str]:
    """Verify invalid interface, agent, repository URL, and uniqueness rejections."""
    failures: list[str] = []
    bad_iface = {
        **hosts["bench"],
        "board_interface": {
            **hosts["bench"]["board_interface"],
            "sysfs_device": "/sys/devices/virtual/net/veth0",
        },
    }
    if not check_runner("bench", bad_iface, hosts):
        failures.append("virtual sysfs_device was accepted")

    bad_agent = {
        **hosts["bench"],
        "board_agent": {**hosts["bench"]["board_agent"], "url": "http://ci.example.test"},
    }
    if not check_runner("bench", bad_agent, hosts):
        failures.append("non-HTTPS board_agent.url was accepted")

    for bad_repo in ("https://github.com/", "https://github.com/onlyowner", "https://github.com/a/b/c"):
        bad_dev = {
            **hosts["devbox"],
            "hil_runner": {**hosts["devbox"]["hil_runner"], "repository": bad_repo},
        }
        if not check_runner("devbox", bad_dev, hosts):
            failures.append(f"malformed hil_runner.repository was accepted: {bad_repo!r}")

    dup_hosts = {**hosts, "devbox2": hosts["devbox"]}
    if not check_uniqueness(dup_hosts):
        failures.append("duplicate hil_runner.name was accepted")
    return failures


def run_selftest() -> int:
    """Run offline HIL runner policy, digest, and validation self-tests."""
    failures: list[str] = []
    hosts = _selftest_hosts()
    data = {"hosts": hosts}

    for name, host in hosts.items():
        if check_runner(name, host, hosts):
            failures.append(f"valid host {name} failed check_runner")
    if check_uniqueness(hosts):
        failures.append("unique hosts failed check_uniqueness")

    d1 = policy_digest(hosts["bench"]["board_interface"])
    d2 = policy_digest(hosts["bench"]["board_interface"])
    sha256_hex_len = 64
    if d1 != d2 or len(d1) != sha256_hex_len:
        failures.append("policy_digest is not a deterministic SHA-256 hex digest")

    dev_vars = runner_vars(data, hosts["devbox"])
    if dev_vars.get("dev_box_hil_runner_bench_policy_sha256") != d1:
        failures.append("runner_vars did not propagate bench policy digest")

    failures.extend(_selftest_negative_cases(hosts))
    if failures:
        for item in failures:
            print(f"FAIL: {item}", file=sys.stderr)
        return 1
    print("fleet_hil.py --selftest: ALL PASS")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Run fleet_hil self-tests when invoked directly."""
    parser = argparse.ArgumentParser(description="Native HIL fleet mapping and validator.")
    parser.add_argument("--selftest", action="store_true", help="Run built-in self-tests.")
    args = parser.parse_args(argv)
    if not args.selftest:
        parser.error("--selftest is required when invoking fleet_hil.py directly")
    return run_selftest()


if __name__ == "__main__":
    raise SystemExit(main())
