#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie

"""Read-only Proxmox identity gates for the disposable OpenTofu guest."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

NODE = "pve1"
MAX_GUEST_VCPUS = 8
MAX_GUEST_MEMORY_MIB = 8192
LINUX_VMID_FIRST = 9020
LINUX_VMID_SECOND = 9022
LINUX_VMID_THIRD = 9023
PROFILES = {
    "linux": {
        "template_id": 9001,
        "template_name": "ra8-lab-debian-template",
        "template_marker": "RA8_LAB_TEMPLATE=linux-ci-v1",
        "vm_id": None,
        "vmid_min": 9020,
        "vmid_max": 9039,
        "reserved_vmids": (9021,),
        "guest_name": "ra8-lab-linux",
        "disk_limit_mib": 160 * 1024,
    },
    "windows": {
        "template_id": 9012,
        "template_name": "ra8-lab-windows-template",
        "template_marker": "RA8_LAB_TEMPLATE=windows-ci-v1",
        "vm_id": 9021,
        "vmid_min": 9021,
        "vmid_max": 9021,
        "reserved_vmids": (),
        "guest_name": "ra8-lab-windows",
        "disk_limit_mib": 64 * 1024,
    },
}
LAB_CI_BRIDGE = "vmbr19"
LAB_CI_SUBNET = os.environ.get("RA8_LAB_CI_SUBNET", "198.51.100.0/24")
LAB_CI_GATEWAY = os.environ.get("RA8_LAB_CI_GATEWAY", "198.51.100.1")
LAB_CI_ADDRESS_PREFIX = os.environ.get("RA8_LAB_CI_ADDRESS_PREFIX", "198.51.100.")
LAB_CI_RESERVED_VMIDS = (9000, 9001, 9011, 9012, 9021)
BRIDGE = LAB_CI_BRIDGE
POOL = "ra8-tf-lab"
DATASTORE = "ra8-tf-lab"
RUN_RE = re.compile(r"^[0-9a-f]{16}$")
DIGEST_RE = re.compile(r"^[0-9a-f]{40}$")
DISK_RE = re.compile(r"(?:^|,)size=([0-9]+)([KMGT])(?:i?B)?(?:,|$)")
DISK_UNIT_MIB = {"K": 1 / 1024, "M": 1, "G": 1024, "T": 1024 * 1024}


class BoundaryError(ValueError):
    """A Proxmox fact fell outside the reviewed lifecycle boundary."""


def _require(condition: bool, label: str) -> None:
    if not condition:
        raise BoundaryError(label)


def _storage_name(volume: str) -> str:
    return volume.split(":", 1)[0] if ":" in volume else ""


def _disk_mib(config: dict[str, Any]) -> int:
    total = 0
    for key, raw in config.items():
        if not re.match(r"^(?:scsi|virtio|sata|ide|efidisk|tpmstate|unused)[0-9]+$", key):
            continue
        if not isinstance(raw, str) or "media=cdrom" in raw:
            continue
        _require(_storage_name(raw) == DATASTORE, "disk is outside the allowlisted datastore")
        match = DISK_RE.search(raw)
        if match is None:
            msg = "disk is missing a recognized size attribute"
            raise BoundaryError(msg)
        size, unit = int(match.group(1)), match.group(2)
        total += size * DISK_UNIT_MIB[unit]
    return int(total)


def _known_windows_clone_disk_overage(config: dict[str, Any]) -> bool:
    """Recognize only the historical Windows clone's two expected 64 GiB disks.

    This is accepted solely on the destroy and protection-clear path so a
    misconfigured clone can be removed. Provisioning remains capped at 64 GiB.
    """
    disk_keys = {
        key
        for key, raw in config.items()
        if re.match(r"^(?:scsi|virtio|sata|ide|efidisk|tpmstate|unused)[0-9]+$", key)
        and isinstance(raw, str)
        and "media=cdrom" not in raw
    }
    return disk_keys == {"sata0", "scsi0"} and all(
        _disk_mib({key: config[key]}) == 64 * 1024 for key in disk_keys
    )


def profile_facts(profile: str, vmid: int | None = None) -> dict[str, Any]:
    """Return the allowlisted profile definition and validate an optional VMID."""
    _require(profile in PROFILES, "guest profile is not allowlisted")
    selected = PROFILES[profile]
    if vmid is not None:
        _require(
            selected["vmid_min"] <= vmid <= selected["vmid_max"],
            "VMID is outside this profile's reserved range",
        )
        _require(
            vmid not in selected["reserved_vmids"], "VMID is reserved for another guest profile"
        )
        _require(
            selected["vm_id"] is None or vmid == selected["vm_id"],
            "VMID is not assigned to this lifecycle profile",
        )
    return selected


def first_available_linux_vmid(occupied: set[int]) -> int:
    """Return the lowest unoccupied VMID in the Linux reservation range."""
    selected = PROFILES["linux"]
    for vmid in range(selected["vmid_min"], selected["vmid_max"] + 1):
        if vmid in selected["reserved_vmids"] or vmid in occupied:
            continue
        profile_facts("linux", vmid)
        return vmid
    msg = "no unoccupied Linux reservation VMID is available"
    raise BoundaryError(msg)


def require_unoccupied(vmid: int, occupied: bool) -> None:
    """Reject a target VMID that already exists in the Proxmox inventory."""
    _require(not occupied, f"VMID {vmid} is already occupied")


@dataclass(frozen=True)
class _GuestPlacement:
    """Network and storage placement facts for a lifecycle guest."""

    bridge: str = BRIDGE
    pool: str = POOL
    datastore: str = DATASTORE


@dataclass(frozen=True)
class _GuestCheckOptions:
    """Lifecycle state and disk-overage tolerances for a guest check."""

    allow_stopped: bool = False
    cleanup_recovery: bool = False


_DEFAULT_PLACEMENT = _GuestPlacement()
_DEFAULT_CHECK_OPTIONS = _GuestCheckOptions()


def check_static(
    profile: str,
    vmid: int,
    run_id: str,
    placement: _GuestPlacement = _DEFAULT_PLACEMENT,
) -> None:
    """Verify static profile, VMID, run marker, and placement boundaries."""
    profile_facts(profile, vmid)
    _require(RUN_RE.fullmatch(run_id) is not None, "run marker is not canonical")
    _require(placement.bridge == BRIDGE, f"guest bridge is not the recipe's {BRIDGE}")
    _require(placement.pool == POOL, "guest pool is not allowlisted")
    _require(placement.datastore == DATASTORE, "guest datastore is not allowlisted")


def check_template(facts: dict[str, Any], profile: str) -> str:
    """Verify that the clone source matches the allowlisted template boundary."""
    selected = profile_facts(profile)
    _require(facts.get("vmid") == selected["template_id"], "template ID mismatch")
    _require(facts.get("name") == selected["template_name"], "template name mismatch")
    _require(facts.get("template") is True, "clone source is not a template")
    _require(facts.get("status") == "stopped", "clone source is not stopped")
    _require(facts.get("pool") == POOL, "template is outside the allowlisted pool")
    _require(
        selected["template_marker"] in str(facts.get("description", "")),
        "template readiness marker is missing",
    )
    _require(
        facts.get("datastore") == DATASTORE, "template disk is outside the allowlisted datastore"
    )
    digest = str(facts.get("digest", ""))
    _require(DIGEST_RE.fullmatch(digest) is not None, "template config digest is invalid")
    return digest


def check_guest(
    facts: dict[str, Any],
    run_id: str,
    expected_digest: str | None = None,
    *,
    profile: str = "linux",
    options: _GuestCheckOptions = _DEFAULT_CHECK_OPTIONS,
) -> str:
    """Verify that a live or stopped guest matches the disposable run boundary."""
    selected = profile_facts(profile)
    vmid = int(facts.get("vmid", 0))
    check_static(
        profile,
        vmid,
        run_id,
        _GuestPlacement(
            bridge=str(facts.get("bridge", "")),
            pool=str(facts.get("pool", "")),
            datastore=str(facts.get("datastore", "")),
        ),
    )
    _require(facts.get("node") == NODE, "guest is on an unapproved node")
    _require(
        facts.get("name") == f"{selected['guest_name']}-{run_id}",
        "guest name does not match this run",
    )
    _require(facts.get("template") is False, "target VM is a template")
    _require(
        facts.get("description") == f"Disposable RA8 CI lifecycle guest; RA8_LAB_RUN={run_id}",
        "guest run marker mismatch",
    )
    _require(f"run-{run_id}" in facts.get("tags", []), "guest run tag mismatch")
    statuses = ("running", "stopped") if options.allow_stopped else ("running",)
    _require(facts.get("status") in statuses, "guest is not in an allowed lifecycle state")
    _require(
        int(facts.get("cores", 0)) * int(facts.get("sockets", 1)) <= MAX_GUEST_VCPUS,
        "guest exceeds 8 vCPU",
    )
    _require(
        int(facts.get("memory", 0)) <= MAX_GUEST_MEMORY_MIB,
        "guest exceeds 8192 MiB memory",
    )
    config = facts.get("config", {})
    disk_mib = _disk_mib(config)
    within_disk_ceiling = disk_mib <= selected["disk_limit_mib"]
    known_cleanup_overage = (
        options.cleanup_recovery
        and profile == "windows"
        and disk_mib == 2 * selected["disk_limit_mib"]
        and _known_windows_clone_disk_overage(config)
    )
    _require(within_disk_ceiling or known_cleanup_overage, "guest exceeds its profile disk ceiling")
    digest = str(facts.get("digest", ""))
    _require(DIGEST_RE.fullmatch(digest) is not None, "guest config digest is invalid")
    if expected_digest is not None:
        _require(digest == expected_digest, "guest config digest changed after it was bound")
    return digest


def protection_update_args(
    facts: dict[str, Any],
    run_id: str,
    expected_digest: str,
    profile: str,
    *,
    cleanup_recovery: bool = False,
) -> list[str] | None:
    """Build the pvesh argv to clear protection on a verified lifecycle guest."""
    _require(
        DIGEST_RE.fullmatch(expected_digest) is not None, "bound guest config digest is invalid"
    )
    check_guest(
        facts,
        run_id,
        expected_digest,
        profile=profile,
        options=_GuestCheckOptions(allow_stopped=True, cleanup_recovery=cleanup_recovery),
    )
    protection = facts.get("protection", 0)
    _require(protection in (0, 1, False, True, "0", "1"), "guest protection state is invalid")
    if protection in (1, True, "1"):
        return [
            "pvesh",
            "set",
            f"/nodes/{NODE}/qemu/{facts['vmid']}/config",
            "--protection",
            "0",
            "--digest",
            expected_digest,
        ]
    return None


def _guest_vmid(profile: str, vmid: int | None) -> int:
    selected = profile_facts(profile, vmid)
    resolved = selected["vm_id"] if vmid is None else vmid
    _require(resolved is not None, "an explicit VMID is required for this profile action")
    return int(resolved)


def clear_guest_protection(run_id: str, expected_digest: str, profile: str, vmid: int) -> str:
    """Clear protection on the verified lifecycle guest and return its new digest."""
    profile_facts(profile, vmid)
    facts = _facts(vmid)
    command = protection_update_args(facts, run_id, expected_digest, profile, cleanup_recovery=True)
    if command is not None:
        try:
            subprocess.run(  # noqa: S603 -- fixed ssh/pvesh argv for an identity-checked VMID
                [  # noqa: S607 -- ssh from PATH is the operator host client
                    "ssh",
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "RequestTTY=no",
                    "-o",
                    "ConnectTimeout=5",
                    "pve",
                    "sudo",
                    "-n",
                    *command,
                ],
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            msg = "could not clear protection on the identity-checked lifecycle guest"
            raise BoundaryError(msg) from exc
    verified = _facts(vmid)
    digest = check_guest(
        verified,
        run_id,
        profile=profile,
        options=_GuestCheckOptions(allow_stopped=True, cleanup_recovery=True),
    )
    _require(verified.get("protection", 0) in (0, False, "0"), "guest protection remains enabled")
    return digest


def check_network_facts(facts: dict[str, Any], run_id: str) -> None:
    """Verify that the active bridge and nftables table belong to this run."""
    _require(RUN_RE.fullmatch(run_id) is not None, "run marker is not canonical")
    _require(facts.get("bridge") == BRIDGE, f"active recipe bridge is not {BRIDGE}")
    _require(facts.get("bridge_type") == "bridge", "active recipe interface is not a Linux bridge")
    _require(
        facts.get("address") == f"{LAB_CI_GATEWAY}/24",
        "active recipe bridge address mismatch",
    )
    _require(facts.get("saved_gateway") == LAB_CI_GATEWAY, "saved recipe gateway mismatch")
    _require(facts.get("saved_subnet") == LAB_CI_SUBNET, "saved recipe subnet mismatch")
    _require(facts.get("run_id") == run_id, "active firewall belongs to another run")
    _require(
        facts.get("firewall_table") == f"ra8_lab_ci_{run_id}", "active firewall table mismatch"
    )


def _ssh_json(path: str) -> dict[str, Any]:
    command = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "RequestTTY=no",
        "-o",
        "ConnectTimeout=5",
        "pve",
        "sudo",
        "-n",
        "pvesh",
        "get",
        path,
        "--output-format",
        "json",
    ]
    try:
        result = subprocess.run(  # noqa: S603 -- fixed ssh/pvesh argv with validated API path
            command,
            check=True,
            capture_output=True,
            text=True,
            timeout=20,
        )
        value = json.loads(result.stdout)
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        msg = "could not read allowlisted Proxmox facts over the pve SSH path"
        raise BoundaryError(msg) from exc
    if not isinstance(value, dict):
        msg = "Proxmox returned an invalid configuration object"
        raise BoundaryError(msg)
    return value


def _facts(vmid: int) -> dict[str, Any]:
    try:
        resources_cmd = [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "RequestTTY=no",
            "-o",
            "ConnectTimeout=5",
            "pve",
            "sudo",
            "-n",
            "pvesh",
            "get",
            "/cluster/resources",
            "--type",
            "vm",
            "--output-format",
            "json",
        ]
        output = subprocess.run(  # noqa: S603 -- fixed ssh/pvesh cluster-resources argv, no shell
            resources_cmd, check=True, capture_output=True, text=True, timeout=20
        ).stdout
        resources = json.loads(output)
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        msg = "could not read the Proxmox VM inventory over the pve SSH path"
        raise BoundaryError(msg) from exc
    resource = next((row for row in resources if row.get("vmid") == vmid), None)
    if not isinstance(resource, dict):
        msg = "Proxmox VM is absent from the inventory"
        raise BoundaryError(msg)
    config = _ssh_json(f"/nodes/{NODE}/qemu/{vmid}/config")
    disk_storage = {
        _storage_name(value)
        for key, value in config.items()
        if re.match(r"^(?:scsi|virtio|sata|ide|efidisk|tpmstate|unused)[0-9]+$", key)
        and isinstance(value, str)
        and ":" in value
        and "media=cdrom" not in value
    }
    net0 = str(config.get("net0", ""))
    bridge_match = re.search(r"(?:^|,)bridge=([^,]+)", net0)
    tags = config.get("tags", "")
    return {
        "vmid": vmid,
        "name": config.get("name", ""),
        "node": resource.get("node", ""),
        "pool": resource.get("pool", ""),
        "template": resource.get("template") in (1, True, "1"),
        "status": resource.get("status", ""),
        "description": config.get("description", ""),
        "tags": tags.split(";") if isinstance(tags, str) else list(tags or []),
        "bridge": bridge_match.group(1) if bridge_match else "",
        "datastore": next(iter(disk_storage)) if len(disk_storage) == 1 else "",
        "digest": config.get("digest", ""),
        "cores": config.get("cores", 0),
        "sockets": config.get("sockets", 1),
        "memory": config.get("memory", 0),
        "protection": config.get("protection", 0),
        "config": config,
    }


def _is_absent(vmid: int) -> bool:
    try:
        _facts(vmid)
    except BoundaryError as exc:
        if "absent from the inventory" in str(exc):
            return True
        raise
    return False


def _network_ok(run_id: str) -> None:
    _require(RUN_RE.fullmatch(run_id) is not None, "run marker is not canonical")
    remote = (
        "set -euo pipefail\n"
        'bridge="$1"\n'
        'run_id="$2"\n'
        'address="$(ip -o -4 addr show dev "$bridge" | awk \'NR == 1 {print $4}\')"\n'
        f'[[ "$address" == "{LAB_CI_GATEWAY}/24" ]]\n'
        "ip -d link show dev \"$bridge\" | grep -q 'bridge'\n"
        "[[ -d /run/ra8-lab-ci && ! -L /run/ra8-lab-ci"
        ' && "$(stat -c %u /run/ra8-lab-ci)" == 0'
        ' && "$(stat -c %a /run/ra8-lab-ci)" == 700 ]]\n'
        f"[[ -f /run/ra8-lab-ci/{BRIDGE}.state && ! -L /run/ra8-lab-ci/{BRIDGE}.state"
        f' && "$(stat -c %u /run/ra8-lab-ci/{BRIDGE}.state)" == 0'
        f' && "$(stat -c %a /run/ra8-lab-ci/{BRIDGE}.state)" == 600 ]]\n'
        f"read -r old_forward saved_gateway saved_subnet </run/ra8-lab-ci/{BRIDGE}.state\n"
        '[[ ( "$old_forward" == 0 || "$old_forward" == 1 )'
        f' && "$saved_gateway" == "{LAB_CI_GATEWAY}"'
        f' && "$saved_subnet" == "{LAB_CI_SUBNET}" ]]\n'
        'table="ra8_lab_ci_${run_id}"\n'
        'nft list table ip "$table" >/dev/null\n'
        'printf \'{"bridge":"%s","bridge_type":"bridge","address":"%s",'
        '"saved_gateway":"%s","saved_subnet":"%s","run_id":"%s",'
        '"firewall_table":"%s"}\\n\' \\\n'
        '  "$bridge" "$address" "$saved_gateway" "$saved_subnet" "$run_id" "$table"\n'
    )
    try:
        result = subprocess.run(  # noqa: S603 -- fixed ssh argv and audited script with regex-checked run_id
            [  # noqa: S607 -- ssh from PATH is the operator host client
                "ssh",
                "-o",
                "BatchMode=yes",
                "-o",
                "RequestTTY=no",
                "pve",
                "sudo",
                "-n",
                "/bin/bash",
                "-s",
                "--",
                BRIDGE,
                run_id,
            ],
            input=remote,
            check=True,
            capture_output=True,
            text=True,
            timeout=20,
        )
        facts = json.loads(result.stdout)
    except (OSError, subprocess.SubprocessError) as exc:
        msg = f"{BRIDGE} is not the active bridge owned by this recipe run"
        raise BoundaryError(msg) from exc
    except json.JSONDecodeError as exc:
        msg = "the lab recipe returned invalid bridge evidence"
        raise BoundaryError(msg) from exc
    if not isinstance(facts, dict):
        msg = "the lab recipe returned invalid bridge evidence"
        raise BoundaryError(msg)
    check_network_facts(facts, run_id)


def _require_selftest(condition: bool, message: str) -> None:
    """Fail the selftest with AssertionError when an expectation does not hold."""
    if not condition:
        raise AssertionError(message)


def _expect_rejected(label: str, operation: Callable[[], object]) -> None:
    try:
        operation()
    except BoundaryError:
        return
    msg = f"selftest: accepted invalid {label}"
    raise AssertionError(msg)


def _selftest_templates() -> None:
    """Exercise template boundary checks for every allowlisted profile."""
    for profile, selected in PROFILES.items():
        base = {
            "vmid": selected["template_id"],
            "name": selected["template_name"],
            "template": True,
            "status": "stopped",
            "pool": POOL,
            "description": f"Windows template {selected['template_marker']}",
            "datastore": DATASTORE,
            "digest": "a" * 40,
        }
        _require_selftest(check_template(base, profile) == "a" * 40, "template digest mismatch")
        for label, field, value in (
            ("template ID", "vmid", 9002),
            ("template name", "name", "wrong-template"),
            ("template flag", "template", False),
            ("stopped template state", "status", "running"),
            ("template pool", "pool", "production"),
            ("template datastore", "datastore", "local-lvm"),
            ("template readiness marker", "description", "unreviewed"),
            ("template digest", "digest", "bad"),
        ):
            broken = dict(base)
            broken[field] = value
            _expect_rejected(
                f"{profile} {label}",
                lambda broken=broken, profile=profile: check_template(broken, profile),
            )


def _selftest_network(run_id: str) -> None:
    """Exercise network and firewall boundary checks."""
    network = {
        "bridge": BRIDGE,
        "bridge_type": "bridge",
        "address": f"{LAB_CI_GATEWAY}/24",
        "saved_gateway": LAB_CI_GATEWAY,
        "saved_subnet": LAB_CI_SUBNET,
        "run_id": run_id,
        "firewall_table": f"ra8_lab_ci_{run_id}",
    }
    check_network_facts(network, run_id)
    for label, field, value in (
        ("recipe bridge", "bridge", "vmbr0"),
        ("recipe run marker", "run_id", "fedcba9876543210"),
        ("recipe firewall table", "firewall_table", "ra8_lab_ci_other"),
        ("recipe bridge address", "address", "203.0.113.1/24"),
        ("recipe subnet marker", "saved_subnet", "203.0.113.0/24"),
    ):
        broken = dict(network)
        broken[field] = value
        _expect_rejected(label, lambda broken=broken: check_network_facts(broken, run_id))


def _selftest_windows_cleanup(
    guest: dict[str, Any],
    guest_config: dict[str, str],
    run_id: str,
) -> None:
    """Exercise Windows duplicate-disk cleanup recovery checks."""
    duplicate_disk_guest = dict(guest)
    duplicate_disk_guest["config"] = dict(guest_config, scsi0="ra8-tf-lab:vm-9021-disk-1,size=64G")
    _expect_rejected(
        "Windows duplicate cloned disk during provisioning",
        lambda duplicate_disk_guest=duplicate_disk_guest: check_guest(
            duplicate_disk_guest, run_id, profile="windows"
        ),
    )
    _require_selftest(
        check_guest(
            duplicate_disk_guest,
            run_id,
            profile="windows",
            options=_GuestCheckOptions(allow_stopped=True, cleanup_recovery=True),
        )
        == "b" * 40,
        "Windows cleanup overage rejected",
    )
    for broken_key, broken_value, label in (
        ("virtio0", "ra8-tf-lab:extra,size=64G", "extra third Windows disk during cleanup"),
        (
            "scsi0",
            "other-store:vm-9021-disk-1,size=64G",
            "Windows cleanup disk outside datastore",
        ),
        ("scsi0", "ra8-tf-lab:vm-9021-disk-1,size=65G", "oversized Windows cleanup disk"),
    ):
        bad = dict(duplicate_disk_guest)
        bad["config"] = dict(duplicate_disk_guest["config"], **{broken_key: broken_value})
        _expect_rejected(
            label,
            lambda bad=bad: check_guest(
                bad,
                run_id,
                profile="windows",
                options=_GuestCheckOptions(allow_stopped=True, cleanup_recovery=True),
            ),
        )


def selftest() -> None:
    """Run offline unit checks for template, network, guest, and static boundaries."""
    run_id = "0123456789abcdef"
    _selftest_templates()
    _expect_rejected("unknown profile", lambda: profile_facts("other"))
    _selftest_network(run_id)

    for profile, selected in PROFILES.items():
        vmid = LINUX_VMID_FIRST if profile == "linux" else int(selected["vm_id"])
        disk_gib = selected["disk_limit_mib"] // 1024
        disk_interface = "sata0" if profile == "windows" else "scsi0"
        guest_config = {
            disk_interface: f"ra8-tf-lab:vm-{vmid}-disk-0,size={disk_gib}G",
            "ide2": "ra8-tf-lab:vm-guest-cloudinit,media=cdrom",
            "net0": f"virtio=02:00:00:00:00:01,bridge={BRIDGE},firewall=1",
        }
        guest = {
            "vmid": vmid,
            "name": f"{selected['guest_name']}-{run_id}",
            "node": NODE,
            "pool": POOL,
            "template": False,
            "status": "running",
            "description": f"Disposable RA8 CI lifecycle guest; RA8_LAB_RUN={run_id}",
            "tags": [f"run-{run_id}"],
            "bridge": BRIDGE,
            "datastore": DATASTORE,
            "digest": "b" * 40,
            "cores": MAX_GUEST_VCPUS,
            "sockets": 1,
            "memory": MAX_GUEST_MEMORY_MIB,
            "config": guest_config,
        }
        _require_selftest(
            check_guest(guest, run_id, profile=profile) == "b" * 40,
            "guest digest mismatch",
        )
        if profile == "windows":
            _selftest_windows_cleanup(guest, guest_config, run_id)
        stopped_guest = dict(guest, status="stopped")
        _require_selftest(
            check_guest(
                stopped_guest,
                run_id,
                profile=profile,
                options=_GuestCheckOptions(allow_stopped=True),
            )
            == "b" * 40,
            "stopped guest rejected when allowed",
        )
        _expect_rejected(
            f"{profile} stopped guest during create",
            lambda stopped_guest=stopped_guest, profile=profile: check_guest(
                stopped_guest, run_id, profile=profile
            ),
        )
        protected_guest = dict(guest, protection=1)
        update_args = protection_update_args(protected_guest, run_id, "b" * 40, profile)
        _require_selftest(
            update_args
            == [
                "pvesh",
                "set",
                f"/nodes/pve1/qemu/{vmid}/config",
                "--protection",
                "0",
                "--digest",
                "b" * 40,
            ],
            "protection update argv mismatch",
        )
        _require_selftest(
            protection_update_args(dict(guest, protection=0), run_id, "b" * 40, profile) is None,
            "unprotected guest returned update argv",
        )
        _expect_rejected(
            f"{profile} protection update with wrong digest",
            lambda protected_guest=protected_guest, profile=profile: protection_update_args(
                protected_guest, run_id, "c" * 40, profile
            ),
        )
        for label, field, value in (
            ("VMID range", "vmid", 9100),
            ("assigned VMID", "vmid", 9005),
            ("run marker", "description", "other run"),
            ("guest bridge", "bridge", "vmbr0"),
            ("guest pool", "pool", "production"),
            ("guest datastore", "datastore", "local-lvm"),
            ("guest run tag", "tags", []),
            ("post-copy digest binding", "digest", "c" * 40),
            ("guest boot state", "status", "stopped"),
            ("guest CPU ceiling", "cores", MAX_GUEST_VCPUS + 1),
            ("guest memory ceiling", "memory", 8193),
        ):
            broken = dict(guest)
            broken[field] = value
            _expect_rejected(
                f"{profile} {label}",
                lambda broken=broken, profile=profile: check_guest(
                    broken, run_id, "b" * 40, profile=profile
                ),
            )
        for disk_label, scsi_spec in (
            ("guest disk ceiling", f"ra8-tf-lab:vm-{vmid}-disk-0,size={disk_gib + 1}G"),
            ("terabyte disk ceiling", f"ra8-tf-lab:vm-{vmid}-disk-0,size=1T"),
            ("missing disk size", f"ra8-tf-lab:vm-{vmid}-disk-0"),
        ):
            bad_disk = dict(guest)
            bad_disk["config"] = {"scsi0": scsi_spec, "net0": guest_config["net0"]}
            _expect_rejected(
                f"{profile} {disk_label}",
                lambda bad_disk=bad_disk, profile=profile: check_guest(
                    bad_disk, run_id, profile=profile
                ),
            )
        other_vmid = 9040 if profile == "linux" else LINUX_VMID_FIRST
        _expect_rejected(
            f"{profile} VMID/profile mismatch",
            lambda guest=guest, other_vmid=other_vmid, profile=profile: check_guest(
                dict(guest, vmid=other_vmid), run_id, profile=profile
            ),
        )
    _expect_rejected(
        "Linux profile VMID reserved for Windows", lambda: profile_facts("linux", 9021)
    )
    _expect_rejected(
        "Linux static check rejects Windows VMID",
        lambda: check_static("linux", 9021, run_id),
    )
    check_static("linux", 9039, run_id)
    _require_selftest(
        first_available_linux_vmid(set()) == LINUX_VMID_FIRST,
        "first Linux VMID mismatch",
    )
    _require_selftest(
        first_available_linux_vmid({LINUX_VMID_FIRST}) == LINUX_VMID_SECOND,
        "second Linux VMID mismatch",
    )
    _require_selftest(
        first_available_linux_vmid({LINUX_VMID_FIRST, 9021, LINUX_VMID_SECOND}) == LINUX_VMID_THIRD,
        "third Linux VMID mismatch",
    )
    _expect_rejected(
        "exhausted Linux reservation range",
        lambda: first_available_linux_vmid(set(range(LINUX_VMID_FIRST, 9040))),
    )
    require_unoccupied(9021, occupied=False)
    _expect_rejected("occupied Windows VMID", lambda: require_unoccupied(9021, occupied=True))
    check_static("linux", LINUX_VMID_FIRST, run_id)
    check_static("linux", LINUX_VMID_SECOND, run_id)
    check_static("windows", 9021, run_id)
    for label, (prof, cand_vmid, cand_run, placement) in (
        ("VMID outside range", ("windows", 9100, run_id, _GuestPlacement())),
        ("invalid bridge", ("windows", 9021, run_id, _GuestPlacement(bridge="vmbr0"))),
        ("invalid pool", ("windows", 9021, run_id, _GuestPlacement(pool="production"))),
        ("invalid datastore", ("windows", 9021, run_id, _GuestPlacement(datastore="local-lvm"))),
        ("invalid run marker", ("windows", 9021, "bad", _GuestPlacement())),
    ):
        _expect_rejected(
            label,
            lambda prof=prof, cand_vmid=cand_vmid, cand_run=cand_run, placement=placement: (
                check_static(prof, cand_vmid, cand_run, placement)
            ),
        )
    print("lab-guest-policy.py --selftest: PASS")


def _find_free_vmid(profile: str) -> int:
    """Scan Proxmox for the first unoccupied Linux reservation VMID."""
    profile_facts(profile)
    if profile != "linux":
        msg = "automatic VMID allocation is available only for Linux reservations"
        raise BoundaryError(msg)
    occupied: set[int] = set()
    for candidate in range(PROFILES["linux"]["vmid_min"], PROFILES["linux"]["vmid_max"] + 1):
        if candidate in PROFILES["linux"]["reserved_vmids"]:
            continue
        if not _is_absent(candidate):
            occupied.add(candidate)
    return first_available_linux_vmid(occupied)


def _run_action(args: argparse.Namespace) -> None:
    """Execute one read-only or protection-clearing CLI action."""
    if args.action == "find-free":
        print(_find_free_vmid(args.profile))
    elif args.action == "check-template":
        selected = profile_facts(args.profile)
        check_template(_facts(selected["template_id"]), args.profile)
        print(
            f"template boundary: PASS ({selected['template_id']}, stopped, "
            "identity and digest verified)"
        )
    elif args.action == "digest-template":
        selected = profile_facts(args.profile)
        print(check_template(_facts(selected["template_id"]), args.profile))
    elif args.action == "check-network":
        _network_ok(args.run_id or "")
        print(f"recipe bridge boundary: PASS ({BRIDGE} and this run's firewall table verified)")
    elif args.action == "check-guest":
        vmid = _guest_vmid(args.profile, args.vm_id)
        digest = check_guest(
            _facts(vmid), args.run_id or "", args.digest or None, profile=args.profile
        )
        print(digest)
    elif args.action == "check-guest-destroy":
        vmid = _guest_vmid(args.profile, args.vm_id)
        digest = check_guest(
            _facts(vmid),
            args.run_id or "",
            args.digest or None,
            profile=args.profile,
            options=_GuestCheckOptions(allow_stopped=True, cleanup_recovery=True),
        )
        print(digest)
    elif args.action == "clear-protection":
        if not args.digest:
            msg = "a bound guest config digest is required before clearing protection"
            raise BoundaryError(msg)
        vmid = _guest_vmid(args.profile, args.vm_id)
        print(clear_guest_protection(args.run_id or "", args.digest, args.profile, vmid))
    elif args.action == "check-absent":
        vmid = _guest_vmid(args.profile, args.vm_id)
        require_unoccupied(vmid, occupied=not _is_absent(vmid))
        print("guest absent: PASS")


def main() -> int:
    """Parse CLI arguments and run the requested guest boundary check."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--selftest", action="store_true")
    parser.add_argument("--profile", choices=sorted(PROFILES), default="linux")
    parser.add_argument("--vm-id", type=int)
    parser.add_argument(
        "action",
        nargs="?",
        choices=(
            "find-free",
            "check-template",
            "digest-template",
            "check-network",
            "check-guest",
            "check-guest-destroy",
            "clear-protection",
            "check-absent",
        ),
    )
    parser.add_argument("run_id", nargs="?")
    parser.add_argument("digest", nargs="?")
    args = parser.parse_args()
    try:
        if args.selftest:
            selftest()
        elif args.action is None:
            parser.error("choose --selftest or a read-only check action")
        else:
            _run_action(args)
    except (BoundaryError, AssertionError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
