#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Detect and sweep stranded Proxmox CI runner guests without Terraform state.

Disposable runner VMs created in pool ``ra8-tf-lab`` (VMIDs 9020..9039) store
their Terraform state in the control-plane database rather than local ``.tfstate``
files. When a controller crash or rebuild leaves one behind, this helper verifies
the immutable reservation marker in ``qm config`` and tears down only marked,
unprotected, unlocked non-template guests in that range.
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import subprocess
import sys
import urllib.parse
from collections.abc import Callable
from typing import Any

RUNNER_VMID_MIN = 9020
RUNNER_VMID_MAX = 9039
PROTECTED_VMIDS = frozenset({9000, 9001, 9011, 9012, 9021})
EXPECTED_POOL = "ra8-tf-lab"
MARKER_RE = re.compile(
    r"RA8_CI_RESERVATION=([0-9a-f-]{36});"
    r"RA8_CI_OPERATION=([0-9a-f-]{36});"
    r"RA8_LAB_RUN=([0-9a-f]{16})"
)
SSH_FLAGS = (
    "-o",
    "BatchMode=yes",
    "-o",
    "RequestTTY=no",
    "-o",
    "ConnectTimeout=15",
    "-o",
    "ServerAliveInterval=15",
    "-o",
    "ServerAliveCountMax=3",
)


def _config_field(qm_config: str, key: str) -> str:
    """Return one ``key: value`` entry from ``qm config`` output."""
    prefix = f"{key}:"
    for line in qm_config.splitlines():
        if line.startswith(prefix):
            return line[len(prefix) :].strip()
    return ""


def _eligible_runner_resource(resource: dict[str, Any], qm_config: str) -> int | None:
    """Return candidate VMID when pool, locks, template, and protection checks pass."""
    vmid = resource.get("vmid")
    if resource.get("type") != "qemu" or isinstance(vmid, bool) or not isinstance(vmid, int):
        return None
    in_range = vmid not in PROTECTED_VMIDS and RUNNER_VMID_MIN <= vmid <= RUNNER_VMID_MAX
    is_template = resource.get("template") == 1 or _config_field(qm_config, "template") == "1"
    is_locked = bool(resource.get("lock") or _config_field(qm_config, "lock"))
    is_protected = _config_field(qm_config, "protection") == "1"
    if not in_range or is_template or is_locked or is_protected:
        return None
    if resource.get("pool") != EXPECTED_POOL:
        return None
    expected_name = f"ra8-lab-ci-{vmid}"
    if resource.get("name") != expected_name or _config_field(qm_config, "name") != expected_name:
        return None
    return vmid


def parse_runner_orphan_candidate(
    resource: dict[str, Any], qm_config: str
) -> dict[str, Any] | None:
    """Validate and return one disposable runner orphan candidate or None."""
    vmid = _eligible_runner_resource(resource, qm_config)
    if vmid is None:
        return None
    description = urllib.parse.unquote(_config_field(qm_config, "description"))
    match = MARKER_RE.search(description)
    if match is None:
        return None
    return {
        "vmid": vmid,
        "name": f"ra8-lab-ci-{vmid}",
        "status": str(resource.get("status", "unknown")),
        "pool": EXPECTED_POOL,
        "reservation_id": match.group(1),
        "operation_id": match.group(2),
        "run_id": match.group(3),
    }


def _matches_target(candidate: dict[str, Any], target: str) -> bool:
    """Return whether a verified candidate matches the operator target filter."""
    if target in ("", "all") or str(candidate["vmid"]) == target:
        return True
    lower = target.lower()
    return candidate["reservation_id"].startswith(lower) or candidate["run_id"].startswith(lower)


def _ssh_capture(ssh_alias: str, remote_cmd: str) -> subprocess.CompletedProcess[str]:
    """Run one non-interactive SSH command on Proxmox and capture stdout/stderr."""
    return subprocess.run(  # noqa: S603 -- fixed ssh argv, non-interactive
        ["ssh", *SSH_FLAGS, ssh_alias, remote_cmd],  # noqa: S607 -- ssh resolved from PATH
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=True,
    )


def discover_runner_orphans(ssh_alias: str) -> list[dict[str, Any]]:
    """Query Proxmox cluster resources and return marker-verified runner orphans."""
    proc = _ssh_capture(
        ssh_alias, "sudo -n pvesh get /cluster/resources --type vm --output-format json"
    )
    resources = json.loads(proc.stdout)
    candidates: list[dict[str, Any]] = []
    for res in sorted(resources, key=lambda item: int(item.get("vmid", 0))):
        vmid = res.get("vmid")
        if (
            isinstance(vmid, bool)
            or not isinstance(vmid, int)
            or vmid in PROTECTED_VMIDS
            or not RUNNER_VMID_MIN <= vmid <= RUNNER_VMID_MAX
        ):
            continue
        cfg = _ssh_capture(ssh_alias, f"sudo -n qm config {vmid}").stdout
        parsed = parse_runner_orphan_candidate(res, cfg)
        if parsed is not None:
            candidates.append(parsed)
    return candidates


def _orphan_destroy_script(candidate: dict[str, Any]) -> str:
    """Build the fail-closed Proxmox host teardown bash script for one candidate."""
    vmid = int(candidate["vmid"])
    name = shlex.quote(candidate["name"])
    marker_res = shlex.quote(f"RA8_CI_RESERVATION={candidate['reservation_id']}")
    marker_run = shlex.quote(f"RA8_LAB_RUN={candidate['run_id']}")
    table = f"ra8_lab_ci_{candidate['run_id']}"
    return (
        "set -euo pipefail\n"
        f"vmid={vmid}\n"
        'qm status "$vmid" >/dev/null 2>&1 || exit 0\n'
        'cfg=$(qm config "$vmid")\n'
        'name=$(awk -F\': \' \'$1 == "name" {print substr($0, index($0, ": ") + 2); exit}\' '
        '<<<"$cfg")\n'
        f'[[ "$name" == {name} ]] || {{ echo "refusing destroy: name changed" >&2; exit 1; }}\n'
        'grep -qE "^(template|protection): 1$" <<<"$cfg" && '
        '{ echo "refusing protected/template VM" >&2; exit 1; }\n'
        'grep -qE "^lock:" <<<"$cfg" && { echo "refusing locked VM" >&2; exit 1; }\n'
        'raw_desc=$(awk -F\': \' \'$1 == "description" {print substr($0, index($0, ": ") + 2); '
        'exit}\' <<<"$cfg")\n'
        "desc=$(python3 -c 'import sys, urllib.parse; "
        'print(urllib.parse.unquote(sys.stdin.read()))\' <<<"$raw_desc")\n'
        f'[[ "$desc" == *{marker_res}* && "$desc" == *{marker_run}* ]] || '
        '{ echo "refusing destroy: missing reservation marker" >&2; exit 1; }\n'
        'qm stop "$vmid" >/dev/null 2>&1 || true\n'
        "for _ in {1..30}; do\n"
        '    [[ "$(qm status "$vmid" | awk \'{print $2}\')" == "stopped" ]] && break\n'
        "    sleep 1\n"
        "done\n"
        '[[ "$(qm status "$vmid" | awk \'{print $2}\')" == "stopped" ]] || '
        '{ echo "VM did not stop" >&2; exit 1; }\n'
        'qm destroy "$vmid" --purge 1 >/dev/null\n'
        '! qm config "$vmid" >/dev/null 2>&1 || { echo "VM still exists" >&2; exit 1; }\n'
        f'if nft list table ip {table} >/dev/null 2>&1; then nft delete table ip {table}; fi\n'
    )


def _destroy_orphan(ssh_alias: str, candidate: dict[str, Any]) -> int:
    """Stop and purge one verified runner orphan VM on Proxmox."""
    print(
        f"Sweeping orphan runner VM {candidate['vmid']} ({candidate['name']}, "
        f"reservation {candidate['reservation_id']}, run {candidate['run_id']})..."
    )
    argv = ["ssh", *SSH_FLAGS, ssh_alias, "sudo -n /bin/bash -s"]
    proc = subprocess.run(  # noqa: S603 -- fixed ssh argv, remote guard in script
        argv,
        input=_orphan_destroy_script(candidate),
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        sys.stderr.write(f"error: failed to sweep orphan VM {candidate['vmid']}\n")
    return proc.returncode


def sweep_orphans(
    ssh_alias: str,
    target: str = "all",
    *,
    dry_run: bool = False,
    cleanup_network_fn: Callable[[], int] | None = None,
    has_remaining_guests_fn: Callable[[], bool] | None = None,
) -> int:
    """Discover and optionally purge .tfstate-free runner guests in pool ra8-tf-lab."""
    try:
        candidates = [c for c in discover_runner_orphans(ssh_alias) if _matches_target(c, target)]
    except (subprocess.CalledProcessError, json.JSONDecodeError) as err:
        sys.stderr.write(f"error: unable to query runner orphans on {ssh_alias}: {err}\n")
        return 1
    if not candidates:
        print(f"No .tfstate-free runner orphans matching '{target}' found in pool {EXPECTED_POOL}.")
        return 0
    if dry_run:
        for item in candidates:
            print(
                f"DRY-RUN orphan: vmid={item['vmid']} name={item['name']} status={item['status']} "
                f"pool={item['pool']} reservation={item['reservation_id']} run={item['run_id']}"
            )
        return 0
    for item in candidates:
        rc = _destroy_orphan(ssh_alias, item)
        if rc != 0:
            return rc
    if cleanup_network_fn is not None and (
        has_remaining_guests_fn is None or not has_remaining_guests_fn()
    ):
        rc = cleanup_network_fn()
        if rc != 0:
            return rc
    print(f"Swept {len(candidates)} .tfstate-free runner orphan(s).")
    return 0


def _require(cond: bool, message: str) -> None:
    """Raise AssertionError when selftest assertion fails."""
    if not cond:
        raise AssertionError(message)


def _assert_selftest_rejects() -> None:
    """Assert parse_runner_orphan_candidate refuses protected and invalid guests."""
    res_id = "019a0000-0000-7000-8000-000000000001"
    op_id = "019a0000-0000-7000-8000-000000000002"
    desc = urllib.parse.quote(
        f"RA8_CI_RESERVATION={res_id};RA8_CI_OPERATION={op_id};RA8_LAB_RUN=0123456789abcdef"
    )
    base_res: dict[str, Any] = {
        "vmid": 9020,
        "name": "ra8-lab-ci-9020",
        "type": "qemu",
        "pool": "ra8-tf-lab",
        "status": "stopped",
        "template": 0,
    }
    base_cfg = f"name: ra8-lab-ci-9020\ndescription: {desc}\nprotection: 0\n"
    for vmid in (9000, 9001, 9011, 9012, 9021, 9019, 9040):
        bad_res = {**base_res, "vmid": vmid, "name": f"ra8-lab-ci-{vmid}"}
        bad_cfg = f"name: ra8-lab-ci-{vmid}\ndescription: {desc}\n"
        _require(
            parse_runner_orphan_candidate(bad_res, bad_cfg) is None,
            f"accepted disallowed vmid {vmid}",
        )
    _require(parse_runner_orphan_candidate({**base_res, "pool": "other"}, base_cfg) is None, "pool")
    _require(parse_runner_orphan_candidate({**base_res, "template": 1}, base_cfg) is None, "tpl")
    _require(parse_runner_orphan_candidate(base_res, base_cfg + "template: 1\n") is None, "cfg tpl")
    _require(
        parse_runner_orphan_candidate(
            base_res, base_cfg.replace("protection: 0", "protection: 1")
        )
        is None,
        "protected",
    )
    _require(
        parse_runner_orphan_candidate(base_res, base_cfg + "lock: migrate\n") is None, "locked"
    )
    _require(parse_runner_orphan_candidate(base_res, "name: ra8-lab-ci-9020\n") is None, "no desc")
    _require(
        parse_runner_orphan_candidate(base_res, "name: wrong-name\ndescription: " + desc) is None,
        "wrong name",
    )


def _run_selftest() -> None:
    """Verify URL-encoded markers, target matching, and safety refusals."""
    res_id = "019a0000-0000-7000-8000-000000000001"
    op_id = "019a0000-0000-7000-8000-000000000002"
    desc = urllib.parse.quote(
        f"RA8_CI_RESERVATION={res_id};RA8_CI_OPERATION={op_id};RA8_LAB_RUN=deadbeef00112233"
    )
    res = {
        "vmid": 9020,
        "name": "ra8-lab-ci-9020",
        "type": "qemu",
        "pool": "ra8-tf-lab",
        "status": "stopped",
        "template": 0,
    }
    cfg = f"name: ra8-lab-ci-9020\ndescription: {desc}\n"
    raw_parsed = parse_runner_orphan_candidate(res, cfg)
    _require(raw_parsed is not None, "valid candidate rejected")
    parsed: dict[str, Any] = raw_parsed or {}
    _require(parsed["reservation_id"] == res_id, "reservation_id mismatch")
    _require(parsed["run_id"] == "deadbeef00112233", "run_id mismatch")
    _require(_matches_target(parsed, "all"), "target all")
    _require(_matches_target(parsed, "9020"), "target vmid")
    _require(_matches_target(parsed, "deadbeef"), "target run prefix")
    _require(not _matches_target(parsed, "9022"), "mismatched target")
    _assert_selftest_rejects()
    script = _orphan_destroy_script(parsed)
    _require(f"RA8_CI_RESERVATION={res_id}" in script, "guard reservation")
    _require("nft delete table ip ra8_lab_ci_deadbeef00112233" in script, "guard nft")
    print("proxmox_lab_orphans.py --selftest: PASS")


def main() -> None:
    """Run CLI or selftest for runner orphan inspection and cleanup."""
    if len(sys.argv) > 1 and sys.argv[1] == "--selftest":
        _run_selftest()
        return
    parser = argparse.ArgumentParser(description="Sweep .tfstate-free runner orphans on Proxmox")
    parser.add_argument("--ssh-alias", default="pve", help="Proxmox SSH alias")
    parser.add_argument("--dry-run", action="store_true", help="Report matches only")
    parser.add_argument("target", nargs="?", default="all", help="VMID, reservation, or run prefix")
    args = parser.parse_args()
    sys.exit(sweep_orphans(args.ssh_alias, args.target, dry_run=args.dry_run))


if __name__ == "__main__":
    main()
