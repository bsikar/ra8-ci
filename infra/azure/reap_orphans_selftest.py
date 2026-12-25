#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Selftest proving infra/azure/reap_orphans.py never false-kills active or dev VMs."""

from __future__ import annotations

import json
import sys
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import reap_orphans as ro


class _SelftestError(RuntimeError):
    """Raised when an Azure orphan reaper safety invariant fails."""


def _expect(*, cond: bool, msg: str) -> None:
    if not cond:
        raise _SelftestError(msg)


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def test_never_kills_active_or_non_ci_vms() -> None:
    """Verify young CI VMs, dev/agent VMs, and untagged VMs are never deleted."""
    now = datetime(2026, 12, 25, 5, 0, 0, tzinfo=UTC)
    policy = ro.ReapPolicy(max_age_minutes=90, unattached_age_minutes=15)

    active_ci_vm = {
        "id": (
            "/subscriptions/sub/resourceGroups/rg-ra8ci-runners-eastus2"
            "/providers/Microsoft.Compute/virtualMachines/ci-run-1"
        ),
        "name": "ci-run-1",
        "tags": {"managed-by": "ra8-ci", "created-at": _iso(now - timedelta(minutes=45))},
    }
    res = ro.evaluate_resource(
        kind="vm",
        resource_group="rg-ra8ci-runners-eastus2",
        resource=active_ci_vm,
        now=now,
        policy=policy,
    )
    _expect(cond=not res.should_delete, msg=f"active CI VM falsely marked: {res}")

    for tag_val in ("dev", "agy-swarm", "manual", ""):
        tags: dict[str, str] = {"created-at": _iso(now - timedelta(minutes=180))}
        if tag_val:
            tags["managed-by"] = tag_val
        label = tag_val or "untagged"
        dev_vm = {"id": f"/vm/{label}", "name": f"vm-{label}", "tags": tags}
        cand = ro.evaluate_resource(
            kind="vm",
            resource_group="rg-ra8ci-runners-ukwest",
            resource=dev_vm,
            now=now,
            policy=policy,
        )
        _expect(cond=not cand.should_delete, msg=f"non-ra8-ci VM ({tag_val!r}) falsely marked")

    attached_nic = {
        "id": "/nic/attached",
        "name": "nic-attached",
        "tags": {"managed-by": "ra8-ci", "created-at": _iso(now - timedelta(minutes=120))},
        "properties": {"virtualMachine": {"id": "/vm/parent"}},
    }
    nic_cand = ro.evaluate_resource(
        kind="nic",
        resource_group="rg-ra8ci-runners-eastus2",
        resource=attached_nic,
        now=now,
        policy=policy,
    )
    _expect(cond=not nic_cand.should_delete, msg=f"attached child NIC falsely marked: {nic_cand}")


def test_reaps_genuinely_aged_ci_vm_and_unattached_orphan() -> None:
    """Verify aged ra8-ci VMs (>90m) and unattached orphan disks (>15m) are reaped."""
    now = datetime(2026, 12, 25, 5, 0, 0, tzinfo=UTC)
    policy = ro.ReapPolicy(max_age_minutes=90, unattached_age_minutes=15)

    aged_vm = {
        "id": "/vm/stale-ci",
        "name": "stale-ci",
        "tags": {"managed-by": "ra8-ci", "created-at": _iso(now - timedelta(minutes=120))},
    }
    res_vm = ro.evaluate_resource(
        kind="vm",
        resource_group="rg-ra8ci-runners-eastus2",
        resource=aged_vm,
        now=now,
        policy=policy,
    )
    _expect(cond=res_vm.should_delete, msg=f"aged ra8-ci VM should be deleted: {res_vm}")

    orphan_disk = {
        "id": "/disk/orphan",
        "name": "disk-orphan",
        "tags": {"managed-by": "ra8-ci", "created-at": _iso(now - timedelta(minutes=25))},
        "properties": {"diskState": "Unattached"},
    }
    res_disk = ro.evaluate_resource(
        kind="disk",
        resource_group="rg-ra8ci-runners-eastus2",
        resource=orphan_disk,
        now=now,
        policy=policy,
    )
    _expect(cond=res_disk.should_delete, msg=f"unattached disk should be deleted: {res_disk}")

    missing_ts_vm = {"id": "/vm/no-ts", "name": "no-ts", "tags": {"managed-by": "ra8-ci"}}
    res_no_ts = ro.evaluate_resource(
        kind="vm",
        resource_group="rg-ra8ci-runners-eastus2",
        resource=missing_ts_vm,
        now=now,
        policy=policy,
    )
    _expect(cond=not res_no_ts.should_delete, msg="missing-timestamp VM must not be deleted")


def test_sp_credentials_mode_enforcement() -> None:
    """Verify load_sp_credentials rejects group/world-readable files and accepts 0600."""
    with tempfile.TemporaryDirectory(prefix="ra8ci-azure-reap-") as tmp:
        sp_path = Path(tmp) / "sp.json"
        sp_path.write_text(
            json.dumps(
                {
                    "tenant_id": "00000000-0000-0000-0000-000000000001",
                    "subscription_id": "00000000-0000-0000-0000-000000000002",
                    "client_id": "00000000-0000-0000-0000-000000000003",
                    "client_secret": "synthetic-test-only-value",
                }
            ),
            encoding="utf-8",
        )
        sp_path.chmod(0o644)
        rejected = False
        try:
            ro.load_sp_credentials(sp_path)
        except ro.ReaperError:
            rejected = True
        _expect(cond=rejected, msg="expected ReaperError for mode 0644 SP credentials file")

        sp_path.chmod(0o600)
        creds = ro.load_sp_credentials(sp_path)
        _expect(
            cond=creds.client_id == "00000000-0000-0000-0000-000000000003",
            msg=f"unexpected loaded client_id: {creds.client_id}",
        )


def main() -> int:
    """Run all Azure orphan reaper safety selftests."""
    test_never_kills_active_or_non_ci_vms()
    test_reaps_genuinely_aged_ci_vm_and_unattached_orphan()
    test_sp_credentials_mode_enforcement()
    print("infra/azure/reap_orphans_selftest.py: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
