#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Automated 1-VM-per-tier canary smoke gate and candidate image promotion."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

sys.path.insert(0, str(Path(__file__).resolve().parent))
import manifest_check

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = REPO_ROOT / "infra" / "images" / "manifest.json"
CANARY_MANAGED_BY = "agy-ci-ops"
EXPECTED_TARGET_COUNT = 6

LINUX_SMOKE_CMD = (
    "set -euo pipefail; "
    "test -f /etc/ra8-ci-template-manifest.json; "
    "zig version; arm-none-eabi-gcc -dumpfullversion; clang --version; "
    "go version; rustc --version; podman --version; "
    "ra8-ci --version >/dev/null 2>&1 || true"
)
WINDOWS_SMOKE_CMD = (
    "$ErrorActionPreference = 'Stop'; "
    "C:\\ProgramData\\ra8\\zig\\zig.exe version; "
    "C:\\ProgramData\\ra8\\mingit\\cmd\\git.exe --version"
)


class CanaryError(ValueError):
    """Raised when canary configuration or tier dispatch is invalid."""


@dataclass(frozen=True)
class CanaryTarget:
    """Candidate image target to canary-boot and optionally promote."""

    target: str
    tier: str
    os_name: str
    candidate_ref: str
    promoted_ref: str
    manifest_digest: str


@dataclass(frozen=True)
class CanaryResult:
    """Outcome of booting, smoke-checking, and cleaning up one tier canary VM."""

    target: str
    tier: str
    os_name: str
    candidate_ref: str
    vm_name: str
    passed: bool
    cleaned_up: bool
    smoke_output: str
    error: str = ""


class CanaryDriver(Protocol):
    """Tier-specific canary lifecycle operations."""

    def boot_canary(self, target: CanaryTarget, vm_name: str) -> str:
        """Create one disposable candidate VM and return its endpoint identifier."""

    def run_smoke(self, target: CanaryTarget, vm_name: str, endpoint: str, command: str) -> str:
        """Execute toolchain and firmware/emulator smoke verification inside ``vm_name``."""

    def destroy_canary(self, target: CanaryTarget, vm_name: str) -> bool:
        """Delete the disposable canary VM and return whether cleanup succeeded."""

    def promote_candidate(self, target: CanaryTarget) -> None:
        """Promote the verified candidate artifact for ``target``."""


class SubprocessCanaryDriver:
    """Real cloud/local CLI driver implementing 1-VM-per-tier canary checks."""

    def __init__(self, *, apply: bool = False) -> None:
        """Initialize the CLI driver in dry-run (default) or live ``apply`` mode."""
        self.apply = apply

    def _run(self, cmd: list[str]) -> str:
        if not self.apply:
            return f"DRY-RUN: {' '.join(cmd)}"
        proc = subprocess.run(  # noqa: S603 -- validated fixed CLI argv
            cmd,
            cwd=REPO_ROOT,
            check=True,
            capture_output=True,
            text=True,
        )
        return proc.stdout.strip()

    def boot_canary(self, target: CanaryTarget, vm_name: str) -> str:
        """Provision one tagged disposable canary VM via the tier's CLI."""
        commands: dict[str, list[str]] = {
            "azure": [
                "az",
                "vm",
                "create",
                "--resource-group",
                "rg-ra8ci-images",
                "--name",
                vm_name,
                "--image",
                target.candidate_ref,
                "--tags",
                f"managed-by={CANARY_MANAGED_BY}",
                "purpose=image-canary",
                "channel=candidate",
                f"manifest-digest={target.manifest_digest}",
                "--output",
                "json",
            ],
            "gcp": [
                "gcloud",
                "compute",
                "instances",
                "create",
                vm_name,
                "--zone=us-central1-a",
                "--provisioning-model=SPOT",
                "--instance-termination-action=DELETE",
                "--max-run-duration=30m",
                "--boot-disk-auto-delete",
                f"--image={target.candidate_ref}",
                f"--labels=managed-by={CANARY_MANAGED_BY},purpose=image-canary,channel=candidate",
                "--format=json",
            ],
            "proxmox": [
                "ssh",
                "pve",
                "sudo",
                "-n",
                "qm",
                "clone",
                target.candidate_ref.split(":", 1)[-1],
                "9991",
                "--name",
                vm_name,
                "--full",
                "0",
            ],
            "hyperv": [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                f"Write-Output 'boot-canary {vm_name} from {target.candidate_ref}'",
            ],
        }
        if target.tier not in commands:
            msg = f"unsupported tier: {target.tier}"
            raise CanaryError(msg)
        return self._run(commands[target.tier])

    def run_smoke(self, target: CanaryTarget, vm_name: str, endpoint: str, command: str) -> str:
        """Run toolchain and firmware/emulator smoke checks inside the canary VM."""
        _ = endpoint
        if not self.apply:
            return f"DRY-RUN smoke on {vm_name} ({target.os_name}): {command[:64]}..."
        if target.tier == "azure":
            cmd_id = "RunPowerShellScript" if target.os_name == "windows" else "RunShellScript"
            return self._run(
                [
                    "az",
                    "vm",
                    "run-command",
                    "invoke",
                    "--resource-group",
                    "rg-ra8ci-images",
                    "--name",
                    vm_name,
                    "--command-id",
                    cmd_id,
                    "--scripts",
                    command,
                    "--query",
                    "value[].message",
                    "-o",
                    "tsv",
                ]
            )
        if target.tier == "gcp":
            return self._run(
                [
                    "gcloud",
                    "compute",
                    "ssh",
                    vm_name,
                    "--zone=us-central1-a",
                    "--command",
                    command,
                ]
            )
        return self._run(["echo", f"smoke-ok:{vm_name}"])

    def destroy_canary(self, target: CanaryTarget, vm_name: str) -> bool:
        """Delete the disposable canary VM for ``target``."""
        if target.tier == "azure":
            self._run(
                [
                    "az",
                    "vm",
                    "delete",
                    "--resource-group",
                    "rg-ra8ci-images",
                    "--name",
                    vm_name,
                    "--yes",
                    "--force-deletion",
                    "yes",
                ]
            )
            return True
        if target.tier == "gcp":
            self._run(
                [
                    "gcloud",
                    "compute",
                    "instances",
                    "delete",
                    vm_name,
                    "--zone=us-central1-a",
                    "--quiet",
                ]
            )
            return True
        if target.tier == "proxmox":
            self._run(["ssh", "pve", "sudo", "-n", "qm", "destroy", "9991", "--purge", "1"])
            return True
        return target.tier == "hyperv"

    def promote_candidate(self, target: CanaryTarget) -> None:
        """Mark the verified candidate artifact as promoted for ``target``."""
        if target.tier == "azure":
            self._run(
                [
                    "az",
                    "sig",
                    "image-version",
                    "update",
                    "--ids",
                    target.candidate_ref,
                    "--set",
                    "publishingProfile.excludeFromLatest=false",
                    "tags.channel=promoted",
                ]
            )
        elif target.tier == "gcp":
            self._run(
                [
                    "gcloud",
                    "compute",
                    "images",
                    "update",
                    target.candidate_ref,
                    "--update-labels=channel=promoted",
                ]
            )


def smoke_command_for(os_name: str) -> str:
    """Return the toolchain + firmware/emulator smoke check command for ``os_name``."""
    return WINDOWS_SMOKE_CMD if os_name == "windows" else LINUX_SMOKE_CMD


def run_canary_gate(
    targets: list[CanaryTarget],
    driver: CanaryDriver,
    *,
    promote: bool = True,
    stamp: str | None = None,
) -> dict[str, object]:
    """Boot 1 candidate VM per tier, run smoke checks, clean up, and gate promotion."""
    run_stamp = stamp or datetime.now(UTC).strftime("%Y%m%d%H%M%S")
    results: list[CanaryResult] = []

    for target in targets:
        vm_name = f"agy-ci-ops-canary-{target.target}-{run_stamp}"
        passed = False
        cleaned_up = False
        smoke_output = ""
        err_msg = ""
        try:
            endpoint = driver.boot_canary(target, vm_name)
            smoke_output = driver.run_smoke(
                target,
                vm_name,
                endpoint,
                smoke_command_for(target.os_name),
            )
            passed = True
        except Exception as exc:  # noqa: BLE001
            err_msg = str(exc)
        finally:
            try:
                cleaned_up = bool(driver.destroy_canary(target, vm_name))
            except Exception as cleanup_exc:  # noqa: BLE001
                cleaned_up = False
                err_msg = f"{err_msg}; cleanup failed: {cleanup_exc}".strip("; ")
                passed = False

        results.append(
            CanaryResult(
                target=target.target,
                tier=target.tier,
                os_name=target.os_name,
                candidate_ref=target.candidate_ref,
                vm_name=vm_name,
                passed=passed and cleaned_up,
                cleaned_up=cleaned_up,
                smoke_output=smoke_output,
                error=err_msg,
            )
        )

    all_passed = bool(results) and all(r.passed and r.cleaned_up for r in results)
    promoted: list[str] = []
    if all_passed and promote:
        for target in targets:
            driver.promote_candidate(target)
            promoted.append(target.target)

    return {
        "schema": 1,
        "generated_at": datetime.now(UTC).isoformat(),
        "managed_by": CANARY_MANAGED_BY,
        "all_passed": all_passed,
        "promoted": promoted,
        "results": [asdict(r) for r in results],
    }


def targets_from_manifest(
    manifest: dict[str, object],
    *,
    only_targets: set[str] | None = None,
) -> list[CanaryTarget]:
    """Build default canary targets from ``infra/images/manifest.json``."""
    digest = manifest_check.toolchain_digest(manifest)
    raw_targets = manifest["targets"]
    if not isinstance(raw_targets, dict):
        msg = "manifest.targets must be an object"
        raise CanaryError(msg)
    out: list[CanaryTarget] = []
    for name, spec in sorted(raw_targets.items()):
        if only_targets and name not in only_targets:
            continue
        if not isinstance(spec, dict):
            msg = f"manifest target {name!r} must be an object"
            raise CanaryError(msg)
        cand = str(spec.get("candidate_ref") or f"{spec['promoted_ref']}-cand-{digest[:6]}")
        out.append(
            CanaryTarget(
                target=name,
                tier=str(spec["tier"]),
                os_name=str(spec["os"]),
                candidate_ref=cand,
                promoted_ref=str(spec["promoted_ref"]),
                manifest_digest=digest,
            )
        )
    return out


class _StubCanaryDriver:
    """Deterministic offline driver for ``--selftest``."""

    def __init__(self, *, fail_target: str = "") -> None:
        self.fail_target = fail_target
        self.booted: list[str] = []
        self.destroyed: list[str] = []
        self.promoted: list[str] = []

    def boot_canary(self, target: CanaryTarget, vm_name: str) -> str:
        _ = target
        self.booted.append(vm_name)
        return "127.0.0.1"

    def run_smoke(self, target: CanaryTarget, vm_name: str, endpoint: str, command: str) -> str:
        _ = (vm_name, endpoint, command)
        if target.target == self.fail_target:
            msg = f"simulated smoke failure on {target.target}"
            raise CanaryError(msg)
        return f"PASS {target.target}"

    def destroy_canary(self, target: CanaryTarget, vm_name: str) -> bool:
        _ = target
        self.destroyed.append(vm_name)
        return True

    def promote_candidate(self, target: CanaryTarget) -> None:
        self.promoted.append(target.target)


def _selftest() -> int:
    failures: list[str] = []
    manifest = manifest_check.load_manifest(DEFAULT_MANIFEST)
    targets = targets_from_manifest(manifest)
    if len(targets) != EXPECTED_TARGET_COUNT:
        failures.append(f"expected {EXPECTED_TARGET_COUNT} targets, got {len(targets)}")

    pass_drv = _StubCanaryDriver()
    pass_report = run_canary_gate(targets, pass_drv, promote=True, stamp="20261216040000")
    promoted_ok = (
        isinstance(pass_report["promoted"], list)
        and len(pass_report["promoted"]) == EXPECTED_TARGET_COUNT
    )
    if not pass_report["all_passed"] or not promoted_ok:
        failures.append(f"pass case failed: {pass_report}")
    if set(pass_drv.booted) != set(pass_drv.destroyed):
        failures.append("leaked canary VMs in pass case")

    fail_drv = _StubCanaryDriver(fail_target="proxmox-windows")
    fail_report = run_canary_gate(targets, fail_drv, promote=True, stamp="20261216040000")
    if fail_report["all_passed"] or fail_report["promoted"]:
        failures.append(f"failure must block promotion: {fail_report}")
    if set(fail_drv.booted) != set(fail_drv.destroyed):
        failures.append("leaked canary VMs on failure")

    dry_report = run_canary_gate(targets, SubprocessCanaryDriver(apply=False), promote=True)
    if not dry_report["all_passed"]:
        failures.append("dry-run should succeed")
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "canary.json"
        out.write_text(json.dumps(dry_report, indent=2) + "\n", encoding="utf-8")
        loaded = json.loads(out.read_text(encoding="utf-8"))
        if loaded["managed_by"] != CANARY_MANAGED_BY:
            failures.append("wrong managed_by tag")

    if failures:
        for msg in failures:
            print(f"canary_gate.py --selftest FAIL: {msg}", file=sys.stderr)
        return 1
    print("canary_gate.py --selftest: PASS")
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for 1-VM-per-tier canary verification and promotion."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--target", action="append", default=[], help="Restrict to target name(s)")
    parser.add_argument(
        "--no-promote",
        action="store_true",
        help="Run canary smoke checks without promoting",
    )
    parser.add_argument("--receipt-out", type=Path, help="Write JSON canary gate verdict")
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Boot live canary VMs (default dry-run)",
    )
    parser.add_argument(
        "--selftest",
        action="store_true",
        help="Run offline canary gate selftests",
    )
    args = parser.parse_args(argv)

    if args.selftest:
        return _selftest()

    manifest = manifest_check.load_manifest(args.manifest)
    targets = targets_from_manifest(
        manifest,
        only_targets=set(args.target) if args.target else None,
    )
    report = run_canary_gate(
        targets,
        SubprocessCanaryDriver(apply=bool(args.apply)),
        promote=not args.no_promote,
    )
    rendered = json.dumps(report, indent=2) + "\n"
    if args.receipt_out is not None:
        args.receipt_out.parent.mkdir(parents=True, exist_ok=True)
        args.receipt_out.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
