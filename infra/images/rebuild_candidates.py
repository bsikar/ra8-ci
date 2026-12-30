#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Orchestrate non-disruptive candidate VM image rebuilds across all 4 tiers."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import manifest_check

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = REPO_ROOT / "infra" / "images" / "manifest.json"
DEFAULT_HYPERV_TEMPLATE_DIR = r"D:\Hyper-V\Templates"
BUILD_TIMEOUT_SECONDS = 3600
TIMEOUT_EXIT_CODE = 124
PRINTABLE_ASCII_MIN = 32
ASCII_DEL = 127
UNSAFE_TOKEN_CHARS = frozenset("'\"`$;|&<>")


class RebuildError(ValueError):
    """Raised when candidate build planning fails validation."""


@dataclass(frozen=True)
class PlanOptions:
    """Options controlling non-disruptive candidate rebuild planning."""

    promoted_digests: dict[str, str] | None = None
    targets_filter: set[str] | None = None
    force: bool = False
    trigger: str = "pin-change"
    now: datetime | None = None
    azure_patch: int = 1
    hyperv_ssh_host: str = ""
    hyperv_template_dir: str = DEFAULT_HYPERV_TEMPLATE_DIR
    host_platform: str = ""


@dataclass(frozen=True)
class CandidateBuildPlan:
    """Single non-disruptive candidate image rebuild task."""

    target: str
    tier: str
    os_name: str
    candidate_ref: str
    promoted_ref: str
    manifest_digest: str
    reason: str
    command: tuple[str, ...]
    non_disruptive: bool = True


def _validate_token(value: str, label: str) -> str:
    """Reject empty, leading-dash, whitespace, control, or shell-meta tokens."""
    if (
        not value
        or value.startswith("-")
        or any(
            ch.isspace()
            or ch in UNSAFE_TOKEN_CHARS
            or ord(ch) < PRINTABLE_ASCII_MIN
            or ord(ch) == ASCII_DEL
            for ch in value
        )
    ):
        msg = f"unsafe rebuild {label}: {value!r}"
        raise RebuildError(msg)
    return value


def compute_candidate_ref(
    target_name: str,
    spec: dict[str, object],
    digest: str,
    stamp: str,
    azure_patch: int = 1,
) -> str:
    """Return a clean, CLI-valid candidate ref leaving promoted pools untouched."""
    promoted = str(spec["promoted_ref"])
    if target_name in ("azure-linux", "azure-windows"):
        return f"{promoted}/versions/0.1.{azure_patch}"
    if target_name == "gcp-linux":
        return f"ra8ci-linux-ubuntu2404-cand-{stamp}-{digest[:6]}"
    if target_name in ("proxmox-linux", "proxmox-windows"):
        return str(spec.get("candidate_ref") or f"{promoted}-cand")
    if target_name == "hyperv-linux":
        template_dir = str(spec.get("hyperv_template_dir") or DEFAULT_HYPERV_TEMPLATE_DIR)
        base_dir = template_dir.rstrip("\\/")
        return rf"{base_dir}\ra8-debian12-base.cand-{stamp}-{digest[:6]}.vhdx"
    return f"{promoted}-cand-{digest[:6]}"


def _ps_single_quote(value: str) -> str:
    """Single-quote a string literal for PowerShell without variable expansion."""
    return "'" + value.replace("'", "''") + "'"


def _build_hyperv_command(
    builder: str,
    candidate_ref: str,
    *,
    hyperv_ssh_host: str,
    host_platform: str,
) -> tuple[str, ...]:
    """Build local PowerShell (Windows) or SSH-dispatched PowerShell (non-Windows) argv."""
    _validate_token(builder, "builder")
    _validate_token(candidate_ref, "candidate_ref")
    ps_argv = (
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        builder,
        "-OutputPath",
        candidate_ref,
    )
    if host_platform == "win32":
        return ps_argv
    ssh_host = (hyperv_ssh_host or os.environ.get("RA8_HYPERV_SSH_HOST", "")).strip()
    if not ssh_host:
        return ()
    _validate_token(ssh_host, "hyperv_ssh_host")
    remote_cmd = (
        "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass "
        f"-File {_ps_single_quote(builder)} -OutputPath {_ps_single_quote(candidate_ref)}"
    )
    return (
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "RequestTTY=no",
        ssh_host,
        remote_cmd,
    )


def build_command_for_target(
    target_name: str,
    spec: dict[str, object],
    candidate_ref: str,
    digest: str,
    opts: PlanOptions | None = None,
) -> tuple[str, ...]:
    """Construct the exact builder command without mutating promoted image pointers."""
    plan_opts = opts or PlanOptions()
    builder = str(spec["builder"])
    platform_name = plan_opts.host_platform or sys.platform
    if target_name == "hyperv-linux":
        return _build_hyperv_command(
            builder,
            candidate_ref,
            hyperv_ssh_host=plan_opts.hyperv_ssh_host,
            host_platform=platform_name,
        )
    vmid = candidate_ref.split(":", 1)[-1]
    commands: dict[str, tuple[str, ...]] = {
        "azure-linux": (
            "bash",
            builder,
            "--candidate",
            "--version",
            f"0.1.{plan_opts.azure_patch}",
        ),
        "azure-windows": (
            "bash",
            builder,
            "--candidate",
            "--version",
            f"0.1.{plan_opts.azure_patch}",
        ),
        "gcp-linux": ("bash", builder, "--candidate", "--image-name", candidate_ref),
        "proxmox-linux": (
            "bash",
            "-p",
            builder,
            "--candidate-vmid",
            vmid,
            "--manifest-digest",
            digest,
        ),
        "proxmox-windows": (
            "bash",
            "-p",
            builder,
            "--candidate-vmid",
            vmid,
            "--manifest-digest",
            digest,
        ),
    }
    if target_name not in commands:
        msg = f"unsupported image target: {target_name}"
        raise RebuildError(msg)
    return commands[target_name]


def plan_candidate_rebuilds(
    manifest: dict[str, object],
    options: PlanOptions | None = None,
) -> list[CandidateBuildPlan]:
    """Determine which targets need candidate rebuilds and plan non-disruptive commands."""
    opts = options or PlanOptions()
    digest = manifest_check.toolchain_digest(manifest)
    ts = (opts.now or datetime.now(UTC)).strftime("%Y%m%d%H%M")
    targets = manifest["targets"]
    if not isinstance(targets, dict):
        msg = "manifest.targets must be an object"
        raise RebuildError(msg)
    known_digests = opts.promoted_digests or {}
    plans: list[CandidateBuildPlan] = []

    for name, raw_spec in sorted(targets.items()):
        if opts.targets_filter and name not in opts.targets_filter:
            continue
        if not isinstance(raw_spec, dict):
            msg = f"manifest target {name!r} must be an object"
            raise RebuildError(msg)
        current_digest = known_digests.get(name, "")
        if not opts.force and current_digest == digest:
            continue
        reason = (
            f"{opts.trigger}:force"
            if opts.force
            else f"{opts.trigger}:digest {current_digest or 'unrecorded'}->{digest}"
        )
        spec_with_dir = {**raw_spec, "hyperv_template_dir": opts.hyperv_template_dir}
        cand_ref = compute_candidate_ref(
            name,
            spec_with_dir,
            digest,
            ts,
            azure_patch=opts.azure_patch,
        )
        if cand_ref == str(raw_spec["promoted_ref"]):
            msg = f"candidate ref collided with promoted ref for {name}: {cand_ref}"
            raise RebuildError(msg)
        cmd = build_command_for_target(name, raw_spec, cand_ref, digest, opts)
        plans.append(
            CandidateBuildPlan(
                target=name,
                tier=str(raw_spec["tier"]),
                os_name=str(raw_spec["os"]),
                candidate_ref=cand_ref,
                promoted_ref=str(raw_spec["promoted_ref"]),
                manifest_digest=digest,
                reason=reason,
                command=cmd,
            )
        )
    return plans


def _write_receipt_atomic(receipt_out: Path, payload: dict[str, object]) -> None:
    """Atomically write a build receipt without following a symlink target."""
    if receipt_out.is_symlink():
        msg = f"refusing to overwrite symlinked receipt path: {receipt_out}"
        raise RebuildError(msg)
    receipt_out.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".receipt-", dir=receipt_out.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, indent=2) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        tmp_path.replace(receipt_out)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def _run_one_plan(
    plan: CandidateBuildPlan,
    *,
    env: dict[str, str],
    timeout_seconds: int,
) -> tuple[dict[str, object], bool]:
    """Execute one candidate build command and return ``(entry, succeeded)``."""
    entry: dict[str, object] = {
        **asdict(plan),
        "command": list(plan.command),
        "mode": "apply",
        "status": "planned",
    }
    if not plan.command:
        entry["returncode"] = 2
        entry["status"] = "failed"
        entry["error"] = (
            f"{plan.target} requires --hyperv-ssh-host (or RA8_HYPERV_SSH_HOST) "
            "when running on non-Windows hosts"
        )
        return entry, False
    try:
        proc = subprocess.run(  # noqa: S603 -- validated builder command and manifest env
            list(plan.command),
            cwd=REPO_ROOT,
            env=env,
            check=False,
            text=True,
            timeout=timeout_seconds,
        )
    except subprocess.TimeoutExpired:
        entry["returncode"] = TIMEOUT_EXIT_CODE
        entry["status"] = "failed"
        entry["error"] = f"builder timed out after {timeout_seconds}s"
        return entry, False
    except OSError as exc:
        entry["returncode"] = 1
        entry["status"] = "failed"
        entry["error"] = str(exc)
        return entry, False
    entry["returncode"] = proc.returncode
    entry["status"] = "built" if proc.returncode == 0 else "failed"
    return entry, proc.returncode == 0


def execute_plans(
    plans: list[CandidateBuildPlan],
    *,
    apply: bool,
    manifest: dict[str, object],
    receipt_out: Path | None = None,
    fail_fast: bool = False,
) -> list[dict[str, object]]:
    """Run (if ``apply``) or preview candidate builds and optionally write JSON receipts."""
    env = os.environ.copy()
    for line in manifest_check.format_shell_env(manifest, bare=True).splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            env[k] = v

    results: list[dict[str, object]] = []
    for plan in plans:
        if not apply:
            entry: dict[str, object] = {
                **asdict(plan),
                "command": list(plan.command),
                "mode": "dry-run",
                "status": "planned",
            }
            if not plan.command:
                entry["note"] = (
                    "hyperv-linux on non-Windows requires --hyperv-ssh-host "
                    "(or RA8_HYPERV_SSH_HOST) before --apply"
                )
            results.append(entry)
            continue
        entry, ok = _run_one_plan(plan, env=env, timeout_seconds=BUILD_TIMEOUT_SECONDS)
        results.append(entry)
        if not ok and fail_fast:
            break

    if receipt_out is not None:
        payload = {
            "schema": 1,
            "generated_at": datetime.now(UTC).isoformat(),
            "manifest_digest": manifest_check.toolchain_digest(manifest),
            "apply": apply,
            "builds": results,
        }
        _write_receipt_atomic(receipt_out, payload)
    return results


def _selftest_hyperv_and_isolation(
    manifest: dict[str, object],
    fixed_now: datetime,
) -> list[str]:
    """Verify Linux SSH dispatch for hyperv-linux and independent target continuation."""
    failures: list[str] = []
    linux_ssh = plan_candidate_rebuilds(
        manifest,
        PlanOptions(
            targets_filter={"hyperv-linux"},
            now=fixed_now,
            hyperv_ssh_host="win-hyperv-01",
            host_platform="linux",
        ),
    )
    if not linux_ssh or linux_ssh[0].command[:2] != ("ssh", "-o"):
        failures.append(f"linux hyperv-linux must dispatch over ssh: {linux_ssh!r}")
    if "powershell.exe" in (linux_ssh[0].command[0] if linux_ssh else ""):
        failures.append("linux hyperv-linux must not invoke local powershell.exe")

    linux_missing_host = plan_candidate_rebuilds(
        manifest,
        PlanOptions(
            targets_filter={"hyperv-linux", "proxmox-linux"},
            now=fixed_now,
            hyperv_ssh_host="",
            host_platform="linux",
        ),
    )
    with (
        patch.dict(os.environ, {"RA8_HYPERV_SSH_HOST": ""}, clear=False),
        patch.object(
            subprocess,
            "run",
            return_value=subprocess.CompletedProcess(["bash"], 0),
        ),
    ):
        cont = execute_plans(
            linux_missing_host,
            apply=True,
            manifest=manifest,
            fail_fast=False,
        )
        fast = execute_plans(
            linux_missing_host,
            apply=True,
            manifest=manifest,
            fail_fast=True,
        )
    if len(cont) != len(linux_missing_host):
        failures.append(f"default mode must not break independent targets: {cont!r}")
    statuses = {str(r["target"]): str(r["status"]) for r in cont}
    if statuses.get("hyperv-linux") != "failed" or statuses.get("proxmox-linux") != "built":
        failures.append(f"unexpected independent continuation statuses: {statuses!r}")
    if len(fast) != 1:
        failures.append(f"--fail-fast should stop after first failure: {fast!r}")
    return failures


def _selftest() -> int:
    failures: list[str] = []
    manifest = manifest_check.load_manifest(DEFAULT_MANIFEST)
    digest = manifest_check.toolchain_digest(manifest)
    fixed_now = datetime(2026, 12, 16, 4, 0, tzinfo=UTC)
    targets = manifest["targets"]
    if not isinstance(targets, dict):
        return 1

    full_plans = plan_candidate_rebuilds(
        manifest,
        PlanOptions(now=fixed_now, hyperv_ssh_host="win-hyperv-01", host_platform="linux"),
    )
    if len(full_plans) != len(targets):
        failures.append(f"expected {len(targets)} plans, got {len(full_plans)}")
    up_to_date = plan_candidate_rebuilds(
        manifest,
        PlanOptions(
            promoted_digests=dict.fromkeys(targets, digest),
            now=fixed_now,
            hyperv_ssh_host="win-hyperv-01",
            host_platform="linux",
        ),
    )
    if up_to_date:
        failures.append(f"expected 0 plans when up-to-date, got {len(up_to_date)}")

    for plan in full_plans:
        if plan.candidate_ref == plan.promoted_ref:
            failures.append(f"{plan.target} candidate equals promoted")
        if any(ch.isspace() for ch in plan.candidate_ref):
            failures.append(f"{plan.target} candidate_ref has whitespace: {plan.candidate_ref!r}")
        if plan.target == "proxmox-windows" and "--candidate-vmid" not in plan.command:
            failures.append("proxmox-windows must pass --candidate-vmid")

    with tempfile.TemporaryDirectory() as tmp:
        receipt = Path(tmp) / "candidate-receipt.json"
        res = execute_plans(full_plans, apply=False, manifest=manifest, receipt_out=receipt)
        data = json.loads(receipt.read_text(encoding="utf-8"))
        if len(res) != len(full_plans) or data["apply"] is not False:
            failures.append("invalid dry-run receipt")
        link_receipt = Path(tmp) / "link.json"
        link_receipt.symlink_to(receipt)
        try:
            execute_plans(full_plans[:1], apply=False, manifest=manifest, receipt_out=link_receipt)
            failures.append("accepted symlinked receipt path")
        except RebuildError:
            pass
        timeout_receipt = Path(tmp) / "timeout-receipt.json"
        with patch.object(
            subprocess,
            "run",
            side_effect=subprocess.TimeoutExpired(["builder"], 5),
        ):
            timed = execute_plans(
                full_plans[:1],
                apply=True,
                manifest=manifest,
                receipt_out=timeout_receipt,
            )
        timed_ok = (
            bool(timed)
            and timed[0].get("returncode") == TIMEOUT_EXIT_CODE
            and timeout_receipt.exists()
        )
        if not timed_ok:
            failures.append("timeout build must record rc=124 and still write receipt")

    failures.extend(_selftest_hyperv_and_isolation(manifest, fixed_now))

    if failures:
        for msg in failures:
            print(f"rebuild_candidates.py --selftest FAIL: {msg}", file=sys.stderr)
        return 1
    print("rebuild_candidates.py --selftest: PASS")
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for non-disruptive candidate image rebuild orchestration."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument(
        "--state-file",
        type=Path,
        help="Optional JSON mapping target->promoted_digest",
    )
    parser.add_argument("--target", action="append", default=[], help="Restrict to target name(s)")
    parser.add_argument(
        "--trigger",
        choices=("pin-change", "scheduled", "manual"),
        default="pin-change",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Rebuild even if digest matches state",
    )
    parser.add_argument(
        "--azure-patch",
        type=int,
        default=1,
        help="Candidate patch number for Azure 0.1.X",
    )
    parser.add_argument(
        "--hyperv-ssh-host",
        default=os.environ.get("RA8_HYPERV_SSH_HOST", ""),
        help="SSH host alias for Windows Hyper-V builder when running on Linux/macOS",
    )
    parser.add_argument(
        "--hyperv-template-dir",
        default=DEFAULT_HYPERV_TEMPLATE_DIR,
        help=r"Windows directory for candidate Hyper-V VHDX templates",
    )
    parser.add_argument(
        "--fail-fast",
        action="store_true",
        help="Abort remaining independent targets after the first build failure",
    )
    parser.add_argument(
        "--receipt-out",
        type=Path,
        help="Optional path for candidate build JSON receipt",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Execute builder commands (default dry-run)",
    )
    parser.add_argument("--selftest", action="store_true", help="Run offline planner selftests")
    args = parser.parse_args(argv)

    if args.selftest:
        return _selftest()

    manifest = manifest_check.load_manifest(args.manifest)
    promoted_digests: dict[str, str] = {}
    if args.state_file and args.state_file.is_file():
        raw = json.loads(args.state_file.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            promoted_digests = {str(k): str(v) for k, v in raw.items()}

    plans = plan_candidate_rebuilds(
        manifest,
        PlanOptions(
            promoted_digests=promoted_digests,
            targets_filter=set(args.target) if args.target else None,
            force=bool(args.force),
            trigger=args.trigger,
            azure_patch=args.azure_patch,
            hyperv_ssh_host=args.hyperv_ssh_host,
            hyperv_template_dir=args.hyperv_template_dir,
        ),
    )
    results = execute_plans(
        plans,
        apply=bool(args.apply),
        manifest=manifest,
        receipt_out=args.receipt_out,
        fail_fast=bool(args.fail_fast),
    )
    print(json.dumps({"builds": results}, indent=2))
    failed = [r for r in results if r.get("status") == "failed"]
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
