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
BUILD_TIMEOUT_SECONDS = 3600
TIMEOUT_EXIT_CODE = 124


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


def compute_candidate_ref(
    target_name: str,
    spec: dict[str, object],
    digest: str,
    stamp: str,
    azure_patch: int = 1,
) -> str:
    """Return a non-disruptive candidate identifier that leaves promoted pools untouched."""
    promoted = str(spec["promoted_ref"])
    if target_name in ("azure-linux", "azure-windows"):
        return (
            f"{promoted}/versions/0.1.{azure_patch} "
            f"(exclude-from-latest,channel=candidate,digest={digest})"
        )
    if target_name == "gcp-linux":
        return f"ra8ci-linux-ubuntu2404-cand-{stamp}-{digest[:6]}"
    if target_name in ("proxmox-linux", "proxmox-windows"):
        return str(spec.get("candidate_ref") or f"{promoted}-cand")
    if target_name == "hyperv-linux":
        return rf"D:\Hyper-V\Templates\ra8-debian12-base.cand-{stamp}-{digest[:6]}.vhdx"
    return f"{promoted}-cand-{digest[:6]}"


def build_command_for_target(
    target_name: str,
    spec: dict[str, object],
    candidate_ref: str,
    digest: str,
    azure_patch: int = 1,
) -> tuple[str, ...]:
    """Construct the exact builder command without mutating promoted image pointers."""
    builder = str(spec["builder"])
    commands: dict[str, tuple[str, ...]] = {
        "azure-linux": ("bash", builder, "--candidate", "--version", f"0.1.{azure_patch}"),
        "azure-windows": ("bash", builder, "--candidate", "--version", f"0.1.{azure_patch}"),
        "gcp-linux": ("bash", builder, "--candidate", "--image-name", candidate_ref),
        "proxmox-linux": (
            "bash",
            "-p",
            builder,
            "--candidate-vmid",
            candidate_ref.split(":", 1)[-1],
            "--manifest-digest",
            digest,
        ),
        "proxmox-windows": ("bash", "-p", builder, candidate_ref.split(":", 1)[-1]),
        "hyperv-linux": (
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            builder,
            "-OutputPath",
            candidate_ref,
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
        cand_ref = compute_candidate_ref(name, raw_spec, digest, ts, azure_patch=opts.azure_patch)
        if cand_ref == str(raw_spec["promoted_ref"]):
            msg = f"candidate ref collided with promoted ref for {name}: {cand_ref}"
            raise RebuildError(msg)
        cmd = build_command_for_target(
            name, raw_spec, cand_ref, digest, azure_patch=opts.azure_patch
        )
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


def execute_plans(
    plans: list[CandidateBuildPlan],
    *,
    apply: bool,
    manifest: dict[str, object],
    receipt_out: Path | None = None,
    timeout_seconds: int = BUILD_TIMEOUT_SECONDS,
) -> list[dict[str, object]]:
    """Run (if ``apply``) or preview candidate builds and optionally write JSON receipts."""
    env = os.environ.copy()
    for line in manifest_check.format_shell_env(manifest, bare=True).splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            env[k] = v

    results: list[dict[str, object]] = []
    for plan in plans:
        entry: dict[str, object] = {
            **asdict(plan),
            "command": list(plan.command),
            "mode": "apply" if apply else "dry-run",
            "status": "planned",
        }
        if apply:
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
                results.append(entry)
                break
            except OSError as exc:
                entry["returncode"] = 1
                entry["status"] = "failed"
                entry["error"] = str(exc)
                results.append(entry)
                break
            entry["returncode"] = proc.returncode
            entry["status"] = "built" if proc.returncode == 0 else "failed"
            results.append(entry)
            if proc.returncode != 0:
                break
        else:
            results.append(entry)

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


def _selftest() -> int:
    failures: list[str] = []
    manifest = manifest_check.load_manifest(DEFAULT_MANIFEST)
    digest = manifest_check.toolchain_digest(manifest)
    fixed_now = datetime(2026, 12, 16, 4, 0, tzinfo=UTC)
    targets = manifest["targets"]
    if not isinstance(targets, dict):
        return 1

    all_current = dict.fromkeys(targets, digest)
    if plan_candidate_rebuilds(manifest, PlanOptions(promoted_digests=all_current, now=fixed_now)):
        failures.append("expected empty plan when digests match")

    drifted = dict(all_current)
    drifted["gcp-linux"] = "000000000000"
    plans = plan_candidate_rebuilds(manifest, PlanOptions(promoted_digests=drifted, now=fixed_now))
    if len(plans) != 1 or plans[0].target != "gcp-linux":
        failures.append(f"unexpected drift plan {plans}")
    elif "--candidate" not in plans[0].command or plans[0].candidate_ref == plans[0].promoted_ref:
        failures.append("GCP candidate is not isolated")

    full_plans = plan_candidate_rebuilds(
        manifest, PlanOptions(force=True, trigger="scheduled", now=fixed_now)
    )
    if len(full_plans) != len(targets):
        failures.append("scheduled plan missed targets")
    failures.extend(
        f"{p.target} candidate equals promoted"
        for p in full_plans
        if p.candidate_ref == p.promoted_ref
    )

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
                timeout_seconds=5,
            )
        timed_ok = (
            bool(timed)
            and timed[0].get("returncode") == TIMEOUT_EXIT_CODE
            and timeout_receipt.exists()
        )
        if not timed_ok:
            failures.append("timeout build must record rc=124 and still write receipt")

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
        ),
    )
    results = execute_plans(
        plans,
        apply=bool(args.apply),
        manifest=manifest,
        receipt_out=args.receipt_out,
    )
    print(json.dumps({"builds": results}, indent=2))
    failed = [r for r in results if r.get("status") == "failed"]
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
