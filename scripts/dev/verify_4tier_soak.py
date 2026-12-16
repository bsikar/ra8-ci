#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Run the 4-tier overflow, spend-cap, kill-switch, and orphan-reaper soak suite."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class CheckSpec:
    """Single deterministic verification step in the 4-tier soak suite."""

    name: str
    cwd: str
    command: tuple[str, ...]
    env_overrides: dict[str, str]


SOAK_CHECKS: tuple[CheckSpec, ...] = (
    CheckSpec(
        name="go-4tier-overflow-soak",
        cwd="engine",
        command=(
            "go",
            "test",
            "-p",
            "2",
            "-count=1",
            "-run",
            "TestFourTier|TestHybridController",
            "./internal/cli",
        ),
        env_overrides={"GOMAXPROCS": "2", "GOWORK": "off"},
    ),
    CheckSpec(
        name="go-scaler-guardrails-reaper",
        cwd="engine",
        command=(
            "go",
            "test",
            "-p",
            "2",
            "-count=1",
            "-run",
            "TestScaler|TestCrossProvider|TestUnclaimed|TestHandler",
            "./internal/scaler",
        ),
        env_overrides={"GOMAXPROCS": "2", "GOWORK": "off"},
    ),
    CheckSpec(
        name="go-adapter-4tier-suite",
        cwd="tools/ra8-ci-adapter",
        command=("go", "test", "-mod=readonly", "-p", "2", "-count=1", "./..."),
        env_overrides={"GOMAXPROCS": "2", "GOWORK": "off"},
    ),
    CheckSpec(
        name="gcp-killswitch-selftest",
        cwd=".",
        command=("python3", "-B", "infra/gcp/killswitch/main_selftest.py"),
        env_overrides={},
    ),
    CheckSpec(
        name="gcp-orphan-reaper-selftest",
        cwd=".",
        command=("python3", "-B", "infra/gcp/reap_orphans_selftest.py"),
        env_overrides={},
    ),
    CheckSpec(
        name="azure-orphan-reaper-selftest",
        cwd=".",
        command=("python3", "-B", "infra/azure/reap_orphans.py", "--selftest"),
        env_overrides={},
    ),
)


def run_suite(
    checks: tuple[CheckSpec, ...] = SOAK_CHECKS,
    *,
    dry_run: bool = False,
) -> dict[str, object]:
    """Execute every soak/failover/killswitch/reaper check and return structured results."""
    results: list[dict[str, object]] = []
    all_passed = True
    for spec in checks:
        env = os.environ.copy()
        env.update(spec.env_overrides)
        if dry_run:
            results.append(
                {
                    **asdict(spec),
                    "command": list(spec.command),
                    "status": "planned",
                    "returncode": 0,
                }
            )
            continue
        proc = subprocess.run(  # noqa: S603 -- fixed repo soak check command
            list(spec.command),
            cwd=REPO_ROOT / spec.cwd,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        ok = proc.returncode == 0
        if not ok:
            all_passed = False
        results.append(
            {
                "name": spec.name,
                "cwd": spec.cwd,
                "command": list(spec.command),
                "returncode": proc.returncode,
                "status": "passed" if ok else "failed",
                "stdout_tail": proc.stdout.strip().splitlines()[-10:],
                "stderr_tail": proc.stderr.strip().splitlines()[-10:],
            }
        )
    return {
        "schema": 1,
        "generated_at": datetime.now(UTC).isoformat(),
        "dry_run": dry_run,
        "all_passed": all_passed,
        "checks": results,
    }


def _selftest() -> int:
    for spec in SOAK_CHECKS:
        if "GOMAXPROCS" in spec.env_overrides and spec.env_overrides["GOMAXPROCS"] != "2":
            print("verify_4tier_soak.py --selftest FAIL: GOMAXPROCS must be 2", file=sys.stderr)
            return 1
        if not (REPO_ROOT / spec.cwd).is_dir():
            print(f"verify_4tier_soak.py --selftest FAIL: missing cwd {spec.cwd}", file=sys.stderr)
            return 1
    dry = run_suite(dry_run=True)
    if not dry["all_passed"] or len(dry["checks"]) != len(SOAK_CHECKS):  # type: ignore[arg-type]
        print(f"verify_4tier_soak.py --selftest FAIL: {dry}", file=sys.stderr)
        return 1
    print("verify_4tier_soak.py --selftest: PASS")
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for 4-tier soak & guardrail verification."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true", help="Print soak plan without running")
    parser.add_argument("--report-out", type=Path, help="Write JSON verification report")
    parser.add_argument("--selftest", action="store_true", help="Run offline planner selftest")
    args = parser.parse_args(argv)

    if args.selftest:
        return _selftest()

    report = run_suite(dry_run=bool(args.dry_run))
    rendered = json.dumps(report, indent=2) + "\n"
    if args.report_out is not None:
        args.report_out.parent.mkdir(parents=True, exist_ok=True)
        args.report_out.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
