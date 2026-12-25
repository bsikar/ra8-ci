#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Run the 4-tier overflow, spend-cap, kill-switch, and orphan-reaper soak suite."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import secrets
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CHECK_TIMEOUT_SECONDS = 600.0
MAX_TEMP_ATTEMPTS = 16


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


def _tail_lines(raw: str | bytes | None) -> list[str]:
    """Return up to the last 10 lines of captured output safely decoded."""
    if raw is None:
        return []
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else raw
    return text.strip().splitlines()[-10:]


def _run_one_check(
    spec: CheckSpec,
    env: dict[str, str],
    timeout_seconds: float,
) -> tuple[bool, dict[str, object]]:
    """Run one CheckSpec with bounded timeout and structured error capture."""
    try:
        proc = subprocess.run(  # noqa: S603 -- fixed repo soak check command
            list(spec.command),
            cwd=REPO_ROOT / spec.cwd,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        return False, {
            "name": spec.name,
            "cwd": spec.cwd,
            "command": list(spec.command),
            "returncode": -1,
            "status": "timeout",
            "stdout_tail": _tail_lines(exc.stdout),
            "stderr_tail": [*_tail_lines(exc.stderr), f"timed out after {timeout_seconds}s"],
        }
    except OSError as exc:
        return False, {
            "name": spec.name,
            "cwd": spec.cwd,
            "command": list(spec.command),
            "returncode": -1,
            "status": "error",
            "stdout_tail": [],
            "stderr_tail": [str(exc)],
        }
    ok = proc.returncode == 0
    return ok, {
        "name": spec.name,
        "cwd": spec.cwd,
        "command": list(spec.command),
        "returncode": proc.returncode,
        "status": "passed" if ok else "failed",
        "stdout_tail": _tail_lines(proc.stdout),
        "stderr_tail": _tail_lines(proc.stderr),
    }


def run_suite(
    checks: tuple[CheckSpec, ...] = SOAK_CHECKS,
    *,
    dry_run: bool = False,
    timeout_seconds: float = DEFAULT_CHECK_TIMEOUT_SECONDS,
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
        ok, entry = _run_one_check(spec, env, timeout_seconds)
        if not ok:
            all_passed = False
        results.append(entry)
    return {
        "schema": 1,
        "generated_at": datetime.now(UTC).isoformat(),
        "dry_run": dry_run,
        "all_passed": all_passed,
        "checks": results,
    }


def _write_report_atomic(path: Path, rendered: str) -> None:
    """Atomically write the JSON report while refusing symlink and directory targets."""
    if path.is_symlink():
        msg = f"refusing to write soak report through symlink: {path}"
        raise OSError(msg)
    if path.is_dir():
        msg = f"soak report target is a directory: {path}"
        raise OSError(msg)
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    for attr in ("O_CLOEXEC", "O_NOFOLLOW"):
        flags |= getattr(os, attr, 0)
    tmp_path: Path | None = None
    fd = -1
    for _ in range(MAX_TEMP_ATTEMPTS):
        candidate = path.parent / f".{path.name}.{secrets.token_hex(8)}.tmp"
        try:
            fd = os.open(candidate, flags, 0o600)
            tmp_path = candidate
            break
        except FileExistsError:
            continue
    if fd < 0 or tmp_path is None:
        msg = f"cannot allocate temporary soak report next to {path}"
        raise OSError(msg)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = -1
            handle.write(rendered)
            handle.flush()
            os.fsync(handle.fileno())
        tmp_path.replace(path)
        tmp_path = None
    finally:
        if fd >= 0:
            os.close(fd)
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                tmp_path.unlink()


def _selftest_runtime() -> list[str]:
    """Exercise pass, failure, missing-binary error, timeout, and atomic report guards."""
    failures: list[str] = []
    synthetic = (
        CheckSpec("pass-check", ".", (sys.executable, "-c", "print('ok')"), {}),
        CheckSpec("fail-check", ".", (sys.executable, "-c", "import sys; sys.exit(7)"), {}),
        CheckSpec("missing-bin", ".", ("/nonexistent-ra8-soak-binary",), {}),
        CheckSpec("timeout-check", ".", (sys.executable, "-c", "import time; time.sleep(2)"), {}),
    )
    report = run_suite(synthetic, dry_run=False, timeout_seconds=0.2)
    checks = report["checks"]
    if report["all_passed"] or not isinstance(checks, list):
        return [f"synthetic suite unexpectedly passed: {report!r}"]
    by_name = {item["name"]: item for item in checks}
    if by_name["pass-check"]["status"] != "passed":
        failures.append(f"pass-check drifted: {by_name['pass-check']!r}")
    expected_fail_rc = 7
    if (
        by_name["fail-check"]["status"] != "failed"
        or by_name["fail-check"]["returncode"] != expected_fail_rc
    ):
        failures.append(f"fail-check drifted: {by_name['fail-check']!r}")
    if by_name["missing-bin"]["status"] != "error":
        failures.append(f"missing-bin drifted: {by_name['missing-bin']!r}")
    if by_name["timeout-check"]["status"] != "timeout":
        failures.append(f"timeout-check drifted: {by_name['timeout-check']!r}")

    with tempfile.TemporaryDirectory(prefix="ra8-soak-report-") as scratch:
        base = Path(scratch)
        out = base / "report.json"
        _write_report_atomic(out, '{"ok":true}\n')
        if json.loads(out.read_text(encoding="utf-8")) != {"ok": True}:
            failures.append("atomic report content mismatch")
        sym = base / "sym.json"
        sym.symlink_to(out)
        for bad_target, label in ((sym, "symlink"), (base, "directory")):
            try:
                _write_report_atomic(bad_target, "{}\n")
            except OSError:
                pass
            else:
                failures.append(f"_write_report_atomic accepted {label} target")
    return failures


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
    failures = _selftest_runtime()
    if failures:
        for item in failures:
            print(f"verify_4tier_soak.py --selftest FAIL: {item}", file=sys.stderr)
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
        try:
            _write_report_atomic(args.report_out, rendered)
        except OSError as exc:
            print(f"verify_4tier_soak: {exc}", file=sys.stderr)
            return 1
    sys.stdout.write(rendered)
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
