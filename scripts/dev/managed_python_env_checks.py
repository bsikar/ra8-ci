#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Host managed-environment consumer contracts and hostile QA fixtures."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import NoReturn, Protocol


class CommandResultLike(Protocol):
    """Describe captured process fields used by the consumer runtime audit."""

    returncode: int


class CommandRunner(Protocol):
    """Describe the authority's absolute-command runner."""

    def __call__(
        self, arguments: list[str], environment: dict[str, str], timeout_seconds: int
    ) -> CommandResultLike:
        """Run one command and return its status."""


@dataclass(frozen=True)
class FilesystemHarness:
    """Provide the production authority operations used by hostile fixtures."""

    refresh: Callable[[], object]
    reject_environment: Callable[[str, Path, str], None]
    make_environment: Callable[[str], Path]
    cache_key: Callable[[str], str]
    fail: Callable[[str], NoReturn]
    receipt_name: str
    receipt_mode: int


def rewrite_receipt(
    environment: Path, update: dict[str, object], receipt_name: str, receipt_mode: int
) -> None:
    """Replace a selftest receipt while preserving its required final mode."""
    receipt = environment / receipt_name
    payload = json.loads(receipt.read_text(encoding="ascii"))
    if not isinstance(payload, dict):
        message = "managed-environment receipt must be a JSON object"
        raise TypeError(message)
    payload.update(update)
    encoded = json.dumps(payload, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
    receipt.chmod(0o600)
    try:
        receipt.write_text(encoded, encoding="ascii")
    finally:
        receipt.chmod(receipt_mode)


def _contracts() -> tuple[tuple[str, str], ...]:
    """Return every exact authority invocation each consumer must own once."""
    return (
        (
            "setup_python.sh",
            '/usr/bin/python3 -I "$MANAGED_ENV_AUTHORITY" verify --env "$selected_venv" '
            '--pyproject "$PYPROJECT" --lock "$LOCKFILE" --group ci --print-bin',
        ),
    )


def consumer_findings(root: Path) -> list[str]:
    """Return source-contract drift between all managed-environment consumers."""
    setup_path = root / "scripts/dev/setup_python.sh"  # PATHREF-OK: cross-repo
    if not setup_path.is_file():
        return []
    try:
        content = setup_path.read_text(encoding="ascii")
    except (OSError, UnicodeDecodeError) as exc:
        return [f"setup_python.sh could not be read as ASCII: {exc}"]
    flattened = " ".join(content.replace("\\\n", " ").split())
    findings = [
        f"{label} is missing the exact authenticated managed-environment invocation"
        for label, invocation in _contracts()
        if label == "setup_python.sh" and flattened.count(invocation) != 1
    ]
    weak_patterns = (
        r"RA8_TOOL_VENV[^\n]{0,160}bin/python3[^\n]{0,40}-x",
        r"\[\[?\s+-x\s+[^\n]*RA8_TOOL_VENV",
        r"\btest\s+-x\s+[^\n]*RA8_TOOL_VENV",
    )
    findings.extend(
        "setup_python.sh still accepts an executable-only managed environment"
        for pattern in weak_patterns
        if re.search(pattern, content)
    )
    return findings


def consumer_runtime_findings(root: Path, run_command: CommandRunner) -> list[str]:
    """Drive direct setup and real root-Just evaluation in both directions."""
    setup = root / "scripts/dev/setup_python.sh"  # PATHREF-OK: cross-repo
    if not setup.is_file():
        return []
    findings: list[str] = []
    with tempfile.TemporaryDirectory(prefix="ra8-managed-forged-") as tmp:
        forged = Path(tmp) / "managed"
        (forged / "bin").mkdir(parents=True)
        shutil.copy2("/bin/true", forged / "bin/python3")
        base_env = os.environ.copy()
        base_env.update({"BASH_ENV": "/dev/null", "ENV": "/dev/null", "PATH": "/usr/bin:/bin"})
        base_env.pop("PYTHONHOME", None)
        base_env.pop("PYTHONPATH", None)
        normal_env = dict(base_env)
        normal_env["RA8_TOOL_VENV"] = ""
        normal = run_command(["/bin/bash", "-p", str(setup), "--print-path"], normal_env, 30)
        if normal.returncode != 0:
            findings.append("setup_python.sh rejects the native no-managed-environment path")
        hostile_env = dict(base_env)
        hostile_env["RA8_TOOL_VENV"] = str(forged)
        hostile = run_command(["/bin/bash", "-p", str(setup), "--print-path"], hostile_env, 30)
        if hostile.returncode == 0:
            findings.append("setup_python.sh accepted an arbitrary executable managed environment")
        just = shutil.which("just", path="/usr/local/bin:/usr/bin:/opt/homebrew/bin")
        if just is None:
            findings.append("cannot exercise the real root Justfile because just is missing")
        else:
            command = [just, "--justfile", str(root / "justfile"), "--evaluate", "PATH"]
            if run_command(command, normal_env, 30).returncode != 0:
                findings.append("real root Just evaluation rejects the native environment")
            if run_command(command, hostile_env, 30).returncode == 0:
                findings.append("real root Just evaluation accepted a forged managed environment")
    return findings


def consumer_contract_selftest() -> list[str]:
    """Return failures from positive and hostile static-consumer fixtures."""
    with tempfile.TemporaryDirectory(prefix="ra8-managed-consumers-") as tmp:
        root = Path(tmp)
        setup_path = root / "scripts/dev/setup_python.sh"  # PATHREF-OK: cross-repo
        setup_path.parent.mkdir(parents=True, exist_ok=True)
        valid_lines = [
            invocation for label, invocation in _contracts() if label == "setup_python.sh"
        ]
        setup_path.write_text("\n".join(valid_lines) + "\n", encoding="ascii")
        findings = consumer_findings(root)
        setup_path.write_text('[[ -x "$RA8_TOOL_VENV/bin/python3" ]]\n', encoding="ascii")
        if not consumer_findings(root):
            findings.append("consumer selftest missed an executable-only managed environment")
        setup_path.write_text("\n".join(valid_lines) + "\n", encoding="ascii")
        return findings


def nested_tree_selftest(environment: Path, harness: FilesystemHarness) -> None:
    """Reject writable or changed package and command bytes below trusted roots."""
    site_packages = next(environment.glob("lib/python*/site-packages"), None)
    if site_packages is None:
        harness.fail("selftest environment is missing lib/python*/site-packages")
    package_file = site_packages / "ra8_managed_env_selftest.py"
    command_file = environment / "bin/ra8-managed-env-selftest"
    package_file.write_text("VALUE = 1\n", encoding="ascii")
    command_file.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
    command_file.chmod(0o755)
    harness.refresh()
    package_file.chmod(0o666)
    harness.reject_environment("a group/other-writable nested package file", environment, "ci")
    package_file.chmod(0o644)
    site_packages.chmod(0o775)
    harness.reject_environment("a group-writable nested package directory", environment, "ci")
    site_packages.chmod(0o755)
    command_file.chmod(0o775)
    harness.reject_environment("a group-writable managed command", environment, "ci")
    command_file.chmod(0o755)
    package_file.write_text("VALUE = 2\n", encoding="ascii")
    harness.reject_environment(
        "changed nested package bytes with unchanged distribution metadata", environment, "ci"
    )


def stale_receipt_selftest(
    root: Path,
    environment: Path,
    pyproject: Path,
    lockfile: Path,
    harness: FilesystemHarness,
) -> None:
    """Exercise lock, group, copied-receipt, and symlink-root rejection."""
    stale_lock = lockfile.read_text(encoding="ascii")
    lockfile.write_text("version = 2\n", encoding="ascii")
    harness.reject_environment("a receipt stale against uv.lock", environment, "ci")
    lockfile.write_text(stale_lock, encoding="ascii")
    stale_project = pyproject.read_text(encoding="ascii")
    pyproject.write_text("[dependency-groups]\nci=['stale']\n", encoding="ascii")
    harness.reject_environment("a receipt stale against pyproject.toml", environment, "ci")
    pyproject.write_text(stale_project, encoding="ascii")
    harness.reject_environment("the wrong dependency group", environment, "dev")
    arbitrary = harness.make_environment("arbitrary")
    harness.reject_environment(
        "an arbitrary executable environment without a receipt", arbitrary, "ci"
    )
    copied = harness.make_environment("copied")
    shutil.copy2(environment / harness.receipt_name, copied / harness.receipt_name)
    harness.reject_environment("a copied receipt at another path", copied, "ci")
    alias = root / "managed-link"
    alias.symlink_to(environment, target_is_directory=True)
    harness.reject_environment("a symlinked environment root", alias, "ci")


def cache_key_selftest(
    environment: Path, pyproject: Path, lockfile: Path, harness: FilesystemHarness
) -> None:
    """Prove every source and receipt mutation invalidates the warm key."""
    key = harness.cache_key("ci")
    for label, path in (("pyproject.toml", pyproject), ("uv.lock", lockfile)):
        original = path.read_bytes()
        path.write_bytes(original + b"\n")
        if key == harness.cache_key("ci"):
            harness.fail(f"selftest cache key ignored changed {label} bytes")
        path.write_bytes(original)
    if key == harness.cache_key("dev"):
        harness.fail("selftest cache key ignored the dependency group")
    receipt = environment / harness.receipt_name
    receipt_bytes = receipt.read_bytes()
    receipt.chmod(0o600)
    receipt.write_bytes(receipt_bytes + b" ")
    receipt.chmod(harness.receipt_mode)
    if key == harness.cache_key("ci"):
        harness.fail("selftest cache key ignored changed receipt bytes")
    receipt.chmod(0o600)
    receipt.write_bytes(receipt_bytes)
    receipt.chmod(harness.receipt_mode)


@dataclass(frozen=True)
class _StubResult:
    """Minimal CommandResultLike implementation for offline selftests."""

    returncode: int


def _receipt_selftest(root: Path) -> list[str]:
    """Verify rewrite_receipt() mode preservation, validation, and error safety."""
    failures: list[str] = []
    env = root / "env"
    env.mkdir()
    receipt = env / "receipt.json"
    readonly_mode = 0o444
    receipt.write_text('{"version": 1}\n', encoding="ascii")
    receipt.chmod(readonly_mode)
    rewrite_receipt(env, {"group": "ci"}, "receipt.json", readonly_mode)
    if stat.S_IMODE(receipt.stat().st_mode) != readonly_mode:
        failures.append("rewrite_receipt did not restore readonly receipt mode")
    parsed = json.loads(receipt.read_text(encoding="ascii"))
    if parsed != {"group": "ci", "version": 1}:
        failures.append(f"rewrite_receipt corrupted receipt payload: {parsed!r}")

    try:
        rewrite_receipt(env, {"bad": object()}, "receipt.json", readonly_mode)
    except TypeError:
        pass
    else:
        failures.append("rewrite_receipt accepted non-JSON-serializable value")
    if stat.S_IMODE(receipt.stat().st_mode) != readonly_mode:
        failures.append("rewrite_receipt left receipt writable after serialization failure")

    receipt.chmod(0o600)
    receipt.write_text("[1, 2, 3]\n", encoding="ascii")
    receipt.chmod(readonly_mode)
    try:
        rewrite_receipt(env, {"a": 1}, "receipt.json", readonly_mode)
    except TypeError:
        pass
    else:
        failures.append("rewrite_receipt accepted non-object JSON receipt")
    return failures


def _edge_selftest() -> list[str]:
    """Verify consumer contract checks, receipt hardening, and runtime audit logic."""
    failures = list(consumer_contract_selftest())
    with tempfile.TemporaryDirectory(prefix="ra8-managed-checks-") as tmp:
        root = Path(tmp)
        failures.extend(_receipt_selftest(root))

        # Missing setup_python.sh returns no findings; non-ASCII and `test -x` fire.
        if consumer_findings(root):
            failures.append("consumer_findings reported findings when setup_python.sh is absent")
        setup_path = root / "scripts/dev/setup_python.sh"
        setup_path.parent.mkdir(parents=True, exist_ok=True)
        setup_path.write_bytes(b"# non-ascii \xff\n")
        if not any("could not be read as ASCII" in f for f in consumer_findings(root)):
            failures.append("consumer_findings did not handle non-ASCII setup_python.sh cleanly")

        valid_cmd = _contracts()[0][1]
        setup_path.write_text(
            f'{valid_cmd}\ntest -x "$RA8_TOOL_VENV/bin/python3"\n',
            encoding="ascii",
        )
        if not any("executable-only" in f for f in consumer_findings(root)):
            failures.append("consumer_findings missed `test -x $RA8_TOOL_VENV/bin/python3`")

        setup_path.write_text(f"{valid_cmd}\n{valid_cmd}\n", encoding="ascii")
        if not any("missing the exact" in f for f in consumer_findings(root)):
            failures.append("consumer_findings accepted duplicate authority invocations")

        # nested_tree_selftest must fail closed via harness.fail when site-packages is absent.
        empty_env = root / "empty-env"
        empty_env.mkdir()

        def _fail_marker(message: str) -> NoReturn:
            raise RuntimeError(message)

        stub_harness = FilesystemHarness(
            refresh=lambda: None,
            reject_environment=lambda _why, _env, _grp: None,
            make_environment=lambda _name: empty_env,
            cache_key=lambda _grp: "k",
            fail=_fail_marker,
            receipt_name="receipt.json",
            receipt_mode=0o444,
        )
        try:
            nested_tree_selftest(empty_env, stub_harness)
        except RuntimeError as exc:
            if "site-packages" not in str(exc):
                failures.append(f"nested_tree_selftest raised unexpected error: {exc}")
        else:
            failures.append("nested_tree_selftest did not fail when site-packages was missing")

        # consumer_runtime_findings with stubbed runner: clean path passes, permissive fails.
        def _clean_runner(
            _args: list[str], environment: dict[str, str], _timeout: int
        ) -> CommandResultLike:
            return _StubResult(returncode=0 if not environment.get("RA8_TOOL_VENV") else 1)

        def _broken_runner(
            _args: list[str], _environment: dict[str, str], _timeout: int
        ) -> CommandResultLike:
            return _StubResult(returncode=0)

        clean_findings = [
            f
            for f in consumer_runtime_findings(root, _clean_runner)
            if "just is missing" not in f
        ]
        if clean_findings:
            failures.append(f"consumer_runtime_findings flagged clean stub: {clean_findings}")
        broken_findings = consumer_runtime_findings(root, _broken_runner)
        if not any("arbitrary executable managed environment" in f for f in broken_findings):
            failures.append("consumer_runtime_findings missed forged environment acceptance")
    return failures


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint supporting deterministic offline --selftest execution."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--selftest",
        action="store_true",
        help="run managed-Python consumer and receipt helper self-tests",
    )
    args = parser.parse_args(argv)
    if not args.selftest:
        parser.error("use --selftest (or import this helper module)")
    failures = _edge_selftest()
    if failures:
        for failure in failures:
            print(f"managed_python_env_checks: {failure}", file=sys.stderr)
        return 1
    print("managed_python_env_checks.py --selftest: ALL PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
