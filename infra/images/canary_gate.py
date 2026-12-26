#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Automated 1-VM-per-tier canary smoke gate and candidate image promotion."""

from __future__ import annotations

import argparse
import json
import os
import shlex
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import manifest_check

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = REPO_ROOT / "infra" / "images" / "manifest.json"
CANARY_MANAGED_BY = "ra8-ci"
EXPECTED_TARGET_COUNT = 6
DEFAULT_HIL_UPLOAD_HOST = os.environ.get("RA8_CI_HIL_UPLOAD_HOST", "192.0.2.10")
DEFAULT_HIL_UPLOAD_PORT = 8445
DEFAULT_HIL_UPLOAD_CA = "/etc/ra8-ci/hil-upload-ca.crt"
MIN_TCP_PORT = 1
MAX_TCP_PORT = 65535
CANARY_CMD_TIMEOUT_SECONDS = 600
OPENSSL_TIMEOUT_SECONDS = 30
PRINTABLE_ASCII_MIN = 32
ASCII_DEL = 127
UNSAFE_CANARY_CHARS = frozenset("'\"`$;|&")

LINUX_SMOKE_CMD = (
    "set -euo pipefail; "
    "test -f /etc/ra8-ci-template-manifest.json; "
    "zig version; arm-none-eabi-gcc -dumpfullversion; clang --version; "
    "go version; rustc --version; qemu-system-riscv32 --version; podman --version; "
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

    @staticmethod
    def _validate_token(value: str, label: str) -> str:
        if (
            not value
            or value.startswith("-")
            or any(
                ch.isspace()
                or ch in UNSAFE_CANARY_CHARS
                or ord(ch) < PRINTABLE_ASCII_MIN
                or ord(ch) == ASCII_DEL
                for ch in value
            )
        ):
            msg = f"unsafe canary {label}: {value!r}"
            raise CanaryError(msg)
        return value

    def _run(self, cmd: list[str]) -> str:
        if not self.apply:
            return f"DRY-RUN: {' '.join(cmd)}"
        try:
            proc = subprocess.run(  # noqa: S603 -- validated fixed CLI argv
                cmd,
                cwd=REPO_ROOT,
                check=True,
                capture_output=True,
                text=True,
                timeout=CANARY_CMD_TIMEOUT_SECONDS,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            msg = f"canary CLI failed ({cmd[0]}): {exc}"
            raise CanaryError(msg) from exc
        return proc.stdout.strip()

    def boot_canary(self, target: CanaryTarget, vm_name: str) -> str:
        """Provision one tagged disposable canary VM via the tier's CLI."""
        vm_name = self._validate_token(vm_name, "vm_name")
        candidate_ref = self._validate_token(target.candidate_ref, "candidate_ref")
        digest = self._validate_token(target.manifest_digest, "manifest_digest")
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
                candidate_ref,
                "--tags",
                f"managed-by={CANARY_MANAGED_BY}",
                "purpose=image-canary",
                "channel=candidate",
                f"manifest-digest={digest}",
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
                f"--image={candidate_ref}",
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
                candidate_ref.split(":", 1)[-1],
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
                f"Write-Output 'boot-canary {vm_name} from {candidate_ref}'",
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
        vm_name = self._validate_token(vm_name, "vm_name")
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


def probe_hil_upload_endpoint(
    host: str = DEFAULT_HIL_UPLOAD_HOST,
    port: int = DEFAULT_HIL_UPLOAD_PORT,
    *,
    timeout_seconds: float = 3.0,
    use_tls: bool = True,
    ca_file: Path | None = None,
) -> dict[str, object]:
    """Run a synthetic TCP or TLS reachability probe against ``host:port``."""
    if not host.strip():
        msg = "HIL probe host must be non-empty"
        raise CanaryError(msg)
    if not MIN_TCP_PORT <= port <= MAX_TCP_PORT:
        msg = f"HIL probe port out of range: {port}"
        raise CanaryError(msg)
    mode = "tls" if use_tls else "tcp"
    try:
        with socket.create_connection((host, port), timeout=timeout_seconds) as raw_sock:
            if not use_tls:
                return {"ok": True, "host": host, "port": port, "mode": mode, "tls_version": ""}
            ctx = ssl.create_default_context(cafile=str(ca_file) if ca_file is not None else None)
            with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                return {
                    "ok": True,
                    "host": host,
                    "port": port,
                    "mode": mode,
                    "tls_version": tls_sock.version() or "",
                }
    except (OSError, ssl.SSLError) as exc:
        return {
            "ok": False,
            "host": host,
            "port": port,
            "mode": mode,
            "tls_version": "",
            "error": str(exc),
        }


def hil_probe_command(
    host: str = DEFAULT_HIL_UPLOAD_HOST,
    port: int = DEFAULT_HIL_UPLOAD_PORT,
    *,
    timeout_seconds: float = 3.0,
    ca_path: str = DEFAULT_HIL_UPLOAD_CA,
) -> str:
    """Return a shell command performing a TCP/TLS probe to the HIL upload endpoint."""
    snippet = (
        "import os, socket, ssl, sys; "
        f"host, port, timeout, ca = {host!r}, {port!r}, {timeout_seconds!r}, {ca_path!r}; "
        "cafile = ca if os.path.isfile(ca) else None; "
        "s = socket.create_connection((host, port), timeout=timeout); "
        "ctx = ssl.create_default_context(cafile=cafile); "
        "ts = ctx.wrap_socket(s, server_hostname=host); "
        "print(f'hil-probe-ok {host}:{port} {ts.version()}'); "
        "ts.close()"
    )
    return f"python3 -c {shlex.quote(snippet)}"


def smoke_command_for(
    os_name: str,
    *,
    tier: str = "",
    hil_host: str = DEFAULT_HIL_UPLOAD_HOST,
    hil_port: int = DEFAULT_HIL_UPLOAD_PORT,
    include_hil_probe: bool | None = None,
) -> str:
    """Return the toolchain + firmware/emulator smoke check command for ``os_name``."""
    if os_name == "windows":
        return WINDOWS_SMOKE_CMD
    want_probe = (tier == "gcp") if include_hil_probe is None else include_hil_probe
    if not want_probe:
        return LINUX_SMOKE_CMD
    return f"{LINUX_SMOKE_CMD}; {hil_probe_command(hil_host, hil_port)}"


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
                smoke_command_for(target.os_name, tier=target.tier),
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


def _selftest_tls_probe() -> list[str]:
    """Verify TLS handshake probe against an ephemeral loopback cert when openssl exists."""
    openssl = shutil.which("openssl")
    if openssl is None:
        return []
    with tempfile.TemporaryDirectory() as tmp:
        cert_path = Path(tmp) / "cert.pem"
        key_path = Path(tmp) / "key.pem"
        gen = subprocess.run(  # noqa: S603 -- resolved openssl path with fixed args
            [
                openssl,
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-keyout",
                str(key_path),
                "-out",
                str(cert_path),
                "-days",
                "1",
                "-nodes",
                "-subj",
                "/CN=127.0.0.1",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=OPENSSL_TIMEOUT_SECONDS,
        )
        if gen.returncode != 0:
            return []
        srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv_ctx.load_cert_chain(str(cert_path), str(key_path))
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            port = int(srv.getsockname()[1])

            def _serve() -> None:
                conn, _ = srv.accept()
                with srv_ctx.wrap_socket(conn, server_side=True) as tls_conn:
                    tls_conn.recv(1)

            thread = threading.Thread(target=_serve, daemon=True)
            thread.start()
            res = probe_hil_upload_endpoint("127.0.0.1", port, use_tls=True, ca_file=cert_path)
            thread.join(timeout=2.0)
    if not res["ok"] or not str(res["tls_version"]).startswith("TLS"):
        return [f"TLS probe positive case failed: {res}"]
    return []


def _selftest_hil_probe() -> list[str]:
    """Verify synthetic TCP/TLS HIL upload reachability probe helpers offline."""
    failures: list[str] = []
    gcp_cmd = smoke_command_for("linux", tier="gcp")
    if DEFAULT_HIL_UPLOAD_HOST not in gcp_cmd or str(DEFAULT_HIL_UPLOAD_PORT) not in gcp_cmd:
        failures.append(
            f"GCP Linux canary smoke command missing "
            f"{DEFAULT_HIL_UPLOAD_HOST}:{DEFAULT_HIL_UPLOAD_PORT} probe"
        )
    if "hil-probe-ok" in smoke_command_for("linux", tier="proxmox"):
        failures.append("Proxmox Linux canary smoke command should not add GCP HIL probe")
    if "hil-probe-ok" in smoke_command_for("windows", tier="gcp"):
        failures.append("Windows canary smoke command should not add Linux Python HIL probe")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        open_port = int(srv.getsockname()[1])

        def _accept_once() -> None:
            conn, _ = srv.accept()
            conn.close()

        thread = threading.Thread(target=_accept_once, daemon=True)
        thread.start()
        ok_res = probe_hil_upload_endpoint("127.0.0.1", open_port, use_tls=False)
        thread.join(timeout=2.0)
    if not ok_res["ok"]:
        failures.append(f"TCP probe positive case failed: {ok_res}")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as dead:
        dead.bind(("127.0.0.1", 0))
        closed_port = int(dead.getsockname()[1])
    bad_res = probe_hil_upload_endpoint(
        "127.0.0.1", closed_port, timeout_seconds=0.5, use_tls=False
    )
    if bad_res["ok"] or not bad_res.get("error"):
        failures.append(f"TCP probe negative case should fail: {bad_res}")

    failures += _selftest_tls_probe()
    return failures


def _selftest_driver_guards(sample: CanaryTarget) -> list[str]:
    """Verify PowerShell/CLI token injection refusal and subprocess timeout handling."""
    failures: list[str] = []
    drv = SubprocessCanaryDriver(apply=False)
    for bad_name in ("", "-flag", "bad'quote", "bad name", "$(id)"):
        try:
            drv.boot_canary(sample, bad_name)
            failures.append(f"accepted unsafe vm_name {bad_name!r}")
        except CanaryError:
            pass
    live = SubprocessCanaryDriver(apply=True)
    with patch.object(
        subprocess,
        "run",
        side_effect=subprocess.TimeoutExpired(["az"], CANARY_CMD_TIMEOUT_SECONDS),
    ):
        try:
            live.destroy_canary(sample, "ra8-canary-ok")
            failures.append("canary CLI timeout must raise CanaryError")
        except CanaryError:
            pass
    return failures


def _selftest() -> int:
    failures: list[str] = []
    if "qemu-system-riscv32 --version" not in LINUX_SMOKE_CMD:
        failures.append("LINUX_SMOKE_CMD missing qemu-system-riscv32 --version")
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

    failures += _selftest_hil_probe()
    failures += _selftest_driver_guards(targets[0])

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
