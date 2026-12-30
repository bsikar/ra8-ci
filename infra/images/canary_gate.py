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
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import manifest_check
from canary_driver import (
    DEFAULT_AZURE_RG,
    DEFAULT_GCP_ZONE,
    DEFAULT_HIL_UPLOAD_HOST,
    DEFAULT_HIL_UPLOAD_PORT,
    DEFAULT_PROXMOX_SSH_HOST,
    CanaryDriver,
    CanaryError,
    CanaryResult,
    CanaryTarget,
    DriverConfig,
    GateOptions,
    SubprocessCanaryDriver,
    azure_windows_computer_name,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = REPO_ROOT / "infra" / "images" / "manifest.json"
CANARY_MANAGED_BY = "ra8-ci"
EXPECTED_TARGET_COUNT = 6
DEFAULT_HIL_UPLOAD_CA = "/etc/ra8-ci/hil-upload-ca.crt"
DEFAULT_PROXMOX_CANARY_LINUX_VMID = 9991
DEFAULT_PROXMOX_CANARY_WINDOWS_VMID = 9992
DEFAULT_HYPERV_VSWITCH = "Default Switch"
DEFAULT_GUEST_USER_LINUX = "ra8ci"
DEFAULT_GUEST_USER_PROXMOX_LINUX = "terraform-lab"
DEFAULT_GUEST_USER_WINDOWS = "Administrator"
AZURE_WINDOWS_COMPUTER_NAME_MAX = 15
MIN_TCP_PORT = 1
MAX_TCP_PORT = 65535
CANARY_CMD_TIMEOUT_SECONDS = 600
OPENSSL_TIMEOUT_SECONDS = 30
PRINTABLE_ASCII_MIN = 32
ASCII_DEL = 127
UNSAFE_CANARY_CHARS = frozenset("'\"`$;|&<>")

LINUX_SMOKE_CMD = (
    "set -euo pipefail; "
    "test -f /etc/ra8-ci-template-manifest.json; "
    "zig version; arm-none-eabi-gcc -dumpfullversion; clang --version; "
    "go version; rustc --version; qemu-system-riscv32 --version; podman --version; "
    "ra8-ci --version >/dev/null 2>&1 || true"
)
LINUX_REPO_SMOKE_CMD = (
    "tmpd=$(mktemp -d /tmp/ra8-canary-smoke.XXXXXX); "
    "trap 'rm -rf \"$tmpd\"' EXIT; "
    "printf 'const std = @import(\"std\"); "
    "pub export fn canary_add(a: u32, b: u32) u32 { return a +% b; } "
    "test \"canary\" { try std.testing.expectEqual(@as(u32, 3), canary_add(1, 2)); }\\n' "
    "> \"$tmpd/smoke.zig\"; "
    "zig test \"$tmpd/smoke.zig\"; "
    "zig build-obj -target thumb-freestanding -mcpu=cortex_m85 -OReleaseSmall "
    "\"$tmpd/smoke.zig\" -femit-bin=\"$tmpd/smoke.o\"; "
    "if [ -d /opt/ra8-smoke/ra8-emulator ]; then "
    "(cd /opt/ra8-smoke/ra8-emulator && zig build test); fi; "
    "if [ -d /opt/ra8-smoke/ra8-firmware ]; then "
    "(cd /opt/ra8-smoke/ra8-firmware && zig build test); fi"
)
WINDOWS_SMOKE_CMD = (
    "$ErrorActionPreference = 'Stop'; "
    "C:\\ProgramData\\ra8\\zig\\zig.exe version; "
    "C:\\ProgramData\\ra8\\mingit\\cmd\\git.exe --version"
)
WINDOWS_REPO_SMOKE_CMD = (
    "$d = Join-Path $env:TEMP ('ra8-canary-' + [guid]::NewGuid().ToString('N')); "
    "New-Item -ItemType Directory -Path $d | Out-Null; "
    "try { "
    "Set-Content -Path (Join-Path $d 'smoke.zig') -Value "
    "'const std = @import(\"std\"); "
    "test \"win\" { try std.testing.expectEqual(@as(u32, 4), 2 + 2); }'; "
    "& C:\\ProgramData\\ra8\\zig\\zig.exe test (Join-Path $d 'smoke.zig'); "
    "if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; "
    "if (Test-Path 'C:\\ProgramData\\ra8\\smoke\\ra8-emulator') { "
    "Push-Location 'C:\\ProgramData\\ra8\\smoke\\ra8-emulator'; "
    "try { & C:\\ProgramData\\ra8\\zig\\zig.exe build test; "
    "if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE } } finally { Pop-Location } } "
    "} finally { Remove-Item -Recurse -Force $d -ErrorAction SilentlyContinue }"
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
    host: str,
    port: int = DEFAULT_HIL_UPLOAD_PORT,
    *,
    timeout_seconds: float = 3.0,
    ca_path: str = DEFAULT_HIL_UPLOAD_CA,
) -> str:
    """Return a shell command performing a TCP/TLS probe to the HIL upload endpoint."""
    if not host.strip():
        msg = "HIL probe host must be non-empty"
        raise CanaryError(msg)
    snippet = (
        "import os, socket, ssl; "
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
    include_repo_smoke: bool = False,
) -> str:
    """Return the toolchain + optional firmware/emulator and HIL smoke command."""
    if os_name == "windows":
        if include_repo_smoke:
            return f"{WINDOWS_SMOKE_CMD}; {WINDOWS_REPO_SMOKE_CMD}"
        return WINDOWS_SMOKE_CMD
    cmd = f"{LINUX_SMOKE_CMD}; {LINUX_REPO_SMOKE_CMD}" if include_repo_smoke else LINUX_SMOKE_CMD
    clean_hil_host = hil_host.strip()
    want_probe = tier == "gcp" and bool(clean_hil_host)
    if not want_probe:
        return cmd
    return f"{cmd}; {hil_probe_command(clean_hil_host, hil_port)}"


def run_canary_gate(
    targets: list[CanaryTarget],
    driver: CanaryDriver,
    *,
    promote: bool = True,
    stamp: str | None = None,
    options: GateOptions | None = None,
) -> dict[str, object]:
    """Boot 1 candidate VM per tier, run smoke checks, clean up, and gate promotion."""
    opts = options or GateOptions(promote=promote, stamp=stamp)
    run_stamp = opts.stamp or datetime.now(UTC).strftime("%Y%m%d%H%M%S")
    results: list[CanaryResult] = []

    for target in targets:
        vm_name = f"ra8ci-canary-{target.target}-{run_stamp}"
        passed = False
        cleaned_up = False
        smoke_output = ""
        err_msg = ""
        try:
            endpoint = driver.boot_canary(target, vm_name)
            smoke_cmd = smoke_command_for(
                target.os_name,
                tier=target.tier,
                hil_host=opts.hil_host,
                hil_port=opts.hil_port,
                include_repo_smoke=opts.include_repo_smoke,
            )
            smoke_output = driver.run_smoke(target, vm_name, endpoint, smoke_cmd)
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
    if all_passed and opts.promote:
        promoted.extend(
            target.target for target in targets if driver.promote_candidate(target)
        )

    return {
        "schema": 1,
        "generated_at": datetime.now(UTC).isoformat(),
        "managed_by": CANARY_MANAGED_BY,
        "all_passed": all_passed,
        "promoted": promoted,
        "results": [asdict(r) for r in results],
    }


def _default_candidate_ref(name: str, spec: dict[str, object], digest: str) -> str:
    """Return a CLI-valid fallback candidate ref matching ``rebuild_candidates.py``."""
    if spec.get("candidate_ref"):
        return str(spec["candidate_ref"])
    promoted = str(spec["promoted_ref"])
    if name in ("azure-linux", "azure-windows"):
        return f"{promoted}/versions/0.1.1"
    if name == "gcp-linux":
        family = promoted.removeprefix("family:")
        return f"{family}-cand-{digest[:6]}"
    if name == "hyperv-linux":
        return promoted.replace(".vhdx", f".cand-{digest[:6]}.vhdx")
    return f"{promoted}-cand-{digest[:6]}"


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
        cand = _default_candidate_ref(name, spec, digest)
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


def targets_from_receipt(
    receipt_path: Path,
    *,
    only_targets: set[str] | None = None,
) -> list[CanaryTarget]:
    """Load exact candidate targets from a ``rebuild_candidates.py`` JSON receipt."""
    try:
        raw = json.loads(receipt_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        msg = f"failed to read rebuild receipt {receipt_path}: {exc}"
        raise CanaryError(msg) from exc
    builds = raw.get("builds") if isinstance(raw, dict) else None
    if not isinstance(builds, list):
        msg = f"rebuild receipt {receipt_path} missing 'builds' list"
        raise CanaryError(msg)
    out: list[CanaryTarget] = []
    for item in builds:
        if not isinstance(item, dict):
            continue
        name = str(item.get("target", ""))
        if not name or (only_targets and name not in only_targets):
            continue
        if item.get("status") == "failed":
            msg = f"refusing to canary failed build target {name!r} from {receipt_path}"
            raise CanaryError(msg)
        out.append(
            CanaryTarget(
                target=name,
                tier=str(item["tier"]),
                os_name=str(item["os_name"]),
                candidate_ref=str(item["candidate_ref"]),
                promoted_ref=str(item["promoted_ref"]),
                manifest_digest=str(item["manifest_digest"]),
            )
        )
    if not out:
        msg = f"no eligible targets found in rebuild receipt {receipt_path}"
        raise CanaryError(msg)
    return out


class _StubCanaryDriver:
    """Deterministic offline driver for ``--selftest``."""

    def __init__(self, *, fail_target: str = "", skip_promote_tier: str = "") -> None:
        self.fail_target = fail_target
        self.skip_promote_tier = skip_promote_tier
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

    def promote_candidate(self, target: CanaryTarget) -> bool:
        if target.tier == self.skip_promote_tier:
            return False
        self.promoted.append(target.target)
        return True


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
    if "192.0.2.10" in smoke_command_for("linux", tier="gcp", hil_host=""):
        failures.append("GCP smoke command must not probe RFC 5737 192.0.2.10 by default")
    explicit_cmd = smoke_command_for("linux", tier="gcp", hil_host="hil.example.invalid")
    if (
        "hil.example.invalid" not in explicit_cmd
        or str(DEFAULT_HIL_UPLOAD_PORT) not in explicit_cmd
    ):
        failures.append("explicit --hil-upload-host missing from GCP Linux smoke command")
    if "hil-probe-ok" in smoke_command_for("linux", tier="proxmox", hil_host="hil.example.invalid"):
        failures.append("Proxmox Linux canary smoke command should not add GCP HIL probe")
    if "hil-probe-ok" in smoke_command_for("windows", tier="gcp", hil_host="hil.example.invalid"):
        failures.append("Windows canary smoke command should not add Linux Python HIL probe")
    if "zig build-obj" not in smoke_command_for("linux", include_repo_smoke=True):
        failures.append("include_repo_smoke must add real Zig/Cortex-M85 smoke build")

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


def _selftest_driver_guards(targets: list[CanaryTarget]) -> list[str]:
    """Verify CLI guards, Azure Windows name cap, no stub echoes, and fail-closed checks."""
    failures: list[str] = []
    by_name = {t.target: t for t in targets}
    sample = by_name["azure-linux"]
    drv = SubprocessCanaryDriver(
        config=DriverConfig(
            apply=False,
            gcp_project="ra8-ci-test",
            hyperv_ssh_host="win-hv-01",
            host_platform="linux",
        )
    )
    for bad_name in ("", "-flag", "bad'quote", "bad name", "$(id)"):
        try:
            drv.boot_canary(sample, bad_name)
            failures.append(f"accepted unsafe vm_name {bad_name!r}")
        except CanaryError:
            pass

    win_vm = "ra8ci-canary-azure-windows-20261216040000"
    win_out = drv.boot_canary(by_name["azure-windows"], win_vm)
    win_cn = azure_windows_computer_name(win_vm)
    if len(win_cn) > AZURE_WINDOWS_COMPUTER_NAME_MAX or f"--computer-name {win_cn}" not in win_out:
        failures.append(f"Azure Windows missing valid <=15-char --computer-name: {win_out!r}")

    hv_out = drv.boot_canary(by_name["hyperv-linux"], "ra8ci-canary-hyperv-linux-20261216040000")
    if "Write-Output 'boot-canary" in hv_out or "New-VM" not in hv_out:
        failures.append(f"Hyper-V boot must execute real New-VM/Start-VM, got: {hv_out!r}")

    live_no_cfg = SubprocessCanaryDriver(
        config=DriverConfig(apply=True, gcp_project="", hyperv_ssh_host="", host_platform="linux")
    )
    for target_key in ("gcp-linux", "hyperv-linux"):
        try:
            live_no_cfg.boot_canary(by_name[target_key], "ra8ci-canary-ok")
            failures.append(f"live {target_key} without required host/project must fail closed")
        except CanaryError:
            pass

    seen_cmds: list[list[str]] = []

    def _capture(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        seen_cmds.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "198.51.100.42", "")

    live = SubprocessCanaryDriver(
        config=DriverConfig(
            apply=True,
            gcp_project="ra8-ci-test",
            hyperv_ssh_host="win-hv-01",
            host_platform="linux",
        )
    )
    with patch.object(subprocess, "run", side_effect=_capture):
        live.run_smoke(by_name["proxmox-linux"], "ra8ci-canary-pve", "198.51.100.42", "zig version")
        live.run_smoke(by_name["hyperv-linux"], "ra8ci-canary-hv", "172.25.0.20", "zig version")
    if any(cmd[0] == "echo" for cmd in seen_cmds):
        failures.append(f"run_smoke must never run fake echo stub: {seen_cmds!r}")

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


def _selftest_receipt_and_promotion(targets: list[CanaryTarget]) -> list[str]:
    """Verify --receipt-in consumption and that unpromoted tiers are excluded from promoted."""
    failures: list[str] = []
    partial_drv = _StubCanaryDriver(skip_promote_tier="proxmox")
    partial_report = run_canary_gate(
        targets,
        partial_drv,
        options=GateOptions(promote=True, stamp="20261216040000"),
    )
    promoted = partial_report["promoted"]
    if not isinstance(promoted, list) or any(t.startswith("proxmox-") for t in promoted):
        failures.append(f"unpromoted tier leaked into promoted: {promoted!r}")

    with tempfile.TemporaryDirectory() as tmp:
        rec_path = Path(tmp) / "receipt.json"
        rec_path.write_text(
            json.dumps(
                {
                    "schema": 1,
                    "builds": [
                        {
                            "target": "gcp-linux",
                            "tier": "gcp",
                            "os_name": "linux",
                            "candidate_ref": "ra8ci-linux-ubuntu2404-cand-202612160400-abcdef",
                            "promoted_ref": "family:ra8ci-linux-ubuntu2404",
                            "manifest_digest": "abcdef012345",
                            "status": "built",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        loaded = targets_from_receipt(rec_path)
        expected_ref = "ra8ci-linux-ubuntu2404-cand-202612160400-abcdef"
        if len(loaded) != 1 or loaded[0].candidate_ref != expected_ref:
            failures.append(f"receipt loading mismatch: {loaded!r}")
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
    failures += _selftest_driver_guards(targets)
    failures += _selftest_receipt_and_promotion(targets)

    if failures:
        for msg in failures:
            print(f"canary_gate.py --selftest FAIL: {msg}", file=sys.stderr)
        return 1
    print("canary_gate.py --selftest: PASS")
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument(
        "--receipt-in",
        type=Path,
        help="Optional rebuild_candidates.py JSON receipt supplying exact candidate refs",
    )
    parser.add_argument("--target", action="append", default=[], help="Restrict to target name(s)")
    parser.add_argument("--azure-rg", default=DEFAULT_AZURE_RG, help="Azure resource group")
    parser.add_argument("--gcp-project", default="", help="GCP project ID (required for live gcp)")
    parser.add_argument("--gcp-zone", default=DEFAULT_GCP_ZONE, help="GCP Compute Engine zone")
    parser.add_argument(
        "--proxmox-ssh-host",
        default=DEFAULT_PROXMOX_SSH_HOST,
        help="Proxmox hypervisor SSH alias",
    )
    parser.add_argument(
        "--proxmox-canary-ip",
        default="",
        help="Optional static IP override for Proxmox canary guest SSH",
    )
    parser.add_argument(
        "--hyperv-ssh-host",
        default=os.environ.get("RA8_HYPERV_SSH_HOST", ""),
        help="Windows Hyper-V SSH host alias (required for live hyperv on non-Windows)",
    )
    parser.add_argument(
        "--hil-upload-host",
        default=DEFAULT_HIL_UPLOAD_HOST,
        help="Optional HIL upload endpoint hostname/IP to probe from GCP Linux canaries",
    )
    parser.add_argument(
        "--hil-upload-port",
        type=int,
        default=DEFAULT_HIL_UPLOAD_PORT,
        help="HIL upload TCP/TLS port",
    )
    parser.add_argument(
        "--repo-smoke",
        action="store_true",
        help="Run Zig/Cortex-M85 and ra8-firmware/ra8-emulator smoke builds inside canary VMs",
    )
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
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for 1-VM-per-tier canary verification and promotion."""
    args = _build_parser().parse_args(argv)
    if args.selftest:
        return _selftest()

    only = set(args.target) if args.target else None
    if args.receipt_in is not None:
        targets = targets_from_receipt(args.receipt_in, only_targets=only)
    else:
        manifest = manifest_check.load_manifest(args.manifest)
        targets = targets_from_manifest(manifest, only_targets=only)

    driver = SubprocessCanaryDriver(
        config=DriverConfig(
            apply=bool(args.apply),
            azure_rg=args.azure_rg,
            gcp_project=args.gcp_project,
            gcp_zone=args.gcp_zone,
            proxmox_ssh_host=args.proxmox_ssh_host,
            proxmox_canary_ip=args.proxmox_canary_ip,
            hyperv_ssh_host=args.hyperv_ssh_host,
        )
    )
    report = run_canary_gate(
        targets,
        driver,
        options=GateOptions(
            promote=not args.no_promote,
            hil_host=args.hil_upload_host,
            hil_port=args.hil_upload_port,
            include_repo_smoke=bool(args.repo_smoke),
        ),
    )
    rendered = json.dumps(report, indent=2) + "\n"
    if args.receipt_out is not None:
        args.receipt_out.parent.mkdir(parents=True, exist_ok=True)
        args.receipt_out.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
