#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Target-specific read-only SWD and UART post-run checks for RA8 HIL benches."""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from unittest.mock import patch

DEFAULT_RA8_PROBE_BIN = "/usr/local/bin/ra8_probe"
DEFAULT_JLINK_BIN = "/usr/bin/JLinkExe"
DEFAULT_PROBE_BACKEND = "ra8_probe"
PROBE_BACKEND_ENV = "RA8_PROBE_BACKEND"
VALID_PROBE_BACKENDS = frozenset({"ra8_probe", "jlink"})
MV_PER_VOLT = 1000.0
DEFAULT_TIMEOUT_S = 20
DEFAULT_SUITE_TIMEOUT_S = 3600
SUITE_TIMEOUT_RC = 124
SUITE_EXEC_ERROR_RC = 127
MAX_DEPLOYMENT_BYTES = 64 * 1024
MAX_UART_LOG_BYTES = 4 * 1024 * 1024
MIN_EXPECT_LEN = 4
MIN_VTREF_V = 2.5
CPUID_REG = "E000ED00"
DHCSR_REG = "E000EDF0"
S_LOCKUP_MASK = 0x00080000
SWD_SPEED_KHZ = 4000
LINE_SPLIT_COUNT = 2
DEFAULT_FORBID_REGEX = r"HardFault|UsageFault|BusFault|MemManage|ASSERT FAILED|PANIC"
TARGET_KEY_RE = re.compile(r"^\s{2}([a-z0-9][a-z0-9-]{0,63}):\s*$")
PROBE_SERIAL_RE = re.compile(r'^\s{4}probe_serial:\s*"?([A-Za-z0-9._-]{1,64})"?\s*$')
VTREF_RE = re.compile(r"VTref=([0-9]+(?:\.[0-9]+)?)V")
CPUID_RE = re.compile(r"\bE000ED00\s*=\s*([0-9A-Fa-f]{8})\b")
DHCSR_RE = re.compile(r"\bE000EDF0\s*=\s*([0-9A-Fa-f]{8})\b")
SAFE_ENV = {"PATH": "/usr/local/bin:/usr/bin:/bin"}


@dataclass(frozen=True)
class TargetPostRunSpec:
    """Declared non-destructive post-run verification expectations for a target."""

    board_id: str
    ra8_probe_target: str
    jlink_device: str
    expected_cpuid: int
    min_vtref_v: float
    default_mode: str
    default_uart_forbid_regex: str


TARGET_CHECKS: dict[str, TargetPostRunSpec] = {
    "ek-ra8d2": TargetPostRunSpec(
        board_id="ek-ra8d2",
        ra8_probe_target="ra8d2",
        jlink_device="Cortex-M85",
        expected_cpuid=0x411FD231,
        min_vtref_v=MIN_VTREF_V,
        default_mode="swd",
        default_uart_forbid_regex=DEFAULT_FORBID_REGEX,
    ),
    "fpb-ra8e1": TargetPostRunSpec(
        board_id="fpb-ra8e1",
        ra8_probe_target="ra8e1",
        jlink_device="Cortex-M85",
        expected_cpuid=0x410FD232,
        min_vtref_v=MIN_VTREF_V,
        default_mode="swd",
        default_uart_forbid_regex=DEFAULT_FORBID_REGEX,
    ),
    "fpb-ra4t1": TargetPostRunSpec(
        board_id="fpb-ra4t1",
        ra8_probe_target="ra4t1",
        jlink_device="Cortex-M33",
        expected_cpuid=0x410FD214,
        min_vtref_v=MIN_VTREF_V,
        default_mode="swd",
        default_uart_forbid_regex=DEFAULT_FORBID_REGEX,
    ),
}


def _read_bounded_regular_text(path: str, max_bytes: int, label: str) -> str:
    """Read a regular non-symlink UTF-8 file up to max_bytes."""
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        msg = f"{label} must be a regular non-symlink file: {path}"
        raise RuntimeError(msg)
    if st.st_size > max_bytes:
        msg = f"{label} exceeds {max_bytes} bytes: {path}"
        raise RuntimeError(msg)
    with Path(path).open("r", encoding="utf-8", errors="replace") as handle:
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        msg = f"{label} exceeds {max_bytes} bytes: {path}"
        raise RuntimeError(msg)
    return data


def _extract_targets_lines(raw: str) -> list[str]:
    """Return lines beneath the top-level targets: YAML block."""
    out: list[str] = []
    in_targets = False
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if line == "targets:":
            in_targets = True
            continue
        if in_targets and not line.startswith(" "):
            break
        if in_targets:
            out.append(line)
    return out


def load_deployment_probe_serials(path: str) -> dict[str, str]:
    """Parse board_id -> probe_serial from deployment.yml and reject duplicates."""
    raw = _read_bounded_regular_text(path, MAX_DEPLOYMENT_BYTES, "deployment file")
    bindings: dict[str, str] = {}
    seen_serials: dict[str, str] = {}
    current_board: str | None = None
    for line in _extract_targets_lines(raw):
        target_match = TARGET_KEY_RE.match(line)
        if target_match:
            current_board = target_match.group(1)
            continue
        serial_match = PROBE_SERIAL_RE.match(line)
        if serial_match and current_board is not None:
            serial = serial_match.group(1)
            prev = seen_serials.get(serial.lower())
            if prev is not None and prev != current_board:
                msg = f"duplicate probe_serial {serial} across {prev} and {current_board}"
                raise RuntimeError(msg)
            seen_serials[serial.lower()] = current_board
            bindings[current_board] = serial
    if not bindings:
        msg = f"deployment file defines no target probe bindings: {path}"
        raise RuntimeError(msg)
    return bindings


def resolve_board_spec(
    board_id: str, deployment_file: str, explicit_serial: str | None = None
) -> tuple[TargetPostRunSpec, str]:
    """Resolve target check spec and verify deployment probe binding."""
    spec = TARGET_CHECKS.get(board_id)
    if spec is None:
        msg = f"unknown board_id {board_id!r}"
        raise RuntimeError(msg)
    bindings = load_deployment_probe_serials(deployment_file)
    bound_serial = bindings.get(board_id)
    if bound_serial is None:
        msg = f"board {board_id!r} missing from deployment targets"
        raise RuntimeError(msg)
    if explicit_serial is not None and explicit_serial != bound_serial:
        msg = f"serial mismatch for {board_id}: got {explicit_serial}, bound {bound_serial}"
        raise RuntimeError(msg)
    return spec, bound_serial


def resolve_probe_backend(explicit_backend: str | None = None) -> str:
    """Resolve SWD probe backend, preferring ra8_probe unless jlink is requested."""
    raw = explicit_backend
    if raw is None:
        raw = os.environ.get(PROBE_BACKEND_ENV, "").strip()
    backend = raw.lower() if raw else DEFAULT_PROBE_BACKEND
    if backend not in VALID_PROBE_BACKENDS:
        msg = f"unsupported probe backend {backend!r} (expected 'ra8_probe' or 'jlink')"
        raise RuntimeError(msg)
    return backend


def _is_strict_int(value: object) -> bool:
    """Return True for integers while rejecting booleans."""
    return isinstance(value, int) and not isinstance(value, bool)


def _check_ra8_probe_vtref(
    payload: dict[str, object],
    spec: TargetPostRunSpec,
    reasons: list[str],
) -> float | None:
    """Validate optional vtref_mv field and return volts when present."""
    raw_vtref = payload.get("vtref_mv")
    if raw_vtref is None:
        return None
    if not _is_strict_int(raw_vtref):
        reasons.append(f"invalid vtref_mv value: {raw_vtref!r}")
        return None
    vtref_v = int(raw_vtref) / MV_PER_VOLT  # type: ignore[arg-type]
    if vtref_v < spec.min_vtref_v:
        reasons.append(f"VTref {vtref_v:.3f}V < {spec.min_vtref_v:.3f}V")
    return vtref_v


def parse_ra8_probe_info_output(output: str, spec: TargetPostRunSpec) -> dict[str, object]:
    """Validate non-destructive `ra8_probe info --json` output against target expectations."""
    json_line = next((line.strip() for line in output.splitlines() if line.strip()), "")
    try:
        payload = json.loads(json_line)
    except json.JSONDecodeError as exc:
        return {"passed": False, "reason": f"invalid ra8_probe JSON output: {exc}"}
    if not isinstance(payload, dict):
        return {"passed": False, "reason": "ra8_probe JSON output must be an object"}
    cpuid = payload.get("cpuid")
    dhcsr = payload.get("dhcsr")
    if not _is_strict_int(cpuid) or not _is_strict_int(dhcsr):
        return {"passed": False, "reason": "missing CPUID or DHCSR register read in ra8_probe JSON"}
    reasons: list[str] = []
    vtref_v = _check_ra8_probe_vtref(payload, spec, reasons)
    target = payload.get("target")
    if target is not None and target not in {spec.ra8_probe_target, spec.board_id}:
        reasons.append(f"target {target!r} != expected {spec.ra8_probe_target!r}")
    if cpuid != spec.expected_cpuid:
        reasons.append(f"CPUID 0x{cpuid:08X} != expected 0x{spec.expected_cpuid:08X}")
    if bool(payload.get("lockup")) or (int(dhcsr) & S_LOCKUP_MASK) != 0:  # type: ignore[arg-type]
        reasons.append(f"core S_LOCKUP bit set in DHCSR=0x{dhcsr:08X}")
    if payload.get("status") != "PASS":
        reasons.append(f"ra8_probe status={payload.get('status')!r}")
    result: dict[str, object] = {
        "passed": len(reasons) == 0,
        "backend": "ra8_probe",
        "cpuid": f"0x{cpuid:08X}",
        "dhcsr": f"0x{dhcsr:08X}",
        "reason": "; ".join(reasons) if reasons else "SWD sanity OK",
    }
    if vtref_v is not None:
        result["vtref_v"] = vtref_v
    if isinstance(payload.get("pnr"), str):
        result["pnr"] = payload["pnr"]
    return result


def parse_swd_output(output: str, spec: TargetPostRunSpec) -> dict[str, object]:
    """Validate non-destructive J-Link SWD read output against target expectations."""
    vtref_match = VTREF_RE.search(output)
    cpuid_match = CPUID_RE.search(output)
    dhcsr_match = DHCSR_RE.search(output)
    if vtref_match is None or cpuid_match is None or dhcsr_match is None:
        return {
            "passed": False,
            "reason": "missing VTref, CPUID, or DHCSR register read in SWD output",
        }
    vtref_v = float(vtref_match.group(1))
    cpuid = int(cpuid_match.group(1), 16)
    dhcsr = int(dhcsr_match.group(1), 16)
    reasons: list[str] = []
    if vtref_v < spec.min_vtref_v:
        reasons.append(f"VTref {vtref_v:.3f}V < {spec.min_vtref_v:.3f}V")
    if cpuid != spec.expected_cpuid:
        reasons.append(f"CPUID 0x{cpuid:08X} != expected 0x{spec.expected_cpuid:08X}")
    if (dhcsr & S_LOCKUP_MASK) != 0:
        reasons.append(f"core S_LOCKUP bit set in DHCSR=0x{dhcsr:08X}")
    return {
        "passed": len(reasons) == 0,
        "backend": "jlink",
        "vtref_v": vtref_v,
        "cpuid": f"0x{cpuid:08X}",
        "dhcsr": f"0x{dhcsr:08X}",
        "reason": "; ".join(reasons) if reasons else "SWD sanity OK",
    }


def _build_jlink_cmd_script() -> str:
    """Return strictly read-only SWD probe script (no flash, erase, or reset)."""
    return f"connect\nmem32 0x{CPUID_REG} 1\nmem32 0x{DHCSR_REG} 1\nq\n"


def _resolve_trusted_executable(bin_path: str, *, expected_uid: int | None = 0) -> str:
    """Resolve an executable path, validating root-owned symlink/target permissions."""
    if not Path(bin_path).is_absolute():
        msg = f"executable path must be absolute: {bin_path}"
        raise RuntimeError(msg)
    lst = os.lstat(bin_path)
    if expected_uid is not None and lst.st_uid != expected_uid:
        msg = f"executable entry must be owned by uid {expected_uid}: {bin_path}"
        raise RuntimeError(msg)
    resolved = str(Path(bin_path).resolve(strict=True))
    st = os.lstat(resolved)
    if not stat.S_ISREG(st.st_mode):
        msg = f"executable target must be a regular file: {resolved}"
        raise RuntimeError(msg)
    if expected_uid is not None and st.st_uid != expected_uid:
        msg = f"executable target must be owned by uid {expected_uid}: {resolved}"
        raise RuntimeError(msg)
    perm = stat.S_IMODE(st.st_mode)
    if perm & 0o022 != 0 or perm & 0o111 == 0:
        msg = f"executable target has unsafe or non-executable permissions: {resolved}"
        raise RuntimeError(msg)
    return resolved


def _run_ra8_probe_swd_check(
    spec: TargetPostRunSpec,
    probe_serial: str,
    probe_bin: str = DEFAULT_RA8_PROBE_BIN,
    timeout_s: int = DEFAULT_TIMEOUT_S,
) -> dict[str, object]:
    """Execute read-only `ra8_probe info --json` check against pinned target probe."""
    resolved_bin = _resolve_trusted_executable(probe_bin)
    min_vtref_mv = round(spec.min_vtref_v * MV_PER_VOLT)
    argv = [
        resolved_bin,
        "info",
        "--target",
        spec.ra8_probe_target,
        "--serial",
        probe_serial,
        "--speed",
        str(SWD_SPEED_KHZ),
        "--min-vtref-mv",
        str(min_vtref_mv),
        "--json",
    ]
    try:
        proc = subprocess.run(  # noqa: S603 -- validated fixed ra8_probe binary and args
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            env=SAFE_ENV,
            timeout=timeout_s,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {
            "passed": False,
            "backend": "ra8_probe",
            "probe_serial": probe_serial,
            "reason": "ra8_probe timed out",
        }
    parsed = parse_ra8_probe_info_output(proc.stdout, spec)
    parsed["probe_serial"] = probe_serial
    parsed["ra8_probe_exit_code"] = proc.returncode
    if proc.returncode != 0:
        parsed["passed"] = False
        err_tail = proc.stderr.strip()
        detail = f"{parsed['reason']} ({err_tail})" if err_tail else str(parsed["reason"])
        parsed["reason"] = f"ra8_probe exited {proc.returncode}: {detail}"
    return parsed


def _run_jlink_swd_check(
    spec: TargetPostRunSpec,
    probe_serial: str,
    jlink_bin: str = DEFAULT_JLINK_BIN,
    timeout_s: int = DEFAULT_TIMEOUT_S,
) -> dict[str, object]:
    """Execute legacy read-only J-Link SWD check against pinned target probe."""
    resolved_bin = _resolve_trusted_executable(jlink_bin)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".jlink", delete=True) as cmdf:
        cmdf.write(_build_jlink_cmd_script())
        cmdf.flush()
        argv = [
            resolved_bin,
            "-NoGui",
            "1",
            "-ExitOnError",
            "1",
            "-SelectEmuBySN",
            probe_serial,
            "-Device",
            spec.jlink_device,
            "-If",
            "SWD",
            "-Speed",
            str(SWD_SPEED_KHZ),
            "-AutoConnect",
            "1",
            "-CommandFile",
            cmdf.name,
        ]
        try:
            proc = subprocess.run(  # noqa: S603 -- validated fixed J-Link binary and args
                argv,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                env=SAFE_ENV,
                timeout=timeout_s,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return {
                "passed": False,
                "backend": "jlink",
                "probe_serial": probe_serial,
                "reason": "JLinkExe timed out",
            }
    combined = f"{proc.stdout}\n{proc.stderr}"
    parsed = parse_swd_output(combined, spec)
    parsed["probe_serial"] = probe_serial
    parsed["jlink_exit_code"] = proc.returncode
    if proc.returncode != 0:
        parsed["passed"] = False
        parsed["reason"] = f"JLinkExe exited {proc.returncode}: {parsed['reason']}"
    return parsed


@dataclass(frozen=True)
class SwdCheckOptions:
    """Backend and executable selection for read-only SWD post-run checks."""

    probe_bin: str = DEFAULT_RA8_PROBE_BIN
    jlink_bin: str = DEFAULT_JLINK_BIN
    timeout_s: int = DEFAULT_TIMEOUT_S
    backend: str | None = None


def run_swd_check(
    spec: TargetPostRunSpec,
    probe_serial: str,
    options: SwdCheckOptions | None = None,
) -> dict[str, object]:
    """Execute read-only SWD check preferring ra8_probe unless jlink is requested."""
    cfg = options or SwdCheckOptions()
    selected = resolve_probe_backend(cfg.backend)
    if selected == "jlink":
        return _run_jlink_swd_check(spec, probe_serial, cfg.jlink_bin, cfg.timeout_s)
    return _run_ra8_probe_swd_check(spec, probe_serial, cfg.probe_bin, cfg.timeout_s)


def verify_uart_capture(captured_text: str, expect: str, forbid_regex: str) -> dict[str, object]:
    """Verify required UART substring appears and forbidden fault pattern stays absent."""
    if len(expect) < MIN_EXPECT_LEN:
        return {
            "passed": False,
            "reason": f"expectation length {len(expect)} < {MIN_EXPECT_LEN} characters",
        }
    if expect not in captured_text:
        return {"passed": False, "reason": f"missing expected UART marker {expect!r}"}
    if forbid_regex:
        try:
            match = re.search(forbid_regex, captured_text)
        except re.error as exc:
            return {"passed": False, "reason": f"invalid forbid_regex: {exc}"}
        if match is not None:
            return {
                "passed": False,
                "reason": f"forbidden UART fault pattern matched: {match.group(0)!r}",
            }
    return {"passed": True, "reason": "UART capture OK"}


def run_uart_check(
    spec: TargetPostRunSpec, uart_log: str, expect: str, forbid_regex: str | None
) -> dict[str, object]:
    """Read bounded UART capture file and verify expectations."""
    captured = _read_bounded_regular_text(uart_log, MAX_UART_LOG_BYTES, "UART capture log")
    pattern = spec.default_uart_forbid_regex if forbid_regex is None else forbid_regex
    return verify_uart_capture(captured, expect, pattern)


def evaluate_post_run(args: argparse.Namespace) -> tuple[bool, dict[str, object]]:
    """Run requested target post-run checks and return (passed, receipt)."""
    spec, serial = resolve_board_spec(args.board_id, args.deployment_file, args.jlink_serial)
    mode = args.mode or spec.default_mode
    checks: dict[str, object] = {}
    if mode in {"swd", "both"}:
        checks["swd"] = run_swd_check(
            spec,
            serial,
            SwdCheckOptions(
                probe_bin=getattr(args, "probe_bin", DEFAULT_RA8_PROBE_BIN),
                jlink_bin=args.jlink_bin,
                timeout_s=args.timeout_s,
                backend=getattr(args, "backend", None),
            ),
        )
    if mode in {"uart", "both"}:
        if not args.uart_log or not args.expect:
            msg = "uart mode requires both --uart-log and --expect"
            raise RuntimeError(msg)
        checks["uart"] = run_uart_check(spec, args.uart_log, args.expect, args.forbid_regex)
    passed = bool(checks) and all(bool(item["passed"]) for item in checks.values())  # type: ignore[index]
    receipt: dict[str, object] = {
        "board_id": spec.board_id,
        "mode": mode,
        "probe_serial": serial,
        "passed": passed,
        "checks": checks,
    }
    return passed, receipt


def run_gate(
    args: argparse.Namespace,
    suite_cmd: list[str],
    *,
    suite_timeout_s: int = DEFAULT_SUITE_TIMEOUT_S,
) -> tuple[int, dict[str, object]]:
    """Execute suite_cmd with bounded timeout then enforce target post-run check."""
    if not suite_cmd:
        msg = "gate requires suite command after --"
        raise RuntimeError(msg)
    suite_error: str | None = None
    try:
        suite_proc = subprocess.run(  # noqa: S603 -- explicit caller argv
            suite_cmd,
            check=False,
            timeout=suite_timeout_s,
        )
        suite_rc = suite_proc.returncode
    except subprocess.TimeoutExpired:
        suite_rc = SUITE_TIMEOUT_RC
        suite_error = f"suite command timed out after {suite_timeout_s}s"
    except OSError as exc:
        suite_rc = SUITE_EXEC_ERROR_RC
        suite_error = f"suite command failed to execute: {exc}"
    try:
        passed, receipt = evaluate_post_run(args)
    except RuntimeError as err:
        passed = False
        receipt = {"board_id": args.board_id, "passed": False, "reason": str(err)}
    receipt["suite_exit_code"] = suite_rc
    if suite_error is not None:
        receipt["suite_error"] = suite_error
    if suite_rc != 0:
        receipt["passed"] = False
        return suite_rc, receipt
    return (0 if passed else 1), receipt


def _assert_selftest_swd() -> None:
    """Assert SWD parser passes good reads and rejects bad CPUID/VTref/lockup."""
    d2 = TARGET_CHECKS["ek-ra8d2"]
    e1 = TARGET_CHECKS["fpb-ra8e1"]
    t1 = TARGET_CHECKS["fpb-ra4t1"]
    ok_d2 = "VTref=3.300V\nE000ED00 = 411FD231\nE000EDF0 = 01150001\n"
    ok_e1 = "VTref=3.300V\nE000ED00 = 410FD232\nE000EDF0 = 00150001\n"
    ok_t1 = "VTref=3.300V\nE000ED00 = 410FD214\nE000EDF0 = 00140001\n"
    if not (
        parse_swd_output(ok_d2, d2)["passed"]
        and parse_swd_output(ok_e1, e1)["passed"]
        and parse_swd_output(ok_t1, t1)["passed"]
    ):
        msg = "valid SWD sample rejected"
        raise AssertionError(msg)
    bad_samples = (
        "VTref=3.300V\nE000ED00 = 410FD232\nE000EDF0 = 00000001\n",
        "VTref=3.300V\nE000ED00 = 410FD214\nE000EDF0 = 00000001\n",
        "VTref=0.000V\nE000ED00 = 411FD231\nE000EDF0 = 00000001\n",
        "VTref=3.300V\nE000ED00 = 411FD231\nE000EDF0 = 00080001\n",
        "VTref=3.300V\nNo target connection\n",
    )
    for sample in bad_samples:
        if parse_swd_output(sample, d2)["passed"]:
            msg = f"accepted invalid SWD sample: {sample!r}"
            raise AssertionError(msg)


def _assert_selftest_bindings(tmp_path: Path) -> None:
    """Assert deployment binding lookup, mismatch refusal, and duplicate serial refusal."""
    dep = tmp_path / "deployment.yml"
    dep.write_text(
        'version: 1\ntargets:\n  ek-ra8d2:\n    probe_serial: "000123456789"\n'
        '  fpb-ra4t1:\n    probe_serial: "001088957027"\n',
        encoding="utf-8",
    )
    _, sn = resolve_board_spec("fpb-ra4t1", str(dep))
    if sn != "001088957027":
        msg = f"unexpected serial binding: {sn}"
        raise AssertionError(msg)
    for args in (("unknown", str(dep), None), ("fpb-ra4t1", str(dep), "000987654321")):
        try:
            resolve_board_spec(*args)
        except RuntimeError:
            pass
        else:
            msg = f"accepted bad board/serial: {args!r}"
            raise AssertionError(msg)
    dup = tmp_path / "dup.yml"
    dup.write_text(
        'version: 1\ntargets:\n  ek-ra8d2:\n    probe_serial: "001"\n'
        '  fpb-ra4t1:\n    probe_serial: "001"\n',
        encoding="utf-8",
    )
    try:
        load_deployment_probe_serials(str(dup))
    except RuntimeError:
        pass
    else:
        msg = "accepted duplicate probe_serial"
        raise AssertionError(msg)


def _assert_selftest_uart_and_gate(tmp_path: Path) -> None:
    """Assert UART assertions and failure propagation through gate mode."""
    dep = tmp_path / "dep.yml"
    dep.write_text(
        'version: 1\ntargets:\n  fpb-ra4t1:\n    probe_serial: "001088957027"\n',
        encoding="utf-8",
    )
    good_log = tmp_path / "good.log"
    bad_log = tmp_path / "bad.log"
    good_log.write_text("RA8 boot\nSELFTEST: PASS\n", encoding="utf-8")
    bad_log.write_text("RA8 boot\nSELFTEST: PASS\nHardFault detected\n", encoding="utf-8")
    if not verify_uart_capture("SELFTEST: PASS", "SELFTEST: PASS", DEFAULT_FORBID_REGEX)["passed"]:
        msg = "good UART capture rejected"
        raise AssertionError(msg)
    for text, exp in (("boot", "SELFTEST"), ("HardFault SELFTEST", "SELFTEST"), ("boot", "ok")):
        if verify_uart_capture(text, exp, DEFAULT_FORBID_REGEX)["passed"]:
            msg = f"invalid UART capture accepted: {text!r}"
            raise AssertionError(msg)

    ok_args = argparse.Namespace(
        board_id="fpb-ra4t1",
        deployment_file=str(dep),
        mode="uart",
        jlink_serial=None,
        jlink_bin=DEFAULT_JLINK_BIN,
        uart_log=str(good_log),
        expect="SELFTEST: PASS",
        forbid_regex=None,
        timeout_s=DEFAULT_TIMEOUT_S,
    )
    code_ok, _ = run_gate(ok_args, [sys.executable, "-c", "pass"])
    ok_args.uart_log = str(bad_log)
    code_bad, _ = run_gate(ok_args, [sys.executable, "-c", "pass"])
    ok_args.uart_log = str(good_log)
    code_suite_fail, _ = run_gate(ok_args, [sys.executable, "-c", "raise SystemExit(2)"])
    if code_ok != 0 or code_bad != 1 or code_suite_fail != LINE_SPLIT_COUNT:
        msg = f"unexpected gate exit codes: {(code_ok, code_bad, code_suite_fail)!r}"
        raise AssertionError(msg)


def _assert_selftest_executable(tmp_path: Path) -> None:
    """Assert symlink resolution checks ownership and non-writable permissions."""
    exe = tmp_path / "tool.sh"
    exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    exe.chmod(0o755)
    link = tmp_path / "tool-link"
    link.symlink_to(exe)
    if _resolve_trusted_executable(str(link), expected_uid=os.getuid()) != str(exe.resolve()):
        msg = "failed to resolve trusted executable symlink"
        raise AssertionError(msg)
    exe.chmod(0o775)
    try:
        _resolve_trusted_executable(str(link), expected_uid=os.getuid())
    except RuntimeError:
        pass
    else:
        msg = "accepted group-writable executable target"
        raise AssertionError(msg)


def _assert_selftest_gate_errors(tmp_path: Path) -> None:
    """Verify invalid forbid_regex and suite TimeoutExpired fail closed with receipts."""
    bad_rx = verify_uart_capture("BOOT OK", "BOOT OK", "[unclosed")
    if bad_rx["passed"] or "invalid forbid_regex" not in str(bad_rx["reason"]):
        msg = f"malformed forbid_regex was not caught cleanly: {bad_rx}"
        raise AssertionError(msg)

    dep = tmp_path / "gate-err.yml"
    dep.write_text('version: 1\ntargets:\n  ek-ra8d2:\n    probe_serial: "000123456789"\n')
    log = tmp_path / "uart-err.log"
    log.write_text("BOOT OK\n", encoding="utf-8")
    ns = argparse.Namespace(
        board_id="ek-ra8d2",
        deployment_file=str(dep),
        mode="uart",
        jlink_serial=None,
        jlink_bin=DEFAULT_JLINK_BIN,
        uart_log=str(log),
        expect="BOOT OK",
        forbid_regex=None,
        timeout_s=DEFAULT_TIMEOUT_S,
    )
    with patch.object(
        subprocess,
        "run",
        side_effect=subprocess.TimeoutExpired(["suite"], 5),
    ):
        rc, receipt = run_gate(ns, ["suite"], suite_timeout_s=5)
    if rc != SUITE_TIMEOUT_RC or receipt.get("passed") is not False or "suite_error" not in receipt:
        msg = f"suite timeout must return rc={SUITE_TIMEOUT_RC} with receipt: {rc}, {receipt}"
        raise AssertionError(msg)


def _assert_selftest_ra8_probe() -> None:
    """Assert ra8_probe JSON parser and backend dispatch pass valid reads and reject faults."""
    d2 = TARGET_CHECKS["ek-ra8d2"]
    e1 = TARGET_CHECKS["fpb-ra8e1"]
    t1 = TARGET_CHECKS["fpb-ra4t1"]
    ok_samples = (
        (
            d2,
            json.dumps(
                {
                    "status": "PASS",
                    "target": "ra8d2",
                    "vtref_mv": 3300,
                    "dpidr": 0x6BA02477,
                    "cpuid": 0x411FD231,
                    "dhcsr": 0x01150001,
                    "lockup": False,
                    "halted": False,
                    "pnr": "R7KA8D2KFLCAC",
                }
            ),
        ),
        (
            e1,
            json.dumps(
                {
                    "status": "PASS",
                    "target": "ra8e1",
                    "vtref_mv": 3300,
                    "cpuid": 0x410FD232,
                    "dhcsr": 0x00150001,
                    "lockup": False,
                }
            ),
        ),
        (
            t1,
            json.dumps(
                {
                    "status": "PASS",
                    "target": "ra4t1",
                    "cpuid": 0x410FD214,
                    "dhcsr": 0x00140001,
                    "lockup": False,
                }
            ),
        ),
    )
    for spec, sample in ok_samples:
        if not parse_ra8_probe_info_output(sample, spec)["passed"]:
            msg = f"valid ra8_probe JSON sample rejected for {spec.board_id}"
            raise AssertionError(msg)

    bad_samples = (
        json.dumps(
            {
                "status": "PASS",
                "target": "ra8e1",
                "vtref_mv": 3300,
                "cpuid": 0x411FD231,
                "dhcsr": 0x00000001,
                "lockup": False,
            }
        ),
        json.dumps(
            {
                "status": "PASS",
                "target": "ra8d2",
                "vtref_mv": 1800,
                "cpuid": 0x411FD231,
                "dhcsr": 0x00000001,
                "lockup": False,
            }
        ),
        json.dumps(
            {
                "status": "PASS",
                "target": "ra8d2",
                "vtref_mv": 3300,
                "cpuid": 0x411FD231,
                "dhcsr": 0x00080001,
                "lockup": False,
            }
        ),
        json.dumps(
            {
                "status": "FAIL",
                "target": "ra8d2",
                "vtref_mv": 3300,
                "cpuid": 0x411FD231,
                "dhcsr": 0x00000001,
                "lockup": True,
            }
        ),
        "not json",
    )
    for sample in bad_samples:
        if parse_ra8_probe_info_output(sample, d2)["passed"]:
            msg = f"accepted invalid ra8_probe JSON sample: {sample!r}"
            raise AssertionError(msg)

    called_argv: list[list[str]] = []

    def fake_run(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        called_argv.append(argv)
        if argv[0] == "/usr/local/bin/ra8_probe":
            return subprocess.CompletedProcess(argv, 0, ok_samples[0][1] + "\n", "")
        return subprocess.CompletedProcess(
            argv, 0, "VTref=3.300V\nE000ED00 = 411FD231\nE000EDF0 = 01150001\n", ""
        )

    with (
        patch.dict(os.environ, {}, clear=False),
        patch.object(sys.modules[__name__], "_resolve_trusted_executable", side_effect=lambda p: p),
        patch.object(subprocess, "run", side_effect=fake_run),
    ):
        os.environ.pop(PROBE_BACKEND_ENV, None)
        res_native = run_swd_check(d2, "001086567198")
        os.environ[PROBE_BACKEND_ENV] = "jlink"
        res_jlink = run_swd_check(d2, "001086567198")
    if (
        not res_native["passed"]
        or res_native.get("backend") != "ra8_probe"
        or called_argv[0][0] != DEFAULT_RA8_PROBE_BIN
    ):
        msg = f"default backend did not invoke ra8_probe: {res_native}, {called_argv}"
        raise AssertionError(msg)
    if (
        not res_jlink["passed"]
        or res_jlink.get("backend") != "jlink"
        or called_argv[1][0] != DEFAULT_JLINK_BIN
    ):
        msg = f"RA8_PROBE_BACKEND=jlink fallback failed: {res_jlink}, {called_argv}"
        raise AssertionError(msg)


def _run_selftest() -> None:
    """Run all offline self-tests for post_run_check.py."""
    if sorted(TARGET_CHECKS) != ["ek-ra8d2", "fpb-ra4t1", "fpb-ra8e1"]:
        msg = f"unexpected TARGET_CHECKS keys: {sorted(TARGET_CHECKS)}"
        raise AssertionError(msg)
    _assert_selftest_swd()
    _assert_selftest_ra8_probe()
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        _assert_selftest_executable(tmp_path)
        _assert_selftest_bindings(tmp_path)
        _assert_selftest_uart_and_gate(tmp_path)
        _assert_selftest_gate_errors(tmp_path)
    print("post_run_check.py --selftest: PASS")


def _build_parser() -> argparse.ArgumentParser:
    """Construct CLI parser for check, gate, and --selftest."""
    parser = argparse.ArgumentParser(description="Target-specific RA8 HIL post-run checker.")
    parser.add_argument("--selftest", action="store_true", help="Run built-in unit self-tests.")
    sub = parser.add_subparsers(dest="command")
    for name in ("check", "gate"):
        cmd = sub.add_parser(name)
        cmd.add_argument("--board-id", required=True)
        cmd.add_argument("--deployment-file", required=True)
        cmd.add_argument("--mode", choices=("swd", "uart", "both"), default=None)
        cmd.add_argument("--jlink-serial", default=None)
        cmd.add_argument("--probe-bin", default=DEFAULT_RA8_PROBE_BIN)
        cmd.add_argument("--jlink-bin", default=DEFAULT_JLINK_BIN)
        cmd.add_argument("--backend", choices=("ra8_probe", "jlink"), default=None)
        cmd.add_argument("--uart-log", default=None)
        cmd.add_argument("--expect", default=None)
        cmd.add_argument("--forbid-regex", default=None)
        cmd.add_argument("--timeout-s", type=int, default=DEFAULT_TIMEOUT_S)
        cmd.add_argument("--json", action="store_true", dest="json_output")
    return parser


def _print_receipt(receipt: dict[str, object], *, json_output: bool) -> None:
    """Emit structured JSON or concise human summary."""
    if json_output:
        print(json.dumps(receipt, sort_keys=True))
        return
    status = "OK" if receipt.get("passed") else "FAIL"
    print(f"post_run_check: {status} ({receipt.get('board_id')})")


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    suite_cmd: list[str] = []
    if "--" in raw_argv:
        idx = raw_argv.index("--")
        suite_cmd = raw_argv[idx + 1 :]
        raw_argv = raw_argv[:idx]
    args = _build_parser().parse_args(raw_argv)
    if args.selftest:
        _run_selftest()
        return 0
    if args.command == "check":
        try:
            passed, receipt = evaluate_post_run(args)
        except RuntimeError as err:
            _print_receipt(
                {"board_id": args.board_id, "passed": False, "reason": str(err)},
                json_output=args.json_output,
            )
            return 1
        _print_receipt(receipt, json_output=args.json_output)
        return 0 if passed else 1
    if args.command == "gate":
        try:
            exit_code, receipt = run_gate(args, suite_cmd)
        except RuntimeError as err:
            sys.stderr.write(f"error: {err}\n")
            return 1
        _print_receipt(receipt, json_output=args.json_output)
        return exit_code
    sys.stderr.write("post_run_check.py: specify check, gate, or --selftest\n")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
