#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Enforce local-subnet IPv4 policy rules ahead of Tailscale rule 5270."""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

DEFAULT_ENV = Path("/etc/ra8/tailscale-route-guard.env")
IP_BINS = (Path("/usr/sbin/ip"), Path("/sbin/ip"))
SYSTEMCTL_BINS = (Path("/usr/bin/systemctl"), Path("/bin/systemctl"))
TAILSCALE_BIN = Path("/usr/bin/tailscale")
PRIO_BASE = 5200
PRIO_MAX = 5209
MAX_CIDRS = PRIO_MAX - PRIO_BASE + 1
OWNER_ONLY_MASK = 0o077
CMD_TIMEOUT_SECONDS = 15
MIN_RULE_TOKENS = 6
EXACT_TO_LEN = 3
MIN_QUOTED_LEN = 2
RULE_TABLE = "main"


class ConfigError(ValueError):
    """The route-guard configuration or kernel state is unsafe."""


def _resolve_bin(candidates: tuple[Path, ...], label: str) -> str:
    """Return the first existing fixed system binary path."""
    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    msg = f"required system binary unavailable: {label}"
    raise ConfigError(msg)


def _run(argv: list[str]) -> subprocess.CompletedProcess[str]:
    """Run a fixed-path system utility without a shell."""
    try:
        return subprocess.run(  # noqa: S603 -- validated absolute binary and fixed arguments
            argv,
            text=True,
            capture_output=True,
            check=False,
            timeout=CMD_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        msg = f"command failed ({argv[0]}): {exc}"
        raise ConfigError(msg) from exc


def _strip_quotes(raw: str) -> str:
    """Trim whitespace and one layer of matching quotes from an env value."""
    value = raw.strip()
    if len(value) >= MIN_QUOTED_LEN and value[0] == value[-1] and value[0] in {'"', "'"}:
        return value[1:-1].strip()
    return value


def _parse_cidrs(raw_cidrs: str) -> list[str]:
    """Validate non-empty unique IPv4 host-bit-clean CIDRs within priority capacity."""
    cidrs: list[str] = []
    for token in raw_cidrs.split():
        try:
            network = ipaddress.IPv4Network(token, strict=True)
        except ValueError as exc:
            msg = f"invalid IPv4 CIDR {token!r}: {exc}"
            raise ConfigError(msg) from exc
        canonical = str(network)
        if canonical in cidrs:
            msg = f"duplicate protected CIDR: {canonical}"
            raise ConfigError(msg)
        cidrs.append(canonical)
    if not 1 <= len(cidrs) <= MAX_CIDRS:
        msg = f"PROTECTED_CIDRS must list between 1 and {MAX_CIDRS} networks"
        raise ConfigError(msg)
    return cidrs


def load(path: Path) -> tuple[list[str], bool]:
    """Read and validate an owner-only route-guard environment file."""
    try:
        info = path.lstat()
    except OSError as exc:
        msg = f"cannot inspect {path}: {exc}"
        raise ConfigError(msg) from exc
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_mode & OWNER_ONLY_MASK
    ):
        msg = f"{path} must be a regular caller-owned file with mode 0600 or 0400"
        raise ConfigError(msg)
    raw: dict[str, str] = {}
    try:
        content = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        msg = f"cannot read {path}: {exc}"
        raise ConfigError(msg) from exc
    for line in content.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            key, _, val = stripped.partition("=")
            raw[key.strip()] = _strip_quotes(val)
    cidrs = _parse_cidrs(raw.get("PROTECTED_CIDRS", ""))
    accept_raw = raw.get("ACCEPT_ROUTES", "").lower()
    if accept_raw not in {"true", "false"}:
        msg = "ACCEPT_ROUTES must be 'true' or 'false'"
        raise ConfigError(msg)
    return cidrs, accept_raw == "true"


def parse_managed_rules(output: str) -> list[tuple[int, str, str, tuple[str, ...]]]:
    """Extract all IPv4 policy rules in the managed priority range."""
    managed: list[tuple[int, str, str, tuple[str, ...]]] = []
    for line in output.splitlines():
        prio_text, sep, rest = line.strip().partition(":")
        if not sep or not prio_text.isdigit():
            continue
        prio = int(prio_text)
        if not PRIO_BASE <= prio <= PRIO_MAX:
            continue
        tokens = tuple(rest.split())
        if (
            len(tokens) >= MIN_RULE_TOKENS
            and tokens[:EXACT_TO_LEN] == ("from", "all", "to")
            and tokens[4] == "lookup"
        ):
            try:
                dst = str(ipaddress.IPv4Network(tokens[3], strict=False))
            except ValueError:
                dst = tokens[3]
            managed.append((prio, dst, tokens[5], tokens))
        else:
            managed.append((prio, " ".join(tokens), "", tokens))
    return managed


def plan_rule_ops(
    current: list[tuple[int, str, str, tuple[str, ...]]],
    cidrs: list[str],
) -> tuple[list[tuple[int, str]], list[tuple[int, tuple[str, ...]]]]:
    """Plan additions before deletions so protected CIDRs never drop out of main."""
    desired = [(PRIO_BASE + idx, cidr, RULE_TABLE) for idx, cidr in enumerate(cidrs)]
    desired_set = set(desired)
    current_set = {(prio, dst, table) for prio, dst, table, _ in current}
    adds = [(prio, cidr) for prio, cidr, table in desired if (prio, cidr, table) not in current_set]
    deletes = [
        (prio, tokens)
        for prio, dst, table, tokens in current
        if (prio, dst, table) not in desired_set
    ]
    return adds, deletes


def _current_rules(ip_bin: str) -> list[tuple[int, str, str, tuple[str, ...]]]:
    """Read live IPv4 kernel policy rules in the managed range."""
    proc = _run([ip_bin, "-4", "rule", "show"])
    if proc.returncode != 0:
        msg = f"ip -4 rule show failed: {proc.stderr.strip()}"
        raise ConfigError(msg)
    return parse_managed_rules(proc.stdout)


def _tailscaled_active() -> bool:
    """Return whether tailscaled.service is currently active."""
    systemctl = _resolve_bin(SYSTEMCTL_BINS, "systemctl")
    return _run([systemctl, "is-active", "--quiet", "tailscaled.service"]).returncode == 0


def _read_tailscale_route_all() -> bool:
    """Read Tailscale's active RouteAll (--accept-routes) preference."""
    proc = _run([str(TAILSCALE_BIN), "debug", "prefs"])
    if proc.returncode != 0:
        msg = f"tailscale debug prefs failed: {proc.stderr.strip()}"
        raise ConfigError(msg)
    try:
        prefs = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        msg = f"tailscale debug prefs returned invalid JSON: {exc}"
        raise ConfigError(msg) from exc
    if not isinstance(prefs, dict):
        msg = "tailscale debug prefs returned non-object JSON"
        raise ConfigError(msg)
    return bool(prefs.get("RouteAll"))


def apply_guard(env_path: Path) -> int:
    """Install protected ip rules first, align Tailscale accept-routes, and verify."""
    cidrs, accept_routes = load(env_path)
    ip_bin = _resolve_bin(IP_BINS, "ip")
    adds, deletes = plan_rule_ops(_current_rules(ip_bin), cidrs)
    for prio, cidr in adds:
        proc = _run(
            [
                ip_bin,
                "-4",
                "rule",
                "add",
                "priority",
                str(prio),
                "from",
                "all",
                "to",
                cidr,
                "lookup",
                RULE_TABLE,
            ]
        )
        if proc.returncode != 0:
            msg = f"ip rule add failed for {prio} {cidr}: {proc.stderr.strip()}"
            raise ConfigError(msg)
    for prio, tokens in deletes:
        proc = _run([ip_bin, "-4", "rule", "del", "priority", str(prio), *tokens])
        if proc.returncode != 0:
            msg = f"ip rule del failed for priority {prio}: {proc.stderr.strip()}"
            raise ConfigError(msg)
    if (
        TAILSCALE_BIN.is_file()
        and _tailscaled_active()
        and _read_tailscale_route_all() != accept_routes
    ):
        flag = f"--accept-routes={'true' if accept_routes else 'false'}"
        proc = _run([str(TAILSCALE_BIN), "set", flag])
        if proc.returncode != 0:
            msg = f"tailscale set {flag} failed: {proc.stderr.strip()}"
            raise ConfigError(msg)
    return verify_guard(env_path)


def remove_guard() -> int:
    """Remove every policy rule in the managed 5200..5209 priority window."""
    ip_bin = _resolve_bin(IP_BINS, "ip")
    for prio, tokens in ((item[0], item[3]) for item in _current_rules(ip_bin)):
        proc = _run([ip_bin, "-4", "rule", "del", "priority", str(prio), *tokens])
        if proc.returncode != 0:
            msg = f"ip rule del failed for priority {prio}: {proc.stderr.strip()}"
            raise ConfigError(msg)
    return 0


def verify_guard(env_path: Path) -> int:
    """Verify kernel rules and live Tailscale RouteAll state match configuration."""
    cidrs, accept_routes = load(env_path)
    ip_bin = _resolve_bin(IP_BINS, "ip")
    adds, deletes = plan_rule_ops(_current_rules(ip_bin), cidrs)
    if adds or deletes:
        msg = f"policy rule drift detected: missing={adds}, stale={deletes}"
        raise ConfigError(msg)
    if TAILSCALE_BIN.is_file() and _tailscaled_active():
        actual = _read_tailscale_route_all()
        if actual != accept_routes:
            msg = f"Tailscale RouteAll={actual}, expected {accept_routes}"
            raise ConfigError(msg)
    return 0


def _selftest_config_validation(tmp: Path) -> list[str]:
    """Exercise permissions, CIDR normalization, and bad-input rejection."""
    failures: list[str] = []
    env_file = tmp / "guard.env"
    env_file.write_text(
        'PROTECTED_CIDRS="198.51.100.0/24 203.0.113.0/24"\nACCEPT_ROUTES=true\n',
        encoding="utf-8",
    )
    env_file.chmod(0o600)
    if load(env_file) != (["198.51.100.0/24", "203.0.113.0/24"], True):
        failures.append("valid 0600 config did not load cleanly")
    env_file.chmod(0o644)
    try:
        load(env_file)
        failures.append("group/world-readable env file was accepted")
    except ConfigError:
        pass
    env_file.chmod(0o600)
    for bad in (
        "PROTECTED_CIDRS=198.51.100.5/24\nACCEPT_ROUTES=true\n",
        "PROTECTED_CIDRS=fe80::/64\nACCEPT_ROUTES=true\n",
    ):
        env_file.write_text(bad, encoding="utf-8")
        try:
            load(env_file)
            failures.append(f"invalid CIDR accepted: {bad.strip()}")
        except ConfigError:
            pass
    return failures


def selftest() -> int:
    """Verify offline config checks, ip-rule parsing, and add-before-delete ordering."""
    with tempfile.TemporaryDirectory() as raw:
        failures = _selftest_config_validation(Path(raw))
    sample = (
        "0:\tfrom all lookup local\n"
        "5200:\tfrom all to 198.51.100.0/24 lookup main\n"
        "5201:\tfrom all to 203.0.113.1 lookup main\n"
        "5270:\tfrom all lookup 52\n"
        "32766:\tfrom all lookup main\n"
    )
    parsed = parse_managed_rules(sample)
    if [(p, d, t) for p, d, t, _ in parsed] != [
        (PRIO_BASE, "198.51.100.0/24", "main"),
        (PRIO_BASE + 1, "203.0.113.1/32", "main"),
    ]:
        failures.append(f"unexpected parse_managed_rules output: {parsed!r}")
    adds, deletes = plan_rule_ops(parsed, ["198.51.100.0/24", "203.0.113.0/24"])
    if (
        adds != [(PRIO_BASE + 1, "203.0.113.0/24")]
        or len(deletes) != 1
        or deletes[0][0] != PRIO_BASE + 1
    ):
        failures.append(f"unexpected plan_rule_ops diff: adds={adds!r}, deletes={deletes!r}")
    converged_adds, converged_deletes = plan_rule_ops(parsed, ["198.51.100.0/24", "203.0.113.1/32"])
    if converged_adds or converged_deletes:
        failures.append("converged state produced non-empty diff")
    for failure in failures:
        print(f"selftest: {failure}", file=sys.stderr)
    with patch.object(
        subprocess,
        "run",
        side_effect=subprocess.TimeoutExpired(["/sbin/ip"], CMD_TIMEOUT_SECONDS),
    ):
        try:
            _run(["/sbin/ip", "-4", "rule", "show"])
            failures.append("_run timeout must raise ConfigError")
        except ConfigError:
            pass
    bad_prefs = subprocess.CompletedProcess([str(TAILSCALE_BIN)], 0, "not-json", "")
    with patch.object(subprocess, "run", return_value=bad_prefs):
        try:
            _read_tailscale_route_all()
            failures.append("invalid tailscale prefs JSON must raise ConfigError")
        except ConfigError:
            pass
    if failures:
        return 1
    print("tailscale_route_guard.py --selftest: PASS")
    return 0


def main() -> int:
    """Validate, apply, remove, or verify local-subnet Tailscale policy routing."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", nargs="?", choices=["check", "apply", "remove", "verify"])
    parser.add_argument("--env", type=Path, default=DEFAULT_ENV)
    parser.add_argument("--selftest", action="store_true")
    args = parser.parse_args()
    if args.selftest:
        return selftest()
    if args.command is None:
        parser.error("a command or --selftest is required")
    try:
        if args.command == "check":
            load(args.env)
            return 0
        if args.command == "apply":
            return apply_guard(args.env)
        if args.command == "remove":
            return remove_guard()
        return verify_guard(args.env)
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
