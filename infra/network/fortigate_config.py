# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Offline loading, rendering, and validation for the FortiGate declaration."""

from __future__ import annotations

import argparse
import ipaddress
import os
import re
import shlex
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

EXAMPLE_CONF = Path(__file__).with_name("fortigate-bench.example.conf")
PRIVATE_CONF_ENV = "RA8_FORTIGATE_CONF"
DEFAULT_CONF = EXAMPLE_CONF


def private_config_path() -> Path | None:
    """Return the operator-selected private declaration path, if configured."""
    configured = os.environ.get(PRIVATE_CONF_ENV, "").strip()
    return Path(configured).expanduser() if configured else None


MIN_CONFIG_COMMANDS = 120
MIN_CONFIG_BLOCKS = 10
EXPECTED_RESERVATION_COUNT = 3
MAX_LAN_NAME_LENGTH = 35
EDIT_TOKEN_COUNT = 2
CONFIG_MIN_TOKEN_COUNT = 2
SET_MIN_TOKEN_COUNT = 3
COMMAND_TOKEN_COUNT = 1
ASCII_CTRL_MIN = 32
ASCII_DEL = 127
MAC_ADDRESS_RE = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$")
ZERO_MAC = "00:00:00:00:00:00"
BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"
BROADCAST_IPV4 = ipaddress.IPv4Address("255.255.255.255")
AP_RESERVED_IP = "192.0.2.10"
AP_RESERVED_MAC = "02:00:00:00:00:10"
STAR_RESERVED_IP = "192.0.2.101"
STAR_RESERVED_MAC = "02:00:00:00:00:11"
CAM_RESERVED_IP = "198.51.100.102"
CAM_RESERVED_MAC = "02:00:00:00:00:12"
EXPECTED_RESERVATIONS = (
    ("AP", "1", "1", AP_RESERVED_IP, AP_RESERVED_MAC, "example-ap"),
    ("client", "1", "2", STAR_RESERVED_IP, STAR_RESERVED_MAC, "example-client"),
    ("camera", "3", "1", CAM_RESERVED_IP, CAM_RESERVED_MAC, "example-camera"),
)


@dataclass
class ConfigFrame:
    """Track one nested FortiOS config block while linting."""

    name: str
    edit: str | None = None
    fields: dict[str, str] = field(default_factory=dict)
    seen_edits: set[str] = field(default_factory=set)
    parent_config: str = ""
    parent_edit: str = ""


@dataclass
class ConfigLintState:
    """Collect parser state and findings for one FortiOS declaration."""

    errors: list[str] = field(default_factory=list)
    stack: list[ConfigFrame] = field(default_factory=list)
    reservations: list[dict[str, str]] = field(default_factory=list)
    config_count: int = 0


def _has_console_control_char(line: str) -> bool:
    """Return True if line contains disallowed ASCII control or non-ASCII bytes."""
    return any(
        (ord(ch) < ASCII_CTRL_MIN and ch != "\t") or ord(ch) >= ASCII_DEL for ch in line
    )


def load_config_lines(path: Path) -> list[str]:
    """Load replayable commands from a FortiOS declaration.

    Blank lines and full-line comments are documentation and are never sent to
    the console. ASCII decoding is deliberate: the repository accepts only
    7-bit source, and rejecting control bytes keeps dry-run and live serial
    replay byte-for-byte safe.
    """
    text = path.read_text(encoding="ascii")
    lines: list[str] = []
    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        if _has_console_control_char(raw_line):
            msg = f"{path}:{line_number}: disallowed control character in FortiOS declaration"
            raise ValueError(msg)
        if raw_line.strip() and not raw_line.lstrip().startswith("#"):
            lines.append(raw_line.rstrip())
    return lines


def render_config_lines(lines: list[str], lan: str) -> list[str]:
    """Render declaration commands for the detected primary LAN name."""
    allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"
    if not lan or len(lan) > MAX_LAN_NAME_LENGTH or any(char not in allowed for char in lan):
        message = f"invalid FortiOS interface name {lan!r}"
        raise ValueError(message)
    if lan == "internal":
        return list(lines)
    return [line.replace('"internal"', f'"{lan}"') for line in lines]


def _lint_edit(state: ConfigLintState, tokens: list[str], line_number: int) -> None:
    """Validate and open one edit context."""
    if not state.stack:
        state.errors.append(f"line {line_number}: edit outside a config block")
        return
    if len(tokens) != EDIT_TOKEN_COUNT or not tokens[1]:
        state.errors.append(f"line {line_number}: edit requires exactly one non-empty key")
        return
    frame = state.stack[-1]
    if frame.edit is not None:
        state.errors.append(
            f"line {line_number}: edit {tokens[1]!r} opened before "
            f"edit {frame.edit!r} was closed with next"
        )
        return
    if tokens[1] in frame.seen_edits:
        state.errors.append(
            f"line {line_number}: duplicate edit {tokens[1]!r} in config {frame.name}"
        )
    frame.seen_edits.add(tokens[1])
    frame.edit = tokens[1]
    frame.fields = {}


def _lint_set(state: ConfigLintState, tokens: list[str], line_number: int) -> None:
    """Validate a set command and retain reservation fields."""
    if not state.stack:
        state.errors.append(f"line {line_number}: set outside a config block")
        return
    if len(tokens) < SET_MIN_TOKEN_COUNT or not tokens[1]:
        state.errors.append(f"line {line_number}: set requires a non-empty key and value")
        return
    frame = state.stack[-1]
    if frame.name != "reserved-address":
        return
    if frame.edit is None:
        state.errors.append(f"line {line_number}: reserved-address set requires an open edit")
        return
    key = tokens[1]
    if key in frame.fields:
        state.errors.append(
            f"line {line_number}: reservation edit {frame.edit!r} sets {key!r} more than once"
        )
    frame.fields[key] = " ".join(tokens[2:])


def _lint_next(state: ConfigLintState, tokens: list[str], line_number: int) -> None:
    """Validate and close one edit context."""
    if len(tokens) != COMMAND_TOKEN_COUNT:
        state.errors.append(f"line {line_number}: next accepts no arguments")
        return
    if not state.stack or state.stack[-1].edit is None:
        state.errors.append(f"line {line_number}: next without an open edit")
        return
    frame = state.stack[-1]
    if frame.name == "reserved-address":
        state.reservations.append(
            {
                "edit": frame.edit,
                "parent_config": frame.parent_config,
                "parent_edit": frame.parent_edit,
                **frame.fields,
            }
        )
    frame.edit = None
    frame.fields = {}


def _lint_end(state: ConfigLintState, tokens: list[str], line_number: int) -> None:
    """Validate and close one config block."""
    if len(tokens) != COMMAND_TOKEN_COUNT:
        state.errors.append(f"line {line_number}: end accepts no arguments")
        return
    if not state.stack:
        state.errors.append(f"line {line_number}: end without an open config block")
        return
    frame = state.stack.pop()
    if frame.edit is not None:
        state.errors.append(
            f"line {line_number}: config {frame.name} ended before "
            f"edit {frame.edit!r} was closed with next"
        )


def _lint_command(state: ConfigLintState, tokens: list[str], line_number: int) -> None:
    """Dispatch one tokenized FortiOS declaration command."""
    command = tokens[0]
    if command == "config":
        name = " ".join(tokens[1:]).strip()
        if len(tokens) < CONFIG_MIN_TOKEN_COUNT or not name:
            state.errors.append(f"line {line_number}: config requires a non-empty block name")
            return
        parent = state.stack[-1] if state.stack else None
        state.stack.append(
            ConfigFrame(
                name=name,
                parent_config=parent.name if parent else "",
                parent_edit=parent.edit if parent and parent.edit else "",
            )
        )
        state.config_count += 1
    elif command == "edit":
        _lint_edit(state, tokens, line_number)
    elif command == "set":
        _lint_set(state, tokens, line_number)
    elif command == "next":
        _lint_next(state, tokens, line_number)
    elif command == "end":
        _lint_end(state, tokens, line_number)
    else:
        state.errors.append(f"line {line_number}: unsupported replay command {command!r}")


def _lint_structure(lines: list[str]) -> ConfigLintState:
    """Parse structural commands and collect reservation records."""
    state = ConfigLintState()
    for line_number, line in enumerate(lines, start=1):
        if _has_console_control_char(line):
            state.errors.append(f"line {line_number}: disallowed control character in replay line")
            continue
        try:
            tokens = shlex.split(line, comments=False, posix=True)
        except ValueError as exc:
            state.errors.append(f"line {line_number}: cannot parse {line!r}: {exc}")
            continue
        if not tokens:
            state.errors.append(f"line {line_number}: empty command reached replay stream")
            continue
        _lint_command(state, tokens, line_number)
    if state.stack:
        names = ", ".join(frame.name for frame in state.stack)
        state.errors.append(f"unclosed config block(s): {names}")
    return state


def _validate_reservation_ip(edit: str, ip: str) -> str | None:
    """Validate one unicast host IPv4 address for a DHCP reservation."""
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return f"reserved-address edit {edit!r} has invalid IPv4 {ip!r}"
    if addr.is_unspecified or addr.is_multicast or addr.is_loopback or addr == BROADCAST_IPV4:
        return f"reserved-address edit {edit!r} has non-host IPv4 {ip!r}"
    return None


def _validate_reservation_mac(edit: str, mac: str) -> str | None:
    """Validate one unicast non-zero MAC address for a DHCP reservation."""
    if not MAC_ADDRESS_RE.fullmatch(mac):
        return f"reserved-address edit {edit!r} has invalid MAC {mac!r}"
    if mac in {ZERO_MAC, BROADCAST_MAC} or (int(mac[:2], 16) & 1) != 0:
        return f"reserved-address edit {edit!r} has non-unicast MAC {mac!r}"
    return None


def _reservation_inventory_errors(reservations: list[dict[str, str]]) -> list[str]:
    """Reject incomplete, non-unicast, duplicate, and transient-client reservations."""
    errors: list[str] = []
    seen_ips: dict[str, str] = {}
    seen_macs: dict[str, str] = {}
    for reservation in reservations:
        edit = reservation["edit"]
        ip = reservation.get("ip", "")
        mac = reservation.get("mac", "").lower()
        if not ip or not mac:
            errors.append(f"reserved-address edit {edit!r} must set both ip and mac")
            continue
        ip_err = _validate_reservation_ip(edit, ip)
        if ip_err is not None:
            errors.append(ip_err)
        mac_err = _validate_reservation_mac(edit, mac)
        if mac_err is not None:
            errors.append(mac_err)
        if ip in seen_ips:
            errors.append(
                f"reserved address {ip} is duplicated by edits {seen_ips[ip]!r} and {edit!r}"
            )
        else:
            seen_ips[ip] = edit
        if mac in seen_macs:
            errors.append(
                f"reserved MAC {mac} is duplicated by edits {seen_macs[mac]!r} and {edit!r}"
            )
        else:
            seen_macs[mac] = edit
    return errors


def example_reservation_errors(lines: list[str]) -> list[str]:
    """Check that the safe fixture retains its exact placeholder reservations."""
    reservations = _lint_structure(lines).reservations
    errors: list[str] = []
    for (
        label,
        server_edit,
        reservation_edit,
        expected_ip,
        expected_mac,
        description,
    ) in EXPECTED_RESERVATIONS:
        matches = [
            item
            for item in reservations
            if item.get("ip") == expected_ip
            and item.get("mac", "").lower() == expected_mac
            and item.get("description") == description
            and item.get("parent_config") == "system dhcp server"
            and item.get("parent_edit") == server_edit
            and item.get("edit") == reservation_edit
        ]
        if len(matches) != 1:
            errors.append(
                f"{label} reservation must occur exactly once as "
                f"DHCP server {server_edit} reservation {reservation_edit}, "
                f"{expected_mac} -> {expected_ip}, description {description!r}; "
                f"found {len(matches)}"
            )
    if len(reservations) != len(EXPECTED_RESERVATIONS):
        errors.append(
            f"reservation inventory contains {len(reservations)} entries; "
            f"expected exactly {len(EXPECTED_RESERVATIONS)}"
        )
    return errors


def config_lint_errors(lines: list[str]) -> list[str]:
    """Return structural and inventory errors in a replay stream."""
    state = _lint_structure(lines)
    errors = list(state.errors)
    if len(lines) < MIN_CONFIG_COMMANDS:
        errors.append(
            f"non-vacuity: only {len(lines)} replay commands; expected at least "
            f"{MIN_CONFIG_COMMANDS}"
        )
    if state.config_count < MIN_CONFIG_BLOCKS:
        errors.append(
            f"non-vacuity: only {state.config_count} config blocks; expected at least "
            f"{MIN_CONFIG_BLOCKS}"
        )
    errors.extend(_reservation_inventory_errors(state.reservations))
    if len(state.reservations) != EXPECTED_RESERVATION_COUNT:
        errors.append(
            f"reservation inventory contains {len(state.reservations)} entries; "
            f"expected exactly {EXPECTED_RESERVATION_COUNT}"
        )
    return errors


def require_valid_config(lines: list[str], source: Path) -> None:
    """Raise ValueError when a rendered declaration cannot be replayed safely."""
    errors = config_lint_errors(lines)
    if errors:
        details = "\n".join(f"  - {error}" for error in errors)
        message = f"{source}: FortiOS declaration is invalid:\n{details}"
        raise ValueError(message)


def read_valid_config(path: Path, lan: str = "internal") -> list[str]:
    """Load, render, and validate the command stream used by live replay."""
    lines = render_config_lines(load_config_lines(path), lan)
    require_valid_config(lines, path)
    return lines


def _selftest_edge_cases() -> list[str]:
    """Verify console control-byte rejection, empty tokens, and non-unicast reservations."""
    failures: list[str] = []
    with tempfile.TemporaryDirectory(prefix="ra8-fg-cfg-") as scratch:
        for ch, label in (("\x03", "Ctrl-C"), ("\x1b", "ESC"), ("\x00", "NUL"), ("\x7f", "DEL")):
            bad_file = Path(scratch) / f"bad-{ord(ch)}.conf"
            bad_file.write_text(
                f"config system global\nset hostname a{ch}b\nend\n", encoding="ascii"
            )
            try:
                load_config_lines(bad_file)
            except ValueError:
                pass
            else:
                failures.append(f"load_config_lines accepted {label} control byte")

    edge_struct = _lint_structure(
        [
            "config system global\x1b",
            'config ""',
            "config reserved-address",
            'edit ""',
            'set "" val',
            "set ip 192.0.2.10",
            "next extra",
            "end extra",
            "end",
            "bogus cmd",
        ]
    ).errors
    expected_needles = (
        "disallowed control character",
        "non-empty block name",
        "non-empty key",
        "reserved-address set requires an open edit",
        "next accepts no arguments",
        "end accepts no arguments",
        "unsupported replay command",
    )
    failures.extend(
        f"_lint_structure missed {needle!r}: {edge_struct}"
        for needle in expected_needles
        if not any(needle in err for err in edge_struct)
    )

    unspec_ip = str(ipaddress.IPv4Address(0))
    bad_net = _reservation_inventory_errors(
        [
            {"edit": "1", "ip": unspec_ip, "mac": ZERO_MAC},
            {"edit": "2", "ip": str(BROADCAST_IPV4), "mac": BROADCAST_MAC},
            {"edit": "3", "ip": "224.0.0.1", "mac": "01:00:5e:00:00:01"},
            {"edit": "4", "ip": "127.0.0.1", "mac": "02:00:00:00:00:aa"},
            {"edit": "5", "ip": "192.0.2.50", "mac": "02:00:00:00:00:AA"},
        ]
    )
    expected_non_host_ips = 4
    expected_non_unicast_macs = 3
    if sum("non-host IPv4" in err for err in bad_net) != expected_non_host_ips:
        failures.append(f"expected {expected_non_host_ips} non-host IPv4 findings, got: {bad_net}")
    if sum("non-unicast MAC" in err for err in bad_net) != expected_non_unicast_macs:
        failures.append(
            f"expected {expected_non_unicast_macs} non-unicast MAC findings, got: {bad_net}"
        )
    if not any("reserved MAC 02:00:00:00:00:aa is duplicated" in err for err in bad_net):
        failures.append(f"case-insensitive duplicate MAC missed: {bad_net}")
    return failures


def _selftest() -> list[str]:
    """Verify example config validation, rendering, and IP/MAC/structure guards."""
    failures: list[str] = []
    lines = read_valid_config(EXAMPLE_CONF)
    failures.extend(example_reservation_errors(lines))
    rendered = render_config_lines(lines, "lan1")
    if not any('"lan1"' in line for line in rendered):
        failures.append("render_config_lines did not substitute primary LAN name")
    max_lan = "a" * MAX_LAN_NAME_LENGTH
    if not any(f'"{max_lan}"' in line for line in render_config_lines(lines, max_lan)):
        failures.append("render_config_lines rejected max-length interface name")
    for bad_lan in ("", "bad/name", "a b", 'bad"q', "a" * (MAX_LAN_NAME_LENGTH + 1)):
        try:
            render_config_lines(lines, bad_lan)
        except ValueError:
            pass
        else:
            failures.append(f"render_config_lines accepted invalid interface {bad_lan!r}")

    bad_res = _reservation_inventory_errors(
        [
            {"edit": "1", "ip": "192.0.2.999", "mac": "02:00:00:00:00:gg"},
            {"edit": "2", "ip": "192.0.2.10", "mac": "02:00:00:00:00:10"},
            {"edit": "3", "ip": "192.0.2.10", "mac": "02:00:00:00:00:10"},
        ]
    )
    failures.extend(
        f"_reservation_inventory_errors missed {needle!r}: {bad_res}"
        for needle in ("invalid IPv4", "invalid MAC", "is duplicated by edits", "reserved MAC")
        if not any(needle in err for err in bad_res)
    )

    bad_struct = _lint_structure(['config system global', 'set host "unclosed', 'edit 1']).errors
    if not any("cannot parse" in err for err in bad_struct) or not any(
        "unclosed config block" in err for err in bad_struct
    ):
        failures.append(f"_lint_structure missed quote/unclosed errors: {bad_struct}")
    failures.extend(_selftest_edge_cases())
    return failures


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint supporting deterministic offline --selftest execution."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--selftest",
        action="store_true",
        help="run FortiGate declaration linting and validation self-tests",
    )
    args = parser.parse_args(argv)
    if not args.selftest:
        parser.error("use --selftest (or import this helper module)")
    failures = _selftest()
    if failures:
        for failure in failures:
            print(f"fortigate_config: {failure}", file=sys.stderr)
        return 1
    print("fortigate_config.py --selftest: ALL PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
