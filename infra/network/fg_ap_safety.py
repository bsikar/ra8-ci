#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Pure AP command, PSK, and transcript safety boundaries."""

from __future__ import annotations

import argparse
import re
import shlex
import sys

AP_STATUS_MARKER = "__RA8_AP_RC__"
ASCII_CONTROL_LIMIT = 32
ASCII_DELETE = 127
PRINTABLE_ASCII_MAX = 126
WPA2_PSK_MIN = 8
WPA2_PSK_MAX = 63
AP_SETUP_COMMANDS = (
    "uci set wireless.radio1.channel='6'",
    "uci set wireless.radio1.htmode='HT20'",
    "uci set wireless.radio1.disabled='0'",
    "uci delete wireless.bench",
    "uci set wireless.bench='wifi-iface'",
    "uci set wireless.bench.device='radio1'",
    "uci set wireless.bench.mode='ap'",
    "uci set wireless.bench.network='lan'",
    "uci set wireless.bench.ssid='ra8-bench'",
    "uci set wireless.bench.encryption='psk2'",
    "uci set wireless.iot_5g.disabled='1'",
    "uci set wireless.iot_2g.disabled='1'",
    "uci set wireless.guest_5g.disabled='1'",
    "uci set wireless.guest_2g.disabled='1'",
    "uci set dhcp.lan.ignore='1'",
    "uci set dhcp.lan.dhcpv4='disabled'",
    "uci set dhcp.lan.dhcpv6='disabled'",
    "uci set dhcp.lan.ra='disabled'",
)


def mask_secrets(text: str, secrets: list[str]) -> str:
    """Mask unique non-empty credentials longest-first so prefixes cannot leak suffixes."""
    for secret in sorted({item for item in secrets if item}, key=len, reverse=True):
        text = text.replace(secret, "<REDACTED>")
    return text


def uci_assignment(option: str, value: str) -> str:
    """Return one shell-safe UCI assignment with printable 7-bit ASCII only."""
    if option != "wireless.bench.key":
        raise ValueError
    if any(ord(char) < ASCII_CONTROL_LIMIT or ord(char) > PRINTABLE_ASCII_MAX for char in value):
        raise ValueError
    return f"uci set {option}={shlex.quote(value)}"


def validate_wpa2_psk(value: str) -> str:
    """Accept exactly a printable 8..63-byte WPA2 passphrase."""
    if not WPA2_PSK_MIN <= len(value) <= WPA2_PSK_MAX:
        raise ValueError
    if any(ord(char) < ASCII_CONTROL_LIMIT or ord(char) > PRINTABLE_ASCII_MAX for char in value):
        raise ValueError
    return value


def checked_command(command: str) -> str:
    """Append one fixed exit-status marker to a single-line AP shell command."""
    if not command.strip() or any(
        ord(char) < ASCII_CONTROL_LIMIT or ord(char) == ASCII_DELETE for char in command
    ):
        raise ValueError
    return f"{command}; _ra8_rc=$?; printf '\\n{AP_STATUS_MARKER}%d\\n' \"$_ra8_rc\""


def status_succeeded(output: str) -> bool:
    """Accept exactly one zero exit-status marker in AP output."""
    return re.findall(rf"{AP_STATUS_MARKER}([0-9]+)", output) == ["0"]


def _selftest_uci_and_psk() -> list[str]:
    """Verify UCI quoting and WPA2 PSK length/character validation."""
    failures: list[str] = []
    if uci_assignment("wireless.bench.key", "p a$s") != "uci set wireless.bench.key='p a$s'":
        failures.append("uci_assignment shell quoting drifted")
    for opt, val, label in (
        ("wireless.other.key", "goodpass1", "disallowed option"),
        ("wireless.bench.key", "bad\nkey", "newline control byte"),
        ("wireless.bench.key", "bad\x80key", "non-ASCII byte"),
    ):
        try:
            uci_assignment(opt, val)
        except ValueError:
            pass
        else:
            failures.append(f"uci_assignment accepted {label}")
    if validate_wpa2_psk("a" * WPA2_PSK_MIN) != "a" * WPA2_PSK_MIN:
        failures.append("validate_wpa2_psk rejected valid 8-char PSK")
    bad_psks = (
        "a" * (WPA2_PSK_MIN - 1),
        "a" * (WPA2_PSK_MAX + 1),
        "bad\x7fpsk1",
        "bad\x80psk1",
    )
    for bad_psk in bad_psks:
        try:
            validate_wpa2_psk(bad_psk)
        except ValueError:
            pass
        else:
            failures.append(f"validate_wpa2_psk accepted invalid PSK {bad_psk!r}")
    return failures


def _selftest() -> list[str]:
    """Verify AP secret masking, UCI quoting, WPA2 PSK bounds, and exit markers."""
    failures = _selftest_uci_and_psk()
    if mask_secrets("tok=abc123 and abc", ["", "abc", "abc123"]) != "tok=<REDACTED> and <REDACTED>":
        failures.append("mask_secrets failed longest-first or empty-secret guard")
    if AP_STATUS_MARKER not in checked_command("uci show"):
        failures.append("checked_command omitted exit-status marker")
    for bad_cmd in ("", "   ", "uci show\nid"):
        try:
            checked_command(bad_cmd)
        except ValueError:
            pass
        else:
            failures.append(f"checked_command accepted unsafe command {bad_cmd!r}")
    if not status_succeeded(f"ok\n{AP_STATUS_MARKER}0\n"):
        failures.append("status_succeeded rejected clean zero marker")
    if status_succeeded(f"{AP_STATUS_MARKER}0\n{AP_STATUS_MARKER}0\n") or status_succeeded(
        f"{AP_STATUS_MARKER}1\n"
    ):
        failures.append("status_succeeded accepted duplicate or nonzero marker")
    return failures


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint supporting deterministic offline --selftest execution."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--selftest", action="store_true", help="run AP safety boundary self-tests")
    args = parser.parse_args(argv)
    if not args.selftest:
        parser.error("use --selftest (or import this helper module)")
    failures = _selftest()
    if failures:
        for failure in failures:
            print(f"fg_ap_safety: {failure}", file=sys.stderr)
        return 1
    print("fg_ap_safety.py --selftest: ALL PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
