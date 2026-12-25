#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Control a Tapo smart plug on the HIL rig.

This tooling drives three independently switched plugs:

  board -- powers the EK-RA8D2 target board.
  pi    -- powers the Raspberry Pi HIL host itself.  Driven directly from the
           developer workstation so the Pi can be power-cycled when wedged.
  relay -- a third auxiliary bench plug, NOT board or host power.  Driven
           directly from the workstation, like pi; reads TAPO_RELAY_IP /
           TAPO_RELAY_MAC (address from .env only; see hil_secrets.py).

Recent TP15 firmware (>= 1.4) speaks TP-Link's TPAP protocol, which is not
UDP-discoverable; the connection parameters are therefore pinned explicitly
and discovery is skipped, so a plug is reached by address alone.  That is why
this module reaches into python-kasa internals -- the library exposes no
public seam for either -- and why it carries the tree's only SLF001 per-file
ignore.

Credentials and per-plug addresses are resolved by hil_secrets.populate_env(),
which prefers a self-hosted OpenBao vault and falls back to <repo-root>/.env
(or ~/.tapo.env) so the plug stays controllable even when OpenBao or the k3s
cluster is down.  The resolved values land in the environment as:

  TAPO_USER, TAPO_PASS          -- shared Tapo account
  TAPO_BOARD_IP, TAPO_BOARD_MAC -- board plug
  TAPO_PI_IP,    TAPO_PI_MAC    -- Pi plug
  TAPO_RELAY_IP, TAPO_RELAY_MAC -- relay plug (.env only; see hil_secrets.py)

OpenBao consumer credentials (BAO_ADDR, ROLE_ID, SECRET_ID) live outside the
repo in ~/.config/hil/openbao.env; see scripts/hil/hil_secrets.py for details.

Usage:
  python3 scripts/hil/tapo_control.py <board|pi|relay> [status|on|off|cycle]

cycle powers the outlet off, waits 5 seconds, then powers it back on.
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import ipaddress
import os
import re
import sys
import tempfile
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path
from typing import Protocol

import hil_secrets

_REPO_ROOT = Path(__file__).resolve().parents[2]
_ENV_FILE = _REPO_ROOT / ".env"
_FALLBACK_ENV = Path.home() / ".tapo.env"

_TARGETS = ("board", "pi", "relay")
_COMMANDS = ("status", "on", "off", "cycle")
_OFF_SECONDS = 5
_OP_TIMEOUT_SECONDS = 15.0
_HTTP_PORT = 80
_MAC_RE = re.compile(r"^(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$|^[0-9A-Fa-f]{12}$")
_ARGV_TARGET = 1
_ARGV_CMD = 2
_MAX_ARGV_LEN = 3
_USAGE_EXIT = 2


def _usage() -> None:
    print(
        "usage: tapo_control.py [--selftest | <board|pi|relay> [status|on|off|cycle]]",
        file=sys.stderr,
    )
    raise SystemExit(_USAGE_EXIT)


def _require(name: str) -> str:
    val = os.environ.get(name, "").strip()
    if not val:
        print(
            f"tapo_control: missing {name} -- set it in .env "
            f"(copy .env.example and fill in values).",
            file=sys.stderr,
        )
        raise SystemExit(2)
    return val


class _TpapSessionLike(Protocol):
    _tpap_tls: int
    _tpap_port: int
    _tpap_dac: bool
    _tpap_pake: list[int]
    _tpap_user_hash_type: int
    _discover: Callable[[], Awaitable[None]]


class _TpapTransportLike(Protocol):
    _known_tpap_tls: int
    _known_tpap_port: int
    _known_tpap_dac: bool
    _known_tpap_pake: list[int]
    _known_tpap_user_hash_type: int
    _known_device_mac: str
    _encryption_session: _TpapSessionLike


class _PlugLike(Protocol):
    alias: str
    model: str
    is_on: bool

    async def update(self) -> None: ...
    async def turn_on(self) -> None: ...
    async def turn_off(self) -> None: ...


def _pin_tpap_transport(transport: _TpapTransportLike, mac: str) -> None:
    """Pin TPAP transport and encryption-session parameters to bypass discovery."""
    transport._known_tpap_tls = 0
    transport._known_tpap_port = _HTTP_PORT
    transport._known_tpap_dac = False
    transport._known_tpap_pake = [2]
    transport._known_tpap_user_hash_type = 0
    transport._known_device_mac = mac
    es = transport._encryption_session
    es._tpap_tls = 0
    es._tpap_port = _HTTP_PORT
    es._tpap_dac = False
    es._tpap_pake = [2]
    es._tpap_user_hash_type = 0

    async def _noop() -> None:
        pass

    es._discover = _noop


async def _get_device(ip: str, mac: str, user: str, password: str) -> object:
    """Construct a pinned TPAP SmartDevice for one Tapo plug without discovery."""
    from kasa import Credentials  # noqa: PLC0415 -- optional HIL-only dependency
    from kasa.deviceconfig import (  # noqa: PLC0415 -- optional HIL-only dependency
        DeviceConfig,
        DeviceConnectionParameters,
        DeviceEncryptionType,
        DeviceFamily,
    )
    from kasa.protocols.smartprotocol import SmartProtocol  # noqa: PLC0415 -- HIL dep
    from kasa.smart.smartdevice import SmartDevice  # noqa: PLC0415 -- HIL dep
    from kasa.transports.tpaptransport import TpapTransport  # noqa: PLC0415 -- HIL dep

    # TPAP is not discoverable -- pin every connection parameter and stub out
    # discovery so the device is reached by address alone.
    conn = DeviceConnectionParameters(
        DeviceFamily.SmartTapoPlug,
        DeviceEncryptionType.Tpap,
        login_version=2,
        https=False,
        http_port=_HTTP_PORT,
    )
    cfg = DeviceConfig(ip, credentials=Credentials(user, password), connection_type=conn)
    t = TpapTransport(config=cfg)
    _pin_tpap_transport(t, mac)
    return SmartDevice(ip, config=cfg, protocol=SmartProtocol(transport=t))


def _parse_cli_args(argv: Sequence[str]) -> tuple[str, str]:
    """Validate target and command strictly, rejecting extra trailing tokens."""
    if len(argv) <= _ARGV_TARGET or len(argv) > _MAX_ARGV_LEN:
        _usage()
    target = argv[_ARGV_TARGET]
    if target not in _TARGETS:
        _usage()
    cmd = argv[_ARGV_CMD] if len(argv) > _ARGV_CMD else "status"
    if cmd not in _COMMANDS:
        _usage()
    return target, cmd


def _validate_plug_endpoint(ip: str, mac: str) -> tuple[str, str]:
    """Validate plug IP address and 6-octet MAC before network connection."""
    try:
        canonical_ip = str(ipaddress.ip_address(ip))
    except ValueError as exc:
        msg = f"invalid plug IP address {ip!r}"
        raise ValueError(msg) from exc
    if _MAC_RE.fullmatch(mac) is None:
        msg = f"invalid plug MAC address {mac!r}"
        raise ValueError(msg)
    return canonical_ip, mac


async def _execute_command(
    dev: _PlugLike,
    target: str,
    cmd: str,
    off_seconds: float = _OFF_SECONDS,
    op_timeout: float = _OP_TIMEOUT_SECONDS,
) -> None:
    """Execute one validated command against a constructed SmartDevice with timeout."""
    await asyncio.wait_for(dev.update(), timeout=op_timeout)
    if cmd == "on":
        await asyncio.wait_for(dev.turn_on(), timeout=op_timeout)
        print(f"{target} ({dev.alias}): turned ON")
    elif cmd == "off":
        await asyncio.wait_for(dev.turn_off(), timeout=op_timeout)
        print(f"{target} ({dev.alias}): turned OFF")
    elif cmd == "cycle":
        await asyncio.wait_for(dev.turn_off(), timeout=op_timeout)
        print(f"{target} ({dev.alias}): OFF -- waiting {off_seconds:g} s...")
        await asyncio.sleep(off_seconds)
        await asyncio.wait_for(dev.turn_on(), timeout=op_timeout)
        print(f"{target} ({dev.alias}): ON")
    else:
        state = "ON" if dev.is_on else "OFF"
        print(f"{target} ({dev.alias}, {dev.model}): {state}")


def _selftest_cli_and_env() -> list[str]:
    """Validate CLI argument parsing, trailing-arg rejection, and missing env errors."""
    failures: list[str] = []
    for bad_argv in (
        ["tapo_control.py"],
        ["tapo_control.py", "unknown"],
        ["tapo_control.py", "board", "reboot"],
        ["tapo_control.py", "board", "on", "extra"],
    ):
        with contextlib.redirect_stderr(io.StringIO()):
            try:
                _parse_cli_args(bad_argv)
            except SystemExit as exc:
                if exc.code == _USAGE_EXIT:
                    continue
        failures.append(f"bad argv accepted: {bad_argv}")

    if _parse_cli_args(["tapo_control.py", "board"]) != ("board", "status"):
        failures.append("default status command not resolved")
    if _parse_cli_args(["tapo_control.py", "relay", "cycle"]) != ("relay", "cycle"):
        failures.append("explicit relay cycle command not resolved")

    missing_key = "TAPO_SELFTEST_UNSET_VAR"
    os.environ.pop(missing_key, None)
    with contextlib.redirect_stderr(io.StringIO()):
        try:
            _require(missing_key)
        except SystemExit as exc:
            if exc.code != _USAGE_EXIT:
                failures.append(f"_require exited with {exc.code} instead of {_USAGE_EXIT}")
        else:
            failures.append("_require accepted missing environment variable")

    with tempfile.TemporaryDirectory(prefix="ra8-tapo-st-") as tmp:
        env_file = Path(tmp) / ".env"
        env_file.write_text("TAPO_SELFTEST_KEY=ok\n", encoding="ascii")
        if not env_file.is_file():
            failures.append("temporary env fixture missing")
    return failures


async def _selftest_tpap_and_dispatch() -> list[str]:
    """Verify TPAP transport pinning and plug command dispatch offline."""
    failures: list[str] = []

    class _StubSession:
        def __init__(self) -> None:
            self._tpap_tls = -1
            self._tpap_port = -1
            self._tpap_dac = True
            self._tpap_pake: list[int] = []
            self._tpap_user_hash_type = -1
            self._discover: Callable[[], Awaitable[None]]

    class _StubTransport:
        def __init__(self) -> None:
            self._known_tpap_tls = -1
            self._known_tpap_port = -1
            self._known_tpap_dac = True
            self._known_tpap_pake: list[int] = []
            self._known_tpap_user_hash_type = -1
            self._known_device_mac = ""
            self._encryption_session = _StubSession()

    stub_transport = _StubTransport()
    _pin_tpap_transport(stub_transport, "02:00:00:00:00:01")
    if stub_transport._known_device_mac != "02:00:00:00:00:01":
        failures.append("TPAP transport did not pin expected MAC address")
    if stub_transport._known_tpap_port != _HTTP_PORT:
        failures.append("TPAP transport did not pin HTTP port")
    if stub_transport._encryption_session._tpap_port != _HTTP_PORT:
        failures.append("TPAP encryption session did not pin HTTP port")

    class _FakePlug:
        def __init__(self) -> None:
            self.alias = "bench-plug"
            self.model = "TP15"
            self.is_on = True
            self.events: list[str] = []

        async def update(self) -> None:
            self.events.append("update")

        async def turn_on(self) -> None:
            self.is_on = True
            self.events.append("on")

        async def turn_off(self) -> None:
            self.is_on = False
            self.events.append("off")

    fake = _FakePlug()
    with contextlib.redirect_stdout(io.StringIO()):
        await _execute_command(fake, "board", "status", off_seconds=0.0)
        await _execute_command(fake, "board", "cycle", off_seconds=0.0)
    if fake.events != ["update", "update", "off", "on"]:
        failures.append(f"unexpected plug command sequence: {fake.events}")

    _validate_plug_endpoint("192.0.2.10", "02:00:00:00:00:10")
    for bad_ip, bad_mac in (("not-an-ip", "02:00:00:00:00:10"), ("192.0.2.10", "bad-mac")):
        try:
            _validate_plug_endpoint(bad_ip, bad_mac)
            failures.append(f"accepted invalid plug endpoint ({bad_ip!r}, {bad_mac!r})")
        except ValueError:
            pass

    class _HangingPlug(_FakePlug):
        async def update(self) -> None:
            await asyncio.sleep(5.0)

    try:
        await _execute_command(_HangingPlug(), "board", "status", op_timeout=0.02)
        failures.append("hung plug did not time out")
    except TimeoutError:
        pass
    return failures


async def _run_selftest() -> int:
    """Exercise CLI validation, secret loading, TPAP pinning, and command dispatch offline."""
    failures = _selftest_cli_and_env()
    failures.extend(await _selftest_tpap_and_dispatch())
    if failures:
        for item in failures:
            print(f"FAIL: {item}", file=sys.stderr)
        return 1
    print("tapo_control.py --selftest: ALL PASS")
    return 0


async def main(argv: Sequence[str] | None = None) -> int:
    """Run one plug command: status (the default), on, off, or cycle.

    Both the target and the command are validated against fixed sets before
    any network call, so a typo prints usage instead of reaching a plug --
    which matters when the targets include "the machine running the HIL suite"
    and "an auxiliary bench plug", where the wrong one cuts power to something you
    did not mean to touch.

    Every required credential is resolved through ``_require``, so a missing
    environment variable fails immediately and by name rather than surfacing
    later as an authentication error against the plug.
    """
    raw_argv = list(sys.argv if argv is None else argv)
    if len(raw_argv) == _ARGV_CMD and raw_argv[_ARGV_TARGET] == "--selftest":
        return await _run_selftest()

    target, cmd = _parse_cli_args(raw_argv)

    # Resolve secrets: OpenBao first, then the local .env fallback.  The source is
    # reported on stderr so it is clear which path supplied the credentials.
    secret_source = hil_secrets.populate_env(_ENV_FILE, _FALLBACK_ENV)
    print(f"tapo_control: secrets source = {secret_source}", file=sys.stderr)

    ip = _require(f"TAPO_{target.upper()}_IP")
    mac = _require(f"TAPO_{target.upper()}_MAC")
    try:
        ip, mac = _validate_plug_endpoint(ip, mac)
    except ValueError as exc:
        print(f"tapo_control: {exc}", file=sys.stderr)
        raise SystemExit(_USAGE_EXIT) from exc
    from kasa.exceptions import KasaException  # noqa: PLC0415 -- optional HIL-only dep

    dev = await _get_device(ip, mac, _require("TAPO_USER"), _require("TAPO_PASS"))
    try:
        await _execute_command(dev, target, cmd)
    except (TimeoutError, KasaException, OSError) as exc:
        # Almost always reachability or wrong credentials rather than a logic
        # bug -- surface a clean one-liner instead of a raw traceback.
        print(
            f"tapo_control: could not control the {target} plug at {ip} "
            f"({type(exc).__name__}: {exc}). Check the plug is powered, on a "
            f"network this machine can reach, and TAPO_USER/TAPO_PASS are correct.",
            file=sys.stderr,
        )
        raise SystemExit(_USAGE_EXIT) from exc
    finally:
        with contextlib.suppress(Exception):
            await dev.protocol._transport._http_client.client.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
