#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Runtime unit tests for ``infra/ansible/roles/dev_box/files/ra8-hil-privileged.py``.

Exercises policy schema & digest validation, symlink/ownership/mode refusals,
USB power & sysfs authorization validation, transactional rollback journaling,
signal-deferred cycle recovery, mocked ``ip``/``uhubctl`` dispatch, and CLI
subcommand routing without requiring root privileges or live bench hardware.

Run::

    python3 -B scripts/checks/test_hil_privileged.py
    python3 -B scripts/checks/test_hil_privileged.py --selftest
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[2]
HELPER_PATH = (
    REPO_ROOT / "infra" / "ansible" / "roles" / "dev_box" / "files" / "ra8-hil-privileged.py"
)


def _load_helper() -> ModuleType:
    """Import ``ra8-hil-privileged.py`` by file path without mutating it."""
    spec = importlib.util.spec_from_file_location("ra8_hil_privileged", HELPER_PATH)
    if spec is None or spec.loader is None:
        msg = f"cannot load privileged helper from {HELPER_PATH}"
        raise RuntimeError(msg)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


MOD = _load_helper()


def _make_policy(**overrides: object) -> dict[str, object]:
    """Build a canonical, digest-signed test policy."""
    policy: dict[str, object] = {
        "board_iface": "enp3s0",
        "mac": "02:11:22:33:44:55",
        "phc_index": 1,
        "sysfs_device": "/sys/devices/pci0000:00/0000:00:1c.0/0000:03:00.0",
        "test_address": "10.220.42.1/24",
        "version": 1,
    }
    policy.update(overrides)
    if "declaration_sha256" not in overrides:
        policy["declaration_sha256"] = hashlib.sha256(MOD._canonical_policy(policy)).hexdigest()
    return policy


class _RecordingCycleOps:
    """Deterministic in-memory cycle backend testing rollback journal invariants."""

    def __init__(self, *, fail_on_off: bool = False) -> None:
        self.fail_on_off = fail_on_off
        self.events: list[str] = []
        self.saved_states: list[dict[str, object]] = []
        self.applied: list[object] = []

    def save(self, path: Path, state: dict[str, object]) -> None:
        self.events.append(f"save:{path.name}")
        self.saved_states.append(dict(state))
        path.write_text(json.dumps(state), encoding="utf-8")

    def apply(self, action: object) -> None:
        self.applied.append(action)
        kind = getattr(action, "kind", "")
        restoring = getattr(action, "restoring", False)
        self.events.append(f"apply:{kind}:{'restore' if restoring else 'off'}")
        if self.fail_on_off and not restoring:
            MOD._fail("simulated off failure")

    def pause(self) -> None:
        self.events.append("pause")

    def clear(self, path: Path) -> None:
        self.events.append(f"clear:{path.name}")
        path.unlink(missing_ok=True)


class TestPolicyValidation(unittest.TestCase):
    """Validate strict policy schema, digest binding, and file-loading guards."""

    def test_valid_policy_passes(self) -> None:
        """A canonical signed policy passes strict validation."""
        policy = _make_policy()
        self.assertEqual(MOD._strict_policy(policy), policy)

    def test_tampered_digest_rejected(self) -> None:
        """Modifying any signed field without updating declaration_sha256 fails closed."""
        policy = _make_policy()
        policy["board_iface"] = "eth9"
        with self.assertRaises(MOD.PolicyError):
            MOD._strict_policy(policy)

    def test_virtual_sysfs_device_rejected(self) -> None:
        """Virtual devices under /sys/devices/virtual/ are never accepted."""
        policy = _make_policy(sysfs_device="/sys/devices/virtual/net/veth0")
        with self.assertRaises(MOD.PolicyError):
            MOD._strict_policy(policy)

    def test_invalid_schema_fields_rejected(self) -> None:
        """Extra keys, bad version, bad MAC, bad interface, and bad PHC fail closed."""
        bad_cases = (
            {**_make_policy(), "extra": 1},
            _make_policy(version=2),
            _make_policy(mac="ZZ:11:22:33:44:55"),
            _make_policy(board_iface="1bad"),
            _make_policy(phc_index=-1),
            _make_policy(test_address="8.8.8.1/24"),
            _make_policy(test_address="127.0.0.1/24"),
            _make_policy(test_address="10.220.42.0/24"),
            _make_policy(test_address="10.220.42.1/16"),
        )
        for bad in bad_cases:
            with self.assertRaises(MOD.PolicyError):
                MOD._strict_policy(bad)

    def test_load_policy_refuses_symlink_and_wrong_owner_or_mode(self) -> None:
        """Policy loader refuses symlinks, non-root UID, bad mode, and oversized files."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            real = base / "policy.json"
            policy = _make_policy()
            real.write_text(json.dumps(policy), encoding="utf-8")
            real.chmod(0o644)

            link = base / "link.json"
            link.symlink_to(real)
            with self.assertRaises(MOD.PolicyError):
                MOD._load_policy(link)

            fake_bad_uid = SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=1000)
            with (
                patch.object(os, "fstat", return_value=fake_bad_uid),
                self.assertRaises(MOD.PolicyError),
            ):
                MOD._load_policy(real)

            fake_bad_mode = SimpleNamespace(st_mode=stat.S_IFREG | 0o664, st_uid=0)
            with (
                patch.object(os, "fstat", return_value=fake_bad_mode),
                self.assertRaises(MOD.PolicyError),
            ):
                MOD._load_policy(real)

            fake_root_ok = SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0)
            with patch.object(os, "fstat", return_value=fake_root_ok):
                loaded = MOD._load_policy(real)
            self.assertEqual(loaded["board_iface"], "enp3s0")


class TestInputAndIfaceValidators(unittest.TestCase):
    """Validate USB topology, board IP, and live interface authentication checks."""

    def test_usb_validators_enforce_allowlists(self) -> None:
        """Only fixed bench hub ports, actions, and authorization bytes are accepted."""
        self.assertEqual(MOD._validate_action("off"), "off")
        self.assertEqual(MOD._validate_action("on"), "on")
        with self.assertRaises(MOD.PolicyError):
            MOD._validate_action("cycle")

        for port in ("1", "3", "4"):
            self.assertEqual(MOD._validate_port(port), port)
        for bad_port in ("0", "2", "5", "1;id"):
            with self.assertRaises(MOD.PolicyError):
                MOD._validate_port(bad_port)
        self.assertEqual(MOD._validate_restore_port("2"), "2")

        self.assertEqual(MOD._validate_authorized("0"), "0")
        self.assertEqual(MOD._validate_authorized("1"), "1")
        with self.assertRaises(MOD.PolicyError):
            MOD._validate_authorized("2")

    def test_board_ip_validation(self) -> None:
        """Board IP must be canonical IPv4 inside the isolated subnet and != host IP."""
        policy = _make_policy()
        self.assertEqual(MOD._validate_board_ip("10.220.42.50", policy), "10.220.42.50")
        for bad_ip in ("10.220.42.1", "10.220.42.0", "10.220.42.255", "10.220.43.5", "not-an-ip"):
            with self.assertRaises(MOD.PolicyError):
                MOD._validate_board_ip(bad_ip, policy)

    def test_iface_facts_reject_uplink_foreign_ip_and_identity_drift(self) -> None:
        """Live interface auth refuses uplinks, foreign IPv4s, MAC/sysfs/PHC drift."""
        policy = _make_policy()
        good = MOD._LiveIfaceFacts(
            exists=True,
            uplinks={"eth0"},
            ipv4_addresses=set(),
            mac="02:11:22:33:44:55",
            sysfs_device=str(policy["sysfs_device"]),
            phc_index=1,
        )
        self.assertEqual(MOD._validate_iface_facts(policy, good), "enp3s0")

        bad_facts = (
            MOD._LiveIfaceFacts(
                exists=False, uplinks=set(), ipv4_addresses=set(),
                mac=good.mac, sysfs_device=good.sysfs_device, phc_index=1,
            ),
            MOD._LiveIfaceFacts(
                exists=True, uplinks={"enp3s0"}, ipv4_addresses=set(),
                mac=good.mac, sysfs_device=good.sysfs_device, phc_index=1,
            ),
            MOD._LiveIfaceFacts(
                exists=True, uplinks=set(), ipv4_addresses={"10.220.42.99"},
                mac=good.mac, sysfs_device=good.sysfs_device, phc_index=1,
            ),
            MOD._LiveIfaceFacts(
                exists=True, uplinks=set(), ipv4_addresses=set(),
                mac="02:ff:ff:ff:ff:ff", sysfs_device=good.sysfs_device, phc_index=1,
            ),
            MOD._LiveIfaceFacts(
                exists=True, uplinks=set(), ipv4_addresses=set(),
                mac=good.mac, sysfs_device="/sys/devices/other", phc_index=1,
            ),
            MOD._LiveIfaceFacts(
                exists=True, uplinks=set(), ipv4_addresses=set(),
                mac=good.mac, sysfs_device=good.sysfs_device, phc_index=2,
            ),
        )
        for fact in bad_facts:
            with self.assertRaises(MOD.PolicyError):
                MOD._validate_iface_facts(policy, fact)

    def test_usb_power_command_and_device_symlink_containment(self) -> None:
        """Uhubctl argv is fixed-topology and USB bus links cannot escape sysfs root."""
        self.assertEqual(
            MOD._usb_power_command("usb-port-power", ["4", "off"]),
            ["/usr/sbin/uhubctl", "-S", "-l", "2-1.3", "-p", "4", "-a", "off"],
        )
        self.assertEqual(
            MOD._usb_power_command("usb-root-power", ["on"]),
            ["/usr/sbin/uhubctl", "-S", "-l", "2-1", "-a", "on"],
        )
        with self.assertRaises(MOD.PolicyError):
            MOD._usb_power_command("usb-port-power", ["4"])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sys_dev = root / "sys_devices"
            bus_root = root / "bus_usb"
            outside = root / "outside" / "2-1.3.4"
            good_target = sys_dev / "pci" / "2-1.3.4"
            good_target.mkdir(parents=True)
            outside.mkdir(parents=True)
            bus_root.mkdir(parents=True)
            (bus_root / "2-1.3.4").symlink_to(good_target)
            self.assertEqual(
                MOD._resolve_usb_device(bus_root, sys_dev, "2-1.3.4"),
                good_target.resolve(),
            )
            (bus_root / "2-1.3.1").symlink_to(outside)
            with self.assertRaises(MOD.PolicyError):
                MOD._resolve_usb_device(bus_root, sys_dev, "2-1.3.1")
            with self.assertRaises(MOD.PolicyError):
                MOD._resolve_usb_device(bus_root, sys_dev, "../escape")


class TestRollbackJournalingAndNetworkDispatch(unittest.TestCase):
    """Exercise USB rollback journaling, recovery, and mocked iproute2 dispatch."""

    def test_perform_cycle_saves_journal_and_restores_even_on_failure(self) -> None:
        """Transactional USB cycle saves restore journal first and always restores."""
        with tempfile.TemporaryDirectory() as tmp:
            jpath = Path(tmp) / "restore-state.json"
            state, off = MOD._cycle_request("usb-port-cycle", ["4"])
            ops = _RecordingCycleOps()
            MOD._perform_cycle(jpath, state, off, ops)
            self.assertEqual(
                ops.events,
                [
                    "save:restore-state.json",
                    "apply:port-power:off",
                    "pause",
                    "apply:port-power:restore",
                    "clear:restore-state.json",
                ],
            )
            self.assertFalse(jpath.exists())

            ops_fail = _RecordingCycleOps(fail_on_off=True)
            with self.assertRaises(MOD.PolicyError):
                MOD._perform_cycle(jpath, state, off, ops_fail)
            self.assertIn("apply:port-power:restore", ops_fail.events)
            self.assertIn("clear:restore-state.json", ops_fail.events)

    def test_recover_restore_replays_interrupted_journal(self) -> None:
        """A leftover restore-state.json is replayed and cleared before next mutation."""
        with tempfile.TemporaryDirectory() as tmp:
            jpath = Path(tmp) / "restore-state.json"
            pending_state = {"kind": "authorize", "port": "2", "restore": "1", "version": 1}
            MOD._save_restore(jpath, pending_state)
            ops = _RecordingCycleOps()
            fake_root = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0)
            with patch.object(os, "fstat", return_value=fake_root):
                MOD._recover_restore(jpath, ops)
            self.assertEqual(ops.events, ["apply:authorize:restore", "clear:restore-state.json"])
            self.assertFalse(jpath.exists())

    def test_network_prepare_neigh_flush_and_cleanup_with_mocked_ip(self) -> None:
        """Full network prepare -> neigh flush -> cleanup lifecycle runs exact ip commands."""
        policy = _make_policy()
        seen_cmds: list[list[str]] = []
        iface_state = {"addr": False, "up": False, "route": False}

        def _fake_run(argv: list[str], *, check: bool = True) -> object:
            _ = check
            seen_cmds.append(list(argv))
            if argv[:4] == ["/usr/sbin/ip", "addr", "add", "10.220.42.1/24"]:
                iface_state["addr"] = True
            elif argv[:4] == ["/usr/sbin/ip", "addr", "del", "10.220.42.1/24"]:
                iface_state["addr"] = False
            elif argv[:5] == ["/usr/sbin/ip", "link", "set", "dev", "enp3s0"]:
                iface_state["up"] = argv[5] == "up"
            elif argv[:4] == ["/usr/sbin/ip", "route", "add", "10.220.42.50/32"]:
                iface_state["route"] = True
            elif argv[:4] == ["/usr/sbin/ip", "route", "del", "10.220.42.50/32"]:
                iface_state["route"] = False
            elif argv[:4] == ["/usr/sbin/ip", "-j", "route", "show"]:
                rows = (
                    [{"dst": "10.220.42.50", "dev": "enp3s0", "prefsrc": "10.220.42.1"}]
                    if iface_state["route"]
                    else []
                )
                return MOD._CommandResult(0, json.dumps(rows), "")
            return MOD._CommandResult(0, "[]", "")

        def _fake_iface_facts(_iface: str) -> tuple[set[str], set[str], bool]:
            addrs = {"10.220.42.1"} if iface_state["addr"] else set()
            return set(), addrs, iface_state["up"]

        def _fake_fstat(_fd: int) -> object:
            return SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0, st_size=256)

        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "network-state.json"
            with (
                patch.object(MOD, "_run", side_effect=_fake_run),
                patch.object(MOD, "_iface_facts", side_effect=_fake_iface_facts),
                patch.object(
                    MOD,
                    "_authenticate_live_iface",
                    side_effect=lambda _p, _a: ("enp3s0", iface_state["up"]),
                ),
                patch.object(os, "fstat", side_effect=_fake_fstat),
            ):
                MOD._network_prepare(state_path, policy, "10.220.42.50")
                self.assertTrue(state_path.is_file())
                MOD._network_neigh_flush(state_path, policy)
                MOD._network_cleanup(state_path, policy)
                self.assertFalse(state_path.exists())

        self.assertIn(
            ["/usr/sbin/ip", "addr", "add", "10.220.42.1/24", "dev", "enp3s0", "noprefixroute"],
            seen_cmds,
        )
        self.assertIn(["/usr/sbin/ip", "link", "set", "dev", "enp3s0", "up"], seen_cmds)
        self.assertIn(
            [
                "/usr/sbin/ip", "route", "add", "10.220.42.50/32",
                "dev", "enp3s0", "src", "10.220.42.1",
            ],
            seen_cmds,
        )
        self.assertIn(["/usr/sbin/ip", "neigh", "flush", "dev", "enp3s0"], seen_cmds)
        self.assertIn(
            [
                "/usr/sbin/ip", "route", "del", "10.220.42.50/32",
                "dev", "enp3s0", "src", "10.220.42.1",
            ],
            seen_cmds,
        )
        self.assertIn(["/usr/sbin/ip", "link", "set", "dev", "enp3s0", "down"], seen_cmds)
        self.assertIn(
            ["/usr/sbin/ip", "addr", "del", "10.220.42.1/24", "dev", "enp3s0"],
            seen_cmds,
        )

    def test_run_rejects_unallowlisted_executable_and_nul_bytes(self) -> None:
        """_run refuses any binary outside {/usr/sbin/ip, /usr/sbin/uhubctl} and NUL args."""
        for bad_argv in ([], ["/bin/sh", "-c", "id"], ["/usr/sbin/ip", "addr\0bad"]):
            with self.assertRaises(MOD.PolicyError):
                MOD._run(bad_argv)

    def test_main_cli_read_and_non_root_mutation_refusal(self) -> None:
        """CLI read flags return policy values; mutations refuse non-root execution."""
        policy = _make_policy()
        out = io.StringIO()
        with (
            patch.object(MOD, "_load_policy", return_value=policy),
            redirect_stdout(out),
        ):
            rc = MOD.main(["--policy-interface"])
        self.assertEqual(rc, 0)
        self.assertEqual(out.getvalue().strip(), "enp3s0")

        err = io.StringIO()
        with (
            patch.object(MOD, "_load_policy", return_value=policy),
            patch.object(os, "geteuid", return_value=1000),
            redirect_stderr(err),
        ):
            rc_mut = MOD.main(["usb-root-power", "on"])
        self.assertEqual(rc_mut, 2)
        self.assertIn("require root", err.getvalue())


def _run_suite() -> int:
    """Execute the full unittest suite and return 0 on pass or 1 on failure."""
    loader = unittest.defaultTestLoader
    suite = unittest.TestSuite(
        [
            loader.loadTestsFromTestCase(TestPolicyValidation),
            loader.loadTestsFromTestCase(TestInputAndIfaceValidators),
            loader.loadTestsFromTestCase(TestRollbackJournalingAndNetworkDispatch),
        ]
    )
    runner = unittest.TextTestRunner(verbosity=1)
    result = runner.run(suite)
    return 0 if result.wasSuccessful() else 1


def main(argv: list[str] | None = None) -> int:
    """Run runtime unit tests for ``ra8-hil-privileged.py`` (supports ``--selftest``)."""
    args = sys.argv[1:] if argv is None else argv
    if args and args != ["--selftest"]:
        sys.stderr.write("usage: test_hil_privileged.py [--selftest]\n")
        return 2
    rc = _run_suite()
    if rc == 0:
        label = " --selftest" if args == ["--selftest"] else ""
        print(f"test_hil_privileged.py{label}: PASS")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
