#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Fail-closed preflight verification for the HIL bench custodian boundary."""

from __future__ import annotations

import argparse
import grp
import os
import pwd
import stat
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

DEVICE_MODE = 0o660
STATE_DIR_MODE = 0o700
STATE_FILE_MODE = 0o600
KEY_MODES = frozenset({0o600, 0o400})
ROOT_UID = 0
JLINK_VENDOR_ID = "1366"
JLINK_PRODUCT_ID = "1024"
RENESAS_VENDOR_ID = "045b"
DEFAULT_BOOT_PIDS = ("0261",)
POSIX_ACL_XATTR = "system.posix_acl_access"
MAX_DEPLOYMENT_BYTES = 64 * 1024

StatFn = Callable[[Path], os.stat_result]
AccessFn = Callable[[Path, int], bool]
XattrFn = Callable[[Path], list[str]]


@dataclass(frozen=True)
class AccountPolicy:
    """Resolved numeric identities for custodian and probe-group checks."""

    custodian_user: str
    custodian_uid: int
    probe_group: str
    probe_gid: int


@dataclass(frozen=True)
class CheckConfig:
    """Target probe, credential, and state paths to verify."""

    jlink_serial: str
    probe_group: str
    custodian_user: str
    state_file: Path
    key_file: Path
    boot_pids: tuple[str, ...] = DEFAULT_BOOT_PIDS
    deployment_file: Path | None = None
    board_id: str | None = None
    sys_usb_root: Path = Path("/sys/bus/usb/devices")
    dev_root: Path = Path("/dev")


@dataclass(frozen=True)
class SysHooks:
    """Injectable filesystem and account hooks for deterministic selftests."""

    passwd_all: Callable[[], list[pwd.struct_passwd]] = pwd.getpwall
    group_by_name: Callable[[str], grp.struct_group] = grp.getgrnam
    lstat_fn: StatFn = Path.lstat
    access_fn: AccessFn = os.access
    xattr_fn: XattrFn | None = None
    euid_fn: Callable[[], int] = os.geteuid


@dataclass(frozen=True)
class UsbFixtureSpec:
    """Synthetic USB sysfs fixture specification for selftests."""

    name: str
    vendor: str
    product: str
    serial: str = ""
    bus: int = 2
    dev: int = 13
    tty_name: str | None = None


def _read_xattrs(path: Path) -> list[str]:
    """Return extended attribute names on path, or empty if unsupported."""
    listxattr = getattr(os, "listxattr", None)
    if listxattr is None:
        return []
    try:
        return [
            name.decode("utf-8", errors="replace") if isinstance(name, bytes) else name
            for name in listxattr(path)
        ]
    except OSError:
        return []


def resolve_accounts(
    custodian_user: str,
    probe_group: str,
    hooks: SysHooks,
) -> tuple[AccountPolicy | None, list[str]]:
    """Verify the custodian user and exclusive probe group membership."""
    errors: list[str] = []
    try:
        group_entry = hooks.group_by_name(probe_group)
    except KeyError:
        return None, [f"missing probe group: {probe_group}"]
    passwd_entries = hooks.passwd_all()
    custodian_entry = next((e for e in passwd_entries if e.pw_name == custodian_user), None)
    if custodian_entry is None:
        return None, [f"missing custodian user: {custodian_user}"]
    probe_gid = group_entry.gr_gid
    if custodian_entry.pw_gid != probe_gid and custodian_user not in group_entry.gr_mem:
        errors.append(f"custodian user {custodian_user} is not in {probe_group}")
    primary_others = [
        e.pw_name for e in passwd_entries if e.pw_gid == probe_gid and e.pw_name != custodian_user
    ]
    if primary_others:
        errors.append(f"unexpected primary members of {probe_group}: {primary_others}")
    extra_members = [m for m in group_entry.gr_mem if m != custodian_user]
    if extra_members:
        errors.append(f"unexpected supplementary members of {probe_group}: {extra_members}")
    policy = AccountPolicy(
        custodian_user=custodian_user,
        custodian_uid=custodian_entry.pw_uid,
        probe_group=probe_group,
        probe_gid=probe_gid,
    )
    return policy, errors


def _read_attr(path: Path) -> str:
    """Return stripped sysfs attribute text, or empty if absent."""
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def _usb_dev_node(usb_dev: Path, dev_root: Path) -> Path | None:
    """Map a USB sysfs device directory to its /dev/bus/usb node."""
    bus_raw = _read_attr(usb_dev / "busnum")
    dev_raw = _read_attr(usb_dev / "devnum")
    if not bus_raw.isdigit() or not dev_raw.isdigit():
        return None
    return dev_root / "bus" / "usb" / f"{int(bus_raw):03d}" / f"{int(dev_raw):03d}"


def _usb_tty_nodes(usb_dev: Path, dev_root: Path) -> list[Path]:
    """Return child ttyACM device paths belonging to usb_dev."""
    nodes: list[Path] = []
    prefix = f"{usb_dev.name}:"
    try:
        children = sorted(usb_dev.iterdir())
    except OSError:
        return nodes
    for child in children:
        tty_dir = child / "tty"
        if child.name.startswith(prefix) and tty_dir.is_dir():
            nodes.extend(
                dev_root / tty_entry.name
                for tty_entry in sorted(tty_dir.iterdir())
                if tty_entry.name.startswith("ttyACM")
            )
    return nodes


def _check_device_node(
    node: Path,
    policy: AccountPolicy,
    hooks: SysHooks,
    *,
    check_rw: bool,
) -> list[str]:
    """Assert a device node is a 0660 root:<probe_group> char node without ACLs."""
    try:
        info = hooks.lstat_fn(node)
    except OSError as exc:
        return [f"missing device node {node}: {exc}"]
    errors: list[str] = []
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISCHR(info.st_mode):
        errors.append(f"{node}: expected character device")
    if info.st_uid != ROOT_UID:
        errors.append(f"{node}: owner uid is {info.st_uid}, expected {ROOT_UID}")
    if info.st_gid != policy.probe_gid:
        errors.append(f"{node}: gid is {info.st_gid}, expected {policy.probe_gid}")
    mode = stat.S_IMODE(info.st_mode)
    if mode != DEVICE_MODE:
        errors.append(f"{node}: mode is {oct(mode)}, expected {oct(DEVICE_MODE)}")
    xattr_fn = hooks.xattr_fn or _read_xattrs
    if POSIX_ACL_XATTR in xattr_fn(node):
        errors.append(f"{node}: unexpected POSIX ACL bypass")
    if check_rw and not hooks.access_fn(node, os.R_OK | os.W_OK):
        errors.append(f"{node}: custodian lacks read/write access")
    return errors


def _matched_usb_devices(sys_usb_root: Path, vendor: str, product: str) -> list[Path]:
    """Return resolved sysfs directories matching vendor and product."""
    if not sys_usb_root.is_dir():
        return []
    try:
        entries = sorted(sys_usb_root.iterdir())
    except OSError:
        return []
    matches: list[Path] = []
    for entry in entries:
        if ":" in entry.name:
            continue
        try:
            resolved = entry.resolve()
        except OSError:
            continue
        if (
            _read_attr(resolved / "idVendor").lower() == vendor
            and _read_attr(resolved / "idProduct").lower() == product
        ):
            matches.append(resolved)
    return matches


def _check_jlink(cfg: CheckConfig, policy: AccountPolicy, hooks: SysHooks) -> list[str]:
    """Require the exact RA8 J-Link and its VCOM to be locked to the probe group."""
    candidates = [
        dev
        for dev in _matched_usb_devices(cfg.sys_usb_root, JLINK_VENDOR_ID, JLINK_PRODUCT_ID)
        if _read_attr(dev / "serial") == cfg.jlink_serial
    ]
    if not candidates:
        return [f"RA8 J-Link serial {cfg.jlink_serial} not detected under {cfg.sys_usb_root}"]
    check_rw = hooks.euid_fn() == policy.custodian_uid
    errors: list[str] = []
    for usb_dev in candidates:
        usb_node = _usb_dev_node(usb_dev, cfg.dev_root)
        if usb_node is None:
            errors.append(f"{usb_dev}: missing busnum/devnum attributes")
        else:
            errors.extend(_check_device_node(usb_node, policy, hooks, check_rw=check_rw))
        tty_nodes = _usb_tty_nodes(usb_dev, cfg.dev_root)
        if not tty_nodes:
            errors.append(f"{usb_dev}: missing J-Link VCOM ttyACM node")
        for tty_node in tty_nodes:
            errors.extend(_check_device_node(tty_node, policy, hooks, check_rw=check_rw))
    return errors


def _check_boot_devices(cfg: CheckConfig, policy: AccountPolicy, hooks: SysHooks) -> list[str]:
    """Verify any attached Renesas RA USB boot-mode node is locked to the probe group."""
    check_rw = hooks.euid_fn() == policy.custodian_uid
    errors: list[str] = []
    for pid in cfg.boot_pids:
        for usb_dev in _matched_usb_devices(cfg.sys_usb_root, RENESAS_VENDOR_ID, pid.lower()):
            usb_node = _usb_dev_node(usb_dev, cfg.dev_root)
            if usb_node is None:
                errors.append(f"{usb_dev}: missing busnum/devnum attributes")
            else:
                errors.extend(_check_device_node(usb_node, policy, hooks, check_rw=check_rw))
            for tty_node in _usb_tty_nodes(usb_dev, cfg.dev_root):
                errors.extend(_check_device_node(tty_node, policy, hooks, check_rw=check_rw))
    return errors


def _check_owned_regular(
    path: Path,
    uid: int,
    allowed_modes: frozenset[int],
    hooks: SysHooks,
    *,
    optional: bool,
) -> list[str]:
    """Verify path is a non-symlink regular file owned by uid with an allowed mode."""
    try:
        info = hooks.lstat_fn(path)
    except FileNotFoundError:
        return [] if optional else [f"missing required file {path}"]
    except OSError as exc:
        return [f"cannot inspect {path}: {exc}"]
    errors: list[str] = []
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        errors.append(f"{path}: must be a regular non-symlink file")
    if info.st_uid != uid:
        errors.append(f"{path}: owner uid {info.st_uid} != {uid}")
    if stat.S_IMODE(info.st_mode) not in allowed_modes:
        errors.append(f"{path}: mode {oct(stat.S_IMODE(info.st_mode))} not permitted")
    return errors


def _check_custodian_paths(cfg: CheckConfig, policy: AccountPolicy, hooks: SysHooks) -> list[str]:
    """Verify state directory, optional state file, and private key ownership/modes."""
    errors: list[str] = []
    state_dir = cfg.state_file.parent
    try:
        dir_info = hooks.lstat_fn(state_dir)
        if stat.S_ISLNK(dir_info.st_mode) or not stat.S_ISDIR(dir_info.st_mode):
            errors.append(f"{state_dir}: state directory must be a non-symlink directory")
        if dir_info.st_uid != policy.custodian_uid:
            errors.append(f"{state_dir}: owner uid {dir_info.st_uid} != {policy.custodian_uid}")
        if stat.S_IMODE(dir_info.st_mode) != STATE_DIR_MODE:
            errors.append(f"{state_dir}: mode {oct(stat.S_IMODE(dir_info.st_mode))} != 0o700")
    except OSError as exc:
        errors.append(f"missing state directory {state_dir}: {exc}")
    errors.extend(
        _check_owned_regular(
            cfg.state_file,
            policy.custodian_uid,
            frozenset({STATE_FILE_MODE}),
            hooks,
            optional=True,
        )
    )
    errors.extend(
        _check_owned_regular(
            cfg.key_file,
            policy.custodian_uid,
            KEY_MODES,
            hooks,
            optional=False,
        )
    )
    return errors


def _strip_yaml_comment(line: str) -> str:
    """Strip an inline YAML comment outside single or double quotes."""
    quote = ""
    for idx, ch in enumerate(line):
        if ch in ("'", '"') and not quote:
            quote = ch
        elif ch == quote:
            quote = ""
        elif ch == "#" and not quote and (idx == 0 or line[idx - 1].isspace()):
            return line[:idx].rstrip()
    return line.rstrip()


def _unquote_yaml_scalar(value: str) -> str:
    """Return an unquoted YAML scalar value."""
    val = value.strip()
    for quote in ("'", '"'):
        if val.startswith(quote) and val.endswith(quote) and val != quote:
            return val[1:-1]
    return val


def _extract_targets_lines(raw: str) -> list[tuple[int, str]] | None:
    """Return (indent, trimmed_content) lines under top-level targets:, or None."""
    in_targets = False
    collected: list[tuple[int, str]] = []
    for line in raw.splitlines():
        stripped = _strip_yaml_comment(line)
        content = stripped.strip()
        if not content:
            continue
        indent = len(stripped) - len(stripped.lstrip(" "))
        if not in_targets:
            if indent == 0 and content == "targets:":
                in_targets = True
            continue
        if indent == 0:
            break
        collected.append((indent, content))
    return collected if in_targets else None


def _read_deployment_text(path: Path) -> tuple[str | None, list[str]]:
    """Read a bounded regular non-symlink deployment file as UTF-8."""
    try:
        info = path.lstat()
    except OSError as exc:
        return None, [f"cannot read deployment file {path}: {exc}"]
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        return None, [f"{path}: deployment file must be a regular non-symlink file"]
    if info.st_size > MAX_DEPLOYMENT_BYTES:
        return None, [f"{path}: deployment file exceeds {MAX_DEPLOYMENT_BYTES} bytes"]
    try:
        return path.read_text(encoding="utf-8"), []
    except (OSError, UnicodeDecodeError) as exc:
        return None, [f"cannot read deployment file {path}: {exc}"]


def _parse_deployment_target_probes(path: Path) -> tuple[dict[str, str], list[str]]:
    """Parse board-id -> probe_serial bindings from deployment.yml using stdlib."""
    raw_text, read_errors = _read_deployment_text(path)
    if raw_text is None:
        return {}, read_errors
    target_lines = _extract_targets_lines(raw_text)
    if target_lines is None:
        return {}, [f"{path}: deployment file lacks a targets map"]

    bindings: dict[str, str] = {}
    seen_boards: set[str] = set()
    seen_serials: dict[str, str] = {}
    board_indent = -1
    current_board = ""
    for indent, content in target_lines:
        if board_indent == -1 or indent <= board_indent:
            board_indent = indent
            current_board = content[:-1].strip() if content.endswith(":") else ""
            if not current_board or current_board in seen_boards:
                return {}, [f"{path}: malformed or duplicate targets entry {content!r}"]
            seen_boards.add(current_board)
            continue
        key, sep, val = content.partition(":")
        if not sep:
            return {}, [f"{path}: malformed key under targets.{current_board}"]
        if key.strip() != "probe_serial":
            continue
        serial = _unquote_yaml_scalar(val)
        if not serial or seen_serials.get(serial.lower(), current_board) != current_board:
            return {}, [f"{path}: invalid or duplicate probe_serial for {current_board}"]
        seen_serials[serial.lower()] = current_board
        bindings[current_board] = serial
    return bindings, []


def _check_deployment_probe_binding(cfg: CheckConfig) -> list[str]:
    """Fail closed unless deployment.yml pins cfg.board_id to cfg.jlink_serial."""
    if cfg.deployment_file is None and not cfg.board_id:
        return []
    if cfg.deployment_file is None or not cfg.board_id:
        return ["custodian_preflight: --deployment-file and --board-id must be given together"]
    bindings, errors = _parse_deployment_target_probes(cfg.deployment_file)
    if errors:
        return errors
    expected_serial = bindings.get(cfg.board_id)
    if not expected_serial:
        return [
            f"board {cfg.board_id!r} has no probe_serial binding in {cfg.deployment_file}"
        ]
    if expected_serial.lower() != cfg.jlink_serial.lower():
        return [
            f"probe serial mismatch for board {cfg.board_id!r}: "
            f"deployment pins {expected_serial}, preflight checked {cfg.jlink_serial}"
        ]
    return []


def check_custodian(cfg: CheckConfig, hooks: SysHooks | None = None) -> list[str]:
    """Run all custodian membership, deployment-binding, USB/tty, and key checks."""
    active_hooks = hooks or SysHooks()
    policy, errors = resolve_accounts(cfg.custodian_user, cfg.probe_group, active_hooks)
    if policy is None:
        return errors
    return (
        errors
        + _check_deployment_probe_binding(cfg)
        + _check_jlink(cfg, policy, active_hooks)
        + _check_boot_devices(cfg, policy, active_hooks)
        + _check_custodian_paths(cfg, policy, active_hooks)
    )


def _fake_stat(mode: int, uid: int, gid: int) -> os.stat_result:
    """Build a synthetic os.stat_result tuple for selftest nodes."""
    return os.stat_result((mode, 1, 1, 1, uid, gid, 0, 0, 0, 0))


def _plant_usb_device(sys_usb_root: Path, spec: UsbFixtureSpec) -> None:
    """Populate a synthetic sysfs USB device directory and optional tty child."""
    usb_dir = sys_usb_root / spec.name
    usb_dir.mkdir(parents=True)
    (usb_dir / "idVendor").write_text(f"{spec.vendor}\n", encoding="utf-8")
    (usb_dir / "idProduct").write_text(f"{spec.product}\n", encoding="utf-8")
    (usb_dir / "busnum").write_text(f"{spec.bus}\n", encoding="utf-8")
    (usb_dir / "devnum").write_text(f"{spec.dev}\n", encoding="utf-8")
    if spec.serial:
        (usb_dir / "serial").write_text(f"{spec.serial}\n", encoding="utf-8")
    if spec.tty_name:
        (usb_dir / f"{spec.name}:1.0" / "tty" / spec.tty_name).mkdir(parents=True)


def _selftest_fixture(tmp: Path) -> tuple[CheckConfig, SysHooks, dict[Path, os.stat_result], list]:
    """Create a complete passing fixture with mutable stat/group maps."""
    sys_root = tmp / "sys" / "bus" / "usb" / "devices"
    dev_root = tmp / "dev"
    (dev_root / "bus" / "usb" / "002").mkdir(parents=True)
    state_dir = tmp / "state"
    state_dir.mkdir()
    state_file = state_dir / "board.state"
    key_file = tmp / "board-agent.key"
    key_file.write_text("key\n", encoding="utf-8")
    _plant_usb_device(
        sys_root,
        UsbFixtureSpec(
            "2-1.3.4", "1366", "1024", serial="123456789012", bus=2, dev=13, tty_name="ttyACM2"
        ),
    )
    _plant_usb_device(sys_root, UsbFixtureSpec("2-1.1.3", "045b", "82a0", bus=2, dev=9))
    cust_uid, probe_gid = 994, 981
    usb_jlink = dev_root / "bus" / "usb" / "002" / "013"
    usb_e2lite = dev_root / "bus" / "usb" / "002" / "009"
    stat_map: dict[Path, os.stat_result] = {
        usb_jlink: _fake_stat(stat.S_IFCHR | DEVICE_MODE, 0, probe_gid),
        dev_root / "ttyACM2": _fake_stat(stat.S_IFCHR | DEVICE_MODE, 0, probe_gid),
        usb_e2lite: _fake_stat(stat.S_IFCHR | 0o666, 0, 0),
        state_dir: _fake_stat(stat.S_IFDIR | STATE_DIR_MODE, cust_uid, probe_gid),
        key_file: _fake_stat(stat.S_IFREG | 0o600, cust_uid, probe_gid),
    }
    xattr_map: dict[Path, list[str]] = {}
    members: list[str] = []
    cust_pw = pwd.struct_passwd(("ra8-custodian", "x", cust_uid, probe_gid, "", "", ""))

    def fake_lstat(path: Path) -> os.stat_result:
        if path not in stat_map:
            raise FileNotFoundError(path)
        return stat_map[path]

    hooks = SysHooks(
        passwd_all=lambda: [cust_pw],
        group_by_name=lambda name: grp.struct_group((name, "x", probe_gid, list(members))),
        lstat_fn=fake_lstat,
        access_fn=lambda _p, _m: True,
        xattr_fn=lambda path: list(xattr_map.get(path, [])),
        euid_fn=lambda: cust_uid,
    )
    cfg = CheckConfig(
        jlink_serial="123456789012",
        probe_group="ra8-probe",
        custodian_user="ra8-custodian",
        state_file=state_file,
        key_file=key_file,
        sys_usb_root=sys_root,
        dev_root=dev_root,
    )
    return cfg, hooks, stat_map, [xattr_map, members]


def _selftest_device_cases(tmp: Path) -> list[str]:
    """Verify probe, VCOM, ACL, and Renesas boot-mode rejection cases."""
    failures: list[str] = []
    cfg, hooks, stat_map, extras = _selftest_fixture(tmp)
    xattr_map, members = extras
    if check_custodian(cfg, hooks):
        failures.append("passing fixture (with unrelated 045b:82a0 open) was rejected")
    stat_map[cfg.dev_root / "ttyACM2"] = _fake_stat(stat.S_IFCHR | 0o666, 0, 20)
    if not check_custodian(cfg, hooks):
        failures.append("world-writable ttyACM2 was accepted")
    stat_map[cfg.dev_root / "ttyACM2"] = _fake_stat(stat.S_IFCHR | DEVICE_MODE, 0, 981)
    xattr_map[cfg.dev_root / "bus" / "usb" / "002" / "013"] = [POSIX_ACL_XATTR]
    if not check_custodian(cfg, hooks):
        failures.append("USB node with uaccess POSIX ACL was accepted")
    xattr_map.clear()
    members.append("star")
    if not check_custodian(cfg, hooks):
        failures.append("unauthorized probe group member was accepted")
    members.clear()
    _plant_usb_device(cfg.sys_usb_root, UsbFixtureSpec("2-1.3.5", "045b", "0261", bus=2, dev=14))
    stat_map[cfg.dev_root / "bus" / "usb" / "002" / "014"] = _fake_stat(stat.S_IFCHR | 0o666, 0, 0)
    if not check_custodian(cfg, hooks):
        failures.append("world-writable Renesas 045b:0261 boot device was accepted")
    return failures


def _selftest_path_cases(tmp: Path) -> list[str]:
    """Verify state-dir, key-file mode, missing-probe/VCOM, and real non-chr checks."""
    failures: list[str] = []
    cfg, hooks, stat_map, _ = _selftest_fixture(tmp)
    stat_map[cfg.key_file] = _fake_stat(stat.S_IFREG | 0o640, 994, 981)
    if not check_custodian(cfg, hooks):
        failures.append("group-readable key file 0640 was accepted")
    stat_map[cfg.key_file] = _fake_stat(stat.S_IFREG | 0o600, 994, 981)
    stat_map[cfg.state_file.parent] = _fake_stat(stat.S_IFDIR | 0o755, 994, 981)
    if not check_custodian(cfg, hooks):
        failures.append("world-readable state dir 0755 was accepted")
    stat_map[cfg.state_file.parent] = _fake_stat(stat.S_IFDIR | STATE_DIR_MODE, 994, 981)
    (cfg.sys_usb_root / "2-1.3.4" / "2-1.3.4:1.0" / "tty" / "ttyACM2").rmdir()
    if not check_custodian(cfg, hooks):
        failures.append("missing VCOM ttyACM node was accepted")
    missing_probe = CheckConfig(
        jlink_serial="999999999999",
        probe_group=cfg.probe_group,
        custodian_user=cfg.custodian_user,
        state_file=cfg.state_file,
        key_file=cfg.key_file,
        sys_usb_root=cfg.sys_usb_root,
        dev_root=cfg.dev_root,
    )
    if not check_custodian(missing_probe, hooks):
        failures.append("missing J-Link serial was accepted")
    plain_file = tmp / "not_chr"
    plain_file.write_text("x", encoding="utf-8")
    policy = AccountPolicy("ra8-custodian", 994, "ra8-probe", 981)
    if not _check_device_node(plain_file, policy, SysHooks(), check_rw=False):
        failures.append("regular file passed character-device check")
    return failures


def _selftest_deployment_cases(tmp: Path) -> list[str]:
    """Verify positive and negative deployment.yml probe-to-board bindings."""
    failures: list[str] = []
    cfg, hooks, _, _ = _selftest_fixture(tmp)
    dep = tmp / "deployment.yml"
    dep.write_text(
        "version: 1\n"
        "board_repositories:\n"
        "  ek-ra8d2: example/firmware\n"
        "targets:\n"
        "  ek-ra8d2:\n"
        "    emulator_target: ek-ra8d2\n"
        '    probe_serial: "123456789012"\n',
        encoding="utf-8",
    )
    pinned = CheckConfig(
        jlink_serial=cfg.jlink_serial,
        probe_group=cfg.probe_group,
        custodian_user=cfg.custodian_user,
        state_file=cfg.state_file,
        key_file=cfg.key_file,
        deployment_file=dep,
        board_id="ek-ra8d2",
        sys_usb_root=cfg.sys_usb_root,
        dev_root=cfg.dev_root,
    )
    if check_custodian(pinned, hooks):
        failures.append("matching deployment probe binding was rejected")

    wrong_board = CheckConfig(
        jlink_serial=cfg.jlink_serial,
        probe_group=cfg.probe_group,
        custodian_user=cfg.custodian_user,
        state_file=cfg.state_file,
        key_file=cfg.key_file,
        deployment_file=dep,
        board_id="fpb-ra4t1",
        sys_usb_root=cfg.sys_usb_root,
        dev_root=cfg.dev_root,
    )
    if not check_custodian(wrong_board, hooks):
        failures.append("missing board binding in deployment was accepted")

    dep.write_text(
        "version: 1\n"
        "board_repositories:\n"
        "  ek-ra8d2: example/firmware\n"
        "targets:\n"
        "  ek-ra8d2:\n"
        "    emulator_target: ek-ra8d2\n"
        '    probe_serial: "999999999999"\n',
        encoding="utf-8",
    )
    if not check_custodian(pinned, hooks):
        failures.append("mismatched probe serial in deployment was accepted")

    dep.write_text(
        "version: 1\n"
        "board_repositories:\n"
        "  ek-ra8d2: example/firmware\n"
        "  fpb-ra4t1: example/firmware\n"
        "targets:\n"
        "  ek-ra8d2:\n"
        "    emulator_target: ek-ra8d2\n"
        '    probe_serial: "123456789012"\n'
        "  fpb-ra4t1:\n"
        "    emulator_target: fpb-ra4t1\n"
        '    probe_serial: "123456789012"\n',
        encoding="utf-8",
    )
    if not check_custodian(pinned, hooks):
        failures.append("duplicate probe serial across boards was accepted")

    dep.write_text(
        "version: 1\n"
        "targets:\n"
        "  ek-ra8d2:\n"
        '    probe_serial: "999999999999"\n'
        "  ek-ra8d2:\n"
        '    probe_serial: "123456789012"\n',
        encoding="utf-8",
    )
    if not check_custodian(pinned, hooks):
        failures.append("duplicate board entry in deployment was accepted")

    link_dep = tmp / "deployment-link.yml"
    link_dep.symlink_to(dep)
    symlink_cfg = CheckConfig(
        jlink_serial="123456789012",
        probe_group="ra8probe",
        custodian_user="ra8custodian",
        state_file=pinned.state_file,
        key_file=pinned.key_file,
        deployment_file=link_dep,
        board_id="ek-ra8d2",
        sys_usb_root=pinned.sys_usb_root,
        dev_root=pinned.dev_root,
    )
    if not check_custodian(symlink_cfg, hooks):
        failures.append("symlinked deployment file was accepted")
    return failures


def run_selftest() -> int:
    """Run all positive and negative custodian preflight selftests."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        failures = (
            _selftest_device_cases(tmp / "dev")
            + _selftest_path_cases(tmp / "path")
            + _selftest_deployment_cases(tmp / "dep")
        )
    if failures:
        for item in failures:
            print(f"custodian_preflight.py --selftest FAIL: {item}", file=sys.stderr)
        return 1
    print("custodian_preflight.py --selftest: PASS")
    return 0


def _build_parser() -> argparse.ArgumentParser:
    """Construct the preflight CLI parser."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--selftest", action="store_true", help="run offline selftest")
    sub = parser.add_subparsers(dest="command")
    check = sub.add_parser("check", help="verify live custodian bench boundary")
    check.add_argument("--jlink-serial", required=True)
    check.add_argument("--probe-group", required=True)
    check.add_argument("--custodian-user", required=True)
    check.add_argument("--state-file", required=True, type=Path)
    check.add_argument("--key-file", required=True, type=Path)
    check.add_argument("--boot-pid", action="append", default=[])
    check.add_argument("--deployment-file", type=Path)
    check.add_argument("--board-id")
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run offline selftest or verify live bench custodian boundary."""
    args = _build_parser().parse_args(argv)
    if args.selftest:
        return run_selftest()
    if args.command != "check":
        print("custodian_preflight.py: specify 'check' or '--selftest'", file=sys.stderr)
        return 2
    boot_pids = tuple(args.boot_pid) if args.boot_pid else DEFAULT_BOOT_PIDS
    cfg = CheckConfig(
        jlink_serial=args.jlink_serial,
        probe_group=args.probe_group,
        custodian_user=args.custodian_user,
        state_file=args.state_file,
        key_file=args.key_file,
        boot_pids=boot_pids,
        deployment_file=args.deployment_file,
        board_id=args.board_id,
    )
    errors = check_custodian(cfg)
    if errors:
        for err in errors:
            print(f"custodian_preflight: {err}", file=sys.stderr)
        return 1
    print(f"custodian_preflight: OK ({cfg.jlink_serial}, {cfg.custodian_user}:{cfg.probe_group})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
