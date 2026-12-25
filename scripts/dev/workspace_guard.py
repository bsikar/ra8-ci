#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Secure lock and metadata boundary for the workspace lifecycle shell."""

from __future__ import annotations

import fcntl
import os
import signal
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import NoReturn

SAFE_FILE_MODE_MASK = stat.S_IWGRP | stat.S_IWOTH
EXPECTED_METADATA_FIELDS = {
    "schema",
    "name",
    "created",
    "by",
    "ref",
    "base_commit",
    "path",
    "branch",
    "owner",
}
LOCK_ARGC_MIN = 5
METADATA_ARGC = 5
INHERIT_DESCRIPTOR = True


class GuardError(Exception):
    """One fail-closed workspace boundary violation."""


def fail(message: str, cause: BaseException | None = None) -> NoReturn:
    """Raise one consistently constructed boundary error."""
    error = GuardError(message)
    if cause is not None:
        raise error from cause
    raise error


def lexical(path: str) -> Path:
    """Return an absolute normalized path without following symlinks."""
    if not path or not path.isascii() or not path.isprintable():
        fail("path must be printable single-line ASCII")
    expanded = Path(path).expanduser()
    return Path(os.path.abspath(expanded))  # noqa: PTH100 -- resolve would follow symlinks


def _components(path: Path) -> list[Path]:
    """Return every absolute component from slash through ``path``."""
    parts = path.parts
    current = Path(parts[0])
    result = [current]
    for part in parts[1:]:
        current /= part
        result.append(current)
    return result


def reject_symlink_components(path: Path) -> None:
    """Reject every existing symlink component in an absolute path."""
    for component in _components(path):
        try:
            info = component.lstat()
        except FileNotFoundError:
            return
        if stat.S_ISLNK(info.st_mode):
            fail(f"symlink path component is forbidden: {component}")


def _contains(parent: Path, child: Path) -> bool:
    """Return whether ``parent`` is equal to or lexically contains ``child``."""
    try:
        child.relative_to(parent)
    except ValueError:
        return False
    return True


def validate_root(raw_root: str, raw_upstream: str) -> tuple[Path, Path]:
    """Validate or safely create the narrowly scoped workspace root."""
    root = lexical(raw_root)
    upstream = lexical(raw_upstream)
    home = lexical(str(Path.home()))
    forbidden = (Path("/"), home, upstream)
    if any(root == item for item in forbidden):
        fail(f"workspace root is a forbidden broad path: {root}")
    if _contains(root, home) or _contains(root, upstream):
        fail(f"workspace root may not be an ancestor of HOME or the repository: {root}")
    reject_symlink_components(root)
    reject_symlink_components(upstream)
    if not upstream.is_dir():
        fail(f"upstream repository is not a directory: {upstream}")
    if not root.exists():
        parent = root.parent
        if not parent.is_dir():
            fail(f"workspace root parent does not exist: {parent}")
        root.mkdir(mode=0o700)
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
        fail(f"workspace root is not a real directory: {root}")
    if info.st_uid != os.geteuid():
        fail(f"workspace root has foreign ownership: {root}")
    if info.st_mode & SAFE_FILE_MODE_MASK:
        fail(f"workspace root is group/world writable: {root}")
    return root, upstream


def open_lock(root: Path) -> int:
    """Open and validate the non-following, non-truncating lifecycle lock."""
    flags = os.O_CREAT | os.O_RDWR | os.O_CLOEXEC
    flags |= getattr(os, "O_NOFOLLOW", 0)
    path = root / ".workspace.lock"
    try:
        descriptor = os.open(path, flags, 0o600)
    except OSError as exc:
        fail(f"workspace lock could not be opened safely: {exc}", exc)
    try:
        info = os.fstat(descriptor)
        checks = (
            stat.S_ISREG(info.st_mode),
            info.st_uid == os.geteuid(),
            info.st_nlink == 1,
            not bool(info.st_mode & SAFE_FILE_MODE_MASK),
        )
        if not all(checks):
            fail("workspace lock must be a private, singly linked regular file")
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        os.set_inheritable(descriptor, INHERIT_DESCRIPTOR)
    except BaseException:
        os.close(descriptor)
        raise
    else:
        return descriptor


def run_locked(root: str, upstream: str, script: str, argv: list[str]) -> int:
    """Hold the validated lock while one shell lifecycle transaction runs."""
    validated_root, validated_upstream = validate_root(root, upstream)
    descriptor = open_lock(validated_root)
    environment = os.environ.copy()
    environment.update(
        {
            "RA8_WS_ROOT": str(validated_root),
            "RA8_WS_UPSTREAM": str(validated_upstream),
            "RA8_WS_LOCKED": "1",
            "RA8_WS_LOCK_FD": str(descriptor),
        }
    )
    bash = Path("/bin/bash")
    if not bash.is_file() or not os.access(bash, os.X_OK):
        fail("/bin/bash is required for workspace lifecycle transactions")
    child = subprocess.Popen(  # noqa: S603 -- resolved Bash, fixed script argv, no shell
        [str(bash), "-p", script, *argv],
        env=environment,
        pass_fds=(descriptor,),
    )

    def forward(signum: int, _frame: object) -> None:
        """Forward termination to the transaction that owns the lock."""
        if child.poll() is None:
            child.send_signal(signum)

    signals = (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)
    previous = {sig: signal.signal(sig, forward) for sig in signals}
    try:
        return child.wait()
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        os.close(descriptor)


_MAX_METADATA_BYTES = 16 * 1024


def _metadata_fields(path: Path) -> dict[str, str]:
    """Read one private, regular schema-2 metadata record without TOCTOU."""
    flags = os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        fail(f"metadata could not be opened safely: {exc}", exc)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            fail("metadata is not a regular file")
        if info.st_uid != os.geteuid() or info.st_nlink != 1 or info.st_mode & SAFE_FILE_MODE_MASK:
            fail("metadata ownership, links, or mode are unsafe")
        if info.st_size > _MAX_METADATA_BYTES:
            fail("metadata exceeds maximum allowed size")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            raw = handle.read(_MAX_METADATA_BYTES + 1)
    finally:
        os.close(fd)
    if len(raw) > _MAX_METADATA_BYTES:
        fail("metadata exceeds maximum allowed size")
    fields: dict[str, str] = {}
    for line in raw.decode("ascii").splitlines():
        key, separator, value = line.partition("=")
        if not separator or key in fields or not value or not value.isprintable():
            fail("metadata contains an invalid or duplicate field")
        fields[key] = value
    if set(fields) != EXPECTED_METADATA_FIELDS or fields.get("schema") != "2":
        fail("metadata schema is unsupported")
    return fields


def validate_metadata(raw_path: str, raw_root: str, name: str, owner: str) -> int:
    """Validate deletion authority for one exact metadata record."""
    path = lexical(raw_path)
    root = lexical(raw_root)
    expected = root / ".meta" / name
    if path != expected:
        fail("metadata path is outside its exact reserved slot")
    fields = _metadata_fields(path)
    if fields["name"] != name or fields["path"] != str(root / name):
        fail("metadata name/path binding is inconsistent")
    actual_owner = fields["owner"]
    if owner not in ("any", actual_owner):
        fail(f"metadata owner is {actual_owner}, expected {owner}")
    if actual_owner not in {"agent", "work"}:
        fail("metadata owner is unsupported")
    identifier = name.removeprefix("work-")
    if actual_owner == "work":
        if not name.startswith("work-") or fields["branch"] != f"work/{identifier}":
            fail("work metadata violates reserved name/branch binding")
    elif name.startswith("work-"):
        fail("agent metadata may not occupy a reserved work-* name")
    return 0


def _selftest() -> int:
    """Run deterministic tempfile selftests for workspace_guard."""
    with tempfile.TemporaryDirectory() as td:
        base = Path(td).resolve()
        ws_root = base / "ws"
        upstream = base / "upstream"
        upstream.mkdir(mode=0o700)

        v_root, v_up = validate_root(str(ws_root), str(upstream))
        if v_root != ws_root or v_up != upstream:
            fail("validate_root returned unexpected paths")

        fd = open_lock(v_root)
        os.close(fd)

        meta_dir = v_root / ".meta"
        meta_dir.mkdir(mode=0o700)
        agent_meta = meta_dir / "agent-1"
        def _write_meta(target: Path, owner: str, name: str, branch: str) -> None:
            target.write_text(
                f"schema=2\nname={name}\ncreated=2026-12-25T00:00:00Z\nby=tester\n"
                f"ref=origin/main\nbase_commit={'a' * 40}\npath={v_root / name}\n"
                f"branch={branch}\nowner={owner}\n",
                encoding="ascii",
            )
            target.chmod(0o600)

        _write_meta(agent_meta, "agent", "agent-1", "feat/x")
        if validate_metadata(str(agent_meta), str(v_root), "agent-1", "agent") != 0:
            fail("valid agent metadata failed")

        work_meta = meta_dir / "work-abc"
        _write_meta(work_meta, "work", "work-abc", "work/abc")
        if validate_metadata(str(work_meta), str(v_root), "work-abc", "work") != 0:
            fail("valid work metadata failed")

        sym = meta_dir / "sym-1"
        sym.symlink_to(agent_meta)
        big = meta_dir / "big-1"
        big.write_bytes(b"a=1\n" * (_MAX_METADATA_BYTES // 2))
        big.chmod(0o600)
        bad_work = meta_dir / "work-hijack"
        _write_meta(bad_work, "agent", "work-hijack", "x")
        bad_work.chmod(0o600)

        bad_cases = [
            ("wrong-owner", (str(agent_meta), str(v_root), "agent-1", "work")),
            ("outside-slot", (str(v_root / "agent-1"), str(v_root), "agent-1", "agent")),
            ("symlink-meta", (str(sym), str(v_root), "sym-1", "agent")),
            ("oversized-meta", (str(big), str(v_root), "big-1", "agent")),
            ("reserved-name", (str(bad_work), str(v_root), "work-hijack", "any")),
        ]
        for label, args in bad_cases:
            try:
                validate_metadata(*args)
            except GuardError:
                continue
            fail(f"expected GuardError for {label}")

    print("workspace_guard selftest: PASS")
    return 0


def main(argv: list[str]) -> int:
    """Dispatch the private lock wrapper, metadata validator, or selftest."""
    try:
        if argv == ["--selftest"]:
            return _selftest()
        if len(argv) >= LOCK_ARGC_MIN and argv[0] == "lock" and argv[4] == "--":
            return run_locked(argv[1], argv[2], argv[3], argv[5:])
        if len(argv) == METADATA_ARGC and argv[0] == "metadata":
            return validate_metadata(argv[1], argv[2], argv[3], argv[4])
        fail("invalid workspace guard invocation")
    except (GuardError, OSError, UnicodeError) as exc:
        print(f"workspace guard: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
