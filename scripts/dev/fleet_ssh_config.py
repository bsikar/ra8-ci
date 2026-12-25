# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Install or render the declaration-derived fleet SSH configuration."""

from __future__ import annotations

import argparse
import contextlib
import io
import os
import secrets
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any

import fleet_reach as fr

PRIVATE_DIR_MODE = 0o700
PRIVATE_FILE_MODE = 0o600
MAX_TEMP_ATTEMPTS = 16


def _write_private_atomic(path: Path, content: str) -> None:
    """Atomically write UTF-8 text with mode 0600, refusing symlink targets."""
    if path.is_symlink():
        message = f"refusing to overwrite symlinked SSH config path: {path}"
        raise OSError(message)
    if path.is_dir():
        message = f"SSH config target is a directory: {path}"
        raise OSError(message)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    for attr in ("O_CLOEXEC", "O_NOFOLLOW"):
        flags |= getattr(os, attr, 0)
    tmp_path: Path | None = None
    fd = -1
    for _ in range(MAX_TEMP_ATTEMPTS):
        candidate = path.parent / f".{path.name}.{secrets.token_hex(8)}.tmp"
        try:
            fd = os.open(candidate, flags, PRIVATE_FILE_MODE)
            tmp_path = candidate
            break
        except FileExistsError:
            continue
    if fd < 0 or tmp_path is None:
        message = f"cannot allocate private temporary file next to {path}"
        raise OSError(message)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = -1
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        tmp_path.chmod(PRIVATE_FILE_MODE)
        tmp_path.replace(path)
        tmp_path = None
    finally:
        if fd >= 0:
            os.close(fd)
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                tmp_path.unlink()


def _ensure_include(config: Path) -> str:
    """Put the generated fragment's Include line first in one SSH config."""
    header = (
        "# ra8-firmware: the CI fleet's machines, GENERATED from infra/fleet.yml.\n"
        "# Refresh with `just infra::ssh_config`.\n"
        f"{fr.SSH_INCLUDE_LINE}\n"
    )
    if config.is_symlink():
        message = f"refusing to modify symlinked SSH config: {config}"
        raise OSError(message)
    if not config.exists():
        _write_private_atomic(config, header)
        return f"created {config} with the include line"
    existing = config.read_text(encoding="utf-8")
    if any(line.strip() == fr.SSH_INCLUDE_LINE for line in existing.splitlines()):
        return f"{config} already includes it"
    _write_private_atomic(config, f"{header}\n{existing}")
    return f"prepended the include line to {config}"


def command(data: dict[str, Any], *, install: bool, ssh_dir: Path | None = None) -> int:
    """Print or install the fleet's generated SSH config fragment."""
    body = fr.render_ssh_config(data)
    if not install:
        print(body, end="")
        return 0
    target_dir = (Path.home() / ".ssh") if ssh_dir is None else ssh_dir
    target_dir.mkdir(mode=PRIVATE_DIR_MODE, parents=True, exist_ok=True)
    target_dir.chmod(PRIVATE_DIR_MODE)
    fragment = target_dir / fr.SSH_FRAGMENT_NAME
    _write_private_atomic(fragment, body)
    print(f"wrote {fragment} ({len(data['hosts'])} host(s))")
    print(_ensure_include(target_dir / "config"))
    return 0


def _selftest() -> list[str]:
    """Verify render-only, private atomic install, idempotency, and symlink refusal."""
    failures: list[str] = []
    sample: dict[str, Any] = {
        "hosts": {
            "box": {
                "summary": "selftest host",
                "connect": {
                    "address": "box.example.test",
                    "user": "tester",
                },
            }
        }
    }
    captured = io.StringIO()
    with contextlib.redirect_stdout(captured):
        rc = command(sample, install=False)
    if rc != 0 or "Host box" not in captured.getvalue():
        failures.append(f"render-only command() failed: rc={rc}")

    with tempfile.TemporaryDirectory(prefix="ra8-ssh-cfg-") as scratch:
        ssh_dir = Path(scratch) / ".ssh"
        with contextlib.redirect_stdout(io.StringIO()):
            rc1 = command(sample, install=True, ssh_dir=ssh_dir)
        fragment = ssh_dir / fr.SSH_FRAGMENT_NAME
        config = ssh_dir / "config"
        if rc1 != 0 or not fragment.is_file() or not config.is_file():
            failures.append("install command() did not create fragment and config")
        if stat.S_IMODE(fragment.stat().st_mode) != PRIVATE_FILE_MODE:
            failures.append("installed fragment is not mode 0600")
        if stat.S_IMODE(config.stat().st_mode) != PRIVATE_FILE_MODE:
            failures.append("created SSH config is not mode 0600")
        if _ensure_include(config) != f"{config} already includes it":
            failures.append("_ensure_include was not idempotent on second call")

        # Prepend onto an existing config without Include.
        config.write_text("Host legacy\n    HostName legacy.example.test\n", encoding="utf-8")
        msg = _ensure_include(config)
        updated = config.read_text(encoding="utf-8")
        if "prepended" not in msg or not updated.endswith("HostName legacy.example.test\n"):
            failures.append(f"_ensure_include failed to prepend cleanly: {msg}")
        if stat.S_IMODE(config.stat().st_mode) != PRIVATE_FILE_MODE:
            failures.append("_ensure_include did not preserve mode 0600 on prepend")

        # Symlink target must be refused.
        outside = Path(scratch) / "outside.conf"
        outside.write_text("Host keep\n", encoding="utf-8")
        config.unlink()
        config.symlink_to(outside)
        try:
            _ensure_include(config)
        except OSError:
            pass
        else:
            failures.append("_ensure_include accepted a symlinked config target")
    return failures


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint supporting deterministic offline --selftest execution."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--selftest",
        action="store_true",
        help="run fleet SSH config rendering and atomic-install self-tests",
    )
    args = parser.parse_args(argv)
    if not args.selftest:
        parser.error("use --selftest (or import this helper module)")
    failures = _selftest()
    if failures:
        for failure in failures:
            print(f"fleet_ssh_config: {failure}", file=sys.stderr)
        return 1
    print("fleet_ssh_config.py --selftest: ALL PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
