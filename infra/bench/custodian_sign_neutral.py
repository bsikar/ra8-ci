#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Fixed custodian entrypoint for neutral hardware receipt signing."""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

RA8CI_BIN = "/usr/local/bin/ra8ci"
PROFILE_PATH = "/etc/ra8ci/ek-ra8d2-neutral-profile.json"
KEY_FILE_PATH = "/etc/ra8ci/neutral-signing.key"
DEFAULT_KEY_ID = "board-agent-star-v1"
SAFE_ENV = {"PATH": "/usr/local/bin:/usr/bin:/bin"}
SELFTEST_ARGC = 2


def build_exec_argv(key_id: str = DEFAULT_KEY_ID) -> list[str]:
    """Return fixed argv for `ra8ci hil sign-neutral`."""
    return [
        RA8CI_BIN,
        "hil",
        "sign-neutral",
        "--profile",
        PROFILE_PATH,
        "--key-id",
        key_id,
        "--key-file",
        KEY_FILE_PATH,
    ]


def _check_regular_root_file(
    path: str, *, require_private: bool = False, expected_uid: int = 0
) -> None:
    """Refuse symlinks, non-regular files, untrusted ownership, or unsafe modes."""
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        msg = f"{path} must be a regular non-symlink file"
        raise RuntimeError(msg)
    if st.st_uid != expected_uid:
        msg = f"{path} must be owned by uid {expected_uid}"
        raise RuntimeError(msg)
    perm = stat.S_IMODE(st.st_mode)
    if require_private and perm & 0o077 != 0:
        msg = f"{path} must not be group/world accessible"
        raise RuntimeError(msg)
    if perm & 0o022 != 0:
        msg = f"{path} must not be group/world writable"
        raise RuntimeError(msg)


def _run_selftest() -> None:
    """Validate fixed command vector and file boundary checks."""
    argv = build_exec_argv()
    assert_cond = (
        argv[0] == RA8CI_BIN
        and argv[1:3] == ["hil", "sign-neutral"]
        and PROFILE_PATH in argv
        and KEY_FILE_PATH in argv
        and SAFE_ENV == {"PATH": "/usr/local/bin:/usr/bin:/bin"}
    )
    if not assert_cond:
        msg = f"unexpected exec argv: {argv!r}"
        raise AssertionError(msg)
    this_file = str(Path(__file__).resolve())
    if os.name != "nt":
        _check_regular_root_file(this_file, expected_uid=os.getuid())
        try:
            _check_regular_root_file(this_file, expected_uid=os.getuid() + 1)
        except RuntimeError:
            pass
        else:
            msg = "accepted file owned by unexpected uid"
            raise AssertionError(msg)
    print("custodian_sign_neutral.py --selftest: PASS")


def main() -> None:
    """Validate arguments and exec into `ra8ci hil sign-neutral` with clean env."""
    if len(sys.argv) == SELFTEST_ARGC and sys.argv[1] == "--selftest":
        _run_selftest()
        return
    if len(sys.argv) != 1:
        sys.stderr.write("error: ra8-custodian-sign-neutral takes no CLI arguments\n")
        raise SystemExit(2)
    try:
        for path, private in ((RA8CI_BIN, False), (PROFILE_PATH, False), (KEY_FILE_PATH, True)):
            _check_regular_root_file(path, require_private=private)
    except (OSError, RuntimeError) as err:
        sys.stderr.write(f"error: {err}\n")
        raise SystemExit(1) from err
    argv = build_exec_argv()
    os.execve(argv[0], argv, SAFE_ENV)  # noqa: S606 -- fixed validated path and args


if __name__ == "__main__":
    main()
