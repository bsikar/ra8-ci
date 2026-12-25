#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Fixed custodian entrypoint for neutral hardware receipt signing."""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

RA8_CI_BIN = "/usr/local/bin/ra8-ci"
PROFILE_DIR = "/etc/ra8-ci"
DEFAULT_BOARD_ID = "ek-ra8d2"
PROFILE_PATH = f"{PROFILE_DIR}/{DEFAULT_BOARD_ID}-neutral-profile.json"
KEY_FILE_PATH = "/etc/ra8-ci/neutral-signing.key"
DEFAULT_KEY_ID = "board-agent-star-v1"
SAFE_ENV = {"PATH": "/usr/local/bin:/usr/bin:/bin"}
SELFTEST_ARGC = 2
BOARD_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
MAX_CHALLENGE_BYTES = 16 * 1024
SIGN_TIMEOUT_SECONDS = 30
TIMEOUT_EXIT_CODE = 124


def profile_path_for_board(board_id: str) -> str:
    """Return validated neutral profile path for a board identifier."""
    if not isinstance(board_id, str) or BOARD_ID_RE.fullmatch(board_id) is None:
        msg = f"invalid board_id: {board_id!r}"
        raise RuntimeError(msg)
    return f"{PROFILE_DIR}/{board_id}-neutral-profile.json"


def extract_board_id(raw: bytes) -> str:
    """Parse and validate board_id from a neutral challenge JSON payload."""
    payload = json.loads(raw.decode("utf-8"))
    if not isinstance(payload, dict):
        msg = "neutral challenge payload must be a JSON object"
        raise TypeError(msg)
    board_id = payload.get("board_id")
    if not isinstance(board_id, str) or BOARD_ID_RE.fullmatch(board_id) is None:
        msg = f"invalid board_id in neutral challenge: {board_id!r}"
        raise RuntimeError(msg)
    return board_id


def _read_bounded_challenge() -> bytes:
    """Read bounded neutral challenge bytes from stdin."""
    raw = sys.stdin.buffer.read(MAX_CHALLENGE_BYTES + 1)
    if len(raw) > MAX_CHALLENGE_BYTES:
        msg = f"neutral challenge exceeds {MAX_CHALLENGE_BYTES} bytes"
        raise RuntimeError(msg)
    return raw


def build_exec_argv(key_id: str = DEFAULT_KEY_ID, profile_path: str = PROFILE_PATH) -> list[str]:
    """Return fixed argv for `ra8ci hil sign-neutral`."""
    return [
        RA8_CI_BIN,
        "hil",
        "sign-neutral",
        "--profile",
        profile_path,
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


def _assert_selftest_invalid_inputs() -> None:
    """Assert invalid board IDs and payloads are rejected."""
    bad_boards = ("../etc/passwd", "ek-ra8d2/foo", "", "-bad", "BAD")
    for bad in bad_boards:
        try:
            profile_path_for_board(bad)
        except RuntimeError:
            pass
        else:
            msg = f"accepted invalid board_id {bad!r}"
            raise AssertionError(msg)

    for raw in (b"[]", b'{"board_id":"../oops"}', b'{"board_id":123}', b"{}"):
        try:
            extract_board_id(raw)
        except (RuntimeError, TypeError):
            pass
        else:
            msg = f"accepted invalid challenge payload {raw!r}"
            raise AssertionError(msg)


def _run_selftest() -> None:
    """Validate fixed command vector, board parsing, and file boundary checks."""
    argv = build_exec_argv()
    assert_cond = (
        argv[0] == RA8_CI_BIN
        and argv[1:3] == ["hil", "sign-neutral"]
        and PROFILE_PATH in argv
        and KEY_FILE_PATH in argv
        and SAFE_ENV == {"PATH": "/usr/local/bin:/usr/bin:/bin"}
    )
    if not assert_cond:
        msg = f"unexpected exec argv: {argv!r}"
        raise AssertionError(msg)
    if extract_board_id(b'{"board_id":"fpb-ra4t1"}') != "fpb-ra4t1":
        msg = "failed to extract valid board_id"
        raise AssertionError(msg)
    if profile_path_for_board("fpb-ra8e1") != "/etc/ra8-ci/fpb-ra8e1-neutral-profile.json":
        msg = "unexpected profile path for fpb-ra8e1"
        raise AssertionError(msg)
    custom_argv = build_exec_argv(profile_path="/etc/ra8-ci/fpb-ra4t1-neutral-profile.json")
    if "/etc/ra8-ci/fpb-ra4t1-neutral-profile.json" not in custom_argv:
        msg = f"unexpected custom exec argv: {custom_argv!r}"
        raise AssertionError(msg)
    _assert_selftest_invalid_inputs()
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
    with patch.object(
        subprocess,
        "run",
        side_effect=subprocess.TimeoutExpired([RA8_CI_BIN], SIGN_TIMEOUT_SECONDS),
    ):
        rc = _run_signer(argv, b'{"board_id":"ek-ra8d2"}')
        if rc != TIMEOUT_EXIT_CODE:
            msg = f"expected rc={TIMEOUT_EXIT_CODE} on signer timeout, got {rc}"
            raise AssertionError(msg)
    print("custodian_sign_neutral.py --selftest: PASS")


def _run_signer(argv: list[str], raw: bytes) -> int:
    """Execute the validated signer binary with a bounded timeout."""
    try:
        proc = subprocess.run(  # noqa: S603 -- fixed validated binary and args
            argv,
            input=raw,
            env=SAFE_ENV,
            check=False,
            timeout=SIGN_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        sys.stderr.write(f"error: neutral signer timed out after {SIGN_TIMEOUT_SECONDS}s\n")
        return TIMEOUT_EXIT_CODE
    except OSError as err:
        sys.stderr.write(f"error: failed to execute neutral signer: {err}\n")
        return 1
    return proc.returncode


def main() -> None:
    """Validate arguments and run `ra8ci hil sign-neutral` with clean env."""
    if len(sys.argv) == SELFTEST_ARGC and sys.argv[1] == "--selftest":
        _run_selftest()
        return
    if len(sys.argv) != 1:
        sys.stderr.write("error: ra8-custodian-sign-neutral takes no CLI arguments\n")
        raise SystemExit(2)
    try:
        raw = _read_bounded_challenge()
        board_id = extract_board_id(raw)
        profile_path = profile_path_for_board(board_id)
        for path, private in ((RA8_CI_BIN, False), (profile_path, False), (KEY_FILE_PATH, True)):
            _check_regular_root_file(path, require_private=private)
    except (OSError, RuntimeError, TypeError, UnicodeDecodeError, json.JSONDecodeError) as err:
        sys.stderr.write(f"error: {err}\n")
        raise SystemExit(1) from err
    argv = build_exec_argv(profile_path=profile_path)
    raise SystemExit(_run_signer(argv, raw))


if __name__ == "__main__":
    main()
