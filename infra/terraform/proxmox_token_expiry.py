#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Check expiry, privsep, and scoped ACLs of the Proxmox lab API token."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from datetime import UTC, datetime
from unittest.mock import patch

PROXMOX_USER = "terraform-lab@pve"
TOKEN_ID = "lab"  # noqa: S105 -- public Proxmox token identifier, not a secret
DEFAULT_NODE = "pve1"
SECONDS_PER_DAY = 86400
WARN_DAYS = 14
WARN_WINDOW_SECONDS = WARN_DAYS * SECONDS_PER_DAY
PRIVSEP_ENABLED = 1
SSH_TIMEOUT_SECONDS = 5
SUBPROCESS_TIMEOUT_SECONDS = 15
REMAINING_OK_DAYS = 90
REMAINING_WARN_DAYS = 10
PRINTABLE_ASCII_MIN = 32
ASCII_DEL = 127


def _require_int(entry: dict[str, object], field: str) -> int:
    """Extract a non-boolean integer field from a Proxmox token record."""
    value = entry.get(field)
    if isinstance(value, bool) or not isinstance(value, int):
        msg = f"token record field {field!r} is missing or not an integer"
        raise TypeError(msg)
    return value


def evaluate_token_list(records: object, now: int) -> tuple[str | None, str]:
    """Validate bounded expiry and privsep, returning `(warning_or_none, summary)`."""
    if not isinstance(records, list):
        msg = "pveum token list output must be a JSON array"
        raise TypeError(msg)
    matches = [
        item for item in records if isinstance(item, dict) and item.get("tokenid") == TOKEN_ID
    ]
    if len(matches) != 1:
        msg = f"expected one {TOKEN_ID!r} token for {PROXMOX_USER}, found {len(matches)}"
        raise ValueError(msg)
    entry = matches[0]
    privsep = _require_int(entry, "privsep")
    if privsep != PRIVSEP_ENABLED:
        msg = f"Proxmox token {PROXMOX_USER}!{TOKEN_ID} does not enforce privsep=1"
        raise ValueError(msg)
    expire = _require_int(entry, "expire")
    if expire <= 0:
        msg = f"Proxmox token {PROXMOX_USER}!{TOKEN_ID} has unbounded expiry (expire=0)"
        raise ValueError(msg)
    remaining = expire - now
    if remaining <= 0:
        iso_expired = datetime.fromtimestamp(expire, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        msg = f"Proxmox token {PROXMOX_USER}!{TOKEN_ID} expired at {iso_expired}"
        raise ValueError(msg)
    iso_ts = datetime.fromtimestamp(expire, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    days_left = remaining // SECONDS_PER_DAY
    summary = f"token={PROXMOX_USER}!{TOKEN_ID} privsep=1 expires={iso_ts} ({days_left}d remaining)"
    if remaining <= WARN_WINDOW_SECONDS:
        warning = (
            f"WARNING: Proxmox token {PROXMOX_USER}!{TOKEN_ID} expires within "
            f"{WARN_DAYS} days ({iso_ts}, {days_left}d remaining)"
        )
        return warning, summary
    return None, summary


def evaluate_token_acls(acls: object, node: str = DEFAULT_NODE) -> None:
    """Verify the lab token holds the four scoped ACLs and zero root ACLs."""
    if not isinstance(acls, list):
        msg = "pveum acl list output must be a JSON array"
        raise TypeError(msg)
    token_ugid = f"{PROXMOX_USER}!{TOKEN_ID}"
    granted: set[tuple[str, str]] = set()
    for row in acls:
        if not isinstance(row, dict):
            continue
        if row.get("type") != "token" or row.get("ugid") != token_ugid:
            continue
        path = row.get("path")
        roleid = row.get("roleid")
        if path == "/":
            msg = f"Proxmox token {token_ugid} must not hold a root '/' ACL"
            raise ValueError(msg)
        if isinstance(path, str) and isinstance(roleid, str):
            granted.add((path, roleid))
    required = {
        (f"/nodes/{node}", "PVEAuditor"),
        ("/pool/ra8-tf-lab", "RA8TerraformLab"),
        ("/storage/ra8-tf-lab", "RA8TerraformLab"),
        ("/sdn/zones/localnetwork/vmbr19", "RA8TerraformLab"),
    }
    missing = sorted(required - granted)
    if missing:
        formatted = ", ".join(f"{path}:{role}" for path, role in missing)
        msg = f"Proxmox token {token_ugid} is missing required ACL(s): {formatted}"
        raise ValueError(msg)


def _validate_ssh_alias(ssh_alias: str) -> str:
    """Reject empty, leading-dash, whitespace, or control-char SSH host aliases."""
    if (
        not ssh_alias
        or ssh_alias.startswith("-")
        or any(
            ch.isspace() or ord(ch) < PRINTABLE_ASCII_MIN or ord(ch) == ASCII_DEL
            for ch in ssh_alias
        )
    ):
        msg = f"invalid SSH alias: {ssh_alias!r}"
        raise ValueError(msg)
    return ssh_alias


def _ssh_pveum_json(ssh_alias: str, *pveum_args: str) -> object:
    """Run one read-only `pveum` JSON query over SSH without a remote shell."""
    safe_alias = _validate_ssh_alias(ssh_alias)
    argv = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "RequestTTY=no",
        "-o",
        f"ConnectTimeout={SSH_TIMEOUT_SECONDS}",
        "--",
        safe_alias,
        "sudo",
        "-n",
        "pveum",
        *pveum_args,
        "--output-format",
        "json",
    ]
    try:
        proc = subprocess.run(  # noqa: S603 -- fixed ssh and pveum argv
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
            timeout=SUBPROCESS_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        msg = f"Proxmox metadata query failed ({' '.join(pveum_args)}): {exc}"
        raise RuntimeError(msg) from exc
    if proc.returncode != 0:
        detail = proc.stderr.strip() or f"ssh exit {proc.returncode}"
        msg = f"Proxmox metadata query failed ({' '.join(pveum_args)}): {detail}"
        raise RuntimeError(msg)
    return json.loads(proc.stdout)


def check_live(ssh_alias: str = "pve", node: str = DEFAULT_NODE) -> int:
    """Query Proxmox token metadata and ACLs over SSH without touching secrets."""
    try:
        tokens = _ssh_pveum_json(ssh_alias, "user", "token", "list", PROXMOX_USER)
        acls = _ssh_pveum_json(ssh_alias, "acl", "list")
        warning, summary = evaluate_token_list(tokens, int(time.time()))
        evaluate_token_acls(acls, node=node)
    except (RuntimeError, json.JSONDecodeError, TypeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if warning is not None:
        print(warning, file=sys.stderr)
    print(f"proxmox token check: PASS ({summary}, acls=4/4)")
    return 0


def _assert_passes(
    records: list[dict[str, object]],
    now: int,
    *,
    expect_warn: bool,
) -> None:
    """Assert valid token metadata passes and warns only inside the 14-day window."""
    warning, summary = evaluate_token_list(records, now)
    if expect_warn and warning is None:
        msg = f"expected expiry warning, got none ({summary})"
        raise AssertionError(msg)
    if not expect_warn and warning is not None:
        msg = f"unexpected expiry warning: {warning}"
        raise AssertionError(msg)


def _assert_fails(records: object, now: int, label: str) -> None:
    """Assert invalid or expired token metadata raises a validation error."""
    try:
        evaluate_token_list(records, now)
    except (TypeError, ValueError):
        return
    msg = f"selftest expected failure for {label}"
    raise AssertionError(msg)


def _selftest_acls() -> None:
    """Assert positive and negative token ACL checks behave in both directions."""
    ugid = f"{PROXMOX_USER}!{TOKEN_ID}"
    valid = [
        {"path": "/nodes/pve1", "roleid": "PVEAuditor", "type": "token", "ugid": ugid},
        {"path": "/pool/ra8-tf-lab", "roleid": "RA8TerraformLab", "type": "token", "ugid": ugid},
        {"path": "/storage/ra8-tf-lab", "roleid": "RA8TerraformLab", "type": "token", "ugid": ugid},
        {
            "path": "/sdn/zones/localnetwork/vmbr19",
            "roleid": "RA8TerraformLab",
            "type": "token",
            "ugid": ugid,
        },
    ]
    evaluate_token_acls(valid, node=DEFAULT_NODE)
    for bad, label in (
        (valid[:-1], "missing token ACL"),
        (
            [*valid, {"path": "/", "roleid": "PVEAuditor", "type": "token", "ugid": ugid}],
            "root ACL",
        ),
    ):
        try:
            evaluate_token_acls(bad, node=DEFAULT_NODE)
        except ValueError:
            continue
        msg = f"ACL selftest expected failure for {label}"
        raise AssertionError(msg)


def _selftest_ssh_guards() -> None:
    """Verify SSH option-injection refusal and TimeoutExpired wrapping."""
    for bad_alias in ("", "-oProxyCommand=id", "pve host", "pve\n"):
        try:
            _validate_ssh_alias(bad_alias)
        except ValueError:
            continue
        msg = f"expected ValueError for unsafe SSH alias {bad_alias!r}"
        raise AssertionError(msg)
    _validate_ssh_alias("pve")

    seen_argv: list[str] = []

    def _timeout_run(argv: list[str], **_kwargs: object) -> object:
        seen_argv.extend(argv)
        raise subprocess.TimeoutExpired(argv, SUBPROCESS_TIMEOUT_SECONDS)

    with patch.object(subprocess, "run", side_effect=_timeout_run):
        rc = check_live("pve")
    if rc != 1:
        msg = f"check_live must return 1 on SSH timeout, got {rc}"
        raise AssertionError(msg)
    if "--" not in seen_argv or seen_argv[seen_argv.index("--") + 1] != "pve":
        msg = f"expected '--' immediately before ssh_alias, got {seen_argv!r}"
        raise AssertionError(msg)


def selftest() -> int:
    """Verify bounded expiry, 14-day warning, privsep, and ACL boundary checks."""
    now = 1_800_000_000
    _assert_passes(
        [{"tokenid": TOKEN_ID, "privsep": 1, "expire": now + REMAINING_OK_DAYS * SECONDS_PER_DAY}],
        now,
        expect_warn=False,
    )
    _assert_passes(
        [
            {
                "tokenid": TOKEN_ID,
                "privsep": 1,
                "expire": now + REMAINING_WARN_DAYS * SECONDS_PER_DAY,
            }
        ],
        now,
        expect_warn=True,
    )
    _assert_fails([{"tokenid": TOKEN_ID, "privsep": 1, "expire": now - 1}], now, "expired token")
    _assert_fails([{"tokenid": TOKEN_ID, "privsep": 1, "expire": 0}], now, "unbounded expiry")
    _assert_fails(
        [{"tokenid": TOKEN_ID, "privsep": 0, "expire": now + REMAINING_OK_DAYS * SECONDS_PER_DAY}],
        now,
        "privsep disabled",
    )
    _assert_fails(
        [{"tokenid": "other", "privsep": 1, "expire": now + REMAINING_OK_DAYS * SECONDS_PER_DAY}],
        now,
        "missing token",
    )
    _selftest_acls()
    _selftest_ssh_guards()
    print("proxmox_token_expiry.py --selftest: PASS")
    return 0


def main() -> int:
    """Parse CLI arguments and run either the offline selftest or live check."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", nargs="?", choices=["check"])
    parser.add_argument("--ssh-alias", default="pve")
    parser.add_argument("--node", default=DEFAULT_NODE)
    parser.add_argument("--selftest", action="store_true")
    args = parser.parse_args()
    if args.selftest:
        return selftest()
    if args.action != "check":
        parser.error("check action or --selftest is required")
    return check_live(args.ssh_alias, node=args.node)


if __name__ == "__main__":
    sys.exit(main())
