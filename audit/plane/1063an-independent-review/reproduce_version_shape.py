"""Reproduce installed plain-string version parsing with no NAS/host access."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, sys.argv.pop(1))
import metadata_v3

version = b"TrueNAS-25.04.0\n"
if (
    hashlib.sha256(version).hexdigest()
    != "bf761917628f0ee7e21deace7bc6605ea3bd8b77c1fc88c11de683ba3c2c153d"
):
    message = "installed shape evidence mismatch"
    raise RuntimeError(message)
calls = []


def query(argv: list[str]) -> str:
    """Return only the pinned synthetic metadata command responses."""
    calls.append(argv)
    if argv == [
        "/usr/sbin/zfs",
        "get",
        "-Hp",
        "-r",
        "-o",
        "name,property,value,source",
        "all",
        "raid-z2",
    ]:
        return ""
    if argv == ["/usr/bin/midclt", "call", "sharing.nfs.query", "[]", "{}"]:
        return "[]"
    if argv == ["/usr/bin/midclt", "call", "core.get_methods"]:
        return "{}"
    if argv == ["/usr/bin/midclt", "call", "system.version"]:
        return version.decode()
    message = "unexpected query refused"
    raise AssertionError(message)


def binary(path: Path) -> bytes:
    """Return inert bytes only for the explicitly named metadata binaries."""
    if str(path) not in ("/usr/bin/midclt", "/usr/sbin/zfs", "/usr/sbin/zpool"):
        message = "unexpected binary read refused"
        raise AssertionError(message)
    return b"inert-binary"


with patch.object(metadata_v3, "query", query), patch.object(Path, "read_bytes", binary):
    try:
        metadata_v3.snapshot()
    except json.JSONDecodeError as error:
        print(
            json.dumps(
                {
                    "reproduced": True,
                    "exception": type(error).__name__,
                    "error": str(error),
                    "queries": calls,
                    "real_queries": 0,
                    "mutations": 0,
                }
            )
        )
    else:
        message = "expected installed plain version shape to fail"
        raise AssertionError(message)
