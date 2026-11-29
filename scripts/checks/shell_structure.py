#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Judge a shell program's outer structure with shfmt."""

from __future__ import annotations

import json
import shutil
import subprocess

SHFMT_SEARCH_PATH = "/usr/local/bin:/usr/bin:/opt/homebrew/bin:/opt/local/bin"


def single_outer_if(text: str) -> bool | None:
    """Return whether shfmt parses the whole program as one outer if.

    None means the structural parse could not run at all: shfmt is not
    installed or its output was unusable. Callers must refuse to certify
    structure and say so, never treat that state as a structural violation.
    """
    shfmt = shutil.which("shfmt", path=SHFMT_SEARCH_PATH)
    if shfmt is None:
        return None
    result = subprocess.run(  # noqa: S603 - fixed absolute executable from a closed path.
        [shfmt, "--to-json"],
        input=text,
        text=True,
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        return False
    try:
        tree = json.loads(result.stdout)
    except json.JSONDecodeError:
        return None
    statements = tree.get("Stmts", [])
    return len(statements) == 1 and statements[0].get("Cmd", {}).get("Type") == "IfClause"
