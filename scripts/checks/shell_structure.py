#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Judge a shell program's outer structure with shfmt."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys

SHFMT_SEARCH_PATH = "/usr/local/bin:/usr/bin:/opt/homebrew/bin:/opt/local/bin"
SHFMT_TIMEOUT_SECONDS = 15


def _is_single_outer_if_ast(tree: object) -> bool | None:
    """Judge one parsed shfmt JSON AST, returning None on unusable structure."""
    if not isinstance(tree, dict):
        return None
    statements = tree.get("Stmts")
    if statements is None:
        return False
    if not isinstance(statements, list):
        return None
    if len(statements) != 1:
        return False
    first = statements[0]
    if not isinstance(first, dict):
        return None
    cmd = first.get("Cmd")
    return isinstance(cmd, dict) and cmd.get("Type") == "IfClause"


def single_outer_if(text: str) -> bool | None:
    """Return whether shfmt parses the whole program as one outer if.

    None means the structural parse could not run at all: shfmt is not
    installed or its output was unusable. Callers must refuse to certify
    structure and say so, never treat that state as a structural violation.
    """
    shfmt = shutil.which("shfmt", path=SHFMT_SEARCH_PATH)
    if shfmt is None:
        return None
    try:
        result = subprocess.run(  # noqa: S603 - fixed absolute executable from a closed path.
            [shfmt, "--to-json"],
            input=text,
            text=True,
            capture_output=True,
            check=False,
            timeout=SHFMT_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return False
    try:
        tree = json.loads(result.stdout)
    except json.JSONDecodeError:
        return None
    return _is_single_outer_if_ast(tree)


def _selftest() -> list[str]:
    """Verify AST edge handling and live shfmt classification when installed."""
    failures: list[str] = []
    ast_cases: tuple[tuple[object, bool | None, str], ...] = (
        ({"Stmts": [{"Cmd": {"Type": "IfClause"}}]}, True, "single IfClause"),
        ({"Stmts": [{"Cmd": {"Type": "CallExpr"}}]}, False, "single CallExpr"),
        ({"Stmts": [{"Cmd": {"Type": "IfClause"}}, {"Cmd": {"Type": "CallExpr"}}]}, False, "two"),
        ({"Stmts": None}, False, "null Stmts (empty/comment file)"),
        ({"Type": "File"}, False, "omitted Stmts"),
        ({"Stmts": [{"Cmd": None}]}, False, "null Cmd"),
        ([], None, "non-dict JSON root"),
        ({"Stmts": "bad"}, None, "non-list Stmts"),
        ({"Stmts": ["bad"]}, None, "non-dict statement"),
    )
    for tree, expected, label in ast_cases:
        actual = _is_single_outer_if_ast(tree)
        if actual is not expected:
            failures.append(f"AST case {label!r}: expected {expected!r}, got {actual!r}")

    if shutil.which("shfmt", path=SHFMT_SEARCH_PATH) is not None:
        live_cases = (
            ("if true; then\n  echo ok\nfi\n", True, "single outer if"),
            ("echo a\nif true; then\n  echo ok\nfi\n", False, "leading statement"),
            ("# comment only\n", False, "comment-only file"),
            ("", False, "empty file"),
            ("if true; then\n", False, "syntax error"),
        )
        for text, expected, label in live_cases:
            actual = single_outer_if(text)
            if actual is not expected:
                failures.append(f"live shfmt {label!r}: expected {expected!r}, got {actual!r}")
    return failures


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint supporting deterministic offline --selftest execution."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--selftest",
        action="store_true",
        help="run shell outer-if structure self-tests",
    )
    args = parser.parse_args(argv)
    if not args.selftest:
        parser.error("use --selftest (or import this helper module)")
    failures = _selftest()
    if failures:
        for failure in failures:
            print(f"shell_structure: {failure}", file=sys.stderr)
        return 1
    print("shell_structure.py --selftest: ALL PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
