# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Structural Markdown inline-link parsing without hiding malformed prose."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence


def split_link_destination(raw: str) -> str:
    """Discard a Markdown link title while retaining an angle-wrapped target."""
    raw = raw.strip()
    if not raw:
        return ""
    if raw.startswith("<") and ">" in raw:
        return raw[1 : raw.index(">")]
    depth = 0
    for index, char in enumerate(raw):
        if char == "(":
            depth += 1
        elif char == ")" and depth:
            depth -= 1
        elif char.isspace() and depth == 0:
            return raw[:index]
    return raw


def _balanced_target_end(line: str, start: int) -> int | None:
    """Return the closing parenthesis for one proven-balanced destination."""
    index = start
    depth = 1
    angle = False
    escaped = False
    while index < len(line):
        char = line[index]
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == "<" and depth == 1 and not line[start:index].strip():
            angle = True
        elif char == ">" and angle:
            angle = False
        elif not angle and char == "(":
            depth += 1
        elif not angle and char == ")":
            depth -= 1
            if depth == 0:
                return index
        index += 1
    return None


def inline_link_targets(line: str) -> list[str]:
    """Parse ``](destination)`` pairs with balanced parentheses."""
    targets: list[str] = []
    cursor = 0
    while True:
        opener = line.find("](", cursor)
        if opener < 0:
            break
        start = opener + 2
        end = _balanced_target_end(line, start)
        if end is not None:
            targets.append(split_link_destination(line[start:end]))
        cursor = end + 1 if end is not None else start
    return targets


def mask_inline_link_targets(line: str) -> str:
    """Blank balanced inline-link destinations before prose path scanning."""
    masked = list(line)
    cursor = 0
    while True:
        opener = line.find("](", cursor)
        if opener < 0:
            break
        start = opener + 2
        end = _balanced_target_end(line, start)
        if end is not None:
            masked[start:end] = " " * (end - start)
        cursor = end + 1 if end is not None else start
    return "".join(masked)


def run_selftest() -> int:
    """Verify balanced parens, angle destinations, titles with '<', and masking."""
    failures: list[str] = []

    if split_link_destination('<docs/a b.md> "title"') != "docs/a b.md":
        failures.append("split_link_destination failed on angle-wrapped path with spaces")
    if split_link_destination('docs/file(1).md "title"') != "docs/file(1).md":
        failures.append("split_link_destination failed on parenthesized filename")
    if split_link_destination("   ") != "":
        failures.append("split_link_destination did not return empty on whitespace")

    line = '[a](docs/foo(1).md) and [b](<docs/a b.md>) and [c](docs/bar.md "x < y")'
    got = inline_link_targets(line)
    expected = ["docs/foo(1).md", "docs/a b.md", "docs/bar.md"]
    if got != expected:
        failures.append(f"inline_link_targets mismatch: expected {expected}, got {got}")

    if inline_link_targets("[broken](docs/unclosed.md"):
        failures.append("inline_link_targets accepted unclosed link destination")

    masked = mask_inline_link_targets(line)
    if len(masked) != len(line) or "docs/foo(1).md" in masked or "docs/bar.md" in masked:
        failures.append("mask_inline_link_targets did not blank destinations preserving length")

    if failures:
        for item in failures:
            print(f"FAIL: {item}", file=sys.stderr)
        return 1
    print("markdown_link_lex.py --selftest: ALL PASS")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Run markdown_link_lex self-tests when invoked directly."""
    parser = argparse.ArgumentParser(description="Markdown inline-link lexer helper.")
    parser.add_argument("--selftest", action="store_true", help="Run built-in self-tests.")
    args = parser.parse_args(argv)
    if not args.selftest:
        parser.error("--selftest is required when invoking markdown_link_lex.py directly")
    return run_selftest()


if __name__ == "__main__":
    raise SystemExit(main())
