# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Authenticate executable and plugin trees before fleet control-plane use."""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
from pathlib import Path


def _relative_link_stays_confined(link_parent: Path, target_text: Path, authority: Path) -> bool:
    """Return whether a relative symlink never climbs above ``authority``."""
    try:
        stack = list(link_parent.relative_to(authority).parts)
    except ValueError:
        return False
    for part in target_text.parts:
        if part in ("", "."):
            continue
        if part == "..":
            if not stack:
                return False
            stack.pop()
        else:
            stack.append(part)
    return True


def _check_entry(entry: Path, authority: Path) -> list[str]:
    """Validate one directory entry under ``authority``."""
    try:
        entry.lstat()
    except OSError as exc:
        return [f"cannot lstat {entry}: {exc}"]
    if not entry.is_symlink():
        return []
    try:
        target_text = entry.readlink()
    except OSError as exc:
        return [f"cannot readlink {entry}: {exc}"]
    try:
        target = entry.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        return [f"broken collection link {entry}: {exc}"]
    errors: list[str] = []
    if (
        target_text.is_absolute()
        or not _relative_link_stays_confined(entry.parent, target_text, authority)
        or not target.is_relative_to(authority)
    ):
        errors.append(f"collection link escapes its root: {entry}")
    if not (target.is_file() or target.is_dir()):
        errors.append(f"collection link target is not a file or directory: {entry}")
    return errors


def confined_link_errors(root: Path) -> list[str]:
    """Return every broken, absolute, escaping, or unreadable entry below ``root``."""
    try:
        authority = root.resolve(strict=True)
    except OSError as exc:
        return [f"collection tree is unavailable: {exc}"]
    if root.absolute() != authority or root.is_symlink() or not root.is_dir():
        return ["collection tree root is not a real owned directory"]
    errors: list[str] = []

    def _on_walk_error(exc: OSError) -> None:
        errors.append(f"cannot traverse collection tree: {exc}")

    for dirpath, dirnames, filenames in os.walk(
        authority, followlinks=False, onerror=_on_walk_error
    ):
        dirnames.sort()
        filenames.sort()
        base = Path(dirpath)
        for name in (*dirnames, *filenames):
            errors.extend(_check_entry(base / name, authority))
    return errors


def _selftest() -> list[str]:
    """Verify contained links pass while escapes, loops, and unreadable dirs fail."""
    failures: list[str] = []
    with tempfile.TemporaryDirectory(prefix="ra8-path-auth-") as scratch:
        base = Path(scratch).resolve()
        tree = base / "collections"
        sub = tree / "ns"
        sub.mkdir(parents=True)
        (tree / "file.txt").write_text("ok\n", encoding="ascii")
        (sub / "good_link").symlink_to("../file.txt")
        if confined_link_errors(tree):
            failures.append("contained relative link was rejected")

        if not confined_link_errors(base / "missing"):
            failures.append("missing root was accepted")
        root_alias = base / "alias"
        root_alias.symlink_to(tree, target_is_directory=True)
        if not confined_link_errors(root_alias):
            failures.append("symlinked root was accepted")

        outside = base / "outside.txt"
        outside.write_text("secret\n", encoding="ascii")
        cases = (
            ("broken", Path("no-such-target"), "broken collection link"),
            ("abs", tree / "file.txt", "escapes its root"),
            ("direct_escape", Path("../../outside.txt"), "escapes its root"),
            (
                "bounce_escape",
                Path(f"../../{tree.name}/file.txt"),
                "escapes its root",
            ),
        )
        for name, target, expected in cases:
            link = sub / name
            link.symlink_to(target)
            errs = confined_link_errors(tree)
            if not any(expected in err for err in errs):
                failures.append(f"{name} link was not flagged with {expected!r}: {errs}")
            link.unlink()

        loop_a = sub / "loop_a"
        loop_b = sub / "loop_b"
        loop_a.symlink_to("loop_b")
        loop_b.symlink_to("loop_a")
        if not any("broken collection link" in err for err in confined_link_errors(tree)):
            failures.append("symlink loop was not flagged")
        loop_a.unlink()
        loop_b.unlink()

        if hasattr(os, "geteuid") and os.geteuid() != 0:
            locked = tree / "locked"
            locked.mkdir()
            locked.chmod(0o000)
            try:
                if not any("cannot traverse" in err for err in confined_link_errors(tree)):
                    failures.append("unreadable subdirectory was silently skipped")
            finally:
                locked.chmod(0o700)
    return failures


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint supporting deterministic offline --selftest execution."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--selftest",
        action="store_true",
        help="run path-authority symlink confinement self-tests",
    )
    args = parser.parse_args(argv)
    if not args.selftest:
        parser.error("use --selftest (or import this helper module)")
    failures = _selftest()
    if failures:
        for failure in failures:
            print(f"fleet_path_authority: {failure}", file=sys.stderr)
        return 1
    print("fleet_path_authority.py --selftest: ALL PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
