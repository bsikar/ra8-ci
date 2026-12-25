# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Shared both-direction selftest scaffolding for the ``check_*.py`` gates.

Every gate in this tree is required to prove itself in both directions -- it
must FIRE on a broken input and stay QUIET on a good one -- because a checker
that has quietly stopped matching is this repository's dominant defect class
and reports success forever.

Four gates had grown a byte-identical copy of that scaffolding:
``check_asm``, ``check_gitignore_scope`` and
``check_lint_coverage`` each carried the same ``_expect`` and the same
report-and-exit tail, down to the docstring. Four copies of an assertion
helper is four places for the reporting convention to drift, and drift in a
selftest is invisible by construction. They share this module instead.

This is deliberately not a unittest/pytest layer. The gates run as standalone
scripts from the removed pre-commit hook and from ``scripts/ci.sh`` with no test
runner on PATH, and their selftest output is read by humans in a CI log.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import sys
from collections.abc import Sequence


def expect(cond: bool, label: str, failures: list[str]) -> None:
    """Record one selftest assertion and print its pass/fail line.

    Accumulates into ``failures`` instead of raising, so one failing
    assertion does not hide the ones after it -- the value of a
    both-direction selftest is the whole picture, not the first breakage.
    """
    print(f"  [{'ok' if cond else 'FAIL'}] {label}")
    if not cond:
        failures.append(label)


def report(failures: Sequence[str]) -> int:
    """Print the closing verdict for a selftest run and return its exit code.

    Returns 1 when anything failed (listing each failed assertion on stderr),
    0 when every assertion held in both directions.
    """
    if failures:
        print(f"\nSELFTEST FAILED: {len(failures)} assertion(s)", file=sys.stderr)
        for item in failures:
            print(f"  {item}", file=sys.stderr)
        return 1
    print("selftest: all assertions held (both directions).")
    return 0


def _selftest() -> list[str]:
    """Prove expect() and report() handle pass and fail paths in both directions."""
    problems: list[str] = []
    recorded: list[str] = []
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        expect(cond=True, label="good check", failures=recorded)
        expect(cond=False, label="bad check", failures=recorded)
    stdout_text = out.getvalue()
    if "[ok] good check" not in stdout_text or "[FAIL] bad check" not in stdout_text:
        problems.append(f"expect() output drifted: {stdout_text!r}")
    if recorded != ["bad check"]:
        problems.append(f"expect() recorded unexpected failures: {recorded!r}")

    pass_out = io.StringIO()
    pass_err = io.StringIO()
    with contextlib.redirect_stdout(pass_out), contextlib.redirect_stderr(pass_err):
        rc_ok = report(())
    if rc_ok != 0 or "all assertions held" not in pass_out.getvalue() or pass_err.getvalue():
        problems.append(f"report(()) failed: rc={rc_ok}")

    fail_out = io.StringIO()
    fail_err = io.StringIO()
    with contextlib.redirect_stdout(fail_out), contextlib.redirect_stderr(fail_err):
        rc_bad = report(("first", "second"))
    if (
        rc_bad != 1
        or "2 assertion(s)" not in fail_err.getvalue()
        or "first" not in fail_err.getvalue()
        or "second" not in fail_err.getvalue()
    ):
        problems.append(f"report(failures) failed: rc={rc_bad}, err={fail_err.getvalue()!r}")
    return problems


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint supporting deterministic offline --selftest execution."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--selftest",
        action="store_true",
        help="run selftest_assert both-direction self-tests",
    )
    args = parser.parse_args(argv)
    if not args.selftest:
        parser.error("use --selftest (or import this helper module)")
    problems = _selftest()
    if problems:
        for problem in problems:
            print(f"selftest_assert: {problem}", file=sys.stderr)
        return 1
    print("selftest_assert.py --selftest: ALL PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
