# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Raw typed-policy rows for the HIL shell domain.

The aggregate module converts these compact rows into ``ShellPolicy`` values.
Keeping HIL in a separate domain makes the authority reviewable without
letting the exhaustive aggregate exceed the repository file-size cap.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from typing import TypeAlias

ShellPolicyRow: TypeAlias = tuple[str, str, str, str, bool, bool]

HIL_POLICY_ROWS: tuple[ShellPolicyRow, ...] = (
    ("scripts/hil/all.sh", "privileged", "entry", "bash", True, False),
    ("scripts/hil/bench.sh", "privileged", "entry", "bash", False, False),
    ("scripts/hil/bench_contention.sh", "privileged", "entry", "bash", True, False),
    ("scripts/hil/bench_hold_and_work.sh", "privileged", "entry", "bash", True, False),
    ("scripts/hil/bench_unguarded_probe.sh", "privileged", "entry", "bash", True, False),
    ("scripts/hil/camera_livestream.sh", "privileged", "entry", "bash", True, False),
    ("scripts/hil/camera_picture.sh", "privileged", "entry", "bash", True, False),
    ("scripts/hil/camera_tunnel.sh", "privileged", "entry", "bash", True, False),
    ("scripts/hil/camera_video.sh", "privileged", "entry", "bash", True, False),
    ("scripts/hil/check_alive.sh", "privileged", "entry", "bash", True, False),
    ("scripts/hil/dev.sh", "privileged", "entry", "bash", True, False),
    ("scripts/hil/dlm_reset.sh", "privileged", "entry", "bash", True, False),
    ("scripts/hil/dlm_reset_local.sh", "privileged", "entry", "bash", True, False),
    ("scripts/hil/erase.sh", "privileged", "entry", "bash", True, False),
    ("scripts/hil/eth_tcp.sh", "privileged", "entry", "bash", True, False),
    ("scripts/hil/exit_low_power.sh", "privileged", "entry", "bash", True, False),
    ("scripts/hil/find_jlink.sh", "privileged", "entry", "bash", False, False),
    ("scripts/hil/flash.sh", "privileged", "entry", "bash", True, False),
    ("scripts/hil/flash_retry.sh", "privileged", "entry", "bash", True, False),
    ("scripts/hil/hid_test.sh", "privileged", "entry", "bash", True, False),
    ("scripts/hil/jlink_memprobe.sh", "privileged", "entry", "bash", True, False),
    ("scripts/hil/lib/bench_client.sh", "privileged", "sourced-only", "bash", False, True),
    ("scripts/hil/lib/bench_exit_traps_selftest.sh", "privileged", "entry", "bash", False, False),
    ("scripts/hil/lib/bench_host.sh", "privileged", "sourced-only", "bash", False, True),
    ("scripts/hil/lib/bench_human.sh", "privileged", "sourced-only", "bash", False, True),
    ("scripts/hil/lib/bench_lock.sh", "privileged", "sourced-only", "bash", False, True),
    ("scripts/hil/lib/bench_selftest.sh", "privileged", "sourced-only", "bash", False, True),
    ("scripts/hil/lib/hil_conf.sh", "privileged", "dual-use", "bash", False, True),
    ("scripts/hil/lib/preflash_guard.sh", "privileged", "sourced-only", "bash", False, True),
    ("scripts/hil/lib/privileged_helper.sh", "privileged", "sourced-only", "bash", False, True),
    ("scripts/hil/lib/python_env.sh", "privileged", "dual-use", "bash", True, True),
    ("scripts/hil/lib/rig_contract.sh", "privileged", "dual-use", "bash", True, True),
    ("scripts/hil/lib/rig_env.sh", "privileged", "sourced-only", "bash", False, True),
    ("scripts/hil/lib/tty_resolve.sh", "privileged", "sourced-only", "bash", False, True),
    ("scripts/hil/msc_test.sh", "privileged", "entry", "bash", True, False),
    ("scripts/hil/ppps.sh", "privileged", "entry", "bash", True, False),
    ("scripts/hil/probe.sh", "privileged", "entry", "bash", True, False),
    ("scripts/hil/recover.sh", "privileged", "entry", "bash", True, False),
    ("scripts/hil/reflash.sh", "privileged", "entry", "bash", True, False),
    ("scripts/hil/rtt_scrape.sh", "privileged", "entry", "bash", True, False),
    ("scripts/hil/run.sh", "privileged", "entry", "bash", True, False),
    ("scripts/hil/run_direct.sh", "privileged", "entry", "bash", False, False),
    ("scripts/hil/run_local.sh", "privileged", "entry", "bash", True, False),
    ("scripts/hil/tapo.sh", "privileged", "entry", "bash", True, False),
    ("scripts/hil/usb_test.sh", "privileged", "entry", "bash", True, False),
)


VALID_HIL_ROLES = frozenset({"entry", "sourced-only", "dual-use"})


def validate_hil_policy_rows(rows: Sequence[ShellPolicyRow] = HIL_POLICY_ROWS) -> list[str]:
    """Validate path domain, uniqueness, ordering, and invariants for HIL rows."""
    problems: list[str] = []
    seen: set[str] = set()
    previous = ""
    for path, trust, role, dialect, strict_mode, helper_lib in rows:
        if not path.startswith("scripts/hil/") or not path.endswith(".sh"):
            problems.append(f"HIL policy path outside scripts/hil/*.sh: {path!r}")
        if path in seen:
            problems.append(f"duplicate HIL policy path: {path!r}")
        if previous and path < previous:
            problems.append(f"HIL policy rows are not sorted at {path!r} after {previous!r}")
        seen.add(path)
        previous = path
        if trust != "privileged":
            problems.append(f"HIL policy row {path!r} has non-privileged trust {trust!r}")
        if role not in VALID_HIL_ROLES:
            problems.append(f"HIL policy row {path!r} has unknown role {role!r}")
        if dialect != "bash":
            problems.append(f"HIL policy row {path!r} has non-bash dialect {dialect!r}")
        if role == "sourced-only" and strict_mode:
            problems.append(f"sourced-only HIL row {path!r} cannot require strict entrypoint")
        if role == "entry" and helper_lib:
            problems.append(f"entry HIL row {path!r} cannot be marked as a sourced helper")
    return problems


def _selftest() -> list[str]:
    """Verify live HIL_POLICY_ROWS and negative mutation detection."""
    failures = list(validate_hil_policy_rows())
    bad_rows: tuple[tuple[Sequence[ShellPolicyRow], str, str], ...] = (
        (
            (("scripts/ci/wrong.sh", "privileged", "entry", "bash", True, False),),
            "outside scripts/hil/",
            "non-HIL path",
        ),
        (
            (
                ("scripts/hil/a.sh", "privileged", "entry", "bash", True, False),
                ("scripts/hil/a.sh", "privileged", "entry", "bash", True, False),
            ),
            "duplicate HIL policy path",
            "duplicate path",
        ),
        (
            (
                ("scripts/hil/b.sh", "privileged", "entry", "bash", True, False),
                ("scripts/hil/a.sh", "privileged", "entry", "bash", True, False),
            ),
            "not sorted",
            "unsorted rows",
        ),
        (
            (("scripts/hil/lib/x.sh", "privileged", "sourced-only", "bash", True, True),),
            "cannot require strict entrypoint",
            "sourced-only strict_mode",
        ),
    )
    for sample, needle, label in bad_rows:
        if not any(needle in item for item in validate_hil_policy_rows(sample)):
            failures.append(f"validate_hil_policy_rows missed {label}")
    return failures


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint supporting deterministic offline --selftest execution."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--selftest",
        action="store_true",
        help="run HIL shell entrypoint policy-row self-tests",
    )
    args = parser.parse_args(argv)
    if not args.selftest:
        parser.error("use --selftest (or import this helper module)")
    failures = _selftest()
    if failures:
        for failure in failures:
            print(f"shell_entrypoint_policy_hil: {failure}", file=sys.stderr)
        return 1
    print("shell_entrypoint_policy_hil.py --selftest: ALL PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
