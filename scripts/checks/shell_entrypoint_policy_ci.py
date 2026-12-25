# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Raw typed-policy rows for the CI shell domain."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from typing import TypeAlias

ShellPolicyRow: TypeAlias = tuple[str, str, str, str, bool, bool]

CI_POLICY_ROWS: tuple[ShellPolicyRow, ...] = (
    ("scripts/ci.sh", "privileged", "entry", "bash", True, False),
    (
        "scripts/ci/gates/checks_standalone.sh",
        "portable",
        "sourced-only",
        "bash",
        False,
        False,
    ),
    ("scripts/ci/gates/hygiene.sh", "portable", "sourced-only", "bash", False, False),
    ("scripts/ci/gates/lint.sh", "portable", "sourced-only", "bash", False, False),
    ("scripts/ci/gates/tests.sh", "portable", "sourced-only", "bash", False, False),
    ("scripts/ci/lib/abort.sh", "portable", "sourced-only", "bash", False, False),
    ("scripts/ci/lib/arm_toolchain.sh", "portable", "sourced-only", "bash", False, False),
    ("scripts/ci/lib/host_arch.sh", "portable", "dual-use", "bash", True, False),
    ("scripts/ci/lib/host_tool_path.sh", "portable", "dual-use", "bash", False, False),
    ("scripts/ci/lib/history.sh", "portable", "sourced-only", "bash", False, False),
    ("scripts/ci/lib/lang_toolchains.sh", "portable", "sourced-only", "bash", False, False),
    ("scripts/ci/lib/nofile.sh", "portable", "entry", "bash", True, False),
    ("scripts/ci/lib/native_host_gates.sh", "portable", "dual-use", "bash", True, False),
    ("scripts/ci/lib/parallelism.sh", "portable", "sourced-only", "bash", False, False),
    ("scripts/ci/lib/snapshot.sh", "portable", "sourced-only", "bash", False, False),
    ("scripts/ci/lib/tool_env.sh", "portable", "dual-use", "bash", False, False),
    ("scripts/ci/zig_seed_cache.sh", "portable", "entry", "bash", True, False),
    ("scripts/ci/hoisted_plan.sh", "portable", "entry", "bash", True, False),
    ("infra/azure/bootstrap_regions.sh", "portable", "entry", "bash", True, False),
    ("infra/azure/images/build_linux_image.sh", "portable", "entry", "bash", True, False),
    ("infra/azure/images/build_windows_image.sh", "portable", "entry", "bash", True, False),
    ("infra/azure/images/setup_linux_image.sh", "portable", "entry", "bash", True, False),
    ("infra/azure/switch_provider.sh", "portable", "entry", "bash", True, False),
    ("infra/gcp/images/build_linux_image.sh", "portable", "entry", "bash", True, False),
    ("infra/gcp/images/setup_linux_image.sh", "portable", "entry", "bash", True, False),
    ("infra/hyperv/bake-ci-toolchain.sh", "portable", "entry", "bash", True, False),
)


VALID_CI_TRUST = frozenset({"privileged", "portable"})
VALID_CI_ROLES = frozenset({"entry", "sourced-only", "dual-use"})
VALID_CI_PREFIXES = ("scripts/ci.sh", "scripts/ci/", "infra/")


def validate_ci_policy_rows(rows: Sequence[ShellPolicyRow] = CI_POLICY_ROWS) -> list[str]:
    """Validate path domain, uniqueness, and axis invariants for CI rows."""
    problems: list[str] = []
    seen: set[str] = set()
    for path, trust, role, dialect, strict_mode, helper_lib in rows:
        if not path.startswith(VALID_CI_PREFIXES) or not path.endswith(".sh"):
            problems.append(f"CI policy path outside scripts/ci or infra: {path!r}")
        if path in seen:
            problems.append(f"duplicate CI policy path: {path!r}")
        seen.add(path)
        if trust not in VALID_CI_TRUST:
            problems.append(f"CI policy row {path!r} has unknown trust {trust!r}")
        if role not in VALID_CI_ROLES:
            problems.append(f"CI policy row {path!r} has unknown role {role!r}")
        if dialect != "bash":
            problems.append(f"CI policy row {path!r} has non-bash dialect {dialect!r}")
        if role == "sourced-only" and strict_mode:
            problems.append(f"sourced-only CI row {path!r} cannot require strict entrypoint")
        if role == "entry" and helper_lib:
            problems.append(f"entry CI row {path!r} cannot be marked as a sourced helper")
    return problems


def _selftest() -> list[str]:
    """Verify live CI_POLICY_ROWS and negative mutation detection."""
    failures = list(validate_ci_policy_rows())
    bad_rows: tuple[tuple[Sequence[ShellPolicyRow], str, str], ...] = (
        (
            (("scripts/hil/wrong.sh", "portable", "entry", "bash", True, False),),
            "outside scripts/ci or infra",
            "out-of-domain path",
        ),
        (
            (
                ("scripts/ci/a.sh", "portable", "entry", "bash", True, False),
                ("scripts/ci/a.sh", "portable", "entry", "bash", True, False),
            ),
            "duplicate CI policy path",
            "duplicate path",
        ),
        (
            (("scripts/ci/a.sh", "untrusted", "entry", "bash", True, False),),
            "unknown trust",
            "invalid trust",
        ),
        (
            (("scripts/ci/lib/x.sh", "portable", "sourced-only", "bash", True, False),),
            "cannot require strict entrypoint",
            "sourced-only strict_mode",
        ),
    )
    for sample, needle, label in bad_rows:
        if not any(needle in item for item in validate_ci_policy_rows(sample)):
            failures.append(f"validate_ci_policy_rows missed {label}")
    return failures


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint supporting deterministic offline --selftest execution."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--selftest",
        action="store_true",
        help="run CI shell entrypoint policy-row self-tests",
    )
    args = parser.parse_args(argv)
    if not args.selftest:
        parser.error("use --selftest (or import this helper module)")
    failures = _selftest()
    if failures:
        for failure in failures:
            print(f"shell_entrypoint_policy_ci: {failure}", file=sys.stderr)
        return 1
    print("shell_entrypoint_policy_ci.py --selftest: ALL PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
