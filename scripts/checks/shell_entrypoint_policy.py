# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Typed authority for every first-party shell entry point.

This table is intentionally exhaustive. The shebang gate compares it with the
repository's canonical shell census, so a new shell file cannot inherit any
policy by naming convention. Startup security, entry/source usage, dialect,
and executable mode are independent axes. Security-pinned entries use the
canonical combined preamble: shebang, SPDX, copyright, then the exact
``SHEBANG-SECURITY`` rationale. A privileged sourced-only helper,
for example, must keep its protected header but can only be sourced by a
privileged parent; it never becomes a launchable privileged entry merely
because it uses the protected header.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import PurePosixPath

from shell_entrypoint_policy_ci import CI_POLICY_ROWS
from shell_entrypoint_policy_hil import HIL_POLICY_ROWS, ShellPolicyRow


class ShellSecurity(StrEnum):
    """Startup trust required by a shell file."""

    PORTABLE = "portable"
    PRIVILEGED = "privileged"


class ShellUsage(StrEnum):
    """Whether a file is an entry point, a sourced helper, or both."""

    ENTRY = "entry"
    SOURCED_ONLY = "sourced-only"
    DUAL_USE = "dual-use"


class ShellDialect(StrEnum):
    """Exact interpreter dialect for portable headers."""

    BASH = "bash"
    POSIX_SH = "posix-sh"


class DuplicateShellPolicyError(ValueError):
    """A path appeared in more than one typed policy domain."""


@dataclass(frozen=True)
class ShellPolicy:
    """One shell path's independent startup, usage, dialect, and mode contract."""

    security: ShellSecurity
    usage: ShellUsage
    dialect: ShellDialect
    executable: bool
    source_requires_privileged_parent: bool



PRIVILEGED_SHEBANG = "#!/bin/bash -p"
PRIVILEGED_REASON = (
    "# SHEBANG-SECURITY: -p blocks BASH_ENV and exported-function startup injection."
)
PORTABLE_SHEBANG = "#!/usr/bin/env bash"
PORTABLE_SH_SHEBANG = "#!/usr/bin/env sh"

_BASE_SHELL_POLICIES: dict[str, ShellPolicy] = {
    "infra/bootstrap.sh": ShellPolicy(
        ShellSecurity.PRIVILEGED,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "infra/terraform/environments/azure-lab/import_existing.sh": ShellPolicy(
        ShellSecurity.PORTABLE,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "infra/terraform/environments/gcp-burst/import_existing.sh": ShellPolicy(
        ShellSecurity.PORTABLE,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "infra/terraform/lab-guest.sh": ShellPolicy(
        ShellSecurity.PRIVILEGED,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "infra/terraform/run-with-openbao.sh": ShellPolicy(
        ShellSecurity.PRIVILEGED,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/checks/format_code.sh": ShellPolicy(
        ShellSecurity.PORTABLE,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/checks/format_tree.sh": ShellPolicy(
        ShellSecurity.PORTABLE,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/checks/lint_selftest.sh": ShellPolicy(
        ShellSecurity.PRIVILEGED,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/dev/agent_workspace.sh": ShellPolicy(
        ShellSecurity.PRIVILEGED,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/dev/bake_proxmox_lab_template.sh": ShellPolicy(
        ShellSecurity.PRIVILEGED,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/dev/git_environment.sh": ShellPolicy(
        ShellSecurity.PRIVILEGED,
        ShellUsage.SOURCED_ONLY,
        ShellDialect.BASH,
        executable=False,
        source_requires_privileged_parent=True,
    ),
    "scripts/dev/hil_cache_repair.sh": ShellPolicy(
        ShellSecurity.PRIVILEGED,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/dev/infra.sh": ShellPolicy(
        ShellSecurity.PORTABLE,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/dev/lib/lab_ci_network.sh": ShellPolicy(
        ShellSecurity.PRIVILEGED,
        ShellUsage.SOURCED_ONLY,
        ShellDialect.BASH,
        executable=False,
        source_requires_privileged_parent=True,
    ),
    "scripts/dev/lib/proxmox_lab_archives.sh": ShellPolicy(
        ShellSecurity.PRIVILEGED,
        ShellUsage.SOURCED_ONLY,
        ShellDialect.BASH,
        executable=False,
        source_requires_privileged_parent=True,
    ),
    "scripts/dev/lib/proxmox_lab_network.sh": ShellPolicy(
        ShellSecurity.PRIVILEGED,
        ShellUsage.SOURCED_ONLY,
        ShellDialect.BASH,
        executable=False,
        source_requires_privileged_parent=True,
    ),
    "scripts/dev/prepare_proxmox_lab_linux_template.sh": ShellPolicy(
        ShellSecurity.PRIVILEGED,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/dev/prepare_proxmox_lab_windows_template.sh": ShellPolicy(
        ShellSecurity.PRIVILEGED,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/dev/provision_dev_box_toolchain.sh": ShellPolicy(
        ShellSecurity.PRIVILEGED,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/dev/provision_dev_box_toolchain_selftest.bash": ShellPolicy(
        ShellSecurity.PRIVILEGED,
        ShellUsage.SOURCED_ONLY,
        ShellDialect.BASH,
        executable=False,
        source_requires_privileged_parent=True,
    ),
    "scripts/dev/proxmox_lab_ci.sh": ShellPolicy(
        ShellSecurity.PRIVILEGED,
        ShellUsage.DUAL_USE,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=True,
    ),
    "scripts/dev/proxmox_lab_server_runner.sh": ShellPolicy(
        ShellSecurity.PRIVILEGED,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/dev/remote_gdb_server.sh": ShellPolicy(
        ShellSecurity.PRIVILEGED,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/secrets/openbao_unseal.sh": ShellPolicy(
        ShellSecurity.PRIVILEGED,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/dev/ra8-dev.sh": ShellPolicy(
        ShellSecurity.PORTABLE,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/dev/setup_ansible.sh": ShellPolicy(
        ShellSecurity.PRIVILEGED,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/dev/setup_lab_cache.sh": ShellPolicy(
        ShellSecurity.PRIVILEGED,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/dev/setup_proxmox_lab_host.sh": ShellPolicy(
        ShellSecurity.PRIVILEGED,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
}


def _policy_from_row(row: ShellPolicyRow) -> tuple[str, ShellPolicy]:
    """Convert one compact domain row into the canonical typed value."""
    path, security, usage, dialect, executable, privileged_parent = row
    return path, ShellPolicy(
        ShellSecurity(security),
        ShellUsage(usage),
        ShellDialect(dialect),
        executable=executable,
        source_requires_privileged_parent=privileged_parent,
    )


def _validate_policy_entry(path: str, policy: ShellPolicy) -> None:
    """Reject unsafe paths or invalid cross-axis shell policy combinations."""
    pure = PurePosixPath(path)
    if not path or pure.is_absolute() or ".." in pure.parts:
        msg = f"unsafe shell policy path: {path!r}"
        raise ValueError(msg)
    if policy.usage is ShellUsage.SOURCED_ONLY and policy.executable:
        msg = f"sourced-only shell helper must not be executable: {path}"
        raise ValueError(msg)
    if policy.security is ShellSecurity.PRIVILEGED and policy.dialect is not ShellDialect.BASH:
        msg = f"privileged shell file requires Bash (-p): {path}"
        raise ValueError(msg)


def merge_policy_tables(
    base: dict[str, ShellPolicy],
    *domains: tuple[ShellPolicyRow, ...],
) -> dict[str, ShellPolicy]:
    """Merge independently reviewable domains, rejecting duplicate or invalid authority."""
    merged: dict[str, ShellPolicy] = {}
    for path, policy in base.items():
        _validate_policy_entry(path, policy)
        merged[path] = policy
    for domain in domains:
        for row in domain:
            path, policy = _policy_from_row(row)
            _validate_policy_entry(path, policy)
            if path in merged:
                raise DuplicateShellPolicyError(path)
            merged[path] = policy
    return merged


SHELL_POLICIES = merge_policy_tables(_BASE_SHELL_POLICIES, CI_POLICY_ROWS, HIL_POLICY_ROWS)

PRIVILEGED_PATHS = frozenset(
    path for path, policy in SHELL_POLICIES.items() if policy.security is ShellSecurity.PRIVILEGED
)
SOURCED_ONLY_PATHS = frozenset(
    path for path, policy in SHELL_POLICIES.items() if policy.usage is ShellUsage.SOURCED_ONLY
)


def run_selftest() -> int:
    """Verify policy table invariants, duplicate rejection, and cross-axis checks."""
    failures: list[str] = []
    if not SHELL_POLICIES or not PRIVILEGED_PATHS or not SOURCED_ONLY_PATHS:
        failures.append("SHELL_POLICIES table or derived sets are empty")

    for path in SHELL_POLICIES:
        pure = PurePosixPath(path)
        if pure.is_absolute() or ".." in pure.parts:
            failures.append(f"unsafe shell policy path: {path!r}")

    sample_row: ShellPolicyRow = ("scripts/example.sh", "portable", "entry", "bash", True, False)
    merged = merge_policy_tables({}, (sample_row,))
    if "scripts/example.sh" not in merged:
        failures.append("merge_policy_tables dropped valid row")
    try:
        merge_policy_tables(merged, (sample_row,))
    except DuplicateShellPolicyError:
        pass
    else:
        failures.append("merge_policy_tables allowed duplicate policy path")

    bad_rows: tuple[tuple[str, ShellPolicyRow], ...] = (
        (
            "executable sourced-only",
            ("scripts/bad.sh", "portable", "sourced-only", "bash", True, False),
        ),
        ("privileged posix-sh", ("scripts/bad.sh", "privileged", "entry", "posix-sh", True, False)),
        ("traversal path", ("../escape.sh", "portable", "entry", "bash", True, False)),
    )
    for label, bad_row in bad_rows:
        try:
            merge_policy_tables({}, (bad_row,))
        except ValueError:
            continue
        failures.append(f"merge_policy_tables accepted invalid {label}")

    if failures:
        for item in failures:
            print(f"FAIL: {item}", file=sys.stderr)
        return 1
    print("shell_entrypoint_policy.py --selftest: ALL PASS")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Run shell_entrypoint_policy self-tests when invoked directly."""
    parser = argparse.ArgumentParser(description="Typed shell entrypoint policy authority.")
    parser.add_argument("--selftest", action="store_true", help="Run built-in self-tests.")
    args = parser.parse_args(argv)
    if not args.selftest:
        parser.error("--selftest is required when invoking shell_entrypoint_policy.py directly")
    return run_selftest()


if __name__ == "__main__":
    raise SystemExit(main())
