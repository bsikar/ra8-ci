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

from dataclasses import dataclass
from enum import StrEnum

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
    "scripts/builders/books.sh": ShellPolicy(
        ShellSecurity.PORTABLE,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/builders/build_host_tools.sh": ShellPolicy(
        ShellSecurity.PORTABLE,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/builders/build_shared_libs.sh": ShellPolicy(
        ShellSecurity.PORTABLE,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/builders/check_assert_casts.sh": ShellPolicy(
        ShellSecurity.PORTABLE,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/builders/check_build_shard_union.sh": ShellPolicy(
        ShellSecurity.PORTABLE,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/builders/check_example_board_pins.sh": ShellPolicy(
        ShellSecurity.PORTABLE,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/builders/check_final_newline.sh": ShellPolicy(
        ShellSecurity.PORTABLE,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/builders/check_header_file_placement.sh": ShellPolicy(
        ShellSecurity.PORTABLE,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/builders/check_host_build_entrypoints.sh": ShellPolicy(
        ShellSecurity.PORTABLE,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/builders/check_inclusive_terminology_commits.sh": ShellPolicy(
        ShellSecurity.PORTABLE,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/builders/check_no_driver_asm_guard.sh": ShellPolicy(
        ShellSecurity.PORTABLE,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/builders/check_no_gnu_attribute.sh": ShellPolicy(
        ShellSecurity.PORTABLE,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/builders/check_no_legacy_make.sh": ShellPolicy(
        ShellSecurity.PORTABLE,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/builders/check_no_unsafe_python_install.sh": ShellPolicy(
        ShellSecurity.PORTABLE,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/builders/check_nsc_veneer_defs.sh": ShellPolicy(
        ShellSecurity.PORTABLE,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/builders/check_pointer_boilerplate.sh": ShellPolicy(
        ShellSecurity.PORTABLE,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/builders/check_stub_crypto_guarded.sh": ShellPolicy(
        ShellSecurity.PORTABLE,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/builders/gen_jlink_w4.sh": ShellPolicy(
        ShellSecurity.PORTABLE,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/builders/init_fuzz_corpora.sh": ShellPolicy(
        ShellSecurity.PORTABLE,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/builders/lib/app_batch.sh": ShellPolicy(
        ShellSecurity.PORTABLE,
        ShellUsage.SOURCED_ONLY,
        ShellDialect.BASH,
        executable=False,
        source_requires_privileged_parent=False,
    ),
    "scripts/builders/list_tests.sh": ShellPolicy(
        ShellSecurity.PORTABLE,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/checks/check_nsc_cmse.sh": ShellPolicy(
        ShellSecurity.PORTABLE,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
    "scripts/checks/check_unicorn_version.sh": ShellPolicy(
        ShellSecurity.PORTABLE,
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
    "scripts/checks/osv_scan.sh": ShellPolicy(
        ShellSecurity.PORTABLE,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
    ),
                        "scripts/ci/lib/macos_sdk_link.sh": ShellPolicy(
        ShellSecurity.PORTABLE,
        ShellUsage.DUAL_USE,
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
    "scripts/dev/proxmox_lab_credential_selftest.sh": ShellPolicy(
        ShellSecurity.PORTABLE,
        ShellUsage.ENTRY,
        ShellDialect.BASH,
        executable=True,
        source_requires_privileged_parent=False,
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


def merge_policy_tables(
    base: dict[str, ShellPolicy],
    *domains: tuple[ShellPolicyRow, ...],
) -> dict[str, ShellPolicy]:
    """Merge independently reviewable domains, rejecting duplicate authority."""
    merged = dict(base)
    for domain in domains:
        for row in domain:
            path, policy = _policy_from_row(row)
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
