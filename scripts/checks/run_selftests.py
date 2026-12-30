#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Auto-discovered standalone ``--selftest`` manifest and runner.

Discovers every tracked Python and shell script under ``infra/`` and ``scripts/``
that implements a standalone ``--selftest`` entrypoint, skips only explicitly
documented hardware-bound / non-standalone scripts, and executes every remaining
selftest so new hardening or operational scripts cannot silently go unexecuted in
``just check-scripts`` or GitHub Actions CI.

Run::

    run_selftests.py --list       # list discovered standalone selftests
    run_selftests.py --selftest   # verify discovery and exclusion logic
    run_selftests.py              # run all discovered standalone selftests
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "ci"))
from check_selftest_coverage import source_has_selftest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCAN_ROOTS = ("infra/", "scripts/")
SELFTEST_TIMEOUT_SECONDS = 120
MIN_DISCOVERED = 20

# Explicitly documented exclusions: scripts that either require live hardware/SSH,
# require special positional args/temp scratch flags already invoked directly by
# `just check-scripts`, or are helper/sub-mode drivers not standalone `--selftest`.
EXPLICIT_EXCLUSIONS: dict[str, str] = {
    "infra/ansible/plugins/action/async_status.py": (
        "Ansible plugin test harness (ansible-core version coupled)"
    ),
    "infra/ansible/plugins/callback/lab_ci_reporter.py": (
        "Ansible plugin test harness (ansible-core version coupled)"
    ),
    "infra/terraform/lab-guest.sh": "requires positional profile arg (invoked in justfile)",
    "scripts/checks/lint_selftest.sh": "requires gate name arg (invoked by lint.sh)",
    "scripts/checks/run_selftests.py": "this runner itself (avoid recursion)",
    "scripts/ci.sh": "full CI driver (tested by ci-parity gate)",
    "scripts/ci/lib/nofile.sh": "invoked by ci-parity gate",
    "scripts/ci/lib/native_host_gates.sh": "invoked by ci-parity gate",
    "scripts/dev/infra.sh": "uses --selftest-boundary via sanitized just infra::",
    "scripts/dev/fleet.py": "uses positional `selftest` subcommand (invoked in justfile)",
    "scripts/dev/provision_dev_box_toolchain.sh": "uses sibling _selftest.bash driver",
    "scripts/dev/proxmox_lab_ci.sh": "requires Proxmox host context",
    "scripts/dev/proxmox_lab_server_runner.sh": "runs on Proxmox host",
    "scripts/dev/remote_gdb_guard_selftest.py": (
        "helper requiring --helper/--args-helper/--remote-helper/--root"
    ),
    "scripts/dev/remote_gdb_server.sh": "uses remote_gdb_guard_selftest.py",
    "scripts/hil/bench.sh": "live HIL bench lock selftest (requires Pi SSH)",
    "scripts/hil/bench_contention.sh": "live HIL bench contention test",
    "scripts/hil/find_jlink.sh": "requires local/remote J-Link probe",
    "scripts/hil/run_direct.sh": "live HIL bench runner",
    "scripts/hil/lib/hil_conf.sh": "library sourced by HIL scripts",
    "scripts/hil/lib/python_env.sh": "library sourced by HIL scripts",
    "scripts/hil/lib/rig_contract.sh": "library sourced by HIL scripts",
    "scripts/hil/lib/bench_lock_broker.py": "invoked via bench_lock tests",
    "scripts/hil/lib/bench_lock_verify.py": "invoked via bench_lock tests",
    "scripts/hil/lib/bench_witness.py": "invoked via bench_lock tests",
    "scripts/hil/lib/sleep_verdict.py": "invoked via bench_lock tests",
    "scripts/hil/lib/bench_contention_verdict.py": "invoked via bench_lock tests",
    "scripts/hil/tapo_control.py": "requires Tapo hardware / python-kasa live env",
    "scripts/hil/uart_write.py": "requires pyserial / bench hardware",
    "scripts/hil/ad2_smoke.py": "requires Digilent AD2 hardware",
    "scripts/hil/hil_secrets.py": "requires HIL .env / OpenBao setup",
    "scripts/hil/rig_env_parse.py": "library helper",
    "scripts/hil/usb/benchmark.py": "requires live USB CDC device",
    "scripts/hil/usb/libusb_bench.py": "requires live libusb device",
    "scripts/hil/usb/stream_bench.py": "requires live USB CDC device",
    "scripts/checks/check_go.py": "requires Go toolchain (tested in go job)",
    "scripts/checks/check_just_help_format.py": "invoked by lint-just gate",
    "scripts/checks/check_just_navigation.py": "invoked by lint-just gate",
    "scripts/checks/check_just_references.py": "invoked by lint-just gate",
    "scripts/checks/check_justfiles.py": "invoked by lint-just gate",
    "scripts/checks/check_shell.py": "requires pinned shellcheck/shfmt (lint-py-shell)",
    "scripts/checks/check_tool_versions.py": "requires full pinned toolchain",
    "scripts/checks/format_code.sh": "requires clang-format-22",
    "scripts/checks/format_tree.sh": "requires full formatter toolchain",
    "scripts/checks/check-copyright.py": "invoked by copyright gate",
    "scripts/checks/check_image_no_antirecovery.py": "invoked by firmware gate",
    "scripts/checks/check_inclusive_terminology.py": "invoked by hygiene gate",
    "scripts/checks/check_no_antirecovery.py": "invoked by firmware gate",
    "scripts/checks/check_script_references.py": "invoked by hygiene gate",
    "scripts/checks/authored_token_census.py": "library helper",
    "scripts/checks/hil_cache_isolation_rules.py": "library helper",
    "scripts/checks/hil_cache_repair_rules.py": "library helper",
    "scripts/checks/line_citation_lex.py": "library helper",
    "scripts/checks/lint_coverage_rules.py": "library helper",
    "scripts/checks/lint_targets.py": "invoked by lint-yaml gate",
    "scripts/checks/selftest_assert.py": "library helper",
    "scripts/checks/shell_entrypoint_policy.py": "library helper",
    "scripts/checks/shell_entrypoint_policy_ci.py": "library helper",
    "scripts/checks/shell_entrypoint_policy_hil.py": "library helper",
    "scripts/checks/shell_structure.py": "library helper",
    "scripts/checks/suppression_catalog.py": "library helper",
    "scripts/checks/suppression_generated_markers.py": "library helper",
    "scripts/checks/suppression_model.py": "library helper",
    "scripts/ci/check_gate_bodies.py": "invoked by ci-parity gate",
    "scripts/ci/check_selftest_coverage.py": "invoked by ci-parity gate",
    "scripts/ci/lib/abort.sh": "library helper",
    "scripts/ci/lib/host_arch.sh": "library helper",
    "scripts/ci/lib/host_tool_path.sh": "library helper",
    "scripts/ci/lib/lang_toolchains.sh": "library helper",
    "scripts/ci/lib/tool_env.sh": "library helper",
    "scripts/dev/bench_lock_capability.py": "library helper",
    "scripts/dev/fleet_bench.py": "library helper",
    "scripts/dev/fleet_hil.py": "library helper",
    "scripts/dev/fleet_model.py": "library helper",
    "scripts/dev/fleet_path_authority.py": "library helper",
    "scripts/dev/fleet_reach.py": "library helper",
    "scripts/dev/fleet_runner_maintenance.py": "library helper",
    "scripts/dev/fleet_runner_model.py": "library helper",
    "scripts/dev/fleet_ssh_config.py": "library helper",
    "scripts/dev/fleet_transaction_auth.py": "library helper",
    "scripts/dev/fleet_typed_vars.py": "library helper",
    "scripts/dev/git_environment.py": "library helper",
    "scripts/dev/managed_python_env.py": "library helper",
    "scripts/dev/managed_python_env_checks.py": "library helper",
    "scripts/dev/workspace_guard.py": "library helper",
}


def _git_tracked_scripts() -> list[str]:
    """Return tracked ``.py`` and ``.sh`` files under ``infra/`` and ``scripts/``."""
    proc = subprocess.run(  # noqa: S603 -- fixed git argv
        ["git", "ls-files", "-z", "--", *SCAN_ROOTS],  # noqa: S607
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        sys.stderr.write("run_selftests.py: FATAL -- git ls-files failed\n")
        sys.exit(2)
    return sorted(
        rel
        for rel in proc.stdout.split("\0")
        if rel.endswith((".py", ".sh")) and (REPO_ROOT / rel).is_file()
    )


def discover_selftests() -> list[str]:
    """Return sorted repo-relative paths of all eligible standalone ``--selftest`` scripts."""
    found: list[str] = []
    for rel in _git_tracked_scripts():
        if rel in EXPLICIT_EXCLUSIONS:
            continue
        text = (REPO_ROOT / rel).read_text(encoding="utf-8", errors="replace")
        if not source_has_selftest(rel, text):
            continue
        if rel.endswith(".py") and "__main__" not in text:
            continue
        found.append(rel)
    return found


def _python_for(rel: str) -> str:
    """Prefer ``.venv/bin/python3`` when present for scripts needing locked packages."""
    venv_py = REPO_ROOT / ".venv" / "bin" / "python3"
    if venv_py.is_file() and rel in {
        "infra/network/fg_bringup.py",
        "scripts/checks/check_ansible_collections.py",
        "scripts/checks/check_fleet_declaration.py",
        "scripts/checks/check_hil_privilege_boundary.py",
        "scripts/checks/check_ruff.py",
    }:
        return str(venv_py)
    return sys.executable or shutil.which("python3") or "python3"


def _command_for(rel: str) -> list[str]:
    """Return the exact argv to execute ``rel --selftest``."""
    if rel == "infra/network/fg_bringup.py":
        return [_python_for(rel), "-B", "-I", rel, "--selftest", "config"]
    if rel.endswith(".py"):
        return [_python_for(rel), "-B", rel, "--selftest"]
    first_line = (REPO_ROOT / rel).read_text(encoding="utf-8", errors="replace").splitlines()[0]
    if first_line.startswith("#!/bin/bash -p"):
        return ["/bin/bash", "-p", rel, "--selftest"]
    return ["bash", rel, "--selftest"]


def _env_for(rel: str) -> dict[str, str]:
    """Return subprocess environment with repo ``.venv/bin`` on PATH."""
    if rel == "infra/network/fg_bringup.py":
        return {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOME": os.environ.get("HOME", "/tmp"),  # noqa: S108
            "LC_ALL": "C.UTF-8",
        }
    env = os.environ.copy()
    extra_bins = [str(REPO_ROOT / ".venv" / "bin"), str(Path(sys.executable).parent)]
    current = env.get("PATH", "")
    parts = [*extra_bins, current] if current else extra_bins
    env["PATH"] = os.pathsep.join(parts)
    return env


def _selftest() -> int:
    """Verify discovery finds critical previously-unwired selftest scripts."""
    discovered = set(discover_selftests())
    required = {
        "infra/azure/switch_provider.sh",
        "infra/ansible/ra8ci-service/rename_postgres_cluster.py",
        "scripts/secrets/openbao_client.py",
        "scripts/dev/bake_proxmox_lab_template.sh",
        "scripts/dev/ssh_loopback_proxy.py",
        "scripts/checks/test_hil_privileged.py",
        "scripts/checks/check_powershell.py",
    }
    missing = sorted(required - discovered)
    if missing:
        sys.stderr.write(f"run_selftests.py --selftest FAIL: missing {missing}\n")
        return 1
    if len(discovered) < MIN_DISCOVERED:
        sys.stderr.write(
            f"run_selftests.py --selftest FAIL: collapsed discovery ({len(discovered)})\n"
        )
        return 1
    print(f"run_selftests.py --selftest: PASS ({len(discovered)} standalone selftests discovered)")
    return 0


def main(argv: list[str] | None = None) -> int:
    """Discover and execute standalone ``--selftest`` scripts."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true", help="List discovered selftest scripts")
    parser.add_argument("--selftest", action="store_true", help="Verify discovery invariants")
    args = parser.parse_args(argv)

    if args.selftest:
        return _selftest()
    targets = discover_selftests()
    if args.list:
        print("\n".join(targets))
        return 0
    if len(targets) < MIN_DISCOVERED:
        sys.stderr.write(f"run_selftests.py: FATAL -- discovered only {len(targets)} scripts\n")
        return 2

    failures: list[tuple[str, int, str]] = []
    for rel in targets:
        cmd = _command_for(rel)
        proc = subprocess.run(  # noqa: S603 -- discovered tracked first-party script
            cmd,
            cwd=REPO_ROOT,
            env=_env_for(rel),
            capture_output=True,
            text=True,
            check=False,
            timeout=SELFTEST_TIMEOUT_SECONDS,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()
            failures.append((rel, proc.returncode, detail))
            sys.stderr.write(f"FAIL {rel} (rc={proc.returncode}):\n{detail}\n")
    if failures:
        sys.stderr.write(f"run_selftests.py: {len(failures)}/{len(targets)} selftest(s) failed.\n")
        return 1
    print(f"run_selftests.py: PASS ({len(targets)} standalone selftest(s) passed).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
