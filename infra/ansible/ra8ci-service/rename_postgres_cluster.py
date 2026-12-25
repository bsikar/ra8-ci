#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie

"""Rename the dedicated Debian cluster without rewriting its mount name."""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

CLUSTER_NAMES = ("ra8ci", "ra8-ci")
PG_TOOL_TIMEOUT_SECONDS = 120
CommandRunner = Callable[..., subprocess.CompletedProcess[bytes]]


@dataclass(frozen=True)
class ClusterPaths:
    """Filesystem roots for the PostgreSQL data mount and Debian config tree."""

    mount: Path = Path("/srv/ra8ci-data")
    config_root: Path = Path("/etc/postgresql")


def validate_rename_args(version: str, old: str, new: str) -> None:
    """Validate two-digit PostgreSQL major and distinct supported cluster names."""
    if (
        not isinstance(version, str)
        or not re.fullmatch(r"[1-9][0-9]", version)
        or old not in CLUSTER_NAMES
        or new not in CLUSTER_NAMES
        or old == new
    ):
        message = "expected a two-digit major and distinct cluster names"
        raise ValueError(message)


def _source_layout_valid(mount: Path, data: Path, config: Path, old: str) -> bool:
    """Verify mount, data, config, and postgresql.conf are real non-symlink entries."""
    conf = config / old / "postgresql.conf"
    paths_no_symlink = (mount, data.parent, data, data / old, config, config / old, conf)
    if any(item.is_symlink() for item in paths_no_symlink):
        return False
    return (data / old).is_dir() and conf.is_file()


def rename_cluster(
    version: str,
    old: str,
    new: str,
    *,
    paths: ClusterPaths | None = None,
    runner: CommandRunner = subprocess.run,
) -> None:
    """Move the cluster between the two supported service identities."""
    validate_rename_args(version, old, new)
    resolved_paths = ClusterPaths() if paths is None else paths
    mount = resolved_paths.mount
    data = mount / "postgresql" / version
    config = resolved_paths.config_root / version
    if not _source_layout_valid(mount, data, config, old):
        print("The expected source cluster or data directory is absent.", file=sys.stderr)
        raise SystemExit(1)
    if os.path.lexists(data / new) or os.path.lexists(config / new):
        print("The destination cluster or data directory already exists.", file=sys.stderr)
        raise SystemExit(1)

    def set_data(cluster: str, directory: Path) -> None:
        runner(
            ["/usr/bin/pg_conftool", version, cluster, "set", "data_directory", str(directory)],
            check=True,
            timeout=PG_TOOL_TIMEOUT_SECONDS,
        )

    # pg_renamecluster replaces every matching path component, including the
    # 'ra8ci' in 'ra8ci-data'. A temporary neutral path keeps the move on disk.
    with tempfile.TemporaryDirectory(prefix=".pg-cluster-", dir=mount.parent) as directory:
        alias = Path(directory) / "postgresql"
        alias.symlink_to(data.parent, target_is_directory=True)
        try:
            set_data(old, alias / version / old)
            runner(
                ["/usr/bin/pg_renamecluster", version, old, new],
                check=True,
                timeout=PG_TOOL_TIMEOUT_SECONDS,
            )
            set_data(new, data / new)
        except (OSError, subprocess.SubprocessError):
            # Re-anchor any surviving configuration before removing the alias.
            for name in (old, new):
                conf = config / name / "postgresql.conf"
                if (config / name).is_symlink() or conf.is_symlink() or not conf.is_file():
                    continue
                new_is_real_dir = not (data / new).is_symlink() and (data / new).is_dir()
                disk_name = new if new_is_real_dir else old
                try:
                    set_data(name, data / disk_name)
                except (OSError, subprocess.SubprocessError) as rollback_exc:
                    print(
                        f"rename_postgres_cluster: rollback re-anchor failed for {name}: "
                        f"{rollback_exc}",
                        file=sys.stderr,
                    )
            raise


def _selftest_args() -> list[str]:
    """Verify validate_rename_args rejects malformed major versions and cluster names."""
    failures: list[str] = []
    bad_cases = (
        ("9", "ra8ci", "ra8-ci"),
        ("09", "ra8ci", "ra8-ci"),
        ("100", "ra8ci", "ra8-ci"),
        ("16\n", "ra8ci", "ra8-ci"),
        ("", "ra8ci", "ra8-ci"),
        ("16", "ra8ci", "ra8ci"),
        ("16", "other", "ra8ci"),
        ("16", "ra8ci", "other"),
    )
    for bad in bad_cases:
        try:
            validate_rename_args(*bad)
        except ValueError:
            pass
        else:
            failures.append(f"validate_rename_args accepted {bad!r}")
    return failures


def _selftest_collisions_and_symlinks(
    base: Path, mount: Path, cfg_root: Path, paths: ClusterPaths, ok_runner: CommandRunner
) -> list[str]:
    """Verify destination collision, dangling symlink, and config symlink refusals."""
    failures: list[str] = []
    # Dangling symlink at destination must block rename via os.path.lexists.
    dst_data = mount / "postgresql" / "16" / "ra8ci"
    dst_data.symlink_to(base / "nonexistent-target")
    try:
        rename_cluster("16", "ra8-ci", "ra8ci", paths=paths, runner=ok_runner)
    except SystemExit:
        pass
    else:
        failures.append("rename_cluster accepted dangling symlink at destination data dir")
    dst_data.unlink()

    # Symlinked postgresql.conf must be refused.
    real_conf = base / "outside.conf"
    real_conf.write_text("# conf\n", encoding="ascii")
    src_conf = cfg_root / "16" / "ra8-ci" / "postgresql.conf"
    src_conf.unlink()
    src_conf.symlink_to(real_conf)
    try:
        rename_cluster("16", "ra8-ci", "ra8ci", paths=paths, runner=ok_runner)
    except SystemExit:
        pass
    else:
        failures.append("rename_cluster accepted symlinked postgresql.conf")
    src_conf.unlink()
    src_conf.write_text("# conf\n", encoding="ascii")

    # Symlinked source data directory must be refused.
    real_dir = base / "real-pg"
    real_dir.mkdir()
    (mount / "postgresql" / "16" / "ra8-ci").rmdir()
    (mount / "postgresql" / "16" / "ra8-ci").symlink_to(real_dir, target_is_directory=True)
    try:
        rename_cluster("16", "ra8-ci", "ra8ci", paths=paths, runner=ok_runner)
    except SystemExit:
        pass
    else:
        failures.append("rename_cluster accepted symlinked source data directory")
    return failures


def _selftest_rollback_and_symlink(
    base: Path, mount: Path, cfg_root: Path, paths: ClusterPaths, ok_runner: CommandRunner
) -> list[str]:
    """Verify mid-rename timeout rollback, rollback error preservation, and symlink refusals."""
    failures: list[str] = []
    expected_calls = 3
    rollback_calls: list[list[str]] = []

    def _timeout_runner(
        argv: list[str], *, check: bool, timeout: int
    ) -> subprocess.CompletedProcess[bytes]:
        _ = check
        rollback_calls.append(list(argv))
        if argv[0] == "/usr/bin/pg_renamecluster":
            raise subprocess.TimeoutExpired(cmd=argv, timeout=timeout)
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    try:
        rename_cluster("16", "ra8-ci", "ra8ci", paths=paths, runner=_timeout_runner)
    except subprocess.TimeoutExpired:
        pass
    else:
        failures.append("timeout during pg_renamecluster did not propagate")
    if (
        len(rollback_calls) != expected_calls
        or rollback_calls[-1][-1] != str(mount / "postgresql" / "16" / "ra8-ci")
    ):
        failures.append(f"rollback did not re-anchor data_directory: {rollback_calls!r}")

    # Even if rollback pg_conftool itself fails, the original TimeoutExpired must propagate.
    call_idx = 0

    def _double_fail_runner(
        argv: list[str], *, check: bool, timeout: int
    ) -> subprocess.CompletedProcess[bytes]:
        nonlocal call_idx
        _ = check
        call_idx += 1
        if argv[0] == "/usr/bin/pg_renamecluster":
            raise subprocess.TimeoutExpired(cmd=argv, timeout=timeout)
        if call_idx >= expected_calls:
            raise subprocess.CalledProcessError(returncode=1, cmd=argv)
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    try:
        rename_cluster("16", "ra8-ci", "ra8ci", paths=paths, runner=_double_fail_runner)
    except subprocess.TimeoutExpired:
        pass
    else:
        failures.append("rollback error masked original TimeoutExpired")

    failures.extend(_selftest_collisions_and_symlinks(base, mount, cfg_root, paths, ok_runner))
    return failures


def _selftest() -> list[str]:
    """Verify argument bounds, symlink/collision refusals, rename sequence, and rollback."""
    failures = _selftest_args()
    with tempfile.TemporaryDirectory(prefix="ra8-pg-rename-") as scratch:
        base = Path(scratch)
        mount = base / "srv" / "ra8ci-data"
        cfg_root = base / "etc" / "postgresql"
        (mount / "postgresql" / "16" / "ra8ci").mkdir(parents=True)
        (cfg_root / "16" / "ra8ci").mkdir(parents=True)
        (cfg_root / "16" / "ra8ci" / "postgresql.conf").write_text("# conf\n", encoding="ascii")
        paths = ClusterPaths(mount=mount, config_root=cfg_root)
        calls: list[list[str]] = []

        def _ok_runner(
            argv: list[str], *, check: bool, timeout: int
        ) -> subprocess.CompletedProcess[bytes]:
            _, _ = check, timeout
            calls.append(list(argv))
            if argv[0] == "/usr/bin/pg_renamecluster":
                (mount / "postgresql" / "16" / "ra8ci").rename(
                    mount / "postgresql" / "16" / "ra8-ci"
                )
                (cfg_root / "16" / "ra8ci").rename(cfg_root / "16" / "ra8-ci")
            return subprocess.CompletedProcess(argv, 0, b"", b"")

        rename_cluster("16", "ra8ci", "ra8-ci", paths=paths, runner=_ok_runner)
        expected_calls = 3
        if (
            len(calls) != expected_calls
            or calls[0][0] != "/usr/bin/pg_conftool"
            or calls[1] != ["/usr/bin/pg_renamecluster", "16", "ra8ci", "ra8-ci"]
            or calls[2][-1] != str(mount / "postgresql" / "16" / "ra8-ci")
        ):
            failures.append(f"happy-path rename sequence drifted: {calls!r}")
        failures.extend(_selftest_rollback_and_symlink(base, mount, cfg_root, paths, _ok_runner))
    return failures


def main(argv: list[str] | None = None) -> int:
    """Validate the supported cluster names and PostgreSQL major, or run --selftest."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--selftest", action="store_true", help="run offline rename self-tests")
    parser.add_argument("version", nargs="?")
    parser.add_argument("old", nargs="?", choices=CLUSTER_NAMES)
    parser.add_argument("new", nargs="?", choices=CLUSTER_NAMES)
    args = parser.parse_args(argv)
    if args.selftest:
        failures = _selftest()
        if failures:
            for failure in failures:
                print(f"rename_postgres_cluster: {failure}", file=sys.stderr)
            return 1
        print("rename_postgres_cluster.py --selftest: ALL PASS")
        return 0
    if args.version is None or args.old is None or args.new is None:
        parser.error("expected version, old, and new arguments (or --selftest)")
    try:
        validate_rename_args(args.version, args.old, args.new)
    except ValueError as exc:
        parser.error(str(exc))
    rename_cluster(args.version, args.old, args.new)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
