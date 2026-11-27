#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie

"""Rename the dedicated Debian cluster without rewriting its mount name."""

import argparse
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path


def rename_cluster(version: str, old: str, new: str) -> None:
    """Move the cluster between the two supported service identities."""
    mount = Path("/srv/ra8ci-data")
    data = mount / "postgresql" / version
    config = Path("/etc/postgresql") / version
    if not (data / old).is_dir() or not (config / old / "postgresql.conf").is_file():
        print("The expected source cluster or data directory is absent.", file=sys.stderr)
        raise SystemExit(1)
    if os.path.lexists(data / new) or os.path.lexists(config / new):
        print("The destination cluster or data directory already exists.", file=sys.stderr)
        raise SystemExit(1)

    def set_data(cluster: str, directory: Path) -> None:
        subprocess.run(  # noqa: S603 -- fixed Debian tool and validated cluster arguments
            ["/usr/bin/pg_conftool", version, cluster, "set", "data_directory", str(directory)],
            check=True,
        )

    # pg_renamecluster replaces every matching path component, including the
    # 'ra8ci' in 'ra8ci-data'. A temporary neutral path keeps the move on disk.
    with tempfile.TemporaryDirectory(prefix=".pg-cluster-", dir=mount.parent) as directory:
        alias = Path(directory) / "postgresql"
        alias.symlink_to(data.parent, target_is_directory=True)
        try:
            set_data(old, alias / version / old)
            subprocess.run(  # noqa: S603 -- fixed Debian tool and validated cluster arguments
                ["/usr/bin/pg_renamecluster", version, old, new],
                check=True,
            )
            set_data(new, data / new)
        except (OSError, subprocess.CalledProcessError):
            # Re-anchor any surviving configuration before removing the alias.
            for name in (old, new):
                if (config / name / "postgresql.conf").is_file():
                    disk_name = new if (data / new).is_dir() else old
                    set_data(name, data / disk_name)
            raise


def main() -> None:
    """Validate the supported cluster names and PostgreSQL major."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("old", choices=("ra8ci", "benchci"))
    parser.add_argument("new", choices=("ra8ci", "benchci"))
    args = parser.parse_args()
    if not re.fullmatch(r"[1-9][0-9]", args.version) or args.old == args.new:
        parser.error("expected a two-digit major and distinct cluster names")
    rename_cluster(args.version, args.old, args.new)


if __name__ == "__main__":
    main()
