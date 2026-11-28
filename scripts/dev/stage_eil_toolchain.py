# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie

"""Stage an offline Linux EIL toolchain from reviewed local inputs."""

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import NoReturn

PACKAGE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}")
EMULATOR_PATH = Path("tools/ra8_emulator")
ZIG_LAUNCHER = """#!/bin/sh
set -eu
if [ ! -d ./zig-pkg ]; then
    export ZIG_LOCAL_PKG_DIR=/opt/benchci-tools/zig-packages
fi
exec /opt/benchci-tools/zig/zig "$@"
"""


def _refuse(message: str) -> NoReturn:
    raise ValueError(message)


def _package_ids(lock: Path) -> list[str]:
    pins = lock.read_text(encoding="utf-8").splitlines()
    if not pins or any(not PACKAGE_ID.fullmatch(pin) for pin in pins):
        _refuse("package lock must contain one Zig package ID per line")
    if len(set(pins)) != len(pins):
        _refuse("package lock contains duplicate IDs")
    return sorted(pins)


def _copy_tree(source: Path, dest: Path) -> None:
    # Preserve relocatable links. Links escaping the input would either break
    # in a worker or name other files in the worker's mount namespace.
    source = source.resolve(strict=True)
    for root, dirs, files in os.walk(source):
        for entry in (*dirs, *files):
            path = Path(root, entry)
            if path.is_symlink():
                if path.readlink().is_absolute() or not path.resolve().is_relative_to(source):
                    _refuse(f"input contains a link outside its tree: {path.relative_to(source)}")
            elif not (path.is_dir() or path.is_file()):
                _refuse(f"input contains a special file: {path.relative_to(source)}")
    shutil.copytree(source, dest, symlinks=True)


def _require_executable(path: Path) -> None:
    if not path.is_file() or not os.access(path, os.X_OK):
        _refuse(f"required tool is missing or not executable: {path.name}")


def _verify_package(zig: Path, package: Path, scratch: Path) -> None:
    # A local directory argument avoids downloads and validates exactly what
    # the worker will read. Zig can write its temporary cache outside the bundle.
    result = subprocess.run(  # noqa: S603 - operator-selected, staged Zig with local data
        [zig, "fetch", package],
        cwd=scratch,
        env={"HOME": str(scratch), "ZIG_GLOBAL_CACHE_DIR": str(scratch / "cache")},
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode or result.stdout.strip() != package.name:
        _refuse(f"Zig could not verify package {package.name}")


def _git(root: Path, *args: str) -> str:
    output = subprocess.check_output(  # noqa: S603 - callers pass fixed read-only Git commands
        ["/usr/bin/git", "-C", root, *args], text=True
    )
    return output.strip()


def _checkout_seeds(checkout: Path) -> tuple[Path, Path]:
    root = checkout.resolve(strict=True)
    emulator = root / EMULATOR_PATH
    if emulator.resolve(strict=True) != emulator:
        _refuse("the emulator checkout must be inside the firmware checkout")
    if Path(_git(root, "rev-parse", "--show-toplevel")) != root or Path(
        _git(emulator, "rev-parse", "--show-toplevel")
    ) != emulator:
        _refuse("expected separate firmware and emulator worktrees")
    entry = _git(root, "ls-tree", "HEAD", "--", EMULATOR_PATH.as_posix()).split()
    if entry[:2] != ["160000", "commit"] or entry[2] != _git(emulator, "rev-parse", "HEAD"):
        _refuse("the emulator checkout differs from the firmware gitlink")
    seeds = (root / "zig-pkg", emulator / "zig-pkg")
    for seed in seeds:
        if seed.exists() or seed.is_symlink() or _git(seed.parent, "ls-files", "--", seed.name):
            _refuse("checkout already has a zig-pkg entry")
    return seeds


def _seed_checkouts(packages: Path, seeds: tuple[Path, ...]) -> None:
    created = []
    try:
        for seed in seeds:
            seed.mkdir()
            created.append(seed)
            shutil.copytree(packages, seed, symlinks=True, dirs_exist_ok=True)
    except BaseException:
        for seed in reversed(created):
            shutil.rmtree(seed)
        raise


def _stage(args: argparse.Namespace) -> Path:
    pins = _package_ids(args.package_lock)
    zig = args.zig_root.resolve(strict=True)
    arm = args.arm_root.resolve(strict=True)
    just = args.just.resolve(strict=True)
    cache = args.package_cache.resolve(strict=True)
    parent = args.output_parent.resolve(strict=True)
    seeds = _checkout_seeds(args.checkout) if args.checkout else ()
    _require_executable(zig / "zig")
    _require_executable(arm / "bin/arm-none-eabi-gcc")
    _require_executable(arm / "bin/arm-none-eabi-nm")
    _require_executable(just)
    for pin in pins:
        source = cache / pin
        if source.is_symlink() or not source.is_dir():
            _refuse(f"reviewed package tree is missing: {pin}")
    if any(parent.is_relative_to(tree) for tree in (zig, arm, *(cache / pin for pin in pins))):
        _refuse("the output parent overlaps a copied input tree")
    if seeds and parent.is_relative_to(seeds[0].parent):
        _refuse("the bundle must be staged outside the firmware checkout")

    output = Path(tempfile.mkdtemp(prefix="eil-toolchain-", dir=parent))
    try:
        _copy_tree(zig, output / "zig")
        _copy_tree(arm, output / "arm")
        bin_dir = output / "bin"
        bin_dir.mkdir()
        shutil.copy2(just, bin_dir / "just")
        launcher = bin_dir / "zig"
        launcher.write_text(ZIG_LAUNCHER, encoding="utf-8")
        launcher.chmod(0o755)
        for program in (output / "arm/bin").glob("arm-none-eabi-*"):
            if program.is_file() and os.access(program, os.X_OK):
                (bin_dir / program.name).symlink_to(Path("../arm/bin", program.name))
        packages = output / "zig-packages"
        packages.mkdir()
        with tempfile.TemporaryDirectory(prefix="eil-verify-", dir=parent) as temp:
            for pin in pins:
                package = packages / pin
                _copy_tree(cache / pin, package)
                _verify_package(output / "zig/zig", package, Path(temp))
        _seed_checkouts(packages, seeds)
    except BaseException:
        shutil.rmtree(output)
        raise
    return output


def _main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zig-root", type=Path, required=True, help="installed Zig distribution")
    parser.add_argument("--arm-root", type=Path, required=True, help="installed Arm GNU toolchain")
    parser.add_argument("--just", type=Path, required=True, help="installed Just executable")
    parser.add_argument("--package-cache", type=Path, required=True, help="unpacked Zig packages")
    parser.add_argument("--package-lock", type=Path, required=True, help="reviewed Zig package IDs")
    parser.add_argument("--checkout", type=Path, help="disposable firmware checkout to seed")
    parser.add_argument("output_parent", type=Path, help="directory for the new private bundle")
    args = parser.parse_args()
    try:
        print(_stage(args))
    except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError) as error:
        print(f"stage EIL toolchain: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(_main())
