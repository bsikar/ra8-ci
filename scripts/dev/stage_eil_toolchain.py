# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie

"""Stage offline Zig inputs from reviewed packages and installed tools."""

import argparse
import os
import re
import shutil
import stat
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
            elif (
                os.name == "nt"
                and path.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
            ):
                _refuse(f"input contains a Windows reparse point: {path.relative_to(source)}")
            elif not (path.is_dir() or path.is_file()):
                _refuse(f"input contains a special file: {path.relative_to(source)}")
    shutil.copytree(source, dest, symlinks=True)


def _require_executable(path: Path) -> None:
    if not path.is_file() or not os.access(path, os.X_OK):
        _refuse(f"required tool is missing or not executable: {path.name}")


def _verify_package(zig: Path, package: Path, scratch: Path) -> None:
    # A local directory argument avoids downloads and validates exactly what
    # the worker will read. Zig can write its temporary cache outside the bundle.
    env = {"HOME": str(scratch), "ZIG_GLOBAL_CACHE_DIR": str(scratch / "cache")}
    if os.name == "nt":
        env.update(SYSTEMROOT=os.environ["SYSTEMROOT"], TEMP=str(scratch), TMP=str(scratch))
    result = subprocess.run(  # noqa: S603 - operator-selected Zig with local data
        [zig, "fetch", package],
        cwd=scratch,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode or result.stdout.strip() != package.name:
        _refuse(f"Zig could not verify package {package.name}")


def _git(root: Path, *args: str) -> str:
    executable = shutil.which("git.exe") if os.name == "nt" else "/usr/bin/git"
    if executable is None:
        _refuse("Git is required to verify the checkout")
    git = Path(executable).resolve(strict=True)
    if git.is_relative_to(root):
        _refuse("Git executable must be outside the checkout")
    output = subprocess.check_output(  # noqa: S603 - callers pass fixed read-only Git commands
        [git, "-C", root, *args], text=True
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
    return (root / "zig-pkg", emulator / "zig-pkg")


def _emulator_seed(checkout: Path, commit: str) -> Path:
    root = checkout.resolve(strict=True)
    if Path(_git(root, "rev-parse", "--show-toplevel")).resolve(strict=True) != root:
        _refuse("expected an emulator checkout root")
    if _git(root, "rev-parse", "HEAD") != commit:
        _refuse("the emulator checkout differs from the reviewed commit")
    if _git(root, "status", "--porcelain=v1", "--untracked-files=all"):
        _refuse("the emulator checkout must be clean")
    try:
        _git(root, "check-ignore", "--", "zig-pkg/")
    except subprocess.CalledProcessError:
        _refuse("the emulator checkout must ignore zig-pkg")
    return root / "zig-pkg"


def _check_seed_destinations(seeds: tuple[Path, ...]) -> None:
    for seed in seeds:
        if seed.exists() or seed.is_symlink() or _git(seed.parent, "ls-files", "--", seed.name):
            _refuse("checkout already has a zig-pkg entry")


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


def _copy_linux_toolchain(zig: Path, arm: Path, just: Path, output: Path) -> Path:
    _require_executable(arm / "bin/arm-none-eabi-gcc")
    _require_executable(arm / "bin/arm-none-eabi-nm")
    _require_executable(just)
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
    return output / "zig/zig"


def _stage(args: argparse.Namespace) -> Path:
    pins = _package_ids(args.package_lock)
    zig = args.zig_root.resolve(strict=True)
    cache = args.package_cache.resolve(strict=True)
    parent = args.output_parent.resolve(strict=True)
    compiler = zig / ("zig.exe" if os.name == "nt" else "zig")
    _require_executable(compiler)
    if args.emulator_checkout:
        seeds = (_emulator_seed(args.emulator_checkout, args.emulator_commit),)
        copied_tools = ()
    else:
        seeds = _checkout_seeds(args.checkout) if args.checkout else ()
        arm = args.arm_root.resolve(strict=True)
        just = args.just.resolve(strict=True)
        copied_tools = (zig, arm)
    _check_seed_destinations(seeds)
    for pin in pins:
        source = cache / pin
        if not source.is_dir() or source.resolve() != source:
            _refuse(f"reviewed package tree is missing: {pin}")
    if any(parent.is_relative_to(tree) for tree in (*copied_tools, *(cache / pin for pin in pins))):
        _refuse("the output parent overlaps a copied input tree")
    if seeds and parent.is_relative_to(seeds[0].parent):
        _refuse("the bundle must be staged outside the checkout")

    output = Path(tempfile.mkdtemp(prefix="eil-toolchain-", dir=parent))
    try:
        if not args.emulator_checkout:
            compiler = _copy_linux_toolchain(zig, arm, just, output)
        packages = output / "zig-packages"
        packages.mkdir()
        with tempfile.TemporaryDirectory(prefix="eil-verify-", dir=parent) as temp:
            for pin in pins:
                package = packages / pin
                _copy_tree(cache / pin, package)
                _verify_package(compiler, package, Path(temp))
        _seed_checkouts(packages, seeds)
    except BaseException:
        shutil.rmtree(output)
        raise
    return output


def _main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zig-root", type=Path, required=True, help="installed Zig distribution")
    parser.add_argument("--arm-root", type=Path, help="installed Arm GNU toolchain for Linux EIL")
    parser.add_argument("--just", type=Path, help="installed Just executable for Linux EIL")
    parser.add_argument("--package-cache", type=Path, required=True, help="unpacked Zig packages")
    parser.add_argument("--package-lock", type=Path, required=True, help="reviewed Zig package IDs")
    checkouts = parser.add_mutually_exclusive_group()
    checkouts.add_argument("--checkout", type=Path, help="disposable firmware checkout to seed")
    checkouts.add_argument("--emulator-checkout", type=Path, help="seed only an emulator checkout")
    parser.add_argument("--emulator-commit", help="40-digit Git commit reviewed with the lock")
    parser.add_argument("output_parent", type=Path, help="directory for the new private bundle")
    args = parser.parse_args()
    if args.emulator_checkout:
        expected_commit = args.emulator_commit or ""
        if args.arm_root or args.just or not re.fullmatch("[0-9a-f]{40}", expected_commit):
            parser.error("emulator seeding needs --emulator-commit and no Linux toolchain options")
    elif args.emulator_commit or not (args.arm_root and args.just):
        parser.error("Linux EIL staging requires --arm-root and --just")
    try:
        print(_stage(args))
    except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError) as error:
        print(f"stage EIL toolchain: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(_main())
