#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Gate: assert every pinned host tool resolves to its project-pinned version.

Why this exists
----------------------
The self-hosted runner and the dev box resolve tools through PATH, and PATH
differs between a login shell and a non-interactive one. Measured on the dev
box, ``ssh dev '<cmd>'`` and ``ssh dev 'bash -lc "<cmd>"'`` resolved DIFFERENT
binaries: shellcheck 0.9.0 vs 0.11.0, shfmt 3.6.0 vs 3.13.1, ruff absent vs
0.16.10. A gate run through the wrong PATH produces findings CI never
reproduces, or -- worse -- misses findings CI has. ``use_pinned_tool_path`` in
the ra8ci gate (bsikar/ra8ci, scripts/ci.sh) makes the resolution deterministic;
this check makes the WRONG version FAIL LOUD rather than pass quietly, the same
class of hole as a gate exiting 0 while the tool its enforcement needs is
missing.

Single source of truth
-----------------------
The pinned versions are not restated here. Native toolchain pins are parsed
from ``infra/images/manifest.json``; Python tool pins come from the exact direct
dependencies in ``pyproject.toml`` and their transitive closure is committed in
``uv.lock``. Reading each owning source keeps local and CI runner checks equal.

Comparison modes
----------------
* ``exact``     -- version string must equal the pin (just, ruff, shellcheck, shfmt,
                   yamllint, go, zig, rustc, cargo).
                   These are the tools whose findings drift with the
                   exact version.
* ``major``     -- major must equal the pin (clang-format-22). The LLVM family
                   is pinned by major on purpose; the tree is formatted to that
                   major and the binary carries it in its name.
Non-vacuity
-----------
``--selftest`` builds fake tools that report chosen versions, then asserts the
comparator returns the right verdict for a match AND a mismatch in every mode,
plus a missing tool. Sabotaging the comparator (making it always pass) turns
the selftest red instead of letting a broken check report success forever.

Run::

    check_tool_versions.py                 # verify every pinned tool
    check_tool_versions.py ruff shellcheck # verify only the named tools
    check_tool_versions.py --all           # verify every pinned tool (explicit)
    check_tool_versions.py --selftest       # prove the comparator both ways

Exit 0 when every requested tool matches its pin, 1 when any tool is missing or
the wrong version, 2 when the pin source itself cannot be read.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
MANIFEST = REPO_ROOT / "infra" / "images" / "manifest.json"
PYPROJECT = REPO_ROOT / "pyproject.toml"

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_CONFIG = 2

TOOL_TIMEOUT_SECONDS = 30
FAKE_TOOL_MODE = 0o755

MODE_EXACT = "exact"
MODE_MAJOR = "major"

# First dotted-number token (requires at least one dot, so a "2013-2023"
# copyright range in a --version banner is never mistaken for the version).
_VERSION_RE = re.compile(r"\d+(?:\.\d+)+")


@dataclass(frozen=True)
class ToolSpec:
    """One pinned tool: how to resolve it, run it, and judge its version.

    Attributes:
        binary: Executable resolved on PATH (e.g. "ruff", "clang-tidy-18").
        expected: The pinned version, or the pinned major for major mode.
        mode: Comparison mode (MODE_EXACT / MODE_MAJOR).
        source: Human-readable origin of the pin, shown in failure messages.
        version_args: Argument vector that makes the binary print its version.
    """

    binary: str
    expected: str
    mode: str
    source: str
    version_args: tuple[str, ...] = ("--version",)


def _read_manifest_toolchains(manifest: Path = MANIFEST) -> dict[str, object]:
    """Return the ``toolchains`` table from ``infra/images/manifest.json``.

    Args:
        manifest: Path to the JSON image manifest.

    Returns:
        The parsed ``toolchains`` mapping.

    Raises:
        FileNotFoundError: When the manifest file is absent.
        TypeError: When the parsed JSON does not contain a ``toolchains`` object.
        ValueError: When the JSON cannot be parsed.
    """
    if not manifest.is_file():
        message = f"pinned-version source of truth missing: {manifest}"
        raise FileNotFoundError(message)
    try:
        document = json.loads(manifest.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        message = f"invalid JSON in {manifest}: {exc}"
        raise ValueError(message) from exc
    if not isinstance(document, dict) or not isinstance(document.get("toolchains"), dict):
        message = f"{manifest} has no toolchains object"
        raise TypeError(message)
    return document["toolchains"]


def _manifest_version(toolchains: dict[str, object], key: str) -> str:
    """Return ``toolchains[key]['version']``, failing loudly when absent."""
    entry = toolchains.get(key)
    if not isinstance(entry, dict):
        message = f"manifest no longer pins toolchains.{key}; update {Path(__file__).name}"
        raise TypeError(message)
    version = entry.get("version")
    if not isinstance(version, str) or not version.strip():
        message = f"manifest no longer pins toolchains.{key}.version; update {Path(__file__).name}"
        raise ValueError(message)
    return version


def _manifest_llvm_major(toolchains: dict[str, object], binary_family: str) -> str:
    """Return the pinned LLVM major and verify ``binary_family-<major>`` is listed."""
    llvm = toolchains.get("llvm")
    if not isinstance(llvm, dict):
        message = f"manifest no longer pins toolchains.llvm; update {Path(__file__).name}"
        raise TypeError(message)
    major = llvm.get("major")
    if not isinstance(major, str) or not major.isdigit():
        message = f"manifest toolchains.llvm.major must be digits, found {major!r}"
        raise ValueError(message)
    binaries = llvm.get("binaries")
    expected_bin = f"{binary_family}-{major}"
    if not isinstance(binaries, list) or expected_bin not in binaries:
        message = f"manifest toolchains.llvm.binaries does not list {expected_bin!r}"
        raise ValueError(message)
    return major


def _manifest_spec(
    toolchains: dict[str, object],
    binary: str,
    key: str,
    mode: str,
    version_args: tuple[str, ...] = ("--version",),
) -> ToolSpec:
    """Build a ToolSpec whose pin comes from ``manifest.json`` ``toolchains[key]``."""
    return ToolSpec(
        binary,
        _manifest_version(toolchains, key),
        mode,
        f"manifest.json:toolchains.{key}.version",
        version_args,
    )


def _literal_shell_assignment(script: str, variable: str) -> str:
    """Return one simple quoted shell assignment, rejecting drift-prone forms."""
    pattern = re.compile(
        rf'^[ \t]*{re.escape(variable)}="(?P<value>[A-Za-z0-9._-]+)"[ \t]*$',
        re.MULTILINE,
    )
    matches = list(pattern.finditer(script))
    if len(matches) != 1:
        message = f"expected exactly one literal {variable} assignment, found {len(matches)}"
        raise ValueError(message)
    return matches[0].group("value")


def _python_pin(package: str, pyproject: Path = PYPROJECT) -> str:
    """Read one and only one exact direct Python dependency declaration."""
    document = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    groups = document.get("dependency-groups", {})
    if not isinstance(groups, dict):
        message = f"{pyproject} has no dependency-groups table"
        raise TypeError(message)
    normalized = package.lower().replace("_", "-")
    matches: list[str] = []
    for entries in groups.values():
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, str):
                continue
            parsed = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9._-]*)(.*)", entry.strip())
            if parsed is None:
                continue
            name, declaration = parsed.groups()
            if name.lower().replace("_", "-") == normalized:
                matches.append(declaration)
    if len(matches) != 1:
        message = f"expected one direct {package} declaration in {pyproject}, found {matches}"
        raise ValueError(message)
    exact = re.fullmatch(r"==([0-9][A-Za-z0-9.!+_-]*)", matches[0])
    if exact is None:
        message = f"{package} must have one bare exact == pin, found {matches[0]!r}"
        raise ValueError(message)
    return exact.group(1)


def _python_spec(binary: str, package: str) -> ToolSpec:
    """Build an exact tool spec from the locked Python project metadata.

    Args:
        binary: Executable resolved on PATH.
        package: Distribution carrying the executable.

    Returns:
        Exact ToolSpec sourced from pyproject.toml.
    """
    return ToolSpec(binary, _python_pin(package), MODE_EXACT, f"pyproject.toml:{package}")


def build_specs(manifest: Path = MANIFEST) -> list[ToolSpec]:
    """Assemble the pinned-tool registry from ``infra/images/manifest.json``.

    Args:
        manifest: Path to the canonical image manifest.

    Returns:
        Every pinned tool the CI gates resolve, each with its comparison rule.

    Raises:
        FileNotFoundError: When the manifest is missing.
        ValueError: When a pin the registry needs is absent.
    """
    toolchains = _read_manifest_toolchains(manifest)
    cf = _manifest_llvm_major(toolchains, "clang-format")
    return [
        _manifest_spec(toolchains, "just", "just", MODE_EXACT),
        _python_spec("ruff", "ruff"),
        _manifest_spec(toolchains, "shellcheck", "shellcheck", MODE_EXACT),
        _manifest_spec(toolchains, "shfmt", "shfmt", MODE_EXACT),
        _python_spec("yamllint", "yamllint"),
        # `go --version` is not a thing: the toolchain spells it `go version`.
        _manifest_spec(toolchains, "go", "go", MODE_EXACT, ("version",)),
        # `zig --version` is not a thing: the toolchain spells it `zig version`.
        _manifest_spec(toolchains, "zig", "zig", MODE_EXACT, ("version",)),
        _manifest_spec(toolchains, "rustc", "rust", MODE_EXACT),
        _manifest_spec(toolchains, "cargo", "rust", MODE_EXACT),
        ToolSpec(f"clang-format-{cf}", cf, MODE_MAJOR, "manifest.json:toolchains.llvm.major"),
    ]


def _extract_version(text: str) -> str | None:
    """Return the first dotted version token in `text`, or None.

    Args:
        text: Combined stdout/stderr from a tool's version command.

    Returns:
        The first ``N.N[.N...]`` token, or None when none is present.
    """
    match = _VERSION_RE.search(text)
    return match.group(0) if match else None


def _major(version: str) -> int:
    """Return the integer major component of a dotted `version`.

    Args:
        version: A dotted version string such as "18.1.8".

    Returns:
        The leading integer component.
    """
    return int(version.split(".", 1)[0])


def _matches(got: str, spec: ToolSpec) -> bool:
    """Return whether resolved version `got` satisfies `spec`.

    Args:
        got: The version parsed from the tool.
        spec: The pinned expectation and comparison mode.

    Returns:
        True when `got` meets the pin under `spec.mode`.

    Raises:
        ValueError: When `spec.mode` is not a known comparison mode.
    """
    if spec.mode == MODE_EXACT:
        return got == spec.expected
    if spec.mode == MODE_MAJOR:
        return _major(got) == int(spec.expected)
    message = f"unknown comparison mode {spec.mode!r}"
    raise ValueError(message)


def _run_version(path: str, spec: ToolSpec) -> str:
    """Run the tool's version command and return its combined output.

    Args:
        path: Absolute path to the resolved binary.
        spec: The tool spec (supplies the version arguments).

    Returns:
        Concatenated stdout and stderr from the version command.
    """
    proc = subprocess.run(  # noqa: S603 -- resolved absolute path, fixed argv
        [path, *spec.version_args],
        capture_output=True,
        text=True,
        check=False,
        timeout=TOOL_TIMEOUT_SECONDS,
    )
    return proc.stdout + proc.stderr


def verify(spec: ToolSpec) -> tuple[bool, str]:
    """Resolve one pinned tool and judge its version against the pin.

    Args:
        spec: The pinned tool to check.

    Returns:
        A ``(passed, message)`` pair; `passed` is False for a missing tool, an
        unreadable version, or a version that does not meet the pin.
    """
    path = shutil.which(spec.binary)
    if path is None:
        missing = f"{spec.binary}: NOT FOUND on PATH (want {spec.expected}, pin {spec.source})"
        return (False, missing)
    try:
        output = _run_version(path, spec)
    except (OSError, subprocess.SubprocessError) as exc:
        return (False, f"{spec.binary}: version command failed at {path} ({exc})")
    got = _extract_version(output)
    if got is None:
        return (False, f"{spec.binary}: could not parse a version at {path}")
    rule = spec.mode
    if _matches(got, spec):
        return (True, f"{spec.binary} {got} [{rule} {spec.expected}] {path}")
    return (False, f"{spec.binary} {got} != [{rule} {spec.expected}] pin {spec.source} at {path}")


def _run_checks(specs: list[ToolSpec]) -> int:
    """Verify each spec, print one line per tool, and return the aggregate code.

    Args:
        specs: The tool specs to verify.

    Returns:
        EXIT_OK when all pass; EXIT_FAIL when any tool is missing or mismatched.
    """
    failed = 0
    for spec in specs:
        ok, message = verify(spec)
        if ok:
            sys.stdout.write(f"PASS {message}\n")
        else:
            sys.stderr.write(f"FAIL {message}\n")
            failed += 1
    if failed:
        sys.stderr.write(f"check_tool_versions.py: {failed} tool(s) failed the version pin.\n")
        return EXIT_FAIL
    print(f"check_tool_versions.py: {len(specs)} pinned tool(s) match their pin.")
    return EXIT_OK


def _select_specs(names: list[str], specs: list[ToolSpec]) -> list[ToolSpec]:
    """Return the specs whose binary is in `names`, failing on an unknown name.

    Args:
        names: Requested tool binary names.
        specs: The full registry.

    Returns:
        The subset of `specs` whose binary is named in `names`.

    Raises:
        ValueError: When a requested name is not a pinned tool.
    """
    by_name = {spec.binary: spec for spec in specs}
    chosen: list[ToolSpec] = []
    for name in names:
        if name not in by_name:
            known = ", ".join(sorted(by_name))
            message = f"unknown pinned tool {name!r}; known: {known}"
            raise ValueError(message)
        chosen.append(by_name[name])
    return chosen


def _family_binary(family: str, specs: list[ToolSpec]) -> str:
    """Return the one major-pinned binary owned by a tool family.

    Args:
        family: Binary family prefix, for example ``clang-tidy``.
        specs: The full registry derived from the owning pin sources.

    Returns:
        The exact versioned binary name, for example ``clang-tidy-18``.

    Raises:
        ValueError: When the family is absent, ambiguous, not major-pinned, or
            its binary name does not encode the registered major exactly.
    """
    prefix = f"{family}-"
    matches = [spec for spec in specs if spec.binary.startswith(prefix)]
    if len(matches) != 1:
        message = f"expected one {family!r} family pin, found {len(matches)}"
        raise ValueError(message)
    spec = matches[0]
    if spec.mode != MODE_MAJOR:
        message = f"{spec.binary} uses {spec.mode!r}, not the required major pin"
        raise ValueError(message)
    expected_binary = f"{family}-{spec.expected}"
    if spec.binary != expected_binary:
        message = (
            f"{family!r} family binary {spec.binary!r} does not encode "
            f"registered major {spec.expected!r}"
        )
        raise ValueError(message)
    return spec.binary


# ---------------------------------------------------------------------------
# Selftest -- prove the comparator is non-vacuous in every mode, both ways.
# ---------------------------------------------------------------------------


def _write_fake(dir_path: Path, name: str, version_line: str) -> None:
    """Create an executable fake tool that prints `version_line` for --version.

    Args:
        dir_path: Directory to create the fake in (the caller puts it on PATH).
        name: Executable base name.
        version_line: The single line the fake prints.
    """
    script = dir_path / name
    script.write_text(f'#!/bin/sh\necho "{version_line}"\n', encoding="utf-8")
    script.chmod(FAKE_TOOL_MODE)


def _selftest_cases() -> list[tuple[ToolSpec, bool]]:
    """Return the crafted ``(spec, expected_pass)`` selftest cases.

    Returns:
        A case per mode in each direction, plus a deliberately missing tool.
    """
    return [
        (ToolSpec("ra8_fake_exact", "1.2.3", MODE_EXACT, "selftest"), True),
        (ToolSpec("ra8_fake_exact", "9.9.9", MODE_EXACT, "selftest"), False),
        (ToolSpec("ra8_fake_major18", "18", MODE_MAJOR, "selftest"), True),
        (ToolSpec("ra8_fake_major19", "18", MODE_MAJOR, "selftest"), False),
        (ToolSpec("ra8_fake_zig_match", "0.14.1", MODE_EXACT, "selftest", ("version",)), True),
        (ToolSpec("ra8_fake_zig_mismatch", "0.14.1", MODE_EXACT, "selftest", ("version",)), False),
        (ToolSpec("ra8_fake_absent", "1.0.0", MODE_EXACT, "selftest"), False),
    ]


def _run_selftest_cases() -> list[str]:
    """Verify every crafted case against fake tools on a temporary PATH.

    Returns:
        A list of failure descriptions; empty when the comparator is correct.
    """
    failures: list[str] = []
    saved_path = os.environ.get("PATH", "")
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        _write_fake(tmp_dir, "ra8_fake_exact", "faketool 1.2.3")
        _write_fake(tmp_dir, "ra8_fake_major18", "Ubuntu LLVM version 18.1.8")
        _write_fake(tmp_dir, "ra8_fake_major19", "Ubuntu LLVM version 19.1.0")
        _write_fake(tmp_dir, "ra8_fake_zig_match", "0.14.1")
        _write_fake(tmp_dir, "ra8_fake_zig_mismatch", "0.13.0")
        os.environ["PATH"] = f"{tmp_dir}{os.pathsep}{saved_path}"
        try:
            for spec, want_pass in _selftest_cases():
                got_pass, message = verify(spec)
                if got_pass != want_pass:
                    want = "pass" if want_pass else "fail"
                    detail = f"{spec.binary} [{spec.mode} {spec.expected}] want {want}: {message}"
                    failures.append(f"  {detail}")
        finally:
            os.environ["PATH"] = saved_path
    return failures


def _python_pin_failures() -> list[str]:
    """Prove exact direct-pin parsing rejects every ambiguous declaration."""
    fixtures = {
        "valid": (["ruff==1.2.3"], True),
        "missing": (["other==1.2.3"], False),
        "duplicate-same": (["ruff==1.2.3", "ruff==1.2.3"], False),
        "duplicate-different": (["ruff==1.2.3", "ruff==9.9.9"], False),
        "loose-plus-exact": (["ruff>=1", "ruff==1.2.3"], False),
        "loose": (["ruff>=1.2.3"], False),
        "url": (["ruff @ https://example.invalid/ruff.whl"], False),
        "malformed": (["ruff===1.2.3"], False),
    }
    failures: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        fixture = Path(tmp) / "pyproject.toml"
        for label, (entries, should_pass) in fixtures.items():
            joined = '", "'.join(entries)
            fixture.write_text(f'[dependency-groups]\ndev = ["{joined}"]\n', encoding="utf-8")
            try:
                value = _python_pin("ruff", fixture)
            except (TypeError, ValueError):
                passed = False
            else:
                passed = value == "1.2.3"
            if passed != should_pass:
                failures.append(f"  Python pin fixture {label!r} judged {passed}")
    return failures


def _shell_assignment_failures() -> list[str]:
    """Prove indented literals pass while dynamic, duplicate, and loose forms fire."""
    cases: dict[str, tuple[str, str | None]] = {
        "indented literal": ('  PINNED_VERSION="1.2.3"\n', "1.2.3"),
        "column-zero literal": ('PINNED_VERSION="1.2.3"\n', "1.2.3"),
        "dynamic": ('  PINNED_VERSION="${VERSION}"\n', None),
        "duplicate": (
            'PINNED_VERSION="1.2.3"\n  PINNED_VERSION="1.2.3"\n',
            None,
        ),
        "trailing command": ('PINNED_VERSION="1.2.3"; run_tool\n', None),
    }
    failures: list[str] = []
    for label, (fixture, expected) in cases.items():
        try:
            actual = _literal_shell_assignment(fixture, "PINNED_VERSION")
        except ValueError:
            actual = None
        if actual != expected:
            failures.append(f"  shell assignment fixture {label!r} returned {actual!r}")
    return failures


def _family_binary_failures() -> list[str]:
    """Prove family lookup accepts one exact major pin and rejects drift.

    Returns:
        A list of failure descriptions; empty when the lookup is two-sided.
    """
    failures: list[str] = []
    valid = [ToolSpec("clang-tidy-18", "18", MODE_MAJOR, "selftest")]
    try:
        selected = _family_binary("clang-tidy", valid)
    except ValueError as exc:
        failures.append(f"  valid family pin was rejected: {exc}")
    else:
        if selected != "clang-tidy-18":
            failures.append(f"  valid family pin resolved as {selected!r}")

    invalid_cases = {
        "absent": [],
        "ambiguous": [
            *valid,
            ToolSpec("clang-tidy-19", "19", MODE_MAJOR, "selftest"),
        ],
        "wrong-mode": [ToolSpec("clang-tidy-18", "18", MODE_EXACT, "selftest")],
        "name-major-drift": [ToolSpec("clang-tidy-19", "18", MODE_MAJOR, "selftest")],
    }
    for label, specs in invalid_cases.items():
        try:
            _family_binary("clang-tidy", specs)
        except ValueError:
            continue
        failures.append(f"  invalid family fixture {label!r} was accepted")
    return failures


def _active_lines(text: str) -> list[str]:
    """Return stripped non-comment lines from a shell-like consumer file."""
    return [line.strip() for line in text.splitlines() if not line.lstrip().startswith("#")]


def _manifest_pin_failures() -> list[str]:
    """Prove manifest pin parsing accepts live pins and rejects missing/malformed ones."""
    failures: list[str] = []
    required_exact = (
        "just",
        "ruff",
        "shellcheck",
        "shfmt",
        "yamllint",
        "go",
        "zig",
        "rustc",
        "cargo",
    )
    try:
        live_names = {spec.binary for spec in build_specs()}
    except (FileNotFoundError, TypeError, ValueError) as exc:
        failures.append(f"  live manifest failed to load: {exc}")
    else:
        failures.extend(
            f"  live manifest missing expected spec {name!r}"
            for name in required_exact
            if name not in live_names
        )
        clang_specs = [name for name in live_names if name.startswith("clang-format-")]
        if len(clang_specs) != 1 or len(live_names) != len(required_exact) + 1:
            failures.append(f"  live manifest spec set drifted: {sorted(live_names)}")
    with tempfile.TemporaryDirectory() as tmp:
        bad = Path(tmp) / "manifest.json"
        bad_cases = (
            ("missing-toolchains", "{}"),
            (
                "missing-zig",
                '{"toolchains": {"llvm": {"major": "22", "binaries": ["clang-format-22"]}}}',
            ),
            (
                "missing-llvm-binary",
                '{"toolchains": {"llvm": {"major": "22", "binaries": ["clang-22"]}}}',
            ),
        )
        for label, payload in bad_cases:
            bad.write_text(payload, encoding="utf-8")
            try:
                build_specs(bad)
            except (TypeError, ValueError):
                continue
            failures.append(f"  invalid manifest fixture {label!r} was accepted")
    return failures


def selftest() -> int:
    """Prove the version comparator fires in both directions for every mode.

    Returns:
        EXIT_OK when every crafted case (match and mismatch in each mode, plus a
        missing tool) yields the expected verdict, and the one
        architecture-conditional spec is present exactly where it belongs;
        EXIT_FAIL otherwise.
    """
    failures = (
        _run_selftest_cases()
        + _python_pin_failures()
        + _shell_assignment_failures()
        + _family_binary_failures()
        + _manifest_pin_failures()
    )
    if failures:
        sys.stderr.write("check_tool_versions.py --selftest: FAILED\n")
        sys.stderr.write("\n".join(failures) + "\n")
        sys.stderr.write("The comparator does not judge versions as claimed.\n")
        return EXIT_FAIL
    print("check_tool_versions.py --selftest: OK (all modes both ways, plus missing-tool).")
    return EXIT_OK


def main(argv: list[str]) -> int:
    """Parse arguments and run the selftest or the requested version checks.

    Args:
        argv: Process argument vector (``sys.argv``).

    Returns:
        The process exit code: EXIT_OK, EXIT_FAIL, or EXIT_CONFIG.
    """
    parser = argparse.ArgumentParser(
        description="Assert pinned host tools resolve to their pinned versions."
    )
    parser.add_argument("--selftest", action="store_true", help="prove the comparator both ways")
    parser.add_argument("--all", action="store_true", help="verify every pinned tool (default)")
    parser.add_argument(
        "--print-binary",
        metavar="FAMILY",
        help="print the exact major-pinned binary owned by FAMILY without executing it",
    )
    parser.add_argument("names", nargs="*", help="tool binary names to verify (default: all)")
    args = parser.parse_args(argv[1:])

    if args.selftest:
        return selftest()
    if args.print_binary is not None and (args.all or args.names):
        sys.stderr.write(
            "check_tool_versions.py: FATAL -- --print-binary cannot be combined "
            "with --all or tool names\n"
        )
        return EXIT_CONFIG

    try:
        specs = build_specs()
        if args.print_binary is not None:
            print(_family_binary(args.print_binary, specs))
            return EXIT_OK
        chosen = specs if (args.all or not args.names) else _select_specs(args.names, specs)
    except (FileNotFoundError, TypeError, ValueError) as exc:
        sys.stderr.write(f"check_tool_versions.py: FATAL -- {exc}\n")
        return EXIT_CONFIG
    return _run_checks(chosen)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
