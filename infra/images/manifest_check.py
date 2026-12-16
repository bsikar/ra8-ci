#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Validate ``infra/images/manifest.json`` and verify toolchain parity across all tiers."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shlex
import shutil
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = REPO_ROOT / "infra" / "images" / "manifest.json"
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_CONFIG = 2


class ManifestError(RuntimeError):
    """Raised when the image manifest cannot be parsed or fails schema checks."""


def load_manifest(path: Path = DEFAULT_MANIFEST) -> dict[str, object]:
    """Load and validate ``manifest.json`` structure and SHA-256 values."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ManifestError(f"failed to load manifest {path}: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema") != 1:
        raise ManifestError(f"{path}: expected schema=1 object")
    for key in ("retention", "toolchains", "targets"):
        if not isinstance(data.get(key), dict):
            raise ManifestError(f"{path}: missing or invalid object {key!r}")
    _validate_sha256_tree(data["toolchains"], path)
    return data


def _validate_sha256_tree(node: object, path: Path, prefix: str = "toolchains") -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            full = f"{prefix}.{k}"
            if k == "sha256" and isinstance(v, str):
                if not SHA256_RE.match(v):
                    raise ManifestError(f"{path}: invalid sha256 at {full}: {v!r}")
            elif prefix.endswith(".sha256") and isinstance(v, str):
                if not SHA256_RE.match(v):
                    raise ManifestError(f"{path}: invalid sha256 at {full}: {v!r}")
            else:
                _validate_sha256_tree(v, path, full)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _validate_sha256_tree(item, path, f"{prefix}[{idx}]")


def toolchain_digest(manifest: dict[str, object]) -> str:
    """Return a deterministic 12-hex-char digest of the pinned toolchains block."""
    canonical = json.dumps(manifest["toolchains"], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]


def _extract_shell_pin(text: str, name: str) -> str | None:
    pattern = re.compile(
        rf'^\s*{re.escape(name)}="(?:\$\{{{re.escape(name)}:-([^}}"]+)\}}|([^}}"]+))"\s*$',
        re.MULTILINE,
    )
    matches = pattern.findall(text)
    if len(matches) != 1:
        return None
    fallback, literal = matches[0]
    return fallback or literal


def _extract_dockerfile_arg(text: str, name: str) -> str | None:
    match = re.search(rf"^ARG\s+{re.escape(name)}=([^\s]+)\s*$", text, re.MULTILINE)
    return match.group(1) if match else None


def _check_shell_builder(
    root: Path,
    rel_path: str,
    expected: dict[str, str],
) -> list[str]:
    path = root / rel_path
    if not path.is_file():
        return [f"{rel_path}: missing file"]
    text = path.read_text(encoding="utf-8")
    errors: list[str] = []
    for var, want in expected.items():
        got = _extract_shell_pin(text, var)
        if got != want:
            errors.append(f"{rel_path}: {var}={got!r}, expected {want!r}")
    return errors


def _check_azure_windows_ps1(root: Path, tc: dict[str, object]) -> list[str]:
    rel_path = "infra/azure/images/setup_windows_image.ps1"
    path = root / rel_path
    if not path.is_file():
        return [f"{rel_path}: missing file"]
    text = path.read_text(encoding="utf-8")
    errors: list[str] = []
    zig = tc["zig"]  # type: ignore[index]
    git = tc["portable_git"]  # type: ignore[index]
    tokens = (
        f"PortableGit-{git['version']}-64-bit.7z.exe",  # type: ignore[index]
        git["sha256"]["windows_x64"],  # type: ignore[index]
        f"zig-x86_64-windows-{zig['version']}.zip",  # type: ignore[index]
        zig["sha256"]["windows_x86_64"],  # type: ignore[index]
    )
    for tok in tokens:
        if tok not in text:
            errors.append(f"{rel_path}: missing pinned token {tok!r}")
    return errors


def _check_proxmox_windows(root: Path, tc: dict[str, object]) -> list[str]:
    rel_path = "scripts/dev/prepare_proxmox_lab_windows_template.sh"
    path = root / rel_path
    if not path.is_file():
        return [f"{rel_path}: missing file"]
    text = path.read_text(encoding="utf-8")
    zig = tc["zig"]  # type: ignore[index]
    git = tc["portable_git"]  # type: ignore[index]
    deps = tc["windows_zig_deps"]  # type: ignore[index]
    expected = {
        "MINGIT_ARCHIVE": f"PortableGit-{git['version']}-64-bit.7z.exe",  # type: ignore[index]
        "MINGIT_SHA256": git["sha256"]["windows_x64"],  # type: ignore[index]
        "ZIG_ARCHIVE": f"zig-x86_64-windows-{zig['version']}.zip",  # type: ignore[index]
        "ZIG_SHA256": zig["sha256"]["windows_x86_64"],  # type: ignore[index]
        "RA8_FW_SHA256": deps["ra8_firmware"]["sha256"],  # type: ignore[index]
        "ZLINTER_SHA256": deps["zlinter"]["sha256"],  # type: ignore[index]
    }
    return _check_shell_builder(root, rel_path, expected)


def _check_proxmox_linux(root: Path, tc: dict[str, object]) -> list[str]:
    rel_path = "scripts/dev/bake_proxmox_lab_template.sh"
    path = root / rel_path
    if not path.is_file():
        return [f"{rel_path}: missing file"]
    text = path.read_text(encoding="utf-8")
    errors: list[str] = []
    llvm_major = str(tc["llvm"]["major"])  # type: ignore[index]
    sccache = tc["sccache"]  # type: ignore[index]
    for tok in (
        f"clang-{llvm_major}",
        f"clang-format-{llvm_major}",
        f"lld-{llvm_major}",
        f'sccache_version="{sccache["version"]}"',  # type: ignore[index]
        f'sccache_sha="{sccache["sha256"]["linux_x86_64_musl"]}"',  # type: ignore[index]
    ):
        if tok not in text:
            errors.append(f"{rel_path}: missing expected token {tok!r}")
    return errors


def _check_dockerfile_and_uv(root: Path, tc: dict[str, object]) -> list[str]:
    errors: list[str] = []
    df_path = root / ".devcontainer" / "Dockerfile"
    if not df_path.is_file():
        return [".devcontainer/Dockerfile: missing file"]
    df_text = df_path.read_text(encoding="utf-8")
    df_expected = {
        "ARM_GCC_RELEASE": tc["arm_gnu_toolchain"]["version"],  # type: ignore[index]
        "ARM_GCC_SHA256_X86_64": tc["arm_gnu_toolchain"]["sha256"]["linux_x86_64"],  # type: ignore[index]
        "ARM_GCC_SHA256_AARCH64": tc["arm_gnu_toolchain"]["sha256"]["linux_aarch64"],  # type: ignore[index]
        "ARM_GCC_SHA256_DARWIN_ARM64": tc["arm_gnu_toolchain"]["sha256"]["darwin_arm64"],  # type: ignore[index]
        "ZIG_VERSION": tc["zig"]["version"],  # type: ignore[index]
        "ZIG_SHA256_X86_64": tc["zig"]["sha256"]["linux_x86_64"],  # type: ignore[index]
        "ZIG_SHA256_AARCH64": tc["zig"]["sha256"]["linux_aarch64"],  # type: ignore[index]
        "GO_VERSION": tc["go"]["version"],  # type: ignore[index]
        "GO_SHA256_AMD64": tc["go"]["sha256"]["linux_amd64"],  # type: ignore[index]
        "GO_SHA256_ARM64": tc["go"]["sha256"]["linux_arm64"],  # type: ignore[index]
        "RUST_VERSION": tc["rust"]["version"],  # type: ignore[index]
        "JUST_VERSION": tc["just"]["version"],  # type: ignore[index]
        "JUST_SHA256_X86_64": tc["just"]["sha256"]["linux_x86_64_musl"],  # type: ignore[index]
        "JUST_SHA256_AARCH64": tc["just"]["sha256"]["linux_aarch64_musl"],  # type: ignore[index]
        "SHELLCHECK_VERSION": tc["shellcheck"]["version"],  # type: ignore[index]
        "SHELLCHECK_SHA256_X86_64": tc["shellcheck"]["sha256"]["linux_x86_64"],  # type: ignore[index]
        "SHELLCHECK_SHA256_AARCH64": tc["shellcheck"]["sha256"]["linux_aarch64"],  # type: ignore[index]
        "SHFMT_VERSION": tc["shfmt"]["version"],  # type: ignore[index]
        "SHFMT_SHA256_AMD64": tc["shfmt"]["sha256"]["linux_amd64"],  # type: ignore[index]
        "SHFMT_SHA256_ARM64": tc["shfmt"]["sha256"]["linux_arm64"],  # type: ignore[index]
    }
    for key, want in df_expected.items():
        got = _extract_dockerfile_arg(df_text, key)
        if got != want:
            errors.append(f".devcontainer/Dockerfile: ARG {key}={got!r}, expected {want!r}")
    llvm_major = str(tc["llvm"]["major"])  # type: ignore[index]
    if f"clang-format-{llvm_major}" not in df_text:
        errors.append(f".devcontainer/Dockerfile: missing clang-format-{llvm_major}")

    uv_path = root / "scripts" / "dev" / "uv_release.json"
    if not uv_path.is_file():
        errors.append("scripts/dev/uv_release.json: missing file")
    else:
        uv_data = json.loads(uv_path.read_text(encoding="utf-8"))
        want_uv = str(tc["uv"]["version"])  # type: ignore[index]
        want_sha = str(tc["uv"]["sha256"]["linux_x86_64_gnu"])  # type: ignore[index]
        if uv_data.get("version") != want_uv:
            errors.append(f"scripts/dev/uv_release.json: version={uv_data.get('version')!r}, expected {want_uv!r}")
        got_sha = ((uv_data.get("assets") or {}).get("Linux|x86_64|gnu") or {}).get("sha256")
        if got_sha != want_sha:
            errors.append(f"scripts/dev/uv_release.json: Linux|x86_64|gnu sha256={got_sha!r}, expected {want_sha!r}")
    return errors


def check_parity(root: Path = REPO_ROOT, manifest_path: Path | None = None) -> list[str]:
    """Verify every builder script and Dockerfile pin matches ``manifest.json``."""
    mpath = manifest_path or (root / "infra" / "images" / "manifest.json")
    manifest = load_manifest(mpath)
    tc = manifest["toolchains"]
    assert isinstance(tc, dict)

    linux_base = {
        "ARM_GCC_RELEASE": str(tc["arm_gnu_toolchain"]["version"]),  # type: ignore[index]
        "ARM_GCC_SHA256": str(tc["arm_gnu_toolchain"]["sha256"]["linux_x86_64"]),  # type: ignore[index]
        "LLVM_VERSION": str(tc["llvm"]["major"]),  # type: ignore[index]
        "ZIG_VERSION": str(tc["zig"]["version"]),  # type: ignore[index]
        "ZIG_SHA256": str(tc["zig"]["sha256"]["linux_x86_64"]),  # type: ignore[index]
        "GO_VERSION": str(tc["go"]["version"]),  # type: ignore[index]
        "GO_SHA256": str(tc["go"]["sha256"]["linux_amd64"]),  # type: ignore[index]
        "RUST_VERSION": str(tc["rust"]["version"]),  # type: ignore[index]
        "RUST_TARGET": str(tc["rust"]["target"]),  # type: ignore[index]
        "JUST_VERSION": str(tc["just"]["version"]),  # type: ignore[index]
        "JUST_SHA256": str(tc["just"]["sha256"]["linux_x86_64_musl"]),  # type: ignore[index]
        "SHELLCHECK_VERSION": str(tc["shellcheck"]["version"]),  # type: ignore[index]
        "SHELLCHECK_SHA256": str(tc["shellcheck"]["sha256"]["linux_x86_64"]),  # type: ignore[index]
        "SHFMT_VERSION": str(tc["shfmt"]["version"]),  # type: ignore[index]
        "SHFMT_SHA256": str(tc["shfmt"]["sha256"]["linux_amd64"]),  # type: ignore[index]
    }
    cloud_extra = {
        **linux_base,
        "UV_VERSION": str(tc["uv"]["version"]),  # type: ignore[index]
        "UV_SHA256": str(tc["uv"]["sha256"]["linux_x86_64_gnu"]),  # type: ignore[index]
        "GH_RUNNER_VERSION": str(tc["gh_runner"]["version"]),  # type: ignore[index]
        "GH_RUNNER_SHA256": str(tc["gh_runner"]["sha256"]["linux_x64"]),  # type: ignore[index]
    }

    errors: list[str] = []
    errors.extend(_check_shell_builder(root, "infra/azure/images/setup_linux_image.sh", cloud_extra))
    errors.extend(_check_shell_builder(root, "infra/gcp/images/setup_linux_image.sh", cloud_extra))
    errors.extend(_check_shell_builder(root, "infra/hyperv/bake-ci-toolchain.sh", linux_base))
    errors.extend(_check_azure_windows_ps1(root, tc))
    errors.extend(_check_proxmox_windows(root, tc))
    errors.extend(_check_proxmox_linux(root, tc))
    errors.extend(_check_dockerfile_and_uv(root, tc))

    targets = manifest["targets"]
    assert isinstance(targets, dict)
    for target_name, spec in targets.items():
        if not isinstance(spec, dict):
            errors.append(f"target {target_name}: expected object")
            continue
        for field in ("builder", "setup"):
            rel = spec.get(field)
            if not isinstance(rel, str) or not (root / rel).is_file():
                errors.append(f"target {target_name}: missing {field} path {rel!r}")
    return errors


def format_shell_env(manifest: dict[str, object]) -> str:
    """Render shell-safe pin exports derived from ``manifest.json``."""
    tc = manifest["toolchains"]
    assert isinstance(tc, dict)
    pairs = {
        "ARM_GCC_RELEASE": str(tc["arm_gnu_toolchain"]["version"]),  # type: ignore[index]
        "ARM_GCC_SHA256": str(tc["arm_gnu_toolchain"]["sha256"]["linux_x86_64"]),  # type: ignore[index]
        "LLVM_VERSION": str(tc["llvm"]["major"]),  # type: ignore[index]
        "ZIG_VERSION": str(tc["zig"]["version"]),  # type: ignore[index]
        "ZIG_SHA256": str(tc["zig"]["sha256"]["linux_x86_64"]),  # type: ignore[index]
        "WINDOWS_ZIG_SHA256": str(tc["zig"]["sha256"]["windows_x86_64"]),  # type: ignore[index]
        "GO_VERSION": str(tc["go"]["version"]),  # type: ignore[index]
        "GO_SHA256": str(tc["go"]["sha256"]["linux_amd64"]),  # type: ignore[index]
        "RUST_VERSION": str(tc["rust"]["version"]),  # type: ignore[index]
        "RUST_TARGET": str(tc["rust"]["target"]),  # type: ignore[index]
        "JUST_VERSION": str(tc["just"]["version"]),  # type: ignore[index]
        "JUST_SHA256": str(tc["just"]["sha256"]["linux_x86_64_musl"]),  # type: ignore[index]
        "SHELLCHECK_VERSION": str(tc["shellcheck"]["version"]),  # type: ignore[index]
        "SHELLCHECK_SHA256": str(tc["shellcheck"]["sha256"]["linux_x86_64"]),  # type: ignore[index]
        "SHFMT_VERSION": str(tc["shfmt"]["version"]),  # type: ignore[index]
        "SHFMT_SHA256": str(tc["shfmt"]["sha256"]["linux_amd64"]),  # type: ignore[index]
        "UV_VERSION": str(tc["uv"]["version"]),  # type: ignore[index]
        "UV_SHA256": str(tc["uv"]["sha256"]["linux_x86_64_gnu"]),  # type: ignore[index]
        "GH_RUNNER_VERSION": str(tc["gh_runner"]["version"]),  # type: ignore[index]
        "GH_RUNNER_SHA256": str(tc["gh_runner"]["sha256"]["linux_x64"]),  # type: ignore[index]
        "MINGIT_VERSION": str(tc["portable_git"]["version"]),  # type: ignore[index]
        "MINGIT_SHA256": str(tc["portable_git"]["sha256"]["windows_x64"]),  # type: ignore[index]
        "RA8_MANIFEST_DIGEST": toolchain_digest(manifest),
    }
    return "\n".join(f"export {k}={shlex.quote(v)}" for k, v in pairs.items()) + "\n"


def _selftest() -> int:
    live_errors = check_parity(REPO_ROOT)
    if live_errors:
        for err in live_errors:
            print(f"manifest_check.py --selftest FAIL (live): {err}", file=sys.stderr)
        return EXIT_FAIL

    manifest = load_manifest(DEFAULT_MANIFEST)
    if len(toolchain_digest(manifest)) != 12:
        print("manifest_check.py --selftest FAIL: invalid digest length", file=sys.stderr)
        return EXIT_FAIL
    env_out = format_shell_env(manifest)
    if "export ZIG_VERSION=" not in env_out or "export RA8_MANIFEST_DIGEST=" not in env_out:
        print("manifest_check.py --selftest FAIL: incomplete --print-env output", file=sys.stderr)
        return EXIT_FAIL

    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = Path(tmp)
        for rel in (
            "infra/images/manifest.json",
            "infra/azure/images/setup_linux_image.sh",
            "infra/azure/images/build_linux_image.sh",
            "infra/azure/images/setup_windows_image.ps1",
            "infra/azure/images/build_windows_image.sh",
            "infra/gcp/images/setup_linux_image.sh",
            "infra/gcp/images/build_linux_image.sh",
            "infra/hyperv/bake-ci-toolchain.sh",
            "infra/hyperv/prepare-template.ps1",
            "scripts/dev/bake_proxmox_lab_template.sh",
            "scripts/dev/prepare_proxmox_lab_windows_template.sh",
            "scripts/dev/uv_release.json",
            ".devcontainer/Dockerfile",
        ):
            dst = tmp_root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO_ROOT / rel, dst)

        if check_parity(tmp_root):
            print("manifest_check.py --selftest FAIL: clean copy reported drift", file=sys.stderr)
            return EXIT_FAIL

        # Inject version drift into Azure Linux setup script and confirm detector catches it.
        az_setup = tmp_root / "infra/azure/images/setup_linux_image.sh"
        az_setup.write_text(
            az_setup.read_text(encoding="utf-8").replace('ZIG_VERSION="${ZIG_VERSION:-0.17.0}"', 'ZIG_VERSION="0.16.0"'),
            encoding="utf-8",
        )
        drift_errors = check_parity(tmp_root)
        if not any("setup_linux_image.sh" in err and "ZIG_VERSION" in err for err in drift_errors):
            print(
                f"manifest_check.py --selftest FAIL: drift was not detected: {drift_errors}",
                file=sys.stderr,
            )
            return EXIT_FAIL

    print("manifest_check.py --selftest: PASS")
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for manifest validation, parity checking, and env export."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--print-env", action="store_true", help="Print shell exports for pins")
    parser.add_argument("--digest", action="store_true", help="Print 12-char toolchain digest")
    parser.add_argument("--selftest", action="store_true", help="Run parity detector selftest")
    args = parser.parse_args(argv)

    if args.selftest:
        return _selftest()
    try:
        manifest = load_manifest(args.manifest)
    except ManifestError as exc:
        print(f"manifest_check.py: ERROR: {exc}", file=sys.stderr)
        return EXIT_CONFIG

    if args.digest:
        print(toolchain_digest(manifest))
        return EXIT_OK
    if args.print_env:
        sys.stdout.write(format_shell_env(manifest))
        return EXIT_OK

    errors = check_parity(REPO_ROOT, args.manifest)
    if errors:
        for err in errors:
            print(f"manifest_check.py: DRIFT: {err}", file=sys.stderr)
        return EXIT_FAIL
    print(
        f"manifest_check.py: OK (digest={toolchain_digest(manifest)}, "
        f"targets={len(manifest['targets'])})"
    )
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
