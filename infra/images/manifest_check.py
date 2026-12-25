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
DIGEST_HEX_LEN = 12

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_CONFIG = 2


class ManifestError(RuntimeError):
    """Raised when the image manifest cannot be parsed or fails schema checks."""


def _require_dict(value: object, context: str) -> dict[str, object]:
    if not isinstance(value, dict):
        msg = f"{context}: expected JSON object"
        raise ManifestError(msg)
    return value


def load_manifest(path: Path = DEFAULT_MANIFEST) -> dict[str, object]:
    """Load and validate ``manifest.json`` structure and SHA-256 values."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        msg = f"failed to load manifest {path}: {exc}"
        raise ManifestError(msg) from exc
    schema = data.get("schema") if isinstance(data, dict) else None
    if not isinstance(data, dict) or type(schema) is not int or schema != 1:
        msg = f"{path}: expected schema=1 object"
        raise ManifestError(msg)
    for key in ("retention", "toolchains", "targets"):
        _require_dict(data.get(key), f"{path} ({key})")
    _validate_sha256_tree(data["toolchains"], path)
    return data


def _validate_sha256_tree(node: object, path: Path, prefix: str = "toolchains") -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            full = f"{prefix}.{k}"
            if prefix.endswith(".sha256") or (k == "sha256" and not isinstance(v, dict)):
                if not isinstance(v, str) or not SHA256_RE.match(v):
                    msg = f"{path}: invalid sha256 at {full}: {v!r}"
                    raise ManifestError(msg)
            else:
                _validate_sha256_tree(v, path, full)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _validate_sha256_tree(item, path, f"{prefix}[{idx}]")


def toolchain_digest(manifest: dict[str, object]) -> str:
    """Return a deterministic 12-hex-char digest of the pinned toolchains block."""
    canonical = json.dumps(manifest["toolchains"], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:DIGEST_HEX_LEN]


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
    zig = _require_dict(tc.get("zig"), "zig")
    zig_sha = _require_dict(zig.get("sha256"), "zig.sha256")
    git = _require_dict(tc.get("portable_git"), "portable_git")
    git_sha = _require_dict(git.get("sha256"), "portable_git.sha256")
    tokens = (
        f"PortableGit-{git['version']}-64-bit.7z.exe",
        str(git_sha["windows_x64"]),
        f"zig-x86_64-windows-{zig['version']}.zip",
        str(zig_sha["windows_x86_64"]),
    )
    return [f"{rel_path}: missing pinned token {tok!r}" for tok in tokens if tok not in text]


def _check_proxmox_windows(root: Path, tc: dict[str, object]) -> list[str]:
    rel_path = "scripts/dev/prepare_proxmox_lab_windows_template.sh"
    path = root / rel_path
    if not path.is_file():
        return [f"{rel_path}: missing file"]
    zig = _require_dict(tc.get("zig"), "zig")
    zig_sha = _require_dict(zig.get("sha256"), "zig.sha256")
    git = _require_dict(tc.get("portable_git"), "portable_git")
    git_sha = _require_dict(git.get("sha256"), "portable_git.sha256")
    deps = _require_dict(tc.get("windows_zig_deps"), "windows_zig_deps")
    ra8_fw = _require_dict(deps.get("ra8_firmware"), "windows_zig_deps.ra8_firmware")
    zlinter = _require_dict(deps.get("zlinter"), "windows_zig_deps.zlinter")
    expected = {
        "MINGIT_ARCHIVE": f"PortableGit-{git['version']}-64-bit.7z.exe",
        "MINGIT_SHA256": str(git_sha["windows_x64"]),
        "ZIG_ARCHIVE": f"zig-x86_64-windows-{zig['version']}.zip",
        "ZIG_SHA256": str(zig_sha["windows_x86_64"]),
        "RA8_FW_SHA256": str(ra8_fw["sha256"]),
        "ZLINTER_SHA256": str(zlinter["sha256"]),
    }
    return _check_shell_builder(root, rel_path, expected)


def _check_linux_qemu(root: Path, tc: dict[str, object]) -> list[str]:
    qemu = _require_dict(tc.get("qemu"), "qemu")
    pkg = str(qemu.get("apt_package", ""))
    bins = qemu.get("binaries")
    tokens = [pkg, *(str(b) for b in bins)] if isinstance(bins, list) else [pkg]
    errors: list[str] = []
    for rel_path in (
        "infra/azure/images/setup_linux_image.sh",
        "infra/gcp/images/setup_linux_image.sh",
        "infra/hyperv/bake-ci-toolchain.sh",
        "scripts/dev/bake_proxmox_lab_template.sh",
    ):
        path = root / rel_path
        if not path.is_file():
            errors.append(f"{rel_path}: missing file")
            continue
        text = path.read_text(encoding="utf-8")
        errors.extend(
            f"{rel_path}: missing expected QEMU token {tok!r}"
            for tok in tokens
            if tok and tok not in text
        )
    return errors


def _check_proxmox_linux(root: Path, tc: dict[str, object]) -> list[str]:
    rel_path = "scripts/dev/bake_proxmox_lab_template.sh"
    path = root / rel_path
    if not path.is_file():
        return [f"{rel_path}: missing file"]
    text = path.read_text(encoding="utf-8")
    llvm = _require_dict(tc.get("llvm"), "llvm")
    sccache = _require_dict(tc.get("sccache"), "sccache")
    sc_sha = _require_dict(sccache.get("sha256"), "sccache.sha256")
    llvm_major = str(llvm["major"])
    tokens = (
        f"clang-{llvm_major}",
        f"clang-format-{llvm_major}",
        f"lld-{llvm_major}",
        f'sccache_version="{sccache["version"]}"',
        f'sccache_sha="{sc_sha["linux_x86_64_musl"]}"',
    )
    return [f"{rel_path}: missing expected token {tok!r}" for tok in tokens if tok not in text]


def _check_manifest_self_consistency(tc: dict[str, object]) -> list[str]:
    errors: list[str] = []
    required_sha_keys: dict[str, tuple[str, ...]] = {
        "arm_gnu_toolchain": (
            "linux_x86_64",
            "linux_aarch64",
            "darwin_arm64",
            "windows_mingw_i686",
        ),
        "zig": ("linux_x86_64", "linux_aarch64", "windows_x86_64"),
        "go": ("linux_amd64", "linux_arm64", "windows_amd64"),
        "rust": ("linux_x86_64", "linux_aarch64"),
        "just": ("linux_x86_64_musl", "linux_aarch64_musl", "windows_x86_64_msvc"),
        "shellcheck": ("linux_x86_64", "linux_aarch64", "windows_x86_64"),
        "shfmt": ("linux_amd64", "linux_arm64", "windows_amd64"),
        "uv": ("linux_x86_64_gnu",),
        "gh_runner": ("linux_x64",),
        "portable_git": ("windows_x64",),
        "sccache": ("linux_x86_64_musl",),
    }
    for tool, keys in required_sha_keys.items():
        block = _require_dict(tc.get(tool), tool)
        version = block.get("version")
        if not isinstance(version, str) or not version.strip():
            errors.append(f"manifest.json: toolchains.{tool}.version must be a non-empty string")
        sha_map = _require_dict(block.get("sha256"), f"{tool}.sha256")
        for key in keys:
            digest = sha_map.get(key)
            if not isinstance(digest, str) or not SHA256_RE.match(digest):
                errors.append(f"manifest.json: toolchains.{tool}.sha256.{key} missing or invalid")
    llvm = _require_dict(tc.get("llvm"), "llvm")
    llvm_major = str(llvm.get("major", ""))
    binaries = llvm.get("binaries")
    if not llvm_major.isdigit():
        errors.append(f"manifest.json: toolchains.llvm.major={llvm_major!r} must be numeric")
    elif not isinstance(binaries, list) or f"clang-format-{llvm_major}" not in binaries:
        errors.append(f"manifest.json: toolchains.llvm.binaries missing clang-format-{llvm_major}")
    qemu = _require_dict(tc.get("qemu"), "qemu")
    qemu_pkg = qemu.get("apt_package")
    qemu_bins = qemu.get("binaries")
    if not isinstance(qemu_pkg, str) or not qemu_pkg.strip():
        errors.append("manifest.json: toolchains.qemu.apt_package must be a non-empty string")
    if not isinstance(qemu_bins, list) or "qemu-system-riscv32" not in qemu_bins:
        errors.append("manifest.json: toolchains.qemu.binaries missing qemu-system-riscv32")
    return errors


def _check_uv_release(root: Path, tc: dict[str, object]) -> list[str]:
    errors: list[str] = []
    uv_path = root / "scripts" / "dev" / "uv_release.json"
    if not uv_path.is_file():
        return ["scripts/dev/uv_release.json: missing file"]
    uv_data = json.loads(uv_path.read_text(encoding="utf-8"))
    uv_tc = _require_dict(tc.get("uv"), "uv")
    uv_sha = _require_dict(uv_tc.get("sha256"), "uv.sha256")
    want_uv = str(uv_tc["version"])
    want_sha = str(uv_sha["linux_x86_64_gnu"])
    if uv_data.get("version") != want_uv:
        errors.append(
            f"scripts/dev/uv_release.json: version={uv_data.get('version')!r}, expected {want_uv!r}"
        )
    got_sha = ((uv_data.get("assets") or {}).get("Linux|x86_64|gnu") or {}).get("sha256")
    if got_sha != want_sha:
        errors.append(
            f"scripts/dev/uv_release.json: Linux|x86_64|gnu sha256={got_sha!r}, "
            f"expected {want_sha!r}"
        )
    return errors


def _check_hil_bench_defaults(root: Path, tc: dict[str, object]) -> list[str]:
    rel_path = "infra/ansible/roles/hil_bench/defaults/main.yml"
    path = root / rel_path
    if not path.is_file():
        return [f"{rel_path}: missing file"]
    text = path.read_text(encoding="utf-8")
    arm = _require_dict(tc.get("arm_gnu_toolchain"), "arm_gnu_toolchain")
    arm_sha = _require_dict(arm.get("sha256"), "arm.sha256")
    tokens = (
        f'hil_bench_arm_gcc_release: "{arm["version"]}"',
        f'hil_bench_arm_gcc_compat_symlink: "{arm["compat_symlink"]}"',
        f'hil_bench_arm_gcc_sha256_aarch64: "{arm_sha["linux_aarch64"]}"',
    )
    return [f"{rel_path}: missing expected pin {tok!r}" for tok in tokens if tok not in text]


def _pin_env_map(manifest: dict[str, object]) -> dict[str, str]:
    tc = _require_dict(manifest.get("toolchains"), "toolchains")
    arm = _require_dict(tc.get("arm_gnu_toolchain"), "arm_gnu_toolchain")
    arm_sha = _require_dict(arm.get("sha256"), "arm.sha256")
    llvm = _require_dict(tc.get("llvm"), "llvm")
    zig = _require_dict(tc.get("zig"), "zig")
    zig_sha = _require_dict(zig.get("sha256"), "zig.sha256")
    go = _require_dict(tc.get("go"), "go")
    go_sha = _require_dict(go.get("sha256"), "go.sha256")
    rust = _require_dict(tc.get("rust"), "rust")
    just = _require_dict(tc.get("just"), "just")
    just_sha = _require_dict(just.get("sha256"), "just.sha256")
    sc = _require_dict(tc.get("shellcheck"), "shellcheck")
    sc_sha = _require_dict(sc.get("sha256"), "shellcheck.sha256")
    shfmt = _require_dict(tc.get("shfmt"), "shfmt")
    shfmt_sha = _require_dict(shfmt.get("sha256"), "shfmt.sha256")
    uv = _require_dict(tc.get("uv"), "uv")
    uv_sha = _require_dict(uv.get("sha256"), "uv.sha256")
    gh = _require_dict(tc.get("gh_runner"), "gh_runner")
    gh_sha = _require_dict(gh.get("sha256"), "gh_runner.sha256")
    git = _require_dict(tc.get("portable_git"), "portable_git")
    git_sha = _require_dict(git.get("sha256"), "portable_git.sha256")
    return {
        "ARM_GCC_RELEASE": str(arm["version"]),
        "ARM_GCC_SHA256": str(arm_sha["linux_x86_64"]),
        "LLVM_VERSION": str(llvm["major"]),
        "ZIG_VERSION": str(zig["version"]),
        "ZIG_SHA256": str(zig_sha["linux_x86_64"]),
        "WINDOWS_ZIG_SHA256": str(zig_sha["windows_x86_64"]),
        "GO_VERSION": str(go["version"]),
        "GO_SHA256": str(go_sha["linux_amd64"]),
        "RUST_VERSION": str(rust["version"]),
        "RUST_TARGET": str(rust["target"]),
        "JUST_VERSION": str(just["version"]),
        "JUST_SHA256": str(just_sha["linux_x86_64_musl"]),
        "SHELLCHECK_VERSION": str(sc["version"]),
        "SHELLCHECK_SHA256": str(sc_sha["linux_x86_64"]),
        "SHFMT_VERSION": str(shfmt["version"]),
        "SHFMT_SHA256": str(shfmt_sha["linux_amd64"]),
        "UV_VERSION": str(uv["version"]),
        "UV_SHA256": str(uv_sha["linux_x86_64_gnu"]),
        "GH_RUNNER_VERSION": str(gh["version"]),
        "GH_RUNNER_SHA256": str(gh_sha["linux_x64"]),
        "MINGIT_VERSION": str(git["version"]),
        "MINGIT_SHA256": str(git_sha["windows_x64"]),
        "RA8_MANIFEST_DIGEST": toolchain_digest(manifest),
    }


def check_parity(root: Path = REPO_ROOT, manifest_path: Path | None = None) -> list[str]:
    """Verify ``manifest.json`` self-consistency and parity across every builder script."""
    mpath = manifest_path or (root / "infra" / "images" / "manifest.json")
    manifest = load_manifest(mpath)
    tc = _require_dict(manifest.get("toolchains"), "toolchains")
    env_map = _pin_env_map(manifest)
    linux_keys = (
        "ARM_GCC_RELEASE",
        "ARM_GCC_SHA256",
        "LLVM_VERSION",
        "ZIG_VERSION",
        "ZIG_SHA256",
        "GO_VERSION",
        "GO_SHA256",
        "RUST_VERSION",
        "RUST_TARGET",
        "JUST_VERSION",
        "JUST_SHA256",
        "SHELLCHECK_VERSION",
        "SHELLCHECK_SHA256",
        "SHFMT_VERSION",
        "SHFMT_SHA256",
    )
    cloud_keys = (*linux_keys, "UV_VERSION", "UV_SHA256", "GH_RUNNER_VERSION", "GH_RUNNER_SHA256")
    linux_base = {k: env_map[k] for k in linux_keys}
    cloud_extra = {k: env_map[k] for k in cloud_keys}

    errors: list[str] = []
    errors.extend(_check_manifest_self_consistency(tc))
    errors.extend(
        _check_shell_builder(root, "infra/azure/images/setup_linux_image.sh", cloud_extra)
    )
    errors.extend(_check_shell_builder(root, "infra/gcp/images/setup_linux_image.sh", cloud_extra))
    errors.extend(_check_shell_builder(root, "infra/hyperv/bake-ci-toolchain.sh", linux_base))
    errors.extend(_check_azure_windows_ps1(root, tc))
    errors.extend(_check_proxmox_windows(root, tc))
    errors.extend(_check_proxmox_linux(root, tc))
    errors.extend(_check_linux_qemu(root, tc))
    errors.extend(_check_uv_release(root, tc))
    errors.extend(_check_hil_bench_defaults(root, tc))

    targets = _require_dict(manifest.get("targets"), "targets")
    for target_name, spec in targets.items():
        if not isinstance(spec, dict):
            errors.append(f"target {target_name}: expected object")
            continue
        for field in ("builder", "setup"):
            rel = spec.get(field)
            if not isinstance(rel, str) or not (root / rel).is_file():
                errors.append(f"target {target_name}: missing {field} path {rel!r}")
    return errors


def format_shell_env(manifest: dict[str, object], *, bare: bool = False) -> str:
    """Render shell-safe pin exports derived from ``manifest.json``."""
    pairs = _pin_env_map(manifest)
    if bare:
        return "\n".join(f"{k}={v}" for k, v in pairs.items()) + "\n"
    return "\n".join(f"export {k}={shlex.quote(v)}" for k, v in pairs.items()) + "\n"


def _selftest() -> int:
    live_errors = check_parity(REPO_ROOT)
    if live_errors:
        for err in live_errors:
            print(f"manifest_check.py --selftest FAIL (live): {err}", file=sys.stderr)
        return EXIT_FAIL

    manifest = load_manifest(DEFAULT_MANIFEST)
    if len(toolchain_digest(manifest)) != DIGEST_HEX_LEN:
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
            "infra/ansible/roles/hil_bench/defaults/main.yml",
        ):
            dst = tmp_root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO_ROOT / rel, dst)

        if check_parity(tmp_root):
            print("manifest_check.py --selftest FAIL: clean copy reported drift", file=sys.stderr)
            return EXIT_FAIL

        az_setup = tmp_root / "infra/azure/images/setup_linux_image.sh"
        az_setup.write_text(
            az_setup.read_text(encoding="utf-8").replace(
                'ZIG_VERSION="${ZIG_VERSION:-0.17.0}"', 'ZIG_VERSION="0.16.0"'
            ),
            encoding="utf-8",
        )
        hv_bake = tmp_root / "infra/hyperv/bake-ci-toolchain.sh"
        hv_bake.write_text(
            hv_bake.read_text(encoding="utf-8").replace("qemu-system-misc", "removed-qemu"),
            encoding="utf-8",
        )
        drift_errors = check_parity(tmp_root)
        zig_caught = any(
            "setup_linux_image.sh" in err and "ZIG_VERSION" in err for err in drift_errors
        )
        qemu_caught = any(
            "bake-ci-toolchain.sh" in err and "qemu-system-misc" in err for err in drift_errors
        )
        if not (zig_caught and qemu_caught):
            print(
                f"manifest_check.py --selftest FAIL: drift was not detected: {drift_errors}",
                file=sys.stderr,
            )
            return EXIT_FAIL

    status = EXIT_OK if _selftest_schema_guards() else EXIT_FAIL
    if status == EXIT_OK:
        print("manifest_check.py --selftest: PASS")
    return status


def _selftest_schema_guards() -> bool:
    """Verify non-string sha256 entries and boolean schema values are rejected."""
    with tempfile.TemporaryDirectory(prefix="ra8-manifest-guard-") as tmp:
        bad_path = Path(tmp) / "bad.json"
        for label, payload in (
            ("bool schema", {"schema": True, "retention": {}, "toolchains": {}, "targets": {}}),
            (
                "null sha256",
                {
                    "schema": 1,
                    "retention": {},
                    "toolchains": {"tool": {"sha256": None}},
                    "targets": {},
                },
            ),
            (
                "int nested sha256",
                {
                    "schema": 1,
                    "retention": {},
                    "toolchains": {"zig": {"sha256": {"linux_x86_64": 12345}}},
                    "targets": {},
                },
            ),
        ):
            bad_path.write_text(json.dumps(payload), encoding="utf-8")
            try:
                load_manifest(bad_path)
            except ManifestError:
                continue
            print(f"manifest_check.py --selftest FAIL: accepted {label}", file=sys.stderr)
            return False
    return True


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for manifest validation, parity checking, and env export."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--print-env", action="store_true", help="Print shell exports for pins")
    parser.add_argument(
        "--bare", action="store_true", help="Omit export/quoting when used with --print-env"
    )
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
        sys.stdout.write(format_shell_env(manifest, bare=bool(args.bare)))
        return EXIT_OK

    errors = check_parity(REPO_ROOT, args.manifest)
    if errors:
        for err in errors:
            print(f"manifest_check.py: DRIFT: {err}", file=sys.stderr)
        return EXIT_FAIL
    targets = manifest["targets"]
    count = len(targets) if isinstance(targets, dict) else 0
    print(f"manifest_check.py: OK (digest={toolchain_digest(manifest)}, targets={count})")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
