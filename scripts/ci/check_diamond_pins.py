#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Coherence gate (`check_diamond_pins`) for the RA8 3-level Zig 0.17.0 DAG.

Verifies RFC 0002 Rev 2 §1.1-1.3 invariants before any build runs:
  - Shared Level-0 leaves (`fw_rpc`, `ra8_target_model`) have identical `.hash`
    and `.url` across `ra8-firmware/build.zig.zon` and `ra8-emulator/build.zig.zon`.
  - Root `ra8-firmware/build.zig.zon` never pins `ra8_emulator` or `zig_mcp`.
  - `ra8-emulator/build.zig.zon` pins `zig_mcp` with `.lazy = true` when present.
  - `tools/eil_harness/build.zig.zon` (when supplied) pins `ra8_emulator`, never
    pins `zig_mcp`, and never diverges from root shared leaf pins.
  - Level-0 leaf manifests (when supplied) declare `.dependencies = .{}` and
    preserve their canonical Zig package fingerprints.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import sys
import tempfile
from pathlib import Path
from typing import TypeAlias

ZonScalar: TypeAlias = str | int | bool | None
ZonValue: TypeAlias = ZonScalar | list["ZonValue"] | dict[str, "ZonValue"]
ZonDict: TypeAlias = dict[str, ZonValue]


@dataclasses.dataclass(frozen=True)
class LeafSpec:
    """Canonical Level-0 leaf repository specification."""

    dep_name: str
    repo: str
    fingerprint: int
    shared: bool
    emulator_lazy: bool


CANONICAL_LEAVES: dict[str, LeafSpec] = {
    "fw_rpc": LeafSpec(
        "fw_rpc",
        "bsikar/fw-rpc",
        0x1B029BE59DD8B316,
        shared=True,
        emulator_lazy=False,
    ),
    "ra8_target_model": LeafSpec(
        "ra8_target_model",
        "bsikar/ra8-target-model",
        0xE926D4588DA5DF3D,
        shared=True,
        emulator_lazy=False,
    ),
    "zig_mcp": LeafSpec(
        "zig_mcp",
        "bsikar/zig-mcp",
        0x1C29AB0B7CD289DA,
        shared=False,
        emulator_lazy=True,
    ),
}


class ZonParseError(ValueError):
    """Raised when a build.zig.zon document cannot be tokenized or parsed."""


def _raise_parse_error(kind: str, detail: str) -> ZonParseError:
    return ZonParseError(f"{kind}: {detail}")


@dataclasses.dataclass(frozen=True)
class _Tok:
    kind: str
    value: ZonScalar


def _scan_string(src: str, start: int) -> int:
    i = start + 1
    n = len(src)
    escaped = False
    while i < n:
        ch = src[i]
        i += 1
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == '"':
            return i
    err = _raise_parse_error("unterminated string", str(start))
    raise err


def _decode_zon_string(raw: str) -> str:
    try:
        decoded = json.loads(raw)
    except json.JSONDecodeError as exc:
        err = _raise_parse_error("invalid string escape", str(exc))
        raise err from exc
    return str(decoded)


def _lex_dot(src: str, pos: int) -> tuple[_Tok | None, int]:
    n = len(src)
    if pos + 1 >= n:
        return None, pos
    nxt = src[pos + 1]
    if nxt == "{":
        return _Tok("OPEN", ".{"), pos + 2
    if nxt == "@" and pos + 2 < n and src[pos + 2] == '"':
        end = _scan_string(src, pos + 2)
        return _Tok("DOTIDENT", _decode_zon_string(src[pos + 2 : end])), end
    if nxt.isalpha() or nxt == "_":
        j = pos + 1
        while j < n and (src[j].isalnum() or src[j] == "_"):
            j += 1
        return _Tok("DOTIDENT", src[pos + 1 : j]), j
    return None, pos


def _lex_zon(src: str) -> list[_Tok]:
    toks: list[_Tok] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        if ch in " \t\r\n":
            i += 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            i = src.find("\n", i)
            if i < 0:
                break
            continue
        if ch in "}=,":
            toks.append(_Tok(ch, ch))
            i += 1
            continue
        if ch == '"':
            end = _scan_string(src, i)
            toks.append(_Tok("STR", _decode_zon_string(src[i:end])))
            i = end
            continue
        if ch == ".":
            tok, nxt_pos = _lex_dot(src, i)
            if tok is not None:
                toks.append(tok)
                i = nxt_pos
                continue
        j = i
        while j < n and src[j] not in ' \t\r\n={},\"':
            j += 1
        if j == i:
            err = _raise_parse_error("unexpected character", repr(ch))
            raise err
        toks.append(_Tok("ATOM", src[i:j]))
        i = j
    return toks


def _parse_atom(raw: str) -> ZonScalar:
    if raw == "true":
        return True
    if raw == "false":
        return False
    if raw == "null":
        return None
    cleaned = raw.replace("_", "")
    try:
        return int(cleaned, 0)
    except ValueError:
        return raw


class _ZonParser:
    def __init__(self, tokens: list[_Tok]) -> None:
        self._toks = tokens
        self._pos = 0

    def parse_root(self) -> ZonDict:
        root = self._parse_value()
        if self._pos != len(self._toks):
            err = _raise_parse_error("trailing token", repr(self._toks[self._pos]))
            raise err
        if not isinstance(root, dict):
            err = _raise_parse_error("root", "must be a struct literal")
            raise err
        return root

    def _parse_value(self) -> ZonValue:
        if self._pos >= len(self._toks):
            err = _raise_parse_error("eof", "unexpected end of build.zig.zon")
            raise err
        tok = self._toks[self._pos]
        if tok.kind == "OPEN":
            return self._parse_brace()
        self._pos += 1
        if tok.kind in ("STR", "DOTIDENT"):
            return tok.value
        if tok.kind == "ATOM":
            return _parse_atom(str(tok.value))
        err = _raise_parse_error("unexpected token", repr(tok))
        raise err

    def _parse_brace(self) -> ZonValue:
        self._pos += 1
        if self._pos < len(self._toks) and self._toks[self._pos].kind == "}":
            self._pos += 1
            return {}
        if (
            self._pos + 1 < len(self._toks)
            and self._toks[self._pos].kind == "DOTIDENT"
            and self._toks[self._pos + 1].kind == "="
        ):
            return self._parse_struct_body()
        return self._parse_tuple_body()

    def _parse_struct_body(self) -> ZonDict:
        mapping: ZonDict = {}
        while self._pos < len(self._toks) and self._toks[self._pos].kind != "}":
            tok = self._toks[self._pos]
            if tok.kind != "DOTIDENT":
                err = _raise_parse_error("expected .field", repr(tok))
                raise err
            key = str(tok.value)
            self._pos += 1
            if self._pos >= len(self._toks) or self._toks[self._pos].kind != "=":
                err = _raise_parse_error("expected '='", key)
                raise err
            self._pos += 1
            if key in mapping:
                err = _raise_parse_error("duplicate field", key)
                raise err
            mapping[key] = self._parse_value()
            if self._pos < len(self._toks) and self._toks[self._pos].kind == ",":
                self._pos += 1
        if self._pos >= len(self._toks) or self._toks[self._pos].kind != "}":
            err = _raise_parse_error("struct", "unterminated literal")
            raise err
        self._pos += 1
        return mapping

    def _parse_tuple_body(self) -> list[ZonValue]:
        items: list[ZonValue] = []
        while self._pos < len(self._toks) and self._toks[self._pos].kind != "}":
            items.append(self._parse_value())
            if self._pos < len(self._toks) and self._toks[self._pos].kind == ",":
                self._pos += 1
        if self._pos >= len(self._toks) or self._toks[self._pos].kind != "}":
            err = _raise_parse_error("tuple", "unterminated literal")
            raise err
        self._pos += 1
        return items


def parse_zon(src: str) -> ZonDict:
    """Parse a Zig 0.17.0 build.zig.zon manifest into a Python dict."""
    return _ZonParser(_lex_zon(src)).parse_root()


def _as_dep_table(manifest: ZonDict) -> dict[str, ZonDict]:
    raw = manifest.get("dependencies")
    if not isinstance(raw, dict):
        return {}
    return {k: v for k, v in raw.items() if isinstance(v, dict)}


def _check_shared_leaf(
    dep_name: str,
    fw_deps: dict[str, ZonDict],
    emu_deps: dict[str, ZonDict],
    *,
    allow_local_path: bool,
    violations: list[dict[str, str]],
) -> dict[str, ZonScalar]:
    fw_dep = fw_deps.get(dep_name)
    emu_dep = emu_deps.get(dep_name)
    match = True
    if fw_dep is None:
        match = False
        violations.append(
            {
                "code": "missing_firmware_leaf",
                "dependency": dep_name,
                "message": f"ra8-firmware/build.zig.zon missing shared leaf {dep_name!r}",
            }
        )
    if emu_dep is None:
        match = False
        violations.append(
            {
                "code": "missing_emulator_leaf",
                "dependency": dep_name,
                "message": f"ra8-emulator/build.zig.zon missing shared leaf {dep_name!r}",
            }
        )
    if fw_dep is not None and emu_dep is not None:
        fw_hash = str(fw_dep.get("hash", ""))
        emu_hash = str(emu_dep.get("hash", ""))
        fw_url = str(fw_dep.get("url", ""))
        emu_url = str(emu_dep.get("url", ""))
        if not allow_local_path and (not fw_hash or not emu_hash):
            match = False
            violations.append(
                {
                    "code": "missing_pin_hash",
                    "dependency": dep_name,
                    "message": f"shared leaf {dep_name!r} requires non-empty .hash in both files",
                }
            )
        if fw_hash != emu_hash:
            match = False
            violations.append(
                {
                    "code": "diamond_hash_skew",
                    "dependency": dep_name,
                    "message": (
                        f"diamond hash skew for {dep_name!r}: "
                        f"ra8-firmware={fw_hash!r} vs ra8-emulator={emu_hash!r}"
                    ),
                }
            )
        if fw_url != emu_url:
            match = False
            violations.append(
                {
                    "code": "diamond_url_skew",
                    "dependency": dep_name,
                    "message": (
                        f"diamond URL skew for {dep_name!r}: "
                        f"ra8-firmware={fw_url!r} vs ra8-emulator={emu_url!r}"
                    ),
                }
            )
    return {
        "dependency": dep_name,
        "firmware_url": str((fw_dep or {}).get("url", "")),
        "firmware_hash": str((fw_dep or {}).get("hash", "")),
        "emulator_url": str((emu_dep or {}).get("url", "")),
        "emulator_hash": str((emu_dep or {}).get("hash", "")),
        "match": match,
    }


def _check_harness_manifest(
    harness: ZonDict,
    fw_deps: dict[str, ZonDict],
    *,
    allow_local_path: bool,
    violations: list[dict[str, str]],
) -> None:
    h_deps = _as_dep_table(harness)
    if "ra8_emulator" not in h_deps:
        violations.append(
            {
                "code": "missing_harness_emulator",
                "dependency": "ra8_emulator",
                "message": "tools/eil_harness/build.zig.zon must pin ra8_emulator",
            }
        )
    elif not allow_local_path and not h_deps["ra8_emulator"].get("hash"):
        violations.append(
            {
                "code": "missing_harness_emulator_hash",
                "dependency": "ra8_emulator",
                "message": "tools/eil_harness/build.zig.zon ra8_emulator pin requires .hash",
            }
        )
    if "zig_mcp" in h_deps:
        violations.append(
            {
                "code": "harness_zig_mcp_pin",
                "dependency": "zig_mcp",
                "message": "tools/eil_harness/build.zig.zon must never pin zig_mcp",
            }
        )
    for dep_name, spec in CANONICAL_LEAVES.items():
        if not spec.shared or dep_name not in h_deps:
            continue
        h_dep = h_deps[dep_name]
        fw_dep = fw_deps.get(dep_name) or {}
        if h_dep.get("hash") != fw_dep.get("hash") or h_dep.get("url") != fw_dep.get("url"):
            violations.append(
                {
                    "code": "harness_leaf_skew",
                    "dependency": dep_name,
                    "message": f"tools/eil_harness/build.zig.zon pin for {dep_name!r} diverges",
                }
            )


def _check_leaf_manifests(
    leaves: list[ZonDict],
    violations: list[dict[str, str]],
) -> None:
    for leaf in leaves:
        name = str(leaf.get("name", ""))
        spec = CANONICAL_LEAVES.get(name)
        if spec is None:
            violations.append(
                {
                    "code": "unknown_leaf_manifest",
                    "dependency": name,
                    "message": f"unknown Level-0 leaf manifest {name!r}",
                }
            )
            continue
        deps = _as_dep_table(leaf)
        if deps:
            violations.append(
                {
                    "code": "leaf_non_empty_deps",
                    "dependency": name,
                    "message": f"Level-0 leaf {name!r} must have .dependencies = .{{}}",
                }
            )
        if leaf.get("fingerprint") != spec.fingerprint:
            violations.append(
                {
                    "code": "leaf_fingerprint_mismatch",
                    "dependency": name,
                    "message": (
                        f"Level-0 leaf {name!r} fingerprint {leaf.get('fingerprint')!r} "
                        f"!= 0x{spec.fingerprint:x}"
                    ),
                }
            )


def check_diamond_pins(
    firmware: ZonDict,
    emulator: ZonDict,
    harness: ZonDict | None = None,
    leaves: list[ZonDict] | None = None,
    *,
    allow_local_path: bool = False,
) -> dict[str, object]:
    """Validate diamond pin coherence and DAG isolation invariants."""
    violations: list[dict[str, str]] = []
    fw_deps = _as_dep_table(firmware)
    emu_deps = _as_dep_table(emulator)

    if "ra8_emulator" in fw_deps:
        violations.append(
            {
                "code": "root_emulator_pin",
                "dependency": "ra8_emulator",
                "message": (
                    "ra8-firmware root build.zig.zon must not pin ra8_emulator; "
                    "isolate it in tools/eil_harness/build.zig.zon"
                ),
            }
        )
    if "zig_mcp" in fw_deps:
        violations.append(
            {
                "code": "firmware_zig_mcp_pin",
                "dependency": "zig_mcp",
                "message": "ra8-firmware root build.zig.zon must never pin zig_mcp",
            }
        )
    if "zig_mcp" in emu_deps and not bool(emu_deps["zig_mcp"].get("lazy", False)):
        violations.append(
            {
                "code": "emulator_zig_mcp_not_lazy",
                "dependency": "zig_mcp",
                "message": "ra8-emulator build.zig.zon must declare .lazy = true on zig_mcp",
            }
        )

    leaf_checks = [
        _check_shared_leaf(
            dep_name,
            fw_deps,
            emu_deps,
            allow_local_path=allow_local_path,
            violations=violations,
        )
        for dep_name, spec in CANONICAL_LEAVES.items()
        if spec.shared
    ]
    if harness is not None:
        _check_harness_manifest(
            harness,
            fw_deps,
            allow_local_path=allow_local_path,
            violations=violations,
        )
    if leaves:
        _check_leaf_manifests(leaves, violations)

    return {
        "ok": len(violations) == 0,
        "leaf_checks": leaf_checks,
        "violations": violations,
    }


def selftest() -> int:
    """Prove check_diamond_pins stays quiet on clean DAGs and fires on every skew."""
    rpc_url = "https://github.com/bsikar/fw-rpc/archive/refs/tags/v0.1.0.tar.gz"
    rpc_hash = "fw_rpc-0.1.0-FrPYnWJGAwCxcIV_jWIIMR6riwqD4pinU8uxdxjekNox"
    tm_url = "https://github.com/bsikar/ra8-target-model/archive/refs/tags/v0.1.0.tar.gz"
    tm_hash = "ra8_target_model-0.1.0-Pd-ljctFAABgjgygeIw518k8iNelW8WZ0wZASc28LElN"
    mcp_url = "https://github.com/bsikar/zig-mcp/archive/refs/tags/v0.1.0.tar.gz"
    mcp_hash = "zig_mcp-0.1.0-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789ABCDEFGH"
    emu_sha = "0123456789abcdef0123456789abcdef01234567"
    emu_url = f"https://github.com/bsikar/ra8-emulator/archive/{emu_sha}.tar.gz"
    emu_hash = "ra8_emulator-0.0.0-EmUlAtOrHaSh0123456789abcdef0123456789ABCDEF"
    skew_hash = "fw_rpc-0.2.0-SKEWEDHASH000000000000000000000000000000"

    clean_fw = parse_zon(
        f'.{{ .name = .ra8_firmware, .dependencies = .{{ '
        f'.fw_rpc = .{{ .url = "{rpc_url}", .hash = "{rpc_hash}" }}, '
        f'.ra8_target_model = .{{ .url = "{tm_url}", .hash = "{tm_hash}" }}, }} }}'
    )
    clean_emu = parse_zon(
        f'.{{ .name = .ra8_emulator, .dependencies = .{{ '
        f'.fw_rpc = .{{ .url = "{rpc_url}", .hash = "{rpc_hash}" }}, '
        f'.ra8_target_model = .{{ .url = "{tm_url}", .hash = "{tm_hash}" }}, '
        f'.zig_mcp = .{{ .url = "{mcp_url}", .hash = "{mcp_hash}", .lazy = true }}, }} }}'
    )
    clean_harness = parse_zon(
        f'.{{ .name = .eil_harness, .dependencies = .{{ '
        f'.ra8_emulator = .{{ .url = "{emu_url}", .hash = "{emu_hash}" }}, }} }}'
    )
    clean_leaves = [
        parse_zon(".{ .name = .fw_rpc, .fingerprint = 0x1b029be59dd8b316, .dependencies = .{} }"),
        parse_zon(
            ".{ .name = .ra8_target_model, .fingerprint = 0xe926d4588da5df3d, .dependencies = .{} }"
        ),
        parse_zon(".{ .name = .zig_mcp, .fingerprint = 0x1c29ab0b7cd289da, .dependencies = .{} }"),
    ]
    skew_emu = parse_zon(
        f'.{{ .name = .ra8_emulator, .dependencies = .{{ '
        f'.fw_rpc = .{{ .url = "{rpc_url}", .hash = "{skew_hash}" }}, '
        f'.ra8_target_model = .{{ .url = "{tm_url}", .hash = "{tm_hash}" }}, }} }}'
    )
    root_leak_fw = parse_zon(
        f'.{{ .name = .ra8_firmware, .dependencies = .{{ '
        f'.fw_rpc = .{{ .url = "{rpc_url}", .hash = "{rpc_hash}" }}, '
        f'.ra8_target_model = .{{ .url = "{tm_url}", .hash = "{tm_hash}" }}, '
        f'.ra8_emulator = .{{ .url = "{emu_url}", .hash = "{emu_hash}" }}, }} }}'
    )
    non_lazy_emu = parse_zon(
        f'.{{ .name = .ra8_emulator, .dependencies = .{{ '
        f'.fw_rpc = .{{ .url = "{rpc_url}", .hash = "{rpc_hash}" }}, '
        f'.ra8_target_model = .{{ .url = "{tm_url}", .hash = "{tm_hash}" }}, '
        f'.zig_mcp = .{{ .url = "{mcp_url}", .hash = "{mcp_hash}" }}, }} }}'
    )
    bad_leaf = parse_zon(
        '.{ .name = .fw_rpc, .fingerprint = 0x1234, '
        '.dependencies = .{ .bad = .{ .path = "../x" } } }'
    )

    cases = [
        (
            "clean 3-level DAG stays quiet",
            bool(check_diamond_pins(clean_fw, clean_emu, clean_harness, clean_leaves)["ok"]),
        ),
        (
            "synthetic fw_rpc hash skew fires",
            not bool(check_diamond_pins(clean_fw, skew_emu, clean_harness)["ok"]),
        ),
        (
            "root ra8_emulator leak fires",
            not bool(check_diamond_pins(root_leak_fw, clean_emu)["ok"]),
        ),
        (
            "non-lazy zig_mcp in emulator fires",
            not bool(check_diamond_pins(clean_fw, non_lazy_emu)["ok"]),
        ),
        (
            "non-empty leaf deps and bad fingerprint fire",
            not bool(check_diamond_pins(clean_fw, clean_emu, leaves=[bad_leaf])["ok"]),
        ),
    ]

    with tempfile.TemporaryDirectory(prefix="check-diamond-selftest-") as raw:
        root = Path(raw)
        fw_path = root / "fw.zon"
        emu_path = root / "emu.zon"
        fw_path.write_text(
            f'.{{ .name = .ra8_firmware, .dependencies = .{{ '
            f'.fw_rpc = .{{ .url = "{rpc_url}", .hash = "{rpc_hash}" }}, '
            f'.ra8_target_model = .{{ .url = "{tm_url}", .hash = "{tm_hash}" }}, }} }}\n',
            encoding="utf-8",
        )
        emu_path.write_text(
            f'.{{ .name = .ra8_emulator, .dependencies = .{{ '
            f'.fw_rpc = .{{ .url = "{rpc_url}", .hash = "{rpc_hash}" }}, '
            f'.ra8_target_model = .{{ .url = "{tm_url}", .hash = "{tm_hash}" }}, }} }}\n',
            encoding="utf-8",
        )
        rc = main(["--firmware-zon", str(fw_path), "--emulator-zon", str(emu_path)])
        cases.append(("CLI exits 0 on clean files", rc == 0))

        dup_ok = False
        try:
            parse_zon('.{ .name = .a, .name = .b }')
        except ZonParseError:
            dup_ok = True
        cases.append(("duplicate ZON field raises ZonParseError", dup_ok))

        esc_ok = False
        try:
            parse_zon('.{ .url = "\\x41" }')
        except ZonParseError:
            esc_ok = True
        cases.append(("invalid string escape raises ZonParseError", esc_ok))

    failed = [name for name, ok in cases if not ok]
    for name, ok in cases:
        print(f"  [{'ok' if ok else 'FAIL'}] {name}")
    if failed:
        print(f"check_diamond_pins.py --selftest: {len(failed)} failure(s)", file=sys.stderr)
        return 1
    print("check_diamond_pins.py --selftest: all cases pass (both directions).")
    return 0


def main(argv: list[str] | None = None) -> int:
    """Parse CLI flags and run the diamond pin coherence gate."""
    parser = argparse.ArgumentParser(description="Verify RA8 3-level DAG diamond pin coherence.")
    parser.add_argument("--selftest", action="store_true", help="Run built-in self-tests")
    parser.add_argument("--firmware-zon", type=Path, help="Path to ra8-firmware/build.zig.zon")
    parser.add_argument("--emulator-zon", type=Path, help="Path to ra8-emulator/build.zig.zon")
    parser.add_argument(
        "--harness-zon",
        type=Path,
        default=None,
        help="Optional path to tools/eil_harness/build.zig.zon",
    )
    parser.add_argument(
        "--leaf-zon",
        type=Path,
        action="append",
        default=[],
        help="Optional Level-0 leaf build.zig.zon path (repeatable)",
    )
    parser.add_argument(
        "--allow-local-path",
        action="store_true",
        help="Allow local .path dependencies without .hash",
    )
    parser.add_argument("--json", action="store_true", help="Print JSON report to stdout")
    args = parser.parse_args(argv)

    if args.selftest:
        return selftest()
    if args.firmware_zon is None or args.emulator_zon is None:
        parser.error("--firmware-zon and --emulator-zon are required unless --selftest is set")

    fw = parse_zon(args.firmware_zon.read_text(encoding="utf-8"))
    emu = parse_zon(args.emulator_zon.read_text(encoding="utf-8"))
    harness = parse_zon(args.harness_zon.read_text(encoding="utf-8")) if args.harness_zon else None
    leaves = [parse_zon(p.read_text(encoding="utf-8")) for p in args.leaf_zon]

    report = check_diamond_pins(
        fw,
        emu,
        harness,
        leaves,
        allow_local_path=args.allow_local_path,
    )
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for lc in report["leaf_checks"]:
            tag = "OK" if lc["match"] else "SKEW"
            print(
                f"[{tag}] {lc['dependency']} "
                f"firmware={lc['firmware_hash']} emulator={lc['emulator_hash']}"
            )
        for v in report["violations"]:
            print(f"FAIL [{v['code']}] {v['message']}", file=sys.stderr)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
